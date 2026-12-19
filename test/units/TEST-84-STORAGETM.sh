#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

/usr/lib/systemd/systemd-storagetm --list-devices

# systemd-storagetm only shows how to connect for addresses other than loopback ones, hence add one (from
# the documentation range, RFC 5737)
TEST_ADDRESS=192.0.2.1
ip link add test84 type dummy
ip address add "$TEST_ADDRESS/24" dev test84
ip link set test84 up

nvme_cli_is_broken() {
    if systemd-analyze compare-versions "$(nvme --version | grep libnvme | awk '{print $3}')" eq 1.11; then
        if grep "CONFIG_NVME_TCP_TLS is not set" "/boot/config-$(uname -r)" >/dev/null 2>&1 || grep "CONFIG_NVME_TCP_TLS is not set" "/usr/lib/modules/$(uname -r)/config" >/dev/null 2>&1; then
            # See: https://github.com/linux-nvme/nvme-cli/issues/2573
            echo "nvme-cli is broken and requires TLS support in the kernel."
            return 0
        fi
    fi

    return 1
}

nvme_verbose() {
    if systemd-analyze compare-versions "$(nvme --version | grep '^nvme' | awk '{print $3}')" ge 2.7; then
        echo "-vv"
    fi
}

testcase_nvme() {
    local verbose nvme_uuid nvme_device

    if nvme_cli_is_broken; then
        skip_testcase "nvme-cli is broken"
    fi

    verbose="$(nvme_verbose)"

    modprobe -v nvmet-tcp
    modprobe -v nvme-tcp

    systemctl start sys-kernel-config.mount

    dd if=/dev/urandom of=/var/tmp/storagetm.test bs=1024 count=10240

    nvme_uuid="$(cat /proc/sys/kernel/random/uuid)"
    systemd-run -u teststoragetm.service -p Type=notify -p "Environment=SYSTEMD_NVME_UUID=${nvme_uuid:?}" /usr/lib/systemd/systemd-storagetm --nvme=insecure --http=no /var/tmp/storagetm.test --nqn=quux
    nvme_device="/dev/disk/by-id/nvme-uuid.${nvme_uuid:?}"

    nvme connect-all "${verbose}" -t tcp -a 127.0.0.1 -s 16858 --hostnqn="$(nvme gen-hostnqn)"
    udevadm wait --settle --timeout=30 "$nvme_device"

    dd if="$nvme_device" bs=1024 | cmp /var/tmp/storagetm.test -

    nvme disconnect-all
    systemctl stop teststoragetm.service
    rm /var/tmp/storagetm.test
}

# Listens on Plymouth's socket instead of plymouthd, and writes the messages sent to it to the specified
# file, one per line. Returns non-zero if plymouthd is running already.
fake_plymouth_start() {
    FAKE_PLYMOUTH_LOG="${1:?}"
    python3 -c '
import socket, sys
log = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind("\0/org/freedesktop/plymouthd")
except OSError:
    sys.exit(77)
s.listen(16)
open(log + ".ready", "w").close()
while True:
    c, _ = s.accept()
    data = b""
    while b := c.recv(4096):
        data += b
    c.close()
    # Messages are sent as "M\x02", the size of the text including its NUL byte, the text, followed by a
    # request to pause or resume the spinner
    with open(log, "a") as f:
        i = 0
        while data[i:i+2] == b"M\x02":
            n = data[i+2]
            f.write(data[i+3:i+2+n].decode() + "\n")
            i += 3 + n + 2
' "$FAKE_PLYMOUTH_LOG" &
    FAKE_PLYMOUTH_PID=$!
    timeout 10 bash -c "until [[ -e '$FAKE_PLYMOUTH_LOG.ready' ]] || ! kill -0 $FAKE_PLYMOUTH_PID 2>/dev/null; do sleep .1; done" || :
    if [[ ! -e "$FAKE_PLYMOUTH_LOG.ready" ]]; then
        echo "Cannot listen on Plymouth's socket (plymouthd running?), not checking Plymouth messages."
        FAKE_PLYMOUTH_PID=""
        return 1
    fi
}

# The messages are sent asynchronously, i.e. not necessarily before READY=1, and the fake Plymouth only
# writes them once the connection is closed, hence wait for the expected line to show up.
fake_plymouth_wait() {
    local regex="${1:?}"

    if ! timeout 30 bash -c "until grep -E \"\$1\" \"\$2\" >/dev/null 2>&1; do sleep .1; done" _ "$regex" "$FAKE_PLYMOUTH_LOG"; then
        cat "$FAKE_PLYMOUTH_LOG" || :
        return 1
    fi

    cat "$FAKE_PLYMOUTH_LOG"
}

fake_plymouth_stop() {
    if [[ -n "${FAKE_PLYMOUTH_PID:-}" ]]; then
        kill "$FAKE_PLYMOUTH_PID"
        wait "$FAKE_PLYMOUTH_PID" || :
        FAKE_PLYMOUTH_PID=""
    fi
}

nvme_tls_cleanup() {
    set +e

    fake_plymouth_stop
    nvme disconnect-all
    systemctl stop teststoragetm-tls.service
    systemctl reset-failed teststoragetm-tls.service
    if [[ -n "${NVME_TLS_KEYRING:-}" ]]; then
        keyctl unlink "$NVME_TLS_KEYRING" @s
    fi
    rm -rf "${NVME_TLS_DIR:?}"
}

# Converts a PIN into the TLS key nvme-cli's "--tls-key=pin:…" (nvme-cli >= 3.3) uses internally, i.e. a
# configured PSK in the NVMe TLS PSK interchange format, which older nvme-cli versions accept too
nvme_tls_key_from_pin() {
    python3 -c '
import base64, hashlib, sys, zlib
k = hashlib.sha256(sys.argv[1].encode() + b"\0\0\0\0").digest()
print("NVMeTLSkey-1:01:" + base64.b64encode(k + zlib.crc32(k).to_bytes(4, "little")).decode() + ":")
' "$1"
}

# Lets nvme-cli derive the TLS PSK from the configured PSK in interchange format, and returns its identity.
# Without --insert nvme-cli only prints the identity, which also works with nvme-cli 3.x, where
# "check-tls-key" became an alias of "keys check-tls-psk", which doesn't know --insert anymore.
nvme_cli_tls_identity() {
    nvme check-tls-key --keyring=test84 --hostnqn="$2" --subsysnqn="$3" --keydata="$1" --identity=1 | grep '^NVMe1R01 '
}

testcase_nvme_tls() {
    local verbose log pin hostnqn port subnqn nvme_uuid nvme_device key

    if nvme_cli_is_broken; then
        skip_testcase "nvme-cli is broken"
    fi
    # tlshd is not built with sanitizers, but ends up loading libraries of ours that are, and hence aborts
    # with "ASan runtime does not come first in initial library list" in every handshake it forks off
    if [[ -v ASAN_OPTIONS ]]; then
        skip_testcase "tlshd does not work with sanitizers enabled"
    fi
    if ! command -v tlshd >/dev/null && [[ ! -x /usr/sbin/tlshd ]]; then
        skip_testcase "tlshd (ktls-utils) is not available"
    fi
    # The help texts differ between versions, hence go by the version: TLS keys in the PSK interchange
    # format and keyrings by name are supported since nvme-cli 2.11, but only nvme-cli 2.16 (i.e. libnvme
    # 1.16) derives the PSKs as RFC 8446 says. Older versions build the HkdfLabel differently (what is
    # available as --compat since), and hence cannot talk to us. "pin:" keys are supported since 3.3.
    local nvme_version
    nvme_version="$(nvme version | sed -nE 's/^nvme version ([0-9]+\.[0-9]+).*/\1/p')"
    echo "nvme-cli version: ${nvme_version:-unknown}"
    if [[ -z "$nvme_version" ]] || ! printf '2.16\n%s\n' "$nvme_version" | sort -V -C; then
        skip_testcase "nvme-cli lacks RFC 8446 compliant TLS support"
    fi

    verbose="$(nvme_verbose)"

    NVME_TLS_DIR="$(mktemp -d /var/tmp/test-84-tls.XXXXXXXXXX)"
    NVME_TLS_KEYRING=""
    trap nvme_tls_cleanup EXIT

    modprobe -v nvmet-tcp
    modprobe -v nvme-tcp
    systemctl start sys-kernel-config.mount
    systemctl start tlshd.service

    if ! grep -E '^[0-9a-f]+ .* keyring +\.nvme: ' /proc/keys >/dev/null; then
        skip_testcase "Kernel lacks the .nvme keyring, i.e. TLS support for NVMe"
    fi

    dd if=/dev/urandom of="$NVME_TLS_DIR/storagetm.test" bs=1024 count=10240

    local plymouth=0
    if fake_plymouth_start "$NVME_TLS_DIR/plymouth"; then
        plymouth=1
    fi

    nvme_uuid="$(cat /proc/sys/kernel/random/uuid)"
    systemd-run -u teststoragetm-tls.service -p Type=notify -p "Environment=SYSTEMD_NVME_UUID=${nvme_uuid:?}" \
                /usr/lib/systemd/systemd-storagetm --nvme=yes --http=yes --http-port=18444 --nqn=quuxtls "$NVME_TLS_DIR/storagetm.test"
    nvme_device="/dev/disk/by-id/nvme-uuid.${nvme_uuid:?}"
    subnqn="quuxtls.storagetm.test"

    # The PIN, the host NQN and the port are shown on screen, as are the nvme-cli command lines (see
    # testcase_http for why we match by PID)
    journalctl --sync
    log="$NVME_TLS_DIR/storagetm.log"
    journalctl -b _PID="$(systemctl show -P MainPID teststoragetm-tls.service)" -o cat >"$log"
    # The .nvme keyring exists if the kernel supports TLS for the NVMe host side, which does not imply
    # support for the target side, in which case NVMe-TCP is turned off (but HTTPS still works)
    if grep -F "TLS support for NVMe-TCP not available" "$log" >/dev/null; then
        systemctl stop teststoragetm-tls.service
        skip_testcase "Kernel lacks TLS support for NVMe target mode"
    fi
    pin="$(sed -n -E 's/^.*PIN: ([A-Z2-7]+), host NQN: .*$/\1/p' "$log" | head -n1)"
    hostnqn="$(sed -n -E 's/^.*PIN: [A-Z2-7]+, host NQN: (.*)$/\1/p' "$log" | head -n1)"
    port="$(sed -n -E 's/^.*Listening on ipv4 \(port ([0-9]+), TLS with PIN\).*$/\1/p' "$log" | head -n1)"
    [[ "$pin" =~ ^[A-Z2-7]{8}$ ]]
    [[ "$hostnqn" == nqn.2014-08.org.nvmexpress:uuid:* ]]
    [[ -n "$port" ]]
    grep "nvme connect -t tcp -n $subnqn -a $TEST_ADDRESS -s $port --tls --tls-key=pin:$pin --hostnqn=$hostnqn" "$log" >/dev/null
    grep "nvme connect-all -t tcp -a $TEST_ADDRESS -s $port --tls --tls-key=pin:$pin --hostnqn=$hostnqn" "$log" >/dev/null

    # Plymouth shows how to connect via both NVMe-TCP and HTTPS, for the same IPv4 address
    if [[ "$plymouth" -ne 0 ]]; then
        fake_plymouth_wait "^nvme connect-all -t tcp -a ([0-9.]+) -s $port --tls --tls-key=pin:$pin --hostnqn=$hostnqn \| https://\1:18444/\$"
    fi

    # The index page shows the same command lines, for the address it was reached on
    curl --fail -sS -k "https://$TEST_ADDRESS:18444/" | python3 -c 'import html, sys; print(html.unescape(sys.stdin.read()))' >"$NVME_TLS_DIR/index.html"
    # … but never the PIN, only a placeholder for it
    (! grep -F "$pin" "$NVME_TLS_DIR/index.html" >/dev/null)
    # The file carries no GPT partition table, hence the GPT columns are hidden
    grep -F "<th class=\"num\">Partition</th></tr>" "$NVME_TLS_DIR/index.html" >/dev/null
    grep ">storagetm.test</a></td>.*<td>disk</td><td class=\"num\">-</td></tr>" "$NVME_TLS_DIR/index.html" >/dev/null
    (! grep -F "<th>Label</th>" "$NVME_TLS_DIR/index.html" >/dev/null)
    grep -F "Replace <code><PIN></code> by the PIN shown on the console" "$NVME_TLS_DIR/index.html" >/dev/null
    grep -F "NVMe host NQN: <code>$hostnqn</code>" "$NVME_TLS_DIR/index.html" >/dev/null
    grep -F "<pre>nvme connect -t tcp -n $subnqn -a $TEST_ADDRESS -s $port --tls --tls-key=pin:<PIN> --hostnqn=$hostnqn</pre>" "$NVME_TLS_DIR/index.html" >/dev/null
    grep -F "<pre>nvme connect-all -t tcp -a $TEST_ADDRESS -s $port --tls --tls-key=pin:<PIN> --hostnqn=$hostnqn</pre>" "$NVME_TLS_DIR/index.html" >/dev/null
    # The public key pin is not served either, as it authenticates the very connection the page is served over
    grep -F "<pre>curl -k --pinnedpubkey \"<KEY-PIN>\" " "$NVME_TLS_DIR/index.html" >/dev/null
    (! grep -F "sha256//" "$NVME_TLS_DIR/index.html" >/dev/null)

    # TLS is required on the port, and the PSKs for the subsystem and the discovery subsystem are in the
    # .nvme keyring
    grep "^tls1.3" "/sys/kernel/config/nvmet/ports/$port/addr_tsas" >/dev/null
    grep "^required" "/sys/kernel/config/nvmet/ports/$port/addr_treq" >/dev/null
    grep -F " psk       NVMe1R01 $hostnqn $subnqn " /proc/keys >/dev/null
    grep -F " psk       NVMe1R01 $hostnqn nqn.2014-08.org.nvmexpress.discovery " /proc/keys >/dev/null

    # The client derives its own PSK from the same configured key, which we keep in a keyring of its own, so
    # that it doesn't replace the target's PSK (which has the same identity) in the .nvme keyring. tlshd does
    # not possess the keyring, but has to be able to link it, and to search it for the key.
    NVME_TLS_KEYRING="$(keyctl newring test84 @s)"
    keyctl setperm "$NVME_TLS_KEYRING" 0x3f3f0000

    # Client and target share the kernel keyrings and tlshd here, hence the target also finds the PSKs the
    # client derived, and a handshake with a wrong PIN would succeed too. Hence check the derivation by
    # comparing identities instead: they carry a digest keyed with the retained PSK, from which the TLS PSK
    # is derived, i.e. are only the same if the PSKs are.
    local storagetm_identity good_identity wrong_identity wrong_pin
    storagetm_identity="$(sed -n -E "s/^.* psk +(NVMe1R01 $hostnqn $subnqn [^ ]+): [0-9]+\$/\1/p" /proc/keys)"
    [[ -n "$storagetm_identity" ]]
    if [[ "${pin: -1}" == A ]]; then
        wrong_pin="${pin:0:7}B"
    else
        wrong_pin="${pin:0:7}A"
    fi
    good_identity="$(nvme_cli_tls_identity "$(nvme_tls_key_from_pin "$pin")" "$hostnqn" "$subnqn")"
    wrong_identity="$(nvme_cli_tls_identity "$(nvme_tls_key_from_pin "$wrong_pin")" "$hostnqn" "$subnqn")"
    assert_eq "$good_identity" "$storagetm_identity"
    assert_neq "$wrong_identity" "$storagetm_identity"

    if printf '3.3\n%s\n' "$nvme_version" | sort -V -C; then
        # Exactly what we tell users to do
        key="pin:$pin"
    else
        # Older nvme-cli derives the PSKs the same way from the configured PSK in interchange format
        key="$(nvme_tls_key_from_pin "$pin")"
    fi

    # Without TLS we get nowhere
    (! nvme connect "${verbose}" -t tcp -a 127.0.0.1 -s "$port" -n "$subnqn" --hostnqn="$hostnqn")
    test ! -e "$nvme_device"

    nvme connect "${verbose}" -t tcp -a 127.0.0.1 -s "$port" -n "$subnqn" --hostnqn="$hostnqn" --tls --tls-key="$key" --keyring=test84
    udevadm wait --settle --timeout=30 "$nvme_device"
    dd if="$nvme_device" bs=1024 | cmp "$NVME_TLS_DIR/storagetm.test" -
    nvme disconnect-all

    # The PSKs are removed when we exit. The client's copies carry the same identities, hence drop them first.
    keyctl clear "$NVME_TLS_KEYRING"
    systemctl stop teststoragetm-tls.service
    (! grep -F " psk       NVMe1R01 $hostnqn $subnqn " /proc/keys >/dev/null)
    (! grep -F " psk       NVMe1R01 $hostnqn nqn.2014-08.org.nvmexpress.discovery " /proc/keys >/dev/null)
}

http_cleanup() {
    set +e

    fake_plymouth_stop

    # Separately, as systemctl refuses to stop anything if one of the units is not loaded. The service
    # holds a lock on the loop device, which systemd-dissect --detach would wait for.
    systemctl stop teststoragetm-https.service
    systemctl stop teststoragetm-http.service
    systemctl stop teststoragetm-cmdline.service
    systemctl reset-failed teststoragetm-https.service
    systemctl reset-failed teststoragetm-http.service
    systemctl reset-failed teststoragetm-cmdline.service
    if [[ -n "${HTTP_LOOP:-}" ]]; then
        systemd-dissect --detach "$HTTP_LOOP"
    fi
    rm -rf "${HTTP_DIR:?}"
}

testcase_http() {
    local loop_name diskseq pin url curl_pinned curl_auth log access_pin disk_uuid part_uuid i

    HTTP_DIR="$(mktemp -d /var/tmp/test-84-http.XXXXXXXXXX)"
    HTTP_LOOP=""
    # Test cases run in a subshell of their own, hence clean up on exit, which also covers failures
    trap http_cleanup EXIT

    # Build a DDI with two partitions, and attach it to a loopback block device, so that the partitions
    # show up as block devices of their own
    mkdir -p "$HTTP_DIR/definitions" "$HTTP_DIR/root/etc"
    echo "Hello from the root partition" >"$HTTP_DIR/root/etc/test-84"
    dd if=/dev/urandom of="$HTTP_DIR/blob" bs=1M count=3 status=none

    cat >"$HTTP_DIR/definitions/10-root.conf" <<EOF
[Partition]
Type=root
Format=ext4
CopyFiles=$HTTP_DIR/root:/
SizeMinBytes=32M
ReadOnly=yes
EOF
    cat >"$HTTP_DIR/definitions/20-data.conf" <<EOF
[Partition]
Type=linux-generic
Label=test84data
CopyBlocks=$HTTP_DIR/blob
EOF

    systemd-repart --empty=create \
                   --size=auto \
                   --dry-run=no \
                   --seed=random \
                   --definitions="$HTTP_DIR/definitions" \
                   "$HTTP_DIR/ddi.raw"

    HTTP_LOOP="$(systemd-dissect --attach "$HTTP_DIR/ddi.raw")"
    udevadm wait --settle --timeout=30 "${HTTP_LOOP}p1" "${HTTP_LOOP}p2"
    loop_name="${HTTP_LOOP#/dev/}"
    diskseq="$(<"/sys/block/$loop_name/diskseq")"

    # Expose it via HTTPS only, i.e. without NVMe-TCP, with an ephemeral self-signed certificate, and with
    # a PIN passed via credential (instead of a generated one) for HTTP basic authentication
    access_pin="test84secret"
    local plymouth=0
    if fake_plymouth_start "$HTTP_DIR/plymouth"; then
        plymouth=1
    fi
    systemd-run -u teststoragetm-https.service -p Type=notify -p SetCredential="storagetm.pin:$access_pin" \
                /usr/lib/systemd/systemd-storagetm --nvme=no --http=yes --http-port=18443 "$HTTP_LOOP"

    # The public key pin, the PIN and the curl command lines are shown on screen. Match by PID rather than
    # unit: on kernels without CLONE_INTO_CGROUP the messages might be attributed to init.scope, as the
    # process is only moved into the unit's cgroup after it is forked off.
    journalctl --sync
    log="$HTTP_DIR/storagetm.log"
    journalctl -b _PID="$(systemctl show -P MainPID teststoragetm-https.service)" -o cat >"$log"
    pin="$(grep -m1 -o 'sha256//[A-Za-z0-9+/=]*' "$log")"
    grep "User name: storagetm, PIN: $access_pin" "$log" >/dev/null
    grep "curl -k --pinnedpubkey $pin -u storagetm:$access_pin -o $loop_name " "$log" >/dev/null
    grep "/by-diskseq/$diskseq" "$log" >/dev/null

    # Plymouth shows the URL, and the PIN, as it is not shown as part of an NVMe-TCP command line
    if [[ "$plymouth" -ne 0 ]]; then
        fake_plymouth_wait "^https://[0-9.]+:18443/ \(PIN: $access_pin\)\$"
        fake_plymouth_stop
    fi

    url="https://127.0.0.1:18443"
    curl_pinned=(curl --fail -sS -k --pinnedpubkey "$pin")
    curl_auth=("${curl_pinned[@]}" -u "storagetm:$access_pin")

    # Without the pin the self-signed certificate does not validate, and a wrong pin must not work either
    (! curl --fail -sS -o /dev/null "$url/")
    (! curl --fail -sS -k --pinnedpubkey 'sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' -o /dev/null "$url/")
    # Plain HTTP is not served
    (! curl --fail -sS -o /dev/null "http://127.0.0.1:18443/")

    # The index lists the whole device and the partitions
    "${curl_pinned[@]}" "$url/" >"$HTTP_DIR/index.html"
    # The entries are shown by name, but linked via the disk sequence number
    grep "href=\"by-diskseq/$diskseq\">$loop_name</a>" "$HTTP_DIR/index.html" >/dev/null
    grep "href=\"by-diskseq/$diskseq-part1\">${loop_name}p1</a>" "$HTTP_DIR/index.html" >/dev/null
    grep "href=\"by-diskseq/$diskseq-part2\">${loop_name}p2</a>" "$HTTP_DIR/index.html" >/dev/null
    (! grep "href=\"by-name/" "$HTTP_DIR/index.html" >/dev/null)
    grep "href=\"Uapi16Manifest\"" "$HTTP_DIR/index.html" >/dev/null
    # The UUID column shows the disk UUID for the whole device and the partition UUIDs for the partitions,
    # fields that do not apply are shown as "-"
    disk_uuid="$(udevadm info --query=property --property=ID_PART_TABLE_UUID --value "$HTTP_LOOP")"
    part_uuid="$(udevadm info --query=property --property=ID_PART_ENTRY_UUID --value "${HTTP_LOOP}p2")"
    [[ -n "$disk_uuid" && -n "$part_uuid" ]]
    grep "href=\"by-diskseq/$diskseq\">$loop_name</a>.*<td>GPT disk</td><td class=\"num\">-</td><td>-</td><td><code>$disk_uuid</code></td></tr>" "$HTTP_DIR/index.html" >/dev/null
    grep "href=\"by-diskseq/$diskseq-part2\">${loop_name}p2</a>.*<td class=\"num\">2</td><td>test84data</td><td><code>$part_uuid</code></td></tr>" "$HTTP_DIR/index.html" >/dev/null
    # … and how to acquire the whole device, for the address the page was requested via, but with
    # placeholders instead of the PIN and the public key pin
    grep -F "<pre>curl -k --pinnedpubkey &quot;&lt;KEY-PIN&gt;&quot; -u &quot;storagetm:&lt;PIN&gt;&quot; -o $loop_name $url/by-diskseq/$diskseq</pre>" "$HTTP_DIR/index.html" >/dev/null
    (! grep -F "$access_pin" "$HTTP_DIR/index.html" >/dev/null)
    (! grep -F "$pin" "$HTTP_DIR/index.html" >/dev/null)
    # NVMe-TCP is off, hence the index doesn't show how to connect via it
    (! grep -F "NVMe-TCP" "$HTTP_DIR/index.html" >/dev/null)
    (! grep -F "nvme connect" "$HTTP_DIR/index.html" >/dev/null)

    # The devices require the PIN, the index and the manifest do not
    test "$(curl -sS -k --pinnedpubkey "$pin" -o /dev/null -w '%{http_code}' "$url/by-name/$loop_name")" = 401
    test "$(curl -sS -k --pinnedpubkey "$pin" -u storagetm:wrong -o /dev/null -w '%{http_code}' "$url/by-name/$loop_name")" = 401
    test "$(curl -sS -k --pinnedpubkey "$pin" -u "storagetm:${access_pin}x" -o /dev/null -w '%{http_code}' "$url/by-diskseq/$diskseq")" = 401
    curl -sS -k --pinnedpubkey "$pin" -D - -o /dev/null "$url/by-name/$loop_name" | grep -i '^www-authenticate: Basic realm="systemd-storagetm"' >/dev/null
    "${curl_pinned[@]}" -o /dev/null "$url/index.html"
    "${curl_pinned[@]}" -o /dev/null "$url/Uapi16Manifest"
    # The user name is not checked, only the PIN
    "${curl_pinned[@]}" -u "whoever:$access_pin" -o /dev/null "$url/by-name/${loop_name}p1"

    # Media types and sector size
    "${curl_auth[@]}" -I "$url/by-name/$loop_name" >"$HTTP_DIR/headers"
    grep -i "^content-type: application/vnd.efi.img" "$HTTP_DIR/headers" >/dev/null
    grep -i "^x-sector-size: $(blockdev --getss "$HTTP_LOOP")" "$HTTP_DIR/headers" >/dev/null
    grep -i "^accept-ranges: bytes" "$HTTP_DIR/headers" >/dev/null
    "${curl_auth[@]}" -I "$url/by-name/${loop_name}p2" >"$HTTP_DIR/headers"
    grep -i "^content-type: application/x-raw-disk-image" "$HTTP_DIR/headers" >/dev/null
    "${curl_pinned[@]}" -I "$url/Uapi16Manifest" >"$HTTP_DIR/headers"
    grep -i "^content-type: application/vnd.uapi.16.manifest" "$HTTP_DIR/headers" >/dev/null

    # Full downloads, both by name and by disk sequence number
    "${curl_auth[@]}" -o "$HTTP_DIR/whole" "$url/by-name/$loop_name"
    cmp "$HTTP_DIR/whole" "$HTTP_LOOP"
    "${curl_auth[@]}" -o "$HTTP_DIR/part2" "$url/by-diskseq/$diskseq-part2"
    cmp "$HTTP_DIR/part2" "${HTTP_LOOP}p2"
    cmp <(head -c 3145728 "$HTTP_DIR/part2") "$HTTP_DIR/blob"

    # Range requests
    test "$("${curl_auth[@]}" -r 1000-2999 -o "$HTTP_DIR/range" -w '%{http_code}' "$url/by-name/${loop_name}p2")" = 206
    cmp "$HTTP_DIR/range" <(dd if="${HTTP_LOOP}p2" bs=1000 skip=1 count=2 status=none)
    test "$(curl -sS -k --pinnedpubkey "$pin" -u "storagetm:$access_pin" -r 999999999999- -o /dev/null -w '%{http_code}' "$url/by-name/${loop_name}p2")" = 416

    # Unknown files, old disk sequence numbers and write methods are refused
    (! "${curl_auth[@]}" -o /dev/null "$url/by-name/nonexistent")
    (! "${curl_auth[@]}" -o /dev/null "$url/by-diskseq/$((diskseq + 1000))")
    test "$(curl -sS -k --pinnedpubkey "$pin" -X PUT -o /dev/null -w '%{http_code}' "$url/by-name/$loop_name")" = 405

    # The manifest references the whole device by disk sequence number, and the partitions as cut-outs of it
    "${curl_pinned[@]}" "$url/Uapi16Manifest" >"$HTTP_DIR/Uapi16Manifest"
    grep "\"by-diskseq/$diskseq\"" "$HTTP_DIR/Uapi16Manifest" >/dev/null
    (! grep "by-diskseq/$diskseq-part" "$HTTP_DIR/Uapi16Manifest" >/dev/null)
    # All partitions are GPT partitions, hence their flags are listed, and the read-only flag of the root
    # partition shows up as "readOnly" (the generic data partition type has no such flag). The whole
    # device is writable, which is also declared correctly by the absence of "readOnly", as is the absence
    # of partition flags on it.
    jq --seq -s -e '.[0].features | index("gpt-flags") and index("read-only")' "$HTTP_DIR/Uapi16Manifest" >/dev/null
    jq --seq -s -e --arg n "${loop_name}p1" '.[] | select(.name == $n) | .readOnly == true and (.gptFlags | type) == "number"' "$HTTP_DIR/Uapi16Manifest" >/dev/null
    jq --seq -s -e --arg n "${loop_name}p2" '.[] | select(.name == $n) | has("readOnly") | not' "$HTTP_DIR/Uapi16Manifest" >/dev/null
    jq --seq -s -e --arg n "$loop_name" '.[] | select(.name == $n) | (has("readOnly") or has("gptFlags")) | not' "$HTTP_DIR/Uapi16Manifest" >/dev/null

    # Replicate everything via systemd-manifest acquire, which needs the pin, as the certificate is
    # self-signed, and the PIN, which is passed as part of the URL
    (! systemd-manifest acquire --verify-signature=no "https://storagetm:$access_pin@127.0.0.1:18443/Uapi16Manifest" "$HTTP_DIR/nopin")
    test ! -e "$HTTP_DIR/nopin"
    (! SYSTEMD_PULL_PINNED_PUBLIC_KEY="$pin" systemd-manifest acquire --verify-signature=no "$url/Uapi16Manifest" "$HTTP_DIR/noauth")
    test ! -e "$HTTP_DIR/noauth/$loop_name"
    # A pin of a different public key is refused (this is the SHA256 digest of all zeroes)
    (! SYSTEMD_PULL_PINNED_PUBLIC_KEY="sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
       systemd-manifest acquire --verify-signature=no "https://storagetm:$access_pin@127.0.0.1:18443/Uapi16Manifest" "$HTTP_DIR/wrongpin")
    test ! -e "$HTTP_DIR/wrongpin/$loop_name"
    SYSTEMD_PULL_PINNED_PUBLIC_KEY="$pin" systemd-manifest acquire --verify-signature=no --field=+read-only "https://storagetm:$access_pin@127.0.0.1:18443/Uapi16Manifest" "$HTTP_DIR/replica"
    cmp "$HTTP_DIR/replica/$loop_name" "$HTTP_LOOP"
    cmp "$HTTP_DIR/replica/${loop_name}p1" "${HTTP_LOOP}p1"
    cmp "$HTTP_DIR/replica/${loop_name}p2" "${HTTP_LOOP}p2"
    # The read-only state is applied to the replicas (as requested via --field=), by dropping the write bits
    test "$(( 0$(stat -c %a "$HTTP_DIR/replica/${loop_name}p1") & 0222 ))" -eq 0
    test "$(( 0$(stat -c %a "$HTTP_DIR/replica/${loop_name}p2") & 0222 ))" -ne 0

    # The replicated whole disk image is a working DDI again
    systemd-dissect --copy-from "$HTTP_DIR/replica/$loop_name" /etc/test-84 "$HTTP_DIR/test-84"
    grep "Hello from the root partition" "$HTTP_DIR/test-84" >/dev/null

    # Requests with a wrong PIN are rate limited: once there were too many, any request requiring
    # authentication is refused for a while, even with the right PIN. The attempts are made by a single
    # curl invocation, i.e. without a TLS handshake each, so that they fall into one time window even on
    # slow machines. (Earlier requests with a wrong PIN might count already, hence don't insist on a
    # specific number of attempts.)
    local -a attempts=()
    for i in $(seq 1 20); do
        attempts+=(-o /dev/null "$url/by-name/$loop_name")
    done
    curl -sS -k --pinnedpubkey "$pin" -u storagetm:wrongpin1 -w '%{http_code}\n' "${attempts[@]}" >"$HTTP_DIR/ratelimit-codes"
    grep -x 401 "$HTTP_DIR/ratelimit-codes" >/dev/null
    grep -x 429 "$HTTP_DIR/ratelimit-codes" >/dev/null
    (! grep -v -x -e 401 -e 429 "$HTTP_DIR/ratelimit-codes" >/dev/null)
    test "$(curl -sS -k --pinnedpubkey "$pin" -u "storagetm:$access_pin" -o /dev/null -D "$HTTP_DIR/ratelimit-headers" -w '%{http_code}' "$url/by-name/${loop_name}p2")" = 429
    grep -i '^retry-after: [0-9]' "$HTTP_DIR/ratelimit-headers" >/dev/null
    # Requests not requiring authentication are not affected
    "${curl_pinned[@]}" -o /dev/null "$url/Uapi16Manifest"
    # … and once the window is over, the right PIN works again
    # shellcheck disable=SC2016
    timeout 30 bash -c 'until curl --fail -sS -k --pinnedpubkey "$1" -u "storagetm:$2" -o /dev/null "$3"; do sleep 1; done' \
            _ "$pin" "$access_pin" "$url/by-name/${loop_name}p2"

    systemctl stop teststoragetm-https.service

    # --http=insecure serves plain HTTP
    systemd-run -u teststoragetm-http.service -p Type=notify \
                /usr/lib/systemd/systemd-storagetm --nvme=no --http=insecure --http-port=18080 "$HTTP_LOOP"
    curl --fail -sS -o "$HTTP_DIR/part1" "http://127.0.0.1:18080/by-name/${loop_name}p1"
    cmp "$HTTP_DIR/part1" "${HTTP_LOOP}p1"
    systemd-manifest acquire --verify-signature=no "http://127.0.0.1:18080/Uapi16Manifest" "$HTTP_DIR/replica-insecure"
    cmp "$HTTP_DIR/replica-insecure/$loop_name" "$HTTP_LOOP"
    # A pinned public key cannot authenticate unencrypted HTTP servers, hence downloads are refused then
    (! SYSTEMD_PULL_PINNED_PUBLIC_KEY="$pin" systemd-manifest acquire --verify-signature=no "http://127.0.0.1:18080/Uapi16Manifest" "$HTTP_DIR/replica-insecure-pinned")
    test ! -e "$HTTP_DIR/replica-insecure-pinned/$loop_name"
    # The read-only state of whole block devices is determined on each request. The absent "gptFlags"
    # follows "readOnly", i.e. the manifest stays consistent, which acquiring from it checks.
    blockdev --setro "$HTTP_LOOP"
    curl --fail -sS -o "$HTTP_DIR/Uapi16Manifest-ro" "http://127.0.0.1:18080/Uapi16Manifest"
    jq --seq -s -e --arg n "$loop_name" '.[] | select(.name == $n) | .readOnly == true and (has("gptFlags") | not)' "$HTTP_DIR/Uapi16Manifest-ro" >/dev/null
    systemd-manifest acquire --verify-signature=no --field=size,read-only "http://127.0.0.1:18080/Uapi16Manifest" "$HTTP_DIR/replica-ro"
    test "$(( 0$(stat -c %a "$HTTP_DIR/replica-ro/$loop_name") & 0222 ))" -eq 0
    blockdev --setrw "$HTTP_LOOP"
    systemctl stop teststoragetm-http.service

    # The read-only state of exposed image files is determined from their access mode on each request. The
    # file is not partitioned, hence the partition flag features are listed too, and the absent "gptFlags"
    # follows "readOnly", i.e. the manifest is consistent, which "systemd-manifest verify" checks.
    mkdir "$HTTP_DIR/image" "$HTTP_DIR/verify"
    dd if=/dev/urandom of="$HTTP_DIR/image/test84.img" bs=1024 count=1024 status=none
    systemd-run -u teststoragetm-http.service -p Type=notify \
                /usr/lib/systemd/systemd-storagetm --nvme=no --http=insecure --http-port=18080 "$HTTP_DIR/image/test84.img"
    chmod a-w "$HTTP_DIR/image/test84.img"
    curl --fail -sS -o "$HTTP_DIR/Uapi16Manifest-img" "http://127.0.0.1:18080/Uapi16Manifest"
    jq --seq -s -e '.[0].features | index("gpt-flags") and index("read-only")' "$HTTP_DIR/Uapi16Manifest-img" >/dev/null
    jq --seq -s -e '.[] | select(.name == "test84.img") | .readOnly == true and (has("gptFlags") | not)' "$HTTP_DIR/Uapi16Manifest-img" >/dev/null
    cp "$HTTP_DIR/image/test84.img" "$HTTP_DIR/verify/"
    systemd-manifest verify --verify-signature=no --field=size,read-only "$HTTP_DIR/verify" "$HTTP_DIR/Uapi16Manifest-img"
    chmod u+w "$HTTP_DIR/image/test84.img"
    curl --fail -sS "http://127.0.0.1:18080/Uapi16Manifest" | \
        jq --seq -s -e '.[] | select(.name == "test84.img") | has("readOnly") | not' >/dev/null
    systemctl stop teststoragetm-http.service

    # A partition exposed on its own is a whole device to us, but we don't know its partition flags,
    # hence they are not listed, as their absence would claim them to be cleared
    systemd-run -u teststoragetm-http.service -p Type=notify \
                /usr/lib/systemd/systemd-storagetm --nvme=no --http=insecure --http-port=18080 "${HTTP_LOOP}p1"
    curl --fail -sS -o "$HTTP_DIR/Uapi16Manifest-part" "http://127.0.0.1:18080/Uapi16Manifest"
    jq --seq -s -e '.[0].features | index("read-only") and (index("gpt-flags") | not)' "$HTTP_DIR/Uapi16Manifest-part" >/dev/null
    jq --seq -s -e --arg n "${loop_name}p1" '.[] | select(.name == $n) | has("gptFlags") | not' "$HTTP_DIR/Uapi16Manifest-part" >/dev/null
    systemctl stop teststoragetm-http.service

    # A PIN passed via credential that is not valid is refused, as is one that is too short
    (! systemd-run --wait --pipe -p SetCredential="storagetm.pin:not valid" \
                   /usr/lib/systemd/systemd-storagetm --nvme=no --http=yes --http-port=18443 "$HTTP_LOOP")
    (! systemd-run --wait --pipe -p SetCredential="storagetm.pin:1234567" \
                   /usr/lib/systemd/systemd-storagetm --nvme=no --http=yes --http-port=18443 "$HTTP_LOOP")

    # Neither NVMe-TCP nor HTTP is refused, also if configured so on the kernel command line
    (! /usr/lib/systemd/systemd-storagetm --nvme=no --http=no "$HTTP_LOOP")
    (! SYSTEMD_PROC_CMDLINE="systemd.storagetm.nvme=no systemd.storagetm.http=no" /usr/lib/systemd/systemd-storagetm "$HTTP_LOOP")

    # The kernel command line provides the defaults, the command line overrides them
    systemd-run -u teststoragetm-cmdline.service -p Type=notify \
                --setenv=SYSTEMD_PROC_CMDLINE="systemd.storagetm.nvme=no systemd.storagetm.http=no" \
                /usr/lib/systemd/systemd-storagetm --http=insecure --http-port=18081 "$HTTP_LOOP"
    curl --fail -sS -o /dev/null "http://127.0.0.1:18081/by-name/${loop_name}p1"
    systemctl stop teststoragetm-cmdline.service
    systemd-run -u teststoragetm-cmdline.service -p Type=notify \
                --setenv=SYSTEMD_PROC_CMDLINE="systemd.storagetm.nvme=no systemd.storagetm.http=insecure" \
                /usr/lib/systemd/systemd-storagetm --http-port=18081 "$HTTP_LOOP"
    curl --fail -sS -o /dev/null "http://127.0.0.1:18081/by-name/${loop_name}p1"
    systemctl stop teststoragetm-cmdline.service
}

run_testcases

ip link del test84

touch /testok
