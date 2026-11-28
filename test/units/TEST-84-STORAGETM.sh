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
        return 0
    fi

    verbose="$(nvme_verbose)"

    modprobe -v nvmet-tcp
    modprobe -v nvme-tcp

    systemctl start sys-kernel-config.mount

    dd if=/dev/urandom of=/var/tmp/storagetm.test bs=1024 count=10240

    nvme_uuid="$(cat /proc/sys/kernel/random/uuid)"
    systemd-run -u teststoragetm.service -p Type=notify -p "Environment=SYSTEMD_NVME_UUID=${nvme_uuid:?}" /usr/lib/systemd/systemd-storagetm --http=no /var/tmp/storagetm.test --nqn=quux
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
    local loop_name diskseq pin url curl_pinned curl_auth log access_pin disk_uuid part_uuid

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

    # The public key pin, the PIN and the curl command lines are shown on screen
    journalctl --sync
    log="$HTTP_DIR/storagetm.log"
    journalctl -b -u teststoragetm-https.service -o cat >"$log"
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
    SYSTEMD_PULL_PINNED_PUBLIC_KEY="$pin" systemd-manifest acquire --verify-signature=no "https://storagetm:$access_pin@127.0.0.1:18443/Uapi16Manifest" "$HTTP_DIR/replica"
    cmp "$HTTP_DIR/replica/$loop_name" "$HTTP_LOOP"
    cmp "$HTTP_DIR/replica/${loop_name}p1" "${HTTP_LOOP}p1"
    cmp "$HTTP_DIR/replica/${loop_name}p2" "${HTTP_LOOP}p2"

    # The replicated whole disk image is a working DDI again
    systemd-dissect --copy-from "$HTTP_DIR/replica/$loop_name" /etc/test-84 "$HTTP_DIR/test-84"
    grep "Hello from the root partition" "$HTTP_DIR/test-84" >/dev/null

    systemctl stop teststoragetm-https.service

    # --http=insecure serves plain HTTP
    systemd-run -u teststoragetm-http.service -p Type=notify \
                /usr/lib/systemd/systemd-storagetm --nvme=no --http=insecure --http-port=18080 "$HTTP_LOOP"
    curl --fail -sS -o "$HTTP_DIR/part1" "http://127.0.0.1:18080/by-name/${loop_name}p1"
    cmp "$HTTP_DIR/part1" "${HTTP_LOOP}p1"
    systemd-manifest acquire --verify-signature=no "http://127.0.0.1:18080/Uapi16Manifest" "$HTTP_DIR/replica-insecure"
    cmp "$HTTP_DIR/replica-insecure/$loop_name" "$HTTP_LOOP"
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
