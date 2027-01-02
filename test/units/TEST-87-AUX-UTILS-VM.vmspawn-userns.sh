#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Test that vmspawn runs QEMU, swtpm and virtiofsd in user namespaces.
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if ! reason="$(can_run_vmspawn)"; then
    echo "$reason, skipping"
    exit 77
fi

if ! can_do_rootless_nspawn; then
    echo "systemd-nsresourced/systemd-mountfsd not usable, skipping"
    exit 77
fi

# The guest finds the address to forward the journal to in the SMBIOS tables
if [[ "$(uname -m)" != x86_64 ]]; then
    echo "Not running on x86-64, skipping"
    exit 77
fi

for c in cpio socat swtpm swtpm_setup; do
    if ! command -v "$c" >/dev/null; then
        echo "$c not found, skipping"
        exit 77
    fi
done

if ! command -v virtiofsd >/dev/null && ! [[ -x /usr/libexec/virtiofsd || -x /usr/lib/virtiofsd ]]; then
    echo "virtiofsd not found, skipping"
    exit 77
fi

KERNEL="/usr/lib/modules/$(uname -r)/vmlinuz"
if ! [[ -f "$KERNEL" ]]; then
    echo "No kernel found for direct VM boot, skipping"
    exit 77
fi

TESTUSER_UID="$(id -u testuser)"
TESTUSER_GID="$(id -g testuser)"
WORKDIR="$(mktemp -d /var/tmp/vmspawn-userns.XXXXXX)"
UNIT="test-vmspawn-userns-$$.service"
LOG=""
VMSPAWN_PID=""
SYSTEMCTL=(systemctl)

at_exit() {
    set +e
    [[ -n "$VMSPAWN_PID" ]] && "${SYSTEMCTL[@]}" stop "$UNIT"
    loginctl disable-linger testuser
    rm -rf "$WORKDIR"
}
trap at_exit EXIT

chmod 755 "$WORKDIR"
loginctl enable-linger testuser
systemctl start "user@$TESTUSER_UID.service"

# Build a small initrd, that accesses all the resources the helper processes provide.
build_initrd() {
    local root="$WORKDIR/initrd" b f

    mkdir -p "$root"/{dev,proc,sys,tmp,rootdir,bind,modules,usr/bin,usr/lib,usr/lib64}
    ln -s usr/bin "$root/bin"
    ln -s usr/lib "$root/lib"
    ln -s usr/lib64 "$root/lib64"

    for b in base64 bash cat date grep insmod ls mount sleep socat stat touch; do
        b="$(command -v "$b")"
        cp -L "$b" "$root/usr/bin/"
        # Statically linked binaries make ldd fail
        while read -r f; do
            mkdir -p "$root/$(dirname "$f")"
            cp -L "$f" "$root/$f"
        done < <(ldd "$b" | grep -oE '/[^ ]+' | sort -u)
    done

    : >"$root/modules/list"
    for b in virtiofs vmw_vsock_virtio_transport tpm_tis tpm_crb; do
        while read -r _ f _; do
            [[ "$f" == /* ]] || continue
            [[ -f "$root/modules/${f##*/}" ]] && continue
            cp "$f" "$root/modules/"
            echo "${f##*/}" >>"$root/modules/list"
        done < <(modprobe --ignore-install --show-depends "$b")
    done

    cat >"$root/init" <<'EOF'
#!/bin/bash
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
while read -r m; do
    insmod "/modules/$m"
done </modules/list

mount -t virtiofs root /rootdir
mount -t virtiofs mnt0 /bind
echo "GUEST-ROOTDIR-OWNER=$(stat -c %u:%g /rootdir/file)="
echo "GUEST-BIND-OWNER=$(stat -c %u:%g /bind/file)="
[[ -e /bind/file1234 ]] && echo "GUEST-BIND1234-OWNER=$(stat -c %u:%g /bind/file1234)="
echo "GUEST-CONTENT=$(</rootdir/file)=$(</bind/file)="
echo hello >/rootdir/created && echo "GUEST-ROOTDIR-WRITTEN"
echo hello >/bind/created && echo "GUEST-BIND-WRITTEN"
[[ -e /sys/class/tpm/tpm0 ]] && echo "GUEST-TPM"

address="$(grep -a -o -E 'io.systemd.credential.binary:journal.forward_to_socket=[A-Za-z0-9+/=]+' /sys/firmware/dmi/tables/DMI)"
address="$(echo "${address#*=}" | base64 -d)"
echo "GUEST-JOURNAL-ADDRESS=$address="
printf '__REALTIME_TIMESTAMP=%s\n__MONOTONIC_TIMESTAMP=1000\n_BOOT_ID=0123456789abcdef0123456789abcdef\nMESSAGE=hello from the guest\n\n' "$(date +%s%6N)" |
    socat -t 5 - "VSOCK-CONNECT:2:${address##*:}" && echo "GUEST-JOURNAL-SENT"

echo "GUEST-DONE"
exec sleep infinity
EOF
    chmod +x "$root/init"

    (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet) >"$WORKDIR/initrd.cpio"
}

wait_for_log() {
    local pattern="${1:?}"
    if ! timeout 300 bash -c "until grep -a -E >/dev/null '$pattern' '$LOG'; do kill -0 $VMSPAWN_PID || exit 1; sleep .5; done"; then
        cat "$LOG"
        return 1
    fi
}

# Usage: start_vm UID DIR [ARGS…]
start_vm() {
    local uid="${1:?}" dir="${2:?}" scope=()
    shift 2

    [[ "$uid" == 0 ]] || scope=(--user --machine=testuser@.host)
    SYSTEMCTL=(systemctl "${scope[@]}")
    LOG="$dir/vmspawn.log"
    rm -f "$LOG"

    # Set KillMode=process so that the service manager doesn't clean up the helper processes for us
    "${SYSTEMCTL[@]}" reset-failed "$UNIT" 2>/dev/null || :
    systemd-run "${scope[@]}" \
        --unit="$UNIT" \
        --service-type=exec \
        --property=KillMode=process \
        --property=StandardOutput="append:$LOG" \
        --property=StandardError="append:$LOG" \
        --setenv=SYSTEMD_LOG_LEVEL=debug \
        --setenv=SYSTEMD_LOG_TARGET=console \
        systemd-vmspawn \
        --machine="test-vmspawn-userns-$uid" \
        --register=no \
        --keep-unit \
        --pass-ssh-key=no \
        --ram=512M \
        --vsock=yes \
        --directory="$dir/rootdir" \
        --bind="$dir/bind" \
        --linux="$KERNEL" \
        --initrd="$WORKDIR/initrd.cpio" \
        --tpm=yes \
        --tpm-state="$dir/tpm" \
        --forward-journal="$dir/journal" \
        --console=read-only \
        "$@" \
        rdinit=/init panic=-1
    VMSPAWN_PID="$("${SYSTEMCTL[@]}" show -P MainPID "$UNIT")"
}

wait_for_exit() {
    [[ "$VMSPAWN_PID" == 0 ]] ||
        timeout 60 bash -c "while kill -0 '$VMSPAWN_PID' 2>/dev/null; do sleep .5; done"
    VMSPAWN_PID=""
}

stop_vm() {
    kill "$VMSPAWN_PID"
    wait_for_exit
}

# Check that QEMU, swtpm and virtiofsd each run in a user namespace of their own, under a transient UID, and that
# systemd-journal-remote runs under the identity of the caller
check_processes() {
    local uid="${1:?}" pid comm puid ns
    local -A found=() namespaces=()

    for pid in $(pgrep -P "$VMSPAWN_PID"); do
        comm="$(<"/proc/$pid/comm")"
        puid="$(awk '/^Uid:/ { print $2 }' "/proc/$pid/status")"
        ns="$(readlink "/proc/$pid/ns/user")"
        found["${comm:0:7}"]=$((${found["${comm:0:7}"]:-0} + 1))

        if [[ "$comm" == systemd-journal* ]]; then
            assert_eq "$puid" "$uid"
            assert_eq "$ns" "$(readlink /proc/self/ns/user)"
            continue
        fi

        # Either in the range for dynamic users, or in the one for containers
        if ! (( (puid >= 61184 && puid <= 65519) || (puid >= 524288 && puid <= 1879048191) )); then
            echo >&2 "Process $pid ($comm) runs under UID $puid"
            return 1
        fi

        assert_neq "$ns" "$(readlink /proc/self/ns/user)"
        [[ -z "${namespaces[$ns]:-}" ]]
        namespaces[$ns]=1

        case "$comm" in
            qemu*|swtpm)
                assert_eq "$(awk '/^CapEff:/ { print $2 }' "/proc/$pid/status")" 0000000000000000
                assert_eq "$(awk '/^CapBnd:/ { print $2 }' "/proc/$pid/status")" 0000000000000000
                ;;
        esac
    done

    # QEMU, swtpm, and one virtiofsd for --directory= and one for --bind=
    assert_eq "${#namespaces[@]}" 4
    assert_eq "${found[swtpm]}" 1
    assert_eq "${found[virtiof]}" 2
    assert_eq "${found[systemd]}" 1

    # vmspawn itself remains under the identity of the caller
    assert_eq "$(awk '/^Uid:/ { print $2 }' "/proc/$VMSPAWN_PID/status")" "$uid"
    assert_eq "$(readlink "/proc/$VMSPAWN_PID/ns/user")" "$(readlink /proc/self/ns/user)"
}

check_guest() {
    local uid="${1:?}" gid="${2:?}"

    local p

    wait_for_log "GUEST-DONE"
    for p in \
        "GUEST-ROOTDIR-OWNER=0:0=" \
        "GUEST-BIND-OWNER=$uid:$gid=" \
        "GUEST-CONTENT=rootdir=bind=" \
        "GUEST-ROOTDIR-WRITTEN" \
        "GUEST-BIND-WRITTEN" \
        "GUEST-TPM" \
        "GUEST-JOURNAL-SENT"; do
        if ! grep -a "$p" "$LOG" >/dev/null; then
            echo >&2 "'$p' missing in log:"
            cat "$LOG"
            return 1
        fi
    done
}

# Everything that is stored on disk must be owned by the caller
check_ownership() {
    local uid="${1:?}" gid="${2:?}" dir="${3:?}"

    assert_eq "$(stat -c %u:%g "$dir/rootdir/created")" "$uid:$gid"
    assert_eq "$(stat -c %u:%g "$dir/bind/created")" "$uid:$gid"
    assert_eq "$(find "$dir" ! -name file1234 \( ! -uid "$uid" -o ! -gid "$gid" \) -print)" ""
    find "$dir/tpm" -type f | grep . >/dev/null
    timeout 30 bash -c "until journalctl --directory='$dir/journal' MESSAGE='hello from the guest' -o cat | grep >/dev/null hello; do sleep .5; done"
}

test_user() {
    local uid="${1:?}" gid="${2:?}" dir="$WORKDIR/user-${1:?}" children

    mkdir -p "$dir"/{rootdir,bind,tpm}
    echo rootdir >"$dir/rootdir/file"
    echo bind >"$dir/bind/file"
    chown -R "$uid:$gid" "$dir"
    chmod 700 "$dir"

    if [[ "$uid" == 0 ]]; then
        echo bind >"$dir/bind/file1234"
        chown 1234:1234 "$dir/bind/file1234"
    fi

    start_vm "$uid" "$dir" --userns=yes
    check_guest "$uid" "$gid"
    [[ "$uid" == 0 ]] && wait_for_log "GUEST-BIND1234-OWNER=1234:1234="
    check_processes "$uid"
    check_ownership "$uid" "$gid" "$dir"
    stop_vm

    # Do it a second time, to verify the existing state can be reused
    rm "$dir/rootdir/created" "$dir/bind/created"
    start_vm "$uid" "$dir" --userns=yes
    check_guest "$uid" "$gid"
    check_processes "$uid"
    check_ownership "$uid" "$gid" "$dir"

    # All helper processes must go away if vmspawn dies abnormally
    children="$(pgrep -P "$VMSPAWN_PID" | tr '\n' ' ')"
    assert_neq "$children" ""
    kill -KILL "$VMSPAWN_PID"
    wait_for_exit
    timeout 30 bash -c "for p in $children; do while kill -0 \$p 2>/dev/null; do sleep .5; done; done"

    # The state can be used without user namespaces too
    rm "$dir/rootdir/created" "$dir/bind/created"
    start_vm "$uid" "$dir" --userns=no
    check_guest "$uid" "$gid"
    assert_eq "$(awk '/^Uid:/ { print $2 }' "/proc/$(pgrep -P "$VMSPAWN_PID" -x 'qemu.*')/status")" "$uid"
    stop_vm
}

build_initrd
test_user 0 0
test_user "$TESTUSER_UID" "$TESTUSER_GID"

# A directory owned by somebody else cannot be mapped without privileges. This is fatal with --userns=yes, and
# causes a fallback with --userns=auto.
DIR="$WORKDIR/user-$TESTUSER_UID"
mkdir "$WORKDIR/foreign"
echo bind >"$WORKDIR/foreign/file"
start_vm "$TESTUSER_UID" "$DIR" --userns=yes --bind="$WORKDIR/foreign"
wait_for_exit
timeout 30 bash -c "until [[ \"\$(${SYSTEMCTL[*]} is-failed '$UNIT')\" == failed ]]; do sleep .5; done"
grep -a "Failed to set up user namespace for virtiofsd" "$LOG" >/dev/null

start_vm "$TESTUSER_UID" "$DIR" --userns=auto --bind="$WORKDIR/foreign"
wait_for_log "GUEST-DONE"
grep -a "Failed to set up user namespace for virtiofsd, continuing without" "$LOG" >/dev/null
stop_vm

# Combinations that are not supported
(! systemd-vmspawn --userns=yes --console=gui --directory="$DIR/rootdir")
(! systemd-vmspawn --userns=yes --coco=tdx --image=/dev/null)
