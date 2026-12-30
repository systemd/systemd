#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Notifications via AF_VSOCK: vmspawn must process the ones the guest's service manager sends, and ignore
# those from unprivileged code in the guest, and those that do not originate from the guest at all.

set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

MACHINE="vmspawn-notify-$$"
WORKDIR="$(mktemp -d)"
VMSPAWN_PID=""
IMAGE_DIR="$(vmspawn_images_dir)"

at_exit() {
    local rc=$?
    set +e
    if [[ $rc -ne 0 ]]; then
        echo "Guest console and vmspawn log are in the journal: journalctl -t $MACHINE"
    fi
    if machinectl status "$MACHINE" &>/dev/null; then
        machinectl terminate "$MACHINE" 2>/dev/null
        timeout 10 bash -c "while machinectl status '$MACHINE' &>/dev/null; do sleep .5; done" 2>/dev/null
    fi
    [[ -n "$VMSPAWN_PID" ]] && kill "$VMSPAWN_PID" 2>/dev/null && wait "$VMSPAWN_PID" 2>/dev/null
    rm -rf "$WORKDIR"
}
trap at_exit EXIT

# wait_for_log PATTERN: wait until vmspawn's log, which includes the guest console, matches PATTERN.
wait_for_log() {
    local pattern="${1:?}" deadline=$((SECONDS + 120))
    until grep -a -E "$pattern" "$WORKDIR/vmspawn.log" >/dev/null; do
        if (( SECONDS >= deadline )) || ! kill -0 "$VMSPAWN_PID" 2>/dev/null; then
            echo >&2 "vmspawn's log does not contain '$pattern'"
            return 1
        fi
        sleep .5
    done
}

# Runs in the guest: print the address of the notification socket on the console, for use below, and send a
# message there without privileges. sd_notify() cannot bind to a privileged port then. vmspawn closes the
# connection right away, hence ignore whether sending works.
cat >"$WORKDIR/notify-unprivileged.service" <<'EOF'
[Unit]
Description=Send notification to VMM without privileges

[Service]
Type=oneshot
User=nobody
ImportCredential=vmm.notify_socket
StandardOutput=journal+console
ExecStart=-bash -c 'export NOTIFY_SOCKET="$$(<"$$CREDENTIALS_DIRECTORY/vmm.notify_socket")"; echo "GUEST_NOTIFY_SOCKET=$$NOTIFY_SOCKET"; systemd-notify --no-block STATUS=bogus-unprivileged'
EOF

# The debug log shows which notifications vmspawn processed. It goes, together with the guest console, into
# the log file and into the journal under the machine name.
SYSTEMD_LOG_LEVEL=debug systemd-vmspawn \
    --machine="$MACHINE" \
    --image="$IMAGE_DIR/image.raw" \
    --linux="$IMAGE_DIR/image.vmlinuz" \
    --initrd="$IMAGE_DIR/image.initrd" \
    --ephemeral \
    --ram=1280M \
    --tpm=no \
    --vsock=yes \
    --console=read-only \
    --console-transport=serial \
    --set-credential="systemd.extra-unit.notify-unprivileged.service:$(<"$WORKDIR/notify-unprivileged.service")" \
    --set-credential="systemd.unit-dropin.multi-user.target:[Unit]
Wants=notify-unprivileged.service" \
    selinux=0 systemd.firstboot=no rw \
    &> >(tee "$WORKDIR/vmspawn.log" | systemd-cat --identifier="$MACHINE") &
VMSPAWN_PID=$!

wait_for_machine "$MACHINE" "$VMSPAWN_PID" "$WORKDIR/vmspawn.log"

# The guest's service manager is privileged, hence its messages are processed.
wait_for_log 'Received notification message with tags: .*READY=1'

wait_for_log 'Got notification connection from unprivileged VSOCK port [0-9]+, ignoring'

# Now connect from outside of the guest, via the loopback CID. We are privileged, hence sd_notify() uses a
# privileged port, and it is really the CID that gets the message refused.
wait_for_log 'GUEST_NOTIFY_SOCKET=vsock-stream:2:[0-9]+'
PORT="$(grep -a -o -E 'GUEST_NOTIFY_SOCKET=vsock-stream:2:[0-9]+' "$WORKDIR/vmspawn.log" | sed -n '1s/.*://p')"

# Binding to the loopback CID only works if the loopback transport is available. Check for that instead of
# looking for the module in /sys/module/, since it might be built into the kernel, and since we cannot load
# modules when running in a container.
modprobe vsock_loopback || :
if python3 -c 'import socket; socket.socket(socket.AF_VSOCK).bind((1, socket.VMADDR_PORT_ANY))'; then
    NOTIFY_SOCKET="vsock-stream:1:$PORT" systemd-notify --no-block STATUS=bogus-cid || :
    wait_for_log 'Got notification connection from unexpected VSOCK CID 1 \(expected [0-9]+\), ignoring'
else
    echo "vsock_loopback not available, not testing notifications from other CIDs"
fi

# None of the refused messages may have been processed.
(! grep -a 'Received notification message with tags: .*bogus' "$WORKDIR/vmspawn.log")
