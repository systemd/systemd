#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Test vmspawn QMP-varlink bridge and machinectl VM control verbs.
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if [[ -v ASAN_OPTIONS ]]; then
    echo "vmspawn launches QEMU which doesn't work under ASan, skipping"
    exit 77
fi

if ! command -v systemd-vmspawn >/dev/null 2>&1; then
    echo "systemd-vmspawn not found, skipping"
    exit 77
fi

if ! find_qemu_binary; then
    echo "QEMU not found, skipping"
    exit 77
fi

# --directory= needs virtiofsd (on Fedora it lives in /usr/libexec, not in PATH)
if ! command -v virtiofsd >/dev/null 2>&1 &&
   ! test -x /usr/libexec/virtiofsd &&
   ! test -x /usr/lib/virtiofsd; then
    echo "virtiofsd not found, skipping"
    exit 77
fi

# Find a kernel for direct boot
KERNEL=""
for k in /usr/lib/modules/"$(uname -r)"/vmlinuz /boot/vmlinuz-"$(uname -r)" /boot/vmlinuz; do
    if [[ -f "$k" ]]; then
        KERNEL="$k"
        break
    fi
done

if [[ -z "$KERNEL" ]]; then
    echo "No kernel found for direct VM boot, skipping"
    exit 77
fi
echo "Using kernel: $KERNEL"

MACHINE="test-vmspawn-qmp-$$"
WORKDIR="$(mktemp -d)"

at_exit() {
    set +e

    for m in "$MACHINE" "${MACHINE2:-}" "${STRESS_MACHINE:-}" "${LONG_MACHINE:-}" "${SIGTERM_MACHINE:-}"; do
        [[ -n "$m" ]] || continue
        if machinectl status "$m" &>/dev/null; then
            machinectl terminate "$m" 2>/dev/null
            timeout 10 bash -c "while machinectl status '$m' &>/dev/null; do sleep .5; done" 2>/dev/null
        fi
    done

    [[ -n "${SUBSCRIBE_ALL_PID:-}" ]] && kill "$SUBSCRIBE_ALL_PID" 2>/dev/null && wait "$SUBSCRIBE_ALL_PID" 2>/dev/null
    [[ -n "${SUBSCRIBE_FILTER_PID:-}" ]] && kill "$SUBSCRIBE_FILTER_PID" 2>/dev/null && wait "$SUBSCRIBE_FILTER_PID" 2>/dev/null
    [[ -n "${STRESS_PID:-}" ]] && kill "$STRESS_PID" 2>/dev/null && wait "$STRESS_PID" 2>/dev/null
    [[ -n "${VMSPAWN_PID:-}" ]] && kill "$VMSPAWN_PID" 2>/dev/null && wait "$VMSPAWN_PID" 2>/dev/null
    [[ -n "${VMSPAWN2_PID:-}" ]] && kill "$VMSPAWN2_PID" 2>/dev/null && wait "$VMSPAWN2_PID" 2>/dev/null
    [[ -n "${LONG_PID:-}" ]] && kill "$LONG_PID" 2>/dev/null && wait "$LONG_PID" 2>/dev/null
    [[ -n "${SIGTERM_PID:-}" ]] && kill "$SIGTERM_PID" 2>/dev/null && wait "$SIGTERM_PID" 2>/dev/null
    rm -rf "$WORKDIR"
}
trap at_exit EXIT

# Create a minimal root filesystem. The guest does not need to fully boot -- we only need QEMU running
# with QMP. A trivial init that sleeps is sufficient.
mkdir -p "$WORKDIR/root/sbin"
cat >"$WORKDIR/root/sbin/init" <<'EOF'
#!/bin/sh
exec sleep infinity
EOF
chmod +x "$WORKDIR/root/sbin/init"

# Launch vmspawn in the background with direct kernel boot and headless console.
systemd-vmspawn \
    --machine="$MACHINE" \
    --ram=256M \
    --directory="$WORKDIR/root" \
    --linux="$KERNEL" \
    --tpm=no \
    --console=headless \
    &>"$WORKDIR/vmspawn.log" &
VMSPAWN_PID=$!

wait_for_machine "$MACHINE" "$VMSPAWN_PID" "$WORKDIR/vmspawn.log"
echo "Machine '$MACHINE' registered with machined"

# Verify that controlAddress is present in Machine.List output
varlinkctl call /run/systemd/machine/io.systemd.Machine io.systemd.Machine.List "{\"name\":\"$MACHINE\"}" | grep >/dev/null controlAddress
echo "controlAddress exposed in Machine.List"

# Exercise the MachineInstance varlink interface directly via varlinkctl.
# Look up the varlink address from machined. Do this BEFORE machinectl poweroff since poweroff
# is destructive (either kills the machine via signal or sends ACPI shutdown).
VARLINK_ADDR=$(machine_control_address "$MACHINE")

# Describe should reflect a running VM
STATUS=$(varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Describe '{}')
echo "$STATUS" | jq -e '.running == true'
echo "$STATUS" | jq -e '.status == "running"'
echo "Describe returned running state"

# Pause, verify, resume via varlinkctl
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Pause '{}'
STATUS=$(varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Describe '{}')
echo "$STATUS" | jq -e '.running == false'
echo "Verified paused state via Describe"

varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Resume '{}'
STATUS=$(varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Describe '{}')
echo "$STATUS" | jq -e '.running == true'
echo "Verified resumed state via Describe"

# --- SubscribeEvents tests ---
# Subscribe to all events in the background, collect output
varlinkctl call --more --timeout=60 "$VARLINK_ADDR" io.systemd.MachineInstance.SubscribeEvents '{}' \
    >"$WORKDIR/events-all.json" 2>&1 &
SUBSCRIBE_ALL_PID=$!
sleep 0.5

# Trigger STOP + RESUME events via pause/resume
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Pause '{}'
sleep 0.2
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Resume '{}'
sleep 0.5

# Kill the subscriber and check output
{ kill "$SUBSCRIBE_ALL_PID" 2>/dev/null && wait "$SUBSCRIBE_ALL_PID" 2>/dev/null; } || :
cat "$WORKDIR/events-all.json"

# Verify initial READY event
grep >/dev/null '"READY"' "$WORKDIR/events-all.json"
echo "SubscribeEvents sent READY event"

# Verify we got both STOP and RESUME events
grep >/dev/null '"STOP"' "$WORKDIR/events-all.json"
grep >/dev/null '"RESUME"' "$WORKDIR/events-all.json"
echo "SubscribeEvents received STOP and RESUME events"

# Test filtered subscription: only STOP events
varlinkctl call --more --timeout=60 "$VARLINK_ADDR" io.systemd.MachineInstance.SubscribeEvents '{"filter":["STOP"]}' \
    >"$WORKDIR/events-filtered.json" 2>&1 &
SUBSCRIBE_FILTER_PID=$!
sleep 0.5

# Trigger both events again
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Pause '{}'
sleep 0.2
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Resume '{}'
sleep 0.5

{ kill "$SUBSCRIBE_FILTER_PID" 2>/dev/null && wait "$SUBSCRIBE_FILTER_PID" 2>/dev/null; } || :
cat "$WORKDIR/events-filtered.json"

# Should have STOP but not RESUME
grep >/dev/null '"STOP"' "$WORKDIR/events-filtered.json"
(! grep >/dev/null '"RESUME"' "$WORKDIR/events-filtered.json")
echo "Filtered subscription correctly received only STOP events"

# Test machinectl pause/resume
machinectl pause "$MACHINE"
echo "machinectl pause succeeded"

machinectl resume "$MACHINE"
echo "machinectl resume succeeded"

# Test machinectl poweroff -- sends ACPI powerdown via QMP (system_powerdown).
# The guest won't handle it (our init is just 'sleep infinity'), but the QMP command should succeed.
machinectl poweroff "$MACHINE"
echo "machinectl poweroff succeeded"

# --- Stress test: repeated start/pause/resume/terminate cycles ---
# Exercises the varlink disconnect path, QMP reconnection, and ref counting under repeated use.
# This catches use-after-free and double-close bugs that only manifest after multiple cycles.
machinectl terminate "$MACHINE" 2>/dev/null
timeout 10 bash -c "while machinectl status '$MACHINE' &>/dev/null; do sleep .5; done" 2>/dev/null
timeout 10 bash -c "while kill -0 '$VMSPAWN_PID' 2>/dev/null; do sleep .5; done" 2>/dev/null

for i in $(seq 1 5); do
    echo "Stress cycle $i/5"

    STRESS_MACHINE="test-vmspawn-stress-$i-$$"
    systemd-vmspawn \
        --machine="$STRESS_MACHINE" \
        --ram=256M \
        --directory="$WORKDIR/root" \
        --linux="$KERNEL" \
        --tpm=no \
        --console=headless \
        &>"$WORKDIR/vmspawn-stress.log" &
    STRESS_PID=$!

    wait_for_machine "$STRESS_MACHINE" "$STRESS_PID" "$WORKDIR/vmspawn-stress.log"

    STRESS_ADDR=$(machine_control_address "$STRESS_MACHINE")

    # Rapid pause/resume/describe cycles
    for _ in $(seq 1 3); do
        machinectl pause "$STRESS_MACHINE"
        varlinkctl call "$STRESS_ADDR" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == false' >/dev/null
        machinectl resume "$STRESS_MACHINE"
        varlinkctl call "$STRESS_ADDR" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == true' >/dev/null
    done

    machinectl terminate "$STRESS_MACHINE"
    timeout 10 bash -c "while machinectl status '$STRESS_MACHINE' &>/dev/null; do sleep .5; done"
    timeout 10 bash -c "while kill -0 '$STRESS_PID' 2>/dev/null; do sleep .5; done"
    echo "Stress cycle $i/5 passed"
done
echo "All stress cycles passed"

# Restart a fresh VM for the remaining tests
systemd-vmspawn \
    --machine="$MACHINE" \
    --ram=256M \
    --directory="$WORKDIR/root" \
    --linux="$KERNEL" \
    --tpm=no \
    --console=headless \
    &>"$WORKDIR/vmspawn.log" &
VMSPAWN_PID=$!

wait_for_machine "$MACHINE" "$VMSPAWN_PID" "$WORKDIR/vmspawn.log"
VARLINK_ADDR=$(machine_control_address "$MACHINE")

# --- Parallel multi-machine dispatch tests ---
# Launch a second VM to test machinectl operating on multiple machines simultaneously.
# Use a separate rootfs so each VM gets independent sidecar state (TPM, EFI NVRAM).
MACHINE2="test-vmspawn-qmp2-$$"

mkdir -p "$WORKDIR/root2/sbin"
cp "$WORKDIR/root/sbin/init" "$WORKDIR/root2/sbin/init"

systemd-vmspawn \
    --machine="$MACHINE2" \
    --ram=256M \
    --directory="$WORKDIR/root2" \
    --linux="$KERNEL" \
    --tpm=no \
    --console=headless \
    &>"$WORKDIR/vmspawn2.log" &
VMSPAWN2_PID=$!

wait_for_machine "$MACHINE2" "$VMSPAWN2_PID" "$WORKDIR/vmspawn2.log"
echo "Second machine '$MACHINE2' registered"

VARLINK_ADDR2=$(machine_control_address "$MACHINE2")

# Parallel pause: both machines at once
machinectl pause "$MACHINE" "$MACHINE2"
echo "Parallel pause of two machines succeeded"

# Verify both are paused
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == false'
varlinkctl call "$VARLINK_ADDR2" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == false'
echo "Both machines verified paused"

# Parallel resume
machinectl resume "$MACHINE" "$MACHINE2"
echo "Parallel resume of two machines succeeded"

# Verify both resumed
varlinkctl call "$VARLINK_ADDR" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == true'
varlinkctl call "$VARLINK_ADDR2" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == true'
echo "Both machines verified running"

# --- Terminate and verify cleanup ---
# Parallel terminate: both machines at once (QMP quit)
machinectl terminate "$MACHINE" "$MACHINE2"
timeout 10 bash -c "
    while machinectl status '$MACHINE' &>/dev/null || machinectl status '$MACHINE2' &>/dev/null; do
        sleep .5
    done
"
echo "Parallel terminate succeeded, both VMs gone"

# Both vmspawn processes should have exited
timeout 10 bash -c "while kill -0 '$VMSPAWN_PID' 2>/dev/null; do sleep .5; done"
timeout 10 bash -c "while kill -0 '$VMSPAWN2_PID' 2>/dev/null; do sleep .5; done"
echo "Both vmspawn processes exited"

# --- Long runtime directory ---
# vmspawn creates the virtiofsd sockets and the control socket in the runtime directory of the machine. Use
# $RUNTIME_DIRECTORY to make the path of the runtime directory longer than sun_path. Then no socket path in
# it fits into sun_path. vmspawn must start the VM anyway, and machinectl must connect to the control
# socket. vmspawn must also attach a TPM if swtpm is installed and the architecture supports a TPM.
LONG_MACHINE="test-vmspawn-long-$$"
LONG_RUNTIME_BASE="$WORKDIR/runtime-"
while (( ${#LONG_RUNTIME_BASE} + 1 + ${#LONG_MACHINE} < 150 )); do
    LONG_RUNTIME_BASE+="x"
done

# vmspawn fails with --tpm=yes if swtpm isn't installed or if QEMU can't emulate a TPM on the architecture.
if command -v swtpm >/dev/null 2>&1 && [[ "$(uname -m)" =~ ^(x86_64|aarch64|arm.*)$ ]]; then
    LONG_TPM=yes
else
    LONG_TPM=no
fi

RUNTIME_DIRECTORY="$LONG_RUNTIME_BASE" systemd-vmspawn \
    --machine="$LONG_MACHINE" \
    --ram=256M \
    --directory="$WORKDIR/root" \
    --linux="$KERNEL" \
    --tpm="$LONG_TPM" \
    --tpm-state=off \
    --console=headless \
    &>"$WORKDIR/vmspawn-long.log" &
LONG_PID=$!

wait_for_machine "$LONG_MACHINE" "$LONG_PID" "$WORKDIR/vmspawn-long.log"
echo "Machine with a long runtime directory registered"

machinectl pause "$LONG_MACHINE"
machinectl resume "$LONG_MACHINE"
echo "machinectl connected to the control socket in the long runtime directory"

machinectl terminate "$LONG_MACHINE"
timeout 10 bash -c "while machinectl status '$LONG_MACHINE' &>/dev/null; do sleep .5; done"
timeout 10 bash -c "while kill -0 '$LONG_PID' 2>/dev/null; do sleep .5; done"

# --- SIGTERM while the VM doesn't answer ---
# On SIGTERM vmspawn asks the VM to power off via ssh, and must still handle events while that hangs.
# Without vsock it can't use ssh, and kills the VM right away.
if (: <>/dev/vhost-vsock) 2>/dev/null; then
    SIGTERM_MACHINE="test-vmspawn-sigterm-$$"

    # A fake ssh that never connects.
    cat >"$WORKDIR/fake-ssh" <<'EOF'
#!/bin/sh
echo $$ >"$0.pid"
exec sleep infinity
EOF
    chmod +x "$WORKDIR/fake-ssh"

    SYSTEMD_SSH="$WORKDIR/fake-ssh" systemd-vmspawn \
        --machine="$SIGTERM_MACHINE" \
        --ram=256M \
        --directory="$WORKDIR/root" \
        --linux="$KERNEL" \
        --tpm=no \
        --vsock=yes \
        --console=headless \
        &>"$WORKDIR/vmspawn-sigterm.log" &
    SIGTERM_PID=$!

    wait_for_machine "$SIGTERM_MACHINE" "$SIGTERM_PID" "$WORKDIR/vmspawn-sigterm.log"
    SIGTERM_ADDR=$(machine_control_address "$SIGTERM_MACHINE")

    # vmspawn registers the machine before it handles SIGTERM, so wait for a first reply.
    varlinkctl call "$SIGTERM_ADDR" io.systemd.MachineInstance.Describe '{}'

    kill -TERM "$SIGTERM_PID"
    timeout 10 bash -c "until [[ -s '$WORKDIR/fake-ssh.pid' ]]; do sleep .1; done"
    timeout 30 varlinkctl call "$SIGTERM_ADDR" io.systemd.MachineInstance.Describe '{}' | jq -e '.running == true'
    echo "vmspawn still answers while ssh hangs"

    kill -TERM "$SIGTERM_PID"
    timeout 10 bash -c "until grep 'ignoring SIGTERM' '$WORKDIR/vmspawn-sigterm.log' >/dev/null; do sleep .1; done"
    echo "vmspawn ignored the second SIGTERM"

    kill "$(cat "$WORKDIR/fake-ssh.pid")"
    timeout 10 bash -c "while kill -0 '$SIGTERM_PID' 2>/dev/null; do sleep .5; done"
    echo "vmspawn killed the VM after ssh failed"
else
    echo "/dev/vhost-vsock not usable, skipping SIGTERM test"
fi

# --- QEMU startup failure ---
# With a console PTY, vmspawn must still show QEMU's own error when QEMU refuses to start.
if SYSTEMD_VMSPAWN_QEMU_EXTRA="-device does-not-exist" timeout 30 systemd-vmspawn \
    --directory="$WORKDIR/root" \
    --linux="$KERNEL" \
    --tpm=no \
    --console=read-only \
    &>"$WORKDIR/vmspawn-qemu-error.log"; then
    echo "vmspawn unexpectedly succeeded with an unknown QEMU device"
    exit 1
fi
if ! grep "'does-not-exist' is not a valid device model name" "$WORKDIR/vmspawn-qemu-error.log"; then
    echo "Full vmspawn log:"
    cat "$WORKDIR/vmspawn-qemu-error.log"
    exit 1
fi
echo "QEMU's error is shown when it fails to start"

echo "All vmspawn QMP-varlink bridge tests passed"
