#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test DevicePolicy= and DeviceAllow=, which are implemented by the BPF device control program: realizing
# the cgroup again, reloading and reexecuting replaces the attached program instead of attaching it once
# more or dropping it.

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if systemd-detect-virt --container --quiet; then
    echo "Skipping $0 as we're running on container."
    exit 77
fi

if systemctl --version | grep -F -- "-BPF_FRAMEWORK" >/dev/null; then
    echo "BPF device control not supported, skipping."
    exit 77
fi

UNIT=test19deviceallow.service

bpf_links() {(
    set +x
    local fd id n=0

    id="$(systemctl show -P ControlGroupId "$UNIT")"
    # PID 1 might close any of its fds meanwhile
    for fd in /proc/1/fdinfo/*; do
        grep -qx "cgroup_id:[[:space:]]*$id" "$fd" 2>/dev/null && n=$((n + 1))
    done
    echo "$n"
)}

at_exit() {
    set +e

    systemctl stop "$UNIT"
    rm -rf "/run/systemd/system/$UNIT" "/run/systemd/system.control/$UNIT.d"
    systemctl daemon-reload
}

trap at_exit EXIT

# ExecReload= runs in the unit's cgroup, and succeeds only if /dev/zero may be read but not written
cat >"/run/systemd/system/$UNIT" <<EOF
[Service]
ExecStart=sleep infinity
ExecReload=bash -c 'head -c 1 /dev/zero >/dev/null && ! : >/dev/zero'
DevicePolicy=strict
DeviceAllow=/dev/null rw
DeviceAllow=/dev/zero r
EOF
systemctl daemon-reload
systemctl start "$UNIT"
n="$(bpf_links)"
# With BPF_FRAMEWORK the device filter must be attached
assert_gt "$n" 0

systemctl reload "$UNIT"

# Permissions for the same device add up
systemctl set-property --runtime "$UNIT" DeviceAllow="char-mem w"
assert_eq "$(bpf_links)" "$n"
(! systemctl reload "$UNIT")

systemctl set-property --runtime "$UNIT" DeviceAllow= DeviceAllow="/dev/null rw" DeviceAllow="/dev/zero r"
assert_eq "$(bpf_links)" "$n"
systemctl reload "$UNIT"

# An empty allow list denies everything
systemctl set-property --runtime "$UNIT" DeviceAllow=
assert_eq "$(bpf_links)" "$n"
(! systemctl reload "$UNIT")
systemctl set-property --runtime "$UNIT" DeviceAllow="/dev/null rw" DeviceAllow="/dev/zero r"

# The filter stays in effect across reloading and reexecuting the manager
systemctl daemon-reload
assert_eq "$(bpf_links)" "$n"
systemctl reload "$UNIT"
systemctl daemon-reexec
assert_eq "$(bpf_links)" "$n"
systemctl reload "$UNIT"
