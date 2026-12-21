#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test IPAccounting= and IPAddressDeny=, which are implemented by the BPF firewall program: the counters are
# kept when the program is recompiled, and realizing the cgroup again, reloading and reexecuting replaces
# the attached program instead of attaching it once more or dropping it.

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if systemd-detect-virt --container --quiet; then
    echo "Skipping $0 as we're running on container."
    exit 77
fi

if systemctl --version | grep -F -- "-BPF_FRAMEWORK" >/dev/null; then
    echo "BPF firewall not supported, skipping."
    exit 77
fi

UNIT=test19ipaccounting.service
SLICE=test19ipaccounting.slice
SLICE_UNIT=test19ipaccounting-slice.service

bpf_links() {(
    set +x
    local fd id n=0

    id="$(systemctl show -P ControlGroupId "${1:-$UNIT}")"
    # PID 1 might close any of its fds meanwhile
    for fd in /proc/1/fdinfo/*; do
        grep -qx "cgroup_id:[[:space:]]*$id" "$fd" 2>/dev/null && n=$((n + 1))
    done
    echo "$n"
)}

at_exit() {
    set +e

    systemctl stop "$UNIT" "$SLICE_UNIT" "$SLICE"
    rm -rf "/run/systemd/system/$UNIT" "/run/systemd/system.control/$UNIT.d" \
           "/run/systemd/system/$SLICE" "/run/systemd/system.control/$SLICE.d"
    systemctl daemon-reload
}

trap at_exit EXIT

cat >"/run/systemd/system/$UNIT" <<EOF
[Service]
ExecStart=sleep infinity
ExecReload=ping -c 1 -W 1 127.0.0.1
IPAccounting=yes
EOF
systemctl daemon-reload
systemctl start "$UNIT"
n="$(bpf_links)"
# With BPF_FRAMEWORK the firewall must be attached
assert_gt "$n" 0

# ExecReload= runs in the unit's cgroup, so its traffic is accounted
systemctl reload "$UNIT"
egress="$(systemctl show -P IPEgressPackets "$UNIT")"
ingress="$(systemctl show -P IPIngressPackets "$UNIT")"
assert_gt "$egress" 0
assert_gt "$ingress" 0
assert_gt "$(systemctl show -P IPEgressBytes "$UNIT")" 0
assert_gt "$(systemctl show -P IPIngressBytes "$UNIT")" 0

# Changing the access list compiles the program again, but keeps counting where we left off
systemctl set-property --runtime "$UNIT" IPAddressDeny=192.0.2.1
assert_eq "$(bpf_links)" "$n"
systemctl reload "$UNIT"
assert_gt "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"
assert_gt "$(systemctl show -P IPIngressPackets "$UNIT")" "$ingress"

# Denied traffic is dropped and not accounted
systemctl set-property --runtime "$UNIT" IPAddressDeny=127.0.0.1
assert_eq "$(bpf_links)" "$n"
egress="$(systemctl show -P IPEgressPackets "$UNIT")"
(! systemctl reload "$UNIT")
assert_eq "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"

# IPAddressAllow= overrides IPAddressDeny=
systemctl set-property --runtime "$UNIT" IPAddressAllow=127.0.0.0/8
systemctl reload "$UNIT"

# The firewall and the counters stay in effect across reloading and reexecuting the manager
systemctl set-property --runtime "$UNIT" IPAddressAllow=
(! systemctl reload "$UNIT")
egress="$(systemctl show -P IPEgressPackets "$UNIT")"
ingress="$(systemctl show -P IPIngressPackets "$UNIT")"
systemctl daemon-reload
assert_eq "$(bpf_links)" "$n"
(! systemctl reload "$UNIT")
assert_eq "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"
assert_eq "$(systemctl show -P IPIngressPackets "$UNIT")" "$ingress"
systemctl daemon-reexec
assert_eq "$(bpf_links)" "$n"
(! systemctl reload "$UNIT")
assert_eq "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"
assert_eq "$(systemctl show -P IPIngressPackets "$UNIT")" "$ingress"

# The accounting maps survived too, i.e. counting goes on where it left off
systemctl set-property --runtime "$UNIT" IPAddressAllow=127.0.0.0/8
systemctl reload "$UNIT"
assert_gt "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"
assert_gt "$(systemctl show -P IPIngressPackets "$UNIT")" "$ingress"

# Slices only account, and never filter themselves. Hence turning off IPAccounting= for a slice detaches its
# program, even though its IPAddressDeny= (which applies to its members) keeps the firewall enabled for it.
cat >"/run/systemd/system/$SLICE" <<EOF
[Slice]
IPAccounting=yes
IPAddressDeny=192.0.2.1
EOF
systemctl daemon-reload
systemd-run --unit="$SLICE_UNIT" --slice="$SLICE" sleep infinity
assert_eq "$(bpf_links "$SLICE")" 2
systemctl set-property --runtime "$SLICE" IPAccounting=no
assert_eq "$(bpf_links "$SLICE")" 0
assert_eq "$(bpf_links "$SLICE_UNIT")" 2
