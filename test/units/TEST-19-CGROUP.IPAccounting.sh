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
FDSTORE_UNIT=test19ipfdstore.service

at_exit() {
    set +e

    systemctl stop "$UNIT" "$SLICE_UNIT" "$SLICE" "$FDSTORE_UNIT"
    systemctl clean --what=fdstore "$FDSTORE_UNIT"
    rm -rf "/run/systemd/system/$UNIT" "/run/systemd/system.control/$UNIT.d" \
           "/run/systemd/system/$SLICE" "/run/systemd/system.control/$SLICE.d" \
           "/run/systemd/system/$FDSTORE_UNIT" /run/test19ipfdstore.sh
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
n="$(unit_bpf_link_count "$UNIT")"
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
assert_eq "$(unit_bpf_link_count "$UNIT")" "$n"
systemctl reload "$UNIT"
assert_gt "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"
assert_gt "$(systemctl show -P IPIngressPackets "$UNIT")" "$ingress"

# Denied traffic is dropped and not accounted
systemctl set-property --runtime "$UNIT" IPAddressDeny=127.0.0.1
assert_eq "$(unit_bpf_link_count "$UNIT")" "$n"
egress="$(systemctl show -P IPEgressPackets "$UNIT")"
(! systemctl reload "$UNIT")
assert_eq "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"

# IPAddressAllow= overrides IPAddressDeny=
systemctl set-property --runtime "$UNIT" IPAddressAllow=127.0.0.0/8
systemctl reload "$UNIT"

# "any" matches all addresses, but IPAddressAllow= still takes precedence
systemctl set-property --runtime "$UNIT" IPAddressAllow= IPAddressDeny=any
(! systemctl reload "$UNIT")
systemctl set-property --runtime "$UNIT" IPAddressAllow=127.0.0.0/8
systemctl reload "$UNIT"
systemctl set-property --runtime "$UNIT" IPAddressAllow= IPAddressAllow=any
systemctl reload "$UNIT"

# It applies per address family
systemctl set-property --runtime "$UNIT" IPAddressAllow= IPAddressDeny= IPAddressDeny=::/0
systemctl reload "$UNIT"
systemctl set-property --runtime "$UNIT" IPAddressDeny= IPAddressDeny=0.0.0.0/0
(! systemctl reload "$UNIT")
systemctl set-property --runtime "$UNIT" IPAddressAllow=127.0.0.0/8 IPAddressDeny= IPAddressDeny=127.0.0.1
systemctl reload "$UNIT"

# The firewall and the counters stay in effect across reloading and reexecuting the manager
systemctl set-property --runtime "$UNIT" IPAddressAllow=
(! systemctl reload "$UNIT")
egress="$(systemctl show -P IPEgressPackets "$UNIT")"
ingress="$(systemctl show -P IPIngressPackets "$UNIT")"
systemctl daemon-reload
assert_eq "$(unit_bpf_link_count "$UNIT")" "$n"
(! systemctl reload "$UNIT")
assert_eq "$(systemctl show -P IPEgressPackets "$UNIT")" "$egress"
assert_eq "$(systemctl show -P IPIngressPackets "$UNIT")" "$ingress"
systemctl daemon-reexec
assert_eq "$(unit_bpf_link_count "$UNIT")" "$n"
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
assert_eq "$(unit_bpf_link_count "$SLICE")" 2
systemctl set-property --runtime "$SLICE" IPAccounting=no
assert_eq "$(unit_bpf_link_count "$SLICE")" 0
assert_eq "$(unit_bpf_link_count "$SLICE_UNIT")" 2

# A socket remains subject to the firewall of the cgroup it was created in, even if that cgroup is gone. Hence
# a socket from the fdstore must still be filtered after the service was restarted, i.e. got a new cgroup.
cat >/run/test19ipfdstore.sh <<'EOF'
#!/usr/bin/env bash
set -eux

if [[ "${LISTEN_FDS:-0}" -eq 0 ]]; then
    # Connecting a UDP socket doesn't send anything yet
    exec 3<>/dev/udp/127.0.0.1/9
    systemd-notify --fd=3 --fdname=sock
fi

# The firewall refuses outgoing packets with EPERM
err="$( (LC_ALL=C; echo test >&3) 2>&1 || :)"
[[ "$err" == *"Operation not permitted"* ]]

systemd-notify --ready
exec sleep infinity
EOF
chmod +x /run/test19ipfdstore.sh

cat >"/run/systemd/system/$FDSTORE_UNIT" <<EOF
[Service]
Type=notify
NotifyAccess=all
ExecStart=/run/test19ipfdstore.sh
FileDescriptorStoreMax=1
FileDescriptorStorePreserve=yes
IPAddressDeny=127.0.0.1
EOF
systemctl daemon-reload
detached="$(cgroup_bpf_link_count 0)"
systemctl start "$FDSTORE_UNIT"
id="$(systemctl show -P ControlGroupId "$FDSTORE_UNIT")"

check_fdstore_unit() {
    assert_eq "$(systemctl show -P NFileDescriptorStore "$FDSTORE_UNIT")" 1
    assert_neq "$(systemctl show -P ControlGroupId "$FDSTORE_UNIT")" "$id"
    assert_eq "$(unit_bpf_link_count "$FDSTORE_UNIT")" 2
    # The socket keeps the first cgroup alive, hence both the ingress and the egress firewall must be kept
    assert_eq "$(cgroup_bpf_link_count "$id")" 2
}

systemctl restart "$FDSTORE_UNIT"
check_fdstore_unit

# The firewalls of the previous cgroups are kept when reloading and reexecuting the manager
systemctl daemon-reload
systemctl restart "$FDSTORE_UNIT"
check_fdstore_unit
systemctl daemon-reexec
systemctl restart "$FDSTORE_UNIT"
check_fdstore_unit

# Once the socket is gone the links are released, and don't pile up. The kernel detaches them asynchronously.
systemctl stop "$FDSTORE_UNIT"
systemctl clean --what=fdstore "$FDSTORE_UNIT"
timeout 60 bash -c ". '$(dirname "$0")/util.sh'; until [[ \$(cgroup_bpf_link_count $id) -eq 0 && \$(cgroup_bpf_link_count 0) -le $detached ]]; do sleep .5; done"
