#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test that realizing the cgroup of a unit again replaces its SocketBindAllow=/SocketBindDeny= and
# RestrictNetworkInterfaces= programs, instead of attaching them once more.

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if systemctl --version | grep -F -- "-BPF_FRAMEWORK" >/dev/null; then
    echo "SocketBindDeny= not supported, skipping."
    exit 77
fi

UNIT=test19socketbind.service

at_exit() {
    set +e

    systemctl stop "$UNIT"
    rm -rf "/run/systemd/system/$UNIT" "/run/systemd/system.control/$UNIT.d"
    systemctl daemon-reload
}

trap at_exit EXIT

cat >"/run/systemd/system/$UNIT" <<EOF
[Service]
ExecStart=sleep infinity
ExecReload=python3 -c 'import socket; socket.socket().bind(("127.0.0.1", 1234))'
SocketBindDeny=any
RestrictNetworkInterfaces=lo
EOF
systemctl daemon-reload
systemctl start "$UNIT"
n="$(unit_bpf_link_count "$UNIT")"
if [[ "$n" -eq 0 ]]; then
    echo "SocketBindDeny= not supported, skipping."
    exit 77
fi

# ExecReload= runs in the unit's cgroup, so it's subject to SocketBindDeny=
(! systemctl reload "$UNIT")

# Changing a cgroup attribute realizes the cgroup again
systemctl set-property --runtime "$UNIT" CPUWeight=50
assert_eq "$(unit_bpf_link_count "$UNIT")" "$n"

# SocketBindAllow= doesn't realize the cgroup again by itself, CPUWeight= does. The previous program must be
# gone afterwards, as it would keep denying the bind otherwise.
systemctl set-property --runtime "$UNIT" SocketBindAllow=tcp:1234 CPUWeight=100
assert_eq "$(unit_bpf_link_count "$UNIT")" "$n"
systemctl reload "$UNIT"
