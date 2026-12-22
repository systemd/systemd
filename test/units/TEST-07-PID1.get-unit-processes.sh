#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

slice=test07processes.slice
fixture=$(mktemp /run/test07processes.XXXXXX)
trace=$fixture.trace
units=()
mounts=()

# shellcheck disable=SC2329
at_exit() {
    set +e
    for path in "${mounts[@]}"; do
        umount "$path"
    done
    systemctl stop "${units[@]}" "$slice"
    rm -f "$fixture" "$trace"
}
trap at_exit EXIT

# 44 processes x 3 MiB cmdline = 132 MiB, exceeding both dbus-daemon's 32 MiB default limit and
# the 128 MiB D-Bus specification maximum message size enforced by dbus-broker.
head -c 3M /dev/zero | tr '\000' x >"$fixture"
for i in {01..44}; do
    unit="test07processes-$i.service"
    systemd-run --collect --service-type=exec --slice="$slice" --unit="$unit" sleep infinity
    units+=("$unit")
    pid=$(systemctl show -P MainPID "$unit")
    ((pid > 1))
    mount --bind "$fixture" "/proc/$pid/cmdline"
    mounts+=("/proc/$pid/cmdline")
done

# Pin PID 1's unique name so a disconnect/reconnect would be caught.
owner=$(busctl --system --json=short call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
    GetNameOwner s org.freedesktop.systemd1 | jq -er '.data[0]')
object=$(busctl --system --json=short call "$owner" /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager GetUnit s "$slice" | jq -er '.data[0]')

expect_limits_exceeded() {
    if SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console busctl --system --quiet call "$@" 2>"$trace"; then
        echo "Unexpected success: $*" >&2
        return 1
    fi
    grep -F "Got message type=error sender=$owner " "$trace" |
        grep -F 'error-name=org.freedesktop.DBus.Error.LimitsExceeded ' >/dev/null || { cat "$trace" >&2; return 1; }
}

expect_limits_exceeded "$owner" /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnitProcesses s "$slice"
expect_limits_exceeded "$owner" "$object" org.freedesktop.systemd1.Slice GetProcesses

# PID 1 must still be connected under the same unique name and responsive immediately after.
busctl --system call "$owner" /org/freedesktop/systemd1 org.freedesktop.DBus.Peer Ping

printf x >"$fixture"
busctl --system --json=short call "$owner" /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager GetUnitProcesses s "$slice" |
    jq -e '.type == "a(sus)" and (.data[0] | length == 44 and all(.[2] == "x"))' >/dev/null
