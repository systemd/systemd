#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Verify that D-Bus cgroup walks (RemoveSubgroupFromUnit / GetUnitProcesses / GetProcesses) are
# bounded in both breadth and depth

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

TESTUSER="testuser"
TESTUSER_UID="$(id -u "$TESTUSER")"
TESTUSER_GID="$(id -g "$TESTUSER")"
TESTUSER_UNIT="user@${TESTUSER_UID}.service"

BYSTANDER="nobody"
BYSTANDER_UID="$(id -u "$BYSTANDER")"
BYSTANDER_GID="$(id -g "$BYSTANDER")"

as_testuser() {
    setpriv --reuid="$TESTUSER_UID" --regid="$TESTUSER_GID" --clear-groups "$@"
}

as_bystander() {
    setpriv --reuid="$BYSTANDER_UID" --regid="$BYSTANDER_GID" --clear-groups "$@"
}

cleanup_cgroups() {
    local root
    for root in "$@"; do
        if [[ -d "$root" ]]; then
            find "$root" -depth -type d -exec rmdir {} +
        fi
    done
}

mk_wide_cgroups() {
    local base="$1" count="$2"
    as_testuser mkdir -p "$base"
    seq -f "${base//%/%%}/%.0f" 0 "$((count - 1))" | as_testuser xargs mkdir
}

mk_deep_cgroups() {
    local base="$1" depth="$2" path
    path="$base/$(seq -s / 0 "$((depth - 1))")"
    as_testuser mkdir -p "$path"
}

count_children() {
    find "$1" -mindepth 1 -maxdepth 1 -type d | wc -l
}

CG=""
PROBE_PID=""
PROBE_ERR=""

at_exit() {
    set +e
    if [[ -n "$PROBE_PID" ]]; then
        kill "$PROBE_PID" 2>/dev/null
        wait "$PROBE_PID" 2>/dev/null
    fi
    if [[ -n "$PROBE_ERR" ]]; then
        rm -f "$PROBE_ERR"
    fi
    if [[ -n "$CG" ]]; then
        cleanup_cgroups "$CG/ghsa-small" "$CG/ghsa-wide" "$CG/ghsa-deep"
    fi
}

trap at_exit EXIT

# Ensure the unprivileged user's service manager is running and has a delegated cgroup owned by it.
systemctl start "$TESTUSER_UNIT"
assert_eq "$(systemctl show -P Delegate "$TESTUSER_UNIT")" "yes"
CG="/sys/fs/cgroup$(systemctl show -P ControlGroup "$TESTUSER_UNIT")"
assert_eq "$(stat -c %u "$CG")" "$TESTUSER_UID"

UNIT_OBJ="$(busctl --system --json=short call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    GetUnit s "$TESTUSER_UNIT" | jq -r '.data[0]')"

# 1. Control: a small delegated subtree succeeds for both GetUnitProcesses() and RemoveSubgroupFromUnit().
mk_wide_cgroups "$CG/ghsa-small" 5
as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    GetUnitProcesses s "$TESTUSER_UNIT" >/dev/null
as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    "$UNIT_OBJ" \
    org.freedesktop.systemd1.Service \
    GetProcesses >/dev/null

# An unrelated user cannot remove another user's subgroup.
rc=0
out="$(as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    RemoveSubgroupFromUnit sst "$TESTUSER_UNIT" /ghsa-small 0 2>&1)" || rc=$?
assert_neq "$rc" 0
assert_in "Access denied" "$out"

as_testuser busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    RemoveSubgroupFromUnit sst "$TESTUSER_UNIT" /ghsa-small 0
test ! -e "$CG/ghsa-small"

# 2. Wide tree (> CGROUP_BUS_WALK_MAX = 4096): reproduce GHSA-2gwv-jgf4-f8h9.
# While oversized requests are issued, PID 1 must reject them with LimitsExceeded and stay responsive
# to unrelated bystander D-Bus and root private-socket probes.
mk_wide_cgroups "$CG/ghsa-wide" 9000
assert_eq "$(count_children "$CG/ghsa-wide")" 9000

PROBE_ERR="$(mktemp)"
(
    set +e
    while :; do
        if ! as_bystander busctl --system --timeout=5 call \
            org.freedesktop.systemd1 \
            /org/freedesktop/systemd1 \
            org.freedesktop.systemd1.Manager \
            GetUnit s dbus.service >/dev/null 2>&1; then
            echo "bystander GetUnit probe failed" >>"$PROBE_ERR"
            exit 1
        fi
        if ! timeout 5 systemctl is-active dbus.service >/dev/null 2>&1; then
            echo "root systemctl probe failed" >>"$PROBE_ERR"
            exit 1
        fi
        sleep 0.1
    done
) &
PROBE_PID=$!

# Bystander GetUnitProcesses() and Service.GetProcesses() must both fail with LimitsExceeded.
for _ in 1 2 3; do
    rc=0
    out="$(as_bystander busctl --system --timeout=10 call \
        org.freedesktop.systemd1 \
        /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager \
        GetUnitProcesses s "$TESTUSER_UNIT" 2>&1)" || rc=$?
    assert_neq "$rc" 0
    assert_in "Cgroup process enumeration exceeds the per-request limit." "$out"
done

rc=0
out="$(as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    "$UNIT_OBJ" \
    org.freedesktop.systemd1.Service \
    GetProcesses 2>&1)" || rc=$?
assert_neq "$rc" 0
assert_in "Cgroup process enumeration exceeds the per-request limit." "$out"

# Testuser RemoveSubgroupFromUnit() must stop at the 4096-subgroup budget and return LimitsExceeded,
# removing at most 4096 empty subgroups per call.
rc=0
out="$(as_testuser busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    RemoveSubgroupFromUnit sst "$TESTUSER_UNIT" /ghsa-wide 0 2>&1)" || rc=$?
assert_neq "$rc" 0
assert_in "Subgroup removal exceeds the per-request limit." "$out"
test -d "$CG/ghsa-wide"
assert_eq "$(count_children "$CG/ghsa-wide")" 4904

# Second call removes the next batch of 4096 subgroups and hits the limit again.
rc=0
out="$(as_testuser busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    RemoveSubgroupFromUnit sst "$TESTUSER_UNIT" /ghsa-wide 0 2>&1)" || rc=$?
assert_neq "$rc" 0
assert_in "Subgroup removal exceeds the per-request limit." "$out"
test -d "$CG/ghsa-wide"
assert_eq "$(count_children "$CG/ghsa-wide")" 808

# Third call is within the budget and removes the remaining subgroups and the root subgroup.
as_testuser busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    RemoveSubgroupFromUnit sst "$TESTUSER_UNIT" /ghsa-wide 0
test ! -e "$CG/ghsa-wide"

kill "$PROBE_PID"
wait "$PROBE_PID" || :
PROBE_PID=""
test ! -s "$PROBE_ERR"

# Once the oversized subtree is gone, GetUnitProcesses() succeeds again.
as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    GetUnitProcesses s "$TESTUSER_UNIT" >/dev/null

# 3. Deep tree (> CGROUP_WALK_DEPTH_MAX = 512, well below the 4096 node count limit):
# both GetUnitProcesses() and RemoveSubgroupFromUnit() must fail with LimitsExceeded.
mk_deep_cgroups "$CG/ghsa-deep" 520

rc=0
out="$(as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    GetUnitProcesses s "$TESTUSER_UNIT" 2>&1)" || rc=$?
assert_neq "$rc" 0
assert_in "Cgroup process enumeration exceeds the per-request limit." "$out"

rc=0
out="$(as_testuser busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    RemoveSubgroupFromUnit sst "$TESTUSER_UNIT" /ghsa-deep 0 2>&1)" || rc=$?
assert_neq "$rc" 0
assert_in "Subgroup removal exceeds the per-request limit." "$out"
test -d "$CG/ghsa-deep"

cleanup_cgroups "$CG/ghsa-deep"
test ! -e "$CG/ghsa-deep"

as_bystander busctl --system --timeout=10 call \
    org.freedesktop.systemd1 \
    /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager \
    GetUnitProcesses s "$TESTUSER_UNIT" >/dev/null
