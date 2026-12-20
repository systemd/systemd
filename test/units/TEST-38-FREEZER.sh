#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2317
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh

if [[ -n "${COVERAGE_BUILD_DIR:-}" ]]; then
    echo "TEST-38-FREEZER freezes when systemd is built with coverage enabled" >/skipped
    exit 77
fi

unit=TEST-38-FREEZER-sleep.service

start_test_service() {
    systemctl daemon-reload
    systemctl start "${unit}"
}

dbus_freeze() {
    local name object_path suffix

    suffix="${1##*.}"
    name="${1%".$suffix"}"
    object_path="/org/freedesktop/systemd1/unit/${name//-/_2d}_2e${suffix}"

    busctl call \
           org.freedesktop.systemd1 \
           "${object_path}" \
           org.freedesktop.systemd1.Unit \
           Freeze
}

dbus_thaw() {
    local name object_path suffix

    suffix="${1##*.}"
    name="${1%".$suffix"}"
    object_path="/org/freedesktop/systemd1/unit/${name//-/_2d}_2e${suffix}"

    busctl call \
           org.freedesktop.systemd1 \
           "${object_path}" \
           org.freedesktop.systemd1.Unit \
           Thaw
}

dbus_freeze_unit() {
    busctl call \
           org.freedesktop.systemd1 \
           /org/freedesktop/systemd1 \
           org.freedesktop.systemd1.Manager \
           FreezeUnit \
           s \
           "$1"
}

dbus_thaw_unit() {
    busctl call \
           org.freedesktop.systemd1 \
           /org/freedesktop/systemd1 \
           org.freedesktop.systemd1.Manager \
           ThawUnit \
           s \
           "$1"
}

check_freezer_state() {
    local name state expected

    name="${1:?}"
    expected="${2:?}"

    # Ignore the intermediate freezing & thawing states in case we check the unit state too quickly.
    timeout 10 bash -c "while [[ \"\$(systemctl show \"$name\" --property FreezerState --value)\" =~ (freezing|thawing) ]]; do sleep .5; done"

    state="$(systemctl show "$name" --property FreezerState --value)"
    [[ "$state" = "$expected" ]] || {
        echo "error: unexpected freezer state, expected: $expected, actual: $state" >&2
        exit 1
    }
}

check_cgroup_state() {
    # foo.unit -> /system.slice/foo.unit/
    # foo.slice/ -> /foo.slice/./
    # foo.slice/foo.unit -> /foo.slice/foo.unit/
    local slice unit
    unit="${1##*/}"
    slice="${1%"$unit"}"
    slice="${slice%/}"
    grep -q "frozen $2" /sys/fs/cgroup/"${slice:-system.slice}"/"${unit:-.}"/cgroup.events
}

testcase_dbus_api() {
    echo "Test that DBus API works:"
    echo -n "  - Freeze(): "
    dbus_freeze "${unit}"
    check_freezer_state "${unit}" "frozen"
    check_cgroup_state "$unit" 1
    echo "[ OK ]"

    echo -n "  - Thaw(): "
    dbus_thaw "${unit}"
    check_freezer_state "${unit}" "running"
    check_cgroup_state "$unit" 0
    echo "[ OK ]"

    echo -n "  - FreezeUnit(): "
    dbus_freeze_unit "${unit}"
    check_freezer_state "${unit}" "frozen"
    check_cgroup_state "$unit" 1
    echo "[ OK ]"

    echo -n "  - ThawUnit(): "
    dbus_thaw_unit "${unit}"
    check_freezer_state "${unit}" "running"
    check_cgroup_state "$unit" 0
    echo "[ OK ]"

    echo -n "  - CanFreeze: "
    [[ "$(systemctl show "${unit}" --property=CanFreeze --value)" == 'yes' ]]
    echo "[ OK ]"

    echo
}

testcase_systemctl() {
    echo "Test that systemctl freeze/thaw verbs:"

    systemctl start "$unit"

    echo -n "  - freeze: "
    systemctl freeze "$unit"
    check_freezer_state "${unit}" "frozen"
    check_cgroup_state "$unit" 1
    # Freezing already frozen unit should be NOP and return quickly
    timeout 3s systemctl freeze "$unit"
    echo "[ OK ]"

    echo -n "  - thaw: "
    systemctl thaw "$unit"
    check_freezer_state "${unit}" "running"
    check_cgroup_state "$unit" 0
    # Likewise thawing already running unit shouldn't block
    timeout 3s systemctl thaw "$unit"
    echo "[ OK ]"

    systemctl stop "$unit"

    echo
}

testcase_systemctl_show() {
    echo "Test systemctl show integration:"

    systemctl start "$unit"

    echo -n "  - FreezerState property: "
    state=$(systemctl show -p FreezerState --value "$unit")
    [ "$state" = "running" ]
    systemctl freeze "$unit"
    state=$(systemctl show -p FreezerState --value "$unit")
    [ "$state" = "frozen" ]
    systemctl thaw "$unit"
    echo "[ OK ]"

    echo -n "  - CanFreeze property: "
    state=$(systemctl show -p CanFreeze --value "$unit")
    [ "$state" = "yes" ]
    echo "[ OK ]"

    systemctl stop "$unit"
    echo
}

testcase_recursive() {
    local slice="bar.slice"
    local unit="baz.service"

    systemd-run --unit "$unit" --slice "$slice" sleep 3600 >/dev/null 2>&1

    echo "Test recursive freezing:"

    echo -n "  - freeze/thaw parent: "
    systemctl freeze "$slice"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$slice"
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "running"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 0
    echo "[ OK ]"

    echo -n "  - child freeze/thaw during frozen parent: "
    systemctl freeze "$slice"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl freeze "$unit"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$unit"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$slice"
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "running"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 0
    echo "[ OK ]"

    echo -n "  - pre-frozen child not thawed by parent: "
    systemctl freeze "$unit"
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 1
    systemctl freeze "$slice"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$slice"
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 1
    echo "[ OK ]"

    echo -n "  - pre-frozen child demoted and thawed by parent: "
    systemctl freeze "$slice"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$unit"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$slice"
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "running"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 0
    echo "[ OK ]"

    echo -n "  - child promoted and not thawed by parent: "
    systemctl freeze "$slice"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl freeze "$unit"
    check_freezer_state "$slice" "frozen"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    systemctl thaw "$slice"
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 1
    echo "[ OK ]"

    echo -n "  - can't stop a frozen unit: "
    (! systemctl -q stop "$unit" )
    echo "[ OK ]"
    systemctl thaw "$unit"

    systemctl stop "$unit"
    systemctl stop "$slice"

    echo
}

testcase_preserve_state() {
    local slice="bar.slice"
    local unit="baz.service"

    systemd-run --unit "$unit" --slice "$slice" sleep 3600 >/dev/null 2>&1

    echo "Test that freezer state is preserved when recursive freezing is initiated from outside (e.g. by manager up the tree):"

    echo -n "  - freeze from outside: "
    echo 1 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    # Give kernel some time to freeze the slice
    sleep 1

    # Our state should not be affected
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "running"

    # However actual kernel state should be frozen
    check_cgroup_state "$slice/" 1
    check_cgroup_state "$slice/$unit" 1
    echo "[ OK ]"

    echo -n "  - thaw from outside: "
    echo 0 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    sleep 1

    check_freezer_state "$unit" "running"
    check_freezer_state "$slice" "running"
    check_cgroup_state "$slice/" 0
    check_cgroup_state "$slice/$unit" 0
    echo "[ OK ]"

    echo -n "  - thaw from outside while inner service is frozen: "
    systemctl freeze "$unit"
    check_freezer_state "$unit" "frozen"
    echo 1 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    echo 0 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "frozen"
    echo "[ OK ]"

    echo -n "  - thaw of inner service while frozen from outside: "
    echo 1 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    # The service is held frozen by the slice, so the thaw can't succeed. The kernel thaws synchronously,
    # hence there is nothing to wait for either: the request must fail right away rather than hang.
    local rc=0
    timeout 10 systemctl thaw "$unit" || rc=$?
    [[ "$rc" -ne 0 && "$rc" -ne 124 ]]
    check_freezer_state "$slice" "running"
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/$unit" 1
    # As the thaw was canceled, the service must stay frozen after the slice is thawed.
    echo 0 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    check_freezer_state "$unit" "frozen"
    check_cgroup_state "$slice/$unit" 1
    echo "[ OK ]"

    systemctl thaw "$unit"
    check_freezer_state "$unit" "running"
    check_cgroup_state "$slice/$unit" 0
    systemctl stop "$unit"
    systemctl stop "$slice"

    echo
}

testcase_canceled_thaw() {
    local slice="qux.slice"
    local subslice="qux-sub.slice"
    local unit="quux.service"
    local wd_unit="quux-wd.service"
    local rc

    echo "Test that a canceled thaw restores the previous state:"

    echo -n "  - thaw of a slice frozen from outside, with children frozen by parent: "
    systemd-run --unit "$unit" --slice "$subslice" sleep 3600 >/dev/null 2>&1
    systemctl freeze "$subslice"
    check_freezer_state "$subslice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    echo 1 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    rc=0
    timeout 10 systemctl thaw "$subslice" || rc=$?
    [[ "$rc" -ne 0 && "$rc" -ne 124 ]]
    check_freezer_state "$subslice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    # Both must stay frozen after the outer slice is thawed.
    echo 0 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    check_freezer_state "$subslice" "frozen"
    check_freezer_state "$unit" "frozen-by-parent"
    check_cgroup_state "$slice/$subslice/$unit" 1
    # And thaw normally.
    systemctl thaw "$subslice"
    check_freezer_state "$subslice" "running"
    check_freezer_state "$unit" "running"
    check_cgroup_state "$slice/$subslice/$unit" 0
    echo "[ OK ]"

    echo -n "  - thaw of a running unit frozen from outside: "
    # The unit is frozen behind our back, so the thaw goes the "fixing up" path. Since the slice is frozen
    # from outside too, the thaw is canceled. We never froze the unit, so it must not end up frozen.
    echo 1 >/sys/fs/cgroup/"$slice"/"$subslice"/"$unit"/cgroup.freeze
    echo 1 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    rc=0
    timeout 10 systemctl thaw "$unit" || rc=$?
    [[ "$rc" -ne 0 && "$rc" -ne 124 ]]
    check_freezer_state "$unit" "running"
    echo 0 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    check_freezer_state "$unit" "running"
    check_cgroup_state "$slice/$subslice/$unit" 0
    systemctl stop "$unit"
    echo "[ OK ]"

    echo -n "  - watchdog of a frozen service after a canceled thaw: "
    systemd-run --unit "$wd_unit" --slice "$slice" --property WatchdogSec=4s --property Type=notify \
        bash -c 'systemd-notify --ready; while true; do systemd-notify WATCHDOG=1; sleep 1; done'
    systemctl freeze "$wd_unit"
    check_freezer_state "$wd_unit" "frozen"
    echo 1 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    rc=0
    timeout 10 systemctl thaw "$wd_unit" || rc=$?
    [[ "$rc" -ne 0 && "$rc" -ne 124 ]]
    check_freezer_state "$wd_unit" "frozen"
    echo 0 >/sys/fs/cgroup/"$slice"/cgroup.freeze
    # The service is still frozen and can't ping, but it must not be killed by the watchdog.
    sleep 6
    systemctl is-active "$wd_unit"
    check_freezer_state "$wd_unit" "frozen"
    systemctl thaw "$wd_unit"
    check_freezer_state "$wd_unit" "running"
    sleep 6
    systemctl is-active "$wd_unit"
    systemctl stop "$wd_unit"
    echo "[ OK ]"

    systemctl stop "$subslice" "$slice"

    echo
}

testcase_freeze_in_progress() {
    local unit="freeze-in-progress.service"
    local mnt fuse_fd freeze_pid state

    if [[ ! -c /dev/fuse ]]; then
        echo "/dev/fuse is not available, skipping the test case"
        return 0
    fi

    echo "Test that a freeze still in progress is not considered done:"

    # Mount a FUSE file system with no server behind it: any access to it hangs until the connection is
    # aborted. A process waiting for a FUSE request can't be frozen, so the unit stays "freezing".
    mnt="$(mktemp -d)"
    exec {fuse_fd}<>/dev/fuse
    mount -i -t fuse -o "fd=$fuse_fd,rootmode=40000,user_id=0,group_id=0" fuse-test "$mnt"

    systemd-run --unit "$unit" bash -c "stat '$mnt/foo'; exec sleep infinity" {fuse_fd}>&-
    # Wait until stat is stuck in the kernel.
    timeout 10 bash -c "until sed 's|.*|/proc/&/status|' /sys/fs/cgroup/system.slice/$unit/cgroup.procs | xargs grep -h '^State:' | grep 'disk sleep' >/dev/null; do sleep .2; done"

    # The pending FreezeUnit() reply doesn't survive daemon-reload/reexec, so don't wait for it, and
    # check FreezerState instead. Close the FUSE fd in the child, as closing it below must abort the
    # connection.
    systemctl freeze "$unit" {fuse_fd}>&- &
    freeze_pid=$!

    timeout 10 bash -c "until [[ \"\$(systemctl show '$unit' --property FreezerState --value)\" == freezing ]]; do sleep .2; done"
    sleep 1
    state="$(systemctl show "$unit" --property FreezerState --value)"
    if [[ "$state" != "freezing" ]]; then
        # The kernel managed to freeze a process waiting for FUSE, so we can't test this here.
        echo "unit is $state rather than freezing, skipping the test case"
        exec {fuse_fd}>&-
    else
        echo -n "  - daemon-reload while freezing: "
        systemctl daemon-reload
        [[ "$(systemctl show "$unit" --property FreezerState --value)" == "freezing" ]]
        check_cgroup_state "$unit" 0
        echo "[ OK ]"

        echo -n "  - daemon-reexec while freezing: "
        systemctl daemon-reexec
        [[ "$(systemctl show "$unit" --property FreezerState --value)" == "freezing" ]]
        check_cgroup_state "$unit" 0
        echo "[ OK ]"

        echo -n "  - freeze completes once the process is unblocked: "
        # Closing the last fd of the FUSE connection aborts it, the pending request fails, and the
        # process can be frozen. The unit must notice that, even though it was reexecuted meanwhile.
        exec {fuse_fd}>&-
        check_freezer_state "$unit" "frozen"
        check_cgroup_state "$unit" 1
        echo "[ OK ]"
    fi

    kill "$freeze_pid" 2>/dev/null || :
    wait "$freeze_pid" || :

    systemctl thaw "$unit"
    check_freezer_state "$unit" "running"
    systemctl stop "$unit"
    umount -l "$mnt"
    rmdir "$mnt"

    echo
}

testcase_watchdog() {
    local unit="wd.service"

    systemd-run --collect --unit "$unit" --property WatchdogSec=4s --property Type=notify \
        bash -c 'systemd-notify --ready; while true; do systemd-notify WATCHDOG=1; sleep 1; done'

    systemctl freeze "$unit"
    check_freezer_state "$unit" "frozen"
    sleep 6
    check_freezer_state "$unit" "frozen"

    systemctl thaw "$unit"
    check_freezer_state "$unit" "running"
    sleep 6
    check_freezer_state "$unit" "running"
    systemctl is-active "$unit"

    systemctl freeze "$unit"
    check_freezer_state "$unit" "frozen"
    systemctl daemon-reload
    sleep 6
    check_freezer_state "$unit" "frozen"

    systemctl thaw "$unit"
    check_freezer_state "$unit" "running"
    sleep 6
    check_freezer_state "$unit" "running"
    systemctl is-active "$unit"

    systemctl freeze "$unit"
    check_freezer_state "$unit" "frozen"
    systemctl daemon-reexec
    sleep 6
    check_freezer_state "$unit" "frozen"

    systemctl thaw "$unit"
    check_freezer_state "$unit" "running"
    sleep 6
    check_freezer_state "$unit" "running"
    systemctl is-active "$unit"

    systemctl stop "$unit"
}

if [[ -e /sys/fs/cgroup/system.slice/cgroup.freeze ]]; then
    start_test_service
    run_testcases
fi

touch /testok
