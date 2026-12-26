#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

cleanup_test_user() (
    set +ex

    pkill -u "$(id -u logind-test-user)"
    sleep 1
    pkill -KILL -u "$(id -u logind-test-user)"
    userdel -r logind-test-user

    return 0
)

setup_test_user() {
    mkdir -p /var/spool/cron /var/spool/mail
    # Sometimes test VMs reboot
    if ! getent passwd logind-test-user >/dev/null; then
        useradd -m -s /usr/bin/bash logind-test-user
    else
        loginctl disable-linger logind-test-user
    fi
    trap cleanup_test_user EXIT
}

session_bus_path() {
    local session

    session=$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')
    if ! [[ "${session?}" =~ c[0-9]* ]]; then
        # When numeric, bus path is prefixed with '_3'
        session="_3${session}"
    fi
    echo "/org/freedesktop/login1/session/${session}"
}

test_write_dropin() {
    systemctl edit --runtime --stdin systemd-logind.service --drop-in=debug.conf <<EOF
[Service]
Environment=SYSTEMD_LOG_LEVEL=debug
EOF

    # We test "coldplug" (completely stop and start logind) here. So we need to preserve
    # the fdstore, which might contain session leader pidfds, but only if pidfd id isn't
    # a thing. This is extremely rare use case and shall not be considered fully supported.
    # See also: https://github.com/systemd/systemd/pull/30610#discussion_r1440507850
    if systemd-analyze compare-versions "$(uname -r)" lt 6.9; then
        systemctl edit --runtime --stdin systemd-logind.service --drop-in=fdstore-preserve.conf <<EOF
[Service]
FileDescriptorStorePreserve=yes
EOF
    fi

    systemctl restart systemd-logind.service
}

testcase_properties() {
    mkdir -p /run/systemd/logind.conf.d

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillUserProcesses=no
EOF

    systemctl restart systemd-logind.service
    assert_eq "$(busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses)" "b false"

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillUserProcesses=yes
EOF

    systemctl restart systemd-logind.service
    assert_eq "$(busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses)" "b true"

    rm -rf /run/systemd/logind.conf.d
}

teardown_boot_loader_entries_symlink() (
    set +eux

    rm -rf /run/boot-loader-entries

    return 0
)

testcase_boot_loader_entries_symlink() {
    local loader_entries var=/sys/firmware/efi/efivars/LoaderEntries-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f

    if [[ -e /run/boot-loader-entries ]]; then
        echo "/run/boot-loader-entries already exists, skipping."
        return 0
    fi

    trap teardown_boot_loader_entries_symlink RETURN

    if [[ -e "$var" ]]; then
        # Skip the attributes, the rest is a list of NUL terminated UTF-16 strings.
        loader_entries="$(od -An -v -tu2 -j4 "$var" | jq -s -c 'implode | split("\u0000") | map(select(. != "")) | unique')"
    else
        loader_entries="[]"
    fi

    # Symlinks are not allowed in the boot loader entries tree (see #44636). Loading the entries fails,
    # but reading the properties must not, and the entries reported by the boot loader must be listed.
    mkdir -p /run/boot-loader-entries/loader.0/entries
    ln -s loader.0 /run/boot-loader-entries/loader

    assert_eq "$(busctl --json=short get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager BootLoaderEntries | jq -c '.data | unique')" "$loader_entries"
    busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.DBus.Properties GetAll s org.freedesktop.login1.Manager >/dev/null
}

test_kill_user_process() {
    local su=${1:?}
    local username=${2:?}
    local should_kill=${3:?}
    local pid

    pid=$("$su" -l "$username" -c 'nohup sleep 300 </dev/null >/dev/null 2>&1 & echo $!')

    if "$should_kill"; then
        timeout 30 bash -c "while ps -p $pid >/dev/null; do sleep .5; done"
    else
        sleep 2
        ps -p "$pid" -o pid,args
        kill -TERM "$pid"
    fi
}

testcase_kill_user_processes() {
    local su="su"

    # su/runuser -l does not propagate LD_PRELOAD.
    if [[ -v ASAN_OPTIONS ]]; then
        echo "ASan is enabled, skipping the testcase."
        return
    fi

    # Arch does not use pam_systemd.so in su-l pam setting.
    if os_release_id_is arch; then
        su="runuser"
    fi

    mkdir -p /run/systemd/logind.conf.d

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillUserProcesses=yes
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root false
    test_kill_user_process "$su" testuser true

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillUserProcesses=yes
KillExcludeUsers=
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root true
    test_kill_user_process "$su" testuser true

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillUserProcesses=yes
KillExcludeUsers=testuser
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root true
    test_kill_user_process "$su" testuser false

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillUserProcesses=yes
KillExcludeUsers=testuser root
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root false
    test_kill_user_process "$su" testuser false

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillOnlyUsers=testuser
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root false
    test_kill_user_process "$su" testuser true

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillOnlyUsers=testuser root
KillExcludeUsers=
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root true
    test_kill_user_process "$su" testuser true

    cat >/run/systemd/logind.conf.d/kill-user-processes.conf <<EOF
[Login]
KillOnlyUsers=root
KillExcludeUsers=
EOF

    systemctl reload systemd-logind.service
    test_kill_user_process "$su" root true
    test_kill_user_process "$su" testuser false

    rm -rf /run/systemd/logind.conf.d
    systemctl reload systemd-logind.service
}

testcase_sleep_automated() {
    assert_eq "$(busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager SleepOperation)" 'as 3 "suspend-then-hibernate" "suspend" "hibernate"'

    mkdir -p /run/systemd/logind.conf.d

    cat >/run/systemd/logind.conf.d/sleep-operations.conf <<EOF
[Login]
SleepOperation=suspend hybrid-sleep
EOF

    systemctl restart systemd-logind.service

    assert_eq "$(busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager SleepOperation)" 'as 2 "hybrid-sleep" "suspend"'

    busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager CanSleep

    rm -rf /run/systemd/logind.conf.d
}

testcase_started() {
    local pid

    systemctl restart systemd-logind.service

    # should start at boot, not with D-BUS activation
    pid=$(systemctl show systemd-logind.service -p ExecMainPID --value)

    # loginctl should succeed
    loginctl

    # logind should still be running
    assert_eq "$(systemctl show systemd-logind.service -p ExecMainPID --value)" "$pid"
}

wait_suspend() {
    timeout "${1?}" bash -c "while [[ ! -e /run/suspend.flag ]]; do sleep 1; done"
    rm /run/suspend.flag
}

teardown_suspend() (
    set +eux

    pkill evemu-device

    rm -rf /run/systemd/system/systemd-suspend.service.d
    systemctl daemon-reload

    rm -f /run/udev/rules.d/70-logindtest-lid.rules
    udevadm control --reload

    return 0
)

testcase_suspend_on_lid() {
    local pid input_name lid_dev

    if [[ ! -x /usr/lib/systemd/systemd-sleep ]]; then
        echo "systemd-sleep is not installed, skipping suspend test"
        return
    fi

    if systemd-detect-virt --quiet --container; then
        echo "Skipping suspend test in container"
        return
    fi
    if ! grep -s -q mem /sys/power/state; then
        echo "suspend not supported on this testbed, skipping"
        return
    fi
    if ! command -v evemu-device >/dev/null; then
        echo "command evemu-device not found, skipping"
        return
    fi
    if ! command -v evemu-event >/dev/null; then
        echo "command evemu-event not found, skipping"
        return
    fi

    trap teardown_suspend RETURN

    # save pid
    pid=$(systemctl show systemd-logind.service -p ExecMainPID --value)

    # create fake suspend
    mkdir -p /run/systemd/system/systemd-suspend.service.d
    cat >/run/systemd/system/systemd-suspend.service.d/override.conf <<EOF
[Service]
ExecStart=
ExecStart=touch /run/suspend.flag
EOF
    systemctl daemon-reload

    # create fake lid switch
    mkdir -p /run/udev/rules.d
    cat >/run/udev/rules.d/70-logindtest-lid.rules <<EOF
SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="Fake Lid Switch", TAG+="power-switch"
EOF
    udevadm control --reload

    cat >/run/lidswitch.evemu <<EOF
# EVEMU 1.2
# Input device name: "Lid Switch"
# Input device ID: bus 0x19 vendor 0000 product 0x05 version 0000
# Supported events:
#   Event type 0 (EV_SYN)
#     Event code 0 (SYN_REPORT)
#     Event code 5 (FF_STATUS_MAX)
#   Event type 5 (EV_SW)
#     Event code 0 (SW_LID)
# Properties:
N: Fake Lid Switch
I: 0019 0000 0005 0000
P: 00 00 00 00 00 00 00 00
B: 00 21 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 01 00 00 00 00 00 00 00 00
B: 02 00 00 00 00 00 00 00 00
B: 03 00 00 00 00 00 00 00 00
B: 04 00 00 00 00 00 00 00 00
B: 05 01 00 00 00 00 00 00 00
B: 11 00 00 00 00 00 00 00 00
B: 12 00 00 00 00 00 00 00 00
B: 15 00 00 00 00 00 00 00 00
B: 15 00 00 00 00 00 00 00 00
EOF

    evemu-device /run/lidswitch.evemu &

    timeout 20 bash -c 'until grep "^Fake Lid Switch" /sys/class/input/*/device/name; do sleep .5; done'
    input_name=$(grep -l '^Fake Lid Switch' /sys/class/input/*/device/name || :)
    if [[ -z "$input_name" ]]; then
        echo "cannot find fake lid switch." >&2
        exit 1
    fi
    input_name=${input_name%/device/name}
    lid_dev=/dev/${input_name#/sys/class/}
    udevadm info --wait-for-initialization=10s "$lid_dev"
    udevadm settle --timeout=30

    # close lid
    evemu-event "$lid_dev" --sync --type 5 --code 0 --value 1
    # need to wait for 30s suspend inhibition after boot
    wait_suspend 31
    # open lid again
    evemu-event "$lid_dev" --sync --type 5 --code 0 --value 0

    # waiting for 30s inhibition time between suspends
    sleep 30

    # now closing lid should cause instant suspend
    evemu-event "$lid_dev" --sync --type 5 --code 0 --value 1
    wait_suspend 2
    evemu-event "$lid_dev" --sync --type 5 --code 0 --value 0

    assert_eq "$(systemctl show systemd-logind.service -p ExecMainPID --value)" "$pid"
}

testcase_shutdown() {
    local pid

    # save pid
    pid=$(systemctl show systemd-logind.service -p ExecMainPID --value)

    # scheduled shutdown with wall message
    shutdown 2>&1
    sleep 5
    shutdown -c || :
    # logind should still be running
    assert_eq "$(systemctl show systemd-logind.service -p ExecMainPID --value)" "$pid"

    # scheduled shutdown without wall message
    shutdown --no-wall 2>&1
    sleep 5
    shutdown -c --no-wall || true
    assert_eq "$(systemctl show systemd-logind.service -p ExecMainPID --value)" "$pid"
}

cleanup_session() (
    set +ex

    local uid s

    uid=$(id -u logind-test-user)

    loginctl disable-linger logind-test-user

    systemctl stop getty@tty2.service

    rm -rf /run/systemd/system/getty@tty2.service.d
    systemctl daemon-reload

    for s in $(loginctl --no-legend list-sessions | grep -v manager | awk '$3 == "logind-test-user" { print $1 }'); do
        echo "INFO: stopping session $s"
        loginctl terminate-session "$s"
    done

    loginctl terminate-user logind-test-user

    if ! timeout 30 bash -c "while loginctl --no-legend | grep logind-test-user >/dev/null; do sleep 1; done"; then
        loginctl
        echo "WARNING: session for logind-test-user still active, ignoring."
    fi

    pkill -u "$uid"
    sleep 1
    pkill -KILL -u "$uid"

    if ! timeout 30 bash -c "while systemctl is-active --quiet user@${uid}.service; do sleep 1; done"; then
        echo "WARNING: user@${uid}.service is still active, ignoring."
    fi

    if ! timeout 30 bash -c "while systemctl is-active --quiet user-runtime-dir@${uid}.service; do sleep 1; done"; then
        echo "WARNING: user-runtime-dir@${uid}.service is still active, ignoring."
    fi

    if ! timeout 30 bash -c "while systemctl is-active --quiet user-${uid}.slice; do sleep 1; done"; then
        echo "WARNING: user-${uid}.slice is still active, ignoring."
    fi

    return 0
)

teardown_session() (
    set +ex

    cleanup_session

    rm -f /run/udev/rules.d/70-logindtest-scsi_debug-user.rules
    udevadm control --reload
    rmmod scsi_debug || true

    return 0
)

check_session() (
    set +ex

    local seat session leader_pid

    if [[ $(loginctl --no-legend | grep -v manager | grep -c "logind-test-user") != 1 ]]; then
        echo "no session or multiple sessions for logind-test-user." >&2
        return 1
    fi

    seat=$(loginctl --no-legend | grep -v manager | grep 'logind-test-user *seat' | awk '{ print $4 }')
    if [[ -z "$seat" ]]; then
        echo "no seat found for user logind-test-user" >&2
        return 1
    fi

    session=$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')
    if [[ -z "$session" ]]; then
        echo "no session found for user logind-test-user" >&2
        return 1
    fi

    if ! loginctl session-status "$session" | grep "Unit: session-${session}\.scope" >/dev/null; then
        echo "cannot find scope unit for session $session" >&2
        return 1
    fi

    leader_pid=$(loginctl session-status "$session" | awk '$1 == "Leader:" { print $2 }')
    if [[ -z "$leader_pid" ]]; then
        echo "cannot found leader process for session $session" >&2
        return 1
    fi

    if ! grep -q -E '^0::.*session.*scope' /proc/"$leader_pid"/cgroup; then
        echo "FAIL: process $leader_pid is not in the session cgroup" >&2
        cat /proc/self/cgroup
        return 1
    fi
)

create_session() {
    # login with the test user to start a session
    mkdir -p /run/systemd/system/getty@tty2.service.d
    cat >/run/systemd/system/getty@tty2.service.d/override.conf <<EOF
[Service]
Type=simple
ExecStart=
ExecStart=-agetty --autologin logind-test-user --noclear %I $TERM
Restart=no
EOF
    systemctl daemon-reload

    systemctl restart getty@tty2.service

    # check session
    for i in {1..30}; do
        (( i > 1 )) && sleep 1
        check_session && break
    done
    check_session
    assert_eq "$(loginctl --no-legend | grep -v manager | awk '$3=="logind-test-user" { print $7 }')" "tty2"
}

testcase_sanity_check() {
    # Exercise basic loginctl options

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap cleanup_session RETURN
    create_session

    # Run most of the loginctl commands from a user session to make
    # the seat/session autodetection work-ish
    systemd-run --user --pipe --wait -M "logind-test-user@.host" bash -eux <<'EOF'
    loginctl list-sessions
    loginctl list-sessions -j
    loginctl list-sessions --json=short
    loginctl session-status
    loginctl show-session
    loginctl show-session -P DelayInhibited

    # We're not in the same session scope, so in this case we need to specify
    # the session ID explicitly
    session=$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1; exit; }')
    loginctl kill-session --signal=SIGCONT "$session"
    # FIXME(?)
    #loginctl kill-session --signal=SIGCONT --kill-whom=leader "$session"

    loginctl list-users
    loginctl user-status
    loginctl show-user -a
    loginctl show-user -P IdleAction
    loginctl kill-user --signal=SIGCONT ""

    loginctl list-seats
    loginctl seat-status
    loginctl show-seat
    loginctl show-seat -P IdleActionUSec
EOF

    # Requires root privileges
    loginctl lock-sessions
    loginctl unlock-sessions
    loginctl flush-devices
}

testcase_session() {
    local dev

    if systemd-detect-virt --quiet --container; then
        echo "Skipping ACL tests in container"
        return
    fi

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap teardown_session RETURN

    create_session

    # scsi_debug should not be loaded yet
    if [[ -d /sys/bus/pseudo/drivers/scsi_debug ]]; then
        echo "scsi_debug module is already loaded." >&2
        exit 1
    fi

    # we use scsi_debug to create new devices which we can put ACLs on
    # tell udev about the tagging, so that logind can pick it up
    mkdir -p /run/udev/rules.d
    cat >/run/udev/rules.d/70-logindtest-scsi_debug-user.rules <<EOF
SUBSYSTEM=="block", ATTRS{model}=="scsi_debug*", TAG+="uaccess"
EOF
    udevadm control --reload

    # coldplug: logind started with existing device
    systemctl stop systemd-logind.service
    if ! modprobe scsi_debug; then
        echo "scsi_debug module not available, skipping test ${FUNCNAME[0]}."
        systemctl start systemd-logind.service
        return
    fi
    timeout 30 bash -c 'until ls /sys/bus/pseudo/drivers/scsi_debug/adapter*/host*/target*/*:*/block 2>/dev/null; do sleep 1; done'
    dev=/dev/$(ls /sys/bus/pseudo/drivers/scsi_debug/adapter*/host*/target*/*:*/block 2>/dev/null)
    if [[ ! -b "$dev" ]]; then
        echo "cannot find suitable scsi block device" >&2
        exit 1
    fi
    udevadm settle --timeout=30
    udevadm info "$dev"

    # trigger logind and activate session
    loginctl activate "$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')"

    # check ACL
    sleep 1
    assert_in "user:logind-test-user:rw-" "$(getfacl -p "$dev")"

    # hotplug: new device appears while logind is running
    rmmod scsi_debug
    modprobe scsi_debug
    timeout 30 bash -c 'until ls /sys/bus/pseudo/drivers/scsi_debug/adapter*/host*/target*/*:*/block 2>/dev/null; do sleep 1; done'
    dev=/dev/$(ls /sys/bus/pseudo/drivers/scsi_debug/adapter*/host*/target*/*:*/block 2>/dev/null)
    if [[ ! -b "$dev" ]]; then
        echo "cannot find suitable scsi block device" >&2
        exit 1
    fi
    udevadm settle --timeout=30

    # check ACL
    sleep 1
    assert_in "user:logind-test-user:rw-" "$(getfacl -p "$dev")"
}

teardown_lock_idle_action() (
    set +eux

    rm -f /run/systemd/logind.conf.d/idle-action-lock.conf
    systemctl restart systemd-logind.service

    cleanup_session

    return 0
)

testcase_lock_idle_action() {
    local ts

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    if loginctl --no-legend | grep -v manager | grep logind-test-user >/dev/null; then
        echo >&2 "Session of the 'logind-test-user' is already present."
        exit 1
    fi

    trap teardown_lock_idle_action RETURN

    create_session

    journalctl --sync
    ts="$(date '+%H:%M:%S')"

    mkdir -p /run/systemd/logind.conf.d
    cat >/run/systemd/logind.conf.d/idle-action-lock.conf <<EOF
[Login]
IdleAction=lock
IdleActionSec=1s
EOF
    systemctl restart systemd-logind.service

    # Wait for 35s, in that interval all sessions should have become idle
    # and "Lock" signal should have been sent out. Then we wrote to tty to make
    # session active again and next we slept for another 35s so sessions have
    # become idle again. 'Lock' signal is sent out for each session, we have at
    # least one session, so minimum of 2 "Lock" signals must have been sent.
    journalctl --sync
    timeout -v 35 bash -c "journalctl -b -u systemd-logind.service --since='$ts' -n all --follow | grep -m 1 -q 'Sent message type=signal .* member=Lock'"

    # We need to know that a new message was sent after waking up,
    # so we must track how many happened before sleeping to check we have extra.
    locks="$(journalctl -b -u systemd-logind.service --since="$ts" | grep -c 'Sent message type=signal .* member=Lock')"

    # Wakeup
    touch /dev/tty2

    # Wait again
    journalctl --sync
    timeout -v 35 bash -c "journalctl -b -u systemd-logind.service --since='$ts' -n all --follow | grep -m '$((locks + 1))' -q 'Sent message type=signal .* member=Lock'"
    timeout -v 35 bash -c "journalctl -b -u systemd-logind.service --since='$ts' -n all --follow | grep -m 2 -q -F 'System idle. Will be locked now.'"
}

testcase_session_properties() {
    local s

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap cleanup_session RETURN
    create_session

    /usr/lib/systemd/tests/unit-tests/manual/test-session-properties "$(session_bus_path)" /dev/tty2
}

testcase_list_users_sessions_seats() {
    local path seat

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap cleanup_session RETURN
    create_session

    # Activate the session
    loginctl activate "$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')"

    path=$(session_bus_path)
    : check that we got a valid session id
    busctl get-property org.freedesktop.login1 "$path" org.freedesktop.login1.Session Id
    busctl get-property org.freedesktop.login1 "$path" org.freedesktop.login1.Session CanIdle
    busctl get-property org.freedesktop.login1 "$path" org.freedesktop.login1.Session CanLock
    assert_eq "$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $2 }')" "$(id -ru logind-test-user)"
    seat=$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $4 }')
    assert_eq "$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $6 }')" user
    assert_eq "$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $7 }')" tty2
    assert_eq "$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $8 }')" no
    assert_eq "$(loginctl list-sessions --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $9 }')" '-'

    loginctl list-seats --no-legend | grep -Fw "${seat?}" >/dev/null

    assert_eq "$(loginctl list-users --no-legend | awk '$2 == "logind-test-user" { print $1 }')" "$(id -ru logind-test-user)"
    assert_eq "$(loginctl list-users --no-legend | awk '$2 == "logind-test-user" { print $3 }')" no
    assert_eq "$(loginctl list-users --no-legend | awk '$2 == "logind-test-user" { print $4 }')" active

    systemd-run --quiet --service-type=notify --unit=test-linger-signal-wait --pty \
                -p Environment=SYSTEMD_LOG_LEVEL=debug \
                -p ExecStartPost="loginctl enable-linger logind-test-user" \
                busctl --timeout=30 wait "/org/freedesktop/login1/user/_$(id -ru logind-test-user)" org.freedesktop.DBus.Properties PropertiesChanged | grep -F '"Linger" b true' >/dev/null
    assert_eq "$(loginctl list-users --no-legend | awk '$2 == "logind-test-user" { print $3 }')" yes

    for s in $(loginctl list-sessions --no-legend | grep tty | awk '$3 == "logind-test-user" { print $1 }'); do
        loginctl terminate-session "$s"
    done
    if ! timeout 30 bash -c "while loginctl --no-legend | grep tty | grep logind-test-user >/dev/null; do sleep 1; done"; then
        echo "WARNING: session for logind-test-user still active, ignoring."
        return
    fi

    timeout 30 bash -c "until [[ \"\$(loginctl list-users --no-legend | awk '\$2 == \"logind-test-user\" { print \$4 }')\" == lingering ]]; do sleep 1; done"
}

teardown_stop_idle_session() (
    set +eux

    rm -f /run/systemd/logind.conf.d/stop-idle-session.conf
    systemctl restart systemd-logind.service

    cleanup_session
)

testcase_stop_idle_session() {
    local id ts

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    create_session
    trap teardown_stop_idle_session RETURN

    id="$(loginctl --no-legend | grep tty | awk '$3 == "logind-test-user" { print $1; }')"

    journalctl --sync
    ts="$(date '+%H:%M:%S')"

    mkdir -p /run/systemd/logind.conf.d
    cat >/run/systemd/logind.conf.d/stop-idle-session.conf <<EOF
[Login]
StopIdleSessionSec=2s
EOF
    systemctl restart systemd-logind.service
    sleep 5

    journalctl --sync
    assert_eq "$(journalctl -b -u systemd-logind.service --since="$ts" --grep "Session \"$id\" of user \"logind-test-user\" is idle, stopping." | wc -l)" 1
    assert_eq "$(loginctl --no-legend | grep -v manager | grep tty | grep -c "logind-test-user")" 0
}

testcase_ambient_caps() {
    local PAMSERVICE TRANSIENTUNIT SCRIPT

    # Verify that pam_systemd works and assigns ambient caps as it should

    if ! grep -q 'CapAmb:' /proc/self/status ; then
        echo "ambient caps not available, skipping test." >&2
        return
    fi

    typeset -i BND MASK

    # Get PID 1's bounding set
    BND="0x$(grep 'CapBnd:' /proc/1/status | cut -d: -f2 | tr -d '[:space:]')"

    # CAP_CHOWN | CAP_KILL
    MASK=$(((1 << 0) | (1 << 5)))

    if [ $((BND & MASK)) -ne "$MASK" ] ; then
        echo "CAP_CHOWN or CAP_KILL not available in bounding set, skipping test." >&2
        return
    fi

    PAMSERVICE="pamserv$RANDOM"
    TRANSIENTUNIT="capwakealarm$RANDOM.service"
    SCRIPT="/tmp/capwakealarm$RANDOM.sh"

    cat >/etc/pam.d/"$PAMSERVICE" <<EOF
auth sufficient    pam_unix.so
auth required      pam_deny.so
account sufficient pam_unix.so
account required   pam_permit.so
session optional   pam_systemd.so default-capability-ambient-set=CAP_CHOWN,CAP_KILL debug
session required   pam_unix.so
EOF

    cat >"$SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -ex
typeset -i AMB MASK
AMB="0x$(grep 'CapAmb:' /proc/self/status | cut -d: -f2 | tr -d '[:space:]')"
MASK=$(((1 << 0) | (1 << 5)))
test "$AMB" -eq "$MASK"
EOF

    chmod +x "$SCRIPT"

    systemd-run -u "$TRANSIENTUNIT" -p PAMName="$PAMSERVICE" -p Type=oneshot -p User=logind-test-user -p StandardError=tty "$SCRIPT"

    rm -f "$SCRIPT" "$PAMSERVICE"
}

testcase_ambient_caps_pam_cap_defer() {
    local PAMSERVICE TRANSIENTUNIT SCRIPT CAPCONF PAMCAP

    # Verify that pam_end() is called with PAM_DATA_SILENT in the process executing the payload, by
    # making use of pam_cap's "defer" option, which applies its capabilities only then. pam_systemd
    # sets CAP_KILL as ambient capability, which pam_cap is expected to replace by CAP_CHOWN.

    if ! grep -q 'CapAmb:' /proc/self/status ; then
        echo "ambient caps not available, skipping test." >&2
        return
    fi

    for PAMCAP in /usr/lib{64,}/security/pam_cap.so \
                  /usr/lib/*/security/pam_cap.so \
                  /lib{64,}/security/pam_cap.so; do
        [[ -e "$PAMCAP" ]] && break
    done
    if [[ ! -e "$PAMCAP" ]]; then
        echo "pam_cap.so not available, skipping test." >&2
        return
    fi

    # The "defer" option was added in libcap 2.58, older versions ignore it
    if ! grep -aq defer "$PAMCAP"; then
        echo "pam_cap.so does not support the defer option, skipping test." >&2
        return
    fi

    # We dlopen() libpam, hence PAM modules not linked against it fail to load (e.g. on CentOS Stream 9)
    if ! grep -aq libpam.so "$PAMCAP"; then
        echo "pam_cap.so is not linked against libpam, skipping test." >&2
        return
    fi

    typeset -i BND MASK

    # Get PID 1's bounding set
    BND="0x$(grep 'CapBnd:' /proc/1/status | cut -d: -f2 | tr -d '[:space:]')"

    # CAP_CHOWN | CAP_KILL
    MASK=$(((1 << 0) | (1 << 5)))

    if [ $((BND & MASK)) -ne "$MASK" ] ; then
        echo "CAP_CHOWN or CAP_KILL not available in bounding set, skipping test." >&2
        return
    fi

    PAMSERVICE="pamserv$RANDOM"
    TRANSIENTUNIT="pamcapdefer$RANDOM.service"
    SCRIPT="/tmp/pamcapdefer$RANDOM.sh"
    CAPCONF="/tmp/pamcapdefer$RANDOM.conf"

    echo "^cap_chown logind-test-user" >"$CAPCONF"

    cat >/etc/pam.d/"$PAMSERVICE" <<EOF
auth optional      pam_cap.so defer config=$CAPCONF
auth required      pam_permit.so
account sufficient pam_unix.so
account required   pam_permit.so
session optional   pam_systemd.so default-capability-ambient-set=CAP_KILL debug
session required   pam_unix.so
EOF

    cat >"$SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -ex
typeset -i AMB MASK
AMB="0x$(grep 'CapAmb:' /proc/self/status | cut -d: -f2 | tr -d '[:space:]')"
MASK=$((1 << 0))
test "$AMB" -eq "$MASK"
EOF

    chmod +x "$SCRIPT"

    systemd-run -u "$TRANSIENTUNIT" -p PAMName="$PAMSERVICE" -p Type=oneshot -p User=logind-test-user -p StandardError=tty "$SCRIPT"

    rm -f "$SCRIPT" "$CAPCONF" /etc/pam.d/"$PAMSERVICE"
}

testcase_ambient_caps_pam_permitted() (
    local pam="test-pam-caps-$BASHPID"

    if ! command -v python3 >/dev/null; then
        echo "python3 not available, skipping test." >&2
        return
    fi

    trap 'rm -f "/etc/pam.d/$pam"' EXIT
    cat >"/etc/pam.d/$pam" <<EOF
auth    required pam_permit.so
account required pam_permit.so
session required pam_permit.so
EOF

    # A normal exec replaces the permitted set, hiding what the executor retained. Hold a write lease on
    # a private copy of true: the kernel notifies us and blocks exec until we have inspected its credentials.
    python3 - "$pam" <<'PY'
import ctypes
import fcntl
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

pam = f'PAMName={sys.argv[1]}'
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})

with tempfile.TemporaryDirectory(dir='/var/tmp') as tmp:
    probe = Path(tmp) / 'true'
    shutil.copy('/usr/bin/true', probe)
    probe.parent.chmod(0o755)

    def permitted(name, *properties):
        unit = f'{sys.argv[1]}-{name}.service'
        with probe.open('rb') as f:
            fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            cmd = ['systemd-run', '--quiet', '--wait', '--service-type=exec', f'--unit={unit}',
                   '-p', 'User=logind-test-user', '-p', 'NoNewPrivileges=yes']
            with subprocess.Popen([*cmd, *(f'--property={p}' for p in properties), probe]) as runner:
                try:
                    assert signal.sigtimedwait({signal.SIGIO}, 30), f'{unit}: did not reach exec'
                    pid = subprocess.check_output(['systemctl', 'show', '-P', 'MainPID', unit], text=True).strip()
                    status = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines())
                    assert int(status['Uid'].split()[0]) != 0 and int(status['NoNewPrivs']) == 1, status
                    caps = int(status['CapPrm'], 16)
                finally:
                    fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_UNLCK)
                assert runner.wait(timeout=30) == 0, unit
        return caps

    # No ambient capabilities were requested. Check both sides of seccomp_allows_drop_privileges().
    for name, options in [('plain', []), ('seccomp', ['SystemCallFilter=@system-service']),
                          ('no-capset', ['SystemCallFilter=~capset'])]:
        caps = permitted(name, pam, *options)
        assert caps == 0, (name, hex(caps))

    # Settings which retain capabilities independently of PAM must behave the same with and without it.
    for name, prop in [('ambient', 'AmbientCapabilities=CAP_CHOWN'), ('keep', 'SecureBits=keep-caps')]:
        without = permitted(name, prop)
        with_pam = permitted(f'{name}-pam', prop, pam)
        assert with_pam == without, (name, hex(with_pam), hex(without))

    # An inherited no-setuid-fixup preserves capabilities at the UID change, except when entering a user
    # namespace has reset it. Restoring the manager's securebits afterwards must not affect the PAM drop.
    bits = ctypes.CDLL(None).prctl(27, 0, 0, 0, 0)  # PR_GET_SECUREBITS
    assert bits >= 0
    if bits != 0:
        print('Securebits already set, skipping inherited securebits check.', file=sys.stderr)
        sys.exit(0)
    if subprocess.run(['unshare', '--user', 'true']).returncode != 0:
        print('User namespaces unavailable, skipping inherited securebits check.', file=sys.stderr)
        sys.exit(0)

    dropin = Path(f'/run/systemd/system.conf.d/99-{sys.argv[1]}.conf')
    dropin.parent.mkdir(parents=True, exist_ok=True)

    def set_manager_securebits(bits):
        dropin.write_text(f'[Manager]\nSecureBits={bits}\n')
        subprocess.run(['systemctl', 'daemon-reload'], check=True)

    try:
        set_manager_securebits('no-setuid-fixup')
        assert permitted('inherited', pam) != 0
        caps = permitted('inherited-private-users', pam, 'PrivateUsers=yes')
        assert caps == 0, hex(caps)
    finally:
        # An unset SecureBits= leaves live bits alone, so explicitly clear ours before removing the drop-in.
        try:
            set_manager_securebits('')
        finally:
            dropin.unlink(missing_ok=True)
            subprocess.run(['systemctl', 'daemon-reload'], check=True)
PY
)

background_at_return() {
    rm -f /etc/pam.d/"$PAMSERVICE"
    unset PAMSERVICE
}

testcase_background() {

    local uid TRANSIENTUNIT0 TRANSIENTUNIT1 TRANSIENTUNIT2

    uid=$(id -u logind-test-user)

    systemctl stop user@"$uid".service

    PAMSERVICE="pamserv$RANDOM"
    TRANSIENTUNIT0="none$RANDOM.service"
    TRANSIENTUNIT1="bg$RANDOM.service"
    TRANSIENTUNIT2="bgg$RANDOM.service"
    TRANSIENTUNIT3="bggg$RANDOM.service"
    TRANSIENTUNIT4="bgggg$RANDOM.service"
    RUN0UNIT0="run0$RANDOM.service"
    RUN0UNIT1="runn0$RANDOM.service"
    RUN0UNIT2="runnn0$RANDOM.service"
    RUN0UNIT3="runnnn0$RANDOM.service"

    trap background_at_return RETURN

    cat >/etc/pam.d/"$PAMSERVICE" <<EOF
auth sufficient    pam_unix.so
auth required      pam_deny.so
account sufficient pam_unix.so
account required   pam_permit.so
session optional   pam_systemd.so debug
session required   pam_unix.so
EOF

    systemd-run -u "$TRANSIENTUNIT0" -p PAMName="$PAMSERVICE" -p "Environment=XDG_SESSION_CLASS=none" -p Type=exec -p User=logind-test-user sleep infinity

    # This was a 'none' service, so logind should take no action
    (! systemctl is-active user@"$uid".service )

    systemctl stop "$TRANSIENTUNIT0"

    systemd-run -u "$TRANSIENTUNIT1" -p PAMName="$PAMSERVICE" -p "Environment=XDG_SESSION_CLASS=background-light" -p Type=exec -p User=logind-test-user sleep infinity

    # This was a 'light' background service, hence the service manager should not be running
    (! systemctl is-active user@"$uid".service )

    systemctl stop "$TRANSIENTUNIT1"

    systemd-run -u "$TRANSIENTUNIT2" -p PAMName="$PAMSERVICE" -p "Environment=XDG_SESSION_CLASS=background" -p Type=exec -p User=logind-test-user sleep infinity

    # This was a regular background service, hence the service manager should be running
    systemctl is-active user@"$uid".service

    systemctl stop "$TRANSIENTUNIT2"

    systemctl stop user@"$uid".service

    # Now check that system users automatically get the light session class assigned
    systemd-sysusers --inline "u lightuser"

    systemd-run -u "$TRANSIENTUNIT3" -p PAMName="$PAMSERVICE" -p "Environment=XDG_SESSION_TYPE=unspecified" -p Type=exec -p User=lightuser sleep infinity
    loginctl | grep lightuser | grep -w background-light >/dev/null
    systemctl stop "$TRANSIENTUNIT3"

    systemd-run -u "$TRANSIENTUNIT4" -p PAMName="$PAMSERVICE" -p "Environment=XDG_SESSION_TYPE=tty" -p Type=exec -p User=lightuser sleep infinity
    loginctl | grep lightuser | grep -w user-light >/dev/null
    systemctl stop "$TRANSIENTUNIT4"

    # Now check that run0's session class control works
    systemd-run --service-type=notify run0 -u lightuser --unit="$RUN0UNIT0" sleep infinity
    loginctl | grep lightuser | grep -w background-light >/dev/null
    systemctl stop "$RUN0UNIT0"

    systemd-run --service-type=notify run0 -u lightuser --unit="$RUN0UNIT1" --lightweight=yes sleep infinity
    loginctl | grep lightuser | grep -w background-light >/dev/null
    systemctl stop "$RUN0UNIT1"

    systemd-run --service-type=notify run0 -u lightuser --unit="$RUN0UNIT2" --lightweight=no sleep infinity
    loginctl | grep lightuser | grep -w background >/dev/null
    systemctl stop "$RUN0UNIT2"

    systemd-run --service-type=notify run0 -u root --unit="$RUN0UNIT3" sleep infinity
    loginctl | grep root | grep -w background-light >/dev/null
    systemctl stop "$RUN0UNIT3"
}

teardown_varlink() (
    set +ex

    systemctl stop test-varlink-inhibit.service 2>/dev/null
    cleanup_session

    return 0
)

testcase_varlink() {
    local session uid session_out user_out seat_out self_err inhibitor_out

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap teardown_varlink RETURN

    local VARLINK_SOCKET="/run/systemd/io.systemd.Login"

    : "--- Introspect ---"
    varlinkctl introspect "$VARLINK_SOCKET"
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method ListSessions" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method ListUsers" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method ListSeats" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method ListInhibitors" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method ActivateSession" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method LockSession" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method UnlockSession" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method TerminateSession" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method KillSession" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method SetIdleHint" >/dev/null
    varlinkctl introspect "$VARLINK_SOCKET" | grep "method SetLockedHint" >/dev/null

    : "--- Setup test session ---"
    create_session
    session=$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')
    uid=$(id -ru logind-test-user)
    local leader_pid
    leader_pid=$(loginctl show-session "$session" -p Leader --value)
    loginctl activate "$session"

    : "--- ListSessions: Id filter (single reply) ---"
    session_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSessions "{\"Id\":\"$session\"}")
    echo "$session_out" | jq -e ".runtime.Id == \"$session\"" >/dev/null
    echo "$session_out" | jq -e ".context.UID == $uid" >/dev/null
    echo "$session_out" | jq -e ".context.PID.pid == $leader_pid" >/dev/null
    echo "$session_out" | jq -e '.context.TTY == "tty2"' >/dev/null
    echo "$session_out" | jq -e '.context.Remote == false' >/dev/null
    echo "$session_out" | jq -e '.context.Type == "tty"' >/dev/null
    echo "$session_out" | jq -e '.context.Class == "user"' >/dev/null
    echo "$session_out" | jq -e '.runtime.CanIdle == true' >/dev/null
    echo "$session_out" | jq -e '.runtime.CanLock == true' >/dev/null
    echo "$session_out" | jq -e '.runtime.State == "active"' >/dev/null
    echo "$session_out" | jq -e '.runtime.Active == true' >/dev/null
    # ExtraDeviceAccess may be absent (empty) but must be an array if present.
    echo "$session_out" | jq -e '(.context | has("ExtraDeviceAccess") | not) or (.context.ExtraDeviceAccess | type == "array")' >/dev/null

    # nonexistent session id
    (! varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSessions '{"Id":"nonexistent"}')

    : "--- ListSessions: PID filter (single reply) ---"
    # Look up the session containing the session leader's PID.
    local pid_out
    pid_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSessions "{\"PID\":{\"pid\":$leader_pid}}")
    echo "$pid_out" | jq -e ".runtime.Id == \"$session\"" >/dev/null

    : "--- ListSessions: Id+PID consistency check ---"
    # Same session referenced two ways: must succeed.
    local ok_out mismatch_err
    ok_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSessions \
        "{\"Id\":\"$session\",\"PID\":{\"pid\":$leader_pid}}")
    echo "$ok_out" | jq -e ".runtime.Id == \"$session\"" >/dev/null
    # Mismatched Id and PID (PID 1 is not in $session): must fail with NoSuchSession.
    mismatch_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSessions \
        "{\"Id\":\"$session\",\"PID\":{\"pid\":1}}" 2>&1 || true)
    echo "$mismatch_err" | grep NoSuchSession >/dev/null

    : "--- ListSessions: streaming path ---"
    # varlinkctl --more emits RFC 7464 JSON-seq (each record prefixed with RS/0x1e), so jq --seq is required.
    varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListSessions '{}' \
        | jq --seq -e --arg s "$session" 'select(.runtime.Id == $s)' >/dev/null
    test "$(varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListSessions '{}' | wc -l)" -ge 2
    # without --more and no filter: must fail with ExpectedMore (not assert()) so logind stays running.
    local list_err
    list_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSessions '{}' 2>&1 || true)
    # varlinkctl rewrites SD_VARLINK_ERROR_EXPECTED_MORE to the friendly description
    # below (see src/varlinkctl/varlinkctl.c), so match on that substring rather than
    # the raw error id.
    echo "$list_err" | grep "'more' flag" >/dev/null
    systemctl is-active systemd-logind.service >/dev/null

    : "--- ListUsers: UID filter (single reply) ---"
    user_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListUsers "{\"UID\":$uid}")
    echo "$user_out" | jq -e ".context.UID == $uid" >/dev/null
    echo "$user_out" | jq -e '.context.Name == "logind-test-user"' >/dev/null
    echo "$user_out" | jq -e '.runtime.State' >/dev/null
    echo "$user_out" | jq -e '.context.Linger == false' >/dev/null
    # Sessions is now a flat array of session id strings (no wrapper object).
    echo "$user_out" | jq -e ".runtime.Sessions[] | select(. == \"$session\")" >/dev/null

    : "--- ListUsers: PID filter (single reply) ---"
    # PID of a process in the test user's session should map back to the user.
    local pid_user_out
    pid_user_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListUsers \
        "{\"PID\":{\"pid\":$leader_pid}}")
    echo "$pid_user_out" | jq -e --argjson u "$uid" '.context.UID == $u' >/dev/null

    : "--- ListUsers: UID+PID consistency check ---"
    # Same user referenced two ways: must succeed.
    local ok_user_out mismatch_user_err
    ok_user_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListUsers \
        "{\"UID\":$uid,\"PID\":{\"pid\":$leader_pid}}")
    echo "$ok_user_out" | jq -e --argjson u "$uid" '.context.UID == $u' >/dev/null
    # Mismatched UID and PID (PID 1 is systemd init, UID 0): must fail with NoSuchUser.
    mismatch_user_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListUsers \
        "{\"UID\":$uid,\"PID\":{\"pid\":1}}" 2>&1 || true)
    echo "$mismatch_user_err" | grep NoSuchUser >/dev/null

    : "--- ListUsers: empty input without --more must require --more ---"
    # The DescribeUser-style caller-UID fallback was removed; a no-filter call without
    # --more must fail with the EXPECTED_MORE error.
    local empty_users_err
    empty_users_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListUsers '{}' 2>&1 || true)
    echo "$empty_users_err" | grep "'more' flag" >/dev/null
    systemctl is-active systemd-logind.service >/dev/null

    # nonexistent UID
    (! varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListUsers '{"UID":4294967294}')

    : "--- ListUsers: streaming path ---"
    varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListUsers '{}' \
        | jq --seq -e 'select(.context.Name == "logind-test-user")' >/dev/null
    test "$(varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListUsers '{}' | wc -l)" -ge 2

    : "--- ListSeats: Id filter (single reply) ---"
    seat_out=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSeats '{"Id":"seat0"}')
    echo "$seat_out" | jq -e '.context.Id == "seat0"' >/dev/null
    echo "$seat_out" | jq -e '.runtime.CanTTY == true' >/dev/null
    # Sessions is a flat array of session id strings.
    echo "$seat_out" | jq -e ".runtime.Sessions[] | select(. == \"$session\")" >/dev/null

    # nonexistent seat
    (! varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSeats '{"Id":"seat-nonexistent"}')

    : "--- ListSeats: empty input without --more must require --more ---"
    # The caller-seat fallback was removed; no filter + no --more = EXPECTED_MORE.
    local empty_seats_err
    empty_seats_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSeats '{}' 2>&1 || true)
    echo "$empty_seats_err" | grep "'more' flag" >/dev/null
    systemctl is-active systemd-logind.service >/dev/null

    : "--- ListSeats: self/auto from session-less context yields NoSuchSeat ---"
    # self/auto still resolves via peer session; running as root outside any session
    # has no peer session, so we must get NoSuchSeat (not NoSuchSession leaked from
    # the lookup helper).
    local self_err
    for id_arg in '{"Id":"self"}' '{"Id":"auto"}'; do
        self_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListSeats "$id_arg" 2>&1 || true)
        echo "$self_err" | grep NoSuchSeat >/dev/null
        (! echo "$self_err" | grep NoSuchSession >/dev/null)
    done

    : "--- ListSeats: streaming path ---"
    varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListSeats '{}' | grep "seat0" >/dev/null
    test "$(varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListSeats '{}' | wc -l)" -ge 1

    : "--- ListInhibitors ---"
    systemd-run --unit=test-varlink-inhibit.service --service-type=exec \
        systemd-inhibit --what=shutdown --who="varlink-test" --why="testing varlink" --mode=block \
            sleep infinity
    timeout 10 bash -c "until varlinkctl call --more '$VARLINK_SOCKET' io.systemd.Login.ListInhibitors '{}' 2>/dev/null | grep varlink-test >/dev/null; do sleep 0.5; done"

    inhibitor_out=$(varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListInhibitors '{}')
    # What is now an array of strings; pick our test record and validate fields with jq.
    echo "$inhibitor_out" | jq --seq -e 'select(.context.Who == "varlink-test") | .context.What | type == "array" and contains(["shutdown"])' >/dev/null
    echo "$inhibitor_out" | jq --seq -e 'select(.context.Who == "varlink-test") | .context.Mode == "block"' >/dev/null
    echo "$inhibitor_out" | jq --seq -e 'select(.context.Who == "varlink-test") | .context.Why == "testing varlink"' >/dev/null

    # without --more should fail (ListInhibitors has no filter, --more required)
    (! varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ListInhibitors '{}')

    systemctl stop test-varlink-inhibit.service

    # Best-effort empty-list check: stopping the test inhibitor doesn't guarantee
    # zero entries (other system inhibitors may be registered), but the contract
    # we verify holds regardless — ListInhibitors has no single-lookup path, so
    # it must never emit a NoSuchInhibitor sentinel. An empty result is just an
    # empty parameters reply as the stream terminator; the IDL-validation skip
    # in the sentinel handler ensures this passes validation.
    local empty_inhibitor_err
    empty_inhibitor_err=$(varlinkctl call --more "$VARLINK_SOCKET" io.systemd.Login.ListInhibitors '{}' 2>&1 || true)
    (! echo "$empty_inhibitor_err" | grep NoSuchInhibitor >/dev/null)

    : "--- ReleaseSession: NULL ID resolves to caller's session ---"
    # A caller with a logind session calling ReleaseSession '{}' (no ID) must
    # release its own session. We spawn the call inside a transient unit with
    # PAM so pam_systemd creates a real session for the caller.
    local PAMSERVICE_REL="pamserv-rel$RANDOM"
    cat >/etc/pam.d/"$PAMSERVICE_REL" <<EOF
auth sufficient    pam_unix.so
auth required      pam_deny.so
account sufficient pam_unix.so
account required   pam_permit.so
session optional   pam_systemd.so debug
session required   pam_unix.so
EOF
    systemd-run --wait --pipe \
        -p PAMName="$PAMSERVICE_REL" \
        -p Type=exec \
        -p User=logind-test-user \
        varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ReleaseSession '{}'
    rm -f /etc/pam.d/"$PAMSERVICE_REL"

    # With no caller session (running as root outside any session), the helper
    # must return NoSuchSession, not PermissionDenied.
    local no_sess_rel
    no_sess_rel=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ReleaseSession '{}' 2>&1 || true)
    echo "$no_sess_rel" | grep NoSuchSession >/dev/null

    local session_path member cursor sigcont
    session_path=$(busctl --json=short call org.freedesktop.login1 /org/freedesktop/login1 \
        org.freedesktop.login1.Manager GetSession s "$session" | jq -er '.data[0]')

    : "--- ActivateSession ---"
    # Session is already active after setup; re-activating must succeed and be a no-op.
    varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ActivateSession "{\"id\":\"$session\"}"
    assert_in NoSuchSession "$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ActivateSession '{"id":"nonexistent"}' 2>&1 || true)"

    : "--- SetIdleHint ---"
    # SetIdleHint requires SESSION_TYPE_IS_GRAPHICAL (see session_set_idle_hint).
    # The test session is tty, so both the true and false variants return NotSupported.
    self_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetIdleHint "{\"id\":\"$session\",\"idleHint\":true}" 2>&1 || true)
    echo "$self_err" | grep NotSupported >/dev/null
    self_err=$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetIdleHint "{\"id\":\"$session\",\"idleHint\":false}" 2>&1 || true)
    echo "$self_err" | grep NotSupported >/dev/null
    assert_in io.systemd.Login.NoSuchSession "$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetIdleHint \
        '{"id":"nonexistent","idleHint":true}' 2>&1 || :)"

    : "--- SetLockedHint ---"
    runas logind-test-user varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetLockedHint "{\"id\":\"$session\",\"lockedHint\":true}"
    (! runas nobody varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetLockedHint "{\"id\":\"$session\",\"lockedHint\":false}")
    assert_eq "$(busctl get-property org.freedesktop.login1 "$session_path" org.freedesktop.login1.Session LockedHint)" "b true"
    varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetLockedHint "{\"id\":\"$session\",\"lockedHint\":false}"
    assert_eq "$(busctl get-property org.freedesktop.login1 "$session_path" org.freedesktop.login1.Session LockedHint)" "b false"
    assert_in io.systemd.Login.NoSuchSession "$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.SetLockedHint \
        '{"id":"nonexistent","lockedHint":true}' 2>&1 || :)"

    : "--- LockSession / UnlockSession ---"
    for member in Lock Unlock; do
        journalctl --sync
        cursor=$(journalctl -b -u systemd-logind.service -n 1 --show-cursor | sed -n 's/^-- cursor: //p')
        varlinkctl call "$VARLINK_SOCKET" "io.systemd.Login.${member}Session" "{\"id\":\"$session\"}"
        # shellcheck disable=SC2016
        timeout -v 10 bash -c '
            until journalctl -b -u systemd-logind.service --after-cursor="${1:?}" |
                  grep -F "path=$2 interface=org.freedesktop.login1.Session member=$3 " >/dev/null; do
                sleep 0.2
            done
        ' bash "$cursor" "$session_path" "$member"
        assert_in io.systemd.Login.NoSuchSession "$(varlinkctl call "$VARLINK_SOCKET" "io.systemd.Login.${member}Session" \
            '{"id":"nonexistent"}' 2>&1 || :)"
    done

    # An omitted or null id targets every session that supports locking.
    varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.LockSession '{}'
    varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.UnlockSession '{"id":null}'

    : "--- KillSession ---"
    sigcont=$(kill -l CONT)
    # Invalid signal number
    (! varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.KillSession "{\"id\":\"$session\",\"signal\":999}")
    # Nonexistent session
    assert_in io.systemd.Login.NoSuchSession "$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.KillSession \
        "{\"id\":\"nonexistent\",\"signal\":$sigcont}" 2>&1 || :)"
    # SIGCONT to the leader is non-lethal, so the session must survive.
    varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.KillSession "{\"id\":\"$session\",\"signal\":$sigcont,\"whom\":\"leader\"}"
    loginctl session-status "$session" >/dev/null

    : "--- TerminateSession ---"
    assert_in io.systemd.Login.NoSuchSession "$(varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.TerminateSession \
        '{"id":"nonexistent"}' 2>&1 || :)"
    # This ends the test session. Keep this check last.
    varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.TerminateSession "{\"id\":\"$session\"}"
    timeout 10 bash -c "while loginctl session-status '$session' >/dev/null 2>&1; do sleep 0.5; done"
}

teardown_metrics() (
    set +ex

    systemctl stop metrics-sleeper-background-light.service metrics-sleeper-user.service
    rm -f /etc/pam.d/"$PAMSERVICE"
    return 0
)

login_metric() {
    # Prints the value of the specified io.systemd.Login metric with the specified field value
    varlinkctl --more call /run/systemd/report/io.systemd.Login io.systemd.Metrics.List '{}' |
        jq --seq -r --arg n "io.systemd.Login.$1" --arg k "$2" --arg v "$3" \
           'select(.name == $n and .fields[$k] == $v) | .value | tostring'
}

wait_session_gone() {
    # Waits until no session of the specified class of the test user is known to logind anymore
    timeout 30 bash -c "while loginctl --no-legend | grep logind-test-user | grep -w -- '$1' >/dev/null; do sleep .5; done"
}

testcase_metrics() {
    local uid list c before_started before_current started current

    uid=$(id -u logind-test-user)

    PAMSERVICE="pammetrics$RANDOM"
    trap teardown_metrics RETURN

    cat >/etc/pam.d/"$PAMSERVICE" <<EOF
auth sufficient    pam_unix.so
auth required      pam_deny.so
account sufficient pam_unix.so
account required   pam_permit.so
session optional   pam_systemd.so debug
session required   pam_unix.so
EOF

    # Some distros don't enable the socket by default. logind only picks up the socket when it is started, and
    # PID 1 refuses to start a socket whose service is already running, hence stop logind first.
    if ! systemctl is-active --quiet systemd-logind-metrics.socket; then
        systemctl stop systemd-logind.service
        systemctl start systemd-logind-metrics.socket
        systemctl start systemd-logind.service
        systemctl reset-failed systemd-logind.service
    fi
    test -S /run/systemd/report/io.systemd.Login
    test -f /run/systemd/login-counters

    list="$(varlinkctl --more call /run/systemd/report/io.systemd.Login io.systemd.Metrics.Describe '{}')"
    jq --seq -r '.name' <<<"$list" | grep '^io.systemd.Login.CurrentSessions$' >/dev/null
    jq --seq -r '.name' <<<"$list" | grep '^io.systemd.Login.SessionsStarted$' >/dev/null
    jq --seq -r '.name' <<<"$list" | grep '^io.systemd.Login.SuspendCounter$' >/dev/null

    # One row per session class, except for "none"
    list="$(varlinkctl --more call /run/systemd/report/io.systemd.Login io.systemd.Metrics.List '{}')"
    for c in user user-early user-incomplete user-light user-early-light greeter lock-screen background background-light manager manager-early; do
        [[ "$(jq --seq -r --arg c "$c" 'select(.name == "io.systemd.Login.SessionsStarted" and .fields.class == $c) | .name' <<<"$list" | wc -l)" -eq 1 ]]
        [[ "$(jq --seq -r --arg c "$c" 'select(.name == "io.systemd.Login.CurrentSessions" and .fields.class == $c) | .name' <<<"$list" | wc -l)" -eq 1 ]]
    done
    [[ -z "$(jq --seq -r 'select(.fields.class == "none") | .name' <<<"$list")" ]]

    # Start a session without service manager
    wait_session_gone background-light
    before_started="$(login_metric SessionsStarted class background-light)"
    before_current="$(login_metric CurrentSessions class background-light)"
    systemd-run -u metrics-sleeper-background-light.service -p PAMName="$PAMSERVICE" -p Type=exec \
        -p Environment=XDG_SESSION_CLASS=background-light -p User=logind-test-user sleep infinity
    started="$(login_metric SessionsStarted class background-light)"
    current="$(login_metric CurrentSessions class background-light)"
    (( started == before_started + 1 ))
    (( current == before_current + 1 ))

    # A restart of logind neither resets nor increases the counter, and the session is still current. Reset
    # the start rate limit afterwards, so that later test cases which restart logind don't trip over it.
    systemctl restart systemd-logind.service
    systemctl reset-failed systemd-logind.service
    (( $(login_metric SessionsStarted class background-light) == started ))
    (( $(login_metric CurrentSessions class background-light) == current ))

    # Logging out decreases the number of current sessions, but not the counter
    systemctl stop metrics-sleeper-background-light.service
    wait_session_gone background-light
    (( $(login_metric SessionsStarted class background-light) == started ))
    (( $(login_metric CurrentSessions class background-light) == before_current ))

    # A full user session also starts the service manager, which gets its own session
    systemctl stop user@"$uid".service
    wait_session_gone manager
    before_started="$(login_metric SessionsStarted class manager)"
    systemd-run -u metrics-sleeper-user.service -p PAMName="$PAMSERVICE" -p Type=exec \
        -p Environment=XDG_SESSION_CLASS=user -p User=logind-test-user sleep infinity
    (( $(login_metric SessionsStarted class manager) == before_started + 1 ))
    (( $(login_metric CurrentSessions class manager) >= 1 ))
    systemctl stop metrics-sleeper-user.service

    # The suspend counters are taken from the kernel as they are, but are suppressed in containers
    if [[ -e /sys/power/suspend_stats/success ]] && ! systemd-detect-virt --quiet --container; then
        (( $(login_metric SuspendCounter result success) == $(cat /sys/power/suspend_stats/success) ))
        (( $(login_metric SuspendCounter result fail) == $(cat /sys/power/suspend_stats/fail) ))
    else
        [[ -z "$(varlinkctl --more call /run/systemd/report/io.systemd.Login io.systemd.Metrics.List '{}' | jq --seq -r 'select(.name == "io.systemd.Login.SuspendCounter") | .name')" ]]
    fi
}

testcase_restart() {
    local classes unit c

    classes='user user-early user-incomplete greeter lock-screen background background-light manager manager-early'

    for c in $classes; do
        unit="user-sleeper-$c.service"
        systemd-run --service-type=notify run0 --setenv XDG_SESSION_CLASS="$c" -u logind-test-user --unit="$unit" sleep infinity
    done

    systemctl restart systemd-logind

    for c in $classes; do
        unit="user-sleeper-$c.service"
        systemctl --quiet is-active "$unit"
        loginctl | grep logind-test-user | grep -w "$c" >/dev/null
        systemctl kill "$unit"
    done
}

testcase_display_set_class() {
    local uid light incomplete path

    uid=$(id -u logind-test-user)

    trap 'systemctl stop user-display-light.service user-display-incomplete.service; cleanup_session' RETURN
    cleanup_session

    # Have logind start the user's service manager first: if SetClass started it, the session of the
    # service manager would elect the display as well.
    loginctl enable-linger logind-test-user
    timeout 30 bash -c "until systemctl is-active --quiet user@$uid.service; do sleep 1; done"

    # A "user-light" session may be the user's display, but a "user" session is preferred over it. A
    # "user-incomplete" session is never the display, until it is upgraded to "user".
    systemd-run --service-type=notify run0 --setenv XDG_SESSION_CLASS=user-light -u logind-test-user \
                --unit=user-display-light.service sleep infinity
    systemd-run --service-type=notify run0 --setenv XDG_SESSION_CLASS=user-incomplete -u logind-test-user \
                --unit=user-display-incomplete.service sleep infinity

    light=$(loginctl list-sessions --no-legend | awk '$3 == "logind-test-user" && $6 == "user-light" { print $1 }')
    incomplete=$(loginctl list-sessions --no-legend | awk '$3 == "logind-test-user" && $6 == "user-incomplete" { print $1 }')
    assert_eq "$(loginctl show-user -P Display logind-test-user)" "$light"

    path=$(busctl --json=short call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager \
                  GetSession s "$incomplete" | jq -r '.data[0]')
    busctl call org.freedesktop.login1 "$path" org.freedesktop.login1.Session SetClass s user

    # The upgraded session is now the display, and the state files say so.
    assert_eq "$(loginctl show-user -P Display logind-test-user)" "$incomplete"
    grep -x "DISPLAY=$incomplete" "/run/systemd/users/$uid" >/dev/null
    grep -x "IS_DISPLAY=1" "/run/systemd/sessions/$incomplete" >/dev/null
    grep -x "IS_DISPLAY=0" "/run/systemd/sessions/$light" >/dev/null
}

testcase_display_set_type() {
    local tty_session other path display s

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap 'systemctl stop user-display-type.service; cleanup_session' RETURN
    create_session
    tty_session=$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')

    # A second text session does not replace the first one as the user's display...
    systemd-run --service-type=notify run0 --setenv XDG_SESSION_CLASS=user --setenv XDG_SESSION_TYPE=tty \
                -u logind-test-user --unit=user-display-type.service sleep infinity
    other=$(loginctl list-sessions --no-legend | \
            awk -v tty_session="$tty_session" '$3 == "logind-test-user" && $6 == "user" && $1 != tty_session { print $1 }')
    assert_eq "$(loginctl show-user -P Display logind-test-user)" "$tty_session"

    # ... until its controller makes it graphical (test set_type_display). The other tests change the type
    # further, so which session is the display afterwards depends on them, but the state files must agree.
    path=$(busctl --json=short call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager \
                  GetSession s "$other" | jq -r '.data[0]')
    /usr/lib/systemd/tests/unit-tests/manual/test-session-properties "$path"
    display=$(loginctl show-user -P Display logind-test-user)
    grep -x "DISPLAY=$display" "/run/systemd/users/$(id -u logind-test-user)" >/dev/null
    for s in "$tty_session" "$other"; do
        grep -x "IS_DISPLAY=$([[ "$s" == "$display" ]] && echo 1 || echo 0)" "/run/systemd/sessions/$s" >/dev/null
    done
}

testcase_inhibit_default() {
    local mode what inhibitor_out
    local -a args

    for mode in delay block; do
        args=()
        what='["idle", "shutdown", "sleep"]'
        if [[ "$mode" == delay ]]; then
            args=(--mode=delay)
            what='["shutdown", "sleep"]'
        fi

        # Query from the inhibited command so the lock is held throughout the query.
        inhibitor_out=$(systemd-inhibit "${args[@]}" --who="inhibit-default-$mode" \
            varlinkctl call --more /run/systemd/io.systemd.Login io.systemd.Login.ListInhibitors '{}')
        echo "$inhibitor_out" | jq --seq --slurp -e --arg mode "$mode" --argjson what "$what" '
            map(select(.context.Who == ("inhibit-default-" + $mode))) |
            length == 1 and all(.[]; .context.Mode == $mode and (.context.What | sort) == $what)
        ' >/dev/null
    done

    (! systemd-inhibit --mode=delay --what=idle true)
}

testcase_inhibit_empty_who_why() {
    local unit=inhibit-empty-who-why.service

    # An inhibitor with empty who/why must survive a restart of logind (i.e. deserialization from the
    # state file and re-serialization)
    systemd-run --unit="$unit" systemd-inhibit --who= --why= --what=idle --mode=block sleep infinity
    timeout 30 bash -c "until systemd-inhibit --list --no-legend --who= --why= --what=idle --mode=block | grep . >/dev/null; do sleep .5; done"

    systemctl restart systemd-logind.service
    systemctl --quiet is-active systemd-logind.service

    systemd-inhibit --list --no-legend --who= --why= --what=idle --mode=block | grep . >/dev/null
    systemctl stop "$unit"
}

teardown_polkit_details() (
    set +ex

    rm -f /etc/pam.d/logind-test-seatless /etc/polkit-1/rules.d/00-logind-test-details.rules
    systemctl try-reload-or-restart polkit.service
    cleanup_session

    return 0
)

testcase_polkit_details() {
    local uid session seatless_error
    local VARLINK_SOCKET="/run/systemd/io.systemd.Login"

    if ! command -v pkcheck >/dev/null; then
        echo "polkit is not available, skipping test ${FUNCNAME[0]}."
        return
    fi

    if [[ ! -c /dev/tty2 ]]; then
        echo "/dev/tty2 does not exist, skipping test ${FUNCNAME[0]}."
        return
    fi

    trap teardown_polkit_details EXIT

    create_session

    uid=$(id -u logind-test-user)
    session=$(loginctl --no-legend | grep -v manager | awk '$3 == "logind-test-user" { print $1 }')

    # testuser neither owns the session nor has a session of its own, so without the rules below all
    # of the operations below would be denied. Only allow them if the right details are passed.
    mkdir -p /etc/polkit-1/rules.d
    cat >/etc/polkit-1/rules.d/00-logind-test-details.rules <<EOF
polkit.addRule(function(action, subject) {
    if (subject.user != "testuser" || action.id.indexOf("org.freedesktop.login1.") != 0)
        return polkit.Result.NOT_HANDLED;

    var target_user = action.lookup("uid") == "$uid" && action.lookup("username") == "logind-test-user";
    var target_session = target_user && action.lookup("session") == "$session";
    var no_session = action.lookup("session") == undefined;
    var no_target = no_session && action.lookup("uid") == undefined && action.lookup("username") == undefined;

    if (action.id == "org.freedesktop.login1.set-user-linger" &&
        target_user && action.lookup("verb") == "enable")
        return polkit.Result.YES;
    if (action.id == "org.freedesktop.login1.lock-sessions" &&
        ((target_session && action.lookup("verb") == "lock") ||
         (no_target && action.lookup("verb") == "unlock")))
        return polkit.Result.YES;
    if (action.id == "org.freedesktop.login1.chvt" &&
        action.lookup("seat") == "seat0")
        return polkit.Result.YES;
    if (action.id == "org.freedesktop.login1.manage" &&
        target_session && action.lookup("verb") == "kill")
        return polkit.Result.YES;
    if (action.id == "org.freedesktop.login1.manage" &&
        action.lookup("verb") == "terminate" &&
        (target_session || (target_user && no_session)))
        return polkit.Result.YES;

    return polkit.Result.NO;
});
EOF
    systemctl try-reload-or-restart polkit.service

    # lock-sessions: session, uid, username, verb
    runas testuser loginctl lock-session "$session"
    (! runas testuser loginctl unlock-session "$session")
    # lock-sessions on all sessions: verb
    (! runas testuser loginctl lock-sessions)
    runas testuser loginctl unlock-sessions

    # chvt: seat
    runas testuser loginctl activate "$session"

    # Varlink authorization needs pidfd subjects.
    if systemd-analyze compare-versions "$(uname -r)" ge 6.5 &&
       systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; then
        runas testuser varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.LockSession "{\"id\":\"$session\"}"
        runas testuser varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.UnlockSession '{}'
        runas testuser varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ActivateSession "{\"id\":\"$session\"}"
        runas testuser varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.KillSession \
            "{\"id\":\"$session\",\"whom\":\"leader\",\"signal\":$(kill -l CONT)}"
    fi

    # A session without a seat is rejected before the polkit rule can deny the request.
    cat >/etc/pam.d/logind-test-seatless <<EOF
account required pam_permit.so
session required pam_systemd.so
EOF
    if seatless_error=$(systemd-run --wait --pipe -p PAMName=logind-test-seatless -p Type=exec -p User=testuser \
        varlinkctl call "$VARLINK_SOCKET" io.systemd.Login.ActivateSession '{}' 2>&1); then
        echo "Unexpectedly activated a session without a seat"
        return 1
    fi
    assert_in io.systemd.Login.NotSupported "$seatless_error"

    # set-user-linger: uid, username, verb
    (! runas testuser loginctl enable-linger root)
    runas testuser loginctl enable-linger logind-test-user
    assert_eq "$(loginctl show-user logind-test-user -P Linger)" yes
    (! runas testuser loginctl disable-linger logind-test-user)
    assert_eq "$(loginctl show-user logind-test-user -P Linger)" yes

    # manage: session, uid, username, verb
    runas testuser loginctl kill-session --signal=CONT "$session"
    (! runas testuser loginctl kill-user logind-test-user)
    runas testuser loginctl terminate-session "$session"
    # The user is kept around by lingering, so it can be terminated separately.
    runas testuser loginctl terminate-user logind-test-user
}

setup_test_user
test_write_dropin
run_testcases
run_subtests

touch /testok
