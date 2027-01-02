#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Test $STOP_MOTIVATION in ExecStop=/ExecStopPost=, and the value enqueued with SIGTERM

at_exit() {
    set +e

    # Make sure the blocking ExecStop= of stop-motivation-waiting.service returns
    touch /run/stop-motivation-waiting.go
    touch /run/stop-motivation-slow.go
    touch /run/stop-motivation-precedence.go
    for u in stop-motivation-{env,waiting,sigqueue,sigint,always,clean,failure,failure-start,prevent,force,pending,slow,precedence,auto-sigqueue}.service; do
        systemctl stop "$u"
    done
    systemctl reset-failed "stop-motivation-*.service"
    systemctl stop "user@$(id -u testuser).service"
    rm -rf /tmp/record-stop-motivation.sh /tmp/receive-sigterm.py /run/stop-motivation-*
}

trap at_exit EXIT

cat >/tmp/record-stop-motivation.sh <<'EOF'
#!/usr/bin/env bash
echo "${STOP_MOTIVATION:-unset}" >>"$1"
EOF
chmod +x /tmp/record-stop-motivation.sh

# A restart job is reported as "restart" to both ExecStop= and ExecStopPost=, a plain stop not at all
systemd-run --unit=stop-motivation-env.service -p Type=exec \
    -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-env" \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-env" \
    sleep infinity
systemctl restart stop-motivation-env.service
systemctl stop stop-motivation-env.service
diff <(printf 'restart\nrestart\nunset\nunset\n') /run/stop-motivation-env

# Cleaning up after a failed start is not a restart
(! systemd-run --unit=stop-motivation-fail.service --wait -p Type=oneshot \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-fail" \
    false)
diff <(echo unset) /run/stop-motivation-fail

# A start job enqueued while the unit is stopping waits for the stop to complete, and is reported as
# "restart" too. The first ExecStop= blocks until the start job is enqueued, so that the second one and
# ExecStopPost= are spawned while it is waiting.
systemd-run --unit=stop-motivation-waiting.service -p Type=exec \
    -p ExecStop="bash -c 'until [[ -e /run/stop-motivation-waiting.go ]]; do sleep .1; done'" \
    -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-waiting" \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-waiting" \
    sleep infinity
systemctl stop --no-block stop-motivation-waiting.service
# shellcheck disable=SC2016
timeout 30 bash -c 'until [[ "$(systemctl show -P ActiveState stop-motivation-waiting.service)" == deactivating ]]; do sleep .1; done'
systemctl start --no-block stop-motivation-waiting.service
systemctl list-jobs stop-motivation-waiting.service | grep -E "stop-motivation-waiting\.service +start +waiting" >/dev/null
touch /run/stop-motivation-waiting.go
timeout 30 bash -c 'until systemctl is-active stop-motivation-waiting.service; do sleep .1; done'
diff <(printf 'restart\nrestart\n') /run/stop-motivation-waiting

# If no job is queued but Restart= requests an automatic restart this is reported as "auto-restart"
run_auto_restart_service() {
    local name="${1:?}"
    shift

    systemd-run --unit="stop-motivation-$name.service" \
        -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-$name" \
        -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-$name" \
        "$@"
}

wait_for_lines() {
    timeout 30 bash -c "until [[ -e '/run/stop-motivation-$1' && \$(wc -l <'/run/stop-motivation-$1') -ge $2 ]]; do sleep .1; done"
}

# The main process is terminated behind the service manager's back, and then the service is stopped explicitly
run_auto_restart_service always -p Restart=always -p RestartSec=100ms sleep infinity
systemctl kill --kill-whom=main stop-motivation-always.service
timeout 30 bash -c "until [[ \$(systemctl show -P NRestarts stop-motivation-always.service) -ge 1 ]] && systemctl is-active stop-motivation-always.service; do sleep .1; done"
systemctl stop stop-motivation-always.service
diff <(printf 'auto-restart\nauto-restart\nunset\nunset\n') /run/stop-motivation-always

# An explicit restart is reported as "restart", even if Restart= is configured
run_auto_restart_service always -p Restart=always sleep infinity
rm /run/stop-motivation-always
systemctl restart stop-motivation-always.service
diff <(printf 'restart\nrestart\n') /run/stop-motivation-always
systemctl stop stop-motivation-always.service

# If a start job is queued while the service is stopping and an automatic restart is due too, the job takes
# precedence. The first ExecStop= is spawned before the start job is queued and blocks until that happened, the
# other stop programs are spawned while it is waiting.
systemd-run --unit=stop-motivation-precedence.service -p Restart=always -p RestartSec=100ms \
    -p ExecStop="bash -c '/tmp/record-stop-motivation.sh /run/stop-motivation-precedence; until [[ -e /run/stop-motivation-precedence.go ]]; do sleep .1; done'" \
    -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-precedence" \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-precedence" \
    sleep infinity
systemctl kill --kill-whom=main stop-motivation-precedence.service
wait_for_lines precedence 1
systemctl start --no-block stop-motivation-precedence.service
systemctl list-jobs stop-motivation-precedence.service | grep -E "stop-motivation-precedence\.service +start +waiting" >/dev/null
touch /run/stop-motivation-precedence.go
timeout 30 bash -c 'until systemctl is-active stop-motivation-precedence.service; do sleep .1; done'
diff <(printf 'auto-restart\nrestart\nrestart\n') /run/stop-motivation-precedence
systemctl stop stop-motivation-precedence.service

# No automatic restart on clean exit with Restart=on-failure
run_auto_restart_service clean -p Restart=on-failure true
wait_for_lines clean 2
diff <(printf 'unset\nunset\n') /run/stop-motivation-clean

# ExecStop= is not run if the main process failed, hence this only covers ExecStopPost=
run_auto_restart_service failure -p Restart=on-failure -p RestartSec=1h false
wait_for_lines failure 1
systemctl stop stop-motivation-failure.service
diff <(echo auto-restart) /run/stop-motivation-failure

# The same if the service fails while its start job is still running
(! run_auto_restart_service failure-start -p Type=oneshot -p Restart=on-failure -p RestartSec=1h false)
wait_for_lines failure-start 1
systemctl stop stop-motivation-failure-start.service
diff <(echo auto-restart) /run/stop-motivation-failure-start

run_auto_restart_service prevent -p Restart=on-failure -p RestartPreventExitStatus=1 false
wait_for_lines prevent 1
diff <(echo unset) /run/stop-motivation-prevent

run_auto_restart_service force -p RestartForceExitStatus=1 -p RestartSec=1h false
wait_for_lines force 1
systemctl stop stop-motivation-force.service
diff <(echo auto-restart) /run/stop-motivation-force

# If the main process exits while a stop job is queued but still waits for another unit, there's no automatic
# restart
run_auto_restart_service pending -p Restart=always -p RestartSec=100ms sleep infinity
systemd-run --unit=stop-motivation-slow.service -p Type=exec \
    -p After=stop-motivation-pending.service \
    -p ExecStop="bash -c 'until [[ -e /run/stop-motivation-slow.go ]]; do sleep .1; done'" \
    sleep infinity
systemctl stop --no-block stop-motivation-pending.service stop-motivation-slow.service
timeout 30 bash -c "until [[ \$(systemctl show -P ActiveState stop-motivation-slow.service) == deactivating ]]; do sleep .1; done"
systemctl is-active stop-motivation-pending.service
systemctl kill --kill-whom=main stop-motivation-pending.service
wait_for_lines pending 2
diff <(printf 'unset\nunset\n') /run/stop-motivation-pending
timeout 30 bash -c "until [[ \$(systemctl show -P ActiveState stop-motivation-pending.service) == inactive ]]; do sleep .1; done"
touch /run/stop-motivation-slow.go

# A user manager that is told by the system manager that the system goes down passes that on to its own
# services, otherwise it reports "exit"
testuser_uid="$(id -u testuser)"
install -d -o testuser /run/stop-motivation-user

run_user_service() {
    systemctl start "user@$testuser_uid.service"
    rm -f /run/stop-motivation-user/env
    systemd-run --user --machine=testuser@.host --unit=stop-motivation-user.service -p Type=exec "$@" \
        -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-user/env" \
        -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-user/env" \
        sleep infinity
}

run_user_service
systemctl stop "user@$testuser_uid.service"
diff <(printf 'exit\nexit\n') /run/stop-motivation-user/env

# 4101 (i.e. 0x1005) means "reboot". Note that "systemctl kill --kill-value=" only supports realtime signals,
# hence use the kill binary (not the shell built-in, which cannot enqueue values).
run_user_service
env kill -s TERM -q 4101 "$(systemctl show -P MainPID "user@$testuser_uid.service")"
timeout 30 bash -c "until [[ \$(systemctl show -P ActiveState user@$testuser_uid.service) == inactive ]]; do sleep .1; done"
diff <(printf 'reboot\nreboot\n') /run/stop-motivation-user/env

# This has to survive reexecution of the user manager (triggered via SIGRTMIN+25) while it is exiting
cat >/run/stop-motivation-user/reexec.sh <<'EOF'
#!/usr/bin/env bash
set -e
kill -s RTMIN+25 "$MANAGERPID"
sleep 2
EOF
chmod +x /run/stop-motivation-user/reexec.sh
run_user_service -p ExecStop=/run/stop-motivation-user/reexec.sh
env kill -s TERM -q 4101 "$(systemctl show -P MainPID "user@$testuser_uid.service")"
timeout 30 bash -c "until [[ \$(systemctl show -P ActiveState user@$testuser_uid.service) == inactive ]]; do sleep .1; done"
diff <(printf 'reboot\nreboot\n') /run/stop-motivation-user/env

if ! command -v python3 >/dev/null; then
    echo "python3 not available, skipping SIGTERM checks."
    exit 0
fi

create_receive_sigterm_script /tmp/receive-sigterm.py

wait_ready() {
    timeout 30 bash -c 'until [[ -e /run/stop-motivation-main.ready && -e /run/stop-motivation-child.ready ]]; do sleep .1; done'
}

# The main process is signalled directly, the child via the cgroup, both have to get the value. On restart
# RestartKillSignal= is unset and hence falls back to KillSignal=, i.e. SIGTERM.
systemd-run --unit=stop-motivation-sigqueue.service -p Type=exec \
    bash -c 'python3 /tmp/receive-sigterm.py /run/stop-motivation-child & exec python3 /tmp/receive-sigterm.py /run/stop-motivation-main'
wait_ready

# SI_QUEUE is -1, and 0x1000 means "restart"
rm /run/stop-motivation-{main,child}.ready
systemctl restart stop-motivation-sigqueue.service
wait_ready
diff <(echo "-1 0x1000") /run/stop-motivation-main
diff <(echo "-1 0x1000") /run/stop-motivation-child

# Signals other than SIGTERM never carry a value, even if there is a motivation
rm /run/stop-motivation-{main,child}{,.ready}
systemd-run --unit=stop-motivation-sigint.service -p Type=exec -p RestartKillSignal=SIGINT \
    bash -c 'python3 /tmp/receive-sigterm.py /run/stop-motivation-child SIGINT & exec python3 /tmp/receive-sigterm.py /run/stop-motivation-main SIGINT'
wait_ready
systemctl restart stop-motivation-sigint.service
diff <(echo "0 0x0") /run/stop-motivation-main
diff <(echo "0 0x0") /run/stop-motivation-child
systemctl stop stop-motivation-sigint.service

# Without motivation a plain kill() is used, i.e. SI_USER, which is 0
rm /run/stop-motivation-{main,child}
systemctl stop stop-motivation-sigqueue.service
diff <(echo "0 0x0") /run/stop-motivation-main
diff <(echo "0 0x0") /run/stop-motivation-child

# On automatic restart the processes left in the cgroup get "auto-restart", i.e. 0x1008
rm -f /run/stop-motivation-child{,.ready}
systemd-run --unit=stop-motivation-auto-sigqueue.service -p Type=exec -p Restart=always -p RestartSec=1h \
    bash -c 'python3 /tmp/receive-sigterm.py /run/stop-motivation-child & exec sleep infinity'
timeout 30 bash -c 'until [[ -e /run/stop-motivation-child.ready ]]; do sleep .1; done'
systemctl kill --kill-whom=main stop-motivation-auto-sigqueue.service
timeout 30 bash -c 'until [[ -s /run/stop-motivation-child ]]; do sleep .1; done'
diff <(echo "-1 0x1008") /run/stop-motivation-child
systemctl stop stop-motivation-auto-sigqueue.service
