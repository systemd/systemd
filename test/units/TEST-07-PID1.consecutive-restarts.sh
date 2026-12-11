#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test that the restart delay follows the consecutive restart counter, and that a successful start, as
# defined by StartSuccessSec=, resets it.
# Issue: https://github.com/systemd/systemd/issues/43813

UNITS=(consecutive-notify-ready consecutive-notify-never-ready consecutive-notify-short
       consecutive-notify-short-direct consecutive-reset-timer consecutive-reset-reload consecutive-default)
RUNS_DIR="$(mktemp -d)"
DROPIN_DIR=/run/systemd/system/consecutive-reset-reload.service.d

at_exit() {
    set +e

    systemctl stop "${UNITS[@]/%/.service}"
    systemctl reset-failed "${UNITS[@]/%/.service}"
    rm -rf "$RUNS_DIR" "$DROPIN_DIR"
    systemctl daemon-reload
}

trap at_exit EXIT

# Runs a service that records each of its runs as a line in $RUNS_DIR/<unit> and then executes the given
# shell script. The first consecutive restart waits 100ms; every later one waits 1h.
run_service() {
    local unit="${1:?}"
    local script="${2:?}"
    shift 2

    : >"$RUNS_DIR/$unit"
    # Without --no-block, systemd-run fails if the first run of a Type=notify service fails before it
    # becomes ready.
    systemd-run --unit="$unit" \
                --no-block \
                -p StartLimitIntervalSec=0 \
                -p Restart=always \
                -p RestartSec=100ms \
                -p RestartSteps=1 \
                -p RestartMaxDelaySec=1h \
                "$@" \
                sh -c "echo >>$RUNS_DIR/$unit; $script"
}

# With Type=notify, StartSuccessSec= defaults to 0, so READY=1 makes a start successful, and every restart
# waits 100ms.
run_service consecutive-notify-ready "systemd-notify --ready; exit 1" -p Type=notify -p NotifyAccess=all

# No start is successful, so the second restart waits 1h.
run_service consecutive-notify-never-ready "exit 1" -p Type=notify
# Each run becomes ready and fails before StartSuccessSec= has passed. Its start is not successful, even
# after StartSuccessSec= has passed since it became ready.
NOTIFY_SHORT=(-p Type=notify -p NotifyAccess=all -p StartSuccessSec=3s)
run_service consecutive-notify-short "systemd-notify --ready; exit 1" "${NOTIFY_SHORT[@]}"
run_service consecutive-notify-short-direct "systemd-notify --ready; exit 1" "${NOTIFY_SHORT[@]}" -p RestartMode=direct

systemd-run --unit=consecutive-default sleep infinity
# StartSuccessSec= defaults to 5min for Type=simple.
[[ "$(systemctl show -P StartSuccessUSec consecutive-default.service)" == 5min ]]

# If there is a third run, the second restart waited 100ms. A successful start does not reset NRestarts.
timeout 60 bash -c "until [[ \$(wc -l <$RUNS_DIR/consecutive-notify-ready) -ge 3 ]]; do sleep 0.5; done"
(( $(systemctl show -P NRestarts consecutive-notify-ready.service) >= 2 ))
systemctl stop consecutive-notify-ready.service

# NRestarts is only incremented when the restart happens. If the unit waits for a restart and NRestarts
# is 1, the second run failed. RestartUSecNext is 1h only if the consecutive restart counter is not 0.
waits_for_second_restart() {
    local unit="${1:?}"

    [[ "$(systemctl show -P SubState "$unit.service")" == auto-restart ]] &&
        (( $(systemctl show -P NRestarts "$unit.service") == 1 )) &&
        (( $(systemctl show -P NConsecutiveRestarts "$unit.service") == 1 )) &&
        [[ "$(systemctl show -P RestartUSecNext "$unit.service")" == 1h ]]
}
NOT_RESET=(consecutive-notify-never-ready consecutive-notify-short consecutive-notify-short-direct)
for unit in "${NOT_RESET[@]}"; do
    timeout 60 bash -c "$(declare -f waits_for_second_restart); until waits_for_second_restart $unit; do sleep 0.5; done"
done
# Let StartSuccessSec= pass since the second runs became ready.
sleep 3
for unit in "${NOT_RESET[@]}"; do
    waits_for_second_restart "$unit"
    systemctl stop "$unit.service"
done

# Prints a script for the given unit whose first run fails right away, and whose second run keeps running.
second_run_keeps_running() {
    echo "if [ \$(wc -l <$RUNS_DIR/${1:?}) -eq 1 ]; then exit 1; fi; sleep infinity"
}

# The start becomes successful while the service is running.
run_service consecutive-reset-timer "$(second_run_keeps_running consecutive-reset-timer)" -p StartSuccessSec=3s
timeout 60 bash -c "until (( \$(systemctl show -P NRestarts consecutive-reset-timer.service) == 1 && \$(systemctl show -P NConsecutiveRestarts consecutive-reset-timer.service) == 0 )); do sleep 0.5; done"
[[ "$(systemctl show -P RestartUSecNext consecutive-reset-timer.service)" == 100ms ]]

# The consecutive restart counter survives a daemon-reload. Once the service has been active for longer than
# a new StartSuccessSec=, the next daemon-reload resets it.
run_service consecutive-reset-reload "$(second_run_keeps_running consecutive-reset-reload)" -p StartSuccessSec=1h
timeout 60 bash -c "until [[ \$(systemctl show -P SubState consecutive-reset-reload.service) == running && \$(systemctl show -P NRestarts consecutive-reset-reload.service) == 1 ]]; do sleep 0.5; done"
systemctl daemon-reload
(( $(systemctl show -P NConsecutiveRestarts consecutive-reset-reload.service) == 1 ))
sleep 1
mkdir -p "$DROPIN_DIR"
printf '[Service]\nStartSuccessSec=1s\n' >"$DROPIN_DIR/start-success.conf"
systemctl daemon-reload
(( $(systemctl show -P NConsecutiveRestarts consecutive-reset-reload.service) == 0 ))
