#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test that RestartResetSec= resets the restart counter of a service that was active long enough.
# Issue: https://github.com/systemd/systemd/issues/43813

UNITS=(restart-reset-stop-post restart-reset-direct restart-reset-control restart-reset-never-active)
RUNS_DIR="$(mktemp -d)"

at_exit() {
    set +e

    systemctl stop "${UNITS[@]/%/.service}"
    systemctl reset-failed "${UNITS[@]/%/.service}"
    rm -rf "$RUNS_DIR"
}

trap at_exit EXIT

# Runs a service that records each of its runs as a line in $RUNS_DIR/<unit> and then executes the given
# shell script. The first restart waits 100ms, every later one waits 1h, unless the restart counter was
# reset in between.
run_service() {
    local unit="${1:?}"
    local script="${2:?}"
    shift 2

    : >"$RUNS_DIR/$unit"
    systemd-run --unit="$unit" \
                -p StartLimitIntervalSec=0 \
                -p Restart=always \
                -p RestartSec=100ms \
                -p RestartSteps=1 \
                -p RestartMaxDelaySec=1h \
                "$@" \
                sh -c "echo >>$RUNS_DIR/$unit; $script"
}

# Each run is active for 2s and then fails.
FAIL_AFTER_2S='sleep 2; exit 1'

# Leaves the active state through ExecStopPost=, before the service manager decides to restart it.
run_service restart-reset-stop-post "$FAIL_AFTER_2S" -p RestartResetSec=1s -p ExecStopPost=true
# Goes directly from the active state to the restart.
run_service restart-reset-direct "$FAIL_AFTER_2S" -p RestartResetSec=1s -p RestartMode=direct
# Never active long enough, so its second restart waits 1h.
run_service restart-reset-control "$FAIL_AFTER_2S" -p RestartResetSec=1h
# The first run becomes active and fails right away. The second run fails after 2s without ever becoming
# active, so its second restart waits 1h, even though more than RestartResetSec= has passed since the
# first run became active.
run_service restart-reset-never-active \
            "if [ \$(wc -l <$RUNS_DIR/restart-reset-never-active) -eq 1 ]; then systemd-notify --ready; exit 1; fi; $FAIL_AFTER_2S" \
            -p RestartResetSec=1s -p Type=notify -p NotifyAccess=all

# If there is a third run, the second restart used the short delay.
for unit in restart-reset-stop-post restart-reset-direct; do
    timeout 60 bash -c "until [[ \$(wc -l <$RUNS_DIR/$unit) -ge 3 ]]; do sleep 0.5; done"
done

# The restart counter is only incremented when the restart happens. If the unit waits for a restart and
# the counter is 1, the second run failed and the counter was not reset.
waits_for_second_restart() {
    local unit="${1:?}"

    [[ "$(systemctl show -P SubState "$unit.service")" == auto-restart ]] &&
        (( $(systemctl show -P NRestarts "$unit.service") == 1 ))
}
for unit in restart-reset-control restart-reset-never-active; do
    timeout 60 bash -c "$(declare -f waits_for_second_restart); until waits_for_second_restart $unit; do sleep 0.5; done"
    (( $(wc -l <"$RUNS_DIR/$unit") == 2 ))
done
