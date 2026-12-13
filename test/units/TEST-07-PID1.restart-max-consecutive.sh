#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test that RestartMaxConsecutive= stops automatic restarts once the consecutive restart counter has reached it.

UNITS=(max-consecutive-cap max-consecutive-forced max-consecutive-successful)
RUNS_DIR="$(mktemp -d)"

at_exit() {
    set +e

    systemctl stop "${UNITS[@]/%/.service}"
    systemctl reset-failed "${UNITS[@]/%/.service}"
    rm -rf "$RUNS_DIR"
}

trap at_exit EXIT

# Runs a service that appends a line to $RUNS_DIR/<unit> on each run and then executes the given shell
# script. Further arguments are passed to systemd-run.
run_service() {
    local unit="${1:?}"
    local script="${2:?}"
    shift 2

    : >"$RUNS_DIR/$unit"
    systemd-run --unit="$unit" \
                --no-block \
                -p StartLimitIntervalSec=0 \
                -p RestartSec=100ms \
                "$@" \
                sh -c "echo >>$RUNS_DIR/$unit; $script"
}

# Every run fails, so the service is restarted twice and then stays failed with the result of its last run.
run_service max-consecutive-cap "exit 1" -p Restart=always -p RestartMaxConsecutive=2
# RestartForceExitStatus= requests a restart after every run, but does not override RestartMaxConsecutive=.
# With 0, the service is never restarted.
run_service max-consecutive-forced "exit 3" -p RestartForceExitStatus=3 -p RestartMaxConsecutive=0
# Every start is successful, so the consecutive restart counter never reaches RestartMaxConsecutive=.
run_service max-consecutive-successful "systemd-notify --ready; exit 1" \
            -p Type=notify -p NotifyAccess=all -p Restart=always -p RestartMaxConsecutive=1

# The SubState is "failed" only once the service manager has given up restarting the service.
gave_up() {
    [[ "$(systemctl show -P SubState "${1:?}.service")" == failed ]]
}
for unit in max-consecutive-cap max-consecutive-forced; do
    timeout 60 bash -c "$(declare -f gave_up); until gave_up $unit; do sleep 0.5; done"
done

(( $(wc -l <"$RUNS_DIR/max-consecutive-cap") == 3 ))
[[ "$(systemctl show -P Result max-consecutive-cap.service)" == exit-code ]]

(( $(wc -l <"$RUNS_DIR/max-consecutive-forced") == 1 ))

# systemd-journald.service does not set RestartMaxConsecutive=.
[[ "$(systemctl show -P RestartMaxConsecutive systemd-journald.service)" == infinity ]]

# Without successful starts, RestartMaxConsecutive=1 would allow at most two runs.
timeout 60 bash -c "until [[ \$(wc -l <$RUNS_DIR/max-consecutive-successful) -ge 3 ]]; do sleep 0.5; done"
