#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Regression test for a reload-vs-stop race: when a stop job interrupts a still-running
# ExecReload= control process, the service manager terminates it with the stop signal.
# Its death by that signal must not be considered a failure of the service, and the
# remaining ExecReload= commands must not be started.

UNIT_NAME="TEST-07-PID1-reload-interrupted-by-stop-$RANDOM"
MARKER=/run/$UNIT_NAME.marker

at_exit() {
    set +e
    systemctl stop --no-block "$UNIT_NAME"
    systemctl reset-failed "$UNIT_NAME"
    rm -f /run/systemd/system/"$UNIT_NAME.service" "$MARKER"
    systemctl daemon-reload
}

trap at_exit EXIT

# Test with and without the '-' prefix (ignore failure) on the first command. With the
# prefix, the killed command is already considered successful on its own, hence only the
# bookkeeping around the sent signal prevents the next command from being started.
for first_reload_command in "sleep infinity" "-sleep infinity"; do
    cat >/run/systemd/system/"$UNIT_NAME.service" <<EOF
[Service]
ExecStart=sleep infinity
# The first command blocks until the stop job kills it. The second command must never
# run in that case, hence let's check the marker file is not created.
ExecReload=$first_reload_command
ExecReload=touch $MARKER
EOF

    systemctl daemon-reload
    systemctl start "$UNIT_NAME"

    # Start a reload asynchronously, and wait until the first ExecReload= command is running.
    systemctl reload --no-block "$UNIT_NAME"
    timeout 30 bash -c "until [[ \$(systemctl show '$UNIT_NAME' -P SubState) == reload ]]; do sleep .1; done"
    assert_neq "$(systemctl show "$UNIT_NAME" -P ControlPID)" "0"

    # Interrupt the reload with a stop job. The reload job is cancelled, and both the main
    # and the control processes are killed with SIGTERM.
    systemctl stop "$UNIT_NAME"

    # The service must be cleanly stopped, not failed.
    assert_unit_state "$UNIT_NAME" inactive dead
    assert_eq "$(systemctl show "$UNIT_NAME" -P Result)" "success"

    # The second ExecReload= command must not have been started.
    [[ ! -e "$MARKER" ]]
done
