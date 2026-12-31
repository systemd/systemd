#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if ! cgroupfs_supports_user_xattrs; then
    echo "CGroup does not support user xattrs, skipping LogFilterPatterns= tests."
    exit 77
fi

# Unfortunately, journalctl -I/--invocation= is unstable when debug logging is enabled on service manager.
SAVED_LOG_LEVEL=$(systemctl log-level)
systemctl log-level info

NEEDS_RELOAD=

add_logs_filtering_override() {
    local unit="${1:?}"
    local override_name="${2:?}"
    local log_filter="${3:-}"

    mkdir -p "/run/systemd/system/$unit.d/"
    echo -ne "[Service]\nLogFilterPatterns=$log_filter" >"/run/systemd/system/$unit.d/$override_name.conf"
    NEEDS_RELOAD=1
}

# Stores the collected log lines in $LOGS. Run as a normal command (not in command substitution),
# so that errexit catches a failing setup step (daemon-reload/start) instead of it being swallowed
# and mistaken for "no logs"; only the final journalctl output is captured.
run_service_and_fetch_logs() {
    local unit="${1:?}"

    if [[ -n "$NEEDS_RELOAD" ]]; then
        systemctl daemon-reload
        NEEDS_RELOAD=
    fi

    systemctl start "$unit"
    journalctl --sync
    LOGS="$(journalctl -q -u "$unit" -I -p notice)"
}

at_exit() {
    rm -rf /run/systemd/system/{logs-filtering,delegated-cgroup-filtering}.service.d
    rm -f /run/systemd/system/logs-filtering-budget.service /run/logs-filtering-budget.sh
    systemctl daemon-reload
}

trap at_exit EXIT

test_service() {
    service="${1:?}"

    # Accept all log messages
    add_logs_filtering_override "$service" "00-reset" ""
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    add_logs_filtering_override "$service" "01-allow-all" ".*"
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    # Discard all log messages
    add_logs_filtering_override "$service" "02-discard-all" "~.*"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]

    # Accept all test messages
    add_logs_filtering_override "$service" "03-reset" ""
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    # Discard all test messages
    add_logs_filtering_override "$service" "04-discard-gg" "~.*gg.*"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]

    # Deny filter takes precedence
    add_logs_filtering_override "$service" "05-allow-all-but-too-late" ".*"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]

    # Use tilde in a deny pattern
    add_logs_filtering_override "$service" "06-reset" ""
    add_logs_filtering_override "$service" "07-prevent-tilde" "~~more~"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]

    # Only allow a pattern that won't be matched
    add_logs_filtering_override "$service" "08-reset" ""
    add_logs_filtering_override "$service" "09-allow-only-non-existing" "non-existing string"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]

    # Allow a pattern starting with a tilde
    add_logs_filtering_override "$service" "10-allow-with-escape-char" "\\\\x7emore~"
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    add_logs_filtering_override "$service" "11-reset" ""
    add_logs_filtering_override "$service" "12-allow-with-spaces" "foo bar"
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    add_logs_filtering_override "$service" "13-reset" ""
    add_logs_filtering_override "$service" "14-exclude-head" "~^Logging"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]

    add_logs_filtering_override "$service" "15-reset" ""
    add_logs_filtering_override "$service" "16-exclude-head-no-match" "~^foo"
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    add_logs_filtering_override "$service" "17-reset" ""
    add_logs_filtering_override "$service" "18-include-head" "^Logging"
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    add_logs_filtering_override "$service" "19-reset" ""
    add_logs_filtering_override "$service" "20-include-head-no-match" "^foo"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]
}

test_delegate() {
    local service="${1:?}"

    add_logs_filtering_override "$service" "00-allow-all" ".*"
    run_service_and_fetch_logs "$service"
    [[ -n "$LOGS" ]]

    add_logs_filtering_override "$service" "01-discard-hello" "~hello"
    run_service_and_fetch_logs "$service"
    [[ -z "$LOGS" ]]
}

test_budget() {
    local service="logs-filtering-budget.service"

    # The process the stdout stream was opened by exits early on, i.e. journald cannot read the patterns again
    # later. Wait for the first message to be processed before that, so that it can read them at least once.
    cat >/run/logs-filtering-budget.sh <<'EOF'
#!/usr/bin/env bash
set -e

echo "first"
journalctl --sync

(
    # Make sure our parent is gone, and that the cached metadata is considered outdated
    sleep 3
    printf '%sz\n' "$(head -c 20000 /dev/zero | tr '\0' a)"
    journalctl --sync
    # Wait until filtering is resumed
    sleep 3
    echo "second z"
    echo "last"
    journalctl --sync
) &
EOF
    chmod +x /run/logs-filtering-budget.sh

    # The deny pattern matches everything that contains a "z", but takes excessively long to get there for the
    # long line.
    cat >"/run/systemd/system/$service" <<'EOF'
[Service]
Type=forking
ExecStart=/run/logs-filtering-budget.sh
SyslogLevel=notice
LogLevelMax=info
LogFilterPatterns=~(a+)+[xy]|z
EOF
    systemctl daemon-reload
    systemctl start "$service"
    timeout 60 bash -c "while systemctl --quiet is-active '$service'; do sleep .5; done"
    journalctl --sync

    journalctl -q -u "$service" -I -o cat | grep -x "first" >/dev/null
    # The message is kept if we run out of budget
    journalctl -q -u "$service" -I -o cat | grep -xE "a+z" >/dev/null
    # And afterwards filtering is resumed
    (! journalctl -q -u "$service" -I -o cat | grep -x "second z" >/dev/null)
    journalctl -q -u "$service" -I -o cat | grep -x "last" >/dev/null
}

test_service logs-filtering.service
test_service logs-filtering-syslog.service
test_delegate delegated-cgroup-filtering.service
test_budget

systemctl log-level "$SAVED_LOG_LEVEL"
