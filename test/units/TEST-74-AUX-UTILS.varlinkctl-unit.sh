#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh

expect_set_properties_invalid_parameter() {
    local payload="$1" field="$2"
    varlinkctl call --graceful=org.varlink.service.InvalidParameter \
                    /run/systemd/io.systemd.Manager io.systemd.Unit.SetProperties "$payload" \
        | jq -e --arg f "$field" '.parameter == $f' >/dev/null
}

expect_set_properties_property_not_supported() {
    local payload="$1" field="$2"
    varlinkctl call --graceful=io.systemd.Unit.PropertyNotSupported \
                    /run/systemd/io.systemd.Manager io.systemd.Unit.SetProperties "$payload" \
        | jq -e --arg f "$field" '.property == $f' >/dev/null
}

testcase_list() {
    # test io.systemd.Unit
    varlinkctl info /run/systemd/io.systemd.Manager
    varlinkctl introspect /run/systemd/io.systemd.Manager io.systemd.Unit
    varlinkctl --more call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"name": "multi-user.target"}'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"pid": {"pid": 1}}'
    (! varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' |& grep "called without 'more' flag" >/dev/null)
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"name": "init.scope", "pid": {"pid": 1}}'
    (! varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"name": ""}')
    (! varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"name": "non-existent.service"}')
    (! varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"pid": {"pid": -1}}' )
    (! varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"name": "multi-user.target", "pid": {"pid": 1}}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"cgroup": "/init.scope"}'
    invocation_id="$(systemctl show -P InvocationID systemd-journald.service)"
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "{\"invocationID\": \"$invocation_id\"}"
}

testcase_set_properties() {
    varlinkctl call --graceful=io.systemd.Unit.NoSuchUnit /run/systemd/io.systemd.Manager io.systemd.Unit.SetProperties '{"runtime": true, "name": "non-existent.service", "properties": {"Markers": ["needs-restart"]}}' |& grep "io.systemd.Unit.NoSuchUnit"

    expect_set_properties_property_not_supported \
        '{"runtime":false,"name":"systemd-journald.service","properties":{"Markers":["needs-restart"]}}' \
        "runtime"
    [[ -z "$(systemctl show -P Markers systemd-journald.service)" ]]

    expect_set_properties_invalid_parameter \
        '{"runtime":true,"name":"systemd-journald.service","properties":{"Markers":["needs-restart","invalid"]}}' \
        "properties.Markers"
    [[ -z "$(systemctl show -P Markers systemd-journald.service)" ]]

    expect_set_properties_invalid_parameter \
        '{"properties":{"Markers":[]},"runtime":true,"name":"bad/unit.service"}' \
        "name"
}

testcase_contexts() {
    # test for KillContext
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List '{"pid": {"pid": 0}}' | jq -e '.context.Kill'
    # test for AutomountContext/Runtime
    automount_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "automount" and .runtime.LoadState == "loaded") .context.ID // empty' | tail -n 1)
    test -n "$automount_id"
    # Use jq to JSON-encode the unit name as it may contain backslash escapes (e.g. \x2d) that
    # are not valid JSON escape sequences and would be rejected by varlinkctl's JSON parser.
    automount_params=$(jq -cn --arg name "$automount_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$automount_params" | jq -e '.context.Automount'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$automount_params" | jq -e '.runtime.Automount'
    # test for MountContext/Runtime (skip volatile run-user-*.mount to avoid GC race)
    mount_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "mount" and .runtime.LoadState == "loaded" and (.context.ID | startswith("run-user-") | not)) .context.ID // empty' | tail -n 1)
    test -n "$mount_id"
    mount_params=$(jq -cn --arg name "$mount_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$mount_params" | jq -e '.context.Mount'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$mount_params" | jq -e '.runtime.Mount'
    # test for PathContext/Runtime
    path_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "path" and .runtime.LoadState == "loaded") .context.ID // empty' | tail -n 1)
    test -n "$path_id"
    path_params=$(jq -cn --arg name "$path_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$path_params" | jq -e '.context.Path'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$path_params" | jq -e '.runtime.Path'
    # test for ServiceContext/Runtime (skip volatile user@*/user-runtime-dir@* to avoid GC race)
    service_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "service" and .runtime.LoadState == "loaded" and (.context.ID | test("^(user|user-runtime-dir)@") | not)) .context.ID // empty' | tail -n 1)
    test -n "$service_id"
    service_params=$(jq -cn --arg name "$service_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$service_params" | jq -e '.context.Service'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$service_params" | jq -e '.runtime.Service'
    # test for ScopeContext/Runtime (skip volatile session-*.scope to avoid GC race)
    scope_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "scope" and .runtime.LoadState == "loaded" and (.context.ID | startswith("session-") | not)) .context.ID // empty' | tail -n 1)
    test -n "$scope_id"
    scope_params=$(jq -cn --arg name "$scope_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$scope_params" | jq -e '.context.Scope'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$scope_params" | jq -e '.runtime.Scope'
    # test for SocketContext/Runtime
    socket_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "socket" and .runtime.LoadState == "loaded") .context.ID // empty' | tail -n 1)
    test -n "$socket_id"
    socket_params=$(jq -cn --arg name "$socket_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$socket_params" | jq -e '.context.Socket'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$socket_params" | jq -e '.runtime.Socket'
    # test for SwapContext/Runtime (swap units may not be present on all systems)
    swap_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "swap" and .runtime.LoadState == "loaded") .context.ID // empty' | tail -n 1)
    if test -n "$swap_id"; then
        swap_params=$(jq -cn --arg name "$swap_id" '{name: $name}')
        varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$swap_params" | jq -e '.context.Swap'
        varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$swap_params" | jq -e '.runtime.Swap'
    fi
    # test for TimerContext/Runtime
    timer_id=$(varlinkctl call --collect /run/systemd/io.systemd.Manager io.systemd.Unit.List '{}' | jq -r '.[] | select(.context.Type == "timer" and .runtime.LoadState == "loaded") .context.ID // empty' | tail -n 1)
    test -n "$timer_id"
    timer_params=$(jq -cn --arg name "$timer_id" '{name: $name}')
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$timer_params" | jq -e '.context.Timer'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.List "$timer_params" | jq -e '.runtime.Timer'
}

expect_kill_invalid_parameter() {
    local payload="$1" field="$2"
    varlinkctl call --graceful=org.varlink.service.InvalidParameter \
                    /run/systemd/io.systemd.Manager io.systemd.Unit.Kill "$payload" \
        | jq -e --arg f "$field" '.parameter == $f' >/dev/null
}

testcase_kill() {
    local unit="varlinkctl-kill-$RANDOM.service" marker="/tmp/varlinkctl-kill-$RANDOM"
    local term usr1 rtmin

    term="$(kill -l TERM)"
    usr1="$(kill -l USR1)"
    rtmin="$(kill -l RTMIN)"

    # shellcheck disable=SC2064
    trap "systemctl stop '$unit' || :; rm -f '$marker'.*" RETURN

    varlinkctl call --graceful=io.systemd.Unit.NoSuchUnit /run/systemd/io.systemd.Manager io.systemd.Unit.Kill \
        "{\"name\": \"non-existent.service\", \"signal\": $term}" |& grep "io.systemd.Unit.NoSuchUnit"

    systemd-run --unit="$unit" --service-type=exec \
        bash -c "trap 'touch $marker.usr1' USR1; trap 'touch $marker.rtmin' RTMIN; touch $marker.ready; while :; do sleep 0.1; done"
    timeout 10 bash -c "until [[ -e '$marker.ready' ]]; do sleep 0.1; done"

    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": \"TERM\"}" "signal"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": 0}" "signal"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": 12345}" "signal"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": $term, \"value\": 1}" "value"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": $rtmin, \"whom\": \"cgroup\", \"value\": 1}" "value"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": $rtmin, \"subgroup\": \"foo\", \"value\": 1}" "value"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": $term, \"whom\": \"main\", \"subgroup\": \"foo\"}" "subgroup"
    expect_kill_invalid_parameter "{\"name\": \"$unit\", \"signal\": $term, \"whom\": \"cgroup\", \"subgroup\": \"../foo\"}" "subgroup"

    varlinkctl call --graceful=io.systemd.Unit.NoSuchProcess /run/systemd/io.systemd.Manager io.systemd.Unit.Kill \
        "{\"name\": \"$unit\", \"signal\": $usr1, \"whom\": \"control_fail\"}" |& grep "io.systemd.Unit.NoSuchProcess"

    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.Kill \
        "{\"name\": \"$unit\", \"signal\": $usr1, \"whom\": \"main\"}"
    timeout 10 bash -c "until [[ -e '$marker.usr1' ]]; do sleep 0.1; done"

    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.Kill \
        "{\"name\": \"$unit\", \"signal\": $rtmin, \"whom\": \"main_fail\", \"value\": 7}"
    timeout 10 bash -c "until [[ -e '$marker.rtmin' ]]; do sleep 0.1; done"

    # whom defaults to 'all'
    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.Kill \
        "{\"name\": \"$unit\", \"signal\": $term}"
    timeout 10 bash -c "while systemctl is-active -q '$unit'; do sleep 0.1; done"
}

testcase_reset_failed() {
    local unit="varlinkctl-reset-failed-$RANDOM.service" result

    # shellcheck disable=SC2064
    trap "systemctl reset-failed '$unit' || :" RETURN

    varlinkctl call --graceful=io.systemd.Unit.NoSuchUnit /run/systemd/io.systemd.Manager io.systemd.Unit.ResetFailed \
        '{"name": "non-existent.service"}' |& grep "io.systemd.Unit.NoSuchUnit"

    (! systemd-run --wait --unit="$unit" false)
    systemctl is-failed "$unit"

    # Unprivileged clients must be refused. Polkit's pidfd subjects require kernel >= 6.5 and polkit >= 124.
    if [[ -f /usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service ]] &&
       { ! systemd-analyze compare-versions "$(uname -r)" ge 6.5 ||
         ! systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; }; then
        echo "Skipping unprivileged ResetFailed check: Polkit pidfd subjects are not supported"
    else
        result="$( (! run0 -u testuser varlinkctl --no-ask-password call /run/systemd/io.systemd.Manager \
            io.systemd.Unit.ResetFailed "{\"name\": \"$unit\"}" 2>&1) )"
        grep -F -e 'org.varlink.service.PermissionDenied' \
                -e 'io.systemd.InteractiveAuthenticationRequired' <<<"$result"
        systemctl is-failed "$unit"
    fi

    varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Unit.ResetFailed "{\"name\": \"$unit\"}"
    (! systemctl is-failed "$unit")
}

testcase_user_manager() {
    # test io.systemd.Unit in user manager
    testuser_uid=$(id -u testuser)
    systemd-run --wait --pipe --user --machine testuser@ \
            varlinkctl --more call "/run/user/$testuser_uid/systemd/io.systemd.Manager" io.systemd.Unit.List '{}'
}

run_testcases
