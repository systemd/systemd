#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Varlink authorization needs pidfd subjects (kernel >= 6.5 and polkit >= 124).
if [[ ! -f /usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service ]] ||
   [[ ! -f /usr/share/polkit-1/actions/org.freedesktop.hostname1.policy ]] ||
   ! systemd-analyze compare-versions "$(uname -r)" ge 6.5 ||
   ! systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; then
    echo 'Polkit with pidfd support is required, skipping test.'
    exit 77
fi

cleanup() {
    if [[ -n ${CALL_PID:-} ]]; then
        kill "$CALL_PID" 2>/dev/null || true
        wait "$CALL_PID" 2>/dev/null || true
    fi
    systemctl stop varlink-test-polkit.service 2>/dev/null || true
    systemctl stop varlink-polkit-ref-{allow,deny}.service || :
    rm -f /run/systemd/system/varlink-test-polkit.service /run/varlink-test-polkit.json
    systemctl daemon-reload
    rm -f /etc/polkit-1/rules.d/00-varlink-oneway-test.rules
    systemctl try-reload-or-restart polkit.service
}
trap cleanup EXIT

mkdir -p /etc/polkit-1/rules.d
cat >/etc/polkit-1/rules.d/00-varlink-oneway-test.rules <<'RULE'
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.hostname1.get-hardware-serial" && subject.user == "testuser") {
        polkit.spawn(["/usr/bin/sleep", "3"]);
        return polkit.Result.YES;
    }
    if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "testuser") {
        if (action.lookup("verb") == "ref") {
            if (action.lookup("tag.systemd.test") == "allow" &&
                action.lookup("btag.systemd.test") == "1")
                return polkit.Result.YES;
            return polkit.Result.NO;
        }
        polkit.spawn(["/usr/bin/sleep", "5.25"]);
        return polkit.Result.YES;
    }
});
RULE
systemctl reload-or-restart polkit.service
systemctl start systemd-hostnamed.service systemd-hostnamed.socket

# Both an omitted polkit parameter and an explicit null must reach the delayed rule before Describe replies.
for parameters in '{}' '{"allowInteractiveAuthentication":null}'; do
    start=$SECONDS
    runas testuser timeout 15 varlinkctl --json=short call /run/systemd/io.systemd.Hostname \
        io.systemd.Hostname.Describe "$parameters" |
        grep '"Hostname":' >/dev/null
    (( SECONDS - start >= 3 ))
done

systemctl is-active systemd-hostnamed.service

# Unit reference authorization includes both value and boolean tags, just like D-Bus Ref().
for value in allow deny; do
    systemd-run --quiet --unit="varlink-polkit-ref-$value.service" \
        --property="Tags=systemd.test=$value systemd.test" sleep infinity
done
runas testuser varlinkctl --no-ask-password --more --graceful=org.varlink.service.PermissionDenied \
    call /run/systemd/io.systemd.Manager io.systemd.Unit.AcquireReference \
    '{"names":["varlink-polkit-ref-deny.service"]}' | jq --seq --slurp -e '. == [{}]'
(
    coproc REFS {
        exec setpriv --reuid=testuser --init-groups varlinkctl --no-ask-password -E --json=short \
            call /run/systemd/io.systemd.Manager io.systemd.Unit.AcquireReference \
            '{"names":["varlink-polkit-ref-allow.service"]}'
    }
    pid=$REFS_PID
    trap 'kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :' EXIT
    read -r -t 10 -u "${REFS[0]}" reply
    [[ "$reply" == $'\x1e{}' ]]
)
request='{"method":"io.systemd.Hostname.Describe","parameters":{},"oneway":true}'
probe='{"method":"org.varlink.service.GetInfo","parameters":{}}'
printf '%s\0' "$request" "$request" "$probe" |
    runas testuser socat -t 10 - UNIX-CONNECT:/run/systemd/io.systemd.Hostname |
    grep -a '"vendor":'
systemctl is-active systemd-hostnamed.service

# A method call to the service manager that waits for polkit must survive the specified systemctl verb: the
# polkit query is not passed on, but the call is dispatched again, which starts a new query.
check_manager_call_pending_across() {
    local verb="${1:?}" query

    systemctl stop varlink-test-polkit.service

    runas testuser timeout 60 varlinkctl --json=short call /run/systemd/io.systemd.Manager \
        io.systemd.Unit.EnqueueJob '{"names":["varlink-test-polkit.service"],"jobType":"start"}' \
        >/run/varlink-test-polkit.json &
    CALL_PID=$!

    # Wait until polkit runs our delayed rule, i.e. the method call is waiting for polkit
    timeout 30 bash -c "until pgrep -f '^/usr/bin/sleep 5\.25$' >/dev/null; do sleep .1; done"
    query="$(pgrep -n -f '^/usr/bin/sleep 5\.25$')"

    systemctl "$verb"

    # Polkit is asked a second time
    timeout 30 bash -c "until pid=\$(pgrep -n -f '^/usr/bin/sleep 5\.25$') && [[ \$pid != $query ]]; do sleep .1; done"

    # The client never noticed, and gets its regular reply
    kill -0 "$CALL_PID"
    wait "$CALL_PID"
    CALL_PID=
    jq -e '.job.JobType == "start"' </run/varlink-test-polkit.json
    timeout 30 bash -c 'until systemctl is-active varlink-test-polkit.service; do sleep .5; done'
}

cat >/run/systemd/system/varlink-test-polkit.service <<UNIT
[Service]
Type=oneshot
ExecStart=true
RemainAfterExit=yes
UNIT
systemctl daemon-reload

check_manager_call_pending_across daemon-reexec
check_manager_call_pending_across daemon-reload
