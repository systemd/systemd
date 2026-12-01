#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# The test covers HealthCheckSec=, HealthCheckPolicy=, HealthCheckFailureThreshold= and "systemctl
# health-check". The backend implements io.systemd.HealthCheck.CheckHealth() and replies with the content of
# $RESULT.

PREFIX="test-23-health-check-$RANDOM"
BACKEND="$PREFIX-backend"
RESULT="/run/$PREFIX.result"
SOCKET="/run/$PREFIX.sock"
SCRIPT="/run/$PREFIX-backend.sh"
EXEC_BACKEND="$PREFIX-execbackend"
EXEC_MODE="/run/$PREFIX.exec-mode"
EXEC_SCRIPT="/run/$PREFIX-exec.sh"

cleanup() {
    systemctl stop "$PREFIX-*.service" "$BACKEND.socket" "$BACKEND@*.service" "$EXEC_BACKEND.socket" || :
    systemctl reset-failed "$PREFIX-*.service" || :
    rm -f "/run/systemd/system/$BACKEND.socket" "/run/systemd/system/$BACKEND@.service" "$RESULT" "$SOCKET" "$SCRIPT"
    rm -f "/run/$PREFIX.stopped" "/run/systemd/system/$PREFIX-inactive.service"
    rm -f "/run/systemd/system/$EXEC_BACKEND.socket" "/run/systemd/system/$EXEC_BACKEND@.service"
    rm -f "$EXEC_MODE" "$EXEC_SCRIPT" "$RESULT.delay" "/run/$PREFIX.stderr"
    rm -rf /run/systemd/health/"$PREFIX"-*.service
    unlink_root_slice_backend
    systemctl daemon-reload
}
trap cleanup EXIT

unlink_root_slice_backend() {
    rm -f /run/systemd/health/-.slice/backend
    rmdir --ignore-fail-on-non-empty /run/systemd/health/-.slice 2>/dev/null || :
}

link_backend() {
    mkdir -p "/run/systemd/health/${1:?}"
    ln -sf "$SOCKET" "/run/systemd/health/$1/backend"
}

wait_for_property() {
    local unit="${1:?}" property="${2:?}" value="${3:?}"

    timeout 60 bash -c "until [[ \$(systemctl show -P '$property' '$unit') == '$value' ]]; do sleep .5; done"
}

wait_for_exec_backends_gone() {
    timeout 30 bash -c "until [[ -z \"\$(systemctl list-units --no-legend --state=active,activating,deactivating '$EXEC_BACKEND@*.service')\" ]]; do sleep .5; done"
}

# A Varlink message is a JSON object that ends with a NUL byte. The backend reads one request and sends one
# reply.
cat >"/run/systemd/system/$BACKEND.socket" <<EOF
[Socket]
ListenStream=$SOCKET
Accept=yes
EOF

cat >"$SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -eu
read -r -d "" _request
result="$(<"$1")"
if [[ -e "$1.delay" ]]; then
    sleep "$(<"$1.delay")"
fi
printf '{"parameters":{"health":"%s","message":"test backend"}}\0' "$result"
EOF
chmod +x "$SCRIPT"

cat >"/run/systemd/system/$BACKEND@.service" <<EOF
[Service]
StandardInput=socket
StandardOutput=socket
StandardError=journal
ExecStart=$SCRIPT $RESULT
EOF

systemctl daemon-reload
systemctl start "$BACKEND.socket"

# A unit without backends has the result "dont-know", which is not a failure.
systemd-run --unit="$PREFIX-manual.service" sleep infinity
[[ "$(systemctl show -P HealthState "$PREFIX-manual.service")" == "" ]]
[[ "$(systemctl health-check "$PREFIX-manual.service")" == "dont-know" ]]
[[ "$(systemctl show -P HealthState "$PREFIX-manual.service")" == "dont-know" ]]

link_backend "$PREFIX-manual.service"

echo good >"$RESULT"
[[ "$(systemctl health-check "$PREFIX-manual.service")" == "good" ]]
[[ "$(systemctl show -P HealthState "$PREFIX-manual.service")" == "good" ]]
systemctl status "$PREFIX-manual.service" | grep "Health: good" >/dev/null

# Varlink enum values use an underscore where the service manager uses a dash.
echo dont_know >"$RESULT"
[[ "$(systemctl health-check "$PREFIX-manual.service")" == "dont-know" ]]

echo bad >"$RESULT"
# The exit status of a "bad" result is different from the exit status of a check that could not be done.
rc=0
systemctl health-check "$PREFIX-manual.service" || rc=$?
[[ "$rc" -eq 3 ]]
echo good >"$RESULT"
rc=0
systemctl health-check "$PREFIX-does-not-exist-*.service" || rc=$?
[[ "$rc" -eq 1 ]]
echo bad >"$RESULT"
[[ "$(systemctl health-check "$PREFIX-manual.service" || :)" == "bad" ]]
[[ "$(systemctl show -P HealthState "$PREFIX-manual.service")" == "bad" ]]
(! systemctl health-check --quiet "$PREFIX-manual.service")

# A requested health check never stops the unit.
systemctl is-active "$PREFIX-manual.service"

# A backend that sends an invalid reply and a backend that cannot be contacted count as "dont-know".
echo bogus >"$RESULT"
[[ "$(systemctl health-check "$PREFIX-manual.service")" == "dont-know" ]]
echo good >"$RESULT"
ln -sf /run/does-not-exist.sock "/run/systemd/health/$PREFIX-manual.service/missing"
[[ "$(systemctl health-check "$PREFIX-manual.service")" == "good" ]]

# The health check state is kept across a reload of the service manager.
systemctl daemon-reload
[[ "$(systemctl show -P HealthState "$PREFIX-manual.service")" == "good" ]]
systemctl stop "$PREFIX-manual.service"

# The root slice stands for the health of the system.
[[ "$(systemctl health-check -- -.slice)" == "dont-know" ]]
link_backend "-.slice"
[[ "$(systemctl health-check -- -.slice)" == "good" ]]
echo bad >"$RESULT"
[[ "$(systemctl health-check -- -.slice || :)" == "bad" ]]
unlink_root_slice_backend

# A unit that is not loaded is loaded for the check, and stays loaded until the backend replied. A pattern
# that matches no unit is an error.
echo good >"$RESULT"
cat >"/run/systemd/system/$PREFIX-inactive.service" <<EOF
[Service]
ExecStart=sleep infinity
EOF
systemctl daemon-reload
link_backend "$PREFIX-inactive.service"
[[ "$(systemctl health-check "$PREFIX-inactive.service")" == "good" ]]
(! systemctl health-check "$PREFIX-does-not-exist-*.service")

# systemd-health-check-exec reports the exit status of a command, and passes the unit name to the command.
cat >"$EXEC_SCRIPT" <<'EOF'
#!/usr/bin/env bash
[[ "$HEALTH_CHECK_UNIT" == "$1" ]] || exit 3
case "$(<"$2")" in
    good)
        exit 0
        ;;
    signal)
        kill -TERM $$
        ;;
    hang)
        sleep infinity
        ;;
    *)
        exit 1
        ;;
esac
EOF
chmod +x "$EXEC_SCRIPT"

cat >"/run/systemd/system/$EXEC_BACKEND.socket" <<EOF
[Socket]
ListenStream=/run/systemd/health/$PREFIX-exec.service/exec
FileDescriptorName=varlink
SocketMode=0666
Accept=yes
RemoveOnStop=yes
EOF
cat >"/run/systemd/system/$EXEC_BACKEND@.service" <<EOF
[Service]
ExecStart=/usr/lib/systemd/systemd-health-check-exec $EXEC_SCRIPT $PREFIX-exec.service $EXEC_MODE
EOF
systemctl daemon-reload
systemctl start "$EXEC_BACKEND.socket"
systemd-run --unit="$PREFIX-exec.service" sleep infinity

echo bad >"$EXEC_MODE"
[[ "$(systemctl health-check "$PREFIX-exec.service" || :)" == "bad" ]]
[[ "$(systemctl show -P HealthState "$PREFIX-exec.service")" == "bad" ]]
echo good >"$EXEC_MODE"
[[ "$(systemctl health-check "$PREFIX-exec.service")" == "good" ]]
echo signal >"$EXEC_MODE"
[[ "$(systemctl health-check "$PREFIX-exec.service" || :)" == "bad" ]]

# A command that does not finish within 5s counts as "bad".
echo hang >"$EXEC_MODE"
[[ "$(systemctl health-check "$PREFIX-exec.service" || :)" == "bad" ]]

# A reload and a reexecution of the service manager unload the unit while a check runs. The client gets an
# error that is different from the error for a unit that does not exist. The backend instance of the previous
# check must be gone before the test waits for the instance of the new check.
for command in daemon-reload daemon-reexec; do
    wait_for_exec_backends_gone
    systemctl health-check "$PREFIX-exec.service" 2>"/run/$PREFIX.stderr" &
    pid=$!
    timeout 30 bash -c "until [[ -n \"\$(systemctl list-units --no-legend --state=active '$EXEC_BACKEND@*.service')\" ]]; do sleep .2; done"
    systemctl "$command"
    rc=0
    wait "$pid" || rc=$?
    [[ "$rc" -ne 0 ]]
    grep "service manager was reloaded" "/run/$PREFIX.stderr" >/dev/null
done
wait_for_exec_backends_gone

# A command that cannot be executed is not a "bad" result, and does not leave failed backend units.
echo good >"$EXEC_MODE"
chmod -x "$EXEC_SCRIPT"
[[ "$(systemctl health-check "$PREFIX-exec.service")" == "dont-know" ]]
chmod +x "$EXEC_SCRIPT"
[[ "$(systemctl health-check "$PREFIX-exec.service")" == "good" ]]

# The socket is world accessible in this test, but the backend only accepts root and its own user. A refused
# client does not leave a failed backend unit either.
output="$(setpriv --reuid=testuser --regid=testuser --clear-groups \
                varlinkctl call "/run/systemd/health/$PREFIX-exec.service/exec" \
                        io.systemd.HealthCheck.CheckHealth "{\"unit\":\"$PREFIX-exec.service\"}" 2>&1 || :)"
[[ "$output" == *"Connection reset by peer"* ]]
wait_for_exec_backends_gone
[[ -z "$(systemctl list-units --failed --no-legend "$EXEC_BACKEND@*.service")" ]]

# Stopping the socket unit removes the socket, so that the backend is no longer contacted.
systemctl stop "$EXEC_BACKEND.socket"
test ! -e "/run/systemd/health/$PREFIX-exec.service/exec"
[[ "$(systemctl health-check "$PREFIX-exec.service")" == "dont-know" ]]
systemctl stop "$PREFIX-exec.service"

# A frozen service is not checked.
link_backend "$PREFIX-frozen.service"
systemd-run --unit="$PREFIX-frozen.service" -p HealthCheckSec=1 -p HealthCheckPolicy=fail sleep infinity
wait_for_property "$PREFIX-frozen.service" HealthState good
systemctl freeze "$PREFIX-frozen.service"
echo bad >"$RESULT"
sleep 4
echo good >"$RESULT"
systemctl thaw "$PREFIX-frozen.service"
systemctl is-active "$PREFIX-frozen.service"
systemctl stop "$PREFIX-frozen.service"

# HealthCheckPolicy=log: periodic checks update the state, but a bad result does not stop the service.
echo good >"$RESULT"
link_backend "$PREFIX-log.service"
systemd-run --unit="$PREFIX-log.service" -p HealthCheckSec=1 sleep infinity
[[ "$(systemctl show -P HealthCheckPolicy "$PREFIX-log.service")" == "log" ]]
wait_for_property "$PREFIX-log.service" HealthState good
echo bad >"$RESULT"
wait_for_property "$PREFIX-log.service" HealthState bad
sleep 3
systemctl is-active "$PREFIX-log.service"
systemctl stop "$PREFIX-log.service"

# HealthCheckPolicy=off: no periodic checks are done.
link_backend "$PREFIX-off.service"
systemd-run --unit="$PREFIX-off.service" -p HealthCheckSec=1 -p HealthCheckPolicy=off sleep infinity
sleep 3
[[ "$(systemctl show -P HealthState "$PREFIX-off.service")" == "" ]]
systemctl is-active "$PREFIX-off.service"
systemctl stop "$PREFIX-off.service"

# HealthCheckPolicy=fail: the service is stopped once the threshold of consecutive bad results is reached,
# and ExecStop= is run.
echo good >"$RESULT"
link_backend "$PREFIX-fail.service"
systemd-run --unit="$PREFIX-fail.service" \
            -p HealthCheckSec=1 \
            -p HealthCheckPolicy=fail \
            -p HealthCheckFailureThreshold=2 \
            -p ExecStop="touch /run/$PREFIX.stopped" \
            sleep infinity
wait_for_property "$PREFIX-fail.service" HealthState good
sleep 3
systemctl is-active "$PREFIX-fail.service"
echo bad >"$RESULT"
wait_for_property "$PREFIX-fail.service" ActiveState failed
[[ "$(systemctl show -P Result "$PREFIX-fail.service")" == "health-check" ]]
test -e "/run/$PREFIX.stopped"
rm -f "/run/$PREFIX.stopped"
journalctl --sync
# The first bad result is logged with one failure and does not stop the service, the second one does.
for n in 1 2; do
    journalctl -b -u "$PREFIX-fail.service" -o cat MESSAGE_ID=f9dd1bfacd654eb2b3d32dc3cf6d580a "N_HEALTH_CHECK_FAILURES=$n" |
        grep "bad health" >/dev/null
done
[[ -z "$(journalctl -b -u "$PREFIX-fail.service" -o cat MESSAGE_ID=f9dd1bfacd654eb2b3d32dc3cf6d580a N_HEALTH_CHECK_FAILURES=3)" ]]
systemctl reset-failed "$PREFIX-fail.service"

# Restart=on-failure applies to the health-check result.
systemd-run --unit="$PREFIX-restart.service" \
            -p HealthCheckSec=1 \
            -p HealthCheckPolicy=fail \
            -p Restart=on-failure \
            -p RestartSec=100ms \
            sleep infinity
link_backend "$PREFIX-restart.service"
timeout 60 bash -c "until [[ \$(systemctl show -P NRestarts '$PREFIX-restart.service') -ge 1 ]]; do sleep .5; done"
echo good >"$RESULT"
systemctl stop "$PREFIX-restart.service"

# A client that requests one check after the other does not postpone the periodic checks. The backend takes
# 3s for a reply, hence a requested check is running whenever the timer of the periodic check elapses. The
# service fails after about 7s. The wait is bounded, because a periodic check could also start by chance
# between two requests.
echo bad >"$RESULT"
echo 3 >"$RESULT.delay"
link_backend "$PREFIX-busy.service"
systemd-run --unit="$PREFIX-busy.service" -p HealthCheckSec=1 -p HealthCheckPolicy=fail sleep infinity
(while :; do systemctl health-check --quiet "$PREFIX-busy.service" || :; done) &
pid=$!
timeout 20 bash -c "until [[ \$(systemctl show -P ActiveState '$PREFIX-busy.service') == failed ]]; do sleep .5; done"
[[ "$(systemctl show -P Result "$PREFIX-busy.service")" == "health-check" ]]
kill "$pid"
wait "$pid" || :
systemctl reset-failed "$PREFIX-busy.service"

# A check that runs while the service is restarted is canceled, because its result would describe the previous
# invocation of the service. The client that waits for the check gets an error, and the result is not stored.
# The backend reads $RESULT before it sleeps, hence the canceled check would report "bad".
timeout 30 bash -c "until [[ -z \"\$(systemctl list-units --no-legend --state=active,activating,deactivating '$BACKEND@*.service')\" ]]; do sleep .5; done"
link_backend "$PREFIX-stale.service"
systemd-run --unit="$PREFIX-stale.service" sleep infinity
systemctl health-check "$PREFIX-stale.service" >"/run/$PREFIX.stdout" 2>"/run/$PREFIX.stderr" &
pid=$!
timeout 30 bash -c "until [[ -n \"\$(systemctl list-units --no-legend --state=active '$BACKEND@*.service')\" ]]; do sleep .2; done"
echo good >"$RESULT"
systemctl restart "$PREFIX-stale.service"
rc=0
wait "$pid" || rc=$?
[[ "$rc" -ne 0 && "$rc" -ne 3 ]]
[[ ! -s "/run/$PREFIX.stdout" ]]
grep "was started again" "/run/$PREFIX.stderr" >/dev/null
[[ "$(systemctl show -P HealthState "$PREFIX-stale.service")" != "bad" ]]
timeout 30 bash -c "until [[ -z \"\$(systemctl list-units --no-legend --state=active,activating,deactivating '$BACKEND@*.service')\" ]]; do sleep .5; done"
[[ "$(systemctl health-check "$PREFIX-stale.service")" == "good" ]]
[[ "$(systemctl show -P HealthState "$PREFIX-stale.service")" == "good" ]]
systemctl stop "$PREFIX-stale.service"
rm -f "$RESULT.delay" "/run/$PREFIX.stdout"
echo bad >"$RESULT"

# A service that is reloaded more often than HealthCheckSec= is still checked.
link_backend "$PREFIX-reload.service"
systemd-run --unit="$PREFIX-reload.service" \
            -p HealthCheckSec=4 \
            -p HealthCheckPolicy=fail \
            -p ExecReload=true \
            sleep infinity
(while systemctl reload "$PREFIX-reload.service"; do sleep 1; done) &
pid=$!
wait_for_property "$PREFIX-reload.service" ActiveState failed
[[ "$(systemctl show -P Result "$PREFIX-reload.service")" == "health-check" ]]
wait "$pid" || :
systemctl reset-failed "$PREFIX-reload.service"

# Clients without privileges can only start 100 checks per 10s. The limit does not apply to root.
: >"/run/$PREFIX.stderr"
for _ in {1..150}; do
    setpriv --reuid=testuser --regid=testuser --clear-groups \
            systemctl health-check --quiet systemd-journald.service 2>>"/run/$PREFIX.stderr" &
done
wait
grep "Too many health checks" "/run/$PREFIX.stderr" >/dev/null
systemctl health-check systemd-journald.service
