#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# ExecStop= and ExecStopPost= commands get SERVICE_RESTART=1 if a restart job is queued for the service or if
# Restart= requests an automatic restart, and SERVICE_RESTART=0 otherwise.

PREFIX="test-23-exec-stop-restart-$RANDOM"
OUT="/tmp/$PREFIX.out"

cleanup() {
    # The ExecStop= command of the last test case waits for this file.
    touch "$OUT.release"
    systemctl stop "$PREFIX-*.service" || :
    systemctl reset-failed "$PREFIX-*.service" || :
    rm -f "$OUT" "$OUT.release"
}
trap cleanup EXIT

run_service() {
    local unit="${1:?}"
    shift

    rm -f "$OUT"
    systemd-run --unit="$unit" \
                -p ExecStop="bash -c 'echo stop=\$SERVICE_RESTART >>$OUT'" \
                -p ExecStopPost="bash -c 'echo post=\$SERVICE_RESTART >>$OUT'" \
                "$@"
}

wait_for_lines() {
    timeout 60 bash -c "until [[ -e '$OUT' && \$(wc -l <'$OUT') -ge ${1:?} ]]; do sleep .5; done"
}

# An explicit restart queues a restart job, an explicit stop does not.
run_service "$PREFIX-job.service" sleep infinity
systemctl restart "$PREFIX-job.service"
systemctl stop "$PREFIX-job.service"
diff "$OUT" - <<EOF
stop=1
post=1
stop=0
post=0
EOF

# Restart=always requests an automatic restart after the main process was killed, but not after an explicit
# stop.
run_service "$PREFIX-always.service" -p Restart=always -p RestartSec=100ms sleep infinity
systemctl kill --kill-whom=main "$PREFIX-always.service"
timeout 60 bash -c "until [[ \$(systemctl show -P NRestarts '$PREFIX-always.service') -ge 1 ]] && systemctl is-active '$PREFIX-always.service'; do sleep .5; done"
systemctl stop "$PREFIX-always.service"
diff "$OUT" - <<EOF
stop=1
post=1
stop=0
post=0
EOF

# Restart=on-failure does not request an automatic restart after a clean exit of the main process.
run_service "$PREFIX-clean.service" -p Restart=on-failure true
wait_for_lines 2
diff "$OUT" - <<EOF
stop=0
post=0
EOF

# Restart=on-failure requests an automatic restart after the main process failed. The manager does not run
# ExecStop= after a failure of the main process, hence only ExecStopPost= writes a line.
run_service "$PREFIX-failure.service" -p Restart=on-failure -p RestartSec=1s false
wait_for_lines 1
systemctl stop "$PREFIX-failure.service"
head -n 1 "$OUT" | diff - <(printf 'post=1\n')

# RestartPreventExitStatus= prevents the automatic restart that Restart=on-failure requests.
run_service "$PREFIX-prevent.service" -p Restart=on-failure -p RestartPreventExitStatus=1 false
wait_for_lines 1
diff "$OUT" - <<EOF
post=0
EOF

# RestartForceExitStatus= requests an automatic restart without Restart=.
run_service "$PREFIX-force.service" -p RestartForceExitStatus=1 -p RestartSec=1s false
wait_for_lines 1
systemctl stop "$PREFIX-force.service"
head -n 1 "$OUT" | diff - <(printf 'post=1\n')

# The stop job of a service waits for the stop job of a unit that is ordered after the service. If the main
# process exits while the stop job waits, Restart=always does not request an automatic restart.
run_service "$PREFIX-pending.service" -p Restart=always -p RestartSec=100ms sleep infinity
systemd-run --unit="$PREFIX-slow.service" \
            -p After="$PREFIX-pending.service" \
            -p ExecStop="bash -c 'until [[ -e $OUT.release ]]; do sleep .5; done'" \
            sleep infinity
systemctl stop --no-block "$PREFIX-pending.service" "$PREFIX-slow.service"
timeout 60 bash -c "until [[ \$(systemctl show -P ActiveState '$PREFIX-slow.service') == deactivating ]]; do sleep .5; done"
systemctl is-active "$PREFIX-pending.service"
systemctl kill --kill-whom=main "$PREFIX-pending.service"
wait_for_lines 2
diff "$OUT" - <<EOF
stop=0
post=0
EOF
touch "$OUT.release"
timeout 60 bash -c "while systemctl is-active '$PREFIX-pending.service' '$PREFIX-slow.service'; do sleep .5; done"
