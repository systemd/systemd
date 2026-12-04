#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# The service manager closes file descriptors that might block via worker processes that share its file
# descriptor table.

FIFO=/run/TEST-07-PID1-async-pool.fifo
READER=
OLD_WORKERS=

at_exit() {
    if [[ -n "$READER" ]]; then
        kill "$READER" 2>/dev/null || :
    fi
    rm -f "$FIFO"
}

trap at_exit EXIT

# wait_for SECONDS COMMAND...
wait_for() {
    local end=$((SECONDS + $1))
    shift

    until "$@"; do
        (( SECONDS < end )) || return 1
        sleep .1
    done
}

workers() {
    # Not pgrep, it doesn't work in the sanitizer runs
    ps --ppid 1 -o pid= -o comm= | awk '$2 == "(sd-closer)" { print $1 }'
}

have_worker() {
    [[ -n "$(workers)" ]]
}

old_workers_gone() {
    local pid

    for pid in $OLD_WORKERS; do
        if workers | grep -Fx "$pid" >/dev/null; then
            return 1
        fi
    done
}

wait_for 30 have_worker
OLD_WORKERS="$(workers)"

# Hand the manager the write end of a FIFO that it has no use for, as the service has no fd store. The reader
# sees EOF once the manager closed its copy.
mkfifo "$FIFO"
timeout 60 cat "$FIFO" >/dev/null &
READER=$!
systemd-run --wait --collect -p NotifyAccess=all bash -c "exec systemd-notify --fd=3 3>$FIFO"
wait "$READER"
READER=

# The workers are stopped before the manager reexecutes, and the new manager gets new ones.
systemctl daemon-reexec
wait_for 30 have_worker
wait_for 30 old_workers_gone
