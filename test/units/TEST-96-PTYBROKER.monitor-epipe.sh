#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Regression test: if a PTY is hung up while a monitor still has input pending for it, writing that input
# to the closed monitor connection fails with EPIPE. That must neither kill the monitor with SIGPIPE, nor
# make it drop the remaining output that ptybrokerd sent before closing the connection.

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

at_exit() {
    set +e
    [[ -n "${FWD_PID:-}" ]] && kill "$FWD_PID"
    [[ -n "${MON_PID:-}" ]] && kill -CONT "$MON_PID" && kill "$MON_PID"
    exec 3>&-
    rm -f /tmp/pty96-epipe-*
}

trap at_exit EXIT

# A payload that keeps producing output until told to stop, and then prints the marker and exits once told
# to do so
systemd-pty-forward --quiet --console=broker --pty-name=pty96-epipe -- \
    bash -c 'until test -e /tmp/pty96-epipe-stop; do echo ping-pty96; sleep .1; done
             echo pings-stopped-pty96
             until test -e /tmp/pty96-epipe-go; do sleep .1; done
             echo hello-pty96-epipe-marker' &
FWD_PID=$!

timeout 10 bash -c 'until ptyctl list | grep pty96-epipe >/dev/null; do sleep .5; done'

# Feed the monitor's stdin from a FIFO, so that we can queue input for it. Keep the FIFO open in this shell,
# but don't pass that fd on to the monitor. Note that the service manager ignores SIGPIPE for us, hence
# restore the default disposition for the monitor, so that we notice if it gets SIGPIPE.
mkfifo /tmp/pty96-epipe-in
exec 3<>/tmp/pty96-epipe-in
env --default-signal=PIPE ptyctl --quiet monitor pty96-epipe </tmp/pty96-epipe-in >/tmp/pty96-epipe-mon.log 3>&- &
MON_PID=$!
timeout 10 bash -c 'until grep ping-pty96 /tmp/pty96-epipe-mon.log >/dev/null; do sleep .5; done'

# Stop the pings, and wait until the monitor forwarded all of them. Otherwise, output might already be queued
# on the monitor connection when we queue the input below, in which case the monitor would read the output
# before trying to write the input, and the test would pass even without the fix.
touch /tmp/pty96-epipe-stop
timeout 10 bash -c 'until grep pings-stopped-pty96 /tmp/pty96-epipe-mon.log >/dev/null; do sleep .2; done'

# Stop the monitor, queue input for it, and have the payload print the marker and exit while the monitor is
# stopped. ptybrokerd then writes the remaining output to the monitor connection, and closes it.
kill -STOP "$MON_PID"
timeout 10 bash -c "until [[ \"\$(awk '{ print \$3 }' /proc/$MON_PID/stat)\" == T ]]; do sleep .1; done"
echo pty96-epipe-input >&3
touch /tmp/pty96-epipe-go
timeout 10 bash -c "while kill -0 $FWD_PID 2>/dev/null; do sleep .2; done"
wait "$FWD_PID" || :
FWD_PID=
wait_for_pty_deregistration pty96-epipe

# Once continued, the monitor's input can't be written anymore, but the monitor must still forward the
# remaining output, and then exit cleanly.
kill -CONT "$MON_PID"
timeout 10 bash -c "while kill -0 $MON_PID 2>/dev/null; do sleep .2; done"
rc=0
wait "$MON_PID" || rc=$?
MON_PID=
[[ "$rc" == 0 ]]
grep hello-pty96-epipe-marker /tmp/pty96-epipe-mon.log >/dev/null
