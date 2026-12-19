#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Test $STOP_MOTIVATION in ExecStop=/ExecStopPost=, and the value enqueued with SIGTERM

at_exit() {
    set +e

    # Make sure the blocking ExecStop= of stop-motivation-waiting.service returns
    touch /run/stop-motivation-waiting.go
    for u in stop-motivation-env.service stop-motivation-waiting.service stop-motivation-sigqueue.service; do
        systemctl stop "$u"
    done
    systemctl reset-failed stop-motivation-fail.service
    rm -f /tmp/record-stop-motivation.sh /tmp/receive-sigterm.py /run/stop-motivation-*
}

trap at_exit EXIT

cat >/tmp/record-stop-motivation.sh <<'EOF'
#!/usr/bin/env bash
echo "${STOP_MOTIVATION:-unset}" >>"$1"
EOF
chmod +x /tmp/record-stop-motivation.sh

# A restart job is reported as "restart" to both ExecStop= and ExecStopPost=, a plain stop not at all
systemd-run --unit=stop-motivation-env.service -p Type=exec \
    -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-env" \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-env" \
    sleep infinity
systemctl restart stop-motivation-env.service
systemctl stop stop-motivation-env.service
diff <(printf 'restart\nrestart\nunset\nunset\n') /run/stop-motivation-env

# Cleaning up after a failed start is not a restart
(! systemd-run --unit=stop-motivation-fail.service --wait -p Type=oneshot \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-fail" \
    false)
diff <(echo unset) /run/stop-motivation-fail

# A start job enqueued while the unit is stopping waits for the stop to complete, and is reported as
# "restart" too. The first ExecStop= blocks until the start job is enqueued, so that the second one and
# ExecStopPost= are spawned while it is waiting.
systemd-run --unit=stop-motivation-waiting.service -p Type=exec \
    -p ExecStop="bash -c 'until [[ -e /run/stop-motivation-waiting.go ]]; do sleep .1; done'" \
    -p ExecStop="/tmp/record-stop-motivation.sh /run/stop-motivation-waiting" \
    -p ExecStopPost="/tmp/record-stop-motivation.sh /run/stop-motivation-waiting" \
    sleep infinity
systemctl stop --no-block stop-motivation-waiting.service
timeout 30 bash -c 'until [[ "$(systemctl show -P ActiveState stop-motivation-waiting.service)" == deactivating ]]; do sleep .1; done'
systemctl start --no-block stop-motivation-waiting.service
systemctl list-jobs stop-motivation-waiting.service | grep -E "stop-motivation-waiting\.service +start +waiting" >/dev/null
touch /run/stop-motivation-waiting.go
timeout 30 bash -c 'until systemctl is-active stop-motivation-waiting.service; do sleep .1; done'
diff <(printf 'restart\nrestart\n') /run/stop-motivation-waiting

if ! command -v python3 >/dev/null; then
    echo "python3 not available, skipping SIGTERM checks."
    exit 0
fi

# Records si_code and the enqueued value of the first SIGTERM received in the file specified as argument,
# and creates "<file>.ready" once it is ready to receive it.
cat >/tmp/receive-sigterm.py <<'EOF'
import ctypes
import os
import signal
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
sig = signal.SIGTERM

signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
mask = ctypes.create_string_buffer(128)
libc.sigemptyset(mask)
libc.sigaddset(mask, sig)
fd = libc.signalfd(-1, mask, 0)
if fd < 0:
    sys.exit(f"signalfd() failed: {os.strerror(ctypes.get_errno())}")

open(sys.argv[1] + ".ready", "w").close()

# struct signalfd_siginfo: ssi_signo, ssi_errno, ssi_code, ssi_pid, ssi_uid, ssi_fd, ssi_tid, ssi_band,
# ssi_overrun, ssi_trapno, ssi_status, ssi_int, …
info = struct.unpack_from("=IiiIIiIIIIii", os.read(fd, 128))
with open(sys.argv[1], "w") as f:
    f.write(f"{info[2]} {info[11]:#x}\n")
EOF

wait_ready() {
    timeout 30 bash -c 'until [[ -e /run/stop-motivation-main.ready && -e /run/stop-motivation-child.ready ]]; do sleep .1; done'
}

# The main process is signalled directly, the child via the cgroup, both have to get the value. On restart
# RestartKillSignal= is unset and hence falls back to KillSignal=, i.e. SIGTERM.
systemd-run --unit=stop-motivation-sigqueue.service -p Type=exec \
    bash -c 'python3 /tmp/receive-sigterm.py /run/stop-motivation-child & exec python3 /tmp/receive-sigterm.py /run/stop-motivation-main'
wait_ready

# SI_QUEUE is -1, and 0x1000 means "restart"
rm /run/stop-motivation-{main,child}.ready
systemctl restart stop-motivation-sigqueue.service
wait_ready
diff <(echo "-1 0x1000") /run/stop-motivation-main
diff <(echo "-1 0x1000") /run/stop-motivation-child

# Without motivation a plain kill() is used, i.e. SI_USER, which is 0
rm /run/stop-motivation-{main,child}
systemctl stop stop-motivation-sigqueue.service
diff <(echo "0 0x0") /run/stop-motivation-main
diff <(echo "0 0x0") /run/stop-motivation-child
