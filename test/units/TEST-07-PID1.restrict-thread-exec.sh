#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# RestrictThreadExec= in system.conf refuses execve() in every thread except the thread group leader.

if systemctl --version | grep -F -- "-BPF_FRAMEWORK" >/dev/null; then
    echo "BPF framework not compiled in, skipping" >&2
    exit 77
fi

if systemd-detect-virt --container --quiet; then
    echo "BPF LSM programs cannot be attached from a container, skipping" >&2
    exit 77
fi

if ! grep -E '(^|,)bpf(,|$)' /sys/kernel/security/lsm >/dev/null; then
    echo "BPF LSM not enabled, skipping" >&2
    exit 77
fi

if ! command -v python3 >/dev/null; then
    echo "python3 not available, skipping" >&2
    exit 77
fi

ENOSYS="$(python3 -c 'import errno; print(errno.ENOSYS)')"

# Exit status of "sh -c 'exit 42'" executed in a secondary thread, or the errno execve() failed with.
thread_exec() {
    local rc=0

    python3 -c '
import os, sys, threading
err = 0
def run():
    global err
    try:
        os.execv("/bin/sh", ["sh", "-c", "exit 42"])
    except OSError as e:
        err = e.errno
t = threading.Thread(target=run)
t.start()
t.join()
sys.exit(err)
' || rc=$?
    echo "$rc"
}

# The same from the thread group leader, while another thread runs.
leader_exec() {
    local rc=0

    python3 -c '
import os, threading, time
threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
os.execv("/bin/sh", ["sh", "-c", "exit 42"])
' || rc=$?
    echo "$rc"
}

# A child spawned from a secondary thread is the thread group leader of its own process.
thread_spawn() {
    local rc=0

    python3 -c '
import subprocess, sys, threading
rc = None
def run():
    global rc
    rc = subprocess.run(["sh", "-c", "exit 42"]).returncode
t = threading.Thread(target=run)
t.start()
t.join()
sys.exit(rc)
' || rc=$?
    echo "$rc"
}

# IDs of the loaded programs; the kernel truncates the name to 15 characters.
prog_ids() {
    bpftool prog show | awk '$2 == "lsm" && $4 ~ /^restrict_thread/ { sub(":", "", $1); print $1 }'
}

set_restrict_thread_exec() {
    mkdir -p /run/systemd/system.conf.d
    printf '[Manager]\nRestrictThreadExec=%s\n' "$1" >/run/systemd/system.conf.d/99-restrict-thread-exec.conf
}

at_exit() {
    set +e
    rm -f /run/systemd/system.conf.d/99-restrict-thread-exec.conf
    systemctl daemon-reexec
}

[[ "$(thread_exec)" -eq 42 ]]

trap at_exit EXIT

set_restrict_thread_exec yes
systemctl daemon-reexec
[[ "$(thread_exec)" -eq "$ENOSYS" ]]
[[ "$(leader_exec)" -eq 42 ]]
[[ "$(thread_spawn)" -eq 42 ]]

# The program stays attached across reexec and reload, without being loaded again.
if command -v bpftool >/dev/null; then
    id="$(prog_ids)"
    [[ "$id" =~ ^[0-9]+$ ]]
fi
systemctl daemon-reexec
[[ "$(thread_exec)" -eq "$ENOSYS" ]]
systemctl daemon-reload
[[ "$(thread_exec)" -eq "$ENOSYS" ]]
if command -v bpftool >/dev/null; then
    [[ "$(prog_ids)" == "$id" ]]
fi

# A configuration change applies on reload as well as on reexec.
set_restrict_thread_exec no
systemctl daemon-reload
[[ "$(thread_exec)" -eq 42 ]]
set_restrict_thread_exec yes
systemctl daemon-reload
[[ "$(thread_exec)" -eq "$ENOSYS" ]]
set_restrict_thread_exec no
systemctl daemon-reexec
[[ "$(thread_exec)" -eq 42 ]]
