#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Coverage for the manager-level (PID 1-wide) seccomp filter:
# SystemCallFilter=, SystemCallErrorNumber= in system.conf.
# See: https://github.com/systemd/systemd/issues/45130

mkdir -p /etc/systemd/system.conf.d
cat >/etc/systemd/system.conf.d/50-test-systemcalls.conf <<EOF
[Manager]
SystemCallFilter=~@obsolete
SystemCallErrorNumber=EUCLEAN
EOF

# Re-exec PID 1. This runs the same config parsing + filter loading code
# path as boot-time application. Note: seccomp filters cannot be removed
# once installed, so PID 1 keeps this filter until the VM is discarded.
# That is fine: nothing legitimately uses @obsolete syscalls, so the
# remaining subtests in this suite are unaffected.
systemctl daemon-reexec

# Children forked after the re-exec inherit the filter. A denied syscall
# must fail with the configured errno, not fake success: a zero-initialized
# filter errno maps to SCMP_ACT_ERRNO(0), which makes the syscall appear
# to succeed. Both assertions below catch that.
if command -v python3 >/dev/null && [[ "$(uname -m)" == "x86_64" ]]; then
    systemd-run --wait --pipe python3 <<'EOF'
import ctypes, errno

libc = ctypes.CDLL(None, use_errno=True)

# sysfs() is in @obsolete for x86_64, syscall number 139 on x86_64
# Pass option 0 explicitly: without a filter sysfs(0) returns a positive
# count of filesystem types, so a filter miss can't be mistaken for a
# coincidence of error paths.
rc = libc.syscall(139, 0)
err = ctypes.get_errno()
assert rc == -1, f"sysfs() returned {rc}, expected failure"
assert err == errno.EUCLEAN, f"expected EUCLEAN, got {err}"

# Non-obsolete syscalls must be unaffected
assert libc.getpid() > 0
EOF
fi

# Units can only tighten on top of the inherited filter, never loosen it
systemd-run --wait --pipe -p 'SystemCallFilter=~@module' bash -c 'true'
systemd-run --wait --pipe -p 'SystemCallFilter=@system-service' bash -c 'true'

# Drop the config again: later re-execs must not stack another copy
rm -f /etc/systemd/system.conf.d/50-test-systemcalls.conf
systemctl daemon-reexec
