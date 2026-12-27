#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if ! systemctl --version | grep -F -- "+SELINUX" >/dev/null; then
    echo "Skipping because systemd is built without SELinux support" >>/skipped
    exit 77
fi

if ! kernel_supports_lsm selinux; then
    echo "Skipping because SELinux is not enabled in the kernel" >>/skipped
    exit 77
fi

if ! command -v sestatus >/dev/null || ! command -v getenforce >/dev/null; then
    echo "Skipping because sestatus and getenforce are not installed" >>/skipped
    exit 77
fi

# Note: ATTOW the following checks should work with both Fedora and upstream reference policy
#       (with or without MCS/MLS)

sestatus

# We should end up in permissive mode
[[ "$(getenforce)" == "Permissive" ]]

# Check PID 1's context
PID1_CONTEXT="$(ps -h -o label 1)"
[[ "$PID1_CONTEXT" =~ ^system_u:system_r:init_t(:s0)?$ ]]
# The same label should be attached to all PID 1's journal messages
journalctl -q -b -p info -n 5 --grep . _SELINUX_CONTEXT="$PID1_CONTEXT"

# If PID 1 loaded the policy, it ended up in the init label: either it switched to it, or it was
# already running in it (with the userspace_initial_context policy capability, or after switching
# root, when executing systemd again transitioned it). Either way, there should be no warning. The
# debug messages for the two cases are not checked: PID 1 logs them via kmsg before journald runs,
# and they may get lost there.
if journalctl -q -b -t systemd --grep 'Successfully loaded SELinux policy' >/dev/null; then
    (! journalctl -q -b -t systemd --grep 'Failed to transition into init label' >/dev/null)
fi

# Check context on a couple of arbitrarily-selected files/directories
[[ "$(stat --printf %C /run/systemd/journal/)" =~ ^system_u:object_r:(syslogd_runtime_t|syslogd_var_run_t)(:s0)?$ ]]
[[ "$(stat --printf %C /run/systemd/notify)" =~ ^system_u:object_r:(init_runtime_t|init_var_run_t)(:s0)?$ ]]
[[ "$(stat --printf %C /run/systemd/sessions/)" =~ ^system_u:object_r:(systemd_sessions_runtime_t|systemd_logind_sessions_t)(:s0)?$ ]]

# Check if our SELinux-related functionality works
#
# Since the SELinux policies vary wildly, use a context from some existing file
# as our test context
CONTEXT="$(stat -c %C /proc/sys/kernel/core_pattern)"

[[ "$(systemd-run --wait --pipe -p SELinuxContext="$CONTEXT" cat /proc/self/attr/current | tr -d '\0')" == "$CONTEXT" ]]
(! systemd-run --wait --pipe -p SELinuxContext="foo:bar:baz" cat /proc/self/attr/current)
(! systemd-run --wait --pipe -p ConditionSecurity='selinux' false)
systemd-run --wait --pipe -p ConditionSecurity='!selinux' false

# Private mounts carry the labels of the directories they replace, except in unprivileged user managers
DIRS=(/tmp /var/tmp /dev /var/lib)
HOST_LABELS="$(stat -c %C "${DIRS[@]}")"
SANDBOX=(--wait --pipe -p PrivateTmp=yes -p PrivateDevices=yes -p TemporaryFileSystem=/var/lib stat -c %C "${DIRS[@]}")
LABELS="$(systemd-run "${SANDBOX[@]}")"
assert_eq "$LABELS" "$HOST_LABELS"
LABELS="$(systemd-run --user --machine=.host "${SANDBOX[@]}")"
assert_eq "$LABELS" "$HOST_LABELS"
LABELS="$(systemd-run --user --machine=testuser@.host "${SANDBOX[@]}")"
(! grep -Fx "$HOST_LABELS" <<<"$LABELS")

# Pass a unique --machine= name on each invocation to avoid "already loaded" flakiness
NSPAWN_ARGS=(systemd-nspawn -q --volatile=yes --directory=/ --bind-ro=/etc --inaccessible=/etc/machine-id)
[[ "$("${NSPAWN_ARGS[@]}" --machine="nspawn-test-0" cat /proc/self/attr/current | tr -d '\0')" != "$CONTEXT" ]]
[[ "$("${NSPAWN_ARGS[@]}" --machine="nspawn-test-1" --selinux-context="$CONTEXT" cat /proc/self/attr/current | tr -d '\0')" == "$CONTEXT" ]]
[[ "$("${NSPAWN_ARGS[@]}" --machine="nspawn-test-2" stat --printf %C /run)" != "$CONTEXT" ]]
[[ "$("${NSPAWN_ARGS[@]}" --machine="nspawn-test-3" --selinux-apifs-context="$CONTEXT" stat --printf %C /run)" == "$CONTEXT" ]]
[[ "$("${NSPAWN_ARGS[@]}" --machine="nspawn-test-4" --selinux-apifs-context="$CONTEXT" --tmpfs=/tmp stat --printf %C /tmp)" == "$CONTEXT" ]]

if [[ -n "${TEST_SELINUX_CHECK_AVCS:-}" ]] && ((TEST_SELINUX_CHECK_AVCS)); then
    (! journalctl -t audit -g AVC -o cat)
fi

touch /testok
