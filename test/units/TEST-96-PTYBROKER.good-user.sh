#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# The owner of a PTY may manage it (configure/hang-up/monitor) without re-authenticating,
# via the good_user shortcut keyed on the allocating UID. That shortcut must apply only when
# the backend's UID and primary GID match the owner's. A run0 shell allocated by an unprivileged
# caller can run as another user or with another primary group, so a same-UID process must not
# be able to manage it without the polkit check. For a shell backend the managing caller's own
# effective GID must equal the backend's as well, so an owner that acquired the shell while its own
# effective GID already matched cannot leave the shortcut open to same-UID callers in another group.
# A take backend is supplied by the owner, so it keeps the UID-only shortcut (no GID check).

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# This subtest leans on the polkit check that the owner shortcut must fall through to. Without
# polkit there is nothing to gate against, so skip rather than report a spurious result.
if ! systemctl cat polkit.service &>/dev/null; then
    echo "polkit not available, skipping." >&2
    exit 77
fi

# Varlink polkit checks carry a pidfd subject (kernel >= 6.5 and polkit >= 124). Without it the
# authorized AcquirePty itself fails, so skip rather than report a spurious management failure.
if ! systemd-analyze compare-versions "$(uname -r)" ge 6.5 ||
   ! systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; then
    echo "polkit with pidfd support is required, skipping." >&2
    exit 77
fi

SOCKET_PATH=/run/systemd/io.systemd.PTYBroker
USER_NAME=pty96guser
GROUP_NAME=pty96ggrp
RULES=/etc/polkit-1/rules.d/10-pty96-good-user.rules

at_exit() {
    set +e
    for n in pty96xuid pty96xgid pty96same pty96sgrp pty96egid pty96take; do
        varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty "{\"name\":\"$n\"}" >/dev/null 2>&1
    done
    pkill -KILL -u "$USER_NAME" 2>/dev/null
    rm -f "$RULES"
    userdel -r "$USER_NAME" 2>/dev/null
    groupdel "$GROUP_NAME" 2>/dev/null
}

trap at_exit EXIT

userdel -r "$USER_NAME" 2>/dev/null || true
groupdel "$GROUP_NAME" 2>/dev/null || true
useradd -M "$USER_NAME"
USER_UID="$(id -u "$USER_NAME")"

# A secondary group the user belongs to, used by Case 5 to model an owner that acquired its shell
# while its effective GID was already that group's (as sg or a group password would leave it).
groupadd "$GROUP_NAME"
usermod -aG "$GROUP_NAME" "$USER_NAME"

# Model the authenticated acquire that run0 performs: grant this unprivileged user polkit for the
# acquisition actions only (acquire-pty-with-shell for the shell cases, and acquire-pty for the take
# backend in Case 6). The three management actions (monitor/configure/hang-up) are deliberately not
# granted, so whether they succeed depends solely on the good_user shortcut.
mkdir -p "$(dirname "$RULES")"
cat >"$RULES" <<EOF
polkit.addRule(function(action, subject) {
    if (subject.user == "$USER_NAME" &&
        (action.id == "io.systemd.PTYBroker.acquire-pty-with-shell" ||
         action.id == "io.systemd.PTYBroker.acquire-pty")) {
        return polkit.Result.YES;
    }
});
EOF
systemctl restart polkit

as_user() {
    runuser -u "$USER_NAME" -- "$@"
}

# As the user but with its effective GID forced to $GROUP_NAME's, the way sg/newgrp would.
as_user_g() {
    runuser -u "$USER_NAME" -g "$GROUP_NAME" -- "$@"
}

# Check the expected error as well as the exit status, so that an unrelated connection or
# terminal-forwarding failure cannot be mistaken for an authorization refusal.
expect_failure_with() {
    local expected="$1"
    shift

    local out
    if out="$("$@" 2>&1)"; then
        echo "'$*' unexpectedly succeeded" >&2
        return 1
    fi

    grep -F "$expected" <<<"$out" >/dev/null
}

acquire_as_user() {
    # $1: pty name, $2: user the shell runs as, $3: optional primary group
    local group_json=
    if [[ -n "${3:-}" ]]; then
        group_json=",\"group\":\"$3\""
    fi

    as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.AcquirePty \
        "{\"frontendType\":\"null\",\"backendType\":\"shell\",\"name\":\"$1\",\"user\":\"$2\"$group_json,\"commandLine\":[\"sleep\",\"infinity\"]}"
}

# --- Case 1: the cross-UID case. Unprivileged user allocates a ROOT shell, then a second
# process on the same UID tries to manage it. The acquire is authorized; the management
# must not be allowed by the owner shortcut, since the shell runs as root. ---
acquire_as_user pty96xuid root | jq -e '.name == "pty96xuid"' >/dev/null

# The broker records an unprivileged owner over a shell backend that runs as root.
varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ListPty "{\"name\":\"pty96xuid\"}" \
    | jq -e ".ownerUID == $USER_UID and .backendType == \"shell\"" >/dev/null

# ConfigurePty is a one-shot management call gated by good_user. As the same unprivileged UID,
# with no polkit grant for configure-pty and no agent, it must be refused. On an unpatched
# broker the owner shortcut allows it, which is the regression.
expect_failure_with io.systemd.InteractiveAuthenticationRequired \
    as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96xuid"}'

# MonitorPty must be refused before its connection is upgraded. ptyctl exercises the real
# bidirectional monitor path; timeout bounds the failure on an unpatched broker where the
# owner shortcut otherwise lets the monitor attach.
expect_failure_with io.systemd.InteractiveAuthenticationRequired \
    as_user timeout 10 ptyctl --quiet --no-ask-password monitor pty96xuid </dev/null

# HangUpPty is gated the same way and must leave the root shell alive.
expect_failure_with io.systemd.InteractiveAuthenticationRequired \
    as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96xuid"}'

# The shell must still be alive (the refused calls changed nothing).
varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ListPty '{"name":"pty96xuid"}' \
    | jq -e '.name == "pty96xuid"' >/dev/null
# Clean up as root (authorized), not via the shortcut under test.
varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96xuid"}'
wait_for_pty_deregistration pty96xuid

# --- Case 2: a shell running as the owner's UID but with a different primary GID must also
# require authentication. A UID-only check would incorrectly retain the shortcut here. ---
acquire_as_user pty96xgid "$USER_NAME" root | jq -e '.name == "pty96xgid"' >/dev/null
expect_failure_with io.systemd.InteractiveAuthenticationRequired \
    as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96xgid"}'
varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96xgid"}'
wait_for_pty_deregistration pty96xgid

# --- Case 3: the shortcut must still work for a shell that uses the owner's UID and primary
# GID. The unprivileged user manages it from a second process with no further authorization. ---
acquire_as_user pty96same "$USER_NAME" | jq -e '.name == "pty96same"' >/dev/null
as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96same"}' >/dev/null
as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96same"}'
wait_for_pty_deregistration pty96same

# --- Case 4: a shell explicitly given the owner's OWN primary group must stay manageable. This is
# the positive control for the group path: it proves the shortcut is retained when the resolved
# group matches, rather than Case 2 passing merely because a failed group lookup disables it. ---
acquire_as_user pty96sgrp "$USER_NAME" "$(id -gn "$USER_NAME")" | jq -e '.name == "pty96sgrp"' >/dev/null
as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96sgrp"}' >/dev/null
as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96sgrp"}'
wait_for_pty_deregistration pty96sgrp

# --- Case 5: the owner acquires while its effective GID already equals the shell's group (as under
# sg), so owner_gid == backend_gid and a check made only at acquire time would keep the shortcut on
# for every same-UID process. Management must still be refused for a same-UID caller whose effective
# GID differs, and remain allowed for one whose effective GID matches the backend. ---
as_user_g varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.AcquirePty \
    "{\"frontendType\":\"null\",\"backendType\":\"shell\",\"name\":\"pty96egid\",\"user\":\"$USER_NAME\",\"group\":\"$GROUP_NAME\",\"commandLine\":[\"sleep\",\"infinity\"]}" \
    | jq -e '.name == "pty96egid"' >/dev/null
# Same UID, different effective GID: must fall through to polkit and be refused.
expect_failure_with io.systemd.InteractiveAuthenticationRequired \
    as_user varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96egid"}'
# Same UID and matching effective GID: the shortcut still applies, so management succeeds.
as_user_g varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96egid"}' >/dev/null
as_user_g varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96egid"}'
wait_for_pty_deregistration pty96egid

# --- Case 6: a take backend is supplied by the owner (not run as a resolved user), so the
# shell-only effective-GID check must be skipped and the UID-only shortcut kept. A same-UID caller
# under a DIFFERENT effective GID must still manage it without polkit. This guards both directions:
# the GID check must not extend to take backends, and their existing shortcut must not be dropped.
# The owner holds the backend here via systemd-pty-forward, which calls AcquirePty with a null
# frontend and a take backend, the same shape the other TEST-96 subtests exercise as root. ---
as_user systemd-pty-forward --quiet --console=broker --pty-name=pty96take -- sleep infinity &
FWD_PID=$!
timeout 10 bash -c 'until ptyctl list | grep -F pty96take >/dev/null; do sleep .5; done'
# Assert it really is a take backend owned by the unprivileged user (grep alone would match the name).
varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ListPty '{"name":"pty96take"}' \
    | jq -e ".ownerUID == $USER_UID and .backendType == \"take\"" >/dev/null
as_user_g varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.ConfigurePty '{"name":"pty96take"}' >/dev/null
as_user_g varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty '{"name":"pty96take"}'
wait_for_pty_deregistration pty96take
kill "$FWD_PID" 2>/dev/null || true
wait "$FWD_PID" 2>/dev/null || true
