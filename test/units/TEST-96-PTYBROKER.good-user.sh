#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# The owner of a PTY may manage it (configure/hang-up/monitor) without re-authenticating,
# via the good_user shortcut keyed on the allocating UID. That shortcut must apply only when
# the backend's UID and primary GID match the owner's. A run0 shell allocated by an unprivileged
# caller can run as another user or with another primary group, so a same-UID process must not
# be able to manage it without the polkit check.

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# This subtest leans on the polkit check that the owner shortcut must fall through to. Without
# polkit there is nothing to gate against, so skip rather than report a spurious result.
if ! systemctl cat polkit.service &>/dev/null; then
    echo "polkit not available, skipping." >&2
    exit 77
fi

SOCKET_PATH=/run/systemd/io.systemd.PTYBroker
USER_NAME=pty96guser
RULES=/etc/polkit-1/rules.d/10-pty96-good-user.rules

at_exit() {
    set +e
    for n in pty96xuid pty96xgid pty96same; do
        varlinkctl call "$SOCKET_PATH" io.systemd.PTYBroker.HangUpPty "{\"name\":\"$n\"}" >/dev/null 2>&1
    done
    rm -f "$RULES"
    userdel -r "$USER_NAME" 2>/dev/null
}

trap at_exit EXIT

userdel -r "$USER_NAME" 2>/dev/null || true
useradd -M "$USER_NAME"
USER_UID="$(id -u "$USER_NAME")"

# Model the authenticated acquire that run0 performs: grant this unprivileged user polkit for
# acquire-pty-with-shell ONLY. The management actions are deliberately not granted, so whether
# they succeed depends solely on the good_user shortcut, not on any authorization.
mkdir -p "$(dirname "$RULES")"
cat >"$RULES" <<EOF
polkit.addRule(function(action, subject) {
    if (subject.user == "$USER_NAME" &&
        action.id == "io.systemd.PTYBroker.acquire-pty-with-shell") {
        return polkit.Result.YES;
    }
});
EOF
systemctl restart polkit

as_user() {
    runuser -u "$USER_NAME" -- "$@"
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
