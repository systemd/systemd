#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Verify that the kernel keyrings of a dynamic UID are cleared before the UID is assigned anew

if ! command -v keyctl >/dev/null || [[ ! -e /proc/key-users ]]; then
    echo "keyctl or kernel keyring support not available, skipping"
    exit 77
fi

# The UID is hashed from the user name, hence use the same name each time to get the same UID. Link the user
# keyring into the session keyring, so that we possess the keys in it, and may search for them.
run() {
    systemd-run --quiet --wait --pipe --expand-environment=no \
                -p DynamicUser=yes \
                -p User=dynkeyring \
                -p KeyringMode=shared \
                bash -euxc "$1"
}

# Support for persistent keyrings is a kernel compile time option
PERSISTENT=0
if keyctl get_persistent @p >/dev/null; then
    PERSISTENT=1
fi

# shellcheck disable=SC2016
UID1="$(run '
    keyctl add user dynkeyring-test foo @u >&2
    keyctl search @u user dynkeyring-test >&2
    if [[ '"$PERSISTENT"' == 1 ]]; then
        p=$(keyctl get_persistent @s)
        keyctl add user dynkeyring-test-persistent foo "$p" >&2
        keyctl search "$p" user dynkeyring-test-persistent >&2
    fi
    id -u
')"

# shellcheck disable=SC2016
UID2="$(run '
    (! keyctl search @u user dynkeyring-test >&2)
    if [[ '"$PERSISTENT"' == 1 ]]; then
        p=$(keyctl get_persistent @s)
        (! keyctl search "$p" user dynkeyring-test-persistent >&2)
    fi
    # The keyring must remain usable
    keyctl add user dynkeyring-test bar @u >&2
    id -u
')"

# If the UIDs differ we did not test anything
[[ "$UID1" == "$UID2" ]]
