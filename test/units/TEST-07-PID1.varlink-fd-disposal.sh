#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

if [[ ! -c /dev/fuse ]]; then
    modprobe fuse 2>/dev/null || :
fi
if [[ ! -c /dev/fuse ]]; then
    echo "/dev/fuse is not available, skipping" >&2
    exit 77
fi

MNT="$(mktemp -d /tmp/varlink-fuse.XXXXXX)"
cleanup() {
    # Avoid looking up the mount root: only its owner is allowed to access it.
    umount --no-canonicalize --lazy --quiet "$MNT" || :
    rmdir "$MNT"
}
trap cleanup EXIT

TESTUSER_UID="$(id -u testuser)"
TESTUSER_GID="$(id -g testuser)"

/usr/lib/systemd/tests/testdata/TEST-07-PID1.units/varlink-fd-disposal-fuse.py \
    "$MNT" "$TESTUSER_UID" "$TESTUSER_GID"
