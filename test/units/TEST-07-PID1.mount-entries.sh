#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2016
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Tests for how mount entries on the same or nested paths interact with each other.

# Bind sources are put on the root file system, so that the file system type of
# the bind can be told apart from tmpfs.
bind_source=/root/mount-entries-bind-source
mkdir "$bind_source"
echo marker >"$bind_source/marker"
echo marker >/root/mount-entries-var-marker
mkdir /tmp/mount-entries-rw

cleanup() {
    rm -rf "$bind_source" /root/mount-entries-var-marker /tmp/mount-entries-rw
}
trap cleanup EXIT

# If read-only and read-write are requested for the same path, the more
# restrictive one wins.
systemd-run --wait --pipe \
    -p ReadOnlyPaths=/tmp/mount-entries-rw \
    -p ReadWritePaths=/tmp/mount-entries-rw \
    bash -xec '(! test -w /tmp/mount-entries-rw)'

# A bind mount takes over the read-only attribute of an attribute-only entry on
# the same path.
systemd-run --wait --pipe \
    -p BindPaths="$bind_source:/mnt" \
    -p ReadOnlyPaths=/mnt \
    bash -xec '
        test -f /mnt/marker
        (! test -w /mnt)
    '

# So does a tmpfs, rather than being dropped.
systemd-run --wait --pipe \
    -p TemporaryFileSystem=/var \
    -p ReadOnlyPaths=/var \
    bash -xec '
        [[ "$(stat -fc %T /var)" == tmpfs ]]
        (! test -w /var)
    '

# An inaccessible node wins over a bind mount on the same path.
systemd-run --wait --pipe \
    -p BindPaths="$bind_source:/mnt" \
    -p InaccessiblePaths=/mnt \
    bash -xec '(! test -e /mnt/marker)'

# Mounts on nested paths are applied in path order, hence a bind below a tmpfs
# is visible in the tmpfs.
systemd-run --wait --pipe \
    -p TemporaryFileSystem=/var \
    -p BindPaths=/root/mount-entries-var-marker:/var/marker \
    bash -xec '
        [[ "$(stat -fc %T /var)" == tmpfs ]]
        test -f /var/marker
    '

# The entries implied by the sandboxing options for the paths below /sys/ and
# /proc/ are skipped if the paths are hidden by another mount.
systemd-run --wait --pipe \
    -p ProtectKernelTunables=yes \
    -p ProtectControlGroups=yes \
    -p ProtectHostname=yes \
    -p BindPaths="$bind_source:/sys" \
    -p BindPaths="$bind_source:/proc" \
    bash -xec '
        test -f /sys/marker
        test -f /proc/marker
    '

# In coverage builds ProtectSystem= and ProtectHome= are disabled via a drop-in
# that overrides the transient settings, hence the test cases that rely on them
# are skipped there.
if [[ -z "${COVERAGE_BUILD_DIR:-}" ]]; then
    # Entries below an inaccessible path are masked.
    systemd-run --wait --pipe \
        -p ProtectHome=yes \
        -p BindPaths="$bind_source:/home/sub" \
        bash -xec '(! test -e /home/sub)'

    # With RootDirectory= /run/ is a fresh tmpfs (as MountAPIVFS= is implied),
    # hence /run/user/ does not exist unless it is created. Both the inaccessible
    # node that ProtectHome=yes puts there and the read-write carve-out that
    # ProtectSystem=strict puts on the same path must be skipped instead of
    # failing the unit.
    systemd-run --wait --pipe \
        -p RootDirectory=/ \
        -p ProtectHome=yes \
        -p ProtectSystem=strict \
        bash -xec '
            [[ "$(stat -fc %T /run)" == tmpfs ]]
            (! test -e /run/user)
            (! test -w /etc)
        '

    # Same for DynamicUser=yes, which implies ProtectSystem=strict and
    # ProtectHome=read-only.
    systemd-run --wait --pipe \
        -p DynamicUser=yes \
        -p RootDirectory=/ \
        bash -xec '(! test -e /run/user)'
fi
