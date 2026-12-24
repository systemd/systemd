#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2016
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Tests for how mount entries on the same or nested paths interact with each other.

# Bind sources are put on the root file system, so that the file system type of
# the bind can be told apart from tmpfs and proc.
bind_source=/root/mount-entries-bind-source
proc_source=/root/mount-entries-proc-source
mkdir "$bind_source" "$proc_source"
echo marker >"$bind_source/marker"
echo marker >"$proc_source/marker"
cp /bin/true "$proc_source/true"
echo marker >/root/mount-entries-var-marker
mkdir /tmp/mount-entries-rw /tmp/mount-entries-ro
ln -s mount-entries-ro /tmp/mount-entries-ro-link

cleanup() {
    rm -rf "$bind_source" "$proc_source" /root/mount-entries-var-marker
    rm -rf /tmp/mount-entries-rw /tmp/mount-entries-ro /tmp/mount-entries-ro-link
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

# The attributes of a mount do not apply to another mount on the same path: the
# bind stays executable, even though the API VFS mount from MountAPIVFS= that it
# replaces is not.
systemd-run --wait --pipe \
    -p MountAPIVFS=yes \
    -p BindPaths="$proc_source:/proc" \
    bash -xec '
        [[ "$(stat -fc %T /proc)" != proc ]]
        test -f /proc/marker
        /proc/true
    '

# If a mount is skipped, the next one for the same path is applied, and takes
# over the attributes of the attribute-only entries.
systemd-run --wait --pipe \
    -p PrivateTmp=disconnected \
    -p BindPaths=-/nonexistent:/tmp \
    -p ReadOnlyPaths=/tmp \
    bash -xec '
        (! test -e /tmp/mount-entries-rw)
        (! test -w /tmp)
    '

# If all mounts are skipped, the attribute-only entries are applied on their
# own, with the more restrictive one winning.
systemd-run --wait --pipe \
    -p ProtectKernelTunables=yes \
    -p ProtectControlGroups=yes \
    -p BindPaths=-/nonexistent:/sys/fs/cgroup \
    bash -xec '(! test -w /sys/fs/cgroup)'

# Same if the attribute-only entry refers to the path through a symlink.
systemd-run --wait --pipe \
    -p BindPaths=-/nonexistent:/tmp/mount-entries-ro \
    -p ReadOnlyPaths=/tmp/mount-entries-ro-link \
    bash -xec '(! test -w /tmp/mount-entries-ro)'

# If the mount point does not exist either, the attribute-only entries are
# skipped, too.
systemd-run --wait --pipe \
    -p BindPaths=-/nonexistent:/tmp/mount-entries-nonexistent \
    -p NoExecPaths=/tmp/mount-entries-nonexistent \
    bash -xec '(! test -e /tmp/mount-entries-nonexistent)'

# If the same mount is requested multiple times, the more restrictive one wins.
systemd-run --wait --pipe \
    -p BindPaths="$bind_source:/mnt" \
    -p BindReadOnlyPaths="$bind_source:/mnt" \
    bash -xec '
        test -f /mnt/marker
        (! test -w /mnt)
    '

# An attribute-only entry is not redundant if more attributes are requested for
# its path than for the parent path.
systemd-run --wait --pipe \
    -p ReadOnlyPaths="/ $proc_source" \
    -p NoExecPaths="$proc_source" \
    bash -xec "(! $proc_source/true)"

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

# An explicitly configured tmpfs overrides the private one from PrivateTmp=.
systemd-run --wait --pipe \
    -p PrivateTmp=yes \
    -p TemporaryFileSystem=/tmp:mode=0700 \
    bash -xec '[[ "$(stat -c %a /tmp)" == 700 ]]'

# An explicitly configured tmpfs overrides the private one from PrivateDevices=,
# and keeps its own attributes, i.e. it stays writable.
systemd-run --wait --pipe \
    -p PrivateDevices=yes \
    -p TemporaryFileSystem=/dev \
    bash -xec '
        [[ "$(stat -fc %T /dev)" == tmpfs ]]
        (! test -e /dev/null)
        test -w /dev
    '

# An explicitly configured tmpfs overrides the private one from PrivateNetwork=,
# and keeps its own attributes, i.e. it stays executable.
systemd-run --wait --pipe \
    -p PrivateNetwork=yes \
    -p TemporaryFileSystem=/sys \
    bash -xec '
        [[ "$(stat -fc %T /sys)" == tmpfs ]]
        (! test -e /sys/class)
        cp /bin/true /sys/
        /sys/true
    '

# An explicitly configured tmpfs overrides the API VFS mounts from MountAPIVFS=,
# and the entries implied for the paths below them are skipped.
systemd-run --wait --pipe \
    -p MountAPIVFS=yes \
    -p ProtectKernelTunables=yes \
    -p ProtectControlGroups=yes \
    -p ProtectHostname=yes \
    -p TemporaryFileSystem=/sys \
    -p TemporaryFileSystem=/proc \
    bash -xec '
        [[ "$(stat -fc %T /sys)" == tmpfs ]]
        [[ "$(stat -fc %T /proc)" == tmpfs ]]
        (! test -e /sys/fs)
        (! test -e /proc/sys)
    '

# The options of an explicitly configured tmpfs win over the ones of the implied
# /run/ tmpfs.
systemd-run --wait --pipe \
    -p RootDirectory=/ \
    -p TemporaryFileSystem=/run:mode=0700 \
    bash -xec '[[ "$(stat -c %a /run)" == 700 ]]'

# In coverage builds ProtectSystem= and ProtectHome= are disabled via a drop-in
# that overrides the transient settings, hence the test cases that rely on them
# are skipped there.
if [[ -z "${COVERAGE_BUILD_DIR:-}" ]]; then
    # Entries below an inaccessible path are masked.
    systemd-run --wait --pipe \
        -p ProtectHome=yes \
        -p BindPaths="$bind_source:/home/sub" \
        bash -xec '(! test -e /home/sub)'

    # An explicitly configured tmpfs overrides the implied one from
    # ProtectHome=tmpfs, and keeps its own attributes, i.e. it stays writable.
    systemd-run --wait --pipe \
        -p ProtectHome=tmpfs \
        -p TemporaryFileSystem=/home \
        bash -xec '
            [[ "$(stat -fc %T /home)" == tmpfs ]]
            [[ -z "$(ls -A /home)" ]]
            test -w /home
        '

    # An explicitly configured bind overrides the inaccessible node from
    # ProtectHome=yes, and keeps its own attributes, i.e. it stays writable.
    systemd-run --wait --pipe \
        -p ProtectHome=yes \
        -p BindPaths="$bind_source:/home" \
        bash -xec '
            [[ "$(stat -fc %T /home)" != tmpfs ]]
            test -f /home/marker
            test -w /home
        '

    # An explicitly configured tmpfs is not made read-only by ProtectSystem=yes.
    systemd-run --wait --pipe \
        -p ProtectSystem=yes \
        -p TemporaryFileSystem=/boot \
        bash -xec '
            [[ "$(stat -fc %T /boot)" == tmpfs ]]
            [[ -z "$(ls -A /boot)" ]]
            test -w /boot
        '

    # An explicitly configured attribute-only entry does not loosen the implied
    # one for the same path.
    systemd-run --wait --pipe \
        -p ProtectSystem=yes \
        -p ReadWritePaths=/usr \
        bash -xec '(! test -w /usr)'

    # An optional bind whose source does not exist is skipped, and the
    # inaccessible node from ProtectHome=yes that it overrides is applied after
    # all, and masks the entries below it.
    touch /root/mount-entries-fallback-marker
    systemd-run --wait --pipe \
        -p ProtectHome=yes \
        -p BindPaths=-/nonexistent:/root \
        bash -xec '(! test -e /root/mount-entries-fallback-marker)'
    systemd-run --wait --pipe \
        -p ProtectHome=yes \
        -p BindPaths=-/nonexistent:/home \
        -p ReadWritePaths=/home/sub \
        bash -xec '(! test -e /home/sub)'
    rm -f /root/mount-entries-fallback-marker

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
