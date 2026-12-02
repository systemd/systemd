#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# systemd-growfs on LUKS2 volumes

GROWFS=/usr/lib/systemd/systemd-growfs
VOLUME=growfstest
MNT=/tmp/growfstest.mnt
PASSPHRASE=/tmp/growfstest.passphrase

at_exit() {
    set +e

    [[ -n "${LOOP:-}" ]] && remove_volume
    [[ -n "${IMAGE:-}" ]] && rm -f "$IMAGE"
    [[ -d "$MNT" ]] && rmdir "$MNT"
    rm -f "$PASSPHRASE" /tmp/growfstest.log
}

trap at_exit EXIT

run_growfs() {
    SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console-prefixed "$GROWFS" "$MNT" 2>&1 | tee /tmp/growfstest.log
}

growfs_without_warnings() {
    run_growfs
    # Each line starts with "<facility * 8 + priority>"; fail on warnings and anything more severe
    awk -F '[<>]' '/^<[0-9]+>/ && $2 % 8 <= 4 { print "Unexpected:", $0; bad = 1 } END { exit bad }' /tmp/growfstest.log
}

create_volume() {
    IMAGE="$(mktemp /var/tmp/growfstest-XXX.img)"
    truncate -s 64M "$IMAGE"
    LOOP="$(losetup --show --find "$IMAGE")"
    cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom --sector-size 4096 "$LOOP" "$PASSPHRASE"
}

# Arguments: extra options for "cryptsetup open"
open_volume() {
    cryptsetup open --key-file="$PASSPHRASE" "$@" "$LOOP" "$VOLUME"
    mkfs.ext4 -q "/dev/mapper/$VOLUME"
    mkdir -p "$MNT"
    mount "/dev/mapper/$VOLUME" "$MNT"
}

remove_volume() {
    umount "$MNT"
    cryptsetup close "$VOLUME"
    losetup -d "$LOOP"
    rm -f "$IMAGE"
    unset LOOP IMAGE
}

grow_backing_device() {
    truncate -s "${1:?}" "$IMAGE"
    losetup --set-capacity "$LOOP"
}

# The largest size of the mapping is the backing device minus the LUKS2 header, rounded down to the
# encryption sector size
mapping_has_largest_size() {
    local data_offset largest

    data_offset="$(cryptsetup luksDump --dump-json-metadata "$LOOP" | jq -r '.segments."0".offset')"
    largest=$(($(blockdev --getsize64 "$LOOP") - data_offset))
    largest=$((largest - largest % 4096))
    [[ "$(blockdev --getsize64 "/dev/mapper/$VOLUME")" -eq "$largest" ]]
}

if [[ ! -x "$GROWFS" ]]; then
    echo "no systemd-growfs, skipping"
    exit 77
fi
if ! systemctl --version | grep "+LIBCRYPTSETUP\b" >/dev/null; then
    echo "systemd-growfs built without libcryptsetup, skipping"
    exit 77
fi

echo -n passphrase >"$PASSPHRASE"
chmod 0600 "$PASSPHRASE"

# Grow a volume by an amount that isn't a multiple of the encryption sector size: growfs must grow the
# mapping as far as possible, and then the file system
create_volume
open_volume --disable-keyring
OLD_FS_SIZE="$(findmnt -bno SIZE "$MNT")"
grow_backing_device $((128 * 1024 * 1024 + 512))
growfs_without_warnings
mapping_has_largest_size
[[ "$(findmnt -bno SIZE "$MNT")" -gt "$OLD_FS_SIZE" ]]

# Another grow is a no-op for the unaligned rest of the backing device
OLD_SIZE="$(blockdev --getsize64 "/dev/mapper/$VOLUME")"
growfs_without_warnings
[[ "$(blockdev --getsize64 "/dev/mapper/$VOLUME")" -eq "$OLD_SIZE" ]]
remove_volume

# growfs must not try to grow if there is nothing to grow. This avoids a noisy EPERM error, see
# https://github.com/systemd/systemd/issues/30270.
create_volume
open_volume
cryptsetup status "$VOLUME" | grep 'key location: keyring' >/dev/null
OLD_SIZE="$(blockdev --getsize64 "/dev/mapper/$VOLUME")"
growfs_without_warnings
[[ "$(blockdev --getsize64 "/dev/mapper/$VOLUME")" -eq "$OLD_SIZE" ]]
