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
    rm -f "$PASSPHRASE" /tmp/growfstest.log
}

trap at_exit EXIT

run_growfs() {
    SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console-prefixed "$GROWFS" "$MNT" 2>/tmp/growfstest.log
    cat /tmp/growfstest.log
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
    exit 0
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

# A volume whose dm-crypt table references the volume key in the kernel keyring (the default since
# cryptsetup 2.0). libcryptsetup refuses crypt_resize() of it with EPERM, unless growfs loads the key again
# through a token. This needs the TPM2 token.
create_volume
systemd-cryptenroll --unlock-key-file="$PASSPHRASE" --tpm2-device=auto --tpm2-public-key= --tpm2-pcrs= "$LOOP"

# growfs can only load the volume key through libcryptsetup's token plugin
if ! cryptsetup open --test-passphrase --token-only "$LOOP"; then
    echo "cryptsetup cannot unlock via the systemd-tpm2 token plugin, skipping"
    exit 0
fi

open_volume
cryptsetup status "$VOLUME" | grep 'key location: keyring' >/dev/null

# Nothing to grow
growfs_without_warnings

# Growing needs the volume key
OLD_FS_SIZE="$(findmnt -bno SIZE "$MNT")"
grow_backing_device 128M
growfs_without_warnings
mapping_has_largest_size
[[ "$(findmnt -bno SIZE "$MNT")" -gt "$OLD_FS_SIZE" ]]

# Without a token, growfs can't load the volume key: it must say so, and still succeed with resizing the
# file system to the old mapping size
systemd-cryptenroll --wipe-slot=tpm2 "$LOOP"
OLD_SIZE="$(blockdev --getsize64 "/dev/mapper/$VOLUME")"
grow_backing_device 192M
run_growfs
grep -F "Failed to grow $LOOP, its volume key is only in the kernel keyring" /tmp/growfstest.log >/dev/null
[[ "$(blockdev --getsize64 "/dev/mapper/$VOLUME")" -eq "$OLD_SIZE" ]]
