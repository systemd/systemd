#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail
# Most helpers below are used in command substitutions
shopt -s inherit_errexit

# Checks that hibernation works on systems with a TPM, and that systemd-hibernate-resume.service measures
# "hibernate-thaw" into PCR 11 if (and only if) there's a hibernation image to resume from.
#
#   boot 0: reboot right away, see below.
#   boot 1: hibernate and resume. PCR 11 must reflect the "enter-initrd:hibernate-thaw" phase path then, and
#           a LUKS volume bound to that must unlock, but only after the resume. Then pretend that we
#           hibernated, without actually writing an image, and reboot.
#   boot 2: "hibernate-thaw" must not have been measured. Then place an image on the swap device that the
#           kernel cannot load, and reboot.
#   boot 3: the initrd must have tried to resume from the broken image, and rebooted when that failed. This
#           is the boot after that, i.e. again without "hibernate-thaw".

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

export SYSTEMD_LOG_LEVEL=debug

SD_PCRLOCK=/usr/lib/systemd/systemd-pcrlock
SWAP=/dev/disk/by-id/virtio-hibernate
HIBERNATE_LOCATION=/sys/firmware/efi/efivars/HibernateLocation-8cf2644b-4b0b-428f-9387-6d876050dc67
IMAGE=/var/tmp/hibernate-thaw.luks
PAGE_SIZE="$(getconf PAGESIZE)"

skip() {
    echo "$1, skipping the test" | tee --append /skipped
    exit 77
}

# Prints the name of the TPM. There's only one, but it might get a new name in revive_tpm().
tpm_name() {
    local p=(/sys/class/tpm/tpm*)
    [[ ${#p[@]} -eq 1 && -e "${p[0]}" ]]
    echo "${p[0]##*/}"
}

pcr11() {
    local tpm v
    tpm="$(tpm_name)"
    v="$(<"/sys/class/tpm/$tpm/pcr-sha256/11")"
    echo "${v,,}"
}

# Prints the value of a PCR (first argument) after extending it with the specified digest
extend_digest() {
    local v="${1:?}${2:?}"
    echo -n "${v^^}" | basenc --base16 -d | sha256sum | cut -d ' ' -f 1
}

# Prints the value PCR 11 has after the specified boot phases. The events measured before userspace are
# replayed from the firmware event log.
expected_pcr11() {
    local events v d
    v="$(printf '0%.0s' {1..64})"
    events="$("$SD_PCRLOCK" log --json=short | jq -r '.log[] | select(.pcr == 11 and .phase == "F") | .sha256')"

    while read -r d; do
        v="$(extend_digest "$v" "$d")"
    done <<<"$events"

    for d in "$@"; do
        v="$(extend_digest "$v" "$(echo -n "$d" | sha256sum | cut -d ' ' -f 1)")"
    done

    echo "$v"
}

swap_signature() {
    # Bypass the page cache, since the kernel does too when it updates the signature
    dd if="$SWAP" bs="$PAGE_SIZE" count=1 iflag=direct status=none | tail -c 10 | tr -d '\0'
}

# If the kernel is built with CONFIG_TCG_TPM2_HMAC=y it considers the TPM reset during the hibernation an
# attack, and disables the TPM, as the null seed changed. That's nothing we can do anything about, but we still
# want to know what was measured. Hence, make the driver probe the device again. The kernel only notices on the
# next operation that uses a session, which might be triggered at any time in the background, hence don't check
# if the TPM still works, but do this always on such kernels.
revive_tpm() {
    local tpm device driver

    tpm="$(tpm_name)"
    # This attribute only exists with CONFIG_TCG_TPM2_HMAC=y
    [[ -e "/sys/class/tpm/$tpm/null_name" ]] || return 0

    device="$(readlink -f "/sys/class/tpm/$tpm/device")"
    driver="$(readlink -f "$device/driver")"
    echo "${device##*/}" >"$driver/unbind"
    echo "${device##*/}" >"$driver/bind"
    tpm="$(tpm_name)"
    udevadm wait --timeout=30 --settle "/dev/$tpm" "/dev/tpmrm${tpm#tpm}"
}

unlock() {
    systemd-cryptsetup attach hibernate-thaw "$IMAGE" - tpm2-device=auto,headless=1
}

# Sets the EFI variable systemd-sleep sets when it hibernates.
fake_hibernate_location() {
    local id image_id uuid
    # shellcheck source=/dev/null
    id="$(. /etc/os-release && echo "$ID")"
    # shellcheck source=/dev/null
    image_id="$(. /etc/os-release && echo "${IMAGE_ID:-}")"
    uuid="$(blkid -p -s UUID -o value "$SWAP")"

    # Attributes: EFI_VARIABLE_NON_VOLATILE|EFI_VARIABLE_BOOTSERVICE_ACCESS|EFI_VARIABLE_RUNTIME_ACCESS
    printf '\x07\0\0\0' >/tmp/hibernate-location
    # The image ID must match too, if there is one
    jq -cnj --arg uuid "$uuid" --arg id "$id" --arg image_id "$image_id" \
        '{uuid: $uuid, offset: 0, osReleaseId: $id} + if $image_id == "" then {} else {osReleaseImageId: $image_id} end' |
        iconv -f UTF-8 -t UTF-16LE >>/tmp/hibernate-location
    printf '\0\0' >>/tmp/hibernate-location
    # efivarfs wants everything in a single write
    dd if=/tmp/hibernate-location of="$HIBERNATE_LOCATION" bs=64K status=none
}

# Checks that this is a boot that didn't resume, and that didn't measure "hibernate-thaw" either.
check_regular_boot() {
    # Make sure all phases have been measured
    systemctl start systemd-pcrphase.service
    assert_eq "$(pcr11)" "$(expected_pcr11 enter-initrd leave-initrd sysinit ready)"
    # The initrd consumes this
    test ! -e "$HIBERNATE_LOCATION"
}

udevadm wait --timeout=30 --settle "$SWAP"

# Occasionally the TPM breaks down already during firmware execution in CI, in which case we can't test anything
# here. The firmware runs on each boot, hence check this each time.
systemd-analyze has-tpm2 -q || skip "Full TPM2 support not available"

case "$REBOOT_COUNT" in
    0)
        # Older kernels do not synchronize efivarfs with the firmware after resuming, i.e. still show the
        # variables the initrd removed.
        systemd-analyze compare-versions "$(uname -r)" ge 6.14 || skip "Kernel does not resync efivarfs after hibernation"
        # This test explicitly requests UEFI and a TPM, so failures here must not be skipped.
        systemd-analyze condition 'ConditionSecurity=measured-uki'
        tpm_has_pcr sha256 11 || skip "TPM has no SHA256 bank"
        [[ -x "$SD_PCRLOCK" ]] || skip "systemd-pcrlock not available"
        [[ -x /usr/lib/systemd/systemd-hibernate-resume ]] || skip "systemd built without hibernation support"
        grep -w disk /sys/power/state >/dev/null || skip "Kernel does not support hibernation"
        grep -w reboot /sys/power/disk >/dev/null || skip "Kernel does not support rebooting on hibernation"

        # On the first boot the firmware sets up its variable store and the event log, and thus might end up with
        # a different memory map than on later boots. The kernel refuses to resume if the memory map changed.
        # Hence reboot once before we hibernate.
        systemctl_final reboot
        exec sleep infinity
        ;;
    1)
        # This better be the empty disk that we asked for
        (! blkid -p "$SWAP")

        check_regular_boot

        THAW_PCR11="$(expected_pcr11 enter-initrd hibernate-thaw)"
        truncate -s 20M "$IMAGE"
        echo -n passphrase >/tmp/passphrase
        cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom "$IMAGE" /tmp/passphrase
        PASSWORD=passphrase systemd-cryptenroll --tpm2-device=auto --tpm2-public-key= --tpm2-pcrs="11:sha256=$THAW_PCR11" "$IMAGE"
        (! unlock)

        udevadm lock --device="$SWAP" mkswap "$SWAP"
        udevadm wait --timeout=30 --settle "/dev/disk/by-uuid/$(blkid -p -s UUID -o value "$SWAP")"
        swapon "$SWAP"

        # Reboot instead of powering off after writing the image, so that the VM comes back on its own
        mkdir -p /run/systemd/sleep.conf.d
        cat >/run/systemd/sleep.conf.d/50-test.conf <<EOF
[Sleep]
AllowHibernation=yes
HibernateMode=reboot
EOF

        # Everything from here on until the reboot runs in the same boot, across the hibernation
        BOOT_ID="$(</proc/sys/kernel/random/boot_id)"
        echo "$BOOT_ID" >/var/tmp/hibernate-boot-id
        touch /run/hibernate-marker
        sync

        # Do not go via logind here, so that we wait until the operation is complete
        systemctl start systemd-hibernate.service

        assert_eq "$(</proc/sys/kernel/random/boot_id)" "$BOOT_ID"
        test -e /run/hibernate-marker

        revive_tpm

        # If we didn't actually hibernate, or the initrd didn't measure anything this doesn't match
        assert_eq "$(pcr11)" "$THAW_PCR11"
        test ! -e "$HIBERNATE_LOCATION"

        # The TPM must work after the resume, and policies bound to the phase must be satisfied now
        unlock
        systemd-cryptsetup detach hibernate-thaw

        # Pretend we hibernated, but without an image
        swapoff "$SWAP"
        assert_eq "$(swap_signature)" "SWAPSPACE2"
        fake_hibernate_location
        systemctl_final reboot
        exec sleep infinity
        ;;
    2)
        assert_neq "$(</proc/sys/kernel/random/boot_id)" "$(</var/tmp/hibernate-boot-id)"
        check_regular_boot
        (! unlock)
        journalctl --sync
        journalctl -b -o cat -t systemd-hibernate-resume --grep "No hibernation image found" >/dev/null
        # The kernel must not have been told about the device, as it would look for an image on its own then
        assert_eq "$(</sys/power/resume)" "0:0"
        assert_eq "$(swap_signature)" "SWAPSPACE2"

        # Now place an image header that doesn't refer to any image data, which the kernel refuses to load.
        # The fields at the end of the page are the first sector of the image, the flags (SF_NOCOMPRESS_MODE),
        # the original signature, and the signature. The kernel puts back any original signature, but
        # systemd-hibernate-resume only those of swap areas. Hence use a different one here, so that we can
        # tell who did it.
        printf '\0\0\0\0\0\0\0\0\x02\0\0\0TESTSPACE2S1SUSPEND\0' |
            udevadm lock --device="$SWAP" dd of="$SWAP" bs=32 iflag=fullblock seek=$((PAGE_SIZE - 32)) oflag=seek_bytes conv=notrunc,fsync status=none
        assert_eq "$(swap_signature)" "S1SUSPEND"
        fake_hibernate_location
        systemctl_final reboot
        exec sleep infinity
        ;;
    3)
        # The kernel puts the original signature back when it starts to resume, hence this tells us that the
        # initrd tried, and didn't just invalidate the image because the measurement failed. If that had happened
        # in the current boot "hibernate-thaw" would have been measured, hence there must have been a reboot in
        # between.
        assert_eq "$(swap_signature)" "TESTSPACE2"
        check_regular_boot
        (! unlock)

        rm -f "$IMAGE" /var/tmp/hibernate-boot-id
        touch /testok
        ;;
    *)
        assert_not_reached
        ;;
esac
