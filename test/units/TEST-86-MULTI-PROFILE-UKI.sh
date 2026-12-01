#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

export SYSTEMD_LOG_LEVEL=debug

if ! systemd-analyze has-tpm2; then
    echo "Full TPM2 support not available, skipping the test"
    exit 0
fi

bootctl

STUB_PATH=$(bootctl --print-stub-path)
CURRENT_UKI=$STUB_PATH
# With boot counting, systemd-bless-boot may already have renamed the UKI.
if [[ ! -f "$CURRENT_UKI" ]]; then
    CURRENT_UKI="${CURRENT_UKI%+*}.efi"
fi
MEASURE=/usr/lib/systemd/systemd-measure
SD_PCRLOCK=/usr/lib/systemd/systemd-pcrlock
PCRLOCK_UKI=/var/lib/pcrlock.d/650-uki.pcrlock.d/multi-profile.pcrlock
PCRLOCK_POLICY=/var/lib/systemd/pcrlock.json
PCRLOCK_SHIM=/var/lib/pcrlock.d/625-shim.pcrlock.d/test86.pcrlock
PCRLOCK_LOADER=/var/lib/pcrlock.d/630-boot-loader-code.pcrlock.d/test86.pcrlock
PCRLOCK_ADDON=/var/lib/pcrlock.d/660-addon.pcrlock
# This policy covers PCR 4 and PCR 7, but not PCR 11.
PCRLOCK_POLICY_PCR4=/var/lib/systemd/pcrlock-pcr4.json
# This disk image is bound to the systemd-pcrlock policy. It only exists if systemd-pcrlock is supported.
PCRLOCK_IMAGE=/root/pcrlocked.raw
LOADER_GUID=4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
TOFU_STAGE=/root/tofu-stage
# The TOFU record is in NVRAM and cannot be removed from the OS, hence remember that the TOFU stages ran, so
# that a rerun of the test doesn't expect to enroll again. Not removed by tofu_cleanup on purpose.
TOFU_TESTED=/root/tofu-tested
# The test provisions this certificate via the key addon. The TOFU stages only check the keyring if this
# file exists, because systemd-keyring-setup is not built everywhere.
TOFU_CRT=/root/tofu-keyring.crt
# The modified stage replaces the key addon with one that contains this certificate instead.
TOFU_PLANTED_CRT=/root/tofu-planted.crt
# The MOK scenario state machine, cf. the TOFU stages: the setup boot builds the addon, the pos
# boot checks it was loaded and re-signs it with an untrusted key, and the neg boot checks it was
# rejected.
MOK_STAGE=/root/mok-stage
# Key pair of the MOK scenario, supplied by the image build rather than committed: the build
# stages its SecureBoot key pair (in CI, mkosi genkey plus the shim job's ExtraTrees line, see
# .github/workflows/mkosi.yml) into the image, with the certificate pre-enrolled in the MokList
# EFI variable of the NVRAM (the shim's MOK allowlist); the key signs the addon. The
# certificate must be RSA: some distribution shim builds (e.g. Red Hat's) do not verify ECDSA
# MOK certificates at all and would reject the addon irrespective of the enrollment. Without
# the staged key pair (non-shim builds) the MOK leg is skipped.
MOK_KEYS_DIR=/usr/lib/systemd/tests/testdata/mok-keys
MOK_KEY="$MOK_KEYS_DIR/mok.key"
MOK_CRT="$MOK_KEYS_DIR/mok.crt"

# Prints a string (list) EFI variable of systemd-stub, one entry per line
stub_variable() {
    local f="/sys/firmware/efi/efivars/$1-$LOADER_GUID"

    [[ -f "$f" ]] || return 1
    # Skip the 4 byte attribute header, the rest is UTF-16, possibly a list of NUL terminated strings.
    # NB: dd, because efivarfs does not support seeking on older kernels, which tail -c +5 would do.
    dd if="$f" bs=1 skip=4 status=none | iconv -f UTF-16LE -t UTF-8 | tr '\0' '\n' | sed '/^$/d'
}

# Whether trusting addons on first use can be tested: it needs Secure Boot (unsigned addons are loaded by the
# firmware otherwise), a stub that supports it, and the tools to build addons.
tofu_supported() {
    local sb="/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    local features="/sys/firmware/efi/efivars/StubFeatures-$LOADER_GUID"

    [[ -f "$sb" && "$(od -An -tu1 -j4 -N1 "$sb" | tr -d ' ')" == 1 ]] || return 1
    [[ -f "$features" ]] || return 1
    (( ($(od -An -tu8 -j4 -N8 "$features" | tr -d ' ') >> 14) & 1 )) || return 1
    [[ -f "/usr/lib/systemd/boot/efi/addon$(bootctl --print-efi-architecture).efi.stub" ]] || return 1
    command -v openssl >/dev/null || return 1
    command -v systemd-sbsign >/dev/null || command -v /usr/lib/systemd/systemd-sbsign >/dev/null || return 1
}

tofu_addon() {
    local name="${1:?}" cmdline="${2:?}"
    shift 2

    ukify build \
        --stub="/usr/lib/systemd/boot/efi/addon$(bootctl --print-efi-architecture).efi.stub" \
        --cmdline="$cmdline" \
        --output="$(bootctl --print-esp-path)/loader/addons/$name.addon.efi" \
        "$@"
}

# This function succeeds if the test can provision a certificate in an addon and check that it arrives in
# the kernel keyring. That needs systemd-keyring-setup, a kernel with a .dm-verity keyring, and the tools to
# build the addon with systemd-firstboot.
tofu_keys_supported() {
    [[ -x /usr/lib/systemd/systemd-keyring-setup ]] || return 1
    # The tofu profile boots with dm_verity.keyring_unsealed=1, so that systemd-keyring-setup may provision
    # the keyring. The parameter only exists if the kernel has a .dm-verity keyring.
    modinfo -p dm_verity 2>/dev/null | grep keyring_unsealed >/dev/null \
        || [[ -e /sys/module/dm_verity/parameters/keyring_unsealed ]] || return 1
    command -v systemd-firstboot >/dev/null || return 1
    command -v systemd-repart >/dev/null || return 1
    command -v keyctl >/dev/null || return 1
    command -v mcopy >/dev/null || return 1
    command -v sfdisk >/dev/null || return 1
    command -v jq >/dev/null || return 1
}

# This function provisions a certificate for the .dm-verity keyring in an unsigned addon that
# systemd-firstboot builds. systemd-firstboot --addon= only writes into a disk image file, hence the function
# builds the addon in a scratch image and copies it onto the mounted ESP.
tofu_key_addon() {
    local crt="${1:?}" wrk start
    wrk="$(mktemp -d)"

    mkdir "$wrk/defs"
    cat >"$wrk/defs/10-esp.conf" <<EOF
[Partition]
Type=esp
Format=vfat
EOF
    systemd-repart --empty=create --size=auto --dry-run=no --offline=yes \
        --definitions="$wrk/defs" "$wrk/image.raw"
    systemd-firstboot --image="$wrk/image.raw" --addon=tofu-keys --key=dm-verity:tofu-key="$crt"

    start="$(sfdisk --json "$wrk/image.raw" | jq -r '.partitiontable.partitions[0].start')"
    mcopy -n -i "$wrk/image.raw@@$((start * 512))" ::/loader/addons/tofu-keys.addon.efi \
        "$(bootctl --print-esp-path)/loader/addons/tofu-keys.addon.efi"
    rm -rf "$wrk"
}

# This function checks that the certificate from the trusted key addon is a system credential, and that
# systemd-keyring-setup enrolled it into the .dm-verity keyring before the switch to the host.
tofu_keys_check() {
    local enrolled switched
    local pem="/run/voa/[^/]+/kernel-keyring/dm-verity/x509/tofu-key-certificate.pem"
    local re="^Enrolled .$pem. into keyring .dm-verity"

    cmp <(systemd-creds --system cat keyring-setup.dm-verity.tofu-key) "$TOFU_CRT"
    keyctl list %:.dm-verity >/tmp/tofu-keyring.list
    grep -F tofu-enrolled-key /tmp/tofu-keyring.list >/dev/null

    # journalctl -u does not find the messages of the initrd run, because the process has exited by the
    # time journald reads them, and they hence carry no _SYSTEMD_UNIT= field.
    journalctl -b -o json -t systemd-keyring-setup >/tmp/tofu-keyring-setup.json
    enrolled="$(jq -rn --arg re "$re" 'first(inputs | select(.MESSAGE | test($re)) | .__MONOTONIC_TIMESTAMP)' \
        /tmp/tofu-keyring-setup.json)"
    journalctl -b -o json _PID=1 >/tmp/tofu-pid1.json
    switched="$(jq -rn 'first(inputs | select(.MESSAGE | startswith("Switching root")) | .__MONOTONIC_TIMESTAMP)' \
        /tmp/tofu-pid1.json)"
    rm -f /tmp/tofu-keyring.list /tmp/tofu-keyring-setup.json /tmp/tofu-pid1.json
    [[ -n "$enrolled" && -n "$switched" && "$enrolled" -lt "$switched" ]]
}

# The MOK scenario checks that the shim loads an addon signed with a certificate that is in the
# MokList EFI variable (the shim's MOK allowlist) but not in db, and rejects the same addon once
# it is re-signed with a key the shim does not trust. The NVRAM is pre-enrolled for the scenario:
# db carries the image signing certificate of the build, so that the shim trusts the boot loader
# and the UKI, and MokList carries the committed test certificate. At boot the shim mirrors
# MokList into its runtime MOK state, which the kernel exposes as the MokListRT MOKvar table and
# which the shim consults when it verifies the addon. The state machine mirrors the TOFU one: the
# setup boot builds and installs the addon, the pos boot checks that it was loaded and re-signs it
# with an untrusted key, and the neg boot checks that it was rejected and cleans up.

# Whether the MOK scenario can be tested: the distro's shim must be the first stage (mkosi then
# installs systemd-boot as its second stage, grub*.efi), secure boot must be active, the shim must
# have mirrored the pre-enrolled MokList into its runtime MOK state (the kernel loads the
# certificates from it and logs the "UEFI:MokListRT (MOKvar table)" lines), the build-supplied
# key pair must have been staged into the image, and the tools to build and sign an addon must
# exist.
mok_supported() {
    local sb="/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    # The OS-visible MOK state is the shim's runtime mirror of the persisted MokList. Firmwares
    # that export the persisted variable to the guest efivars as well are covered by the second
    # file test.
    local mok="/sys/firmware/efi/efivars/MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23"
    local mok_persisted="/sys/firmware/efi/efivars/MokList-605dab50-e046-4300-abb6-3dd810dd8b23"
    local loader

    [[ -f "$sb" && "$(od -An -tu1 -j4 -N1 "$sb" | tr -d ' ')" == 1 ]] || return 1
    loader=$(bootctl --print-loader-path) || return 1
    [[ "${loader,,}" == */efi/boot/grub*.efi ]] || return 1
    [[ -f "$mok" || -f "$mok_persisted" ]] || return 1
    [[ -f "$MOK_KEY" && -f "$MOK_CRT" ]] || return 1
    [[ -f "/usr/lib/systemd/boot/efi/addon$(bootctl --print-efi-architecture).efi.stub" ]] || return 1
    command -v openssl >/dev/null || return 1
    command -v systemd-sbsign >/dev/null || command -v /usr/lib/systemd/systemd-sbsign >/dev/null || return 1
}

mok_addon() {
    local name="${1:?}" cmdline="${2:?}" key="${3:?}" crt="${4:?}"

    ukify build \
        --stub="/usr/lib/systemd/boot/efi/addon$(bootctl --print-efi-architecture).efi.stub" \
        --cmdline="$cmdline" \
        --output="$(bootctl --print-esp-path)/loader/addons/$name.addon.efi" \
        --signtool=systemd-sbsign --secureboot-private-key="$key" --secureboot-certificate="$crt"
}

# Queue the MOK scenario: build and install the addon signed with the build-supplied key pair,
# and boot the mok profile.
mok_start() {
    mok_addon moktest moktest=1 "$MOK_KEY" "$MOK_CRT"
    # The addon must reach the disk before the immediate reboot: it is read from the ESP during
    # the EFI stage of the next boot, where unsynchronized vfat writeback would be lost.
    sync -f /boot
    echo pos >"$MOK_STAGE"
    bootctl set-default "multi-profile.efi@mok"
    reboot
    exit 0
}

FWUPDATE_HELPER=/usr/lib/systemd/tests/integration-tests/TEST-86-MULTI-PROFILE-UKI/TEST-86-MULTI-PROFILE-UKI.units/fwupdate-helper.py

esp_mount() {
    # The ESP is (vfat) automounted over an autofs placeholder, hence filter to a /dev/ source.
    # Report the mount point, not the block device: the fwupdate helper operates on paths below
    # it and determines the device itself.
    local target source
    while read -r target source; do
        if [[ $source == /dev/* ]]; then
            echo "$target"
            return 0
        fi
    done < <(findmnt -no TARGET,SOURCE /boot)
    return 1
}

# Queue the capsule fixtures and enter the firmware update stages.
fwupdate_start() {
    python3 "$FWUPDATE_HELPER" setup "$(esp_mount)"
    # Like the MOK addon above, the capsule fixture is read from the ESP during the EFI stage of
    # the next boot, hence make sure it reached the disk before the immediate reboot.
    sync -f /boot
    echo fwupdate >"$TOFU_STAGE"
    bootctl set-default "multi-profile.efi@tofu"
    reboot
    exit 0
}

# Queue the MOK scenario when it can be tested, otherwise fall through to the firmware update
# scenario, which runs also when the Secure Boot scenarios were skipped.
mok_or_fwupdate_start() {
    if mok_supported; then
        mok_start
    else
        echo "The MOK scenario cannot be tested here, skipping it"
    fi
    fwupdate_start
}

# This function checks which addons the stub trusted on first use on a boot where the modified addon is
# not on the ESP yet.
tofu_addons_check() {
    if [[ -e "$TOFU_CRT" ]]; then
        [[ "$(stub_variable StubTofuAddons)" == "$(printf '%s\n' \
            '\loader\addons\tofu-keys.addon.efi' '\loader\addons\tofu-unsigned.addon.efi')" ]]
        tofu_keys_check
    else
        [[ "$(stub_variable StubTofuAddons)" == '\loader\addons\tofu-unsigned.addon.efi' ]]
    fi
}

tofu_cleanup() {
    rm -f "$(bootctl --print-esp-path)"/loader/addons/tofu-*.addon.efi "$TOFU_STAGE" \
        "$TOFU_CRT" "$TOFU_PLANTED_CRT"
}

echo "CURRENT UKI ($CURRENT_UKI):"
ukify inspect "$CURRENT_UKI"
if test -f /run/systemd/stub/profile; then
    echo "CURRENT PROFILE:"
    cat /run/systemd/stub/profile
fi

# systemd-measure is optional
if [ -x "$MEASURE" ]; then
    echo "CURRENT MEASUREMENT:"
    "$MEASURE" --current
fi
if test -f /run/systemd/tpm2-pcr-signature.json; then
    echo "CURRENT SIGNATURE:"
    jq </run/systemd/tpm2-pcr-signature.json
fi

echo "CURRENT EVENT LOG + PCRS:"
/usr/lib/systemd/systemd-pcrlock

test -f /run/systemd/stub/profile

# shellcheck source=/dev/null
. /run/systemd/stub/profile

# Check the kernel-config (PCR 12) measurements of this boot, whatever the profile.
python3 /usr/lib/systemd/tests/integration-tests/TEST-86-MULTI-PROFILE-UKI/TEST-86-MULTI-PROFILE-UKI.units/pcr12-check.py "$ID"

if [[ "$ID" == "tofu" ]]; then
    grep testprofiletofu=1 /proc/cmdline
    # The state variable is absent when the firmware update stages boot this entry without the TOFU
    # chain having run (i.e. when the TOFU scenarios were not supported on this system).
    stub_variable StubTofuState || :
    stub_variable StubTofuAddons || :

    case "$(cat "$TOFU_STAGE")" in
        enroll)
            # The unsigned addon is trusted on first use and used, the one signed with an untrusted key
            # isn't, even though it was there on the first boot too.
            [[ "$(stub_variable StubTofuState)" == enrolled ]]
            tofu_addons_check
            grep tofuunsigned=1 /proc/cmdline
            (! grep tofuwrongkey=1 /proc/cmdline)
            echo verify >"$TOFU_STAGE"
            reboot
            exit 0
            ;;
        verify)
            # The same addon is trusted again via the record
            [[ "$(stub_variable StubTofuState)" == verified ]]
            tofu_addons_check
            grep tofuunsigned=1 /proc/cmdline
            (! grep tofuwrongkey=1 /proc/cmdline)

            # Replace it with a modified one, which must not be trusted
            tofu_addon tofu-unsigned tofuunsigned=2
            echo modified >"$TOFU_STAGE"
            reboot
            exit 0
            ;;
        modified)
            [[ "$(stub_variable StubTofuState)" == verified ]]
            (! grep tofuunsigned= /proc/cmdline)
            (! grep tofuwrongkey=1 /proc/cmdline)

            if [[ -e "$TOFU_CRT" ]]; then
                # The untouched key addon is unaffected by the rejection of its modified neighbour
                [[ "$(stub_variable StubTofuAddons)" == '\loader\addons\tofu-keys.addon.efi' ]]
                tofu_keys_check

                # Replace the key addon with one carrying a different certificate, as an attacker with
                # access to the ESP would. Nothing of it may reach the OS on the next boot.
                openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
                    -subj /CN=tofu-planted-key -days 2 -keyout /dev/null -out "$TOFU_PLANTED_CRT"
                rm -f "$(bootctl --print-esp-path)/loader/addons/tofu-keys.addon.efi"
                tofu_key_addon "$TOFU_PLANTED_CRT"
                echo planted >"$TOFU_STAGE"
                reboot
                exit 0
            fi

            (! stub_variable StubTofuAddons)
            tofu_cleanup
            touch "$TOFU_TESTED"
            mok_or_fwupdate_start
            ;;
        planted)
            [[ "$(stub_variable StubTofuState)" == verified ]]
            (! stub_variable StubTofuAddons)
            (! grep tofuunsigned= /proc/cmdline)
            (! grep tofuwrongkey=1 /proc/cmdline)

            # The planted certificate and the certificate enrolled on the earlier boots are neither a
            # credential nor in the keyring. keyctl writes into a file, so that a failure to list the
            # keyring fails the test.
            (! systemd-creds --system cat keyring-setup.dm-verity.tofu-key)
            keyctl list %:.dm-verity >/tmp/tofu-keyring.list
            (! grep tofu- /tmp/tofu-keyring.list)
            rm -f /tmp/tofu-keyring.list

            tofu_cleanup
            touch "$TOFU_TESTED"
            mok_or_fwupdate_start
            ;;
        fwupdate)
            # The capsule was processed on this boot, before the OS started: the variable must be
            # marked as attempted and carry the attempt time, whether the firmware accepted or
            # rejected the capsule.
            python3 "$FWUPDATE_HELPER" assert-attempted "$(esp_mount)"
            # Freeze the processed variable; the next boot must find it byte-identical, i.e. the
            # capsule was not retried.
            python3 "$FWUPDATE_HELPER" snapshot "$(esp_mount)"
            # The boot manager must have found the boot disk, i.e. the capsule services are available.
            [[ -f /sys/firmware/efi/efivars/BootloaderSupportsFwupd-0abba7dc-e516-4167-bbf5-4d9d1c739416 ]]
            echo fwupdate-neg >"$TOFU_STAGE"
            bootctl set-default "multi-profile.efi@tofu"
            reboot
            exit 0
            ;;
        fwupdate-neg)
            # The variable without the ATTEMPT_UPDATE flag must be left completely untouched.
            python3 "$FWUPDATE_HELPER" assert-untouched "$(esp_mount)"
            python3 "$FWUPDATE_HELPER" cleanup "$(esp_mount)"
            bootctl set-default ""
            touch /testok
            exit 0
            ;;
        *)
            exit 1
            ;;
    esac
fi

if [[ "$ID" == "mok" ]]; then
    grep testprofilemok=1 /proc/cmdline

    case "$(cat "$MOK_STAGE")" in
        pos)
            # The addon signed with the certificate from MokList is trusted and loaded by the
            # shim, hence its command line reached the kernel.
            grep moktest=1 /proc/cmdline

            # Re-sign the same addon with a key the shim does not trust; the profile has no TOFU=
            # setting, hence the re-signed addon must be rejected on the next boot. The key is RSA
            # like the enrolled MOK certificate (see MOK_CRT above), so that the rejection can
            # only stem from the key not being in the MokList.
            # A second staged MOK key or an emptied MokList is not covered deliberately: both
            # funnel into the refusal path this leg already exercises, and the verifier that
            # would differ is firmware, not a coverage target.
            openssl req -x509 -newkey rsa:2048 -nodes \
                -subj /CN=mok-untrusted -days 2 -keyout /tmp/mok-untrusted.key -out /tmp/mok-untrusted.crt
            mok_addon moktest moktest=1 /tmp/mok-untrusted.key /tmp/mok-untrusted.crt
            echo neg >"$MOK_STAGE"
            bootctl set-default "multi-profile.efi@mok"
            reboot
            exit 0
            ;;
        neg)
            # The re-signed addon must not have been loaded, hence its command line is not there.
            (! grep moktest=1 /proc/cmdline)

            # Remove the addon.
            rm -f "$(bootctl --print-esp-path)/loader/addons/moktest.addon.efi" "$MOK_STAGE"
            rm -f /tmp/mok-*.key /tmp/mok-*.crt

            # Firmware update scenario: queue a capsule for the next boot and let the boot manager
            # process it.
            fwupdate_start
            ;;
        *)
            exit 1
            ;;
    esac
fi

if [[ "$ID" == "main" ]]; then
    if [[ -f /root/encrypted.raw ]]; then
        exit 1
    fi

    # Prepare a disk image, locked to the PCR measurements of the current UKI
    truncate -s 32M /root/encrypted.raw
    echo -n "geheim" >/root/encrypted.secret
    cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom /root/encrypted.raw --key-file=/root/encrypted.secret
    systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs= --unlock-key-file=/root/encrypted.secret /root/encrypted.raw
    rm -f /root/encrypted.secret
fi

# Validate that with the current profile we can fulfill the PCR 11 policy
systemd-cryptsetup attach multiprof /root/encrypted.raw - tpm2-device=auto,headless=1
systemd-cryptsetup detach multiprof

if [[ "$ID" == "main" ]]; then
    if "$SD_PCRLOCK" is-supported; then
        # lock-uki generates a .pcrlock file for each profile that enables PCRLOCK=. Profile @0 enables it
        # by default, and Profile2 (@3) sets PCRLOCK=yes. The profiles sort alphabetically: mok is @1,
        # profile1 @2, Profile2 @3, and tofu @4.
        "$SD_PCRLOCK" lock-uki --pcrlock="$PCRLOCK_UKI" "$CURRENT_UKI"
        test -f "$PCRLOCK_UKI"
        test ! -e "${PCRLOCK_UKI%.pcrlock}@1.pcrlock"
        test ! -e "${PCRLOCK_UKI%.pcrlock}@2.pcrlock"
        test -f "${PCRLOCK_UKI%.pcrlock}@3.pcrlock"
        test ! -e "${PCRLOCK_UKI%.pcrlock}@4.pcrlock"

        # make-policy picks a random NV index out of 24 if none is specified. Each policy that is created
        # here gets an NV index of its own, so that the NV index of one policy is never picked for another.
        "$SD_PCRLOCK" make-policy --pcr=11 --nv-index=0x1d1020d
        jq -e '.pcrValues | any(.pcr == 11)' "$PCRLOCK_POLICY" >/dev/null

        # Prepare a second disk image, bound to the systemd-pcrlock policy only
        truncate -s 32M "$PCRLOCK_IMAGE"
        echo -n "geheim" >/root/pcrlocked.secret
        cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom "$PCRLOCK_IMAGE" --key-file=/root/pcrlocked.secret
        systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs= --tpm2-public-key= --tpm2-pcrlock="$PCRLOCK_POLICY" --unlock-key-file=/root/pcrlocked.secret "$PCRLOCK_IMAGE"
        rm -f /root/pcrlocked.secret

        systemd-cryptsetup attach pcrlocked "$PCRLOCK_IMAGE" - tpm2-device=auto,tpm2-pcrlock="$PCRLOCK_POLICY",headless=1
        systemd-cryptsetup detach pcrlocked

        # The firmware measures the boot loader, the UKI and the global addon into PCR 4, and the result is
        # the same for every profile of the UKI.
        esp=$(bootctl --print-esp-path)
        loader=$(bootctl --print-loader-path)
        # With shim, mkosi installs systemd-boot as grub*.efi and the firmware measures shim first.
        if [[ "${loader,,}" == */efi/boot/grub*.efi ]]; then
            arch=$(bootctl --print-efi-architecture)
            "$SD_PCRLOCK" lock-pe --pcrlock="$PCRLOCK_SHIM" "$esp/EFI/BOOT/BOOT${arch^^}.EFI"
        fi
        "$SD_PCRLOCK" lock-pe --pcrlock="$PCRLOCK_LOADER" "$loader"
        "$SD_PCRLOCK" lock-pe --pcrlock="$PCRLOCK_ADDON" "$esp/loader/addons/test.addon.efi"
        "$SD_PCRLOCK" lock-secureboot-policy
        "$SD_PCRLOCK" lock-secureboot-authority
        "$SD_PCRLOCK" log --pcr=4+7
        "$SD_PCRLOCK" make-policy --policy="$PCRLOCK_POLICY_PCR4" --pcr=4+7 --nv-index=0x1d1020e
        jq -e '.pcrValues | any(.pcr == 4)' "$PCRLOCK_POLICY_PCR4" >/dev/null
        jq -e '.pcrValues | any(.pcr == 7)' "$PCRLOCK_POLICY_PCR4" >/dev/null
    fi

    # Give the UKI a mixed case name with a boot counter. Entry IDs are matched case insensitively
    # and without the counter, so the lower case ID without counter has to keep working.
    mv "$CURRENT_UKI" "$(dirname "$CURRENT_UKI")/Multi-Profile+3.efi"
    bootctl set-default "multi-profile.efi@profile1"
    reboot
    exit 0
elif [[ "$ID" == "profile1" ]]; then
    grep testprofile1=1 /proc/cmdline

    if [[ -f "$PCRLOCK_IMAGE" ]]; then
        # profile1 does not enable PCRLOCK=, hence it has no .pcrlock file and does not satisfy the policy.
        (! systemd-cryptsetup attach pcrlocked "$PCRLOCK_IMAGE" - tpm2-device=auto,tpm2-pcrlock="$PCRLOCK_POLICY",headless=1)

        # make-policy must not replace the policy with one that does not cover PCR 11.
        cp "$PCRLOCK_POLICY" /tmp/pcrlock.json
        "$SD_PCRLOCK" make-policy --pcr=11 2>&1 | tee /tmp/make-policy.log
        grep "excluded from PCR locking" /tmp/make-policy.log >/dev/null
        cmp "$PCRLOCK_POLICY" /tmp/pcrlock.json

        # --force skips the check in make-policy. The TPM refuses the update then, because the recovery PIN
        # is sealed against the policy that this boot does not satisfy.
        (! "$SD_PCRLOCK" make-policy --pcr=11 --force)
        cmp "$PCRLOCK_POLICY" /tmp/pcrlock.json
        rm -f /tmp/pcrlock.json /tmp/make-policy.log

        # profile1 satisfies the policy for PCR 4 and PCR 7. make-policy must not replace it with a policy
        # that does not cover PCR 4, although PCR 11 is not among the selected PCRs.
        cp "$PCRLOCK_POLICY_PCR4" /tmp/pcrlock-pcr4.json
        "$SD_PCRLOCK" make-policy --policy="$PCRLOCK_POLICY_PCR4" --pcr=4+7 2>&1 | tee /tmp/make-policy.log
        grep "excluded from PCR locking" /tmp/make-policy.log >/dev/null
        cmp "$PCRLOCK_POLICY_PCR4" /tmp/pcrlock-pcr4.json
        rm -f /tmp/pcrlock-pcr4.json /tmp/make-policy.log

        # If no policy exists yet, make-policy creates one from the PCRs that the event log of profile1 allows.
        "$SD_PCRLOCK" make-policy --policy=/tmp/pcrlock-new.json --pcr=4+7+11 --nv-index=0x1d1020f
        jq -e '.pcrValues | any(.pcr == 7)' /tmp/pcrlock-new.json >/dev/null
        jq -e '.pcrValues | any(.pcr == 4 or .pcr == 11) | not' /tmp/pcrlock-new.json >/dev/null
        "$SD_PCRLOCK" remove-policy --policy=/tmp/pcrlock-new.json
    fi

    # The renamed UKI with the boot counter has to be what systemd-boot booted.
    [[ "$(basename "$STUB_PATH")" == Multi-Profile+* ]]
    # The profile ID is "Profile2", the lower case entry ID has to match it anyway.
    bootctl set-default "multi-profile.efi@profile2"
    reboot
    exit 0
elif [[ "$ID" == "Profile2" ]]; then
    grep testprofile2=1 /proc/cmdline
    rm /root/encrypted.raw

    if [[ -f "$PCRLOCK_IMAGE" ]]; then
        # Profile2 sets PCRLOCK=yes, hence it satisfies the policy and make-policy works.
        systemd-cryptsetup attach pcrlocked "$PCRLOCK_IMAGE" - tpm2-device=auto,tpm2-pcrlock="$PCRLOCK_POLICY",headless=1
        systemd-cryptsetup detach pcrlocked
        "$SD_PCRLOCK" make-policy --pcr=11
        jq -e '.pcrValues | any(.pcr == 11)' "$PCRLOCK_POLICY" >/dev/null

        "$SD_PCRLOCK" make-policy --policy="$PCRLOCK_POLICY_PCR4" --pcr=4+7
        jq -e '.pcrValues | any(.pcr == 4)' "$PCRLOCK_POLICY_PCR4" >/dev/null

        rm "$PCRLOCK_IMAGE"
        "$SD_PCRLOCK" remove-policy --policy="$PCRLOCK_POLICY_PCR4"
        "$SD_PCRLOCK" unlock-pe --pcrlock="$PCRLOCK_SHIM"
        "$SD_PCRLOCK" unlock-pe --pcrlock="$PCRLOCK_LOADER"
        "$SD_PCRLOCK" unlock-pe --pcrlock="$PCRLOCK_ADDON"
        "$SD_PCRLOCK" unlock-secureboot-policy
        "$SD_PCRLOCK" unlock-secureboot-authority
        "$SD_PCRLOCK" remove-policy
        "$SD_PCRLOCK" unlock-uki --pcrlock="$PCRLOCK_UKI"
        test ! -e "$PCRLOCK_UKI"
        test ! -e "${PCRLOCK_UKI%.pcrlock}@3.pcrlock"
    fi

    # The test image is built with secure boot auto-enrollment, hence when this test runs under UEFI
    # firmware, the boot manager already enrolled the keys on a previous boot. If the firmware exposes
    # the SecureBoot variable but secure boot is not active, the enrollment did not work and the TOFU
    # scenarios below would silently skip - fail loudly instead.
    if [[ -f /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c ]]; then
        [[ "$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d ' ')" == 1 ]]
    fi

    if [[ -e "$TOFU_TESTED" ]]; then
        echo "Trusting addons on first use was tested on a previous run already, its record persists, skipping it"
    elif tofu_supported; then
        # An unsigned addon to trust on first use, and one signed with a key the firmware doesn't trust,
        # which must never be trusted on first use.
        tofu_cleanup
        tofu_addon tofu-unsigned tofuunsigned=1
        openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=tofu -days 1 \
            -keyout /tmp/tofu.key -out /tmp/tofu.crt
        tofu_addon tofu-wrongkey tofuwrongkey=1 \
            --signtool=systemd-sbsign --secureboot-private-key=/tmp/tofu.key --secureboot-certificate=/tmp/tofu.crt
        if tofu_keys_supported; then
            # A certificate provisioned for the kernel keyring, in an addon built by systemd-firstboot
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
                -subj /CN=tofu-enrolled-key -days 2 -keyout /dev/null -out "$TOFU_CRT"
            tofu_key_addon "$TOFU_CRT"
        fi
        echo enroll >"$TOFU_STAGE"
        bootctl set-default "multi-profile.efi@tofu"
        reboot
        exit 0
    else
        echo "Trusting addons on first use cannot be tested here, skipping it"
    fi

    # Firmware update scenario: queue a capsule for the next boot and let the boot manager process it.
    # (Runs also when the TOFU and MOK scenarios were skipped, so that it is not gated on Secure Boot.)
    mok_or_fwupdate_start
else
    exit 1
fi
