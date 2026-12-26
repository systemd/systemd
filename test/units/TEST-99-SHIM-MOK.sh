#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

export SYSTEMD_LOG_LEVEL=debug

bootctl

# The ESP path is stable for the life of the disk image, hence capture it once; every stage below
# operates on the ESP, so a failure here is fatal for the whole test.
ESP_PATH=$(bootctl --print-esp-path)

# The MOK profile is entered on the booted UKI. mkosi names that UKI after the kernel it bundles,
# hence resolve its file name from the stub path instead of hardcoding it.
CURRENT_UKI=$(bootctl --print-stub-path)
# With boot counting, systemd-bless-boot may already have renamed the UKI.
if [[ ! -f "$CURRENT_UKI" ]]; then
    CURRENT_UKI="${CURRENT_UKI%+*}.efi"
fi

# The MOK scenario state machine, cf. the TOFU stages in TEST-86-MULTI-PROFILE-UKI: the setup boot
# builds the addon, the pos boot checks it was loaded and re-signs it with an untrusted key, and the
# neg boot checks it was rejected.
MOK_STAGE=/root/mok-stage
# Key pair of the MOK scenario, supplied by the image build rather than committed: the build stages
# its SecureBoot key pair (in CI, the shim job's ExtraTrees line, see
# .github/workflows/mkosi-integration-tests.yml) into the image, with the certificate pre-enrolled
# in the MokList EFI variable of the NVRAM (the shim's MOK allowlist); the key signs the addon. The
# certificate must be RSA: some distribution shim builds (e.g. Red Hat's) do not verify ECDSA MOK
# certificates at all and would reject the addon irrespective of the enrollment. Without the staged
# key pair (non-shim builds) the test is skipped.
MOK_KEYS_DIR=/usr/lib/systemd/tests/testdata/mok-keys
MOK_KEY="$MOK_KEYS_DIR/mok.key"
MOK_CRT="$MOK_KEYS_DIR/mok.crt"

# Whether the MOK scenario can be tested: the distro's shim must be the first stage (mkosi then
# installs systemd-boot as its second stage, grub*.efi), secure boot must be active, the shim must
# have mirrored the pre-enrolled MokList into its runtime MOK state (the kernel loads the
# certificates from it and logs the "UEFI:MokListRT (MOKvar table)" lines), the build-supplied key
# pair must have been staged into the image, and the tools to build and sign an addon must exist.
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
        --output="$ESP_PATH/loader/addons/$name.addon.efi" \
        --signtool=systemd-sbsign --secureboot-private-key="$key" --secureboot-certificate="$crt"
}

if [[ ! -e "$MOK_STAGE" ]]; then
    # Setup boot: build and install the addon signed with the build-supplied key pair, and enter the
    # MOK profile. Skipped on builds without the shim/MOK prerequisites.
    if ! mok_supported; then
        echo "The MOK scenario cannot be tested here, skipping it" | tee --append /skipped
        exit 77
    fi
    mok_addon moktest moktest=1 "$MOK_KEY" "$MOK_CRT"
    # The addon must reach the disk before the immediate reboot: it is read from the ESP during the
    # EFI stage of the next boot, where unsynchronized vfat writeback would be lost.
    sync -f "$ESP_PATH"
    echo pos >"$MOK_STAGE"
    bootctl set-default "$(basename "$CURRENT_UKI")@mok"
    reboot
    exit 0
fi

# MOK profile boot: confirm the profile, then run the pos/neg leg of the state machine.
grep testprofilemok=1 /proc/cmdline

case "$(cat "$MOK_STAGE")" in
    pos)
        # The addon signed with the certificate from MokList is trusted and loaded by the shim,
        # hence its command line reached the kernel.
        grep moktest=1 /proc/cmdline

        # Re-sign the same addon with a key the shim does not trust; the profile has no TOFU=
        # setting, hence the re-signed addon must be rejected on the next boot. The key is RSA like
        # the enrolled MOK certificate (see MOK_CRT above), so that the rejection can only stem from
        # the key not being in the MokList.
        # A second staged MOK key or an emptied MokList is not covered deliberately: both funnel
        # into the refusal path this leg already exercises, and the verifier that would differ is
        # firmware, not a coverage target.
        openssl req -x509 -newkey rsa:2048 -nodes \
            -subj /CN=mok-untrusted -days 2 -keyout /tmp/mok-untrusted.key -out /tmp/mok-untrusted.crt
        mok_addon moktest moktest=1 /tmp/mok-untrusted.key /tmp/mok-untrusted.crt
        # As in the setup boot, the re-signed addon is read from the ESP during the EFI stage of the
        # next boot, hence make sure it reached the disk before the immediate reboot.
        sync -f "$ESP_PATH"
        echo neg >"$MOK_STAGE"
        bootctl set-default "$(basename "$CURRENT_UKI")@mok"
        reboot
        exit 0
        ;;
    neg)
        # The re-signed addon must not have been loaded, hence its command line is not there.
        (! grep moktest=1 /proc/cmdline)

        # Remove the addon.
        rm -f "$ESP_PATH/loader/addons/moktest.addon.efi" "$MOK_STAGE"
        rm -f /tmp/mok-*.key /tmp/mok-*.crt
        touch /testok
        exit 0
        ;;
    *)
        exit 1
        ;;
esac
