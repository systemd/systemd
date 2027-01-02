#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

if ! command -v bootctl >/dev/null; then
    echo "bootctl not found, skipping."
    exit 77
fi

if [[ ! -d /usr/lib/systemd/boot/efi ]]; then
    echo "sd-boot is not installed, skipping."
    exit 77
fi

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh

(! systemd-detect-virt -cq)

restore_esp() {
    if [ ! -d /tmp/esp.bak ]; then
        return
    fi

    if [ -d /tmp/esp.bak/EFI/ ]; then
        mkdir -p "$(bootctl --print-esp-path)/EFI/"
        cp -r /tmp/esp.bak/EFI/* "$(bootctl --print-esp-path)/EFI/"
    fi
    if [ -d /tmp/esp.bak/loader/ ]; then
        mkdir -p "$(bootctl --print-esp-path)/loader/"
        cp -r /tmp/esp.bak/loader/* "$(bootctl --print-esp-path)/loader/"
    fi
    rm -rf /tmp/esp.bak
}

backup_esp() {
    if [ -d /tmp/esp.bak ]; then
        return
    fi

    # make a backup of the two key dirs in the ESP, and delete them

    if [[ -d "$(bootctl --print-esp-path)/EFI" ]]; then
        mkdir -p /tmp/esp.bak
        cp -r "$(bootctl --print-esp-path)/EFI/" /tmp/esp.bak/
        rm -rf "$(bootctl --print-esp-path)/EFI"
        mkdir "$(bootctl --print-esp-path)/EFI"
    fi
    if [[ -d "$(bootctl --print-esp-path)/loader" ]]; then
        mkdir -p /tmp/esp.bak
        cp -r "$(bootctl --print-esp-path)/loader/" /tmp/esp.bak/
        rm -rf "$(bootctl --print-esp-path)/loader"
        mkdir "$(bootctl --print-esp-path)/loader"
    fi
}

basic_tests() {
    # Ensure the system's ESP (no --image/--root args) is still available for the next tests
    if [ $# -eq 0 ]; then
        backup_esp
        trap restore_esp RETURN ERR
    fi

    bootctl "$@" --help
    bootctl "$@" --version

    bootctl "$@" install --make-entry-directory=yes
    bootctl "$@" remove  --make-entry-directory=yes

    bootctl "$@" install --all-architectures
    bootctl "$@" remove  --all-architectures

    bootctl "$@" install --make-entry-directory=yes --all-architectures
    bootctl "$@" remove  --make-entry-directory=yes --all-architectures

    bootctl "$@" install
    (! bootctl "$@" update)
    bootctl "$@" update --graceful

    bootctl "$@" is-installed
    bootctl "$@" is-installed --graceful
    bootctl "$@" random-seed

    bootctl "$@"
    bootctl "$@" status
    bootctl "$@" status --quiet
    bootctl "$@" list
    bootctl "$@" list --quiet
    bootctl "$@" list --json=short
    bootctl "$@" list --json=pretty

    bootctl "$@" remove
    (! bootctl "$@" is-installed)
    (! bootctl "$@" is-installed --graceful)
}

testcase_bootctl_basic() {
    assert_in "$(bootctl --print-esp-path)" "^(/boot/|/efi)$"
    assert_in "$(bootctl --print-boot-path)" "^(/boot/|/efi)$"

    bootctl --print-root-device
    bootctl --print-root-device --print-root-device
    bootctl --print-esp-path
    bootctl --print-boot-path
    bootctl --print-loader-path
    bootctl --print-stub-path
    bootctl --print-efi-architecture

    basic_tests
}

cleanup_file_version() {
    if [[ -n "${FILE_VERSION_GARBAGE:-}" ]]; then
        rm -f "$FILE_VERSION_GARBAGE"
        unset FILE_VERSION_GARBAGE
    fi
    restore_esp
}

testcase_bootctl_file_version() {
    # Exercise get_file_version() (src/bootctl/bootctl-util.c), which reads the
    # version marker that systemd-boot/-stub store in their ".sdmagic" PE
    # section, e.g. "#### LoaderInfo: systemd-boot 257 ####". 'bootctl status'
    # surfaces the inner part next to each .efi file it finds in the ESP, e.g.
    # ".../systemd-bootx64.efi (systemd-boot 257)".

    backup_esp
    trap cleanup_file_version RETURN ERR

    bootctl install

    local ESP
    ESP="$(bootctl --print-esp-path)"

    # The freshly installed systemd-boot binary must be listed with the version
    # extracted from its ".sdmagic" section.
    bootctl status | grep -E "systemd-boot[a-z0-9]*\.efi \(systemd-boot [^)]+\)" >/dev/null

    # A non-PE/non-systemd file must be handled gracefully (get_file_version()
    # returns -ESRCH): it is still listed, but without a version annotation, and
    # 'bootctl status' must not fail.
    FILE_VERSION_GARBAGE="$ESP/EFI/systemd/not-a-loader.efi"
    echo "this is not a PE binary" >"$FILE_VERSION_GARBAGE"

    local status
    status="$(bootctl status)"
    grep -F "not-a-loader.efi" <<<"$status" >/dev/null
    (! grep -E "not-a-loader\.efi .*\(" <<<"$status" >/dev/null)

    rm -f "$FILE_VERSION_GARBAGE"
    unset FILE_VERSION_GARBAGE
}

cleanup_image() (
    set +e

    if [[ -z "${IMAGE_DIR:-}" ]]; then
        return 0
    fi

    umount "${IMAGE_DIR}/root"

    if [[ -n "${LOOPDEV:-}" ]]; then
        losetup -d "${LOOPDEV}"
        unset LOOPDEV
    fi

    udevadm settle --timeout=30

    rm -rf "${IMAGE_DIR}"
    unset IMAGE_DIR

    return 0
)

testcase_bootctl_image() {
    IMAGE_DIR="$(mktemp --directory /tmp/test-bootctl.XXXXXXXXXX)"
    trap cleanup_image RETURN

    truncate -s 256m "${IMAGE_DIR}/image"

    cat >"${IMAGE_DIR}/partscript" <<EOF
label: gpt
type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B name=esp  size=64M
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4 name=root size=64M bootable
type=BC13C2FF-59E6-4262-A352-B275FD6F7172 name=boot
EOF

    LOOPDEV="$(losetup --show -P -f "${IMAGE_DIR}/image")"
    sfdisk "$LOOPDEV" <"${IMAGE_DIR}/partscript"

    udevadm settle --timeout=30

    mkfs.vfat -n esp  "${LOOPDEV}p1"
    mkfs.ext4 -L root "${LOOPDEV}p2"
    mkfs.ext4 -L boot "${LOOPDEV}p3"

    mkdir -p "${IMAGE_DIR}/root"
    mount -t ext4 "${LOOPDEV}p2" "${IMAGE_DIR}/root"

    mkdir -p "${IMAGE_DIR}/root/efi"
    mkdir -p "${IMAGE_DIR}/root/boot"
    mkdir -p "${IMAGE_DIR}/root/etc"
    mkdir -p "${IMAGE_DIR}/root/usr/lib"
    if [[ -f /usr/lib/os-release ]]; then
        cp /usr/lib/os-release "${IMAGE_DIR}/root/usr/lib/."
        ln -s ../usr/lib/os-release "${IMAGE_DIR}/root/etc/os-release"
    else
        cp -a /etc/os-release "${IMAGE_DIR}/root/etc/."
    fi

    umount "${IMAGE_DIR}/root"

    export SYSTEMD_DISSECT_FSTYPE_XBOOTLDR=ext4

    assert_eq "$(bootctl --image "${IMAGE_DIR}/image" --print-esp-path)" "/run/systemd/mount-rootfs/efi"
    assert_eq "$(bootctl --image "${IMAGE_DIR}/image" --print-esp-path --esp-path=/efi)" "/run/systemd/mount-rootfs/efi"
    assert_eq "$(bootctl --image "${IMAGE_DIR}/image" --print-boot-path)" "/run/systemd/mount-rootfs/boot"
    assert_eq "$(bootctl --image "${IMAGE_DIR}/image" --print-boot-path --boot-path=/boot)" "/run/systemd/mount-rootfs/boot"

    # FIXME: This provides spurious result.
    bootctl --image "${IMAGE_DIR}/image" --print-root-device || :

    basic_tests --image "${IMAGE_DIR}/image"

    unset SYSTEMD_DISSECT_FSTYPE_XBOOTLDR
}

cleanup_raid() (
    set +e

    if [[ -z "${IMAGE_DIR:-}" ]]; then
        return 0
    fi

    systemd-umount "${IMAGE_DIR}/root/efi"
    systemd-umount "${IMAGE_DIR}/root/boot"
    systemd-umount "${IMAGE_DIR}/root"

    mdadm --misc --stop /dev/md/raid-esp
    mdadm --misc --stop /dev/md/raid-root

    if [[ -n "${LOOPDEV1:-}" ]]; then
        mdadm --misc --force --zero-superblock "${LOOPDEV1}p1"
        mdadm --misc --force --zero-superblock "${LOOPDEV1}p2"
    fi

    if [[ -n "${LOOPDEV2:-}" ]]; then
        mdadm --misc --force --zero-superblock "${LOOPDEV2}p1"
        mdadm --misc --force --zero-superblock "${LOOPDEV2}p2"
    fi

    udevadm settle --timeout=30

    if [[ -n "${LOOPDEV1:-}" ]]; then
        mdadm --misc --force --zero-superblock "${LOOPDEV1}p1"
        mdadm --misc --force --zero-superblock "${LOOPDEV1}p2"
        losetup -d "${LOOPDEV1}"
        unset LOOPDEV1
    fi

    if [[ -n "${LOOPDEV2:-}" ]]; then
        mdadm --misc --force --zero-superblock "${LOOPDEV2}p1"
        mdadm --misc --force --zero-superblock "${LOOPDEV2}p2"
        losetup -d "${LOOPDEV2}"
        unset LOOPDEV2
    fi

    udevadm settle --timeout=30

    rm -rf "${IMAGE_DIR}"

    return 0
)

testcase_bootctl_raid() {
    if ! command -v mdadm >/dev/null; then
        echo "mdadm not found, skipping."
        return 0
    fi

    if ! command -v mkfs.btrfs >/dev/null; then
        echo "mkfs.btrfs not found, skipping."
        return 0
    fi

    IMAGE_DIR="$(mktemp --directory /tmp/test-bootctl.XXXXXXXXXX)"
    trap cleanup_raid RETURN

    truncate -s 256m "${IMAGE_DIR}/image1"
    truncate -s 256m "${IMAGE_DIR}/image2"

    cat >"${IMAGE_DIR}/partscript" <<EOF
label: gpt
type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B name=esp  size=64M
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4 name=root size=64M bootable
type=BC13C2FF-59E6-4262-A352-B275FD6F7172 name=boot
EOF

    LOOPDEV1="$(losetup --show -P -f "${IMAGE_DIR}/image1")"
    LOOPDEV2="$(losetup --show -P -f "${IMAGE_DIR}/image2")"
    sfdisk "$LOOPDEV1" <"${IMAGE_DIR}/partscript"
    sfdisk "$LOOPDEV2" <"${IMAGE_DIR}/partscript"

    udevadm settle --timeout=30

    printf 'y\ny\n' | mdadm --create /dev/md/raid-esp --name "raid-esp" "${LOOPDEV1}p1" "${LOOPDEV2}p1" -v -f --level=1 --raid-devices=2
    mkfs.vfat /dev/md/raid-esp
    printf 'y\ny\n' | mdadm --create /dev/md/raid-root --name "raid-root" "${LOOPDEV1}p2" "${LOOPDEV2}p2" -v -f --level=1 --raid-devices=2
    mkfs.ext4 /dev/md/raid-root
    mkfs.btrfs -f -M -d raid1 -m raid1 -L "raid-boot" "${LOOPDEV1}p3" "${LOOPDEV2}p3"

    mkdir -p "${IMAGE_DIR}/root"
    mount -t ext4 /dev/md/raid-root "${IMAGE_DIR}/root"
    mkdir -p "${IMAGE_DIR}/root/efi"
    mount -t vfat /dev/md/raid-esp "${IMAGE_DIR}/root/efi"
    mkdir -p "${IMAGE_DIR}/root/boot"
    mount -t btrfs "${LOOPDEV1}p3" "${IMAGE_DIR}/root/boot"

    mkdir -p "${IMAGE_DIR}/root/etc"
    mkdir -p "${IMAGE_DIR}/root/usr/lib"
    if [[ -f /usr/lib/os-release ]]; then
        cp /usr/lib/os-release "${IMAGE_DIR}/root/usr/lib/."
        ln -s ../usr/lib/os-release "${IMAGE_DIR}/root/etc/os-release"
    else
        cp -a /etc/os-release "${IMAGE_DIR}/root/etc/."
    fi

    # find_esp() does not support md RAID partition.
    (! bootctl --root "${IMAGE_DIR}/root" --print-esp-path)
    (! bootctl --root "${IMAGE_DIR}/root" --print-esp-path --esp-path=/efi)

    # If the verification is relaxed, it accepts md RAID partition.
    assert_eq "$(SYSTEMD_RELAX_ESP_CHECKS=yes bootctl --root "${IMAGE_DIR}/root" --print-esp-path)" "${IMAGE_DIR}/root/efi"
    assert_eq "$(SYSTEMD_RELAX_ESP_CHECKS=yes bootctl --root "${IMAGE_DIR}/root" --print-esp-path --esp-path=/efi)" "${IMAGE_DIR}/root/efi"

    # find_xbootldr() does not support btrfs RAID, and bootctl tries to fall back to use ESP.
    # (but as in the above, the ESP verification is also failed in this case).
    (! bootctl --root "${IMAGE_DIR}/root" --print-boot-path)
    (! bootctl --root "${IMAGE_DIR}/root" --print-boot-path --boot-path=/boot)

    # If the verification for ESP is relaxed, bootctl falls back to use ESP.
    assert_eq "$(SYSTEMD_RELAX_ESP_CHECKS=yes bootctl --root "${IMAGE_DIR}/root" --print-boot-path)" "${IMAGE_DIR}/root/efi"

    # If the verification is relaxed, it accepts the xbootldr partition.
    assert_eq "$(SYSTEMD_RELAX_XBOOTLDR_CHECKS=yes bootctl --root "${IMAGE_DIR}/root" --print-boot-path)" "${IMAGE_DIR}/root/boot"
    assert_eq "$(SYSTEMD_RELAX_XBOOTLDR_CHECKS=yes bootctl --root "${IMAGE_DIR}/root" --print-boot-path --boot-path=/boot)" "${IMAGE_DIR}/root/boot"

    # FIXME: This provides spurious result.
    bootctl --root "${IMAGE_DIR}/root" --print-root-device || :

    SYSTEMD_RELAX_ESP_CHECKS=yes SYSTEMD_RELAX_XBOOTLDR_CHECKS=yes basic_tests --root "${IMAGE_DIR}/root"
}

testcase_bootctl_varlink() {
    varlinkctl call --collect /run/systemd/io.systemd.BootControl io.systemd.BootControl.ListBootEntries '{}' --graceful=io.systemd.BootControl.NoSuchBootEntry

    # We may have UEFI in the test environment.
    # If we don't have UEFI then we can test whether bootctl's varlink API fails cleanly.
    # If we do have UEFI then the rest of the clean fail tests should be skipped.
    if ! (SYSTEMD_LOG_TARGET=console varlinkctl call --json=short /run/systemd/io.systemd.BootControl io.systemd.BootControl.GetRebootToFirmware '{}' || true) |& grep -q io.systemd.BootControl.RebootToFirmwareNotSupported; then
        return 0
    fi
    SYSTEMD_LOG_TARGET=console varlinkctl call --json=short /run/systemd/io.systemd.BootControl io.systemd.BootControl.SetRebootToFirmware '{"state":true}' --graceful=io.systemd.BootControl.RebootToFirmwareNotSupported
    SYSTEMD_LOG_TARGET=console varlinkctl call --json=short /run/systemd/io.systemd.BootControl io.systemd.BootControl.SetRebootToFirmware '{"state":false}' --graceful=io.systemd.BootControl.RebootToFirmwareNotSupported
}

check_auto_enroll_certificate() {
    python3 - "$1" "$2" <<'PY'
import pathlib
import struct
import subprocess
import sys
import uuid

certificate = subprocess.check_output(["openssl", "x509", "-in", sys.argv[2], "-outform", "DER"])
for name in ("PK.auth", "KEK.auth", "db.auth"):
    data = (pathlib.Path(sys.argv[1]) / name).read_bytes()
    # Skip EFI_TIME and the variable-length authentication header, including the PKCS#7 signature.
    assert len(data) >= 40, name
    auth_size = struct.unpack_from("<I", data, 16)[0]
    assert 24 <= auth_size <= len(data) - 16 - 28, name
    signature_list = data[16 + auth_size:]
    assert signature_list[:16] == uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le, name
    list_size, header_size, signature_size = struct.unpack_from("<III", signature_list, 16)
    assert header_size == 0 and signature_size == 16 + len(certificate), name
    assert list_size == len(signature_list) == 28 + signature_size, name
    assert signature_list[44:] == certificate, name
PY
}

testcase_bootctl_secure_boot_auto_enroll() {
    local keys_dir preserved_files cert file
    keys_dir="$(bootctl --print-esp-path)/loader/keys/auto"
    preserved_files="$(mktemp -d)"

    # mkosi can also add keys here, so back them up and restored them
    backup_esp
    trap 'rm -rf -- "$keys_dir" "$preserved_files"; restore_esp' RETURN ERR

    cat >/tmp/openssl.conf <<EOF
[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
C = DE
ST = Test State
L = Test Locality
O = Org Name
OU = Org Unit Name
CN = Common Name
emailAddress = test@email.com
EOF

    openssl req -config /tmp/openssl.conf -subj="/CN=waldo" \
            -x509 -sha256 -nodes -days 365 -newkey rsa:4096 \
            -keyout /tmp/sb.key -out /tmp/sb.crt

    # Start without keys, so that the first installation creates them
    rm -rf "$keys_dir"

    bootctl install --make-entry-directory=yes --secure-boot-auto-enroll=yes --certificate /tmp/sb.crt --private-key /tmp/sb.key
    check_auto_enroll_certificate "$keys_dir" /tmp/sb.crt

    # These sentinel files test preservation only; no keys are enrolled by this test.
    printf 'preserve the existing revocation database\n' >"$preserved_files/dbx.auth"
    printf 'preserve unrelated files\n' >"$preserved_files/extra-file"
    mkdir "$preserved_files/extra-dir"
    printf 'preserve nested files\n' >"$preserved_files/extra-dir/nested-file"
    cp -r "$preserved_files/." "$keys_dir/"

    openssl req -config /tmp/openssl.conf -subj="/CN=waldo2" \
            -x509 -sha256 -nodes -days 365 -newkey rsa:4096 \
            -keyout /tmp/sb2.key -out /tmp/sb2.crt

    # Both same-certificate reinstallation and certificate rotation must preserve unrelated contents.
    for cert in sb sb2; do
        bootctl install --make-entry-directory=yes --secure-boot-auto-enroll=yes \
                --certificate "/tmp/$cert.crt" --private-key "/tmp/$cert.key"
        check_auto_enroll_certificate "$keys_dir" "/tmp/$cert.crt"
        for file in dbx.auth extra-file extra-dir/nested-file; do
            cmp "$preserved_files/$file" "$keys_dir/$file"
        done
    done
    bootctl remove
}

# Order this first, as other test cases mess with the ESP and might break 'bootctl status' output
testcase_00_secureboot() {
    if [ ! -d /sys/firmware/efi ]; then
        echo "Not booted with EFI, skipping secureboot tests."
        return 0
    fi

    # Ensure secure boot is enabled and not in setup mode
    cmp /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c <(printf '\6\0\0\0\1')
    cmp /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c <(printf '\6\0\0\0\0')
    bootctl status | grep "Secure Boot: enabled" >/dev/null

    # Ensure the addon is fully loaded and parsed
    bootctl status | grep "extra: /boot//loader/addons/test.addon.efi" >/dev/null
    bootctl status | grep "cmdline" | grep addonfoobar >/dev/null
    grep -q addonfoobar /proc/cmdline
}

remove_root_dir() {
    rm -rf "$ROOTDIR"
}

cleanup_install_varlink() {
    if [[ -n "${FAKE_ESP:-}" ]]; then
        rm -rf "$FAKE_ESP"
        unset FAKE_ESP
    fi
    if [[ -n "${FAKE_BOOT:-}" ]]; then
        rm -rf "$FAKE_BOOT"
        unset FAKE_BOOT
    fi
    restore_esp
}

testcase_install_varlink() {

    varlinkctl introspect "$(type -p bootctl)"

    if [ $# -eq 0 ]; then
        backup_esp
        trap cleanup_install_varlink RETURN ERR
    fi

    (! bootctl is-installed )
    SYSTEMD_LOG_TARGET=console varlinkctl call "$(type -p bootctl)" io.systemd.BootControl.Install "{\"operation\":\"new\",\"touchVariables\":false}"
    bootctl is-installed

    # Verify that espPath/xbootldrPath override auto-discovery: install into fresh empty
    # directories (with relaxed checks so verify_esp()/verify_xbootldr() accept a non-vfat
    # non-mountpoint path) and check the loader files land there. If the parameters were ignored
    # the call would auto-discover the real partitions instead and the directories would stay
    # empty.
    FAKE_ESP="$(mktemp --directory /tmp/test-bootctl-esp.XXXXXXXXXX)"
    FAKE_BOOT="$(mktemp --directory /tmp/test-bootctl-boot.XXXXXXXXXX)"
    SYSTEMD_RELAX_ESP_CHECKS=yes SYSTEMD_RELAX_XBOOTLDR_CHECKS=yes SYSTEMD_LOG_TARGET=console \
            varlinkctl call --quiet "$(type -p bootctl)" io.systemd.BootControl.Install \
            "{\"operation\":\"new\",\"touchVariables\":false,\"espPath\":\"$FAKE_ESP\",\"xbootldrPath\":\"$FAKE_BOOT\",\"makeEntryDirectory\":false}"
    test -f "$FAKE_ESP/EFI/systemd/systemd-boot$(bootctl --print-efi-architecture).efi"
    test -f "$FAKE_BOOT/loader/entries.srel"
    # makeEntryDirectory:false means loader.conf must not gain a "default" line and no entry
    # token directory is created under $BOOT.
    (! grep '^default ' "$FAKE_ESP/loader/loader.conf" >/dev/null)

    # Same again into fresh directories with makeEntryDirectory:true, and check loader.conf now
    # gets a "default <entry-token>-*" line and the entry token directory shows up under $BOOT.
    rm -rf "$FAKE_ESP" "$FAKE_BOOT"
    FAKE_ESP="$(mktemp --directory /tmp/test-bootctl-esp.XXXXXXXXXX)"
    FAKE_BOOT="$(mktemp --directory /tmp/test-bootctl-boot.XXXXXXXXXX)"
    SYSTEMD_RELAX_ESP_CHECKS=yes SYSTEMD_RELAX_XBOOTLDR_CHECKS=yes SYSTEMD_LOG_TARGET=console \
            varlinkctl call --quiet "$(type -p bootctl)" io.systemd.BootControl.Install \
            "{\"operation\":\"new\",\"touchVariables\":false,\"espPath\":\"$FAKE_ESP\",\"xbootldrPath\":\"$FAKE_BOOT\",\"makeEntryDirectory\":true}"
    local TOKEN
    TOKEN="$(sed -n 's/^default \(.*\)-\*$/\1/p' "$FAKE_ESP/loader/loader.conf")"
    test -n "$TOKEN"
    test -d "$FAKE_BOOT/$TOKEN"
}

cleanup_link() {
    if [[ -n "${LINK_WORKDIR:-}" ]]; then
        rm -rf "$LINK_WORKDIR"
        unset LINK_WORKDIR
    fi
    restore_esp
}

testcase_bootctl_link() {
    if ! command -v ukify >/dev/null; then
        echo "ukify not found, skipping."
        return 0
    fi

    backup_esp
    LINK_WORKDIR="$(mktemp --directory /tmp/test-bootctl-link.XXXXXXXXXX)"
    trap cleanup_link RETURN ERR

    # Ensure loader/entries directory is present
    bootctl install --make-entry-directory=yes

    local ESP
    ESP="$(bootctl --print-esp-path)"

    # Build a minimal UKI via ukify. The .linux content does not need to be a
    # real kernel — bootctl link only requires a valid PE with .osrel (and the
    # systemd-stub SBAT marker that pe_is_uki() checks for).
    cat >"$LINK_WORKDIR/os-release" <<'EOF'
ID=testos
NAME="Test OS"
PRETTY_NAME="Test OS"
EOF
    echo "fake-kernel"       >"$LINK_WORKDIR/vmlinuz"
    echo "fake-initrd"       >"$LINK_WORKDIR/initrd"
    echo "fake-sysext-data"  >"$LINK_WORKDIR/hello.sysext.raw"
    echo "fake-confext-data" >"$LINK_WORKDIR/hello.confext.raw"
    echo "fake-credential"   >"$LINK_WORKDIR/hello.cred"

    ukify build \
        --linux "$LINK_WORKDIR/vmlinuz" \
        --initrd "$LINK_WORKDIR/initrd" \
        --os-release "@$LINK_WORKDIR/os-release" \
        --uname "1.2.3-testkernel" \
        --cmdline "quiet" \
        --output "$LINK_WORKDIR/testuki.efi"

    # Without --linux ukify builds a PE addon
    ukify build \
        --cmdline "addon=test" \
        --output "$LINK_WORKDIR/hello.addon.efi"
    # An addon for a different kernel than testuki.efi, which systemd-stub would skip
    ukify build \
        --cmdline "other" \
        --uname "4.5.6-otherkernel" \
        --output "$LINK_WORKDIR/other.addon.efi"
    # An addon for the same kernel as testuki.efi
    ukify build \
        --cmdline "match" \
        --uname "1.2.3-testkernel" \
        --output "$LINK_WORKDIR/match.addon.efi"
    ukify build \
        --cmdline "debug" \
        --output "$LINK_WORKDIR/debug.addon.efi"

    # Pin an explicit entry token so the resulting filenames are deterministic
    local TOKEN="systemdtest"
    local BOOTCTL=(bootctl "--entry-token=literal:$TOKEN")

    # --- Test 1: basic link/unlink ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi"

    # Exactly one entry file should exist, named "${TOKEN}-commit_1.conf"
    local ENTRY="$ESP/loader/entries/${TOKEN}-commit_1.conf"
    test -f "$ENTRY"
    test -f "$ESP/$TOKEN/testuki.efi"

    # Verify the entry file contents
    grep "^title "                        "$ENTRY" >/dev/null
    grep "^uki /${TOKEN}/testuki.efi\$"   "$ENTRY" >/dev/null
    grep "^version 1\$"                   "$ENTRY" >/dev/null

    # Make sure bootctl list sees it
    bootctl list --json=short | grep -F "${TOKEN}-commit_1.conf" >/dev/null

    # --- Test 1a: linking the same resources again creates no new entry ---
    count_commits() {
        find "$ESP/loader/entries/" -name "${TOKEN}-commit_*" | wc -l
    }

    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi"
    assert_eq "$(count_commits)" "1"
    # An explicit tries counter does not make the request different
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --tries-left=3
    assert_eq "$(count_commits)" "1"
    # With an explicit commit number an identical entry of that commit is accepted
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=1
    assert_eq "$(count_commits)" "1"
    # An entry of the explicit commit number that differs is still refused
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=1 --entry-title="Other Title")
    # An explicit commit number does not match entries of other commits
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=2
    test -f "$ESP/loader/entries/${TOKEN}-commit_2.conf"
    # --force is only accepted by link and link-auto
    (! bootctl --force)
    (! "${BOOTCTL[@]}" unlink --force "${TOKEN}-commit_2.conf")
    # A different title creates a new entry
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-title="Other Title"
    test -f "$ESP/loader/entries/${TOKEN}-commit_3.conf"
    # Older commits are compared too. Commit 2 is identical, hence no new entry is created.
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi"
    assert_eq "$(count_commits)" "3"
    # --force creates a new entry even though commit 2 is identical
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --force
    test -f "$ESP/loader/entries/${TOKEN}-commit_4.conf"
    # A different version creates a new entry
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-version="9.8.7"
    test -f "$ESP/loader/entries/${TOKEN}-commit_5.9.8.7.conf"
    # An additional extra file creates a new entry
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" -X "$LINK_WORKDIR/hello.cred"
    test -f "$ESP/loader/entries/${TOKEN}-commit_6.conf"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" -X "$LINK_WORKDIR/hello.cred"
    assert_eq "$(count_commits)" "6"
    # Resources are identified by their file names, their contents are not compared
    mkdir "$LINK_WORKDIR/changed"
    echo "changed-credential" >"$LINK_WORKDIR/changed/hello.cred"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" -X "$LINK_WORKDIR/changed/hello.cred"
    assert_eq "$(count_commits)" "6"
    # An entry with a tries counter that has tries left is the same entry
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-title="Tries Title" --tries-left=3
    test -f "$ESP/loader/entries/${TOKEN}-commit_7+3.conf"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-title="Tries Title"
    assert_eq "$(count_commits)" "7"
    # An entry with no tries left is the same entry too
    mv "$ESP/loader/entries/${TOKEN}-commit_7+3.conf" "$ESP/loader/entries/${TOKEN}-commit_7+0-3.conf"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-title="Tries Title"
    assert_eq "$(count_commits)" "7"
    # A UKI with two profiles has two entries per commit
    ukify build \
        --profile $'ID=debug\nTITLE=Debug' \
        --cmdline "debug" \
        --output "$LINK_WORKDIR/profile1.efi"
    ukify build \
        --linux "$LINK_WORKDIR/vmlinuz" \
        --initrd "$LINK_WORKDIR/initrd" \
        --os-release "@$LINK_WORKDIR/os-release" \
        --uname "1.2.3-testkernel" \
        --cmdline "quiet" \
        --join-profile "$LINK_WORKDIR/profile1.efi" \
        --output "$LINK_WORKDIR/multiuki.efi"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/multiuki.efi"
    test -f "$ESP/loader/entries/${TOKEN}-commit_8.conf"
    test -f "$ESP/loader/entries/${TOKEN}-commit_8@1.conf"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/multiuki.efi"
    assert_eq "$(count_commits)" "9"
    # A commit that has an additional entry is not the same
    cp "$ESP/loader/entries/${TOKEN}-commit_8@1.conf" "$ESP/loader/entries/${TOKEN}-commit_8@2.conf"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/multiuki.efi"
    test -f "$ESP/loader/entries/${TOKEN}-commit_9.conf"
    test -f "$ESP/loader/entries/${TOKEN}-commit_9@1.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_9.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_9@1.conf"
    rm "$ESP/loader/entries/${TOKEN}-commit_8@2.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_8.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_8@1.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_7.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_6.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_5.9.8.7.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_4.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_3.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_2.conf"
    assert_eq "$(count_commits)" "1"
    test -f "$ENTRY"
    test -f "$ESP/$TOKEN/testuki.efi"

    # Remove it again using the ID (entry IDs include the .conf suffix)
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_1.conf"
    test ! -e "$ENTRY"
    test ! -e "$ESP/$TOKEN/testuki.efi"

    # --- Test 2: link with --entry-title/--entry-version/--entry-sort-key/--entry-commit/--tries-left ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" \
        --entry-title="My Funky Entry" \
        --entry-version="9.8.7" \
        --entry-sort-key="funky-sort.key_1" \
        --entry-commit=42 \
        --tries-left=3

    ENTRY="$ESP/loader/entries/${TOKEN}-commit_42.9.8.7+3.conf"
    test -f "$ENTRY"
    test -f "$ESP/$TOKEN/testuki.efi"

    grep "^title My Funky Entry\$"         "$ENTRY" >/dev/null
    grep "^version 42.9.8.7\$"             "$ENTRY" >/dev/null
    grep "^sort-key funky-sort.key_1\$"    "$ENTRY" >/dev/null
    grep "^uki /${TOKEN}/testuki.efi\$"    "$ENTRY" >/dev/null

    # Unlink using the ID (the tries counter "+3" is stripped from the canonical ID)
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_42.9.8.7.conf"
    test ! -e "$ENTRY"
    test ! -e "$ESP/$TOKEN/testuki.efi"

    # Invalid sort keys are refused
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=43 --entry-sort-key="Foo")
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=43 --entry-sort-key="a b")
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_43.conf"

    # An empty --entry-sort-key= resets to the sort key derived from os-release
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=43 --entry-sort-key=foo --entry-sort-key=
    grep "^sort-key testos\$" "$ESP/loader/entries/${TOKEN}-commit_43.conf" >/dev/null
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_43.conf"
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_43.conf"

    # --- Test 3: link with extras (-X and --extra=) ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" \
        --entry-commit=50 \
        -X "$LINK_WORKDIR/hello.sysext.raw" \
        --extra="$LINK_WORKDIR/hello.confext.raw" \
        -X "$LINK_WORKDIR/hello.cred"

    ENTRY="$ESP/loader/entries/${TOKEN}-commit_50.conf"
    test -f "$ENTRY"
    test -f "$ESP/$TOKEN/testuki.efi"
    test -f "$ESP/$TOKEN/hello.sysext.raw"
    test -f "$ESP/$TOKEN/hello.confext.raw"
    test -f "$ESP/$TOKEN/hello.cred"

    grep "^extra /${TOKEN}/hello.sysext.raw\$"  "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello.confext.raw\$" "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello.cred\$"        "$ENTRY" >/dev/null

    # Unlink must also clean up the extra resources
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_50.conf"
    test ! -e "$ENTRY"
    test ! -e "$ESP/$TOKEN/testuki.efi"
    test ! -e "$ESP/$TOKEN/hello.sysext.raw"
    test ! -e "$ESP/$TOKEN/hello.confext.raw"
    test ! -e "$ESP/$TOKEN/hello.cred"

    # --- Test 4: --oldest drops the lowest commit first ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=10
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=20
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=30

    test -f "$ESP/loader/entries/${TOKEN}-commit_10.conf"
    test -f "$ESP/loader/entries/${TOKEN}-commit_20.conf"
    test -f "$ESP/loader/entries/${TOKEN}-commit_30.conf"
    test -f "$ESP/$TOKEN/testuki.efi"

    "${BOOTCTL[@]}" unlink --oldest=yes
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_10.conf"
    test -f  "$ESP/loader/entries/${TOKEN}-commit_20.conf"
    test -f  "$ESP/loader/entries/${TOKEN}-commit_30.conf"
    test -f "$ESP/$TOKEN/testuki.efi"

    "${BOOTCTL[@]}" unlink --oldest=yes
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_20.conf"
    test -f  "$ESP/loader/entries/${TOKEN}-commit_30.conf"
    test -f "$ESP/$TOKEN/testuki.efi"

    # --- Test 5: --dry-run leaves everything in place ---
    "${BOOTCTL[@]}" -n unlink "${TOKEN}-commit_30.conf"
    test -f "$ESP/loader/entries/${TOKEN}-commit_30.conf"
    test -f "$ESP/$TOKEN/testuki.efi"

    # Actually remove it now
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_30.conf"
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_30.conf"
    test ! -e "$ESP/$TOKEN/testuki.efi"

    # --- Test 6: invalid combinations are rejected ---
    # Neither an ID nor --oldest
    (! "${BOOTCTL[@]}" unlink)
    # Both an ID and --oldest
    (! "${BOOTCTL[@]}" unlink --oldest=yes "${TOKEN}-commit_1.conf")

    # --- Test 7: refusing to link when --keep-free cannot be satisfied ---
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=99 --keep-free=1T)
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_99.conf"

    # --- Test 8: refusing to re-link the same commit number, unless the entry is identical ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=77
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=77
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=77 --entry-title="Other Title")
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=77 --force)
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_77.conf"
    # The same applies if the existing entry has a tries counter in its name
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=78 --tries-left=3
    test -f "$ESP/loader/entries/${TOKEN}-commit_78+3.conf"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=78
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=78 --entry-title="Other Title")
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=78 --force)
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_78.conf"
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_78.conf"

    # --- Test 9: passing a non-UKI is rejected ---
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/vmlinuz")

    # --- Test 9a: link with an addon, whose .cmdline shows up in bootctl list ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" \
        --entry-commit=60 \
        --extra="$LINK_WORKDIR/hello.addon.efi"

    ENTRY="$ESP/loader/entries/${TOKEN}-commit_60.conf"
    test -f "$ENTRY"
    test -f "$ESP/$TOKEN/hello.addon.efi"
    grep "^extra /${TOKEN}/hello.addon.efi\$" "$ENTRY" >/dev/null

    bootctl list --json=short |
        jq -e --arg id "${TOKEN}-commit_60.conf" --arg addon "/${TOKEN}/hello.addon.efi" \
           '.[] | select(.id == $id) | .addons[] | select(.localAddon == $addon and .options == "addon=test")' >/dev/null

    # Unlink must also clean up the addon
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_60.conf"
    test ! -e "$ENTRY"
    test ! -e "$ESP/$TOKEN/hello.addon.efi"

    # --- Test 9b: *.addon.efi extras that are not PE addons are rejected ---
    cp "$LINK_WORKDIR/vmlinuz" "$LINK_WORKDIR/notpe.addon.efi"
    cp "$LINK_WORKDIR/testuki.efi" "$LINK_WORKDIR/uki.addon.efi"
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=61 --extra="$LINK_WORKDIR/notpe.addon.efi")
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=61 --extra="$LINK_WORKDIR/uki.addon.efi")
    (! "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=61 --extra="$LINK_WORKDIR/other.addon.efi")
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_61.conf"
    test ! -e "$ESP/$TOKEN/notpe.addon.efi"
    test ! -e "$ESP/$TOKEN/uki.addon.efi"
    test ! -e "$ESP/$TOKEN/other.addon.efi"

    # An addon for the same kernel as the UKI is accepted
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" --entry-commit=62 --extra="$LINK_WORKDIR/match.addon.efi"
    grep "^extra /${TOKEN}/match.addon.efi\$" "$ESP/loader/entries/${TOKEN}-commit_62.conf" >/dev/null
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_62.conf"
    test ! -e "$ESP/$TOKEN/match.addon.efi"

    # --- Test 9c: unlink keeps addons (and other resources) still referenced by other entries ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" \
        --entry-commit=70 \
        --extra="$LINK_WORKDIR/hello.addon.efi" \
        --extra="$LINK_WORKDIR/hello.cred"
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" \
        --entry-commit=71 \
        --extra="$LINK_WORKDIR/hello.addon.efi" \
        --extra="$LINK_WORKDIR/debug.addon.efi"

    grep "^extra /${TOKEN}/hello.addon.efi\$" "$ESP/loader/entries/${TOKEN}-commit_70.conf" >/dev/null
    grep "^extra /${TOKEN}/hello.addon.efi\$" "$ESP/loader/entries/${TOKEN}-commit_71.conf" >/dev/null
    grep "^extra /${TOKEN}/debug.addon.efi\$" "$ESP/loader/entries/${TOKEN}-commit_71.conf" >/dev/null

    # The UKI and hello.addon.efi are still referenced by commit 71, hello.cred is not
    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_70.conf"
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_70.conf"
    test -f "$ESP/loader/entries/${TOKEN}-commit_71.conf"
    test -f "$ESP/$TOKEN/testuki.efi"
    test -f "$ESP/$TOKEN/hello.addon.efi"
    test -f "$ESP/$TOKEN/debug.addon.efi"
    test ! -e "$ESP/$TOKEN/hello.cred"

    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_71.conf"
    test ! -e "$ESP/loader/entries/${TOKEN}-commit_71.conf"
    test ! -e "$ESP/$TOKEN/testuki.efi"
    test ! -e "$ESP/$TOKEN/hello.addon.efi"
    test ! -e "$ESP/$TOKEN/debug.addon.efi"

    # --- Test 9d: cleanup removes unreferenced files, but keeps referenced addons ---
    "${BOOTCTL[@]}" link "$LINK_WORKDIR/testuki.efi" \
        --entry-commit=72 \
        --extra="$LINK_WORKDIR/hello.addon.efi"
    cp "$LINK_WORKDIR/debug.addon.efi" "$ESP/$TOKEN/orphan.addon.efi"
    cp "$LINK_WORKDIR/testuki.efi" "$ESP/$TOKEN/orphan.efi"
    cp "$LINK_WORKDIR/hello.cred" "$ESP/$TOKEN/orphan.cred"

    # --dry-run leaves everything in place
    "${BOOTCTL[@]}" -n cleanup
    test -f "$ESP/$TOKEN/orphan.addon.efi"
    test -f "$ESP/$TOKEN/orphan.efi"
    test -f "$ESP/$TOKEN/orphan.cred"

    "${BOOTCTL[@]}" cleanup
    test ! -e "$ESP/$TOKEN/orphan.addon.efi"
    test ! -e "$ESP/$TOKEN/orphan.efi"
    test ! -e "$ESP/$TOKEN/orphan.cred"
    test -f "$ESP/loader/entries/${TOKEN}-commit_72.conf"
    test -f "$ESP/$TOKEN/testuki.efi"
    test -f "$ESP/$TOKEN/hello.addon.efi"

    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_72.conf"
    test ! -e "$ESP/$TOKEN/testuki.efi"
    test ! -e "$ESP/$TOKEN/hello.addon.efi"

    # === Varlink coverage ===
    #
    # Exercise io.systemd.BootControl.Link/Unlink by forking bootctl as a
    # varlink server via 'varlinkctl call <binary>'. Note the Varlink schema
    # has no way to supply a literal entry token (unlike --entry-token= on
    # the command line), so the token is chosen by bootctl from
    # machine-id/os-release — we recover it from the returned id.
    local BOOTCTL_BIN vreply vid vid2 vtoken
    BOOTCTL_BIN="$(type -p bootctl)"

    # --- Test 10: Link + Unlink via varlink ---
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  '{"kernelFilename":"vluki.efi","kernelFileDescriptor":0}')"
    vid="$(echo "$vreply" | jq -r '.ids[0]')"
    test -n "$vid"
    test "$vid" != "null"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "true"
    vtoken="${vid%%-commit_*}"
    test -n "$vtoken"

    test -f "$ESP/loader/entries/$vid"
    test -f "$ESP/$vtoken/vluki.efi"
    grep "^uki /$vtoken/vluki.efi\$" "$ESP/loader/entries/$vid" >/dev/null

    # A second call with "skipIfIdentical" creates no new entry and returns the ID of the existing one
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  '{"kernelFilename":"vluki.efi","kernelFileDescriptor":0,"skipIfIdentical":true}')"
    assert_eq "$(echo "$vreply" | jq -r '.ids | length')" "1"
    assert_eq "$(echo "$vreply" | jq -r '.ids[0]')" "$vid"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "false"
    # Without "skipIfIdentical" it creates a new entry
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  '{"kernelFilename":"vluki.efi","kernelFileDescriptor":0}')"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "true"
    vid2="$(echo "$vreply" | jq -r '.ids[0]')"
    test "$vid2" != "$vid"
    test -f "$ESP/loader/entries/$vid2"
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink "{\"id\":\"$vid2\"}"

    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    "{\"id\":\"$vid\"}"
    test ! -e "$ESP/loader/entries/$vid"
    test ! -e "$ESP/$vtoken/vluki.efi"

    # --- Test 11: Link with entryTitle/entryVersion/entrySortKey/entryCommit/triesLeft + extraFiles via varlink ---
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  --push-fd="$LINK_WORKDIR/hello.sysext.raw" \
                  --push-fd="$LINK_WORKDIR/hello.cred" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  '{"kernelFilename":"vluki2.efi","kernelFileDescriptor":0,"entryTitle":"Varlink Title","entryVersion":"2.3.4","entrySortKey":"varlink-sort","entryCommit":111,"triesLeft":2,"extraFiles":[{"filename":"hello.sysext.raw","fileDescriptor":1},{"filename":"hello.cred","fileDescriptor":2}]}')"
    vid="$(echo "$vreply" | jq -r '.ids[0]')"
    # The returned id has the tries counter ("+2") stripped
    assert_eq "$vid" "$vtoken-commit_111.2.3.4.conf"
    # The on-disk entry filename includes the tries counter
    local VENTRY="$ESP/loader/entries/$vtoken-commit_111.2.3.4+2.conf"
    test -f "$VENTRY"
    test -f "$ESP/$vtoken/vluki2.efi"
    test -f "$ESP/$vtoken/hello.sysext.raw"
    test -f "$ESP/$vtoken/hello.cred"

    grep "^title Varlink Title\$"             "$VENTRY" >/dev/null
    grep "^version 111.2.3.4\$"               "$VENTRY" >/dev/null
    grep "^sort-key varlink-sort\$"           "$VENTRY" >/dev/null
    grep "^extra /$vtoken/hello.sysext.raw\$" "$VENTRY" >/dev/null
    grep "^extra /$vtoken/hello.cred\$"       "$VENTRY" >/dev/null

    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    "{\"id\":\"$vid\"}"
    test ! -e "$VENTRY"
    test ! -e "$ESP/$vtoken/vluki2.efi"
    test ! -e "$ESP/$vtoken/hello.sysext.raw"
    test ! -e "$ESP/$vtoken/hello.cred"

    # An invalid entrySortKey is refused
    varlinkctl call --quiet \
                   --push-fd="$LINK_WORKDIR/testuki.efi" \
                   --graceful=org.varlink.service.InvalidParameter \
                   "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                   '{"kernelFilename":"vluki2.efi","kernelFileDescriptor":0,"entrySortKey":"Bad Key"}'
    test ! -e "$ESP/$vtoken/vluki2.efi"

    # An explicit null entrySortKey is the same as leaving it out
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  '{"kernelFilename":"vluki2.efi","kernelFileDescriptor":0,"entrySortKey":null,"entryCommit":112}')"
    vid="$(echo "$vreply" | jq -r '.ids[0]')"
    assert_eq "$vid" "$vtoken-commit_112.conf"
    grep "^sort-key testos\$" "$ESP/loader/entries/$vid" >/dev/null
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    "{\"id\":\"$vid\"}"
    test ! -e "$ESP/loader/entries/$vid"

    # Explicit nulls are the same as leaving the fields out
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  '{"kernelFilename":"vluki5.efi","kernelFileDescriptor":0,"rootFileDescriptor":null,"rootDirectory":null,"espPath":null,"xbootldrPath":null,"bootEntryTokenType":null,"entryTitle":null,"entryVersion":null,"entryCommit":null,"extraFiles":null,"triesLeft":null,"keepFree":null}')"
    vid="$(echo "$vreply" | jq -r '.ids[0]')"
    test "$vid" != "null"
    test -f "$ESP/loader/entries/$vid"
    test -f "$ESP/$vtoken/vluki5.efi"
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    "{\"id\":\"$vid\"}"
    test ! -e "$ESP/loader/entries/$vid"
    test ! -e "$ESP/$vtoken/vluki5.efi"

    # --- Test 12: Unlink oldest via varlink ---
    local c
    for c in 210 220 230; do
        varlinkctl call --quiet \
                       --push-fd="$LINK_WORKDIR/testuki.efi" \
                       "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                       "{\"kernelFilename\":\"vluki3.efi\",\"kernelFileDescriptor\":0,\"entryCommit\":$c}"
    done
    test -f "$ESP/loader/entries/$vtoken-commit_210.conf"
    test -f "$ESP/loader/entries/$vtoken-commit_220.conf"
    test -f "$ESP/loader/entries/$vtoken-commit_230.conf"

    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    '{"oldest":true}'
    test ! -e "$ESP/loader/entries/$vtoken-commit_210.conf"
    test -f "$ESP/loader/entries/$vtoken-commit_220.conf"
    test -f "$ESP/loader/entries/$vtoken-commit_230.conf"
    test -f "$ESP/$vtoken/vluki3.efi"

    # Clean up remaining entries
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    "{\"id\":\"$vtoken-commit_220.conf\"}"
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                    "{\"id\":\"$vtoken-commit_230.conf\"}"
    test ! -e "$ESP/loader/entries/$vtoken-commit_220.conf"
    test ! -e "$ESP/loader/entries/$vtoken-commit_230.conf"
    test ! -e "$ESP/$vtoken/vluki3.efi"

    # --- Test 13: Link with a non-UKI via varlink returns InvalidKernelImage ---
    varlinkctl call --quiet \
                   --push-fd="$LINK_WORKDIR/vmlinuz" \
                   --graceful=io.systemd.BootControl.InvalidKernelImage \
                   "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                   '{"kernelFilename":"notauki.efi","kernelFileDescriptor":0}'

    # --- Test 13a: addons passed as literal data via varlink are validated too ---
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  "{\"kernelFilename\":\"vluki4.efi\",\"kernelFileDescriptor\":0,\"entryCommit\":300,\"extraFiles\":[{\"filename\":\"hello.addon.efi\",\"data\":\"$(base64 -w0 "$LINK_WORKDIR/hello.addon.efi")\"}]}")"
    vid="$(echo "$vreply" | jq -r '.ids[0]')"
    assert_eq "$vid" "$vtoken-commit_300.conf"
    cmp "$LINK_WORKDIR/hello.addon.efi" "$ESP/$vtoken/hello.addon.efi"
    grep "^extra /$vtoken/hello.addon.efi\$" "$ESP/loader/entries/$vid" >/dev/null
    # A second call with the same literal data and "skipIfIdentical" creates no new entry
    vreply="$(varlinkctl call --json=short \
                  --push-fd="$LINK_WORKDIR/testuki.efi" \
                  "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                  "{\"kernelFilename\":\"vluki4.efi\",\"kernelFileDescriptor\":0,\"entryCommit\":300,\"skipIfIdentical\":true,\"extraFiles\":[{\"filename\":\"hello.addon.efi\",\"data\":\"$(base64 -w0 "$LINK_WORKDIR/hello.addon.efi")\"}]}")"
    assert_eq "$(echo "$vreply" | jq -r '.ids[0]')" "$vid"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "false"
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink "{\"id\":\"$vid\"}"
    test ! -e "$ESP/$vtoken/hello.addon.efi"

    # A bad addon is reported as an invalid extraFiles parameter
    varlinkctl call --quiet \
                   --push-fd="$LINK_WORKDIR/testuki.efi" \
                   --graceful=org.varlink.service.InvalidParameter \
                   "$BOOTCTL_BIN" io.systemd.BootControl.Link \
                   "{\"kernelFilename\":\"vluki4.efi\",\"kernelFileDescriptor\":0,\"entryCommit\":301,\"extraFiles\":[{\"filename\":\"bad.addon.efi\",\"data\":\"$(echo notanaddon | base64 -w0)\"}]}"
    test ! -e "$ESP/loader/entries/$vtoken-commit_301.conf"
    test ! -e "$ESP/$vtoken/bad.addon.efi"

    # --- Test 14: Unlink with invalid argument combinations is rejected ---
    # Both id and oldest=true
    (! varlinkctl call "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                 '{"id":"foo.conf","oldest":true}')
    # Neither id nor oldest
    (! varlinkctl call "$BOOTCTL_BIN" io.systemd.BootControl.Unlink '{}')
    # Invalid id characters (e.g. a glob)
    (! varlinkctl call "$BOOTCTL_BIN" io.systemd.BootControl.Unlink \
                 '{"id":"foo*.conf"}')
}

cleanup_link_auto() {
    rm -rf /run/systemd/uki /etc/systemd/uki
    if [[ -n "${LINK_WORKDIR:-}" ]]; then
        rm -rf "$LINK_WORKDIR"
        unset LINK_WORKDIR
    fi
    restore_esp
}

testcase_bootctl_link_auto() {
    if ! command -v ukify >/dev/null; then
        echo "ukify not found, skipping."
        return 0
    fi

    backup_esp
    LINK_WORKDIR="$(mktemp --directory /tmp/test-bootctl-link-auto.XXXXXXXXXX)"
    trap cleanup_link_auto RETURN ERR

    # Ensure loader/entries directory is present
    bootctl install --make-entry-directory=yes

    local ESP
    ESP="$(bootctl --print-esp-path)"

    cat >"$LINK_WORKDIR/os-release" <<'EOF'
ID=testos
NAME="Test OS"
PRETTY_NAME="Test OS"
EOF
    echo "fake-kernel" >"$LINK_WORKDIR/vmlinuz"
    echo "fake-initrd" >"$LINK_WORKDIR/initrd"

    # Two distinct UKIs, so we can tell which one was picked up.
    ukify build \
        --linux "$LINK_WORKDIR/vmlinuz" \
        --initrd "$LINK_WORKDIR/initrd" \
        --os-release "@$LINK_WORKDIR/os-release" \
        --uname "1.2.3-testkernel" \
        --cmdline "quiet uki=a" \
        --output "$LINK_WORKDIR/uki_a.efi"
    ukify build \
        --linux "$LINK_WORKDIR/vmlinuz" \
        --initrd "$LINK_WORKDIR/initrd" \
        --os-release "@$LINK_WORKDIR/os-release" \
        --uname "1.2.3-testkernel" \
        --cmdline "quiet uki=b" \
        --output "$LINK_WORKDIR/uki_b.efi"
    ukify build \
        --cmdline "addon=test" \
        --output "$LINK_WORKDIR/hello.addon.efi"
    ukify build \
        --cmdline "other" \
        --uname "4.5.6-otherkernel" \
        --output "$LINK_WORKDIR/other.addon.efi"

    local TOKEN="systemdtest"
    local BOOTCTL=(bootctl "--entry-token=literal:$TOKEN")
    local ENTRY="$ESP/loader/entries/${TOKEN}-commit_1.conf"

    # --- Test 1: link-auto picks up kernel.efi + extras.d/ from /run/systemd/uki/ ---
    rm -rf /run/systemd/uki
    mkdir -p /run/systemd/uki/extras.d
    cp "$LINK_WORKDIR/uki_a.efi"     /run/systemd/uki/kernel.efi
    echo "sysext-data"  >/run/systemd/uki/extras.d/hello.sysext.raw
    echo "confext-data" >/run/systemd/uki/extras.d/hello.confext.raw
    echo "cred-data"    >/run/systemd/uki/extras.d/hello.cred
    cp "$LINK_WORKDIR/hello.addon.efi" /run/systemd/uki/extras.d/hello.addon.efi

    "${BOOTCTL[@]}" link-auto

    test -f "$ENTRY"
    test -f "$ESP/$TOKEN/kernel.efi"
    cmp "$LINK_WORKDIR/uki_a.efi" "$ESP/$TOKEN/kernel.efi"
    test -f "$ESP/$TOKEN/hello.sysext.raw"
    test -f "$ESP/$TOKEN/hello.confext.raw"
    test -f "$ESP/$TOKEN/hello.cred"
    test -f "$ESP/$TOKEN/hello.addon.efi"
    grep "^uki /${TOKEN}/kernel.efi\$"          "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello.sysext.raw\$"  "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello.confext.raw\$" "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello.cred\$"        "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello.addon.efi\$"   "$ENTRY" >/dev/null

    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_1.conf"
    test ! -e "$ENTRY"
    test ! -e "$ESP/$TOKEN/kernel.efi"
    test ! -e "$ESP/$TOKEN/hello.addon.efi"

    # --- Test 2: versioned kernel.efi.v/ and extras .v/ are resolved via vpick ---
    rm -rf /run/systemd/uki
    mkdir -p /run/systemd/uki/kernel.efi.v /run/systemd/uki/extras.d/hello.sysext.raw.v
    cp "$LINK_WORKDIR/uki_a.efi" /run/systemd/uki/kernel.efi.v/kernel_1.0.efi
    cp "$LINK_WORKDIR/uki_a.efi" /run/systemd/uki/kernel.efi.v/kernel_2.0.efi
    echo "sysext-1" >/run/systemd/uki/extras.d/hello.sysext.raw.v/hello_1.0.sysext.raw
    echo "sysext-2" >/run/systemd/uki/extras.d/hello.sysext.raw.v/hello_2.0.sysext.raw

    "${BOOTCTL[@]}" link-auto

    test -f "$ENTRY"
    # vpick must select the newest version
    test -f "$ESP/$TOKEN/kernel_2.0.efi"
    test ! -e "$ESP/$TOKEN/kernel_1.0.efi"
    test -f "$ESP/$TOKEN/hello_2.0.sysext.raw"
    test ! -e "$ESP/$TOKEN/hello_1.0.sysext.raw"
    grep "^uki /${TOKEN}/kernel_2.0.efi\$"         "$ENTRY" >/dev/null
    grep "^extra /${TOKEN}/hello_2.0.sysext.raw\$" "$ENTRY" >/dev/null

    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_1.conf"

    # --- Test 3: priority — /etc/systemd/uki/ wins over /run/systemd/uki/ ---
    rm -rf /run/systemd/uki /etc/systemd/uki
    mkdir -p /run/systemd/uki/extras.d /etc/systemd/uki/extras.d
    cp "$LINK_WORKDIR/uki_b.efi" /run/systemd/uki/kernel.efi
    cp "$LINK_WORKDIR/uki_a.efi" /etc/systemd/uki/kernel.efi
    echo "run-cred" >/run/systemd/uki/extras.d/hello.cred
    echo "etc-cred" >/etc/systemd/uki/extras.d/hello.cred

    "${BOOTCTL[@]}" link-auto

    test -f "$ESP/$TOKEN/kernel.efi"
    # The /etc copy (uki_a) must win over the /run copy (uki_b)
    cmp "$LINK_WORKDIR/uki_a.efi" "$ESP/$TOKEN/kernel.efi"
    cmp <(echo "etc-cred") "$ESP/$TOKEN/hello.cred"

    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_1.conf"
    rm -rf /etc/systemd/uki

    # --- Test 3a: addons in extras.d/ are validated: a non-PE one makes link-auto fail, while one for another
    # kernel is skipped, as systemd-stub would skip it too ---
    rm -rf /run/systemd/uki
    mkdir -p /run/systemd/uki/extras.d
    cp "$LINK_WORKDIR/uki_a.efi" /run/systemd/uki/kernel.efi
    echo "not-a-pe" >/run/systemd/uki/extras.d/notpe.addon.efi

    (! "${BOOTCTL[@]}" link-auto)
    test ! -e "$ENTRY"
    test ! -e "$ESP/$TOKEN/notpe.addon.efi"

    rm /run/systemd/uki/extras.d/notpe.addon.efi
    cp "$LINK_WORKDIR/other.addon.efi" /run/systemd/uki/extras.d/other.addon.efi

    "${BOOTCTL[@]}" link-auto
    test -f "$ENTRY"
    test ! -e "$ESP/$TOKEN/other.addon.efi"
    (! grep "other.addon.efi" "$ENTRY" >/dev/null)

    "${BOOTCTL[@]}" unlink "${TOKEN}-commit_1.conf"

    # --- Test 4: with nothing staged, link-auto is a successful no-op ---
    rm -rf /run/systemd/uki
    "${BOOTCTL[@]}" link-auto
    # No entries referencing our token should remain.
    local leftover
    leftover="$(find "$ESP/loader/entries/" -name "*$TOKEN*" -print -quit 2>/dev/null)"
    test -z "$leftover"

    # === Varlink coverage: io.systemd.BootControl.LinkAuto ===
    local BOOTCTL_BIN vreply vid vid2 vtoken
    BOOTCTL_BIN="$(type -p bootctl)"

    # --- Test 5: LinkAuto discovers kernel.efi + extras ---
    rm -rf /run/systemd/uki
    mkdir -p /run/systemd/uki/extras.d
    cp "$LINK_WORKDIR/uki_a.efi" /run/systemd/uki/kernel.efi
    echo "cred-data" >/run/systemd/uki/extras.d/hello.cred

    vreply="$(varlinkctl call --json=short "$BOOTCTL_BIN" io.systemd.BootControl.LinkAuto '{}')"
    vid="$(echo "$vreply" | jq -r '.ids[0]')"
    test -n "$vid"
    test "$vid" != "null"
    vtoken="${vid%%-commit_*}"
    test -n "$vtoken"

    test -f "$ESP/loader/entries/$vid"
    test -f "$ESP/$vtoken/kernel.efi"
    test -f "$ESP/$vtoken/hello.cred"
    grep "^uki /$vtoken/kernel.efi\$" "$ESP/loader/entries/$vid" >/dev/null

    # A second call with "skipIfIdentical" creates no new entry and returns the ID of the existing one
    vreply="$(varlinkctl call --json=short "$BOOTCTL_BIN" io.systemd.BootControl.LinkAuto '{"skipIfIdentical":true}')"
    assert_eq "$(echo "$vreply" | jq -r '.ids | length')" "1"
    assert_eq "$(echo "$vreply" | jq -r '.ids[0]')" "$vid"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "false"
    # OnCompletedUpdate() creates no new entry either
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.SysUpdate.Notify.OnCompletedUpdate '{}'
    assert_eq "$(find "$ESP/loader/entries" -name "$vtoken-commit_*.conf" | wc -l)" "1"
    # A null "skipIfIdentical" is the same as an absent one, and a new entry is created
    vreply="$(varlinkctl call --json=short "$BOOTCTL_BIN" io.systemd.BootControl.LinkAuto '{"skipIfIdentical":null}')"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "true"
    vid2="$(echo "$vreply" | jq -r '.ids[0]')"
    test "$vid2" != "$vid"
    test -f "$ESP/loader/entries/$vid2"
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink "{\"id\":\"$vid2\"}"
    vreply="$(varlinkctl call --json=short "$BOOTCTL_BIN" io.systemd.BootControl.LinkAuto '{}')"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "true"
    vid2="$(echo "$vreply" | jq -r '.ids[0]')"
    test "$vid2" != "$vid"
    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink "{\"id\":\"$vid2\"}"

    varlinkctl call --quiet "$BOOTCTL_BIN" io.systemd.BootControl.Unlink "{\"id\":\"$vid\"}"
    test ! -e "$ESP/loader/entries/$vid"
    test ! -e "$ESP/$vtoken/kernel.efi"
    test ! -e "$ESP/$vtoken/hello.cred"

    # --- Test 6: LinkAuto with nothing staged returns an empty id list ---
    rm -rf /run/systemd/uki
    vreply="$(varlinkctl call --json=short "$BOOTCTL_BIN" io.systemd.BootControl.LinkAuto '{}')"
    assert_eq "$(echo "$vreply" | jq -r '.ids | length')" "0"
    assert_eq "$(echo "$vreply" | jq -r '.created')" "false"
}

run_testcases
