#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/generator-utils.sh
. "$(dirname "$0")/generator-utils.sh"

GENERATOR_BIN="/usr/lib/systemd/system-generators/systemd-bless-boot-generator"
OUT_DIR="$(mktemp -d /tmp/bless-boot-generator.XXX)"

at_exit() {
    rm -frv "${OUT_DIR:?}" /tmp/bless-boot-generator.log
}

trap at_exit EXIT

if [[ ! -x "${GENERATOR_BIN:?}" ]]; then
    echo "systemd-bless-boot-generator not found, skipping"
    exit 77
fi

: "bless-boot-generator: skipped in initrd"
SYSTEMD_IN_INITRD=1 run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
[[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]
grep -q "Skipping generator, running in the initrd." /tmp/bless-boot-generator.log

if in_container; then
    : "bless-boot-generator: skipped in container"
    SYSTEMD_IN_INITRD=0 run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
    [[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]
    grep -q "Skipping generator, running in a container." /tmp/bless-boot-generator.log
else
    : "bless-boot-generator: skipped on soft-reboot"
    SYSTEMD_IN_INITRD=0 SYSTEMD_SOFT_REBOOTS_COUNT=1 run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
    [[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]
    grep -q "Skipping generator, current system is entered via soft-reboot." /tmp/bless-boot-generator.log

    : "bless-boot-generator: deterministic EFI boot counting test"
    export -f run_and_list
    # shellcheck disable=SC2016
    unshare --mount bash -euxo pipefail -c '
        mount -t tmpfs tmpfs /sys/firmware

        : "bless-boot-generator: skipped when not an EFI boot"
        SYSTEMD_IN_INITRD=0 run_and_list "$1" "$2" |& tee /tmp/bless-boot-generator.log
        [[ "$(find "$2" ! -type d | wc -l)" -eq 0 ]]
        grep -q "Skipping generator, not an EFI boot." /tmp/bless-boot-generator.log

        mkdir -p /sys/firmware/efi/efivars
        touch /sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f

        SYSTEMD_IN_INITRD=0 run_and_list "$1" "$2" |& tee /tmp/bless-boot-generator.log
        test -L "$2/early/basic.target.wants/systemd-bless-boot.service"

        rm -f /sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
        SYSTEMD_IN_INITRD=0 run_and_list "$1" "$2" |& tee /tmp/bless-boot-generator.log
        [[ "$(find "$2" ! -type d | wc -l)" -eq 0 ]]
        grep -q "Skipping generator, not booted with boot counting in effect." /tmp/bless-boot-generator.log
    ' _ "$GENERATOR_BIN" "$OUT_DIR"
fi
