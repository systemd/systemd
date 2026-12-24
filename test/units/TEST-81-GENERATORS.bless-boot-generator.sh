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

test -x "${GENERATOR_BIN:?}"

: "bless-boot-generator: skipped in initrd"
SYSTEMD_IN_INITRD=1 SYSTEMD_LOG_LEVEL=debug run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
[[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]
grep -q "Skipping generator, running in the initrd." /tmp/bless-boot-generator.log

if systemd-detect-virt --quiet --container; then
    : "bless-boot-generator: skipped in container"
    SYSTEMD_IN_INITRD=0 SYSTEMD_LOG_LEVEL=debug run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
    [[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]
    grep -q "Skipping generator, running in a container." /tmp/bless-boot-generator.log
elif [[ ! -d /sys/firmware/efi/efivars ]]; then
    : "bless-boot-generator: skipped when not an EFI boot"
    SYSTEMD_IN_INITRD=0 SYSTEMD_LOG_LEVEL=debug run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
    [[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]
    grep -q "Skipping generator, not an EFI boot." /tmp/bless-boot-generator.log
fi

: "bless-boot-generator: default invocation"
SYSTEMD_IN_INITRD=0 container="" SYSTEMD_LOG_LEVEL=debug run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/bless-boot-generator.log
