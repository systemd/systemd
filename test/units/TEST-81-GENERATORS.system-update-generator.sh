#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2235
set -eux
set -o pipefail

# shellcheck source=test/units/generator-utils.sh
. "$(dirname "$0")/generator-utils.sh"

GENERATOR_BIN="/usr/lib/systemd/system-generators/systemd-system-update-generator"
OUT_DIR="$(mktemp -d /tmp/system-update-generator-generator.XXX)"

at_exit() {
    rm -frv "${OUT_DIR:?}" /system-update /etc/system-update /run/systemd/system-update.state
}

trap at_exit EXIT

test -x "${GENERATOR_BIN:?}"

rm -f /system-update /etc/system-update /run/systemd/system-update.state

: "system-update-generator: no /system-update flag"
run_and_list "$GENERATOR_BIN" "$OUT_DIR"
[[ "$(find "$OUT_DIR" ! -type d | wc -l)" -eq 0 ]]

: "system-update-generator: with /system-update flag"
touch /system-update
run_and_list "$GENERATOR_BIN" "$OUT_DIR"
link_endswith "$OUT_DIR/early/default.target" "/lib/systemd/system/system-update.target"

: "system-update-generator: kernel cmdline warnings"
# We should warn if the default target is overridden on the kernel cmdline
# by a runlevel or systemd.unit=, but still generate the symlink
SYSTEMD_PROC_CMDLINE="systemd.unit=foo.bar 3" run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/system-update-generator.log
link_endswith "$OUT_DIR/early/default.target" "/lib/systemd/system/system-update.target"
grep -qE "Offline system update overridden .* systemd.unit=" /tmp/system-update-generator.log
grep -qE "Offline system update overridden .* runlevel" /tmp/system-update-generator.log

# A regular trigger file records the action to execute after the update
DROP_IN="$OUT_DIR/early/system-update-cleanup.service.d/50-action.conf"

: "system-update-generator: new-style trigger file"
rm -f /system-update
cat >/etc/system-update <<EOT
PROVIDER=/var/lib/foo/update
ACTION=poweroff
EOT
run_and_list "$GENERATOR_BIN" "$OUT_DIR"
link_endswith "$OUT_DIR/early/default.target" "/lib/systemd/system/system-update.target"
cat "$DROP_IN"
grep -q "^SuccessAction=poweroff$" "$DROP_IN"
grep -q "^FailureAction=poweroff$" "$DROP_IN"

: "system-update-generator: new-style trigger file with invalid action"
cat >/etc/system-update <<EOT
PROVIDER=/var/lib/foo/update
ACTION=exit
EOT
run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/system-update-generator.log
link_endswith "$OUT_DIR/early/default.target" "/lib/systemd/system/system-update.target"
[[ ! -e "$DROP_IN" ]]
grep -q "Failed to read offline update trigger or state file" /tmp/system-update-generator.log

: "system-update-generator: an invalid trigger file is not overridden by the runtime state file"
cat >/run/systemd/system-update.state <<EOT
PROVIDER=/var/lib/foo/update
ACTION=soft-reboot
EOT
run_and_list "$GENERATOR_BIN" "$OUT_DIR"
[[ ! -e "$DROP_IN" ]]
rm -f /etc/system-update

: "system-update-generator: runtime state file only (daemon-reload during the update)"
run_and_list "$GENERATOR_BIN" "$OUT_DIR"
[[ ! -e "$OUT_DIR/early/default.target" ]]
grep -q "^SuccessAction=soft-reboot$" "$DROP_IN"
grep -q "^FailureAction=soft-reboot$" "$DROP_IN"

: "system-update-generator: trigger file takes precedence over the runtime state file"
cat >/etc/system-update <<EOT
PROVIDER=/var/lib/foo/update
ACTION=halt
EOT
run_and_list "$GENERATOR_BIN" "$OUT_DIR"
link_endswith "$OUT_DIR/early/default.target" "/lib/systemd/system/system-update.target"
grep -q "^SuccessAction=halt$" "$DROP_IN"
rm -f /etc/system-update

: "system-update-generator: old-style symlink is neither interpreted nor overridden by the state file"
ln -s /var/lib/system-update /etc/system-update
run_and_list "$GENERATOR_BIN" "$OUT_DIR" |& tee /tmp/system-update-generator.log
link_endswith "$OUT_DIR/early/default.target" "/lib/systemd/system/system-update.target"
[[ ! -e "$DROP_IN" ]]
(! grep -q "Failed to read offline update" /tmp/system-update-generator.log)
rm -f /etc/system-update /run/systemd/system-update.state
