#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -ex
set -o pipefail

# shellcheck disable=SC2329
at_exit() {
    set +e

    [[ -n "${LOOP:-}" ]] && losetup -d "$LOOP"
    [[ -n "${IMAGE:-}" ]] && rm -f "$IMAGE"
    rm -f /run/udev/rules.d/50-testsuite.rules
    udevadm control --reload
}

trap at_exit EXIT

mkdir -p /run/udev/rules.d/

test ! -f /run/udev/tags/added/c1:3
test ! -f /run/udev/tags/changed/c1:3
udevadm info /dev/null | grep -E 'E: (TAGS|CURRENT_TAGS)=.*:(added|changed):' && exit 1

cat >/run/udev/rules.d/50-testsuite.rules <<EOF
SUBSYSTEM=="mem", KERNEL=="null", OPTIONS="log_level=debug"
ACTION=="add", SUBSYSTEM=="mem", KERNEL=="null", TAG+="added"
ACTION=="change", SUBSYSTEM=="mem", KERNEL=="null", TAG+="changed"
EOF

udevadm control --reload
SYSTEMD_LOG_LEVEL=debug udevadm trigger --verbose --settle --action add /dev/null

test -f /run/udev/tags/added/c1:3
test ! -f /run/udev/tags/changed/c1:3
udevadm info /dev/null | grep 'E: TAGS=.*:added:.*' >/dev/null
udevadm info /dev/null | grep 'E: CURRENT_TAGS=.*:added:.*' >/dev/null
udevadm info /dev/null | grep 'E: TAGS=.*:changed:.*' >/dev/null && { echo 'unexpected TAGS='; exit 1; }
udevadm info /dev/null | grep 'E: CURRENT_TAGS=.*:changed:.*' >/dev/null && { echo 'unexpected CURRENT_TAGS='; exit 1; }

SYSTEMD_LOG_LEVEL=debug udevadm trigger --verbose --settle --action change /dev/null

test -f /run/udev/tags/added/c1:3
test -f /run/udev/tags/changed/c1:3
udevadm info /dev/null | grep 'E: TAGS=.*:added:.*' >/dev/null
udevadm info /dev/null | grep 'E: CURRENT_TAGS=.*:added:.*' >/dev/null && { echo 'unexpected CURRENT_TAGS='; exit 1; }
udevadm info /dev/null | grep 'E: TAGS=.*:changed:.*' >/dev/null
udevadm info /dev/null | grep 'E: CURRENT_TAGS=.*:changed:.*' >/dev/null

SYSTEMD_LOG_LEVEL=debug udevadm trigger --verbose --settle --action add /dev/null

test -f /run/udev/tags/added/c1:3
test -f /run/udev/tags/changed/c1:3
udevadm info /dev/null | grep 'E: TAGS=.*:added:.*' >/dev/null
udevadm info /dev/null | grep 'E: CURRENT_TAGS=.*:added:.*' >/dev/null
udevadm info /dev/null | grep 'E: TAGS=.*:changed:.*' >/dev/null
udevadm info /dev/null | grep 'E: CURRENT_TAGS=.*:changed:.*' >/dev/null && { echo 'unexpected CURRENT_TAGS='; exit 1; }

# A tag stays with a device until the device is removed. So TAGS== for a child device must match a tag of its
# parent device, even if the last event of the parent device did not set the tag again.
# See https://github.com/systemd/systemd/issues/45597
IMAGE="$(mktemp /tmp/test-udev-tag-XXXXXX.img)"
truncate -s 2M "$IMAGE"
echo ',,L' | sfdisk -q "$IMAGE"
LOOP="$(losetup -P --show -f "$IMAGE")"
udevadm wait --timeout=30 --settle "${LOOP}p1"

cat >/run/udev/rules.d/50-testsuite.rules <<EOF
ACTION=="add", KERNEL=="${LOOP#/dev/}", TAG+="parent"
ACTION=="add", KERNEL=="${LOOP#/dev/}p1", TAGS=="parent", ENV{PARENT_TAG}="matched"
# For the device itself, a removed tag must not match.
ACTION=="add", KERNEL=="${LOOP#/dev/}p1", TAG+="self"
ACTION=="add", KERNEL=="${LOOP#/dev/}p1", TAG-="self"
ACTION=="add", KERNEL=="${LOOP#/dev/}p1", TAGS=="self", ENV{SELF_TAG}="matched"
EOF
udevadm control --reload

for action in add change; do
    udevadm trigger --settle --action "$action" "$LOOP"
    udevadm info "$LOOP" | grep 'E: TAGS=.*:parent:.*' >/dev/null
    if [[ "$action" == change ]]; then
        udevadm info "$LOOP" | grep 'E: CURRENT_TAGS=.*:parent:.*' >/dev/null && { echo 'unexpected CURRENT_TAGS='; exit 1; }
    fi
    udevadm trigger --settle --action add "${LOOP}p1"
    udevadm info "${LOOP}p1" | grep 'E: PARENT_TAG=matched' >/dev/null
    udevadm info "${LOOP}p1" | grep 'E: SELF_TAG=' >/dev/null && { echo 'unexpected SELF_TAG='; exit 1; }
done

exit 0
