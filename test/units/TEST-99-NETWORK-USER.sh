#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

TESTUSER_UID=$(id -u testuser)
TESTUSER_USER_SVC="user@${TESTUSER_UID}.service"

systemctl start "$TESTUSER_USER_SVC"

assert_eq "$(run0 -u testuser systemctl --user is-enabled systemd-networkd-wait-online.service)" enabled

mkdir -p /run/systemd/user
cat >/run/systemd/user/TEST-99-NETWORK-USER.service <<EOF
[Unit]
Description=TEST-99-NETWORK-USER
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
EOF

run0 -u testuser systemctl --user daemon-reload
run0 -u testuser systemctl --user start TEST-99-NETWORK-USER.service
assert_eq "$(run0 -u testuser systemctl --user show -P ActiveState --value TEST-99-NETWORK-USER.service)" active
assert_eq "$(run0 -u testuser systemctl --user show -P ActiveState --value network-online.target)" active

run0 -u testuser systemctl --user stop TEST-99-NETWORK-USER.service
rm -f /run/systemd/user/TEST-99-NETWORK-USER.service

touch /testok
