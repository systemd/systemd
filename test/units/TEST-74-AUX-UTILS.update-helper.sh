#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

HELPER=/usr/lib/systemd/systemd-update-helper
PRIVATE=/run/user/4711/systemd/private

# openSUSE installs its own script with different command line arguments.
if os_release_id_like suse; then
    echo "systemd-update-helper is a downstream script, skipping test."
    exit 77
fi

at_exit() {
    set +e

    systemctl thaw user@4711.service
    if [[ -e "$PRIVATE.real" ]]; then
        rm -f "$PRIVATE"
        mv "$PRIVATE.real" "$PRIVATE"
    fi

    rm -f /run/systemd/user/dbus-broker.service.d/block-restart.conf
    rm -f /run/systemd/user/dbus.socket.d/99-allow-manual-restart.conf
    run0 -u testuser systemctl --user daemon-reload

    systemctl stop update-helper-test.service 'update-helper-test@*.service' update-helper-victim.service \
                   update-helper-bridge.socket 'update-helper-bridge@*.service'
    loginctl disable-linger testuser
    rm -rf /run/systemd/system/update-helper-bridge.socket.d
    rm -f /usr/lib/systemd/system/update-helper-test.service \
          /usr/lib/systemd/system/update-helper-test@.service \
          /usr/lib/systemd/system/multi-user.target.wants/update-helper-test@vendor.service \
          /run/systemd/system/update-helper-victim.service \
          /run/systemd/system/update-helper-bridge.socket \
          /run/systemd/system/update-helper-bridge@.service \
          /etc/systemd/system-preset/00-update-helper-test.preset \
          /usr/lib/systemd/user/update-helper-test.service \
          /etc/systemd/user-preset/00-update-helper-test.preset \
          /etc/systemd/user/default.target.wants/update-helper-test.service \
          /home/testuser/.config/systemd/user/default.target.wants/update-helper-test.service
    systemctl daemon-reload
}

trap at_exit EXIT

user_systemctl() {
    systemctl --user --machine=testuser@ "$@"
}

: "The help output lists every command once"
[[ "$("$HELPER" --help | grep -c '^ *install-units')" -eq 1 ]]

: "Commands with a fixed scope refuse a scope option"
(! "$HELPER" --global install-system-units update-helper-test.service)
(! "$HELPER" --system remove-user-units update-helper-test.service)

: "System units"
cat >/usr/lib/systemd/system/update-helper-test.service <<EOF
[Service]
ExecStart=sleep infinity

[Install]
WantedBy=multi-user.target
EOF
cat >/usr/lib/systemd/system/update-helper-test@.service <<EOF
[Service]
ExecStart=sleep infinity

[Install]
WantedBy=multi-user.target
EOF
mkdir -p /etc/systemd/system-preset
echo "enable update-helper-test.service" >/etc/systemd/system-preset/00-update-helper-test.preset
systemctl daemon-reload

"$HELPER" --dry-run install-system-units update-helper-test.service
[[ "$(systemctl is-enabled update-helper-test.service)" == disabled ]]
"$HELPER" install-system-units update-helper-test.service
[[ "$(systemctl is-enabled update-helper-test.service)" == enabled ]]
# The package also enables an instance with a vendor symlink below /usr/.
mkdir -p /usr/lib/systemd/system/multi-user.target.wants
ln -s ../update-helper-test@.service /usr/lib/systemd/system/multi-user.target.wants/update-helper-test@vendor.service

systemctl start update-helper-test.service update-helper-test@a.service update-helper-test@b.service
id="$(systemctl show -P InvocationID update-helper-test.service)"
id_a="$(systemctl show -P InvocationID update-helper-test@a.service)"
id_b="$(systemctl show -P InvocationID update-helper-test@b.service)"

"$HELPER" mark-restart-system-units update-helper-test.service update-helper-test@.service
[[ "$(systemctl show -P Markers update-helper-test.service)" == needs-restart ]]
[[ "$(systemctl show -P Markers update-helper-test@a.service)" == needs-restart ]]
[[ "$(systemctl show -P Markers update-helper-test@b.service)" == needs-restart ]]
"$HELPER" system-restart
[[ "$(systemctl show -P InvocationID update-helper-test.service)" != "$id" ]]
[[ "$(systemctl show -P InvocationID update-helper-test@a.service)" != "$id_a" ]]
[[ "$(systemctl show -P InvocationID update-helper-test@b.service)" != "$id_b" ]]

"$HELPER" --dry-run remove-system-units update-helper-test.service update-helper-test@.service
[[ "$(systemctl is-enabled update-helper-test.service)" == enabled ]]
systemctl is-active update-helper-test.service update-helper-test@a.service update-helper-test@b.service

printf '%s\n' /usr/lib/systemd/system/update-helper-test.service /usr/lib/systemd/system/update-helper-test@.service /etc/passwd |
    "$HELPER" --stdin remove-units
[[ "$(systemctl is-enabled update-helper-test.service)" == disabled ]]
# Removing the units must leave no mask in /etc/, for the symlink in /etc/ and for the vendor symlink
# below /usr/.
test ! -L /etc/systemd/system/multi-user.target.wants/update-helper-test.service
test ! -L /etc/systemd/system/multi-user.target.wants/update-helper-test@vendor.service
(! systemctl is-active update-helper-test.service)
(! systemctl is-active update-helper-test@a.service)
(! systemctl is-active update-helper-test@b.service)

: "User units"
cat >/usr/lib/systemd/user/update-helper-test.service <<EOF
[Service]
ExecStart=sleep infinity

[Install]
WantedBy=default.target
EOF
mkdir -p /etc/systemd/user-preset
echo "enable update-helper-test.service" >/etc/systemd/user-preset/00-update-helper-test.preset

loginctl enable-linger testuser
timeout 30 bash -c 'until systemctl is-active user@4711.service; do sleep .5; done'

"$HELPER" user-reload

"$HELPER" install-user-units update-helper-test.service
test -L /etc/systemd/user/default.target.wants/update-helper-test.service

user_systemctl start update-helper-test.service
id="$(user_systemctl show -P InvocationID update-helper-test.service)"
"$HELPER" mark-restart-user-units update-helper-test.service
[[ "$(user_systemctl show -P Markers update-helper-test.service)" == needs-restart ]]
"$HELPER" user-restart
[[ "$(user_systemctl show -P InvocationID update-helper-test.service)" != "$id" ]]

# Removing user units also disables them in the configuration of each user.
run0 -u testuser systemctl --user enable update-helper-test.service
test -L /home/testuser/.config/systemd/user/default.target.wants/update-helper-test.service
"$HELPER" remove-user-units update-helper-test.service
test ! -e /etc/systemd/user/default.target.wants/update-helper-test.service
test ! -L /home/testuser/.config/systemd/user/default.target.wants/update-helper-test.service
(! user_systemctl is-active update-helper-test.service)

: "A symlink in place of the private socket of a user manager is refused"
cat >/run/systemd/system/update-helper-victim.service <<EOF
[Service]
ExecStart=sleep infinity
EOF
systemctl daemon-reload
systemctl start update-helper-victim.service
mv "$PRIVATE" "$PRIVATE.real"
ln -s /run/systemd/private "$PRIVATE"
"$HELPER" remove-user-units update-helper-victim.service
systemctl is-active update-helper-victim.service
rm "$PRIVATE"

# update-helper-bridge.socket forwards each connection to the private socket of the system manager. If the
# helper sends method calls over such a connection, the system manager stops update-helper-victim.service.
cat >/run/systemd/system/update-helper-bridge.socket <<EOF
[Socket]
ListenStream=$PRIVATE
Accept=yes
EOF
cat >/run/systemd/system/update-helper-bridge@.service <<EOF
[Service]
ExecStart=systemd-stdio-bridge --bus-path=unix:path=/run/systemd/private
EOF
systemctl daemon-reload

: "A socket that the user does not own in place of the private socket of a user manager is refused"
systemctl start update-helper-bridge.socket
[[ "$(stat -c %U "$PRIVATE")" == root ]]
# chase() with CHASE_SAFE fails with ENOLINK on the step from the directory of testuser to a socket of root.
# The helper therefore never connects, and NAccepted stays 0.
"$HELPER" remove-user-units update-helper-victim.service 2>&1 | grep "Link has been severed" >/dev/null
systemctl is-active update-helper-victim.service
[[ "$(systemctl show -P NAccepted update-helper-bridge.socket)" -eq 0 ]]
systemctl stop update-helper-bridge.socket
rm "$PRIVATE"

: "A socket that PID 1 listens on in place of the private socket of a user manager is refused"
mkdir -p /run/systemd/system/update-helper-bridge.socket.d
cat >/run/systemd/system/update-helper-bridge.socket.d/user.conf <<EOF
[Socket]
SocketUser=testuser
EOF
systemctl daemon-reload
systemctl start update-helper-bridge.socket
[[ "$(stat -c %U "$PRIVATE")" == testuser ]]
"$HELPER" remove-user-units update-helper-victim.service
# shellcheck disable=SC2016
timeout 30 bash -c 'until [[ "$(systemctl show -P NAccepted update-helper-bridge.socket)" -ge 1 ]]; do sleep .5; done'
systemctl is-active update-helper-victim.service
systemctl stop update-helper-bridge.socket
rm "$PRIVATE"
mv "$PRIVATE.real" "$PRIVATE"

: "The helper does not need the D-Bus broker of the user"
# user_systemctl() needs the D-Bus broker of the user. systemctl --user connects to the private socket of
# the user manager directly.
user_systemctl_private() {
    run0 -u testuser systemctl --user "$@"
}

# openSUSE may install a block-restart.conf drop-in file,
# which prevents dbus.service from being manually stopped.
mkdir -p /run/systemd/user/dbus-broker.service.d/
ln -sf /dev/null /run/systemd/user/dbus-broker.service.d/block-restart.conf

# Also allow to restart dbus.socket, which is prohibited on openSUSE.
mkdir -p /run/systemd/user/dbus.socket.d/
cat >/run/systemd/user/dbus.socket.d/99-allow-manual-restart.conf <<EOF
[Unit]
RefuseManualStart=false
RefuseManualStop=false
EOF

user_systemctl_private daemon-reload

user_systemctl start update-helper-test.service
id="$(user_systemctl show -P InvocationID update-helper-test.service)"
user_systemctl_private stop dbus.socket dbus.service
"$HELPER" mark-restart-user-units update-helper-test.service
[[ "$(user_systemctl_private show -P Markers update-helper-test.service)" == needs-restart ]]
"$HELPER" user-restart
[[ "$(user_systemctl_private show -P InvocationID update-helper-test.service)" != "$id" ]]
user_systemctl_private start dbus.socket

: "A frozen user manager does not block the helper"
user_systemctl start update-helper-test.service
systemctl freeze user@4711.service
timeout 60 "$HELPER" mark-restart-user-units update-helper-test.service
timeout 60 "$HELPER" user-restart
timeout 60 "$HELPER" remove-user-units update-helper-test.service
systemctl thaw user@4711.service
