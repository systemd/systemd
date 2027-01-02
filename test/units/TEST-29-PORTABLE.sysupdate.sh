#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# -*- mode: shell-script; indent-tabs-mode: nil; sh-basic-offset: 4; -*-
# ex: ts=8 sw=4 sts=4 et filetype=sh
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# systemd-sysupdate calls io.systemd.SysUpdate.Notify.OnCompletedUpdate() on the sockets in
# /run/systemd/sysupdate/notify/ after an update. The test sends the same call with varlinkctl and checks
# that systemd-portabled reattaches the images that have a new version.

IMAGES=/tmp/portable-sysupdate
NOTIFY=/run/systemd/sysupdate/notify/io.systemd.Portable
ATTACHED=/run/systemd/system.attached

at_exit() {
    set +e
    portablectl detach --now --runtime "$IMAGES/minimal_1.raw" minimal-app0
    portablectl detach --now --runtime --extension "$IMAGES/app0_2.raw" "$IMAGES/minimal_1.raw" app0
    portablectl detach --now --runtime "$IMAGES/template_1" minimal-app0
    if [[ "$SOCKET_WAS_ACTIVE" != yes ]]; then
        systemctl stop systemd-sysupdate-notify-portable.socket systemd-portabled.service
    fi
    rm -rf "$IMAGES"
}
trap at_exit EXIT

notify() {
    local resources="" path

    for path in "$@"; do
        resources+="${resources:+,}{\"transfer\":\"test\",\"path\":\"$path\"}"
    done

    varlinkctl call "$NOTIFY" io.systemd.SysUpdate.Notify.OnCompletedUpdate \
               "{\"component\":\"test\",\"version\":\"1\",\"resources\":[$resources]}"
}

attached_units() {
    find "$ATTACHED" -maxdepth 1 -name '*.service' -printf '%f\n' | sort
}

SOCKET_WAS_ACTIVE=no
if systemctl is-active --quiet systemd-sysupdate-notify-portable.socket; then
    SOCKET_WAS_ACTIVE=yes
fi

mkdir -p "$IMAGES"
cp /usr/share/minimal_0.raw "$IMAGES/minimal_0.raw"

# The socket unit passes its socket to systemd-portabled when the service is started, and cannot be started
# while the service is running.
if [[ "$SOCKET_WAS_ACTIVE" != yes ]]; then
    systemctl stop systemd-portabled.service
    systemctl start systemd-sysupdate-notify-portable.socket
fi

# The attach uses a profile that is not the default and a match that does not select all units of the image,
# so that the test notices if the reattach uses other parameters.
portablectl attach --now --runtime --profile=trusted "$IMAGES/minimal_0.raw" minimal-app0
systemctl is-active minimal-app0.service
systemctl is-active minimal-app0-foo.service
[[ "$(attached_units)" == $'minimal-app0-foo.service\nminimal-app0.service' ]]
profile_before="$(readlink "$ATTACHED/minimal-app0.service.d/10-profile.conf")"
[[ "$profile_before" == */trusted/service.conf ]]

# A notification without resources, and a notification for unrelated files, leave the service alone.
invocation_before="$(systemctl show -P InvocationID minimal-app0.service)"
varlinkctl call "$NOTIFY" io.systemd.SysUpdate.Notify.OnCompletedUpdate '{}'
notify /usr/lib/does-not-exist_2.raw "$IMAGES/unrelated_1.raw"
[[ "$(systemctl show -P InvocationID minimal-app0.service)" == "$invocation_before" ]]
grep -F "RootImage=$IMAGES/minimal_0.raw" "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null

# portabled records the parameters of the attach operation in the drop-in.
grep -F '"matches":["minimal-app0"]' "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
grep -F '"profile":"trusted"' "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null

# A new version of the image is reattached. minimal_1.raw contains minimal-app0-bar.service in place of
# minimal-app0-foo.service, and the prefix "minimal-app0" selects minimal-app0-bar.service too. The files
# that accompany an image are listed before the image, and are not taken for the new version. The
# running service that exists in both versions is restarted, the removed service is stopped, and the added
# service is not started.
cp /usr/share/minimal_1.raw "$IMAGES/minimal_1.raw"
cp /usr/share/minimal_1.verity "$IMAGES/minimal_1.verity"
cp /usr/share/minimal_1.roothash "$IMAGES/minimal_1.roothash"
notify /usr/lib/does-not-exist_2.raw "$IMAGES/minimal_1.verity" "$IMAGES/minimal_1.roothash" "$IMAGES/minimal_1.raw"

grep -F "RootImage=$IMAGES/minimal_1.raw" "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
grep -F "RootImage=$IMAGES/minimal_1.raw" "$ATTACHED/minimal-app0-bar.service.d/20-portable.conf" >/dev/null
systemctl is-active minimal-app0.service
[[ "$(systemctl show -P InvocationID minimal-app0.service)" != "$invocation_before" ]]
(! systemctl is-active minimal-app0-foo.service)
(! systemctl is-active minimal-app0-bar.service)
[[ "$(attached_units)" == $'minimal-app0-bar.service\nminimal-app0.service' ]]
[[ "$(readlink "$ATTACHED/minimal-app0.service.d/10-profile.conf")" == "$profile_before" ]]
[[ "$(portablectl is-attached minimal_1)" == "running-runtime" ]]

# An image that was replaced in place has the same path as before, and is reattached too. A service that is
# not running is still not started.
invocation_before="$(systemctl show -P InvocationID minimal-app0.service)"
notify "$IMAGES/minimal_1.raw"
systemctl is-active minimal-app0.service
[[ "$(systemctl show -P InvocationID minimal-app0.service)" != "$invocation_before" ]]
(! systemctl is-active minimal-app0-bar.service)
[[ "$(attached_units)" == $'minimal-app0-bar.service\nminimal-app0.service' ]]

portablectl detach --now --runtime "$IMAGES/minimal_1.raw" minimal-app0
[[ -z "$(attached_units)" ]]

# An image that was attached without recorded parameters is not reattached, and the call fails.
portablectl attach --now --runtime --profile=trusted "$IMAGES/minimal_0.raw" minimal-app0
sed -i -e '2d' "$ATTACHED"/minimal-app0*.service.d/20-portable.conf
(! notify "$IMAGES/minimal_1.raw")
grep -F "RootImage=$IMAGES/minimal_0.raw" "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
portablectl detach --now --runtime "$IMAGES/minimal_0.raw" minimal-app0
[[ -z "$(attached_units)" ]]

# An image whose units were attached with different parameters is not reattached, and the call fails.
portablectl attach --now --runtime --profile=trusted "$IMAGES/minimal_0.raw" minimal-app0
sed -i -e '2s/"profile":"trusted"/"profile":"default"/' "$ATTACHED/minimal-app0-foo.service.d/20-portable.conf"
grep -F '"profile":"default"' "$ATTACHED/minimal-app0-foo.service.d/20-portable.conf" >/dev/null
(! notify "$IMAGES/minimal_1.raw")
grep -F "RootImage=$IMAGES/minimal_0.raw" "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
portablectl detach --now --runtime "$IMAGES/minimal_0.raw" minimal-app0
[[ -z "$(attached_units)" ]]

# The copy mode and --pin-protection= are kept. With --copy=copy the profile drop-in is a copy.
portablectl attach --now --runtime --copy=copy --pin-protection=no --profile=trusted "$IMAGES/minimal_0.raw" minimal-app0
test ! -L "$ATTACHED/minimal-app0.service.d/10-profile.conf"
grep -F '"copyMode":"copy"' "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
notify "$IMAGES/minimal_1.raw"
grep -F "minimal_1.raw" "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
grep -F '"copyMode":"copy"' "$ATTACHED/minimal-app0.service.d/20-portable.conf" >/dev/null
test ! -L "$ATTACHED/minimal-app0.service.d/10-profile.conf"
cmp "$ATTACHED/minimal-app0.service.d/10-profile.conf" /usr/lib/systemd/portable/profile/trusted/service.conf
systemctl is-active minimal-app0.service
portablectl detach --now --runtime "$IMAGES/minimal_1.raw" minimal-app0
[[ -z "$(attached_units)" ]]

# A new version of an extension image is reattached with the base image it was attached with.
cp /tmp/app0.raw "$IMAGES/app0_1.raw"
portablectl attach --now --runtime --profile=trusted --extension "$IMAGES/app0_1.raw" "$IMAGES/minimal_1.raw" app0
systemctl is-active app0.service
invocation_before="$(systemctl show -P InvocationID app0.service)"

cp /tmp/app0.raw "$IMAGES/app0_2.raw"
notify "$IMAGES/app0_2.raw"

grep -F "RootImage=$IMAGES/minimal_1.raw" "$ATTACHED/app0.service.d/20-portable.conf" >/dev/null
grep -F "ExtensionImages=$IMAGES/app0_2.raw" "$ATTACHED/app0.service.d/20-portable.conf" >/dev/null
(! grep -F "app0_1.raw" "$ATTACHED/app0.service.d/20-portable.conf" >/dev/null)
systemctl is-active app0.service
[[ "$(systemctl show -P InvocationID app0.service)" != "$invocation_before" ]]
[[ "$(readlink "$ATTACHED/app0.service.d/10-profile.conf")" == */trusted/service.conf ]]

portablectl detach --now --runtime --extension "$IMAGES/app0_2.raw" "$IMAGES/minimal_1.raw" app0
[[ -z "$(attached_units)" ]]

# A new version of a directory image is reattached. A template unit cannot be restarted, but its running
# instances are. systemd-portabled restarts at most 16 units at the same time, hence more instances than
# that are started.
unsquashfs -force -no-xattrs -d "$IMAGES/template_0" /usr/share/minimal_0.raw
cp "$IMAGES/template_0/usr/lib/systemd/system/minimal-app0.service" "$IMAGES/template_0/usr/lib/systemd/system/minimal-app0@.service"
cp -a "$IMAGES/template_0" "$IMAGES/template_1"
portablectl attach --now --runtime --profile=trusted "$IMAGES/template_0" minimal-app0
declare -A invocation_before=()
for i in {1..20}; do
    systemctl start "minimal-app0@instance$i.service"
    invocation_before[$i]="$(systemctl show -P InvocationID "minimal-app0@instance$i.service")"
done

notify "$IMAGES/template_1"

grep -F "RootDirectory=$IMAGES/template_1" "$ATTACHED/minimal-app0@.service.d/20-portable.conf" >/dev/null
for i in {1..20}; do
    systemctl is-active "minimal-app0@instance$i.service"
    [[ "$(systemctl show -P InvocationID "minimal-app0@instance$i.service")" != "${invocation_before[$i]}" ]]
done

portablectl detach --now --runtime "$IMAGES/template_1" minimal-app0
for i in {1..20}; do
    (! systemctl is-active "minimal-app0@instance$i.service")
done
[[ -z "$(attached_units)" ]]
