#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# -*- mode: shell-script; indent-tabs-mode: nil; sh-basic-offset: 4; -*-
# ex: ts=8 sw=4 sts=4 et filetype=sh
# shellcheck disable=SC2233,SC2235
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Arrays cannot be exported, so redefine in each test script
ARGS=()
if [[ -v ASAN_OPTIONS || -v UBSAN_OPTIONS ]]; then
    # If we're running under sanitizers, we need to use a less restrictive
    # profile, otherwise LSan syscall would get blocked by seccomp
    ARGS+=(--profile=trusted)
fi

unsquashfs -force -no-xattrs -d /tmp/minimal_0 /usr/share/minimal_0.raw
unsquashfs -force -no-xattrs -d /tmp/minimal_1 /usr/share/minimal_1.raw

rm -rf /tmp/mismatched-name
cp -a /tmp/minimal_0 /tmp/mismatched-name
portablectl inspect /tmp/mismatched-name | grep -F "minimal-app0.service" >/dev/null

rm -rf /tmp/remove-relative
cp -a /tmp/minimal_0 /tmp/remove-relative
(cd /tmp && portablectl remove ./remove-relative)
test ! -e /tmp/remove-relative

rm -rf /tmp/symlink-unit
cp -a /tmp/minimal_0 /tmp/symlink-unit
printf '[Service]\nExecStart=/bin/true\n' >/tmp/portable-host-unit
rm -f /tmp/symlink-unit/usr/lib/systemd/system/minimal-app0.service
ln -s /tmp/portable-host-unit /tmp/symlink-unit/usr/lib/systemd/system/minimal-app0.service
(! portablectl inspect --cat /tmp/symlink-unit minimal-app0.service)
rm -f /tmp/portable-host-unit

# Refusing to start one unit must not prevent the other units from being started.
rm -rf /tmp/refuse-manual-start
cp -a /tmp/minimal_0 /tmp/refuse-manual-start
cat >/tmp/refuse-manual-start/usr/lib/systemd/system/minimal-app0-refuse.service <<EOF
[Unit]
RefuseManualStart=yes

[Service]
ExecStart=sleep 120
EOF

for verb in attach reattach; do
    portablectl "${ARGS[@]}" "$verb" --copy=symlink --now --runtime /tmp/refuse-manual-start minimal-app0
    systemctl is-active minimal-app0.service
    systemctl is-active minimal-app0-foo.service
    assert_eq "$(systemctl show --property=ActiveState --value minimal-app0-refuse.service)" inactive
    systemctl stop minimal-app0.service minimal-app0-foo.service
done

portablectl detach --now --runtime /tmp/refuse-manual-start minimal-app0
rm -rf /tmp/refuse-manual-start

# A template unit cannot be restarted or stopped, but its running instances can.
cp -a /tmp/minimal_0 /tmp/template
cp /tmp/template/usr/lib/systemd/system/minimal-app0.service /tmp/template/usr/lib/systemd/system/minimal-app0@.service
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/template minimal-app0
systemctl start minimal-app0@instance.service
invocation_before="$(systemctl show -P InvocationID minimal-app0@instance.service)"
portablectl "${ARGS[@]}" reattach --copy=symlink --now --runtime /tmp/template minimal-app0
systemctl is-active minimal-app0@instance.service
[[ "$(systemctl show -P InvocationID minimal-app0@instance.service)" != "$invocation_before" ]]
portablectl detach --now --runtime /tmp/template minimal-app0
(! systemctl is-active minimal-app0@instance.service)
rm -rf /tmp/template

portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_0 minimal-app0

systemctl is-active minimal-app0.service
systemctl is-active minimal-app0-foo.service
systemctl is-active minimal-app0-bar.service && exit 1

portablectl "${ARGS[@]}" reattach --now --enable --runtime /tmp/minimal_1 minimal-app0

systemctl is-active minimal-app0.service
systemctl is-active minimal-app0-bar.service
systemctl is-active minimal-app0-foo.service && exit 1

portablectl list | grep -F "minimal_1" >/dev/null
busctl tree org.freedesktop.portable1 --no-pager | grep -F '/org/freedesktop/portable1/image/minimal_5f1' >/dev/null

portablectl detach --now --enable --runtime /tmp/minimal_1 minimal-app0

portablectl list | grep -F "No images." >/dev/null
busctl tree org.freedesktop.portable1 --no-pager | grep -F '/org/freedesktop/portable1/image/minimal_5f1' && exit 1 >/dev/null

# A unit that fails to load, here because it has no ExecStart=, must fail reattach, but must not prevent
# the other units from being restarted
rm -rf /tmp/minimal_badsetting
cp -a /tmp/minimal_0 /tmp/minimal_badsetting
printf '[Service]\nType=simple\n' >/tmp/minimal_badsetting/usr/lib/systemd/system/minimal-app0.service
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_0 minimal-app0
systemctl stop minimal-app0-foo.service
(! portablectl "${ARGS[@]}" reattach --now --runtime /tmp/minimal_badsetting minimal-app0) |& grep -F "Unit minimal-app0.service has a bad unit file setting." >/dev/null
systemctl is-active minimal-app0-foo.service
portablectl detach --now --runtime /tmp/minimal_badsetting minimal-app0
rm -rf /tmp/minimal_badsetting

# A template with WantedBy= and no DefaultInstance= can't be enabled. That's logged, but must not fail attach.
rm -rf /tmp/minimal_template
cp -a /tmp/minimal_0 /tmp/minimal_template
printf '[Service]\nExecStart=true\n[Install]\nWantedBy=multi-user.target\n' >/tmp/minimal_template/usr/lib/systemd/system/minimal-app0-template@.service
portablectl "${ARGS[@]}" attach --copy=symlink --enable --now --runtime /tmp/minimal_template minimal-app0 |& grep -F "Refusing to operate on template unit" >/dev/null
systemctl is-active minimal-app0.service
systemctl is-active minimal-app0-foo.service
portablectl detach --now --enable --runtime /tmp/minimal_template minimal-app0
rm -rf /tmp/minimal_template

# A unit that reattach removes and that is stopped already can't be stopped, but that's not a failure
rm -rf /tmp/minimal_nofoo
cp -a /tmp/minimal_0 /tmp/minimal_nofoo
rm /tmp/minimal_nofoo/usr/lib/systemd/system/minimal-app0-foo.service
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_0 minimal-app0
systemctl stop minimal-app0-foo.service
portablectl "${ARGS[@]}" reattach --now --runtime /tmp/minimal_nofoo minimal-app0
systemctl is-active minimal-app0.service
portablectl detach --now --runtime /tmp/minimal_nofoo minimal-app0
rm -rf /tmp/minimal_nofoo

# A failed stop job must fail detach, but the image must still be detached. Make the stop job time out, and
# detach with --force, as the unit is still running then.
rm -rf /tmp/minimal_slowstop
cp -a /tmp/minimal_0 /tmp/minimal_slowstop
printf '[Unit]\nJobTimeoutSec=1\n[Service]\nExecStart=sleep 120\nExecStop=sleep 3\n' >/tmp/minimal_slowstop/usr/lib/systemd/system/minimal-app0.service
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_slowstop minimal-app0
(! portablectl detach --force --now --runtime /tmp/minimal_slowstop minimal-app0) |& grep -F "Job for minimal-app0.service timed out." >/dev/null
portablectl list | grep -F "No images." >/dev/null
timeout 10 bash -c 'until systemctl show -P ActiveState minimal-app0.service | grep -Fx -e inactive -e failed >/dev/null; do sleep .5; done'
rm -rf /tmp/minimal_slowstop

# A failed --now job must fail attach and reattach, and be logged, but the other units must still be
# (re)started. Reattach replaces the attached image whose name matches up to the first "_", so
# minimal_failing replaces minimal_0.
rm -rf /tmp/minimal_failing
cp -a /tmp/minimal_0 /tmp/minimal_failing
printf '[Service]\nType=oneshot\nExecStart=false\n' >/tmp/minimal_failing/usr/lib/systemd/system/minimal-app0.service
(! portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_failing minimal-app0) |& grep -F "Job for minimal-app0.service failed" >/dev/null
systemctl is-active minimal-app0-foo.service
portablectl detach --now --runtime /tmp/minimal_failing minimal-app0
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_0 minimal-app0
systemctl stop minimal-app0-foo.service
(! portablectl "${ARGS[@]}" reattach --now --runtime /tmp/minimal_failing minimal-app0) |& grep -F "Job for minimal-app0.service failed" >/dev/null
systemctl is-active minimal-app0-foo.service
portablectl detach --now --runtime /tmp/minimal_failing minimal-app0
# Don't leave minimal-app0.service failed: with its file gone, only a full reload can load it again
systemctl reset-failed minimal-app0.service
rm -rf /tmp/minimal_failing

# A failed reload must fail attach, but the units must still be started. Make the reload fail by using up
# a reload rate limit, like TEST-59-RELOADING-RESTART does. NOTE: this waits up to 9 seconds, see below.
mkdir -p /run/systemd/system.conf.d/
printf '[Manager]\nReloadLimitIntervalSec=9\nReloadLimitBurst=1\n' >/run/systemd/system.conf.d/50-test-29-reload.conf
systemctl daemon-reload
timeout 15 bash -c 'while systemctl daemon-reload --no-block; do true; done'
(! portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/minimal_0 minimal-app0) |& grep -F "rejected due to rate limit" >/dev/null
systemctl is-active minimal-app0.service
systemctl is-active minimal-app0-foo.service
rm /run/systemd/system.conf.d/50-test-29-reload.conf
# The reload dropping the rate limit is rate limited too, so retry until the 9s window is over
timeout 15 bash -c 'until systemctl daemon-reload; do sleep 1; done'
portablectl detach --now --runtime /tmp/minimal_0 minimal-app0

mkdir /tmp/rootdir /tmp/app0 /tmp/app1 /tmp/overlay /tmp/os-release-fix /tmp/os-release-fix/etc
mount /tmp/app0.raw /tmp/app0
mount /tmp/app1.raw /tmp/app1
mount /usr/share/minimal_0.raw /tmp/rootdir

# Fix up os-release to drop the valid PORTABLE_SERVICES field (because we are
# bypassing the sysext logic in portabled here it will otherwise not see the
# extensions additional valid prefix)
grep -v "^PORTABLE_PREFIXES=" /tmp/rootdir/etc/os-release >/tmp/os-release-fix/etc/os-release

mount -t overlay overlay -o lowerdir=/tmp/os-release-fix:/tmp/app1:/tmp/rootdir /tmp/overlay

grep . /tmp/overlay/usr/lib/extension-release.d/*
grep . /tmp/overlay/etc/os-release

portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/overlay app1

systemctl is-active app1.service

portablectl detach --now --runtime overlay app1

# Ensure --force works also when symlinking
mkdir -p /run/systemd/system.attached/app1.service.d
cat <<EOF >/run/systemd/system.attached/app1.service
[Unit]
Description=App 1
EOF
cat <<EOF >/run/systemd/system.attached/app1.service.d/10-profile.conf
[Unit]
Description=App 1
EOF
cat <<EOF >/run/systemd/system.attached/app1.service.d/20-portable.conf
[Unit]
Description=App 1
EOF
systemctl daemon-reload

portablectl "${ARGS[@]}" attach --force --copy=symlink --now --runtime /tmp/overlay app1

systemctl is-active app1.service

portablectl detach --now --runtime overlay app1

umount /tmp/overlay

portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime --extension /tmp/app0 --extension /tmp/app1 /tmp/rootdir app0 app1

systemctl is-active app0.service
systemctl is-active app1.service

portablectl inspect --cat --extension app0 --extension app1 rootdir app0 app1 | grep -f /tmp/rootdir/usr/lib/os-release >/dev/null
portablectl inspect --cat --extension app0 --extension app1 rootdir app0 app1 | grep -f /tmp/app0/usr/lib/extension-release.d/extension-release.app0 >/dev/null
portablectl inspect --cat --extension app0 --extension app1 rootdir app0 app1 | grep -f /tmp/app1/usr/lib/extension-release.d/extension-release.app2 >/dev/null
portablectl inspect --cat --extension app0 --extension app1 rootdir app0 app1 | grep -f /tmp/app1/usr/lib/systemd/system/app1.service >/dev/null
portablectl inspect --cat --extension app0 --extension app1 rootdir app0 app1 | grep -f /tmp/app0/usr/lib/systemd/system/app0.service >/dev/null

grep -q -F "LogExtraFields=PORTABLE=app0" /run/systemd/system.attached/app0.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_ROOT=rootdir" /run/systemd/system.attached/app0.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION=app0" /run/systemd/system.attached/app0.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION_NAME_AND_VERSION=app" /run/systemd/system.attached/app0.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION=app1" /run/systemd/system.attached/app0.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION_NAME_AND_VERSION=app_1" /run/systemd/system.attached/app0.service.d/20-portable.conf

grep -q -F "LogExtraFields=PORTABLE=app1" /run/systemd/system.attached/app1.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_ROOT=rootdir" /run/systemd/system.attached/app1.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION=app0" /run/systemd/system.attached/app1.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION_NAME_AND_VERSION=app" /run/systemd/system.attached/app1.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION=app1" /run/systemd/system.attached/app1.service.d/20-portable.conf
grep -q -F "LogExtraFields=PORTABLE_EXTENSION_NAME_AND_VERSION=app_1" /run/systemd/system.attached/app1.service.d/20-portable.conf

portablectl detach --clean --now --runtime --extension /tmp/app0 --extension /tmp/app1 /tmp/rootdir app0 app1

# Ensure --clean remove state and other directories belonging to the portable image being detached
test ! -d /var/lib/app0
test ! -d /run/app0

# Ensure that mixed mode copies the images and units (client-owned) but symlinks the profile (OS owned)
portablectl "${ARGS[@]}" attach --copy=mixed --runtime --extension /tmp/app0 --extension /tmp/app1 /tmp/rootdir app0 app1
test -d /run/portables/app0
test -d /run/portables/app1
test -d /run/portables/rootdir
test -f /run/systemd/system.attached/app0.service
test -f /run/systemd/system.attached/app1.service
test -L /run/systemd/system.attached/app0.service.d/10-profile.conf
test -L /run/systemd/system.attached/app1.service.d/10-profile.conf
portablectl detach --runtime --extension /tmp/app0 --extension /tmp/app1 /tmp/rootdir app0 app1

# A reattach by image name picks the copy that --copy=mixed made in /run/portables/. The reattach must keep
# that copy, because the reattached units use it.
portablectl "${ARGS[@]}" attach --copy=mixed --runtime /tmp/rootdir minimal-app0
test -d /run/portables/rootdir
portablectl "${ARGS[@]}" reattach --copy=mixed --runtime rootdir minimal-app0
test -d /run/portables/rootdir
grep -F "RootDirectory=/run/portables/rootdir" /run/systemd/system.attached/minimal-app0.service.d/20-portable.conf >/dev/null
portablectl detach --runtime rootdir minimal-app0
rm -rf /run/portables/rootdir

# A reattach that gets an extension by image name must keep the copy of the extension that --copy=mixed
# made in /run/portables/.
portablectl "${ARGS[@]}" attach --copy=mixed --runtime --extension /tmp/app0 /tmp/rootdir app0
test -d /run/portables/app0
portablectl "${ARGS[@]}" reattach --copy=mixed --runtime --extension app0 rootdir app0
test -d /run/portables/app0
grep -F "ExtensionDirectories=/run/portables/app0" /run/systemd/system.attached/app0.service.d/20-portable.conf >/dev/null
portablectl detach --runtime --extension app0 rootdir app0
rm -rf /run/portables/rootdir /run/portables/app0

# Ensure that --force works with directory extensions, and that ExtensionDirectories=
# is not decorated with :x-systemd.relax-extension-release-check
portablectl "${ARGS[@]}" attach --force --copy=symlink --now --runtime --extension /tmp/app0 /tmp/rootdir app0

systemctl is-active app0.service
status="$(portablectl is-attached --extension app0 rootdir)"
[[ "${status}" == "running-runtime" ]]

grep -q -F "ExtensionDirectories=" /run/systemd/system.attached/app0.service.d/20-portable.conf
(! grep -q -F "x-systemd.relax-extension-release-check" /run/systemd/system.attached/app0.service.d/20-portable.conf)

portablectl detach --now --runtime --extension /tmp/app0 /tmp/rootdir app0

rm -rf /tmp/app10
cp -a /tmp/app0 /tmp/app10
portablectl "${ARGS[@]}" attach --force --copy=symlink --runtime --extension /tmp/app10 /tmp/rootdir app0
portablectl inspect --force --cat --extension /tmp/app10 /tmp/rootdir app0 | grep -f /tmp/app10/usr/lib/extension-release.d/extension-release.app0 >/dev/null
portablectl detach --runtime --extension /tmp/app10 /tmp/rootdir app0
rm -rf /tmp/app10

# Attempt to disable the app unit during detaching. Requires --copy=symlink to reproduce.
# Provides coverage for https://github.com/systemd/systemd/issues/23481
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/rootdir minimal-app0
portablectl detach --now --runtime --enable /tmp/rootdir minimal-app0
# Attach and detach again to check if drop-in-only leftovers are still recognized and removed.
portablectl "${ARGS[@]}" attach --copy=symlink --now --runtime /tmp/rootdir minimal-app0
rm /run/systemd/system.attached/minimal-app0*.service
status="$(portablectl is-attached --runtime /tmp/rootdir)"
[[ "${status}" == "running-runtime" ]]
systemctl stop minimal-app0.service minimal-app0-foo.service
status="$(portablectl is-attached --runtime /tmp/rootdir)"
[[ "${status}" == "attached-runtime" ]]
portablectl detach --now --runtime --enable /tmp/rootdir minimal-app0
[[ ! -d /run/systemd/system.attached/minimal-app0.service.d ]]
[[ ! -d /run/systemd/system.attached/minimal-app0-foo.service.d ]]

# The wrong file should be ignored, given the right one has the xattr set
trap 'rm -rf /var/cache/wrongext' EXIT
mkdir -p /var/cache/wrongext/usr/lib/extension-release.d /var/cache/wrongext/usr/lib/systemd/system/
echo "[Service]" >/var/cache/wrongext/usr/lib/systemd/system/app0.service
touch /var/cache/wrongext/usr/lib/extension-release.d/extension-release.wrongext_somethingwrong.txt
cp /tmp/rootdir/usr/lib/os-release /var/cache/wrongext/usr/lib/extension-release.d/extension-release.app0
setfattr -n user.extension-release.strict -v "false" /var/cache/wrongext/usr/lib/extension-release.d/extension-release.app0
portablectl "${ARGS[@]}" attach --runtime --extension /var/cache/wrongext /tmp/rootdir app0
status="$(portablectl is-attached --extension wrongext rootdir)"
[[ "${status}" == "attached-runtime" ]]
portablectl detach --runtime --extension /var/cache/wrongext /tmp/rootdir app0

umount /tmp/rootdir
umount /tmp/app0
umount /tmp/app1
