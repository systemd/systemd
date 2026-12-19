#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -ex
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Because this test tests soft-reboot, we have to get rid of the symlink we put at
# /run/nextroot to allow rebooting into the previous snapshot if the test fails for
# the duration of the test. However, let's make sure we put the symlink back in place
# if the test fails.
if [[ -L /run/nextroot ]]; then
    at_error() {
        mountpoint -q /run/nextroot && umount -R /run/nextroot
        rm -rf /run/nextroot
        ln -sf /snapshot /run/nextroot
    }

    trap at_error ERR
    rm -f /run/nextroot
fi

prepare_fd() {
    local name=${1:?}
    local path="/dev/shm/fdstore.$RANDOM"

    echo "$name" >"$path"
    systemd-notify --fd=3 --fdname="$name" --pid=parent 3<"$path"
    rm "$path"
}

verify_fd() {
    local num=${1:?}
    local name=${2:?}

    assert_eq "$LISTEN_FDS" "$num"

    local -a fdnames
    IFS=':' read -r -a fdnames <<<"$LISTEN_FDNAMES"

    local found i
    for i in "${!fdnames[@]}"; do
        if [[ "${fdnames[$i]}" == "$name" ]]; then
            found=$((i + 3))
            break
        fi
    done

    if [[ -z "${found:-}" ]]; then
        echo "Error: FD $name not found in LISTEN_FDNAMES: $LISTEN_FDNAMES"
        return 1
    fi

    local x
    read -r x <&"$found"
    assert_eq "$x" "$name"
}

trigger_uevent() {
    local rule=/run/udev/rules.d/99-softreboot.rules

    if [[ ! -f "$rule" ]]; then
        mkdir -p /run/udev/rules.d
        cat >"$rule" <<EOF
SUBSYSTEM!="mem", GOTO="end"
KERNEL!="null", GOTO="end"
ACTION=="remove", GOTO="end"

IMPORT{db}="HISTORY"
IMPORT{program}="/usr/bin/systemctl show --property=SoftRebootsCount"
ENV{HISTORY}+="%E{ACTION}_%E{SEQNUM}_%E{SoftRebootsCount}"

LABEL="end"
EOF
        udevadm control --reload
    fi

    systemd-run \
        --unit=TEST-82-SOFTREBOOT-trigger.service \
        --property DefaultDependencies=no \
        --property Conflicts=soft-reboot.target \
        --property Before=soft-reboot.target \
        --property Before=systemd-soft-reboot.service \
        --property Before=systemd-udevd.service \
        --property RemainAfterExit=yes \
        --property 'ExecStop=udevadm trigger --action bind /dev/null' \
        true
}

check_device_property() {
    local expected_count=${1:?}

    udevadm info --no-pager /dev/null

    local action seqnum softreboot_count
    local previous_seqnum=0
    local count=0
    while read -r action seqnum softreboot_count; do
        test "$seqnum" -gt "$previous_seqnum"
        assert_eq "$action" "bind"
        assert_eq "$softreboot_count" "$((++count))"

        previous_seqnum="$seqnum"
    done < <(udevadm info -q property --property=HISTORY --value /dev/null | sed -e 's/ /\n/g; s/_/ /g')

    assert_eq "$count" "$expected_count"
}

offline_update_pending() {
    busctl -j get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager OfflineUpdatePending | jq -r '.data'
}

export SYSTEMD_LOG_LEVEL=debug

if [ -f /run/TEST-82-SOFTREBOOT.touch5 ]; then
    echo "This is the sixth boot!"
    systemd-notify --status="Sixth Boot"

    # The fifth boot ran the update cycle, which finished with the recorded soft-reboot
    test "$(busctl -j get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SoftRebootsCount | jq -r '.data')" -eq 5

    rm /run/TEST-82-SOFTREBOOT.touch5

    cat /run/TEST-82-SOFTREBOOT.update-state
    grep "^PROVIDER=/var/lib/TEST-82-SOFTREBOOT.registration$" /run/TEST-82-SOFTREBOOT.update-state >/dev/null
    grep "^ACTION=soft-reboot$" /run/TEST-82-SOFTREBOOT.update-state >/dev/null
    # The update service saw the drop-in generated from the state file, and the trigger file gone
    test "$(cat /run/TEST-82-SOFTREBOOT.update-success-action)" = "soft-reboot"
    test "$(cat /run/TEST-82-SOFTREBOOT.update-trigger)" = "gone"

    # system-update-cleanup.service kept the state file, so that the daemon-reload did not make the
    # generator drop the recorded action. PID 1 removed it on soft-reboot instead.
    test "$(cat /run/TEST-82-SOFTREBOOT.cleanup-state)" = "present"
    test "$(cat /run/TEST-82-SOFTREBOOT.cleanup-success-action)" = "soft-reboot"
    [[ ! -e /run/systemd/system-update.state ]]

    # system-update-cleanup.service removed the symlinks, but not the registration files
    [[ ! -e /etc/system-update ]]
    [[ ! -e /run/systemd/system-update/TEST-82-SOFTREBOOT ]]
    [[ ! -e /run/systemd/system-update/0-TEST-82-SOFTREBOOT-other ]]
    [[ ! -e /run/systemd/generator.early/system-update-cleanup.service.d/50-action.conf ]]
    test "$(systemctl show -P SuccessAction system-update-cleanup.service)" = "reboot"
    test "$(offline_update_pending)" = "no"

    # system-update-begin.service queued the applied update behind the other one
    (( $(stat -c %Y /var/lib/TEST-82-SOFTREBOOT.registration) > 1500000000 ))
    test "$(stat -c %Y /var/lib/TEST-82-SOFTREBOOT.other-registration)" -eq 1500000000
    ln -s /var/lib/TEST-82-SOFTREBOOT.registration /run/systemd/system-update/TEST-82-SOFTREBOOT
    ln -s /var/lib/TEST-82-SOFTREBOOT.other-registration /run/systemd/system-update/0-TEST-82-SOFTREBOOT-other
    test "$(offline_update_pending)" = "full-reboot"

    journalctl --sync
    journalctl -o short-monotonic --no-hostname -u system-update-begin.service -u system-update-cleanup.service -u TEST-82-SOFTREBOOT-update.service
    journalctl -q -o short-monotonic -t systemd-logind \
        --grep "Applying offline update registered in /run/systemd/system-update/TEST-82-SOFTREBOOT \(/var/lib/TEST-82-SOFTREBOOT\.registration\) via soft-reboot"

    rm /run/systemd/system-update/TEST-82-SOFTREBOOT /run/systemd/system-update/0-TEST-82-SOFTREBOOT-other \
        /var/lib/TEST-82-SOFTREBOOT.registration /var/lib/TEST-82-SOFTREBOOT.other-registration

    # All succeeded, exit cleanly now

elif [ -f /run/TEST-82-SOFTREBOOT.touch4 ]; then
    echo "This is the fifth boot!"
    systemd-notify --status="Fifth Boot"

    # The fourth boot soft-rebooted with an offline update armed. The kernel command line of this test
    # overrides default.target, hence we are here rather than in system-update.target. Check what logind
    # and the generator did, then run the update cycle by starting system-update.target explicitly.
    test "$(busctl -j get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SoftRebootsCount | jq -r '.data')" -eq 4

    rm /run/TEST-82-SOFTREBOOT.touch4

    cat /run/TEST-82-SOFTREBOOT.signal2
    test "$(jq -r '.payload.data[1].type.data' </run/TEST-82-SOFTREBOOT.signal2)" = "soft-reboot"
    test "$(jq -r '.payload.data[1]."offline-update".data' </run/TEST-82-SOFTREBOOT.signal2)" = "soft-reboot"

    # The update waiting the longest was selected, even though the other one sorts first by name
    cat /etc/system-update
    [[ -f /etc/system-update && ! -L /etc/system-update ]]
    grep "^PROVIDER=/var/lib/TEST-82-SOFTREBOOT.registration$" /etc/system-update >/dev/null
    grep "^ACTION=soft-reboot$" /etc/system-update >/dev/null
    [[ ! -e /run/systemd/system-update.state ]]
    test "$(stat -c %Y /var/lib/TEST-82-SOFTREBOOT.registration)" -eq 1000000000
    test "$(offline_update_pending)" = "soft-reboot"

    cat /run/systemd/generator.early/system-update-cleanup.service.d/50-action.conf
    test "$(systemctl show -P SuccessAction system-update-cleanup.service)" = "soft-reboot"
    test "$(systemctl show -P FailureAction system-update-cleanup.service)" = "soft-reboot"
    journalctl --sync
    journalctl -q -o short-monotonic --grep "Offline system update overridden by kernel command line systemd.unit= setting"

    # An update service that records what it sees, and does not reboot on its own. The daemon-reload
    # checks that the generator keeps the drop-in once the trigger has been moved.
    mkdir -p /run/systemd/system/system-update.target.wants
    cat >/run/systemd/system/TEST-82-SOFTREBOOT-update.service <<EOF
[Unit]
Description=TEST-82-SOFTREBOOT Offline Update
DefaultDependencies=no
Requires=sysinit.target
After=sysinit.target system-update-pre.target
Before=system-update.target
ConditionPathExists=/run/systemd/system-update.state

[Service]
Type=oneshot
ExecStart=bash -xec 'cp /run/systemd/system-update.state /run/TEST-82-SOFTREBOOT.update-state; systemctl daemon-reload; systemctl show -P SuccessAction system-update-cleanup.service >/run/TEST-82-SOFTREBOOT.update-success-action; if [[ -e /etc/system-update ]]; then echo present; else echo gone; fi >/run/TEST-82-SOFTREBOOT.update-trigger'
EOF
    ln -s ../TEST-82-SOFTREBOOT-update.service /run/systemd/system/system-update.target.wants/TEST-82-SOFTREBOOT-update.service

    # Record what system-update-cleanup.service leaves behind, before PID 1 cleans up for the soft-reboot.
    # The recorded action must survive a daemon-reload at this point too.
    mkdir -p /run/systemd/system/system-update-cleanup.service.d
    cat >/run/systemd/system/system-update-cleanup.service.d/50-record.conf <<EOF
[Service]
ExecStartPost=bash -xec 'if [[ -e /run/systemd/system-update.state ]]; then echo present; else echo gone; fi >/run/TEST-82-SOFTREBOOT.cleanup-state; systemctl daemon-reload; systemctl show -P SuccessAction system-update-cleanup.service >/run/TEST-82-SOFTREBOOT.cleanup-success-action'
EOF
    systemctl daemon-reload

    touch /run/TEST-82-SOFTREBOOT.touch5
    systemctl --no-block start system-update.target

    # Now block until the soft-boot killing spree kills us
    exec sleep infinity

elif [ -f /run/TEST-82-SOFTREBOOT.touch3 ]; then
    echo "This is the fourth boot!"
    systemd-notify --status="Fourth Boot"

    test "$(busctl -j get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SoftRebootsCount | jq -r '.data')" -eq 3

    rm /run/TEST-82-SOFTREBOOT.touch3
    mount
    rmdir /original-root /run/nextroot

    # Check that the fdstore entry still exists
    verify_fd 3 "oinkoink"

    # Check that the surviving services are still around
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-survive.service)" = "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-survive-argv.service)" = "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-nosurvive-sigterm.service)" != "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-nosurvive.service)" != "active"

    [[ ! -e /run/credentials/TEST-82-SOFTREBOOT-nosurvive.service ]]
    assert_eq "$(cat /run/credentials/TEST-82-SOFTREBOOT-survive-argv.service/preserve)" "yay"

    # There may be huge amount of pending messages in sockets. Processing them may cause journal rotation and
    # removal of old archived journal files. If a journal file is removed during journalctl reading it,
    # the command may fail. To mitigate such, sync before reading journals. Workaround for #32834.
    journalctl --sync
    # Check journals
    journalctl -o short-monotonic --no-hostname --grep '(will soft-reboot|KILL|corrupt)'
    assert_eq "$(journalctl -q -o short-monotonic -u systemd-journald.service --grep 'corrupt')" ""

    check_device_property 3

    # The third boot asked for an offline update while a new root was set up in /run/nextroot/. logind
    # must not have armed it, and PID 1 must have dropped the registration symlink, but not the file.
    [[ ! -e /run/systemd/system-update/TEST-82-SOFTREBOOT ]]
    [[ -f /run/TEST-82-SOFTREBOOT.registration ]]
    # Match by identifier rather than by unit: logind is killed right after it logged this, and if journald
    # only gets to the message then, it cannot attribute it to systemd-logind.service anymore.
    journalctl -q -o short-monotonic -t systemd-logind \
        --grep "A new root file system is set up in /run/nextroot/, not applying offline update as part of the soft-reboot operation"
    rm /run/TEST-82-SOFTREBOOT.registration
    test "$(offline_update_pending)" = "no"
    [[ ! -e /etc/system-update ]]

    # Register an update, and watch the property change. Its file is older than the one registered below.
    systemd-run --unit busctl-prop.service --service-type=notify --property StandardOutput=file:/run/TEST-82-SOFTREBOOT.prop \
        busctl monitor --json=pretty --match 'sender=org.freedesktop.login1,path=/org/freedesktop/login1,interface=org.freedesktop.DBus.Properties,member=PropertiesChanged,type=signal'
    echo "APPLY_MODE=soft-reboot" >/var/lib/TEST-82-SOFTREBOOT.registration
    touch -d @1000000000 /var/lib/TEST-82-SOFTREBOOT.registration
    ln -s /var/lib/TEST-82-SOFTREBOOT.registration /run/systemd/system-update/TEST-82-SOFTREBOOT
    test "$(offline_update_pending)" = "soft-reboot"
    timeout 30 bash -c 'until grep "\"soft-reboot\"" /run/TEST-82-SOFTREBOOT.prop >/dev/null; do sleep .5; done'
    grep OfflineUpdatePending /run/TEST-82-SOFTREBOOT.prop >/dev/null
    systemctl stop busctl-prop.service

    # Register a second update, which sorts first by name, but waits for a shorter time
    echo "APPLY_MODE=full-reboot" >/var/lib/TEST-82-SOFTREBOOT.other-registration
    touch -d @1500000000 /var/lib/TEST-82-SOFTREBOOT.other-registration
    ln -s /var/lib/TEST-82-SOFTREBOOT.other-registration /run/systemd/system-update/0-TEST-82-SOFTREBOOT-other
    test "$(offline_update_pending)" = "soft-reboot"

    # Operations and options an update cannot be combined with are refused before logind is asked
    (! systemctl --no-block --apply-offline-update suspend)
    (! systemctl --no-block --apply-offline-update rescue)
    (! systemctl --no-block --apply-offline-update --force soft-reboot)
    (! systemctl --no-block --apply-offline-update --when=+1h reboot)
    (! systemctl --no-block --apply-offline-update --firmware-setup reboot)
    (! systemctl --no-block --apply-offline-update --boot-loader-menu=5 reboot)
    (! systemctl --no-block --apply-offline-update --boot-loader-entry=foo reboot)
    (! systemctl --no-block --apply-offline-update --reboot-argument=foo reboot)
    [[ ! -e /etc/system-update ]]
    test "$(busctl -j get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ScheduledShutdown | jq -r '.data[0]')" = ""

    # Watch for PrepareForShutdownWithMetadata announcing the update. The delay inhibitor keeps the
    # operation pending for a moment, so that the property can be checked as well.
    systemd-run --unit busctl2.service --service-type=notify --property StandardOutput=file:/run/TEST-82-SOFTREBOOT.signal2 \
        busctl monitor --json=pretty --match 'sender=org.freedesktop.login1,path=/org/freedesktop/login1,interface=org.freedesktop.login1.Manager,member=PrepareForShutdownWithMetadata,type=signal'
    systemd-run --unit inhibit2.service --service-type=exec \
        systemd-inhibit --what=shutdown --who=TEST-82-SOFTREBOOT-update --why=test --mode=delay \
            sleep infinity
    timeout 30 bash -c 'until systemd-inhibit --list --no-legend --mode=delay | grep -F TEST-82-SOFTREBOOT-update >/dev/null; do sleep .5; done'

    # Now issue the soft-reboot with the update applied. We should be right back soon.
    touch /run/TEST-82-SOFTREBOOT.touch4
    systemctl --no-block --apply-offline-update soft-reboot

    metadata="$(busctl --json=short get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager PreparingForShutdownWithMetadata)"
    echo "$metadata"
    test "$(jq -r '.data.type.data' <<<"$metadata")" = "soft-reboot"
    test "$(jq -r '.data."offline-update".data' <<<"$metadata")" = "soft-reboot"

    # Now block until the soft-boot killing spree kills us
    exec sleep infinity

elif [ -f /run/TEST-82-SOFTREBOOT.touch2 ]; then
    echo "This is the third boot!"
    systemd-notify --status="Third Boot"

    test "$(busctl -j get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SoftRebootsCount | jq -r '.data')" -eq 2

    rm /run/TEST-82-SOFTREBOOT.touch2

    # Check that the fdstore entry still exists
    verify_fd 2 "miaumiau"

    # Upload another entry
    prepare_fd "oinkoink"

    # Check that the surviving services are still around
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-survive.service)" = "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-survive-argv.service)" = "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-nosurvive-sigterm.service)" != "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-nosurvive.service)" != "active"

    # Test that we really are in the new overlayfs root fs
    read -r x </lower
    test "$x" = "miep"
    cmp /etc/os-release /run/systemd/propagate/.os-release-stage/os-release
    grep -q MARKER=1 /etc/os-release

    # Switch back to the original root, away from the overlayfs
    mount --bind /original-root /run/nextroot
    mount

    # Restart the unit that is not supposed to survive
    systemd-run --collect --service-type=exec --unit=TEST-82-SOFTREBOOT-nosurvive.service sleep infinity

    check_device_property 2
    trigger_uevent

    # Register an offline update, and ask for it via Varlink. As a new root is set up in /run/nextroot/,
    # it must not be applied, see the fourth boot.
    echo "APPLY_MODE=soft-reboot" >/run/TEST-82-SOFTREBOOT.registration
    ln -s /run/TEST-82-SOFTREBOOT.registration /run/systemd/system-update/TEST-82-SOFTREBOOT
    test "$(offline_update_pending)" = "soft-reboot"

    # Now issue the soft reboot. We should be right back soon.
    touch /run/TEST-82-SOFTREBOOT.touch3
    varlinkctl call /run/systemd/io.systemd.Login io.systemd.Shutdown.SoftReboot '{"applyOfflineUpdate":true}'

    # Now block until the soft-boot killing spree kills us
    exec sleep infinity

elif [ -f /run/TEST-82-SOFTREBOOT.touch ]; then
    echo "This is the second boot!"
    systemd-notify --status="Second Boot"

    test "$(busctl -j get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SoftRebootsCount | jq -r '.data')" -eq 1

    # Clean up what we created earlier
    rm /run/TEST-82-SOFTREBOOT.touch

    # Check that the fdstore entry still exists
    verify_fd 1 "wuffwuff"

    # Upload another entry
    prepare_fd "miaumiau"

    # Check that we got a PrepareForShutdownWithMetadata signal with the right type
    cat /run/TEST-82-SOFTREBOOT.signal
    test "$(jq -r '.payload.data[1].type.data' </run/TEST-82-SOFTREBOOT.signal)" = "soft-reboot"

    # Check that the system credentials survived the soft reboot.
    test "$(systemd-creds cat --system kernelcmdlinecred)" = "uff"

    # Check that the surviving services are still around
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-survive.service)" = "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-survive-argv.service)" = "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-nosurvive-sigterm.service)" != "active"
    test "$(systemctl show -P ActiveState TEST-82-SOFTREBOOT-nosurvive.service)" != "active"

    # Regression test for #41789: the lingering user enabled on the first boot must
    # have its user@.service started again after the soft reboot. Before the fix it
    # was GC'd at logind startup and never restarted. Disable lingering again here,
    # before the nextroot switch below (the third boot runs on a minimal overlay
    # rootfs that does not have this user). terminate-user is best-effort: it can
    # race the asynchronous disable-linger/UserStopDelaySec teardown.
    linger_uid=$(id -u testuser)
    timeout 30 bash -c "until systemctl is-active --quiet user@${linger_uid}.service; do sleep 1; done"
    loginctl disable-linger testuser
    loginctl terminate-user testuser || true

    # This time we test the /run/nextroot/ root switching logic. (We synthesize a new rootfs from the old via overlayfs)
    mkdir -p /run/nextroot /tmp/nextroot-lower /original-root
    mount -t tmpfs tmpfs /tmp/nextroot-lower
    echo miep >/tmp/nextroot-lower/lower

    # Copy os-release away, so that we can manipulate it and check that it is updated in the propagate
    # directory across soft reboots. Try to cover corner cases by truncating it.
    mkdir -p /tmp/nextroot-lower/etc
    grep ID /etc/os-release >/tmp/nextroot-lower/etc/os-release
    echo MARKER=1 >>/tmp/nextroot-lower/etc/os-release
    cmp /etc/os-release /run/systemd/propagate/.os-release-stage/os-release
    (! grep -q MARKER=1 /etc/os-release)

    mount -t overlay nextroot /run/nextroot -o lowerdir=/tmp/nextroot-lower:/,ro

    # Bind our current root into the target so that we later can return to it
    mount --bind / /run/nextroot/original-root

    # Restart the unit that is not supposed to survive
    systemd-run --collect --service-type=exec --unit=TEST-82-SOFTREBOOT-nosurvive.service sleep infinity

    # Now ensure there are no naming clashes and a bunch of transient units all succeed
    for _ in $(seq 1 25); do
        systemd-run --wait true
    done

    check_device_property 1
    trigger_uevent

    # Now issue the soft reboot. We should be right back soon. Given /run/nextroot exists, we should
    # automatically do a softreboot instead of normal reboot.
    touch /run/TEST-82-SOFTREBOOT.touch2
    systemctl --no-block reboot

    # Now block until the soft-boot killing spree kills us
    exec sleep infinity
else
    # This is the first boot
    systemd-notify --status="First Boot"

    test "$(busctl -j get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SoftRebootsCount | jq -r '.data')" -eq 0

    # Let's upload an fd to the fdstore, so that we can verify fdstore passing works correctly
    prepare_fd "wuffwuff"

    survive_sigterm="/dev/shm/survive-sigterm-$RANDOM.sh"
    cat >"$survive_sigterm" <<EOF
#!/usr/bin/env bash
trap "" TERM
systemd-notify --ready
rm "$survive_sigterm"
exec sleep infinity
EOF
    chmod +x "$survive_sigterm"

    survive_argv="/dev/shm/survive-argv-$RANDOM.sh"
    cat >"$survive_argv" <<EOF
#!/usr/bin/env bash
systemd-notify --ready
rm "$survive_argv"
# Here, we use our own sleep implementation, to support coreutils built with
#  --enable-single-binary=symlinks, in that case we cannot rename COMM of sleep command.
exec -a @sleep /usr/lib/systemd/tests/unit-tests/manual/test-sleep infinity
EOF
    chmod +x "$survive_argv"
    # This sets DefaultDependencies=no so that they remain running until the very end, and
    # IgnoreOnIsolate=yes so that they aren't stopped via isolation on next boot,
    # and will be killed by the final sigterm/sigkill spree.
    systemd-run --collect --service-type=notify -p DefaultDependencies=no -p IgnoreOnIsolate=yes --unit=TEST-82-SOFTREBOOT-nosurvive-sigterm.service "$survive_sigterm"
    systemd-run --collect --service-type=exec -p DefaultDependencies=no -p IgnoreOnIsolate=yes -p SetCredential=gone:hoge --unit=TEST-82-SOFTREBOOT-nosurvive.service sleep infinity

    # Ensure that the unit doesn't get deactivated by dependencies on the source file. Given it's a verity
    # image that is already open, even if the tmpfs with the image goes away, the file will be pinned by the
    # kernel and will keep working.
    cp /usr/share/minimal_0.* /tmp/

    # Configure these transient units to survive the soft reboot - they will not conflict with shutdown.target
    # and it will be ignored on the isolate that happens in the next boot. The first will use argv[0][0] =
    # '@', and the second will use SurviveFinalKillSignal=yes. Both should survive.
    # By writing to stdout, which is connected to the journal, we also ensure logging doesn't break across
    # soft reboots due to journald being temporarily stopped.
    systemd-run --service-type=notify --unit=TEST-82-SOFTREBOOT-survive-argv.service \
        --property SurviveFinalKillSignal=no \
        --property IgnoreOnIsolate=yes \
        --property DefaultDependencies=no \
        --property After=basic.target \
        --property "Conflicts=reboot.target kexec.target poweroff.target halt.target emergency.target rescue.target" \
        --property "Before=reboot.target kexec.target poweroff.target halt.target emergency.target rescue.target" \
        --property SetCredential=preserve:yay \
        "$survive_argv"
    # shellcheck disable=SC2016
    systemd-run --service-type=exec --unit=TEST-82-SOFTREBOOT-survive.service \
        --property TemporaryFileSystem="/run /tmp /var" \
        --property RootImage=/tmp/minimal_0.raw \
        --property SurviveFinalKillSignal=yes \
        --property IgnoreOnIsolate=yes \
        --property DefaultDependencies=no \
        --property After=basic.target \
        --property "Conflicts=reboot.target kexec.target poweroff.target halt.target emergency.target rescue.target" \
        --property "Before=reboot.target kexec.target poweroff.target halt.target emergency.target rescue.target" \
        bash -c 'count=0; while echo "$count"; do count=$[$count +1]; sleep 1; done'

    # Check that we can set up an inhibitor, and that busctl monitor sees the
    # PrepareForShutdownWithMetadata signal and that it says 'soft-reboot'.
    systemd-run --unit busctl.service --service-type=exec --property StandardOutput=file:/run/TEST-82-SOFTREBOOT.signal \
        busctl monitor --json=pretty --match 'sender=org.freedesktop.login1,path=/org/freedesktop/login1,interface=org.freedesktop.login1.Manager,member=PrepareForShutdownWithMetadata,type=signal'
    systemd-run --unit inhibit.service --service-type=exec \
        systemd-inhibit --what=shutdown --who=test --why=test --mode=delay \
            sleep infinity

    # Enqueue a bunch of failing units to try and trigger the transient name clash that happens due to D-Bus
    # being restarted and the "unique" bus IDs not being unique across restarts
    for _ in $(seq 1 25); do
        # Use --wait to ensure we connect to the system bus instead of the private bus (otherwise a UUID is
        # used instead of the bus ID)
        systemd-run --wait false || true
    done

    # Regression test for #41789: a lingering user's user@.service must come back
    # after a soft reboot, the same way it does after a hardware reboot. It used
    # to be garbage-collected at logind startup (before user_start() ran), because
    # /run/systemd/users is preserved across soft-reboot and fed the user into the
    # GC queue while its units were not active yet. Enable lingering for the
    # pre-existing testuser here; the second boot asserts the service is active
    # again. testuser lives in the persistent rootfs, so it survives the
    # (non-nextroot) soft reboot into the second boot.
    loginctl enable-linger testuser
    linger_uid=$(id -u testuser)
    timeout 30 bash -c "until systemctl is-active --quiet user@${linger_uid}.service; do sleep 1; done"

    trigger_uevent

    # Now issue the soft reboot. We should be right back soon.
    touch /run/TEST-82-SOFTREBOOT.touch
    systemctl --no-block --check-inhibitors=yes soft-reboot

    # Ensure the property works too
    type="$(busctl --json=short get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager PreparingForShutdownWithMetadata | jq -r '.data.type.data')"
    test "$type" = "soft-reboot"

    # Now block until the soft-boot killing spree kills us
    exec sleep infinity
fi

touch /testok
systemctl --no-block exit 123
