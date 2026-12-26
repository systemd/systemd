#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Ensure that the init.scope.d drop-in is applied on boot
test "$(cat /sys/fs/cgroup/init.scope/memory.high)" != "max"

# Loose checks to ensure the environment has the necessary features for systemd-oomd
[[ -e /proc/pressure ]] || echo "no PSI" >>/skipped
[[ -x /usr/lib/systemd/systemd-oomd ]] || echo "no oomd" >>/skipped
if [[ -s /skipped ]]; then
    exit 77
fi

# stress-ng can fail with SIGILL because GCC's target_clones / ifunc resolver
# picks an AVX-512 variant of a stressor function based on CPUID, even when
# the actual CPU (e.g. in some VMs) does not implement AVX-512
STRESS_NG_BROKEN=0
stress_ng_preflight_out=$(mktemp)
if ! timeout --kill-after=5s 10s stress-ng --timeout 2s --vm 4 --vm-bytes 10M --vm-keep \
        >"$stress_ng_preflight_out" 2>&1; then
    if grep -E "caught SIG(ILL|SEGV|BUS|FPE)" "$stress_ng_preflight_out" >/dev/null; then
        STRESS_NG_BROKEN=1
    fi
fi
rm -f "$stress_ng_preflight_out"
unset stress_ng_preflight_out

# Activate swap file if we are in a VM
if systemd-detect-virt --vm --quiet; then
    swapoff --all
    rm -f /swapfile
    if [[ "$(findmnt -n -o FSTYPE /)" == btrfs ]]; then
        btrfs filesystem mkswapfile -s 64M /swapfile
    else
        fallocate -l 64M /swapfile
        chmod 0600 /swapfile
        mkswap /swapfile
    fi

    swapon /swapfile
    swapon --show
fi

# Configure oomd explicitly to avoid conflicts with distro dropins
mkdir -p /run/systemd/oomd.conf.d/
cat >/run/systemd/oomd.conf.d/99-oomd-test.conf <<EOF
[OOM]
DefaultMemoryPressureDurationSec=2s
EOF

mkdir -p /run/systemd/system/-.slice.d/
cat >/run/systemd/system/-.slice.d/99-oomd-test.conf <<EOF
[Slice]
ManagedOOMSwap=auto
EOF

mkdir -p /run/systemd/system/system.slice.d/
cat >/run/systemd/system/system.slice.d/99-oomd-test.conf <<EOF
[Slice]
ManagedOOMMemoryPressure=auto
ManagedOOMMemoryPressureLimit=0%
EOF

mkdir -p /run/systemd/system/user@.service.d/
cat >/run/systemd/system/user@.service.d/99-oomd-test.conf <<EOF
[Service]
ManagedOOMMemoryPressure=auto
ManagedOOMMemoryPressureLimit=0%
EOF

mkdir -p /run/systemd/system/systemd-oomd.service.d/
cat >/run/systemd/system/systemd-oomd.service.d/debug.conf <<EOF
[Service]
Environment=SYSTEMD_LOG_LEVEL=debug
EOF

systemctl daemon-reload

# enable the service to ensure dbus-org.freedesktop.oom1.service exists
# and D-Bus activation works
systemctl enable systemd-oomd.service

# if oomd is already running for some reasons, then restart it to make sure the above settings to be applied
if systemctl is-active systemd-oomd.service; then
    systemctl restart systemd-oomd.service
fi

# Check if the oomd.conf drop-in config is loaded.
assert_in 'Default Memory Pressure Duration: 2s' "$(oomctl)"

if [[ -v ASAN_OPTIONS || -v UBSAN_OPTIONS ]]; then
    # If we're running with sanitizers, sd-executor might pull in quite a significant chunk of shared
    # libraries, which in turn causes a lot of pressure that can put us in the front when sd-oomd decides to
    # go on a killing spree. This fact is exacerbated further on Arch Linux which ships unstripped gcc-libs,
    # so sd-executor pulls in over 30M of libs on startup. Let's make the MemoryHigh= limit a bit more
    # generous when running with sanitizers to make the test happy.
    systemctl edit --runtime --stdin --drop-in=99-MemoryHigh.conf TEST-55-OOMD-testchill.service <<EOF
[Service]
MemoryHigh=60M
EOF
    # Do the same for the user instance as well
    mkdir -p /run/systemd/user/
    cp -rfv /run/systemd/system/TEST-55-OOMD-testchill.service.d/ /run/systemd/user/
else
    # Ensure that we can start services even with a very low hard memory cap without oom-kills, but skip
    # under sanitizers as they balloon memory usage.
    systemd-run -t -p MemoryMax=10M -p MemorySwapMax=0 -p MemoryZSwapMax=0 true
fi

test_basic() {
    local cgroup_path="${1:?}"
    shift

    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    systemctl "$@" start TEST-55-OOMD-testchill.service
    systemctl "$@" status TEST-55-OOMD-testchill.service
    systemctl "$@" status TEST-55-OOMD-workload.slice

    # Verify systemd-oomd is monitoring the expected units.
    timeout 1m bash -xec "until oomctl | grep -F 'Path: $cgroup_path' >/dev/null; do sleep 1; done"
    assert_in 'Memory Pressure Limit: 20.00%' \
              "$(oomctl | tac | sed -e '/Memory Pressure Monitored CGroups:/q' | tac | grep -A8 "Path: $cgroup_path")"

    systemctl "$@" start TEST-55-OOMD-testbloat.service

    # systemd-oomd watches for elevated pressure for 2 seconds before acting.
    # It can take time to build up pressure so either wait 2 minutes or for the service to fail.
    for _ in {0..59}; do
        if ! systemctl "$@" status TEST-55-OOMD-testbloat.service; then
            break
        fi
        oomctl
        sleep 2
    done

    # testbloat should be killed and testchill should be fine
    if systemctl "$@" status TEST-55-OOMD-testbloat.service; then exit 42; fi
    if ! systemctl "$@" status TEST-55-OOMD-testchill.service; then exit 24; fi

    assert_eq "$(systemctl "$@" show TEST-55-OOMD-testbloat.service -P ManagedOOMKills)" "1"

    systemctl "$@" kill --signal=KILL TEST-55-OOMD-testbloat.service || :
    systemctl "$@" stop TEST-55-OOMD-testbloat.service
    systemctl "$@" stop TEST-55-OOMD-testchill.service
    systemctl "$@" stop TEST-55-OOMD-workload.slice
}

testcase_basic_system() {
    test_basic /TEST.slice/TEST-55.slice/TEST-55-OOMD.slice/TEST-55-OOMD-workload.slice
}

testcase_basic_user() {
    # Make sure we also work correctly on user units.
    loginctl enable-linger testuser

    test_basic "/user.slice/user-$(id -u testuser).slice/user@$(id -u testuser).service/TEST.slice/TEST-55.slice/TEST-55-OOMD.slice/TEST-55-OOMD-workload.slice" \
               --machine "testuser@.host" --user

    loginctl disable-linger testuser
}

testcase_delegated_child_oom_kill() {
    # oomd may kill a cgroup below a unit's own cgroup, e.g. one created by a delegated
    # service holding all of the unit's memory. The kill must still be attributed to the
    # unit: it must report a managed OOM kill and the oom-kill result, so that Restart=
    # can react to it.
    if ! cgroupfs_supports_user_xattrs; then
        echo "cgroup does not support user xattrs, skipping ${FUNCNAME[0]}"
        return 0
    fi

    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    cat >/tmp/TEST-55-OOMD-delegate.sh <<'EOF'
#!/usr/bin/env bash
set -eux
cg=$(cut -d: -f3 /proc/self/cgroup)
d=/sys/fs/cgroup$cg
mkdir $d/child
# Move ourselves into the child cgroup first: domain controllers cannot be enabled on
# cgroup.subtree_control while the cgroup still has member processes.
echo 0 >$d/child/cgroup.procs
# Enable the memory controller for the children of the delegated cgroup; the freshly
# created child cgroup only gets the memory.* controller files once it is enabled.
echo +memory >$d/cgroup.subtree_control
echo 3M >$d/child/memory.high
exec stress-ng --timeout 3m --vm 10 --vm-bytes 200M --vm-keep
EOF
    chmod +x /tmp/TEST-55-OOMD-delegate.sh

    systemctl start TEST-55-OOMD-testchill.service

    systemd-run --unit=TEST-55-OOMD-testbloat-delegate.service \
                -p Slice=TEST-55-OOMD-workload.slice \
                -p Delegate=yes \
                -p OOMPolicy=continue \
                /tmp/TEST-55-OOMD-delegate.sh

    # systemd-oomd watches for elevated pressure for 2 seconds before acting.
    # It can take time to build up pressure so either wait 2 minutes or for the service to fail.
    for _ in {0..59}; do
        if ! systemctl status TEST-55-OOMD-testbloat-delegate.service; then
            break
        fi
        oomctl
        sleep 2
    done

    # testbloat-delegate should be killed by oomd in its child cgroup and the kill must be
    # attributed to the service itself
    if systemctl status TEST-55-OOMD-testbloat-delegate.service; then exit 45; fi
    assert_eq "$(systemctl show TEST-55-OOMD-testbloat-delegate.service -P ManagedOOMKills)" "1"
    assert_eq "$(systemctl show TEST-55-OOMD-testbloat-delegate.service -P Result)" "oom-kill"
    if ! systemctl status TEST-55-OOMD-testchill.service; then exit 24; fi

    systemctl stop TEST-55-OOMD-testbloat-delegate.service
    systemctl stop TEST-55-OOMD-testchill.service
    systemctl stop TEST-55-OOMD-workload.slice
}

testcase_preference_avoid() {
    # only run this portion of the test if we can set xattrs
    if ! cgroupfs_supports_user_xattrs; then
        echo "cgroup does not support user xattrs, skipping test for ManagedOOMPreference=avoid"
        return 0
    fi

    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    mkdir -p /run/systemd/system/TEST-55-OOMD-testbloat.service.d/
    cat >/run/systemd/system/TEST-55-OOMD-testbloat.service.d/99-managed-oom-preference.conf <<EOF
[Service]
ManagedOOMPreference=avoid
EOF

    systemctl daemon-reload
    systemctl start TEST-55-OOMD-testchill.service
    systemctl start TEST-55-OOMD-testmunch.service
    systemctl start TEST-55-OOMD-testbloat.service

    for _ in {0..59}; do
        if ! systemctl status TEST-55-OOMD-testmunch.service; then
            break
        fi
        oomctl
        sleep 2
    done

    # testmunch should be killed since testbloat had the avoid xattr on it
    if ! systemctl status TEST-55-OOMD-testbloat.service; then exit 25; fi
    if systemctl status TEST-55-OOMD-testmunch.service; then exit 43; fi
    if ! systemctl status TEST-55-OOMD-testchill.service; then exit 24; fi

    systemctl kill --signal=KILL TEST-55-OOMD-testbloat.service || :
    systemctl kill --signal=KILL TEST-55-OOMD-testmunch.service || :
    systemctl stop TEST-55-OOMD-testbloat.service
    systemctl stop TEST-55-OOMD-testmunch.service
    systemctl stop TEST-55-OOMD-testchill.service
    systemctl stop TEST-55-OOMD-workload.slice

    # clean up overrides since test cases can be run in any order
    # and overrides shouldn't affect other tests
    rm -rf /run/systemd/system/TEST-55-OOMD-testbloat.service.d
    systemctl daemon-reload
}

testcase_duration_analyze() {
    # Verify memory pressure duration is valid if >= 1 second
    cat <<EOF >/tmp/TEST-55-OOMD-valid-duration.service
[Service]
ExecStart=echo hello
ManagedOOMMemoryPressureDurationSec=1s
EOF

    # Verify memory pressure duration is invalid if < 1 second
    cat <<EOF >/tmp/TEST-55-OOMD-invalid-duration.service
[Service]
ExecStart=echo hello
ManagedOOMMemoryPressureDurationSec=0
EOF

    systemd-analyze --recursive-errors=no verify /tmp/TEST-55-OOMD-valid-duration.service
    (! systemd-analyze --recursive-errors=no verify /tmp/TEST-55-OOMD-invalid-duration.service)

    rm -f /tmp/TEST-55-OOMD-valid-duration.service
    rm -f /tmp/TEST-55-OOMD-invalid-duration.service
}

testcase_duration_override() {
    # Verify memory pressure duration can be overridden to non-zero values
    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    mkdir -p /run/systemd/system/TEST-55-OOMD-testmunch.service.d/
    cat >/run/systemd/system/TEST-55-OOMD-testmunch.service.d/99-duration-test.conf <<EOF
[Service]
ManagedOOMMemoryPressureDurationSec=3s
ManagedOOMMemoryPressure=kill
EOF

    # Verify memory pressure duration will use default if set to empty
    mkdir -p /run/systemd/system/TEST-55-OOMD-testchill.service.d/
    cat >/run/systemd/system/TEST-55-OOMD-testchill.service.d/99-duration-test.conf <<EOF
[Service]
ManagedOOMMemoryPressureDurationSec=
ManagedOOMMemoryPressure=kill
EOF

    systemctl daemon-reload
    systemctl start TEST-55-OOMD-testmunch.service
    systemctl start TEST-55-OOMD-testchill.service

    timeout 1m bash -xec 'until oomctl | grep "/TEST-55-OOMD-testmunch.service"; do sleep 1; done'
    oomctl | grep -A 2 "/TEST-55-OOMD-testmunch.service" | grep "Memory Pressure Duration: 3s"

    timeout 1m bash -xec 'until oomctl | grep "/TEST-55-OOMD-testchill.service"; do sleep 1; done'
    oomctl | grep -A 2 "/TEST-55-OOMD-testchill.service" | grep "Memory Pressure Duration: 2s"

    [[ "$(systemctl show -P ManagedOOMMemoryPressureDurationUSec TEST-55-OOMD-testmunch.service)" == "3s" ]]
    [[ "$(systemctl show -P ManagedOOMMemoryPressureDurationUSec TEST-55-OOMD-testchill.service)" == "[not set]" ]]

    for _ in {0..59}; do
        if ! systemctl status TEST-55-OOMD-testmunch.service; then
            break
        fi
        oomctl
        sleep 2
    done

    if systemctl status TEST-55-OOMD-testmunch.service; then exit 44; fi
    if ! systemctl status TEST-55-OOMD-testchill.service; then exit 23; fi

    systemctl kill --signal=KILL TEST-55-OOMD-testmunch.service || :
    systemctl stop TEST-55-OOMD-testmunch.service
    systemctl stop TEST-55-OOMD-testchill.service
    systemctl stop TEST-55-OOMD-workload.slice

    # clean up overrides since test cases can be run in any order
    # and overrides shouldn't affect other tests
    rm -rf /run/systemd/system/TEST-55-OOMD-testmunch.service.d
    rm -rf /run/systemd/system/TEST-55-OOMD-testchill.service.d
    systemctl daemon-reload
}

assert_pressure_policy() {
    local dump=${1:?} path=${2:?} limit=${3:?} duration=${4:?} context

    context="$(grep -F -A2 "Path: $path" <<<"$dump")"
    assert_in "Memory Pressure Limit: $limit" "$context"
    assert_in "Memory Pressure Duration: $duration" "$context"
}

testcase_reload() {
    # Check if the oomd.conf drop-in config is loaded.
    assert_in 'Swap Used Limit: 90.00%' "$(oomctl)"
    assert_in 'Default Memory Pressure Limit: 60.00%' "$(oomctl)"
    assert_in 'Default Memory Pressure Duration: 2s' "$(oomctl)"

    local limit_unit=TEST-55-OOMD-reload-limit.service
    local duration_unit=TEST-55-OOMD-reload-duration.service
    local limit_path duration_path dump

    # Use explicit overrides equal to the old defaults to distinguish them from inherited values.
    systemd-run --collect --unit="$limit_unit" \
        -p ManagedOOMMemoryPressure=kill -p ManagedOOMMemoryPressureLimit=60% sleep infinity
    systemd-run --collect --unit="$duration_unit" \
        -p ManagedOOMMemoryPressure=kill -p ManagedOOMMemoryPressureDurationSec=2s sleep infinity

    limit_path="$(systemctl show -P ControlGroup "$limit_unit")"
    duration_path="$(systemctl show -P ControlGroup "$duration_unit")"
    # The child shell expands $path.
    # shellcheck disable=SC2016
    timeout 1m bash -o pipefail -c '
        for path; do
            until oomctl | grep -F "Path: $path" >/dev/null; do sleep 1; done
        done
    ' _ "${limit_path:?}" "${duration_path:?}"

    # Test oomd reload
    mkdir -p /run/systemd/oomd.conf.d/
    {
        echo "[OOM]"
        echo "SwapUsedLimit=80%"
        echo "DefaultMemoryPressureLimit=55%"
        echo "DefaultMemoryPressureDurationSec=5s"
    } >/run/systemd/oomd.conf.d/99-oomd-test.conf

    systemctl reload systemd-oomd.service
    dump="$(oomctl)"
    assert_in 'Swap Used Limit: 80.00%' "$dump"
    assert_in 'Default Memory Pressure Limit: 55.00%' "$dump"
    assert_in 'Default Memory Pressure Duration: 5s' "$dump"
    assert_pressure_policy "$dump" "$limit_path" 60.00% 5s
    assert_pressure_policy "$dump" "$duration_path" 55.00% 2s

    # Exceed the parser's 1 MiB line limit after setting a different pressure limit.
    {
        echo "[OOM]"
        echo "DefaultMemoryPressureLimit=75%"
        printf '%*s\n' "$((1024 * 1024 + 1))" ''
    } >/run/systemd/oomd.conf.d/99-oomd-test.conf

    systemctl reload systemd-oomd.service
    dump="$(oomctl)"
    assert_in 'Swap Used Limit: 80.00%' "$dump"
    assert_in 'Default Memory Pressure Limit: 55.00%' "$dump"
    assert_in 'Default Memory Pressure Duration: 5s' "$dump"
    assert_pressure_policy "$dump" "$limit_path" 60.00% 5s
    assert_pressure_policy "$dump" "$duration_path" 55.00% 2s

    # Set back to default via reload
    mkdir -p /run/systemd/oomd.conf.d/
    {
        echo "[OOM]"
        echo "DefaultMemoryPressureDurationSec=2s"
    } >/run/systemd/oomd.conf.d/99-oomd-test.conf

    systemctl reload systemd-oomd.service

    assert_in 'Swap Used Limit: 90.00%' "$(oomctl)"
    assert_in 'Default Memory Pressure Limit: 60.00%' "$(oomctl)"
    assert_in 'Default Memory Pressure Duration: 2s' "$(oomctl)"

    systemctl stop "$limit_unit" "$duration_unit"
}

testcase_manager_reload() {
    # If a setting is dropped from a running unit, systemd-oomd must learn about it when the service manager
    # reloads or reexecutes, even though its subscription is passed on via the serialization. Check this for
    # an active slice, which announces its settings when its state is restored, and for a service that is
    # still starting up, which doesn't, and hence relies on the service manager sending all settings again.
    local service=TEST-55-OOMD-manager-reload.service slice=TESTOOMDRELOAD.slice
    local unit verb path

    mkdir -p "/run/systemd/system/$service.d/" "/run/systemd/system/$slice.d/"
    cat >"/run/systemd/system/$service" <<EOF
[Service]
Type=notify
TimeoutStartSec=infinity
MemoryAccounting=yes
Slice=$slice
ExecStart=sleep infinity
EOF
    systemctl daemon-reload

    for verb in daemon-reload daemon-reexec; do
        systemctl start --no-block "$service"
        timeout 30 bash -xec "until [[ \$(systemctl show -P ActiveState $service) == activating ]]; do sleep .5; done"

        printf '[Service]\nManagedOOMMemoryPressure=kill\n' >"/run/systemd/system/$service.d/99-managed-oom.conf"
        printf '[Slice]\nManagedOOMMemoryPressure=kill\n' >"/run/systemd/system/$slice.d/99-managed-oom.conf"
        systemctl "$verb"

        for unit in "$service" "$slice"; do
            path="$(systemctl show -P ControlGroup "$unit")"
            timeout 1m bash -xec "until oomctl | grep -xE '[[:space:]]*Path: ${path:?}' >/dev/null; do sleep 1; done"
        done

        rm "/run/systemd/system/$service.d/99-managed-oom.conf" "/run/systemd/system/$slice.d/99-managed-oom.conf"
        systemctl "$verb"

        for unit in "$service" "$slice"; do
            path="$(systemctl show -P ControlGroup "$unit")"
            timeout 1m bash -xec "until out=\$(oomctl) && ! grep -xE '[[:space:]]*Path: ${path:?}' <<<\"\$out\" >/dev/null; do sleep 1; done"
        done

        # The units themselves were left alone
        assert_eq "$(systemctl show -P ActiveState "$service")" "activating"
        assert_eq "$(systemctl show -P ActiveState "$slice")" "active"

        systemctl stop "$service" "$slice"
    done

    rm -rf "/run/systemd/system/$service" "/run/systemd/system/$service.d" "/run/systemd/system/$slice.d"
    systemctl daemon-reload
}

testcase_kernel_oom() {
    cat >/tmp/script.sh <<"EOF"
#!/usr/bin/env bash
set -x
choom --adjust '+1000' -- bash -c 'echo f >/proc/sysrq-trigger && exec sleep infinity'
choom --adjust '+1000' -p $$
echo f >/proc/sysrq-trigger
exec sleep infinity
EOF
    chmod +x /tmp/script.sh

    (! systemd-run --wait --unit oom-kill -p OOMPolicy=continue /tmp/script.sh)
    # Even with OOMPolicy=continue the exit is attributed to the kernel OOM kill, so that Restart=
    # can react to it.
    assert_eq "$(systemctl show oom-kill -P Result)" "oom-kill"
    # Check that OOMKills reports 2 individual processes killed.
    assert_eq "$(systemctl show oom-kill -P OOMKills)" "2"
    systemctl reset-failed

    (! systemd-run --wait --unit oom-kill -p OOMPolicy=kill /tmp/script.sh)
    # Check that a regular kernel oom kill with OOMPolicy=kill results in the oom-kill result.
    assert_eq "$(systemctl show oom-kill -P Result)" "oom-kill"
    # Check that OOMKills reports 1 oom group kill instead of the number of processes that were killed.
    assert_eq "$(systemctl show oom-kill -P OOMKills)" "1"
    systemctl reset-failed

    cat >/tmp/script.sh <<"EOF"
#!/usr/bin/env bash
set -x
echo '+memory' >/sys/fs/cgroup/system.slice/oom-kill.service/cgroup.subtree_control
mkdir /sys/fs/cgroup/system.slice/oom-kill.service/sub
echo 1 >/sys/fs/cgroup/system.slice/oom-kill.service/sub/memory.oom.group

# Start a child process in the subcgroup that will trigger OOM and be killed but keep the main process
# outside the subcgroup to avoid a race condition where the kernel SIGKILLs the main process before systemd
# can process the OOM notification. With the main process still alive, systemd should have time to receive
# the OOM event and enter the 'oom-kill' state before the service exits.
(
    echo $BASHPID >/sys/fs/cgroup/system.slice/oom-kill.service/sub/cgroup.procs
    choom --adjust '+1000' -p $BASHPID
    echo f >/proc/sysrq-trigger
    exec sleep infinity
) &
wait $! || :
exec sleep infinity
EOF
    chmod +x /tmp/script.sh

    (! systemd-run --wait --unit oom-kill -p OOMPolicy=kill -p Delegate=yes -p DelegateSubgroup=init.scope /tmp/script.sh)
    # Test that an oom-kill in a delegated unit in a subcgroup with memory.oom.group=1 also results in the
    # oom-kill exit status.
    assert_eq "$(systemctl show oom-kill -P Result)" "oom-kill"
    assert_eq "$(systemctl show oom-kill -P OOMKills)" "1"
    systemctl reset-failed
}

testcase_oom_rulesets() {
    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    # Create a ruleset that triggers on any memory pressure with no delay
    mkdir -p /run/systemd/oomd/rules.d/
    cat >/run/systemd/oomd/rules.d/testrule.oomrule <<'EOF'
[Rule]
MemoryPressureAbove=0%
Action=kill-all
LastingSec=0
EOF

    systemctl reload systemd-oomd.service

    # Run a transient service with OOMRules=testrule that generates memory pressure
    (! systemd-run --wait --unit=TEST-55-OOMD-testrules \
        -p MemoryHigh=3M \
        -p OOMRules=testrule \
        stress-ng --timeout 3m --vm 10 --vm-bytes 50M --vm-keep)

    # Verify in the journal that the rule triggered
    journalctl --sync
    journalctl -u systemd-oomd.service --since "-2min" | grep "Rule 'testrule' conditions met" >/dev/null

    # clean up
    rm -f /run/systemd/oomd/rules.d/testrule.oomrule
    systemctl reload systemd-oomd.service
}

testcase_oom_rulesets_invalid_name() {
    # Invalid rule names must be rejected at property-set time (filename_is_valid check).
    # "foo/bar" contains a slash and "." and ".." are disallowed by filename_is_valid.
    set +e
    err=$(systemd-run --wait --unit=TEST-55-OOMD-badname1 -p 'OOMRules=foo/bar' true 2>&1)
    rc=$?
    set -e
    [[ $rc -ne 0 ]]
    echo "$err" | grep "Invalid rule name" >/dev/null

    set +e
    err=$(systemd-run --wait --unit=TEST-55-OOMD-badname2 -p 'OOMRules=.' true 2>&1)
    rc=$?
    set -e
    [[ $rc -ne 0 ]]
    echo "$err" | grep "Invalid rule name" >/dev/null
}

testcase_oom_rulesets_missing_warning() {
    # A unit that references a ruleset which does not exist must produce a
    # warn_missing_rulesets warning in oomd's journal (once, at subscription time).
    mkdir -p /run/systemd/oomd/rules.d/
    rm -f /run/systemd/oomd/rules.d/absentrule.oomrule
    systemctl reload systemd-oomd.service

    # Start a long-lived transient unit that references a ruleset that doesn't exist.
    systemd-run --unit=TEST-55-OOMD-missing --remain-after-exit \
        -p OOMRules=absentrule \
        sleep infinity

    # Give oomd a moment to receive the subscription, then verify the warning fires once.
    timeout 30 bash -c '
        until journalctl --sync && journalctl -u systemd-oomd.service --since "-1min" 2>/dev/null | grep "references undefined ruleset .absentrule." >/dev/null; do
            sleep 1
        done
    '

    # And when we now add the ruleset and reload, oomd must pick it up without
    # the unit needing to restart. Verify by checking for the debug-log line that
    # reports the ruleset was registered.
    cat >/run/systemd/oomd/rules.d/absentrule.oomrule <<'EOF'
[Rule]
SwapUsageMax=99%
Action=kill-all
LastingSec=0
EOF
    systemctl reload systemd-oomd.service

    journalctl --sync
    journalctl -u systemd-oomd.service --since "-1min" | grep "Registered ruleset: absentrule" >/dev/null

    # cleanup
    systemctl stop TEST-55-OOMD-missing.service
    rm -f /run/systemd/oomd/rules.d/absentrule.oomrule
    systemctl reload systemd-oomd.service
}

testcase_oom_rulesets_lasting_sec() {
    # A rule with LastingSec > 0 must NOT trigger during the waiting period.
    # Baseline proof: with the same workload but LastingSec=0 (testcase_oom_rulesets
    # above) oomd kills the unit within a couple of seconds, so an active unit after
    # ~6 s demonstrates LastingSec is being respected.
    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    mkdir -p /run/systemd/oomd/rules.d/
    cat >/run/systemd/oomd/rules.d/slowrule.oomrule <<'EOF'
[Rule]
MemoryPressureAbove=0%
Action=kill-all
LastingSec=1h
EOF

    systemctl reload systemd-oomd.service

    # Start the unit without --wait so we can check mid-run state. The
    # stress-ng timeout bounds the test if anything goes wrong.
    systemd-run --unit=TEST-55-OOMD-slowrule \
        -p MemoryHigh=3M \
        -p OOMRules=slowrule \
        stress-ng --timeout 15s --vm 10 --vm-bytes 50M --vm-keep

    # Wait long enough for oomd's 1s rule-check loop to evaluate the condition
    # many times. With LastingSec=1h the kill must not fire.
    sleep 6

    # Unit must still be active — if it were killed, Result= would be oom-kill.
    assert_eq "$(systemctl show TEST-55-OOMD-slowrule.service -P ActiveState)" "active"
    assert_eq "$(systemctl show TEST-55-OOMD-slowrule.service -P Result)" "success"

    systemctl stop TEST-55-OOMD-slowrule.service 2>/dev/null || true

    # cleanup
    rm -f /run/systemd/oomd/rules.d/slowrule.oomrule
    systemctl reload systemd-oomd.service
}

testcase_prekill_hook() {
    [[ "$STRESS_NG_BROKEN" == "1" ]] && { echo "stress-ng is broken on this host, skipping ${FUNCNAME[0]}"; return 0; }

    cat >/run/systemd/oomd.conf.d/99-oomd-prekill-test.conf <<'EOF'
[OOM]
PrekillHookTimeoutSec=3s
EOF

    # no hooks
    systemctl reload systemd-oomd.service
    ! systemctl start --wait TEST-55-OOMD-testbloat.service || exit 1

    # one hook
    mkdir -p /run/systemd/oomd.prekill.hook/
    socat -u UNIX-LISTEN:/run/systemd/oomd.prekill.hook/althook STDOUT >/tmp/oomd_event.json &
    ! systemctl start --wait TEST-55-OOMD-testbloat.service || exit 1
    [[ $(jq -r .method </tmp/oomd_event.json) = 'io.systemd.oom.Prekill.Notify' ]]

    rm -f /run/systemd/oomd.prekill.hook/* /tmp/oomd_event.json

    # many hooks
    for i in {1..4}; do
        socat -u "UNIX-LISTEN:/run/systemd/oomd.prekill.hook/althook$i" STDOUT >"/tmp/oomd_event$i.json" &
    done

    ! systemctl start --wait TEST-55-OOMD-testbloat.service || exit 1
    for j in /tmp/oomd_event*.json; do
        [[ $(jq -r .method <"$j") = 'io.systemd.oom.Prekill.Notify' ]]
    done
}

run_testcases

touch /testok
