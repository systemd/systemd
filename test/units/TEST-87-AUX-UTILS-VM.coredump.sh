#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Make sure the binary name fits into 15 characters
CORE_TEST_BIN="/tmp/test-dump"
CORE_TEST_UNPRIV_BIN="/tmp/test-usr-dump"
CORE_TEST_TID_BIN="/tmp/test-tid"
MAKE_DUMP_SCRIPT="/tmp/make-dump"
# Unset $PAGER so we don't have to use --no-pager everywhere
export PAGER=

at_exit() {
    rm -fv -- "$CORE_TEST_BIN" "$CORE_TEST_UNPRIV_BIN" "$CORE_TEST_TID_BIN" "$MAKE_DUMP_SCRIPT"
}

maybe_reload_coredumpd() {
    if systemctl -q is-active systemd-coredumpd.service; then
        systemctl reload systemd-coredumpd.service
    fi
}

(! systemd-detect-virt -cq)

trap at_exit EXIT

if /usr/lib/systemd/systemd-coredump --check-requirements && systemctl is-enabled systemd-coredumpd.service; then
    systemctl is-active systemd-coredumpd.service
fi

# Check that we're the ones to receive coredumps
if systemctl -q is-active systemd-coredumpd.service; then
    systemctl is-active systemd-coredump-register.service
    [[ -e /run/sysctl.d/60-coredump.conf ]]
    sysctl kernel.core_pattern | grep '@@/run/systemd/coredumpd/kernel'

    systemctl stop systemd-coredumpd.service
    (! systemctl is-active systemd-coredump-register.service)
    [[ ! -e /run/sysctl.d/60-coredump.conf ]]
    sysctl kernel.core_pattern | grep 'systemd-coredump'

    systemctl start systemd-coredumpd.service
    timeout 30 bash -xec 'until systemctl -q is-active systemd-coredump-register.service; do sleep 1; done'
    [[ -e /run/sysctl.d/60-coredump.conf ]]
    sysctl kernel.core_pattern | grep '@@/run/systemd/coredumpd/kernel'
else
    assert_eq "$(systemctl is-active systemd-coredumpd.service ||:)" "inactive"
    assert_eq "$(systemctl is-active systemd-coredump-register.service ||:)" "inactive"
    [[ ! -e /run/sysctl.d/60-coredump.conf ]]
    sysctl kernel.core_pattern | grep 'systemd-coredump'
fi

# Prepare "fake" binaries for coredumps, so we can properly exercise
# the matching stuff too
cp -vf /usr/lib/systemd/tests/unit-tests/manual/test-sleep "${CORE_TEST_BIN:?}"
cp -vf /usr/lib/systemd/tests/unit-tests/manual/test-sleep "${CORE_TEST_UNPRIV_BIN:?}"
# Simple script that spawns given "fake" binary and then kills it with
# given signal
cat >"${MAKE_DUMP_SCRIPT:?}" <<'EOF'
#!/usr/bin/env bash
set -ex

bin="${1:?}"
sig="${2:?}"

ulimit -c unlimited
"$bin" infinity &
pid=$!
# Sync with the "fake" binary, so we kill it once it's fully forked off,
# otherwise we might kill it during fork and kernel would then report
# "wrong" binary name (i.e. $MAKE_DUMP_SCRIPT instead of $CORE_TEST_BIN).
# In this case, wait until the "fake" binary (sleep in this case) enters
# the "interruptible sleep" state, at which point it should be ready
# to be sacrificed.
for _ in {0..9}; do
    read -ra self_stat <"/proc/$pid/stat"
    [[ "${self_stat[2]}" == S ]] && break
    sleep .5
done
kill -s "$sig" "$pid"
# This should always fail
! wait "$pid"
EOF
chmod +x "$MAKE_DUMP_SCRIPT"

# Privileged stuff
[[ "$(id -u)" -eq 0 ]]
# Trigger a couple of coredumps
"$MAKE_DUMP_SCRIPT" "$CORE_TEST_BIN" "SIGTRAP"
"$MAKE_DUMP_SCRIPT" "$CORE_TEST_BIN" "SIGABRT"
# In the tests we store the coredumps in journals, so let's generate a couple
# with Storage=external as well
mkdir -p /run/systemd/coredump.conf.d/
printf '[Coredump]\nStorage=external' >/run/systemd/coredump.conf.d/99-external.conf
maybe_reload_coredumpd
"$MAKE_DUMP_SCRIPT" "$CORE_TEST_BIN" "SIGTRAP"
"$MAKE_DUMP_SCRIPT" "$CORE_TEST_BIN" "SIGABRT"
# Wait a bit for the coredumps to get processed
timeout 30 bash -c "while [[ \$(coredumpctl list -q --no-legend $CORE_TEST_BIN | wc -l) -lt 4 ]]; do sleep 1; done"
OUT="$(coredumpctl list --field=COREDUMP_PID 'MESSAGE_ID=00000000000000000000000000000000')"
[[ -z "$OUT" ]]
rm -fv /run/systemd/coredump.conf.d/99-external.conf
maybe_reload_coredumpd

if cgroupfs_supports_user_xattrs; then
    # Make sure we can forward crashes back to containers
    CONTAINER="TEST-87-AUX-UTILS-VM-container"

    mkdir -p "/var/lib/machines/$CONTAINER"
    mkdir -p "/run/systemd/system/systemd-nspawn@$CONTAINER.service.d"
    # Bind-mounting /etc into the container kinda defeats the purpose of --volatile=,
    # but we need the ASan-related overrides scattered across /etc
    cat >"/run/systemd/system/systemd-nspawn@$CONTAINER.service.d/override.conf" <<EOF
[Service]
ExecStart=
ExecStart=systemd-nspawn --quiet --link-journal=try-guest --keep-unit --machine=%i --boot \
                         --volatile=yes --directory=/ --bind-ro=/etc --inaccessible=/etc/machine-id
EOF
    systemctl daemon-reload

    [[ "$(systemd-detect-virt)" == "qemu" ]] && TIMEOUT=120 || TIMEOUT=60

    machinectl start "$CONTAINER"
    timeout "$TIMEOUT" bash -xec "until systemd-run -M '$CONTAINER' -q --wait --pipe true; do sleep .5; done"

    [[ "$(systemd-run -M "$CONTAINER" -q --wait --pipe coredumpctl list -q --no-legend sleep | wc -l)" -eq 0 ]]
    machinectl copy-to "$CONTAINER" "$MAKE_DUMP_SCRIPT"
    systemd-run -M "$CONTAINER" -q --wait --pipe "$MAKE_DUMP_SCRIPT" "sleep" "SIGABRT"
    systemd-run -M "$CONTAINER" -q --wait --pipe "$MAKE_DUMP_SCRIPT" "sleep" "SIGTRAP"
    # Wait a bit for the coredumps to get processed
    timeout 30 bash -c "while [[ \$(systemd-run -M $CONTAINER -q --wait --pipe coredumpctl list -q --no-legend sleep | wc -l) -lt 2 ]]; do sleep 1; done"

    machinectl stop "$CONTAINER"
    rm -rf "/var/lib/machines/$CONTAINER"
    unset CONTAINER
fi

coredumpctl
SYSTEMD_LOG_LEVEL=debug coredumpctl
coredumpctl --help
coredumpctl --version
coredumpctl --no-pager --no-legend
coredumpctl --no-pager --no-legend --full
coredumpctl --all
coredumpctl -1
coredumpctl -n 1
coredumpctl --reverse
coredumpctl -F COREDUMP_EXE
coredumpctl --json=short | jq
coredumpctl --json=pretty | jq
coredumpctl --json=off
coredumpctl --root=/
coredumpctl --directory=/var/log/journal
coredumpctl --file="/var/log/journal/$(</etc/machine-id)"/*.journal
coredumpctl --since=@0
coredumpctl --since=yesterday --until=tomorrow
(! coredumpctl --since=tomorrow -1)
(! coredumpctl info --since=tomorrow)
(! coredumpctl dump --since=tomorrow -o /dev/null)
(! coredumpctl debug --debugger=/bin/true --since=tomorrow)
(! coredumpctl --until=@0 -1)
(! coredumpctl info --until=@0)
(! coredumpctl dump --until=@0 -o /dev/null)
(! coredumpctl debug --debugger=/bin/true --until=@0)
# Date bounds must preserve the implicit -1 for info without matches.
coredumpctl info --since=@0 --until=tomorrow --json=short | jq -se 'length == 1'
# We should have a couple of externally stored coredumps
coredumpctl --field=COREDUMP_FILENAME | tee /tmp/coredumpctl.out
grep "/var/lib/systemd/coredump/core" /tmp/coredumpctl.out
rm -f /tmp/coredumpctl.out

coredumpctl info
coredumpctl info "$CORE_TEST_BIN"
coredumpctl info "$CORE_TEST_BIN" --full
coredumpctl info /foo /bar/ /baz "$CORE_TEST_BIN"
coredumpctl info "${CORE_TEST_BIN##*/}"
coredumpctl info foo bar baz "${CORE_TEST_BIN##*/}"
coredumpctl info COREDUMP_EXE="$CORE_TEST_BIN"
coredumpctl info COREDUMP_EXE=aaaaa COREDUMP_EXE= COREDUMP_EXE="$CORE_TEST_BIN"
# JSON output for info subcommand (issue #38844)
coredumpctl info --json=short "$CORE_TEST_BIN" | jq
coredumpctl info --json=pretty "$CORE_TEST_BIN" | jq
coredumpctl info --json=off "$CORE_TEST_BIN"
# Verify that mandatory fields are present and have valid values across all matching entries
coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'length > 0'
coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'all(.[]; .PID > 0)'
coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'all(.[]; .Signal > 0)'
coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'all(.[]; has("Executable"))'
coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'all(.[]; has("Command"))'
coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'all(.[]; has("Storage"))'

# Check that COREDUMP_TID= is present and displayed by coredumpctl info
coredumpctl info "$CORE_TEST_BIN" | grep "TID:" >/dev/null
# Check the field is queryable in the journal
coredumpctl -F COREDUMP_TID

# Check that a multithreaded process crashing sets COREDUMP_TID and
# COREDUMP_THREAD_NAME correctly
cp -vf /usr/lib/systemd/tests/unit-tests/manual/test-coredump-thread "${CORE_TEST_TID_BIN:?}"
(
    ulimit -c unlimited
    for mode in main thread; do
        # 128 + SIGABRT
        assert_rc 134 "$CORE_TEST_TID_BIN" "$mode"
    done
)
timeout 30 bash -c "until [[ \$(coredumpctl list -q --no-legend $CORE_TEST_TID_BIN | wc -l) -ge 2 ]]; do sleep .2; done"
coredumpctl info --json=short "$CORE_TEST_TID_BIN" |
    jq -se 'any(.[]; (.CommandLine | endswith(" main")) and
                     .TID == .PID and .ThreadName == "test-tid-main") and
            any(.[]; (.CommandLine | endswith(" thread")) and
                     .TID != .PID and .ThreadName == "test-tid-thread")'

# Test cases for Coredump ID
LATEST_ID=$(coredumpctl list -1 --json=short "$CORE_TEST_BIN" | jq -r '.[0].id')
[[ -n "$LATEST_ID" ]]
[[ "$LATEST_ID" != null ]]
# Test with explicit COREDUMP_ID= field
coredumpctl list COREDUMP_ID="$LATEST_ID" | grep "$LATEST_ID" >/dev/null
coredumpctl info COREDUMP_ID="$LATEST_ID" | grep --fixed-strings "ID: $LATEST_ID" >/dev/null
coredumpctl info --json=short COREDUMP_ID="$LATEST_ID" | jq -e ".ID == \"$LATEST_ID\""
coredumpctl info --json=pretty COREDUMP_ID="$LATEST_ID" | jq -e ".ID == \"$LATEST_ID\""
# Test with bare UUID (without COREDUMP_ID= prefix)
coredumpctl info "$LATEST_ID" | grep --fixed-strings "ID: $LATEST_ID" >/dev/null
coredumpctl info --json=short "$LATEST_ID" | jq -e ".ID == \"$LATEST_ID\""
# Test with dashed UUID format
LATEST_ID_DASHED="${LATEST_ID:0:8}-${LATEST_ID:8:4}-${LATEST_ID:12:4}-${LATEST_ID:16:4}-${LATEST_ID:20:12}"
coredumpctl info "$LATEST_ID_DASHED" | grep --fixed-strings "ID: $LATEST_ID" >/dev/null
coredumpctl info --json=short "$LATEST_ID_DASHED" | jq -e ".ID == \"$LATEST_ID\""

# If COREDUMP_CODE= is present, check that the expected code is SI_USER (0).
if coredumpctl -F COREDUMP_CODE | grep "^0$" >/dev/null; then
    coredumpctl info "$CORE_TEST_BIN" | grep --fixed-strings "Signal: 5 (TRAP) si_code: SI_USER" >/dev/null
    coredumpctl info --json=short "$CORE_TEST_BIN" | jq -se 'any(.[]; .SignalCode == 0)'
fi

coredumpctl debug --debugger=/bin/true "$CORE_TEST_BIN"
SYSTEMD_DEBUGGER=/bin/true coredumpctl debug "$CORE_TEST_BIN"
coredumpctl debug --debugger=/bin/true --debugger-arguments="-this --does --not 'do anything' -a -t --all" "${CORE_TEST_BIN##*/}"

coredumpctl dump "$CORE_TEST_BIN" >/tmp/core.redirected
test -s /tmp/core.redirected
coredumpctl dump -o /tmp/core.output "${CORE_TEST_BIN##*/}"
test -s /tmp/core.output
rm -f /tmp/core.{output,redirected}

# Unprivileged stuff
# Related issue: https://github.com/systemd/systemd/issues/26912
UNPRIV_CMD=(systemd-run --user --wait --pipe -M "testuser@.host" -E SYSTEMD_PAGER --)
# Trigger a couple of coredumps as an unprivileged user
"${UNPRIV_CMD[@]}" "$MAKE_DUMP_SCRIPT" "$CORE_TEST_UNPRIV_BIN" "SIGTRAP"
"${UNPRIV_CMD[@]}" "$MAKE_DUMP_SCRIPT" "$CORE_TEST_UNPRIV_BIN" "SIGABRT"
# In the tests we store the coredumps in journals, so let's generate a couple
# with Storage=external as well
mkdir -p /run/systemd/coredump.conf.d/
printf '[Coredump]\nStorage=external' >/run/systemd/coredump.conf.d/99-external.conf
maybe_reload_coredumpd
"${UNPRIV_CMD[@]}" "$MAKE_DUMP_SCRIPT" "$CORE_TEST_UNPRIV_BIN" "SIGTRAP"
"${UNPRIV_CMD[@]}" "$MAKE_DUMP_SCRIPT" "$CORE_TEST_UNPRIV_BIN" "SIGABRT"
# Wait a bit for the coredumps to get processed
timeout 30 bash -c "while [[ \$(coredumpctl list -q --no-legend $CORE_TEST_UNPRIV_BIN | wc -l) -lt 4 ]]; do sleep 1; done"
rm -fv /run/systemd/coredump.conf.d/99-external.conf
maybe_reload_coredumpd

# root should see coredumps from both binaries
coredumpctl info "$CORE_TEST_UNPRIV_BIN"
coredumpctl info "${CORE_TEST_UNPRIV_BIN##*/}"
# The test user should see only their own coredumps
"${UNPRIV_CMD[@]}" coredumpctl
"${UNPRIV_CMD[@]}" coredumpctl info "$CORE_TEST_UNPRIV_BIN"
"${UNPRIV_CMD[@]}" coredumpctl info "${CORE_TEST_UNPRIV_BIN##*/}"
# Verify JSON output for unprivileged coredumps
"${UNPRIV_CMD[@]}" coredumpctl info --json=short "$CORE_TEST_UNPRIV_BIN" | jq
(! "${UNPRIV_CMD[@]}" coredumpctl info --all "$CORE_TEST_BIN")
(! "${UNPRIV_CMD[@]}" coredumpctl info --all "${CORE_TEST_BIN##*/}")
# We should have a couple of externally stored coredumps
"${UNPRIV_CMD[@]}" coredumpctl --field=COREDUMP_FILENAME | tee /tmp/coredumpctl.out
grep "/var/lib/systemd/coredump/core" /tmp/coredumpctl.out
rm -f /tmp/coredumpctl.out

"${UNPRIV_CMD[@]}" coredumpctl debug --debugger=/bin/true "$CORE_TEST_UNPRIV_BIN"
"${UNPRIV_CMD[@]}" coredumpctl debug --debugger=/bin/true --debugger-arguments="-this --does --not 'do anything' -a -t --all" "${CORE_TEST_UNPRIV_BIN##*/}"

"${UNPRIV_CMD[@]}" coredumpctl dump "$CORE_TEST_UNPRIV_BIN" >/tmp/core.redirected
test -s /tmp/core.redirected
"${UNPRIV_CMD[@]}" coredumpctl dump -o /tmp/core.output "${CORE_TEST_UNPRIV_BIN##*/}"
test -s /tmp/core.output
rm -f /tmp/core.{output,redirected}
(! "${UNPRIV_CMD[@]}" coredumpctl dump "$CORE_TEST_BIN" >/dev/null)

# Entries referencing files outside of /var/lib/systemd/coredump/ must still be listed, but not be operated on
echo "not a core file" >/tmp/outside-core
ln -s /tmp/outside-core /tmp/outside-core-symlink
i=0
for path in \
    /tmp/outside-core \
    /tmp/outside-core-symlink \
    /var/lib/systemd/coredump/../../../../tmp/outside-core \
    /var/lib/systemd/coredump/ \
    var/lib/systemd/coredump/core.foo; do

    i=$((i + 1))
    "${UNPRIV_CMD[@]}" logger --journald <<EOF
MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1
MESSAGE=Process 4711 (test-path-$i) dumped core.
COREDUMP_PID=4711
COREDUMP_UID=$(id -u testuser)
COREDUMP_GID=$(id -g testuser)
COREDUMP_SIGNAL=11
COREDUMP_COMM=test-path-$i
COREDUMP_EXE=/tmp/test-dump
COREDUMP_FILENAME=$path
EOF
    timeout 30 bash -c "until coredumpctl list -q --no-legend COREDUMP_COMM=test-path-$i; do sleep .5; done"
    coredumpctl list --json=short "COREDUMP_COMM=test-path-$i" | jq -e '.[0].corefile == "error"'
    coredumpctl info --json=short "COREDUMP_COMM=test-path-$i" | jq -e '.Storage == "error" and (has("DiskSize") | not)'
    coredumpctl info "COREDUMP_COMM=test-path-$i"
    (! coredumpctl dump "COREDUMP_COMM=test-path-$i" >/tmp/core.redirected)
    (! grep "not a core file" /tmp/core.redirected)
    (! coredumpctl debug --debugger=/bin/true "COREDUMP_COMM=test-path-$i")
done
rm -f /tmp/outside-core /tmp/outside-core-symlink /tmp/core.redirected

# Control characters in journal fields must be escaped on output
ESC=$'\x1b'
"${UNPRIV_CMD[@]}" logger --journald <<EOF
MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1
MESSAGE=Process 4712 (test-escape) ${ESC}[31mdumped${ESC}[0m core.
COREDUMP_PID=4712
COREDUMP_UID=$(id -u testuser)
COREDUMP_GID=$(id -g testuser)
COREDUMP_SIGNAL=11
COREDUMP_COMM=test-escape${ESC}[31mred
COREDUMP_EXE=/tmp/${ESC}[31mred/test-dump
COREDUMP_HOSTNAME=host${ESC}[31mred
EOF
timeout 30 bash -c "until coredumpctl list -q --no-legend COREDUMP_PID=4712; do sleep .5; done"
for args in "list" "info" "list --field=COREDUMP_COMM" "list --field=MESSAGE"; do
    # shellcheck disable=SC2086
    SYSTEMD_COLORS=0 coredumpctl $args COREDUMP_PID=4712 >/tmp/coredumpctl.out
    grep --fixed-strings '\x1b[31m' /tmp/coredumpctl.out
    (! grep --fixed-strings "$ESC" /tmp/coredumpctl.out)
done
# In JSON mode the original value must be retained
coredumpctl list --json=short COREDUMP_PID=4712 | jq -e '.[0].exe == "/tmp/\u001b[31mred/test-dump"'
coredumpctl info --json=short COREDUMP_PID=4712 | jq -e '.Command == "test-escape\u001b[31mred"'
rm -f /tmp/coredumpctl.out

# A root process that only changes its real UID to an unprivileged user remains dumpable, but its core dump
# must not be made accessible to that user, neither via the core file nor via the journal.
TESTUSER_UID="$(id -u testuser)"
printf '[Coredump]\nStorage=external' >/run/systemd/coredump.conf.d/99-external.conf
maybe_reload_coredumpd
(
    ulimit -c unlimited
    python3 -c "
import os, signal
with open('/proc/self/comm', 'w') as f:
    f.write('test-ruid-dump')
os.setresuid($TESTUSER_UID, 0, 0)
os.kill(os.getpid(), signal.SIGSEGV)
"
) || :
timeout 30 bash -c "until [[ \$(coredumpctl list -q --no-legend COREDUMP_COMM=test-ruid-dump | wc -l) -ge 1 ]]; do sleep 1; done"
rm -fv /run/systemd/coredump.conf.d/99-external.conf
maybe_reload_coredumpd
coredumpctl info COREDUMP_COMM=test-ruid-dump
assert_eq "$(coredumpctl list -1 --field=COREDUMP_UID COREDUMP_COMM=test-ruid-dump)" "$TESTUSER_UID"
RUID_CORE="$(coredumpctl list -1 --field=COREDUMP_FILENAME COREDUMP_COMM=test-ruid-dump)"
test -s "$RUID_CORE"
(! "${UNPRIV_CMD[@]}" cat "$RUID_CORE" >/dev/null)
(! "${UNPRIV_CMD[@]}" coredumpctl info COREDUMP_COMM=test-ruid-dump)
(! "${UNPRIV_CMD[@]}" coredumpctl dump COREDUMP_COMM=test-ruid-dump >/dev/null)

# Same, but without a core file (RLIMIT_CORE=0), so that only the checks that do not need the core file
# apply: the metadata must not end up in the user's journal either.
(
    ulimit -c 0
    python3 -c "
import os, signal
with open('/proc/self/comm', 'w') as f:
    f.write('test-ruid-nocd')
os.setresuid($TESTUSER_UID, 0, 0)
os.kill(os.getpid(), signal.SIGSEGV)
"
) || :
timeout 30 bash -c "until [[ \$(coredumpctl list -q --no-legend COREDUMP_COMM=test-ruid-nocd | wc -l) -ge 1 ]]; do sleep 1; done"
coredumpctl info COREDUMP_COMM=test-ruid-nocd
assert_eq "$(coredumpctl list -1 --field=COREDUMP_UID COREDUMP_COMM=test-ruid-nocd)" "$TESTUSER_UID"
(! "${UNPRIV_CMD[@]}" coredumpctl info COREDUMP_COMM=test-ruid-nocd)

# Counter-check: a plain process of the user without a core file must still get access to the metadata
"${UNPRIV_CMD[@]}" bash -c "
ulimit -c 0
python3 -c \"
import os, signal
with open('/proc/self/comm', 'w') as f:
    f.write('test-user-nocd')
os.kill(os.getpid(), signal.SIGSEGV)
\"
" || :
timeout 30 bash -c "until [[ \$(coredumpctl list -q --no-legend COREDUMP_COMM=test-user-nocd | wc -l) -ge 1 ]]; do sleep 1; done"
assert_eq "$(coredumpctl list -1 --field=COREDUMP_UID COREDUMP_COMM=test-user-nocd)" "$TESTUSER_UID"
"${UNPRIV_CMD[@]}" coredumpctl info COREDUMP_COMM=test-user-nocd

# Crashes a python process that sets its comm name to $1, invoked via the command line in the remaining
# arguments, with Storage=external, and checks that the core file is not accessible to the process' owner.
crash_and_check_restricted() {
    local comm="${1:?}"
    shift

    printf '[Coredump]\nStorage=external' >/run/systemd/coredump.conf.d/99-external.conf
    maybe_reload_coredumpd
    # Use -I so that python doesn't look up the user record of the UID (which might not exist and hence
    # pull in nss-systemd, which in sanitizer builds installs a SIGSEGV handler that swallows the crash),
    # and turn off ASan's SIGSEGV handling for good measure. If the ASan runtime gets loaded anyway (via a
    # user record lookup of the UID somewhere along the way), it by default also lowers the soft
    # RLIMIT_CORE to 1, which makes the kernel skip the core dump. Hence turn that off too, and raise the
    # soft limit again in case it was already lowered before we got to set ASAN_OPTIONS.
    "$@" env ASAN_OPTIONS=handle_segv=0:disable_coredump=0 \
        bash -c 'ulimit -c unlimited && exec "$@"' bash python3 -I -c "
import os, signal
with open('/proc/self/comm', 'w') as f:
    f.write('$comm')
os.kill(os.getpid(), signal.SIGSEGV)
" || :
    timeout 30 bash -c "until [[ \$(coredumpctl list -q --no-legend COREDUMP_COMM=$comm | wc -l) -ge 1 ]]; do sleep 1; done"
    rm -fv /run/systemd/coredump.conf.d/99-external.conf
    maybe_reload_coredumpd

    coredumpctl info COREDUMP_COMM="$comm"
    local uid core
    uid="$(coredumpctl list -1 --field=COREDUMP_UID COREDUMP_COMM="$comm")"
    core="$(coredumpctl list -1 --field=COREDUMP_FILENAME COREDUMP_COMM="$comm")"
    test -s "$core"
    # Use setpriv rather than --uid=, as the latter requires a user record for the UID
    (! systemd-run --wait --pipe -p LimitCORE=0 -- \
        setpriv --reuid="$uid" --regid="$uid" --clear-groups cat "$core" >/dev/null)
}

RUN_AS_TESTUSER=(systemd-run --wait --pipe --uid=testuser -p LimitCORE=infinity)

# A process that holds capabilities must not get access to its core dump
crash_and_check_restricted test-caps-dump "${RUN_AS_TESTUSER[@]}" -p AmbientCapabilities=CAP_NET_RAW --
(! "${UNPRIV_CMD[@]}" coredumpctl info COREDUMP_COMM=test-caps-dump)

# Neither does a process in a different user namespace
if "${RUN_AS_TESTUSER[@]}" -- unshare --user --map-current-user true; then
    crash_and_check_restricted test-userns-dmp "${RUN_AS_TESTUSER[@]}" -- unshare --user --map-current-user
    (! "${UNPRIV_CMD[@]}" coredumpctl info COREDUMP_COMM=test-userns-dmp)
fi

# Nor does a process running under a container UID
crash_and_check_restricted test-cntr-dump systemd-run --wait --pipe -p LimitCORE=infinity -- \
    setpriv --reuid=524288 --regid=524288 --clear-groups

# --backtrace mode
# Pass one of the existing journal coredump records to systemd-coredump.
# Use our PID as the source to be able to create a PIDFD and to make matching easier.
# systemd-coredump args: PID UID GID SIGNUM TIMESTAMP CORE_SOFT_RLIMIT [HOSTNAME]
journalctl -b -n 1 --output=export --output-fields=MESSAGE,COREDUMP COREDUMP_EXE="/usr/bin/test-dump" |
    /usr/lib/systemd/systemd-coredump --backtrace $$ 0 0 6 1679509900 12345
journalctl -b -n 1 --output=export --output-fields=MESSAGE,COREDUMP COREDUMP_EXE="/usr/bin/test-dump" |
    /usr/lib/systemd/systemd-coredump --backtrace $$ 0 0 6 1679509901 12345 mymachine
journalctl -b -n 1 --output=export --output-fields=MESSAGE,COREDUMP COREDUMP_EXE="/usr/bin/test-dump" |
    /usr/lib/systemd/systemd-coredump --backtrace $$ 0 0 6 1679509902 12345 youmachine 1
# Wait a bit for the coredumps to get processed
timeout 30 bash -c "while [[ \$(coredumpctl list -q --no-legend $$ | wc -l) -lt 3 ]]; do sleep 1; done"
OUT="$(coredumpctl list --field=MESSAGE_ID 'MESSAGE_ID=1f4e0a44a88649939aaea34fc6da8c95' | sort -u)"
[[ "$OUT" == "1f4e0a44a88649939aaea34fc6da8c95" ]]
coredumpctl info $$
coredumpctl info COREDUMP_TIMESTAMP=1679509900000000
coredumpctl info COREDUMP_TIMESTAMP=1679509901000000
coredumpctl info COREDUMP_HOSTNAME="mymachine"
coredumpctl info COREDUMP_TIMESTAMP=1679509902000000
coredumpctl info COREDUMP_HOSTNAME="youmachine"
coredumpctl info COREDUMP_DUMPABLE="1"
# Verify that backtrace entries have COREDUMP_ID set
coredumpctl info --json=short COREDUMP_TIMESTAMP=1679509900000000 | jq -e '.ID != null'
coredumpctl info --json=short COREDUMP_TIMESTAMP=1679509901000000 | jq -e '.ID != null'
coredumpctl info --json=short COREDUMP_TIMESTAMP=1679509902000000 | jq -e '.ID != null'
# Verify that backtrace entries can be queried by ID
BACKTRACE_ID=$(coredumpctl list -n 1 --json=short COREDUMP_TIMESTAMP=1679509900000000 | jq -r '.[0].id')
coredumpctl info "$BACKTRACE_ID" | grep --fixed-strings "ID: $BACKTRACE_ID" >/dev/null

# This used to cause a stack overflow
systemd-run -t --property CoredumpFilter=all ls /tmp
systemd-run -t --property CoredumpFilter=default ls /tmp

(! coredumpctl --hello-world)
(! coredumpctl -n 0)
(! coredumpctl -n -1)
(! coredumpctl --file=/dev/null)
(! coredumpctl --since=0)
(! coredumpctl --until='')
(! coredumpctl --since=today --until=yesterday)
(! coredumpctl --directory=/ --root=/)
(! coredumpctl --json=foo)
(! coredumpctl -F foo -F bar)
(! coredumpctl list 0)
(! coredumpctl list -- -1)
(! coredumpctl list '')
(! coredumpctl info /../.~=)
(! coredumpctl info '')
(! coredumpctl dump --output=/dev/full "$CORE_TEST_BIN")
(! coredumpctl dump --output=/dev/null --output=/dev/null "$CORE_TEST_BIN")
(! coredumpctl debug --debugger=/bin/false)
(! coredumpctl debug --debugger=/bin/true --debugger-arguments='"')

# Test for EnterNamespace= feature
#
# dwfl_set_sysroot() is supported only in libdw-0.192 or newer.
#
# FIXME: drop the objdump call once https://github.com/systemd/systemd/pull/39268#issuecomment-3390745718 is
#        addressed
if pkgconf --atleast-version 0.192 libdw &&
    objdump -h -j .gnu_debugdata -j .debug_info /usr/lib/systemd/tests/unit-tests/manual/test-coredump-stacktrace; then
    MAKE_STACKTRACE_DUMP="/tmp/make-stacktrace-dump"

    # Simple script that mounts tmpfs on /tmp/ and copies the crashing test binary there, which in
    # combination with `unshare --mount` ensures the "outside" systemd-coredump process won't be able to
    # access the crashed binary (and hence won't be able to symbolize its stacktrace) unless
    # EnterNamespace=yes is used
    cat >"$MAKE_STACKTRACE_DUMP" <<'EOF'
#!/usr/bin/bash -eux

TARGET="/tmp/${1:?}"
EC=0

# "Unhide" debuginfo in the namespace (see the comment below)
test -d /usr/lib/debug/ && umount /usr/lib/debug/

mount -t tmpfs tmpfs /tmp/
cp /usr/lib/systemd/tests/unit-tests/manual/test-coredump-stacktrace "$TARGET"

$TARGET || EC=$?
if [[ $EC -ne 139 ]]; then
    echo >&2 "$TARGET didn't crash, this shouldn't happen"
    exit 1
fi

exit 0
EOF
    chmod +x "$MAKE_STACKTRACE_DUMP"

    # Since the test-coredump-stacktrace binary is built together with rest of the systemd its debug symbols
    # might be part of debuginfo packages (if supported & built), and libdw will then use them to symbolize
    # the stacktrace even if it doesn't have access to the original crashing binary. Let's make the test
    # simpler and just "hide" the debuginfo data, so libdw is forced to access the target namespace to get
    # the necessary symbols
    test -d /usr/lib/debug/ && mount -t tmpfs tmpfs /usr/lib/debug/

    mkdir -p /run/systemd/coredump.conf.d/
    printf '[Coredump]\nEnterNamespace=no' >/run/systemd/coredump.conf.d/99-enter-namespace.conf
    maybe_reload_coredumpd

    unshare --pid --fork --mount-proc --mount --uts --ipc --net "$MAKE_STACKTRACE_DUMP" "test-stacktrace-not-symbolized"
    timeout 30 bash -c "until coredumpctl list -q --no-legend /tmp/test-stacktrace-not-symbolized; do sleep .2; done"
    coredumpctl info /tmp/test-stacktrace-not-symbolized | tee /tmp/not-symbolized.log
    (! grep -E "#[0-9]+ .* main " /tmp/not-symbolized.log)
    (! grep -E "#[0-9]+ .* foo " /tmp/not-symbolized.log)
    (! grep -E "#[0-9]+ .* bar " /tmp/not-symbolized.log)
    (! grep -E "#[0-9]+ .* baz " /tmp/not-symbolized.log)

    printf '[Coredump]\nEnterNamespace=yes' >/run/systemd/coredump.conf.d/99-enter-namespace.conf
    maybe_reload_coredumpd
    unshare --pid --fork --mount-proc --mount --uts --ipc --net "$MAKE_STACKTRACE_DUMP" "test-stacktrace-symbolized"
    timeout 30 bash -c "until coredumpctl list -q --no-legend /tmp/test-stacktrace-symbolized; do sleep .2; done"
    coredumpctl info /tmp/test-stacktrace-symbolized | tee /tmp/symbolized.log
    grep -E "#[0-9]+ .* main " /tmp/symbolized.log
    grep -E "#[0-9]+ .* foo " /tmp/symbolized.log
    grep -E "#[0-9]+ .* bar " /tmp/symbolized.log
    grep -E "#[0-9]+ .* baz " /tmp/symbolized.log

    test -d /usr/lib/debug/ && umount /usr/lib/debug/
    rm -f "$MAKE_STACKTRACE_DUMP" /run/systemd/coredump.conf.d/99-enter-namespace.conf /tmp/{not-,}symbolized.log
    maybe_reload_coredumpd
else
    echo "libdw doesn't not support setting sysroot, skipping EnterNamespace= test"
fi
