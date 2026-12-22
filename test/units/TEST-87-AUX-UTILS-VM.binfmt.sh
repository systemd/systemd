#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Tests that systemd-binfmt registers the bpf-backed binfmt_misc handlers it finds as BPF objects in the
# binfmt-bpf.d directories. The test handler claims the files that start with "SDTEST" and runs them with
# /usr/bin/echo, so running such a file prints its path and arguments if and only if the handler is in use.

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

BINFMT_BIN="/usr/lib/systemd/systemd-binfmt"
HANDLER="sdtest"
OBJECT="/usr/lib/systemd/tests/testdata/test-binfmt/$HANDLER.bpf.o"
RUNTIME_DIR="/run/systemd/binfmt-bpf.d"
STATE_DIR="/var/lib/systemd/binfmt-bpf.d"
BINFMT_MISC="/proc/sys/fs/binfmt_misc"
WORK_DIR="$(mktemp -d)"

at_exit() {
    set +e

    rm -rf "$WORK_DIR"
    rm -f "$RUNTIME_DIR"/sd*.bpf.o "$STATE_DIR/$HANDLER.bpf.o"

    # Flush the rules of the test and register the configured ones again
    "$BINFMT_BIN"
}

(! systemd-detect-virt -cq)

if [[ ! -f "$OBJECT" ]]; then
    echo "Test handler was not built, skipping"
    exit 77
fi

trap at_exit EXIT

mkdir -p "$RUNTIME_DIR" "$STATE_DIR"
cp "$OBJECT" "$RUNTIME_DIR/"

# The rule of an object is shown without registering anything
"$BINFMT_BIN" --cat-config --no-pager | tee /tmp/out.log
grep -F "$RUNTIME_DIR/$HANDLER.bpf.o" /tmp/out.log
grep -x ":$HANDLER:B::::$HANDLER:" /tmp/out.log

# The kfuncs for the handlers only exist in a kernel built with CONFIG_BINFMT_MISC_BPF. Without them the
# object is skipped with a notice, so that shipping one does not fail the service on older kernels.
if ! grep -w bpf_binprm_set_interp /proc/kallsyms >/dev/null; then
    "$BINFMT_BIN" |& tee /tmp/out.log
    grep "skipping BPF objects" /tmp/out.log
    [[ ! -e "$BINFMT_MISC/$HANDLER" ]]

    echo "Kernel does not support bpf-backed binfmt_misc handlers, skipping the rest"
    exit 0
fi

printf 'SDTEST\n' >"$WORK_DIR/hello"
chmod +x "$WORK_DIR/hello"

# A full run registers the handler and a rule for it
systemctl restart systemd-binfmt.service
grep -x "enabled" "$BINFMT_MISC/$HANDLER"
grep -x "bpf $HANDLER" "$BINFMT_MISC/$HANDLER"
assert_eq "$("$WORK_DIR/hello" world)" "$WORK_DIR/hello world"

# The rule keeps the handler alive on its own, so a second full run can register the handler again
"$BINFMT_BIN"
assert_eq "$("$WORK_DIR/hello")" "$WORK_DIR/hello"

# A mask in a directory of higher priority disables the object
ln -s /dev/null "$STATE_DIR/$HANDLER.bpf.o"
"$BINFMT_BIN" --cat-config --no-pager | tee /tmp/out.log
(! grep -F "$HANDLER" /tmp/out.log)
"$BINFMT_BIN"
[[ ! -e "$BINFMT_MISC/$HANDLER" ]]
(! "$WORK_DIR/hello")
"$BINFMT_BIN" "$HANDLER.bpf.o"
[[ ! -e "$BINFMT_MISC/$HANDLER" ]]
rm "$STATE_DIR/$HANDLER.bpf.o"

# An object named on the command line is registered without flushing the other rules
echo ":sdtest-static:M::SDSTATIC::/usr/bin/true:" >"$BINFMT_MISC/register"
"$BINFMT_BIN" "$HANDLER.bpf.o"
[[ -e "$BINFMT_MISC/sdtest-static" ]]
grep -x "bpf $HANDLER" "$BINFMT_MISC/$HANDLER"
assert_eq "$("$WORK_DIR/hello")" "$WORK_DIR/hello"

# Naming the object again, by path this time, replaces its rule
"$BINFMT_BIN" "$RUNTIME_DIR/$HANDLER.bpf.o"
grep -x "bpf $HANDLER" "$BINFMT_MISC/$HANDLER"
assert_eq "$("$WORK_DIR/hello")" "$WORK_DIR/hello"

# The file name has to be a valid handler name
cp "$OBJECT" "$RUNTIME_DIR/sdtest_name_is_too_long.bpf.o"
(! "$BINFMT_BIN" sdtest_name_is_too_long.bpf.o)
[[ ! -e "$BINFMT_MISC/sdtest_name_is_too_long" ]]
rm "$RUNTIME_DIR/sdtest_name_is_too_long.bpf.o"

# The file name has to be the name the object sets for its handler
cp "$OBJECT" "$RUNTIME_DIR/sdother.bpf.o"
(! "$BINFMT_BIN" sdother.bpf.o)
[[ ! -e "$BINFMT_MISC/sdother" ]]
rm "$RUNTIME_DIR/sdother.bpf.o"

# Unregistering removes the rule and with it the handler
"$BINFMT_BIN" --unregister
[[ ! -e "$BINFMT_MISC/$HANDLER" ]]
(! "$WORK_DIR/hello")
