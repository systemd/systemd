#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2235
set -eux
set -o pipefail

export SYSTEMD_LOG_LEVEL=debug

kernel_install="${1:?}"
loaderentry_install="${2:?}"
uki_copy_install="${3:?}"
ukify="${4:-}"
ukify_install="${5:-}"
test_ukify_install="${6:-}"
boot_stub="${7:-}"
if [[ -d "${PROJECT_BUILD_ROOT:-}" ]]; then
    bootctl="${PROJECT_BUILD_ROOT}/bootctl"
else
    bootctl=
fi

D="$(mktemp --tmpdir --directory "test-kernel-install.XXXXXXXXXX")"

# shellcheck disable=SC2064
trap "rm -rf '$D'" EXIT INT QUIT PIPE
mkdir -p "$D/boot"
mkdir -p "$D/efi"
mkdir -p "$D/sources"

echo 'buzy image' >"$D/sources/linux"
echo 'the initrd' >"$D/sources/initrd"
echo 'the-token' >"$D/sources/entry-token"

cat >"$D/sources/cmdline" <<EOF
opt1
# commented line
opt2
EOF

cat >"$D/sources/install.conf" <<EOF
layout=bls
initrd_generator=none
# those are overridden by envvars
BOOT_ROOT="$D/badboot"
MACHINE_ID=badbadbadbadbadbad6abadbadbadbad
EOF

# Create a 'devicetree' config file that points to a fake dtb file
echo 'subdir/whatever.dtb' >"$D/sources/devicetree"
mkdir "$D/sources/subdir"
echo 'DTBDTBDTBDTB' >"$D/sources/subdir/whatever.dtb"

export KERNEL_INSTALL_CONF_ROOT="$D/sources"
# We "install" multiple plugins, but control which ones will be active via install.conf.
KERNEL_INSTALL_PLUGINS="'${loaderentry_install}' '${uki_copy_install}'"
if [[ -n "$ukify_install" ]]; then
    # shellcheck disable=SC2089
    KERNEL_INSTALL_PLUGINS="'${ukify_install}' $KERNEL_INSTALL_PLUGINS"
fi
# shellcheck disable=SC2090
export KERNEL_INSTALL_PLUGINS
export BOOT_ROOT="$D/boot"
export BOOT_MNT="$D/boot"
export MACHINE_ID='3e0484f3634a418b8e6a39e8828b03e3'
export KERNEL_INSTALL_UKIFY="$ukify"
export KERNEL_INSTALL_BOOT_STUB="$boot_stub"
export KERNEL_INSTALL_READ_MACHINE_INFO="no"
export KERNEL_INSTALL_BYPASS="no"

# Test type#1 installation
"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"

entry="$BOOT_ROOT/loader/entries/the-token-1.1.1.conf"
test -f "$entry"
grep -qE '^title ' "$entry"
grep -qE '^version +1.1.1' "$entry"
grep -qE '^options +opt1 opt2' "$entry"
grep -qE '^linux .*/the-token/1.1.1/linux' "$entry"
grep -qE '^initrd .*/the-token/1.1.1/initrd' "$entry"
grep -qE '^devicetree .*/the-token/1.1.1/whatever.dtb' "$entry"

grep -qE 'image' "$BOOT_ROOT/the-token/1.1.1/linux"
grep -qE 'initrd' "$BOOT_ROOT/the-token/1.1.1/initrd"
grep -qE 'DTBDTB' "$BOOT_ROOT/the-token/1.1.1/whatever.dtb"

test -f /usr/lib/modules/"$(uname -r)"/vmlinuz && "$kernel_install" inspect
"$kernel_install" inspect "$D/sources/linux"

"$kernel_install" -v remove 1.1.1
test ! -e "$entry"
test ! -e "$BOOT_ROOT/the-token/1.1.1/linux"
test ! -e "$BOOT_ROOT/the-token/1.1.1/initrd"

# Test again with too many arguments for 'remove' command. See #28448.
"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"

test -f "$entry"
test -f "$BOOT_ROOT/the-token/1.1.1/linux"
test -f "$BOOT_ROOT/the-token/1.1.1/initrd"

"$kernel_install" -v remove 1.1.1 hoge foo bar
test ! -e "$entry"
test ! -e "$BOOT_ROOT/the-token/1.1.1/linux"
test ! -e "$BOOT_ROOT/the-token/1.1.1/initrd"

# Test --entry-type options
"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
"$kernel_install" -v remove 1.1.1 --entry-type=type1
test ! -e "$entry"
test ! -e "$BOOT_ROOT/the-token/1.1.1/linux"
test ! -e "$BOOT_ROOT/the-token/1.1.1/initrd"

# Removing a kernel version must not remove loader entries of another version sharing a prefix
"$kernel_install" -v add 2.1.1 "$D/sources/linux" "$D/sources/initrd"
"$kernel_install" -v add 2.1.10 "$D/sources/linux" "$D/sources/initrd"
"$kernel_install" -v add 2.1.1-r1 "$D/sources/linux" "$D/sources/initrd"
"$kernel_install" -v add 2.1.1+rpi "$D/sources/linux" "$D/sources/initrd"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.10.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1-r1.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi.conf"
"$kernel_install" -v remove 2.1.1
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.10.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1-r1.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi.conf"
"$kernel_install" -v remove 2.1.10
"$kernel_install" -v remove 2.1.1-r1
"$kernel_install" -v remove 2.1.1+rpi
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.10.conf"
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1-r1.conf"
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi.conf"

# Invoke kernel-install as installkernel
ln -s --relative -v "$kernel_install" "$D/sources/installkernel"
"$D/sources/installkernel" -v 1.1.2 "$D/sources/linux" System.map /somedirignored

entry="$BOOT_ROOT/loader/entries/the-token-1.1.2.conf"
test -f "$entry"
grep -qE '^title ' "$entry"
grep -qE '^version +1.1.2' "$entry"
grep -qE '^options +opt1 opt2' "$entry"
grep -qE '^linux .*/the-token/1.1.2/linux' "$entry"
( ! grep -qE '^initrd' "$entry" )
grep -qE '^devicetree .*/the-token/1.1.2/whatever.dtb' "$entry"

grep -qE 'image' "$BOOT_ROOT/the-token/1.1.2/linux"
test ! -e "$BOOT_ROOT/the-token/1.1.2/initrd"
grep -qE 'DTBDTB' "$BOOT_ROOT/the-token/1.1.2/whatever.dtb"

# Check installation with boot counting
echo '56' >"$D/sources/tries"

"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
entry="$BOOT_ROOT/loader/entries/the-token-1.1.1+56.conf"
test -f "$entry"
grep -qE '^title ' "$entry"
grep -qE '^version +1.1.1' "$entry"
grep -qE '^options +opt1 opt2' "$entry"
grep -qE '^linux .*/the-token/1.1.1/linux' "$entry"
grep -qE '^initrd .*/the-token/1.1.1/initrd' "$entry"

grep -qE 'image' "$BOOT_ROOT/the-token/1.1.1/linux"
grep -qE 'initrd' "$BOOT_ROOT/the-token/1.1.1/initrd"

# Tries and devicetree files without trailing newline are accepted (issue #39881)
rm "$entry"
printf '%s' '56' >"$D/sources/tries"
printf '%s' 'subdir/whatever.dtb' >"$D/sources/devicetree"
"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test -f "$entry"
grep -qE '^devicetree .*/the-token/1.1.1/whatever.dtb' "$entry"

# Empty tries files and empty or newline-only devicetree files are refused before the previous entry,
# kernel image and devicetree blob are touched
check_refused() {
    ( ! "$kernel_install" -v add 1.1.1 "$D/sources/linux-new" "$D/sources/initrd" 2>"$D/err" )
    grep -qF "$1" "$D/err"
    cmp "$D/entry.orig" "$entry"
    cmp "$D/sources/linux" "$BOOT_ROOT/the-token/1.1.1/linux"
    cmp "$D/sources/subdir/whatever.dtb" "$BOOT_ROOT/the-token/1.1.1/whatever.dtb"
}
echo 'new image' >"$D/sources/linux-new"
cp "$entry" "$D/entry.orig"
: >"$D/sources/tries"
check_refused "$D/sources/tries does not contain an integer."
echo '56' >"$D/sources/tries"
for dt in '' $'\n'; do
    printf '%s' "$dt" >"$D/sources/devicetree"
    check_refused "Error: '$D/sources/devicetree' is empty or cannot be read."
done
echo 'subdir/whatever.dtb' >"$D/sources/devicetree"

# Removing a boot-counting kernel version must not remove entries of another version sharing a prefix
"$kernel_install" -v add 2.1.1+rpi "$D/sources/linux" "$D/sources/initrd"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi+56.conf"
"$kernel_install" -v add 2.1.1 "$D/sources/linux" "$D/sources/initrd"
"$kernel_install" -v add 2.1.10 "$D/sources/linux" "$D/sources/initrd"
"$kernel_install" -v add 2.1.1-r1 "$D/sources/linux" "$D/sources/initrd"
: >"$BOOT_ROOT/loader/entries/the-token-2.1.1+55-1.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi+56.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1+56.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.10+56.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1-r1+56.conf"
"$kernel_install" -v remove 2.1.1
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1+56.conf"
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1+55-1.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi+56.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.10+56.conf"
test -f "$BOOT_ROOT/loader/entries/the-token-2.1.1-r1+56.conf"
"$kernel_install" -v remove 2.1.10
"$kernel_install" -v remove 2.1.1-r1
"$kernel_install" -v remove 2.1.1+rpi
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.10+56.conf"
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1-r1+56.conf"
test ! -e "$BOOT_ROOT/loader/entries/the-token-2.1.1+rpi+56.conf"

# Install UKI
if [ -f "$ukify" ]; then
    "$test_ukify_install" "$ukify_install"

    mkdir "$D/sources/install.conf.d"
    cat >>"$D/sources/install.conf.d/override.conf" <<EOF
layout=uki
uki_generator=ukify
EOF

    "$kernel_install" -v add 1.1.3 "$D/sources/linux" "$D/sources/initrd"
    uki="${BOOT_ROOT}/EFI/Linux/the-token-1.1.3+56.efi"
    test -f "$uki"

    if [ -x "$bootctl" ]; then
        "$bootctl" kernel-inspect "$uki" | grep -E 'Kernel Type: +uki$' >/dev/null
        "$bootctl" kernel-inspect "$uki" | grep -E 'Version: +1\.1\.3$' >/dev/null
        "$bootctl" kernel-inspect "$uki" | grep -E 'Cmdline: +opt1 opt2$' >/dev/null
    fi

    "$ukify" inspect "$uki" | grep -E '^.sbat' >/dev/null
    "$ukify" inspect "$uki" | grep -E '^.cmdline' >/dev/null
    "$ukify" inspect "$uki" | grep -E '^.uname' >/dev/null
    "$ukify" inspect "$uki" | grep -E '^.initrd' >/dev/null
    "$ukify" inspect "$uki" | grep -E '^.linux' >/dev/null
    "$ukify" inspect "$uki" | grep -E '^.dtb' >/dev/null

    rm "$D/sources/install.conf.d/override.conf"
fi

# Test bootctl
if [ -x "$bootctl" ]; then
    echo "Testing bootctl"
    printf 'Linux version 6.1.0-test (builder@host) #1 SMP\n' >"$D/sources/plain-kernel"
    "$bootctl" kernel-inspect "$D/sources/plain-kernel" | grep -E 'Version: +6\.1\.0-test$' >/dev/null

    e2="${entry%+*}_2.conf"
    cp "$entry" "$e2"
    export SYSTEMD_ESP_PATH=/boot
    # We use --root so strip the root prefix from KERNEL_INSTALL_CONF_ROOT
    export KERNEL_INSTALL_CONF_ROOT="sources"

    # create file that is not referenced. Check if cleanup removes
    # it but leaves the rest alone
    :> "$BOOT_ROOT/the-token/1.1.2/initrd"
    "$bootctl" --root="$D" cleanup
    test ! -e "$BOOT_ROOT/the-token/1.1.2/initrd"
    test -e "$BOOT_ROOT/the-token/1.1.2/linux"
    test -e "$BOOT_ROOT/the-token/1.1.1/linux"
    test -e "$BOOT_ROOT/the-token/1.1.1/initrd"

    # now remove duplicated entry and make sure files are left over
    "$bootctl" --root="$D" unlink "${e2##*/}"
    test -e "$BOOT_ROOT/the-token/1.1.1/linux"
    test -e "$BOOT_ROOT/the-token/1.1.1/initrd"
    test -e "$entry"
    test ! -e "$e2"
    # remove last entry referencing those files
    entry_id="${entry##*/}"
    entry_id="${entry_id%+*}.conf"
    "$bootctl" --root="$D" unlink "$entry_id"
    test ! -e "$entry"
    test ! -e "$BOOT_ROOT/the-token/1.1.1/linux"
    test ! -e "$BOOT_ROOT/the-token/1.1.1/initrd"
fi

###########################################
# tests for --make-entry-directory=
###########################################

# disable all dropins
cat >"$D/00-skip.install" <<EOF
#!/bin/bash
exit 77
EOF
chmod +x "$D/00-skip.install"
export KERNEL_INSTALL_PLUGINS="$D/00-skip.install"

# drop layout= from install.conf
cat >"$D/sources/install.conf" <<EOF
initrd_generator=none
# those are overridden by envvars
BOOT_ROOT="$D/badboot"
MACHINE_ID=badbadbadbadbadbad6abadbadbadbad
EOF
export KERNEL_INSTALL_CONF_ROOT="$D/sources"

rm -rf "$BOOT_ROOT"
mkdir -p "$BOOT_ROOT"

# 1. defaults to 'auto', and the entry directory is created only when the layout is BLS
# 1.1 token directory does not exist -> layout is other.
"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test ! -e "$BOOT_ROOT/the-token/1.1.1"
"$kernel_install" -v remove 1.1.1
test ! -e "$BOOT_ROOT/the-token/1.1.1"

# 1.2 token directory exists -> layout is BLS
mkdir -p "$BOOT_ROOT/the-token"
"$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test -d "$BOOT_ROOT/the-token/1.1.1"
"$kernel_install" -v remove 1.1.1
test ! -e "$BOOT_ROOT/the-token/1.1.1"
rmdir "$BOOT_ROOT/the-token"

# 2. --make-entry-directory=yes
# 2.1 token directory does not exist -> layout is other.
"$kernel_install" -v --make-entry-directory=yes add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test -d "$BOOT_ROOT/the-token/1.1.1"
"$kernel_install" -v --make-entry-directory=yes remove 1.1.1
test ! -e "$BOOT_ROOT/the-token/1.1.1"
test -d "$BOOT_ROOT/the-token"

# 2.2 token directory exists -> layout is BLS
mkdir -p "$BOOT_ROOT/the-token"
"$kernel_install" -v --make-entry-directory=yes add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test -d "$BOOT_ROOT/the-token/1.1.1"
"$kernel_install" -v --make-entry-directory=yes remove 1.1.1
test ! -e "$BOOT_ROOT/the-token/1.1.1"
test -d "$BOOT_ROOT/the-token"
rmdir "$BOOT_ROOT/the-token"

# 3. --make-entry-directory=no
# 3.1 token directory does not exist -> layout is other.
"$kernel_install" -v --make-entry-directory=no add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test ! -e "$BOOT_ROOT/the-token/1.1.1"
"$kernel_install" -v --make-entry-directory=no remove 1.1.1
test ! -e "$BOOT_ROOT/the-token/1.1.1"

# 3.2 token directory exists -> layout is BLS
mkdir -p "$BOOT_ROOT/the-token"
"$kernel_install" -v --make-entry-directory=no add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test ! -e "$BOOT_ROOT/the-token/1.1.1"
"$kernel_install" -v --make-entry-directory=no remove 1.1.1
test ! -e "$BOOT_ROOT/the-token/1.1.1"
test -d "$BOOT_ROOT/the-token"
rmdir "$BOOT_ROOT/the-token"

###########################################
# tests for --entry-token=
###########################################
"$kernel_install" -v --make-entry-directory=yes --entry-token=machine-id add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test -d "$BOOT_ROOT/$MACHINE_ID/1.1.1"
"$kernel_install" -v --make-entry-directory=yes --entry-token=machine-id remove 1.1.1
test ! -e "$BOOT_ROOT/$MACHINE_ID/1.1.1"
test -d "$BOOT_ROOT/$MACHINE_ID"
rmdir "$BOOT_ROOT/$MACHINE_ID"

"$kernel_install" -v --make-entry-directory=yes --entry-token=literal:hoge add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
test -d "$BOOT_ROOT/hoge/1.1.1"
"$kernel_install" -v --make-entry-directory=yes --entry-token=literal:hoge remove 1.1.1
test ! -e "$BOOT_ROOT/hoge/1.1.1"
test -d "$BOOT_ROOT/hoge"
rmdir "$BOOT_ROOT/hoge"

###########################################
# tests for entry_name_format=
###########################################

# Test inspect with custom entry_name_format
cat >>"$D/sources/install.conf" <<EOF
entry_name_format=%e_%v
EOF

output="$("$kernel_install" -v --json=pretty inspect 1.1.1 "$D/sources/linux")"
echo "$output" | grep -E '"EntryNameFormat" : "%e_%v"' >/dev/null
echo "$output" | grep -E '"EntryName" : "the-token_1.1.1"' >/dev/null

# Test type#1 BLS entry with custom entry_name_format
rm -f "$D/sources/tries"
cat >"$D/sources/install.conf" <<EOF
layout=bls
initrd_generator=none
entry_name_format=%e_%v
EOF

KERNEL_INSTALL_PLUGINS="'${loaderentry_install}' '${uki_copy_install}'" \
    "$kernel_install" -v add 1.1.4 "$D/sources/linux" "$D/sources/initrd"
entry="$BOOT_ROOT/loader/entries/the-token_1.1.4.conf"
test -f "$entry"
grep -qE '^version +1.1.4' "$entry"
KERNEL_INSTALL_PLUGINS="'${loaderentry_install}' '${uki_copy_install}'" \
    "$kernel_install" -v remove 1.1.4
test ! -e "$entry"
rm -rf "$BOOT_ROOT/the-token"

# Test UKI with custom entry_name_format
if [ -f "$ukify" ]; then
    cat >"$D/sources/install.conf" <<EOF
layout=uki
uki_generator=ukify
initrd_generator=none
entry_name_format=%e_%v
EOF
    rm -f "$D/sources/tries"

    KERNEL_INSTALL_PLUGINS="'${ukify_install}' '${loaderentry_install}' '${uki_copy_install}'" \
        "$kernel_install" -v add 1.1.5 "$D/sources/linux" "$D/sources/initrd"
    uki="${BOOT_ROOT}/EFI/Linux/the-token_1.1.5.efi"
    test -f "$uki"
    KERNEL_INSTALL_PLUGINS="'${ukify_install}' '${loaderentry_install}' '${uki_copy_install}'" \
        "$kernel_install" -v remove 1.1.5
    test ! -e "$uki"

    # Test boot counting with custom entry_name_format
    echo '56' >"$D/sources/tries"
    KERNEL_INSTALL_PLUGINS="'${ukify_install}' '${loaderentry_install}' '${uki_copy_install}'" \
        "$kernel_install" -v add 1.1.5 "$D/sources/linux" "$D/sources/initrd"
    uki="${BOOT_ROOT}/EFI/Linux/the-token_1.1.5+56.efi"
    test -f "$uki"
    KERNEL_INSTALL_PLUGINS="'${ukify_install}' '${loaderentry_install}' '${uki_copy_install}'" \
        "$kernel_install" -v remove 1.1.5
    test ! -e "$uki"

    rm -f "$D/sources/tries"
fi

# Test add-all with custom entry_name_format (exercises context_copy)
KVER="$(uname -r)"
if test -f "/usr/lib/modules/$KVER/vmlinuz"; then
    rm -rf "$BOOT_ROOT"
    mkdir -p "$BOOT_ROOT"
    cat >"$D/sources/install.conf" <<EOF
layout=bls
initrd_generator=none
entry_name_format=%e_%v
EOF

    KERNEL_INSTALL_PLUGINS="'${loaderentry_install}' '${uki_copy_install}'" \
        "$kernel_install" -v add-all
    entry="$BOOT_ROOT/loader/entries/the-token_${KVER}.conf"
    test -f "$entry"
    grep -qE "^version +${KVER}" "$entry"
    KERNEL_INSTALL_PLUGINS="'${loaderentry_install}' '${uki_copy_install}'" \
        "$kernel_install" -v remove "$KVER"
    test ! -e "$entry"
    rm -rf "$BOOT_ROOT/the-token"
fi

# Restore install.conf and plugins
cat >"$D/sources/install.conf" <<EOF
initrd_generator=none
# those are overridden by envvars
BOOT_ROOT="$D/badboot"
MACHINE_ID=badbadbadbadbadbad6abadbadbadbad
EOF
export KERNEL_INSTALL_PLUGINS="$D/00-skip.install"

###########################################
# tests for --json=
###########################################
output="$("$kernel_install" -v --json=pretty inspect 1.1.1 "$D/sources/linux")"

diff -u <(echo "$output") - >&2 <<EOF
{
	"MachineID" : "3e0484f3634a418b8e6a39e8828b03e3",
	"KernelImageType" : "unknown",
	"Layout" : "other",
	"BootRoot" : "$BOOT_ROOT",
	"EntryTokenType" : "literal",
	"EntryToken" : "the-token",
	"EntryNameFormat" : "%e-%v",
	"EntryName" : "the-token-1.1.1",
	"EntryDirectory" : "$BOOT_ROOT/the-token/1.1.1",
	"KernelVersion" : "1.1.1",
	"Kernel" : "$D/sources/linux",
	"Initrds" : null,
	"InitrdGenerator" : "none",
	"UKIGenerator" : null,
	"Plugins" : [
		"$D/00-skip.install"
	],
	"PluginEnvironment" : [
		"LC_COLLATE=$SYSTEMD_DEFAULT_LOCALE",
		"KERNEL_INSTALL_VERBOSE=1",
		"KERNEL_INSTALL_IMAGE_TYPE=unknown",
		"KERNEL_INSTALL_MACHINE_ID=3e0484f3634a418b8e6a39e8828b03e3",
		"KERNEL_INSTALL_ENTRY_TOKEN=the-token",
		"KERNEL_INSTALL_BOOT_ROOT=$BOOT_ROOT",
		"KERNEL_INSTALL_LAYOUT=other",
		"KERNEL_INSTALL_INITRD_GENERATOR=none",
		"KERNEL_INSTALL_UKI_GENERATOR=",
		"KERNEL_INSTALL_STAGING_AREA=${TMPDIR:-/var/tmp}/kernel-install.staging.XXXXXX",
		"KERNEL_INSTALL_ENTRY_NAME=the-token-1.1.1"
	]
}
EOF

###########################################
# tests for propagation of plugin failure (issue #30087)
###########################################
cat >"$D/00-plugin-skip" <<EOF
#!/usr/bin/env bash
exit 77
EOF
chmod +x "$D/00-plugin-skip"

cat >"$D/10-plugin-fail" <<EOF
#!/usr/bin/env bash
exit 42
EOF
chmod +x "$D/10-plugin-fail"

# Exit code 77 means remaining plugins will be skipped.
KERNEL_INSTALL_PLUGINS="$D/00-plugin-skip $D/10-plugin-fail" "$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"

# Other non-zero exit code will be propagated.
set +e
KERNEL_INSTALL_PLUGINS="$D/10-plugin-fail" "$kernel_install" -v add 1.1.1 "$D/sources/linux" "$D/sources/initrd"
ret=$?
set -e
test "$ret" -eq "42"

###########################################
# tests for tries file handling in 90-uki-copy.install
###########################################
uki_copy_add() {
    KERNEL_INSTALL_CONF_ROOT="$D/uki-conf" \
    KERNEL_INSTALL_LAYOUT=uki \
    KERNEL_INSTALL_VERBOSE=1 \
    KERNEL_INSTALL_ENTRY_TOKEN=the-token \
    KERNEL_INSTALL_BOOT_ROOT="$D/uki-boot" \
    KERNEL_INSTALL_STAGING_AREA="$D/uki-staging" \
        "$uki_copy_install" add 2.0.0 "$D/uki-boot/the-token/2.0.0" "$D/sources/fake.efi"
}
mkdir "$D/uki-conf"
echo 'fake UKI' >"$D/sources/fake.efi"

# A tries file without trailing newline is accepted
printf '%s' '3' >"$D/uki-conf/tries"
uki_copy_add
cmp "$D/sources/fake.efi" "$D/uki-boot/EFI/Linux/the-token-2.0.0+3.efi"

# An empty tries file is refused before the previous UKI is removed
: >"$D/uki-conf/tries"
( ! uki_copy_add 2>"$D/err" )
grep -qF "$D/uki-conf/tries does not contain an integer." "$D/err"
test -f "$D/uki-boot/EFI/Linux/the-token-2.0.0+3.efi"

###########################################
# Test tries search precedence without depending on the host's configuration
###########################################
mkdir -p "$D/tries-etc" "$D/tries-run" "$D/tries-usr" "$D/tries-conf" "$D/tries-staging" "$D/tries-entry"
for plugin in "$loaderentry_install" "$uki_copy_install"; do
    sed -e "s|/etc/kernel/|$D/tries-etc/|g" -e "s|/run/kernel/|$D/tries-run/|g" \
        -e "s|/usr/lib/kernel/|$D/tries-usr/|g" \
        "$plugin" >"$D/${plugin##*/}"
    chmod +x "$D/${plugin##*/}"
done

check_tries_search() {
    local name="$1" suffix="$2" conf_root="$3"

    KERNEL_INSTALL_CONF_ROOT="$conf_root" \
    KERNEL_INSTALL_LAYOUT=bls \
    KERNEL_INSTALL_VERBOSE=0 \
    KERNEL_INSTALL_MACHINE_ID="$MACHINE_ID" \
    KERNEL_INSTALL_ENTRY_TOKEN=the-token \
    KERNEL_INSTALL_ENTRY_NAME="$name" \
    KERNEL_INSTALL_BOOT_ROOT="$D/tries-boot" \
    KERNEL_INSTALL_STAGING_AREA="$D/tries-staging" \
    BOOT_MNT="$D/tries-boot" \
        "$D/${loaderentry_install##*/}" add 2.0.0 "$D/tries-entry" "$D/sources/linux"
    test -f "$D/tries-boot/loader/entries/$name$suffix.conf"

    KERNEL_INSTALL_CONF_ROOT="$conf_root" \
    KERNEL_INSTALL_LAYOUT=uki \
    KERNEL_INSTALL_VERBOSE=0 \
    KERNEL_INSTALL_ENTRY_TOKEN=the-token \
    KERNEL_INSTALL_ENTRY_NAME="$name" \
    KERNEL_INSTALL_BOOT_ROOT="$D/tries-boot" \
    KERNEL_INSTALL_STAGING_AREA="$D/tries-staging" \
        "$D/${uki_copy_install##*/}" add 2.0.0 "$D/tries-entry" "$D/sources/fake.efi"
    test -f "$D/tries-boot/EFI/Linux/$name$suffix.efi"
}

echo 3 >"$D/tries-usr/tries"
check_tries_search usr +3 ''
echo 4 >"$D/tries-run/tries"
check_tries_search run +4 ''
echo 5 >"$D/tries-etc/tries"
check_tries_search etc +5 ''
check_tries_search conf-missing '' "$D/tries-conf"
rm "$D/tries-etc/tries"
ln -s /dev/null "$D/tries-etc/tries"
check_tries_search masked '' ''
rm "$D/tries-etc/tries" "$D/tries-run/tries"
ln -s /dev/null "$D/tries-run/tries"
check_tries_search run-masked '' ''
echo 7 >"$D/tries-conf/tries"
check_tries_search conf +7 "$D/tries-conf"
