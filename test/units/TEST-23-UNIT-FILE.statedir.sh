#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2235
# -*- mode: shell-script; indent-tabs-mode: nil; sh-basic-offset: 4; -*-
# ex: ts=8 sw=4 sts=4 et filetype=sh
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Test unit configuration/state/cache/log/runtime data cleanup

export HOME=/root
export XDG_RUNTIME_DIR=/run/user/0

at_exit() {
    set +e

    systemctl --user stop test-execdir-flags.service test-execdir-colon.service test-execdir-raw.service
    systemctl --user reset-failed test-execdir-flags.service test-execdir-colon.service test-execdir-raw.service
    systemctl reset-failed test-execdir-nested.service
    rm -fr "$HOME"/.config/corge "$HOME"/.config/foo "$HOME"/.config/link "$HOME"/.config/quux* "$HOME"/.local/state/bar "$HOME"/.local/state/foo \
           "$HOME"/.local/state/grault* "$HOME"/.local/state/private \
           "$HOME"/.local/state/waldo "$HOME"/.config/grault* \
           "$HOME"/.local/state/execdir-test "$HOME"/.config/execdir-test \
           "$HOME"/.cache/execdir-test "$HOME"/.local/state/log/execdir-test "$XDG_RUNTIME_DIR"/execdir-test \
           /etc/execdir-nested-config /var/lib/execdir-nested-final /var/lib/execdir-nested-mid \
           /var/lib/execdir-nested-dyn /var/lib/private/execdir-nested-dyn \
           "${canary:-}"
}

trap at_exit EXIT

systemctl start user@0.service

( ! test -d "$HOME"/.local/state/foo)
( ! test -d "$HOME"/.config/foo)

systemd-run --user -p StateDirectory=foo --wait true

test -d "$HOME"/.local/state/foo
( ! test -L "$HOME"/.local/state/foo)
( ! test -d "$HOME"/.config/foo)

systemd-run --user -p StateDirectory=foo -p ConfigurationDirectory=foo --wait true

test -d "$HOME"/.local/state/foo
( ! test -L "$HOME"/.local/state/foo)
test -d "$HOME"/.config/foo

rmdir "$HOME"/.local/state/foo "$HOME"/.config/foo

systemd-run --user -p StateDirectory=foo -p ConfigurationDirectory=foo --wait true

test -d "$HOME"/.local/state/foo
( ! test -L "$HOME"/.local/state/foo)
test -d "$HOME"/.config/foo

rmdir "$HOME"/.local/state/foo "$HOME"/.config/foo

# Now trigger an update scenario by creating a config dir first
systemd-run --user -p ConfigurationDirectory=foo --wait true

( ! test -d "$HOME"/.local/state/foo)
test -d "$HOME"/.config/foo

# This will look like an update and result in a symlink
systemd-run --user -p StateDirectory=foo -p ConfigurationDirectory=foo --wait true

test -d "$HOME"/.local/state/foo
test -L "$HOME"/.local/state/foo
test -d "$HOME"/.config/foo

test "$(readlink "$HOME"/.local/state/foo)" = ../../.config/foo

# Check that this will work safely a second time
systemd-run --user -p StateDirectory=foo -p ConfigurationDirectory=foo --wait true

( ! systemd-run --user -p StateDirectory=foo::ro --wait bash -c "echo foo >$HOME/.local/state/foo/baz")
( ! systemd-run --user -p StateDirectory=foo:bar:ro --wait bash -c "echo foo >$HOME/.local/state/foo/baz")
( ! test -f "$HOME"/.local/state/foo/baz)
test -L "$HOME"/.local/state/bar

rm "$HOME"/.local/state/foo
rmdir "$HOME"/.config/foo

# ConfigurationDirectory= accepts the flags field too, but no symlink destination
assert_fail systemd-run --user -p ConfigurationDirectory=quux::ro --wait bash -c "echo foo >$HOME/.config/quux/baz"
test -d "$HOME"/.config/quux
( ! test -f "$HOME"/.config/quux/baz)
assert_fail systemd-run --user -p ConfigurationDirectory=quux:link --wait true

# Bypass the client parser to exercise the manager-side validation. Include a valid
# ExecStart= so an unrelated missing-command error cannot make the test pass.
if output=$(busctl --user call \
    org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager StartTransientUnit \
    'ssa(sv)a(sa(sv))' test-execdir-raw.service fail 2 \
    ExecStart 'a(sasb)' 1 /usr/bin/true 1 /usr/bin/true false \
    ConfigurationDirectorySymlink 'a(sst)' 1 execdir-test/source execdir-test/link 0 \
    0 2>&1); then
    echo 'Manager accepted a ConfigurationDirectorySymlink destination' >&2
    exit 1
fi
assert_in 'Symlink destination is not supported for ConfigurationDirectory=' "$output"

# A 'private' source is refused by the manager
assert_fail systemd-run --user -p StateDirectory=private/waldo::ro --wait true
( ! test -e "$HOME"/.local/state/private)

# The reserved directory must not be created through a symlink destination either.
for type in Runtime State Cache Logs; do
    for destination in private private/execdir-test; do
        assert_fail systemd-run --user -p "${type}Directory=execdir-test/source:$destination" --wait true
    done
done

# An empty assignment resets the list, so nothing is created below
systemd-run --user -p ConfigurationDirectory=corge -p ConfigurationDirectory= --wait true
( ! test -e "$HOME"/.config/corge)

# A flags field without a symlink destination must round-trip through the transient
# unit, i.e. it must not end up serialized with a literal "(null)" destination
systemd-run --user --unit=test-execdir-flags -p StateDirectory=waldo::ro -p ConfigurationDirectory=quux::ro sleep infinity
systemctl --user cat test-execdir-flags.service | grep "^StateDirectory=waldo::ro$" >/dev/null
systemctl --user cat test-execdir-flags.service | grep "^ConfigurationDirectory=quux::ro$" >/dev/null
systemctl --user daemon-reload
assert_eq "$(systemctl --user show -P StateDirectorySymlink test-execdir-flags.service)" "waldo::ro"
assert_eq "$(systemctl --user show -P ConfigurationDirectorySymlink test-execdir-flags.service)" "quux::ro"

# A literal colon in a directory name must survive the transient drop-in round-trip
systemd-run --user --unit=test-execdir-colon \
    -p 'StateDirectory=grault\\:garply' -p 'ConfigurationDirectory=grault\\:garply' sleep infinity
assert_eq "$(systemctl --user show -P StateDirectory test-execdir-colon.service)" "grault:garply"
assert_eq "$(systemctl --user show -P ConfigurationDirectory test-execdir-colon.service)" "grault:garply"
systemctl --user daemon-reload
assert_eq "$(systemctl --user show -P StateDirectory test-execdir-colon.service)" "grault:garply"
assert_eq "$(systemctl --user show -P ConfigurationDirectory test-execdir-colon.service)" "grault:garply"

# Exercise both D-Bus signatures with names that need escaping at both the transient
# unit file and executor serialization layers. Read the typed property to avoid
# confusing systemctl's display escaping with the actual stored path.
for property in StateDirectory ConfigurationDirectory StateDirectorySymlink ConfigurationDirectorySymlink; do
    for name in 'with space' 'with"quote' 'with:colon'; do
        source="execdir-test/$name"
        destination=''
        if [[ "$property" == *Symlink ]]; then
            if [[ "$property" == StateDirectorySymlink ]]; then
                destination="execdir-test/link-$name"
            fi
            value=('a(sst)' 1 "$source" "$destination" 1)
        else
            value=(as 1 "$source")
        fi

        busctl --user call \
            org.freedesktop.systemd1 /org/freedesktop/systemd1 \
            org.freedesktop.systemd1.Manager StartTransientUnit \
            'ssa(sv)a(sa(sv))' test-execdir-raw.service fail 4 \
            Type s oneshot RemainAfterExit b true \
            ExecStart 'a(sasb)' 1 /usr/bin/true 1 /usr/bin/true false \
            "$property" "${value[@]}" 0
        systemctl --user start test-execdir-raw.service
        for phase in before after; do
            if [[ "$phase" == after ]]; then
                systemctl --user daemon-reload
                systemctl --user restart test-execdir-raw.service
            fi
            assert_eq "$(busctl --user --json=short get-property \
                org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/test_2dexecdir_2draw_2eservice \
                org.freedesktop.systemd1.Service "$property" | jq -r \
                    'if .type == "as" then .data[0] else .data[0][0] end')" "$source"
            if [[ "$property" == *Symlink ]]; then
                assert_eq "$(systemctl --user show -P "$property" test-execdir-raw.service)" "$source:$destination:ro"
            fi
        done
        systemctl --user stop test-execdir-raw.service
    done
done

# Existing nested configuration directories may be reached through a symlink, but are never modified.
config=execdir-nested-config
config_property="ConfigurationDirectory=$config $config/sub $config/sub/conf.d"
systemd-run --wait -p "$config_property" true
mv "/etc/$config/sub" "/etc/$config/real"
ln -s real "/etc/$config/sub"
chmod 0750 "/etc/$config/real"
chmod 0700 "/etc/$config/real/conf.d"
test ! -e "/etc/$config/fresh"
systemd-run --wait -p User=testuser -p "$config_property $config/fresh" test -d "/etc/$config/fresh"
assert_eq "$(stat -c '%u:%g' "/etc/$config/fresh")" "$(id -u testuser):$(id -g testuser)"
assert_eq "$(stat -c '%u:%g %a' "/etc/$config/real")" "0:0 750"
assert_eq "$(stat -c '%u:%g %a' "/etc/$config/real/conf.d")" "0:0 700"

# Inspection may follow the link, but creation must not.
assert_rc 241 systemd-run --wait --collect -p "ConfigurationDirectory=$config $config/sub/new" true # EXIT_CONFIGURATION_DIRECTORY
test ! -e "/etc/$config/real/new"

# Nested StateDirectory= entries must not follow nested symlinks
canary="$(mktemp -d)"
mkdir -p "$canary/victim" "$canary/target/db" "$canary/dyn-target/db"
echo secret >"$canary/victim/secret"
echo secret >"$canary/target/db/secret"
echo secret >"$canary/dyn-target/db/secret"
chmod 0700 "$canary/victim" "$canary/target/db" "$canary/dyn-target/db"
chmod 0600 "$canary/victim/secret" "$canary/target/db/secret" "$canary/dyn-target/db/secret"

# Control: legitimate nested StateDirectory= works across restarts.
systemd-run --wait -p User=testuser -p Group=testuser \
    -p "StateDirectory=execdir-nested-final execdir-nested-final/sub" true
systemd-run --wait -p User=testuser -p Group=testuser \
    -p "StateDirectory=execdir-nested-final execdir-nested-final/sub" true
assert_eq "$(stat -c '%U:%G' /var/lib/execdir-nested-final)" "testuser:testuser"
assert_eq "$(stat -c '%U:%G' /var/lib/execdir-nested-final/sub)" "testuser:testuser"

# Final component replaced with a symlink by the service user.
runas testuser bash -c "rm -rf /var/lib/execdir-nested-final/sub && ln -s '$canary/victim' /var/lib/execdir-nested-final/sub"
assert_fail systemd-run --wait --unit=test-execdir-nested.service -p User=testuser -p Group=testuser \
    -p "StateDirectory=execdir-nested-final execdir-nested-final/sub" true
assert_eq "$(systemctl show -P ExecMainStatus test-execdir-nested.service)" "238" # EXIT_STATE_DIRECTORY
systemctl reset-failed test-execdir-nested.service
assert_eq "$(stat -c '%U:%G %a' "$canary/victim")" "root:root 700"
assert_eq "$(stat -c '%U:%G %a' "$canary/victim/secret")" "root:root 600"

# Intermediate component replaced with a symlink by the service user.
systemd-run --wait -p User=testuser -p Group=testuser \
    -p "StateDirectory=execdir-nested-mid execdir-nested-mid/data/db" true
systemd-run --wait -p User=testuser -p Group=testuser \
    -p "StateDirectory=execdir-nested-mid execdir-nested-mid/data/db" true
assert_eq "$(stat -c '%U:%G' /var/lib/execdir-nested-mid)" "testuser:testuser"
assert_eq "$(stat -c '%U:%G' /var/lib/execdir-nested-mid/data/db)" "testuser:testuser"
runas testuser bash -c "mv /var/lib/execdir-nested-mid/data /var/lib/execdir-nested-mid/data.old && ln -s '$canary/target' /var/lib/execdir-nested-mid/data"
assert_fail systemd-run --wait --unit=test-execdir-nested.service -p User=testuser -p Group=testuser \
    -p "StateDirectory=execdir-nested-mid execdir-nested-mid/data/db" true
assert_eq "$(systemctl show -P ExecMainStatus test-execdir-nested.service)" "238" # EXIT_STATE_DIRECTORY
systemctl reset-failed test-execdir-nested.service
assert_eq "$(stat -c '%U:%G %a' "$canary/target/db")" "root:root 700"
assert_eq "$(stat -c '%U:%G %a' "$canary/target/db/secret")" "root:root 600"

# Intermediate component replaced with a symlink from inside a DynamicUser=yes sandbox.
systemd-run --wait -p DynamicUser=yes -p EnvironmentFile=-/usr/lib/systemd/systemd-asan-env \
    -p "StateDirectory=execdir-nested-dyn execdir-nested-dyn/data/db" \
    bash -c 'test -d /var/lib/execdir-nested-dyn/data/db'
systemd-run --wait -p DynamicUser=yes -p EnvironmentFile=-/usr/lib/systemd/systemd-asan-env \
    -p "StateDirectory=execdir-nested-dyn execdir-nested-dyn/data/db" \
    bash -c "mv /var/lib/execdir-nested-dyn/data /var/lib/execdir-nested-dyn/data.old && ln -s '$canary/dyn-target' /var/lib/execdir-nested-dyn/data"
assert_fail systemd-run --wait --unit=test-execdir-nested.service -p DynamicUser=yes \
    -p EnvironmentFile=-/usr/lib/systemd/systemd-asan-env \
    -p "StateDirectory=execdir-nested-dyn execdir-nested-dyn/data/db" true
assert_eq "$(systemctl show -P ExecMainStatus test-execdir-nested.service)" "238" # EXIT_STATE_DIRECTORY
systemctl reset-failed test-execdir-nested.service
assert_eq "$(stat -c '%U:%G %a' "$canary/dyn-target/db")" "root:root 700"
assert_eq "$(stat -c '%U:%G %a' "$canary/dyn-target/db/secret")" "root:root 600"
