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

at_exit() {
    set +e
    systemctl reset-failed test-execdir-nested.service
    rm -rf /etc/execdir-nested-config /var/lib/execdir-nested-final /var/lib/execdir-nested-mid \
           /var/lib/execdir-nested-dyn /var/lib/private/execdir-nested-dyn "$canary"
}
canary="$(mktemp -d)"
trap at_exit EXIT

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
