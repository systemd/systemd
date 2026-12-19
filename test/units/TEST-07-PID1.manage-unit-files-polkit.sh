#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Check that the org.freedesktop.systemd1.manage-unit-files polkit action passes the unit and verb
# details, and that polkit is queried for every unit file of a method call.
# https://github.com/systemd/systemd/issues/38992

manager=(org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager)
allowed=manage-unit-files-polkit-allowed.service
other=manage-unit-files-polkit-other.service
rule=/etc/polkit-1/rules.d/00-manage-unit-files-polkit.rules

cleanup() {
    set +e
    systemctl disable "$allowed" "$other"
    rm -f "/run/systemd/system/$allowed" "/run/systemd/system/$other"
    systemctl daemon-reload
    if [[ -e "$rule" ]]; then
        rm -f "$rule"
        systemctl try-reload-or-restart polkit.service
    fi
}
trap cleanup EXIT

mkdir -p /run/systemd/system
for name in "$allowed" "$other"; do
    cat >"/run/systemd/system/$name" <<EOF
[Service]
ExecStart=sleep infinity

[Install]
WantedBy=multi-user.target
EOF
done
systemctl daemon-reload

assert_denied() {
    local output

    output=$(runas testuser busctl --system --allow-interactive-authorization=no call "${manager[@]}" "$@" 2>&1) && assert_not_reached
    assert_in 'Call failed: (Access denied|Interactive authentication required)' "$output"
}

assert_disabled() {
    local name

    for name in "$@"; do
        assert_eq "$(systemctl is-enabled "$name" || :)" disabled
    done
}

# Callers without privileges are limited in the number of unit files, as each one needs an authorization.
names=()
for _ in $(seq 1025); do
    names+=("$allowed")
done
output=$(runas testuser busctl --system --allow-interactive-authorization=no call \
    "${manager[@]}" EnableUnitFilesWithFlags ast 1025 "${names[@]}" 0 2>&1) && assert_not_reached
assert_in 'Too many unit files, at most 1024 are allowed without privileges' "$output"
assert_disabled "$allowed"

# Without polkit rules, unprivileged callers are denied.
assert_denied EnableUnitFilesWithFlags ast 1 "$allowed" 0
assert_disabled "$allowed"

if ! command -v pkcheck >/dev/null; then
    exit 0
fi

mkdir -p "$(dirname "$rule")"
cat >"$rule" <<EOF
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-unit-files" && subject.user == "testuser") {
        if (action.lookup("unit") == "$allowed" &&
            (action.lookup("verb") == "enable" || action.lookup("verb") == "disable"))
            return polkit.Result.YES;
        return polkit.Result.NO;
    }
});
EOF
systemctl reload-or-restart polkit.service

# Units not covered by the rule are denied, also if combined with allowed ones, in any order.
assert_denied EnableUnitFilesWithFlags ast 1 "$other" 0
assert_denied EnableUnitFilesWithFlags ast 2 "$allowed" "$other" 0
assert_denied EnableUnitFilesWithFlags ast 2 "$other" "$allowed" 0
assert_disabled "$allowed" "$other"

# Verbs not covered by the rule are denied.
assert_denied MaskUnitFiles asbb 1 "$allowed" false false
assert_denied ReenableUnitFiles asbb 1 "$allowed" false false
assert_disabled "$allowed"

# Operations without unit files don't match the rule.
assert_denied PresetAllUnitFiles sbb "" false false

# Unit files specified by path are passed on as path, and hence don't match the unit name.
assert_denied EnableUnitFilesWithFlags ast 1 "/run/systemd/system/$allowed" 0
assert_disabled "$allowed"

# Allowed unit and verb, with duplicates, which are answered from the cache of the polkit query.
runas testuser busctl --system --allow-interactive-authorization=no call \
    "${manager[@]}" EnableUnitFilesWithFlags ast 2 "$allowed" "$allowed" 0
assert_eq "$(systemctl is-enabled "$allowed")" enabled
assert_disabled "$other"

runas testuser busctl --system --allow-interactive-authorization=no call \
    "${manager[@]}" DisableUnitFilesWithFlags ast 1 "$allowed" 0
assert_disabled "$allowed"
