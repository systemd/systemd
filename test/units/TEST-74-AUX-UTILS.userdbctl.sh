#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

if ! command -v userdbctl >/dev/null; then
    echo "userdbctl is not installed, skipping the test."
    exit 77
fi

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

cleanup() {
    set +e
    rm -rf "${NSS_DIR:-}"
    userdel -r test-74-userdbctl
    groupdel test-74-userdbctl
}

trap cleanup EXIT

systemd-sysusers - <<EOF
u test-74-userdbctl - "Test user for TEST-74-AUX-UTILS.userdbctl.sh" / /bin/bash
EOF

# Root
userdbctl user root
userdbctl user 0

# Nobody
userdbctl user 65534

# The 16bit and 32bit -1 user cannot exist
(! userdbctl user 65535)
(! userdbctl user 4294967295)

userdbctl user foreign-0
userdbctl user 2147352576
userdbctl user foreign-1
userdbctl user 2147352577
userdbctl user foreign-65534
userdbctl user 2147418110
(! userdbctl user foreign-65535)
(! userdbctl user 2147418111)
(! userdbctl user foreign-65536)
(! userdbctl user 2147418112)

assert_eq "$(userdbctl user root -j | jq .uid)" 0
assert_eq "$(userdbctl user foreign-0 -j | jq .uid)" 2147352576
assert_eq "$(userdbctl user foreign-1 -j | jq .uid)" 2147352577
assert_eq "$(userdbctl user foreign-65534 -j | jq .uid)" 2147418110

assert_eq "$(userdbctl user 0 -j | jq -r .userName)" root
assert_eq "$(userdbctl user 2147352576 -j | jq -r .userName)" foreign-0
assert_eq "$(userdbctl user 2147352577 -j | jq -r .userName)" foreign-1
assert_eq "$(userdbctl user 2147418110 -j | jq -r .userName)" foreign-65534

(! userdbctl --uuid=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa user root)
(! userdbctl --uuid=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa group root)

# The Multiplexer rejects fuzzyNames with more than 64 entries or entries longer than 256 characters
LONG_FUZZY_NAME="$(printf 'x%.0s' {1..256})"
FUZZY_NAME_256="$(jq -cn --arg long "$LONG_FUZZY_NAME" '[$long, "root"]')"
FUZZY_NAME_257="$(jq -cn --arg long "${LONG_FUZZY_NAME}x" '[$long, "root"]')"
FUZZY_NAMES_64="$(jq -cn '[range(63) | "x"] + ["root"]')"
FUZZY_NAMES_65="$(jq -cn '[range(64) | "x"] + ["root"]')"

call_get_record() {
    local method="$1" name_field="$2" fuzzy="$3"

    varlinkctl call /run/systemd/userdb/io.systemd.Multiplexer \
        "io.systemd.UserDatabase.$method" \
        "$(jq -cn --argjson fuzzy "$fuzzy" --arg field "$name_field" \
            '{($field): "root", service: "io.systemd.Multiplexer", fuzzyNames: $fuzzy}')" >/dev/null
}

assert_fuzzy_names_refused() {
    local method="$1" name_field="$2" fuzzy="$3"

    varlinkctl call --graceful=org.varlink.service.InvalidParameter \
        /run/systemd/userdb/io.systemd.Multiplexer \
        "io.systemd.UserDatabase.$method" \
        "$(jq -cn --argjson fuzzy "$fuzzy" --arg field "$name_field" \
            '{($field): "root", service: "io.systemd.Multiplexer", fuzzyNames: $fuzzy}')" |
        jq -e '.parameter == "fuzzyNames"' >/dev/null
}

test_fuzzy_names_limits() {
    local method="$1" name_field="$2"

    call_get_record "$method" "$name_field" "$FUZZY_NAME_256"
    assert_fuzzy_names_refused "$method" "$name_field" "$FUZZY_NAME_257"
    call_get_record "$method" "$name_field" "$FUZZY_NAMES_64"
    assert_fuzzy_names_refused "$method" "$name_field" "$FUZZY_NAMES_65"
}

test_fuzzy_names_limits GetUserRecord userName
test_fuzzy_names_limits GetGroupRecord groupName

# Make sure that -F shows same data as if we'd ask directly
userdbctl user root -j | userdbctl -F- user | cmp - <(userdbctl user root)
userdbctl user test-74-userdbctl -j | userdbctl -F- user | cmp - <(userdbctl user test-74-userdbctl)
userdbctl user 65534 -j | userdbctl -F- user | cmp - <(userdbctl user 65534)

userdbctl group root -j | userdbctl -F- group | cmp - <(userdbctl group root)
userdbctl group test-74-userdbctl -j | userdbctl -F- group | cmp - <(userdbctl group test-74-userdbctl)
userdbctl group 65534 -j | userdbctl -F- group | cmp - <(userdbctl group 65534)

# Ensure NSS doesn't try to automount via open_tree
if [[ ! -v ASAN_OPTIONS ]]; then
    systemctl stop systemd-userdbd.socket systemd-userdbd.service
    (! systemd-run -q -t --property SystemCallFilter=~open_tree id definitelynotarealuser) | grep "no such user" >/dev/null
    (! systemd-run -q -t --property SystemCallFilter=~open_tree id --groups definitelynotarealuser) | grep "no such user" >/dev/null
    (! systemd-run -q -t --property SystemCallFilter=~open_tree groups definitelynotarealuser) | grep "no such user" >/dev/null
    # getent shows no output when the entry is not found, but exists with 2, while sd-run crashing will exit
    # with 1
    assert_rc 2 systemd-run -q -t --property SystemCallFilter=~open_tree getent passwd definitelynotarealuser
    assert_rc 2 systemd-run -q -t --property SystemCallFilter=~open_tree getent group definitelynotarealgroup
    systemctl start systemd-userdbd.socket systemd-userdbd.service
fi

# For issue 40228
UNIT="sleep$RANDOM"
DISK_GID=$(userdbctl -j group disk | jq .gid)
systemd-run -p DynamicUser=yes -p Group=disk -u "$UNIT" sleep infinity
userdbctl group disk | grep -F 'io.systemd.NameServiceSwitch' >/dev/null
userdbctl group "$DISK_GID" | grep -F 'io.systemd.NameServiceSwitch' >/dev/null
(! busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LookupDynamicUserByName "s" disk)
(! busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LookupDynamicUserByUID "u" "$DISK_GID")
systemctl stop "$UNIT"

# Probe specific user records
echo '{"userName":"weightmin","cpuWeight":1,"ioWeight":1}' | userdbctl -F -
echo '{"userName":"weightmax","cpuWeight":10000,"ioWeight":10000}' | userdbctl -F -
# A disk size of zero must not result in a division by zero
printf '{"userName":"disksizezero","status":{"%s":{"diskSize":0,"diskUsage":1024,"diskFree":1024}}}' "$(</etc/machine-id)" | userdbctl -F -

# Avoid creating an empty bind mount destination on the host, which would hide openSUSE's fallback
# /usr/etc/nsswitch.conf and break NSS lookups in subsequent tests.
NSSWITCH_CONF=/etc/nsswitch.conf
if [[ ! -e "$NSSWITCH_CONF" && -e /usr/etc/nsswitch.conf ]]; then
    NSSWITCH_CONF=/usr/etc/nsswitch.conf
fi

# $SYSTEMD_NSS_SERVER_SIDE_NSS=1 makes nss-systemd resolve users via systemd-userdbd's NSS backend. Hide the
# test user from nss-files in the sandbox. systemd-userdbd runs outside of the sandbox and still finds the
# user in the real /etc/passwd.
NSS_DIR="$(mktemp -d)"
grep -v '^test-74-userdbctl:' /etc/passwd >"$NSS_DIR/passwd"
printf 'passwd: files systemd\ngroup: files systemd\n' >"$NSS_DIR/nsswitch.conf"
TEST_UID="$(userdbctl -j user test-74-userdbctl | jq .uid)"
SANDBOX=(-q --wait --pipe -p BindReadOnlyPaths="$NSS_DIR/passwd:/etc/passwd $NSS_DIR/nsswitch.conf:$NSSWITCH_CONF")

assert_rc 2 systemd-run "${SANDBOX[@]}" getent passwd test-74-userdbctl
assert_rc 2 systemd-run "${SANDBOX[@]}" getent passwd "$TEST_UID"
(! systemd-run "${SANDBOX[@]}" getent passwd | grep '^test-74-userdbctl:' >/dev/null)

systemd-run "${SANDBOX[@]}" -E SYSTEMD_NSS_SERVER_SIDE_NSS=1 getent passwd test-74-userdbctl
systemd-run "${SANDBOX[@]}" -E SYSTEMD_NSS_SERVER_SIDE_NSS=1 getent passwd "$TEST_UID"
systemd-run "${SANDBOX[@]}" -E SYSTEMD_NSS_SERVER_SIDE_NSS=1 getent passwd | grep '^test-74-userdbctl:' >/dev/null
