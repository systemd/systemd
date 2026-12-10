#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Checks that unprivileged pulls into a custom image root require the separate pull-custom-root polkit
# action, while pulls into the regular image directories of the image class only need the regular one.

# Varlink authorization needs pidfd subjects (kernel >= 6.5 and polkit >= 124).
if [[ ! -f /usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service ]] ||
   [[ ! -f /usr/share/polkit-1/actions/org.freedesktop.import1.policy ]] ||
   ! systemd-analyze compare-versions "$(uname -r)" ge 6.5 ||
   ! systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; then
    echo 'Polkit with pidfd support is required, skipping test.'
    exit 77
fi

RULES=/etc/polkit-1/rules.d/00-importd-polkit-test.rules
CUSTOM=/var/tmp/importd-polkit-custom
OTHER=/var/tmp/importd-polkit-other
USER_ROOT=/var/tmp/importd-polkit-user
TESTUSER_UID="$(id -u testuser)"
USER_UNIT="user@$TESTUSER_UID.service"
USER_SOCKET="/run/user/$TESTUSER_UID/systemd/io.systemd.Import"
TESTUSER_HOME="$(getent passwd testuser | cut -d: -f6)"
# The default image root of the user scope is independent of the image class
USER_DEFAULT_IMAGE="$TESTUSER_HOME/.local/state/machines/importd-polkit-user-default.raw"
# Directories leading to the default image root of the user scope that do not exist yet, deepest first, so
# that the ones systemd-pull creates are removed again
USER_CREATED_DIRS=()
for d in .local .local/state .local/state/machines; do
    [[ -e "$TESTUSER_HOME/$d" ]] || USER_CREATED_DIRS=("$TESTUSER_HOME/$d" "${USER_CREATED_DIRS[@]}")
done
CREATED_RUNTIME_ROOT=0
STARTED_USER_UNIT=0

at_exit() {
    set +e
    rm -f "$RULES" /var/tmp/importd-polkit-test /run/confexts/importd-polkit-runtime.raw /importd-polkit-custom.raw /var/lib/machines/importd-polkit-custom.raw
    [[ "$STARTED_USER_UNIT" == 1 ]] && systemctl stop "$USER_UNIT"
    rm -rf "$CUSTOM" "$OTHER" "$USER_ROOT"
    rm -f "$USER_DEFAULT_IMAGE"
    for d in "${USER_CREATED_DIRS[@]}"; do
        [[ -d "$d" ]] && rmdir --ignore-fail-on-non-empty "$d"
    done
    [[ "$CREATED_RUNTIME_ROOT" == 1 ]] && rmdir /run/confexts
    umount -l /var/lib/confexts
    systemctl try-reload-or-restart polkit.service
}

trap at_exit EXIT

# Mount tmpfs over /var/lib/confexts to not pollute the image
mkdir -p /var/lib/confexts
mount -t tmpfs tmpfs /var/lib/confexts -o mode=755

dd if=/dev/urandom of=/var/tmp/importd-polkit-test bs=4096 count=10
mkdir -p "$CUSTOM" "$OTHER" /etc/polkit-1/rules.d
if [[ ! -d /run/confexts ]]; then
    mkdir /run/confexts
    CREATED_RUNTIME_ROOT=1
fi

allow_rules() {
    local condition="${1:?}"

    cat >"$RULES" <<EOF
polkit.addRule(function(action, subject) {
    if (($condition) && subject.user == "testuser") {
        return polkit.Result.YES;
    }
});
EOF
    systemctl reload-or-restart polkit.service
}

pull() {
    local local_name="${1?}" image_root="${2:-}" socket="${3:-/run/systemd/io.systemd.Import}" extra="${4:-}" params

    params="{\"class\":\"confext\",\"remote\":\"file:///var/tmp/importd-polkit-test\",\"type\":\"raw\",\"verify\":\"no\""
    if [[ -n "$local_name" ]]; then
        params+=",\"local\":\"$local_name\""
    fi
    if [[ -n "$image_root" ]]; then
        params+=",\"imageRoot\":\"$image_root\""
    fi
    params+="$extra}"

    runas testuser varlinkctl call --more "$socket" io.systemd.Import.Pull "$params"
}

pull_denied() {
    local out

    # Make sure the call is refused by polkit, and does not fail for some other reason
    if out="$(pull "$@" 2>&1)"; then
        echo "Pull into image root '$2' unexpectedly succeeded." >&2
        return 1
    fi
    grep "io.systemd.InteractiveAuthenticationRequired" <<<"$out" >/dev/null
}

# Nothing is allowed without a rule
pull_denied importd-polkit-default /var/lib/confexts
test ! -e /var/lib/confexts/importd-polkit-default.raw

# The regular action is sufficient for the default image root, whether implied or explicit, and for the
# runtime image root of the class. The rule matches on the "image_root" detail, to verify it is passed to
# polkit, including when it is implied. It also only allows pulls that do not replace existing images, and
# that use the verification mode the test requests, to verify the "force" and "verify" details are passed too.
allow_rules 'action.id == "org.freedesktop.import1.pull" && ["/var/lib/confexts", "/run/confexts"].indexOf(action.lookup("image_root")) >= 0 && action.lookup("force") == "0" && action.lookup("verify") == "no"'

pull importd-polkit-implied
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-implied.raw
pull importd-polkit-default /var/lib/confexts
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-default.raw
pull importd-polkit-runtime /run/confexts
cmp /var/tmp/importd-polkit-test /run/confexts/importd-polkit-runtime.raw

# Non-canonical spellings of the regular image roots are treated the same, and polkit sees the canonical
# form in the "image_root" detail, hence the rule above matches.
pull importd-polkit-slash /var/lib/confexts/
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-slash.raw

# A missing "local" field must not truncate the details passed to polkit, so that the "image_root" detail
# is still seen. The local name is then derived from the URL by systemd-pull.
pull ""
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-test.raw

# Replacing an existing image is visible to polkit via the "force" detail, hence the rule above refuses it
pull_denied importd-polkit-implied "" /run/systemd/io.systemd.Import ',"force":true'

# The D-Bus pull methods pass the same details to polkit, including the implied "image_root" one, hence the
# rule above matches them too
runas testuser importctl pull-raw --class=confext --verify=no file:///var/tmp/importd-polkit-test importd-polkit-dbus
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-dbus.raw

# But not for any other directory, even if the regular action is granted for any image root, as importd
# picks the separate action for those
allow_rules 'action.id == "org.freedesktop.import1.pull"'
pull_denied importd-polkit-custom "$CUSTOM"
test ! -e "$CUSTOM/importd-polkit-custom.raw"
pull_denied importd-polkit-custom /
test ! -e /importd-polkit-custom.raw

# The regular image roots are per class, the one of another class is not covered
pull_denied importd-polkit-custom /var/lib/machines
test ! -e /var/lib/machines/importd-polkit-custom.raw

# The separate action is required for that, and it is sufficient by itself. Again match on the
# "image_root" detail.
allow_rules "action.id == \"org.freedesktop.import1.pull-custom-root\" && action.lookup(\"image_root\") == \"$CUSTOM\""
pull importd-polkit-custom "$CUSTOM"
cmp /var/tmp/importd-polkit-test "$CUSTOM/importd-polkit-custom.raw"

# The rule only covers the one custom image root, and the separate action does not grant regular pulls
pull_denied importd-polkit-other "$OTHER"
test ! -e "$OTHER/importd-polkit-other.raw"
pull_denied importd-polkit-default2 /var/lib/confexts
test ! -e /var/lib/confexts/importd-polkit-default2.raw
if out="$(runas testuser importctl --no-ask-password pull-raw --class=confext --verify=no file:///var/tmp/importd-polkit-test importd-polkit-dbus2 2>&1)"; then
    echo "D-Bus pull unexpectedly succeeded." >&2
    exit 1
fi
grep "requires interactive authentication" <<<"$out" >/dev/null
test ! -e /var/lib/confexts/importd-polkit-dbus2.raw

# In user scope there is no polkit check at all, the user's own privileges apply. Hence any image root the
# user can write to may be used, even with no polkit rule in place.
rm -f "$RULES"
systemctl reload-or-restart polkit.service
runas testuser mkdir "$USER_ROOT"
if ! systemctl is-active --quiet "$USER_UNIT"; then
    systemctl start "$USER_UNIT"
    STARTED_USER_UNIT=1
fi
pull importd-polkit-user "$USER_ROOT" "$USER_SOCKET"
cmp /var/tmp/importd-polkit-test "$USER_ROOT/importd-polkit-user.raw"

# Without an image root the default one of the user scope is used
pull importd-polkit-user-default "" "$USER_SOCKET"
cmp /var/tmp/importd-polkit-test "$USER_DEFAULT_IMAGE"
