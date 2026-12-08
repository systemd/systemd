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
CREATED_RUNTIME_ROOT=0

at_exit() {
    set +e
    rm -f "$RULES" /var/tmp/importd-polkit-test /run/confexts/importd-polkit-runtime.raw
    rm -rf "$CUSTOM"
    [[ "$CREATED_RUNTIME_ROOT" == 1 ]] && rmdir /run/confexts
    umount -l /var/lib/confexts
    systemctl try-reload-or-restart polkit.service
}

trap at_exit EXIT

# Mount tmpfs over /var/lib/confexts to not pollute the image
mkdir -p /var/lib/confexts
mount -t tmpfs tmpfs /var/lib/confexts -o mode=755

dd if=/dev/urandom of=/var/tmp/importd-polkit-test bs=4096 count=10
mkdir -p "$CUSTOM"
if [[ ! -d /run/confexts ]]; then
    mkdir /run/confexts
    CREATED_RUNTIME_ROOT=1
fi

allow_rules() {
    local actions="${1:?}"

    cat >"$RULES" <<EOF
polkit.addRule(function(action, subject) {
    if ([$actions].indexOf(action.id) >= 0 && subject.user == "testuser") {
        return polkit.Result.YES;
    }
});
EOF
    systemctl reload-or-restart polkit.service
}

pull() {
    local local_name="${1:?}" image_root="${2:-}" params

    params="{\"class\":\"confext\",\"remote\":\"file:///var/tmp/importd-polkit-test\",\"local\":\"$local_name\",\"type\":\"raw\",\"verify\":\"no\""
    if [[ -n "$image_root" ]]; then
        params+=",\"imageRoot\":\"$image_root\""
    fi
    params+="}"

    runas testuser varlinkctl call --more /run/systemd/io.systemd.Import io.systemd.Import.Pull "$params"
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

allow_rules '"org.freedesktop.import1.pull"'

# The regular action is sufficient for the default image root, whether implied or explicit, and for the
# runtime image root of the class.
pull importd-polkit-implied
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-implied.raw
pull importd-polkit-default /var/lib/confexts
cmp /var/tmp/importd-polkit-test /var/lib/confexts/importd-polkit-default.raw
pull importd-polkit-runtime /run/confexts
cmp /var/tmp/importd-polkit-test /run/confexts/importd-polkit-runtime.raw

# But not for any other directory
pull_denied importd-polkit-custom "$CUSTOM"
test ! -e "$CUSTOM/importd-polkit-custom.raw"
pull_denied importd-polkit-custom /
test ! -e /importd-polkit-custom.raw

# The separate action is required for that
allow_rules '"org.freedesktop.import1.pull", "org.freedesktop.import1.pull-custom-root"'
pull importd-polkit-custom "$CUSTOM"
cmp /var/tmp/importd-polkit-test "$CUSTOM/importd-polkit-custom.raw"
