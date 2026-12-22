#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Verify that the private /tmp/ and /var/tmp/ instances PID 1 sets up use the same mount flags as tmp.mount.
# See https://github.com/systemd/systemd/issues/45506

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# The kernel does not show "strictatime" explicitly, it only shows "relatime" or "noatime" if those are used
# instead.
EXPECTED="rw,nosuid,nodev"
GENERATOR=/run/systemd/system-generators/TEST-07-PID1-private-tmp-flags
# Not below /tmp/, because generators get a private instance of that
MOUNTINFO=/run/TEST-07-PID1-private-tmp-flags.mountinfo

at_exit() {
    set +e
    rm -f "$GENERATOR" "$MOUNTINFO"
    systemctl daemon-reload
}

trap at_exit EXIT

# Reads mountinfo data from stdin, and prints the per-mount flags of the topmost mount on the specified path
mount_flags() {
    awk -v where="$1" '$5 == where { flags = $6 } END { print flags }'
}

for path in /tmp /var/tmp; do
    flags="$(systemd-run --wait --pipe -p PrivateTmp=disconnected cat /proc/self/mountinfo | mount_flags "$path")"
    assert_eq "$flags" "$EXPECTED"
done

mkdir -p /run/systemd/system-generators
cat >"$GENERATOR" <<EOF
#!/usr/bin/env bash
cat /proc/self/mountinfo >$MOUNTINFO
EOF
chmod +x "$GENERATOR"
systemctl daemon-reload

assert_eq "$(mount_flags /tmp <"$MOUNTINFO")" "$EXPECTED"
