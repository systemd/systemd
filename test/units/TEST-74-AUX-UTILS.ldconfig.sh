#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if [[ ! -x /usr/lib/systemd/systemd-ldconfig ]]; then
    echo "systemd-ldconfig is not installed, skipping test."
    exit 77
fi

at_exit() {
    set +e
    rm -rf "$WORKDIR"
}

# Put a fake ldconfig that only prints its arguments first in $PATH
WORKDIR="$(mktemp -d)"
trap at_exit EXIT
cat >"$WORKDIR/ldconfig" <<'EOF'
#!/usr/bin/env bash
echo "$*"
EOF
chmod +x "$WORKDIR/ldconfig"
export PATH="$WORKDIR:$PATH"

# The environment variable takes precedence over the state of /usr/
assert_eq "$(SYSTEMD_LDCONFIG_USE_AUX_CACHE=1 /usr/lib/systemd/systemd-ldconfig)" "-X"
assert_eq "$(SYSTEMD_LDCONFIG_USE_AUX_CACHE=0 /usr/lib/systemd/systemd-ldconfig)" "-X -i"

# Without the environment variable, the auxiliary cache is used if /usr/ is writable and not on overlayfs
if [[ -w /usr && "$(stat --file-system --format "%T" /usr)" != overlayfs ]]; then
    assert_eq "$(/usr/lib/systemd/systemd-ldconfig)" "-X"
fi

run_with_read_only_usr() {
    systemd-run --wait --pipe --quiet -p ProtectSystem=yes -E PATH="$PATH" "$@" \
        /usr/lib/systemd/systemd-ldconfig
}

# In coverage builds, ProtectSystem= is disabled via a service.d drop-in, which takes precedence over the
# transient properties set by systemd-run. Hence, skip the following tests in that case.
if [[ -z "${COVERAGE_BUILD_DIR:-}" ]]; then
    # The auxiliary cache is ignored if /usr/ is read-only
    assert_eq "$(run_with_read_only_usr)" "-X -i"
    assert_eq "$(run_with_read_only_usr -E SYSTEMD_LDCONFIG_USE_AUX_CACHE=1)" "-X"
fi
