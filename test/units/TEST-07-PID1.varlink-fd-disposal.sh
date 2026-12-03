#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# The pipe reaches EOF after both the client and PID 1 release its write end. Then ping again on a fresh
# connection, with one deadline for the entire check.
timeout 60s setpriv --reuid=testuser --regid=testuser --clear-groups bash -euxo pipefail <<'EOF'
ping=(--timeout=60s call /run/systemd/io.systemd.Manager io.systemd.service.Ping '{}')
varlinkctl --push-fd=1 "${ping[@]}" | cat >/dev/null
varlinkctl "${ping[@]}"
EOF
