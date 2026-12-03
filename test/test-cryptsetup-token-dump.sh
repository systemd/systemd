#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
set -o pipefail

export LC_ALL=C
plugin_dir="${1:?}"
if ! command -v cryptsetup >/dev/null || ! cryptsetup --help | grep -- '--external-tokens-path' >/dev/null; then
    echo "cryptsetup with --external-tokens-path is required, skipping" >&2
    exit 77
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

truncate -s 32M image
printf passphrase | cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file=- image
cryptsetup token import --external-tokens-path="$plugin_dir" image <<'EOF'
{"type":"systemd-tpm2","keyslots":["0"],"tpm2-pcrs":[],"tpm2-blob":"AA==","tpm2-policy-hash":"00"}
EOF

# Both the token plugin and cryptsetup itself should keep writing the dump to stdout.
cryptsetup luksDump --external-tokens-path="$plugin_dir" image >dump
grep 'tpm2-hash-pcrs:' dump
grep '^Digests:' dump
