#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# Tests for systemd-manifest: generation and verification of file manifests in all formats, the field
# selection, hash algorithm selection, and PKCS#7 signing.

ROOT="$(mktemp -d /tmp/manifest-tool-test.XXXXXX)"
WORK="$(mktemp -d /tmp/manifest-tool-work.XXXXXX)"

at_exit() {
    set +e
    if [[ -n "${FSMNT:-}" ]]; then
        umount "$FSMNT"
        rmdir "$FSMNT"
    fi
    rm -rf "$ROOT" "$WORK"
    if [[ -n "${VOA_OS:-}" ]]; then
        rm -rf "/etc/voa/$VOA_OS/manifest" "/run/voa/$VOA_OS/manifest"
    fi
}

trap at_exit EXIT

# Same fixture as the --manifest test in TEST-50-DISSECT.dissect.sh: every inode type, plus hardlinks
echo -n "hello world" >"$ROOT/regular.txt"
: >"$ROOT/empty.txt"
mkdir "$ROOT/subdir"
echo -n "nested" >"$ROOT/subdir/nested.txt"
ln -s regular.txt "$ROOT/symlink"
mkfifo "$ROOT/fifo"
mknod "$ROOT/chardev" c 1 3
mknod "$ROOT/blockdev" b 7 0
echo -n "hardlinked content" >"$ROOT/hardlink_a"
ln "$ROOT/hardlink_a" "$ROOT/hardlink_b"
mkdir "$ROOT/dir with space"
echo -n "x" >"$ROOT/dir with space/file#with glob*.txt"
chmod 0644 "$ROOT/regular.txt" "$ROOT/empty.txt" "$ROOT/subdir/nested.txt" "$ROOT/hardlink_a"
chmod 0755 "$ROOT/subdir"
chmod 0600 "$ROOT/fifo"
chmod 0666 "$ROOT/chardev" "$ROOT/blockdev"

: "Generation in all formats, byte-identical to systemd-dissect where it has the same mode"
systemd-manifest make "$ROOT" >"$WORK/Uapi16Manifest"
systemd-dissect --uapi16 "$ROOT" | cmp - "$WORK/Uapi16Manifest"

systemd-manifest make --format=mtree "$ROOT" >"$WORK/tree.mtree"
systemd-dissect --mtree "$ROOT" | cmp - "$WORK/tree.mtree"
systemd-manifest make --format=mtree --field=-hash "$ROOT" | cmp - <(systemd-dissect --mtree --mtree-hash=no "$ROOT")

systemd-manifest make --format=list "$ROOT" >"$WORK/list"
systemd-dissect --list "$ROOT" | cmp - "$WORK/list"

# Inodes other than regular files are skipped silently, hence no --graceful needed
systemd-manifest make --format=sha256sums "$ROOT" >"$WORK/SHA256SUMS"
# Only the six regular files are listed
test "$(wc -l <"$WORK/SHA256SUMS")" -eq 6
# ... and coreutils agrees with us
(cd "$ROOT" && sha256sum -c "$WORK/SHA256SUMS")

: "The uapi16 default is the same as the explicit format, and output is stable"
systemd-manifest make --format=uapi16 "$ROOT" | cmp - "$WORK/Uapi16Manifest"

: "Verification round trips, from a file, from stdin, and with no arguments at all"
systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/Uapi16Manifest"
systemd-manifest verify --verify-signature=no "$ROOT" <"$WORK/Uapi16Manifest"
systemd-manifest verify --verify-signature=no "$ROOT" - <"$WORK/Uapi16Manifest"
systemd-manifest verify "$ROOT" "$WORK/SHA256SUMS"
systemd-manifest verify --format=sha256sums "$ROOT" <"$WORK/SHA256SUMS"
systemd-manifest verify --format=list "$ROOT" "$WORK/list"
(cd "$ROOT" && systemd-manifest make | systemd-manifest verify --verify-signature=no)
(cd "$ROOT" && systemd-manifest make --format=sha256sums | systemd-manifest verify --format=sha256sums)
(cd "$ROOT" && systemd-manifest make --format=list | systemd-manifest verify --format=list)

: "The list format matches find's output, and plain file lists from find verify"
diff <(systemd-manifest make --format=list "$ROOT" | LC_ALL=C sort) \
     <(cd "$ROOT" && find . -mindepth 1 -type d -printf '%P/\n' -o -printf '%P\n' | LC_ALL=C sort)
(cd "$ROOT" && find . -mindepth 1 -printf '%P\n') | systemd-manifest verify --format=list "$ROOT"
(cd "$ROOT" && find . -mindepth 1 -type d -printf '%P/\n' -o -printf '%P\n') | systemd-manifest verify --format=list "$ROOT"

: "mtree cannot be verified"
(! systemd-manifest verify "$ROOT" "$WORK/tree.mtree")
(! systemd-manifest verify --format=mtree "$ROOT" <"$WORK/tree.mtree")

: "Inode type filter"
# Device nodes are dropped, everything else is identical (except that the manifest is not complete anymore)
systemd-manifest make --filter-inode-type=-chr,-blk "$ROOT" >"$WORK/nodev.Uapi16Manifest"
jq --seq -s -e '[.[] | select(.type == "chr" or .type == "blk")] | length == 0' "$WORK/nodev.Uapi16Manifest" >/dev/null
diff <(jq --seq -c 'select(.type != "chr" and .type != "blk")' "$WORK/Uapi16Manifest") <(jq --seq -c 'del(.complete)' "$WORK/nodev.Uapi16Manifest")
# Directories not listed are still descended into
systemd-manifest make --format=list --filter-inode-type=reg "$ROOT" >"$WORK/reg.list"
grep -Fx "subdir/nested.txt" "$WORK/reg.list"
(! grep -Fx "subdir/" "$WORK/reg.list")
systemd-manifest make --format=list --filter-inode-type=dir "$ROOT" | cmp - <(printf 'dir with space/\nsubdir/\n')
(! systemd-manifest make --filter-inode-type=foo "$ROOT")
# Same semantics as --field=: plain lists assign, "+" and "-" prefixed items adjust
systemd-manifest make --filter-inode-type=reg,dir,lnk --filter-inode-type=+fifo,+sock "$ROOT" | cmp - "$WORK/nodev.Uapi16Manifest"
systemd-manifest make --filter-inode-type=chr --filter-inode-type=all "$ROOT" | cmp - "$WORK/Uapi16Manifest"
# Plain lists only replace the default on first use, later uses add to it
systemd-manifest make --format=list --filter-inode-type=reg --filter-inode-type=dir "$ROOT" | \
    cmp - <(systemd-manifest make --format=list --filter-inode-type=reg,dir "$ROOT")
# Inode types not selected are not verified
mv "$ROOT/fifo" "$WORK/fifo"
(! systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/Uapi16Manifest")
systemd-manifest verify --verify-signature=no --filter-inode-type=-fifo "$ROOT" "$WORK/Uapi16Manifest"
# The list format only encodes whether an entry is a directory, hence the type found in the tree is used for
# entries without trailing slash, which may be directories too
mkdir "$ROOT/fifo"
systemd-manifest verify --format=list "$ROOT" "$WORK/list"
systemd-manifest verify --format=list "$ROOT" <<<"fifo/"
rmdir "$ROOT/fifo"
mv "$WORK/fifo" "$ROOT/fifo"
# … while entries with trailing slash must be directories, unless directories are not verified
(! systemd-manifest verify --format=list "$ROOT" <<<"fifo/")
systemd-manifest verify --format=list --filter-inode-type=-dir "$ROOT" <<<"fifo/"

: "Completeness"
# Manifests are complete unless declared otherwise, which only UAPI.16 manifests can do
jq --seq -s -e '.[0] | has("complete") | not' "$WORK/Uapi16Manifest" >/dev/null
systemd-manifest make --complete=yes "$ROOT" | cmp - "$WORK/Uapi16Manifest"
systemd-manifest make --complete=no "$ROOT" >"$WORK/no.Uapi16Manifest"
jq --seq -s -e '.[0].complete == "no"' "$WORK/no.Uapi16Manifest" >/dev/null
# The default follows the inode type filter: without device nodes it is "no" …
jq --seq -s -e '.[0].complete == "no"' "$WORK/nodev.Uapi16Manifest" >/dev/null
# … but without directories only "no-dir", which lists no directories other than the root
systemd-manifest make --filter-inode-type=-dir "$ROOT" >"$WORK/nodir.Uapi16Manifest"
jq --seq -s -e '.[0].complete == "no-dir"' "$WORK/nodir.Uapi16Manifest" >/dev/null
jq --seq -s -e '[.[] | select(.type == "dir")] | length == 0' "$WORK/nodir.Uapi16Manifest" >/dev/null
jq --seq -s -e '[.[] | select(.name == "subdir/nested.txt")] | length == 1' "$WORK/nodir.Uapi16Manifest" >/dev/null
systemd-manifest make --complete=no-dir "$ROOT" | cmp - "$WORK/nodir.Uapi16Manifest"
(! systemd-manifest make --complete=yes --filter-inode-type=-sock "$ROOT")
(! systemd-manifest make --complete=no-dir --filter-inode-type=-sock "$ROOT")
(! systemd-manifest make --complete=foo "$ROOT")
(! systemd-manifest make --format=sha256sums --complete=no "$ROOT")
(! systemd-manifest verify --format=sha256sums --complete=no "$ROOT" "$WORK/SHA256SUMS")
# All of them verify, also with a manifest embedded in the tree it covers, which does not count as unlisted
cp "$WORK/Uapi16Manifest" "$ROOT/Uapi16Manifest"
for m in "$ROOT/Uapi16Manifest" "$WORK/no.Uapi16Manifest" "$WORK/nodev.Uapi16Manifest" "$WORK/nodir.Uapi16Manifest"; do
    systemd-manifest verify --verify-signature=no "$ROOT" "$m"
done
rm "$ROOT/Uapi16Manifest"
# Unlisted files are only refused as far as the completeness guarantees they are listed, and the declaration
# can be overridden
mkdir "$ROOT/subdir/unlisted"
: >"$ROOT/subdir/unlisted/file"
(! systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/Uapi16Manifest")
systemd-manifest verify --verify-signature=no --complete=no "$ROOT" "$WORK/Uapi16Manifest"
systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/no.Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no --complete=yes "$ROOT" "$WORK/no.Uapi16Manifest")
set +o pipefail
systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/Uapi16Manifest" 2>&1 | tee "$WORK/unlisted.log"
set -o pipefail
grep -F "subdir/unlisted: Found in tree, but not listed in manifest." "$WORK/unlisted.log"
(! grep -F "subdir/unlisted/file" "$WORK/unlisted.log")
# "no-dir" manifests do not list the directory, but must list the file below it
set +o pipefail
systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/nodir.Uapi16Manifest" 2>&1 | tee "$WORK/unlisted-nodir.log"
set -o pipefail
grep -F "subdir/unlisted/file: Found in tree, but not listed in manifest." "$WORK/unlisted-nodir.log"
(! grep -F "subdir/unlisted: " "$WORK/unlisted-nodir.log")
grep -F "Found 1 mismatches between manifest and directory tree." "$WORK/unlisted-nodir.log"
# … unless regular files are not checked
systemd-manifest verify --verify-signature=no --filter-inode-type=-reg "$ROOT" "$WORK/nodir.Uapi16Manifest"
rm -r "$ROOT/subdir/unlisted"
# "no-dir" manifests must not list directories
jq --seq -c 'if .mediaType == "application/vnd.uapi.16.manifest" then .complete = "no-dir" else . end' "$WORK/Uapi16Manifest" >"$WORK/bad-nodir.Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/bad-nodir.Uapi16Manifest")
# Manifests that are not complete may lack directory objects, complete ones may not
jq --seq -c 'select(.name != "subdir")' "$WORK/no.Uapi16Manifest" >"$WORK/sparse.Uapi16Manifest"
systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/sparse.Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no --complete=yes "$ROOT" "$WORK/sparse.Uapi16Manifest")
jq --seq -c 'if .mediaType == "application/vnd.uapi.16.manifest" then del(.complete) else . end' "$WORK/sparse.Uapi16Manifest" >"$WORK/sparse-complete.Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no --complete=no "$ROOT" "$WORK/sparse-complete.Uapi16Manifest")

: "Field selection"
systemd-manifest make --field=size,hash "$ROOT" | tr -d '\036' >"$WORK/minimal.jsonl"
# No mode/uid/gid/inodeToken anywhere, but sizes and hashes
(! grep -F '"mode"' "$WORK/minimal.jsonl")
(! grep -F '"uid"' "$WORK/minimal.jsonl")
(! grep -F '"inodeToken"' "$WORK/minimal.jsonl")
grep -F '"sha256"' "$WORK/minimal.jsonl" >/dev/null
# Type is always included
jq -s -e '.[] | select(.name == "subdir") | .type == "dir"' "$WORK/minimal.jsonl" >/dev/null
# mtime is opt-in
systemd-manifest make --field=+mtime "$ROOT" | tr -d '\036' | jq -s -e '.[] | select(.name == "regular.txt") | has("mTimeNSec")' >/dev/null
systemd-manifest make "$ROOT" | tr -d '\036' | jq -s -e '.[] | select(.name == "regular.txt") | has("mTimeNSec") | not' >/dev/null
systemd-manifest make --format=mtree --field=+mtime "$ROOT" | grep -F " time=" >/dev/null
systemd-manifest make --format=mtree --field=none "$ROOT" | grep -F "./regular.txt type=file" >/dev/null
(! systemd-manifest make --format=mtree --field=none "$ROOT" | grep -F "mode=")
(! systemd-manifest make --field=foobar "$ROOT")
# sha256sums needs the hash field
(! systemd-manifest make --graceful --format=sha256sums --field=-hash "$ROOT")

: "Modification times are verified with an accuracy of 2s by default (as FAT has), which is configurable"
touch -d @1700000000.5 "$ROOT/regular.txt"
systemd-manifest make --field=+mtime "$ROOT" >"$WORK/mtime.Uapi16Manifest"
touch -d @1700000002.5 "$ROOT/regular.txt"
systemd-manifest verify --verify-signature=no --field=+mtime "$ROOT" "$WORK/mtime.Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no --field=+mtime --timestamp-accuracy-sec=1s "$ROOT" "$WORK/mtime.Uapi16Manifest")
touch -d @1700000002.500000001 "$ROOT/regular.txt"
(! systemd-manifest verify --verify-signature=no --field=+mtime "$ROOT" "$WORK/mtime.Uapi16Manifest")
systemd-manifest verify --verify-signature=no --field=+mtime --timestamp-accuracy-sec=1min "$ROOT" "$WORK/mtime.Uapi16Manifest"
# Without a unit the value is in seconds
systemd-manifest verify --verify-signature=no --field=+mtime --timestamp-accuracy-sec=3 "$ROOT" "$WORK/mtime.Uapi16Manifest"
touch -d @1700000000.5 "$ROOT/regular.txt"
systemd-manifest verify --verify-signature=no --field=+mtime --timestamp-accuracy-sec=0 "$ROOT" "$WORK/mtime.Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no --field=+mtime --timestamp-accuracy-sec=foo "$ROOT" "$WORK/mtime.Uapi16Manifest")

: "Hash algorithm selection"
systemd-manifest make --format=mtree --hash=sha512 "$ROOT" | grep -F " sha512sum=$(sha512sum "$ROOT/regular.txt" | cut -d' ' -f1)" >/dev/null
systemd-manifest make --format=mtree --hash=sha256 "$ROOT" | cmp - "$WORK/tree.mtree"
# Only mtree supports anything but SHA256
(! systemd-manifest make --graceful --format=sha256sums --hash=sha512 "$ROOT")
(! systemd-manifest make --hash=sha512 "$ROOT")
(! systemd-manifest verify --format=sha256sums --hash=sha512 "$ROOT" "$WORK/SHA256SUMS")
(! systemd-manifest verify --verify-signature=no --hash=sha512 "$ROOT" "$WORK/Uapi16Manifest")

: "Mismatches are detected and reported"
cp -a "$ROOT" "$WORK/broken"
echo -n "HELLO WORLD" >"$WORK/broken/regular.txt"
chmod 0600 "$WORK/broken/subdir/nested.txt"
echo -n "extra" >"$WORK/broken/extra.txt"
rm "$WORK/broken/empty.txt"
rm "$WORK/broken/hardlink_b"
echo -n "hardlinked content" >"$WORK/broken/hardlink_b"
chmod 0644 "$WORK/broken/hardlink_b"
ln -sfn empty.txt "$WORK/broken/symlink"
rm "$WORK/broken/fifo"
: >"$WORK/broken/fifo"

set +o pipefail
systemd-manifest verify --verify-signature=no "$WORK/broken" "$WORK/Uapi16Manifest" 2>&1 | tee "$WORK/uapi16.log"
set -o pipefail
grep -F "empty.txt: Listed in manifest, but missing in tree." "$WORK/uapi16.log"
# The manifest is complete, hence additional files in the tree are detected too
grep -F "extra.txt: Found in tree, but not listed in manifest." "$WORK/uapi16.log"
grep -F "regular.txt: Hash mismatch." "$WORK/uapi16.log"
grep -F "subdir/nested.txt: Expected access mode 00644, but found 00600." "$WORK/uapi16.log"
grep -F "hardlink_b: Inode token 1 in manifest already used by a different inode, not a hardlink." "$WORK/uapi16.log"
grep -F "symlink: Symlink target mismatch." "$WORK/uapi16.log"
grep -F "fifo: Expected inode type 'fifo', but found 'reg'." "$WORK/uapi16.log"
grep -F "Found 7 mismatches between manifest and directory tree." "$WORK/uapi16.log"
(! systemd-manifest verify --verify-signature=no "$WORK/broken" "$WORK/Uapi16Manifest")

# If treated as not complete, only what the manifest lists is checked, additional files in the tree are fine
set +o pipefail
systemd-manifest verify --verify-signature=no --complete=no "$WORK/broken" "$WORK/Uapi16Manifest" 2>&1 | tee "$WORK/uapi16-incomplete.log"
set -o pipefail
(! grep -F "extra.txt" "$WORK/uapi16-incomplete.log")
grep -F "Found 6 mismatches between manifest and directory tree." "$WORK/uapi16-incomplete.log"

# Only checking contents ignores the mode change and the hardlink
set +o pipefail
systemd-manifest verify --verify-signature=no --field=size,hash "$WORK/broken" "$WORK/Uapi16Manifest" 2>&1 | tee "$WORK/uapi16-content.log"
set -o pipefail
grep -F "Found 4 mismatches between manifest and directory tree." "$WORK/uapi16-content.log"
(! grep -F "nested.txt: " "$WORK/uapi16-content.log")

set +o pipefail
systemd-manifest verify "$WORK/broken" "$WORK/SHA256SUMS" 2>&1 | tee "$WORK/sums.log"
set -o pipefail
grep -F "regular.txt: Hash mismatch." "$WORK/sums.log"
grep -F "empty.txt: Listed in manifest, but missing in tree." "$WORK/sums.log"
(! grep -F "extra.txt" "$WORK/sums.log")
(! grep -F "fifo" "$WORK/sums.log")
grep -F "Found 2 mismatches between manifest and directory tree." "$WORK/sums.log"

set +o pipefail
systemd-manifest verify --format=list "$WORK/broken" "$WORK/list" 2>&1 | tee "$WORK/list.log"
set -o pipefail
grep -F "empty.txt: Listed in manifest, but missing in tree." "$WORK/list.log"
(! grep -F "extra.txt" "$WORK/list.log")
grep -F "Found 1 mismatches between manifest and directory tree." "$WORK/list.log"

: "Garbage is refused"
(! echo "garbage" | systemd-manifest verify "$ROOT")
(! echo "not-a-hash  regular.txt" | systemd-manifest verify --format=sha256sums "$ROOT")
(! echo "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /etc/passwd" | systemd-manifest verify --format=sha256sums "$ROOT")
(! echo "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ../empty.txt" | systemd-manifest verify --format=sha256sums "$ROOT")
(! echo "../empty.txt" | systemd-manifest verify --format=list "$ROOT")

: "Objects of unknown media type are ignored"
# (They must come before the trailer object though, which terminates the manifest.)
{ head -n -1 "$WORK/Uapi16Manifest"; printf '\036{"mediaType":"application/vnd.example.unknown","foo":"bar"}\n'; tail -n 1 "$WORK/Uapi16Manifest"; } | systemd-manifest verify --verify-signature=no "$ROOT"
# ... and data after the trailer is refused
(! { cat "$WORK/Uapi16Manifest"; printf '\036{"mediaType":"application/vnd.example.unknown","foo":"bar"}\n'; } | systemd-manifest verify --verify-signature=no "$ROOT")

: "File names needing escaping in SHA256SUMS"
mkdir "$WORK/escape"
printf 'x' >"$WORK/escape/a
b"
printf 'y' >"$WORK/escape/back\\slash"
systemd-manifest make --format=sha256sums "$WORK/escape" >"$WORK/escape.sums"
grep -F '\2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881  a\nb' "$WORK/escape.sums"
(cd "$WORK/escape" && sha256sum -c "$WORK/escape.sums")
systemd-manifest verify --format=sha256sums "$WORK/escape" "$WORK/escape.sums"

: "Signing"
if [[ -f /usr/share/mkosi.key && -f /usr/share/mkosi.crt ]] && command -v openssl >/dev/null; then
    # We sign if (and only if) a private key is specified, which requires a certificate, but not the other way round
    (! systemd-manifest make --private-key=/usr/share/mkosi.key "$ROOT")
    (! systemd-manifest make --certificate=/usr/share/mkosi.crt "$ROOT")
    (! systemd-manifest make --format=mtree --private-key=/usr/share/mkosi.key --certificate=/usr/share/mkosi.crt "$ROOT")
    (! tr -d '\036' <"$WORK/Uapi16Manifest" | jq -s -e '.[] | select(.mediaType == "application/vnd.uapi.16.signature")' >/dev/null)

    systemd-manifest make --private-key=/usr/share/mkosi.key --certificate=/usr/share/mkosi.crt "$ROOT" >"$WORK/Signed"

    # The signature object precedes the trailer, and carries our certificate's fingerprint
    signature_object() { tr -d '\036' <"$1" | tail -n2 | head -n1; }
    signature_object "$WORK/Signed" | jq -e '.mediaType == "application/vnd.uapi.16.signature" and .mechanism == "pkcs7"' >/dev/null
    FINGERPRINT="$(openssl x509 -in /usr/share/mkosi.crt -outform DER | sha256sum | cut -d' ' -f1)"
    signature_object "$WORK/Signed" | jq -e --arg fp "$FINGERPRINT" '.key == $fp' >/dev/null

    # Everything before the signature object is what was signed
    signed_payload() {
        python3 - "$1" "$2" <<'EOF'
import sys
data = open(sys.argv[1], 'rb').read()
records = data.split(b'\x1e')[1:]
open(sys.argv[2], 'wb').write(b'\x1e' + b'\x1e'.join(records[:-2]))
EOF
    }
    signature_object "$WORK/Signed" | jq -r '.data' | base64 -d >"$WORK/Signed.p7s"
    signed_payload "$WORK/Signed" "$WORK/Signed.payload"
    openssl smime -verify -binary -inform DER -in "$WORK/Signed.p7s" -content "$WORK/Signed.payload" -certfile /usr/share/mkosi.crt -noverify -out /dev/null
    openssl cms -verify -binary -inform DER -in "$WORK/Signed.p7s" -content "$WORK/Signed.payload" -certfile /usr/share/mkosi.crt -noverify -out /dev/null

    # Verifies with the certificate, or without verification, fails with a different one or when tampered with
    systemd-manifest verify --certificate=/usr/share/mkosi.crt "$ROOT" "$WORK/Signed"
    systemd-manifest verify --certificate=/usr/share/mkosi.crt "$ROOT" <"$WORK/Signed"
    systemd-manifest verify --verify-signature=no "$ROOT" "$WORK/Signed"
    # Without --certificate= the VOA hierarchy is consulted, which carries no certificate yet
    (! systemd-manifest verify "$ROOT" "$WORK/Signed")
    (! systemd-manifest verify --verify-signature=no --certificate=/usr/share/mkosi.crt "$ROOT" "$WORK/Signed")
    (! systemd-manifest verify --format=sha256sums --verify-signature=yes "$ROOT" "$WORK/SHA256SUMS")
    # The certificate in the VOA hierarchy, for the default context or the one selected explicitly
    VOA_OS="$(. /etc/os-release; echo "${ID:-linux}")"
    mkdir -p "/run/voa/$VOA_OS/manifest/default/x509" "/run/voa/$VOA_OS/manifest/test50/x509"
    cp /usr/share/mkosi.crt "/run/voa/$VOA_OS/manifest/default/x509/mkosi-certificate.pem"
    systemd-manifest verify "$ROOT" "$WORK/Signed"
    (! systemd-manifest verify "$ROOT" "$WORK/Uapi16Manifest")
    (! systemd-manifest verify --voa-context=test50 "$ROOT" "$WORK/Signed")
    mv "/run/voa/$VOA_OS/manifest/default/x509/mkosi-certificate.pem" "/run/voa/$VOA_OS/manifest/test50/x509/"
    systemd-manifest verify --voa-context=test50 "$ROOT" "$WORK/Signed"
    (! systemd-manifest verify "$ROOT" "$WORK/Signed")
    # A mask in any load path hides the certificate in all of them
    mkdir -p "/etc/voa/$VOA_OS/manifest/test50/x509"
    ln -s /dev/null "/etc/voa/$VOA_OS/manifest/test50/x509/mkosi-certificate.pem"
    (! systemd-manifest verify --voa-context=test50 "$ROOT" "$WORK/Signed")
    rm -r "/etc/voa/$VOA_OS/manifest" "/run/voa/$VOA_OS/manifest"
    (! systemd-manifest verify --certificate=/usr/share/mkosi.crt "$ROOT" "$WORK/Uapi16Manifest")
    # With --field=none the tree check ignores the size, hence only the signature check can catch the modification
    sed 's/"size":11/"size":12/' "$WORK/Signed" | systemd-manifest verify --verify-signature=no --field=none "$ROOT"
    (! sed 's/"size":11/"size":12/' "$WORK/Signed" | systemd-manifest verify --certificate=/usr/share/mkosi.crt --field=none "$ROOT")

    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/other.key" -out "$WORK/other.crt" -subj /CN=other -days 2 2>/dev/null
    (! systemd-manifest verify --certificate="$WORK/other.crt" "$ROOT" "$WORK/Signed")

    # Objects between the signature object and the trailer are not covered by the signature and ignored
    { head -c -"$(tr -d '\036' <"$WORK/Signed" | tail -n1 | wc -c)" "$WORK/Signed" | head -c -1; printf '\036{"mediaType":"application/x-test-extra","name":"extra.txt"}\n\036{"mediaType":"application/vnd.uapi.16.trailer"}\n'; } | systemd-manifest verify --certificate=/usr/share/mkosi.crt "$ROOT"

    # A colored rendering carries the signature over the color-free bytes
    SYSTEMD_COLORS=1 systemd-manifest make --json=pretty --private-key=/usr/share/mkosi.key --certificate=/usr/share/mkosi.crt "$ROOT" >"$WORK/Colored"
    grep -c $'\e' "$WORK/Colored" >/dev/null
    sed 's/\x1b\[[0-9;]*m//g' "$WORK/Colored" | systemd-manifest verify --certificate=/usr/share/mkosi.crt "$ROOT"

    # Ed25519 keys work too, but only with OpenSSL >= 3.2, see uapi16_signer_new(). OpenSSL's legacy PKCS7
    # tooling cannot handle EdDSA, hence cross-check with the CMS tooling only, which is the same wire format.
    openssl req -x509 -newkey ed25519 -nodes -keyout "$WORK/ed25519.key" -out "$WORK/ed25519.crt" -subj /CN=ed25519 -days 2 2>/dev/null
    if systemd-analyze compare-versions "$(openssl version | cut -d' ' -f2)" ge 3.2; then
        systemd-manifest make --private-key="$WORK/ed25519.key" --certificate="$WORK/ed25519.crt" "$ROOT" >"$WORK/SignedEd25519"
        signature_object "$WORK/SignedEd25519" | jq -e '.mechanism == "pkcs7"' >/dev/null
        signature_object "$WORK/SignedEd25519" | jq -r '.data' | base64 -d >"$WORK/SignedEd25519.p7s"
        signed_payload "$WORK/SignedEd25519" "$WORK/SignedEd25519.payload"
        openssl cms -verify -binary -inform DER -in "$WORK/SignedEd25519.p7s" -content "$WORK/SignedEd25519.payload" -certfile "$WORK/ed25519.crt" -noverify -out /dev/null
        openssl cms -cmsout -print -inform DER -in "$WORK/SignedEd25519.p7s" | grep -E "algorithm: (sha512|ED25519)" >/dev/null

        systemd-manifest verify --certificate="$WORK/ed25519.crt" "$ROOT" "$WORK/SignedEd25519"
        systemd-manifest verify --certificate="$WORK/ed25519.crt" "$ROOT" <"$WORK/SignedEd25519"
        (! systemd-manifest verify --certificate=/usr/share/mkosi.crt "$ROOT" "$WORK/SignedEd25519")
        (! systemd-manifest verify --certificate="$WORK/ed25519.crt" "$ROOT" "$WORK/Signed")
        (! sed 's/"size":11/"size":12/' "$WORK/SignedEd25519" | systemd-manifest verify --certificate="$WORK/ed25519.crt" --field=none "$ROOT")
    else
        (! systemd-manifest make --private-key="$WORK/ed25519.key" --certificate="$WORK/ed25519.crt" "$ROOT")
    fi

    # Ed448 is not supported for signing
    openssl req -x509 -newkey ed448 -nodes -keyout "$WORK/ed448.key" -out "$WORK/ed448.crt" -subj /CN=ed448 -days 2 2>/dev/null
    (! systemd-manifest make --private-key="$WORK/ed448.key" --certificate="$WORK/ed448.crt" "$ROOT")
else
    echo "No mkosi key/certificate or openssl available, skipping signing tests"
fi

: "Inaccessible inodes and metadata make generation fail, unless --graceful is used"
GRACE="$WORK/graceful"
mkdir "$GRACE" "$GRACE/locked"
echo -n "public" >"$GRACE/readable.txt"
echo -n "secret" >"$GRACE/unreadable.txt"
chown -R testuser: "$GRACE"
chmod 0000 "$GRACE/locked" "$GRACE/unreadable.txt"
chmod 0755 "$WORK"
(! runas testuser systemd-manifest make "$GRACE")
(! runas testuser systemd-manifest make --format=mtree "$GRACE")
(! runas testuser systemd-manifest make --format=sha256sums "$GRACE")
(! runas testuser systemd-manifest make --format=list "$GRACE")
runas testuser systemd-manifest make --graceful "$GRACE" >"$WORK/graceful.manifest"
jq --seq -s -e '.[] | select(.name == "readable.txt") | has("sha256")' "$WORK/graceful.manifest" >/dev/null
jq --seq -s -e '.[] | select(.name == "unreadable.txt") | has("sha256") | not' "$WORK/graceful.manifest" >/dev/null
(! jq --seq -s -e '.[] | select(.name == "locked")' "$WORK/graceful.manifest" >/dev/null)
# As inodes may be skipped, the manifest does not claim completeness, and refuses to if asked to
jq --seq -s -e '.[0].complete == "no"' "$WORK/graceful.manifest" >/dev/null
(! runas testuser systemd-manifest make --graceful --complete=yes "$GRACE")
(! runas testuser systemd-manifest make --graceful --complete=no-dir "$GRACE")
runas testuser systemd-manifest make --graceful --format=mtree "$GRACE" >/dev/null
runas testuser systemd-manifest make --graceful --format=sha256sums "$GRACE" >/dev/null
runas testuser systemd-manifest make --graceful --format=list "$GRACE" >/dev/null
# The top-level inode must be covered even in graceful mode
(! runas testuser systemd-manifest make --graceful "$GRACE/locked")

: "File contents that cannot be read make verification fail"
HASHFAIL="$WORK/hashfail"
mkdir "$HASHFAIL"
echo -n "secret" >"$HASHFAIL/unreadable.txt"
chown -R testuser: "$HASHFAIL"
chmod 0000 "$HASHFAIL/unreadable.txt"
systemd-manifest make "$HASHFAIL" >"$WORK/hashfail.manifest"
runas testuser systemd-manifest verify --verify-signature=no --field=size "$HASHFAIL" "$WORK/hashfail.manifest"
(! runas testuser systemd-manifest verify --verify-signature=no --field=hash "$HASHFAIL" "$WORK/hashfail.manifest")
(! runas testuser systemd-manifest verify --verify-signature=no "$HASHFAIL" "$WORK/hashfail.manifest")

: "Linux inode flags are recorded and verified per flag"
INODE="$WORK/inodeflags"
mkdir "$INODE"
echo -n "x" >"$INODE/nodump.txt"
echo -n "y" >"$INODE/plain.txt"
if chattr +d "$INODE/nodump.txt"; then
    systemd-manifest make --field=+flag-no-dump,+flag-no-atime "$INODE" >"$WORK/inodeflags.manifest"
    jq --seq -s -e '.[] | select(.name == "nodump.txt") | .flagNoDump == true and .flagNoAtime == false and (has("flagImmutable") | not)' "$WORK/inodeflags.manifest" >/dev/null
    jq --seq -s -e '.[] | select(.name == "plain.txt") | .flagNoDump == false' "$WORK/inodeflags.manifest" >/dev/null
    systemd-manifest make "$INODE" >"$WORK/inodeflags-default.manifest"
    (! grep -F flagNoDump "$WORK/inodeflags-default.manifest" >/dev/null)
    systemd-manifest verify --verify-signature=no --field=+flag-no-dump,+flag-no-atime "$INODE" "$WORK/inodeflags.manifest"
    chattr -d "$INODE/nodump.txt"
    (! systemd-manifest verify --verify-signature=no --field=+flag-no-dump "$INODE" "$WORK/inodeflags.manifest")
    systemd-manifest verify --verify-signature=no --field=+flag-no-atime "$INODE" "$WORK/inodeflags.manifest"
    systemd-manifest verify --verify-signature=no "$INODE" "$WORK/inodeflags.manifest"
fi

: "FAT attributes, volume serial number and label are recorded and verified"
FSMNT="$(mktemp -d /tmp/manifest-tool-mnt.XXXXXX)"
truncate -s 64M "$WORK/fat.img"
mkfs.vfat -n MANIFEST -i 12ABCD34 "$WORK/fat.img"
echo -n "hidden" >"$WORK/hidden.txt"
echo -n "system" >"$WORK/system.txt"
mcopy -i "$WORK/fat.img" "$WORK/hidden.txt" "$WORK/system.txt" ::/
mattrib -i "$WORK/fat.img" +h -a ::/hidden.txt
mattrib -i "$WORK/fat.img" +s +r -a ::/system.txt
# vfat ignores the read-only attribute of directories, hence their read-only state follows the access mode
mmd -i "$WORK/fat.img" ::/rodir
mattrib -i "$WORK/fat.img" +r ::/rodir
mount -o loop "$WORK/fat.img" "$FSMNT"
FATFIELDS="+read-only,+flag-hidden,+flag-system,+flag-archive,+fat-serial,+fs-label,+fs-uuid"
systemd-manifest make --field="$FATFIELDS" "$FSMNT" >"$WORK/fat.manifest"
jq --seq -s -e '.[0].fatSerial == "12AB-CD34" and (.[0] | has("flagHidden") | not) and (.[0] | has("fsUUID") | not)' "$WORK/fat.manifest" >/dev/null
jq --seq -s -e '.[] | select(.name == "hidden.txt") | .flagHidden == true and .flagSystem == false and (has("readOnly") | not) and .flagArchive == false' "$WORK/fat.manifest" >/dev/null
jq --seq -s -e '.[] | select(.name == "system.txt") | .flagHidden == false and .flagSystem == true and .readOnly == true and .flagArchive == false' "$WORK/fat.manifest" >/dev/null
jq --seq -s -e 'all(.[]; has("flagReadOnly") | not)' "$WORK/fat.manifest" >/dev/null
jq --seq -s -e '.[0] | has("readOnly") | not' "$WORK/fat.manifest" >/dev/null
jq --seq -s -e '.[] | select(.name == "rodir") | .type == "dir" and (has("readOnly") | not)' "$WORK/fat.manifest" >/dev/null
# Only the FAT attributes that are asked for are recorded
systemd-manifest make --field=+flag-hidden "$FSMNT" >"$WORK/flag-hidden.manifest"
jq --seq -s -e '.[] | select(.name == "hidden.txt") | .flagHidden == true and (has("flagSystem") | not) and (has("flagArchive") | not)' "$WORK/flag-hidden.manifest" >/dev/null
(! jq --seq -s -e '.[0] | has("fatSerial")' "$WORK/flag-hidden.manifest" >/dev/null)
systemd-manifest make --field=+fat-serial "$FSMNT" | jq --seq -s -e '.[0].fatSerial == "12AB-CD34"' >/dev/null
# The label is only recorded if the kernel can report it for FAT, and then as generic "fsLabel", as is
if jq --seq -s -e '.[0] | has("fsLabel")' "$WORK/fat.manifest" >/dev/null; then
    jq --seq -s -e '.[0].fsLabel | startswith("MANIFEST")' "$WORK/fat.manifest" >/dev/null
fi
systemd-manifest verify --verify-signature=no --field="$FATFIELDS" "$FSMNT" "$WORK/fat.manifest"
# A changed serial number is detected
sed 's/"12AB-CD34"/"12AB-CD35"/' "$WORK/fat.manifest" >"$WORK/fat-serial.manifest"
(! systemd-manifest verify --verify-signature=no --field="$FATFIELDS" "$FSMNT" "$WORK/fat-serial.manifest")
(! systemd-manifest verify --verify-signature=no --field=+fat-serial "$FSMNT" "$WORK/fat-serial.manifest")
systemd-manifest verify --verify-signature=no --field=+fs-uuid,+fs-label "$FSMNT" "$WORK/fat-serial.manifest"
systemd-manifest verify --verify-signature=no "$FSMNT" "$WORK/fat-serial.manifest"
# FAT has no UUID, hence a UUID does not apply there and is ignored, and nothing is derived from it
sed 's/"fatSerial" *: *"12AB-CD34"/&,"fsUUID":"0fc63daf-8483-4772-8e79-3d69d8477de4"/' "$WORK/fat.manifest" >"$WORK/fat-uuid.manifest"
jq --seq -s -e '.[0] | has("fsUUID")' "$WORK/fat-uuid.manifest" >/dev/null
systemd-manifest verify --verify-signature=no --field=+fs-uuid "$FSMNT" "$WORK/fat-uuid.manifest"
systemd-manifest verify --verify-signature=no --field=+fs-uuid,+fat-serial "$FSMNT" "$WORK/fat-uuid.manifest"
sed 's/"fatSerial" *: *"12AB-CD34"/"fsUUID":"12abcd34-5678-4ef0-9abc-def012345678"/' "$WORK/fat.manifest" >"$WORK/fat-uuid-only.manifest"
jq --seq -s -e '(.[0] | has("fsUUID")) and (.[0] | has("fatSerial") | not)' "$WORK/fat-uuid-only.manifest" >/dev/null
systemd-manifest verify --verify-signature=no --field=+fs-uuid,+fat-serial "$FSMNT" "$WORK/fat-uuid-only.manifest"
umount "$FSMNT"
# Modify a copy of the image, rather than the image itself: the loop device of the previous mount might
# still be attached (e.g. because udev still has it open when it is auto-cleared), in which case
# "mount -o loop" would reuse it for the same backing file, and its block device cache would not reflect
# the changes mattrib made to the backing file behind its back.
cp "$WORK/fat.img" "$WORK/fat-unhidden.img"
mattrib -i "$WORK/fat-unhidden.img" -h ::/hidden.txt
mount -o loop "$WORK/fat-unhidden.img" "$FSMNT"
(! systemd-manifest verify --verify-signature=no --field="$FATFIELDS" "$FSMNT" "$WORK/fat.manifest")
(! systemd-manifest verify --verify-signature=no --field=+flag-hidden "$FSMNT" "$WORK/fat.manifest")
systemd-manifest verify --verify-signature=no --field=+flag-system,+read-only,+flag-archive,+fat-serial "$FSMNT" "$WORK/fat.manifest"
# FAT attributes and the FAT volume serial number are ignored when verifying against a non-FAT file system
mkdir "$WORK/fatcopy"
cp "$FSMNT/hidden.txt" "$FSMNT/system.txt" "$WORK/fatcopy/"
mkdir "$WORK/fatcopy/rodir"
umount "$FSMNT"
systemd-manifest verify --verify-signature=no --field=-mode,-uid,-gid,-hash,-size,+read-only,+flag-hidden,+flag-system,+flag-archive "$WORK/fatcopy" "$WORK/fat.manifest"
systemd-manifest verify --verify-signature=no --field=-mode,-uid,-gid,-hash,-size,+read-only,+flag-hidden,+flag-system,+flag-archive,+fat-serial "$WORK/fatcopy" "$WORK/fat.manifest"

: "systemd-vpick uses UAPI.16 manifests of .v/ directories on FAT in automatic mode"
truncate -s 64M "$WORK/vpick.img"
mkfs.vfat "$WORK/vpick.img"
mount -o loop "$WORK/vpick.img" "$FSMNT"
mkdir -p "$FSMNT/foo.v/sub"
echo -n 1 >"$FSMNT/foo.v/foo_1.raw"
echo -n 5 >"$FSMNT/foo.v/foo_5.raw"
echo -n 3 >"$FSMNT/foo.v/foo_3.raw"
echo -n 4 >"$FSMNT/foo.v/foo_4.raw"
echo -n 4 >"$FSMNT/foo.v/sub/foo_4.raw"
# Without a manifest the directory listing is used
test "$(systemd-vpick --manifest=auto --suffix=.raw "$FSMNT/foo.v")" = "$FSMNT/foo.v/foo_5.raw"
# foo_5.raw is not listed, foo_3.raw has an additional URL source, and the contents of foo_4.raw are not
# stored in the file of its own name, hence it is ignored
printf '\x1e{"mediaType":"application/vnd.uapi.16.manifest"}\n\x1e{"name":"foo_1.raw"}\n\x1e{"name":"foo_3.raw","contents":[{"url":"https://example.com/foo_3.raw"},{"file":"foo_3.raw"}]}\n\x1e{"name":"foo_4.raw","contents":[{"file":"sub/foo_4.raw"}]}\n\x1e{"mediaType":"application/vnd.uapi.16.trailer"}\n' >"$FSMNT/foo.v/Uapi16Manifest"
test "$(systemd-vpick --manifest=auto --suffix=.raw "$FSMNT/foo.v")" = "$FSMNT/foo.v/foo_3.raw"
test "$(systemd-vpick --manifest=auto --suffix=.raw -V 1 "$FSMNT/foo.v")" = "$FSMNT/foo.v/foo_1.raw"
(! systemd-vpick --manifest=auto --suffix=.raw -V 5 "$FSMNT/foo.v")
(! systemd-vpick --manifest=auto --suffix=.raw -V 4 "$FSMNT/foo.v")
rm "$FSMNT/foo.v/foo_3.raw"
test "$(systemd-vpick --manifest=auto --suffix=.raw "$FSMNT/foo.v")" = "$FSMNT/foo.v/foo_1.raw"
test "$(systemd-vpick --manifest=no --suffix=.raw "$FSMNT/foo.v")" = "$FSMNT/foo.v/foo_5.raw"
# Off FAT automatic mode ignores the manifest
cp -r "$FSMNT/foo.v" "$WORK/"
test "$(systemd-vpick --manifest=auto --suffix=.raw "$WORK/foo.v")" = "$WORK/foo.v/foo_5.raw"
test "$(systemd-vpick --manifest=yes --suffix=.raw "$WORK/foo.v")" = "$WORK/foo.v/foo_1.raw"
# Only the listed entries are considered, whether the manifest declares itself complete or not
for complete in yes no no-dir foobar; do
    sed "s/manifest\"}/manifest\",\"complete\":\"$complete\"}/" "$WORK/foo.v/Uapi16Manifest" >"$FSMNT/foo.v/Uapi16Manifest"
    test "$(systemd-vpick --manifest=auto --suffix=.raw "$FSMNT/foo.v")" = "$FSMNT/foo.v/foo_1.raw"
    (! systemd-vpick --manifest=auto --suffix=.raw -V 5 "$FSMNT/foo.v")
done
umount "$FSMNT"

: "File system UUID and label are recorded and verified"
truncate -s 64M "$WORK/ext4.img"
mkfs.ext4 -q -L manifesttest -U 0fc63daf-8483-4772-8e79-3d69d8477de4 "$WORK/ext4.img"
mount -o loop "$WORK/ext4.img" "$FSMNT"
echo -n "x" >"$FSMNT/file.txt"
systemd-manifest make --field=+fs-uuid,+fs-label,+fat-serial "$FSMNT" >"$WORK/ext4.manifest"
jq --seq -s -e '.[0].fsLabel == "manifesttest" and (.[0] | has("fatSerial") | not)' "$WORK/ext4.manifest" >/dev/null
systemd-manifest make --field=+fs-label "$FSMNT" | jq --seq -s -e '(.[0] | has("fsLabel")) and (.[0] | has("fsUUID") | not)' >/dev/null
systemd-manifest verify --verify-signature=no --field=+fs-uuid,+fs-label "$FSMNT" "$WORK/ext4.manifest"
sed 's/"manifesttest"/"othertest"/' "$WORK/ext4.manifest" >"$WORK/ext4-label.manifest"
(! systemd-manifest verify --verify-signature=no --field=+fs-label "$FSMNT" "$WORK/ext4-label.manifest")
systemd-manifest verify --verify-signature=no --field=+fs-uuid "$FSMNT" "$WORK/ext4-label.manifest"
# ext4 has no FAT volume serial number, hence it does not apply there and is ignored
sed 's/"fsLabel" *: *"manifesttest"/&,"fatSerial":"12AB-CD34"/' "$WORK/ext4.manifest" >"$WORK/ext4-serial.manifest"
jq --seq -s -e '.[0].fatSerial == "12AB-CD34"' "$WORK/ext4-serial.manifest" >/dev/null
systemd-manifest verify --verify-signature=no --field=+fat-serial "$FSMNT" "$WORK/ext4-serial.manifest" 2>&1 |
    grep "^1 fields listed in the manifest not verified" >/dev/null
systemd-manifest verify --verify-signature=no --field=+fs-label "$FSMNT" "$WORK/ext4-serial.manifest"
# The generic FS_IOC_GETFSUUID ioctl is only available since kernel 6.9 (but might be backported, e.g. on
# CentOS 9), without it no UUID is recorded
if jq --seq -s -e '.[0] | has("fsUUID")' "$WORK/ext4.manifest" >/dev/null; then
    jq --seq -s -e '.[0].fsUUID == "0fc63daf-8483-4772-8e79-3d69d8477de4"' "$WORK/ext4.manifest" >/dev/null
    # Each field may be selected on its own
    systemd-manifest make --field=+fs-uuid "$FSMNT" | jq --seq -s -e '(.[0] | has("fsUUID")) and (.[0] | has("fsLabel") | not)' >/dev/null
    sed 's/0fc63daf-8483/0fc63daf-8484/' "$WORK/ext4.manifest" >"$WORK/ext4-uuid.manifest"
    (! systemd-manifest verify --verify-signature=no --field=+fs-uuid "$FSMNT" "$WORK/ext4-uuid.manifest")
    systemd-manifest verify --verify-signature=no --field=+fs-label "$FSMNT" "$WORK/ext4-uuid.manifest"
else
    (! systemd-analyze compare-versions "$(uname -r)" ge 6.9)
fi
umount "$FSMNT"
rmdir "$FSMNT"
FSMNT=

: "Help and introspection work"
systemd-manifest --help >/dev/null
systemd-manifest --version >/dev/null
systemd-manifest make --help >/dev/null
