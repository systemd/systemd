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
    chattr -R -i "$WORK" 2>/dev/null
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

: "mtree cannot be verified"
(! systemd-manifest verify "$ROOT" "$WORK/tree.mtree")
(! systemd-manifest verify --format=mtree "$ROOT" <"$WORK/tree.mtree")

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
# Only what the manifest lists is checked, additional files in the tree are fine
(! grep -F "extra.txt" "$WORK/uapi16.log")
grep -F "regular.txt: Hash mismatch." "$WORK/uapi16.log"
grep -F "subdir/nested.txt: Expected access mode 00644, but found 00600." "$WORK/uapi16.log"
grep -F "hardlink_b: Inode token 1 in manifest already used by a different inode, not a hardlink." "$WORK/uapi16.log"
grep -F "symlink: Symlink target mismatch." "$WORK/uapi16.log"
grep -F "fifo: Expected inode type 'fifo', but found 'reg'." "$WORK/uapi16.log"
grep -F "Found 6 mismatches between manifest and directory tree." "$WORK/uapi16.log"
(! systemd-manifest verify --verify-signature=no "$WORK/broken" "$WORK/Uapi16Manifest")

# Only checking contents ignores the mode change and the hardlink
set +o pipefail
systemd-manifest verify --verify-signature=no --field=size,hash "$WORK/broken" "$WORK/Uapi16Manifest" 2>&1 | tee "$WORK/uapi16-content.log"
set -o pipefail
grep -F "Found 3 mismatches between manifest and directory tree." "$WORK/uapi16-content.log"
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

: "Acquisition replicates a directory tree, with all metadata a manifest can record"
# Everything but the user and group names (which are never acquired), and the file system identity
# (which describes the file system, not the inodes on it)
ACQUIRE_FIELDS=all,-user-name,-group-name,-fs-uuid,-fs-label,-fat-serial
SIMPLE="$WORK/simple"
mkdir -p "$SIMPLE/subdir"
echo -n "hello world" >"$SIMPLE/regular.txt"
: >"$SIMPLE/empty.txt"
echo -n "nested" >"$SIMPLE/subdir/nested.txt"
echo -n "read-only" >"$SIMPLE/readonly.txt"
echo -n "owned" >"$SIMPLE/owned.txt"
echo -n "hardlinked" >"$SIMPLE/hardlink_a"
ln "$SIMPLE/hardlink_a" "$SIMPLE/subdir/hardlink_b"
ln -s regular.txt "$SIMPLE/symlink"
ln -s ../nowhere "$SIMPLE/subdir/dangling"
mkfifo "$SIMPLE/fifo"
mknod "$SIMPLE/chardev" c 1 3
mknod "$SIMPLE/blockdev" b 7 0
chmod 0640 "$SIMPLE/regular.txt"
chmod 0444 "$SIMPLE/readonly.txt"
chmod 0750 "$SIMPLE/subdir"
chmod 0600 "$SIMPLE/fifo"
# The nobody group is called differently on different distributions
NOBODY_GROUP="$(id -gn nobody)"
chown nobody:"$NOBODY_GROUP" "$SIMPLE/owned.txt"
setfattr -n user.foo -v bar "$SIMPLE/regular.txt"
setfattr -n user.empty "$SIMPLE/subdir"
touch -h -d "2001-02-03 04:05:06" "$SIMPLE"/* "$SIMPLE/subdir"/* "$SIMPLE/subdir"
# Inode flags, where the file system supports them. Immutable inodes cannot be hard linked, hence
# acquisition has to lift the flag temporarily for the later hard link in another directory.
if chattr +d "$SIMPLE/regular.txt" 2>/dev/null; then
    chattr +i "$SIMPLE/hardlink_a"
    chattr +A "$SIMPLE/subdir"
fi
# The manifest is placed in the directory itself, which acquisition then acquires the files from
systemd-manifest make --field="$ACQUIRE_FIELDS" "$SIMPLE" >"$WORK/simple.Uapi16Manifest"
mv "$WORK/simple.Uapi16Manifest" "$SIMPLE/Uapi16Manifest"
systemd-manifest acquire --verify-signature=no --field="$ACQUIRE_FIELDS" "$SIMPLE/Uapi16Manifest" "$WORK/replica"
systemd-manifest verify --verify-signature=no --field="$ACQUIRE_FIELDS" "$WORK/replica" "$SIMPLE/Uapi16Manifest"
test ! -e "$WORK/replica/Uapi16Manifest"
test "$(readlink "$WORK/replica/symlink")" = regular.txt
test "$(readlink "$WORK/replica/subdir/dangling")" = ../nowhere
test -p "$WORK/replica/fifo"
test "$(stat -c '%t:%T' "$WORK/replica/chardev")" = 1:3
test "$(stat -c '%t:%T' "$WORK/replica/blockdev")" = 7:0
test "$WORK/replica/hardlink_a" -ef "$WORK/replica/subdir/hardlink_b"
test "$(stat -c '%U:%G' "$WORK/replica/owned.txt")" = "nobody:$NOBODY_GROUP"
test "$(getfattr --only-values -n user.foo "$WORK/replica/regular.txt")" = bar
# Fields not selected are ignored, by default for example the timestamps, extended attributes and flags
systemd-manifest acquire --verify-signature=no "$SIMPLE/Uapi16Manifest" "$WORK/replica-default"
systemd-manifest verify --verify-signature=no "$WORK/replica-default" "$SIMPLE/Uapi16Manifest"
(! systemd-manifest verify --verify-signature=no --field=+mtime "$WORK/replica-default" "$SIMPLE/Uapi16Manifest")
(! getfattr -n user.foo "$WORK/replica-default/regular.txt")
# Directories are inaccessible to others while being populated, but end up with the default access mode if
# the mode is not acquired, while directories that existed already keep theirs
systemd-manifest acquire --verify-signature=no --field=-mode "$SIMPLE/Uapi16Manifest" "$WORK/replica-nomode"
DEFAULT_DIR_MODE="$(printf '%o' $(( 0777 & ~$(umask) )))"
test "$(stat -c %a "$WORK/replica-nomode")" = "$DEFAULT_DIR_MODE"
test "$(stat -c %a "$WORK/replica-nomode/subdir")" = "$DEFAULT_DIR_MODE"
mkdir -p "$WORK/replica-existing/subdir"
chmod 0711 "$WORK/replica-existing" "$WORK/replica-existing/subdir"
systemd-manifest acquire --verify-signature=no --field=-mode "$SIMPLE/Uapi16Manifest" "$WORK/replica-existing"
test "$(stat -c %a "$WORK/replica-existing")" = 711
test "$(stat -c %a "$WORK/replica-existing/subdir")" = 711
# Something other than a directory where the manifest lists one is refused, and never followed
mkdir -p "$WORK/replica-symlink" "$WORK/elsewhere"
ln -s ../elsewhere "$WORK/replica-symlink/subdir"
(! systemd-manifest acquire --verify-signature=no "$SIMPLE/Uapi16Manifest" "$WORK/replica-symlink")
test -L "$WORK/replica-symlink/subdir"
test -z "$(ls -A "$WORK/elsewhere")"
mkdir -p "$WORK/replica-notdir"
: >"$WORK/replica-notdir/subdir"
(! systemd-manifest acquire --verify-signature=no "$SIMPLE/Uapi16Manifest" "$WORK/replica-notdir")
test -f "$WORK/replica-notdir/subdir"
systemd-manifest acquire --verify-signature=no --field=-symlink,-device,-hardlink "$SIMPLE/Uapi16Manifest" "$WORK/replica-less"
test ! -L "$WORK/replica-less/symlink"
test ! -e "$WORK/replica-less/chardev"
test -p "$WORK/replica-less/fifo"
test ! "$WORK/replica-less/hardlink_a" -ef "$WORK/replica-less/subdir/hardlink_b"
cmp "$WORK/replica-less/hardlink_a" "$WORK/replica-less/subdir/hardlink_b"
# User and group names are never acquired
(! systemd-manifest acquire --verify-signature=no --field=+user-name "$SIMPLE/Uapi16Manifest" "$WORK/replica-names")
(! systemd-manifest acquire --verify-signature=no --field=+group-name "$SIMPLE/Uapi16Manifest" "$WORK/replica-names")
# Directories importing their listing from a sub-manifest are refused
jq --seq -c 'if .name == "subdir" then .contents = [{file: "subdir.Uapi16Manifest"}] else . end' \
    "$SIMPLE/Uapi16Manifest" >"$WORK/sub.Uapi16Manifest"
mv "$WORK/sub.Uapi16Manifest" "$SIMPLE/sub.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no "$SIMPLE/sub.Uapi16Manifest" "$WORK/replica-sub")
test ! -e "$WORK/replica-sub/subdir"
chattr -R -i "$SIMPLE" "$WORK/replica" "$WORK/replica-default" "$WORK/replica-less" "$WORK/replica-sub" 2>/dev/null || :
rm -rf "$SIMPLE" "$WORK/replica" "$WORK/replica-default" "$WORK/replica-less" "$WORK/replica-names" "$WORK/replica-sub"

: "Acquisition of inline data, plain and encoded, and of a part of it"
INLINE="$WORK/inline"
mkdir -p "$INLINE"
echo -n "hello inline world" >"$INLINE/plain.txt"
echo -n "0123456789" >"$INLINE/range.txt"
echo -n "compressed inline data" >"$INLINE/encoded.txt"
echo -n "abcdef" >"$INLINE/encoded-range.txt"
# "systemd-manifest make" only generates references to files, hence add the inline data by hand
systemd-manifest make --field=size,hash "$INLINE" >"$WORK/inline.base"
inline_manifest() {
    jq --seq -c \
       --arg plain "$(echo -n "$1" | base64 -w0)" \
       --arg range "$(echo -n "XXXX0123456789YYYY" | base64 -w0)" \
       --arg encoded "$(echo -n "$2" | zstd -q -c | base64 -w0)" \
       --arg encrange "$(echo -n "AAAAabcdefBBBB" | gzip -c | base64 -w0)" '
        if .name == "plain.txt" then .contents = [{literal: $plain}]
        elif .name == "range.txt" then .contents = [{literal: $range, offset: 4, originalSize: 18}]
        elif .name == "encoded.txt" then .contents = [{literal: $encoded, encoding: "zstd"}]
        elif .name == "encoded-range.txt" then .contents = [{literal: $encrange, encoding: "gzip", offset: 4, originalSize: 14}]
        else . end' "$WORK/inline.base"
}
inline_manifest "hello inline world" "compressed inline data" >"$WORK/inline.Uapi16Manifest"
systemd-manifest acquire --verify-signature=no "$WORK/inline.Uapi16Manifest" "$WORK/replica-inline"
for f in plain.txt range.txt encoded.txt encoded-range.txt; do
    cmp "$INLINE/$f" "$WORK/replica-inline/$f"
done
# Inline data, plain or encoded, that does not match the file's digest is refused
inline_manifest "hello inline WORLD" "compressed inline data" >"$WORK/inline-bad.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no "$WORK/inline-bad.Uapi16Manifest" "$WORK/replica-inline-bad")
test ! -e "$WORK/replica-inline-bad/plain.txt"
# The manifest carries no access modes, hence the directories created by the failed attempt got the default
test "$(stat -c %a "$WORK/replica-inline-bad")" = "$DEFAULT_DIR_MODE"
inline_manifest "hello inline world" "compressed inline DATA" >"$WORK/inline-bad.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no "$WORK/inline-bad.Uapi16Manifest" "$WORK/replica-inline-bad2")
test ! -e "$WORK/replica-inline-bad2/encoded.txt"
# Inline data shorter than the offset of the file in it, or than the file, is refused
jq --seq -c --arg data "$(echo -n "short" | base64 -w0)" '
    if .name == "plain.txt" then .contents = [{literal: $data, offset: 100}] else . end' "$WORK/inline.Uapi16Manifest" >"$WORK/inline-short.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no "$WORK/inline-short.Uapi16Manifest" "$WORK/replica-inline-short")
test ! -e "$WORK/replica-inline-short/plain.txt"
jq --seq -c --arg data "$(echo -n "short" | base64 -w0)" '
    if .name == "plain.txt" then .contents = [{literal: $data}] else . end' "$WORK/inline.Uapi16Manifest" >"$WORK/inline-short.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no "$WORK/inline-short.Uapi16Manifest" "$WORK/replica-inline-short2")
test ! -e "$WORK/replica-inline-short2/plain.txt"
# Encoded inline data that decodes to more than the file, without declaring the size of the decoded data,
# carries the file at its beginning
jq --seq -c --arg data "$(echo -n "compressed inline data, and more" | zstd -q -c | base64 -w0)" '
    if .name == "encoded.txt" then .contents = [{literal: $data, encoding: "zstd"}] else . end' "$WORK/inline.Uapi16Manifest" >"$WORK/inline-long.Uapi16Manifest"
systemd-manifest acquire --verify-signature=no "$WORK/inline-long.Uapi16Manifest" "$WORK/replica-inline-long"
cmp "$INLINE/encoded.txt" "$WORK/replica-inline-long/encoded.txt"
# … but if it decodes to less, it is refused, also if the digest is not checked
jq --seq -c --arg data "$(echo -n "compressed" | zstd -q -c | base64 -w0)" '
    if .name == "encoded.txt" then .contents = [{literal: $data, encoding: "zstd"}] else . end' "$WORK/inline.Uapi16Manifest" >"$WORK/inline-short.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no --field=-hash "$WORK/inline-short.Uapi16Manifest" "$WORK/replica-inline-short3")
test ! -e "$WORK/replica-inline-short3/encoded.txt"
rm -rf "$INLINE" "$WORK"/inline* "$WORK"/replica-inline*

: "Acquisition checks sizes, and tries the sources in order, also if the manifest is located in a directory whose name needs escaping in URLs"
SOURCES="$WORK/sources #1?%"
mkdir -p "$SOURCES"
echo -n "fallback data" >"$SOURCES/file.txt"
echo -n "fallback DATA" >"$SOURCES/other.txt"
systemd-manifest make --field=size,hash "$SOURCES" >"$WORK/sources.base"
cp "$WORK/sources.base" "$SOURCES/Uapi16Manifest"
systemd-manifest acquire --verify-signature=no "$SOURCES/Uapi16Manifest" "$WORK/replica-sources"
cmp "$SOURCES/file.txt" "$WORK/replica-sources/file.txt"
cmp "$SOURCES/other.txt" "$WORK/replica-sources/other.txt"
# A source larger than the file carries the file at its beginning, unless an offset is specified
echo -n "fallback data, and more" >"$SOURCES/large.txt"
jq --seq -c 'if .name == "file.txt" then .contents = [{file: "large.txt"}] else . end' "$WORK/sources.base" >"$SOURCES/large.Uapi16Manifest"
systemd-manifest acquire --verify-signature=no "$SOURCES/large.Uapi16Manifest" "$WORK/replica-sources-large"
cmp "$SOURCES/file.txt" "$WORK/replica-sources-large/file.txt"
# A source smaller than the file is refused, also if the digest is not checked
jq --seq -c 'if .name == "file.txt" then .size = 100 else . end' "$WORK/sources.base" >"$SOURCES/size.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no --field=-hash "$SOURCES/size.Uapi16Manifest" "$WORK/replica-sources-size")
test ! -e "$WORK/replica-sources-size/file.txt"
# Sources that do not work (a missing file, a file that does not match the digest) are skipped
jq --seq -c --arg data "$(echo -n "fallback data" | base64 -w0)" '
    if .name == "file.txt" then .contents = [{file: "missing.txt"}, {file: "other.txt"}, {literal: $data}] else . end' \
    "$WORK/sources.base" >"$SOURCES/fallback.Uapi16Manifest"
systemd-manifest acquire --verify-signature=no "$SOURCES/fallback.Uapi16Manifest" "$WORK/replica-sources-fallback"
cmp "$SOURCES/file.txt" "$WORK/replica-sources-fallback/file.txt"
# … but if none works, acquisition fails
jq --seq -c 'if .name == "file.txt" then .contents = [{file: "missing.txt"}, {file: "other.txt"}] else . end' \
    "$WORK/sources.base" >"$SOURCES/nofallback.Uapi16Manifest"
(! systemd-manifest acquire --verify-signature=no "$SOURCES/nofallback.Uapi16Manifest" "$WORK/replica-sources-nofallback")
test ! -e "$WORK/replica-sources-nofallback/file.txt"
rm -rf "$SOURCES" "$WORK/sources.base" "$WORK"/replica-sources*

if [[ -f /usr/share/mkosi.key && -f /usr/share/mkosi.crt ]]; then
    : "Acquisition with signature verification"
    SIGNED="$WORK/signed"
    mkdir -p "$SIGNED/sub"
    echo -n "signed one" >"$SIGNED/one.txt"
    echo -n "signed two" >"$SIGNED/sub/two.txt"
    systemd-manifest make --private-key=/usr/share/mkosi.key --certificate=/usr/share/mkosi.crt "$SIGNED" >"$WORK/signed.Uapi16Manifest"
    mv "$WORK/signed.Uapi16Manifest" "$SIGNED/Uapi16Manifest"
    systemd-manifest acquire --certificate=/usr/share/mkosi.crt "$SIGNED/Uapi16Manifest" "$WORK/replica-signed"
    cmp "$SIGNED/one.txt" "$WORK/replica-signed/one.txt"
    cmp "$SIGNED/sub/two.txt" "$WORK/replica-signed/sub/two.txt"
    # The digests are what authenticates the files, hence they must be checked
    (! systemd-manifest acquire --certificate=/usr/share/mkosi.crt --field=-hash "$SIGNED/Uapi16Manifest" "$WORK/replica-signed-nohash")
    test ! -e "$WORK/replica-signed-nohash"
    # A file that does not match its digest is refused
    echo -n "SIGNED one" >"$SIGNED/one.txt"
    (! systemd-manifest acquire --certificate=/usr/share/mkosi.crt "$SIGNED/Uapi16Manifest" "$WORK/replica-signed-tampered")
    test ! -e "$WORK/replica-signed-tampered/one.txt"
    # An unsigned manifest is refused
    systemd-manifest make "$SIGNED" >"$WORK/unsigned.Uapi16Manifest"
    (! systemd-manifest acquire --certificate=/usr/share/mkosi.crt "$WORK/unsigned.Uapi16Manifest" "$WORK/replica-unsigned")
    rm -rf "$SIGNED" "$WORK/unsigned.Uapi16Manifest" "$WORK"/replica-signed* "$WORK/replica-unsigned"
fi

: "Help and introspection work"
systemd-manifest --help >/dev/null
systemd-manifest --version >/dev/null
systemd-manifest make --help >/dev/null
