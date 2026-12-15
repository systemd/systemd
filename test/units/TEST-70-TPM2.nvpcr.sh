#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

export SYSTEMD_LOG_LEVEL=debug
SD_PCREXTEND="/usr/lib/systemd/systemd-pcrextend"
SD_TPM2SETUP="/usr/lib/systemd/systemd-tpm2-setup"
SD_MEASURE="/usr/lib/systemd/systemd-measure"

if [[ ! -x "${SD_PCREXTEND:?}" ]] || [[ ! -x "${SD_MEASURE:?}" ]] || ! tpm_has_pcr sha256 11; then
    echo "$SD_PCREXTEND, $SD_MEASURE or PCR sysfs files not found, skipping PCR extension tests"
    exit 77
fi

at_exit() {
    if [[ $? -ne 0 ]]; then
        # Dump the event log on fail, to make debugging a bit easier
        jq --seq --slurp </run/log/systemd/tpm2-measure.log
    fi

    if [[ -e /dev/mapper/test-nvpcr ]]; then
        systemd-cryptsetup detach test-nvpcr || :
    fi
    mv -f /run/systemd/tpm2-pcr-public-key.pem.bak /run/systemd/tpm2-pcr-public-key.pem
    mv -f /run/systemd/tpm2-pcr-signature.json.bak /run/systemd/tpm2-pcr-signature.json
    rm -f /tmp/tpm2-pcr-private-key.pem /tmp/tpm2-pcr-public-key.pem /tmp/tpm2-pcr-signature.json.valid
    rm -rf /run/nvpcr /tmp/nvpcr
    rm -f /var/tmp/nvpcr.raw /var/tmp/nvpcr-untrusted.raw /run/verity.d/test-70-nvpcr.crt
    rm -f /run/systemd/nvpcr/test.auth /run/systemd/nvpcr/test2.auth /run/systemd/nvpcr/aaa.auth /run/systemd/nvpcr/zzz.auth /run/systemd/nvpcr/unauth.auth /run/systemd/nvpcr/unauth2.auth
    rm -f /tmp/test.policy
    rm -f /run/systemd/tpm2-nv-space-exhausted-orderly
}

trap at_exit EXIT

# systemd-tpm2-setup returns EX_UNAVAILABLE rather than 0 when it cannot set something up but this
# is still considered success. This happens at the moment because there is no EK certificate in
# QEMU guests. NvPCRs can only be initialized from the initrd, so pretend we're running there, as
# systemd-tpm2-setup-early.service would be.
run_tpm2_setup() {
    local rc=0
    SYSTEMD_IN_INITRD=1 "$SD_TPM2SETUP" --early=yes || rc=$?
    [[ "$rc" -eq 0 || "$rc" -eq 69 ]]
}

# Temporarily override sd-pcrextend's sanity checks
export SYSTEMD_FORCE_MEASURE=1

# Temporarily override the PCR signing key and PCR signatures to create a signed
# PCR policy that's valid for the current state
mv /run/systemd/tpm2-pcr-public-key.pem /run/systemd/tpm2-pcr-public-key.pem.bak
# XXX: This gets removed in TEST-70-TPM2.measure.sh, but the intention here is to preserve the original one.
touch /run/systemd/tpm2-pcr-signature.json
mv /run/systemd/tpm2-pcr-signature.json /run/systemd/tpm2-pcr-signature.json.bak
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "/tmp/tpm2-pcr-private-key.pem"
openssl rsa -pubout -in "/tmp/tpm2-pcr-private-key.pem" -out "/run/systemd/tpm2-pcr-public-key.pem"
"$SD_MEASURE" sign --current --bank sha256 --private-key="/tmp/tpm2-pcr-private-key.pem" --public-key="/run/systemd/tpm2-pcr-public-key.pem" --phase=":" --policyref="initrd" >"/run/systemd/tpm2-pcr-signature.json"

mkdir -p /run/nvpcr

cat >/run/nvpcr/test.nvpcr <<EOF
{"name":"test","algorithm":"sha256","nvIndex":30474762}
EOF
run_tpm2_setup
test -f /run/systemd/nvpcr/test.auth
# The initial measurement is all zeroes
DIGEST_BASE_UNINITIALIZED="0000000000000000000000000000000000000000000000000000000000000000"
DIGEST_INITIAL_MEASUREMENT="0000000000000000000000000000000000000000000000000000000000000000"
DIGEST_BASE_EXPECTED=$(echo "$DIGEST_BASE_UNINITIALIZED$DIGEST_INITIAL_MEASUREMENT" | tr '[:lower:]' '[:upper:]' | basenc --base16 -d | openssl dgst -sha256 -hex -r | cut -d' ' -f1)
DIGEST_BASE="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .value')"
test "$DIGEST_BASE" = "$DIGEST_BASE_EXPECTED"

ANCHOR_MEASUREMENT_STRING_EXPECTED="nvpcr-init:test:0x1d1020a:$(tpm2_nvreadpublic 0x01d1020a | awk '/name:/{print $2; exit}')"
ANCHOR_MEASUREMENT_STRING=$(jq --seq --slurp -r '[.[] | select(.content.eventType=="nvpcr-init") | .content.string] | last' </run/log/systemd/tpm2-measure.log)
test "$ANCHOR_MEASUREMENT_STRING" = "$ANCHOR_MEASUREMENT_STRING_EXPECTED"

"$SD_PCREXTEND" --nvpcr=test schrumpel
DIGEST_MEASURED="$(echo -n "schrumpel" | openssl dgst -sha256 -hex -r | cut -d' ' -f1)"
DIGEST_EXPECTED="$(echo "$DIGEST_BASE$DIGEST_MEASURED" | tr '[:lower:]' '[:upper:]' | basenc --base16 -d | openssl dgst -sha256 -hex -r | cut -d' ' -f1)"
DIGEST_ACTUAL="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .value')"
test "$DIGEST_ACTUAL" = "$DIGEST_EXPECTED"

# Now "destroy" the value via another measurement (this time we use Varlink, to test the API)
varlinkctl call /usr/lib/systemd/systemd-pcrextend io.systemd.PCRExtend.Extend '{"nvpcr":"test","text":"schnurz"}'
DIGEST_ACTUAL2="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .value')"
test "$DIGEST_ACTUAL2" != "$DIGEST_EXPECTED"

# And calculate the new result
DIGEST_MEASURED2="$(echo -n "schnurz" | openssl dgst -sha256 -hex -r | cut -d' ' -f1)"
DIGEST_EXPECTED2="$(echo "$DIGEST_EXPECTED$DIGEST_MEASURED2" | tr '[:lower:]' '[:upper:]' | basenc --base16 -d | openssl dgst -sha256 -hex -r | cut -d' ' -f1)"
test "$DIGEST_ACTUAL2" = "$DIGEST_EXPECTED2"

# Make sure that systemd-tpm2-setup recognizes the pre-existing NV index as valid, to simulate
# what we expect on a fresh boot. It must find the index without first trying to define it, which
# would make the TSS log an error.
POLICY=$(tpm2_nvreadpublic 0x01d1020a | awk '/authorization policy:/{print $3; exit}')
NAME_EXPECTED=$(tpm2_nvreadpublic 0x01d1020a | awk '/name:/{print $2; exit}')
echo "$POLICY" | basenc --base16 -d >/tmp/test.policy
rm -f /run/systemd/nvpcr/test.auth
tpm2_nvundefine -C o 0x01d1020a
tpm2_nvdefine -C o -s 32 -g sha256 -a "policywrite|ownerread|authread|orderly|clear_stclear|nt=extend" -L /tmp/test.policy 0x01d1020a
SETUP_LOG="$(run_tpm2_setup 2>&1)"
(! grep -F "Esys_NV_DefineSpace" <<<"$SETUP_LOG" >/dev/null)
test -f /run/systemd/nvpcr/test.auth
DIGEST_ACTUAL3="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .value')"
test "$DIGEST_ACTUAL3" = "$DIGEST_BASE_EXPECTED"
NAME_ACTUAL=$(tpm2_nvreadpublic 0x01d1020a | awk '/name:/{print $2; exit}')
test "$NAME_ACTUAL" = "$NAME_EXPECTED"

# Make sure that systemd-tpm2-setup is able to replace a pre-existing NvPCR index associated
# with a different PCR signing key.
OLD_POLICY="0000000000000000000000000000000000000000000000000000000000000000"
echo "$OLD_POLICY" | basenc --base16 -d >/tmp/test.policy
rm -f /run/systemd/nvpcr/test.auth
tpm2_nvundefine -C o 0x01d1020a
tpm2_nvdefine -C o -s 32 -g sha256 -a "policywrite|ownerread|authread|orderly|clear_stclear|nt=extend" -L /tmp/test.policy 0x01d1020a
run_tpm2_setup
test -f /run/systemd/nvpcr/test.auth
DIGEST_ACTUAL4="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .value')"
test "$DIGEST_ACTUAL4" = "$DIGEST_BASE_EXPECTED"
NAME_ACTUAL=$(tpm2_nvreadpublic 0x01d1020a | awk '/name:/{print $2; exit}')
test "$NAME_ACTUAL" = "$NAME_EXPECTED"

# Make sure that systemd-tpm2-setup is able to upgrade old-style NvPCRs automatically.
rm -f /run/systemd/nvpcr/test.auth
tpm2_nvundefine -C o 0x01d1020a
tpm2_nvdefine -C o -s 32 -g sha256 -a "ownerwrite|authwrite|ownerread|authread|orderly|clear_stclear|nt=extend" 0x01d1020a
run_tpm2_setup
test -f /run/systemd/nvpcr/test.auth
DIGEST_ACTUAL5="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .value')"
test "$DIGEST_ACTUAL5" = "$DIGEST_BASE_EXPECTED"
NAME_ACTUAL=$(tpm2_nvreadpublic 0x01d1020a | awk '/name:/{print $2; exit}')
test "$NAME_ACTUAL" = "$NAME_EXPECTED"

# Verify the 'priority' field round-trips through the JSON definition. The 'test' NvPCR above sets no
# priority, so it must report the default (1000).
PRIORITY_DEFAULT="$(systemd-analyze nvpcrs test --json=pretty | jq -r '.[] | select(.name=="test") | .priority')"
test "$PRIORITY_DEFAULT" = "1000"

# A definition with an explicit priority must report exactly that value.
cat >/run/nvpcr/test2.nvpcr <<EOF
{"name":"test2","algorithm":"sha256","nvIndex":30474763,"priority":42}
EOF
PRIORITY_EXPLICIT="$(systemd-analyze nvpcrs test2 --json=pretty | jq -r '.[] | select(.name=="test2") | .priority')"
test "$PRIORITY_EXPLICIT" = "42"

# Verify NvPCRs are allocated in order of priority (lower value = more important = allocated first),
# independent of lexical filename order. 'aaa' is lexically first but less important (higher priority
# value), while 'zzz' is lexically last but more important (lower priority value), so 'zzz' must be set
# up before 'aaa'.
cat >/run/nvpcr/aaa.nvpcr <<EOF
{"name":"aaa","algorithm":"sha256","nvIndex":30474756,"priority":900}
EOF
cat >/run/nvpcr/zzz.nvpcr <<EOF
{"name":"zzz","algorithm":"sha256","nvIndex":30474757,"priority":100}
EOF
SETUP_LOG="$(run_tpm2_setup 2>&1)"
AAA_LINE="$(echo "$SETUP_LOG" | grep -n "Setting up NvPCR 'aaa'" | cut -d: -f1)"
ZZZ_LINE="$(echo "$SETUP_LOG" | grep -n "Setting up NvPCR 'zzz'" | cut -d: -f1)"
test "$ZZZ_LINE" -lt "$AAA_LINE"

# Verify the handling of a booted kernel image that carries no PCR public key or no signed PCR policy
# with the "initrd" reference: in the initrd, the NvPCRs are initialized with a PolicyPCR init policy
# bound to the current value of PCR 11 instead.
cat >/run/nvpcr/unauth.nvpcr <<EOF
{"name":"unauth","algorithm":"sha256","nvIndex":30474758}
EOF
cat >/run/nvpcr/unauth2.nvpcr <<EOF
{"name":"unauth2","algorithm":"sha256","nvIndex":30474759,"priority":1001}
EOF
cp /run/systemd/tpm2-pcr-signature.json /tmp/tpm2-pcr-signature.json.valid

# Reads a hex string from stdin and prints the SHA256 digest of the bytes it encodes.
sha256_hex() {
    tr -d '\n' | tr '[:lower:]' '[:upper:]' | basenc --base16 -d | openssl dgst -sha256 -hex -r | cut -d' ' -f1
}

nv_index_policy() {
    tpm2_nvreadpublic "${1:?}" | awk '/authorization policy:/{print tolower($3); exit}'
}

# Checks that the NV index carries the write policy of an NvPCR initialized with the PolicyPCR init
# policy for the current value of PCR 11, i.e. PolicyOR(PolicyPCR(sha256:11), PolicyNvWritten(YES)).
check_nvpcr_pcr_policy() {
    local nv_index="${1:?}"
    local zero pcr_policy written_policy

    zero="$(printf '00%.0s' {1..32})"
    # TPM2_CC_PolicyPCR, TPML_PCR_SELECTION for sha256:11, digest of the PCR value
    pcr_policy="$(sha256_hex <<<"${zero}0000017F00000001000B03000800$(sha256_hex </sys/class/tpm/tpm0/pcr-sha256/11)")"
    # TPM2_CC_PolicyNvWritten, YES
    written_policy="$(sha256_hex <<<"${zero}0000018F01")"
    # TPM2_CC_PolicyOR, init branch first
    [[ "$(nv_index_policy "$nv_index")" == "$(sha256_hex <<<"${zero}00000171${pcr_policy}${written_policy}")" ]]
}

# Takes the expected reason for not using a signed init policy, as logged by tpm2_nvpcr_initialize().
check_nvpcr_unauth() {
    local reason="${1:?}"
    local expected="$reason, cannot initialize NvPCR 'unauth'."
    local log

    # In the initrd, systemd-pcrextend lazily initializes the NvPCR with the PolicyPCR init policy, and
    # anchors it in PCR 9 like any other NvPCR.
    log="$(SYSTEMD_IN_INITRD=1 "$SD_PCREXTEND" --nvpcr=unauth foo 2>&1)"
    grep -F "$expected" <<<"$log" >/dev/null
    grep -F "No signed init policy for NvPCR 'unauth', falling back to PCR policy." <<<"$log" >/dev/null
    test -f /run/systemd/nvpcr/unauth.auth
    check_nvpcr_pcr_policy 0x01d10206
    log="$(jq --seq --slurp -r '[.[] | select(.content.eventType=="nvpcr-init") | .content.string] | last' </run/log/systemd/tpm2-measure.log)"
    [[ "$log" == "nvpcr-init:unauth:0x1d10206:$(tpm2_nvreadpublic 0x01d10206 | awk '/name:/{print $2; exit}')" ]]
    # Subsequent extends use the PolicyNvWritten branch, hence work outside the initrd too.
    "$SD_PCREXTEND" --nvpcr=unauth foo
    rm -f /run/systemd/nvpcr/unauth.auth
    tpm2_nvundefine -C o 0x01d10206

    # Same for systemd-tpm2-setup in the initrd, which initializes both NvPCRs.
    run_tpm2_setup
    test -f /run/systemd/nvpcr/unauth.auth
    test -f /run/systemd/nvpcr/unauth2.auth
    check_nvpcr_pcr_policy 0x01d10206
    check_nvpcr_pcr_policy 0x01d10207
    "$SD_PCREXTEND" --nvpcr=unauth foo
    "$SD_PCREXTEND" --nvpcr=unauth2 foo
    rm -f /run/systemd/nvpcr/unauth.auth /run/systemd/nvpcr/unauth2.auth
    tpm2_nvundefine -C o 0x01d10206
    tpm2_nvundefine -C o 0x01d10207
}

# Outside the initrd NvPCRs can't be initialized at all, whatever the booted kernel image carries.
# systemd-tpm2-setup refuses before allocating the NV index, and logs the error only once, even though
# 'unauth2' can't be initialized either. systemd-pcrextend treats the NvPCR as not initialized, and
# doesn't skip it gracefully either.
rc=0
SETUP_LOG="$(SYSTEMD_IN_INITRD=0 "$SD_TPM2SETUP" --early=yes 2>&1)" || rc=$?
[[ "$rc" -ne 0 && "$rc" -ne 69 ]]
[[ "$(grep -cF "NvPCRs can only be initialized in the initrd, not initializing NvPCR '" <<<"$SETUP_LOG")" -eq 1 ]]
grep -F "Not running in the initrd, not initializing NvPCR 'unauth2'." <<<"$SETUP_LOG" >/dev/null
test ! -f /run/systemd/nvpcr/unauth.auth
test ! -f /run/systemd/nvpcr/unauth2.auth
(! tpm2_nvreadpublic 0x01d10206)
(! tpm2_nvreadpublic 0x01d10207)
(! SYSTEMD_IN_INITRD=0 "$SD_PCREXTEND" --nvpcr=unauth foo)
(! SYSTEMD_IN_INITRD=0 "$SD_PCREXTEND" --graceful --nvpcr=unauth foo)
LOG="$(SYSTEMD_IN_INITRD=0 varlinkctl call /usr/lib/systemd/systemd-pcrextend io.systemd.PCRExtend.Extend '{"nvpcr":"unauth","text":"foo"}' 2>&1 || :)"
grep -F "io.systemd.PCRExtend.NoSuchNvPCR" <<<"$LOG" >/dev/null
# If the TPM's NV index space ran out in this boot, systemd-tpm2-setup skips the remaining NvPCRs
# gracefully, so systemd-pcrextend must do so as well.
touch /run/systemd/tpm2-nv-space-exhausted-orderly
(! SYSTEMD_IN_INITRD=0 "$SD_PCREXTEND" --nvpcr=unauth foo)
SYSTEMD_IN_INITRD=0 "$SD_PCREXTEND" --graceful --nvpcr=unauth foo
rm -f /run/systemd/tpm2-nv-space-exhausted-orderly

# No PCR public key
mv /run/systemd/tpm2-pcr-public-key.pem /tmp/tpm2-pcr-public-key.pem
check_nvpcr_unauth "No PCR public key available"
mv /tmp/tpm2-pcr-public-key.pem /run/systemd/tpm2-pcr-public-key.pem

# No PCR signature file
rm -f /run/systemd/tpm2-pcr-signature.json
check_nvpcr_unauth "No signed PCR policy available"

# PCR signature without a policy with the "initrd" reference
"$SD_MEASURE" sign --current --bank sha256 --private-key="/tmp/tpm2-pcr-private-key.pem" --public-key="/run/systemd/tpm2-pcr-public-key.pem" --phase=":" --policyref="foo" >"/run/systemd/tpm2-pcr-signature.json"
check_nvpcr_unauth "No signed PCR policy with reference 'initrd' available"
"$SD_MEASURE" sign --current --bank sha256 --private-key="/tmp/tpm2-pcr-private-key.pem" --public-key="/run/systemd/tpm2-pcr-public-key.pem" --phase=":" >"/run/systemd/tpm2-pcr-signature.json"
check_nvpcr_unauth "No signed PCR policy with reference 'initrd' available"

# A policy with the "initrd" reference but an invalid signature must still fail
jq --arg sig "$(openssl rand -base64 256 | tr -d '\n')" '.sha256[].sig = $sig' </tmp/tpm2-pcr-signature.json.valid >/run/systemd/tpm2-pcr-signature.json
SETUP_LOG="$(rc=0; SYSTEMD_IN_INITRD=1 $SD_TPM2SETUP --early=yes 2>&1 || rc=$?; [[ "$rc" -ne 0 ]] && [[ "$rc" -ne 69 ]])"
grep -F "Failed to initialize NvPCR index: State not recoverable" <<<"$SETUP_LOG" >/dev/null
test ! -f /run/systemd/nvpcr/unauth.auth
test ! -f /run/systemd/nvpcr/unauth2.auth
tpm2_nvundefine -C o 0x01d10206
tpm2_nvundefine -C o 0x01d10207

# Leave behind an NV index initialized with the PolicyPCR init policy in a previous boot (i.e. without
# its .auth file), which must be redefined once a signed init policy is available.
rm -f /run/systemd/tpm2-pcr-signature.json
SYSTEMD_IN_INITRD=1 "$SD_PCREXTEND" --nvpcr=unauth foo
check_nvpcr_pcr_policy 0x01d10206
rm -f /run/systemd/nvpcr/unauth.auth

# And with the valid signature restored, the NvPCRs get initialized
cp /tmp/tpm2-pcr-signature.json.valid /run/systemd/tpm2-pcr-signature.json
run_tpm2_setup
test -f /run/systemd/nvpcr/unauth.auth
(! check_nvpcr_pcr_policy 0x01d10206)
test -f /run/systemd/nvpcr/unauth2.auth
"$SD_PCREXTEND" --nvpcr=unauth foo
"$SD_PCREXTEND" --nvpcr=unauth2 foo
rm -f /run/nvpcr/unauth.nvpcr /run/nvpcr/unauth2.nvpcr /run/systemd/nvpcr/unauth.auth /run/systemd/nvpcr/unauth2.auth
tpm2_nvundefine -C o 0x01d10206
tpm2_nvundefine -C o 0x01d10207

# Verify that we can't redefine an NvPCR once we've exitted early boot by extending PCR11.
rm -f /run/systemd/nvpcr/test.auth
tpm2_nvundefine -C o 0x01d1020a
"$SD_PCREXTEND" --pcr 11 "foo"
SETUP_LOG="$(rc=0; SYSTEMD_IN_INITRD=1 $SD_TPM2SETUP --early=yes 2>&1 || rc=$?; [[ "$rc" -ne 0 ]] && [[ "$rc" -ne 69 ]])"
grep -F "Failed to initialize NvPCR index: Device not a stream" <<<"$SETUP_LOG" >/dev/null

# The PolicyPCR init policy is bound to the value of PCR 11 at initialization. Once PCR 11 changed, a new
# initialization redefines the NV index with a policy for the new value.
echo '{"name":"unauth","algorithm":"sha256","nvIndex":30474758}' >/run/nvpcr/unauth.nvpcr
rm -f /run/systemd/tpm2-pcr-signature.json
SYSTEMD_IN_INITRD=1 "$SD_PCREXTEND" --nvpcr=unauth foo
check_nvpcr_pcr_policy 0x01d10206
OLD_POLICY="$(nv_index_policy 0x01d10206)"
"$SD_PCREXTEND" --pcr 11 "foo"
rm -f /run/systemd/nvpcr/unauth.auth
SYSTEMD_IN_INITRD=1 "$SD_PCREXTEND" --nvpcr=unauth foo
check_nvpcr_pcr_policy 0x01d10206
[[ "$(nv_index_policy 0x01d10206)" != "$OLD_POLICY" ]]
cp /tmp/tpm2-pcr-signature.json.valid /run/systemd/tpm2-pcr-signature.json
rm -f /run/nvpcr/unauth.nvpcr /run/systemd/nvpcr/unauth.auth
tpm2_nvundefine -C o 0x01d10206

# Test the --login= mode and the 'login' NvPCR, used in production by systemd-pcrlogin@.service.
if [[ -f /usr/lib/nvpcr/login.nvpcr ]]; then
    login_nvpcr_value() {
        systemd-analyze nvpcrs login --json=pretty | jq -r '.[] | select(.name=="login") | .value'
    }

    # Extract the most recently measured word for the 'login' NvPCR from the event log.
    login_last_word() {
        jq --seq --slurp -r '[.[] | select(.content.nvIndexName=="login") | .content.string] | last' </run/log/systemd/tpm2-measure.log
    }

    # Measure root's user record. This lazily initializes the 'login' NvPCR if it isn't already.
    "$SD_PCREXTEND" --login=root

    # The 'login' NvPCR must now exist and carry a non-empty value.
    LOGIN_DIGEST1="$(login_nvpcr_value)"
    test -n "$LOGIN_DIGEST1"
    test "$LOGIN_DIGEST1" != "null"

    # A matching event log entry must be present (the word is "login:<name>:<canonical json>").
    grep -F '"nvIndexName":"login","string":"login:root:' /run/log/systemd/tpm2-measure.log >/dev/null
    LOGIN_WORD_BY_NAME="$(login_last_word)"

    # Looking the same user up by numeric UID must yield the identical measured word
    # (systemd-pcrextend uses USERDB_PARSE_NUMERIC, and systemd-pcrlogin@.service is instanced by UID).
    "$SD_PCREXTEND" --login=0
    LOGIN_WORD_BY_UID="$(login_last_word)"
    test "$LOGIN_WORD_BY_NAME" = "$LOGIN_WORD_BY_UID"

    # Direct tool invocations always re-extend (the once-per-boot guarantee lives in the unit's
    # RemainAfterExit=yes, not in the tool), so the NvPCR value must have advanced.
    LOGIN_DIGEST2="$(login_nvpcr_value)"
    test "$LOGIN_DIGEST2" != "$LOGIN_DIGEST1"
fi

systemd-analyze identify-tpm2
udevadm test-builtin 'tpm2_id identify' /dev/tpmrm0

# systemd-cryptsetup and systemd-dissect call io.systemd.PCRExtend over Varlink to extend the cryptsetup
# and verity NvPCRs after activation, but systemd-pcrextend.socket has ConditionSecurity=measured-os which
# fails when the firmware did not initialize PCRs (e.g. when not booting via a signed UKI). Skip the rest
# in that case, otherwise the checks below would find no new measurement and fail.
if ! systemctl is-active --quiet systemd-pcrextend.socket; then
    echo "systemd-pcrextend.socket not active, skipping cryptsetup and verity NvPCR measurement checks"
    exit 0
fi

# The used keyslot must be measured into the cryptsetup NvPCR even if tpm2-measure-pcr= is not set, also
# when the volume is activated through its volume key, as it is when fixate-volume-key= is set.
if command -v systemd-cryptsetup >/dev/null && command -v cryptsetup >/dev/null; then
    mkdir -p /tmp/nvpcr
    truncate -s 20M /tmp/nvpcr/luks.raw
    echo -n passphrase >/tmp/nvpcr/passphrase
    chmod 0600 /tmp/nvpcr/passphrase
    cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom /tmp/nvpcr/luks.raw /tmp/nvpcr/passphrase
    UUID="$(cryptsetup luksUUID /tmp/nvpcr/luks.raw)"

    # The expected volume key id is HMAC-SHA256(volume_key, "cryptsetup:<volume name>:<LUKS UUID>"), see
    # cryptsetup_get_volume_key_id().
    cryptsetup luksDump -q --dump-volume-key --volume-key-file=/tmp/nvpcr/vk --key-file=/tmp/nvpcr/passphrase /tmp/nvpcr/luks.raw
    VK_HEX="$(od -An -v -tx1 /tmp/nvpcr/vk | tr -d ' \n')"
    KEY_ID="$(printf '%s' "cryptsetup:test-nvpcr:$UUID" | openssl dgst -binary -sha256 -mac HMAC -macopt "hexkey:$VK_HEX" | od -An -v -tx1 | tr -d ' \n')"

    systemd-cryptsetup attach test-nvpcr /tmp/nvpcr/luks.raw /tmp/nvpcr/passphrase \
        "fixate-volume-key=$KEY_ID,tpm2-measure-keyslot-nvpcr=yes,headless=1"
    systemd-cryptsetup detach test-nvpcr

    # Unlocked with the key file, hence no mechanism, through keyslot 0.
    grep -F "\"nvIndexName\":\"cryptsetup\",\"string\":\"cryptsetup-keyslot:test-nvpcr:$UUID::0\"" /run/log/systemd/tpm2-measure.log >/dev/null
fi

mkdir -p /tmp/nvpcr/tree
touch /tmp/nvpcr/tree/file

OPENSSL_CONFIG="/tmp/nvpcr/opensslconfig"
# Unfortunately OpenSSL insists on reading some config file, hence provide one with mostly placeholder contents
cat >"${OPENSSL_CONFIG:?}" <<EOF
[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
C = DE
ST = Test State
L = Test Locality
O = Org Name
OU = Org Unit Name
CN = Common Name
emailAddress = test@email.com
EOF

if machine_supports_verity_keyring; then
    SYSTEMD_REPART_OVERRIDE_FSTYPE=squashfs \
        systemd-repart -P \
                    -s /tmp/nvpcr/tree \
                    --certificate=/usr/share/mkosi.crt \
                    --private-key=/usr/share/mkosi.key \
                    /var/tmp/nvpcr.raw
else
    openssl req -config "$OPENSSL_CONFIG" -subj="/CN=waldo" \
                -x509 -sha256 -nodes -days 365 -newkey rsa:4096 \
                -keyout /tmp/nvpcr/test-70-nvpcr.key -out /tmp/nvpcr/test-70-nvpcr.crt

    SYSTEMD_REPART_OVERRIDE_FSTYPE=squashfs \
        systemd-repart -P \
                    -s /tmp/nvpcr/tree \
                    --certificate=/tmp/nvpcr/test-70-nvpcr.crt \
                    --private-key=/tmp/nvpcr/test-70-nvpcr.key \
                    /var/tmp/nvpcr.raw

    mkdir -p /run/verity.d
    cp /tmp/nvpcr/test-70-nvpcr.crt /run/verity.d/
fi

cp /run/log/systemd/tpm2-measure.log /tmp/nvpcr/log-before

systemd-dissect --image-policy='root=signed:=absent+unused' --mtree /var/tmp/nvpcr.raw

# The record of a validated signature ends with the serial and the issuer of the signer.
set +o pipefail
diff /tmp/nvpcr/log-before /run/log/systemd/tpm2-measure.log | grep -E '"content":\{"nvIndexName":"verity","string":"verity:[^"]*:[0-9a-f]+:[0-9a-f]+/[^"]+"'

# If neither the kernel nor userspace can validate the signature, only the root hash is measured, without
# the signer. Neither the kernel keyring nor /run/verity.d/ contains the certificate of the untrusted key.
openssl req -config "$OPENSSL_CONFIG" -subj="/CN=untrusted" \
            -x509 -sha256 -nodes -days 365 -newkey rsa:4096 \
            -keyout /tmp/nvpcr/untrusted.key -out /tmp/nvpcr/untrusted.crt

SYSTEMD_REPART_OVERRIDE_FSTYPE=squashfs \
    systemd-repart -P \
                -s /tmp/nvpcr/tree \
                --certificate=/tmp/nvpcr/untrusted.crt \
                --private-key=/tmp/nvpcr/untrusted.key \
                /var/tmp/nvpcr-untrusted.raw

cp /run/log/systemd/tpm2-measure.log /tmp/nvpcr/log-before
systemd-dissect --image-policy='root=verity+signed:=absent+unused' --mtree /var/tmp/nvpcr-untrusted.raw
diff /tmp/nvpcr/log-before /run/log/systemd/tpm2-measure.log | grep -E '"content":\{"nvIndexName":"verity","string":"verity:[^"]*:"'
