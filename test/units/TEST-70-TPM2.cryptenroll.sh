#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

cryptenroll_wipe_and_check() (
    set +o pipefail

    : >/tmp/cryptenroll.out
    systemd-cryptenroll "$@" |& tee /tmp/cryptenroll.out
    grep -qE "Wiped slot [[:digit:]]+" /tmp/cryptenroll.out
)

at_exit() {
    cryptsetup close "${VAR_IMAGE_NAME:-}" >/dev/null 2>&1 || :
    if [[ -n "${VAR_LOOP:-}" ]]; then
        losetup --detach "$VAR_LOOP" || :
    fi

    if [[ -e /etc/systemd/tpm2-pcr-public-key.pem.bak || -L /etc/systemd/tpm2-pcr-public-key.pem.bak ]]; then
        mv -f /etc/systemd/tpm2-pcr-public-key.pem.bak /etc/systemd/tpm2-pcr-public-key.pem
    elif [[ "${CREATED_TEST_PCR_PUBKEY:-0}" == "1" ]]; then
        rm -f /etc/systemd/tpm2-pcr-public-key.pem
    fi

    rm -f "${IMAGE:-}" "${VL_IMAGE:-}" "${VAR_IMAGE:-}" /tmp/cryptenroll.out /tmp/password /tmp/test-pcr-priv.pem /etc/polkit-1/rules.d/cryptenroll-unpriv.rules

    # Ignore if polkit doesn't exist
    systemctl try-reload-or-restart polkit.service || :
}

trap at_exit EXIT

# There is an external issue with libcryptsetup on ppc64 that hits 95% of Ubuntu ppc64 test runs, so skip it
if [[ "$(uname -m)" == "ppc64le" ]]; then
    echo "Skipping systemd-cryptenroll tests on ppc64le, see https://github.com/systemd/systemd/issues/27716"
    exit 77
fi

export SYSTEMD_LOG_LEVEL=debug
IMAGE="$(mktemp /tmp/systemd-cryptenroll-XXX.image)"

truncate -s 20M "$IMAGE"
echo -n password >/tmp/password
# Change file mode to avoid "/tmp/password has 0644 mode that is too permissive" messages
chmod 0600 /tmp/password
cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom "$IMAGE" /tmp/password

# Enroll additional tokens, keys, and passwords to exercise the list and wipe stuff
# Use --tpm2-public-key= to suppress auto-loading any PCR public key from the host
systemd-cryptenroll --unlock-key-file=/tmp/password --tpm2-device=auto --tpm2-public-key= "$IMAGE"
NEWPASSWORD="" systemd-cryptenroll --unlock-key-file=/tmp/password  --password "$IMAGE"
NEWPASSWORD=foo systemd-cryptenroll --unlock-key-file=/tmp/password  --password "$IMAGE"
for _ in {0..9}; do
    systemd-cryptenroll --unlock-key-file=/tmp/password --recovery-key "$IMAGE"
done
PASSWORD="" NEWPIN=123456 systemd-cryptenroll --tpm2-device=auto --tpm2-public-key= --tpm2-with-pin=true "$IMAGE"
# Do some basic checks before we start wiping stuff
systemd-cryptenroll "$IMAGE"
systemd-cryptenroll "$IMAGE" | grep password
systemd-cryptenroll "$IMAGE" | grep recovery
# Let's start wiping
cryptenroll_wipe_and_check "$IMAGE" --wipe=empty
(! cryptenroll_wipe_and_check "$IMAGE" --wipe=empty)
cryptenroll_wipe_and_check "$IMAGE" --wipe=empty,0
PASSWORD=foo NEWPASSWORD=foo cryptenroll_wipe_and_check "$IMAGE" --wipe=0,0,empty,0,pkcs11,fido2,000,recovery,password --password
systemd-cryptenroll "$IMAGE" | grep password
(! systemd-cryptenroll "$IMAGE" | grep recovery)
# We shouldn't be able to wipe all keyslots without enrolling a new key first
(! systemd-cryptenroll "$IMAGE" --wipe=all)
PASSWORD=foo NEWPASSWORD=foo cryptenroll_wipe_and_check "$IMAGE" --password --wipe=all
# Check if the newly (and only) enrolled password works
(! systemd-cryptenroll --unlock-key-file=/tmp/password --recovery-key "$IMAGE")
(! PASSWORD="" systemd-cryptenroll --recovery-key "$IMAGE")
PASSWORD=foo systemd-cryptenroll --recovery-key "$IMAGE"

systemd-cryptenroll --fido2-with-client-pin=false "$IMAGE"
systemd-cryptenroll --fido2-with-user-presence=false "$IMAGE"
systemd-cryptenroll --fido2-with-user-verification=false "$IMAGE"
systemd-cryptenroll --tpm2-pcrs=8 "$IMAGE"
systemd-cryptenroll --tpm2-pcrs=boot-loader-code+boot-loader-config "$IMAGE"

# Unlocking using TPM2
PASSWORD=foo systemd-cryptenroll --tpm2-device=auto --tpm2-public-key= "$IMAGE"
systemd-cryptenroll --unlock-tpm2-device=auto --recovery-key "$IMAGE"
systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-public-key= --wipe-slot=tpm2 "$IMAGE"

# Add PIN to TPM2 enrollment
NEWPIN=1234 systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-public-key= --tpm2-with-pin=yes "$IMAGE"

# Change PIN on TPM2 enrollment
PIN=1234 NEWPIN=4321 systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-public-key= --tpm2-with-pin=yes "$IMAGE"
PIN=4321 systemd-cryptenroll --unlock-tpm2-device=auto --recovery-key "$IMAGE"

# A policy reference without a PCR public key has nothing to apply to, hence must be ignored. Wipe the
# TPM2 slots first, as otherwise the enrollment stops early because one with the same policy exists.
systemd-cryptenroll --wipe-slot=tpm2 "$IMAGE"
PASSWORD=foo systemd-cryptenroll --tpm2-device=auto --tpm2-public-key= --tpm2-public-key-policyref=foo "$IMAGE"
cryptsetup luksDump --dump-json-metadata "$IMAGE" | jq -e '[.tokens[] | select(.type == "systemd-tpm2")] | length == 1 and (.[0] | has("tpm2_pubkey_ref") | not)'
systemd-cryptenroll --unlock-tpm2-device=auto --recovery-key "$IMAGE"

# An empty --tpm2-public-key-pcrs= must disable auto-discovery of the PCR public key rather than sealing
# against it with an empty PCR mask, and must not collide with an existing signed PCR 11 slot. The auto-found
# key is only used if the UKI and the OS are measured into PCR 11, hence force that with
# SYSTEMD_FORCE_MEASURE=1.
if [[ -e /etc/systemd/tpm2-pcr-public-key.pem || -L /etc/systemd/tpm2-pcr-public-key.pem ]]; then
    mv /etc/systemd/tpm2-pcr-public-key.pem /etc/systemd/tpm2-pcr-public-key.pem.bak
fi
CREATED_TEST_PCR_PUBKEY=1
openssl genpkey -algorithm RSA -out /tmp/test-pcr-priv.pem -pkeyopt rsa_keygen_bits:2048
openssl pkey -in /tmp/test-pcr-priv.pem -pubout -out /etc/systemd/tpm2-pcr-public-key.pem
SYSTEMD_FORCE_MEASURE=1 PASSWORD=foo systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrlock= "$IMAGE"
cryptsetup luksDump --dump-json-metadata "$IMAGE" | jq -e \
    '[.tokens[] | select(.type == "systemd-tpm2")] | length == 1 and (.[0] | has("tpm2_pubkey") and .tpm2_pubkey_pcrs == [11])'
SYSTEMD_FORCE_MEASURE=1 PASSWORD=foo cryptenroll_wipe_and_check --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrlock= --tpm2-public-key-pcrs= "$IMAGE"
cryptsetup luksDump --dump-json-metadata "$IMAGE" | jq -e \
    '[.tokens[] | select(.type == "systemd-tpm2")] | length == 1 and (.[0] | has("tpm2_pubkey") | not) and (.[0] | has("tpm2_pubkey_pcrs") | not)'
systemd-cryptenroll --unlock-tpm2-device=auto --recovery-key "$IMAGE"
# Without the UKI and the OS measured into PCR 11, the auto-found key must not be used, as PCR 11 never
# reaches the signed values and the slot couldn't be unlocked. Wipe the TPM2 slots first, as otherwise the
# enrollment stops early because one with the same policy exists.
systemd-cryptenroll --wipe-slot=tpm2 "$IMAGE"
SYSTEMD_FORCE_MEASURE=0 PASSWORD=foo systemd-cryptenroll --tpm2-device=auto --tpm2-pcrlock= "$IMAGE" |& tee /tmp/cryptenroll.out
grep -F "Not binding to the automatically found PCR public key" /tmp/cryptenroll.out >/dev/null
cryptsetup luksDump --dump-json-metadata "$IMAGE" | jq -e \
    '[.tokens[] | select(.type == "systemd-tpm2")] | length == 1 and (.[0] | has("tpm2_pubkey") | not) and (.[0] | has("tpm2_pubkey_pcrs") | not)'
systemd-cryptenroll --unlock-tpm2-device=auto --recovery-key "$IMAGE"
rm -f /tmp/test-pcr-priv.pem
if [[ -e /etc/systemd/tpm2-pcr-public-key.pem.bak || -L /etc/systemd/tpm2-pcr-public-key.pem.bak ]]; then
    mv -f /etc/systemd/tpm2-pcr-public-key.pem.bak /etc/systemd/tpm2-pcr-public-key.pem
else
    rm -f /etc/systemd/tpm2-pcr-public-key.pem
fi
CREATED_TEST_PCR_PUBKEY=0

(! systemd-cryptenroll --fido2-with-client-pin=false)
(! systemd-cryptenroll --fido2-with-user-presence=f "$IMAGE" /tmp/foo)
(! systemd-cryptenroll --fido2-with-client-pin=1234 "$IMAGE")
(! systemd-cryptenroll --fido2-with-user-presence=1234 "$IMAGE")
(! systemd-cryptenroll --fido2-with-user-verification=1234 "$IMAGE")
(! systemd-cryptenroll --tpm2-with-pin=1234 "$IMAGE")
(! systemd-cryptenroll --recovery-key --password "$IMAGE")
(! systemd-cryptenroll --password --recovery-key "$IMAGE")
(! systemd-cryptenroll --password --fido2-device=auto "$IMAGE")
(! systemd-cryptenroll --password --pkcs11-token-uri=auto "$IMAGE")
(! systemd-cryptenroll --password --tpm2-device=auto "$IMAGE")
(! systemd-cryptenroll --unlock-fido2-device=auto --unlock-fido2-device=auto "$IMAGE")
(! systemd-cryptenroll --unlock-fido2-device=auto --unlock-key-file=/tmp/unlock "$IMAGE")
(! systemd-cryptenroll --fido2-credential-algorithm=es512 "$IMAGE")
(! systemd-cryptenroll --tpm2-public-key-pcrs=key "$IMAGE")
(! systemd-cryptenroll --tpm2-device=auto --tpm2-public-key=/tmp/nonexistent.pem --tpm2-public-key-pcrs= "$IMAGE" 2>&1) |
    grep "cannot be combined with an empty --tpm2-public-key-pcrs=" >/dev/null
(! systemd-cryptenroll --tpm2-device=auto --tpm2-signature=/tmp/nonexistent.json --tpm2-public-key-pcrs= "$IMAGE" 2>&1) |
    grep "cannot be combined with an empty --tpm2-public-key-pcrs=" >/dev/null
(! systemd-cryptenroll --tpm2-device=auto --tpm2-public-key= --tpm2-signature=/tmp/nonexistent.json "$IMAGE" 2>&1) |
    grep "cannot be combined with an empty --tpm2-public-key=" >/dev/null
(! systemd-cryptenroll --tpm2-pcrs=key "$IMAGE")
(! systemd-cryptenroll --tpm2-pcrs=44+8 "$IMAGE")
(! systemd-cryptenroll --tpm2-pcrs=hello "$IMAGE")
(! systemd-cryptenroll --wipe-slot "$IMAGE")
(! systemd-cryptenroll --wipe-slot=10240000 "$IMAGE")
(! systemd-cryptenroll --fido2-device=auto --unlock-fido2-device=auto "$IMAGE")
# TPM2 and FIDO2 may be combined, but only against a real TPM2 device, and regardless of the switch order
(! systemd-cryptenroll --tpm2-device-key=/tmp/tpm2.pub --fido2-device=auto "$IMAGE" 2>&1) | grep "Multiple operations specified at once" >/dev/null
(! systemd-cryptenroll --fido2-device=auto --tpm2-device-key=/tmp/tpm2.pub "$IMAGE" 2>&1) | grep "Multiple operations specified at once" >/dev/null
(! systemd-cryptenroll --password --tpm2-device=auto --fido2-device=auto "$IMAGE")
(! systemd-cryptenroll --password --fido2-device=auto --tpm2-device=auto "$IMAGE")
(! systemd-cryptenroll --tpm2-device=auto --fido2-device=auto --pkcs11-token-uri=auto "$IMAGE")
# The FIDO2 parameters of a TPM2+FIDO2 enrollment are part of the TPM2 token, so they cannot be kept off the header
(! systemd-cryptenroll --tpm2-device=auto --fido2-device=auto --fido2-parameters-in-header=no --fido2-salt-file=/tmp/salt "$IMAGE" 2>&1) |
    grep "cannot be disabled when enrolling TPM2 and FIDO2 together" >/dev/null
# The salt of a TPM2+FIDO2 enrollment is derived from the TPM2 sealed secret, so it cannot come from a file
(! systemd-cryptenroll --tpm2-device=auto --fido2-device=auto --fido2-salt-file=/tmp/salt "$IMAGE" 2>&1) |
    grep "A FIDO2 salt file cannot be used when enrolling TPM2 and FIDO2 together" >/dev/null
(! systemd-cryptenroll --unlock-key-file=/tmp/unlock --unlock-tpm2-device=auto --unlock-fido2-device=auto "$IMAGE")
(! systemd-cryptenroll --unlock-tpm2-device=auto --unlock-fido2-device=auto --unlock-key-file=/tmp/unlock "$IMAGE")

rm -f "$IMAGE"

# Exercise the io.systemd.CryptEnroll Varlink interface with calls equivalent to the command line ones above.
CRYPTENROLL="$(command -v systemd-cryptenroll)"
VL_ADDRESS="exec:$CRYPTENROLL"
VL_IMAGE="$(mktemp /tmp/systemd-cryptenroll-varlink-XXX.image)"
truncate -s 20M "$VL_IMAGE"
cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom "$VL_IMAGE" /tmp/password

# Enroll a recovery key, unlocking via key file (cf. systemd-cryptenroll --unlock-key-file= --recovery-key)
varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"recovery\",\"unlockKeyFile\":\"/tmp/password\"}" | grep recoveryKey >/dev/null

# Enroll a recovery key generated via MakeRecoveryKey(), unlocking via key file (cf. systemd-cryptenroll --unlock-key-file= --recovery-key)
RECOVERY_KEY=$(varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.MakeRecoveryKey "{}" | jq -e -r '.recoveryKey')

RESULT_RECOVERY_KEY=$(varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"recovery\",\"recoveryKey\":\"$RECOVERY_KEY\",\"unlockKeyFile\":\"/tmp/password\"}" | jq -e -r '.recoveryKey')
test "$RECOVERY_KEY" = "$RESULT_RECOVERY_KEY"

# Ensure that the enrolled recovery key works
echo -n "$RECOVERY_KEY" | cryptsetup open --type=luks2 --test-passphrase --key-file=- "$VL_IMAGE"

# Fail to enroll a malformed recovery key, unlocking via key file (cf. systemd-cryptenroll --unlock-key-file= --recovery-key)
(! varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"recovery\",\"recoveryKey\":\"SOME_RANDOM_KEY\",\"unlockKeyFile\":\"/tmp/password\"}" | grep recoveryKey >/dev/null)

# Enrolling a password runs the argon2id benchmark and the argon2id key derivation of libcryptsetup. The
# benchmark and the key derivation together take longer than the 45s default timeout of varlinkctl when the VM
# gets little CPU time. The calls that enroll a password hence use a longer timeout.
#
# Enroll a password, unlocking via key file (cf. NEWPASSWORD=… systemd-cryptenroll --unlock-key-file= --password)
varlinkctl --timeout=5min call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"password\",\"unlockKeyFile\":\"/tmp/password\",\"password\":\"varlinkpassword\"}"

# Enroll a password, unlocking via the key file passed as a file descriptor instead of a path
varlinkctl --timeout=5min --push-fd=3 call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"password\",\"unlockKeyFileDescriptor\":0,\"password\":\"fdpassword\"}" 3</tmp/password

# List enrolled slots (must be called with 'more'); we should see the password and the two recovery slots we enrolled
SLOTS=$(varlinkctl call --more "$VL_ADDRESS" io.systemd.CryptEnroll.ListSlots "{\"node\":\"$VL_IMAGE\"}")
test "$(grep -c '"type":"recovery"' <<<"$SLOTS")" -eq 2
grep '"type":"password"' <<<"$SLOTS" >/dev/null

VAR_IMAGE="$(mktemp /tmp/systemd-cryptenroll-default-node-XXX.image)"
VAR_IMAGE_NAME="$(basename "$VAR_IMAGE" .image)"
truncate -s 20M "$VAR_IMAGE"
cryptsetup luksFormat -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --use-urandom "$VAR_IMAGE" /tmp/password
VAR_LOOP="$(losetup --show --find "$VAR_IMAGE")"
cryptsetup open --type=luks2 --key-file=/tmp/password "$VAR_LOOP" "$VAR_IMAGE_NAME"
mkfs.ext4 -q "/dev/mapper/$VAR_IMAGE_NAME"

run_with_enc_var() {
    unshare --mount --propagation private bash -c "mount -t ext4 \"/dev/mapper/$VAR_IMAGE_NAME\" /var && udevadm wait --settle /dev/mapper/$VAR_IMAGE_NAME && exec $*"
}

# Enroll password with picking the default node
run_with_enc_var varlinkctl --timeout=5min call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    '"{\"mechanism\":\"password\",\"unlockKeyFile\":\"/tmp/password\",\"password\":\"varlinkpassword\"}"' | grep '"slot":1' >/dev/null

# Enumerate enrolled slots with picking the default node
SLOTS=$(run_with_enc_var varlinkctl call --more "$VL_ADDRESS" io.systemd.CryptEnroll.ListSlots '"{}"')
test "$(grep -c '"type":"password"' <<<"$SLOTS")" -eq 2

# Enroll combined with a wipe of the recovery key slot (cf. systemd-cryptenroll --wipe-slot=recovery --password).
# The recovery key slot just got wiped, so it should be reported back in the (non-empty) wipedSlots output.
varlinkctl --timeout=5min call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"password\",\"unlockKeyFile\":\"/tmp/password\",\"password\":\"wipepassword\",\"wipeTypes\":[\"recovery\"]}" | grep -E '"wipedSlots":\[[0-9]+(,[0-9]+)*\]' >/dev/null
(! varlinkctl call --more "$VL_ADDRESS" io.systemd.CryptEnroll.ListSlots "{\"node\":\"$VL_IMAGE\"}" | grep '"type":"recovery"' >/dev/null)

# ListSlots without 'more' is refused
(! varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.ListSlots "{\"node\":\"$VL_IMAGE\"}")

# PKCS#11 and TPM2 cannot be enrolled via this interface, so the Enroll() handler rejects them as invalid parameters
(! varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"tpm2\",\"unlockKeyFile\":\"/tmp/password\"}")
(! varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"pkcs11\",\"unlockKeyFile\":\"/tmp/password\"}")

# Unlocking via TPM2 and FIDO2 may be combined, but not with any other unlock method
(! varlinkctl call "$VL_ADDRESS" io.systemd.CryptEnroll.Enroll \
    "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"password\",\"password\":\"x\",\"unlockKeyFile\":\"/tmp/password\",\"unlockTpm2Device\":\"auto\",\"unlockFido2Device\":\"auto\"}")

# Ensure polkit autentication as normal user works
# Also check that the required policy is installed, as packages might be out of date with the test
if systemd-analyze compare-versions "$(uname -r)" ge 6.5 && \
        systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; then
    mkdir -p /etc/polkit-1/rules.d
    cat >/etc/polkit-1/rules.d/cryptenroll-unpriv.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if ((action.id == "io.systemd.cryptenroll.enroll" || action.id == "io.systemd.cryptenroll.list-slots") &&
        subject.user == "testuser") {
        return polkit.Result.YES;
    }
});
EOF

    systemctl try-reload-or-restart polkit.service

    chown testuser:testuser "$VL_IMAGE"

    run0 -u testuser varlinkctl --timeout=5min call /run/systemd/io.systemd.CryptEnroll io.systemd.CryptEnroll.Enroll \
        "{\"node\":\"$VL_IMAGE\",\"mechanism\":\"password\",\"unlockKeyFile\":\"/tmp/password\",\"password\":\"varlinkpassword\", \"allowInteractiveAuthentication\": true}" | grep '"slot"' >/dev/null

    run0 -u testuser varlinkctl call --more /run/systemd/io.systemd.CryptEnroll io.systemd.CryptEnroll.ListSlots "{\"node\":\"$VL_IMAGE\", \"allowInteractiveAuthentication\": true}" | grep '"type":"password"' >/dev/null
    rm -f /etc/polkit-1/rules.d/cryptenroll-unpriv.rules
    systemctl try-reload-or-restart polkit.service
fi

rm -f "$VL_IMAGE"
