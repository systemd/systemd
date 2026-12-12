/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"

#include "alloc-util.h"
#include "ask-password-api.h"
#include "cryptenroll-tpm2.h"
#include "crypto-util.h"
#include "cryptsetup-tpm2.h"
#include "cryptsetup-util.h"
#include "env-util.h"
#include "errno-util.h"
#include "hexdecoct.h"
#include "json-util.h"
#include "libfido2-util.h"
#include "log.h"
#include "memory-util.h"
#include "random-util.h"
#include "sha256.h"
#include "strv.h"
#include "tpm2-util.h"

#if HAVE_TPM2
static int search_policy_hash(
                struct crypt_device *cd,
                const struct iovec policy_hash[],
                size_t n_policy_hash) {

        int r;

        assert(cd);

        /* Searches among the already enrolled TPM2 tokens for one that matches the exact set of policies
         * specified.
         *
         * Only used for TPM2 enrollments without FIDO2 tokens, as the policy hash of those is the same as
         * that of a plain TPM2 (or TPM2+PIN) one. Also, because the hash carries no information about the
         * FIDO2 token, it cannot differentiate between tokens. */

        if (n_policy_hash == 0)
                return -ENOENT;

        for (int token = 0; token < sym_crypt_token_max(CRYPT_LUKS2); token++) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                sd_json_variant *w = NULL;
                int keyslot;

                static const sd_json_dispatch_field dispatch_table[] = {
                        /* Either an array of strings (for sharded enrollments), or a single string */
                        { "tpm2-policy-hash", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_variant_noref, 0, SD_JSON_MANDATORY },
                        {}
                };

                r = cryptsetup_get_token_as_json(cd, token, "systemd-tpm2", &v);
                if (ERRNO_IS_NEG_CRYPTSETUP_TOKEN_SKIP(r))
                        continue;
                if (r < 0)
                        return log_error_errno(r, "Failed to read JSON token data off disk: %m");

                if (luks2_token_type_from_json(v) == ENROLL_TPM2_WITH_FIDO2)
                        continue;

                keyslot = cryptsetup_get_keyslot_from_token(v);
                if (keyslot == -ENOMEM)
                        return log_oom();
                if (keyslot < 0) {
                        /* Handle parsing errors of the keyslots field gracefully, since it's not 'owned' by
                         * us, but by the LUKS2 spec */
                        log_warning_errno(keyslot, "Failed to determine keyslot of JSON token %i, skipping: %m", token);
                        continue;
                }

                r = sd_json_dispatch(v, dispatch_table, SD_JSON_ALLOW_EXTENSIONS, &w);
                if (r < 0) {
                        log_warning_errno(r, "TPM2 token %i lacks 'tpm2-policy-hash' field, skipping: %m", token);
                        continue;
                }

                if (sd_json_variant_is_array(w)) {

                        if (sd_json_variant_elements(w) == n_policy_hash) {
                                sd_json_variant *i;
                                bool match = true;
                                size_t j = 0;

                                JSON_VARIANT_ARRAY_FOREACH(i, w) {
                                        _cleanup_(iovec_done) struct iovec thash = {};

                                        r = sd_json_variant_unhex(i, &thash.iov_base, &thash.iov_len);
                                        if (r == -ENOMEM)
                                                return log_oom();
                                        if (r < 0) {
                                                log_warning_errno(r, "Invalid hex data in 'tpm2-policy-hash' field item of TPM2 token %i, skipping: %m", token);
                                                match = false;
                                                break;
                                        }

                                        if (!iovec_equal(policy_hash + j, &thash)) {
                                                match = false;
                                                break;
                                        }

                                        j++;
                                }

                                if (match) /* Found entry with the exact same set of hashes */
                                        return keyslot;
                        }

                } else if (n_policy_hash == 1) {
                        _cleanup_(iovec_done) struct iovec thash = {};

                        r = sd_json_variant_unhex(w, &thash.iov_base, &thash.iov_len);
                        if (r == -ENOMEM)
                                return log_oom();
                        if (r < 0) {
                                log_warning_errno(r, "Invalid hex data in 'tpm2-policy-hash' field of TPM2 token %i, skipping: %m", token);
                                continue;
                        }

                        if (iovec_equal(policy_hash + 0, &thash))
                                return keyslot; /* Found entry with same hash. */
                }
        }

        return -ENOENT; /* Not found */
}

static int get_pin(char **ret_pin_str, TPM2Flags *ret_flags) {
        _cleanup_(erase_and_freep) char *pin_str = NULL;
        TPM2Flags flags = 0;
        int r;

        assert(ret_pin_str);
        assert(ret_flags);

        r = getenv_steal_erase("NEWPIN", &pin_str);
        if (r < 0)
                return log_error_errno(r, "Failed to acquire PIN from environment: %m");
        if (r > 0)
                flags |= TPM2_FLAGS_USE_PIN;
        else {
                for (size_t i = 5;; i--) {
                        _cleanup_strv_free_erase_ char **pin = NULL, **pin2 = NULL;

                        if (i <= 0)
                                return log_error_errno(
                                                SYNTHETIC_ERRNO(ENOKEY), "Too many attempts, giving up.");

                        AskPasswordRequest req = {
                                .tty_fd = -EBADF,
                                .message = "Please enter TPM2 PIN:",
                                .icon = "drive-harddisk",
                                .keyring = "tpm2-pin",
                                .credential = "cryptenroll.new-tpm2-pin",
                                .until = USEC_INFINITY,
                                .hup_fd = -EBADF,
                        };

                        pin = strv_free_erase(pin);
                        r = ask_password_auto(
                                        &req,
                                        /* flags= */ 0,
                                        &pin);
                        if (r < 0)
                                return log_error_errno(r, "Failed to ask for user pin: %m");
                        assert(strv_length(pin) == 1);

                        req.message = "Please enter TPM2 PIN (repeat):";

                        r = ask_password_auto(
                                        &req,
                                        /* flags= */ 0,
                                        &pin2);
                        if (r < 0)
                                return log_error_errno(r, "Failed to ask for user pin: %m");
                        assert(strv_length(pin) == 1);

                        if (strv_equal(pin, pin2)) {
                                pin_str = strdup(*pin);
                                if (!pin_str)
                                        return log_oom();
                                flags |= TPM2_FLAGS_USE_PIN;
                                break;
                        }

                        log_error("PINs didn't match, please try again!");
                }
        }

        *ret_flags = flags;
        *ret_pin_str = TAKE_PTR(pin_str);

        return 0;
}

static int generate_fido2_secret(
                struct crypt_device *cd,
                const char *device,
                const char *pin,
                AskPasswordFlags askpw_flags,
                Fido2EnrollFlags lock_with,
                int cred_alg,
                const struct iovec *salt,
                struct iovec *ret_cid,
                struct iovec *ret_public_key,
                const char **ret_public_key_algorithm,
                struct iovec *ret_secret,
                Fido2EnrollFlags *ret_lock_with) {

#if HAVE_LIBFIDO2
        _cleanup_(iovec_done) struct iovec public_key = {};
        _cleanup_(erase_and_freep) void *cid = NULL, *secret = NULL;
        size_t cid_size, secret_size;
        const char *node, *un, *alg;
        int r;

        assert(cd);
        assert(device);
        assert(iovec_is_set(salt));
        assert(ret_cid);
        assert(ret_public_key);
        assert(ret_public_key_algorithm);
        assert(ret_secret);
        assert(ret_lock_with);

        assert_se(node = sym_crypt_get_device_name(cd));

        un = strempty(sym_crypt_get_uuid(cd));

        if (cred_alg == 0)
                cred_alg = COSE_ES256;

        alg = fido2_algorithm_to_string(cred_alg);
        if (!alg)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Unsupported FIDO2 credential algorithm %i.", cred_alg);

        r = fido2_generate_hmac_hash(
                        device,
                        /* rp_id= */ "io.systemd.cryptsetup",
                        /* rp_name= */ "Encrypted Volume",
                        /* user_id= */ un, strlen(un), /* We pass the user ID and name as the same: the disk's UUID if we have it */
                        /* user_name= */ un,
                        /* user_display_name= */ node,
                        /* user_icon= */ NULL,
                        /* askpw_icon= */ "drive-harddisk",
                        /* askpw_credential= */ "cryptenroll.fido2-pin",
                        askpw_flags,
                        pin,
                        lock_with,
                        cred_alg,
                        salt,
                        &cid, &cid_size,
                        &secret, &secret_size,
                        &public_key,
                        /* ret_usedpin= */ NULL,
                        &lock_with);
        if (r < 0)
                return r;

        *ret_cid = IOVEC_MAKE(TAKE_PTR(cid), cid_size);
        *ret_public_key = TAKE_STRUCT(public_key);
        *ret_public_key_algorithm = alg;
        *ret_secret = IOVEC_MAKE(TAKE_PTR(secret), secret_size);
        *ret_lock_with = lock_with;

        return 0;
#else
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "TPM2+FIDO2 key enrollment not supported.");
#endif
}
#endif

int load_volume_key_tpm2(
                const EnrollContext *c,
                struct crypt_device *cd,
                struct iovec *ret_vk) {

#if HAVE_TPM2
        _cleanup_(iovec_done_erase) struct iovec decrypted_key = {};
        _cleanup_(erase_and_freep) char *passphrase = NULL, *pin = NULL;
        ssize_t passphrase_size;
        int r;

        assert_se(c);
        assert_se(c->node);
        assert_se(cd);
        assert_se(ret_vk);

        /* Every TPM2 slot tried below gets the same $PIN. It is removed from the environment once a slot that
         * needs a PIN has tried it, and left alone otherwise, as it might be meant for e.g. a PKCS#11 token
         * that is enrolled next. A slot whose hardware is missing (-EAGAIN, -ENOMEDIUM) has not tried it. */
        const char *e = secure_getenv("PIN");
        if (e) {
                pin = strdup(e);
                if (!pin)
                        return log_oom();
        }

        bool found_some = false, fido2_missing = false;
        int token = 0; /* first token to look at */

        for (;;) {
                _cleanup_(iovec_done) struct iovec pubkey = {}, salt = {}, srk = {}, pcrlock_nv = {}, fido2_cid = {},
                        fido2_public_key = {}, fido2_public_key_tag = {};
                _cleanup_free_ char *pubkey_policy_ref = NULL;
                struct iovec *blobs = NULL, *policy_hash = NULL;
                _cleanup_free_ char *fido2_rp = NULL, *fido2_public_key_algorithm = NULL;
                size_t n_blobs = 0, n_policy_hash = 0;
                uint32_t hash_pcr_mask, pubkey_pcr_mask;
                uint16_t pcr_bank, primary_alg;
                Argon2IdParameters ap = {};
                TPM2Flags tpm2_flags;
                Fido2EnrollFlags fido2_flags;
                int keyslot;

                CLEANUP_ARRAY(policy_hash, n_policy_hash, iovec_array_free);
                CLEANUP_ARRAY(blobs, n_blobs, iovec_array_free);

                r = find_tpm2_auto_data(
                                cd,
                                UINT32_MAX,
                                token,
                                LOG_ERR,
                                &hash_pcr_mask,
                                &pcr_bank,
                                &pubkey,
                                &pubkey_policy_ref,
                                &pubkey_pcr_mask,
                                &primary_alg,
                                &blobs,
                                &n_blobs,
                                &policy_hash,
                                &n_policy_hash,
                                &salt,
                                &srk,
                                &pcrlock_nv,
                                &tpm2_flags,
                                &fido2_cid,
                                &fido2_rp,
                                &fido2_public_key,
                                &fido2_public_key_algorithm,
                                &fido2_public_key_tag,
                                &fido2_flags,
                                &keyslot,
                                &token,
                                &ap);
                if (r == -ENXIO) {
                        /* No further TPM2 tokens. If we skipped one because its FIDO2 token is not plugged
                         * in, report that, as plugging it in might help. */
                        if (fido2_missing) {
                                r = -ENOMEDIUM;
                                break;
                        }

                        return log_full_errno(LOG_NOTICE,
                                              SYNTHETIC_ERRNO(EAGAIN),
                                              found_some
                                              ? "No TPM2 metadata matching the current system state found in LUKS2 header."
                                              : "No TPM2 metadata enrolled in LUKS2 header.");
                }
                if (ERRNO_IS_NEG_NOT_SUPPORTED(r))
                        /* TPM2 support not compiled in? */
                        return log_debug_errno(SYNTHETIC_ERRNO(EAGAIN), "TPM2 support not available.");
                if (r < 0)
                        return r;

                found_some = true;

                r = acquire_tpm2_key(
                                c->node,
                                c->unlock_tpm2_device,
                                hash_pcr_mask,
                                pcr_bank,
                                &pubkey,
                                pubkey_policy_ref,
                                pubkey_pcr_mask,
                                /* signature_path= */ NULL,
                                /* pcrlock_path= */ NULL,
                                primary_alg,
                                /* key_file= */ NULL, /* key_file_size= */ 0, /* key_file_offset= */ 0, /* no key file */
                                blobs,
                                n_blobs,
                                policy_hash,
                                n_policy_hash,
                                &salt,
                                &srk,
                                &pcrlock_nv,
                                tpm2_flags,
                                c->unlock_fido2_device,
                                &fido2_cid,
                                fido2_rp,
                                &fido2_public_key,
                                fido2_public_key_algorithm,
                                &fido2_public_key_tag,
                                fido2_flags,
                                /* until= */ 0,
                                "cryptenroll.tpm2-pin",
                                c->interactive ? 0 : ASK_PASSWORD_HEADLESS,
                                pin,
                                /* argon2id_params= */ FLAGS_SET(tpm2_flags, TPM2_FLAGS_USE_ARGON2ID) ? &ap : NULL,
                                &decrypted_key);
                if (!IN_SET(r, -EAGAIN, -ENOMEDIUM) && tpm2_slot_needs_pin(tpm2_flags, fido2_flags))
                        (void) getenv_steal_erase("PIN", /* ret= */ NULL);
                if (IN_SET(r, -EACCES, -ENOLCK))
                        return log_notice_errno(SYNTHETIC_ERRNO(EAGAIN), "TPM2 PIN unlock failed");
                /* The FIDO2 token of this TPM2+FIDO2 enrollment is not plugged in, but a later token might
                 * not need it, hence try those first. */
                if (r == -ENOMEDIUM) {
                        fido2_missing = true;
                        token++;
                        continue;
                }
                /* Stop unless we should keep iterating to next token because the tried one
                 * does not match boot state. For now without -EUCLEAN because currently the
                 * only error it reports won't be solved by moving to another token. */
                if (!ERRNO_IS_NEG_TPM2_TOKEN_MISMATCH(r))
                        break;

                token++; /* try a different token next time */
        }

        if (r == -ENOMEDIUM)
                return log_error_errno(r, "The FIDO2 token used for this volume is not plugged in.");
        if (r < 0)
                return log_error_errno(r, "Unlocking via TPM2 device failed: %m");

        passphrase_size = base64mem(decrypted_key.iov_base, decrypted_key.iov_len, &passphrase);
        if (passphrase_size < 0)
                return log_oom();

        r = sym_crypt_volume_key_get(
                        cd,
                        CRYPT_ANY_SLOT,
                        ret_vk->iov_base,
                        &ret_vk->iov_len,
                        passphrase,
                        passphrase_size);
        if (r < 0)
                return log_error_errno(r, "Unlocking via TPM2 device failed: %m");

        return r;
#else
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "TPM2 unlocking not supported.");
#endif
}

int enroll_tpm2(const EnrollContext *c,
                struct crypt_device *cd,
                const struct iovec *volume_key,
                int *ret_slot_to_wipe) {

#if HAVE_TPM2
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL, *signature_json = NULL;
        _cleanup_(erase_and_freep) char *base64_encoded = NULL;
        _cleanup_(iovec_done) struct iovec srk = {}, pubkey = {};
        _cleanup_(iovec_done_erase) struct iovec secret = {}, fido2_cid = {}, fido2_public_key = {}, fido2_public_key_tag = {};
        const char *node, *fido2_public_key_algorithm = NULL;
        _cleanup_(erase_and_freep) char *pin_str = NULL, *fido2_pin = NULL;
        _cleanup_(iovec_done_erase) struct iovec key1 = {};
        ssize_t base64_encoded_size;
        int r, keyslot, slot_to_wipe = -1;
        TPM2Flags flags = 0;
        Fido2EnrollFlags fido2_lock_with = 0;
        /* With TPM2+FIDO2, if both the TPM2 and the FIDO2 token are to be locked with a PIN, it's the same
         * one, as libcryptsetup only hands a single PIN to the token plugin. */
        bool shared_pin = c->tpm2_fido2 && FLAGS_SET(c->fido2_lock_with, FIDO2ENROLL_PIN) &&
                IN_SET(c->tpm2_pin, TPM2_WITH_PIN_YES, TPM2_WITH_PIN_DIRECT);
        uint16_t primary_alg = 0;
        /* Mutable copy: cleared on the no-public-key fallback paths below. */
        uint32_t pubkey_pcr_mask = c->tpm2_public_key_pcr_mask;
        uint8_t binary_salt[SHA256_DIGEST_SIZE] = {};
        /*
         * erase the salt, we'd rather attempt to not have this in a coredump
         * as an attacker would have all the parameters but pin used to create
         * the session key. This problem goes away when we move to a trusted
         * primary key, aka the SRK.
         */
        CLEANUP_ERASE(binary_salt);

        assert(c);
        assert(cd);
        assert(iovec_is_set(volume_key));
        assert(tpm2_pcr_values_valid(c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values));
        assert(TPM2_PCR_MASK_VALID(c->tpm2_public_key_pcr_mask));
        assert(ret_slot_to_wipe);

        assert_se(node = sym_crypt_get_device_name(cd));

        if (c->tpm2_fido2) {
                if (c->fido2_salt_file)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "A FIDO2 salt file cannot be used with TPM2+FIDO2 enrollments, refusing.");

                flags |= TPM2_FLAGS_USE_FIDO2;
        }

        if (IN_SET(c->tpm2_pin, TPM2_WITH_PIN_YES, TPM2_WITH_PIN_DIRECT)) {
                /* With a shared PIN, the FIDO2 token is enrolled after sealing (its salt is derived from the
                 * sealed secret), hence the PIN has to be known first. */
                if (shared_pin && c->fido2_pin) {
                        pin_str = strdup(c->fido2_pin);
                        if (!pin_str)
                                return log_oom();

                        flags |= TPM2_FLAGS_USE_PIN;
                } else {
                        TPM2Flags pin_flags;

                        if (shared_pin)
                                log_notice("The TPM2 PIN is also used as the FIDO2 token's client PIN. "
                                           "If the token has a PIN set, enter that.");

                        r = get_pin(&pin_str, &pin_flags);
                        if (r < 0)
                                return r;

                        flags |= pin_flags;
                }

                if (shared_pin) {
                        fido2_pin = strdup(pin_str);
                        if (!fido2_pin)
                                return log_oom();
                }

                r = crypto_random_bytes(binary_salt, sizeof(binary_salt));
                if (r < 0)
                        return log_error_errno(r, "Failed to acquire random salt: %m");

                if (c->tpm2_pin == TPM2_WITH_PIN_YES) {
                        if (isempty(pin_str))
                                return log_error_errno(SYNTHETIC_ERRNO(ENOANO), "Argon2id PIN requires a non-empty PIN.");

                        _cleanup_(erase_and_freep) char *b64_tpm_pin = NULL;
                        r = tpm2_argon2id_derive_split(
                                        pin_str,
                                        &IOVEC_MAKE(binary_salt, sizeof(binary_salt)),
                                        &c->tpm2_argon2id_params,
                                        &key1,
                                        &b64_tpm_pin);
                        if (r < 0)
                                return log_error_errno(r, "Failed to perform Argon2id: %m");

                        /* Key2 = last 32 bytes, used as TPM PIN */
                        pin_str = erase_and_free(pin_str);
                        pin_str = TAKE_PTR(b64_tpm_pin);

                        flags |= TPM2_FLAGS_USE_ARGON2ID;
                } else {
                        uint8_t salted_pin[SHA256_DIGEST_SIZE] = {};
                        CLEANUP_ERASE(salted_pin);
                        r = tpm2_util_pbkdf2_hmac_sha256(pin_str, strlen(pin_str), binary_salt, sizeof(binary_salt), salted_pin);
                        if (r < 0)
                                return log_error_errno(r, "Failed to perform PBKDF2: %m");

                        pin_str = erase_and_free(pin_str);
                        /* re-stringify pin_str */
                        base64_encoded_size = base64mem(salted_pin, sizeof(salted_pin), &pin_str);
                        if (base64_encoded_size < 0)
                                return log_error_errno(base64_encoded_size, "Failed to base64 encode salted pin: %m");
                }
        }

        /* Only load the public key if there are PCRs to bind it to. The sealing policy includes the key
         * whenever one is loaded, but unsealing only uses it if the PCR mask is set, hence a key without
         * PCRs would result in a slot that can't be unlocked. Refuse an explicitly specified key or
         * signature then, instead of silently enrolling without the signed policy. */
        if (pubkey_pcr_mask == 0 && (c->tpm2_public_key || c->tpm2_signature))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "TPM2 PCR public key or signature specified, but no PCRs to bind it to, refusing.");

        TPM2B_PUBLIC public = {};
        if (pubkey_pcr_mask != 0 && (c->tpm2_public_key || c->tpm2_load_public_key)) {
                r = tpm2_load_pcr_public_key(c->tpm2_public_key, &pubkey.iov_base, &pubkey.iov_len);
                if (r < 0) {
                        if (c->tpm2_public_key || c->tpm2_signature || r != -ENOENT)
                                return log_error_errno(r, "Failed to read TPM PCR public key: %m");

                        log_debug_errno(r, "Failed to read TPM2 PCR public key, proceeding without: %m");
                        pubkey_pcr_mask = 0;
                } else {
                        r = tpm2_tpm2b_public_from_pem(pubkey.iov_base, pubkey.iov_len, &public);
                        if (r < 0)
                                return log_error_errno(r, "Could not convert public key to TPM2B_PUBLIC: %m");

                        if (c->tpm2_signature) {
                                /* Also try to load the signature JSON object, to verify that our enrollment will work.
                                 * This is optional however, skip it if it's not explicitly provided. */

                                r = tpm2_load_pcr_signature(c->tpm2_signature, &signature_json);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to read TPM PCR signature: %m");
                        }
                }
        } else
                pubkey_pcr_mask = 0;

        bool any_pcr_value_specified = tpm2_pcr_values_has_any_values(c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values);

        _cleanup_(tpm2_pcrlock_policy_done) Tpm2PCRLockPolicy pcrlock_policy = {};
        if (c->tpm2_pcrlock) {
                r = tpm2_pcrlock_policy_load(c->tpm2_pcrlock, &pcrlock_policy);
                if (r < 0)
                        return r;
                if (r == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Couldn't find pcrlock policy %s.", c->tpm2_pcrlock);

                any_pcr_value_specified = true;
                flags |= TPM2_FLAGS_USE_PCRLOCK;
        }

        _cleanup_(tpm2_context_unrefp) Tpm2Context *tpm2_context = NULL;
        TPM2B_PUBLIC device_key_public = {};
        if (c->tpm2_device_key) {
                r = tpm2_load_public_key_file(c->tpm2_device_key, &device_key_public);
                if (r < 0)
                        return r;

                if (!tpm2_pcr_values_has_all_values(c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "Must provide all PCR values when using TPM2 device key.");

                primary_alg = device_key_public.publicArea.type;
        } else {
                r = tpm2_context_new_or_warn(c->tpm2_device, &tpm2_context);
                if (r < 0)
                        return r;

                if (!tpm2_pcr_values_has_all_values(c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values)) {
                        r = tpm2_pcr_read_missing_values(tpm2_context, c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values);
                        if (r < 0)
                                return log_error_errno(r, "Could not read pcr values: %m");
                }
        }

        uint16_t hash_pcr_bank = 0;
        uint32_t hash_pcr_mask = 0;

        if (c->tpm2_n_hash_pcr_values > 0) {
                size_t hash_count;

                r = tpm2_pcr_values_hash_count(c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values, &hash_count);
                if (r < 0)
                        return log_error_errno(r, "Could not get hash count: %m");

                if (hash_count > 1)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Multiple PCR banks selected.");

                /* If we use a literal PCR value policy, derive the bank to use from the algorithm specified on the hash values */
                hash_pcr_bank = c->tpm2_hash_pcr_values[0].hash;
                r = tpm2_pcr_values_to_mask(c->tpm2_hash_pcr_values, c->tpm2_n_hash_pcr_values, hash_pcr_bank, &hash_pcr_mask);
                if (r < 0)
                        return log_error_errno(r, "Could not get hash mask: %m");

        } else if (pubkey_pcr_mask != 0 && !c->tpm2_device_key) {

                /* If no literal PCR value policy is used, then let's determine the mask to use automatically
                 * from the measurements of the TPM. */
                r = tpm2_get_best_pcr_bank(
                                tpm2_context,
                                pubkey_pcr_mask,
                                &hash_pcr_bank);
                if (r < 0)
                        return log_error_errno(r, "Failed to determine best PCR bank: %m");
        }

        /* Unfortunately TPM2 policy semantics make it very hard to combine PolicyAuthorize (which we need
         * for signed PCR policies) and PolicyAuthorizeNV (which we need for pcrlock policies). Hence, let's
         * use a "sharded" secret, and lock the first shard to the signed PCR policy, and the 2nd to the
         * pcrlock – if both are requested. */

        TPM2B_DIGEST policy_hash[2] = {
                TPM2B_DIGEST_MAKE(NULL, TPM2_SHA256_DIGEST_SIZE),
                TPM2B_DIGEST_MAKE(NULL, TPM2_SHA256_DIGEST_SIZE),
        };
        size_t n_policy_hash = 1;

        /* If both PCR public key unlock and pcrlock unlock is selected, then we create the one for PCR public key unlock first. */
        r = tpm2_calculate_sealing_policy(
                        c->tpm2_hash_pcr_values,
                        c->tpm2_n_hash_pcr_values,
                        iovec_is_set(&pubkey) ? &public : NULL,
                        iovec_is_set(&pubkey) ? c->tpm2_public_key_policyref : NULL,
                        IN_SET(c->tpm2_pin, TPM2_WITH_PIN_YES, TPM2_WITH_PIN_DIRECT),
                        c->tpm2_pcrlock && !iovec_is_set(&pubkey) ? &pcrlock_policy : NULL,
                        policy_hash + 0);
        if (r < 0)
                return r;

        if (c->tpm2_pcrlock && iovec_is_set(&pubkey)) {
                r = tpm2_calculate_sealing_policy(
                                c->tpm2_hash_pcr_values,
                                c->tpm2_n_hash_pcr_values,
                                /* public= */ NULL, /* This one is off now */
                                /* pubkey_policy_ref= */ NULL,
                                IN_SET(c->tpm2_pin, TPM2_WITH_PIN_YES, TPM2_WITH_PIN_DIRECT),
                                &pcrlock_policy,    /* And this one on instead. */
                                policy_hash + 1);
                if (r < 0)
                        return r;

                n_policy_hash ++;
        }

        struct iovec *blobs = NULL;
        size_t n_blobs = 0;
        CLEANUP_ARRAY(blobs, n_blobs, iovec_array_free);

        if (c->tpm2_device_key) {
                if (n_policy_hash > 1)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Combined signed PCR policies and pcrlock policies cannot be calculated offline, currently.");

                blobs = new0(struct iovec, 1);
                if (!blobs)
                        return log_oom();

                n_blobs = 1;

                r = tpm2_calculate_seal(
                                c->tpm2_seal_key_handle,
                                &device_key_public,
                                /* attributes= */ NULL,
                                /* secret= */ NULL,
                                policy_hash + 0,
                                pin_str,
                                &secret,
                                blobs + 0,
                                &srk);
        } else
                r = tpm2_seal(tpm2_context,
                              c->tpm2_seal_key_handle,
                              policy_hash,
                              n_policy_hash,
                              pin_str,
                              &secret,
                              &blobs,
                              &n_blobs,
                              &primary_alg,
                              &srk);
        if (r < 0)
                return log_error_errno(r, "Failed to seal to TPM2: %m");

        struct iovec policy_hash_as_iovec[2] = {
                IOVEC_MAKE(policy_hash[0].buffer, policy_hash[0].size),
                IOVEC_MAKE(policy_hash[1].buffer, policy_hash[1].size),
        };

        /* Let's see if we already have this specific PCR policy hash enrolled, if so, exit early. */
        r = c->tpm2_fido2 ? -ENOENT : search_policy_hash(cd, policy_hash_as_iovec, n_policy_hash);
        if (r == -ENOENT)
                log_debug_errno(r, "PCR policy hash not yet enrolled, enrolling now.");
        else if (r < 0)
                return r;
        else if (IN_SET(c->tpm2_pin, TPM2_WITH_PIN_YES, TPM2_WITH_PIN_DIRECT)) {
                log_debug("This PCR set is already enrolled, re-enrolling anyway to update PIN.");
                slot_to_wipe = r;
        } else {
                log_info("This PCR set is already enrolled, executing no operation.");
                *ret_slot_to_wipe = -1;
                return r; /* return existing keyslot, so that wiping won't kill it */
        }

        /* If possible, verify the sealed data object. */
        if ((!iovec_is_set(&pubkey) || signature_json) && !any_pcr_value_specified && !c->tpm2_device_key) {
                _cleanup_(iovec_done_erase) struct iovec secret2 = {};

                log_debug("Unsealing for verification...");
                r = tpm2_unseal(tpm2_context,
                                hash_pcr_mask,
                                hash_pcr_bank,
                                &pubkey,
                                iovec_is_set(&pubkey) ? c->tpm2_public_key_policyref : NULL,
                                pubkey_pcr_mask,
                                signature_json,
                                pin_str,
                                c->tpm2_pcrlock ? &pcrlock_policy : NULL,
                                primary_alg,
                                blobs,
                                n_blobs,
                                policy_hash_as_iovec,
                                n_policy_hash,
                                &srk,
                                &secret2);
                if (r == -EUCLEAN)
                        return log_error_errno(r, "PCR values kept changing while unsealing the TPM2 secret, giving up. Something on this system extends a PCR continuously.");
                if (r < 0)
                        return log_error_errno(r, "Failed to unseal secret using TPM2: %m");

                if (!iovec_equal(&secret, &secret2))
                        return log_error_errno(SYNTHETIC_ERRNO(ENOTRECOVERABLE), "TPM2 seal/unseal verification failed.");
        }

        if (c->tpm2_fido2) {
                _cleanup_(iovec_done_erase) struct iovec fido2_salt = {}, fido2_secret = {};

                /* The sealed secret is not used as passphrase directly. Instead, the FIDO2 token computes
                 * the passphrase from a salt that is derived from the sealed secret. The public key of the
                 * FIDO2 credential is bound to the sealed secret too, so that it can be trusted to verify
                 * the token with before handing it the salt. See tpm2_fido2_derive_salt(). */

                r = tpm2_fido2_derive_salt(&secret, &fido2_salt);
                if (r < 0)
                        return log_error_errno(r, "Failed to derive FIDO2 salt: %m");

                r = generate_fido2_secret(
                                cd,
                                c->fido2_device,
                                fido2_pin ?: c->fido2_pin,
                                c->interactive ? 0 : ASK_PASSWORD_HEADLESS,
                                c->fido2_lock_with,
                                c->fido2_cred_alg,
                                &fido2_salt,
                                &fido2_cid,
                                &fido2_public_key,
                                &fido2_public_key_algorithm,
                                &fido2_secret,
                                &fido2_lock_with);
                if (r < 0)
                        return r;

                /* Unlocking can only pass a single PIN, hence refuse if the token ended up requiring its own
                 * client PIN (e.g. because it insists on it) next to a separate TPM2 PIN. */
                if (FLAGS_SET(flags, TPM2_FLAGS_USE_PIN) && FLAGS_SET(fido2_lock_with, FIDO2ENROLL_PIN) && !shared_pin)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "The FIDO2 token requires its client PIN, which cannot be combined with a separate TPM2 PIN. "
                                               "Use --fido2-with-client-pin=yes to use a single PIN for both.");

                r = tpm2_fido2_calculate_public_key_tag(&secret, fido2_public_key_algorithm, &fido2_public_key, &fido2_public_key_tag);
                if (r < 0)
                        return log_error_errno(r, "Failed to bind FIDO2 public key to the sealed secret: %m");

                iovec_done_erase(&secret);
                secret = TAKE_STRUCT(fido2_secret);
        }

        if (FLAGS_SET(flags, TPM2_FLAGS_USE_ARGON2ID)) {
                _cleanup_(iovec_done_erase) struct iovec final_key = {};
                r = tpm2_argon2id_hkdf(&key1, &secret, &final_key);
                if (r < 0)
                        return log_error_errno(r, "Failed to derive final volume key via HKDF: %m");

                base64_encoded_size = base64mem(final_key.iov_base, final_key.iov_len, &base64_encoded);
        } else
                /* let's base64 encode the key to use, for compat with homed (and it's easier to every type it in by keyboard, if that might end up being necessary. */
                base64_encoded_size = base64mem(secret.iov_base, secret.iov_len, &base64_encoded);
        if (base64_encoded_size < 0)
                return log_error_errno(base64_encoded_size, "Failed to base64 encode secret key: %m");

        r = cryptsetup_set_minimal_pbkdf(cd);
        if (r < 0)
                return log_error_errno(r, "Failed to set minimal PBKDF: %m");

        keyslot = sym_crypt_keyslot_add_by_volume_key(
                        cd,
                        CRYPT_ANY_SLOT,
                        volume_key->iov_base,
                        volume_key->iov_len,
                        base64_encoded,
                        base64_encoded_size);
        if (keyslot < 0)
                return log_error_errno(keyslot, "Failed to add new TPM2 key to %s: %m", node);

        r = tpm2_make_luks2_json(
                        keyslot,
                        hash_pcr_mask,
                        hash_pcr_bank,
                        &pubkey,
                        iovec_is_set(&pubkey) ? c->tpm2_public_key_policyref : NULL,
                        pubkey_pcr_mask,
                        primary_alg,
                        blobs,
                        n_blobs,
                        policy_hash_as_iovec,
                        n_policy_hash,
                        IN_SET(c->tpm2_pin, TPM2_WITH_PIN_YES, TPM2_WITH_PIN_DIRECT) ? &IOVEC_MAKE(binary_salt, sizeof(binary_salt)) : NULL,
                        &srk,
                        c->tpm2_pcrlock ? &pcrlock_policy.nv_handle : NULL,
                        flags,
                        &c->tpm2_argon2id_params,
                        c->tpm2_fido2 ? &fido2_cid : NULL,
                        c->tpm2_fido2 ? &fido2_public_key : NULL,
                        fido2_public_key_algorithm,
                        c->tpm2_fido2 ? &fido2_public_key_tag : NULL,
                        fido2_lock_with,
                        &v);
        if (r < 0)
                return log_error_errno(r, "Failed to prepare TPM2 JSON token object: %m");

        r = cryptsetup_add_token_json(cd, v);
        if (r < 0)
                return log_error_errno(r, "Failed to add TPM2 JSON token to LUKS2 header: %m");

        log_info("New TPM2 token enrolled as key slot %i.", keyslot);

        *ret_slot_to_wipe = slot_to_wipe;
        return keyslot;
#else
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "TPM2 key enrollment not supported.");
#endif
}
