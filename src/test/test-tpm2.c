/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"

#include "crypto-util.h"
#include "efi-api.h"
#include "hexdecoct.h"
#include "iovec-util.h"
#include "libfido2-util.h"
#include "limits-util.h"
#include "memory-util.h"
#include "ordered-set.h"
#include "random-util.h"
#include "tests.h"
#include "tpm2-util.h"
#include "virt.h"

TEST(tpm2_pcr_index_from_string) {
        ASSERT_OK_ZERO(tpm2_pcr_index_from_string("platform-code"));
        ASSERT_OK_ZERO(tpm2_pcr_index_from_string("0"));
        ASSERT_EQ(tpm2_pcr_index_from_string("platform-config"), 1);
        ASSERT_EQ(tpm2_pcr_index_from_string("1"), 1);
        ASSERT_EQ(tpm2_pcr_index_from_string("external-code"), 2);
        ASSERT_EQ(tpm2_pcr_index_from_string("2"), 2);
        ASSERT_EQ(tpm2_pcr_index_from_string("external-config"), 3);
        ASSERT_EQ(tpm2_pcr_index_from_string("3"), 3);
        ASSERT_EQ(tpm2_pcr_index_from_string("boot-loader-code"), 4);
        ASSERT_EQ(tpm2_pcr_index_from_string("4"), 4);
        ASSERT_EQ(tpm2_pcr_index_from_string("boot-loader-config"), 5);
        ASSERT_EQ(tpm2_pcr_index_from_string("5"), 5);
        ASSERT_EQ(tpm2_pcr_index_from_string("secure-boot-policy"), 7);
        ASSERT_EQ(tpm2_pcr_index_from_string("7"), 7);
        ASSERT_EQ(tpm2_pcr_index_from_string("kernel-initrd"), 9);
        ASSERT_EQ(tpm2_pcr_index_from_string("9"), 9);
        ASSERT_EQ(tpm2_pcr_index_from_string("ima"), 10);
        ASSERT_EQ(tpm2_pcr_index_from_string("10"), 10);
        ASSERT_EQ(tpm2_pcr_index_from_string("kernel-boot"), 11);
        ASSERT_EQ(tpm2_pcr_index_from_string("11"), 11);
        ASSERT_EQ(tpm2_pcr_index_from_string("kernel-config"), 12);
        ASSERT_EQ(tpm2_pcr_index_from_string("12"), 12);
        ASSERT_EQ(tpm2_pcr_index_from_string("sysexts"), 13);
        ASSERT_EQ(tpm2_pcr_index_from_string("13"), 13);
        ASSERT_EQ(tpm2_pcr_index_from_string("shim-policy"), 14);
        ASSERT_EQ(tpm2_pcr_index_from_string("14"), 14);
        ASSERT_EQ(tpm2_pcr_index_from_string("system-identity"), 15);
        ASSERT_EQ(tpm2_pcr_index_from_string("15"), 15);
        ASSERT_EQ(tpm2_pcr_index_from_string("debug"), 16);
        ASSERT_EQ(tpm2_pcr_index_from_string("16"), 16);
        ASSERT_EQ(tpm2_pcr_index_from_string("application-support"), 23);
        ASSERT_EQ(tpm2_pcr_index_from_string("23"), 23);
        ASSERT_ERROR(tpm2_pcr_index_from_string("hello"), EINVAL);
        ASSERT_EQ(tpm2_pcr_index_from_string("8"), 8);
        ASSERT_ERROR(tpm2_pcr_index_from_string("44"), EINVAL);
        ASSERT_ERROR(tpm2_pcr_index_from_string("-5"), EINVAL);
        ASSERT_ERROR(tpm2_pcr_index_from_string("24"), EINVAL);
}

TEST(tpm2_pcr_bank_from_efi_active) {
        uint16_t bank;

        /* SHA256 is the top preference whenever it is active. */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active((1u << TPM2_ALG_SHA1) | (1u << TPM2_ALG_SHA256) | (1u << TPM2_ALG_SHA384) | (1u << TPM2_ALG_SHA512), &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA256);

        /* Without SHA256, SHA384 is preferred over SHA512 (shorter digest, less TPM event log space), and
         * both win over SHA1. */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active((1u << TPM2_ALG_SHA1) | (1u << TPM2_ALG_SHA384) | (1u << TPM2_ALG_SHA512), &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA384);
        ASSERT_OK(tpm2_pcr_bank_from_efi_active((1u << TPM2_ALG_SHA1) | (1u << TPM2_ALG_SHA512), &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA512);

        /* SHA384-only firmware must resolve, not fail. */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active(1u << TPM2_ALG_SHA384, &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA384);

        /* Single-bank cases pick the obvious bank. */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active(1u << TPM2_ALG_SHA256, &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA256);
        ASSERT_OK(tpm2_pcr_bank_from_efi_active(1u << TPM2_ALG_SHA512, &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA512);
        ASSERT_OK(tpm2_pcr_bank_from_efi_active(1u << TPM2_ALG_SHA1, &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA1);

        /* No bank we are willing to use -> -EOPNOTSUPP. Empty mask, or only a bank we cannot hash in
         * software (SM3_256, TCG algorithm id 0x12). */
        ASSERT_ERROR(tpm2_pcr_bank_from_efi_active(/* active_banks= */ 0, &bank), EOPNOTSUPP);
        ASSERT_ERROR(tpm2_pcr_bank_from_efi_active(1u << 0x12, &bank), EOPNOTSUPP);
}

TEST(tpm2_pcr_bank_from_efi_active_legacy) {
        uint16_t bank;

        /* The legacy variant re-derives the bank for old enrollments that did not record one. Such secrets
         * could only ever have been sealed against SHA256 or SHA1, so the choice MUST stay restricted to
         * those two banks regardless of which stronger banks the firmware reports as active — otherwise we'd
         * re-derive a bank the secret was never bound to and silently fail to unseal. */

        /* SHA256 stays the top preference. */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active_legacy((1u << TPM2_ALG_SHA1) | (1u << TPM2_ALG_SHA256) | (1u << TPM2_ALG_SHA384) | (1u << TPM2_ALG_SHA512), &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA256);

        /* The crucial backwards-compatibility case: with SHA384/SHA512 active but no SHA256, the legacy
         * variant must fall back to SHA1, NOT pick the stronger SHA384 the way the non-legacy variant does
         * (compare the SHA384 result in the test above). */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active_legacy((1u << TPM2_ALG_SHA1) | (1u << TPM2_ALG_SHA384) | (1u << TPM2_ALG_SHA512), &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA1);

        /* Single-bank cases for the two banks we accept. */
        ASSERT_OK(tpm2_pcr_bank_from_efi_active_legacy(1u << TPM2_ALG_SHA256, &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA256);
        ASSERT_OK(tpm2_pcr_bank_from_efi_active_legacy(1u << TPM2_ALG_SHA1, &bank));
        ASSERT_EQ(bank, TPM2_ALG_SHA1);

        /* Banks the legacy variant never binds to -> -EOPNOTSUPP, even when active. A secret could not have
         * been sealed against these by the old code, so there is nothing to re-derive. */
        ASSERT_ERROR(tpm2_pcr_bank_from_efi_active_legacy(1u << TPM2_ALG_SHA384, &bank), EOPNOTSUPP);
        ASSERT_ERROR(tpm2_pcr_bank_from_efi_active_legacy(1u << TPM2_ALG_SHA512, &bank), EOPNOTSUPP);
        ASSERT_ERROR(tpm2_pcr_bank_from_efi_active_legacy((1u << TPM2_ALG_SHA384) | (1u << TPM2_ALG_SHA512), &bank), EOPNOTSUPP);
        ASSERT_ERROR(tpm2_pcr_bank_from_efi_active_legacy(/* active_banks= */ 0, &bank), EOPNOTSUPP);
}

TEST(tpm2_util_pbkdf2_hmac_sha256) {

        /*
         * The test vectors from RFC 6070 [1] are for dkLen of 20 as it's SHA1
         * other RFCs I bumped into had various differing dkLen and iter counts,
         * so this was generated using Python's hmacmodule.
         *
         * 1. https://www.rfc-editor.org/rfc/rfc6070.html#page-2
         */
        static const struct {
                const uint8_t pass[256];
                size_t passlen;
                const uint8_t salt[256];
                size_t saltlen;
                uint8_t expected[SHA256_DIGEST_SIZE];
        } test_vectors[] = {
                { .pass={'f', 'o', 'o', 'p', 'a', 's', 's'},                                                                        .passlen=7,  .salt={'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5'}, .saltlen=16, .expected={0xCB, 0xEA, 0x27, 0x23, 0x9A, 0x65, 0x99, 0xF6, 0x8C, 0x26, 0x54, 0x80, 0x5C, 0x63, 0x61, 0xD2, 0x91, 0x0A, 0x60, 0x3F, 0xC2, 0xF5, 0xF0, 0xAB, 0x55, 0x8B, 0x46, 0x07, 0x60, 0x93, 0xAB, 0xCB} },
                { .pass={'f', 'o', 'o', 'p', 'a', 's', 's'},                                                                        .passlen=7,  .salt={0x00, 'h', 'f', 's', 'd', 'j', 'h', 'f', 'd', 'j', 'h', 'j', 'd', 'f', 's'},     .saltlen=15, .expected={0x2B, 0xDF, 0x52, 0x29, 0x48, 0x3F, 0x98, 0x25, 0x01, 0x19, 0xB4, 0x42, 0xBC, 0xA7, 0x38, 0x5D, 0xCD, 0x08, 0xBD, 0xDC, 0x33, 0xBF, 0x32, 0x5E, 0x31, 0x87, 0x54, 0xFF, 0x2C, 0x23, 0x68, 0xFF} },
                { .pass={'f', 'o', 'o', 'p', 'a', 's', 's'},                                                                        .passlen=7,  .salt={'m', 'y', 's', 'a', 0x00, 'l', 't'},                                             .saltlen=7,  .expected={0x7C, 0x24, 0xB4, 0x4D, 0x30, 0x11, 0x53, 0x24, 0x87, 0x56, 0x24, 0x10, 0xBA, 0x9F, 0xF2, 0x4E, 0xBB, 0xF5, 0x03, 0x56, 0x2B, 0xB1, 0xA1, 0x92, 0x8B, 0x5F, 0x32, 0x02, 0x23, 0x1F, 0x79, 0xE6} },
                { .pass={'p', 'a', 's', 's', 'w', 'i', 't', 'h', 'n', 'u', 'l', 'l', 0x00, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}, .passlen=21, .salt={'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5'}, .saltlen=16, .expected={0xE9, 0x53, 0xB7, 0x1D, 0xAB, 0xD1, 0xC1, 0xF3, 0xC4, 0x7F, 0x18, 0x96, 0xDD, 0xD7, 0x6B, 0xC6, 0x6A, 0xBD, 0xFB, 0x12, 0x7C, 0xF8, 0x68, 0xDC, 0x6E, 0xEF, 0x29, 0xCC, 0x1B, 0x30, 0x5B, 0x74} },
                { .pass={'p', 'a', 's', 's', 'w', 'i', 't', 'h', 'n', 'u', 'l', 'l', 0x00, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}, .passlen=21, .salt={0x00, 'h', 'f', 's', 'd', 'j', 'h', 'f', 'd', 'j', 'h', 'j', 'd', 'f', 's'},     .saltlen=15, .expected={0x51, 0xA3, 0x82, 0xA5, 0x2F, 0x48, 0x84, 0xB3, 0x02, 0x0D, 0xC2, 0x42, 0x9A, 0x8F, 0x86, 0xCC, 0x66, 0xFD, 0x65, 0x87, 0x89, 0x07, 0x2B, 0x07, 0x82, 0x42, 0xD6, 0x6D, 0x43, 0xB8, 0xFD, 0xCF} },
                { .pass={'p', 'a', 's', 's', 'w', 'i', 't', 'h', 'n', 'u', 'l', 'l', 0x00, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}, .passlen=21, .salt={'m', 'y', 's', 'a', 0x00, 'l', 't'},                                             .saltlen=7,  .expected={0xEC, 0xFB, 0x5D, 0x5F, 0xF6, 0xA6, 0xE0, 0x79, 0x50, 0x64, 0x36, 0x64, 0xA3, 0x9A, 0x5C, 0xF3, 0x7A, 0x87, 0x0B, 0x64, 0x51, 0x59, 0x75, 0x64, 0x8B, 0x78, 0x2B, 0x62, 0x8F, 0x68, 0xD9, 0xCC} },
                { .pass={0x00, 'p', 'a', 's', 's'},                                                                                 .passlen=5,  .salt={'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5'}, .saltlen=16, .expected={0x8A, 0x9A, 0x47, 0x9A, 0x91, 0x22, 0x2F, 0x56, 0x29, 0x4F, 0x26, 0x00, 0xE7, 0xB3, 0xEB, 0x63, 0x6D, 0x51, 0xF2, 0x60, 0x17, 0x08, 0x20, 0x70, 0x82, 0x8F, 0xA3, 0xD7, 0xBE, 0x2B, 0xD5, 0x5D} },
                { .pass={0x00, 'p', 'a', 's', 's'},                                                                                 .passlen=5,  .salt={0x00, 'h', 'f', 's', 'd', 'j', 'h', 'f', 'd', 'j', 'h', 'j', 'd', 'f', 's'},     .saltlen=15, .expected={0x72, 0x3A, 0xF5, 0xF7, 0xCD, 0x6C, 0x12, 0xDD, 0x53, 0x28, 0x46, 0x0C, 0x19, 0x0E, 0xF2, 0x91, 0xDE, 0xEA, 0xF9, 0x6F, 0x74, 0x32, 0x34, 0x3F, 0x84, 0xED, 0x8D, 0x2A, 0xDE, 0xC9, 0xC6, 0x34} },
                { .pass={0x00, 'p', 'a', 's', 's'},                                                                                 .passlen=5,  .salt={'m', 'y', 's', 'a', 0x00, 'l', 't'},                                             .saltlen=7,  .expected={0xE3, 0x07, 0x12, 0xBE, 0xEE, 0xF5, 0x5D, 0x18, 0x72, 0xF4, 0xCF, 0xF1, 0x20, 0x6B, 0xD6, 0x66, 0xCD, 0x7C, 0xE7, 0x4F, 0xC2, 0x16, 0x70, 0x5B, 0x9B, 0x2F, 0x7D, 0xE2, 0x3B, 0x42, 0x3A, 0x1B} },
        };

        uint8_t res[SHA256_DIGEST_SIZE];
        FOREACH_ELEMENT(vector, test_vectors) {
                int rc = tpm2_util_pbkdf2_hmac_sha256(
                                vector->pass,
                                vector->passlen,
                                vector->salt,
                                vector->saltlen,
                                res);
                ASSERT_OK_ZERO(rc);
                ASSERT_MEMEQ(vector->expected, res, SHA256_DIGEST_SIZE);
        }
}

#if HAVE_TPM2

#define POISON(type)                                            \
        ({                                                      \
                type _p;                                        \
                memset(&_p, 0xaa, sizeof(_p));                  \
                _p;                                             \
        })
#define POISON_TPML POISON(TPML_PCR_SELECTION)
#define POISON_TPMS POISON(TPMS_PCR_SELECTION)
#define POISON_U32  POISON(uint32_t)

static void assert_tpms_pcr_selection_eq(TPMS_PCR_SELECTION *a, TPMS_PCR_SELECTION *b) {
        ASSERT_NOT_NULL(a);
        ASSERT_NOT_NULL(b);

        ASSERT_EQ(a->hash, b->hash);
        ASSERT_EQ(a->sizeofSelect, b->sizeofSelect);

        for (size_t i = 0; i < a->sizeofSelect; i++)
                ASSERT_EQ(a->pcrSelect[i], b->pcrSelect[i]);
}

static void assert_tpml_pcr_selection_eq(TPML_PCR_SELECTION *a, TPML_PCR_SELECTION *b) {
        ASSERT_NOT_NULL(a);
        ASSERT_NOT_NULL(b);

        ASSERT_EQ(a->count, b->count);
        for (size_t i = 0; i < a->count; i++)
                assert_tpms_pcr_selection_eq(&a->pcrSelections[i], &b->pcrSelections[i]);
}

static void verify_tpms_pcr_selection(TPMS_PCR_SELECTION *s, uint32_t mask, TPMI_ALG_HASH hash) {
        ASSERT_EQ(s->hash, hash);
        ASSERT_EQ(s->sizeofSelect, 3);
        ASSERT_EQ(s->pcrSelect[0], mask & 0xff);
        ASSERT_EQ(s->pcrSelect[1], (mask >> 8) & 0xff);
        ASSERT_EQ(s->pcrSelect[2], (mask >> 16) & 0xff);
        ASSERT_EQ(s->pcrSelect[3], 0);

        ASSERT_EQ(tpm2_tpms_pcr_selection_to_mask(s), mask);
}

static void verify_tpml_pcr_selection(TPML_PCR_SELECTION *l, TPMS_PCR_SELECTION s[], size_t count) {
        ASSERT_EQ(l->count, count);
        for (size_t i = 0; i < count; i++) {
                assert_tpms_pcr_selection_eq(&s[i], &l->pcrSelections[i]);

                TPMI_ALG_HASH hash = l->pcrSelections[i].hash;
                verify_tpms_pcr_selection(&l->pcrSelections[i], tpm2_tpml_pcr_selection_to_mask(l, hash), hash);
        }
}

static void _test_pcr_selection_mask_hash(uint32_t mask, TPMI_ALG_HASH hash) {
        TPMS_PCR_SELECTION s = POISON_TPMS;
        tpm2_tpms_pcr_selection_from_mask(mask, hash, &s);
        verify_tpms_pcr_selection(&s, mask, hash);

        TPML_PCR_SELECTION l = POISON_TPML;
        tpm2_tpml_pcr_selection_from_mask(mask, hash, &l);
        verify_tpml_pcr_selection(&l, &s, 1);
        verify_tpms_pcr_selection(&l.pcrSelections[0], mask, hash);

        uint32_t test_masks[] = {
                0x0, 0x1, 0x100, 0x10000, 0xf0f0f0, 0xaaaaaa, 0xffffff,
        };
        FOREACH_ELEMENT(i, test_masks) {
                uint32_t test_mask = *i;

                TPMS_PCR_SELECTION a = POISON_TPMS, b = POISON_TPMS, test_s = POISON_TPMS;
                tpm2_tpms_pcr_selection_from_mask(test_mask, hash, &test_s);

                a = s;
                b = test_s;
                tpm2_tpms_pcr_selection_add(&a, &b);
                verify_tpms_pcr_selection(&a, UPDATE_FLAG(mask, test_mask, true), hash);
                verify_tpms_pcr_selection(&b, test_mask, hash);

                a = s;
                b = test_s;
                tpm2_tpms_pcr_selection_sub(&a, &b);
                verify_tpms_pcr_selection(&a, UPDATE_FLAG(mask, test_mask, false), hash);
                verify_tpms_pcr_selection(&b, test_mask, hash);

                a = s;
                b = test_s;
                tpm2_tpms_pcr_selection_move(&a, &b);
                verify_tpms_pcr_selection(&a, UPDATE_FLAG(mask, test_mask, true), hash);
                verify_tpms_pcr_selection(&b, /* mask= */ 0, hash);
        }
}

TEST(tpms_pcr_selection_mask_and_hash) {
        TPMI_ALG_HASH HASH_ALGS[] = { TPM2_ALG_SHA1, TPM2_ALG_SHA256, };

        FOREACH_ELEMENT(hash, HASH_ALGS)
                for (uint32_t m2 = 0; m2 <= 0xffffff; m2 += 0x50000)
                        for (uint32_t m1 = 0; m1 <= 0xffff; m1 += 0x500)
                                for (uint32_t m0 = 0; m0 <= 0xff; m0 += 0x5)
                                        _test_pcr_selection_mask_hash(m0 | m1 | m2, *hash);
}

static void _test_tpms_sw(
                TPMI_ALG_HASH hash,
                uint32_t mask,
                const char *expected_str,
                size_t expected_weight) {

        TPMS_PCR_SELECTION s = POISON_TPMS;
        tpm2_tpms_pcr_selection_from_mask(mask, hash, &s);

        _cleanup_free_ char *tpms_str = tpm2_tpms_pcr_selection_to_string(&s);
        ASSERT_STREQ(tpms_str, expected_str);

        ASSERT_EQ(tpm2_tpms_pcr_selection_weight(&s), expected_weight);
        ASSERT_EQ(tpm2_tpms_pcr_selection_is_empty(&s), expected_weight == 0);
}

TEST(tpms_pcr_selection_string_and_weight) {
        TPMI_ALG_HASH sha1 = TPM2_ALG_SHA1, sha256 = TPM2_ALG_SHA256;

        _test_tpms_sw(sha1, /* mask= */ 0, "sha1()", /* expected_weight= */ 0);
        _test_tpms_sw(sha1, 1, "sha1(0)", 1);
        _test_tpms_sw(sha1, 0xf, "sha1(0+1+2+3)", 4);
        _test_tpms_sw(sha1, 0x00ff00, "sha1(8+9+10+11+12+13+14+15)", 8);
        _test_tpms_sw(sha1, 0xffffff, "sha1(0+1+2+3+4+5+6+7+8+9+10+11+12+13+14+15+16+17+18+19+20+21+22+23)", 24);
        _test_tpms_sw(sha256, /* mask= */ 0, "sha256()", /* expected_weight= */ 0);
        _test_tpms_sw(sha256, 1, "sha256(0)", 1);
        _test_tpms_sw(sha256, 7, "sha256(0+1+2)", 3);
        _test_tpms_sw(sha256, 0xf00000, "sha256(20+21+22+23)", 4);
        _test_tpms_sw(sha256, 0xffffff, "sha256(0+1+2+3+4+5+6+7+8+9+10+11+12+13+14+15+16+17+18+19+20+21+22+23)", 24);
}

static void _tpml_pcr_selection_add_tpms(TPMS_PCR_SELECTION s[], size_t count, TPML_PCR_SELECTION *ret) {
        for (size_t i = 0; i < count; i++)
                tpm2_tpml_pcr_selection_add_tpms_pcr_selection(ret, &s[i]);
}

static void _tpml_pcr_selection_sub_tpms(TPMS_PCR_SELECTION s[], size_t count, TPML_PCR_SELECTION *ret) {
        for (size_t i = 0; i < count; i++)
                tpm2_tpml_pcr_selection_sub_tpms_pcr_selection(ret, &s[i]);
}

static void _test_tpml_sw(
                TPMS_PCR_SELECTION s[],
                size_t count,
                size_t expected_count,
                const char *expected_str,
                size_t expected_weight) {

        TPML_PCR_SELECTION l = {};
        _tpml_pcr_selection_add_tpms(s, count, &l);
        ASSERT_EQ(l.count, expected_count);

        _cleanup_free_ char *tpml_str = tpm2_tpml_pcr_selection_to_string(&l);
        ASSERT_STREQ(tpml_str, expected_str);

        ASSERT_EQ(tpm2_tpml_pcr_selection_weight(&l), expected_weight);
        ASSERT_EQ(tpm2_tpml_pcr_selection_is_empty(&l), expected_weight == 0);
}

TEST(tpml_pcr_selection_string_and_weight) {
        size_t size = 0xaa;
        TPMI_ALG_HASH sha1 = TPM2_ALG_SHA1,
                sha256 = TPM2_ALG_SHA256,
                sha384 = TPM2_ALG_SHA384,
                sha512 = TPM2_ALG_SHA512;
        TPMS_PCR_SELECTION s[4] = { POISON_TPMS, POISON_TPMS, POISON_TPMS, POISON_TPMS, };

        size = 0;
        tpm2_tpms_pcr_selection_from_mask(0x000002, sha1  , &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x0080f0, sha384, &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x010100, sha512, &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0xff0000, sha256, &s[size++]);
        _test_tpml_sw(s,
                      size,
                      /* expected_count= */ 4,
                      "[sha1(1),sha384(4+5+6+7+15),sha512(8+16),sha256(16+17+18+19+20+21+22+23)]",
                      /* expected_weight= */ 16);

        size = 0;
        tpm2_tpms_pcr_selection_from_mask(0x0403aa, sha512, &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x0080f0, sha256, &s[size++]);
        _test_tpml_sw(s,
                      size,
                      /* expected_count= */ 2,
                      "[sha512(1+3+5+7+8+9+18),sha256(4+5+6+7+15)]",
                      /* expected_weight= */ 12);

        size = 0;
        /* Empty hashes should be ignored */
        tpm2_tpms_pcr_selection_from_mask(0x0300ce, sha384, &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0xffffff, sha512, &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x000000, sha1  , &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x330010, sha256, &s[size++]);
        _test_tpml_sw(s,
                      size,
                      /* expected_count= */ 3,
                      "[sha384(1+2+3+6+7+16+17),sha512(0+1+2+3+4+5+6+7+8+9+10+11+12+13+14+15+16+17+18+19+20+21+22+23),sha256(4+16+17+20+21)]",
                      /* expected_weight= */ 36);

        size = 0;
        /* Verify same-hash entries are properly combined. */
        tpm2_tpms_pcr_selection_from_mask(0x000001, sha1  , &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x000001, sha256, &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x000010, sha1  , &s[size++]);
        tpm2_tpms_pcr_selection_from_mask(0x000010, sha256, &s[size++]);
        _test_tpml_sw(s,
                      size,
                      /* expected_count= */ 2,
                      "[sha1(0+4),sha256(0+4)]",
                      /* expected_weight= */ 4);
}

/* Test tpml add/sub by changing the tpms individually */
static void _test_tpml_addsub_tpms(
                TPML_PCR_SELECTION *start,
                TPMS_PCR_SELECTION add[],
                size_t add_count,
                TPMS_PCR_SELECTION expected1[],
                size_t expected1_count,
                TPMS_PCR_SELECTION sub[],
                size_t sub_count,
                TPMS_PCR_SELECTION expected2[],
                size_t expected2_count) {

        TPML_PCR_SELECTION l = *start;

        _tpml_pcr_selection_add_tpms(add, add_count, &l);
        verify_tpml_pcr_selection(&l, expected1, expected1_count);

        _tpml_pcr_selection_sub_tpms(sub, sub_count, &l);
        verify_tpml_pcr_selection(&l, expected2, expected2_count);
}

/* Test tpml add/sub by creating new tpmls */
static void _test_tpml_addsub_tpml(
                TPML_PCR_SELECTION *start,
                TPMS_PCR_SELECTION add[],
                size_t add_count,
                TPMS_PCR_SELECTION expected1[],
                size_t expected1_count,
                TPMS_PCR_SELECTION sub[],
                size_t sub_count,
                TPMS_PCR_SELECTION expected2[],
                size_t expected2_count) {

        TPML_PCR_SELECTION l = {};
        tpm2_tpml_pcr_selection_add(&l, start);
        assert_tpml_pcr_selection_eq(&l, start);

        TPML_PCR_SELECTION addl = {};
        _tpml_pcr_selection_add_tpms(add, add_count, &addl);
        tpm2_tpml_pcr_selection_add(&l, &addl);

        TPML_PCR_SELECTION e1 = {};
        _tpml_pcr_selection_add_tpms(expected1, expected1_count, &e1);
        assert_tpml_pcr_selection_eq(&l, &e1);

        TPML_PCR_SELECTION subl = {};
        _tpml_pcr_selection_add_tpms(sub, sub_count, &subl);
        tpm2_tpml_pcr_selection_sub(&l, &subl);

        TPML_PCR_SELECTION e2 = {};
        _tpml_pcr_selection_add_tpms(expected2, expected2_count, &e2);
        assert_tpml_pcr_selection_eq(&l, &e2);
}

#define _test_tpml_addsub(...)                          \
        ({                                              \
                _test_tpml_addsub_tpms(__VA_ARGS__);    \
                _test_tpml_addsub_tpml(__VA_ARGS__);    \
        })

TEST(tpml_pcr_selection_add_sub) {
        size_t add_count = 0xaa, expected1_count = 0xaa, sub_count = 0xaa, expected2_count = 0xaa;
        TPMI_ALG_HASH sha1 = TPM2_ALG_SHA1,
                sha256 = TPM2_ALG_SHA256,
                sha384 = TPM2_ALG_SHA384,
                sha512 = TPM2_ALG_SHA512;
        TPML_PCR_SELECTION l = POISON_TPML;
        TPMS_PCR_SELECTION add[4] = { POISON_TPMS, POISON_TPMS, POISON_TPMS, POISON_TPMS, },
                sub[4] = { POISON_TPMS, POISON_TPMS, POISON_TPMS, POISON_TPMS, },
                expected1[4] = { POISON_TPMS, POISON_TPMS, POISON_TPMS, POISON_TPMS, },
                expected2[4] = { POISON_TPMS, POISON_TPMS, POISON_TPMS, POISON_TPMS, };

        l = (TPML_PCR_SELECTION){};
        add_count = 0;
        expected1_count = 0;
        sub_count = 0;
        expected2_count = 0;
        tpm2_tpms_pcr_selection_from_mask(0x010101, sha256, &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x101010, sha256, &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x0000ff, sha512, &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x111111, sha256, &expected1[expected1_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x0000ff, sha512, &expected1[expected1_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x000001, sha256, &sub[sub_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xff0000, sha512, &sub[sub_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x111110, sha256, &expected2[expected2_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x0000ff, sha512, &expected2[expected2_count++]);
        _test_tpml_addsub(&l,
                          add, add_count,
                          expected1, expected1_count,
                          sub, sub_count,
                          expected2, expected2_count);

        l = (TPML_PCR_SELECTION){
                .count = 1,
                .pcrSelections[0].hash = sha1,
                .pcrSelections[0].sizeofSelect = 3,
                .pcrSelections[0].pcrSelect[0] = 0xf0,
        };
        add_count = 0;
        expected1_count = 0;
        sub_count = 0;
        expected2_count = 0;
        tpm2_tpms_pcr_selection_from_mask(0xff0000, sha256, &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xffff00, sha384, &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x0000ff, sha512, &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xf00000, sha1  , &add[add_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xf000f0, sha1  , &expected1[expected1_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xff0000, sha256, &expected1[expected1_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xffff00, sha384, &expected1[expected1_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x0000ff, sha512, &expected1[expected1_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x00ffff, sha256, &sub[sub_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xf000f0, sha1  , &expected2[expected2_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xff0000, sha256, &expected2[expected2_count++]);
        tpm2_tpms_pcr_selection_from_mask(0xffff00, sha384, &expected2[expected2_count++]);
        tpm2_tpms_pcr_selection_from_mask(0x0000ff, sha512, &expected2[expected2_count++]);
        _test_tpml_addsub(&l,
                          add, add_count,
                          expected1, expected1_count,
                          sub, sub_count,
                          expected2, expected2_count);
}

static bool digest_check(const TPM2B_DIGEST *digest, const char *expect) {
        _cleanup_free_ char *h = NULL;

        ASSERT_NOT_NULL(digest);
        ASSERT_NOT_NULL(expect);

        h = ASSERT_NOT_NULL(hexmem(digest->buffer, digest->size));

        return strcaseeq(expect, h);
}

static void digest_init(TPM2B_DIGEST *digest, const char *hash) {
        ASSERT_LE(strlen(hash), sizeof(digest->buffer) * 2);

        DEFINE_HEX_PTR(h, hash);

        /* Make sure the length matches a known hash algorithm */
        ASSERT_TRUE(IN_SET(h_len, TPM2_SHA1_DIGEST_SIZE, TPM2_SHA256_DIGEST_SIZE, TPM2_SHA384_DIGEST_SIZE, TPM2_SHA512_DIGEST_SIZE));

        *digest = TPM2B_DIGEST_MAKE(h, h_len);

        ASSERT_TRUE(digest_check(digest, hash));
}

static void check_digests(
                const TPM2B_DIGEST *digests,
                size_t n_digests,
                const TPM2B_DIGEST *expect,
                size_t n_expect) {

        ASSERT_EQ(n_digests, n_expect);

        for (size_t i = 0; i < n_expect; i++)
                ASSERT_MEMEQ_NN(digests[i].buffer, digests[i].size, expect[i].buffer, expect[i].size);
}

TEST(pcr_values_to_digests_for_selection) {
        TPM2B_DIGEST s256[3], s1[2], empty = {};

        digest_init(&s256[0], "2124793cbbe60c3a8637d3b84a5d054e87c351e1469a285acc04755e8b204dec");
        digest_init(&s256[1], "bf7592f18adcfdc549fc0b94939f5069a24697f9cff4a0dca29014767b97559d");
        digest_init(&s256[2], "4b00cff9dee3a364979b2dc241b34568a8ad49fcf2713df259e47dff8875feed");
        digest_init(&s1[0], "f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8");
        digest_init(&s1[1], "3d458cfe55cc03ea1f443f1562beec8df51c75e1");

        _cleanup_free_ TPM2B_DIGEST *values = NULL;
        size_t n_values;
        TPML_PCR_SELECTION sel;

        /* The supplied PCR values may be in any order; the result is ordered by the selection, ie. by
         * ascending PCR index within each bank. */
        tpm2_tpml_pcr_selection_from_mask(0x000092, TPM2_ALG_SHA256, &sel); /* PCR 1+4+7 */
        const Tpm2PCRValue v1[] = {
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA256, s256[2]),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, s256[0]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, s256[1]),
        };
        const TPM2B_DIGEST e1[] = { s256[0], s256[1], s256[2], };
        ASSERT_OK_ZERO(tpm2_pcr_values_to_digests_for_selection(&sel, v1, ELEMENTSOF(v1), &values, &n_values));
        check_digests(values, n_values, e1, ELEMENTSOF(e1));
        values = mfree(values);

        /* Banks are digested in the order they appear in the selection, which need not be ascending by
         * algorithm id - note sha256 (0x000b) is selected before sha1 (0x0004) here. */
        tpm2_tpml_pcr_selection_from_mask(0x000012, TPM2_ALG_SHA256, &sel); /* PCR 1+4 */
        tpm2_tpml_pcr_selection_add_mask(&sel, TPM2_ALG_SHA1, 0x000180);    /* PCR 7+8 */
        const Tpm2PCRValue v2[] = {
                TPM2_PCR_VALUE_MAKE(8, TPM2_ALG_SHA1,   s1[1]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, s256[1]),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA1,   s1[0]),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, s256[0]),
        };
        const TPM2B_DIGEST e2[] = { s256[0], s256[1], s1[0], s1[1], };
        ASSERT_OK_ZERO(tpm2_pcr_values_to_digests_for_selection(&sel, v2, ELEMENTSOF(v2), &values, &n_values));
        check_digests(values, n_values, e2, ELEMENTSOF(e2));
        values = mfree(values);

        /* Values for PCRs that aren't selected are ignored. */
        const Tpm2PCRValue v3[] = {
                TPM2_PCR_VALUE_MAKE(8, TPM2_ALG_SHA1,   s1[1]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, s256[1]),
                TPM2_PCR_VALUE_MAKE(9, TPM2_ALG_SHA256, s256[2]), /* not selected */
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA1,   s1[0]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA1,   s1[1]),   /* selected in the other bank only */
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, s256[0]),
        };
        ASSERT_OK_ZERO(tpm2_pcr_values_to_digests_for_selection(&sel, v3, ELEMENTSOF(v3), &values, &n_values));
        check_digests(values, n_values, e2, ELEMENTSOF(e2));
        values = mfree(values);

        /* Every selected PCR must have a value though. */
        const Tpm2PCRValue v4[] = {
                TPM2_PCR_VALUE_MAKE(8, TPM2_ALG_SHA1,   s1[1]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, s256[1]),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, s256[0]),
        };
        ASSERT_ERROR(tpm2_pcr_values_to_digests_for_selection(&sel, v4, ELEMENTSOF(v4), &values, &n_values), ENOENT);
        ASSERT_NULL(values);
        ASSERT_ERROR(tpm2_pcr_values_to_digests_for_selection(&sel, /* pcr_values= */ NULL, /* n_pcr_values= */ 0, &values, &n_values), ENOENT);
        ASSERT_NULL(values);

        /* A value whose size doesn't match its bank, or which has no value at all, is rejected. */
        const Tpm2PCRValue v5[] = {
                TPM2_PCR_VALUE_MAKE(8, TPM2_ALG_SHA1,   s1[1]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, s1[0]),   /* sha1-sized value in the sha256 bank */
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA1,   s1[0]),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, s256[0]),
        };
        ASSERT_ERROR(tpm2_pcr_values_to_digests_for_selection(&sel, v5, ELEMENTSOF(v5), &values, &n_values), EINVAL);
        ASSERT_NULL(values);

        const Tpm2PCRValue v6[] = {
                TPM2_PCR_VALUE_MAKE(8, TPM2_ALG_SHA1,   s1[1]),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, s256[1]),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA1,   s1[0]),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, empty),
        };
        ASSERT_ERROR(tpm2_pcr_values_to_digests_for_selection(&sel, v6, ELEMENTSOF(v6), &values, &n_values), EINVAL);
        ASSERT_NULL(values);

        /* An empty selection selects nothing. */
        tpm2_tpml_pcr_selection_from_mask(0x000000, TPM2_ALG_SHA256, &sel);
        ASSERT_OK_ZERO(tpm2_pcr_values_to_digests_for_selection(&sel, v1, ELEMENTSOF(v1), &values, &n_values));
        ASSERT_EQ(n_values, (size_t) 0);
        ASSERT_NULL(values);
}

TEST(digest_many) {
        TPM2B_DIGEST d, d0, d1, d2, d3, d4;

        digest_init(&d0, "0000000000000000000000000000000000000000000000000000000000000000");
        digest_init(&d1, "17b7703d9d00776310ba032e88c1a8c2a9c630ebdd799db622f6631530789175");
        digest_init(&d2, "12998c017066eb0d2a70b94e6ed3192985855ce390f321bbdb832022888bd251");
        digest_init(&d3, "c3a65887fedd3fb4f5d0047e906dff830bcbd1293160909eb4b05f485e7387ad");
        digest_init(&d4, "6491fb4bc08fc0b2ef47fc63db57e249917885e69d8c0d99667df83a59107a33");

        /* tpm2_digest_init, tpm2_digest_rehash */
        d = (TPM2B_DIGEST){ .size = 1, .buffer = { 2, }, };
        ASSERT_OK_ZERO(tpm2_digest_init(TPM2_ALG_SHA256, &d));
        ASSERT_TRUE(digest_check(&d, "0000000000000000000000000000000000000000000000000000000000000000"));
        ASSERT_OK_ZERO(tpm2_digest_rehash(TPM2_ALG_SHA256, &d));
        ASSERT_TRUE(digest_check(&d, "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"));

        d = d1;
        ASSERT_OK_ZERO(tpm2_digest_rehash(TPM2_ALG_SHA256, &d));
        ASSERT_TRUE(digest_check(&d, "ab55014b5ace12ba70c3acc887db571585a83539aad3633d252a710f268f405c"));
        ASSERT_OK_ZERO(tpm2_digest_init(TPM2_ALG_SHA256, &d));
        ASSERT_TRUE(digest_check(&d, "0000000000000000000000000000000000000000000000000000000000000000"));

        /* tpm2_digest_many_digests */
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, &d2, 1, /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "56571a1be3fbeab18d215f549095915a004b5788ca0d535be668559129a76f25"));
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, &d2, 1, /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "99dedaee8f4d8d10a8be184399fde8740d5e17ff783ee5c288a4486e4ce3a1fe"));

        const TPM2B_DIGEST da1[] = { d2, d3, };
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, da1, ELEMENTSOF(da1), /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "525aa13ef9a61827778ec3acf16fbb23b65ae8770b8fb2684d3a33f9457dd6d8"));
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, da1, ELEMENTSOF(da1), /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "399ca2aa98963d1bd81a2b58a7e5cda24bba1be88fb4da9aa73d97706846566b"));

        const TPM2B_DIGEST da2[] = { d3, d2, d0 };
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, da2, ELEMENTSOF(da2), /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "b26fd22db74d4cd896bff01c61aa498a575e4a553a7fb5a322a5fee36954313e"));
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, da2, ELEMENTSOF(da2), /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "091e79a5b09d4048df49a680f966f3ff67910afe185c3baf9704c9ca45bcf259"));

        const TPM2B_DIGEST da3[] = { d4, d4, d4, d4, d3, d4, d4, d4, d4, };
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, da3, ELEMENTSOF(da3), /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "8eca947641b6002df79dfb571a7f78b7d0a61370a366f722386dfbe444d18830"));
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, da3, ELEMENTSOF(da3), /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "f9ba17bc0bbe8794e9bcbf112e4d59a11eb68fffbcd5516a746e4857829dff04"));

        /* tpm2_digest_many_digests should digest an empty buffer when supplied 0 digests. */
        ASSERT_OK_ZERO(tpm2_digest_many_digests(TPM2_ALG_SHA256, &d, /* data= */ NULL, /* n_data= */ 0, /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

        /* tpm2_digest_buffer */
        const uint8_t b1[] = { 1, 2, 3, 4, };
        ASSERT_OK_ZERO(tpm2_digest_buffer(TPM2_ALG_SHA256, &d, b1, ELEMENTSOF(b1), /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a"));
        ASSERT_OK_ZERO(tpm2_digest_buffer(TPM2_ALG_SHA256, &d, b1, ELEMENTSOF(b1), /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "ff3bd307b287e9b29bb572f6ccfd19deb0106d0c4c3c5cfe8a1d03a396092ed4"));

        const void *b2 = d2.buffer;
        ASSERT_OK_ZERO(tpm2_digest_buffer(TPM2_ALG_SHA256, &d, b2, d2.size, /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "56571a1be3fbeab18d215f549095915a004b5788ca0d535be668559129a76f25"));
        ASSERT_OK_ZERO(tpm2_digest_buffer(TPM2_ALG_SHA256, &d, b2, d2.size, /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "99dedaee8f4d8d10a8be184399fde8740d5e17ff783ee5c288a4486e4ce3a1fe"));

        /* tpm2_digest_many */
        const struct iovec iov1[] = {
                IOVEC_MAKE((void*) b1, ELEMENTSOF(b1)),
                IOVEC_MAKE(d2.buffer, d2.size),
                IOVEC_MAKE(d3.buffer, d3.size),
        };
        ASSERT_OK_ZERO(tpm2_digest_many(TPM2_ALG_SHA256, &d, iov1, ELEMENTSOF(iov1), /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "cd7bde4a047af976b6f1b282309976229be59f96a78aa186de32a1aee488ab09"));
        ASSERT_OK_ZERO(tpm2_digest_many(TPM2_ALG_SHA256, &d, iov1, ELEMENTSOF(iov1), /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "02ecb0628264235111e0053e271092981c8b15d59cd46617836bee3149a4ecb0"));

#if HAVE_OPENSSL
        /* Hash algorithms other than SHA256 */
        ASSERT_OK_ZERO(tpm2_digest_init(TPM2_ALG_SHA384, &d));
        ASSERT_TRUE(digest_check(&d, "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"));
        ASSERT_OK_ZERO(tpm2_digest_rehash(TPM2_ALG_SHA384, &d));
        ASSERT_TRUE(digest_check(&d, "8f0d145c0368ad6b70be22e41c400eea91b971d96ba220fec9fae25a58dffdaaf72dbe8f6783d55128c9df4efaf6f8a7"));

        ASSERT_OK_ZERO(tpm2_digest_buffer(TPM2_ALG_SHA384, &d, b1, ELEMENTSOF(b1), /* extend= */ false));
        ASSERT_TRUE(digest_check(&d, "5a667d62430a8c253ebae433333904dc6e1d41dcdc479704773159b905a3ad82d2bad7762d81a366cc46fbb2e2327f5c"));
        ASSERT_OK_ZERO(tpm2_digest_buffer(TPM2_ALG_SHA384, &d, b1, ELEMENTSOF(b1), /* extend= */ true));
        ASSERT_TRUE(digest_check(&d, "6ddf876fedf072ed945ada4babd57e26aefefa6b36b093bead91ab229ab63b874e8cf691a8c83af869643ab52688e929"));

        /* Extending requires the digest size to already match the algorithm */
        ASSERT_ERROR(tpm2_digest_buffer(TPM2_ALG_SHA256, &d, b1, ELEMENTSOF(b1), /* extend= */ true), EINVAL);
#endif

        ASSERT_ERROR(tpm2_digest_init(TPM2_ALG_NULL, &d), EOPNOTSUPP);
}

static void check_parse_pcr_argument(
                const char *arg,
                const Tpm2PCRValue *prev_values,
                size_t n_prev_values,
                const Tpm2PCRValue *expected_values,
                size_t n_expected_values) {

        _cleanup_free_ Tpm2PCRValue *values = NULL;
        size_t n_values = 0;

        if (n_prev_values > 0) {
                ASSERT_NOT_NULL(GREEDY_REALLOC_APPEND(values, n_values, prev_values, n_prev_values));
                ASSERT_OK_ZERO(tpm2_parse_pcr_argument_append(arg, &values, &n_values));
        } else
                ASSERT_OK_ZERO(tpm2_parse_pcr_argument(arg, &values, &n_values));

        ASSERT_EQ(n_values, n_expected_values);
        for (size_t i = 0; i < n_values; i++) {
                const Tpm2PCRValue *v = &values[i], *e = &expected_values[i];
                //tpm2_log_debug_pcr_value(e, "Expected value");
                //tpm2_log_debug_pcr_value(v, "Actual value");

                ASSERT_EQ(v->index, e->index);
                ASSERT_EQ(v->hash, e->hash);
                ASSERT_MEMEQ_NN(v->value.buffer, v->value.size, e->value.buffer, e->value.size);
        }

        size_t hash_count;
        ASSERT_OK_ZERO(tpm2_pcr_values_hash_count(expected_values, n_expected_values, &hash_count));
        if (hash_count == 1) {
                uint32_t mask = UINT32_MAX, expected_mask = 0;

                if (n_prev_values > 0)
                        ASSERT_OK_ZERO(tpm2_pcr_values_to_mask(prev_values, n_prev_values, prev_values[0].hash, &mask));

                ASSERT_OK_ZERO(tpm2_pcr_values_to_mask(expected_values, n_expected_values, expected_values[0].hash, &expected_mask));

                _cleanup_free_ Tpm2PCRValue *arg_pcr_values = NULL;
                size_t n_arg_pcr_values = 0;
                ASSERT_OK(tpm2_parse_pcr_argument(arg, &arg_pcr_values, &n_arg_pcr_values));
                uint32_t mask2 = UINT32_MAX;
                ASSERT_OK(tpm2_pcr_values_to_mask(arg_pcr_values, n_arg_pcr_values, /* hash= */ 0, &mask2));

                ASSERT_EQ(mask == UINT32_MAX ? mask2 : (mask|mask2), expected_mask);
        }

        size_t old_n_values = n_values;
        ASSERT_OK_ZERO(tpm2_parse_pcr_argument_append("", &values, &n_values));
        ASSERT_NOT_NULL(values);
        ASSERT_EQ(n_values, old_n_values);
}

static void check_parse_pcr_argument_to_mask(const char *arg, int mask) {
        uint32_t m = 0;
        int r = tpm2_parse_pcr_argument_to_mask(arg, &m);

        if (mask < 0)
                ASSERT_EQ(mask, r);
        else
                ASSERT_EQ((uint32_t) mask, m);
}

TEST(parse_pcr_argument) {
        _cleanup_free_ Tpm2PCRValue *t0p = NULL;
        size_t n_t0p;
        ASSERT_OK_ZERO(tpm2_parse_pcr_argument("", &t0p, &n_t0p));
        ASSERT_EQ(n_t0p, 0U);
        ASSERT_OK_ZERO(tpm2_parse_pcr_argument_append("", &t0p, &n_t0p));
        ASSERT_EQ(n_t0p, 0U);
        uint32_t m0 = 0xf;
        ASSERT_OK_ZERO(tpm2_parse_pcr_argument_to_mask("", &m0));
        ASSERT_EQ(m0, 0U);
        ASSERT_OK_ZERO(tpm2_parse_pcr_argument_to_mask("", &m0));
        ASSERT_EQ(m0, 0U);

        Tpm2PCRValue t1[] = {
                TPM2_PCR_VALUE_MAKE(0, 0, {}),
                TPM2_PCR_VALUE_MAKE(4, 0, {}),
                TPM2_PCR_VALUE_MAKE(7, 0, {}),
                TPM2_PCR_VALUE_MAKE(11, 0, {}),
        };
        check_parse_pcr_argument("0,4,7,11", /* prev_values= */ NULL, /* n_prev_values= */ 0, t1, ELEMENTSOF(t1));
        check_parse_pcr_argument("11,4,7,0", /* prev_values= */ NULL, /* n_prev_values= */ 0, t1, ELEMENTSOF(t1));
        check_parse_pcr_argument("7,4,0,11", /* prev_values= */ NULL, /* n_prev_values= */ 0, t1, ELEMENTSOF(t1));
        check_parse_pcr_argument("11,7,4,0", /* prev_values= */ NULL, /* n_prev_values= */ 0, t1, ELEMENTSOF(t1));
        check_parse_pcr_argument("0+4+7+11", /* prev_values= */ NULL, /* n_prev_values= */ 0, t1, ELEMENTSOF(t1));
        check_parse_pcr_argument("0,4+7,11", /* prev_values= */ NULL, /* n_prev_values= */ 0, t1, ELEMENTSOF(t1));

        Tpm2PCRValue t2[] = {
                TPM2_PCR_VALUE_MAKE(0, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(11, TPM2_ALG_SHA1, {}),
        };
        check_parse_pcr_argument("0:sha1,4,7,11", /* prev_values= */ NULL, /* n_prev_values= */ 0, t2, ELEMENTSOF(t2));
        check_parse_pcr_argument("11,4,7,0:sha1", /* prev_values= */ NULL, /* n_prev_values= */ 0, t2, ELEMENTSOF(t2));
        check_parse_pcr_argument("7,4:sha1,0,11", /* prev_values= */ NULL, /* n_prev_values= */ 0, t2, ELEMENTSOF(t2));
        check_parse_pcr_argument("0:sha1,4:sha1,7:sha1,11:sha1", /* prev_values= */ NULL, /* n_prev_values= */ 0, t2, ELEMENTSOF(t2));
        check_parse_pcr_argument("0:sha1+4:sha1,11:sha1+7:sha1", /* prev_values= */ NULL, /* n_prev_values= */ 0, t2, ELEMENTSOF(t2));

        Tpm2PCRValue t3[] = {
                TPM2_PCR_VALUE_MAKE(0, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(2, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(3, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(11, TPM2_ALG_SHA1, {}),
                TPM2_PCR_VALUE_MAKE(12, TPM2_ALG_SHA1, {}),
        };
        check_parse_pcr_argument("1,2,3,12", t2, ELEMENTSOF(t2), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("12,2,3,1", t2, ELEMENTSOF(t2), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("1,2,3,12:sha1", t1, ELEMENTSOF(t1), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("1,2,3,12:sha1", t2, ELEMENTSOF(t2), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("1:sha1,2,3,12", t1, ELEMENTSOF(t1), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("1:sha1,2,3,12", t2, ELEMENTSOF(t2), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("1:sha1,2:sha1,3:sha1,12:sha1", t1, ELEMENTSOF(t1), t3, ELEMENTSOF(t3));
        check_parse_pcr_argument("1:sha1,2:sha1,3:sha1,12:sha1", t2, ELEMENTSOF(t2), t3, ELEMENTSOF(t3));

        TPM2B_DIGEST d4;
        digest_init(&d4, "FCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2");
        Tpm2PCRValue t4[] = {
                TPM2_PCR_VALUE_MAKE(0, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, d4),
                TPM2_PCR_VALUE_MAKE(2, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(3, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(11, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(12, TPM2_ALG_SHA256, {}),
        };
        check_parse_pcr_argument("1:sha256=0xFCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2,2,3,12", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));
        check_parse_pcr_argument("12,2,3,1:sha256=FCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));
        check_parse_pcr_argument("12,2,3,1:sha256=0xFCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));
        check_parse_pcr_argument("1:sha256=0xFCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2,2,3,12:SHA256", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));
        check_parse_pcr_argument("1:sha256=0xFCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2,2,3,12", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));
        check_parse_pcr_argument("1:sha256=FCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2,2:sha256,3:sha256,12:sha256", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));
        check_parse_pcr_argument("1:sha256=0xFCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2,2:sha256,3:sha256,12:sha256", t1, ELEMENTSOF(t1), t4, ELEMENTSOF(t4));

        TPM2B_DIGEST d5;
        digest_init(&d5, "0F21EADB7F27377668E3C8069BE88D116491FBEE");
        Tpm2PCRValue t5[] = {
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA1, d5),
                TPM2_PCR_VALUE_MAKE(0, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(1, TPM2_ALG_SHA256, d4),
                TPM2_PCR_VALUE_MAKE(2, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(3, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(11, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(12, TPM2_ALG_SHA256, {}),
                TPM2_PCR_VALUE_MAKE(5, TPM2_ALG_SHA384, {}),
                TPM2_PCR_VALUE_MAKE(6, TPM2_ALG_SHA512, {}),
        };
        check_parse_pcr_argument(
                        "0,1:sha256=0xFCE7F1083082B16CFE2B085DD7858BB11A37C09B78E36C79E5A2FD529353C4E2,1:sha1=0F21EADB7F27377668E3C8069BE88D116491FBEE,2,3,4,7,11,12,5:sha384,6:sha512",
                        /* prev_values= */ NULL,
                        /* n_prev_values= */ 0,
                        t5,
                        ELEMENTSOF(t5));
        check_parse_pcr_argument("1:sha1=0F21EADB7F27377668E3C8069BE88D116491FBEE,6:sha512,5:sha384", t4, ELEMENTSOF(t4), t5, ELEMENTSOF(t5));

        Tpm2PCRValue *v = NULL;
        size_t n_v = 0;
        ASSERT_FAIL(tpm2_parse_pcr_argument("1,100", &v, &n_v));
        ASSERT_FAIL(tpm2_parse_pcr_argument("1,2=123456abc", &v, &n_v));
        ASSERT_FAIL(tpm2_parse_pcr_argument("1,2:invalid", &v, &n_v));
        ASSERT_FAIL(tpm2_parse_pcr_argument("1:sha1=invalid", &v, &n_v));
        ASSERT_NULL(v);
        ASSERT_EQ(n_v, 0U);

        check_parse_pcr_argument_to_mask("", 0x0);
        check_parse_pcr_argument_to_mask("0", 0x1);
        check_parse_pcr_argument_to_mask("1", 0x2);
        check_parse_pcr_argument_to_mask("0,1", 0x3);
        check_parse_pcr_argument_to_mask("0+1", 0x3);
        check_parse_pcr_argument_to_mask("0-1", -EINVAL);
        check_parse_pcr_argument_to_mask("foo", -EINVAL);
        check_parse_pcr_argument_to_mask("0,1,2", 0x7);
        check_parse_pcr_argument_to_mask("0+1+2", 0x7);
        check_parse_pcr_argument_to_mask("0+1,2", 0x7);
        check_parse_pcr_argument_to_mask("0,1+2", 0x7);
        check_parse_pcr_argument_to_mask("0,2", 0x5);
        check_parse_pcr_argument_to_mask("0+2", 0x5);
        check_parse_pcr_argument_to_mask("7+application-support", 0x800080);
        check_parse_pcr_argument_to_mask("8+boot-loader-code", 0x110);
        check_parse_pcr_argument_to_mask("7,shim-policy,4", 0x4090);
        check_parse_pcr_argument_to_mask("sysexts,shim-policy+kernel-boot", 0x6800);
        check_parse_pcr_argument_to_mask("sysexts,shim+kernel-boot", -EINVAL);
        check_parse_pcr_argument_to_mask("sysexts+17+23", 0x822000);
        check_parse_pcr_argument_to_mask("6+boot-loader-code,44", -EINVAL);
        check_parse_pcr_argument_to_mask("debug+24", -EINVAL);
        check_parse_pcr_argument_to_mask("5:sha1=f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8", -EINVAL);
        check_parse_pcr_argument_to_mask("0:sha256=f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8", -EINVAL);
        check_parse_pcr_argument_to_mask("5:sha1=f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8,3", -EINVAL);
        check_parse_pcr_argument_to_mask("3,0:sha256=f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8", -EINVAL);
}

static const TPMT_PUBLIC test_rsa_template = {
        .type = TPM2_ALG_RSA,
        .nameAlg = TPM2_ALG_SHA256,
        .objectAttributes = TPMA_OBJECT_RESTRICTED|TPMA_OBJECT_DECRYPT|TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_SENSITIVEDATAORIGIN|TPMA_OBJECT_USERWITHAUTH,
        .parameters.rsaDetail = {
                .symmetric = {
                        .algorithm = TPM2_ALG_AES,
                        .keyBits.aes = 128,
                        .mode.aes = TPM2_ALG_CFB,
                },
                .scheme.scheme = TPM2_ALG_NULL,
                .keyBits = 2048,
        },
};

static const TPMT_PUBLIC test_ecc_template = {
        .type = TPM2_ALG_ECC,
        .nameAlg = TPM2_ALG_SHA256,
        .objectAttributes = TPMA_OBJECT_RESTRICTED|TPMA_OBJECT_DECRYPT|TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_SENSITIVEDATAORIGIN|TPMA_OBJECT_USERWITHAUTH,
        .parameters.eccDetail = {
                .symmetric = {
                        .algorithm = TPM2_ALG_AES,
                        .keyBits.aes = 128,
                        .mode.aes = TPM2_ALG_CFB,
                },
                .scheme.scheme = TPM2_ALG_NULL,
                .curveID = TPM2_ECC_NIST_P256,
                .kdf.scheme = TPM2_ALG_NULL,
        },
};

static const TPMT_PUBLIC *test_templates[] = {
        &test_rsa_template,
        &test_ecc_template,
};

static void tpm2b_public_rsa_init(TPM2B_PUBLIC *public, const char *rsa_n) {
        TPMT_PUBLIC tpmt = test_rsa_template;

        DEFINE_HEX_PTR(key, rsa_n);
        tpmt.unique.rsa = TPM2B_PUBLIC_KEY_RSA_MAKE(key, key_len);

        public->size = sizeof(tpmt);
        public->publicArea = tpmt;
}

static void tpm2b_public_ecc_init(TPM2B_PUBLIC *public, TPMI_ECC_CURVE curve, const char *x, const char *y) {
        TPMT_PUBLIC tpmt = test_ecc_template;
        tpmt.parameters.eccDetail.curveID = curve;

        DEFINE_HEX_PTR(buf_x, x);
        tpmt.unique.ecc.x = TPM2B_ECC_PARAMETER_MAKE(buf_x, buf_x_len);

        DEFINE_HEX_PTR(buf_y, y);
        tpmt.unique.ecc.y = TPM2B_ECC_PARAMETER_MAKE(buf_y, buf_y_len);

        public->size = sizeof(tpmt);
        public->publicArea = tpmt;
}

#if HAVE_OPENSSL
TEST(tpm2b_public_to_openssl_pkey) {
        DEFINE_HEX_PTR(msg, "edc64c6523778961fe9ba03ab7d624b27ca1dd5b01e7734cc6c891d50db04269");
        TPM2B_PUBLIC public;

        /* RSA */
        tpm2b_public_rsa_init(&public, "d71cff5bba2173f0434a389171048e7da8cf8409b892c62946481cc383089bc754324620967fea3d00a02a717cdda4bfe1525ad957d294b88434e0a3933e86fb40f234e4935fd2ba27eb1d21da87efa466b74eb4ad18d26059904643441cf402ee933d138a2151f40459c49d87fef59e2cb822768b2d8689a9b58f82bf9a37e70693f2b2d40dfa388d365c1b1f029a14c4fc8dadb68978ef377d20ff2ca24e7078464c705eab42f531557c9c6dc0df66b506d0c26ef604f8110c64867099267453c71871e7ed22505a09daf102afc34355209ca7680eccc0ed368d148f402fa58cbb6c9d52351f535f09e4e24ad805e149f130edaa2f5e7efed3a4d2d03adb85");
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey_rsa = NULL;
        ASSERT_OK(tpm2_tpm2b_public_to_openssl_pkey(&public, &pkey_rsa));

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx_rsa = sym_EVP_PKEY_CTX_new(pkey_rsa, NULL);
        ASSERT_NOT_NULL(ctx_rsa);
        ASSERT_EQ(sym_EVP_PKEY_verify_init(ctx_rsa), 1);
        ASSERT_OK_POSITIVE(sym_EVP_PKEY_CTX_set_signature_md(ctx_rsa, sym_EVP_sha256()));

        DEFINE_HEX_PTR(sig_rsa, "9f70a9e68911be3ec464cae91126328307bf355872127e042d6c61e0a80982872c151033bcf727abfae5fc9500c923120011e7ef4aa5fc690a59a034697b6022c141b4b209e2df6f4b282288cd9181073fbe7158ce113c79d87623423c1f3996ff931e59cc91db74f8e8656215b1436fc93ddec0f1f8fa8510826e674b250f047e6cba94c95ff98072a286baca94646b577974a1e00d56c21944e38960d8ee90511a2f938e5cf1ac7b7cc7ff8e3ac001d321254d3e4f988b90e9f6f873c26ecd0a12a626b3474833cdbb9e9f793238f6c97ee5b75a1a89bb7a7858d34ecfa6d34ac58d95085e6c4fbbebd47a4364be2725c2c6b3fa15d916f3c0b62a66fe76ae");
        ASSERT_EQ(sym_EVP_PKEY_verify(ctx_rsa, sig_rsa, sig_rsa_len, (unsigned char*) msg, msg_len), 1);

        /* ECC */
        tpm2b_public_ecc_init(&public, TPM2_ECC_NIST_P256, "6fc0ecf3645c673ab7e86d1ec5b315afb950257c5f68ab23296160006711fac2", "8dd2ef7a2c9ecede91493ba98c8fb3f893aff325c6a1e0f752c657b2d6ca1413");
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey_ecc = NULL;
        ASSERT_OK(tpm2_tpm2b_public_to_openssl_pkey(&public, &pkey_ecc));

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx_ecc = sym_EVP_PKEY_CTX_new(pkey_ecc, NULL);
        ASSERT_NOT_NULL(ctx_ecc);
        ASSERT_EQ(sym_EVP_PKEY_verify_init(ctx_ecc), 1);

        DEFINE_HEX_PTR(sig_ecc, "304602210092447ac0b5b32e90923f79bb4aba864b9c546a9900cf193a83243d35d189a2110221009a8b4df1dfa85e225eff9c606694d4d205a7a3968c9552f50bc2790209a90001");
        ASSERT_EQ(sym_EVP_PKEY_verify(ctx_ecc, sig_ecc, sig_ecc_len, (unsigned char*) msg, msg_len), 1);
}

static void get_tpm2b_public_from_pem(const void *pem, size_t pem_size, TPM2B_PUBLIC *ret) {
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        TPM2B_PUBLIC p1 = {}, p2 = {};

        assert(pem);
        assert(ret);

        ASSERT_OK(openssl_pubkey_from_pem(pem, pem_size, &pkey));
        ASSERT_OK(tpm2_tpm2b_public_from_openssl_pkey(pkey, &p1));
        ASSERT_OK(tpm2_tpm2b_public_from_pem(pem, pem_size, &p2));
        ASSERT_MEMEQ_NN(&p1, sizeof(p1), &p2, sizeof(p2));

        *ret = p1;
}

static void check_tpm2b_public_fingerprint(const TPM2B_PUBLIC *public, const char *hexfp) {
        DEFINE_HEX_PTR(expected, hexfp);
        _cleanup_free_ void *fp = NULL;
        size_t fp_size;

        ASSERT_OK(tpm2_tpm2b_public_to_fingerprint(public, &fp, &fp_size));
        ASSERT_MEMEQ_NN(fp, fp_size, expected, expected_len);
}

static void check_tpm2b_public_name(const TPM2B_PUBLIC *public, const char *hexname) {
        DEFINE_HEX_PTR(expected, hexname);
        TPM2B_NAME name = {};

        ASSERT_OK(tpm2_calculate_pubkey_name(&public->publicArea, &name));
        ASSERT_MEMEQ_NN(name.name, name.size, expected, expected_len);
}

static void check_tpm2b_public_from_ecc_pem(const char *pem, TPMI_ECC_CURVE curve, const char *hexx, const char *hexy, const char *hexfp, const char *hexname) {
        TPM2B_PUBLIC public = {};
        TPMT_PUBLIC *p = &public.publicArea;

        DEFINE_HEX_PTR(key, pem);
        get_tpm2b_public_from_pem(key, key_len, &public);

        ASSERT_EQ(p->type, TPM2_ALG_ECC);
        ASSERT_EQ(p->parameters.eccDetail.curveID, curve);

        DEFINE_HEX_PTR(expected_x, hexx);
        ASSERT_MEMEQ_NN(p->unique.ecc.x.buffer, p->unique.ecc.x.size, expected_x, expected_x_len);

        DEFINE_HEX_PTR(expected_y, hexy);
        ASSERT_MEMEQ_NN(p->unique.ecc.y.buffer, p->unique.ecc.y.size, expected_y, expected_y_len);

        check_tpm2b_public_fingerprint(&public, hexfp);
        check_tpm2b_public_name(&public, hexname);
}

static void check_tpm2b_public_from_rsa_pem(const char *pem, const char *hexn, uint32_t exponent, const char *hexfp, const char *hexname) {
        TPM2B_PUBLIC public = {};
        TPMT_PUBLIC *p = &public.publicArea;

        DEFINE_HEX_PTR(key, pem);
        get_tpm2b_public_from_pem(key, key_len, &public);

        ASSERT_EQ(p->type, TPM2_ALG_RSA);

        DEFINE_HEX_PTR(expected_n, hexn);
        ASSERT_MEMEQ_NN(p->unique.rsa.buffer, p->unique.rsa.size, expected_n, expected_n_len);

        ASSERT_EQ(p->parameters.rsaDetail.keyBits, expected_n_len * 8);

        ASSERT_EQ(p->parameters.rsaDetail.exponent, exponent);

        check_tpm2b_public_fingerprint(&public, hexfp);
        check_tpm2b_public_name(&public, hexname);
}

TEST(tpm2b_public_from_openssl_pkey) {
        /* standard ECC key */
        check_tpm2b_public_from_ecc_pem("2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a30444151634451674145726a6e4575424c73496c3972687068777976584e50686a346a426e500a44586e794a304b395579724e6764365335413532542b6f5376746b436a365a726c34685847337741515558706f426c532b7448717452714c35513d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
                                        TPM2_ECC_NIST_P256,
                                        "ae39c4b812ec225f6b869870caf5cd3e18f88c19cf0d79f22742bd532acd81de",
                                        "92e40e764fea12bed9028fa66b9788571b7c004145e9a01952fad1eab51a8be5",
                                        "cd3373293b62a52b48c12100e80ea9bfd806266ce76893a5ec31cb128052d97c",
                                        "000b5c127e4dbaf8fb7bac641e8db25a84a48db876ca7ee3bd317ae1a4554ff72f17");

        /* ECC key whose x-coordinate has a most significant zero byte. The unpadded marshalling
         * this used to produce made unique.ecc.x 47 bytes instead of 48, which both TPM2_LoadExternal()
         * rejects and gives the object a different name. The name below is the one the padded
         * public area must hash to; it is derived from the TPM 2.0 spec (nameAlg || SHA256 of the
         * marshalled TPMT_PUBLIC), not from this implementation. */
        check_tpm2b_public_from_ecc_pem("2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d485977454159484b6f5a497a6a3043415159464b34454541434944596741454147625a626d4a32534231424a4879633178674f7a4a646e67586767566254700a5a76515070516b54564779387362777677734872635a4871307a5a76782f316c4336787a5a64615648433147303835786c636c4a7770435a57685571576866730a2f6a70337a436d6e446a49754a79505735435148494930652b575a47706263490a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
                                        TPM2_ECC_NIST_P384,
                                        "0066d96e6276481d41247c9cd7180ecc976781782055b4e966f40fa50913546cbcb1bc2fc2c1eb7191ead3366fc7fd65",
                                        "0bac7365d6951c2d46d3ce7195c949c290995a152a5a17ecfe3a77cc29a70e322e2723d6e42407208d1ef96646a5b708",
                                        "a9943d99a720879eb87b6a96bbcf3f6d7b0116aff3ba49081172796a295a496a",
                                        "000b0ddf2c9d545c6662b10d1f2d0a4a115eedab13f4e18da9f8c45d20d926b2c90c");

        /* standard RSA key */
        check_tpm2b_public_from_rsa_pem("2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b4341514541795639434950652f505852337a436f63787045300a6a575262546c3568585844436b472f584b79374b6d2f4439584942334b734f5a31436a5937375571372f674359363170697838697552756a73413464503165380a593445336c68556d374a332b6473766b626f4b64553243626d52494c2f6675627771694c4d587a41673342575278747234547545443533527a373634554650640a307a70304b68775231496230444c67772f344e67566f314146763378784b4d6478774d45683567676b73733038326332706c354a504e32587677426f744e6b4d0a5471526c745a4a35355244436170696e7153334577376675646c4e735851357746766c7432377a7637344b585165616d704c59433037584f6761304c676c536b0a79754774586b6a50542f735542544a705374615769674d5a6f714b7479563463515a58436b4a52684459614c47587673504233687a766d5671636e6b47654e540a65774944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
                                        "c95f4220f7bf3d7477cc2a1cc691348d645b4e5e615d70c2906fd72b2eca9bf0fd5c80772ac399d428d8efb52aeff80263ad698b1f22b91ba3b00e1d3f57bc638137961526ec9dfe76cbe46e829d53609b99120bfdfb9bc2a88b317cc0837056471b6be13b840f9dd1cfbeb85053ddd33a742a1c11d486f40cb830ff8360568d4016fdf1c4a31dc7030487982092cb34f36736a65e493cdd97bf0068b4d90c4ea465b59279e510c26a98a7a92dc4c3b7ee76536c5d0e7016f96ddbbcefef829741e6a6a4b602d3b5ce81ad0b8254a4cae1ad5e48cf4ffb140532694ad6968a0319a2a2adc95e1c4195c29094610d868b197bec3c1de1cef995a9c9e419e3537b",
                                        0x10001,
                                        "d9186d13a7fd5b3644cee05448f49ad3574e82a2942ff93cf89598d36cca78a9",
                                        "000be1bd75c7976e7a30e9e82223b81a9eff0d42c30618e588db592ed5da94455e81");

        /* RSA key with non-default (i.e. not 0x10001) exponent */
        check_tpm2b_public_from_rsa_pem("2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b434151454179566c7551664b75565171596a5a71436a657a760a364e4a6f58654c736f702f72765375666330773769544d4f73566741557462515452505451725874397065537a4370524467634378656b6a544144577279304b0a6d59786a7a3634776c6a7030463959383068636a6b6b4b3759414d333054664c4648656c2b377574427370777142467a6e2b385a6659567353434b397354706f0a316c61376e5347514e7451576f36444a366c525a336a676d6d584f61544654416145304a432b7046584273564471736d46326438362f314e51714a755a5154520a575852636954704e58357649792f37766b6c5a6a685569526c78764e594f4e3070636476534a37364e74496e447a3048506f775a38705a454f4d2f4a454f59780a617a4c4a6a644936446b355279593578325a7949375074566a3057537242524f4d696f2b674c6556457a43343456336438315a38445138564e334c69625130330a70514944415141460a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
                                        "c9596e41f2ae550a988d9a828decefe8d2685de2eca29febbd2b9f734c3b89330eb1580052d6d04d13d342b5edf69792cc2a510e0702c5e9234c00d6af2d0a998c63cfae30963a7417d63cd217239242bb600337d137cb1477a5fbbbad06ca70a811739fef197d856c4822bdb13a68d656bb9d219036d416a3a0c9ea5459de382699739a4c54c0684d090bea455c1b150eab2617677cebfd4d42a26e6504d159745c893a4d5f9bc8cbfeef925663854891971bcd60e374a5c76f489efa36d2270f3d073e8c19f2964438cfc910e6316b32c98dd23a0e4e51c98e71d99c88ecfb558f4592ac144e322a3e80b7951330b8e15dddf3567c0d0f153772e26d0d37a5",
                                        0x10005,
                                        "c8ca80a687d5972e1d961aaa2cfde2ff2e7a20d85e3ea0382804e70e013d65af",
                                        "000beb8974d36d8cf58fdc87460dda00319e10c94c1b9f222ac9ce29d1c4776246cc");
}
#endif

static void check_name(const TPM2B_NAME *name, const char *expect) {
        ASSERT_EQ(name->size, SHA256_DIGEST_SIZE + 2);

        DEFINE_HEX_PTR(e, expect);
        ASSERT_MEMEQ_NN(name->name, name->size, e, e_len);
}

TEST(calculate_pubkey_name) {
        TPM2B_PUBLIC public;
        TPM2B_NAME name;

        /* RSA */
        tpm2b_public_rsa_init(&public, "9ec7341c52093ac40a1965a5df10432513c539adcf905e30577ab6ebc88ffe53cd08cef12ed9bec6125432f4fada3629b8b96d31b8f507aa35029188fe396da823fcb236027f7fbb01b0da3d87be7f999390449ced604bdf7e26c48657cc0671000f1147da195c3861c96642e54427cb7a11572e07567ec3fd6316978abc4bd92b27bb0a0e4958e599804eeb41d682b3b7fc1f960209f80a4fb8a1b64abfd96bf5d554e73cdd6ad1c8becb4fcf5e8f0c3e621d210e5e2f308f6520ad9a966779231b99f06c5989e5a23a9415c8808ab89ce81117632e2f8461cd4428bded40979236aeadafe8de3f51660a45e1dbc87694e6a36360201cca3ff9e7263e712727");
        ASSERT_OK(tpm2_calculate_pubkey_name(&public.publicArea, &name));
        check_name(&name, "000be78f74a470dd92e979ca067cdb2293a35f075e8560b436bd2ccea5da21486a07");

        /* ECC */
        tpm2b_public_ecc_init(&public, TPM2_ECC_NIST_P256, "238e02ee4fd5598add6b502429f1815418515e4b0d6551c8e816b38cb15451d1", "70c2d491769775ec43ccd5a571c429233e9d30cf0f486c2e01acd6cb32ba93b6");
        ASSERT_OK(tpm2_calculate_pubkey_name(&public.publicArea, &name));
        check_name(&name, "000b302787187ba19c82011c987bd2dcdbb652b3a543ccc5cb0b49c33d4caae604a6");
}

TEST(calculate_policy_auth_value) {
        TPM2B_DIGEST d;

        digest_init(&d, "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT_OK_ZERO(tpm2_calculate_policy_auth_value(&d));
        ASSERT_TRUE(digest_check(&d, "8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e"));
        ASSERT_OK_ZERO(tpm2_calculate_policy_auth_value(&d));
        ASSERT_TRUE(digest_check(&d, "759ebd5ed65100e0b4aa2d04b4b789c2672d92ecc9cdda4b5fa16a303132e008"));
}

static int prediction_from_json(const char *json, Tpm2PCRPrediction *ret) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

        ASSERT_OK(sd_json_parse(json, /* flags= */ 0, &v, /* reterr_line= */ NULL, /* reterr_column= */ NULL));

        return tpm2_pcr_prediction_from_json(ret, TPM2_ALG_SHA256, v);
}

TEST(tpm2_pcr_prediction_from_json) {
        _cleanup_(tpm2_pcr_prediction_done) Tpm2PCRPrediction p = {};

        /* Two values for PCR 7, one for PCR 11, plus an unknown field that is ignored */
        ASSERT_OK(prediction_from_json(
                        "[{\"pcr\":7,\"values\":[\"0101\",\"0202\"]},"
                        "{\"pcr\":11,\"values\":[\"0303\"],\"comment\":\"x\"}]",
                        &p));
        ASSERT_EQ(p.pcrs, (UINT32_C(1) << 7) | (UINT32_C(1) << 11));
        ASSERT_EQ(ordered_set_size(p.results[7]), 2U);
        ASSERT_EQ(ordered_set_size(p.results[11]), 1U);
}

TEST(tpm2_pcr_prediction_from_json_invalid) {
        static const char *const invalid[] = {
                "{}",                                     /* not an array */
                "[{\"values\":[\"0101\"]}]",                /* no PCR index */
                "[{\"pcr\":7}]",                          /* no values */
                "[{\"pcr\":24,\"values\":[\"0101\"]}]",     /* PCR index out of range */
                "[{\"pcr\":\"7\",\"values\":[\"0101\"]}]",  /* PCR index not a number */
                "[{\"pcr\":7,\"values\":\"0101\"}]",        /* values not an array */
        };

        FOREACH_ELEMENT(j, invalid) {
                _cleanup_(tpm2_pcr_prediction_done) Tpm2PCRPrediction p = {};

                ASSERT_ERROR(prediction_from_json(*j, &p), EBADMSG);
        }
}

TEST(tpm2_find_device_auto_env) {
        _cleanup_free_ char *device = NULL;

        if (dlopen_tpm2(LOG_DEBUG) < 0)
                return (void) log_tests_skipped("libtss2 not available");

        /* A TCTI specification is returned unchanged */
        ASSERT_OK_ERRNO(setenv("SYSTEMD_TPM2_DEVICE", "swtpm:path=/x", /* overwrite= */ true));
        ASSERT_OK(tpm2_find_device_auto(&device));
        ASSERT_STREQ(device, "swtpm:path=/x");
        device = mfree(device);

        /* An existing device node is returned unchanged */
        ASSERT_OK_ERRNO(setenv("SYSTEMD_TPM2_DEVICE", "/dev/null", /* overwrite= */ true));
        ASSERT_OK(tpm2_find_device_auto(&device));
        ASSERT_STREQ(device, "/dev/null");
        device = mfree(device);

        /* An empty value returns no device, so that tpm2-tss picks one */
        ASSERT_OK_ERRNO(setenv("SYSTEMD_TPM2_DEVICE", "", /* overwrite= */ true));
        ASSERT_OK(tpm2_find_device_auto(&device));
        ASSERT_NULL(device);

        /* A device node that did not show up yet is reported like a missing TPM2 */
        ASSERT_OK_ERRNO(setenv("SYSTEMD_TPM2_DEVICE", "/dev/tpmrm-test-missing", /* overwrite= */ true));
        ASSERT_ERROR(tpm2_find_device_auto(&device), ENODEV);
        ASSERT_OK_ERRNO(setenv("SYSTEMD_TPM2_DEVICE", "device:/dev/tpmrm-test-missing", /* overwrite= */ true));
        ASSERT_ERROR(tpm2_find_device_auto(&device), ENODEV);

        ASSERT_OK_ERRNO(unsetenv("SYSTEMD_TPM2_DEVICE"));
}

TEST(tpm2_fido2_salt_and_public_key_tag) {
        _cleanup_(iovec_done) struct iovec salt = {}, tag = {}, tag2 = {};
        _cleanup_free_ char *h = NULL;
        uint8_t secret_data[32], pk_data[64], other_data[32];

        for (size_t i = 0; i < sizeof(secret_data); i++)
                secret_data[i] = i;
        memset(pk_data, 0x04, sizeof(pk_data));
        memset(other_data, 0xff, sizeof(other_data));

        struct iovec secret = IOVEC_MAKE(secret_data, sizeof(secret_data));
        struct iovec pk = IOVEC_MAKE(pk_data, sizeof(pk_data));
        struct iovec other = IOVEC_MAKE(other_data, sizeof(other_data));

        /* The salt and the tag define the on-disk format of TPM2+FIDO2 enrollments, pin them:
         * salt = HMAC-SHA256(S, label NUL), tag = HMAC-SHA256(S, label NUL alg NUL pk) */
        ASSERT_OK(tpm2_fido2_derive_salt(&secret, &salt));
        ASSERT_NOT_NULL(h = hexmem(salt.iov_base, salt.iov_len));
        ASSERT_STREQ(h, "4998a6fed20e432704e300b1ed93df2b45da95a6e7503d38b3ccd2f9218e430d");
        h = mfree(h);

        ASSERT_OK(tpm2_fido2_calculate_public_key_tag(&secret, "es256", &pk, &tag));
        ASSERT_NOT_NULL(h = hexmem(tag.iov_base, tag.iov_len));
        ASSERT_STREQ(h, "d82484ed4d2abb567b0098448684f22bbd51d8ec60e4d42497e85ca5f6befc0e");

        ASSERT_OK(tpm2_fido2_verify_public_key_tag(&secret, "es256", &pk, &tag));

        /* A different public key, algorithm or sealed secret must not verify. */
        ASSERT_ERROR(tpm2_fido2_verify_public_key_tag(&secret, "es256", &other, &tag), EBADMSG);
        ASSERT_ERROR(tpm2_fido2_verify_public_key_tag(&secret, "eddsa", &pk, &tag), EBADMSG);
        ASSERT_ERROR(tpm2_fido2_verify_public_key_tag(&other, "es256", &pk, &tag), EBADMSG);
        ASSERT_ERROR(tpm2_fido2_verify_public_key_tag(&secret, "es256", &pk, /* tag= */ NULL), EBADMSG);
        ASSERT_ERROR(tpm2_fido2_verify_public_key_tag(&secret, /* public_key_algorithm= */ NULL, &pk, &tag), EBADMSG);
        /* An empty secret can come from a crafted LUKS2 header, and must not be trusted */
        ASSERT_ERROR(tpm2_fido2_verify_public_key_tag(&(struct iovec) {}, "es256", &pk, &tag), EBADMSG);

        /* The tag is not the salt, i.e. the labels separate the two. */
        ASSERT_FALSE(iovec_equal(&salt, &tag));

        /* Changing any part of the secret (e.g. a single shard) changes the tag. */
        secret_data[31] ^= 1;
        ASSERT_OK(tpm2_fido2_calculate_public_key_tag(&secret, "es256", &pk, &tag2));
        ASSERT_FALSE(iovec_equal(&tag, &tag2));
}

TEST(make_parse_luks2_json_fido2) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_(iovec_done) struct iovec parsed_cid = {}, parsed_pk = {}, parsed_tag = {};
        _cleanup_free_ char *parsed_rp = NULL, *parsed_alg = NULL;
        Fido2EnrollFlags parsed_fido2_flags;
        TPM2Flags parsed_flags;

        DEFINE_HEX_PTR(cid_data, "0123456789abcdef0123456789abcdef");
        DEFINE_HEX_PTR(pk_data, "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
        DEFINE_HEX_PTR(tag_data, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        DEFINE_HEX_PTR(blob_data, "00112233445566778899aabbccddeeff");
        DEFINE_HEX_PTR(policy_hash_data, "17b7703d9d00776310ba032e88c1a8c2a9c630ebdd799db622f6631530789175");

        struct iovec cid = IOVEC_MAKE(cid_data, cid_data_len);
        struct iovec pk = IOVEC_MAKE(pk_data, pk_data_len);
        struct iovec tag = IOVEC_MAKE(tag_data, tag_data_len);
        struct iovec blob = IOVEC_MAKE(blob_data, blob_data_len);
        struct iovec policy_hash = IOVEC_MAKE(policy_hash_data, policy_hash_data_len);

        /* The FIDO2 fields of the LUKS2 token have to survive a make/parse round trip unharmed, as they are
         * the only place the credential to unlock with is recorded. */
        ASSERT_OK(tpm2_make_luks2_json(
                                  /* keyslot= */ 3,
                                  /* hash_pcr_mask= */ UINT32_C(1) << 7,
                                  /* pcr_bank= */ TPM2_ALG_SHA256,
                                  /* pubkey= */ NULL,
                                  /* pubkey_policy_ref= */ NULL,
                                  /* pubkey_pcr_mask= */ 0,
                                  /* primary_alg= */ TPM2_ALG_ECC,
                                  &blob, /* n_blobs= */ 1,
                                  &policy_hash, /* n_policy_hash= */ 1,
                                  /* salt= */ NULL,
                                  /* srk= */ NULL,
                                  /* pcrlock_nv= */ NULL,
                                  TPM2_FLAGS_USE_FIDO2,
                                  /* argon2id_params= */ NULL,
                                  &cid,
                                  &pk,
                                  "eddsa",
                                  &tag,
                                  FIDO2ENROLL_PIN|FIDO2ENROLL_UP,
                                  &v));

        /* The salt is derived from the sealed secret, it must never be stored. */
        ASSERT_NULL(sd_json_variant_by_key(v, "fido2-salt"));

        ASSERT_OK(tpm2_parse_luks2_json(
                                  v,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  &parsed_flags,
                                  /* ret_argon2id_params= */ NULL,
                                  &parsed_cid,
                                  &parsed_rp,
                                  &parsed_pk,
                                  &parsed_alg,
                                  &parsed_tag,
                                  &parsed_fido2_flags));

        ASSERT_TRUE(FLAGS_SET(parsed_flags, TPM2_FLAGS_USE_FIDO2));
        ASSERT_TRUE(iovec_equal(&parsed_cid, &cid));
        ASSERT_TRUE(iovec_equal(&parsed_pk, &pk));
        ASSERT_STREQ(parsed_alg, "eddsa");
        ASSERT_TRUE(iovec_equal(&parsed_tag, &tag));
        /* The writer hardcodes the relying party, the reader has to report it back verbatim. */
        ASSERT_STREQ(parsed_rp, "io.systemd.cryptsetup");
        ASSERT_EQ(parsed_fido2_flags, (Fido2EnrollFlags) (FIDO2ENROLL_PIN|FIDO2ENROLL_UP));

        /* A TPM2+FIDO2 token without the public key tag is incomplete, and must be skipped. */
        ASSERT_OK(sd_json_variant_filter(&v, STRV_MAKE("fido2_pubkey_tag")));
        ASSERT_ERROR(tpm2_parse_luks2_json(
                                  v,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  /* ret_flags= */ NULL,
                                  /* ret_argon2id_params= */ NULL,
                                  /* ret_fido2_cid= */ NULL,
                                  /* ret_fido2_rp_id= */ NULL,
                                  /* ret_fido2_public_key= */ NULL,
                                  /* ret_fido2_public_key_algorithm= */ NULL,
                                  /* ret_fido2_public_key_tag= */ NULL,
                                  /* ret_fido2_flags= */ NULL), EUCLEAN);

        /* Without the flag none of the FIDO2 fields are written out at all. */
        v = sd_json_variant_unref(v);
        ASSERT_OK(tpm2_make_luks2_json(
                                  /* keyslot= */ 3,
                                  /* hash_pcr_mask= */ UINT32_C(1) << 7,
                                  /* pcr_bank= */ TPM2_ALG_SHA256,
                                  /* pubkey= */ NULL,
                                  /* pubkey_policy_ref= */ NULL,
                                  /* pubkey_pcr_mask= */ 0,
                                  /* primary_alg= */ TPM2_ALG_ECC,
                                  &blob, /* n_blobs= */ 1,
                                  &policy_hash, /* n_policy_hash= */ 1,
                                  /* salt= */ NULL,
                                  /* srk= */ NULL,
                                  /* pcrlock_nv= */ NULL,
                                  /* flags= */ 0,
                                  /* argon2id_params= */ NULL,
                                  &cid,
                                  &pk,
                                  "eddsa",
                                  &tag,
                                  FIDO2ENROLL_PIN|FIDO2ENROLL_UP,
                                  &v));

        ASSERT_NULL(sd_json_variant_by_key(v, "tpm2_fido2"));
        ASSERT_NULL(sd_json_variant_by_key(v, "fido2-credential"));
        ASSERT_NULL(sd_json_variant_by_key(v, "fido2-rp"));
        ASSERT_NULL(sd_json_variant_by_key(v, "fido2_pubkey"));
        ASSERT_NULL(sd_json_variant_by_key(v, "fido2_pubkey_alg"));
        ASSERT_NULL(sd_json_variant_by_key(v, "fido2_pubkey_tag"));

        iovec_done(&parsed_cid);
        iovec_done(&parsed_pk);
        iovec_done(&parsed_tag);
        parsed_rp = mfree(parsed_rp);
        parsed_alg = mfree(parsed_alg);

        ASSERT_OK(tpm2_parse_luks2_json(
                                  v,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  &parsed_flags,
                                  /* ret_argon2id_params= */ NULL,
                                  &parsed_cid,
                                  &parsed_rp,
                                  &parsed_pk,
                                  &parsed_alg,
                                  &parsed_tag,
                                  &parsed_fido2_flags));

        ASSERT_FALSE(FLAGS_SET(parsed_flags, TPM2_FLAGS_USE_FIDO2));
        ASSERT_FALSE(iovec_is_set(&parsed_cid));
        ASSERT_FALSE(iovec_is_set(&parsed_pk));
        ASSERT_FALSE(iovec_is_set(&parsed_tag));
        ASSERT_NULL(parsed_rp);
        ASSERT_NULL(parsed_alg);
}

TEST(make_parse_luks2_json_argon2id) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        Argon2IdParameters parsed_ap = {};
        TPM2Flags parsed_flags = 0;

        DEFINE_HEX_PTR(blob_data, "00112233445566778899aabbccddeeff");
        DEFINE_HEX_PTR(policy_hash_data, "17b7703d9d00776310ba032e88c1a8c2a9c630ebdd799db622f6631530789175");
        DEFINE_HEX_PTR(salt_data, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        struct iovec blob = IOVEC_MAKE(blob_data, blob_data_len);
        struct iovec policy_hash = IOVEC_MAKE(policy_hash_data, policy_hash_data_len);
        struct iovec salt = IOVEC_MAKE(salt_data, salt_data_len);

        uint64_t mem = physical_memory();
        ASSERT_LT(mem, UINT64_MAX);

        Argon2IdParameters ap = {
                .memcost_bytes = mem <= UINT64_MAX / 2 ? mem * 2 : UINT64_MAX,
                .iterations = 4,
                .lanes = 2,
        };

        /* Parsing must succeed even when memcost exceeds this host's RAM (e.g., for cryptsetup luksDump). */
        ASSERT_OK(tpm2_make_luks2_json(
                                  /* keyslot= */ 3,
                                  /* hash_pcr_mask= */ UINT32_C(1) << 7,
                                  /* pcr_bank= */ TPM2_ALG_SHA256,
                                  /* pubkey= */ NULL,
                                  /* pubkey_policy_ref= */ NULL,
                                  /* pubkey_pcr_mask= */ 0,
                                  /* primary_alg= */ TPM2_ALG_ECC,
                                  &blob, /* n_blobs= */ 1,
                                  &policy_hash, /* n_policy_hash= */ 1,
                                  &salt,
                                  /* srk= */ NULL,
                                  /* pcrlock_nv= */ NULL,
                                  TPM2_FLAGS_USE_PIN|TPM2_FLAGS_USE_ARGON2ID,
                                  &ap,
                                  /* fido2_cid= */ NULL,
                                  /* fido2_public_key= */ NULL,
                                  /* fido2_public_key_algorithm= */ NULL,
                                  /* fido2_public_key_tag= */ NULL,
                                  /* fido2_flags= */ 0,
                                  &v));

        ASSERT_OK(tpm2_parse_luks2_json(
                                  v,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  &parsed_flags,
                                  &parsed_ap,
                                  /* ret_fido2_cid= */ NULL,
                                  /* ret_fido2_rp_id= */ NULL,
                                  /* ret_fido2_public_key= */ NULL,
                                  /* ret_fido2_public_key_algorithm= */ NULL,
                                  /* ret_fido2_public_key_tag= */ NULL,
                                  /* ret_fido2_flags= */ NULL));

        ASSERT_TRUE(FLAGS_SET(parsed_flags, TPM2_FLAGS_USE_PIN|TPM2_FLAGS_USE_ARGON2ID));
        ASSERT_EQ(parsed_ap.memcost_bytes, ap.memcost_bytes);
        ASSERT_EQ(parsed_ap.iterations, ap.iterations);
        ASSERT_EQ(parsed_ap.lanes, ap.lanes);

        /* Also verify callers that don't query argon2id_params (such as cryptsetup_token_dump()). */
        parsed_flags = 0;
        ASSERT_OK(tpm2_parse_luks2_json(
                                  v,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  &parsed_flags,
                                  /* ret_argon2id_params= */ NULL,
                                  /* ret_fido2_cid= */ NULL,
                                  /* ret_fido2_rp_id= */ NULL,
                                  /* ret_fido2_public_key= */ NULL,
                                  /* ret_fido2_public_key_algorithm= */ NULL,
                                  /* ret_fido2_public_key_tag= */ NULL,
                                  /* ret_fido2_flags= */ NULL));
        ASSERT_TRUE(FLAGS_SET(parsed_flags, TPM2_FLAGS_USE_ARGON2ID));

        /* Memory check accepts <= physical_memory() and refuses > physical_memory() including UINT64_MAX. */
        Argon2IdParameters ok_ap = { .memcost_bytes = mem, .iterations = 4, .lanes = 2 };
        Argon2IdParameters max_ap = { .memcost_bytes = UINT64_MAX, .iterations = 4, .lanes = 2 };
        ASSERT_OK_ZERO(tpm2_argon2id_check_memory(&ok_ap, LOG_DEBUG));
        ASSERT_ERROR(tpm2_argon2id_check_memory(&parsed_ap, LOG_DEBUG), E2BIG);
        ASSERT_ERROR(tpm2_argon2id_check_memory(&max_ap, LOG_DEBUG), E2BIG);

        /* Derivation must refuse parameters that exceed physical memory instead of attempting to allocate. */
        _cleanup_(iovec_done_erase) struct iovec key1 = {};
        _cleanup_(erase_and_freep) char *b64_pin = NULL;
        ASSERT_ERROR(tpm2_argon2id_derive_split("1234", &salt, &parsed_ap, &key1, &b64_pin), E2BIG);
        ASSERT_FALSE(iovec_is_set(&key1));
        ASSERT_NULL(b64_pin);

        /* Argon2id without salt must still be rejected. */
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *no_salt = sd_json_variant_ref(v);
        ASSERT_OK(sd_json_variant_filter(&no_salt, STRV_MAKE("tpm2_salt")));
        ASSERT_ERROR(tpm2_parse_luks2_json(
                                  no_salt,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  /* ret_flags= */ NULL,
                                  /* ret_argon2id_params= */ NULL,
                                  /* ret_fido2_cid= */ NULL,
                                  /* ret_fido2_rp_id= */ NULL,
                                  /* ret_fido2_public_key= */ NULL,
                                  /* ret_fido2_public_key_algorithm= */ NULL,
                                  /* ret_fido2_public_key_tag= */ NULL,
                                  /* ret_fido2_flags= */ NULL), EINVAL);

        /* Incomplete Argon2id parameters must still be rejected. */
        ASSERT_OK(sd_json_variant_filter(&v, STRV_MAKE("tpm2_argon2id_lanes")));
        ASSERT_ERROR(tpm2_parse_luks2_json(
                                  v,
                                  /* ret_keyslot= */ NULL,
                                  /* ret_hash_pcr_mask= */ NULL,
                                  /* ret_pcr_bank= */ NULL,
                                  /* ret_pubkey= */ NULL,
                                  /* ret_pubkey_policy_ref= */ NULL,
                                  /* ret_pubkey_pcr_mask= */ NULL,
                                  /* ret_primary_alg= */ NULL,
                                  /* ret_blobs= */ NULL,
                                  /* ret_n_blobs= */ NULL,
                                  /* ret_policy_hash= */ NULL,
                                  /* ret_n_policy_hash= */ NULL,
                                  /* ret_salt= */ NULL,
                                  /* ret_srk= */ NULL,
                                  /* ret_pcrlock_nv= */ NULL,
                                  /* ret_flags= */ NULL,
                                  /* ret_argon2id_params= */ NULL,
                                  /* ret_fido2_cid= */ NULL,
                                  /* ret_fido2_rp_id= */ NULL,
                                  /* ret_fido2_public_key= */ NULL,
                                  /* ret_fido2_public_key_algorithm= */ NULL,
                                  /* ret_fido2_public_key_tag= */ NULL,
                                  /* ret_fido2_flags= */ NULL), EUCLEAN);
}

TEST(calculate_policy_nv_written) {
        TPM2B_DIGEST d;

        digest_init(&d, "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT_OK_ZERO(tpm2_calculate_policy_nv_written(/* written_set= */ false, &d));
        ASSERT_TRUE(digest_check(&d, "3c326323670e28ad37bd57f63b4cc34d26ab205ef22f275c58d47fab2485466e"));
        ASSERT_OK_ZERO(tpm2_calculate_policy_nv_written(/* written_set= */ true, &d));
        ASSERT_TRUE(digest_check(&d, "af595f3b5b4930da0d29921745c970bea2d8e6cdb9aa7cc40ce4916d0dc185fa"));
}

TEST(calculate_policy_authorize) {
        TPM2B_PUBLIC public;
        TPM2B_DIGEST d;

        /* RSA */
        tpm2b_public_rsa_init(&public, "9ec7341c52093ac40a1965a5df10432513c539adcf905e30577ab6ebc88ffe53cd08cef12ed9bec6125432f4fada3629b8b96d31b8f507aa35029188fe396da823fcb236027f7fbb01b0da3d87be7f999390449ced604bdf7e26c48657cc0671000f1147da195c3861c96642e54427cb7a11572e07567ec3fd6316978abc4bd92b27bb0a0e4958e599804eeb41d682b3b7fc1f960209f80a4fb8a1b64abfd96bf5d554e73cdd6ad1c8becb4fcf5e8f0c3e621d210e5e2f308f6520ad9a966779231b99f06c5989e5a23a9415c8808ab89ce81117632e2f8461cd4428bded40979236aeadafe8de3f51660a45e1dbc87694e6a36360201cca3ff9e7263e712727");
        digest_init(&d, "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT_OK_ZERO(tpm2_calculate_policy_authorize(&public, /* policy_ref= */ NULL, &d));
        ASSERT_TRUE(digest_check(&d, "95213a3784eaab04f427bc7e8851c2f1df0903be8e42428ec25dcefd907baff1"));
        ASSERT_OK_ZERO(tpm2_calculate_policy_authorize(&public, /* policy_ref= */ NULL, &d));
        ASSERT_TRUE(digest_check(&d, "95213a3784eaab04f427bc7e8851c2f1df0903be8e42428ec25dcefd907baff1"));

        /* ECC */
        tpm2b_public_ecc_init(&public, TPM2_ECC_NIST_P256, "423a89da6f0998f510489ab9682706e762031ef8f9faef2a185eff67065a187e", "996f73291670cef9e303d6cd9fa19ddf2c9c1fb1e283324ca9acca07c405c8d0");
        digest_init(&d, "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT_OK_ZERO(tpm2_calculate_policy_authorize(&public, /* policy_ref= */ NULL, &d));
        ASSERT_TRUE(digest_check(&d, "2a5b705e83f949c27ac4d2e79e54fb5fb0a60f0b37bbd54a0ee1022ba00d3628"));
        ASSERT_OK_ZERO(tpm2_calculate_policy_authorize(&public, /* policy_ref= */ NULL, &d));
        ASSERT_TRUE(digest_check(&d, "2a5b705e83f949c27ac4d2e79e54fb5fb0a60f0b37bbd54a0ee1022ba00d3628"));
}

TEST(make_policy_authorize_tbs_data) {
        _cleanup_(iovec_done) struct iovec tbs = {};

        DEFINE_HEX_PTR(digest, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        TPM2B_DIGEST d = TPM2B_DIGEST_MAKE(digest, digest_len);

        /* Without a policy reference the to-be-signed data is just the approved policy digest. */
        ASSERT_OK_ZERO(tpm2_make_policy_authorize_tbs_data(&d, /* policy_ref_data= */ NULL, &tbs));
        ASSERT_MEMEQ_NN(tbs.iov_base, tbs.iov_len, d.buffer, d.size);
        iovec_done(&tbs);

        /* An empty (zero-length) policy reference should not result in a SHA256 digest being appended. */
        const char empty[] = "";
        ASSERT_OK_ZERO(tpm2_make_policy_authorize_tbs_data(&d, empty, &tbs));
        ASSERT_EQ(tbs.iov_len, d.size);
        iovec_done(&tbs);

        /* A non-empty policy reference should result in a SHA256 digest being appended. */
        const char ref[] = "initrd";
        ASSERT_OK_ZERO(tpm2_make_policy_authorize_tbs_data(&d, ref, &tbs));
        ASSERT_EQ(tbs.iov_len, (size_t) d.size + SHA256_DIGEST_SIZE);
        ASSERT_MEMEQ(tbs.iov_base, d.buffer, d.size);
        ASSERT_MEMEQ((const uint8_t*) tbs.iov_base + d.size, SHA256_DIRECT(ref, strlen(ref)), SHA256_DIGEST_SIZE);
}

TEST(calculate_policy_pcr) {
        TPM2B_DIGEST d, dN[16];

        digest_init(&dN[ 0], "2124793cbbe60c3a8637d3b84a5d054e87c351e1469a285acc04755e8b204dec");
        digest_init(&dN[ 1], "bf7592f18adcfdc549fc0b94939f5069a24697f9cff4a0dca29014767b97559d");
        digest_init(&dN[ 2], "4b00cff9dee3a364979b2dc241b34568a8ad49fcf2713df259e47dff8875feed");
        digest_init(&dN[ 3], "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969");
        digest_init(&dN[ 4], "368f85b3013041dfe203faaa364f00b07c5da7b1e5f1dbf2efb06fa6b9bd92de");
        digest_init(&dN[ 5], "c97c40369691c8e4aa78fb3a52655cd193b780a838b8e23f5f476576919db5e5");
        digest_init(&dN[ 6], "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969");
        digest_init(&dN[ 7], "aa1154c9e0a774854ccbed4c8ce7e9b906b3d700a1a8db1772d0341a62dbe51b");
        digest_init(&dN[ 8], "cfde439a2c06af3479ca6bdc60429b90553d65300c5cfcc40004a08c6b5ad81a");
        digest_init(&dN[ 9], "9c2bac22ef5ec84fcdb71c3ebf776cba1247e5da980e5ee08e45666a2edf0b8b");
        digest_init(&dN[10], "9885873f4d7348199ad286f8f2476d4f866940950f6f9fb9f945ed352dbdcbd2");
        digest_init(&dN[11], "42400ab950d21aa79d12cc4fdef67d1087a39ad64900619831c0974dbae54e44");
        digest_init(&dN[12], "767d064382e56ca1ad3bdcc6bc596112e6c2008b593d3570d24c2bfa64c4628c");
        digest_init(&dN[13], "30c16133175959408c9745d8dafadef5daf4b39cb2be04df0d60089bd46d3cc4");
        digest_init(&dN[14], "e3991b7ddd47be7e92726a832d6874c5349b52b789fa0db8b558c69fea29574e");
        digest_init(&dN[15], "852dae3ecb992bdeb13d6002fefeeffdd90feca8b378d56681ef2c885d0e5137");

        digest_init(&d, "0000000000000000000000000000000000000000000000000000000000000000");
        Tpm2PCRValue v1[] = {
                TPM2_PCR_VALUE_MAKE(4, TPM2_ALG_SHA256, dN[4]),
                TPM2_PCR_VALUE_MAKE(7, TPM2_ALG_SHA256, dN[7]),
                TPM2_PCR_VALUE_MAKE(8, TPM2_ALG_SHA256, dN[8]),
        };
        ASSERT_OK_ZERO(tpm2_calculate_policy_pcr(v1, ELEMENTSOF(v1), &d));
        ASSERT_TRUE(digest_check(&d, "76532a0e16f7e6bf6b02918c11f75d99d729fab0cc81d0df2c4284a2c4fe6e05"));
        ASSERT_OK_ZERO(tpm2_calculate_policy_pcr(v1, ELEMENTSOF(v1), &d));
        ASSERT_TRUE(digest_check(&d, "97e64bcabb64c1fa4b726528644926c8029f5b4458b0575c98c04fe225629a0b"));

        digest_init(&d, "0000000000000000000000000000000000000000000000000000000000000000");
        Tpm2PCRValue v2[] = {
                TPM2_PCR_VALUE_MAKE( 0, TPM2_ALG_SHA256, dN[ 0]),
                TPM2_PCR_VALUE_MAKE( 1, TPM2_ALG_SHA256, dN[ 1]),
                TPM2_PCR_VALUE_MAKE( 2, TPM2_ALG_SHA256, dN[ 2]),
                TPM2_PCR_VALUE_MAKE( 3, TPM2_ALG_SHA256, dN[ 3]),
                TPM2_PCR_VALUE_MAKE( 4, TPM2_ALG_SHA256, dN[ 4]),
                TPM2_PCR_VALUE_MAKE( 5, TPM2_ALG_SHA256, dN[ 5]),
                TPM2_PCR_VALUE_MAKE( 6, TPM2_ALG_SHA256, dN[ 6]),
                TPM2_PCR_VALUE_MAKE( 7, TPM2_ALG_SHA256, dN[ 7]),
                TPM2_PCR_VALUE_MAKE( 8, TPM2_ALG_SHA256, dN[ 8]),
                TPM2_PCR_VALUE_MAKE( 9, TPM2_ALG_SHA256, dN[ 9]),
                TPM2_PCR_VALUE_MAKE(10, TPM2_ALG_SHA256, dN[10]),
                TPM2_PCR_VALUE_MAKE(11, TPM2_ALG_SHA256, dN[11]),
                TPM2_PCR_VALUE_MAKE(12, TPM2_ALG_SHA256, dN[12]),
                TPM2_PCR_VALUE_MAKE(13, TPM2_ALG_SHA256, dN[13]),
                TPM2_PCR_VALUE_MAKE(14, TPM2_ALG_SHA256, dN[14]),
                TPM2_PCR_VALUE_MAKE(15, TPM2_ALG_SHA256, dN[15]),
        };
        ASSERT_OK_ZERO(tpm2_calculate_policy_pcr(v2, ELEMENTSOF(v2), &d));
        ASSERT_TRUE(digest_check(&d, "22be4f1674f792d6345cea9427701068f0e8d9f42755dcc0e927e545a68f9c13"));
        ASSERT_OK_ZERO(tpm2_calculate_policy_pcr(v2, ELEMENTSOF(v2), &d));
        ASSERT_TRUE(digest_check(&d, "7481fd1b116078eb3ac2456e4ad542c9b46b9b8eb891335771ca8e7c8f8e4415"));
}

/* Fill a digest with a value that is distinct for every index, so that grouping two different indices
 * together can never accidentally compare equal. */
static void fill_indexed_digest(TPM2B_DIGEST *digest, size_t index) {
        uint64_t state = index;

        *digest = (TPM2B_DIGEST) { .size = SHA256_DIGEST_SIZE };

        for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
                /* The first sizeof(uint64_t) bytes encode the index verbatim (independent of the host's
                 * size_t width, so the digests are identical on every architecture, such as armhf). The
                 * remaining bytes are a cheap expansion. */
                digest->buffer[i] = i < sizeof(uint64_t) ? (uint8_t) ((uint64_t) index >> (8 * i)) : (uint8_t) state;

                /* This is a full-period LCG mod 2^64, the constants are taken from the PCG reference
                 * implementation. */
                state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        }
}

static size_t sha256_index(void) {
        for (size_t i = 0; i < TPM2_N_HASH_ALGORITHMS; i++)
                if (tpm2_hash_algorithms[i] == TPM2_ALG_SHA256)
                        return i;

        assert_not_reached();
}

/* Independently reconstruct the balanced PolicyOR tree the implementation is supposed to build, using only
 * flat ORs (n <= 8) for each group. This pins down the group sizes and their order. */
static int policy_or_tree_reference(const TPM2B_DIGEST *leaves, size_t n, TPM2B_DIGEST *ret) {
        _cleanup_free_ TPM2B_DIGEST *level = NULL;
        size_t n_level = n;

        ASSERT_NOT_NULL(leaves);
        ASSERT_GT(n, 0U);
        ASSERT_NOT_NULL(ret);

        level = newdup(TPM2B_DIGEST, leaves, n);
        if (!level)
                return -ENOMEM;

        /* Collapse one level at a time until a single flat OR (n <= 8) remains. */
        while (n_level > TPM2_POLICY_OR_MAX_BRANCHES) {
                size_t g = DIV_ROUND_UP(n_level, TPM2_POLICY_OR_MAX_BRANCHES),
                       base = n_level / g, rem = n_level % g;
                _cleanup_free_ TPM2B_DIGEST *next = NULL;

                next = new0(TPM2B_DIGEST, g);
                if (!next)
                        return -ENOMEM;

                for (size_t i = 0, off = 0; i < g; i++) {
                        size_t size = base + (i < rem);
                        int r;

                        ASSERT_GE(size, 2U); /* No degenerate single-branch ORs */
                        ASSERT_LE(size, TPM2_POLICY_OR_MAX_BRANCHES);

                        next[i].size = SHA256_DIGEST_SIZE;
                        r = tpm2_calculate_policy_or(level + off, size, &next[i]);
                        if (r < 0)
                                return r;

                        off += size;
                }

                free_and_replace(level, next);
                n_level = g;
        }

        return tpm2_calculate_policy_or(level, n_level, ret);
}

TEST(calculate_policy_or) {
        TPM2B_DIGEST leaves[65], reference, actual;

        for (size_t i = 0; i < ELEMENTSOF(leaves); i++)
                fill_indexed_digest(leaves + i, i);

        /* The empty input must be rejected before the flat/tree split. */
        actual = (TPM2B_DIGEST) { .size = SHA256_DIGEST_SIZE };
        ASSERT_ERROR(tpm2_calculate_policy_or(leaves, /* n_branches= */ 0, &actual), EINVAL);

        /* For n<=8 the flat form must be used unchanged; for n>8 the result must match the balanced tree
         * reference implementation. */
        const size_t ns[] = { 1, 2, 5, 8, 9, 16, 17, 64, 65 };
        FOREACH_ELEMENT(n, ns) {
                reference = (TPM2B_DIGEST) { .size = SHA256_DIGEST_SIZE };
                ASSERT_OK(policy_or_tree_reference(leaves, *n, &reference));

                actual = (TPM2B_DIGEST) { .size = SHA256_DIGEST_SIZE };
                ASSERT_OK(tpm2_calculate_policy_or(leaves, *n, &actual));

                ASSERT_MEMEQ_NN(actual.buffer, actual.size, reference.buffer, reference.size);

                /* Pin the flat form and one nested result to the on-disk format, independently of the
                 * shared implementation. */
                if (*n == 8)
                        ASSERT_TRUE(digest_check(&actual, "338aff94ac60da78125690c17895df113c5598f65d500dc028fca20feeaa5ed5"));
                if (*n == 9)
                        ASSERT_TRUE(digest_check(&actual, "806fed0eaea4bd5a7cba19d21781c4d1e099e80607f76814d46ac0812c623312"));
        }

        /* Branch order is significant. */
        TPM2B_DIGEST reversed[9];
        for (size_t i = 0; i < ELEMENTSOF(reversed); i++)
                reversed[i] = leaves[ELEMENTSOF(reversed) - 1 - i];

        ASSERT_OK(tpm2_calculate_policy_or(leaves, ELEMENTSOF(reversed), &actual));
        ASSERT_OK(tpm2_calculate_policy_or(reversed, ELEMENTSOF(reversed), &reference));
        ASSERT_EQ(actual.size, reference.size);
        ASSERT_NE(memcmp(actual.buffer, reference.buffer, actual.size), 0);

        /* Depth cap: 8^TPM2_POLICY_OR_MAX_DEPTH branches are fine, one more is not. */
        size_t max_branches = 1;
        for (size_t i = 0; i < TPM2_POLICY_OR_MAX_DEPTH; i++)
                max_branches *= TPM2_POLICY_OR_MAX_BRANCHES;

        _cleanup_free_ TPM2B_DIGEST *many = new0(TPM2B_DIGEST, max_branches + 1);
        ASSERT_NOT_NULL(many);
        for (size_t i = 0; i < max_branches + 1; i++)
                fill_indexed_digest(many + i, i);

        actual = (TPM2B_DIGEST) { .size = SHA256_DIGEST_SIZE };
        ASSERT_OK(tpm2_calculate_policy_or(many, max_branches, &actual));
        ASSERT_ERROR(tpm2_calculate_policy_or(many, max_branches + 1, &actual), E2BIG);
}

TEST(tpm2_rc_is_policy_or_no_match) {
        /* How the TCG reference implementation reports "no digest in pHashList matched": TPM_RC_VALUE on
         * parameter 1. That is the one response the PolicyOR helpers may translate into ENOANO. */
        ASSERT_TRUE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_VALUE + TPM2_RC_P + TPM2_RC_1));
        ASSERT_TRUE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_VALUE + TPM2_RC_P));

        /* TPM_RC_S shares bit 11 with the top bit of N, so a session-related TPM_RC_VALUE must not read as a
         * branch mismatch - which is exactly what masking N away would do. */
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_VALUE + TPM2_RC_S + TPM2_RC_1));
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_VALUE + TPM2_RC_P + (UINT32_C(8) << 8)));

        /* Not pHashList. */
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_VALUE + TPM2_RC_P + TPM2_RC_2));

        /* Handle-related rather than parameter-related, i.e. P is clear. Format-zero codes have bit 8 set
         * (TPM_RC_VER1 == TPM_RC_1), so requiring P also keeps those out. */
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_VALUE + TPM2_RC_1));
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_COMMAND_CODE));

        /* Right parameter, different error number. */
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_SIZE + TPM2_RC_P + TPM2_RC_1));
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_HASH + TPM2_RC_P + TPM2_RC_1));
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_HANDLE + TPM2_RC_P + TPM2_RC_1));
        ASSERT_FALSE(TPM2_RC_IS_POLICY_OR_NO_MATCH(TPM2_RC_SUCCESS));
}

TEST(calculate_policy_super_pcr_too_many_variants) {
        /* A PCR with more alternatives than the depth cap allows must be rejected per PCR, with E2BIG,
         * rather than surfacing as a generic PolicyOR tree failure somewhere down the call chain. */
        size_t max_branches = 1;
        for (size_t i = 0; i < TPM2_POLICY_OR_MAX_DEPTH; i++)
                max_branches *= TPM2_POLICY_OR_MAX_BRANCHES;

        _cleanup_(tpm2_pcr_prediction_done) Tpm2PCRPrediction prediction = {
                .pcrs = UINT32_C(1) << 16,
        };

        for (size_t i = 0; i < max_branches + 1; i++) {
                _cleanup_free_ Tpm2PCRPredictionResult *result = new0(Tpm2PCRPredictionResult, 1);
                ASSERT_NOT_NULL(result);

                fill_indexed_digest(result->hash + sha256_index(), i);

                ASSERT_OK(ordered_set_ensure_put(
                                        &prediction.results[16],
                                        &tpm2_pcr_prediction_result_hash_ops,
                                        result));
                TAKE_PTR(result);
        }

        ASSERT_EQ(ordered_set_size(prediction.results[16]), max_branches + 1);

        TPM2B_DIGEST digest = { .size = SHA256_DIGEST_SIZE };
        ASSERT_ERROR(tpm2_calculate_policy_super_pcr(&prediction, TPM2_ALG_SHA256, &digest), E2BIG);
}

static void check_srk_rsa_template(TPMT_PUBLIC *template) {
        ASSERT_EQ(template->type, TPM2_ALG_RSA);
        ASSERT_EQ(template->nameAlg, TPM2_ALG_SHA256);
        ASSERT_EQ(template->objectAttributes, 0x30472U);
        ASSERT_EQ(template->parameters.rsaDetail.symmetric.algorithm, TPM2_ALG_AES);
        ASSERT_EQ(template->parameters.rsaDetail.symmetric.keyBits.sym, 128);
        ASSERT_EQ(template->parameters.rsaDetail.symmetric.mode.sym, TPM2_ALG_CFB);
        ASSERT_EQ(template->parameters.rsaDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.rsaDetail.keyBits, 2048);
}

static void check_srk_ecc_template(TPMT_PUBLIC *template) {
        ASSERT_EQ(template->type, TPM2_ALG_ECC);
        ASSERT_EQ(template->nameAlg, TPM2_ALG_SHA256);
        ASSERT_EQ(template->objectAttributes, 0x30472U);
        ASSERT_EQ(template->parameters.eccDetail.symmetric.algorithm, TPM2_ALG_AES);
        ASSERT_EQ(template->parameters.eccDetail.symmetric.keyBits.sym, 128);
        ASSERT_EQ(template->parameters.eccDetail.symmetric.mode.sym, TPM2_ALG_CFB);
        ASSERT_EQ(template->parameters.eccDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.eccDetail.kdf.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.eccDetail.curveID, TPM2_ECC_NIST_P256);
}

TEST(tpm2_get_srk_template) {
        TPMT_PUBLIC template;

        ASSERT_OK(tpm2_get_srk_template(TPM2_ALG_RSA, &template));
        check_srk_rsa_template(&template);

        ASSERT_OK(tpm2_get_srk_template(TPM2_ALG_ECC, &template));
        check_srk_ecc_template(&template);
}

static void check_best_srk_template(Tpm2Context *c) {
        TEST_LOG_FUNC();

        TPMT_PUBLIC template;
        ASSERT_OK(tpm2_get_best_srk_template(c, &template));

        ASSERT_TRUE(IN_SET(template.type, TPM2_ALG_ECC, TPM2_ALG_RSA));

        if (template.type == TPM2_ALG_RSA)
                check_srk_rsa_template(&template);
        else
                check_srk_ecc_template(&template);
}

static void check_ek_template_a(TPMT_PUBLIC *template) {
        ASSERT_EQ(template->nameAlg, TPM2_ALG_SHA256);
        ASSERT_EQ(template->objectAttributes, TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_ADMINWITHPOLICY | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT);
        ASSERT_TRUE(digest_check(&template->authPolicy, "837197674484B3F81A90CC8D46A5D724FD52D76E06520B64F2A1DA1B331469AA"));
        ASSERT_EQ(template->parameters.asymDetail.symmetric.algorithm, TPM2_ALG_AES);
        ASSERT_EQ(template->parameters.asymDetail.symmetric.keyBits.sym, 128);
        ASSERT_EQ(template->parameters.asymDetail.symmetric.mode.sym, TPM2_ALG_CFB);
}

static void check_ek_rsa_template_a(TPMT_PUBLIC *template) {
        ASSERT_EQ(template->type, TPM2_ALG_RSA);

        check_ek_template_a(template);

        ASSERT_EQ(template->parameters.rsaDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.rsaDetail.keyBits, 2048);
}

static void check_ek_ecc_template_a(TPMT_PUBLIC *template) {
        ASSERT_EQ(template->type, TPM2_ALG_ECC);

        check_ek_template_a(template);

        ASSERT_EQ(template->parameters.eccDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.eccDetail.kdf.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.eccDetail.curveID, TPM2_ECC_NIST_P256);
}

static void check_ek_template_b(TPMT_PUBLIC *template, TPMI_ALG_HASH expect_name_alg) {
        ASSERT_EQ(template->nameAlg, expect_name_alg);
        ASSERT_EQ(template->objectAttributes, TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_ADMINWITHPOLICY | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_USERWITHAUTH);

        switch (expect_name_alg) {
        case TPM2_ALG_SHA256:
                ASSERT_TRUE(digest_check(&template->authPolicy, "CA3D0A99A2B93906F7A3342414EFCFB3A385D44CD1FD459089D19B5071C0B7A0"));
                break;
        case TPM2_ALG_SHA384:
                ASSERT_TRUE(digest_check(&template->authPolicy, "B26E7D28D11A50BC53D882BCF5FD3A1A074148BB35D3B4E4CB1C0AD9BDE419CACB47BA09699646150F9FC000F3F80E12"));
                break;
        default:
                assert_not_reached();
        }

        ASSERT_EQ(template->parameters.asymDetail.symmetric.algorithm, TPM2_ALG_AES);
        ASSERT_EQ(template->parameters.asymDetail.symmetric.keyBits.sym, expect_name_alg == TPM2_ALG_SHA256 ? 128 : 256);
        ASSERT_EQ(template->parameters.asymDetail.symmetric.mode.sym, TPM2_ALG_CFB);
}

static void check_ek_rsa_template_b(
                TPMT_PUBLIC *template,
                TPMI_ALG_HASH expect_name_alg,
                uint16_t expect_key_bits) {
        ASSERT_EQ(template->type, TPM2_ALG_RSA);

        check_ek_template_b(template, expect_name_alg);

        ASSERT_EQ(template->parameters.rsaDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.rsaDetail.keyBits, expect_key_bits);
}

static void check_ek_ecc_template_b(
                TPMT_PUBLIC *template,
                TPMI_ALG_HASH expect_name_alg,
                TPMI_ECC_CURVE expect_curve_id) {
        ASSERT_EQ(template->type, TPM2_ALG_ECC);

        check_ek_template_b(template, expect_name_alg);

        ASSERT_EQ(template->parameters.eccDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.eccDetail.kdf.scheme, TPM2_ALG_NULL);
        ASSERT_EQ(template->parameters.eccDetail.curveID, expect_curve_id);
}

TEST(tpm2_get_default_ek_template) {
        TPMT_PUBLIC template;

        tpm2_get_default_ek_template(TPM2_EK_TEMPLATE_RSA_2048_LEGACY, &template);
        check_ek_rsa_template_a(&template);
        memset(&template, 0, sizeof(template));

        tpm2_get_default_ek_template(TPM2_EK_TEMPLATE_ECC_NIST_P256_LEGACY, &template);
        check_ek_ecc_template_a(&template);
        memset(&template, 0, sizeof(template));

        tpm2_get_default_ek_template(TPM2_EK_TEMPLATE_RSA_2048, &template);
        check_ek_rsa_template_b(&template, TPM2_ALG_SHA256, 2048);
        memset(&template, 0, sizeof(template));

        tpm2_get_default_ek_template(TPM2_EK_TEMPLATE_ECC_NIST_P256, &template);
        check_ek_ecc_template_b(&template, TPM2_ALG_SHA256, TPM2_ECC_NIST_P256);
        memset(&template, 0, sizeof(template));

        tpm2_get_default_ek_template(TPM2_EK_TEMPLATE_ECC_NIST_P384, &template);
        check_ek_ecc_template_b(&template, TPM2_ALG_SHA384, TPM2_ECC_NIST_P384);
        memset(&template, 0, sizeof(template));

        tpm2_get_default_ek_template(TPM2_EK_TEMPLATE_RSA_3072, &template);
        check_ek_rsa_template_b(&template, TPM2_ALG_SHA384, 3072);
        memset(&template, 0, sizeof(template));
}

#if HAVE_OPENSSL
static void load_test_cert(const char *pem, X509 **ret) {
        ASSERT_OK(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(pem), ret, /* ret_more= */ NULL));
}

static void test_public_from_cert(const X509 *cert, TPM2B_PUBLIC *ret) {
        EVP_PKEY *pkey = sym_X509_get0_pubkey(cert);
        ASSERT_NOT_NULL(pkey);
        ASSERT_OK(tpm2_tpm2b_public_from_openssl_pkey(pkey, ret));
}

TEST(tpm2_check_ek_matches_cert) {
        /* Self-signed test certificates, generated with "openssl req -x509 -new -newkey ...". */
        static const char p256a_pem[] =
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBbDCCAROgAwIBAgIUP8ad+p0mpUONjXUlgpUD4IFH1XYwCgYIKoZIzj0EAwIw\n"
                "DDEKMAgGA1UEAwwBYTAeFw0yNjExMjAxODI0MzhaFw0yNjExMjExODI0MzhaMAwx\n"
                "CjAIBgNVBAMMAWEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQB5mz7Hb9Uyb2O\n"
                "kyV4cT94Hnl7JHL3FHPJk8LwioXCmkN3n8RLACzuEEVu+VASOyJY0/gDGAsACmP+\n"
                "sMfSbCQgo1MwUTAdBgNVHQ4EFgQUkje1mMxfmmMKFt0g4R1Z6aI/4sAwHwYDVR0j\n"
                "BBgwFoAUkje1mMxfmmMKFt0g4R1Z6aI/4sAwDwYDVR0TAQH/BAUwAwEB/zAKBggq\n"
                "hkjOPQQDAgNHADBEAiANvihhZEcelCLGS/bamU2H/A4eMa3F/exj+pGmsUfewAIg\n"
                "DLv4LZonz9Yp9Ztg7Saxpsk7Z5ZwR26ceTm+ahGa1jg=\n"
                "-----END CERTIFICATE-----\n";
        static const char p256b_pem[] =
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBbDCCAROgAwIBAgIUVt7XkVrdL0G3vLtorGLbouByieUwCgYIKoZIzj0EAwIw\n"
                "DDEKMAgGA1UEAwwBYjAeFw0yNjExMjAxODI0MzhaFw0yNjExMjExODI0MzhaMAwx\n"
                "CjAIBgNVBAMMAWIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQsI9sHWUVmFEff\n"
                "qwvtKaGYv81FCIHb+Z7qQHUt1GF2yMZ7ParmNjHRTXt0RuLWUnJm6glgILNgKIJe\n"
                "7lKSH8ALo1MwUTAdBgNVHQ4EFgQUg2bk7rFOnm3Ht+cevmsWpKz/8vMwHwYDVR0j\n"
                "BBgwFoAUg2bk7rFOnm3Ht+cevmsWpKz/8vMwDwYDVR0TAQH/BAUwAwEB/zAKBggq\n"
                "hkjOPQQDAgNHADBEAiBkcXoL+OsiuWsJjPqLVagVDrwfRTZ0c0aX1gEojBrfcAIg\n"
                "F+uw0V641d9LgoyTxjz4T63Tqpi4nEMLiBGEC04+ucU=\n"
                "-----END CERTIFICATE-----\n";
        static const char rsa_pem[] =
                "-----BEGIN CERTIFICATE-----\n"
                "MIIC+TCCAeGgAwIBAgIUCXVvVs7hsjFjamCadoGVjOZBEycwDQYJKoZIhvcNAQEL\n"
                "BQAwDDEKMAgGA1UEAwwBYzAeFw0yNjExMjAxODI0MzhaFw0yNjExMjExODI0Mzha\n"
                "MAwxCjAIBgNVBAMMAWMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCy\n"
                "IHJKdBhJybF/nDnXBaE8RRdYIUAsj1iZkyekZMSz+p3f579bCovFHcZOGxzlj2VX\n"
                "AQxIaIMjcp5aZjWgT6j5tqKzyrX829/NRP/wPsTSTJAM8zWYf0sfU8IXSDiSvJvp\n"
                "W8S48GSMO7rsx0xCklusOVUEO/LN71iYX1o/zdTOZkWAFti6JbLatZaKXsf3pMHU\n"
                "bv9fhvWLa6ql60gR/DZO0t/AF5v8WvwYWHIyyZ4Hdnb9IX+HN9kGw4RmPRzk89Iv\n"
                "Hjuzc75m1tsVSyOk9v+TACwHpjwJndiNziiRKYycFeG+xewt4A3kD0Mr1MwLaNGo\n"
                "RSkHvgN5eJ+ROyPQlfzBAgMBAAGjUzBRMB0GA1UdDgQWBBSfdCz0h09asmXE/mmF\n"
                "0v03kaksNzAfBgNVHSMEGDAWgBSfdCz0h09asmXE/mmF0v03kaksNzAPBgNVHRMB\n"
                "Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAAPFaLA3aSteMUEO6+a375aAYR\n"
                "pySgtRTLySTPyaRgWqXEh/7LXpytjWLGWYmZE+SlnDwnPw1fUnNvwW50FEENDTum\n"
                "40xM2vSVCdLJIEKmZMJJKAfdJtG83xbWgDAKY5iyki+2jB0Jvkezqyd7p8T4HzHD\n"
                "0wn8WiwnHOfT/vUL6uAXTtovEWLTxAAURdAJrDE3Cr42K8p5Vk6csKu9gklAKdLE\n"
                "qKUHKIQH/P+TwS7lSjsOC3/FkdfAon1UZ+hzDpHp+aiQDWfkUXILF0OLs/laAnQr\n"
                "KZMYwJHTfStaPkeCqxnbCcFBSuf5l1fq3i3rHSojln+NSAsqUZDJ00A2G/V8\n"
                "-----END CERTIFICATE-----\n";

        if (dlopen_libcrypto(LOG_DEBUG) < 0)
                return (void) log_tests_skipped("libcrypto not available");

        _cleanup_(X509_freep) X509 *p256a = NULL, *p256b = NULL, *rsa = NULL;
        load_test_cert(p256a_pem, &p256a);
        load_test_cert(p256b_pem, &p256b);
        load_test_cert(rsa_pem, &rsa);

        TPM2B_PUBLIC p256a_public, p256b_public, rsa_public;
        test_public_from_cert(p256a, &p256a_public);
        test_public_from_cert(p256b, &p256b_public);
        test_public_from_cert(rsa, &rsa_public);

        /* Keys match their own certificate. */
        ASSERT_OK_EQ(tpm2_check_ek_matches_cert(&p256a_public, p256a), 1);
        ASSERT_OK_EQ(tpm2_check_ek_matches_cert(&p256b_public, p256b), 1);
        ASSERT_OK_EQ(tpm2_check_ek_matches_cert(&rsa_public, rsa), 1);

        /* A different key of the same type doesn't match. */
        ASSERT_OK_ZERO(tpm2_check_ek_matches_cert(&p256a_public, p256b));
        ASSERT_OK_ZERO(tpm2_check_ek_matches_cert(&p256b_public, p256a));

        /* A key of a different type doesn't match. */
        ASSERT_OK_ZERO(tpm2_check_ek_matches_cert(&rsa_public, p256a));
        ASSERT_OK_ZERO(tpm2_check_ek_matches_cert(&p256a_public, rsa));

        /* An RSA key with a different modulus doesn't match. */
        TPM2B_PUBLIC modified = rsa_public;
        modified.publicArea.unique.rsa.buffer[modified.publicArea.unique.rsa.size - 1] ^= 0x02;
        ASSERT_OK_ZERO(tpm2_check_ek_matches_cert(&modified, rsa));
}
#endif

TEST(tpm2_ek_template_profile_from_string) {
        for (Tpm2EKTemplateProfile p = 0; p < _TPM2_EK_TEMPLATE_MAX; p++)
                ASSERT_EQ(tpm2_ek_template_profile_from_string(tpm2_ek_template_profile_to_string(p)), p);

        ASSERT_EQ(tpm2_ek_template_profile_from_string("rsa-2048-legacy"), TPM2_EK_TEMPLATE_RSA_2048_LEGACY);
        ASSERT_EQ(tpm2_ek_template_profile_from_string("ecc-nist-p256-legacy"), TPM2_EK_TEMPLATE_ECC_NIST_P256_LEGACY);
        ASSERT_EQ(tpm2_ek_template_profile_from_string("rsa-2048"), TPM2_EK_TEMPLATE_RSA_2048);
        ASSERT_EQ(tpm2_ek_template_profile_from_string("ecc-nist-p384"), TPM2_EK_TEMPLATE_ECC_NIST_P384);
        ASSERT_EQ(tpm2_ek_template_profile_from_string("rsa-2048-l"), _TPM2_EK_TEMPLATE_INVALID);
        ASSERT_EQ(tpm2_ek_template_profile_from_string(NULL), _TPM2_EK_TEMPLATE_INVALID);
}

static void check_test_parms(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        TPMU_PUBLIC_PARMS parms = {
                .symDetail.sym = {
                        .algorithm = TPM2_ALG_AES,
                        .keyBits.aes = 128,
                        .mode.aes = TPM2_ALG_CFB,
                },
        };

        /* Test with invalid parms */
        ASSERT_FALSE(tpm2_test_parms(c, TPM2_ALG_CFB, &parms));

        TPMU_PUBLIC_PARMS invalid_parms = parms;
        invalid_parms.symDetail.sym.keyBits.aes = 1;
        ASSERT_FALSE(tpm2_test_parms(c, TPM2_ALG_SYMCIPHER, &invalid_parms));

        /* Test with valid parms */
        ASSERT_TRUE(tpm2_test_parms(c, TPM2_ALG_SYMCIPHER, &parms));
}

static void check_supports_alg(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        /* Test invalid algs */
        ASSERT_FALSE(tpm2_supports_alg(c, TPM2_ALG_ERROR));
        ASSERT_FALSE(tpm2_supports_alg(c, TPM2_ALG_LAST + 1));

        /* Test valid algs */
        ASSERT_TRUE(tpm2_supports_alg(c, TPM2_ALG_RSA));
        ASSERT_TRUE(tpm2_supports_alg(c, TPM2_ALG_AES));
        ASSERT_TRUE(tpm2_supports_alg(c, TPM2_ALG_CFB));
}

static void check_supports_command(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        /* Test invalid commands. TPM specification Part 2 ("Structures") section "TPM_CC (Command Codes)"
         * states bits 31:30 and 28:16 are reserved and must be 0. */
        ASSERT_FALSE(tpm2_supports_command(c, UINT32_C(0x80000000)));
        ASSERT_FALSE(tpm2_supports_command(c, UINT32_C(0x40000000)));
        ASSERT_FALSE(tpm2_supports_command(c, UINT32_C(0x00100000)));
        ASSERT_FALSE(tpm2_supports_command(c, UINT32_C(0x80000144)));
        ASSERT_FALSE(tpm2_supports_command(c, UINT32_C(0x40000144)));
        ASSERT_FALSE(tpm2_supports_command(c, UINT32_C(0x00100144)));

        /* Test valid commands. We should be able to expect all TPMs support these. */
        ASSERT_TRUE(tpm2_supports_command(c, TPM2_CC_Startup));
        ASSERT_TRUE(tpm2_supports_command(c, TPM2_CC_StartAuthSession));
        ASSERT_TRUE(tpm2_supports_command(c, TPM2_CC_Create));
        ASSERT_TRUE(tpm2_supports_command(c, TPM2_CC_CreatePrimary));
        ASSERT_TRUE(tpm2_supports_command(c, TPM2_CC_Unseal));
}

static void check_get_capability_property(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        /* Fetch the whole group of fixed properties in one go, so that we have something to cross-check the
         * individual properties we fetch below against. This doesn't use the tpm2_get_capability_property
         * helper that we are testing. */
        Tpm2VendorInfo vendor_info;
        ASSERT_OK(tpm2_get_vendor_info(c, &vendor_info));

        /* The TPM will tell us that there are more properties to report if there are any properties after
         * the last one we ask for, even if we don't request it. */
        uint32_t value;
        ASSERT_OK_POSITIVE(tpm2_get_capability_property(c, /* audit_session= */ NULL, TPM2_PT_LEVEL, &value));
        ASSERT_EQ(value, vendor_info.level);

        ASSERT_OK_POSITIVE(tpm2_get_capability_property(c, /* audit_session= */ NULL, TPM2_PT_YEAR, &value));
        ASSERT_EQ(value, vendor_info.year);

        ASSERT_OK_POSITIVE(tpm2_get_capability_property(
                        c, /* audit_session= */ NULL, TPM2_PT_FIRMWARE_VERSION_2, &value));
        ASSERT_EQ(value, vendor_info.firmware_version2);

        /* Request a property we know doesn't exist. */
        ASSERT_ERROR(tpm2_get_capability_property(
                        c, /* audit_session= */ NULL, TPM2_PT_FIXED + TPM2_PT_GROUP - 1, &value), ENOENT);

        /* Fetching a property with an audit session must give the same result. */
        _cleanup_(tpm2_handle_freep) Tpm2Handle *session = NULL;
        ASSERT_OK(tpm2_make_exclusive_audit_session(c, TPM2_ALG_SHA256, &session));

        uint32_t audited_value;
        ASSERT_OK_POSITIVE(tpm2_get_capability_property(
                        c, session, TPM2_PT_FIRMWARE_VERSION_2, &audited_value));
        ASSERT_EQ(audited_value, vendor_info.firmware_version2);
}

static void check_get_capability_auth_policy(Tpm2Context *c) {
        static const TPM2_HANDLE handles[] = {
                TPM2_RH_OWNER,
                TPM2_RH_LOCKOUT,
                TPM2_RH_ENDORSEMENT,
        };
        TPMT_HA policies[ELEMENTSOF(handles)] = {};
        TPMT_HA policy = {};
        int r;

        assert(c);

        TEST_LOG_FUNC();

        r = tpm2_get_capability_auth_policy(c, /* audit_session= */ NULL, handles[0], &policies[0]);
        if (r == -ENXIO) {
                /* TPMs older than v1.38 don't support TPM_CAP_AUTH_POLICIES. */
                log_notice("TPM does not support TPM_CAP_AUTH_POLICIES, skipping remaining tests.");
                return;
        }
        ASSERT_OK(r);

        for (size_t i = 0; i < ELEMENTSOF(handles); i++) {
                ASSERT_OK(tpm2_get_capability_auth_policy(
                                c, /* audit_session= */ NULL, handles[i], &policies[i]));

                /* A hierarchy without an authorization policy is reported with TPM2_ALG_NULL, otherwise the
                 * policy hash must use a hash algorithm the TPM supports. */
                if (policies[i].hashAlg != TPM2_ALG_NULL) {
                        ASSERT_TRUE(tpm2_supports_alg(c, policies[i].hashAlg));
                }
        }

        /* The TPM must not report an authorization policy for a reserved permanent handle. */
        ASSERT_ERROR(tpm2_get_capability_auth_policy(
                        c, /* audit_session= */ NULL, TPM2_RH_LAST, &policy), ENOENT);

        /* Fetching the same policies through an audit session must give the same results. */
        _cleanup_(tpm2_handle_freep) Tpm2Handle *session = NULL;
        ASSERT_OK(tpm2_make_exclusive_audit_session(c, TPM2_ALG_SHA256, &session));

        for (size_t i = 0; i < ELEMENTSOF(handles); i++) {
                policy = (TPMT_HA) {};
                ASSERT_OK(tpm2_get_capability_auth_policy(c, session, handles[i], &policy));
                ASSERT_EQ(policy.hashAlg, policies[i].hashAlg);
        }
}

static void check_get_or_create_srk(Tpm2Context *c) {
        TEST_LOG_FUNC();

        _cleanup_free_ TPM2B_PUBLIC *public = NULL;
        _cleanup_free_ TPM2B_NAME *name = NULL, *qname = NULL;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
        ASSERT_OK(tpm2_get_or_create_srk(c, /* session= */ NULL, &public, &name, &qname, &handle));
        ASSERT_NOT_NULL(public);
        ASSERT_NOT_NULL(name);
        ASSERT_NOT_NULL(qname);
        ASSERT_NOT_NULL(handle);

        _cleanup_free_ TPM2B_PUBLIC *public2 = NULL;
        _cleanup_free_ TPM2B_NAME *name2 = NULL, *qname2 = NULL;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle2 = NULL;
        ASSERT_OK(tpm2_get_srk(c, /* session= */ NULL, &public2, &name2, &qname2, &handle2));
        ASSERT_NOT_NULL(public2);
        ASSERT_NOT_NULL(name2);
        ASSERT_NOT_NULL(qname2);
        ASSERT_NOT_NULL(handle2);

        ASSERT_MEMEQ_NN(public, sizeof(*public), public2, sizeof(*public2));
        ASSERT_MEMEQ_NN(name->name, name->size, name2->name, name2->size);
        ASSERT_MEMEQ_NN(qname->name, qname->size, qname2->name, qname2->size);
}

#if HAVE_OPENSSL
static void calculate_seal_and_unseal(
                Tpm2Context *c,
                TPM2_HANDLE parent_index,
                const TPM2B_PUBLIC *parent_public) {

        _cleanup_free_ char *secret_string = NULL;
        ASSERT_GT(asprintf(&secret_string, "The classified documents are in room %x", parent_index), 0);
        size_t secret_size = strlen(secret_string) + 1;

        _cleanup_(iovec_done) struct iovec blob = {}, serialized_parent = {};
        ASSERT_OK(tpm2_calculate_seal(
                        parent_index,
                        parent_public,
                        /* attributes= */ NULL,
                        &IOVEC_MAKE(secret_string, secret_size),
                        /* policy= */ NULL,
                        /* pin= */ NULL,
                        /* ret_secret= */ NULL,
                        &blob,
                        &serialized_parent));

        _cleanup_(iovec_done) struct iovec unsealed_secret = {};
        ASSERT_OK(tpm2_unseal(
                        c,
                        /* hash_pcr_mask= */ 0,
                        /* pcr_bank= */ 0,
                        /* pubkey= */ NULL,
                        /* pubkey_policy_ref = */ NULL,
                        /* pubkey_pcr_mask= */ 0,
                        /* signature= */ NULL,
                        /* pin= */ NULL,
                        /* pcrlock_policy= */ NULL,
                        /* primary_alg= */ 0,
                        &blob,
                        /* n_blobs= */ 1,
                        /* known_policy_hash= */ NULL,
                        /* n_known_policy_hash= */ 0,
                        &serialized_parent,
                        &unsealed_secret));

        ASSERT_MEMEQ_NN(secret_string, secret_size, unsealed_secret.iov_base, unsealed_secret.iov_len);

        char unsealed_string[unsealed_secret.iov_len];
        ASSERT_EQ(snprintf(unsealed_string, unsealed_secret.iov_len, "%s", (char*) unsealed_secret.iov_base), (int) unsealed_secret.iov_len - 1);
        log_debug("Unsealed secret is: %s", unsealed_string);
}

static int check_calculate_seal(Tpm2Context *c) {
        assert(c);
        int r;

        if (detect_virtualization() == VIRTUALIZATION_NONE && !slow_tests_enabled()) {
                log_notice("Skipping slow calculate seal TPM2 tests. Physical system detected, and slow tests disabled. (To enable, run again with $SYSTEMD_SLOW_TESTS=1.)");
                return 0;
        }

        TEST_LOG_FUNC();

        _cleanup_free_ TPM2B_PUBLIC *srk_public = NULL;
        ASSERT_OK(tpm2_get_srk(c, /* session= */ NULL, &srk_public, /* ret_name= */ NULL, /* ret_qname= */ NULL, /* ret_handle= */ NULL));
        calculate_seal_and_unseal(c, TPM2_SRK_HANDLE, srk_public);

        TPMI_ALG_ASYM test_algs[] = { TPM2_ALG_RSA, TPM2_ALG_ECC, };
        FOREACH_ELEMENT(alg, test_algs) {
                TPM2B_PUBLIC template = { .size = sizeof(TPMT_PUBLIC), };
                ASSERT_OK(tpm2_get_srk_template(*alg, &template.publicArea));

                _cleanup_free_ TPM2B_PUBLIC *public = NULL;
                _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
                ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, &public, &handle));

                /* Once our minimum libtss2-esys version is 2.4.0 or later, this can assume
                 * tpm2_index_from_handle() should always work. */
                TPM2_HANDLE index;
                r = tpm2_index_from_handle(c, handle, &index);
                if (r == -EOPNOTSUPP)
                        return log_tests_skipped("libtss2-esys version too old to support tpm2_index_from_handle()");
                ASSERT_OK(r);

                calculate_seal_and_unseal(c, index, public);
        }

        return 0;
}
#endif /* HAVE_OPENSSL */

static void check_seal_unseal_for_handle(Tpm2Context *c, TPM2_HANDLE handle, uint16_t pcr_bank) {
        TPM2B_DIGEST policy = TPM2B_DIGEST_MAKE(NULL, TPM2_SHA256_DIGEST_SIZE);

        assert(c);

        log_debug("Check seal/unseal for handle 0x%" PRIx32 " and PCR bank 0x%" PRIx16, handle, pcr_bank);

        _cleanup_(iovec_done) struct iovec secret = {}, srk = {}, unsealed_secret = {};
        struct iovec *blobs = NULL;
        size_t n_blobs = 0;
        CLEANUP_ARRAY(blobs, n_blobs, iovec_array_free);

        ASSERT_OK(tpm2_seal(
                        c,
                        handle,
                        &policy,
                        1,
                        /* pin= */ NULL,
                        &secret,
                        &blobs,
                        &n_blobs,
                        /* ret_primary_alg= */ NULL,
                        &srk));

        ASSERT_OK(tpm2_unseal(
                        c,
                        /* hash_pcr_mask= */ 0,
                        pcr_bank,
                        /* pubkey= */ NULL,
                        /* pubkey_policy_ref= */ NULL,
                        /* pubkey_pcr_mask= */ 0,
                        /* signature= */ NULL,
                        /* pin= */ NULL,
                        /* pcrlock_policy= */ NULL,
                        /* primary_alg= */ 0,
                        blobs,
                        n_blobs,
                        /* known_policy_hash= */ NULL,
                        /* n_known_policy_hash= */ 0,
                        &srk,
                        &unsealed_secret));

        ASSERT_IOVEC_EQ(&secret, &unsealed_secret);
}

static void check_seal_unseal(Tpm2Context *c) {
        int r;

        assert(c);

        if (detect_virtualization() == VIRTUALIZATION_NONE && !slow_tests_enabled())
                return (void) log_notice("Skipping slow seal/unseal TPM2 tests. Physical system detected, and slow tests disabled. (To enable, run again with $SYSTEMD_SLOW_TESTS=1.)");

        TEST_LOG_FUNC();

        check_seal_unseal_for_handle(c, /* handle= */ 0, /* pcr_bank= */ 0);
        check_seal_unseal_for_handle(c, TPM2_SRK_HANDLE, /* pcr_bank= */ 0);

#if ENABLE_EFI
        /* A token enrolled without PCRs records no PCR bank, which tpm2_unseal() gets as UINT16_MAX. Check
         * that it unseals if the firmware only reports SHA384, which the legacy bank detection rejects. */
        uint32_t banks = UINT32_C(1) << TPM2_ALG_SHA384;
        efi_set_active_pcr_banks_cache(&banks);
        check_seal_unseal_for_handle(c, /* handle= */ 0, /* pcr_bank= */ UINT16_MAX);
        efi_set_active_pcr_banks_cache(/* banks= */ NULL);
#endif

        FOREACH_ELEMENT(template, test_templates) {
                TPM2B_PUBLIC public = {
                        .publicArea = **template,
                        .size = sizeof(**template),
                };
                _cleanup_(tpm2_handle_freep) Tpm2Handle *transient_handle = NULL;
                ASSERT_OK(tpm2_create_primary(
                                c,
                                /* session= */ NULL,
                                ESYS_TR_RH_OWNER,
                                &public,
                                /* sensitive= */ NULL,
                                /* ret_public= */ NULL,
                                &transient_handle));

                TPMI_DH_PERSISTENT transient_handle_index;
                r = tpm2_index_from_handle(c, transient_handle, &transient_handle_index);
                if (r == -EOPNOTSUPP) {
                        /* libesys too old */
                        log_tests_skipped("libesys too old for tpm2_index_from_handle");
                        return;
                }
                ASSERT_OK(r);

                check_seal_unseal_for_handle(c, transient_handle_index, /* pcr_bank= */ 0);
        }
}

static void check_nv_index_read(Tpm2Context *c) {
        int r;
        uint8_t payload[1031];

        assert(c);

        TEST_LOG_FUNC();

        random_bytes(payload, sizeof(payload));
        struct iovec data = IOVEC_MAKE(payload, sizeof(payload));

        /* Test chunked reads first by mocking c->max_nv_buffer_size with several values that are less than
         * the payload size and the TPM's reported size for TPM2_PT_NV_BUFFER_MAX. */
        TPM2_HANDLE nv_index = 0;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *nv_handle = NULL;
        r = tpm2_define_data_nv_index(c, /* session= */ NULL, /* requested_nv_index= */ 0, &data, &nv_index, &nv_handle);
        if (r < 0) {
                /* Could fail because the index size is greater than the value of TPM2_PT_NV_INDEX_MAX, or
                 * there isn't enough space available. */
                log_notice_errno(r, "Could not allocate NV index, skipping NV index read test: %m");
                return;
        }
        ASSERT_NE(nv_index, 0U);
        ASSERT_NOT_NULL(nv_handle);

        uint16_t saved_max_nv_buffer_size = c->max_nv_buffer_size;

        static const uint16_t chunk_sizes[] = { 128, 256, 512, 1024 };
        FOREACH_ELEMENT(cs, chunk_sizes) {
                if (*cs >= saved_max_nv_buffer_size)
                        continue;

                c->max_nv_buffer_size = *cs;

                _cleanup_(iovec_done) struct iovec value = {};
                ASSERT_OK_ZERO(tpm2_read_nv_index(c, /* session= */ NULL, nv_index, nv_handle, &value));
                ASSERT_IOVEC_EQ(&value, &data);
        }

        c->max_nv_buffer_size = saved_max_nv_buffer_size;

        ASSERT_OK_ZERO(tpm2_undefine_nv_index(c, /* session= */ NULL, nv_index, nv_handle));
        nv_index = 0;
        nv_handle = tpm2_handle_free(nv_handle);

        /* Test reading of a payload with the size of the reported TPM2_PT_NV_BUFFER_MAX. */
        _cleanup_(iovec_done) struct iovec data2 = {};
        ASSERT_OK(random_bytes_allocate_iovec(c->max_nv_buffer_size, &data2));
        ASSERT_OK_ZERO(tpm2_define_data_nv_index(c, /* session= */ NULL, /* requested_nv_index= */ 0, &data2, &nv_index, &nv_handle));
        ASSERT_NE(nv_index, 0U);
        ASSERT_NOT_NULL(nv_handle);

        _cleanup_(iovec_done) struct iovec value = {};
        ASSERT_OK_ZERO(tpm2_read_nv_index(c, /* session= */ NULL, nv_index, nv_handle, &value));
        ASSERT_IOVEC_EQ(&value, &data2);

        ASSERT_OK_ZERO(tpm2_undefine_nv_index(c, /* session= */ NULL, nv_index, nv_handle));
        nv_index = 0;
        nv_handle = tpm2_handle_free(nv_handle);
        iovec_done(&value);

        /* Test reading of a payload which is smaller than the reported size of TPM2_PT_NV_BUFFER_MAX. */
        data.iov_len = 36;
        ASSERT_OK_ZERO(tpm2_define_data_nv_index(c, /* session= */ NULL, /* requested_nv_index= */ 0, &data, &nv_index, &nv_handle));
        ASSERT_NE(nv_index, 0U);
        ASSERT_NOT_NULL(nv_handle);

        ASSERT_OK_ZERO(tpm2_read_nv_index(c, /* session= */ NULL, nv_index, nv_handle, &value));
        ASSERT_IOVEC_EQ(&value, &data);

        ASSERT_OK_ZERO(tpm2_undefine_nv_index(c, /* session= */ NULL, nv_index, nv_handle));
}

static void check_get_ek_template(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        /* Note that this assumes that there aren't any custom templates, and doesn't test the support for
         * custom templates. Testing this requires the use of the TPM simulator for platform hierarchy
         * access. */

        TPMT_PUBLIC template;

        ASSERT_OK_ZERO(tpm2_get_ek_template(c, /* session= */ NULL, TPM2_EK_TEMPLATE_RSA_2048_LEGACY, &template));
        check_ek_rsa_template_a(&template);
        memset(&template, 0, sizeof(template));

        ASSERT_OK_ZERO(tpm2_get_ek_template(c, /* session= */ NULL, TPM2_EK_TEMPLATE_ECC_NIST_P256_LEGACY, &template));
        check_ek_ecc_template_a(&template);
        memset(&template, 0, sizeof(template));

        ASSERT_OK_ZERO(tpm2_get_ek_template(c, /* session= */ NULL, TPM2_EK_TEMPLATE_RSA_2048, &template));
        check_ek_rsa_template_b(&template, TPM2_ALG_SHA256, 2048);
        memset(&template, 0, sizeof(template));

        ASSERT_OK_ZERO(tpm2_get_ek_template(c, /* session= */ NULL, TPM2_EK_TEMPLATE_ECC_NIST_P256, &template));
        check_ek_ecc_template_b(&template, TPM2_ALG_SHA256, TPM2_ECC_NIST_P256);
        memset(&template, 0, sizeof(template));

        ASSERT_OK_ZERO(tpm2_get_ek_template(c, /* session= */ NULL, TPM2_EK_TEMPLATE_ECC_NIST_P384, &template));
        check_ek_ecc_template_b(&template, TPM2_ALG_SHA384, TPM2_ECC_NIST_P384);
        memset(&template, 0, sizeof(template));

        ASSERT_OK_ZERO(tpm2_get_ek_template(c, /* session= */ NULL, TPM2_EK_TEMPLATE_RSA_3072, &template));
        check_ek_rsa_template_b(&template, TPM2_ALG_SHA384, 3072);
        memset(&template, 0, sizeof(template));
}

#if HAVE_OPENSSL
/* Creates a primary key in the specified hierarchy from the default template for the specified EK profile
 * (optionally with modified object attributes), and checks tpm2_check_ek_is_default_primary() against it
 * for the specified profile. */
static void check_ek_is_default_primary_one(
                Tpm2Context *c,
                Tpm2EKTemplateProfile key_profile,
                TPMA_OBJECT clear_attributes,
                ESYS_TR hierarchy,
                Tpm2EKTemplateProfile check_profile,
                int expected) {

        TPM2B_PUBLIC template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        tpm2_get_default_ek_template(key_profile, &template.publicArea);
        template.publicArea.objectAttributes &= ~clear_attributes;

        if (template.publicArea.type == TPM2_ALG_ECC &&
            !tpm2_supports_ecc_curve(c, template.publicArea.parameters.eccDetail.curveID)) {
                log_tests_skipped("TPM does not support the ECC curve for this EK template");
                return;
        }
        if (!tpm2_test_parms(c, template.publicArea.type, &template.publicArea.parameters)) {
                log_tests_skipped("TPM does not support this EK template");
                return;
        }

        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, hierarchy, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &handle));

        _cleanup_(Esys_Freep) TPM2B_PUBLIC *public = NULL;
        _cleanup_(Esys_Freep) TPM2B_NAME *name = NULL, *qname = NULL;
        ASSERT_OK(tpm2_read_public(c, /* session= */ NULL, handle, &public, &name, &qname));

        ASSERT_OK_EQ(tpm2_check_ek_is_default_primary(check_profile, public, name, qname), expected);
}

static void check_ek_is_default_primary(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        Tpm2EKTemplateProfile profile;
        FOREACH_ARGUMENT(profile,
                         TPM2_EK_TEMPLATE_ECC_NIST_P256, /* SHA256 nameAlg */
                         TPM2_EK_TEMPLATE_ECC_NIST_P384) /* SHA384 nameAlg */ {
                /* A primary key in the endorsement hierarchy created from the default template. */
                check_ek_is_default_primary_one(c, profile, /* clear_attributes= */ 0,
                                                ESYS_TR_RH_ENDORSEMENT, profile, 1);

                /* The same key in the owner hierarchy isn't an EK. */
                check_ek_is_default_primary_one(c, profile, /* clear_attributes= */ 0,
                                                ESYS_TR_RH_OWNER, profile, /* expected= */ 0);

                /* A primary key in the endorsement hierarchy with a non-default template isn't an EK for
                 * this profile. */
                check_ek_is_default_primary_one(c, profile, TPMA_OBJECT_ADMINWITHPOLICY,
                                                ESYS_TR_RH_ENDORSEMENT, profile, /* expected= */ 0);
        }

        /* An EK for one profile doesn't match another profile. */
        check_ek_is_default_primary_one(c, TPM2_EK_TEMPLATE_ECC_NIST_P256, /* clear_attributes= */ 0,
                                        ESYS_TR_RH_ENDORSEMENT, TPM2_EK_TEMPLATE_ECC_NIST_P384, /* expected= */ 0);
        check_ek_is_default_primary_one(c, TPM2_EK_TEMPLATE_ECC_NIST_P384, /* clear_attributes= */ 0,
                                        ESYS_TR_RH_ENDORSEMENT, TPM2_EK_TEMPLATE_ECC_NIST_P256, /* expected= */ 0);
        check_ek_is_default_primary_one(c, TPM2_EK_TEMPLATE_ECC_NIST_P256, /* clear_attributes= */ 0,
                                        ESYS_TR_RH_ENDORSEMENT, TPM2_EK_TEMPLATE_ECC_NIST_P256_LEGACY, /* expected= */ 0);
}

/* Creates a primary key from the (possibly customized) EK template for the specified profile in the specified
 * hierarchy, and checks tpm2_check_ek_matches_profile_cert() against it. Returns false if the TPM doesn't
 * support the template. */
static bool check_ek_matches_profile_cert_one(
                Tpm2Context *c,
                Tpm2EKTemplateProfile profile,
                ESYS_TR hierarchy,
                int expected) {

        int r;

        TPM2B_PUBLIC template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        r = tpm2_get_ek_template(c, /* session= */ NULL, profile, &template.publicArea);
        if (r == -EBADMSG)
                return false; /* Custom template or nonce is invalid. */
        ASSERT_OK(r);

        if (template.publicArea.type == TPM2_ALG_ECC &&
            !tpm2_supports_ecc_curve(c, template.publicArea.parameters.eccDetail.curveID))
                return false;
        if (!tpm2_test_parms(c, template.publicArea.type, &template.publicArea.parameters))
                return false;

        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, hierarchy, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &handle));

        _cleanup_(Esys_Freep) TPM2B_PUBLIC *public = NULL;
        ASSERT_OK(tpm2_read_public(c, /* session= */ NULL, handle, &public, /* ret_name= */ NULL, /* ret_qname= */ NULL));

        ASSERT_OK_EQ(tpm2_check_ek_matches_profile_cert(c, /* session= */ NULL, profile, public), expected);
        return true;
}

static void check_ek_matches_profile_cert(Tpm2Context *c) {
        int r;

        assert(c);

        TEST_LOG_FUNC();

        /* This test relies on the existence of EK certificates in the TPM. Skip any profile without one. */
        bool any = false;
        for (Tpm2EKTemplateProfile profile = 0; profile < _TPM2_EK_TEMPLATE_MAX; profile++) {
                _cleanup_(X509_freep) X509 *cert = NULL;
                r = tpm2_read_ek_cert(c, /* session= */ NULL, profile, &cert);
                if (r == -EBADMSG || r == 0)
                        continue;
                ASSERT_OK(r);

                /* The EK for this profile matches its certificate. */
                if (!check_ek_matches_profile_cert_one(c, profile, ESYS_TR_RH_ENDORSEMENT, 1))
                        continue;

                /* A key created from the same template in the owner hierarchy uses a different primary seed,
                 * and so doesn't match. */
                ASSERT_TRUE(check_ek_matches_profile_cert_one(c, profile, ESYS_TR_RH_OWNER, /* expected= */ 0));

                any = true;
        }

        if (!any)
                log_tests_skipped("No usable EK certificate found");
}
#endif

static void check_get_or_create_ek(Tpm2Context *c) {
        int r;

        assert(c);

        TEST_LOG_FUNC();

        /* This test relies on the existance of an EKcert for a supported profile. Don't fail the test if
         * there isn't one. */
        _cleanup_free_ TPM2B_PUBLIC *public = NULL;
        _cleanup_free_ TPM2B_NAME *name = NULL, *qname = NULL;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
        r = tpm2_get_or_create_ek(c, /* session= */ NULL, &public, &name, &qname, &handle);
        ASSERT_OK_OR(r, -EOPNOTSUPP);
        if (r < 0)
                return;

        ASSERT_NOT_NULL(public);
        ASSERT_NOT_NULL(name);
        ASSERT_NOT_NULL(qname);
        ASSERT_NOT_NULL(handle);

        ASSERT_TRUE(IN_SET(public->publicArea.type, TPM2_ALG_RSA, TPM2_ALG_ECC));

        if ((public->publicArea.objectAttributes & TPMA_OBJECT_USERWITHAUTH) == 0) {
                /* Test against the low-range expectations. */
                switch (public->publicArea.type) {
                case TPM2_ALG_RSA:
                        check_ek_rsa_template_a(&public->publicArea);
                        break;
                case TPM2_ALG_ECC:
                        check_ek_ecc_template_a(&public->publicArea);
                        break;
                default:
                        assert_not_reached();
                }
        } else {
                /* Test against the high-range expectations. */
                switch (public->publicArea.type) {
                case TPM2_ALG_RSA:
                        check_ek_rsa_template_b(&public->publicArea, public->publicArea.nameAlg, public->publicArea.parameters.rsaDetail.keyBits);
                        break;
                case TPM2_ALG_ECC:
                        check_ek_ecc_template_b(&public->publicArea, public->publicArea.nameAlg, public->publicArea.parameters.eccDetail.curveID);
                        break;
                default:
                        assert_not_reached();
                }
        }

        _cleanup_free_ TPM2B_PUBLIC *public2 = NULL;
        _cleanup_free_ TPM2B_NAME *name2 = NULL, *qname2 = NULL;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle2 = NULL;
        ASSERT_OK_POSITIVE(tpm2_get_ek(c, /* session= */ NULL, &public2, &name2, &qname2, &handle2));
        ASSERT_NOT_NULL(public2);
        ASSERT_NOT_NULL(name2);
        ASSERT_NOT_NULL(qname2);
        ASSERT_NOT_NULL(handle2);

        ASSERT_MEMEQ_NN(public, sizeof(*public), public2, sizeof(*public2));
        ASSERT_MEMEQ_NN(name->name, name->size, name2->name, name2->size);
        ASSERT_MEMEQ_NN(qname->name, qname->size, qname2->name, qname2->size);
}

static void check_max_data_size(Tpm2Context *c) {
        int r;

        assert(c);

        TEST_LOG_FUNC();

        r = tpm2_max_data_size(c);
        ASSERT_OK_POSITIVE(r);
        ASSERT_TRUE(IN_SET(r, 22, 34, 50, 66));
}

TEST(tpm2_digest_to_data) {
        DEFINE_HEX_PTR(h, "b48a7bdf4214ed87d617690ff108e0089939a6d6754b2b6be324e2bfb2bbc54a");
        DEFINE_HEX_PTR(expected, "000bb48a7bdf4214ed87d617690ff108e0089939a6d6754b2b6be324e2bfb2bbc54a");

        TPM2B_DATA d;
        ASSERT_OK(tpm2_digest_buf_to_data(TPM2_ALG_SHA256, h, h_len, &d));
        ASSERT_MEMEQ_NN(d.buffer, d.size, expected, expected_len);

        memset(&d, 0, sizeof(d));
        ASSERT_OK(tpm2_digest_iovec_to_data(TPM2_ALG_SHA256, &IOVEC_MAKE(h, h_len), &d));
        ASSERT_MEMEQ_NN(d.buffer, d.size, expected, expected_len);
}

static void check_context_saving(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        TPM2B_PUBLIC template = { .size = sizeof(TPMT_PUBLIC), };
        ASSERT_OK(tpm2_get_srk_template(TPM2_ALG_ECC, &template.publicArea));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &handle));

        _cleanup_(Esys_Freep) TPMS_CONTEXT *context = NULL;
        ASSERT_OK(tpm2_save_handle_context(c, handle, &context));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle2 = NULL;
        ASSERT_OK(tpm2_load_saved_handle_context(c, context, /* ret_name= */ NULL, &handle2));

        _cleanup_(Esys_Freep) TPM2B_NAME *name1 = NULL, *name2 = NULL;
        ASSERT_OK(tpm2_get_name(c, handle, &name1));
        ASSERT_OK(tpm2_get_name(c, handle2, &name2));

        ASSERT_MEMEQ_NN(name1->name, name1->size, name2->name, name2->size);
}

static void check_saved_context_marshaling(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        TPM2B_PUBLIC template = { .size = sizeof(TPMT_PUBLIC), };
        ASSERT_OK(tpm2_get_srk_template(TPM2_ALG_ECC, &template.publicArea));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &handle));

        _cleanup_(Esys_Freep) TPMS_CONTEXT *context = NULL;
        ASSERT_OK(tpm2_save_handle_context(c, handle, &context));

        _cleanup_free_ void *buf = NULL;
        size_t sz;
        ASSERT_OK(tpm2_marshal_saved_handle_context(context, &buf, &sz));

        TPMS_CONTEXT context2;
        ASSERT_OK(tpm2_unmarshal_saved_handle_context(buf, sz, &context2));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *handle2 = NULL;
        ASSERT_OK(tpm2_load_saved_handle_context(c, &context2, /* ret_name= */ NULL, &handle2));

        _cleanup_(Esys_Freep) TPM2B_NAME *name1 = NULL, *name2 = NULL;
        ASSERT_OK(tpm2_get_name(c, handle, &name1));
        ASSERT_OK(tpm2_get_name(c, handle2, &name2));

        ASSERT_MEMEQ_NN(name1->name, name1->size, name2->name, name2->size);
}

static void check_policy_secret(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        _cleanup_(tpm2_handle_freep) Tpm2Handle *session = NULL;
        ASSERT_OK(tpm2_make_policy_session(c, /* primary= */ NULL, /* encryption_session= */ NULL, &session));

        _cleanup_(Esys_Freep) TPM2B_DIGEST *digest = NULL;
        ASSERT_OK(tpm2_policy_secret(c, /* auth_session= */ NULL, session, &TPM2_HANDLE_RH_ENDORSEMENT, /* policy_ref= */ NULL, &digest));
        ASSERT_TRUE(digest_check(digest, "837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa"));

        session = tpm2_handle_free(session);
        ASSERT_OK(tpm2_make_policy_session(c, /* primary= */ NULL, /* encryption_session= */ NULL, &session));

        const char *s = "foo";

        _cleanup_(Esys_Freep) TPM2B_DIGEST *digest2 = NULL;
        TPM2B_NONCE ref = TPM2B_NONCE_MAKE(s, strlen(s));
        ASSERT_OK(tpm2_policy_secret(c, /* auth_session= */ NULL, session, &TPM2_HANDLE_RH_OWNER, &ref, &digest2));
        ASSERT_TRUE(digest_check(digest2, "62fd94980db2a746545cab626e9df21a1d0f00472f637d4bf567026e40a6ebed"));
}

static void check_best_attestation_key_template(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        TPMT_PUBLIC template;
        ASSERT_OK(tpm2_get_best_attestation_key_template(c, &template));

        ASSERT_TRUE(IN_SET(template.type, TPM2_ALG_RSA, TPM2_ALG_ECC));
        ASSERT_TRUE(IN_SET(template.nameAlg, TPM2_ALG_SHA256, TPM2_ALG_SHA384));
        ASSERT_EQ(template.objectAttributes, TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_SIGN_ENCRYPT);
        ASSERT_EQ(template.parameters.asymDetail.symmetric.algorithm, TPM2_ALG_NULL);
        ASSERT_NE(template.parameters.asymDetail.scheme.scheme, TPM2_ALG_NULL);
        ASSERT_TRUE(IN_SET(template.parameters.asymDetail.scheme.details.anySig.hashAlg, TPM2_ALG_SHA256, TPM2_ALG_SHA384));

        if (template.type == TPM2_ALG_RSA) {
                ASSERT_TRUE(IN_SET(template.parameters.rsaDetail.scheme.scheme, TPM2_ALG_RSASSA, TPM2_ALG_RSAPSS));
                ASSERT_TRUE(IN_SET(template.parameters.rsaDetail.keyBits, 2048, 3072));
        } else {
                ASSERT_EQ(template.parameters.eccDetail.scheme.scheme, TPM2_ALG_ECDSA);
                ASSERT_TRUE(IN_SET(template.parameters.eccDetail.curveID, TPM2_ECC_NIST_P256, TPM2_ECC_NIST_P384));
        }
}

TEST(tpm2_tpmt_signature_to_pem) {
        DEFINE_HEX_PTR(rsa,
                       "dc3d4338b3a20f081f2204c54c0ddfd633fba8e49c2029d6612d1412e3204344fc64ee4b9ce9f4d37d0efe2637291643bbedea8e3af30f9396db7c33d02f7cf6"
                       "ab8d2a668b6610092507370b9eebf4f044e248b89af6474085250d47de3cb40825f49d85a829df7915e6956bb48ad92a5765423698a13ee847c0edc1a25675bf"
                       "e058c04992bc662c8734fc8a4dfc8276593cf3538e123a06e41b74ee012f7f7bca5d672cf3183d08e17eae0f9798455682902122bbbee3d76c89a851485c3461"
                       "1158ec1a3abfc088753896d6739758ac99548df1b53ed0552789c5a007d75917aa680f2610117479544d13ae9234f14349d37a833999a43c9db4b16c26d0fb31");

        TPMT_SIGNATURE rsa_sig = {
                .sigAlg = TPM2_ALG_RSAPSS,
                .signature.rsapss = {
                        .hash = TPM2_ALG_SHA256,
                        .sig = TPM2B_PUBLIC_KEY_RSA_MAKE(rsa, rsa_len),
                },
        };

        _cleanup_free_ char *rsa_pem = NULL;
        ASSERT_OK(tpm2_tpmt_signature_to_pem(&rsa_sig, &rsa_pem));
        ASSERT_STREQ(rsa_pem,
                     "-----BEGIN RSA SIGNATURE-----\n"
                     "3D1DOLOiDwgfIgTFTA3f1jP7qOScICnWYS0UEuMgQ0T8ZO5LnOn0030O/iY3KRZD\n"
                     "u+3qjjrzD5OW23wz0C989quNKmaLZhAJJQc3C57r9PBE4ki4mvZHQIUlDUfePLQI\n"
                     "JfSdhagp33kV5pVrtIrZKldlQjaYoT7oR8DtwaJWdb/gWMBJkrxmLIc0/IpN/IJ2\n"
                     "WTzzU44SOgbkG3TuAS9/e8pdZyzzGD0I4X6uD5eYRVaCkCEiu77j12yJqFFIXDRh\n"
                     "EVjsGjq/wIh1OJbWc5dYrJlUjfG1PtBVJ4nFoAfXWReqaA8mEBF0eVRNE66SNPFD\n"
                     "SdN6gzmZpDydtLFsJtD7MQ==\n"
                     "-----END RSA SIGNATURE-----\n");

        DEFINE_HEX_PTR(ecc_r, "d9eb686422a6fb9a64a5cf9806495d7e787f11b77f5f5928680c02558a2467ec526f04a9745dc4f196248dd2198a17d4");
        DEFINE_HEX_PTR(ecc_s, "8e9f92622c4cd4c00ae4c551feecbc4e0cc5b321e023acf6f8b67f9075ecac5c9cea3cd1b6d76055a46c20ecd080d2cf");

        TPMT_SIGNATURE ecc_sig = {
                .sigAlg = TPM2_ALG_ECDSA,
                .signature.ecdsa = {
                        .hash = TPM2_ALG_SHA384,
                        .signatureR = TPM2B_ECC_PARAMETER_MAKE(ecc_r, ecc_r_len),
                        .signatureS = TPM2B_ECC_PARAMETER_MAKE(ecc_s, ecc_s_len),
                },
        };

        _cleanup_free_ char *ecc_pem = NULL;
        ASSERT_OK(tpm2_tpmt_signature_to_pem(&ecc_sig, &ecc_pem));
        ASSERT_STREQ(ecc_pem,
                     "-----BEGIN ECDSA SIGNATURE-----\n"
                     "MGYCMQDZ62hkIqb7mmSlz5gGSV1+eH8Rt39fWShoDAJViiRn7FJvBKl0XcTxliSN\n"
                     "0hmKF9QCMQCOn5JiLEzUwArkxVH+7LxODMWzIeAjrPb4tn+QdeysXJzqPNG212BV\n"
                     "pGwg7NCA0s8=\n"
                     "-----END ECDSA SIGNATURE-----\n");
}

TEST(tpm2_tpmt_public_to_pem) {
        DEFINE_HEX_PTR(rsa,
                       "615fc18fec08de00721ae55823d2e2c631fe3d7cb2bd7117a40d9be3cd7623c386db5c60ebcdccca39443c1203297f91b59945544efc7977e16e202e5938a37b"
                       "ae31ee0b7e5249fe7f76f36c94428b3e0f0d53b730270dbb44b3c007a0b45733018f1d8feba462a5e67c7b87a5b913e4a606e105f97828732491686be253d0d7"
                       "f20ad3450ae7b86fe36a7163013487c2659fe56420623241edbd1ecc9c6d2443143a4db68f6c449008e8b4fec5ad5b56598ffd22f67d317e46e4c48e693c38ee"
                       "389886b1084e51cfe56408e7e8eee1ab65615d36aff585e25fb198df519b961054b6cfae85717ba387c597146f4d36e548101409a1ceddf321571d3364c968ef");

        TPMT_PUBLIC rsa_public = {
                .type = TPM2_ALG_RSA,
                .nameAlg = TPM2_ALG_SHA256,
                .objectAttributes =
                        TPMA_OBJECT_FIXEDTPM |
                        TPMA_OBJECT_FIXEDPARENT |
                        TPMA_OBJECT_SENSITIVEDATAORIGIN |
                        TPMA_OBJECT_USERWITHAUTH |
                        TPMA_OBJECT_ADMINWITHPOLICY |
                        TPMA_OBJECT_RESTRICTED |
                        TPMA_OBJECT_SIGN_ENCRYPT,
                .parameters.rsaDetail = {
                        .symmetric.algorithm = TPM2_ALG_NULL,
                        .scheme = {
                                .scheme = TPM2_ALG_RSAPSS,
                                .details.rsapss.hashAlg = TPM2_ALG_SHA256,
                        },
                        .keyBits = 2048,
                        .exponent = 0,
                },
                .unique.rsa = TPM2B_PUBLIC_KEY_RSA_MAKE(rsa, rsa_len),
        };

        _cleanup_free_ char *rsa_pem = NULL;
        ASSERT_OK(tpm2_tpmt_public_to_pem(&rsa_public, &rsa_pem));
        ASSERT_STREQ(rsa_pem,
                     "-----BEGIN PUBLIC KEY-----\n"
                     "MIIBITANBgkqhkiG9w0BAQEFAAOCAQ4AMIIBCQKCAQBhX8GP7AjeAHIa5Vgj0uLG\n"
                     "Mf49fLK9cRekDZvjzXYjw4bbXGDrzczKOUQ8EgMpf5G1mUVUTvx5d+FuIC5ZOKN7\n"
                     "rjHuC35SSf5/dvNslEKLPg8NU7cwJw27RLPAB6C0VzMBjx2P66RipeZ8e4eluRPk\n"
                     "pgbhBfl4KHMkkWhr4lPQ1/IK00UK57hv42pxYwE0h8Jln+VkIGIyQe29HsycbSRD\n"
                     "FDpNto9sRJAI6LT+xa1bVlmP/SL2fTF+RuTEjmk8OO44mIaxCE5Rz+VkCOfo7uGr\n"
                     "ZWFdNq/1heJfsZjfUZuWEFS2z66FcXujh8WXFG9NNuVIEBQJoc7d8yFXHTNkyWjv\n"
                     "AgMBAAE=\n"
                     "-----END PUBLIC KEY-----\n");

        DEFINE_HEX_PTR(ecc_x, "6381d4a6aebcc46d5968efa80665820ed8b2ea8069e62ddfa28130f7a823620bf44e0779e2b9fe18c9f8b783800e7c2c");
        DEFINE_HEX_PTR(ecc_y, "473fcbe01831c3be463dcc0093a34eb8196e095671bc10e38e0c8fb3ae459c50a408dfe45142fada5fc29bee6580c51e");

        TPMT_PUBLIC ecc_public = {
                .type = TPM2_ALG_ECC,
                .nameAlg = TPM2_ALG_SHA384,
                .objectAttributes =
                        TPMA_OBJECT_FIXEDTPM |
                        TPMA_OBJECT_FIXEDPARENT |
                        TPMA_OBJECT_SENSITIVEDATAORIGIN |
                        TPMA_OBJECT_USERWITHAUTH |
                        TPMA_OBJECT_ADMINWITHPOLICY |
                        TPMA_OBJECT_RESTRICTED |
                        TPMA_OBJECT_SIGN_ENCRYPT,
                .parameters.eccDetail = {
                        .symmetric.algorithm = TPM2_ALG_NULL,
                        .scheme = {
                                .scheme = TPM2_ALG_ECDSA,
                                .details.ecdsa.hashAlg = TPM2_ALG_SHA384,
                        },
                        .curveID = TPM2_ECC_NIST_P384,
                        .kdf.scheme = TPM2_ALG_NULL,
                },
                .unique.ecc = {
                        .x = TPM2B_ECC_PARAMETER_MAKE(ecc_x, ecc_x_len),
                        .y = TPM2B_ECC_PARAMETER_MAKE(ecc_y, ecc_y_len),
                },
        };

        _cleanup_free_ char *ecc_pem = NULL;
        ASSERT_OK(tpm2_tpmt_public_to_pem(&ecc_public, &ecc_pem));
        ASSERT_STREQ(ecc_pem,
                     "-----BEGIN PUBLIC KEY-----\n"
                     "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEY4HUpq68xG1ZaO+oBmWCDtiy6oBp5i3f\n"
                     "ooEw96gjYgv0Tgd54rn+GMn4t4OADnwsRz/L4Bgxw75GPcwAk6NOuBluCVZxvBDj\n"
                     "jgyPs65FnFCkCN/kUUL62l/Cm+5lgMUe\n"
                     "-----END PUBLIC KEY-----\n");
}

TEST(tpm2_tpmt_signature_to_json) {
        TPMT_SIGNATURE rsa_sig = {
                .sigAlg = TPM2_ALG_RSAPSS,
                .signature.rsapss = {
                        .hash = TPM2_ALG_SHA256,
                        .sig = {
                                .size = 256,
                        },
                },
        };
        assert(sizeof(rsa_sig.signature.rsapss.sig.buffer) >= 256);
        random_bytes(rsa_sig.signature.rsapss.sig.buffer, 256);

        _cleanup_free_ char *h_rsa = hexmem(rsa_sig.signature.rsapss.sig.buffer, 256);
        ASSERT_NOT_NULL(h_rsa);

        _cleanup_free_ char *rsa_expected = NULL;
        ASSERT_OK(asprintf(&rsa_expected, "{\"sigAlg\":\"RSAPSS\",\"signature\":{\"hash\":\"SHA256\",\"sig\":\"%s\"}}", h_rsa));

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *rsav = NULL;
        ASSERT_OK(tpm2_tpmt_signature_to_json(&rsa_sig, &rsav));

        _cleanup_free_ char *rsa_json = NULL;
        ASSERT_OK(sd_json_variant_format(rsav, /* flags= */ 0, &rsa_json));
        ASSERT_STREQ(rsa_json, rsa_expected);

        DEFINE_HEX_PTR(ecc_r, "d9eb686422a6fb9a64a5cf9806495d7e787f11b77f5f5928680c02558a2467ec526f04a9745dc4f196248dd2198a17d4");
        DEFINE_HEX_PTR(ecc_s, "8e9f92622c4cd4c00ae4c551feecbc4e0cc5b321e023acf6f8b67f9075ecac5c9cea3cd1b6d76055a46c20ecd080d2cf");

        TPMT_SIGNATURE ecc_sig = {
                .sigAlg = TPM2_ALG_ECDSA,
                .signature.ecdsa = {
                        .hash = TPM2_ALG_SHA384,
                        .signatureR = TPM2B_ECC_PARAMETER_MAKE(ecc_r, ecc_r_len),
                        .signatureS = TPM2B_ECC_PARAMETER_MAKE(ecc_s, ecc_s_len),
                },
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *eccv = NULL;
        ASSERT_OK(tpm2_tpmt_signature_to_json(&ecc_sig, &eccv));

        _cleanup_free_ char *ecc_json = NULL;
        ASSERT_OK(sd_json_variant_format(eccv, /* flags= */ 0, &ecc_json));
        ASSERT_STREQ(ecc_json, "{\"sigAlg\":\"ECDSA\",\"signature\":{\"hash\":\"SHA384\",\"signatureR\":\"d9eb686422a6fb9a64a5cf9806495d7e787f11b77f5f5928680c02558a2467ec526f04a9745dc4f196248dd2198a17d4\",\"signatureS\":\"8e9f92622c4cd4c00ae4c551feecbc4e0cc5b321e023acf6f8b67f9075ecac5c9cea3cd1b6d76055a46c20ecd080d2cf\"}}");
}

TEST(tpm2_attest_info_to_json) {
        TPMT_SIG_SCHEME scheme1 = {
                .scheme = TPM2_ALG_RSAPSS,
                .details.rsapss.hashAlg = TPM2_ALG_SHA256,
        };

        DEFINE_HEX_PTR(signer1, "000b8f80817492905f8b4014186c828a5e0191d5146c70e644af0605e2cdd2093bfd");
        TPML_PCR_SELECTION pcrs;
        tpm2_tpml_pcr_selection_from_mask(64191, TPM2_ALG_SHA256, &pcrs);
        DEFINE_HEX_PTR(pcr_digest, "4cdecd069d7522065dfa70e6d31292fe87ee99d0053d5582abddb2a6b5c2640c");

        TPMS_ATTEST attest1 = {
                .magic = TPM2_GENERATED_VALUE,
                .type = TPM2_ST_ATTEST_QUOTE,
                .qualifiedSigner = TPM2B_NAME_MAKE(signer1, signer1_len),
                .clockInfo = {
                        .clock = 8726451,
                        .resetCount = 72,
                        .restartCount = 0,
                        .safe = TPM2_YES,
                },
                .firmwareVersion = 4294967300,
                .attested.quote = {
                        .pcrSelect = pcrs,
                        .pcrDigest = TPM2B_DIGEST_MAKE(pcr_digest, pcr_digest_len),
                },
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v1 = NULL;
        ASSERT_OK(tpm2_attest_info_to_json(&scheme1, &attest1, &v1));

        _cleanup_free_ char *json1 = NULL;
        ASSERT_OK(sd_json_variant_format(v1, /* flags= */ 0, &json1));
        ASSERT_STREQ(json1, "{\"sig_scheme\":{\"scheme\":\"RSAPSS\",\"details\":{\"hashAlg\":\"SHA256\"}},\"attest\":{\"magic\":\"VALUE\",\"type\":\"ATTEST_QUOTE\",\"qualifiedSigner\":\"000b8f80817492905f8b4014186c828a5e0191d5146c70e644af0605e2cdd2093bfd\",\"extraData\":\"\",\"clockInfo\":{\"clock\":8726451,\"resetCount\":72,\"restartCount\":0,\"safe\":\"YES\"},\"firmwareVersion\":4294967300,\"attested\":{\"pcrSelect\":[{\"hash\":\"SHA256\",\"pcrSelect\":[0,1,2,3,4,5,7,9,11,12,13,14,15]}],\"pcrDigest\":\"4cdecd069d7522065dfa70e6d31292fe87ee99d0053d5582abddb2a6b5c2640c\"}}}");

        TPMT_SIG_SCHEME scheme2 = {
                .scheme = TPM2_ALG_ECDSA,
                .details.ecdsa.hashAlg = TPM2_ALG_SHA384,
        };

        DEFINE_HEX_PTR(signer2, "000cf8d4b1e869e68f96f37b3cbe1106fd5566fa2de9ffbe3ab5a7b9a3193e10e35e7072bd7c3d3c4d081c931511e7aa5166");
        DEFINE_HEX_PTR(extra_data, "000b7c88777e5165ac16f59fb7f74c6d54a2f77a2266974d6f811f2d4ee575203667");
        DEFINE_HEX_PTR(nv_name, "000b743f1f9cf4b7e7f0e4e5d234d72310b4661c2b30d51801c8096e104325ccce9d");
        DEFINE_HEX_PTR(nv_contents, "aefb5cd55ce0546baacb0ed96440eb796a0f10091f5c22b3c3b1d207ed338c7e");

        TPMS_ATTEST attest2 = {
                .magic = TPM2_GENERATED_VALUE,
                .type = TPM2_ST_ATTEST_NV,
                .qualifiedSigner = TPM2B_NAME_MAKE(signer2, signer2_len),
                .extraData = TPM2B_DATA_MAKE(extra_data, extra_data_len),
                .clockInfo = {
                        .clock = 25924398,
                        .resetCount = 151,
                        .restartCount = 1,
                        .safe = TPM2_YES,
                },
                .firmwareVersion = 8589934602,
                .attested.nv = {
                        .indexName = TPM2B_NAME_MAKE(nv_name, nv_name_len),
                        .offset = 0,
                        .nvContents = TPM2B_MAX_NV_BUFFER_MAKE(nv_contents, nv_contents_len),
                },
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v2 = NULL;
        ASSERT_OK(tpm2_attest_info_to_json(&scheme2, &attest2, &v2));

        _cleanup_free_ char *json2 = NULL;
        ASSERT_OK(sd_json_variant_format(v2, /* flags= */ 0, &json2));
        ASSERT_STREQ(json2, "{\"sig_scheme\":{\"scheme\":\"ECDSA\",\"details\":{\"hashAlg\":\"SHA384\"}},\"attest\":{\"magic\":\"VALUE\",\"type\":\"ATTEST_NV\",\"qualifiedSigner\":\"000cf8d4b1e869e68f96f37b3cbe1106fd5566fa2de9ffbe3ab5a7b9a3193e10e35e7072bd7c3d3c4d081c931511e7aa5166\",\"extraData\":\"000b7c88777e5165ac16f59fb7f74c6d54a2f77a2266974d6f811f2d4ee575203667\",\"clockInfo\":{\"clock\":25924398,\"resetCount\":151,\"restartCount\":1,\"safe\":\"YES\"},\"firmwareVersion\":8589934602,\"attested\":{\"indexName\":\"000b743f1f9cf4b7e7f0e4e5d234d72310b4661c2b30d51801c8096e104325ccce9d\",\"offset\":0,\"nvContents\":\"aefb5cd55ce0546baacb0ed96440eb796a0f10091f5c22b3c3b1d207ed338c7e\"}}}");

        /* A TPM2_Certify attestation of a loaded object, e.g. the SRK. */
        TPMT_SIG_SCHEME scheme3 = {
                .scheme = TPM2_ALG_ECDSA,
                .details.ecdsa.hashAlg = TPM2_ALG_SHA256,
        };

        DEFINE_HEX_PTR(object_name, "000b2b4b1bd1d5c1a8cfe3a2c7cb46bc5ca8a1a7a6bd7a2dc8df31a5b26f6a1b6d44");
        DEFINE_HEX_PTR(qualified_name, "000b5b6a9d3dd7e7b3bb9f7c7a4e2b1ac6b9a3fd3c2b6f1e8a0d9c7b5a4f3e2d1c0b");

        TPMS_ATTEST attest3 = {
                .magic = TPM2_GENERATED_VALUE,
                .type = TPM2_ST_ATTEST_CERTIFY,
                .qualifiedSigner = TPM2B_NAME_MAKE(signer1, signer1_len),
                .extraData = TPM2B_DATA_MAKE(extra_data, extra_data_len),
                .clockInfo = {
                        .clock = 25924400,
                        .resetCount = 151,
                        .restartCount = 1,
                        .safe = TPM2_YES,
                },
                .firmwareVersion = 8589934602,
                .attested.certify = {
                        .name = TPM2B_NAME_MAKE(object_name, object_name_len),
                        .qualifiedName = TPM2B_NAME_MAKE(qualified_name, qualified_name_len),
                },
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v3 = NULL;
        ASSERT_OK(tpm2_attest_info_to_json(&scheme3, &attest3, &v3));

        _cleanup_free_ char *json3 = NULL;
        ASSERT_OK(sd_json_variant_format(v3, /* flags= */ 0, &json3));
        ASSERT_STREQ(json3, "{\"sig_scheme\":{\"scheme\":\"ECDSA\",\"details\":{\"hashAlg\":\"SHA256\"}},\"attest\":{\"magic\":\"VALUE\",\"type\":\"ATTEST_CERTIFY\",\"qualifiedSigner\":\"000b8f80817492905f8b4014186c828a5e0191d5146c70e644af0605e2cdd2093bfd\",\"extraData\":\"000b7c88777e5165ac16f59fb7f74c6d54a2f77a2266974d6f811f2d4ee575203667\",\"clockInfo\":{\"clock\":25924400,\"resetCount\":151,\"restartCount\":1,\"safe\":\"YES\"},\"firmwareVersion\":8589934602,\"attested\":{\"name\":\"000b2b4b1bd1d5c1a8cfe3a2c7cb46bc5ca8a1a7a6bd7a2dc8df31a5b26f6a1b6d44\",\"qualifiedName\":\"000b5b6a9d3dd7e7b3bb9f7c7a4e2b1ac6b9a3fd3c2b6f1e8a0d9c7b5a4f3e2d1c0b\"}}}");
}

TEST(tpm2_tpmt_public_to_json) {
        const char *rsa_h =
                        "615fc18fec08de00721ae55823d2e2c631fe3d7cb2bd7117a40d9be3cd7623c386db5c60ebcdccca39443c1203297f91b59945544efc7977e16e202e5938a37b"
                        "ae31ee0b7e5249fe7f76f36c94428b3e0f0d53b730270dbb44b3c007a0b45733018f1d8feba462a5e67c7b87a5b913e4a606e105f97828732491686be253d0d7"
                        "f20ad3450ae7b86fe36a7163013487c2659fe56420623241edbd1ecc9c6d2443143a4db68f6c449008e8b4fec5ad5b56598ffd22f67d317e46e4c48e693c38ee"
                        "389886b1084e51cfe56408e7e8eee1ab65615d36aff585e25fb198df519b961054b6cfae85717ba387c597146f4d36e548101409a1ceddf321571d3364c968ef";
        DEFINE_HEX_PTR(rsa, rsa_h);

        TPMT_PUBLIC rsa_public = {
                .type = TPM2_ALG_RSA,
                .nameAlg = TPM2_ALG_SHA256,
                .objectAttributes =
                        TPMA_OBJECT_FIXEDTPM |
                        TPMA_OBJECT_FIXEDPARENT |
                        TPMA_OBJECT_SENSITIVEDATAORIGIN |
                        TPMA_OBJECT_USERWITHAUTH |
                        TPMA_OBJECT_ADMINWITHPOLICY |
                        TPMA_OBJECT_RESTRICTED |
                        TPMA_OBJECT_SIGN_ENCRYPT,
                .parameters.rsaDetail = {
                        .symmetric.algorithm = TPM2_ALG_NULL,
                        .scheme = {
                                .scheme = TPM2_ALG_RSAPSS,
                                .details.rsapss.hashAlg = TPM2_ALG_SHA256,
                        },
                        .keyBits = 2048,
                        .exponent = 0,
                },
                .unique.rsa = TPM2B_PUBLIC_KEY_RSA_MAKE(rsa, rsa_len),
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *rsav = NULL;
        ASSERT_OK(tpm2_tpmt_public_to_json(&rsa_public, &rsav));

        _cleanup_free_ char *rsa_json = NULL;
        ASSERT_OK(sd_json_variant_format(rsav, /* flags= */ 0, &rsa_json));

        _cleanup_free_ char *rsa_expected = NULL;
        ASSERT_OK(asprintf(&rsa_expected, "{\"type\":\"RSA\",\"nameAlg\":\"SHA256\",\"objectAttributes\":327922,\"authPolicy\":\"\",\"parameters\":{\"symmetric\":{\"algorithm\":\"NULL\"},\"scheme\":{\"scheme\":\"RSAPSS\",\"details\":{\"hashAlg\":\"SHA256\"}},\"keyBits\":2048,\"exponent\":0},\"unique\":\"%s\"}", rsa_h));

        ASSERT_STREQ(rsa_json, rsa_expected);

        DEFINE_HEX_PTR(ecc_x, "6381d4a6aebcc46d5968efa80665820ed8b2ea8069e62ddfa28130f7a823620bf44e0779e2b9fe18c9f8b783800e7c2c");
        DEFINE_HEX_PTR(ecc_y, "473fcbe01831c3be463dcc0093a34eb8196e095671bc10e38e0c8fb3ae459c50a408dfe45142fada5fc29bee6580c51e");

        TPMT_PUBLIC ecc_public = {
                .type = TPM2_ALG_ECC,
                .nameAlg = TPM2_ALG_SHA384,
                .objectAttributes =
                        TPMA_OBJECT_FIXEDTPM |
                        TPMA_OBJECT_FIXEDPARENT |
                        TPMA_OBJECT_SENSITIVEDATAORIGIN |
                        TPMA_OBJECT_USERWITHAUTH |
                        TPMA_OBJECT_ADMINWITHPOLICY |
                        TPMA_OBJECT_RESTRICTED |
                        TPMA_OBJECT_SIGN_ENCRYPT,
                .parameters.eccDetail = {
                        .symmetric.algorithm = TPM2_ALG_NULL,
                        .scheme = {
                                .scheme = TPM2_ALG_ECDSA,
                                .details.ecdsa.hashAlg = TPM2_ALG_SHA384,
                        },
                        .curveID = TPM2_ECC_NIST_P384,
                        .kdf.scheme = TPM2_ALG_NULL,
                },
                .unique.ecc = {
                        .x = TPM2B_ECC_PARAMETER_MAKE(ecc_x, ecc_x_len),
                        .y = TPM2B_ECC_PARAMETER_MAKE(ecc_y, ecc_y_len),
                },
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *eccv = NULL;
        ASSERT_OK(tpm2_tpmt_public_to_json(&ecc_public, &eccv));

        _cleanup_free_ char *ecc_json = NULL;
        ASSERT_OK(sd_json_variant_format(eccv, /* flags= */ 0, &ecc_json));
        ASSERT_STREQ(ecc_json, "{\"type\":\"ECC\",\"nameAlg\":\"SHA384\",\"objectAttributes\":327922,\"authPolicy\":\"\",\"parameters\":{\"symmetric\":{\"algorithm\":\"NULL\"},\"scheme\":{\"scheme\":\"ECDSA\",\"details\":{\"hashAlg\":\"SHA384\"}},\"curveID\":\"NIST_P384\",\"kdf\":{\"scheme\":\"NULL\"}},\"unique\":{\"x\":\"6381d4a6aebcc46d5968efa80665820ed8b2ea8069e62ddfa28130f7a823620bf44e0779e2b9fe18c9f8b783800e7c2c\",\"y\":\"473fcbe01831c3be463dcc0093a34eb8196e095671bc10e38e0c8fb3ae459c50a408dfe45142fada5fc29bee6580c51e\"}}");

        /* A storage key, as generated from the SRK template: no signing scheme, but a symmetric algorithm. */
        DEFINE_HEX_PTR(srk_x, "4d3a0f97c5c8a7a1c4e5b1d9f23c7e8a0b6d4f1a2c3e5b7d9f1a3c5e7b9d1f3a");
        DEFINE_HEX_PTR(srk_y, "9b1c3e5a7d9f1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d");

        TPMT_PUBLIC srk_public = {
                .type = TPM2_ALG_ECC,
                .nameAlg = TPM2_ALG_SHA256,
                .objectAttributes =
                        TPMA_OBJECT_FIXEDTPM |
                        TPMA_OBJECT_FIXEDPARENT |
                        TPMA_OBJECT_SENSITIVEDATAORIGIN |
                        TPMA_OBJECT_USERWITHAUTH |
                        TPMA_OBJECT_NODA |
                        TPMA_OBJECT_RESTRICTED |
                        TPMA_OBJECT_DECRYPT,
                .parameters.eccDetail = {
                        .symmetric = {
                                .algorithm = TPM2_ALG_AES,
                                .keyBits.sym = 128,
                                .mode.sym = TPM2_ALG_CFB,
                        },
                        .scheme.scheme = TPM2_ALG_NULL,
                        .curveID = TPM2_ECC_NIST_P256,
                        .kdf.scheme = TPM2_ALG_NULL,
                },
                .unique.ecc = {
                        .x = TPM2B_ECC_PARAMETER_MAKE(srk_x, srk_x_len),
                        .y = TPM2B_ECC_PARAMETER_MAKE(srk_y, srk_y_len),
                },
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *srkv = NULL;
        ASSERT_OK(tpm2_tpmt_public_to_json(&srk_public, &srkv));

        _cleanup_free_ char *srk_json = NULL;
        ASSERT_OK(sd_json_variant_format(srkv, /* flags= */ 0, &srk_json));
        ASSERT_STREQ(srk_json, "{\"type\":\"ECC\",\"nameAlg\":\"SHA256\",\"objectAttributes\":197746,\"authPolicy\":\"\",\"parameters\":{\"symmetric\":{\"algorithm\":\"AES\",\"keyBits\":128,\"mode\":\"CFB\"},\"scheme\":{\"scheme\":\"NULL\",\"details\":null},\"curveID\":\"NIST_P256\",\"kdf\":{\"scheme\":\"NULL\"}},\"unique\":{\"x\":\"4d3a0f97c5c8a7a1c4e5b1d9f23c7e8a0b6d4f1a2c3e5b7d9f1a3c5e7b9d1f3a\",\"y\":\"9b1c3e5a7d9f1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d\"}}");
}

TEST(tpm2_tpms_nv_public_to_json) {
        DEFINE_HEX_PTR(policy, "c0f52d0be7f6c1666d90a181a99a74b99c5e0bfd00bc52cc27ae0e66d89afcf5");

        TPMS_NV_PUBLIC nv_public = {
                .nvIndex = 0x01d10202,
                .nameAlg = TPM2_ALG_SHA256,
                .attributes =
                        TPMA_NV_CLEAR_STCLEAR |
                        TPMA_NV_ORDERLY |
                        TPMA_NV_POLICYWRITE |
                        TPMA_NV_OWNERREAD |
                        TPMA_NV_AUTHREAD |
                        TPMA_NV_WRITTEN |
                        (TPM2_NT_EXTEND << TPMA_NV_TPM2_NT_SHIFT),
                .authPolicy = TPM2B_DIGEST_MAKE(policy, policy_len),
                .dataSize = 32,
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        ASSERT_OK(tpm2_tpms_nv_public_to_json(&nv_public, &v));

        _cleanup_free_ char *json = NULL;
        ASSERT_OK(sd_json_variant_format(v, /* flags= */ 0, &json));
        ASSERT_STREQ(json, "{\"nvIndex\":30474754,\"nameAlg\":\"SHA256\",\"attributes\":738590792,\"authPolicy\":\"c0f52d0be7f6c1666d90a181a99a74b99c5e0bfd00bc52cc27ae0e66d89afcf5\",\"dataSize\":32}");
}

TEST(tpm2_pcr_value_to_json) {
        DEFINE_HEX_PTR(digest1, "2124793cbbe60c3a8637d3b84a5d054e87c351e1469a285acc04755e8b204dec");

        Tpm2PCRValue pcr_value1 = {
                .index = 11,
                .hash = TPM2_ALG_SHA256,
                .value = TPM2B_DIGEST_MAKE(digest1, digest1_len),
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v1 = NULL;
        ASSERT_OK(tpm2_pcr_value_to_json(&pcr_value1, &v1));

        _cleanup_free_ char *json1 = NULL;
        ASSERT_OK(sd_json_variant_format(v1, /* flags= */ 0, &json1));
        ASSERT_STREQ(json1, "{\"pcr\":11,\"hashAlg\":\"SHA256\",\"digest\":\"2124793cbbe60c3a8637d3b84a5d054e87c351e1469a285acc04755e8b204dec\"}");

        DEFINE_HEX_PTR(digest2, "f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8");

        Tpm2PCRValue pcr_value2 = {
                .index = 0,
                .hash = TPM2_ALG_SHA1,
                .value = TPM2B_DIGEST_MAKE(digest2, digest2_len),
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v2 = NULL;
        ASSERT_OK(tpm2_pcr_value_to_json(&pcr_value2, &v2));

        _cleanup_free_ char *json2 = NULL;
        ASSERT_OK(sd_json_variant_format(v2, /* flags= */ 0, &json2));
        ASSERT_STREQ(json2, "{\"pcr\":0,\"hashAlg\":\"SHA1\",\"digest\":\"f013d66c7f6817d08b7eb2a93e6d0440c1f3e7f8\"}");
}

TEST(tpm2_tpms_tagged_property_to_json) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v1 = NULL;
        TPMS_TAGGED_PROPERTY prop1 = {
                .property = TPM2_PT_PERMANENT,
                .value = TPMA_PERMANENT_LOCKOUTAUTHSET,
        };
        ASSERT_OK(tpm2_tpms_tagged_property_to_json(&prop1, &v1));

        _cleanup_free_ char *json1 = NULL;
        ASSERT_OK(sd_json_variant_format(v1, /* flags= */ 0, &json1));
        ASSERT_STREQ(json1, "{\"property\":\"PERMANENT\",\"value\":4}");

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v2 = NULL;
        TPMS_TAGGED_PROPERTY prop2 = {
                .property = TPM2_PT_LOCKOUT_INTERVAL,
                .value = 7200,
        };
        ASSERT_OK(tpm2_tpms_tagged_property_to_json(&prop2, &v2));

        _cleanup_free_ char *json2 = NULL;
        ASSERT_OK(sd_json_variant_format(v2, /* flags= */ 0, &json2));
        ASSERT_STREQ(json2, "{\"property\":\"LOCKOUT_INTERVAL\",\"value\":7200}");

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v3 = NULL;
        TPMS_TAGGED_PROPERTY prop3 = {
                .property = TPM2_PT_MAX_DIGEST,
                .value = 48,
        };
        ASSERT_OK(tpm2_tpms_tagged_property_to_json(&prop3, &v3));

        _cleanup_free_ char *json3 = NULL;
        ASSERT_OK(sd_json_variant_format(v3, /* flags= */ 0, &json3));
        ASSERT_STREQ(json3, "{\"property\":288,\"value\":48}");
}

TEST(tpm2_tpms_tagged_policy_to_json) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v1 = NULL;
        TPMS_TAGGED_POLICY policy1 = {
                .handle = TPM2_RH_OWNER,
                .policyHash = {
                        .hashAlg = TPM2_ALG_NULL,
                }
        };

        ASSERT_OK(tpm2_tpms_tagged_policy_to_json(&policy1, &v1));

        _cleanup_free_ char *json1 = NULL;
        ASSERT_OK(sd_json_variant_format(v1, /* flags= */ 0, &json1));
        ASSERT_STREQ(json1, "{\"handle\":1073741825,\"policyHash\":{\"hashAlg\":\"NULL\"}}");

        const char policy_hex2[] = "39d64794bd1eba89098fc63aac282c2c4eedf1dee79e4f6b99ca3f57f87d7dfc";
        DEFINE_HEX_PTR(policy_bytes2, policy_hex2);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v2 = NULL;
        TPMS_TAGGED_POLICY policy2 = {
                .handle = TPM2_RH_LOCKOUT,
                .policyHash = {
                        .hashAlg = TPM2_ALG_SHA256,
                },
        };
        ASSERT_EQ(policy_bytes2_len, sizeof(policy2.policyHash.digest.sha256));
        memcpy(&policy2.policyHash.digest.sha256, policy_bytes2, sizeof(policy2.policyHash.digest.sha256));

        ASSERT_OK(tpm2_tpms_tagged_policy_to_json(&policy2, &v2));

        _cleanup_free_ char *json2 = NULL;
        ASSERT_OK(sd_json_variant_format(v2, /* flags= */ 0, &json2));
        _cleanup_free_ char *json2_expected = NULL;
        ASSERT_OK(asprintf(&json2_expected, "{\"handle\":1073741834,\"policyHash\":{\"hashAlg\":\"SHA256\",\"digest\":\"%s\"}}", policy_hex2));
        ASSERT_STREQ(json2, json2_expected);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v3 = NULL;
        TPMS_TAGGED_POLICY policy3 = {
                .handle = TPM2_RH_PLATFORM,
                .policyHash = {
                        .hashAlg = TPM2_ALG_NULL,
                }
        };

        ASSERT_OK(tpm2_tpms_tagged_policy_to_json(&policy3, &v3));

        _cleanup_free_ char *json3 = NULL;
        ASSERT_OK(sd_json_variant_format(v3, /* flags= */ 0, &json3));
        ASSERT_STREQ(json3, "{\"handle\":1073741836,\"policyHash\":{\"hashAlg\":\"NULL\"}}");

        const char policy_hex4[] = "0a6d20fef462389c789b36e42efb94f9f9fd4d0174f0c27e14beff33d1cbdafeef119433117124e77a89b64ec80112f6";
        DEFINE_HEX_PTR(policy_bytes4, policy_hex4);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v4 = NULL;
        TPMS_TAGGED_POLICY policy4 = {
                .handle = TPM2_RH_ENDORSEMENT,
                .policyHash = {
                        .hashAlg = TPM2_ALG_SHA384,
                },
        };
        ASSERT_EQ(policy_bytes4_len, sizeof(policy4.policyHash.digest.sha384));
        memcpy(&policy4.policyHash.digest.sha384, policy_bytes4, sizeof(policy4.policyHash.digest.sha384));

        ASSERT_OK(tpm2_tpms_tagged_policy_to_json(&policy4, &v4));

        _cleanup_free_ char *json4 = NULL;
        ASSERT_OK(sd_json_variant_format(v4, /* flags= */ 0, &json4));
        _cleanup_free_ char *json4_expected = NULL;
        ASSERT_OK(asprintf(&json4_expected, "{\"handle\":1073741835,\"policyHash\":{\"hashAlg\":\"SHA384\",\"digest\":\"%s\"}}", policy_hex4));
        ASSERT_STREQ(json4, json4_expected);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v5 = NULL;
        TPMS_TAGGED_POLICY policy_unsupported = {
                .handle = TPM2_RH_OWNER,
                .policyHash = {
                        .hashAlg = TPM2_ALG_SM3_256,
                }
        };

        ASSERT_ERROR(tpm2_tpms_tagged_policy_to_json(&policy_unsupported, &v5), EINVAL);
}

static void check_attest_common(const TPMS_ATTEST *attest, TPMI_ST_ATTEST type, const TPM2B_DATA *extra_data) {
        ASSERT_EQ(attest->magic, TPM2_GENERATED_VALUE);
        ASSERT_EQ(attest->type, type);
        ASSERT_MEMEQ_NN(attest->extraData.buffer, attest->extraData.size, extra_data->buffer, extra_data->size);
}

static void check_attest_signature(const TPM2B_PUBLIC *public, const TPMT_SIGNATURE *sig) {
        ASSERT_NOT_NULL(sig);
        ASSERT_EQ(sig->sigAlg, public->publicArea.parameters.asymDetail.scheme.scheme);
        ASSERT_EQ(sig->signature.any.hashAlg, public->publicArea.parameters.asymDetail.scheme.details.anySig.hashAlg);
        switch (public->publicArea.parameters.asymDetail.scheme.scheme) {
        case TPM2_ALG_RSAPSS:
                ASSERT_EQ(sig->signature.rsapss.sig.size, public->publicArea.parameters.rsaDetail.keyBits / 8);
                break;
        case TPM2_ALG_RSASSA:
                ASSERT_EQ(sig->signature.rsapss.sig.size, public->publicArea.parameters.rsaDetail.keyBits / 8);
                break;
        case TPM2_ALG_ECDSA: {
                size_t expected_sz;
                switch (public->publicArea.parameters.eccDetail.curveID) {
                case TPM2_ECC_NIST_P256:
                        expected_sz = 32;
                        break;
                case TPM2_ECC_NIST_P384:
                        expected_sz = 48;
                        break;
                default:
                        assert_not_reached();
                }
                ASSERT_EQ(sig->signature.ecdsa.signatureR.size, expected_sz);
                ASSERT_EQ(sig->signature.ecdsa.signatureS.size, expected_sz);
                break;
        }
        default:
                assert_not_reached();
        }

        /* XXX: Probably would be good to verify the actual signature here. We could do that with
         * TPM2_VerifySignature, we would just need to implement that in tpm2-util.c. */
}

static void check_quote(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        TPM2B_PUBLIC template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        ASSERT_OK(tpm2_get_best_attestation_key_template(c, &template.publicArea));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *key = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &key));

        const char *s = "foo";
        TPM2B_DATA data = TPM2B_DATA_MAKE(s, strlen(s));

        TPML_PCR_SELECTION pcrs;
        tpm2_tpml_pcr_selection_from_mask(191, TPM2_ALG_SHA256, &pcrs);

        _cleanup_(Esys_Freep) TPMS_ATTEST *quote = NULL;
        _cleanup_(Esys_Freep) TPMT_SIGNATURE *sig = NULL;
        ASSERT_OK(tpm2_quote(c, /* sign_session= */ NULL, /* audit_session= */ NULL, key, &data, &pcrs, &quote, &sig));

        check_attest_common(quote, TPM2_ST_ATTEST_QUOTE, &data);
        ASSERT_MEMEQ(&quote->attested.quote.pcrSelect, &pcrs, sizeof(pcrs));

        check_attest_signature(&template, sig);
}

static void check_nv_certify(Tpm2Context *c) {
        int r;

        assert(c);

        TEST_LOG_FUNC();

        char payload[16];
        random_bytes(payload, sizeof(payload));
        struct iovec nv_data = IOVEC_MAKE(payload, sizeof(payload));

        TPM2_HANDLE nv_index = 0;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *nv_handle = NULL;
        r = tpm2_define_data_nv_index(c, /* session= */ NULL, /* requested_nv_index= */ 0, &nv_data, &nv_index, &nv_handle);
        if (r < 0) {
                /* Could fail because the index size is greater than the value of TPM2_PT_NV_INDEX_MAX, or
                 * there isn't enough space available. */
                log_notice_errno(r, "Could not allocate NV index, skipping NV certify test: %m");
                return;
        }
        ASSERT_NE(nv_index, 0U);
        ASSERT_NOT_NULL(nv_handle);

        TPMS_NV_PUBLIC nv_public = {
                .nvIndex = nv_index,
                .nameAlg = TPM2_ALG_SHA256,
                .attributes = TPM2_NT_ORDINARY | TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA,
                .dataSize = nv_data.iov_len,
        };

        _cleanup_(Esys_Freep) TPM2B_NAME *nv_name = NULL;
        ASSERT_OK(tpm2_get_name(c, nv_handle, &nv_name));

        TPM2B_PUBLIC template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        ASSERT_OK(tpm2_get_best_attestation_key_template(c, &template.publicArea));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *key = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &key));

        const char *s = "bar";
        TPM2B_DATA data = TPM2B_DATA_MAKE(s, strlen(s));

        _cleanup_(Esys_Freep) TPMS_ATTEST *certify_info = NULL;
        _cleanup_(Esys_Freep) TPMT_SIGNATURE *sig = NULL;
        ASSERT_OK(tpm2_nv_certify(c, /* sign_session= */ NULL, /* auth_session= */ NULL, /* audit_session= */ NULL, key, &nv_public, nv_handle, &data, &certify_info, &sig));

        ASSERT_OK(tpm2_undefine_nv_index(c, /* session= */ NULL, nv_index, nv_handle));

        check_attest_common(certify_info, TPM2_ST_ATTEST_NV, &data);
        ASSERT_MEMEQ_NN(certify_info->attested.nv.indexName.name, certify_info->attested.nv.indexName.size, nv_name->name, nv_name->size);
        ASSERT_EQ(certify_info->attested.nv.offset, 0);
        ASSERT_MEMEQ_NN(certify_info->attested.nv.nvContents.buffer, certify_info->attested.nv.nvContents.size, nv_data.iov_base, nv_data.iov_len);

        check_attest_signature(&template, sig);
}

static void check_certify_unauthorized(
                Tpm2Context *c,
                const Tpm2Handle *srk,
                const Tpm2Handle *key,
                const TPM2B_PUBLIC *template,
                const TPM2B_SENSITIVE_CREATE *sensitive) {

        assert(c);
        assert(srk);
        assert(key);
        assert(template);

        /* Certifying an object we cannot authorize is reported as -EACCES, and the failed command must not
         * spoil the exclusivity of the audit session it runs in. The object is created before the session
         * is started, as any command issued without the session would end its exclusivity, and it is
         * flushed as soon as possible, as TPMs have few slots for transient objects. */
        _cleanup_(tpm2_handle_freep) Tpm2Handle *object = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, template, sensitive, /* ret_public= */ NULL, &object));

        /* ESYS remembers the auth value an object was created with, make it forget, as the signer doesn't
         * know the auth value of an object it finds at the SRK handle either. */
        ASSERT_OK(tpm2_set_auth_binary(c, object, &(TPM2B_AUTH) {}));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *audit_session = NULL;
        ASSERT_OK(tpm2_make_exclusive_audit_session(c, TPM2_ALG_SHA256, &audit_session));

        ASSERT_OK(tpm2_certify(
                        c,
                        /* object_session= */ NULL,
                        /* sign_session= */ NULL,
                        audit_session,
                        srk,
                        key,
                        /* qualifying_data= */ NULL,
                        /* ret_certify_info= */ NULL,
                        /* ret_signature= */ NULL));
        ASSERT_ERROR(tpm2_certify(
                        c,
                        /* object_session= */ NULL,
                        /* sign_session= */ NULL,
                        audit_session,
                        object,
                        key,
                        /* qualifying_data= */ NULL,
                        /* ret_certify_info= */ NULL,
                        /* ret_signature= */ NULL), EACCES);
        object = tpm2_handle_free(object);

        _cleanup_free_ TPMS_ATTEST *audit_info = NULL;
        ASSERT_OK(tpm2_get_session_audit_digest(c, /* eh_session= */ NULL, /* sign_session= */ NULL, audit_session, key, /* qualifying_data= */ NULL, &audit_info, /* ret_signature= */ NULL));
        ASSERT_EQ(audit_info->attested.sessionAudit.exclusiveSession, TPM2_YES);
}

static void check_certify(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        /* Certify the SRK, which check_get_or_create_srk() made sure exists. */
        _cleanup_free_ TPM2B_NAME *srk_name = NULL;
        _cleanup_(tpm2_handle_freep) Tpm2Handle *srk = NULL;
        ASSERT_OK(tpm2_get_or_create_srk(c, /* session= */ NULL, /* ret_public= */ NULL, &srk_name, /* ret_qname= */ NULL, &srk));

        TPM2B_PUBLIC template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        ASSERT_OK(tpm2_get_best_attestation_key_template(c, &template.publicArea));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *key = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &key));

        const char *s = "baz";
        TPM2B_DATA data = TPM2B_DATA_MAKE(s, strlen(s));

        _cleanup_free_ TPMS_ATTEST *certify_info = NULL;
        _cleanup_(Esys_Freep) TPMT_SIGNATURE *sig = NULL;
        ASSERT_OK(tpm2_certify(c, /* object_session= */ NULL, /* sign_session= */ NULL, /* audit_session= */ NULL, srk, key, &data, &certify_info, &sig));

        check_attest_common(certify_info, TPM2_ST_ATTEST_CERTIFY, &data);
        ASSERT_MEMEQ_NN(certify_info->attested.certify.name.name, certify_info->attested.certify.name.size, srk_name->name, srk_name->size);

        check_attest_signature(&template, sig);

        /* Without a signing key the TPM signs with TPM_RH_NULL, i.e. returns the attestation unsigned. */
        _cleanup_free_ TPMS_ATTEST *unsigned_info = NULL;
        _cleanup_(Esys_Freep) TPMT_SIGNATURE *unsigned_sig = NULL;
        ASSERT_OK(tpm2_certify(c, /* object_session= */ NULL, /* sign_session= */ NULL, /* audit_session= */ NULL, srk, /* sign_key= */ NULL, &data, &unsigned_info, &unsigned_sig));

        check_attest_common(unsigned_info, TPM2_ST_ATTEST_CERTIFY, &data);
        ASSERT_MEMEQ_NN(unsigned_info->attested.certify.name.name, unsigned_info->attested.certify.name.size, srk_name->name, srk_name->size);
        ASSERT_NOT_NULL(unsigned_sig);
        ASSERT_EQ(unsigned_sig->sigAlg, TPM2_ALG_NULL);

        /* TPM2_Certify authorizes the certified object in the ADMIN role, hence a password session is not
         * acceptable for an object with adminWithPolicy set, and neither is a wrong auth value. */
        TPM2B_PUBLIC admin_template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        ASSERT_OK(tpm2_get_best_srk_template(c, &admin_template.publicArea));
        admin_template.publicArea.objectAttributes |= TPMA_OBJECT_ADMINWITHPOLICY;
        check_certify_unauthorized(c, srk, key, &admin_template, /* sensitive= */ NULL);

        /* The SRK template sets noDA, so the wrong auth value does not count towards the TPM's dictionary
         * attack protection. */
        TPM2B_PUBLIC auth_template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        ASSERT_OK(tpm2_get_best_srk_template(c, &auth_template.publicArea));
        ASSERT_TRUE(FLAGS_SET(auth_template.publicArea.objectAttributes, TPMA_OBJECT_NODA));

        const char *auth = "secret";
        TPM2B_SENSITIVE_CREATE auth_sensitive = {
                .size = sizeof(TPMS_SENSITIVE_CREATE),
                .sensitive.userAuth = TPM2B_AUTH_MAKE(auth, strlen(auth)),
        };
        check_certify_unauthorized(c, srk, key, &auth_template, &auth_sensitive);
}

static void check_get_session_audit_digest(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        TPM2B_PUBLIC template = {
                .size = sizeof(TPMT_PUBLIC),
        };
        ASSERT_OK(tpm2_get_best_attestation_key_template(c, &template.publicArea));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *key = NULL;
        ASSERT_OK(tpm2_create_primary(c, /* session= */ NULL, ESYS_TR_RH_OWNER, &template, /* sensitive= */ NULL, /* ret_public= */ NULL, &key));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *session = NULL;
        ASSERT_OK(tpm2_make_exclusive_audit_session(c, TPM2_ALG_SHA256, &session));

        /* Use the session */
        TPML_PCR_SELECTION pcrs;
        tpm2_tpml_pcr_selection_from_mask(191, TPM2_ALG_SHA256, &pcrs);
        ASSERT_OK(tpm2_quote(c, /* sign_session= */ NULL, session, key, /* qualifying_data= */ NULL, &pcrs, /* ret_quoted= */ NULL, /* ret_signature= */ NULL));

        const char *s = "foo";
        TPM2B_DATA data = TPM2B_DATA_MAKE(s, strlen(s));

        _cleanup_(Esys_Freep) TPMS_ATTEST *audit_info = NULL;
        _cleanup_(Esys_Freep) TPMT_SIGNATURE *sig = NULL;
        ASSERT_OK(tpm2_get_session_audit_digest(c, /* eh_session= */ NULL, /* sign_session= */ NULL, session, key, &data, &audit_info, &sig));

        check_attest_common(audit_info, TPM2_ST_ATTEST_SESSION_AUDIT, &data);
        ASSERT_EQ(audit_info->attested.sessionAudit.exclusiveSession, TPM2_YES);
        ASSERT_EQ(audit_info->attested.sessionAudit.sessionDigest.size, 32);

        check_attest_signature(&template, sig);
}

/* Exercise the runtime side of the balanced PolicyOR tree: a freshly started policy session has an all-zero
 * policy digest, so make that one of the branches and add enough further ones to push tpm2_policy_or() onto
 * the nested code path. Its result must match the offline calculation. */
static void check_policy_or_tree_runtime(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        _cleanup_(tpm2_handle_freep) Tpm2Handle *session = NULL;
        ASSERT_OK(tpm2_make_policy_session(
                                c,
                                /* primary= */ NULL,
                                /* encryption_session= */ NULL,
                                &session));

        TPM2B_DIGEST branches[65] = {};
        for (size_t i = 0; i < ELEMENTSOF(branches); i++)
                fill_indexed_digest(branches + i, i + 1);
        /* Index 60 maps to a non-zero group on the first two levels, so the nested walk's group remapping is
         * exercised against the TPM. */
        zero(branches[60].buffer);

        _cleanup_(Esys_Freep) TPM2B_DIGEST *tpm_digest = NULL;
        ASSERT_OK(tpm2_policy_or(c, session, branches, ELEMENTSOF(branches), &tpm_digest));

        TPM2B_DIGEST calculated = { .size = SHA256_DIGEST_SIZE };
        ASSERT_OK(tpm2_calculate_policy_or(branches, ELEMENTSOF(branches), &calculated));

        ASSERT_MEMEQ_NN(tpm_digest->buffer, tpm_digest->size, calculated.buffer, calculated.size);

        /* Another fresh session again starts from an all-zero digest. If none of the branches matches it,
         * the leaf lookup must fail with ENOANO, which pcrlock relies on to detect tampering. */
        session = tpm2_handle_free(session);
        ASSERT_OK(tpm2_make_policy_session(
                                c,
                                /* primary= */ NULL,
                                /* encryption_session= */ NULL,
                                &session));

        TPM2B_DIGEST no_match[65];
        for (size_t i = 0; i < ELEMENTSOF(no_match); i++)
                fill_indexed_digest(no_match + i, i + 1);

        _cleanup_(Esys_Freep) TPM2B_DIGEST *no_match_digest = NULL;
        ASSERT_ERROR(tpm2_policy_or(c, session, no_match, ELEMENTSOF(no_match), &no_match_digest), ENOANO);
}

/* Same for the super PCR policy, which chains a PolicyPCR and a (possibly nested) PolicyOR per PCR. We
 * submit the policy to a live session and read the resulting digest back by extending it once more with
 * PolicyAuthValue, which is a pure function of the previous digest. */
static void check_policy_super_pcr_tree(Tpm2Context *c) {
        assert(c);

        TEST_LOG_FUNC();

        /* Read the current value of PCR 16 ("debug"), so the prediction covers the actual TPM state. */
        TPML_PCR_SELECTION selection;
        tpm2_tpml_pcr_selection_from_mask(UINT32_C(1) << 16, TPM2_ALG_SHA256, &selection);

        _cleanup_free_ Tpm2PCRValue *pcr_values = NULL;
        size_t n_pcr_values = 0;
        ASSERT_OK(tpm2_pcr_read(c, &selection, &pcr_values, &n_pcr_values));
        ASSERT_EQ(n_pcr_values, 1u);
        ASSERT_EQ(pcr_values[0].index, 16u);
        ASSERT_EQ(pcr_values[0].hash, TPM2_ALG_SHA256);

        /* 65 alternatives for PCR 16, the first of which is the current value, so the PolicyOR tree is three
         * levels deep. */
        _cleanup_(tpm2_pcr_prediction_done) Tpm2PCRPrediction prediction = {
                .pcrs = UINT32_C(1) << 16,
        };

        for (size_t i = 0; i < 65; i++) {
                _cleanup_free_ Tpm2PCRPredictionResult *result = new0(Tpm2PCRPredictionResult, 1);
                ASSERT_NOT_NULL(result);

                if (i == 0)
                        result->hash[sha256_index()] = pcr_values[0].value;
                else
                        fill_indexed_digest(&result->hash[sha256_index()], i + 1);

                ASSERT_OK(ordered_set_ensure_put(
                                        &prediction.results[16],
                                        &tpm2_pcr_prediction_result_hash_ops,
                                        result));
                TAKE_PTR(result);
        }

        ASSERT_EQ(ordered_set_size(prediction.results[16]), 65u);

        /* Compute the digest the unsealing side pins. */
        TPM2B_DIGEST expected = { .size = SHA256_DIGEST_SIZE };
        ASSERT_OK(tpm2_calculate_policy_super_pcr(&prediction, TPM2_ALG_SHA256, &expected));

        _cleanup_(tpm2_handle_freep) Tpm2Handle *session = NULL;
        ASSERT_OK(tpm2_make_policy_session(
                                c,
                                /* primary= */ NULL,
                                /* encryption_session= */ NULL,
                                &session));
        ASSERT_OK(tpm2_policy_super_pcr(c, session, &prediction, TPM2_ALG_SHA256));

        _cleanup_(Esys_Freep) TPM2B_DIGEST *tpm_digest = NULL;
        ASSERT_OK(tpm2_policy_auth_value(c, session, &tpm_digest));
        ASSERT_OK(tpm2_calculate_policy_auth_value(&expected));

        ASSERT_MEMEQ_NN(tpm_digest->buffer, tpm_digest->size, expected.buffer, expected.size);
}

TEST_RET(tests_which_require_tpm) {
        _cleanup_(tpm2_context_unrefp) Tpm2Context *c = NULL;
        int r = 0;

        if (tpm2_context_new(/* device= */ NULL, &c) < 0)
                return log_tests_skipped("Could not find TPM");

        check_test_parms(c);
        check_supports_alg(c);
        check_supports_command(c);
        check_get_capability_property(c);
        check_get_capability_auth_policy(c);
        check_best_srk_template(c);
        check_get_or_create_srk(c);
        check_seal_unseal(c);
        check_nv_index_read(c);
        check_get_ek_template(c);
#if HAVE_OPENSSL
        check_ek_is_default_primary(c);
        check_ek_matches_profile_cert(c);
#endif
        check_get_or_create_ek(c);
        check_max_data_size(c);
        check_context_saving(c);
        check_saved_context_marshaling(c);
        check_policy_secret(c);
        check_best_attestation_key_template(c);
        check_quote(c);
        check_nv_certify(c);
        check_certify(c);
        check_get_session_audit_digest(c);
        check_policy_or_tree_runtime(c);
        check_policy_super_pcr_tree(c);

#if HAVE_OPENSSL
        r = check_calculate_seal(c);
#endif

        return r;
}

#endif /* HAVE_TPM2 */

DEFINE_TEST_MAIN(LOG_DEBUG);
