/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>
#include <unistd.h>

#include "alloc-util.h"
#include "ask-password-api.h"
#include "conf-parser.h"
#include "constants.h"
#include "crypto-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "glob-util.h"
#include "iovec-util.h"
#include "memory-util.h"
#include "mkdir.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "rm-rf.h"
#include "socket-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

TEST(openssl_pkey_from_pem) {
        DEFINE_HEX_PTR(key_ecc, "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a30444151634451674145726a6e4575424c73496c3972687068777976584e50686a346a426e500a44586e794a304b395579724e6764365335413532542b6f5376746b436a365a726c34685847337741515558706f426c532b7448717452714c35513d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a");
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey_ecc = NULL;
        ASSERT_OK(openssl_pubkey_from_pem(key_ecc, key_ecc_len, &pkey_ecc));

        _cleanup_free_ void *x = NULL, *y = NULL;
        size_t x_len, y_len;
        int curve_id;
        ASSERT_OK(ecc_pkey_to_curve_x_y(pkey_ecc, &curve_id, &x, &x_len, &y, &y_len));
        ASSERT_EQ(curve_id, NID_X9_62_prime256v1);

        DEFINE_HEX_PTR(expected_x, "ae39c4b812ec225f6b869870caf5cd3e18f88c19cf0d79f22742bd532acd81de");
        ASSERT_MEMEQ_NN(x, x_len, expected_x, expected_x_len);

        DEFINE_HEX_PTR(expected_y, "92e40e764fea12bed9028fa66b9788571b7c004145e9a01952fad1eab51a8be5");
        ASSERT_MEMEQ_NN(y, y_len, expected_y, expected_y_len);

        DEFINE_HEX_PTR(key_rsa, "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b4341514541795639434950652f505852337a436f63787045300a6a575262546c3568585844436b472f584b79374b6d2f4439584942334b734f5a31436a5937375571372f674359363170697838697552756a73413464503165380a593445336c68556d374a332b6473766b626f4b64553243626d52494c2f6675627771694c4d587a41673342575278747234547545443533527a373634554650640a307a70304b68775231496230444c67772f344e67566f314146763378784b4d6478774d45683567676b73733038326332706c354a504e32587677426f744e6b4d0a5471526c745a4a35355244436170696e7153334577376675646c4e735851357746766c7432377a7637344b585165616d704c59433037584f6761304c676c536b0a79754774586b6a50542f735542544a705374615769674d5a6f714b7479563463515a58436b4a52684459614c47587673504233687a766d5671636e6b47654e540a65774944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a");
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey_rsa = NULL;
        ASSERT_OK(openssl_pubkey_from_pem(key_rsa, key_rsa_len, &pkey_rsa));

        _cleanup_free_ void *n = NULL, *e = NULL;
        size_t n_len, e_len;
        ASSERT_OK(rsa_pkey_to_n_e(pkey_rsa, &n, &n_len, &e, &e_len));

        DEFINE_HEX_PTR(expected_n, "c95f4220f7bf3d7477cc2a1cc691348d645b4e5e615d70c2906fd72b2eca9bf0fd5c80772ac399d428d8efb52aeff80263ad698b1f22b91ba3b00e1d3f57bc638137961526ec9dfe76cbe46e829d53609b99120bfdfb9bc2a88b317cc0837056471b6be13b840f9dd1cfbeb85053ddd33a742a1c11d486f40cb830ff8360568d4016fdf1c4a31dc7030487982092cb34f36736a65e493cdd97bf0068b4d90c4ea465b59279e510c26a98a7a92dc4c3b7ee76536c5d0e7016f96ddbbcefef829741e6a6a4b602d3b5ce81ad0b8254a4cae1ad5e48cf4ffb140532694ad6968a0319a2a2adc95e1c4195c29094610d868b197bec3c1de1cef995a9c9e419e3537b");
        ASSERT_MEMEQ_NN(n, n_len, expected_n, expected_n_len);

        DEFINE_HEX_PTR(expected_e, "010001");
        ASSERT_MEMEQ_NN(e, e_len, expected_e, expected_e_len);
}

TEST(rsa_pkey_n_e) {
        DEFINE_HEX_PTR(n, "e3975a2124a7c9fe57752d106314ff62f6da731632eac221f1c0255bdcf2a34eeb21e3ab89ba8759ddad3b68be99463c7f03f3d004028a35e6f7c6596aeab2558d490f1e1c38aed2ff796bda8d6d55704eefb6ac55842dd6e606bb707f66acc02f0db2aed0dabab885bd0c850f1bdc8ac4b6bc1f74858db8ca2ab57a3d4217c091e9cd78727a2e36b8126ea629e81fecc69b0bea601000a6c0b749c5be16f53f4fa9f208a581d804234eb6526ba3fee9822d58d1ab9cac2761d7f630eb7ad6054dff0856d41aea219e1adfd87256aa1532202a070f4b1044e718d1f38bbc5a4b1fcb024f04afaafda5edeacfdf0d0bdf35c359acd059e3edb5024e588458f9b5");
        uint32_t e = htobe32(0x10001);

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        ASSERT_OK(rsa_pkey_from_n_e(n, n_len, &e, sizeof(e), &pkey));

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new(pkey, NULL);
        ASSERT_NOT_NULL(ctx);
        ASSERT_EQ(sym_EVP_PKEY_verify_init(ctx), 1);

        const char *msg = "this is a secret";
        DEFINE_HEX_PTR(sig, "14b53e0c6ad99a350c3d7811e8160f4ae03ad159815bb91bddb9735b833588df2eac221fbd3fc4ece0dd63bfaeddfdaf4ae67021e759f3638bc194836413414f54e8c4d01c9c37fa4488ea2ef772276b8a33822a53c97b1c35acfb4bc621cfb8fad88f0cf7d5491f05236886afbf9ed47f9469536482f50f74a20defa59d99676bed62a17b5eb98641df5a2f8080fa4b24f2749cc152fa65ba34c14022fcb27f1b36f52021950d7b9b6c3042c50b84cfb7d55a5f9235bfd58e1bf1f604eb93416c5fb5fd90cb68f1270dfa9daf67f52c604f62c2f2beee5e7e672b0e6e9833dd43dba99b77668540c850c9a81a5ea7aaf6297383e6135bd64572362333121fc7");
        ASSERT_EQ(sym_EVP_PKEY_verify(ctx, sig, sig_len, (unsigned char*) msg, strlen(msg)), 1);

        DEFINE_HEX_PTR(invalid_sig, "1234");
        ASSERT_NE(sym_EVP_PKEY_verify(ctx, invalid_sig, invalid_sig_len, (unsigned char*) msg, strlen(msg)), 1);

        _cleanup_free_ void *n2 = NULL, *e2 = NULL;
        size_t n2_size, e2_size;
        ASSERT_OK(rsa_pkey_to_n_e(pkey, &n2, &n2_size, &e2, &e2_size));
        ASSERT_MEMEQ_NN(n, n_len, n2, n2_size);
        ASSERT_LE(e2_size, sizeof(uint32_t));
        ASSERT_MEMEQ(&((uint8_t*) &e)[sizeof(uint32_t) - e2_size], e2, e2_size);
}

TEST(ecc_pkey_curve_x_y) {
        int curveid = NID_X9_62_prime256v1;
        DEFINE_HEX_PTR(x, "2830d2c8f65d3efbef12303b968b91692f8bd04045dcb8a9656374e4ae61d818");
        DEFINE_HEX_PTR(y, "8a80750f76729defdcc2a4bc1a91c22e60109dd6e1ffde634a650a20bab172e9");

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        ASSERT_OK(ecc_pkey_from_curve_x_y(curveid, x, x_len, y, y_len, &pkey));

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new(pkey, NULL);
        ASSERT_NOT_NULL(ctx);
        ASSERT_EQ(sym_EVP_PKEY_verify_init(ctx), 1);

        const char *msg = "this is a secret";
        DEFINE_HEX_PTR(sig, "3045022100f6ca10f7ed57a020679899b26dd5ac5a1079265885e2a6477f527b6a3f02b5ca02207b550eb3e7b69360aff977f7f6afac99c3f28266b6c5338ce373f6b59263000a");
        ASSERT_EQ(sym_EVP_PKEY_verify(ctx, sig, sig_len, (unsigned char*) msg, strlen(msg)), 1);

        DEFINE_HEX_PTR(invalid_sig, "1234");
        ASSERT_NE(sym_EVP_PKEY_verify(ctx, invalid_sig, invalid_sig_len, (unsigned char*) msg, strlen(msg)), 1);

        _cleanup_free_ void *x2 = NULL, *y2 = NULL;
        size_t x2_size, y2_size;
        int curveid2;
        ASSERT_OK(ecc_pkey_to_curve_x_y(pkey, &curveid2, &x2, &x2_size, &y2, &y2_size));
        ASSERT_EQ(curveid, curveid2);
        ASSERT_MEMEQ_NN(x, x_len, x2, x2_size);
        ASSERT_MEMEQ_NN(y, y_len, y2, y2_size);
}

TEST(ecc_pkey_curve_x_y_leading_zero) {
        /* Regression test: a P-384 public key whose x-coordinate has a most significant zero
         * byte. BN_bn2bin() would strip it and return a 47-byte coordinate; ecc_pkey_to_curve_x_y()
         * must zero-pad both coordinates to the 48-byte P-384 field width. */
        DEFINE_HEX_PTR(key, "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d485977454159484b6f5a497a6a3043415159464b34454541434944596741454147625a626d4a32534231424a4879633178674f7a4a646e67586767566254700a5a76515070516b54564779387362777677734872635a4871307a5a76782f316c4336787a5a64615648433147303835786c636c4a7770435a57685571576866730a2f6a70337a436d6e446a49754a79505735435148494930652b575a47706263490a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a");
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        ASSERT_OK(openssl_pubkey_from_pem(key, key_len, &pkey));

        _cleanup_free_ void *x = NULL, *y = NULL;
        size_t x_size, y_size;
        int curve_id;
        ASSERT_OK(ecc_pkey_to_curve_x_y(pkey, &curve_id, &x, &x_size, &y, &y_size));
        ASSERT_EQ(curve_id, NID_secp384r1);

        DEFINE_HEX_PTR(expected_x, "0066d96e6276481d41247c9cd7180ecc976781782055b4e966f40fa50913546cbcb1bc2fc2c1eb7191ead3366fc7fd65");
        ASSERT_MEMEQ_NN(x, x_size, expected_x, expected_x_len);

        DEFINE_HEX_PTR(expected_y, "0bac7365d6951c2d46d3ce7195c949c290995a152a5a17ecfe3a77cc29a70e322e2723d6e42407208d1ef96646a5b708");
        ASSERT_MEMEQ_NN(y, y_size, expected_y, expected_y_len);
}

TEST(ecc_pkey_curve_x_y_p521) {
        /* P-521's field width is not a whole number of bytes: DIV_ROUND_UP(521, 8) is 66, and only
         * the low bit of the leading byte can ever be set, so roughly half of all coordinates
         * encode minimally in 65 bytes. This is a pinned key whose x-coordinate is one of them. */
        DEFINE_HEX_PTR(key, "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d4947624d42414742797147534d343941674547425375424241416a41344747414151416f527a475046566f7935437a474b6c385359757848345764365375470a4c66674135624d2b527258474c31794273584b443434366f4c30767530664e71717a6e667a456d3959395447634a394c385771784a3774325665514255466e460a6b6a2f49324137637a4843625a6b6b795753796656706e39666b70414542473166354c53464d7244667965664953324573353035334a366441434462796458550a435958353948514f4c443044794f3851734d6f3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a");
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        ASSERT_OK(openssl_pubkey_from_pem(key, key_len, &pkey));

        _cleanup_free_ void *x = NULL, *y = NULL;
        size_t x_size, y_size;
        int curve_id;
        ASSERT_OK(ecc_pkey_to_curve_x_y(pkey, &curve_id, &x, &x_size, &y, &y_size));
        ASSERT_EQ(curve_id, NID_secp521r1);

        DEFINE_HEX_PTR(expected_x, "00a11cc63c5568cb90b318a97c498bb11f859de92b862df800e5b33e46b5c62f5c81b17283e38ea82f4beed1f36aab39dfcc49bd63d4c6709f4bf16ab127bb7655e4");
        ASSERT_MEMEQ_NN(x, x_size, expected_x, expected_x_len);

        DEFINE_HEX_PTR(expected_y, "015059c5923fc8d80edccc709b664932592c9f5699fd7e4a401011b57f92d214cac37f279f212d84b39d39dc9e9d0020dbc9d5d40985f9f4740e2c3d03c8ef10b0ca");
        ASSERT_MEMEQ_NN(y, y_size, expected_y, expected_y_len);
}

TEST(invalid) {
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;

        DEFINE_HEX_PTR(key, "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b7b");
        /* OpenSSL's decoder reports ERR_R_UNSUPPORTED for this garbage, which openssl_to_errno() maps
         * to -EOPNOTSUPP. */
        ASSERT_ERROR(openssl_pubkey_from_pem(key, key_len, &pkey), EOPNOTSUPP);
        ASSERT_NULL(pkey);
}

static const struct {
        const char *alg;
        size_t size;
} digest_size_table[] = {
#ifndef OPENSSL_NO_SHA1
        /* SHA1 "family" */
        { "sha1",     20, },
        { "sha-1",    20, },
#endif
        /* SHA2 family */
        { "sha224",   28, },
        { "sha256",   32, },
        { "sha384",   48, },
        { "sha512",   64, },
        { "sha-224",  28, },
        { "sha2-224", 28, },
        { "sha-256",  32, },
        { "sha2-256", 32, },
        { "sha-384",  48, },
        { "sha2-384", 48, },
        { "sha-512",  64, },
        { "sha2-512", 64, },
        /* SHA3 family */
        { "sha3-224", 28, },
        { "sha3-256", 32, },
        { "sha3-384", 48, },
        { "sha3-512", 64, },
#ifndef OPENSSL_NO_SM3
        /* SM3 family */
        { "sm3",      32, },
#endif
#ifndef OPENSSL_NO_MD5
        /* MD5 family */
        { "md5",      16, },
#endif
};

TEST(digest_size) {
        size_t size = 0;  /* avoid false maybe-uninitialized warning */

        FOREACH_ELEMENT(t, digest_size_table) {
                assert(openssl_digest_size(t->alg, &size) >= 0);
                ASSERT_EQ(size, t->size);

                _cleanup_free_ char *uppercase_alg = ASSERT_NOT_NULL(strdup(t->alg));
                ASSERT_OK(openssl_digest_size(ascii_strupper(uppercase_alg), &size));
                ASSERT_EQ(size, t->size);
        }

        ASSERT_ERROR(openssl_digest_size("invalid.alg", &size), EOPNOTSUPP);
}

static void verify_digest(const char *digest_alg, const struct iovec *data, size_t n_data, const char *expect) {
        _cleanup_free_ void *digest = NULL;
        size_t digest_size;
        int r;

        r = openssl_digest_many(digest_alg, data, n_data, &digest, &digest_size);
        if (r == -EOPNOTSUPP)
                return;
        ASSERT_OK(r);

        DEFINE_HEX_PTR(e, expect);
        ASSERT_MEMEQ_NN(e, e_len, digest, digest_size);
}

#define _DEFINE_DIGEST_TEST(uniq, alg, expect, ...)                     \
        const struct iovec UNIQ_T(i, uniq)[] = { __VA_ARGS__ };         \
        verify_digest(alg,                                              \
                      UNIQ_T(i, uniq),                                  \
                      ELEMENTSOF(UNIQ_T(i, uniq)),                      \
                      expect);
#define DEFINE_DIGEST_TEST(alg, expect, ...) _DEFINE_DIGEST_TEST(UNIQ, alg, expect, __VA_ARGS__)
#define DEFINE_SHA1_TEST(expect, ...) DEFINE_DIGEST_TEST("SHA1", expect, __VA_ARGS__)
#define DEFINE_SHA256_TEST(expect, ...) DEFINE_DIGEST_TEST("SHA256", expect, __VA_ARGS__)
#define DEFINE_SHA384_TEST(expect, ...) DEFINE_DIGEST_TEST("SHA384", expect, __VA_ARGS__)
#define DEFINE_SHA512_TEST(expect, ...) DEFINE_DIGEST_TEST("SHA512", expect, __VA_ARGS__)

TEST(digest_many) {
        const struct iovec test = IOVEC_MAKE_STRING("test");

        /* Empty digests */
        DEFINE_SHA1_TEST("da39a3ee5e6b4b0d3255bfef95601890afd80709");
        DEFINE_SHA256_TEST("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        DEFINE_SHA384_TEST("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
        DEFINE_SHA512_TEST("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");

        DEFINE_SHA1_TEST("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", test);
        DEFINE_SHA256_TEST("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", test);
        DEFINE_SHA384_TEST("768412320f7b0aa5812fce428dc4706b3cae50e02a64caa16a782249bfe8efc4b7ef1ccb126255d196047dfedf17a0a9", test);
        DEFINE_SHA512_TEST("ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff", test);

        DEFINE_HEX_PTR(h1, "e9ff2b6dfbc03b8dd0471a0f23840334e3ef51c64a325945524563c0375284a092751eca8d084fae22f74a104559a0ee8339d1845538481e674e6d31d4f63089");
        DEFINE_HEX_PTR(h2, "5b6e809933a1b8d5a4a6bb62e20b36ae82d9408141e7479d0aa067273bd2d04007fb1977bad549d54330a49ed98f82b495ba");
        DEFINE_HEX_PTR(h3, "d2aeef94d7ba2a");
        DEFINE_HEX_PTR(h4, "1557db45ded3e38c79b5bb25c83ade42fa7d13047ef1b9a0b21a3c2ab2d4eee5c75e2927ce643163addbda65331035850a436c0acffc723f419e1d1cbf04c9064e6d850580c0732a12600f9feb");

        const struct iovec i1 = IOVEC_MAKE(h1, h1_len);
        const struct iovec i2 = IOVEC_MAKE(h2, h2_len);
        const struct iovec i3 = IOVEC_MAKE(h3, h3_len);
        const struct iovec i4 = IOVEC_MAKE(h4, h4_len);

        DEFINE_SHA1_TEST("8e7c659a6331508b06adf98b430759dafb92fc43", i1, i2, i3, i4);
        DEFINE_SHA256_TEST("4d6be38798786a5500651c1a02d96aa010e9d7b2bece1695294cd396d456cde8", i1, i2, i3, i4);
        DEFINE_SHA384_TEST("82e6ec14f8d90f1ae1fd4fb7f415ea6fdb674515b13092e3e548a8d37a8faed30cda8ea613ec2a015a51bc578dacc995", i1, i2, i3, i4);
        DEFINE_SHA512_TEST("21fe5beb15927257a9143ff59010e51d4c65c7c5237b0cd9a8db3c3fabe429be3a0759f9ace3cdd70f6ea543f998bec9bc3308833d70aa1bd380364de872a62c", i1, i2, i3, i4);

        DEFINE_SHA256_TEST("0e0ed67d6717dc08dd6f472f6c35107a92b8c2695dcba344b884436f97a9eb4d", i1, i1, i1, i4);

        DEFINE_SHA256_TEST("8fe8b8d1899c44bfb82e1edc4ff92642db5b2cb25c4210ea06c3846c757525a8", i1, i1, i1, i4, i4, i4, i4, i3, i3, i2);
}

static void verify_hmac(
                const char *digest_alg,
                const char *key,
                const struct iovec *data,
                size_t n_data,
                const char *expect) {

        DEFINE_HEX_PTR(k, key);
        DEFINE_HEX_PTR(e, expect);
        _cleanup_free_ void *digest = NULL;
        size_t digest_size;

        if (n_data == 0) {
                ASSERT_OK_ZERO(openssl_hmac(digest_alg, k, k_len, /* buf= */ NULL, /* len= */ 0, &digest, &digest_size));
                ASSERT_MEMEQ_NN(e, e_len, digest, digest_size);
                digest = mfree(digest);
        } else if(n_data == 1) {
                ASSERT_OK_ZERO(openssl_hmac(digest_alg, k, k_len, data[0].iov_base, data[0].iov_len, &digest, &digest_size));
                ASSERT_MEMEQ_NN(e, e_len, digest, digest_size);
                digest = mfree(digest);
        }

        ASSERT_OK_ZERO(openssl_hmac_many(digest_alg, k, k_len, data, n_data, &digest, &digest_size));
        ASSERT_MEMEQ_NN(e, e_len, digest, digest_size);
}

#define _DEFINE_HMAC_TEST(uniq, alg, key, expect, ...)                  \
        const struct iovec UNIQ_T(i, uniq)[] = { __VA_ARGS__ };         \
        verify_hmac(alg,                                                \
                    key,                                                \
                    UNIQ_T(i, uniq),                                    \
                    ELEMENTSOF(UNIQ_T(i, uniq)),                        \
                    expect);
#define DEFINE_HMAC_TEST(alg, key, expect, ...) _DEFINE_HMAC_TEST(UNIQ, alg, key, expect, __VA_ARGS__)
#define DEFINE_HMAC_SHA1_TEST(key, expect, ...) DEFINE_HMAC_TEST("SHA1", key, expect, __VA_ARGS__)
#define DEFINE_HMAC_SHA256_TEST(key, expect, ...) DEFINE_HMAC_TEST("SHA256", key, expect, __VA_ARGS__)
#define DEFINE_HMAC_SHA384_TEST(key, expect, ...) DEFINE_HMAC_TEST("SHA384", key, expect, __VA_ARGS__)
#define DEFINE_HMAC_SHA512_TEST(key, expect, ...) DEFINE_HMAC_TEST("SHA512", key, expect, __VA_ARGS__)

TEST(hmac_many) {
        const char *key1 = "760eb6845073862c1914c6d188bf8214",
                *key2 = "0628d1a5f83fce99779e12e2336d87046d42d74b755f00d9f72350668860fd00",
                *key3 = "b61158912b76348c54f104629924be4178b8a9c9459c3a6e9daa1885445a61fccc1aa0f749c31f3ade4e227f64dd0e86a94b25c2e181f044af22d0a8c07074c3";
        const struct iovec test = IOVEC_MAKE_STRING("test");

        /* Empty digests */
        DEFINE_HMAC_SHA1_TEST(key1, "EB9725FC9A99A652C3171E0863984AC42461F88B");
        DEFINE_HMAC_SHA256_TEST(key1, "82A15D4DD5F583CF8F06D3E447DF0FDFF95A24E29229934B48BD0A5B4E0ADC85");
        DEFINE_HMAC_SHA384_TEST(key1, "C60F15C4E18736750D91095ADA148C4179825A487CCA3AE047A2FB94F85A5587AB6AF57678AA79715FEF848129C108C3");
        DEFINE_HMAC_SHA512_TEST(key1, "2B10DC9BFC0349400F8965482EA149C1C51C865BB7B16097623F41C14CF6C8A678724BFAE0CE842EED899C12CC17B5D8C4287F72BE788532FE7CF0BE2EBCD447");

        DEFINE_HMAC_SHA1_TEST(key2, "F9AA74F129681E91807EB264EA6E1B5C5F9B4CFD");
        DEFINE_HMAC_SHA256_TEST(key2, "B4ADEBF8B3044A5B0668B742C0A49B61D8380F89938C84794C92567F5A33CC7D");
        DEFINE_HMAC_SHA384_TEST(key2, "E5EACAB7A13CF5BE60FA228D771E183CD6E57536BB9EAFC34A6BB52B1B1324BD6FB8A1713F91EC040790AE97F5672D53");
        DEFINE_HMAC_SHA512_TEST(key2, "75A597D83A6270FC3204DE741E76DEFCF42D3E1812C71E41EEA8C0F23C07315822E83BE8B54705CB00FEF4CE1BAF80E3975414925C83BF3719CEBC27DD133F7D");

        DEFINE_HMAC_SHA1_TEST(key3, "4B8EACB3C3935ACC8C58995C89F16020FC993569");
        DEFINE_HMAC_SHA256_TEST(key3, "520E8C0323A1994D58EF5456611BCB6CD701399B24F8FBA0B5A3CD3186780E8E");
        DEFINE_HMAC_SHA384_TEST(key3, "52ADAF691EFDC377B7349EAA45EE1BFAFA27CAC1FFE08B942C80426D1CA9F3464E3A71D611DA0B415435E82D6EE9F34A");
        DEFINE_HMAC_SHA512_TEST(key3, "22D8C17BAF591E07CD2BD58A1B3D76D5904EC45C9099F0171A243F07611E25208A395833BC3F9BBD425636FD8D574BE1A1A367DCB6C40AD3C06E2B57E8FD2729");

        /* test message */
        DEFINE_HMAC_SHA1_TEST(key2, "DEE6313BE6391523D0B2B326890F13A65F3965B2", test);
        DEFINE_HMAC_SHA256_TEST(key2, "496FF3E9DA52B2B490CD5EAE23457F8A33E61AB7B42F6E6374B7629CFBE1FCED", test);
        DEFINE_HMAC_SHA384_TEST(key2, "F5223F750D671453CA6159C1354242DB13E0189CB79AC73E4964F623181B00C811A596F7CE3408DDE06B96C6D792F41E", test);
        DEFINE_HMAC_SHA512_TEST(key2, "8755A8B0D85D89AFFE7A15702BBA0F835CDE454334EC952ED777A30035D6BD9407EA5DF8DCB89814C1DF7EE215022EA68D9D2BC4E4B299CD6F55CD60C269A706", test);

        DEFINE_HEX_PTR(h1, "e9ff2b6dfbc03b8dd0471a0f23840334e3ef51c64a325945524563c0375284a092751eca8d084fae22f74a104559a0ee8339d1845538481e674e6d31d4f63089");
        DEFINE_HEX_PTR(h2, "5b6e809933a1b8d5a4a6bb62e20b36ae82d9408141e7479d0aa067273bd2d04007fb1977bad549d54330a49ed98f82b495ba");
        DEFINE_HEX_PTR(h3, "d2aeef94d7ba2a");
        DEFINE_HEX_PTR(h4, "1557db45ded3e38c79b5bb25c83ade42fa7d13047ef1b9a0b21a3c2ab2d4eee5c75e2927ce643163addbda65331035850a436c0acffc723f419e1d1cbf04c9064e6d850580c0732a12600f9feb");

        const struct iovec i1 = IOVEC_MAKE(h1, h1_len);
        const struct iovec i2 = IOVEC_MAKE(h2, h2_len);
        const struct iovec i3 = IOVEC_MAKE(h3, h3_len);
        const struct iovec i4 = IOVEC_MAKE(h4, h4_len);

        DEFINE_HMAC_SHA1_TEST(key2, "28C041532012BFF1B7C87B2A15A8C43EB8037D27", i1, i2, i3, i4);
        DEFINE_HMAC_SHA256_TEST(key2, "F8A1FBDEE3CD383EA2B4940A3C8E72F443DB5B247016C9F84E2D2FEF3C5A0A23", i1, i2, i3, i4);
        DEFINE_HMAC_SHA384_TEST(key2, "4D2AB0516F1F5C73BD0761407E0AF42361C1CAE761685FC65D1199598315EE3DCA4DB88E4D96FB06C2DA215A33FA9CE9", i1, i2, i3, i4);
        DEFINE_HMAC_SHA512_TEST(key2, "E9BF8FC6FDE75FD5E4EF2DF399EE675C57B60C59A7B331F30535FDE68D8072185552E9A8BFA2008C52437F1BCC1472D16FBCF2A77C37339752938E42D2642150", i1, i2, i3, i4);

        DEFINE_HMAC_SHA256_TEST(key3, "94D4E4B55368A533F6A7FDCC3B93E1F283BB1CA387BB5D14FAFF44A009EDF040", i1, i1, i1, i4);

        DEFINE_HMAC_SHA256_TEST(key3, "5BE1F4D9C2AFAA2BB3F58FCE967BC7D3084BB8F512659875BDA634991145B0F0", i1, i1, i1, i4, i4, i4, i4, i3, i3, i2);
}

TEST(kdf_kb_hmac_derive) {
        _cleanup_free_ void *derived_key = NULL;

        DEFINE_HEX_PTR(key, "d7ac57124f28371eacaec475b74869d26b4cd64586412a607ce0a9e0c63d468c");
        const char *salt = "salty chocolate";
        DEFINE_HEX_PTR(info, "6721a2012d9554f5a64593ed3eaa8fe15e6a21e1c8c8736ea4d234eb55b9e31a");
        DEFINE_HEX_PTR(expected_derived_key, "A9DA9CEEB9578DBE7DD2862F82898B086E85FF2D10C4E8EC5BD99D0D7F003A2DE1574EB4BD789C03EF5235259BCB3A009DA303EA4DB4CA6BF507DB7C5A063279");

        ASSERT_OK(kdf_kb_hmac_derive("COUNTER", "SHA256", key, key_len, salt, strlen(salt), info, info_len, /* seed= */ NULL, /* seed_size= */ 0, 64, &derived_key));
        ASSERT_MEMEQ_NN(derived_key, 64, expected_derived_key, expected_derived_key_len);
}

static void check_ss_derive(const char *hex_key, const char *hex_salt, const char *hex_info, const char *hex_expected) {
        DEFINE_HEX_PTR(key, hex_key);
        DEFINE_HEX_PTR(salt, hex_salt);
        DEFINE_HEX_PTR(info, hex_info);
        DEFINE_HEX_PTR(expected, hex_expected);

        _cleanup_free_ void *derived_key = NULL;
        ASSERT_OK(kdf_ss_derive("SHA256", key, key_len, salt, salt_len, info, info_len, expected_len, &derived_key));
        ASSERT_MEMEQ_NN(derived_key, expected_len, expected, expected_len);
}

TEST(kdf_ss_derive) {
        check_ss_derive(
                "01166ad6b05d1fad8cdb50d1902170e9",
                "feea805789dc8d0b57da5d4d61886b1a",
                "af4cb6d1d0a996e21e3788584165e2ae",
                "46CECAB4544E11EF986641BA6F843FAFFD111D3974C34E3B9592311E8579C6BD");

        check_ss_derive(
                "d1c39e37260d79d6e766f1d1412c4b61fc0801db469b97c897b0fbcaebea5178",
                "b75e3b65d1bb845dee581c7e14cfebc6e882946e90273b77ebe289faaf7de248",
                "ed25a0043d6c1eb28296da1f9ab138dafee18f4c937bfc43601d4ee6e7634199",
                "30EB1A1E9DEA7DE4DDB8F3FDF50A01E3");
        /* Same inputs as above, but derive more bytes */
        check_ss_derive(
                "d1c39e37260d79d6e766f1d1412c4b61fc0801db469b97c897b0fbcaebea5178",
                "b75e3b65d1bb845dee581c7e14cfebc6e882946e90273b77ebe289faaf7de248",
                "ed25a0043d6c1eb28296da1f9ab138dafee18f4c937bfc43601d4ee6e7634199",
                "30EB1A1E9DEA7DE4DDB8F3FDF50A01E30581D606C1228D98AFF691DF743AC2EE9D99EFD2AE1946C079AA18C9524877FA65D5065F0DAED058AB3416AF80EB2B73");
}

static void check_hkdf_derive(
                const char *digest,
                const char *hex_key,
                const char *hex_salt,
                const char *hex_info,
                const char *hex_expected) {

        DEFINE_HEX_PTR(key, hex_key);
        DEFINE_HEX_PTR(salt, hex_salt);
        DEFINE_HEX_PTR(info, hex_info);
        DEFINE_HEX_PTR(expected, hex_expected);

        _cleanup_(iovec_done) struct iovec derived = {};
        ASSERT_OK(kdf_hkdf_derive(
                        digest,
                        &IOVEC_MAKE(key, key_len),
                        &IOVEC_MAKE(salt, salt_len),
                        &IOVEC_MAKE(info, info_len),
                        expected_len,
                        &derived));
        ASSERT_MEMEQ_NN(derived.iov_base, derived.iov_len, expected, expected_len);
}

TEST(kdf_hkdf_derive) {
        /* RFC 5869, Appendix A.1: basic HKDF-SHA256 test vector. */
        check_hkdf_derive(
                "SHA256",
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "000102030405060708090a0b0c",
                "f0f1f2f3f4f5f6f7f8f9",
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

        /* fscrypt v2 master-key identifier derivation. The Linux kernel uses standard HKDF-SHA512
         * (RFC 5869) with empty salt (i.e. HashLen=64 zero bytes per RFC 5869 §2.2), but splits the
         * info string for code organisation: fs/crypto/hkdf.c's fscrypt_hkdf_expand() hard-codes an
         * 8-byte "fscrypt\0" prefix, then appends a context byte and the per-caller info argument
         * before HKDF-Expand. For the key identifier the caller passes context=0x01
         * (HKDF_CONTEXT_KEY_IDENTIFIER) with empty info, so the effective standard-HKDF info is the
         * 9-byte string "fscrypt\0\x01". The vectors below assert that against representative IKM
         * sizes (all-zeros, full 64-byte master key, AES-256 sized, and an arbitrary 64-byte
         * payload). */
        const char *fscrypt_info_hex = "667363727970740001";

        check_hkdf_derive(
                "SHA512",
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                /* hex_salt= */ NULL,
                fscrypt_info_hex,
                "69d7f347a3ca7bfa3e0c1d84e476d050");

        check_hkdf_derive(
                "SHA512",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                /* hex_salt= */ NULL,
                fscrypt_info_hex,
                "8699c2c53707405da5aba5ae4d8583c0");

        check_hkdf_derive(
                "SHA512",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                /* hex_salt= */ NULL,
                fscrypt_info_hex,
                "37d7d76a59400083289c185526730d34");

        check_hkdf_derive(
                "SHA512",
                "73797374656d642d686f6d6564207632207465737420766563746f72206b65790000000000000000000000000000000000000000000000000000000000000000",
                /* hex_salt= */ NULL,
                fscrypt_info_hex,
                "ab8550968fca25b08222de0ffb7b2986");

        /* Exercise the salt=NULL path in kdf_hkdf_derive directly. DEFINE_HEX_PTR(NULL) allocates a
         * 1-byte buffer of size 0, so check_hkdf_derive() above feeds the function an
         * iovec_is_valid()-but-not-iovec_is_set() iovec. Passing salt=NULL outright takes the other
         * branch. Per RFC 5869 §2.2 an absent salt is identical to HashLen zero bytes, which is also
         * what OpenSSL substitutes for an empty-octet-string salt, so the derived output must match
         * byte-for-byte against the third vector above. */
        {
                static const uint8_t ikm[] = {
                        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                };
                static const uint8_t info[] = {
                        'f', 's', 'c', 'r', 'y', 'p', 't', 0x00, 0x01,
                };
                DEFINE_HEX_PTR(expected, "37d7d76a59400083289c185526730d34");
                _cleanup_(iovec_done) struct iovec derived = {};

                ASSERT_OK(kdf_hkdf_derive(
                                "SHA512",
                                &IOVEC_MAKE((void*) ikm, sizeof(ikm)),
                                /* salt= */ NULL,
                                &IOVEC_MAKE((void*) info, sizeof(info)),
                                expected_len, &derived));
                ASSERT_MEMEQ_NN(derived.iov_base, derived.iov_len, expected, expected_len);
        }
}

static void check_cipher(
                const char *alg,
                size_t bits,
                const char *mode,
                const char *hex_key,
                const char *hex_iv,
                const struct iovec data[],
                size_t n_data,
                const char *hex_expected) {

        _cleanup_free_ void *enc_buf = NULL;
        size_t enc_buf_len;

        DEFINE_HEX_PTR(key, hex_key);
        DEFINE_HEX_PTR(iv, hex_iv);
        DEFINE_HEX_PTR(expected, hex_expected);

        if (n_data == 0) {
                ASSERT_OK(openssl_cipher(alg, bits, mode, key, key_len, iv, iv_len, /* buf= */ NULL, /* len= */ 0, &enc_buf, &enc_buf_len));
                ASSERT_MEMEQ_NN(enc_buf, enc_buf_len, expected, expected_len);
                enc_buf = mfree(enc_buf);
        } else if (n_data == 1) {
                ASSERT_OK(openssl_cipher(alg, bits, mode, key, key_len, iv, iv_len, data[0].iov_base, data[0].iov_len, &enc_buf, &enc_buf_len));
                ASSERT_MEMEQ_NN(enc_buf, enc_buf_len, expected, expected_len);
                enc_buf = mfree(enc_buf);
        }

        ASSERT_OK(openssl_cipher_many(alg, bits, mode, key, key_len, iv, iv_len, data, n_data, &enc_buf, &enc_buf_len));
        ASSERT_MEMEQ_NN(enc_buf, enc_buf_len, expected, expected_len);
}

TEST(openssl_cipher) {
        struct iovec data[] = {
                IOVEC_MAKE_STRING("my"),
                IOVEC_MAKE_STRING(" "),
                IOVEC_MAKE_STRING("secret"),
                IOVEC_MAKE_STRING(" "),
                IOVEC_MAKE_STRING("text"),
                IOVEC_MAKE_STRING("!"),
        };

        check_cipher(
                "aes", 256, "cfb",
                "32c62bbaeb0decc5c874b8e0148f86475b5bb10a36f7078a75a6f11704c2f06a",
                /* hex_iv= */ NULL,
                data, ELEMENTSOF(data),
                "bd4a46f8762bf4bef4430514aaec5e");

        check_cipher(
                "aes", 256, "cfb",
                "32c62bbaeb0decc5c874b8e0148f86475b5bb10a36f7078a75a6f11704c2f06a",
                "00000000000000000000000000000000",
                data, ELEMENTSOF(data),
                "bd4a46f8762bf4bef4430514aaec5e");

        check_cipher(
                "aes", 256, "cfb",
                "32c62bbaeb0decc5c874b8e0148f86475b5bb10a36f7078a75a6f11704c2f06a",
                "9088fd5c4ad9b9419eced86283021a59",
                data, ELEMENTSOF(data),
                "6dfbf8dc972f9a462ad7427a1fa41a");

        check_cipher(
                "aes", 256, "cfb",
                "32c62bbaeb0decc5c874b8e0148f86475b5bb10a36f7078a75a6f11704c2f06a",
                /* hex_iv= */ NULL,
                &data[2], 1,
                "a35605f9763c");

        check_cipher(
                "aes", 256, "cfb",
                "32c62bbaeb0decc5c874b8e0148f86475b5bb10a36f7078a75a6f11704c2f06a",
                /* hex_iv= */ NULL,
                /* data= */ NULL, /* n_data= */ 0,
                /* hex_expected= */ NULL);

        check_cipher(
                "aes", 128, "cfb",
                "b8fe4b89f6f25dd58cadceb68c99d508",
                /* hex_iv= */ NULL,
                data, ELEMENTSOF(data),
                "9c0fe3abb904ab419d950ae00c93a1");

        check_cipher(
                "aes", 128, "cfb",
                "b8fe4b89f6f25dd58cadceb68c99d508",
                "00000000000000000000000000000000",
                data, ELEMENTSOF(data),
                "9c0fe3abb904ab419d950ae00c93a1");

        check_cipher(
                "aes", 128, "cfb",
                "b8fe4b89f6f25dd58cadceb68c99d508",
                "9088fd5c4ad9b9419eced86283021a59",
                data, ELEMENTSOF(data),
                "e765617aceb1326f5309008c14f4e1");

        check_cipher(
                "aes", 128, "cfb",
                "b8fe4b89f6f25dd58cadceb68c99d508",
                /* hex_iv= */ NULL,
                /* data= */ NULL, /* n_data= */ 0,
                /* hex_expected= */ NULL);

        check_cipher(
                "aes", 128, "cfb",
                "b8fe4b89f6f25dd58cadceb68c99d508",
                "00000000000000000000000000000000",
                /* data= */ NULL, /* n_data= */ 0,
                /* hex_expected= */ NULL);
}

TEST(ecc_ecdh) {
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkeyA = NULL, *pkeyB = NULL, *pkeyC = NULL;
        _cleanup_free_ void *secretAB = NULL, *secretBA = NULL, *secretAC = NULL, *secretCA = NULL;
        size_t secretAB_size, secretBA_size, secretAC_size, secretCA_size;

        ASSERT_OK(ecc_pkey_new(NID_X9_62_prime256v1, &pkeyA));
        ASSERT_OK(ecc_pkey_new(NID_X9_62_prime256v1, &pkeyB));
        ASSERT_OK(ecc_pkey_new(NID_X9_62_prime256v1, &pkeyC));

        ASSERT_OK(ecc_ecdh(pkeyA, pkeyB, &secretAB, &secretAB_size));
        ASSERT_OK(ecc_ecdh(pkeyB, pkeyA, &secretBA, &secretBA_size));
        ASSERT_OK(ecc_ecdh(pkeyA, pkeyC, &secretAC, &secretAC_size));
        ASSERT_OK(ecc_ecdh(pkeyC, pkeyA, &secretCA, &secretCA_size));

        ASSERT_MEMEQ_NN(secretAB, secretAB_size, secretBA, secretBA_size);
        ASSERT_MEMEQ_NN(secretAC, secretAC_size, secretCA, secretCA_size);
        ASSERT_NE(memcmp_nn(secretAC, secretAC_size, secretAB, secretAB_size), 0);
}

TEST(string_hashsum) {
        _cleanup_free_ char *out1 = NULL, *out2 = NULL, *out3 = NULL, *out4 = NULL;

        ASSERT_OK(string_hashsum("asdf", 4, "SHA224", &out1));
        /* echo -n 'asdf' | sha224sum - */
        ASSERT_STREQ(out1, "7872a74bcbf298a1e77d507cd95d4f8d96131cbbd4cdfc571e776c8a");

        ASSERT_OK(string_hashsum("asdf", 4, "SHA256", &out2));
        /* echo -n 'asdf' | sha256sum - */
        ASSERT_STREQ(out2, "f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b");

        ASSERT_OK(string_hashsum("", /* len= */ 0, "SHA224", &out3));
        /* echo -n '' | sha224sum - */
        ASSERT_STREQ(out3, "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f");

        ASSERT_OK(string_hashsum("", /* len= */ 0, "SHA256", &out4));
        /* echo -n '' | sha256sum - */
        ASSERT_STREQ(out4, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(openssl_load_x509_certificate_from_pem) {
        _cleanup_(X509_freep) X509 *plain = NULL, *skipped = NULL, *first = NULL, *first_again = NULL,
                *bad = NULL;
        uint8_t fp[X509_FINGERPRINT_SIZE], fp2[X509_FINGERPRINT_SIZE];
        bool more;

        static const char pem[] =
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBmTCCAT+gAwIBAgIUZ4uOZJsauyCZT+Y1n4/gzCOZTtEwCgYIKoZIzj0EAwIw\n"
                "ITEfMB0GA1UEAwwWdGVzdC1rZXlyaW5nLXV0aWwtY2VydDAgFw0yNjA4MzEwNzUx\n"
                "MTRaGA8yMTI2MDgwNzA3NTExNFowITEfMB0GA1UEAwwWdGVzdC1rZXlyaW5nLXV0\n"
                "aWwtY2VydDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNc3AuZYdnff2T2SsQLk\n"
                "KnlchPOXz0jdcdZi69553EmFhlanCE/4TAgCobz9Nx2cXzkMeAKgvQrVUiMVPhY+\n"
                "9QSjUzBRMB0GA1UdDgQWBBQUL7BjFMmgrpesb8YFEFMwCXmfHjAfBgNVHSMEGDAW\n"
                "gBQUL7BjFMmgrpesb8YFEFMwCXmfHjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49\n"
                "BAMCA0gAMEUCIA8Qpr29PVqMLOyyMqx1R1+NcwjbDWWQJsymyQGhhUW0AiEA2wlv\n"
                "xf2X2CHdKDFOguJGhrj+rG4UJ+IEPmTRbRRAvL0=\n"
                "-----END CERTIFICATE-----\n";
        static const char pem2[] =
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBoDCCAUegAwIBAgIUIaxtB5yuXspbj70dHTXLYpiAXIQwCgYIKoZIzj0EAwIw\n"
                "JTEjMCEGA1UEAwwadGVzdC1rZXlyaW5nLXV0aWwtc3RyYW5nZXIwIBcNMjYwODMx\n"
                "MDc1MTE0WhgPMjEyNjA4MDcwNzUxMTRaMCUxIzAhBgNVBAMMGnRlc3Qta2V5cmlu\n"
                "Zy11dGlsLXN0cmFuZ2VyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgABkdJI8\n"
                "jo/ql7tzpucCX2Rd7qpj58sRBiLt7xU2mrICIOg5Pd3Bb/mMTQE6DqYj0g2uN2DU\n"
                "gd6WZzxkMwARaaNTMFEwHQYDVR0OBBYEFOUypKpAR+0EhRQ9VlR9ffURVrcJMB8G\n"
                "A1UdIwQYMBaAFOUypKpAR+0EhRQ9VlR9ffURVrcJMA8GA1UdEwEB/wQFMAMBAf8w\n"
                "CgYIKoZIzj0EAwIDRwAwRAIgYE0WHkumPoEm/0k1XaBby4DsaVP9IIq670yLTwIM\n"
                "PeMCICvGIAjV5sZNAGyE1bRNIO2x8/tU8eimhPHMzjfN1u+h\n"
                "-----END CERTIFICATE-----\n";

        ASSERT_OK(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(pem), &plain, &more));
        ASSERT_FALSE(more);
        ASSERT_OK(x509_fingerprint(plain, fp));

        /* Anything before the first CERTIFICATE block is skipped */
        _cleanup_free_ char *prefixed = strjoin("Bag Attributes\n    friendlyName: pkcs12\n", pem);
        ASSERT_NOT_NULL(prefixed);
        ASSERT_OK(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(prefixed), &skipped, &more));
        ASSERT_FALSE(more);
        ASSERT_OK(x509_fingerprint(skipped, fp2));
        ASSERT_MEMEQ(fp, fp2, sizeof(fp));

        /* The first certificate wins, the second is reported, and ret_more is optional */
        _cleanup_free_ char *two = strjoin(pem, pem2);
        ASSERT_NOT_NULL(two);
        ASSERT_OK(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(two), &first, &more));
        ASSERT_TRUE(more);
        ASSERT_OK(x509_fingerprint(first, fp2));
        ASSERT_MEMEQ(fp, fp2, sizeof(fp));
        ASSERT_OK(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(two), &first_again,
                                                         /* ret_more= */ NULL));
        ASSERT_OK(x509_fingerprint(first_again, fp2));
        ASSERT_MEMEQ(fp, fp2, sizeof(fp));

        static const char garbage[] = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        ASSERT_FAIL(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(garbage), &bad, &more));
        ASSERT_ERROR(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE(NULL, 0), &bad, &more), EBADMSG);
}

TEST(x509_new_self_signed) {
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *key = NULL;
        _cleanup_(X509_freep) X509 *cert = NULL, *cert2 = NULL;
        _cleanup_(erase_and_freep) char *key_pem = NULL;
        _cleanup_free_ char *pubkey_pem = NULL, *cert_pubkey_pem = NULL;

        ASSERT_OK(rsa_pkey_new(2048, &key));
        ASSERT_OK(openssl_private_key_to_pem_traditional(key, &key_pem));
        ASSERT_TRUE(startswith(key_pem, "-----BEGIN RSA PRIVATE KEY-----\n"));

        ASSERT_OK(x509_new_self_signed(key, "systemd test", 30, &cert));
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *cert_pubkey = ASSERT_NOT_NULL(sym_X509_get_pubkey(cert));
        ASSERT_OK(openssl_pubkey_to_pem(key, &pubkey_pem));
        ASSERT_OK(openssl_pubkey_to_pem(cert_pubkey, &cert_pubkey_pem));
        ASSERT_STREQ(pubkey_pem, cert_pubkey_pem);

        _cleanup_free_ char *subject = ASSERT_NOT_NULL(sym_X509_NAME_oneline(sym_X509_get_subject_name(cert), /* buf= */ NULL, /* size= */ 0));
        ASSERT_STREQ(subject, "/CN=systemd test");
        _cleanup_free_ char *issuer = ASSERT_NOT_NULL(sym_X509_NAME_oneline(sym_X509_get_issuer_name(cert), /* buf= */ NULL, /* size= */ 0));
        ASSERT_STREQ(issuer, subject);
        ASSERT_EQ(sym_X509_verify(cert, key), 1);

        ASSERT_ERROR(x509_new_self_signed(key, "systemd test", UINT_MAX, &cert2), ERANGE);

        _cleanup_free_ char *cert_pem = NULL;
        ASSERT_OK(x509_to_pem(cert, &cert_pem));
        ASSERT_TRUE(startswith(cert_pem, "-----BEGIN CERTIFICATE-----\n"));

        _cleanup_(X509_freep) X509 *cert3 = NULL;
        ASSERT_OK(openssl_load_x509_certificate_from_pem(&IOVEC_MAKE_STRING(cert_pem), &cert3, /* ret_more= */ NULL));

        uint8_t fp[X509_FINGERPRINT_SIZE], fp3[X509_FINGERPRINT_SIZE];
        ASSERT_OK(x509_fingerprint(cert, fp));
        ASSERT_OK(x509_fingerprint(cert3, fp3));
        ASSERT_EQ(memcmp(fp, fp3, sizeof(fp)), 0);
}

TEST(x509_new_self_signed_no_digest) {
        FOREACH_STRING(algorithm, "ED25519", "ED448", "ML-DSA-44") {
                _cleanup_(EVP_PKEY_freep) EVP_PKEY *key = NULL;
                _cleanup_(X509_freep) X509 *cert = NULL;

                /* OpenSSL supports ML-DSA since version 3.5. EVP_PKEY_CTX_new_from_name() fails for
                 * "ML-DSA-44" on older versions. */
                sym_ERR_clear_error();
                _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new_from_name(
                                /* libctx= */ NULL, algorithm, /* propquery= */ NULL);
                if (!ctx) {
                        (void) log_openssl_errors(LOG_DEBUG, "%s is not supported by libcrypto, skipping", algorithm);
                        continue;
                }

                log_debug("Testing %s", algorithm);

                ASSERT_OK_POSITIVE(sym_EVP_PKEY_keygen_init(ctx));
                ASSERT_OK_POSITIVE(sym_EVP_PKEY_keygen(ctx, &key));

                ASSERT_OK(x509_new_self_signed(key, "systemd test", 30, &cert));
                ASSERT_EQ(sym_X509_verify(cert, key), 1);
        }
}

TEST(openssl_ask_password_ui_nested) {
        OpenSSLAskPasswordUI *ui1 = NULL, *ui2 = NULL;
        AskPasswordRequest request = {
                .tty_fd = -EBADF,
                .hup_fd = -EBADF,
        };

        /* ukify loads the PCR signing key while the UI of the Secure Boot key still exists. Freeing the
         * inner UI must not reset the default UI method of the outer UI. openssl_ask_password_ui_free()
         * asserts that the UI it frees is still the default. */
        ASSERT_OK(openssl_ask_password_ui_new(&request, &ui1));
        ASSERT_OK(openssl_ask_password_ui_new(&request, &ui2));
        ui2 = openssl_ask_password_ui_free(ui2);
        ui1 = openssl_ask_password_ui_free(ui1);
}

static void reply_password_request(const char *directory, const char *reply, usec_t *ret_not_after) {
        _cleanup_free_ char *pattern = path_join(directory, "ask.*");
        _cleanup_strv_free_ char **files = NULL;
        usec_t until = now(CLOCK_MONOTONIC) + 10 * USEC_PER_SEC;

        ASSERT_NOT_NULL(pattern);
        for (;;) {
                int r = safe_glob(pattern, GLOB_NOSORT, &files);
                if (r != -ENOENT) {
                        ASSERT_OK(r);
                        break;
                }
                ASSERT_LT(now(CLOCK_MONOTONIC), until);
                ASSERT_OK(usleep_safe(10 * USEC_PER_MSEC));
        }
        ASSERT_EQ(strv_length(files), 1u);

        _cleanup_free_ char *socket_name = NULL;
        uint64_t not_after = 0;
        const ConfigTableItem items[] = {
                { "Ask", "Socket",   config_parse_string, CONFIG_PARSE_STRING_SAFE, &socket_name },
                { "Ask", "NotAfter", config_parse_uint64, 0,                        &not_after   },
                {}
        };
        ASSERT_OK(config_parse(/* unit= */ NULL, files[0], /* f= */ NULL, "Ask\0", config_item_table_lookup, items,
                               CONFIG_PARSE_RELAXED|CONFIG_PARSE_WARN, /* userdata= */ NULL, /* ret_stat= */ NULL));
        ASSERT_NOT_NULL(socket_name);

        _cleanup_close_ int fd = ASSERT_OK(xsocket(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0));
        ASSERT_OK(connect_unix_path(fd, AT_FDCWD, socket_name));
        ASSERT_EQ(send(fd, reply, strlen(reply), MSG_NOSIGNAL), (ssize_t) strlen(reply));

        *ret_not_after = not_after;
}

TEST(openssl_ask_password_ui_user_agent) {
        /* Unprivileged users can't create password requests in /run/systemd/ask-password/, so the OpenSSL
         * UI of an unprivileged process must query the per-user password agents. Decrypt a passphrase-
         * protected PEM key in a child process without a TTY and check that the passphrase request shows
         * up in $XDG_RUNTIME_DIR/systemd/ask-password/, where the test answers it. The request must time
         * out DEFAULT_TIMEOUT_USEC after the prompt. The test creates the UI before it starts the child,
         * so NotAfter= must be later than the start of the child plus DEFAULT_TIMEOUT_USEC. */
        static const char key[] =
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                "MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAcis8G6jXMJ6uaBB37\n"
                "2GFEAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQvYjPSTR7Nw8+I1lA\n"
                "fD8iPwRAamn534jwzotm/F/jQNdMKuhIwOwK/1QfHf+EBDXLZf3xGAU014/OTI61\n"
                "vMaH2wHk3jcbQPa4wMl2naaMn0RqBA==\n"
                "-----END ENCRYPTED PRIVATE KEY-----\n";
        _cleanup_(rm_rf_physical_and_freep) char *runtime = NULL;
        _cleanup_free_ char *key_path = NULL, *directory = NULL;
        _cleanup_(openssl_ask_password_ui_freep) OpenSSLAskPasswordUI *ui = NULL;
        _cleanup_(pidref_done) PidRef child = PIDREF_NULL;
        AskPasswordRequest request = {
                .tty_fd = -EBADF,
                .hup_fd = -EBADF,
        };
        usec_t before, not_after;
        int r;

        if (geteuid() == 0)
                return (void) log_tests_skipped("Running as root, which queries the system password agents");

        ASSERT_OK(openssl_ask_password_ui_new(&request, &ui));
        if (!ui)
                return (void) log_tests_skipped("OpenSSL UI API is not supported");

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-crypto-util.XXXXXX", &runtime));
        ASSERT_OK_ERRNO(setenv("XDG_RUNTIME_DIR", runtime, 1));
        key_path = path_join(runtime, "key.pem");
        ASSERT_NOT_NULL(key_path);
        ASSERT_OK(write_string_file(key_path, key, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_MODE_0600));
        directory = path_join(runtime, "systemd/ask-password");
        ASSERT_NOT_NULL(directory);
        /* The user manager creates $XDG_RUNTIME_DIR/systemd/, and the password query only creates the
         * ask-password/ directory below it. */
        ASSERT_OK(mkdir_parents(directory, 0755));

        before = now(CLOCK_MONOTONIC);

        /* Connect stdin of the child to /dev/null, so that the request goes to an agent instead of the TTY. */
        r = ASSERT_OK(pidref_safe_fork_full(
                        "(openssl-ui)",
                        (const int[]) { -EBADF, STDOUT_FILENO, STDERR_FILENO },
                        /* except_fds= */ NULL, /* n_except_fds= */ 0,
                        FORK_REARRANGE_STDIO|FORK_DEATHSIG_SIGKILL|FORK_LOG,
                        &child));
        if (r == 0) {
                _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;

                alarm(15);
                ASSERT_OK(openssl_load_private_key_from_file(key_path, &pkey));
                _exit(EXIT_SUCCESS);
        }

        reply_password_request(directory, "+test-password", &not_after);
        ASSERT_OK_ZERO(pidref_wait_for_terminate_and_check("(openssl-ui)", &child, WAIT_LOG));
        ASSERT_GT(not_after, before + DEFAULT_TIMEOUT_USEC);
        ASSERT_LE(not_after, now(CLOCK_MONOTONIC) + DEFAULT_TIMEOUT_USEC);
}

static int intro(void) {
        if (dlopen_libcrypto(LOG_DEBUG) < 0)
                return log_tests_skipped("libcrypto is not available");

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
