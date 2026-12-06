/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "hexdecoct.h"
#include "sha256.h"
#include "tests.h"

static void test_sha256_one(const char *key, const char *expect) {
        uint8_t result[SHA256_DIGEST_SIZE + 3];

        log_debug("\"%s\" → %s", key, expect);

        _cleanup_free_ char *str = ASSERT_NOT_NULL(new(char, strlen(key) + 4));

        /* This tests unaligned buffers. */

        for (size_t i = 0; i < 4; i++) {
                strcpy(str + i, key);

                for (size_t j = 0; j < 4; j++) {
                        _cleanup_free_ char *hex_result = NULL;
                        struct sha256_ctx ctx;

                        sha256_init_ctx(&ctx);
                        sha256_process_string(str + i, &ctx);
                        sha256_finish_ctx(&ctx, result + j);

                        hex_result = ASSERT_NOT_NULL(hexmem(result + j, SHA256_DIGEST_SIZE));
                        ASSERT_STREQ(hex_result, expect);
                }
        }
}

TEST(sha256) {
        /* Results compared with output of 'echo -n "<input>" | sha256sum -' */

        test_sha256_one("abcdefghijklmnopqrstuvwxyz",
                        "71c480df93d6ae2f1efad1447c66c9525e316218cf51fc8d9ed832f2daf18b73");
        test_sha256_one("ほげほげあっちょんぶりけ",
                        "ce7225683653be3b74861c5a4323b6baf3c3ceb361413ca99e3a5b52c04411bd");
        test_sha256_one("0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789",
                        "9cfe7faff7054298ca87557e15a10262de8d3eee77827417fbdfea1c41b9ec23");

        ASSERT_MEMEQ(SHA256_EMPTY, SHA256_DIRECT("", 0), SHA256_DIGEST_SIZE);
        ASSERT_MEMEQ(SHA256_EMPTY, SHA256_DIRECT(NULL, 0), SHA256_DIGEST_SIZE);

        /* SIZE_MAX means the input is a NUL-terminated string */
        ASSERT_MEMEQ(SHA256_EMPTY, SHA256_DIRECT("", SIZE_MAX), SHA256_DIGEST_SIZE);
        ASSERT_MEMEQ(SHA256_DIRECT("foobar", SIZE_MAX), SHA256_DIRECT("foobar", 6), SHA256_DIGEST_SIZE);
        ASSERT_MEMEQ(sha256_direct_string("foobar", (uint8_t[SHA256_DIGEST_SIZE]) {}), SHA256_DIRECT("foobar", 6), SHA256_DIGEST_SIZE);
}

DEFINE_TEST_MAIN(LOG_INFO);
