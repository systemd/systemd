/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "memory-util.h"
#include "storagetm-pin.h"
#include "string-util.h"
#include "tests.h"

TEST(access_pin_generate) {
        _cleanup_free_ char *a = NULL, *b = NULL;

        ASSERT_OK(access_pin_generate(&a));
        ASSERT_OK(access_pin_generate(&b));

        ASSERT_EQ(strlen(a), ACCESS_PIN_CHARS);
        ASSERT_TRUE(in_charset(a, ACCESS_PIN_ALPHABET));
        ASSERT_EQ(strlen(b), ACCESS_PIN_CHARS);
        ASSERT_TRUE(in_charset(b, ACCESS_PIN_ALPHABET));
}

TEST(access_pin_is_valid) {
        _cleanup_(erase_and_freep) char *pin = NULL;

        ASSERT_OK(access_pin_generate(&pin));
        ASSERT_TRUE(access_pin_is_valid(pin));

        ASSERT_TRUE(access_pin_is_valid("12345678"));
        ASSERT_TRUE(access_pin_is_valid("Secret4711"));
        ASSERT_FALSE(access_pin_is_valid(/* pin= */ NULL));
        ASSERT_FALSE(access_pin_is_valid(""));
        ASSERT_FALSE(access_pin_is_valid("1"));
        ASSERT_FALSE(access_pin_is_valid("1234567"));
        ASSERT_FALSE(access_pin_is_valid("1234 5678"));
        ASSERT_FALSE(access_pin_is_valid("1234:5678"));
        ASSERT_FALSE(access_pin_is_valid("'12345678'"));

        _cleanup_free_ char *s = NULL;
        ASSERT_NOT_NULL(s = strrep("a", ACCESS_PIN_MAX));
        ASSERT_TRUE(access_pin_is_valid(s));
        ASSERT_NOT_NULL(strextend(&s, "a"));
        ASSERT_FALSE(access_pin_is_valid(s));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
