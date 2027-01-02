/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "login-util.h"
#include "tests.h"

TEST(session_id_valid) {
        /* Invalid Session ID */
        ASSERT_FALSE(session_id_valid(""));
        ASSERT_FALSE(session_id_valid(/* id= */ NULL));
        ASSERT_FALSE(session_id_valid("abc-123"));
        ASSERT_FALSE(session_id_valid("abc_123"));
        ASSERT_FALSE(session_id_valid("abc123*"));

        /* Valid Session ID */
        ASSERT_TRUE(session_id_valid("abc123"));
        ASSERT_TRUE(session_id_valid("AbCdEfG123456"));
        ASSERT_TRUE(session_id_valid("1234567890"));
        ASSERT_TRUE(session_id_valid("ABCDEFGHI"));
}

TEST(device_access_id_is_valid) {
        ASSERT_TRUE(device_access_id_is_valid("render"));
        ASSERT_TRUE(device_access_id_is_valid("foo-bar_7"));

        ASSERT_FALSE(device_access_id_is_valid(/* id= */ NULL));
        ASSERT_FALSE(device_access_id_is_valid(""));
        ASSERT_FALSE(device_access_id_is_valid("foo bar"));
        ASSERT_FALSE(device_access_id_is_valid("foo\n"));
        ASSERT_FALSE(device_access_id_is_valid("foo:bar"));
        ASSERT_FALSE(device_access_id_is_valid("foo/bar"));
        ASSERT_FALSE(device_access_id_is_valid("foo\\bar"));
        ASSERT_FALSE(device_access_id_is_valid("föö"));

        /* The full tag must not be longer than NAME_MAX */
        _cleanup_free_ char *max = NULL, *over = NULL;
        ASSERT_NOT_NULL(max = strrep("x", NAME_MAX - STRLEN("xaccess-")));
        ASSERT_NOT_NULL(over = strrep("x", NAME_MAX - STRLEN("xaccess-") + 1));
        ASSERT_TRUE(device_access_id_is_valid(max));
        ASSERT_FALSE(device_access_id_is_valid(over));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
