/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "escape.h"
#include "service.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "unit.h"

static void test_unit_escape_setting_one(
                const char *s,
                const char *expected_exec_env,
                const char *expected_exec,
                const char *expected_c) {

        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL,
                *s_esc = NULL, *a_esc = NULL, *b_esc = NULL, *c_esc = NULL, *d_esc = NULL;
        const char *t;

        if (!expected_exec_env)
                expected_exec_env = s;
        if (!expected_exec)
                expected_exec = expected_exec_env;
        if (!expected_c)
                expected_c = expected_exec;
        ASSERT_NOT_NULL(s_esc = cescape(s));

        ASSERT_NOT_NULL(t = unit_escape_setting(s, /* flags= */ 0, &a));
        ASSERT_NOT_NULL(a_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, a_esc);
        ASSERT_NULL(a);
        ASSERT_PTR_EQ(t, s);

        ASSERT_NOT_NULL(t = unit_escape_setting(s, UNIT_ESCAPE_EXEC_SYNTAX_ENV, &b));
        ASSERT_NOT_NULL(b_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, b_esc);
        ASSERT_TRUE(b == NULL || streq(b, t));
        ASSERT_STREQ(t, expected_exec_env);

        ASSERT_NOT_NULL(t = unit_escape_setting(s, UNIT_ESCAPE_EXEC_SYNTAX, &c));
        ASSERT_NOT_NULL(c_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, c_esc);
        ASSERT_TRUE(c == NULL || streq(c, t));
        ASSERT_STREQ(t, expected_exec);

        ASSERT_NOT_NULL(t = unit_escape_setting(s, UNIT_ESCAPE_C, &d));
        ASSERT_NOT_NULL(d_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, d_esc);
        ASSERT_TRUE(d == NULL || streq(d, t));
        ASSERT_STREQ(t, expected_c);
}

TEST(unit_escape_setting) {
        test_unit_escape_setting_one("/sbin/sbash", /* expected_exec_env= */ NULL, /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one("$", "$$", "$", "$");
        test_unit_escape_setting_one("$$", "$$$$", "$$", "$$");
        test_unit_escape_setting_one("'", "'", /* expected_exec= */ NULL, "\\'");
        test_unit_escape_setting_one("\"", "\\\"", /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one("\t", "\\t", /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one(" ", /* expected_exec_env= */ NULL, /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one("$;'\"\t\n", "$$;'\\\"\\t\\n", "$;'\\\"\\t\\n", "$;\\'\\\"\\t\\n");
}

static void test_unit_escape_line_continuations_one(const char *s, const char *expected) {
        _cleanup_free_ char *t = NULL, *s_esc = NULL, *t_esc = NULL;

        if (!expected)
                expected = s;

        ASSERT_NOT_NULL(s_esc = cescape(s));
        ASSERT_NOT_NULL(t = unit_escape_line_continuations(s));
        ASSERT_NOT_NULL(t_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, t_esc);
        ASSERT_STREQ(t, expected);
}

TEST(unit_escape_line_continuations) {
        test_unit_escape_line_continuations_one("", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("foo", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("foo bar\nbaz", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("\n\r\n", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("\\", "\\ ");
        test_unit_escape_line_continuations_one("foo\\", "foo\\ ");
        test_unit_escape_line_continuations_one("foo\\\\", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("foo\\\\\\", "foo\\\\\\ ");
        test_unit_escape_line_continuations_one("\\x\\", "\\x\\ ");
        test_unit_escape_line_continuations_one("a\\\nb", "a\\ \nb");
        test_unit_escape_line_continuations_one("a\\\rb", "a\\ \rb");
        test_unit_escape_line_continuations_one("a\\\r\nb", "a\\ \r\nb");
        test_unit_escape_line_continuations_one("a\\\n\rb", "a\\ \n\rb");
        test_unit_escape_line_continuations_one("a\\\\\nb", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("a\\\\\rb", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("a\\\nb\\", "a\\ \nb\\ ");
        /* Worst case: every line gets a space appended, which uses up the buffer exactly */
        test_unit_escape_line_continuations_one("\\\n\\\r\\", "\\ \n\\ \r\\ ");
}

static void test_unit_concat_strv_one(
                char **s,
                const char *expected_none,
                const char *expected_exec_env,
                const char *expected_exec,
                const char *expected_c) {

        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL,
                *s_ser = NULL, *s_esc = NULL, *a_esc = NULL, *b_esc = NULL, *c_esc = NULL, *d_esc = NULL;

        ASSERT_NOT_NULL(s_ser = strv_join(s, "_"));
        ASSERT_NOT_NULL(s_esc = cescape(s_ser));
        if (!expected_exec_env)
                expected_exec_env = expected_none;
        if (!expected_exec)
                expected_exec = expected_none;
        if (!expected_c)
                expected_c = expected_none;

        ASSERT_NOT_NULL(a = unit_concat_strv(s, /* flags= */ 0));
        ASSERT_NOT_NULL(a_esc = cescape(a));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, a_esc);
        ASSERT_STREQ(a, expected_none);

        ASSERT_NOT_NULL(b = unit_concat_strv(s, UNIT_ESCAPE_EXEC_SYNTAX_ENV));
        ASSERT_NOT_NULL(b_esc = cescape(b));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, b_esc);
        ASSERT_STREQ(b, expected_exec_env);

        ASSERT_NOT_NULL(c = unit_concat_strv(s, UNIT_ESCAPE_EXEC_SYNTAX));
        ASSERT_NOT_NULL(c_esc = cescape(c));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, c_esc);
        ASSERT_STREQ(c, expected_exec);

        ASSERT_NOT_NULL(d = unit_concat_strv(s, UNIT_ESCAPE_C));
        ASSERT_NOT_NULL(d_esc = cescape(d));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, d_esc);
        ASSERT_STREQ(d, expected_c);
}

TEST(unit_description_is_valid) {
        ASSERT_TRUE(unit_description_is_valid(/* description= */ NULL));
        ASSERT_TRUE(unit_description_is_valid(""));
        ASSERT_TRUE(unit_description_is_valid("Foo Bar"));
        ASSERT_TRUE(unit_description_is_valid("\"Foo\" \\Bar\\ – ünïcödé * ?"));
        ASSERT_TRUE(unit_description_is_valid("\\x5c"));
        ASSERT_TRUE(unit_description_is_valid("foo\\"));
        ASSERT_TRUE(unit_description_is_valid("\\"));

        ASSERT_FALSE(unit_description_is_valid("foo\nbar"));
        ASSERT_FALSE(unit_description_is_valid("foo\rbar"));
        ASSERT_FALSE(unit_description_is_valid("foo\tbar"));
        ASSERT_FALSE(unit_description_is_valid("foo\x1b[0m"));
        ASSERT_FALSE(unit_description_is_valid("foo\x7f"));
        ASSERT_FALSE(unit_description_is_valid("\xff"));
}

TEST(unit_concat_strv) {
        test_unit_concat_strv_one(STRV_MAKE("a", "b", "c"),
                                  "\"a\" \"b\" \"c\"",
                                  /* expected_exec_env= */ NULL,
                                  /* expected_exec= */ NULL,
                                  /* expected_c= */ NULL);
        test_unit_concat_strv_one(STRV_MAKE("a", " ", "$", "$$", ""),
                                  "\"a\" \" \" \"$\" \"$$\" \"\"",
                                  "\"a\" \" \" \"$$\" \"$$$$\" \"\"",
                                  /* expected_exec= */ NULL,
                                  /* expected_c= */ NULL);
        test_unit_concat_strv_one(STRV_MAKE("\n", " ", "\t"),
                                  "\"\n\" \" \" \"\t\"",
                                  "\"\\n\" \" \" \"\\t\"",
                                  "\"\\n\" \" \" \"\\t\"",
                                  "\"\\n\" \" \" \"\\t\"");
}

TEST(service_restart_backoff_enabled) {
        ASSERT_TRUE(service_restart_backoff_enabled(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4));
        ASSERT_FALSE(service_restart_backoff_enabled(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, /* restart_steps= */ 0));
        ASSERT_FALSE(service_restart_backoff_enabled(/* restart_usec= */ 0, 160 * USEC_PER_SEC, 4));
        ASSERT_FALSE(service_restart_backoff_enabled(10 * USEC_PER_SEC, USEC_INFINITY, 4));
        ASSERT_FALSE(service_restart_backoff_enabled(160 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4));
}

TEST(service_restart_usec_nth) {
        static const usec_t expected[] = { 10, 20, 40, 80, 160, 160, 160 };

        for (unsigned n = 1; n <= ELEMENTSOF(expected); n++)
                ASSERT_EQ(service_restart_usec_nth(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4, n),
                          expected[n - 1] * USEC_PER_SEC);

        ASSERT_EQ(service_restart_usec_nth(1 * USEC_PER_SEC, 64 * USEC_PER_SEC, 6, 6), 32 * USEC_PER_SEC);
        ASSERT_EQ(service_restart_usec_nth(5 * USEC_PER_SEC, 60 * USEC_PER_SEC, 3, 2), 11447142u);

        ASSERT_EQ(service_restart_usec_nth(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, /* restart_steps= */ 0, 3), 10 * USEC_PER_SEC);
        ASSERT_EQ(service_restart_usec_nth(10 * USEC_PER_SEC, USEC_INFINITY, 4, 3), 10 * USEC_PER_SEC);
        ASSERT_EQ(service_restart_usec_nth(/* restart_usec= */ 0, 160 * USEC_PER_SEC, 4, 3), 0u);
        ASSERT_EQ(service_restart_usec_nth(160 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4, 3), 160 * USEC_PER_SEC);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
