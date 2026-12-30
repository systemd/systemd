/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <string.h>

#include "log.h"
#include "pcre2-util.h"
#include "tests.h"
#include "time-util.h"

static void check_match(const char *pattern, const char *message, int expected) {
        _cleanup_(pcre2_code_freep) pcre2_code *compiled = NULL;

        log_debug("/* %s(\"%s\", \"%s\") */", __func__, pattern, message);

        ASSERT_OK(pattern_compile_and_log(pattern, PATTERN_COMPILE_CASE_SENSITIVE, &compiled));
        ASSERT_NOT_NULL(compiled);
        ASSERT_OK_EQ(pattern_matches_and_log(compiled, message, strlen(message), /* ret_ovec= */ NULL), expected);
}

TEST(pattern_matches) {
        check_match("^foo.*bar$", "foo waldo bar", /* expected= */ true);
        check_match("^foo.*bar$", "foo waldo", /* expected= */ false);

        /* An escaped backslash followed by a "C" is not the \C escape */
        check_match("a\\\\Cb", "a\\Cb", /* expected= */ true);
}

TEST(pattern_refuse_backslash_c) {
        FOREACH_STRING(pattern, "\\C", "foo\\Cbar", "(*UTF)\\C", "(*UTF)^(\\C)foo") {
                ASSERT_ERROR(pattern_compile_and_log(pattern, PATTERN_COMPILE_CASE_AUTO, /* ret= */ NULL), EINVAL);
                ASSERT_ERROR(pattern_compile_and_log(pattern, PATTERN_COMPILE_CASE_SENSITIVE, /* ret= */ NULL), EINVAL);
                ASSERT_ERROR(pattern_compile_and_log(pattern, PATTERN_COMPILE_CASE_INSENSITIVE, /* ret= */ NULL), EINVAL);
        }
}

TEST(pattern_utf8) {
        /* A single character, but two bytes */
        check_match("^\u00e4$", "\u00e4", /* expected= */ true);
        check_match("^.$", "\u00e4", /* expected= */ true);
        check_match("^..$", "\u00e4", /* expected= */ false);

        /* Invalid UTF-8 in the message doesn't get in the way of matching the rest, but never matches itself */
        check_match("waldo", "\xff\xfe waldo \xff", /* expected= */ true);
        check_match("^.", "\xff", /* expected= */ false);

        /* Invalid UTF-8 in the pattern is refused */
        ASSERT_ERROR(pattern_compile_and_log("\xff", PATTERN_COMPILE_CASE_SENSITIVE, /* ret= */ NULL), EINVAL);
}

TEST(pattern_case_auto) {
        static const struct {
                const char *pattern;
                const char *message;
                int expected;
        } table[] = {
                { "waldo",       "WALDO",       true  },
                { "Waldo",       "waldo",       false },
                { "\u00e4rger",  "\u00c4rger",  true  },
                { "\u00c4rger",  "\u00e4rger",  false },
                { "\u00c4rger",  "\u00c4rger",  true  },
                { "\u01c6",      "\u01c5",      true  },  /* titlecase letter */
                { "\u01c5",      "\u01c6",      false },
                { "\u01c5",      "\u01c5",      true  },
        };

        FOREACH_ELEMENT(t, table) {
                _cleanup_(pcre2_code_freep) pcre2_code *compiled = NULL;

                ASSERT_OK(pattern_compile_and_log(t->pattern, PATTERN_COMPILE_CASE_AUTO, &compiled));
                ASSERT_OK_EQ(pattern_matches_and_log(compiled, t->message, strlen(t->message), /* ret_ovec= */ NULL), t->expected);
        }
}

static int match_untrusted(const char *pattern, const char *message, size_t size) {
        _cleanup_(pcre2_code_freep) pcre2_code *compiled = NULL;
        size_t size_left = 512 * 1024;

        ASSERT_OK(pattern_compile_untrusted(pattern, &size_left, &compiled));
        ASSERT_LT(size_left, 512U * 1024U);

        usec_t start = now(CLOCK_THREAD_CPUTIME_ID);
        int r = pattern_matches_untrusted(compiled, message, size, usec_add(start, 10 * USEC_PER_MSEC));
        usec_t spent = usec_sub_unsigned(now(CLOCK_THREAD_CPUTIME_ID), start);

        log_debug("/* %s(\"%s\"): %i after " USEC_FMT "us */", __func__, pattern, r, spent);

        /* Be generous here, we might run under sanitizers or valgrind. Unbounded, these take a lot longer. */
        ASSERT_LT(spent, 2 * USEC_PER_SEC);
        return r;
}

TEST(pattern_matches_untrusted) {
        ASSERT_OK_POSITIVE(match_untrusted("^foo.*bar$", "foo waldo bar", strlen("foo waldo bar")));
        ASSERT_OK_ZERO(match_untrusted("^foo.*bar$", "foo waldo", strlen("foo waldo")));

        _cleanup_free_ char *s = ASSERT_NOT_NULL(new(char, 48000));
        memset(s, 'a', 48000);

        /* None of the patterns below match, since there's neither "x" nor "y" in the message. Note that PCRE2
         * would notice that right-away if they ended in a literal character instead of a character class. */

        FOREACH_STRING(pattern,
                       "(?:a|a){13}[xy]",               /* exponential, at each position */
                       "(a+)+[xy]",
                       "(?:(?=[^x]*+)){50}[xy]") {      /* few steps, but each scans the whole message */
                int r = match_untrusted(pattern, s, 48000);
                ASSERT_TRUE(IN_SET(r, -ETIME, -ENOBUFS));
        }
}

TEST(pattern_compile_untrusted_size) {
        _cleanup_(pcre2_code_freep) pcre2_code *compiled = NULL;
        size_t size_left = 1024;

        ASSERT_ERROR(pattern_compile_untrusted("(a){500}", &size_left, &compiled), E2BIG);
        ASSERT_NULL(compiled);
        ASSERT_EQ(size_left, 1024U);

        ASSERT_OK(pattern_compile_untrusted("a", &size_left, &compiled));
        ASSERT_LT(size_left, 1024U);
}

static int intro(void) {
        if (dlopen_pcre2(LOG_DEBUG) < 0)
                return log_tests_skipped("PCRE2 support is not available");

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
