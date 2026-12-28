/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/utsname.h>
#include <unistd.h>

#include "alloc-util.h"
#include "extract-word.h"
#include "locale-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "utf8.h"
#include "version.h"

TEST(ellipsize_mem_ansi_short) {
        _cleanup_free_ char *a = ellipsize_mem("X\x1b[m", 4, 1, 50);
        ASSERT_NOT_NULL(a);

        _cleanup_free_ char *b = ellipsize_mem(" \x1b[A", 4, 1, /* percent= */ 0);
        ASSERT_NOT_NULL(b);

        _cleanup_free_ char *c = ellipsize_mem("\x1b[m", 3, 1, 50);
        ASSERT_NOT_NULL(c);
}

TEST(ellipsize_mem_tab) {
        /* unichar_console_width() counts a tab as eight character cells. Callers such as
         * format-table.c measure a field with utf8_console_width() and then ask ellipsize() to fit it
         * into that many columns, so ellipsize() must not count a tab as a single cell: the result
         * would still overflow the column that the measurement had just asked us to fit. */

        unsigned percent;

        FOREACH_STRING(x,
                       "\t",
                       "a\tb",
                       "ab\tcd",
                       "\t\t\t",
                       "a\tb\tc\td\te",
                       "a\t你\tb")  /* tabs mixed with a wide character */
                for (size_t w = 1; w <= 24; w++)
                        /* Sweep the ellipsis placement too: it decides how much of the string the
                         * forward loop takes and how much is left to the backward one, and the two
                         * meet at quite different places for an eight cell tab than for a single cell
                         * character. */
                        FOREACH_ARGUMENT(percent, 0u, 30u, 50u, 90u, 100u) {
                                _cleanup_free_ char *e = ASSERT_NOT_NULL(ellipsize(x, w, percent));

                                ASSERT_LE(utf8_console_width(e), w);

                                /* And don't truncate what already fits. */
                                if (utf8_console_width(x) <= w)
                                        ASSERT_STREQ(e, x);
                        }

        /* Pin a couple of concrete results, so that a change to the assumed tab width or to where the
         * ellipsis lands shows up in the diff. Note that these are in terms of the flat eight cells
         * unichar_console_width() charges a tab, which is what our callers measure with; a terminal
         * instead advances to the next multiple of eight, and hence needs one column less for "a\tb"
         * at the start of a line. */
        _cleanup_free_ char *a = ASSERT_NOT_NULL(ellipsize("a\tb", 10, 50));
        ASSERT_STREQ(a, "a\tb");

        _cleanup_free_ char *b = ASSERT_NOT_NULL(ellipsize("a\tb", 9, 50));
        ASSERT_STREQ(b, "a…b");
}

TEST(xsprintf) {
        char buf[5];

        xsprintf(buf, "asdf");
        xsprintf(buf, "%4s", "a");
        xsprintf(buf, "%-4s", "a");
        xsprintf(buf, "%04d", 1);

        ASSERT_SIGNAL(xsprintf(buf, "asdfe"), SIGABRT);
        ASSERT_SIGNAL(xsprintf(buf, "asdfefghdhdhdhdhd"), SIGABRT);
        ASSERT_SIGNAL(xsprintf(buf, "%5s", "a"), SIGABRT);
}

TEST(string_erase) {
        char *x;
        x = strdupa_safe("");
        ASSERT_STREQ(string_erase(x), "");

        x = strdupa_safe("1");
        ASSERT_STREQ(string_erase(x), "");

        x = strdupa_safe("123456789");
        ASSERT_STREQ(string_erase(x), "");

        ASSERT_EQ(x[1], '\0');
        ASSERT_EQ(x[2], '\0');
        ASSERT_EQ(x[3], '\0');
        ASSERT_EQ(x[4], '\0');
        ASSERT_EQ(x[5], '\0');
        ASSERT_EQ(x[6], '\0');
        ASSERT_EQ(x[7], '\0');
        ASSERT_EQ(x[8], '\0');
        ASSERT_EQ(x[9], '\0');
}

static void test_free_and_strndup_one(char **t, const char *src, size_t l, const char *expected, bool change) {
        log_debug("%s: \"%s\", \"%s\", %zu (expect \"%s\", %s)",
                  __func__, strnull(*t), strnull(src), l, strnull(expected), yes_no(change));

        int r = free_and_strndup(t, src, l);
        ASSERT_STREQ(*t, expected);
        ASSERT_EQ(r, change); /* check that change occurs only when necessary */
}

TEST(free_and_strndup) {
        static const struct test_case {
                const char *src;
                size_t len;
                const char *expected;
        } cases[] = {
                     {"abc", 0, ""},
                     {"abc", 0, ""},
                     {"abc", 1, "a"},
                     {"abc", 2, "ab"},
                     {"abc", 3, "abc"},
                     {"abc", 4, "abc"},
                     {"abc", 5, "abc"},
                     {"abc", 5, "abc"},
                     {"abc", 4, "abc"},
                     {"abc", 3, "abc"},
                     {"abc", 2, "ab"},
                     {"abc", 1, "a"},
                     {"abc", 0, ""},

                     {"", 0, ""},
                     {"", 1, ""},
                     {"", 2, ""},
                     {"", 0, ""},
                     {"", 1, ""},
                     {"", 2, ""},
                     {"", 2, ""},
                     {"", 1, ""},
                     {"", 0, ""},

                     {NULL, 0, NULL},

                     {"foo", 3, "foo"},
                     {"foobar", 6, "foobar"},
        };

        _cleanup_free_ char *t = NULL;
        const char *prev_expected = t;

        FOREACH_ELEMENT(c, cases) {
                test_free_and_strndup_one(&t,
                                          c->src, c->len, c->expected,
                                          !streq_ptr(c->expected, prev_expected));
                prev_expected = t;
        }
}

TEST(strdup_to_full) {
        _cleanup_free_ char *dst;

        ASSERT_OK_EQ(strdup_to_full(/* ret= */ NULL, /* src= */ NULL), 0);
        ASSERT_OK_EQ(strdup_to_full(&dst, /* src= */ NULL), 0);

        ASSERT_OK_EQ(strdup_to_full(/* ret= */ NULL, ""), 1);
        ASSERT_OK_EQ(strdup_to_full(&dst, ""), 1);
        ASSERT_STREQ(dst, "");
        dst = mfree(dst);

        ASSERT_OK_EQ(strdup_to_full(/* ret= */ NULL, "x"), 1);
        ASSERT_OK_EQ(strdup_to_full(&dst, "x"), 1);
        ASSERT_STREQ(dst, "x");
}

TEST(strdup_to) {
        _cleanup_free_ char *dst;

        ASSERT_OK_ZERO(strdup_to(&dst, /* src= */ NULL));

        ASSERT_OK_ZERO(strdup_to(&dst, ""));
        ASSERT_STREQ(dst, "");
        dst = mfree(dst);

        ASSERT_OK_ZERO(strdup_to(&dst, "x"));
        ASSERT_STREQ(dst, "x");
}

TEST(ascii_strcasecmp_n) {
        ASSERT_EQ(ascii_strcasecmp_n("", "", 0), 0);
        ASSERT_EQ(ascii_strcasecmp_n("", "", 1), 0);
        ASSERT_LT(ascii_strcasecmp_n("", "a", 1), 0);
        ASSERT_LT(ascii_strcasecmp_n("", "a", 2), 0);
        ASSERT_GT(ascii_strcasecmp_n("a", "", 1), 0);
        ASSERT_GT(ascii_strcasecmp_n("a", "", 2), 0);
        ASSERT_EQ(ascii_strcasecmp_n("a", "a", 1), 0);
        ASSERT_EQ(ascii_strcasecmp_n("a", "a", 2), 0);
        ASSERT_LT(ascii_strcasecmp_n("a", "b", 1), 0);
        ASSERT_LT(ascii_strcasecmp_n("a", "b", 2), 0);
        ASSERT_GT(ascii_strcasecmp_n("b", "a", 1), 0);
        ASSERT_GT(ascii_strcasecmp_n("b", "a", 2), 0);
        ASSERT_EQ(ascii_strcasecmp_n("xxxxyxxxx", "xxxxYxxxx", 9), 0);
        ASSERT_LT(ascii_strcasecmp_n("xxxxxxxxx", "xxxxyxxxx", 9), 0);
        ASSERT_LT(ascii_strcasecmp_n("xxxxXxxxx", "xxxxyxxxx", 9), 0);
        ASSERT_LT(ascii_strcasecmp_n("xxxxxxxxx", "xxxxYxxxx", 9), 0);
        ASSERT_LT(ascii_strcasecmp_n("xxxxXxxxx", "xxxxYxxxx", 9), 0);

        ASSERT_EQ(ascii_strcasecmp_n("xxxxYxxxx", "xxxxYxxxx", 9), 0);
        ASSERT_GT(ascii_strcasecmp_n("xxxxyxxxx", "xxxxxxxxx", 9), 0);
        ASSERT_GT(ascii_strcasecmp_n("xxxxyxxxx", "xxxxXxxxx", 9), 0);
        ASSERT_GT(ascii_strcasecmp_n("xxxxYxxxx", "xxxxxxxxx", 9), 0);
        ASSERT_GT(ascii_strcasecmp_n("xxxxYxxxx", "xxxxXxxxx", 9), 0);
}

TEST(ascii_strcasecmp_nn) {
        ASSERT_EQ(ascii_strcasecmp_nn("", 0, "", 0), 0);
        ASSERT_LT(ascii_strcasecmp_nn("", 0, "", 1), 0);
        ASSERT_GT(ascii_strcasecmp_nn("", 1, "", 0), 0);
        ASSERT_EQ(ascii_strcasecmp_nn("", 1, "", 1), 0);

        ASSERT_EQ(ascii_strcasecmp_nn("aaaa", 4, "aaAa", 4), 0);
        ASSERT_LT(ascii_strcasecmp_nn("aaa", 3, "aaAa", 4), 0);
        ASSERT_LT(ascii_strcasecmp_nn("aaa", 4, "aaAa", 4), 0);
        ASSERT_GT(ascii_strcasecmp_nn("aaaa", 4, "aaA", 3), 0);
        ASSERT_GT(ascii_strcasecmp_nn("aaaa", 4, "AAA", 4), 0);

        ASSERT_LT(ascii_strcasecmp_nn("aaaa", 4, "bbbb", 4), 0);
        ASSERT_LT(ascii_strcasecmp_nn("aaAA", 4, "BBbb", 4), 0);
        ASSERT_GT(ascii_strcasecmp_nn("BBbb", 4, "aaaa", 4), 0);
}

TEST(cellescape) {
        char buf[40];

        ASSERT_STREQ(cellescape(buf, 1, ""), "");
        ASSERT_STREQ(cellescape(buf, 1, "1"), "");
        ASSERT_STREQ(cellescape(buf, 1, "12"), "");

        ASSERT_STREQ(cellescape(buf, 2, ""), "");
        ASSERT_STREQ(cellescape(buf, 2, "1"), "1");
        ASSERT_STREQ(cellescape(buf, 2, "12"), ".");
        ASSERT_STREQ(cellescape(buf, 2, "123"), ".");

        ASSERT_STREQ(cellescape(buf, 3, ""), "");
        ASSERT_STREQ(cellescape(buf, 3, "1"), "1");
        ASSERT_STREQ(cellescape(buf, 3, "12"), "12");
        ASSERT_STREQ(cellescape(buf, 3, "123"), "..");
        ASSERT_STREQ(cellescape(buf, 3, "1234"), "..");

        ASSERT_STREQ(cellescape(buf, 4, ""), "");
        ASSERT_STREQ(cellescape(buf, 4, "1"), "1");
        ASSERT_STREQ(cellescape(buf, 4, "12"), "12");
        ASSERT_STREQ(cellescape(buf, 4, "123"), "123");
        ASSERT_STREQ(cellescape(buf, 4, "1234"), is_locale_utf8() ? "…" : "...");
        ASSERT_STREQ(cellescape(buf, 4, "12345"), is_locale_utf8() ? "…" : "...");

        ASSERT_STREQ(cellescape(buf, 5, ""), "");
        ASSERT_STREQ(cellescape(buf, 5, "1"), "1");
        ASSERT_STREQ(cellescape(buf, 5, "12"), "12");
        ASSERT_STREQ(cellescape(buf, 5, "123"), "123");
        ASSERT_STREQ(cellescape(buf, 5, "1234"), "1234");
        ASSERT_STREQ(cellescape(buf, 5, "12345"), is_locale_utf8() ? "1…" : "1...");
        ASSERT_STREQ(cellescape(buf, 5, "123456"), is_locale_utf8() ? "1…" : "1...");

        ASSERT_STREQ(cellescape(buf, 1, "\020"), "");
        ASSERT_STREQ(cellescape(buf, 2, "\020"), ".");
        ASSERT_STREQ(cellescape(buf, 3, "\020"), "..");
        ASSERT_STREQ(cellescape(buf, 4, "\020"), is_locale_utf8() ? "…" : "...");
        ASSERT_STREQ(cellescape(buf, 5, "\020"), "\\020");

        ASSERT_STREQ(cellescape(buf, 5, "1234\020"), is_locale_utf8() ? "1…" : "1...");
        ASSERT_STREQ(cellescape(buf, 6, "1234\020"), is_locale_utf8() ? "12…" : "12...");
        ASSERT_STREQ(cellescape(buf, 7, "1234\020"), is_locale_utf8() ? "123…" : "123...");
        ASSERT_STREQ(cellescape(buf, 8, "1234\020"), is_locale_utf8() ? "1234…" : "1234...");
        ASSERT_STREQ(cellescape(buf, 9, "1234\020"), "1234\\020");

        ASSERT_STREQ(cellescape(buf, 1, "\t\n"), "");
        ASSERT_STREQ(cellescape(buf, 2, "\t\n"), ".");
        ASSERT_STREQ(cellescape(buf, 3, "\t\n"), "..");
        ASSERT_STREQ(cellescape(buf, 4, "\t\n"), is_locale_utf8() ? "…" : "...");
        ASSERT_STREQ(cellescape(buf, 5, "\t\n"), "\\t\\n");

        ASSERT_STREQ(cellescape(buf, 5, "1234\t\n"), is_locale_utf8() ? "1…" : "1...");
        ASSERT_STREQ(cellescape(buf, 6, "1234\t\n"), is_locale_utf8() ? "12…" : "12...");
        ASSERT_STREQ(cellescape(buf, 7, "1234\t\n"), is_locale_utf8() ? "123…" : "123...");
        ASSERT_STREQ(cellescape(buf, 8, "1234\t\n"), is_locale_utf8() ? "1234…" : "1234...");
        ASSERT_STREQ(cellescape(buf, 9, "1234\t\n"), "1234\\t\\n");

        ASSERT_STREQ(cellescape(buf, 4, "x\t\020\n"), is_locale_utf8() ? "…" : "...");
        ASSERT_STREQ(cellescape(buf, 5, "x\t\020\n"), is_locale_utf8() ? "x…" : "x...");
        ASSERT_STREQ(cellescape(buf, 6, "x\t\020\n"), is_locale_utf8() ? "x…" : "x...");
        ASSERT_STREQ(cellescape(buf, 7, "x\t\020\n"), is_locale_utf8() ? "x\\t…" : "x\\t...");
        ASSERT_STREQ(cellescape(buf, 8, "x\t\020\n"), is_locale_utf8() ? "x\\t…" : "x\\t...");
        ASSERT_STREQ(cellescape(buf, 9, "x\t\020\n"), is_locale_utf8() ? "x\\t…" : "x\\t...");
        ASSERT_STREQ(cellescape(buf, 10, "x\t\020\n"), "x\\t\\020\\n");

        ASSERT_STREQ(cellescape(buf, 6, "1\011"), "1\\t");
        ASSERT_STREQ(cellescape(buf, 6, "1\020"), "1\\020");
        ASSERT_STREQ(cellescape(buf, 6, "1\020x"), is_locale_utf8() ? "1…" : "1...");

        ASSERT_STREQ(cellescape(buf, 40, "1\020"), "1\\020");
        ASSERT_STREQ(cellescape(buf, 40, "1\020x"), "1\\020x");

        ASSERT_STREQ(cellescape(buf, 40, "\a\b\f\n\r\t\v\\\"'"), "\\a\\b\\f\\n\\r\\t\\v\\\\\\\"\\'");
        ASSERT_STREQ(cellescape(buf, 6, "\a\b\f\n\r\t\v\\\"'"), is_locale_utf8() ? "\\a…" : "\\a...");
        ASSERT_STREQ(cellescape(buf, 7, "\a\b\f\n\r\t\v\\\"'"), is_locale_utf8() ? "\\a…" : "\\a...");
        ASSERT_STREQ(cellescape(buf, 8, "\a\b\f\n\r\t\v\\\"'"), is_locale_utf8() ? "\\a\\b…" : "\\a\\b...");

        ASSERT_STREQ(cellescape(buf, sizeof buf, "1\020"), "1\\020");
        ASSERT_STREQ(cellescape(buf, sizeof buf, "1\020x"), "1\\020x");
}

TEST(streq_ptr) {
        ASSERT_STREQ(NULL, NULL);
        ASSERT_NOT_STREQ("abc", "cdef");
}

TEST(strstrip) {
        char *ret, input[] = "   hello, waldo.   ";

        ret = strstrip(input);
        ASSERT_STREQ(ret, "hello, waldo.");
}

TEST(strextend) {
        _cleanup_free_ char *str = NULL;

        ASSERT_NOT_NULL(strextend(&str, NULL));
        ASSERT_STREQ(str, "");
        ASSERT_NOT_NULL(strextend(&str, "", "0", "", "", "123"));
        ASSERT_STREQ(str, "0123");
        ASSERT_NOT_NULL(strextend(&str, "456", "78", "9"));
        ASSERT_STREQ(str, "0123456789");

        ASSERT_NOT_NULL(strextend(&str, "more", NULL, "huch"));
        ASSERT_STREQ(str, "0123456789more");

        ASSERT_NOT_NULL(strextend(&str, "MORE", POINTER_MAX, "HUCH"));
        ASSERT_STREQ(str, "0123456789moreMOREHUCH");
}

TEST(strextend_with_separator) {
        _cleanup_free_ char *str = NULL;

        ASSERT_NOT_NULL(strextend_with_separator(&str, NULL, NULL));
        ASSERT_STREQ(str, "");
        str = mfree(str);

        ASSERT_NOT_NULL(strextend_with_separator(&str, "...", NULL));
        ASSERT_STREQ(str, "");
        ASSERT_NOT_NULL(strextend_with_separator(&str, "...", NULL));
        ASSERT_STREQ(str, "");
        str = mfree(str);

        ASSERT_NOT_NULL(strextend_with_separator(&str, "xyz", "a", "bb", "ccc"));
        ASSERT_STREQ(str, "axyzbbxyzccc");
        str = mfree(str);

        ASSERT_NOT_NULL(strextend_with_separator(&str, ",", "start", "", "1", "234"));
        ASSERT_STREQ(str, "start,,1,234");
        ASSERT_NOT_NULL(strextend_with_separator(&str, ";", "more", "5", "678"));
        ASSERT_STREQ(str, "start,,1,234;more;5;678");

        ASSERT_NOT_NULL(strextend_with_separator(&str, ";", "xxxx", POINTER_MAX, "yyy"));
        ASSERT_STREQ(str, "start,,1,234;more;5;678;xxxx;yyy");
}

static void test_strextend_invalid_length(char *s, size_t len) {
        ASSERT_SIGNAL(strextend_full(&s, &len, /* separator= */ NULL, "!"), SIGABRT);
        ASSERT_SIGNAL(strextendn_full(&s, &len, "!", 1), SIGABRT);
        ASSERT_SIGNAL(strextendf_full(&s, &len, /* separator= */ NULL, "%u", 1u), SIGABRT);
}

TEST(strextend_full) {
        _cleanup_free_ char *s = NULL;
        size_t len = 0;

        ASSERT_NOT_NULL(strextend_full(&s, &len, ":", ""));
        ASSERT_EQ(len, 0U);
        ASSERT_STREQ(s, "");

        ASSERT_NOT_NULL(strextend_full(&s, &len, "::", "one", POINTER_MAX, "", "two"));
        ASSERT_STREQ(s, "one::::two");
        ASSERT_EQ(len, strlen(s));

        char *end = ASSERT_NOT_NULL(strextend_full(&s, &len, ",", "three"));
        ASSERT_STREQ(s, "one::::two,three");
        ASSERT_EQ(len, strlen(s));
        ASSERT_PTR_EQ(end, s + len);

        len = SIZE_MAX;
        ASSERT_NOT_NULL(strextend_full(&s, &len, NULL, "!"));
        ASSERT_STREQ(s, "one::::two,three!");
        ASSERT_EQ(len, strlen(s));

        ASSERT_NOT_NULL(strextendn_full(&s, &len, "abcde", 3));
        ASSERT_NOT_NULL(strextendn_full(&s, &len, "x\0y", 3));
        ASSERT_OK(strextendf_full(&s, &len, " ", "%s=%u", "n", 42u));
        ASSERT_STREQ(s, "one::::two,three!abcx n=42");
        ASSERT_EQ(len, strlen(s));

        test_strextend_invalid_length(s, len - 1);
        test_strextend_invalid_length(/* s= */ NULL, 1);
}

TEST(strextendf_full) {
        _cleanup_free_ char *s = ASSERT_NOT_NULL(strdup("prefix"));
        _cleanup_free_ char *word = ASSERT_NOT_NULL(strrep("abc", 100));
        size_t len = SIZE_MAX;

        ASSERT_OK(strextendf_full(&s, &len, "::", "%s-%u", word, 42u));
        ASSERT_EQ(len, strlen(s));
        ASSERT_STREQ(s, strjoina("prefix::", word, "-42"));

        ASSERT_OK(strextendf_full(&s, &len, "/", "tail%cignored", '\0'));
        ASSERT_EQ(len, strlen(s));
        ASSERT_OK(strextendf_full(&s, &len, " ", "%s", "end"));
        ASSERT_STREQ(s, strjoina("prefix::", word, "-42/tail end"));
        ASSERT_EQ(len, strlen(s));

        /* Make the separator alone exceed the available space by one byte, regardless of allocator rounding. */
        const char *separator = strrepa("-", MALLOC_SIZEOF_SAFE(s) - len + 1);
        const char *expected = strjoina(s, separator, "42");
        ASSERT_OK(strextendf_full(&s, &len, separator, "%u", 42u));
        ASSERT_STREQ(s, expected);
        ASSERT_EQ(len, strlen(expected));
}

TEST(strrep) {
        _cleanup_free_ char *one = NULL, *three = NULL, *zero = NULL;
        char *onea, *threea;

        one = strrep("waldo", 1);
        three = strrep("waldo", 3);
        zero = strrep("waldo", 0);

        ASSERT_STREQ(one, "waldo");
        ASSERT_STREQ(three, "waldowaldowaldo");
        ASSERT_STREQ(zero, "");

        onea = strrepa("waldo", 1);
        threea = strrepa("waldo", 3);

        ASSERT_STREQ(onea, "waldo");
        ASSERT_STREQ(threea, "waldowaldowaldo");

        ASSERT_NULL(strrep("waldo", SIZE_MAX - 1));
}

TEST(string_has_cc) {
        ASSERT_TRUE(string_has_cc("abc\1", /* ok= */ NULL));
        ASSERT_TRUE(string_has_cc("abc\x7f", /* ok= */ NULL));
        ASSERT_TRUE(string_has_cc("abc\x7f", /* ok= */ NULL));
        ASSERT_TRUE(string_has_cc("abc\t\x7f", "\t"));
        ASSERT_TRUE(string_has_cc("abc\t\x7f", "\t"));
        ASSERT_TRUE(string_has_cc("\x7f", "\t"));
        ASSERT_TRUE(string_has_cc("\x7f", "\t\a"));

        ASSERT_FALSE(string_has_cc("abc\t\t", "\t"));
        ASSERT_FALSE(string_has_cc("abc\t\t\a", "\t\a"));
        ASSERT_FALSE(string_has_cc("a\ab\tc", "\t\a"));
}

TEST(ascii_strlower) {
        char a[] = "AabBcC Jk Ii Od LKJJJ kkd LK";
        ASSERT_STREQ(ascii_strlower(a), "aabbcc jk ii od lkjjj kkd lk");
}

TEST(strshorten) {
        char s[] = "foobar";

        ASSERT_EQ(strlen(strshorten(s, SIZE_MAX)), 6U);
        ASSERT_EQ(strlen(strshorten(s, SIZE_MAX-1)), 6U);
        ASSERT_EQ(strlen(strshorten(s, SIZE_MAX-2)), 6U);
        ASSERT_EQ(strlen(strshorten(s, 6)), 6U);
        ASSERT_EQ(strlen(strshorten(s, 7)), 6U);
        ASSERT_EQ(strlen(strshorten(s, 12)), 6U);
        ASSERT_EQ(strlen(strshorten(s, 5)), 5U);
        ASSERT_EQ(strlen(strshorten(s, 2)), 2U);
        ASSERT_EQ(strlen(strshorten(s, 0)), 0U);
}

TEST(strjoina) {
        char *actual;

        actual = strjoina("", "foo", "bar");
        ASSERT_STREQ(actual, "foobar");

        actual = strjoina("foo", "bar", "baz");
        ASSERT_STREQ(actual, "foobarbaz");

        actual = strjoina("foo", "", "bar", "baz");
        ASSERT_STREQ(actual, "foobarbaz");

        actual = strjoina("foo");
        ASSERT_STREQ(actual, "foo");

        actual = strjoina(NULL);
        ASSERT_STREQ(actual, "");

        actual = strjoina(NULL, "foo");
        ASSERT_STREQ(actual, "");

        actual = strjoina("foo", NULL, "bar");
        ASSERT_STREQ(actual, "foo");

        actual = strjoina("/sys/fs/cgroup/", "dn", "/a/b/c", "/cgroup.procs");
        ASSERT_STREQ(actual, "/sys/fs/cgroup/dn/a/b/c/cgroup.procs");

        actual = strjoina("/sys/fs/cgroup/", "dn", NULL, NULL);
        ASSERT_STREQ(actual, "/sys/fs/cgroup/dn");
}

TEST(strjoin) {
        char *actual;

        actual = strjoin("", "foo", "bar");
        ASSERT_STREQ(actual, "foobar");
        free(actual);

        actual = strjoin("foo", "bar", "baz");
        ASSERT_STREQ(actual, "foobarbaz");
        free(actual);

        actual = strjoin("foo", "", "bar", "baz");
        ASSERT_STREQ(actual, "foobarbaz");
        free(actual);

        actual = strjoin("foo", NULL);
        ASSERT_STREQ(actual, "foo");
        free(actual);

        actual = strjoin(NULL, NULL);
        ASSERT_STREQ(actual, "");
        free(actual);

        actual = strjoin(NULL, "foo");
        ASSERT_STREQ(actual, "");
        free(actual);

        actual = strjoin("foo", NULL, "bar");
        ASSERT_STREQ(actual, "foo");
        free(actual);

        actual = strjoin("foo", POINTER_MAX, "bar");
        ASSERT_STREQ(actual, "foobar");
        free(actual);
}

TEST(strcmp_ptr) {
        ASSERT_EQ(strcmp_ptr(NULL, NULL), 0);
        ASSERT_GT(strcmp_ptr("", NULL), 0);
        ASSERT_GT(strcmp_ptr("foo", NULL), 0);
        ASSERT_LT(strcmp_ptr(NULL, ""), 0);
        ASSERT_LT(strcmp_ptr(NULL, "bar"), 0);
        ASSERT_GT(strcmp_ptr("foo", "bar"), 0);
        ASSERT_LT(strcmp_ptr("bar", "baz"), 0);
        ASSERT_EQ(strcmp_ptr("foo", "foo"), 0);
        ASSERT_EQ(strcmp_ptr("", ""), 0);
}

TEST(foreach_word) {
        const char *test = "test abc d\te   f   ";
        const char * const expected[] = {
                "test",
                "abc",
                "d",
                "e",
                "f",
        };

        size_t i = 0;
        int r;
        for (const char *p = test;;) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&p, &word, /* separators= */ NULL, /* flags= */ 0);
                if (r == 0) {
                        ASSERT_EQ(i, ELEMENTSOF(expected));
                        break;
                }
                ASSERT_OK_POSITIVE(r);

                ASSERT_STREQ(expected[i++], word);
        }
}

static void check(const char *test, char** expected, bool trailing) {
        size_t i = 0;
        int r;

        printf("<<<%s>>>\n", test);
        for (;;) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&test, &word, /* separators= */ NULL, EXTRACT_UNQUOTE);
                if (r == 0) {
                        ASSERT_FALSE(trailing);
                        break;
                } else if (r < 0) {
                        ASSERT_TRUE(trailing);
                        break;
                }

                ASSERT_STREQ(word, expected[i++]);
                printf("<%s>\n", word);
        }
        ASSERT_NULL(expected[i]);
}

TEST(foreach_word_quoted) {
        check("test a b c 'd' e '' '' hhh '' '' \"a b c\"",
              STRV_MAKE("test",
                        "a",
                        "b",
                        "c",
                        "d",
                        "e",
                        "",
                        "",
                        "hhh",
                        "",
                        "",
                        "a b c"),
              /* trailing= */ false);

        check("test \"xxx",
              STRV_MAKE("test"),
              /* trailing= */ true);

        check("test\\",
              STRV_EMPTY,
              /* trailing= */ true);
}

TEST(endswith) {
        ASSERT_NOT_NULL(endswith("foobar", "bar"));
        ASSERT_NOT_NULL(endswith("foobar", ""));
        ASSERT_NOT_NULL(endswith("foobar", "foobar"));
        ASSERT_NOT_NULL(endswith("", ""));

        ASSERT_NULL(endswith("foobar", "foo"));
        ASSERT_NULL(endswith("foobar", "foobarfoofoo"));
}

TEST(endswith_no_case) {
        ASSERT_NOT_NULL(endswith_no_case("fooBAR", "bar"));
        ASSERT_NOT_NULL(endswith_no_case("foobar", ""));
        ASSERT_NOT_NULL(endswith_no_case("foobar", "FOOBAR"));
        ASSERT_NOT_NULL(endswith_no_case("", ""));

        ASSERT_NULL(endswith_no_case("foobar", "FOO"));
        ASSERT_NULL(endswith_no_case("foobar", "FOOBARFOOFOO"));
}

TEST(strrstr_no_case) {
        ASSERT_STREQ(strrstr_no_case("fooBARfoobar", "bar"), "bar");
        ASSERT_STREQ(strrstr_no_case("fooBARfoobar", "BAR"), "bar");
        ASSERT_STREQ(strrstr_no_case("fooBARfoobar", "bAR"), "bar");
        ASSERT_STREQ(strrstr_no_case("fooBARfoobar", "FOO"), "foobar");
        ASSERT_STREQ(strrstr_no_case("fooBARfoobar", "foo"), "foobar");
        ASSERT_STREQ(strrstr_no_case("fooBARfoobar", "FoO"), "foobar");
        ASSERT_STREQ(strrstr_no_case("aXaXa", "x"), "Xa");
        ASSERT_STREQ(strrstr_no_case("aXaXa", "X"), "Xa");
        ASSERT_STREQ(strrstr_no_case("xHello", "hello"), "Hello");
        ASSERT_STREQ(strrstr_no_case("Hello", "l"), "lo");
        ASSERT_STREQ(strrstr_no_case("Hello", ""), "");
        ASSERT_STREQ(strrstr_no_case("", ""), "");
        ASSERT_STREQ(strrstr_no_case("FOO", "foo"), "FOO");
        ASSERT_STREQ(strrstr_no_case("hello", "hello"), "hello");
        ASSERT_STREQ(strrstr_no_case("X", "x"), "X");

        ASSERT_NULL(strrstr_no_case("hello", "xyz"));
        ASSERT_NULL(strrstr_no_case("", "x"));
        ASSERT_NULL(strrstr_no_case(NULL, "x"));
        ASSERT_NULL(strrstr_no_case("x", NULL));
}

TEST(delete_chars) {
        char *s, input[] = "   hello, waldo.   abc";

        s = delete_chars(input, WHITESPACE);
        ASSERT_STREQ(s, "hello,waldo.abc");
        ASSERT_PTR_EQ(s, input);
}

TEST(delete_trailing_chars) {
        char *s,
                input1[] = " \n \r k \n \r ",
                input2[] = "kkkkthiskkkiskkkaktestkkk",
                input3[] = "abcdef";

        s = delete_trailing_chars(input1, WHITESPACE);
        ASSERT_STREQ(s, " \n \r k");
        ASSERT_PTR_EQ(s, input1);

        s = delete_trailing_chars(input2, "kt");
        ASSERT_STREQ(s, "kkkkthiskkkiskkkaktes");
        ASSERT_PTR_EQ(s, input2);

        s = delete_trailing_chars(input3, WHITESPACE);
        ASSERT_STREQ(s, "abcdef");
        ASSERT_PTR_EQ(s, input3);

        s = delete_trailing_chars(input3, "fe");
        ASSERT_STREQ(s, "abcd");
        ASSERT_PTR_EQ(s, input3);
}

TEST(delete_trailing_slashes) {
        char s1[] = "foobar//",
             s2[] = "foobar/",
             s3[] = "foobar",
             s4[] = "";

        ASSERT_STREQ(delete_trailing_chars(s1, "_"), "foobar//");
        ASSERT_STREQ(delete_trailing_chars(s1, "/"), "foobar");
        ASSERT_STREQ(delete_trailing_chars(s2, "/"), "foobar");
        ASSERT_STREQ(delete_trailing_chars(s3, "/"), "foobar");
        ASSERT_STREQ(delete_trailing_chars(s4, "/"), "");
}

TEST(skip_leading_chars) {
        char input1[] = " \n \r k \n \r ",
                input2[] = "kkkkthiskkkiskkkaktestkkk",
                input3[] = "abcdef";

        ASSERT_STREQ(skip_leading_chars(input1, WHITESPACE), "k \n \r ");
        ASSERT_STREQ(skip_leading_chars(input2, "k"), "thiskkkiskkkaktestkkk");
        ASSERT_STREQ(skip_leading_chars(input2, "tk"), "hiskkkiskkkaktestkkk");
        ASSERT_STREQ(skip_leading_chars(input3, WHITESPACE), "abcdef");
        ASSERT_STREQ(skip_leading_chars(input3, "bcaef"), "def");
}

TEST(in_charset) {
        ASSERT_TRUE(in_charset("dddaaabbbcccc", "abcd"));
        ASSERT_FALSE(in_charset("dddaaabbbcccc", "abc f"));
}

TEST(split_pair) {
        _cleanup_free_ char *a = NULL, *b = NULL;

        ASSERT_SIGNAL(split_pair("", /* sep= */ NULL, &a, &b), SIGABRT);
        ASSERT_SIGNAL(split_pair("", "", &a, &b), SIGABRT);
        ASSERT_SIGNAL(split_pair("foo=bar", "", &a, &b), SIGABRT);
        ASSERT_SIGNAL(split_pair(NULL, "=", &a, &b), SIGABRT);
        ASSERT_ERROR(split_pair("", "=", &a, &b), EINVAL);
        ASSERT_OK(split_pair("foo=bar", "=", &a, &b));
        ASSERT_STREQ(a, "foo");
        ASSERT_STREQ(b, "bar");
        a = mfree(a);
        b = mfree(b);
        ASSERT_OK(split_pair("==", "==", &a, &b));
        ASSERT_STREQ(a, "");
        ASSERT_STREQ(b, "");
        a = mfree(a);
        b = mfree(b);
        ASSERT_OK(split_pair("===", "==", &a, &b));
        ASSERT_STREQ(a, "");
        ASSERT_STREQ(b, "=");
        a = mfree(a);
        b = mfree(b);

        /* The output parameters are optional */
        ASSERT_OK(split_pair("foo=bar", "=", /* ret_first= */ NULL, &b));
        ASSERT_NULL(a);
        ASSERT_STREQ(b, "bar");
        b = mfree(b);
        ASSERT_OK(split_pair("foo=bar", "=", &a, /* ret_second= */ NULL));
        ASSERT_STREQ(a, "foo");
        ASSERT_NULL(b);
        a = mfree(a);
        ASSERT_OK(split_pair("foo=bar", "=", /* ret_first= */ NULL, /* ret_second= */ NULL));
        ASSERT_NULL(a);
        ASSERT_NULL(b);
        /* ... but the separator must still be present */
        ASSERT_ERROR(split_pair("foo", "=", /* ret_first= */ NULL, /* ret_second= */ NULL), EINVAL);
}

TEST(empty_to_null) {
        const char *s = "asdf", *n = NULL, *e = "";
        char *t = (char*) "asdf";
        const char p[] = "asdf";
        char q[] = "asdf";

        /* empty_to_null cannot be used with constant strings, e.g.
         * empty_to_null("") fails with 'error: cast specifies array type'. */

        ASSERT_NULL(empty_to_null(NULL));
        ASSERT_NULL(empty_to_null(n));
        ASSERT_NULL(empty_to_null(e));
        ASSERT_STREQ(empty_to_null(s), "asdf");
        ASSERT_NULL(empty_to_null(s + 4));
        ASSERT_STREQ(empty_to_null(t), "asdf");
        ASSERT_NULL(empty_to_null(t + 4));
        ASSERT_STREQ(empty_to_null(&p[0]), "asdf");
        ASSERT_NULL(empty_to_null(&p[0] + 4));
        ASSERT_STREQ(empty_to_null(&q[0]), "asdf");
        ASSERT_NULL(empty_to_null(&q[0] + 4));
}

TEST(first_word) {
        ASSERT_NOT_NULL(first_word("Hello", ""));
        ASSERT_NOT_NULL(first_word("Hello", "Hello"));
        ASSERT_NOT_NULL(first_word("Hello world", "Hello"));
        ASSERT_NOT_NULL(first_word("Hello\tworld", "Hello"));
        ASSERT_NOT_NULL(first_word("Hello\nworld", "Hello"));
        ASSERT_NOT_NULL(first_word("Hello\rworld", "Hello"));
        ASSERT_NOT_NULL(first_word("Hello ", "Hello"));

        ASSERT_NULL(first_word("Hello", "Hellooo"));
        ASSERT_NULL(first_word("Hello", "xxxxx"));
        ASSERT_NULL(first_word("Hellooo", "Hello"));
}

TEST(strlen_ptr) {
        ASSERT_EQ(strlen_ptr("foo"), 3U);
        ASSERT_EQ(strlen_ptr(""), 0U);
        ASSERT_EQ(strlen_ptr(NULL), 0U);
}

TEST(memory_startswith) {
        ASSERT_STREQ(memory_startswith("", /* sz= */ 0, ""), "");
        ASSERT_STREQ(memory_startswith("", 1, ""), "");
        ASSERT_STREQ(memory_startswith("x", 2, ""), "x");
        ASSERT_NULL(memory_startswith("", 1, "x"));
        ASSERT_NULL(memory_startswith("", 1, "xxxxxxxx"));
        ASSERT_STREQ(memory_startswith("xxx", 4, "x"), "xx");
        ASSERT_STREQ(memory_startswith("xxx", 4, "xx"), "x");
        ASSERT_STREQ(memory_startswith("xxx", 4, "xxx"), "");
        ASSERT_NULL(memory_startswith("xxx", 4, "xxxx"));
}

TEST(memory_startswith_no_case) {
        ASSERT_STREQ(memory_startswith_no_case("", /* sz= */ 0, ""), "");
        ASSERT_STREQ(memory_startswith_no_case("", 1, ""), "");
        ASSERT_STREQ(memory_startswith_no_case("x", 2, ""), "x");
        ASSERT_STREQ(memory_startswith_no_case("X", 2, ""), "X");

        /* ASSERT_*() macros pass the result to a log function. When the expression is inline, gcc 11 warns
         * with -Warray-bounds that "" + 1 is outside the bounds of the string literal. The one-past-the-end
         * pointer is valid, it just must not be dereferenced, so this is a false positive. Use plain
         * assert_se() to avoid the issue. */
        assert_se(!memory_startswith_no_case("", 1, "X"));
        assert_se(!memory_startswith_no_case("", 1, "xxxxXXXX"));

        ASSERT_STREQ(memory_startswith_no_case("xxx", 4, "X"), "xx");
        ASSERT_STREQ(memory_startswith_no_case("XXX", 4, "x"), "XX");
        ASSERT_STREQ(memory_startswith_no_case("XXX", 4, "X"), "XX");
        ASSERT_STREQ(memory_startswith_no_case("xxx", 4, "XX"), "x");
        ASSERT_STREQ(memory_startswith_no_case("XXX", 4, "xx"), "X");
        ASSERT_STREQ(memory_startswith_no_case("XXX", 4, "XX"), "X");
        ASSERT_STREQ(memory_startswith_no_case("xxx", 4, "XXX"), "");
        ASSERT_STREQ(memory_startswith_no_case("XXX", 4, "xxx"), "");
        ASSERT_STREQ(memory_startswith_no_case("XXX", 4, "XXX"), "");

        ASSERT_NOT_NULL(memory_startswith_no_case((char[2]){'x', 'x'}, 2, "xx"));
        ASSERT_NOT_NULL(memory_startswith_no_case((char[2]){'x', 'X'}, 2, "xX"));
        ASSERT_NOT_NULL(memory_startswith_no_case((char[2]){'X', 'x'}, 2, "Xx"));
        ASSERT_NOT_NULL(memory_startswith_no_case((char[2]){'X', 'X'}, 2, "XX"));
}

static void test_string_truncate_lines_one(const char *input, size_t n_lines, const char *output, bool truncation) {
        _cleanup_free_ char *b = NULL;
        int k;

        k = ASSERT_OK(string_truncate_lines(input, n_lines, &b));
        ASSERT_STREQ(b, output);
        ASSERT_EQ(!!k, truncation);
}

TEST(string_truncate_lines) {
        test_string_truncate_lines_one("", /* n_lines= */ 0, "", /* truncation= */ false);
        test_string_truncate_lines_one("", 1, "", /* truncation= */ false);
        test_string_truncate_lines_one("", 2, "", /* truncation= */ false);
        test_string_truncate_lines_one("", 3, "", /* truncation= */ false);

        test_string_truncate_lines_one("x", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("x", 1, "x", /* truncation= */ false);
        test_string_truncate_lines_one("x", 2, "x", /* truncation= */ false);
        test_string_truncate_lines_one("x", 3, "x", /* truncation= */ false);

        test_string_truncate_lines_one("x\n", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("x\n", 1, "x", /* truncation= */ false);
        test_string_truncate_lines_one("x\n", 2, "x", /* truncation= */ false);
        test_string_truncate_lines_one("x\n", 3, "x", /* truncation= */ false);

        test_string_truncate_lines_one("x\ny", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny", 1, "x", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny", 2, "x\ny", /* truncation= */ false);
        test_string_truncate_lines_one("x\ny", 3, "x\ny", /* truncation= */ false);

        test_string_truncate_lines_one("x\ny\n", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\n", 1, "x", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\n", 2, "x\ny", /* truncation= */ false);
        test_string_truncate_lines_one("x\ny\n", 3, "x\ny", /* truncation= */ false);

        test_string_truncate_lines_one("x\ny\nz", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\nz", 1, "x", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\nz", 2, "x\ny", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\nz", 3, "x\ny\nz", /* truncation= */ false);

        test_string_truncate_lines_one("x\ny\nz\n", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\nz\n", 1, "x", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\nz\n", 2, "x\ny", /* truncation= */ true);
        test_string_truncate_lines_one("x\ny\nz\n", 3, "x\ny\nz", /* truncation= */ false);

        test_string_truncate_lines_one("\n", /* n_lines= */ 0, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n", 1, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n", 2, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n", 3, "", /* truncation= */ false);

        test_string_truncate_lines_one("\n\n", /* n_lines= */ 0, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n\n", 1, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n\n", 2, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n\n", 3, "", /* truncation= */ false);

        test_string_truncate_lines_one("\n\n\n", /* n_lines= */ 0, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n\n\n", 1, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n\n\n", 2, "", /* truncation= */ false);
        test_string_truncate_lines_one("\n\n\n", 3, "", /* truncation= */ false);

        test_string_truncate_lines_one("\nx\n\n", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("\nx\n\n", 1, "", /* truncation= */ true);
        test_string_truncate_lines_one("\nx\n\n", 2, "\nx", /* truncation= */ false);
        test_string_truncate_lines_one("\nx\n\n", 3, "\nx", /* truncation= */ false);

        test_string_truncate_lines_one("\n\nx\n", /* n_lines= */ 0, "", /* truncation= */ true);
        test_string_truncate_lines_one("\n\nx\n", 1, "", /* truncation= */ true);
        test_string_truncate_lines_one("\n\nx\n", 2, "", /* truncation= */ true);
        test_string_truncate_lines_one("\n\nx\n", 3, "\n\nx", /* truncation= */ false);
}

static void test_string_extract_lines_one(const char *input, size_t i, const char *output, bool more) {
        _cleanup_free_ char *b = NULL;
        int k;

        k = ASSERT_OK(string_extract_line(input, i, &b));
        ASSERT_STREQ(b ?: input, output);
        ASSERT_EQ(!!k, more);
}

TEST(string_extract_line) {
        test_string_extract_lines_one("", 0, "", /* more= */ false);
        test_string_extract_lines_one("", 1, "", /* more= */ false);
        test_string_extract_lines_one("", 2, "", /* more= */ false);
        test_string_extract_lines_one("", 3, "", /* more= */ false);

        test_string_extract_lines_one("x", 0, "x", /* more= */ false);
        test_string_extract_lines_one("x", 1, "", /* more= */ false);
        test_string_extract_lines_one("x", 2, "", /* more= */ false);
        test_string_extract_lines_one("x", 3, "", /* more= */ false);

        test_string_extract_lines_one("x\n", 0, "x", /* more= */ false);
        test_string_extract_lines_one("x\n", 1, "", /* more= */ false);
        test_string_extract_lines_one("x\n", 2, "", /* more= */ false);
        test_string_extract_lines_one("x\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("x\ny", 0, "x", /* more= */ true);
        test_string_extract_lines_one("x\ny", 1, "y", /* more= */ false);
        test_string_extract_lines_one("x\ny", 2, "", /* more= */ false);
        test_string_extract_lines_one("x\ny", 3, "", /* more= */ false);

        test_string_extract_lines_one("x\ny\n", 0, "x", /* more= */ true);
        test_string_extract_lines_one("x\ny\n", 1, "y", /* more= */ false);
        test_string_extract_lines_one("x\ny\n", 2, "", /* more= */ false);
        test_string_extract_lines_one("x\ny\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("x\ny\nz", 0, "x", /* more= */ true);
        test_string_extract_lines_one("x\ny\nz", 1, "y", /* more= */ true);
        test_string_extract_lines_one("x\ny\nz", 2, "z", /* more= */ false);
        test_string_extract_lines_one("x\ny\nz", 3, "", /* more= */ false);

        test_string_extract_lines_one("\n", 0, "", /* more= */ false);
        test_string_extract_lines_one("\n", 1, "", /* more= */ false);
        test_string_extract_lines_one("\n", 2, "", /* more= */ false);
        test_string_extract_lines_one("\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("\n\n", 0, "", /* more= */ true);
        test_string_extract_lines_one("\n\n", 1, "", /* more= */ false);
        test_string_extract_lines_one("\n\n", 2, "", /* more= */ false);
        test_string_extract_lines_one("\n\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("\n\n\n", 0, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\n", 1, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\n", 2, "", /* more= */ false);
        test_string_extract_lines_one("\n\n\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("\n\n\n\n", 0, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\n\n", 1, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\n\n", 2, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\n\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("\nx\n\n\n", 0, "", /* more= */ true);
        test_string_extract_lines_one("\nx\n\n\n", 1, "x", /* more= */ true);
        test_string_extract_lines_one("\nx\n\n\n", 2, "", /* more= */ true);
        test_string_extract_lines_one("\nx\n\n\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("\n\nx\n\n", 0, "", /* more= */ true);
        test_string_extract_lines_one("\n\nx\n\n", 1, "", /* more= */ true);
        test_string_extract_lines_one("\n\nx\n\n", 2, "x", /* more= */ true);
        test_string_extract_lines_one("\n\nx\n\n", 3, "", /* more= */ false);

        test_string_extract_lines_one("\n\n\nx\n", 0, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\nx\n", 1, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\nx\n", 2, "", /* more= */ true);
        test_string_extract_lines_one("\n\n\nx\n", 3, "x", /* more= */ false);
}

TEST(string_contains_word_strv) {
        const char *w;

        ASSERT_OK_POSITIVE(string_contains_word_strv("a b cc", /* separators= */ NULL,
                                                     STRV_MAKE("a", "b"), /* ret_word= */ NULL));

        ASSERT_OK_POSITIVE(string_contains_word_strv("a b cc", /* separators= */ NULL,
                                                     STRV_MAKE("a", "b"), &w));
        ASSERT_STREQ(w, "a");

        ASSERT_OK_ZERO(string_contains_word_strv("a b cc", /* separators= */ NULL, STRV_MAKE("d"), &w));
        ASSERT_NULL(w);

        ASSERT_OK_POSITIVE(string_contains_word_strv("a b cc", /* separators= */ NULL,
                                                     STRV_MAKE("b", "a"), &w));
        ASSERT_STREQ(w, "a");

        ASSERT_OK_POSITIVE(string_contains_word_strv("b a b cc", /* separators= */ NULL,
                                                     STRV_MAKE("b", "a", "b"), &w));
        ASSERT_STREQ(w, "b");

        ASSERT_OK_POSITIVE(string_contains_word_strv("a b cc", /* separators= */ NULL,
                                                     STRV_MAKE("b", ""), &w));
        ASSERT_STREQ(w, "b");

        ASSERT_OK_ZERO(string_contains_word_strv("a b cc", /* separators= */ NULL, STRV_MAKE(""), &w));
        ASSERT_NULL(w);

        ASSERT_OK_POSITIVE(string_contains_word_strv("a b  cc", " ", STRV_MAKE(""), &w));
        ASSERT_STREQ(w, "");
}

TEST(string_contains_word) {
        ASSERT_OK_POSITIVE(string_contains_word("a b cc", /* separators= */ NULL, "a"));
        ASSERT_OK_POSITIVE(string_contains_word("a b cc", /* separators= */ NULL, "b"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "c"));
        ASSERT_OK_POSITIVE(string_contains_word("a b cc", /* separators= */ NULL, "cc"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "d"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "a b"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "a b c"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "b c"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "b cc"));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, "a "));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, " b "));
        ASSERT_OK_ZERO(string_contains_word("a b cc", /* separators= */ NULL, " cc"));

        ASSERT_OK_POSITIVE(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "a"));
        ASSERT_OK_POSITIVE(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "b"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "c"));
        ASSERT_OK_POSITIVE(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "cc"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "d"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "a b"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "a b\t\tc"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "b\t\tc"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "b\t\tcc"));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "a "));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, " b "));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, " cc"));

        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, ""));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, " "));
        ASSERT_OK_ZERO(string_contains_word("  a  b\t\tcc", /* separators= */ NULL, "  "));
        ASSERT_OK_POSITIVE(string_contains_word("  a  b\t\tcc", " ", ""));
        ASSERT_OK_POSITIVE(string_contains_word("  a  b\t\tcc", "\t", ""));
        ASSERT_OK_POSITIVE(string_contains_word("  a  b\t\tcc", WHITESPACE, ""));

        ASSERT_OK_POSITIVE(string_contains_word("a:b:cc", ":#", "a"));
        ASSERT_OK_POSITIVE(string_contains_word("a:b:cc", ":#", "b"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", "c"));
        ASSERT_OK_POSITIVE(string_contains_word("a:b:cc", ":#", "cc"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", "d"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", "a:b"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", "a:b:c"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", "b:c"));
        ASSERT_OK_ZERO(string_contains_word("a#b#cc", ":#", "b:cc"));
        ASSERT_OK_POSITIVE(string_contains_word("a#b#cc", ":#", "b"));
        ASSERT_OK_POSITIVE(string_contains_word("a#b#cc", ":#", "cc"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", "a:"));
        ASSERT_OK_ZERO(string_contains_word("a:b cc", ":#", "b"));
        ASSERT_OK_POSITIVE(string_contains_word("a:b cc", ":#", "b cc"));
        ASSERT_OK_ZERO(string_contains_word("a:b:cc", ":#", ":cc"));
}

static void test_strverscmp_improved_one(const char* a, const char *b, int expected) {
        int r = strverscmp_improved(a, b);

        log_info("'%s' %s '%s'%s",
                 strnull(a),
                 comparison_operator(r),
                 strnull(b),
                 r == expected ? "" : " !!!!!!!!!!!!!");
        ASSERT_EQ(r, expected);
}

static void test_strverscmp_improved_newer(const char *older, const char *newer) {
        test_strverscmp_improved_one(older, newer, -1);

        ASSERT_EQ(strverscmp_improved(older, older), 0);
        ASSERT_LT(strverscmp_improved(older, newer), 0);
        ASSERT_GT(strverscmp_improved(newer, older), 0);
        ASSERT_EQ(strverscmp_improved(newer, newer), 0);
}

TEST(strverscmp_improved) {
        static const char * const versions[] = {
                "~1",
                "",
                "ab",
                "abb",
                "abc",
                "0001",
                "002",
                "12",
                "122",
                "122.9",
                "123~rc1",
                "123",
                "123-a",
                "123-a.1",
                "123-a1",
                "123-a1.1",
                "123-3",
                "123-3.1",
                "123^patch1",
                "123^1",
                "123.a-1",
                "123.1-1",
                "123a-1",
                "124",
                NULL,
        };

        STRV_FOREACH(p, versions)
                STRV_FOREACH(q, p + 1)
                        test_strverscmp_improved_newer(*p, *q);

        test_strverscmp_improved_newer("123.45-67.88", "123.45-67.89");
        test_strverscmp_improved_newer("123.45-67.89", "123.45-67.89a");
        test_strverscmp_improved_newer("123.45-67.ab", "123.45-67.89");
        test_strverscmp_improved_newer("123.45-67.9", "123.45-67.89");
        test_strverscmp_improved_newer("123.45-67", "123.45-67.89");
        test_strverscmp_improved_newer("123.45-66.89", "123.45-67.89");
        test_strverscmp_improved_newer("123.45-9.99", "123.45-67.89");
        test_strverscmp_improved_newer("123.42-99.99", "123.45-67.89");
        test_strverscmp_improved_newer("123-99.99", "123.45-67.89");

        /* '~' : pre-releases */
        test_strverscmp_improved_newer("123~rc1-99.99", "123.45-67.89");
        test_strverscmp_improved_newer("123~rc1-99.99", "123-45.67.89");
        test_strverscmp_improved_newer("123~rc1-99.99", "123~rc2-67.89");
        test_strverscmp_improved_newer("123~rc1-99.99", "123^aa2-67.89");
        test_strverscmp_improved_newer("123~rc1-99.99", "123aa2-67.89");

        /* '-' : separator between version and release. */
        test_strverscmp_improved_newer("123-99.99", "123.45-67.89");
        test_strverscmp_improved_newer("123-99.99", "123^aa2-67.89");
        test_strverscmp_improved_newer("123-99.99", "123aa2-67.89");

        /* '^' : patch releases */
        test_strverscmp_improved_newer("123^45-67.89", "123.45-67.89");
        test_strverscmp_improved_newer("123^aa1-99.99", "123^aa2-67.89");
        test_strverscmp_improved_newer("123^aa2-67.89", "123aa2-67.89");

        /* '.' : point release */
        test_strverscmp_improved_newer("123.aa2-67.89", "123aa2-67.89");
        test_strverscmp_improved_newer("123.aa2-67.89", "123.ab2-67.89");

        /* invalid characters */
        ASSERT_EQ(strverscmp_improved("123_aa2-67.89", "123aa+2-67.89"), 0);

        /* some corner cases */
        ASSERT_GT(strverscmp_improved("123.", "123"), 0);     /* One more version segment */
        ASSERT_LT(strverscmp_improved("12_3", "123"), 0);     /* 12 < 123 */
        ASSERT_GT(strverscmp_improved("12_3", "12"), 0);      /* 3 > '' */
        ASSERT_GT(strverscmp_improved("12_3", "12.3"), 0);    /* 3 > '' */
        ASSERT_GT(strverscmp_improved("123.0", "123"), 0);    /* 0 > '' */
        ASSERT_GT(strverscmp_improved("123_0", "123"), 0);    /* 0 > '' */
        ASSERT_LT(strverscmp_improved("123..0", "123.0"), 0); /* '' < 0 */

        /* empty strings or strings with ignored characters only */
        ASSERT_EQ(strverscmp_improved("", NULL), 0);
        ASSERT_EQ(strverscmp_improved(NULL, ""), 0);
        ASSERT_EQ(strverscmp_improved("0_", "0"), 0);
        ASSERT_EQ(strverscmp_improved("_0_", "0"), 0);
        ASSERT_EQ(strverscmp_improved("_0", "0"), 0);
        ASSERT_EQ(strverscmp_improved("0", "0___"), 0);
        ASSERT_EQ(strverscmp_improved("", "_"), 0);
        ASSERT_EQ(strverscmp_improved("_", ""), 0);
        ASSERT_EQ(strverscmp_improved("_", "_"), 0);
        ASSERT_GT(strverscmp_improved("", "~"), 0);
        ASSERT_LT(strverscmp_improved("~", ""), 0);
        ASSERT_EQ(strverscmp_improved("~", "~"), 0);

        /* non-ASCII digits */
        (void) setlocale(LC_NUMERIC, "ar_YE.utf8");
        ASSERT_EQ(strverscmp_improved("1٠١٢٣٤٥٦٧٨٩", "1"), 0);

        (void) setlocale(LC_NUMERIC, "th_TH.utf8");
        ASSERT_EQ(strverscmp_improved("1๐๑๒๓๔๕๖๗๘๙", "1"), 0);
}

#define RPMVERCMP(a, b, c) \
        test_strverscmp_improved_one(STRINGIFY(a), STRINGIFY(b), (c))

TEST(strverscmp_improved_rpm) {
        /* Tests copied from rmp's rpmio test suite, under the LGPL license:
         * https://github.com/rpm-software-management/rpm/blob/master/tests/rpmvercmp.at.
         * The original form is retained for easy comparisons and updates.
         */

        RPMVERCMP(1.0, 1.0, 0);
        RPMVERCMP(1.0, 2.0, -1);
        RPMVERCMP(2.0, 1.0, 1);

        RPMVERCMP(2.0.1, 2.0.1, 0);
        RPMVERCMP(2.0, 2.0.1, -1);
        RPMVERCMP(2.0.1, 2.0, 1);

        RPMVERCMP(2.0.1a, 2.0.1a, 0);
        RPMVERCMP(2.0.1a, 2.0.1, 1);
        RPMVERCMP(2.0.1, 2.0.1a, -1);

        RPMVERCMP(5.5p1, 5.5p1, 0);
        RPMVERCMP(5.5p1, 5.5p2, -1);
        RPMVERCMP(5.5p2, 5.5p1, 1);

        RPMVERCMP(5.5p10, 5.5p10, 0);
        RPMVERCMP(5.5p1, 5.5p10, -1);
        RPMVERCMP(5.5p10, 5.5p1, 1);

        RPMVERCMP(10xyz, 10.1xyz, 1);    /* Note: this is reversed from rpm's vercmp */
        RPMVERCMP(10.1xyz, 10xyz, -1);   /* Note: this is reversed from rpm's vercmp */

        RPMVERCMP(xyz10, xyz10, 0);
        RPMVERCMP(xyz10, xyz10.1, -1);
        RPMVERCMP(xyz10.1, xyz10, 1);

        RPMVERCMP(xyz.4, xyz.4, 0);
        RPMVERCMP(xyz.4, 8, -1);
        RPMVERCMP(8, xyz.4, 1);
        RPMVERCMP(xyz.4, 2, -1);
        RPMVERCMP(2, xyz.4, 1);

        RPMVERCMP(5.5p2, 5.6p1, -1);
        RPMVERCMP(5.6p1, 5.5p2, 1);

        RPMVERCMP(5.6p1, 6.5p1, -1);
        RPMVERCMP(6.5p1, 5.6p1, 1);

        RPMVERCMP(6.0.rc1, 6.0, 1);
        RPMVERCMP(6.0, 6.0.rc1, -1);

        RPMVERCMP(10b2, 10a1, 1);
        RPMVERCMP(10a2, 10b2, -1);

        RPMVERCMP(1.0aa, 1.0aa, 0);
        RPMVERCMP(1.0a, 1.0aa, -1);
        RPMVERCMP(1.0aa, 1.0a, 1);

        RPMVERCMP(10.0001, 10.0001, 0);
        RPMVERCMP(10.0001, 10.1, 0);
        RPMVERCMP(10.1, 10.0001, 0);
        RPMVERCMP(10.0001, 10.0039, -1);
        RPMVERCMP(10.0039, 10.0001, 1);

        RPMVERCMP(4.999.9, 5.0, -1);
        RPMVERCMP(5.0, 4.999.9, 1);

        RPMVERCMP(20101121, 20101121, 0);
        RPMVERCMP(20101121, 20101122, -1);
        RPMVERCMP(20101122, 20101121, 1);

        RPMVERCMP(2_0, 2_0, 0);
        RPMVERCMP(2.0, 2_0, -1);   /* Note: in rpm those compare equal */
        RPMVERCMP(2_0, 2.0, 1);    /* Note: in rpm those compare equal */

        /* RhBug:178798 case */
        RPMVERCMP(a, a, 0);
        RPMVERCMP(a+, a+, 0);
        RPMVERCMP(a+, a_, 0);
        RPMVERCMP(a_, a+, 0);
        RPMVERCMP(+a, +a, 0);
        RPMVERCMP(+a, _a, 0);
        RPMVERCMP(_a, +a, 0);
        RPMVERCMP(+_, +_, 0);
        RPMVERCMP(_+, +_, 0);
        RPMVERCMP(_+, _+, 0);
        RPMVERCMP(+, _, 0);
        RPMVERCMP(_, +, 0);

        /* Basic testcases for tilde sorting */
        RPMVERCMP(1.0~rc1, 1.0~rc1, 0);
        RPMVERCMP(1.0~rc1, 1.0, -1);
        RPMVERCMP(1.0, 1.0~rc1, 1);
        RPMVERCMP(1.0~rc1, 1.0~rc2, -1);
        RPMVERCMP(1.0~rc2, 1.0~rc1, 1);
        RPMVERCMP(1.0~rc1~git123, 1.0~rc1~git123, 0);
        RPMVERCMP(1.0~rc1~git123, 1.0~rc1, -1);
        RPMVERCMP(1.0~rc1, 1.0~rc1~git123, 1);

        /* Basic testcases for caret sorting */
        RPMVERCMP(1.0^, 1.0^, 0);
        RPMVERCMP(1.0^, 1.0, 1);
        RPMVERCMP(1.0, 1.0^, -1);
        RPMVERCMP(1.0^git1, 1.0^git1, 0);
        RPMVERCMP(1.0^git1, 1.0, 1);
        RPMVERCMP(1.0, 1.0^git1, -1);
        RPMVERCMP(1.0^git1, 1.0^git2, -1);
        RPMVERCMP(1.0^git2, 1.0^git1, 1);
        RPMVERCMP(1.0^git1, 1.01, -1);
        RPMVERCMP(1.01, 1.0^git1, 1);
        RPMVERCMP(1.0^20160101, 1.0^20160101, 0);
        RPMVERCMP(1.0^20160101, 1.0.1, -1);
        RPMVERCMP(1.0.1, 1.0^20160101, 1);
        RPMVERCMP(1.0^20160101^git1, 1.0^20160101^git1, 0);
        RPMVERCMP(1.0^20160102, 1.0^20160101^git1, 1);
        RPMVERCMP(1.0^20160101^git1, 1.0^20160102, -1);

        /* Basic testcases for tilde and caret sorting */
        RPMVERCMP(1.0~rc1^git1, 1.0~rc1^git1, 0);
        RPMVERCMP(1.0~rc1^git1, 1.0~rc1, 1);
        RPMVERCMP(1.0~rc1, 1.0~rc1^git1, -1);
        RPMVERCMP(1.0^git1~pre, 1.0^git1~pre, 0);
        RPMVERCMP(1.0^git1, 1.0^git1~pre, 1);
        RPMVERCMP(1.0^git1~pre, 1.0^git1, -1);

        /* These are included here to document current, arguably buggy behaviors
         * for reference purposes and for easy checking against unintended
         * behavior changes. */
        log_info("/* RPM version comparison oddities */");
        /* RhBug:811992 case */
        RPMVERCMP(1b.fc17, 1b.fc17, 0);
        RPMVERCMP(1b.fc17, 1.fc17, 1); /* Note: this is reversed from rpm's vercmp, WAT! */
        RPMVERCMP(1.fc17, 1b.fc17, -1);
        RPMVERCMP(1g.fc17, 1g.fc17, 0);
        RPMVERCMP(1g.fc17, 1.fc17, 1);
        RPMVERCMP(1.fc17, 1g.fc17, -1);

        /* Non-ascii characters are considered equal so these are all the same, eh… */
        RPMVERCMP(1.1.α, 1.1.α, 0);
        RPMVERCMP(1.1.α, 1.1.β, 0);
        RPMVERCMP(1.1.β, 1.1.α, 0);
        RPMVERCMP(1.1.αα, 1.1.α, 0);
        RPMVERCMP(1.1.α, 1.1.ββ, 0);
        RPMVERCMP(1.1.ββ, 1.1.αα, 0);
}

TEST(strextendf) {
        _cleanup_free_ char *p = NULL;

        ASSERT_OK(strextendf(&p, "<%i>", 77));
        ASSERT_STREQ(p, "<77>");

        ASSERT_OK(strextendf(&p, "<%i>", 99));
        ASSERT_STREQ(p, "<77><99>");

        ASSERT_OK(strextendf(&p, "<%80i>", 88));
        ASSERT_STREQ(p, "<77><99><                                                                              88>");

        ASSERT_OK(strextendf(&p, "<%08x>", 0x1234u));
        ASSERT_STREQ(p, "<77><99><                                                                              88><00001234>");

        p = mfree(p);

        ASSERT_OK(strextendf_with_separator(&p, ",", "<%i>", 77));
        ASSERT_STREQ(p, "<77>");

        ASSERT_OK(strextendf_with_separator(&p, ",", "<%i>", 99));
        ASSERT_STREQ(p, "<77>,<99>");

        ASSERT_OK(strextendf_with_separator(&p, ",", "<%80i>", 88));
        ASSERT_STREQ(p, "<77>,<99>,<                                                                              88>");

        ASSERT_OK(strextendf_with_separator(&p, ",", "<%08x>", 0x1234u));
        ASSERT_STREQ(p, "<77>,<99>,<                                                                              88>,<00001234>");
}

TEST(string_replace_char) {
        ASSERT_STREQ(string_replace_char(strdupa_safe(""), 'a', 'b'), "");
        ASSERT_STREQ(string_replace_char(strdupa_safe("abc"), 'a', 'b'), "bbc");
        ASSERT_STREQ(string_replace_char(strdupa_safe("hoge"), 'a', 'b'), "hoge");
        ASSERT_STREQ(string_replace_char(strdupa_safe("aaaa"), 'a', 'b'), "bbbb");
        ASSERT_STREQ(string_replace_char(strdupa_safe("aaaa"), 'a', '\t'), "\t\t\t\t");
}

TEST(strspn_from_end) {
        ASSERT_EQ(strspn_from_end(/* str= */ NULL, /* accept= */ NULL), 0U);
        ASSERT_EQ(strspn_from_end("hoge", /* accept= */ NULL), 0U);
        ASSERT_EQ(strspn_from_end(/* str= */ NULL, DIGITS), 0U);
        ASSERT_EQ(strspn_from_end("", DIGITS), 0U);
        ASSERT_EQ(strspn_from_end("hoge", DIGITS), 0U);
        ASSERT_EQ(strspn_from_end("1234", DIGITS), 4U);
        ASSERT_EQ(strspn_from_end("aaa1234", DIGITS), 4U);
        ASSERT_EQ(strspn_from_end("aaa1234aaa", DIGITS), 0U);
        ASSERT_EQ(strspn_from_end("aaa12aa34", DIGITS), 2U);
}

TEST(strnspn) {
        ASSERT_EQ(strnspn(/* str= */ NULL, WHITESPACE, 0), 0U);
        ASSERT_EQ(strnspn("", WHITESPACE, 0), 0U);
        ASSERT_EQ(strnspn("hoge", WHITESPACE, 0), 0U);
        ASSERT_EQ(strnspn("hoge", WHITESPACE, 4), 0U);
        ASSERT_EQ(strnspn("   hoge", WHITESPACE, 7), 3U);
        ASSERT_EQ(strnspn("   hoge", WHITESPACE, 2), 2U);
        ASSERT_EQ(strnspn("    ", WHITESPACE, 4), 4U);

        /* 'str' is all whitespace and not NUL terminated within 'n': at most 'n' bytes may be read,
         * otherwise this reads off the end of the buffer (caught by the sanitizers). */
        for (size_t n = 1; n <= 64; n++) {
                _cleanup_free_ char *str = NULL;

                ASSERT_NOT_NULL(str = new(char, n));
                memset(str, ' ', n);
                ASSERT_EQ(strnspn(str, WHITESPACE, n), n);
        }
}

TEST(streq_skip_trailing_chars) {
        /* NULL is WHITESPACE by default */
        ASSERT_TRUE(streq_skip_trailing_chars("foo bar", "foo bar", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("foo", "foo", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("foo bar      ", "foo bar", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("foo bar", "foo bar\t\t", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("foo bar  ", "foo bar\t\t", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("foo\nbar", "foo\nbar", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("\t\tfoo bar", "\t\tfoo bar", /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars(" foo bar\t", " foo bar\n", /* ok= */ NULL));

        ASSERT_FALSE(streq_skip_trailing_chars("foobar", "foo bar", /* ok= */ NULL));
        ASSERT_FALSE(streq_skip_trailing_chars("foo\nbar", "foo\tbar", /* ok= */ NULL));
        ASSERT_FALSE(streq_skip_trailing_chars("\t\nfoo bar", "\t foo bar", /* ok= */ NULL));

        ASSERT_TRUE(streq_skip_trailing_chars("foo bar      ", "foo bar", WHITESPACE));
        ASSERT_FALSE(streq_skip_trailing_chars("foo bar      ", "foo bar", NEWLINE));

        ASSERT_TRUE(streq_skip_trailing_chars(/* s1= */ NULL, /* s2= */ NULL, /* ok= */ NULL));
        ASSERT_TRUE(streq_skip_trailing_chars("", "", /* ok= */ NULL));
        ASSERT_FALSE(streq_skip_trailing_chars(/* s1= */ NULL, "foo bar", /* ok= */ NULL));
        ASSERT_FALSE(streq_skip_trailing_chars("foo", /* s2= */ NULL, /* ok= */ NULL));
        ASSERT_FALSE(streq_skip_trailing_chars("", "f", /* ok= */ NULL));
}

#define TEST_MAKE_CSTRING_ONE(x, ret, mode, expect)                     \
        do {                                                            \
                _cleanup_free_ char *b = NULL;                          \
                ASSERT_EQ(make_cstring((x), ELEMENTSOF(x), (mode), &b), (ret));   \
                ASSERT_STREQ(b, (expect));                      \
        } while(false)

TEST(make_cstring) {
        static const char test1[] = "this is a test",
                test2[] = "",
                test3[] = "a",
                test4[] = "aa\0aa",
                test5[] = { 'b', 'b', 0, 'b' , 'b' },
                test6[] = {},
                test7[] = { 'x' },
                test8[] = { 'x', 'y', 'z' };

        TEST_MAKE_CSTRING_ONE(test1, -EINVAL, MAKE_CSTRING_REFUSE_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test1, 0, MAKE_CSTRING_ALLOW_TRAILING_NUL, "this is a test");
        TEST_MAKE_CSTRING_ONE(test1, 0, MAKE_CSTRING_REQUIRE_TRAILING_NUL, "this is a test");

        TEST_MAKE_CSTRING_ONE(test2, -EINVAL, MAKE_CSTRING_REFUSE_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test2, 0, MAKE_CSTRING_ALLOW_TRAILING_NUL, "");
        TEST_MAKE_CSTRING_ONE(test2, 0, MAKE_CSTRING_REQUIRE_TRAILING_NUL, "");

        TEST_MAKE_CSTRING_ONE(test3, -EINVAL, MAKE_CSTRING_REFUSE_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test3, 0, MAKE_CSTRING_ALLOW_TRAILING_NUL, "a");
        TEST_MAKE_CSTRING_ONE(test3, 0, MAKE_CSTRING_REQUIRE_TRAILING_NUL, "a");

        TEST_MAKE_CSTRING_ONE(test4, -EINVAL, MAKE_CSTRING_REFUSE_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test4, -EINVAL, MAKE_CSTRING_ALLOW_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test4, -EINVAL, MAKE_CSTRING_REQUIRE_TRAILING_NUL, NULL);

        TEST_MAKE_CSTRING_ONE(test5, -EINVAL, MAKE_CSTRING_REFUSE_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test5, -EINVAL, MAKE_CSTRING_ALLOW_TRAILING_NUL, NULL);
        TEST_MAKE_CSTRING_ONE(test5, -EINVAL, MAKE_CSTRING_REQUIRE_TRAILING_NUL, NULL);

        TEST_MAKE_CSTRING_ONE(test6, 0, MAKE_CSTRING_REFUSE_TRAILING_NUL, "");
        TEST_MAKE_CSTRING_ONE(test6, 0, MAKE_CSTRING_ALLOW_TRAILING_NUL, "");
        TEST_MAKE_CSTRING_ONE(test6, -EINVAL, MAKE_CSTRING_REQUIRE_TRAILING_NUL, NULL);

        TEST_MAKE_CSTRING_ONE(test7, 0, MAKE_CSTRING_REFUSE_TRAILING_NUL, "x");
        TEST_MAKE_CSTRING_ONE(test7, 0, MAKE_CSTRING_ALLOW_TRAILING_NUL, "x");
        TEST_MAKE_CSTRING_ONE(test7, -EINVAL, MAKE_CSTRING_REQUIRE_TRAILING_NUL, NULL);

        TEST_MAKE_CSTRING_ONE(test8, 0, MAKE_CSTRING_REFUSE_TRAILING_NUL, "xyz");
        TEST_MAKE_CSTRING_ONE(test8, 0, MAKE_CSTRING_ALLOW_TRAILING_NUL, "xyz");
        TEST_MAKE_CSTRING_ONE(test8, -EINVAL, MAKE_CSTRING_REQUIRE_TRAILING_NUL, NULL);
}

TEST(find_line_startswith) {
        static const char text[] =
                "foobar\n"
                "this is a test\n"
                "foobar: waldo\n"
                "more\n"
                "\n"
                "piff\n"
                "foobarfoobar\n"
                "iff\n";
        static const char emptystring[] = "";

        ASSERT_PTR_EQ(find_line_startswith(text, ""), text);
        ASSERT_PTR_EQ(find_line_startswith(text, "f"), text+1);
        ASSERT_PTR_EQ(find_line_startswith(text, "foobar"), text+6);
        ASSERT_NULL(find_line_startswith(text, "foobarx"));
        ASSERT_NULL(find_line_startswith(text, "oobar"));
        ASSERT_PTR_EQ(find_line_startswith(text, "t"), text + 8);
        ASSERT_PTR_EQ(find_line_startswith(text, "th"), text + 9);
        ASSERT_PTR_EQ(find_line_startswith(text, "this"), text + 11);
        ASSERT_PTR_EQ(find_line_startswith(text, "foobarf"), text + 54);
        ASSERT_PTR_EQ(find_line_startswith(text, "more\n"), text + 41);
        ASSERT_PTR_EQ(find_line_startswith(text, "\n"), text + 42);
        ASSERT_PTR_EQ(find_line_startswith(text, "iff"), text + 63);

        ASSERT_PTR_EQ(find_line_startswith(emptystring, ""), emptystring);
        ASSERT_NULL(find_line_startswith(emptystring, "x"));
}

TEST(strstrafter) {
        static const char buffer[] = "abcdefghijklmnopqrstuvwxyz";

        ASSERT_NULL(strstrafter(NULL, NULL));
        ASSERT_NULL(strstrafter("", NULL));
        ASSERT_NULL(strstrafter(NULL, ""));
        ASSERT_STREQ(strstrafter("", ""), "");

        ASSERT_PTR_EQ(strstrafter(buffer, "a"), buffer + 1);
        ASSERT_PTR_EQ(strstrafter(buffer, ""), buffer);
        ASSERT_PTR_EQ(strstrafter(buffer, "ab"), buffer + 2);
        ASSERT_PTR_EQ(strstrafter(buffer, "cde"), buffer + 5);
        ASSERT_PTR_EQ(strstrafter(buffer, "xyz"), strchr(buffer, 0));
        ASSERT_PTR_EQ(strstrafter(buffer, buffer), strchr(buffer, 0));
        ASSERT_NULL(strstrafter(buffer, "-"));
}

TEST(version_is_valid) {
        ASSERT_FALSE(version_is_valid(NULL, /* flags= */ 0));
        ASSERT_FALSE(version_is_valid("", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("0", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("5", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("999999", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("999999.5", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("6.2.12-300.fc38.x86_64", VERSION_ALLOW_UNDERSCORE));
        ASSERT_TRUE(version_is_valid("6.2.12-300.fc38.x86_64", VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("6.2.12-300.fc38.x86_64", VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("6.2.12-300.fc38.x86_64", /* flags= */ 0));

        struct utsname u;
        ASSERT_OK_ERRNO(uname(&u));
        ASSERT_TRUE(version_is_valid(u.release, VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));

        ASSERT_TRUE(version_is_valid(GIT_VERSION, VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_TRUE(version_is_valid(PROJECT_VERSION_STR, /* flags= */ 0));

        /* VERSION_ALLOW_EMPTY permits the empty string, but never NULL */
        ASSERT_TRUE(version_is_valid("", VERSION_ALLOW_EMPTY));
        ASSERT_TRUE(version_is_valid("", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("", VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid(NULL, VERSION_ALLOW_EMPTY));
        ASSERT_FALSE(version_is_valid(NULL, VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));

        /* The full UAPI.10 charset, including "~" and "^", is accepted regardless of flags */
        ASSERT_TRUE(version_is_valid("1.2~rc1^5", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("1.2~rc1^5", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));

        /* "_" and "+" require their respective flag, the other flags won't do */
        ASSERT_FALSE(version_is_valid("1_2", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("1_2", VERSION_ALLOW_UNDERSCORE));
        ASSERT_FALSE(version_is_valid("1_2", VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("1_2", VERSION_ALLOW_EMPTY));
        ASSERT_FALSE(version_is_valid("1+2", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("1+2", VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("1+2", VERSION_ALLOW_UNDERSCORE));
        ASSERT_FALSE(version_is_valid("1+2", VERSION_ALLOW_EMPTY));
        ASSERT_FALSE(version_is_valid("1_2+3", VERSION_ALLOW_UNDERSCORE));
        ASSERT_FALSE(version_is_valid("1_2+3", VERSION_ALLOW_PLUS));
        ASSERT_TRUE(version_is_valid("1_2+3", VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));

        /* Characters outside the charset are refused, no matter which flags are set */
        ASSERT_FALSE(version_is_valid("1 2", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("1/2", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("1=2", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("1\n2", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
        ASSERT_FALSE(version_is_valid("©", VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));

        /* "." and ".." pass the charset check and are OK as *part* of a filename, hence accepted */
        ASSERT_TRUE(version_is_valid(".", /* flags= */ 0));
        ASSERT_TRUE(version_is_valid("..", /* flags= */ 0));

        /* Version strings must fit in a filename, i.e. no longer than NAME_MAX, no matter the flags */
        _cleanup_free_ char *x = strrep("0", NAME_MAX);
        ASSERT_NOT_NULL(x);
        ASSERT_TRUE(version_is_valid(x, /* flags= */ 0));
        _cleanup_free_ char *y = strrep("0", NAME_MAX+1);
        ASSERT_NOT_NULL(y);
        ASSERT_FALSE(version_is_valid(y, /* flags= */ 0));
        ASSERT_FALSE(version_is_valid(y, VERSION_ALLOW_EMPTY|VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS));
}

TEST(strextendn) {
        _cleanup_free_ char *x = NULL;

        ASSERT_STREQ(strextendn(&x, NULL, 0), "");
        x = mfree(x);

        ASSERT_STREQ(strextendn(&x, "", 0), "");
        x = mfree(x);

        ASSERT_STREQ(strextendn(&x, "xxx", 3), "xxx");
        ASSERT_STREQ(strextendn(&x, "xxx", 3), "xxxxxx");
        ASSERT_STREQ(strextendn(&x, "...", 1), "xxxxxx.");
        ASSERT_STREQ(strextendn(&x, "...", 2), "xxxxxx...");
        ASSERT_STREQ(strextendn(&x, "...", 3), "xxxxxx......");
        ASSERT_STREQ(strextendn(&x, "...", 4), "xxxxxx.........");
        x = mfree(x);
}

TEST(strprepend) {
        _cleanup_free_ char *x = NULL;

        ASSERT_STREQ(strprepend(&x, NULL), "");
        x = mfree(x);

        ASSERT_STREQ(strprepend(&x, ""), "");

        ASSERT_STREQ(strprepend(&x, "xxx"), "xxx");
        ASSERT_STREQ(strprepend(&x, "bar"), "barxxx");
        ASSERT_STREQ(strprepend(&x, "foo", "4711"), "foo4711barxxx");
        x = mfree(x);

        ASSERT_STREQ(strprepend_with_separator(&x, "...", NULL), "");

        ASSERT_STREQ(strprepend_with_separator(&x, "xyz", "a", "bb", "ccc"), "axyzbbxyzccc");
        x = mfree(x);

        ASSERT_STREQ(strprepend_with_separator(&x, ",", "start", "", "1", "234"), "start,,1,234");
        ASSERT_STREQ(strprepend_with_separator(&x, ";", "more", "5", "678"), "more;5;678;start,,1,234");
}

TEST(strlevenshtein) {
        ASSERT_OK_EQ(strlevenshtein(NULL, NULL), 0);
        ASSERT_OK_EQ(strlevenshtein("", ""), 0);
        ASSERT_OK_EQ(strlevenshtein("", NULL), 0);
        ASSERT_OK_EQ(strlevenshtein(NULL, ""), 0);

        ASSERT_OK_EQ(strlevenshtein("a", "a"), 0);
        ASSERT_OK_EQ(strlevenshtein("a", "b"), 1);
        ASSERT_OK_EQ(strlevenshtein("b", "a"), 1);
        ASSERT_OK_EQ(strlevenshtein("a", ""), 1);
        ASSERT_OK_EQ(strlevenshtein("", "a"), 1);

        ASSERT_OK_EQ(strlevenshtein("xxx", "xxx"), 0);
        ASSERT_OK_EQ(strlevenshtein("xxx", "yyy"), 3);
        ASSERT_OK_EQ(strlevenshtein("yyy", "xxx"), 3);
        ASSERT_OK_EQ(strlevenshtein("xx", "xxx"), 1);
        ASSERT_OK_EQ(strlevenshtein("xxx", "xx"), 1);
        ASSERT_OK_EQ(strlevenshtein("x", "xxx"), 2);
        ASSERT_OK_EQ(strlevenshtein("xxx", "x"), 2);

        ASSERT_OK_EQ(strlevenshtein("sitting", "kitten"), 3);
        ASSERT_OK_EQ(strlevenshtein("sunday", "saturday"), 3);
}

TEST(strlevenshtein_bounded) {
        static const struct {
                const char *x, *y;
        } cases[] = {
                { NULL, NULL },
                { "", "" },
                { "", NULL },
                { NULL, "" },
                { "a", "a" },
                { "a", "b" },
                { "a", "" },
                { "", "a" },
                { "xxx", "xxx" },
                { "xxx", "yyy" },
                { "xx", "xxx" },
                { "x", "xxx" },
                { "sitting", "kitten" },
                { "sunday", "saturday" },
                { "canonical", "canonical" },
                { "canonical", "canonicalxy" },
                { "canonical", "canonicalxyz" },
                { "canonical", "caonica" },
                { "canonical", "cnaonicla" },
                { "canonical", "canonixyz" },
        };

        for (size_t i = 0; i < ELEMENTSOF(cases); i++)
                for (size_t max_distance = 0; max_distance <= 4; max_distance++) {
                        ssize_t d = strlevenshtein(cases[i].x, cases[i].y);
                        ssize_t expected;

                        ASSERT_OK(d);
                        expected = d <= (ssize_t) max_distance ? d : (ssize_t) max_distance + 1;
                        ASSERT_EQ(strlevenshtein_bounded(cases[i].x, cases[i].y, max_distance), expected);
                        ASSERT_EQ(strlevenshtein_bounded_n(
                                                cases[i].x, strlen_ptr(cases[i].x),
                                                cases[i].y, strlen_ptr(cases[i].y),
                                                max_distance),
                                  expected);
                }

        ASSERT_OK_EQ(strlevenshtein_bounded_n("abc", 1, "abc", 3, 4), 2);
        ASSERT_OK_EQ(strlevenshtein_bounded_n("abc", 3, "abc", 1, 4), 2);
        ASSERT_OK_EQ(strlevenshtein_bounded_n("abc", 1, "abc", 3, 2), 2);
        ASSERT_OK_EQ(strlevenshtein_bounded_n("abc", 3, "abc", 1, 2), 2);

        char x[] = { 'a', 'b', 'c' }, y[] = { 'a', 'b', 'd' };
        ASSERT_OK_EQ(strlevenshtein_bounded_n(x, sizeof(x), y, sizeof(y), 4), 1);
        ASSERT_OK_EQ(strlevenshtein_bounded_n(x, sizeof(x), x, sizeof(x), 4), 0);
        ASSERT_OK_EQ(strlevenshtein_bounded_n(x, sizeof(x), y, sizeof(y), 1), 1);

        ASSERT_OK_EQ(strlevenshtein_bounded_n(
                                "abc", SIZE_MAX,
                                "abd", SIZE_MAX,
                                1),
                     1);
        ASSERT_OK_EQ(strlevenshtein_bounded_n(
                                NULL, SIZE_MAX,
                                NULL, SIZE_MAX,
                                2),
                     0);
}

TEST(strrstr) {
        ASSERT_NULL(strrstr(NULL, NULL));
        ASSERT_NULL(strrstr("foo", NULL));
        ASSERT_NULL(strrstr(NULL, "foo"));

        const char *p = "foo";
        ASSERT_PTR_EQ(strrstr(p, "foo"), p);
        ASSERT_PTR_EQ(strrstr(p, "fo"), p);
        ASSERT_PTR_EQ(strrstr(p, "f"), p);
        ASSERT_PTR_EQ(strrstr(p, "oo"), p + 1);
        ASSERT_PTR_EQ(strrstr(p, "o"), p + 2);
        ASSERT_PTR_EQ(strrstr(p, ""), p + strlen(p));
        ASSERT_NULL(strrstr(p, "bar"));

        p = "xoxoxox";
        ASSERT_PTR_EQ(strrstr(p, ""), p + strlen(p));
        ASSERT_PTR_EQ(strrstr(p, "x"), p + 6);
        ASSERT_PTR_EQ(strrstr(p, "ox"), p + 5);
        ASSERT_PTR_EQ(strrstr(p, "xo"), p + 4);
        ASSERT_PTR_EQ(strrstr(p, "xox"), p + 4);
        ASSERT_NULL(strrstr(p, "xx"));
}

TEST(str_common_prefix) {
        ASSERT_EQ(str_common_prefix("", ""), SIZE_MAX);
        ASSERT_EQ(str_common_prefix("a", "a"), SIZE_MAX);
        ASSERT_EQ(str_common_prefix("aa", "aa"), SIZE_MAX);
        ASSERT_EQ(str_common_prefix("aa", "bb"), 0U);
        ASSERT_EQ(str_common_prefix("bb", "aa"), 0U);
        ASSERT_EQ(str_common_prefix("aa", "ab"), 1U);
        ASSERT_EQ(str_common_prefix("ab", "aa"), 1U);
        ASSERT_EQ(str_common_prefix("systemd-resolved", "systemd-networkd"), 8U);
        ASSERT_EQ(str_common_prefix("systemd-", "systemd-networkd"), 8U);
        ASSERT_EQ(str_common_prefix("systemd-networkd", "systemd-"), 8U);
        ASSERT_EQ(str_common_prefix("syst", "systemd-networkd"), 4U);
        ASSERT_EQ(str_common_prefix("systemd-networkd", "syst"), 4U);
        ASSERT_EQ(str_common_prefix("s", "systemd-networkd"), 1U);
        ASSERT_EQ(str_common_prefix("systemd-networkd", "s"), 1U);
        ASSERT_EQ(str_common_prefix("", "systemd-networkd"), 0U);
        ASSERT_EQ(str_common_prefix("systemd-networkd", ""), 0U);
}

TEST(string_is_safe) {
        /* NULL is rejected unless STRING_ALLOW_NULL is set. */
        ASSERT_FALSE(string_is_safe(NULL, /* flags= */ 0));
        ASSERT_FALSE(string_is_safe(NULL, STRING_ALLOW_EMPTY));
        ASSERT_FALSE(string_is_safe(NULL, STRING_ASCII));
        ASSERT_FALSE(string_is_safe(NULL, STRING_ALLOW_BACKSLASHES));
        ASSERT_FALSE(string_is_safe(NULL, STRING_ALLOW_QUOTES));
        ASSERT_FALSE(string_is_safe(NULL, STRING_ALLOW_GLOBS));
        ASSERT_FALSE(string_is_safe(NULL, STRING_FILENAME));

        /* Baseline (flags=0): rejects empty, backslashes, quotes, globs, control chars and invalid UTF-8.
         * Plain alphanumerics/whitespace and valid UTF-8 accepted. */
        ASSERT_TRUE(string_is_safe("hello", /* flags= */ 0));
        ASSERT_TRUE(string_is_safe("hello world", /* flags= */ 0));
        ASSERT_TRUE(string_is_safe("über", /* flags= */ 0));             /* valid UTF-8 allowed */
        ASSERT_TRUE(string_is_safe("ünïcödé", /* flags= */ 0));

        ASSERT_FALSE(string_is_safe("", /* flags= */ 0));                /* empty rejected by default */
        ASSERT_FALSE(string_is_safe("a\\b", /* flags= */ 0));            /* backslash rejected by default */
        ASSERT_FALSE(string_is_safe("\"", /* flags= */ 0));              /* double quote rejected by default */
        ASSERT_FALSE(string_is_safe("'", /* flags= */ 0));               /* single quote rejected by default */
        ASSERT_FALSE(string_is_safe("*", /* flags= */ 0));               /* glob rejected by default */
        ASSERT_FALSE(string_is_safe("?", /* flags= */ 0));               /* glob rejected by default */
        ASSERT_FALSE(string_is_safe("[", /* flags= */ 0));               /* glob rejected by default */
        ASSERT_FALSE(string_is_safe("abc\x01", /* flags= */ 0));         /* control char */
        ASSERT_FALSE(string_is_safe("\t", /* flags= */ 0));
        ASSERT_FALSE(string_is_safe("\n", /* flags= */ 0));
        ASSERT_FALSE(string_is_safe("abc\x1f", /* flags= */ 0));
        ASSERT_FALSE(string_is_safe("abc\x7f", /* flags= */ 0));         /* DEL */
        ASSERT_FALSE(string_is_safe("ab\xc3\x28", /* flags= */ 0));      /* invalid UTF-8 continuation */
        ASSERT_FALSE(string_is_safe("\xff", /* flags= */ 0));            /* not valid UTF-8 */

        /* STRING_ALLOW_EMPTY. */
        ASSERT_TRUE(string_is_safe("", STRING_ALLOW_EMPTY));
        ASSERT_TRUE(string_is_safe("x", STRING_ALLOW_EMPTY));
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_EMPTY));
        ASSERT_FALSE(string_is_safe(NULL, STRING_ALLOW_EMPTY));

        /* STRING_ALLOW_NULL: NULL accepted, empty string still rejected unless STRING_ALLOW_EMPTY is set too,
         * all other checks still apply to non-NULL strings. */
        ASSERT_TRUE(string_is_safe(NULL, STRING_ALLOW_NULL));
        ASSERT_TRUE(string_is_safe(NULL, STRING_ALLOW_NULL|STRING_ALLOW_EMPTY));
        ASSERT_TRUE(string_is_safe(NULL, STRING_ALLOW_NULL|STRING_FILENAME));
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_NULL));
        ASSERT_TRUE(string_is_safe("", STRING_ALLOW_NULL|STRING_ALLOW_EMPTY));
        ASSERT_FALSE(string_is_safe("", STRING_ALLOW_NULL));
        ASSERT_FALSE(string_is_safe("a\nb", STRING_ALLOW_NULL));
        ASSERT_FALSE(string_is_safe("a\\b", STRING_ALLOW_NULL));

        /* STRING_ASCII: high bytes rejected, low ASCII accepted, control chars still rejected.
         * Empty is still rejected by default; backslashes/quotes/globs still rejected by default. */
        ASSERT_TRUE(string_is_safe("hello", STRING_ASCII));
        ASSERT_TRUE(string_is_safe("hello world 123!@#$%^&()", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("über", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("\x80", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("\xff", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("abc\x01", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("abc\x7f", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("a\\b", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("a\"b", STRING_ASCII));
        ASSERT_FALSE(string_is_safe("a*b", STRING_ASCII));

        /* STRING_ALLOW_NEWLINES: newlines allowed, quotes/globs still rejected. */
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_NEWLINES));
        ASSERT_TRUE(string_is_safe("hello world", STRING_ALLOW_NEWLINES));
        ASSERT_TRUE(string_is_safe("\n", STRING_ALLOW_NEWLINES));
        ASSERT_TRUE(string_is_safe("a\nb", STRING_ALLOW_NEWLINES));
        ASSERT_TRUE(string_is_safe("foo\n", STRING_ALLOW_NEWLINES));
        ASSERT_TRUE(string_is_safe("\nfoo", STRING_ALLOW_NEWLINES));
        ASSERT_TRUE(string_is_safe("foo\nbar", STRING_ALLOW_NEWLINES));
        ASSERT_FALSE(string_is_safe("foo\\nbar", STRING_ALLOW_NEWLINES)); /* literal backslash, not newline, rejected */
        ASSERT_FALSE(string_is_safe("\"", STRING_ALLOW_NEWLINES));        /* quotes still rejected */
        ASSERT_FALSE(string_is_safe("*", STRING_ALLOW_NEWLINES));         /* globs still rejected */

        /* STRING_ALLOW_BACKSLASHES: backslashes allowed, quotes/globs still rejected. */
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_BACKSLASHES));
        ASSERT_TRUE(string_is_safe("hello world", STRING_ALLOW_BACKSLASHES));
        ASSERT_TRUE(string_is_safe("\\", STRING_ALLOW_BACKSLASHES));
        ASSERT_TRUE(string_is_safe("a\\b", STRING_ALLOW_BACKSLASHES));
        ASSERT_TRUE(string_is_safe("foo\\", STRING_ALLOW_BACKSLASHES));
        ASSERT_TRUE(string_is_safe("\\foo", STRING_ALLOW_BACKSLASHES));
        ASSERT_TRUE(string_is_safe("foo\\nbar", STRING_ALLOW_BACKSLASHES)); /* literal backslash, not newline */
        ASSERT_FALSE(string_is_safe("foo\nbar", STRING_ALLOW_BACKSLASHES)); /* newline still rejected */
        ASSERT_FALSE(string_is_safe("\"", STRING_ALLOW_BACKSLASHES));       /* quotes still rejected */
        ASSERT_FALSE(string_is_safe("*", STRING_ALLOW_BACKSLASHES));        /* globs still rejected */

        /* STRING_ALLOW_QUOTES: quotes allowed, backslashes/globs still rejected. */
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("hello world", STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("\"", STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("'", STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("hello\"world", STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("it's", STRING_ALLOW_QUOTES));
        ASSERT_FALSE(string_is_safe("a\nb", STRING_ALLOW_QUOTES));          /* newline still rejected */
        ASSERT_FALSE(string_is_safe("a\\b", STRING_ALLOW_QUOTES));          /* backslashes still rejected */
        ASSERT_FALSE(string_is_safe("*", STRING_ALLOW_QUOTES));             /* globs still rejected */

        /* STRING_ALLOW_GLOBS: globs allowed, backslashes/quotes still rejected. */
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("ab]c", STRING_ALLOW_GLOBS));            /* ']' is not in GLOB_CHARS anyway */
        ASSERT_TRUE(string_is_safe("*", STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("?", STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("[", STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("foo*bar", STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("foo?bar", STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("foo[bar", STRING_ALLOW_GLOBS));
        ASSERT_FALSE(string_is_safe("foo\nbar", STRING_ALLOW_GLOBS));       /* newline still rejected */
        ASSERT_FALSE(string_is_safe("\"", STRING_ALLOW_GLOBS));             /* quotes still rejected */
        ASSERT_FALSE(string_is_safe("a\\b", STRING_ALLOW_GLOBS));           /* backslashes still rejected */

        /* STRING_FILENAME: rejects empty, ".", "..", and strings with '/'. */
        ASSERT_TRUE(string_is_safe("hello", STRING_FILENAME));
        ASSERT_TRUE(string_is_safe("hello.txt", STRING_FILENAME));
        ASSERT_TRUE(string_is_safe("...", STRING_FILENAME));
        ASSERT_TRUE(string_is_safe(".hidden", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe(".", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("..", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("/", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("/foo", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("foo/bar", STRING_FILENAME));

        /* STRING_DISALLOW_WHITESPACE: rejects whitespace (space, tab, newline, carriage return). */
        ASSERT_TRUE(string_is_safe("hello", STRING_DISALLOW_WHITESPACE));
        ASSERT_TRUE(string_is_safe("foo-bar_baz", STRING_DISALLOW_WHITESPACE));
        ASSERT_TRUE(string_is_safe("über", STRING_DISALLOW_WHITESPACE));     /* valid UTF-8 still allowed */
        ASSERT_TRUE(string_is_safe("hello world", /* flags= */ 0));                       /* space accepted by default */
        ASSERT_FALSE(string_is_safe("hello world", STRING_DISALLOW_WHITESPACE)); /* but not with the flag */
        ASSERT_FALSE(string_is_safe(" ", STRING_DISALLOW_WHITESPACE));
        ASSERT_FALSE(string_is_safe("foo ", STRING_DISALLOW_WHITESPACE));
        ASSERT_FALSE(string_is_safe(" foo", STRING_DISALLOW_WHITESPACE));
        ASSERT_FALSE(string_is_safe("a\tb", STRING_DISALLOW_WHITESPACE));
        ASSERT_FALSE(string_is_safe("a\rb", STRING_DISALLOW_WHITESPACE));
        /* The flag overrides STRING_ALLOW_NEWLINES for the newline character, which is whitespace too. */
        ASSERT_TRUE(string_is_safe("a\nb", STRING_ALLOW_NEWLINES));
        ASSERT_FALSE(string_is_safe("a\nb", STRING_ALLOW_NEWLINES | STRING_DISALLOW_WHITESPACE));

        /* STRING_FILENAME_PART: like STRING_FILENAME, but "." and ".." are accepted; '/' still rejected. */
        ASSERT_TRUE(string_is_safe("hello", STRING_FILENAME_PART));
        ASSERT_TRUE(string_is_safe("hello.txt", STRING_FILENAME_PART));
        ASSERT_TRUE(string_is_safe("...", STRING_FILENAME_PART));
        ASSERT_TRUE(string_is_safe(".hidden", STRING_FILENAME_PART));
        ASSERT_TRUE(string_is_safe(".", STRING_FILENAME_PART));             /* accepted, unlike STRING_FILENAME */
        ASSERT_TRUE(string_is_safe("..", STRING_FILENAME_PART));            /* accepted, unlike STRING_FILENAME */
        ASSERT_FALSE(string_is_safe("", STRING_FILENAME_PART));             /* empty still rejected by default */
        ASSERT_TRUE(string_is_safe("", STRING_FILENAME_PART | STRING_ALLOW_EMPTY)); /* ... unless explicitly allowed */
        ASSERT_FALSE(string_is_safe("/", STRING_FILENAME_PART));
        ASSERT_FALSE(string_is_safe("/foo", STRING_FILENAME_PART));
        ASSERT_FALSE(string_is_safe("foo/bar", STRING_FILENAME_PART));
        ASSERT_FALSE(string_is_safe("foo/", STRING_FILENAME_PART));

        /* Pairwise combinations. */
        ASSERT_TRUE(string_is_safe("", STRING_ALLOW_EMPTY | STRING_ASCII));
        ASSERT_FALSE(string_is_safe("über", STRING_ALLOW_EMPTY | STRING_ASCII));
        ASSERT_TRUE(string_is_safe("hello", STRING_ALLOW_EMPTY | STRING_ASCII));

        ASSERT_TRUE(string_is_safe("ab\"cd", STRING_ALLOW_QUOTES | STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("ab*cd", STRING_ALLOW_QUOTES | STRING_ALLOW_GLOBS));
        ASSERT_TRUE(string_is_safe("ab'*cd", STRING_ALLOW_QUOTES | STRING_ALLOW_GLOBS));
        ASSERT_FALSE(string_is_safe("ab\\cd", STRING_ALLOW_QUOTES | STRING_ALLOW_GLOBS)); /* backslash still rejected */

        ASSERT_TRUE(string_is_safe("hello.txt", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("", STRING_FILENAME));
        ASSERT_FALSE(string_is_safe("foo/bar", STRING_FILENAME));

        ASSERT_TRUE(string_is_safe("foo?bar", STRING_ASCII | STRING_ALLOW_GLOBS));
        ASSERT_FALSE(string_is_safe("foo\"bar", STRING_ASCII | STRING_ALLOW_GLOBS));      /* quotes still rejected */
        ASSERT_FALSE(string_is_safe("über", STRING_ASCII | STRING_ALLOW_GLOBS));

        ASSERT_TRUE(string_is_safe("foo\\bar", STRING_ALLOW_BACKSLASHES));
        ASSERT_FALSE(string_is_safe("foo\"bar", STRING_ALLOW_BACKSLASHES));               /* quotes still rejected */
        ASSERT_FALSE(string_is_safe("foo*bar", STRING_ALLOW_BACKSLASHES));                /* globs still rejected */
        ASSERT_TRUE(string_is_safe("foo\\\"bar", STRING_ALLOW_BACKSLASHES | STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("foo\\bar", STRING_ALLOW_BACKSLASHES | STRING_ALLOW_QUOTES));
        ASSERT_TRUE(string_is_safe("foo\"bar", STRING_ALLOW_BACKSLASHES | STRING_ALLOW_QUOTES));

        /* All allow flags combined: only baseline (control chars, invalid UTF-8) and STRING_FILENAME apply. */
        StringSafeFlags all =
                STRING_ASCII |
                STRING_ALLOW_EMPTY |
                STRING_ALLOW_NEWLINES |
                STRING_ALLOW_BACKSLASHES |
                STRING_ALLOW_QUOTES |
                STRING_ALLOW_GLOBS |
                STRING_FILENAME;
        ASSERT_TRUE(string_is_safe("hello.txt", all));
        ASSERT_TRUE(string_is_safe("foo-bar_baz.conf", all));
        ASSERT_TRUE(string_is_safe("a", all));
        ASSERT_TRUE(string_is_safe("foo\nbar", all));            /* newline allowed */
        ASSERT_TRUE(string_is_safe("foo\\bar", all));            /* backslash allowed */
        ASSERT_TRUE(string_is_safe("foo\"bar", all));            /* quote allowed */
        ASSERT_TRUE(string_is_safe("foo'bar", all));             /* quote allowed */
        ASSERT_TRUE(string_is_safe("foo*bar", all));             /* glob allowed */
        ASSERT_TRUE(string_is_safe("foo?bar", all));             /* glob allowed */
        ASSERT_TRUE(string_is_safe("foo[bar", all));             /* glob allowed */
        ASSERT_FALSE(string_is_safe("", all));                   /* fails STRING_FILENAME */
        ASSERT_FALSE(string_is_safe("über", all));               /* fails STRING_ASCII */
        ASSERT_FALSE(string_is_safe("foo/bar", all));            /* fails STRING_FILENAME */
        ASSERT_FALSE(string_is_safe(".", all));                  /* fails STRING_FILENAME */
        ASSERT_FALSE(string_is_safe("..", all));                 /* fails STRING_FILENAME */
        ASSERT_FALSE(string_is_safe("foo\x01""bar", all));       /* fails baseline control-char check */
        ASSERT_FALSE(string_is_safe(NULL, all));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
