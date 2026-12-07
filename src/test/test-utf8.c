/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "utf8.h"

TEST(utf8_is_printable) {
        /* Control bytes, plus the exact values the fast path's masks turn on: the last byte below
         * 0x20 and the first at it, the last byte at or below 0x7e and the first above it, and the
         * first byte with the topmost bit set. */
        static const char interesting[] = {
                '\r', '\177', '\001', '\033', '\t', '\n', '\037', '\040', '\176', '\200',
        };

        ASSERT_TRUE(utf8_is_printable("ascii is valid\tunicode", 22));
        ASSERT_TRUE(utf8_is_printable("\342\204\242", 3));
        ASSERT_FALSE(utf8_is_printable("\341\204", 2));
        ASSERT_TRUE(utf8_is_printable("ąę", 4));
        ASSERT_FALSE(utf8_is_printable("\r", 1));
        ASSERT_TRUE(utf8_is_printable("\n", 1));
        ASSERT_TRUE(utf8_is_printable("\t", 1));
        ASSERT_TRUE(utf8_is_printable("", 0));

        /* DEL and the C1 range */
        ASSERT_FALSE(utf8_is_printable("\177", 1));
        ASSERT_FALSE(utf8_is_printable("\302\233", 2));

        /* Lengths around the eight byte word the fast path works on: an exact multiple of it, one
         * short of it, and a multi-byte character straddling its end. */
        ASSERT_TRUE(utf8_is_printable("abcdefgh", 8));
        ASSERT_TRUE(utf8_is_printable("abcdefg", 7));
        ASSERT_TRUE(utf8_is_printable("aaaaaaa\342\204\242aaaaa", 15));
        ASSERT_FALSE(utf8_is_printable("aaaaaaa\342\204", 9));

        /* Put each of the interesting bytes at each offset of a longer string, so that a fast path
         * that mishandles a single byte position doesn't go unnoticed. */
        char buf[16];
        FOREACH_ELEMENT(c, interesting)
                for (size_t i = 0; i < sizeof(buf); i++) {
                        memset(buf, 'a', sizeof(buf));
                        buf[i] = *c;

                        /* Note that 0x80 on its own is not a valid encoding either, so it is
                         * expected to be rejected just like the control bytes. */
                        bool printable = (uint8_t) *c >= 0x20 && (uint8_t) *c <= 0x7e;

                        ASSERT_EQ(utf8_is_printable(buf, sizeof(buf)), printable || IN_SET(*c, '\t', '\n'));
                        ASSERT_EQ(utf8_is_printable_newline(buf, sizeof(buf), /* allow_newline= */ false), printable || *c == '\t');
                }
}

TEST(utf8_n_is_valid) {
        ASSERT_NOT_NULL(utf8_is_valid_n("ascii is valid unicode", 21));
        ASSERT_NOT_NULL(utf8_is_valid_n("ascii is valid unicode", 22));
        ASSERT_NULL(utf8_is_valid_n("ascii is valid unicode", 23));
        ASSERT_NOT_NULL(utf8_is_valid_n("\342\204\242", /* len_bytes= */ 0));
        ASSERT_NULL(utf8_is_valid_n("\342\204\242", 1));
        ASSERT_NULL(utf8_is_valid_n("\342\204\242", 2));
        ASSERT_NOT_NULL(utf8_is_valid_n("\342\204\242", 3));
        ASSERT_NULL(utf8_is_valid_n("\342\204\242", 4));
        ASSERT_NOT_NULL(utf8_is_valid_n("<ZZ>", /* len_bytes= */ 0));
        ASSERT_NOT_NULL(utf8_is_valid_n("<ZZ>", 1));
        ASSERT_NOT_NULL(utf8_is_valid_n("<ZZ>", 2));
        ASSERT_NOT_NULL(utf8_is_valid_n("<ZZ>", 3));
        ASSERT_NOT_NULL(utf8_is_valid_n("<ZZ>", 4));
        ASSERT_NULL(utf8_is_valid_n("<ZZ>", 5));
}

TEST(utf8_is_valid) {
        ASSERT_NOT_NULL(utf8_is_valid("ascii is valid unicode"));
        ASSERT_NOT_NULL(utf8_is_valid("\342\204\242"));
        ASSERT_NULL(utf8_is_valid("\341\204"));
}

TEST(ascii_is_valid) {
        ASSERT_NOT_NULL(ascii_is_valid("alsdjf\t\vbarr\nba z"));
        ASSERT_NULL(ascii_is_valid("\342\204\242"));
        ASSERT_NULL(ascii_is_valid("\341\204"));
}

TEST(ascii_is_valid_n) {
        ASSERT_NOT_NULL(ascii_is_valid_n("alsdjf\t\vbarr\nba z", 17));
        ASSERT_NOT_NULL(ascii_is_valid_n("alsdjf\t\vbarr\nba z", 16));
        ASSERT_NULL(ascii_is_valid_n("alsdjf\t\vbarr\nba z", 18));
        ASSERT_NULL(ascii_is_valid_n("\342\204\242", 3));
        ASSERT_NULL(ascii_is_valid_n("\342\204\242", 2));
        ASSERT_NULL(ascii_is_valid_n("\342\204\242", 1));
        ASSERT_NOT_NULL(ascii_is_valid_n("\342\204\242", /* len= */ 0));
}

static void test_utf8_to_ascii_one(const char *s, int r_expected, const char *expected) {
        _cleanup_free_ char *ans = NULL;
        int r;

        r = utf8_to_ascii(s, '*', &ans);
        log_debug("\"%s\" → %d/\"%s\" (expected %d/\"%s\")", s, r, strnull(ans), r_expected, strnull(expected));
        ASSERT_EQ(r, r_expected);
        ASSERT_STREQ(ans, expected);
}

TEST(utf8_to_ascii) {
        test_utf8_to_ascii_one("asdf", /* r_expected= */ 0, "asdf");
        test_utf8_to_ascii_one("dąb", /* r_expected= */ 0, "d*b");
        test_utf8_to_ascii_one("żęśłą óźń", /* r_expected= */ 0, "***** ***");
        test_utf8_to_ascii_one("\342\204\242", /* r_expected= */ 0, "*");
        test_utf8_to_ascii_one("\342\204", -EINVAL, /* expected= */ NULL); /* truncated */
        test_utf8_to_ascii_one("\342", -EINVAL, /* expected= */ NULL); /* truncated */
        test_utf8_to_ascii_one("\302\256", /* r_expected= */ 0, "*");
        test_utf8_to_ascii_one("", /* r_expected= */ 0, "");
        test_utf8_to_ascii_one(" ", /* r_expected= */ 0, " ");
        test_utf8_to_ascii_one("\t", /* r_expected= */ 0, "\t");
        test_utf8_to_ascii_one("串", /* r_expected= */ 0, "*");
        test_utf8_to_ascii_one("…👊🔪💐…", /* r_expected= */ 0, "*****");
}

TEST(utf8_encoded_valid_unichar) {
        ASSERT_ERROR(utf8_encoded_valid_unichar("\342\204\242", 1), EINVAL); /* truncated */
        ASSERT_ERROR(utf8_encoded_valid_unichar("\342\204\242", 2), EINVAL); /* truncated */
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("\342\204\242", 3), 3);
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("\342\204\242", 4), 3);
        ASSERT_ERROR(utf8_encoded_valid_unichar("\302\256", 1), EINVAL); /* truncated */
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("\302\256", 2), 2);
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("\302\256", 3), 2);
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("\302\256", SIZE_MAX), 2);
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("a", 1), 1);
        ASSERT_OK_EQ(utf8_encoded_valid_unichar("a", 2), 1);
        ASSERT_ERROR(utf8_encoded_valid_unichar("\341\204", 1), EINVAL); /* truncated, potentially valid */
        ASSERT_ERROR(utf8_encoded_valid_unichar("\341\204", 2), EINVAL); /* truncated, potentially valid */
        ASSERT_ERROR(utf8_encoded_valid_unichar("\341\204", 3), EINVAL);
        ASSERT_ERROR(utf8_encoded_valid_unichar("\341\204\341\204", 4), EINVAL);
        ASSERT_ERROR(utf8_encoded_valid_unichar("\341\204\341\204", 5), EINVAL);
}

TEST(utf8_escape_invalid) {
        _cleanup_free_ char *p1 = NULL, *p2 = NULL, *p3 = NULL;

        p1 = utf8_escape_invalid("goo goo goo");
        log_debug("\"%s\"", p1);
        ASSERT_NOT_NULL(utf8_is_valid(p1));

        p2 = utf8_escape_invalid("\341\204\341\204");
        log_debug("\"%s\"", p2);
        ASSERT_NOT_NULL(utf8_is_valid(p2));

        p3 = utf8_escape_invalid("\341\204");
        log_debug("\"%s\"", p3);
        ASSERT_NOT_NULL(utf8_is_valid(p3));
}

TEST(utf8_escape_non_printable) {
        _cleanup_free_ char *p1 = NULL, *p2 = NULL, *p3 = NULL, *p4 = NULL, *p5 = NULL, *p6 = NULL;

        p1 = utf8_escape_non_printable("goo goo goo");
        log_debug("\"%s\"", p1);
        ASSERT_NOT_NULL(utf8_is_valid(p1));

        p2 = utf8_escape_non_printable("\341\204\341\204");
        log_debug("\"%s\"", p2);
        ASSERT_NOT_NULL(utf8_is_valid(p2));

        p3 = utf8_escape_non_printable("\341\204");
        log_debug("\"%s\"", p3);
        ASSERT_NOT_NULL(utf8_is_valid(p3));

        p4 = utf8_escape_non_printable("ąę\n가너도루\n1234\n\341\204\341\204\n\001 \019\20\a");
        log_debug("\"%s\"", p4);
        ASSERT_NOT_NULL(utf8_is_valid(p4));

        p5 = utf8_escape_non_printable("\001 \019\20\a");
        log_debug("\"%s\"", p5);
        ASSERT_NOT_NULL(utf8_is_valid(p5));

        p6 = utf8_escape_non_printable("\xef\xbf\x30\x13");
        log_debug("\"%s\"", p6);
        ASSERT_NOT_NULL(utf8_is_valid(p6));
}

TEST(utf8_escape_non_printable_full) {
        FOREACH_STRING(s,
                       "goo goo goo",       /* ASCII */
                       "\001 \019\20\a",    /* control characters */
                       "\xef\xbf\x30\x13")  /* misplaced continuation bytes followed by a digit and cc */
                for (size_t cw = 0; cw < 22; cw++) {
                        _cleanup_free_ char *p = NULL, *q = NULL;
                        size_t ew;

                        p = utf8_escape_non_printable_full(s, cw, /* flags= */ 0);
                        ew = utf8_console_width(p);
                        log_debug("%02zu \"%s\" (%zu wasted)", cw, p, cw - ew);
                        ASSERT_NOT_NULL(utf8_is_valid(p));
                        ASSERT_LE(ew, cw);

                        q = utf8_escape_non_printable_full(s, cw, UTF8_ESCAPE_FORCE_ELLIPSIS);
                        ew = utf8_console_width(q);
                        log_debug("   \"%s\" (%zu wasted)", q, cw - ew);
                        ASSERT_NOT_NULL(utf8_is_valid(q));
                        ASSERT_LE(ew, cw);
                        if (cw > 0)
                                ASSERT_NOT_NULL(endswith(q, "…"));
                }
}

TEST(utf8_escape_non_printable_full_ellipsis) {
        _cleanup_free_ char *p = NULL;

        /* Every byte escapes to four columns, so the escaped output fills strlen*4 bytes and the
         * forced ellipsis used to be written past the end of the buffer. */
        ASSERT_NOT_NULL(p = utf8_escape_non_printable_full("\001\001\001", 80, UTF8_ESCAPE_FORCE_ELLIPSIS));
        ASSERT_STREQ(p, "\\x01\\x01\\x01…");
}

TEST(utf8_escape_non_printable_full_tab_newline) {
        _cleanup_free_ char *p = NULL, *q = NULL;

        ASSERT_NOT_NULL(p = utf8_escape_non_printable_full("a\tb\nc\001ü", SIZE_MAX, /* flags= */ 0));
        ASSERT_STREQ(p, "a\tb\nc\\x01ü");

        ASSERT_NOT_NULL(q = utf8_escape_non_printable_full("a\tb\nc\001ü", SIZE_MAX, UTF8_ESCAPE_TAB_NEWLINE));
        ASSERT_STREQ(q, "a\\x09b\\x0ac\\x01ü");
}

TEST(utf16_to_utf8) {
        const char16_t utf16[] = { htole16('a'), htole16(0xd800), htole16('b'), htole16(0xdc00), htole16('c'), htole16(0xd801), htole16(0xdc37) };
        static const char utf8[] = { 'a', 'b', 'c', 0xf0, 0x90, 0x90, 0xb7 };
        _cleanup_free_ char16_t *b = NULL;
        _cleanup_free_ char *a = NULL;

        /* Convert UTF-16 to UTF-8, filtering embedded bad chars */
        a = ASSERT_NOT_NULL(utf16_to_utf8(utf16, sizeof(utf16)));
        ASSERT_MEMEQ(a, utf8, sizeof(utf8));

        /* Convert UTF-8 to UTF-16, and back */
        b = ASSERT_NOT_NULL(utf8_to_utf16(utf8, sizeof(utf8)));

        free(a);
        a = ASSERT_NOT_NULL(utf16_to_utf8(b, SIZE_MAX));
        ASSERT_MEMEQ_NN(a, strlen(a), utf8, sizeof(utf8));
}

TEST(utf8_n_codepoints) {
        ASSERT_EQ(utf8_n_codepoints("abc"), 3U);
        ASSERT_EQ(utf8_n_codepoints("zażółcić gęślą jaźń"), 19U);
        ASSERT_EQ(utf8_n_codepoints("串"), 1U);
        ASSERT_EQ(utf8_n_codepoints(""), 0U);
        ASSERT_EQ(utf8_n_codepoints("…👊🔪💐…"), 5U);
        ASSERT_EQ(utf8_n_codepoints("\xF1"), SIZE_MAX);
}

TEST(utf8_char_console_width) {
        ASSERT_EQ(utf8_char_console_width("a"), 1);
        ASSERT_EQ(utf8_char_console_width("串"), 2);
        ASSERT_EQ(utf8_char_console_width("\t"), 8);

        /* How wide we think a character is must agree with whether we consider it valid UTF-8 in the
         * first place. utf8_encoded_to_unichar(), which this used to be based on, accepts everything
         * below except the bare continuation byte, while utf8_is_valid() rejects all of them. */
        FOREACH_STRING(x,
                       "\x80",                       /* bare continuation byte */
                       "\xed\xa0\x80",               /* UTF-16 surrogate */
                       "\xc0\xaf",                   /* overlong '/' */
                       "\xef\xb7\x90",               /* noncharacter U+FDD0 */
                       "\xef\xbf\xbe",               /* noncharacter U+FFFE */
                       "\xf8\x88\x80\x80\x80",       /* obsolete five byte form */
                       "\xfc\x84\x80\x80\x80\x80") { /* obsolete six byte form */
                ASSERT_FALSE(utf8_is_valid(x));
                ASSERT_ERROR(utf8_char_console_width(x), EINVAL);
                ASSERT_EQ(utf8_console_width(x), SIZE_MAX);
        }
}

TEST(utf8_console_width) {
        ASSERT_EQ(utf8_console_width("abc"), (size_t) 3);
        ASSERT_EQ(utf8_console_width("zażółcić gęślą jaźń"), (size_t) 19);
        ASSERT_EQ(utf8_console_width("串"), (size_t) 2);
        ASSERT_EQ(utf8_console_width(""), (size_t) 0);
        ASSERT_EQ(utf8_console_width("…👊🔪💐…"), (size_t) 8);
        ASSERT_EQ(utf8_console_width("\xF1"), SIZE_MAX);
        ASSERT_EQ(utf8_console_width("\t"), (size_t) 8);
}

TEST(utf8_to_utf16) {
        FOREACH_STRING(p,
                       "abc",
                       "zażółcić gęślą jaźń",
                       "串",
                       "",
                       "…👊🔪💐…") {

                _cleanup_free_ char16_t *a = NULL;
                _cleanup_free_ char *b = NULL;

                a = ASSERT_NOT_NULL(utf8_to_utf16(p, SIZE_MAX));

                b = ASSERT_NOT_NULL(utf16_to_utf8(a, SIZE_MAX));
                ASSERT_STREQ(p, b);
        }
}

TEST(utf8_last_length) {
        ASSERT_EQ(utf8_last_length("", 0), 0U);
        ASSERT_EQ(utf8_last_length("", SIZE_MAX), 0U);
        ASSERT_EQ(utf8_last_length("a", 1), 1U);
        ASSERT_EQ(utf8_last_length("a", SIZE_MAX), 1U);
        ASSERT_EQ(utf8_last_length("ä", SIZE_MAX), strlen("ä"));
        ASSERT_EQ(utf8_last_length("👊", SIZE_MAX), strlen("👊"));
        ASSERT_EQ(utf8_last_length("koffa", SIZE_MAX), 1U);
        ASSERT_EQ(utf8_last_length("koffä", SIZE_MAX), strlen("ä"));
        ASSERT_EQ(utf8_last_length("koff👊", SIZE_MAX), strlen("👊"));
}

DEFINE_TEST_MAIN(LOG_INFO);
