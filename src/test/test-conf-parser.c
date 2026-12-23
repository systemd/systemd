/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "conf-files.h"
#include "conf-parser.h"
#include "fd-util.h"
#include "fileio.h"
#include "hashmap.h"
#include "log.h"
#include "mkdir.h"
#include "rm-rf.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

static void test_config_parse_path_one(const char *rvalue, const char *expected) {
        _cleanup_free_ char *path = NULL;

        ASSERT_OK(config_parse_path("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &path, /* userdata= */ NULL));
        ASSERT_STREQ(expected, path);
}

static void test_config_parse_log_level_one(const char *rvalue, int expected) {
        int log_level = 0;

        ASSERT_OK(config_parse_log_level("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &log_level, /* userdata= */ NULL));
        ASSERT_EQ(expected, log_level);
}

static void test_config_parse_log_facility_one(const char *rvalue, int expected) {
        int log_facility = 0;

        ASSERT_OK(config_parse_log_facility("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &log_facility, /* userdata= */ NULL));
        ASSERT_EQ(expected, log_facility);
}

static void test_config_parse_iec_size_one(const char *rvalue, size_t expected) {
        size_t iec_size = 0;

        ASSERT_OK(config_parse_iec_size("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &iec_size, /* userdata= */ NULL));
        ASSERT_EQ(expected, iec_size);
}

static void test_config_parse_iec_size_long_one(const char *rvalue, long expected) {
        long iec_size = 0;

        ASSERT_OK(config_parse_iec_size_long(
                          "unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &iec_size, /* userdata= */ NULL));
        ASSERT_EQ(expected, iec_size);
}

static void test_config_parse_si_uint64_one(const char *rvalue, uint64_t expected) {
        uint64_t si_uint64 = 0;

        ASSERT_OK(config_parse_si_uint64("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &si_uint64, /* userdata= */ NULL));
        ASSERT_EQ(expected, si_uint64);
}

static void test_config_parse_int_one(const char *rvalue, int expected) {
        int v = -1;

        ASSERT_OK(config_parse_int("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &v, /* userdata= */ NULL));
        ASSERT_EQ(expected, v);
}

static void test_config_parse_unsigned_one(const char *rvalue, unsigned expected) {
        unsigned v = 0;

        ASSERT_OK(config_parse_unsigned("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &v, /* userdata= */ NULL));
        ASSERT_EQ(expected, v);
}

static void test_config_parse_strv_one(const char *rvalue, bool filter_duplicates, char **expected) {
        _cleanup_strv_free_ char **strv = NULL;

        ASSERT_OK(config_parse_strv("unit", "filename", 1, "section", 1, "lvalue", filter_duplicates, rvalue, &strv, /* userdata= */ NULL));
        ASSERT_STRV_EQ(expected, strv);
}

static void test_config_parse_mode_one(const char *rvalue, mode_t expected) {
        mode_t v = 0;

        ASSERT_OK(config_parse_mode("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &v, /* userdata= */ NULL));
        ASSERT_EQ(expected, v);
}

static void test_config_parse_sec_one(const char *rvalue, usec_t expected) {
        usec_t v = 0;

        ASSERT_OK(config_parse_sec("unit", "filename", 1, "section", 1, "lvalue", /* ltype= */ 0, rvalue, &v, /* userdata= */ NULL));
        ASSERT_EQ(expected, v);
}

static void test_config_parse_nsec_one(const char *rvalue, nsec_t expected) {
        nsec_t v = 0;

        ASSERT_OK(config_parse_nsec("unit", "filename", 1, "nsection", 1, "lvalue", /* ltype= */ 0, rvalue, &v, /* userdata= */ NULL));
        ASSERT_EQ(expected, v);
}

static void test_config_parse_iec_uint64_one(const char *rvalue, uint64_t expected) {
        uint64_t v = 0;

        ASSERT_OK(config_parse_iec_uint64("unit", "filename", 1, "nsection", 1, "lvalue", /* ltype= */ 0, rvalue, &v, /* userdata= */ NULL));
        ASSERT_EQ(expected, v);
}

TEST(config_parse_path) {
        test_config_parse_path_one("/path", "/path");
        test_config_parse_path_one("/path//////////", "/path");
        test_config_parse_path_one("///path/foo///bar////bar//", "/path/foo/bar/bar");
        test_config_parse_path_one("/path//./////hogehoge///.", "/path/hogehoge");
        test_config_parse_path_one("/path/\xc3\x80", "/path/\xc3\x80");

        test_config_parse_path_one("not_absolute/path", /* expected= */ NULL);
        test_config_parse_path_one("/path/\xc3\x7f", /* expected= */ NULL);
}

TEST(config_parse_log_level) {
        test_config_parse_log_level_one("debug", LOG_DEBUG);
        test_config_parse_log_level_one("info", LOG_INFO);

        test_config_parse_log_level_one("garbage", /* expected= */ 0);
}

TEST(config_parse_log_facility) {
        test_config_parse_log_facility_one("mail", LOG_MAIL);
        test_config_parse_log_facility_one("user", LOG_USER);

        test_config_parse_log_facility_one("garbage", /* expected= */ 0);
}

TEST(config_parse_iec_size) {
        test_config_parse_iec_size_one("1024", 1024);
        test_config_parse_iec_size_one("2K", 2048);
        test_config_parse_iec_size_one("10M", 10 * 1024 * 1024);
        test_config_parse_iec_size_one("1G", 1 * 1024 * 1024 * 1024);
        test_config_parse_iec_size_one("0G", /* expected= */ 0);
        test_config_parse_iec_size_one("0", /* expected= */ 0);

        test_config_parse_iec_size_one("-982", /* expected= */ 0);
        test_config_parse_iec_size_one("49874444198739873000000G", /* expected= */ 0);
        test_config_parse_iec_size_one("garbage", /* expected= */ 0);
}

TEST(config_parse_iec_size_long) {
        test_config_parse_iec_size_long_one("1024", 1024);
        test_config_parse_iec_size_long_one("2K", 2048);
        test_config_parse_iec_size_long_one("10M", 10 * 1024 * 1024);
        test_config_parse_iec_size_long_one("1G", 1L * 1024 * 1024 * 1024);
        test_config_parse_iec_size_long_one("0G", /* expected= */ 0);
        test_config_parse_iec_size_long_one("0", /* expected= */ 0);

        test_config_parse_iec_size_long_one("-982", /* expected= */ 0);
        test_config_parse_iec_size_long_one("49874444198739873000000G", /* expected= */ 0);
        test_config_parse_iec_size_long_one("garbage", /* expected= */ 0);
}

TEST(config_parse_si_uint64) {
        test_config_parse_si_uint64_one("1024", 1024);
        test_config_parse_si_uint64_one("2K", 2000);
        test_config_parse_si_uint64_one("10M", 10 * 1000 * 1000);
        test_config_parse_si_uint64_one("1G", 1 * 1000 * 1000 * 1000);
        test_config_parse_si_uint64_one("0G", /* expected= */ 0);
        test_config_parse_si_uint64_one("0", /* expected= */ 0);

        test_config_parse_si_uint64_one("-982", /* expected= */ 0);
        test_config_parse_si_uint64_one("49874444198739873000000G", /* expected= */ 0);
        test_config_parse_si_uint64_one("garbage", /* expected= */ 0);
}

TEST(config_parse_int) {
        test_config_parse_int_one("1024", 1024);
        test_config_parse_int_one("-1024", -1024);
        test_config_parse_int_one("0", /* expected= */ 0);

        test_config_parse_int_one("99999999999999999999999999999999999999999999999999999999", -1);
        test_config_parse_int_one("-99999999999999999999999999999999999999999999999999999999", -1);
        test_config_parse_int_one("1G", -1);
        test_config_parse_int_one("garbage", -1);
}

TEST(config_parse_unsigned) {
        test_config_parse_unsigned_one("10241024", 10241024);
        test_config_parse_unsigned_one("1024", 1024);
        test_config_parse_unsigned_one("0", /* expected= */ 0);

        test_config_parse_unsigned_one("99999999999999999999999999999999999999999999999999999999", /* expected= */ 0);
        test_config_parse_unsigned_one("1G", /* expected= */ 0);
        test_config_parse_unsigned_one("garbage", /* expected= */ 0);
        test_config_parse_unsigned_one("1000garbage", /* expected= */ 0);
}

TEST(config_parse_strv) {
        test_config_parse_strv_one("", /* filter_duplicates= */ false, STRV_EMPTY);
        test_config_parse_strv_one("foo", /* filter_duplicates= */ false, STRV_MAKE("foo"));
        test_config_parse_strv_one("foo bar foo", /* filter_duplicates= */ false, STRV_MAKE("foo", "bar", "foo"));
        test_config_parse_strv_one("\"foo bar\" foo", /* filter_duplicates= */ false, STRV_MAKE("foo bar", "foo"));
        test_config_parse_strv_one("\xc3\x80", /* filter_duplicates= */ false, STRV_MAKE("\xc3\x80"));
        test_config_parse_strv_one("\xc3\x7f", /* filter_duplicates= */ false, STRV_MAKE("\xc3\x7f"));

        test_config_parse_strv_one("", /* filter_duplicates= */ true, STRV_EMPTY);
        test_config_parse_strv_one("foo", /* filter_duplicates= */ true, STRV_MAKE("foo"));
        test_config_parse_strv_one("foo bar foo", /* filter_duplicates= */ true, STRV_MAKE("foo", "bar"));
        test_config_parse_strv_one("\"foo bar\" foo", /* filter_duplicates= */ true, STRV_MAKE("foo bar", "foo"));
        test_config_parse_strv_one("\xc3\x80", /* filter_duplicates= */ true, STRV_MAKE("\xc3\x80"));
        test_config_parse_strv_one("\xc3\x7f", /* filter_duplicates= */ true, STRV_MAKE("\xc3\x7f"));
}

TEST(config_parse_mode) {
        test_config_parse_mode_one("777", 0777);
        test_config_parse_mode_one("644", 0644);

        test_config_parse_mode_one("-777", /* expected= */ 0);
        test_config_parse_mode_one("999", /* expected= */ 0);
        test_config_parse_mode_one("garbage", /* expected= */ 0);
        test_config_parse_mode_one("777garbage", /* expected= */ 0);
        test_config_parse_mode_one("777 garbage", /* expected= */ 0);
}

TEST(config_parse_sec) {
        test_config_parse_sec_one("1", 1 * USEC_PER_SEC);
        test_config_parse_sec_one("1s", 1 * USEC_PER_SEC);
        test_config_parse_sec_one("100ms", 100 * USEC_PER_MSEC);
        test_config_parse_sec_one("5min 20s", 5 * 60 * USEC_PER_SEC + 20 * USEC_PER_SEC);

        test_config_parse_sec_one("-1", /* expected= */ 0);
        test_config_parse_sec_one("10foo", /* expected= */ 0);
        test_config_parse_sec_one("garbage", /* expected= */ 0);
}

TEST(config_parse_nsec) {
        test_config_parse_nsec_one("1", 1);
        test_config_parse_nsec_one("1s", 1 * NSEC_PER_SEC);
        test_config_parse_nsec_one("100ms", 100 * NSEC_PER_MSEC);
        test_config_parse_nsec_one("5min 20s", 5 * 60 * NSEC_PER_SEC + 20 * NSEC_PER_SEC);

        test_config_parse_nsec_one("-1", /* expected= */ 0);
        test_config_parse_nsec_one("10foo", /* expected= */ 0);
        test_config_parse_nsec_one("garbage", /* expected= */ 0);
}

TEST(config_parse_iec_uint64) {
        test_config_parse_iec_uint64_one("4M", UINT64_C(4 * 1024 * 1024));
        test_config_parse_iec_uint64_one("4.5M", UINT64_C((4 * 1024 + 512) * 1024));
}

#define x10(x) x x x x x x x x x x
#define x100(x) x10(x10(x))
#define x1000(x) x10(x100(x))

static const char* const config_file[] = {
        "[Section]\n"
        "setting1=1\n",

        "[Section]\n"
        "setting1=1",        /* no terminating newline */

        "\n\n\n\n[Section]\n\n\n"
        "setting1=1",        /* some whitespace, no terminating newline */

        "[Section]\n"
        "[Section]\n"
        "setting1=1\n"
        "setting1=    2 \t\n"
        "setting1=    1\n",  /* repeated settings */

        "[Section]\n"
        "[Section]\n"
        "setting1=1\n"
        "setting1=2\\\n"
        "   \n"              /* empty line breaks continuation */
        "setting1=1\n",      /* repeated settings */

        "[Section]\n"
        "setting1=1\\\n"     /* normal continuation */
        "2\\\n"
        "3\n",

        "[Section]\n"
        "#hogehoge\\\n"      /* continuation is ignored in comment */
        "setting1=1\\\n"     /* normal continuation */
        "2\\\n"
        "3\n",

        "[Section]\n"
        "setting1=1\\\n"     /* normal continuation */
        "#hogehoge\\\n"      /* commented out line in continuation is ignored */
        "2\\\n"
        "3\n",

        "[Section]\n"
        "   #hogehoge\\\n"   /* whitespaces before comments */
        "   setting1=1\\\n"  /* whitespaces before key */
        "2\\\n"
        "3\n",

        "[Section]\n"
        "   setting1=1\\\n"  /* whitespaces before key */
        "   #hogehoge\\\n"   /* commented out line prefixed with whitespaces in continuation */
        "2\\\n"
        "3\n",

        "[Section]\n"
        "setting1=1\\\n"     /* continuation with extra trailing backslash at the end */
        "2\\\n"
        "3\\\n",

        "[Section]\n"
        "setting1=1\\\\\\\n" /* continuation with trailing escape symbols */
        "\\\\2\n",           /* note that C requires one level of escaping, so the
                              * parser gets "…1 BS BS BS NL BS BS 2 NL", which
                              * it translates into "…1 BS BS SP BS BS 2" */

        "\n[Section]\n\n"
        "setting1="          /* a line above LINE_MAX length */
        x1000("ABCD")
        "\n",

        "[Section]\n"
        "setting1="          /* a line above LINE_MAX length, with continuation */
        x1000("ABCD") "\\\n"
        "foobar",

        "[Section]\n"
        "setting1="          /* a line above LINE_MAX length, with continuation */
        x1000("ABCD") "\\\n" /* and an extra trailing backslash */
        "foobar\\\n",

        "[Section]\n"
        "setting1="          /* a line above the allowed limit: 9 + 1050000 + 1 */
        x1000(x1000("x") x10("abcde")) "\n",

        "[Section]\n"
        "setting1="          /* many continuation lines, together above the limit */
        x1000(x1000("x") x10("abcde") "\\\n") "xxx",

        "[Section]\n"
        "setting1=2\n"
        "[NoWarnSection]\n"
        "setting1=3\n"
        "[WarnSection]\n"
        "setting1=3\n"
        "[X-Section]\n"
        "setting1=3\n",

        "[Section]\n"
        "setting1=first\\\n"
        "value\n"
        "setting1=" x1000(x10("x\\\n")) "# ignored\n"
        "end\n",

        "[Section]\n"
        "setting1=1\\\\\n"   /* an even number of backslashes does not continue the line */
        "X-ignored=2\n",
};

static void test_config_parse_one(unsigned i, const char *s) {
        _cleanup_(unlink_tempfilep) char name[] = "/tmp/test-conf-parser.XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *setting1 = NULL;
        int r;

        const ConfigTableItem items[] = {
                { "Section", "setting1",  config_parse_string,   0, &setting1},
                {}
        };

        log_info("== %s[%u] ==", __func__, i);

        ASSERT_OK_ZERO(fmkostemp_safe(name, "r+", &f));
        ASSERT_EQ(fwrite(s, strlen(s), 1, f), 1U);
        rewind(f);

        /*
        int config_parse(const char *unit,
                         const char *filename,
                         FILE *f,
                         const char *sections,
                         ConfigItemLookup lookup,
                         const void *table,
                         ConfigParseFlags flags,
                         void *userdata,
                         struct stat *ret_stat);
        */

        r = config_parse(/* unit= */ NULL, name, f,
                         "Section\0"
                         "-NoWarnSection\0",
                         config_item_table_lookup, items,
                         CONFIG_PARSE_WARN,
                         /* userdata= */ NULL,
                         /* ret_stat= */ NULL);

        switch (i) {
        case 0 ... 4:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, "1");
                break;

        case 5 ... 10:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, "1 2 3");
                break;

        case 11:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, "1\\\\ \\\\2");
                break;

        case 12:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, x1000("ABCD"));
                break;

        case 13 ... 14:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, x1000("ABCD") " foobar");
                break;

        case 15 ... 16:
                ASSERT_ERROR(r, ENOBUFS);
                ASSERT_NULL(setting1);
                break;

        case 17:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, "2");
                break;

        case 18:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, x1000(x10("x ")) "end");
                break;

        case 19:
                ASSERT_OK_EQ(r, 1);
                ASSERT_STREQ(setting1, "1\\\\");
                break;
        }
}

TEST(config_parse) {
        for (unsigned i = 0; i < ELEMENTSOF(config_file); i++)
                test_config_parse_one(i, config_file[i]);
}

TEST(config_parse_standard_file_with_dropins_full) {
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        _cleanup_close_ int rfd = -EBADF;
        int r;

        ASSERT_OK(rfd = mkdtemp_open("/tmp/test-config-parse-XXXXXX", /* flags= */ 0, &root));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/etc/kernel/install.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/run/kernel/install.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/usr/lib/kernel/install.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/usr/local/lib/kernel/install.conf.d", UID_INVALID, GID_INVALID, 0755));

        ASSERT_OK_ZERO(write_string_file_at(rfd, "usr/lib/kernel/install.conf",         /* this one is ignored */
                                            "A=!!!", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "usr/local/lib/kernel/install.conf",
                                            "A=aaa", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "usr/local/lib/kernel/install.conf.d/drop1.conf",
                                            "B=bbb", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "usr/local/lib/kernel/install.conf.d/drop2.conf",
                                            "C=c1", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "usr/lib/kernel/install.conf.d/drop2.conf",   /* this one is ignored */
                                            "C=c2", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "run/kernel/install.conf.d/drop3.conf",
                                            "D=ddd", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "etc/kernel/install.conf.d/drop4.conf",
                                            "E=eee", WRITE_STRING_FILE_CREATE));

        _cleanup_free_ char *A = NULL, *B = NULL, *C = NULL, *D = NULL, *E = NULL, *F = NULL;
        _cleanup_strv_free_ char **dropins = NULL;

        const ConfigTableItem items[] = {
                { NULL, "A",  config_parse_string,   0, &A},
                { NULL, "B",  config_parse_string,   0, &B},
                { NULL, "C",  config_parse_string,   0, &C},
                { NULL, "D",  config_parse_string,   0, &D},
                { NULL, "E",  config_parse_string,   0, &E},
                { NULL, "F",  config_parse_string,   0, &F},
                {}
        };

        r = config_parse_standard_file_with_dropins_full(
                        root,
                        /* root_fd= */ -EBADF,
                        "kernel/install.conf",
                        /* sections= */ NULL,
                        config_item_table_lookup, items,
                        CONFIG_PARSE_WARN,
                        /* userdata= */ NULL,
                        /* ret_stats_by_path= */ NULL,
                        /* ret_dropin_files= */ &dropins);
        ASSERT_OK(r);
        ASSERT_STREQ(A, "aaa");
        ASSERT_STREQ(B, "bbb");
        ASSERT_STREQ(C, "c1");
        ASSERT_STREQ(D, "ddd");
        ASSERT_STREQ(E, "eee");
        ASSERT_STREQ(F, NULL);

        A = mfree(A);
        B = mfree(B);
        C = mfree(C);
        D = mfree(D);
        E = mfree(E);

        ASSERT_EQ(strv_length(dropins), 4U);

        /* Make sure that we follow symlinks */
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/etc/kernel/install2.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/run/kernel/install2.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/usr/lib/kernel/install2.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/usr/local/lib/kernel/install2.conf.d", UID_INVALID, GID_INVALID, 0755));

        /* (Those symlinks are only useful relative to <root>. */
        ASSERT_OK_ZERO_ERRNO(symlinkat("/usr/lib/kernel/install.conf", rfd, "usr/lib/kernel/install2.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/usr/local/lib/kernel/install.conf", rfd, "usr/local/lib/kernel/install2.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/usr/local/lib/kernel/install.conf.d/drop1.conf", rfd, "usr/local/lib/kernel/install2.conf.d/drop1.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/usr/local/lib/kernel/install.conf.d/drop2.conf", rfd, "usr/local/lib/kernel/install2.conf.d/drop2.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/usr/lib/kernel/install.conf.d/drop2.conf", rfd, "usr/lib/kernel/install2.conf.d/drop2.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/run/kernel/install.conf.d/drop3.conf", rfd, "run/kernel/install2.conf.d/drop3.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/etc/kernel/install.conf.d/drop4.conf", rfd, "etc/kernel/install2.conf.d/drop4.conf"));

        r = config_parse_standard_file_with_dropins_full(
                        root,
                        /* root_fd= */ -EBADF,
                        "kernel/install2.conf",
                        /* sections= */ NULL,
                        config_item_table_lookup, items,
                        CONFIG_PARSE_WARN,
                        /* userdata= */ NULL,
                        /* ret_stats_by_path= */ NULL,
                        /* ret_dropin_files= */ NULL);
        ASSERT_OK(r);
        ASSERT_STREQ(A, "aaa");
        ASSERT_STREQ(B, "bbb");
        ASSERT_STREQ(C, "c1");
        ASSERT_STREQ(D, "ddd");
        ASSERT_STREQ(E, "eee");
        ASSERT_STREQ(F, NULL);

        A = mfree(A);
        B = mfree(B);
        C = mfree(C);
        D = mfree(D);
        E = mfree(E);
        dropins = strv_free(dropins);

        /* Make sure that symlinks to /dev/null mask the main config file and a drop-in, even though
         * <root>/dev/null does not exist */
        ASSERT_OK_ZERO_ERRNO(symlinkat("/dev/null", rfd, "etc/kernel/install.conf"));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/dev/null", rfd, "etc/kernel/install.conf.d/drop1.conf"));

        r = config_parse_standard_file_with_dropins_full(
                        root,
                        /* root_fd= */ -EBADF,
                        "kernel/install.conf",
                        /* sections= */ NULL,
                        config_item_table_lookup, items,
                        CONFIG_PARSE_WARN,
                        /* userdata= */ NULL,
                        /* ret_stats_by_path= */ NULL,
                        /* ret_dropin_files= */ &dropins);
        ASSERT_OK(r);
        ASSERT_STREQ(A, NULL);
        ASSERT_STREQ(B, NULL);
        ASSERT_STREQ(C, "c1");
        ASSERT_STREQ(D, "ddd");
        ASSERT_STREQ(E, "eee");
        ASSERT_STREQ(F, NULL);

        ASSERT_EQ(strv_length(dropins), 3U);
}

TEST(config_parse_many_masked_dropin) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        int r;

        /* No root directory here, so that the symlink points to the real /dev/null */
        ASSERT_OK(tfd = mkdtemp_open("/tmp/test-config-parse-XXXXXX", /* flags= */ 0, &t));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/etc/main.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/usr/main.conf.d", UID_INVALID, GID_INVALID, 0755));

        ASSERT_OK_ZERO(write_string_file_at(tfd, "usr/main.conf",
                                            "Main=main", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO_ERRNO(symlinkat("/dev/null", tfd, "etc/main.conf.d/10-masked.conf"));
        ASSERT_OK_ZERO(write_string_file_at(tfd, "usr/main.conf.d/10-masked.conf",   /* this one is masked */
                                            "Masked=masked", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(tfd, "usr/main.conf.d/20-vendor.conf",
                                            "Vendor=vendor", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(tfd, "etc/main.conf.d/30-local.conf",
                                            "Local=local", WRITE_STRING_FILE_CREATE));

        const char *etc = strjoina(t, "/etc"), *usr = strjoina(t, "/usr");
        const char* const *dirs = STRV_MAKE_CONST(etc, usr);

        _cleanup_free_ char *main_setting = NULL, *masked = NULL, *vendor = NULL, *local = NULL;
        _cleanup_hashmap_free_ Hashmap *stats = NULL, *stats_listed = NULL;
        _cleanup_strv_free_ char **files = NULL, **dropins = NULL;

        const ConfigTableItem items[] = {
                { NULL, "Main",   config_parse_string, 0, &main_setting },
                { NULL, "Masked", config_parse_string, 0, &masked       },
                { NULL, "Vendor", config_parse_string, 0, &vendor       },
                { NULL, "Local",  config_parse_string, 0, &local        },
                {}
        };

        /* Take the main config file from a listing, like udev does for .link files */
        ASSERT_OK(conf_files_list_strv(&files, ".conf", /* root= */ NULL, /* flags= */ 0, dirs));
        ASSERT_EQ(strv_length(files), 1U);

        r = config_parse_many_full(
                        (const char* const*) files,
                        dirs,
                        "main.conf.d",
                        /* root= */ NULL,
                        /* root_fd= */ XAT_FDROOT,
                        /* sections= */ NULL,
                        config_item_table_lookup, items,
                        CONFIG_PARSE_WARN,
                        /* userdata= */ NULL,
                        &stats,
                        &dropins);
        ASSERT_OK(r);
        ASSERT_STREQ(main_setting, "main");
        ASSERT_STREQ(masked, NULL);
        ASSERT_STREQ(vendor, "vendor");
        ASSERT_STREQ(local, "local");

        ASSERT_EQ(strv_length(dropins), 2U);
        ASSERT_EQ(hashmap_size(stats), 3U);

        /* udev reloads the .link files if the stats differ from the ones of a new listing */
        r = config_get_stats_by_path(".conf", /* root= */ NULL, /* flags= */ 0, dirs,
                                     /* check_dropins= */ true, &stats_listed);
        ASSERT_OK(r);
        ASSERT_TRUE(stats_by_path_equal(stats, stats_listed));
}

TEST(config_parse_many_masked_main) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        int r;

        ASSERT_OK(tfd = mkdtemp_open("/tmp/test-config-parse-XXXXXX", /* flags= */ 0, &t));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/etc", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/usr/main.conf.d", UID_INVALID, GID_INVALID, 0755));

        ASSERT_OK_ZERO_ERRNO(symlinkat("/dev/null", tfd, "etc/main.conf"));
        ASSERT_OK_ZERO(write_string_file_at(tfd, "usr/main.conf",                    /* this one is masked */
                                            "Main=main", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file_at(tfd, "usr/main.conf.d/50-dropin.conf",   /* still read */
                                            "Dropin=dropin", WRITE_STRING_FILE_CREATE));

        const char *etc = strjoina(t, "/etc"), *usr = strjoina(t, "/usr");
        const char *main_etc = strjoina(etc, "/main.conf"), *main_usr = strjoina(usr, "/main.conf");

        _cleanup_free_ char *main_setting = NULL, *dropin = NULL;

        const ConfigTableItem items[] = {
                { NULL, "Main",   config_parse_string, 0, &main_setting },
                { NULL, "Dropin", config_parse_string, 0, &dropin       },
                {}
        };

        r = config_parse_many_full(
                        STRV_MAKE_CONST(main_etc, main_usr),
                        STRV_MAKE_CONST(etc, usr),
                        "main.conf.d",
                        /* root= */ NULL,
                        /* root_fd= */ XAT_FDROOT,
                        /* sections= */ NULL,
                        config_item_table_lookup, items,
                        CONFIG_PARSE_WARN,
                        /* userdata= */ NULL,
                        /* ret_stats_by_path= */ NULL,
                        /* ret_dropin_files= */ NULL);
        ASSERT_OK(r);
        ASSERT_STREQ(main_setting, NULL);
        ASSERT_STREQ(dropin, "dropin");
}

DEFINE_TEST_MAIN(LOG_INFO);
