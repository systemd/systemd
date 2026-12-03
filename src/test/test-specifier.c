/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include "sd-id128.h"

#include "alloc-util.h"
#include "format-util.h"
#include "log.h"
#include "process-util.h"
#include "runtime-scope.h"
#include "specifier.h"
#include "stdio-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

static void test_specifier_escape_one(const char *a, const char *b) {
        _cleanup_free_ char *x = NULL;

        x = specifier_escape(a);
        ASSERT_STREQ(x, b);
}

TEST(specifier_escape) {
        test_specifier_escape_one(NULL, NULL);
        test_specifier_escape_one("", "");
        test_specifier_escape_one("%", "%%");
        test_specifier_escape_one("foo bar", "foo bar");
        test_specifier_escape_one("foo%bar", "foo%%bar");
        test_specifier_escape_one("%%%%%", "%%%%%%%%%%");
}

static void test_specifier_escape_strv_one(char **a, char **b) {
        _cleanup_strv_free_ char **x = NULL;

        ASSERT_OK(specifier_escape_strv(a, &x));
        ASSERT_STRV_EQ(x, b);
}

TEST(specifier_escape_strv) {
        test_specifier_escape_strv_one(NULL, NULL);
        test_specifier_escape_strv_one(STRV_MAKE(NULL), STRV_MAKE(NULL));
        test_specifier_escape_strv_one(STRV_MAKE(""), STRV_MAKE(""));
        test_specifier_escape_strv_one(STRV_MAKE("foo"), STRV_MAKE("foo"));
        test_specifier_escape_strv_one(STRV_MAKE("%"), STRV_MAKE("%%"));
        test_specifier_escape_strv_one(STRV_MAKE("foo", "%", "foo%", "%foo", "foo%foo", "quux", "%%%"),
                                       STRV_MAKE("foo", "%%", "foo%%", "%%foo", "foo%%foo", "quux", "%%%%%%"));
}

/* Any specifier functions which don't need an argument. */
static const Specifier specifier_table[] = {
        COMMON_SYSTEM_SPECIFIERS,

        COMMON_CREDS_SPECIFIERS(RUNTIME_SCOPE_USER),
        { 'h', specifier_user_home,       NULL },

        COMMON_TMP_SPECIFIERS,
        {}
};

TEST(specifier_printf) {
        static const Specifier table[] = {
                { 'X', specifier_string,         (char*) "AAAA" },
                { 'Y', specifier_string,         (char*) "BBBB" },
                { 'e', specifier_string,         NULL           },
                COMMON_SYSTEM_SPECIFIERS,
                {}
        };

        _cleanup_free_ char *w = NULL;

        ASSERT_OK(specifier_printf("xxx a=%X b=%Y e=%e yyy", SIZE_MAX, table, /* root= */ NULL, /* userdata= */ NULL, &w));
        ASSERT_NOT_NULL(w);

        puts(w);
        ASSERT_STREQ(w, "xxx a=AAAA b=BBBB e= yyy");

        free(w);
        ASSERT_OK(specifier_printf("boot=%b, host=%H, pretty=%q, version=%v, arch=%a, empty=%e", SIZE_MAX, table, /* root= */ NULL, /* userdata= */ NULL, &w));
        ASSERT_NOT_NULL(w);
        puts(w);

        w = mfree(w);
        specifier_printf("os=%o, os-version=%w, build=%B, variant=%W, empty=%e%e%e", SIZE_MAX, table, /* root= */ NULL, /* userdata= */ NULL, &w);
        if (w)
                puts(w);
}

TEST(specifier_real_path) {
        static const Specifier table[] = {
                { 'p', specifier_string,         "/dev/fd" },
                { 'y', specifier_real_path,      "/dev/fd" },
                { 'Y', specifier_real_directory, "/dev/fd" },
                { 'w', specifier_real_path,      "/dev/tty" },
                { 'W', specifier_real_directory, "/dev/tty" },
                {}
        };

        _cleanup_free_ char *w = NULL, *expected = NULL;
        int r;

        r = specifier_printf("p=%p y=%y Y=%Y w=%w W=%W", SIZE_MAX, table, /* root= */ NULL, /* userdata= */ NULL, &w);
        if (r < 0) {
                ASSERT_ERROR(r, ENOENT);
                return (void) log_tests_skipped_errno(r, "/dev/fd and/or /dev/tty do not exist");
        }

        ASSERT_OK(asprintf(&expected,
                           "p=/dev/fd y=/proc/"PID_FMT"/fd Y=/proc/"PID_FMT" w=/dev/tty W=/dev",
                           getpid_cached(), getpid_cached()));
        ASSERT_STREQ(w, expected);
}

TEST(specifier_real_path_missing_file) {
        static const Specifier table[] = {
                { 'p', specifier_string,         "/dev/-no-such-file--" },
                { 'y', specifier_real_path,      "/dev/-no-such-file--" },
                { 'Y', specifier_real_directory, "/dev/-no-such-file--" },
                {}
        };

        _cleanup_free_ char *w = NULL;

        ASSERT_ERROR(specifier_printf("p=%p y=%y", SIZE_MAX, table,
                                      /* root= */ NULL, /* userdata= */ NULL, &w), ENOENT);

        ASSERT_ERROR(specifier_printf("p=%p Y=%Y", SIZE_MAX, table,
                                      /* root= */ NULL, /* userdata= */ NULL, &w), ENOENT);
}

TEST(specifiers) {
        int r;

        for (const Specifier *s = specifier_table; s->specifier; s++) {
                char spec[3];
                _cleanup_free_ char *resolved = NULL;

                xsprintf(spec, "%%%c", s->specifier);

                r = specifier_printf(spec, SIZE_MAX, specifier_table, /* root= */ NULL, /* userdata= */ NULL, &resolved);
                if (s->specifier == 'A' && r == -EUNATCH) /* os-release might be missing in build chroots */
                        continue;
                if (s->specifier == 'm' && IN_SET(r, -EUNATCH, -ENOMEDIUM, -ENOPKG)) /* machine-id might be missing in build chroots */
                        continue;
                ASSERT_OK(r);

                log_info("%%%c → %s", s->specifier, resolved);
        }
}

/* Bunch of specifiers that are not part of the common lists */
TEST(specifiers_assorted) {
        const sd_id128_t id = SD_ID128_ALLF;
        const uint64_t llu = UINT64_MAX;
        const Specifier table[] = {
                /* Used in src/repart/repart.c */
                { 'a', specifier_uuid,      &id },
                { 'b', specifier_uint64,    &llu },
                {}
        };

        for (const Specifier *s = table; s->specifier; s++) {
                char spec[3];
                _cleanup_free_ char *resolved = NULL;

                xsprintf(spec, "%%%c", s->specifier);

                ASSERT_OK(specifier_printf(spec, SIZE_MAX, table, /* root= */ NULL, /* userdata= */ NULL, &resolved));

                log_info("%%%c → %s", s->specifier, resolved);
        }
}

TEST(specifiers_missing_data_ok) {
        _cleanup_free_ char *resolved = NULL;

        _cleanup_(unlink_tempfilep) char empty[] = "/tmp/test-specifier.XXXXXX";
        ASSERT_OK(write_tmpfile(empty, ""));

        ASSERT_OK_ZERO_ERRNO(setenv("SYSTEMD_OS_RELEASE", empty, 1));
        ASSERT_OK(specifier_printf("%A-%B-%M-%o-%w-%W", SIZE_MAX, specifier_table, /* root= */ NULL, /* userdata= */ NULL, &resolved));
        ASSERT_STREQ(resolved, "-----");

        ASSERT_OK_ZERO_ERRNO(setenv("SYSTEMD_OS_RELEASE", "/nosuchfileordirectory", 1));
        ASSERT_ERROR(specifier_printf("%A-%B-%M-%o-%w-%W", SIZE_MAX, specifier_table, /* root= */ NULL, /* userdata= */ NULL, &resolved), EUNATCH);
        ASSERT_STREQ(resolved, "-----");

        ASSERT_OK_ZERO_ERRNO(unsetenv("SYSTEMD_OS_RELEASE"));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
