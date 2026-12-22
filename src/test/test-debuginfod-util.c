/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <limits.h>
#include <stdlib.h>

#include "alloc-util.h"
#include "debuginfod-util.h"
#include "string-util.h"
#include "tests.h"
#include "web-util.h"

#define BUILD_ID "0123456789abcdef0123456789abcdef01234567"

static void test_one(const char *build_id, const char *code_file, const char *code_line, const char *expected) {
        _cleanup_free_ char *url = NULL;

        ASSERT_OK_EQ(debuginfod_make_source_url(build_id, code_file, code_line, &url), !!expected);
        ASSERT_STREQ(url, expected);
}

TEST(location) {
        ASSERT_OK_ERRNO(setenv("DEBUGINFOD_URLS", "https://example.com/", /* overwrite= */ true));

        test_one(BUILD_ID, "src/foo.c", "47", "https://example.com/buildid/" BUILD_ID "/source/src/foo.c#line=47");
        test_one(BUILD_ID, "/src/foo.c", "47", "https://example.com/buildid/" BUILD_ID "/source/src/foo.c#line=47");
        test_one(BUILD_ID, ".//src/./foo.c", "47", "https://example.com/buildid/" BUILD_ID "/source/src/foo.c#line=47");
        test_one(BUILD_ID, "/src/a b#\xc3\xbc?.c", "1", "https://example.com/buildid/" BUILD_ID "/source/src/a%20b%23%c3%bc%3f.c#line=1");

        test_one(/* build_id= */ NULL, "src/foo.c", "47", /* expected= */ NULL);
        test_one("", "src/foo.c", "47", /* expected= */ NULL);
        test_one("../../foo?", "src/foo.c", "47", /* expected= */ NULL);

        test_one(BUILD_ID, /* code_file= */ NULL, "47", /* expected= */ NULL);
        test_one(BUILD_ID, "", "47", /* expected= */ NULL);
        test_one(BUILD_ID, "/", "47", /* expected= */ NULL);
        test_one(BUILD_ID, ".", "47", /* expected= */ NULL);
        test_one(BUILD_ID, "../foo.c", "47", /* expected= */ NULL);
        test_one(BUILD_ID, "/../foo.c", "47", /* expected= */ NULL);
        test_one(BUILD_ID, "src/../foo.c", "47", /* expected= */ NULL);

        _cleanup_free_ char *too_long = ASSERT_NOT_NULL(strrep("a/", PATH_MAX));
        test_one(BUILD_ID, too_long, "47", /* expected= */ NULL);

        test_one(BUILD_ID, "src/foo.c", /* code_line= */ NULL, /* expected= */ NULL);
        test_one(BUILD_ID, "src/foo.c", "", /* expected= */ NULL);
        test_one(BUILD_ID, "src/foo.c", "1x", /* expected= */ NULL);
        test_one(BUILD_ID, "src/foo.c", "-1", /* expected= */ NULL);
}

static void test_server_one(const char *urls, const char *expected_base) {
        _cleanup_free_ char *expected = NULL;

        ASSERT_OK_ERRNO(setenv("DEBUGINFOD_URLS", urls, /* overwrite= */ true));

        if (expected_base)
                expected = ASSERT_NOT_NULL(strjoin(expected_base, "/buildid/" BUILD_ID "/source/foo.c#line=1"));

        test_one(BUILD_ID, "foo.c", "1", expected);
}

TEST(server) {
        test_server_one("https://example.com", "https://example.com");
        test_server_one("https://example.com/", "https://example.com");
        test_server_one("http://example.com:8002/sub/dir", "http://example.com:8002/sub/dir");

        /* The first word that is a URL is used, everything else is skipped */
        test_server_one("ima:enforcing  https://one.example.com\thttps://two.example.com/ ima:ignore", "https://one.example.com");

        test_server_one("", /* expected_base= */ NULL);
        test_server_one("  ", /* expected_base= */ NULL);
        test_server_one("ima:enforcing", /* expected_base= */ NULL);
        test_server_one("file:///srv/debuginfod", /* expected_base= */ NULL);

        /* If the variable is unset the default picked at build time applies, which may be empty */
        ASSERT_OK_ERRNO(unsetenv("DEBUGINFOD_URLS"));

        _cleanup_free_ char *url = NULL;
        int r = ASSERT_OK(debuginfod_make_source_url(BUILD_ID, "foo.c", "1", &url));
        if (http_url_is_valid(DEFAULT_DEBUGINFOD_URL)) {
                ASSERT_OK_POSITIVE(r);
                ASSERT_NOT_NULL(startswith(url, DEFAULT_DEBUGINFOD_URL));
        }
}

DEFINE_TEST_MAIN(LOG_DEBUG);
