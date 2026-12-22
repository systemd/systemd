/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

#include "alloc-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "log.h"
#include "path-util.h"
#include "process-util.h"
#include "string-util.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "user-util.h"

static void test_uid_to_name_one(uid_t uid, const char *name) {
        _cleanup_free_ char *t = NULL;

        log_info("/* %s("UID_FMT", \"%s\") */", __func__, uid, name);

        t = ASSERT_NOT_NULL(uid_to_name(uid));
        if (!synthesize_nobody() && streq(name, NOBODY_USER_NAME))
                return (void) log_info("(skipping detailed tests because nobody is not synthesized)");

        ASSERT_STREQ(t, name);
}

TEST(uid_to_name) {
        test_uid_to_name_one(/* uid= */ 0, "root");
        test_uid_to_name_one(UID_NOBODY, NOBODY_USER_NAME);
        test_uid_to_name_one(0xFFFF, "65535");
        test_uid_to_name_one(0xFFFFFFFF, "4294967295");
}

static void test_gid_to_name_one(gid_t gid, const char *name) {
        _cleanup_free_ char *t = NULL;

        log_info("/* %s("GID_FMT", \"%s\") */", __func__, gid, name);

        t = ASSERT_NOT_NULL(gid_to_name(gid));
        if (!synthesize_nobody() && streq(name, NOBODY_GROUP_NAME))
                return (void) log_info("(skipping detailed tests because nobody is not synthesized)");

        ASSERT_STREQ(t, name);
}

TEST(gid_to_name) {
        test_gid_to_name_one(/* gid= */ 0, "root");
        test_gid_to_name_one(GID_NOBODY, NOBODY_GROUP_NAME);
        test_gid_to_name_one(0xFFFF, "65535");
        test_gid_to_name_one(0xFFFFFFFF, "4294967295");
}

TEST(parse_uid) {
        uid_t uid;

        ASSERT_OK(parse_uid("0", &uid));
        ASSERT_EQ(uid, 0u);

        ASSERT_OK(parse_uid("1", &uid));
        ASSERT_EQ(uid, 1u);

        ASSERT_ERROR(parse_uid("01", &uid), EINVAL);
        ASSERT_EQ(uid, 1u);
        ASSERT_ERROR(parse_uid("001", &uid), EINVAL);

        ASSERT_OK(parse_uid("100", &uid));
        ASSERT_EQ(uid, 100u);

        ASSERT_ERROR(parse_uid("65535", &uid), ENXIO);
        ASSERT_ERROR(parse_uid("0x1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("0o1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("0b1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("+1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("-1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid(" 1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("\v1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("\f1234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("01234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("001234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("0001234", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("-0", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("+0", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("00", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("000", &uid), EINVAL);
        ASSERT_ERROR(parse_uid("asdsdas", &uid), EINVAL);
}

TEST(uid_ptr) {
        ASSERT_NOT_NULL(UID_TO_PTR(0));
        ASSERT_NOT_NULL(UID_TO_PTR(1000));

        ASSERT_EQ(PTR_TO_UID(UID_TO_PTR(0)), 0u);
        ASSERT_EQ(PTR_TO_UID(UID_TO_PTR(1000)), 1000u);
}

TEST(valid_user_group_name_relaxed) {
        ASSERT_FALSE(valid_user_group_name(NULL, VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("1", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("65535", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("-1", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("foo\nbar", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("0123456789012345678901234567890123456789", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("aaa:bbb", VALID_USER_RELAX|VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name(".aaa:bbb", VALID_USER_RELAX|VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name(".", VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("..", VALID_USER_RELAX));

        ASSERT_TRUE(valid_user_group_name("root", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("lennart", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("LENNART", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("_kkk", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("kkk-", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("kk-k", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("eff.eff", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("eff.", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("-kkk", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("rööt", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".eff", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".1", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".65535", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".-1", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".-kkk", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".rööt", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("...", VALID_USER_RELAX));

        ASSERT_TRUE(valid_user_group_name("some5", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("5some", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("INNER5NUMBER", VALID_USER_RELAX));

        ASSERT_TRUE(valid_user_group_name("piff.paff@ad.domain.example", VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("Dāvis", VALID_USER_RELAX));
}

TEST(valid_user_group_name) {
        ASSERT_FALSE(valid_user_group_name(NULL, /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("1", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("65535", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("-1", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("-kkk", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("rööt", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".eff", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("foo\nbar", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("0123456789012345678901234567890123456789", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("aaa:bbb", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name(".", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("..", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("...", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".1", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".65535", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".-1", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".-kkk", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".rööt", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name(".aaa:bbb", VALID_USER_ALLOW_NUMERIC));

        ASSERT_TRUE(valid_user_group_name("root", /* flags= */ 0));
        ASSERT_TRUE(valid_user_group_name("lennart", /* flags= */ 0));
        ASSERT_TRUE(valid_user_group_name("LENNART", /* flags= */ 0));
        ASSERT_TRUE(valid_user_group_name("_kkk", /* flags= */ 0));
        ASSERT_TRUE(valid_user_group_name("kkk-", /* flags= */ 0));
        ASSERT_TRUE(valid_user_group_name("kk-k", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("eff.eff", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("eff.", /* flags= */ 0));

        ASSERT_TRUE(valid_user_group_name("some5", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("5some", /* flags= */ 0));
        ASSERT_TRUE(valid_user_group_name("INNER5NUMBER", /* flags= */ 0));

        ASSERT_FALSE(valid_user_group_name("piff.paff@ad.domain.example", /* flags= */ 0));
        ASSERT_FALSE(valid_user_group_name("Dāvis", /* flags= */ 0));
}

TEST(valid_user_group_name_or_numeric_relaxed) {
        ASSERT_FALSE(valid_user_group_name(NULL, VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("0", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("1", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("65534", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("65535", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("65536", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("-1", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("foo\nbar", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("0123456789012345678901234567890123456789", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("aaa:bbb", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name(".", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_FALSE(valid_user_group_name("..", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));

        ASSERT_TRUE(valid_user_group_name("root", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("lennart", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("LENNART", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("_kkk", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("kkk-", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("kk-k", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("-kkk", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("rööt", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name(".eff", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("eff.eff", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("eff.", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("...", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));

        ASSERT_TRUE(valid_user_group_name("some5", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("5some", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("INNER5NUMBER", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));

        ASSERT_TRUE(valid_user_group_name("piff.paff@ad.domain.example", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
        ASSERT_TRUE(valid_user_group_name("Dāvis", VALID_USER_ALLOW_NUMERIC|VALID_USER_RELAX));
}

TEST(valid_user_group_name_or_numeric) {
        ASSERT_FALSE(valid_user_group_name(NULL, VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("0", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("1", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("65534", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("65535", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("65536", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("-1", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("-kkk", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("rööt", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name(".", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("..", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("...", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name(".eff", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("eff.eff", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("eff.", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("foo\nbar", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("0123456789012345678901234567890123456789", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("aaa:bbb", VALID_USER_ALLOW_NUMERIC));

        ASSERT_TRUE(valid_user_group_name("root", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("lennart", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("LENNART", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("_kkk", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("kkk-", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("kk-k", VALID_USER_ALLOW_NUMERIC));

        ASSERT_TRUE(valid_user_group_name("some5", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("5some", VALID_USER_ALLOW_NUMERIC));
        ASSERT_TRUE(valid_user_group_name("INNER5NUMBER", VALID_USER_ALLOW_NUMERIC));

        ASSERT_FALSE(valid_user_group_name("piff.paff@ad.domain.example", VALID_USER_ALLOW_NUMERIC));
        ASSERT_FALSE(valid_user_group_name("Dāvis", VALID_USER_ALLOW_NUMERIC));
}

TEST(valid_gecos) {
        ASSERT_FALSE(valid_gecos(NULL));
        ASSERT_TRUE(valid_gecos(""));
        ASSERT_TRUE(valid_gecos("test"));
        ASSERT_TRUE(valid_gecos("Ümläüt"));
        ASSERT_FALSE(valid_gecos("In\nvalid"));
        ASSERT_FALSE(valid_gecos("In:valid"));
}

TEST(valid_home) {
        ASSERT_FALSE(valid_home(NULL));
        ASSERT_FALSE(valid_home(""));
        ASSERT_FALSE(valid_home("."));
        ASSERT_FALSE(valid_home("/home/.."));
        ASSERT_FALSE(valid_home("/home/../"));
        ASSERT_FALSE(valid_home("/home\n/foo"));
        ASSERT_FALSE(valid_home("./piep"));
        ASSERT_FALSE(valid_home("piep"));
        ASSERT_FALSE(valid_home("/home/user:lennart"));

        ASSERT_TRUE(valid_home("/"));
        ASSERT_TRUE(valid_home("/home"));
        ASSERT_TRUE(valid_home("/home/foo"));
        ASSERT_TRUE(valid_home("/home/foo/"));
}

TEST(valid_shell) {
        ASSERT_FALSE(valid_shell(NULL));
        ASSERT_FALSE(valid_shell(""));
        ASSERT_FALSE(valid_shell("."));
        ASSERT_FALSE(valid_shell("/shell/.."));
        ASSERT_FALSE(valid_shell("/shell/../"));
        ASSERT_FALSE(valid_shell("/shell\n/foo"));
        ASSERT_FALSE(valid_shell("./piep"));
        ASSERT_FALSE(valid_shell("piep"));
        ASSERT_FALSE(valid_shell("/shell/user:lennart"));
        ASSERT_FALSE(valid_shell("/"));
        ASSERT_FALSE(valid_shell("/bin/sh/"));
        ASSERT_TRUE(valid_shell("/shell"));
        ASSERT_TRUE(valid_shell("/shell/foo"));
        ASSERT_TRUE(valid_shell("/bin/sh"));
}

static void test_get_user_creds_one(const char *id, const char *name, uid_t uid, gid_t gid, const char *home, const char *shell) {
        _cleanup_free_ char *rname = NULL, *rhome = NULL, *rshell = NULL;
        uid_t ruid = UID_INVALID;
        gid_t rgid = GID_INVALID;
        int r;

        log_info("/* %s(\"%s\", \"%s\", "UID_FMT", "GID_FMT", \"%s\", \"%s\") */",
                 __func__, id, name, uid, gid, home, shell);

        r = get_user_creds(id, /* flags= */ 0, &rname, &ruid, &rgid, &rhome, &rshell);
        log_info_errno(r, "got \"%s\", "UID_FMT", "GID_FMT", \"%s\", \"%s\": %m",
                       strnull(rname), ruid, rgid, strnull(rhome), strnull(rshell));
        if (!synthesize_nobody() && streq(name, NOBODY_USER_NAME))
                return (void) log_info("(skipping detailed tests because nobody is not synthesized)");

        ASSERT_OK(r);
        ASSERT_STREQ(rname, name);
        ASSERT_EQ(ruid, uid);
        ASSERT_EQ(rgid, gid);
        ASSERT_TRUE(path_equal(rhome, home));
}

TEST(get_user_creds) {
        test_get_user_creds_one("root", "root", /* uid= */ 0, /* gid= */ 0, "/root", DEFAULT_USER_SHELL);
        test_get_user_creds_one("0", "root", /* uid= */ 0, /* gid= */ 0, "/root", DEFAULT_USER_SHELL);
        test_get_user_creds_one(NOBODY_USER_NAME, NOBODY_USER_NAME, UID_NOBODY, GID_NOBODY, "/", NOLOGIN);
        test_get_user_creds_one("65534", NOBODY_USER_NAME, UID_NOBODY, GID_NOBODY, "/", NOLOGIN);
}

static void test_get_group_creds_one(const char *id, const char *expected_name, gid_t expected_gid) {
        gid_t rgid = GID_INVALID;
        _cleanup_free_ char *rnam = NULL;
        int r;

        log_info("/* %s(\"%s\", \"%s\", "GID_FMT") */", __func__, id, expected_name, expected_gid);

        r = get_group_creds(id, /* flags= */ 0, &rnam, &rgid);
        log_info_errno(r, "→ \"%s\", "GID_FMT": %m", strnull(rnam), rgid);
        if (!synthesize_nobody() && streq(expected_name, NOBODY_GROUP_NAME))
                return (void) log_info("(skipping detailed tests because nobody is not synthesized)");

        ASSERT_OK(r);
        ASSERT_STREQ(rnam, expected_name);
        ASSERT_EQ(rgid, expected_gid);
}

TEST(get_group_creds) {
        test_get_group_creds_one("root", "root", /* expected_gid= */ 0);
        test_get_group_creds_one("0", "root", /* expected_gid= */ 0);
        test_get_group_creds_one(NOBODY_GROUP_NAME, NOBODY_GROUP_NAME, GID_NOBODY);
        test_get_group_creds_one("65534", NOBODY_GROUP_NAME, GID_NOBODY);
}

TEST(in_gid) {
        ASSERT_OK(in_gid(getgid()));
        ASSERT_OK(in_gid(getegid()));
        ASSERT_FAIL(in_gid(GID_INVALID));
        ASSERT_OK_ZERO(in_gid(TTY_GID)); /* The TTY gid is for owning ttys, it would be really really weird if we were in it. */
}

TEST(gid_lists_ops) {
        static const gid_t l1[] = { 5, 10, 15, 20, 25};
        static const gid_t l2[] = { 1, 2, 3, 15, 20, 25};
        static const gid_t l3[] = { 5, 10, 15, 20, 25, 26, 27};
        static const gid_t l4[] = { 25, 26, 20, 15, 5, 27, 10};

        static const gid_t result1[] = {1, 2, 3, 5, 10, 15, 20, 25, 26, 27};
        static const gid_t result2[] = {5, 10, 15, 20, 25, 26, 27};

        _cleanup_free_ gid_t *gids = NULL;
        _cleanup_free_ gid_t *res1 = NULL;
        _cleanup_free_ gid_t *res2 = NULL;
        _cleanup_free_ gid_t *res3 = NULL;
        _cleanup_free_ gid_t *res4 = NULL;
        int nresult;

        nresult = ASSERT_OK(merge_gid_lists(l2, ELEMENTSOF(l2), l3, ELEMENTSOF(l3), &res1));
        ASSERT_MEMEQ_NN(res1, nresult, result1, ELEMENTSOF(result1));

        nresult = ASSERT_OK(merge_gid_lists(/* list1= */ NULL, /* size1= */ 0, l2, ELEMENTSOF(l2), &res2));
        ASSERT_MEMEQ_NN(res2, nresult, l2, ELEMENTSOF(l2));

        nresult = ASSERT_OK(merge_gid_lists(l1, ELEMENTSOF(l1), l1, ELEMENTSOF(l1), &res3));
        ASSERT_MEMEQ_NN(l1, ELEMENTSOF(l1), res3, nresult);

        nresult = ASSERT_OK(merge_gid_lists(l1, ELEMENTSOF(l1), l4, ELEMENTSOF(l4), &res4));
        ASSERT_MEMEQ_NN(result2, ELEMENTSOF(result2), res4, nresult);

        nresult = ASSERT_OK(getgroups_alloc(&gids));
        if (nresult > 0)
                ASSERT_TRUE(gids);
}

TEST(parse_uid_range) {
        uid_t a = 4711, b = 4711;

        ASSERT_ERROR(parse_uid_range("", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range(" ", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("x", &a, &b), EINVAL);
        ASSERT_EQ(a, 4711u);
        ASSERT_EQ(b, 4711u);

        ASSERT_OK(parse_uid_range("0", &a, &b));
        ASSERT_EQ(a, 0u);
        ASSERT_EQ(b, 0u);

        ASSERT_OK(parse_uid_range("1", &a, &b));
        ASSERT_EQ(a, 1u);
        ASSERT_EQ(b, 1u);

        ASSERT_OK(parse_uid_range("2-2", &a, &b));
        ASSERT_EQ(a, 2u);
        ASSERT_EQ(b, 2u);

        ASSERT_OK(parse_uid_range("3-3", &a, &b));
        ASSERT_EQ(a, 3u);
        ASSERT_EQ(b, 3u);

        ASSERT_OK(parse_uid_range("4-5", &a, &b));
        ASSERT_EQ(a, 4u);
        ASSERT_EQ(b, 5u);

        ASSERT_ERROR(parse_uid_range("7-6", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("-1", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("01", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("001", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("+1", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("1--1", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range(" 1", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range(" 1-2", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("1 -2", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("1- 2", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("1-2 ", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("01-2", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("1-02", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("001-2", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range("1-002", &a, &b), EINVAL);
        ASSERT_ERROR(parse_uid_range(" 01", &a, &b), EINVAL);
}

static void test_mangle_gecos_one(const char *input, const char *expected) {
        _cleanup_free_ char *p = NULL;

        p = ASSERT_NOT_NULL(mangle_gecos(input));
        ASSERT_STREQ(p, expected);
        ASSERT_TRUE(valid_gecos(p));
}

TEST(mangle_gecos) {
        test_mangle_gecos_one("", "");
        test_mangle_gecos_one("root", "root");
        test_mangle_gecos_one("wuff\nwuff", "wuff wuff");
        test_mangle_gecos_one("wuff:wuff", "wuff wuff");
        test_mangle_gecos_one("wuff\r\n:wuff", "wuff   wuff");
        test_mangle_gecos_one("\n--wüff-wäff-wöff::", " --wüff-wäff-wöff  ");
        test_mangle_gecos_one("\xc3\x28", " (");
        test_mangle_gecos_one("\xe2\x28\xa1", " ( ");
}

TEST(lookup_pwent_in_files) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-user-util-passwd-XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;

        ASSERT_OK(fmkostemp_safe(fn, "w", &f));
        ASSERT_OK(write_string_stream(
                                f,
                                "testuser1:x:1234:5678:Test User 1:/home/test1:/bin/sh\n"
                                "testuser2:x:5678:9999:Test User 2:/home/test2:/bin/bash\n",
                                /* flags= */ 0));
        ASSERT_OK(fflush_and_check(f));

        char **files = STRV_MAKE(fn);

        /* Lookup by name */
        _cleanup_free_ struct passwd *pw = NULL;
        ASSERT_OK(lookup_pwent_in_files(files, "testuser1", UID_INVALID, &pw));
        ASSERT_STREQ(pw->pw_name, "testuser1");
        ASSERT_EQ(pw->pw_uid, 1234u);
        ASSERT_EQ(pw->pw_gid, 5678u);
        ASSERT_STREQ(pw->pw_gecos, "Test User 1");
        ASSERT_STREQ(pw->pw_dir, "/home/test1");
        ASSERT_STREQ(pw->pw_shell, "/bin/sh");
        pw = mfree(pw);

        ASSERT_OK(lookup_pwent_in_files(STRV_MAKE(fn, fn, fn, fn), "testuser2", UID_INVALID, &pw));
        ASSERT_STREQ(pw->pw_name, "testuser2");
        ASSERT_EQ(pw->pw_uid, 5678u);
        ASSERT_STREQ(pw->pw_shell, "/bin/bash");
        pw = mfree(pw);

        /* Caller doesn't care about contents */
        ASSERT_OK(lookup_pwent_in_files(files, "testuser1", UID_INVALID, /* ret= */ NULL));

        /* Missing entry */
        ASSERT_ERROR(lookup_pwent_in_files(files, "nosuchuser", UID_INVALID, /* ret= */ NULL), ESRCH);
        ASSERT_ERROR(lookup_pwent_in_files(files, "nosuchuser", UID_INVALID, &pw), ESRCH);
        ASSERT_NULL(pw);

        /* Lookup by uid */
        ASSERT_OK(lookup_pwent_in_files(files, /* name= */ NULL, 1234, &pw));
        ASSERT_STREQ(pw->pw_name, "testuser1");
        pw = mfree(pw);

        ASSERT_OK(lookup_pwent_in_files(files, /* name= */ NULL, 5678, &pw));
        ASSERT_STREQ(pw->pw_name, "testuser2");
        pw = mfree(pw);

        /* Missing uid */
        ASSERT_ERROR(lookup_pwent_in_files(files, /* name= */ NULL, 424242, &pw), ESRCH);
        ASSERT_ERROR(lookup_pwent_in_files(files, /* name= */ NULL, 424242, /* ret= */ NULL), ESRCH);

        /* Non-existent file in the list is skipped */
        ASSERT_OK(lookup_pwent_in_files(
                                STRV_MAKE("/nonexistent-dir/passwd", fn),
                                "testuser1",
                                UID_INVALID,
                                &pw));
        ASSERT_STREQ(pw->pw_name, "testuser1");
        pw = mfree(pw);

        /* All files missing → -ESRCH */
        ASSERT_ERROR(lookup_pwent_in_files(
                                     STRV_MAKE("/nonexistent-dir/passwd"),
                                     "testuser1",
                                     UID_INVALID,
                                     &pw), ESRCH);

        /* First match wins: same name in two files, but the first file's entry should be picked */
        _cleanup_(unlink_tempfilep) char fn2[] = "/tmp/test-user-util-passwd2-XXXXXX";
        _cleanup_fclose_ FILE *f2 = NULL;

        ASSERT_OK(fmkostemp_safe(fn2, "w", &f2));
        ASSERT_OK(write_string_stream(
                                f2,
                                "testuser1:x:111:222:First:/h/first:/bin/zsh\n",
                                /* flags= */ 0));
        ASSERT_OK(fflush_and_check(f2));

        ASSERT_OK(lookup_pwent_in_files(
                                  STRV_MAKE(fn2, fn),
                                  "testuser1",
                                  UID_INVALID,
                                  &pw));
        ASSERT_EQ(pw->pw_uid, 111u);
        ASSERT_STREQ(pw->pw_gecos, "First");
}

TEST(lookup_grent_in_files) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-user-util-group-XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;

        ASSERT_OK(fmkostemp_safe(fn, "w", &f));
        ASSERT_OK(write_string_stream(
                                f,
                                "testgroup1:x:100:testuser1,testuser2\n"
                                "testgroup2:x:200:\n",
                                /* flags= */ 0));
        ASSERT_OK(fflush_and_check(f));

        char **files = STRV_MAKE(fn);

        /* Lookup by name */
        _cleanup_free_ struct group *gr = NULL;
        ASSERT_OK(lookup_grent_in_files(files, "testgroup1", GID_INVALID, &gr));
        ASSERT_STREQ(gr->gr_name, "testgroup1");
        ASSERT_EQ(gr->gr_gid, 100u);
        ASSERT_STREQ(gr->gr_mem[0], "testuser1");
        ASSERT_STREQ(gr->gr_mem[1], "testuser2");
        ASSERT_NULL(gr->gr_mem[2]);
        gr = mfree(gr);

        ASSERT_OK(lookup_grent_in_files(files, "testgroup2", GID_INVALID, &gr));
        ASSERT_STREQ(gr->gr_name, "testgroup2");
        ASSERT_EQ(gr->gr_gid, 200u);
        ASSERT_NULL(gr->gr_mem[0]);
        gr = mfree(gr);

        /* Caller doesn't care about contents */
        ASSERT_OK(lookup_grent_in_files(files, "testgroup1", GID_INVALID, /* ret= */ NULL));

        /* Missing entry */
        ASSERT_ERROR(lookup_grent_in_files(files, "nosuchgroup", GID_INVALID, &gr), ESRCH);
        ASSERT_NULL(gr);

        /* Lookup by gid */
        ASSERT_OK(lookup_grent_in_files(files, /* name= */ NULL, 100, &gr));
        ASSERT_STREQ(gr->gr_name, "testgroup1");
        gr = mfree(gr);

        ASSERT_OK(lookup_grent_in_files(files, /* name= */ NULL, 200, &gr));
        ASSERT_STREQ(gr->gr_name, "testgroup2");
        gr = mfree(gr);

        /* Missing gid */
        ASSERT_ERROR(lookup_grent_in_files(files, /* name= */ NULL, 424242, &gr), ESRCH);

        /* Non-existent file is skipped */
        ASSERT_OK(lookup_grent_in_files(
                                STRV_MAKE("/nonexistent-dir/group", fn),
                                "testgroup1",
                                GID_INVALID,
                                &gr));
        ASSERT_STREQ(gr->gr_name, "testgroup1");
}

TEST(lookup_groups_in_files) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-user-util-group-XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;

        ASSERT_OK(fmkostemp_safe(fn, "w", &f));
        ASSERT_OK(write_string_stream(
                                f,
                                "testgroup1:x:100:testuser1,testuser2\n"
                                "testgroup2:x:200:testuser1\n"
                                "testgroup3:x:300:\n"
                                "testgroup4:x:400:root,somebody,testuser1\n",
                                /* flags= */ 0));
        ASSERT_OK(fflush_and_check(f));

        char **files = STRV_MAKE(fn);

        /* Lookup by name */
        _cleanup_free_ gid_t *arr = NULL;

        ASSERT_EQ(lookup_groups_in_files(files, "testuser1", 100, &arr), 3);
        gid_t exp1[] = { 100, 200, 400 };
        ASSERT_MEMEQ(arr, exp1, sizeof(exp1));
        arr = mfree(arr);

        ASSERT_EQ(lookup_groups_in_files(files, "testuser1", /* gid= */ 0, &arr), 4);
        gid_t exp2[] = { 0, 100, 200, 400 };
        ASSERT_MEMEQ(arr, exp2, sizeof(exp2));
        arr = mfree(arr);

        ASSERT_EQ(lookup_groups_in_files(files, "testuser3", 300, &arr), 1);
        gid_t exp3[] = { 300 };
        ASSERT_MEMEQ(arr, exp3, sizeof(exp3));
}

TEST(fully_set_uid_gid) {
        int r;

        if (getuid() != 0)
                return (void) log_tests_skipped("not running as root");
        if (userns_has_single_user())
                return (void) log_tests_skipped("running in single-user user namespace");

        r = ASSERT_OK(pidref_safe_fork(
                        "(setuid)",
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT,
                        /* ret= */ NULL));
        if (r == 0) {
                DeathSig d;

                ASSERT_OK(fully_set_uid_gid(1, 1, /* supplementary_gids= */ NULL, /* n_supplementary_gids= */ 0));
                ASSERT_EQ(getuid(), 1U);
                ASSERT_EQ(getgid(), 1U);

                /* The parent death signal is kept */
                ASSERT_OK(deathsig_save(&d));
                ASSERT_EQ(d.signal, SIGKILL);

                _exit(EXIT_SUCCESS);
        }
}

DEFINE_TEST_MAIN(LOG_INFO);
