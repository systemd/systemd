/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "alloc-util.h"
#include "cgroup-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "mountpoint-util.h"
#include "path-util.h"
#include "pidfd-util.h"
#include "pidref.h"
#include "process-util.h"
#include "special.h"
#include "stat-util.h"
#include "string-util.h"
#include "tests.h"

static void check_p_d_u(const char *path, int code, const char *result) {
        _cleanup_free_ char *unit = NULL;
        int r;

        r = cg_path_decode_unit(path, &unit);
        printf("%s: %s → %s %d expected %s %d\n", __func__, path, unit, r, strnull(result), code);
        ASSERT_EQ(r, code);
        ASSERT_STREQ(unit, result);
}

TEST(path_decode_unit) {
        check_p_d_u("getty@tty2.service", /* code= */ 0, "getty@tty2.service");
        check_p_d_u("getty@tty2.service/", /* code= */ 0, "getty@tty2.service");
        check_p_d_u("getty@tty2.service/xxx", /* code= */ 0, "getty@tty2.service");
        check_p_d_u("getty@.service/", -ENXIO, /* result= */ NULL);
        check_p_d_u("getty@.service", -ENXIO, /* result= */ NULL);
        check_p_d_u("getty.service", /* code= */ 0, "getty.service");
        check_p_d_u("getty", -ENXIO, /* result= */ NULL);
        check_p_d_u("getty/waldo", -ENXIO, /* result= */ NULL);
        check_p_d_u("_cpu.service", /* code= */ 0, "cpu.service");
}

static void check_p_g_u(const char *path, int code, const char *result) {
        _cleanup_free_ char *unit = NULL;
        int r;

        r = cg_path_get_unit(path, &unit);
        printf("%s: %s → %s %d expected %s %d\n", __func__, path, unit, r, strnull(result), code);
        ASSERT_EQ(r, code);
        ASSERT_STREQ(unit, result);
}

TEST(path_get_unit) {
        check_p_g_u("/system.slice/foobar.service/sdfdsaf", /* code= */ 0, "foobar.service");
        check_p_g_u("/system.slice/getty@tty5.service", /* code= */ 0, "getty@tty5.service");
        check_p_g_u("/system.slice/getty@tty5.service/aaa/bbb", /* code= */ 0, "getty@tty5.service");
        check_p_g_u("/system.slice/getty@tty5.service/", /* code= */ 0, "getty@tty5.service");
        check_p_g_u("/system.slice/getty@tty6.service/tty5", /* code= */ 0, "getty@tty6.service");
        check_p_g_u("sadfdsafsda", -ENXIO, /* result= */ NULL);
        check_p_g_u("/system.slice/getty####@tty6.service/xxx", -ENXIO, /* result= */ NULL);
        check_p_g_u("/system.slice/system-waldo.slice/foobar.service/sdfdsaf", /* code= */ 0, "foobar.service");
        check_p_g_u("/system.slice/system-waldo.slice/_cpu.service/sdfdsaf", /* code= */ 0, "cpu.service");
        check_p_g_u("/user.slice/user-1000.slice/user@1000.service/server.service", /* code= */ 0, "user@1000.service");
        check_p_g_u("/user.slice/user-1000.slice/user@.service/server.service", -ENXIO, /* result= */ NULL);
}

static void check_p_g_u_f(const char *path, int expected_code, const char *expected_unit, const char *expected_subgroup) {
        _cleanup_free_ char *unit = NULL, *subgroup = NULL;
        int r;

        r = cg_path_get_unit_full(path, &unit, &subgroup);
        printf("%s: %s → %s %s %d expected %s %s %d\n", __func__, path, unit, subgroup, r, strnull(expected_unit), strnull(expected_subgroup), expected_code);
        ASSERT_EQ(r, expected_code);
        ASSERT_STREQ(unit, expected_unit);
        ASSERT_STREQ(subgroup, expected_subgroup);
}

TEST(path_get_unit_full) {
        check_p_g_u_f("/system.slice/foobar.service/sdfdsaf", /* expected_code= */ 0, "foobar.service", "sdfdsaf");
        check_p_g_u_f("/system.slice/foobar.service//sdfdsaf", /* expected_code= */ 0, "foobar.service", "sdfdsaf");
        check_p_g_u_f("/system.slice/foobar.service/sdfdsaf/", /* expected_code= */ 0, "foobar.service", "sdfdsaf");
        check_p_g_u_f("/system.slice/foobar.service//sdfdsaf/", /* expected_code= */ 0, "foobar.service", "sdfdsaf");
        check_p_g_u_f("/system.slice/foobar.service//sdfdsaf//", /* expected_code= */ 0, "foobar.service", "sdfdsaf");
        check_p_g_u_f("/system.slice/foobar.service/sdfdsaf/urks", /* expected_code= */ 0, "foobar.service", "sdfdsaf/urks");
        check_p_g_u_f("/system.slice/foobar.service//sdfdsaf//urks", /* expected_code= */ 0, "foobar.service", "sdfdsaf/urks");
        check_p_g_u_f("/system.slice/foobar.service/sdfdsaf/urks/", /* expected_code= */ 0, "foobar.service", "sdfdsaf/urks");
        check_p_g_u_f("/system.slice/foobar.service//sdfdsaf//urks//", /* expected_code= */ 0, "foobar.service", "sdfdsaf/urks");
        check_p_g_u_f("/system.slice/foobar.service", /* expected_code= */ 0, "foobar.service", /* expected_subgroup= */ NULL);
        check_p_g_u_f("/system.slice/foobar.service/", /* expected_code= */ 0, "foobar.service", /* expected_subgroup= */ NULL);
        check_p_g_u_f("/system.slice/foobar.service//", /* expected_code= */ 0, "foobar.service", /* expected_subgroup= */ NULL);
        check_p_g_u_f("/system.slice/", -ENXIO, /* expected_unit= */ NULL, /* expected_subgroup= */ NULL);
        check_p_g_u_f("/system.slice/piff", -ENXIO, /* expected_unit= */ NULL, /* expected_subgroup= */ NULL);
        check_p_g_u_f("/system.service/piff", /* expected_code= */ 0, "system.service", "piff");
        check_p_g_u_f("//system.service//piff", /* expected_code= */ 0, "system.service", "piff");
}

static void check_p_g_u_p(const char *path, int code, const char *result) {
        _cleanup_free_ char *unit_path = NULL;
        int r;

        r = cg_path_get_unit_path(path, &unit_path);
        printf("%s: %s → %s %d expected %s %d\n", __func__, path, unit_path, r, strnull(result), code);
        ASSERT_EQ(r, code);
        ASSERT_STREQ(unit_path, result);
}

TEST(path_get_unit_path) {
        check_p_g_u_p("/system.slice/foobar.service/sdfdsaf", /* code= */ 0, "/system.slice/foobar.service");
        check_p_g_u_p("/system.slice/getty@tty5.service", /* code= */ 0, "/system.slice/getty@tty5.service");
        check_p_g_u_p("/system.slice/getty@tty5.service/aaa/bbb", /* code= */ 0, "/system.slice/getty@tty5.service");
        check_p_g_u_p("/system.slice/getty@tty5.service/", /* code= */ 0, "/system.slice/getty@tty5.service");
        check_p_g_u_p("/system.slice/getty@tty6.service/tty5", /* code= */ 0, "/system.slice/getty@tty6.service");
        check_p_g_u_p("sadfdsafsda", -ENXIO, /* result= */ NULL);
        check_p_g_u_p("/system.slice/getty####@tty6.service/xxx", -ENXIO, /* result= */ NULL);
        check_p_g_u_p("/system.slice/system-waldo.slice/foobar.service/sdfdsaf", /* code= */ 0, "/system.slice/system-waldo.slice/foobar.service");
        check_p_g_u_p("/system.slice/system-waldo.slice/_cpu.service/sdfdsaf", /* code= */ 0, "/system.slice/system-waldo.slice/_cpu.service");
        check_p_g_u_p("/system.slice/system-waldo.slice/_cpu.service", /* code= */ 0, "/system.slice/system-waldo.slice/_cpu.service");
        check_p_g_u_p("/user.slice/user-1000.slice/user@1000.service/server.service", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service");
        check_p_g_u_p("/user.slice/user-1000.slice/user@.service/server.service", -ENXIO, /* result= */ NULL);
        check_p_g_u_p("/user.slice/_user-1000.slice/user@1000.service/foobar.slice/foobar@pie.service", /* code= */ 0, "/user.slice/_user-1000.slice/user@1000.service");
        check_p_g_u_p("/_session-2.scope/_foobar@pie.service/pa/po", /* code= */ 0, "/_session-2.scope");
}

static void check_p_g_u_u(const char *path, int code, const char *result) {
        _cleanup_free_ char *unit = NULL;
        int r;

        r = cg_path_get_user_unit(path, &unit);
        printf("%s: %s → %s %d expected %s %d\n", __func__, path, unit, r, strnull(result), code);
        ASSERT_EQ(r, code);
        ASSERT_STREQ(unit, result);
}

TEST(path_get_user_unit) {
        check_p_g_u_u("/user.slice/user-1000.slice/session-2.scope/foobar.service", /* code= */ 0, "foobar.service");
        check_p_g_u_u("/user.slice/user-1000.slice/session-2.scope/waldo.slice/foobar.service", /* code= */ 0, "foobar.service");
        check_p_g_u_u("/user.slice/user-1002.slice/session-2.scope/foobar.service/waldo", /* code= */ 0, "foobar.service");
        check_p_g_u_u("/user.slice/user-1000.slice/session-2.scope/foobar.service/waldo/uuuux", /* code= */ 0, "foobar.service");
        check_p_g_u_u("/user.slice/user-1000.slice/session-2.scope/waldo/waldo/uuuux", -ENXIO, /* result= */ NULL);
        check_p_g_u_u("/user.slice/user-1000.slice/session-2.scope/foobar@pie.service/pa/po", /* code= */ 0, "foobar@pie.service");
        check_p_g_u_u("/session-2.scope/foobar@pie.service/pa/po", /* code= */ 0, "foobar@pie.service");
        check_p_g_u_u("/xyz.slice/xyz-waldo.slice/session-77.scope/foobar@pie.service/pa/po", /* code= */ 0, "foobar@pie.service");
        check_p_g_u_u("/meh.service", -ENXIO, /* result= */ NULL);
        check_p_g_u_u("/session-3.scope/_cpu.service", /* code= */ 0, "cpu.service");
        check_p_g_u_u("/user.slice/user-1000.slice/user@1000.service/server.service", /* code= */ 0, "server.service");
        check_p_g_u_u("/user.slice/user-1000.slice/user@1000.service/foobar.slice/foobar@pie.service", /* code= */ 0, "foobar@pie.service");
        check_p_g_u_u("/user.slice/user-1000.slice/user@.service/server.service", -ENXIO, /* result= */ NULL);
        check_p_g_u_u("/capsule.slice/capsule@test.service/app.slice/run-p9-i1.service", /* code= */ 0, "run-p9-i1.service");
        check_p_g_u_u("/capsule.slice/capsule@usr-joe.service/foo.slice/foo-bar.slice/run-p9-i1.service", /* code= */ 0, "run-p9-i1.service");
        check_p_g_u_u("/capsule.slice/capsule@#.service/foo.slice/foo-bar.slice/run-p9-i1.service", -ENXIO, /* result= */ NULL);
}

static void check_p_g_u_u_p(const char *path, int code, const char *result) {
        _cleanup_free_ char *unit_path = NULL;
        int r;

        r = cg_path_get_user_unit_path(path, &unit_path);
        printf("%s: %s → %s %d expected %s %d\n", __func__, path, unit_path, r, strnull(result), code);
        ASSERT_EQ(r, code);
        ASSERT_STREQ(unit_path, result);
}

TEST(path_get_user_unit_path) {
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foobar.service", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/foobar.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foobar.service/", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/foobar.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foobar.service/asdf", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/foobar.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foobar@baz.service", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/foobar@baz.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foobar@baz.service/asdf", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/foobar@baz.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/_cpu.service", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/_cpu.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/_cpu.service/asdf", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/_cpu.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/example.slice/foobar.service", /* code= */ 0, "/user.slice/user-1000.slice/user@1000.service/app.slice/example.slice/foobar.service");
        check_p_g_u_u_p("/capsule.slice/capsule@test.service/app.slice/foobar.service", /* code= */ 0, "/capsule.slice/capsule@test.service/app.slice/foobar.service");
        check_p_g_u_u_p("/user.slice/user-1000.slice/session-2.scope/foobar.service", /* code= */ 0, "/user.slice/user-1000.slice/session-2.scope/foobar.service");
        check_p_g_u_u_p("sadfdsafsda", -ENXIO, /* result= */ NULL);
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foo###bar.service", -ENXIO, /* result= */ NULL);
        check_p_g_u_u_p("/user.slice/user-1000.slice/user@1000.service/app.slice/foobar@.service", -ENXIO, /* result= */ NULL);
        check_p_g_u_u_p("/system.slice/foobar.service", -ENXIO, /* result= */ NULL);
}

static void check_p_g_s(const char *path, int code, const char *result) {
        _cleanup_free_ char *s = NULL;

        ASSERT_EQ(cg_path_get_session(path, &s), code);
        ASSERT_STREQ(s, result);
}

TEST(path_get_session) {
        check_p_g_s("/user.slice/user-1000.slice/session-2.scope/foobar.service", /* code= */ 0, "2");
        check_p_g_s("/session-3.scope", /* code= */ 0, "3");
        check_p_g_s("/session-.scope", -ENXIO, /* result= */ NULL);
        check_p_g_s("", -ENXIO, /* result= */ NULL);
}

static void check_p_g_o_u(const char *path, int code, uid_t result) {
        uid_t uid = 0;

        ASSERT_EQ(cg_path_get_owner_uid(path, &uid), code);
        ASSERT_EQ(uid, result);
}

TEST(path_get_owner_uid) {
        check_p_g_o_u("/user.slice/user-1000.slice/session-2.scope/foobar.service", /* code= */ 0, 1000);
        check_p_g_o_u("/user.slice/user-1006.slice", /* code= */ 0, 1006);
        check_p_g_o_u("", -ENXIO, /* result= */ 0);
}

static void check_p_g_slice(const char *path, int code, const char *result) {
        _cleanup_free_ char *s = NULL;

        ASSERT_EQ(cg_path_get_slice(path, &s), code);
        ASSERT_STREQ(s, result);
}

TEST(path_get_slice) {
        check_p_g_slice("/user.slice", /* code= */ 0, "user.slice");
        check_p_g_slice("/foobar", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_slice("/user.slice/user-waldo.slice", /* code= */ 0, "user-waldo.slice");
        check_p_g_slice("", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_slice("foobar", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_slice("foobar.slice", /* code= */ 0, "foobar.slice");
        check_p_g_slice("foo.slice/foo-bar.slice/waldo.service", /* code= */ 0, "foo-bar.slice");
        check_p_g_slice("/capsule.slice/capsule@test.service/app.slice/run-p9-i1.service", /* code= */ 0, "capsule.slice");
}

static void check_p_g_u_slice(const char *path, int code, const char *result) {
        _cleanup_free_ char *s = NULL;

        ASSERT_EQ(cg_path_get_user_slice(path, &s), code);
        ASSERT_STREQ(s, result);
}

TEST(path_get_user_slice) {
        check_p_g_u_slice("/user.slice", -ENXIO, /* result= */ NULL);
        check_p_g_u_slice("/foobar", -ENXIO, /* result= */ NULL);
        check_p_g_u_slice("/user.slice/user-waldo.slice", -ENXIO, /* result= */ NULL);
        check_p_g_u_slice("", -ENXIO, /* result= */ NULL);
        check_p_g_u_slice("foobar", -ENXIO, /* result= */ NULL);
        check_p_g_u_slice("foobar.slice", -ENXIO, /* result= */ NULL);
        check_p_g_u_slice("foo.slice/foo-bar.slice/waldo.service", -ENXIO, /* result= */ NULL);

        check_p_g_u_slice("foo.slice/foo-bar.slice/user@1000.service", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_u_slice("foo.slice/foo-bar.slice/user@1000.service/", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_u_slice("foo.slice/foo-bar.slice/user@1000.service///", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_u_slice("foo.slice/foo-bar.slice/user@1000.service/waldo.service", /* code= */ 0, SPECIAL_ROOT_SLICE);
        check_p_g_u_slice("foo.slice/foo-bar.slice/user@1000.service/piep.slice/foo.service", /* code= */ 0, "piep.slice");
        check_p_g_u_slice("/foo.slice//foo-bar.slice/user@1000.service/piep.slice//piep-pap.slice//foo.service", /* code= */ 0, "piep-pap.slice");

        check_p_g_u_slice("/capsule.slice/capsule@test.service/app.slice/run-p9-i1.service", /* code= */ 0, "app.slice");
        check_p_g_u_slice("/capsule.slice/capsule@usr-joe.service/app.slice/run-p9-i1.service", /* code= */ 0, "app.slice");
        check_p_g_u_slice("/capsule.slice/capsule@usr-joe.service/foo.slice/foo-bar.slice/run-p9-i1.service", /* code= */ 0, "foo-bar.slice");
}

TEST(get_paths, .sd_booted = true) {
        _cleanup_free_ char *a = NULL;

        ASSERT_OK(cg_get_root_path(&a));
        log_info("Root = %s", a);
}

static inline bool hidden_cgroup(const char *p) {
        assert(p);

        /* Consider top-level cgroup hidden from us */
        return p[0] == '/' && p[strspn(p, "/")] == '.';
}

TEST(proc, .sd_booted = true) {
        _cleanup_closedir_ DIR *d = NULL;
        int r;

        ASSERT_OK(proc_dir_open(&d));

        for (;;) {
                _cleanup_free_ char *path = NULL, *path_shifted = NULL, *session = NULL, *unit = NULL, *user_unit = NULL, *machine = NULL, *slice = NULL;
                _cleanup_(pidref_done) PidRef pid = PIDREF_NULL;
                uid_t uid = UID_INVALID;

                r = proc_dir_read_pidref(d, &pid);
                if (r == -EINVAL) /* Can happen if we pick a non-thread-group leader */
                        continue;
                ASSERT_OK(r);
                if (r == 0)
                        break;

                if (pidref_is_kernel_thread(&pid) != 0)
                        continue;

                r = cg_pidref_get_path(&pid, &path);
                if (r == -ESRCH)
                        continue;
                ASSERT_OK(r);

                /* Test may run in a container with supervising/monitor processes that don't belong to our
                 * cgroup tree (slices/leaves) */
                if (hidden_cgroup(path))
                        continue;

                int r1 = cg_pid_get_path_shifted(pid.pid, /* cached_root= */ NULL, &path_shifted);
                int r2 = cg_pidref_get_unit(&pid, &unit);
                int r3 = cg_pid_get_slice(pid.pid, &slice);

                /* Not all processes belong to a specific user or a machine */
                int r4 = cg_pidref_get_owner_uid(&pid, &uid);
                int r5 = cg_pidref_get_session(&pid, &session);
                int r6 = cg_pid_get_user_unit(pid.pid, &user_unit);
                int r7 = cg_pid_get_machine_name(pid.pid, &machine);

                log_debug(PID_FMT": %s, %s, "UID_FMT", %s, %s, %s, %s, %s",
                          pid.pid,
                          path,
                          strna(path_shifted),
                          uid,
                          strna(session),
                          strna(unit),
                          strna(user_unit),
                          strna(machine),
                          strna(slice));

                ASSERT_OK_OR(r1, -ESRCH);
                ASSERT_OK_OR(r2, -ESRCH, -ENXIO);
                ASSERT_OK_OR(r3, -ESRCH, -ENXIO);
                ASSERT_OK_OR(r4, -ESRCH, -ENXIO);
                ASSERT_OK_OR(r5, -ESRCH, -ENXIO);
                ASSERT_OK_OR(r6, -ESRCH, -ENXIO);
                ASSERT_OK_OR(r7, -ESRCH, -ENXIO, -ENOENT);
        }
}

static void test_escape_one(const char *s, const char *expected) {
        _cleanup_free_ char *b = NULL;

        ASSERT_NOT_NULL(s);
        ASSERT_NOT_NULL(expected);

        ASSERT_OK(cg_escape(s, &b));
        ASSERT_STREQ(b, expected);

        ASSERT_STREQ(cg_unescape(b), s);

        ASSERT_TRUE(filename_is_valid(b));
        ASSERT_TRUE(!cg_needs_escape(s) || b[0] == '_');
}

TEST(escape) {
        test_escape_one("foobar", "foobar");
        test_escape_one(".foobar", "_.foobar");
        test_escape_one("foobar.service", "foobar.service");
        test_escape_one("cgroup.service", "_cgroup.service");
        test_escape_one("tasks", "_tasks");
        test_escape_one("cpu.service", "_cpu.service");
        test_escape_one("cpuacct.service", "_cpuacct.service");
        test_escape_one("blkio.slice", "_blkio.slice");
        test_escape_one("devices.slice", "_devices.slice");
        test_escape_one("devices", "devices");
        test_escape_one("_foobar", "__foobar");
        test_escape_one("", "_");
        test_escape_one("_", "__");
        test_escape_one(".", "_.");
}

TEST(cg_split_spec) {
        char *c, *p;

        ASSERT_OK(cg_split_spec("foobar:/", &c, &p));
        ASSERT_STREQ(c, "foobar");
        ASSERT_STREQ(p, "/");
        c = mfree(c);
        p = mfree(p);

        ASSERT_OK(cg_split_spec("foobar:", &c, &p));
        ASSERT_STREQ(c, "foobar");
        ASSERT_NULL(p);
        c = mfree(c);

        ASSERT_OK(cg_split_spec("foobar", &c, &p));
        ASSERT_STREQ(c, "foobar");
        ASSERT_NULL(p);
        c = mfree(c);

        ASSERT_OK(cg_split_spec(":///", &c, &p));
        ASSERT_STREQ(c, "");
        ASSERT_STREQ(p, "/");
        c = mfree(c);
        p = mfree(p);

        ASSERT_OK(cg_split_spec(":", &c, &p));
        ASSERT_STREQ(c, "");
        ASSERT_NULL(p);
        c = mfree(c);

        ASSERT_OK(cg_split_spec("", &c, &p));
        ASSERT_NULL(c);
        ASSERT_NULL(p);

        ASSERT_OK(cg_split_spec("fo/obar:/", &c, &p));
        ASSERT_STREQ(c, "fo/obar");
        ASSERT_STREQ(p, "/");
        c = mfree(c);
        p = mfree(p);

        ASSERT_ERROR(cg_split_spec("foobar:asdfd", &c, &p), EINVAL);

        ASSERT_OK(cg_split_spec("/", &c, &p));
        ASSERT_NULL(c);
        ASSERT_STREQ(p, "/");
        p = mfree(p);
}

static void test_slice_to_path_one(const char *unit, const char *path, int error) {
        _cleanup_free_ char *ret = NULL;
        int r;

        log_info("unit: %s", unit);

        r = cg_slice_to_path(unit, &ret);
        log_info("actual: %s / %d", strnull(ret), r);
        log_info("expect: %s / %d", strnull(path), error);
        ASSERT_EQ(r, error);
        ASSERT_STREQ(ret, path);
}

TEST(slice_to_path) {
        test_slice_to_path_one("foobar.slice", "foobar.slice", /* error= */ 0);
        test_slice_to_path_one("foobar-waldo.slice", "foobar.slice/foobar-waldo.slice", /* error= */ 0);
        test_slice_to_path_one("foobar-waldo.service", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one(SPECIAL_ROOT_SLICE, "", /* error= */ 0);
        test_slice_to_path_one("--.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("-", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("-foo-.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("-foo.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foo-.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foo--bar.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foo.slice/foo--bar.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("a-b.slice", "a.slice/a-b.slice", /* error= */ 0);
        test_slice_to_path_one("a-b-c-d-e.slice", "a.slice/a-b.slice/a-b-c.slice/a-b-c-d.slice/a-b-c-d-e.slice", /* error= */ 0);

        test_slice_to_path_one("foobar@.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foobar@waldo.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foobar@waldo.service", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("-foo@-.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("-foo@.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foo@-.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foo@@bar.slice", /* path= */ NULL, -EINVAL);
        test_slice_to_path_one("foo.slice/foo@@bar.slice", /* path= */ NULL, -EINVAL);
}

static void test_shift_path_one(const char *raw, const char *root, const char *shifted) {
        const char *s = NULL;

        ASSERT_OK(cg_shift_path(raw, root, &s));
        ASSERT_STREQ(s, shifted);
}

TEST(shift_path) {
        test_shift_path_one("/foobar/waldo", "/", "/foobar/waldo");
        test_shift_path_one("/foobar/waldo", "", "/foobar/waldo");
        test_shift_path_one("/foobar/waldo", "/foobar", "/waldo");
        test_shift_path_one("/foobar/waldo", "/hogehoge", "/foobar/waldo");
}

TEST(mask_supported, .sd_booted = true) {
        CGroupMask m;

        ASSERT_OK(cg_mask_supported(&m));

        for (CGroupController c = 0; c < _CGROUP_CONTROLLER_MAX; c++)
                printf("'%s' is supported: %s\n",
                       cgroup_controller_to_string(c),
                       yes_no(m & CGROUP_CONTROLLER_TO_MASK(c)));
}

TEST(cg_get_keyed_attribute) {
        _cleanup_free_ char *val = NULL;
        char *vals3[3] = {}, *vals3a[3] = {};
        int r;

        if (cg_is_available() <= 0)
                return (void) log_tests_skipped("cgroupfs v2 is not mounted");

        r = cg_get_keyed_attribute("/init.scope", "no_such_file", STRV_MAKE("no_such_attr"), &val);
        if (ERRNO_IS_PRIVILEGE(r))
                return (void) log_tests_skipped_errno(r, "/sys/fs/cgroup not accessible");

        ASSERT_ERROR(r, ENOENT);
        ASSERT_NULL(val);

        if (access("/sys/fs/cgroup/init.scope/cpu.stat", R_OK) < 0)
                return (void) log_tests_skipped_errno(errno, "/init.scope/cpu.stat not accessible");

        ASSERT_ERROR(cg_get_keyed_attribute("/init.scope", "cpu.stat", STRV_MAKE("no_such_attr"), &val), ENXIO);
        ASSERT_NULL(val);

        ASSERT_EQ(cg_get_keyed_attribute("/init.scope", "cpu.stat", STRV_MAKE("usage_usec"), &val), 1);
        val = mfree(val);

        ASSERT_ERROR(cg_get_keyed_attribute("/init.scope", "cpu.stat", STRV_MAKE("usage_usec", "no_such_attr"), vals3), ENXIO);

        ASSERT_EQ(cg_get_keyed_attribute("/init.scope", "cpu.stat",
                                          STRV_MAKE("usage_usec", "user_usec", "system_usec"), vals3), 3);
        for (size_t i = 0; i < 3; i++)
                free(vals3[i]);

        ASSERT_EQ(cg_get_keyed_attribute("/init.scope", "cpu.stat",
                                         STRV_MAKE("system_usec", "user_usec", "usage_usec"), vals3a), 3);
        for (size_t i = 0; i < 3; i++)
                free(vals3a[i]);
}

TEST(cg_get_keyed_attribute_graceful) {
        _cleanup_free_ char *val = NULL;
        char *vals3[3] = {}, *vals3a[3] = {};
        int r;

        if (cg_is_available() <= 0)
                return (void) log_tests_skipped("cgroupfs v2 is not mounted");

        r = cg_get_keyed_attribute_full("/init.scope", "no_such_file", STRV_MAKE("no_such_attr"), &val, /* graceful= */ true);
        if (ERRNO_IS_PRIVILEGE(r))
                return (void) log_tests_skipped_errno(r, "/sys/fs/cgroup not accessible");

        ASSERT_ERROR(r, ENOENT);
        ASSERT_NULL(val);

        if (access("/sys/fs/cgroup/init.scope/cpu.stat", R_OK) < 0)
                return (void) log_tests_skipped_errno(errno, "/init.scope/cpu.stat not accessible");

        ASSERT_OK_ZERO(cg_get_keyed_attribute_full("/init.scope", "cpu.stat", STRV_MAKE("no_such_attr"), &val, /* graceful= */ true));
        ASSERT_NULL(val);

        ASSERT_EQ(cg_get_keyed_attribute_full("/init.scope", "cpu.stat", STRV_MAKE("usage_usec"), &val, /* graceful= */ true), 1);
        ASSERT_NOT_NULL(val);
        val = mfree(val);

        /* 2 real keys, 1 fake. */
        ASSERT_EQ(cg_get_keyed_attribute_full("/init.scope", "cpu.stat",
                                        STRV_MAKE("usage_usec", "no_such_attr", "system_usec"), vals3, /* graceful= */ true), 2);
        ASSERT_NOT_NULL(vals3[0]);
        ASSERT_NULL(vals3[1]);
        ASSERT_NOT_NULL(vals3[2]);

        free_many_charp(vals3, ELEMENTSOF(vals3));

        /* 3 real keys. */
        ASSERT_EQ(cg_get_keyed_attribute_full("/init.scope", "cpu.stat",
                                              STRV_MAKE("usage_usec", "user_usec", "system_usec"), vals3a, /* graceful= */ true), 3);
        ASSERT_NOT_NULL(vals3a[0]);
        ASSERT_NOT_NULL(vals3a[1]);
        ASSERT_NOT_NULL(vals3a[2]);

        free_many_charp(vals3a, ELEMENTSOF(vals3a));
}

TEST(bfq_weight_conversion) {
        ASSERT_EQ(BFQ_WEIGHT(1), 1U);
        ASSERT_EQ(BFQ_WEIGHT(50), 50U);
        ASSERT_EQ(BFQ_WEIGHT(100), 100U);
        ASSERT_EQ(BFQ_WEIGHT(500), 136U);
        ASSERT_EQ(BFQ_WEIGHT(5000), 545U);
        ASSERT_EQ(BFQ_WEIGHT(10000), 1000U);
}

TEST(cgroupid) {
        _cleanup_free_ char *p = NULL, *p2 = NULL;
        _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
        uint64_t id, id2;

        if (cg_is_available() <= 0)
                return (void) log_tests_skipped("cgroupfs v2 is not mounted");

        fd = cg_path_open("/");
        ASSERT_OK(fd);

        ASSERT_OK(fd_get_path(fd, &p));
        ASSERT_TRUE(path_equal(p, "/sys/fs/cgroup"));

        ASSERT_OK(fd_to_handle_u64(fd, &id));

        fd2 = cg_cgroupid_open(fd, id);

        /* The kernel converts a bunch of errors to ESTALE in the open_by_handle_at() codepath so we treat
         * it as missing privs but it could be absolutely anything really. */
        if (ERRNO_IS_NEG_PRIVILEGE(fd2) || fd2 == -ESTALE)
                log_notice("Skipping open-by-cgroup-id test because lacking privs.");
        else if (ERRNO_IS_NEG_NOT_SUPPORTED(fd2))
                log_notice("Skipping open-by-cgroup-id test because syscall is missing or blocked.");
        else {
                ASSERT_OK(fd2);

                ASSERT_OK(fd_get_path(fd2, &p2));
                ASSERT_TRUE(path_equal(p2, "/sys/fs/cgroup"));

                ASSERT_OK(fd_to_handle_u64(fd2, &id2));

                ASSERT_EQ(id, id2);

                ASSERT_OK_EQ(inode_same_at(fd, /* filea= */ NULL, fd2, /* fileb= */ NULL, AT_EMPTY_PATH), true);
        }
}

TEST(pidref_get_cgroupid) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL, child = PIDREF_NULL;
        uint64_t expected, id = UINT64_MAX;
        int r;

        ASSERT_ERROR(cg_pidref_get_cgroupid(&PIDREF_NULL, &id), ESRCH);
        ASSERT_ERROR(cg_pidref_get_cgroupid(&(PidRef) { .pid = 1, .fd = -EREMOTE }, &id), EREMOTE);
        ASSERT_ERROR(cg_pidref_get_cgroupid(&PIDREF_MAKE_FROM_PID(getpid_cached()), &id), ENOMEDIUM);
        ASSERT_EQ(id, UINT64_MAX);

        ASSERT_OK(pidref_set_self(&self));
        if (self.fd < 0)
                return (void) log_tests_skipped("pidfds are not supported");
        r = pidfd_get_cgroupid(self.fd, &expected);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(r)) {
                ASSERT_ERROR(cg_pidref_get_cgroupid(&self, &id), EOPNOTSUPP);
                ASSERT_EQ(id, UINT64_MAX);
                return;
        }
        ASSERT_OK(r);
        ASSERT_OK(cg_pidref_get_cgroupid(&self, &id));
        ASSERT_EQ(id, expected);

        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-cgroupid)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &child));
        ASSERT_OK(pidref_kill(&child, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate(&child, /* ret_si= */ NULL));
        if (child.fd >= 0)
                ASSERT_ERROR(cg_pidref_get_cgroupid(&child, &id), ESRCH);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
