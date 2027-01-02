/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>

#include "bpf-socket-bind.h"
#include "cgroup.h"
#include "device.h"
#include "fd-util.h"
#include "fdset.h"
#include "fs-util.h"
#include "manager.h"
#include "rm-rf.h"
#include "serialize.h"
#include "service.h"
#include "stdio-util.h"
#include "strv.h"
#include "tests.h"
#include "unit-serialize.h"

static char *runtime_dir = NULL;

STATIC_DESTRUCTOR_REGISTER(runtime_dir, rm_rf_physical_and_freep);

#define EXEC_START_ABSOLUTE \
        "ExecStart 0 /bin/sh \"sh\" \"-e\" \"-x\" \"-c\" \"systemctl --state=failed --no-legend --no-pager >/failed ; systemctl daemon-reload ; echo OK >/testok\""
#define EXEC_START_RELATIVE \
        "ExecStart 0 sh \"sh\" \"-e\" \"-x\" \"-c\" \"systemctl --state=failed --no-legend --no-pager >/failed ; systemctl daemon-reload ; echo OK >/testok\""

static void test_deserialize_exec_command_one(Manager *m, const char *key, const char *line, int expected) {
        _cleanup_(unit_freep) Unit *u = NULL;
        int r;

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "test.service", &u));

        r = service_deserialize_exec_command(u, key, line);
        log_debug("[%s] → %d (expected: %d)", line, r, expected);
        ASSERT_EQ(r, expected);

        /* Note that the command doesn't match any command in the empty list of commands in 's', so it is
         * always rejected with "Current command vanished from the unit file", and we don't leak anything. */
}

TEST(deserialize_exec_command) {
        _cleanup_(manager_freep) Manager *m = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);

        test_deserialize_exec_command_one(m, "main-command", EXEC_START_ABSOLUTE, /* expected= */ 0);
        test_deserialize_exec_command_one(m, "main-command", EXEC_START_RELATIVE, /* expected= */ 0);
        test_deserialize_exec_command_one(m, "control-command", EXEC_START_ABSOLUTE, /* expected= */ 0);
        test_deserialize_exec_command_one(m, "control-command", EXEC_START_RELATIVE, /* expected= */ 0);

        test_deserialize_exec_command_one(m, "control-command", "ExecStart 0 /bin/sh \"sh\"", /* expected= */ 0);
        test_deserialize_exec_command_one(m, "control-command", "ExecStart 0 /no/command ", -EINVAL);
        test_deserialize_exec_command_one(m, "control-command", "ExecStart 0 /bad/quote \"", -EINVAL);
        test_deserialize_exec_command_one(m, "control-command", "ExecStart s /bad/id x y z", -EINVAL);
        test_deserialize_exec_command_one(m, "control-command", "ExecStart 11", -EINVAL);
        test_deserialize_exec_command_one(m, "control-command", "ExecWhat 11 /a/b c d e", -EINVAL);
}

TEST(deserialize_n_consecutive_restarts) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        _cleanup_fdset_free_ FDSet *fds = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "test.service", &u));
        ASSERT_NOT_NULL(fds = fdset_new());

        /* Older versions only serialize n-restarts, and use it for the restart delay. */
        ASSERT_OK(UNIT_VTABLE(u)->deserialize_item(u, "n-restarts", "5", fds));
        ASSERT_EQ(SERVICE(u)->n_restarts, 5U);
        ASSERT_EQ(SERVICE(u)->n_consecutive_restarts, 5U);

        ASSERT_OK(UNIT_VTABLE(u)->deserialize_item(u, "n-consecutive-restarts", "2", fds));
        ASSERT_EQ(SERVICE(u)->n_restarts, 5U);
        ASSERT_EQ(SERVICE(u)->n_consecutive_restarts, 2U);
}

TEST(device_path) {
        static const char path[] = "/dev/test\r\nname\\x20 ";
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        _cleanup_fdset_free_ FDSet *fds = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");
        ASSERT_OK(r);

        ASSERT_OK(unit_new_for_name(m, sizeof(Device), "dev-test.device", &u));
        ASSERT_NOT_NULL(fds = fdset_new());
        ASSERT_OK(open_serialization_file("device-path", &f));

        ASSERT_NOT_NULL(DEVICE(u)->path = strdup(path));
        ASSERT_OK(device_vtable.serialize(u, f, fds));
        rewind(f);
        DEVICE(u)->path = mfree(DEVICE(u)->path);
        ASSERT_OK(unit_deserialize_state(u, f, fds));
        ASSERT_STREQ(DEVICE(u)->path, path);

        DEVICE(u)->path = mfree(DEVICE(u)->path);
        ASSERT_OK(device_vtable.deserialize_item(u, "path-escaped", "/dev/bad\\x00", fds));
        ASSERT_NULL(DEVICE(u)->path);

        ASSERT_OK(device_vtable.deserialize_item(u, "path", "/dev/literal\\x20", fds));
        ASSERT_STREQ(DEVICE(u)->path, "/dev/literal\\x20");

        ASSERT_OK(device_vtable.deserialize_item(u, "path-escaped", "/dev/other", fds));
        ASSERT_STREQ(DEVICE(u)->path, "/dev/literal\\x20");

        ASSERT_OK(device_vtable.deserialize_item(u, "path", "/dev/other", fds));
        ASSERT_STREQ(DEVICE(u)->path, "/dev/literal\\x20");
}

TEST(deserialize_socket_bind_bpf_link) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        _cleanup_fdset_free_ FDSet *fds = NULL;
        CGroupRuntime *crt;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "test.service", &u));
        ASSERT_NOT_NULL(crt = unit_setup_cgroup_runtime(u));
        ASSERT_NOT_NULL(fds = fdset_new());

        FOREACH_STRING(key, BPF_SOCKET_BIND_IPV4_LINK_KEY, BPF_SOCKET_BIND_IPV6_LINK_KEY) {
                char val[DECIMAL_STR_MAX(int) + 1];
                int fd;

                fd = ASSERT_OK(xopenat(AT_FDCWD, "/dev/null", O_RDONLY));
                ASSERT_OK(fdset_put(fds, fd));
                xsprintf(val, "%i", fd);

                ASSERT_OK_POSITIVE(cgroup_runtime_deserialize_one(u, key, val, fds));
                ASSERT_FALSE(fdset_contains(fds, fd));

#if BPF_FRAMEWORK
                ASSERT_NOT_NULL(crt->initial_socket_bind_link_fds);
                ASSERT_TRUE(fdset_contains(crt->initial_socket_bind_link_fds, fd));
#else
                ASSERT_NULL(crt->initial_socket_bind_link_fds);
                ASSERT_ERROR_ERRNO(fcntl(fd, F_GETFD), EBADF);
#endif
        }
}

static int intro(void) {
        if (enter_cgroup_subroot(/* ret_cgroup= */ NULL) == -ENOMEDIUM)
                return log_tests_skipped("cgroupfs not available");

        ASSERT_NOT_NULL(runtime_dir = setup_fake_runtime_dir());
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
