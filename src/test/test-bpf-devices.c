/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/resource.h>

#include "alloc-util.h"
#include "bpf-devices.h"
#include "bpf-program.h"
#include "cgroup-setup.h"
#include "cgroup.h"
#include "errno-list.h"
#include "fd-util.h"
#include "fs-util.h"
#include "path-util.h"
#include "strv.h"
#include "tests.h"

static char *cgroup = NULL;

STATIC_DESTRUCTOR_REGISTER(cgroup, freep);

static void test_policy_closed(const char *cgroup_path, int *link_fd) {
        _cleanup_(bpf_devices_allow_list_done) BPFDeviceAllowList l = {};
        unsigned wrong = 0;
        int r;

        log_info("/* %s */", __func__);

        r = bpf_devices_allow_list_static(&l);
        ASSERT_OK(r);

        r = bpf_devices_install(&l, cgroup_path, link_fd);
        ASSERT_OK(r);

        FOREACH_STRING(s, "/dev/null",
                          "/dev/zero",
                          "/dev/full",
                          "/dev/random",
                          "/dev/urandom",
                          "/dev/tty",
                          "/dev/ptmx") {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd == -EPERM;
                /* We ignore errors other than EPERM, e.g. ENOENT or ENXIO */

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 == -EPERM;
        }
        ASSERT_EQ(wrong, 0U);
}

static void test_policy_strict(const char *cgroup_path, int *link_fd) {
        _cleanup_(bpf_devices_allow_list_done) BPFDeviceAllowList l = {};
        unsigned wrong = 0;
        int r;

        log_info("/* %s */", __func__);

        r = bpf_devices_allow_list_device(&l, "/dev/null", CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE);
        ASSERT_OK(r);

        r = bpf_devices_allow_list_device(&l, "/dev/random", CGROUP_DEVICE_READ);
        ASSERT_OK(r);

        r = bpf_devices_allow_list_device(&l, "/dev/zero", CGROUP_DEVICE_WRITE);
        ASSERT_OK(r);

        r = bpf_devices_install(&l, cgroup_path, link_fd);
        ASSERT_OK(r);

        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/null";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd < 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 < 0;
        }

        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/random";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd < 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 >= 0;
        }

        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/zero";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd >= 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 < 0;
        }

        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/full";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd >= 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 >= 0;
        }

        ASSERT_EQ(wrong, 0U);
}

static void test_policy_merged(const char *cgroup_path, int *link_fd) {
        _cleanup_(bpf_devices_allow_list_done) BPFDeviceAllowList l = {};
        _cleanup_close_ int fd = -EBADF;

        log_info("/* %s */", __func__);

        /* Permissions granted for the same device by separate entries add up */
        ASSERT_OK_POSITIVE(bpf_devices_allow_list_device(&l, "/dev/null", CGROUP_DEVICE_READ));
        ASSERT_OK_POSITIVE(bpf_devices_allow_list_major(&l, "1", 'c', CGROUP_DEVICE_WRITE));
        ASSERT_OK_POSITIVE(bpf_devices_allow_list_device(&l, "/dev/null", CGROUP_DEVICE_MKNOD));
        ASSERT_EQ(l.n_rules, 2U);

        ASSERT_OK(bpf_devices_install(&l, cgroup_path, link_fd));

        fd = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_NOCTTY);
        log_debug("open(/dev/null, \"rw\") = %d/%s", fd, fd < 0 ? ERRNO_NAME(fd) : "-");
        ASSERT_OK(fd);
        fd = safe_close(fd);

        /* /dev/zero is major 1 as well, but only matches the entry granting write access */
        fd = xopenat(AT_FDCWD, "/dev/zero", O_WRONLY|O_NOCTTY);
        log_debug("open(/dev/zero, \"w\") = %d/%s", fd, fd < 0 ? ERRNO_NAME(fd) : "-");
        ASSERT_OK(fd);
        fd = safe_close(fd);

        fd = xopenat(AT_FDCWD, "/dev/zero", O_RDONLY|O_NOCTTY);
        log_debug("open(/dev/zero, \"r\") = %d/%s", fd, fd < 0 ? ERRNO_NAME(fd) : "-");
        ASSERT_ERROR(fd, EPERM);
}

static void test_policy_allow_list_major(const char *pattern, const char *cgroup_path, int *link_fd) {
        _cleanup_(bpf_devices_allow_list_done) BPFDeviceAllowList l = {};
        unsigned wrong = 0;
        int r;

        log_info("/* %s(%s) */", __func__, pattern);

        r = bpf_devices_allow_list_major(&l, pattern, 'c', CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE);
        ASSERT_OK(r);

        r = bpf_devices_install(&l, cgroup_path, link_fd);
        ASSERT_OK(r);

        /* /dev/null, /dev/full have major==1, /dev/tty has major==5 */
        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/null";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd < 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 < 0;
        }

        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/full";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd < 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 < 0;
        }

        {
                _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
                const char *s = "/dev/tty";

                fd = xopenat(AT_FDCWD, s, O_RDONLY|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd >= 0;

                fd2 = xopenat(AT_FDCWD, s, O_WRONLY|O_NOCTTY);
                log_debug("open(%s, \"w\") = %d/%s", s, fd2, fd2 < 0 ? ERRNO_NAME(fd2) : "-");
                wrong += fd2 >= 0;
        }

        ASSERT_EQ(wrong, 0U);
}

static void test_policy_allow_list_major_star(char type, const char *cgroup_path, int *link_fd) {
        _cleanup_(bpf_devices_allow_list_done) BPFDeviceAllowList l = {};
        unsigned wrong = 0;
        int r;

        log_info("/* %s(type=%c) */", __func__, type);

        r = bpf_devices_allow_list_major(&l, "*", type, CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE);
        ASSERT_OK(r);

        r = bpf_devices_install(&l, cgroup_path, link_fd);
        ASSERT_OK(r);

        {
                _cleanup_close_ int fd = -EBADF;
                const char *s = "/dev/null";

                fd = xopenat(AT_FDCWD, s, O_RDWR|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                if (type == 'c')
                        wrong += fd < 0;
                else
                        wrong += fd >= 0;
        }

        ASSERT_EQ(wrong, 0U);
}

static void test_policy_empty(bool add_mismatched, const char *cgroup_path, int *link_fd) {
        _cleanup_(bpf_devices_allow_list_done) BPFDeviceAllowList l = {};
        unsigned wrong = 0;
        int r;

        log_info("/* %s(add_mismatched=%s) */", __func__, yes_no(add_mismatched));

        if (add_mismatched)
                ASSERT_FAIL(bpf_devices_allow_list_major(&l, "foobarxxx", 'c',
                                                         CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE));

        r = bpf_devices_install(&l, cgroup_path, link_fd);
        ASSERT_OK(r);

        {
                _cleanup_close_ int fd = -EBADF;
                const char *s = "/dev/null";

                fd = xopenat(AT_FDCWD, s, O_RDWR|O_NOCTTY);
                log_debug("open(%s, \"r\") = %d/%s", s, fd, fd < 0 ? ERRNO_NAME(fd) : "-");
                wrong += fd >= 0;
        }

        ASSERT_EQ(wrong, 0U);
}

static void test_policy_none(const char *cgroup_path, int *link_fd) {
        _cleanup_close_ int fd = -EBADF;

        log_info("/* %s */", __func__);

        /* Removing the filter grants access again */
        ASSERT_OK(bpf_devices_install(/* l= */ NULL, cgroup_path, link_fd));
        ASSERT_LT(*link_fd, 0);

        fd = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_NOCTTY);
        log_debug("open(/dev/null, \"rw\") = %d/%s", fd, fd < 0 ? ERRNO_NAME(fd) : "-");
        ASSERT_OK(fd);
}

TEST(bpf_devices) {
        _cleanup_free_ char *parent = NULL;
        _cleanup_(rmdir_and_freep) char *controller_path = NULL;
        CGroupMask supported;
        int r;

        r = cg_get_path(cgroup, /* suffix= */ NULL, &controller_path);
        ASSERT_OK(r);

        _cleanup_close_ int link_fd = -EBADF;

        test_policy_closed(cgroup, &link_fd);
        test_policy_strict(cgroup, &link_fd);
        test_policy_merged(cgroup, &link_fd);

        test_policy_allow_list_major("mem", cgroup, &link_fd);
        test_policy_allow_list_major("1", cgroup, &link_fd);

        test_policy_allow_list_major_star('c', cgroup, &link_fd);
        test_policy_allow_list_major_star('b', cgroup, &link_fd);

        test_policy_empty(/* add_mismatched= */ false, cgroup, &link_fd);
        test_policy_empty(/* add_mismatched= */ true, cgroup, &link_fd);

        test_policy_none(cgroup, &link_fd);

        ASSERT_OK(path_extract_directory(cgroup, &parent));

        ASSERT_OK(cg_mask_supported(&supported));
        ASSERT_OK(cg_attach(parent, /* pid= */ 0));
}

static int intro(void) {
        struct rlimit rl;
        int r;

        if (!BPF_FRAMEWORK)
                return log_tests_skipped("BPF framework support is disabled");

        /* Raise the limit before anything BPF is loaded: the support checks below cache their result */
        ASSERT_OK(getrlimit(RLIMIT_MEMLOCK, &rl));
        rl.rlim_cur = rl.rlim_max = MAX(rl.rlim_max, CAN_MEMLOCK_SIZE);
        (void) setrlimit(RLIMIT_MEMLOCK, &rl);

        if (!can_memlock())
                return log_tests_skipped("Can't use mlock()");

        r = bpf_program_supported();
        if (r == 0)
                return log_tests_skipped("BPF programs are not supported");
        if (r < 0)
                return log_tests_skipped_errno(r, "BPF programs are not supported");

        /* The kernel and libbpf are fine, hence our own device control program must load */
        ASSERT_OK_POSITIVE(bpf_devices_supported());

        r = enter_cgroup_subroot(&cgroup);
        if (r == -ENOMEDIUM)
                return log_tests_skipped("cgroupfs not available");
        if (r < 0)
                return log_tests_skipped_errno(r, "Failed to prepare cgroup subtree");

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
