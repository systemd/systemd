/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <netinet/in.h>
#include <pwd.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "pidref.h"

#define TEST_CAPABILITY_C

#include "alloc-util.h"
#include "capability-list.h"
#include "capability-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "process-util.h"
#include "sysctl-util.h"
#include "tests.h"

static uid_t test_uid = -1;
static gid_t test_gid = -1;

#if HAS_FEATURE_ADDRESS_SANITIZER
/* Keep CAP_SYS_PTRACE when running under Address Sanitizer */
static const uint64_t test_flags = UINT64_C(1) << CAP_SYS_PTRACE;
#else
/* We keep CAP_DAC_OVERRIDE to avoid errors with gcov when doing test coverage */
static const uint64_t test_flags = UINT64_C(1) << CAP_DAC_OVERRIDE;
#endif

/* verify cap_last_cap() against /proc/sys/kernel/cap_last_cap */
static void test_last_cap_file(void) {
        unsigned long val = 0;
        int r;

        r = sysctl_read_lu("kernel/cap_last_cap", &val);
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return (void) log_tests_skipped_errno(r, "Failed to read kernel.cap_last_cap sysctl");
        ASSERT_OK(r);

        ASSERT_NE(val, 0UL);
        ASSERT_EQ(val, cap_last_cap());
}

/* verify cap_last_cap() against syscall probing */
static void test_last_cap_probe(void) {
        unsigned long p = (unsigned long)CAP_LAST_CAP;

        if (prctl(PR_CAPBSET_READ, p) < 0) {
                for (p--; p > 0; p--)
                        if (prctl(PR_CAPBSET_READ, p) >= 0)
                                break;
        } else {
                for (;; p++)
                        if (prctl(PR_CAPBSET_READ, p+1) < 0)
                                break;
        }

        assert_se(p != 0);
        ASSERT_EQ(p, cap_last_cap());
}

static void fork_test(void (*test_func)(void)) {
        pid_t pid = 0;

        pid = fork();
        assert_se(pid >= 0);
        if (pid == 0) {
                test_func();
                exit(EXIT_SUCCESS);
        } else if (pid > 0) {
                int status;

                assert_se(waitpid(pid, &status, 0) > 0);
                assert_se(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
}

static void show_capabilities(void) {
        _cleanup_free_ char *e = NULL, *p = NULL, *i = NULL;
        CapabilityQuintet q;

        ASSERT_OK(capability_get(&q));
        ASSERT_OK(capability_set_to_string(q.effective, &e));
        ASSERT_OK(capability_set_to_string(q.permitted, &p));
        ASSERT_OK(capability_set_to_string(q.inheritable, &i));

        log_info("Capabilities:e=%s p=%s, i=%s", e, p, i);
}

static int setup_tests(bool *run_ambient) {
        struct passwd *nobody;
        int r;

        nobody = getpwnam(NOBODY_USER_NAME);
        if (!nobody)
                return log_warning_errno(SYNTHETIC_ERRNO(ENOENT), "Couldn't find 'nobody' user.");

        test_uid = nobody->pw_uid;
        test_gid = nobody->pw_gid;

        r = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        /* There's support for PR_CAP_AMBIENT if the prctl() call succeeded or error code was something else
         * than EINVAL. The EINVAL check should be good enough to rule out false positives. */
        *run_ambient = r >= 0 || errno != EINVAL;

        return 0;
}

static void test_drop_privileges_keep_net_raw(void) {
        int sock;

        sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        assert_se(sock >= 0);
        safe_close(sock);

        assert_se(drop_privileges(test_uid, test_gid, test_flags | (1ULL << CAP_NET_RAW)) >= 0);
        assert_se(getuid() == test_uid);
        assert_se(getgid() == test_gid);
        show_capabilities();

        sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        ASSERT_OK(sock);
        safe_close(sock);
}

static void test_drop_privileges_dontkeep_net_raw(void) {
        int sock;

        sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        ASSERT_OK(sock);
        safe_close(sock);

        assert_se(drop_privileges(test_uid, test_gid, test_flags) >= 0);
        assert_se(getuid() == test_uid);
        assert_se(getgid() == test_gid);
        show_capabilities();

        sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        ASSERT_LT(sock, 0);
}

static void test_drop_privileges_fail(void) {
        assert_se(drop_privileges(test_uid, test_gid, test_flags) >= 0);
        assert_se(getuid() == test_uid);
        assert_se(getgid() == test_gid);

        ASSERT_LT(drop_privileges(test_uid, test_gid, test_flags), 0);
        ASSERT_LT(drop_privileges(0, 0, test_flags), 0);
}

static void test_drop_privileges(void) {
        fork_test(test_drop_privileges_fail);

        /* The remaining two tests only work if we can actually create raw sockets. Note that checking for
         * CAP_NET_RAW is not enough, as we may be running in a user namespace. */
        int sock = RET_NERRNO(socket(AF_INET, SOCK_RAW, IPPROTO_UDP));
        if (ERRNO_IS_NEG_PRIVILEGE(sock))
                return (void) log_tests_skipped_errno(sock, "Failed to create raw socket");
        sock = safe_close(ASSERT_OK(sock));

        fork_test(test_drop_privileges_keep_net_raw);
        fork_test(test_drop_privileges_dontkeep_net_raw);
}

static void test_have_effective_cap(void) {
        ASSERT_GT(have_effective_cap(CAP_KILL), 0);
        ASSERT_GT(have_effective_cap(CAP_CHOWN), 0);

        ASSERT_OK(drop_privileges(test_uid, test_gid, test_flags | (1ULL << CAP_KILL)));
        assert_se(getuid() == test_uid);
        assert_se(getgid() == test_gid);

        ASSERT_GT(have_effective_cap(CAP_KILL), 0);
        assert_se(have_effective_cap(CAP_CHOWN) == 0);
}

static void test_apply_ambient_caps(void) {
        ASSERT_OK_EQ_ERRNO(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_CHOWN, 0, 0), 0);

        ASSERT_OK(capability_ambient_set_apply(UINT64_C(1) << CAP_CHOWN, true));
        ASSERT_OK_POSITIVE(have_inheritable_cap(CAP_CHOWN));

        ASSERT_OK_EQ_ERRNO(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_CHOWN, 0, 0), 1);

        ASSERT_OK(capability_ambient_set_apply(0, true));
        ASSERT_OK_ZERO(have_inheritable_cap(CAP_CHOWN));

        ASSERT_OK_EQ_ERRNO(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_CHOWN, 0, 0), 0);
}

static void test_drop_to_ambient(void) {
        const uint64_t chown_mask = UINT64_C(1) << CAP_CHOWN;
        CapabilityQuintet before, after;

        if (test_uid == UID_INVALID || userns_has_single_user())
                return (void) log_tests_skipped("need root and a non-root UID");
        if (have_effective_cap(CAP_CHOWN) <= 0 || have_effective_cap(CAP_SETUID) <= 0)
                return (void) log_tests_skipped("required capabilities not available");

        /* Follow the executor's UID change, deferred PAM ambient setup and final securebits setup. */
        ASSERT_OK_ERRNO(prctl(PR_SET_KEEPCAPS, 1));
        ASSERT_OK_ERRNO(setresuid(test_uid, test_uid, test_uid));
        ASSERT_OK(capability_ambient_set_apply(chown_mask, /* also_inherit= */ true));
        ASSERT_OK(keep_capability(CAP_CHOWN));
        ASSERT_OK_ERRNO(prctl(PR_SET_KEEPCAPS, 0));
        ASSERT_OK(capability_gain_cap_setpcap());

        PidRef self = PIDREF_MAKE_FROM_PID(getpid_cached());
        ASSERT_OK(pidref_get_capability(&self, &before));
        ASSERT_OK(capability_drop_to_ambient());
        ASSERT_OK(pidref_get_capability(&self, &after));
        ASSERT_EQ(after.permitted, chown_mask);
        ASSERT_EQ(after.effective, chown_mask);
        ASSERT_EQ(after.ambient, chown_mask);
        ASSERT_EQ(after.inheritable, before.inheritable);
        ASSERT_EQ(after.bounding, before.bounding);

        /* An empty ambient set must clear permitted and effective, but leave inheritable alone. */
        ASSERT_OK_ERRNO(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0));
        ASSERT_OK(capability_drop_to_ambient());
        ASSERT_OK(pidref_get_capability(&self, &after));
        ASSERT_EQ(after.permitted, UINT64_C(0));
        ASSERT_EQ(after.effective, UINT64_C(0));
        ASSERT_EQ(after.ambient, UINT64_C(0));
        ASSERT_EQ(after.inheritable, before.inheritable);
        ASSERT_EQ(after.bounding, before.bounding);
        _exit(EXIT_SUCCESS);
}

static void test_ensure_cap_64_bit(void) {
        unsigned long p = 0;
        int r;

        r = sysctl_read_lu("kernel/cap_last_cap", &p);
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return (void) log_tests_skipped_errno(r, "Failed to read kernel.cap_last_cap sysctl");
        ASSERT_OK(r);

        /* If caps don't fit into 64-bit anymore, we have a problem, fail the test. Moreover, we use
         * UINT64_MAX as unset, hence it must be smaller than or equals to 62 (CAP_LIMIT). */
        ASSERT_LE(p, (unsigned long) CAP_LIMIT);
}

static void test_capability_get_ambient(void) {
        uint64_t c;
        int r;

        ASSERT_OK(capability_get_ambient(&c));

        r = prctl(PR_CAPBSET_READ, CAP_MKNOD);
        if (r <= 0)
                return (void) log_tests_skipped("Lacking CAP_MKNOD, skipping getambient test.");
        r = prctl(PR_CAPBSET_READ, CAP_LINUX_IMMUTABLE);
        if (r <= 0)
                return (void) log_tests_skipped("Lacking CAP_LINUX_IMMUTABLE, skipping getambient test.");

        r = safe_fork("(getambient)", FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_WAIT|FORK_LOG, NULL);
        ASSERT_OK(r);

        if (r == 0) {
                int x, y;
                /* child */
                assert_se(capability_get_ambient(&c) >= 0);

                x = capability_ambient_set_apply(
                                (UINT64_C(1) << CAP_MKNOD)|
                                (UINT64_C(1) << CAP_LINUX_IMMUTABLE),
                                /* also_inherit= */ true);
                assert_se(x >= 0 || ERRNO_IS_PRIVILEGE(x));

                assert_se(capability_get_ambient(&c) >= 0);
                assert_se(x < 0 || FLAGS_SET(c, UINT64_C(1) << CAP_MKNOD));
                assert_se(x < 0 || FLAGS_SET(c, UINT64_C(1) << CAP_LINUX_IMMUTABLE));
                assert_se(x < 0 || !FLAGS_SET(c, UINT64_C(1) << CAP_SETPCAP));

                y = capability_bounding_set_drop(
                                ((UINT64_C(1) << CAP_LINUX_IMMUTABLE)|
                                 (UINT64_C(1) << CAP_SETPCAP)),
                                /* right_now= */ true);
                assert_se(y >= 0 || ERRNO_IS_PRIVILEGE(y));

                assert_se(capability_get_ambient(&c) >= 0);
                assert_se(x < 0 || y < 0 || !FLAGS_SET(c, UINT64_C(1) << CAP_MKNOD));
                assert_se(x < 0 || y < 0 || FLAGS_SET(c, UINT64_C(1) << CAP_LINUX_IMMUTABLE));
                assert_se(x < 0 || y < 0 || !FLAGS_SET(c, UINT64_C(1) << CAP_SETPCAP));

                y = capability_bounding_set_drop(
                                (UINT64_C(1) << CAP_SETPCAP),
                                /* right_now= */ true);
                assert_se(y >= 0 || ERRNO_IS_PRIVILEGE(y));

                assert_se(capability_get_ambient(&c) >= 0);
                assert_se(x < 0 || y < 0 || !FLAGS_SET(c, UINT64_C(1) << CAP_MKNOD));
                assert_se(x < 0 || y < 0 || !FLAGS_SET(c, UINT64_C(1) << CAP_LINUX_IMMUTABLE));
                assert_se(x < 0 || y < 0 || !FLAGS_SET(c, UINT64_C(1) << CAP_SETPCAP));

                _exit(EXIT_SUCCESS);
        }
}

static void test_pidref_get_capability(void) {
        CapabilityQuintet q = CAPABILITY_QUINTET_NULL;

        assert_se(pidref_get_capability(&PIDREF_MAKE_FROM_PID(getpid_cached()), &q) >= 0);

        assert_se(q.effective != CAP_MASK_UNSET);
        assert_se(q.inheritable != CAP_MASK_UNSET);
        assert_se(q.permitted != CAP_MASK_UNSET);
        assert_se(q.effective != CAP_MASK_UNSET);
        assert_se(q.ambient != CAP_MASK_UNSET);
}

int main(int argc, char *argv[]) {
        bool run_ambient;

        test_setup_logging(LOG_DEBUG);

        test_ensure_cap_64_bit();

        test_last_cap_file();
        test_last_cap_probe();

        if (getuid() != 0)
                return log_tests_skipped("not running as root");

        if (setup_tests(&run_ambient) < 0)
                return log_tests_skipped("setup failed");

        show_capabilities();

        if (!userns_has_single_user())
                test_drop_privileges();

        if (!userns_has_single_user())
                fork_test(test_have_effective_cap);

        if (run_ambient) {
                fork_test(test_apply_ambient_caps);
                fork_test(test_drop_to_ambient);
        }

        test_capability_get_ambient();

        test_pidref_get_capability();

        return 0;
}
