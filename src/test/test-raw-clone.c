/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "coredump-util.h"
#include "errno-util.h"
#include "format-util.h"
#include "process-util.h"
#include "raw-clone.h"
#include "tests.h"

TEST(raw_clone) {
        pid_t parent, pid, pid2;

        parent = getpid();
        log_info("before clone: getpid()→"PID_FMT, parent);
        ASSERT_EQ(getpid(), parent);

        pid = ASSERT_OK_ERRNO(raw_clone(/* flags= */ 0));

        pid2 = getpid();
        log_info("raw_clone: "PID_FMT" getpid()→"PID_FMT" getpid()→"PID_FMT,
                 pid, getpid(), pid2);
        if (pid == 0) {
                ASSERT_NE(pid2, parent);
                _exit(EXIT_SUCCESS);
        } else {
                int status;

                ASSERT_EQ(pid2, parent);
                waitpid(pid, &status, __WCLONE);
                ASSERT_TRUE(WIFEXITED(status));
                ASSERT_EQ(WEXITSTATUS(status), EXIT_SUCCESS);
        }

        errno = 0;
        ASSERT_EQ(raw_clone(CLONE_FS|CLONE_NEWNS), -1);
        ASSERT_TRUE(errno == EINVAL || ERRNO_IS_PRIVILEGE(errno)); /* Certain container environments prohibit namespaces to us, don't fail in that case */
}

TEST(raw_clone3) {
        pid_t parent, pid;
        siginfo_t si = {};

        parent = getpid_cached();

        pid = raw_clone3(&(const struct clone_args) { .exit_signal = SIGCHLD });
        if (pid < 0)
                return (void) log_tests_skipped_errno(errno, "clone3() not available");
        if (pid == 0) {
                ASSERT_NE(getpid_cached(), parent);
                ASSERT_EQ(getppid(), parent);
                _exit(42);
        }

        ASSERT_EQ(getpid_cached(), parent);
        ASSERT_OK_ERRNO(waitid(P_PID, pid, &si, WEXITED));
        ASSERT_EQ(si.si_code, CLD_EXITED);
        ASSERT_EQ(si.si_status, 42);
}

#ifdef __GLIBC__
TEST(raw_clone3_abort) {
        siginfo_t si = {};
        pid_t pid;

        /* The libc still has the TID of the parent cached in the child, make sure that we don't get hit */
        pid = raw_clone3(&(const struct clone_args) { .exit_signal = SIGCHLD });
        if (pid < 0)
                return (void) log_tests_skipped_errno(errno, "clone3() not available");
        if (pid == 0) {
                ASSERT_OK(set_dumpable(SUID_DUMP_DISABLE));
                abort();
        }

        ASSERT_OK_ERRNO(waitid(P_PID, pid, &si, WEXITED));
        ASSERT_EQ(si.si_code, CLD_KILLED);
        ASSERT_EQ(si.si_status, SIGABRT);
}
#endif

DEFINE_TEST_MAIN(LOG_INFO);
