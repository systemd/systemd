/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/prctl.h>
#include <sched.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

#if HAVE_VALGRIND_VALGRIND_H
#  include <valgrind/valgrind.h>
#endif

#include "argv-util.h"
#include "capability-util.h"
#include "errno-util.h"
#include "fileio.h"
#include "pidref.h"
#include "process-util.h"
#include "tests.h"
#include "virt.h"

static void test_rename_process_now(const char *p, int ret) {
        _cleanup_free_ char *comm = NULL, *cmdline = NULL;
        int r;

        log_info("/* %s(%s) */", __func__, p);

        r = rename_process(p);
        ASSERT_TRUE(r == ret ||
                    (ret == 0 && r >= 0) ||
                    (ret > 0 && r > 0));

        log_debug_errno(r, "rename_process(%s): %m", p);

        if (r < 0)
                return;

#if HAVE_VALGRIND_VALGRIND_H
        /* see above, valgrind is weird, we can't verify what we are doing here */
        if (RUNNING_ON_VALGRIND)
                return;
#endif

        ASSERT_OK(pid_get_comm(/* pid= */ 0, &comm));
        log_debug("comm = <%s>", comm);
        ASSERT_STRNEQ(comm, p, TASK_COMM_LEN-1);
        /* We expect comm to be at most 16 bytes (TASK_COMM_LEN). The kernel may raise this limit in the
         * future. We'd only check the initial part, at least until we recompile, but this will still pass. */

        r = ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, /* flags= */ 0, &cmdline));
        /* we cannot expect cmdline to be renamed properly without privileges */
        if (geteuid() == 0) {
                unsigned map_size;

                if (r == 0 && detect_container() > 0)
                        log_info("cmdline = <%s> (not verified, Running in unprivileged container?)", cmdline);
                else if (prctl_safe(PR_SET_MM, PR_SET_MM_MAP_SIZE, PTR_TO_ULONG(&map_size), 0, 0) < 0 ||
                         map_size != sizeof(struct prctl_mm_map)) {
                        /* Without CONFIG_CHECKPOINT_RESTORE the title is limited to the original argv[0]. */
                        ASSERT_FALSE(isempty(cmdline));
                        ASSERT_NOT_NULL(startswith(p, cmdline));
                } else {
                        log_info("cmdline = <%s> (expected <%.*s>)", cmdline, (int) strlen("test-process-util"), p);

                        bool skip = cmdline[0] == '"'; /* A shortcut to check if the string is quoted */

                        ASSERT_STRNEQ(cmdline + skip, p, strlen("test-process-util"));
                        ASSERT_NOT_NULL(startswith(cmdline + skip, p));
                }
        } else
                log_info("cmdline = <%s> (not verified)", cmdline);
}

static void test_rename_process_one(const char *p, int ret) {
        int r;

        log_info("/* %s(%s) */", __func__, p);

        r = ASSERT_OK(pidref_safe_fork("(rename)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));

        if (r == 0) {
                /* child */
                test_rename_process_now(p, ret);
                _exit(EXIT_SUCCESS);
        }
}

TEST(rename_process_invalid) {
        ASSERT_ERROR(rename_process(/* name= */ NULL), EINVAL);
        ASSERT_ERROR(rename_process(""), EINVAL);
}

TEST(rename_process_cmdline) {
        static const char name[] = "(sleep)";
        _cleanup_(pidref_done) PidRef child = PIDREF_NULL;
        size_t size;

        if (ASSERT_OK(have_effective_cap(CAP_SYS_RESOURCE)) == 0)
                return (void) log_tests_skipped("CAP_SYS_RESOURCE is required to move the argument range");

        ASSERT_OK(read_full_virtual_file("/proc/self/cmdline", /* ret_contents= */ NULL, &size));
        size = MAX(size, sizeof(name));

        /* Don't let pidref_safe_fork() rename the child before we start observing it. */
        int r = ASSERT_OK(pidref_safe_fork(/* name= */ NULL, FORK_LOG|FORK_DEATHSIG_SIGKILL, &child));
        if (r == 0) {
                long k = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
                if (k < 0 && (ERRNO_IS_PRIVILEGE(errno) || ERRNO_IS_NOT_SUPPORTED(errno)))
                        _exit(log_tests_skipped_errno(errno, "Cannot trace child"));
                ASSERT_OK_ERRNO(k);
                ASSERT_OK_ZERO_ERRNO(raise(SIGSTOP));
                ASSERT_OK(rename_process(name));
                _exit(EXIT_SUCCESS);
        }

        /* Stop at every syscall boundary so we reliably catch a mix of old and new argument bounds. */
        const char *path = procfs_file_alloca(child.pid, "cmdline");
        for (;;) {
                siginfo_t si;
                ASSERT_OK_ERRNO(waitid(P_PID, child.pid, &si, WSTOPPED|WEXITED));
                if (si.si_code == CLD_EXITED) {
                        ASSERT_TRUE(IN_SET(si.si_status, EXIT_SUCCESS, EXIT_TEST_SKIP));
                        break;
                }

                ASSERT_EQ(si.si_code, CLD_TRAPPED);
                ASSERT_TRUE(IN_SET(si.si_status, SIGSTOP, SIGTRAP));
                ASSERT_OK_POSITIVE(read_virtual_file(path, size, /* ret_contents= */ NULL, /* ret_size= */ NULL));
                ASSERT_OK_ERRNO(ptrace(PTRACE_SYSCALL, child.pid, NULL, NULL));
        }
}

TEST(rename_process_multi) {
        int r;

        r = ASSERT_OK(pidref_safe_fork("(rename)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));

        if (r == 0) {
                /* child */
                test_rename_process_now("one", 1);
                test_rename_process_now("more", /* ret= */ 0); /* longer than "one", hence truncated */
                (void) setresuid(99, 99, 99); /* change uid when running privileged */
                test_rename_process_now("time!", /* ret= */ 0);
                test_rename_process_now("0", 1); /* shorter than "one", should fit */
                _exit(EXIT_SUCCESS);
        }
}

TEST(rename_process) {
        test_rename_process_one("foo", 1); /* should always fit */
        test_rename_process_one("this is a really really long process name, followed by some more words", /* ret= */ 0); /* unlikely to fit */
        test_rename_process_one("1234567", 1); /* should always fit */
}

static int intro(void) {
        log_show_color(true);
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
