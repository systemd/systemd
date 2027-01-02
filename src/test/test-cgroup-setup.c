/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cgroup-setup.h"
#include "cgroup-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "log.h"
#include "log-context.h"
#include "mountpoint-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "rlimit-util.h"
#include "rm-rf.h"
#include "set.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "virt.h"

TEST(cg_create) {
        int r;

        _cleanup_free_ char *here = NULL;
        ASSERT_OK(cg_pid_get_path_shifted(/* pid= */ 0, /* cached_root= */ NULL, &here));

        /* cg_* will use path_simplify(), so use it here too otherwise when running in a container at the
         * root it asserts with "/test-b != //test-b" */
        _cleanup_free_ char *test_a = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-a"))),
                            *test_b = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-b"))),
                            *test_c = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-b/test-c"))),
                            *test_d = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-b/test-d")));
        char *path;

        log_info("Paths for test:\n%s\n%s", test_a, test_b);

        /* Possibly clean up left-overs from aborted previous runs */
        (void) cg_trim(test_a, /* delete_root= */ true);
        (void) cg_trim(test_b, /* delete_root= */ true);

        r = cg_create(test_a);
        if (ERRNO_IS_NEG_FS_WRITE_REFUSED(r) || r == -ENOENT)
                return (void) log_tests_skipped_errno(r, "%s: Failed to create cgroup %s", __func__, test_a);

        ASSERT_OK_EQ(r, 1);
        ASSERT_OK_ZERO(cg_create(test_a));
        ASSERT_OK_EQ(cg_create(test_b), 1);
        ASSERT_OK_EQ(cg_create(test_c), 1);
        ASSERT_OK_ZERO(cg_create_and_attach(test_b, /* pid= */ 0));

        ASSERT_OK_ZERO(cg_pid_get_path(getpid_cached(), &path));
        ASSERT_STREQ(path, test_b);
        free(path);

        ASSERT_OK_ZERO(cg_attach(test_a, /* pid= */ 0));

        ASSERT_OK_ZERO(cg_pid_get_path(getpid_cached(), &path));
        ASSERT_TRUE(path_equal(path, test_a));
        free(path);

        ASSERT_OK_EQ(cg_create_and_attach(test_d, /* pid= */ 0), 1);

        ASSERT_OK_ZERO(cg_pid_get_path(getpid_cached(), &path));
        ASSERT_TRUE(path_equal(path, test_d));
        free(path);

        ASSERT_OK_ZERO(cg_get_path(test_d, /* suffix= */ NULL, &path));
        log_debug("test_d: %s", path);
        ASSERT_TRUE(path_equal(path, strjoina("/sys/fs/cgroup", test_d)));
        free(path);

        ASSERT_OK_POSITIVE(cg_is_empty(test_a));
        ASSERT_OK_ZERO(cg_is_empty(test_b));

        ASSERT_OK_ZERO(cg_kill_recursive(test_a, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));
        ASSERT_OK_POSITIVE(cg_kill_recursive(test_b, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));

        ASSERT_OK(cg_trim(test_a, /* delete_root= */ true));
        ASSERT_ERROR(cg_trim(test_b, /* delete_root= */ true), EBUSY);

        ASSERT_OK_ZERO(cg_attach(here, /* pid= */ 0));
        ASSERT_OK(cg_trim(test_b, /* delete_root= */ true));
}

typedef struct KillRecord {
        pid_t pids[8];
        size_t n_pids;
        int ret;
        bool return_pid;
        pid_t rmdir_trigger;    /* when this process is signalled, remove rmdir_name in rmdir_fd */
        int rmdir_fd;
        const char *rmdir_name;
} KillRecord;

static int record_kill(const PidRef *pid, int sig, void *userdata) {
        KillRecord *k = ASSERT_PTR(userdata);

        ASSERT_LT(k->n_pids, ELEMENTSOF(k->pids));
        k->pids[k->n_pids++] = pid->pid;

        if (k->rmdir_name && pid->pid == k->rmdir_trigger)
                ASSERT_OK_ERRNO(unlinkat(k->rmdir_fd, k->rmdir_name, AT_REMOVEDIR));

        return k->return_pid ? pid->pid : k->ret;
}

static size_t kill_record_index(const KillRecord *k, pid_t pid) {
        for (size_t i = 0; i < k->n_pids; i++)
                if (k->pids[i] == pid)
                        return i;

        return SIZE_MAX;
}

static void fork_frozen_into(const char *cgroup, PidRef *ret) {
        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-cg-kill)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, ret));
        ASSERT_OK(cg_attach(cgroup, ret->pid));
}

static char** read_subgroups(const char *cgroup) {
        _cleanup_closedir_ DIR *d = NULL;
        _cleanup_strv_free_ char **l = NULL;

        /* In the order the walk reads them */
        ASSERT_OK(cg_enumerate_subgroups(cgroup, &d));
        for (;;) {
                _cleanup_free_ char *fn = NULL;

                if (ASSERT_OK(cg_read_subgroup(d, &fn)) == 0)
                        return TAKE_PTR(l);

                ASSERT_OK(strv_consume(&l, TAKE_PTR(fn)));
        }
}

TEST(cg_kill_recursive_errors) {
        _cleanup_(pidref_done_sigkill_wait) PidRef p_a = PIDREF_NULL, p_c = PIDREF_NULL;
        int r;

        _cleanup_free_ char *here = NULL;
        ASSERT_OK(cg_pid_get_path_shifted(/* pid= */ 0, /* cached_root= */ NULL, &here));

        _cleanup_free_ char *top = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-kill-recursive-errors"))),
                            *a = ASSERT_NOT_NULL(path_join(top, "a")),
                            *b1 = ASSERT_NOT_NULL(path_join(a, "b1")),
                            *b2 = ASSERT_NOT_NULL(path_join(a, "b2")),
                            *c = ASSERT_NOT_NULL(path_join(a, "c"));

        (void) cg_trim(top, /* delete_root= */ true);

        r = cg_create(b1);
        if (ERRNO_IS_NEG_FS_WRITE_REFUSED(r) || r == -ENOENT)
                return (void) log_tests_skipped_errno(r, "%s: Failed to create cgroup %s", __func__, b1);
        ASSERT_OK_EQ(r, 1);
        ASSERT_OK_EQ(cg_create(b2), 1);
        ASSERT_OK_EQ(cg_create(c), 1);

        fork_frozen_into(a, &p_a);
        fork_frozen_into(c, &p_c);

        /* In a private mount namespace, mount tmpfs over two subgroups with a cgroup.procs that can't be
         * read. The first error in the order the subgroups are read replaces the positive result of a, and
         * the other subgroups are still visited. */
        r = pidref_safe_fork(
                        "(cg-kill-errors)",
                        FORK_CLOSE_ALL_FDS|FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_REOPEN_LOG|FORK_WAIT|FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE,
                        /* ret= */ NULL);
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return (void) log_tests_skipped_errno(r, "Cannot mount in a private mount namespace");
        ASSERT_OK(r);
        if (r == 0) {
                _cleanup_free_ char *fs_b1 = NULL, *fs_b2 = NULL;
                KillRecord k = { .ret = 1 };

                ASSERT_OK(cg_get_path(b1, /* suffix= */ NULL, &fs_b1));
                ASSERT_OK(cg_get_path(b2, /* suffix= */ NULL, &fs_b2));
                ASSERT_OK(mount_nofollow("tmpfs", fs_b1, "tmpfs", /* mountflags= */ 0, /* data= */ NULL));
                ASSERT_OK(mount_nofollow("tmpfs", fs_b2, "tmpfs", /* mountflags= */ 0, /* data= */ NULL));
                ASSERT_OK_ERRNO(symlink("cgroup.procs", strjoina(fs_b1, "/cgroup.procs")));
                /* One above PID_T_MAX, which cg_read_pid() refuses with EIO whatever the libc */
                ASSERT_OK(write_string_file(strjoina(fs_b2, "/cgroup.procs"), "2147483648", WRITE_STRING_FILE_CREATE));

                ASSERT_ERROR(cg_kill(b1, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), ELOOP);
                ASSERT_ERROR(cg_kill(b2, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), EIO);

                _cleanup_strv_free_ char **order = read_subgroups(a);
                const char *first_failing = NULL;
                ASSERT_EQ(strv_length(order), 3U);
                STRV_FOREACH(i, order)
                        if (STR_IN_SET(*i, "b1", "b2")) {
                                first_failing = *i;
                                break;
                        }
                int expected = streq(ASSERT_PTR(first_failing), "b1") ? -ELOOP : -EIO;

                ASSERT_EQ(cg_kill_recursive(a, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k), expected);
                ASSERT_EQ(k.n_pids, 2U);
                ASSERT_LT(kill_record_index(&k, p_a.pid), k.n_pids);
                ASSERT_LT(kill_record_index(&k, p_c.pid), k.n_pids);
                _exit(EXIT_SUCCESS);
        }

        ASSERT_OK_EQ(cg_kill_recursive(top, SIGKILL, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        ASSERT_OK(pidref_wait_for_terminate(&p_a, /* ret_si= */ NULL));
        ASSERT_OK(pidref_wait_for_terminate(&p_c, /* ret_si= */ NULL));
        pidref_done(&p_a);
        pidref_done(&p_c);

        ASSERT_OK(cg_trim(top, /* delete_root= */ true));
}

TEST(cg_kill_recursive_vanished) {
        _cleanup_(pidref_done_sigkill_wait) PidRef pid = PIDREF_NULL;
        _cleanup_strv_free_ char **order = NULL;
        _cleanup_close_ int fd = -EBADF;
        KillRecord k;
        int r;

        _cleanup_free_ char *here = NULL;
        ASSERT_OK(cg_pid_get_path_shifted(/* pid= */ 0, /* cached_root= */ NULL, &here));

        _cleanup_free_ char *top = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-kill-recursive-vanished"))),
                            *x = ASSERT_NOT_NULL(path_join(top, "x")),
                            *y = ASSERT_NOT_NULL(path_join(top, "y"));

        (void) cg_trim(top, /* delete_root= */ true);

        r = cg_create(x);
        if (ERRNO_IS_NEG_FS_WRITE_REFUSED(r) || r == -ENOENT)
                return (void) log_tests_skipped_errno(r, "%s: Failed to create cgroup %s", __func__, x);
        ASSERT_OK_EQ(r, 1);
        ASSERT_OK_EQ(cg_create(y), 1);

        /* A subgroup that is removed after the walk read its name and before it gets to open it counts as
         * empty. The process in the subgroup read first removes the other one when it is signalled. */
        order = read_subgroups(top);
        ASSERT_EQ(strv_length(order), 2U);

        _cleanup_free_ char *first = ASSERT_NOT_NULL(path_join(top, order[0]));
        fork_frozen_into(first, &pid);

        fd = ASSERT_OK(cg_path_open(top));
        k = (KillRecord) {
                .ret = 1,
                .rmdir_trigger = pid.pid,
                .rmdir_fd = fd,
                .rmdir_name = order[1],
        };
        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k), 1);
        ASSERT_EQ(k.n_pids, 1U);
        ASSERT_ERROR_ERRNO(faccessat(fd, order[1], F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);

        ASSERT_OK(pidref_kill(&pid, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate(&pid, /* ret_si= */ NULL));
        pidref_done(&pid);

        ASSERT_OK(cg_trim(top, /* delete_root= */ true));
}

TEST(cg_kill_recursive) {
        _cleanup_(pidref_done_sigkill_wait) PidRef p_top = PIDREF_NULL, p_a = PIDREF_NULL, p_b = PIDREF_NULL, p_c = PIDREF_NULL;
        _cleanup_set_free_ Set *killed = NULL;
        KillRecord k;
        siginfo_t si;
        int r;

        _cleanup_free_ char *here = NULL;
        ASSERT_OK(cg_pid_get_path_shifted(/* pid= */ 0, /* cached_root= */ NULL, &here));

        _cleanup_free_ char *top = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-kill-recursive"))),
                            *a = ASSERT_NOT_NULL(path_join(top, "a")),
                            *b = ASSERT_NOT_NULL(path_join(a, "b")),
                            *c = ASSERT_NOT_NULL(path_join(top, "c")),
                            *missing = ASSERT_NOT_NULL(path_join(top, "missing"));

        /* Possibly clean up left-overs from aborted previous runs */
        (void) cg_trim(top, /* delete_root= */ true);

        r = cg_create(top);
        if (ERRNO_IS_NEG_FS_WRITE_REFUSED(r) || r == -ENOENT)
                return (void) log_tests_skipped_errno(r, "%s: Failed to create cgroup %s", __func__, top);
        ASSERT_OK_EQ(r, 1);
        ASSERT_OK_EQ(cg_create(b), 1);
        ASSERT_OK_EQ(cg_create(c), 1);

        /* Empty and missing cgroups have nothing to kill */
        ASSERT_OK_ZERO(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));
        ASSERT_OK_ZERO(cg_kill_recursive(missing, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));

        fork_frozen_into(top, &p_top);
        fork_frozen_into(a, &p_a);
        fork_frozen_into(b, &p_b);
        fork_frozen_into(c, &p_c);

        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        ASSERT_OK_ZERO(cg_kill_recursive(missing, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));

        /* The processes of a cgroup are signalled before the ones of its subgroups */
        k = (KillRecord) { .ret = 1 };
        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k), 1);
        ASSERT_EQ(k.n_pids, 4U);
        ASSERT_EQ(k.pids[0], p_top.pid);
        ASSERT_LT(kill_record_index(&k, p_a.pid), kill_record_index(&k, p_b.pid));
        ASSERT_LT(kill_record_index(&k, p_c.pid), k.n_pids);

        /* The return value comes from the callback, and a subgroup's non-zero value replaces the parent's */
        k = (KillRecord) {};
        ASSERT_OK_ZERO(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k));
        ASSERT_EQ(k.n_pids, 4U);

        k = (KillRecord) { .return_pid = true };
        ASSERT_OK_EQ(cg_kill_recursive(a, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k), p_b.pid);
        ASSERT_EQ(k.n_pids, 2U);
        ASSERT_EQ(k.pids[0], p_a.pid);
        ASSERT_EQ(k.pids[1], p_b.pid);

        /* cg_kill() doesn't descend into subgroups */
        k = (KillRecord) { .return_pid = true };
        ASSERT_OK_EQ(cg_kill(a, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k), p_a.pid);
        ASSERT_EQ(k.n_pids, 1U);
        ASSERT_OK_ZERO(cg_kill(missing, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));

        /* Processes in killed_pids are skipped, the signalled ones are added to it */
        killed = ASSERT_NOT_NULL(set_new(/* hash_ops= */ NULL));
        ASSERT_OK(set_put(killed, PID_TO_PTR(p_c.pid)));
        k = (KillRecord) { .ret = 1 };
        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, killed, record_kill, &k), 1);
        ASSERT_EQ(k.n_pids, 3U);
        ASSERT_EQ(kill_record_index(&k, p_c.pid), SIZE_MAX);
        ASSERT_EQ(set_size(killed), 4U);
        ASSERT_TRUE(set_contains(killed, PID_TO_PTR(p_top.pid)));
        ASSERT_TRUE(set_contains(killed, PID_TO_PTR(p_a.pid)));
        ASSERT_TRUE(set_contains(killed, PID_TO_PTR(p_b.pid)));

        /* CGROUP_IGNORE_SELF skips the calling process */
        ASSERT_OK_ZERO(cg_attach(c, /* pid= */ 0));
        k = (KillRecord) { .ret = 1 };
        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, CGROUP_IGNORE_SELF, /* killed_pids= */ NULL, record_kill, &k), 1);
        ASSERT_EQ(k.n_pids, 4U);
        ASSERT_EQ(kill_record_index(&k, getpid_cached()), SIZE_MAX);
        k = (KillRecord) { .ret = 1 };
        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, record_kill, &k), 1);
        ASSERT_EQ(k.n_pids, 5U);
        ASSERT_LT(kill_record_index(&k, getpid_cached()), k.n_pids);
        ASSERT_OK_ZERO(cg_attach(here, /* pid= */ 0));

        /* CGROUP_SIGCONT continues stopped processes after sending the signal */
        ASSERT_OK(pidref_kill(&p_c, SIGSTOP));
        ASSERT_OK_ERRNO(waitid(P_PID, p_c.pid, &si, WSTOPPED));
        ASSERT_EQ(si.si_code, CLD_STOPPED);
        ASSERT_OK_EQ(cg_kill_recursive(c, SIGWINCH, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        si = (siginfo_t) {};
        ASSERT_OK_ERRNO(waitid(P_PID, p_c.pid, &si, WCONTINUED|WNOHANG));
        ASSERT_EQ(si.si_pid, 0);
        ASSERT_OK_EQ(cg_kill_recursive(c, SIGWINCH, CGROUP_SIGCONT, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        ASSERT_OK_ERRNO(waitid(P_PID, p_c.pid, &si, WCONTINUED));
        ASSERT_EQ(si.si_code, CLD_CONTINUED);

        ASSERT_OK_EQ(cg_kill_recursive(top, SIGKILL, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        FOREACH_ELEMENT(p, ((PidRef*[]) { &p_top, &p_a, &p_b, &p_c })) {
                ASSERT_OK(pidref_wait_for_terminate(*p, &si));
                ASSERT_EQ(si.si_code, CLD_KILLED);
                ASSERT_EQ(si.si_status, SIGKILL);
                pidref_done(*p);
        }

        ASSERT_OK(cg_trim(top, /* delete_root= */ true));
}

static void trim_cgroup_chain(const char *top) {
        _cleanup_close_ int fd = -EBADF;
        unsigned n = 0;

        /* cg_trim() stops at 100 levels, so remove a chain of "x" subgroups by fd, from the bottom up. */

        fd = cg_path_open(top);
        if (fd < 0)
                return;

        for (;;) {
                _cleanup_close_ int child = xopenat(fd, "x", O_DIRECTORY);
                if (child < 0)
                        break;

                close_and_replace(fd, child);
                n++;
        }

        for (; n > 0; n--) {
                _cleanup_close_ int parent = ASSERT_OK(xopenat(fd, "..", O_DIRECTORY));

                (void) unlinkat(parent, "x", AT_REMOVEDIR);
                close_and_replace(fd, parent);
        }

        (void) cg_trim(top, /* delete_root= */ true);
}

static int cg_kill_recursive_quiet(const char *path, int sig) {
        /* A failure is logged with the full path on every level on the way up, keep that out of the log */
        LOG_CONTEXT_SET_LOG_LEVEL(MIN(log_get_max_level(), LOG_INFO));

        return cg_kill_recursive(path, sig, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL);
}

TEST(cg_kill_recursive_deep) {
        _cleanup_(pidref_done_sigkill_wait) PidRef inside = PIDREF_NULL, beyond = PIDREF_NULL;
        _cleanup_close_ int fd = -EBADF;
        const unsigned depth = 2048;
        struct rlimit rl;
        siginfo_t si;
        int r;

        /* The time the kernel needs to create a cgroup grows with its depth, hence setting up the chain takes
         * 20s or more. */
        if (!slow_tests_enabled())
                return (void) log_tests_skipped("slow tests are disabled");

        /* cg_kill_recursive() goes down at most 2048 levels. Put a process at the deepest level it visits and
         * one just below it, both with paths longer than PATH_MAX. The walk holds one fd per level. */
        (void) rlimit_nofile_bump(-1);
        ASSERT_OK_ERRNO(getrlimit(RLIMIT_NOFILE, &rl));
        if (rl.rlim_cur < depth + 100)
                return (void) log_tests_skipped("RLIMIT_NOFILE too low for a deep cgroup tree");

        _cleanup_free_ char *here = NULL;
        ASSERT_OK(cg_pid_get_path_shifted(/* pid= */ 0, /* cached_root= */ NULL, &here));

        _cleanup_free_ char *top = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-kill-recursive-deep"))),
                            *first = ASSERT_NOT_NULL(path_join(top, "x"));

        trim_cgroup_chain(top);

        r = cg_create(top);
        if (ERRNO_IS_NEG_FS_WRITE_REFUSED(r) || r == -ENOENT)
                return (void) log_tests_skipped_errno(r, "%s: Failed to create cgroup %s", __func__, top);
        ASSERT_OK_EQ(r, 1);

        fd = ASSERT_OK(cg_path_open(top));
        for (unsigned i = 1; i <= depth + 1; i++) {
                _cleanup_close_ int child = ASSERT_OK(open_mkdir_at(fd, "x", O_EXCL|O_CLOEXEC, 0755));
                close_and_replace(fd, child);

                if (i == depth) {
                        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-cg-kill)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &inside));
                        ASSERT_OK(cg_fd_attach(fd, inside.pid));
                }
        }

        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-cg-kill)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &beyond));
        ASSERT_OK(cg_fd_attach(fd, beyond.pid));

        /* Like the recursion did beyond PATH_MAX, the walk skips what is below the limit and fails */
        ASSERT_ERROR(cg_kill_recursive_quiet(top, SIGKILL), E2BIG);
        ASSERT_OK(pidref_wait_for_terminate(&inside, &si));
        ASSERT_EQ(si.si_code, CLD_KILLED);
        ASSERT_EQ(si.si_status, SIGKILL);
        pidref_done(&inside);

        ASSERT_OK_POSITIVE(pidref_is_alive(&beyond));

        /* The limit counts from where the walk starts */
        ASSERT_OK_EQ(cg_kill_recursive(first, SIGKILL, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        ASSERT_OK(pidref_wait_for_terminate(&beyond, &si));
        ASSERT_EQ(si.si_code, CLD_KILLED);
        ASSERT_EQ(si.si_status, SIGKILL);
        pidref_done(&beyond);

        ASSERT_OK_ZERO(cg_kill_recursive(first, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));

        ASSERT_ERROR(cg_kill_recursive_quiet(top, /* sig= */ 0), E2BIG);

        fd = safe_close(fd);
        trim_cgroup_chain(top);
        ASSERT_ERROR(cg_path_open(top), ENOENT);
}

TEST(cg_kill_threaded) {
        _cleanup_(pidref_done_sigkill_wait) PidRef pid = PIDREF_NULL;
        _cleanup_fclose_ FILE *f = NULL;
        siginfo_t si;
        pid_t p;
        int r;

        _cleanup_free_ char *here = NULL;
        ASSERT_OK(cg_pid_get_path_shifted(/* pid= */ 0, /* cached_root= */ NULL, &here));

        _cleanup_free_ char *top = ASSERT_NOT_NULL(path_simplify(path_join(here, "/test-kill-threaded"))),
                            *threaded = ASSERT_NOT_NULL(path_join(top, "threaded"));

        (void) cg_trim(top, /* delete_root= */ true);

        r = cg_create(threaded);
        if (ERRNO_IS_NEG_FS_WRITE_REFUSED(r) || r == -ENOENT)
                return (void) log_tests_skipped_errno(r, "%s: Failed to create cgroup %s", __func__, threaded);
        ASSERT_OK_EQ(r, 1);

        r = cg_set_attribute(threaded, "cgroup.type", "threaded");
        if (r == -EOPNOTSUPP) {
                (void) cg_trim(top, /* delete_root= */ true);
                return (void) log_tests_skipped_errno(r, "%s: Cannot make cgroup %s threaded", __func__, threaded);
        }
        ASSERT_OK(r);

        /* The process is listed in top, the threaded domain. Reading cgroup.procs of the threaded cgroup
         * fails, which counts as the threaded cgroup not having processes of its own. */
        fork_frozen_into(threaded, &pid);

        ASSERT_OK(cg_enumerate_processes(threaded, &f));
        ASSERT_ERROR(cg_read_pid(f, &p, /* flags= */ 0), EOPNOTSUPP);

        ASSERT_OK_ZERO(cg_kill(threaded, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL));
        ASSERT_OK_EQ(cg_kill(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        ASSERT_OK_EQ(cg_kill_recursive(top, /* sig= */ 0, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);

        ASSERT_OK_EQ(cg_kill_recursive(top, SIGKILL, /* flags= */ 0, /* killed_pids= */ NULL, /* log_kill= */ NULL, /* userdata= */ NULL), 1);
        ASSERT_OK(pidref_wait_for_terminate(&pid, &si));
        ASSERT_EQ(si.si_code, CLD_KILLED);
        ASSERT_EQ(si.si_status, SIGKILL);
        pidref_done(&pid);

        ASSERT_OK(cg_trim(top, /* delete_root= */ true));
}

TEST(cg_pin_attribute) {
        if (running_in_chroot() > 0)
                return (void) log_tests_skipped("running in chroot");

        _cleanup_(rm_rf_physical_and_freep) char *tmp = NULL;
        _cleanup_close_ int tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &tmp));
        _cleanup_close_ int file = ASSERT_OK(xopenat_full(tfd, "file", O_CREAT|O_EXCL|O_WRONLY, /* xopen_flags= */ 0, 0600));
        _cleanup_close_ int pinned = ASSERT_OK(cg_pin_attribute(tfd, "file"));
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(file, pinned));

        ASSERT_OK_ERRNO(symlinkat("file", tfd, "link"));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK_ERRNO(mkfifoat(tfd, "fifo", 0600));
        ASSERT_ERROR(cg_pin_attribute(tfd, "link"), ELOOP);
        ASSERT_ERROR(cg_pin_attribute(tfd, "dir"), EISDIR);
        ASSERT_ERROR(cg_pin_attribute(tfd, "fifo"), EBADFD);
        ASSERT_ERROR(cg_pin_attribute(tfd, "missing"), ENOENT);

        _cleanup_close_ int cg = ASSERT_OK(cg_path_open("/"));
        _cleanup_close_ int procs = ASSERT_OK(cg_pin_attribute(cg, "cgroup.procs"));
        ASSERT_OK_POSITIVE(fd_is_opath(procs));

        _cleanup_close_ int root = ASSERT_OK(xopenat(AT_FDCWD, "/", O_PATH|O_DIRECTORY));
        ASSERT_ERROR(cg_pin_attribute(root, "proc"), EXDEV);

        /* A bind mount of a file onto itself keeps both its device and inode number. Only the mount changes. */
        int r = pidref_safe_fork(
                        "(cg-pin-attribute)",
                        FORK_CLOSE_ALL_FDS|FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_REOPEN_LOG|FORK_WAIT|FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE,
                        /* ret= */ NULL);
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return (void) log_tests_skipped_errno(r, "Cannot test a private bind mount");
        ASSERT_OK(r);
        if (r == 0) {
                ASSERT_OK(mount_nofollow("/proc/version", "/proc/version", /* filesystemtype= */ NULL, MS_BIND, /* data= */ NULL));

                _cleanup_close_ int proc = ASSERT_OK(xopenat(AT_FDCWD, "/proc", O_PATH|O_DIRECTORY));
                ASSERT_ERROR(cg_pin_attribute(proc, "version"), EXDEV);
                _exit(EXIT_SUCCESS);
        }
}

static int intro(void) {
        if (cg_is_available() <= 0)
                return log_tests_skipped("cgroupfs v2 is not mounted");

        return 0;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
