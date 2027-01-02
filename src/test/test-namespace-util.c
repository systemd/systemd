/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "alloc-util.h"
#include "capability-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "io-util.h"
#include "namespace-util.h"
#include "pidref.h"
#include "process-util.h"
#include "socket-util.h"
#include "tests.h"

TEST(fd_is_namespace) {
        _cleanup_close_ int fd = ASSERT_OK(xopenat(AT_FDCWD, "/dev/null", O_RDONLY));

        ASSERT_OK_ZERO(fd_is_namespace(fd, _NAMESPACE_TYPE_INVALID));
        ASSERT_OK_ZERO(fd_is_namespace(fd, NAMESPACE_USER));

        for (NamespaceType t = 0; t < _NAMESPACE_TYPE_MAX; t++) {
                _cleanup_close_ int ns_fd = namespace_open_by_type(t);
                if (ns_fd == -ENOPKG) {
                        log_tests_skipped_errno(ns_fd, "Namespace type is not supported");
                        continue;
                }
                ASSERT_OK(ns_fd);

                ASSERT_OK_POSITIVE(fd_is_namespace(ns_fd, _NAMESPACE_TYPE_INVALID));
                for (NamespaceType other = 0; other < _NAMESPACE_TYPE_MAX; other++)
                        ASSERT_EQ(fd_is_namespace(ns_fd, other), t == other);
        }
}

TEST(is_our_namespace) {
        _cleanup_close_ int userns_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/self/ns/user", O_RDONLY));
        _cleanup_close_ int mntns_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/self/ns/mnt", O_RDONLY));
        _cleanup_close_ int fd = ASSERT_OK(xopenat(AT_FDCWD, "/dev/null", O_RDONLY));

        ASSERT_OK_POSITIVE(is_our_namespace(userns_fd, NAMESPACE_USER));
        ASSERT_OK_POSITIVE(is_our_namespace(mntns_fd, NAMESPACE_MOUNT));
        ASSERT_ERROR(is_our_namespace(fd, NAMESPACE_USER), EUCLEAN);

        int invalid_fd = fd;
        fd = safe_close(fd);
        ASSERT_ERROR(is_our_namespace(invalid_fd, NAMESPACE_USER), EBADF);

        ASSERT_ERROR(is_our_namespace(userns_fd, NAMESPACE_MOUNT), EUCLEAN);
        ASSERT_ERROR(is_our_namespace(mntns_fd, NAMESPACE_USER), EUCLEAN);

        _cleanup_close_ int foreign_userns_fd = userns_acquire_empty();
        if (ERRNO_IS_NEG_PRIVILEGE(foreign_userns_fd) || ERRNO_IS_NEG_NOT_SUPPORTED(foreign_userns_fd))
                return (void) log_tests_skipped_errno(foreign_userns_fd, "Unable to acquire user namespace");
        ASSERT_OK(foreign_userns_fd);

        ASSERT_OK_POSITIVE(fd_is_namespace(foreign_userns_fd, NAMESPACE_USER));
        ASSERT_OK_ZERO(fd_is_namespace(foreign_userns_fd, NAMESPACE_MOUNT));
        ASSERT_OK_ZERO(is_our_namespace(foreign_userns_fd, NAMESPACE_USER));
        ASSERT_ERROR(is_our_namespace(foreign_userns_fd, NAMESPACE_MOUNT), EUCLEAN);
}

TEST(namespace_enter) {
        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        int r;

        r = pidref_safe_fork(
                        "test-ns-enter-1",
                        FORK_NEW_USERNS|FORK_NEW_MOUNTNS|FORK_LOG|FORK_FREEZE|FORK_DEATHSIG_SIGKILL,
                        &pidref);
        if (ERRNO_IS_NEG_PRIVILEGE(r) || ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return (void) log_tests_skipped_errno(r, "Unable to unshare user namespace");

        ASSERT_OK(r);

        _cleanup_close_ int mntns_fd = -EBADF, userns_fd = -EBADF, root_fd = -EBADF;
        ASSERT_OK(pidref_namespace_open(&pidref, /* ret_pidns_fd= */ NULL, &mntns_fd, /* ret_netns_fd= */ NULL, &userns_fd, &root_fd));

        /* Without any mapping the namespace is still being set up, we can't tell yet if root is mapped. */
        ASSERT_ERROR(userns_has_root_mapping(userns_fd), ENODATA);

        /* The user namespace maps nothing, hence becoming root in it must fail, with or without CAP_SYS_ADMIN. */
        r = ASSERT_OK(pidref_safe_fork(
                        "test-ns-enter-2",
                        FORK_LOG|FORK_WAIT|FORK_DEATHSIG_SIGKILL,
                        /* ret= */ NULL));
        if (r == 0) {
                ASSERT_ERROR(namespace_enter(-EBADF, mntns_fd, -EBADF, userns_fd, root_fd), EINVAL);
                _exit(EXIT_SUCCESS);
        }

        r = ASSERT_OK(pidref_safe_fork(
                        "test-ns-enter-3",
                        FORK_LOG|FORK_WAIT|FORK_DEATHSIG_SIGKILL,
                        /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK(drop_capability(CAP_SYS_ADMIN));
                ASSERT_ERROR(namespace_enter(-EBADF, mntns_fd, -EBADF, userns_fd, root_fd), EINVAL);
                _exit(EXIT_SUCCESS);
        }
}

TEST(namespace_enter_nothing) {
        int r;

        /* With nothing to join, or only namespaces we're already in, entering must succeed without
         * CAP_SYS_ADMIN, since no setns() call is necessary. */
        r = ASSERT_OK(pidref_safe_fork(
                        "test-ns-enter-nothing",
                        FORK_LOG|FORK_WAIT|FORK_DEATHSIG_SIGKILL,
                        /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK(drop_capability(CAP_SYS_ADMIN));

                ASSERT_OK(namespace_enter(-EBADF, -EBADF, -EBADF, -EBADF, -EBADF));

                _cleanup_close_ int userns_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/self/ns/user", O_RDONLY));
                ASSERT_OK(namespace_enter(-EBADF, -EBADF, -EBADF, userns_fd, -EBADF));

                _cleanup_close_ int mntns_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/self/ns/mnt", O_RDONLY));
                _cleanup_close_ int pidns_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/self/ns/pid", O_RDONLY));
                _cleanup_close_ int netns_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/self/ns/net", O_RDONLY));
                ASSERT_OK(namespace_enter(pidns_fd, mntns_fd, netns_fd, userns_fd, -EBADF));

                _exit(EXIT_SUCCESS);
        }
}

TEST(namespace_enter_mapped) {
        static const struct {
                uid_t uid;
                gid_t gid;
                NamespaceEnterFlags flags;
                int error;
        } cases[] = {
                /* Root is mapped: we become root. */
                { 0, 0, 0,                                             0      },
                /* Root is not mapped: entering fails instead of silently keeping our identity. */
                { 1, 1, 0,                                             EINVAL },
                /* Root is mapped: the flag has no effect, we still become root. */
                { 0, 0, NAMESPACE_ENTER_KEEP_UID_GID_IF_ROOT_UNMAPPED, 0      },
                /* Root is not mapped: the flag lets us enter and keep our identity. */
                { 1, 1, NAMESPACE_ENTER_KEEP_UID_GID_IF_ROOT_UNMAPPED, 0      },
        };

        FOREACH_ELEMENT(c, cases) {
                _cleanup_free_ char *uid_map = NULL, *gid_map = NULL;
                _cleanup_close_ int userns_fd = -EBADF;
                int r;

                /* Map ourselves either to root or to a nonzero identity. This also works unprivileged. */
                ASSERT_OK(asprintf(&uid_map, UID_FMT " " UID_FMT " 1", c->uid, getuid()));
                ASSERT_OK(asprintf(&gid_map, GID_FMT " " GID_FMT " 1", c->gid, getgid()));

                userns_fd = userns_acquire(uid_map, gid_map, /* setgroups_deny= */ true);
                if (ERRNO_IS_NEG_PRIVILEGE(userns_fd) || ERRNO_IS_NEG_NOT_SUPPORTED(userns_fd))
                        return (void) log_tests_skipped_errno(userns_fd, "Unable to acquire user namespace");
                ASSERT_OK(userns_fd);

                r = namespace_fork_full(
                                "test-ns-mapped", "test-ns-mapped-inner",
                                /* stdio_fds= */ NULL,
                                /* except_fds= */ NULL, /* n_except_fds= */ 0,
                                FORK_LOG|FORK_WAIT|FORK_DEATHSIG_SIGKILL,
                                /* pidns_fd= */ -EBADF, /* mntns_fd= */ -EBADF, /* netns_fd= */ -EBADF,
                                userns_fd, /* root_fd= */ -EBADF, c->flags, /* ret= */ NULL);
                if (r == 0) {
                        uid_t ruid, euid, suid;
                        gid_t rgid, egid, sgid;

                        ASSERT_EQ(c->error, 0);
                        ASSERT_OK_ERRNO(getresuid(&ruid, &euid, &suid));
                        ASSERT_EQ(ruid, c->uid);
                        ASSERT_EQ(euid, c->uid);
                        ASSERT_EQ(suid, c->uid);
                        ASSERT_OK_ERRNO(getresgid(&rgid, &egid, &sgid));
                        ASSERT_EQ(rgid, c->gid);
                        ASSERT_EQ(egid, c->gid);
                        ASSERT_EQ(sgid, c->gid);

                        _exit(EXIT_SUCCESS);
                }

                if (c->error > 0)
                        ASSERT_ERROR(r, c->error);
                else
                        ASSERT_OK(r);
        }
}

TEST(namespace_fork_once) {
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        _cleanup_free_ char *uid_map = NULL, *gid_map = NULL;
        _cleanup_close_ int userns_fd = -EBADF;
        int r;

        ASSERT_OK(asprintf(&uid_map, "0 " UID_FMT " 1", getuid()));
        ASSERT_OK(asprintf(&gid_map, "0 " GID_FMT " 1", getgid()));

        userns_fd = userns_acquire(uid_map, gid_map, /* setgroups_deny= */ true);
        if (ERRNO_IS_NEG_PRIVILEGE(userns_fd) || ERRNO_IS_NEG_NOT_SUPPORTED(userns_fd))
                return (void) log_tests_skipped_errno(userns_fd, "Unable to acquire user namespace");
        ASSERT_OK(userns_fd);

        ASSERT_OK_ERRNO(pipe2(pair, O_CLOEXEC));

        /* If no PID namespace is joined, we should get a reference to the actual child, without any middle
         * process, and the flags should be applied after joining the namespace. */
        pid_t parent = getpid();
        r = ASSERT_OK(namespace_fork_full(
                        "test-ns-once", "test-ns-once-inner",
                        (const int[3]) { -EBADF, pair[1], STDERR_FILENO },
                        /* except_fds= */ NULL, /* n_except_fds= */ 0,
                        FORK_LOG|FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_CLOSE_ALL_FDS|FORK_REARRANGE_STDIO|FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE|FORK_PRIVATE_TMP,
                        /* pidns_fd= */ -EBADF, /* mntns_fd= */ -EBADF, /* netns_fd= */ -EBADF,
                        userns_fd, /* root_fd= */ -EBADF, /* namespace_flags= */ 0, &child));
        if (r == 0) {
                int sig = 0;

                ASSERT_EQ(getppid(), parent);
                ASSERT_EQ(child.pid, getpid());
                ASSERT_EQ(getuid(), 0U);
                ASSERT_OK_ERRNO(prctl(PR_GET_PDEATHSIG, &sig));
                ASSERT_EQ(sig, SIGTERM);
                ASSERT_OK_ERRNO(access("/tmp/", W_OK));

                pid_t pid = getpid();
                ASSERT_OK(loop_write(STDOUT_FILENO, &pid, sizeof(pid)));
                _exit(EXIT_SUCCESS);
        }

        pair[1] = safe_close(pair[1]);

        pid_t pid;
        ASSERT_EQ(loop_read(pair[0], &pid, sizeof(pid), /* do_poll= */ false), (ssize_t) sizeof(pid));
        ASSERT_EQ(pid, child.pid);
        ASSERT_OK_ZERO(pidref_wait_for_terminate_and_check("test-ns-once", &child, WAIT_LOG));
}

TEST(namespace_enter_peercred) {
        _cleanup_close_pair_ int transport[2] = EBADF_PAIR;
        _cleanup_close_ int userns_fd = -EBADF, fd = -EBADF;
        struct ucred ucred;
        int r;

        /* Map root to identities different from ours, so the parent can verify that the reset changed the
         * underlying credentials. Unlike the other cases, configuring these mappings requires privileges. */
        uid_t uid = getuid() == 1 ? 2 : 1;
        gid_t gid = getgid() == 2 ? 1 : 2;
        _cleanup_free_ char *uid_map = NULL, *gid_map = NULL;
        ASSERT_OK(asprintf(&uid_map, "0 " UID_FMT " 1", uid));
        ASSERT_OK(asprintf(&gid_map, "0 " GID_FMT " 1", gid));

        userns_fd = userns_acquire(uid_map, gid_map, /* setgroups_deny= */ true);
        if (ERRNO_IS_NEG_PRIVILEGE(userns_fd) || ERRNO_IS_NEG_NOT_SUPPORTED(userns_fd))
                return (void) log_tests_skipped_errno(userns_fd, "Unable to map other UID/GID into user namespace");
        ASSERT_OK(userns_fd);

        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD0, transport));

        r = ASSERT_OK(namespace_fork(
                        "test-ns-peercred", "test-ns-peercred-inner",
                        FORK_LOG|FORK_WAIT|FORK_DEATHSIG_SIGKILL,
                        /* pidns_fd= */ -EBADF, /* mntns_fd= */ -EBADF, /* netns_fd= */ -EBADF,
                        userns_fd, /* root_fd= */ -EBADF, /* ret= */ NULL));
        if (r == 0) {
                _cleanup_close_pair_ int pair[2] = EBADF_PAIR;

                /* Capture credentials after namespace entry, then let the parent inspect them from outside. */
                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pair));
                ASSERT_OK(send_one_fd(transport[1], pair[0], 0));
                _exit(EXIT_SUCCESS);
        }

        transport[1] = safe_close(transport[1]);
        fd = ASSERT_OK(receive_one_fd(transport[0], /* flags= */ 0));
        ASSERT_OK(getpeercred(fd, &ucred));
        ASSERT_EQ(ucred.uid, uid);
        ASSERT_EQ(ucred.gid, gid);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
