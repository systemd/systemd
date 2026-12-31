/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sched.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-event.h"
#include "sd-varlink.h"

#include "acl-util.h"
#include "alloc-util.h"
#include "blockdev-util.h"
#include "btrfs-util.h"
#include "capability-util.h"
#include "compress.h"
#include "dirent-util.h"
#include "dissect-image.h"
#include "errno-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "hexdecoct.h"
#include "import-common.h"
#include "import-util.h"
#include "io-util.h"
#include "iovec-util.h"
#include "libarchive-util.h"
#include "log.h"
#include "memory-util.h"
#include "namespace-util.h"
#include "nsresource.h"
#include "os-util.h"
#include "pidref.h"
#include "pretty-print.h"
#include "process-util.h"
#include "ratelimit.h"
#include "rm-rf.h"
#include "selinux-util.h"
#include "socket-util.h"
#include "stat-util.h"
#include "string-util.h"
#include "tar-util.h"
#include "terminal-util.h"
#include "time-util.h"
#include "tmpfile-util.h"

/* Sent by the parent to the tar_x child, once it verified the archive successfully */
#define TAR_X_COMMIT_BYTE UINT8_C(1)

static int drain_null_padding(int fd) {
        uint64_t n = 0;

        assert(fd >= 0);

        /* libarchive stops reading as soon as it encounters the end-of-archive marker, but tar archives are
         * usually padded with zeroes to a full record size (10K for GNU tar) after it. Read and discard
         * that, so that the writing side doesn't get EPIPE when it pushes the final bytes after we exited
         * already. Insist that this padding is actually all zeroes though, and refuse any other trailing
         * garbage. */

        for (;;) {
                uint8_t buf[64U*1024U];
                ssize_t l;

                l = read(fd, buf, sizeof(buf));
                if (l < 0) {
                        if (errno == EINTR)
                                continue;

                        return log_error_errno(errno, "Failed to read trailing archive padding: %m");
                }
                if (l == 0)
                        break;

                if (!memeqzero(buf, l))
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Non-zero trailing data after end of archive, refusing.");

                n += l;
        }

        if (n > 0)
                log_debug("Discarded %" PRIu64 " bytes of zero padding after end of archive.", n);

        return 0;
}

typedef struct TarCommitContext {
        int input_fd;
        int commit_fd;
} TarCommitContext;

static int tar_x_wait_for_commit(void *userdata) {
        TarCommitContext *c = ASSERT_PTR(userdata);
        ssize_t l;
        uint8_t b;
        int r;

        /* Consume the trailing padding first: the parent only verifies the archive (and then commits) after
         * it pushed everything into the pipe and closed it, hence we must not wait for the commit before. */
        r = drain_null_padding(c->input_fd);
        if (r < 0)
                return r;

        /* The archive has been unpacked completely, but has not been verified yet. Wait until the parent
         * tells us it has been verified successfully before applying the root inode's metadata, and thus
         * making it accessible. If the parent closes the connection instead, leave everything locked
         * down. */
        l = loop_read(c->commit_fd, &b, sizeof(b), /* do_poll= */ false);
        if (l < 0)
                return log_error_errno(l, "Failed to read commit notification: %m");
        if (l == 0)
                return log_debug_errno(SYNTHETIC_ERRNO(ECANCELED),
                                       "Unpacked archive was not committed, leaving it inaccessible.");
        if (b != TAR_X_COMMIT_BYTE)
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Unexpected commit notification 0x%02x, leaving unpacked archive inaccessible.", b);

        return 0;
}

int import_fork_tar_x(
                int tree_fd,
                int userns_fd,
                mode_t root_mode,
                mode_t implicit_dir_mode,
                PidRef *ret_pid,
                int *ret_commit_fd) {
        int r;

        assert(tree_fd >= 0);
        assert(ret_pid);
        assert(ret_commit_fd);

        r = dlopen_libarchive(LOG_ERR);
        if (r < 0)
                return r;

        /* Add the #if guard here to suppress a test-dlopen-note.py failure. If libarchive support is
         * disabled, dlopen_libarchive() above fails, so this code is never reached. However, without
         * the #if guard, the dlopen_libacl symbol would still end up in the final executable, and the
         * resulting missing dlopen note would trigger the test failure. */
#if HAVE_LIBARCHIVE
        (void) dlopen_libacl(LOG_DEBUG);
#endif

        TarFlags flags =
                (userns_fd >= 0 ? TAR_SQUASH_UIDS_ABOVE_64K|TAR_SKIP_DEVICE_NODES : 0) |
                (mac_selinux_use() ? TAR_SELINUX : 0);

        _cleanup_close_pair_ int pipefd[2] = EBADF_PAIR;
        if (pipe2(pipefd, O_CLOEXEC) < 0)
                return log_error_errno(errno, "Failed to create pipe for tar: %m");

        (void) fcntl(pipefd[0], F_SETPIPE_SZ, COMPRESS_PIPE_BUFFER_SIZE);

        /* The parent uses this to tell the child that the archive has been verified, see
         * tar_x_wait_for_commit() */
        _cleanup_close_pair_ int commit_pair[2] = EBADF_PAIR;
        r = xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, commit_pair);
        if (r < 0)
                return log_error_errno(r, "Failed to create commit socket pair for tar: %m");

        r = pidref_safe_fork_full(
                        "tar-x",
                        /* stdio_fds= */ NULL,
                        (int[]) { tree_fd, pipefd[0], commit_pair[1], userns_fd }, userns_fd >= 0 ? 4 : 3,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_REOPEN_LOG,
                        ret_pid);
        if (r < 0)
                return r;
        if (r == 0) {
                static const uint64_t retain =
                        (1ULL << CAP_CHOWN) |
                        (1ULL << CAP_FOWNER) |
                        (1ULL << CAP_FSETID) |
                        (1ULL << CAP_MKNOD) |
                        (1ULL << CAP_SETFCAP) |
                        (1ULL << CAP_DAC_OVERRIDE) |
                        (1ULL << CAP_DAC_READ_SEARCH);

                /* Child */

                if (userns_fd >= 0) {
                        r = detach_mount_namespace_userns(userns_fd);
                        if (r < 0) {
                                log_error_errno(r, "Failed to join user namespace: %m");
                                _exit(EXIT_FAILURE);
                        }
                }

                if (unshare(CLONE_NEWNET) < 0)
                        log_debug_errno(errno, "Failed to lock tar into network namespace, ignoring: %m");

                r = capability_bounding_set_drop(retain, /* right_now= */ true);
                if (r < 0)
                        log_debug_errno(r, "Failed to drop capabilities, ignoring: %m");

                r = proc_set_nnp();
                if (r < 0)
                        log_warning_errno(r, "Failed to enable PR_SET_NO_NEW_PRIVS, ignoring: %m");

                TarCommitContext c = {
                        .input_fd = pipefd[0],
                        .commit_fd = commit_pair[1],
                };

                if (tar_x_full(pipefd[0], tree_fd, flags, root_mode, implicit_dir_mode, tar_x_wait_for_commit, &c) < 0)
                        _exit(EXIT_FAILURE);

                _exit(EXIT_SUCCESS);
        }

        *ret_commit_fd = TAKE_FD(commit_pair[0]);
        return TAKE_FD(pipefd[1]);
}

int import_tar_x_commit(PidRef *pid, int *commit_fd) {
        int r;

        assert(pid);
        assert(commit_fd);

        /* Tells the child forked off by import_fork_tar_x() that the archive has been verified, and that
         * it may now finish unpacking, then waits for it to exit. Before this is called, the unpacked tree
         * remains inaccessible to anyone but us. Call this only after closing the input pipe. */

        if (!pidref_is_set(pid))
                return 0;

        /* If this fails the child likely died already, in which case we'll learn why below */
        if (send(*commit_fd, &(const uint8_t) { TAR_X_COMMIT_BYTE }, 1, MSG_NOSIGNAL) < 0)
                log_debug_errno(errno, "Failed to send commit notification to tar, ignoring: %m");

        *commit_fd = safe_close(*commit_fd);

        r = pidref_wait_for_terminate_and_check("tar", pid, WAIT_LOG);
        if (r < 0)
                return r;

        pidref_done(pid);
        if (r != EXIT_SUCCESS)
                return -EPROTO;

        return 0;
}

int import_make_tree(
                const char *path,
                const char *quota_parent,
                ImportFlags flags,
                int *userns_fd,
                int *ret_tree_fd,
                mode_t *ret_root_mode) {

        _cleanup_close_ int tree_fd = -EBADF;
        mode_t root_mode = 0755;
        int r;

        assert(path);
        assert(userns_fd);
        assert(ret_tree_fd);
        assert(ret_root_mode);

        /* Creates the directory (or subvolume) to unpack a tar archive into. It's always created with access
         * mode 0700, so that nothing below it is accessible before the archive has been verified, see
         * tar_x_full(). The access mode to apply afterwards, if the archive carries none for its root, is
         * returned in ret_root_mode. We use a fixed mode for that, independent of the umask, so that the
         * resulting tree is the same regardless of the context we run in. */

        if (FLAGS_SET(flags, IMPORT_FOREIGN_UID)) {
                r = import_make_foreign_userns(userns_fd);
                if (r < 0)
                        return r;

                _cleanup_(sd_varlink_unrefp) sd_varlink *mountfsd_link = NULL;
                r = mountfsd_connect(&mountfsd_link);
                if (r < 0)
                        return log_error_errno(r, "Failed to connect to mountfsd: %m");

                _cleanup_close_ int directory_fd = -EBADF;
                r = mkdir_foreign(path, 0700, &directory_fd);
                if (r < 0)
                        return log_error_errno(r, "Failed to make foreign UID range owned directory: %m");

                r = mountfsd_mount_directory_fd(
                                mountfsd_link,
                                directory_fd,
                                *userns_fd,
                                DISSECT_IMAGE_FOREIGN_UID,
                                &tree_fd);
                if (r < 0)
                        return log_error_errno(r, "Failed to mount directory via mountfsd: %m");
        } else {
                if (FLAGS_SET(flags, IMPORT_BTRFS_SUBVOL))
                        r = btrfs_subvol_make_fallback(AT_FDCWD, path, 0700);
                else
                        r = RET_NERRNO(mkdir(path, 0700));
                if (r == -EEXIST && FLAGS_SET(flags, IMPORT_DIRECT)) {
                        /* EEXIST is OK if in direct mode, but not otherwise, because in that case our
                         * temporary path collided. If the directory exists already we keep its access mode
                         * if the archive carries none. (Note that a pre-existing directory should have
                         * access mode 0700 already, so that nobody can access the unverified contents.) */
                        root_mode = MODE_INVALID;
                        r = 0;
                }
                if (r < 0)
                        return log_error_errno(r, "Failed to create directory/subvolume %s: %m", path);
                if (r > 0 && FLAGS_SET(flags, IMPORT_BTRFS_QUOTA)) { /* actually btrfs subvol */
                        if (quota_parent)
                                (void) import_assign_pool_quota_and_warn(quota_parent);
                        (void) import_assign_pool_quota_and_warn(path);
                }

                tree_fd = xopenat(AT_FDCWD, path, O_DIRECTORY|O_NOFOLLOW);
                if (tree_fd < 0)
                        return log_error_errno(tree_fd, "Failed to open '%s': %m", path);
        }

        *ret_tree_fd = TAKE_FD(tree_fd);
        *ret_root_mode = root_mode;
        return 0;
}

int import_fork_tar_c(int tree_fd, int userns_fd, PidRef *ret_pid) {
        int r;

        assert(tree_fd >= 0);
        assert(ret_pid);

        r = dlopen_libarchive(LOG_ERR);
        if (r < 0)
                return r;

        /* Add the #if guard here to suppress a test-dlopen-note.py failure. See the comment in
         * import_fork_tar_x() above. */
#if HAVE_LIBARCHIVE
        (void) dlopen_libacl(LOG_DEBUG);
#endif

        TarFlags flags =
                (userns_fd >= 0 ? TAR_SQUASH_UIDS_ABOVE_64K : 0) |
                (mac_selinux_use() ? TAR_SELINUX : 0);

        _cleanup_close_pair_ int pipefd[2] = EBADF_PAIR;
        if (pipe2(pipefd, O_CLOEXEC) < 0)
                return log_error_errno(errno, "Failed to create pipe for tar: %m");

        (void) fcntl(pipefd[0], F_SETPIPE_SZ, COMPRESS_PIPE_BUFFER_SIZE);

        r = pidref_safe_fork_full(
                        "tar-c",
                        /* stdio_fds= */ NULL,
                        (int[]) { tree_fd, pipefd[1], userns_fd }, userns_fd >= 0 ? 3 : 2,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_REOPEN_LOG,
                        ret_pid);
        if (r < 0)
                return r;
        if (r == 0) {
                static const uint64_t retain = (1ULL << CAP_DAC_OVERRIDE);

                /* Child */

                if (userns_fd >= 0) {
                        r = detach_mount_namespace_userns(userns_fd);
                        if (r < 0) {
                                log_error_errno(r, "Failed to join user namespace: %m");
                                _exit(EXIT_FAILURE);
                        }
                }

                if (unshare(CLONE_NEWNET) < 0)
                        log_debug_errno(errno, "Failed to lock tar into network namespace, ignoring: %m");

                /* Allocate the hardlink db before dropping privileges: it lives on a tmpfs superblock of our
                 * own, which needs CAP_SYS_ADMIN to set up. Doing it later would leave tar_c() to fall back
                 * to a directory in /var/tmp/, which is refused for the transient UID range we run under
                 * here, and would leave transient owned inodes behind on a persistent file system if it
                 * weren't. */
                _cleanup_close_ int hardlink_db_fd = tar_hardlink_db_new();
                if (hardlink_db_fd < 0)
                        log_debug_errno(hardlink_db_fd, "Failed to allocate hardlink db, ignoring: %m");

                r = capability_bounding_set_drop(retain, /* right_now= */ true);
                if (r < 0)
                        log_debug_errno(r, "Failed to drop capabilities, ignoring: %m");

                r = proc_set_nnp();
                if (r < 0)
                        log_warning_errno(r, "Failed to enable PR_SET_NO_NEW_PRIVS, ignoring: %m");

                if (tar_c(tree_fd, pipefd[1], /* filename= */ NULL, hardlink_db_fd, flags) < 0)
                        _exit(EXIT_FAILURE);

                _exit(EXIT_SUCCESS);
        }

        return TAKE_FD(pipefd[0]);
}

int import_mangle_os_tree_fd(int tree_fd, int userns_fd, ImportFlags flags) {
        _cleanup_free_ char *child = NULL, *t = NULL, *joined = NULL;
        _cleanup_closedir_ DIR *d = NULL, *cd = NULL;
        struct dirent *dent;
        struct stat st;
        int r;

        assert(tree_fd >= 0);

        if (FLAGS_SET(flags, IMPORT_FOREIGN_UID) && userns_fd >= 0)
                return import_mangle_os_tree_fd_foreign(tree_fd, userns_fd);

        /* Some tarballs contain a single top-level directory that contains the actual OS directory tree. Try to
         * recognize this, and move the tree one level up. */

        _cleanup_free_ char *path = NULL;
        r = fd_get_path(tree_fd, &path);
        if (r < 0)
                return log_error_errno(r, "Failed to determine path of fd: %m");

        r = fd_is_os_tree(tree_fd);
        if (r < 0)
                return log_error_errno(r, "Failed to determine whether '%s' is an OS tree: %m", path);
        if (r > 0) {
                log_debug("Directory tree '%s' is a valid OS tree.", path);
                return 0;
        }

        log_debug("Directory tree '%s' is not recognizable as OS tree, checking whether to rearrange it.", path);

        d = xopendirat(tree_fd, /* path= */ NULL, /* flags= */ 0);
        if (!d)
                return log_error_errno(errno, "Failed to open directory '%s': %m", path);

        errno = 0;
        dent = readdir_no_dot(d);
        if (!dent) {
                if (errno != 0)
                        return log_error_errno(errno, "Failed to iterate through directory '%s': %m", path);

                log_debug("Directory '%s' is empty, leaving it as it is.", path);
                return 0;
        }

        child = strdup(dent->d_name);
        if (!child)
                return log_oom();

        errno = 0;
        dent = readdir_no_dot(d);
        if (dent) {
                log_debug("Directory '%s' does not look like an OS tree, and has multiple children, leaving as it is.", path);
                return 0;
        } else if (errno != 0)
                return log_error_errno(errno, "Failed to iterate through directory '%s': %m", path);

        _cleanup_close_ int child_fd = xopenat(dirfd(d), child, O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK);
        if (child_fd < 0) {
                if (IN_SET(child_fd, -ENOTDIR, -ELOOP)) {
                        log_debug_errno(child_fd, "Child '%s' of directory '%s' is not a directory, leaving things as they are.", child, path);
                        return 0;
                }

                return log_debug_errno(child_fd, "Failed to open file '%s/%s': %m", path, child);
        }

        if (fstat(child_fd, &st) < 0)
                return log_debug_errno(errno, "Failed to stat file '%s/%s': %m", path, child);

        joined = path_join(path, child);
        if (!joined)
                return log_oom();

        r = fd_is_os_tree(child_fd);
        if (r < 0)
                return log_error_errno(r, "Failed to determine whether '%s' is an OS tree: %m", joined);
        if (r == 0) {
                log_debug("Neither '%s' nor '%s' is a valid OS tree, leaving them as they are.", path, joined);
                return 0;
        }

        /* Nice, we have checked now:
         *
         * 1. The top-level directory does not qualify as OS tree
         * 1. The top-level directory only contains one item
         * 2. That item is a directory
         * 3. And that directory qualifies as OS tree
         *
         * Let's now rearrange things, moving everything in the inner directory one level up */

        cd = take_fdopendir(&child_fd);
        if (!cd)
                return log_error_errno(errno, "Can't open directory '%s': %m", joined);

        log_info("Rearranging '%s', moving OS tree one directory up.", joined);

        /* Let's rename the child to an unguessable name so that we can be sure all files contained in it can be
         * safely moved up and won't collide with the name. */
        r = tempfn_random(child, /* extra= */ NULL, &t);
        if (r < 0)
                return log_oom();
        r = rename_noreplace(dirfd(d), child, dirfd(d), t);
        if (r < 0)
                return log_error_errno(r, "Unable to rename '%s' to '%s/%s': %m", joined, path, t);

        FOREACH_DIRENT_ALL(de, cd, return log_error_errno(errno, "Failed to iterate through directory '%s': %m", joined)) {
                if (dot_or_dot_dot(de->d_name))
                        continue;

                r = rename_noreplace(dirfd(cd), de->d_name, dirfd(d), de->d_name);
                if (r < 0)
                        return log_error_errno(r, "Unable to move '%s/%s/%s' to '%s/%s': %m", path, t, de->d_name, path, de->d_name);
        }

        if (unlinkat(dirfd(d), t, AT_REMOVEDIR) < 0)
                return log_error_errno(errno, "Failed to remove temporary directory '%s/%s': %m", path, t);

        r = futimens(dirfd(d), (struct timespec[2]) { st.st_atim, st.st_mtim });
        if (r < 0)
                log_debug_errno(errno, "Failed to adjust top-level timestamps '%s', ignoring: %m", path);

        r = fchmod_and_chown(dirfd(d), st.st_mode, st.st_uid, st.st_gid);
        if (r < 0)
                return log_error_errno(r, "Failed to adjust top-level directory mode/ownership '%s': %m", path);

        log_info("Successfully rearranged OS tree.");
        return 0;
}

int import_mangle_os_tree(const char *path, int userns_fd, ImportFlags flags) {
        assert(path);

        _cleanup_close_ int fd = xopenat(AT_FDCWD, path, O_DIRECTORY|O_PATH);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open '%s': %m", path);

        return import_mangle_os_tree_fd(fd, userns_fd, flags);
}

int import_mangle_os_tree_fd_foreign(
                int tree_fd,
                int userns_fd) {

        int r;

        assert(tree_fd >= 0);
        assert(userns_fd >= 0);

        r = pidref_safe_fork_full(
                        "mangle-tree",
                        /* stdio_fds= */ NULL,
                        (int[]) { userns_fd, tree_fd }, 2,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_REOPEN_LOG|FORK_WAIT,
                        /* ret= */ NULL);
        if (r < 0)
                return r;
        if (r == 0) {
                /* child */

                r = namespace_enter(
                                /* pidns_fd= */ -EBADF,
                                /* mntns_fd= */ -EBADF,
                                /* netns_fd= */ -EBADF,
                                userns_fd,
                                /* root_fd= */ -EBADF);
                if (r < 0) {
                        log_error_errno(r, "Failed to join user namespace: %m");
                        _exit(EXIT_FAILURE);
                }

                r = import_mangle_os_tree_fd(tree_fd, /* userns_fd= */ -EBADF, /* flags= */ 0);
                if (r < 0) {
                        log_error_errno(r, "Failed to mangle OS tree in foreign UID mode: %m");
                        _exit(EXIT_FAILURE);
                }

                _exit(EXIT_SUCCESS);
        }

        return 0;

}

bool import_validate_local(const char *name, ImportFlags flags) {

        /* By default we insist on a valid hostname for naming images. But optionally we relax that, in which
         * case it can be any path name */

        if (FLAGS_SET(flags, IMPORT_DIRECT))
                return path_is_valid(name);

        return image_name_is_valid(name);
}

static int interrupt_signal_handler(sd_event_source *s, const struct signalfd_siginfo *si, void *userdata) {
        log_notice("Transfer aborted.");
        sd_event_exit(sd_event_source_get_event(s), EINTR);
        return 0;
}

int import_allocate_event_with_signals(sd_event **ret) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        int r;

        assert(ret);

        r = sd_event_default(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate event loop: %m");

        (void) sd_event_add_signal(event, /* ret= */ NULL, SIGTERM|SD_EVENT_SIGNAL_PROCMASK, interrupt_signal_handler,  /* userdata= */ NULL);
        (void) sd_event_add_signal(event, /* ret= */ NULL, SIGINT|SD_EVENT_SIGNAL_PROCMASK, interrupt_signal_handler, /* userdata= */ NULL);

        *ret = TAKE_PTR(event);
        return 0;
}

int import_make_foreign_userns(int *userns_fd) {
        assert(userns_fd);

        if (*userns_fd >= 0)
                return 0;

        *userns_fd = nsresource_allocate_userns(
                        /* vl= */ NULL,
                        /* name= */ NULL,
                        NSRESOURCE_UIDS_64K); /* allocate 64K users */
        if (*userns_fd < 0)
                return log_error_errno(*userns_fd, "Failed to allocate transient user namespace: %m");

        return 1;
}

int import_remove_tree(const char *path, int *userns_fd, ImportFlags flags) {
        int r;

        assert(path);
        assert(userns_fd);

        /* Try the userns dance first, to remove foreign UID range owned trees */
        if (FLAGS_SET(flags, IMPORT_FOREIGN_UID)) {
                r = import_make_foreign_userns(userns_fd);
                if (r < 0)
                        return r;

                (void) remove_tree_foreign(path, *userns_fd);
        }

        r = rm_rf(path, REMOVE_ROOT|REMOVE_PHYSICAL|REMOVE_SUBVOLUME|REMOVE_MISSING_OK|REMOVE_CHMOD);
        if (r < 0)
                return log_error_errno(r, "Failed to remove '%s': %m", path);

        return 0;
}

int import_zero_fill(int fd, uint64_t offset, uint64_t size_max, uint64_t skip) {
        int r;

        assert(fd >= 0);
        assert(offset != UINT64_MAX);
        assert(size_max != UINT64_MAX);

        /* Fill up whatever is left of the destination range (i.e. the range starting at 'offset' and
         * 'size_max' bytes long, minus the first 'skip' bytes we already wrote) with zeroes, so that no
         * remnants of previous, larger contents survive after our data. */

        if (skip > size_max)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Number of bytes to skip larger than maximum size of destination range.");
        if (offset > UINT64_MAX - skip)
                return log_error_errno(SYNTHETIC_ERRNO(EOVERFLOW), "Destination offset overflows.");

        r = blockdev_zero_out(fd, offset + skip, size_max - skip);
        if (r < 0)
                return log_error_errno(r, "Failed to fill up destination with zeroes: %m");

        return 0;
}

void import_digest_init(ImportDigest *d, const struct iovec *expected) {
        assert(d);

        /* If 'expected' is NULL or empty, verification is turned off */

        *d = (ImportDigest) {
                .enabled = iovec_is_set(expected),
        };

        if (d->enabled) {
                assert(expected->iov_len == sizeof(d->expected));
                memcpy(d->expected, expected->iov_base, sizeof(d->expected));
        }

        import_digest_reset(d);
}

void import_digest_reset(ImportDigest *d) {
        assert(d);

        if (d->enabled)
                sha256_init_ctx(&d->ctx);
}

void import_digest_update(ImportDigest *d, const void *p, size_t sz) {
        assert(d);
        assert(p || sz == 0);

        if (d->enabled)
                sha256_process_bytes(p, sz, &d->ctx);
}

int import_digest_verify(ImportDigest *d) {
        uint8_t digest[SHA256_DIGEST_SIZE];

        assert(d);

        if (!d->enabled)
                return 0;

        sha256_finish_ctx(&d->ctx, digest);

        if (memcmp(digest, d->expected, sizeof(digest)) != 0) {
                _cleanup_free_ char *h = hexmem(digest, sizeof(digest)), *e = hexmem(d->expected, sizeof(d->expected));

                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "SHA256 digest of decoded data (%s) does not match expected digest (%s), refusing.",
                                       strna(h), strna(e));
        }

        log_debug("SHA256 digest of decoded data matches expected digest.");
        return 0;
}

int import_parse_sha256_argument(const char *option, const char *s, struct iovec *checksum) {
        uint8_t digest[SHA256_DIGEST_SIZE];
        int r;

        assert(option);
        assert(s);
        assert(checksum);

        /* Parses a SHA256 digest in hexadecimal notation. An empty string resets the setting. */

        if (isempty(s)) {
                iovec_done(checksum);
                return 0;
        }

        r = parse_sha256(s, digest);
        if (r < 0)
                return log_error_errno(r, "Failed to parse %s argument, 64 hexadecimal characters expected: %s", option, s);

        r = iovec_done_and_memdup(checksum, &IOVEC_MAKE(digest, sizeof(digest)));
        if (r < 0)
                return log_oom();

        return 0;
}

int import_parse_compression_argument(const char *option, const char *s, Compression *ret) {
        assert(option);
        assert(s);
        assert(ret);

        /* Parses the argument of a --compression= switch: "auto" selects detection from the data (i.e.
         * _COMPRESSION_INVALID), otherwise the algorithm by name, including "none". */

        if (streq(s, "auto")) {
                *ret = _COMPRESSION_INVALID;
                return 0;
        }

        /* The string table calls COMPRESSION_NONE "uncompressed" (for importd compatibility), accept the
         * more natural "none" too. */
        Compression c = streq(s, "none") ? COMPRESSION_NONE : compression_from_string_harder(s);
        if (c < 0)
                return log_error_errno(c, "Failed to parse %s argument, unknown compression algorithm: %s", option, s);
        if (!compression_supported(c))
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Compression algorithm specified in %s argument not supported: %s", option, s);

        *ret = c;
        return 0;
}

/* Don't estimate anything in the first few seconds, the transfer rate is usually not settled yet then */
#define IMPORT_PROGRESS_ESTIMATE_SETTLE_USEC (3 * USEC_PER_SEC)

static usec_t import_progress_estimate_time_left(ImportProgress *p, usec_t n, uint64_t done, uint64_t total) {
        assert(p);

        /* Nothing to estimate if the total is not known or zero, or if we are done already */
        if (total == 0 || total == UINT64_MAX || done >= total)
                return USEC_INFINITY;

        double percent = (double) done * 100.0 / (double) total;

        if (p->estimate_start_usec == 0 || percent < p->estimate_start_percent) {
                /* First report (or progress went backwards for some reason): start counting from here. Note
                 * that we deliberately start counting at the first progress report, and not when the
                 * operation was started, so that any initial setup time is not taken into account. */
                p->estimate_start_usec = n;
                p->estimate_start_percent = percent;
                return USEC_INFINITY;
        }

        /* Wait until things settled a bit, both in time and in progress made, before giving any estimate. */
        usec_t elapsed = usec_sub_unsigned(n, p->estimate_start_usec);
        double progressed = percent - p->estimate_start_percent;
        if (elapsed < IMPORT_PROGRESS_ESTIMATE_SETTLE_USEC || progressed < 1.0)
                return USEC_INFINITY;

        /* Extrapolate based on the average rate since the first report, which is less jumpy than any
         * short-term rate, and adapts gracefully if things stall, since the rate decreases then. */
        double left = (double) elapsed * (100.0 - percent) / progressed;
        if (left >= (double) (USEC_INFINITY - 1))
                return USEC_INFINITY;

        return (usec_t) left;
}

static uint64_t import_progress_estimate_rate(ImportProgress *p, usec_t n, uint64_t done_bytes, uint64_t total_bytes) {
        assert(p);

        /* No rate if we don't know how many bytes were processed, or if we are done already */
        if (done_bytes == UINT64_MAX ||
            (total_bytes != UINT64_MAX && done_bytes >= total_bytes))
                return UINT64_MAX;

        if (p->rate_start_usec == 0 || done_bytes < p->rate_start_bytes) {
                /* First report (or the byte counter went backwards, e.g. because a download was restarted):
                 * start counting from here. */
                p->rate_start_usec = n;
                p->rate_start_bytes = done_bytes;
                return UINT64_MAX;
        }

        /* Same as for the time left: report the average rate since the first report, once things settled */
        usec_t elapsed = usec_sub_unsigned(n, p->rate_start_usec);
        if (elapsed < IMPORT_PROGRESS_ESTIMATE_SETTLE_USEC)
                return UINT64_MAX;

        double rate = (double) (done_bytes - p->rate_start_bytes) * (double) USEC_PER_SEC / (double) elapsed;
        if (rate >= (double) (UINT64_MAX - 1))
                return UINT64_MAX;

        return (uint64_t) rate;
}

void import_progress_update(
                ImportProgress *p,
                unsigned percent,
                uint64_t done,
                uint64_t total,
                uint64_t done_bytes,
                uint64_t total_bytes) {

        assert(p);

        usec_t n = now(CLOCK_MONOTONIC);

        /* The elapsed time is counted from the first progress report on */
        if (p->start_usec == 0)
                p->start_usec = n;

        p->percent = percent;
        p->time_elapsed = usec_sub_unsigned(n, p->start_usec);
        p->time_left = import_progress_estimate_time_left(p, n, done, total);
        p->done_bytes = done_bytes;
        p->total_bytes = total_bytes;
        p->bytes_per_sec = import_progress_estimate_rate(p, n, done_bytes, total_bytes);
}

void import_progress_notify(const ImportProgress *p) {
        assert(p);

        /* On the wire we send the time elapsed plus the estimated total time of the operation, rather than
         * the time left, so that both values remain meaningful on their own. This is purely informational,
         * hence if we run out of memory we just send the basics. */
        _cleanup_free_ char *extra = NULL;

        if (p->time_left != USEC_INFINITY)
                (void) strextendf(&extra, "\nX_IMPORT_TIME_TOTAL_USEC=" USEC_FMT, usec_add(p->time_elapsed, p->time_left));
        if (p->done_bytes != UINT64_MAX)
                (void) strextendf(&extra, "\nX_IMPORT_DONE_BYTES=%" PRIu64, p->done_bytes);
        if (p->total_bytes != UINT64_MAX)
                (void) strextendf(&extra, "\nX_IMPORT_TOTAL_BYTES=%" PRIu64, p->total_bytes);
        if (p->bytes_per_sec != UINT64_MAX)
                (void) strextendf(&extra, "\nX_IMPORT_BYTES_PER_SEC=%" PRIu64, p->bytes_per_sec);

        (void) sd_notifyf(/* unset_environment= */ false,
                          "X_IMPORT_PROGRESS=%u%%\n"
                          "X_IMPORT_TIME_ELAPSED_USEC=" USEC_FMT "%s",
                          p->percent, p->time_elapsed, strempty(extra));
}

char* import_progress_format(const ImportProgress *p) {
        assert(p);

        if (p->time_left == USEC_INFINITY && p->bytes_per_sec == UINT64_MAX)
                return NULL;

        /* Only show seconds granularity for the last hour, minutes are good enough otherwise */
        return strjoin(" (",
                       p->time_left != USEC_INFINITY ?
                                FORMAT_TIMESPAN(p->time_left, p->time_left >= USEC_PER_HOUR ? USEC_PER_MINUTE : USEC_PER_SEC) : "",
                       p->time_left != USEC_INFINITY ? " left" : "",
                       p->time_left != USEC_INFINITY && p->bytes_per_sec != UINT64_MAX ? ", " : "",
                       p->bytes_per_sec != UINT64_MAX ? FORMAT_BYTES(p->bytes_per_sec) : "",
                       p->bytes_per_sec != UINT64_MAX ? "/s" : "",
                       ")");
}

void import_progress_report(ImportProgress *p, const char *verb, uint64_t done_bytes, uint64_t total_bytes) {
        unsigned percent;

        assert(p);
        assert(verb);

        if (done_bytes >= total_bytes)
                percent = 100;
        else
                percent = (unsigned) ((done_bytes * UINT64_C(100)) / total_bytes);

        if (percent == p->percent)
                return;

        if (!ratelimit_below(&p->ratelimit))
                return;

        import_progress_update(p, percent, done_bytes, total_bytes, done_bytes, total_bytes);
        import_progress_notify(p);

        _cleanup_free_ char *suffix = import_progress_format(p);

        if (isatty_safe(STDERR_FILENO))
                (void) draw_progress_barf(
                                percent,
                                "%s %s/%s%s",
                                glyph(GLYPH_ARROW_RIGHT),
                                FORMAT_BYTES(done_bytes),
                                FORMAT_BYTES(total_bytes),
                                strempty(suffix));
        else
                log_info("%s %u%%%s.", verb, percent, strempty(suffix));
}
