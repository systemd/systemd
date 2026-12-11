/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "btrfs-util.h"
#include "chattr-util.h"
#include "env-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "install-file.h"
#include "log.h"
#include "rm-rf.h"
#include "sync-util.h"
#include "time-util.h"

static int fs_make_very_read_only(int fd) {
        struct stat st;
        int r;

        assert(fd >= 0);

        /* Tries to make the specified fd "comprehensively" read-only. Primary use case for this is OS images,
         * i.e. either loopback files or larger directory hierarchies. Depending on the inode type and
         * backing file system this means something different:
         *
         * 1. If the fd refers to a btrfs subvolume we'll mark it read-only as a whole
         * 2. If the fd refers to any other directory we'll set the FS_IMMUTABLE_FL flag on it
         * 3. If the fd refers to a regular file we'll drop the w bits.
         * 4. If the fd refers to a block device, use BLKROSET to set read-only state
         *
         * You might wonder why not drop the x bits for directories. That's because we want to guarantee that
         * everything "inside" the image remains largely the way it is, in case you mount it. And since the
         * mode of the root dir of the image is pretty visible we don't want to modify it. btrfs subvol flags
         * and the FS_IMMUTABLE_FL otoh are much less visible. Changing the mode of regular files should be
         * OK though, since after all this is supposed to be used for disk images, i.e. the fs in the disk
         * image doesn't make the mode of the loopback file it is stored in visible. */

        if (fstat(fd, &st) < 0)
                return -errno;

        switch (st.st_mode & S_IFMT) {

        case S_IFDIR:
                if (btrfs_might_be_subvol(&st)) {
                        r = btrfs_subvol_set_read_only_fd(fd, true);
                        if (r >= 0)
                                return 0;
                        if (!ERRNO_IS_NEG_IOCTL_NOT_SUPPORTED(r))
                                return r;
                }

                r = chattr_fd(fd, FS_IMMUTABLE_FL, FS_IMMUTABLE_FL);
                if (r < 0)
                        return r;

                break;

        case S_IFREG:
                if ((st.st_mode & 0222) != 0)
                        if (fchmod(fd, st.st_mode & 07555) < 0)
                                return -errno;

                break;

        case S_IFBLK: {
                int ro = 1;

                if (ioctl(fd, BLKROSET, &ro) < 0)
                        return -errno;

                break;
        }

        default:
                return -EBADFD;
        }

        return 0;
}

static int unlinkat_maybe_dir(int dirfd, const char *pathname) {

        /* Invokes unlinkat() for regular files first, and if this fails with EISDIR tries again with
         * AT_REMOVEDIR */

        if (unlinkat(dirfd, pathname, 0) < 0) {
                if (errno != EISDIR)
                        return -errno;

                if (unlinkat(dirfd, pathname, AT_REMOVEDIR) < 0)
                        return -errno;
        }

        return 0;
}

static bool need_opath(InstallFileFlags flags) {
        /* Returns true when we need to pin the source file via an O_PATH fd */
        return (flags & (INSTALL_FSYNC|INSTALL_FSYNC_FULL|INSTALL_SYNCFS|INSTALL_READ_ONLY)) != 0;
}

int install_file_full(
                int source_atfd, const char *source_name, int source_fd,
                int target_atfd, const char *target_name,
                InstallFileFlags flags) {

        _cleanup_close_ int rofd = -EBADF;
        int r;

        /* Moves a file or directory tree into place, with some bells and whistles:
         *
         * 1. Optionally syncs before/after to ensure file installation can be used as barrier
         * 2. Optionally marks the file/directory read-only using fs_make_very_read_only()
         * 3. Optionally operates in replacing or in non-replacing mode.
         * 4. If it replaces will remove the old tree if needed.
         */

        assert(source_atfd >= 0 || source_atfd == AT_FDCWD);
        assert(source_name);
        assert(target_atfd >= 0 || target_atfd == AT_FDCWD);

        /* If target_name is specified as NULL no renaming takes place. Instead it is assumed the file is
         * already in place, and only the syncing/read-only marking shall be applied. Note that with
         * target_name=NULL and flags=0 this call is a NOP */

        if (need_opath(flags)) {
                _cleanup_close_ int pfd = -EBADF;
                struct stat st;

                /* Open an O_PATH fd for the source if we need to sync things or mark things read only. */

                if (source_fd < 0) {
                        pfd = xopenat(source_atfd, source_name, O_PATH|O_NOFOLLOW);
                        if (pfd < 0)
                                return pfd;
                        source_fd = pfd;
                }

                if (fstat(source_fd, &st) < 0)
                        return -errno;

                switch (st.st_mode & S_IFMT) {

                case S_IFREG: {
                        _cleanup_close_ int regfd = -EBADF;

                        regfd = fd_reopen(source_fd, O_RDONLY);
                        if (regfd < 0) {
                                if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                        return log_debug_errno(regfd, "Failed to open referenced inode: %m");

                                log_debug_errno(regfd, "Failed to open referenced inode, ignoring: %m");
                        } else {
                                if ((flags & (INSTALL_FSYNC_FULL|INSTALL_SYNCFS)) != 0)
                                        /* If this is just a regular file (as opposed to a fully populated
                                         * directory) let's downgrade INSTALL_SYNCFS to INSTALL_FSYNC_FULL,
                                         * after all this is going to be a single inode we install */
                                        r = fsync_full(regfd);
                                else if (flags & INSTALL_FSYNC)
                                        r = RET_NERRNO(fsync(regfd));
                                else
                                        r = 0;
                                if (r < 0) {
                                        if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                                return log_debug_errno(r, "Failed to sync source inode: %m");

                                        log_debug_errno(r, "Failed to sync source inode, ignoring: %m");
                                }

                                if (flags & INSTALL_READ_ONLY)
                                        rofd = TAKE_FD(regfd);
                        }

                        break;
                }

                case S_IFDIR: {
                        _cleanup_close_ int dfd = -EBADF;

                        dfd = fd_reopen(source_fd, O_RDONLY|O_DIRECTORY);
                        if (dfd < 0) {
                                if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                        return log_debug_errno(dfd, "Failed to open referenced inode: %m");

                                log_debug_errno(dfd, "Failed to open referenced inode, ignoring: %m");
                        } else {
                                if (flags & INSTALL_SYNCFS)
                                        r = RET_NERRNO(syncfs(dfd));
                                else if (flags & INSTALL_FSYNC_FULL)
                                        r = fsync_full(dfd);
                                else if (flags & INSTALL_FSYNC)
                                        r = RET_NERRNO(fsync(dfd));
                                else
                                        r = 0;
                                if (r < 0) {
                                        if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                                return log_debug_errno(r, "Failed to sync source inode: %m");

                                        log_debug_errno(r, "Failed to sync source inode, ignoring: %m");
                                }

                                if (flags & INSTALL_READ_ONLY)
                                        rofd = TAKE_FD(dfd);
                        }

                        break;
                }

                default:
                        /* Other inodes: char/block device inodes, fifos, symlinks, sockets don't need
                         * syncing themselves, as they only exist in the directory, and have no contents on
                         * disk */

                        if (target_name && (flags & (INSTALL_FSYNC_FULL|INSTALL_SYNCFS)) != 0) {
                                r = fsync_directory_of_file(source_fd);
                                if (r < 0) {
                                        if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                                return log_debug_errno(r, "Failed to sync source inode: %m");

                                        log_debug_errno(r, "Failed to sync source inode, ignoring: %m");
                                }
                        }

                        break;
                }
        }

        if (target_name) {
                /* Rename the file */

                if (flags & INSTALL_REPLACE) {
                        /* First, try a simple renamat(), maybe that's enough */
                        if (renameat(source_atfd, source_name, target_atfd, target_name) < 0) {
                                _cleanup_close_ int dfd = -EBADF;

                                if (!IN_SET(errno, EEXIST, ENOTDIR, ENOTEMPTY, EISDIR, EBUSY))
                                        return -errno;

                                /* Hmm, the target apparently existed already. Let's try to use
                                 * RENAME_EXCHANGE. But let's first open the inode if it's a directory, so
                                 * that we can later remove its contents if it's a directory. Why do this
                                 * before the rename()? Mostly because if we have trouble opening the thing
                                 * we want to know before we start actually modifying the file system.
                                 *
                                 * Note that we do not follow symlinks here: the rename operations below act
                                 * on the directory entry itself, hence if it is a symlink we must treat it
                                 * like any other non-directory inode, and not empty whatever it points to.
                                 * (Older kernels return ELOOP for O_DIRECTORY|O_NOFOLLOW on a symlink, newer
                                 * ones ENOTDIR.) */

                                dfd = xopenat(target_atfd, target_name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
                                if (dfd < 0 && !IN_SET(dfd, -ENOTDIR, -ELOOP))
                                        return dfd;

                                if (renameat2(source_atfd, source_name, target_atfd, target_name, RENAME_EXCHANGE) < 0) {

                                        if (!ERRNO_IS_NOT_SUPPORTED(errno) && errno != EINVAL)
                                                return -errno;

                                        /* The exchange didn't work, let's remove the target first, and try again */

                                        if (dfd >= 0)
                                                (void) rm_rf_children(TAKE_FD(dfd), REMOVE_PHYSICAL|REMOVE_SUBVOLUME|REMOVE_CHMOD, /* root_dev= */ NULL);

                                        r = unlinkat_maybe_dir(target_atfd, target_name);
                                        if (r < 0)
                                                return log_debug_errno(r, "Failed to remove target directory: %m");

                                        if (renameat(source_atfd, source_name, target_atfd, target_name) < 0)
                                                return -errno;
                                } else {
                                        /* The exchange worked, hence let's remove the source (i.e. the old target) */
                                        if (dfd >= 0)
                                                (void) rm_rf_children(TAKE_FD(dfd), REMOVE_PHYSICAL|REMOVE_SUBVOLUME|REMOVE_CHMOD, /* root_dev= */ NULL);

                                        r = unlinkat_maybe_dir(source_atfd, source_name);
                                        if (r < 0)
                                                return log_debug_errno(r, "Failed to remove replaced target directory: %m");
                                }
                        }
                } else {
                        r = rename_noreplace(source_atfd, source_name, target_atfd, target_name);
                        if (r < 0)
                                return r;
                }
        }

        if (rofd >= 0) {
                r = fs_make_very_read_only(rofd);
                if (r < 0) {
                        if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                return log_debug_errno(r, "Failed to make inode read-only: %m");

                        log_debug_errno(r, "Failed to make inode read-only, ignoring: %m");
                }
        }

        if ((flags & (INSTALL_FSYNC_FULL|INSTALL_SYNCFS)) != 0) {
                if (target_name)
                        r = fsync_parent_at(target_atfd, target_name);
                else
                        r = fsync_parent_at(source_atfd, source_name);
                if (r < 0) {
                        if (!FLAGS_SET(flags, INSTALL_GRACEFUL))
                                return log_debug_errno(r, "Failed to sync inode: %m");

                        log_debug_errno(r, "Failed to sync inode, ignoring: %m");
                }
        }

        return 0;
}

usec_t parse_source_date_epoch(void) {
        static usec_t cache;
        static bool cached = false;
        int r;

        if (cached)
                return cache;

        uint64_t t;
        r = secure_getenv_uint64("SOURCE_DATE_EPOCH", &t);
        if (r >= 0) {
                if (MUL_SAFE(&cache, t, USEC_PER_SEC)) {
                        cached = true;
                        return cache;
                }

                r = -ERANGE;
        }
        if (r != -ENXIO)
                log_debug_errno(r, "Failed to parse $SOURCE_DATE_EPOCH, ignoring: %m");

        cached = true;
        return (cache = USEC_INFINITY);
}

usec_t source_date_epoch_or_now(void) {
        usec_t epoch;

        epoch = parse_source_date_epoch();
        if (epoch != USEC_INFINITY)
                return epoch;

        return now(CLOCK_REALTIME);
}

int source_date_epoch_seconds(char **ret) {
        usec_t epoch;

        assert(ret);

        /* $SOURCE_DATE_EPOCH in seconds as *we* read it, or NULL if we have none. Tools we call parse the
         * variable themselves, so without this they would act on values we reject (unparsable, overflowing),
         * read differently (octal 017), or that secure_getenv() declines to look at under AT_SECURE. */

        epoch = parse_source_date_epoch();
        if (epoch == USEC_INFINITY) {
                *ret = NULL;
                return 0;
        }

        if (asprintf(ret, USEC_FMT, epoch / USEC_PER_SEC) < 0)
                return -ENOMEM;

        return 1;
}
