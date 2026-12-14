/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef enum TarFlags {
        TAR_SELINUX               = 1 << 0, /* Include SELinux xattr in tarball, or unpack it */
        TAR_SQUASH_UIDS_ABOVE_64K = 1 << 1, /* Squash UIDs/GIDs above 64K when packing/unpacking to the nobody user */
        TAR_OCI_WHITEOUTS         = 1 << 2, /* Turn OCI/aufs whiteout inodes into overlayfs whiteouts */
        TAR_SKIP_DEVICE_NODES     = 1 << 3, /* Skip character and block device nodes when unpacking */
} TarFlags;

/* Allocates a tmpfs superblock for tar_c() to keep its hardlink database in. Requires CAP_SYS_ADMIN in the
 * caller's user namespace, hence callers that drop privileges must do this first and pass the fd along. */
int tar_hardlink_db_new(void);

/* Invoked by tar_x_full() once everything below the root inode has been unpacked, but before the root inode's
 * own metadata (ownership, access mode, ACLs, xattrs, …) is applied. If this returns negative, unpacking is
 * aborted and the root inode's metadata is never applied. */
typedef int (*tar_x_commit_t)(void *userdata);

/* Unpacks the archive read from input_fd into the directory tree_fd.
 *
 * root_mode is the access mode to apply to the root inode if the archive carries no entry for it. If
 * MODE_INVALID, the root inode's original access mode is kept in that case.
 *
 * implicit_dir_mode is the access mode to apply to intermediary directories the archive carries no entry for
 * (i.e. a/ and a/b/ if the archive contains a/b/c only), and which do not exist yet. It is applied
 * independently of the umask.
 *
 * If a commit callback is specified, it is called before the root inode's own metadata is applied, which
 * allows the caller to validate the archive (for example, check its signature) before anything unpacked from
 * it becomes accessible to others. Callers should create the root inode with access mode 0700 for this to be
 * effective, and pass the intended access mode in root_mode. As a safety net, tar_x_full() also adjusts the
 * root inode's access mode to 0700 before unpacking anything if a commit callback is specified, but this
 * cannot help against other users that opened the directory before. Hence, if a pre-existing directory is
 * passed in it should already have access mode 0700. Note that if unpacking fails or the commit callback
 * fails, the root inode is left at access mode 0700. */
int tar_x_full(
                int input_fd,
                int tree_fd,
                TarFlags flags,
                mode_t root_mode,
                mode_t implicit_dir_mode,
                tar_x_commit_t commit,
                void *userdata);
static inline int tar_x(int input_fd, int tree_fd, TarFlags flags) {
        return tar_x_full(
                        input_fd,
                        tree_fd,
                        flags,
                        /* root_mode= */ MODE_INVALID,
                        /* implicit_dir_mode= */ 0755,
                        /* commit= */ NULL,
                        /* userdata= */ NULL);
}
int tar_c(int tree_fd, int output_fd, const char *filename, int hardlink_db_fd, TarFlags flags);
