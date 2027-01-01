/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "dissect-image.h"
#include "fd-util.h"
#include "format-util.h"
#include "log.h"
#include "mkdir.h"
#include "mount-util.h"
#include "namespace-util.h"
#include "nsresource.h"
#include "stdio-util.h"
#include "user-util.h"
#include "vmspawn-userns.h"

static int mount_directory_privileged(int userns_fd, int directory_fd, uid_t source_uid, uid_t uid_range, int *ret_mount_fd) {
        int r;

        assert(userns_fd >= 0);
        assert(directory_fd >= 0);
        assert(ret_mount_fd);

        uid_t start;
        r = userns_get_base_uid(userns_fd, &start, /* ret_gid= */ NULL);
        if (r < 0)
                return log_debug_errno(r, "Failed to determine base UID of user namespace: %m");

        _cleanup_free_ char *map = asprintf_safe(UID_FMT " " UID_FMT " " UID_FMT, source_uid, start, uid_range);
        if (!map)
                return log_oom_debug();

        _cleanup_close_ int idmap_userns_fd = userns_acquire(map, map, /* setgroups_deny= */ true);
        if (idmap_userns_fd < 0)
                return log_debug_errno(idmap_userns_fd, "Failed to acquire user namespace for ID mapping: %m");

        _cleanup_close_ int mount_fd = open_tree_attr_with_fallback(
                        directory_fd,
                        /* path= */ NULL,
                        OPEN_TREE_CLONE,
                        &(struct mount_attr) {
                                .attr_set = MOUNT_ATTR_IDMAP,
                                .userns_fd = idmap_userns_fd,
                                .propagation = MS_PRIVATE,
                        });
        if (mount_fd < 0)
                return mount_fd;

        /* This also verifies that nsresourced permits write access to this kind of file system */
        r = nsresource_add_mount(/* vl= */ NULL, userns_fd, mount_fd);
        if (r < 0)
                return r;

        /* Make sure the place where the mount is attached later exists. (PID 1 creates it at boot, but it
         * might not be the systemd version we are.) */
        r = mkdir_p(COMMON_PREPARE_ROOTFS_MOUNT_PATH, 0555);
        if (r < 0)
                return log_debug_errno(r, "Failed to create '%s': %m", COMMON_PREPARE_ROOTFS_MOUNT_PATH);

        *ret_mount_fd = TAKE_FD(mount_fd);
        return 0;
}

int vmspawn_userns_mount_directory(int userns_fd, int directory_fd, uid_t source_uid, uid_t uid_range, int *ret_mount_fd) {
        assert(userns_fd >= 0);
        assert(directory_fd >= 0);
        assert(uid_is_valid(source_uid));
        assert(uid_range > 0);
        assert(ret_mount_fd);

        /* Acquires a detached mount of the specified directory that maps the specified range of UIDs/GIDs on
         * disk to the UIDs/GIDs of the user namespace, starting with root. If we are privileged we can do
         * this on our own for any range. If we are not, we have to ask mountfsd, which only maps our own UID,
         * and that only for our own directories. */

        if (geteuid() == 0)
                return mount_directory_privileged(userns_fd, directory_fd, source_uid, uid_range, ret_mount_fd);

        struct stat st;
        if (fstat(directory_fd, &st) < 0)
                return log_debug_errno(errno, "Failed to stat directory: %m");

        if (st.st_uid != geteuid() || source_uid != st.st_uid)
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM), "Directory is not owned by us, cannot map it into user namespace.");

        return mountfsd_mount_directory_fd(
                        /* vl= */ NULL,
                        directory_fd,
                        userns_fd,
                        /* flags= */ 0,  /* automatic mode, which maps our UID to root for our own directories */
                        ret_mount_fd);
}

int vmspawn_userns_attach_mount(int mount_fd) {
        assert(mount_fd >= 0);

        /* Attaches the mount to COMMON_PREPARE_ROOTFS_MOUNT_PATH. To be called in the child process, after
         * entering the user namespace and a new mount namespace. */

        if (move_mount(mount_fd, "", AT_FDCWD, COMMON_PREPARE_ROOTFS_MOUNT_PATH, MOVE_MOUNT_F_EMPTY_PATH) < 0)
                return log_error_errno(errno, "Failed to move mount file descriptor to '%s': %m", COMMON_PREPARE_ROOTFS_MOUNT_PATH);

        return 0;
}
