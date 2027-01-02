/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/btrfs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "btrfs-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "label-util.h"
#include "path-util.h"
#include "string-util.h"

int btrfs_validate_subvolume_name(const char *name) {

        if (!filename_is_valid(name))
                return -EINVAL;

        if (strlen(name) > BTRFS_SUBVOL_NAME_MAX)
                return -E2BIG;

        return 0;
}

static int extract_subvolume_name(const char *path, char **ret) {
        _cleanup_free_ char *fn = NULL;
        int r;

        assert(path);
        assert(ret);

        r = path_extract_filename(path, &fn);
        if (r < 0)
                return r;

        r = btrfs_validate_subvolume_name(fn);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(fn);
        return 0;
}

int btrfs_subvol_make_full_label(int dir_fd, const char *path, BtrfsSubvolMakeFlags flags, LabelContext *label_context) {
        struct btrfs_ioctl_vol_args args = {};
        _cleanup_free_ char *subvolume = NULL, *parent = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r, q;

        assert(wildcard_fd_is_valid(dir_fd));
        assert(!isempty(path));

        r = extract_subvolume_name(path, &subvolume);
        if (r < 0)
                return r;

        r = path_extract_directory(path, &parent);
        if (r < 0 && r != -EDESTADDRREQ) /* Propagate error, unless only a filename was specified, which is OK */
                return r;

        fd = xopenat(dir_fd, parent ?: ".", O_DIRECTORY|O_RDONLY);
        if (fd < 0)
                return fd;

        strncpy(args.name, subvolume, sizeof(args.name)-1);

        if (!FLAGS_SET(flags, BTRFS_SUBVOL_MAKE_LABEL))
                return RET_NERRNO(ioctl(fd, BTRFS_IOC_SUBVOL_CREATE, &args));

        /* Look up the label by the full path if we have it, like for the other inode types */
        r = label_ops_pre(path_is_absolute(path) ? AT_FDCWD : fd,
                          path_is_absolute(path) ? path : subvolume,
                          S_IFDIR,
                          label_context);
        if (r < 0)
                return r;

        r = RET_NERRNO(ioctl(fd, BTRFS_IOC_SUBVOL_CREATE, &args));
        q = label_ops_post(fd, subvolume, /* created= */ r >= 0, label_context);
        if (r < 0)
                return r;
        if (q < 0) {
                /* The subvolume is still empty, hence a simple rmdir() suffices to delete it (since kernel
                 * 4.18), and unlike BTRFS_IOC_SNAP_DESTROY it doesn't require privileges. */
                (void) unlinkat(fd, subvolume, AT_REMOVEDIR);
                return q;
        }

        return 0;
}

int btrfs_subvol_make_fallback(int dir_fd, const char *path, mode_t mode) {
        mode_t old, combined;
        int r;

        assert(path);

        /* Let's work like mkdir(), i.e. take the specified mode, and mask it with the current umask. */
        old = umask(~mode);
        combined = old | ~mode;
        if (combined != ~mode)
                umask(combined);
        r = btrfs_subvol_make(dir_fd, path);
        umask(old);

        if (r >= 0)
                return 1; /* subvol worked */
        if (!ERRNO_IS_NOT_SUPPORTED(r))
                return r;

        if (mkdirat(dir_fd, path, mode) < 0)
                return -errno;

        return 0; /* plain directory */
}
