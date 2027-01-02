/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef enum BtrfsSubvolFlags {
        BTRFS_SUBVOL_RO               = 1 << 0,
        BTRFS_SUBVOL_NODATACOW        = 1 << 1,
        _BTRFS_SUBVOL_FLAGS_MASK      = BTRFS_SUBVOL_NODATACOW|BTRFS_SUBVOL_RO,
        _BTRFS_SUBVOL_FLAGS_INVALID   = -EINVAL,
        _BTRFS_SUBVOL_FLAGS_ERRNO_MAX = -ERRNO_MAX, /* Ensure the whole errno range fits into this enum */
} BtrfsSubvolFlags;

int btrfs_validate_subvolume_name(const char *name);

typedef enum BtrfsSubvolMakeFlags {
        BTRFS_SUBVOL_MAKE_LABEL = 1 << 0,
} BtrfsSubvolMakeFlags;

int btrfs_subvol_make_full_label(int dir_fd, const char *path, BtrfsSubvolMakeFlags flags, LabelContext *label_context);
static inline int btrfs_subvol_make_full(int dir_fd, const char *path, BtrfsSubvolMakeFlags flags) {
        return btrfs_subvol_make_full_label(dir_fd, path, flags, /* label_context= */ NULL);
}
static inline int btrfs_subvol_make(int dir_fd, const char *path) {
        return btrfs_subvol_make_full(dir_fd, path, /* flags= */ 0);
}

int btrfs_subvol_make_fallback(int dir_fd, const char *path, mode_t mode);
