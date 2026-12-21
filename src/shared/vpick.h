/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/stat.h>

#include "architecture.h"
#include "forward.h"

/* The maximum number of entries of a .v/ directory (or of its manifest) we are willing to process. If there
 * are more, the pick fails, to keep resource usage bounded. */
#define PICK_ENTRIES_MAX 65536U

typedef enum PickFlags {
        PICK_ARCHITECTURE         = 1 << 0, /* Look for an architecture suffix */
        PICK_TRIES                = 1 << 1, /* Look for tries left/tries done counters */
        PICK_RESOLVE              = 1 << 2, /* Return the fully resolved (chased) path, rather than the path to the entry */
        PICK_IGNORE_XATTR_MATCH   = 1 << 3, /* Don't skip entries whose "user.uapi.match_…" xattrs don't match the system */
        PICK_UAPI16_MANIFEST      = 1 << 4, /* If the .v/ directory contains a "Uapi16Manifest" file, enumerate only its entries (complete or not) */
        PICK_UAPI16_MANIFEST_AUTO = 1 << 5, /* Same, but only if the .v/ directory is located on FAT/exFAT */
} PickFlags;

typedef struct PickFilter {
        uint32_t type_mask;           /* A mask of 1U << DT_REG, 1U << DT_DIR, … */
        const char *basename;         /* Can be overridden by search pattern */
        const char *version;
        Architecture architecture;
        const char *suffix;           /* Can be overridden by search pattern */
} PickFilter;

typedef struct PickResult {
        char *path;
        int fd; /* O_PATH */
        struct stat st;
        char *version;
        Architecture architecture;
        unsigned tries_left;
        unsigned tries_done;
} PickResult;

#define PICK_RESULT_NULL                                \
        (const PickResult) {                            \
                .fd = -EBADF,                           \
                .st.st_mode = MODE_INVALID,             \
                .architecture = _ARCHITECTURE_INVALID,  \
                .tries_left = UINT_MAX,                 \
                .tries_done = UINT_MAX,                 \
        }

#define TAKE_PICK_RESULT(pick) TAKE_GENERIC(pick, PickResult, PICK_RESULT_NULL)

void pick_result_done(PickResult *p);

int pick_result_compare(const PickResult *a, const PickResult *b, PickFlags flags);

int path_pick(const char *root_path,
              int root_fd,
              int dir_fd,
              const char *path,
              const PickFilter filters[],
              size_t n_filters,
              const char *match_root,
              PickFlags flags,
              PickResult *ret);

int path_pick_update_warn(
                char **path,
                const PickFilter filters[],
                size_t n_filters,
                PickFlags flags,
                PickResult *ret_result);

int path_uses_vpick(const char *path);

extern const PickFilter pick_filter_image_raw[1];
extern const PickFilter pick_filter_image_dir[1];
extern const PickFilter pick_filter_image_mstack[1];

#define pick_filter_image_any (const PickFilter[]) {    \
        pick_filter_image_raw[0],                       \
        pick_filter_image_mstack[0],                    \
        pick_filter_image_dir[0],                       \
}
