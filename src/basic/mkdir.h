/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef enum MkdirFlags {
        MKDIR_FOLLOW_SYMLINK  = 1 << 0,
        MKDIR_IGNORE_EXISTING = 1 << 1,  /* Quietly accept a preexisting directory (or file) */
        MKDIR_WARN_MODE       = 1 << 2,  /* Log at LOG_WARNING when mode doesn't match */
        MKDIR_LABEL           = 1 << 3,  /* Apply MAC labels to the directories we create */
} MkdirFlags;

int mkdirat_full_label(int dir_fd, const char *path, mode_t mode, MkdirFlags flags, LabelContext *label_context);
static inline int mkdirat_full(int dir_fd, const char *path, mode_t mode, MkdirFlags flags) {
        return mkdirat_full_label(dir_fd, path, mode, flags, /* label_context= */ NULL);
}
static inline int mkdir_full(const char *path, mode_t mode, MkdirFlags flags) {
        return mkdirat_full(AT_FDCWD, path, mode, flags);
}

int mkdirat_safe(int dir_fd, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags);
static inline int mkdir_safe(const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags) {
        return mkdirat_safe(AT_FDCWD, path, mode, uid, gid, flags);
}
int mkdirat_parents_full_label(int dir_fd, const char *path, mode_t mode, MkdirFlags flags, LabelContext *label_context);
static inline int mkdirat_parents_full(int dir_fd, const char *path, mode_t mode, MkdirFlags flags) {
        return mkdirat_parents_full_label(dir_fd, path, mode, flags, /* label_context= */ NULL);
}
static inline int mkdir_parents_full(const char *path, mode_t mode, MkdirFlags flags) {
        return mkdirat_parents_full(AT_FDCWD, path, mode, flags);
}
static inline int mkdirat_parents(int dir_fd, const char *path, mode_t mode) {
        return mkdirat_parents_full(dir_fd, path, mode, /* flags= */ 0);
}
static inline int mkdir_parents(const char *path, mode_t mode) {
        return mkdirat_parents(AT_FDCWD, path, mode);
}
int mkdir_parents_safe(const char *prefix, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags);
int mkdir_p_full_label(const char *path, mode_t mode, MkdirFlags flags, LabelContext *label_context);
static inline int mkdir_p_full(const char *path, mode_t mode, MkdirFlags flags) {
        return mkdir_p_full_label(path, mode, flags, /* label_context= */ NULL);
}
static inline int mkdir_p(const char *path, mode_t mode) {
        return mkdir_p_full(path, mode, /* flags= */ 0);
}
int mkdir_p_safe(const char *prefix, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags);
int mkdir_p_root_full(const char *root, const char *p, uid_t uid, gid_t gid, mode_t m, usec_t ts, Hashmap *subvolumes);
static inline int mkdir_p_root(const char *root, const char *p, uid_t uid, gid_t gid, mode_t m) {
        return mkdir_p_root_full(root, p, uid, gid, m, USEC_INFINITY, /* subvolumes= */ NULL);
}
