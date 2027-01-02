/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "alloc-util.h"
#include "btrfs-util.h"
#include "chase.h"
#include "errno-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "hashmap.h"
#include "label-util.h"
#include "log.h"
#include "mkdir.h"
#include "path-util.h"
#include "stat-util.h"
#include "string-util.h"
#include "time-util.h"
#include "user-util.h"

static int mkdirat_one(
                int dir_fd,
                const char *path,
                mode_t mode,
                int label_dir_fd,
                const char *label_path,
                MkdirFlags flags,
                LabelContext *label_context) {

        int r, q;

        assert(path);

        /* Creates a single directory. The label is looked up as if label_path below label_dir_fd was created,
         * or path below dir_fd if label_path is NULL. Only looks at MKDIR_LABEL in flags. */

        if (!FLAGS_SET(flags, MKDIR_LABEL))
                return RET_NERRNO(mkdirat(dir_fd, path, mode));

        if (!label_path) {
                label_dir_fd = dir_fd;
                label_path = path;
        }

        r = label_ops_pre(label_dir_fd, label_path, S_IFDIR, label_context);
        if (r < 0)
                return r;

        r = RET_NERRNO(mkdirat(dir_fd, path, mode));
        q = label_ops_post_full(
                        dir_fd,
                        path,
                        path_is_absolute(label_path) ? label_path : NULL,
                        /* created= */ r >= 0,
                        label_context);
        if (r < 0)
                return r;
        if (q < 0) {
                (void) unlinkat(dir_fd, path, AT_REMOVEDIR);
                return q;
        }

        return 0;
}

int mkdirat_full_label(int dir_fd, const char *path, mode_t mode, MkdirFlags flags, LabelContext *label_context) {
        assert((flags & ~MKDIR_LABEL) == 0); /* The other flags make no sense here */

        return mkdirat_one(dir_fd, path, mode, /* label_dir_fd= */ -EBADF, /* label_path= */ NULL, flags, label_context);
}

static int mkdirat_safe_internal(
                int dir_fd,
                const char *path,
                mode_t mode,
                uid_t uid,
                gid_t gid,
                MkdirFlags flags,
                LabelContext *label_context) {

        struct stat st;
        int r;

        assert(path);
        assert(mode != MODE_INVALID);

        r = mkdirat_one(dir_fd, path, mode, /* label_dir_fd= */ -EBADF, /* label_path= */ NULL, flags, label_context);
        if (r >= 0)
                return chmod_and_chown_at(dir_fd, path, mode, uid, gid);
        if (r != -EEXIST)
                return r;

        if (fstatat(dir_fd, path, &st, AT_SYMLINK_NOFOLLOW) < 0)
                return -errno;

        if ((flags & MKDIR_FOLLOW_SYMLINK) && S_ISLNK(st.st_mode)) {
                _cleanup_free_ char *p = NULL;

                r = chaseat(XAT_FDROOT, dir_fd, path, CHASE_NONEXISTENT, &p, /* ret_fd= */ NULL);
                if (r < 0)
                        return r;
                if (r == 0)
                        return mkdirat_safe_internal(dir_fd, p, mode, uid, gid,
                                                     flags & ~MKDIR_FOLLOW_SYMLINK, label_context);

                if (fstatat(dir_fd, p, &st, AT_SYMLINK_NOFOLLOW) < 0)
                        return -errno;
        }

        if (flags & MKDIR_IGNORE_EXISTING)
                return 0;

        if (!S_ISDIR(st.st_mode))
                return log_full_errno(flags & MKDIR_WARN_MODE ? LOG_WARNING : LOG_DEBUG, SYNTHETIC_ERRNO(ENOTDIR),
                                      "Path \"%s\" already exists and is not a directory, refusing.", path);

        if ((st.st_mode & ~mode & 0777) != 0)
                return log_full_errno(flags & MKDIR_WARN_MODE ? LOG_WARNING : LOG_DEBUG, SYNTHETIC_ERRNO(EEXIST),
                                      "Directory \"%s\" already exists, but has mode %04o that is too permissive (%04o was requested), refusing.",
                                      path, st.st_mode & 0777, mode);

        if ((uid_is_valid(uid) && st.st_uid != uid) ||
            (gid_is_valid(gid) && st.st_gid != gid))
                return log_full_errno(flags & MKDIR_WARN_MODE ? LOG_WARNING : LOG_DEBUG, SYNTHETIC_ERRNO(EEXIST),
                                      "Directory \"%s\" already exists, but is owned by "UID_FMT":"GID_FMT" (%s:%s was requested), refusing.",
                                      path, st.st_uid, st.st_gid, uid_is_valid(uid) ? FORMAT_UID(uid) : "-",
                                      gid_is_valid(gid) ? FORMAT_GID(gid) : "-");

        return 0;
}

int mkdirat_safe(int dir_fd, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags) {
        return mkdirat_safe_internal(dir_fd, path, mode, uid, gid, flags, /* label_context= */ NULL);
}

static int mkdirat_parents_internal(int dir_fd, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags, LabelContext *label_context) {
        const char *e = NULL;
        int r;

        assert(path);

        if (isempty(path))
                return 0;

        if (!path_is_safe(path))
                return -ENOTDIR;

        /* return immediately if directory exists */
        r = path_find_last_component(path, /* accept_dot_dot= */ false, &e, /* ret= */ NULL);
        if (r <= 0) /* r == 0 means path is equivalent to prefix. */
                return r;
        if (e == path)
                return 0;

        assert(e > path);
        assert(*e == '/');

        /* drop the last component */
        path = strndupa_safe(path, e - path);
        r = is_dir_at(dir_fd, path, /* follow= */ true);
        if (r > 0)
                return 0;
        if (r == 0)
                return -ENOTDIR;

        assert(mode != MODE_INVALID);

        _cleanup_close_ int fd = -EBADF;
        if (path_is_absolute(path)) {
                fd = xopenat(AT_FDCWD, "/", O_PATH|O_DIRECTORY);
                if (fd < 0)
                        return fd;
        }

        /* Create every parent directory in the path, except the last component, relative to its parent. Labels
         * are looked up under the path as it was passed in, absolute ones without /proc/self/fd/. */
        for (const char *p = path;;) {
                _cleanup_close_ int child = -EBADF;
                int parent = fd >= 0 ? fd : dir_fd;
                char *s;
                int n;

                n = path_find_first_component(&p, /* accept_dot_dot= */ false, (const char **) &s);
                if (n <= 0)
                        return n;

                assert(p);
                assert(s >= path);
                assert(IN_SET(s[n], '/', '\0'));

                s[n] = '\0';

                child = xopenat(parent, s, O_PATH|O_DIRECTORY|O_NOFOLLOW);
                if (child == -ENOENT) {
                        r = mkdirat_one(parent, s, mode, dir_fd, path, flags, label_context);
                        if (r < 0 && r != -EEXIST)
                                return r;

                        child = xopenat(parent, s, O_PATH|O_DIRECTORY|O_NOFOLLOW);
                        if (child >= 0 && r >= 0) {
                                r = fchmod_and_chown(child, mode, uid, gid);
                                if (r < 0)
                                        return r;
                        }
                }
                if (child == -ENOTDIR) {
                        /* A symlink or not a directory: deal with it by the path passed in, which its label is
                         * looked up under, then follow it like the kernel. A lookup by path fails after 40
                         * symlinks, so this stays O(d). */
                        r = mkdirat_safe_internal(dir_fd, path, mode, uid, gid, flags | MKDIR_IGNORE_EXISTING,
                                                  label_context);
                        if (r < 0 && r != -EEXIST)
                                return r;

                        if (isempty(p))
                                return 0;

                        child = xopenat(parent, s, O_PATH|O_DIRECTORY);
                }
                if (child < 0)
                        return child;

                s[n] = *p == '\0' ? '\0' : '/';
                close_and_replace(fd, child);
        }
}

static int mkdir_parents_internal(const char *prefix, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags, LabelContext *label_context) {
        _cleanup_close_ int fd = AT_FDCWD;
        const char *p;

        assert(path);

        if (prefix) {
                p = path_startswith_full(path, prefix, PATH_STARTSWITH_REFUSE_DOT_DOT);
                if (!p)
                        return -EINVAL;

                fd = xopenat(AT_FDCWD, prefix, O_PATH|O_DIRECTORY);
                if (fd < 0)
                        return fd;
        } else
                p = path;

        return mkdirat_parents_internal(fd, p, mode, uid, gid, flags, label_context);
}

int mkdirat_parents_full_label(int dir_fd, const char *path, mode_t mode, MkdirFlags flags, LabelContext *label_context) {
        return mkdirat_parents_internal(dir_fd, path, mode, UID_INVALID, GID_INVALID, flags, label_context);
}

int mkdir_parents_safe(const char *prefix, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags) {
        return mkdir_parents_internal(prefix, path, mode, uid, gid, flags, /* label_context= */ NULL);
}

static int mkdir_p_internal(const char *prefix, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags, LabelContext *label_context) {
        int r;

        /* Like mkdir -p */

        r = mkdir_parents_internal(prefix, path, mode, uid, gid, flags | MKDIR_FOLLOW_SYMLINK, label_context);
        if (r < 0)
                return r;

        if (!uid_is_valid(uid) && !gid_is_valid(gid) && (flags & ~MKDIR_LABEL) == 0) {
                r = mkdirat_full_label(AT_FDCWD, path, mode, flags, label_context);
                if (r < 0 && (r != -EEXIST || is_dir(path, /* follow= */ true) <= 0))
                        return r;
        } else {
                r = mkdirat_safe_internal(AT_FDCWD, path, mode, uid, gid, flags, label_context);
                if (r < 0 && r != -EEXIST)
                        return r;
        }

        return 0;
}

int mkdir_p_full_label(const char *path, mode_t mode, MkdirFlags flags, LabelContext *label_context) {
        return mkdir_p_internal(/* prefix= */ NULL, path, mode, UID_INVALID, GID_INVALID, flags, label_context);
}

int mkdir_p_safe(const char *prefix, const char *path, mode_t mode, uid_t uid, gid_t gid, MkdirFlags flags) {
        return mkdir_p_internal(prefix, path, mode, uid, gid, flags, /* label_context= */ NULL);
}

static int mkdir_p_root_subvolumes(const char *p, Hashmap *subvolumes, XOpenFlags **ret, size_t *ret_n) {
        _cleanup_free_ XOpenFlags *flags = NULL;
        const char *key;
        size_t n = 0;
        void *v;

        assert(p);
        assert(ret);
        assert(ret_n);

        /* The flags for each component of p, from the subvolumes that are p or one of its parents. They are
         * matched against p once, instead of looking up every prefix of p in the hashmap. */

        for (const char *q = p; path_find_first_component(&q, /* accept_dot_dot= */ true, /* ret= */ NULL) > 0;)
                n++;

        if (n > 0 && !hashmap_isempty(subvolumes)) {
                flags = new0(XOpenFlags, n);
                if (!flags)
                        return -ENOMEM;

                HASHMAP_FOREACH_KEY(v, key, subvolumes) {
                        size_t k = 0;

                        /* Component by component, like path_compare() in the hashmap */
                        if (!path_startswith_full(p, key, /* flags= */ 0))
                                continue;

                        for (const char *q = key; path_find_first_component(&q, /* accept_dot_dot= */ true, /* ret= */ NULL) > 0;)
                                k++;
                        if (k == 0)
                                continue;

                        flags[k - 1] = XO_SUBVOLUME;
                        if (FLAGS_SET(PTR_TO_INT(v), BTRFS_SUBVOL_NODATACOW))
                                flags[k - 1] |= XO_NOCOW;
                }
        }

        *ret = TAKE_PTR(flags);
        *ret_n = n;
        return 0;
}

static int mkdir_p_root_one(
                int dir_fd,
                const char *name,
                uid_t uid,
                gid_t gid,
                mode_t m,
                usec_t ts,
                XOpenFlags xopen_flags) {

        _cleanup_close_ int fd = xopenat_full(
                                dir_fd, name,
                                O_DIRECTORY|O_CREAT|O_EXCL|O_NOFOLLOW,
                                xopen_flags,
                                m);
        if (fd < 0)
                return fd;

        if ((uid_is_valid(uid) || gid_is_valid(gid)) && fchown(fd, uid, gid) < 0)
                return -errno;

        if (ts != USEC_INFINITY) {
                struct timespec tspec;
                timespec_store(&tspec, ts);

                if (futimens(dir_fd, (const struct timespec[2]) { TIMESPEC_OMIT, tspec }) < 0)
                        return -errno;

                if (futimens(fd, (const struct timespec[2]) { tspec, tspec }) < 0)
                        return -errno;
        }

        return TAKE_FD(fd);
}

int mkdir_p_root_full(const char *root, const char *p, uid_t uid, gid_t gid, mode_t m, usec_t ts, Hashmap *subvolumes) {
        _cleanup_free_ XOpenFlags *subvolume_flags = NULL;
        _cleanup_free_ char *pp = NULL, *bn = NULL;
        _cleanup_close_ int root_fd = XAT_FDROOT, dfd = -EBADF, fd = -EBADF;
        size_t n_components, i = 0;
        int r;

        assert(p);

        r = path_extract_directory(p, &pp);
        if (r == -EADDRNOTAVAIL)
                /* only root dir or "." was passed, i.e. there is no parent to extract, in that case there's nothing to do. */
                return 0;
        if (r < 0 && r != -EDESTADDRREQ) /* -EDESTADDRREQ: only fname is passed, its parent is "." */
                return r;

        /* Refuse ".." in the parents before creating anything, like in the last component */
        if (pp && !path_is_safe(pp))
                return -EINVAL;

        r = empty_or_root_harder_to_null(&root);
        if (r < 0)
                return r;
        if (root) {
                root_fd = xopenat(AT_FDCWD, root, O_PATH|O_DIRECTORY);
                if (root_fd < 0)
                        return root_fd;
        }

        r = mkdir_p_root_subvolumes(p, subvolumes, &subvolume_flags, &n_components);
        if (r < 0)
                return r;

        /* Relative paths are below root too, without root they are below the working directory */
        dfd = fd_reopen((root || path_is_absolute(p)) ? root_fd : AT_FDCWD, O_DIRECTORY);
        if (dfd < 0)
                return dfd;

        /* Walk down the parents with one fd, creating them or opening them under root */
        for (const char *q = pp;; i++) {
                char *s;
                int n;

                n = path_find_first_component(&q, /* accept_dot_dot= */ false, (const char **) &s);
                if (n < 0)
                        return n;
                if (n == 0)
                        break;

                s[n] = '\0';

                fd = mkdir_p_root_one(dfd, s, uid, gid, m, ts,
                                      subvolume_flags && i < n_components ? subvolume_flags[i] : 0);
                if (fd == -EEXIST)
                        fd = chase_and_openat(root_fd, dfd, s, /* chase_flags= */ 0, O_DIRECTORY, /* ret_path= */ NULL);
                if (fd < 0)
                        return fd;

                s[n] = *q == '\0' ? '\0' : '/';
                close_and_replace(dfd, fd);
        }

        r = path_extract_filename(p, &bn);
        if (r < 0)
                return r;

        fd = mkdir_p_root_one(dfd, bn, uid, gid, m, ts,
                              subvolume_flags && i < n_components ? subvolume_flags[i] : 0);
        if (fd == -EEXIST)
                return 0;
        if (fd < 0)
                return fd;

        return 1;
}
