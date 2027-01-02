/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/fs.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <unistd.h>

#include "btrfs-util.h"
#include "capability-util.h"
#include "chattr-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "label-util.h"
#include "mkdir.h"
#include "path-util.h"
#include "process-util.h"
#include "rlimit-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"
#include "umask-util.h"

TEST(mkdir_p_safe) {
        _cleanup_(rm_rf_physical_and_freep) char *tmp = NULL;
        _cleanup_free_ char *p = NULL, *q = NULL;
        int r;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-mkdir-XXXXXX", &tmp));

        ASSERT_NOT_NULL(p = path_join(tmp, "run/aaa/bbb"));
        ASSERT_OK(mkdir_p(p, 0755));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "run/ccc/ddd"));
        ASSERT_OK(mkdir_p_safe(tmp, p, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "var/run"));
        ASSERT_OK(mkdir_parents_safe(tmp, p, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0));
        ASSERT_OK_ERRNO(symlink("../run", p));
        ASSERT_OK_ZERO(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        ASSERT_ERROR(mkdir_safe(p, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0), ENOTDIR);
        ASSERT_OK(mkdir_safe(p, 0755, UID_INVALID, GID_INVALID, MKDIR_IGNORE_EXISTING));
        ASSERT_OK(mkdir_safe(p, 0755, UID_INVALID, GID_INVALID, MKDIR_FOLLOW_SYMLINK));
        ASSERT_OK_ZERO(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "var/run/hoge/foo/baz"));
        ASSERT_OK(mkdir_p_safe(tmp, p, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "not-exists"));
        ASSERT_NOT_NULL(q = path_join(p, "aaa"));
        ASSERT_ERROR(mkdir_p_safe(p, q, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0), ENOENT);

        p = mfree(p);
        q = mfree(q);
        ASSERT_NOT_NULL(p = path_join(tmp, "regular-file"));
        ASSERT_NOT_NULL(q = path_join(p, "aaa"));
        ASSERT_OK(touch(p));
        ASSERT_ERROR(mkdir_p_safe(p, q, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0), ENOTDIR);

        p = mfree(p);
        q = mfree(q);
        ASSERT_NOT_NULL(p = path_join(tmp, "symlink"));
        ASSERT_NOT_NULL(q = path_join(p, "hoge/foo"));
        ASSERT_OK_ERRNO(symlink("aaa", p));
        ASSERT_OK(mkdir_p_safe(tmp, q, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_dir(q, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(q, /* follow= */ true));
        q = mfree(q);
        ASSERT_NOT_NULL(q = path_join(tmp, "aaa/hoge/foo"));
        ASSERT_OK_POSITIVE(is_dir(q, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(q, /* follow= */ true));

        ASSERT_ERROR(mkdir_p_safe(tmp, "/tmp/test-mkdir-outside", 0755, UID_INVALID, GID_INVALID, /* flags= */ 0), EINVAL);

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "zero-mode/should-fail-to-create-child"));
        ASSERT_OK(mkdir_parents_safe(tmp, p, 0000, UID_INVALID, GID_INVALID, /* flags= */ 0));
        r = ASSERT_OK(pidref_safe_fork("(test-mkdir-no-cap)", FORK_DEATHSIG_SIGTERM|FORK_WAIT|FORK_LOG, /* ret= */ NULL));
        if (r == 0) {
                (void) capability_bounding_set_drop(/* keep= */ 0, /* right_now= */ true);
                ASSERT_ERROR(mkdir_p_safe(tmp, p, 0000, UID_INVALID, GID_INVALID, /* flags= */ 0), EACCES);
                _exit(EXIT_SUCCESS);
        }
}

TEST(mkdir_p_root) {
        _cleanup_(rm_rf_physical_and_freep) char *tmp = NULL;
        _cleanup_free_ char *p = NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-mkdir-XXXXXX", &tmp));

        ASSERT_NOT_NULL(p = path_join(tmp, "run/aaa/bbb"));
        ASSERT_OK(mkdir_p_root(tmp, "/run/aaa/bbb", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "var/run"));
        ASSERT_OK(mkdir_parents_safe(tmp, p, 0755, UID_INVALID, GID_INVALID, /* flags= */ 0));
        ASSERT_OK_ERRNO(symlink("../run", p));
        ASSERT_OK_ZERO(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "var/run/hoge/foo/baz"));
        ASSERT_OK(mkdir_p_root(tmp, "/var/run/hoge/foo/baz", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "not-exists"));
        ASSERT_ERROR(mkdir_p_root(p, "/aaa", UID_INVALID, GID_INVALID, 0755), ENOENT);

        p = mfree(p);
        ASSERT_NOT_NULL(p = path_join(tmp, "regular-file"));
        ASSERT_OK(touch(p));
        ASSERT_ERROR(mkdir_p_root(p, "/aaa", UID_INVALID, GID_INVALID, 0755), ENOTDIR);

        /* FIXME: The tests below do not work.
        p = mfree(p);
        assert_se(p = path_join(tmp, "symlink"));
        assert_se(symlink("aaa", p) >= 0);
        assert_se(mkdir_p_root(tmp, "/symlink/hoge/foo", UID_INVALID, GID_INVALID, 0755) >= 0);
        p = mfree(p);
        assert_se(p = path_join(tmp, "symlink/hoge/foo"));
        assert_se(is_dir(p, false) > 0);
        assert_se(is_dir(p, true) > 0);
        p = mfree(p);
        assert_se(p = path_join(tmp, "aaa/hoge/foo"));
        assert_se(is_dir(p, false) > 0);
        assert_se(is_dir(p, true) > 0);
        */
}

TEST(mkdir_p_root_full) {
        _cleanup_(rm_rf_physical_and_freep) char *tmp = NULL;
        _cleanup_free_ char *p = NULL;
        struct stat st;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-mkdir-XXXXXX", &tmp));

        ASSERT_NOT_NULL((p = path_join(tmp, "foo")));
        ASSERT_OK(mkdir_p_root_full(tmp, "/foo", UID_INVALID, GID_INVALID, 0755, 2 * USEC_PER_SEC, /* subvolumes= */ NULL));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));
        ASSERT_OK_ERRNO(stat(p, &st));
        ASSERT_EQ(st.st_mtim.tv_sec, 2);
        ASSERT_EQ(st.st_atim.tv_sec, 2);

        p = mfree(p);
        ASSERT_NOT_NULL((p = path_join(tmp, "dir-not-exists/foo")));
        ASSERT_OK(mkdir_p_root_full(/* root= */ NULL, p, UID_INVALID, GID_INVALID, 0755, 90 * USEC_PER_HOUR, /* subvolumes= */ NULL));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir(p, /* follow= */ true));
        p = mfree(p);
        ASSERT_NOT_NULL((p = path_join(tmp, "dir-not-exists")));
        ASSERT_OK_ERRNO(stat(p, &st));
        ASSERT_EQ(st.st_mtim.tv_sec, 90 * 60 * 60);
        ASSERT_EQ(st.st_atim.tv_sec, 90 * 60 * 60);
}

static void assert_dir_mode(int dir_fd, const char *path, mode_t mode) {
        struct stat st;

        ASSERT_OK_ERRNO(fstatat(dir_fd, path, &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_TRUE(S_ISDIR(st.st_mode));
        ASSERT_EQ(st.st_mode & 07777, mode);
}

static void assert_times(int dir_fd, const char *path, time_t atime, time_t mtime) {
        struct stat st;

        ASSERT_OK_ERRNO(fstatat(dir_fd, path, &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_atim.tv_sec, atime);
        ASSERT_EQ(st.st_mtim.tv_sec, mtime);
}

TEST(mkdir_p_root_symlinks) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        const char *p;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* Symlinks are resolved within root */
        ASSERT_OK_ERRNO(mkdirat(tfd, "target", 0755));
        ASSERT_OK_ERRNO(symlinkat("target", tfd, "rel"));
        ASSERT_OK_ERRNO(symlinkat("/target", tfd, "abs"));
        ASSERT_OK_ERRNO(symlinkat("../../../../target", tfd, "escape"));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/rel/a/b", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/abs/c/d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/escape/e", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/a/b", /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/c/d", /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/e", /* follow= */ false));

        /* Also below the top level, where ".." stops at root and absolute targets start there */
        ASSERT_OK_ERRNO(mkdirat(tfd, "sub", 0755));
        ASSERT_OK_ERRNO(symlinkat("../../../../target", tfd, "sub/escape"));
        ASSERT_OK_ERRNO(symlinkat("/target", tfd, "sub/abs"));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/sub/escape/x", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/sub/abs/y/z", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/x", /* follow= */ false));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/y/z", /* follow= */ false));

        /* An existing last component is fine, whatever it is */
        ASSERT_OK_ZERO(mkdir_p_root(t, "/rel/a/b", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_ZERO(mkdir_p_root(t, "/rel", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_ZERO(mkdir_p_root(t, "/abs", UID_INVALID, GID_INVALID, 0755));

        /* Nothing is created through a dangling symlink */
        ASSERT_OK_ERRNO(symlinkat("missing", tfd, "dangling"));
        ASSERT_OK_ERRNO(symlinkat("/missing", tfd, "dangling-abs"));
        ASSERT_ERROR(mkdir_p_root(t, "/dangling/f", UID_INVALID, GID_INVALID, 0755), ENOENT);
        ASSERT_ERROR(mkdir_p_root(t, "/dangling-abs/f/g", UID_INVALID, GID_INVALID, 0755), ENOENT);
        ASSERT_OK_ZERO(mkdir_p_root(t, "/dangling", UID_INVALID, GID_INVALID, 0755));
        ASSERT_ERROR(is_dir_at(tfd, "missing", /* follow= */ false), ENOENT);

        /* Non-directories in the way */
        p = strjoina(t, "/file");
        ASSERT_OK(touch(p));
        ASSERT_ERROR(mkdir_p_root(t, "/file/h", UID_INVALID, GID_INVALID, 0755), ENOTDIR);
        ASSERT_OK_ZERO(mkdir_p_root(t, "/file", UID_INVALID, GID_INVALID, 0755));

        /* Without a root, symlinks are resolved from the host's root */
        p = strjoina(t, "/target");
        ASSERT_OK_ERRNO(symlinkat(p, tfd, "host"));
        p = strjoina(t, "/host/i/j");
        ASSERT_OK_POSITIVE(mkdir_p_root(/* root= */ NULL, p, UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/i/j", /* follow= */ false));
}

TEST(mkdir_p_root_paths) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        const char *p;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        ASSERT_OK_ZERO(mkdir_p_root(t, "/", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_ZERO(mkdir_p_root(t, ".", UID_INVALID, GID_INVALID, 0755));
        p = strjoina(t, "/not-exists");
        ASSERT_OK_ZERO(mkdir_p_root(p, "/", UID_INVALID, GID_INVALID, 0755));

        ASSERT_ERROR(mkdir_p_root(t, "", UID_INVALID, GID_INVALID, 0755), EINVAL);
        ASSERT_ERROR(mkdir_p_root(t, "/a/../b", UID_INVALID, GID_INVALID, 0755), EINVAL);
        ASSERT_ERROR(mkdir_p_root(t, "/a/b/..", UID_INVALID, GID_INVALID, 0755), EINVAL);
        ASSERT_ERROR(is_dir_at(tfd, "a", /* follow= */ false), ENOENT);

        /* ".." at the start of an absolute path stays at the root */
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/../c", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "c", /* follow= */ false));

        ASSERT_OK_POSITIVE(mkdir_p_root(t, "//d/.//e/", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "d/e", /* follow= */ false));
}

TEST(mkdir_p_root_relative) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL, *c = NULL;
        _cleanup_close_ int tfd = -EBADF, cfd = -EBADF;
        int r;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK(cfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &c));

        r = ASSERT_OK(pidref_safe_fork("(test-mkdir-relative)", FORK_DEATHSIG_SIGTERM|FORK_WAIT|FORK_LOG, /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK_ERRNO(fchdir(cfd));

                /* Relative paths are below root if there is one, and below the working directory otherwise */
                ASSERT_OK_POSITIVE(mkdir_p_root(t, "a", UID_INVALID, GID_INVALID, 0755));
                ASSERT_OK_POSITIVE(mkdir_p_root(t, "b/c", UID_INVALID, GID_INVALID, 0755));
                ASSERT_OK_POSITIVE(mkdir_p_root(/* root= */ NULL, "d", UID_INVALID, GID_INVALID, 0755));
                ASSERT_OK_POSITIVE(mkdir_p_root(/* root= */ NULL, "e/f", UID_INVALID, GID_INVALID, 0755));

                ASSERT_OK_POSITIVE(is_dir_at(tfd, "a", /* follow= */ false));
                ASSERT_OK_POSITIVE(is_dir_at(tfd, "b/c", /* follow= */ false));
                ASSERT_OK_POSITIVE(is_dir_at(cfd, "d", /* follow= */ false));
                ASSERT_OK_POSITIVE(is_dir_at(cfd, "e/f", /* follow= */ false));
                ASSERT_ERROR(is_dir_at(cfd, "a", /* follow= */ false), ENOENT);
                ASSERT_ERROR(is_dir_at(cfd, "b", /* follow= */ false), ENOENT);

                _exit(EXIT_SUCCESS);
        }
}

TEST(mkdir_p_root_full_mode_and_times) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        struct stat st;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* Unlike mkdirat_parents(), the mode is subject to the umask */
        WITH_UMASK(0077)
                ASSERT_OK_POSITIVE(mkdir_p_root(t, "/m/n", UID_INVALID, GID_INVALID, 0755));
        assert_dir_mode(tfd, "m", 0700);
        assert_dir_mode(tfd, "m/n", 0700);

        /* Created directories get both timestamps, the directory they are created in only the mtime */
        ASSERT_OK_ERRNO(mkdirat(tfd, "ts", 0755));
        ASSERT_OK_ERRNO(utimensat(tfd, "ts", (const struct timespec[2]) { { .tv_sec = 1 }, { .tv_sec = 1 } }, 0));
        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, "/ts/u/v", UID_INVALID, GID_INVALID, 0755, 2 * USEC_PER_SEC, /* subvolumes= */ NULL));
        assert_times(tfd, "ts", 1, 2);
        assert_times(tfd, "ts/u", 2, 2);
        assert_times(tfd, "ts/u/v", 2, 2);

        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, "/ts/u/w", UID_INVALID, GID_INVALID, 0755, 3 * USEC_PER_SEC, /* subvolumes= */ NULL));
        assert_times(tfd, "ts", 1, 2);
        assert_times(tfd, "ts/u", 2, 3);
        assert_times(tfd, "ts/u/w", 3, 3);

        ASSERT_OK_ZERO(mkdir_p_root_full(t, "/ts/u/w", UID_INVALID, GID_INVALID, 0755, 4 * USEC_PER_SEC, /* subvolumes= */ NULL));
        assert_times(tfd, "ts/u", 2, 3);
        assert_times(tfd, "ts/u/w", 3, 3);

        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, "/x", UID_INVALID, GID_INVALID, 0755, 5 * USEC_PER_SEC, /* subvolumes= */ NULL));
        ASSERT_OK_ERRNO(fstat(tfd, &st));
        ASSERT_EQ(st.st_mtim.tv_sec, 5);

        if (geteuid() != 0 || userns_has_single_user())
                return (void) log_tests_skipped("not running as root or in userns with single user");

        /* Only created directories are chown()ed */
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/o/p", 1, 2, 0755));
        ASSERT_OK_POSITIVE(mkdir_p_root(t, "/o/p/q", 3, 4, 0755));
        FOREACH_STRING(d, "o", "o/p") {
                ASSERT_OK_ERRNO(fstatat(tfd, d, &st, AT_SYMLINK_NOFOLLOW));
                ASSERT_EQ(st.st_uid, 1u);
                ASSERT_EQ(st.st_gid, 2u);
        }
        ASSERT_OK_ERRNO(fstatat(tfd, "o/p/q", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_uid, 3u);
        ASSERT_EQ(st.st_gid, 4u);
}

static char **hashed = NULL;

static void path_hash_func_record(const char *p, struct siphash *state) {
        ASSERT_OK(strv_extend(&hashed, p));
        path_hash_func(p, state);
}

DEFINE_PRIVATE_HASH_OPS(path_hash_ops_record, char, path_hash_func_record, path_compare);

TEST(mkdir_p_root_full_subvolumes) {
        _cleanup_(rm_rf_subvolume_and_freep) char *t = NULL;
        _cleanup_hashmap_free_ Hashmap *h = NULL;
        _cleanup_close_ int tfd = -EBADF;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        ASSERT_OK(hashmap_ensure_put(&h, &path_hash_ops_record, "/a/b", INT_TO_PTR(BTRFS_SUBVOL_NODATACOW)));
        ASSERT_OK(hashmap_ensure_put(&h, &path_hash_ops_record, "/d/e", /* value= */ NULL));
        hashed = strv_free(hashed);

        /* The subvolumes are compared component by component with the parents and the path as passed */
        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, "/a//b/./c/", UID_INVALID, GID_INVALID, 0755, USEC_INFINITY, h));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "a/b/c", /* follow= */ false));
        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, "/d//e/", UID_INVALID, GID_INVALID, 0755, USEC_INFINITY, h));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "d/e", /* follow= */ false));

        /* Without looking up any prefix in the hashmap */
        ASSERT_TRUE(strv_isempty(hashed));

        /* Only btrfs has subvolumes, elsewhere they are plain directories */
        if (fd_is_fs_type(tfd, BTRFS_SUPER_MAGIC) > 0) {
                unsigned attrs;

                ASSERT_OK_ZERO(btrfs_is_subvol_at(tfd, "a"));
                ASSERT_OK_POSITIVE(btrfs_is_subvol_at(tfd, "a/b"));
                ASSERT_OK_ZERO(btrfs_is_subvol_at(tfd, "a/b/c"));
                ASSERT_OK_ZERO(btrfs_is_subvol_at(tfd, "d"));
                ASSERT_OK_POSITIVE(btrfs_is_subvol_at(tfd, "d/e"));

                /* Only /a/b asked for no copy-on-write, subvolumes don't inherit it from their parent */
                ASSERT_OK(read_attr_at(tfd, "a/b", &attrs));
                ASSERT_TRUE(FLAGS_SET(attrs, FS_NOCOW_FL));
                ASSERT_OK(read_attr_at(tfd, "d/e", &attrs));
                ASSERT_FALSE(FLAGS_SET(attrs, FS_NOCOW_FL));
        }
}

TEST(mkdir_p_root_full_deep) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *p = NULL;
        _cleanup_close_ int tfd = -EBADF;

        /* rm_rf() keeps an fd per level open */
        (void) rlimit_nofile_bump(-1);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* As deep as PATH_MAX allows */
        ASSERT_NOT_NULL(p = strrep("/d", 2000));
        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, p, UID_INVALID, GID_INVALID, 0755, 2 * USEC_PER_SEC, /* subvolumes= */ NULL));
        ASSERT_OK_ZERO(mkdir_p_root_full(t, p, UID_INVALID, GID_INVALID, 0755, 3 * USEC_PER_SEC, /* subvolumes= */ NULL));
        assert_times(tfd, p + 1, 2, 2);
}

TEST(mkdir_p_root_full_deep_subvolumes) {
        _cleanup_(rm_rf_subvolume_and_freep) char *t = NULL;
        _cleanup_hashmap_free_ Hashmap *h = NULL;
        _cleanup_free_ char *p = NULL, *mid = NULL;
        _cleanup_close_ int tfd = -EBADF;

        /* rm_rf() keeps an fd per level open */
        (void) rlimit_nofile_bump(-1);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* Subvolumes at the top, in the middle and at the bottom of a path as deep as PATH_MAX allows */
        ASSERT_NOT_NULL(p = strrep("/d", 2000));
        ASSERT_NOT_NULL(mid = strrep("/d", 1000));
        ASSERT_OK(hashmap_ensure_put(&h, &path_hash_ops_record, "/d", /* value= */ NULL));
        ASSERT_OK(hashmap_ensure_put(&h, &path_hash_ops_record, mid, /* value= */ NULL));
        ASSERT_OK(hashmap_ensure_put(&h, &path_hash_ops_record, p, /* value= */ NULL));
        hashed = strv_free(hashed);

        ASSERT_OK_POSITIVE(mkdir_p_root_full(t, p, UID_INVALID, GID_INVALID, 0755, USEC_INFINITY, h));
        ASSERT_TRUE(strv_isempty(hashed));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, p + 1, /* follow= */ false));

        if (fd_is_fs_type(tfd, BTRFS_SUPER_MAGIC) > 0) {
                ASSERT_OK_POSITIVE(btrfs_is_subvol_at(tfd, "d"));
                ASSERT_OK_ZERO(btrfs_is_subvol_at(tfd, "d/d"));
                ASSERT_OK_POSITIVE(btrfs_is_subvol_at(tfd, mid + 1));
                ASSERT_OK_POSITIVE(btrfs_is_subvol_at(tfd, p + 1));
        }
}

TEST(mkdirat_parents) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        const char *p;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* Nothing to create */
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "", 0755));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "/", 0755));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "leaf", 0755));
        ASSERT_ERROR(is_dir_at(tfd, "leaf", /* follow= */ false), ENOENT);

        /* Unsafe paths are refused */
        ASSERT_ERROR(mkdirat_parents(tfd, "a/../b/leaf", 0755), ENOTDIR);
        ASSERT_ERROR(mkdirat_parents(tfd, "../leaf", 0755), ENOTDIR);
        ASSERT_ERROR(is_dir_at(tfd, "a", /* follow= */ false), ENOENT);

        /* Parents get exactly the requested mode, the last component isn't created */
        WITH_UMASK(0077)
                ASSERT_OK_ZERO(mkdirat_parents(tfd, "a/b/c/leaf", 0751));
        assert_dir_mode(tfd, "a", 0751);
        assert_dir_mode(tfd, "a/b", 0751);
        assert_dir_mode(tfd, "a/b/c", 0751);
        ASSERT_ERROR(is_dir_at(tfd, "a/b/c/leaf", /* follow= */ false), ENOENT);

        /* Existing parents are left alone */
        ASSERT_OK_ERRNO(fchmodat(tfd, "a", 0700, 0));
        ASSERT_OK_ERRNO(fchmodat(tfd, "a/b/c", 0700, 0));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "a/b/c/leaf", 0755));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "a/x/y/leaf", 0755));
        assert_dir_mode(tfd, "a", 0700);
        assert_dir_mode(tfd, "a/b/c", 0700);
        assert_dir_mode(tfd, "a/x", 0755);
        assert_dir_mode(tfd, "a/x/y", 0755);

        /* Absolute paths ignore the directory fd */
        _cleanup_close_ int afd = -EBADF;
        ASSERT_OK(afd = xopenat(tfd, "a", O_PATH|O_DIRECTORY));
        p = strjoina(t, "/abs/d/leaf");
        ASSERT_OK_ZERO(mkdirat_parents(afd, p, 0755));
        assert_dir_mode(tfd, "abs/d", 0755);
        ASSERT_ERROR(is_dir_at(afd, "abs", /* follow= */ false), ENOENT);

        /* Relative paths with AT_FDCWD are relative to the working directory */
        _cleanup_free_ char *cwd = NULL;
        ASSERT_OK(safe_getcwd(&cwd));
        ASSERT_OK_ERRNO(fchdir(tfd));
        ASSERT_OK_ZERO(mkdir_parents("cwd/e/leaf", 0755));
        ASSERT_OK_ERRNO(chdir(cwd));
        assert_dir_mode(tfd, "cwd/e", 0755);

        /* Existing non-directories in the way */
        p = strjoina(t, "/file");
        ASSERT_OK(touch(p));
        ASSERT_OK_ERRNO(symlinkat("file", tfd, "file-link"));
        ASSERT_ERROR(mkdirat_parents(tfd, "file/leaf", 0755), ENOTDIR);
        ASSERT_ERROR(mkdirat_parents(tfd, "file/f/leaf", 0755), ENOTDIR);
        ASSERT_ERROR(mkdirat_parents(tfd, "file-link/leaf", 0755), ENOTDIR);
        ASSERT_ERROR(mkdirat_parents(tfd, "file-link/f/leaf", 0755), ENOTDIR);

        /* Symlinks in the path are followed like the kernel does: relative ones relative to the directory
         * they are in, absolute ones from the root */
        ASSERT_OK_ERRNO(mkdirat(tfd, "target", 0755));
        ASSERT_OK_ERRNO(symlinkat("target", tfd, "rel"));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "rel/g/h/leaf", 0755));
        assert_dir_mode(tfd, "target/g/h", 0755);
        ASSERT_OK_POSITIVE(is_symlink_at(tfd, "rel"));

        ASSERT_OK_ERRNO(mkdirat(tfd, "sub", 0755));
        ASSERT_OK_ERRNO(symlinkat("../target", tfd, "sub/up"));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "sub/up/i/leaf", 0755));
        assert_dir_mode(tfd, "target/i", 0755);

        p = strjoina(t, "/target");
        ASSERT_OK_ERRNO(symlinkat(p, tfd, "abs-link"));
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "abs-link/j/k/leaf", 0755));
        assert_dir_mode(tfd, "target/j/k", 0755);

        /* A dangling symlink is in the way, unless it is the last parent */
        ASSERT_OK_ERRNO(symlinkat("missing", tfd, "dangling"));
        ASSERT_ERROR(mkdirat_parents(tfd, "dangling/l/leaf", 0755), ENOENT);
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "dangling/leaf", 0755));
        ASSERT_ERROR(is_dir_at(tfd, "missing", /* follow= */ false), ENOENT);

        /* … but MKDIR_FOLLOW_SYMLINK creates its target, if the target's parent exists */
        p = strjoina(t, "/dangling/l/leaf");
        ASSERT_OK(mkdir_parents_safe(t, p, 0755, UID_INVALID, GID_INVALID, MKDIR_FOLLOW_SYMLINK));
        assert_dir_mode(tfd, "missing/l", 0755);
        ASSERT_OK_POSITIVE(is_symlink_at(tfd, "dangling"));

        ASSERT_OK_ERRNO(symlinkat("nope/deeper", tfd, "dangling2"));
        p = strjoina(t, "/dangling2/m/leaf");
        ASSERT_ERROR(mkdir_parents_safe(t, p, 0755, UID_INVALID, GID_INVALID, MKDIR_FOLLOW_SYMLINK), ENOENT);
        ASSERT_ERROR(is_dir_at(tfd, "nope", /* follow= */ false), ENOENT);

        /* Symlink loops */
        ASSERT_OK_ERRNO(symlinkat("loop", tfd, "loop"));
        ASSERT_ERROR(mkdirat_parents(tfd, "loop/n/leaf", 0755), ELOOP);
        ASSERT_OK_ZERO(mkdirat_parents(tfd, "loop/leaf", 0755));
        p = strjoina(t, "/loop/leaf");
        ASSERT_ERROR(mkdir_parents_safe(t, p, 0755, UID_INVALID, GID_INVALID, MKDIR_FOLLOW_SYMLINK), ELOOP);

        /* More symlinks in the path than the kernel follows in one lookup */
        ASSERT_OK_ERRNO(symlinkat(".", tfd, "dot"));
        p = strjoina(strrepa("dot/", 42), "o/leaf");
        ASSERT_ERROR(mkdirat_parents(tfd, p, 0755), ELOOP);
        ASSERT_ERROR(is_dir_at(tfd, "o", /* follow= */ false), ENOENT);
}

TEST(mkdir_parents_safe_owner) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        struct stat st;
        const char *p;

        if (geteuid() != 0 || userns_has_single_user())
                return (void) log_tests_skipped("not running as root or in userns with single user");

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        p = strjoina(t, "/a/b/leaf");
        ASSERT_OK(mkdir_parents_safe(t, p, 0750, 1, 2, /* flags= */ 0));
        p = strjoina(t, "/a/b/c/leaf");
        ASSERT_OK(mkdir_parents_safe(t, p, 0700, 3, 4, /* flags= */ 0));

        FOREACH_STRING(d, "a", "a/b") {
                ASSERT_OK_ERRNO(fstatat(tfd, d, &st, AT_SYMLINK_NOFOLLOW));
                ASSERT_EQ(st.st_uid, 1u);
                ASSERT_EQ(st.st_gid, 2u);
                ASSERT_EQ(st.st_mode & 07777, 0750u);
        }

        ASSERT_OK_ERRNO(fstatat(tfd, "a/b/c", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_uid, 3u);
        ASSERT_EQ(st.st_gid, 4u);
        ASSERT_EQ(st.st_mode & 07777, 0700u);
}

static char **created = NULL, **passed = NULL, **labelled = NULL;
static int post_result = 0;

static int record_pre(int dir_fd, const char *path, mode_t mode, LabelContext *label_context) {
        _cleanup_free_ char *p = NULL;

        ASSERT_TRUE(S_ISDIR(mode));

        /* Record the path a label is looked up for, like mac_selinux_create_file_prepare_at() does it. This is
         * called before mkdirat(), so also for what is in the way. */
        if (path_is_absolute(path))
                ASSERT_NOT_NULL(p = strdup(path));
        else {
                ASSERT_OK(fd_get_path(dir_fd, &p));
                ASSERT_NOT_NULL(path_extend(&p, path));
        }

        ASSERT_OK(strv_consume(&created, TAKE_PTR(p)));
        return 0;
}

static int record_post(int dir_fd, const char *path, const char *label_path, bool is_created, LabelContext *label_context) {
        if (!is_created)
                return 0;

        ASSERT_OK(strv_extend(&passed, path));
        if (label_path)
                ASSERT_OK(strv_extend(&labelled, label_path));

        return post_result;
}

static const LabelOps record_label_ops = {
        .pre = record_pre,
        .post = record_post,
};

static void reset_recorded(void) {
        created = strv_free(created);
        passed = strv_free(passed);
        labelled = strv_free(labelled);
}

static void assert_created(const char *base, char **expected) {
        _cleanup_strv_free_ char **l = NULL;

        STRV_FOREACH(e, expected) {
                char *j;

                ASSERT_NOT_NULL(j = path_join(base, *e));
                ASSERT_OK(strv_consume(&l, j));
        }

        ASSERT_STRV_EQ(created, l);

        /* Every directory is created by its name, below its parent */
        STRV_FOREACH(i, passed)
                ASSERT_NULL(strchr(*i, '/'));

        reset_recorded();
}

TEST(mkdirat_parents_label_path) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *tp = NULL;
        _cleanup_close_ int tfd = -EBADF;
        const char *p;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK(fd_get_path(tfd, &tp));

        ASSERT_OK(label_ops_set(&record_label_ops));

        ASSERT_OK(mkdirat_parents_full(tfd, "a/b/c/leaf", 0755, MKDIR_LABEL));
        assert_created(tp, STRV_MAKE("a", "a/b", "a/b/c"));

        ASSERT_OK(mkdirat_parents_full(tfd, "a/b/d/e/leaf", 0755, MKDIR_LABEL));
        assert_created(tp, STRV_MAKE("a/b/d", "a/b/d/e"));

        /* Absolute paths are labelled as they are, so that it doesn't need /proc */
        p = strjoina(tp, "/f/g/leaf");
        ASSERT_OK(mkdirat_parents_full(tfd, p, 0755, MKDIR_LABEL));
        ASSERT_STRV_EQ(labelled, created);
        assert_created(tp, STRV_MAKE("f", "f/g"));

        /* Below a symlink, the label path is the one that was passed in, not the resolved one */
        ASSERT_OK_ERRNO(mkdirat(tfd, "target", 0755));
        ASSERT_OK_ERRNO(symlinkat("target", tfd, "link"));
        ASSERT_OK(mkdirat_parents_full(tfd, "link/h/i/leaf", 0755, MKDIR_LABEL));
        assert_created(tp, STRV_MAKE("link", "link/h", "link/h/i"));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/h/i", /* follow= */ false));

        /* So is the label path of a symlink below a symlink, and an absolute one doesn't need /proc */
        ASSERT_OK_ERRNO(mkdirat(tfd, "target/real", 0755));
        ASSERT_OK_ERRNO(symlinkat("real", tfd, "target/inner"));
        p = strjoina(tp, "/link/inner/o/leaf");
        ASSERT_OK(mkdirat_parents_full(tfd, p, 0755, MKDIR_LABEL));
        assert_created(tp, STRV_MAKE("link", "link/inner", "link/inner/o"));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "target/real/o", /* follow= */ false));

        /* The target of a dangling symlink is labelled under its resolved path */
        ASSERT_OK_ERRNO(symlinkat("made", tfd, "dangling"));
        ASSERT_OK(mkdirat_parents_full(tfd, "dangling/j/leaf", 0755, MKDIR_FOLLOW_SYMLINK|MKDIR_LABEL));
        assert_created(tp, STRV_MAKE("dangling", "made", "dangling/j"));

        /* Paths that aren't normalized are passed on as they are */
        ASSERT_OK(mkdirat_parents_full(tfd, "k//l/./m/leaf", 0755, MKDIR_LABEL));
        assert_created(tp, STRV_MAKE("k", "k//l", "k//l/./m"));

        /* Without the flag nothing is labelled */
        ASSERT_OK(mkdirat_parents(tfd, "n/o/leaf", 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "n/o", /* follow= */ false));
        ASSERT_NULL(created);
        ASSERT_NULL(passed);

        label_ops_reset(&record_label_ops);
}

TEST(mkdir_label) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL;
        _cleanup_close_ int tfd = -EBADF;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_NOT_NULL(a = path_join(t, "a"));
        ASSERT_NOT_NULL(b = path_join(t, "a/b"));
        ASSERT_NOT_NULL(c = path_join(t, "c"));

        ASSERT_OK(label_ops_set(&record_label_ops));

        /* Both the parents and the directory itself are labelled */
        ASSERT_OK(mkdir_p_full(b, 0755, MKDIR_LABEL));
        ASSERT_OK_POSITIVE(is_dir(b, /* follow= */ false));
        ASSERT_STRV_EQ(created, STRV_MAKE(a, b));
        ASSERT_STRV_EQ(labelled, STRV_MAKE(a, b));
        reset_recorded();

        ASSERT_OK(mkdir_safe(c, 0755, UID_INVALID, GID_INVALID, MKDIR_LABEL));
        ASSERT_OK_POSITIVE(is_dir(c, /* follow= */ false));
        ASSERT_STRV_EQ(created, STRV_MAKE(c));
        ASSERT_STRV_EQ(labelled, STRV_MAKE(c));
        reset_recorded();

        /* If labelling fails the error is propagated, and the directory is removed again */
        post_result = -EPERM;
        ASSERT_ERROR(mkdirat_full(tfd, "d", 0755, MKDIR_LABEL), EPERM);
        ASSERT_ERROR(is_dir_at(tfd, "d", /* follow= */ false), ENOENT);
        ASSERT_ERROR(mkdirat_parents_full(tfd, "d/e/leaf", 0755, MKDIR_LABEL), EPERM);
        ASSERT_ERROR(is_dir_at(tfd, "d", /* follow= */ false), ENOENT);

        /* A directory that already exists is left alone */
        ASSERT_ERROR(mkdirat_full(tfd, "a", 0755, MKDIR_LABEL), EEXIST);
        ASSERT_OK_POSITIVE(is_dir(a, /* follow= */ false));
        post_result = 0;
        reset_recorded();

        label_ops_reset(&record_label_ops);
}

TEST(mkdir_p_deep) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *p = NULL, *q = NULL, *e = NULL, *cwd = NULL;
        _cleanup_close_ int tfd = -EBADF;

        /* rm_rf() keeps an fd per level open */
        (void) rlimit_nofile_bump(-1);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* As deep as PATH_MAX allows for a relative path */
        ASSERT_NOT_NULL(p = strrep("d/", 2000));
        ASSERT_NOT_NULL(q = strrep("d/", 1999));
        ASSERT_NOT_NULL(e = strrep("e/", 2000));

        ASSERT_OK_ZERO(mkdirat_parents(tfd, p, 0755));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, q, /* follow= */ false));
        ASSERT_ERROR(is_dir_at(tfd, p, /* follow= */ false), ENOENT);

        ASSERT_OK(safe_getcwd(&cwd));
        ASSERT_OK_ERRNO(fchdir(tfd));
        ASSERT_OK(mkdir_p(e, 0755));
        ASSERT_OK_ERRNO(chdir(cwd));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, e, /* follow= */ false));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
