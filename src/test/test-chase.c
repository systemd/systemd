/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>
#include <stdlib.h>
#include <unistd.h>

#include "alloc-util.h"
#include "argv-util.h"
#include "chase.h"
#include "dirent-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "id128-util.h"
#include "mkdir.h"
#include "path-util.h"
#include "random-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "user-util.h"

static const char *arg_test_dir = NULL;

static void test_chase_split_prefix_filename_one(const char *path, const char *root, const char *expected) {
        /* A path in the chase fixture may resolve through a symlink or to its root. Extracting the
         * filename from the resolved path must match CHASE_EXTRACT_FILENAME. */
        _cleanup_free_ char *ret1 = NULL, *ret2 = NULL, *fname = NULL;

        log_debug("/* %s(path=%s, root=%s) */", __func__, path, strnull(root));

        assert_se(chase(path, root, CHASE_EXTRACT_FILENAME, &ret1, NULL) > 0);
        ASSERT_STREQ(ret1, expected);

        assert_se(chase(path, root, 0, &ret2, NULL) > 0);
        ASSERT_OK(chase_split_prefix_filename(ret2, root, /* ret_dir= */ NULL, &fname));
        ASSERT_STREQ(fname, expected);
}

TEST(chase_split_prefix_filename) {
        /* Relative and absolute paths must split into a directory path and filename. A path ending
         * in ".." must retain its directory path and use "." as the filename. A temporary root prefix
         * must remain in the returned directory path. */
        static const struct {
                const char *path;
                const char *dir;
                const char *filename;
                int result;
        } cases[] = {
                { "sub/file",   "sub",   "file", 0           },
                { "file",       ".",     "file", 0           },
                { "./file",     ".",     "file", 0           },
                { "/sub/file",  "/sub",  "file", 0           },
                { "../file",    "..",    "file", 0           },
                { "..file",     ".",     "..file", 0         },
                { ".",          ".",     ".",    0           },
                { "./",         ".",     ".",    0           },
                { "..",         "..",    ".",    0           },
                { "../..",      "../..", ".",    0           },
                { "/",          "/",     ".",    0           },
                { "sub/file/",  "sub",   "file", O_DIRECTORY },
        };

        FOREACH_ELEMENT(c, cases) {
                _cleanup_free_ char *dir = NULL, *filename = NULL;

                ASSERT_EQ(chase_split_prefix_filename(c->path, /* root= */ NULL, &dir, &filename), c->result);
                ASSERT_TRUE(path_equal(dir, c->dir));
                ASSERT_STREQ(filename, c->filename);

                /* Callers may request the directory path or filename independently. */
                dir = mfree(dir);
                filename = mfree(filename);
                ASSERT_EQ(chase_split_prefix_filename(c->path, /* root= */ NULL, &dir, /* ret_filename= */ NULL), c->result);
                ASSERT_TRUE(path_equal(dir, c->dir));
                ASSERT_EQ(chase_split_prefix_filename(c->path, /* root= */ NULL, /* ret_dir= */ NULL, &filename), c->result);
                ASSERT_STREQ(filename, c->filename);
        }

        /* A resolved path includes its root prefix, including when the result is the root itself. */
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        _cleanup_free_ char *dir = NULL, *filename = NULL;

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &root));
        ASSERT_OK(chase_split_prefix_filename(strjoina(root, "/file"), root, &dir, &filename));
        ASSERT_TRUE(path_equal(dir, root));
        ASSERT_STREQ(filename, "file");

        dir = mfree(dir);
        filename = mfree(filename);
        ASSERT_OK(chase_split_prefix_filename(root, root, &dir, &filename));
        ASSERT_TRUE(path_equal(dir, root));
        ASSERT_STREQ(filename, ".");

        /* Invalid input and paths outside the supplied root must leave the outputs unchanged. */
        ASSERT_ERROR(chase_split_prefix_filename("", /* root= */ NULL, &dir, &filename), EINVAL);
        ASSERT_ERROR(chase_split_prefix_filename(strjoina(root, "-other/file"), root, &dir, &filename), EINVAL);
        ASSERT_ERROR(chase_split_prefix_filename("file", root, &dir, &filename), EINVAL);
        ASSERT_TRUE(path_equal(dir, root));
        ASSERT_STREQ(filename, ".");
}

TEST(chase) {
        /* A temporary directory contains symlinks to relative paths, absolute paths, and the root.
         * Path and fd results must match the chase flags and stay within a configured root. */
        _cleanup_free_ char *result = NULL, *pwd = NULL;
        _cleanup_close_ int pfd = -EBADF;
        char *temp;
        const char *top, *p, *pslash, *q, *qslash;
        struct stat st;
        int r;

        temp = strjoina(arg_test_dir ?: "/tmp", "/test-chase.XXXXXX");
        assert_se(mkdtemp(temp));

        top = strjoina(temp, "/top");
        ASSERT_OK(mkdir(top, 0700));

        p = strjoina(top, "/dot");
        if (symlink(".", p) < 0) {
                assert_se(IN_SET(errno, EINVAL, ENOSYS, ENOTTY, EPERM));
                log_tests_skipped_errno(errno, "symlink() not possible");
                goto cleanup;
        };

        p = strjoina(top, "/dotdot");
        ASSERT_OK(symlink("..", p));

        p = strjoina(top, "/dotdota");
        ASSERT_OK(symlink("../a", p));

        p = strjoina(temp, "/a");
        ASSERT_OK(symlink("b", p));

        p = strjoina(temp, "/b");
        ASSERT_OK(symlink("/usr", p));

        p = strjoina(temp, "/start");
        ASSERT_OK(symlink("top/dot/dotdota", p));

        /* Paths that use symlinks underneath the "root" */

        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, "/usr"));
        result = mfree(result);

        r = chase(p, "/.//../../../", 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, "/usr"));
        result = mfree(result);

        pslash = strjoina(p, "/");
        r = chase(pslash, NULL, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, "/usr/"));
        result = mfree(result);

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r == -ENOENT);

        r = chase(pslash, temp, 0, &result, NULL);
        assert_se(r == -ENOENT);

        q = strjoina(temp, "/usr");

        r = chase(p, temp, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);
        assert_se(path_equal(result, q));
        result = mfree(result);

        qslash = strjoina(q, "/");

        r = chase(pslash, temp, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);
        assert_se(path_equal(result, qslash));
        result = mfree(result);

        ASSERT_OK(mkdir(q, 0700));

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, q));
        result = mfree(result);

        r = chase(pslash, temp, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, qslash));
        result = mfree(result);

        p = strjoina(temp, "/slash");
        assert_se(symlink("/", p) >= 0);

        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, "/"));
        result = mfree(result);

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, temp));
        result = mfree(result);

        /* Filename extraction must match CHASE_EXTRACT_FILENAME for paths through symlinks. */

        p = strjoina(temp, "/start");
        pslash = strjoina(p, "/");
        test_chase_split_prefix_filename_one(p, /* root= */ NULL, "usr");
        test_chase_split_prefix_filename_one(pslash, /* root= */ NULL, "usr");
        test_chase_split_prefix_filename_one(p, temp, "usr");
        test_chase_split_prefix_filename_one(pslash, temp, "usr");

        p = strjoina(temp, "/slash");
        test_chase_split_prefix_filename_one(p, /* root= */ NULL, ".");
        test_chase_split_prefix_filename_one(p, temp, ".");

        /* Paths that would "escape" outside of the "root" */

        p = strjoina(temp, "/6dots");
        ASSERT_OK(symlink("../../..", p));

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r > 0 && path_equal(result, temp));
        result = mfree(result);

        p = strjoina(temp, "/6dotsusr");
        ASSERT_OK(symlink("../../../usr", p));

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r > 0 && path_equal(result, q));
        result = mfree(result);

        p = strjoina(temp, "/top/8dotsusr");
        ASSERT_OK(symlink("../../../../usr", p));

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r > 0 && path_equal(result, q));
        result = mfree(result);

        /* Paths that contain repeated slashes */

        p = strjoina(temp, "/slashslash");
        ASSERT_OK(symlink("///usr///", p));

        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, "/usr"));
        ASSERT_STREQ(result, "/usr"); /* we guarantee that we drop redundant slashes */
        result = mfree(result);

        r = chase(p, temp, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, q));
        result = mfree(result);

        /* Paths underneath the "root" with different UIDs while using CHASE_SAFE */

        if (geteuid() == 0 && !userns_has_single_user()) {
                p = strjoina(temp, "/user");
                ASSERT_OK(mkdir(p, 0755));
                ASSERT_OK(chown(p, UID_NOBODY, GID_NOBODY));

                q = strjoina(temp, "/user/root");
                ASSERT_OK(mkdir(q, 0755));

                p = strjoina(q, "/link");
                ASSERT_OK(symlink("/", p));

                /* Fail when user-owned directories contain root-owned subdirectories. */
                r = chase(p, temp, CHASE_SAFE, &result, NULL);
                assert_se(r == -ENOLINK);
                result = mfree(result);

                /* Allow this when the user-owned directories are all in the "root". */
                r = chase(p, q, CHASE_SAFE, &result, NULL);
                assert_se(r > 0);
                result = mfree(result);
        }

        /* Paths using . */

        r = chase("/etc/./.././", NULL, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(result, "/"));
        result = mfree(result);

        r = chase("/etc/./.././", "/etc", 0, &result, NULL);
        assert_se(r > 0 && path_equal(result, "/etc"));
        result = mfree(result);

        r = chase("/../.././//../../etc", NULL, 0, &result, NULL);
        assert_se(r > 0);
        ASSERT_STREQ(result, "/etc");
        result = mfree(result);

        r = chase("/../.././//../../test-chase.fsldajfl", NULL, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);
        ASSERT_STREQ(result, "/test-chase.fsldajfl");
        result = mfree(result);

        r = chase("/../.././//../../etc", "/", CHASE_PREFIX_ROOT, &result, NULL);
        assert_se(r > 0);
        ASSERT_STREQ(result, "/etc");
        result = mfree(result);

        r = chase("/../.././//../../test-chase.fsldajfl", "/", CHASE_PREFIX_ROOT|CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);
        ASSERT_STREQ(result, "/test-chase.fsldajfl");
        result = mfree(result);

        r = chase("/.path/with/dot", temp, CHASE_PREFIX_ROOT|CHASE_NONEXISTENT, &result, NULL);
        ASSERT_OK(r);
        q = strjoina(temp, "/.path/with/dot");
        ASSERT_STREQ(result, q);
        result = mfree(result);

        r = chase("/etc/machine-id/foo", NULL, 0, &result, NULL);
        assert_se(IN_SET(r, -ENOTDIR, -ENOENT));
        result = mfree(result);

        /* Path that loops back to self */

        p = strjoina(temp, "/recursive-symlink");
        ASSERT_OK(symlink("recursive-symlink", p));
        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r == -ELOOP);

        /* Path which doesn't exist */

        p = strjoina(temp, "/idontexist");
        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r == -ENOENT);

        r = chase(p, NULL, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);
        assert_se(path_equal(result, p));
        result = mfree(result);

        p = strjoina(temp, "/idontexist/meneither");
        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r == -ENOENT);

        r = chase(p, NULL, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);
        assert_se(path_equal(result, p));
        result = mfree(result);

        /* Relative paths */

        ASSERT_OK(safe_getcwd(&pwd));

        ASSERT_OK(chdir(temp));

        p = "this/is/a/relative/path";
        r = chase(p, NULL, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);

        p = strjoina(temp, "/", p);
        assert_se(path_equal(result, p));
        result = mfree(result);

        p = "this/is/a/relative/path";
        r = chase(p, temp, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == 0);

        p = strjoina(temp, "/", p);
        assert_se(path_equal(result, p));
        result = mfree(result);

        assert_se(chdir(pwd) >= 0);

        /* Path which doesn't exist, but contains weird stuff */

        p = strjoina(temp, "/idontexist/..");
        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r == -ENOENT);

        r = chase(p, NULL, CHASE_NONEXISTENT, &result, NULL);
        assert_se(r == -ENOENT);

        p = strjoina(temp, "/target");
        q = strjoina(temp, "/top");
        assert_se(symlink(q, p) >= 0);
        p = strjoina(temp, "/target/idontexist");
        r = chase(p, NULL, 0, &result, NULL);
        assert_se(r == -ENOENT);

        if (geteuid() == 0 && !userns_has_single_user()) {
                p = strjoina(temp, "/priv1");
                ASSERT_OK(mkdir(p, 0755));

                q = strjoina(p, "/priv2");
                ASSERT_OK(mkdir(q, 0755));

                ASSERT_OK(chase(q, NULL, CHASE_SAFE, NULL, NULL));

                ASSERT_OK(chown(q, UID_NOBODY, GID_NOBODY));
                ASSERT_OK(chase(q, NULL, CHASE_SAFE, NULL, NULL));

                ASSERT_OK(chown(p, UID_NOBODY, GID_NOBODY));
                ASSERT_OK(chase(q, NULL, CHASE_SAFE, NULL, NULL));

                assert_se(chown(q, 0, 0) >= 0);
                assert_se(chase(q, NULL, CHASE_SAFE, NULL, NULL) == -ENOLINK);

                ASSERT_OK(rmdir(q));
                ASSERT_OK(symlink("/etc/passwd", q));
                assert_se(chase(q, NULL, CHASE_SAFE, NULL, NULL) == -ENOLINK);

                assert_se(chown(p, 0, 0) >= 0);
                ASSERT_OK(chase(q, NULL, CHASE_SAFE, NULL, NULL));
        }

        p = strjoina(temp, "/machine-id-test");
        ASSERT_OK(symlink("/usr/../etc/./machine-id", p));

        r = chase(p, NULL, 0, NULL, &pfd);
        if (r != -ENOENT && sd_id128_get_machine(NULL) >= 0) {
                _cleanup_close_ int fd = -EBADF;
                sd_id128_t a, b;

                ASSERT_OK(pfd);

                fd = fd_reopen(pfd, O_RDONLY|O_CLOEXEC);
                ASSERT_OK(fd);
                safe_close(pfd);

                ASSERT_OK(id128_read_fd(fd, ID128_FORMAT_PLAIN, &a));
                ASSERT_OK(sd_id128_get_machine(&b));
                assert_se(sd_id128_equal(a, b));
        }

        assert_se(lstat(p, &st) >= 0);
        r = chase_and_unlink(p, NULL, 0, 0, &result);
        assert_se(r == 0);
        assert_se(path_equal(result, p));
        result = mfree(result);
        assert_se(lstat(p, &st) == -1 && errno == ENOENT);

        /* Test CHASE_NOFOLLOW */

        p = strjoina(temp, "/target");
        q = strjoina(temp, "/symlink");
        assert_se(symlink(p, q) >= 0);
        r = chase(q, NULL, CHASE_NOFOLLOW, &result, &pfd);
        ASSERT_OK(r);
        ASSERT_OK(pfd);
        assert_se(path_equal(result, q));
        ASSERT_OK(fstat(pfd, &st));
        assert_se(S_ISLNK(st.st_mode));
        result = mfree(result);
        pfd = safe_close(pfd);

        /* s1 -> s2 -> nonexistent */
        q = strjoina(temp, "/s1");
        ASSERT_OK(symlink("s2", q));
        p = strjoina(temp, "/s2");
        ASSERT_OK(symlink("nonexistent", p));
        r = chase(q, NULL, CHASE_NOFOLLOW, &result, &pfd);
        ASSERT_OK(r);
        ASSERT_OK(pfd);
        assert_se(path_equal(result, q));
        ASSERT_OK(fstat(pfd, &st));
        assert_se(S_ISLNK(st.st_mode));
        result = mfree(result);
        pfd = safe_close(pfd);

        /* Test CHASE_STEP */

        p = strjoina(temp, "/start");
        r = chase(p, NULL, CHASE_STEP, &result, NULL);
        assert_se(r == 0);
        p = strjoina(temp, "/top/dot/dotdota");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        r = chase(p, NULL, CHASE_STEP, &result, NULL);
        assert_se(r == 0);
        p = strjoina(temp, "/top/dotdota");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        r = chase(p, NULL, CHASE_STEP, &result, NULL);
        assert_se(r == 0);
        p = strjoina(temp, "/top/../a");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        r = chase(p, NULL, CHASE_STEP, &result, NULL);
        assert_se(r == 0);
        p = strjoina(temp, "/a");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        r = chase(p, NULL, CHASE_STEP, &result, NULL);
        assert_se(r == 0);
        p = strjoina(temp, "/b");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        r = chase(p, NULL, CHASE_STEP, &result, NULL);
        assert_se(r == 0);
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        r = chase("/usr", NULL, CHASE_STEP, &result, NULL);
        assert_se(r > 0);
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        /* Make sure that symlinks in the "root" path are not resolved, but those below are */
        p = strjoina("/etc/..", temp, "/self");
        assert_se(symlink(".", p) >= 0);
        q = strjoina(p, "/top/dot/dotdota");
        r = chase(q, p, 0, &result, NULL);
        assert_se(r > 0);
        assert_se(path_equal(path_startswith(result, p), "usr"));
        result = mfree(result);

        /* Test CHASE_PROHIBIT_SYMLINKS */

        assert_se(chase("top/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS, NULL, NULL) == -EREMCHG);
        assert_se(chase("top/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS|CHASE_WARN, NULL, NULL) == -EREMCHG);
        assert_se(chase("top/dotdot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS, NULL, NULL) == -EREMCHG);
        assert_se(chase("top/dotdot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS|CHASE_WARN, NULL, NULL) == -EREMCHG);
        assert_se(chase("top/dot/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS, NULL, NULL) == -EREMCHG);
        assert_se(chase("top/dot/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS|CHASE_WARN, NULL, NULL) == -EREMCHG);

 cleanup:
        ASSERT_OK(rm_rf(temp, REMOVE_ROOT|REMOVE_PHYSICAL));
}

TEST(chaseat) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *result = NULL;
        _cleanup_closedir_ DIR *dir = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        struct stat st;
        const char *p;

        ASSERT_OK(tfd = mkdtemp_open(NULL, 0, &t));

        /* Test that AT_FDCWD with CHASE_AT_RESOLVE_IN_ROOT resolves against / and not the current working
         * directory. */

        ASSERT_OK(symlinkat("/usr", tfd, "abc"));

        p = strjoina(t, "/abc");
        ASSERT_OK(chaseat(AT_FDCWD, p, CHASE_AT_RESOLVE_IN_ROOT, &result, NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        /* If the file descriptor points to the root directory, the result will be absolute. */

        fd = open("/", O_CLOEXEC | O_DIRECTORY | O_PATH);
        ASSERT_OK(fd);

        ASSERT_OK(chaseat(fd, p, 0, &result, NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        ASSERT_OK(chaseat(fd, p, CHASE_AT_RESOLVE_IN_ROOT, &result, NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        fd = safe_close(fd);

        /* Same but with XAT_FDROOT */
        _cleanup_close_ int found_fd1 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, p, 0, &result, &found_fd1));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        _cleanup_close_ int found_fd2 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, p, CHASE_AT_RESOLVE_IN_ROOT, &result, &found_fd2));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);
        assert(fd_inode_same(found_fd1, found_fd2) > 0);

        /* Do the same XAT_FDROOT tests again, this time without querying the path, so that the open_tree()
         * shortcut can work */
        _cleanup_close_ int found_fd3 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, p, 0, NULL, &found_fd3));
        assert(fd_inode_same(found_fd1, found_fd3) > 0);
        assert(fd_inode_same(found_fd2, found_fd3) > 0);

        _cleanup_close_ int found_fd4 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, p, CHASE_AT_RESOLVE_IN_ROOT, NULL, &found_fd4));
        assert(fd_inode_same(found_fd1, found_fd4) > 0);
        assert(fd_inode_same(found_fd2, found_fd4) > 0);
        assert(fd_inode_same(found_fd3, found_fd4) > 0);

        found_fd1 = safe_close(found_fd1);
        found_fd2 = safe_close(found_fd2);
        found_fd3 = safe_close(found_fd3);
        found_fd4 = safe_close(found_fd4);

        /* If the file descriptor does not point to the root directory, the result will be relative
         * unless the result is outside of the specified file descriptor. */

        ASSERT_OK(chaseat(tfd, "abc", 0, &result, NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "/abc", 0, &result, NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        assert_se(chaseat(tfd, "abc", CHASE_AT_RESOLVE_IN_ROOT, NULL, NULL) == -ENOENT);
        assert_se(chaseat(tfd, "/abc", CHASE_AT_RESOLVE_IN_ROOT, NULL, NULL) == -ENOENT);

        ASSERT_OK(chaseat(tfd, "abc", CHASE_AT_RESOLVE_IN_ROOT | CHASE_NONEXISTENT, &result, NULL));
        ASSERT_STREQ(result, "usr");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "/abc", CHASE_AT_RESOLVE_IN_ROOT | CHASE_NONEXISTENT, &result, NULL));
        ASSERT_STREQ(result, "usr");
        result = mfree(result);

        /* Test that absolute path or not are the same when resolving relative to a directory file
         * descriptor and that we always get a relative path back. */

        ASSERT_OK(fd = openat(tfd, "def", O_CREAT|O_CLOEXEC, 0700));
        fd = safe_close(fd);
        ASSERT_OK(symlinkat("/def", tfd, "qed"));
        ASSERT_OK(chaseat(tfd, "qed", CHASE_AT_RESOLVE_IN_ROOT, &result, NULL));
        ASSERT_STREQ(result, "def");
        result = mfree(result);
        ASSERT_OK(chaseat(tfd, "/qed", CHASE_AT_RESOLVE_IN_ROOT, &result, NULL));
        ASSERT_STREQ(result, "def");
        result = mfree(result);

        /* Valid directory file descriptor without CHASE_AT_RESOLVE_IN_ROOT should resolve symlinks against
         * host's root. */
        assert_se(chaseat(tfd, "/qed", 0, NULL, NULL) == -ENOENT);

        /* Test CHASE_PARENT */

        ASSERT_OK(fd = open_mkdir_at(tfd, "chase", O_CLOEXEC, 0755));
        ASSERT_OK(symlinkat("/def", fd, "parent"));
        fd = safe_close(fd);

        /* Make sure that when we chase a symlink parent directory, that we chase the parent directory of the
         * symlink target and not the symlink itself. But if we add CHASE_NOFOLLOW, we get the parent
         * directory of the symlink itself. */

        ASSERT_OK(chaseat(tfd, "chase/parent", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT, &result, &fd));
        ASSERT_OK(faccessat(fd, "def", F_OK, 0));
        ASSERT_STREQ(result, "def");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "chase/parent", CHASE_AT_RESOLVE_IN_ROOT|CHASE_PARENT|CHASE_NOFOLLOW, &result, &fd));
        ASSERT_OK(faccessat(fd, "parent", F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "chase/parent");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "chase", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT, &result, &fd));
        ASSERT_OK(faccessat(fd, "chase", F_OK, 0));
        ASSERT_STREQ(result, "chase");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "/", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT, &result, NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        assert_se(chaseat(tfd, ".", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT, &result, NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        /* Test CHASE_MKDIR_0755 */

        ASSERT_OK(chaseat(tfd, "m/k/d/i/r", CHASE_MKDIR_0755|CHASE_NONEXISTENT, &result, NULL));
        ASSERT_OK(faccessat(tfd, "m/k/d/i", F_OK, 0));
        assert_se(RET_NERRNO(faccessat(tfd, "m/k/d/i/r", F_OK, 0)) == -ENOENT);
        ASSERT_STREQ(result, "m/k/d/i/r");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "m/../q", CHASE_MKDIR_0755|CHASE_NONEXISTENT, &result, NULL));
        ASSERT_OK(faccessat(tfd, "m", F_OK, 0));
        assert_se(RET_NERRNO(faccessat(tfd, "q", F_OK, 0)) == -ENOENT);
        ASSERT_STREQ(result, "q");
        result = mfree(result);

        assert_se(chaseat(tfd, "i/../p", CHASE_MKDIR_0755|CHASE_NONEXISTENT, NULL, NULL) == -ENOENT);

        /* Test CHASE_EXTRACT_FILENAME */

        ASSERT_OK(chaseat(tfd, "chase/parent", CHASE_AT_RESOLVE_IN_ROOT|CHASE_PARENT|CHASE_NOFOLLOW|CHASE_EXTRACT_FILENAME, &result, &fd));
        ASSERT_OK(faccessat(fd, result, F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "parent");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "chase", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT|CHASE_EXTRACT_FILENAME, &result, &fd));
        ASSERT_OK(faccessat(fd, result, F_OK, 0));
        ASSERT_STREQ(result, "chase");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, "/", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT|CHASE_EXTRACT_FILENAME, &result, NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, ".", CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT|CHASE_EXTRACT_FILENAME, &result, NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, NULL, CHASE_PARENT|CHASE_AT_RESOLVE_IN_ROOT|CHASE_EXTRACT_FILENAME, &result, NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        /* Test chase_and_openat() */

        fd = chase_and_openat(tfd, "o/p/e/n/f/i/l/e", CHASE_MKDIR_0755, O_CREAT|O_EXCL|O_CLOEXEC, NULL);
        ASSERT_OK(fd);
        ASSERT_OK(fd_verify_regular(fd));
        fd = safe_close(fd);

        fd = chase_and_openat(tfd, "o/p/e/n/d/i/r", CHASE_MKDIR_0755, O_DIRECTORY|O_CREAT|O_EXCL|O_CLOEXEC, NULL);
        ASSERT_OK(fd);
        ASSERT_OK(fd_verify_directory(fd));
        fd = safe_close(fd);

        fd = chase_and_openat(tfd, NULL, CHASE_PARENT|CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY|O_CLOEXEC, &result);
        ASSERT_OK(fd);
        ASSERT_STREQ(result, ".");
        fd = safe_close(fd);
        result = mfree(result);

        /* Test chase_and_openatdir() */

        ASSERT_OK(chase_and_opendirat(tfd, "o/p/e/n/d/i", 0, &result, &dir));
        FOREACH_DIRENT(de, dir, assert_not_reached())
                ASSERT_STREQ(de->d_name, "r");
        ASSERT_STREQ(result, "o/p/e/n/d/i");
        result = mfree(result);

        /* Test chase_and_statat() */

        ASSERT_OK(chase_and_statat(tfd, "o/p", 0, &result, &st));
        ASSERT_OK(stat_verify_directory(&st));
        ASSERT_STREQ(result, "o/p");
        result = mfree(result);

        /* Test chase_and_accessat() */

        ASSERT_OK(chase_and_accessat(tfd, "o/p/e", 0, F_OK, &result));
        ASSERT_STREQ(result, "o/p/e");
        result = mfree(result);

        /* Test chase_and_fopenat_unlocked() */

        ASSERT_OK(chase_and_fopenat_unlocked(tfd, "o/p/e/n/f/i/l/e", 0, "re", &result, &f));
        assert_se(fread(&(char[1]) {}, 1, 1, f) == 0);
        assert_se(feof(f));
        f = safe_fclose(f);
        ASSERT_STREQ(result, "o/p/e/n/f/i/l/e");
        result = mfree(result);

        /* Test chase_and_unlinkat() */

        ASSERT_OK(chase_and_unlinkat(tfd, "o/p/e/n/f/i/l/e", 0, 0, &result));
        ASSERT_STREQ(result, "o/p/e/n/f/i/l/e");
        result = mfree(result);

        /* Test chase_and_open_parent_at() */

        ASSERT_OK(fd = chase_and_open_parent_at(tfd, "chase/parent", CHASE_AT_RESOLVE_IN_ROOT|CHASE_NOFOLLOW, &result));
        ASSERT_OK(faccessat(fd, result, F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "parent");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(fd = chase_and_open_parent_at(tfd, "chase", CHASE_AT_RESOLVE_IN_ROOT, &result));
        ASSERT_OK(faccessat(fd, result, F_OK, 0));
        ASSERT_STREQ(result, "chase");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(fd = chase_and_open_parent_at(tfd, "/", CHASE_AT_RESOLVE_IN_ROOT, &result));
        ASSERT_STREQ(result, ".");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(fd = chase_and_open_parent_at(tfd, ".", CHASE_AT_RESOLVE_IN_ROOT, &result));
        ASSERT_STREQ(result, ".");
        fd = safe_close(fd);
        result = mfree(result);
}

TEST(chaseat_make_absolute) {
        /* Absolute results must stay unchanged. Relative results must use an absolute or cwd-relative
         * base while preserving unresolved interior ".." components. */
        _cleanup_free_ char *cwd = NULL, *ret = NULL, *expected = NULL;

        ASSERT_OK(safe_getcwd(&cwd));

        ASSERT_OK(chaseat_make_absolute("/hoge", /* base= */ NULL, &ret));
        ASSERT_STREQ(ret, "/hoge");

        ret = mfree(ret);

        ASSERT_OK(chaseat_make_absolute("/hoge", "a/b/c", &ret));
        ASSERT_STREQ(ret, "/hoge");

        ret = mfree(ret);

        ASSERT_OK(chaseat_make_absolute("hoge", "/a/b//./c///", &ret));
        ASSERT_STREQ(ret, "/a/b/c/hoge");

        ret = mfree(ret);

        ASSERT_OK(chaseat_make_absolute("hoge", "a/b//./c///", &ret));
        expected = ASSERT_NOT_NULL(path_join(cwd, "a/b/c/hoge"));
        ASSERT_STREQ(ret, expected);

        ret = mfree(ret);
        expected = mfree(expected);

        ASSERT_OK(chaseat_make_absolute("./hoge/aaa/../././b", "/a/b//./c///", &ret));
        ASSERT_STREQ(ret, "/a/b/c/hoge/aaa/../././b");

        ret = mfree(ret);

        ASSERT_OK(chaseat_make_absolute("./hoge/aaa/../././b", "a/b//./c///", &ret));
        expected = ASSERT_NOT_NULL(path_join(cwd, "a/b/c/hoge/aaa/../././b"));
        ASSERT_STREQ(ret, expected);
}

TEST(chaseat_make_absolute_relative) {
        /* Relative results must become absolute without changing unresolved interior components or resolving
         * symlinks in the base. A "/" base must produce a single leading slash. Leading ".." components must
         * remove matching base components and stop at "/". */
        const struct {
                const char *path;
                const char *base;
                const char *expected;
        } cases[] = {
                { "file",          "/",    "/file" },
                { "./file",        "/",    "/file" },
                { "./file/./more", "/",    "/file/./more" },
                { "./",            "/",    "/" },
                { "./",            "/a/b", "/a/b/" },
                { ".",             "/",    "/" },
                { "..",            "/",    "/" },
                { "../file",       "/a/b", "/a/file" },
                { "../../file",    "/a/b", "/file" },
                { "../../../file", "/a/b", "/file" },
                { "../..",         "/a/b", "/" },
                { "../leaf/file",  "/a/b", "/a/leaf/file" },
                { "..file",        "/a/b", "/a/b/..file" },
        };

        FOREACH_ELEMENT(c, cases) {
                _cleanup_free_ char *path = NULL;
                ASSERT_OK(chaseat_make_absolute(c->path, c->base, &path));
                ASSERT_STREQ(path, c->expected);
        }

        /* A stored path inside another root can name an unrelated symlink in the host filesystem. */
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &tmpdir));
        _cleanup_free_ char *prefix = ASSERT_PTR(path_join(tmpdir, "root"));
        _cleanup_free_ char *expected = ASSERT_PTR(path_join(prefix, "file"));
        ASSERT_OK_ERRNO(symlink("/", prefix));

        _cleanup_free_ char *path = NULL;
        ASSERT_OK(chaseat_make_absolute("file", prefix, &path));
        ASSERT_STREQ(path, expected);
}

TEST(trailing_dot_dot) {
        _cleanup_free_ char *path = NULL, *fdpath = NULL;
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(chase("/usr/..", NULL, CHASE_PARENT, &path, &fd));
        assert_se(path_equal(path, "/"));
        ASSERT_OK(fd_get_path(fd, &fdpath));
        assert_se(path_equal(fdpath, "/"));

        path = mfree(path);
        fdpath = mfree(fdpath);
        fd = safe_close(fd);

        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        ASSERT_OK(mkdtemp_malloc(NULL, &t));
        _cleanup_free_ char *sub = ASSERT_PTR(path_join(t, "a/b/c/d"));
        ASSERT_OK(mkdir_p(sub, 0700));
        _cleanup_free_ char *suffixed = ASSERT_PTR(path_join(sub, ".."));
        ASSERT_OK(chase(suffixed, NULL, CHASE_PARENT, &path, &fd));
        _cleanup_free_ char *expected1 = ASSERT_PTR(path_join(t, "a/b/c"));
        _cleanup_free_ char *expected2 = ASSERT_PTR(path_join(t, "a/b"));

        assert_se(path_equal(path, expected1));
        ASSERT_OK(fd_get_path(fd, &fdpath));
        assert_se(path_equal(fdpath, expected2));
}

TEST(use_chase_as_mkdir_p) {
        _cleanup_free_ char *p = NULL;
        ASSERT_OK_ERRNO(asprintf(&p, "/tmp/chasemkdir%" PRIu64 "/a/b/c", random_u64()));

        _cleanup_close_ int fd = -EBADF;
        ASSERT_OK(chase(p, NULL, CHASE_PREFIX_ROOT|CHASE_MKDIR_0755, NULL, &fd));

        ASSERT_OK_EQ(inode_same_at(AT_FDCWD, p, fd, NULL, AT_EMPTY_PATH), 1);

        _cleanup_close_ int fd2 = -EBADF;
        ASSERT_OK(chase(p, p, CHASE_PREFIX_ROOT|CHASE_MKDIR_0755, NULL, &fd2));

        _cleanup_free_ char *pp = ASSERT_PTR(path_join(p, p));

        ASSERT_OK_EQ(inode_same_at(AT_FDCWD, pp, fd2, NULL, AT_EMPTY_PATH), 1);

        _cleanup_free_ char *f = NULL;
        ASSERT_OK(path_extract_directory(p, &f));

        _cleanup_free_ char *ff = NULL;
        ASSERT_OK(path_extract_directory(f, &ff));

        _cleanup_free_ char *fff = NULL;
        ASSERT_OK(path_extract_directory(ff, &fff));

        ASSERT_OK(rm_rf(fff, REMOVE_PHYSICAL));
}

TEST(chase_must_be_regular_fs) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *file = NULL, *dir = NULL, *fifo = NULL, *link_file = NULL, *link_proc = NULL,
                *new_excl = NULL, *new_creat = NULL, *resolved = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_closedir_ DIR *d = NULL;
        struct stat st;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_NOT_NULL(file = path_join(t, "file"));
        ASSERT_NOT_NULL(dir = path_join(t, "dir"));
        ASSERT_NOT_NULL(fifo = path_join(t, "fifo"));
        ASSERT_NOT_NULL(link_file = path_join(t, "link_file"));
        ASSERT_NOT_NULL(link_proc = path_join(t, "link_proc"));
        ASSERT_NOT_NULL(new_excl = path_join(t, "new_excl"));
        ASSERT_NOT_NULL(new_creat = path_join(t, "new_creat"));

        ASSERT_OK(write_string_file(file, "1234\n", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK_ERRNO(mkfifoat(tfd, "fifo", 0600));
        ASSERT_OK_ERRNO(symlinkat("file", tfd, "link_file"));
        ASSERT_OK_ERRNO(symlinkat("/proc/version", tfd, "link_proc"));

        /* Regular files, directories, and symlinks on a regular filesystem pass across all helpers. */
        ASSERT_OK(chase(file, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &fd));
        fd = safe_close(fd);
        ASSERT_OK(chase(file, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, &resolved, &fd));
        resolved = mfree(resolved);
        fd = safe_close(fd);

        ASSERT_OK(fd = chase_and_open(link_file, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_RDONLY|O_NONBLOCK|O_CLOEXEC, /* ret_path= */ NULL));
        fd = safe_close(fd);
        ASSERT_OK(chase_and_fopen_unlocked(link_file, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, "re", /* ret_path= */ NULL, &f));
        f = safe_fclose(f);
        ASSERT_OK(chase_and_opendir(dir, /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &d));
        d = safe_closedir(d);
        ASSERT_OK(chase_and_stat(file, /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &st));
        ASSERT_OK(chase_and_access(file, /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, F_OK, /* ret_path= */ NULL));

        /* Creating new files on a regular filesystem works with and without O_EXCL. */
        ASSERT_OK(fd = chase_and_open(new_excl, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC, /* ret_path= */ NULL));
        fd = safe_close(fd);
        ASSERT_OK(fd = chase_and_open(new_creat, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_CREAT|O_RDWR|O_CLOEXEC, /* ret_path= */ NULL));
        fd = safe_close(fd);

        /* Non-regular file on a regular filesystem still fails with -EBADFD, not blocking. */
        ASSERT_ERROR(chase_and_open(fifo, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_RDONLY|O_NONBLOCK, /* ret_path= */ NULL), EBADFD);

        if (path_is_fs_type("/proc", PROC_SUPER_MAGIC) > 0) {
                /* Both the shortcut (ret_path == NULL) and the chase loop (ret_path != NULL) reject procfs. */
                ASSERT_ERROR(chase("/proc/version", /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &fd), EMEDIUMTYPE);
                ASSERT_ERROR(chase("/proc/version", /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, &resolved, &fd), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_open("/proc/version", /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_RDONLY|O_NONBLOCK, /* ret_path= */ NULL), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_open(link_proc, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_RDONLY|O_NONBLOCK, /* ret_path= */ NULL), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_fopen_unlocked(link_proc, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, "re", /* ret_path= */ NULL, &f), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_opendir("/proc", /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &d), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_stat("/proc/version", /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &st), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_access("/proc/version", /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, F_OK, /* ret_path= */ NULL), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_open("/proc/nonexistent", /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, O_CREAT|O_WRONLY, /* ret_path= */ NULL), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_open("/proc/nonexistent", /* root= */ NULL, CHASE_MUST_BE_REGULAR_FS, O_CREAT|O_EXCL|O_WRONLY, /* ret_path= */ NULL), EMEDIUMTYPE);

                /* The symlink itself lives on a regular filesystem, so CHASE_NOFOLLOW succeeds. */
                ASSERT_OK(chase(link_proc, /* root= */ NULL, CHASE_NOFOLLOW|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, &fd));
                fd = safe_close(fd);

                /* Empty-path operations against an already-pinned procfs fd also reject it. */
                _cleanup_close_ int pfd = ASSERT_OK(xopenat(AT_FDCWD, "/proc", O_PATH|O_DIRECTORY|O_CLOEXEC));
                ASSERT_ERROR(chaseat(pfd, "", CHASE_MUST_BE_DIRECTORY|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, /* ret_fd= */ NULL), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_openat(pfd, "", CHASE_MUST_BE_DIRECTORY|CHASE_MUST_BE_REGULAR_FS, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), EMEDIUMTYPE);
        }

        if (path_is_fs_type("/sys", SYSFS_MAGIC) > 0)
                ASSERT_ERROR(chase("/sys", /* root= */ NULL, CHASE_MUST_BE_DIRECTORY|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, /* ret_fd= */ NULL), EMEDIUMTYPE);
}

static int intro(void) {
        arg_test_dir = saved_argv[1];
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
