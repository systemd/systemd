/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <unistd.h>

#include "alloc-util.h"
#include "argv-util.h"
#include "capability-util.h"
#include "chase.h"
#include "dirent-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "id128-util.h"
#include "label-util.h"
#include "mkdir.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "random-util.h"
#include "rlimit-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "umask-util.h"
#include "user-util.h"

static const char *arg_test_dir = NULL;

static void test_chase_split_prefix_filename_one(const char *path, const char *root, const char *expected) {
        /* A path in the chase fixture may resolve through a symlink or to its root. Extracting the
         * filename from the resolved path must match CHASE_EXTRACT_FILENAME_HARDER. */
        _cleanup_free_ char *ret1 = NULL, *ret2 = NULL, *fname = NULL;

        log_debug("/* %s(path=%s, root=%s) */", __func__, path, strnull(root));

        ASSERT_OK_POSITIVE(chase(path, root, CHASE_EXTRACT_FILENAME_HARDER, &ret1, /* ret_fd= */ NULL));
        ASSERT_STREQ(ret1, expected);

        ASSERT_OK_POSITIVE(chase(path, root, /* flags= */ 0, &ret2, /* ret_fd= */ NULL));
        ASSERT_OK(chase_split_prefix_filename(ret2, root, /* ret_dir= */ NULL, &fname));
        ASSERT_STREQ(fname, expected);
}

TEST(chase_split_prefix_filename) {
        /* Relative and absolute chase results must split into the directory path and filename used
         * with CHASE_PARENT's fd. A result ending in ".." must retain that directory path and use "."
         * as the filename. A temporary root prefix must remain in the returned directory path. */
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
                ASSERT_PATH_EQ(dir, c->dir);
                ASSERT_STREQ(filename, c->filename);

                /* Callers may request the directory path or filename independently. */
                dir = mfree(dir);
                filename = mfree(filename);
                ASSERT_EQ(chase_split_prefix_filename(c->path, /* root= */ NULL, &dir, /* ret_filename= */ NULL), c->result);
                ASSERT_PATH_EQ(dir, c->dir);
                ASSERT_EQ(chase_split_prefix_filename(c->path, /* root= */ NULL, /* ret_dir= */ NULL, &filename), c->result);
                ASSERT_STREQ(filename, c->filename);
        }

        /* A resolved path includes its root prefix, including when the result is the root itself. */
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        _cleanup_free_ char *dir = NULL, *filename = NULL;

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &root));
        ASSERT_OK(chase_split_prefix_filename(strjoina(root, "/file"), root, &dir, &filename));
        ASSERT_PATH_EQ(dir, root);
        ASSERT_STREQ(filename, "file");

        dir = mfree(dir);
        filename = mfree(filename);
        ASSERT_OK(chase_split_prefix_filename(root, root, &dir, &filename));
        ASSERT_PATH_EQ(dir, root);
        ASSERT_STREQ(filename, ".");

        /* Invalid input and paths outside the supplied root must leave the outputs unchanged. */
        ASSERT_ERROR(chase_split_prefix_filename("", /* root= */ NULL, &dir, &filename), EINVAL);
        ASSERT_ERROR(chase_split_prefix_filename(strjoina(root, "-other/file"), root, &dir, &filename), EINVAL);
        ASSERT_ERROR(chase_split_prefix_filename("file", root, &dir, &filename), EINVAL);
        ASSERT_PATH_EQ(dir, root);
        ASSERT_STREQ(filename, ".");
}

TEST(chase_and_unlink_root) {
        /* A temporary root contains an empty directory with the root's basename. Removing the root
         * must fail without removing that child. Relative ancestor lookup must reject removal too. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF, sub_fd = -EBADF;
        struct stat st;

        root_fd = ASSERT_OK(mkdtemp_open("/var/tmp/test-chase.XXXXXX", /* flags= */ 0, &t));
        const char *name = last_path_component(t);
        ASSERT_OK_ERRNO(mkdirat(root_fd, name, 0700));
        ASSERT_OK_ERRNO(mkdirat(root_fd, "sub", 0700));
        sub_fd = ASSERT_OK(xopenat(root_fd, "sub", O_PATH|O_DIRECTORY));

        /* The path wrapper must recognize the configured root before extracting its filename. */
        ASSERT_ERROR(chase_and_unlink(t, t, /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_ERROR(chase_and_unlink("/", t, CHASE_PREFIX_ROOT, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_OK_ERRNO(fstatat(root_fd, name, &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_TRUE(S_ISDIR(st.st_mode));

        /* Root and ancestor results have no filename to remove relative to the returned fd. */
        FOREACH_STRING(path, "/", ".", "")
                ASSERT_ERROR(chase_and_unlinkat(root_fd, root_fd, path, CHASE_EMPTY_PATH, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_ERROR(chase_and_unlinkat(root_fd, sub_fd, "..", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_OK_ERRNO(fstatat(root_fd, name, &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_TRUE(S_ISDIR(st.st_mode));
}

TEST(chase) {
        /* A temporary directory contains symlinks to relative paths, absolute paths, and the root.
         * Path and fd results must match the chase flags and stay within a configured root. */
        _cleanup_free_ char *result = NULL, *pwd = NULL;
        _cleanup_close_ int pfd = -EBADF;
        char *temp;
        const char *top, *p, *pslash, *q, *qslash;
        struct stat st;

        temp = strjoina(arg_test_dir ?: "/tmp", "/test-chase.XXXXXX");
        ASSERT_NOT_NULL(mkdtemp(temp));

        top = strjoina(temp, "/top");
        ASSERT_OK(mkdir(top, 0700));

        p = strjoina(top, "/dot");
        if (symlink(".", p) < 0) {
                ASSERT_TRUE(IN_SET(errno, EINVAL, ENOSYS, ENOTTY, EPERM));
                log_tests_skipped_errno(errno, "symlink() not possible");
                goto cleanup;
        };

        p = strjoina(top, "/dotdot");
        ASSERT_OK_ERRNO(symlink("..", p));

        p = strjoina(top, "/dotdota");
        ASSERT_OK_ERRNO(symlink("../a", p));

        p = strjoina(temp, "/a");
        ASSERT_OK_ERRNO(symlink("b", p));

        p = strjoina(temp, "/b");
        ASSERT_OK_ERRNO(symlink("/usr", p));

        p = strjoina(temp, "/start");
        ASSERT_OK_ERRNO(symlink("top/dot/dotdota", p));

        /* Paths that use symlinks underneath the "root" */

        ASSERT_OK_POSITIVE(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/usr");
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase(p, "/.//../../../", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/usr");
        result = mfree(result);

        pslash = strjoina(p, "/");
        ASSERT_OK_POSITIVE(chase(pslash, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/usr/");
        result = mfree(result);

        ASSERT_ERROR(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);
        ASSERT_ERROR(chase(pslash, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);

        q = strjoina(temp, "/usr");

        ASSERT_OK_ZERO(chase(p, temp, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, q);
        result = mfree(result);

        qslash = strjoina(q, "/");

        ASSERT_OK_ZERO(chase(pslash, temp, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, qslash);
        result = mfree(result);

        ASSERT_OK_ERRNO(mkdir(q, 0700));

        ASSERT_OK_POSITIVE(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, q);
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase(pslash, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, qslash);
        result = mfree(result);

        p = strjoina(temp, "/slash");
        ASSERT_OK_ERRNO(symlink("/", p));

        ASSERT_OK_POSITIVE(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/");
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, temp);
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
        ASSERT_OK_ERRNO(symlink("../../..", p));

        ASSERT_OK_POSITIVE(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, temp);
        result = mfree(result);

        p = strjoina(temp, "/6dotsusr");
        ASSERT_OK_ERRNO(symlink("../../../usr", p));

        ASSERT_OK_POSITIVE(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, q);
        result = mfree(result);

        p = strjoina(temp, "/top/8dotsusr");
        ASSERT_OK_ERRNO(symlink("../../../../usr", p));

        ASSERT_OK_POSITIVE(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, q);
        result = mfree(result);

        /* Paths that contain repeated slashes */

        p = strjoina(temp, "/slashslash");
        ASSERT_OK_ERRNO(symlink("///usr///", p));

        ASSERT_OK_POSITIVE(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/usr");
        ASSERT_STREQ(result, "/usr"); /* we guarantee that we drop redundant slashes */
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase(p, temp, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, q);
        result = mfree(result);

        /* Paths underneath the "root" with different UIDs while using CHASE_SAFE */

        if (geteuid() == 0 && !userns_has_single_user()) {
                p = strjoina(temp, "/user");
                ASSERT_OK_ERRNO(mkdir(p, 0755));
                ASSERT_OK_ERRNO(chown(p, UID_NOBODY, GID_NOBODY));

                q = strjoina(temp, "/user/root");
                ASSERT_OK_ERRNO(mkdir(q, 0755));

                p = strjoina(q, "/link");
                ASSERT_OK_ERRNO(symlink("/", p));

                /* Fail when user-owned directories contain root-owned subdirectories. */
                ASSERT_ERROR(chase(p, temp, CHASE_SAFE, &result, /* ret_fd= */ NULL), ENOLINK);
                result = mfree(result);

                /* Allow this when the user-owned directories are all in the "root". */
                ASSERT_OK_POSITIVE(chase(p, q, CHASE_SAFE, &result, /* ret_fd= */ NULL));
                result = mfree(result);
        }

        /* Paths using . */

        ASSERT_OK_POSITIVE(chase("/etc/./.././", /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/");
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase("/etc/./.././", "/etc", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, "/etc");
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase("/../.././//../../etc", /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/etc");
        result = mfree(result);

        ASSERT_OK_ZERO(chase("/../.././//../../test-chase.fsldajfl", /* root= */ NULL, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/test-chase.fsldajfl");
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase("/../.././//../../etc", "/", CHASE_PREFIX_ROOT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/etc");
        result = mfree(result);

        ASSERT_OK_ZERO(chase("/../.././//../../test-chase.fsldajfl", "/", CHASE_PREFIX_ROOT|CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/test-chase.fsldajfl");
        result = mfree(result);

        ASSERT_OK(chase("/.path/with/dot", temp, CHASE_PREFIX_ROOT|CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        q = strjoina(temp, "/.path/with/dot");
        ASSERT_STREQ(result, q);
        result = mfree(result);

        ASSERT_TRUE(IN_SET(chase("/etc/machine-id/foo", /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL), -ENOTDIR, -ENOENT));
        result = mfree(result);

        /* Path that loops back to self */

        p = strjoina(temp, "/recursive-symlink");
        ASSERT_OK_ERRNO(symlink("recursive-symlink", p));
        ASSERT_ERROR(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL), ELOOP);

        /* Path which doesn't exist */

        p = strjoina(temp, "/idontexist");
        ASSERT_ERROR(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);
        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, p);
        result = mfree(result);

        p = strjoina(temp, "/idontexist/meneither");
        ASSERT_ERROR(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);

        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(result, p);
        result = mfree(result);

        /* Relative paths */

        ASSERT_OK(safe_getcwd(&pwd));

        ASSERT_OK_ERRNO(chdir(temp));

        p = "this/is/a/relative/path";
        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));

        p = strjoina(temp, "/", p);
        ASSERT_PATH_EQ(result, p);
        result = mfree(result);

        p = "this/is/a/relative/path";
        ASSERT_OK_ZERO(chase(p, temp, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));

        p = strjoina(temp, "/", p);
        ASSERT_PATH_EQ(result, p);
        result = mfree(result);

        ASSERT_OK_ERRNO(chdir(pwd));

        /* Path which doesn't exist, but contains weird stuff */

        p = strjoina(temp, "/idontexist/..");
        ASSERT_ERROR(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);

        ASSERT_ERROR(chase(p, /* root= */ NULL, CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL), ENOENT);

        p = strjoina(temp, "/target");
        q = strjoina(temp, "/top");
        ASSERT_OK_ERRNO(symlink(q, p));
        p = strjoina(temp, "/target/idontexist");
        ASSERT_ERROR(chase(p, /* root= */ NULL, /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);

        if (geteuid() == 0 && !userns_has_single_user()) {
                p = strjoina(temp, "/priv1");
                ASSERT_OK_ERRNO(mkdir(p, 0755));

                q = strjoina(p, "/priv2");
                ASSERT_OK_ERRNO(mkdir(q, 0755));

                ASSERT_OK(chase(q, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL));

                ASSERT_OK_ERRNO(chown(q, UID_NOBODY, GID_NOBODY));
                ASSERT_OK(chase(q, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL));

                ASSERT_OK(chown(p, UID_NOBODY, GID_NOBODY));
                ASSERT_OK(chase(q, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL));

                ASSERT_OK_ERRNO(chown(q, 0, 0));
                ASSERT_ERROR(chase(q, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);

                ASSERT_OK_ERRNO(rmdir(q));
                ASSERT_OK_ERRNO(symlink("/etc/passwd", q));
                ASSERT_ERROR(chase(q, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);

                ASSERT_OK_ERRNO(chown(p, 0, 0));
                ASSERT_OK(chase(q, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        }

        p = strjoina(temp, "/machine-id-test");
        ASSERT_OK_ERRNO(symlink("/usr/../etc/./machine-id", p));

        if (chase(p, /* root= */ NULL, /* flags= */ 0, /* ret_path= */ NULL, &pfd) != -ENOENT && sd_id128_get_machine(/* ret= */ NULL) >= 0) {
                _cleanup_close_ int fd = -EBADF;
                sd_id128_t a, b;

                ASSERT_OK(pfd);

                fd = fd_reopen(pfd, O_RDONLY);
                ASSERT_OK(fd);
                safe_close(pfd);

                ASSERT_OK(id128_read_fd(fd, ID128_FORMAT_PLAIN, &a));
                ASSERT_OK(sd_id128_get_machine(&b));
                ASSERT_TRUE(sd_id128_equal(a, b));
        }

        ASSERT_OK_ERRNO(lstat(p, &st));
        ASSERT_OK_ZERO(chase_and_unlink(p, /* root= */ NULL, /* chase_flags= */ 0, /* unlink_flags= */ 0, &result));
        ASSERT_PATH_EQ(result, p);
        result = mfree(result);
        ASSERT_ERROR_ERRNO(lstat(p, &st), ENOENT);

        /* Test CHASE_NOFOLLOW */

        p = strjoina(temp, "/target");
        q = strjoina(temp, "/symlink");
        ASSERT_OK_ERRNO(symlink(p, q));
        ASSERT_OK(chase(q, /* root= */ NULL, CHASE_NOFOLLOW, &result, &pfd));
        ASSERT_PATH_EQ(result, q);
        ASSERT_OK_ERRNO(fstat(pfd, &st));
        ASSERT_TRUE(S_ISLNK(st.st_mode));
        result = mfree(result);
        pfd = safe_close(pfd);

        /* s1 -> s2 -> nonexistent */
        q = strjoina(temp, "/s1");
        ASSERT_OK_ERRNO(symlink("s2", q));
        p = strjoina(temp, "/s2");
        ASSERT_OK_ERRNO(symlink("nonexistent", p));
        ASSERT_OK(chase(q, /* root= */ NULL, CHASE_NOFOLLOW, &result, &pfd));
        ASSERT_PATH_EQ(result, q);
        ASSERT_OK_ERRNO(fstat(pfd, &st));
        ASSERT_TRUE(S_ISLNK(st.st_mode));
        result = mfree(result);
        pfd = safe_close(pfd);

        /* Test CHASE_STEP */

        p = strjoina(temp, "/start");
        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        p = strjoina(temp, "/top/dot/dotdota");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        p = strjoina(temp, "/top/dotdota");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        p = strjoina(temp, "/top/../a");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        p = strjoina(temp, "/a");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        p = strjoina(temp, "/b");
        ASSERT_STREQ(p, result);
        result = mfree(result);

        ASSERT_OK_ZERO(chase(p, /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        ASSERT_OK_POSITIVE(chase("/usr", /* root= */ NULL, CHASE_STEP, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        /* Make sure that symlinks in the "root" path are not resolved, but those below are */
        p = strjoina("/etc/..", temp, "/self");
        ASSERT_OK_ERRNO(symlink(".", p));
        q = strjoina(p, "/top/dot/dotdota");
        ASSERT_OK_POSITIVE(chase(q, p, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_PATH_EQ(path_startswith(result, p), "usr");
        result = mfree(result);

        /* Test CHASE_PROHIBIT_SYMLINKS */

        ASSERT_ERROR(chase("top/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chase("top/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS|CHASE_WARN, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chase("top/dotdot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chase("top/dotdot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS|CHASE_WARN, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chase("top/dot/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chase("top/dot/dot", temp, CHASE_PREFIX_ROOT|CHASE_PROHIBIT_SYMLINKS|CHASE_WARN, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);

 cleanup:
        ASSERT_OK(rm_rf(temp, REMOVE_ROOT|REMOVE_PHYSICAL));
}

TEST(chase_and_open) {
        /* Host paths and a symlink under a temporary root must open the target or its parent according
         * to CHASE_PARENT. CHASE_EXTRACT_FILENAME must change the returned path to the final filename. */
        _cleanup_free_ char *result = NULL;
        _cleanup_close_ int fd = -EBADF;

        /* No CHASE_PARENT, no CHASE_EXTRACT_FILENAME, with ret_path — opens the target, returns full path. */
        fd = ASSERT_OK(chase_and_open("/usr/lib", /* root= */ NULL, /* chase_flags= */ 0, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_STREQ(result, "/usr/lib");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT with ret_path — opens parent dir, returns full path including final component. */
        fd = ASSERT_OK(chase_and_open("/usr/lib", /* root= */ NULL, CHASE_PARENT, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "lib", F_OK, 0));
        ASSERT_STREQ(result, "/usr/lib");
        fd = safe_close(fd);
        result = mfree(result);

        /* O_CREAT on the parent opened with CHASE_PARENT */
        ASSERT_ERROR(chase_and_open("/usr/lib", /* root= */ NULL, CHASE_PARENT, O_RDONLY|O_CREAT, /* ret_path= */ NULL), EISDIR);

        /* An empty path on the shortcut reopens the cwd and refuses O_CREAT, like the full chase */
        fd = ASSERT_OK(chase_and_open("", /* root= */ NULL, CHASE_EMPTY_PATH, O_RDONLY|O_DIRECTORY, /* ret_path= */ NULL));
        ASSERT_OK_POSITIVE(inode_same_at(AT_FDCWD, ".", fd, /* fileb= */ NULL, AT_EMPTY_PATH));
        fd = safe_close(fd);
        ASSERT_ERROR(chase_and_open("", /* root= */ NULL, CHASE_EMPTY_PATH, O_RDONLY|O_CREAT, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, "", CHASE_EMPTY_PATH, O_RDONLY|O_CREAT, /* ret_path= */ NULL), EISDIR);
        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, AT_FDCWD, "", CHASE_EMPTY_PATH, O_RDONLY|O_DIRECTORY, /* ret_path= */ NULL));
        ASSERT_OK_POSITIVE(inode_same_at(AT_FDCWD, ".", fd, /* fileb= */ NULL, AT_EMPTY_PATH));
        fd = safe_close(fd);

        /* CHASE_PARENT|CHASE_EXTRACT_FILENAME — opens parent dir, returns just the filename. */
        fd = ASSERT_OK(chase_and_open("/usr/lib", /* root= */ NULL, CHASE_PARENT|CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "lib", F_OK, 0));
        ASSERT_STREQ(result, "lib");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_EXTRACT_FILENAME only — opens the target itself, returns just the filename. */
        fd = ASSERT_OK(chase_and_open("/usr/lib", /* root= */ NULL, CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_STREQ(result, "lib");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_EXTRACT_FILENAME on a regular file (regression test for a bug where chase_and_open()
         * reopened the parent directory instead of the target file). */
        fd = ASSERT_OK(chase_and_open("/etc/os-release", /* root= */ NULL, CHASE_EXTRACT_FILENAME, O_PATH, &result));
        ASSERT_STREQ(result, "os-release");
        ASSERT_OK(fd_verify_regular(fd));
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT through a symlink — symlink is followed, parent of the target is opened. */
        fd = ASSERT_OK(chase_and_open("/etc/os-release", /* root= */ NULL, CHASE_PARENT, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_NOT_NULL(result);
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT|CHASE_NOFOLLOW through a symlink — symlink is NOT followed, parent of the
         * symlink is opened. */
        fd = ASSERT_OK(chase_and_open("/etc/os-release", /* root= */ NULL, CHASE_PARENT|CHASE_NOFOLLOW, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "os-release", F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "/etc/os-release");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT|CHASE_NOFOLLOW|CHASE_EXTRACT_FILENAME through a symlink — parent of the symlink
         * is opened, returns just the symlink name. */
        fd = ASSERT_OK(chase_and_open("/etc/os-release", /* root= */ NULL, CHASE_PARENT|CHASE_NOFOLLOW|CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "os-release", F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "os-release");
        fd = safe_close(fd);
        result = mfree(result);

        /* When the resolved path equals the root directory itself, the filename should be "." — not
         * the basename of the root directory. This is the edge case that chase_split_prefix_filename()
         * handles by stripping the root prefix before extracting, which plain path_extract_filename()
         * would get wrong. */
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        _cleanup_close_ int tfd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &tmpdir));
        /* Create a symlink to "/" — when chased under tmpdir as root, it resolves to tmpdir itself. */
        ASSERT_OK_ERRNO(symlinkat("/", tfd, "to_root"));

        _cleanup_free_ char *link_path = ASSERT_NOT_NULL(path_join(tmpdir, "to_root"));
        fd = ASSERT_OK(chase_and_open(link_path, tmpdir, /* chase_flags= */ 0, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_PATH_EQ(result, tmpdir);
        fd = safe_close(fd);
        result = mfree(result);
}

TEST(chaseat) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF, fd2 = -EBADF;
        _cleanup_free_ char *result = NULL;
        _cleanup_closedir_ DIR *dir = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        struct stat st;
        const char *p;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* Test that AT_FDCWD resolves against / and not the current working
         * directory. */

        ASSERT_OK_ERRNO(symlinkat("/usr", tfd, "abc"));

        p = strjoina(t, "/abc");
        ASSERT_OK(chaseat(XAT_FDROOT, AT_FDCWD, p, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        /* If the file descriptor points to the root directory, the result will be absolute. */

        fd = xopenat(AT_FDCWD, "/", O_DIRECTORY | O_PATH);
        ASSERT_OK(fd);

        ASSERT_OK(chaseat(XAT_FDROOT, fd, p, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        /* (XAT_FDROOT, fd-of-/, relative): fd points to "/" which is the host root, so root_fd is
         * normalized to XAT_FDROOT internally. A relative path resolves from "/". Result is absolute. */
        ASSERT_OK(chaseat(XAT_FDROOT, fd, "usr", /* flags= */ 0, &result, &fd2));
        ASSERT_STREQ(result, "/usr");
        ASSERT_TRUE(inode_same_at(fd2, /* filea= */ NULL, AT_FDCWD, "/usr", AT_EMPTY_PATH));
        result = mfree(result);
        fd2 = safe_close(fd2);

        /* Same without ret_path to exercise the shortcut. */
        ASSERT_OK(chaseat(XAT_FDROOT, fd, "usr", /* flags= */ 0, /* ret_path= */ NULL, &fd2));
        ASSERT_TRUE(inode_same_at(fd2, /* filea= */ NULL, AT_FDCWD, "/usr", AT_EMPTY_PATH));
        fd2 = safe_close(fd2);

        ASSERT_OK(chaseat(fd, fd, p, /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        fd = safe_close(fd);

        /* Same but with XAT_FDROOT */
        _cleanup_close_ int found_fd1 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, XAT_FDROOT, p, /* flags= */ 0, &result, &found_fd1));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        _cleanup_close_ int found_fd2 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, XAT_FDROOT, p, /* flags= */ 0, &result, &found_fd2));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);
        assert(fd_inode_same(found_fd1, found_fd2) > 0);

        /* Do the same XAT_FDROOT tests again, this time without querying the path, so that the open_tree()
         * shortcut can work */
        _cleanup_close_ int found_fd3 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, XAT_FDROOT, p, /* flags= */ 0, /* ret_path= */ NULL, &found_fd3));
        assert(fd_inode_same(found_fd1, found_fd3) > 0);
        assert(fd_inode_same(found_fd2, found_fd3) > 0);

        _cleanup_close_ int found_fd4 = -EBADF;
        ASSERT_OK(chaseat(XAT_FDROOT, XAT_FDROOT, p, /* flags= */ 0, /* ret_path= */ NULL, &found_fd4));
        assert(fd_inode_same(found_fd1, found_fd4) > 0);
        assert(fd_inode_same(found_fd2, found_fd4) > 0);
        assert(fd_inode_same(found_fd3, found_fd4) > 0);

        found_fd1 = safe_close(found_fd1);
        found_fd2 = safe_close(found_fd2);
        found_fd3 = safe_close(found_fd3);
        found_fd4 = safe_close(found_fd4);

        /* (XAT_FDROOT, XAT_FDROOT, relative): relative path from host root. XAT_FDROOT as dir_fd
         * redirects to root_fd which is also XAT_FDROOT (/), so "usr" resolves to /usr. Result is
         * absolute because root_fd == XAT_FDROOT. */
        ASSERT_OK(chaseat(XAT_FDROOT, XAT_FDROOT, "usr", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        /* Same without ret_path so the shortcut can fire. */
        ASSERT_OK(chaseat(XAT_FDROOT, XAT_FDROOT, "usr", /* flags= */ 0, /* ret_path= */ NULL, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, AT_FDCWD, "/usr", AT_EMPTY_PATH));
        fd = safe_close(fd);

        /* (XAT_FDROOT, AT_FDCWD, relative): relative path from current working directory. */
        _cleanup_free_ char *cwd_saved = NULL;
        ASSERT_OK(safe_getcwd(&cwd_saved));

        ASSERT_OK_ERRNO(chdir(t));

        ASSERT_OK(chaseat(XAT_FDROOT, AT_FDCWD, "abc", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, AT_FDCWD, "/usr", AT_EMPTY_PATH));
        ASSERT_STREQ(result, "/usr");
        fd = safe_close(fd);
        result = mfree(result);

        /* Same without ret_path to exercise the shortcut. */
        ASSERT_OK(chaseat(XAT_FDROOT, AT_FDCWD, "abc", /* flags= */ 0, /* ret_path= */ NULL, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, AT_FDCWD, "/usr", AT_EMPTY_PATH));
        fd = safe_close(fd);

        /* A plain file (no symlink indirection) should also work. */
        fd = ASSERT_OK(xopenat_full(tfd, "cwd_test", O_CREAT, /* xopen_flags= */ 0, 0600));
        fd = safe_close(fd);

        ASSERT_OK(chaseat(XAT_FDROOT, AT_FDCWD, "cwd_test", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, tfd, "cwd_test", AT_EMPTY_PATH));
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK_ERRNO(chdir(cwd_saved));

        /* If the file descriptor does not point to the root directory, the result will be relative
         * unless the result is outside of the specified file descriptor. */

        ASSERT_OK(chaseat(XAT_FDROOT, tfd, "abc", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "/usr");
        result = mfree(result);

        ASSERT_ERROR(chaseat(tfd, tfd, "abc", /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);
        ASSERT_ERROR(chaseat(tfd, tfd, "/abc", /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);

        ASSERT_OK(chaseat(tfd, tfd, "abc", CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "usr");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, "/abc", CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "usr");
        result = mfree(result);

        /* Test that absolute path or not are the same when resolving relative to a directory file
         * descriptor and that we always get a relative path back. */

        fd = ASSERT_OK(xopenat_full(tfd, "def", O_CREAT, /* xopen_flags= */ 0, 0700));
        fd = safe_close(fd);
        ASSERT_OK_ERRNO(symlinkat("/def", tfd, "qed"));
        ASSERT_OK(chaseat(tfd, tfd, "qed", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "def");
        result = mfree(result);
        ASSERT_OK(chaseat(tfd, tfd, "/qed", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "def");
        result = mfree(result);

        /* Valid directory file descriptor should resolve symlinks against
         * host's root. */
        ASSERT_ERROR(chaseat(XAT_FDROOT, tfd, "/qed", /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);

        /* Test CHASE_PARENT */

        fd = ASSERT_OK(open_mkdir_at(tfd, "chase", /* flags= */ 0, 0755));
        ASSERT_OK_ERRNO(symlinkat("/def", fd, "parent"));
        fd = safe_close(fd);

        /* Make sure that when we chase a symlink parent directory, that we chase the parent directory of the
         * symlink target and not the symlink itself. But if we add CHASE_NOFOLLOW, we get the parent
         * directory of the symlink itself. */

        ASSERT_OK(chaseat(tfd, tfd, "chase/parent", CHASE_PARENT, &result, &fd));
        ASSERT_OK_ERRNO(faccessat(fd, "def", F_OK, 0));
        ASSERT_STREQ(result, "def");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, "chase/parent", CHASE_PARENT|CHASE_NOFOLLOW, &result, &fd));
        ASSERT_OK_ERRNO(faccessat(fd, "parent", F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "chase/parent");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, "chase", CHASE_PARENT, &result, &fd));
        ASSERT_OK_ERRNO(faccessat(fd, "chase", F_OK, 0));
        ASSERT_STREQ(result, "chase");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, "/", CHASE_PARENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, ".", CHASE_PARENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        /* Test CHASE_MKDIR_0755 */

        ASSERT_OK(chaseat(XAT_FDROOT, tfd, "m/k/d/i/r", CHASE_MKDIR_0755|CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(faccessat(tfd, "m/k/d/i", F_OK, 0));
        ASSERT_ERROR(RET_NERRNO(faccessat(tfd, "m/k/d/i/r", F_OK, 0)), ENOENT);
        ASSERT_STREQ(result, "m/k/d/i/r");
        result = mfree(result);

        ASSERT_OK(chaseat(XAT_FDROOT, tfd, "m/../q", CHASE_MKDIR_0755|CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(faccessat(tfd, "m", F_OK, 0));
        ASSERT_ERROR(RET_NERRNO(faccessat(tfd, "q", F_OK, 0)), ENOENT);
        ASSERT_STREQ(result, "q");
        result = mfree(result);

        ASSERT_ERROR(chaseat(XAT_FDROOT, tfd, "i/../p", CHASE_MKDIR_0755|CHASE_NONEXISTENT, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);

        /* Test CHASE_MKDIR_0700 */

        ASSERT_OK(chaseat(XAT_FDROOT, tfd, "m700/a/b", CHASE_MKDIR_0700|CHASE_MUST_BE_DIRECTORY, &result, &fd));
        ASSERT_OK(fd_verify_directory(fd));
        fd = safe_close(fd);
        ASSERT_STREQ(result, "m700/a/b");
        result = mfree(result);
        FOREACH_STRING(d, "m700", "m700/a", "m700/a/b") {
                ASSERT_OK_ERRNO(fstatat(tfd, d, &st, AT_SYMLINK_NOFOLLOW));
                ASSERT_TRUE(S_ISDIR(st.st_mode));
                ASSERT_EQ(st.st_mode & 07777, (mode_t) 0700);
        }

        /* Only the missing final component is created, below directories created earlier with 0755 */
        ASSERT_OK(chaseat(XAT_FDROOT, tfd, "m/k/d/i/r2", CHASE_MKDIR_0700, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(fstatat(tfd, "m/k/d/i/r2", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_mode & 07777, (mode_t) 0700);

        ASSERT_ERROR(chaseat(XAT_FDROOT, tfd, "m700/c", CHASE_MKDIR_0755|CHASE_MKDIR_0700, /* ret_path= */ NULL, /* ret_fd= */ NULL), EINVAL);
        ASSERT_ERROR(RET_NERRNO(faccessat(tfd, "m700/c", F_OK, 0)), ENOENT);

        /* Test CHASE_MKDIR_0755|CHASE_PARENT — creates intermediate dirs but not the final component */

        ASSERT_OK(chaseat(XAT_FDROOT, tfd, "mkp/a/r/e/n/t/file", CHASE_MKDIR_0755|CHASE_PARENT, &result, &fd));
        ASSERT_OK_ERRNO(faccessat(tfd, "mkp/a/r/e/n/t", F_OK, 0));
        ASSERT_ERROR(RET_NERRNO(faccessat(tfd, "mkp/a/r/e/n/t/file", F_OK, 0)), ENOENT);
        ASSERT_OK(fd_verify_directory(fd));
        fd = safe_close(fd);
        ASSERT_STREQ(result, "mkp/a/r/e/n/t/file");
        result = mfree(result);

        /* Test CHASE_EXTRACT_FILENAME */

        ASSERT_OK(chaseat(tfd, tfd, "chase/parent", CHASE_PARENT|CHASE_NOFOLLOW|CHASE_EXTRACT_FILENAME, &result, &fd));
        ASSERT_OK_ERRNO(faccessat(fd, result, F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "parent");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, "chase", CHASE_PARENT|CHASE_EXTRACT_FILENAME, &result, &fd));
        ASSERT_OK_ERRNO(faccessat(fd, result, F_OK, 0));
        ASSERT_STREQ(result, "chase");
        fd = safe_close(fd);
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, "/", CHASE_PARENT|CHASE_EXTRACT_FILENAME_HARDER, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, ".", CHASE_PARENT|CHASE_EXTRACT_FILENAME_HARDER, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        ASSERT_OK(chaseat(tfd, tfd, /* path= */ NULL, CHASE_PARENT|CHASE_EXTRACT_FILENAME_HARDER|CHASE_EMPTY_PATH, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        /* Test chase_and_openat() */

        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o/p/e/n/f/i/l/e", CHASE_MKDIR_0755, O_CREAT|O_EXCL, /* ret_path= */ NULL));
        ASSERT_OK(fd_verify_regular(fd));
        fd = safe_close(fd);

        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o/p/e/n/d/i/r", CHASE_MKDIR_0755, O_DIRECTORY|O_CREAT|O_EXCL, /* ret_path= */ NULL));
        ASSERT_OK(fd_verify_directory(fd));
        fd = safe_close(fd);

        /* With CHASE_MKDIR_0700 the final directory is created with 0700 too, but not regular files */
        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o700/d/i/r", CHASE_MKDIR_0700, O_DIRECTORY|O_CREAT|O_EXCL, /* ret_path= */ NULL));
        ASSERT_OK(fd_verify_directory(fd));
        fd = safe_close(fd);
        FOREACH_STRING(d, "o700", "o700/d", "o700/d/i", "o700/d/i/r") {
                ASSERT_OK_ERRNO(fstatat(tfd, d, &st, AT_SYMLINK_NOFOLLOW));
                ASSERT_TRUE(S_ISDIR(st.st_mode));
                ASSERT_EQ(st.st_mode & 07777, (mode_t) 0700);
        }

        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o700/f/file", CHASE_MKDIR_0700, O_CREAT|O_EXCL|O_WRONLY, /* ret_path= */ NULL));
        ASSERT_OK(fd_verify_regular(fd));
        fd = safe_close(fd);
        ASSERT_OK_ERRNO(fstatat(tfd, "o700/f", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_mode & 07777, (mode_t) 0700);
        ASSERT_OK_ERRNO(fstatat(tfd, "o700/f/file", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_NE(st.st_mode & 07777, (mode_t) 0700);

        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, /* path= */ NULL, CHASE_PARENT|CHASE_EXTRACT_FILENAME_HARDER|CHASE_EMPTY_PATH, O_PATH|O_DIRECTORY, &result));
        ASSERT_STREQ(result, ".");
        fd = safe_close(fd);
        result = mfree(result);

        /* Test chase_and_openat() with CHASE_MKDIR_0755|CHASE_PARENT — opens parent dir */

        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "mkopen/p/a/r/file.txt", CHASE_MKDIR_0755|CHASE_PARENT, O_RDONLY, /* ret_path= */ NULL));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK(faccessat(tfd, "mkopen/p/a/r", F_OK, 0));
        ASSERT_ERROR(RET_NERRNO(faccessat(tfd, "mkopen/p/a/r/file.txt", F_OK, 0)), ENOENT);
        fd = safe_close(fd);

        /* Test chase_and_openat() with CHASE_MKDIR_0755|CHASE_MUST_BE_DIRECTORY + O_CREAT — creates and opens target dir */

        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "mkopen/d/i/r/target", CHASE_MKDIR_0755|CHASE_MUST_BE_DIRECTORY, O_CREAT|O_RDONLY, /* ret_path= */ NULL));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK(faccessat(tfd, "mkopen/d/i/r/target", F_OK, 0));
        fd = safe_close(fd);

        /* O_CREAT on the directory itself: the parent opened with CHASE_PARENT, or a symlink to the root */
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "mkopen/d/i/r/target", CHASE_PARENT, O_CREAT|O_RDONLY, /* ret_path= */ NULL), EISDIR);
        ASSERT_OK_ERRNO(symlinkat("/", tfd, "mkopen/toroot"));
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "mkopen/toroot", /* chase_flags= */ 0, O_CREAT|O_RDONLY, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "mkopen/toroot", CHASE_PARENT, O_CREAT|O_RDONLY, /* ret_path= */ NULL), EISDIR);

        /* Test chase_and_openat() with various CHASE_PARENT / CHASE_EXTRACT_FILENAME combinations */

        /* No CHASE_PARENT, no CHASE_EXTRACT_FILENAME, with ret_path — opens the target, returns full path. */
        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o/p/e/n/d/i/r", /* chase_flags= */ 0, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_STREQ(result, "o/p/e/n/d/i/r");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT with ret_path — opens parent dir, returns full path including final component. */
        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o/p/e/n/d/i/r", CHASE_PARENT, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "r", F_OK, 0));
        ASSERT_STREQ(result, "o/p/e/n/d/i/r");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT|CHASE_EXTRACT_FILENAME with a real multi-component path — opens parent dir,
         * returns just the filename. */
        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o/p/e/n/d/i/r", CHASE_PARENT|CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "r", F_OK, 0));
        ASSERT_STREQ(result, "r");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_EXTRACT_FILENAME only (without CHASE_PARENT) — opens the target itself, returns just
         * the filename. */
        fd = ASSERT_OK(chase_and_openat(XAT_FDROOT, tfd, "o/p/e/n/d/i/r", CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_STREQ(result, "r");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT through a symlink — the symlink is followed, parent of the target is opened.
         * "chase/parent" where parent→/def: resolves to /def, parent is the root dir. */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "chase/parent", CHASE_PARENT, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "def", F_OK, 0));
        ASSERT_STREQ(result, "def");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT|CHASE_EXTRACT_FILENAME through a symlink — parent of the target is opened,
         * returns just the target filename. */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "chase/parent", CHASE_PARENT|CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "def", F_OK, 0));
        ASSERT_STREQ(result, "def");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT|CHASE_NOFOLLOW through a symlink — the symlink is NOT followed, parent of the
         * symlink is opened. */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "chase/parent", CHASE_PARENT|CHASE_NOFOLLOW, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "parent", F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "chase/parent");
        fd = safe_close(fd);
        result = mfree(result);

        /* CHASE_PARENT|CHASE_NOFOLLOW|CHASE_EXTRACT_FILENAME through a symlink — parent of the symlink
         * is opened, returns just the symlink name. */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "chase/parent", CHASE_PARENT|CHASE_NOFOLLOW|CHASE_EXTRACT_FILENAME, O_PATH|O_DIRECTORY, &result));
        ASSERT_OK(fd_verify_directory(fd));
        ASSERT_OK_ERRNO(faccessat(fd, "parent", F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "parent");
        fd = safe_close(fd);
        result = mfree(result);

        /* Test chase_and_openatdir() */

        ASSERT_OK(chase_and_opendirat(XAT_FDROOT, tfd, "o/p/e/n/d/i", /* chase_flags= */ 0, &result, &dir));
        FOREACH_DIRENT(de, dir, assert_not_reached())
                ASSERT_STREQ(de->d_name, "r");
        ASSERT_STREQ(result, "o/p/e/n/d/i");
        result = mfree(result);

        /* Test chase_and_statat() */

        ASSERT_OK(chase_and_statat(XAT_FDROOT, tfd, "o/p", /* chase_flags= */ 0, &result, &st));
        ASSERT_OK(stat_verify_directory(&st));
        ASSERT_STREQ(result, "o/p");
        result = mfree(result);

        /* Test chase_and_accessat() */

        ASSERT_OK(chase_and_accessat(XAT_FDROOT, tfd, "o/p/e", /* chase_flags= */ 0, F_OK, &result));
        ASSERT_STREQ(result, "o/p/e");
        result = mfree(result);

        /* Test chase_and_fopenat_unlocked() */

        ASSERT_OK(chase_and_fopenat_unlocked(XAT_FDROOT, tfd, "o/p/e/n/f/i/l/e", /* chase_flags= */ 0, "re", &result, &f));
        ASSERT_EQ(fread(&(char[1]) {}, 1, 1, f), 0u);
        ASSERT_TRUE(feof(f));
        f = safe_fclose(f);
        ASSERT_STREQ(result, "o/p/e/n/f/i/l/e");
        result = mfree(result);

        /* Test chase_and_unlinkat() */

        ASSERT_OK(chase_and_unlinkat(XAT_FDROOT, tfd, "o/p/e/n/f/i/l/e", /* chase_flags= */ 0, /* unlink_flags= */ 0, &result));
        ASSERT_STREQ(result, "o/p/e/n/f/i/l/e");
        result = mfree(result);

        /* Test chase_and_open_parent_at() */

        fd = ASSERT_OK(chase_and_open_parent_at(XAT_FDROOT, tfd, "chase/parent", CHASE_NOFOLLOW, &result));
        ASSERT_OK_ERRNO(faccessat(fd, result, F_OK, AT_SYMLINK_NOFOLLOW));
        ASSERT_STREQ(result, "parent");
        fd = safe_close(fd);
        result = mfree(result);

        fd = ASSERT_OK(chase_and_open_parent_at(XAT_FDROOT, tfd, "chase", /* chase_flags= */ 0, &result));
        ASSERT_OK_ERRNO(faccessat(fd, result, F_OK, 0));
        ASSERT_STREQ(result, "chase");
        fd = safe_close(fd);
        result = mfree(result);

        fd = ASSERT_OK(chase_and_open_parent_at(XAT_FDROOT, tfd, "/", CHASE_EXTRACT_FILENAME_HARDER, &result));
        ASSERT_STREQ(result, ".");
        fd = safe_close(fd);
        result = mfree(result);

        fd = ASSERT_OK(chase_and_open_parent_at(XAT_FDROOT, tfd, ".", CHASE_EXTRACT_FILENAME_HARDER, &result));
        ASSERT_STREQ(result, ".");
        fd = safe_close(fd);
        result = mfree(result);
}

TEST(chaseat_separate_root_and_dir) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF, sub_fd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *result = NULL;

        /* Exercise chaseat() with root_fd != dir_fd. The root marks the chroot boundary (symlinks may
         * not escape it, absolute symlinks resolve to it), while dir_fd is the starting directory for
         * relative paths. */

        root_fd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* Create a file at the root and a subdirectory containing another file. */
        ASSERT_OK_ERRNO(mkdirat(root_fd, "sub", 0755));
        sub_fd = ASSERT_OK(xopenat(root_fd, "sub", O_DIRECTORY|O_PATH));

        fd = ASSERT_OK(xopenat_full(root_fd, "outside", O_CREAT, /* xopen_flags= */ 0, 0600));
        fd = safe_close(fd);

        fd = ASSERT_OK(xopenat_full(sub_fd, "inside", O_CREAT, /* xopen_flags= */ 0, 0600));
        fd = safe_close(fd);

        /* Relative lookup from sub_fd under root_fd finds sub's own files. */
        ASSERT_OK(chaseat(root_fd, sub_fd, "inside", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "inside");
        result = mfree(result);

        /* Absolute path with dir_fd=sub_fd and root_fd set: path is relative to root_fd so "/inside" finds
         * nothing. */
        ASSERT_ERROR(chaseat(root_fd, sub_fd, "/inside", /* flags= */ 0, &result, /* ret_fd= */ NULL), ENOENT);
        ASSERT_OK_ZERO(chaseat(root_fd, sub_fd, "/inside", CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        result = mfree(result);

        /* "../outside" from sub_fd goes up one level (within root), finds root's file. */
        ASSERT_OK(chaseat(root_fd, sub_fd, "../outside", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "../outside");
        result = mfree(result);

        /* "../../../outside" cannot escape above root_fd — clamped. Still resolves to root's file. */
        ASSERT_OK(chaseat(root_fd, sub_fd, "../../../outside", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "../outside");
        result = mfree(result);

        /* Absolute symlink inside sub pointing at "/outside" — with root_fd set, /outside resolves to
         * root_fd/outside, not the host's /outside. */
        ASSERT_OK_ERRNO(symlinkat("/outside", sub_fd, "escape_abs"));
        ASSERT_OK(chaseat(root_fd, sub_fd, "escape_abs", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, root_fd, "outside", AT_EMPTY_PATH));
        ASSERT_STREQ(result, "/outside");
        result = mfree(result);
        fd = safe_close(fd);

        /* Relative symlink trying to escape via many ".." — also clamped to root. */
        ASSERT_OK_ERRNO(symlinkat("../../../../../outside", sub_fd, "escape_rel"));
        ASSERT_OK(chaseat(root_fd, sub_fd, "escape_rel", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "../outside");
        result = mfree(result);

        /* Symlink pointing to an absolute host path that does NOT exist under our root must fail, not
         * leak to the host. /etc almost always exists on the host; under our tmp root it doesn't. */
        ASSERT_OK_ERRNO(symlinkat("/etc", sub_fd, "escape_host"));
        ASSERT_ERROR(chaseat(root_fd, sub_fd, "escape_host/hosts", /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);

        /* Chasing just ".." from root_fd itself stays at root. */
        ASSERT_OK(chaseat(root_fd, root_fd, "..", /* flags= */ 0, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, ".");
        result = mfree(result);

        /* (real-fd, XAT_FDROOT, relative): XAT_FDROOT as dir_fd redirects to root_fd, so relative
         * paths start at root_fd. Result is relative because root_fd is a non-host-root fd and
         * dir_fd (after redirection) equals root_fd. */
        ASSERT_OK(chaseat(root_fd, XAT_FDROOT, "sub/inside", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, sub_fd, "inside", AT_EMPTY_PATH));
        ASSERT_STREQ(result, "sub/inside");
        fd = safe_close(fd);
        result = mfree(result);

        /* (real-fd, XAT_FDROOT, absolute): same as relative — absolute paths also resolve from
         * root_fd. Leading slash is stripped. */
        ASSERT_OK(chaseat(root_fd, XAT_FDROOT, "/sub/inside", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, sub_fd, "inside", AT_EMPTY_PATH));
        ASSERT_STREQ(result, "sub/inside");
        fd = safe_close(fd);
        result = mfree(result);

        /* (real-fd, XAT_FDROOT, absolute) resolving to root: "/outside" lives directly under
         * root_fd. */
        ASSERT_OK(chaseat(root_fd, XAT_FDROOT, "/outside", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, root_fd, "outside", AT_EMPTY_PATH));
        ASSERT_STREQ(result, "outside");
        fd = safe_close(fd);
        result = mfree(result);

        /* (real-fd, XAT_FDROOT) with an absolute symlink: the symlink target "/outside" resolves
         * relative to root_fd, not the host root. Since dir_fd == root_fd (XAT_FDROOT was redirected),
         * the result stays relative. */
        ASSERT_OK(chaseat(root_fd, XAT_FDROOT, "sub/escape_abs", /* flags= */ 0, &result, &fd));
        ASSERT_TRUE(inode_same_at(fd, /* filea= */ NULL, root_fd, "outside", AT_EMPTY_PATH));
        ASSERT_STREQ(result, "outside");
        fd = safe_close(fd);
        result = mfree(result);

        /* (real-fd, XAT_FDROOT) with non-existent path. */
        ASSERT_OK_ZERO(chaseat(root_fd, XAT_FDROOT, "/nonexistent", CHASE_NONEXISTENT, &result, /* ret_fd= */ NULL));
        ASSERT_STREQ(result, "nonexistent");
        result = mfree(result);
        ASSERT_ERROR(chaseat(root_fd, XAT_FDROOT, "/nonexistent", /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);
}

static void test_chaseat_one(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags flags,
                const char *expected_path,
                int expected_fd) {

        _cleanup_close_ int fd = -EBADF, shortcut_fd = -EBADF;
        _cleanup_free_ char *p = NULL;

        log_debug("/* %s(path=%s, flags=0x%x) */", __func__, path, (unsigned) flags);

        /* ret_path forces the userspace walk, without it openat2() or openat() may resolve the path */
        ASSERT_OK_POSITIVE(chaseat(root_fd, dir_fd, path, flags, &p, &fd));
        ASSERT_STREQ(p, expected_path);
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, expected_fd));

        ASSERT_OK_POSITIVE(chaseat(root_fd, dir_fd, path, flags, /* ret_path= */ NULL, &shortcut_fd));
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(shortcut_fd, expected_fd));
}

static void test_chaseat_error_one(int root_fd, int dir_fd, const char *path, ChaseFlags flags, int error) {
        _cleanup_free_ char *p = NULL;

        log_debug("/* %s(path=%s, flags=0x%x) */", __func__, path, (unsigned) flags);

        ASSERT_ERROR(chaseat(root_fd, dir_fd, path, flags, &p, /* ret_fd= */ NULL), error);
        ASSERT_NULL(p);
        ASSERT_ERROR(chaseat(root_fd, dir_fd, path, flags, /* ret_path= */ NULL, /* ret_fd= */ NULL), error);
}

TEST(chaseat_symlink_chains) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, sub_fd = -EBADF, l0_fd = -EBADF, x_fd = -EBADF, xl_fd = -EBADF,
                m0_fd = -EBADF;
        const char *abs_x, *abs_m0;
        unsigned n;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "sub", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "l0", 0755));
        ASSERT_OK(write_string_file_at(tfd, "l0/x", "x", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("x", tfd, "l0/xl"));
        ASSERT_OK(write_string_file_at(tfd, "m0", "m", WRITE_STRING_FILE_CREATE));

        /* lN and mN are chains of N links, ending in the directory l0 and the regular file m0 */
        for (unsigned i = 1; i <= 20; i++) {
                char name[STRLEN("l") + DECIMAL_STR_MAX(unsigned)], next[STRLEN("l") + DECIMAL_STR_MAX(unsigned)];

                FOREACH_STRING(prefix, "l", "m") {
                        xsprintf(name, "%s%u", prefix, i);
                        xsprintf(next, "%s%u", prefix, i - 1);
                        ASSERT_OK_ERRNO(symlinkat(next, tfd, name));
                }
        }

        sub_fd = ASSERT_OK(xopenat(tfd, "sub", O_PATH|O_DIRECTORY));
        l0_fd = ASSERT_OK(xopenat(tfd, "l0", O_PATH|O_DIRECTORY));
        x_fd = ASSERT_OK(xopenat(tfd, "l0/x", O_PATH));
        xl_fd = ASSERT_OK(xopenat(tfd, "l0/xl", O_PATH|O_NOFOLLOW));
        m0_fd = ASSERT_OK(xopenat(tfd, "m0", O_PATH));
        abs_x = strjoina(t, "/l0/x");
        abs_m0 = strjoina(t, "/m0");

        /* At most 20: when the kernel has to restart a lookup, e.g. because a mount changed meanwhile, it counts
         * the links again, so longer chains can spuriously run into its MAXSYMLINKS of 40 in the shortcuts */
        FOREACH_ARGUMENT(n, 1U, 2U, 10U, 20U) {
                char l[STRLEN("l") + DECIMAL_STR_MAX(unsigned)], m[STRLEN("m") + DECIMAL_STR_MAX(unsigned)];
                _cleanup_free_ char *lx = NULL, *lxl = NULL, *mx = NULL, *up_lx = NULL;
                _cleanup_free_ char *abs_lx = NULL, *abs_m = NULL;
                _cleanup_close_ int l_fd = -EBADF;

                xsprintf(l, "l%u", n);
                xsprintf(m, "m%u", n);
                ASSERT_NOT_NULL(lx = path_join(l, "x"));
                ASSERT_NOT_NULL(lxl = path_join(l, "xl"));
                ASSERT_NOT_NULL(mx = path_join(m, "x"));
                ASSERT_NOT_NULL(up_lx = path_join("..", lx));
                ASSERT_NOT_NULL(abs_lx = path_join(t, lx));
                ASSERT_NOT_NULL(abs_m = path_join(t, m));
                l_fd = ASSERT_OK(xopenat(tfd, l, O_PATH|O_NOFOLLOW));

                test_chaseat_one(tfd, tfd, l, /* flags= */ 0, "l0", l0_fd);
                test_chaseat_one(tfd, tfd, lx, /* flags= */ 0, "l0/x", x_fd);
                test_chaseat_one(tfd, tfd, m, /* flags= */ 0, "m0", m0_fd);
                test_chaseat_one(tfd, sub_fd, up_lx, /* flags= */ 0, "../l0/x", x_fd);
                test_chaseat_one(XAT_FDROOT, AT_FDCWD, abs_lx, /* flags= */ 0, abs_x, x_fd);
                test_chaseat_one(XAT_FDROOT, AT_FDCWD, abs_m, /* flags= */ 0, abs_m0, m0_fd);
                test_chaseat_one(XAT_FDROOT, tfd, lx, /* flags= */ 0, "l0/x", x_fd);

                test_chaseat_error_one(tfd, tfd, mx, /* flags= */ 0, ENOTDIR);
                test_chaseat_error_one(tfd, tfd, l, CHASE_MUST_BE_REGULAR, EISDIR);
                test_chaseat_error_one(tfd, tfd, m, CHASE_MUST_BE_DIRECTORY, ENOTDIR);

                /* CHASE_NOFOLLOW only applies to the final component */
                test_chaseat_one(tfd, tfd, l, CHASE_NOFOLLOW, l, l_fd);
                test_chaseat_one(tfd, tfd, lxl, CHASE_NOFOLLOW, "l0/xl", xl_fd);
                test_chaseat_one(XAT_FDROOT, tfd, lxl, CHASE_NOFOLLOW, "l0/xl", xl_fd);

                test_chaseat_error_one(tfd, tfd, lx, CHASE_PROHIBIT_SYMLINKS, ELOOP);
                test_chaseat_error_one(XAT_FDROOT, AT_FDCWD, abs_lx, CHASE_PROHIBIT_SYMLINKS, ELOOP);
                test_chaseat_one(tfd, tfd, l, CHASE_PROHIBIT_SYMLINKS|CHASE_NOFOLLOW, l, l_fd);
        }

        test_chaseat_one(tfd, tfd, "l0/x", CHASE_PROHIBIT_SYMLINKS, "l0/x", x_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, abs_x, CHASE_PROHIBIT_SYMLINKS, abs_x, x_fd);
}

static int make_symlink_tree(char **ret_path) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *h = NULL;
        _cleanup_close_ int tfd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        FOREACH_STRING(d, "a", "b", "c", "c/deep", "c/target", "p", "q", "q/r", "sub", "x", "x/y")
                ASSERT_OK_ERRNO(mkdirat(tfd, d, 0755));
        FOREACH_STRING(f, "c/target/data", "x/y/z", "f")
                ASSERT_OK(write_string_file_at(tfd, f, "x", WRITE_STRING_FILE_CREATE));

        ASSERT_NOT_NULL(h = path_join(t, "x/y"));
        const struct {
                const char *link;
                const char *target;
        } links[] = {
                { "a/L",      "../b/M"              },
                { "b/M",      "../c/target"         },
                { "a/N",      "../c/deep/../target" },
                { "a/O",      "../../../c/target"   },
                { "a/F",      "../f"                },
                { "a/A",      "/x/y"                },
                { "sub/A",    "/x/y"                },
                { "J",        "/../../x"            },
                { "K",        "/x/../../../x/y"     },
                { "h",        h                     },
                /* Each body ends in the next link, up to c/target */
                { "t1",       "p/t2"                },
                { "p/t2",     "../q/t3"             },
                { "q/t3",     "r/t4"                },
                { "q/r/t4",   "../../c/target"      },
                { "nl",       "missing/z"           },
                { "a/nl",     "../missing/z"        },
                { "na",       "/missing/w"          },
                { "sub/na",   "/missing/w"          },
                { "nu",       "missing/../x"        },
                { "dangling", "missing"             },
        };

        FOREACH_ELEMENT(l, links)
                ASSERT_OK_ERRNO(symlinkat(l->target, tfd, l->link));

        *ret_path = TAKE_PTR(t);
        return TAKE_FD(tfd);
}

TEST(chaseat_symlink_bodies) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, a_fd = -EBADF, sub_fd = -EBADF, up_fd = -EBADF, c_fd = -EBADF,
                target_fd = -EBADF, data_fd = -EBADF, x_fd = -EBADF, y_fd = -EBADF, z_fd = -EBADF;

        tfd = make_symlink_tree(&t);
        a_fd = ASSERT_OK(xopenat(tfd, "a", O_PATH|O_DIRECTORY));
        sub_fd = ASSERT_OK(xopenat(tfd, "sub", O_PATH|O_DIRECTORY));
        up_fd = ASSERT_OK(xopenat(tfd, "..", O_PATH|O_DIRECTORY));
        c_fd = ASSERT_OK(xopenat(tfd, "c", O_PATH|O_DIRECTORY));
        target_fd = ASSERT_OK(xopenat(tfd, "c/target", O_PATH|O_DIRECTORY));
        data_fd = ASSERT_OK(xopenat(tfd, "c/target/data", O_PATH));
        x_fd = ASSERT_OK(xopenat(tfd, "x", O_PATH|O_DIRECTORY));
        y_fd = ASSERT_OK(xopenat(tfd, "x/y", O_PATH|O_DIRECTORY));
        z_fd = ASSERT_OK(xopenat(tfd, "x/y/z", O_PATH));

        test_chaseat_one(tfd, tfd, "t1", /* flags= */ 0, "c/target", target_fd);
        test_chaseat_one(tfd, tfd, "/t1/data", /* flags= */ 0, "c/target/data", data_fd);
        test_chaseat_one(tfd, a_fd, "../t1", /* flags= */ 0, "../c/target", target_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, strjoina(t, "/t1/data"), /* flags= */ 0,
                         strjoina(t, "/c/target/data"), data_fd);
        test_chaseat_one(XAT_FDROOT, tfd, "t1", /* flags= */ 0, "c/target", target_fd);

        /* ".." in a body is relative to the directory of the link and walks the physical parents */
        test_chaseat_one(tfd, tfd, "a/L/data", /* flags= */ 0, "c/target/data", data_fd);
        test_chaseat_one(tfd, tfd, "a/L/..", /* flags= */ 0, "c", c_fd);
        test_chaseat_one(tfd, tfd, "a/L/../..", /* flags= */ 0, ".", tfd);
        test_chaseat_one(tfd, tfd, "a/L/../../..", /* flags= */ 0, ".", tfd);
        test_chaseat_one(tfd, tfd, "a/N", /* flags= */ 0, "c/target", target_fd);
        test_chaseat_one(tfd, tfd, "a/O/data", /* flags= */ 0, "c/target/data", data_fd);
        test_chaseat_one(tfd, a_fd, "L/data", /* flags= */ 0, "../c/target/data", data_fd);
        test_chaseat_one(tfd, a_fd, "O", /* flags= */ 0, "../c/target", target_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, strjoina(t, "/a/L/.."), /* flags= */ 0, strjoina(t, "/c"), c_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, strjoina(t, "/a/N"), /* flags= */ 0,
                         strjoina(t, "/c/target"), target_fd);
        test_chaseat_one(XAT_FDROOT, tfd, "a/L/../..", /* flags= */ 0, ".", tfd);
        test_chaseat_one(XAT_FDROOT, tfd, "a/L/../../..", /* flags= */ 0, "..", up_fd);

        /* Absolute bodies start over at the root, ".." never leaves it */
        test_chaseat_one(tfd, tfd, "a/A", /* flags= */ 0, "x/y", y_fd);
        test_chaseat_one(tfd, tfd, "a/A/z", /* flags= */ 0, "x/y/z", z_fd);
        test_chaseat_one(tfd, tfd, "a/A/..", /* flags= */ 0, "x", x_fd);
        test_chaseat_one(tfd, tfd, "a/A/../../../..", /* flags= */ 0, ".", tfd);
        test_chaseat_one(tfd, tfd, "a/A/../../../../x/y/z", /* flags= */ 0, "x/y/z", z_fd);
        test_chaseat_one(tfd, tfd, "../../../../a/A", /* flags= */ 0, "x/y", y_fd);
        test_chaseat_one(tfd, tfd, "J", /* flags= */ 0, "x", x_fd);
        test_chaseat_one(tfd, tfd, "K", /* flags= */ 0, "x/y", y_fd);
        test_chaseat_error_one(tfd, tfd, "h", /* flags= */ 0, ENOENT);
        test_chaseat_one(tfd, sub_fd, "A", /* flags= */ 0, "/x/y", y_fd);
        test_chaseat_one(tfd, sub_fd, "A/../../../..", /* flags= */ 0, "/", tfd);
        test_chaseat_one(tfd, sub_fd, "../a/A/z", /* flags= */ 0, "/x/y/z", z_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, strjoina(t, "/h/z"), /* flags= */ 0, strjoina(t, "/x/y/z"), z_fd);
        test_chaseat_one(XAT_FDROOT, tfd, "h", /* flags= */ 0, strjoina(t, "/x/y"), y_fd);
}

static char** chaseat_steps(int root_fd, int dir_fd, const char *path, ChaseFlags flags) {
        _cleanup_strv_free_ char **steps = NULL;
        _cleanup_free_ char *p = NULL;
        int r;

        ASSERT_NOT_NULL(p = strdup(path));

        for (;;) {
                _cleanup_free_ char *q = NULL;

                ASSERT_LT(strv_length(steps), 16U);

                r = ASSERT_OK(chaseat(root_fd, dir_fd, p, flags|CHASE_STEP, &q, /* ret_fd= */ NULL));
                ASSERT_OK(strv_extend(&steps, q));
                if (r > 0)
                        return TAKE_PTR(steps);

                free_and_replace(p, q);
        }
}

TEST(chaseat_symlink_step) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, a_fd = -EBADF, sub_fd = -EBADF;
        _cleanup_strv_free_ char **steps = NULL;
        _cleanup_free_ char *p = NULL;

        tfd = make_symlink_tree(&t);
        a_fd = ASSERT_OK(xopenat(tfd, "a", O_PATH|O_DIRECTORY));
        sub_fd = ASSERT_OK(xopenat(tfd, "sub", O_PATH|O_DIRECTORY));

        /* Each step replaces one link with its body or drops one ".." */
        steps = chaseat_steps(tfd, tfd, "a/L/data", /* flags= */ 0);
        ASSERT_STRV_EQ_SET(steps, "a/../b/M/data", "./b/M/data", "b/../c/target/data", "./c/target/data",
                           "c/target/data");
        steps = strv_free(steps);

        steps = chaseat_steps(tfd, tfd, "t1", /* flags= */ 0);
        ASSERT_STRV_EQ_SET(steps, "./p/t2", "p/../q/t3", "./q/t3", "q/r/t4", "q/r/../../c/target",
                           "q/../c/target", "./c/target", "c/target");
        steps = strv_free(steps);

        ASSERT_OK_ZERO(chaseat(tfd, a_fd, "L/data", CHASE_STEP, &p, /* ret_fd= */ NULL));
        ASSERT_STREQ(p, "./../b/M/data");
        p = mfree(p);

        steps = chaseat_steps(XAT_FDROOT, AT_FDCWD, strjoina(t, "/a/L/data"), /* flags= */ 0);
        ASSERT_STRV_EQ_SET(steps, strjoina(t, "/a/../b/M/data"), strjoina(t, "/b/M/data"),
                           strjoina(t, "/b/../c/target/data"), strjoina(t, "/c/target/data"),
                           strjoina(t, "/c/target/data"));
        steps = strv_free(steps);

        /* An absolute body restarts at the root, ".." at the root is a step too */
        steps = chaseat_steps(tfd, tfd, "a/A/z", /* flags= */ 0);
        ASSERT_STRV_EQ_SET(steps, "./x/y/z", "x/y/z");
        steps = strv_free(steps);

        steps = chaseat_steps(tfd, tfd, "../x/y", /* flags= */ 0);
        ASSERT_STRV_EQ_SET(steps, "./x/y", "x/y");
        steps = strv_free(steps);

        ASSERT_OK_ZERO(chaseat(tfd, sub_fd, "A/z", CHASE_STEP, &p, /* ret_fd= */ NULL));
        ASSERT_STREQ(p, "/x/y/z");
        p = mfree(p);

        ASSERT_OK_ZERO(chaseat(XAT_FDROOT, AT_FDCWD, strjoina(t, "/a/A/z"), CHASE_STEP, &p, /* ret_fd= */ NULL));
        ASSERT_STREQ(p, "/x/y/z");
        p = mfree(p);

        /* A missing component ends the walk with CHASE_NONEXISTENT, and fails it without */
        steps = chaseat_steps(tfd, tfd, "nl/x", CHASE_NONEXISTENT);
        ASSERT_STRV_EQ_SET(steps, "./missing/z/x", "missing/z/x");
        ASSERT_ERROR(chaseat(tfd, tfd, "./missing/z/x", CHASE_STEP, &p, /* ret_fd= */ NULL), ENOENT);
}

TEST(chaseat_symlink_flags) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, a_fd = -EBADF, sub_fd = -EBADF, c_fd = -EBADF, x_fd = -EBADF,
                l_fd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *p = NULL;

        tfd = make_symlink_tree(&t);
        a_fd = ASSERT_OK(xopenat(tfd, "a", O_PATH|O_DIRECTORY));
        sub_fd = ASSERT_OK(xopenat(tfd, "sub", O_PATH|O_DIRECTORY));
        c_fd = ASSERT_OK(xopenat(tfd, "c", O_PATH|O_DIRECTORY));
        x_fd = ASSERT_OK(xopenat(tfd, "x", O_PATH|O_DIRECTORY));
        l_fd = ASSERT_OK(xopenat(tfd, "a/L", O_PATH|O_NOFOLLOW));

        /* CHASE_NONEXISTENT appends the rest of the body and of the path to the missing component */
        const struct {
                int dir_fd;
                const char *path;
                const char *expected;
        } nonexistent[] = {
                { tfd,    "nl/x/y",   "missing/z/x/y"  },
                { tfd,    "a/nl/q",   "missing/z/q"    },
                { tfd,    "na/v",     "missing/w/v"    },
                { tfd,    "dangling", "missing"        },
                { a_fd,   "nl/q",     "../missing/z/q" },
                { sub_fd, "na",       "/missing/w"     },
        };

        FOREACH_ELEMENT(c, nonexistent) {
                ASSERT_OK_ZERO(chaseat(tfd, c->dir_fd, c->path, CHASE_NONEXISTENT, &p, &fd));
                ASSERT_STREQ(p, c->expected);
                ASSERT_EQ(fd, -EBADF);
                p = mfree(p);
        }

        ASSERT_OK_ZERO(chaseat(XAT_FDROOT, AT_FDCWD, strjoina(t, "/nl/x/y"), CHASE_NONEXISTENT, &p, &fd));
        ASSERT_STREQ(p, strjoina(t, "/missing/z/x/y"));
        ASSERT_EQ(fd, -EBADF);
        p = mfree(p);

        ASSERT_ERROR(chaseat(tfd, tfd, "nu", CHASE_NONEXISTENT, &p, /* ret_fd= */ NULL), ENOENT);
        test_chaseat_error_one(tfd, tfd, "nl/x/y", /* flags= */ 0, ENOENT);

        /* CHASE_PARENT follows a final link and returns the directory of its target */
        test_chaseat_one(tfd, tfd, "a/L", CHASE_PARENT, "c/target", c_fd);
        test_chaseat_one(tfd, tfd, "a/L", CHASE_PARENT|CHASE_EXTRACT_FILENAME, "target", c_fd);
        test_chaseat_one(tfd, tfd, "t1", CHASE_PARENT, "c/target", c_fd);
        test_chaseat_one(tfd, tfd, "a/L/..", CHASE_PARENT, "c", tfd);
        test_chaseat_one(tfd, tfd, "a/F", CHASE_PARENT, "f", tfd);
        test_chaseat_one(tfd, tfd, "dangling", CHASE_PARENT, "missing", tfd);
        test_chaseat_one(tfd, tfd, "a/A", CHASE_PARENT, "x/y", x_fd);
        test_chaseat_one(tfd, tfd, "a/A", CHASE_PARENT|CHASE_EXTRACT_FILENAME, "y", x_fd);
        test_chaseat_one(tfd, sub_fd, "A", CHASE_PARENT, "/x/y", x_fd);
        test_chaseat_one(tfd, sub_fd, "A", CHASE_PARENT|CHASE_EXTRACT_FILENAME, "y", x_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, strjoina(t, "/a/L"), CHASE_PARENT, strjoina(t, "/c/target"), c_fd);
        test_chaseat_one(tfd, tfd, "a/L", CHASE_PARENT|CHASE_NOFOLLOW, "a/L", a_fd);

        /* CHASE_NOFOLLOW returns the final link itself */
        test_chaseat_one(tfd, tfd, "a/L", CHASE_NOFOLLOW, "a/L", l_fd);
        test_chaseat_one(tfd, a_fd, "L", CHASE_NOFOLLOW, "L", l_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, strjoina(t, "/a/L"), CHASE_NOFOLLOW, strjoina(t, "/a/L"), l_fd);
        test_chaseat_error_one(tfd, tfd, "a/F", CHASE_NOFOLLOW|CHASE_MUST_BE_REGULAR, ELOOP);
}

TEST(chaseat_deep_path) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *deep = NULL, *deep_f = NULL, *abs_f = NULL, *up = NULL, *up_more = NULL, *down_up = NULL;
        _cleanup_close_ int tfd = -EBADF, bottom_fd = -EBADF, f_fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));

        /* 100 nested directories, below CHASE_STEPS_MAX */
        for (unsigned i = 0; i < 100; i++) {
                ASSERT_NOT_NULL(path_extend(&deep, "n"));
                ASSERT_NOT_NULL(path_extend(&up, ".."));
        }
        ASSERT_NOT_NULL(deep_f = path_join(deep, "f"));
        ASSERT_NOT_NULL(abs_f = path_join(t, deep_f));
        ASSERT_NOT_NULL(up_more = path_join(up, ".."));
        ASSERT_NOT_NULL(down_up = path_join(deep, up));

        ASSERT_OK(mkdir_p(strjoina(t, "/", deep), 0755));
        ASSERT_OK(write_string_file_at(tfd, deep_f, "f", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat(deep_f, tfd, "dl"));
        bottom_fd = ASSERT_OK(xopenat(tfd, deep, O_PATH|O_DIRECTORY));
        f_fd = ASSERT_OK(xopenat(tfd, deep_f, O_PATH));

        test_chaseat_one(tfd, tfd, deep, /* flags= */ 0, deep, bottom_fd);
        test_chaseat_one(tfd, tfd, deep_f, /* flags= */ 0, deep_f, f_fd);
        test_chaseat_one(tfd, tfd, "dl", /* flags= */ 0, deep_f, f_fd);
        test_chaseat_one(XAT_FDROOT, AT_FDCWD, abs_f, /* flags= */ 0, abs_f, f_fd);
        test_chaseat_one(XAT_FDROOT, tfd, deep_f, /* flags= */ 0, deep_f, f_fd);

        /* All the way back up from the bottom, the last ".." stays at the root */
        test_chaseat_one(XAT_FDROOT, bottom_fd, up, /* flags= */ 0, up, tfd);
        test_chaseat_one(tfd, bottom_fd, up, /* flags= */ 0, up, tfd);
        test_chaseat_one(tfd, bottom_fd, up_more, /* flags= */ 0, up, tfd);

        /* All the way down and back up again, past the levels whose fds are kept under a root */
        test_chaseat_one(tfd, tfd, down_up, /* flags= */ 0, ".", tfd);
        test_chaseat_one(XAT_FDROOT, tfd, down_up, /* flags= */ 0, ".", tfd);
}

TEST(chaseat_mount_root) {
        _cleanup_close_ int proc_fd = -EBADF, sys_fd = -EBADF;

        if (path_is_fs_type("/proc", PROC_SUPER_MAGIC) <= 0)
                return (void) log_tests_skipped("/proc is not mounted");

        proc_fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc", O_PATH|O_DIRECTORY));
        sys_fd = ASSERT_OK(xopenat(proc_fd, "sys", O_PATH|O_DIRECTORY));

        /* /proc is the root of a mount: the first ".." leaves /proc/sys, the second one stays at /proc */
        test_chaseat_one(proc_fd, sys_fd, "..", /* flags= */ 0, "..", proc_fd);
        test_chaseat_one(proc_fd, sys_fd, "../..", /* flags= */ 0, "..", proc_fd);
}

TEST(chaseat_symlink_safe) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, u_fd = -EBADF, w_fd = -EBADF;

        if (geteuid() != 0 || userns_has_single_user())
                return (void) log_tests_skipped("not root or only a single user mapped");

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "u", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "u/v", 0755));
        ASSERT_OK(write_string_file_at(tfd, "u/v/w", "w", WRITE_STRING_FILE_CREATE));
        ASSERT_OK(write_string_file_at(tfd, "f", "f", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("v/w", tfd, "u/rl"));
        ASSERT_OK_ERRNO(symlinkat("..", tfd, "u/up"));
        ASSERT_OK_ERRNO(symlinkat("/v/w", tfd, "u/al"));
        FOREACH_STRING(path, "u", "u/v", "u/v/w", "u/rl", "u/up", "u/al")
                ASSERT_OK_ERRNO(fchownat(tfd, path, UID_NOBODY, GID_NOBODY, AT_SYMLINK_NOFOLLOW));
        ASSERT_OK_ERRNO(symlinkat("v/w", tfd, "u/rootl"));

        u_fd = ASSERT_OK(xopenat(tfd, "u", O_PATH|O_DIRECTORY));
        w_fd = ASSERT_OK(xopenat(tfd, "u/v/w", O_PATH));

        /* The link itself, its body and an absolute jump to the root all count as transitions */
        test_chaseat_one(tfd, tfd, "u/rl", CHASE_SAFE, "u/v/w", w_fd);
        test_chaseat_error_one(tfd, tfd, "u/rootl", CHASE_SAFE, ENOLINK);
        test_chaseat_error_one(tfd, tfd, "u/up/f", CHASE_SAFE, ENOLINK);
        test_chaseat_error_one(tfd, tfd, "u/al", CHASE_SAFE, ENOLINK);

        /* Not if the root has the same owner, and ".." at the root is no transition */
        test_chaseat_one(u_fd, u_fd, "al", CHASE_SAFE, "v/w", w_fd);
        test_chaseat_one(u_fd, u_fd, "up/v/w", CHASE_SAFE, "v/w", w_fd);
}

TEST(chaseat_symlink_max_mode) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, k_fd = -EBADF, f_fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "s", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "s/k", 0755));
        ASSERT_OK(write_string_file_at(tfd, "s/k/f", "f", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("../k/f", tfd, "s/k/ul"));
        ASSERT_OK_ERRNO(symlinkat("s/k/f", tfd, "lw"));
        k_fd = ASSERT_OK(xopenat(tfd, "s/k", O_PATH|O_DIRECTORY));
        f_fd = ASSERT_OK(xopenat(tfd, "s/k/f", O_PATH));

        test_chaseat_one(tfd, k_fd, "ul", CHASE_MAX_MODE, "../k/f", f_fd);
        test_chaseat_one(tfd, tfd, "lw", CHASE_MAX_MODE, "s/k/f", f_fd);

        /* A directory only entered by a link body is checked too */
        ASSERT_OK_ERRNO(fchmodat(tfd, "s", 0777, 0));
        test_chaseat_one(tfd, k_fd, "f", CHASE_MAX_MODE, "f", f_fd);
        test_chaseat_error_one(tfd, k_fd, "ul", CHASE_MAX_MODE, ENOLINK);
        test_chaseat_error_one(tfd, tfd, "lw", CHASE_MAX_MODE, ENOLINK);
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

        ASSERT_OK(chase("/usr/..", /* root= */ NULL, CHASE_PARENT, &path, &fd));
        ASSERT_PATH_EQ(path, "/");
        ASSERT_OK(fd_get_path(fd, &fdpath));
        ASSERT_PATH_EQ(fdpath, "/");

        path = mfree(path);
        fdpath = mfree(fdpath);
        fd = safe_close(fd);

        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        _cleanup_free_ char *sub = ASSERT_PTR(path_join(t, "a/b/c/d"));
        ASSERT_OK(mkdir_p(sub, 0700));
        _cleanup_free_ char *suffixed = ASSERT_PTR(path_join(sub, ".."));
        ASSERT_OK(chase(suffixed, /* root= */ NULL, CHASE_PARENT, &path, &fd));
        _cleanup_free_ char *expected1 = ASSERT_PTR(path_join(t, "a/b/c"));
        _cleanup_free_ char *expected2 = ASSERT_PTR(path_join(t, "a/b"));

        ASSERT_PATH_EQ(path, expected1);
        ASSERT_OK(fd_get_path(fd, &fdpath));
        ASSERT_PATH_EQ(fdpath, expected2);
}

TEST(chase_extract_filename_strict) {
        /* A leaf directory below a temporary root has no filename for root, dot, or ancestor results.
         * Strict extraction must fail without changing outputs; HARDER must return "." for the same inode. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF, leaf_fd = -EBADF;

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &t));
        root_fd = ASSERT_OK(xopenat(AT_FDCWD, t, O_PATH|O_DIRECTORY));
        ASSERT_OK_ERRNO(mkdirat(root_fd, "leaf", 0700));
        leaf_fd = ASSERT_OK(xopenat(root_fd, "leaf", O_PATH|O_DIRECTORY));

        FOREACH_STRING(path, "/", ".", "..") {
                _cleanup_free_ char *filename = NULL;
                _cleanup_close_ int fd = -EBADF;
                ChaseFlags flags;

                FOREACH_ARGUMENT(flags, CHASE_EXTRACT_FILENAME, CHASE_PARENT|CHASE_EXTRACT_FILENAME) {
                        ASSERT_ERROR(chaseat(root_fd, leaf_fd, path, flags, &filename, &fd),
                                     streq(path, "..") ? EINVAL : EADDRNOTAVAIL);
                        ASSERT_NULL(filename);
                        ASSERT_LT(fd, 0);
                }

                /* The tolerant variant identifies the resolved directory through its own fd. */
                ASSERT_OK_POSITIVE(chaseat(root_fd, leaf_fd, path, CHASE_EXTRACT_FILENAME_HARDER, &filename, &fd));
                ASSERT_STREQ(filename, ".");
                ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, streq(path, ".") ? leaf_fd : root_fd));
        }
}

TEST(open_trailing_dot_dot) {
        /* The walk starts at a leaf below a temporary root. Equivalent spellings of ".." must reopen
         * the leaf's parent with each path-output mode. Filename extraction must return "." with or
         * without CHASE_PARENT. Directory creation must fail for the result. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF, sub_fd = -EBADF, leaf_fd = -EBADF;

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &t));
        root_fd = ASSERT_OK(xopenat(AT_FDCWD, t, O_PATH|O_DIRECTORY));
        ASSERT_OK_ERRNO(mkdirat(root_fd, "sub", 0700));
        sub_fd = ASSERT_OK(xopenat(root_fd, "sub", O_PATH|O_DIRECTORY));
        ASSERT_OK_ERRNO(mkdirat(sub_fd, "leaf", 0700));
        leaf_fd = ASSERT_OK(xopenat(sub_fd, "leaf", O_PATH|O_DIRECTORY));

        /* Filename extraction must also work when chaseat() opens the target directly. */
        _cleanup_free_ char *direct_filename = NULL;
        _cleanup_close_ int direct_fd = -EBADF;
        ASSERT_OK_POSITIVE(chaseat(root_fd, leaf_fd, "..", CHASE_EXTRACT_FILENAME_HARDER, &direct_filename, &direct_fd));
        ASSERT_STREQ(direct_filename, ".");
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(direct_fd, sub_fd));

        ChaseFlags flags;
        FOREACH_STRING(path, "..", "../leaf/..", ".././")
                FOREACH_ARGUMENT(flags, 0, CHASE_EXTRACT_FILENAME_HARDER, CHASE_TRAIL_SLASH) {
                        _cleanup_close_ int fd = -EBADF;

                        fd = ASSERT_OK(chase_and_openat(root_fd, leaf_fd, path, flags, O_PATH|O_DIRECTORY, /* ret_path= */ NULL));
                        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, sub_fd));
                        ASSERT_ERROR(chase_and_openat(root_fd, leaf_fd, path, flags, O_CREAT|O_DIRECTORY, /* ret_path= */ NULL), EISDIR);
                }

        /* Parent lookup must return a filename that opens the same resolved directory in its fd. */
        _cleanup_free_ char *filename = NULL;
        _cleanup_close_ int fd = ASSERT_OK(chase_and_open_parent_at(root_fd, leaf_fd, "..", CHASE_EXTRACT_FILENAME_HARDER, &filename));
        ASSERT_STREQ(filename, ".");
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, sub_fd));
}

TEST(chase_root_without_proc) {
        /* A child enters a temporary root without /proc. Root lookup must preserve the pinned inode
         * without directory search permission, including on kernels without O_EMPTYPATH. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF;
        int r;

        if (have_effective_cap(CAP_SYS_CHROOT) <= 0)
                return (void) log_tests_skipped("CAP_SYS_CHROOT is required");

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &t));
        ASSERT_OK(mkdir_p(strjoina(t, "/root"), 0755));
        root_fd = ASSERT_OK(xopenat(AT_FDCWD, strjoina(t, "/root"), O_PATH|O_DIRECTORY));

        /* The child changes its filesystem root so /proc is absent without changing the parent process. */
        r = ASSERT_OK(pidref_safe_fork("(chase-root)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));
        if (r > 0)
                return;

        ASSERT_OK_ERRNO(chroot(t));
        ASSERT_OK_ERRNO(chdir("/"));

        /* CHASE_PREFIX_ROOT must preserve root lookup through the open wrapper without /proc. */
        _cleanup_close_ int opened = ASSERT_OK(chase_and_open("/", "/root", CHASE_PREFIX_ROOT, O_PATH|O_DIRECTORY, /* ret_path= */ NULL));
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(opened, root_fd));

        /* Dropping DAC overrides makes a "." lookup fail after removing directory search permission. */
        ASSERT_OK_ERRNO(chmod("/root", 0400));
        ASSERT_OK(drop_capability(CAP_DAC_OVERRIDE));
        ASSERT_OK(drop_capability(CAP_DAC_READ_SEARCH));
        ASSERT_ERROR(xopenat(root_fd, ".", O_PATH|O_DIRECTORY), EACCES);

        ChaseFlags flags;
        FOREACH_ARGUMENT(flags, 0, CHASE_PARENT, CHASE_EXTRACT_FILENAME_HARDER, CHASE_PARENT|CHASE_EXTRACT_FILENAME_HARDER) {
                _cleanup_free_ char *path = NULL;
                _cleanup_close_ int fd = -EBADF;

                ASSERT_OK_POSITIVE(chase("/root", "/root", flags, &path, &fd));
                ASSERT_STREQ(path, FLAGS_SET(flags, CHASE_EXTRACT_FILENAME) ? "." : "/root");
                ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, root_fd));
                ASSERT_TRUE(FLAGS_SET(ASSERT_OK_ERRNO(fcntl(fd, F_GETFD)), FD_CLOEXEC));

                /* Final O_PATH opens must not look up "." inside the unsearchable directory. */
                _cleanup_close_ int full = ASSERT_OK(chase_and_open("/", "/root", flags|CHASE_PREFIX_ROOT,
                                                                 O_PATH|O_DIRECTORY, /* ret_path= */ NULL));
                ASSERT_OK_POSITIVE(fds_inode_and_mount_same(full, root_fd));
                _cleanup_close_ int relative = ASSERT_OK(chase_and_openat(root_fd, root_fd, "/", flags,
                                                                        O_PATH|O_DIRECTORY, /* ret_path= */ NULL));
                ASSERT_OK_POSITIVE(fds_inode_and_mount_same(relative, root_fd));
        }

        /* An explicit empty lookup must also preserve the inode without searching the directory. */
        _cleanup_close_ int fd = -EBADF;
        ASSERT_OK(chaseat(root_fd, root_fd, "", CHASE_EMPTY_PATH, /* ret_path= */ NULL, &fd));
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, root_fd));
        _exit(EXIT_SUCCESS);
}

TEST(chase_empty_path) {
        /* A temporary root contains a file and an O_PATH symlink. Empty paths must require CHASE_EMPTY_PATH and preserve the inode
         * identity of their fds. Nonempty relative paths must reject the file and symlink as lookup
         * directories. Type checks must still apply to an empty-path lookup. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF, file_fd = -EBADF, path_fd = -EBADF, link_fd = -EBADF;

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-chase.XXXXXX", &t));
        root_fd = ASSERT_OK(xopenat(AT_FDCWD, t, O_PATH|O_DIRECTORY));
        file_fd = ASSERT_OK(xopenat(root_fd, "file", O_CREAT|O_RDWR));
        path_fd = ASSERT_OK(xopenat(root_fd, "file", O_PATH));
        ASSERT_OK_ERRNO(symlinkat("file", root_fd, "link"));
        link_fd = ASSERT_OK(xopenat(root_fd, "link", O_PATH|O_NOFOLLOW));

        int start_fd;
        FOREACH_ARGUMENT(start_fd, file_fd, path_fd, link_fd) {
                _cleanup_close_ int fd = -EBADF, opened = -EBADF;
                _cleanup_free_ char *path = NULL;

                ASSERT_ERROR(chaseat(root_fd, start_fd, "", /* flags= */ 0, &path, &fd), ENOENT);
                ASSERT_NULL(path);
                ASSERT_LT(fd, 0);
                ASSERT_ERROR(chase_and_openat(root_fd, start_fd, "", /* chase_flags= */ 0,
                                             O_PATH, /* ret_path= */ NULL), ENOENT);
                ASSERT_OK(chaseat(root_fd, start_fd, "", CHASE_EMPTY_PATH, &path, &fd));
                ASSERT_STREQ(path, ".");
                ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, start_fd));
                ASSERT_OK_POSITIVE(fd_is_opath(fd));
                ASSERT_TRUE(FLAGS_SET(ASSERT_OK_ERRNO(fcntl(fd, F_GETFD)), FD_CLOEXEC));
                ASSERT_OK(chaseat(root_fd, start_fd, "", CHASE_EMPTY_PATH, /* ret_path= */ NULL, /* ret_fd= */ NULL));
                opened = ASSERT_OK(chase_and_openat(root_fd, start_fd, "", CHASE_EMPTY_PATH, O_PATH, /* ret_path= */ NULL));
                ASSERT_OK_POSITIVE(fds_inode_and_mount_same(opened, start_fd));
                ASSERT_ERROR(chaseat(root_fd, start_fd, "child", /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOTDIR);
                ASSERT_ERROR(chaseat(root_fd, start_fd, "", CHASE_PARENT|CHASE_EMPTY_PATH, /* ret_path= */ NULL, /* ret_fd= */ NULL),
                             start_fd == link_fd ? ELOOP : ENOTDIR);
        }

        /* Empty cwd lookups must honor the flag even when no result path is requested. */
        struct stat st, cwd_st;
        ASSERT_OK_ERRNO(stat(".", &cwd_st));
        ASSERT_ERROR(chase_and_statat(XAT_FDROOT, AT_FDCWD, "", /* chase_flags= */ 0,
                                     /* ret_path= */ NULL, &st), ENOENT);
        ASSERT_OK(chase_and_statat(XAT_FDROOT, AT_FDCWD, "", CHASE_EMPTY_PATH,
                                  /* ret_path= */ NULL, &st));
        ASSERT_TRUE(stat_inode_same(&st, &cwd_st));
        ASSERT_ERROR(chase_and_accessat(XAT_FDROOT, AT_FDCWD, "", /* chase_flags= */ 0,
                                       F_OK, /* ret_path= */ NULL), ENOENT);
        ASSERT_OK(chase_and_accessat(XAT_FDROOT, AT_FDCWD, "", CHASE_EMPTY_PATH,
                                    F_OK, /* ret_path= */ NULL));
        _cleanup_closedir_ DIR *d = NULL;
        ASSERT_ERROR(chase_and_opendirat(XAT_FDROOT, AT_FDCWD, "", /* chase_flags= */ 0,
                                        /* ret_path= */ NULL, &d), ENOENT);
        ASSERT_OK(chase_and_opendirat(XAT_FDROOT, AT_FDCWD, "", CHASE_EMPTY_PATH,
                                     /* ret_path= */ NULL, &d));

        /* Type verification must distinguish the file and symlink even when no name is looked up. */
        ASSERT_OK(chaseat(root_fd, file_fd, "", CHASE_MUST_BE_REGULAR|CHASE_EMPTY_PATH, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_ERROR(chaseat(root_fd, file_fd, "", CHASE_MUST_BE_DIRECTORY|CHASE_EMPTY_PATH, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOTDIR);
        ASSERT_ERROR(chaseat(root_fd, link_fd, "", CHASE_MUST_BE_REGULAR|CHASE_EMPTY_PATH, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
}

TEST(trailing_dot_dot_below_root) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int root_fd = -EBADF, a_fd = -EBADF;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        _cleanup_free_ char *sub = ASSERT_PTR(path_join(t, "a/b"));
        ASSERT_OK(mkdir_p(sub, 0700));
        root_fd = ASSERT_OK(xopenat(AT_FDCWD, t, O_PATH|O_DIRECTORY));
        a_fd = ASSERT_OK(xopenat(root_fd, "a", O_PATH|O_DIRECTORY));
        ASSERT_OK_ERRNO(symlinkat("..", root_fd, "a/up"));

        /* The parent of the root directory is the root directory itself. */
        FOREACH_STRING(p, "..", "a/..", "/a/..", "a/up") {
                _cleanup_free_ char *path = NULL;
                _cleanup_close_ int fd = -EBADF;

                log_debug("/* %s(%s) */", __func__, p);

                ASSERT_OK(chaseat(root_fd, root_fd, p, CHASE_PARENT, &path, &fd));
                ASSERT_STREQ(path, ".");
                ASSERT_OK_POSITIVE(fd_inode_same(fd, root_fd));
        }

        _cleanup_free_ char *path = NULL;
        _cleanup_close_ int fd = -EBADF;
        ASSERT_OK(chaseat(root_fd, a_fd, "..", CHASE_PARENT, &path, &fd));
        ASSERT_STREQ(path, "..");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, root_fd));

        /* A result of "." refers to dir_fd, so the fd refers to dir_fd as well. */
        path = mfree(path);
        fd = safe_close(fd);
        ASSERT_OK(chaseat(root_fd, a_fd, "b/..", CHASE_PARENT, &path, &fd));
        ASSERT_STREQ(path, ".");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, a_fd));

        path = mfree(path);
        fd = safe_close(fd);
        ASSERT_OK(chaseat(root_fd, root_fd, "a/b/..", CHASE_PARENT, &path, &fd));
        ASSERT_STREQ(path, "a");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, root_fd));
}

TEST(use_chase_as_mkdir_p) {
        _cleanup_free_ char *p = NULL;
        ASSERT_OK_ERRNO(asprintf(&p, "/tmp/chasemkdir%" PRIu64 "/a/b/c", random_u64()));

        _cleanup_close_ int fd = -EBADF;
        ASSERT_OK(chase(p, /* root= */ NULL, CHASE_PREFIX_ROOT|CHASE_MKDIR_0755, /* ret_path= */ NULL, &fd));

        ASSERT_OK_EQ(inode_same_at(AT_FDCWD, p, fd, /* fileb= */ NULL, AT_EMPTY_PATH), 1);

        _cleanup_close_ int fd2 = -EBADF;
        ASSERT_OK(chase(p, p, CHASE_PREFIX_ROOT|CHASE_MKDIR_0755, /* ret_path= */ NULL, &fd2));

        _cleanup_free_ char *pp = ASSERT_PTR(path_join(p, p));

        ASSERT_OK_EQ(inode_same_at(AT_FDCWD, pp, fd2, /* fileb= */ NULL, AT_EMPTY_PATH), 1);

        _cleanup_free_ char *f = NULL;
        ASSERT_OK(path_extract_directory(p, &f));

        _cleanup_free_ char *ff = NULL;
        ASSERT_OK(path_extract_directory(f, &ff));

        _cleanup_free_ char *fff = NULL;
        ASSERT_OK(path_extract_directory(ff, &fff));

        ASSERT_OK(rm_rf(fff, REMOVE_PHYSICAL));
}

static char **labelled = NULL;
static unsigned n_label_pre = 0;
static int label_marker;
#define LABEL_MARKER ((LabelContext*) &label_marker)

static int test_label_pre(int dir_fd, const char *path, mode_t mode, LabelContext *label_context) {
        ASSERT_PTR_EQ(label_context, LABEL_MARKER);
        ASSERT_TRUE(S_ISDIR(mode));
        n_label_pre++;
        return 0;
}

static int test_label_post(int dir_fd, const char *path, bool created, LabelContext *label_context) {
        _cleanup_free_ char *d = NULL;

        ASSERT_PTR_EQ(label_context, LABEL_MARKER);

        if (!created)
                return 0;

        ASSERT_OK(fd_get_path(dir_fd, &d));
        ASSERT_OK(strv_consume(&labelled, ASSERT_PTR(path_join(d, path))));
        return 0;
}

TEST(chase_mkdir_label) {
        static const LabelOps test_label_ops = {
                .pre = test_label_pre,
                .post = test_label_post,
        };
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "exists", 0755));

        label_ops_reset();
        ASSERT_OK(label_ops_set(&test_label_ops));

        /* Only directories that are created are labelled, the final one created by chase_and_openat()
         * included, but not regular files */
        fd = ASSERT_OK(chase_and_openat_full(tfd, tfd, "exists/a/b/c", CHASE_MKDIR_0700|CHASE_MKDIR_LABEL,
                                             O_DIRECTORY|O_CREAT, LABEL_MARKER, /* ret_path= */ NULL));
        fd = safe_close(fd);
        fd = ASSERT_OK(chase_and_openat_full(tfd, tfd, "exists/a/d/file", CHASE_MKDIR_0755|CHASE_MKDIR_LABEL,
                                             O_CREAT|O_WRONLY, LABEL_MARKER, /* ret_path= */ NULL));
        fd = safe_close(fd);
        ASSERT_OK(chaseat_full(tfd, tfd, "exists/e/f", CHASE_MKDIR_0755|CHASE_MKDIR_LABEL|CHASE_PARENT,
                               LABEL_MARKER, /* ret_path= */ NULL, /* ret_fd= */ NULL));

        _cleanup_strv_free_ char **expected = NULL;
        FOREACH_STRING(d, "exists/a", "exists/a/b", "exists/a/b/c", "exists/a/d", "exists/e")
                ASSERT_OK(strv_consume(&expected, ASSERT_PTR(path_join(t, d))));
        ASSERT_TRUE(strv_equal(labelled, expected));
        ASSERT_EQ(n_label_pre, strv_length(expected));

        /* Without CHASE_MKDIR_LABEL nothing is labelled */
        labelled = strv_free(labelled);
        n_label_pre = 0;
        ASSERT_OK(chaseat_full(tfd, tfd, "exists/g/h", CHASE_MKDIR_0755, LABEL_MARKER, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_NULL(labelled);
        ASSERT_EQ(n_label_pre, 0U);

        /* CHASE_MKDIR_LABEL only makes sense if we create directories */
        ASSERT_ERROR(chaseat_full(tfd, tfd, "exists/i", CHASE_MKDIR_LABEL, LABEL_MARKER, /* ret_path= */ NULL, /* ret_fd= */ NULL), EINVAL);

        /* … which also applies to the calls that would otherwise take a shortcut */
        const char *j = strjoina(t, "/exists/j");
        ASSERT_ERROR(chase_and_open(j, /* root= */ NULL, CHASE_MKDIR_LABEL, O_DIRECTORY|O_CREAT, /* ret_path= */ NULL), EINVAL);
        ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, j, CHASE_MKDIR_LABEL, O_DIRECTORY|O_CREAT, /* ret_path= */ NULL), EINVAL);
        ASSERT_ERROR(RET_NERRNO(faccessat(tfd, "exists/j", F_OK, AT_SYMLINK_NOFOLLOW)), ENOENT);

        label_ops_reset();
}

TEST(chase_mode) {
        /* A temporary tree exercises CHASE_MAX_MODE on files, directories, symlinks, and parent traversal.
         * Unsafe mode bits must be rejected on every inode that the walk checks. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *f = NULL, *l = NULL, *al = NULL;
        _cleanup_close_ int tfd = -EBADF, bfd = -EBADF, cfd = -EBADF, fd = -EBADF;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        ASSERT_OK_ERRNO(chmod(t, 0755));
        ASSERT_OK(tfd = xopenat(AT_FDCWD, t, O_PATH|O_DIRECTORY));

        ASSERT_NOT_NULL(a = path_join(t, "a"));
        ASSERT_NOT_NULL(b = path_join(t, "a/b"));
        ASSERT_NOT_NULL(c = path_join(t, "a/b/c"));
        ASSERT_NOT_NULL(f = path_join(t, "a/b/f"));
        ASSERT_NOT_NULL(l = path_join(t, "a/l"));

        WITH_UMASK(0022) {
                ASSERT_OK(mkdir_p(b, 0755));
                ASSERT_OK(write_string_file(f, "x", WRITE_STRING_FILE_CREATE));
                ASSERT_OK_ERRNO(symlink("b/f", l));
        }

        /* 0755 directories all the way down to a 0644 file pass, a symlink on the way is not checked */
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK(chaseat(tfd, tfd, "a/l", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK(chase("a/b/f", t, CHASE_PREFIX_ROOT|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK(fd = chase_and_openat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, O_RDONLY,
                                        /* ret_path= */ NULL));
        fd = safe_close(fd);

        /* A directory writable by others fails */
        ASSERT_OK_ERRNO(chmod(b, 0777));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, O_RDONLY, /* ret_path= */ NULL),
                     ENOLINK);
        ASSERT_OK_ERRNO(chmod(b, 0757));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);

        /* Group write, stricter modes and the special bits pass */
        ASSERT_OK_ERRNO(chmod(b, 0775));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(b, 0750));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(b, 0700));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(b, 02755));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(b, 01755));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(b, 0755));

        /* The final file may not exceed 0664, exec and special bits included */
        ASSERT_OK_ERRNO(chmod(f, 0666));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(f, 0646));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(f, 0755));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(f, 04644));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(f, 02644));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(f, 01644));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(f, 0664));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(f, 0600));
        ASSERT_OK(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(f, 0644));

        /* A symlink as the final component is not checked when it is not followed */
        ASSERT_OK_ERRNO(chmod(f, 0666));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/l", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK(chaseat(tfd, tfd, "a/l", CHASE_NOFOLLOW|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(f, 0644));

        /* The starting directory is checked like any other, also when ".." leads back to it */
        ASSERT_OK_ERRNO(chmod(t, 0777));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_ERROR(chase("a/b/f", t, CHASE_PREFIX_ROOT|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_ERROR(chaseat(tfd, tfd, "a/../a/b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(t, 0755));

        /* And so is the parent walked through with ".." */
        ASSERT_OK(chaseat(tfd, tfd, "a/b/../b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(a, 0777));
        ASSERT_ERROR(chaseat(tfd, tfd, "a/b/../b/f", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(a, 0755));

        /* Directories created on the way are 0755 and pass */
        WITH_UMASK(0022)
                ASSERT_OK(chaseat(tfd, tfd, "n/m", CHASE_MKDIR_0755|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK(chaseat(tfd, tfd, "n/m", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));

        /* A normalized result ending in ".." returns the result itself with CHASE_PARENT. The directory
         * above the result is not part of the walk. */
        WITH_UMASK(0022)
                ASSERT_OK(mkdir_p(c, 0755));
        ASSERT_OK(bfd = xopenat(AT_FDCWD, b, O_PATH|O_DIRECTORY));
        ASSERT_OK(cfd = xopenat(AT_FDCWD, c, O_PATH|O_DIRECTORY));
        ASSERT_OK(chaseat(tfd, cfd, "..", CHASE_PARENT|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(a, 0777));
        ASSERT_OK(chaseat(tfd, cfd, "..", CHASE_PARENT|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_ERROR(chaseat(tfd, bfd, "..", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK(chaseat(tfd, bfd, "c/..", CHASE_PARENT|CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_OK_ERRNO(chmod(a, 0755));

        /* The root is checked like the starting directory when ".." climbs into it, and not at all when the
         * walk never gets there */
        ASSERT_OK_ERRNO(chmod(t, 0777));
        ASSERT_ERROR(chaseat(tfd, bfd, "../..", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_ERROR(chaseat(tfd, bfd, "../../a/b/c", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK(chaseat(tfd, bfd, "c", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));

        /* An absolute symlink leads back to the root, which is checked then */
        ASSERT_NOT_NULL(al = path_join(t, "a/al"));
        ASSERT_OK_ERRNO(symlink("/a/b/c", al));
        ASSERT_ERROR(chaseat(tfd, bfd, "../al", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_OK_ERRNO(chmod(t, 0755));
        ASSERT_OK(chaseat(tfd, bfd, "../al", CHASE_MAX_MODE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
}

TEST(chase_and_open_cloexec) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        int fl;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));

        /* O_CLOEXEC is implied, whether requested or not, on the shortcut and on the full chase */
        ASSERT_OK(fd = chase_and_open(t, /* root= */ NULL, /* chase_flags= */ 0, O_DIRECTORY, /* ret_path= */ NULL));
        ASSERT_OK_ERRNO(fl = fcntl(fd, F_GETFD));
        ASSERT_TRUE(FLAGS_SET(fl, FD_CLOEXEC));
        fd = safe_close(fd);

        ASSERT_OK(fd = chase_and_open(t, /* root= */ NULL, /* chase_flags= */ 0, O_DIRECTORY, &p));
        ASSERT_OK_ERRNO(fl = fcntl(fd, F_GETFD));
        ASSERT_TRUE(FLAGS_SET(fl, FD_CLOEXEC));
        fd = safe_close(fd);

        ASSERT_OK(fd = chase_and_openat(tfd, tfd, "dir", /* chase_flags= */ 0, O_DIRECTORY, /* ret_path= */ NULL));
        ASSERT_OK_ERRNO(fl = fcntl(fd, F_GETFD));
        ASSERT_TRUE(FLAGS_SET(fl, FD_CLOEXEC));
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
        ASSERT_OK(fd = chase_and_open(new_excl, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_CREAT|O_EXCL|O_RDWR, /* ret_path= */ NULL));
        fd = safe_close(fd);
        ASSERT_OK(fd = chase_and_open(new_creat, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_CREAT|O_RDWR, /* ret_path= */ NULL));
        fd = safe_close(fd);

        /* Non-regular file on a regular filesystem still fails with -EBADFD, not blocking. */
        ASSERT_ERROR(chase_and_open(fifo, /* root= */ NULL, CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_RDONLY|O_NONBLOCK, /* ret_path= */ NULL), EBADFD);

        if (path_is_fs_type("/proc", PROC_SUPER_MAGIC) > 0) {
                /* Both openat2 (ret_path == NULL) and the chase loop (ret_path != NULL) reject procfs. */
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
                _cleanup_close_ int pfd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/version", O_PATH));
                ASSERT_ERROR(chaseat(XAT_FDROOT, pfd, "", CHASE_EMPTY_PATH|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, /* ret_fd= */ NULL), EMEDIUMTYPE);
                ASSERT_ERROR(chase_and_openat(XAT_FDROOT, pfd, "", CHASE_EMPTY_PATH|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS, O_RDONLY, /* ret_path= */ NULL), EMEDIUMTYPE);
        }

        if (path_is_fs_type("/sys", SYSFS_MAGIC) > 0)
                ASSERT_ERROR(chase("/sys", /* root= */ NULL, CHASE_MUST_BE_DIRECTORY|CHASE_MUST_BE_REGULAR_FS, /* ret_path= */ NULL, /* ret_fd= */ NULL), EMEDIUMTYPE);
}

TEST(chase_symlink_limits) {
        /* Symlinks count against the kernel's MAXSYMLINKS, in the loop and in openat2(). Other components don't,
         * only their total number is bounded. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *deep = NULL, *updown = NULL, *l1 = NULL, *l2 = NULL;
        _cleanup_close_ int tfd = -EBADF, target_fd = -EBADF, deep_fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "target", 0755));
        target_fd = ASSERT_OK(xopenat(tfd, "target", O_PATH|O_DIRECTORY));

        /* l1 → l2 → … → l41 → target */
        for (unsigned i = 1; i <= 41; i++) {
                _cleanup_free_ char *name = NULL, *next = NULL;

                ASSERT_OK_ERRNO(asprintf(&name, "l%u", i));
                if (i < 41)
                        ASSERT_OK_ERRNO(asprintf(&next, "l%u", i + 1));
                ASSERT_OK_ERRNO(symlinkat(next ?: "target", tfd, name));
        }

        ASSERT_NOT_NULL(l1 = path_join(t, "l1"));
        ASSERT_NOT_NULL(l2 = path_join(t, "l2"));

        /* 40 symlinks resolve, below a root and without one. Only in the loop: when the kernel has to restart a
         * lookup, e.g. because a mount changed meanwhile, it counts the links again, so openat2() can fail
         * spuriously right at the limit. */
        _cleanup_free_ char *q = NULL;
        _cleanup_close_ int fd = -EBADF;
        FOREACH_STRING(p, "l2", "/l2", "l2/", "l2/.") {
                q = mfree(q);
                ASSERT_OK_POSITIVE(chaseat(tfd, tfd, p, /* flags= */ 0, &q, &fd));
                ASSERT_STREQ(q, "target");
                ASSERT_OK_POSITIVE(fd_inode_same(fd, target_fd));
                fd = safe_close(fd);
        }

        q = mfree(q);
        ASSERT_OK(chase(l2, /* root= */ NULL, /* flags= */ 0, &q, &fd));
        ASSERT_OK_POSITIVE(fd_inode_same(fd, target_fd));
        fd = safe_close(fd);

        /* 41 don't, wherever they are in the path */
        FOREACH_STRING(p, "l1", "/l1", "l1/x", "target/../l1")
                test_chaseat_error_one(tfd, tfd, p, /* flags= */ 0, ELOOP);
        ASSERT_ERROR(chase(l1, /* root= */ NULL, /* flags= */ 0, &q, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chase(l1, /* root= */ NULL, /* flags= */ 0, /* ret_path= */ NULL, &fd), ELOOP);

        /* Deeper than the 128 steps the loop used to allow */
        deep_fd = ASSERT_OK(fd_reopen(tfd, O_PATH|O_DIRECTORY));
        for (unsigned i = 0; i < 200; i++) {
                _cleanup_close_ int sub_fd = ASSERT_OK(open_mkdir_at(deep_fd, "d", O_PATH|O_EXCL|O_CLOEXEC, 0755));

                close_and_replace(deep_fd, sub_fd);
                ASSERT_NOT_NULL(path_extend(&deep, "d"));
        }

        q = mfree(q);
        ASSERT_OK(chaseat(tfd, tfd, deep, /* flags= */ 0, &q, &fd));
        ASSERT_STREQ(q, deep);
        ASSERT_OK_POSITIVE(fd_inode_same(fd, deep_fd));
        fd = safe_close(fd);
        q = mfree(q);
        ASSERT_OK(chaseat(XAT_FDROOT, tfd, deep, /* flags= */ 0, &q, &fd));
        ASSERT_STREQ(q, deep);
        ASSERT_OK_POSITIVE(fd_inode_same(fd, deep_fd));
        fd = safe_close(fd);

        /* The total number of components is bounded though */
        for (unsigned i = 0; i < CHASE_STEPS_MAX / 2; i++)
                ASSERT_NOT_NULL(path_extend(&updown, "d", ".."));

        q = mfree(q);
        ASSERT_OK(chaseat(tfd, tfd, updown, /* flags= */ 0, &q, &fd));
        ASSERT_STREQ(q, ".");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, tfd));
        fd = safe_close(fd);

        ASSERT_NOT_NULL(path_extend(&updown, "d"));
        ASSERT_ERROR(chaseat(tfd, tfd, updown, /* flags= */ 0, &q, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chaseat(XAT_FDROOT, tfd, updown, /* flags= */ 0, &q, /* ret_fd= */ NULL), ELOOP);

        /* Below a root only some of the directories we came from are kept open, so deep paths don't run out of
         * fds */
        int r = ASSERT_OK(pidref_safe_fork("(chase-nofile)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK_ERRNO(setrlimit(RLIMIT_NOFILE, &RLIMIT_MAKE_CONST(100)));

                q = mfree(q);
                ASSERT_OK(chaseat(tfd, tfd, deep, /* flags= */ 0, &q, &fd));
                ASSERT_STREQ(q, deep);
                ASSERT_OK_POSITIVE(fd_inode_same(fd, deep_fd));
                _exit(EXIT_SUCCESS);
        }
}

TEST(chaseat_dotdot_stays_below_root) {
        /* A directory the walk went through is moved out of the root and back all the time. ".." must take the
         * walk back to where it came from and never to wherever the directory is right now. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, root_fd = -EBADF, outside_fd = -EBADF, marker_fd = -EBADF;
        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        unsigned n_found = 0;
        int r;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "root", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "outside", 0755));
        root_fd = ASSERT_OK(xopenat(tfd, "root", O_PATH|O_DIRECTORY));
        outside_fd = ASSERT_OK(xopenat(tfd, "outside", O_PATH|O_DIRECTORY));
        ASSERT_OK_ERRNO(mkdirat(root_fd, "d1", 0755));
        ASSERT_OK_ERRNO(mkdirat(root_fd, "d1/d2", 0755));
        ASSERT_OK(write_string_file_at(root_fd, "marker", "inside", WRITE_STRING_FILE_CREATE));
        ASSERT_OK(write_string_file_at(outside_fd, "marker", "outside", WRITE_STRING_FILE_CREATE));
        marker_fd = ASSERT_OK(xopenat(root_fd, "marker", O_PATH));

        r = ASSERT_OK(pidref_safe_fork("(rename)", FORK_DEATHSIG_SIGKILL|FORK_LOG, &pidref));
        if (r == 0) {
                for (;;) {
                        (void) renameat(root_fd, "d1", outside_fd, "d1");
                        (void) renameat(outside_fd, "d1", root_fd, "d1");
                }
        }

        for (unsigned i = 0; i < 20000; i++) {
                _cleanup_free_ char *p = NULL;
                _cleanup_close_ int fd = -EBADF;

                r = chaseat(root_fd, root_fd, "d1/d2/../../marker", /* flags= */ 0, &p, &fd);
                if (r == -ENOENT) /* d1 was outside of the root when we looked */
                        continue;
                ASSERT_OK(r);
                ASSERT_STREQ(p, "marker");
                ASSERT_OK_POSITIVE(fd_inode_same(fd, marker_fd));
                n_found++;
        }

        log_debug("Resolved %u of 20000 lookups.", n_found);

        /* The same with the moving directory below the directories we keep fds to, where going up is checked
         * instead: that may fail, but never leaves the root */
        _cleanup_free_ char *deep = NULL;
        _cleanup_close_ int bottom_fd = ASSERT_OK(fd_reopen(root_fd, O_PATH|O_DIRECTORY));

        for (unsigned i = 0; i < 70; i++) {
                _cleanup_close_ int sub_fd = ASSERT_OK(open_mkdir_at(bottom_fd, "x", O_PATH|O_EXCL|O_CLOEXEC, 0755));

                close_and_replace(bottom_fd, sub_fd);
                ASSERT_NOT_NULL(path_extend(&deep, "x"));
        }
        ASSERT_OK_ERRNO(mkdirat(bottom_fd, "d1", 0755));
        ASSERT_OK_ERRNO(mkdirat(bottom_fd, "d1/d2", 0755));
        ASSERT_NOT_NULL(path_extend(&deep, "d1", "d2"));
        for (unsigned i = 0; i < 72; i++)
                ASSERT_NOT_NULL(path_extend(&deep, ".."));
        ASSERT_NOT_NULL(path_extend(&deep, "marker"));

        pidref_done_sigkill_wait(&pidref);
        r = ASSERT_OK(pidref_safe_fork("(rename)", FORK_DEATHSIG_SIGKILL|FORK_LOG, &pidref));
        if (r == 0) {
                for (;;) {
                        (void) renameat(bottom_fd, "d1", outside_fd, "d1");
                        (void) renameat(outside_fd, "d1", bottom_fd, "d1");
                }
        }

        n_found = 0;
        for (unsigned i = 0; i < 5000; i++) {
                _cleanup_free_ char *p = NULL;
                _cleanup_close_ int fd = -EBADF;

                r = chaseat(root_fd, root_fd, deep, /* flags= */ 0, &p, &fd);
                if (IN_SET(r, -ENOENT, -EAGAIN))
                        continue;
                ASSERT_OK(r);
                ASSERT_STREQ(p, "marker");
                ASSERT_OK_POSITIVE(fd_inode_same(fd, marker_fd));
                n_found++;
        }

        log_debug("Resolved %u of 5000 deep lookups.", n_found);
}

TEST(chase_nofollow_trailing_slash) {
        /* CHASE_NOFOLLOW wins over a trailing slash: the symlink is not followed, and a symlink where a directory
         * is required fails with ELOOP. The kernel follows it even with O_NOFOLLOW and AT_SYMLINK_NOFOLLOW, hence
         * no shortcut may be taken. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, dir_fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK_ERRNO(symlinkat("dir", tfd, "link"));
        dir_fd = ASSERT_OK(xopenat(tfd, "dir", O_PATH|O_DIRECTORY));

        FOREACH_STRING(p, "link/", "link/.", "/link/") {
                _cleanup_free_ char *abs = NULL, *q = NULL;
                _cleanup_close_ int fd = -EBADF;
                struct stat st;

                log_debug("/* %s(%s) */", __func__, p);

                ASSERT_NOT_NULL(abs = path_join(t, p));

                ASSERT_ERROR(chaseat(tfd, tfd, p, CHASE_NOFOLLOW, &q, /* ret_fd= */ NULL), ELOOP);
                ASSERT_ERROR(chaseat(tfd, tfd, p, CHASE_NOFOLLOW, /* ret_path= */ NULL, &fd), ELOOP);
                ASSERT_ERROR(chase(abs, /* root= */ NULL, CHASE_NOFOLLOW, &q, /* ret_fd= */ NULL), ELOOP);
                ASSERT_ERROR(chase(abs, /* root= */ NULL, CHASE_NOFOLLOW, /* ret_path= */ NULL, &fd), ELOOP);
                ASSERT_ERROR(chase_and_stat(abs, /* root= */ NULL, CHASE_NOFOLLOW, /* ret_path= */ NULL, &st), ELOOP);
                ASSERT_ERROR(chase_and_access(abs, /* root= */ NULL, CHASE_NOFOLLOW, F_OK, /* ret_path= */ NULL), ELOOP);
                ASSERT_ERROR(chase_and_statat(XAT_FDROOT, AT_FDCWD, abs, CHASE_NOFOLLOW, /* ret_path= */ NULL, &st), ELOOP);
                ASSERT_ERROR(chase_and_accessat(XAT_FDROOT, AT_FDCWD, abs, CHASE_NOFOLLOW, F_OK, /* ret_path= */ NULL), ELOOP);

                /* Without CHASE_NOFOLLOW the trailing slash follows the symlink */
                ASSERT_OK(chaseat(tfd, tfd, p, /* flags= */ 0, /* ret_path= */ NULL, &fd));
                ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
                fd = safe_close(fd);
                ASSERT_OK(chase(abs, /* root= */ NULL, /* flags= */ 0, /* ret_path= */ NULL, &fd));
                ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
        }

        /* Without a trailing slash CHASE_NOFOLLOW returns the symlink itself */
        _cleanup_free_ char *link = NULL;
        _cleanup_close_ int fd = -EBADF;

        ASSERT_NOT_NULL(link = path_join(t, "link"));
        ASSERT_OK(chase(link, /* root= */ NULL, CHASE_NOFOLLOW, /* ret_path= */ NULL, &fd));
        ASSERT_OK_POSITIVE(is_symlink_at(fd, /* path= */ NULL));
        fd = safe_close(fd);

        /* An explicit CHASE_MUST_BE_DIRECTORY fails the same way, with and without the shortcuts */
        ASSERT_ERROR(chaseat(tfd, tfd, "link", CHASE_NOFOLLOW|CHASE_MUST_BE_DIRECTORY, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        ASSERT_ERROR(chaseat(tfd, tfd, "link", CHASE_NOFOLLOW|CHASE_MUST_BE_DIRECTORY, /* ret_path= */ NULL, &fd), ELOOP);
        ASSERT_ERROR(chase(link, /* root= */ NULL, CHASE_NOFOLLOW|CHASE_MUST_BE_DIRECTORY, /* ret_path= */ NULL, &fd), ELOOP);

        /* opendir() always follows symlinks, so CHASE_NOFOLLOW never takes the opendir() shortcut */
        _cleanup_closedir_ DIR *d = NULL;
        ASSERT_ERROR(chase_and_opendir(link, /* root= */ NULL, CHASE_NOFOLLOW, /* ret_path= */ NULL, &d), ELOOP);
        ASSERT_ERROR(chase_and_opendirat(XAT_FDROOT, AT_FDCWD, link, CHASE_NOFOLLOW, /* ret_path= */ NULL, &d), ELOOP);
        ASSERT_OK(chase_and_opendir(link, /* root= */ NULL, /* chase_flags= */ 0, /* ret_path= */ NULL, &d));
}

TEST(chase_symlink_target_trailing_slash) {
        /* Like a trailing slash in the path, a trailing slash in the target of a symlink the path ends in
         * requires a directory, in the loop and in openat2(). */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, dir_fd = -EBADF, file_fd = -EBADF, lfile_fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK(write_string_file_at(tfd, "file", "x", WRITE_STRING_FILE_CREATE));
        dir_fd = ASSERT_OK(xopenat(tfd, "dir", O_PATH|O_DIRECTORY));
        file_fd = ASSERT_OK(xopenat(tfd, "file", O_PATH));
        ASSERT_OK_ERRNO(symlinkat("dir/", tfd, "ldir"));
        ASSERT_OK_ERRNO(symlinkat("ldir", tfd, "lldir"));
        ASSERT_OK_ERRNO(symlinkat("file/", tfd, "lfile"));
        ASSERT_OK_ERRNO(symlinkat("file/.", tfd, "lfiledot"));
        ASSERT_OK_ERRNO(symlinkat("/file/", tfd, "afile"));
        ASSERT_OK_ERRNO(symlinkat("lfile", tfd, "llfile"));
        ASSERT_OK_ERRNO(symlinkat("file", tfd, "lfileok"));
        lfile_fd = ASSERT_OK(xopenat(tfd, "lfile", O_PATH|O_NOFOLLOW));

        FOREACH_STRING(p, "ldir", "lldir", "/ldir")
                test_chaseat_one(tfd, tfd, p, /* flags= */ 0, "dir", dir_fd);

        FOREACH_STRING(p, "lfile", "lfiledot", "afile", "llfile") {
                test_chaseat_error_one(tfd, tfd, p, /* flags= */ 0, ENOTDIR);
                test_chaseat_error_one(tfd, tfd, p, CHASE_MUST_BE_REGULAR, ENOTDIR);
        }

        /* Without the slash a file is fine */
        test_chaseat_one(tfd, tfd, "lfileok", CHASE_MUST_BE_REGULAR, "file", file_fd);

        /* Within a path the target has to be a directory anyway */
        test_chaseat_error_one(tfd, tfd, "lfile/x", /* flags= */ 0, ENOTDIR);
        test_chaseat_error_one(tfd, tfd, "lfile/..", /* flags= */ 0, ENOTDIR);

        /* CHASE_PARENT doesn't look at the last component, and CHASE_NOFOLLOW doesn't follow the symlink */
        test_chaseat_one(tfd, tfd, "lfile", CHASE_PARENT, "file", tfd);
        test_chaseat_one(tfd, tfd, "lfile", CHASE_NOFOLLOW, "lfile", lfile_fd);
}

TEST(chase_mkdir_dangling_symlink) {
        /* CHASE_MKDIR_0755 only creates what the path names and never the target of a dangling symlink, wherever
         * it points to. Below a symlink whose target exists directories are still created. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        struct stat st;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK_ERRNO(symlinkat("missing/sub", tfd, "dangling"));
        ASSERT_OK_ERRNO(symlinkat("/amissing/sub", tfd, "adangling"));
        ASSERT_OK_ERRNO(symlinkat("single", tfd, "dsingle"));
        ASSERT_OK_ERRNO(symlinkat("dir", tfd, "link"));

        FOREACH_STRING(p, "dangling", "dangling/x", "adangling", "adangling/x", "dsingle", "dsingle/x", "link/../dangling/x") {
                log_debug("/* %s(%s) */", __func__, p);

                ASSERT_ERROR(chaseat(tfd, tfd, p, CHASE_MKDIR_0755, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);
                ASSERT_ERROR(chaseat(tfd, tfd, p, CHASE_MKDIR_0755|CHASE_WARN, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);
                ASSERT_ERROR(chase(p, t, CHASE_PREFIX_ROOT|CHASE_MKDIR_0755, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);
        }

        /* Without a root boundary too, only with relative targets though, absolute ones point to the host */
        FOREACH_STRING(p, "dangling", "dangling/x", "dsingle", "dsingle/x", "link/../dangling/x")
                ASSERT_ERROR(chaseat(XAT_FDROOT, tfd, p, CHASE_MKDIR_0755, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOENT);

        ASSERT_ERROR_ERRNO(fstatat(tfd, "missing", &st, AT_SYMLINK_NOFOLLOW), ENOENT);
        ASSERT_ERROR_ERRNO(fstatat(tfd, "amissing", &st, AT_SYMLINK_NOFOLLOW), ENOENT);
        ASSERT_ERROR_ERRNO(fstatat(tfd, "single", &st, AT_SYMLINK_NOFOLLOW), ENOENT);

        /* With CHASE_PARENT the last component is left to the caller, also when it is part of a symlink target */
        _cleanup_free_ char *q = NULL;
        _cleanup_close_ int fd = -EBADF;
        test_chaseat_one(tfd, tfd, "dsingle", CHASE_MKDIR_0755|CHASE_PARENT, "single", tfd);
        ASSERT_ERROR(chaseat(tfd, tfd, "dangling", CHASE_MKDIR_0755|CHASE_PARENT, &q, &fd), ENOENT);
        ASSERT_ERROR_ERRNO(fstatat(tfd, "single", &st, AT_SYMLINK_NOFOLLOW), ENOENT);

        /* Below a symlink whose target exists missing directories are created */
        ASSERT_OK(chaseat(tfd, tfd, "link/x/y", CHASE_MKDIR_0755, &q, &fd));
        ASSERT_STREQ(q, "dir/x/y");
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "dir/x/y", /* follow= */ false));
        ASSERT_OK_POSITIVE(inode_same_at(fd, /* filea= */ NULL, tfd, "dir/x/y", AT_EMPTY_PATH));

        /* With CHASE_MKDIR_DANGLING the targets of dangling symlinks are created too */
        _cleanup_free_ char *dq = NULL, *aq = NULL, *aexpected = NULL;
        _cleanup_close_ int dfd = -EBADF;
        ASSERT_OK(chaseat(tfd, tfd, "dangling/x", CHASE_MKDIR_0755|CHASE_MKDIR_DANGLING, &dq, &dfd));
        ASSERT_STREQ(dq, "missing/sub/x");
        ASSERT_OK_POSITIVE(inode_same_at(dfd, /* filea= */ NULL, tfd, "missing/sub/x", AT_EMPTY_PATH));

        ASSERT_OK(chase("adangling", t, CHASE_PREFIX_ROOT|CHASE_MKDIR_0755|CHASE_MKDIR_DANGLING, &aq, /* ret_fd= */ NULL));
        ASSERT_NOT_NULL(aexpected = path_join(t, "amissing/sub"));
        ASSERT_STREQ(aq, aexpected);
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "amissing/sub", /* follow= */ false));
}

TEST(chase_and_open_trailing_slash) {
        /* Like open(), a trailing slash requires a directory, both on the shortcut and on the full chase, which
         * opens the last component itself. A regular file can't be created that way, a directory can. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, dir_fd = -EBADF, fd = -EBADF;
        struct stat st;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK(write_string_file_at(tfd, "file", "x", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("dir", tfd, "link"));
        ASSERT_OK_ERRNO(symlinkat("file", tfd, "flink"));
        dir_fd = ASSERT_OK(xopenat(tfd, "dir", O_PATH|O_DIRECTORY));

        FOREACH_STRING(p, "file/", "file/.", "flink/") {
                _cleanup_free_ char *abs = NULL;
                _cleanup_fclose_ FILE *f = NULL;

                log_debug("/* %s(%s) */", __func__, p);

                ASSERT_NOT_NULL(abs = path_join(t, p));

                ASSERT_ERROR(chase_and_open(p, t, CHASE_PREFIX_ROOT, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
                ASSERT_ERROR(chase_and_open(abs, /* root= */ NULL, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
                ASSERT_ERROR(chase_and_openat(tfd, tfd, p, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
                ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, abs, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
                ASSERT_ERROR(chase_and_fopen_unlocked(p, t, CHASE_PREFIX_ROOT, "re", /* ret_path= */ NULL, &f), ENOTDIR);

                /* A directory and a regular file at once can't be had */
                ASSERT_ERROR(chase_and_open(p, t, CHASE_PREFIX_ROOT|CHASE_MUST_BE_REGULAR, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), EBADSLT);
                ASSERT_ERROR(chase_and_open(abs, /* root= */ NULL, CHASE_MUST_BE_REGULAR, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), EBADSLT);
                ASSERT_ERROR(chase_and_openat(tfd, tfd, p, CHASE_MUST_BE_REGULAR, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), EBADSLT);
        }

        FOREACH_STRING(p, "dir/", "dir/.", "link/") {
                _cleanup_free_ char *abs = NULL;

                log_debug("/* %s(%s) */", __func__, p);

                ASSERT_NOT_NULL(abs = path_join(t, p));

                fd = ASSERT_OK(chase_and_open(p, t, CHASE_PREFIX_ROOT, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL));
                ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
                fd = safe_close(fd);
                fd = ASSERT_OK(chase_and_open(abs, /* root= */ NULL, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL));
                ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
                fd = safe_close(fd);
                fd = ASSERT_OK(chase_and_openat(tfd, tfd, p, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL));
                ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
                fd = safe_close(fd);
        }

        /* CHASE_NOFOLLOW doesn't follow "link/", and the symlink is no directory */
        _cleanup_free_ char *link = NULL;
        ASSERT_NOT_NULL(link = path_join(t, "link/"));
        ASSERT_ERROR(chase_and_open("link/", t, CHASE_PREFIX_ROOT|CHASE_NOFOLLOW, O_PATH|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_open(link, /* root= */ NULL, CHASE_NOFOLLOW, O_PATH|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "link/", CHASE_NOFOLLOW, O_PATH|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, link, CHASE_NOFOLLOW, O_PATH|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);

        /* No regular file is created for a trailing slash */
        _cleanup_free_ char *new = NULL;
        ASSERT_NOT_NULL(new = path_join(t, "new/"));
        ASSERT_ERROR(chase_and_open("new/", t, CHASE_PREFIX_ROOT, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_open(new, /* root= */ NULL, /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "new/", /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR_ERRNO(fstatat(tfd, "new", &st, AT_SYMLINK_NOFOLLOW), ENOENT);

        /* But a directory is */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "newdir/", /* chase_flags= */ 0, O_CREAT|O_DIRECTORY|O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL));
        ASSERT_OK_POSITIVE(is_dir_at(tfd, "newdir", /* follow= */ false));
        ASSERT_OK_POSITIVE(inode_same_at(fd, /* filea= */ NULL, tfd, "newdir", AT_EMPTY_PATH));

        /* So does a slash at the end of the target of a symlink the path ends in */
        _cleanup_free_ char *lfile = NULL, *ldir = NULL, *q = NULL;
        ASSERT_OK_ERRNO(symlinkat("file/", tfd, "lfile"));
        ASSERT_OK_ERRNO(symlinkat("dir/", tfd, "ldir"));
        ASSERT_NOT_NULL(lfile = path_join(t, "lfile"));
        ASSERT_NOT_NULL(ldir = path_join(t, "ldir"));

        ASSERT_ERROR(chase_and_open("lfile", t, CHASE_PREFIX_ROOT, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_open(lfile, /* root= */ NULL, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "lfile", /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, lfile, /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "lfile", CHASE_MUST_BE_REGULAR, O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ENOTDIR);

        /* Nor can a regular file be opened for writing with O_CREAT where a directory is required */
        ASSERT_ERROR(chase_and_open("ldir", t, CHASE_PREFIX_ROOT, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_open(ldir, /* root= */ NULL, /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "ldir", /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EISDIR);

        /* The returned path only has the slash with CHASE_TRAIL_SLASH */
        fd = safe_close(fd);
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "ldir", /* chase_flags= */ 0, O_RDONLY|O_CLOEXEC, &q));
        ASSERT_STREQ(q, "dir");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
        fd = safe_close(fd);
        q = mfree(q);
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "ldir", CHASE_TRAIL_SLASH, O_RDONLY|O_CLOEXEC, &q));
        ASSERT_STREQ(q, "dir/");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
        fd = safe_close(fd);
        q = mfree(q);
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "ldir", CHASE_EXTRACT_FILENAME|CHASE_TRAIL_SLASH, O_RDONLY|O_CLOEXEC, &q));
        ASSERT_STREQ(q, "dir/");
        ASSERT_OK_POSITIVE(fd_inode_same(fd, dir_fd));
        fd = safe_close(fd);
        q = mfree(q);

        /* And the slash in the returned name doesn't make the last open follow the symlink after all */
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "link/", CHASE_EXTRACT_FILENAME|CHASE_TRAIL_SLASH|CHASE_NOFOLLOW, O_PATH|O_CLOEXEC, &q), ENOTDIR);
}

TEST(chase_and_unlink_trailing_slash) {
        /* Like unlink() and rmdir(): a trailing slash never removes anything but a directory, and "dir/." can't
         * be removed. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        struct stat st;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_OK(write_string_file_at(tfd, "file", "x", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("dir", tfd, "link"));

        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "file/", /* chase_flags= */ 0, /* unlink_flags= */ 0, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "file/", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "link/", /* chase_flags= */ 0, /* unlink_flags= */ 0, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "link/", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "dir/", /* chase_flags= */ 0, /* unlink_flags= */ 0, /* ret_path= */ NULL), EISDIR);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "dir/.", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "missing/", /* chase_flags= */ 0, /* unlink_flags= */ 0, /* ret_path= */ NULL), ENOENT);
        ASSERT_ERROR(chase_and_unlink("file/", t, CHASE_PREFIX_ROOT, /* unlink_flags= */ 0, /* ret_path= */ NULL), ENOTDIR);
        ASSERT_ERROR(chase_and_unlink("dir/.", t, CHASE_PREFIX_ROOT, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);

        FOREACH_STRING(p, "dir", "file", "link")
                ASSERT_OK_ERRNO(fstatat(tfd, p, &st, AT_SYMLINK_NOFOLLOW));

        /* Without the slash, or removing a directory, things work as before */
        ASSERT_OK(chase_and_unlinkat(tfd, tfd, "link", /* chase_flags= */ 0, /* unlink_flags= */ 0, /* ret_path= */ NULL));
        ASSERT_OK(chase_and_unlinkat(tfd, tfd, "file", /* chase_flags= */ 0, /* unlink_flags= */ 0, /* ret_path= */ NULL));
        ASSERT_OK(chase_and_unlinkat(tfd, tfd, "dir/", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL));

        FOREACH_STRING(p, "dir", "file", "link")
                ASSERT_ERROR_ERRNO(fstatat(tfd, p, &st, AT_SYMLINK_NOFOLLOW), ENOENT);

        /* "." is the last component also when more slashes follow */
        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0755));
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "dir/./", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_ERROR(chase_and_unlinkat(tfd, tfd, "dir/.//", /* chase_flags= */ 0, AT_REMOVEDIR, /* ret_path= */ NULL), EINVAL);
        ASSERT_OK_ERRNO(fstatat(tfd, "dir", &st, AT_SYMLINK_NOFOLLOW));
}

static uint64_t test_rand(uint64_t *state) {
        /* xorshift64, so that a failing seed reproduces */
        uint64_t x = *state;

        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;

        return (*state = x);
}

static char* random_path(uint64_t *state, bool absolute) {
        static const char *const tokens[] = { "a", "b", "c", "..", ".", "" };
        _cleanup_free_ char *s = NULL;

        if (absolute)
                ASSERT_NOT_NULL(s = strdup("/"));

        for (unsigned n = 1 + test_rand(state) % 5; n > 0; n--)
                ASSERT_NOT_NULL(strextend_with_separator(&s, "/", tokens[test_rand(state) % ELEMENTSOF(tokens)]));

        if (test_rand(state) % 4 == 0)
                ASSERT_NOT_NULL(strextend(&s, "/"));

        if (isempty(s))
                ASSERT_OK(free_and_strdup(&s, "."));

        return TAKE_PTR(s);
}

static void make_random_tree(int dir_fd, unsigned depth, uint64_t *state) {
        FOREACH_STRING(name, "a", "b", "c") {
                uint64_t k = test_rand(state) % 5;

                if (k == 1)
                        ASSERT_OK(write_string_file_at(dir_fd, name, "x", WRITE_STRING_FILE_CREATE));
                else if (k == 2) {
                        _cleanup_close_ int fd = -EBADF;

                        ASSERT_OK_ERRNO(mkdirat(dir_fd, name, 0755));
                        if (depth < 3) {
                                fd = ASSERT_OK(xopenat(dir_fd, name, O_PATH|O_DIRECTORY));
                                make_random_tree(fd, depth + 1, state);
                        }
                } else if (k >= 3) {
                        _cleanup_free_ char *target = random_path(state, /* absolute= */ k == 4);

                        ASSERT_OK_ERRNO(symlinkat(target, dir_fd, name));
                }
        }
}

static void test_chaseat_matches_openat2_one(int root_fd, const char *path, ChaseFlags flags, uint64_t seed) {
        _cleanup_close_ int fd = -EBADF, fd2 = -EBADF;
        _cleanup_free_ char *p = NULL;
        struct open_how how = {
                .flags = O_PATH|O_CLOEXEC|(FLAGS_SET(flags, CHASE_NOFOLLOW) ? O_NOFOLLOW : 0),
                .resolve = RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS,
        };
        int r, r2;

        log_debug("/* %s(seed=%" PRIu64 ", path=%s, flags=%x) */", __func__, seed, path, (unsigned) flags);

        /* Asking for the path forces the userspace walk */
        r = chaseat(root_fd, root_fd, path, flags, &p, &fd);

        /* EAGAIN: something was renamed or mounted meanwhile. ELOOP where the loop succeeded: the kernel counts
         * the links of a lookup it has to restart again, so try once more. */
        for (unsigned n_tries = 1;; n_tries++) {
                fd2 = openat2(root_fd, path, &how, sizeof(how));
                if (fd2 >= 0)
                        break;
                if (errno == EAGAIN)
                        continue;
                if (errno == ELOOP && r >= 0 && n_tries < 10)
                        continue;
                break;
        }
        r2 = fd2 < 0 ? -errno : 0;

        if (r < 0 || r2 < 0) {
                if (r != r2)
                        log_error("seed=%" PRIu64 " path=%s flags=%x: chaseat() %i, openat2() %i",
                                  seed, path, (unsigned) flags, r, r2);
                ASSERT_EQ(r, r2);
                return;
        }

        ASSERT_OK_POSITIVE(fd_inode_same(fd, fd2));
}

TEST(chaseat_matches_openat2) {
        /* Resolve random paths in random trees of files, directories and symlinks (relative, absolute,
         * dangling, looping, with "..") with the userspace walk and with openat2(RESOLVE_IN_ROOT). Both must
         * end up at the same inode or fail the same way. */
        struct open_how how = {
                .flags = O_PATH|O_CLOEXEC,
                .resolve = RESOLVE_IN_ROOT,
        };
        _cleanup_close_ int probe_fd = openat2(AT_FDCWD, ".", &how, sizeof(how));
        if (probe_fd < 0 && (ERRNO_IS_NOT_SUPPORTED(errno) || ERRNO_IS_PRIVILEGE(errno)))
                return (void) log_tests_skipped_errno(errno, "openat2() not available");
        ASSERT_OK_ERRNO(probe_fd);

        for (uint64_t seed = 1; seed <= 25; seed++) {
                _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
                _cleanup_close_ int tfd = -EBADF;
                uint64_t state = seed;

                tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
                make_random_tree(tfd, /* depth= */ 0, &state);

                for (unsigned i = 0; i < 500; i++) {
                        _cleanup_free_ char *p = random_path(&state, /* absolute= */ test_rand(&state) % 2);

                        test_chaseat_matches_openat2_one(tfd, p, /* flags= */ 0, seed);

                        /* The kernel follows a final symlink before a trailing slash even with O_NOFOLLOW, we
                         * don't */
                        if (!ENDSWITH_SET(p, "/", "/."))
                                test_chaseat_matches_openat2_one(tfd, p, CHASE_NOFOLLOW, seed);
                }
        }
}

TEST(chase_step_above_start) {
        /* A ".." above the starting directory stays in the path as it is. Stepping through such a path with
         * CHASE_STEP has to make progress nonetheless and end at the same path a full chase returns. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, a_fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "a", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "b", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "c", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "c/target", 0755));
        ASSERT_OK(write_string_file_at(tfd, "c/target/data", "x", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("../c/target", tfd, "b/M"));
        a_fd = ASSERT_OK(xopenat(tfd, "a", O_PATH|O_DIRECTORY));

        int root_fd;
        FOREACH_ARGUMENT(root_fd, tfd, XAT_FDROOT) {
                _cleanup_strv_free_ char **steps = NULL;
                _cleanup_free_ char *full = NULL;

                steps = chaseat_steps(root_fd, a_fd, "../b/M/data", /* flags= */ 0);
                ASSERT_STRV_EQ_SET(steps, "../b/../c/target/data", "../c/target/data", "../c/target/data");

                ASSERT_OK(chaseat(root_fd, a_fd, "../b/M/data", /* flags= */ 0, &full, /* ret_fd= */ NULL));
                ASSERT_STREQ(full, "../c/target/data");
        }

        /* At the root a ".." disappears, which is progress */
        _cleanup_free_ char *q = NULL;
        ASSERT_OK_ZERO(chaseat(tfd, tfd, "../c/target", CHASE_STEP, &q, /* ret_fd= */ NULL));
        ASSERT_STREQ(q, "./c/target");
}

TEST(chase_and_open_socket) {
        /* CHASE_MUST_BE_SOCKET works on the full chase, which opens the last component itself, as it does on
         * the shortcut */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *sock = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mknodat(tfd, "sock", S_IFSOCK|0600, 0));
        ASSERT_OK(write_string_file_at(tfd, "file", "x", WRITE_STRING_FILE_CREATE));
        ASSERT_NOT_NULL(sock = path_join(t, "sock"));

        fd = ASSERT_OK(chase_and_open("sock", t, CHASE_PREFIX_ROOT|CHASE_MUST_BE_SOCKET, O_PATH|O_CLOEXEC, /* ret_path= */ NULL));
        fd = safe_close(fd);
        fd = ASSERT_OK(chase_and_open(sock, /* root= */ NULL, CHASE_MUST_BE_SOCKET, O_PATH|O_CLOEXEC, /* ret_path= */ NULL));
        fd = safe_close(fd);
        ASSERT_ERROR(chase_and_open("file", t, CHASE_PREFIX_ROOT|CHASE_MUST_BE_SOCKET, O_PATH|O_CLOEXEC, /* ret_path= */ NULL), ENOTSOCK);
}

TEST(chase_and_open_dangling) {
        /* Like xopenat_full() on the shortcuts, the full chase doesn't create the last component through a
         * dangling symlink. Like open(), O_CREAT|O_EXCL doesn't follow a symlink at the end at all. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *flink = NULL;
        _cleanup_close_ int tfd = -EBADF, file_fd = -EBADF, fd = -EBADF;
        struct stat st;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK(write_string_file_at(tfd, "file", "x", WRITE_STRING_FILE_CREATE));
        file_fd = ASSERT_OK(xopenat(tfd, "file", O_PATH));
        ASSERT_OK_ERRNO(symlinkat("file", tfd, "flink"));
        ASSERT_OK_ERRNO(symlinkat("missing", tfd, "dangling"));
        ASSERT_OK_ERRNO(symlinkat("missing2/", tfd, "dangling-slash"));
        ASSERT_NOT_NULL(flink = path_join(t, "flink"));

        FOREACH_STRING(p, "dangling", "dangling-slash") {
                _cleanup_free_ char *abs = NULL;

                log_debug("/* %s(%s) */", __func__, p);

                ASSERT_NOT_NULL(abs = path_join(t, p));

                ASSERT_ERROR(chase_and_open(p, t, CHASE_PREFIX_ROOT, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), ELOOP);
                ASSERT_ERROR(chase_and_open(abs, /* root= */ NULL, /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), ELOOP);
                ASSERT_ERROR(chase_and_openat(tfd, tfd, p, /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), ELOOP);
                ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, abs, /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), ELOOP);
                ASSERT_ERROR(chase_and_openat(tfd, tfd, p, /* chase_flags= */ 0, O_CREAT|O_DIRECTORY|O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ELOOP);
                ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, abs, /* chase_flags= */ 0, O_CREAT|O_DIRECTORY|O_RDONLY|O_CLOEXEC, /* ret_path= */ NULL), ELOOP);

                ASSERT_ERROR(chase_and_open(p, t, CHASE_PREFIX_ROOT, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EEXIST);
                ASSERT_ERROR(chase_and_open(abs, /* root= */ NULL, /* chase_flags= */ 0, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EEXIST);
                ASSERT_ERROR(chase_and_openat(tfd, tfd, p, /* chase_flags= */ 0, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EEXIST);
                ASSERT_ERROR(chase_and_openat(XAT_FDROOT, AT_FDCWD, abs, /* chase_flags= */ 0, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EEXIST);
        }

        FOREACH_STRING(p, "missing", "missing2")
                ASSERT_ERROR_ERRNO(fstatat(tfd, p, &st, AT_SYMLINK_NOFOLLOW), ENOENT);

        /* A symlink to an existing file is followed with O_CREAT, but not with O_CREAT|O_EXCL */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "flink", /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL));
        ASSERT_OK_POSITIVE(fd_inode_same(fd, file_fd));
        fd = safe_close(fd);
        fd = ASSERT_OK(chase_and_open(flink, /* root= */ NULL, /* chase_flags= */ 0, O_CREAT|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL));
        ASSERT_OK_POSITIVE(fd_inode_same(fd, file_fd));
        fd = safe_close(fd);
        ASSERT_ERROR(chase_and_openat(tfd, tfd, "flink", /* chase_flags= */ 0, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EEXIST);
        ASSERT_ERROR(chase_and_open(flink, /* root= */ NULL, /* chase_flags= */ 0, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL), EEXIST);

        /* Creating a new file works of course */
        fd = ASSERT_OK(chase_and_openat(tfd, tfd, "new", /* chase_flags= */ 0, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, /* ret_path= */ NULL));
        fd = safe_close(fd);
        ASSERT_OK(verify_regular_at(tfd, "new", /* follow= */ false));

        /* chaseat() refuses the dangling ones itself with CHASE_REFUSE_DANGLING, and still leaves a missing
         * last component the path names to the caller */
        FOREACH_STRING(p, "dangling", "dangling-slash")
                ASSERT_ERROR(chaseat(tfd, tfd, p, CHASE_PARENT|CHASE_REFUSE_DANGLING, /* ret_path= */ NULL, /* ret_fd= */ NULL), ELOOP);
        test_chaseat_one(tfd, tfd, "missing", CHASE_PARENT|CHASE_REFUSE_DANGLING, "missing", tfd);
        test_chaseat_one(tfd, tfd, "flink", CHASE_PARENT|CHASE_REFUSE_DANGLING, "file", tfd);
}

static int make_dir_chain(int tfd, const char *dir, const char *name, unsigned n, char **ret_path) {
        _cleanup_free_ char *p = NULL;
        _cleanup_close_ int fd = -EBADF;

        /* Creates dir/name/…/name with n levels of name, returns its path and an fd to the bottom */
        fd = ASSERT_OK(open_mkdir_at(tfd, dir, O_PATH|O_EXCL|O_CLOEXEC, 0755));
        ASSERT_NOT_NULL(p = strdup(dir));
        for (unsigned i = 0; i < n; i++) {
                _cleanup_close_ int sub_fd = ASSERT_OK(open_mkdir_at(fd, name, O_PATH|O_EXCL|O_CLOEXEC, 0755));

                close_and_replace(fd, sub_fd);
                ASSERT_NOT_NULL(path_extend(&p, name));
        }

        *ret_path = TAKE_PTR(p);
        return TAKE_FD(fd);
}

TEST(chase_symlink_long_targets) {
        /* The targets of the symlinks we are following share one buffer. Follow nested targets close to
         * PATH_MAX, so that it has to grow and move while the frames below the top still refer to it. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, bottom_fd = -EBADF;
        _cleanup_free_ char *expected = NULL;
        const unsigned n = 20;
        int r;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        bottom_fd = make_dir_chain(tfd, "dir", "sub", n - 1, &expected);

        /* lI points to lI+1/sub, padded with "./" to just below PATH_MAX, the last one to dir. So every symlink
         * but the last one is followed while "sub" is still left in the target it is in. */
        for (unsigned i = 1; i <= n; i++) {
                char name[STRLEN("l") + DECIMAL_STR_MAX(unsigned)], last[STRLEN("l/sub") + DECIMAL_STR_MAX(unsigned)];
                _cleanup_free_ char *target = NULL;

                xsprintf(name, "l%u", i);
                if (i < n)
                        xsprintf(last, "l%u/sub", i + 1);
                else
                        xsprintf(last, "dir");

                ASSERT_NOT_NULL(target = strrep("./", (PATH_MAX - 1 - strlen(last)) / 2));
                ASSERT_NOT_NULL(strextend(&target, last));

                r = RET_NERRNO(symlinkat(target, tfd, name));
                if (r == -ENAMETOOLONG) /* XFS refuses targets of 1024 bytes or more */
                        return (void) log_tests_skipped_errno(r, "Symlink targets close to PATH_MAX not supported");
                ASSERT_OK(r);
        }

        test_chaseat_one(tfd, tfd, "l1", /* flags= */ 0, expected, bottom_fd);
        test_chaseat_one(tfd, tfd, "l1/", /* flags= */ 0, expected, bottom_fd);
        test_chaseat_one(XAT_FDROOT, tfd, "l1", /* flags= */ 0, expected, bottom_fd);
}

TEST(chase_symlink_nested_limit) {
        /* Symlinks followed while their frame still has components left nest. The loop can nest as many as it
         * follows, i.e. 40, on top of the frame of the path, which "m1/x" fills up. Only in the loop: the kernel
         * may count links twice when it restarts a lookup. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, bottom_fd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *expected = NULL, *p = NULL;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        bottom_fd = make_dir_chain(tfd, "dir", "x", 40, &expected);

        /* mI points to mI+1/x and m40 to dir, nI likewise up to n41 */
        FOREACH_STRING(prefix, "m", "n") {
                unsigned links = streq(prefix, "m") ? 40 : 41;

                for (unsigned i = 1; i <= links; i++) {
                        char name[STRLEN("m") + DECIMAL_STR_MAX(unsigned)], target[STRLEN("m/x") + DECIMAL_STR_MAX(unsigned)];

                        xsprintf(name, "%s%u", prefix, i);
                        if (i < links)
                                xsprintf(target, "%s%u/x", prefix, i + 1);
                        else
                                xsprintf(target, "dir");
                        ASSERT_OK_ERRNO(symlinkat(target, tfd, name));
                }
        }

        ASSERT_OK_POSITIVE(chaseat(tfd, tfd, "m1/x", /* flags= */ 0, &p, &fd));
        ASSERT_STREQ(p, expected);
        ASSERT_OK_POSITIVE(fds_inode_and_mount_same(fd, bottom_fd));

        p = mfree(p);
        ASSERT_ERROR(chaseat(tfd, tfd, "n1/x", /* flags= */ 0, &p, /* ret_fd= */ NULL), ELOOP);
        ASSERT_NULL(p);
}

TEST(chaseat_name_max) {
        /* Components are copied into a buffer of NAME_MAX + 1 bytes. The longest name resolves, in the path and
         * in a symlink target, and a longer one is refused before it is copied. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *name = NULL, *longer = NULL, *p = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_NOT_NULL(name = strrep("n", NAME_MAX));
        ASSERT_NOT_NULL(longer = strrep("n", NAME_MAX + 1));

        ASSERT_OK(write_string_file_at(tfd, name, "n", WRITE_STRING_FILE_CREATE));
        fd = ASSERT_OK(xopenat(tfd, name, O_PATH));
        ASSERT_OK_ERRNO(symlinkat(name, tfd, "link"));
        ASSERT_OK_ERRNO(symlinkat(longer, tfd, "too-long"));

        test_chaseat_one(tfd, tfd, name, /* flags= */ 0, name, fd);
        test_chaseat_one(tfd, tfd, "link", /* flags= */ 0, name, fd);

        ASSERT_ERROR(chaseat(tfd, tfd, longer, /* flags= */ 0, &p, /* ret_fd= */ NULL), EINVAL);
        ASSERT_ERROR(chaseat(tfd, tfd, "too-long", /* flags= */ 0, &p, /* ret_fd= */ NULL), EINVAL);
}

TEST(chase_safe_relative_symlinks) {
        /* An unprivileged user's relative symlinks in a root-owned directory, as planted in /tmp. CHASE_SAFE
         * must refuse to follow them wherever they lead, just like an absolute one. */
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *etc = NULL;
        _cleanup_close_ int tfd = -EBADF, dfd = -EBADF, hfd = -EBADF;
        const char *p;

        if (geteuid() != 0 || userns_has_single_user())
                return (void) log_tests_skipped("not root or in a user namespace with a single user");

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "etc", 0755));
        ASSERT_OK(write_string_file_at(tfd, "etc/secret", "secret", WRITE_STRING_FILE_CREATE));

        /* Not sticky, or fs.protected_symlinks refuses the trailing ones even without CHASE_SAFE */
        ASSERT_OK_ERRNO(mkdirat(tfd, "tmp", 0755));
        dfd = ASSERT_OK(xopenat(tfd, "tmp", O_DIRECTORY));

        ASSERT_NOT_NULL(etc = path_join(t, "etc"));
        ASSERT_OK_ERRNO(symlinkat("../etc", dfd, "up"));
        ASSERT_OK_ERRNO(symlinkat(".", dfd, "dot"));
        ASSERT_OK_ERRNO(symlinkat("own", dfd, "to-own"));
        ASSERT_OK_ERRNO(symlinkat(etc, dfd, "abs"));
        ASSERT_OK(write_string_file_at(dfd, "own", "own", WRITE_STRING_FILE_CREATE));
        FOREACH_STRING(s, "up", "dot", "to-own", "abs", "own")
                ASSERT_OK_ERRNO(fchownat(dfd, s, UID_NOBODY, GID_NOBODY, AT_SYMLINK_NOFOLLOW));
        ASSERT_OK_ERRNO(symlinkat("../etc", dfd, "root-up"));

        /* Out of the directory through ".." */
        p = strjoina(t, "/tmp/up/secret");
        ASSERT_OK(chase(p, /* root= */ NULL, /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_ERROR(chase(p, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        ASSERT_ERROR(chaseat(tfd, tfd, "tmp/up/secret", CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL),
                     ENOLINK);

        /* Back to the directory itself, without another step to check */
        p = strjoina(t, "/tmp/dot");
        ASSERT_ERROR(chase(p, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);

        /* Even to a file of the same user, like the absolute variant */
        p = strjoina(t, "/tmp/to-own");
        ASSERT_OK(chase(p, /* root= */ NULL, /* flags= */ 0, /* ret_path= */ NULL, /* ret_fd= */ NULL));
        ASSERT_ERROR(chase(p, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);
        p = strjoina(t, "/tmp/abs/secret");
        ASSERT_ERROR(chase(p, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENOLINK);

        /* The symlink itself, not followed */
        p = strjoina(t, "/tmp/up");
        ASSERT_OK(chase(p, /* root= */ NULL, CHASE_SAFE|CHASE_NOFOLLOW, /* ret_path= */ NULL, /* ret_fd= */ NULL));

        /* root's own relative symlink */
        p = strjoina(t, "/tmp/root-up/secret");
        ASSERT_OK(chase(p, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL));

        /* The user's relative symlink in the user's own directory */
        ASSERT_OK_ERRNO(mkdirat(tfd, "home", 0755));
        hfd = ASSERT_OK(xopenat(tfd, "home", O_DIRECTORY));
        ASSERT_OK(write_string_file_at(hfd, "file", "file", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("file", hfd, "link"));
        FOREACH_STRING(s, "file", "link")
                ASSERT_OK_ERRNO(fchownat(hfd, s, UID_NOBODY, GID_NOBODY, AT_SYMLINK_NOFOLLOW));
        ASSERT_OK_ERRNO(fchown(hfd, UID_NOBODY, GID_NOBODY));
        p = strjoina(t, "/home/link");
        ASSERT_OK(chase(p, /* root= */ NULL, CHASE_SAFE, /* ret_path= */ NULL, /* ret_fd= */ NULL));
}

static int intro(void) {
        arg_test_dir = saved_argv[1];
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
