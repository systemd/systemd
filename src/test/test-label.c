/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "chase.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "label-util.h"
#include "path-util.h"
#include "string-util.h"
#include "tests.h"

static struct stat buf;
static int check_path(int dir_fd, const char *path) {
        assert(path);
        assert(dir_fd >= 0 || dir_fd == AT_FDCWD);

        if (isempty(path))
                return -EINVAL;

        /* assume length of pathname is not greater than 40 */
        if (strlen(path) > 40)
                return -ENAMETOOLONG;

        /* assume a case where a specific label isn't allowed */
        if (path_equal(path, "/restricted_directory"))
                return -EACCES;
        return 0;
}

static int pre_labelling_func(int dir_fd, const char *path, mode_t mode, LabelContext *label_context) {
        int r;

        assert(mode != MODE_INVALID);
        r = check_path(dir_fd, path);
        if (r < 0)
                return log_error_errno(r, "Error in pathname =>: %m");

        return 0;
}

static int post_labelling_func(int dir_fd, const char *path, const char *label_path, bool created, LabelContext *label_context) {
       int r;

        /* assume label policies that restrict certain labels */
        r = check_path(dir_fd, path);
        if (r < 0)
                return log_error_errno(r, "Error in pathname =>: %m");

        /* Set file data to buf */
        r = RET_NERRNO(fstatat(dir_fd, path, &buf, 0));
        if (r < 0)
                return log_error_errno(r, "Error in getting file status =>: %m");

        return 0; /* on success */
}

static int get_dir_fd(const char *dir_path, mode_t mode) {
        /* create a new directory and return its descriptor */
        int dir_fd = -EBADF;

        assert(dir_path);
        dir_fd = open_mkdir_at(AT_FDCWD, dir_path, /* flags= */ 0, mode);
        if (dir_fd < 0)
                return log_error_errno(dir_fd, "Error occurred while opening directory =>: %m");

        return dir_fd;
}

static int labelling_op(int dir_fd, const char *text, const char *path, mode_t mode) {
        /* Write some content into the file */
        ssize_t count;
        _cleanup_close_ int write_fd = -EBADF;
        int r;

        assert(text);
        assert(mode != MODE_INVALID);
        r = check_path(dir_fd, path);
        if (r < 0)
                return log_error_errno(r, "Error in pathname =>: %m");

        /* Open the file within the directory for writing */
        write_fd = xopenat_full(dir_fd, path, O_WRONLY|O_TRUNC|O_CREAT, /* xopen_flags= */ 0, 0644);
        if (write_fd < 0)
                return log_error_errno(write_fd, "Error in opening directory for writing =>: %m");

        /* Write data to the file */
        count = RET_NERRNO(write(write_fd, text, strlen(text)));
        if (count < 0)
                return log_error_errno(count, "Error occurred while opening file for writing =>: %m");
        return 0;
}

TEST(label_ops_set) {
        static const LabelOps test_label_ops = {
                .pre = NULL,
                .post = NULL,
        }, other_label_ops = {
                .pre = pre_labelling_func,
                .post = NULL,
        };

        label_ops_reset(/* ops= */ NULL);
        ASSERT_OK_ZERO(label_ops_set(&test_label_ops));
        /* Installing the same ops again is a NOP, but installing different ones is refused */
        ASSERT_OK_ZERO(label_ops_set(&test_label_ops));
        ASSERT_ERROR(label_ops_set(&other_label_ops), EBUSY);

        /* Resetting ops that aren't installed has no effect */
        label_ops_reset(&other_label_ops);
        ASSERT_ERROR(label_ops_set(&other_label_ops), EBUSY);

        label_ops_reset(&test_label_ops);
        ASSERT_OK_ZERO(label_ops_set(&other_label_ops));
        label_ops_reset(/* ops= */ NULL);
}

TEST(label_ops_pre) {
        _cleanup_close_ int fd;
        static const LabelOps test_label_ops = {
                .pre = pre_labelling_func,
                .post = NULL,
        };

        label_ops_reset(/* ops= */ NULL);
        label_ops_set(&test_label_ops);
        fd = get_dir_fd("file1.txt", 0755);
        ASSERT_OK_ZERO(label_ops_pre(fd, "file1.txt", 0644, /* label_context= */ NULL));
        ASSERT_ERROR(label_ops_pre(fd, "/restricted_directory", 0644, /* label_context= */ NULL), EACCES);
        ASSERT_ERROR(label_ops_pre(fd, "", 0700, /* label_context= */ NULL), EINVAL);
        ASSERT_OK_ZERO(label_ops_pre(fd, "/tmp", 0700, /* label_context= */ NULL));
        ASSERT_ERROR(label_ops_pre(fd, "wekrgoierhgoierhqgherhgwklegnlweehgorwfkryrit", 0644, /* label_context= */ NULL), ENAMETOOLONG);

        /* The test policy rejects long names, including intermediate directories created by chaseat(). */
        ASSERT_ERROR(chaseat(fd, fd, "directory-name-longer-than-the-forty-character-limit/leaf",
                             CHASE_MKDIR_0755_LABEL|CHASE_PARENT, /* ret_path= */ NULL, /* ret_fd= */ NULL), ENAMETOOLONG);
}

TEST(label_ops_post) {
        _cleanup_close_ int fd = -EBADF;
        const char *text1, *text2;
        static const LabelOps test_label_ops = {
                .pre = NULL,
                .post = post_labelling_func,
        };

        label_ops_reset(/* ops= */ NULL);
        label_ops_set(&test_label_ops);

        /* Open directory */
        fd = RET_NERRNO(get_dir_fd("label_test_dir", 0755));
        text1 = "Add initial texts to file for testing label operations to file1\n";

        ASSERT_OK_ZERO(labelling_op(fd, text1, "file1.txt", 0644));
        ASSERT_OK_ZERO(label_ops_post(fd, "file1.txt", /* created= */ true, /* label_context= */ NULL));
        ASSERT_EQ(strlen(text1), (size_t) buf.st_size);
        text2 = "Add text2 data to file2\n";

        ASSERT_OK_ZERO(labelling_op(fd, text2, "file2.txt", 0644));
        ASSERT_OK_ZERO(label_ops_post(fd, "file2.txt", /* created= */ true, /* label_context= */ NULL));
        ASSERT_EQ(strlen(text2), (size_t) buf.st_size);
        ASSERT_ERROR(label_ops_post(fd, "file3.txt", /* created= */ true, /* label_context= */ NULL), ENOENT);
        ASSERT_ERROR(label_ops_post(fd, "/abcd", /* created= */ true, /* label_context= */ NULL), ENOENT);
        ASSERT_ERROR(label_ops_post(fd, "/restricted_directory", /* created= */ true, /* label_context= */ NULL), EACCES);
        ASSERT_ERROR(label_ops_post(fd, "", /* created= */ true, /* label_context= */ NULL), EINVAL);
}

static int n_fixed = 0;

static int fix_labelling_func(int atfd, const char *inode_path, const char *label_path, LabelFixFlags flags, LabelContext *label_context) {
        ASSERT_EQ(atfd, AT_FDCWD);
        ASSERT_STREQ(inode_path, "/tmp");
        ASSERT_STREQ(label_path, "/tmp");
        ASSERT_EQ(flags, (LabelFixFlags) LABEL_IGNORE_ENOENT);
        ASSERT_NULL(label_context);

        n_fixed++;
        return 0;
}

TEST(label_ops_fix) {
        static const LabelOps test_label_ops = {
                .fix = fix_labelling_func,
        }, empty_label_ops = {};

        /* Without label operations, or if they don't implement this, this is a NOP */
        label_ops_reset(/* ops= */ NULL);
        ASSERT_OK_ZERO(label_fix("/tmp", LABEL_IGNORE_ENOENT));
        ASSERT_OK_ZERO(label_ops_set(&empty_label_ops));
        ASSERT_OK_ZERO(label_fix("/tmp", LABEL_IGNORE_ENOENT));
        label_ops_reset(&empty_label_ops);
        ASSERT_EQ(n_fixed, 0);

        ASSERT_OK_ZERO(label_ops_set(&test_label_ops));
        ASSERT_OK_ZERO(label_fix("/tmp", LABEL_IGNORE_ENOENT));
        ASSERT_EQ(n_fixed, 1);

        ASSERT_ERROR(label_ops_fix(-EBADF, "/tmp", "/tmp", /* flags= */ 0, /* label_context= */ NULL), EBADF);
        ASSERT_ERROR(label_ops_fix(AT_FDCWD, /* inode_path= */ NULL, "/tmp", /* flags= */ 0, /* label_context= */ NULL), EINVAL);
        ASSERT_EQ(n_fixed, 1);

        label_ops_reset(&test_label_ops);
}

DEFINE_TEST_MAIN(LOG_INFO)
