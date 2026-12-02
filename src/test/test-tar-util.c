/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "libarchive-util.h"
#include "memfd-util.h"
#include "path-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "tar-util.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "xattr-util.h"

#define TEST_MTIME 1000000000

typedef struct TestEntry {
        const char *path;
        mode_t type;            /* 0 for a hardlink */
        mode_t mode;
        const char *data;       /* Contents of a regular file, target of a symlink or hardlink */
} TestEntry;

static int make_archive(const TestEntry *entries, size_t n_entries) {
        _cleanup_(archive_write_freep) struct archive *a = NULL;
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(fd = memfd_new("test-tar-util"));
        ASSERT_NOT_NULL(a = sym_archive_write_new());
        ASSERT_EQ(sym_archive_write_set_format_pax(a), ARCHIVE_OK);
        ASSERT_EQ(sym_archive_write_open_fd(a, fd), ARCHIVE_OK);

        FOREACH_ARRAY(e, entries, n_entries) {
                _cleanup_(archive_entry_freep) struct archive_entry *entry = NULL;

                ASSERT_NOT_NULL(entry = sym_archive_entry_new());
                sym_archive_entry_set_pathname(entry, e->path);
                sym_archive_entry_set_uid(entry, getuid());
                sym_archive_entry_set_gid(entry, getgid());
                sym_archive_entry_set_mtime(entry, TEST_MTIME, 0);

                if (e->type == 0) {
                        sym_archive_entry_set_filetype(entry, S_IFREG);
                        sym_archive_entry_set_hardlink(entry, e->data);
                } else {
                        sym_archive_entry_set_filetype(entry, e->type);
                        sym_archive_entry_set_perm(entry, e->mode);

                        if (S_ISREG(e->type))
                                sym_archive_entry_set_size(entry, strlen_ptr(e->data));
                        else if (S_ISLNK(e->type))
                                sym_archive_entry_set_symlink(entry, e->data);
                        else if (S_ISCHR(e->type)) {
                                sym_archive_entry_set_rdevmajor(entry, 1);
                                sym_archive_entry_set_rdevminor(entry, 3);
                        }
                }

                ASSERT_EQ(sym_archive_write_header(a, entry), ARCHIVE_OK);

                if (e->type != 0 && S_ISREG(e->type) && !isempty(e->data))
                        ASSERT_EQ(sym_archive_write_data(a, e->data, strlen(e->data)), (la_ssize_t) strlen(e->data));
        }

        ASSERT_EQ(sym_archive_write_close(a), ARCHIVE_OK);
        ASSERT_OK_ERRNO(lseek(fd, 0, SEEK_SET));

        return TAKE_FD(fd);
}

static int extract(const TestEntry *entries, size_t n_entries, int tree_fd, TarFlags flags) {
        _cleanup_close_ int fd = -EBADF;

        fd = make_archive(entries, n_entries);
        return tar_x(fd, tree_fd, flags);
}

static void assert_inode(int dir_fd, const char *path, mode_t type, mode_t mode, const char *data) {
        struct stat st;

        ASSERT_OK_ERRNO(fstatat(dir_fd, path, &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_mode & S_IFMT, type);

        if (S_ISLNK(type)) {
                _cleanup_free_ char *target = NULL;

                ASSERT_OK(readlinkat_malloc(dir_fd, path, &target));
                ASSERT_STREQ(target, data);
                return;
        }

        ASSERT_EQ(st.st_mode & 07777, mode);

        if (S_ISREG(type)) {
                _cleanup_free_ char *contents = NULL;

                ASSERT_OK(read_full_file_at(dir_fd, path, &contents, /* ret_size= */ NULL));
                ASSERT_STREQ(contents, data);
                ASSERT_EQ(st.st_mtim.tv_sec, (time_t) TEST_MTIME);
        }
}

static void assert_same_inode(int dir_fd, const char *a, const char *b) {
        ASSERT_OK_POSITIVE(inode_same_at(dir_fd, a, dir_fd, b, AT_SYMLINK_NOFOLLOW));
}

static void assert_mtime(int dir_fd, const char *path) {
        struct stat st;

        ASSERT_OK_ERRNO(fstatat(dir_fd, path, &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_mtim.tv_sec, (time_t) TEST_MTIME);
}

static void assert_missing(int dir_fd, const char *path) {
        ASSERT_ERROR_ERRNO(faccessat(dir_fd, path, F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
}

TEST(tar_x_nested) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        struct stat st;

        static const TestEntry entries[] = {
                { "./",        S_IFDIR, 0750 },
                { "./a/",      S_IFDIR, 0751 },
                { "./a/b/",    S_IFDIR, 0750 },
                { "./a/b/c",   S_IFREG, 0644, "c"       },
                { "./a/d",     S_IFREG, 0600, "d"       },
                { "./a/l",     S_IFLNK, 0777, "b/c"     },
                { "./e",       S_IFREG, 0640, "e"       },
                { "./a/b/h",   0,       0,    "./a/b/c" },
                { "./f",       0,       0,    "a/d"     },
        };

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(entries, ELEMENTSOF(entries), tfd, /* flags= */ 0));

        /* The root inode of the archive describes the directory we unpack into */
        ASSERT_OK_ERRNO(fstat(tfd, &st));
        ASSERT_EQ(st.st_mode & 07777, (mode_t) 0750);
        ASSERT_EQ(st.st_mtim.tv_sec, (time_t) TEST_MTIME);

        assert_inode(tfd, "a", S_IFDIR, 0751, /* data= */ NULL);
        assert_inode(tfd, "a/b", S_IFDIR, 0750, /* data= */ NULL);
        assert_inode(tfd, "a/b/c", S_IFREG, 0644, "c");
        assert_inode(tfd, "a/d", S_IFREG, 0600, "d");
        assert_inode(tfd, "a/l", S_IFLNK, 0777, "b/c");
        assert_inode(tfd, "e", S_IFREG, 0640, "e");
        assert_same_inode(tfd, "a/b/c", "a/b/h");
        assert_same_inode(tfd, "a/d", "f");

        /* "a" was left before the hardlink was created in "a/b", hence its mtime stays */
        assert_mtime(tfd, "a");
}

TEST(tar_x_out_of_order) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        static const TestEntry entries[] = {
                { "x/y/z", S_IFREG, 0644, "z" },
                { "x/",    S_IFDIR, 0755      },
                { "x/y/",  S_IFDIR, 0711      },
                { "p/q/r", S_IFREG, 0644, "r" },
                { "s",     S_IFREG, 0644, "s" },
                { "p/q/t", S_IFREG, 0644, "t" },
        };

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(entries, ELEMENTSOF(entries), tfd, /* flags= */ 0));

        /* Directories that are only implied by the paths of other entries are created with mode 0700, and
         * directories listed later on get their own metadata applied */
        assert_inode(tfd, "x", S_IFDIR, 0755, /* data= */ NULL);
        assert_inode(tfd, "x/y", S_IFDIR, 0711, /* data= */ NULL);
        assert_mtime(tfd, "x");
        assert_mtime(tfd, "x/y");
        assert_inode(tfd, "x/y/z", S_IFREG, 0644, "z");
        assert_inode(tfd, "p", S_IFDIR, 0700, /* data= */ NULL);
        assert_inode(tfd, "p/q", S_IFDIR, 0700, /* data= */ NULL);
        assert_inode(tfd, "p/q/r", S_IFREG, 0644, "r");
        assert_inode(tfd, "p/q/t", S_IFREG, 0644, "t");
        assert_inode(tfd, "s", S_IFREG, 0644, "s");
}

TEST(tar_x_read_only_dirs) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        /* The access mode of a directory is applied when all entries below it are unpacked. Paths that
         * are spelled differently but refer to the same directory keep it open, too. */
        static const TestEntry entries[] = {
                { "./m/",       S_IFDIR, 0555      },
                { "./m/n",      S_IFREG, 0644, "n" },
                { "m//o/",      S_IFDIR, 0555      },
                { "./m/./o/p",  S_IFREG, 0444, "p" },
                { "m/o//q",     S_IFREG, 0644, "q" },
                { "./m/r",      S_IFREG, 0644, "r" },
        };

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(entries, ELEMENTSOF(entries), tfd, /* flags= */ 0));

        assert_inode(tfd, "m", S_IFDIR, 0555, /* data= */ NULL);
        assert_inode(tfd, "m/n", S_IFREG, 0644, "n");
        assert_inode(tfd, "m/o", S_IFDIR, 0555, /* data= */ NULL);
        assert_inode(tfd, "m/o/p", S_IFREG, 0444, "p");
        assert_inode(tfd, "m/o/q", S_IFREG, 0644, "q");
        assert_inode(tfd, "m/r", S_IFREG, 0644, "r");

        /* Their mtime is applied last, too, i.e. nothing was created in them afterwards */
        assert_mtime(tfd, "m");
        assert_mtime(tfd, "m/o");
}

TEST(tar_x_absolute_paths) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        struct stat st;

        static const TestEntry entries[] = {
                { "/abs/",    S_IFDIR, 0755      },
                { "/abs/f",   S_IFREG, 0644, "f" },
                { "/abs/g/",  S_IFDIR, 0711      },
                { "/abs/g/h", S_IFREG, 0600, "h" },
        };

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(entries, ELEMENTSOF(entries), tfd, /* flags= */ 0));

        /* Absolute paths are unpacked below the directory, too */
        assert_inode(tfd, "abs", S_IFDIR, 0755, /* data= */ NULL);
        assert_inode(tfd, "abs/f", S_IFREG, 0644, "f");
        assert_inode(tfd, "abs/g", S_IFDIR, 0711, /* data= */ NULL);
        assert_inode(tfd, "abs/g/h", S_IFREG, 0600, "h");

        /* The open inodes have relative paths, which never match an absolute path. Hence every entry
         * leaves "abs" and "abs/g" and enters them again, after their mtime was applied. */
        ASSERT_OK_ERRNO(fstatat(tfd, "abs", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_NE(st.st_mtim.tv_sec, (time_t) TEST_MTIME);
        ASSERT_OK_ERRNO(fstatat(tfd, "abs/g", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_NE(st.st_mtim.tv_sec, (time_t) TEST_MTIME);
}

TEST(tar_x_skip_device_nodes) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        static const TestEntry entries[] = {
                { "dev/",      S_IFDIR, 0755              },
                { "dev/null",  S_IFCHR, 0666              },
                { "dev/null2", 0,       0,    "dev/null"  },
                { "dev/zero",  S_IFCHR, 0666              },
                { "dev/zero",  S_IFREG, 0644, "zero"      },
                { "dev/zero2", 0,       0,    "dev/zero"  },
                { "dev/full",  S_IFCHR, 0666              },
                { "full2",     0,       0,    "/dev/full" },
        };

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(entries, ELEMENTSOF(entries), tfd, TAR_SKIP_DEVICE_NODES));

        /* Device nodes are skipped together with the hardlinks to them, unless something else was created
         * at their path in the meantime */
        assert_inode(tfd, "dev", S_IFDIR, 0755, /* data= */ NULL);
        assert_missing(tfd, "dev/null");
        assert_missing(tfd, "dev/null2");
        assert_inode(tfd, "dev/zero", S_IFREG, 0644, "zero");
        assert_same_inode(tfd, "dev/zero", "dev/zero2");
        assert_missing(tfd, "dev/full");
        assert_missing(tfd, "full2");
}

TEST(tar_x_whiteouts) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        _cleanup_free_ char *v = NULL;
        int r;

        static const TestEntry entries[] = {
                { "w/",                  S_IFDIR, 0755 },
                { "w/.wh.gone",          S_IFREG, 0644 },
                { "w/sub/",              S_IFDIR, 0755 },
                { "w/sub/.wh..wh..opq",  S_IFREG, 0644 },
        };

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        r = extract(entries, ELEMENTSOF(entries), tfd, TAR_OCI_WHITEOUTS);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return (void) log_tests_skipped_errno(r, "File system does not support user xattrs");
        ASSERT_OK(r);

        ASSERT_OK(getxattr_at_malloc(tfd, "w/gone", "user.overlay.whiteout", /* at_flags= */ 0, &v, /* ret_size= */ NULL));
        ASSERT_STREQ(v, "y");
        v = mfree(v);
        ASSERT_OK(getxattr_at_malloc(tfd, "w", "user.overlay.opaque", /* at_flags= */ 0, &v, /* ret_size= */ NULL));
        ASSERT_STREQ(v, "x");
        v = mfree(v);
        ASSERT_OK(getxattr_at_malloc(tfd, "w/sub", "user.overlay.opaque", /* at_flags= */ 0, &v, /* ret_size= */ NULL));
        ASSERT_STREQ(v, "y");
        assert_missing(tfd, "w/.wh.gone");
        assert_missing(tfd, "w/sub/.wh..wh..opq");
}

TEST(tar_x_depth_max) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        _cleanup_free_ char *p = NULL;

        /* 126 directories and a file, i.e. 127 inodes below the root inode, are the maximum */
        ASSERT_NOT_NULL(p = strrep("d/", 126));
        ASSERT_NOT_NULL(strextend(&p, "f"));

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(&(const TestEntry) { p, S_IFREG, 0644, "f" }, 1, tfd, /* flags= */ 0));
        assert_inode(tfd, p, S_IFREG, 0644, "f");

        ASSERT_NOT_NULL(strprepend(&p, "e/"));
        ASSERT_ERROR(extract(&(const TestEntry) { p, S_IFREG, 0644, "f" }, 1, tfd, /* flags= */ 0), E2BIG);
}

static void test_tar_x_deep_one(bool dirs_first) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_strv_free_ char **dirs = NULL, **files = NULL;
        _cleanup_close_ int tfd = -EBADF;
        _cleanup_free_ TestEntry *entries = NULL;
        _cleanup_free_ char *p = NULL;
        const size_t n = 126;

        /* The deepest tree we unpack: a chain of read-only directories with a file in each. The directory
         * entries are listed top-down, and the files bottom-up, either after or before the directories. */

        for (size_t k = 0; k < n; k++) {
                ASSERT_NOT_NULL(path_extend(&p, "d"));
                ASSERT_OK(strv_extend(&dirs, p));
                ASSERT_OK(strv_extendf(&files, "%s/f", p));
        }

        ASSERT_NOT_NULL(entries = new(TestEntry, 2 * n));
        for (size_t k = 0; k < n; k++) {
                entries[(dirs_first ? 0 : n) + k] = (TestEntry) { dirs[k], S_IFDIR, 0555 };
                entries[(dirs_first ? n : 0) + k] = (TestEntry) { files[n - 1 - k], S_IFREG, 0444, "f" };
        }

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(extract(entries, 2 * n, tfd, /* flags= */ 0));

        for (size_t k = 0; k < n; k++) {
                assert_inode(tfd, dirs[k], S_IFDIR, 0555, /* data= */ NULL);
                assert_inode(tfd, files[k], S_IFREG, 0444, "f");

                /* Each directory is left only after the file in it was unpacked */
                assert_mtime(tfd, dirs[k]);
        }
}

TEST(tar_x_deep) {
        test_tar_x_deep_one(/* dirs_first= */ true);
        test_tar_x_deep_one(/* dirs_first= */ false);
}

TEST(tar_c_tar_x) {
        _cleanup_(rm_rf_physical_and_freep) char *s = NULL, *t = NULL;
        _cleanup_close_ int sfd = -EBADF, tfd = -EBADF, fd = -EBADF;

        ASSERT_OK(sfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &s));
        ASSERT_OK_ERRNO(mkdirat(sfd, "a", 0751));
        ASSERT_OK_ERRNO(mkdirat(sfd, "a/b", 0750));
        ASSERT_OK(write_string_file_at(sfd, "a/b/c", "c", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_AVOID_NEWLINE));
        ASSERT_OK_ERRNO(fchmodat(sfd, "a/b/c", 0604, /* flags= */ 0));
        ASSERT_OK(write_string_file_at(sfd, "a/d", "d", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_AVOID_NEWLINE));
        ASSERT_OK_ERRNO(fchmodat(sfd, "a/d", 0600, /* flags= */ 0));
        ASSERT_OK_ERRNO(symlinkat("b/c", sfd, "a/l"));
        ASSERT_OK_ERRNO(linkat(sfd, "a/b/c", sfd, "a/h", /* flags= */ 0));
        ASSERT_OK_ERRNO(linkat(sfd, "a/b/c", sfd, "h", /* flags= */ 0));
        ASSERT_OK_ERRNO(mkdirat(sfd, "e", 0700));

        ASSERT_OK(fd = memfd_new("test-tar-util"));
        ASSERT_OK(tar_c(sfd, fd, /* filename= */ NULL, /* hardlink_db_fd= */ -EBADF, /* flags= */ 0));
        ASSERT_OK_ERRNO(lseek(fd, 0, SEEK_SET));

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK(tar_x(fd, tfd, /* flags= */ 0));

        assert_inode(tfd, "a", S_IFDIR, 0751, /* data= */ NULL);
        assert_inode(tfd, "a/b", S_IFDIR, 0750, /* data= */ NULL);
        assert_inode(tfd, "a/l", S_IFLNK, 0777, "b/c");
        assert_inode(tfd, "e", S_IFDIR, 0700, /* data= */ NULL);
        assert_same_inode(tfd, "a/b/c", "a/h");
        assert_same_inode(tfd, "a/b/c", "h");

        _cleanup_free_ char *contents = NULL;
        struct stat st;
        ASSERT_OK(read_full_file_at(tfd, "a/b/c", &contents, /* ret_size= */ NULL));
        ASSERT_STREQ(contents, "c");
        ASSERT_OK_ERRNO(fstatat(tfd, "a/b/c", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_mode & 07777, (mode_t) 0604);
        contents = mfree(contents);
        ASSERT_OK(read_full_file_at(tfd, "a/d", &contents, /* ret_size= */ NULL));
        ASSERT_STREQ(contents, "d");
        ASSERT_OK_ERRNO(fstatat(tfd, "a/d", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_EQ(st.st_mode & 07777, (mode_t) 0600);
}

static int intro(void) {
        if (dlopen_libarchive(LOG_DEBUG) < 0)
                return log_tests_skipped("libarchive not available");

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
