/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <ftw.h>
#include <linux/magic.h>
#include <sys/stat.h>

#include "alloc-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "log.h"
#include "recurse-dir.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

static char **list_nftw = NULL;

static int nftw_cb(
                const char *fpath,
                const struct stat *sb,
                int typeflag,
                struct FTW *ftwbuf) {

        if (ftwbuf->level == 0) /* skip top-level */
                return FTW_CONTINUE;

        switch (typeflag) {

        case FTW_F:
                log_debug("ftw found %s", fpath);
                ASSERT_OK(strv_extend(&list_nftw, fpath));
                break;

        case FTW_SL:
                log_debug("ftw found symlink %s, ignoring.", fpath);
                break;

        case FTW_D:
                log_debug("ftw entering %s", fpath);
                ASSERT_OK(strv_extendf(&list_nftw, "%s/", fpath));
                break;

        case FTW_DNR:
                log_debug("ftw open directory failed %s", fpath);
                break;

        case FTW_NS:
                log_debug("ftw stat inode failed %s", fpath);
                break;

        case FTW_DP:
        case FTW_SLN:
        default:
                assert_not_reached();
        }

        return FTW_CONTINUE;
}

static int recurse_dir_callback(
                RecurseDirEvent event,
                const char *path,
                int dir_fd,
                int inode_fd,
                const struct dirent *de,
                const struct statx *sx,
                void *userdata) {

        char ***l = userdata;

        ASSERT_NOT_NULL(path);
        ASSERT_NOT_NULL(de);

        switch (event) {

        case RECURSE_DIR_ENTRY:
                ASSERT_FALSE(IN_SET(de->d_type, DT_UNKNOWN, DT_DIR));

                log_debug("found %s%s", path,
                          de->d_type == DT_LNK ? ", ignoring." : "");

                if (de->d_type != DT_LNK)
                        ASSERT_OK(strv_extend(l, path));
                break;

        case RECURSE_DIR_ENTER:
                ASSERT_EQ(de->d_type, DT_DIR);

                log_debug("entering %s", path);
                ASSERT_OK(strv_extendf(l, "%s/", path));
                break;

        case RECURSE_DIR_LEAVE:
                log_debug("leaving %s", path);
                break;

        case RECURSE_DIR_SKIP_MOUNT:
                log_debug("skipping mount %s", path);
                break;

        case RECURSE_DIR_SKIP_DEPTH:
                log_debug("skipping depth %s", path);
                break;

        case RECURSE_DIR_SKIP_OPEN_DIR_ERROR_BASE...RECURSE_DIR_SKIP_OPEN_DIR_ERROR_MAX:
                log_debug_errno(event - RECURSE_DIR_SKIP_OPEN_DIR_ERROR_BASE, "failed to open dir %s: %m", path);
                break;

        case RECURSE_DIR_SKIP_OPEN_INODE_ERROR_BASE...RECURSE_DIR_SKIP_OPEN_INODE_ERROR_MAX:
                log_debug_errno(event - RECURSE_DIR_SKIP_OPEN_INODE_ERROR_BASE, "failed to open inode %s: %m", path);
                break;

        case RECURSE_DIR_SKIP_STAT_INODE_ERROR_BASE...RECURSE_DIR_SKIP_STAT_INODE_ERROR_MAX:
                log_debug_errno(event - RECURSE_DIR_SKIP_STAT_INODE_ERROR_BASE, "failed to stat inode %s: %m", path);
                break;

        default:
                assert_not_reached();
        }

        return RECURSE_DIR_CONTINUE;
}

static void assert_entries(DirectoryEntries *de, char **expected) {
        ASSERT_NOT_NULL(de);

        /* Verifies that the directory entries enumerated in 'de' are exactly the ones listed in
         * 'expected' (order is irrelevant). */

        ASSERT_EQ(de->n_entries, strv_length(expected));

        FOREACH_ARRAY(i, de->entries, de->n_entries)
                ASSERT_TRUE(strv_contains(expected, (*i)->d_name));

        STRV_FOREACH(e, expected) {
                bool found = false;

                FOREACH_ARRAY(i, de->entries, de->n_entries)
                        if (streq((*i)->d_name, *e)) {
                                found = true;
                                break;
                        }

                ASSERT_TRUE(found);
        }
}

static void check_readdir_all(int tfd, RecurseDirFlags flags, char **expected) {
        _cleanup_free_ DirectoryEntries *de = NULL;

        /* readdir_all() consumes the directory fd offset, hence have it reopened for each enumeration. */
        ASSERT_OK(readdir_all(tfd, flags|RECURSE_DIR_REOPEN, &de));
        assert_entries(de, expected);
}

static void test_must_be_flags(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, reg_fd = -EBADF;

        log_info("/* %s */", __func__);

        /* Populate a temporary directory with one entry of each interesting type and verify that the
         * RECURSE_DIR_MUST_BE_* flags select exactly the right subset. */

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));

        ASSERT_OK_ERRNO(mkdirat(tfd, "dir", 0777));
        ASSERT_OK(reg_fd = xopenat_full(tfd, "reg", O_CREAT|O_EXCL|O_WRONLY, /* xopen_flags= */ 0, 0666));
        reg_fd = safe_close(reg_fd);
        ASSERT_OK_ERRNO(symlinkat("reg", tfd, "lnk"));
        ASSERT_OK_ERRNO(mknodat(tfd, "sock", S_IFSOCK|0666, 0));

        /* Without any MUST_BE flag we get all four entries. */
        check_readdir_all(tfd, /* flags= */ 0, STRV_MAKE("dir", "reg", "lnk", "sock"));

        /* A single MUST_BE flag selects exactly the entries of the matching type. */
        check_readdir_all(tfd, RECURSE_DIR_MUST_BE_DIRECTORY, STRV_MAKE("dir"));
        check_readdir_all(tfd, RECURSE_DIR_MUST_BE_REGULAR, STRV_MAKE("reg"));
        check_readdir_all(tfd, RECURSE_DIR_MUST_BE_SYMLINK, STRV_MAKE("lnk"));
        check_readdir_all(tfd, RECURSE_DIR_MUST_BE_SOCKET, STRV_MAKE("sock"));

        /* The flags may be combined, in which case we get the union of the matching entries. */
        check_readdir_all(tfd, RECURSE_DIR_MUST_BE_REGULAR|RECURSE_DIR_MUST_BE_SYMLINK, STRV_MAKE("reg", "lnk"));
        check_readdir_all(tfd, RECURSE_DIR_MUST_BE_DIRECTORY|RECURSE_DIR_MUST_BE_SOCKET, STRV_MAKE("dir", "sock"));
}

static void test_reopen(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF, path_fd = -EBADF;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        ASSERT_OK_ERRNO(mkdirat(tfd, "a", 0777));
        ASSERT_OK_ERRNO(mkdirat(tfd, "b", 0777));

        /* Entries created after a directory was opened are not necessarily seen when enumerating it via
         * that fd (POSIX leaves this unspecified), hence open a new fd now that the entries exist. */
        ASSERT_OK(fd = xopenat(tfd, ".", O_DIRECTORY));

        /* Without RECURSE_DIR_REOPEN the file offset of the fd is consumed, hence a second enumeration on
         * the same fd yields nothing … */
        _cleanup_free_ DirectoryEntries *de1 = NULL, *de2 = NULL, *de3 = NULL, *de4 = NULL, *de5 = NULL;
        ASSERT_OK(readdir_all(fd, RECURSE_DIR_SORT, &de1));
        assert_entries(de1, STRV_MAKE("a", "b"));
        ASSERT_OK(readdir_all(fd, RECURSE_DIR_SORT, &de2));
        ASSERT_EQ(de2->n_entries, 0U);

        /* … but with it every enumeration starts from the beginning */
        ASSERT_OK(readdir_all(fd, RECURSE_DIR_SORT|RECURSE_DIR_REOPEN, &de3));
        assert_entries(de3, STRV_MAKE("a", "b"));

        /* O_PATH fds can only be enumerated if reopened, directly or via an empty path */
        ASSERT_OK(path_fd = xopenat(AT_FDCWD, t, O_PATH|O_DIRECTORY));
        ASSERT_ERROR(readdir_all(path_fd, /* flags= */ 0, /* ret= */ NULL), EBADF);
        ASSERT_OK(readdir_all(path_fd, RECURSE_DIR_SORT|RECURSE_DIR_REOPEN, &de4));
        assert_entries(de4, STRV_MAKE("a", "b"));
        ASSERT_OK(readdir_all_at(path_fd, "", RECURSE_DIR_SORT|RECURSE_DIR_REOPEN, &de5));
        assert_entries(de5, STRV_MAKE("a", "b"));
        ASSERT_ERROR(readdir_all_at(path_fd, "", /* flags= */ 0, /* ret= */ NULL), ENOENT);
}

static void test_readdir_all_full_max(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));

        /* An empty directory is fine even with a limit of zero, as "." and ".." are not counted */
        ASSERT_OK(readdir_all_full(tfd, RECURSE_DIR_REOPEN, /* n_entries_max= */ 0, /* ret= */ NULL));

        /* Create enough entries to need more than one getdents64() call */
        for (unsigned i = 0; i < 1000; i++) {
                char name[DECIMAL_STR_MAX(unsigned)];

                xsprintf(name, "%u", i);
                ASSERT_OK_ERRNO(mkdirat(tfd, name, 0777));
        }
        ASSERT_OK_ERRNO(symlinkat("0", tfd, ".hidden"));

        _cleanup_free_ DirectoryEntries *de = NULL;
        ASSERT_OK(readdir_all_full(tfd, RECURSE_DIR_REOPEN, /* n_entries_max= */ 1001, &de));
        ASSERT_EQ(de->n_entries, 1001U);
        de = mfree(de);

        ASSERT_OK(readdir_all_full(tfd, RECURSE_DIR_REOPEN, SIZE_MAX, &de));
        ASSERT_EQ(de->n_entries, 1001U);
        de = mfree(de);

        ASSERT_ERROR(readdir_all_full(tfd, RECURSE_DIR_REOPEN, /* n_entries_max= */ 1000, &de), E2BIG);
        ASSERT_NULL(de);
        ASSERT_ERROR(readdir_all_full(tfd, RECURSE_DIR_REOPEN, /* n_entries_max= */ 3, &de), E2BIG);
        ASSERT_ERROR(readdir_all_full(tfd, RECURSE_DIR_REOPEN, /* n_entries_max= */ 0, &de), E2BIG);

        /* The limit applies before filtering */
        ASSERT_ERROR(readdir_all_full(tfd, RECURSE_DIR_REOPEN|RECURSE_DIR_IGNORE_DOT, /* n_entries_max= */ 1000, &de), E2BIG);
}

int main(int argc, char *argv[]) {
        _cleanup_strv_free_ char **list_recurse_dir = NULL;
        const char *p;
        usec_t t1, t2, t3, t4;
        _cleanup_close_ int fd = -EBADF;

        log_show_color(true);
        test_setup_logging(LOG_INFO);

        test_must_be_flags();
        test_reopen();
        test_readdir_all_full_max();

        if (argc > 1)
                p = argv[1];
        else
                p = "/usr/share/man"; /* something hopefully reasonably stable while we run (and limited in size) */

        fd = xopenat(AT_FDCWD, p, O_DIRECTORY);
        if (fd == -ENOENT)
                return log_tests_skipped_errno(fd, "Couldn't open directory %s", p);
        ASSERT_OK(fd);

        /* If the test directory is on an overlayfs then files and their directory may return different
         * st_dev in stat results, which confuses nftw into thinking they're on different filesystems and
         * won't return the result when the FTW_MOUNT flag is set. */
        if (fd_is_fs_type(fd, OVERLAYFS_SUPER_MAGIC))
                return log_tests_skipped("nftw mountpoint detection produces false-positives on overlayfs");

        /* Enumerate the specified dirs in full, once via nftw(), and once via recurse_dir(), and ensure the
         * results are identical. nftw() sometimes skips symlinks (see
         * https://github.com/systemd/systemd/issues/29603), so ignore them to avoid bogus errors. */

        t1 = now(CLOCK_MONOTONIC);
        ASSERT_OK(recurse_dir(fd, p, /* statx_mask= */ 0, UINT_MAX, RECURSE_DIR_SORT|RECURSE_DIR_ENSURE_TYPE|RECURSE_DIR_SAME_MOUNT, recurse_dir_callback, &list_recurse_dir));
        t2 = now(CLOCK_MONOTONIC);

        t3 = now(CLOCK_MONOTONIC);
        ASSERT_OK_ERRNO(nftw(p, nftw_cb, 64, FTW_PHYS|FTW_MOUNT));
        t4 = now(CLOCK_MONOTONIC);

        log_info("recurse_dir(): %s – nftw(): %s", FORMAT_TIMESPAN(t2 - t1, 1), FORMAT_TIMESPAN(t4 - t3, 1));

        strv_sort(list_recurse_dir);
        strv_sort(list_nftw);

        for (size_t i = 0;; i++) {
                const char *a = list_nftw ? list_nftw[i] : NULL,
                        *b = list_recurse_dir ? list_recurse_dir[i] : NULL;

                if (!streq_ptr(a, b)) {
                        log_error("entry %zu different: %s vs %s", i, strna(a), strna(b));
                        assert_not_reached();
                }

                if (!a)
                        break;
        }

        list_nftw = strv_free(list_nftw);
        return 0;
}
