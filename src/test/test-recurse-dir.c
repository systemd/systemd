/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <ftw.h>
#include <linux/magic.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "capability-util.h"
#include "errno-list.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "log.h"
#include "mount-util.h"
#include "path-util.h"
#include "process-util.h"
#include "recurse-dir.h"
#include "rlimit-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "string-util.h"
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

typedef struct EventRecorder {
        RecurseDirFlags flags;
        unsigned statx_mask;
        char **events;

        /* If set, return 'trigger_ret' for the event 'trigger_event' on 'trigger_path' */
        const char *trigger_event;
        const char *trigger_path;
        int trigger_ret;
} EventRecorder;

static int record_event(
                RecurseDirEvent event,
                const char *path,
                int dir_fd,
                int inode_fd,
                const struct dirent *de,
                const struct statx *sx,
                void *userdata) {

        EventRecorder *rec = ASSERT_PTR(userdata);
        _cleanup_free_ char *e = NULL;
        bool is_error = false;

        switch (event) {

        case RECURSE_DIR_ENTER:
                e = strdup("enter");
                break;

        case RECURSE_DIR_LEAVE:
                e = strdup("leave");
                break;

        case RECURSE_DIR_ENTRY:
                e = strdup("entry");
                break;

        case RECURSE_DIR_SKIP_MOUNT:
                e = strdup("skip-mount");
                break;

        case RECURSE_DIR_SKIP_DEPTH:
                e = strdup("skip-depth");
                break;

        case RECURSE_DIR_SKIP_OPEN_DIR_ERROR_BASE...RECURSE_DIR_SKIP_OPEN_DIR_ERROR_MAX:
                e = strjoin("skip-open-dir:", ERRNO_NAME(event - RECURSE_DIR_SKIP_OPEN_DIR_ERROR_BASE));
                is_error = true;
                break;

        case RECURSE_DIR_SKIP_OPEN_INODE_ERROR_BASE...RECURSE_DIR_SKIP_OPEN_INODE_ERROR_MAX:
                e = strjoin("skip-open-inode:", ERRNO_NAME(event - RECURSE_DIR_SKIP_OPEN_INODE_ERROR_BASE));
                is_error = true;
                break;

        case RECURSE_DIR_SKIP_STAT_INODE_ERROR_BASE...RECURSE_DIR_SKIP_STAT_INODE_ERROR_MAX:
                e = strjoin("skip-stat-inode:", ERRNO_NAME(event - RECURSE_DIR_SKIP_STAT_INODE_ERROR_BASE));
                is_error = true;
                break;

        default:
                assert_not_reached();
        }
        ASSERT_NOT_NULL(e);

        if (!de) {
                /* Only the top-level directory comes without directory entry and parent fd */
                ASSERT_TRUE(FLAGS_SET(rec->flags, RECURSE_DIR_TOPLEVEL));
                ASSERT_TRUE(IN_SET(event, RECURSE_DIR_ENTER, RECURSE_DIR_LEAVE));
                ASSERT_EQ(dir_fd, -EBADF);
                ASSERT_OK(fd_verify_directory(inode_fd));
                ASSERT_EQ(!!sx, rec->statx_mask != 0);
        } else {
                struct stat st, inode_st;

                /* The path is the one of the parent directory with the name of the entry appended */
                ASSERT_NOT_NULL(path);
                ASSERT_STREQ(last_path_component(path), de->d_name);

                /* The entry is found in the directory 'dir_fd' refers to */
                ASSERT_OK_ERRNO(fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW));

                if (is_error) {
                        ASSERT_EQ(inode_fd, -EBADF);
                        ASSERT_NULL(sx);
                } else {
                        if (de->d_type != DT_UNKNOWN)
                                ASSERT_EQ(de->d_type, IFTODT(st.st_mode));

                        ASSERT_EQ(!!sx, rec->statx_mask != 0);
                        if (sx && FLAGS_SET(sx->stx_mask, STATX_INO))
                                ASSERT_EQ(sx->stx_ino, (uint64_t) st.st_ino);

                        if (event == RECURSE_DIR_ENTRY) {
                                ASSERT_NE(de->d_type, DT_DIR);

                                if (FLAGS_SET(rec->flags, RECURSE_DIR_INODE_FD)) {
                                        /* Non-directories are passed as O_PATH fd */
                                        ASSERT_OK_POSITIVE(fd_is_opath(inode_fd));
                                        ASSERT_OK_ERRNO(fstat(inode_fd, &inode_st));
                                        ASSERT_TRUE(stat_inode_same(&st, &inode_st));
                                } else
                                        ASSERT_EQ(inode_fd, -EBADF);
                        } else {
                                /* Directories are always passed as O_DIRECTORY fd */
                                ASSERT_EQ(de->d_type, DT_DIR);
                                ASSERT_OK(fd_verify_directory(inode_fd));
                                ASSERT_OK_ZERO(fd_is_opath(inode_fd));
                                ASSERT_OK_ERRNO(fstat(inode_fd, &inode_st));
                                ASSERT_TRUE(stat_inode_same(&st, &inode_st));
                        }
                }
        }

        ASSERT_OK(strv_extendf(&rec->events, "%s %s", e, strnull(path)));

        if (rec->trigger_event && streq(e, rec->trigger_event) && streq_ptr(path, rec->trigger_path))
                return rec->trigger_ret;

        return RECURSE_DIR_CONTINUE;
}

static void check_events(
                int fd,
                const char *path,
                unsigned n_depth_max,
                EventRecorder *rec,
                int ret,
                char **expected) {

        _cleanup_close_ int dfd = -EBADF;

        ASSERT_NOT_NULL(rec);

        /* Enumerating a directory consumes the file offset of its fd, hence use a new fd every time */
        ASSERT_OK(dfd = fd_reopen(fd, O_DIRECTORY|O_CLOEXEC));
        ASSERT_EQ(recurse_dir(dfd, path, rec->statx_mask, n_depth_max, rec->flags, record_event, rec), ret);
        ASSERT_STRV_EQ(rec->events, expected);
        rec->events = strv_free(rec->events);
}

static void make_test_tree(int tfd) {
        /* Sorted: .hidden, a/, a/b/, a/b/c, a/d, a/e (symlink), f, g/ (empty) */
        ASSERT_OK_ERRNO(mkdirat(tfd, "a", 0755));
        ASSERT_OK_ERRNO(mkdirat(tfd, "a/b", 0755));
        ASSERT_OK(write_string_file_at(tfd, "a/b/c", "c", WRITE_STRING_FILE_CREATE));
        ASSERT_OK(write_string_file_at(tfd, "a/d", "d", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlinkat("b/c", tfd, "a/e"));
        ASSERT_OK(write_string_file_at(tfd, "f", "f", WRITE_STRING_FILE_CREATE));
        ASSERT_OK(write_string_file_at(tfd, ".hidden", "h", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(mkdirat(tfd, "g", 0755));
}

static void make_chain(int tfd, unsigned n, const char *leaf) {
        _cleanup_close_ int fd = -EBADF;

        /* Creates n nested directories "d/d/d/…", optionally with a regular file at the bottom */
        ASSERT_OK(fd = fd_reopen(tfd, O_DIRECTORY|O_CLOEXEC));
        for (unsigned k = 0; k < n; k++) {
                int nfd;

                ASSERT_OK(nfd = open_mkdir_at(fd, "d", O_CLOEXEC, 0755));
                close_and_replace(fd, nfd);
        }

        if (leaf)
                ASSERT_OK(write_string_file_at(fd, leaf, leaf, WRITE_STRING_FILE_CREATE));
}

#define FULL_WALK(x)                            \
        STRV_MAKE("enter " x,                   \
                  "entry " x "/.hidden",        \
                  "enter " x "/a",              \
                  "enter " x "/a/b",            \
                  "entry " x "/a/b/c",          \
                  "leave " x "/a/b",            \
                  "entry " x "/a/d",            \
                  "entry " x "/a/e",            \
                  "leave " x "/a",              \
                  "entry " x "/f",              \
                  "enter " x "/g",              \
                  "leave " x "/g",              \
                  "leave " x)

static void test_recurse_dir_paths(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_test_tree(tfd);

        EventRecorder rec = {
                .flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL,
        };

        check_events(tfd, "x", UINT_MAX, &rec, /* ret= */ 0, FULL_WALK("x"));

        /* The path of the top-level directory is passed as is, and the names of the entries are appended
         * with a slash, unless the path is empty or already ends in one */
        check_events(tfd, "/", UINT_MAX, &rec, /* ret= */ 0,
                     STRV_MAKE("enter /",
                               "entry /.hidden",
                               "enter /a",
                               "enter /a/b",
                               "entry /a/b/c",
                               "leave /a/b",
                               "entry /a/d",
                               "entry /a/e",
                               "leave /a",
                               "entry /f",
                               "enter /g",
                               "leave /g",
                               "leave /"));

        check_events(tfd, "x/", UINT_MAX, &rec, /* ret= */ 0,
                     STRV_MAKE("enter x/",
                               "entry x/.hidden",
                               "enter x/a",
                               "enter x/a/b",
                               "entry x/a/b/c",
                               "leave x/a/b",
                               "entry x/a/d",
                               "entry x/a/e",
                               "leave x/a",
                               "entry x/f",
                               "enter x/g",
                               "leave x/g",
                               "leave x/"));

        check_events(tfd, "", UINT_MAX, &rec, /* ret= */ 0,
                     STRV_MAKE("enter ",
                               "entry .hidden",
                               "enter a",
                               "enter a/b",
                               "entry a/b/c",
                               "leave a/b",
                               "entry a/d",
                               "entry a/e",
                               "leave a",
                               "entry f",
                               "enter g",
                               "leave g",
                               "leave "));

        /* Without a path the entries get paths relative to the top-level directory, which itself gets NULL */
        check_events(tfd, /* path= */ NULL, UINT_MAX, &rec, /* ret= */ 0,
                     STRV_MAKE("enter (null)",
                               "entry .hidden",
                               "enter a",
                               "enter a/b",
                               "entry a/b/c",
                               "leave a/b",
                               "entry a/d",
                               "entry a/e",
                               "leave a",
                               "entry f",
                               "enter g",
                               "leave g",
                               "leave (null)"));

        /* Flags and statx data don't change the events, record_event() checks what comes with them */
        rec.flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL|RECURSE_DIR_INODE_FD;
        rec.statx_mask = STATX_TYPE|STATX_INO|STATX_MODE;
        check_events(tfd, "x", UINT_MAX, &rec, /* ret= */ 0, FULL_WALK("x"));

        rec.flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL|RECURSE_DIR_ENSURE_TYPE;
        rec.statx_mask = STATX_INO;
        check_events(tfd, "x", UINT_MAX, &rec, /* ret= */ 0, FULL_WALK("x"));

        rec.flags = RECURSE_DIR_SORT|RECURSE_DIR_IGNORE_DOT;
        rec.statx_mask = 0;
        check_events(tfd, "x", UINT_MAX, &rec, /* ret= */ 0,
                     STRV_MAKE("enter x/a",
                               "enter x/a/b",
                               "entry x/a/b/c",
                               "leave x/a/b",
                               "entry x/a/d",
                               "entry x/a/e",
                               "leave x/a",
                               "entry x/f",
                               "enter x/g",
                               "leave x/g"));

        /* recurse_dir_at() passes the path it opened along, and NULL means the directory itself */
        rec.flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL;
        ASSERT_OK(recurse_dir_at(tfd, "a", /* statx_mask= */ 0, UINT_MAX, rec.flags, record_event, &rec));
        ASSERT_STRV_EQ(rec.events,
                       STRV_MAKE("enter a",
                                 "enter a/b",
                                 "entry a/b/c",
                                 "leave a/b",
                                 "entry a/d",
                                 "entry a/e",
                                 "leave a"));
        rec.events = strv_free(rec.events);

        ASSERT_OK(recurse_dir_at(tfd, /* path= */ NULL, /* statx_mask= */ 0, UINT_MAX, rec.flags,
                                 record_event, &rec));
        ASSERT_STRV_EQ(rec.events,
                       STRV_MAKE("enter (null)",
                                 "entry .hidden",
                                 "enter a",
                                 "enter a/b",
                                 "entry a/b/c",
                                 "leave a/b",
                                 "entry a/d",
                                 "entry a/e",
                                 "leave a",
                                 "entry f",
                                 "enter g",
                                 "leave g",
                                 "leave (null)"));
        rec.events = strv_free(rec.events);

        /* Without sorting the order is up to the file system, but the set of events is the same */
        _cleanup_strv_free_ char **expected = NULL;
        _cleanup_close_ int dfd = -EBADF;
        ASSERT_OK(dfd = fd_reopen(tfd, O_DIRECTORY|O_CLOEXEC));
        rec.flags = RECURSE_DIR_TOPLEVEL;
        ASSERT_OK(recurse_dir(dfd, "x", /* statx_mask= */ 0, UINT_MAX, rec.flags, record_event, &rec));
        ASSERT_NOT_NULL(expected = strv_copy(FULL_WALK("x")));
        ASSERT_STRV_EQ(strv_sort(rec.events), strv_sort(expected));
        rec.events = strv_free(rec.events);
}

static void test_recurse_dir_depth(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL, *u = NULL;
        _cleanup_close_ int tfd = -EBADF, ufd = -EBADF;
        _cleanup_strv_free_ char **expected = NULL;
        _cleanup_free_ char *p = NULL;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_test_tree(tfd);

        EventRecorder rec = {
                .flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL,
        };

        /* Zero is refused before anything else happens */
        check_events(tfd, "x", /* n_depth_max= */ 0, &rec, -EOVERFLOW, /* expected= */ NULL);

        /* With a maximum depth of n, directories n levels down are reported via RECURSE_DIR_SKIP_DEPTH */
        check_events(tfd, "x", 1, &rec, /* ret= */ 0,
                     STRV_MAKE("enter x",
                               "entry x/.hidden",
                               "skip-depth x/a",
                               "entry x/f",
                               "skip-depth x/g",
                               "leave x"));

        check_events(tfd, "x", 2, &rec, /* ret= */ 0,
                     STRV_MAKE("enter x",
                               "entry x/.hidden",
                               "enter x/a",
                               "skip-depth x/a/b",
                               "entry x/a/d",
                               "entry x/a/e",
                               "leave x/a",
                               "entry x/f",
                               "enter x/g",
                               "leave x/g",
                               "leave x"));

        check_events(tfd, "x", 3, &rec, /* ret= */ 0, FULL_WALK("x"));

        /* UINT_MAX selects the default maximum depth of 100 */
        ASSERT_OK(ufd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &u));
        make_chain(ufd, 101, /* leaf= */ NULL);

        ASSERT_NOT_NULL(p = strdup("x"));
        for (unsigned k = 0; k < 100; k++)
                ASSERT_NOT_NULL(path_extend(&p, "d"));
        for (unsigned k = 1; k < 100; k++)
                ASSERT_OK(strv_extendf(&expected, "enter %.*s", (int) (1 + 2 * k), p));
        ASSERT_OK(strv_extendf(&expected, "skip-depth %s", p));
        for (unsigned k = 99; k > 0; k--)
                ASSERT_OK(strv_extendf(&expected, "leave %.*s", (int) (1 + 2 * k), p));

        rec.flags = 0;
        check_events(ufd, "x", UINT_MAX, &rec, /* ret= */ 0, expected);
}

static void check_trigger(
                int tfd,
                unsigned n_depth_max,
                const char *event,
                const char *path,
                int trigger_ret,
                int ret,
                char **expected) {

        EventRecorder rec = {
                .flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL,
                .trigger_event = event,
                .trigger_path = path,
                .trigger_ret = trigger_ret,
        };

        check_events(tfd, "x", n_depth_max, &rec, ret, expected);
}

static void test_recurse_dir_return_values(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_test_tree(tfd);

        /* RECURSE_DIR_SKIP_ENTRY on RECURSE_DIR_ENTER: don't descend, and no RECURSE_DIR_LEAVE */
        check_trigger(tfd, UINT_MAX, "enter", "x/a", RECURSE_DIR_SKIP_ENTRY, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x/g",
                                "leave x"));

        /* RECURSE_DIR_LEAVE_DIRECTORY skips the remaining entries of the directory the entry is in, but
         * RECURSE_DIR_LEAVE is still generated for that directory */
        check_trigger(tfd, UINT_MAX, "entry", "x/a/d", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "enter x/a/b",
                                "entry x/a/b/c",
                                "leave x/a/b",
                                "entry x/a/d",
                                "leave x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x/g",
                                "leave x"));

        check_trigger(tfd, UINT_MAX, "enter", "x/a", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "leave x"));

        check_trigger(tfd, UINT_MAX, "leave", "x/a/b", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "enter x/a/b",
                                "entry x/a/b/c",
                                "leave x/a/b",
                                "leave x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x/g",
                                "leave x"));

        check_trigger(tfd, 2, "skip-depth", "x/a/b", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "skip-depth x/a/b",
                                "leave x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x/g",
                                "leave x"));

        /* Any other value ends the iteration immediately and is returned */
        check_trigger(tfd, UINT_MAX, "entry", "x/a/b/c", 42, 42,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "enter x/a/b",
                                "entry x/a/b/c"));

        check_trigger(tfd, UINT_MAX, "leave", "x/a", -EIO, -EIO,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "enter x/a/b",
                                "entry x/a/b/c",
                                "leave x/a/b",
                                "entry x/a/d",
                                "entry x/a/e",
                                "leave x/a"));

        check_trigger(tfd, 2, "skip-depth", "x/a/b", 5, 5,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "skip-depth x/a/b"));

        check_trigger(tfd, UINT_MAX, "enter", "x/g", -EBADMSG, -EBADMSG,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "enter x/a/b",
                                "entry x/a/b/c",
                                "leave x/a/b",
                                "entry x/a/d",
                                "entry x/a/e",
                                "leave x/a",
                                "entry x/f",
                                "enter x/g"));

        /* The top-level directory: skipping or leaving it on RECURSE_DIR_ENTER ends the iteration
         * successfully, other values are returned */
        check_trigger(tfd, UINT_MAX, "enter", "x", RECURSE_DIR_SKIP_ENTRY, /* ret= */ 0, STRV_MAKE("enter x"));
        check_trigger(tfd, UINT_MAX, "enter", "x", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0, STRV_MAKE("enter x"));
        check_trigger(tfd, UINT_MAX, "enter", "x", 7, 7, STRV_MAKE("enter x"));
        check_trigger(tfd, UINT_MAX, "leave", "x", 7, 7, FULL_WALK("x"));
        check_trigger(tfd, UINT_MAX, "leave", "x", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0, FULL_WALK("x"));
        check_trigger(tfd, UINT_MAX, "leave", "x", RECURSE_DIR_SKIP_ENTRY, /* ret= */ 0, FULL_WALK("x"));
}

static int unlink_all(
                RecurseDirEvent event,
                const char *path,
                int dir_fd,
                int inode_fd,
                const struct dirent *de,
                const struct statx *sx,
                void *userdata) {

        if (!de)
                return RECURSE_DIR_CONTINUE;

        return IN_SET(event, RECURSE_DIR_ENTRY, RECURSE_DIR_LEAVE) ? RECURSE_DIR_UNLINK : RECURSE_DIR_CONTINUE;
}

static void test_recurse_dir_unlink(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_test_tree(tfd);

        /* Unlinking a non-directory */
        check_trigger(tfd, UINT_MAX, "entry", "x/a/d", RECURSE_DIR_UNLINK, /* ret= */ 0, FULL_WALK("x"));
        ASSERT_ERROR_ERRNO(faccessat(tfd, "a/d", F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
        ASSERT_OK(write_string_file_at(tfd, "a/d", "d", WRITE_STRING_FILE_CREATE));

        /* Unlinking a non-empty directory instead of entering it fails, unless gracefully */
        check_trigger(tfd, UINT_MAX, "enter", "x/a", RECURSE_DIR_UNLINK, -ENOTEMPTY,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a"));
        ASSERT_OK_ERRNO(faccessat(tfd, "a", F_OK, AT_SYMLINK_NOFOLLOW));

        check_trigger(tfd, UINT_MAX, "enter", "x/a", RECURSE_DIR_UNLINK_GRACEFUL, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x/g",
                                "leave x"));
        ASSERT_OK_ERRNO(faccessat(tfd, "a", F_OK, AT_SYMLINK_NOFOLLOW));

        /* An empty directory can be unlinked instead of entering it */
        check_trigger(tfd, UINT_MAX, "enter", "x/g", RECURSE_DIR_UNLINK, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "enter x/a/b",
                                "entry x/a/b/c",
                                "leave x/a/b",
                                "entry x/a/d",
                                "entry x/a/e",
                                "leave x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x"));
        ASSERT_ERROR_ERRNO(faccessat(tfd, "g", F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);

        /* Unlinking everything on the way back up empties the tree */
        _cleanup_close_ int dfd = -EBADF;
        ASSERT_OK(dfd = fd_reopen(tfd, O_DIRECTORY|O_CLOEXEC));
        ASSERT_OK(recurse_dir(dfd, "x", /* statx_mask= */ 0, UINT_MAX, RECURSE_DIR_TOPLEVEL,
                              unlink_all, /* userdata= */ NULL));
        ASSERT_OK_POSITIVE(dir_is_empty_at(tfd, /* path= */ NULL, /* ignore_hidden_or_backup= */ false));
}

typedef struct DeepWalk {
        unsigned depth;
        unsigned max_depth;
        unsigned n_entries;
        unsigned n_skipped;
} DeepWalk;

static bool is_chain_path(const char *path, unsigned depth, const char *leaf) {
        const char *e;

        /* Checks that the path is "x/d/d/…" with 'depth' directories, followed by "/leaf" if specified */

        if (!path || path[0] != 'x')
                return false;

        e = path + 1;
        for (unsigned k = 0; k < depth; k++) {
                if (!startswith(e, "/d"))
                        return false;
                e += 2;
        }

        return leaf ? e[0] == '/' && streq(e + 1, leaf) : isempty(e);
}

static int deep_walk(
                RecurseDirEvent event,
                const char *path,
                int dir_fd,
                int inode_fd,
                const struct dirent *de,
                const struct statx *sx,
                void *userdata) {

        DeepWalk *w = ASSERT_PTR(userdata);

        switch (event) {

        case RECURSE_DIR_ENTER:
                w->depth++;
                w->max_depth = MAX(w->max_depth, w->depth);
                ASSERT_TRUE(is_chain_path(path, w->depth, /* leaf= */ NULL));
                break;

        case RECURSE_DIR_LEAVE:
                ASSERT_TRUE(is_chain_path(path, w->depth, /* leaf= */ NULL));
                w->depth--;
                break;

        case RECURSE_DIR_ENTRY:
                ASSERT_TRUE(is_chain_path(path, w->depth, "f"));
                w->n_entries++;
                break;

        case RECURSE_DIR_SKIP_DEPTH:
                ASSERT_TRUE(is_chain_path(path, w->depth + 1, /* leaf= */ NULL));
                w->n_skipped++;
                break;

        default:
                assert_not_reached();
        }

        return RECURSE_DIR_CONTINUE;
}

static void test_recurse_dir_deep(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, dfd = -EBADF;
        /* Deeper than PATH_MAX, but not deeper than the 2 * PATH_MAX AppArmor resolves paths up to */
        const unsigned n = 3000;
        struct rlimit rl;

        log_info("/* %s */", __func__);

        /* Every directory we are in is kept open */
        (void) rlimit_nofile_bump(-1);
        ASSERT_OK_ERRNO(getrlimit(RLIMIT_NOFILE, &rl));
        if (rl.rlim_cur < n + 100)
                return (void) log_tests_skipped("RLIMIT_NOFILE too low for a deep tree");

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_chain(tfd, n, "f");

        DeepWalk w = {};
        ASSERT_OK(dfd = fd_reopen(tfd, O_DIRECTORY|O_CLOEXEC));
        ASSERT_OK(recurse_dir(dfd, "x", /* statx_mask= */ 0, n + 1, /* flags= */ 0, deep_walk, &w));
        ASSERT_EQ(w.depth, 0U);
        ASSERT_EQ(w.max_depth, n);
        ASSERT_EQ(w.n_entries, 1U);
        ASSERT_EQ(w.n_skipped, 0U);

        /* With one level less the bottom directory is reported as too deep instead */
        w = (DeepWalk) {};
        dfd = safe_close(dfd);
        ASSERT_OK(dfd = fd_reopen(tfd, O_DIRECTORY|O_CLOEXEC));
        ASSERT_OK(recurse_dir(dfd, "x", /* statx_mask= */ 0, n, /* flags= */ 0, deep_walk, &w));
        ASSERT_EQ(w.depth, 0U);
        ASSERT_EQ(w.max_depth, n - 1);
        ASSERT_EQ(w.n_entries, 0U);
        ASSERT_EQ(w.n_skipped, 1U);

        /* Remove the tree on the way back up */
        dfd = safe_close(dfd);
        ASSERT_OK(dfd = fd_reopen(tfd, O_DIRECTORY|O_CLOEXEC));
        ASSERT_OK(recurse_dir(dfd, "x", /* statx_mask= */ 0, n + 1, /* flags= */ 0, unlink_all,
                              /* userdata= */ NULL));
        ASSERT_OK_POSITIVE(dir_is_empty_at(tfd, /* path= */ NULL, /* ignore_hidden_or_backup= */ false));
}

static void test_recurse_dir_open_error(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;

        log_info("/* %s */", __func__);

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_test_tree(tfd);

        ASSERT_OK_ERRNO(fchmodat(tfd, "a/b", 0000, /* flags= */ 0));

        fd = xopenat(tfd, "a/b", O_DIRECTORY);
        if (fd >= 0)
                return (void) log_tests_skipped("Can open directories without access, skipping open error test");
        ASSERT_ERROR(fd, EACCES);

        /* Directories we cannot open are reported via a special event, without inode fd and statx data */
        EventRecorder rec = {
                .flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL,
                .statx_mask = STATX_INO,
        };

        check_events(tfd, "x", UINT_MAX, &rec, /* ret= */ 0,
                     STRV_MAKE("enter x",
                               "entry x/.hidden",
                               "enter x/a",
                               "skip-open-dir:EACCES x/a/b",
                               "entry x/a/d",
                               "entry x/a/e",
                               "leave x/a",
                               "entry x/f",
                               "enter x/g",
                               "leave x/g",
                               "leave x"));

        check_trigger(tfd, UINT_MAX, "skip-open-dir:EACCES", "x/a/b", RECURSE_DIR_LEAVE_DIRECTORY, /* ret= */ 0,
                      STRV_MAKE("enter x",
                                "entry x/.hidden",
                                "enter x/a",
                                "skip-open-dir:EACCES x/a/b",
                                "leave x/a",
                                "entry x/f",
                                "enter x/g",
                                "leave x/g",
                                "leave x"));
}

static void test_recurse_dir_same_mount(void) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF;
        int r;

        log_info("/* %s */", __func__);

        if (have_effective_cap(CAP_SYS_ADMIN) <= 0)
                return (void) log_tests_skipped("Not privileged, skipping submount test");

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, O_DIRECTORY, &t));
        make_test_tree(tfd);

        ASSERT_OK(r = pidref_safe_fork(
                                  "(test-same-mount)",
                                  FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT|FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE,
                                  /* ret= */ NULL));
        if (r == 0) {
                _cleanup_close_ int mfd = -EBADF;
                _cleanup_free_ char *g = NULL;
                unsigned mask;

                ASSERT_NOT_NULL(g = path_join(t, "g"));
                ASSERT_OK(mount_nofollow_verbose(LOG_ERR, "tmpfs", g, "tmpfs", /* flags= */ 0,
                                                 /* options= */ NULL));

                /* 'tfd' refers to the original mount namespace, which doesn't see the submount */
                ASSERT_OK(mfd = xopenat(AT_FDCWD, t, O_DIRECTORY));
                ASSERT_OK(write_string_file_at(mfd, "g/m", "m", WRITE_STRING_FILE_CREATE));

                /* Submounts are entered normally, unless RECURSE_DIR_SAME_MOUNT is set */
                EventRecorder rec = {
                        .flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL,
                };

                check_events(mfd, "x", UINT_MAX, &rec, /* ret= */ 0,
                             STRV_MAKE("enter x",
                                       "entry x/.hidden",
                                       "enter x/a",
                                       "enter x/a/b",
                                       "entry x/a/b/c",
                                       "leave x/a/b",
                                       "entry x/a/d",
                                       "entry x/a/e",
                                       "leave x/a",
                                       "entry x/f",
                                       "enter x/g",
                                       "entry x/g/m",
                                       "leave x/g",
                                       "leave x"));

                FOREACH_ARGUMENT(mask, 0U, (unsigned) STATX_INO) {
                        rec.flags = RECURSE_DIR_SORT|RECURSE_DIR_TOPLEVEL|RECURSE_DIR_SAME_MOUNT;
                        rec.statx_mask = mask;

                        check_events(mfd, "x", UINT_MAX, &rec, /* ret= */ 0,
                                     STRV_MAKE("enter x",
                                               "entry x/.hidden",
                                               "enter x/a",
                                               "enter x/a/b",
                                               "entry x/a/b/c",
                                               "leave x/a/b",
                                               "entry x/a/d",
                                               "entry x/a/e",
                                               "leave x/a",
                                               "entry x/f",
                                               "skip-mount x/g",
                                               "leave x"));

                        /* Submounts are recognized before the maximum depth applies */
                        check_events(mfd, "x", 1, &rec, /* ret= */ 0,
                                     STRV_MAKE("enter x",
                                               "entry x/.hidden",
                                               "skip-depth x/a",
                                               "entry x/f",
                                               "skip-mount x/g",
                                               "leave x"));
                }

                _exit(EXIT_SUCCESS);
        }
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
        test_recurse_dir_paths();
        test_recurse_dir_depth();
        test_recurse_dir_return_values();
        test_recurse_dir_unlink();
        test_recurse_dir_open_error();
        test_recurse_dir_same_mount();
        test_recurse_dir_deep();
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
