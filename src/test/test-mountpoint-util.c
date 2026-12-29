/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sched.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <unistd.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "hashmap.h"
#include "log.h"
#include "mountpoint-util.h"
#include "path-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "virt.h"

static void test_mount_propagation_flag_one(const char *name, int ret, unsigned long expected) {
        unsigned long flags;

        log_info("/* %s(%s) */", __func__, strnull(name));

        ASSERT_EQ(mount_propagation_flag_from_string(name, &flags), ret);

        if (ret >= 0) {
                const char *c;

                ASSERT_EQ(flags, expected);

                c = mount_propagation_flag_to_string(flags);
                if (isempty(name))
                        ASSERT_STREQ(c, "");
                else
                        ASSERT_STREQ(c, name);
        }
}

TEST(mount_propagation_flag) {
        test_mount_propagation_flag_one("shared", /* ret= */ 0, MS_SHARED);
        test_mount_propagation_flag_one("slave", /* ret= */ 0, MS_SLAVE);
        test_mount_propagation_flag_one("private", /* ret= */ 0, MS_PRIVATE);
        test_mount_propagation_flag_one(/* name= */ NULL, /* ret= */ 0, /* expected= */ 0);
        test_mount_propagation_flag_one("", /* ret= */ 0, /* expected= */ 0);
        test_mount_propagation_flag_one("xxxx", -EINVAL, /* expected= */ 0);
        test_mount_propagation_flag_one(" ", -EINVAL, /* expected= */ 0);
}

TEST(mnt_id) {
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_hashmap_free_ Hashmap *h = NULL;
        char *p;
        void *k;
        int r;

        ASSERT_NOT_NULL(f = fopen("/proc/self/mountinfo", "re"));
        ASSERT_NOT_NULL(h = hashmap_new(&trivial_hash_ops_value_free));

        for (;;) {
                _cleanup_free_ char *line = NULL, *path = NULL;
                int mnt_id;

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r == 0)
                        break;
                ASSERT_OK_POSITIVE(r);

                ASSERT_OK_EQ_ERRNO(sscanf(line, "%i %*s %*s %*s %ms", &mnt_id, &path), 2);
#if HAS_FEATURE_MEMORY_SANITIZER
                /* We don't know the length of the string, so we need to unpoison it one char at a time */
                for (const char *c = path; ; c++) {
                        msan_unpoison(c, 1);
                        if (!*c)
                                break;
                }
#endif
                log_debug("mountinfo: %s → %i", path, mnt_id);

                ASSERT_OK(hashmap_put(h, INT_TO_PTR(mnt_id), path));
                path = NULL;
        }

        HASHMAP_FOREACH_KEY(p, k, h) {
                int mnt_id = PTR_TO_INT(k), mnt_id2;
                const char *q;

                r = path_get_mnt_id(p, &mnt_id2);
                if (r < 0) {
                        log_debug_errno(r, "Failed to get the mnt id of %s: %m", p);
                        continue;
                }

                if (mnt_id == mnt_id2) {
                        log_debug("mnt ids of %s is %i.", p, mnt_id);
                        continue;
                } else
                        log_debug("mnt ids of %s are %i (from /proc/self/mountinfo), %i (from path_get_mnt_id()).", p, mnt_id, mnt_id2);

                /* The ids don't match? This can easily happen e.g. running with "unshare --mount-proc".
                 * See #11505. */
                ASSERT_NOT_NULL(q = hashmap_get(h, INT_TO_PTR(mnt_id2)));

                r = ASSERT_OK(path_is_mount_point_full(p, /* root= */ NULL, /* flags= */ 0));
                if (r == 0) {
                        /* If the path is not a mount point anymore, then it must be a sub directory of
                         * the path corresponds to mnt_id2. */
                        log_debug("The path %s for mnt id %i is not a mount point.", p, mnt_id2);
                        ASSERT_FALSE(isempty(path_startswith(p, q)));
                } else {
                        /* If the path is still a mount point, then it must be equivalent to the path
                         * corresponds to mnt_id2 */
                        log_debug("There are multiple mounts on the same path %s.", p);
                        ASSERT_PATH_EQ(p, q);
                }
        }
}

TEST(path_is_mount_point) {
        int fd;
        char tmp_dir[] = "/tmp/test-path-is-mount-point-XXXXXX";
        _cleanup_free_ char *file1 = NULL, *file2 = NULL, *link1 = NULL, *link2 = NULL;
        _cleanup_free_ char *dir1 = NULL, *dir1file = NULL, *dirlink1 = NULL, *dirlink1file = NULL;
        _cleanup_free_ char *dir2 = NULL, *dir2file = NULL;

        ASSERT_OK_POSITIVE(path_is_mount_point_full("/", /* root= */ NULL, AT_SYMLINK_FOLLOW));
        ASSERT_OK_POSITIVE(path_is_mount_point_full("/", /* root= */ NULL, /* flags= */ 0));
        ASSERT_OK_POSITIVE(path_is_mount_point_full("//", /* root= */ NULL, AT_SYMLINK_FOLLOW));
        ASSERT_OK_POSITIVE(path_is_mount_point_full("//", /* root= */ NULL, /* flags= */ 0));

        ASSERT_OK_POSITIVE(path_is_mount_point_full("/proc", /* root= */ NULL, AT_SYMLINK_FOLLOW));
        ASSERT_OK_POSITIVE(path_is_mount_point_full("/proc", /* root= */ NULL, /* flags= */ 0));
        ASSERT_OK_POSITIVE(path_is_mount_point_full("/proc/", /* root= */ NULL, AT_SYMLINK_FOLLOW));
        ASSERT_OK_POSITIVE(path_is_mount_point_full("/proc/", /* root= */ NULL, /* flags= */ 0));

        ASSERT_OK_EQ(path_is_mount_point_full("/proc/1", /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full("/proc/1", /* root= */ NULL, /* flags= */ 0), 0);
        ASSERT_OK_EQ(path_is_mount_point_full("/proc/1/", /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full("/proc/1/", /* root= */ NULL, /* flags= */ 0), 0);

        /* we'll create a hierarchy of different kinds of dir/file/link
         * layouts:
         *
         * <tmp>/file1, <tmp>/file2
         * <tmp>/link1 -> file1, <tmp>/link2 -> file2
         * <tmp>/dir1/
         * <tmp>/dir1/file
         * <tmp>/dirlink1 -> dir1
         * <tmp>/dirlink1file -> dirlink1/file
         * <tmp>/dir2/
         * <tmp>/dir2/file
         */

        /* file mountpoints */
        ASSERT_NOT_NULL(mkdtemp(tmp_dir));
        file1 = ASSERT_NOT_NULL(path_join(tmp_dir, "file1"));
        file2 = ASSERT_NOT_NULL(path_join(tmp_dir, "file2"));
        fd = ASSERT_OK(xopenat_full(AT_FDCWD, file1, O_WRONLY|O_CREAT|O_EXCL, /* xopen_flags= */ 0, 0664));
        close(fd);
        fd = ASSERT_OK(xopenat_full(AT_FDCWD, file2, O_WRONLY|O_CREAT|O_EXCL, /* xopen_flags= */ 0, 0664));
        close(fd);
        link1 = ASSERT_NOT_NULL(path_join(tmp_dir, "link1"));
        ASSERT_OK_ZERO_ERRNO(symlink("file1", link1));
        link2 = ASSERT_NOT_NULL(path_join(tmp_dir, "link2"));
        ASSERT_OK_ZERO_ERRNO(symlink("file2", link2));

        ASSERT_OK_EQ(path_is_mount_point_full(file1, /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(file1, /* root= */ NULL, /* flags= */ 0), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(link1, /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(link1, /* root= */ NULL, /* flags= */ 0), 0);

        /* directory mountpoints */
        dir1 = ASSERT_NOT_NULL(path_join(tmp_dir, "dir1"));
        ASSERT_OK_ZERO_ERRNO(mkdir(dir1, 0755));
        dirlink1 = ASSERT_NOT_NULL(path_join(tmp_dir, "dirlink1"));
        ASSERT_OK_ZERO_ERRNO(symlink("dir1", dirlink1));
        dirlink1file = ASSERT_NOT_NULL(path_join(tmp_dir, "dirlink1file"));
        ASSERT_OK_ZERO_ERRNO(symlink("dirlink1/file", dirlink1file));
        dir2 = ASSERT_NOT_NULL(path_join(tmp_dir, "dir2"));
        ASSERT_OK_ZERO_ERRNO(mkdir(dir2, 0755));

        ASSERT_OK_EQ(path_is_mount_point_full(dir1, /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(dir1, /* root= */ NULL, /* flags= */ 0), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(dirlink1, /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(dirlink1, /* root= */ NULL, /* flags= */ 0), 0);

        /* file in subdirectory mountpoints */
        dir1file = ASSERT_NOT_NULL(path_join(dir1, "file"));
        fd = ASSERT_OK(xopenat_full(AT_FDCWD, dir1file, O_WRONLY|O_CREAT|O_EXCL, /* xopen_flags= */ 0, 0664));
        close(fd);

        ASSERT_OK_EQ(path_is_mount_point_full(dir1file, /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(dir1file, /* root= */ NULL, /* flags= */ 0), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(dirlink1file, /* root= */ NULL, AT_SYMLINK_FOLLOW), 0);
        ASSERT_OK_EQ(path_is_mount_point_full(dirlink1file, /* root= */ NULL, /* flags= */ 0), 0);

        /* these tests will only work as root */
        if (mount(file1, file2, /* filesystemtype= */ NULL, MS_BIND, /* data= */ NULL) >= 0) {
                int rf, rt, rdf, rdt, rlf, rlt, rl1f, rl1t;
                const char *file2d;

                /* files */
                /* capture results in vars, to avoid dangling mounts on failure */
                log_info("%s: %s", __func__, file2);
                rf = path_is_mount_point_full(file2, /* root= */ NULL, /* flags= */ 0);
                rt = path_is_mount_point_full(file2, /* root= */ NULL, AT_SYMLINK_FOLLOW);

                file2d = strjoina(file2, "/");
                log_info("%s: %s", __func__, file2d);
                rdf = path_is_mount_point_full(file2d, /* root= */ NULL, /* flags= */ 0);
                rdt = path_is_mount_point_full(file2d, /* root= */ NULL, AT_SYMLINK_FOLLOW);

                log_info("%s: %s", __func__, link2);
                rlf = path_is_mount_point_full(link2, /* root= */ NULL, /* flags= */ 0);
                rlt = path_is_mount_point_full(link2, /* root= */ NULL, AT_SYMLINK_FOLLOW);

                ASSERT_OK_ZERO_ERRNO(umount(file2));

                ASSERT_EQ(rf, 1);
                ASSERT_EQ(rt, 1);
                ASSERT_ERROR(rdf, ENOTDIR);
                ASSERT_ERROR(rdt, ENOTDIR);
                ASSERT_EQ(rlf, 0);
                ASSERT_EQ(rlt, 1);

                /* dirs */
                dir2file = ASSERT_NOT_NULL(path_join(dir2, "file"));
                fd = ASSERT_OK(xopenat_full(AT_FDCWD, dir2file, O_WRONLY|O_CREAT|O_EXCL, /* xopen_flags= */ 0, 0664));
                close(fd);

                ASSERT_OK_ERRNO(mount(dir2, dir1, /* filesystemtype= */ NULL, MS_BIND, /* data= */ NULL));

                log_info("%s: %s", __func__, dir1);
                rf = path_is_mount_point_full(dir1, /* root= */ NULL, /* flags= */ 0);
                rt = path_is_mount_point_full(dir1, /* root= */ NULL, AT_SYMLINK_FOLLOW);
                log_info("%s: %s", __func__, dirlink1);
                rlf = path_is_mount_point_full(dirlink1, /* root= */ NULL, /* flags= */ 0);
                rlt = path_is_mount_point_full(dirlink1, /* root= */ NULL, AT_SYMLINK_FOLLOW);
                log_info("%s: %s", __func__, dirlink1file);
                /* its parent is a mount point, but not /file itself */
                rl1f = path_is_mount_point_full(dirlink1file, /* root= */ NULL, /* flags= */ 0);
                rl1t = path_is_mount_point_full(dirlink1file, /* root= */ NULL, AT_SYMLINK_FOLLOW);

                ASSERT_OK_ZERO_ERRNO(umount(dir1));

                ASSERT_EQ(rf, 1);
                ASSERT_EQ(rt, 1);
                ASSERT_EQ(rlf, 0);
                ASSERT_EQ(rlt, 1);
                ASSERT_EQ(rl1f, 0);
                ASSERT_EQ(rl1t, 0);

        } else
                log_info("Skipping bind mount file test");

        ASSERT_OK_ZERO(rm_rf(tmp_dir, REMOVE_ROOT|REMOVE_PHYSICAL));
}

TEST(is_mount_point_at) {
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        _cleanup_free_ char *pwd = NULL, *tmpdir_basename = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        fd = ASSERT_OK(xopenat(AT_FDCWD, "/", O_RDONLY|O_DIRECTORY|O_NOCTTY));

        ASSERT_OK_POSITIVE(is_mount_point_at(fd, "/", /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(fd, "..", /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(fd, "../", /* flags= */ 0));
        r = ASSERT_OK(proc_mounted());
        ASSERT_OK_EQ(is_mount_point_at(fd, "/proc", /* flags= */ 0), r);
        ASSERT_OK_EQ(is_mount_point_at(fd, "/proc/", /* flags= */ 0), r);
        ASSERT_OK_EQ(is_mount_point_at(fd, "proc", /* flags= */ 0), r);
        ASSERT_OK_EQ(is_mount_point_at(fd, "proc/", /* flags= */ 0), r);
        ASSERT_OK_ZERO(is_mount_point_at(fd, "usr/lib", /* flags= */ 0));
        ASSERT_OK_ZERO(is_mount_point_at(fd, "usr/lib", /* flags= */ 0));

        safe_close(fd);
        fd = ASSERT_OK(xopenat(AT_FDCWD, "/tmp", O_RDONLY|O_DIRECTORY|O_NOCTTY));

        ASSERT_OK(mkdtemp_malloc("/tmp/not-mounted-XXXXXX", &tmpdir));
        ASSERT_OK(path_extract_filename(tmpdir, &tmpdir_basename));
        ASSERT_OK_ZERO(is_mount_point_at(fd, tmpdir_basename, /* flags= */ 0));
        ASSERT_OK_ZERO(is_mount_point_at(fd, strjoina(tmpdir_basename, "/"), /* flags= */ 0));

        safe_close(fd);
        fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc", O_RDONLY|O_DIRECTORY|O_NOCTTY));

        ASSERT_OK_POSITIVE(is_mount_point_at(fd, /* path= */ NULL, /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(fd, "", /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(fd, ".", /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(fd, "./", /* flags= */ 0));
        ASSERT_OK_ZERO(is_mount_point_at(fd, "version", /* flags= */ 0));

        ASSERT_OK(safe_getcwd(&pwd));
        ASSERT_OK_ERRNO(fchdir(fd));

        ASSERT_OK_POSITIVE(is_mount_point_at(AT_FDCWD, /* path= */ NULL, /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(AT_FDCWD, "", /* flags= */ 0));
        ASSERT_OK_POSITIVE(is_mount_point_at(AT_FDCWD, "./", /* flags= */ 0));

        ASSERT_OK_ERRNO(chdir(pwd));

        safe_close(fd);
        fd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/version", O_RDONLY|O_NOCTTY));

        r = is_mount_point_at(fd, /* path= */ NULL, /* flags= */ 0);
        ASSERT_TRUE(IN_SET(r, 0, -ENOTDIR)); /* on old kernels we can't determine if regular files are mount points if we have no directory fd */

        if (!mount_new_api_supported())
                return;

        /* Symlinks can be mount points with new mount API */
        _cleanup_close_ int mfd = -EBADF, rfd = -EBADF;
        _cleanup_free_ char *t = NULL;
        struct stat st;

        safe_close(fd);
        ASSERT_OK(fd = xopenat(AT_FDCWD, tmpdir, O_DIRECTORY|O_PATH));

        ASSERT_OK_ERRNO(symlinkat("/usr", fd, "symlink"));

        mfd = open_tree(fd, "symlink", AT_SYMLINK_NOFOLLOW|OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC);
        if (mfd < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;
        ASSERT_OK_ERRNO(mfd);

        ASSERT_OK(rfd = xopenat_full(fd, "regular", O_CREAT|O_EXCL, /* xopen_flags= */ 0, 0644));

        ASSERT_OK_ERRNO(move_mount(mfd, "", rfd, "", MOVE_MOUNT_F_EMPTY_PATH|MOVE_MOUNT_T_EMPTY_PATH));

        ASSERT_OK_ERRNO(fstatat(fd, "regular", &st, AT_SYMLINK_NOFOLLOW));
        ASSERT_OK(stat_verify_symlink(&st));
        ASSERT_OK(readlinkat_malloc(fd, "regular", &t));
        ASSERT_STREQ(t, "/usr");

        ASSERT_OK(is_mount_point_at(fd, "regular", /* flags= */ 0));
}

TEST(mount_option_supported) {
        int r;

        r = mount_option_supported("tmpfs", "size", "64M");
        log_info("tmpfs supports size=64M: %s (%i)", r < 0 ? "don't know" : yes_no(r), r);
        ASSERT_TRUE(r > 0 || r == -EAGAIN || ERRNO_IS_NEG_PRIVILEGE(r));

        r = mount_option_supported("ext4", "discard", /* value= */ NULL);
        log_info("ext4 supports discard: %s (%i)", r < 0 ? "don't know" : yes_no(r), r);
        ASSERT_TRUE(r > 0 || r == -EAGAIN || ERRNO_IS_NEG_PRIVILEGE(r));

        r = mount_option_supported("tmpfs", "idontexist", "64M");
        log_info("tmpfs supports idontexist: %s (%i)", r < 0 ? "don't know" : yes_no(r), r);
        ASSERT_TRUE(IN_SET(r, 0, -EAGAIN) || ERRNO_IS_NEG_PRIVILEGE(r));

        r = mount_option_supported("tmpfs", "ialsodontexist", /* value= */ NULL);
        log_info("tmpfs supports ialsodontexist: %s (%i)", r < 0 ? "don't know" : yes_no(r), r);
        ASSERT_TRUE(IN_SET(r, 0, -EAGAIN) || ERRNO_IS_NEG_PRIVILEGE(r));

        r = mount_option_supported("proc", "hidepid", "1");
        log_info("proc supports hidepid=1: %s (%i)", r < 0 ? "don't know" : yes_no(r), r);
        ASSERT_TRUE(r >= 0 || r == -EAGAIN || ERRNO_IS_NEG_PRIVILEGE(r));
}

TEST(fstype_is_blockdev_backed) {
        ASSERT_TRUE(fstype_is_blockdev_backed("ext4"));
        ASSERT_FALSE(fstype_is_blockdev_backed("9p"));
        ASSERT_FALSE(fstype_is_blockdev_backed("virtiofs"));
        ASSERT_FALSE(fstype_is_blockdev_backed("vboxsf"));
        ASSERT_FALSE(fstype_is_blockdev_backed("overlay"));
}

TEST(fstype_can_discard) {
        ASSERT_TRUE(fstype_can_discard("ext4"));
        ASSERT_FALSE(fstype_can_discard("squashfs"));
        ASSERT_FALSE(fstype_can_discard("iso9660"));
}

TEST(fstype_can_norecovery) {
        ASSERT_STREQ(fstype_norecovery_option("ext4"), "norecovery");
        ASSERT_NULL(fstype_norecovery_option("vfat"));
        ASSERT_NULL(fstype_norecovery_option("tmpfs"));
}

TEST(fstype_can_fmask_dmask) {
        ASSERT_TRUE(fstype_can_fmask_dmask("vfat"));
        ASSERT_FALSE(fstype_can_fmask_dmask("tmpfs"));
}

TEST(path_get_mnt_id_at_null) {
        _cleanup_close_ int root_fd = -EBADF, run_fd = -EBADF;
        int id1, id2;

        ASSERT_OK(path_get_mnt_id_at(AT_FDCWD, "/run/", &id1));
        ASSERT_GT(id1, 0);

        ASSERT_OK(path_get_mnt_id_at(AT_FDCWD, "/run", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        root_fd = ASSERT_OK(xopenat(AT_FDCWD, "/", O_DIRECTORY));

        ASSERT_OK(path_get_mnt_id_at(root_fd, "/run/", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        ASSERT_OK(path_get_mnt_id_at(root_fd, "/run", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        ASSERT_OK(path_get_mnt_id_at(root_fd, "run", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        ASSERT_OK(path_get_mnt_id_at(root_fd, "run/", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        run_fd = ASSERT_OK(xopenat(root_fd, "run", O_DIRECTORY));

        id2 = -1;
        ASSERT_OK(path_get_mnt_id_at(run_fd, "", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        ASSERT_OK(path_get_mnt_id_at(run_fd, /* path= */ NULL, &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;

        ASSERT_OK(path_get_mnt_id_at(run_fd, ".", &id2));
        ASSERT_EQ(id1, id2);
        id2 = -1;
}

static int intro(void) {
        /* let's move into our own mount namespace with all propagation from the host turned off, so
         * that /proc/self/mountinfo is static and constant for the whole time our test runs. */

        if (running_in_chroot() != 0) {
                /* We cannot remount file system with MS_PRIVATE when running in chroot. */
                log_notice("Running in chroot, proceeding in originating mount namespace.");
                return EXIT_SUCCESS;
        }

        if (unshare(CLONE_NEWNS) < 0) {
                if (!ERRNO_IS_PRIVILEGE(errno))
                        return log_error_errno(errno, "Failed to detach mount namespace: %m");

                log_notice("Lacking privilege to create separate mount namespace, proceeding in originating mount namespace.");
        } else
                ASSERT_OK_ERRNO(mount(/* source= */ NULL, "/", /* filesystemtype= */ NULL, MS_PRIVATE | MS_REC, /* data= */ NULL));

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
