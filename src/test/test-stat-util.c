/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/magic.h>
#include <sys/eventfd.h>
#include <sys/mount.h>
#include <unistd.h>

#include "alloc-util.h"
#include "dirent-util.h"
#include "errno-list.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "filesystems.h"
#include "fs-util.h"
#include "mount-util.h"
#include "mountpoint-util.h"
#include "path-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

TEST(statx_definitions) {
        /* Check if linux/stat.h is included from sys/stat.h. */
        ASSERT_EQ(STATX_TYPE,           0x00000001U);
        ASSERT_EQ(STATX_MODE,           0x00000002U);
        ASSERT_EQ(STATX_NLINK,          0x00000004U);
        ASSERT_EQ(STATX_UID,            0x00000008U);
        ASSERT_EQ(STATX_GID,            0x00000010U);
        ASSERT_EQ(STATX_ATIME,          0x00000020U);
        ASSERT_EQ(STATX_MTIME,          0x00000040U);
        ASSERT_EQ(STATX_CTIME,          0x00000080U);
        ASSERT_EQ(STATX_INO,            0x00000100U);
        ASSERT_EQ(STATX_SIZE,           0x00000200U);
        ASSERT_EQ(STATX_BLOCKS,         0x00000400U);
        ASSERT_EQ(STATX_BASIC_STATS,    0x000007ffU);
        ASSERT_EQ(STATX_BTIME,          0x00000800U);
        ASSERT_EQ(STATX_MNT_ID,         0x00001000U);
        ASSERT_EQ(STATX_DIOALIGN,       0x00002000U);
        ASSERT_EQ(STATX_MNT_ID_UNIQUE,  0x00004000U);
        ASSERT_EQ(STATX_SUBVOL,         0x00008000U);
        ASSERT_EQ(STATX_WRITE_ATOMIC,   0x00010000U);
        ASSERT_EQ(STATX_DIO_READ_ALIGN, 0x00020000U);

        ASSERT_EQ(STATX_ATTR_COMPRESSED,   0x00000004);
        ASSERT_EQ(STATX_ATTR_IMMUTABLE,    0x00000010);
        ASSERT_EQ(STATX_ATTR_APPEND,       0x00000020);
        ASSERT_EQ(STATX_ATTR_NODUMP,       0x00000040);
        ASSERT_EQ(STATX_ATTR_ENCRYPTED,    0x00000800);
        ASSERT_EQ(STATX_ATTR_AUTOMOUNT,    0x00001000);
        ASSERT_EQ(STATX_ATTR_MOUNT_ROOT,   0x00002000);
        ASSERT_EQ(STATX_ATTR_VERITY,       0x00100000);
        ASSERT_EQ(STATX_ATTR_DAX,          0x00200000);
        ASSERT_EQ(STATX_ATTR_WRITE_ATOMIC, 0x00400000);
}

TEST(null_or_empty_path) {
        ASSERT_OK_EQ(null_or_empty_path("/dev/null"), 1);
        ASSERT_OK_EQ(null_or_empty_path("/dev/tty"), 1);  /* We assume that any character device is "empty", bleh. */
        ASSERT_OK_EQ(null_or_empty_path("../../../../../../../../../../../../../../../../../../../../dev/null"), 1);
        ASSERT_OK_EQ(null_or_empty_path("/proc/self/exe"), 0);
        ASSERT_ERROR(null_or_empty_path("/nosuchfileordir"), ENOENT);
}

TEST(null_or_empty_path_with_root) {
        ASSERT_OK_EQ(null_or_empty_path_with_root("/dev/null", /* root= */ NULL), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/dev/null", "/"), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/dev/null", "/.././../"), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/dev/null", "/.././.."), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("../../../../../../../../../../../../../../../../../../../../dev/null", /* root= */ NULL), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("../../../../../../../../../../../../../../../../../../../../dev/null", "/"), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/proc/self/exe", /* root= */ NULL), 0);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/proc/self/exe", "/"), 0);
        ASSERT_ERROR(null_or_empty_path_with_root("/nosuchfileordir", /* root= */ NULL), ENOENT);
        ASSERT_ERROR(null_or_empty_path_with_root("/nosuchfileordir", "/.././../"), ENOENT);
        ASSERT_ERROR(null_or_empty_path_with_root("/nosuchfileordir", "/.././.."), ENOENT);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/foobar/barbar/dev/null", "/foobar/barbar"), 1);
        ASSERT_OK_EQ(null_or_empty_path_with_root("/foobar/barbar/dev/null", "/foobar/barbar/"), 1);
}

TEST(null_or_empty_path_with_root_symlinks) {
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-stat-util-XXXXXX", &root));
        ASSERT_OK_ERRNO(mkdir(strjoina(root, "/etc"), 0755));

        /* The root has no /dev/null, so the symlink to it dangles. */
        ASSERT_OK_ERRNO(symlink("/dev/null", strjoina(root, "/etc/null")));
        ASSERT_OK_ERRNO(symlink("../../../../../../dev/null", strjoina(root, "/etc/null-relative")));
        ASSERT_OK(touch(strjoina(root, "/etc/empty")));
        ASSERT_OK_ERRNO(symlink("/etc/empty", strjoina(root, "/etc/to-empty")));
        ASSERT_OK(write_string_file(strjoina(root, "/etc/full"), "full", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ERRNO(symlink("full", strjoina(root, "/etc/to-full")));

        ASSERT_OK_POSITIVE(null_or_empty_path_with_root(strjoina(root, "/etc/null"), root));
        ASSERT_OK_POSITIVE(null_or_empty_path_with_root(strjoina(root, "/etc/null-relative"), root));
        ASSERT_OK_POSITIVE(null_or_empty_path_with_root(strjoina(root, "/etc/empty"), root));
        ASSERT_OK_POSITIVE(null_or_empty_path_with_root(strjoina(root, "/etc/to-empty"), root));
        ASSERT_OK_ZERO(null_or_empty_path_with_root(strjoina(root, "/etc/full"), root));
        ASSERT_OK_ZERO(null_or_empty_path_with_root(strjoina(root, "/etc/to-full"), root));
        ASSERT_ERROR(null_or_empty_path_with_root(strjoina(root, "/etc/missing"), root), ENOENT);
}

TEST(inode_same) {
        _cleanup_close_ int fd = -EBADF;
        _cleanup_(unlink_tempfilep) char name[] = "/tmp/test-files_same.XXXXXX";
        _cleanup_(unlink_tempfilep) char name_alias[] = "/tmp/test-files_same.alias";
        int r;

        fd = ASSERT_OK(mkostemp_safe(name));
        ASSERT_OK_ERRNO(symlink(name, name_alias));

        ASSERT_OK_POSITIVE(inode_same(name, name, /* flags= */ 0));
        ASSERT_OK_POSITIVE(inode_same(name, name, AT_SYMLINK_NOFOLLOW));
        ASSERT_OK_POSITIVE(inode_same(name, name_alias, /* flags= */ 0));
        ASSERT_OK_EQ(inode_same(name, name_alias, AT_SYMLINK_NOFOLLOW), 0);

        ASSERT_OK_POSITIVE(inode_same("/proc", "/proc", /* flags= */ 0));
        ASSERT_OK_POSITIVE(inode_same("/proc", "/proc", AT_SYMLINK_NOFOLLOW));

        _cleanup_close_ int fd1 = ASSERT_OK(xopenat(AT_FDCWD, "/dev/null", O_RDONLY)),
                fd2 = ASSERT_OK(xopenat(AT_FDCWD, "/dev/null", O_RDONLY));

        ASSERT_OK_POSITIVE(inode_same_at(fd1, /* filea= */ NULL, fd2, /* fileb= */ NULL, AT_EMPTY_PATH));
        ASSERT_OK_POSITIVE(inode_same_at(fd2, /* filea= */ NULL, fd1, /* fileb= */ NULL, AT_EMPTY_PATH));
        ASSERT_OK_POSITIVE(inode_same_at(fd1, /* filea= */ NULL, fd2, /* fileb= */ NULL, AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW));
        ASSERT_OK_POSITIVE(inode_same_at(fd2, /* filea= */ NULL, fd1, /* fileb= */ NULL, AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW));
        ASSERT_OK_POSITIVE(inode_same_at(fd1, /* filea= */ NULL, fd1, /* fileb= */ NULL, AT_EMPTY_PATH));
        ASSERT_OK_POSITIVE(inode_same_at(fd2, /* filea= */ NULL, fd2, /* fileb= */ NULL, AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW));

        ASSERT_OK_POSITIVE(fd_is_dev_null(fd1));
        ASSERT_OK_ZERO(fd_is_dev_null(fd));

        safe_close(fd2);
        fd2 = ASSERT_OK(xopenat(AT_FDCWD, "/dev/urandom", O_RDONLY));
        ASSERT_OK_ZERO(fd_is_dev_null(fd2));

        ASSERT_OK_EQ(inode_same_at(fd1, /* filea= */ NULL, fd2, /* fileb= */ NULL, AT_EMPTY_PATH), 0);
        ASSERT_OK_EQ(inode_same_at(fd2, /* filea= */ NULL, fd1, /* fileb= */ NULL, AT_EMPTY_PATH), 0);
        ASSERT_OK_EQ(inode_same_at(fd1, /* filea= */ NULL, fd2, /* fileb= */ NULL, AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW), 0);
        ASSERT_OK_EQ(inode_same_at(fd2, /* filea= */ NULL, fd1, /* fileb= */ NULL, AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW), 0);

        ASSERT_OK_POSITIVE(inode_same_at(AT_FDCWD, /* filea= */ NULL, AT_FDCWD, /* fileb= */ NULL, AT_EMPTY_PATH));
        ASSERT_OK_EQ(inode_same_at(AT_FDCWD, /* filea= */ NULL, fd1, /* fileb= */ NULL, AT_EMPTY_PATH), 0);
        ASSERT_OK_EQ(inode_same_at(fd1, /* filea= */ NULL, AT_FDCWD, /* fileb= */ NULL, AT_EMPTY_PATH), 0);

        _cleanup_(umount_and_unlink_and_freep) char *p = NULL;

        ASSERT_OK(tempfn_random_child(NULL, /* extra= */ NULL, &p));
        ASSERT_OK(touch(p));

        r = mount_nofollow_verbose(LOG_ERR, name, p, /* fstype= */ NULL, MS_BIND, /* options= */ NULL);
        if (r < 0)
                ASSERT_TRUE(ERRNO_IS_NEG_PRIVILEGE(r));
        else {
                ASSERT_OK_POSITIVE(inode_same(name, p, /* flags= */ 0));
                ASSERT_OK_POSITIVE(inode_same(name, p, AT_SYMLINK_NOFOLLOW));
        }
}

TEST(is_symlink) {
        _cleanup_(unlink_tempfilep) char name[] = "/tmp/test-is_symlink.XXXXXX";
        _cleanup_(unlink_tempfilep) char name_link[] = "/tmp/test-is_symlink.link";
        _cleanup_close_ int fd = -EBADF;

        fd = ASSERT_OK(mkostemp_safe(name));
        ASSERT_OK_ERRNO(symlink(name, name_link));

        ASSERT_OK_EQ(is_symlink(name), 0);
        ASSERT_OK_EQ(is_symlink(name_link), 1);
        ASSERT_FAIL(is_symlink("/a/file/which/does/not/exist/i/guess"));
}

TEST(is_symlink_at) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK(fd = xopenat_full(tfd, "file", O_CREAT|O_EXCL|O_WRONLY, /* xopen_flags= */ 0, 0600));
        fd = safe_close(fd);
        ASSERT_OK_ERRNO(symlinkat("missing", tfd, "dangling"));

        ASSERT_OK_ZERO(is_symlink_at(tfd, "file"));
        ASSERT_OK_POSITIVE(is_symlink_at(tfd, "dangling"));
        ASSERT_ERROR(is_symlink_at(tfd, "missing"), ENOENT);
        ASSERT_OK_ZERO(is_symlink_at(tfd, /* path= */ NULL));

        ASSERT_OK(fd = xopenat(tfd, "dangling", O_PATH|O_NOFOLLOW));
        ASSERT_OK_POSITIVE(is_symlink_at(fd, /* path= */ NULL));
        ASSERT_OK_POSITIVE(is_symlink_at(fd, ""));
        ASSERT_ERROR(is_symlink_at(fd, "file"), ENOTDIR);
}

TEST(path_is_fs_type) {
        /* run might not be a mount point in build chroots */
        if (path_is_mount_point_full("/run", /* root= */ NULL, AT_SYMLINK_FOLLOW) > 0) {
                ASSERT_OK_POSITIVE(path_is_fs_type("/run", TMPFS_MAGIC));
                ASSERT_OK_EQ(path_is_fs_type("/run", BTRFS_SUPER_MAGIC), 0);
        }
        if (path_is_mount_point_full("/proc", /* root= */ NULL, AT_SYMLINK_FOLLOW) > 0) {
                ASSERT_OK_POSITIVE(path_is_fs_type("/proc", PROC_SUPER_MAGIC));
                ASSERT_OK_EQ(path_is_fs_type("/proc", BTRFS_SUPER_MAGIC), 0);
        }
        ASSERT_ERROR(path_is_fs_type("/i-dont-exist", BTRFS_SUPER_MAGIC), ENOENT);
}

TEST(is_fs_types) {
        struct statfs sfs = { .f_type = (statfs_f_type_t) BTRFS_SUPER_MAGIC };

        ASSERT_TRUE(is_fs_types(&sfs, BTRFS_SUPER_MAGIC));
        ASSERT_TRUE(is_fs_types(&sfs, BTRFS_SUPER_MAGIC, TMPFS_MAGIC));
        ASSERT_TRUE(is_fs_types(&sfs, TMPFS_MAGIC, PROC_SUPER_MAGIC, BTRFS_SUPER_MAGIC));
        ASSERT_FALSE(is_fs_types(&sfs, TMPFS_MAGIC));
        ASSERT_FALSE(is_fs_types(&sfs, TMPFS_MAGIC, PROC_SUPER_MAGIC, CGROUP2_SUPER_MAGIC));
}

TEST(format_fs_type) {
        ASSERT_STREQ(fs_type_to_string((statfs_f_type_t) BTRFS_SUPER_MAGIC), "btrfs");
        ASSERT_STREQ(FORMAT_FS_TYPE((statfs_f_type_t) BTRFS_SUPER_MAGIC), "btrfs");

        /* An unknown magic is formatted as a hexadecimal number, instead of returning NULL */
        ASSERT_NULL(fs_type_to_string((statfs_f_type_t) 0x12345));
        ASSERT_STREQ(FORMAT_FS_TYPE((statfs_f_type_t) 0x12345), "0x12345");

        /* Unknown number with bit 31 set, with love for 32-bit systems. */
        ASSERT_NULL(fs_type_to_string((statfs_f_type_t) 0xdeadbeef));
        ASSERT_STREQ(FORMAT_FS_TYPE((statfs_f_type_t) 0xdeadbeef), "0xdeadbeef");
}

TEST(path_is_temporary_fs) {
        int r;

        FOREACH_STRING(s, "/", "/run", "/sys", "/sys/", "/proc", "/i-dont-exist", "/var", "/var/lib") {
                r = path_is_temporary_fs(s);

                log_info_errno(r, "path_is_temporary_fs(\"%s\"): %d, %s",
                               s, r, r < 0 ? ERRNO_NAME(r) : yes_no(r));
        }

        /* run might not be a mount point in build chroots */
        if (path_is_mount_point_full("/run", /* root= */ NULL, AT_SYMLINK_FOLLOW) > 0)
                ASSERT_OK_POSITIVE(path_is_temporary_fs("/run"));
        ASSERT_OK_EQ(path_is_temporary_fs("/proc"), 0);
        ASSERT_ERROR(path_is_temporary_fs("/i-dont-exist"), ENOENT);
}

TEST(is_regular_fs) {
        static const statfs_f_type_t regular_magics[] = {
                EXT4_SUPER_MAGIC,
                BTRFS_SUPER_MAGIC,
                XFS_SUPER_MAGIC,
                TMPFS_MAGIC,
                RAMFS_MAGIC,
                NFS_SUPER_MAGIC,
                OVERLAYFS_SUPER_MAGIC,
        };
        static const statfs_f_type_t api_magics[] = {
                PROC_SUPER_MAGIC,
                SYSFS_MAGIC,
                CGROUP_SUPER_MAGIC,
                CGROUP2_SUPER_MAGIC,
                DEVPTS_SUPER_MAGIC,
                MQUEUE_MAGIC,
                ANON_INODE_FS_MAGIC,
                PIPEFS_MAGIC,
                SOCKFS_MAGIC,
                TRACEFS_MAGIC,
                DEBUGFS_MAGIC,
                SECURITYFS_MAGIC,
                CONFIGFS_MAGIC,
                RPC_PIPEFS_SUPER_MAGIC,
                BPF_FS_MAGIC,
                SELINUX_MAGIC,
                NSFS_MAGIC,
                PID_FS_MAGIC,
        };

        FOREACH_ELEMENT(m, regular_magics) {
                struct statfs s = { .f_type = *m };
                ASSERT_TRUE(is_regular_fs(&s));
        }

        FOREACH_ELEMENT(m, api_magics) {
                struct statfs s = { .f_type = *m };
                ASSERT_FALSE(is_regular_fs(&s));
        }

        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_POSITIVE(fd_is_regular_fs(tfd));
        ASSERT_OK(fd_verify_regular_fs(tfd));

        if (path_is_fs_type("/proc", PROC_SUPER_MAGIC) > 0) {
                _cleanup_close_ int pfd = ASSERT_OK(xopenat(AT_FDCWD, "/proc/version", O_PATH));
                ASSERT_OK_ZERO(fd_is_regular_fs(pfd));
                ASSERT_ERROR(fd_verify_regular_fs(pfd), EMEDIUMTYPE);
        }
}

TEST(path_is_read_only_fs) {
        int r;

        FOREACH_STRING(s, "/", "/run", "/sys", "/sys/", "/proc", "/i-dont-exist", "/var", "/var/lib") {
                r = path_is_read_only_fs(s);

                log_info_errno(r, "path_is_read_only_fs(\"%s\"): %d, %s",
                               s, r, r < 0 ? ERRNO_NAME(r) : yes_no(r));
        }

        if (path_is_mount_point_full("/sys", /* root= */ NULL, AT_SYMLINK_FOLLOW) > 0)
                ASSERT_TRUE(IN_SET(path_is_read_only_fs("/sys"), 0, 1));

        ASSERT_OK_EQ(path_is_read_only_fs("/proc"), 0);
        ASSERT_ERROR(path_is_read_only_fs("/i-dont-exist"), ENOENT);
}

TEST(dir_is_empty) {
        _cleanup_(rm_rf_physical_and_freep) char *empty_dir = NULL;
        _cleanup_free_ char *j = NULL, *jj = NULL, *jjj = NULL;

        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, "/proc", /* ignore_hidden_or_backup= */ true), 0);
        ASSERT_ERROR(dir_is_empty_at(AT_FDCWD, "/icertainlydontexistdoi", /* ignore_hidden_or_backup= */ true), ENOENT);

        ASSERT_OK(mkdtemp_malloc("/tmp/emptyXXXXXX", &empty_dir));
        ASSERT_OK_POSITIVE(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ true));

        j = ASSERT_NOT_NULL(path_join(empty_dir, "zzz"));
        ASSERT_OK(touch(j));

        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ true), 0);

        jj = ASSERT_NOT_NULL(path_join(empty_dir, "ppp"));
        ASSERT_OK(touch(jj));

        jjj = ASSERT_NOT_NULL(path_join(empty_dir, ".qqq"));
        ASSERT_OK(touch(jjj));

        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ true), 0);
        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ false), 0);
        ASSERT_OK_ERRNO(unlink(j));
        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ true), 0);
        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ false), 0);
        ASSERT_OK_ERRNO(unlink(jj));
        ASSERT_OK_POSITIVE(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ true));
        ASSERT_OK_EQ(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ false), 0);
        ASSERT_OK_ERRNO(unlink(jjj));
        ASSERT_OK_POSITIVE(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ true));
        ASSERT_OK_POSITIVE(dir_is_empty_at(AT_FDCWD, empty_dir, /* ignore_hidden_or_backup= */ false));

        /* A NULL path checks the directory the fd refers to */
        _cleanup_close_ int fd = -EBADF;
        ASSERT_OK(fd = xopenat(AT_FDCWD, empty_dir, O_DIRECTORY));
        ASSERT_OK_POSITIVE(dir_is_empty_at(fd, /* path= */ NULL, /* ignore_hidden_or_backup= */ false));
        ASSERT_OK(touch(j));
        ASSERT_OK_ZERO(dir_is_empty_at(fd, /* path= */ NULL, /* ignore_hidden_or_backup= */ false));
}

TEST(inode_type_from_string) {
        static const mode_t types[] = {
                S_IFREG,
                S_IFDIR,
                S_IFLNK,
                S_IFCHR,
                S_IFBLK,
                S_IFIFO,
                S_IFSOCK,
        };

        FOREACH_ELEMENT(m, types)
                ASSERT_EQ(inode_type_from_string(inode_type_to_string(*m)), *m);
}

TEST(dt_type_from_string) {
        ASSERT_EQ(dt_type_from_string("reg"), DT_REG);
        ASSERT_EQ(dt_type_from_string("dir"), DT_DIR);
        ASSERT_EQ(dt_type_from_string("lnk"), DT_LNK);
        ASSERT_EQ(dt_type_from_string("chr"), DT_CHR);
        ASSERT_EQ(dt_type_from_string("blk"), DT_BLK);
        ASSERT_EQ(dt_type_from_string("fifo"), DT_FIFO);
        ASSERT_EQ(dt_type_from_string("sock"), DT_SOCK);

        ASSERT_ERROR(dt_type_from_string("foo"), EINVAL);
        ASSERT_ERROR(dt_type_from_string(""), EINVAL);
        ASSERT_ERROR(dt_type_from_string(NULL), EINVAL);
}

TEST(dt_type_mask_from_string) {
        uint32_t m;

        /* The first list replaces the default (all types) if plain, … */
        m = UINT32_MAX;
        ASSERT_OK(dt_type_mask_from_string("reg,dir", &m));
        ASSERT_EQ(m, (UINT32_C(1) << DT_REG) | (UINT32_C(1) << DT_DIR));

        /* … and later ones add to it, as do "+" items, while "-" items remove */
        ASSERT_OK(dt_type_mask_from_string("sock", &m));
        ASSERT_EQ(m, (UINT32_C(1) << DT_REG) | (UINT32_C(1) << DT_DIR) | (UINT32_C(1) << DT_SOCK));
        ASSERT_OK(dt_type_mask_from_string("+lnk,-reg,-dir", &m));
        ASSERT_EQ(m, (UINT32_C(1) << DT_LNK) | (UINT32_C(1) << DT_SOCK));

        /* A first list of prefixed items modifies the default */
        m = UINT32_MAX;
        ASSERT_OK(dt_type_mask_from_string("-chr,-blk", &m));
        ASSERT_EQ(m, DT_TYPE_MASK_ALL & ~((UINT32_C(1) << DT_CHR) | (UINT32_C(1) << DT_BLK)));

        m = UINT32_MAX;
        ASSERT_OK(dt_type_mask_from_string("none", &m));
        ASSERT_EQ(m, 0U);

        m = UINT32_MAX;
        ASSERT_OK(dt_type_mask_from_string("all", &m));
        ASSERT_EQ(m, DT_TYPE_MASK_ALL);

        /* The mask is left unchanged on failure */
        m = UINT32_MAX;
        ASSERT_ERROR(dt_type_mask_from_string("foo", &m), EINVAL);
        ASSERT_ERROR(dt_type_mask_from_string("reg,", &m), EINVAL);
        ASSERT_EQ(m, UINT32_MAX);
}

TEST(anonymous_inode) {
        _cleanup_close_ int fd = -EBADF;

        fd = ASSERT_OK_ERRNO(eventfd(0, EFD_CLOEXEC));

        /* Verify that we handle anonymous inodes correctly, i.e. those which have no file type */

        struct stat st;
        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_EQ(st.st_mode & S_IFMT, 0U);

        ASSERT_NULL(inode_type_to_string(st.st_mode));
}

TEST(fd_verify_linked) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;
        _cleanup_free_ char *p = NULL;

        tfd = ASSERT_OK(mkdtemp_open(/* template= */ NULL, O_PATH, &t));

        ASSERT_NOT_NULL(p = path_join(t, "hoge"));
        ASSERT_OK(touch(p));

        fd = ASSERT_OK(xopenat(AT_FDCWD, p, O_PATH));

        ASSERT_OK(fd_verify_linked(fd));
        ASSERT_OK_ERRNO(unlinkat(tfd, "hoge", 0));
        ASSERT_ERROR(fd_verify_linked(fd), EIDRM);
}

TEST(mode_has_negative_permissions) {
        ASSERT_FALSE(mode_has_negative_permissions(0755));
        ASSERT_FALSE(mode_has_negative_permissions(0750));
        ASSERT_FALSE(mode_has_negative_permissions(0700));
        ASSERT_FALSE(mode_has_negative_permissions(0644));
        ASSERT_FALSE(mode_has_negative_permissions(0751));
        ASSERT_FALSE(mode_has_negative_permissions(0077));
        ASSERT_FALSE(mode_has_negative_permissions(01777));
        ASSERT_FALSE(mode_has_negative_permissions(S_IFDIR|02755));

        ASSERT_TRUE(mode_has_negative_permissions(0705));
        ASSERT_TRUE(mode_has_negative_permissions(0745));
        ASSERT_TRUE(mode_has_negative_permissions(0604));
        ASSERT_TRUE(mode_has_negative_permissions(0007));
        ASSERT_TRUE(mode_has_negative_permissions(S_IFDIR|02705));
}

static int intro(void) {
        log_show_color(true);
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
