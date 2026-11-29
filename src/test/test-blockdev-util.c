/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-daemon.h"

#include "alloc-util.h"
#include "blockdev-util.h"
#include "device-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "io-util.h"
#include "rm-rf.h"
#include "tests.h"
#include "tmpfile-util.h"

static void test_path_data_is_protected_one(const char *p, int expect) {
        int r;

        r = path_data_is_protected(p, DATA_PROTECT_CRYPT|DATA_PROTECT_VERITY);
        if (IN_SET(r, -ENOENT, -ELOOP) || ERRNO_IS_NEG_PRIVILEGE(r))
                /* This might fail, if btrfs is used and we run in a container. In that case we cannot
                 * resolve the device node paths that BTRFS_IOC_DEV_INFO returns, because the device nodes
                 * are unlikely to exist in the container. But if we can't stat() them we cannot determine
                 * the dev_t of them, and thus cannot figure out if they are encrypted. Hence let's just
                 * ignore ENOENT here. Also skip the test if we lack privileges.
                 * ELOOP might happen if the mount point is a symlink, as seen with under
                 * some rpm-ostree distros */
                return;
        ASSERT_OK(r);

        log_info("%s protected: %s", p, yes_no(r));

        ASSERT_TRUE(expect < 0 || ((r > 0) == (expect > 0)));
}

TEST(path_data_is_protected) {
        int booted = sd_booted(); /* If this is run in build environments such as koji, /dev/ might be a
                                   * regular fs. Don't assume too much if not running under systemd. */

        log_info("/* %s (sd_booted=%d) */", __func__, booted);

        test_path_data_is_protected_one("/home", -1);
        test_path_data_is_protected_one("/var", -1);
        test_path_data_is_protected_one("/", -1);
        test_path_data_is_protected_one("/proc", /* expect= */ false);
        test_path_data_is_protected_one("/sys", /* expect= */ false);
        test_path_data_is_protected_one("/dev", booted > 0 ? false : -1);
}

TEST(partscan_enabled) {

        _cleanup_(sd_device_enumerator_unrefp) sd_device_enumerator *e = NULL;
        int r;

        ASSERT_OK(sd_device_enumerator_new(&e));
        ASSERT_OK(sd_device_enumerator_allow_uninitialized(e));
        ASSERT_OK(sd_device_enumerator_add_match_subsystem(e, "block", /* match= */ true));

        FOREACH_DEVICE(e, dev) {
                _cleanup_close_ int fd = -EBADF;
                const char *name;

                r = sd_device_get_devname(dev, &name);
                if (r < 0) {
                        log_warning_errno(r, "Found block device without a name, skipping.");
                        continue;
                }

                fd = sd_device_open(dev, O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOCTTY);
                if (fd < 0) {
                        log_warning_errno(fd, "Found block device '%s' which we cannot open, skipping: %m", name);
                        continue;
                }

                r = blockdev_partscan_enabled_fd(fd);
                if (r < 0) {
                        log_warning_errno(r, "Failed to determine if block device '%s' has partition scanning enabled, skipping: %m", name);
                        continue;
                }

                log_info("%s has partition scanning enabled: %s", name, yes_no(r));
        }
}

static void test_partition_node_of_one(const char *main, unsigned partition, const char *result, int retval) {
        _cleanup_free_ char *s = NULL;
        int r;

        r = partition_node_of(main, partition, &s);
        ASSERT_EQ(r, retval);
        if (r < 0)
                return;
        ASSERT_STREQ(s, result);

        log_info("%s with %u → %s", main, partition, result);
}

TEST(partition_node_of) {
        test_partition_node_of_one("/dev/sda", 2, "/dev/sda2", /* retval= */ 0);
        test_partition_node_of_one("sda", 3, "sda3", /* retval= */ 0);
        test_partition_node_of_one("/dev/nvme0n1", 7, "/dev/nvme0n1p7", /* retval= */ 0);
        test_partition_node_of_one("nvme0n1", 8, "nvme0n1p8", /* retval= */ 0);
        test_partition_node_of_one("/dev/loop1", 3, "/dev/loop1p3", /* retval= */ 0);
        test_partition_node_of_one("", 1, /* result= */ NULL, -EINVAL);
        test_partition_node_of_one("/", 1, /* result= */ NULL, -EADDRNOTAVAIL);
        test_partition_node_of_one("/dev/", 1, /* result= */ NULL, -EISDIR);
        test_partition_node_of_one("/sda", 1, "/sda1", /* retval= */ 0);
        test_partition_node_of_one(".", 1, /* result= */ NULL, -EADDRNOTAVAIL);
}

static void verify_range(int fd, uint64_t offset, uint64_t size, uint8_t expected) {
        uint8_t buffer[4096];

        /* Checks that every byte in the specified range of the file is 'expected' */

        while (size > 0) {
                ssize_t n;

                n = pread(fd, buffer, MIN(size, sizeof(buffer)), offset);
                ASSERT_OK_ERRNO(n);
                ASSERT_GT(n, 0);

                for (ssize_t i = 0; i < n; i++)
                        ASSERT_EQ(buffer[i], expected);

                offset += n;
                size -= n;
        }
}

TEST(get_inode_size) {
        _cleanup_(unlink_tempfilep) char path[] = "/tmp/test-get-inode-size.XXXXXX";
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        _cleanup_close_ int fd = -EBADF, dir_fd = -EBADF, fifo_fd = -EBADF, link_fd = -EBADF;
        uint64_t size = 4711;

        ASSERT_OK(fd = mkostemp_safe(path));
        ASSERT_OK(get_inode_size(fd, &size));
        ASSERT_EQ(size, 0U);

        ASSERT_OK(loop_write(fd, "foobar", 6));
        ASSERT_OK(get_inode_size(fd, &size));
        ASSERT_EQ(size, 6U);

        /* The file offset is not changed */
        ASSERT_OK_ERRNO(lseek(fd, 2, SEEK_SET));
        ASSERT_OK(get_inode_size(fd, &size));
        ASSERT_EQ(size, 6U);
        ASSERT_EQ(lseek(fd, 0, SEEK_CUR), 2);

        /* Other inode types are refused, and the return parameter left untouched */
        ASSERT_OK(dir_fd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &dir));
        size = 4711;
        ASSERT_ERROR(get_inode_size(dir_fd, &size), ENOTTY);
        ASSERT_EQ(size, 4711U);

        ASSERT_OK_ERRNO(mkfifoat(dir_fd, "fifo", 0600));
        ASSERT_OK(fifo_fd = xopenat(dir_fd, "fifo", O_PATH));
        ASSERT_ERROR(get_inode_size(fifo_fd, &size), ENOTTY);
        ASSERT_EQ(size, 4711U);

        /* For symlinks the length of the target is returned */
        ASSERT_OK_ERRNO(symlinkat("some/target", dir_fd, "symlink"));
        ASSERT_OK(link_fd = xopenat(dir_fd, "symlink", O_PATH|O_NOFOLLOW));
        ASSERT_OK(get_inode_size(link_fd, &size));
        ASSERT_EQ(size, strlen("some/target"));

        /* The variant taking a pre-filled struct stat behaves the same */
        struct stat st;
        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_OK(get_inode_size_stat(fd, &st, &size));
        ASSERT_EQ(size, 6U);

        ASSERT_OK_ERRNO(fstat(link_fd, &st));
        ASSERT_OK(get_inode_size_stat(link_fd, &st, &size));
        ASSERT_EQ(size, strlen("some/target"));

        ASSERT_OK_ERRNO(fstat(dir_fd, &st));
        size = 4711;
        ASSERT_ERROR(get_inode_size_stat(dir_fd, &st, &size), ENOTTY);
        ASSERT_EQ(size, 4711U);
}

TEST(blockdev_zero_out) {
        _cleanup_(unlink_tempfilep) char path[] = "/tmp/test-blockdev-zero-out.XXXXXX";
        _cleanup_close_ int fd = -EBADF;
        _cleanup_free_ uint8_t *pattern = NULL;
        struct stat st;

        /* Larger than the 64K buffer write_zeroes() operates with internally, so that the chunking is exercised */
        const uint64_t file_size = 200U*1024U;

        fd = mkostemp_safe(path);
        ASSERT_OK(fd);

        ASSERT_NOT_NULL(pattern = malloc(file_size));
        memset(pattern, 0xAA, file_size);
        ASSERT_OK(loop_write(fd, pattern, file_size));

        /* Zero-sized range is a NOP */
        ASSERT_OK(blockdev_zero_out(fd, 17, /* size= */ 0));
        verify_range(fd, /* offset= */ 0, file_size, 0xAA);
        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_EQ((uint64_t) st.st_size, file_size);

        /* Overflowing range is refused */
        ASSERT_ERROR(blockdev_zero_out(fd, UINT64_MAX - 5, 10), EOVERFLOW);
        ASSERT_ERROR(blockdev_zero_out(fd, UINT64_MAX, 1), EOVERFLOW);
        verify_range(fd, /* offset= */ 0, file_size, 0xAA);

        /* Unaligned range in the middle of the file, spanning multiple write_zeroes() chunks; bytes outside of
         * it must stay intact */
        const uint64_t offset = 1234, size = 150U*1024U + 77;
        ASSERT_OK(blockdev_zero_out(fd, offset, size));
        verify_range(fd, /* offset= */ 0, offset, 0xAA);
        verify_range(fd, offset, size, /* expected= */ 0);
        verify_range(fd, offset + size, file_size - offset - size, 0xAA);
        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_EQ((uint64_t) st.st_size, file_size);

        /* Range extending beyond the end of the file grows it */
        ASSERT_OK(blockdev_zero_out(fd, file_size - 100, 300));
        verify_range(fd, offset + size, file_size - offset - size - 100, 0xAA);
        verify_range(fd, file_size - 100, 300, /* expected= */ 0);
        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_EQ((uint64_t) st.st_size, file_size + 200);

        /* Range entirely beyond the end of the file grows it too, the gap reads back as zeroes */
        ASSERT_OK(blockdev_zero_out(fd, file_size + 1000, 50));
        verify_range(fd, file_size - 100, 1150, /* expected= */ 0);
        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_EQ((uint64_t) st.st_size, file_size + 1050);

        /* Neither a regular file nor a block device */
        _cleanup_close_pair_ int pipe_fds[2] = EBADF_PAIR;
        ASSERT_OK_ERRNO(pipe2(pipe_fds, O_CLOEXEC));
        ASSERT_ERROR(blockdev_zero_out(pipe_fds[1], /* offset= */ 0, 10), ENOTBLK);
}

DEFINE_TEST_MAIN(LOG_INFO);
