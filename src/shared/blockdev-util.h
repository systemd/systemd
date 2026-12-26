/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/sysmacros.h>

#include "forward.h"
#include "stdio-util.h"

#define SYS_BLOCK_PATH_MAX(suffix)                                      \
        (STRLEN("/sys/dev/block/") + DECIMAL_STR_MAX(dev_t) + 1 + DECIMAL_STR_MAX(dev_t) + STRLEN(suffix))
#define xsprintf_sys_block_path(buf, suffix, devno)                     \
        xsprintf(buf, "/sys/dev/block/%u:%u%s", major(devno), minor(devno), suffix ?: "")

typedef enum BlockDeviceLookupFlags {
        BLOCK_DEVICE_LOOKUP_WHOLE_DISK  = 1 << 0, /* whole block device, e.g. sda, nvme0n1, or loop0. */
        BLOCK_DEVICE_LOOKUP_BACKING     = 1 << 1, /* fd may be regular file or directory on file system, in
                                                   * which case backing block device is determined. */
        BLOCK_DEVICE_LOOKUP_ORIGINATING = 1 << 2, /* Try to find the underlying layer device for stacked
                                                   * block device, e.g. LUKS-style DM. */
} BlockDeviceLookupFlags;

int block_device_new_from_fd(int fd, BlockDeviceLookupFlags flags, sd_device **ret);
int block_device_new_from_path(const char *path, BlockDeviceLookupFlags flags, sd_device **ret);

int block_device_is_whole_disk(sd_device *dev);
int block_device_get_whole_disk(sd_device *dev, sd_device **ret);
int block_device_get_originating(sd_device *dev, sd_device **ret, bool recursive);
int block_get_whole_disk(dev_t d, dev_t *ret);
int block_get_originating(dev_t d, dev_t *ret, bool recursive);

int get_block_device_fd(int fd, dev_t *ret);
int get_block_device(const char *path, dev_t *ret);

int get_block_device_harder_fd(int fd, dev_t *ret);
int get_block_device_harder(const char *path, dev_t *ret);

int lock_whole_block_device(dev_t devt, int open_flags, int operation);

int blockdev_partscan_enabled(sd_device *d);
int blockdev_partscan_enabled_fd(int fd);

typedef enum DataProtectFlags {
        DATA_PROTECT_CRYPT  = 1 << 0, /* dm-crypt devices pass the check (LUKS, plain, BitLocker, …) */
        DATA_PROTECT_VERITY = 1 << 1, /* dm-verity devices pass the check */
} DataProtectFlags;

int fd_data_is_protected(int fd, DataProtectFlags flags);
int path_data_is_protected(const char *path, DataProtectFlags flags);

int fd_get_whole_disk(int fd, bool backing, dev_t *ret);
int path_get_whole_disk(const char *path, bool backing, dev_t *ret);

int block_device_add_partition(int fd, int nr, uint64_t start, uint64_t size);
int block_device_remove_partition(int fd, int nr);
int block_device_resize_partition(int fd, int nr, uint64_t start, uint64_t size);
int partition_enumerator_new(sd_device *dev, sd_device_enumerator **ret);
int block_device_remove_all_partitions(sd_device *dev, int fd);

int blockdev_get_sector_size(int fd, uint32_t *ret);
int blockdev_get_read_only(int fd);
int blockdev_get_device_size(int fd, uint64_t *ret);
int get_inode_size_stat(int fd, const struct stat *st, uint64_t *ret);
int get_inode_size(int fd, uint64_t *ret);
int blockdev_zero_out(int fd, uint64_t offset, uint64_t size);

int blockdev_get_root(int level, dev_t *ret);

int partition_node_of(const char *node, unsigned nr, char **ret);
