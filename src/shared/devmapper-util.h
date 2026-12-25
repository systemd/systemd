/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <linux/dm-ioctl.h>
#include <stdint.h>
#include <sys/types.h>

int dm_ioctl_run(const char *name, uint32_t cmd, struct dm_ioctl *data, size_t data_size);
int swap_verity_devices(const char *name, dev_t new_dev, dev_t new_hash_dev);
int dm_is_verity(const char *name, char **ret_dev, char **ret_hash_dev);
