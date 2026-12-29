/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* represents values for /sys/power/resume & /sys/power/resume_offset and the corresponding path */
typedef struct HibernationDevice {
        dev_t devno;
        uint64_t offset; /* in memory pages */
        char *path;
        bool in_kernel; /* already configured in /sys/power/resume & /sys/power/resume_offset */
} HibernationDevice;

void hibernation_device_done(HibernationDevice *hibernation_device);

int find_suitable_hibernation_device_full(HibernationDevice *ret_device, uint64_t *ret_size, uint64_t *ret_used);
static inline int find_suitable_hibernation_device(HibernationDevice *ret) {
        return find_suitable_hibernation_device_full(ASSERT_PTR(ret), /* ret_size= */ NULL, /* ret_used= */ NULL);
}

int hibernation_is_safe(void);

int hibernation_image_present(int fd, uint64_t offset);
int hibernation_image_invalidate(int fd, uint64_t offset);

int write_resume_config(dev_t devno, uint64_t offset, const char *device);

int clear_efi_hibernate_location_and_warn(void);

/* Only for test-fiemap */
int read_fiemap(int fd, struct fiemap **ret);
