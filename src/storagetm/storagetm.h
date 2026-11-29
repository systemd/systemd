/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/stat.h>

#include "forward.h"

typedef struct ExposedDevice {
        char *device;            /* The path of the device node or regular file */
        struct stat device_stat;
        int device_fd;           /* Kept open (and locked) for as long as we expose the device */

        /* The following fields are only relevant if NVMe-TCP is enabled */
        char *nvme_nqn;             /* The NQN of the subsystem */
        int nvme_all_subsystems_fd; /* The /sys/kernel/config/nvmet/subsystems/ dir, that contains all subsystems */
        int nvme_our_subsystem_fd;  /* Our private subsystem dir below it. */
} ExposedDevice;
