/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "worker-pool.h"

#define MOUNTFS_WORKERS_MIN 3
#define MOUNTFS_WORKERS_MAX 4096

typedef struct Manager {
        sd_event *event;

        WorkerPool worker_pool;

        int listen_fd;
} Manager;

int manager_new(Manager **ret);
Manager* manager_free(Manager *m);
DEFINE_TRIVIAL_CLEANUP_FUNC(Manager*, manager_free);

int manager_startup(Manager *m);
