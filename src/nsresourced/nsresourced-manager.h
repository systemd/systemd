/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "worker-pool.h"

#define NSRESOURCE_WORKERS_MIN 5
#define NSRESOURCE_WORKERS_MAX 4096

typedef struct Manager {
        sd_event *event;

        WorkerPool worker_pool;

        int listen_fd;

#if HAVE_VMLINUX_H
        struct userns_restrict_bpf *userns_restrict_bpf;
        struct ring_buffer *userns_restrict_bpf_ring_buffer;
        sd_event_source *userns_restrict_bpf_ring_buffer_event_source;
#endif

        int registry_fd;
} Manager;

int manager_new(Manager **ret);
Manager* manager_free(Manager *m);
DEFINE_TRIVIAL_CLEANUP_FUNC(Manager*, manager_free);

int manager_startup(Manager *m);
