/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "ratelimit.h"

/* Common logic for daemons that process connections on a listening socket in a pool of worker processes. The
 * daemon only watches the workers, it's the workers that call accept() on the listening socket. A minimum number
 * of "fixed" workers is kept around all the time, additional "dynamic" workers are started when the existing ones
 * tell us via SIGUSR2 that they are busy, and exit on their own when they are idle for a while.
 *
 * The WorkerPool object implements the daemon side of this, worker_run() the worker side.
 *
 * Note that unlike most of our shared code these calls log on their own, since they implement what otherwise would
 * be the main logic of the daemons and their workers. */

typedef int (*worker_pool_prepare_child_t)(void *userdata);

typedef struct WorkerPool {
        /* To be initialized by the user before invoking worker_pool_setup() */
        const char *worker_name;        /* The name of the worker, used as argv[0] */
        const char *worker_path;        /* The path to the worker binary */
        const char *fixed_worker_env;   /* The environment variable to tell workers if they are fixed or dynamic */
        size_t n_workers_min;
        size_t n_workers_max;
        RateLimit ratelimit;
        worker_pool_prepare_child_t prepare_child; /* Optional, called in the child right before execution */
        void *userdata;                            /* Passed to prepare_child() */

        /* Internal state */
        sd_event *event;
        int listen_fd;                  /* Owned by the user of the pool */
        Set *workers_fixed;             /* Workers 0…n_workers_min */
        Set *workers_dynamic;           /* Workers n_workers_min+1…n_workers_max */
        sd_event_source *sigusr2_event_source;
        sd_event_source *deferred_start_event_source;
} WorkerPool;

int worker_pool_setup(WorkerPool *pool, sd_event *event);
int worker_pool_start(WorkerPool *pool, int listen_fd);
void worker_pool_done(WorkerPool *pool);

typedef int (*worker_process_connection_t)(sd_varlink_server *server, int fd);

int worker_process_connection(sd_varlink_server *server, int fd);

int worker_run(
                sd_varlink_server *server,
                const char *worker_name,
                const char *fixed_worker_env,
                worker_process_connection_t process_connection);
