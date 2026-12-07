/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "list.h"
#include "pidref.h"
#include "ratelimit.h"
#include "time-util.h"

/* A pool of persistent worker processes that close file descriptors on behalf of their creator. The workers
 * are cloned with CLONE_FILES, i.e. they share the creator's file descriptor table, but not its memory. See
 * async.c for why these are processes and not threads.
 *
 * The creator must keep sharing its fd table with the workers: never unshare(CLONE_FILES) or
 * close_range(CLOSE_RANGE_UNSHARE) while a pool exists, and free it before execve(). */

#define ASYNC_POOL_FDS_MAX 256U

typedef enum AsyncPoolOp {
        ASYNC_POOL_CLOSE,
        ASYNC_POOL_QUIT,
        _ASYNC_POOL_OP_MAX,
        _ASYNC_POOL_OP_INVALID = -EINVAL,
} AsyncPoolOp;

typedef struct AsyncPoolRequest {
        uint64_t id;
        AsyncPoolOp op;
        uint32_t n_fds;
        int fds[ASYNC_POOL_FDS_MAX]; /* only the first n_fds entries are sent */
} AsyncPoolRequest;

typedef struct AsyncPoolReply {
        uint64_t id;
        pid_t pid;
        int error;
        uint32_t flags;
} AsyncPoolReply;

/* The worker does not share the fd table of its creator anymore and did not close anything. */
#define ASYNC_POOL_REPLY_STALE (UINT32_C(1) << 0)

typedef struct AsyncPoolTunables {
        unsigned max_workers;
        usec_t grow_usec;               /* spawn another worker if requests stay queued this long, and take
                                         * them back if that is not possible and no reply arrives either */
        usec_t watchdog_usec;           /* complain about requests that take longer than this */
        usec_t idle_usec;               /* stop the extra workers after being idle this long */
        usec_t drain_usec;              /* how long async_pool_free() waits for pending requests */
        usec_t exit_usec;               /* how long async_pool_free() waits for the workers to exit */
        usec_t orphan_usec;             /* how often an idle worker checks if its creator went away via exec */
        int64_t worker_priority;        /* event priority of the worker exit sources */
        usec_t spawn_interval_usec;
        unsigned spawn_burst;
} AsyncPoolTunables;

#define ASYNC_POOL_TUNABLES_DEFAULT                             \
        (const AsyncPoolTunables) {                             \
                .max_workers = 16,                              \
                .grow_usec = 50 * USEC_PER_MSEC,                \
                .watchdog_usec = 30 * USEC_PER_SEC,             \
                .idle_usec = 30 * USEC_PER_SEC,                 \
                .drain_usec = 1 * USEC_PER_SEC,                 \
                .exit_usec = 100 * USEC_PER_MSEC,               \
                .orphan_usec = 5 * USEC_PER_MINUTE,             \
                .spawn_interval_usec = 10 * USEC_PER_SEC,       \
                .spawn_burst = 32,                              \
        }

typedef struct AsyncPoolWorker {
        AsyncPool *pool;
        PidRef pidref;
        sd_event_source *event_source;
        LIST_FIELDS(struct AsyncPoolWorker, workers);
} AsyncPoolWorker;

struct AsyncPool {
        sd_event *event;
        pid_t owner;
        AsyncPoolTunables tunables;

        int request_fds[2];             /* [0] is ours, [1] is the workers' */
        int reply_fds[2];               /* [0] is ours, [1] is the workers' */

        sd_event_source *reply_event_source;
        sd_event_source *timer_event_source;

        LIST_HEAD(AsyncPoolWorker, workers);
        unsigned n_workers;
        unsigned n_quit_pending;
        RateLimit spawn_ratelimit;

        OrderedHashmap *items;          /* requests without a reply, by id, oldest first */
        size_t n_stuck;                 /* the ones among them the watchdog complained about */
        uint64_t last_id;
        usec_t queued_since;
        usec_t last_progress;           /* when we last got a reply or spawned a worker */
        usec_t idle_since;

        bool disabled;
        bool stopping;
        bool leak_fds;
        bool stale;

        uint64_t n_spawned;
        uint64_t n_rescued;
};

int async_pool_new_full(sd_event *e, const AsyncPoolTunables *tunables, AsyncPool **ret);
static inline int async_pool_new(sd_event *e, AsyncPool **ret) {
        return async_pool_new_full(e, /* tunables= */ NULL, ret);
}
AsyncPool* async_pool_free(AsyncPool *p);
DEFINE_TRIVIAL_CLEANUP_FUNC(AsyncPool*, async_pool_free);

int async_pool_drain(AsyncPool *p, usec_t timeout);

/* Returns how many of the leading entries of fds[] the pool took over. The caller keeps the rest. */
size_t async_pool_submit_close(AsyncPool *p, const int fds[], size_t n_fds);

void async_pool_set_default(AsyncPool *p);
AsyncPool* async_pool_get_default(void);
