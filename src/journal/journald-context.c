/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/pidfd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "audit-util.h"
#include "cgroup-util.h"
#include "constants.h"
#include "env-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "iovec-util.h"
#include "journal-internal.h"
#include "journald-client.h"
#include "journald-context.h"
#include "journald-manager.h"
#include "journald-stream.h"
#include "list.h"
#include "log.h"
#include "log-ratelimit.h"
#include "parse-util.h"
#include "path-util.h"
#include "pidref.h"
#include "prioq.h"
#include "process-util.h"
#include "procfs-util.h"
#include "selinux-util.h"
#include "set.h"
#include "socket-util.h"
#include "special.h"
#include "string-util.h"
#include "syslog-util.h"
#include "time-util.h"
#include "unaligned.h"
#include "user-util.h"

/* This implements a metadata cache for clients, which are identified by their pidfd. Requesting metadata through /proc
 * is expensive, hence let's cache the data if we can. Note that this means the metadata might be out-of-date when we
 * store it, but it might already be anyway, as we request the data asynchronously from /proc at a different time the
 * log entry was originally created. We hence just increase the "window of inaccuracy" a bit.
 *
 * The cache is indexed by PID and pidfd inode number. Entries may be pinned by streams or while processing
 * a native datagram. Unpinned entries are kept around until cache pressure is seen. We discard unpinned metadata
 * older than 5s and refresh entries older than 1s incrementally (keeping any data we can't refresh).
 *
 * Log stream clients (i.e. all clients using the AF_UNIX/SOCK_STREAM stdout/stderr transport) will pin a cache entry
 * as long as their socket is connected. Note that cache entries are shared between different transports. That means a
 * cache entry pinned for the stream connection logic may be reused for the syslog or native protocols.
 *
 * Caching metadata like this has two major benefits:
 *
 * 1. Reading metadata is expensive, and we can thus substantially speed up log processing under flood.
 *
 * 2. Because metadata caching is shared between stream and datagram transports and stream connections pin a cache
 *    entry there's a good chance we can properly map a substantial set of datagram log messages to their originating
 *    service, as all services (unless explicitly configured otherwise) will have their stdout/stderr connected to a
 *    stream connection. This should improve cases where a service process logs immediately before exiting and we
 *    previously had trouble associating the log message with the service.
 *
 * NB: With and without the metadata cache: the implicitly added entry metadata in the journal (with the exception of
 *     UID/PID/GID and SELinux label) must be understood as possibly slightly out of sync (i.e. sometimes slightly older
 *     and sometimes slightly newer than what was current at the log event).
 */

/* We refresh every 1s */
#define REFRESH_USEC (1*USEC_PER_SEC)

/* Data older than 5s we flush out */
#define MAX_USEC (5*USEC_PER_SEC)

/* Keep at most 16K entries in the cache. (Note though that this limit may be violated if enough streams pin entries in
 * the cache, in which case we *do* permit this limit to be breached. That's safe however, as the number of stream
 * clients itself is limited.) */
#define CACHE_MAX_FALLBACK 128U
#define CACHE_MAX_MAX (16*1024U)
#define CACHE_MAX_MIN 64U

static size_t cache_max(void) {
        static size_t cached = -1;

        if (cached == SIZE_MAX) {
                uint64_t mem_total;
                int r;

                r = procfs_memory_get(&mem_total, /* ret_used= */ NULL);
                if (r < 0) {
                        log_warning_errno(r, "Cannot query /proc/meminfo for MemTotal: %m");
                        cached = CACHE_MAX_FALLBACK;
                } else
                        /* Cache entries are usually a few kB, but the process cmdline is controlled by the
                         * user and can be up to _SC_ARG_MAX, usually 2MB. Let's say that approximately up to
                         * 1/8th of memory may be used by the cache.
                         *
                         * In the common case, this formula gives 64 cache entries for each GB of RAM.
                         */
                        cached = CLAMP(mem_total / 8 / sc_arg_max(), CACHE_MAX_MIN, CACHE_MAX_MAX);
        }

        return cached;
}

static int client_context_compare(const void *a, const void *b) {
        const ClientContext *x = a, *y = b;
        int r;

        r = CMP(x->timestamp, y->timestamp);
        if (r != 0)
                return r;

        return pidref_compare_func(&x->pidref, &y->pidref);
}

const PidRef* client_context_get_pidref(const ClientContext *c) {
        if (!c)
                return NULL;

        /* The sender may have been reaped before we could open a pidfd, or we may be out of fds.
         * Don't look up metadata by a potentially recycled PID. PID 1 and our own PID can't be reused. */
        if (c->pidref.fd < 0 && c->pidref.pid != 1 && c->pidref.pid != getpid_cached())
                return NULL;

        return &c->pidref;
}

/* Takes ownership of pidref on success. */
static int client_context_new(Manager *m, PidRef *pidref, bool cache, bool add_ref, ClientContext **ret) {
        _cleanup_free_ ClientContext *c = NULL;
        int r;

        assert(m);
        assert(pidref_is_set(pidref));
        assert(ret);

        r = prioq_ensure_allocated(&m->client_contexts_lru, client_context_compare);
        if (r < 0)
                return r;

        c = new(ClientContext, 1);
        if (!c)
                return -ENOMEM;

        *c = (ClientContext) {
                .pidref = *pidref,
                .uid = UID_INVALID,
                .gid = GID_INVALID,
                .auditid = AUDIT_SESSION_INVALID,
                .loginuid = UID_INVALID,
                .owner_uid = UID_INVALID,
                .lru_index = PRIOQ_IDX_NULL,
                .timestamp = USEC_INFINITY,
                .extra_fields_mtime = NSEC_INFINITY,
                .log_level_max = -1,
                .log_ratelimit_interval = m->config.ratelimit_interval,
                .log_ratelimit_burst = m->config.ratelimit_burst,
                .capability_quintet = CAPABILITY_QUINTET_NULL,
        };

        if (cache) {
                r = hashmap_ensure_put(&m->client_contexts, &pidref_hash_ops, &c->pidref, c);
                if (r < 0)
                        return r;

                if (!add_ref) {
                        r = prioq_put(m->client_contexts_lru, c, &c->lru_index);
                        if (r < 0) {
                                assert_se(hashmap_remove(m->client_contexts, &c->pidref) == c);
                                return r;
                        }
                }

                c->in_cache = true;
        }

        *pidref = PIDREF_NULL;
        *ret = TAKE_PTR(c);
        return 0;
}

static void client_context_reset(Manager *m, ClientContext *c) {
        assert(m);
        assert(c);

        c->timestamp = USEC_INFINITY;

        c->uid = UID_INVALID;
        c->gid = GID_INVALID;

        c->comm = mfree(c->comm);
        c->exe = mfree(c->exe);
        c->cmdline = mfree(c->cmdline);

        c->auditid = AUDIT_SESSION_INVALID;
        c->loginuid = UID_INVALID;

        c->cgroup = mfree(c->cgroup);
        c->session = mfree(c->session);
        c->owner_uid = UID_INVALID;
        c->unit = mfree(c->unit);
        c->user_unit = mfree(c->user_unit);
        c->slice = mfree(c->slice);
        c->user_slice = mfree(c->user_slice);

        c->invocation_id = SD_ID128_NULL;

        c->label = mfree(c->label);

        c->extra_fields_iovec = mfree(c->extra_fields_iovec);
        c->extra_fields_n_iovec = 0;
        c->extra_fields_data = mfree(c->extra_fields_data);
        c->extra_fields_mtime = NSEC_INFINITY;

        c->log_level_max = -1;

        c->log_ratelimit_interval = m->config.ratelimit_interval;
        c->log_ratelimit_burst = m->config.ratelimit_burst;
        c->log_ratelimit_interval_from_unit = false;
        c->log_ratelimit_burst_from_unit = false;

        c->log_filter_allowed_patterns = set_free(c->log_filter_allowed_patterns);
        c->log_filter_denied_patterns = set_free(c->log_filter_denied_patterns);

        c->capability_quintet = CAPABILITY_QUINTET_NULL;
}

static ClientContext* client_context_free(Manager *m, ClientContext *c) {
        assert(m);

        if (!c)
                return NULL;

        if (c->in_cache)
                assert_se(hashmap_remove(m->client_contexts, &c->pidref) == c);

        if (c->lru_index != PRIOQ_IDX_NULL)
                assert_se(prioq_remove(m->client_contexts_lru, c, &c->lru_index) > 0);

        client_context_reset(m, c);
        pidref_done(&c->pidref);

        return mfree(c);
}

static void client_context_read_uid_gid(ClientContext *c, const struct ucred *ucred) {
        assert(c);
        assert(pidref_is_set(&c->pidref));

        /* The ucred data passed in is always the most current and accurate, if we have any. Use it. */
        bool have_uid = ucred && uid_is_valid(ucred->uid);
        bool have_gid = ucred && gid_is_valid(ucred->gid);

        if (have_uid)
                c->uid = ucred->uid;
        if (have_gid)
                c->gid = ucred->gid;
        if (have_uid && have_gid)
                return;

        struct pidfd_info info;
        if (pidref_get_credentials(client_context_get_pidref(c), &info) < 0)
                return;

        if (!have_uid)
                c->uid = info.ruid;
        if (!have_gid)
                c->gid = info.rgid;
}

static void client_context_read_basic(ClientContext *c) {
        char *t;

        assert(c);
        assert(pidref_is_set(&c->pidref));

        if (pidref_get_comm(&c->pidref, &t) >= 0)
                free_and_replace(c->comm, t);

        if (pidref_get_exe(&c->pidref, &t) >= 0)
                free_and_replace(c->exe, t);

        if (pidref_get_cmdline(&c->pidref, SIZE_MAX, PROCESS_CMDLINE_QUOTE, &t) >= 0)
                free_and_replace(c->cmdline, t);

        (void) pidref_get_capability(&c->pidref, &c->capability_quintet);
}

static int client_context_read_label(
                ClientContext *c,
                const char *label) {

        int r;

        assert(c);
        assert(pidref_is_set(&c->pidref));

        if (!mac_selinux_use())
                return 0;

        if (label) {
                /* If we got an SELinux label passed in it counts. */
                r = free_and_strdup(&c->label, label);
                if (r < 0)
                        return -ENOMEM;
        } else {
                char *con;

                if (pidref_getcon_raw(client_context_get_pidref(c), &con) >= 0)
                        free_and_replace(c->label, con);
        }

        return 0;
}

static int client_context_read_cgroup(Manager *m, ClientContext *c, const char *unit_id) {
        _cleanup_free_ char *t = NULL;
        int r;

        assert(c);

        /* Try to acquire the current cgroup path */
        r = cg_pidref_get_path_shifted(client_context_get_pidref(c), m->cgroup_root, &t);
        if (r < 0 || empty_or_root(t)) {
                /* We use the unit ID passed in as fallback if cg_pidref_get_path_shifted() failed (e.g. because
                 * the process already exited by the time we process the stdout stream it connected to us) or
                 * the process is running in a root cgroup. Zombie processes are automatically migrated to root
                 * cgroup on cgroup v1 and we want to be able to map log messages from them too. */
                if (unit_id && !c->unit) {
                        c->unit = strdup(unit_id);
                        if (c->unit)
                                return 0;
                }

                return r;
        }

        (void) client_context_read_log_filter_patterns(c, t);

        /* Let's shortcut this if the cgroup path didn't change */
        if (streq_ptr(c->cgroup, t))
                return 0;

        free_and_replace(c->cgroup, t);

        (void) cg_path_get_session(c->cgroup, &t);
        free_and_replace(c->session, t);

        if (cg_path_get_owner_uid(c->cgroup, &c->owner_uid) < 0)
                c->owner_uid = UID_INVALID;

        (void) cg_path_get_unit(c->cgroup, &t);
        free_and_replace(c->unit, t);

        (void) cg_path_get_user_unit(c->cgroup, &t);
        free_and_replace(c->user_unit, t);

        (void) cg_path_get_slice(c->cgroup, &t);
        free_and_replace(c->slice, t);

        (void) cg_path_get_user_slice(c->cgroup, &t);
        free_and_replace(c->user_slice, t);

        return 0;
}

static int client_context_read_invocation_id(
                Manager *m,
                ClientContext *c) {

        _cleanup_free_ char *p = NULL, *value = NULL;
        int r;

        assert(m);
        assert(c);

        /* Read the invocation ID of a unit off a unit.
         * PID 1 stores it in a per-unit symlink in /run/systemd/units/
         * User managers store it in a per-unit symlink under /run/user/<uid>/systemd/units/ */

        if (!c->unit)
                return 0;

        if (c->user_unit)
                p = asprintf_safe("/run/user/" UID_FMT UNIT_INVOCATION_PARTIAL_PATH ":%s", c->owner_uid, c->user_unit);
        else
                p = strjoin(UNIT_INVOCATION_PATH ":", c->unit);
        if (!p)
                return -ENOMEM;

        r = readlink_malloc(p, &value);
        if (r < 0)
                return r;

        return sd_id128_from_string(value, &c->invocation_id);
}

static int client_context_read_log_level_max(
                Manager *m,
                ClientContext *c) {

        _cleanup_free_ char *value = NULL;
        const char *p;
        int r, ll;

        if (!c->unit)
                return 0;

        p = strjoina(UNIT_LOG_LEVEL_MAX_PATH ":", c->unit);
        r = readlink_malloc(p, &value);
        if (r < 0)
                return r;

        ll = log_level_from_string(value);
        if (ll < 0)
                return ll;

        c->log_level_max = ll;
        return 0;
}

static int client_context_read_extra_fields(
                Manager *m,
                ClientContext *c) {

        _cleanup_free_ struct iovec *iovec = NULL;
        size_t size = 0, n_iovec = 0, left;
        _cleanup_free_ void *data = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        struct stat st;
        const char *p;
        uint8_t *q;
        int r;

        if (!c->unit)
                return 0;

        p = strjoina(UNIT_LOG_EXTRA_FIELDS_PATH ":", c->unit);

        if (c->extra_fields_mtime != NSEC_INFINITY) {
                if (stat(p, &st) < 0) {
                        if (errno == ENOENT)
                                return 0;

                        return -errno;
                }

                if (timespec_load_nsec(&st.st_mtim) == c->extra_fields_mtime)
                        return 0;
        }

        f = fopen(p, "re");
        if (!f) {
                if (errno == ENOENT)
                        return 0;

                return -errno;
        }

        if (fstat(fileno(f), &st) < 0) /* The file might have been replaced since the stat() above, let's get a new
                                        * one, that matches the stuff we are reading */
                return -errno;

        r = read_full_stream(f, (char**) &data, &size);
        if (r < 0)
                return r;

        q = data, left = size;
        while (left > 0) {
                uint8_t *field;
                uint64_t v, n;

                if (left < sizeof(uint64_t))
                        return -EBADMSG;

                v = unaligned_read_le64(q);
                if (v < 2)
                        return -EBADMSG;

                /* left >= sizeof(uint64_t) here, so the subtraction is safe and we avoid
                 * overflowing sizeof(uint64_t) + v when v is close to UINT64_MAX. */
                if (v > left - sizeof(uint64_t))
                        return -EBADMSG;

                n = sizeof(uint64_t) + v;

                field = q + sizeof(uint64_t);

                if (!journal_field_and_data_valid(field, v, /* allow_protected= */ false))
                        return -EBADMSG;

                if (!GREEDY_REALLOC(iovec, n_iovec+1))
                        return -ENOMEM;

                iovec[n_iovec++] = IOVEC_MAKE(field, v);

                left -= n, q += n;
        }

        free(c->extra_fields_iovec);
        free(c->extra_fields_data);

        c->extra_fields_iovec = TAKE_PTR(iovec);
        c->extra_fields_n_iovec = n_iovec;
        c->extra_fields_data = TAKE_PTR(data);
        c->extra_fields_mtime = timespec_load_nsec(&st.st_mtim);

        return 0;
}

static int client_context_read_log_ratelimit_interval(ClientContext *c) {
        _cleanup_free_ char *value = NULL;
        const char *p;
        int r;

        assert(c);

        if (!c->unit)
                return 0;

        p = strjoina(UNIT_LOG_RATE_LIMIT_INTERVAL_PATH ":", c->unit);
        r = readlink_malloc(p, &value);
        if (r < 0)
                return r;

        r = safe_atou64(value, &c->log_ratelimit_interval);
        if (r < 0)
                return r;

        c->log_ratelimit_interval_from_unit = true;
        return 0;
}

static int client_context_read_log_ratelimit_burst(ClientContext *c) {
        _cleanup_free_ char *value = NULL;
        const char *p;
        int r;

        assert(c);

        if (!c->unit)
                return 0;

        p = strjoina(UNIT_LOG_RATE_LIMIT_BURST_PATH ":", c->unit);
        r = readlink_malloc(p, &value);
        if (r < 0)
                return r;

        r = safe_atou(value, &c->log_ratelimit_burst);
        if (r < 0)
                return r;

        c->log_ratelimit_burst_from_unit = true;
        return 0;
}

static void client_context_really_refresh(
                Manager *m,
                ClientContext *c,
                const struct ucred *ucred,
                const char *label,
                const char *unit_id,
                usec_t timestamp) {

        assert(m);
        assert(c);
        assert(pidref_is_set(&c->pidref));

        if (timestamp == USEC_INFINITY)
                timestamp = now(CLOCK_MONOTONIC);

        /* If the caller tells us about a unit (i.e. the one a stdout stream was opened for, which is always
         * a system unit), but we have the process cached as part of PID 1's own cgroup, then the cached data
         * is stale: on kernels lacking CLONE_INTO_CGROUP sd-executor logs a few messages while still in
         * init.scope, and only then attaches itself to the unit's cgroup and connects stdout/stderr to
         * us. Flush out everything we know in that case, so that we don't keep sd-executor's identity or
         * init.scope's per-unit settings around. If the process is still around we'll reacquire everything
         * below, and if it already exited we'll at least use the stream's unit ID as fallback. Note that we
         * do not do this if the cached data refers to any other unit, since processes of a unit might very
         * well have been migrated elsewhere (e.g. into a session scope) while still writing to the stream
         * they inherited. */
        if (unit_id && streq_ptr(c->unit, SPECIAL_INIT_SCOPE) && !streq(unit_id, SPECIAL_INIT_SCOPE))
                client_context_reset(m, c);

        const PidRef *pidref = client_context_get_pidref(c);
        client_context_read_uid_gid(c, ucred);
        if (pidref)
                client_context_read_basic(c);
        (void) client_context_read_label(c, label);

        (void) audit_session_from_pid(pidref, &c->auditid);
        (void) audit_loginuid_from_pid(pidref, &c->loginuid);

        (void) client_context_read_cgroup(m, c, unit_id);
        (void) client_context_read_invocation_id(m, c);
        (void) client_context_read_log_level_max(m, c);
        (void) client_context_read_extra_fields(m, c);
        (void) client_context_read_log_ratelimit_interval(c);
        (void) client_context_read_log_ratelimit_burst(c);

        c->timestamp = timestamp;

        if (c->lru_index != PRIOQ_IDX_NULL) {
                assert(c->n_ref == 0);
                prioq_reshuffle(m->client_contexts_lru, c, &c->lru_index);
        }
}

void client_context_maybe_refresh(
                Manager *m,
                ClientContext *c,
                const struct ucred *ucred,
                const char *label,
                const char *unit_id,
                usec_t timestamp) {

        assert(m);
        assert(c);

        if (timestamp == USEC_INFINITY)
                timestamp = now(CLOCK_MONOTONIC);

        /* No cached data so far? Let's fill it up */
        if (c->timestamp == USEC_INFINITY)
                goto refresh;

        /* Flush out old, unpinned metadata entirely. */
        if (c->n_ref == 0 && c->timestamp + MAX_USEC < timestamp) {
                client_context_reset(m, c);
                goto refresh;
        }

        /* If the data is older than the lower limit, we refresh, but keep the old data for all we can't update */
        if (c->timestamp + REFRESH_USEC < timestamp)
                goto refresh;

        /* If the data passed along doesn't match the cached data we also do a refresh */
        if (ucred && uid_is_valid(ucred->uid) && c->uid != ucred->uid)
                goto refresh;

        if (ucred && gid_is_valid(ucred->gid) && c->gid != ucred->gid)
                goto refresh;

        if (label && !streq_ptr(label, c->label))
                goto refresh;

        /* If the unit the caller told us about (i.e. the one a stdout stream was opened for) doesn't match
         * the cached data, then the process likely was moved to a different cgroup since we cached it. This
         * happens in particular for sd-executor on kernels lacking CLONE_INTO_CGROUP: it logs a few messages
         * while still in the service manager's cgroup, and then attaches itself to the unit's cgroup before
         * connecting stdout/stderr to us. */
        if (unit_id && !streq_ptr(unit_id, c->unit) && !streq_ptr(unit_id, c->user_unit))
                goto refresh;

        return;

refresh:
        client_context_really_refresh(m, c, ucred, label, unit_id, timestamp);
}

static void client_context_refresh_on_reload(Manager *m, ClientContext *c) {
        assert(m);

        if (!c)
                return;

        if (!c->log_ratelimit_interval_from_unit)
                c->log_ratelimit_interval = m->config.ratelimit_interval;

        if (!c->log_ratelimit_burst_from_unit)
                c->log_ratelimit_burst = m->config.ratelimit_burst;
}

void manager_refresh_client_contexts_on_reload(Manager *m, usec_t old_interval, unsigned old_burst) {
        assert(m);

        if (m->config.ratelimit_interval == old_interval && m->config.ratelimit_burst == old_burst)
                return;

        client_context_refresh_on_reload(m, m->my_context);
        client_context_refresh_on_reload(m, m->pid1_context);

        ClientContext *c;
        HASHMAP_FOREACH(c, m->client_contexts)
                client_context_refresh_on_reload(m, c);

        /* Streams may pin an uncached context, or one detached from the cache on PID reuse. */
        LIST_FOREACH(stdout_stream, s, m->stdout_streams)
                if (s->context && !s->context->in_cache)
                        client_context_refresh_on_reload(m, s->context);
}

static void client_context_try_shrink_to(Manager *m, size_t limit) {
        ClientContext *c;
        usec_t t;

        assert(m);

        /* Flush any cache entries for PIDs that have already moved on. Don't do this
         * too often, since it's a slow process. */
        t = now(CLOCK_MONOTONIC);
        if (m->last_cache_pid_flush + MAX_USEC < t) {
                unsigned n = prioq_size(m->client_contexts_lru), idx = 0;

                /* We do a number of iterations based on the initial size of the prioq.  When we remove an
                 * item, a new item is moved into its places, and items to the right might be reshuffled.
                 */
                for (unsigned i = 0; i < n; i++) {
                        c = prioq_peek_by_index(m->client_contexts_lru, idx);

                        assert(c->n_ref == 0);

                        if (pidref_is_unwaited(&c->pidref) == 0)
                                client_context_free(m, c);
                        else
                                idx++;
                }

                m->last_cache_pid_flush = t;
        }

        /* Bring the number of cache entries below the indicated limit, so that we can create a new entry without
         * breaching the limit. Note that we only flush out entries that aren't pinned here. This means the number of
         * cache entries may very well grow beyond the limit, if all entries stored remain pinned. */

        while (hashmap_size(m->client_contexts) > limit) {
                c = prioq_pop(m->client_contexts_lru);
                if (!c)
                        break; /* All remaining entries are pinned, give up */

                assert(c->n_ref == 0);
                client_context_free(m, c);
        }
}

void client_context_flush_regular(Manager *m) {
        client_context_try_shrink_to(m, /* limit= */ 0);
}

void client_context_flush_all(Manager *m) {
        assert(m);

        /* Flush out all remaining entries. This assumes all references are already dropped. */

        m->my_context = client_context_release(m, m->my_context);
        m->pid1_context = client_context_release(m, m->pid1_context);

        client_context_flush_regular(m);

        assert(prioq_isempty(m->client_contexts_lru));
        assert(hashmap_isempty(m->client_contexts));

        m->client_contexts_lru = prioq_free(m->client_contexts_lru);
        m->client_contexts = hashmap_free(m->client_contexts);
}

static void client_context_pin(Manager *m, ClientContext *c) {
        assert(m);
        assert(c);

        if (c->lru_index != PRIOQ_IDX_NULL) {
                assert(c->n_ref == 0);
                assert_se(prioq_remove(m->client_contexts_lru, c, &c->lru_index) > 0);
        }

        ref_counter_inc(&c->n_ref);
}

static int client_context_lookup(
                Manager *m,
                const PidRef *pidref,
                bool add_ref,
                ClientContext **ret) {

        int r;

        assert(m);
        assert(ret);

        if (!pidref_is_set(pidref))
                return -EINVAL;

        /* pidref_hash_ops only compares inode numbers when both keys have one. Acquire the ID before
         * lookup as well as insertion. Without pidfs (before Linux 6.9) only match two live pidfds. */
        PidRef key = *pidref;
        r = pidref_acquire_pidfd_id(&key);
        if (r < 0 && r != -ENOMEDIUM && !ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return r;

        bool cache = key.fd >= 0 && (r >= 0 || pidref_verify(&key) > 0);
        ClientContext *c = cache ? hashmap_get(m->client_contexts, &key) : NULL;
        if (c && &c->pidref != pidref &&
            (c->pidref.fd_id == 0 || key.fd_id == 0) && pidref_verify(&c->pidref) < 0) {
                /* A stream may still pin the previous owner of this PID. */
                assert_se(hashmap_remove(m->client_contexts, &c->pidref) == c);
                c->in_cache = false;
                if (c->n_ref == 0)
                        client_context_free(m, c);
                c = NULL;
        }

        if (!c) {
                if (cache)
                        client_context_try_shrink_to(m, cache_max()-1);

                _cleanup_(pidref_done) PidRef copy = PIDREF_NULL;
                r = pidref_copy(&key, &copy);
                if (r < 0)
                        return r;

                r = client_context_new(m, &copy, cache && copy.fd >= 0, add_ref, &c);
                if (r < 0)
                        return r;
        }

        if (add_ref)
                client_context_pin(m, c);

        *ret = c;
        return 0;
}

int client_context_acquire_lazy(Manager *m, const PidRef *pidref, ClientContext **ret) {
        return client_context_lookup(m, pidref, /* add_ref= */ true, ret);
}

static int client_context_get_internal(
                Manager *m,
                const PidRef *pidref,
                const struct ucred *ucred,
                const char *label,
                const char *unit_id,
                bool add_ref,
                ClientContext **ret) {

        int r;

        assert(ret);

        r = client_context_lookup(m, pidref, add_ref, ret);
        if (r < 0)
                return r;

        client_context_maybe_refresh(m, *ret, ucred, label, unit_id, USEC_INFINITY);
        return 0;
}

int client_context_get(
                Manager *m,
                const PidRef *pidref,
                const struct ucred *ucred,
                const char *label,
                const char *unit_id,
                ClientContext **ret) {

        return client_context_get_internal(m, pidref, ucred, label, unit_id, /* add_ref= */ false, ret);
}

void client_context_put(Manager *m, ClientContext *c) {
        assert(m);

        if (!c || c->in_cache)
                return;

        /* The sender may have been reaped before we could get a pidfd or its inode number. */
        assert(c->n_ref == 0);
        client_context_free(m, c);
}

int client_context_acquire(
                Manager *m,
                const PidRef *pidref,
                const struct ucred *ucred,
                const char *label,
                const char *unit_id,
                ClientContext **ret) {

        return client_context_get_internal(m, pidref, ucred, label, unit_id, /* add_ref= */ true, ret);
}

int client_context_get_for_datagram(
                Manager *m,
                struct msghdr *mh,
                const char *label,
                bool add_ref,
                ClientContext **ret) {

        _cleanup_(pidref_done) PidRef sender = PIDREF_NULL;
        struct ucred ucred;
        int r;

        assert(m);
        assert(mh);
        assert(ret);

        r = cmsg_get_pidref(mh, CMSG_PIDREF_ALLOW_PID_ONLY, &sender, &ucred);
        if (r < 0)
                return r;

        /* Without SO_PASSPIDFD (before Linux 6.5), pin the sender ourselves. Never retry by PID
         * if the kernel supplied an error in SCM_PIDFD instead of a descriptor. */
        if (r == 0 && !CMSG_FIND_DATA(mh, SOL_SOCKET, SCM_PIDFD, int))
                (void) pidref_set_pid(&sender, ucred.pid);

        /* Before Linux 6.17, SCM_PIDFD cannot supply a pidfd after the sender has been reaped.
         * Fall back to the cached metadata for the PID and credentials as before. We cannot
         * distinguish successive owners of the same PID in this case. */
        if (sender.fd < 0) {
                ClientContext *c = hashmap_get(m->client_contexts, &sender);
                if (c && c->uid == ucred.uid && c->gid == ucred.gid && streq_ptr(c->label, label) &&
                    pidref_is_unwaited(&sender) == 0) {
                        client_context_maybe_refresh(m, c, &ucred, label, /* unit_id= */ NULL, USEC_INFINITY);
                        if (add_ref)
                                client_context_pin(m, c);

                        *ret = c;
                        return 0;
                }
        }

        return client_context_get_internal(m, &sender, &ucred, label, /* unit_id= */ NULL, add_ref, ret);
}

ClientContext *client_context_release(Manager *m, ClientContext *c) {
        assert(m);

        if (!c)
                return NULL;

        assert(c->lru_index == PRIOQ_IDX_NULL);

        if (ref_counter_dec(&c->n_ref) > 0)
                return NULL;

        /* The entry is not pinned anymore, let's add it to the LRU prioq if we can. If we can't we'll drop it
         * right-away */

        if (!c->in_cache || c->timestamp == USEC_INFINITY ||
            prioq_put(m->client_contexts_lru, c, &c->lru_index) < 0)
                client_context_free(m, c);

        return NULL;
}

void client_context_acquire_default(Manager *m) {
        int r;

        assert(m);

        /* Ensure that our own and PID1's contexts are always pinned. Our own context is particularly useful to
         * generate driver messages. */

        if (!m->my_context) {
                struct ucred ucred = {
                        .pid = getpid_cached(),
                        .uid = getuid(),
                        .gid = getgid(),
                };

                _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
                r = pidref_set_self(&self);
                if (r >= 0)
                        r = client_context_acquire(m, &self, &ucred, /* label= */ NULL, /* unit_id= */ NULL, &m->my_context);
                if (r < 0)
                        log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                    "Failed to acquire our own context, ignoring: %m");
        }

        if (!m->namespace && !m->pid1_context) {
                /* Acquire PID1's context, but only if we are in non-namespaced mode, since PID 1 is only
                 * going to log to the non-namespaced journal instance. */

                _cleanup_(pidref_done) PidRef pid1 = PIDREF_NULL;
                r = pidref_set_pid(&pid1, 1);
                if (r >= 0)
                        r = client_context_acquire(m, &pid1, /* ucred= */ NULL, /* label= */ NULL, /* unit_id= */ NULL, &m->pid1_context);
                if (r < 0)
                        log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                    "Failed to acquire PID1's context, ignoring: %m");

        }
}
