/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-event.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "bus-polkit.h"
#include "cgroup-util.h"
#include "hashmap.h"
#include "json-util.h"
#include "log.h"
#include "pidref.h"
#include "process-util.h"
#include "pthread-util.h"
#include "rtwatchd-manager.h"
#include "rtwatchd-varlink.h"
#include "set.h"
#include "string-table.h"
#include "threadref.h"
#include "user-util.h"
#include "varlink-io.systemd.RTWatch.h"
#include "varlink-io.systemd.service.h"
#include "varlink-util.h"

assert_cc(sizeof(pid_t) == sizeof(int32_t));

static const char* const watch_event_table[_WATCH_EVENT_MAX] = {
        [WATCH_EVENT_READY]         = "ready",
        [WATCH_EVENT_REALTIME]      = "realtime",
        [WATCH_EVENT_HIGH_PRIORITY] = "high-priority",
        [WATCH_EVENT_RESET_KNOWN]   = "reset-known",
        [WATCH_EVENT_RESET_ALL]     = "reset-all",
        [WATCH_EVENT_SUSPENDED]     = "suspended",
        [WATCH_EVENT_RESUMED]       = "resumed",
        [WATCH_EVENT_STARVING]      = "starving",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(watch_event, WatchEvent);

typedef struct MakeThreadParameters {
        ThreadRef thread; /* Unset if not specified, in which case vl_get_client() pins the caller's main thread */
        int thread_error; /* -ESRCH if the specified process, -ENXIO if the specified thread does not exist */
        int value;
} MakeThreadParameters;

static void make_thread_parameters_done(MakeThreadParameters *p) {
        assert(p);

        threadref_done(&p->thread);
}

static int json_dispatch_thread(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        MakeThreadParameters *p = ASSERT_PTR(userdata);
        int r;

        /* Like json_dispatch_threadref(), but if the process or thread does not exist (anymore), or is not
         * the one the client meant (i.e. the pidfd inode number does not match, or it is not on our boot),
         * don't fail the dispatching (which would result in an InvalidParameter error), but remember it, so
         * that we can return a proper NoSuchProcess or NoSuchThread error. */

        p->thread_error = 0;

        r = json_dispatch_threadref(name, variant, flags, &p->thread);
        if (IN_SET(r, -ESRCH, -ENXIO)) {
                p->thread_error = r;
                return 0;
        }

        return r;
}

static int thread_build_json(ThreadSnapshot *t, WatchEvent event, sd_json_variant **ret) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *thread = NULL;
        _cleanup_free_ char *unit = NULL, *user_unit = NULL, *process_name = NULL, *thread_name = NULL;
        int r;

        assert(t);
        assert(ret);

        /* Builds the description of a thread, as returned by List() and by Watch() (in which case 'event'
         * is set). Note that the auxiliary information is best effort: the process or thread might have
         * just exited, or might not be part of any unit. This operates on a snapshot of the thread's
         * state, so that it can be called without the lock taken. Note that we deliberately do not report
         * the command line of the process: reading it accesses the memory of the process, which might block
         * for as long as the process wants (e.g. if it is backed by FUSE), and we must block neither the
         * main loop (which is the canary) nor the watchdog thread. Only report information the kernel
         * provides without touching the process' memory. */

        PidRef *process = &t->thread.process;

        r = cg_pidref_get_unit(process, &unit);
        if (r < 0)
                log_debug_errno(r, "Failed to get unit of process " PID_FMT ", ignoring: %m", process->pid);

        r = cg_pidref_get_user_unit(process, &user_unit);
        if (r < 0)
                log_debug_errno(r, "Failed to get user unit of process " PID_FMT ", ignoring: %m", process->pid);

        r = pidref_get_comm(process, &process_name);
        if (r < 0)
                log_debug_errno(r, "Failed to get name of process " PID_FMT ", ignoring: %m", process->pid);

        r = threadref_get_comm(&t->thread, &thread_name);
        if (r < 0)
                log_debug_errno(r, "Failed to get name of thread " PID_FMT ", ignoring: %m", threadref_get_thread_id(&t->thread));

        r = json_variant_new_threadref(&thread, &t->thread);
        if (r < 0)
                return r;

        return sd_json_buildo(
                        ret,
                        JSON_BUILD_PAIR_ENUM_NON_EMPTY("event", watch_event_to_string(event)),
                        SD_JSON_BUILD_PAIR_UNSIGNED("userId", t->uid),
                        SD_JSON_BUILD_PAIR_VARIANT("thread", thread),
                        SD_JSON_BUILD_PAIR_CONDITION(t->realtime_priority >= 0, "priority", SD_JSON_BUILD_INTEGER(t->realtime_priority)),
                        SD_JSON_BUILD_PAIR_CONDITION(t->realtime_priority < 0, "niceLevel", SD_JSON_BUILD_INTEGER(t->nice_level)),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("unit", unit),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("userUnit", user_unit),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("processName", process_name),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("threadName", thread_name));
}

static int reply_errno(sd_varlink *link, int r) {
        assert(link);
        assert(r < 0);

        switch (r) {

        case -ESRCH:
                return sd_varlink_error(link, "io.systemd.RTWatch.NoSuchProcess", /* parameters= */ NULL);

        case -ENXIO:
                return sd_varlink_error(link, "io.systemd.RTWatch.NoSuchThread", /* parameters= */ NULL);

        case -EPERM:
        case -EACCES:
                return sd_varlink_error(link, SD_VARLINK_ERROR_PERMISSION_DENIED, /* parameters= */ NULL);

        case -ERANGE:
                return sd_varlink_error(link, "io.systemd.RTWatch.RealtimeTimeLimitNotSet", /* parameters= */ NULL);

        case -EUSERS:
                return sd_varlink_error(link, "io.systemd.RTWatch.LimitReached", /* parameters= */ NULL);

        case -EBUSY:
                return sd_varlink_error(link, "io.systemd.RTWatch.TooManyRequests", /* parameters= */ NULL);

        case -EAGAIN:
                return sd_varlink_error(link, "io.systemd.RTWatch.Suspended", /* parameters= */ NULL);

        case -EOWNERDEAD:
                return sd_varlink_error(link, "io.systemd.RTWatch.RecoveringFromLockup", /* parameters= */ NULL);

        default:
                return r;
        }
}

static int vl_get_client(sd_varlink *link, MakeThreadParameters *p, uid_t *ret_uid) {
        uid_t uid;
        int r;

        assert(link);
        assert(p);
        assert(ret_uid);

        /* Determines the caller's UID, and the thread to operate on. The thread has already been pinned
         * when dispatching, if it was specified explicitly. If not, the main thread of the peer process is
         * used. */

        r = sd_varlink_get_peer_uid(link, &uid);
        if (r < 0)
                return log_debug_errno(r, "Failed to get peer UID: %m");

        if (p->thread_error < 0)
                return reply_errno(link, p->thread_error);

        if (!threadref_is_set(&p->thread)) {
                _cleanup_(pidref_done) PidRef peer = PIDREF_NULL;

                r = varlink_get_peer_pidref(link, &peer);
                if (r < 0)
                        return log_debug_errno(r, "Failed to get peer PID: %m");

                r = threadref_set(&p->thread, &peer, /* tid= */ 0);
                if (r < 0) {
                        log_debug_errno(r, "Failed to pin main thread of process " PID_FMT ": %m", peer.pid);
                        return reply_errno(link, r);
                }
        }

        *ret_uid = uid;
        return 1;
}

static int vl_method_make_thread_realtime(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "thread",   SD_JSON_VARIANT_OBJECT,        json_dispatch_thread, 0,                                     SD_JSON_NULLABLE|SD_JSON_STRICT },
                { "priority", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_int, offsetof(MakeThreadParameters, value), SD_JSON_MANDATORY               },
                VARLINK_DISPATCH_POLKIT_FIELD,
                {}
        };

        _cleanup_(make_thread_parameters_done) MakeThreadParameters p = {
                .thread = THREADREF_NULL,
        };
        Manager *m = ASSERT_PTR(userdata);
        uid_t uid;
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (!sched_priority_is_valid(m->settings.sched_policy, p.value) || p.value > m->settings.max_realtime_priority)
                return sd_varlink_error_invalid_parameter_name(link, "priority");

        r = vl_get_client(link, &p, &uid);
        if (r <= 0)
                return r;

        r = varlink_verify_polkit_async(
                        link,
                        m->bus,
                        "org.freedesktop.RealtimeKit1.acquire-real-time",
                        /* details= */ NULL,
                        &m->polkit_registry);
        if (r <= 0)
                return r;

        r = manager_make_thread_realtime(m, uid, &p.thread, (uint32_t) p.value);
        manager_notify_status(m);
        if (r < 0)
                return reply_errno(link, r);

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_method_make_thread_high_priority(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "thread",    SD_JSON_VARIANT_OBJECT,        json_dispatch_thread, 0,                                     SD_JSON_NULLABLE|SD_JSON_STRICT },
                { "niceLevel", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_int, offsetof(MakeThreadParameters, value), SD_JSON_MANDATORY               },
                VARLINK_DISPATCH_POLKIT_FIELD,
                {}
        };

        _cleanup_(make_thread_parameters_done) MakeThreadParameters p = {
                .thread = THREADREF_NULL,
        };
        Manager *m = ASSERT_PTR(userdata);
        uid_t uid;
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (!nice_is_valid(p.value) || p.value < m->settings.min_nice_level)
                return sd_varlink_error_invalid_parameter_name(link, "niceLevel");

        r = vl_get_client(link, &p, &uid);
        if (r <= 0)
                return r;

        r = varlink_verify_polkit_async(
                        link,
                        m->bus,
                        "org.freedesktop.RealtimeKit1.acquire-high-priority",
                        /* details= */ NULL,
                        &m->polkit_registry);
        if (r <= 0)
                return r;

        r = manager_make_thread_high_priority(m, uid, &p.thread, p.value);
        manager_notify_status(m);
        if (r < 0)
                return reply_errno(link, r);

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_verify_polkit(sd_varlink *link, sd_json_variant *parameters, Manager *m, const char *action) {
        static const sd_json_dispatch_field dispatch_table[] = {
                VARLINK_DISPATCH_POLKIT_FIELD,
                {}
        };

        int r;

        assert(link);
        assert(m);
        assert(action);

        /* For methods that take no parameters but the polkit one: validates the parameters and checks
         * authorization. Returns > 0 if authorized, 0 if a reply was already sent or the polkit query is
         * still ongoing (in which case the method is called again once it completes), < 0 on error. */

        r = sd_varlink_dispatch(link, parameters, dispatch_table, /* userdata= */ NULL);
        if (r != 0)
                return r;

        return varlink_verify_polkit_async(
                        link,
                        m->bus,
                        action,
                        /* details= */ NULL,
                        &m->polkit_registry);
}

static int vl_method_reset_known(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        r = vl_verify_polkit(link, parameters, m, "io.systemd.rtwatch.manage");
        if (r <= 0)
                return r;

        manager_reset_known(m);
        manager_notify_status(m);

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_method_reset_all(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        r = vl_verify_polkit(link, parameters, m, "io.systemd.rtwatch.manage");
        if (r <= 0)
                return r;

        r = manager_reset_all(m);
        manager_notify_status(m);
        if (r < 0)
                return r;

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_method_suspend(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        r = vl_verify_polkit(link, parameters, m, "io.systemd.rtwatch.manage");
        if (r <= 0)
                return r;

        manager_suspend(m, SUSPEND_ADMIN);
        manager_notify_status(m);

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_method_resume(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        r = vl_verify_polkit(link, parameters, m, "io.systemd.rtwatch.manage");
        if (r <= 0)
                return r;

        manager_resume(m, SUSPEND_ADMIN);
        manager_notify_status(m);

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_method_describe(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, /* dispatch_table= */ NULL, /* userdata= */ NULL);
        if (r != 0)
                return r;

        /* refuse_until is written by the watchdog thread, hence take the lock */
        _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

        usec_t n;
        assert_se(sd_event_now(m->event, CLOCK_MONOTONIC, &n) >= 0);

        return sd_varlink_replybo(
                        link,
                        SD_JSON_BUILD_PAIR_STRING("schedulingPolicy", sched_policy_to_string(m->settings.sched_policy)),
                        SD_JSON_BUILD_PAIR_INTEGER("maxRealtimePriority", m->settings.max_realtime_priority),
                        SD_JSON_BUILD_PAIR_INTEGER("minNiceLevel", m->settings.min_nice_level),
                        SD_JSON_BUILD_PAIR_UNSIGNED("maxRealtimeTimeUSec", m->settings.rttime_max),
                        SD_JSON_BUILD_PAIR_BOOLEAN("suspended", m->suspended != 0),
                        SD_JSON_BUILD_PAIR_CONDITION(m->refuse_until > n, "refuseUntilUSec", SD_JSON_BUILD_UNSIGNED(m->refuse_until)),
                        SD_JSON_BUILD_PAIR_UNSIGNED("users", hashmap_size(m->users)),
                        SD_JSON_BUILD_PAIR_UNSIGNED("processes", m->n_processes),
                        SD_JSON_BUILD_PAIR_UNSIGNED("threads", m->n_threads));
}

static int vl_method_list(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        ThreadSnapshot *snapshots = NULL;
        size_t n_snapshots = 0;
        Manager *m = ASSERT_PTR(userdata);
        uid_t uid = UID_INVALID;
        int r;

        CLEANUP_ARRAY(snapshots, n_snapshots, thread_snapshot_array_free);

        assert(link);
        assert(FLAGS_SET(flags, SD_VARLINK_METHOD_MORE)); /* Enforced by the IDL */

        r = sd_varlink_dispatch(link, parameters, /* dispatch_table= */ NULL, /* userdata= */ NULL);
        if (r != 0)
                return r;

        /* Privileged clients see all threads, unprivileged ones only those of their own processes */
        r = varlink_check_peer_privilege(link);
        if (r < 0)
                return r;
        if (r == 0) {
                r = sd_varlink_get_peer_uid(link, &uid);
                if (r < 0)
                        return r;
        }

        /* An empty list is not an error, hence send an empty reply in that case */
        r = sd_varlink_set_sentinel(link, /* error_id= */ NULL);
        if (r < 0)
                return r;

        /* Take a snapshot of the threads to report with the lock taken, and then build the replies after
         * releasing it, see thread_build_json(). */
        r = manager_snapshot_threads(m, uid, &snapshots, &n_snapshots);
        if (r < 0)
                return r;

        FOREACH_ARRAY(t, snapshots, n_snapshots) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

                r = thread_build_json(t, _WATCH_EVENT_INVALID, &v);
                if (r < 0)
                        return r;

                r = sd_varlink_reply(link, v);
                if (r < 0)
                        return r;
        }

        manager_notify_status(m);
        return 0;
}

static int vl_method_watch(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        assert(link);
        assert(FLAGS_SET(flags, SD_VARLINK_METHOD_MORE)); /* Enforced by the IDL */

        /* Events include the PIDs and UIDs of other users' processes, hence this is privileged */
        r = vl_verify_polkit(link, parameters, m, "io.systemd.rtwatch.watch");
        if (r <= 0)
                return r;

        /* Let the client know that the subscription is established: everything that happens after it
         * received this message will be reported. */
        r = sd_varlink_notifybo(
                        link,
                        JSON_BUILD_PAIR_ENUM("event", watch_event_to_string(WATCH_EVENT_READY)));
        if (r < 0)
                return r;

        r = set_ensure_put(&m->watch_links, &varlink_hash_ops, link);
        if (r < 0)
                return r;
        sd_varlink_ref(link);

        log_debug("%u clients now watching events.", set_size(m->watch_links));
        return 0;
}

static void vl_on_disconnect(sd_varlink_server *s, sd_varlink *link, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);

        assert(link);

        sd_varlink_unref(set_remove(m->watch_links, link));
}

static void manager_send_event_full(Manager *m, sd_json_variant *v) {
        int r;

        assert(m);
        assert(v);

        r = varlink_many_notify(m->watch_links, v);
        if (r < 0)
                log_warning_errno(r, "Failed to notify watchers, ignoring: %m");
}

void manager_send_thread_event(Manager *m, WatchEvent event, ThreadSnapshot *t) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        int r;

        assert(m);
        assert(IN_SET(event, WATCH_EVENT_REALTIME, WATCH_EVENT_HIGH_PRIORITY));
        assert(t);

        if (set_isempty(m->watch_links))
                return;

        r = thread_build_json(t, event, &v);
        if (r < 0)
                return (void) log_warning_errno(r, "Failed to build event, ignoring: %m");

        manager_send_event_full(m, v);
}

void manager_send_event(Manager *m, WatchEvent event, unsigned n_threads, usec_t refuse_until) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        int r;

        assert(m);
        assert(IN_SET(event, WATCH_EVENT_RESET_KNOWN, WATCH_EVENT_RESET_ALL, WATCH_EVENT_SUSPENDED, WATCH_EVENT_RESUMED, WATCH_EVENT_STARVING));
        assert(event == WATCH_EVENT_STARVING || refuse_until == USEC_INFINITY);

        /* Note that this must not be called with the manager's mutex held, since it might log, and the
         * refuse_until value is hence passed in explicitly. It is only used for STARVING events, and may be
         * USEC_INFINITY for them too, if CanaryRefuseSec=infinity is set. */

        if (set_isempty(m->watch_links))
                return;

        r = sd_json_buildo(
                        &v,
                        JSON_BUILD_PAIR_ENUM("event", watch_event_to_string(event)),
                        SD_JSON_BUILD_PAIR_UNSIGNED("affectedThreads", n_threads),
                        SD_JSON_BUILD_PAIR_CONDITION(event == WATCH_EVENT_STARVING, "refuseUntilUSec", SD_JSON_BUILD_UNSIGNED(refuse_until)));
        if (r < 0)
                return (void) log_warning_errno(r, "Failed to build event, ignoring: %m");

        manager_send_event_full(m, v);
}

int manager_connect_varlink(Manager *m) {
        int r;

        assert(m);
        assert(m->event);
        assert(!m->varlink_server);

        r = varlink_server_new(
                        &m->varlink_server,
                        SD_VARLINK_SERVER_ACCOUNT_UID|SD_VARLINK_SERVER_INHERIT_USERDATA,
                        m);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface_many(
                        m->varlink_server,
                        &vl_interface_io_systemd_RTWatch,
                        &vl_interface_io_systemd_service);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interfaces: %m");

        r = sd_varlink_server_bind_method_many(
                        m->varlink_server,
                        "io.systemd.RTWatch.MakeThreadRealtime",     vl_method_make_thread_realtime,
                        "io.systemd.RTWatch.MakeThreadHighPriority", vl_method_make_thread_high_priority,
                        "io.systemd.RTWatch.ResetKnown",             vl_method_reset_known,
                        "io.systemd.RTWatch.ResetAll",               vl_method_reset_all,
                        "io.systemd.RTWatch.Suspend",                vl_method_suspend,
                        "io.systemd.RTWatch.Resume",                 vl_method_resume,
                        "io.systemd.RTWatch.Describe",               vl_method_describe,
                        "io.systemd.RTWatch.List",                   vl_method_list,
                        "io.systemd.RTWatch.Watch",                  vl_method_watch,
                        "io.systemd.service.Ping",                   varlink_method_ping,
                        "io.systemd.service.SetLogLevel",            varlink_method_set_log_level,
                        "io.systemd.service.GetLogLevel",            varlink_method_get_log_level,
                        "io.systemd.service.GetEnvironment",         varlink_method_get_environment);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink method calls: %m");

        r = sd_varlink_server_bind_disconnect(m->varlink_server, vl_on_disconnect);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink disconnect handler: %m");

        r = sd_varlink_server_attach_event(m->varlink_server, m->event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                return log_error_errno(r, "Failed to attach Varlink server to event loop: %m");

        /* We run unprivileged, hence cannot bind the socket ourselves, and rely on socket activation
         * instead. If we are activated via D-Bus only, the socket unit passes the socket to us
         * nonetheless. */
        r = sd_varlink_server_listen_auto(m->varlink_server);
        if (r < 0)
                return log_error_errno(r, "Failed to bind to passed Varlink sockets: %m");
        if (r == 0)
                log_debug("No Varlink socket passed, not providing a Varlink interface.");

        return 0;
}
