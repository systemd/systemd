/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-event.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "dbus-unit.h"
#include "event-util.h"
#include "health-check.h"
#include "json-util.h"
#include "manager.h"
#include "path-util.h"
#include "ratelimit.h"
#include "set.h"
#include "string-util.h"
#include "strv.h"
#include "unit.h"
#include "varlink-util.h"

/* The service manager keeps one connection per backend open while a check runs. The limit bounds the number
 * of file descriptors a single check uses. */
#define HEALTH_CHECK_BACKENDS_MAX 64U

/* The timeout of the whole check must elapse after the timeouts of the connections. */
#define HEALTH_CHECK_TIMEOUT_GRACE_USEC (5 * USEC_PER_SEC)

static JSON_DISPATCH_ENUM_DEFINE(dispatch_health_state, HealthState, health_state_from_string);

typedef struct HealthCheckReply {
        HealthState health;
        const char *message;
} HealthCheckReply;

static int unit_health_check_log_level(Unit *u) {
        assert(u);

        /* A backend that is permanently broken would otherwise generate a warning for every periodic
         * check. */
        return ratelimit_below(&u->health_check_log_ratelimit) ? LOG_WARNING : LOG_DEBUG;
}

static void unit_health_check_merge(Unit *u, HealthState state) {
        assert(u);
        assert(state >= 0);

        /* A single "bad" result makes the unit unhealthy. A "good" result only counts if no backend
         * reported "bad". */
        if (state == HEALTH_BAD || u->health_check_result == HEALTH_DONT_KNOW)
                u->health_check_result = state;
}

static void unit_health_check_finish(Unit *u) {
        assert(u);
        assert(set_isempty(u->health_check_links));

        HealthState state = u->health_check_result;
        bool periodic = u->health_check_periodic;

        u->health_check_timeout_event_source = sd_event_source_disable_unref(u->health_check_timeout_event_source);
        u->health_check_periodic = false;
        dual_timestamp_now(&u->health_state_timestamp);

        if (u->health_state != state) {
                u->health_state = state;
                unit_add_to_dbus_queue(u);
        }

        /* unit_may_gc() keeps the unit loaded while a health check runs. */
        unit_add_to_gc_queue(u);

        log_unit_debug(u, "Health check finished, result is '%s'.", health_state_to_string(state));

        bus_unit_send_pending_health_check_messages(u, state, /* started= */ false);

        if (UNIT_VTABLE(u)->notify_health_check)
                UNIT_VTABLE(u)->notify_health_check(u, state, periodic);
}

static int health_check_reply(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "health",  SD_JSON_VARIANT_STRING, dispatch_health_state,         offsetof(HealthCheckReply, health),  SD_JSON_MANDATORY },
                { "message", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(HealthCheckReply, message), SD_JSON_NULLABLE  },
                {}
        };

        Unit *u = ASSERT_PTR(userdata);
        HealthCheckReply reply = {
                .health = HEALTH_DONT_KNOW,
        };
        const char *backend = strna(sd_varlink_get_description(link));
        int r;

        assert(link);

        if (error_id)
                log_unit_full(u, unit_health_check_log_level(u),
                              "Health check backend '%s' failed with error '%s', ignoring its result.", backend, error_id);
        else {
                r = sd_json_dispatch(parameters, dispatch_table, SD_JSON_ALLOW_EXTENSIONS, &reply);
                if (r < 0 || reply.health < 0) {
                        log_unit_full(u, unit_health_check_log_level(u),
                                      "Health check backend '%s' sent an invalid reply, ignoring its result.", backend);
                        reply.health = HEALTH_DONT_KNOW;
                } else if (reply.health == HEALTH_BAD)
                        log_unit_full(u, unit_health_check_log_level(u),
                                      "Health check backend '%s' reported bad health%s%s",
                                      backend, isempty(reply.message) ? "." : ": ", strempty(reply.message));
                else
                        log_unit_debug(u, "Health check backend '%s' reported '%s'%s%s",
                                       backend, health_state_to_string(reply.health),
                                       isempty(reply.message) ? "." : ": ", strempty(reply.message));
        }

        unit_health_check_merge(u, reply.health);

        /* sd_varlink_process() holds a reference of its own while it calls this function, hence closing the
         * connection here is safe. */
        assert_se(set_remove(u->health_check_links, link) == link);
        sd_varlink_close_unref(link);

        if (set_isempty(u->health_check_links))
                unit_health_check_finish(u);

        return 0;
}

static int unit_health_check_connect_all(Unit *u) {
        int r;

        assert(u);

        const char *prefix = u->manager->prefix[EXEC_DIRECTORY_RUNTIME];
        if (!prefix)
                return -ENOENT;

        _cleanup_free_ char *path = path_join(prefix, "systemd/health", u->id);
        if (!path)
                return -ENOMEM;

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *parameters = NULL;
        r = sd_json_buildo(&parameters, SD_JSON_BUILD_PAIR_STRING("unit", u->id));
        if (r < 0)
                return r;

        _cleanup_strv_free_ char **offline = NULL;
        r = varlink_invoke_directory(
                        path,
                        "io.systemd.HealthCheck.CheckHealth",
                        parameters,
                        /* more= */ false,
                        HEALTH_CHECK_TIMEOUT_USEC,
                        health_check_reply,
                        u,
                        u->manager->event,
                        EVENT_PRIORITY_IPC,
                        HEALTH_CHECK_BACKENDS_MAX,
                        &u->health_check_links,
                        &offline);
        if (r < 0)
                return r;

        /* varlink_invoke_directory() returns the number of backends above the limit, and puts them at the
         * end of the offline sockets. One message for all of them is enough. */
        size_t n_skipped = r, n_offline = strv_length(offline);
        assert(n_skipped <= n_offline);

        STRV_FOREACH(name, offline) {
                if ((size_t) (name - offline) >= n_offline - n_skipped)
                        break;

                log_unit_full(u, unit_health_check_log_level(u),
                              "Failed to contact health check backend '%s', ignoring its result.", *name);
        }

        if (n_skipped > 0)
                log_unit_full(u, unit_health_check_log_level(u),
                              "More than %u health check backends in '%s', ignoring %zu of them.",
                              HEALTH_CHECK_BACKENDS_MAX, path, n_skipped);

        return 0;
}

bool unit_health_check_is_running(Unit *u) {
        assert(u);

        return !set_isempty(u->health_check_links);
}

static int unit_health_check_dispatch_timeout(sd_event_source *source, usec_t usec, void *userdata) {
        Unit *u = ASSERT_PTR(userdata);

        assert(source == u->health_check_timeout_event_source);

        /* Every connection has a timeout of HEALTH_CHECK_TIMEOUT_USEC, hence health_check_reply() normally
         * was called for every backend by now. sd-varlink does not call health_check_reply() if it fails to
         * allocate memory while it handles a timeout or a disconnect. The check would never finish then. */
        log_unit_warning(u, "Health check did not finish in time, ignoring the backends that did not reply.");

        u->health_check_links = set_free(u->health_check_links);
        unit_health_check_finish(u);

        return 0;
}

void unit_health_check_start(Unit *u, bool periodic) {
        int r;

        assert(u);

        if (periodic)
                u->health_check_periodic = true;

        /* If a check is already in progress, its result is used for the new request too. */
        if (unit_health_check_is_running(u))
                return;

        u->health_check_result = HEALTH_DONT_KNOW;

        r = unit_health_check_connect_all(u);
        if (r < 0 && r != -ENOENT)
                log_unit_full_errno(u, unit_health_check_log_level(u), r,
                                    "Failed to enumerate health check backends, ignoring: %m");

        if (!unit_health_check_is_running(u)) {
                unit_health_check_finish(u);
                return;
        }

        r = event_reset_time_relative(
                        u->manager->event,
                        &u->health_check_timeout_event_source,
                        CLOCK_MONOTONIC,
                        HEALTH_CHECK_TIMEOUT_USEC + HEALTH_CHECK_TIMEOUT_GRACE_USEC, /* accuracy= */ 0,
                        unit_health_check_dispatch_timeout, u,
                        EVENT_PRIORITY_IPC,
                        "unit-health-check-timeout",
                        /* force_reset= */ true);
        if (r < 0)
                log_unit_warning_errno(u, r, "Failed to install health check timeout, ignoring: %m");
}

void unit_health_check_reset(Unit *u) {
        assert(u);

        u->health_state = _HEALTH_STATE_INVALID;
        u->health_state_timestamp = DUAL_TIMESTAMP_NULL;

        if (!unit_health_check_is_running(u))
                return;

        /* The running check was started for the previous invocation of the unit. Its result must neither
         * be stored nor be sent to the clients that wait for it. A new check cannot be started here,
         * because the commands of the new invocation did not run yet, and the backends would check a unit
         * that is not up. The clients get an error and can repeat the request. */
        u->health_check_timeout_event_source = sd_event_source_disable_unref(u->health_check_timeout_event_source);
        u->health_check_links = set_free(u->health_check_links);
        u->health_check_periodic = false;

        bus_unit_send_pending_health_check_messages(u, _HEALTH_STATE_INVALID, /* started= */ true);

        /* unit_may_gc() keeps the unit loaded while a health check runs. */
        unit_add_to_gc_queue(u);
}

void unit_health_check_done(Unit *u) {
        assert(u);

        u->health_check_timeout_event_source = sd_event_source_disable_unref(u->health_check_timeout_event_source);
        u->health_check_links = set_free(u->health_check_links);
        u->health_check_periodic = false;

        bus_unit_send_pending_health_check_messages(u, _HEALTH_STATE_INVALID, /* started= */ false);
}
