/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>

#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "dbus-unit.h"
#include "fd-util.h"
#include "fs-util.h"
#include "health-check.h"
#include "json-util.h"
#include "manager.h"
#include "path-util.h"
#include "ratelimit.h"
#include "recurse-dir.h"
#include "set.h"
#include "socket-util.h"
#include "string-util.h"
#include "unit.h"

/* The service manager keeps one connection per backend open while a check runs. The limit bounds the number
 * of file descriptors a single check uses. */
#define HEALTH_CHECK_BACKENDS_MAX 64U

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                health_check_link_hash_ops,
                void,
                trivial_hash_func,
                trivial_compare_func,
                sd_varlink,
                sd_varlink_close_unref);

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

        u->health_check_periodic = false;
        dual_timestamp_now(&u->health_state_timestamp);

        if (u->health_state != state) {
                u->health_state = state;
                unit_add_to_dbus_queue(u);
        }

        /* unit_may_gc() keeps the unit loaded while a health check runs. */
        unit_add_to_gc_queue(u);

        log_unit_debug(u, "Health check finished, result is '%s'.", health_state_to_string(state));

        bus_unit_send_pending_health_check_messages(u, /* canceled= */ false);

        if (periodic && UNIT_VTABLE(u)->notify_health_check)
                UNIT_VTABLE(u)->notify_health_check(u, state);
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
                        log_unit_warning(u, "Health check backend '%s' reported bad health%s%s",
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

static int unit_health_check_connect(Unit *u, int dir_fd, const char *name) {
        int r;

        assert(u);
        assert(dir_fd >= 0);
        assert(name);

        _cleanup_close_ int socket_fd = socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
        if (socket_fd < 0)
                return -errno;

        r = connect_unix_path(socket_fd, dir_fd, name);
        if (r < 0)
                return r;

        _cleanup_(sd_varlink_close_unrefp) sd_varlink *link = NULL;
        r = sd_varlink_connect_fd(&link, socket_fd);
        if (r < 0)
                return r;

        TAKE_FD(socket_fd);

        sd_varlink_set_userdata(link, u);

        r = sd_varlink_set_description(link, name);
        if (r < 0)
                return r;

        r = sd_varlink_attach_event(link, u->manager->event, EVENT_PRIORITY_IPC);
        if (r < 0)
                return r;

        r = sd_varlink_bind_reply(link, health_check_reply);
        if (r < 0)
                return r;

        r = sd_varlink_set_relative_timeout(link, HEALTH_CHECK_TIMEOUT_USEC);
        if (r < 0)
                return r;

        r = sd_varlink_invokebo(
                        link,
                        "io.systemd.HealthCheck.CheckHealth",
                        SD_JSON_BUILD_PAIR_STRING("unit", u->id));
        if (r < 0)
                return r;

        r = set_ensure_consume(&u->health_check_links, &health_check_link_hash_ops, TAKE_PTR(link));
        if (r < 0)
                return r;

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

        _cleanup_close_ int dir_fd = xopenat(AT_FDCWD, path, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (dir_fd < 0)
                return dir_fd;

        _cleanup_free_ DirectoryEntries *dentries = NULL;
        r = readdir_all(dir_fd, RECURSE_DIR_IGNORE_DOT|RECURSE_DIR_MUST_BE_SOCKET|RECURSE_DIR_MUST_BE_SYMLINK, &dentries);
        if (r < 0)
                return r;

        FOREACH_ARRAY(i, dentries->entries, dentries->n_entries) {
                const char *name = (*i)->d_name;

                if (set_size(u->health_check_links) >= HEALTH_CHECK_BACKENDS_MAX) {
                        log_unit_warning(u, "Too many health check backends in '%s', ignoring '%s'.", path, name);
                        continue;
                }

                r = unit_health_check_connect(u, dir_fd, name);
                if (r < 0)
                        log_unit_full_errno(u, unit_health_check_log_level(u), r,
                                            "Failed to contact health check backend '%s', ignoring its result: %m", name);
        }

        return 0;
}

bool unit_health_check_is_running(Unit *u) {
        assert(u);

        return !set_isempty(u->health_check_links);
}

static void unit_health_check_prune(Unit *u) {
        sd_varlink *link;

        assert(u);

        /* sd-varlink does not call health_check_reply() if it fails to allocate memory while it handles a
         * timeout or a disconnect. The connection is closed then, and its result is never reported. */
        SET_FOREACH(link, u->health_check_links)
                if (sd_varlink_is_connected(link) <= 0) {
                        assert_se(set_remove(u->health_check_links, link) == link);
                        sd_varlink_close_unref(link);
                }
}

void unit_health_check_abort(Unit *u) {
        assert(u);

        if (!unit_health_check_is_running(u))
                return;

        /* The backends that did not reply yet count as "dont-know". */
        set_clear(u->health_check_links);
        u->health_check_periodic = false;
        unit_health_check_finish(u);
}

void unit_health_check_start(Unit *u, bool periodic) {
        int r;

        assert(u);

        if (periodic)
                u->health_check_periodic = true;

        /* If a check is already in progress, its result is used for the new request too. */
        if (unit_health_check_is_running(u)) {
                unit_health_check_prune(u);

                if (!unit_health_check_is_running(u))
                        unit_health_check_finish(u);

                return;
        }

        u->health_check_result = HEALTH_DONT_KNOW;

        r = unit_health_check_connect_all(u);
        if (r < 0 && r != -ENOENT)
                log_unit_warning_errno(u, r, "Failed to enumerate health check backends, ignoring: %m");

        if (!unit_health_check_is_running(u))
                unit_health_check_finish(u);
}

void unit_health_check_done(Unit *u) {
        assert(u);

        u->health_check_links = set_free(u->health_check_links);
        u->health_check_periodic = false;

        bus_unit_send_pending_health_check_messages(u, /* canceled= */ true);
}
