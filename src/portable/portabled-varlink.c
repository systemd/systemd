/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "bus-error.h"
#include "bus-locator.h"
#include "bus-unit-util.h"
#include "bus-util.h"
#include "constants.h"
#include "errno-util.h"
#include "json-util.h"
#include "list.h"
#include "log.h"
#include "path-util.h"
#include "portable.h"
#include "portabled.h"
#include "portabled-varlink.h"
#include "runtime-scope.h"
#include "set.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "unit-name.h"
#include "varlink-io.systemd.SysUpdate.Notify.h"
#include "varlink-util.h"

/* An UpdateNotification exists from the time images were reattached for an OnCompletedUpdate() call until
 * the service manager finished the jobs that stop and restart the units of the images. The call is answered
 * when the object is freed. */
typedef struct UpdateNotification {
        Manager *manager;
        sd_varlink *link;

        sd_bus_slot *slot_reload;
        sd_bus_slot *slot_job_removed;

        /* The units whose unit file was removed are stopped. The units whose unit file was replaced are
         * restarted if they are running. */
        char **stop_units;
        char **restart_units;

        /* The bus object paths of the jobs that are not finished yet */
        Set *jobs;

        /* The first error that occurred. It is returned to the caller after all jobs finished. */
        int ret;

        LIST_FIELDS(struct UpdateNotification, notifications);
} UpdateNotification;

static UpdateNotification* update_notification_free(UpdateNotification *n) {
        if (!n)
                return NULL;

        if (n->manager)
                LIST_REMOVE(notifications, n->manager->notifications, n);

        sd_bus_slot_unref(n->slot_reload);
        sd_bus_slot_unref(n->slot_job_removed);

        strv_free(n->stop_units);
        strv_free(n->restart_units);
        set_free(n->jobs);

        sd_varlink_unref(n->link);

        return mfree(n);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(UpdateNotification*, update_notification_free);

static int update_notification_finish(UpdateNotification *n) {
        int r;

        assert(n);

        if (n->ret < 0)
                r = sd_varlink_error_errno(n->link, n->ret);
        else
                r = sd_varlink_reply(n->link, /* parameters= */ NULL);
        if (r < 0)
                log_debug_errno(r, "Failed to reply to update notification, ignoring: %m");

        update_notification_free(n);
        return 0;
}

static int match_job_removed(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        UpdateNotification *n = ASSERT_PTR(userdata);
        _cleanup_free_ char *job = NULL;
        const char *path, *unit, *result;
        int r;

        assert(m);

        r = sd_bus_message_read(m, "uoss", /* id= */ NULL, &path, &unit, &result);
        if (r < 0) {
                bus_log_parse_error(r);
                return 0;
        }

        job = set_remove(n->jobs, path);
        if (!job)
                return 0;

        if (!STR_IN_SET(result, "done", "skipped")) {
                log_error("Job for unit '%s' finished with result '%s'.", unit, result);
                RET_GATHER(n->ret, -EIO);
        }

        if (set_isempty(n->jobs))
                return update_notification_finish(n);

        return 0;
}

static int update_notification_queue_job(UpdateNotification *n, const char *unit, const char *method) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        const char *job;
        int r;

        assert(n);
        assert(unit);
        assert(method);

        r = bus_call_method(n->manager->bus, bus_systemd_mgr, method, &error, &reply, "ss", unit, "replace");
        if (r < 0)
                return log_error_errno(r, "Failed to call %s() for unit '%s': %s", method, unit, bus_error_message(&error, r));

        r = sd_bus_message_read(reply, "o", &job);
        if (r < 0)
                return bus_log_parse_error(r);

        r = set_put_strdup(&n->jobs, job);
        if (r < 0)
                return log_oom();

        log_debug("Queued job %s for unit '%s'.", job, unit);
        return 0;
}

/* A template unit has no state of its own. Its running instances still use the old unit file and the old
 * image, hence the job is queued for each of them. */
static int update_notification_queue_instance_jobs(UpdateNotification *n, const char *template, const char *method) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_free_ char *pattern = NULL;
        const char *at;
        int r, ret = 0;

        assert(n);
        assert(template);
        assert(method);

        at = ASSERT_PTR(strchr(template, '@'));
        pattern = strjoin(strndupa_safe(template, at - template + 1), "*", at + 1);
        if (!pattern)
                return log_oom();

        r = bus_message_new_method_call(n->manager->bus, &m, bus_systemd_mgr, "ListUnitsByPatterns");
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, STRV_MAKE("active", "activating", "reloading"));
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, STRV_MAKE(pattern));
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(n->manager->bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "Failed to list the instances of unit '%s': %s", template, bus_error_message(&error, r));

        r = sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "(ssssssouso)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                UnitInfo u;

                r = bus_parse_unit_info(reply, &u);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                RET_GATHER(ret, update_notification_queue_job(n, u.id, method));
        }

        return ret;
}

static int update_notification_queue_jobs(UpdateNotification *n, char **units, const char *method) {
        int ret = 0;

        assert(n);
        assert(method);

        /* A failure for one unit does not affect the other units. */
        STRV_FOREACH(unit, units)
                if (unit_name_is_valid(*unit, UNIT_NAME_TEMPLATE))
                        RET_GATHER(ret, update_notification_queue_instance_jobs(n, *unit, method));
                else
                        RET_GATHER(ret, update_notification_queue_job(n, *unit, method));

        return ret;
}

static int reload_callback(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        UpdateNotification *n = ASSERT_PTR(userdata);
        const sd_bus_error *e;

        assert(m);

        n->slot_reload = sd_bus_slot_unref(n->slot_reload);

        /* Without a reload the service manager would restart the units from the old unit files. */
        e = sd_bus_message_get_error(m);
        if (e) {
                RET_GATHER(n->ret, log_error_errno(sd_bus_error_get_errno(e), "Failed to reload the service manager: %s", bus_error_message(e, 0)));
                return update_notification_finish(n);
        }

        /* Units that are not running are not started, because the update happens at a time the
         * administrator did not choose. */
        RET_GATHER(n->ret, update_notification_queue_jobs(n, n->stop_units, "StopUnit"));
        RET_GATHER(n->ret, update_notification_queue_jobs(n, n->restart_units, "TryRestartUnit"));

        if (set_isempty(n->jobs))
                return update_notification_finish(n);

        return 0;
}

static int update_notification_new(Manager *m, sd_varlink *link, UpdateNotification **ret) {
        _cleanup_(update_notification_freep) UpdateNotification *n = NULL;
        int r;

        assert(m);
        assert(link);
        assert(ret);

        n = new(UpdateNotification, 1);
        if (!n)
                return -ENOMEM;

        *n = (UpdateNotification) {
                .link = sd_varlink_ref(link),
        };

        /* The service manager sends JobRemoved to the client that queued the job. The match is installed
         * before the first job is queued, so that no signal is missed. */
        r = sd_bus_match_signal_async(
                        m->bus,
                        &n->slot_job_removed,
                        bus_systemd_mgr->destination,
                        bus_systemd_mgr->path,
                        bus_systemd_mgr->interface,
                        "JobRemoved",
                        match_job_removed, /* install_callback= */ NULL, n);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(n);
        return 0;
}

static int update_notification_reload(UpdateNotification *n) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        int r;

        assert(n);

        r = bus_message_new_method_call(n->manager->bus, &m, bus_systemd_mgr, "Reload");
        if (r < 0)
                return r;

        return sd_bus_call_async(n->manager->bus, &n->slot_reload, m, reload_callback, n, DAEMON_RELOAD_TIMEOUT_SEC);
}

static const char* change_unit_name(const PortableChange *change) {
        const char *name;

        assert(change);

        /* The changes also list drop-ins, directories and image symlinks. */
        name = last_path_component(change->path);
        return unit_name_is_valid(name, UNIT_NAME_ANY) ? name : NULL;
}

static bool changes_contain_unit(const PortableChange *changes, size_t n_changes, const char *unit) {
        assert(changes || n_changes == 0);
        assert(unit);

        FOREACH_ARRAY(c, changes, n_changes)
                if (IN_SET(c->type_or_errno, PORTABLE_COPY, PORTABLE_SYMLINK) && streq_ptr(change_unit_name(c), unit))
                        return true;

        return false;
}

static int update_notification_reattach(UpdateNotification *n, Manager *m, const PortableAttachment *a) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        PortableChange *changes_attached = NULL, *changes_detached = NULL;
        size_t n_changes_attached = 0, n_changes_detached = 0;
        int r;

        assert(n);
        assert(m);
        assert(a);
        assert(!strv_isempty(a->images));

        CLEANUP_ARRAY(changes_attached, n_changes_attached, portable_changes_free);
        CLEANUP_ARRAY(changes_detached, n_changes_detached, portable_changes_free);

        /* Without the recorded parameters a reattach could change the profile, the selected units or the
         * protection of the image. */
        if (!a->has_parameters)
                return log_warning_errno(SYNTHETIC_ERRNO(ENODATA),
                                         "Portable service image '%s' was attached by a version of systemd-portabled that did not record the attach parameters, not reattaching. Reattach it manually once.",
                                         a->images[0]);

        log_info("Reattaching portable service image '%s' after update.", a->images[0]);

        r = portable_attach(
                        m->runtime_scope,
                        m->bus,
                        a->images[0],
                        a->matches,
                        a->profile,
                        strv_skip(a->images, 1),
                        /* image_policy= */ NULL,
                        a->flags | PORTABLE_REATTACH,
                        &changes_attached,
                        &n_changes_attached,
                        &changes_detached,
                        &n_changes_detached,
                        &error);
        if (r < 0)
                return log_error_errno(r, "Failed to reattach portable service image '%s': %s", a->images[0], bus_error_message(&error, r));

        FOREACH_ARRAY(c, changes_detached, n_changes_detached) {
                const char *unit;

                if (c->type_or_errno != PORTABLE_UNLINK)
                        continue;

                unit = change_unit_name(c);
                if (!unit || changes_contain_unit(changes_attached, n_changes_attached, unit))
                        continue;

                r = strv_extend(&n->stop_units, unit);
                if (r < 0)
                        return log_oom();
        }

        FOREACH_ARRAY(c, changes_attached, n_changes_attached) {
                const char *unit;

                if (!IN_SET(c->type_or_errno, PORTABLE_COPY, PORTABLE_SYMLINK))
                        continue;

                unit = change_unit_name(c);
                if (!unit)
                        continue;

                r = strv_extend(&n->restart_units, unit);
                if (r < 0)
                        return log_oom();
        }

        return 1;
}

/* image_name_prefix() returns the name of an image file without its version and its suffix. The version
 * follows the first underscore, as in "foobar_47.11.raw". */
static int image_name_prefix(const char *path, char **ret) {
        _cleanup_free_ char *filename = NULL;
        const char *e;
        char *prefix;
        int r;

        assert(path);
        assert(ret);

        r = path_extract_filename(path, &filename);
        if (r < 0)
                return r;

        e = strchr(filename, '_') ?: endswith(filename, ".raw") ?: strchr(filename, 0);
        if (e == filename)
                return -EINVAL;

        prefix = strndup(filename, e - filename);
        if (!prefix)
                return -ENOMEM;

        *ret = prefix;
        return 0;
}

/* path_is_version_of() checks if the file 'updated' is another version of the attached image 'image'. That
 * is the case if both are located in the same directory, have the same name up to the first underscore and
 * are of the same type. The type check skips the files that accompany an image, such as "foo_2.verity" or
 * "foo_2.roothash" for "foo_2.raw". */
static bool path_is_version_of(const char *updated, const char *image) {
        _cleanup_free_ char *dir = NULL, *prefix = NULL, *updated_dir = NULL, *updated_prefix = NULL;

        assert(updated);
        assert(image);

        if (path_extract_directory(image, &dir) < 0 || image_name_prefix(image, &prefix) < 0)
                return false;

        if (path_extract_directory(updated, &updated_dir) < 0 || image_name_prefix(updated, &updated_prefix) < 0)
                return false;

        if (!path_equal(dir, updated_dir) || !streq(prefix, updated_prefix))
                return false;

        if (endswith(image, ".raw"))
                return endswith(updated, ".raw");

        return is_dir(updated, /* follow= */ true) > 0;
}

static const char* find_updated_version(char **updated, const char *image) {
        assert(image);

        STRV_FOREACH(u, updated)
                if (path_is_version_of(*u, image))
                        return *u;

        return NULL;
}

/* attachment_apply_update() replaces each image of the attachment that has another version in 'updated'. An
 * image that was updated in place has the same path as before, and counts as updated too. The base image
 * and its extension images can be updated in the same run, hence all images are checked. */
static int attachment_apply_update(PortableAttachment *a, char **updated) {
        bool changed = false;
        int r;

        assert(a);

        STRV_FOREACH(image, a->images) {
                const char *u;

                u = find_updated_version(updated, *image);
                if (!u)
                        continue;

                r = free_and_strdup(image, u);
                if (r < 0)
                        return r;

                changed = true;
        }

        return changed;
}

typedef struct UpdatedResource {
        const char *transfer;
        const char *path;
} UpdatedResource;

static int dispatch_resources(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "transfer", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(UpdatedResource, transfer), SD_JSON_MANDATORY },
                { "path",     SD_JSON_VARIANT_STRING, json_dispatch_const_path,      offsetof(UpdatedResource, path),     SD_JSON_NULLABLE  },
                {}
        };

        char ***updated = ASSERT_PTR(userdata);
        _cleanup_strv_free_ char **l = NULL;
        sd_json_variant *i;
        int r;

        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                UpdatedResource resource = {};

                r = sd_json_dispatch(i, dispatch_table, flags, &resource);
                if (r < 0)
                        return r;

                /* A resource that is not installed in the file system has no path. */
                if (!resource.path)
                        continue;

                r = strv_extend(&l, resource.path);
                if (r < 0)
                        return json_log_oom(variant, flags);
        }

        strv_free_and_replace(*updated, l);
        return 0;
}

static int vl_method_on_completed_update(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        /* systemd-sysupdate sends the notification for every kind of update. Only the installed paths are
         * evaluated here, the component and the version are not. */
        static const sd_json_dispatch_field dispatch_table[] = {
                { "component", SD_JSON_VARIANT_STRING, NULL,               0, SD_JSON_NULLABLE },
                { "version",   SD_JSON_VARIANT_STRING, NULL,               0, SD_JSON_NULLABLE },
                { "resources", SD_JSON_VARIANT_ARRAY,  dispatch_resources, 0, SD_JSON_NULLABLE },
                {}
        };

        _cleanup_(update_notification_freep) UpdateNotification *n = NULL;
        Manager *m = ASSERT_PTR(userdata);
        _cleanup_strv_free_ char **updated = NULL;
        PortableAttachment **attachments = NULL;
        size_t n_attachments = 0;
        bool reattached = false;
        int r, ret = 0;

        assert(link);

        CLEANUP_ARRAY(attachments, n_attachments, portable_attachment_free_many);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &updated);
        if (r != 0)
                return r;

        if (strv_isempty(updated))
                return sd_varlink_reply(link, /* parameters= */ NULL);

        r = portable_list_attachments(m->runtime_scope, &attachments, &n_attachments);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate attached portable service images: %m");

        FOREACH_ARRAY(a, attachments, n_attachments) {
                r = attachment_apply_update(*a, updated);
                if (r < 0)
                        return log_oom();
                if (r == 0)
                        continue;

                if (!n) {
                        r = update_notification_new(m, link, &n);
                        if (r < 0)
                                return log_error_errno(r, "Failed to watch for finished jobs: %m");
                }

                /* A failure for one image does not affect the other images. Continue with them, and report
                 * the failure at the end. */
                r = update_notification_reattach(n, m, *a);
                if (r > 0)
                        reattached = true;
                else
                        RET_GATHER(ret, r);
        }

        if (!reattached) {
                if (ret < 0)
                        return ret;

                return sd_varlink_reply(link, /* parameters= */ NULL);
        }

        n->ret = ret;
        n->manager = m;
        LIST_PREPEND(notifications, m->notifications, n);

        r = update_notification_reload(n);
        if (r < 0)
                return log_error_errno(r, "Failed to reload the service manager: %m");

        /* The call is answered when the jobs finished. */
        TAKE_PTR(n);
        return 1;
}

static void vl_on_disconnect(sd_varlink_server *server, sd_varlink *link, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);

        assert(link);

        /* The jobs are not canceled if the caller disconnects, but nobody waits for their result anymore. */
        LIST_FOREACH(notifications, n, m->notifications)
                if (n->link == link) {
                        update_notification_free(n);
                        break;
                }
}

int manager_varlink_init(Manager *m) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *s = NULL;
        int r;

        assert(m);
        assert(!m->varlink_server);

        /* systemd-sysupdate only notifies the subscribers of the system. */
        if (m->runtime_scope != RUNTIME_SCOPE_SYSTEM)
                return 0;

        r = varlink_server_new(&s, SD_VARLINK_SERVER_ROOT_ONLY|SD_VARLINK_SERVER_INHERIT_USERDATA, m);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface(s, &vl_interface_io_systemd_SysUpdate_Notify);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interface: %m");

        r = sd_varlink_server_bind_method(s, "io.systemd.SysUpdate.Notify.OnCompletedUpdate", vl_method_on_completed_update);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink method: %m");

        r = sd_varlink_server_bind_disconnect(s, vl_on_disconnect);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink disconnect callback: %m");

        r = sd_varlink_server_attach_event(s, m->event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                return log_error_errno(r, "Failed to attach Varlink server to event loop: %m");

        /* The socket is only passed in if systemd-sysupdate-notify-portable.socket is enabled. */
        r = sd_varlink_server_listen_auto(s);
        if (r < 0)
                return log_error_errno(r, "Failed to bind to passed Varlink sockets: %m");

        m->varlink_server = TAKE_PTR(s);
        return 0;
}

void manager_varlink_done(Manager *m) {
        assert(m);

        while (m->notifications)
                update_notification_free(m->notifications);

        m->varlink_server = sd_varlink_server_unref(m->varlink_server);
}

bool manager_varlink_is_idle(Manager *m) {
        assert(m);

        return !m->notifications &&
                (!m->varlink_server || sd_varlink_server_current_connections(m->varlink_server) == 0);
}
