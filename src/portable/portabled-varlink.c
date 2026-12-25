/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "bus-error.h"
#include "constants.h"
#include "errno-util.h"
#include "json-util.h"
#include "list.h"
#include "log.h"
#include "os-util.h"
#include "path-util.h"
#include "portable.h"
#include "portabled.h"
#include "portabled-varlink.h"
#include "runtime-scope.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"
#include "unit-name.h"
#include "varlink-io.systemd.SysUpdate.Notify.h"
#include "varlink-util.h"

#define SERVICE_MANAGER_VARLINK_ADDRESS "/run/systemd/io.systemd.Manager"

/* The service manager accepts a limited number of connections per user, 128 by default. Other clients that
 * run as the same user need connections as well. */
#define UNIT_JOB_CONNECTIONS_MAX 16U

/* A UnitJob is one io.systemd.Unit.EnqueueJob() call. The service manager only reports the end of a job to a
 * call that names a single unit, and a connection is busy until such a call is answered, hence each running
 * job has a connection of its own. "link" is NULL as long as the call is not sent, because
 * UNIT_JOB_CONNECTIONS_MAX connections are in use. */
typedef struct UnitJob {
        UpdateNotification *notification;
        sd_varlink *link;
        char *unit;
        const char *type;

        LIST_FIELDS(struct UnitJob, jobs);
} UnitJob;

/* An UpdateNotification exists from the time images were reattached for an OnCompletedUpdate() call until
 * the service manager finished the jobs that stop and restart the units of the images. The call is answered
 * when the object is freed. "link" is NULL if the caller disconnected in the meantime. */
struct UpdateNotification {
        Manager *manager;
        sd_varlink *link;

        /* The connections to the service manager for the io.systemd.Manager.Reload() call and for the
         * io.systemd.Unit.List() call */
        sd_varlink *reload_link;
        sd_varlink *list_link;
        bool reloading;
        bool listing;

        /* The units whose unit file was removed are stopped. The units whose unit file was replaced are
         * restarted if they are running. */
        char **stop_units;
        char **restart_units;

        /* The jobs whose call is not sent yet, and the jobs the service manager did not finish yet */
        LIST_HEAD(UnitJob, queued_jobs);
        LIST_HEAD(UnitJob, running_jobs);

        /* The first error that occurred. It is returned to the caller after all jobs finished. */
        int ret;

        LIST_FIELDS(struct UpdateNotification, notifications);
};

static UnitJob* unit_job_free(UnitJob *j) {
        if (!j)
                return NULL;

        UpdateNotification *n = ASSERT_PTR(j->notification);

        if (j->link) {
                assert(n->manager->n_unit_job_connections > 0);
                n->manager->n_unit_job_connections--;

                LIST_REMOVE(jobs, n->running_jobs, j);
                sd_varlink_close_unref(j->link);
        } else
                LIST_REMOVE(jobs, n->queued_jobs, j);

        free(j->unit);

        return mfree(j);
}

static UpdateNotification* update_notification_free(UpdateNotification *n) {
        if (!n)
                return NULL;

        if (n->manager)
                LIST_REMOVE(notifications, n->manager->notifications, n);

        while (n->queued_jobs)
                unit_job_free(n->queued_jobs);
        while (n->running_jobs)
                unit_job_free(n->running_jobs);

        sd_varlink_close_unref(n->reload_link);
        sd_varlink_close_unref(n->list_link);

        strv_free(n->stop_units);
        strv_free(n->restart_units);

        sd_varlink_unref(n->link);

        return mfree(n);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(UpdateNotification*, update_notification_free);

static void update_notification_finish(UpdateNotification *n) {
        int r;

        assert(n);

        if (n->link) {
                if (n->ret < 0)
                        r = sd_varlink_error_errno(n->link, n->ret);
                else
                        r = sd_varlink_reply(n->link, /* parameters= */ NULL);
                if (r < 0)
                        log_debug_errno(r, "Failed to reply to update notification, ignoring: %m");
        }

        update_notification_free(n);
}

static int connect_service_manager(Manager *m, sd_varlink_reply_t callback, void *userdata, sd_varlink **ret) {
        _cleanup_(sd_varlink_close_unrefp) sd_varlink *link = NULL;
        int r;

        assert(m);
        assert(callback);
        assert(ret);

        r = sd_varlink_connect_address(&link, SERVICE_MANAGER_VARLINK_ADDRESS);
        if (r < 0)
                return r;

        r = sd_varlink_attach_event(link, m->event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                return r;

        r = sd_varlink_bind_reply(link, callback);
        if (r < 0)
                return r;

        (void) sd_varlink_set_userdata(link, userdata);

        *ret = TAKE_PTR(link);
        return 0;
}

static void manager_dispatch_unit_jobs(Manager *m);

static int job_reply(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        UnitJob *j = ASSERT_PTR(userdata);
        UpdateNotification *n = ASSERT_PTR(j->notification);
        Manager *m = ASSERT_PTR(n->manager);

        /* The service manager sends the job each time its state changes. The last reply contains the
         * result. */
        if (FLAGS_SET(flags, SD_VARLINK_REPLY_CONTINUES))
                return 0;

        if (streq_ptr(error_id, "io.systemd.Unit.OnlyByDependency"))
                /* An image may contain units that refuse a manual start or stop on purpose. */
                log_debug("Not enqueuing %s job for unit '%s', it may be requested by dependency only.", j->type, j->unit);
        else if (streq_ptr(error_id, "io.systemd.Unit.NoSuchUnit") && streq(j->type, "stop"))
                /* A unit whose unit file was removed is not loaded if it was not running. */
                log_debug("Unit '%s' is not loaded, not stopping it.", j->unit);
        else if (streq_ptr(error_id, "io.systemd.Unit.AlreadyBeingWatched"))
                /* The job is enqueued, but it was merged into a job that reports to another client. */
                log_warning("Enqueued %s job for unit '%s', but cannot wait for it, because another client does.", j->type, j->unit);
        else if (error_id)
                RET_GATHER(n->ret,
                           log_error_errno(sd_varlink_error_to_errno(error_id, parameters),
                                           "Failed to enqueue %s job for unit '%s': %s", j->type, j->unit, error_id));
        else {
                const char *result = sd_json_variant_string(
                                sd_json_variant_by_key(sd_json_variant_by_key(parameters, "job"), "Result"));

                if (!STRPTR_IN_SET(result, "done", "skipped")) {
                        log_error("The %s job for unit '%s' finished with result '%s'.", j->type, j->unit, strna(result));
                        RET_GATHER(n->ret, -EIO);
                }
        }

        unit_job_free(j);
        manager_dispatch_unit_jobs(m);
        return 0;
}

static int unit_job_start(UnitJob *j) {
        _cleanup_(sd_varlink_close_unrefp) sd_varlink *link = NULL;
        UpdateNotification *n = ASSERT_PTR(ASSERT_PTR(j)->notification);
        int r;

        assert(!j->link);

        r = connect_service_manager(n->manager, job_reply, j, &link);
        if (r < 0)
                return log_error_errno(r, "Failed to connect to the service manager: %m");

        /* A job may run for longer than the default timeout of a method call. */
        r = sd_varlink_set_relative_timeout(link, USEC_INFINITY);
        if (r < 0)
                return log_error_errno(r, "Failed to disable the timeout of the method call: %m");

        r = sd_varlink_observebo(
                        link,
                        "io.systemd.Unit.EnqueueJob",
                        SD_JSON_BUILD_PAIR_STRV("names", STRV_MAKE(j->unit)),
                        SD_JSON_BUILD_PAIR_STRING("jobType", j->type),
                        SD_JSON_BUILD_PAIR_STRING("mode", "replace"),
                        SD_JSON_BUILD_PAIR_BOOLEAN("notifyJobChanges", true));
        if (r < 0)
                return log_error_errno(r, "Failed to enqueue %s job for unit '%s': %m", j->type, j->unit);

        LIST_REMOVE(jobs, n->queued_jobs, j);
        j->link = TAKE_PTR(link);
        LIST_PREPEND(jobs, n->running_jobs, j);
        n->manager->n_unit_job_connections++;

        log_debug("Enqueued %s job for unit '%s'.", j->type, j->unit);
        return 0;
}

/* manager_dispatch_unit_jobs() sends the calls of the queued jobs as long as connections are available, and
 * answers the update notifications that have nothing left to wait for. It may free any update
 * notification. */
static void manager_dispatch_unit_jobs(Manager *m) {
        int r;

        assert(m);

        LIST_FOREACH(notifications, n, m->notifications) {
                while (n->queued_jobs && m->n_unit_job_connections < UNIT_JOB_CONNECTIONS_MAX) {
                        UnitJob *j = n->queued_jobs;

                        /* A failure for one unit does not affect the other units. */
                        r = unit_job_start(j);
                        if (r < 0) {
                                RET_GATHER(n->ret, r);
                                unit_job_free(j);
                        }
                }

                if (!n->reloading && !n->listing && !n->queued_jobs && !n->running_jobs)
                        update_notification_finish(n);
        }
}

static int update_notification_queue_job(UpdateNotification *n, const char *unit, const char *type) {
        _cleanup_free_ char *u = NULL;
        UnitJob *j;

        assert(n);
        assert(unit);
        assert(type);

        u = strdup(unit);
        if (!u)
                return log_oom();

        j = new(UnitJob, 1);
        if (!j)
                return log_oom();

        *j = (UnitJob) {
                .notification = n,
                .unit = TAKE_PTR(u),
                .type = type,
        };

        LIST_PREPEND(jobs, n->queued_jobs, j);
        return 0;
}

static int update_notification_queue_jobs(UpdateNotification *n, char **units, const char *type) {
        int ret = 0;

        assert(n);
        assert(type);

        /* The jobs for the instances of a template unit are queued by list_reply(). */
        STRV_FOREACH(unit, units)
                if (!unit_name_is_valid(*unit, UNIT_NAME_TEMPLATE))
                        RET_GATHER(ret, update_notification_queue_job(n, *unit, type));

        return ret;
}

static int extend_with_instance_patterns(char ***patterns, char **units) {
        int r;

        assert(patterns);

        STRV_FOREACH(unit, units) {
                _cleanup_free_ char *pattern = NULL;

                if (!unit_name_is_valid(*unit, UNIT_NAME_TEMPLATE))
                        continue;

                r = unit_name_replace_instance_full(*unit, "*", /* accept_glob= */ true, &pattern);
                if (r < 0)
                        return r;

                r = strv_consume(patterns, TAKE_PTR(pattern));
                if (r < 0)
                        return r;
        }

        return 0;
}

/* A template unit has no state of its own. Its running instances still use the old unit file and the old
 * image, hence a job is queued for each of them. */
static int list_reply(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        UpdateNotification *n = ASSERT_PTR(userdata);
        const char *id, *state;
        int r;

        if (error_id) {
                /* The service manager returns io.systemd.Unit.NoSuchUnit if no instance is loaded. */
                if (!streq(error_id, "io.systemd.Unit.NoSuchUnit"))
                        RET_GATHER(n->ret,
                                   log_error_errno(sd_varlink_error_to_errno(error_id, parameters),
                                                   "Failed to list the units of the service manager: %s", error_id));
                n->listing = false;
                manager_dispatch_unit_jobs(n->manager);
                return 0;
        }

        id = sd_json_variant_string(sd_json_variant_by_key(sd_json_variant_by_key(parameters, "context"), "ID"));
        state = sd_json_variant_string(sd_json_variant_by_key(sd_json_variant_by_key(parameters, "runtime"), "ActiveState"));

        /* The service manager treats a unit in one of the listed states as running or about to run. */
        if (id && unit_name_is_valid(id, UNIT_NAME_INSTANCE) &&
            STRPTR_IN_SET(state, "active", "activating", "reloading", "refreshing")) {
                _cleanup_free_ char *template = NULL;

                r = unit_name_template(id, &template);
                if (r < 0)
                        RET_GATHER(n->ret, log_error_errno(r, "Failed to determine the template of unit '%s': %m", id));
                else if (strv_contains(n->stop_units, template))
                        RET_GATHER(n->ret, update_notification_queue_job(n, id, "stop"));
                else if (strv_contains(n->restart_units, template))
                        RET_GATHER(n->ret, update_notification_queue_job(n, id, "try_restart"));
        }

        if (!FLAGS_SET(flags, SD_VARLINK_REPLY_CONTINUES))
                n->listing = false;

        manager_dispatch_unit_jobs(n->manager);
        return 0;
}

static int update_notification_list_instances(UpdateNotification *n) {
        _cleanup_strv_free_ char **patterns = NULL;
        int r;

        assert(n);

        r = extend_with_instance_patterns(&patterns, n->stop_units);
        if (r < 0)
                return log_error_errno(r, "Failed to build the patterns for the instances of the template units: %m");

        r = extend_with_instance_patterns(&patterns, n->restart_units);
        if (r < 0)
                return log_error_errno(r, "Failed to build the patterns for the instances of the template units: %m");

        if (strv_isempty(patterns))
                return 0;

        r = connect_service_manager(n->manager, list_reply, n, &n->list_link);
        if (r < 0)
                return log_error_errno(r, "Failed to connect to the service manager: %m");

        r = sd_varlink_observebo(
                        n->list_link,
                        "io.systemd.Unit.List",
                        SD_JSON_BUILD_PAIR_STRV("namePatterns", patterns));
        if (r < 0)
                return log_error_errno(r, "Failed to list the units of the service manager: %m");

        n->listing = true;
        return 0;
}

static int reload_reply(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        UpdateNotification *n = ASSERT_PTR(userdata);

        n->reloading = false;

        /* Without a reload the service manager would restart the units from the old unit files. */
        if (error_id) {
                RET_GATHER(n->ret,
                           log_error_errno(sd_varlink_error_to_errno(error_id, parameters),
                                           "Failed to reload the service manager: %s", error_id));
                update_notification_finish(n);
                return 0;
        }

        /* Units that are not running are not started, because the update happens at a time the
         * administrator did not choose. */
        RET_GATHER(n->ret, update_notification_queue_jobs(n, n->stop_units, "stop"));
        RET_GATHER(n->ret, update_notification_queue_jobs(n, n->restart_units, "try_restart"));

        RET_GATHER(n->ret, update_notification_list_instances(n));

        manager_dispatch_unit_jobs(n->manager);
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

        /* The connection is established before the first image is reattached, so that an unreachable
         * service manager is noticed before anything is changed. */
        r = connect_service_manager(m, reload_reply, n, &n->reload_link);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(n);
        return 0;
}

static int update_notification_reload(UpdateNotification *n) {
        int r;

        assert(n);

        r = sd_varlink_set_relative_timeout(n->reload_link, DAEMON_RELOAD_TIMEOUT_SEC);
        if (r < 0)
                return r;

        r = sd_varlink_invoke(n->reload_link, "io.systemd.Manager.Reload", /* parameters= */ NULL);
        if (r < 0)
                return r;

        n->reloading = true;
        return 0;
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

        /* A reattach replaces all units of the image, and can only apply one set of parameters to them. */
        if (a->parameters_differ)
                return log_warning_errno(SYNTHETIC_ERRNO(ENOTUNIQ),
                                         "The units of portable service image '%s' were attached with different parameters, not reattaching.",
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

/* path_is_version_of() checks if the file 'updated' is another version of the attached image 'image'. That
 * is the case if both are located in the same directory, have the same image name and are of the same type.
 * path_extract_image_name() removes the version that follows the first underscore, as in
 * "foobar_47.11.raw". The type check skips the files that accompany an image, such as "foo_2.verity" or
 * "foo_2.roothash" for "foo_2.raw". */
static int path_is_version_of(const char *updated, const char *image) {
        _cleanup_free_ char *dir = NULL, *name = NULL, *updated_dir = NULL, *updated_name = NULL;
        int r;

        assert(updated);
        assert(image);

        r = path_extract_directory(image, &dir);
        if (r < 0)
                return r;

        r = path_extract_image_name(image, &name);
        if (r < 0)
                return r;

        /* systemd-sysupdate also reports resources that are no images. A path without a directory or with
         * a file name that is not a valid image name cannot be a version of the image. */
        r = path_extract_directory(updated, &updated_dir);
        if (IN_SET(r, -EDESTADDRREQ, -EADDRNOTAVAIL, -EINVAL))
                return false;
        if (r < 0)
                return r;

        r = path_extract_image_name(updated, &updated_name);
        if (IN_SET(r, -EADDRNOTAVAIL, -EINVAL))
                return false;
        if (r < 0)
                return r;

        if (!path_equal(dir, updated_dir) || !streq(name, updated_name))
                return false;

        if (endswith(image, ".raw"))
                return !!endswith(updated, ".raw");

        r = is_dir(updated, /* follow= */ true);
        if (r == -ENOENT)
                return false;

        return r;
}

static int find_updated_version(char **updated, const char *image, const char **ret) {
        int r;

        assert(image);
        assert(ret);

        STRV_FOREACH(u, updated) {
                r = path_is_version_of(*u, image);
                if (r < 0)
                        return r;
                if (r > 0) {
                        *ret = *u;
                        return 1;
                }
        }

        *ret = NULL;
        return 0;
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

                r = find_updated_version(updated, *image, &u);
                if (r < 0)
                        return r;
                if (r == 0)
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
        size_t n = 0;
        int r;

        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                UpdatedResource resource = {};

                r = sd_json_dispatch(i, dispatch_table, flags, &resource);
                if (r < 0)
                        return r;

                /* A resource that is not installed in the file system has no path. */
                if (!resource.path)
                        continue;

                r = strv_extend_with_size(&l, &n, resource.path);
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
        size_t n_attachments = 0, n_updated = 0;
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

        /* All attachments are checked before the first image is reattached. A failure of a check hence
         * returns before anything is changed, and no reattached image is left with units that still run
         * from the old version. The attachments to update are moved to the front of the array. */
        FOREACH_ARRAY(a, attachments, n_attachments) {
                r = attachment_apply_update(*a, updated);
                if (r < 0)
                        return log_error_errno(r, "Failed to look for updated versions of the attached portable service images: %m");
                if (r == 0)
                        continue;

                SWAP_TWO(attachments[n_updated], *a);
                n_updated++;
        }

        if (n_updated == 0)
                return sd_varlink_reply(link, /* parameters= */ NULL);

        r = update_notification_new(m, link, &n);
        if (r < 0)
                return log_error_errno(r, "Failed to connect to the service manager: %m");

        FOREACH_ARRAY(a, attachments, n_updated) {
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

        /* The images are reattached already. The units are still stopped and restarted if the caller
         * disconnects, only the reply is skipped. */
        LIST_FOREACH(notifications, n, m->notifications)
                if (n->link == link) {
                        n->link = sd_varlink_unref(n->link);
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
