/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-bus.h"
#include "sd-event.h"
#include "sd-varlink.h"

#include "bus-common-errors.h"
#include "bus-polkit.h"
#include "bus-unit-util.h"
#include "cgroup-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "hashmap.h"
#include "log.h"
#include "login-util.h"
#include "logind.h"
#include "logind-dbus.h"
#include "logind-inhibit.h"
#include "logind-session.h"
#include "logind-shutdown.h"
#include "logind-user.h"
#include "os-util.h"
#include "pidref.h"
#include "process-util.h"
#include "special.h"
#include "string-util.h"
#include "strv.h"
#include "system-update-util.h"
#include "user-record.h"

int manager_have_multiple_sessions(
                Manager *m,
                uid_t uid) {

        Session *session;

        assert(m);

        /* Check for other users' sessions. Greeter sessions do not
         * count, and non-login sessions do not count either. */
        HASHMAP_FOREACH(session, m->sessions)
                if (SESSION_CLASS_IS_INHIBITOR_LIKE(session->class) &&
                    session->user->user_record->uid != uid)
                        return true;

        return false;
}

void log_shutdown_caller(const PidRef *caller, const char *method) {
        _cleanup_free_ char *comm = NULL, *unit = NULL;

        assert(method);

        if (!pidref_is_set(caller)) {
                return log_notice("%s requested from unknown client PID...", method);
        }

        (void) pidref_get_comm(caller, &comm);
        (void) cg_pidref_get_unit(caller, &unit);

        log_notice("%s requested from client PID " PID_FMT "%s%s%s%s%s%s...",
                   method, caller->pid,
                   comm ? " ('" : "", strempty(comm), comm ? "')" : "",
                   unit ? " (unit " : "", strempty(unit), unit ? ")" : "");
}

int manager_verify_shutdown_creds(
                Manager *m,
                sd_bus_message *message,
                sd_varlink *link,
                const HandleActionData *a,
                uint64_t flags,
                sd_bus_error *error) {

        bool multiple_sessions, blocked, interactive;
        _unused_ bool error_or_denial = false;
        Inhibitor *offending = NULL;
        uid_t uid;
        int r;

        assert(m);
        assert(a);
        assert(!!message != !!link); /* exactly one transport */
        assert(!link || !error); /* varlink doesn't use sd_bus_error */

        if (message) {
                _cleanup_(sd_bus_creds_unrefp) sd_bus_creds *creds = NULL;

                r = sd_bus_query_sender_creds(message, SD_BUS_CREDS_EUID, &creds);
                if (r < 0)
                        return r;

                r = sd_bus_creds_get_euid(creds, &uid);
                if (r < 0)
                        return r;
        } else {
                r = sd_varlink_get_peer_uid(link, &uid);
                if (r < 0)
                        return r;
        }

        r = manager_have_multiple_sessions(m, uid);
        if (r < 0)
                return r;

        multiple_sessions = r > 0;
        blocked = manager_is_inhibited(m, a->inhibit_what, /* since= */ NULL, /* flags= */ 0, uid, &offending);
        interactive = flags & SD_LOGIND_INTERACTIVE;

        if (multiple_sessions) {
                if (message)
                        r = bus_verify_polkit_async_full(
                                        message,
                                        a->polkit_action_multiple_sessions,
                                        /* details= */ NULL,
                                        /* good_user= */ UID_INVALID,
                                        interactive ? POLKIT_ALLOW_INTERACTIVE : 0,
                                        &m->polkit_registry,
                                        /* ret_admin= */ NULL,
                                        error);
                else
                        r = varlink_verify_polkit_async_full(
                                        link,
                                        m->bus,
                                        a->polkit_action_multiple_sessions,
                                        /* details= */ NULL,
                                        /* good_user= */ UID_INVALID,
                                        interactive ? POLKIT_ALLOW_INTERACTIVE : 0,
                                        &m->polkit_registry,
                                        /* ret_admin= */ NULL);

                if (r < 0) {
                        /* If we get -EBUSY, it means a polkit decision was made, but not for
                         * this action in particular. Assuming we are blocked on inhibitors,
                         * ignore that error and allow the decision to be revealed below. */
                        if (blocked && r == -EBUSY)
                                error_or_denial = true;
                        else
                                return r;
                }
                if (r == 0)
                        return 1; /* No authorization for now, but the async polkit stuff will call us again when it has it */
        }

        if (blocked) {
                PolkitFlags polkit_flags = 0;

                /* With a strong inhibitor, if the skip flag is not set, reject outright.
                 * With a weak inhibitor, if root is asking and the root flag is set, reject outright.
                 * All else, check polkit first. */
                if (!FLAGS_SET(flags, SD_LOGIND_SKIP_INHIBITORS) &&
                    (offending->mode != INHIBIT_BLOCK_WEAK ||
                     (uid == 0 && FLAGS_SET(flags, SD_LOGIND_ROOT_CHECK_INHIBITORS)))) {
                        if (link)
                                return sd_varlink_errorbo(
                                                link,
                                                "io.systemd.Shutdown.BlockedByInhibitor",
                                                SD_JSON_BUILD_PAIR_STRING("who", strempty(offending->who)),
                                                SD_JSON_BUILD_PAIR_STRING("why", strempty(offending->why)));
                        if (error)
                                return sd_bus_error_set(error, BUS_ERROR_BLOCKED_BY_INHIBITOR_LOCK,
                                                        "Operation denied due to active block inhibitor");
                        return -EACCES;
                }

                /* We want to always ask here, even for root, to only allow bypassing if explicitly allowed
                 * by polkit, unless a weak blocker is used, in which case it will be authorized. */
                if (offending->mode != INHIBIT_BLOCK_WEAK)
                        polkit_flags |= POLKIT_ALWAYS_QUERY;

                if (interactive)
                        polkit_flags |= POLKIT_ALLOW_INTERACTIVE;

                if (message)
                        r = bus_verify_polkit_async_full(
                                        message,
                                        a->polkit_action_ignore_inhibit,
                                        /* details= */ NULL,
                                        /* good_user= */ UID_INVALID,
                                        polkit_flags,
                                        &m->polkit_registry,
                                        /* ret_admin= */ NULL,
                                        error);
                else
                        r = varlink_verify_polkit_async_full(
                                        link,
                                        m->bus,
                                        a->polkit_action_ignore_inhibit,
                                        /* details= */ NULL,
                                        /* good_user= */ UID_INVALID,
                                        polkit_flags,
                                        &m->polkit_registry,
                                        /* ret_admin= */ NULL);

                if (r < 0)
                        return r;
                if (r == 0)
                        return 1; /* No authorization for now, but the async polkit stuff will call us again when it has it */
        }

        if (!multiple_sessions && !blocked) {
                if (message)
                        r = bus_verify_polkit_async_full(
                                        message,
                                        a->polkit_action,
                                        /* details= */ NULL,
                                        /* good_user= */ UID_INVALID,
                                        interactive ? POLKIT_ALLOW_INTERACTIVE : 0,
                                        &m->polkit_registry,
                                        /* ret_admin= */ NULL,
                                        error);
                else
                        r = varlink_verify_polkit_async_full(
                                        link,
                                        m->bus,
                                        a->polkit_action,
                                        /* details= */ NULL,
                                        /* good_user= */ UID_INVALID,
                                        interactive ? POLKIT_ALLOW_INTERACTIVE : 0,
                                        &m->polkit_registry,
                                        /* ret_admin= */ NULL);

                if (r < 0)
                        return r;
                if (r == 0)
                        return 1; /* No authorization for now, but the async polkit stuff will call us again when it has it */
        }

        /* If error_or_denial was set above, it means that a polkit denial or
         * error was deferred for a future call to bus_verify_polkit_async_full()
         * to catch. In any case, it also means that the payload guarded by
         * these polkit calls should never be executed, and hence we should
         * never reach this point. */
        assert(!error_or_denial);

        return 0;
}

void manager_reset_scheduled_shutdown(Manager *m) {
        assert(m);

        m->scheduled_shutdown_timeout_source = sd_event_source_disable_unref(m->scheduled_shutdown_timeout_source);
        m->wall_message_timeout_source = sd_event_source_disable_unref(m->wall_message_timeout_source);
        m->nologin_timeout_source = sd_event_source_disable_unref(m->nologin_timeout_source);

        m->scheduled_shutdown_action = _HANDLE_ACTION_INVALID;
        m->scheduled_shutdown_timeout = USEC_INFINITY;
        m->scheduled_shutdown_uid = UID_INVALID;
        m->scheduled_shutdown_tty = mfree(m->scheduled_shutdown_tty);
        m->shutdown_dry_run = false;

        if (m->unlink_nologin) {
                (void) unlink_or_warn("/run/nologin");
                m->unlink_nologin = false;
        }

        (void) unlink(SHUTDOWN_SCHEDULE_FILE);

        manager_send_changed(m, "ScheduledShutdown");
}

void manager_reset_offline_update(Manager *m, bool remove_trigger) {
        assert(m);

        if (remove_trigger && m->offline_update_armed)
                (void) unlink_or_warn(SYSTEM_UPDATE_TRIGGER_PATH);

        m->offline_update_armed = false;
        system_update_registration_done(&m->pending_offline_update);
}

static bool offline_update_blocked(const HandleActionData *a) {
        int r;

        assert(a);

        /* Updates are staged for the running root, but any soft-reboot would switch into /run/nextroot/. */
        if (path_is_os_tree("/run/nextroot") > 0) {
                log_notice("A new root file system is set up in /run/nextroot/, not applying offline update "
                           "as part of the %s operation.", handle_action_to_string(a->handle));
                return true;
        }

        /* Only one update may be scheduled at a time. */
        FOREACH_STRING(p, "/system-update", SYSTEM_UPDATE_TRIGGER_PATH) {
                r = access_nofollow(p, F_OK);
                if (r >= 0) {
                        log_warning("%s exists already, not applying offline update as part of the %s operation.",
                                    p, handle_action_to_string(a->handle));
                        return true;
                }
                if (r != -ENOENT)
                        log_warning_errno(r, "Failed to check whether %s exists, ignoring: %m", p);
        }

        return false;
}

static const char* offline_update_mode_to_target(SystemUpdateApplyMode mode) {
        return mode == SYSTEM_UPDATE_APPLY_SOFT_REBOOT ? SPECIAL_SOFT_REBOOT_TARGET : SPECIAL_REBOOT_TARGET;
}

static bool offline_update_mode_blocked(Manager *m, const HandleActionData *a, SystemUpdateApplyMode mode) {
        _cleanup_free_ char *load_state = NULL;
        const char *target = offline_update_mode_to_target(mode);
        int r;

        assert(m);
        assert(a);

        /* The additional reboot into update mode would consume settings that were made for the next boot
         * only, and the requested operation would miss them. A soft-reboot leaves them alone. */
        if (mode != SYSTEM_UPDATE_APPLY_SOFT_REBOOT && manager_has_one_shot_boot_settings(m)) {
                log_notice("One-shot boot loader, firmware or reboot parameter settings are in effect, not applying "
                           "offline update as part of the %s operation.", handle_action_to_string(a->handle));
                return true;
        }

        /* Only a->target was checked so far, but update mode is entered via a different unit. */
        r = unit_load_state(m->bus, target, &load_state);
        if (r < 0) {
                log_warning_errno(r, "Failed to query load state of %s, not applying offline update as part of "
                                  "the %s operation: %m", target, handle_action_to_string(a->handle));
                return true;
        }
        if (!streq(load_state, "loaded")) {
                log_notice("Unit %s is %s, not applying offline update as part of the %s operation.",
                           target, load_state, handle_action_to_string(a->handle));
                return true;
        }

        return false;
}

void manager_prepare_offline_update(Manager *m, const HandleActionData *a, uint64_t flags) {
        int r;

        assert(m);
        assert(a);

        /* Selects the offline update to apply as part of the shutdown operation 'a'. It is armed later by
         * manager_arm_offline_update(), as inhibitors may delay the operation. Problems are logged, and the
         * operation is executed either way. */

        manager_reset_offline_update(m, /* remove_trigger= */ false);

        if (!FLAGS_SET(flags, SD_LOGIND_APPLY_OFFLINE_UPDATE))
                return;

        assert(HANDLE_ACTION_IS_SHUTDOWN(a->handle));

        if (offline_update_blocked(a))
                return;

        r = system_update_find_registration(&m->pending_offline_update);
        if (r < 0)
                log_warning_errno(r, "Failed to enumerate offline update registrations, not applying any update "
                                  "as part of the %s operation: %m", handle_action_to_string(a->handle));
        else if (r == 0)
                log_info("Offline update requested as part of the %s operation, but no update is registered, "
                         "proceeding without.", handle_action_to_string(a->handle));
        else if (offline_update_mode_blocked(m, a, m->pending_offline_update.apply_mode))
                manager_reset_offline_update(m, /* remove_trigger= */ false);
}

const char* manager_arm_offline_update(Manager *m, const HandleActionData *a) {
        _cleanup_(system_update_registration_done) SystemUpdateRegistration reg = {};
        int r;

        assert(m);
        assert(a);

        /* Writes the trigger for the update selected by manager_prepare_offline_update(), and returns the
         * unit to start in place of a->target. system-update-cleanup.service executes the requested
         * operation once the update is complete. */

        if (!m->pending_offline_update.path)
                return a->target;

        /* Inhibitors might have delayed the operation, hence check again. */
        if (offline_update_blocked(a))
                goto skip;

        r = system_update_registration_read(m->pending_offline_update.path, &reg);
        if (r < 0) {
                log_warning_errno(r, "Offline update registration %s is gone or invalid, not applying update "
                                  "as part of the %s operation: %m",
                                  m->pending_offline_update.path, handle_action_to_string(a->handle));
                goto skip;
        }

        system_update_registration_done(&m->pending_offline_update);
        m->pending_offline_update = TAKE_STRUCT(reg);

        /* The apply mode, the boot settings or the units might have changed in the meantime as well. */
        if (offline_update_mode_blocked(m, a, m->pending_offline_update.apply_mode))
                goto skip;

        bool soft = m->pending_offline_update.apply_mode == SYSTEM_UPDATE_APPLY_SOFT_REBOOT;

        /* A full reboot into update mode discards the loaded kexec kernel. */
        const char *action = a->handle == HANDLE_KEXEC && !soft ? "reboot" : handle_action_to_string(a->handle);

        r = system_update_state_write(SYSTEM_UPDATE_TRIGGER_PATH, m->pending_offline_update.target, action);
        if (r < 0) {
                log_warning_errno(r, "Failed to write offline update trigger file %s, not applying update as part "
                                  "of the %s operation: %m", SYSTEM_UPDATE_TRIGGER_PATH, handle_action_to_string(a->handle));
                goto skip;
        }

        m->offline_update_armed = true;

        log_notice("Applying offline update registered in %s (%s) via %s, the %s operation will follow once it is complete.",
                   m->pending_offline_update.path,
                   m->pending_offline_update.target,
                   soft ? "soft-reboot" : "reboot",
                   action);

        return offline_update_mode_to_target(m->pending_offline_update.apply_mode);

skip:
        manager_reset_offline_update(m, /* remove_trigger= */ false);
        return a->target;
}
