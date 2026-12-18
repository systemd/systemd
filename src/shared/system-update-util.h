/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* Offline update registrations, trigger and state files, see systemd.offline-updates(7). */

#define SYSTEM_UPDATE_REGISTRATION_DIR "/run/systemd/system-update"
#define SYSTEM_UPDATE_TRIGGER_PATH     "/etc/system-update"
#define SYSTEM_UPDATE_STATE_PATH       "/run/systemd/system-update.state"

typedef enum SystemUpdateApplyMode {
        SYSTEM_UPDATE_APPLY_SOFT_REBOOT,
        SYSTEM_UPDATE_APPLY_FULL_REBOOT,
        _SYSTEM_UPDATE_APPLY_MODE_MAX,
        _SYSTEM_UPDATE_APPLY_MODE_INVALID = -EINVAL,
} SystemUpdateApplyMode;

DECLARE_STRING_TABLE_LOOKUP(system_update_apply_mode, SystemUpdateApplyMode);

typedef struct SystemUpdateRegistration {
        char *path;         /* The registration symlink */
        char *target;       /* The registration file, exactly as the symlink points to it */
        SystemUpdateApplyMode apply_mode;
        usec_t timestamp;   /* Modification time of the registration file */
} SystemUpdateRegistration;

void system_update_registration_done(SystemUpdateRegistration *r);
int system_update_registration_read(const char *path, SystemUpdateRegistration *ret);

int system_update_find_registration_full(const char *dir, SystemUpdateRegistration *ret);
static inline int system_update_find_registration(SystemUpdateRegistration *ret) {
        return system_update_find_registration_full(SYSTEM_UPDATE_REGISTRATION_DIR, ret);
}

int system_update_state_write(const char *path, const char *provider, const char *action);
int system_update_state_read(const char *path, char **ret_provider, char **ret_action);
int system_update_trigger_move(const char *trigger, const char *state, char **ret_provider);
