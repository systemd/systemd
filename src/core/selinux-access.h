/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"

typedef enum MacSelinuxAccessState {
        MAC_SELINUX_ACCESS_UNINITIALIZED,
        MAC_SELINUX_ACCESS_DISABLED,
        MAC_SELINUX_ACCESS_READY,
        _MAC_SELINUX_ACCESS_STATE_MAX,
        _MAC_SELINUX_ACCESS_STATE_INVALID = -EINVAL,
} MacSelinuxAccessState;

typedef struct MacSelinuxAccessCheckContext {
        MacSelinuxAccessState state;
        sd_bus_creds *creds;
        char *selinux_context;
        char *cmdline;
} MacSelinuxAccessCheckContext;

void mac_selinux_access_check_context_done(MacSelinuxAccessCheckContext *context);
int mac_selinux_access_check_context_init(
                MacSelinuxAccessCheckContext *context,
                sd_bus_message *message,
                sd_bus_error *reterr_error);

int mac_selinux_access_check_bus_internal(
                sd_bus_message *message,
                const Unit *unit,
                const char *permission,
                const char *function,
                sd_bus_error *reterr_error);
int mac_selinux_access_check_bus_internal_full(
                MacSelinuxAccessCheckContext *context,
                sd_bus_message *message,
                const Unit *unit,
                const char *permission,
                const char *function,
                sd_bus_error *reterr_error);
int mac_selinux_access_check_varlink_internal(
                sd_varlink *link,
                const Unit *unit,
                const char *permission,
                const char *function);
int mac_selinux_access_check_varlink_context_init(
                MacSelinuxAccessCheckContext *context,
                sd_varlink *link);
int mac_selinux_access_check_varlink_internal_full(
                MacSelinuxAccessCheckContext *context,
                sd_varlink *link,
                const Unit *unit,
                const char *permission,
                const char *function);

#define mac_selinux_access_check(message, permission, error) \
        mac_selinux_access_check_bus_internal((message), NULL, (permission), __func__, (error))

#define mac_selinux_access_check_full(context, message, permission, error) \
        mac_selinux_access_check_bus_internal_full((context), (message), NULL, (permission), __func__, (error))

#define mac_selinux_unit_access_check(unit, message, permission, error) \
        mac_selinux_access_check_bus_internal((message), (unit), (permission), __func__, (error))

#define mac_selinux_unit_access_check_full(context, unit, message, permission, error) \
        mac_selinux_access_check_bus_internal_full((context), (message), (unit), (permission), __func__, (error))

#define mac_selinux_access_check_varlink(link, permission) \
        mac_selinux_access_check_varlink_internal((link), NULL, (permission), __func__)

#define mac_selinux_access_check_varlink_full(context, link, permission) \
        mac_selinux_access_check_varlink_internal_full((context), (link), NULL, (permission), __func__)

#define mac_selinux_unit_access_check_varlink(unit, link, permission) \
        mac_selinux_access_check_varlink_internal((link), (unit), (permission), __func__)

#define mac_selinux_unit_access_check_varlink_full(context, unit, link, permission) \
        mac_selinux_access_check_varlink_internal_full((context), (link), (unit), (permission), __func__)
