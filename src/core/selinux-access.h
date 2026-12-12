/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"

typedef struct MacSelinuxAccessCheckContext MacSelinuxAccessCheckContext;

MacSelinuxAccessCheckContext* mac_selinux_access_check_context_free(MacSelinuxAccessCheckContext *context);
DEFINE_TRIVIAL_CLEANUP_FUNC(MacSelinuxAccessCheckContext*, mac_selinux_access_check_context_free);

int mac_selinux_access_check_context_init(
                sd_bus_message *message,
                MacSelinuxAccessCheckContext **ret_context,
                sd_bus_error *reterr_error);

int mac_selinux_access_check_bus_internal(
                sd_bus_message *message,
                const Unit *unit,
                const char *permission,
                const char *function,
                sd_bus_error *reterr_error);
int mac_selinux_access_check_bus_internal_full(
                const MacSelinuxAccessCheckContext *context,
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
                sd_varlink *link,
                MacSelinuxAccessCheckContext **ret_context);
int mac_selinux_access_check_varlink_internal_full(
                const MacSelinuxAccessCheckContext *context,
                const Unit *unit,
                const char *permission,
                const char *function);

#define mac_selinux_access_check(message, permission, error) \
        mac_selinux_access_check_bus_internal((message), NULL, (permission), __func__, (error))

#define mac_selinux_access_check_full(context, permission, error) \
        mac_selinux_access_check_bus_internal_full((context), NULL, (permission), __func__, (error))

#define mac_selinux_unit_access_check(unit, message, permission, error) \
        mac_selinux_access_check_bus_internal((message), (unit), (permission), __func__, (error))

#define mac_selinux_unit_access_check_full(context, unit, permission, error) \
        mac_selinux_access_check_bus_internal_full((context), (unit), (permission), __func__, (error))

#define mac_selinux_access_check_varlink(link, permission) \
        mac_selinux_access_check_varlink_internal((link), NULL, (permission), __func__)

#define mac_selinux_access_check_varlink_full(context, permission) \
        mac_selinux_access_check_varlink_internal_full((context), NULL, (permission), __func__)

#define mac_selinux_unit_access_check_varlink(unit, link, permission) \
        mac_selinux_access_check_varlink_internal((link), (unit), (permission), __func__)

#define mac_selinux_unit_access_check_varlink_full(context, unit, permission) \
        mac_selinux_access_check_varlink_internal_full((context), (unit), (permission), __func__)
