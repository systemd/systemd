/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sd-varlink-idl.h"

#include "macro.h"

/* SD_VARLINK_DEFINE_INTERFACE() records every interface definition in this linker section, see
 * sd-varlink-idl.h. The identifiers below are synthesized by the linker.
 */
/* The attributes go first: after the declarator they would apply to the pointer type, and GCC
 * warns that a visibility attribute is ignored on a non-class type. */
extern _weak_ _hidden_ const sd_varlink_interface * const __start_SYSTEMD_VARLINK_INTERFACES[];
extern _weak_ _hidden_ const sd_varlink_interface * const __stop_SYSTEMD_VARLINK_INTERFACES[];

/* All interfaces compiled into this binary, sorted by name and NULL-terminated, so that callers
 * can iterate with a plain pointer loop. The caller owns the returned array. */
int varlink_idl_interfaces_prepare(const sd_varlink_interface ***ret);
