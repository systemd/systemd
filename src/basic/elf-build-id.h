/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* The BuildIdRef type and BUILD_ID_REF_SELF are defined in assert-util.h, since the assertion macros need
 * them */

/* Enough space for a 256bit hash, formatted in hex (in reality 160bit SHA1 seems to be what most people use,
 * so this should be ample space) */
#define BUILD_ID_STRING_MAX (256U/4U+1U)
const char* read_build_id_string_internal(const BuildIdRef *ref, char buf[static BUILD_ID_STRING_MAX]);
#define read_build_id_string(id) read_build_id_string_internal(id, (char[BUILD_ID_STRING_MAX]) {})
