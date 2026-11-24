/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "parse-util.h"
#include "shared-forward.h"

typedef struct OomdConfig {
        int swap_used_limit_permyriad;
        loadavg_t default_mem_pressure_limit;
        usec_t default_mem_pressure_duration_usec;
        usec_t prekill_timeout;
} OomdConfig;

int oomd_config_parse(OomdConfig *config);
