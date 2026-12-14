/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "env-util.h"
#include "mempool.h"
#include "process-util.h"

DEFINE_PRIVATE_SECURE_GETENV_BOOL_CACHED(mempool_enabled_by_env, "SYSTEMD_MEMPOOL", true);

bool mempool_enabled(void) {
        return is_main_thread() && mempool_enabled_by_env();
}
