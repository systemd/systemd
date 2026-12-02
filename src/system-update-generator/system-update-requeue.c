/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/stat.h>

#include "alloc-util.h"
#include "log.h"
#include "main-func.h"
#include "system-update-util.h"
#include "verbs.h"

COMMAND(
        "systemd-system-update-requeue\0",
        "Queue the offline update being applied behind all others.",
        .man_pages = "systemd.offline-updates(7)\0",
        .option_namespace = "common",
);

static int run(int argc, char *argv[]) {
        _cleanup_free_ char *provider = NULL;
        int r;

        log_setup();

        r = common_parse_argv_full(argc, argv, /* min_args= */ 0, /* max_args= */ 0, /* ret_args= */ NULL);
        if (r <= 0)
                return r;

        r = system_update_state_read(SYSTEM_UPDATE_STATE_PATH, &provider, /* ret_action= */ NULL);
        if (r == -ENOENT)
                return 0;
        if (r < 0)
                return log_error_errno(r, "Failed to read %s: %m", SYSTEM_UPDATE_STATE_PATH);

        /* Bump the modification time of the registration file, so the update of another provider is
         * applied first next time. This is a safeguard agaist buggy providers and ensures that even if
         * this update fails, it can not block the turn of other updates indefinitely. */
        if (utimensat(AT_FDCWD, provider, /* times= */ NULL, AT_SYMLINK_NOFOLLOW) < 0) {
                if (errno == ENOENT)
                        return 0;
                return log_error_errno(errno, "Failed to update timestamp of %s: %m", provider);
        }

        log_debug("Queued offline update registered in %s behind all others.", provider);
        return 0;
}

DEFINE_MAIN_FUNCTION(run);
