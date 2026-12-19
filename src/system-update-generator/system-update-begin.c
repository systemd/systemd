/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/stat.h>

#include "alloc-util.h"
#include "dlopen-note.h"
#include "label-util.h"
#include "log.h"
#include "main-func.h"
#include "system-update-util.h"
#include "verbs.h"

COMMAND(
        "systemd-system-update-begin\0",
        "Begin the offline update cycle that a trigger file requests.",
        .man_page = "systemd.offline-updates(7)\0",
        .option_namespace = "common",
);

static int run(int argc, char *argv[]) {
        _cleanup_free_ char *provider = NULL;
        int r;

        LIBSELINUX_NOTE(recommended);

        log_setup();

        r = common_parse_argv_full(argc, argv, /* min_args= */ 0, /* max_args= */ 0, /* ret_args= */ NULL);
        if (r <= 0)
                return r;

        r = mac_init();
        if (r < 0)
                return r;

        /* If this fails, no state file exists, hence no registered update is applied. The trigger stays, and
         * system-update-cleanup.service removes it. */
        r = system_update_trigger_move(SYSTEM_UPDATE_TRIGGER_PATH, SYSTEM_UPDATE_STATE_PATH, &provider);
        if (r < 0)
                return log_error_errno(r, "Failed to move '%s' to '%s': %m",
                                       SYSTEM_UPDATE_TRIGGER_PATH, SYSTEM_UPDATE_STATE_PATH);
        if (r == 0) {
                log_info("No valid offline update trigger file found in '%s', not applying a registered update.",
                         SYSTEM_UPDATE_TRIGGER_PATH);
                return 0;
        }

        /* Requeue the current offline update behind any other pending updates, by bumping the modification
         * time of its registration file. This is a safeguard against buggy providers and ensures that even
         * if this update fails, it can not block the turn of other updates indefinitely. */
        if (utimensat(AT_FDCWD, provider, /* times= */ NULL, AT_SYMLINK_NOFOLLOW) >= 0)
                log_debug("Queued offline update registered in '%s' behind all others.", provider);
        else if (errno != ENOENT)
                log_warning_errno(errno, "Failed to update timestamp of '%s', ignoring: %m", provider);

        return 0;
}

DEFINE_MAIN_FUNCTION(run);
