/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>

#include "env-util.h"
#include "log.h"
#include "main-func.h"
#include "process-util.h"
#include "stat-util.h"
#include "verbs.h"

COMMAND(
        "systemd-ldconfig\0",
        "Rebuild the dynamic linker cache.",
        .option_namespace = "common",
);

static bool use_aux_cache(void) {
        int r;

        /* ldconfig identifies the libraries recorded in its auxiliary cache (/var/cache/ldconfig/aux-cache)
         * only by device, inode number, ctime, and size. That is reliable while /usr/ is modified in place,
         * but not if it is replaced as a whole by an image with deterministic inode numbers and fixed
         * timestamps (erofs, squashfs, composefs, …), where a library may match the entry recorded for a
         * different library in the previous image.
         *
         * Such an image cannot be detected directly, hence assume /usr/ is one if it is read-only. Also do
         * so if it is on overlayfs, as that may be writable even if the layer below is such an image, e.g.
         * with mutable system extensions. Rescanning the libraries needlessly only costs time, while a stale
         * entry breaks the cache, hence also assume so if in doubt. */

        r = secure_getenv_bool("SYSTEMD_LDCONFIG_USE_AUX_CACHE");
        if (r >= 0) {
                log_debug("%s auxiliary cache as requested by $SYSTEMD_LDCONFIG_USE_AUX_CACHE.",
                          r > 0 ? "Using" : "Not using");
                return r > 0;
        }
        if (r != -ENXIO)
                log_warning_errno(r, "Failed to parse $SYSTEMD_LDCONFIG_USE_AUX_CACHE, ignoring: %m");

        r = path_is_read_only_fs("/usr/");
        if (r < 0) {
                log_warning_errno(r, "Failed to check if /usr/ is read-only, not using auxiliary cache: %m");
                return false;
        }
        if (r > 0) {
                log_debug("/usr/ is read-only, not using auxiliary cache.");
                return false;
        }

        r = path_is_fs_type("/usr/", OVERLAYFS_SUPER_MAGIC);
        if (r < 0) {
                log_warning_errno(r, "Failed to check if /usr/ is on overlayfs, not using auxiliary cache: %m");
                return false;
        }
        if (r > 0) {
                log_debug("/usr/ is on overlayfs, not using auxiliary cache.");
                return false;
        }

        log_debug("/usr/ is writable and not on overlayfs, using auxiliary cache.");
        return true;
}

static int run(int argc, char *argv[]) {
        int r;

        log_setup();

        r = common_parse_argv_full(argc, argv, /* min_args= */ 0, /* max_args= */ 0, /* ret_args= */ NULL);
        if (r <= 0)
                return r;

        r = execvp_safe("ldconfig", STRV_MAKE("ldconfig", "-X", use_aux_cache() ? NULL : "-i"));
        return log_error_errno(r, "Failed to execute ldconfig: %m");
}

DEFINE_MAIN_FUNCTION(run);
