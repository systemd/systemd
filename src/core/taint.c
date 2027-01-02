/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/utsname.h>

#include "alloc-util.h"
#include "clock-util.h"
#include "constants.h"
#include "errno-util.h"
#include "fs-util.h"
#include "log.h"
#include "os-util.h"
#include "path-util.h"
#include "string-util.h"
#include "strv.h"
#include "sysctl-util.h"
#include "taint.h"
#include "uid-range.h"
#include "user-util.h"

static int short_uid_gid_range(UIDRangeUsernsMode mode) {
        _cleanup_(uid_range_freep) UIDRange *p = NULL;
        int r;

        /* Taint systemd if we the UID/GID range assigned to this environment doesn't at least cover 0…65534,
         * i.e. from root to nobody. */

        r = uid_range_load_userns(/* path= */ NULL, mode, &p);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return false;
        if (r < 0)
                return log_debug_errno(r, "Failed to load uid_map or gid_map: %m");

        return !uid_range_covers(p, /* start= */ 0, 65535);
}

char** taint_strv(void) {
        const char *stage[11] = {};
        size_t n = 0;
        int r;

        /* Returns a "taint string", e.g. "local-hwclock:var-run-bad". Only things that are detected at
         * runtime should be tagged here. For stuff that is known during compilation, emit a warning in the
         * configuration phase. */

        _cleanup_free_ char *bin = NULL, *usr_sbin = NULL, *var_run = NULL;

        r = readlink_malloc("/bin", &bin);
        if (r != -ENOENT && (r < 0 || !PATH_IN_SET(bin, "usr/bin", "/usr/bin")))
                stage[n++] = "unmerged-usr";

        /* Note that the check is different from default_PATH(), as we want to taint on uncanonical symlinks
         * too. */
        r = readlink_malloc("/usr/sbin", &usr_sbin);
        if (r != -ENOENT && (r < 0 || !PATH_IN_SET(usr_sbin, "bin", "/usr/bin")))
                stage[n++] = "unmerged-bin";

        r = readlink_malloc("/var/run", &var_run);
        if (r != -ENOENT && (r < 0 || !PATH_IN_SET(var_run, "../run", "/run")))
                stage[n++] = "var-run-bad";

        if (clock_is_localtime(/* adjtime_path= */ NULL) > 0)
                stage[n++] = "local-hwclock";

        LOG_CLAMP(LOG_DEBUG)
                if (os_release_support_ended(/* support_end= */ NULL, /* ret_eol= */ NULL) > 0)
                        stage[n++] = "support-ended";

        struct utsname uts;
        assert_se(uname(&uts) >= 0);
        if (strverscmp_improved(uts.release, KERNEL_BASELINE_VERSION) < 0)
                stage[n++] = "old-kernel";

        /* Taint if the value is not the expected one, or cannot be parsed (-EINVAL/-ERANGE), but not if
         * the sysctl cannot be read at all. */
        uid_t overflowuid;
        r = sysctl_read_uint32("kernel/overflowuid", &overflowuid);
        if (IN_SET(r, -EINVAL, -ERANGE) || (r >= 0 && overflowuid != UID_NOBODY))
                stage[n++] = "overflowuid-not-65534";
        gid_t overflowgid;
        r = sysctl_read_uint32("kernel/overflowgid", &overflowgid);
        if (IN_SET(r, -EINVAL, -ERANGE) || (r >= 0 && overflowgid != GID_NOBODY))
                stage[n++] = "overflowgid-not-65534";

        if (short_uid_gid_range(UID_RANGE_USERNS_INSIDE) > 0)
                stage[n++] = "short-uid-range";
        if (short_uid_gid_range(GID_RANGE_USERNS_INSIDE) > 0)
                stage[n++] = "short-gid-range";

        assert(n < ELEMENTSOF(stage) - 1);  /* One extra for NULL terminator */

        return strv_copy((char *const *) stage);
}

char* taint_string(void) {
        _cleanup_strv_free_ char **taints = NULL;

        taints = taint_strv();
        if (!taints)
                return NULL;

        return strv_join(taints, ":");
}
