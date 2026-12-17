/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>

#include "bus-util.h"
#include "env-util.h"
#include "fd-util.h"
#include "fuzz.h"
#include "nulstr-util.h"
#include "pager.h"
#include "selinux-util.h"
#include "static-destruct.h"
#include "strv.h"
#include "systemctl.h"
#include "systemctl-util.h"
#include "tests.h"

static int verb_noop(int argc, char *argv[], uintptr_t _data, void *userdata) { return 0; }
_alias_(verb_noop)
        verb_add_dependency,
        verb_bind,
        verb_cancel,
        verb_cat,
        verb_clean_or_freeze,
        verb_edit,
        verb_enable,
        verb_get_default,
        verb_health_check,
        verb_import_environment,
        verb_is_active,
        verb_is_enabled,
        verb_is_failed,
        verb_is_system_running,
        verb_kill,
        verb_list_automounts,
        verb_list_dependencies,
        verb_list_jobs,
        verb_list_machines,
        verb_list_paths,
        verb_list_sockets,
        verb_list_timers,
        verb_list_unit_files,
        verb_list_units,
        verb_log_setting,
        verb_mount_image,
        verb_preset_all,
        verb_reset_failed,
        verb_service_log_setting,
        verb_service_watchdogs,
        verb_set_default,
        verb_set_environment,
        verb_set_property,
        verb_show,
        verb_show_environment,
        verb_start_special,
        verb_start_system_special,
        verb_switch_root,
        verb_trivial_method,
        verb_wait,
        verb_whoami;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_strv_free_ char **argv = NULL;
        _cleanup_close_ int orig_stdout_fd = -EBADF;
        int r;

        if (size > 16*1024)
                return 0; /* See the comment below about the limit for strv_length(). */

        fuzz_setup_logging();

        arg_pager_flags = PAGER_DISABLE; /* We shouldn't execute the pager */

        argv = strv_parse_nulstr((const char *)data, size);
        if (!argv)
                return log_oom();

        if (!argv[0])
                return 0; /* argv[0] should always be present, but may be zero-length. */
        if (strv_length(argv) > 1024)
                return 0; /* oss-fuzz reports timeouts which are caused by appending to a very long strv.
                           * The code is indeed not very efficient, but it's designed for normal command-line
                           * use, where we don't expect more than a dozen of entries. The fact that it is
                           * slow with ~100k entries is not particularly interesting. Let's just refuse such
                           * long command lines. */

        if (secure_getenv_bool("SYSTEMD_FUZZ_OUTPUT") <= 0) {
                orig_stdout_fd = fcntl(fileno(stdout), F_DUPFD_CLOEXEC, 3);
                if (orig_stdout_fd < 0)
                        log_warning_errno(errno, "Failed to duplicate fd 1, ignoring: %m");
                else
                        ASSERT_NOT_NULL(freopen("/dev/null", "w", stdout));
        }

        /* We need to reset some global state manually here since libfuzzer feeds a single process with
         * multiple inputs, so we might carry over state from previous invocations that can trigger
         * certain asserts. */
        arg_transport = BUS_TRANSPORT_LOCAL;

        r = systemctl_dispatch_parse_argv(strv_length(argv), argv,
                                          /* log_level_shift= */ LOG_DEBUG - LOG_ERR,
                                          /* remaining_args= */ NULL);
        if (r < 0)
                log_error_errno(r, "Failed to parse args: %m");
        else
                log_info(r == 0 ? "Done!" : "Action!");

        if (orig_stdout_fd >= 0)
                ASSERT_NOT_NULL(freopen(FORMAT_PROC_FD_PATH(orig_stdout_fd), "w", stdout));

        release_busses(); /* We open the bus for communication with logind.
                           * It needs to be closed to avoid apparent leaks. */

        mac_selinux_finish();

        /* Call static destructors to do global state cleanup. We do it here, and not in fuzz-main.c so that
         * any global state is destroyed between fuzzer runs. */
        static_destruct();

        return 0;
}
