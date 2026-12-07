/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>

#include "sd-bus.h"

#include "bus-error.h"
#include "bus-locator.h"
#include "bus-util.h"
#include "errno-util.h"
#include "log.h"
#include "strv.h"
#include "systemctl.h"
#include "systemctl-health-check.h"
#include "systemctl-util.h"
#include "unit-def.h"

int verb_health_check(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_strv_free_ char **names = NULL;
        bool bad = false;
        int r, ret = 0;
        sd_bus *bus;

        r = acquire_bus(BUS_MANAGER, &bus);
        if (r < 0)
                return r;

        r = expand_unit_names(bus, strv_skip(argv, 1), /* suffix= */ NULL, &names, /* ret_expanded= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to expand names: %m");

        /* A pattern that matches no loaded unit must not look like a successful check. */
        if (strv_isempty(names))
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "No units matched the specified patterns.");

        STRV_FOREACH(name, names) {
                _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
                _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
                const char *health;

                r = bus_call_method(bus, bus_systemd_mgr, "CheckUnitHealth", &error, &reply, "s", *name);
                if (r < 0) {
                        RET_GATHER(ret, log_error_errno(r, "Failed to check health of unit %s: %s", *name, bus_error_message(&error, r)));
                        continue;
                }

                r = sd_bus_message_read(reply, "s", &health);
                if (r < 0)
                        return bus_log_parse_error(r);

                if (!arg_quiet) {
                        if (strv_length(names) > 1)
                                printf("%s: %s\n", *name, health);
                        else
                                puts(health);
                }

                /* Only a "bad" result is a failure. A unit without health check backends has the result
                 * "dont-know", and must not make a caller such as a boot-time check fail. */
                if (health_state_from_string(health) == HEALTH_BAD)
                        bad = true;
        }

        /* A "bad" result has an exit status of its own, so that the caller can tell an unhealthy unit from
         * a check that could not be done. */
        if (bad)
                return EXIT_PROGRAM_NOT_RUNNING;

        return ret;
}
