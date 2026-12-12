/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "varlink-io.systemd.HealthCheck.h"

static SD_VARLINK_DEFINE_ENUM_TYPE(
                HealthState,
                SD_VARLINK_FIELD_COMMENT("The checked unit works as expected."),
                SD_VARLINK_DEFINE_ENUM_VALUE(good),
                SD_VARLINK_FIELD_COMMENT("The checked unit does not work as expected."),
                SD_VARLINK_DEFINE_ENUM_VALUE(bad),
                SD_VARLINK_FIELD_COMMENT("The backend cannot tell whether the checked unit works as expected, for example because the backend does not know the unit."),
                SD_VARLINK_DEFINE_ENUM_VALUE(dont_know));

static SD_VARLINK_DEFINE_METHOD(
                CheckHealth,
                SD_VARLINK_FIELD_COMMENT("The name of the unit to check. The root slice '-.slice' requests a check of the health of the system as a whole."),
                SD_VARLINK_DEFINE_INPUT(unit, SD_VARLINK_STRING, 0),
                SD_VARLINK_FIELD_COMMENT("The result of the check."),
                SD_VARLINK_DEFINE_OUTPUT_BY_TYPE(health, HealthState, 0),
                SD_VARLINK_FIELD_COMMENT("A human readable explanation of the result, suitable for log output."),
                SD_VARLINK_DEFINE_OUTPUT(message, SD_VARLINK_STRING, SD_VARLINK_NULLABLE));

SD_VARLINK_DEFINE_INTERFACE_FULL(
                io_systemd_HealthCheck,
                "io.systemd.HealthCheck",
                SD_VARLINK_EXPERIMENTAL,
                SD_VARLINK_INTERFACE_COMMENT("Backend API for health checks of units. This interface shall be implemented by services that link their socket into /run/systemd/health/<unit>/ (or $XDG_RUNTIME_DIR/systemd/health/<unit>/ for the per-user service manager)."),
                SD_VARLINK_SYMBOL_COMMENT("The result of a health check."),
                &vl_type_HealthState,
                SD_VARLINK_SYMBOL_COMMENT("Checks the health of a unit. The service manager calls this method on every backend linked into the health check directory of the unit, and combines the results."),
                &vl_method_CheckHealth);
