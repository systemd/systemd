/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"
#include "time-util.h"

/* The time a health check backend has to reply. It is shorter than the default D-Bus method call timeout,
 * hence a client that calls CheckHealth() gets the result before its own call times out. */
#define HEALTH_CHECK_TIMEOUT_USEC (15 * USEC_PER_SEC)

/* HealthCheckSec= values below this interval are raised to it. */
#define HEALTH_CHECK_INTERVAL_MIN_USEC (1 * USEC_PER_SEC)

void unit_health_check_start(Unit *u, bool periodic);
void unit_health_check_reset(Unit *u);
bool unit_health_check_is_running(Unit *u);
void unit_health_check_done(Unit *u);
