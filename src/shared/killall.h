/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "stop-motivation.h"

int broadcast_signal(int sig, StopMotivation motivation, bool wait_for_exit, bool send_sighup, usec_t timeout);
