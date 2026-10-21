/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sd-event.h"
#include "sd-varlink.h"

#include "list.h"
#include "runtime-scope.h"
#include "ptybroker-forward.h"

struct Manager {
        RuntimeScope scope;
        sd_event *event;
        sd_varlink_server *varlink_server;
        Hashmap *polkit_registry;

        Hashmap *ptys; /* name string → PseudoTTY object */
        Set *reserved_pty_names; /* AcquirePty() adds a PTY's name here until it links the PTY into ptys. */

        LIST_HEAD(PseudoTTY, ptys_free_queue);
        sd_event_source *ptys_free_queue_event_source;

        /* Monitors whose pty is gone, but which still have output to flush to their connection */
        LIST_HEAD(PseudoTTYMonitor, draining_monitors);

        sd_event_source *exit_on_idle_event_source;
};

#define BUFFER_MAX (4U * U64_MB)

void manager_schedule_idle_check(Manager *m);

UnitReference* unit_reference_free(UnitReference *ref);
