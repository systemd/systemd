/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sd-event.h"
#include "sd-varlink.h"

#include "ansi-seq.h"
#include "list.h"
#include "ptybroker-forward.h"

struct PseudoTTYMonitor {
        /* A structure kept for every monitor connection. A single pseudo TTY may have multiple monitors associated. */
        PseudoTTY *pty;
        sd_varlink *link;
        sd_event_source *io_event_source;
        sd_event_source *disconnect_event_source; /* Deferred check whether the upgrade ever completed */
        struct iovec buffer;         /* Data still to be written to the monitor connection */
        bool hang_up_on_disconnect;  /* If true, hang up the pty once this monitor is disconnected */

        /* Terminal dimension tracking via CSI 2048/48 (in-band window resize notifications) */
        bool inband_resize;          /* If true, enable size reports on the monitor's terminal */
        unsigned columns, lines;     /* Most recent dimensions reported by the monitor, 0 if not known yet */
        AnsiSeqParser output_parser; /* Tracks sequence boundaries on the stream we send to the monitor */
        AnsiSeqParser input_parser;  /* Tracks + captures sequences on the stream we receive from the monitor */
        struct iovec output_hold;    /* Bytes of an incomplete sequence on the output stream, held back from the
                                      * output buffer until we know whether to filter them out */
        struct iovec input_hold;     /* Bytes of an incomplete sequence on the input stream, held back from the
                                      * pty's frontend write buffer until we know whether to excise them */

        Manager *manager;            /* Non-NULL only while listed in the manager's draining monitors */
        sd_event_source *drain_timeout_event_source;

        /* Links the monitor into its pty's list of monitors, or, once draining, the manager's list of
         * draining monitors */
        LIST_FIELDS(PseudoTTYMonitor, monitors);
};

PseudoTTYMonitor* pseudo_tty_monitor_free(PseudoTTYMonitor *monitor);
DEFINE_TRIVIAL_CLEANUP_FUNC(PseudoTTYMonitor*, pseudo_tty_monitor_free);

void pseudo_tty_monitor_drain_and_free(PseudoTTYMonitor *monitor);
void pseudo_tty_monitor_disconnect(PseudoTTYMonitor *monitor);
void pseudo_tty_monitor_on_link_disconnect(PseudoTTYMonitor *monitor);

int pseudo_tty_monitor_new(sd_varlink *link, bool inband_resize, PseudoTTYMonitor **ret);
void pseudo_tty_monitor_link(PseudoTTYMonitor *monitor, PseudoTTY *pty);

int pseudo_tty_monitor_push_pending(PseudoTTYMonitor *monitor);

int pseudo_tty_monitor_set_events(PseudoTTYMonitor *monitor);
int pseudo_tty_monitor_flush(PseudoTTYMonitor *monitor);

size_t pseudo_tty_monitor_space(PseudoTTYMonitor *monitor);

int pseudo_tty_monitor_enqueue_output(PseudoTTYMonitor *monitor, const void *data, size_t n);
