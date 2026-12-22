/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* What likely motivates a unit stop. The service manager doesn't actually know why a stop was requested, but
 * it can look at other queued jobs that suggest what's going on. If multiple motivations apply, the most
 * "destructive" one wins, see unit_stop_motivation() for the order of precedence.
 *
 * The STOP_MOTIVATION_FINAL_* values are different: they are not derived from queued jobs, but are used for
 * the final killing spree when the service manager switches root or soft-reboots, and when
 * systemd-shutdown terminates the remaining processes. In that case the motivation is certain, and on
 * switch root and soft-reboot nobody waits for the processes to exit.
 *
 * Note that the numeric values of this enum are externally visible API: offset by
 * STOP_MOTIVATION_SIGQUEUE_BASE they are the values enqueued along with SIGTERM stop signals, as documented
 * in systemd.kill(5) and exported as SD_STOP_MOTIVATION_* in sd-daemon.h. Hence never reorder or renumber
 * the existing entries, new ones may only be appended. */
typedef enum StopMotivation {
        STOP_MOTIVATION_RESTART,     /* A restart or start job is queued for the unit */
        STOP_MOTIVATION_SWITCH_ROOT, /* initrd-switch-root.{target,service} is queued (i.e. leaving the initrd) */
        STOP_MOTIVATION_EXIT,        /* exit.target is queued (i.e. container or user manager exit) */
        STOP_MOTIVATION_SOFT_REBOOT,
        STOP_MOTIVATION_KEXEC,
        STOP_MOTIVATION_REBOOT,
        STOP_MOTIVATION_HALT,
        STOP_MOTIVATION_POWEROFF,
        STOP_MOTIVATION_FINAL_SWITCH_ROOT, /* The service manager is switching root right now */
        STOP_MOTIVATION_FINAL_SOFT_REBOOT, /* The service manager is soft-rebooting right now */
        STOP_MOTIVATION_FINAL_EXIT,        /* systemd-shutdown is about to exit (i.e. container exit) */
        STOP_MOTIVATION_FINAL_KEXEC,       /* systemd-shutdown is about to kexec */
        STOP_MOTIVATION_FINAL_REBOOT,      /* systemd-shutdown is about to reboot */
        STOP_MOTIVATION_FINAL_HALT,        /* systemd-shutdown is about to halt */
        STOP_MOTIVATION_FINAL_POWEROFF,    /* systemd-shutdown is about to power off */
        STOP_MOTIVATION_AUTO_RESTART,      /* The unit is likely to be restarted automatically, due to Restart= */
        _STOP_MOTIVATION_MAX,
        _STOP_MOTIVATION_INVALID = -EINVAL, /* No specific motivation known */
} StopMotivation;

DECLARE_STRING_TABLE_LOOKUP(stop_motivation, StopMotivation);

/* The values enqueued with SIGTERM start at this base, to keep them away from small values third-party
 * senders might use for their own purposes. The range up to STOP_MOTIVATION_SIGQUEUE_END is reserved. */
#define STOP_MOTIVATION_SIGQUEUE_BASE 0x1000
#define STOP_MOTIVATION_SIGQUEUE_END  0x1100
assert_cc(STOP_MOTIVATION_SIGQUEUE_BASE + _STOP_MOTIVATION_MAX <= STOP_MOTIVATION_SIGQUEUE_END);

/* Returns the value to enqueue along with a SIGTERM stop signal for the specified motivation, or 0 if no
 * motivation is known, in which case the signal shall be sent with plain kill(). */
int stop_motivation_to_sigqueue_value(StopMotivation m) _const_;

/* Decodes the motivation from a received SIGTERM stop signal. Returns _STOP_MOTIVATION_INVALID if it is
 * not SIGTERM, or was sent without a motivation, or with an unknown one. */
StopMotivation stop_motivation_from_siginfo(const struct signalfd_siginfo *si) _pure_;
