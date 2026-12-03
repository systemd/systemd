/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-varlink.h"

#include "alloc-util.h"
#include "cgroup-util.h"
#include "extract-word.h"
#include "log.h"
#include "metrics.h"
#include "parse-util.h"
#include "report-cgroup.h"
#include "string-util.h"
#include "time-util.h"

static int send_cpu_max(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                const char *unit) {

        _cleanup_free_ char *line = NULL, *quota = NULL, *period = NULL;
        uint64_t q, p;
        int r;

        /* cpu.max is "<quota|max> <period>", both in microseconds */
        r = cg_get_attribute(path, "cpu.max", &line);
        if (r < 0) {
                if (r != -ENOENT)
                        log_debug_errno(r, "Failed to read %s/%s, ignoring: %m", path, "cpu.max");
                return 0;
        }

        const char *s = line;
        r = extract_many_words(&s, /* separators= */ NULL, /* flags= */ 0, &quota, &period);
        if (r < 0)
                return r;
        if (r != 2 || safe_atou64(period, &p) < 0 || p > UINT64_MAX / NSEC_PER_USEC) {
                log_debug("Unexpected contents of %s/cpu.max, ignoring: %s", path, line);
                return 0;
        }

        /* "max" is sent as UINT64_MAX */
        if (streq(quota, "max"))
                q = UINT64_MAX;
        else if (safe_atou64(quota, &q) >= 0 && q < UINT64_MAX / NSEC_PER_USEC)
                q *= NSEC_PER_USEC;
        else {
                log_debug("Unexpected contents of %s/cpu.max, ignoring: %s", path, line);
                return 0;
        }

        r = send_cgroup_metric(mf + CGROUP_CPU_MAX, link, unit, "quota", q);
        if (r < 0)
                return r;

        return send_cgroup_metric(mf + CGROUP_CPU_MAX, link, unit, "period", p * NSEC_PER_USEC);
}

static int send_cpu_max_burst(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                const char *unit) {

        uint64_t v;
        int r;

        r = cg_get_attribute_as_uint64(path, "cpu.max.burst", &v);
        if (r < 0) {
                if (r != -ENODATA)
                        log_debug_errno(r, "Failed to read %s/%s, ignoring: %m", path, "cpu.max.burst");
                return 0;
        }
        if (v > UINT64_MAX / NSEC_PER_USEC) {
                log_debug("Value of %s/cpu.max.burst is out of range, ignoring.", path);
                return 0;
        }

        return send_cgroup_metric(mf + CGROUP_CPU_MAX, link, unit, "burst", v * NSEC_PER_USEC);
}

int cgroup_cpu_send(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit) {

        static const CGroupKeyedMetric cpu_stat[] = {
                { "usage_usec",     "total",        CGROUP_CPU_USAGE,                   NSEC_PER_USEC },
                { "user_usec",      "user",         CGROUP_CPU_USAGE,                   NSEC_PER_USEC },
                { "system_usec",    "system",       CGROUP_CPU_USAGE,                   NSEC_PER_USEC },
                { "nr_periods",     NULL,           CGROUP_CPU_BANDWIDTH_STATS_PERIODS, 1             },
                { "nr_throttled",   NULL,           CGROUP_CPU_BANDWIDTH_STATS_PERIODS, 1             },
                { "nr_bursts",      NULL,           CGROUP_CPU_BANDWIDTH_STATS_PERIODS, 1             },
                { "throttled_usec", "throttled",    CGROUP_CPU_BANDWIDTH_STATS,         NSEC_PER_USEC },
                { "burst_usec",     "burst",        CGROUP_CPU_BANDWIDTH_STATS,         NSEC_PER_USEC },
        };

        static const CGroupKeyedMetric cpu_stat_local[] = {
                { "throttled_usec", "throttled_local", CGROUP_CPU_BANDWIDTH_STATS,      NSEC_PER_USEC },
        };
        int r;

        assert(mf);
        assert(link);
        assert(path);
        assert(unit);

        r = send_cgroup_keyed_attribute(mf, link, path, unit, "cpu.stat", cpu_stat, ELEMENTSOF(cpu_stat));
        if (r < 0)
                return r;

        r = send_cgroup_keyed_attribute(mf, link, path, unit, "cpu.stat.local", cpu_stat_local, ELEMENTSOF(cpu_stat_local));
        if (r < 0)
                return r;

        r = send_cpu_max(mf, link, path, unit);
        if (r < 0)
                return r;

        r = send_cpu_max_burst(mf, link, path, unit);
        if (r < 0)
                return r;

        return send_cgroup_attribute(mf + CGROUP_CPU_WEIGHT, link, path, unit, "cpu.weight", /* type= */ NULL);
}
