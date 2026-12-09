/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-varlink.h"

#include "alloc-util.h"
#include "cgroup-util.h"
#include "log.h"
#include "metrics.h"
#include "path-util.h"
#include "report-cgroup.h"
#include "sd-json.h"

static int send_memory_available(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                const char *unit) {

        uint64_t current, limit = CGROUP_LIMIT_MAX;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *effective_fields = NULL, *available_fields = NULL;
        int r;

        r = cg_get_attribute_as_uint64(path, "memory.current", &current);
        if (r < 0) {
                if (r != -ENODATA)
                        log_debug_errno(r, "Failed to read %s/%s, ignoring: %m", path, "memory.current");
                return 0; /* without the current usage, neither value means anything */
        }

        /* Walk up the cgroup tree to find the tightest memory limit */
        _cleanup_free_ char *path_buf = strdup(path);
        if (!path_buf)
                return log_oom();

        for (char *p = path_buf;;) {
                uint64_t high, max;

                r = cg_get_attribute_as_uint64(p, "memory.max", &max);
                if (r >= 0 && max < limit)
                        limit = max;

                r = cg_get_attribute_as_uint64(p, "memory.high", &high);
                if (r >= 0 && high < limit)
                        limit = high;

                /* Move to parent */
                const char *e = NULL;
                r = path_find_last_component(p, /* accept_dot_dot= */ false, &e, /* ret= */ NULL);
                if (r <= 0)
                        break;
                p[e - p] = '\0';
        }

        r = sd_json_buildo(&effective_fields, SD_JSON_BUILD_PAIR_STRING("type", "effective"));
        if (r < 0)
                return r;

        /* CGROUP_LIMIT_MAX if there's no limit anywhere up the tree */
        r = metric_build_send_unsigned(
                mf + CGROUP_MEMORY_LIMIT, link, unit, limit, effective_fields);
        if (r < 0)
                return r;

        if (limit == CGROUP_LIMIT_MAX || limit <= current)
                return 0;

        r = sd_json_buildo(&available_fields, SD_JSON_BUILD_PAIR_STRING("type", "available"));
        if (r < 0)
                return r;

        return metric_build_send_unsigned(
                mf + CGROUP_MEMORY_USAGE, link, unit, limit - current, available_fields);
}

int report_cgroup_memory_send(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit) {

        static const struct {
                const char *attribute;
                const char *type;
                CGroupMetricFamily family;
        } single_attributes[] = {
                { "memory.current",         "current",         CGROUP_MEMORY_USAGE },
                { "memory.peak",            "peak",            CGROUP_MEMORY_USAGE },
                { "memory.swap.current",    "swap_current",    CGROUP_MEMORY_USAGE },
                { "memory.swap.peak",       "swap_peak",       CGROUP_MEMORY_USAGE },
                { "memory.zswap.current",   "zswap_current",   CGROUP_MEMORY_USAGE },
                { "memory.min",             "min",             CGROUP_MEMORY_LIMIT },
                { "memory.low",             "low",             CGROUP_MEMORY_LIMIT },
                { "memory.high",            "high",            CGROUP_MEMORY_LIMIT },
                { "memory.max",             "max",             CGROUP_MEMORY_LIMIT },
                { "memory.swap.high",       "swap_high",       CGROUP_MEMORY_LIMIT },
                { "memory.swap.max",        "swap_max",        CGROUP_MEMORY_LIMIT },
                { "memory.zswap.max",       "zswap_max",       CGROUP_MEMORY_LIMIT },
        };

#define EVENT(k, family) { k, NULL, family, 1 }
        static const CGroupKeyedMetric memory_events[] = {
                EVENT("low",            CGROUP_MEMORY_EVENTS),
                EVENT("high",           CGROUP_MEMORY_EVENTS),
                EVENT("max",            CGROUP_MEMORY_EVENTS),
                EVENT("oom",            CGROUP_MEMORY_EVENTS),
                EVENT("oom_kill",       CGROUP_MEMORY_EVENTS),
                EVENT("oom_group_kill", CGROUP_MEMORY_EVENTS),
                EVENT("sock_throttled", CGROUP_MEMORY_EVENTS),
        }, memory_events_local[] = {
                EVENT("low",            CGROUP_MEMORY_EVENTS_LOCAL),
                EVENT("high",           CGROUP_MEMORY_EVENTS_LOCAL),
                EVENT("max",            CGROUP_MEMORY_EVENTS_LOCAL),
                EVENT("oom",            CGROUP_MEMORY_EVENTS_LOCAL),
                EVENT("oom_kill",       CGROUP_MEMORY_EVENTS_LOCAL),
                EVENT("oom_group_kill", CGROUP_MEMORY_EVENTS_LOCAL),
                EVENT("sock_throttled", CGROUP_MEMORY_EVENTS_LOCAL),
        };
#undef EVENT

#define BYTES(k)   { k, NULL, CGROUP_MEMORY_STAT_BYTES,  1 }
#define COUNTER(k) { k, NULL, CGROUP_MEMORY_STAT_EVENTS, 1 }
        static const CGroupKeyedMetric memory_stat[] = {
                BYTES("anon"), BYTES("file"), BYTES("kernel"), BYTES("kernel_stack"),
                BYTES("pagetables"), BYTES("sec_pagetables"), BYTES("percpu"), BYTES("sock"),
                BYTES("vmalloc"), BYTES("shmem"), BYTES("zswap"), BYTES("zswapped"),
                BYTES("file_mapped"), BYTES("file_dirty"), BYTES("file_writeback"), BYTES("swapcached"),
                BYTES("anon_thp"), BYTES("file_thp"), BYTES("shmem_thp"),
                BYTES("inactive_anon"), BYTES("active_anon"), BYTES("inactive_file"), BYTES("active_file"),
                BYTES("unevictable"), BYTES("slab_reclaimable"), BYTES("slab_unreclaimable"), BYTES("slab"),
                BYTES("hugetlb"), BYTES("zswap_incomp"),

                COUNTER("workingset_refault_anon"), COUNTER("workingset_refault_file"),
                COUNTER("workingset_activate_anon"), COUNTER("workingset_activate_file"),
                COUNTER("workingset_restore_anon"), COUNTER("workingset_restore_file"),
                COUNTER("workingset_nodereclaim"),
                COUNTER("pswpin"), COUNTER("pswpout"), COUNTER("pgscan"), COUNTER("pgsteal"),
                COUNTER("pgscan_kswapd"), COUNTER("pgscan_direct"),
                COUNTER("pgscan_khugepaged"), COUNTER("pgscan_proactive"),
                COUNTER("pgsteal_kswapd"), COUNTER("pgsteal_direct"),
                COUNTER("pgsteal_khugepaged"), COUNTER("pgsteal_proactive"),
                COUNTER("pgfault"), COUNTER("pgmajfault"), COUNTER("pgrefill"),
                COUNTER("pgactivate"), COUNTER("pgdeactivate"), COUNTER("pglazyfree"), COUNTER("pglazyfreed"),
                COUNTER("swpin_zero"), COUNTER("swpout_zero"),
                COUNTER("zswpin"), COUNTER("zswpout"), COUNTER("zswpwb"),
                COUNTER("thp_fault_alloc"), COUNTER("thp_collapse_alloc"),
                COUNTER("thp_swpout"), COUNTER("thp_swpout_fallback"),
                COUNTER("numa_pages_migrated"), COUNTER("numa_pte_updates"), COUNTER("numa_hint_faults"),
                COUNTER("pgdemote_kswapd"), COUNTER("pgdemote_direct"),
                COUNTER("pgdemote_khugepaged"), COUNTER("pgdemote_proactive"),
        };
#undef BYTES
#undef COUNTER

        static const CGroupKeyedMetric memory_swap_events[] = {
                { "high", "swap_high", CGROUP_MEMORY_EVENTS, 1 },
                { "max",  "swap_max",  CGROUP_MEMORY_EVENTS, 1 },
                { "fail", "swap_fail", CGROUP_MEMORY_EVENTS, 1 },
        };

        int r;

        assert(mf);
        assert(link);
        assert(path);
        assert(unit);

        FOREACH_ELEMENT(a, single_attributes) {
                r = report_cgroup_send_cgroup_attribute(mf + a->family, link, path, unit, a->attribute, a->type);
                if (r < 0)
                        return r;
        }

        r = send_memory_available(mf, link, path, unit);
        if (r < 0)
                return r;

        r = report_cgroup_send_cgroup_keyed_attribute(mf, link, path, unit, "memory.events", memory_events, ELEMENTSOF(memory_events));
        if (r < 0)
                return r;

        r = report_cgroup_send_cgroup_keyed_attribute(mf, link, path, unit, "memory.events.local", memory_events_local, ELEMENTSOF(memory_events_local));
        if (r < 0)
                return r;

        r = report_cgroup_send_cgroup_keyed_attribute(mf, link, path, unit, "memory.swap.events", memory_swap_events, ELEMENTSOF(memory_swap_events));
        if (r < 0)
                return r;

        r = report_cgroup_send_cgroup_keyed_attribute(mf, link, path, unit, "memory.stat", memory_stat, ELEMENTSOF(memory_stat));
        if (r < 0)
                return r;

        return 0;
}
