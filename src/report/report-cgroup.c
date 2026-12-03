/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "cgroup-util.h"
#include "errno-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fileio.h"
#include "log.h"
#include "metrics.h"
#include "parse-util.h"
#include "path-util.h"
#include "psi-util.h"
#include "report-cgroup.h"
#include "report-server.h"
#include "string-util.h"
#include "time-util.h"
#include "varlink-io.systemd.Metrics.h"
#include "varlink-util.h"
#include "verbs.h"

COMMAND(
        "systemd-report-cgroup\0",
        "Report cgroup metrics.",
        .option_namespace = "common",
);

const sd_varlink_server_flags_t report_server_flags = SD_VARLINK_SERVER_INHERIT_USERDATA;

int send_cgroup_metric(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *unit,
                const char *type,
                uint64_t v) {

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *fields = NULL;
        int r;

        assert(mf);
        assert(link);
        assert(unit);

        /* Families without a type (e.g. CpuWeight) are sent without fields */
        if (type) {
                r = sd_json_buildo(&fields, SD_JSON_BUILD_PAIR_STRING("type", type));
                if (r < 0)
                        return r;
        }

        return metric_build_send_unsigned(mf, link, unit, v, fields);
}

int send_cgroup_attribute(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit,
                const char *attribute,
                const char *type) {

        uint64_t v;
        int r;

        r = cg_get_attribute_as_uint64(path, attribute, &v);
        if (r < 0) {
                if (r != -ENODATA)
                        log_debug_errno(r, "Failed to read %s/%s, ignoring: %m", path, attribute);
                return 0; /* missing field: just don't send it */
        }

        return send_cgroup_metric(mf, link, unit, type, v);
}

int send_cgroup_keyed_attribute(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit,
                const char *attribute,
                const CGroupKeyedMetric *map,
                size_t n_map) {

        char **keys, **values;
        size_t n_values = n_map;
        int n = 0, r;

        assert(mf);
        assert(link);
        assert(path);
        assert(unit);
        assert(attribute);
        assert(map || n_map == 0);

        keys = newa0(char*, n_map + 1);
        values = newa0(char*, n_map);
        CLEANUP_ARRAY(values, n_values, free_many_charp);

        for (size_t i = 0; i < n_map; i++)
                keys[i] = (char*) map[i].key;

        r = cg_get_keyed_attribute_graceful(path, attribute, keys, values);
        if (r < 0) {
                /* Not every cgroup has every file (e.g. the root cgroup, or older kernels) */
                if (r != -ENOENT)
                        log_debug_errno(r, "Failed to read %s/%s, ignoring: %m", path, attribute);
                return 0;
        }

        for (size_t i = 0; i < n_map; i++) {
                uint64_t v, scale = MAX(map[i].scale, UINT64_C(1));

                if (!values[i]) /* key not provided by this kernel */
                        continue;

                r = safe_atou64(values[i], &v);
                if (r < 0) {
                        log_debug_errno(r, "Failed to parse '%s' in %s/%s, ignoring: %m", map[i].key, path, attribute);
                        continue;
                }
                if (v > UINT64_MAX / scale) {
                        log_debug("Value of '%s' in %s/%s is out of range, ignoring.", map[i].key, path, attribute);
                        continue;
                }

                r = send_cgroup_metric(mf + map[i].family, link, unit, map[i].type ?: map[i].key, v * scale);
                if (r < 0)
                        return r;

                n++;
        }

        return n;
}

static int walk_cgroups(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                bool pressure_supported) {

        int r;

        assert(mf);
        assert(path);

        _cleanup_free_ char *unit = NULL;
        r = cg_path_get_unit(path, &unit);
        if (r >= 0) {
                r = cgroup_cpu_send(mf, link, path, unit);
                if (r < 0)
                        return r;

                r = cgroup_io_send(mf, link, path, unit);
                if (r < 0)
                        return r;

                r = cgroup_memory_send(mf, link, path, unit);
                if (r < 0)
                        return r;

                r = cgroup_tasks_send(mf, link, path, unit);
                if (r < 0)
                        return r;

                if (pressure_supported) {
                        _cleanup_free_ char *p = NULL;
                        r = cg_get_path(path, /* suffix= */ NULL, &p);
                        if (r < 0)
                                return log_oom();

                        r = report_cgroup_pressure_send(mf + CGROUP_PRESSURE_AVG10, link, p, unit);
                        if (r < 0)
                                return r;
                }

                /* Flush per unit, so that a large scrape doesn't accumulate in the output buffer. */
                return sd_varlink_flush(link); /* Unit cgroups are leaf nodes for our purposes */
        }

        /* Stop at delegation boundaries — don't descend into delegated subtrees */
        r = cg_is_delegated(path);
        if (r == -ENOENT)
                return 0;
        if (r < 0)
                return log_debug_errno(r, "Failed to check delegation for '%s': %m", path);
        if (r > 0)
                return 0;

        _cleanup_closedir_ DIR *d = NULL;
        r = cg_enumerate_subgroups(path, &d);
        if (r == -ENOENT)
                return 0;
        if (r < 0)
                return log_debug_errno(r, "Failed to enumerate cgroup '%s': %m", path);

        for (;;) {
                _cleanup_free_ char *fn = NULL, *child = NULL;

                r = cg_read_subgroup(d, &fn);
                if (r < 0)
                        return log_debug_errno(r, "Failed to read subgroup from '%s': %m", path);
                if (r == 0)
                        break;

                child = path_join(empty_to_root(path), fn);
                if (!child)
                        return log_oom();

                path_simplify(child);

                r = walk_cgroups(mf, link, child, pressure_supported);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int cgroup_stats_send(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                void *userdata) {

        assert(mf);
        for (size_t i = 0; i < _CGROUP_METRIC_FAMILY_MAX; i++) {
                assert(mf[i].name);
                assert((mf[i].generate != NULL) == (i == CGROUP_CPU_BANDWIDTH_STATS));
        }
        assert(link);
        assert(!userdata);

        return walk_cgroups(mf, link, "", is_pressure_supported() > 0);
}

static const MetricFamily cgroup_metric_family_table[] = {
        /* Keep metrics ordered alphabetically */
        [CGROUP_CPU_BANDWIDTH_STATS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "CpuBandwidthStats",
                "Per unit metric: CFS bandwidth stats in nanoseconds (type=throttled|burst|throttled_local)",
                METRIC_FAMILY_TYPE_COUNTER,
                .generate = cgroup_stats_send,
        },
        [CGROUP_CPU_BANDWIDTH_STATS_PERIODS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "CpuBandwidthStatsPeriods",
                "Per unit metric: CFS bandwidth stats in periods (type=nr_periods|nr_throttled|nr_bursts)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_CPU_MAX] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "CpuMax",
                "Per unit metric: CPU bandwidth limit in nanoseconds, quota is UINT64_MAX if unlimited (type=quota|period|burst)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_CPU_USAGE] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "CpuUsage",
                "Per unit metric: CPU usage in nanoseconds (type=total|user|system)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_CPU_WEIGHT] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "CpuWeight",
                "Per unit metric: CPU weight",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_IO_DISCARD_BYTES] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IODiscardBytes",
                "Per unit metric: Total IO bytes discarded",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_DISCARD_OPERATIONS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IODiscardOperations",
                "Per unit metric: Total IO discard operations",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_PER_DEVICE_BYTES] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOPerDeviceBytes",
                "Per unit metric: IO bytes per device (device=MAJ:MIN, deviceNode=/dev/..., type=read|write|discard)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_PER_DEVICE_MAX_BYTES_PER_SEC] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOPerDeviceMaxBytesPerSec",
                "Per unit metric: IO bandwidth limit in bytes per second per device, not reported if unlimited (device=MAJ:MIN, deviceNode=/dev/..., type=read|write)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_IO_PER_DEVICE_MAX_OPERATIONS_PER_SEC] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOPerDeviceMaxOperationsPerSec",
                "Per unit metric: IO operations per second limit per device, not reported if unlimited (device=MAJ:MIN, deviceNode=/dev/..., type=read|write)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_IO_PER_DEVICE_OPERATIONS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOPerDeviceOperations",
                "Per unit metric: IO operations per device (device=MAJ:MIN, deviceNode=/dev/..., type=read|write|discard)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_PER_DEVICE_WEIGHT] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOPerDeviceWeight",
                "Per unit metric: IO weight per device (device=MAJ:MIN, deviceNode=/dev/...; no device field for the default weight)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_IO_READ_BYTES] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOReadBytes",
                "Per unit metric: Total IO bytes read",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_READ_OPERATIONS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOReadOperations",
                "Per unit metric: Total IO read operations",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_WRITE_BYTES] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOWriteBytes",
                "Per unit metric: Total IO bytes written",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_IO_WRITE_OPERATIONS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "IOWriteOperations",
                "Per unit metric: Total IO write operations",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_MEMORY_EVENTS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "MemoryEvents",
                "Per unit metric: memory events (type=low|high|max|oom|oom_kill|oom_group_kill|sock_throttled|swap_high|swap_max|swap_fail)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_MEMORY_EVENTS_LOCAL] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "MemoryEventsLocal",
                "Per unit metric: local memory events (type=low|high|max|oom|oom_kill|oom_group_kill|sock_throttled)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_MEMORY_LIMIT] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "MemoryLimit",
                "Per unit metric: memory limit in bytes, UINT64_MAX if unlimited (type=min|low|high|max|swap_high|swap_max|zswap_max|effective)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_MEMORY_STAT_BYTES] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "MemoryStatBytes",
                "Per unit metric: memory stat usage values in bytes "
                "(type=anon|file|kernel|kernel_stack|pagetables|sec_pagetables|percpu|sock|vmalloc|"
                "shmem|zswap|zswapped|file_mapped|file_dirty|file_writeback|swapcached|anon_thp|"
                "file_thp|shmem_thp|inactive_anon|active_anon|inactive_file|active_file|unevictable|"
                "slab_reclaimable|slab_unreclaimable|slab|hugetlb|zswap_incomp)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_MEMORY_STAT_EVENTS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "MemoryStatEvents",
                "Per unit metric: memory stat event counters "
                "(type=workingset_refault_anon|workingset_refault_file|workingset_activate_anon|"
                "workingset_activate_file|workingset_restore_anon|workingset_restore_file|"
                "workingset_nodereclaim|pswpin|pswpout|pgscan|pgsteal|pgscan_kswapd|pgscan_direct|"
                "pgscan_khugepaged|pgscan_proactive|pgsteal_kswapd|pgsteal_direct|pgsteal_khugepaged|"
                "pgsteal_proactive|pgfault|pgmajfault|pgrefill|pgactivate|pgdeactivate|pglazyfree|"
                "pglazyfreed|swpin_zero|swpout_zero|zswpin|zswpout|zswpwb|thp_fault_alloc|"
                "thp_collapse_alloc|thp_swpout|thp_swpout_fallback|numa_pages_migrated|"
                "numa_pte_updates|numa_hint_faults|pgdemote_kswapd|pgdemote_direct|"
                "pgdemote_khugepaged|pgdemote_proactive)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_MEMORY_USAGE] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "MemoryUsage",
                "Per unit metric: memory usage in bytes (type=current|available|peak|swap_current|swap_peak|zswap_current)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_PRESSURE_AVG10] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "PressureAvg10",
                "Per unit metric: pressure stall percentage over the last 10s (resource=cpu|memory|io, type=some|full)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_PRESSURE_AVG60] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "PressureAvg60",
                "Per unit metric: pressure stall percentage over the last 60s (resource=cpu|memory|io, type=some|full)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_PRESSURE_AVG300] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "PressureAvg300",
                "Per unit metric: pressure stall percentage over the last 300s (resource=cpu|memory|io, type=some|full)",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_PRESSURE_STALL_SECONDS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "PressureStallSeconds",
                "Per unit metric: total time stalled in seconds (resource=cpu|memory|io, type=some|full)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_TASKS_CURRENT] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "TasksCurrent",
                "Per unit metric: current number of tasks",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_TASKS_EVENTS] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "TasksEvents",
                "Per unit metric: pid limit events (type=max|max_local)",
                METRIC_FAMILY_TYPE_COUNTER,
        },
        [CGROUP_TASKS_MAX] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "TasksMax",
                "Per unit metric: maximum number of tasks, UINT64_MAX if unlimited",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [CGROUP_TASKS_PEAK] = {
                METRIC_IO_SYSTEMD_CGROUP_PREFIX "TasksPeak",
                "Per unit metric: peak number of tasks",
                METRIC_FAMILY_TYPE_GAUGE,
        },
        [_CGROUP_METRIC_FAMILY_MAX] = {}
};

static int vl_method_describe_metrics(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        return metrics_method_describe(cgroup_metric_family_table, link, parameters, flags, userdata);
}

static int vl_method_list_metrics(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        return metrics_method_list(cgroup_metric_family_table, link, parameters, flags, userdata);
}

int report_server_setup(sd_varlink_server *server) {
        int r;

        r = sd_varlink_server_add_interface(server, &vl_interface_io_systemd_Metrics);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interface: %m");

        r = sd_varlink_server_bind_method(server, "io.systemd.Metrics.Describe", vl_method_describe_metrics);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink method: %m");

        return varlink_server_bind_fiber(server, "io.systemd.Metrics.List", vl_method_list_metrics);
}
