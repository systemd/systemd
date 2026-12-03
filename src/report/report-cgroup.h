/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef struct MetricFamily MetricFamily;

#define METRIC_IO_SYSTEMD_CGROUP_PREFIX "io.systemd.CGroup."

typedef enum CGroupMetricFamily {
        CGROUP_CPU_BANDWIDTH_STATS,
        CGROUP_CPU_BANDWIDTH_STATS_PERIODS,
        CGROUP_CPU_MAX,
        CGROUP_CPU_USAGE,
        CGROUP_CPU_WEIGHT,
        CGROUP_IO_DISCARD_BYTES,
        CGROUP_IO_DISCARD_OPERATIONS,
        CGROUP_IO_PER_DEVICE_BYTES,
        CGROUP_IO_PER_DEVICE_MAX_BYTES_PER_SEC,
        CGROUP_IO_PER_DEVICE_MAX_OPERATIONS_PER_SEC,
        CGROUP_IO_PER_DEVICE_OPERATIONS,
        CGROUP_IO_PER_DEVICE_WEIGHT,
        CGROUP_IO_READ_BYTES,
        CGROUP_IO_READ_OPERATIONS,
        CGROUP_IO_WRITE_BYTES,
        CGROUP_IO_WRITE_OPERATIONS,
        CGROUP_MEMORY_EVENTS,
        CGROUP_MEMORY_EVENTS_LOCAL,
        CGROUP_MEMORY_LIMIT,
        CGROUP_MEMORY_STAT_BYTES,
        CGROUP_MEMORY_STAT_EVENTS,
        CGROUP_MEMORY_USAGE,
        CGROUP_PRESSURE_AVG10,
        CGROUP_PRESSURE_AVG60,
        CGROUP_PRESSURE_AVG300,
        CGROUP_PRESSURE_STALL_SECONDS,
        CGROUP_TASKS_CURRENT,
        CGROUP_TASKS_EVENTS,
        CGROUP_TASKS_MAX,
        CGROUP_TASKS_PEAK,
        _CGROUP_METRIC_FAMILY_MAX,
} CGroupMetricFamily;

assert_cc(CGROUP_CPU_BANDWIDTH_STATS == 0);
/* report_cgroup_pressure_send() indexes these relative to CGROUP_PRESSURE_AVG10 */
assert_cc(CGROUP_PRESSURE_AVG60 == CGROUP_PRESSURE_AVG10 + 1);
assert_cc(CGROUP_PRESSURE_AVG300 == CGROUP_PRESSURE_AVG10 + 2);
assert_cc(CGROUP_PRESSURE_STALL_SECONDS == CGROUP_PRESSURE_AVG10 + 3);

/* One key of a flat keyed cgroup attribute such as cpu.stat or memory.events */
typedef struct CGroupKeyedMetric {
        const char *key;
        const char *type;               /* NULL: use key as type */
        CGroupMetricFamily family;
        uint64_t scale;                 /* 0 or 1: send as is, otherwise multiply, e.g. NSEC_PER_USEC */
} CGroupKeyedMetric;

int send_cgroup_metric(const MetricFamily *mf, sd_varlink *link, const char *unit, const char *type, uint64_t v);

int send_cgroup_attribute(const MetricFamily *mf, sd_varlink *link, const char *path, const char *unit, const char *attribute, const char *type);

int send_cgroup_keyed_attribute(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit,
                const char *attribute,
                const CGroupKeyedMetric *map,
                size_t n_map);

int report_cgroup_pressure_send(const MetricFamily *mf, sd_varlink *link, const char *cgroup_fs_path, const char *unit);

int cgroup_cpu_send(const MetricFamily *mf, sd_varlink *link, const char *cgroup_fs_path, const char *unit);

int cgroup_io_send(const MetricFamily *mf, sd_varlink *link, const char *cgroup_fs_path, const char *unit);

int cgroup_memory_send(const MetricFamily *mf, sd_varlink *link, const char *cgroup_fs_path, const char *unit);

int cgroup_tasks_send(const MetricFamily *mf, sd_varlink *link, const char *cgroup_fs_path, const char *unit);
