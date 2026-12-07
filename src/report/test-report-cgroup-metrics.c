/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/mount.h>
#include <sys/socket.h>

#include "sd-event.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "cgroup-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "mkdir.h"
#include "mount-util.h"
#include "namespace-util.h"
#include "path-util.h"
#include "report-cgroup.h"
#include "report-server.h"
#include "rm-rf.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "varlink-util.h"

typedef struct ExpectedMetric {
        const char *family;
        const char *type;
        const char *device;
        uint64_t value;
        bool seen;
} ExpectedMetric;

typedef struct MetricTest {
        ExpectedMetric *expected;
        size_t n_expected;
} MetricTest;

static int reply_metric(sd_varlink *link, sd_json_variant *parameters, const char *error_id, sd_varlink_reply_flags_t flags, void *userdata) {
        MetricTest *data = ASSERT_PTR(userdata);

        if (error_id) {
                ASSERT_STREQ(error_id, "io.systemd.Metrics.NoSuchMetric");
                ASSERT_EQ(data->n_expected, 0U);
        } else {
                const char *name = sd_json_variant_string(sd_json_variant_by_key(parameters, "name"));
                sd_json_variant *fields = sd_json_variant_by_key(parameters, "fields");
                const char *type = sd_json_variant_string(sd_json_variant_by_key(fields, "type"));
                const char *device = sd_json_variant_string(sd_json_variant_by_key(fields, "device"));
                bool found = false;

                ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(parameters, "object")), "test-metrics.service");
                for (size_t i = 0; i < data->n_expected; i++) {
                        ExpectedMetric *e = data->expected + i;

                        if (!streq(name, strjoina(METRIC_IO_SYSTEMD_CGROUP_PREFIX, e->family)) ||
                            !streq_ptr(type, e->type) || !streq_ptr(device, e->device))
                                continue;

                        ASSERT_FALSE(e->seen);
                        ASSERT_TRUE(sd_json_variant_is_unsigned(sd_json_variant_by_key(parameters, "value")));
                        ASSERT_EQ(sd_json_variant_unsigned(sd_json_variant_by_key(parameters, "value")), e->value);
                        if (!e->type && !e->device && !streq(e->family, "IOPerDeviceWeight"))
                                ASSERT_NULL(fields);
                        e->seen = found = true;
                        break;
                }
                if (!found)
                        log_error("Unexpected metric: %s type=%s device=%s", name, strna(type), strna(device));
                ASSERT_TRUE(found);
        }

        if (!FLAGS_SET(flags, SD_VARLINK_REPLY_CONTINUES))
                ASSERT_OK(sd_event_exit(sd_varlink_get_event(link), 0));
        return 0;
}

static void check_metrics(ExpectedMetric *expected, size_t n_expected) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *client = NULL;
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        MetricTest data = { expected, n_expected };

        for (size_t i = 0; i < n_expected; i++)
                expected[i].seen = false;

        ASSERT_OK(sd_event_default(&event));
        ASSERT_OK(varlink_server_new(&server, 0, NULL));
        ASSERT_OK(report_server_setup(server));
        ASSERT_OK(sd_varlink_server_attach_event(server, event, 0));
        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, pair));
        ASSERT_OK(sd_varlink_server_add_connection(server, pair[0], NULL));
        TAKE_FD(pair[0]);
        ASSERT_OK(sd_varlink_connect_fd(&client, pair[1]));
        TAKE_FD(pair[1]);
        sd_varlink_set_userdata(client, &data);
        ASSERT_OK(sd_varlink_bind_reply(client, reply_metric));
        ASSERT_OK(sd_varlink_attach_event(client, event, 0));
        ASSERT_OK(sd_varlink_observe(client, "io.systemd.Metrics.List", NULL));
        ASSERT_OK(sd_event_loop(event));

        for (size_t i = 0; i < n_expected; i++)
                ASSERT_TRUE(expected[i].seen);
}

static char* fixture_new(void) {
        char *path = ASSERT_PTR(strdup("/sys/fs/cgroup/test.slice"));

        ASSERT_OK(mkdir_p(strjoina(path, "/test-metrics.service"), 0755));
        return path;
}

static void fixture_write(const char *path, const char *attribute, const char *contents) {
        ASSERT_OK(write_string_file(strjoina(path, "/", attribute), contents, WRITE_STRING_FILE_CREATE));
}

#define METRIC(family, type, value) { family, type, NULL, value }
#define DEVICE_METRIC(family, type, device, value) { family, type, device, value }

TEST(cpu_metrics) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("CpuUsage", "total", 123000),
                METRIC("CpuUsage", "user", 45000),
                METRIC("CpuUsage", "system", 78000),
                METRIC("CpuBandwidthStatsPeriods", "nr_periods", 11),
                METRIC("CpuBandwidthStatsPeriods", "nr_throttled", 7),
                METRIC("CpuBandwidthStatsPeriods", "nr_bursts", 2),
                METRIC("CpuBandwidthStats", "throttled", 9000),
                METRIC("CpuBandwidthStats", "burst", 3000),
                METRIC("CpuBandwidthStats", "throttled_local", 4000),
                METRIC("CpuMax", "quota", 20000000),
                METRIC("CpuMax", "period", 100000000),
                METRIC("CpuMax", "burst", 5000000),
                METRIC("CpuWeight", NULL, 123),
        };

        fixture_write(unit, "cpu.stat", "usage_usec 123\nuser_usec 45\nsystem_usec 78\n"
                      "nr_periods 11\nnr_throttled 7\nnr_bursts 2\nthrottled_usec 9\nburst_usec 3\n");
        fixture_write(unit, "cpu.stat.local", "throttled_usec 4\n");
        fixture_write(unit, "cpu.max", "20000 100000\n");
        fixture_write(unit, "cpu.max.burst", "5000\n");
        fixture_write(unit, "cpu.weight", "123\n");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(cpu_sparse_and_invalid) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("CpuUsage", "total", 12000),
                METRIC("CpuMax", "quota", UINT64_MAX),
                METRIC("CpuMax", "period", 100000000),
        };

        fixture_write(unit, "cpu.stat", "usage_usec 12\nuser_usec garbage\n"
                      "system_usec 18446744073709551615\nunknown_key 42\n");
        fixture_write(unit, "cpu.max", "max 100000\n");
        fixture_write(unit, "cpu.max.burst", "18446744073709551615\n");
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write(unit, "cpu.max", "invalid\n");
        check_metrics(expected, 1);
}

TEST(io_metrics) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                DEVICE_METRIC("IOPerDeviceBytes", "read", "240:0", 100),
                DEVICE_METRIC("IOPerDeviceBytes", "write", "240:0", 200),
                DEVICE_METRIC("IOPerDeviceBytes", "discard", "240:0", 300),
                DEVICE_METRIC("IOPerDeviceOperations", "read", "240:0", 1),
                DEVICE_METRIC("IOPerDeviceOperations", "write", "240:0", 2),
                DEVICE_METRIC("IOPerDeviceOperations", "discard", "240:0", 3),
                DEVICE_METRIC("IOPerDeviceBytes", "read", "240:1", 400),
                DEVICE_METRIC("IOPerDeviceBytes", "write", "240:1", 500),
                DEVICE_METRIC("IOPerDeviceBytes", "discard", "240:1", 600),
                DEVICE_METRIC("IOPerDeviceOperations", "read", "240:1", 4),
                DEVICE_METRIC("IOPerDeviceOperations", "write", "240:1", 5),
                DEVICE_METRIC("IOPerDeviceOperations", "discard", "240:1", 6),
                METRIC("IOReadBytes", NULL, 500),
                METRIC("IOWriteBytes", NULL, 700),
                METRIC("IODiscardBytes", NULL, 900),
                METRIC("IOReadOperations", NULL, 5),
                METRIC("IOWriteOperations", NULL, 7),
                METRIC("IODiscardOperations", NULL, 9),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "240:0", 1048576),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "write", "240:0", CGROUP_LIMIT_MAX),
                DEVICE_METRIC("IOPerDeviceMaxOperationsPerSec", "read", "240:0", CGROUP_LIMIT_MAX),
                DEVICE_METRIC("IOPerDeviceMaxOperationsPerSec", "write", "240:0", 50),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "write", "240:1", CGROUP_LIMIT_MAX),
                DEVICE_METRIC("IOPerDeviceMaxOperationsPerSec", "read", "240:1", CGROUP_LIMIT_MAX),
                DEVICE_METRIC("IOPerDeviceMaxOperationsPerSec", "write", "240:1", CGROUP_LIMIT_MAX),
                METRIC("IOPerDeviceWeight", NULL, 100),
                DEVICE_METRIC("IOPerDeviceWeight", NULL, "240:0", 200),
        };

        fixture_write(unit, "io.stat", "not-a-device rbytes=999\n"
                      "240:0 rbytes=100 wbytes=200 dbytes=300 rios=1 wios=2 dios=3 unknown=8\n"
                      "240:1 rbytes=400 wbytes=500 dbytes=600 rios=4 wios=5 dios=6\n");
        fixture_write(unit, "io.max", "240:0 rbps=1048576 wbps=max riops=max wiops=50\n"
                      "240:1 rbps=garbage wbps=max riops=max wiops=max\n");
        fixture_write(unit, "io.weight", "default 100\n240:0 200\ninvalid 999\n240:1 garbage\n");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(io_empty) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        ExpectedMetric expected[] = {
                METRIC("IOReadBytes", NULL, 0),
                METRIC("IOWriteBytes", NULL, 0),
                METRIC("IODiscardBytes", NULL, 0),
                METRIC("IOReadOperations", NULL, 0),
                METRIC("IOWriteOperations", NULL, 0),
                METRIC("IODiscardOperations", NULL, 0),
        };

        fixture_write(strjoina(path, "/test-metrics.service"), "io.stat", "");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(memory_metrics) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("MemoryUsage", "current", 100),
                METRIC("MemoryUsage", "peak", 200),
                METRIC("MemoryUsage", "swap_current", 10),
                METRIC("MemoryUsage", "swap_peak", 20),
                METRIC("MemoryUsage", "zswap_current", 5),
                METRIC("MemoryLimit", "min", 0),
                METRIC("MemoryLimit", "low", 50),
                METRIC("MemoryLimit", "high", 800),
                METRIC("MemoryLimit", "max", 1000),
                METRIC("MemoryLimit", "swap_high", 300),
                METRIC("MemoryLimit", "swap_max", UINT64_MAX),
                METRIC("MemoryLimit", "zswap_max", 250),
                METRIC("MemoryLimit", "effective", 500),
                METRIC("MemoryUsage", "available", 400),
                METRIC("MemoryEvents", "oom", 2),
                METRIC("MemoryEvents", "oom_kill", 1),
                METRIC("MemoryEventsLocal", "oom", 1),
                METRIC("MemoryEvents", "swap_high", 3),
                METRIC("MemoryEvents", "swap_max", 4),
                METRIC("MemoryEvents", "swap_fail", 5),
                METRIC("MemoryStatBytes", "anon", 64),
                METRIC("MemoryStatBytes", "file", 36),
                METRIC("MemoryStatEvents", "pgfault", 17),
                METRIC("MemoryStatEvents", "pgmajfault", 2),
        };

        fixture_write(path, "memory.max", "500\n");
        fixture_write(unit, "memory.current", "100\n");
        fixture_write(unit, "memory.peak", "200\n");
        fixture_write(unit, "memory.swap.current", "10\n");
        fixture_write(unit, "memory.swap.peak", "20\n");
        fixture_write(unit, "memory.zswap.current", "5\n");
        fixture_write(unit, "memory.min", "0\n");
        fixture_write(unit, "memory.low", "50\n");
        fixture_write(unit, "memory.high", "800\n");
        fixture_write(unit, "memory.max", "1000\n");
        fixture_write(unit, "memory.swap.high", "300\n");
        fixture_write(unit, "memory.swap.max", "max\n");
        fixture_write(unit, "memory.zswap.max", "250\n");
        fixture_write(unit, "memory.events", "oom 2\noom_kill 1\n");
        fixture_write(unit, "memory.events.local", "oom 1\n");
        fixture_write(unit, "memory.swap.events", "high 3\nmax 4\nfail 5\n");
        fixture_write(unit, "memory.stat", "anon 64\nfile 36\npgfault 17\npgmajfault 2\nkernel garbage\n");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(memory_available_limits) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("MemoryUsage", "current", 100),
                METRIC("MemoryLimit", "effective", UINT64_MAX),
                METRIC("MemoryUsage", "available", 50),
        };

        fixture_write(unit, "memory.current", "100\n");
        check_metrics(expected, 2);

        fixture_write(path, "memory.high", "150\n");
        expected[1].value = 150;
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write(path, "memory.high", "80\n");
        expected[1].value = 80;
        check_metrics(expected, 2);
}

TEST(tasks_metrics) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("TasksCurrent", NULL, 3),
                METRIC("TasksMax", NULL, 50),
                METRIC("TasksPeak", NULL, 7),
                METRIC("TasksEvents", "max", 4),
                METRIC("TasksEvents", "max_local", 2),
        };

        fixture_write(unit, "pids.current", "3\n");
        fixture_write(unit, "pids.max", "50\n");
        fixture_write(unit, "pids.peak", "7\n");
        fixture_write(unit, "pids.events", "max 4\n");
        fixture_write(unit, "pids.events.local", "max 2\n");
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write(unit, "pids.max", "max\n");
        expected[1].value = UINT64_MAX;
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(missing_attributes) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();

        check_metrics(NULL, 0);
}

TEST(graceful_keyed_attribute) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        _cleanup_free_ char *first = NULL, *second = NULL;
        char *values[2] = {};
        const char *cgroup = ASSERT_PTR(startswith(path, "/sys/fs/cgroup"));

        fixture_write(path, "cpu.stat", "usage_usec 12\nunknown 99\n");
        ASSERT_EQ(cg_get_keyed_attribute_graceful(cgroup, "cpu.stat",
                                                STRV_MAKE("missing", "usage_usec"), values), 1);
        first = values[0];
        second = values[1];
        ASSERT_NULL(first);
        ASSERT_STREQ(second, "12");

        ASSERT_ERROR(cg_get_keyed_attribute(cgroup, "cpu.stat",
                                           STRV_MAKE("missing", "usage_usec"), values), ENXIO);
        ASSERT_NULL(values[0]);
        ASSERT_PTR_EQ(values[1], second);

        second = mfree(second);
        values[1] = NULL;
        fixture_write(path, "cpu.stat", "unknown 99\n");
        ASSERT_EQ(cg_get_keyed_attribute_graceful(cgroup, "cpu.stat",
                                                STRV_MAKE("missing", "usage_usec"), values), 0);
        ASSERT_NULL(values[0]);
        ASSERT_NULL(values[1]);

        fixture_write(path, "cpu.stat", "usage_usec 12\nusage_usec 13\n");
        ASSERT_ERROR(cg_get_keyed_attribute_graceful(cgroup, "cpu.stat",
                                                   STRV_MAKE("missing", "usage_usec"), values), EBADMSG);
        ASSERT_NULL(values[0]);
        ASSERT_NULL(values[1]);
}

static int intro(void) {
        int r;

        /* We have to mount tmpfs on /sys/fs/cgroup in order to create a fake cgroup hierarchy for testing */
        r = detach_mount_namespace_harder(0, 0);
        if (ERRNO_IS_NEG_PRIVILEGE(r) || ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return log_tests_skipped_errno(r, "Private mount namespace unavailable");
        ASSERT_OK(r);
        ASSERT_OK(mount_nofollow_verbose(LOG_ERR, "tmpfs", "/sys/fs/cgroup", "tmpfs", MS_NOSUID|MS_NODEV, NULL));
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
