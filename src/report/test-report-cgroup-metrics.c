/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/mount.h>
#include <sys/socket.h>

#include "sd-device.h"
#include "sd-event.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "cgroup-util.h"
#include "devnum-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "json-util.h"
#include "mkdir.h"
#include "mount-util.h"
#include "namespace-util.h"
#include "path-util.h"
#include "report-cgroup.h"
#include "report-server.h"
#include "rm-rf.h"
#include "string-util.h"
#include "tests.h"
#include "time-util.h"
#include "varlink-util.h"

/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ int __real_sd_device_new_from_devnum(sd_device **ret, char type, dev_t devnum);
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ int __wrap_sd_device_new_from_devnum(sd_device **ret, char type, dev_t devnum);

int __wrap_sd_device_new_from_devnum(sd_device **ret, char type, dev_t devnum) {
        return __real_sd_device_new_from_devnum(ret, type, devnum);
}

typedef struct ExpectedMetric {
        const char *family;
        const char *type;
        const char *device;
        uint64_t value;
        bool seen;
        const char *object;
        bool no_device_node;
} ExpectedMetric;

typedef struct MetricTest {
        ExpectedMetric *expected;
        size_t n_expected;
        sd_varlink *client;
        sd_varlink_server *server;
        sd_event *event;
        bool complete;
} MetricTest;

static void metric_test_done(MetricTest *data) {
        sd_varlink_unref(data->client);
        sd_varlink_server_unref(data->server);
        sd_event_unref(data->event);
}

static int reply_metric(sd_varlink *link, sd_json_variant *parameters, const char *error_id, sd_varlink_reply_flags_t flags, void *userdata) {
        MetricTest *data = ASSERT_PTR(userdata);

        if (error_id) {
                ASSERT_STREQ(error_id, "io.systemd.Metrics.NoSuchMetric");
                ASSERT_EQ(data->n_expected, 0U);
        } else {
                struct {
                        const char *name, *object;
                        sd_json_variant *fields;
                        uint64_t value;
                } reply = {};
                static const sd_json_dispatch_field reply_table[] = {
                        { "name",   SD_JSON_VARIANT_STRING,   sd_json_dispatch_const_string,  voffsetof(reply, name),   SD_JSON_MANDATORY },
                        { "object", SD_JSON_VARIANT_STRING,   sd_json_dispatch_const_string,  voffsetof(reply, object), SD_JSON_NULLABLE  },
                        { "fields", SD_JSON_VARIANT_OBJECT,   sd_json_dispatch_variant_noref, voffsetof(reply, fields), SD_JSON_NULLABLE },
                        { "value",  SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint64,        voffsetof(reply, value),  SD_JSON_MANDATORY },
                        {}
                };
                struct {
                        const char *type, *device_node;
                        dev_t devno;
                }  metric_fields = {};
                static const sd_json_dispatch_field fields_table[] = {
                        { "type",       SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, voffsetof(metric_fields, type),        0 },
                        { "device",     SD_JSON_VARIANT_OBJECT, json_dispatch_devnum,          voffsetof(metric_fields, devno),       0 },
                        { "deviceNode", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, voffsetof(metric_fields, device_node), 0 },
                        {}
                };

                bool found = false;
                int r;

                r = sd_json_dispatch(parameters, reply_table, SD_JSON_ALLOW_EXTENSIONS, &reply);
                ASSERT_OK(r);

                if (reply.fields && !sd_json_variant_is_null(reply.fields)) {
                        r = sd_json_dispatch(reply.fields, fields_table, SD_JSON_ALLOW_EXTENSIONS, &metric_fields);
                        ASSERT_OK(r);
                        if (sd_json_variant_by_key(reply.fields, "device"))
                                ASSERT_NE(metric_fields.devno, (dev_t) 0);
                }

                const char *family = ASSERT_PTR(startswith(reply.name, METRIC_IO_SYSTEMD_CGROUP_PREFIX));

                for (size_t i = 0; i < data->n_expected; i++) {
                        ExpectedMetric *e = data->expected + i;
                        dev_t expected_devno = 0;

                        if (!streq(family, e->family) ||
                            !streq_ptr(metric_fields.type, e->type) ||
                            !streq_ptr(reply.object, e->object ?: "test-metrics.service"))
                                continue;

                        if (e->device)
                                ASSERT_OK(parse_devnum(e->device, &expected_devno));
                        if (metric_fields.devno != expected_devno)
                                continue;

                        ASSERT_FALSE(e->seen);
                        ASSERT_EQ(reply.value, e->value);
                        if (!e->type && !e->device)
                                ASSERT_TRUE(!reply.fields || sd_json_variant_is_null(reply.fields));
                        if (e->no_device_node)
                                ASSERT_NULL(metric_fields.device_node);
                        e->seen = found = true;
                        break;
                }
                if (!found)
                        log_error("Unexpected metric: %s type=%s device=%s",
                                  reply.name, strna(metric_fields.type),
                                  metric_fields.devno != 0 ? FORMAT_DEVNUM(metric_fields.devno) : "n/a");
                ASSERT_TRUE(found);
        }

        if (!FLAGS_SET(flags, SD_VARLINK_REPLY_CONTINUES))
                data->complete = true;
        return 0;
}

static void metric_test_setup(MetricTest *data) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;

        ASSERT_OK(sd_event_default(&data->event));
        ASSERT_OK(varlink_server_new(&data->server, /* flags= */ 0, /* userdata= */ NULL));
        ASSERT_OK(report_server_setup(data->server));
        ASSERT_OK(sd_varlink_server_attach_event(data->server, data->event, /* priority= */ 0));
        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, pair));
        ASSERT_OK(sd_varlink_server_add_connection(data->server, pair[0], /* ret= */ NULL));
        TAKE_FD(pair[0]);
        ASSERT_OK(sd_varlink_connect_fd(&data->client, pair[1]));
        TAKE_FD(pair[1]);
        sd_varlink_set_userdata(data->client, data);
        ASSERT_OK(sd_varlink_bind_reply(data->client, reply_metric));
        ASSERT_OK(sd_varlink_attach_event(data->client, data->event, /* priority= */ 0));
}

static void metric_test_list(MetricTest *data, ExpectedMetric *expected, size_t n_expected) {
        data->expected = expected;
        data->n_expected = n_expected;
        for (size_t i = 0; i < n_expected; i++)
                expected[i].seen = false;

        data->complete = false;
        ASSERT_OK(sd_varlink_observe(data->client, "io.systemd.Metrics.List", /* parameters= */ NULL));
        ASSERT_OK(sd_varlink_flush(data->client));
        while (!data->complete)
                ASSERT_GT(sd_event_run(data->event, 5 * USEC_PER_SEC), 0);

        for (size_t i = 0; i < n_expected; i++)
                ASSERT_TRUE(expected[i].seen);
}

static void check_metrics(ExpectedMetric *expected, size_t n_expected) {
        _cleanup_(metric_test_done) MetricTest data = {};

        metric_test_setup(&data);
        metric_test_list(&data, expected, n_expected);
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
                METRIC("IOBytes", "read", 500),
                METRIC("IOBytes", "write", 700),
                METRIC("IOBytes", "discard", 900),
                METRIC("IOOperations", "read", 5),
                METRIC("IOOperations", "write", 7),
                METRIC("IOOperations", "discard", 9),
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
                      "0:0 rbytes=999 wbytes=999 dbytes=999 rios=999 wios=999 dios=999\n"
                      "240:000 rbytes=100 wbytes=200 dbytes=300 rios=1 wios=2 dios=3 unknown=8\n"
                      "240:1 rbytes=400 wbytes=500 dbytes=600 rios=4 wios=5 dios=6\n");
        fixture_write(unit, "io.max", "0:0 rbps=999 wbps=999 riops=999 wiops=999\n"
                      "240:000 rbps=1048576 wbps=max riops=max wiops=50\n"
                      "240:1 rbps=garbage wbps=max riops=max wiops=max\n");
        fixture_write(unit, "io.weight", "default 100\n0:0 999\n240:000 200\ninvalid 999\n240:1 garbage\n");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(io_empty) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        ExpectedMetric expected[] = {
                METRIC("IOBytes", "read", 0),
                METRIC("IOBytes", "write", 0),
                METRIC("IOBytes", "discard", 0),
                METRIC("IOOperations", "read", 0),
                METRIC("IOOperations", "write", 0),
                METRIC("IOOperations", "discard", 0),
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

TEST(memory_ancestor_limits) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        _cleanup_free_ char *middle = ASSERT_PTR(path_join(path, "test-middle.slice"));
        _cleanup_free_ char *nearest = ASSERT_PTR(path_join(middle, "test-middle-inner.slice"));
        _cleanup_free_ char *unit = ASSERT_PTR(path_join(nearest, "test-metrics.service"));
        ExpectedMetric expected[] = {
                METRIC("MemoryUsage", "current", 100),
                METRIC("MemoryLimit", "high", 1000),
                METRIC("MemoryLimit", "effective", 400),
                METRIC("MemoryUsage", "available", 300),
        };

        ASSERT_OK(mkdir_p(unit, 0755));
        fixture_write(path, "memory.max", "400\n");
        fixture_write(middle, "memory.high", "700\n");
        fixture_write(nearest, "memory.max", "900\n");
        fixture_write(unit, "memory.high", "1000\n");
        fixture_write(unit, "memory.current", "100\n");
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write(middle, "memory.high", "300\n");
        expected[2].value = 300;
        expected[3].value = 200;
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write("/sys/fs/cgroup", "memory.max", "200\n");
        expected[2].value = 200;
        expected[3].value = 100;
        check_metrics(expected, ELEMENTSOF(expected));
        ASSERT_OK_ERRNO(unlink("/sys/fs/cgroup/memory.max"));
}

TEST(multiple_units) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *first = strjoina(path, "/test-metrics.service");
        _cleanup_free_ char *second = ASSERT_PTR(path_join(path, "other.service"));
        ExpectedMetric expected[] = {
                METRIC("CpuUsage", "user", 1000),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:3", 10),
                METRIC("MemoryUsage", "peak", 100),
                METRIC("TasksCurrent", NULL, 2),
                { .family = "CpuUsage", .type = "system", .value = 7000, .object = "other.service" },
                { .family = "IOPerDeviceMaxBytesPerSec", .type = "write", .device = "0:1",
                  .value = 20, .object = "other.service" },
                { .family = "MemoryUsage", .type = "swap_current", .value = 200, .object = "other.service" },
                { .family = "TasksMax", .value = 9, .object = "other.service" },
        };

        ASSERT_OK(mkdir_p(second, 0755));
        fixture_write(first, "cpu.stat", "user_usec 1\n");
        fixture_write(first, "io.max", "0:3 rbps=10\n");
        fixture_write(first, "memory.peak", "100\n");
        fixture_write(first, "pids.current", "2\n");
        fixture_write(second, "cpu.stat", "system_usec 7\n");
        fixture_write(second, "io.max", "0:1 wbps=20\n");
        fixture_write(second, "memory.swap.current", "200\n");
        fixture_write(second, "pids.max", "9\n");
        check_metrics(expected, ELEMENTSOF(expected));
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

static int intro(void) {
        int r;

        /* We have to mount tmpfs on /sys/fs/cgroup in order to create a fake cgroup hierarchy for testing.
        If /sys/fs/cgroup isn't present, we'll skip this test. */
        r = detach_mount_namespace_harder(/* target_uid= */ 0, /* target_gid= */ 0);
        if (ERRNO_IS_NEG_PRIVILEGE(r) || ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return log_tests_skipped_errno(r, "Private mount namespace unavailable");
        ASSERT_OK(r);
        r = mount_nofollow_verbose(LOG_DEBUG, "tmpfs", "/sys/fs/cgroup", "tmpfs", MS_NOSUID|MS_NODEV, /* options= */ NULL);
        if (r == -ENOENT || ERRNO_IS_NEG_PRIVILEGE(r) || ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return log_tests_skipped_errno(r, "Cannot mount fake cgroup hierarchy on /sys/fs/cgroup");
        ASSERT_OK(r);
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
