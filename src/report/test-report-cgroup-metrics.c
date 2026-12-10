/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <sys/mount.h>
#include <sys/socket.h>

#include "sd-device.h"
#include "sd-event.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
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
#include "time-util.h"
#include "varlink-util.h"

static unsigned io_device_lookups;

/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ int __real_sd_device_new_from_devnum(sd_device **ret, char type, dev_t devnum);
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ int __wrap_sd_device_new_from_devnum(sd_device **ret, char type, dev_t devnum);

int __wrap_sd_device_new_from_devnum(sd_device **ret, char type, dev_t devnum) {
        io_device_lookups++;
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
        sd_json_variant *descriptions;
        int server_fd;
        bool backpressure_observed;
        bool complete;
        bool describing;
        bool allow_missing;
        unsigned n_received;
        const char *remove_path;
        bool disconnect;
} MetricTest;

static void metric_test_done(MetricTest *data) {
        sd_varlink_unref(data->client);
        sd_varlink_server_unref(data->server);
        sd_event_unref(data->event);
        sd_json_variant_unref(data->descriptions);
}

static int reply_metric(sd_varlink *link, sd_json_variant *parameters, const char *error_id, sd_varlink_reply_flags_t flags, void *userdata) {
        MetricTest *data = ASSERT_PTR(userdata);

        if (data->describing) {
                ASSERT_NULL(error_id);
                const char *name = sd_json_variant_string(sd_json_variant_by_key(parameters, "name"));
                const char *type = sd_json_variant_string(sd_json_variant_by_key(parameters, "type"));

                ASSERT_NOT_NULL(name);
                ASSERT_NOT_NULL(type);
                ASSERT_TRUE(sd_json_variant_is_string(sd_json_variant_by_key(parameters, "description")));
                ASSERT_NULL(sd_json_variant_by_key(data->descriptions, name));
                ASSERT_OK(sd_json_variant_set_field_string(&data->descriptions, name, type));
                goto finish;
        }

        if (error_id) {
                ASSERT_STREQ(error_id, "io.systemd.Metrics.NoSuchMetric");
                ASSERT_EQ(data->n_expected, 0U);
        } else {
                const char *name = sd_json_variant_string(sd_json_variant_by_key(parameters, "name"));
                sd_json_variant *fields = sd_json_variant_by_key(parameters, "fields");
                const char *type = sd_json_variant_string(sd_json_variant_by_key(fields, "type"));
                const char *device = sd_json_variant_string(sd_json_variant_by_key(fields, "device"));
                const char *object = sd_json_variant_string(sd_json_variant_by_key(parameters, "object"));
                bool found = false;

                const char *family_type = sd_json_variant_string(sd_json_variant_by_key(data->descriptions, name));
                ASSERT_NOT_NULL(family_type);
                ASSERT_TRUE(STR_IN_SET(family_type, "counter", "gauge"));
                ASSERT_TRUE(sd_json_variant_is_number(sd_json_variant_by_key(parameters, "value")));
                data->n_received++;

                const char *family = ASSERT_PTR(startswith(name, METRIC_IO_SYSTEMD_CGROUP_PREFIX));

                for (size_t i = 0; i < data->n_expected; i++) {
                        ExpectedMetric *e = data->expected + i;

                        if (!streq(family, e->family) ||
                            !streq_ptr(type, e->type) || !streq_ptr(device, e->device) ||
                            !streq_ptr(object, e->object ?: "test-metrics.service"))
                                continue;

                        ASSERT_FALSE(e->seen);
                        ASSERT_TRUE(sd_json_variant_is_unsigned(sd_json_variant_by_key(parameters, "value")));
                        ASSERT_EQ(sd_json_variant_unsigned(sd_json_variant_by_key(parameters, "value")), e->value);
                        if (!e->type && !e->device && !streq(e->family, "IOPerDeviceWeight"))
                                ASSERT_NULL(fields);
                        if (e->no_device_node)
                                ASSERT_NULL(sd_json_variant_by_key(fields, "deviceNode"));
                        e->seen = found = true;
                        break;
                }
                if (!found)
                        log_error("Unexpected metric: %s type=%s device=%s", name, strna(type), strna(device));
                ASSERT_TRUE(found);
        }

finish:
        if (!FLAGS_SET(flags, SD_VARLINK_REPLY_CONTINUES))
                data->complete = true;
        return 0;
}

static int start_slow_client(sd_event_source *source, void *userdata) {
        MetricTest *data = ASSERT_PTR(userdata);
        struct pollfd pfd = { .fd = data->server_fd, .events = POLLOUT };

        /* No client reads have occurred: the provider must have filled the send buffer. */
        ASSERT_EQ(poll(&pfd, 1, 0), 0);
        data->backpressure_observed = true;
        if (data->remove_path)
                ASSERT_OK(rm_rf(data->remove_path, REMOVE_ROOT|REMOVE_PHYSICAL));
        if (data->disconnect) {
                sd_varlink_close(data->client);
                return 0;
        }
        return sd_varlink_attach_event(data->client, sd_event_source_get_event(source), /* priority= */ 0);
}

static void metric_test_setup(MetricTest *data) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;

        ASSERT_OK(sd_event_default(&data->event));
        ASSERT_OK(varlink_server_new(&data->server, /* flags= */ 0, /* userdata= */ NULL));
        ASSERT_OK(report_server_setup(data->server));
        ASSERT_OK(sd_varlink_server_attach_event(data->server, data->event, /* priority= */ 0));
        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, pair));
        data->server_fd = pair[0];
        ASSERT_OK(sd_varlink_server_add_connection(data->server, pair[0], /* ret= */ NULL));
        TAKE_FD(pair[0]);
        ASSERT_OK(sd_varlink_connect_fd(&data->client, pair[1]));
        TAKE_FD(pair[1]);
        sd_varlink_set_userdata(data->client, data);
        ASSERT_OK(sd_varlink_bind_reply(data->client, reply_metric));
        ASSERT_OK(sd_varlink_attach_event(data->client, data->event, /* priority= */ 0));
}

static void metric_test_request(MetricTest *data, const char *method) {
        data->complete = false;
        data->n_received = 0;
        data->describing = streq(method, "io.systemd.Metrics.Describe");
        ASSERT_OK(sd_varlink_observe(data->client, method, /* parameters= */ NULL));
        ASSERT_OK(sd_varlink_flush(data->client));
        if (data->disconnect) {
                while (sd_varlink_server_current_connections(data->server) > 0)
                        ASSERT_GT(sd_event_run(data->event, 5 * USEC_PER_SEC), 0);
        } else
                while (!data->complete)
                        ASSERT_GT(sd_event_run(data->event, 5 * USEC_PER_SEC), 0);
}

static void metric_test_list(MetricTest *data, ExpectedMetric *expected, size_t n_expected) {
        data->expected = expected;
        data->n_expected = n_expected;
        for (size_t i = 0; i < n_expected; i++)
                expected[i].seen = false;

        metric_test_request(data, "io.systemd.Metrics.List");
        if (!data->disconnect && !data->allow_missing)
                for (size_t i = 0; i < n_expected; i++)
                        ASSERT_TRUE(expected[i].seen);
}

static void metric_test_delay_client(MetricTest *data, sd_event_source **ret) {
        ASSERT_OK_ERRNO(setsockopt(data->server_fd, SOL_SOCKET, SO_SNDBUF, &(int) { 4096 }, sizeof(int)));
        sd_varlink_detach_event(data->client);
        ASSERT_OK(sd_event_add_defer(data->event, ret, start_slow_client, data));
        ASSERT_OK(sd_event_source_set_priority(*ret, SD_EVENT_PRIORITY_IDLE));
}

static void check_metrics_full(ExpectedMetric *expected, size_t n_expected, bool slow_client) {
        _cleanup_(metric_test_done) MetricTest data = {};
        _cleanup_(sd_event_source_unrefp) sd_event_source *delayed_client = NULL;

        metric_test_setup(&data);
        metric_test_request(&data, "io.systemd.Metrics.Describe");
        if (slow_client)
                metric_test_delay_client(&data, &delayed_client);
        metric_test_list(&data, expected, n_expected);

        ASSERT_EQ(data.backpressure_observed, slow_client);
}

static void check_metrics(ExpectedMetric *expected, size_t n_expected) {
        check_metrics_full(expected, n_expected, /* slow_client= */ false);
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

TEST(cpu_scaling_boundaries) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        const uint64_t scaled = (UINT64_MAX / NSEC_PER_USEC) * NSEC_PER_USEC;
        ExpectedMetric expected[] = {
                METRIC("CpuUsage", "total", scaled),
                METRIC("CpuMax", "quota", scaled),
                METRIC("CpuMax", "period", scaled),
                METRIC("CpuMax", "burst", scaled),
                METRIC("CpuWeight", NULL, UINT64_MAX),
        };

        fixture_write(unit, "cpu.stat", "usage_usec 18446744073709551\nuser_usec 18446744073709552\n");
        fixture_write(unit, "cpu.max", "18446744073709551 18446744073709551\n");
        fixture_write(unit, "cpu.max.burst", "18446744073709551\n");
        fixture_write(unit, "cpu.weight", "18446744073709551615\n");
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write(unit, "cpu.stat", "usage_usec 18446744073709552\n");
        fixture_write(unit, "cpu.max", "max 18446744073709552\n");
        fixture_write(unit, "cpu.max.burst", "18446744073709552\n");
        check_metrics(expected + 4, 1);

        fixture_write(unit, "cpu.max", "18446744073709552 100000\n");
        check_metrics(expected + 4, 1);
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

TEST(io_missing_device_node) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                { .family = "IOPerDeviceMaxBytesPerSec", .type = "read", .device = "0:0",
                  .value = 100, .no_device_node = true },
        };

        /* sd-device rejects major zero independently of the host's available devices. */
        fixture_write(unit, "io.max", "0:0 rbps=100\n");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(io_read_errors) {
        FOREACH_STRING(attribute, "io.stat", "io.max", "io.weight") {
                _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
                const char *unit = strjoina(path, "/test-metrics.service");
                ExpectedMetric expected[3];
                size_t n_expected = 0;

                /* Opening a directory succeeds, but reading it fails with EISDIR. */
                ASSERT_OK(mkdir_p(strjoina(unit, "/", attribute), 0755));
                if (!streq(attribute, "io.max")) {
                        fixture_write(unit, "io.max", "0:0 rbps=10\n");
                        expected[n_expected++] = (ExpectedMetric)
                                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:0", 10);
                }
                if (!streq(attribute, "io.weight")) {
                        fixture_write(unit, "io.weight", "0:0 20\n");
                        expected[n_expected++] = (ExpectedMetric)
                                DEVICE_METRIC("IOPerDeviceWeight", NULL, "0:0", 20);
                }
                fixture_write(unit, "pids.current", "3\n");
                expected[n_expected++] = (ExpectedMetric) METRIC("TasksCurrent", NULL, 3);

                check_metrics(expected, n_expected);
        }
}

TEST(io_device_node_cache) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        _cleanup_(metric_test_done) MetricTest data = {};
        static const char * const units[] = { "test-metrics.service", "test-other.service" };
        const ExpectedMetric per_unit[] = {
                DEVICE_METRIC("IOPerDeviceBytes", "read", "0:0", 1),
                DEVICE_METRIC("IOPerDeviceBytes", "write", "0:1", 2),
                METRIC("IOBytes", "read", 1),
                METRIC("IOBytes", "write", 2),
                METRIC("IOBytes", "discard", 0),
                METRIC("IOOperations", "read", 0),
                METRIC("IOOperations", "write", 0),
                METRIC("IOOperations", "discard", 0),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:0", 10),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "write", "0:1", 20),
                METRIC("IOPerDeviceWeight", NULL, 100),
                DEVICE_METRIC("IOPerDeviceWeight", NULL, "0:0", 200),
                DEVICE_METRIC("IOPerDeviceWeight", NULL, "0:1", 300),
        };
        ExpectedMetric expected[ELEMENTSOF(units) * ELEMENTSOF(per_unit)];

        for (size_t i = 0; i < ELEMENTSOF(units); i++) {
                _cleanup_free_ char *unit = ASSERT_PTR(path_join(path, units[i]));

                ASSERT_OK(mkdir_p(unit, 0755));
                fixture_write(unit, "io.stat", "0:0 rbytes=1\n0:1 wbytes=2\n");
                fixture_write(unit, "io.max", "0:0 rbps=10\n0:1 wbps=20\n");
                fixture_write(unit, "io.weight", "default 100\n0:0 200\n0:1 300\n");

                for (size_t j = 0; j < ELEMENTSOF(per_unit); j++) {
                        ExpectedMetric *e = expected + i * ELEMENTSOF(per_unit) + j;

                        *e = per_unit[j];
                        e->object = units[i];
                        e->no_device_node = true;
                }
        }

        metric_test_setup(&data);
        metric_test_request(&data, "io.systemd.Metrics.Describe");
        io_device_lookups = 0;
        for (unsigned i = 0; i < 2; i++) {
                metric_test_list(&data, expected, ELEMENTSOF(expected));
                /* One lookup per device, shared across attributes and units, but not scrapes. */
                ASSERT_EQ(io_device_lookups, 2 * (i + 1));
        }
}

TEST(io_total_overflow) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                DEVICE_METRIC("IOPerDeviceBytes", "read", "0:0", UINT64_MAX - 1),
                DEVICE_METRIC("IOPerDeviceBytes", "write", "0:0", 5),
                DEVICE_METRIC("IOPerDeviceBytes", "read", "0:1", 1),
                DEVICE_METRIC("IOPerDeviceBytes", "write", "0:1", 6),
                DEVICE_METRIC("IOPerDeviceBytes", "read", "0:2", 0),
                DEVICE_METRIC("IOPerDeviceBytes", "write", "0:2", 7),
                METRIC("IOBytes", "write", 18),
                METRIC("IOBytes", "discard", 0),
                METRIC("IOOperations", "read", 0),
                METRIC("IOOperations", "write", 0),
                METRIC("IOOperations", "discard", 0),
                METRIC("IOBytes", "read", UINT64_MAX),
        };

        fixture_write(unit, "io.stat", "0:0 rbytes=18446744073709551614 wbytes=5\n"
                      "0:1 rbytes=1 wbytes=6\n0:2 rbytes=0 wbytes=7\n");
        check_metrics(expected, ELEMENTSOF(expected));

        fixture_write(unit, "io.stat", "0:0 rbytes=18446744073709551614 wbytes=5\n"
                      "0:1 rbytes=2 wbytes=6\n0:2 rbytes=3 wbytes=7\n");
        expected[2].value = 2;
        expected[4].value = 3;
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(zero_and_missing_attributes) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("CpuWeight", NULL, 0),
                METRIC("CpuUsage", "total", 0),
                METRIC("MemoryUsage", "current", 0),
                METRIC("MemoryLimit", "max", 0),
                METRIC("MemoryLimit", "effective", 0),
                METRIC("MemoryEvents", "high", 0),
                METRIC("TasksCurrent", NULL, 0),
                METRIC("TasksMax", NULL, 0),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:0", 0),
        };

        FOREACH_STRING(attribute, "cpu.weight", "memory.current", "memory.max", "pids.current", "pids.max")
                fixture_write(unit, attribute, "0\n");
        fixture_write(unit, "cpu.stat", "usage_usec 0\n");
        fixture_write(unit, "memory.events", "high 0\n");
        fixture_write(unit, "io.max", "0:0 rbps=0\n");
        check_metrics(expected, ELEMENTSOF(expected));

        FOREACH_STRING(attribute, "cpu.weight", "memory.current", "memory.max", "pids.current", "pids.max",
                       "cpu.stat", "memory.events", "io.max")
                ASSERT_OK_ERRNO(unlink(strjoina(unit, "/", attribute)));
        check_metrics(/* expected= */ NULL, /* n_expected= */ 0);
}

TEST(attribute_formatting) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = {
                METRIC("CpuUsage", "user", 2000),
                METRIC("CpuUsage", "total", 1000),
                METRIC("TasksEvents", "max", 3),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "write", "0:0", 4),
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:0", 5),
                METRIC("MemoryStatEvents", "pgfault", 6),
                METRIC("MemoryStatBytes", "anon", 7),
        };

        fixture_write(unit, "cpu.stat", "user_usec\t2\nunknown 99\nusage_usec\t1");
        fixture_write(unit, "pids.events", "max\t3");
        fixture_write(unit, "io.max", "0:0\twbps=4\trbps=5");
        fixture_write(unit, "memory.stat", "pgfault\t6\nanon\t7");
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

        fixture_write(path, "memory.high", "100\n");
        expected[1].value = 100;
        check_metrics(expected, 2);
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
                DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:0", 10),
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
        fixture_write(first, "io.max", "0:0 rbps=10\n");
        fixture_write(first, "memory.peak", "100\n");
        fixture_write(first, "pids.current", "2\n");
        fixture_write(second, "cpu.stat", "system_usec 7\n");
        fixture_write(second, "io.max", "0:1 wbps=20\n");
        fixture_write(second, "memory.swap.current", "200\n");
        fixture_write(second, "pids.max", "9\n");
        check_metrics(expected, ELEMENTSOF(expected));
}

TEST(repeated_requests) {
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        _cleanup_(metric_test_done) MetricTest data = {};
        const char *unit = strjoina(path, "/test-metrics.service");
        ExpectedMetric expected[] = { METRIC("CpuWeight", NULL, 123) };

        metric_test_setup(&data);
        metric_test_request(&data, "io.systemd.Metrics.Describe");
        fixture_write(unit, "cpu.weight", "123\n");
        metric_test_list(&data, expected, ELEMENTSOF(expected));

        fixture_write(unit, "cpu.weight", "456\n");
        expected[0].value = 456;
        metric_test_list(&data, expected, ELEMENTSOF(expected));

        ASSERT_OK_ERRNO(unlink(strjoina(unit, "/cpu.weight")));
        metric_test_list(&data, /* expected= */ NULL, /* n_expected= */ 0);

        fixture_write(unit, "cpu.weight", "789\n");
        expected[0].value = 789;
        metric_test_list(&data, expected, ELEMENTSOF(expected));
}

TEST(mixed_large_scrape) {
        enum { N_UNITS = 256, N_METRICS = 4 };
        _cleanup_(rm_rf_physical_and_freep) char *path = fixture_new();
        _cleanup_strv_free_ char **objects = NULL;
        _cleanup_free_ ExpectedMetric *expected = ASSERT_PTR(new0(ExpectedMetric, N_UNITS * N_METRICS));

        for (unsigned i = 0; i < N_UNITS; i++) {
                _cleanup_free_ char *unit = NULL, *value = NULL, *io_max = NULL;
                ExpectedMetric *e = expected + i * N_METRICS;

                ASSERT_OK(strv_extendf(&objects, "test-stream-%u.service", i));
                unit = ASSERT_PTR(path_join(path, objects[i]));
                ASSERT_OK(mkdir_p(unit, 0755));
                ASSERT_GE(asprintf(&value, "%u\n", i + 1), 0);
                ASSERT_GE(asprintf(&io_max, "0:0 rbps=%u\n", i + 1), 0);
                fixture_write(unit, "cpu.weight", value);
                fixture_write(unit, "io.max", io_max);
                fixture_write(unit, "memory.peak", value);
                fixture_write(unit, "pids.current", value);
                e[0] = (ExpectedMetric) METRIC("CpuWeight", NULL, i + 1);
                e[1] = (ExpectedMetric) DEVICE_METRIC("IOPerDeviceMaxBytesPerSec", "read", "0:0", i + 1);
                e[2] = (ExpectedMetric) METRIC("MemoryUsage", "peak", i + 1);
                e[3] = (ExpectedMetric) METRIC("TasksCurrent", NULL, i + 1);
                for (size_t j = 0; j < N_METRICS; j++)
                        e[j].object = objects[i];
        }

        check_metrics_full(expected, N_UNITS * N_METRICS, /* slow_client= */ true);

        {
                _cleanup_(metric_test_done) MetricTest data = {};
                _cleanup_(sd_event_source_unrefp) sd_event_source *delayed_client = NULL;

                metric_test_setup(&data);
                metric_test_request(&data, "io.systemd.Metrics.Describe");
                data.disconnect = true;
                metric_test_delay_client(&data, &delayed_client);
                metric_test_list(&data, expected, N_UNITS * N_METRICS);
                ASSERT_TRUE(data.backpressure_observed);
                ASSERT_EQ(sd_varlink_server_current_connections(data.server), 0U);
        }

        {
                _cleanup_(metric_test_done) MetricTest data = {};
                _cleanup_(sd_event_source_unrefp) sd_event_source *delayed_client = NULL;

                metric_test_setup(&data);
                metric_test_request(&data, "io.systemd.Metrics.Describe");
                data.remove_path = path;
                data.allow_missing = true;
                metric_test_delay_client(&data, &delayed_client);
                metric_test_list(&data, expected, N_UNITS * N_METRICS);
                ASSERT_TRUE(data.backpressure_observed);
                ASSERT_GT(data.n_received, 0U);
                ASSERT_LT(data.n_received, (unsigned) N_UNITS * N_METRICS);
        }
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

        check_metrics(/* expected= */ NULL, /* n_expected= */ 0);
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
        r = detach_mount_namespace_harder(/* target_uid= */ 0, /* target_gid= */ 0);
        if (ERRNO_IS_NEG_PRIVILEGE(r) || ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return log_tests_skipped_errno(r, "Private mount namespace unavailable");
        ASSERT_OK(r);
        ASSERT_OK(mount_nofollow_verbose(LOG_ERR, "tmpfs", "/sys/fs/cgroup", "tmpfs", MS_NOSUID|MS_NODEV, /* options= */ NULL));
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
