/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <ctype.h>
#include <time.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-id128.h"

#include "alloc-util.h"
#include "device-nodes.h"
#include "device-private.h"
#include "device-util.h"
#include "errno-util.h"
#include "format-util.h"
#include "hashmap.h"
#include "log.h"
#include "parse-util.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"
#include "udev-util.h"
#include "utf8.h"

int udev_parse_config_full(const ConfigTableItem config_table[]) {
        int r;

        assert(config_table);

        r = config_parse_standard_file_with_dropins(
                        "udev/udev.conf",
                        /* sections= */ NULL,
                        config_item_table_lookup, config_table,
                        CONFIG_PARSE_WARN,
                        /* userdata= */ NULL);
        if (r == -ENOENT)
                return 0;
        return r;
}

int udev_parse_config(void) {
        int r, log_val = -1;
        const ConfigTableItem config_table[] = {
                { NULL, "udev_log",       config_parse_log_level, 0, &log_val },
                { NULL, "children_max",   NULL,                   0, NULL     },
                { NULL, "exec_delay",     NULL,                   0, NULL     },
                { NULL, "event_timeout",  NULL,                   0, NULL     },
                { NULL, "resolve_names",  NULL,                   0, NULL     },
                { NULL, "timeout_signal", NULL,                   0, NULL     },
                {}
        };

        r = udev_parse_config_full(config_table);
        if (r < 0)
                return r;

        if (log_val >= 0)
                log_set_max_level(log_val);

        return 0;
}

struct DeviceMonitorData {
        const char *device_id;
        const char *devlink;
        sd_device *device;
};

static void device_monitor_data_free(struct DeviceMonitorData *d) {
        assert(d);

        sd_device_unref(d->device);
}

static int devlink_get_processed_device(const char *devlink, int log_level, sd_device **ret) {
        int r;

        assert(devlink);
        assert(ret);

        _cleanup_(sd_device_unrefp) sd_device *device = NULL;
        r = sd_device_new_from_devname(&device, devlink);
        if (ERRNO_IS_NEG_DEVICE_ABSENT(r)) {
                *ret = NULL;
                return 0;
        }
        if (r < 0)
                return log_full_errno(log_level, r, "Failed to create sd-device object from %s: %m", devlink);

        r = device_is_processed(device);
        if (r < 0)
                return log_device_full_errno(device, log_level, r,
                                             "Failed to check if the device is processed: %m");
        if (r == 0) {
                *ret = NULL;
                return 0;
        }

        *ret = TAKE_PTR(device);
        return 1;
}

static int device_monitor_handler_for_initialization(
                sd_device_monitor *monitor,
                sd_device *device,
                void *userdata) {

        struct DeviceMonitorData *data = ASSERT_PTR(userdata);
        int r;

        assert(device);
        assert(data->device_id);
        assert(!data->device);

        /* Ignore REMOVE events here. We are waiting for initialization after all, not de-initialization. We
         * might see a REMOVE event from an earlier use of the device (devices by the same name are recycled
         * by the kernel after all), which we should not get confused by. After all we cannot distinguish use
         * cycles of the devices, as the udev queue is entirely asynchronous.
         *
         * If we see a REMOVE event here for the use cycle we actually care about then we won't notice of
         * course, but that should be OK, given the timeout logic used on the wait loop: this will be noticed
         * by means of -ETIMEDOUT. Thus we won't notice immediately, but eventually, and that should be
         * sufficient for an error path that should regularly not happen.
         *
         * (And yes, we only need to special case REMOVE. It's the only "negative" event type, where a device
         * ceases to exist. All other event types are "positive": the device exists and is registered in the
         * udev database, thus whenever we see the event, we can consider it initialized.) */
        if (device_for_action(device, SD_DEVICE_REMOVE))
                return 0;

        const char *id;
        r = sd_device_get_device_id(device, &id);
        if (IN_SET(r, -ENOENT, -EINVAL))
                return 0;
        if (r < 0)
                return log_device_debug_errno(device, r, "Failed to get device ID: %m");
        if (!streq(id, data->device_id))
                return 0;

        data->device = sd_device_ref(device);
        return sd_event_exit(sd_device_monitor_get_event(monitor), /* code= */ 0);
}

static int device_monitor_handler_for_devlink(
                sd_device_monitor *monitor,
                sd_device *device,
                void *userdata) {

        struct DeviceMonitorData *data = ASSERT_PTR(userdata);
        int r;

        assert(device);
        assert(data->devlink);
        assert(!data->device);

        /* The devlink may be claimed by multiple devices, and the device it points to may be changed on any
         * uevent, including REMOVE. Hence, ignore the uevent itself, and check the device the devlink
         * currently points to. */
        r = devlink_get_processed_device(data->devlink, LOG_DEBUG, &data->device);
        if (r <= 0)
                return r;

        return sd_event_exit(sd_device_monitor_get_event(monitor), /* code= */ 0);
}

static int device_monitor_new_for_wait(
                const char *subsystem,
                const char *description,
                usec_t timeout_usec,
                sd_device_monitor_handler_t handler,
                struct DeviceMonitorData *data,
                sd_device_monitor **ret) {

        int r;

        assert(handler);
        assert(data);
        assert(ret);

        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        r = sd_event_new(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to get default event: %m");

        _cleanup_(sd_device_monitor_unrefp) sd_device_monitor *monitor = NULL;
        r = sd_device_monitor_new(&monitor);
        if (r < 0)
                return log_error_errno(r, "Failed to acquire monitor: %m");

        if (subsystem) {
                r = sd_device_monitor_filter_add_match_subsystem_devtype(monitor, subsystem, /* devtype= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to add %s subsystem match to monitor: %m", subsystem);
        }

        if (description)
                (void) sd_device_monitor_set_description(monitor, description);

        r = sd_device_monitor_attach_event(monitor, event);
        if (r < 0)
                return log_error_errno(r, "Failed to attach event to device monitor: %m");

        r = sd_device_monitor_start(monitor, handler, data);
        if (r < 0)
                return log_error_errno(r, "Failed to start device monitor: %m");

        r = sd_event_source_set_exit_on_failure(sd_device_monitor_get_event_source(monitor), true);
        if (r < 0)
                return log_error_errno(r, "Failed to make device monitor exit on failure: %m");

        if (timeout_usec != USEC_INFINITY) {
                r = sd_event_add_time_relative(
                                event, /* ret= */ NULL,
                                CLOCK_MONOTONIC, timeout_usec, /* accuracy= */ 0,
                                /* callback= */ NULL, INT_TO_PTR(-ETIMEDOUT));
                if (r < 0)
                        return log_error_errno(r, "Failed to add timeout event source: %m");
        }

        *ret = TAKE_PTR(monitor);
        return 0;
}

static int device_monitor_wait(sd_device_monitor *monitor, struct DeviceMonitorData *data, sd_device **ret) {
        int r;

        assert(monitor);
        assert(data);

        r = sd_event_loop(sd_device_monitor_get_event(monitor));
        if (r < 0)
                return log_error_errno(r, "Failed to wait for device to be initialized: %m");

        if (ret)
                *ret = TAKE_PTR(data->device);
        return 0;
}

int device_wait_for_initialization(sd_device *device, const char *subsystem, usec_t timeout_usec, sd_device **ret) {
        int r;

        assert(device);

        r = device_is_processed(device);
        if (r < 0)
                return log_device_error_errno(device, r, "Failed to check if the device is processed: %m");
        if (r > 0) {
                if (ret)
                        *ret = sd_device_ref(device);
                return 0;
        }

        if (!subsystem) {
                r = sd_device_get_subsystem(device, &subsystem);
                if (r < 0 && r != -ENOENT)
                        return log_device_error_errno(device, r, "Failed to get subsystem: %m");
        }

        /* Use the device ID rather than the sysname or syspath, as they may change when the device is
         * renamed, e.g. network interfaces. */
        _cleanup_(device_monitor_data_free) struct DeviceMonitorData data = {};
        r = sd_device_get_device_id(device, &data.device_id);
        if (r < 0)
                return log_device_error_errno(device, r, "Failed to get device ID: %m");

        const char *desc = strjoina(data.device_id, ":initialization");

        _cleanup_(sd_device_monitor_unrefp) sd_device_monitor *monitor = NULL;
        r = device_monitor_new_for_wait(
                        subsystem, desc, timeout_usec,
                        device_monitor_handler_for_initialization, &data, &monitor);
        if (r < 0)
                return r;

        /* Check again, maybe things changed. Use a new object, as the existing one caches the database. */
        _cleanup_(sd_device_unrefp) sd_device *new_dev = NULL;
        r = sd_device_new_from_device_id(&new_dev, data.device_id);
        if (r < 0 && !ERRNO_IS_DEVICE_ABSENT(r))
                return log_device_error_errno(device, r, "Failed to create sd-device object from device ID %s: %m",
                                              data.device_id);
        if (new_dev) {
                r = device_is_processed(new_dev);
                if (r < 0)
                        return log_device_error_errno(new_dev, r, "Failed to check if the device is processed: %m");
                if (r > 0) {
                        if (ret)
                                *ret = TAKE_PTR(new_dev);
                        return 0;
                }
        }

        return device_monitor_wait(monitor, &data, ret);
}

int device_wait_for_devlink(const char *devlink, const char *subsystem, usec_t timeout_usec, sd_device **ret) {
        int r;

        assert(devlink);
        assert(subsystem);

        _cleanup_(sd_device_unrefp) sd_device *device = NULL;
        r = devlink_get_processed_device(devlink, LOG_ERR, &device);
        if (r < 0)
                return r;
        if (r > 0) {
                if (ret)
                        *ret = TAKE_PTR(device);
                return 0;
        }

        const char *desc = strjoina(subsystem, ":", devlink);

        _cleanup_(device_monitor_data_free) struct DeviceMonitorData data = {
                .devlink = devlink,
        };
        _cleanup_(sd_device_monitor_unrefp) sd_device_monitor *monitor = NULL;
        r = device_monitor_new_for_wait(
                        subsystem, desc, timeout_usec,
                        device_monitor_handler_for_devlink, &data, &monitor);
        if (r < 0)
                return r;

        /* Check again, maybe things changed. */
        r = devlink_get_processed_device(devlink, LOG_ERR, &device);
        if (r < 0)
                return r;
        if (r > 0) {
                if (ret)
                        *ret = TAKE_PTR(device);
                return 0;
        }

        return device_monitor_wait(monitor, &data, ret);
}

int device_is_renaming(sd_device *dev) {
        int r;

        assert(dev);

        r = device_get_property_bool(dev, "ID_RENAMING");
        if (r == -ENOENT)
                return false; /* defaults to false */

        return r;
}

int device_is_processed(sd_device *dev) {
        int r;

        assert(dev);

        /* sd_device_get_is_initialized() only checks if the udev database file exists. However, even if the
         * database file exist, systemd-udevd may be still processing the device, e.g. when the udev rules
         * for the device have RUN tokens. See issue #30056. Hence, to check if the device is really
         * processed by systemd-udevd, we also need to read ID_PROCESSING property. */

        r = sd_device_get_is_initialized(dev);
        if (r <= 0)
                return r;

        r = device_get_property_bool(dev, "ID_PROCESSING");
        if (r == -ENOENT)
                return true; /* If the property does not exist, then it means that the device is processed. */
        if (r < 0)
                return r;

        return !r;
}

bool device_for_action(sd_device *dev, sd_device_action_t a) {
        sd_device_action_t b;

        assert(dev);

        if (a < 0)
                return false;

        if (sd_device_get_action(dev, &b) < 0)
                return false;

        return a == b;
}

void log_device_uevent(sd_device *device, const char *str) {
        if (!DEBUG_LOGGING)
                return;

        _cleanup_free_ char *msg = NULL;

        uint64_t seqnum;
        if (sd_device_get_seqnum(device, &seqnum) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "SEQNUM=%"PRIu64, seqnum);

        sd_device_action_t action;
        if (sd_device_get_action(device, &action) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "ACTION=%s", device_action_to_string(action));

        sd_id128_t id;
        if (sd_device_get_trigger_uuid(device, &id) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "UUID=%s", SD_ID128_TO_UUID_STRING(id));

        const char *s;
        pid_t pid;
        if (sd_device_get_property_value(device, "SYNTH_ARG_PID", &s) >= 0 &&
            parse_pid(s, &pid) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "PID="PID_FMT, pid);

        uint64_t pidfdid;
        if (sd_device_get_property_value(device, "SYNTH_ARG_PIDFDID", &s) >= 0 &&
            safe_atou64(s, &pidfdid) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "PIDFDID=%"PRIu64, pidfdid);

        if (sd_device_get_property_value(device, "SYNTH_ARG_Comm", &s) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "Comm=%s", s);

        if (sd_device_get_property_value(device, "SYNTH_ARG_InvocationID", &s) >= 0 &&
            sd_id128_from_string(s, &id) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "InvocationID=%s", SD_ID128_TO_STRING(id));

        usec_t u;
        if (sd_device_get_property_value(device, "SYNTH_ARG_TimestampRealtime", &s) >= 0 &&
            safe_atou64(s, &u) >= 0 &&
            (s = FORMAT_TIMESTAMP(u)))
                (void) strextendf_with_separator(&msg, ", ", "TimestampRealtime='%s'", s);

        if (sd_device_get_property_value(device, "SYNTH_ARG_TimestampMonotonic", &s) >= 0 &&
            safe_atou64(s, &u) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "TimestampMonotonic="USEC_FMT, u);

        if (sd_device_get_property_value(device, "SYNTH_ARG_TimestampBoottime", &s) >= 0 &&
            safe_atou64(s, &u) >= 0)
                (void) strextendf_with_separator(&msg, ", ", "TimestampBoottime="USEC_FMT, u);

        log_device_debug(device, "%s%s(%s)", strempty(str), isempty(str) ? "" : " ", strna(msg));
}

size_t udev_replace_whitespace(const char *str, char *to, size_t len) {
        bool is_space = false;
        size_t i, j;

        assert(str);
        assert(to);

        /* Copy from 'str' to 'to', while removing all leading and trailing whitespace, and replacing
         * each run of consecutive whitespace with a single underscore. The chars from 'str' are copied
         * up to the \0 at the end of the string, or at most 'len' chars.  This appends \0 to 'to', at
         * the end of the copied characters.
         *
         * If 'len' chars are copied into 'to', the final \0 is placed at len+1 (i.e. 'to[len] = \0'),
         * so the 'to' buffer must have at least len+1 chars available.
         *
         * Note this may be called with 'str' == 'to', i.e. to replace whitespace in-place in a buffer.
         * This function can handle that situation.
         *
         * Note that only 'len' characters are read from 'str'. */

        /* Skip leading whitespace, but read at most 'len' bytes: 'str' is not necessarily NUL
         * terminated within 'len' (e.g. the space padded ATA IDENTIFY fields ata_id passes in). */
        i = strnspn(str, WHITESPACE, len);

        for (j = 0; j < len && i < len && str[i] != '\0'; i++) {
                if (isspace(str[i])) {
                        is_space = true;
                        continue;
                }

                if (is_space) {
                        if (j + 1 >= len)
                                break;

                        to[j++] = '_';
                        is_space = false;
                }
                to[j++] = str[i];
        }

        to[j] = '\0';
        return j;
}

size_t udev_replace_chars(char *str, const char *allow) {
        size_t i = 0, replaced = 0;

        assert(str);

        /* allow chars in allow list, plain ascii, hex-escaping and valid utf8. */

        while (str[i] != '\0') {
                int len;

                if (allow_listed_char_for_devnode(str[i], allow)) {
                        i++;
                        continue;
                }

                /* accept hex encoding */
                if (str[i] == '\\' && str[i+1] == 'x') {
                        i += 2;
                        continue;
                }

                /* accept valid utf8 */
                len = utf8_encoded_valid_unichar(str + i, SIZE_MAX);
                if (len > 1) {
                        i += len;
                        continue;
                }

                /* if space is allowed, replace whitespace with ordinary space */
                if (isspace(str[i]) && allow && strchr(allow, ' ')) {
                        str[i] = ' ';
                        i++;
                        replaced++;
                        continue;
                }

                /* everything else is replaced with '_' */
                str[i] = '_';
                i++;
                replaced++;
        }
        return replaced;
}

int udev_queue_is_empty(void) {
        return access("/run/udev/queue", F_OK) < 0 ?
                (errno == ENOENT ? true : -errno) : false;
}

static int cached_udev_availability = -1;

void reset_cached_udev_availability(void) {
        cached_udev_availability = -1;
}

bool udev_available(void) {
        /* The service systemd-udevd is started only when /sys is read write.
         * See systemd-udevd.service: ConditionPathIsReadWrite=/sys
         * Also, our container interface (http://systemd.io/CONTAINER_INTERFACE/) states that /sys must
         * be mounted in read-only mode in containers. */

        if (cached_udev_availability >= 0)
                return cached_udev_availability;

        return (cached_udev_availability = (path_is_read_only_fs("/sys/") <= 0));
}

int device_get_vendor_string(sd_device *device, const char **ret) {
        int r;

        assert(device);

        FOREACH_STRING(field, "ID_VENDOR_FROM_DATABASE", "ID_VENDOR") {
                r = sd_device_get_property_value(device, field, ret);
                if (r != -ENOENT)
                        return r;
        }

        return -ENOENT;
}

int device_get_model_string(sd_device *device, const char **ret) {
        int r;

        assert(device);

        FOREACH_STRING(field, "ID_MODEL_FROM_DATABASE", "ID_MODEL") {
                r = sd_device_get_property_value(device, field, ret);
                if (r != -ENOENT)
                        return r;
        }

        return -ENOENT;
}

int device_get_property_value_with_fallback(
                sd_device *device,
                const char *prop,
                Hashmap *extra_props,
                const char **ret) {
        const char *value;
        int r;

        assert(device);
        assert(prop);
        assert(ret);

        r = sd_device_get_property_value(device, prop, &value);
        if (r < 0) {
                if (r != -ENOENT)
                        return r;

                value = hashmap_get(extra_props, prop);
                if (!value)
                        return -ENOENT;
        }

        *ret = value;

        return 1;
}
