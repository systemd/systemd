/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "sd-bus.h"

#include "alloc-util.h"
#include "bus-error.h"
#include "bus-util.h"
#include "conf-files.h"
#include "constants.h"
#include "device-enumerator-private.h"
#include "device-private.h"
#include "errno-util.h"
#include "extract-word.h"
#include "log.h"
#include "path-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "udev-rules.h"
#include "udev-varlink.h"
#include "udevadm-util.h"
#include "unit-def.h"
#include "unit-name.h"
#include "varlink-util.h"

static int find_device_from_unit(const char *unit_name, sd_device **ret) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_free_ char *unit_path = NULL, *syspath = NULL;
        int r;

        if (!unit_name_is_valid(unit_name, UNIT_NAME_PLAIN))
                return -EINVAL;

        if (unit_name_to_type(unit_name) != UNIT_DEVICE)
                return -EINVAL;

        r = bus_connect_system_systemd(&bus);
        if (r < 0) {
                _cleanup_free_ char *path = NULL;

                log_debug_errno(r, "Failed to open connection to systemd, using unit name as syspath: %m");

                r = unit_name_to_path(unit_name, &path);
                if (r < 0)
                        return log_debug_errno(r, "Failed to convert \"%s\" to a device path: %m", unit_name);

                return sd_device_new_from_path(ret, path);
        }

        unit_path = unit_dbus_path_from_name(unit_name);
        if (!unit_path)
                return -ENOMEM;

        r = sd_bus_get_property_string(
                        bus,
                        "org.freedesktop.systemd1",
                        unit_path,
                        "org.freedesktop.systemd1.Device",
                        "SysFSPath",
                        &error,
                        &syspath);
        if (r < 0)
                return log_debug_errno(r, "Failed to get SysFSPath= dbus property for %s: %s",
                                       unit_name, bus_error_message(&error, r));

        return sd_device_new_from_syspath(ret, syspath);
}

int find_device(const char *id, const char *prefix, sd_device **ret) {
        assert(id);
        assert(ret);

        if (sd_device_new_from_device_id(ret, id) >= 0)
                return 0;

        if (sd_device_new_from_path(ret, id) >= 0)
                return 0;

        if (prefix && !path_startswith(id, prefix)) {
                _cleanup_free_ char *path = NULL;

                path = path_join(prefix, id);
                if (!path)
                        return -ENOMEM;

                if (sd_device_new_from_path(ret, path) >= 0)
                        return 0;
        }

        /* if a path is provided, then it cannot be a unit name. Let's return earlier. */
        if (is_path(id))
                return -ENODEV;

        /* Check if the argument looks like a device unit name. */
        return find_device_from_unit(id, ret);
}

int find_device_with_action(const char *id, sd_device_action_t action, sd_device **ret) {
        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        int r;

        assert(id);
        assert(ret);
        assert(action >= 0 && action < _SD_DEVICE_ACTION_MAX);

        r = find_device(id, "/sys", &dev);
        if (r < 0)
                return r;

        r = device_read_uevent_file(dev);
        if (r < 0)
                return r;

        r = device_set_action(dev, action);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(dev);
        return 0;
}


int parse_device_action(const char *str, sd_device_action_t *ret) {
        assert(str);

        if (streq(str, "help"))
                return DUMP_STRING_TABLE(device_action, sd_device_action_t, _SD_DEVICE_ACTION_MAX);

        sd_device_action_t a = device_action_from_string(str);
        if (a < 0)
                return log_error_errno(a, "Invalid action '%s'.", str);

        if (ret)
                *ret = a;
        return 1;
}

int parse_resolve_name_timing(const char *str, ResolveNameTiming *ret) {
        assert(str);

        if (streq(str, "help"))
                return DUMP_STRING_TABLE(resolve_name_timing, ResolveNameTiming, _RESOLVE_NAME_TIMING_MAX);

        ResolveNameTiming v = resolve_name_timing_from_string(str);
        if (v < 0)
                return log_error_errno(v, "--resolve-names= must be 'early', 'late', or 'never'.");

        if (ret)
                *ret = v;
        return 1;
}

int parse_key_value_argument(const char *str, bool require_value, char **key, char **value) {
        _cleanup_free_ char *k = NULL, *v = NULL;
        const char *s = str;
        int r;

        assert(s);
        assert(key);
        assert(value);

        r = extract_many_words(&s, "=", EXTRACT_DONT_COALESCE_SEPARATORS, &k, &v);
        if (r < 0)
                return log_error_errno(r, "Failed to parse key/value pair %s: %m", str);
        if (require_value && r < 2)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Missing '=' in key/value pair %s.", str);

        if (!filename_is_valid(k))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "%s is not a valid key name", k);

        free_and_replace(*key, k);
        free_and_replace(*value, v);
        return 0;
}

int udev_ping(usec_t timeout_usec, bool ignore_connection_failure) {
        _cleanup_(sd_varlink_flush_close_unrefp) sd_varlink *link = NULL;
        int r;

        r = udev_varlink_connect(&link, timeout_usec);
        if (r < 0) {
                bool ignore = ignore_connection_failure && (ERRNO_IS_NEG_DISCONNECT(r) || r == -ENOENT);
                log_full_errno(ignore ? LOG_DEBUG : LOG_ERR, r,
                               "Failed to connect to udev via varlink%s: %m",
                               ignore ? ", ignoring" : "");
                return ignore ? 0 : r;  /* nothing to do or error */
        }

        r = varlink_call_and_log(link, "io.systemd.service.Ping", /* parameters= */ NULL, /* ret_parameters= */ NULL);
        if (r < 0)
                return r;

        return 1;  /* received reply from udevd */
}

static int search_rules_file_in_conf_dirs(const char *s, const char *root, ConfFile ***files, size_t *n_files) {
        _cleanup_free_ char *with_suffix = NULL;
        int r;

        assert(s);
        assert(files);
        assert(n_files);

        if (isempty(s) || is_path(s))
                return 0;

        if (!endswith(s, ".rules")) {
                with_suffix = strjoin(s, ".rules");
                if (!with_suffix)
                        return log_oom();

                s = with_suffix;
        }

        if (!filename_is_valid(s))
                return 0;

        STRV_FOREACH(p, CONF_PATHS_STRV("udev/rules.d")) {

                _cleanup_free_ char *path = path_join(*p, s);
                if (!path)
                        return log_oom();

                _cleanup_(conf_file_freep) ConfFile *c = NULL;
                r = conf_file_new(path, root, CONF_FILES_REGULAR | CONF_FILES_FILTER_MASKED, &c);
                if (r == -ERFKILL) {
                        log_warning_errno(r, "File '%s/%s' is a mask, ignoring.", empty_or_root_to_empty(root), skip_leading_slash(path));
                        return 1; /* Found masked file. */
                }
                if (r == -ENOENT)
                        continue;
                if (r < 0)
                        return log_error_errno(r, "Failed to chase '%s/%s': %m", empty_or_root_to_empty(root), skip_leading_slash(path));

                if (!GREEDY_REALLOC_APPEND(*files, *n_files, &c, 1))
                        return log_oom();

                TAKE_PTR(c);
                return 1; /* found */
        }

        return 0;
}

static int search_rules_file(const char *s, const char *root, ConfFile ***files, size_t *n_files) {
        int r;

        assert(s);
        assert(files);
        assert(n_files);

        /* If the input is a file name (e.g. 99-systemd.rules), then try to find it in udev/rules.d directories. */
        r = search_rules_file_in_conf_dirs(s, root, files, n_files);
        if (r != 0)
                return r;

        /* If not found, or if it is a path, then chase it. */
        _cleanup_(conf_file_freep) ConfFile *c = NULL;
        r = conf_file_new(s, root, CONF_FILES_REGULAR | CONF_FILES_FILTER_MASKED, &c);
        if (r == -ERFKILL) {
                log_warning_errno(r, "File '%s/%s' is a mask, ignoring.", empty_or_root_to_empty(root), skip_leading_slash(s));
                return 0; /* Found masked file. */
        }
        if (r >= 0) {
                if (!GREEDY_REALLOC_APPEND(*files, *n_files, &c, 1))
                        return log_oom();

                TAKE_PTR(c);
                return 0;
        }

        if (r != -EISDIR)
                return log_error_errno(r, "Failed to chase '%s/%s': %m", empty_or_root_to_empty(root), skip_leading_slash(s));

        /* If a directory is specified, then find all rules file in the directory. */
        ConfFile **f = NULL;
        size_t n = 0;

        CLEANUP_ARRAY(f, n, conf_file_free_array);

        r = conf_files_list_full(".rules", root, CONF_FILES_REGULAR | CONF_FILES_WARN, s, &f, &n);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate rules files in '%s/%s': %m", empty_or_root_to_empty(root), skip_leading_slash(s));

        if (!GREEDY_REALLOC_APPEND(*files, *n_files, f, n))
                return log_oom();

        f = mfree(f); /* The array elements are owned by 'files'. So, conf_file_free_array() must not be called. */
        n = 0;
        return 0;
}

int search_rules_files(char * const *a, const char *root, ConfFile ***ret_files, size_t *ret_n_files) {
        ConfFile **files = NULL;
        size_t n_files = 0;
        int r;

        CLEANUP_ARRAY(files, n_files, conf_file_free_array);

        assert(ret_files);
        assert(ret_n_files);

        if (strv_isempty(a)) {
                r = conf_files_list_strv_full(".rules", root, CONF_FILES_REGULAR | CONF_FILES_FILTER_MASKED | CONF_FILES_WARN,
                                              (const char* const*) CONF_PATHS_STRV("udev/rules.d"), &files, &n_files);
                if (r < 0)
                        return log_error_errno(r, "Failed to enumerate rules files: %m");

                if (root && n_files == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "No rules files found in '%s'.", root);

        } else
                STRV_FOREACH(s, a) {
                        r = search_rules_file(*s, root, &files, &n_files);
                        if (r < 0)
                                return r;
                }

        *ret_files = TAKE_PTR(files);
        *ret_n_files = n_files;
        return 0;
}

void device_matches_done(DeviceMatches *m) {
        assert(m);

        m->name = strv_free(m->name);
        m->parent = strv_free(m->parent);
        m->subsystem = strv_free(m->subsystem);
        m->subsystem_nomatch = strv_free(m->subsystem_nomatch);
        m->attr = strv_free(m->attr);
        m->attr_nomatch = strv_free(m->attr_nomatch);
        m->property = strv_free(m->property);
        m->tag = strv_free(m->tag);
        m->sysname = strv_free(m->sysname);
}

int device_enumerator_add_match_parent_by_id(sd_device_enumerator *e, const char *id, const char *prefix) {
        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        int r;

        assert(e);
        assert(id);

        r = find_device(id, prefix, &dev);
        if (r < 0)
                return log_error_errno(r, "Failed to open the device '%s': %m", id);

        r = device_enumerator_add_match_parent_incremental(e, dev);
        if (r < 0)
                return log_error_errno(r, "Failed to add parent match '%s': %m", id);

        return 0;
}

int device_enumerator_add_matches(sd_device_enumerator *e, const DeviceMatches *m, bool property_required) {
        int r;

        assert(e);
        assert(m);

        STRV_FOREACH(n, m->name) {
                r = device_enumerator_add_match_parent_by_id(e, *n, "/dev/");
                if (r < 0)
                        return r;
        }

        STRV_FOREACH(p, m->parent) {
                r = device_enumerator_add_match_parent_by_id(e, *p, "/sys/");
                if (r < 0)
                        return r;
        }

        STRV_FOREACH(s, m->subsystem) {
                r = sd_device_enumerator_add_match_subsystem(e, *s, /* match= */ true);
                if (r < 0)
                        return log_error_errno(r, "Failed to add subsystem match '%s': %m", *s);
        }

        STRV_FOREACH(s, m->subsystem_nomatch) {
                r = sd_device_enumerator_add_match_subsystem(e, *s, /* match= */ false);
                if (r < 0)
                        return log_error_errno(r, "Failed to add negative subsystem match '%s': %m", *s);
        }

        STRV_FOREACH(a, m->attr) {
                _cleanup_free_ char *k = NULL, *v = NULL;

                r = parse_key_value_argument(*a, /* require_value= */ false, &k, &v);
                if (r < 0)
                        return r;

                r = sd_device_enumerator_add_match_sysattr(e, k, v, /* match= */ true);
                if (r < 0)
                        return log_error_errno(r, "Failed to add sysattr match '%s=%s': %m", k, v);
        }

        STRV_FOREACH(a, m->attr_nomatch) {
                _cleanup_free_ char *k = NULL, *v = NULL;

                r = parse_key_value_argument(*a, /* require_value= */ false, &k, &v);
                if (r < 0)
                        return r;

                r = sd_device_enumerator_add_match_sysattr(e, k, v, /* match= */ false);
                if (r < 0)
                        return log_error_errno(r, "Failed to add negative sysattr match '%s=%s': %m", k, v);
        }

        STRV_FOREACH(p, m->property) {
                _cleanup_free_ char *k = NULL, *v = NULL;

                r = parse_key_value_argument(*p, /* require_value= */ true, &k, &v);
                if (r < 0)
                        return r;

                r = property_required ? sd_device_enumerator_add_match_property_required(e, k, v) :
                                        sd_device_enumerator_add_match_property(e, k, v);
                if (r < 0)
                        return log_error_errno(r, "Failed to add property match '%s=%s': %m", k, v);
        }

        STRV_FOREACH(t, m->tag) {
                r = sd_device_enumerator_add_match_tag(e, *t);
                if (r < 0)
                        return log_error_errno(r, "Failed to add tag match '%s': %m", *t);
        }

        STRV_FOREACH(s, m->sysname) {
                r = sd_device_enumerator_add_match_sysname(e, *s);
                if (r < 0)
                        return log_error_errno(r, "Failed to add sysname match '%s': %m", *s);
        }

        if (m->initialized >= 0) {
                r = device_enumerator_add_match_is_initialized(e, m->initialized);
                if (r < 0)
                        return log_error_errno(r, "Failed to set initialized filter: %m");
        }

        return 0;
}
