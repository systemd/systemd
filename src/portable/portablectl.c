/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "ansi-color.h"
#include "build.h"
#include "bus-common-errors.h"
#include "bus-error.h"
#include "bus-locator.h"
#include "bus-unit-util.h"
#include "bus-util.h"
#include "bus-wait-for-jobs.h"
#include "chase.h"
#include "dirent-util.h"
#include "env-file.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-table.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "hashmap.h"
#include "install.h"
#include "json-util.h"
#include "main-func.h"
#include "os-util.h"
#include "pager.h"
#include "parse-argument.h"
#include "parse-util.h"
#include "path-lookup.h"
#include "path-util.h"
#include "polkit-agent.h"
#include "portable.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "unit-name.h"
#include "varlink-io.systemd.SysUpdate.Notify.h"
#include "varlink-util.h"
#include "verbs.h"

static PagerFlags arg_pager_flags = 0;
static bool arg_legend = true;
static bool arg_ask_password = true;
static bool arg_quiet = false;
static const char *arg_profile = "default";
static const char *arg_copy_mode = NULL;
static bool arg_runtime = false;
static bool arg_reload = true;
static bool arg_cat = false;
static BusTransport arg_transport = BUS_TRANSPORT_LOCAL;
static const char *arg_host = NULL;
static bool arg_enable = false;
static bool arg_now = false;
static bool arg_no_block = false;
static char **arg_extension_images = NULL;
static bool arg_force = false;
static bool arg_clean = false;
static bool arg_pin_protection = false;
static RuntimeScope arg_runtime_scope = RUNTIME_SCOPE_SYSTEM;

STATIC_DESTRUCTOR_REGISTER(arg_extension_images, strv_freep);

COMMAND(
        "portablectl\0",
        "Attach or detach portable services in the local system.",
        .man_page = "portablectl(1)",
        .pager_flags = &arg_pager_flags,
);

static bool is_portable_managed(const char *unit) {
        return ENDSWITH_SET(unit, ".service", ".target", ".socket", ".path", ".timer");
}

static int determine_image(const char *image, bool permit_non_existing, char **ret) {
        int r;

        assert(ret);

        /* If the specified name is a valid image name, we pass it as-is to portabled, which will search for it in the
         * usual search directories. Otherwise we presume it's a path, and will normalize it on the client's side
         * (among other things, to make the path independent of the client's working directory) before passing it
         * over. */

        if (image_name_is_valid(image)) {
                char *c;

                if (!arg_quiet && access_nofollow(image, F_OK) >= 0)
                        log_warning("Ambiguous invocation: current working directory contains file matching non-path argument '%s', ignoring. "
                                    "Prefix argument with './' to force reference to file in current working directory.", image);

                c = strdup(image);
                if (!c)
                        return log_oom();

                *ret = c;
                return 0;
        }

        if (arg_transport != BUS_TRANSPORT_LOCAL)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Operations on images by path not supported when connecting to remote systems.");

        r = chase(image, /* root= */ NULL, CHASE_TRAIL_SLASH | (permit_non_existing ? CHASE_NONEXISTENT : 0), ret, /* ret_fd= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Cannot normalize specified image path '%s': %m", image);

        return 0;
}

static int attach_extensions_to_message(sd_bus_message *m, const char *method, char **extensions) {
        int r;

        assert(m);
        assert(method);

        /* The new methods also have flags parameters that are independent of the extensions */
        if (strv_isempty(extensions) && !endswith(method, "WithExtensions"))
                return 0;

        r = sd_bus_message_open_container(m, 'a', "s");
        if (r < 0)
                return bus_log_create_error(r);

        STRV_FOREACH(p, extensions) {
                _cleanup_free_ char *resolved_extension_image = NULL;

                r = determine_image(
                                *p,
                                startswith_strv(method, STRV_MAKE("Get", "Detach")),
                                &resolved_extension_image);
                if (r < 0)
                        return r;

                r = sd_bus_message_append(m, "s", resolved_extension_image);
                if (r < 0)
                        return bus_log_create_error(r);
        }

        r = sd_bus_message_close_container(m);
        if (r < 0)
                return bus_log_create_error(r);

        return 0;
}

static int extract_prefix(const char *path, char **ret) {
        _cleanup_free_ char *name = NULL, *bn = NULL;
        const char *underscore;
        size_t m;
        int r;

        assert(ret);

        r = path_extract_filename(path, &bn);
        if (r < 0)
                return r;

        underscore = strchr(bn, '_');
        if (underscore)
                m = underscore - bn;
        else {
                const char *e;

                e = ENDSWITH_SET(bn, ".raw.v", ".raw", ".v");
                if (!e)
                        e = strchr(bn, 0);

                m = e - bn;
        }

        name = strndup(bn, m);
        if (!name)
                return -ENOMEM;

        /* A slightly reduced version of what's permitted in unit names. With ':' and '\' are removed, as
         * well as '_' which we use as delimiter for the second part of the image string, which we ignore for
         * now. */
        if (!in_charset(name, ALPHANUMERICAL "-."))
                return -EINVAL;

        if (!filename_is_valid(name))
                return -EINVAL;

        *ret = TAKE_PTR(name);
        return 0;
}

static int log_unit_file_matches(char **matches) {
        if (arg_quiet)
                return 0;

        if (strv_isempty(matches))
                log_info("(Matching all unit files.)");
        else if (strv_length(matches) == 1)
                log_info("(Matching unit files with prefix '%s'.)", matches[0]);
        else {
                _cleanup_free_ char *joined = NULL;

                joined = strv_join(matches, "', '");
                if (!joined)
                        return log_oom();

                log_info("(Matching unit files with prefixes '%s'.)", joined);
        }

        return 0;
}

static int determine_matches(const char *image, char **l, bool allow_any, char ***ret) {
        _cleanup_strv_free_ char **k = NULL;
        int r;

        assert(image);
        assert(ret);

        /* Determine the matches to apply. If the list is empty we derive the match from the image name. If
         * the list contains exactly the "-" we return a wildcard list (which is the empty list), but only if
         * this is expressly permitted. */

        if (strv_isempty(l)) {
                char *prefix;

                r = extract_prefix(image, &prefix);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract prefix of image name '%s': %m", image);

                r = strv_consume(&k, prefix);
                if (r < 0)
                        return log_oom();

        } else if (strv_equal(l, STRV_MAKE("-"))) {

                if (!allow_any)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "Refusing all unit file match.");

        } else {

                k = strv_copy(l);
                if (!k)
                        return log_oom();
        }

        r = log_unit_file_matches(k);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(k);

        return 0;
}

static int acquire_bus(sd_bus **bus) {
        int r;

        assert(bus);

        if (*bus)
                return 0;

        r = bus_connect_transport(arg_transport, arg_host, arg_runtime_scope, bus);
        if (r < 0)
                return bus_log_connect_error(r, arg_transport, arg_runtime_scope);

        (void) sd_bus_set_allow_interactive_authorization(*bus, arg_ask_password);

        return 0;
}

static int maybe_reload(sd_bus **bus) {
        int r;

        assert(bus);

        if (!arg_reload)
                return 0;

        r = acquire_bus(bus);
        if (r < 0)
                return r;

        return bus_service_manager_reload(*bus);
}

VERB_DEFAULT_NOARG(verb_list_images, "list",
     "List available portable service images");
static int verb_list_images(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(table_unrefp) Table *table = NULL;
        int r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        r = bus_call_method(bus, bus_portable_mgr, "ListImages", &error, &reply, /* types= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to list images: %s", bus_error_message(&error, r));

        table = table_new("name", "type", "ro", "crtime", "mtime", "usage", "state");
        if (!table)
                return log_oom();

        r = sd_bus_message_enter_container(reply, 'a', "(ssbtttso)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                const char *name, *type, *state;
                uint64_t crtime, mtime, usage;
                int ro_int;

                r = sd_bus_message_read(reply, "(ssbtttso)", &name, &type, &ro_int, &crtime, &mtime, &usage, &state, NULL);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                r = table_add_many(table,
                                   TABLE_STRING, name,
                                   TABLE_STRING, type,
                                   TABLE_BOOLEAN, ro_int,
                                   TABLE_SET_COLOR, ro_int ? ansi_highlight_red() : NULL,
                                   TABLE_TIMESTAMP, crtime,
                                   TABLE_TIMESTAMP, mtime,
                                   TABLE_SIZE, usage,
                                   TABLE_STRING, state,
                                   TABLE_SET_COLOR, !streq(state, "detached") ? ansi_highlight_green() : NULL);
                if (r < 0)
                        return table_log_add_error(r);
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return bus_log_parse_error(r);

        if (!table_isempty(table)) {
                r = table_set_sort(table, (size_t) 0);
                if (r < 0)
                        return table_log_sort_error(r);

                table_set_header(table, arg_legend);

                r = table_print_or_warn(table);
                if (r < 0)
                        return r;
        }

        if (arg_legend) {
                if (table_isempty(table))
                        printf("No images.\n");
                else
                        printf("\n%zu images listed.\n", table_get_rows(table) - 1);
        }

        return 0;
}

static int determine_matches_from_os_release(sd_bus *bus, const char *image, char ***ret) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_strv_free_ char **matches = NULL;
        int r;

        assert(bus);
        assert(image);
        assert(ret);

        r = bus_call_method(bus, bus_portable_mgr, "GetImageOSRelease", &error, &reply, "s", image);
        if (r < 0) {
                log_debug_errno(r, "Failed to inspect image os-release: %s", bus_error_message(&error, r));
                *ret = NULL;
                return 0;
        }

        r = sd_bus_message_enter_container(reply, 'a', "{ss}");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                _cleanup_strv_free_ char **split = NULL;
                const char *key, *value;

                r = sd_bus_message_read(reply, "{ss}", &key, &value);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                if (!streq(key, "PORTABLE_PREFIXES"))
                        continue;

                split = strv_split(value, WHITESPACE);
                if (!split)
                        return log_oom();

                STRV_FOREACH(prefix, split)
                        if (!string_is_safe(*prefix, STRING_FILENAME_PART))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "Invalid PORTABLE_PREFIXES= entry in image os-release, refusing.");

                strv_free_and_replace(matches, split);
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return bus_log_parse_error(r);

        if (strv_isempty(matches)) {
                *ret = NULL;
                return 0;
        }

        *ret = TAKE_PTR(matches);
        return 0;
}

static int make_get_image_metadata_message(
                sd_bus *bus,
                const char *image,
                char **matches,
                sd_bus_message **ret) {

        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        uint64_t flags = arg_force ? PORTABLE_FORCE_EXTENSION : 0;
        const char *method;
        int r;

        assert(bus);
        assert(ret);

        method = strv_isempty(arg_extension_images) && !arg_force ? "GetImageMetadata" : "GetImageMetadataWithExtensions";

        r = bus_message_new_method_call(bus, &m, bus_portable_mgr, method);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "s", image);
        if (r < 0)
                return bus_log_create_error(r);

        r = attach_extensions_to_message(m, method, arg_extension_images);
        if (r < 0)
                return r;

        r = sd_bus_message_append_strv(m, matches);
        if (r < 0)
                return bus_log_create_error(r);

        if (streq(method, "GetImageMetadataWithExtensions")) {
                r = sd_bus_message_append(m, "t", flags);
                if (r < 0)
                        return bus_log_create_error(r);
        }

        *ret = TAKE_PTR(m);
        return 0;
}

static int log_image_metadata_error(int r, const sd_bus_error *error) {
        return log_error_errno(r, "Failed to inspect image metadata: %s", bus_error_message(error, r));
}

static int get_image_metadata(sd_bus *bus, const char *image, char **matches, sd_bus_message **reply) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        int r;

        r = make_get_image_metadata_message(bus, image, matches, &m);
        if (r < 0)
                return r;

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, reply);
        if (r < 0)
                return log_image_metadata_error(r, &error);

        return 0;
}

static bool image_metadata_error_is_no_match(const sd_bus_error *error) {
        return sd_bus_error_has_name(error, BUS_ERROR_NO_MATCHING_UNIT_FILES);
}

VERB(verb_inspect_image, "inspect", "NAME|PATH [PREFIX…]\0", 2, VERB_ANY, 0,
     "Show details of specified portable service image");
static int verb_inspect_image(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_strv_free_ char **matches = NULL, **fallback_matches = NULL;
        _cleanup_free_ char *image = NULL;
        bool nl = false, header = false;
        const char *path;
        const void *data;
        size_t sz;
        int r;

        r = determine_image(argv[1], /* permit_non_existing= */ false, &image);
        if (r < 0)
                return r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        (void) polkit_agent_open_if_enabled(arg_transport, arg_ask_password);

        r = determine_matches(argv[1], argv + 2, /* allow_any= */ true, &matches);
        if (r < 0)
                return r;

        r = make_get_image_metadata_message(bus, image, matches, &m);
        if (r < 0)
                return r;

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0) {
                int first_error = r;

                if (!strv_isempty(argv + 2) || !image_metadata_error_is_no_match(&error))
                        return log_image_metadata_error(r, &error);

                r = determine_matches_from_os_release(bus, image, &fallback_matches);
                if (r < 0)
                        return r;

                if (strv_isempty(fallback_matches))
                        return log_image_metadata_error(first_error, &error);

                if (!arg_quiet)
                        log_info("(No matching unit files found with the image name prefix, retrying with PORTABLE_PREFIXES= from os-release.)");

                r = log_unit_file_matches(fallback_matches);
                if (r < 0)
                        return r;

                r = get_image_metadata(bus, image, fallback_matches, &reply);
                if (r < 0)
                        return r;
        }

        r = sd_bus_message_read(reply, "s", &path);
        if (r < 0)
                return bus_log_parse_error(r);

        r = sd_bus_message_read_array(reply, 'y', &data, &sz);
        if (r < 0)
                return bus_log_parse_error(r);

        pager_open(arg_pager_flags);

        if (arg_cat) {
                printf("%s-- OS Release: --%s\n", ansi_highlight(), ansi_normal());
                fwrite(data, sz, 1, stdout);
                fflush(stdout);
                nl = true;
        } else {
                _cleanup_free_ char *pretty_portable = NULL, *pretty_os = NULL;

                r = parse_env_data(
                                data, sz,
                                "/etc/os-release",
                                "PORTABLE_PRETTY_NAME", &pretty_portable,
                                "PRETTY_NAME", &pretty_os);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse /etc/os-release: %m");

                printf("Image:\n\t%s\n"
                       "Portable Service:\n\t%s\n"
                       "Operating System:\n\t%s\n",
                       path,
                       strna(pretty_portable),
                       strna(pretty_os));
        }

        if (!strv_isempty(arg_extension_images) || arg_force) {
                /* If we specified any extensions, we'll first get back exactly the paths (and
                 * extension-release content) for each one of the arguments. */

                r = sd_bus_message_enter_container(reply, 'a', "{say}");
                if (r < 0)
                        return bus_log_parse_error(r);

                for (size_t i = 0; i < strv_length(arg_extension_images); ++i) {
                        const char *name;

                        r = sd_bus_message_enter_container(reply, 'e', "say");
                        if (r < 0)
                                return bus_log_parse_error(r);
                        if (r == 0)
                                break;

                        r = sd_bus_message_read(reply, "s", &name);
                        if (r < 0)
                                return bus_log_parse_error(r);

                        r = sd_bus_message_read_array(reply, 'y', &data, &sz);
                        if (r < 0)
                                return bus_log_parse_error(r);

                        if (arg_cat) {
                                if (nl)
                                        fputc('\n', stdout);

                                printf("%s-- Extension Release: %s --%s\n", ansi_highlight(), name, ansi_normal());
                                fwrite(data, sz, 1, stdout);
                                fflush(stdout);
                                nl = true;
                        } else {
                                _cleanup_free_ char *pretty_portable = NULL, *sysext_pretty_os = NULL,
                                                    *sysext_level = NULL, *sysext_id = NULL,
                                                    *sysext_version_id = NULL, *sysext_scope = NULL,
                                                    *portable_prefixes = NULL, *id = NULL, *version_id = NULL,
                                                    *sysext_image_id = NULL, *sysext_image_version = NULL,
                                                    *sysext_build_id = NULL, *confext_pretty_os = NULL,
                                                    *confext_level = NULL, *confext_id = NULL,
                                                    *confext_version_id = NULL, *confext_scope = NULL,
                                                    *confext_image_id = NULL, *confext_image_version = NULL,
                                                    *confext_build_id = NULL;

                                r = parse_env_data(
                                                data, sz,
                                                name,
                                                "SYSEXT_ID", &sysext_id,
                                                "SYSEXT_VERSION_ID", &sysext_version_id,
                                                "SYSEXT_BUILD_ID", &sysext_build_id,
                                                "SYSEXT_IMAGE_ID", &sysext_image_id,
                                                "SYSEXT_IMAGE_VERSION", &sysext_image_version,
                                                "SYSEXT_SCOPE", &sysext_scope,
                                                "SYSEXT_LEVEL", &sysext_level,
                                                "SYSEXT_PRETTY_NAME", &sysext_pretty_os,
                                                "CONFEXT_ID", &confext_id,
                                                "CONFEXT_VERSION_ID", &confext_version_id,
                                                "CONFEXT_BUILD_ID", &confext_build_id,
                                                "CONFEXT_IMAGE_ID", &confext_image_id,
                                                "CONFEXT_IMAGE_VERSION", &confext_image_version,
                                                "CONFEXT_SCOPE", &confext_scope,
                                                "CONFEXT_LEVEL", &confext_level,
                                                "CONFEXT_PRETTY_NAME", &confext_pretty_os,
                                                "ID", &id,
                                                "VERSION_ID", &version_id,
                                                "PORTABLE_PRETTY_NAME", &pretty_portable,
                                                "PORTABLE_PREFIXES", &portable_prefixes);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to parse extension release from '%s': %m", name);

                                printf("Extension:\n\t%s\n"
                                       "\tExtension Scope:\n\t\t%s\n"
                                       "\tExtension Compatibility Level:\n\t\t%s\n"
                                       "\tExtension Compatibility OS:\n\t\t%s\n"
                                       "\tExtension Compatibility OS Version:\n\t\t%s\n"
                                       "\tPortable Service:\n\t\t%s\n"
                                       "\tPortable Prefixes:\n\t\t%s\n"
                                       "\tExtension Image:\n\t\t%s%s%s %s%s%s\n",
                                       name,
                                       strna(sysext_scope ?: confext_scope),
                                       strna(sysext_level ?: confext_level),
                                       strna(id),
                                       strna(version_id),
                                       strna(pretty_portable),
                                       strna(portable_prefixes),
                                       strempty(sysext_pretty_os ?: confext_pretty_os),
                                       (sysext_pretty_os ?: confext_pretty_os) ? " (" : "ID: ",
                                       strna(sysext_id ?: sysext_image_id ?: confext_id ?: confext_image_id),
                                       (sysext_pretty_os ?: confext_pretty_os)  ? "" : "Version: ",
                                       strna(sysext_version_id ?: sysext_image_version ?: sysext_build_id ?: confext_version_id ?: confext_image_version ?: confext_build_id),
                                       (sysext_pretty_os ?: confext_pretty_os)  ? ")" : "");
                        }

                        r = sd_bus_message_exit_container(reply);
                        if (r < 0)
                                return bus_log_parse_error(r);
                }

                r = sd_bus_message_exit_container(reply);
                if (r < 0)
                        return bus_log_parse_error(r);
        }

        r = sd_bus_message_enter_container(reply, 'a', "{say}");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                const char *name;

                r = sd_bus_message_enter_container(reply, 'e', "say");
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                r = sd_bus_message_read(reply, "s", &name);
                if (r < 0)
                        return bus_log_parse_error(r);

                r = sd_bus_message_read_array(reply, 'y', &data, &sz);
                if (r < 0)
                        return bus_log_parse_error(r);

                if (arg_cat) {
                        if (nl)
                                fputc('\n', stdout);

                        printf("%s-- Unit file: %s --%s\n", ansi_highlight(), name, ansi_normal());
                        fwrite(data, sz, 1, stdout);
                        fflush(stdout);
                        nl = true;
                } else {
                        if (!header) {
                                fputs("Unit files:\n", stdout);
                                header = true;
                        }

                        fputc('\t', stdout);
                        fputs(name, stdout);
                        fputc('\n', stdout);
                }

                r = sd_bus_message_exit_container(reply);
                if (r < 0)
                        return bus_log_parse_error(r);
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return bus_log_parse_error(r);

        return 0;
}

static int print_changes(sd_bus_message *m) {
        int r;

        if (arg_quiet)
                return 0;

        r = sd_bus_message_enter_container(m, 'a', "(sss)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                const char *type, *path, *source;

                r = sd_bus_message_read(m, "(sss)", &type, &path, &source);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                if (streq(type, "symlink"))
                        log_info("Created symlink %s %s %s.", path, glyph(GLYPH_ARROW_RIGHT), source);
                else if (streq(type, "copy")) {
                        if (isempty(source))
                                log_info("Copied %s.", path);
                        else
                                log_info("Copied %s %s %s.", source, glyph(GLYPH_ARROW_RIGHT), path);
                } else if (streq(type, "unlink"))
                        log_info("Removed %s.", path);
                else if (streq(type, "write"))
                        log_info("Written %s.", path);
                else if (streq(type, "mkdir"))
                        log_info("Created directory %s.", path);
                else
                        log_error("Unexpected change: %s/%s/%s", type, path, source);
        }

        r = sd_bus_message_exit_container(m);
        if (r < 0)
                return r;

        return 0;
}

static int maybe_enable_disable(sd_bus *bus, const char *path, bool enable) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_strv_free_ char **names = NULL;
        const uint64_t flags = UNIT_FILE_PORTABLE | (arg_runtime ? UNIT_FILE_RUNTIME : 0);
        int r;

        if (!arg_enable)
                return 0;

        names = strv_new(path, NULL);
        if (!names)
                return log_oom();

        r = bus_message_new_method_call(
                bus,
                &m,
                bus_systemd_mgr,
                enable ? "EnableUnitFilesWithFlags" : "DisableUnitFilesWithFlags");
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, names);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "t", flags);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "Failed to %s the portable service %s: %s",
                        enable_disable(enable), path, bus_error_message(&error, r));

        if (enable) {
                r = sd_bus_message_skip(reply, "b");
                if (r < 0)
                        return bus_log_parse_error(r);
        }

        (void) bus_deserialize_and_dump_unit_file_changes(reply, arg_quiet);

        return 0;
}

static int maybe_start_stop_restart(sd_bus *bus, const char *name, const char *method, BusWaitForJobs *wait) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        const char *job = NULL;
        int r;

        assert(name);
        assert(STR_IN_SET(method, "StartUnit", "StopUnit", "RestartUnit", "TryRestartUnit"));

        if (!arg_now)
                return 0;

        r = bus_call_method(
                        bus,
                        bus_systemd_mgr,
                        method,
                        &error,
                        &reply,
                        "ss", name, "replace");
        if (r < 0)
                return log_error_errno(r, "Failed to call %s on the portable service %s: %s",
                                       method,
                                       name,
                                       bus_error_message(&error, r));

        r = sd_bus_message_read(reply, "o", &job);
        if (r < 0)
                return bus_log_parse_error(r);

        if (!arg_quiet)
                log_info("Queued %s to call %s on portable service %s.", job, method, name);

        if (wait) {
                r = bus_wait_for_jobs_add(wait, job);
                if (r < 0)
                        return log_error_errno(r, "Failed to watch %s job to call %s on %s: %m",
                                               job, method, name);
        }

        return 0;
}

/* A template unit has no state of its own, only its instances can be stopped or restarted. The function adds
 * the instances of the template that are running to the list of units. */
static int extend_with_running_instances(sd_bus *bus, const char *template, char ***units, size_t *n_units) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_free_ char *pattern = NULL;
        const char *at;
        int r;

        assert(bus);
        assert(template);
        assert(units);
        assert(n_units);

        at = ASSERT_PTR(strchr(template, '@'));
        pattern = strjoin(strndupa_safe(template, at - template + 1), "*", at + 1);
        if (!pattern)
                return log_oom();

        r = bus_message_new_method_call(bus, &m, bus_systemd_mgr, "ListUnitsByPatterns");
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, STRV_MAKE("active", "activating", "reloading"));
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, STRV_MAKE(pattern));
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "Failed to list instances of %s: %s", template, bus_error_message(&error, r));

        r = sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "(ssssssouso)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                UnitInfo u;

                r = bus_parse_unit_info(reply, &u);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                if (strv_extend_with_size(units, n_units, u.id) < 0)
                        return log_oom();
        }

        return 0;
}

static int maybe_start_stop_restart_units(
                sd_bus *bus,
                char * const *names,
                const char *job_type,
                BusWaitForJobs *wait) {

        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_strv_free_ char **units = NULL;
        size_t n_units = 0;
        const char *method;
        int r;

        assert(bus);
        assert(STR_IN_SET(job_type, "start", "stop", "restart", "try-restart"));

        if (!arg_now || strv_isempty(names))
                return 0;

        method = streq(job_type, "start")   ? "StartUnit"   :
                 streq(job_type, "stop")    ? "StopUnit"    :
                 streq(job_type, "restart") ? "RestartUnit" :
                                              "TryRestartUnit";

        STRV_FOREACH(name, names) {
                if (unit_name_is_valid(*name, UNIT_NAME_TEMPLATE)) {
                        /* A template cannot be started without an instance name. Its running instances
                         * still use the old unit file and the old image, and are stopped or restarted. */
                        if (!streq(job_type, "start"))
                                (void) extend_with_running_instances(bus, *name, &units, &n_units);
                        continue;
                }
                if (strv_extend_with_size(&units, &n_units, *name) < 0)
                        return log_oom();
        }
        if (n_units == 0)
                return 0;

        /* Prefer the new EnqueueUnitJobMany() method which submits all units in a single transaction.
         * Falls back to per-unit calls on older managers (UnknownMethod) or when the new method rejects
         * something about the request (InvalidArgs), or a unit refuses manual start/stop (OnlyByDependency). */
        r = bus_message_new_method_call(bus, &m, bus_systemd_mgr, "EnqueueUnitJobMany");
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, units);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "sst", job_type, "replace", UINT64_C(0));
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r >= 0) {
                r = sd_bus_message_enter_container(reply, 'a', "(uosos)");
                if (r < 0)
                        return bus_log_parse_error(r);

                for (;;) {
                        const char *path, *unit_id;
                        uint32_t id;

                        r = sd_bus_message_read(reply, "(uosos)", &id, &path, &unit_id, NULL, NULL);
                        if (r < 0)
                                return bus_log_parse_error(r);
                        if (r == 0)
                                break;

                        if (!arg_quiet)
                                log_info("Queued %s to call %s on portable service %s.", path, method, unit_id);

                        if (wait) {
                                r = bus_wait_for_jobs_add(wait, path);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to watch %s job to call %s on %s: %m",
                                                               path, method, unit_id);
                        }
                }

                r = sd_bus_message_exit_container(reply);
                if (r < 0)
                        return bus_log_parse_error(r);

                return 0;
        }

        if (!sd_bus_error_has_names(&error,
                                    SD_BUS_ERROR_UNKNOWN_METHOD,
                                    SD_BUS_ERROR_INVALID_ARGS,
                                    BUS_ERROR_ONLY_BY_DEPENDENCY))
                return log_error_errno(r, "Failed to enqueue jobs for portable services: %s",
                                       bus_error_message(&error, r));

        log_debug_errno(r, "EnqueueUnitJobMany() failed (%s), falling back to per-unit calls.",
                        bus_error_message(&error, r));

        STRV_FOREACH(unit, units)
                (void) maybe_start_stop_restart(bus, *unit, method, wait);

        return 0;
}

static int maybe_enable_start(sd_bus *bus, sd_bus_message *reply) {
        _cleanup_(bus_wait_for_jobs_freep) BusWaitForJobs *wait = NULL;
        _cleanup_strv_free_ char **start_names = NULL;
        int r;

        if (!arg_enable && !arg_now)
                return 0;

        if (!arg_no_block) {
                r = bus_wait_for_jobs_new(bus, &wait);
                if (r < 0)
                        return log_error_errno(r, "Could not watch jobs: %m");
        }

        r = sd_bus_message_rewind(reply, /* complete= */ true);
        if (r < 0)
                return r;
        r = sd_bus_message_enter_container(reply, 'a', "(sss)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                char *type, *path, *source;

                r = sd_bus_message_read(reply, "(sss)", &type, &path, &source);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                if (STR_IN_SET(type, "symlink", "copy") && is_portable_managed(path)) {
                        (void) maybe_enable_disable(bus, path, /* enable= */ true);

                        _cleanup_free_ char *name = NULL;
                        r = path_extract_filename(path, &name);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract file name from '%s': %m", path);

                        r = strv_consume(&start_names, TAKE_PTR(name));
                        if (r < 0)
                                return log_oom();
                }
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return r;

        (void) maybe_start_stop_restart_units(bus, start_names, "start", wait);

        if (!arg_no_block) {
                r = bus_wait_for_jobs(wait, arg_quiet ? 0 : BUS_WAIT_JOBS_LOG_ERROR);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int maybe_stop_enable_restart(sd_bus *bus, sd_bus_message *reply, const char *restart_job_type) {
        _cleanup_(bus_wait_for_jobs_freep) BusWaitForJobs *wait = NULL;
        _cleanup_strv_free_ char **stop_names = NULL, **restart_names = NULL;
        int r;

        if (!arg_enable && !arg_now)
                return 0;

        if (!arg_no_block) {
                r = bus_wait_for_jobs_new(bus, &wait);
                if (r < 0)
                        return log_error_errno(r, "Could not watch jobs: %m");
        }

        r = sd_bus_message_rewind(reply, /* complete= */ true);
        if (r < 0)
                return r;

        /* First we get a list of units that were definitely removed, not just re-attached,
         * so we can also stop them if the user asked us to. */
        r = sd_bus_message_enter_container(reply, 'a', "(sss)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                char *type, *path, *source;

                r = sd_bus_message_read(reply, "(sss)", &type, &path, &source);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                if (streq(type, "unlink") && is_portable_managed(path) && arg_now) {
                        _cleanup_free_ char *name = NULL;

                        r = path_extract_filename(path, &name);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract file name from '%s': %m", path);

                        r = strv_consume(&stop_names, TAKE_PTR(name));
                        if (r < 0)
                                return log_oom();
                }
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return r;

        (void) maybe_start_stop_restart_units(bus, stop_names, "stop", wait);

        /* Then we get a list of units that were either added or changed, so that we can
         * enable them and/or restart them if the user asked us to. */
        r = sd_bus_message_enter_container(reply, 'a', "(sss)");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                char *type, *path, *source;

                r = sd_bus_message_read(reply, "(sss)", &type, &path, &source);
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                if (STR_IN_SET(type, "symlink", "copy") && is_portable_managed(path)) {
                        (void) maybe_enable_disable(bus, path, /* enable= */ true);

                        _cleanup_free_ char *name = NULL;
                        r = path_extract_filename(path, &name);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract file name from '%s': %m", path);

                        r = strv_consume(&restart_names, TAKE_PTR(name));
                        if (r < 0)
                                return log_oom();
                }
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return r;

        (void) maybe_start_stop_restart_units(bus, restart_names, restart_job_type, wait);

        if (!arg_no_block) {
                r = bus_wait_for_jobs(wait, arg_quiet ? 0 : BUS_WAIT_JOBS_LOG_ERROR);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int maybe_clean_units(sd_bus *bus, char **units) {
        int r;

        assert(bus);

        if (!arg_clean)
                return 0;

        STRV_FOREACH(name, units) {
                _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
                _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;

                r = bus_message_new_method_call(bus, &m, bus_systemd_mgr, "CleanUnit");
                if (r < 0)
                        return bus_log_create_error(r);

                r = sd_bus_message_append(m, "s", *name);
                if (r < 0)
                        return bus_log_create_error(r);

                r = sd_bus_message_append_strv(m, STRV_MAKE("all", "fdstore"));
                if (r < 0)
                        return bus_log_create_error(r);

                r = sd_bus_call(bus, m, /* usec= */ 0, &error, /* ret_reply= */ NULL);
                if (r < 0)
                        return log_error_errno(
                                        r,
                                        "Failed to call CleanUnit on portable service %s: %s",
                                        *name,
                                        bus_error_message(&error, r));
        }

        return 0;
}

static int maybe_stop_disable_clean(sd_bus *bus, char *image, char *argv[]) {
        _cleanup_(bus_wait_for_jobs_freep) BusWaitForJobs *wait = NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_strv_free_ char **matches = NULL, **units = NULL;
        int r;

        if (!arg_enable && !arg_now && !arg_clean)
                return 0;

        r = determine_matches(argv[1], argv + 2, /* allow_any= */ true, &matches);
        if (r < 0)
                return r;

        r = bus_wait_for_jobs_new(bus, &wait);
        if (r < 0)
                return log_error_errno(r, "Could not watch jobs: %m");

        r = get_image_metadata(bus, image, matches, &reply);
        if (r < 0)
                return r;

        r = sd_bus_message_skip(reply, "say");
        if (r < 0)
                return bus_log_parse_error(r);

        /* If we specified any extensions or --force (which makes the request go through the new
         * WithExtensions calls), we'll first get an array of extension-release metadata. */
        if (!strv_isempty(arg_extension_images) || arg_force) {
                r = sd_bus_message_skip(reply, "a{say}");
                if (r < 0)
                        return bus_log_parse_error(r);
        }

        r = sd_bus_message_enter_container(reply, 'a', "{say}");
        if (r < 0)
                return bus_log_parse_error(r);

        for (;;) {
                const char *name;

                r = sd_bus_message_enter_container(reply, 'e', "say");
                if (r < 0)
                        return bus_log_parse_error(r);
                if (r == 0)
                        break;

                r = sd_bus_message_read(reply, "s", &name);
                if (r < 0)
                        return bus_log_parse_error(r);

                r = sd_bus_message_skip(reply, "ay");
                if (r < 0)
                        return bus_log_parse_error(r);

                r = sd_bus_message_exit_container(reply);
                if (r < 0)
                        return bus_log_parse_error(r);

                r = strv_extend(&units, name);
                if (r < 0)
                        return log_oom();
        }

        r = sd_bus_message_exit_container(reply);
        if (r < 0)
                return bus_log_parse_error(r);

        (void) maybe_start_stop_restart_units(bus, units, "stop", wait);

        /* Disable after stopping to match the idiomatic stop-then-disable lifecycle order. */
        STRV_FOREACH(name, units)
                (void) maybe_enable_disable(bus, *name, /* enable= */ false);

        /* Stopping must always block or the detach will fail if the unit is still running */
        r = bus_wait_for_jobs(wait, arg_quiet ? 0 : BUS_WAIT_JOBS_LOG_ERROR);
        if (r < 0)
                return r;

        /* Need to ensure all units are stopped before calling CleanUnit, as files might be in use. */
        (void) maybe_clean_units(bus, units);

        return 0;
}

static int attach_reattach_image(int argc, char *argv[], const char *method) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_strv_free_ char **matches = NULL;
        _cleanup_free_ char *image = NULL;
        int r;

        assert(method);
        assert(STR_IN_SET(method, "AttachImage", "ReattachImage", "AttachImageWithExtensions", "ReattachImageWithExtensions"));

        r = determine_image(argv[1], /* permit_non_existing= */ false, &image);
        if (r < 0)
                return r;

        r = determine_matches(argv[1], argv + 2, /* allow_any= */ false, &matches);
        if (r < 0)
                return r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        (void) polkit_agent_open_if_enabled(arg_transport, arg_ask_password);

        r = bus_message_new_method_call(bus, &m, bus_portable_mgr, method);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "s", image);
        if (r < 0)
                return bus_log_create_error(r);

        r = attach_extensions_to_message(m, method, arg_extension_images);
        if (r < 0)
                return r;

        r = sd_bus_message_append_strv(m, matches);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "s", arg_profile);
        if (r < 0)
                return bus_log_create_error(r);

        if (STR_IN_SET(method, "AttachImageWithExtensions", "ReattachImageWithExtensions")) {
                uint64_t flags = (arg_runtime ? PORTABLE_RUNTIME : 0) |
                                 (arg_force ? PORTABLE_FORCE_ATTACH | PORTABLE_FORCE_EXTENSION : 0) |
                                 (arg_pin_protection ? PORTABLE_PIN_PROTECTION : 0);

                r = sd_bus_message_append(m, "st", arg_copy_mode, flags);
        } else
                r = sd_bus_message_append(m, "bs", arg_runtime, arg_copy_mode);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "%s failed: %s", method, bus_error_message(&error, r));

        (void) maybe_reload(&bus);

        print_changes(reply);

        if (STR_IN_SET(method, "AttachImage", "AttachImageWithExtensions"))
                (void) maybe_enable_start(bus, reply);
        else {
                /* ReattachImage returns 2 lists - removed units first, and changed/added second */
                print_changes(reply);
                (void) maybe_stop_enable_restart(bus, reply, "restart");
        }

        return 0;
}

VERB(verb_attach_image, "attach", "NAME|PATH [PREFIX…]\0", 2, VERB_ANY, 0,
     "Attach the specified portable service image");
static int verb_attach_image(int argc, char *argv[], uintptr_t _data, void *userdata) {
        return attach_reattach_image(argc, argv,
                                     strv_isempty(arg_extension_images) && !arg_force && !arg_pin_protection ?
                                     "AttachImage" : "AttachImageWithExtensions");
}

VERB(verb_detach_image, "detach", "NAME|PATH [PREFIX…]\0", 2, VERB_ANY, 0,
     "Detach the specified portable service image");
static int verb_detach_image(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_free_ char *image = NULL;
        const char *method;
        int r;

        r = determine_image(argv[1], /* permit_non_existing= */ true, &image);
        if (r < 0)
                return r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        (void) polkit_agent_open_if_enabled(arg_transport, arg_ask_password);

        (void) maybe_stop_disable_clean(bus, image, argv);

        method = strv_isempty(arg_extension_images) && !arg_force ? "DetachImage" : "DetachImageWithExtensions";

        r = bus_message_new_method_call(bus, &m, bus_portable_mgr, method);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "s", image);
        if (r < 0)
                return bus_log_create_error(r);

        r = attach_extensions_to_message(m, method, arg_extension_images);
        if (r < 0)
                return r;

        if (streq(method, "DetachImage"))
                r = sd_bus_message_append(m, "b", arg_runtime);
        else {
                uint64_t flags = (arg_runtime ? PORTABLE_RUNTIME : 0) | (arg_force ? PORTABLE_FORCE_ATTACH | PORTABLE_FORCE_EXTENSION : 0);

                r = sd_bus_message_append(m, "t", flags);
        }
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "%s failed: %s", method, bus_error_message(&error, r));

        (void) maybe_reload(&bus);

        print_changes(reply);
        return 0;
}

VERB(verb_reattach_image, "reattach", "NAME|PATH [PREFIX…]\0", 2, VERB_ANY, 0,
     "Reattach the specified portable service image");
static int verb_reattach_image(int argc, char *argv[], uintptr_t _data, void *userdata) {
        return attach_reattach_image(argc, argv,
                                     strv_isempty(arg_extension_images) && !arg_force && !arg_pin_protection ?
                                     "ReattachImage" : "ReattachImageWithExtensions");
}

VERB(verb_is_image_attached, "is-attached", "NAME|PATH\0", 2, 2, 0,
     "Query if portable service image is attached");
static int verb_is_image_attached(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_free_ char *image = NULL;
        const char *state, *method;
        int r;

        r = determine_image(argv[1], /* permit_non_existing= */ true, &image);
        if (r < 0)
                return r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        method = strv_isempty(arg_extension_images) ? "GetImageState" : "GetImageStateWithExtensions";

        r = bus_message_new_method_call(bus, &m, bus_portable_mgr, method);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "s", image);
        if (r < 0)
                return bus_log_create_error(r);

        r = attach_extensions_to_message(m, method, arg_extension_images);
        if (r < 0)
                return r;

        if (!strv_isempty(arg_extension_images)) {
                r = sd_bus_message_append(m, "t", UINT64_C(0));
                if (r < 0)
                        return bus_log_create_error(r);
        }

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "%s failed: %s", method, bus_error_message(&error, r));

        r = sd_bus_message_read(reply, "s", &state);
        if (r < 0)
                return r;

        if (!arg_quiet)
                puts(state);

        return streq(state, "detached");
}

VERB(verb_read_only_image, "read-only", "NAME|PATH [BOOL]\0", 2, 3, 0,
     "Mark or unmark portable service image read-only");
static int verb_read_only_image(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_free_ char *image = NULL;
        int b = true, r;

        if (argc > 2) {
                b = parse_boolean(argv[2]);
                if (b < 0)
                        return log_error_errno(b, "Failed to parse boolean argument: %s", argv[2]);
        }

        r = determine_image(argv[1], /* permit_non_existing= */ false, &image);
        if (r < 0)
                return r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        (void) polkit_agent_open_if_enabled(arg_transport, arg_ask_password);

        r = bus_call_method(bus, bus_portable_mgr, "MarkImageReadOnly", &error, /* ret_reply= */ NULL, "sb", image, b);
        if (r < 0)
                return log_error_errno(r, "Could not mark image read-only: %s", bus_error_message(&error, r));

        return 0;
}

VERB(verb_remove_image, "remove", "NAME|PATH…\0", 2, VERB_ANY, 0,
     "Remove a portable service image");
static int verb_remove_image(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        int r, i;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        (void) polkit_agent_open_if_enabled(arg_transport, arg_ask_password);

        for (i = 1; i < argc; i++) {
                _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
                _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
                _cleanup_free_ char *image = NULL;

                r = determine_image(argv[i], /* permit_non_existing= */ false, &image);
                if (r < 0)
                        return r;

                r = bus_message_new_method_call(bus, &m, bus_portable_mgr, "RemoveImage");
                if (r < 0)
                        return bus_log_create_error(r);

                r = sd_bus_message_append(m, "s", image);
                if (r < 0)
                        return bus_log_create_error(r);

                /* This is a slow operation, hence turn off any method call timeouts */
                r = sd_bus_call(bus, m, USEC_INFINITY, &error, /* ret_reply= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Could not remove image: %s", bus_error_message(&error, r));
        }

        return 0;
}

VERB(verb_set_limit, "set-limit", "[NAME|PATH] LIMIT\0", 2, 3, 0,
     "Set image or pool size limit (disk quota)");
static int verb_set_limit(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_free_ char *image = NULL;
        uint64_t limit;
        int r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        (void) polkit_agent_open_if_enabled(arg_transport, arg_ask_password);

        if (STR_IN_SET(argv[argc-1], "-", "none", "infinity"))
                limit = UINT64_MAX;
        else {
                r = parse_size(argv[argc-1], 1024, &limit);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse size: %s", argv[argc-1]);
        }

        if (argc > 2) {
                /* With two arguments changes the quota limit of the specified image */
                r = determine_image(argv[1], /* permit_non_existing= */ false, &image);
                if (r < 0)
                        return r;

                r = bus_call_method(bus, bus_portable_mgr, "SetImageLimit", &error, /* ret_reply= */ NULL, "st", image, limit);
        } else
                /* With one argument changes the pool quota limit */
                r = bus_call_method(bus, bus_portable_mgr, "SetPoolLimit", &error, /* ret_reply= */ NULL, "t", limit);

        if (r < 0)
                return log_error_errno(r, "Could not set limit: %s", bus_error_message(&error, r));

        return 0;
}

static int dump_profiles(void) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_strv_free_ char **l = NULL;
        int r;

        r = acquire_bus(&bus);
        if (r < 0)
                return r;

        r = bus_get_property_strv(bus, bus_portable_mgr, "Profiles", &error, &l);
        if (r < 0)
                return log_error_errno(r, "Failed to acquire list of profiles: %s", bus_error_message(&error, r));

        if (arg_legend)
                log_info("Available unit profiles:");

        STRV_FOREACH(i, l) {
                fputs(*i, stdout);
                fputc('\n', stdout);
        }

        return 0;
}

VERB_COMMON_HELP_AUTO_HIDDEN();

static int parse_argv(int argc, char *argv[], char ***remaining_args) {
        assert(argc >= 0);
        assert(argv);
        assert(remaining_args);

        OptionParser opts = { argc, argv };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_COMMON_NO_PAGER:
                        arg_pager_flags |= PAGER_DISABLE;
                        break;

                OPTION_COMMON_NO_LEGEND:
                        arg_legend = false;
                        break;

                OPTION_COMMON_NO_ASK_PASSWORD:
                        arg_ask_password = false;
                        break;

                OPTION_COMMON_HOST:
                        arg_transport = BUS_TRANSPORT_REMOTE;
                        arg_host = opts.arg;
                        break;

                OPTION_COMMON_MACHINE:
                        r = parse_machine_argument(opts.arg, &arg_host, &arg_transport);
                        if (r < 0)
                                return r;
                        break;

                OPTION('q', "quiet", NULL, "Suppress informational messages"):
                        arg_quiet = true;
                        break;

                OPTION('p', "profile", "PROFILE",
                       "Pick security profile for portable service"):
                        if (streq(opts.arg, "help"))
                                return dump_profiles();

                        if (!filename_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "Profile name '%s' is not valid.", opts.arg);

                        arg_profile = opts.arg;
                        break;

                OPTION_LONG("copy", "MODE",
                            "Pick copying or symlinking of resources "
                            "(copy, auto, symlink, mixed)"):
                        if (streq(opts.arg, "auto"))
                                arg_copy_mode = NULL;
                        else if (STR_IN_SET(opts.arg, "copy", "symlink", "mixed"))
                                arg_copy_mode = opts.arg;
                        else if (streq(opts.arg, "help")) {
                                puts("auto\n"
                                     "copy\n"
                                     "symlink\n"
                                     "mixed\n");
                                return 0;
                        } else
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "Failed to parse --copy= argument: %s", opts.arg);
                        break;

                OPTION_LONG("runtime", NULL,
                            "Attach portable service until next reboot only"):
                        arg_runtime = true;
                        break;

                OPTION_LONG("no-reload", NULL,
                            "Don't reload the system and service manager"):
                        arg_reload = false;
                        break;

                OPTION_LONG("cat", NULL,
                            "When inspecting include unit and os-release file contents"):
                        arg_cat = true;
                        break;

                OPTION_LONG("enable", NULL,
                            "Immediately enable/disable the portable service after attach/detach"):
                        arg_enable = true;
                        break;

                OPTION_LONG("now", NULL,
                            "Immediately start/stop the portable service after attach/before detach"):
                        arg_now = true;
                        break;

                OPTION_LONG("no-block", NULL,
                            "Don't block waiting for attach --now to complete"):
                        arg_no_block = true;
                        break;

                OPTION_LONG("extension", "PATH",
                            "Extend the image with an overlay"):
                        r = strv_extend(&arg_extension_images, opts.arg);
                        if (r < 0)
                                return log_oom();
                        break;

                OPTION_LONG("force", NULL,
                            "Skip 'already active' check when attaching or detaching an image (with extensions)"):
                        arg_force = true;
                        break;

                OPTION_LONG("pin-protection", "BOOL",
                            "Pin dm-verity protection and the signature in the generated image policies"):
                        r = parse_boolean_argument("--pin-protection=", opts.arg, &arg_pin_protection);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("clean", NULL,
                            "When detaching, also remove configuration, state, "
                            "cache, logs or runtime data of the portable service(s)"):
                        arg_clean = true;
                        break;

                OPTION_LONG("user", NULL, /* help= */ NULL):
                        arg_runtime_scope = RUNTIME_SCOPE_USER;
                        break;

                OPTION_LONG("system", NULL, /* help= */ NULL):
                        arg_runtime_scope = RUNTIME_SCOPE_SYSTEM;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        *remaining_args = option_parser_get_args(&opts);
        return 1;
}

typedef struct Attachment {
        /* The first entry of "images" is the base image. The extension images follow. */
        char **images;
        char **units;

        /* The parameters of the attach operation, as portabled recorded them in the drop-in. */
        bool has_parameters;
        char **matches;
        char *profile;
        char *copy_mode;
        bool force_attach;
        bool force_extension;
        bool pin_protection;
} Attachment;

static Attachment* attachment_free(Attachment *a) {
        if (!a)
                return NULL;

        strv_free(a->images);
        strv_free(a->units);
        strv_free(a->matches);
        free(a->profile);
        free(a->copy_mode);
        return mfree(a);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(Attachment*, attachment_free);
DEFINE_PRIVATE_HASH_OPS_FULL(
                attachment_hash_ops,
                char, string_hash_func, string_compare_func, free,
                Attachment, attachment_free);

static int attachment_new_from_marker(const char *marker, Attachment **ret) {
        _cleanup_(attachment_freep) Attachment *a = NULL;
        int r;

        assert(marker);
        assert(ret);

        a = new0(Attachment, 1);
        if (!a)
                return -ENOMEM;

        for (const char *p = marker;;) {
                _cleanup_free_ char *image = NULL;

                r = extract_first_word(&p, &image, ":", EXTRACT_CUNESCAPE|EXTRACT_DONT_COALESCE_SEPARATORS);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                if (!path_is_absolute(image))
                        return -EINVAL;

                r = strv_consume(&a->images, TAKE_PTR(image));
                if (r < 0)
                        return r;
        }

        if (strv_isempty(a->images))
                return -EINVAL;

        *ret = TAKE_PTR(a);
        return 0;
}

static int attachment_parse_parameters(Attachment *a, const char *json) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "matches",        SD_JSON_VARIANT_ARRAY,   sd_json_dispatch_strv,    offsetof(Attachment, matches),         0 },
                { "profile",        SD_JSON_VARIANT_STRING,  sd_json_dispatch_string,  offsetof(Attachment, profile),         0 },
                { "copyMode",       SD_JSON_VARIANT_STRING,  sd_json_dispatch_string,  offsetof(Attachment, copy_mode),       0 },
                { "forceAttach",    SD_JSON_VARIANT_BOOLEAN, sd_json_dispatch_stdbool, offsetof(Attachment, force_attach),    0 },
                { "forceExtension", SD_JSON_VARIANT_BOOLEAN, sd_json_dispatch_stdbool, offsetof(Attachment, force_extension), 0 },
                { "pinProtection",  SD_JSON_VARIANT_BOOLEAN, sd_json_dispatch_stdbool, offsetof(Attachment, pin_protection),  0 },
                {}
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        int r;

        assert(a);
        assert(json);

        r = sd_json_parse(json, /* flags= */ 0, &v, /* reterr_line= */ NULL, /* reterr_column= */ NULL);
        if (r < 0)
                return r;

        r = sd_json_dispatch(v, dispatch_table, SD_JSON_ALLOW_EXTENSIONS, a);
        if (r < 0)
                return r;

        a->has_parameters = true;
        return 0;
}

/* collect_attachments() enumerates the units in the specified "attached" directory, and groups them by the
 * images they were attached from. The 20-portable.conf drop-in that portabled writes for each unit names the
 * images in its first line and the parameters of the attach operation in its second line. */
static int collect_attachments(const char *where, Hashmap **ret) {
        _cleanup_hashmap_free_ Hashmap *attachments = NULL;
        _cleanup_closedir_ DIR *d = NULL;
        int r;

        assert(where);
        assert(ret);

        d = opendir(where);
        if (!d) {
                if (errno != ENOENT)
                        return log_error_errno(errno, "Failed to open '%s': %m", where);

                *ret = NULL;
                return 0;
        }

        FOREACH_DIRENT(de, d, return log_error_errno(errno, "Failed to enumerate '%s': %m", where)) {
                _cleanup_free_ char *unit = NULL, *path = NULL, *line = NULL, *second = NULL, *marker = NULL;
                _cleanup_fclose_ FILE *f = NULL;
                const char *suffix, *b, *e;
                Attachment *a;

                suffix = endswith(de->d_name, ".d");
                if (!suffix)
                        continue;

                unit = strndup(de->d_name, suffix - de->d_name);
                if (!unit)
                        return log_oom();

                if (!unit_name_is_valid(unit, UNIT_NAME_ANY) || !is_portable_managed(unit))
                        continue;

                path = path_join(where, de->d_name, "20-portable.conf");
                if (!path)
                        return log_oom();

                f = fopen(path, "re");
                if (!f) {
                        if (errno != ENOENT)
                                log_warning_errno(errno, "Failed to open '%s', ignoring: %m", path);
                        continue;
                }

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r >= 0)
                        r = read_line(f, LONG_LINE_MAX, &second);
                if (r < 0) {
                        log_warning_errno(r, "Failed to read '%s', ignoring: %m", path);
                        continue;
                }

                b = startswith(line, PORTABLE_DROPIN_MARKER_BEGIN);
                e = b ? endswith(b, PORTABLE_DROPIN_MARKER_END) : NULL;
                if (!e)
                        continue;

                marker = strndup(b, e - b);
                if (!marker)
                        return log_oom();

                a = hashmap_get(attachments, marker);
                if (!a) {
                        _cleanup_(attachment_freep) Attachment *n = NULL;

                        r = attachment_new_from_marker(marker, &n);
                        if (r < 0) {
                                log_warning_errno(r, "Failed to parse image list '%s' in '%s', ignoring: %m", marker, path);
                                continue;
                        }

                        r = hashmap_ensure_put(&attachments, &attachment_hash_ops, marker, n);
                        if (r < 0)
                                return log_oom();

                        TAKE_PTR(marker);
                        a = TAKE_PTR(n);
                }

                /* All units of an attach operation have the same parameters, so the first drop-in that
                 * contains them is sufficient. */
                b = a->has_parameters ? NULL : startswith(strempty(second), PORTABLE_DROPIN_PARAMETERS_PREFIX);
                if (b) {
                        r = attachment_parse_parameters(a, b);
                        if (r < 0)
                                log_warning_errno(r, "Failed to parse attach parameters in '%s', ignoring: %m", path);
                }

                r = strv_consume(&a->units, TAKE_PTR(unit));
                if (r < 0)
                        return log_oom();
        }

        *ret = TAKE_PTR(attachments);
        return 0;
}

/* path_is_version_of() checks if the file 'updated' is another version of the attached image 'image'. That
 * is the case if both are located in the same directory, have the same name up to the first underscore,
 * which is how portablectl separates the version from the name, and are of the same type. The type check
 * skips the files that accompany an image, such as "foo_2.verity" or "foo_2.roothash" for "foo_2.raw". */
static bool path_is_version_of(const char *updated, const char *image) {
        _cleanup_free_ char *dir = NULL, *prefix = NULL, *updated_dir = NULL, *updated_prefix = NULL;

        assert(updated);
        assert(image);

        if (path_extract_directory(image, &dir) < 0 || extract_prefix(image, &prefix) < 0)
                return false;

        if (path_extract_directory(updated, &updated_dir) < 0 || extract_prefix(updated, &updated_prefix) < 0)
                return false;

        if (!path_equal(dir, updated_dir) || !streq(prefix, updated_prefix))
                return false;

        if (endswith(image, ".raw"))
                return endswith(updated, ".raw");

        return is_dir(updated, /* follow= */ true) > 0;
}

/* attachment_apply_update() replaces each image of the attachment that has another version in 'updated'. An
 * image that was updated in place has the same path as before, and counts as updated too. */
static int attachment_apply_update(Attachment *a, char **updated) {
        bool changed = false;
        int r;

        assert(a);

        STRV_FOREACH(image, a->images)
                STRV_FOREACH(u, updated) {
                        if (!path_is_version_of(*u, *image))
                                continue;

                        r = free_and_strdup(image, *u);
                        if (r < 0)
                                return r;

                        changed = true;
                        break;
                }

        return changed;
}

static int attachment_reattach(sd_bus *bus, bool runtime, Attachment *a) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *reply = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        uint64_t flags;
        int r;

        assert(bus);
        assert(a);
        assert(!strv_isempty(a->images));

        /* Without the recorded parameters a reattach could change the profile, the selected units or the
         * protection of the image. */
        if (!a->has_parameters)
                return log_warning_errno(SYNTHETIC_ERRNO(ENODATA),
                                         "Portable service image '%s' was attached by a version of systemd-portabled that did not record the attach parameters, not reattaching. Reattach it manually once.",
                                         a->images[0]);

        log_info("Reattaching portable service image '%s' after update.", a->images[0]);

        r = bus_message_new_method_call(bus, &m, bus_portable_mgr, "ReattachImageWithExtensions");
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append(m, "s", a->images[0]);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, strv_skip(a->images, 1));
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_message_append_strv(m, a->matches);
        if (r < 0)
                return bus_log_create_error(r);

        flags = (runtime ? PORTABLE_RUNTIME : 0) |
                (a->force_attach ? PORTABLE_FORCE_ATTACH : 0) |
                (a->force_extension ? PORTABLE_FORCE_EXTENSION : 0) |
                (a->pin_protection ? PORTABLE_PIN_PROTECTION : 0);

        r = sd_bus_message_append(m, "sst", strempty(a->profile), strempty(a->copy_mode), flags);
        if (r < 0)
                return bus_log_create_error(r);

        r = sd_bus_call(bus, m, /* usec= */ 0, &error, &reply);
        if (r < 0)
                return log_error_errno(r, "Failed to reattach '%s': %s", a->images[0], bus_error_message(&error, r));

        (void) maybe_reload(&bus);

        /* ReattachImageWithExtensions() returns two lists: removed units first, changed and added units
         * second. Units that are not running are not started, because nobody asked for the update at this
         * point in time. */
        print_changes(reply);
        print_changes(reply);

        r = maybe_stop_enable_restart(bus, reply, "try-restart");
        if (r < 0)
                return log_warning_errno(r, "Reattached '%s', but failed to stop or restart its units: %m", a->images[0]);

        return 0;
}

typedef struct UpdatedResource {
        const char *transfer;
        const char *path;
} UpdatedResource;

static int vl_method_on_completed_update(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        static const sd_json_dispatch_field resource_dispatch_table[] = {
                { "transfer", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(UpdatedResource, transfer), SD_JSON_MANDATORY },
                { "path",     SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(UpdatedResource, path),     SD_JSON_NULLABLE  },
                {}
        };

        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(lookup_paths_done) LookupPaths paths = {};
        _cleanup_strv_free_ char **updated = NULL;
        sd_json_variant *resources, *i;
        const char *where;
        int r, ret = 0;

        assert(link);

        /* Only honour update notifications if they come from root */
        r = varlink_check_privileged_peer(link);
        if (r < 0)
                return r;

        /* systemd-sysupdate sends the notification for every kind of update. Only the installed paths are
         * of interest here, the component and the version are not evaluated. */
        resources = sd_json_variant_by_key(parameters, "resources");
        if (resources && !sd_json_variant_is_null(resources) && !sd_json_variant_is_array(resources))
                return sd_varlink_error_invalid_parameter_name(link, "resources");

        JSON_VARIANT_ARRAY_FOREACH(i, resources) {
                UpdatedResource resource = {};

                r = sd_json_dispatch(i, resource_dispatch_table, SD_JSON_ALLOW_EXTENSIONS, &resource);
                if (r < 0)
                        return sd_varlink_error_invalid_parameter_name(link, "resources");

                if (!resource.path || !path_is_absolute(resource.path))
                        continue;

                r = strv_extend(&updated, resource.path);
                if (r < 0)
                        return log_oom();
        }

        if (strv_isempty(updated))
                return sd_varlink_reply(link, /* parameters= */ NULL);

        r = lookup_paths_init(&paths, RUNTIME_SCOPE_SYSTEM, /* flags= */ 0, /* root_dir= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to determine unit search paths: %m");

        arg_now = true;

        FOREACH_ARGUMENT(where, paths.persistent_attached, paths.runtime_attached) {
                _cleanup_hashmap_free_ Hashmap *attachments = NULL;
                Attachment *a;

                r = collect_attachments(where, &attachments);
                if (r < 0)
                        return r;

                HASHMAP_FOREACH(a, attachments) {
                        r = attachment_apply_update(a, updated);
                        if (r < 0)
                                return log_oom();
                        if (r == 0)
                                continue;

                        r = acquire_bus(&bus);
                        if (r < 0)
                                return r;

                        /* A failure for one image does not affect the other images. Continue with them,
                         * and report the failure at the end. */
                        RET_GATHER(ret, attachment_reattach(bus, where == paths.runtime_attached, a));
                }
        }

        if (ret < 0)
                return ret;

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_server(void) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *varlink_server = NULL;
        int r;

        r = varlink_server_new(
                        &varlink_server,
                        SD_VARLINK_SERVER_ROOT_ONLY,
                        /* userdata= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface(varlink_server, &vl_interface_io_systemd_SysUpdate_Notify);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interface: %m");

        r = sd_varlink_server_bind_method(
                        varlink_server,
                        "io.systemd.SysUpdate.Notify.OnCompletedUpdate", vl_method_on_completed_update);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink method: %m");

        r = sd_varlink_server_loop_auto(varlink_server);
        if (r < 0)
                return log_error_errno(r, "Failed to run Varlink event loop: %m");

        return 0;
}

static int run(int argc, char *argv[]) {
        char **args = NULL;
        int r;

        log_setup();

        r = sd_varlink_invocation(SD_VARLINK_ALLOW_ACCEPT);
        if (r < 0)
                return log_error_errno(r, "Failed to check if invoked in Varlink mode: %m");
        if (r > 0)
                return vl_server();

        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        return dispatch_verb(args, NULL);
}

DEFINE_MAIN_FUNCTION(run);
