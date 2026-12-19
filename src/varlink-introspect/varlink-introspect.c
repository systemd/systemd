/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"
#include "sd-varlink-idl.h"

#include "alloc-util.h"
#include "build.h"
#include "fileio.h"
#include "log.h"
#include "main-func.h"
#include "mkdir.h"
#include "options.h"
#include "parse-argument.h"
#include "string-util.h"
#include "verbs.h"

#include "varlink-introspect-interfaces.h"

static sd_json_format_flags_t arg_json_format_flags = SD_JSON_FORMAT_OFF;

static const sd_varlink_interface *varlink_idl_find_interface(
                const sd_varlink_interface **interfaces,
                const char *name) {

        assert(interfaces);
        assert(name);

        for (const sd_varlink_interface **i = interfaces; *i; i++)
                if (streq((*i)->name, name))
                        return *i;

        return NULL;
}

static int verb_list(int argc, char *argv[], uintptr_t _data, void *userdata) {
        const sd_varlink_interface **interfaces = ASSERT_PTR(userdata);

        assert(argc == 1);
        assert(!argv[1]);

        for (const sd_varlink_interface **i = interfaces; *i; i++)
                puts((*i)->name);

        return 0;
}

static int verb_dump(int argc, char *argv[], uintptr_t _data, void *userdata) {
        const sd_varlink_interface **interfaces = ASSERT_PTR(userdata);
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_free_ char *text = NULL;
        const sd_varlink_interface *interface;
        int r;

        assert(argc >= 2);
        assert(argv[1]);

        interface = varlink_idl_find_interface(interfaces, argv[1]);
        if (!interface)
                return log_error_errno(SYNTHETIC_ERRNO(ENXIO), "Interface '%s' not found.", argv[1]);

        if (sd_json_format_enabled(arg_json_format_flags)) {
                r = sd_varlink_idl_format_json(interface, &v);
                if (r < 0)
                        return log_error_errno(r, "Failed to render interface '%s' as JSON: %m", interface->name);

                r = sd_json_variant_dump(v, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print interface '%s': %m", interface->name);

                return 0;
        }

        /* Use the canonical formatting (no colors, no column limit) to maximize reproducibility. */
        r = sd_varlink_idl_format(interface, &text);
        if (r < 0)
                return log_error_errno(r, "Failed to format interface '%s': %m", interface->name);

        fputs(text, stdout);
        return 0;
}

static int verb_export(int argc, char *argv[], uintptr_t _data, void *userdata) {
        const sd_varlink_interface **interfaces = ASSERT_PTR(userdata);
        bool json = sd_json_format_enabled(arg_json_format_flags);
        int r;

        assert(argc >= 2);
        assert(argv[1]);

        r = mkdir_p(argv[1], 0755);
        if (r < 0)
                return log_error_errno(r, "Failed to create directory '%s': %m", argv[1]);

        for (const sd_varlink_interface **i = interfaces; *i; i++) {
                const sd_varlink_interface *interface = *i;
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                _cleanup_free_ char *path = NULL, *text = NULL;

                if (json) {
                        r = sd_varlink_idl_format_json(interface, &v);
                        if (r < 0)
                                return log_error_errno(r, "Failed to render interface '%s' as JSON: %m", interface->name);

                        r = sd_json_variant_format(v, SD_JSON_FORMAT_PRETTY, &text);
                        if (r < 0)
                                return log_error_errno(r, "Failed to format interface '%s': %m", interface->name);
                } else {
                        /* Same canonical formatting as dump(), see above. */
                        r = sd_varlink_idl_format(interface, &text);
                        if (r < 0)
                                return log_error_errno(r, "Failed to format interface '%s': %m", interface->name);
                }

                path = strjoin(argv[1], "/", interface->name, json ? ".json" : ".varlink");
                if (!path)
                        return log_oom();

                r = write_string_file(path, text, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC);
                if (r < 0)
                        return log_error_errno(r, "Failed to write '%s': %m", path);
        }

        return 0;
}

COMMAND(
        "systemd-varlink-introspect\0",
        "Introspect the Varlink IDL interface definitions built into systemd.");

VERB_NOARG(verb_list, "list", "List all built-in Varlink interfaces");
VERB(verb_dump, "dump", "INTERFACE\0", 2, 2, 0, "Dump an interface definition");
VERB(verb_export, "export", "DIRECTORY\0", 2, 2, 0, "Export all interface definitions");
VERB_COMMON_HELP_AUTO_PROGRAM("systemd-varlink-introspect");

static int parse_argv(int argc, char *argv[], char ***ret_args) {
        int r;

        assert(argc >= 0);
        assert(argv);
        assert(ret_args);

        OptionParser opts = { argc, argv };

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help_name("systemd-varlink-introspect");

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_COMMON_JSON:
                        r = parse_json_argument(opts.arg, &arg_json_format_flags);
                        if (r <= 0)
                                return r;
                        break;
                }

        *ret_args = option_parser_get_args(&opts);
        return 1;
}

static int run(int argc, char *argv[]) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;
        char **args = NULL;  /* unnecessary initialization to appease gcc <= 13 */

        log_setup();

        int r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        r = varlink_idl_interfaces_prepare(&interfaces);
        if (r < 0)
                return log_error_errno(r, "Failed to collect the built-in interfaces: %m");

        return dispatch_verb(args, interfaces);
}

DEFINE_MAIN_FUNCTION(run);
