/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"

#include "alloc-util.h"
#include "architecture.h"
#include "build.h"
#include "dlopen-note.h"
#include "format-table.h"
#include "log.h"
#include "main-func.h"
#include "parse-argument.h"
#include "parse-util.h"
#include "path-util.h"
#include "stat-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "verbs.h"
#include "vpick.h"

typedef enum {
        PRINT_PATH,
        PRINT_FILENAME,
        PRINT_VERSION,
        PRINT_TYPE,
        PRINT_ARCHITECTURE,
        PRINT_TRIES,
        PRINT_ALL,
        _PRINT_MAX,
        _PRINT_INVALID = -EINVAL,
} Print;

static char *arg_filter_basename = NULL;
static char *arg_filter_version = NULL;
static Architecture arg_filter_architecture = _ARCHITECTURE_INVALID;
static char *arg_filter_suffix = NULL;
static uint32_t arg_filter_type_mask = UINT32_MAX; /* → 0, i.e. no filtering, if not specified */
static Print arg_print = _PRINT_INVALID;
static PickFlags arg_flags = PICK_ARCHITECTURE|PICK_TRIES;

STATIC_DESTRUCTOR_REGISTER(arg_filter_basename, freep);
STATIC_DESTRUCTOR_REGISTER(arg_filter_version, freep);
STATIC_DESTRUCTOR_REGISTER(arg_filter_suffix, freep);

COMMAND(
        "systemd-vpick\0",
        "Pick entry from versioned directory.",
        .argspec = "PATH…\0",
        .man_page = "systemd-vpick(1)",
);

static const char *print_table[_PRINT_MAX] = {
        [PRINT_PATH]         = "path",
        [PRINT_FILENAME]     = "filename",
        [PRINT_VERSION]      = "version",
        [PRINT_TYPE]         = "type",
        [PRINT_ARCHITECTURE] = "architecture",
        [PRINT_TRIES]        = "tries",
        [PRINT_ALL]          = "all",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING(print, Print);

static int parse_argv(int argc, char *argv[], char ***ret_args) {
        int r;

        assert(argc >= 0);
        assert(argv);

        OptionParser opts = { argc, argv };

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_GROUP("Lookup Keys"): {}

                OPTION('B', "basename", "BASENAME", "Look for specified basename"):
                        if (!filename_part_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid basename string: %s", opts.arg);

                        r = free_and_strdup_warn(&arg_filter_basename, opts.arg);
                        if (r < 0)
                                return r;

                        break;

                OPTION_SHORT('V', "VERSION", "Look for specified version"):
                        if (!version_is_valid(opts.arg, /* flags= */ 0))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid version string: %s", opts.arg);

                        r = free_and_strdup_warn(&arg_filter_version, opts.arg);
                        if (r < 0)
                                return r;

                        break;

                OPTION_SHORT('A', "ARCH", "Look for specified architecture"):
                        if (streq(opts.arg, "native"))
                                arg_filter_architecture = native_architecture();
                        else if (streq(opts.arg, "secondary")) {
#ifdef ARCHITECTURE_SECONDARY
                                arg_filter_architecture = ARCHITECTURE_SECONDARY;
#else
                                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Local architecture has no secondary architecture.");
#endif
                        } else if (streq(opts.arg, "uname"))
                                arg_filter_architecture = uname_architecture();
                        else if (streq(opts.arg, "auto"))
                                arg_filter_architecture = _ARCHITECTURE_INVALID;
                        else {
                                arg_filter_architecture = architecture_from_string(opts.arg);
                                if (arg_filter_architecture < 0)
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Unknown architecture: %s", opts.arg);
                        }
                        break;

                OPTION('S', "suffix", "SUFFIX", "Look for specified suffix"):
                        if (!filename_part_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid suffix string: %s", opts.arg);

                        r = free_and_strdup_warn(&arg_filter_suffix, opts.arg);
                        if (r < 0)
                                return r;

                        break;

                OPTION('t', "type", "TYPES", "Look for specified inode types"):
                        if (isempty(opts.arg)) {
                                arg_filter_type_mask = UINT32_MAX;
                                break;
                        }

                        /* Note that the first list parsed starts from all types (rather than from zero,
                         * which means no filtering), so that a list of only removals works */
                        r = dt_type_mask_from_string(opts.arg, &arg_filter_type_mask);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse inode type list: %s", opts.arg);
                        break;

                OPTION_LONG("match-xattr", "BOOL", "Skip entries whose user.uapi.match_* xattrs don't match the system (default: yes)"):
                        r = parse_boolean_argument("--match-xattr=", opts.arg, /* ret= */ NULL);
                        if (r < 0)
                                return r;

                        SET_FLAG(arg_flags, PICK_IGNORE_XATTR_MATCH, !r);
                        break;

                OPTION_LONG("manifest", "BOOL|auto", "Enumerate the UAPI.16 manifest of the directory instead of its contents (default: no)"): {
                        int b;

                        r = parse_tristate_argument_with_auto("--manifest=", opts.arg, &b);
                        if (r < 0)
                                return r;

                        SET_FLAG(arg_flags, PICK_UAPI16_MANIFEST, b > 0);
                        SET_FLAG(arg_flags, PICK_UAPI16_MANIFEST_AUTO, b < 0);
                        break;
                }

                OPTION_GROUP("Output"): {}

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION('p', "print", "WHAT",
                       "Print selected WHAT rather than path"): {}
                OPTION_LONG_FLAGS(OPTION_HELP_ENTRY, "print", "filename",
                                  "... print selected filename"): {}
                OPTION_LONG_FLAGS(OPTION_HELP_ENTRY, "print", "version",
                                  "... print selected version"): {}
                OPTION_LONG_FLAGS(OPTION_HELP_ENTRY, "print", "type",
                                  "... print selected inode type"): {}
                OPTION_LONG_FLAGS(OPTION_HELP_ENTRY, "print", "arch",
                                  "... print selected architecture"): {}
                OPTION_LONG_FLAGS(OPTION_HELP_ENTRY, "print", "tries",
                                  "... print selected tries left/tries done"): {}
                OPTION_LONG_FLAGS(OPTION_HELP_ENTRY, "print", "all",
                                  "... print all of the above"):

                        if (streq(opts.arg, "arch")) /* accept abbreviation too */
                                arg_print = PRINT_ARCHITECTURE;
                        else
                                arg_print = print_from_string(opts.arg);
                        if (arg_print < 0)
                                return log_error_errno(arg_print, "Unknown --print= argument: %s", opts.arg);

                        break;

                OPTION_LONG("resolve", "BOOL", "Canonicalize the result path"):
                        r = parse_boolean(opts.arg);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --resolve= value: %m");

                        SET_FLAG(arg_flags, PICK_RESOLVE, r);
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        if (arg_print < 0)
                arg_print = PRINT_PATH;

        /* Check the combination of all --type= switches, not each one individually */
        if (arg_filter_type_mask == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No inode type selected.");
        if (arg_filter_type_mask == UINT32_MAX)
                arg_filter_type_mask = 0;

        *ret_args = option_parser_get_args(&opts);
        return 1;
}

static int run(int argc, char *argv[]) {
        int r;

        LIBCRYPTO_NOTE(suggested);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        if (strv_isempty(args))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Path to resolve must be specified.");

        STRV_FOREACH(i, args) {
                _cleanup_free_ char *p = NULL;
                r = path_make_absolute_cwd(*i, &p);
                if (r < 0)
                        return log_error_errno(r, "Failed to make path '%s' absolute: %m", *i);

                _cleanup_(pick_result_done) PickResult result = PICK_RESULT_NULL;
                r = path_pick(/* root_path= */ NULL,
                              /* root_fd= */ AT_FDCWD,
                              /* dir_fd= */ AT_FDCWD,
                              p,
                              &(PickFilter) {
                                      .basename = arg_filter_basename,
                                      .version = arg_filter_version,
                                      .architecture = arg_filter_architecture,
                                      .suffix = arg_filter_suffix,
                                      .type_mask = arg_filter_type_mask,
                              },
                              /* n_filters= */ 1,
                              /* match_root= */ NULL,
                              arg_flags,
                              &result);
                if (r < 0)
                        return log_error_errno(r, "Failed to pick version for '%s': %m", p);
                if (r == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "No matching version for '%s' found.", p);

                switch (arg_print) {

                case PRINT_PATH:
                        fputs(result.path, stdout);
                        if (result.st.st_mode != MODE_INVALID && S_ISDIR(result.st.st_mode) && !endswith(result.path, "/"))
                                fputc('/', stdout);
                        fputc('\n', stdout);
                        break;

                case PRINT_FILENAME: {
                        _cleanup_free_ char *fname = NULL;

                        r = path_extract_filename(result.path, &fname);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract filename from path '%s': %m", result.path);

                        puts(fname);
                        break;
                }

                case PRINT_VERSION:
                        if (!result.version)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No version information discovered.");

                        puts(result.version);
                        break;

                case PRINT_TYPE:
                        if (result.st.st_mode == MODE_INVALID)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No inode type information discovered.");

                        puts(inode_type_to_string(result.st.st_mode));
                        break;

                case PRINT_ARCHITECTURE:
                        if (result.architecture < 0)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No architecture information discovered.");

                        puts(architecture_to_string(result.architecture));
                        break;

                case PRINT_TRIES:
                        if (result.tries_left == UINT_MAX)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No tries left/tries done information discovered.");

                        printf("+%u-%u\n", result.tries_left, result.tries_done);
                        break;

                case PRINT_ALL: {
                        _cleanup_(table_unrefp) Table *t = NULL;

                        t = table_new_vertical();
                        if (!t)
                                return log_oom();

                        table_set_ersatz_string(t, TABLE_ERSATZ_NA);

                        r = table_add_many(
                                        t,
                                        TABLE_FIELD, "Path",
                                        TABLE_PATH, result.path,
                                        TABLE_FIELD, "Version",
                                        TABLE_STRING, result.version,
                                        TABLE_FIELD, "Type",
                                        TABLE_STRING, result.st.st_mode == MODE_INVALID ? NULL : inode_type_to_string(result.st.st_mode),
                                        TABLE_FIELD, "Architecture",
                                        TABLE_STRING, result.architecture < 0 ? NULL : architecture_to_string(result.architecture));
                        if (r < 0)
                                return table_log_add_error(r);

                        if (result.tries_left != UINT_MAX) {
                                r = table_add_many(
                                                t,
                                                TABLE_FIELD, "Tries left",
                                                TABLE_UINT, result.tries_left,
                                                TABLE_FIELD, "Tries done",
                                                TABLE_UINT, result.tries_done);
                                if (r < 0)
                                        return table_log_add_error(r);
                        }

                        r = table_print_or_warn(t);
                        if (r < 0)
                                return r;

                        break;
                }

                default:
                        assert_not_reached();
                }
        }

        return 0;
}

DEFINE_MAIN_FUNCTION(run);
