/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-id128.h"
#include "sd-json.h"

#include "alloc-util.h"
#include "build-path.h"
#include "conf-parser.h"
#include "data-fd-util.h"
#include "dirent-util.h"
#include "env-util.h"
#include "errno-util.h"
#include "event-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "gpt.h"
#include "hashmap.h"
#include "hexdecoct.h"
#include "install-file.h"
#include "json-util.h"
#include "iovec-util.h"
#include "manifest-util.h"
#include "memory-util.h"
#include "notify-recv.h"
#include "parse-helpers.h"
#include "parse-util.h"
#include "path-util.h"
#include "percent-util.h"
#include "pidfd-util.h"
#include "pidref.h"
#include "process-util.h"
#include "rm-rf.h"
#include "sha256.h"
#include "signal-util.h"
#include "specifier.h"
#include "stdio-util.h"
#include "strv.h"
#include "sysupdate.h"
#include "sysupdate-cleanup.h"
#include "sysupdate-config.h"
#include "sysupdate-feature.h"
#include "sysupdate-instance.h"
#include "sysupdate-pattern.h"
#include "sysupdate-resource.h"
#include "sysupdate-transfer.h"
#include "time-util.h"
#include "uapi16-manifest.h"
#include "web-util.h"
#include "xattr-util.h"

/* Default value for InstancesMax= for fs object targets */
#define DEFAULT_FILE_INSTANCES_MAX 3

enum {
        MATCH_PATTERN_SOURCE,
        MATCH_PATTERN_TARGET,
};

Transfer* transfer_free(Transfer *t) {
        if (!t)
                return NULL;

        free(t->temporary_partial_path);
        free(t->temporary_pending_path);
        safe_close(t->install_parent_fd);
        safe_close(t->staging_fd);

        free(t->id);

        free(t->min_version);
        free(t->max_version);
        strv_free(t->protected_versions);
        free(t->current_symlink);
        free(t->final_path);

        strv_free(t->features);
        strv_free(t->requisite_features);

        strv_free(t->changelog);
        strv_free(t->appstream);

        partition_info_destroy(&t->partition_info);
        free(t->final_partition_label);

        resource_destroy(&t->source);
        resource_destroy(&t->target);

        return mfree(t);
}

Transfer* transfer_new(Context *ctx) {
        Transfer *t;

        t = new(Transfer, 1);
        if (!t)
                return NULL;

        *t = (Transfer) {
                .source.type = _RESOURCE_TYPE_INVALID,
                .source.pin_fd = -EBADF,
                .source.manifest_format = MANIFEST_FORMAT_SHA256SUMS,
                .target.type = _RESOURCE_TYPE_INVALID,
                .target.pin_fd = -EBADF,
                .target.manifest_format = _MANIFEST_FORMAT_INVALID,
                .write_manifest = _MANIFEST_FORMAT_INVALID,
                .remove_temporary = -1,
                .mode = MODE_INVALID,
                .tries_left = UINT64_MAX,
                .tries_done = UINT64_MAX,
                .verify = -1,
                .index = SIZE_MAX,

                /* the three flags, as configured by the user */
                .no_auto = -1,
                .read_only = -1,
                .growfs = -1,

                /* whether to fill up the rest of the partition with zeroes, as configured by the user */
                .zero_fill = -1,

                /* the read only flag, as ultimately determined */
                .install_read_only = -1,
                .install_parent_fd = -EBADF,
                .staging_fd = -EBADF,

                .partition_info = PARTITION_INFO_NULL,

                .context = ctx,
        };

        /* Available instances are matched against the system by default, installed ones are not */
        t->source.match_xattr = true;

        return t;
}

static int config_parse_transfer_protect_version(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Transfer *t = ASSERT_PTR(userdata);

        /* Here we expect userdata to point to our Transfer object, but config_parse_protect_version() wants
         * the root directory as userdata, hence let's pass that on. */
        return config_parse_protect_version(unit, filename, line, section, section_line, lvalue, ltype, rvalue, data, t->context->root);
}

static int config_parse_transfer_version_bound(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Transfer *t = ASSERT_PTR(userdata);

        /* Same as for config_parse_transfer_protect_version() above: config_parse_version_bound() wants
         * the root directory as userdata. */
        return config_parse_version_bound(unit, filename, line, section, section_line, lvalue, ltype, rvalue, data, t->context->root);
}

static int config_parse_transfer_url_specifiers_many(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Transfer *t = ASSERT_PTR(userdata);

        /* Here we expect userdata to point to our Transfer object, but config_parse_url_specifiers() wants
         * the root dir there, hence fix this up */

        return config_parse_url_specifiers_many(unit, filename, line, section, section_line, lvalue, ltype, rvalue, data, t->context->root);
}

static int config_parse_current_symlink(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        _cleanup_free_ char *resolved = NULL;
        char **current_symlink = ASSERT_PTR(data);
        Transfer *t = ASSERT_PTR(userdata);
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                *current_symlink = mfree(*current_symlink);
                return 0;
        }

        r = specifier_printf(rvalue, PATH_MAX-1, system_and_tmp_specifier_table, t->context->root, /* userdata= */ NULL, &resolved);
        if (r < 0) {
                log_syntax(unit, LOG_WARNING, filename, line, r,
                           "Failed to expand specifiers in CurrentSymlink=, ignoring: %s", rvalue);
                return 0;
        }

        r = path_simplify_and_warn(resolved, /* flags= */ 0, unit, filename, line, lvalue);
        if (r < 0)
                return 0;

        return free_and_replace(*current_symlink, resolved);
}

static void transfer_set_instances_max(uint64_t *instances_max, uint64_t i, const char *filename, unsigned line) {
        assert(instances_max);

        if (i < 2) {
                log_syntax(NULL, LOG_WARNING, filename, line, 0,
                           "InstancesMax= value must be at least 2, bumping: %" PRIu64, i);
                *instances_max = 2;
        } else
                *instances_max = i;
}

static int config_parse_instances_max(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        uint64_t *instances_max = data, i;
        int r;

        assert(rvalue);
        assert(data);

        if (isempty(rvalue)) {
                *instances_max = 0; /* Revert to default logic, see transfer_read_definition() */
                return 0;
        }

        r = safe_atou64(rvalue, &i);
        if (r < 0)
                return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);

        transfer_set_instances_max(instances_max, i, filename, line);
        return 0;
}

static int resource_add_pattern(char ***patterns, bool is_source, const char *pattern, const char *filename, unsigned line) {
        int r;

        assert(patterns);
        assert(pattern);

        /* Validates a MatchPattern= expression and adds it to the list. 'filename' and 'line' identify the
         * definition the pattern stems from, for logging purposes. */

        /* The glob directory prefix on a source MatchPattern= means "match the rest against the
         * basename" thus the remainder must be a valid filename (no slashes).
         * Target patterns can not use it. */
        const char *body = pattern;
        if (pattern_skip_glob_directory_prefix(&body)) {
                if (!is_source)
                        return log_syntax(NULL, LOG_ERR, filename, line, SYNTHETIC_ERRNO(EINVAL),
                                          "'**/' prefix is only supported in a source MatchPattern=, refusing: %s", pattern);
                if (!filename_is_valid(body))
                        return log_syntax(NULL, LOG_ERR, filename, line, SYNTHETIC_ERRNO(EINVAL),
                                          "The pattern after a '**/' prefix must be a valid filename, refusing: %s", pattern);
        }

        /* The glob directory prefix is not allowed in the remainder and pattern_valid will catch this. */
        r = pattern_valid(body);
        if (r <= 0)
                return log_syntax(NULL, LOG_ERR, filename, line, r < 0 ? r : SYNTHETIC_ERRNO(EINVAL),
                                  "MatchPattern= string is not valid, refusing: %s", pattern);

        r = strv_extend(patterns, pattern);
        if (r < 0)
                return log_oom();

        return 0;
}

static int config_parse_resource_pattern(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        char ***patterns = ASSERT_PTR(data);
        Transfer *t = ASSERT_PTR(userdata);
        bool is_source = ltype == MATCH_PATTERN_SOURCE;
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                *patterns = strv_free(*patterns);
                return 0;
        }

        for (;;) {
                _cleanup_free_ char *word = NULL, *resolved = NULL;

                r = extract_first_word(&rvalue, &word, /* separators= */ NULL, EXTRACT_CUNESCAPE|EXTRACT_UNESCAPE_RELAX);
                if (r < 0) {
                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                   "Failed to extract first pattern from MatchPattern=, ignoring: %s", rvalue);
                        return 0;
                }
                if (r == 0)
                        break;

                r = specifier_printf(word, NAME_MAX, system_and_tmp_specifier_table, t->context->root, /* userdata= */ NULL, &resolved);
                if (r < 0) {
                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                   "Failed to expand specifiers in MatchPattern=, ignoring: %s", rvalue);
                        return 0;
                }

                r = resource_add_pattern(patterns, is_source, resolved, filename, line);
                if (r < 0)
                        return r;
        }

        strv_uniq(*patterns);
        return 0;
}

static int resource_set_path(Resource *rr, const char *path) {
        assert(rr);
        assert(path);

        /* Note that we don't validate the path as being absolute or normalized here. We'll do that in
         * transfer_finalize() as we might not know yet whether the path refers to a URL or a file system
         * path. */

        rr->path_auto = streq(path, "auto");
        return free_and_strdup(&rr->path, rr->path_auto ? NULL : path);
}

static int config_parse_resource_path(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        _cleanup_free_ char *resolved = NULL;
        Resource *rr = ASSERT_PTR(data);
        Transfer *t = ASSERT_PTR(userdata);
        int r;

        assert(rvalue);

        r = specifier_printf(rvalue, PATH_MAX-1, system_and_tmp_specifier_table, t->context->root, /* userdata= */ NULL, &resolved);
        if (r < 0) {
                log_syntax(unit, LOG_WARNING, filename, line, r,
                           "Failed to expand specifiers in Path=, ignoring: %s", rvalue);
                return 0;
        }

        r = resource_set_path(rr, resolved);
        if (r < 0)
                return log_oom();

        return 0;
}

static DEFINE_CONFIG_PARSE_ENUM(config_parse_resource_type, resource_type, ResourceType);
static DEFINE_CONFIG_PARSE_ENUM_WITH_DEFAULT(config_parse_resource_manifest_format, manifest_format, ManifestFormat,
                                             MANIFEST_FORMAT_SHA256SUMS);
static DEFINE_CONFIG_PARSE_ENUM_WITH_DEFAULT(config_parse_write_manifest, manifest_format, ManifestFormat,
                                             _MANIFEST_FORMAT_INVALID);

static DEFINE_CONFIG_PARSE_ENUM_WITH_DEFAULT(config_parse_resource_path_relto, path_relative_to, PathRelativeTo,
                                             PATH_RELATIVE_TO_ROOT);

static int config_parse_resource_ptype(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Resource *rr = ASSERT_PTR(data);
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                rr->partition_type = (GptPartitionType) {};
                rr->partition_type_set = false;
                return 0;
        }

        r = gpt_partition_type_from_string(rvalue, &rr->partition_type);
        if (r < 0)
                return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);

        rr->partition_type_set = true;
        return 0;
}

static int config_parse_partition_uuid(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Transfer *t = ASSERT_PTR(data);
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                t->partition_uuid = SD_ID128_NULL;
                t->partition_uuid_set = false;
                return 0;
        }

        r = sd_id128_from_string(rvalue, &t->partition_uuid);
        if (r < 0)
                return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);

        t->partition_uuid_set = true;
        return 0;
}

static int config_parse_partition_flags(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Transfer *t = ASSERT_PTR(data);
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                t->partition_flags = 0;
                t->partition_flags_set = false;
                return 0;
        }

        r = safe_atoux64(rvalue, &t->partition_flags);
        if (r < 0)
                return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);

        t->partition_flags_set = true;
        return 0;
}

static int config_parse_resource_manifest_path(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        Transfer *t = ASSERT_PTR(userdata);
        char **path = ASSERT_PTR(data);
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                *path = mfree(*path);
                return 0;
        }

        _cleanup_free_ char *resolved = NULL;
        r = specifier_printf(rvalue, PATH_MAX-1, system_and_tmp_specifier_table, t->context->root, /* userdata= */ NULL, &resolved);
        if (r < 0) {
                log_syntax(unit, LOG_WARNING, filename, line, r,
                           "Failed to expand specifiers in ManifestPath=, ignoring: %s", rvalue);
                return 0;
        }

        /* Note that we don't validate the path as URL here, because we want to stay close to
         * config_parse_resource_path() semantics. */

        return free_and_replace(*path, resolved);
}

static bool transfer_decide_if_enabled(Transfer *t, Hashmap *known_features) {
        assert(t);

        /* Requisite feature disabled -> transfer disabled */
        STRV_FOREACH(id, t->requisite_features) {
                Feature *f = hashmap_get(known_features, *id);
                if (!f || !f->enabled) /* missing features are implicitly disabled */
                        return false;
        }

        /* No features defined -> transfer implicitly enabled */
        if (strv_isempty(t->features))
                return true;

        /* At least one feature enabled -> transfer enabled */
        STRV_FOREACH(id, t->features) {
                Feature *f = hashmap_get(known_features, *id);
                if (f && f->enabled)
                        return true;
        }

        /* All listed features disabled -> transfer disabled */
        return false;
}

static int transfer_finalize(Transfer *t, const char *origin, unsigned line, Hashmap *known_features) {
        assert(t);
        assert(t->id);

        /* Validates a transfer definition after its settings have been filled in, and derives the settings
         * that are left unspecified. 'origin' and 'line' identify where the definition came from, for
         * logging purposes. */

        t->enabled = transfer_decide_if_enabled(t, known_features);

        if (!RESOURCE_IS_SOURCE(t->source.type))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Source Type= must be one of url-file, url-tar, tar, regular-file, directory, subvolume.");

        if (t->target.type < 0) {
                switch (t->source.type) {

                case RESOURCE_URL_FILE:
                case RESOURCE_REGULAR_FILE:
                        t->target.type =
                                t->target.path && path_startswith(t->target.path, "/dev/") ?
                                RESOURCE_PARTITION : RESOURCE_REGULAR_FILE;
                        break;

                case RESOURCE_URL_TAR:
                case RESOURCE_TAR:
                case RESOURCE_DIRECTORY:
                        t->target.type = RESOURCE_DIRECTORY;
                        break;

                case RESOURCE_SUBVOLUME:
                        t->target.type = RESOURCE_SUBVOLUME;
                        break;

                default:
                        assert_not_reached();
                }
        }

        if (!RESOURCE_IS_TARGET(t->target.type))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Target Type= must be one of partition, regular-file, directory, subvolume.");

        if (t->target.type == RESOURCE_PARTITION && !t->target.partition_type_set) {
                t->target.partition_type = gpt_partition_type_from_uuid(SD_GPT_LINUX_GENERIC);
                t->target.partition_type_set = true;
        }

        if ((IN_SET(t->source.type, RESOURCE_URL_FILE, RESOURCE_PARTITION, RESOURCE_REGULAR_FILE) &&
             !IN_SET(t->target.type, RESOURCE_PARTITION, RESOURCE_REGULAR_FILE)) ||
            (IN_SET(t->source.type, RESOURCE_URL_TAR, RESOURCE_TAR, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME) &&
             !IN_SET(t->target.type, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME)))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Target type '%s' is incompatible with source type '%s', refusing.",
                                  resource_type_to_string(t->target.type), resource_type_to_string(t->source.type));

        /* We can only maintain manifests of files, and only in UAPI.16 format. (Note that in contrast to the
         * source side, the target side manifest format defaults to "none".) Note that WriteManifest= (and the
         * "writeManifest" field of provider definitions) deliberately takes the generic ManifestFormat enum,
         * even though only UAPI.16 is supported for now, so that support for other formats can be added
         * later without changing the configuration syntax or the Varlink interface. */
        if (t->write_manifest >= 0) {
                if (t->write_manifest != MANIFEST_FORMAT_UAPI16)
                        return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                          "Manifest format '%s' not supported for WriteManifest=, refusing.",
                                          manifest_format_to_string(t->write_manifest));

                if (t->target.type != RESOURCE_REGULAR_FILE)
                        return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                          "WriteManifest= in the [Target] section is only supported for regular-file targets, refusing.");
        }

        /* Partitions carry no extended attributes */
        if (t->target.type == RESOURCE_PARTITION && resource_xattr_match_mask(&t->target) != 0)
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "MatchXAttr= in the [Target] section is not supported for partition targets, refusing.");

        if (!t->source.path && !t->source.path_auto)
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Source specification lacks Path=.");

        if (t->source.path_relative_to == PATH_RELATIVE_TO_EXPLICIT && !t->context->transfer_source)
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "PathRelativeTo=explicit requires --transfer-source= to be specified.");

        if (t->target.path_relative_to == PATH_RELATIVE_TO_EXPLICIT)
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "PathRelativeTo=explicit can only be used in source specifications.");

        if (t->source.path) {
                if (RESOURCE_IS_FILESYSTEM(t->source.type) || t->source.type == RESOURCE_PARTITION)
                        if (!path_is_absolute(t->source.path) || !path_is_normalized(t->source.path))
                                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                                  "Source path is not a normalized, absolute path: %s", t->source.path);

                /* We unofficially support file:// in addition to http:// and https:// for url
                 * sources. That's mostly for testing, since it relieves us from having to set up a HTTP
                 * server, and CURL abstracts this away from us thankfully. */
                if (RESOURCE_IS_URL(t->source.type))
                        if (!http_url_is_valid(t->source.path) && !file_url_is_valid(t->source.path) && !provider_url_is_valid(t->source.path))
                                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                                  "Source path is not a valid HTTP, HTTPS, file, or provider URL: %s", t->source.path);
        }

        if (!IN_SET(t->source.manifest_format, MANIFEST_FORMAT_SHA256SUMS, MANIFEST_FORMAT_UAPI16))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Manifest format '%s' not supported for source specifications, refusing.",
                                  manifest_format_to_string(t->source.manifest_format));

        if (t->source.manifest_path) {
                if (!RESOURCE_IS_URL(t->source.type))
                        return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                          "ManifestPath= is only supported for URL sources.");

                if (!http_url_is_valid(t->source.manifest_path) && !file_url_is_valid(t->source.manifest_path))
                        return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                          "Manifest path is not a valid HTTP, HTTPS or file URL: %s", t->source.manifest_path);
        }

        if (strv_isempty(t->source.patterns))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Source specification lacks MatchPattern=.");

        if (IN_SET(t->source.type, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME) &&
            resource_has_glob_directory_pattern(&t->source))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "MatchPattern= with '**/' prefix is not supported for source Type=directory and Type=subvolume, refusing.");

        if (!t->target.path && !t->target.path_auto)
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Target specification lacks Path= field.");

        if (t->target.path &&
            (!path_is_absolute(t->target.path) || !path_is_normalized(t->target.path)))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Target path is not a normalized, absolute path: %s", t->target.path);

        if (strv_isempty(t->target.patterns)) {
                log_syntax(NULL, LOG_INFO, origin, line, 0, "Target specification lacks MatchPattern= expression. Assuming same value as in source specification.");
                strv_free(t->target.patterns);
                t->target.patterns = strv_copy(t->source.patterns);
                if (!t->target.patterns)
                        return log_oom();

                /* Strip any glob directory prefix when inheriting from source because it's only used for finding and
                 * not to replicate the same directory layout at the target, so we don't support it there. */
                STRV_FOREACH(p, t->target.patterns) {
                        const char *body = *p;

                        if (pattern_skip_glob_directory_prefix(&body))
                                memmove(*p, body, strlen(body) + 1);
                }

                /* Stripping the glob directory prefix can turn distinct source patterns into duplicates,
                 * so re-uniq for parity with the source side. */
                strv_uniq(t->target.patterns);
        }

        if (t->current_symlink && !RESOURCE_IS_FILESYSTEM(t->target.type) && !path_is_absolute(t->current_symlink))
                return log_syntax(NULL, LOG_ERR, origin, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Current symlink must be absolute path if target is partition: %s", t->current_symlink);

        /* When no instance limit is set, use all available partition slots in case of partitions, or 3 in case of fs objects */
        if (t->instances_max == 0)
                t->instances_max = t->target.type == RESOURCE_PARTITION ? UINT64_MAX : DEFAULT_FILE_INSTANCES_MAX;

        return 0;
}

int transfer_read_definition(Transfer *t, const char *path, const char **dirs, Hashmap *known_features) {
        assert(t);

        ConfigTableItem table[] = {
                { "Transfer",    "MinVersion",              config_parse_transfer_version_bound,       0,                    &t->min_version             },
                { "Transfer",    "MaxVersion",              config_parse_transfer_version_bound,       0,                    &t->max_version             },
                { "Transfer",    "ProtectVersion",          config_parse_transfer_protect_version,     0,                    &t->protected_versions      },
                { "Transfer",    "Verify",                  config_parse_tristate,                     0,                    &t->verify                  },
                { "Transfer",    "ChangeLog",               config_parse_transfer_url_specifiers_many, 0,                    &t->changelog               },
                { "Transfer",    "AppStream",               config_parse_transfer_url_specifiers_many, 0,                    &t->appstream               },
                { "Transfer",    "Features",                config_parse_strv,                         0,                    &t->features                },
                { "Transfer",    "RequisiteFeatures",       config_parse_strv,                         0,                    &t->requisite_features      },
                { "Source",      "Type",                    config_parse_resource_type,                0,                    &t->source.type             },
                { "Source",      "Path",                    config_parse_resource_path,                0,                    &t->source                  },
                { "Source",      "PathRelativeTo",          config_parse_resource_path_relto,          0,                    &t->source.path_relative_to },
                { "Source",      "MatchPattern",            config_parse_resource_pattern,             MATCH_PATTERN_SOURCE, &t->source.patterns         },
                { "Source",      "ManifestFormat",          config_parse_resource_manifest_format,     0,                    &t->source.manifest_format  },
                { "Source",      "ManifestPath",            config_parse_resource_manifest_path,       0,                    &t->source.manifest_path    },
                { "Source",      "MatchXAttr",              config_parse_bool,                         0,                    &t->source.match_xattr      },
                { "Target",      "Type",                    config_parse_resource_type,                0,                    &t->target.type             },
                { "Target",      "Path",                    config_parse_resource_path,                0,                    &t->target                  },
                { "Target",      "PathRelativeTo",          config_parse_resource_path_relto,          0,                    &t->target.path_relative_to },
                { "Target",      "MatchPattern",            config_parse_resource_pattern,             MATCH_PATTERN_TARGET, &t->target.patterns         },
                { "Target",      "MatchPartitionType",      config_parse_resource_ptype,               0,                    &t->target                  },
                { "Target",      "MatchXAttr",              config_parse_bool,                         0,                    &t->target.match_xattr      },
                { "Target",      "WriteManifest",           config_parse_write_manifest,               0,                    &t->write_manifest          },
                { "Target",      "PartitionUUID",           config_parse_partition_uuid,               0,                    t                           },
                { "Target",      "PartitionFlags",          config_parse_partition_flags,              0,                    t                           },
                { "Target",      "PartitionNoAuto",         config_parse_tristate,                     0,                    &t->no_auto                 },
                { "Target",      "PartitionGrowFileSystem", config_parse_tristate,                     0,                    &t->growfs                  },
                { "Target",      "PartitionZeroFill",       config_parse_tristate,                     0,                    &t->zero_fill               },
                { "Target",      "ReadOnly",                config_parse_tristate,                     0,                    &t->read_only               },
                { "Target",      "Mode",                    config_parse_mode,                         0,                    &t->mode                    },
                { "Target",      "TriesLeft",               config_parse_uint64,                       0,                    &t->tries_left              },
                { "Target",      "TriesDone",               config_parse_uint64,                       0,                    &t->tries_done              },
                { "Target",      "InstancesMax",            config_parse_instances_max,                0,                    &t->instances_max           },
                { "Target",      "RemoveTemporary",         config_parse_tristate,                     0,                    &t->remove_temporary        },
                { "Target",      "CurrentSymlink",          config_parse_current_symlink,              0,                    &t->current_symlink         },
                {}
        };

        _cleanup_free_ char *filename = NULL;
        char *e;
        int r;

        assert(path);
        assert(dirs);

        r = path_extract_filename(path, &filename);
        if (r < 0)
                return log_error_errno(r, "Failed to extract filename from path '%s': %m", path);

        r = config_parse_many_full(
                        STRV_MAKE_CONST(path),
                        dirs,
                        strjoina(filename, ".d"),
                        t->context->root,
                        /* root_fd= */ -EBADF,
                        "Transfer\0"
                        "Source\0"
                        "Target\0",
                        config_item_table_lookup, table,
                        CONFIG_PARSE_WARN,
                        t,
                        /* ret_stats_by_path= */ NULL,
                        /* ret_dropin_files= */ NULL);
        if (r < 0)
                return r;

        e = ASSERT_PTR(endswith(filename, ".transfer") ?: endswith(filename, ".conf"));
        *e = 0; /* Remove the file extension */
        t->id = TAKE_PTR(filename);

        return transfer_finalize(t, path, 1, known_features);
}

static JSON_DISPATCH_ENUM_DEFINE(dispatch_resource_type, ResourceType, resource_type_from_string);
static JSON_DISPATCH_ENUM_DEFINE(dispatch_path_relative_to, PathRelativeTo, path_relative_to_from_string);
static JSON_DISPATCH_ENUM_DEFINE(dispatch_manifest_format, ManifestFormat, manifest_format_from_string);

static int dispatch_resource_path(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        Resource *rr = ASSERT_PTR(userdata);

        assert(variant);

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        if (resource_set_path(rr, sd_json_variant_string(variant)) < 0)
                return json_log_oom(variant, flags);

        return 0;
}

static int dispatch_resource_patterns_full(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata, bool is_source) {
        _cleanup_strv_free_ char **l = NULL;
        Resource *rr = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        r = sd_json_dispatch_strv(name, variant, flags, &l);
        if (r < 0)
                return r;

        rr->patterns = strv_free(rr->patterns);

        STRV_FOREACH(i, l) {
                r = resource_add_pattern(&rr->patterns, is_source, *i, /* filename= */ NULL, /* line= */ 0);
                if (r < 0)
                        return r;
        }

        strv_uniq(rr->patterns);
        return 0;
}

static int dispatch_source_patterns(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        return dispatch_resource_patterns_full(name, variant, flags, userdata, /* is_source= */ true);
}

static int dispatch_target_patterns(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        return dispatch_resource_patterns_full(name, variant, flags, userdata, /* is_source= */ false);
}

static int dispatch_partition_type(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        Resource *rr = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                rr->partition_type = (GptPartitionType) {};
                rr->partition_type_set = false;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        r = gpt_partition_type_from_string(sd_json_variant_string(variant), &rr->partition_type);
        if (r < 0)
                return json_log(variant, flags, r, "JSON field '%s' is not a valid partition type: %m", strna(name));

        rr->partition_type_set = true;
        return 0;
}

static int dispatch_partition_uuid(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        Transfer *t = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                t->partition_uuid = SD_ID128_NULL;
                t->partition_uuid_set = false;
                return 0;
        }

        r = sd_json_dispatch_id128(name, variant, flags, &t->partition_uuid);
        if (r < 0)
                return r;

        t->partition_uuid_set = true;
        return 0;
}

static int dispatch_partition_flags(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        Transfer *t = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                t->partition_flags = 0;
                t->partition_flags_set = false;
                return 0;
        }

        r = sd_json_dispatch_uint64(name, variant, flags, &t->partition_flags);
        if (r < 0)
                return r;

        t->partition_flags_set = true;
        return 0;
}

static int dispatch_instances_max(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        uint64_t *instances_max = ASSERT_PTR(userdata), u;
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *instances_max = 0; /* Revert to default logic */
                return 0;
        }

        r = sd_json_dispatch_uint64(name, variant, flags, &u);
        if (r < 0)
                return r;

        transfer_set_instances_max(instances_max, u, /* filename= */ NULL, /* line= */ 0);
        return 0;
}

static int dispatch_current_symlink(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_free_ char *p = NULL;
        char **current_symlink = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *current_symlink = mfree(*current_symlink);
                return 0;
        }

        r = sd_json_dispatch_string(name, variant, flags, &p);
        if (r < 0)
                return r;

        r = path_simplify_and_warn(p, /* flags= */ 0, /* unit= */ NULL, /* filename= */ NULL, /* line= */ 0, name);
        if (r < 0)
                return r;

        return free_and_replace(*current_symlink, p);
}

static int dispatch_source_match(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        bool *b = ASSERT_PTR(userdata);

        /* MatchXAttr= defaults to on in the [Source] section, hence map null to true */
        if (sd_json_variant_is_null(variant)) {
                *b = true;
                return 0;
        }

        return sd_json_dispatch_stdbool(name, variant, flags, userdata);
}

static int dispatch_transfer_source(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        Transfer *t = ASSERT_PTR(userdata);

        static const sd_json_dispatch_field dispatch_table[] = {
                { "type",           SD_JSON_VARIANT_STRING,  dispatch_resource_type,    offsetof(Transfer, source.type),             SD_JSON_MANDATORY },
                { "path",           SD_JSON_VARIANT_STRING,  dispatch_resource_path,    offsetof(Transfer, source),                  SD_JSON_MANDATORY },
                { "pathRelativeTo", SD_JSON_VARIANT_STRING,  dispatch_path_relative_to, offsetof(Transfer, source.path_relative_to), SD_JSON_NULLABLE },
                { "matchPattern",   SD_JSON_VARIANT_ARRAY,   dispatch_source_patterns,  offsetof(Transfer, source),                  SD_JSON_MANDATORY },
                { "manifestFormat", SD_JSON_VARIANT_STRING,  dispatch_manifest_format,  offsetof(Transfer, source.manifest_format),  SD_JSON_NULLABLE },
                { "manifestPath",   SD_JSON_VARIANT_STRING,  sd_json_dispatch_string,   offsetof(Transfer, source.manifest_path),    SD_JSON_NULLABLE },
                { "matchXAttr",     SD_JSON_VARIANT_BOOLEAN, dispatch_source_match,     offsetof(Transfer, source.match_xattr),      SD_JSON_NULLABLE },
                {},
        };

        assert(variant);

        return sd_json_dispatch(variant, dispatch_table, flags, t);
}

static int dispatch_transfer_target(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        Transfer *t = ASSERT_PTR(userdata);

        static const sd_json_dispatch_field dispatch_table[] = {
                { "type",                    SD_JSON_VARIANT_STRING,        dispatch_resource_type,    offsetof(Transfer, target.type),             SD_JSON_NULLABLE },
                { "path",                    SD_JSON_VARIANT_STRING,        dispatch_resource_path,    offsetof(Transfer, target),                  SD_JSON_MANDATORY },
                { "pathRelativeTo",          SD_JSON_VARIANT_STRING,        dispatch_path_relative_to, offsetof(Transfer, target.path_relative_to), SD_JSON_NULLABLE },
                { "matchPattern",            SD_JSON_VARIANT_ARRAY,         dispatch_target_patterns,  offsetof(Transfer, target),                  SD_JSON_NULLABLE },
                { "matchPartitionType",      SD_JSON_VARIANT_STRING,        dispatch_partition_type,   offsetof(Transfer, target),                  SD_JSON_NULLABLE },
                { "partitionUUID",           SD_JSON_VARIANT_STRING,        dispatch_partition_uuid,   0,                                           SD_JSON_NULLABLE },
                { "partitionFlags",          _SD_JSON_VARIANT_TYPE_INVALID, dispatch_partition_flags,  0,                                           0 },
                { "partitionNoAuto",         SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate, offsetof(Transfer, no_auto),                 SD_JSON_NULLABLE },
                { "partitionGrowFileSystem", SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate, offsetof(Transfer, growfs),                  SD_JSON_NULLABLE },
                { "partitionZeroFill",       SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate, offsetof(Transfer, zero_fill),               SD_JSON_NULLABLE },
                { "readOnly",                SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate, offsetof(Transfer, read_only),               SD_JSON_NULLABLE },
                { "mode",                    _SD_JSON_VARIANT_TYPE_INVALID, json_dispatch_access_mode, offsetof(Transfer, mode),                    0 },
                { "triesLeft",               _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64,   offsetof(Transfer, tries_left),              0 },
                { "triesDone",               _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64,   offsetof(Transfer, tries_done),              0 },
                { "instancesMax",            _SD_JSON_VARIANT_TYPE_INVALID, dispatch_instances_max,    offsetof(Transfer, instances_max),           0 },
                { "removeTemporary",         SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate, offsetof(Transfer, remove_temporary),        SD_JSON_NULLABLE },
                { "currentSymlink",          SD_JSON_VARIANT_STRING,        dispatch_current_symlink,  offsetof(Transfer, current_symlink),         SD_JSON_NULLABLE },
                { "matchXAttr",              SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_stdbool,  offsetof(Transfer, target.match_xattr),      SD_JSON_NULLABLE },
                { "writeManifest",           SD_JSON_VARIANT_STRING,        dispatch_manifest_format,  offsetof(Transfer, write_manifest),          SD_JSON_NULLABLE },
                {},
        };

        assert(variant);

        return sd_json_dispatch(variant, dispatch_table, flags, t);
}

int transfer_from_json(Transfer *t, sd_json_variant *v, const char *origin, Hashmap *known_features) {
        int r;

        assert(t);
        assert(origin);

        /* Fills in a transfer definition from a JSON object, as acquired from a component provider, the
         * equivalent of transfer_read_definition() for .transfer files. Note that in contrast to the
         * configuration files no specifier expansion takes place. 'origin' identifies where the data came
         * from, for logging purposes. */

        static const sd_json_dispatch_field dispatch_table[] = {
                { "id",                     SD_JSON_VARIANT_STRING,  json_dispatch_filename,    offsetof(Transfer, id),                                     SD_JSON_MANDATORY|SD_JSON_STRICT },
                { "minVersion",             SD_JSON_VARIANT_STRING,  json_dispatch_version,     offsetof(Transfer, min_version),                            SD_JSON_NULLABLE                 },
                { "maxVersion",             SD_JSON_VARIANT_STRING,  json_dispatch_version,     offsetof(Transfer, max_version),                            SD_JSON_NULLABLE                 },
                { "protectVersion",         SD_JSON_VARIANT_ARRAY,   json_dispatch_versions,    offsetof(Transfer, protected_versions),                     SD_JSON_NULLABLE                 },
                { "verify",                 SD_JSON_VARIANT_BOOLEAN, sd_json_dispatch_tristate, offsetof(Transfer, verify),                                 SD_JSON_NULLABLE                 },
                { "changeLog",              SD_JSON_VARIANT_ARRAY,   json_dispatch_http_urls,   offsetof(Transfer, changelog),                              SD_JSON_NULLABLE                 },
                { "appStream",              SD_JSON_VARIANT_ARRAY,   json_dispatch_http_urls,   offsetof(Transfer, appstream),                              SD_JSON_NULLABLE                 },
                { "features",               SD_JSON_VARIANT_ARRAY,   sd_json_dispatch_strv,     offsetof(Transfer, features),                               SD_JSON_NULLABLE                 },
                { "requisiteFeatures",      SD_JSON_VARIANT_ARRAY,   sd_json_dispatch_strv,     offsetof(Transfer, requisite_features),                     SD_JSON_NULLABLE                 },
                { "source",                 SD_JSON_VARIANT_OBJECT,  dispatch_transfer_source,  0,                                                          SD_JSON_MANDATORY                },
                { "target",                 SD_JSON_VARIANT_OBJECT,  dispatch_transfer_target,  0,                                                          SD_JSON_MANDATORY                },
                {},
        };

        r = sd_json_dispatch(v, dispatch_table, SD_JSON_LOG|SD_JSON_ALLOW_EXTENSIONS, t);
        if (r < 0)
                return log_error_errno(r, "Failed to parse transfer definition from %s: %m", origin);

        /* The enum dispatcher maps null to the invalid value, revert to the default in that case */
        if (t->source.path_relative_to < 0)
                t->source.path_relative_to = PATH_RELATIVE_TO_ROOT;
        if (t->target.path_relative_to < 0)
                t->target.path_relative_to = PATH_RELATIVE_TO_ROOT;
        if (t->source.manifest_format < 0)
                t->source.manifest_format = MANIFEST_FORMAT_SHA256SUMS;

        _cleanup_free_ char *o = path_join(origin, t->id);
        if (!o)
                return log_oom();

        return transfer_finalize(t, o, /* line= */ 0, known_features);
}

int transfer_resolve_paths(Transfer *t) {
        int r;

        /* If Path=auto is used in [Source] or [Target] sections, let's automatically detect the path of the
         * block device to use. Moreover, if this path points to a directory but we need a block device,
         * automatically determine the backing block device, so that users can reference block devices by
         * mount point. */

        assert(t);

        r = resource_resolve_path(&t->source, t->context);
        if (r < 0)
                return r;

        r = resource_resolve_path(&t->target, t->context);
        if (r < 0)
                return r;

        return 0;
}

static void transfer_remove_temporary(Transfer *t) {
        _cleanup_closedir_ DIR *d = NULL;
        int r;

        assert(t);

        if (t->remove_temporary == 0)
                return;

        if (!IN_SET(t->target.type, RESOURCE_REGULAR_FILE, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME))
                return;

        /* Removes all incomplete files/dirs from previous runs in the target directory. Clean both the
         * current partial sysupdate prefix and the legacy '.#' prefix. */

        _cleanup_close_ int fd = resource_open_directory(&t->target);
        if (fd == -ENOENT)
                return;
        if (fd < 0)
                return (void) log_debug_errno(fd, "Failed to open target directory '%s', ignoring: %m", t->target.path);

        d = take_fdopendir(&fd);
        if (!d)
                return (void) log_debug_errno(errno, "Failed to enumerate target directory '%s', ignoring: %m", t->target.path);

        for (;;) {
                struct dirent *de;

                errno = 0;
                de = readdir_no_dot(d);
                if (!de) {
                        if (errno != 0)
                                log_debug_errno(errno, "Failed to read target directory '%s', ignoring: %m", t->target.path);
                        break;
                }

                if (!STARTSWITH_SET(de->d_name, ".#", ".sysupdate.partial."))
                        continue;

                r = rm_rf_child(dirfd(d), de->d_name, REMOVE_PHYSICAL|REMOVE_SUBVOLUME|REMOVE_CHMOD);
                if (r == -ENOENT)
                        continue;
                if (r < 0) {
                        log_warning_errno(r, "Failed to remove temporary resource instance '%s/%s', ignoring: %m", t->target.path, de->d_name);
                        continue;
                }

                log_debug("Removed temporary resource instance '%s/%s'.", t->target.path, de->d_name);
        }
}

static int transfer_instance_vacuum(
                Transfer *t,
                Instance *instance) {
        int r;

        assert(t);
        assert(instance);

        switch (t->target.type) {

        case RESOURCE_REGULAR_FILE:
        case RESOURCE_DIRECTORY:
        case RESOURCE_SUBVOLUME: {
                _cleanup_free_ char *name = NULL;
                _cleanup_close_ int pfd = resource_open_parent(&t->target, instance->path, /* mkdir_parents= */ false, &name);
                if (pfd == -ENOENT)
                        break;
                if (pfd < 0)
                        return log_error_errno(pfd, "Failed to open parent of '%s': %m", instance->path);

                r = rm_rf_child(pfd, name, REMOVE_PHYSICAL|REMOVE_SUBVOLUME|REMOVE_CHMOD);
                if (r < 0 && r != -ENOENT)
                        return log_error_errno(r, "Failed to make room, deleting '%s' failed: %m", instance->path);

                r = resource_rmdir_parents(&t->target, instance->path);
                if (r < 0)
                        log_debug_errno(r, "Failed to remove empty parent directories of '%s', ignoring: %m", instance->path);
                break;
        }

        case RESOURCE_PARTITION: {
                PartitionInfo pinfo = instance->partition_info;
                PartitionChange change = PARTITION_LABEL;

                /* label "_empty" means "no contents" for our purposes */
                pinfo.label = (char*) "_empty";

                /* If the partition had a derived partial/pending type UUID, restore the original
                 * partition type so that the slot is properly recognized as empty in subsequent
                 * scans. */
                if ((instance->is_partial || instance->is_pending) && t->target.partition_type_set) {
                        pinfo.type = t->target.partition_type.uuid;
                        change |= PARTITION_TYPE;
                }

                log_debug("Resetting partition '%s' to empty.", pinfo.device);
                r = patch_partition(&t->target, &pinfo, change);
                if (r < 0)
                        return r;

                t->target.n_empty++;
                break;
        }

        default:
                assert_not_reached();
        }

        return 0;
}

int transfer_vacuum(
                Transfer *t,
                uint64_t space,
                const char *extra_protected_version) {

        uint64_t instances_max, limit;
        int r, count = 0;

        assert(t);

        transfer_remove_temporary(t);

        /* First, remove any partial or pending instances (unless protected) */
        for (size_t i = 0; i < t->target.n_instances;) {
                Instance *instance = t->target.instances[i];

                assert(instance);

                if (!instance->is_pending && !instance->is_partial) {
                        i++;
                        continue;
                }

                /* If this is pending and listed among the protected versions, then let's not remove it.
                 * In future, we will also want to keep partial protected versions, but that’s only useful
                 * once we support resuming downloads. */
                if (instance->is_pending &&
                    (component_version_is_protected(t->context, instance->metadata.version) ||
                     streq_ptr(extra_protected_version, instance->metadata.version))) {
                        log_debug("Version '%s' is pending but protected, not removing.", instance->metadata.version);
                        i++;
                        continue;
                }

                assert(instance->resource);

                log_info("%s Removing old %s '%s' (%s).",
                         glyph(GLYPH_RECYCLING),
                         instance->is_partial ? "partial" : "pending",
                         instance->path,
                         resource_type_to_string(instance->resource->type));

                r = transfer_instance_vacuum(t, instance);
                if (r < 0)
                        return r;

                instance_free(instance);
                memmove(t->target.instances + i, t->target.instances + i + 1, (t->target.n_instances - i - 1) * sizeof(Instance*));
                t->target.n_instances--;

                count++;
        }

        /* Second, calculate how many instances to keep, based on the instance limit — but keep at least one */

        instances_max = t->context->instances_max != UINT64_MAX ? t->context->instances_max : t->instances_max;
        assert(instances_max >= 1);
        if (instances_max == UINT64_MAX) /* Keep infinite instances? */
                limit = UINT64_MAX;
        else if (space == UINT64_MAX) /* forcibly delete all instances? */
                limit = 0;
        else if (space > instances_max)
                return log_error_errno(SYNTHETIC_ERRNO(ENOSPC),
                                       "Asked to delete more instances than total maximum allowed number of instances, refusing.");
        else if (space == instances_max)
                return log_error_errno(SYNTHETIC_ERRNO(ENOSPC),
                                       "Asked to delete all possible instances, can't allow that. One instance must always remain.");
        else
                limit = instances_max - space;

        if (t->target.type == RESOURCE_PARTITION && space != UINT64_MAX) {
                _cleanup_free_ char *patterns = NULL;
                uint64_t rm, remain;

                patterns = strv_join(t->target.patterns, "|");
                if (!patterns)
                        (void) log_oom_debug();

                /* If we are looking at a partition table, we also have to take into account how many
                 * partition slots of the right type are available */

                if (t->target.n_empty + t->target.n_instances < 2)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOSPC),
                                               "Partition table has less than two partition slots of the right type " SD_ID128_UUID_FORMAT_STR " (%s)%s%s%s, refusing.",
                                               SD_ID128_FORMAT_VAL(t->target.partition_type.uuid),
                                               gpt_partition_type_uuid_to_string(t->target.partition_type.uuid),
                                               !isempty(patterns) ? " and matching the expected pattern '" : "",
                                               strempty(patterns),
                                               !isempty(patterns) ? "'" : "");
                if (space > t->target.n_empty + t->target.n_instances)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOSPC),
                                               "Partition table does not have enough partition slots of right type " SD_ID128_UUID_FORMAT_STR " (%s)%s%s%s for operation.",
                                               SD_ID128_FORMAT_VAL(t->target.partition_type.uuid),
                                               gpt_partition_type_uuid_to_string(t->target.partition_type.uuid),
                                               !isempty(patterns) ? " and matching the expected pattern '" : "",
                                               strempty(patterns),
                                               !isempty(patterns) ? "'" : "");
                if (space == t->target.n_empty + t->target.n_instances)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOSPC),
                                               "Asked to empty all partition table slots of the right type " SD_ID128_UUID_FORMAT_STR " (%s), can't allow that. One instance must always remain.",
                                               SD_ID128_FORMAT_VAL(t->target.partition_type.uuid),
                                               gpt_partition_type_uuid_to_string(t->target.partition_type.uuid));

                rm = LESS_BY(space, t->target.n_empty);
                remain = LESS_BY(t->target.n_instances, rm);
                limit = MIN(limit, remain);
        }

        while (t->target.n_instances > limit) {
                Instance *oldest;
                size_t p = t->target.n_instances - 1;

                for (;;) {
                        oldest = t->target.instances[p];
                        assert(oldest);

                        /* If this is listed among the protected versions, then let's not remove it */
                        if (!component_version_is_protected(t->context, oldest->metadata.version) &&
                            !streq_ptr(extra_protected_version, oldest->metadata.version))
                                break;

                        log_debug("Version '%s' is protected, not removing.", oldest->metadata.version);
                        if (p == 0) {
                                oldest = NULL;
                                break;
                        }

                        p--;
                }

                if (!oldest) /* Nothing more to remove */
                        break;

                assert(oldest->resource);

                log_info("%s Removing %s '%s' (%s).",
                         glyph(GLYPH_RECYCLING),
                         space == UINT64_MAX ? "disabled" : "old",
                         oldest->path,
                         resource_type_to_string(oldest->resource->type));

                r = transfer_instance_vacuum(t, oldest);
                if (r < 0)
                        return r;

                instance_free(oldest);
                memmove(t->target.instances + p, t->target.instances + p + 1, (t->target.n_instances - p - 1) * sizeof(Instance*));
                t->target.n_instances--;

                count++;
        }

        /* Note that the manifest is not updated here, but by the caller, which decides how to deal with
         * failures to do so */
        return count;
}

static void compile_pattern_fields(
                const Transfer *t,
                const Instance *i,
                InstanceMetadata *ret) {

        assert(t);
        assert(i);
        assert(ret);

        *ret = (InstanceMetadata) {
                .version = i->metadata.version,

                /* We generally prefer explicitly configured values for the transfer over those automatically
                 * derived from the source instance. Also, if the source is a tar archive, then let's not
                 * patch mtime/mode and use the one embedded in the tar file */
                .partition_uuid = t->partition_uuid_set ? t->partition_uuid : i->metadata.partition_uuid,
                .partition_uuid_set = t->partition_uuid_set || i->metadata.partition_uuid_set,
                .partition_flags = t->partition_flags_set ? t->partition_flags : i->metadata.partition_flags,
                .partition_flags_set = t->partition_flags_set || i->metadata.partition_flags_set,
                .mtime_nsec = RESOURCE_IS_TAR(i->resource->type) ? NSEC_INFINITY : i->metadata.mtime_nsec,
                .mode = t->mode != MODE_INVALID ? t->mode : (RESOURCE_IS_TAR(i->resource->type) ? MODE_INVALID : i->metadata.mode),
                .size = i->metadata.size,
                .tries_done = t->tries_done != UINT64_MAX ? t->tries_done :
                              i->metadata.tries_done != UINT64_MAX ? i->metadata.tries_done : 0,
                .tries_left = t->tries_left != UINT64_MAX ? t->tries_left :
                              i->metadata.tries_left != UINT64_MAX ? i->metadata.tries_left : 3,
                .no_auto = t->no_auto >= 0 ? t->no_auto : i->metadata.no_auto,
                .read_only = t->read_only >= 0 ? t->read_only : i->metadata.read_only,
                .growfs = t->growfs >= 0 ? t->growfs : i->metadata.growfs,
                .sha256sum_set = i->metadata.sha256sum_set,
        };

        memcpy(ret->sha256sum, i->metadata.sha256sum, sizeof(ret->sha256sum));
}

typedef struct CalloutContext {
        const Transfer *transfer;
        const Instance *instance;
        TransferProgress callback;
        PidRef pid;
        const char *name;
        int helper_errno;
        void* userdata;
} CalloutContext;

static CalloutContext *callout_context_free(CalloutContext *ctx) {
        if (!ctx)
                return NULL;

        /* We don't own any data but need to clean up the job pid */
        pidref_done(&ctx->pid);

        return mfree(ctx);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(CalloutContext*, callout_context_free);

static int callout_context_new(const Transfer *t, const Instance *i, TransferProgress cb,
                               const char *name, void* userdata, CalloutContext **ret) {
        _cleanup_(callout_context_freep) CalloutContext *ctx = NULL;

        assert(t);
        assert(i);
        assert(cb);
        assert(ret);

        ctx = new(CalloutContext, 1);
        if (!ctx)
                return -ENOMEM;

        *ctx = (CalloutContext) {
                .transfer = t,
                .instance = i,
                .callback = cb,
                .pid = PIDREF_NULL,
                .name = name,
                .userdata = userdata,
        };

        *ret = TAKE_PTR(ctx);
        return 0;
}

static int helper_on_exit(sd_event_source *s, const siginfo_t *si, void *userdata) {
        CalloutContext *ctx = ASSERT_PTR(userdata);
        int r;

        assert(s);
        assert(si);
        assert(ctx);

        if (si->si_code == CLD_EXITED) {
                if (si->si_status == EXIT_SUCCESS) {
                        r = 0;
                        log_debug("%s succeeded.", ctx->name);
                } else if (ctx->helper_errno != 0) {
                        r = -ctx->helper_errno;
                        log_error_errno(r, "%s failed with exit status %i: %m", ctx->name, si->si_status);
                } else {
                        r = -EPROTO;
                        log_error("%s failed with exit status %i.", ctx->name, si->si_status);
                }
        } else {
                r = -EPROTO;
                if (IN_SET(si->si_code, CLD_KILLED, CLD_DUMPED))
                        log_error("%s terminated by signal %s.", ctx->name, signal_to_string(si->si_status));
                else
                        log_error("%s failed due to unknown reason.", ctx->name);
        }

        return sd_event_exit(sd_event_source_get_event(s), r);
}

static uint64_t parse_uint64_field(char *s, const char *what) {
        uint64_t u;
        int r;

        assert(what);

        if (!s)
                return UINT64_MAX;

        truncate_nl(s);

        r = safe_atou64(s, &u);
        if (r < 0) {
                log_warning_errno(r, "Got invalid %s value '%s', ignoring: %m", what, s);
                return UINT64_MAX;
        }

        return u;
}

static int helper_on_notify(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        CalloutContext *ctx = ASSERT_PTR(userdata);
        int r;

        assert(fd >= 0);

        _cleanup_free_ char *buf = NULL;
        _cleanup_(pidref_done) PidRef sender_pid = PIDREF_NULL;
        r = notify_recv(fd, &buf, /* ret_ucred= */ NULL, &sender_pid);
        if (r == -EAGAIN)
                return 0;
        if (r < 0)
                return r;

        if (!pidref_equal(&ctx->pid, &sender_pid)) {
                log_warning("Got notification datagram from unexpected peer, ignoring.");
                return 0;
        }

        /* Look for all fields before truncating any of them, since truncate_nl() cuts off the buffer */
        char *errno_str = find_line_startswith(buf, "ERRNO="),
                *progress_str = find_line_startswith(buf, "X_IMPORT_PROGRESS="),
                *time_elapsed_str = find_line_startswith(buf, "X_IMPORT_TIME_ELAPSED_USEC="),
                *time_total_str = find_line_startswith(buf, "X_IMPORT_TIME_TOTAL_USEC="),
                *done_bytes_str = find_line_startswith(buf, "X_IMPORT_DONE_BYTES="),
                *total_bytes_str = find_line_startswith(buf, "X_IMPORT_TOTAL_BYTES="),
                *bytes_per_sec_str = find_line_startswith(buf, "X_IMPORT_BYTES_PER_SEC=");

        if (errno_str) {
                truncate_nl(errno_str);
                r = parse_errno(errno_str);
                if (r < 0)
                        log_warning_errno(r, "Got invalid errno value '%s', ignoring: %m", errno_str);
                else {
                        ctx->helper_errno = r;
                        log_debug_errno(r, "Got errno from callout: %i (%m)", r);
                }
        }

        if (progress_str) {
                truncate_nl(progress_str);

                int progress = parse_percent(progress_str);
                if (progress < 0)
                        log_warning("Got invalid percent value '%s', ignoring.", progress_str);
                else {
                        /* The helper sends the time elapsed along with the progress, the bytes
                         * transferred if it knows them, and estimates of the total time and the transfer
                         * rate, once it has them. (USEC_INFINITY is UINT64_MAX, hence the time fields
                         * can be parsed the same way.) */
                        assert_cc(USEC_INFINITY == UINT64_MAX);
                        TransferProgressInfo info = {
                                .percent = progress,
                                .time_elapsed = parse_uint64_field(time_elapsed_str, "time elapsed"),
                                .time_total = parse_uint64_field(time_total_str, "total time"),
                                .done_bytes = parse_uint64_field(done_bytes_str, "bytes done"),
                                .total_bytes = parse_uint64_field(total_bytes_str, "total bytes"),
                                .bytes_per_sec = parse_uint64_field(bytes_per_sec_str, "transfer rate"),
                        };

                        r = ctx->callback(ctx->transfer, ctx->instance, &info);
                        if (r < 0)
                                return r;
                }
        }

        return 0;
}

static int transfer_open_install_parent(Transfer *t, bool make) {
        if (t->install_parent_fd >= 0)
                return 0;

        t->install_parent_fd = resource_open_parent(&t->target, t->final_path, make, /* ret_name= */ NULL);
        if (t->install_parent_fd < 0)
                return log_error_errno(t->install_parent_fd, "Failed to open install directory for '%s': %m", t->final_path);
        return 0;
}

static const char* transfer_sync_argument(const Transfer *t) {
        /* For rooted transfers the helper only knows a procfd. Sync the real inode and directory ourselves. */
        return t->context->sync && !t->context->root ? "--sync=yes" : "--sync=no";
}

static int transfer_prepare_destination(Transfer *t, int child_fd, char **ret_path) {
        assert(t);
        assert(t->staging_fd < 0);
        assert(child_fd >= 0);
        assert(ret_path);

        if (!t->context->root) {
                if (strdup_to(ret_path, t->target.type == RESOURCE_PARTITION ? t->target.path : t->temporary_partial_path) < 0)
                        return log_oom();
                return 0;
        }

        /* Append "/." for directories so helpers can open them without following a symlink at the final component. */
        bool directory = IN_SET(t->target.type, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME);
        _cleanup_free_ char *path = strjoin(FORMAT_PROC_FD_PATH(child_fd), directory ? "/." : "");
        if (!path)
                return log_oom();

        if (t->target.type == RESOURCE_PARTITION)
                t->staging_fd = fd_reopen(ASSERT_FD(t->target.pin_fd), O_RDWR);
        else
                t->staging_fd = xopenat_full(
                                ASSERT_FD(t->install_parent_fd), last_path_component(t->temporary_partial_path),
                                O_CREAT|O_EXCL|O_NOFOLLOW|(directory ? O_DIRECTORY : O_RDWR),
                                t->target.type == RESOURCE_SUBVOLUME ? XO_SUBVOLUME : 0,
                                directory ? 0755 : 0664);
        if (t->staging_fd < 0)
                return log_error_errno(t->staging_fd, "Failed to open update destination for '%s': %m", t->target.path);

        *ret_path = TAKE_PTR(path);
        return 0;
}

static int run_callout(
                const char *name,
                char *cmdline[],
                int stdin_fd,
                int http_headers_fd,
                int destination_fd,
                const Transfer *transfer,
                const Instance *instance,
                TransferProgress callback,
                void *userdata) {

        int r;

        assert(name);
        assert(cmdline);
        assert(cmdline[0]);

        int fds[2];
        size_t n_fds = 0;
        if (http_headers_fd >= 0)
                fds[n_fds++] = http_headers_fd;
        if (destination_fd >= 0)
                fds[n_fds++] = destination_fd;

        _cleanup_(callout_context_freep) CalloutContext *ctx = NULL;
        r = callout_context_new(transfer, instance, callback, name, userdata, &ctx);
        if (r < 0)
                return log_oom();

        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        r = sd_event_new(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to create event: %m");

        /* Kill the helper & return an error if we get interrupted by a signal */
        r = sd_event_add_signal(event, /* ret= */ NULL, SIGINT | SD_EVENT_SIGNAL_PROCMASK, /* callback= */ NULL, INT_TO_PTR(-ECANCELED));
        if (r < 0)
                return log_error_errno(r, "Failed to register signal to event: %m");
        r = sd_event_add_signal(event, /* ret= */ NULL, SIGTERM | SD_EVENT_SIGNAL_PROCMASK, /* callback= */ NULL, INT_TO_PTR(-ECANCELED));
        if (r < 0)
                return log_error_errno(r, "Failed to register signal to event: %m");

        _cleanup_free_ char *bind_name = NULL;
        r = notify_socket_prepare(
                        event,
                        SD_EVENT_PRIORITY_NORMAL - 5,
                        helper_on_notify,
                        ctx,
                        &bind_name);
        if (r < 0)
                return log_error_errno(r, "Failed to prepare notify socket: %m");

        /* Pass HTTP headers first (via the socket activation protocol), then the pinned output if any. */
        r = pidref_safe_fork_full(
                        ctx->name,
                        stdin_fd >= 0 ? (int[]) { stdin_fd, STDOUT_FILENO, STDERR_FILENO } : NULL,
                        fds, n_fds,
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_LOG|
                        (stdin_fd >= 0 ? FORK_REARRANGE_STDIO : 0)|
                        (n_fds > 0 ? FORK_CLOSE_ALL_FDS|FORK_PACK_FDS|FORK_CLOEXEC_OFF|FORK_REOPEN_LOG : 0),
                        &ctx->pid);
        if (r < 0)
                return log_error_errno(r, "Failed to fork process %s: %m", ctx->name);
        if (r == 0) {
                /* Child */
                if (setenv("NOTIFY_SOCKET", bind_name, 1) < 0) {
                        log_error_errno(errno, "setenv() failed: %m");
                        _exit(EXIT_FAILURE);
                }

                /* The helper reports progress via X_IMPORT_PROGRESS=, and we draw the progress bar
                 * ourselves, hence tell it not to draw its own. */
                if (setenv("SYSTEMD_PROGRESS_BAR", "0", /* overwrite= */ true) < 0) {
                        log_error_errno(errno, "setenv() failed: %m");
                        _exit(EXIT_FAILURE);
                }

                if (http_headers_fd >= 0) {
                        /* FORK_PACK_FDS moved the fd to fd 3 */
                        assert(fds[0] == SD_LISTEN_FDS_START);

                        r = setenvf("LISTEN_PID", /* overwrite= */ true, PID_FMT, getpid_cached());
                        if (r >= 0)
                                r = RET_NERRNO(setenv("LISTEN_FDS", "1", /* overwrite= */ true));
                        if (r >= 0)
                                r = RET_NERRNO(setenv("LISTEN_FDNAMES", "http-headers", /* overwrite= */ true));
                        if (r >= 0) {
                                /* Don't leave an inherited $LISTEN_PIDFDID around, it would make the
                                 * helper ignore the fd */
                                uint64_t pidfdid;
                                if (pidfd_get_inode_id_self_cached(&pidfdid) >= 0)
                                        r = setenvf("LISTEN_PIDFDID", /* overwrite= */ true, "%" PRIu64, pidfdid);
                                else
                                        r = RET_NERRNO(unsetenv("LISTEN_PIDFDID"));
                        }
                        if (r < 0) {
                                log_error_errno(r, "Failed to set socket activation environment variables: %m");
                                _exit(EXIT_FAILURE);
                        }
                }
                r = invoke_callout_binary(cmdline[0], (char *const*) cmdline);
                log_error_errno(r, "Failed to execute %s tool: %m", cmdline[0]);
                _exit(EXIT_FAILURE);
        }

        /* Quit the loop w/ when child process exits */
        _cleanup_(sd_event_source_unrefp) sd_event_source *exit_source = NULL;
        r = event_add_child_pidref(event, &exit_source, &ctx->pid, WEXITED, helper_on_exit, ctx);
        if (r < 0)
                return log_error_errno(r, "Failed to add child process to event loop: %m");

        r = sd_event_source_set_child_process_own(exit_source, /* own= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to take ownership of child process: %m");

        /* Process events until the helper quits */
        return sd_event_loop(event);
}

/* Build the filenames and paths which is normally done by transfer_acquire_instance(), but for partial
 * and pending instances which are about to be installed (in which case, transfer_acquire_instance() is
 * skipped). */
int transfer_compute_temporary_paths(Transfer *t, Instance *i, InstanceMetadata *f) {
        _cleanup_free_ char *formatted_pattern = NULL;
        int r;

        assert(t);
        assert(i);

        assert(!t->final_path);
        assert(!t->temporary_partial_path);
        assert(!t->temporary_pending_path);
        assert(!t->final_partition_label);
        assert(!strv_isempty(t->target.patterns));

        /* Format the target name using the first pattern specified */
        compile_pattern_fields(t, i, f);
        r = pattern_format(t->target.patterns[0], f, &formatted_pattern);
        if (r < 0)
                return log_error_errno(r, "Failed to format target pattern: %m");

        if (RESOURCE_IS_FILESYSTEM(t->target.type)) {
                _cleanup_free_ char *final_dir = NULL, *final_filename = NULL, *partial_filename = NULL, *pending_filename = NULL;

                if (!path_is_safe(formatted_pattern))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Formatted pattern is not suitable as file name, refusing: %s", formatted_pattern);

                t->final_path = path_join(t->target.path, formatted_pattern);
                if (!t->final_path)
                        return log_oom();

                /* Build the paths for the partial and pending files, which hold the resource while it’s
                 * being acquired and after it’s been acquired (but before it’s moved to the final_path
                 * when it’s installed).
                 *
                 * Split the filename off the `final_path`, then add a prefix to it for each of partial and
                 * pending, then join them back on to the same directory. */
                r = path_split_prefix_filename(t->final_path, &final_dir, &final_filename);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse path: %m");

                if (!strprepend(&partial_filename, ".sysupdate.partial.", final_filename))
                        return log_oom();

                if (!strprepend(&pending_filename, ".sysupdate.pending.", final_filename))
                        return log_oom();

                t->temporary_partial_path = path_join(final_dir, partial_filename);
                if (!t->temporary_partial_path)
                        return log_oom();

                t->temporary_pending_path = path_join(final_dir, pending_filename);
                if (!t->temporary_pending_path)
                        return log_oom();
        }

        if (t->target.type == RESOURCE_PARTITION) {
                if (!gpt_label_is_valid(formatted_pattern))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Formatted pattern is not suitable as GPT partition label, refusing: %s", formatted_pattern);

                assert(t->target.partition_type_set);

                /* Derive temporary partition type UUIDs for partial/pending states from the configured
                 * partition type. This avoids the need for label prefixes. */
                r = gpt_partition_type_uuid_for_sysupdate_partial(t->target.partition_type.uuid, &t->partition_type_partial);
                if (r < 0)
                        return log_error_errno(r, "Failed to derive partial partition type UUID: %m");

                r = gpt_partition_type_uuid_for_sysupdate_pending(t->target.partition_type.uuid, &t->partition_type_pending);
                if (r < 0)
                        return log_error_errno(r, "Failed to derive pending partition type UUID: %m");

                t->final_partition_label = TAKE_PTR(formatted_pattern);
        }

        return 0;
}

static bool transfer_zero_fill(const Transfer *t) {
        assert(t);
        assert(t->target.type == RESOURCE_PARTITION);
        assert(t->target.partition_type_set);

        /* Returns whether to fill up the rest of the partition with zeroes after writing the payload. If
         * configured explicitly, use that. Otherwise, do so for verity signature partitions only: they carry
         * a JSON object that must be followed by NUL bytes only, up to the end of the partition. The
         * artifacts we install there generally come without that padding though (repart's --split= mode
         * trims it, so that the file is a plain JSON text file), hence without zero filling the tail of a
         * previous, longer signature would survive right after the new one. These partitions are tiny, hence
         * this is cheap. */

        if (t->zero_fill >= 0)
                return t->zero_fill;

        return partition_designator_is_verity_sig(t->target.partition_type.designator);
}

static int transfer_acquire_source(
                Transfer *t,
                Instance *i,
                const Uapi16Contents *s,
                const char *compression,
                TransferProgress cb,
                void *userdata) {

        _cleanup_strv_free_ char **cmdline = NULL;
        _cleanup_free_ char *digest = NULL, *to = NULL;
        _cleanup_close_ int literal_fd = -EBADF, http_headers_fd = -EBADF;
        const char *from;
        int r;

        assert(t);
        assert(i);
        assert(s);
        assert(compression);
        assert(RESOURCE_IS_URL(i->resource->type));

        /* Acquires a URL backed resource instance from one of its sources: either downloads it from the URL,
         * or takes the literal data the manifest carries. We run everything through systemd-pull or
         * systemd-import, so that decompression, sparse file handling and sandboxing are the same regardless
         * of where the data comes from. The compression algorithm is passed down explicitly, so that the
         * tools strictly decode with what the manifest declares, instead of guessing from the data. */

        bool tar = i->resource->type == RESOURCE_URL_TAR;

        /* The file may be only a part of the decoded source, i.e. the range [offset, offset+size) of it. If
         * the size of the source is not known it is assumed to consist of the file only. */
        bool range = s->offset != 0 ||
                (s->original_size != UINT64_MAX && i->metadata.size != UINT64_MAX && s->original_size != i->metadata.size);

        if (s->url) {
                if (!resource_url_is_allowed(i->resource, s->url))
                        return log_error_errno(SYNTHETIC_ERRNO(EPERM),
                                               "Only HTTP(S) transfer URLs are allowed with --root= or --image=, refusing payload '%s'.", s->url);

                from = s->url;
                r = strv_extend_many(
                                &cmdline,
                                SYSTEMD_PULL_PATH,
                                tar ? "tar" : "raw",
                                "--direct");         /* just download the specified URL, don't download anything else */
                if (r < 0)
                        return log_oom();

                /* If the file is cut out of a source that is not encoded, verifying the file's own digest
                 * (see below) is sufficient, and allows systemd-pull to acquire only the range of the source
                 * that makes up the file, via an HTTP range request, instead of the whole source. */
                if (iovec_is_set(&s->encoded_sha256) && !(range && !s->encoding && i->metadata.sha256sum_set)) {
                        digest = hexmem(s->encoded_sha256.iov_base, s->encoded_sha256.iov_len);
                        if (!digest)
                                return log_oom();

                        r = strv_extend_many(&cmdline, "--verify", digest); /* validate by explicit SHA256 sum */
                } else {
                        /* Without the digest of the download as a whole, we require the file's digest to be
                         * known, so that we can validate the decoded file instead, see below. */
                        if (!i->metadata.sha256sum_set)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "SHA256 checksum not known for download '%s', refusing.", s->url);

                        r = strv_extend_many(&cmdline, "--verify", "no");
                }
                if (r < 0)
                        return log_oom();

                /* systemd-pull supports ranges for raw images only. Other sources have been dropped when
                 * the manifest was processed already. */
                assert(!range || !tar);

                if (s->offset != 0) {
                        r = strv_extendf(&cmdline, "--source-offset=%" PRIu64, s->offset);
                        if (r < 0)
                                return log_oom();
                }

                if (range && i->metadata.size != UINT64_MAX) {
                        r = strv_extendf(&cmdline, "--source-size=%" PRIu64, i->metadata.size);
                        if (r < 0)
                                return log_oom();
                }

                if (!strv_isempty(s->http_headers)) {
                        /* The additional HTTP header fields might carry credentials, hence don't pass them
                         * on the command line (where everyone could see them), but via a sealed memory file,
                         * which we hand over via the socket activation protocol. We use the format HTTP
                         * itself uses for header fields, i.e. one "Name: value" line per field. */
                        _cleanup_(erase_and_freep) char *text = NULL;
                        r = http_headers_format(s->http_headers, &text);
                        if (r < 0)
                                return log_error_errno(r, "Failed to format HTTP header fields: %m");

                        http_headers_fd = data_fd_from_iovec("sysupdate-http-headers", &IOVEC_MAKE_STRING(text));
                        if (http_headers_fd < 0)
                                return log_error_errno(http_headers_fd, "Failed to allocate memory file for HTTP header fields: %m");
                }
        } else {
                struct iovec data = s->literal;

                /* All other sources have been turned into URLs when the manifest was processed. Note that
                 * the inline data may be empty, for empty files. */
                assert(uapi16_contents_has_literal(s));

                /* Literal data: check it against its digest right here, cut out the part that makes up the
                 * file, and pass it to systemd-import via a memory file descriptor as standard input. */

                if (iovec_is_set(&s->encoded_sha256) &&
                    memcmp_nn(SHA256_DIRECT(data.iov_base, data.iov_len), SHA256_DIGEST_SIZE,
                              s->encoded_sha256.iov_base, s->encoded_sha256.iov_len) != 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Inline data of '%s' does not match its SHA256 digest, refusing.", i->path);

                /* Encoded data we cannot cut into, and leave decoding to the importer. Encoded sources that
                 * carry more than the file have been dropped when the manifest was processed already. */
                assert(!range || !s->encoding);

                if (!s->encoding) {
                        if (s->offset > data.iov_len)
                                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Inline data of '%s' is shorter than the offset of the file in it, refusing.", i->path);

                        iovec_inc(&data, s->offset);

                        if (i->metadata.size != UINT64_MAX) {
                                if (data.iov_len < i->metadata.size)
                                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Inline data of '%s' is shorter than the file, refusing.", i->path);

                                data.iov_len = i->metadata.size;
                        }

                        if (i->metadata.sha256sum_set &&
                            memcmp_nn(SHA256_DIRECT(data.iov_base, data.iov_len), SHA256_DIGEST_SIZE,
                                      i->metadata.sha256sum, sizeof(i->metadata.sha256sum)) != 0)
                                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Inline data of '%s' does not match the file's SHA256 digest, refusing.", i->path);
                }

                /* Place the inline data in a sealed memory file, which we hand to systemd-import as stdin */
                literal_fd = data_fd_from_iovec("sysupdate-literal", &data);
                if (literal_fd < 0)
                        return log_error_errno(literal_fd, "Failed to allocate memory file for inline data: %m");

                from = "-"; /* i.e. read from stdin */
                r = strv_extend_many(
                                &cmdline,
                                SYSTEMD_IMPORT_PATH,
                                tar ? "tar" : "raw",
                                "--direct");         /* just copy/unpack the specified file, don't do anything else */
        }
        if (r < 0)
                return log_oom();

        r = strv_extendf(&cmdline, "--compression=%s", compression);
        if (r < 0)
                return log_oom();

        if (i->metadata.sha256sum_set && (s->encoding || (s->url && (range || !iovec_is_set(&s->encoded_sha256))))) {
                /* The digests checked so far cover the encoded data or the whole source only (if any), hence
                 * let the tool also check the decoded data cut down to the file against the file's digest */
                _cleanup_free_ char *decoded_digest = hexmem(i->metadata.sha256sum, sizeof(i->metadata.sha256sum));
                if (!decoded_digest)
                        return log_oom();

                r = strv_extendf(&cmdline, "--verify-decoded=%s", decoded_digest);
                if (r < 0)
                        return log_oom();
        }

        r = strv_extend(&cmdline, transfer_sync_argument(t));
        if (r < 0)
                return log_oom();

        if (tar) {
                assert(IN_SET(t->target.type, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME));

                r = strv_extend(&cmdline, !t->context->root && t->target.type == RESOURCE_SUBVOLUME ? "--btrfs-subvol=yes" : "--btrfs-subvol=no");
                if (r < 0)
                        return log_oom();

        } else if (t->target.type == RESOURCE_PARTITION) {
                r = strv_extendf(&cmdline, "--offset=%" PRIu64, t->partition_info.start);
                if (r < 0)
                        return log_oom();

                r = strv_extendf(&cmdline, "--size-max=%" PRIu64, t->partition_info.size);
                if (r < 0)
                        return log_oom();

                r = strv_extend(&cmdline, transfer_zero_fill(t) ? "--zero-fill=yes" : "--zero-fill=no");
                if (r < 0)
                        return log_oom();

        } else
                assert(t->target.type == RESOURCE_REGULAR_FILE);

        /* run_callout() packs the optional HTTP headers fd before the destination. */
        r = transfer_prepare_destination(t, SD_LISTEN_FDS_START + (http_headers_fd >= 0), &to);
        if (r < 0)
                return r;

        r = strv_extend_many(&cmdline, from, to);
        if (r < 0)
                return log_oom();

        return run_callout(
                        s->url ? (tar ? "(sd-pull-tar)" : "(sd-pull-raw)") : (tar ? "(sd-import-tar)" : "(sd-import-raw)"),
                        cmdline,
                        literal_fd, http_headers_fd, t->staging_fd,
                        t, i, cb, userdata);
}

static int instance_apply_user_xattrs(Instance *i, int fd, const char *path) {
        int r;

        assert(i);
        assert(fd >= 0);
        assert(path);

        /* Applies the user extended attributes listed in the manifest to the installed inode, so that they
         * are retained on the target. This in particular matters for the ones MatchXAttr= looks at. Failing
         * to do so is not fatal, the instance is fully usable without them. */

        FOREACH_ARRAY(x, i->user_xattrs, i->n_user_xattrs) {
                _cleanup_free_ char *n = strjoin("user.", x->name);
                if (!n)
                        return log_oom();

                r = xsetxattr_full(
                                fd,
                                /* path= */ NULL,
                                AT_EMPTY_PATH,
                                n,
                                x->value.iov_base,
                                x->value.iov_len,
                                /* xattr_flags= */ 0);
                if (ERRNO_IS_NEG_NOT_SUPPORTED(r)) {
                        log_notice_errno(r, "File system backing '%s' does not support extended attributes, not applying them: %m", path);
                        break;
                }
                if (r < 0)
                        log_warning_errno(r, "Failed to set extended attribute '%s' on '%s', ignoring: %m", n, path);
        }

        return 0;
}

int transfer_acquire_instance(Transfer *t, Instance *i, InstanceMetadata *f, TransferProgress cb, void *userdata) {
        char offset[DECIMAL_STR_MAX(uint64_t)+1], max_size[DECIMAL_STR_MAX(uint64_t)+1];
        const char *where = NULL;
        Instance *existing;
        int r;

        assert(t);
        assert(i);
        assert(f);
        assert(i->resource == &t->source);
        assert(cb);

        /* Does this instance already exist in the target? Then we don't need to acquire anything */
        existing = resource_find_instance(&t->target, i->metadata.version);
        if (existing && (existing->is_partial || existing->is_pending))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to acquire '%s', instance is already partial or pending in the target.", i->path);
        if (existing) {
                log_info("No need to acquire '%s', already installed.", i->path);
                return 0;
        }

        if (RESOURCE_IS_FILESYSTEM(t->target.type)) {
                r = transfer_open_install_parent(t, /* make= */ true);
                if (r < 0)
                        return r;

                where = t->final_path;
        }

        if (t->target.type == RESOURCE_PARTITION) {
                r = find_suitable_partition(
                                &t->target,
                                i->metadata.size,
                                t->target.partition_type_set ? &t->target.partition_type.uuid : NULL,
                                &t->partition_info);
                if (r < 0)
                        return r;

                xsprintf(offset, "%" PRIu64, t->partition_info.start);
                xsprintf(max_size, "%" PRIu64, t->partition_info.size);

                where = t->partition_info.device;

                /* Set the partition label and change the partition type to the derived "partial" type UUID
                 * to indicate that a transfer to it is in progress. */
                r = free_and_strdup_warn(&t->partition_info.label, t->final_partition_label);
                if (r < 0)
                        return r;
                t->partition_info.type = t->partition_type_partial;
                t->partition_change = PARTITION_LABEL | PARTITION_TYPE;

                log_debug("Marking partition '%s' as partial (label='%s', type=%s).",
                          t->partition_info.device,
                          t->partition_info.label,
                          SD_ID128_TO_UUID_STRING(t->partition_info.type));
                r = patch_partition(
                                &t->target,
                                &t->partition_info,
                                t->partition_change);
                if (r < 0)
                        return r;
        }

        assert(where);

        log_info("%s Acquiring %s %s %s...", glyph(GLYPH_DOWNLOAD), i->path, glyph(GLYPH_ARROW_RIGHT), where);

        _cleanup_free_ char *to = NULL;
        _cleanup_close_ int source_fd = -EBADF;
        const char *from = i->path;
        if (RESOURCE_IS_FILESYSTEM(i->resource->type)) {
                if (t->context->root) {
                        source_fd = resource_open_instance(i->resource, i->path);
                        if (source_fd < 0)
                                return log_error_errno(source_fd, "Failed to pin local update source '%s': %m", i->path);
                        from = "-"; /* read the pinned inode from stdin */
                }

                r = transfer_prepare_destination(t, SD_LISTEN_FDS_START, &to);
                if (r < 0)
                        return r;
        }

        switch (i->resource->type) { /* Source */

        case RESOURCE_REGULAR_FILE:

                switch (t->target.type) { /* Target */

                case RESOURCE_REGULAR_FILE:

                        /* regular file → regular file (why fork off systemd-import for such a simple file
                         * copy case? implicit decompression mostly, and thus also sandboxing. Also, the
                         * importer has some tricks up its sleeve, such as sparse file generation, which we
                         * want to take benefit of, too.) */

                        r = run_callout("(sd-import-raw)",
                                        STRV_MAKE(
                                               SYSTEMD_IMPORT_PATH,
                                               "raw",
                                               "--direct",          /* just copy/unpack the specified file, don't do anything else */
                                               transfer_sync_argument(t),
                                               from, to),
                                        source_fd, /* http_headers_fd= */ -EBADF, t->staging_fd, t, i, cb, userdata);
                        break;

                case RESOURCE_PARTITION:

                        /* regular file → partition */

                        r = run_callout("(sd-import-raw)",
                                        STRV_MAKE(
                                               SYSTEMD_IMPORT_PATH,
                                               "raw",
                                               "--direct",          /* just copy/unpack the specified file, don't do anything else */
                                               "--offset", offset,
                                               "--size-max", max_size,
                                               transfer_zero_fill(t) ? "--zero-fill=yes" : "--zero-fill=no",
                                               transfer_sync_argument(t),
                                               from, to),
                                        source_fd, /* http_headers_fd= */ -EBADF, t->staging_fd, t, i, cb, userdata);
                        break;

                default:
                        assert_not_reached();
                }

                break;

        case RESOURCE_DIRECTORY:
        case RESOURCE_SUBVOLUME:
                assert(IN_SET(t->target.type, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME));

                /* directory/subvolume → directory/subvolume */

                r = run_callout("(sd-import-fs)",
                                STRV_MAKE(
                                       SYSTEMD_IMPORT_FS_PATH,
                                       "run",
                                       "--direct",          /* just untar the specified file, don't do anything else */
                                       transfer_sync_argument(t),
                                       !t->context->root && t->target.type == RESOURCE_SUBVOLUME ? "--btrfs-subvol=yes" : "--btrfs-subvol=no",
                                       from, to),
                                source_fd, /* http_headers_fd= */ -EBADF, t->staging_fd, t, i, cb, userdata);
                break;

        case RESOURCE_TAR:
                assert(IN_SET(t->target.type, RESOURCE_DIRECTORY, RESOURCE_SUBVOLUME));

                /* tar → directory/subvolume */

                r = run_callout("(sd-import-tar)",
                                STRV_MAKE(
                                       SYSTEMD_IMPORT_PATH,
                                       "tar",
                                       "--direct",          /* just untar the specified file, don't do anything else */
                                       transfer_sync_argument(t),
                                       !t->context->root && t->target.type == RESOURCE_SUBVOLUME ? "--btrfs-subvol=yes" : "--btrfs-subvol=no",
                                       from, to),
                                source_fd, /* http_headers_fd= */ -EBADF, t->staging_fd, t, i, cb, userdata);
                break;

        case RESOURCE_URL_FILE:
        case RESOURCE_URL_TAR:

                if (i->n_sources == 0) {
                        /* The manifest lists no sources for the file, hence acquire it by its name relative
                         * to the source URL. */
                        Uapi16Contents fallback = UAPI16_CONTENTS_NULL;

                        fallback.url = i->path;
                        fallback.offset = 0;
                        if (i->metadata.sha256sum_set)
                                fallback.encoded_sha256 = IOVEC_MAKE(i->metadata.sha256sum, sizeof(i->metadata.sha256sum));

                        /* For SHA256SUMS manifests we know nothing about the compression, hence let the tool
                         * figure it out, and decompress implicitly. UAPI.16 manifests declare encodings
                         * explicitly, via "contents", hence a file without it is to be taken as is: its
                         * digest is the one of the file as stored. */
                        r = transfer_acquire_source(
                                        t, i, &fallback,
                                        i->resource->manifest_format == MANIFEST_FORMAT_UAPI16 ? "none" : "auto",
                                        cb, userdata);
                } else
                        /* The manifest lists one or more alternative sources for the file, try them in order
                         * until one works out. The manifest declares the encoding of each source, hence
                         * insist on it (or on none) and don't let the tools guess. */
                        FOREACH_ARRAY(s, i->sources, i->n_sources) {
                                r = transfer_acquire_source(t, i, s, s->encoding ?: "none", cb, userdata);
                                if (r >= 0 || r == -ECANCELED)
                                        break;

                                if (s + 1 >= i->sources + i->n_sources)
                                        break;

                                log_warning_errno(r, "Failed to acquire '%s', trying alternative source: %m", i->path);

                                /* In --direct mode the tools leave whatever they wrote in place when they
                                 * fail, hence remove the partial, unverified leftovers before trying the next
                                 * source, so that they are not combined with what that one provides. */
                                if (RESOURCE_IS_FILESYSTEM(t->target.type) && (!t->context->root || t->staging_fd >= 0)) {
                                        int k = rm_rf_child(t->install_parent_fd, last_path_component(t->temporary_partial_path),
                                                            REMOVE_PHYSICAL|REMOVE_SUBVOLUME|REMOVE_CHMOD);
                                        if (k < 0 && k != -ENOENT)
                                                return log_error_errno(k, "Failed to remove partially acquired '%s': %m", t->temporary_partial_path);
                                }
                                t->staging_fd = safe_close(t->staging_fd);
                        }

                break;

        default:
                assert_not_reached();
        }
        if (r < 0)
                return r;

        if (RESOURCE_IS_FILESYSTEM(t->target.type)) {
                assert(t->temporary_partial_path);
                assert(t->temporary_pending_path);

                const char *partial = last_path_component(t->temporary_partial_path);
                if (t->staging_fd < 0) {
                        t->staging_fd = xopenat(t->install_parent_fd, partial, O_NOFOLLOW|O_NONBLOCK|
                                                (t->target.type == RESOURCE_REGULAR_FILE ? O_RDONLY : O_DIRECTORY));
                        if (t->staging_fd < 0)
                                return log_error_errno(t->staging_fd, "Failed to open acquired instance '%s': %m", t->temporary_partial_path);
                }

                /* Apply file attributes if set */
                if (f->mtime_nsec != NSEC_INFINITY) {
                        struct timespec ts;

                        timespec_store_nsec(&ts, f->mtime_nsec);

                        if (futimens(t->staging_fd, (struct timespec[2]) { ts, ts }) < 0)
                                return log_error_errno(errno, "Failed to adjust mtime of '%s': %m", t->temporary_partial_path);
                }

                if (f->mode != MODE_INVALID && fchmod(t->staging_fd, f->mode) < 0)
                        return log_error_errno(errno, "Failed to adjust mode of '%s': %m", t->temporary_partial_path);

                r = instance_apply_user_xattrs(i, t->staging_fd, t->temporary_partial_path);
                if (r < 0)
                        return r;

                t->install_read_only = f->read_only;

                /* Rename the file from `.sysupdate.partial.<VERSION>` to `.sysupdate.pending.<VERSION>` to indicate it’s ready to install. */
                log_debug("Renaming resource instance '%s' to '%s'.", t->temporary_partial_path, t->temporary_pending_path);
                r = install_file_full(t->install_parent_fd, partial, t->staging_fd,
                                      t->install_parent_fd, last_path_component(t->temporary_pending_path),
                                      INSTALL_REPLACE|(t->install_read_only > 0 ? INSTALL_READ_ONLY : 0)|
                                      (t->target.type == RESOURCE_REGULAR_FILE ? INSTALL_FSYNC_FULL : INSTALL_SYNCFS));
                if (r < 0)
                        return log_error_errno(r, "Failed to move '%s' into pending place: %m", t->temporary_pending_path);
        }

        if (t->target.type == RESOURCE_PARTITION) {
                /* The helper uses --sync=no for a pinned destination. Flush the payload before the GPT
                 * update marks the slot ready to install. */
                if (t->staging_fd >= 0 && t->context->sync && fsync(t->staging_fd) < 0)
                        return log_error_errno(errno, "Failed to synchronize partition data: %m");

                /* Now change the partition type to the derived "pending" type UUID to indicate that the
                 * acquire is complete and the partition is ready for install. */
                t->partition_info.type = t->partition_type_pending;
                t->partition_change = PARTITION_TYPE;

                if (f->partition_uuid_set) {
                        t->partition_info.uuid = f->partition_uuid;
                        t->partition_change |= PARTITION_UUID;
                }

                if (f->partition_flags_set) {
                        t->partition_info.flags = f->partition_flags;
                        t->partition_change |= PARTITION_FLAGS;
                }

                if (f->no_auto >= 0) {
                        t->partition_info.no_auto = f->no_auto;
                        t->partition_change |= PARTITION_NO_AUTO;
                }

                if (f->read_only >= 0) {
                        t->partition_info.read_only = f->read_only;
                        t->partition_change |= PARTITION_READ_ONLY;
                }

                if (f->growfs >= 0) {
                        t->partition_info.growfs = f->growfs;
                        t->partition_change |= PARTITION_GROWFS;
                }

                log_debug("Marking partition '%s' as pending (type=%s).",
                          t->partition_info.device,
                          SD_ID128_TO_UUID_STRING(t->partition_info.type));
                r = patch_partition(
                                &t->target,
                                &t->partition_info,
                                t->partition_change);
                if (r < 0)
                        return r;
        }

        /* For regular file cases the only step left is to install the file in place, which install_file()
         * will do via rename(). For partition cases the only step left is to update the partition table,
         * which is done at the same place. */

        log_info("Successfully acquired '%s'.", i->path);
        return 0;
}

int transfer_process_partial_and_pending_instance(Transfer *t, Instance *i) {
        InstanceMetadata f;
        Instance *existing;
        int r;

        assert(t);
        assert(i);

        log_debug("transfer_process_partial_and_pending_instance %s", i->path);

        /* Does this instance already exist in the target but isn’t pending? */
        existing = resource_find_instance(&t->target, i->metadata.version);
        if (existing && !existing->is_pending) {
                log_info("Resource '%s' instance is already in the target but is not pending.", i->path);
                return 0;
        }

        /* All we need to do is compute the temporary paths. We don’t need to do any of the other work in
         * transfer_acquire_instance(). */
        r = transfer_compute_temporary_paths(t, i, &f);
        if (r < 0)
                return r;

        /* This is the analogue of find_suitable_partition(), but since finding the suitable partition has
         * already happened in the acquire phase, the target should already have that information and it
         * should already have been claimed with the pending partition type UUID. */
        if (t->target.type == RESOURCE_PARTITION) {
                assert(i->resource == &t->target);
                assert(i->is_pending);

                r = partition_info_copy(&t->partition_info, &i->partition_info);
                if (r < 0)
                        return r;
        }

        return 0;
}

int transfer_install_instance(Transfer *t, Instance *i) {
        int r;

        assert(t);
        assert(i);
        assert(i->resource);
        assert(i->is_pending || t == container_of(i->resource, Transfer, source));

        log_debug("transfer_install_instance %s %s %s %d", i->path, t->temporary_pending_path, t->final_partition_label, t->partition_change);

        if (t->temporary_pending_path) {
                assert(RESOURCE_IS_FILESYSTEM(t->target.type));
                assert(t->final_path);

                r = transfer_open_install_parent(t, /* make= */ false);
                if (r < 0)
                        return r;

                r = install_file_full(t->install_parent_fd, last_path_component(t->temporary_pending_path), t->staging_fd,
                                      t->install_parent_fd, last_path_component(t->final_path),
                                      INSTALL_REPLACE|(t->install_read_only > 0 ? INSTALL_READ_ONLY : 0)|
                                      (t->target.type == RESOURCE_REGULAR_FILE ? INSTALL_FSYNC_FULL : INSTALL_SYNCFS));
                if (r < 0)
                        return log_error_errno(r, "Failed to move '%s' into place: %m", t->final_path);

                log_info("Successfully installed '%s' (%s) as '%s' (%s).",
                         i->path,
                         resource_type_to_string(i->resource->type),
                         t->final_path,
                         resource_type_to_string(t->target.type));

                t->temporary_pending_path = mfree(t->temporary_pending_path);

                (void) context_installdb_record(t->context, t->target.path, t->target.patterns);
        }

        if (t->final_partition_label) {
                assert(t->target.type == RESOURCE_PARTITION);
                assert(t->target.partition_type_set);

                r = free_and_strdup_warn(&t->partition_info.label, t->final_partition_label);
                if (r < 0)
                        return r;

                /* Restore the original partition type UUID now that the partition is fully installed. */
                t->partition_info.type = t->target.partition_type.uuid;
                t->partition_change = PARTITION_LABEL | PARTITION_TYPE;

                r = patch_partition(
                                &t->target,
                                &t->partition_info,
                                t->partition_change);
                if (r < 0)
                        return r;

                log_info("Successfully installed '%s' (%s) as '%s' (%s).",
                         i->path,
                         resource_type_to_string(i->resource->type),
                         t->partition_info.device,
                         resource_type_to_string(t->target.type));
        }

        if (t->current_symlink) {
                _cleanup_free_ char *link_path = NULL, *final_path = NULL, *parent = NULL, *relative = NULL, *name = NULL;
                const char *link_target;
                if (RESOURCE_IS_FILESYSTEM(t->target.type)) {
                        _cleanup_free_ char *dir = NULL;
                        r = fd_get_path(t->install_parent_fd, &dir);
                        if (r < 0)
                                return log_error_errno(r, "Failed to determine directory of installed instance: %m");

                        final_path = path_join(dir, last_path_component(t->final_path));
                        if (!final_path)
                                return log_oom();
                        link_target = final_path;
                } else if (t->target.type == RESOURCE_PARTITION) {
                        assert(path_is_absolute(t->current_symlink));
                        link_target = t->partition_info.device;
                } else
                        assert_not_reached();

                link_path = path_join(path_is_absolute(t->current_symlink) ? empty_to_root(t->context->root) : t->target.path,
                                      skip_leading_slash(t->current_symlink));
                if (!link_path)
                        return log_oom();

                if (link_target) {
                        _cleanup_close_ int pfd = resource_open_parent(&t->target, link_path, /* mkdir_parents= */ true, &name);
                        if (pfd < 0)
                                return log_error_errno(pfd, "Failed to open parent for current symlink '%s': %m", link_path);

                        r = fd_get_path(pfd, &parent);
                        if (r < 0)
                                return log_error_errno(r, "Failed to determine directory of current symlink '%s': %m", link_path);

                        r = path_make_relative(parent, link_target, &relative);
                        if (r < 0)
                                return log_error_errno(r, "Failed to make symlink path '%s' relative to '%s': %m", link_target, parent);

                        r = symlinkat_atomic_full(relative, pfd, name, /* flags= */ 0);
                        if (r < 0)
                                return log_error_errno(r, "Failed to update current symlink '%s' %s '%s': %m",
                                                       link_path,
                                                       glyph(GLYPH_ARROW_RIGHT),
                                                       relative);

                        log_info("Updated symlink '%s' %s '%s'.",
                                 link_path, glyph(GLYPH_ARROW_RIGHT), relative);
                }
        }

        return 0;
}
