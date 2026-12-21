/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <unistd.h>

#include "alloc-util.h"
#include "chase.h"
#include "conf-files.h"
#include "dropin.h"
#include "escape.h"
#include "fileio.h"
#include "log.h"
#include "path-util.h"
#include "set.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "string-util.h"
#include "strv.h"
#include "unit-def.h"
#include "unit-name.h"

int drop_in_file(
                const char *dir,
                const char *unit,
                unsigned level,
                const char *name,
                char **ret_unit_dir,
                char **ret_path) {

        _cleanup_free_ char *n = NULL, *unit_dir = NULL;

        assert(dir);
        assert(unit);
        assert(name);

        n = xescape(name, "/.");
        if (!n)
                return -ENOMEM;
        if (!filename_is_valid(n))
                return -EINVAL;

        if (ret_unit_dir || ret_path) {
                unit_dir = path_join(dir, strjoina(unit, ".d"));
                if (!unit_dir)
                        return -ENOMEM;
        }

        if (ret_path) {
                char prefix[DECIMAL_STR_MAX(unsigned) + 1] = {};

                if (level != UINT_MAX)
                        xsprintf(prefix, "%u-", level);

                _cleanup_free_ char *path = strjoin(unit_dir, "/", prefix, n, ".conf");
                if (!path)
                        return -ENOMEM;

                *ret_path = TAKE_PTR(path);
        }

        if (ret_unit_dir)
                *ret_unit_dir = TAKE_PTR(unit_dir);

        return 0;
}

int write_drop_in(
                const char *dir,
                const char *unit,
                unsigned level,
                const char *name,
                const char *data) {

        _cleanup_free_ char *p = NULL;
        int r;

        assert(dir);
        assert(unit);
        assert(name);
        assert(data);

        r = drop_in_file(dir, unit, level, name, /* ret_unit_dir= */ NULL, &p);
        if (r < 0)
                return r;

        return write_string_file(p, data, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC|WRITE_STRING_FILE_MKDIR_0755|WRITE_STRING_FILE_LABEL);
}

int write_drop_in_format(
                const char *dir,
                const char *unit,
                unsigned level,
                const char *name,
                const char *format, ...) {

        _cleanup_free_ char *content = NULL;
        va_list ap;
        int r;

        assert(dir);
        assert(unit);
        assert(name);
        assert(format);

        va_start(ap, format);
        r = vasprintf(&content, format, ap);
        va_end(ap);

        if (r < 0)
                return -ENOMEM;

        return write_drop_in(dir, unit, level, name, content);
}

static int unit_file_add_dir(
                const char *original_root,
                const char *path,
                bool resolve,
                char ***dirs) {

        _cleanup_free_ char *chased = NULL;
        int r;

        assert(path);

        /* This adds [original_root]/path to dirs, if it exists. */

        r = chase(path, original_root, /* flags= */ 0, &chased, /* ret_fd= */ NULL);
        if (r == -ENOENT) /* Ignore -ENOENT, after all most units won't have a drop-in dir. */
                return 0;
        if (r == -ENAMETOOLONG) {
                /* Also, ignore -ENAMETOOLONG but log about it. After all, users are not even able to create the
                 * drop-in dir in such case. This mostly happens for device units with an overly long /sys path. */
                log_debug_errno(r, "Path '%s' too long, couldn't canonicalize, ignoring.", path);
                return 0;
        }
        if (r < 0)
                return log_warning_errno(r, "Failed to canonicalize path '%s': %m", path);

        r = resolve ? strv_consume(dirs, TAKE_PTR(chased)) : strv_extend(dirs, path);
        if (r < 0)
                return log_oom();

        return 0;
}

/* Expands a unit name into the ordered list of candidate unit names whose drop-in directories should be
 * considered for it: the name itself, its template (if it's an instance), and its "-" prefix chain (e.g.
 * given "foo-bar-waldo.service" also "foo-bar-.service" and "foo-.service"), each of which may again expand
 * further via the same rules (e.g. a templated prefix).
 *
 * This only depends on the unit name itself, not on any particular lookup directory. Search paths usually
 * contain several directories, and each unit is looked up under several different suffixes (".d", ".wants",
 * ".requires", ".upholds"), so callers are expected to compute this list once per (name, aliases) and reuse
 * it across every directory/suffix combination, rather than re-deriving it (which requires several small
 * allocations and unit-name parsing calls) again for each one. */
static int unit_file_expand_dropin_names(const char *name, char ***names) {
        _cleanup_free_ char *prefix = NULL, *instance = NULL, *built = NULL;
        bool is_instance, chopped;
        const char *dash;
        UnitType type;
        size_t n;
        int r;

        assert(name);
        assert(names);

        r = strv_extend(names, name);
        if (r < 0)
                return log_oom();

        is_instance = unit_name_is_valid(name, UNIT_NAME_INSTANCE);
        if (is_instance) { /* Also try the template dir */
                _cleanup_free_ char *template = NULL;

                r = unit_name_template(name, &template);
                if (r < 0)
                        return log_error_errno(r, "Failed to generate template from unit name: %m");

                r = unit_file_expand_dropin_names(template, names);
                if (r < 0)
                        return r;
        }

        /* Return early for top level drop-ins. */
        if (unit_type_from_string(name) >= 0)
                return 0;

        /* Let's see if there's a "-" prefix for this unit name. If so, let's invoke ourselves for it. This will then
         * recursively do the same for all our prefixes. i.e. this means given "foo-bar-waldo.service" we'll also
         * search "foo-bar-.service" and "foo-.service".
         *
         * Note the order in which we do it: we traverse up adding drop-ins on each step. This means the more specific
         * drop-ins may override the more generic drop-ins, which is the intended behaviour. */

        r = unit_name_to_prefix(name, &prefix);
        if (r < 0)
                return log_error_errno(r, "Failed to derive unit name prefix from unit name: %m");

        chopped = false;
        for (;;) {
                dash = strrchr(prefix, '-');
                if (!dash) /* No dash? if so we are done */
                        return 0;

                n = (size_t) (dash - prefix);
                if (n == 0) /* Leading dash? If so, we are done */
                        return 0;

                if (prefix[n+1] != 0 || chopped) {
                        prefix[n+1] = 0;
                        break;
                }

                /* Trailing dash? If so, chop it off and try again, but not more than once. */
                prefix[n] = 0;
                chopped = true;
        }

        if (!unit_prefix_is_valid(prefix))
                return 0;

        type = unit_name_to_type(name);
        if (type < 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Failed to derive unit type from unit name: %s",
                                       name);

        if (is_instance) {
                r = unit_name_to_instance(name, &instance);
                if (r < 0)
                        return log_error_errno(r, "Failed to derive unit name instance from unit name: %m");
        }

        r = unit_name_build_from_type(prefix, instance, type, &built);
        if (r < 0)
                return log_error_errno(r, "Failed to build prefix unit name: %m");

        return unit_file_expand_dropin_names(built, names);
}

/* Checks whether [original_root]/unit_path/name+suffix exists (consulting unit_path_cache first, if
 * given), and if so adds it to dirs. */
static int unit_file_add_dir_if_exists(
                const char *original_root,
                Set *unit_path_cache,
                const char *unit_path,
                const char *name,
                const char *suffix,
                bool resolve,
                char ***dirs) {

        _cleanup_free_ char *path = NULL;

        assert(unit_path);
        assert(name);
        assert(suffix);

        /* Lookup paths are already normalized (path_simplify() + strv_uniq()), so a plain concatenation
         * here produces the same string path_join() would, without the extra allocation and
         * normalization pass. */
        path = strjoin(unit_path, "/", name, suffix);
        if (!path)
                return log_oom();

        /* Most candidate drop-in directories don't exist. Without a cache to tell, check that first with
         * chase_and_access(), which needs a single syscall for it. The chase() in unit_file_add_dir() asks
         * for the resolved path, hence resolves the path one component at a time (openat() + statx() +
         * close() for each component). Only take the shortcut if the path is missing, and leave everything
         * else, including other errors, to chase(). */
        if (unit_path_cache) {
                if (!set_contains(unit_path_cache, path))
                        return 0;
        } else if (chase_and_access(path, original_root, /* chase_flags= */ 0, F_OK, /* ret_path= */ NULL) ==
                   -ENOENT)
                return 0;

        return unit_file_add_dir(original_root, path, resolve, dirs);
}

static int unit_file_find_dirs(
                const char *original_root,
                Set *unit_path_cache,
                char **lookup_path,
                const char *name,
                const char *suffix,
                bool resolve,
                char ***dirs) {

        _cleanup_strv_free_ char **candidates = NULL;
        int r;

        assert(name);
        assert(suffix);

        r = unit_file_expand_dropin_names(name, &candidates);
        if (r < 0 && strv_isempty(candidates))
                return r;

        /* Even if expansion failed partway through (e.g. OOM, or a malformed candidate derived from the
         * unit name), still use whatever candidates were already derived before the failure, rather than
         * discarding all of them: this keeps us closer to the original recursive implementation, where a
         * failure deriving a less specific candidate didn't undo drop-ins already found for more specific
         * ones.
         *
         * Similarly, a failure while checking one candidate directory (e.g. OOM, or an unexpected chase()
         * error) only aborts the (increasingly less specific) remaining candidates for the lookup
         * directory we were currently looking at, matching the original recursive implementation's error
         * handling. Other lookup directories are still tried independently. */
        STRV_FOREACH(p, lookup_path)
                STRV_FOREACH(c, candidates)
                        if (unit_file_add_dir_if_exists(original_root, unit_path_cache, *p, *c, suffix, resolve, dirs) < 0)
                                break;

        return 0;
}

DependencyEntryType unit_file_classify_dependency_entry(
                const char *path,
                const char *root,
                char **ret_name) {

        _cleanup_free_ char *name = NULL;
        DependencyEntryType type;
        int r;

        assert(path);

        /* path includes the root prefix. */

        r = path_extract_filename(path, &name);
        if (r < 0)
                return r;

        /* An error usually means that the symlink is invalid. PID 1 does not treat an invalid symlink as a
         * mask. */
        r = null_or_empty_path_with_root(path, root);
        if (r == -ENOMEM)
                return r;
        if (r > 0)
                type = DEPENDENCY_ENTRY_MASK;
        else {
                r = is_symlink(path);
                if (r < 0)
                        return r;
                if (r == 0)
                        type = DEPENDENCY_ENTRY_NOT_SYMLINK;
                else if (!unit_name_is_valid(name, UNIT_NAME_ANY))
                        type = DEPENDENCY_ENTRY_INVALID_NAME;
                else
                        type = DEPENDENCY_ENTRY_SYMLINK;
        }

        if (ret_name)
                *ret_name = TAKE_PTR(name);
        return type;
}

static int unit_file_find_dropin_dirs(
                const char *original_root,
                char **lookup_path,
                Set *unit_path_cache,
                const char *dir_suffix,
                const char *name,
                const Set *aliases,
                bool resolve,
                char ***ret) {

        _cleanup_strv_free_ char **dirs = NULL;
        const char *n;

        assert(ret);

        if (name)
                (void) unit_file_find_dirs(original_root, unit_path_cache, lookup_path, name, dir_suffix, resolve, &dirs);

        SET_FOREACH(n, aliases)
                (void) unit_file_find_dirs(original_root, unit_path_cache, lookup_path, n, dir_suffix, resolve, &dirs);

        /* All the names in the unit are of the same type so just grab one. */
        n = name ?: (const char*) set_first(aliases);
        if (n) {
                UnitType type = _UNIT_TYPE_INVALID;

                type = unit_name_to_type(n);
                if (type < 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "Failed to derive unit type from unit name: %s", n);

                /* Special top level drop in for "<unit type>.<suffix>". Add this last as it's the most generic
                 * and should be able to be overridden by more specific drop-ins. */
                (void) unit_file_find_dirs(original_root,
                                           unit_path_cache,
                                           lookup_path,
                                           unit_type_to_string(type),
                                           dir_suffix,
                                           resolve,
                                           &dirs);
        }

        *ret = TAKE_PTR(dirs);
        return 0;
}

int unit_file_find_dropin_paths(
                const char *original_root,
                char **lookup_path,
                Set *unit_path_cache,
                const char *dir_suffix,
                const char *file_suffix,
                const char *name,
                const Set *aliases,
                char ***ret) {

        _cleanup_strv_free_ char **dirs = NULL;
        int r;

        assert(ret);

        r = unit_file_find_dropin_dirs(original_root, lookup_path, unit_path_cache, dir_suffix, name, aliases,
                                       /* resolve= */ true, &dirs);
        if (r < 0)
                return r;

        if (strv_isempty(dirs)) {
                *ret = NULL;
                return 0;
        }

        r = conf_files_list_strv(ret, file_suffix, /* root= */ NULL, CONF_FILES_WARN, (const char**) dirs);
        if (r < 0)
                return log_warning_errno(r, "Failed to create the list of configuration files: %m");

        return 1;
}

int unit_file_find_dropin_entry(
                const char *original_root,
                char **lookup_path,
                const char *dir_suffix,
                const char *name,
                const Set *aliases,
                const char *entry,
                char **ret_lookup_path,
                char **ret) {

        _cleanup_strv_free_ char **dirs = NULL;
        int r;

        assert(entry);
        assert(ret);

        /* This returns the same path as unit_file_find_dropin_paths() returns for the file named entry. It
         * does not list the other files in the drop-in directories, so a lookup of a single name stays
         * fast. */

        /* Resolving a directory symlink must not turn an administrator entry into a vendor entry. */
        r = unit_file_find_dropin_dirs(
                        original_root,
                        lookup_path,
                        /* unit_path_cache= */ NULL,
                        dir_suffix,
                        name,
                        aliases,
                        /* resolve= */ false,
                        &dirs);
        if (r < 0)
                return r;

        STRV_FOREACH(d, dirs) {
                _cleanup_(conf_file_freep) ConfFile *c = NULL;
                _cleanup_free_ char *p = NULL, *lookup_dir = NULL;
                const char *rel;

                p = path_join(*d, entry);
                if (!p)
                        return -ENOMEM;

                /* conf_files_list_strv() skips a directory that it can't open, for example a regular file
                 * named like a .wants/ directory. It skips an entry that fails the checks of conf_file_new()
                 * too. It returns the file with the same name in a later directory instead. */
                if (chase(p, original_root, CHASE_NOFOLLOW, /* ret_path= */ NULL, /* ret_fd= */ NULL) < 0)
                        continue;

                /* The directories in dirs start with original_root. conf_file_new() needs the path below
                 * the root, so that absolute symlinks resolve inside the root. */
                rel = empty_or_root(original_root) ? p :
                        path_startswith_full(p, original_root, PATH_STARTSWITH_RETURN_LEADING_SLASH);
                if (!rel)
                        return -EINVAL;

                r = conf_file_new(rel, original_root, /* flags= */ 0, &c);
                if (r == -ENOMEM)
                        return r;
                if (r < 0)
                        continue;

                if (ret_lookup_path) {
                        r = path_extract_directory(*d, &lookup_dir);
                        if (r < 0)
                                return r;
                }

                r = strdup_to_full(ret, c->result);
                if (r < 0)
                        return r;
                if (ret_lookup_path)
                        *ret_lookup_path = TAKE_PTR(lookup_dir);
                return r;
        }

        *ret = NULL;
        if (ret_lookup_path)
                *ret_lookup_path = NULL;
        return 0;
}
