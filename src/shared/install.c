/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <fnmatch.h>
#include <stdio.h>
#include <unistd.h>

#include "alloc-util.h"
#include "bus-common-errors.h"
#include "chase.h"
#include "conf-files.h"
#include "conf-parser.h"
#include "constants.h"
#include "dirent-util.h"
#include "dropin.h"
#include "errno-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "hashmap.h"
#include "install.h"
#include "install-printf.h"
#include "log.h"
#include "mkdir.h"
#include "path-lookup.h"
#include "path-util.h"
#include "rm-rf.h"
#include "set.h"
#include "special.h"
#include "stat-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "unit-file.h"
#include "unit-name.h"

#define UNIT_FILE_FOLLOW_SYMLINK_MAX 64

typedef struct SymlinkCache SymlinkCache;

typedef struct {
        RuntimeScope scope;
        OrderedHashmap *will_process;
        OrderedHashmap *have_processed;
        const SymlinkCache *cache;
} InstallContext;

struct UnitFilePresetRule {
        char *pattern;
        PresetAction action;
        char **instances;
};

/* NB! strings use past tense. */
static const char *const preset_action_past_tense_table[_PRESET_ACTION_MAX] = {
        [PRESET_UNKNOWN] = "unknown",
        [PRESET_ENABLE]  = "enabled",
        [PRESET_DISABLE] = "disabled",
        [PRESET_IGNORE]  = "ignored",
};

DEFINE_STRING_TABLE_LOOKUP_TO_STRING(preset_action_past_tense, PresetAction);

static bool install_info_has_rules(const InstallInfo *i) {
        assert(i);

        return !strv_isempty(i->aliases) ||
               !strv_isempty(i->wanted_by) ||
               !strv_isempty(i->required_by) ||
               !strv_isempty(i->upheld_by);
}

static bool install_info_has_also(const InstallInfo *i) {
        assert(i);

        return !strv_isempty(i->also);
}

static int dependency_dir_is_named(
                RuntimeScope scope,
                const InstallInfo *info,
                char **targets,
                const char *suffix,
                const char *dir) {

        int r;

        assert(info);
        assert(suffix);
        assert(dir);

        STRV_FOREACH(target, targets) {
                _cleanup_free_ char *dst = NULL;

                r = install_name_printf(scope, info, *target, &dst);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_debug_errno(r, "Failed to resolve specifiers in '%s', ignoring: %m", *target);
                        continue;
                }

                if (streq_ptr(startswith(dir, dst), suffix))
                        return true;
        }

        return false;
}

/* remote-cryptsetup.target declares WantedBy=multi-user.target but is also installed under
 * initrd-root-device.target.wants/. Disabling must preserve that static dependency. */
static int dependency_is_enablement(
                RuntimeScope scope,
                const InstallInfo *info,
                const char *dir,
                const char *entry) {

        _cleanup_free_ char *path = NULL;
        int r;

        assert(info);
        assert(dir);
        assert(entry);

        /* install_name_printf() expands a specifier such as %i from the name of the unit. For a template
         * the symlink is named after an instance, so the specifiers are expanded from the entry name. */
        const InstallInfo instance = {
                .name = (char*) entry,
                .root = info->root,
        };

        r = dependency_dir_is_named(scope, &instance, info->wanted_by, ".wants", dir);
        if (r != 0)
                return r;

        r = dependency_dir_is_named(scope, &instance, info->required_by, ".requires", dir);
        if (r != 0)
                return r;

        r = dependency_dir_is_named(scope, &instance, info->upheld_by, ".upholds", dir);
        if (r != 0)
                return r;

        path = path_join(dir, entry);
        if (!path)
                return -ENOMEM;

        STRV_FOREACH(alias, info->aliases) {
                _cleanup_free_ char *dst = NULL, *updated = NULL;

                r = install_name_printf(scope, &instance, *alias, &dst);
                if (r == -ENOMEM)
                        return r;
                if (r < 0)
                        continue;
                if (!path_equal(dst, path))
                        continue;

                r = unit_file_verify_alias(&instance, dst, &updated, /* changes= */ NULL, /* n_changes= */ NULL);
                if (r == -ENOMEM)
                        return r;
                if (r >= 0)
                        return true;
        }

        return false;
}

static void unit_file_preset_rule_done(UnitFilePresetRule *rule) {
        assert(rule);

        free(rule->pattern);
        strv_free(rule->instances);
}

void unit_file_presets_done(UnitFilePresets *p) {
        if (!p)
                return;

        FOREACH_ARRAY(rule, p->rules, p->n_rules)
                unit_file_preset_rule_done(rule);

        free(p->rules);
        p->n_rules = 0;
}

static const char *const install_mode_table[_INSTALL_MODE_MAX] = {
        [INSTALL_MODE_REGULAR] = "regular",
        [INSTALL_MODE_LINKED]  = "linked",
        [INSTALL_MODE_ALIAS]   = "alias",
        [INSTALL_MODE_MASKED]  = "masked",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(install_mode, InstallMode);

static int in_search_path(const LookupPaths *lp, const char *path) {
        _cleanup_free_ char *parent = NULL;
        int r;

        /* Check if 'path' is in lp->search_path. */

        assert(lp);
        assert(path);

        r = path_extract_directory(path, &parent);
        if (r < 0)
                return r;

        return path_strv_contains(lp->search_path, parent);
}

static bool underneath_search_path(const LookupPaths *lp, const char *path) {
        /* Check if 'path' is underneath lp->search_path. */

        assert(lp);
        assert(path);

        return path_startswith_strv(path, lp->search_path);
}

static const char* skip_root(const char *root_dir, const char *path) {
        assert(path);

        if (!root_dir)
                return path;

        const char *e = path_startswith(path, root_dir);
        if (!e)
                return NULL;

        /* Make sure the returned path starts with a slash */
        if (e[0] != '/') {
                if (e == path || e[-1] != '/')
                        return NULL;

                e--;
        }

        return e;
}

static int path_is_generator(const LookupPaths *lp, const char *path) {
        _cleanup_free_ char *parent = NULL;
        int r;

        assert(lp);
        assert(path);

        r = path_extract_directory(path, &parent);
        if (r < 0)
                return r;

        return PATH_IN_SET(parent,
                           lp->generator,
                           lp->generator_early,
                           lp->generator_late);
}

static int path_is_transient(const LookupPaths *lp, const char *path) {
        _cleanup_free_ char *parent = NULL;
        int r;

        assert(lp);
        assert(path);

        r = path_extract_directory(path, &parent);
        if (r < 0)
                return r;

        return path_equal(parent, lp->transient);
}

static int path_is_control(const LookupPaths *lp, const char *path) {
        _cleanup_free_ char *parent = NULL;
        int r;

        assert(lp);
        assert(path);

        r = path_extract_directory(path, &parent);
        if (r < 0)
                return r;

        return PATH_IN_SET(parent,
                           lp->persistent_control,
                           lp->runtime_control);
}

static int path_is_config(const LookupPaths *lp, const char *path, bool check_parent) {
        _cleanup_free_ char *parent = NULL;
        int r;

        assert(lp);
        assert(path);

        /* Note that we do *not* have generic checks for /etc or /run in place, since with
         * them we couldn't discern configuration from transient or generated units */

        if (check_parent) {
                r = path_extract_directory(path, &parent);
                if (r < 0)
                        return r;

                path = parent;
        }

        return PATH_IN_SET(path,
                           lp->persistent_config,
                           lp->runtime_config);
}

static int path_is_runtime(const LookupPaths *lp, const char *path, bool check_parent) {
        _cleanup_free_ char *parent = NULL;
        const char *rpath;
        int r;

        assert(lp);
        assert(path);

        /* Everything in /run is considered runtime. On top of that we also add
         * explicit checks for the various runtime directories, as safety net. */

        rpath = skip_root(lp->root_dir, path);
        if (rpath && path_startswith(rpath, "/run"))
                return true;

        if (check_parent) {
                r = path_extract_directory(path, &parent);
                if (r < 0)
                        return r;

                path = parent;
        }

        return PATH_IN_SET(path,
                           lp->runtime_config,
                           lp->generator,
                           lp->generator_early,
                           lp->generator_late,
                           lp->transient,
                           lp->runtime_control);
}

/* Unit directories below /usr/, i.e. the ones holding vendor supplied units and vendor supplied enablement.
 * PID 1 acts on dependency symlinks in these just like on the ones in /etc/, but they are off limits when we
 * enable or disable a unit on behalf of the administrator. */
static bool path_is_vendor(const LookupPaths *lp, const char *path) {
        const char *rpath;

        assert(lp);
        assert(path);

        rpath = skip_root(lp->root_dir, path);
        if (!rpath)
                return false;

        if ((lp->vendor_config && path_equal(path, lp->vendor_config)) || path_startswith(rpath, "/usr"))
                return true;

        return PATH_IN_SET(rpath, SYSTEM_DATA_UNIT_DIR, USER_DATA_UNIT_DIR);
}

/* file-hierarchy(7) reserves /usr/local/ for software installed by the administrator. */
static bool path_is_usr_local(const LookupPaths *lp, const char *path) {
        const char *rpath;

        assert(lp);
        assert(path);

        rpath = skip_root(lp->root_dir, path);
        if (!rpath)
                return false;

        return path_startswith(rpath, "/usr/local");
}

static int path_is_vendor_or_generator(const LookupPaths *lp, const char *path) {
        assert(lp);
        assert(path);

        if (!skip_root(lp->root_dir, path))
                return 0;

        if (path_is_vendor(lp, path))
                return true;

        /* The lookup paths are root prefixed, so we have to pass in a root prefixed path. */
        return path_is_generator(lp, path);
}

static const char* dependency_dir_suffix(const char *dir) {
        assert(dir);

        return ENDSWITH_SET(dir, ".wants", ".requires", ".upholds");
}

static bool set_contains_symlink(
                Set *set,
                const char *name,
                const char *template,
                const char *dest,
                const char *dest_name) {

        assert(name);

        return set_contains(set, name) ||
               (template && set_contains(set, template)) ||
               (dest && set_contains(set, dest)) ||
               (dest_name && set_contains(set, dest_name));
}

/* Distributions install compatibility symlinks such as default.target without corresponding [Install]
 * rules. Vendor removal must preserve names that enabling would not create. */
typedef struct VendorSymlinks {
        InstallContext loaded;
        Hashmap *units;
        Set *own_names;
} VendorSymlinks;

static const InstallInfo* vendor_symlinks_find_unit(
                const VendorSymlinks *v,
                const char *name,
                const char *template,
                const char *dest_name) {

        const InstallInfo *i;

        assert(v);
        assert(name);

        i = hashmap_get(v->units, name);
        if (!i && template)
                i = hashmap_get(v->units, template);
        if (!i && dest_name)
                i = hashmap_get(v->units, dest_name);

        return i;
}

static int path_is_mask(const LookupPaths *lp, const char *path) {
        int r;

        assert(lp);
        assert(path);

        /* Disabling a unit must still remove dangling or self-referential dependency symlinks. */
        r = null_or_empty_path_with_root(path, lp->root_dir);
        if (IN_SET(r, -ENOENT, -ENOTDIR, -ELOOP))
                return false;

        return r;
}

static int config_path_from_flags(LookupPaths *lp, UnitFileFlags flags, const char **ret) {
        assert(lp);
        assert(ret);

        if (FLAGS_SET(flags, UNIT_FILE_VENDOR)) {
                if (!lp->vendor_config)
                        return -EOPNOTSUPP;

                if (lp->root_dir) {
                        _cleanup_free_ char *resolved = NULL;
                        int r;

                        r = chase(lp->vendor_config, lp->root_dir, CHASE_NONEXISTENT,
                                  &resolved, /* ret_fd= */ NULL);
                        if (r < 0)
                                return r;

                        free_and_replace(lp->vendor_config, resolved);
                }

                *ret = lp->vendor_config;
                return 0;
        }

        if (FLAGS_SET(flags, UNIT_FILE_PORTABLE))
                *ret = FLAGS_SET(flags, UNIT_FILE_RUNTIME) ? lp->runtime_attached : lp->persistent_attached;
        else
                *ret = FLAGS_SET(flags, UNIT_FILE_RUNTIME) ? lp->runtime_config : lp->persistent_config;

        if (!*ret)
                return -ENXIO;

        return 0;
}

InstallChangeType install_changes_add(
                InstallChange **changes,
                size_t *n_changes,
                InstallChangeType type, /* INSTALL_CHANGE_SYMLINK, _UNLINK, _IS_MASKED, _IS_DANGLING, … if positive or errno if negative */
                const char *path,
                const char *source) {

        _cleanup_free_ char *p = NULL, *s = NULL;
        int r;

        assert(!changes == !n_changes);
        assert(INSTALL_CHANGE_TYPE_VALID(type));

        /* Message formatting requires <path> to be set. */
        assert(path);

        /* Register a change or error. Note that the return value may be the error
         * that was passed in, or -ENOMEM generated internally. */

        if (!changes)
                return type;

        if (!GREEDY_REALLOC(*changes, *n_changes + 1))
                return -ENOMEM;

        r = path_simplify_alloc(path, &p);
        if (r < 0)
                return r;

        r = path_simplify_alloc(source, &s);
        if (r < 0)
                return r;

        (*changes)[(*n_changes)++] = (InstallChange) {
                .type = type,
                .path = TAKE_PTR(p),
                .source = TAKE_PTR(s),
        };

        return type;
}

static void install_change_done(InstallChange *change) {
        assert(change);

        change->path = mfree(change->path);
        change->source = mfree(change->source);
}

DEFINE_ARRAY_FREE_FUNC(install_changes_free, InstallChange, install_change_done);

void install_change_dump_success(const InstallChange *change) {
        assert(change);
        assert(change->path);

        switch (change->type) {

        case INSTALL_CHANGE_SYMLINK:
                return log_info("Created symlink '%s' %s '%s'.",
                                change->path, glyph(GLYPH_ARROW_RIGHT), change->source);

        case INSTALL_CHANGE_UNLINK:
                return log_info("Removed '%s'.", change->path);

        case INSTALL_CHANGE_MASK_DEPENDENCY:
                return log_info("Masked dependency '%s'.", change->path);

        case INSTALL_CHANGE_UNMASK_DEPENDENCY:
                return log_info("Unmasked dependency '%s'.", change->path);

        case INSTALL_CHANGE_IS_MASKED:
                return log_info("Unit %s is masked, ignoring.", change->path);

        case INSTALL_CHANGE_IS_MASKED_GENERATOR:
                return log_info("Unit %s is masked via a generator and cannot be unmasked, skipping.", change->path);

        case INSTALL_CHANGE_IS_DANGLING:
                return log_info("Unit %s is an alias to a non-existent unit, ignoring.", change->path);

        case INSTALL_CHANGE_DESTINATION_NOT_PRESENT:
                return log_warning("Unit %s is added as a dependency to a non-existent unit %s.",
                                   change->source, change->path);

        case INSTALL_CHANGE_AUXILIARY_FAILED:
                return log_warning("Failed to enable auxiliary unit %s, ignoring.", change->path);

        case INSTALL_CHANGE_SHADOWED:
                return log_warning("Symlink '%s' has no effect, because '%s' has a higher priority.",
                                   change->path, change->source);

        default:
                assert_not_reached();
        }
}

/* Generated/transient/missing/invalid units when applying presets.
 * Coordinate with install_change_dump_error() below. */
static bool ERRNO_IS_NEG_UNIT_ISSUE(intmax_t r) {
        return IN_SET(r,
                      -EEXIST,
                      -ERFKILL,
                      -EADDRNOTAVAIL,
                      -ETXTBSY,
                      -EBADSLT,
                      -EIDRM,
                      -EUCLEAN,
                      -ELOOP,
                      -EXDEV,
                      -ENOENT,
                      -ENOLINK,
                      -EUNATCH);
}

int install_change_dump_error(const InstallChange *change, char **ret_errmsg, const char **ret_bus_error) {
        char *m;
        const char *bus_error;

        /* Returns 0:   known error and ret_errmsg formatted
         *         < 0: non-recognizable error */

        assert(change);
        assert(change->path);
        assert(change->type < 0);
        assert(ret_errmsg);

        switch (change->type) {

        case -EEXIST:
                m = strjoin("File '", change->path, "' already exists",
                            change->source ? " and is a symlink to " : NULL, change->source);
                bus_error = BUS_ERROR_UNIT_EXISTS;
                break;

        case -ERFKILL:
                m = strjoin("Unit ", change->path, " is masked");
                bus_error = BUS_ERROR_UNIT_MASKED;
                break;

        case -EADDRNOTAVAIL:
                m = strjoin("Unit ", change->path, " is transient or generated");
                bus_error = BUS_ERROR_UNIT_GENERATED;
                break;

        case -ETXTBSY:
                m = strjoin("File '", change->path, "' is under the systemd unit hierarchy already");
                bus_error = BUS_ERROR_UNIT_BAD_PATH;
                break;

        case -EBADSLT:
                m = strjoin("Invalid specifier in unit ", change->path);
                bus_error = BUS_ERROR_BAD_UNIT_SETTING;
                break;

        case -EIDRM:
                m = strjoin("Refusing to operate on template unit ", change->source,
                            " when destination unit ", change->path, " is a non-template unit");
                bus_error = BUS_ERROR_BAD_UNIT_SETTING;
                break;

        case -EUCLEAN:
                m = strjoin("Invalid unit name ", change->path);
                bus_error = BUS_ERROR_BAD_UNIT_SETTING;
                break;

        case -ELOOP:
                m = strjoin("Refusing to operate on linked unit file ", change->path);
                bus_error = BUS_ERROR_UNIT_LINKED;
                break;

        case -EXDEV:
                if (change->source)
                        m = strjoin("Cannot alias ", change->source, " as ", change->path);
                else
                        m = strjoin("Invalid unit reference ", change->path);
                bus_error = BUS_ERROR_BAD_UNIT_SETTING;
                break;

        case -ENOENT:
                m = strjoin("Unit ", change->path, " does not exist");
                bus_error = BUS_ERROR_NO_SUCH_UNIT;
                break;

        case -ENOLINK:
                m = strjoin("Unit ", change->path, " is an unresolvable alias");
                bus_error = BUS_ERROR_NO_SUCH_UNIT;
                break;

        case -EUNATCH:
                m = strjoin("Cannot resolve specifiers in unit ", change->path);
                bus_error = BUS_ERROR_BAD_UNIT_SETTING;
                break;

        default:
                return change->type;
        }
        if (!m)
                return -ENOMEM;

        *ret_errmsg = m;
        if (ret_bus_error)
                *ret_bus_error = bus_error;

        return 0;
}

int install_changes_dump(
                int error,
                const char *verb,
                const InstallChange *changes,
                size_t n_changes,
                bool quiet) {

        bool err_logged = false;
        int r;

        /* If verb is not specified, errors are not allowed! */
        assert(verb || error >= 0);
        assert(changes || n_changes == 0);

        /* An error is returned if 'error' contains an error or if any of the changes failed. */

        FOREACH_ARRAY(i, changes, n_changes)
                if (i->type >= 0) {
                        if (!quiet)
                                install_change_dump_success(i);
                } else {
                        _cleanup_free_ char *err_message = NULL;

                        assert(verb);

                        r = install_change_dump_error(i, &err_message, /* ret_bus_error= */ NULL);
                        if (r == -ENOMEM)
                                return log_oom();
                        if (r < 0)
                                RET_GATHER(error,
                                           log_error_errno(r, "Failed to %s unit %s: %m", verb, i->path));
                        else
                                RET_GATHER(error,
                                           log_error_errno(i->type, "Failed to %s unit: %s", verb, err_message));

                        err_logged = true;
                }

        if (error < 0 && !err_logged)
                log_error_errno(error, "Failed to %s units: %m.", verb);

        return error;
}

/**
 * Checks if two symlink targets (starting from src) are equivalent as far as the unit enablement logic is
 * concerned. If the target is in the unit search path, then anything with the same name is equivalent.
 * If outside the unit search path, paths must be identical.
 */
static int chroot_unit_symlinks_equivalent(
                const LookupPaths *lp,
                const char *src,
                const char *target_a,
                const char *target_b) {

        assert(lp);
        assert(src);
        assert(target_a);
        assert(target_b);

        /* This will give incorrect results if the paths are relative and go outside
         * of the chroot. False negatives are possible. */

        const char *root = lp->root_dir ?: "/";
        _cleanup_free_ char *dirname = NULL;
        int r;

        if (!path_is_absolute(target_a) || !path_is_absolute(target_b)) {
                r = path_extract_directory(src, &dirname);
                if (r < 0)
                        return r;
        }

        _cleanup_free_ char *a = path_join(path_is_absolute(target_a) ? root : dirname, target_a);
        _cleanup_free_ char *b = path_join(path_is_absolute(target_b) ? root : dirname, target_b);
        if (!a || !b)
                return log_oom();

        r = path_equal_or_inode_same(a, b, /* flags= */ 0);
        if (r != 0)
                return r;

        _cleanup_free_ char *a_name = NULL, *b_name = NULL;
        r = path_extract_filename(a, &a_name);
        if (r < 0)
                return r;
        r = path_extract_filename(b, &b_name);
        if (r < 0)
                return r;

        return streq(a_name, b_name) &&
               path_startswith_strv(a, lp->search_path) &&
               path_startswith_strv(b, lp->search_path);
}

static int create_symlink(
                const LookupPaths *lp,
                const char *old_path,
                const char *new_path,
                bool force,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_free_ char *dest = NULL, *resolved = NULL;
        const char *rp;
        int r;

        assert(old_path);
        assert(new_path);

        rp = skip_root(lp->root_dir, old_path);
        if (rp)
                old_path = rp;

        /* Actually create a symlink, and remember that we did. This function is
         * smart enough to check if there's already a valid symlink in place.
         *
         * Returns 1 if a symlink was created or already exists and points to the
         * right place, or negative on error.
         */

        if (lp->root_dir) {
                r = chase(new_path, lp->root_dir, CHASE_NOFOLLOW|CHASE_NONEXISTENT,
                          &resolved, /* ret_fd= */ NULL);
                if (r < 0)
                        return install_changes_add(changes, n_changes, r, new_path, /* source= */ NULL);

                new_path = resolved;
        }

        (void) mkdir_parents_label(new_path, 0755);

        if (symlink(old_path, new_path) >= 0) {
                r = install_changes_add(changes, n_changes, INSTALL_CHANGE_SYMLINK, new_path, old_path);
                if (r < 0)
                        return r;
                return 1;
        }

        if (errno != EEXIST)
                return install_changes_add(changes, n_changes, -errno, new_path, /* source= */ NULL);

        r = readlink_malloc(new_path, &dest);
        if (r < 0) {
                /* translate EINVAL (non-symlink exists) to EEXIST */
                if (r == -EINVAL)
                        r = -EEXIST;

                return install_changes_add(changes, n_changes, r, new_path, /* source= */ NULL);
        }

        if (chroot_unit_symlinks_equivalent(lp, new_path, dest, old_path)) {
                log_debug("Symlink %s %s %s already exists",
                          new_path, glyph(GLYPH_ARROW_RIGHT), dest);
                return 1;
        }

        if (!force)
                return install_changes_add(changes, n_changes, -EEXIST, new_path, dest);

        r = symlink_atomic(old_path, new_path);
        if (r < 0)
                return install_changes_add(changes, n_changes, r, new_path, /* source= */ NULL);

        r = install_changes_add(changes, n_changes, INSTALL_CHANGE_UNLINK, new_path, /* source= */ NULL);
        if (r < 0)
                return r;
        r = install_changes_add(changes, n_changes, INSTALL_CHANGE_SYMLINK, new_path, old_path);
        if (r < 0)
                return r;

        return 1;
}

static int mark_symlink_for_removal(
                Set **remove_symlinks_to,
                const char *p) {

        char *n;
        int r;

        assert(remove_symlinks_to);
        assert(p);

        r = set_ensure_allocated(remove_symlinks_to, &path_hash_ops_free);
        if (r < 0)
                return r;

        r = path_simplify_alloc(p, &n);
        if (r < 0)
                return r;

        r = set_consume(*remove_symlinks_to, n);
        if (r == -EEXIST)
                return 0;
        if (r < 0)
                return r;

        return 1;
}

static int dependency_name_matches(const InstallInfo *info, const char *name);

static int remove_marked_symlinks_fd(
                Set *remove_symlinks_to,
                const VendorSymlinks *vendor,
                int fd,
                const char *path,
                const char *dependency_dir,
                const char *config_path,
                const LookupPaths *lp,
                bool dry_run,
                bool *restart,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_closedir_ DIR *d = NULL;
        int r, ret = 0;

        assert(remove_symlinks_to);
        assert(fd >= 0);
        assert(path);
        assert(config_path);
        assert(lp);
        assert(restart);

        d = fdopendir(fd);
        if (!d) {
                safe_close(fd);
                return -errno;
        }

        rewinddir(d);

        FOREACH_DIRENT(de, d, return -errno)
                if (de->d_type == DT_DIR ||
                    (vendor && !dependency_dir && path_equal(path, config_path) &&
                     de->d_type == DT_LNK && dependency_dir_suffix(de->d_name))) {
                        _cleanup_close_ int nfd = -EBADF;
                        _cleanup_free_ char *p = NULL, *resolved = NULL;

                        p = path_make_absolute(de->d_name, path);
                        if (!p)
                                return -ENOMEM;

                        if (de->d_type == DT_LNK)
                                nfd = chase_and_open(p, lp->root_dir, CHASE_MUST_BE_DIRECTORY|CHASE_SAFE,
                                                     O_RDONLY|O_NONBLOCK|O_DIRECTORY, &resolved);
                        else
                                nfd = xopenat(fd, de->d_name, O_DIRECTORY|O_NOFOLLOW);
                        if (nfd < 0) {
                                if (!IN_SET(nfd, -ENOENT, -ENOTDIR, -ELOOP))
                                        RET_GATHER(ret, nfd);
                                continue;
                        }

                        /* This will close nfd, regardless whether it succeeds or not */
                        RET_GATHER(ret, remove_marked_symlinks_fd(remove_symlinks_to,
                                                                  vendor,
                                                                  TAKE_FD(nfd), resolved ?: p,
                                                                  dependency_dir_suffix(de->d_name) ? de->d_name : NULL,
                                                                  config_path, lp,
                                                                  dry_run,
                                                                  restart,
                                                                  changes, n_changes));

                } else if (de->d_type == DT_LNK) {
                        _cleanup_free_ char *p = NULL;
                        bool found;

                        if (!unit_name_is_valid(de->d_name, UNIT_NAME_ANY))
                                continue;

                        p = path_make_absolute(de->d_name, path);
                        if (!p)
                                return -ENOMEM;
                        path_simplify(p);

                        /* We remove all links pointing to a file or path that is marked, as well as all
                         * files sharing the same name as a file that is marked, and files sharing the same
                         * name after the instance has been removed. Do path chasing only if we don't already
                         * know that we want to remove the symlink. */
                        _cleanup_free_ char *template = NULL, *dest = NULL, *dest_name = NULL;

                        r = unit_name_template(de->d_name, &template);
                        if (r < 0 && r != -EINVAL)
                                return r;

                        found = set_contains_symlink(remove_symlinks_to, de->d_name, template,
                                                     /* dest= */ NULL, /* dest_name= */ NULL);

                        if (!found) {
                                r = chase(p, lp->root_dir, CHASE_NONEXISTENT, &dest, /* ret_fd= */ NULL);
                                if (r == -ENOENT)
                                        continue;
                                if (r < 0) {
                                        log_debug_errno(r, "Failed to resolve symlink \"%s\": %m", p);
                                        RET_GATHER(ret, install_changes_add(changes, n_changes, r, p, /* source= */ NULL));
                                        continue;
                                }

                                r = path_extract_filename(dest, &dest_name);
                                if (r < 0)
                                        return r;

                                found = set_contains_symlink(remove_symlinks_to, de->d_name, template,
                                                             dest, dest_name);
                        }

                        if (!found)
                                continue;

                        /* Disabling must not remove masks. Removing a dependency mask enables the unit
                         * again, and removing a unit mask unmasks the unit. The template match above finds
                         * a foo@bar.service mask when foo@.service is disabled. */
                        r = path_is_mask(lp, p);
                        if (r < 0)
                                return r;
                        if (r > 0)
                                continue;

                        if (vendor && dependency_dir) {
                                const InstallInfo *info;

                                info = vendor_symlinks_find_unit(vendor, de->d_name, template, dest_name);
                                if (info) {
                                        r = dependency_name_matches(info, de->d_name);
                                        if (r < 0)
                                                return r;
                                        if (r == 0)
                                                continue;

                                        r = dependency_is_enablement(vendor->loaded.scope, info, dependency_dir, de->d_name);
                                        if (r < 0)
                                                return r;
                                        if (r == 0)
                                                continue;
                                }

                        } else if (vendor) {
                                if (!set_contains_symlink(vendor->own_names, de->d_name, template,
                                                          /* dest= */ NULL, /* dest_name= */ NULL))
                                        continue;
                        }

                        if (!dry_run) {
                                if (unlinkat(fd, de->d_name, 0) < 0 && errno != ENOENT) {
                                        RET_GATHER(ret, install_changes_add(changes, n_changes, -errno, p, /* source= */ NULL));
                                        continue;
                                }

                                if (path_startswith(p, config_path))
                                        (void) rmdir_parents(p, config_path);
                        }

                        r = install_changes_add(changes, n_changes, INSTALL_CHANGE_UNLINK, p, /* source= */ NULL);
                        if (r < 0)
                                return r;

                        /* Now, remember the full path (but with the root prefix removed) of
                         * the symlink we just removed, and remove any symlinks to it, too. */

                        const char *rp = skip_root(lp->root_dir, p);
                        r = mark_symlink_for_removal(&remove_symlinks_to, rp ?: p);
                        if (r < 0)
                                return r;
                        if (r > 0 && !dry_run)
                                *restart = true;
                }

        return ret;
}

static int remove_marked_symlinks(
                Set *remove_symlinks_to,
                const VendorSymlinks *vendor,
                const char *config_path,
                const LookupPaths *lp,
                bool dry_run,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_close_ int fd = -EBADF;
        bool restart;
        int r = 0;

        assert(config_path);
        assert(lp);

        if (set_isempty(remove_symlinks_to))
                return 0;

        if (vendor && !path_is_vendor(lp, config_path))
                vendor = NULL;

        fd = xopenat(AT_FDCWD, config_path, O_RDONLY|O_NONBLOCK|O_DIRECTORY);
        if (fd < 0)
                return fd == -ENOENT ? 0 : fd;

        do {
                int cfd;
                restart = false;

                cfd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
                if (cfd < 0)
                        return -errno;

                /* This takes possession of cfd and closes it */
                RET_GATHER(r, remove_marked_symlinks_fd(remove_symlinks_to,
                                                        vendor,
                                                        cfd, config_path, /* dependency_dir= */ NULL,
                                                        config_path, lp,
                                                        dry_run,
                                                        &restart,
                                                        changes, n_changes));
        } while (restart);

        return r;
}

static int is_symlink_with_known_name(const InstallInfo *i, const char *name) {
        int r;

        assert(i);
        assert(name);

        if (streq(name, i->name))
                return true;

        if (strv_contains(i->aliases, name))
                return true;

        /* Look for template symlink matching DefaultInstance */
        if (i->default_instance && unit_name_is_valid(i->name, UNIT_NAME_TEMPLATE)) {
                _cleanup_free_ char *s = NULL;

                r = unit_name_replace_instance(i->name, i->default_instance, &s);
                if (r < 0) {
                        if (r != -EINVAL)
                                return r;

                } else if (streq(name, s))
                        return true;
        }

        return false;
}

static int dependency_entry_is_symlink(const LookupPaths *lp, const char *path) {
        DependencyEntryType type;

        assert(lp);
        assert(path);

        type = unit_file_classify_dependency_entry(path, lp->root_dir, /* ret_name= */ NULL);
        if (type == -ENOMEM)
                return type;
        if (type < 0) {
                log_debug_errno(type, "Failed to look at '%s', ignoring: %m", path);
                return false;
        }

        return type == DEPENDENCY_ENTRY_SYMLINK;
}

/* PID 1 looks up an entry name in the dependency directories of a unit in all unit directories, and uses
 * only the entry in the directory with the highest priority. PID 1 ignores that entry if it is a mask, if
 * it is not a symlink, or if it is not named after a unit. */
static int dependency_entry_is_used(
                const LookupPaths *lp,
                char **search_path,
                const char *dir_path,
                const char *name) {

        _cleanup_free_ char *dir = NULL, *path = NULL, *unit = NULL, *winner = NULL;
        const char *suffix;
        int r;

        assert(lp);
        assert(dir_path);
        assert(name);

        path = path_join(dir_path, name);
        if (!path)
                return -ENOMEM;

        /* If path is a mask, a symlink with the same name in a higher priority directory can hide path.
         * PID 1 then adds the dependency from that symlink. If we only checked winner, the caller would
         * report the unit as enabled in the directory of path, for example as enabled instead of
         * enabled-runtime. */
        r = dependency_entry_is_symlink(lp, path);
        if (r <= 0)
                return r;

        r = path_extract_filename(dir_path, &dir);
        if (r < 0)
                return r;

        suffix = ASSERT_PTR(dependency_dir_suffix(dir));

        unit = strndup(dir, suffix - dir);
        if (!unit)
                return -ENOMEM;

        /* PID 1 applies the entries in a directory such as target.wants/ to every unit of that type. The
         * directory name contains no unit name to look up, so only the entry itself is checked. */
        if (unit_name_is_valid(unit, UNIT_NAME_ANY)) {
                r = unit_file_find_dropin_entry(lp->root_dir, search_path, suffix, unit,
                                                /* aliases= */ NULL, name, /* ret_lookup_path= */ NULL, &winner);
                if (r <= 0)
                        return r;

                /* The directory part of winner has its symlinks resolved, but the directory part of path
                 * is the search path as configured. A symlinked /etc/systemd/system/ makes them differ. */
                if (!path_equal_or_inode_same(winner, path, AT_SYMLINK_NOFOLLOW))
                        /* PID 1 ignores path and uses winner instead. If winner is a symlink, PID 1 adds the
                         * dependency that path would add, so the unit is enabled either way. */
                        return dependency_entry_is_symlink(lp, winner);
        }

        return true;
}

static int dependency_name_matches(const InstallInfo *info, const char *name) {
        _cleanup_free_ char *template = NULL;
        int r;

        assert(info);
        assert(name);

        if (streq(name, info->name))
                return true;

        /* Covers DefaultInstance= too: that is just one particular instance of the template. */
        r = unit_name_template(name, &template);
        if (r == -EINVAL)
                return false;
        if (r < 0)
                return r;

        return streq(template, info->name);
}

static int dependency_symlinks_list(
                const char *path,
                const char *root,
                bool follow_symlinks,
                char ***ret) {

        _cleanup_strv_free_ char **l = NULL;
        _cleanup_closedir_ DIR *dir = NULL;
        int r;

        assert(path);
        assert(ret);

        r = chase_and_opendir(path, root, /* chase_flags= */ 0, /* ret_path= */ NULL, &dir);
        if (r < 0) {
                if (IN_SET(r, -ENOENT, -ENOTDIR, -EACCES)) {
                        *ret = NULL;
                        return 0;
                }
                return r;
        }

        FOREACH_DIRENT(de, dir, return -errno) {
                _cleanup_closedir_ DIR *sub = NULL;
                _cleanup_free_ char *dir_path = NULL;

                if (!dependency_dir_suffix(de->d_name) ||
                    (de->d_type != DT_DIR && !(follow_symlinks && de->d_type == DT_LNK)))
                        continue;

                dir_path = path_join(path, de->d_name);
                if (!dir_path)
                        return -ENOMEM;

                if (follow_symlinks)
                        r = chase_and_opendir(dir_path, root, /* chase_flags= */ 0, /* ret_path= */ NULL, &sub);
                else {
                        sub = xopendirat(dirfd(dir), de->d_name, O_NOFOLLOW);
                        r = sub ? 0 : -errno;
                }
                if (r < 0) {
                        if (IN_SET(r, -ENOENT, -ENOTDIR, -ELOOP, -EACCES))
                                continue;
                        return r;
                }

                FOREACH_DIRENT(sde, sub, return -errno) {
                        _cleanup_free_ char *p = NULL;

                        /* Entries of every type are listed, because an empty file is a mask too. */
                        if (!unit_name_is_valid(sde->d_name, UNIT_NAME_ANY))
                                continue;

                        p = path_join(dir_path, sde->d_name);
                        if (!p)
                                return -ENOMEM;

                        r = strv_consume(&l, TAKE_PTR(p));
                        if (r < 0)
                                return r;
                }
        }

        /* Sorted, so that the reported changes come out in a stable order rather than in readdir order. */
        strv_sort(l);

        *ret = TAKE_PTR(l);
        return 0;
}

/* Returns 1 if the mask was created, or would be created in a dry run, 0 if path was left alone, and a
 * negative errno if creating the mask failed. */
static int mask_dependency(const LookupPaths *lp, const char *path, bool dry_run) {
        _cleanup_free_ char *resolved = NULL;
        int r;

        assert(lp);
        assert(path);

        /* A dependency directory in an image can be an absolute symlink, which must resolve inside the image. */
        r = chase(path, lp->root_dir, CHASE_NOFOLLOW|CHASE_NONEXISTENT, &resolved, /* ret_fd= */ NULL);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                log_debug_errno(r, "Failed to resolve '%s', not masking it: %m", path);
                return 0;
        }

        /* PID 1 ignores an entry that is not a symlink, and the entry hides the vendor symlink with the same
         * name. Replacing a directory fails, and replacing a file deletes its contents, so we leave such an
         * entry alone. We also leave an entry alone that we can't inspect. -ENOENT means that path doesn't
         * exist yet. */
        r = is_symlink(resolved);
        if (r == 0)
                return 0;
        if (r < 0 && r != -ENOENT) {
                log_debug_errno(r, "Failed to look at '%s', not masking it: %m", path);
                return 0;
        }

        /* An existing mask stays, so that disabling a unit twice reports no change. */
        r = path_is_mask(lp, resolved);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                log_debug_errno(r, "Failed to check whether '%s' is a mask, not masking it: %m", path);
                return 0;
        }
        if (r > 0)
                return 0;

        if (dry_run)
                return 1;

        (void) mkdir_parents_label(resolved, 0755);

        r = symlink_atomic("/dev/null", resolved);
        if (r < 0)
                return r;

        return 1;
}

/* Enablement that lives in the vendor unit directories cannot be removed on behalf of the administrator:
 * /usr/ is frequently read-only, and anything we did there would be undone by the next image update. Shadow
 * it with a symlink to /dev/null instead, which is what PID 1 looks for when deciding to ignore a dependency
 * symlink. Only the symlinks that enabling would create are shadowed, see dependency_is_enablement(). A
 * static dependency the vendor installed stays in effect. */
static int install_info_mask_dependencies(
                RuntimeScope scope,
                const InstallInfo *info,
                const LookupPaths *lp,
                char **vendor_search_path,
                const char *config_path,
                bool dry_run,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_strv_free_ char **vendor_symlinks = NULL;
        int r, ret = 0;

        assert(info);
        assert(lp);
        assert(config_path);

        /* Only entries in the vendor directories are looked at. The caller removes the administrator's
         * symlinks before calling this function. In a dry run the administrator's symlinks are still there,
         * and they would hide the vendor entries. */
        STRV_FOREACH(p, vendor_search_path) {
                _cleanup_strv_free_ char **l = NULL;

                r = dependency_symlinks_list(*p, lp->root_dir, /* follow_symlinks= */ false, &l);
                if (r < 0)
                        return r;

                r = strv_extend_strv_consume(&vendor_symlinks, TAKE_PTR(l), /* filter_duplicates= */ false);
                if (r < 0)
                        return r;
        }

        STRV_FOREACH(vendor_path, vendor_symlinks) {
                _cleanup_free_ char *dir_path = NULL, *dir = NULL, *entry = NULL, *path = NULL;

                r = path_extract_filename(*vendor_path, &entry);
                if (r < 0)
                        return r;

                r = dependency_name_matches(info, entry);
                if (r <= 0) {
                        if (r < 0)
                                return r;
                        continue;
                }

                r = path_extract_directory(*vendor_path, &dir_path);
                if (r < 0)
                        return r;

                r = path_extract_filename(dir_path, &dir);
                if (r < 0)
                        return r;

                r = dependency_is_enablement(scope, info, dir, entry);
                if (r <= 0) {
                        if (r < 0)
                                return r;
                        continue;
                }

                r = dependency_entry_is_used(lp, vendor_search_path, dir_path, entry);
                if (r <= 0) {
                        if (r < 0)
                                return r;
                        continue;
                }

                path = path_join(config_path, dir, entry);
                if (!path)
                        return -ENOMEM;

                r = mask_dependency(lp, path, dry_run);
                if (r == -ENOMEM)
                        return r;
                if (r < 0)
                        RET_GATHER(ret, install_changes_add(changes, n_changes, r, path, /* source= */ NULL));
                else if (r > 0)
                        RET_GATHER(ret, install_changes_add(changes, n_changes,
                                                            INSTALL_CHANGE_MASK_DEPENDENCY, path, *vendor_path));
        }

        return ret;
}

typedef struct CachedSymlink {
        char *name;
        char *path; /* Dependency directory path, or target filename (nullable) for a direct symlink. */
} CachedSymlink;

typedef struct CachedSymlinkList {
        CachedSymlink *entries;
        size_t n_entries;
} CachedSymlinkList;

typedef struct CachedSearchPath {
        Hashmap *dependencies; /* unit name or template -> CachedSymlinkList* */
        Hashmap *direct;       /* symlink name or target filename -> CachedSymlinkList* */
        int direct_error;
} CachedSearchPath;

struct SymlinkCache {
        CachedSearchPath *paths; /* In lookup path order. */
        size_t n_paths;
        Hashmap *dropin_dirs; /* drop-in directory name -> search paths containing it, in lookup order */
};

static CachedSymlinkList* cached_symlink_list_free(CachedSymlinkList *list) {
        if (!list)
                return NULL;

        FOREACH_ARRAY(entry, list->entries, list->n_entries) {
                free(entry->name);
                free(entry->path);
        }
        free(list->entries);
        return mfree(list);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(CachedSymlinkList*, cached_symlink_list_free);

DEFINE_PRIVATE_HASH_OPS_FULL(
                cached_symlink_list_hash_ops,
                char, string_hash_func, string_compare_func, free,
                CachedSymlinkList, cached_symlink_list_free);

static void cached_search_path_done(CachedSearchPath *csp) {
        assert(csp);

        hashmap_free(csp->dependencies);
        hashmap_free(csp->direct);
}

static void symlink_cache_done(SymlinkCache *cache) {
        assert(cache);

        FOREACH_ARRAY(p, cache->paths, cache->n_paths)
                cached_search_path_done(p);
        free(cache->paths);
        hashmap_free(cache->dropin_dirs);
}

static int cached_symlink_map_add(
                Hashmap **map,
                const char *filter_name,
                const char *key,
                const char *name,
                const char *path) {

        int r;

        assert(map);
        assert(key);
        assert(name);

        if (filter_name && !streq(key, filter_name))
                return 0;

        _cleanup_free_ char *name_copy = strdup(name);
        if (!name_copy)
                return -ENOMEM;

        _cleanup_free_ char *path_copy = NULL;
        if (path) {
                path_copy = strdup(path);
                if (!path_copy)
                        return -ENOMEM;
        }

        CachedSymlinkList *list = hashmap_get(*map, key);
        if (!list) {
                _cleanup_free_ char *key_copy = strdup(key);
                if (!key_copy)
                        return -ENOMEM;

                _cleanup_(cached_symlink_list_freep) CachedSymlinkList *new_list = new0(CachedSymlinkList, 1);
                if (!new_list)
                        return -ENOMEM;

                r = hashmap_ensure_put(map, &cached_symlink_list_hash_ops, key_copy, new_list);
                if (r < 0)
                        return r;

                TAKE_PTR(key_copy);
                list = TAKE_PTR(new_list);
        }

        if (!GREEDY_REALLOC(list->entries, list->n_entries + 1))
                return -ENOMEM;

        list->entries[list->n_entries++] = (CachedSymlink) {
                .name = TAKE_PTR(name_copy),
                .path = TAKE_PTR(path_copy),
        };
        return 0;
}

static int cached_search_path_scan(
                const char *config_path,
                const char *filter_name,
                CachedSearchPath *ret,
                Hashmap **dropin_dirs) {

        _cleanup_(cached_search_path_done) CachedSearchPath csp = {};
        _cleanup_closedir_ DIR *dir = NULL;
        int r;

        assert(config_path);
        assert(ret);

        dir = opendir(config_path);
        if (!dir) {
                if (errno == EACCES)
                        log_notice_errno(errno, "Failed to open unit search directory '%s', ignoring: %m", config_path);
                else if (!IN_SET(errno, ENOENT, ENOTDIR))
                        return -errno;

                *ret = TAKE_STRUCT(csp);
                return 0;
        }

        FOREACH_DIRENT(de, dir, return -errno) {
                if (dropin_dirs && IN_SET(de->d_type, DT_DIR, DT_LNK) && endswith(de->d_name, ".d")) {
                        r = string_strv_hashmap_put(dropin_dirs, de->d_name, config_path);
                        if (r < 0)
                                return r;
                }

                if (de->d_type == DT_LNK) {
                        _cleanup_free_ char *dest = NULL, *target_name = NULL;

                        r = readlinkat_malloc(dirfd(dir), de->d_name, &dest);
                        if (r < 0) {
                                if (r != -ENOENT)
                                        RET_GATHER(csp.direct_error, r);
                                continue;
                        }

                        r = path_extract_filename(dest, &target_name);
                        if (r == -ENOMEM)
                                return r;

                        r = cached_symlink_map_add(&csp.direct, filter_name, de->d_name, de->d_name, target_name);
                        if (r < 0)
                                return r;

                        if (target_name && !streq(target_name, de->d_name)) {
                                r = cached_symlink_map_add(&csp.direct, filter_name, target_name, de->d_name, target_name);
                                if (r < 0)
                                        return r;
                        }
                } else if (de->d_type == DT_DIR && dependency_dir_suffix(de->d_name)) {
                        _cleanup_free_ char *path = path_join(config_path, de->d_name);
                        if (!path)
                                return -ENOMEM;

                        _cleanup_closedir_ DIR *subdir = opendir(path);
                        if (!subdir) {
                                log_notice_errno(errno, "Failed to open dependency directory '%s', ignoring: %m", path);
                                continue;
                        }

                        FOREACH_DIRENT(subde, subdir, log_notice_errno(errno, "Failed to read dependency directory '%s', ignoring: %m", path)) {
                                _cleanup_free_ char *template = NULL;

                                if (subde->d_type != DT_LNK)
                                        continue;

                                r = cached_symlink_map_add(&csp.dependencies, filter_name, subde->d_name, subde->d_name, path);
                                if (r < 0)
                                        return r;

                                r = unit_name_template(subde->d_name, &template);
                                if (r == -ENOMEM)
                                        return r;
                                if (r >= 0 && !streq(template, subde->d_name)) {
                                        r = cached_symlink_map_add(&csp.dependencies, filter_name, template, subde->d_name, path);
                                        if (r < 0)
                                                return r;
                                }
                        }
                }
        }

        *ret = TAKE_STRUCT(csp);
        return 0;
}

static int symlink_cache_build(const LookupPaths *lp, SymlinkCache *ret) {
        _cleanup_(symlink_cache_done) SymlinkCache cache = {};
        int r;

        assert(lp);
        assert(ret);

        size_t n = strv_length(lp->search_path);
        cache.paths = new0(CachedSearchPath, n);
        if (!cache.paths)
                return -ENOMEM;
        cache.n_paths = n;

        STRV_FOREACH(p, lp->search_path) {
                r = cached_search_path_scan(
                                *p, /* filter_name= */ NULL, &cache.paths[p - lp->search_path], &cache.dropin_dirs);
                if (r < 0)
                        return r;
        }

        *ret = TAKE_STRUCT(cache);
        return 0;
}

static int dependency_symlink_matches(
                RuntimeScope scope,
                const LookupPaths *lp,
                const InstallInfo *info,
                const char *name,
                const char *dir_path,
                bool vendor,
                bool match_name,
                bool *found_static) {

        int r;

        assert(found_static);

        r = dependency_entry_is_used(lp, lp->search_path, dir_path, name);
        if (r <= 0)
                return r;

        if (vendor) {
                r = dependency_is_enablement(scope, info, last_path_component(dir_path), name);
                if (r < 0)
                        return r;
                if (r == 0) {
                        *found_static = true;
                        return 0;
                }
        }

        return match_name ? is_symlink_with_known_name(info, name) : 1;
}

static int direct_symlink_matches(
                const InstallInfo *info,
                const char *name,
                const char *target_name,
                bool match_name,
                bool ignore_same_name,
                bool *same_name_link) {

        assert(info);
        assert(name);
        assert(same_name_link);

        bool found_dest = streq_ptr(target_name, info->name);
        bool found_path = !ignore_same_name && streq(name, info->name);

        if (found_path && found_dest) {
                /* A direct link with the same basename as its target is linked, not enabled. */
                *same_name_link = true;
                return 0;
        }
        if (!found_path && !found_dest)
                return 0;

        return match_name ? is_symlink_with_known_name(info, name) : 1;
}

static int find_symlinks(
                RuntimeScope scope,
                const LookupPaths *lp,
                const InstallInfo *i,
                bool match_name,
                bool ignore_same_name,
                const char *config_path,
                const CachedSearchPath *cache,
                bool *same_name_link,
                bool *ret_enablement) {

        _cleanup_(cached_search_path_done) CachedSearchPath local_cache = {};
        bool vendor, found_static = false;
        int r;

        assert(lp);
        assert(i);
        assert(config_path);
        assert(same_name_link);
        assert(ret_enablement);

        if (!cache) {
                r = cached_search_path_scan(config_path, i->name, &local_cache, /* dropin_dirs= */ NULL);
                if (r < 0)
                        return r;
                cache = &local_cache;
        }

        vendor = path_is_vendor(lp, config_path);

        CachedSymlinkList *deps = hashmap_get(cache->dependencies, i->name);
        if (deps)
                FOREACH_ARRAY(entry, deps->entries, deps->n_entries) {
                        r = dependency_symlink_matches(scope, lp, i, entry->name, entry->path, vendor, match_name, &found_static);
                        if (r == -ENOMEM)
                                return r;
                        if (r > 0) {
                                *ret_enablement = true;
                                return 1;
                        }
                        if (r < 0)
                                log_debug_errno(r, "Failed to look up symlink '%s/%s', ignoring: %m", entry->path, entry->name);
                }

        *ret_enablement = false;
        CachedSymlinkList *direct = hashmap_get(cache->direct, i->name);
        if (direct)
                FOREACH_ARRAY(entry, direct->entries, direct->n_entries) {
                        r = direct_symlink_matches(i, entry->name, entry->path, match_name, ignore_same_name, same_name_link);
                        if (r != 0)
                                return r;
                }

        return cache->direct_error < 0 ? cache->direct_error : (int) found_static;
}

static int find_symlinks_in_scope(
                RuntimeScope scope,
                const LookupPaths *lp,
                const InstallInfo *info,
                bool match_name,
                const SymlinkCache *cache,
                UnitFileState *state) {

        bool same_name_link_runtime = false, same_name_link_config = false;
        bool enabled_in_runtime = false, enabled_at_all = false, aliased_at_all = false;
        bool ignore_same_name = false;
        int r;

        assert(lp);
        assert(info);
        assert(state);

        /* As we iterate over the list of search paths in lp->search_path, we may encounter "same name"
         * symlinks. The ones which are "below" (i.e. have lower priority) than the unit file itself are
         * effectively masked, so we should ignore them. */

        STRV_FOREACH(p, lp->search_path)  {
                bool same_name_link = false, enablement = false;

                r = find_symlinks(scope, lp, info, match_name, ignore_same_name, *p,
                                  cache ? &cache->paths[p - lp->search_path] : NULL, &same_name_link, &enablement);
                if (r < 0)
                        return r;
                if (r > 0) {
                        /* We found symlinks in this dir? Yay! Let's see where precisely it is enabled. */

                        if (path_equal(*p, lp->persistent_config)) {
                                /* This is the best outcome, let's return it immediately. */
                                *state = UNIT_FILE_ENABLED;
                                return 1;
                        }

                        /* look for global enablement of user units */
                        if (scope == RUNTIME_SCOPE_USER && path_is_user_config_dir(*p)) {
                                *state = UNIT_FILE_ENABLED;
                                return 1;
                        }

                        r = path_is_runtime(lp, *p, /* check_parent= */ false);
                        if (r < 0)
                                return r;
                        if (r > 0)
                                enabled_in_runtime = true;
                        else if (enablement && path_is_vendor(lp, *p))
                                /* The vendor installed a .wants/, .requires/ or .upholds/ symlink below
                                 * /usr/, in a directory the [Install] section names. PID 1 acts on it like
                                 * on a symlink in /etc/, so the unit is enabled. A symlink or a mask in
                                 * /etc/ still overrides it. */
                                enabled_at_all = true;
                        else
                                /* The symlink is an alias, i.e. it gives the unit another name, a static
                                 * dependency the vendor installed, or a symlink in one of the remaining
                                 * directories, such as the one portable services are attached to. None of
                                 * those enables the unit, see below. */
                                aliased_at_all = true;

                } else if (same_name_link) {
                        if (path_equal(*p, lp->persistent_config))
                                same_name_link_config = true;
                        else {
                                r = path_is_runtime(lp, *p, /* check_parent= */ false);
                                if (r < 0)
                                        return r;
                                if (r > 0)
                                        same_name_link_runtime = true;
                        }
                }

                /* Check if next iteration will be "below" the unit file (either a regular file
                 * or a symlink), and hence should be ignored */
                if (!ignore_same_name && path_startswith(info->path, *p))
                        ignore_same_name = true;
        }

        if (enabled_in_runtime) {
                *state = UNIT_FILE_ENABLED_RUNTIME;
                return 1;
        }

        /* Enabled by the vendor rather than by the administrator. Report it as plain "enabled": that is what
         * it behaves like, and it remains overridable from /etc/, either by removing the dependency symlink
         * that shadows the vendor one or by masking it with a symlink to /dev/null. */
        if (enabled_at_all) {
                *state = UNIT_FILE_ENABLED;
                return 1;
        }

        /* Here's a special rule: if the unit we are looking for is an instance, and it symlinked in the search path
         * outside of runtime and configuration directory, then we consider it statically enabled. Note we do that only
         * for instance, not for regular names, as those are merely aliases, while instances explicitly instantiate
         * something, and hence are a much stronger concept. */
        if (aliased_at_all && unit_name_is_valid(info->name, UNIT_NAME_INSTANCE)) {
                *state = UNIT_FILE_STATIC;
                return 1;
        }

        /* Hmm, we didn't find it, but maybe we found the same name
         * link? */
        if (same_name_link_config) {
                *state = UNIT_FILE_LINKED;
                return 1;
        }
        if (same_name_link_runtime) {
                *state = UNIT_FILE_LINKED_RUNTIME;
                return 1;
        }

        return 0;
}

static void install_info_clear(InstallInfo *i) {
        if (!i)
                return;

        i->name = mfree(i->name);
        i->path = mfree(i->path);
        i->root = mfree(i->root);
        i->aliases = strv_free(i->aliases);
        i->wanted_by = strv_free(i->wanted_by);
        i->required_by = strv_free(i->required_by);
        i->upheld_by = strv_free(i->upheld_by);
        i->also = strv_free(i->also);
        i->default_instance = mfree(i->default_instance);
        i->symlink_target = mfree(i->symlink_target);
}

static InstallInfo* install_info_free(InstallInfo *i) {
        install_info_clear(i);
        return mfree(i);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(InstallInfo*, install_info_free);

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                install_info_hash_ops,
                char, string_hash_func, string_compare_func,
                InstallInfo, install_info_free);

static void install_context_done(InstallContext *ctx) {
        assert(ctx);

        ctx->will_process = ordered_hashmap_free(ctx->will_process);
        ctx->have_processed = ordered_hashmap_free(ctx->have_processed);
}

static InstallInfo *install_info_find(InstallContext *ctx, const char *name) {
        InstallInfo *i;

        i = ordered_hashmap_get(ctx->have_processed, name);
        if (i)
                return i;

        return ordered_hashmap_get(ctx->will_process, name);
}

static int install_info_may_process(
                const InstallInfo *i,
                const LookupPaths *lp,
                InstallChange **changes,
                size_t *n_changes) {
        assert(i);
        assert(lp);

        /* Checks whether the loaded unit file is one we should process, or is masked,
         * transient or generated and thus not subject to enable/disable operations. */

        if (i->install_mode == INSTALL_MODE_MASKED)
                return install_changes_add(changes, n_changes, -ERFKILL, i->path, /* source= */ NULL);
        if (path_is_generator(lp, i->path) ||
            path_is_transient(lp, i->path))
                return install_changes_add(changes, n_changes, -EADDRNOTAVAIL, i->path, /* source= */ NULL);

        return 0;
}

/**
 * Adds a new InstallInfo entry under name in the InstallContext.will_process
 * hashmap, or retrieves the existing one if already present.
 *
 * Returns negative on error, 0 if the unit was already known, 1 otherwise.
 */
static int install_info_add(
                InstallContext *ctx,
                const char *name,
                const char *path,
                const char *root,
                bool auxiliary,
                InstallInfo **ret) {

        _cleanup_free_ char *name_alloc = NULL;
        int r;

        assert(ctx);

        if (!name) {
                assert(path);

                r = path_extract_filename(path, &name_alloc);
                if (r < 0)
                        return r;

                name = name_alloc;
        }

        if (!unit_name_is_valid(name, UNIT_NAME_ANY))
                return -EINVAL;

        InstallInfo *i = install_info_find(ctx, name);
        if (i) {
                i->auxiliary = i->auxiliary && auxiliary;

                if (ret)
                        *ret = i;
                return 0;
        }

        _cleanup_(install_info_freep) InstallInfo *new_info = new(InstallInfo, 1);
        if (!new_info)
                return -ENOMEM;

        *new_info = (InstallInfo) {
                .install_mode = _INSTALL_MODE_INVALID,
                .auxiliary = auxiliary,
        };

        if (name_alloc)
                new_info->name = TAKE_PTR(name_alloc);
        else {
                new_info->name = strdup(name);
                if (!new_info->name)
                        return -ENOMEM;
        }

        r = strdup_to(&new_info->root, root);
        if (r < 0)
                return r;

        r = strdup_to(&new_info->path, path);
        if (r < 0)
                return r;

        r = ordered_hashmap_ensure_put(&ctx->will_process, &install_info_hash_ops, new_info->name, new_info);
        if (r < 0)
                return r;
        i = TAKE_PTR(new_info);

        if (ret)
                *ret = i;
        return 1;
}

static int config_parse_alias(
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

        UnitType type;

        assert(unit);
        assert(filename);
        assert(lvalue);
        assert(rvalue);

        type = unit_name_to_type(unit);
        if (!unit_type_may_alias(type))
                return log_syntax(unit, LOG_WARNING, filename, line, 0,
                                  "Alias= is not allowed for %s units, ignoring.",
                                  unit_type_to_string(type));

        return config_parse_strv(unit, filename, line, section, section_line,
                                 lvalue, ltype, rvalue, data, userdata);
}

static int config_parse_also(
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

        InstallInfo *info = ASSERT_PTR(userdata);
        InstallContext *ctx = ASSERT_PTR(data);
        int r;

        assert(unit);
        assert(filename);
        assert(lvalue);
        assert(rvalue);

        for (;;) {
                _cleanup_free_ char *word = NULL, *printed = NULL;

                r = extract_first_word(&rvalue, &word, /* separators= */ NULL, /* flags= */ 0);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                r = install_name_printf(ctx->scope, info, word, &printed);
                if (r < 0)
                        return log_syntax(unit, LOG_WARNING, filename, line, r,
                                          "Failed to resolve unit name in Also=\"%s\": %m", word);

                r = install_info_add(ctx, printed, /* path= */ NULL, info->root, /* auxiliary= */ true, /* ret= */ NULL);
                if (r < 0)
                        return r;

                r = strv_push(&info->also, printed);
                if (r < 0)
                        return r;

                printed = NULL;
        }

        return 0;
}

static int config_parse_default_instance(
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

        InstallContext *ctx = ASSERT_PTR(data);
        InstallInfo *info = ASSERT_PTR(userdata);
        _cleanup_free_ char *printed = NULL;
        int r;

        assert(unit);
        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (unit_name_is_valid(unit, UNIT_NAME_INSTANCE))
                /* When enabling an instance, we might be using a template unit file,
                 * but we should ignore DefaultInstance silently. */
                return 0;
        if (!unit_name_is_valid(unit, UNIT_NAME_TEMPLATE))
                return log_syntax(unit, LOG_WARNING, filename, line, 0,
                                  "DefaultInstance= only makes sense for template units, ignoring.");

        r = install_name_printf(ctx->scope, info, rvalue, &printed);
        if (r < 0)
                return log_syntax(unit, LOG_WARNING, filename, line, r,
                                  "Failed to resolve instance name in DefaultInstance=\"%s\": %m", rvalue);

        if (isempty(printed))
                printed = mfree(printed);

        if (printed && !unit_instance_is_valid(printed))
                return log_syntax(unit, LOG_WARNING, filename, line, SYNTHETIC_ERRNO(EINVAL),
                                  "Invalid DefaultInstance= value \"%s\".", printed);

        return free_and_replace(info->default_instance, printed);
}

static int unit_file_load(
                InstallContext *ctx,
                InstallInfo *info,
                const char *path,
                const char *root_dir,
                SearchFlags flags) {

        const ConfigTableItem items[] = {
                { "Install", "Alias",           config_parse_alias,            0, &info->aliases           },
                { "Install", "WantedBy",        config_parse_strv,             0, &info->wanted_by         },
                { "Install", "RequiredBy",      config_parse_strv,             0, &info->required_by       },
                { "Install", "UpheldBy",        config_parse_strv,             0, &info->upheld_by         },
                { "Install", "DefaultInstance", config_parse_default_instance, 0, info                     },
                { "Install", "Also",            config_parse_also,             0, ctx                      },
                {}
        };

        UnitType type;
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_close_ int fd = -EBADF;
        struct stat st;
        int r;

        assert(info);
        assert(path);

        if (!(flags & SEARCH_DROPIN)) {
                /* Loading or checking for the main unit file… */

                type = unit_name_to_type(info->name);
                if (type < 0)
                        return -EINVAL;
                if (unit_name_is_valid(info->name, UNIT_NAME_TEMPLATE|UNIT_NAME_INSTANCE) && !unit_type_may_template(type))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "%s: unit type %s cannot be templated, ignoring.", path, unit_type_to_string(type));

                if (!(flags & SEARCH_LOAD)) {
                        if (lstat(path, &st) < 0)
                                return -errno;

                        if (null_or_empty(&st))
                                info->install_mode = INSTALL_MODE_MASKED;
                        else if (S_ISREG(st.st_mode))
                                info->install_mode = INSTALL_MODE_REGULAR;
                        else if (S_ISLNK(st.st_mode))
                                return -ELOOP;
                        else if (S_ISDIR(st.st_mode))
                                return -EISDIR;
                        else
                                return -ENOTTY;

                        return 0;
                }

                fd = xopenat(AT_FDCWD, path, O_RDONLY|O_NOCTTY|O_NOFOLLOW);
                if (fd < 0)
                        return fd;
        } else {
                /* Operating on a drop-in file. If we aren't supposed to load the unit file drop-ins don't matter, let's hence shortcut this. */

                if (!(flags & SEARCH_LOAD))
                        return 0;

                fd = chase_and_open(path, root_dir, /* chase_flags= */ 0, O_RDONLY|O_NOCTTY, /* ret_path= */ NULL);
                if (fd < 0)
                        return fd;
        }

        if (fstat(fd, &st) < 0)
                return -errno;

        if (null_or_empty(&st)) {
                if ((flags & SEARCH_DROPIN) == 0)
                        info->install_mode = INSTALL_MODE_MASKED;

                return 0;
        }

        r = stat_verify_regular(&st);
        if (r < 0)
                return r;

        f = take_fdopen(&fd, "r");
        if (!f)
                return -errno;

        /* ctx is only needed if we actually load the file (it's referenced from items[] btw, in case you wonder.) */
        assert(ctx);

        r = config_parse(info->name, path, f,
                         "Install\0"
                         "-Unit\0"
                         "-Automount\0"
                         "-Device\0"
                         "-Mount\0"
                         "-Path\0"
                         "-Scope\0"
                         "-Service\0"
                         "-Slice\0"
                         "-Socket\0"
                         "-Swap\0"
                         "-Target\0"
                         "-Timer\0",
                         config_item_table_lookup, items,
                         /* flags= */ 0, info,
                         /* ret_stat= */ NULL);
        if (r < 0)
                return log_debug_errno(r, "Failed to parse \"%s\": %m", info->name);

        if ((flags & SEARCH_DROPIN) == 0)
                info->install_mode = INSTALL_MODE_REGULAR;

        return
                (int) strv_length(info->aliases) +
                (int) strv_length(info->wanted_by) +
                (int) strv_length(info->required_by) +
                (int) strv_length(info->upheld_by);
}

static int unit_file_load_or_readlink(
                InstallContext *ctx,
                InstallInfo *info,
                const char *path,
                const LookupPaths *lp,
                SearchFlags flags) {
        int r;

        r = unit_file_load(ctx, info, path, lp->root_dir, flags);
        if (r != -ELOOP || (flags & SEARCH_DROPIN))
                return r;

        /* This is a symlink, let's read and verify it. */
        r = unit_file_resolve_symlink(lp->root_dir, lp->search_path,
                                      /* dir= */ NULL, AT_FDCWD, path,
                                      /* resolve_destination_target= */ true, &info->symlink_target);
        if (r < 0)
                return r;
        bool outside_search_path = r > 0;

        r = null_or_empty_path_with_root(info->symlink_target, lp->root_dir);
        if (r < 0 && r != -ENOENT)
                return log_debug_errno(r, "Failed to stat %s: %m", info->symlink_target);
        if (r > 0)
                info->install_mode = INSTALL_MODE_MASKED;
        else if (outside_search_path)
                info->install_mode = INSTALL_MODE_LINKED;
        else
                info->install_mode = INSTALL_MODE_ALIAS;

        return 0;
}

static int unit_file_search(
                InstallContext *ctx,
                InstallInfo *info,
                const LookupPaths *lp,
                SearchFlags flags) {

        _cleanup_strv_free_ char **dirs = NULL, **files = NULL;
        _cleanup_free_ char *template = NULL;
        bool found_unit = false;
        int r, result;

        assert(info);
        assert(lp);

        /* Was this unit already loaded? */
        if (info->install_mode != _INSTALL_MODE_INVALID)
                return 0;

        if (info->path)
                return unit_file_load_or_readlink(ctx, info, info->path, lp, flags);

        assert(info->name);

        if (!FLAGS_SET(flags, SEARCH_IGNORE_TEMPLATE) && unit_name_is_valid(info->name, UNIT_NAME_INSTANCE)) {
                r = unit_name_template(info->name, &template);
                if (r < 0)
                        return r;
        }

        STRV_FOREACH(p, lp->search_path) {
                _cleanup_free_ char *path = NULL;

                path = path_join(*p, info->name);
                if (!path)
                        return -ENOMEM;

                r = unit_file_load_or_readlink(ctx, info, path, lp, flags);
                if (r >= 0) {
                        info->path = TAKE_PTR(path);
                        result = r;
                        found_unit = true;
                        break;
                } else if (!IN_SET(r, -ENOENT, -ENOTDIR, -EACCES))
                        return r;
        }

        if (!found_unit && template) {

                /* Unit file doesn't exist, however instance
                 * enablement was requested.  We will check if it is
                 * possible to load template unit file. */

                STRV_FOREACH(p, lp->search_path) {
                        _cleanup_free_ char *path = NULL;

                        path = path_join(*p, template);
                        if (!path)
                                return -ENOMEM;

                        r = unit_file_load_or_readlink(ctx, info, path, lp, flags);
                        if (r >= 0) {
                                info->path = TAKE_PTR(path);
                                result = r;
                                found_unit = true;
                                break;
                        } else if (!IN_SET(r, -ENOENT, -ENOTDIR, -EACCES))
                                return r;
                }
        }

        if (!found_unit)
                return log_debug_errno(SYNTHETIC_ERRNO(ENOENT),
                                       "Cannot find unit %s%s%s.",
                                       info->name, template ? " or " : "", strempty(template));

        if (info->install_mode == INSTALL_MODE_MASKED)
                return result;

        /* Search for drop-in directories */

        const char *dropin_dir_name = strjoina(info->name, ".d");
        const char *dropin_template_dir_name = template ? strjoina(template, ".d") : NULL;

        FOREACH_STRING(d, dropin_dir_name, dropin_template_dir_name) {
                char **search_path = ctx && ctx->cache ? hashmap_get(ctx->cache->dropin_dirs, d) : lp->search_path;

                STRV_FOREACH(p, search_path) {
                        char *path = path_join(*p, d);
                        if (!path)
                                return -ENOMEM;

                        r = strv_consume(&dirs, path);
                        if (r < 0)
                                return r;
                }
        }

        if (strv_isempty(dirs))
                return result;

        /* Load drop-in conf files */

        r = conf_files_list_strv(&files, ".conf", /* root= */ NULL, /* flags= */ 0, (const char**) dirs);
        if (r < 0)
                return log_debug_errno(r, "Failed to get list of conf files: %m");

        STRV_FOREACH(p, files) {
                r = unit_file_load_or_readlink(ctx, info, *p, lp, flags | SEARCH_DROPIN);
                if (r < 0)
                        return log_debug_errno(r, "Failed to load conf file \"%s\": %m", *p);
        }

        return result;
}

static int install_info_follow(
                InstallContext *ctx,
                InstallInfo *info,
                const LookupPaths *lp,
                SearchFlags flags,
                bool ignore_different_name) {

        assert(ctx);
        assert(info);

        if (!IN_SET(info->install_mode, INSTALL_MODE_ALIAS, INSTALL_MODE_LINKED))
                return -EINVAL;
        if (!info->symlink_target)
                return -EINVAL;

        /* If the basename doesn't match, the caller should add a complete new entry for this. */

        if (!ignore_different_name && !path_equal_filename(info->symlink_target, info->name))
                return -EXDEV;

        free_and_replace(info->path, info->symlink_target);
        info->install_mode = _INSTALL_MODE_INVALID;

        return unit_file_load_or_readlink(ctx, info, info->path, lp, flags);
}

/**
 * Search for the unit file. If the unit name is a symlink, follow the symlink to the
 * target, maybe more than once. Propagate the instance name if present.
 */
static int install_info_traverse(
                InstallContext *ctx,
                const LookupPaths *lp,
                InstallInfo *start,
                SearchFlags flags,
                InstallInfo **ret) {

        InstallInfo *i;
        unsigned k = 0;
        int r;

        assert(ctx);
        assert(lp);
        assert(start);

        r = unit_file_search(ctx, start, lp, flags);
        if (r < 0)
                return r;

        i = start;
        while (IN_SET(i->install_mode, INSTALL_MODE_ALIAS, INSTALL_MODE_LINKED)) {
                /* Follow the symlink */

                if (++k > UNIT_FILE_FOLLOW_SYMLINK_MAX)
                        return -ELOOP;

                if (!FLAGS_SET(flags, SEARCH_FOLLOW_CONFIG_SYMLINKS)) {
                        r = path_is_config(lp, i->path, /* check_parent= */ true);
                        if (r < 0)
                                return r;
                        if (r > 0)
                                return -ELOOP;
                }

                r = install_info_follow(ctx, i, lp, flags,
                                        /* If linked, don't look at the target name */
                                        /* ignore_different_name= */ i->install_mode == INSTALL_MODE_LINKED);
                if (r == -EXDEV && i->symlink_target) {
                        _cleanup_free_ char *target_name = NULL, *unit_instance = NULL;
                        const char *bn;

                        /* Target is an alias, create a new install info object and continue with that. */

                        r = path_extract_filename(i->symlink_target, &target_name);
                        if (r < 0)
                                return r;

                        if (unit_name_is_valid(i->name, UNIT_NAME_INSTANCE) &&
                            unit_name_is_valid(target_name, UNIT_NAME_TEMPLATE)) {

                                _cleanup_free_ char *instance = NULL;

                                r = unit_name_to_instance(i->name, &instance);
                                if (r < 0)
                                        return r;

                                r = unit_name_replace_instance(target_name, instance, &unit_instance);
                                if (r < 0)
                                        return r;

                                if (streq(unit_instance, i->name)) {
                                        /* We filled in the instance, and the target stayed the same? If so,
                                         * then let's honour the link as it is. */

                                        r = install_info_follow(ctx, i, lp, flags, /* ignore_different_name= */ true);
                                        if (r < 0)
                                                return r;

                                        continue;
                                }

                                bn = unit_instance;
                        } else
                                bn = target_name;

                        r = install_info_add(ctx, bn, /* path= */ NULL, lp->root_dir, /* auxiliary= */ false, &i);
                        if (r < 0)
                                return r;

                        /* Try again, with the new target we found. */
                        r = unit_file_search(ctx, i, lp, flags);
                        if (r == -ENOENT)
                                /* Translate error code to highlight this specific case */
                                return -ENOLINK;
                }
                if (r < 0)
                        return r;
        }

        if (ret)
                *ret = i;

        return 0;
}

/**
 * Call install_info_add() with name_or_path as the path (if name_or_path starts with "/")
 * or the name (otherwise). root_dir is prepended to the path.
 */
static int install_info_add_auto(
                InstallContext *ctx,
                const LookupPaths *lp,
                const char *name_or_path,
                InstallInfo **ret) {

        assert(ctx);
        assert(name_or_path);

        if (path_is_absolute(name_or_path)) {
                _cleanup_free_ char *pp = path_join(lp->root_dir, name_or_path);
                if (!pp)
                        return -ENOMEM;

                return install_info_add(ctx, /* name= */ NULL, pp, lp->root_dir, /* auxiliary= */ false, ret);
        } else
                return install_info_add(ctx, name_or_path, /* path= */ NULL, lp->root_dir, /* auxiliary= */ false, ret);
}

static int install_info_discover(
                InstallContext *ctx,
                const LookupPaths *lp,
                const char *name_or_path,
                SearchFlags flags,
                InstallInfo **ret,
                InstallChange **changes,
                size_t *n_changes) {

        InstallInfo *info;
        int r;

        assert(ctx);
        assert(lp);
        assert(name_or_path);

        r = install_info_add_auto(ctx, lp, name_or_path, &info);
        if (r >= 0)
                r = install_info_traverse(ctx, lp, info, flags, ret);

        if (r < 0)
                return install_changes_add(changes, n_changes, r, name_or_path, /* source= */ NULL);

        return r;
}

static void vendor_symlinks_done(VendorSymlinks *v) {
        assert(v);

        v->units = hashmap_free(v->units);
        v->own_names = set_free(v->own_names);
        install_context_done(&v->loaded);
}

static int install_info_collect_vendor_symlinks(
                const LookupPaths *lp,
                InstallInfo *info,
                UnitFileFlags file_flags,
                VendorSymlinks *vendor) {

        InstallInfo *loaded = info;
        int r;

        assert(lp);
        assert(info);
        assert(vendor);

        /* Loading rules in the removal context would add Also= units after their preset policies were
         * applied. A separate context keeps Also= units out of the removal set. */
        if (!install_info_has_rules(info)) {
                r = install_info_discover(&vendor->loaded, lp, info->name, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                          &loaded, /* changes= */ NULL, /* n_changes= */ NULL);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        /* Without the [Install] section no dependency symlink counts as enablement and no
                         * name is recorded, so disabling keeps all symlinks of the unit. */
                        log_debug_errno(r, "Failed to load %s, keeping its symlinks in the vendor directories: %m",
                                        info->name);
                        loaded = info;
                }
        }

        r = hashmap_ensure_put(&vendor->units, &string_hash_ops, info->name, loaded);
        if (r < 0 && r != -EEXIST)
                return r;

        /* Removing a vendor alias changes unit name resolution even when the preset only disables
         * automatic activation. Presets therefore leave alias names installed. */
        if (FLAGS_SET(file_flags, UNIT_FILE_APPLYING_PRESET))
                return 0;

        if (loaded->path) {
                r = in_search_path(lp, loaded->path);
                if (r < 0)
                        return r;
                if (r == 0) {
                        r = set_put_strdup(&vendor->own_names, loaded->name);
                        if (r < 0)
                                return r;
                }
        }

        STRV_FOREACH(a, loaded->aliases) {
                _cleanup_free_ char *dst = NULL;

                /* A name we can't resolve isn't recorded, so the symlink with that name stays. */
                r = install_name_printf(vendor->loaded.scope, loaded, *a, &dst);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_debug_errno(r, "Failed to resolve specifiers in '%s', keeping the symlink: %m", *a);
                        continue;
                }

                r = set_put_strdup(&vendor->own_names, dst);
                if (r < 0)
                        return r;
        }

        return 0;
}

static bool install_changes_have_error(const InstallChange *changes, size_t n_changes, const char *path) {
        FOREACH_ARRAY(change, changes, n_changes)
                if (change->type < 0 && path_equal(change->path, path))
                        return true;

        return false;
}

/* A vendor can only enable a unit later through a symlink below /usr/ if it supplies the unit file. */
static int install_info_is_vendor_supplied(const InstallInfo *info, const LookupPaths *lp) {
        _cleanup_free_ char *template = NULL;
        int r;

        assert(info);
        assert(lp);

        if (unit_name_is_valid(info->name, UNIT_NAME_INSTANCE)) {
                r = unit_name_template(info->name, &template);
                if (r < 0)
                        return r;
        }

        STRV_FOREACH(p, lp->search_path) {
                if (!path_is_vendor(lp, *p))
                        continue;

                FOREACH_STRING(name, info->name, template) {
                        _cleanup_free_ char *path = NULL;

                        path = path_join(*p, name);
                        if (!path)
                                return -ENOMEM;

                        if (faccessat(AT_FDCWD, path, F_OK, AT_SYMLINK_NOFOLLOW) >= 0)
                                return true;
                        if (errno != ENOENT)
                                log_debug_errno(errno, "Failed to check for '%s', ignoring: %m", path);
                }
        }

        return false;
}

/* Returns > 0 if the entry that PID 1 uses for dir/entry is a symlink in a directory other than
 * config_path, i.e. if something other than config_path enables the unit through this entry. */
static int dependency_entry_is_used_elsewhere(
                const LookupPaths *lp,
                const char *config_path,
                const char *dir,
                const char *entry) {

        _cleanup_strv_free_ char **search_path = NULL;
        _cleanup_free_ char *unit = NULL, *winner = NULL;
        const char *suffix;
        int r;

        assert(lp);
        assert(config_path);
        assert(dir);
        assert(entry);

        STRV_FOREACH(p, lp->search_path)
                if (!path_equal(*p, config_path)) {
                        r = strv_extend(&search_path, *p);
                        if (r < 0)
                                return r;
                }

        suffix = ASSERT_PTR(dependency_dir_suffix(dir));
        unit = strndup(dir, suffix - dir);
        if (!unit)
                return -ENOMEM;

        r = unit_file_find_dropin_entry(lp->root_dir, search_path, suffix, unit, /* aliases= */ NULL, entry,
                                        /* ret_lookup_path= */ NULL, &winner);
        if (r <= 0)
                return r;

        return dependency_entry_is_symlink(lp, winner);
}

static int install_info_mask_install_rule(
                const LookupPaths *lp,
                const char *config_path,
                const char *dir,
                const char *entry,
                bool dry_run,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_free_ char *path = NULL;
        int r;

        assert(lp);
        assert(config_path);
        assert(dir);
        assert(entry);
        assert(changes);
        assert(n_changes);

        path = path_join(config_path, dir, entry);
        if (!path)
                return -ENOMEM;

        /* Replacing an entry that disable failed to remove would hide the failure. */
        if (install_changes_have_error(*changes, *n_changes, path))
                return 0;

        /* Masking an entry that another directory enables the unit with would turn the unit off, for
         * example after "systemctl enable --runtime" or for a symlink a generator created. A vendor
         * symlink is masked by install_info_mask_dependencies() instead. */
        r = dependency_entry_is_used_elsewhere(lp, config_path, dir, entry);
        if (r == -ENOMEM)
                return r;
        if (r < 0)
                log_debug_errno(r, "Failed to look up '%s/%s', not masking it: %m", dir, entry);
        if (r != 0)
                return 0;

        /* The unit is disabled whether or not the mask can be created, so a failure is not an error. */
        r = mask_dependency(lp, path, dry_run);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                log_debug_errno(r, "Failed to mask '%s', ignoring: %m", path);
                return 0;
        }
        if (r == 0)
                return 0;

        return install_changes_add(changes, n_changes, INSTALL_CHANGE_MASK_DEPENDENCY, path, /* source= */ NULL);
}

/* Loading an instance ignores DefaultInstance=, so we load the template to find it. */
static int template_default_instance(RuntimeScope scope, const LookupPaths *lp, const char *name, char **ret) {
        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        _cleanup_free_ char *template = NULL;
        InstallInfo *info, *target;
        int r;

        assert(lp);
        assert(name);
        assert(ret);

        r = unit_name_template(name, &template);
        if (r < 0)
                return r;

        r = install_info_add_auto(&ctx, lp, template, &info);
        if (r >= 0)
                r = install_info_traverse(&ctx, lp, info, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS, &target);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                log_debug_errno(r, "Failed to load %s, assuming it has no DefaultInstance=: %m", template);
                *ret = NULL;
                return 0;
        }

        return strdup_to(ret, target->default_instance);
}

/* The vendor might enable the unit later with a symlink below /usr/. Mask every entry that enabling the
 * unit with its current [Install] section would create, so that the administrator's choice stays. A
 * vendor does not install symlinks for local instance names such as the name of a container, so of the
 * instances only the DefaultInstance= of a template is masked. */
static int install_info_mask_install_rules(
                RuntimeScope scope,
                const InstallInfo *info,
                const LookupPaths *lp,
                const char *config_path,
                bool dry_run,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_free_ char *instance = NULL;
        const char *name = info->name;
        UnitNameFlags valid_dst_type = UNIT_NAME_ANY;
        int r;

        assert(info);
        assert(lp);
        assert(config_path);
        assert(changes);
        assert(n_changes);

        if (unit_name_is_valid(info->name, UNIT_NAME_INSTANCE)) {
                _cleanup_free_ char *default_instance = NULL;

                r = unit_name_to_instance(info->name, &instance);
                if (r < 0)
                        return r;

                r = template_default_instance(scope, lp, info->name, &default_instance);
                if (r < 0)
                        return r;

                if (!streq_ptr(instance, default_instance))
                        return 0;

        } else if (unit_name_is_valid(info->name, UNIT_NAME_TEMPLATE)) {
                if (info->default_instance) {
                        r = unit_name_replace_instance(info->name, info->default_instance, &instance);
                        if (r == -ENOMEM)
                                return r;
                        if (r < 0) {
                                log_debug_errno(r, "Failed to build the default instance of %s, not masking its rules: %m",
                                                info->name);
                                return 0;
                        }

                        name = instance;
                } else
                        /* Like install_info_symlink_wants(): a template without DefaultInstance= can only be
                         * a dependency of another template or of an instance. */
                        valid_dst_type = UNIT_NAME_INSTANCE | UNIT_NAME_TEMPLATE;
        }

        const struct {
                char **targets;
                const char *suffix;
        } rules[] = {
                { info->wanted_by,   ".wants"    },
                { info->required_by, ".requires" },
                { info->upheld_by,   ".upholds"  },
        };

        FOREACH_ELEMENT(rule, rules)
                STRV_FOREACH(target, rule->targets) {
                        _cleanup_free_ char *dst = NULL, *dir = NULL;

                        r = install_name_printf(scope, info, *target, &dst);
                        if (r == -ENOMEM)
                                return r;
                        if (r < 0 || !unit_name_is_valid(dst, valid_dst_type))
                                continue;

                        dir = strjoin(dst, rule->suffix);
                        if (!dir)
                                return -ENOMEM;

                        r = install_info_mask_install_rule(lp, config_path, dir, name, dry_run, changes, n_changes);
                        if (r < 0)
                                return r;
                }

        return 0;
}

static int install_context_mask_dependencies(
                InstallContext *ctx,
                const LookupPaths *lp,
                const char *config_path,
                bool dry_run,
                bool mask_install_rules,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_strv_free_ char **vendor_search_path = NULL;
        InstallInfo *i;
        int r, ret = 0;

        assert(ctx);
        assert(lp);
        assert(config_path);

        if (path_is_vendor(lp, config_path))
                return 0;

        if (ordered_hashmap_isempty(ctx->have_processed))
                return 0;

        STRV_FOREACH(p, lp->search_path)
                if (path_is_vendor(lp, *p)) {
                        r = strv_extend(&vendor_search_path, *p);
                        if (r < 0)
                                return r;
                }

        if (strv_isempty(vendor_search_path))
                return 0;

        ORDERED_HASHMAP_FOREACH(i, ctx->have_processed) {
                if (i->install_mode != INSTALL_MODE_REGULAR)
                        continue;

                RET_GATHER(ret, install_info_mask_dependencies(ctx->scope, i, lp, vendor_search_path, config_path,
                                                               dry_run, changes, n_changes));

                if (!mask_install_rules)
                        continue;

                r = install_info_is_vendor_supplied(i, lp);
                if (r < 0)
                        return r;
                if (r == 0)
                        continue;

                r = install_info_mask_install_rules(ctx->scope, i, lp, config_path, dry_run, changes, n_changes);
                if (r < 0)
                        return r;
        }

        return ret;
}

/* Drops the dependency masks that disabling the units in ctx created. Creating a symlink replaces the mask
 * at the same path. Disabling a template masks every instance the vendor installed a symlink for, and
 * enabling the template only creates the symlink of its default instance, so the masks of the other
 * instances are removed here. */
static int install_context_unmask_dependencies(
                InstallContext *ctx,
                const LookupPaths *lp,
                const char *config_path,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_strv_free_ char **symlinks = NULL;
        InstallInfo *i;
        int r, ret = 0;

        assert(ctx);
        assert(lp);
        assert(config_path);

        /* Called after install_context_apply(), which is what discovers the Also= units and moves everything
         * into have_processed, or by revert_dependency_masks(), which moves the units into have_processed
         * itself. No dry run parameter unlike the masking side: nothing on the enabling path implements one,
         * see create_symlink(), and honouring it here alone would make a dry run that is asked for anyway do
         * half the work. */

        if (ordered_hashmap_isempty(ctx->have_processed))
                return 0;

        r = dependency_symlinks_list(config_path, lp->root_dir, /* follow_symlinks= */ true, &symlinks);
        if (r < 0)
                return r;

        ORDERED_HASHMAP_FOREACH(i, ctx->have_processed) {
                if (i->install_mode != INSTALL_MODE_REGULAR)
                        continue;

                STRV_FOREACH(symlink, symlinks) {
                        _cleanup_free_ char *dir_path = NULL, *dir = NULL, *entry = NULL, *resolved = NULL;

                        r = path_extract_filename(*symlink, &entry);
                        if (r < 0)
                                return r;

                        r = dependency_name_matches(i, entry);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                continue;

                        /* Disabling never creates a mask in a directory the [Install] section does not
                         * name, so a mask there is the administrator's and stays. */
                        r = path_extract_directory(*symlink, &dir_path);
                        if (r < 0)
                                return r;

                        r = path_extract_filename(dir_path, &dir);
                        if (r < 0)
                                return r;

                        r = dependency_is_enablement(ctx->scope, i, dir, entry);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                continue;

                        r = path_is_mask(lp, *symlink);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                continue;

                        r = chase(*symlink, lp->root_dir, CHASE_NOFOLLOW, &resolved, /* ret_fd= */ NULL);
                        if (r == -ENOENT)
                                continue;
                        if (r < 0)
                                return r;

                        if (unlink(resolved) < 0 && errno != ENOENT) {
                                RET_GATHER(ret, install_changes_add(changes, n_changes, -errno, resolved, /* source= */ NULL));
                                continue;
                        }

                        if (path_startswith(resolved, config_path))
                                (void) rmdir_parents(resolved, config_path);

                        RET_GATHER(ret, install_changes_add(changes, n_changes,
                                                            INSTALL_CHANGE_UNMASK_DEPENDENCY, resolved, /* source= */ NULL));
                }
        }

        return ret;
}

/* PID 1 uses only the entry with the highest priority for each name in the dependency directories of a unit.
 * A mask in /etc/ therefore hides a symlink with the same name in /run/, and that symlink has no effect.
 * Disabling a unit hides vendor symlinks on purpose, so we don't report them. The report only adds warnings
 * after the operation finished. A failed lookup therefore skips the entry instead of failing the operation. */
static int install_context_report_shadowed(
                InstallContext *ctx,
                const LookupPaths *lp,
                InstallChange **changes,
                size_t *n_changes) {

        InstallInfo *i;
        int r;

        assert(ctx);
        assert(lp);

        if (ordered_hashmap_isempty(ctx->have_processed))
                return 0;

        STRV_FOREACH(p, lp->search_path) {
                _cleanup_strv_free_ char **symlinks = NULL;

                if (path_is_vendor(lp, *p))
                        continue;

                r = dependency_symlinks_list(*p, lp->root_dir, /* follow_symlinks= */ true, &symlinks);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_debug_errno(r, "Failed to list dependency symlinks in '%s', ignoring: %m", *p);
                        continue;
                }

                STRV_FOREACH(symlink, symlinks) {
                        _cleanup_free_ char *dir_path = NULL, *dir = NULL, *entry = NULL, *unit = NULL,
                                *winner = NULL;
                        bool matches = false;

                        r = path_extract_filename(*symlink, &entry);
                        if (r < 0)
                                return r;

                        r = path_extract_directory(*symlink, &dir_path);
                        if (r < 0)
                                return r;

                        r = path_extract_filename(dir_path, &dir);
                        if (r < 0)
                                return r;

                        ORDERED_HASHMAP_FOREACH(i, ctx->have_processed) {
                                if (i->install_mode != INSTALL_MODE_REGULAR)
                                        continue;

                                r = dependency_name_matches(i, entry);
                                if (r < 0)
                                        return r;
                                if (r == 0)
                                        continue;

                                r = dependency_is_enablement(ctx->scope, i, dir, entry);
                                if (r < 0)
                                        return r;
                                if (r > 0) {
                                        matches = true;
                                        break;
                                }
                        }
                        if (!matches)
                                continue;

                        r = dependency_entry_is_symlink(lp, *symlink);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                continue;

                        r = dependency_entry_is_used(lp, lp->search_path, dir_path, entry);
                        if (r == -ENOMEM)
                                return r;
                        if (r < 0)
                                log_debug_errno(r, "Failed to look up '%s', ignoring: %m", *symlink);
                        if (r != 0)
                                continue;

                        const char *suffix = ASSERT_PTR(dependency_dir_suffix(dir));
                        unit = strndup(dir, suffix - dir);
                        if (!unit)
                                return -ENOMEM;

                        r = unit_file_find_dropin_entry(lp->root_dir, lp->search_path, suffix, unit,
                                                        /* aliases= */ NULL, entry, /* ret_lookup_path= */ NULL,
                                                        &winner);
                        if (r == -ENOMEM)
                                return r;
                        if (r < 0)
                                log_debug_errno(r, "Failed to look up the entry that hides '%s', ignoring: %m", *symlink);
                        if (r <= 0)
                                continue;

                        r = install_changes_add(changes, n_changes, INSTALL_CHANGE_SHADOWED, *symlink, winner);
                        if (r < 0)
                                return r;
                }
        }

        return 0;
}

static int install_info_discover_and_check(
                InstallContext *ctx,
                const LookupPaths *lp,
                const char *name_or_path,
                SearchFlags flags,
                InstallInfo **ret,
                InstallChange **changes,
                size_t *n_changes) {

        int r;

        POINTER_MAY_BE_NULL(ret);

        r = install_info_discover(ctx, lp, name_or_path, flags, ret, changes, n_changes);
        if (r < 0)
                return r;

        return install_info_may_process(ret ? *ret : NULL, lp, changes, n_changes);
}

int unit_file_verify_alias(
                const InstallInfo *info,
                const char *dst,
                char **ret_dst,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_free_ char *dst_updated = NULL;
        int r;

        assert(ret_dst);

        /* Verify that dst is a valid either a valid alias or a valid .wants/.requires symlink for the target
         * unit *i. Return negative on error or if not compatible, zero on success.
         *
         * ret_dst is set in cases where "instance propagation" happens, i.e. when the instance part is
         * inserted into dst. It is not normally set, even on success, so that the caller can easily
         * distinguish the case where instance propagation occurred.
         *
         * Returns:
         * -EXDEV when the alias doesn't match the unit,
         * -EUCLEAN when the name is invalid,
         * -ELOOP when the alias it to the unit itself.
         */

        const char *path_alias = strrchr(dst, '/');
        if (path_alias) {
                /* This branch covers legacy Alias= function of creating .wants and .requires symlinks. */
                _cleanup_free_ char *dir = NULL;
                char *p;

                path_alias++; /* skip over slash */

                r = path_extract_directory(dst, &dir);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract parent directory from '%s': %m", dst);

                p = endswith(dir, ".wants");
                if (!p)
                        p = endswith(dir, ".requires");
                if (!p) {
                        r = install_changes_add(changes, n_changes, -EXDEV, dst, /* source= */ NULL);
                        if (r != -EXDEV)
                                return r;

                        return log_debug_errno(SYNTHETIC_ERRNO(EXDEV), "Invalid path \"%s\" in alias.", dir);
                }

                *p = '\0'; /* dir should now be a unit name */

                UnitNameFlags type = unit_name_classify(dir);
                if (type < 0) {
                        r = install_changes_add(changes, n_changes, -EXDEV, dst, /* source= */ NULL);
                        if (r != -EXDEV)
                                return r;
                        return log_debug_errno(SYNTHETIC_ERRNO(EXDEV),
                                               "Invalid unit name component \"%s\" in alias.", dir);
                }

                const bool instance_propagation = type == UNIT_NAME_TEMPLATE;

                /* That's the name we want to use for verification. */
                r = unit_symlink_name_compatible(path_alias, info->name, instance_propagation);
                if (r < 0)
                        return log_error_errno(r, "Failed to verify alias validity: %m");
                if (r == 0) {
                        r = install_changes_add(changes, n_changes, -EXDEV, dst, info->name);
                        if (r != -EXDEV)
                                return r;

                        return log_debug_errno(SYNTHETIC_ERRNO(EXDEV),
                                               "Invalid unit \"%s\" symlink \"%s\".",
                                               info->name, dst);
                }

        } else {
                /* If the symlink target has an instance set and the symlink source doesn't, we "propagate
                 * the instance", i.e. instantiate the symlink source with the target instance. */
                if (unit_name_is_valid(dst, UNIT_NAME_TEMPLATE)) {
                        _cleanup_free_ char *inst = NULL;

                        UnitNameFlags type = unit_name_to_instance(info->name, &inst);
                        if (type < 0) {
                                r = install_changes_add(changes, n_changes, -EUCLEAN, info->name, /* source= */ NULL);
                                if (r != -EUCLEAN)
                                        return r;
                                return log_debug_errno(type, "Failed to extract instance name from \"%s\": %m", info->name);
                        }

                        if (type == UNIT_NAME_INSTANCE) {
                                r = unit_name_replace_instance(dst, inst, &dst_updated);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to build unit name from %s+%s: %m",
                                                               dst, inst);
                        }
                }

                r = unit_validate_alias_symlink_or_warn(LOG_DEBUG, dst_updated ?: dst, info->name);
                if (r == -ELOOP)  /* -ELOOP means self-alias, which we (quietly) ignore */
                        return r;
                if (r < 0)
                        return install_changes_add(changes, n_changes,
                                                   r == -EINVAL ? -EXDEV : r,
                                                   dst_updated ?: dst,
                                                   info->name);
        }

        *ret_dst = TAKE_PTR(dst_updated);
        return 0;
}

/* This function checks whether the vendor already provides the Alias= symlink rel, in which case presetting
 * does not need to create it in config_path. Unit files are looked up by name in search path order. A
 * symlink in config_path therefore only takes precedence over the directories below config_path, and there
 * the first entry found is used. Only a vendor supplied entry is accepted. An entry in /run/ or from a
 * generator is removed again on reboot. An entry below /usr/local/ belongs to the administrator. The name
 * of an alias does not identify its unit, so the entry also has to point at unit. */
static int alias_provided_below(
                const LookupPaths *lp,
                const char *config_path,
                const char *rel,
                const InstallInfo *info) {

        bool below = false;
        int r;

        assert(lp);
        assert(config_path);
        assert(rel);
        assert(info);

        STRV_FOREACH(p, lp->search_path) {
                _cleanup_free_ char *path = NULL, *entry = NULL, *dest = NULL, *resolved = NULL;
                struct stat st;

                if (!below) {
                        below = path_equal(*p, config_path);
                        if (!below)
                                continue;
                }

                path = path_join(*p, rel);
                if (!path)
                        return -ENOMEM;

                r = chase_and_stat(path, lp->root_dir, CHASE_NOFOLLOW, &entry, &st);
                if (r < 0) {
                        if (IN_SET(r, -ENOENT, -ENOTDIR))
                                continue;
                        if (r == -ENOMEM)
                                return r;

                        /* Anything we cannot look at falls back on writing our own symlink. A redundant one
                         * is harmless, while wrongly skipping it would leave the unit off, and aborting here
                         * would leave the preset applied by halves. */
                        log_debug_errno(r, "Failed to look at '%s', not skipping the symlink: %m", path);
                        return false;
                }

                if (path_equal(*p, config_path))
                        return false;

                r = path_is_mask(lp, entry);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_debug_errno(r, "Failed to check whether '%s' is masked, not skipping the symlink: %m", path);
                        return false;
                }
                if (r > 0)
                        return false;

                /* Only what the vendor provides counts, not what an administrator put below /usr/local/. */
                if (!S_ISLNK(st.st_mode) || !path_is_vendor(lp, *p) || path_is_usr_local(lp, *p))
                        return false;

                r = readlink_malloc(entry, &dest);
                if (r < 0) {
                        log_debug_errno(r, "Failed to read '%s', not skipping the symlink: %m", path);
                        return false;
                }

                r = unit_symlink_name_compatible(info->name, last_path_component(dest), /* instance_propagation= */ true);
                if (r <= 0)
                        return r;

                r = chase(entry, lp->root_dir, /* flags= */ 0, &resolved, /* ret_fd= */ NULL);
                if (r == -ENOMEM)
                        return r;
                if (r < 0)
                        return false;

                return path_equal_or_inode_same(resolved, info->path, /* flags= */ 0);
        }

        return false;
}

static int install_info_symlink_alias(
                RuntimeScope scope,
                UnitFileFlags file_flags,
                InstallInfo *info,
                const LookupPaths *lp,
                const char *config_path,
                bool force,
                InstallChange **changes,
                size_t *n_changes) {

        int r, ret = 0;

        assert(info);
        assert(lp);
        assert(config_path);

        STRV_FOREACH(s, info->aliases) {
                _cleanup_free_ char *alias_path = NULL, *alias_target = NULL, *dst = NULL, *dst_updated = NULL;

                r = install_name_printf(scope, info, *s, &dst);
                if (r < 0) {
                        RET_GATHER(ret, install_changes_add(changes, n_changes, r, *s, /* source= */ NULL));
                        continue;
                }

                r = unit_file_verify_alias(info, dst, &dst_updated, changes, n_changes);
                if (r < 0) {
                        if (r != -ELOOP)
                                RET_GATHER(ret, r);
                        continue;
                }

                if (FLAGS_SET(file_flags, UNIT_FILE_APPLYING_PRESET)) {
                        r = alias_provided_below(lp, config_path, dst_updated ?: dst, info);
                        if (r < 0)
                                return r;
                        if (r > 0) {
                                log_debug("Alias %s already provided below %s, not creating it.",
                                          dst_updated ?: dst, config_path);

                                /* A skipped symlink still counts as install information for the caller. */
                                if (ret >= 0)
                                        ret = 1;

                                continue;
                        }
                }

                alias_path = path_make_absolute(dst_updated ?: dst, config_path);
                if (!alias_path)
                        return -ENOMEM;

                r = in_search_path(lp, info->path);
                if (r < 0)
                        return r;
                if (r == 0) {
                        /* The unit path itself is outside of the search path. To
                         * correctly apply the alias, we need the alias symlink to
                         * point to the symlink that was created in the search path. */
                        alias_target = path_join(config_path, info->name);
                        if (!alias_target)
                                return -ENOMEM;
                }

                bool replace;
                r = chase(alias_path, lp->root_dir, CHASE_NONEXISTENT, /* ret_path= */ NULL, /* ret_fd= */ NULL);
                if (r < 0 && r != -ENOENT) {
                        RET_GATHER(ret, r);
                        continue;
                }
                replace = r == 0; /* symlink target does not exist? */

                /* Disabling the unit masks a vendor symlink for an alias in a dependency directory. Enabling
                 * the unit replaces that mask, like it replaces the masks of WantedBy=. A mask of a plain
                 * alias name masks another unit, so enabling the unit keeps that mask. */
                if (!replace && !FLAGS_SET(file_flags, UNIT_FILE_VENDOR) && strchr(dst, '/')) {
                        r = path_is_mask(lp, alias_path);
                        if (r < 0) {
                                RET_GATHER(ret, r);
                                continue;
                        }
                        if (r > 0)
                                replace = true;
                }

                r = create_symlink(lp, alias_target ?: info->path, alias_path, force || replace, changes, n_changes);
                if (r == -EEXIST && FLAGS_SET(file_flags, UNIT_FILE_IGNORE_AUXILIARY_FAILURE))
                        /* We cannot realize the alias because a conflicting alias exists.
                         * Do not propagate this as error. */
                        continue;
                if (r != 0 && ret >= 0)
                        ret = r;
        }

        return ret;
}

/* This function checks whether the vendor already provides the dependency symlink rel, in which case
 * presetting does not need to create it in config_path. A symlink in config_path only takes precedence over
 * the directories below config_path. Only a vendor supplied entry is accepted. An entry in /run/ or from a
 * generator is removed again on reboot. An entry below /usr/local/ belongs to the administrator. */
static int dependency_provided_below(
                const LookupPaths *lp,
                const char *config_path,
                const char *rel) {

        _cleanup_free_ char *dir = NULL, *entry = NULL, *unit = NULL, *winner = NULL,
                *search_path = NULL, *path = NULL, *resolved = NULL;
        char **below = NULL;
        const char *suffix;
        int r;

        assert(lp);
        assert(config_path);
        assert(rel);

        path = path_join(config_path, rel);
        if (!path)
                return -ENOMEM;
        r = chase(path, lp->root_dir, CHASE_NOFOLLOW, &resolved, /* ret_fd= */ NULL);
        if (r == -ENOMEM)
                return r;
        if (r >= 0) {
                r = path_is_mask(lp, resolved);
                if (r <= 0)
                        return r;
        } else if (r != -ENOENT)
                return false;

        STRV_FOREACH(p, lp->search_path)
                if (path_equal(*p, config_path)) {
                        below = p + 1;
                        break;
                }

        r = path_split_prefix_filename(rel, &dir, &entry);
        if (r < 0)
                return r;

        suffix = dependency_dir_suffix(dir);
        if (!suffix)
                return false;

        unit = strndup(dir, suffix - dir);
        if (!unit)
                return -ENOMEM;

        /* If a lookup fails, presetting writes its own symlink. A redundant symlink is harmless. Wrongly
         * skipping the symlink would leave the unit disabled. Returning the error would stop the preset
         * after only some of the units were changed. */
        r = unit_file_find_dropin_entry(lp->root_dir, below, suffix, unit, /* aliases= */ NULL, entry,
                                        &search_path, &winner);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                log_debug_errno(r, "Failed to look up '%s' below '%s', not skipping the symlink: %m",
                                rel, config_path);
                return false;
        }
        if (r == 0)
                return false;

        r = dependency_entry_is_symlink(lp, winner);
        if (r <= 0)
                return r;

        /* Only what the vendor provides counts, not what an administrator put below /usr/local/. */
        return path_is_vendor(lp, search_path) && !path_is_usr_local(lp, search_path);
}

static int install_info_symlink_wants(
                RuntimeScope scope,
                UnitFileFlags file_flags,
                InstallInfo *info,
                const LookupPaths *lp,
                const char *config_path,
                char **list,
                const char *suffix,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_info_clear) InstallInfo instance = {
                .install_mode = _INSTALL_MODE_INVALID,
        };

        UnitNameFlags valid_dst_type = UNIT_NAME_ANY;
        const char *n;
        int r, q;

        assert(info);
        assert(lp);
        assert(config_path);

        if (strv_isempty(list))
                return 0;

        if (unit_name_is_valid(info->name, UNIT_NAME_PLAIN | UNIT_NAME_INSTANCE))
                /* Not a template unit. Use the name directly. */
                n = info->name;

        else if (info->default_instance) {
                /* If this is a template, and we have a default instance, use it. */

                r = unit_name_replace_instance(info->name, info->default_instance, &instance.name);
                if (r < 0)
                        return r;

                r = unit_file_search(/* ctx= */ NULL, &instance, lp, SEARCH_FOLLOW_CONFIG_SYMLINKS);
                if (r < 0)
                        return r;

                if (instance.install_mode == INSTALL_MODE_MASKED)
                        return install_changes_add(changes, n_changes, -ERFKILL, instance.path, /* source= */ NULL);

                n = instance.name;

        } else {
                /* We have a template, but no instance yet. When used with an instantiated unit, we will get
                 * the instance from that unit. Cannot be used with non-instance units. */

                valid_dst_type = UNIT_NAME_INSTANCE | UNIT_NAME_TEMPLATE;
                n = info->name;
        }

        r = 0;
        STRV_FOREACH(s, list) {
                _cleanup_free_ char *path = NULL, *dst = NULL;

                q = install_name_printf(scope, info, *s, &dst);
                if (q < 0) {
                        RET_GATHER(r, install_changes_add(changes, n_changes, q, *s, /* source= */ NULL));
                        continue;
                }

                if (!unit_name_is_valid(dst, valid_dst_type)) {
                        /* Generate a proper error here: EUCLEAN if the name is generally bad, EIDRM if the
                         * template status doesn't match. If we are doing presets don't bother reporting the
                         * error. This also covers cases like 'systemctl preset serial-getty@.service', which
                         * has no DefaultInstance, so there is nothing we can do. At the same time,
                         * 'systemctl enable serial-getty@.service' should fail, the user should specify an
                         * instance like in 'systemctl enable serial-getty@ttyS0.service'.
                         */
                        if (FLAGS_SET(file_flags, UNIT_FILE_IGNORE_AUXILIARY_FAILURE))
                                continue;

                        if (unit_name_is_valid(dst, UNIT_NAME_ANY))
                                RET_GATHER(r, install_changes_add(changes, n_changes, -EIDRM, dst, n));
                        else
                                RET_GATHER(r, install_changes_add(changes, n_changes, -EUCLEAN, dst, /* source= */ NULL));

                        continue;
                }

                _cleanup_free_ char *rel = strjoin(dst, suffix, n);
                if (!rel)
                        return -ENOMEM;

                /* Presets do not record an administrator override when vendor enablement already matches
                 * the policy. Explicit enablement must remain recorded if a later image removes the link. */
                if (FLAGS_SET(file_flags, UNIT_FILE_APPLYING_PRESET)) {
                        q = dependency_provided_below(lp, config_path, rel);
                        if (q < 0)
                                return q;
                        if (q > 0) {
                                log_debug("Dependency %s already provided below %s, not creating it.",
                                          rel, config_path);

                                /* A skipped symlink still counts as install information for the caller. */
                                if (r >= 0)
                                        r = 1;

                                continue;
                        }
                }

                path = path_join(config_path, rel);
                if (!path)
                        return -ENOMEM;

                q = create_symlink(lp, info->path, path, /* force= */ true, changes, n_changes);
                if (q != 0 && r >= 0)
                        r = q;

                if (unit_file_exists(scope, lp, dst) == 0) {
                        q = install_changes_add(changes, n_changes, INSTALL_CHANGE_DESTINATION_NOT_PRESENT, dst, info->path);
                        if (q < 0)
                                return q;
                }
        }

        return r;
}

static int install_info_symlink_link(
                InstallInfo *info,
                const LookupPaths *lp,
                const char *config_path,
                bool force,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_free_ char *path = NULL;
        int r;

        assert(info);
        assert(lp);
        assert(config_path);
        assert(info->path);

        r = in_search_path(lp, info->path);
        if (r < 0)
                return r;
        if (r > 0)
                return 0;

        path = path_join(config_path, info->name);
        if (!path)
                return -ENOMEM;

        return create_symlink(lp, info->path, path, force, changes, n_changes);
}

static int install_info_apply(
                RuntimeScope scope,
                UnitFileFlags file_flags,
                InstallInfo *info,
                const LookupPaths *lp,
                const char *config_path,
                InstallChange **changes,
                size_t *n_changes) {

        int r, q;

        assert(info);
        assert(lp);
        assert(config_path);

        if (info->install_mode != INSTALL_MODE_REGULAR)
                return 0;

        bool force = file_flags & UNIT_FILE_FORCE;

        r = install_info_symlink_link(info, lp, config_path, force, changes, n_changes);
        /* Do not count links to the unit file towards the "carries_install_info" count */
        if (r < 0)
                /* If linking of the file failed, do not try to create other symlinks,
                 * because they might would pointing to a non-existent or wrong unit. */
                return r;

        r = install_info_symlink_alias(scope, file_flags, info, lp, config_path, force, changes, n_changes);

        q = install_info_symlink_wants(scope, file_flags, info, lp, config_path, info->wanted_by, ".wants/", changes, n_changes);
        if (q != 0 && r >= 0)
                r = q;

        q = install_info_symlink_wants(scope, file_flags, info, lp, config_path, info->required_by, ".requires/", changes, n_changes);
        if (q != 0 && r >= 0)
                r = q;

        q = install_info_symlink_wants(scope, file_flags, info, lp, config_path, info->upheld_by, ".upholds/", changes, n_changes);
        if (q != 0 && r >= 0)
                r = q;

        return r;
}

static int install_context_apply(
                InstallContext *ctx,
                const LookupPaths *lp,
                UnitFileFlags file_flags,
                const char *config_path,
                SearchFlags flags,
                InstallChange **changes,
                size_t *n_changes) {

        InstallInfo *i;
        int r;

        assert(ctx);
        assert(lp);
        assert(config_path);

        if (ordered_hashmap_isempty(ctx->will_process))
                return 0;

        r = ordered_hashmap_ensure_allocated(&ctx->have_processed, &install_info_hash_ops);
        if (r < 0)
                return r;

        r = 0;
        while ((i = ordered_hashmap_first(ctx->will_process))) {
                int q;

                q = ordered_hashmap_move_one(ctx->have_processed, ctx->will_process, i->name);
                if (q < 0)
                        return q;

                q = install_info_traverse(ctx, lp, i, flags, /* ret= */ NULL);
                if (q < 0) {
                        if (i->auxiliary) {
                                q = install_changes_add(changes, n_changes, INSTALL_CHANGE_AUXILIARY_FAILED, i->name, /* source= */ NULL);
                                if (q < 0)
                                        return q;
                                continue;
                        }

                        return install_changes_add(changes, n_changes, q, i->name, /* source= */ NULL);
                }

                /* We can attempt to process a masked unit when a different unit
                 * that we were processing specifies it in Also=. */
                if (i->install_mode == INSTALL_MODE_MASKED) {
                        q = install_changes_add(changes, n_changes, INSTALL_CHANGE_IS_MASKED, i->path, /* source= */ NULL);
                        if (q < 0)
                                return q;
                        if (r >= 0)
                                /* Assume that something *could* have been enabled here,
                                 * avoid "empty [Install] section" warning. */
                                r += 1;
                        continue;
                }

                if (i->install_mode != INSTALL_MODE_REGULAR)
                        continue;

                q = install_info_apply(ctx->scope, file_flags, i, lp, config_path, changes, n_changes);
                if (r >= 0) {
                        if (q < 0)
                                r = q;
                        else
                                r += q;
                }
        }

        return r;
}

static int install_context_mark_for_removal(
                InstallContext *ctx,
                const LookupPaths *lp,
                UnitFileFlags file_flags,
                Set **remove_symlinks_to,
                VendorSymlinks *vendor,
                const char *config_path,
                InstallChange **changes,
                size_t *n_changes) {

        InstallInfo *i;
        int r;

        assert(ctx);
        assert(lp);
        assert(config_path);

        /* Marks all items for removal */

        if (ordered_hashmap_isempty(ctx->will_process))
                return 0;

        r = ordered_hashmap_ensure_allocated(&ctx->have_processed, &install_info_hash_ops);
        if (r < 0)
                return r;

        while ((i = ordered_hashmap_first(ctx->will_process))) {

                r = ordered_hashmap_move_one(ctx->have_processed, ctx->will_process, i->name);
                if (r < 0)
                        return r;

                r = install_info_traverse(ctx, lp, i, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS, /* ret= */ NULL);
                bool found = r >= 0;

                if (r == -ENOLINK) {
                        log_debug_errno(r, "Name %s leads to a dangling symlink, removing name.", i->name);
                        r = install_changes_add(changes, n_changes, INSTALL_CHANGE_IS_DANGLING, i->path ?: i->name, /* source= */ NULL);
                        if (r < 0)
                                return r;
                } else if (r == -ENOENT) {
                        if (i->auxiliary)  /* some unit specified in Also= or similar is missing */
                                log_debug_errno(r, "Auxiliary unit of %s not found, removing name.", i->name);
                        else {
                                log_debug_errno(r, "Unit %s not found, removing name.", i->name);
                                r = install_changes_add(changes, n_changes, r, i->path ?: i->name, /* source= */ NULL);
                                /* In case there's no unit, we still want to remove any leftover symlink, even if
                                 * the unit might have been removed already, hence treating ENOENT as non-fatal. */
                                if (r != -ENOENT)
                                        return r;
                        }
                } else if (r < 0) {
                        log_debug_errno(r, "Failed to find unit %s, removing name: %m", i->name);
                        int k = install_changes_add(changes, n_changes, r, i->path ?: i->name, /* source= */ NULL);
                        if (k != r)
                                return k;
                } else if (i->install_mode == INSTALL_MODE_MASKED) {
                        log_debug("Unit file %s is masked, ignoring.", i->name);
                        r = install_changes_add(changes, n_changes, INSTALL_CHANGE_IS_MASKED, i->path ?: i->name, /* source= */ NULL);
                        if (r < 0)
                                return r;
                        continue;
                } else if (i->install_mode != INSTALL_MODE_REGULAR) {
                        log_debug("Unit %s has install mode %s, ignoring.",
                                  i->name, install_mode_to_string(i->install_mode) ?: "invalid");
                        continue;
                }

                /* In the vendor directories the static dependencies of a unit belong to whoever built the
                 * image. Removing them would stop the unit from starting at boot, which disabling must not
                 * do. Units we couldn't find at all aren't recorded, so that their symlinks are removed as
                 * leftovers. */
                if (found && vendor && path_is_vendor(lp, config_path)) {
                        r = install_info_collect_vendor_symlinks(lp, i, file_flags, vendor);
                        if (r < 0)
                                return r;
                }

                r = mark_symlink_for_removal(remove_symlinks_to, i->name);
                if (r < 0)
                        return r;
        }

        return 0;
}

int unit_file_mask(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                char * const *names,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        const char *config_path;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);

        if (FLAGS_SET(flags, UNIT_FILE_VENDOR))
                return -EOPNOTSUPP;

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        config_path = (flags & UNIT_FILE_RUNTIME) ? lp.runtime_config : lp.persistent_config;
        if (!config_path)
                return -ENXIO;

        r = 0;

        STRV_FOREACH(name, names) {
                _cleanup_free_ char *path = NULL;

                if (!unit_name_is_valid(*name, UNIT_NAME_ANY)) {
                        RET_GATHER(r, -EINVAL);
                        continue;
                }

                path = path_make_absolute(*name, config_path);
                if (!path)
                        return -ENOMEM;

                RET_GATHER(r, create_symlink(&lp, "/dev/null", path, flags & UNIT_FILE_FORCE, changes, n_changes));
        }

        return r;
}

int unit_file_unmask(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                char * const *names,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_set_free_ Set *remove_symlinks_to = NULL;
        _cleanup_strv_free_ char **todo = NULL;
        const char *config_path;
        size_t n_todo = 0;
        int r, q;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);

        if (FLAGS_SET(flags, UNIT_FILE_VENDOR))
                return -EOPNOTSUPP;

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        config_path = (flags & UNIT_FILE_RUNTIME) ? lp.runtime_config : lp.persistent_config;
        if (!config_path)
                return -ENXIO;

        bool dry_run = flags & UNIT_FILE_DRY_RUN;

        STRV_FOREACH(name, names) {
                if (!unit_name_is_valid(*name, UNIT_NAME_ANY))
                        return -EINVAL;

                /* If root_dir is set, we don't care about kernel command line or generators.
                 * But if it is not set, we need to check for interference. */
                if (!root_dir) {
                        _cleanup_(install_info_clear) InstallInfo info = {
                                .name = *name,  /* We borrow *name temporarily… */
                                .install_mode = _INSTALL_MODE_INVALID,
                        };

                        r = unit_file_search(/* ctx= */ NULL, &info, &lp, /* flags= */ 0);
                        if (r < 0) {
                                if (r != -ENOENT)
                                        log_debug_errno(r, "Failed to look up unit %s, ignoring: %m", info.name);
                        } else if (info.install_mode == INSTALL_MODE_MASKED &&
                                   path_is_generator(&lp, info.path)) {
                                r = install_changes_add(changes, n_changes,
                                                        INSTALL_CHANGE_IS_MASKED_GENERATOR, info.name, info.path);
                                if (r < 0) {
                                        TAKE_PTR(info.name); /* Return the borrowed name before bailing */
                                        return r;
                                }
                        }

                        TAKE_PTR(info.name);  /* … and give it back here */
                }

                _cleanup_free_ char *path = path_make_absolute(*name, config_path);
                if (!path)
                        return -ENOMEM;

                r = null_or_empty_path(path);
                if (r == -ENOENT)
                        continue;
                if (r < 0)
                        return r;
                if (r == 0)
                        continue;

                if (!GREEDY_REALLOC0(todo, n_todo + 2))
                        return -ENOMEM;

                todo[n_todo] = strdup(*name);
                if (!todo[n_todo])
                        return -ENOMEM;

                n_todo++;
        }

        strv_uniq(todo);

        r = 0;
        STRV_FOREACH(i, todo) {
                _cleanup_free_ char *path = NULL;
                const char *rp;

                path = path_make_absolute(*i, config_path);
                if (!path)
                        return -ENOMEM;

                if (!dry_run && unlink(path) < 0) {
                        if (errno != ENOENT)
                                RET_GATHER(r, install_changes_add(changes, n_changes, -errno, path, /* source= */ NULL));

                        continue;
                }

                q = install_changes_add(changes, n_changes, INSTALL_CHANGE_UNLINK, path, /* source= */ NULL);
                if (q < 0)
                        return q;

                rp = skip_root(lp.root_dir, path);
                q = mark_symlink_for_removal(&remove_symlinks_to, rp ?: path);
                if (q < 0)
                        return q;
        }

        RET_GATHER(r, remove_marked_symlinks(remove_symlinks_to, /* vendor= */ NULL,
                                             config_path, &lp, dry_run, changes, n_changes));

        return r;
}

int unit_file_link(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                char * const *files,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_ordered_hashmap_free_ OrderedHashmap *todo = NULL;
        const char *config_path;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(changes);
        assert(n_changes);

        if (FLAGS_SET(flags, UNIT_FILE_VENDOR))
                return -EOPNOTSUPP;

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        config_path = FLAGS_SET(flags, UNIT_FILE_RUNTIME) ? lp.runtime_config : lp.persistent_config;
        if (!config_path)
                return -ENXIO;

        STRV_FOREACH(file, files) {
                _cleanup_free_ char *fn = NULL, *path = NULL, *full = NULL;

                if (ordered_hashmap_contains(todo, *file))
                        continue;

                if (!path_is_absolute(*file))
                        return install_changes_add(changes, n_changes, -EINVAL, *file, /* source= */ NULL);

                r = path_extract_filename(*file, &fn);
                if (r < 0)
                        return install_changes_add(changes, n_changes, r, *file, /* source= */ NULL);

                if (!unit_name_is_valid(fn, UNIT_NAME_ANY))
                        return install_changes_add(changes, n_changes, -EUCLEAN, *file, /* source= */ NULL);

                full = path_join(lp.root_dir, *file);
                if (!full)
                        return -ENOMEM;

                r = verify_regular_at(AT_FDCWD, full, /* follow= */ false);
                if (r < 0)
                        return install_changes_add(changes, n_changes, r, *file, /* source= */ NULL);

                r = in_search_path(&lp, *file);
                if (r < 0)
                        return install_changes_add(changes, n_changes, r, *file, /* source= */ NULL);
                if (r > 0)
                        /* A silent noop if the file is already in the search path. */
                        continue;

                if (underneath_search_path(&lp, *file))
                        return install_changes_add(changes, n_changes, -ETXTBSY, *file, /* source= */ NULL);

                path = strdup(*file);
                if (!path)
                        return -ENOMEM;

                r = ordered_hashmap_ensure_put(&todo, &path_hash_ops_free_free, path, fn);
                if (r < 0)
                        return r;
                assert(r > 0);

                TAKE_PTR(path);
                TAKE_PTR(fn);
        }

        r = 0;

        const char *fn, *path;
        ORDERED_HASHMAP_FOREACH_KEY(fn, path, todo) {
                _cleanup_free_ char *new_path = NULL;

                new_path = path_make_absolute(fn, config_path);
                if (!new_path)
                        return -ENOMEM;

                RET_GATHER(r, create_symlink(&lp, path, new_path, FLAGS_SET(flags, UNIT_FILE_FORCE), changes, n_changes));
        }

        return r;
}

static int path_shall_revert(const LookupPaths *lp, const char *path) {
        int r;

        assert(lp);
        assert(path);

        /* Checks whether the path is one where the drop-in directories shall be removed. */

        r = path_is_config(lp, path, /* check_parent= */ true);
        if (r != 0)
                return r;

        r = path_is_control(lp, path);
        if (r != 0)
                return r;

        return path_is_transient(lp, path);
}

/* The masks that disable places over the vendor's dependency symlinks are part of the configuration that
 * revert removes. The caller removes the overriding unit files first, so that we load the vendor's
 * [Install] section. We don't follow Also=, so each unit listed there needs its own revert. */
static int revert_dependency_masks(
                RuntimeScope scope,
                const LookupPaths *lp,
                char * const *names,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        int r, ret = 0;

        assert(lp);

        r = ordered_hashmap_ensure_allocated(&ctx.have_processed, &install_info_hash_ops);
        if (r < 0)
                return r;

        STRV_FOREACH(name, names) {
                InstallInfo *info, *target;

                r = install_info_add_auto(&ctx, lp, *name, &info);
                if (r >= 0)
                        r = install_info_traverse(&ctx, lp, info, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS, &target);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_debug_errno(r, "Failed to load %s, not removing its dependency masks: %m", *name);
                        continue;
                }

                if (target->install_mode != INSTALL_MODE_REGULAR || !target->path ||
                    !path_is_vendor(lp, target->path))
                        continue;

                /* Two names can resolve to the same unit, which the first name already moved. */
                if (ordered_hashmap_contains(ctx.have_processed, target->name))
                        continue;

                r = ordered_hashmap_move_one(ctx.have_processed, ctx.will_process, target->name);
                if (r < 0)
                        return r;
        }

        const char *config_paths[] = { lp->runtime_config, lp->persistent_config };
        FOREACH_ELEMENT(config_path, config_paths) {
                /* runtime_config is unset for --user without $XDG_RUNTIME_DIR. */
                if (!*config_path)
                        continue;

                RET_GATHER(ret, install_context_unmask_dependencies(&ctx, lp, *config_path, changes, n_changes));
        }

        return ret;
}

int unit_file_revert(
                RuntimeScope scope,
                const char *root_dir,
                char * const *names,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_set_free_ Set *remove_symlinks_to = NULL;
        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_strv_free_ char **todo = NULL;
        size_t n_todo = 0;
        int r, q;

        /* Puts a unit file back into vendor state. This means:
         *
         * a) we remove all drop-in snippets added by the user ("config"), add to transient units
         *    ("transient"), and added via "systemctl set-property" ("control"), but not if the drop-in is
         *    generated ("generated").
         *
         * c) if there's a vendor unit file (i.e. one in /usr) we remove any configured overriding unit files
         *    (i.e. in "config", but not in "transient" or "control" or even "generated").
         *
         * We remove all that in both the runtime and the persistent directories, if that applies.
         */

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        STRV_FOREACH(name, names) {
                bool has_vendor = false;

                if (!unit_name_is_valid(*name, UNIT_NAME_ANY))
                        return -EINVAL;

                STRV_FOREACH(p, lp.search_path) {
                        _cleanup_free_ char *path = NULL, *dropin = NULL;
                        struct stat st;

                        path = path_make_absolute(*name, *p);
                        if (!path)
                                return -ENOMEM;

                        r = RET_NERRNO(lstat(path, &st));
                        if (r < 0) {
                                if (r != -ENOENT)
                                        return install_changes_add(changes, n_changes, r, path, /* source= */ NULL);
                        } else if (S_ISREG(st.st_mode)) {
                                /* Check if there's a vendor version */
                                r = path_is_vendor_or_generator(&lp, path);
                                if (r < 0)
                                        return install_changes_add(changes, n_changes, r, path, /* source= */ NULL);
                                if (r > 0)
                                        has_vendor = true;
                        }

                        dropin = strjoin(path, ".d");
                        if (!dropin)
                                return -ENOMEM;

                        r = RET_NERRNO(lstat(dropin, &st));
                        if (r < 0) {
                                if (r != -ENOENT)
                                        return install_changes_add(changes, n_changes, r, dropin, /* source= */ NULL);
                        } else if (S_ISDIR(st.st_mode)) {
                                /* Remove the drop-ins */
                                r = path_shall_revert(&lp, dropin);
                                if (r < 0)
                                        return install_changes_add(changes, n_changes, r, dropin, /* source= */ NULL);
                                if (r > 0) {
                                        if (!GREEDY_REALLOC0(todo, n_todo + 2))
                                                return -ENOMEM;

                                        todo[n_todo++] = TAKE_PTR(dropin);
                                }
                        }
                }

                if (!has_vendor)
                        continue;

                /* OK, there's a vendor version, hence drop all configuration versions */
                STRV_FOREACH(p, lp.search_path) {
                        _cleanup_free_ char *path = NULL;
                        struct stat st;

                        path = path_make_absolute(*name, *p);
                        if (!path)
                                return -ENOMEM;

                        r = RET_NERRNO(lstat(path, &st));
                        if (r < 0) {
                                if (r != -ENOENT)
                                        return install_changes_add(changes, n_changes, r, path, /* source= */ NULL);
                        } else if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode)) {
                                r = path_is_config(&lp, path, /* check_parent= */ true);
                                if (r < 0)
                                        return install_changes_add(changes, n_changes, r, path, /* source= */ NULL);
                                if (r > 0) {
                                        if (!GREEDY_REALLOC0(todo, n_todo + 2))
                                                return -ENOMEM;

                                        todo[n_todo++] = TAKE_PTR(path);
                                }
                        }
                }
        }

        strv_uniq(todo);

        r = 0;
        STRV_FOREACH(i, todo) {
                _cleanup_strv_free_ char **fs = NULL;
                const char *rp;

                (void) get_files_in_directory(*i, &fs);

                q = rm_rf(*i, REMOVE_ROOT|REMOVE_PHYSICAL);
                if (q < 0 && q != -ENOENT && r >= 0) {
                        r = q;
                        continue;
                }

                STRV_FOREACH(j, fs) {
                        _cleanup_free_ char *t = NULL;

                        t = path_join(*i, *j);
                        if (!t)
                                return -ENOMEM;

                        q = install_changes_add(changes, n_changes, INSTALL_CHANGE_UNLINK, t, /* source= */ NULL);
                        if (q < 0)
                                return q;
                }

                q = install_changes_add(changes, n_changes, INSTALL_CHANGE_UNLINK, *i, /* source= */ NULL);
                if (q < 0)
                        return q;

                rp = skip_root(lp.root_dir, *i);
                q = mark_symlink_for_removal(&remove_symlinks_to, rp ?: *i);
                if (q < 0)
                        return q;
        }

        q = remove_marked_symlinks(remove_symlinks_to, /* vendor= */ NULL,
                                   lp.runtime_config, &lp, /* dry_run= */ false, changes, n_changes);
        if (r >= 0)
                r = q;

        q = remove_marked_symlinks(remove_symlinks_to, /* vendor= */ NULL,
                                   lp.persistent_config, &lp, /* dry_run= */ false, changes, n_changes);
        if (r >= 0)
                r = q;

        q = revert_dependency_masks(scope, &lp, names, changes, n_changes);
        if (r >= 0)
                r = q;

        return r;
}

int unit_file_add_dependency(
                RuntimeScope scope,
                UnitFileFlags file_flags,
                const char *root_dir,
                char * const *names,
                const char *target,
                UnitDependency dep,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        InstallInfo *info, *target_info;
        const char *config_path;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(target);
        assert(IN_SET(dep, UNIT_WANTS, UNIT_REQUIRES));

        if (FLAGS_SET(file_flags, UNIT_FILE_VENDOR))
                return -EOPNOTSUPP;

        if (!unit_name_is_valid(target, UNIT_NAME_ANY))
                return install_changes_add(changes, n_changes, -EUCLEAN, target, /* source= */ NULL);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        config_path = (file_flags & UNIT_FILE_RUNTIME) ? lp.runtime_config : lp.persistent_config;
        if (!config_path)
                return -ENXIO;

        r = install_info_discover_and_check(&ctx, &lp, target, SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                            &target_info, changes, n_changes);
        if (r < 0)
                return r;

        assert(target_info->install_mode == INSTALL_MODE_REGULAR);

        STRV_FOREACH(name, names) {
                char ***l;

                r = install_info_discover_and_check(&ctx, &lp, *name,
                                                    SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                                    &info, changes, n_changes);
                if (r < 0)
                        return r;

                assert(info->install_mode == INSTALL_MODE_REGULAR);

                /* We didn't actually load anything from the unit
                 * file, but instead just add in our new symlink to
                 * create. */

                if (dep == UNIT_WANTS)
                        l = &info->wanted_by;
                else if (dep == UNIT_REQUIRES)
                        l = &info->required_by;
                else
                        l = &info->upheld_by;

                strv_free(*l);
                *l = strv_new(target_info->name);
                if (!*l)
                        return -ENOMEM;
        }

        return install_context_apply(&ctx, &lp, file_flags, config_path,
                                     SEARCH_FOLLOW_CONFIG_SYMLINKS, changes, n_changes);
}

static int do_unit_file_enable(
                const LookupPaths *lp,
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *config_path,
                char * const *names_or_paths,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        InstallInfo *info;
        int q, r;

        STRV_FOREACH(name, names_or_paths) {
                r = install_info_discover_and_check(&ctx, lp, *name,
                                                    SEARCH_LOAD | SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                                    &info, changes, n_changes);
                if (r < 0)
                        return r;

                assert(info->install_mode == INSTALL_MODE_REGULAR);
        }

        /* This will return the number of symlink rules that were
           supposed to be created, not the ones actually created. This
           is useful to determine whether the passed units had any
           installation data at all. */

        r = install_context_apply(&ctx, lp, flags, config_path,
                                  SEARCH_LOAD, changes, n_changes);
        if (r < 0)
                return r;

        q = install_context_unmask_dependencies(&ctx, lp, config_path, changes, n_changes);
        if (q < 0)
                return q;

        q = install_context_report_shadowed(&ctx, lp, changes, n_changes);
        if (q < 0)
                return q;

        return r;
}

int unit_file_enable(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                char * const *names_or_paths,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        const char *config_path;
        r = config_path_from_flags(&lp, flags, &config_path);
        if (r < 0)
                return r;

        return do_unit_file_enable(&lp, scope, flags, config_path, names_or_paths, changes, n_changes);
}

static int do_unit_file_disable(
                const LookupPaths *lp,
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *config_path,
                bool reenable,
                char * const *names,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        bool has_install_info = false;
        int r;

        /* Reenabling creates the symlinks again right away. A mask in /run/ is gone after a reboot, so it
         * can't keep a later vendor symlink from enabling the unit. */
        bool mask_install_rules = !reenable && !FLAGS_SET(flags, UNIT_FILE_RUNTIME);

        assert(changes);
        assert(n_changes);

        STRV_FOREACH(name, names) {
                InstallInfo *info;

                if (!unit_name_is_valid(*name, UNIT_NAME_ANY))
                        return install_changes_add(changes, n_changes, -EUCLEAN, *name, /* source= */ NULL);

                r = install_info_add(&ctx, *name, /* path= */ NULL, lp->root_dir, /* auxiliary= */ false, &info);
                if (r >= 0)
                        r = install_info_traverse(&ctx, lp, info, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS, /* ret= */ NULL);
                if (r < 0) {
                        r = install_changes_add(changes, n_changes, r, *name, /* source= */ NULL);
                        /* In case there's no unit, we still want to remove any leftover symlink, even if
                         * the unit might have been removed already, hence treating ENOENT as non-fatal. */
                        if (r != -ENOENT)
                                return r;
                }

                /* If we enable multiple units, some with install info and others without,
                 * the "empty [Install] section" warning is not shown. Let's make the behavior
                 * of disable align with that. */
                has_install_info = has_install_info || install_info_has_rules(info) || install_info_has_also(info);
        }

        _cleanup_set_free_ Set *remove_symlinks_to = NULL;
        _cleanup_(vendor_symlinks_done) VendorSymlinks vendor = { .loaded.scope = scope };

        r = install_context_mark_for_removal(&ctx, lp, flags, &remove_symlinks_to, &vendor,
                                             config_path, changes, n_changes);
        if (r >= 0)
                r = remove_marked_symlinks(remove_symlinks_to, &vendor, config_path, lp,
                                           flags & UNIT_FILE_DRY_RUN, changes, n_changes);
        /* Package removal also removes the vendor symlinks, so a mask would only keep the unit disabled
         * after the package is installed again. */
        if (r >= 0 && !FLAGS_SET(flags, UNIT_FILE_REMOVE_ONLY))
                r = install_context_mask_dependencies(&ctx, lp, config_path, flags & UNIT_FILE_DRY_RUN,
                                                      mask_install_rules, changes, n_changes);
        /* In a dry run the masks don't exist, so they can't hide anything yet. When reenabling, the enable
         * step removes the masks again, so a warning about them would be wrong. */
        if (r >= 0 && !FLAGS_SET(flags, UNIT_FILE_DRY_RUN) && !reenable)
                r = install_context_report_shadowed(&ctx, lp, changes, n_changes);
        if (r < 0)
                return r;

        /* The warning is shown only if it's a no-op */
        return install_changes_have_modification(*changes, *n_changes) || has_install_info;
}

int unit_file_disable(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                char * const *files,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        const char *config_path;
        r = config_path_from_flags(&lp, flags, &config_path);
        if (r < 0)
                return r;

        return do_unit_file_disable(&lp, scope, flags, config_path, /* reenable= */ false, files, changes, n_changes);
}

static int normalize_linked_files(
                RuntimeScope scope,
                const LookupPaths *lp,
                char * const *names_or_paths,
                char ***ret_names,
                char ***ret_files) {

        /* This is similar to normalize_filenames()/normalize_names() in src/systemctl/,
         * but operates on real unit names. For each argument we look up the actual path
         * where the unit is found. This way linked units can be re-enabled successfully. */

        _cleanup_strv_free_ char **files = NULL, **names = NULL;
        int r;

        assert(lp);
        assert(ret_names);
        assert(ret_files);

        STRV_FOREACH(a, names_or_paths) {
                _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
                InstallInfo *i = NULL;
                _cleanup_free_ char *n = NULL;

                r = path_extract_filename(*a, &n);
                if (r < 0)
                        return r;
                if (r == O_DIRECTORY)
                        return log_debug_errno(SYNTHETIC_ERRNO(EISDIR),
                                               "Unexpected path to a directory \"%s\", refusing.", *a);

                if (!is_path(*a) && !unit_name_is_valid(*a, UNIT_NAME_INSTANCE)) {
                        r = install_info_discover(&ctx, lp, n, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS, &i, /* changes= */ NULL, /* n_changes= */ NULL);
                        if (r < 0)
                                log_debug_errno(r, "Failed to discover unit \"%s\", operating on name: %m", n);
                }

                r = strv_consume(&names, TAKE_PTR(n));
                if (r < 0)
                        return r;

                const char *p = NULL;
                if (i && i->path && i->root)
                        /* Use startswith here, because we know that paths are normalized, and
                         * path_startswith() would give us a relative path, but we need an absolute path
                         * relative to i->root.
                         *
                         * In other words: /var/tmp/instroot.1234/etc/systemd/system/frobnicator.service
                         * is replaced by /etc/systemd/system/frobnicator.service, which is "absolute"
                         * in a sense, but only makes sense "relative" to /var/tmp/instroot.1234/.
                         */
                        p = startswith(i->path, i->root);

                r = strv_extend(&files, p ?: *a);
                if (r < 0)
                        return r;
        }

        *ret_names = TAKE_PTR(names);
        *ret_files = TAKE_PTR(files);
        return 0;
}

int unit_file_reenable(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                char * const *names_or_paths,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_strv_free_ char **names = NULL, **files = NULL;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        const char *config_path;
        r = config_path_from_flags(&lp, flags, &config_path);
        if (r < 0)
                return r;

        r = normalize_linked_files(scope, &lp, names_or_paths, &names, &files);
        if (r < 0)
                return r;

        /* First, we invoke the disable command with only the basename... */
        r = do_unit_file_disable(&lp, scope, flags, config_path, /* reenable= */ true, names, changes, n_changes);
        if (r < 0)
                return r;

        /* But the enable command with the full name */
        return do_unit_file_enable(&lp, scope, flags, config_path, files, changes, n_changes);
}

int unit_file_set_default(
                RuntimeScope scope,
                UnitFileFlags flags,
                const char *root_dir,
                const char *name,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        InstallInfo *info;
        const char *new_path;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(name);

        if (FLAGS_SET(flags, UNIT_FILE_VENDOR))
                return -EOPNOTSUPP;

        if (unit_name_to_type(name) != UNIT_TARGET) /* this also validates the name */
                return -EINVAL;
        if (streq(name, SPECIAL_DEFAULT_TARGET))
                return -EINVAL;

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        r = install_info_discover_and_check(&ctx, &lp, name, /* flags= */ 0, &info, changes, n_changes);
        if (r < 0)
                return r;

        new_path = strjoina(lp.persistent_config, "/" SPECIAL_DEFAULT_TARGET);
        return create_symlink(&lp, info->path, new_path, flags & UNIT_FILE_FORCE, changes, n_changes);
}

int unit_file_get_default(
                RuntimeScope scope,
                const char *root_dir,
                char **ret) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope };
        InstallInfo *info;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(ret);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        r = install_info_discover(&ctx, &lp, SPECIAL_DEFAULT_TARGET, SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                  &info, /* changes= */ NULL, /* n_changes= */ NULL);
        if (r < 0)
                return r;

        return strdup_to(ret, info->name);
}

static int unit_file_lookup_state_cached(
                RuntimeScope scope,
                const LookupPaths *lp,
                const char *name,
                const SymlinkCache *cache,
                UnitFileState *ret) {

        _cleanup_(install_context_done) InstallContext ctx = { .scope = scope, .cache = cache };
        InstallInfo *info;
        UnitFileState state;
        int r;

        assert(lp);
        assert(name);

        if (!unit_name_is_valid(name, UNIT_NAME_ANY))
                return -EINVAL;

        r = install_info_discover(&ctx, lp, name, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                  &info, /* changes= */ NULL, /* n_changes= */ NULL);
        if (r < 0)
                return log_debug_errno(r, "Failed to discover unit %s: %m", name);

        assert(IN_SET(info->install_mode, INSTALL_MODE_REGULAR, INSTALL_MODE_MASKED));
        log_debug("Found unit %s at %s (%s)", name, strna(info->path),
                  info->install_mode == INSTALL_MODE_REGULAR ? "regular file" : "mask");

        /* Shortcut things, if the caller just wants to know if this unit exists. */
        if (!ret)
                return 0;

        switch (info->install_mode) {

        case INSTALL_MODE_MASKED:
                r = path_is_runtime(lp, info->path, /* check_parent= */ true);
                if (r < 0)
                        return r;

                state = r > 0 ? UNIT_FILE_MASKED_RUNTIME : UNIT_FILE_MASKED;
                break;

        case INSTALL_MODE_REGULAR:
                /* Check if the name we were querying is actually an alias */
                if (!path_equal_filename(name, info->path) && !unit_name_is_valid(info->name, UNIT_NAME_INSTANCE)) {
                        state = UNIT_FILE_ALIAS;
                        break;
                }

                r = path_is_generator(lp, info->path);
                if (r < 0)
                        return r;
                if (r > 0) {
                        state = UNIT_FILE_GENERATED;
                        break;
                }

                r = path_is_transient(lp, info->path);
                if (r < 0)
                        return r;
                if (r > 0) {
                        state = UNIT_FILE_TRANSIENT;
                        break;
                }

                /* Check if any of the Alias= symlinks have been created.
                 * We ignore other aliases, and only check those that would
                 * be created by systemctl enable for this unit. */
                r = find_symlinks_in_scope(scope, lp, info, /* match_name= */ true, cache, &state);
                if (r < 0)
                        return r;
                if (r > 0)
                        break;

                /* Check if the file is known under other names. If it is,
                 * it might be in use. Report that as UNIT_FILE_INDIRECT. */
                r = find_symlinks_in_scope(scope, lp, info, /* match_name= */ false, cache, &state);
                if (r < 0)
                        return r;
                if (r > 0)
                        state = UNIT_FILE_INDIRECT;
                else {
                        if (install_info_has_rules(info))
                                state = UNIT_FILE_DISABLED;
                        else if (install_info_has_also(info))
                                state = UNIT_FILE_INDIRECT;
                        else
                                state = UNIT_FILE_STATIC;
                }

                break;

        default:
                assert_not_reached();
        }

        *ret = state;
        return 0;
}

int unit_file_lookup_state(
                RuntimeScope scope,
                const LookupPaths *lp,
                const char *name,
                UnitFileState *ret) {

        return unit_file_lookup_state_cached(scope, lp, name, /* cache= */ NULL, ret);
}

int unit_file_get_state(
                RuntimeScope scope,
                const char *root_dir,
                const char *name,
                UnitFileState *ret) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(name);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        return unit_file_lookup_state(scope, &lp, name, ret);
}

int unit_file_exists_full(
                RuntimeScope scope,
                const LookupPaths *lp,
                SearchFlags flags,
                const char *name,
                char **ret_path) {

        _cleanup_(install_context_done) InstallContext c = {
                .scope = scope,
        };
        int r;

        assert(lp);
        assert(name);

        if (!unit_name_is_valid(name, UNIT_NAME_ANY))
                return -EINVAL;

        InstallInfo *info = NULL;
        r = install_info_discover(
                        &c,
                        lp,
                        name,
                        flags,
                        ret_path ? &info : NULL,
                        /* changes= */ NULL,
                        /* n_changes= */ NULL);
        if (r == -ENOENT) {
                if (ret_path)
                        *ret_path = NULL;
                return 0;
        }
        if (r < 0)
                return r;

        if (ret_path) {
                assert(info);

                r = strdup_to(ret_path, info->path);
                if (r < 0)
                        return r;
        }

        return 1;
}

static int split_pattern_into_name_and_instances(const char *pattern, char **out_unit_name, char ***out_instances) {
        _cleanup_strv_free_ char **instances = NULL;
        _cleanup_free_ char *unit_name = NULL;
        int r;

        assert(pattern);
        assert(out_instances);
        assert(out_unit_name);

        r = extract_first_word(&pattern, &unit_name, /* separators= */ NULL, EXTRACT_RETAIN_ESCAPE);
        if (r < 0)
                return r;

        /* We handle the instances logic when unit name is extracted */
        if (pattern) {
                /* We only create instances when a rule of templated unit
                 * is seen. A rule like enable foo@.service a b c will
                 * result in an array of (a, b, c) as instance names */
                if (!unit_name_is_valid(unit_name, UNIT_NAME_TEMPLATE))
                        return -EINVAL;

                instances = strv_split(pattern, WHITESPACE);
                if (!instances)
                        return -ENOMEM;

                *out_instances = TAKE_PTR(instances);
        }

        *out_unit_name = TAKE_PTR(unit_name);

        return 0;
}

static int presets_find_config(RuntimeScope scope, const char *root_dir, char ***ret) {
        static const char* const initrd_dirs[] = { CONF_PATHS("systemd/initrd-preset"), NULL };
        static const char* const system_dirs[] = { CONF_PATHS("systemd/system-preset"), NULL };
        static const char* const user_dirs[] = { CONF_PATHS("systemd/user-preset"), NULL };
        const char* const* dirs;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);

        if (scope == RUNTIME_SCOPE_SYSTEM) {
                r = chase_and_access("/etc/initrd-release", root_dir, CHASE_PREFIX_ROOT, F_OK, /* ret_path= */ NULL);
                if (r < 0 && r != -ENOENT)
                        return r;

                /* Make sure that we fall back to the system preset directories if we're operating on a root
                 * directory without initrd preset directories. This makes sure that we don't regress when
                 * using a newer systemctl to operate on a root directory with an older version of systemd
                 * installed that doesn't yet known about initrd preset directories. */
                if (r >= 0)
                        STRV_FOREACH(d, initrd_dirs) {
                                r = chase_and_access(*d, root_dir, CHASE_PREFIX_ROOT, F_OK, /* ret_path= */ NULL);
                                if (r >= 0)
                                        return conf_files_list_strv(ret, ".preset", root_dir, /* flags= */ 0, initrd_dirs);
                                if (r != -ENOENT)
                                        return r;
                        }

                dirs = system_dirs;
        } else if (IN_SET(scope, RUNTIME_SCOPE_GLOBAL, RUNTIME_SCOPE_USER))
                dirs = user_dirs;
        else
                assert_not_reached();

        return conf_files_list_strv(ret, ".preset", root_dir, /* flags= */ 0, dirs);
}

static int read_presets(RuntimeScope scope, const char *root_dir, UnitFilePresets *presets) {
        _cleanup_(unit_file_presets_done) UnitFilePresets ps = {};
        _cleanup_strv_free_ char **files = NULL;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(presets);

        r = presets_find_config(scope, root_dir, &files);
        if (r < 0)
                return r;

        STRV_FOREACH(p, files) {
                _cleanup_fclose_ FILE *f = NULL;
                int n = 0;

                f = fopen(*p, "re");
                if (!f) {
                        if (errno == ENOENT)
                                continue;

                        return -errno;
                }

                for (;;) {
                        _cleanup_free_ char *line = NULL;
                        _cleanup_(unit_file_preset_rule_done) UnitFilePresetRule rule = {};
                        const char *parameter;

                        r = read_stripped_line(f, LONG_LINE_MAX, &line);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                break;

                        n++;

                        if (isempty(line))
                                continue;
                        if (strchr(COMMENTS, line[0]))
                                continue;

                        if ((parameter = first_word(line, "enable"))) {
                                char *unit_name;
                                char **instances = NULL;

                                /* Unit_name will remain the same as parameter when no instances are specified */
                                r = split_pattern_into_name_and_instances(parameter, &unit_name, &instances);
                                if (r < 0) {
                                        log_syntax(NULL, LOG_WARNING, *p, n, r, "Couldn't parse line '%s'. Ignoring.", line);
                                        continue;
                                }

                                rule = (UnitFilePresetRule) {
                                        .pattern = unit_name,
                                        .action = PRESET_ENABLE,
                                        .instances = instances,
                                };

                        } else if ((parameter = first_word(line, "disable"))) {
                                char *pattern;

                                pattern = strdup(parameter);
                                if (!pattern)
                                        return -ENOMEM;

                                rule = (UnitFilePresetRule) {
                                        .pattern = pattern,
                                        .action = PRESET_DISABLE,
                                };

                        } else if ((parameter = first_word(line, "ignore"))) {
                                char *pattern;

                                pattern = strdup(parameter);
                                if (!pattern)
                                        return -ENOMEM;

                                rule = (UnitFilePresetRule) {
                                        .pattern = pattern,
                                        .action = PRESET_IGNORE,
                                };
                        }

                        if (rule.action != 0) {
                                if (!GREEDY_REALLOC(ps.rules, ps.n_rules + 1))
                                        return -ENOMEM;

                                ps.rules[ps.n_rules++] = TAKE_STRUCT(rule);
                                continue;
                        }

                        log_syntax(NULL, LOG_WARNING, *p, n, 0, "Couldn't parse line '%s'. Ignoring.", line);
                }
        }

        ps.initialized = true;
        *presets = TAKE_STRUCT(ps);

        return 0;
}

static int pattern_match_multiple_instances(
                        const UnitFilePresetRule rule,
                        const char *unit_name,
                        char ***ret) {

        _cleanup_free_ char *templated_name = NULL;
        int r;

        assert(unit_name);

        /* If no ret is needed or the rule itself does not have instances
         * initialized, we return not matching */
        if (!ret || !rule.instances)
                return 0;

        r = unit_name_template(unit_name, &templated_name);
        if (r < 0)
                return r;
        if (!streq(rule.pattern, templated_name))
                return 0;

        /* Compose a list of specified instances when unit name is a template  */
        if (unit_name_is_valid(unit_name, UNIT_NAME_TEMPLATE)) {
                _cleanup_strv_free_ char **out_strv = NULL;

                STRV_FOREACH(iter, rule.instances) {
                        _cleanup_free_ char *name = NULL;

                        r = unit_name_replace_instance(unit_name, *iter, &name);
                        if (r < 0)
                                return r;

                        r = strv_consume(&out_strv, TAKE_PTR(name));
                        if (r < 0)
                                return r;
                }

                *ret = TAKE_PTR(out_strv);
                return 1;
        } else {
                /* We now know the input unit name is an instance name */
                _cleanup_free_ char *instance_name = NULL;

                r = unit_name_to_instance(unit_name, &instance_name);
                if (r < 0)
                        return r;

                if (strv_contains(rule.instances, instance_name))
                        return 1;
        }
        return 0;
}

static int query_presets(const char *name, const UnitFilePresets *presets, char ***instance_name_list) {
        PresetAction action = PRESET_UNKNOWN;

        assert(name);
        assert(presets);
        POINTER_MAY_BE_NULL(instance_name_list);

        if (!unit_name_is_valid(name, UNIT_NAME_ANY))
                return -EINVAL;

        FOREACH_ARRAY(i, presets->rules, presets->n_rules)
                if (pattern_match_multiple_instances(*i, name, instance_name_list) > 0 ||
                    fnmatch(i->pattern, name, FNM_NOESCAPE) == 0) {
                        action = i->action;
                        break;
                }

        switch (action) {

        case PRESET_UNKNOWN:
                log_debug("Preset files don't specify rule for %s. Enabling.", name);
                return PRESET_ENABLE;

        case PRESET_ENABLE:
                if (instance_name_list && *instance_name_list)
                        STRV_FOREACH(s, *instance_name_list)
                                log_debug("Preset files say enable %s.", *s);
                else
                        log_debug("Preset files say enable %s.", name);
                return PRESET_ENABLE;

        case PRESET_DISABLE:
                log_debug("Preset files say disable %s.", name);
                return PRESET_DISABLE;

        case PRESET_IGNORE:
                log_debug("Preset files say ignore %s.", name);
                return PRESET_IGNORE;

        default:
                assert_not_reached();
        }
}

PresetAction unit_file_query_preset(RuntimeScope scope, const char *root_dir, const char *name, UnitFilePresets *cached) {
        _cleanup_(unit_file_presets_done) UnitFilePresets tmp = {};
        int r;

        if (!cached)
                cached = &tmp;
        if (!cached->initialized) {
                r = read_presets(scope, root_dir, cached);
                if (r < 0)
                        return r;
        }

        return query_presets(name, cached, /* instance_name_list= */ NULL);
}

static int execute_preset(
                UnitFileFlags file_flags,
                InstallContext *plus,
                InstallContext *minus,
                const LookupPaths *lp,
                const char *config_path,
                char * const *files,
                UnitFilePresetMode mode,
                InstallChange **changes,
                size_t *n_changes) {

        int r;

        assert(plus);
        assert(minus);
        assert(lp);
        assert(config_path);

        if (mode != UNIT_FILE_PRESET_ENABLE_ONLY) {
                _cleanup_set_free_ Set *remove_symlinks_to = NULL;
                _cleanup_(vendor_symlinks_done) VendorSymlinks vendor = { .loaded.scope = minus->scope };

                r = install_context_mark_for_removal(minus, lp, file_flags | UNIT_FILE_APPLYING_PRESET,
                                                     &remove_symlinks_to, &vendor,
                                                     config_path, changes, n_changes);
                if (r < 0)
                        return r;

                /* Unlike unit_file_disable(), a preset policy of "disable" doesn't mask the symlinks the
                 * vendor installed below /usr/. Preset files have never needed to name the units the
                 * vendor enabled. A mask would stop all of those units from starting at boot on existing
                 * systems with a "disable *" rule. "systemctl disable" still masks them, and presetting
                 * the vendor directories with UNIT_FILE_VENDOR removes them. */
                r = remove_marked_symlinks(remove_symlinks_to, &vendor, config_path, lp,
                                           /* dry_run= */ false, changes, n_changes);
        } else
                r = 0;

        if (mode != UNIT_FILE_PRESET_DISABLE_ONLY) {
                int q;

                /* Returns number of symlinks that where supposed to be installed. */
                q = install_context_apply(plus, lp,
                                          file_flags | UNIT_FILE_IGNORE_AUXILIARY_FAILURE | UNIT_FILE_APPLYING_PRESET,
                                          config_path,
                                          SEARCH_LOAD, changes, n_changes);
                if (r >= 0) {
                        if (q < 0)
                                r = q;
                        else
                                r += q;
                }

                RET_GATHER(r, install_context_unmask_dependencies(plus, lp, config_path, changes, n_changes));
                RET_GATHER(r, install_context_report_shadowed(plus, lp, changes, n_changes));
        }

        return r;
}

static int preset_prepare_one(
                RuntimeScope scope,
                InstallContext *plus,
                InstallContext *minus,
                LookupPaths *lp,
                const char *name,
                const UnitFilePresets *presets,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_context_done) InstallContext tmp = { .scope = scope };
        _cleanup_strv_free_ char **instance_name_list = NULL;
        InstallInfo *info;
        int r;

        if (install_info_find(plus, name) || install_info_find(minus, name))
                return 0;

        r = install_info_discover(&tmp, lp, name, SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                  &info, changes, n_changes);
        if (r < 0)
                return r;

        if (!streq(name, info->name)) {
                log_debug("Skipping %s because it is an alias for %s.", name, info->name);
                return 0;
        }

        r = query_presets(name, presets, &instance_name_list);
        if (r < 0)
                return r;

        if (r == PRESET_ENABLE) {
                if (instance_name_list)
                        STRV_FOREACH(s, instance_name_list) {
                                r = install_info_discover_and_check(plus, lp, *s, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                                                    &info, changes, n_changes);
                                if (r < 0)
                                        return r;
                        }
                else {
                        r = install_info_discover_and_check(plus, lp, name, SEARCH_LOAD|SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                                            &info, changes, n_changes);
                        if (r < 0)
                                return r;
                }

        } else if (r == PRESET_DISABLE)
                r = install_info_discover(minus, lp, name, SEARCH_FOLLOW_CONFIG_SYMLINKS,
                                          &info, changes, n_changes);

        return r;
}

int unit_file_preset(
                RuntimeScope scope,
                UnitFileFlags file_flags,
                const char *root_dir,
                char * const *names,
                UnitFilePresetMode mode,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_context_done) InstallContext
                plus = { .scope = scope },
                minus = { .scope = scope };
        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_(unit_file_presets_done) UnitFilePresets presets = {};
        const char *config_path;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(mode < _UNIT_FILE_PRESET_MODE_MAX);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        r = config_path_from_flags(&lp, file_flags, &config_path);
        if (r < 0)
                return r;

        r = read_presets(scope, root_dir, &presets);
        if (r < 0)
                return r;

        STRV_FOREACH(name, names) {
                r = preset_prepare_one(scope, &plus, &minus, &lp, *name, &presets, changes, n_changes);
                if (r < 0 && !ERRNO_IS_NEG_UNIT_ISSUE(r))
                        return r;
        }

        return execute_preset(file_flags, &plus, &minus, &lp, config_path, names, mode, changes, n_changes);
}

int unit_file_preset_all(
                RuntimeScope scope,
                UnitFileFlags file_flags,
                const char *root_dir,
                UnitFilePresetMode mode,
                InstallChange **changes,
                size_t *n_changes) {

        _cleanup_(install_context_done) InstallContext
                plus = { .scope = scope },
                minus = { .scope = scope };
        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_(unit_file_presets_done) UnitFilePresets presets = {};
        const char *config_path = NULL;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(mode < _UNIT_FILE_PRESET_MODE_MAX);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        r = config_path_from_flags(&lp, file_flags, &config_path);
        if (r < 0)
                return r;

        r = read_presets(scope, root_dir, &presets);
        if (r < 0)
                return r;

        STRV_FOREACH(i, lp.search_path) {
                _cleanup_closedir_ DIR *d = NULL;

                d = opendir(*i);
                if (!d) {
                        if (errno == ENOENT)
                                continue;

                        return log_debug_errno(errno, "Failed to opendir %s: %m", *i);
                }

                FOREACH_DIRENT(de, d,
                               return log_debug_errno(errno, "Failed to read directory %s: %m", *i)) {

                        if (!unit_name_is_valid(de->d_name, UNIT_NAME_ANY))
                                continue;

                        if (!IN_SET(de->d_type, DT_LNK, DT_REG))
                                continue;

                        r = preset_prepare_one(scope, &plus, &minus, &lp, de->d_name, &presets, changes, n_changes);
                        if (r < 0 && !ERRNO_IS_NEG_UNIT_ISSUE(r))
                                return r;
                }
        }

        return execute_preset(file_flags, &plus, &minus, &lp, config_path, /* files= */ NULL, mode, changes, n_changes);
}

static UnitFileList* unit_file_list_free(UnitFileList *f) {
        if (!f)
                return NULL;

        free(f->path);
        return mfree(f);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(UnitFileList*, unit_file_list_free);

DEFINE_PRIVATE_HASH_OPS_FULL(unit_file_list_hash_ops_free_free,
                             char, string_hash_func, string_compare_func, free,
                             UnitFileList, unit_file_list_free);

int unit_file_get_list(
                RuntimeScope scope,
                const char *root_dir,
                char * const *states,
                char * const *patterns,
                Hashmap **ret) {

        _cleanup_(lookup_paths_done) LookupPaths lp = {};
        _cleanup_(symlink_cache_done) SymlinkCache cache = {};
        _cleanup_hashmap_free_ Hashmap *h = NULL;
        int r;

        assert(scope >= 0);
        assert(scope < _RUNTIME_SCOPE_MAX);
        assert(ret);

        r = lookup_paths_init(&lp, scope, /* flags= */ 0, root_dir);
        if (r < 0)
                return r;

        /* Share the directory scan across all state lookups in this listing, but not across requests:
         * enablement and drop-ins can change on disk without a daemon reload. */
        r = symlink_cache_build(&lp, &cache);
        if (r < 0)
                return r;

        STRV_FOREACH(dirname, lp.search_path) {
                _cleanup_closedir_ DIR *d = NULL;

                d = opendir(*dirname);
                if (!d) {
                        if (errno == ENOENT)
                                continue;
                        if (IN_SET(errno, ENOTDIR, EACCES)) {
                                log_debug_errno(errno, "Failed to open \"%s\": %m", *dirname);
                                continue;
                        }

                        return -errno;
                }

                FOREACH_DIRENT(de, d, return -errno) {
                        if (!IN_SET(de->d_type, DT_LNK, DT_REG))
                                continue;

                        if (hashmap_contains(h, de->d_name))
                                continue;

                        if (!unit_name_is_valid(de->d_name, UNIT_NAME_ANY))
                                continue;

                        if (!strv_fnmatch_or_empty(patterns, de->d_name, FNM_NOESCAPE))
                                continue;

                        UnitFileState state;

                        r = unit_file_lookup_state_cached(scope, &lp, de->d_name, &cache, &state);
                        if (r < 0)
                                state = UNIT_FILE_BAD;

                        if (!strv_isempty(states) &&
                            !strv_contains(states, unit_file_state_to_string(state)))
                                continue;

                        _cleanup_(unit_file_list_freep) UnitFileList *f = new(UnitFileList, 1);
                        if (!f)
                                return -ENOMEM;

                        *f = (UnitFileList) {
                                .path = path_make_absolute(de->d_name, *dirname),
                                .state = state,
                        };
                        if (!f->path)
                                return -ENOMEM;

                        _cleanup_free_ char *unit_name = strdup(de->d_name);
                        if (!unit_name)
                                return -ENOMEM;

                        r = hashmap_ensure_put(&h, &unit_file_list_hash_ops_free_free, unit_name, f);
                        if (r < 0)
                                return r;
                        assert(r > 0);

                        TAKE_PTR(unit_name);
                        TAKE_PTR(f);
                }
        }

        *ret = TAKE_PTR(h);
        return 0;
}

static const char* const unit_file_state_table[_UNIT_FILE_STATE_MAX] = {
        [UNIT_FILE_ENABLED]         = "enabled",
        [UNIT_FILE_ENABLED_RUNTIME] = "enabled-runtime",
        [UNIT_FILE_LINKED]          = "linked",
        [UNIT_FILE_LINKED_RUNTIME]  = "linked-runtime",
        [UNIT_FILE_ALIAS]           = "alias",
        [UNIT_FILE_MASKED]          = "masked",
        [UNIT_FILE_MASKED_RUNTIME]  = "masked-runtime",
        [UNIT_FILE_STATIC]          = "static",
        [UNIT_FILE_DISABLED]        = "disabled",
        [UNIT_FILE_INDIRECT]        = "indirect",
        [UNIT_FILE_GENERATED]       = "generated",
        [UNIT_FILE_TRANSIENT]       = "transient",
        [UNIT_FILE_BAD]             = "bad",
};

DEFINE_STRING_TABLE_LOOKUP(unit_file_state, UnitFileState);

static const char* const install_change_type_table[_INSTALL_CHANGE_TYPE_MAX] = {
        [INSTALL_CHANGE_SYMLINK]                 = "symlink",
        [INSTALL_CHANGE_UNLINK]                  = "unlink",
        [INSTALL_CHANGE_MASK_DEPENDENCY]         = "mask-dependency",
        [INSTALL_CHANGE_UNMASK_DEPENDENCY]       = "unmask-dependency",
        [INSTALL_CHANGE_IS_MASKED]               = "masked",
        [INSTALL_CHANGE_IS_MASKED_GENERATOR]     = "masked by generator",
        [INSTALL_CHANGE_IS_DANGLING]             = "dangling",
        [INSTALL_CHANGE_DESTINATION_NOT_PRESENT] = "destination not present",
        [INSTALL_CHANGE_AUXILIARY_FAILED]        = "auxiliary unit failed",
        [INSTALL_CHANGE_SHADOWED]                = "shadowed",
};

DEFINE_STRING_TABLE_LOOKUP(install_change_type, InstallChangeType);

static const char* const unit_file_preset_mode_table[_UNIT_FILE_PRESET_MODE_MAX] = {
        [UNIT_FILE_PRESET_FULL]         = "full",
        [UNIT_FILE_PRESET_ENABLE_ONLY]  = "enable-only",
        [UNIT_FILE_PRESET_DISABLE_ONLY] = "disable-only",
};

DEFINE_STRING_TABLE_LOOKUP(unit_file_preset_mode, UnitFilePresetMode);
