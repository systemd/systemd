/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "copy.h"
#include "env-file.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "log.h"
#include "path-util.h"
#include "recurse-dir.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "system-update-util.h"
#include "time-util.h"

static const char* const system_update_apply_mode_table[_SYSTEM_UPDATE_APPLY_MODE_MAX] = {
        [SYSTEM_UPDATE_APPLY_SOFT_REBOOT] = "soft-reboot",
        [SYSTEM_UPDATE_APPLY_FULL_REBOOT] = "full-reboot",
};

DEFINE_STRING_TABLE_LOOKUP(system_update_apply_mode, SystemUpdateApplyMode);

void system_update_registration_done(SystemUpdateRegistration *r) {
        assert(r);

        free(r->path);
        free(r->target);
        *r = (SystemUpdateRegistration) {};
}

static bool provider_path_is_valid(const char *path) {
        /* PROVIDER= is compared by update services, hence only accept plain absolute paths. */
        return path_is_absolute(path) &&
                path_is_normalized(path) &&
                !endswith(path, "/") &&
                !string_has_cc(path, /* ok= */ NULL);
}

static bool action_is_valid(const char *s) {
        /* The shutdown operations of logind, which must also be valid for SuccessAction=. */
        return STRPTR_IN_SET(s, "poweroff", "reboot", "halt", "kexec", "soft-reboot");
}

int system_update_registration_read(const char *path, SystemUpdateRegistration *ret) {
        _cleanup_free_ char *target = NULL, *apply_mode = NULL, *p = NULL;
        _cleanup_close_ int fd = -EBADF;
        struct stat st;
        int r;

        assert(path);
        assert(ret);

        r = readlink_malloc(path, &target);
        if (r < 0)
                return r;
        if (!provider_path_is_valid(target))
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Offline update registration %s does not point to an absolute, normalized path: %s",
                                       path, target);

        fd = xopenat_full(AT_FDCWD, target, O_RDONLY|O_CLOEXEC|O_NOCTTY|O_NOFOLLOW, XO_REGULAR, MODE_INVALID);
        if (fd < 0)
                return fd;

        if (fstat(fd, &st) < 0)
                return -errno;

        /* The registration decides which service runs in update mode, only root may write it. Also accept
         * our own UID, so that the tests can run unprivileged. */
        if (st.st_uid != 0 && st.st_uid != geteuid())
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM),
                                       "Offline update registration file %s is not owned by root.", target);
        if ((st.st_mode & (S_IWGRP|S_IWOTH)) != 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM),
                                       "Offline update registration file %s is writable by group or others.", target);

        r = parse_env_file_fd(fd, target, "APPLY_MODE", &apply_mode);
        if (r < 0)
                return r;

        SystemUpdateApplyMode m = system_update_apply_mode_from_string(apply_mode);
        if (m < 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Offline update registration file %s lacks a valid APPLY_MODE= setting.", target);

        p = strdup(path);
        if (!p)
                return -ENOMEM;

        *ret = (SystemUpdateRegistration) {
                .path = TAKE_PTR(p),
                .target = TAKE_PTR(target),
                .apply_mode = m,
                .timestamp = timespec_load(&st.st_mtim),
        };

        return 0;
}

/* Creates the valid registration info for the file that was modified least recently.
 * Ties are broken by name. Returns 0 if there is none, and > 0 if one was found. */
int system_update_find_registration_full(const char *dir, SystemUpdateRegistration *ret) {
        _cleanup_(system_update_registration_done) SystemUpdateRegistration best = {};
        _cleanup_free_ DirectoryEntries *de = NULL;
        int r;

        assert(dir);
        assert(ret);

        r = readdir_all_at(AT_FDCWD, dir,
                RECURSE_DIR_SORT|RECURSE_DIR_IGNORE_DOT|RECURSE_DIR_MUST_BE_SYMLINK, &de);
        if (r == -ENOENT) {
                *ret = (SystemUpdateRegistration) {};
                return 0;
        }
        if (r < 0)
                return r;

        FOREACH_ARRAY(i, de->entries, de->n_entries) {
                _cleanup_(system_update_registration_done) SystemUpdateRegistration reg = {};
                _cleanup_free_ char *p = NULL;
                const struct dirent *d = *i;

                if (hidden_or_backup_file(d->d_name))
                        continue;

                p = path_join(dir, d->d_name);
                if (!p)
                        return -ENOMEM;

                r = system_update_registration_read(p, &reg);
                if (r < 0) {
                        log_debug_errno(r, "Failed to read offline update registration %s, ignoring: %m", p);
                        continue;
                }

                if (best.path && reg.timestamp >= best.timestamp)
                        continue;

                system_update_registration_done(&best);
                best = TAKE_STRUCT(reg);
        }

        if (!best.path) {
                *ret = (SystemUpdateRegistration) {};
                return 0;
        }

        *ret = TAKE_STRUCT(best);
        return 1;
}

int system_update_state_write(const char *path, const char *provider, const char *action) {
        assert(path);
        assert(provider_path_is_valid(provider));
        assert(action_is_valid(action));

        const char *p = strjoina("PROVIDER=", provider), *a = strjoina("ACTION=", action);

        /* Writes the SYSTEM_UPDATE_TRIGGER_PATH trigger file. Only one update may be scheduled at a time,
         * hence this fails with -EEXIST if the file exists already (and may be created by something else). */
        return write_env_file(
                        AT_FDCWD,
                        path,
                        STRV_MAKE("# Offline system update state, see systemd.offline-updates(7)"),
                        STRV_MAKE(p, a),
                        WRITE_ENV_FILE_LABEL|WRITE_ENV_FILE_NO_REPLACE);
}

static int system_update_state_read_fd(int fd, const char *path, char **ret_provider, char **ret_action) {
        _cleanup_free_ char *provider = NULL, *action = NULL;
        int r;

        assert(fd >= 0);
        assert(path);

        r = parse_env_file_fd(fd, path, "PROVIDER", &provider, "ACTION", &action);
        if (r < 0)
                return r;

        if (!provider_path_is_valid(provider) || !action_is_valid(action))
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Offline update trigger or state file %s lacks a valid PROVIDER= or ACTION= setting.",
                                       path);

        if (ret_provider)
                *ret_provider = TAKE_PTR(provider);
        if (ret_action)
                *ret_action = TAKE_PTR(action);

        return 0;
}

int system_update_state_read(const char *path, char **ret_provider, char **ret_action) {
        _cleanup_close_ int fd = -EBADF;

        assert(path);

        /* Old-style triggers are symlinks interpreted by the update service only, don't follow them. */
        fd = xopenat_full(AT_FDCWD, path, O_RDONLY|O_CLOEXEC|O_NOCTTY|O_NOFOLLOW, XO_REGULAR, MODE_INVALID);
        if (fd < 0)
                return fd;

        return system_update_state_read_fd(fd, path, ret_provider, ret_action);
}

/* Moves a valid trigger file to the state file, so that an interrupted update does not divert the next boot
 * into update mode again. Anything else (e.g. an old-style update service trigger file) is left in place.
 * We delete a leftover state file if a trigger exists but is not moved, so that no update service acts on it
 * and we are locked into either the legacy-offline-update or the modern offline-update path.
 * Returns 0 if there was no valid trigger file, and > 0 if it was moved. */
int system_update_trigger_move(const char *trigger, const char *state, char **ret_provider) {
        _cleanup_free_ char *provider = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(trigger);
        assert(state);

        fd = xopenat_full(AT_FDCWD, trigger, O_RDONLY|O_CLOEXEC|O_NOCTTY|O_NOFOLLOW, XO_REGULAR, MODE_INVALID);
        if (fd == -ENOENT) {
                if (ret_provider)
                        *ret_provider = NULL;
                return 0;
        }
        if (fd < 0)
                r = fd;
        else
                r = system_update_state_read_fd(fd, trigger, &provider, /* ret_action= */ NULL);
        if (r >= 0)
                /* Copy what we just validated, and keep any other fields a tool may have put there. */
                r = copy_file_atomic_at(fd, /* from= */ NULL, AT_FDCWD, state, 0644, COPY_REPLACE|COPY_MAC_CREATE);
        if (r >= 0)
                r = RET_NERRNO(unlink(trigger));
        if (r >= 0) {
                if (ret_provider)
                        *ret_provider = TAKE_PTR(provider);
                return 1;
        }

        /* -ELOOP, -EISDIR, -EBADFD: not a regular file, -EBADMSG, -EINVAL: not the fields we expect */
        bool foreign = IN_SET(r, -ELOOP, -EISDIR, -EBADFD, -EBADMSG, -EINVAL);

        if (unlink(state) < 0 && errno != ENOENT && foreign)
                return -errno;
        if (!foreign)
                return r;

        log_debug_errno(r, "'%s' is not a valid offline update trigger file, leaving it in place: %m", trigger);

        if (ret_provider)
                *ret_provider = NULL;
        return 0;
}
