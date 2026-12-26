/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "system-update-util.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

TEST(system_update_apply_mode) {
        ASSERT_STREQ(system_update_apply_mode_to_string(SYSTEM_UPDATE_APPLY_SOFT_REBOOT), "soft-reboot");
        ASSERT_STREQ(system_update_apply_mode_to_string(SYSTEM_UPDATE_APPLY_FULL_REBOOT), "full-reboot");
        ASSERT_EQ(system_update_apply_mode_from_string("soft-reboot"), SYSTEM_UPDATE_APPLY_SOFT_REBOOT);
        ASSERT_EQ(system_update_apply_mode_from_string("full-reboot"), SYSTEM_UPDATE_APPLY_FULL_REBOOT);
        ASSERT_EQ(system_update_apply_mode_from_string("reboot"), _SYSTEM_UPDATE_APPLY_MODE_INVALID);
        ASSERT_EQ(system_update_apply_mode_from_string(NULL), _SYSTEM_UPDATE_APPLY_MODE_INVALID);
}

static void write_registration_file(const char *path, const char *contents, usec_t mtime) {
        struct timespec ts[2];

        ASSERT_OK(write_string_file(path, contents, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_ERRNO(chmod(path, 0644));

        timespec_store(&ts[0], mtime);
        ts[1] = ts[0];
        ASSERT_OK_ERRNO(utimensat(AT_FDCWD, path, ts, /* flags= */ 0));
}

static void add_registration(const char *dir, const char *name, const char *target) {
        ASSERT_OK_ERRNO(symlink(target, strjoina(dir, "/", name)));
}

static int read_registration(const char *dir, const char *name, SystemUpdateRegistration *ret) {
        return system_update_registration_read(strjoina(dir, "/", name), ret);
}

TEST(system_update_registration) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_(system_update_registration_done) SystemUpdateRegistration reg = {};
        const char *d, *s, *f, *old, *new;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-system-update-XXXXXX", &t));

        /* The registration directory, and one for the registration files of the providers */
        d = strjoina(t, "/registrations");
        ASSERT_OK_ERRNO(mkdir(d, 0755));
        s = strjoina(t, "/state");
        ASSERT_OK_ERRNO(mkdir(s, 0755));

        /* The return parameter is initialized also if nothing is found */
        reg.timestamp = 1;
        ASSERT_OK_ZERO(system_update_find_registration_full(d, &reg));
        ASSERT_NULL(reg.path);
        ASSERT_EQ(reg.timestamp, 0u);
        reg.timestamp = 1;
        ASSERT_OK_ZERO(system_update_find_registration_full(strjoina(d, "/nonexistent"), &reg));
        ASSERT_NULL(reg.path);
        ASSERT_EQ(reg.timestamp, 0u);

        /* Registrations must be symlinks */
        write_registration_file(strjoina(d, "/aaa-regular"), "APPLY_MODE=soft-reboot\n", 1 * USEC_PER_SEC);
        ASSERT_ERROR(read_registration(d, "aaa-regular", &reg), EINVAL);
        ASSERT_OK_ERRNO(mkdir(strjoina(d, "/aab-directory"), 0755));
        ASSERT_ERROR(read_registration(d, "aab-directory", &reg), EINVAL);

        /* Invalid registration files */
        f = strjoina(s, "/invalid-mode");
        write_registration_file(f, "APPLY_MODE=reboot\n", 1 * USEC_PER_SEC);
        add_registration(d, "aac-invalid-mode", f);
        ASSERT_ERROR(read_registration(d, "aac-invalid-mode", &reg), EBADMSG);

        f = strjoina(s, "/missing-mode");
        write_registration_file(f, "FOO=bar\n", 1 * USEC_PER_SEC);
        add_registration(d, "aad-missing-mode", f);
        ASSERT_ERROR(read_registration(d, "aad-missing-mode", &reg), EBADMSG);

        f = strjoina(s, "/writable");
        write_registration_file(f, "APPLY_MODE=soft-reboot\n", 1 * USEC_PER_SEC);
        ASSERT_OK_ERRNO(chmod(f, 0664));
        add_registration(d, "aae-writable", f);
        ASSERT_ERROR(read_registration(d, "aae-writable", &reg), EPERM);

        /* Targets must be absolute and normalized paths of regular files, and not symlinks themselves */
        add_registration(d, "aaf-relative", "../state/writable");
        ASSERT_ERROR(read_registration(d, "aaf-relative", &reg), EBADMSG);
        add_registration(d, "aag-unnormalized", strjoina(s, "/../state/missing-mode"));
        ASSERT_ERROR(read_registration(d, "aag-unnormalized", &reg), EBADMSG);
        add_registration(d, "aah-dangling", strjoina(s, "/nonexistent"));
        ASSERT_ERROR(read_registration(d, "aah-dangling", &reg), ENOENT);
        add_registration(d, "aai-chained", strjoina(d, "/aac-invalid-mode"));
        ASSERT_ERROR(read_registration(d, "aai-chained", &reg), ELOOP);
        add_registration(d, "aaj-directory", s);
        ASSERT_ERROR(read_registration(d, "aaj-directory", &reg), EISDIR);
        add_registration(d, "aak-device", "/dev/null");
        ASSERT_ERROR(read_registration(d, "aak-device", &reg), EBADFD);

        /* Hidden entries are ignored */
        f = strjoina(s, "/hidden");
        write_registration_file(f, "APPLY_MODE=soft-reboot\n", 1 * USEC_PER_SEC);
        add_registration(d, ".hidden", f);

        ASSERT_OK_ZERO(system_update_find_registration_full(d, &reg));

        /* A valid registration */
        new = strjoina(s, "/new");
        write_registration_file(new, "APPLY_MODE=full-reboot\n", 2000 * USEC_PER_SEC);
        add_registration(d, "aaa-new", new);

        ASSERT_OK_POSITIVE(system_update_find_registration_full(d, &reg));
        ASSERT_TRUE(endswith(reg.path, "/aaa-new"));
        ASSERT_STREQ(reg.target, new);
        ASSERT_EQ(reg.apply_mode, SYSTEM_UPDATE_APPLY_FULL_REBOOT);
        ASSERT_EQ(reg.timestamp, 2000 * USEC_PER_SEC);
        system_update_registration_done(&reg);

        /* The registration whose file is older wins, regardless of the name */
        old = strjoina(s, "/old");
        write_registration_file(old, "# comment\nAPPLY_MODE=\"soft-reboot\"\nOTHER=ignored\n", 1000 * USEC_PER_SEC);
        add_registration(d, "zzz-old", old);

        ASSERT_OK_POSITIVE(system_update_find_registration_full(d, &reg));
        ASSERT_TRUE(endswith(reg.path, "/zzz-old"));
        ASSERT_STREQ(reg.target, old);
        ASSERT_EQ(reg.apply_mode, SYSTEM_UPDATE_APPLY_SOFT_REBOOT);
        ASSERT_EQ(reg.timestamp, 1000 * USEC_PER_SEC);
        system_update_registration_done(&reg);

        /* On equal timestamps, the name decides */
        write_registration_file(old, "APPLY_MODE=soft-reboot\n", 2000 * USEC_PER_SEC);
        ASSERT_OK_POSITIVE(system_update_find_registration_full(d, &reg));
        ASSERT_TRUE(endswith(reg.path, "/aaa-new"));
}

TEST(system_update_state) {
        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        _cleanup_free_ char *provider = NULL, *action = NULL;
        const char *p;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-system-update-XXXXXX", &d));
        p = strjoina(d, "/state");

        ASSERT_ERROR(system_update_state_read(p, &provider, &action), ENOENT);

        ASSERT_OK(system_update_state_write(p, "/var/lib/foo/update", "poweroff"));
        ASSERT_OK(system_update_state_read(p, &provider, &action));
        ASSERT_STREQ(provider, "/var/lib/foo/update");
        ASSERT_STREQ(action, "poweroff");
        provider = mfree(provider);
        action = mfree(action);

        /* An existing file is never replaced, also not a dangling symlink */
        ASSERT_ERROR(system_update_state_write(p, "/var/lib/bar with space", "soft-reboot"), EEXIST);
        ASSERT_OK(system_update_state_read(p, &provider, /* ret_action= */ NULL));
        ASSERT_STREQ(provider, "/var/lib/foo/update");
        provider = mfree(provider);
        ASSERT_OK_ERRNO(unlink(p));
        ASSERT_OK_ERRNO(symlink("/nonexistent", p));
        ASSERT_ERROR(system_update_state_write(p, "/var/lib/bar with space", "soft-reboot"), EEXIST);
        ASSERT_OK_ERRNO(unlink(p));

        ASSERT_OK(system_update_state_write(p, "/var/lib/bar with space", "soft-reboot"));
        ASSERT_OK(system_update_state_read(p, &provider, /* ret_action= */ NULL));
        ASSERT_STREQ(provider, "/var/lib/bar with space");
        ASSERT_OK(system_update_state_read(p, /* ret_provider= */ NULL, &action));
        ASSERT_STREQ(action, "soft-reboot");
        provider = mfree(provider);
        action = mfree(action);

        /* Invalid content is refused */
        FOREACH_STRING(c,
                       "PROVIDER=/var/lib/foo/update\n",
                       "ACTION=reboot\n",
                       "PROVIDER=foo\nACTION=reboot\n",
                       "PROVIDER=/\nACTION=reboot\n",
                       "PROVIDER=/var/lib/foo/\nACTION=reboot\n",
                       "PROVIDER=/var/lib/../foo\nACTION=reboot\n",
                       "PROVIDER=/var/lib//foo\nACTION=reboot\n",
                       "PROVIDER=/var/lib/foo/update\nACTION=exit\n") {
                ASSERT_OK(write_string_file(p, c, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
                ASSERT_ERROR(system_update_state_read(p, &provider, &action), EBADMSG);
        }

        /* Old-style triggers are symlinks, which we must not interpret */
        ASSERT_OK_ERRNO(unlink(p));
        ASSERT_OK_ERRNO(symlink("/var/lib/system-update", p));
        ASSERT_ERROR(system_update_state_read(p, &provider, &action), ELOOP);
        ASSERT_OK_ERRNO(unlink(p));
        ASSERT_OK_ERRNO(mkdir(p, 0755));
        ASSERT_ERROR(system_update_state_read(p, &provider, &action), EISDIR);
}

TEST(system_update_trigger_move) {
        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        _cleanup_free_ char *provider = NULL, *action = NULL, *contents = NULL;
        const char *trigger, *state, *valid;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-system-update-XXXXXX", &d));
        trigger = strjoina(d, "/trigger");
        state = strjoina(d, "/state");

        /* Nothing to do without a trigger, and an existing state file is not touched */
        ASSERT_OK_ZERO(system_update_trigger_move(trigger, state, &provider));
        ASSERT_NULL(provider);
        ASSERT_ERROR_ERRNO(access(state, F_OK), ENOENT);

        ASSERT_OK(system_update_state_write(state, "/var/lib/foo/update", "poweroff"));
        ASSERT_OK_ZERO(system_update_trigger_move(trigger, state, /* ret_provider= */ NULL));
        ASSERT_OK_ERRNO(access(state, F_OK));

        /* A valid trigger replaces the state file and is copied verbatim */
        valid = "# comment\nPROVIDER=/var/lib/bar/update\nEXTRA=kept\nACTION=soft-reboot\n";
        ASSERT_OK(write_string_file(trigger, valid, WRITE_STRING_FILE_CREATE));
        ASSERT_OK_POSITIVE(system_update_trigger_move(trigger, state, &provider));
        ASSERT_STREQ(provider, "/var/lib/bar/update");
        provider = mfree(provider);
        ASSERT_ERROR_ERRNO(access(trigger, F_OK), ENOENT);
        ASSERT_OK(read_full_file(state, &contents, /* ret_size= */ NULL));
        ASSERT_STREQ(contents, valid);
        ASSERT_OK(system_update_state_read(state, &provider, &action));
        ASSERT_STREQ(provider, "/var/lib/bar/update");
        ASSERT_STREQ(action, "soft-reboot");
        provider = mfree(provider);

        /* Anything that is not a valid trigger file stays where it is, and takes a stale state file with it */
        ASSERT_OK(write_string_file(trigger, "PROVIDER=/var/lib/foo/update\n", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(system_update_trigger_move(trigger, state, &provider));
        ASSERT_NULL(provider);
        ASSERT_OK_ERRNO(access(trigger, F_OK));
        ASSERT_ERROR_ERRNO(access(state, F_OK), ENOENT);

        ASSERT_OK(system_update_state_write(state, "/var/lib/foo/update", "poweroff"));
        /* Content that does not even parse is treated the same */
        ASSERT_OK(write_string_file(trigger, "PROVIDER=/var/lib/foo/\xff\nACTION=reboot\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_ZERO(system_update_trigger_move(trigger, state, &provider));
        ASSERT_NULL(provider);
        ASSERT_OK_ERRNO(access(trigger, F_OK));
        ASSERT_ERROR_ERRNO(access(state, F_OK), ENOENT);
        ASSERT_OK_ERRNO(unlink(trigger));

        ASSERT_OK(system_update_state_write(state, "/var/lib/foo/update", "poweroff"));
        ASSERT_OK_ERRNO(symlink(state, trigger));
        ASSERT_OK_ZERO(system_update_trigger_move(trigger, state, &provider));
        ASSERT_NULL(provider);
        ASSERT_OK(access_nofollow(trigger, F_OK));
        ASSERT_ERROR_ERRNO(access(state, F_OK), ENOENT);
        ASSERT_OK_ERRNO(unlink(trigger));

        ASSERT_OK_ERRNO(mkdir(trigger, 0755));
        ASSERT_OK(write_string_file(strjoina(trigger, "/file"), valid, WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(system_update_trigger_move(trigger, state, &provider));
        ASSERT_NULL(provider);
        ASSERT_OK_ERRNO(access(strjoina(trigger, "/file"), F_OK));
        ASSERT_ERROR_ERRNO(access(state, F_OK), ENOENT);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
