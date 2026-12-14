/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-id128.h"
#include "sd-json.h"

#include "fd-util.h"
#include "fileio.h"
#include "id128-util.h"
#include "rm-rf.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "user-record.h"

#define USER(ret, ...)                          \
        ({                                      \
                typeof(ret) _r = (ret);         \
                user_record_unref(*_r);         \
                ASSERT_OK(user_record_build((ret), SD_JSON_BUILD_OBJECT(SD_JSON_BUILD_PAIR_STRING("disposition", "regular"), __VA_ARGS__))); \
                0;                              \
        })

TEST(shell_validation) {
        static const char * const invalid_shells[] = {
                "sh",
                "/bin/sh\nbad",
                "/bin/sh:bad",
                "/bin/sh/",
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_(user_record_unrefp) UserRecord *u = NULL;
        sd_id128_t mid;
        int r;

        FOREACH_ELEMENT(shell, invalid_shells) {
                ASSERT_ERROR(user_record_build(
                                             &u,
                                             SD_JSON_BUILD_OBJECT(
                                                             SD_JSON_BUILD_PAIR_STRING("disposition", "regular"),
                                                             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
                                                             SD_JSON_BUILD_PAIR_STRING("shell", *shell))),
                             EINVAL);
                ASSERT_NULL(u);
        }

        ASSERT_OK(sd_json_buildo(&v,
                                 SD_JSON_BUILD_PAIR_STRING("disposition", "regular"),
                                 SD_JSON_BUILD_PAIR_STRING("userName", "test"),
                                 SD_JSON_BUILD_PAIR_STRING("shell", "bash")));
        ASSERT_NOT_NULL(u = user_record_new());
        ASSERT_OK(user_record_load(u, v, USER_RECORD_LOAD_FULL|USER_RECORD_PERMISSIVE));
        ASSERT_STREQ(u->user_name, "test");
        ASSERT_NULL(u->shell);
        ASSERT_STREQ(user_record_shell(u), DEFAULT_USER_SHELL);
        u = user_record_unref(u);

        USER(&u,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("shell", "/bin/sh"));
        ASSERT_STREQ(u->shell, "/bin/sh");
        ASSERT_STREQ(user_record_shell(u), "/bin/sh");
        u = user_record_unref(u);

        r = sd_id128_get_machine(&mid);
        if (ERRNO_IS_NEG_MACHINE_ID_UNSET(r))
                return (void) log_tests_skipped("/etc/machine-id missing");
        ASSERT_OK(r);

        FOREACH_ELEMENT(shell, invalid_shells) {
                ASSERT_ERROR(user_record_build(
                                             &u,
                                             SD_JSON_BUILD_OBJECT(
                                                             SD_JSON_BUILD_PAIR_STRING("disposition", "regular"),
                                                             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
                                                             SD_JSON_BUILD_PAIR_ARRAY(
                                                                             "perMachine",
                                                                             SD_JSON_BUILD_OBJECT(
                                                                                             SD_JSON_BUILD_PAIR_ID128("matchMachineId", mid),
                                                                                             SD_JSON_BUILD_PAIR_STRING("shell", *shell))))),
                             EINVAL);
                ASSERT_NULL(u);

                ASSERT_ERROR(user_record_build(
                                             &u,
                                             SD_JSON_BUILD_OBJECT(
                                                             SD_JSON_BUILD_PAIR_STRING("disposition", "regular"),
                                                             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
                                                             SD_JSON_BUILD_PAIR_OBJECT(
                                                                             "status",
                                                                             SD_JSON_BUILD_PAIR_OBJECT(
                                                                                             SD_ID128_TO_STRING(mid),
                                                                                             SD_JSON_BUILD_PAIR_STRING("fallbackShell", *shell))))),
                             EINVAL);
                ASSERT_NULL(u);
        }

        USER(&u,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("shell", "/bin/sh"),
             SD_JSON_BUILD_PAIR_ARRAY(
                             "perMachine",
                             SD_JSON_BUILD_OBJECT(
                                             SD_JSON_BUILD_PAIR_ID128("matchMachineId", mid),
                                             SD_JSON_BUILD_PAIR_STRING("shell", "/bin/bash"))),
             SD_JSON_BUILD_PAIR_OBJECT(
                             "status",
                             SD_JSON_BUILD_PAIR_OBJECT(
                                             SD_ID128_TO_STRING(mid),
                                             SD_JSON_BUILD_PAIR_STRING("fallbackShell", "/bin/zsh"),
                                             SD_JSON_BUILD_PAIR_BOOLEAN("useFallback", true))));
        ASSERT_STREQ(u->shell, "/bin/bash");
        ASSERT_STREQ(u->fallback_shell, "/bin/zsh");
        ASSERT_STREQ(user_record_shell(u), "/bin/zsh");
}

TEST(self_changes) {
        _cleanup_(user_record_unrefp) UserRecord *curr = NULL, *new = NULL;

        /* not allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 11111));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 99999));
        ASSERT_FALSE(user_record_self_changes_allowed(curr, new));

        /* manually allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 11111),
             SD_JSON_BUILD_PAIR_ARRAY("selfModifiableFields", SD_JSON_BUILD_STRING("notInHardCodedList")));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_ARRAY("selfModifiableFields", SD_JSON_BUILD_STRING("notInHardCodedList")),
             /* change in order shouldn't affect things */
             SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 99999));
        ASSERT_TRUE(user_record_self_changes_allowed(curr, new));

        /* default allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("realName", "Old Name"));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("realName", "New Name"));
        ASSERT_TRUE(user_record_self_changes_allowed(curr, new));

        /* introduced new default allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("realName", "New Name"));
        ASSERT_TRUE(user_record_self_changes_allowed(curr, new));

        /* introduced new not allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 99999));
        ASSERT_FALSE(user_record_self_changes_allowed(curr, new));

        /* privileged section: default allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_OBJECT("privileged",
                                    SD_JSON_BUILD_PAIR_STRING("passwordHint", "Old Hint")));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_OBJECT("privileged",
                                    SD_JSON_BUILD_PAIR_STRING("passwordHint", "New Hint")));
        ASSERT_TRUE(user_record_self_changes_allowed(curr, new));

        /* privileged section: not allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_OBJECT("privileged",
                                    SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 11111)));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_OBJECT("privileged",
                                    SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 99999)));
        ASSERT_FALSE(user_record_self_changes_allowed(curr, new));

        /* privileged section: manually allowlisted */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_ARRAY("selfModifiablePrivileged", SD_JSON_BUILD_STRING("notInHardCodedList")),
             SD_JSON_BUILD_PAIR_OBJECT("privileged",
                                    SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 11111)));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_ARRAY("selfModifiablePrivileged", SD_JSON_BUILD_STRING("notInHardCodedList")),
             SD_JSON_BUILD_PAIR_OBJECT("privileged",
                                    SD_JSON_BUILD_PAIR_UNSIGNED("notInHardCodedList", 99999)));
        ASSERT_TRUE(user_record_self_changes_allowed(curr, new));

        /* birthDate is NOT self-modifiable (admin-only) */
        USER(&curr,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("birthDate", "1990-01-01"));
        USER(&new,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_STRING("birthDate", "1990-06-15"));
        ASSERT_FALSE(user_record_self_changes_allowed(curr, new));
}

TEST(load_extra_self_modifiable_blobs) {
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        _cleanup_strv_free_ char **blobs = NULL;
        _cleanup_close_ int root_fd = -EBADF;

        ASSERT_OK(root_fd = mkdtemp_open(/* template= */ NULL, O_PATH, &root));

        /* Missing configuration directories are fine, and the loader does not add built-in defaults. */
        ASSERT_OK(user_record_load_extra_self_modifiable_blobs(root, &blobs));
        ASSERT_NULL(blobs);

        ASSERT_OK(write_string_file_at(
                          root_fd, "usr/lib/systemd/homed-self-modifiable-blobs.d/50-test.conf",
                          "\n"
                          "  # Comment\n"
                          "\t; Another comment\n"
                          " \t \n"
                          "  project-z \t\n"
                          "\tproject-A_1.~  \n"
                          "project-z\n"
                          "avatar\n"
                          "avatar\n"
                          ".hidden\n"
                          "../escape\n"
                          "/absolute\n"
                          "with spaces\n"
                          "special@chars\n"
                          "with=equals\n"
                          "файл\n"
                          "inline-comment # not stripped\n"
                          "project-last",
                          WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_MKDIR_0755|WRITE_STRING_FILE_AVOID_NEWLINE));

        ASSERT_OK(user_record_load_extra_self_modifiable_blobs(root, &blobs));
        ASSERT_STRV_EQ(blobs, STRV_MAKE("avatar", "project-A_1.~", "project-last", "project-z"));
}

TEST(self_modifiable_blob_dropin_precedence) {
        static const struct {
                const char *path;
                const char *contents;
        } files[] = {
                { "usr/lib/systemd/homed-self-modifiable-blobs.d/10-vendor.conf",     "vendor-blob\nshared-blob" },
                { "usr/local/lib/systemd/homed-self-modifiable-blobs.d/20-local.conf", "local-blob\nshared-blob" },
                { "run/systemd/homed-self-modifiable-blobs.d/30-runtime.conf",        "runtime-blob" },
                { "etc/systemd/homed-self-modifiable-blobs.d/40-admin.conf",          "admin-blob" },
                { "usr/lib/systemd/homed-self-modifiable-blobs.d/50-override.conf",   "vendor-choice" },
                { "usr/local/lib/systemd/homed-self-modifiable-blobs.d/50-override.conf", "local-choice" },
                { "run/systemd/homed-self-modifiable-blobs.d/50-override.conf",       "runtime-choice" },
                { "etc/systemd/homed-self-modifiable-blobs.d/50-override.conf",       "admin-choice" },
                { "usr/lib/systemd/homed-self-modifiable-blobs.d/60-masked.conf",     "masked-blob" },
                { "usr/lib/systemd/homed-self-modifiable-blobs.d/70-empty.conf",      "empty-masked-blob" },
                { "etc/systemd/homed-self-modifiable-blobs.d/70-empty.conf",          "" },
                { "etc/systemd/homed-self-modifiable-blobs.d/80-ignored.txt",         "ignored-blob" },
        };
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        _cleanup_strv_free_ char **blobs = NULL;
        _cleanup_close_ int root_fd = -EBADF;

        ASSERT_OK(root_fd = mkdtemp_open(/* template= */ NULL, O_PATH, &root));

        FOREACH_ELEMENT(f, files)
                ASSERT_OK(write_string_file_at(root_fd, f->path, f->contents,
                                               WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_MKDIR_0755|
                                               WRITE_STRING_FILE_AVOID_NEWLINE));

        ASSERT_OK_ERRNO(symlinkat("/dev/null", root_fd, "etc/systemd/homed-self-modifiable-blobs.d/60-masked.conf"));

        ASSERT_OK(user_record_load_extra_self_modifiable_blobs(root, &blobs));
        ASSERT_STRV_EQ(blobs, STRV_MAKE("admin-blob", "admin-choice", "local-blob",
                                       "runtime-blob", "shared-blob", "vendor-blob"));
        blobs = strv_free(blobs);

        ASSERT_OK_ERRNO(unlinkat(root_fd, "etc/systemd/homed-self-modifiable-blobs.d/50-override.conf", 0));
        ASSERT_OK(user_record_load_extra_self_modifiable_blobs(root, &blobs));
        ASSERT_STRV_EQ(blobs, STRV_MAKE("admin-blob", "local-blob", "runtime-blob",
                                       "runtime-choice", "shared-blob", "vendor-blob"));
        blobs = strv_free(blobs);

        ASSERT_OK_ERRNO(unlinkat(root_fd, "run/systemd/homed-self-modifiable-blobs.d/50-override.conf", 0));
        ASSERT_OK(user_record_load_extra_self_modifiable_blobs(root, &blobs));
        ASSERT_STRV_EQ(blobs, STRV_MAKE("admin-blob", "local-blob", "local-choice",
                                       "runtime-blob", "shared-blob", "vendor-blob"));
        blobs = strv_free(blobs);

        ASSERT_OK_ERRNO(unlinkat(root_fd, "usr/local/lib/systemd/homed-self-modifiable-blobs.d/50-override.conf", 0));
        ASSERT_OK(user_record_load_extra_self_modifiable_blobs(root, &blobs));
        ASSERT_STRV_EQ(blobs, STRV_MAKE("admin-blob", "local-blob", "runtime-blob",
                                       "shared-blob", "vendor-blob", "vendor-choice"));
}

TEST(self_modifiable_blobs_override) {
        _cleanup_(user_record_unrefp) UserRecord *u = NULL;

        USER(&u,
             SD_JSON_BUILD_PAIR_STRING("userName", "test"),
             SD_JSON_BUILD_PAIR_ARRAY("selfModifiableBlobs", SD_JSON_BUILD_STRING("project-blob")));
        ASSERT_STRV_EQ((char**) user_record_self_modifiable_blobs(u), STRV_MAKE("project-blob"));

        /* Exercise the getter's distinction between an unset list and an allocated empty list. */
        u->self_modifiable_blobs = strv_free(u->self_modifiable_blobs);
        ASSERT_NOT_NULL(u->self_modifiable_blobs = strv_new(NULL));
        ASSERT_NOT_NULL(user_record_self_modifiable_blobs(u));
        ASSERT_NULL(user_record_self_modifiable_blobs(u)[0]);

        u->disposition = USER_SYSTEM;
        ASSERT_NOT_NULL(user_record_self_modifiable_blobs(u));
        u->self_modifiable_blobs = strv_free(u->self_modifiable_blobs);
        ASSERT_NULL(user_record_self_modifiable_blobs(u));
}

DEFINE_TEST_MAIN(LOG_INFO);
