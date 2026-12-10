/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercises bootctl's random-seed verb against a throwaway ESP tree under a temporary directory:
 * no UEFI firmware, no block devices. $SYSTEMD_RELAX_ESP_CHECKS relaxes the ESP verification, and
 * touch_variables() is stubbed out so the verb's EFI system-token phase never runs. The option
 * globals are stand-ins for the ones the bootctl dispatch TU normally defines; this scaffolding is
 * the seed of a shared verb-test support layer that the remaining bootctl verbs will be covered
 * on top of. */

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "alloc-util.h"
#include "bootctl.h"
#include "bootctl-random-seed.h"
#include "bootctl-util.h"
#include "mkdir.h"
#include "path-util.h"
#include "random-util.h"
#include "rm-rf.h"
#include "tests.h"
#include "tmpfile-util.h"

/* Stand-ins for the option globals the bootctl dispatch TU (bootctl.c) normally defines; the verb
 * TU is linked directly into the test, so the globals it references must be provided here. */
char *arg_root = NULL;
char *arg_esp_path = NULL;
bool arg_install_random_seed = false;

GracefulMode arg_graceful(void) {
        return ARG_GRACEFUL_YES;
}

/* Keeps the verb's EFI system-token phase out of the test: no firmware variables are touched. */
bool touch_variables(void) {
        return false;
}

static void cleanup_root(char **p) {
        assert(p);

        if (*p) {
                (void) rm_rf(*p, REMOVE_PHYSICAL|REMOVE_ROOT);
                *p = mfree(*p);
        }
}

TEST(random_seed_writes_seed_file) {
        _cleanup_(cleanup_root) char *root = NULL;
        _cleanup_free_ char *esp = NULL, *seed = NULL;
        struct stat st;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &root));

        esp = path_join(root, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_OK(mkdir_p(esp, 0700));

        ASSERT_EQ(setenv("SYSTEMD_RELAX_ESP_CHECKS", "1", /* overwrite= */ true), 0);

        arg_root = strdup(root);
        arg_esp_path = strdup("esp"); /* preset: a heap value the verb must not orphan */
        arg_install_random_seed = true;
        ASSERT_NOT_NULL(arg_root);
        ASSERT_NOT_NULL(arg_esp_path);

        ASSERT_EQ(verb_random_seed(/* argc= */ 0, /* argv= */ NULL, /* _data= */ 0, /* userdata= */ NULL), 0);

        seed = path_join(root, "esp/loader/random-seed");
        ASSERT_NOT_NULL(seed);
        ASSERT_OK(fstatat(AT_FDCWD, seed, &st, /* flags= */ 0));
        ASSERT_EQ(st.st_size, (off_t) RANDOM_EFI_SEED_SIZE);

        /* The verb resolves the ESP into a local, leaving the --esp-path= option untouched;
         * overwriting the option in place is what leaked the previous value. */
        ASSERT_STREQ(arg_esp_path, "esp");

        arg_root = mfree(arg_root);
        arg_esp_path = mfree(arg_esp_path);
}

DEFINE_TEST_MAIN(LOG_INFO);