/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "discover-image.h"
#include "path-util.h"
#include "rm-rf.h"
#include "runtime-scope.h"
#include "tests.h"
#include "tmpfile-util.h"

TEST(image_in_search_path) {
        ASSERT_OK_POSITIVE(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, /* root= */ NULL, "/run/portables/foo.raw"));
        ASSERT_OK_POSITIVE(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, /* root= */ NULL, "/var/lib/portables/foo/"));
        ASSERT_OK_POSITIVE(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, "/", "/etc/portables/foo.raw"));
        ASSERT_OK_ZERO(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, /* root= */ NULL, "/run/portables"));
        ASSERT_OK_ZERO(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, /* root= */ NULL, "/run/portables/foo/bar.raw"));
        ASSERT_OK_ZERO(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, /* root= */ NULL, "/tmp/foo.raw"));
        ASSERT_OK_ZERO(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_MACHINE, /* root= */ NULL, "/run/portables/foo.raw"));

        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &root));

        _cleanup_free_ char *inside = ASSERT_NOT_NULL(path_join(root, "/run/portables/foo.raw"));
        ASSERT_OK_POSITIVE(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, root, inside));
        ASSERT_OK_ZERO(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, root, "/run/portables/foo.raw"));

        _cleanup_free_ char *outside = ASSERT_NOT_NULL(path_join(root, "/tmp/foo.raw"));
        ASSERT_OK_ZERO(image_in_search_path(RUNTIME_SCOPE_SYSTEM, IMAGE_PORTABLE, root, outside));
}

TEST(image_root_is_standard) {
        ASSERT_TRUE(image_root_is_standard(IMAGE_MACHINE, "/var/lib/machines"));
        ASSERT_TRUE(image_root_is_standard(IMAGE_MACHINE, "/run/machines"));
        ASSERT_TRUE(image_root_is_standard(IMAGE_MACHINE, "/var/lib/machines/"));
        ASSERT_TRUE(image_root_is_standard(IMAGE_MACHINE, "/run//machines/"));
        ASSERT_TRUE(image_root_is_standard(IMAGE_CONFEXT, "/var/lib/confexts"));
        ASSERT_TRUE(image_root_is_standard(IMAGE_CONFEXT, "/run/confexts/"));

        ASSERT_FALSE(image_root_is_standard(IMAGE_MACHINE, "/var/lib/confexts"));
        ASSERT_FALSE(image_root_is_standard(IMAGE_MACHINE, "/run/portables"));
        ASSERT_FALSE(image_root_is_standard(IMAGE_CONFEXT, "/var/lib/machines"));
        ASSERT_FALSE(image_root_is_standard(IMAGE_MACHINE, "/var/lib/machines/foo"));
        ASSERT_FALSE(image_root_is_standard(IMAGE_MACHINE, "/var/lib"));
        ASSERT_FALSE(image_root_is_standard(IMAGE_MACHINE, "/"));
        ASSERT_FALSE(image_root_is_standard(IMAGE_MACHINE, "/tmp"));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
