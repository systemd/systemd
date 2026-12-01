/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stddef.h>
#include <stdint.h>

#include "boot-logic.h"
#include "efi-string.h"
#include "proto/file-io.h"
#include "tests.h"

TEST(boot_entry_file_info_size) {
        const char16_t *current_name = u"loader+3.conf";
        const char16_t *next_name = u"loader+2-1.conf";
        size_t file_name_offset = offsetof(EFI_FILE_INFO, FileName);
        size_t current_size = file_name_offset + strsize16(current_name);
        size_t file_name_size = strsize16(next_name);
        size_t required_size = file_name_offset + file_name_size;

        ASSERT_LT(current_size, required_size);
        ASSERT_EQ(boot_entry_file_info_size(current_size, file_name_offset, file_name_size), required_size);
        ASSERT_EQ(boot_entry_file_info_size(required_size - 1, file_name_offset, file_name_size), required_size);
        ASSERT_EQ(boot_entry_file_info_size(required_size, file_name_offset, file_name_size), required_size);
        ASSERT_EQ(boot_entry_file_info_size(required_size + 1, file_name_offset, file_name_size), required_size + 1);
}

TEST(boot_console_mode_is_valid) {
        ASSERT_TRUE(boot_console_mode_is_valid(/* mode= */ 0));
        ASSERT_TRUE(boot_console_mode_is_valid(INT32_MAX));
        ASSERT_FALSE(boot_console_mode_is_valid((uint64_t) INT32_MAX + 1));
        ASSERT_FALSE(boot_console_mode_is_valid(UINT64_MAX));
}

TEST(boot_entry_should_reboot_on_error) {
        ASSERT_FALSE(boot_entry_should_reboot_on_error(
                             /* reboot_yes= */ false, /* reboot_auto= */ true, /* read_only= */ true, 3));
        ASSERT_TRUE(boot_entry_should_reboot_on_error(
                            /* reboot_yes= */ false, /* reboot_auto= */ true, /* read_only= */ false, 3));
        ASSERT_FALSE(boot_entry_should_reboot_on_error(
                             /* reboot_yes= */ false, /* reboot_auto= */ true, /* read_only= */ false, /* tries_left= */ 0));
        ASSERT_TRUE(boot_entry_should_reboot_on_error(
                           /* reboot_yes= */ true, /* reboot_auto= */ false, /* read_only= */ true, 3));
        ASSERT_FALSE(boot_entry_should_reboot_on_error(
                             /* reboot_yes= */ false, /* reboot_auto= */ false, /* read_only= */ false, 3));
}

DEFINE_TEST_MAIN(LOG_INFO);
