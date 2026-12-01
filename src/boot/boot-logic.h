/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline size_t boot_entry_file_info_size(
                size_t current_size,
                size_t file_name_offset,
                size_t file_name_size) {
        size_t required_size = file_name_offset + file_name_size;

        return current_size >= required_size ? current_size : required_size;
}

static inline bool boot_console_mode_is_valid(uint64_t mode) {
        return mode <= INT32_MAX;
}

static inline bool boot_entry_should_reboot_on_error(
                bool reboot_yes,
                bool reboot_auto,
                bool read_only,
                int64_t tries_left) {
        return reboot_yes || (reboot_auto && tries_left > 0 && !read_only);
}
