/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "dlopen-note.h"
#include "forward.h"

int dlopen_dw(int log_level) _dlopen_loader_;
int dlopen_elf(int log_level) _dlopen_loader_;

bool dlopen_dw_has_dwfl_set_sysroot(void);

/* Parse an ELF object in a forked process, so that errors while iterating over
 * untrusted and potentially malicious data do not propagate to the main caller's process.
 * If fork_disable_dump, the child process will not dump core if it crashes. */
int parse_elf_object(
                int fd,
                const char *executable,
                const char *root,
                bool fork_disable_dump,
                char **ret,
                sd_json_variant **ret_package_metadata,
                sd_json_variant **ret_dlopen_metadata);

/* Checks if the executable that dumped core has a different build ID than the specified one. Returns > 0 if
 * so, 0 if they match, and < 0 if we cannot tell. Forks for the same reason as parse_elf_object(). */
int elf_core_executable_differs(int core_fd, int exe_fd);
