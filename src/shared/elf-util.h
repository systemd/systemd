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

#if ENABLE_COREDUMP_BPF
typedef struct ElfStackMapping {
        uint64_t start, end;
        dev_t device;
        ino_t inode;
        bool executable;
} ElfStackMapping;

typedef struct ElfStackSnapshot {
        pid_t pid;
        pid_t tid;
        uint64_t pc;
        const uint64_t *registers; /* In DWARF register order. */
        unsigned n_registers;
        uint64_t stack_address;
        const uint8_t *stack;
        size_t stack_size;
        const uint64_t *frames; /* Frame pointer chain, starting at pc. */
        size_t n_frames;
        FILE *maps;
        const ElfStackMapping *mappings;
        size_t n_mappings;
} ElfStackSnapshot;

/* Return the number of recovered frames, including the saved PC. */
int parse_elf_stack(const char *root, const ElfStackSnapshot *snapshot, char **ret, bool *ret_incomplete);
#endif
