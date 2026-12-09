/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

/* Shared support routines for the bootctl verb unit tests (test-bootctl-*.c). Each test links the
 * verb translation units without bootctl.c, so it supplies the bootctl option globals and the
 * acquire_* and arg_graceful stand-ins itself; this header and test-bootctl-support.c carry only the
 * self-contained helpers that were previously copy-pasted into every test TU. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bootctl.h"
#include "fileio.h"

/* --- bootctl option state -------------------------------------------------------------------------
 * bootctl.h declares the option globals extern; test-bootctl-support.c defines them. The args_*
 * helpers snapshot/restore them so each verb call in a test sees a pristine command line, modelling
 * bootctl's one-process-per-invocation boundary. */

extern GracefulMode test_graceful_mode;

void args_reset(void);
void args_save(void);
void args_restore(void);

/* Verb entry-point signature (verb_install, verb_link, …). run_verb() invokes one with a
 * one-argument command line after reinstating the saved option state. */
typedef int verb_func(int argc, char *argv[], uintptr_t data, void *userdata);

int run_verb(verb_func *func, const char *name);

/* A throwaway root/ESP tree under a temporary directory. */
typedef struct Sandbox {
        char *root;
} Sandbox;

/* Joins rel onto the sandbox root; allocates the result. */
char *sandbox_path(const Sandbox *sb, const char *rel);
/* Recursively deletes the sandbox root; a _cleanup_ handler. */
void sandbox_unlink(Sandbox *sb);
/* Creates rel below the sandbox root. */
int mkdir_rel(const char *root, const char *rel);
/* Points arg_root/arg_esp_path at the sandbox. */
void args_use_sandbox(Sandbox *sb);

/* strdup() that tolerates NULL (glibc's strdup(NULL) is undefined behavior). */
char *strdup_allow_null(const char *s);
/* True if stat() succeeds; follows symlinks. */
bool path_exists(const char *path);

/* Thin alias for read_full_file() without the size out-param; the tests never need the length. */
static inline int read_text_file(const char *path, char **ret) {
        return read_full_file(path, ret, /* ret_size= */ NULL);
}

/* --- UKI factory -------------------------------------------------------------------------
 * Fabricates a structurally valid UKI at run time (a synthetic ELF kernel wrapped by ukify and
 * this build tree's boot stub), cached in `factory`. Tests that need a UKI open with
 * FACTORY_REQUIRED(), which skips with a notice when the toolchain is unusable. */

typedef struct Factory {
        char *buffer;
        size_t size;
        uint16_t e_machine;
        int status;
        bool initialized;
} Factory;

extern Factory factory;

/* Writes a minimal valid ELF kernel: zeroed headers + one PT_LOAD segment of 0x90 (NOP) payload. */
int write_dummy_kernel(const char *path, uint16_t e_machine);
/* Lazily builds and caches the reference UKI; <0 if the ukify toolchain is unusable. */
int factory_ensure(void);
/* Writes the cached reference UKI to path (ensures the factory first). */
int factory_write_uki(const char *path);

/* Returns the line of an entry file (without the trailing newline) starting with prefix. */
const char *entry_line(const char *text, const char *prefix);

#define FACTORY_REQUIRED()                                                                 \
        do {                                                                                \
                if (factory_ensure() < 0) {                                                 \
                        log_notice("Skipping %s(): the ukify toolchain of this build tree is not usable.", \
                                   __FUNCTION__);                                           \
                        return;                                                             \
                }                                                                           \
        } while (false)

/* Skips the calling test when run as root: root (CAP_DAC_OVERRIDE) walks through the
 * directory permission seals that several tests strip to provoke an EACCES. */
#define NON_ROOT_REQUIRED()                                                             \
        do {                                                                            \
                if (geteuid() == 0) {                                                   \
                        log_notice("Skipping %s(): root bypasses the permission seal.", \
                                   __FUNCTION__);                                       \
                        return;                                                         \
                }                                                                       \
        } while (false)
