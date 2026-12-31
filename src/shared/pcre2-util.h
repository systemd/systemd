/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "dlopen-note.h"
#include "forward.h"

#if HAVE_PCRE2
#ifndef SYSTEMD_CFLAGS_MARKER_LIBPCRE2
#  error "missing libpcre2_cflags in meson dependency."
#endif

#include "dlfcn-util.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h> /* IWYU pragma: export */

extern DLSYM_PROTOTYPE(pcre2_match_data_create);
extern DLSYM_PROTOTYPE(pcre2_match_data_free);
extern DLSYM_PROTOTYPE(pcre2_code_free);
extern DLSYM_PROTOTYPE(pcre2_compile);
extern DLSYM_PROTOTYPE(pcre2_get_error_message);
extern DLSYM_PROTOTYPE(pcre2_match);
extern DLSYM_PROTOTYPE(pcre2_get_ovector_pointer);
extern DLSYM_PROTOTYPE(pcre2_match_context_create);
extern DLSYM_PROTOTYPE(pcre2_match_context_free);
extern DLSYM_PROTOTYPE(pcre2_pattern_info);
extern DLSYM_PROTOTYPE(pcre2_set_callout);
extern DLSYM_PROTOTYPE(pcre2_set_heap_limit);

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(pcre2_match_data*, sym_pcre2_match_data_free, pcre2_match_data_freep, NULL);
DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(pcre2_match_context*, sym_pcre2_match_context_free, pcre2_match_context_freep, NULL);
#else

typedef struct pcre2_code pcre2_code;

static inline void sym_pcre2_code_free(pcre2_code *p) {
        assert(!p);
}

#endif

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(pcre2_code*, sym_pcre2_code_free, pcre2_code_freep, NULL);

extern const struct hash_ops pcre2_code_hash_ops_free;

typedef enum PatternCompileCase {
        PATTERN_COMPILE_CASE_AUTO,
        PATTERN_COMPILE_CASE_SENSITIVE,
        PATTERN_COMPILE_CASE_INSENSITIVE,
        _PATTERN_COMPILE_CASE_MAX,
        _PATTERN_COMPILE_CASE_INVALID = -EINVAL,
} PatternCompileCase;

int pattern_compile_and_log(const char *pattern, PatternCompileCase case_, pcre2_code **ret);
int pattern_matches_and_log(pcre2_code *compiled_pattern, const char *message, size_t size, size_t *ret_ovec);

/* Variants of the above for patterns from untrusted sources, with bounds on the resources they may consume */
int pattern_compile_untrusted(const char *pattern, size_t *size_left, pcre2_code **ret);
int pattern_matches_untrusted(pcre2_code *compiled_pattern, const char *message, size_t size, usec_t cpu_deadline);

int dlopen_pcre2(int log_level) _dlopen_loader_;
