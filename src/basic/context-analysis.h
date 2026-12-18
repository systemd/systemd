/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

/* Annotations for clang's context analysis, see https://clang.llvm.org/docs/ThreadSafetyAnalysis.html.
 * Older clang versions can't follow a lock through a _cleanup_ variable. */
#if ENABLE_CONTEXT_ANALYSIS && defined(__clang__) && __clang_major__ >= 23
#  define _context_lock_(name)    __attribute__((capability(name)))
#  define _guarded_by_(...)       __attribute__((guarded_by(__VA_ARGS__)))
#  define _must_hold_(...)        __attribute__((requires_capability(__VA_ARGS__)))
#  define _acquires_(...)         __attribute__((acquire_capability(__VA_ARGS__)))
#  define _releases_(...)         __attribute__((release_capability(__VA_ARGS__)))
#  define _returns_lock_(x)       __attribute__((lock_returned(x)))
#  define _no_context_analysis_   __attribute__((no_thread_safety_analysis))
#else
#  define _context_lock_(name)
#  define _guarded_by_(...)
#  define _must_hold_(...)
#  define _acquires_(...)
#  define _releases_(...)
#  define _returns_lock_(x)
#  define _no_context_analysis_
#endif

/* A context lock that isn't backed by an object, e.g. a lock file. Only the analysis looks at it, any
 * other reference fails to link. */
#define DECLARE_CONTEXT_LOCK_TOKEN(name)                                \
        struct _context_lock_("lock") context_lock_token_##name {};     \
        extern const struct context_lock_token_##name *const name
