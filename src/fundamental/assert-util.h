/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#if !SD_BOOT
#  include <assert.h>
#endif

#include "macro.h"

#if SD_BOOT
        _noreturn_ void efi_assert(const char *expr, const char *file, unsigned line, const char *function);

        #ifdef NDEBUG
                #define assert(expr) ({ if (!(expr)) __builtin_unreachable(); })
                #define assert_not_reached() __builtin_unreachable()
        #else
                #define assert(expr) ({ _likely_(expr) ? VOID_0 : efi_assert(#expr, __FILE__, __LINE__, __func__); })
                #define assert_not_reached() efi_assert("Code should not be reached", __FILE__, __LINE__, __func__)
        #endif
        #define assert_se(expr) ({ _likely_(expr) ? VOID_0 : efi_assert(#expr, __FILE__, __LINE__, __func__); })
#else

/* Define a generic placeholder type for the GNU build ID ELF note. We could define this via the ELF types
 * from link.h, but we don't want to pull that into all our source files, hence abstract this away here, via
 * this empty placeholder type. Use the calls from elf-build-id.h to read it. */
typedef struct BuildIdRef {
        uint8_t _[0];
} BuildIdRef;

/* References the build ID of the ELF object this is used in, or NULL if we are built without build IDs, or with
 * a linker that doesn't understand our linker script. */
#if HAVE_BUILD_ID_SYMBOL
/* A linker script ensures this symbol always references the GNU ELF note section of the current ELF object. It's
 * weak so that we handle it gracefully if the symbol cannot be resolved, for example if our static libraries
 * are linked without the linker script. It's hidden to disable interposition, i.e. so that it is always resolved
 * within this ELF object, and never to the symbol of another one. */
_weak_ _hidden_ extern const BuildIdRef _elf_note_build_id[];
#  define BUILD_ID_REF_SELF _elf_note_build_id
#else
#  define BUILD_ID_REF_SELF ((const BuildIdRef*) NULL)
#endif

_noreturn_ void log_assert_failed(const char *text, const char *file, int line, const char *func, const BuildIdRef *build_id);
_noreturn_ void log_assert_failed_unreachable(const char *file, int line, const char *func, const BuildIdRef *build_id);

#ifdef __COVERITY__

/* Use special definitions of assertion macros in order to prevent
 * false positives of ASSERT_SIDE_EFFECT on Coverity static analyzer
 * for uses of assert_se() and assert_return().
 *
 * These definitions make expression go through a (trivial) function
 * call to ensure they are not discarded. Also use ! or !! to ensure
 * the boolean expressions are seen as such.
 *
 * This technique has been described and recommended in:
 * https://community.synopsys.com/s/question/0D534000046Yuzb/suppressing-assertsideeffect-for-functions-that-allow-for-sideeffects
 */

extern void __coverity_panic__(void);

static inline void __coverity_check__(int condition) {
        if (!condition)
                __coverity_panic__();
}

static inline int __coverity_check_and_return__(int condition) {
        return condition;
}

#define assert_message_se(expr, message) __coverity_check__(!!(expr))

#define assert_log(expr) __coverity_check_and_return__(!!(expr))

#else  /* ! __COVERITY__ */

#define assert_message_se(expr, message)                                \
        do {                                                            \
                if (_unlikely_(!(expr)))                                \
                        log_assert_failed(message, PROJECT_FILE, __LINE__, __func__, BUILD_ID_REF_SELF); \
        } while (false)

#endif  /* __COVERITY__ */

#define assert_se(expr) assert_message_se(expr, #expr)

/* We override the glibc assert() here. */
#undef assert
#ifdef NDEBUG
#define assert(expr) ({ if (!(expr)) __builtin_unreachable(); })
#else
#define assert(expr) assert_message_se(expr, #expr)
#endif

#define assert_not_reached()                                            \
        log_assert_failed_unreachable(PROJECT_FILE, __LINE__, __func__, BUILD_ID_REF_SELF)

#endif

/* This passes the argument through after (if asserts are enabled) checking that it is not null. */
#define ASSERT_PTR(expr) _ASSERT_PTR(expr, UNIQ_T(_expr_, UNIQ), assert)
#define ASSERT_SE_PTR(expr) _ASSERT_PTR(expr, UNIQ_T(_expr_, UNIQ), assert_se)
#define _ASSERT_PTR(expr, var, check)      \
        ({                                 \
                typeof(expr) var = (expr); \
                check(var);                \
                var;                       \
        })

#define ASSERT_NONNEG(expr)                              \
        ({                                               \
                typeof(expr) _expr_ = (expr), _zero = 0; \
                assert(_expr_ >= _zero);                 \
                _expr_;                                  \
        })

#define ASSERT_SE_NONNEG(expr)                           \
        ({                                               \
                typeof(expr) _expr_ = (expr), _zero = 0; \
                assert_se(_expr_ >= _zero);              \
                _expr_;                                  \
        })

/* Mark a pointer parameter as intentionally nullable. This is a no-op at runtime but suppresses
 * the coccinelle check-pointer-deref warning for parameters that are safely handled before any
 * dereference (e.g. passed to a NULL-safe helper like iovec_is_set()). */
#define POINTER_MAY_BE_NULL(ptr) ({ (void) (ptr); })

/* sizeof() does not evaluate its argument - it is a compile-time constant expression - so *ptr
 * inside sizeof() is not a real dereference. However, coccinelle cannot distinguish this from an
 * actual dereference, and when sizeof(*ptr) appears in a variable initializer the assert(ptr) that
 * follows cannot come first (declarations must precede statements). Use this macro in place
 * of sizeof() to avoid the false positive - coccinelle sees SIZEOF() as a function call (via
 * parsing_hacks.h) and never looks inside the argument. */
#define SIZEOF(x) sizeof(x)
