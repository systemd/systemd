/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "dlfcn-util.h"
#include "hash-funcs.h"
#include "log.h"
#include "pcre2-util.h"
#include "time-util.h"

#if HAVE_PCRE2
DLSYM_PROTOTYPE(pcre2_match_data_create) = NULL;
DLSYM_PROTOTYPE(pcre2_match_data_free) = NULL;
DLSYM_PROTOTYPE(pcre2_code_free) = NULL;
DLSYM_PROTOTYPE(pcre2_compile) = NULL;
DLSYM_PROTOTYPE(pcre2_get_error_message) = NULL;
DLSYM_PROTOTYPE(pcre2_match) = NULL;
DLSYM_PROTOTYPE(pcre2_get_ovector_pointer) = NULL;
DLSYM_PROTOTYPE(pcre2_match_context_create) = NULL;
DLSYM_PROTOTYPE(pcre2_match_context_free) = NULL;
DLSYM_PROTOTYPE(pcre2_pattern_info) = NULL;
DLSYM_PROTOTYPE(pcre2_set_callout) = NULL;
DLSYM_PROTOTYPE(pcre2_set_heap_limit) = NULL;

/* The maximum amount of memory to use for backtracking when matching an untrusted pattern, in KiB */
#define PATTERN_UNTRUSTED_HEAP_MAX_KIB (16U * 1024U)

/* How much work to do between two checks of the CPU clock when matching an untrusted pattern, very roughly in
 * bytes processed */
#define PATTERN_UNTRUSTED_WORK_PER_CHECK (256U * 1024U)

DEFINE_HASH_OPS_WITH_KEY_DESTRUCTOR(
        pcre2_code_hash_ops_free,
        pcre2_code,
        trivial_hash_func,
        trivial_compare_func,
        sym_pcre2_code_free);
#else
const struct hash_ops pcre2_code_hash_ops_free = {};
#endif

int dlopen_pcre2(int log_level) {
#if HAVE_PCRE2
        static void *pcre2_dl = NULL;

        LIBPCRE2_NOTE(suggested);

        /* So here's something weird: PCRE2 actually renames the symbols exported by the library via C
         * macros, so that the exported symbols carry a suffix "_8" but when used from C the suffix is
         * gone. In the argument list below we ignore this mangling. Surprisingly (at least to me), we
         * actually get away with that. That's because DLSYM_ARG() uses STRINGIFY() to generate a string
         * version of the symbol name, and that resolves the macro mapping implicitly already, so that the
         * string actually contains the "_8" suffix already due to that and we don't have to append it
         * manually anymore. C is weird. 🤯 */

        return dlopen_many_sym_or_warn(
                        &pcre2_dl, "libpcre2-8.so.0", log_level,
                        DLSYM_ARG(pcre2_match_data_create),
                        DLSYM_ARG(pcre2_match_data_free),
                        DLSYM_ARG(pcre2_code_free),
                        DLSYM_ARG(pcre2_compile),
                        DLSYM_ARG(pcre2_get_error_message),
                        DLSYM_ARG(pcre2_match),
                        DLSYM_ARG(pcre2_get_ovector_pointer),
                        DLSYM_ARG(pcre2_match_context_create),
                        DLSYM_ARG(pcre2_match_context_free),
                        DLSYM_ARG(pcre2_pattern_info),
                        DLSYM_ARG(pcre2_set_callout),
                        DLSYM_ARG(pcre2_set_heap_limit));
#else
        return log_full_errno(log_level, SYNTHETIC_ERRNO(EOPNOTSUPP),
                              "PCRE2 support is not compiled in.");
#endif
}

static int pattern_compile_internal(
                const char *pattern,
                PatternCompileCase case_,
                unsigned flags,
                int log_level,
                pcre2_code **ret) {

#if HAVE_PCRE2
        PCRE2_SIZE erroroffset;
        _cleanup_(pcre2_code_freep) pcre2_code *p = NULL;
        int errorcode, r;

        assert(pattern);

        r = dlopen_pcre2(log_level);
        if (r < 0)
                return r;

        if (case_ == PATTERN_COMPILE_CASE_INSENSITIVE)
                flags |= PCRE2_CASELESS;
        else if (case_ == PATTERN_COMPILE_CASE_AUTO) {
                _cleanup_(pcre2_match_data_freep) pcre2_match_data *md = NULL;
                bool has_case;
                _cleanup_(pcre2_code_freep) pcre2_code *cs = NULL;

                md = sym_pcre2_match_data_create(1, NULL);
                if (!md)
                        return log_oom_full(log_level);

                /* Don't use [[:upper:]] here, it only covers ASCII, while PCRE2_CASELESS covers all of Unicode
                 * in UTF-8 mode, including titlecase letters. */
                r = pattern_compile_internal("[\\p{Lu}\\p{Lt}]", PATTERN_COMPILE_CASE_SENSITIVE, /* flags= */ 0, log_level, &cs);
                if (r < 0)
                        return r;

                r = sym_pcre2_match(cs, (PCRE2_SPTR8) pattern, PCRE2_ZERO_TERMINATED, 0, 0, md, NULL);
                has_case = r >= 0;

                if (!has_case)
                        flags |= PCRE2_CASELESS;
        }

        log_debug("Doing case %s matching based on %s",
                  flags & PCRE2_CASELESS ? "insensitive" : "sensitive",
                  case_ != PATTERN_COMPILE_CASE_AUTO ? "request" : "pattern casing");

        /* Always operate in UTF-8 mode. Log messages are not necessarily valid UTF-8 however, hence set
         * PCRE2_MATCH_INVALID_UTF, so that invalid sequences simply never match, instead of making matching
         * fail altogether.
         *
         * \C matches a single byte even in UTF-8 mode, and might thus leave the matching point in the middle
         * of a character, which PCRE2 documents as having undefined results. Hence, never allow it. */
        flags |= PCRE2_UTF|PCRE2_MATCH_INVALID_UTF|PCRE2_NEVER_BACKSLASH_C;

        p = sym_pcre2_compile((PCRE2_SPTR8) pattern,
                              PCRE2_ZERO_TERMINATED, flags, &errorcode, &erroroffset, NULL);
        if (!p) {
                unsigned char buf[LINE_MAX];

                r = sym_pcre2_get_error_message(errorcode, buf, sizeof buf);

                return log_full_errno(log_level, SYNTHETIC_ERRNO(EINVAL),
                                      "Bad pattern \"%s\": %s", pattern,
                                      r < 0 ? "unknown error" : (char *)buf);
        }

        if (ret)
                *ret = TAKE_PTR(p);

        return 0;
#else
        return log_full_errno(log_level, SYNTHETIC_ERRNO(EOPNOTSUPP), "PCRE2 support is not compiled in.");
#endif
}

int pattern_compile_and_log(const char *pattern, PatternCompileCase case_, pcre2_code **ret) {
        return pattern_compile_internal(pattern, case_, /* flags= */ 0, LOG_ERR, ret);
}

int pattern_compile_untrusted(const char *pattern, size_t *size_left, pcre2_code **ret) {
#if HAVE_PCRE2
        _cleanup_(pcre2_code_freep) pcre2_code *p = NULL;
        size_t size;
        int r;

        assert(pattern);
        assert(size_left);
        assert(ret);

        /* Compiles a pattern for use with pattern_matches_untrusted(). The size of the compiled pattern is
         * subtracted from *size_left, and the pattern is refused if it is larger than that. (PCRE2 on its own
         * only enforces a limit on the size of each individual pattern.)
         *
         * PCRE2_AUTO_CALLOUT makes PCRE2 call us back before each item of the pattern it processes, which
         * pattern_matches_untrusted() relies on.
         *
         * Since the pattern is not under our control, only log at debug level. */

        r = pattern_compile_internal(pattern, PATTERN_COMPILE_CASE_AUTO, PCRE2_AUTO_CALLOUT, LOG_DEBUG, &p);
        if (r < 0)
                return r;

        r = sym_pcre2_pattern_info(p, PCRE2_INFO_SIZE, &size);
        if (r < 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to query size of compiled pattern.");

        if (size > *size_left)
                return log_debug_errno(SYNTHETIC_ERRNO(E2BIG), "Compiled patterns are too large, refusing.");

        *size_left -= size;
        *ret = TAKE_PTR(p);
        return 0;
#else
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "PCRE2 support is not compiled in.");
#endif
}

#if HAVE_PCRE2
typedef struct MatchBudget {
        usec_t cpu_deadline;
        size_t work;
} MatchBudget;

static int match_budget_callout(pcre2_callout_block *block, void *userdata) {
        MatchBudget *b = ASSERT_PTR(userdata);

        assert(block);

        /* Called before each item of the pattern is processed. Reading the CPU clock requires a syscall,
         * hence don't do that each time. The captured groups are copied on each backtracking point, hence take
         * their size into account. A single item might also scan the whole message, but typically only looks
         * at a few characters, hence only account for a fraction of the message size: this keeps the clock
         * checks cheap for regular patterns, while still bounding the work done between two of them. */
        b->work += 64 + block->subject_length / 16 + block->capture_top * 2 * sizeof(PCRE2_SIZE);
        if (b->work < PATTERN_UNTRUSTED_WORK_PER_CHECK)
                return 0;

        b->work = 0;

        return now(CLOCK_THREAD_CPUTIME_ID) >= b->cpu_deadline ? PCRE2_ERROR_CALLOUT : 0;
}
#endif

int pattern_matches_untrusted(pcre2_code *compiled_pattern, const char *message, size_t size, usec_t cpu_deadline) {
#if HAVE_PCRE2
        _cleanup_(pcre2_match_context_freep) pcre2_match_context *context = NULL;
        _cleanup_(pcre2_match_data_freep) pcre2_match_data *md = NULL;
        int r;

        assert(compiled_pattern);
        assert(message);
        assert(sym_pcre2_match); /* See pattern_matches_and_log() */

        /* Matches the message against a pattern compiled with pattern_compile_untrusted(), but gives up with
         * -ETIME once the CPU clock of the calling thread (i.e. CLOCK_THREAD_CPUTIME_ID) passes the specified
         * deadline, and with -ENOBUFS if one of PCRE2's own resource limits (i.e. the heap limit we set, or the
         * match and depth limits, which patterns may lower) is hit.
         *
         * Note that PCRE2's own match limit is not suitable for bounding the run-time: it applies
         * separately to each position in the message a match is attempted at, and does not take into account
         * how expensive each step is. */

        if (now(CLOCK_THREAD_CPUTIME_ID) >= cpu_deadline)
                return -ETIME;

        md = sym_pcre2_match_data_create(1, NULL);
        if (!md)
                return log_oom_debug();

        context = sym_pcre2_match_context_create(NULL);
        if (!context)
                return log_oom_debug();

        MatchBudget budget = {
                .cpu_deadline = cpu_deadline,
        };

        (void) sym_pcre2_set_callout(context, match_budget_callout, &budget);
        (void) sym_pcre2_set_heap_limit(context, PATTERN_UNTRUSTED_HEAP_MAX_KIB);

        r = sym_pcre2_match(compiled_pattern,
                            (const unsigned char *) message,
                            size,
                            0,      /* start at offset 0 in the subject */
                            0,      /* default options */
                            md,
                            context);
        if (r >= 0)
                return true;

        switch (r) {

        case PCRE2_ERROR_NOMATCH:
                return false;

        case PCRE2_ERROR_CALLOUT:
                return -ETIME;

        case PCRE2_ERROR_HEAPLIMIT:
        case PCRE2_ERROR_MATCHLIMIT:
        case PCRE2_ERROR_DEPTHLIMIT:
                return -ENOBUFS;

        case PCRE2_ERROR_NOMEMORY:
                return -ENOMEM;

        default:
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "Pattern matching failed with PCRE2 error %i.", r);
        }
#else
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "PCRE2 support is not compiled in.");
#endif
}

int pattern_matches_and_log(pcre2_code *compiled_pattern, const char *message, size_t size, size_t *ret_ovec) {
#if HAVE_PCRE2
        _cleanup_(pcre2_match_data_freep) pcre2_match_data *md = NULL;
        int r;

        assert(compiled_pattern);
        assert(message);
        /* pattern_compile_and_log() must be called before this function is called and that function already
         * dlopens pcre2 so we can assert on it being available here. */
        assert(sym_pcre2_match);

        md = sym_pcre2_match_data_create(1, NULL);
        if (!md)
                return log_oom();

        r = sym_pcre2_match(compiled_pattern,
                            (const unsigned char *)message,
                            size,
                            0,      /* start at offset 0 in the subject */
                            0,      /* default options */
                            md,
                            NULL);
        if (r == PCRE2_ERROR_NOMATCH)
                return false;
        if (r < 0) {
                unsigned char buf[LINE_MAX];

                r = sym_pcre2_get_error_message(r, buf, sizeof(buf));
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Pattern matching failed: %s",
                                       r < 0 ? "unknown error" : (char*) buf);
        }

        if (ret_ovec) {
                ret_ovec[0] = sym_pcre2_get_ovector_pointer(md)[0];
                ret_ovec[1] = sym_pcre2_get_ovector_pointer(md)[1];
        }

        return true;
#else
        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "PCRE2 support is not compiled in.");
#endif
}
