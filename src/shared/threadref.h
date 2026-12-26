/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "pidref.h"

/* Much like PidRef references a process, ThreadRef references a specific thread of a process. It combines
 * a PidRef pinning the process with a thread PidRef (see pidref_is_thread()) pinning the thread itself, i.e.
 * one whose pidfd is allocated with PIDFD_THREAD. The latter is only available on kernels 6.9+; on older
 * kernels the thread PidRef carries no pidfd, and hence only the TID. */
typedef struct ThreadRef {
        PidRef process;
        PidRef thread;
} ThreadRef;

#define THREADREF_NULL (ThreadRef) { .process = PIDREF_NULL, .thread = PIDREF_NULL }

static inline bool threadref_is_set(const ThreadRef *t) {
        return t && pidref_is_set(&t->process) && pidref_is_thread(&t->thread);
}

/* Returns the TID of the referenced thread, or -ESRCH if the ThreadRef is not set */
static inline pid_t threadref_get_thread_id(const ThreadRef *t) {
        if (!threadref_is_set(t))
                return -ESRCH;

        return pidref_get_thread_id(&t->thread);
}

/* Initializes a ThreadRef for the specified thread of the specified process. If tid is zero the main thread
 * is referenced. Returns -ESRCH if the process is gone, and -ENXIO if the thread does not exist or is not
 * part of the process. */
int threadref_set(ThreadRef *t, const PidRef *process, pid_t tid);

/* Initializes a ThreadRef for the specified thread PidRef, deriving the process it belongs to. Returns -ENXIO
 * if the thread does not exist (anymore). */
int threadref_set_from_thread(ThreadRef *t, const PidRef *thread);

void threadref_done(ThreadRef *t);
int threadref_copy(const ThreadRef *t, ThreadRef *ret);

/* Checks whether both ThreadRefs reference the same thread. This uses pidref_equal() on both PidRefs, which
 * compares the pidfd inode numbers if available, i.e. on kernels that support thread pidfds (6.9+). On older
 * kernels only the PID and TID are compared, hence a recycled TID cannot be detected. */
bool threadref_equal(ThreadRef *a, ThreadRef *b);

#define TAKE_THREADREF(t) TAKE_GENERIC((t), ThreadRef, THREADREF_NULL)

/* Checks that the thread still exists, is still part of the process, and that neither the PID nor the TID
 * have been recycled. Returns -ESRCH if the process is gone, -ENXIO if the thread is gone. Should be called
 * after reading information about the thread from procfs. */
int threadref_verify(const ThreadRef *t);

/* Reads the name (i.e. the comm field) of the thread, and verifies the result via threadref_verify() */
int threadref_get_comm(const ThreadRef *t, char **ret);

/* Turns a ThreadRef into a ThreadId JSON object (see varlink-idl-common.c), i.e. a pair of ProcessId
 * objects, one for the process, one for the thread, and back. */
int json_variant_new_threadref(sd_json_variant **ret, ThreadRef *t);
int json_dispatch_threadref(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata);
