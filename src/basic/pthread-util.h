/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <pthread.h> /* IWYU pragma: export */

#include "context-analysis.h"
#include "forward.h"

/* A pthread mutex that the context analysis knows as a lock */
typedef struct _context_lock_("mutex") Mutex {
        pthread_mutex_t mutex;
} Mutex;

#define MUTEX_INITIALIZER { .mutex = PTHREAD_MUTEX_INITIALIZER }

static inline Mutex* mutex_lock_assert(Mutex *m) _acquires_(m) _returns_lock_(m) _no_context_analysis_ {
        assert_se(pthread_mutex_lock(&m->mutex) == 0);
        return m;
}

static inline void mutex_unlock_assertp(Mutex **m) _releases_(*m) _no_context_analysis_ {
        if (*m)
                assert_se(pthread_mutex_unlock(&(*m)->mutex) == 0);
}
