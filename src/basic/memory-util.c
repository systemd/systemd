/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <threads.h>
#include <unistd.h>

#include "alloc-util.h"
#include "memory-util.h"

size_t page_size(void) {
        static thread_local size_t pgsz = 0;

        if (_likely_(pgsz > 0))
                return pgsz;

        long p = sysconf(_SC_PAGESIZE);
        assert(p > 0);

        pgsz = (size_t) p;
        return pgsz;
}

void* erase_and_free(void *p) {
        size_t l;

        if (!p)
                return NULL;

        l = MALLOC_SIZEOF_SAFE(p);
        explicit_bzero_safe(p, l);
        return mfree(p);
}

bool memeq_constant_time(const void *a, const void *b, size_t n) {
        const volatile uint8_t *x = a, *y = b;
        uint8_t d = 0;

        assert(a || n == 0);
        assert(b || n == 0);

        /* Compares without returning early, so that the time it takes does not reveal how many bytes
         * matched. Use this when comparing secrets. */

        for (size_t i = 0; i < n; i++)
                d |= x[i] ^ y[i];

        return d == 0;
}
