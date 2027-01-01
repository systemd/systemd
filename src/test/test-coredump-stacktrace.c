/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* This is a test program that intentionally segfaults so we can generate a
 * predictable-ish stack trace in tests. */

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

#include "memory-util.h"
#include "string-util.h"

__attribute__((noinline))
static void baz(int *x) {
        *x = rand();
}

__attribute__((noinline))
static void bar(void) {
        int * volatile x = NULL;

        baz(x);
}

__attribute__((noinline))
static void foo(void) {
        bar();
}

__attribute__((noinline))
static void large_frame(void) {
        /* Put the caller's frame beyond the BPF stack snapshot. Touch the entire buffer so the
         * compiler keeps the allocation and the pages are resident when we crash. */
        uint8_t padding[8 * 1024];

        explicit_bzero_safe(padding, sizeof(padding));
        foo();
}

static void* second_thread(void *userdata) {
        large_frame();
        return NULL;
}

int main(int argc, char *argv[]) {
        if (argc == 2 && streq(argv[1], "thread")) {
                pthread_t t;

                if (pthread_create(&t, NULL, second_thread, NULL) != 0)
                        return EXIT_FAILURE;

                (void) pthread_join(t, NULL);
        } else
                foo();

        return EXIT_FAILURE;
}
