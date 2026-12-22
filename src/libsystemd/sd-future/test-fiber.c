/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <signal.h>

#if HAVE_VALGRIND_VALGRIND_H
#  include <valgrind/valgrind.h>
#endif

#include "sd-event.h"
#include "sd-future.h"

#include "architecture.h"
#include "log-context.h"
#include "memory-util.h"
#include "pidref.h"
#include "process-util.h"
#include "tests.h"
#include "time-util.h"

static int simple_fiber(void *userdata) {
        int *value = ASSERT_PTR(userdata);
        return *value;
}

TEST(fiber_simple) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int value = 5;
        ASSERT_OK(sd_fiber_new(e, "simple", simple_fiber, &value, &f));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(sd_future_result(f), 5);
}

/* Fiber that yields once */
static int yielding_fiber(void *userdata) {
        int *counter = userdata;
        (*counter)++;

        sd_fiber_yield();

        (*counter)++;
        return 0;
}

/* Test: Single fiber that yields */
TEST(fiber_single_yield) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "yielding", yielding_fiber, &counter, &f));

        /* First iteration: fiber runs until first yield */
        ASSERT_EQ(counter, 0);
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(counter, 1);

        /* Second iteration: fiber runs from yield to completion */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(counter, 2);

        /* No more fibers to run */
        ASSERT_OK_ZERO(sd_event_loop(e));
}

static int counting_fiber(void *userdata) {
        int counter = 0;

        for (int i = 0; i < 5; i++) {
                counter++;
                sd_fiber_yield();
        }

        return counter;
}

/* Test: Multiple fibers yielding cooperatively */
TEST(fiber_multiple_yield) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *fibers[5] = {};
        CLEANUP_ELEMENTS(fibers, sd_future_unref_array_clear);

        for (size_t i = 0; i < ELEMENTSOF(fibers); i++) {
                _cleanup_free_ char *name = NULL;
                ASSERT_OK(asprintf(&name, "counting-%zu", i));
                ASSERT_OK(sd_fiber_new(e, name, counting_fiber, /* userdata= */ NULL, &fibers[i]));
        }

        ASSERT_OK(sd_event_loop(e));

        for (size_t i = 0; i < ELEMENTSOF(fibers); i++)
                ASSERT_OK_EQ(sd_future_result(fibers[i]), 5);
}

static int priority_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);

        (*counter)++;
        sd_fiber_yield();

        return *counter;
}

/* Test: Priority-based scheduling */
TEST(fiber_priority_ascending) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *fibers[5] = {};
        CLEANUP_ELEMENTS(fibers, sd_future_unref_array_clear);
        int counter = 0;

        for (size_t i = 0; i < ELEMENTSOF(fibers); i++) {
                _cleanup_free_ char *name = NULL;
                ASSERT_OK(asprintf(&name, "priority-%zu", i));
                ASSERT_OK(sd_fiber_new(e, name, priority_fiber, &counter, &fibers[i]));
                ASSERT_OK(sd_future_set_priority(fibers[i], i));
        }

        ASSERT_OK(sd_event_loop(e));

        /* The fibers have ascending priorities, so we the first one to run to completion,
         * followed by the second one, etc. */

        for (size_t i = 0; i < ELEMENTSOF(fibers); i++)
                ASSERT_EQ(sd_future_result(fibers[i]), (int) i + 1);
}

TEST(fiber_priority_identical) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *fibers[5] = {};
        CLEANUP_ELEMENTS(fibers, sd_future_unref_array_clear);
        int counter = 0;

        for (size_t i = 0; i < ELEMENTSOF(fibers); i++) {
                _cleanup_free_ char *name = NULL;
                ASSERT_OK(asprintf(&name, "priority-%zu", i));
                ASSERT_OK(sd_fiber_new(e, name, priority_fiber, &counter, &fibers[i]));
        }

        ASSERT_OK(sd_event_loop(e));

        /* The fibers have the same priorities, so we expect all of them to run once first, and then they'll
         * all run again another time, so they should all return the same value. */

        for (size_t i = 0; i < ELEMENTSOF(fibers); i++)
                ASSERT_EQ(sd_future_result(fibers[i]), (int) 5);
}

static int error_fiber(void *userdata) {
        return -ENOENT;
}

TEST(fiber_error_return) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "error", error_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(sd_future_result(f), -ENOENT);
}

static int cancel_fiber(void *userdata) {
        return sd_fiber_yield();
}

TEST(fiber_cancel_basic) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int value = 42;
        ASSERT_OK(sd_fiber_new(e, "cancel", cancel_fiber, &value, &f));

        ASSERT_OK(sd_future_cancel(f));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ECANCELED);
}

static int fiber_that_yields(void *userdata) {
        int *yield_count = userdata;
        int r;

        for (int i = 0; i < 5; i++) {
                (*yield_count)++;
                r = sd_fiber_yield();
                if (r < 0)
                        return r;  /* Propagate cancellation error */
        }

        return 0;
}

/* Test: fiber_yield() returns error when fiber is cancelled externally */
TEST(fiber_cancel_propagation_via_yield) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int yield_count = 0;
        ASSERT_OK(sd_fiber_new(e, "yielding", fiber_that_yields, &yield_count, &f));

        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(yield_count, 1);
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(yield_count, 2);

        ASSERT_OK(sd_future_cancel(f));

        ASSERT_OK(sd_event_loop(e));

        /* sd_fiber should have been cancelled */
        ASSERT_ERROR(sd_future_result(f), ECANCELED);
        ASSERT_EQ(yield_count, 2);
}

/* Test: Cancel a fiber that has already completed */
TEST(fiber_cancel_completed) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int value = 42;
        ASSERT_OK(sd_fiber_new(e, "simple", simple_fiber, &value, &f));

        /* Run the fiber to completion */
        ASSERT_OK(sd_event_loop(e));

        /* Canceling a completed fiber should be a no-op */
        ASSERT_OK(sd_future_cancel(f));
        ASSERT_EQ(sd_future_result(f), 42);
}

static int multiple_yield_fiber(void *userdata) {
        int *counter = userdata;
        int r;

        for (int i = 0; i < 3; i++) {
                (*counter)++;
                r = sd_fiber_yield();
                if (r < 0)
                        return r;
        }

        return 0;
}

/* Test: Cancel one fiber among multiple */
TEST(fiber_cancel_one_of_many) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *fibers[3] = {};
        CLEANUP_ELEMENTS(fibers, sd_future_unref_array_clear);
        int counters[3] = {0, 0, 0};
        for (size_t i = 0; i < ELEMENTSOF(fibers); i++)
                ASSERT_OK(sd_fiber_new(e, "multiple-yield", multiple_yield_fiber, &counters[i], &fibers[i]));

        /* Run one iteration - all fibers yield after incrementing once */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(counters[0], 1);
        ASSERT_EQ(counters[1], 1);
        ASSERT_EQ(counters[2], 1);

        /* Cancel the second fiber */
        ASSERT_OK(sd_future_cancel(fibers[1]));

        /* Run to completion */
        ASSERT_OK(sd_event_loop(e));

        /* First and third fibers should complete normally */
        ASSERT_EQ(counters[0], 3);
        ASSERT_EQ(counters[2], 3);
        ASSERT_EQ(sd_future_result(fibers[0]), 0);
        ASSERT_EQ(sd_future_result(fibers[2]), 0);

        /* Second fiber should be canceled with counter at 1 */
        ASSERT_EQ(counters[1], 1);
        ASSERT_EQ(sd_future_result(fibers[1]), -ECANCELED);
}

/* Test: sd_fiber_await() - wait for a fiber to complete */
static int slow_fiber(void *userdata) {
        int *counter = userdata;

        for (int i = 0; i < 3; i++) {
                (*counter)++;
                sd_fiber_yield();
        }

        return 42;
}

static int waiting_fiber(void *userdata) {
        sd_future *target = userdata;
        int r;

        r = sd_fiber_await(target);
        if (r < 0)
                return r;

        r = sd_future_result(target);
        return r == 42 ? 0 : -EIO;
}

TEST(fiber_wait_for_basic) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        /* Create target fiber with lower priority (runs second) */
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "slow", slow_fiber, &counter, &target));
        ASSERT_OK(sd_future_set_priority(target, 1));

        /* Create waiter fiber with higher priority (runs first) */
        ASSERT_OK(sd_fiber_new(e, "waiting", waiting_fiber, target, &waiter));
        ASSERT_OK(sd_future_set_priority(waiter, /* priority= */ 0));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_OK(sd_future_result(waiter));
        ASSERT_OK_EQ(sd_future_result(target), 42);
        ASSERT_EQ(counter, 3);
}

/* Test: wait for already completed fiber */
static int wait_for_completed_fiber(void *userdata) {
        sd_future *target = userdata;
        int r;

        r = sd_fiber_await(target);
        if (r < 0)
                return r;

        return sd_future_result(target);
}

TEST(fiber_wait_for_completed) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;
        int value = 100;

        /* Create target fiber with higher priority (runs first) */
        ASSERT_OK(sd_fiber_new(e, "simple", simple_fiber, &value, &target));
        ASSERT_OK(sd_future_set_priority(target, /* priority= */ 0));
        /* Create waiter fiber with lower priority (runs second, after target completes) */
        ASSERT_OK(sd_fiber_new(e, "wait-for-completed", wait_for_completed_fiber, target, &waiter));
        ASSERT_OK(sd_future_set_priority(waiter, 1));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_OK_EQ(sd_future_result(waiter), 100);
        ASSERT_OK_EQ(sd_future_result(target), 100);
}

/* Test: awaiting an already-resolved future completes immediately */
static int await_resolved_fiber(void *userdata) {
        sd_future *target = userdata;

        ASSERT_EQ((int) sd_future_state(target), (int) SD_FUTURE_RESOLVED);
        ASSERT_OK_ZERO(sd_fiber_await(target));
        ASSERT_OK_EQ(sd_future_result(target), 77);
        return 0;
}

TEST(fiber_await_resolved) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;
        int value = 77;

        /* Higher-priority target runs to completion before the waiter starts. */
        ASSERT_OK(sd_fiber_new(e, "target", simple_fiber, &value, &target));
        ASSERT_OK(sd_future_set_priority(target, /* priority= */ 0));
        ASSERT_OK(sd_fiber_new(e, "await-resolved", await_resolved_fiber, target, &waiter));
        ASSERT_OK(sd_future_set_priority(waiter, 1));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_OK(sd_future_result(waiter));
        ASSERT_OK_EQ(sd_future_result(target), 77);
}

/* Test: wait for cancelled fiber */
static int wait_for_cancelled_fiber(void *userdata) {
        sd_future *target = userdata;
        int r;

        r = sd_fiber_await(target);
        if (r < 0)
                return r;

        return sd_future_result(target);
}

TEST(fiber_wait_for_cancelled) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "yielding", fiber_that_yields, &counter, &target));
        ASSERT_OK(sd_fiber_new(e, "wait-for-cancelled", wait_for_cancelled_fiber, target, &waiter));

        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        ASSERT_OK(sd_future_cancel(target));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_ERROR(sd_future_result(waiter), ECANCELED);
        ASSERT_ERROR(sd_future_result(target), ECANCELED);
}

/* Test: multiple fibers waiting for the same target */
static int multi_waiter_fiber(void *userdata) {
        sd_future *target = userdata;
        int r;

        r = sd_fiber_await(target);
        if (r < 0)
                return r;

        return sd_future_result(target);
}

TEST(fiber_wait_for_multiple_waiters) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "slow", slow_fiber, &counter, &target));

        sd_future *waiters[3] = {};
        CLEANUP_ELEMENTS(waiters, sd_future_unref_array_clear);
        for (size_t i = 0; i < ELEMENTSOF(waiters); i++)
                ASSERT_OK(sd_fiber_new(e, "multi-waiter", multi_waiter_fiber, target, &waiters[i]));

        ASSERT_OK(sd_event_loop(e));

        for (size_t i = 0; i < ELEMENTSOF(waiters); i++)
                ASSERT_OK_EQ(sd_future_result(waiters[i]), 42);

        ASSERT_OK_EQ(sd_future_result(target), 42);
        ASSERT_EQ(counter, 3);
}

/* Test: chain of waiting fibers */
static int chain_waiter_fiber(void *userdata) {
        sd_future *target = userdata;
        int r;

        r = sd_fiber_await(target);
        if (r < 0)
                return r;

        r = sd_future_result(target);
        return r + 1;
}

TEST(fiber_wait_for_chain) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *fibers[5] = {};
        CLEANUP_ELEMENTS(fibers, sd_future_unref_array_clear);
        int value = 10;

        ASSERT_OK(sd_fiber_new(e, "simple", simple_fiber, &value, &fibers[0]));

        /* Each subsequent fiber waits for the previous and adds 1 */
        for (size_t i = 1; i < ELEMENTSOF(fibers); i++)
                ASSERT_OK(sd_fiber_new(e, "chain-waiter", chain_waiter_fiber, fibers[i - 1], &fibers[i]));

        ASSERT_OK(sd_event_loop(e));

        /* Check results: 10, 11, 12, 13, 14 */
        for (size_t i = 0; i < ELEMENTSOF(fibers); i++)
                ASSERT_OK_EQ(sd_future_result(fibers[i]), 10 + (int) i);
}

static int nested_run_inner_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);

        (*counter)++;
        int r = sd_fiber_yield();
        if (r < 0)
                return r;
        (*counter)++;

        return 0;
}

static int nested_run_outer_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);
        _cleanup_(sd_event_unrefp) sd_event *inner = NULL;
        _cleanup_(sd_future_unrefp) sd_future *nested = NULL;
        int r;

        /* Yield once before the nested loop: this forces the outer fiber to later resume through its own
         * siglongjmp back to its resume_context after the inner fiber_run() has executed, which is
         * exactly the path that breaks when the resume context is stored thread-globally instead of
         * per-fiber. */
        r = sd_fiber_yield();
        if (r < 0)
                return r;

        r = sd_event_new(&inner);
        if (r < 0)
                return r;

        r = sd_event_set_exit_on_idle(inner, true);
        if (r < 0)
                return r;

        /* Spawn a fiber on the inner event loop. Driving it via sd_event_loop(inner) causes fiber_run() to
         * be invoked while we are already executing inside fiber_run() for the outer fiber. */
        r = sd_fiber_new(inner, "inner", nested_run_inner_fiber, counter, &nested);
        if (r < 0)
                return r;

        r = sd_event_loop(inner);
        if (r < 0)
                return r;

        r = sd_future_result(nested);
        if (r < 0)
                return r;

        /* Yield again after the inner loop has returned. If the outer fiber's resume context was clobbered
         * by the nested fiber_run(), the siglongjmp underneath this yield would jump into an already
         * unwound stack frame. */
        return sd_fiber_yield();
}

TEST(fiber_nested_run) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *outer = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "outer", nested_run_outer_fiber, &counter, &outer));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(outer));

        /* The inner fiber incremented the counter once before yielding and once after resuming. */
        ASSERT_EQ(counter, 2);
}

static int nested_current_check_inner_fiber(void *userdata) {
        sd_future **slots = ASSERT_PTR(userdata);

        slots[1] = sd_fiber_get_current();
        int r = sd_fiber_yield();
        if (r < 0)
                return r;
        /* After resuming, the current fiber must still be us, not the outer fiber that was current when
         * fiber_run() re-entered. */
        if (sd_fiber_get_current() != slots[1])
                return -EBADF;

        return 0;
}

static int nested_current_check_outer_fiber(void *userdata) {
        sd_future **slots = ASSERT_PTR(userdata);
        _cleanup_(sd_event_unrefp) sd_event *inner = NULL;
        _cleanup_(sd_future_unrefp) sd_future *nested = NULL;
        int r;

        slots[0] = sd_fiber_get_current();

        r = sd_event_new(&inner);
        if (r < 0)
                return r;

        r = sd_event_set_exit_on_idle(inner, true);
        if (r < 0)
                return r;

        r = sd_fiber_new(inner, "inner", nested_current_check_inner_fiber, slots, &nested);
        if (r < 0)
                return r;

        r = sd_event_loop(inner);
        if (r < 0)
                return r;

        r = sd_future_result(nested);
        if (r < 0)
                return r;

        /* After the nested fiber_run() has returned, the current fiber must have been restored to the
         * outer fiber rather than left as NULL or pointing at the (now freed) inner fiber. */
        if (sd_fiber_get_current() != slots[0])
                return -EBADF;

        return 0;
}

TEST(fiber_nested_run_current_restored) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *slots[2] = {};
        _cleanup_(sd_future_unrefp) sd_future *outer = NULL;
        ASSERT_OK(sd_fiber_new(e, "outer", nested_current_check_outer_fiber, slots, &outer));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(outer));

        ASSERT_NOT_NULL(slots[0]);
        ASSERT_NOT_NULL(slots[1]);
        ASSERT_TRUE(slots[0] != slots[1]);
}

static int cancel_running_ancestor_fiber(void *userdata) {
        sd_future *ancestor = ASSERT_PTR(userdata);

        /* The ancestor is still executing on the call stack, but is not the current fiber. Cancelling
         * it must queue an interruption, not mistake its first invocation for an unstarted fiber. */
        ASSERT_TRUE(ancestor != sd_fiber_get_current());
        ASSERT_OK_POSITIVE(sd_future_cancel(ancestor));
        ASSERT_EQ(sd_future_state(ancestor), SD_FUTURE_PENDING);
        ASSERT_OK_ZERO(sd_future_cancel(ancestor));
        return 0;
}

static int running_ancestor_fiber(void *userdata) {
        bool *yield_first = ASSERT_PTR(userdata);
        _cleanup_(sd_event_unrefp) sd_event *inner = NULL;
        _cleanup_(sd_future_unrefp) sd_future *child = NULL;

        if (*yield_first)
                ASSERT_OK_ZERO(sd_fiber_yield());

        ASSERT_OK(sd_event_new(&inner));
        ASSERT_OK(sd_event_set_exit_on_idle(inner, true));
        ASSERT_OK(sd_fiber_new(inner, "cancel-ancestor", cancel_running_ancestor_fiber,
                               sd_fiber_get_current(), &child));

        /* The ready child is dispatched inline by the nested loop, without suspending the ancestor. */
        ASSERT_OK(sd_event_loop(inner));
        ASSERT_OK_ZERO(sd_future_result(child));
        ASSERT_ERROR(sd_fiber_suspend(), ECANCELED);

        /* Consuming the queued cancellation must leave us running, with no dispatch queued. */
        return sd_fiber_suspend();
}

TEST(fiber_cancel_running_ancestor) {
        bool yield_first;

        FOREACH_ARGUMENT(yield_first, false, true) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *f = NULL;

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_fiber_new(e, "running-ancestor", running_ancestor_fiber, &yield_first, &f));
                if (yield_first)
                        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

                ASSERT_EQ(sd_future_state(f), SD_FUTURE_PENDING);
                ASSERT_OK_ZERO(sd_event_run(e, /* timeout= */ 0));
                ASSERT_OK(sd_fiber_resume(f, 42));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                ASSERT_OK(sd_event_loop(e));
                ASSERT_EQ(sd_future_result(f), 42);
        }
}

static int nested_cancellation_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);
        _cleanup_(sd_future_cancel_wait_unrefp) sd_future *nested = NULL;
        int r;

        if (*counter >= 5)
                return sd_fiber_sleep(10 * USEC_PER_SEC);

        (*counter)++;

        _cleanup_free_ char *name = NULL;
        if (asprintf(&name, "nested-cancellation-%i", *counter) < 0)
                return -ENOMEM;

        /* Create a nested fiber within this fiber */
        r = sd_fiber_new(sd_fiber_get_event(), name, nested_cancellation_fiber, counter, &nested);
        if (r < 0)
                return r;

        /* Wait for the nested fiber to complete */
        r = sd_fiber_await(nested);
        if (r < 0)
                return r;

        /* If we got here without cancellation, verify the nested fiber completed */
        return sd_future_result(nested);
}

static int exit_loop_fiber(void *userdata) {
        /* Just exit the event loop, causing the outer fiber to be cancelled */
        return sd_event_exit(sd_fiber_get_event(), /* code= */ 0);
}

static int exit_ready_fiber(void *userdata) {
        ASSERT_ERROR(sd_fiber_yield(), ECANCELED);
        *(bool*) ASSERT_PTR(userdata) = true;
        return 0;
}

TEST(fiber_exit_ready) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        bool finished = false;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_fiber_new(e, "exit-ready", exit_ready_fiber, &finished, &f));

        /* Yield leaves the fiber READY without a queued result. The exit handler must deliver
         * cancellation and run it in the same dispatch, without needing another iteration. */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_FALSE(finished);
        ASSERT_OK(sd_event_exit(e, /* code= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        ASSERT_TRUE(finished);
        ASSERT_EQ(sd_future_state(f), SD_FUTURE_RESOLVED);
        ASSERT_OK_ZERO(sd_future_result(f));
        ASSERT_OK(sd_event_loop(e));
}

static int exit_ready_parent_fiber(void *userdata) {
        sd_future **ret_child = ASSERT_PTR(userdata);
        _cleanup_(sd_future_cancel_wait_unrefp) sd_future *child = NULL;

        ASSERT_OK(sd_fiber_new(sd_fiber_get_event(), "exit-ready-child", cancel_fiber,
                               /* userdata= */ NULL, &child));
        *ret_child = sd_future_ref(child);
        return sd_fiber_suspend();
}

TEST(fiber_exit_ready_child) {
        bool wake_during_exit;
        int result;

        FOREACH_ARGUMENT(wake_during_exit, false, true)
                FOREACH_ARGUMENT(result, 0, -ETIME, -ECANCELED) {
                        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                        _cleanup_(sd_future_unrefp) sd_future *parent = NULL, *child = NULL;

                        ASSERT_OK(sd_event_new(&e));
                        ASSERT_OK(sd_fiber_new(e, "exit-ready-parent", exit_ready_parent_fiber, &child, &parent));
                        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0)); /* Parent creates child and suspends. */
                        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0)); /* Child yields, leaving only its defer armed. */

                        if (result == -ECANCELED)
                                ASSERT_OK_POSITIVE(sd_future_cancel(child));
                        else if (result != 0)
                                ASSERT_OK(sd_fiber_resume(child, result));

                        ASSERT_OK(sd_event_exit(e, /* code= */ 0));
                        if (wake_during_exit)
                                /* A sticky interruption must not prevent the pending dispatch from moving
                                 * to the exit source, even between exit callbacks. */
                                ASSERT_OK(sd_fiber_resume(child, /* result= */ 0));

                        ASSERT_OK(sd_event_loop(e));
                        ASSERT_EQ(sd_future_state(child), SD_FUTURE_RESOLVED);
                        ASSERT_EQ(sd_future_state(parent), SD_FUTURE_RESOLVED);
                        ASSERT_ERROR(sd_future_result(child), ECANCELED);
                        ASSERT_ERROR(sd_future_result(parent), ECANCELED);
                }
}

TEST(fiber_nested_cancellation) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));

        int counter = 0;

        /* Create outer fiber with higher priority (runs first) */
        _cleanup_(sd_future_unrefp) sd_future *outer = NULL;
        ASSERT_OK(sd_fiber_new(e, "outer", nested_cancellation_fiber, &counter, &outer));

        /* Create exit fiber with lower priority (runs after all nested fibers have suspended) */
        _cleanup_(sd_future_unrefp) sd_future *exit_fiber = NULL;
        ASSERT_OK(sd_fiber_new(e, "exit-loop", exit_loop_fiber, /* userdata= */ NULL, &exit_fiber));
        ASSERT_OK(sd_future_set_priority(exit_fiber, 1));

        /* Run the event loop - the exit fiber should cause it to exit,
         * which should cancel the outer fiber, which should cancel the nested fiber, and so forth. */
        ASSERT_OK(sd_event_loop(e));

        /* The exit fiber should have completed successfully */
        ASSERT_OK(sd_future_result(exit_fiber));

        /* The outer fiber should have been cancelled */
        ASSERT_ERROR(sd_future_result(outer), ECANCELED);

        /* The nested fiber was created and incremented counter once before being cancelled */
        ASSERT_GT(counter, 0);
}

static int nested_fiber_cleanup_nested_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);
        int r;

        r = sd_fiber_sleep(10 * USEC_PER_SEC);
        if (r == -ECANCELED)
                (*counter)++;
        else if (r < 0)
                return r;

        return 0;
}

static int nested_fiber_cleanup_fiber(void *userdata) {
        _cleanup_(sd_future_cancel_wait_unrefp) sd_future *nested = NULL;
        int r;

        /* Create a nested fiber within this fiber. */
        r = sd_fiber_new(sd_fiber_get_event(), "nested", nested_fiber_cleanup_nested_fiber, userdata, &nested);
        if (r < 0)
                return r;

        /* Yield and then exit, the nested fiber should be cancelled. */
        return sd_fiber_yield();
}

TEST(nested_fiber_cleanup) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *outer = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "outer", nested_fiber_cleanup_fiber, &counter, &outer));

        ASSERT_OK(sd_event_loop(e));

        /* The outer fiber should have finished normally */
        ASSERT_OK(sd_future_result(outer));

        /* The nested fiber was created and incremented its counter once when it was cancelled. */
        ASSERT_GT(counter, 0);
}

static int priority_check_fiber(void *userdata) {
        int64_t *ret = ASSERT_PTR(userdata);

        /* Verify that sd_fiber_get_priority() returns the value set via sd_future_set_priority() */
        ASSERT_OK(sd_fiber_get_priority(ret));

        /* Exercise sd_fiber_sleep() which internally creates a time future. This verifies that the priority
         * is correctly propagated to the time event source (via f->time.source, not f->io.source). */
        return sd_fiber_sleep(1);
}

TEST(fiber_priority_get) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        int64_t got_priority = 0;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "priority-check", priority_check_fiber, &got_priority, &f));
        ASSERT_OK(sd_future_set_priority(f, 10));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(f));

        /* Verify priority was stored and retrievable */
        ASSERT_EQ(got_priority, 10);
}

static int floating_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);

        (*counter)++;
        int r = sd_fiber_yield();
        if (r < 0)
                return r;
        (*counter)++;

        return 0;
}

TEST(fiber_floating) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "floating", floating_fiber, &counter, &f));

        ASSERT_OK_ZERO(sd_fiber_get_floating(f));
        ASSERT_OK(sd_fiber_set_floating(f, true));
        ASSERT_OK_POSITIVE(sd_fiber_get_floating(f));

        /* Drop our handle: the floating ref keeps the future alive until the fiber resolves, after
         * which the self-unref frees it. If this didn't work we'd either leak (visible under ASan) or
         * trip fiber_free()'s "state == COMPLETED" assertion. */
        f = sd_future_unref(f);

        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(counter, 2);
}

static void fire_and_forget_destroy(void *userdata) {
        int *counter = ASSERT_PTR(userdata);

        ASSERT_EQ(*counter, 2);
        (*counter)++;
}

TEST(fiber_fire_and_forget) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int counter = 0;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_fiber_new(e, "fire-and-forget", floating_fiber, &counter, &f));
        ASSERT_OK(sd_fiber_set_destroy_callback(f, fire_and_forget_destroy));
        ASSERT_OK(sd_fiber_set_floating(f, true));
        f = sd_future_unref(f);
        ASSERT_EQ(counter, 0);
        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(counter, 3);
}

TEST(fiber_destroy_callback) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_cancel_unrefp) sd_future *f = NULL, *defer = NULL;
        sd_fiber_destroy_t callback;
        int counter = 0;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_fiber_new(e, "destroy-callback", floating_fiber, &counter, &f));

        ASSERT_OK_ZERO(sd_fiber_get_destroy_callback(f, &callback));
        ASSERT_NULL(callback);

        ASSERT_OK(sd_fiber_set_destroy_callback(f, fire_and_forget_destroy));
        ASSERT_OK_POSITIVE(sd_fiber_get_destroy_callback(f, &callback));
        ASSERT_PTR_EQ(callback, fire_and_forget_destroy);
        ASSERT_OK_POSITIVE(sd_fiber_get_destroy_callback(f, /* ret= */ NULL));

        ASSERT_OK(sd_fiber_set_destroy_callback(f, /* callback= */ NULL));
        ASSERT_OK_ZERO(sd_fiber_get_destroy_callback(f, &callback));
        ASSERT_NULL(callback);

        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &defer));
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_set_destroy_callback(defer, fire_and_forget_destroy)), EINVAL);
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_get_destroy_callback(defer, &callback)), EINVAL);
}

static void unstarted_fiber_destroy(void *userdata) {
        int *counter = ASSERT_PTR(userdata);

        ASSERT_EQ(*counter, 0);
        (*counter)++;
}

TEST(fiber_floating_exit_before_start) {
        bool queue_cancellation;

        FOREACH_ARGUMENT(queue_cancellation, false, true) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *f = NULL;
                int counter = 0;

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_fiber_new(e, "unstarted-floating", yielding_fiber, &counter, &f));
                ASSERT_OK(sd_fiber_set_destroy_callback(f, unstarted_fiber_destroy));
                ASSERT_OK(sd_fiber_set_floating(f, true));
                /* An already-queued cancellation must not bypass synchronous cancellation of a fiber
                 * whose stack has never been entered. */
                if (queue_cancellation)
                        ASSERT_OK(sd_fiber_resume(f, -ECANCELED));
                f = sd_future_unref(f);

                /* Cancellation drops the floating self-reference without ever entering the fiber.
                 * The exit handler must return without accessing the freed fiber afterwards. */
                ASSERT_OK(sd_event_exit(e, /* code= */ 0));
                ASSERT_OK(sd_event_loop(e));
                ASSERT_EQ(counter, 1);
        }
}

static int drop_extra_ref(sd_future *f, void *userdata) {
        /* Drop an extra ref the test installed before the callback fires. After this returns, the
         * floating self-ref is the only thing keeping the future alive — exercising the path where
         * the floating unref in fiber_run() is the last unref. */
        sd_future_unref(f);
        return 0;
}

TEST(fiber_floating_callback_drops_ref) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sd_future *f = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "floating-cb", floating_fiber, &counter, &f));

        ASSERT_OK(sd_fiber_set_floating(f, true));

        /* Bump the ref for the callback to drop, then install the callback (floating slot,
         * lifetime bound to f). */
        sd_future_ref(f);
        ASSERT_OK(sd_future_add_callback(f, /* ret_slot= */ NULL, drop_extra_ref, /* userdata= */ NULL));

        /* Drop our handle. Refs remaining: floating self-ref + the extra ref the callback will drop. */
        f = sd_future_unref(f);

        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(counter, 2);
}

TEST(fiber_floating_toggle) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        int counter = 0;
        ASSERT_OK(sd_fiber_new(e, "floating-toggle", floating_fiber, &counter, &f));

        /* Toggling floating on and off again should leave the refcount unchanged: set_floating(true)
         * takes a ref and set_floating(false) drops it. If the accounting were off, the subsequent
         * event loop would either free the future while the fiber still runs (fiber_free assertion)
         * or leak it. */
        ASSERT_OK(sd_fiber_set_floating(f, true));
        ASSERT_OK(sd_fiber_set_floating(f, false));
        ASSERT_OK_ZERO(sd_fiber_get_floating(f));

        /* Setting floating to the same value twice should be a no-op. */
        ASSERT_OK(sd_fiber_set_floating(f, false));
        ASSERT_OK(sd_fiber_set_floating(f, true));
        ASSERT_OK(sd_fiber_set_floating(f, true));

        /* Drop our handle; the still-floating ref drives cleanup. */
        f = sd_future_unref(f);

        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(counter, 2);
}

/* Test: SD_FIBER_TIMEOUT scope expires while the fiber is suspended with no other wakeup source. */
static int timeout_suspend_fiber(void *userdata) {
        SD_FIBER_TIMEOUT(50 * USEC_PER_MSEC);

        /* Plain suspend with no other future to wake us — only the deadline timer can resume. */
        return sd_fiber_suspend();
}

TEST(fiber_timeout_suspend_expires) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "timeout-suspend", timeout_suspend_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ETIME);
}

/* Test: SD_FIBER_TIMEOUT scope around a sleep that finishes before the deadline expires; the
 * cleanup must cancel the timer cleanly without leaving a stale wakeup. */
static int timeout_in_time_fiber(void *userdata) {
        SD_FIBER_TIMEOUT(1 * USEC_PER_SEC);
        return sd_fiber_sleep(10 * USEC_PER_MSEC);
}

TEST(fiber_timeout_sleep_in_time) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "in-time", timeout_in_time_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(f));
}

/* Test: SD_FIBER_TIMEOUT(USEC_INFINITY) is a no-op — no timer is created and the fiber completes
 * normally. */
static int timeout_infinite_fiber(void *userdata) {
        SD_FIBER_TIMEOUT(USEC_INFINITY);
        return sd_fiber_sleep(10 * USEC_PER_MSEC);
}

TEST(fiber_timeout_infinite_no_op) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "infinite", timeout_infinite_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(f));
}

/* Test: SD_FIBER_WITH_TIMEOUT block form returns -ETIME from the suspend inside it. */
static int with_timeout_block_fiber(void *userdata) {
        int r = 0;
        SD_FIBER_WITH_TIMEOUT(50 * USEC_PER_MSEC)
                r = sd_fiber_suspend();
        return r;
}

TEST(fiber_with_timeout_block) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "with-timeout", with_timeout_block_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ETIME);
}

/* Test: nested SD_FIBER_TIMEOUT — inner scope's timer fires first; once we're back in just the
 * outer scope, suspending again must time out via the still-armed outer timer. */
static int nested_timeout_fiber(void *userdata) {
        int *fired = ASSERT_PTR(userdata);

        SD_FIBER_TIMEOUT(50 * USEC_PER_MSEC); /* outer */

        SD_FIBER_WITH_TIMEOUT(20 * USEC_PER_MSEC) { /* inner — expires first */
                int r = sd_fiber_suspend();
                if (r != -ETIME)
                        return -ENOTRECOVERABLE;
                (*fired)++;
        }

        /* Inner scope is gone, but the outer timer is still armed (it only used ~20ms of its
         * 100ms budget). Suspending again must eventually wake us with -ETIME. */
        int r = sd_fiber_suspend();
        if (r != -ETIME)
                return -ENOTRECOVERABLE;
        (*fired)++;

        return 0;
}

TEST(fiber_timeout_nested) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        int fired = 0;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "nested-timeout", nested_timeout_fiber, &fired, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(f));
        ASSERT_EQ(fired, 2);
}

/* Test: sd_future_cancel_wait_unref() loops on cancel + await until the future actually
 * resolves, even if an outer SD_FIBER_TIMEOUT interrupts the await early. The stubborn
 * future below requires multiple cancels to resolve, so a single cancel + interrupted await
 * leaves it pending — only the loop in sd_future_cancel_wait_unref() can drive it to
 * resolution. */
typedef struct StubbornFuture {
        unsigned cancels_received;
        unsigned cancels_needed;
        unsigned *external_counter;
} StubbornFuture;

static int stubborn_cancel(sd_future *f) {
        StubbornFuture *sf = ASSERT_PTR(sd_future_get_private(f));
        sf->cancels_received++;
        if (sf->external_counter)
                *sf->external_counter = sf->cancels_received;
        if (sf->cancels_received >= sf->cancels_needed)
                return sd_future_resolve(f, -ECANCELED);
        return 0;
}

static const sd_future_ops stubborn_future_ops = {
        .size = sizeof(sd_future_ops),
        .private_size = sizeof(StubbornFuture),
        .cancel = stubborn_cancel,
};

static int cancel_wait_loops_fiber(void *userdata) {
        unsigned *cancel_count = ASSERT_PTR(userdata);
        sd_future *f = NULL;
        int r;

        r = sd_future_new(sd_fiber_get_event(), &stubborn_future_ops, &f);
        if (r < 0)
                return r;

        StubbornFuture *sf = sd_future_get_private(f);
        sf->cancels_needed = 2;
        sf->external_counter = cancel_count;

        /* Short timeout interrupts the first await before the future resolves. The loop in
         * sd_future_cancel_wait_unref() must call cancel a second time to drive the
         * stubborn future to resolution. */
        SD_FIBER_TIMEOUT(5 * USEC_PER_MSEC);
        sd_future_cancel_wait_unref(f);
        return 0;
}

TEST(fiber_cancel_wait_unref_loops_until_resolved) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        unsigned cancel_count = 0;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "stubborn", cancel_wait_loops_fiber, &cancel_count, &f));

        ASSERT_OK(sd_event_loop(e));
        /* Loop must have called cancel at least twice — once before the timeout interrupted
         * the await, then again on the next iteration to actually resolve the future. */
        ASSERT_GE(cancel_count, 2u);
}

/* Test: sd_fiber_resume() called on a running (not suspended) fiber queues the value rather than
 * discarding it; the next fiber_swap() (here sd_fiber_suspend()) returns it without round-tripping
 * through the event loop. If the swap actually yielded, this test would hang because nothing else
 * is wired up to resume the fiber. */
static int resume_queue_while_running_fiber(void *userdata) {
        int r;

        r = sd_fiber_resume(sd_fiber_get_current(), 42);
        if (r < 0)
                return r;

        r = sd_fiber_suspend();
        if (r != 42)
                return -EBADF;

        /* sd_fiber_yield() must also drain a queued value when it's set. */
        r = sd_fiber_resume(sd_fiber_get_current(), -EPIPE);
        if (r < 0)
                return r;

        r = sd_fiber_yield();
        if (r != -EPIPE)
                return -EBADF;

        return 0;
}

TEST(fiber_resume_queues_while_running) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "resume-queue", resume_queue_while_running_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(f));
}

static int self_resume_then_suspend_fiber(void *userdata) {
        ASSERT_OK_ZERO(sd_fiber_yield()); /* Exercise self-resume after a real context switch, too. */
        ASSERT_OK(sd_fiber_resume(sd_fiber_get_current(), 42));
        ASSERT_EQ(sd_fiber_suspend(), 42);
        ASSERT_OK(sd_fiber_resume(sd_fiber_get_current(), -EPIPE));
        ASSERT_ERROR(sd_fiber_yield(), EPIPE);
        return sd_fiber_suspend();
}

TEST(fiber_self_resume_does_not_arm_source) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_fiber_new(e, "self-resume", self_resume_then_suspend_fiber,
                               /* userdata= */ NULL, &f));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0)); /* Yield. */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0)); /* Consume queued results, then really suspend. */

        /* No source may dispatch until an external wakeup arrives. */
        ASSERT_OK_ZERO(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(sd_future_state(f), SD_FUTURE_PENDING);
        ASSERT_OK(sd_fiber_resume(f, /* result= */ 0));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(f));
}

static int self_resume_during_exit_fiber(void *userdata) {
        ASSERT_ERROR(sd_fiber_yield(), ECANCELED);
        ASSERT_EQ(sd_event_get_state(sd_fiber_get_event()), SD_EVENT_EXITING);
        ASSERT_OK(sd_fiber_resume(sd_fiber_get_current(), 42));
        ASSERT_EQ(sd_fiber_suspend(), 42);
        return sd_fiber_suspend();
}

static int resume_fiber_on_exit(sd_event_source *s, void *userdata) {
        return sd_fiber_resume(userdata, /* result= */ 0);
}

TEST(fiber_self_resume_during_exit_does_not_arm_source) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        _cleanup_(sd_event_source_unrefp) sd_event_source *resume = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_fiber_new(e, "self-resume-exit", self_resume_during_exit_fiber,
                               /* userdata= */ NULL, &f));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        /* Cleanup must really suspend before this lower-priority source wakes it. A stray dispatch
         * from self-resume would run the suspended fiber first and trip fiber_run()'s assertion. */
        ASSERT_OK(sd_event_add_exit(e, &resume, resume_fiber_on_exit, f));
        ASSERT_OK(sd_event_source_set_priority(resume, 1));
        ASSERT_OK(sd_event_exit(e, /* code= */ 0));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ECANCELED);
}

/* Test: a timeout that fires during sd_future_cancel_wait_unref()'s internal await must not be
 * swallowed — cancel_wait_unref re-queues it via sd_fiber_resume() so the calling fiber's next
 * suspend observes -ETIME. */
static int cancel_wait_propagates_timeout_fiber(void *userdata) {
        unsigned *cancel_count = ASSERT_PTR(userdata);
        sd_future *f = NULL;
        int r;

        r = sd_future_new(sd_fiber_get_event(), &stubborn_future_ops, &f);
        if (r < 0)
                return r;

        StubbornFuture *sf = sd_future_get_private(f);
        sf->cancels_needed = 2;
        sf->external_counter = cancel_count;

        SD_FIBER_TIMEOUT(5 * USEC_PER_MSEC);
        sd_future_cancel_wait_unref(f);

        /* The timeout that interrupted the await inside cancel_wait_unref was re-queued; this
         * suspend consumes it. */
        return sd_fiber_suspend();
}

TEST(fiber_cancel_wait_unref_propagates_timeout) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        unsigned cancel_count = 0;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "propagate-timeout", cancel_wait_propagates_timeout_fiber, &cancel_count, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ETIME);
        ASSERT_GE(cancel_count, 2u);
}

/* Test: a cancellation of the calling fiber that lands while the fiber is suspended inside
 * sd_future_cancel_wait_unref()'s internal await must not be swallowed — cancel_wait_unref
 * re-queues it via sd_fiber_resume() so the next suspend on this fiber observes -ECANCELED. */
static int cancel_wait_propagates_cancellation_fiber(void *userdata) {
        unsigned *cancel_count = ASSERT_PTR(userdata);
        sd_future *f = NULL;
        int r;

        r = sd_future_new(sd_fiber_get_event(), &stubborn_future_ops, &f);
        if (r < 0)
                return r;

        StubbornFuture *sf = sd_future_get_private(f);
        sf->cancels_needed = 2;
        sf->external_counter = cancel_count;

        sd_future_cancel_wait_unref(f);

        /* If cancel_wait_unref had silently swallowed our cancellation, this suspend would
         * actually park the fiber and the event loop would idle-exit without ever resolving the
         * future — the assertion in the caller would then trip on a still-PENDING future. */
        return sd_fiber_suspend();
}

TEST(fiber_cancel_wait_unref_propagates_cancellation_from_main) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        unsigned cancel_count = 0;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "propagate-cancel", cancel_wait_propagates_cancellation_fiber, &cancel_count, &f));

        /* One iteration drives the fiber through its first cancel + await inside
         * cancel_wait_unref, leaving it suspended waiting for the stubborn future. */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        /* Cancel from outside any fiber. The fiber is still suspended inside cancel_wait_unref's
         * await — this queues -ECANCELED on it and re-arms its defer source. */
        ASSERT_OK_POSITIVE(sd_future_cancel(f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ECANCELED);
        ASSERT_GE(cancel_count, 2u);
}

typedef struct {
        sd_future *target;
} PeerCancellerData;

static int peer_canceller_fiber(void *userdata) {
        PeerCancellerData *data = ASSERT_PTR(userdata);
        return sd_future_cancel(data->target);
}

TEST(fiber_cancel_wait_unref_propagates_cancellation_from_peer_fiber) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        unsigned cancel_count = 0;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *canceller = NULL;
        ASSERT_OK(sd_fiber_new(e, "target", cancel_wait_propagates_cancellation_fiber, &cancel_count, &target));
        ASSERT_OK(sd_future_set_priority(target, /* priority= */ 0));

        /* Lower-priority canceller runs after target has reached cancel_wait_unref's await and
         * suspended; it cancels target from within a fiber dispatch. */
        PeerCancellerData data = { .target = target };
        ASSERT_OK(sd_fiber_new(e, "canceller", peer_canceller_fiber, &data, &canceller));
        ASSERT_OK(sd_future_set_priority(canceller, 1));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(canceller));
        ASSERT_ERROR(sd_future_result(target), ECANCELED);
        ASSERT_GE(cancel_count, 2u);
}

/* A future whose cancel resolves ASYNCHRONOUSLY (on a later event loop iteration) with
 * -ECANCELED, rather than synchronously inside ops->cancel like StubbornFuture does. This
 * verifies that cleanup treats the future's own negative result as completion, rather than
 * re-queuing a phantom -ECANCELED onto the calling fiber. */
typedef struct AsyncCancelFuture {
        sd_event_source *resolve_source;
} AsyncCancelFuture;

static void async_cancel_free(sd_future *f) {
        AsyncCancelFuture *af = sd_future_get_private(f);
        sd_event_source_disable_unref(af->resolve_source);
}

static int async_cancel_resolve_handler(sd_event_source *s, void *userdata) {
        return sd_future_resolve(ASSERT_PTR(userdata), -ECANCELED);
}

static int async_cancel_cancel(sd_future *f) {
        AsyncCancelFuture *af = ASSERT_PTR(sd_future_get_private(f));

        if (af->resolve_source)
                return 0; /* resolution already scheduled */

        /* sd_event_add_defer leaves the source enabled ONESHOT, so it fires once on the next
         * iteration and resolves the future then — making the cancel asynchronous. */
        return sd_event_add_defer(sd_future_get_event(f), &af->resolve_source, async_cancel_resolve_handler, f);
}

static const sd_future_ops async_cancel_future_ops = {
        .size = sizeof(sd_future_ops),
        .private_size = sizeof(AsyncCancelFuture),
        .free = async_cancel_free,
        .cancel = async_cancel_cancel,
};

static int cancel_wait_async_resolve_fiber(void *userdata) {
        sd_future *f = NULL;
        int r;

        r = sd_future_new(sd_fiber_get_event(), &async_cancel_future_ops, &f);
        if (r < 0)
                return r;

        /* The future resolves asynchronously with -ECANCELED, but its completion wakes the internal
         * wait with 0. No interruption targeted this fiber, so nothing must be re-queued. */
        sd_future_cancel_wait_unref(f);

        /* If a phantom -ECANCELED had been re-queued, this yield would return it instead of a
         * clean 0 resume. */
        return sd_fiber_yield();
}

TEST(fiber_cancel_wait_unref_no_phantom_cancellation_on_async_resolve) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "async-resolve", cancel_wait_async_resolve_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(f));
}

static int cancel_wait_chain_fiber(void *userdata) {
        unsigned mode = *(unsigned*) ASSERT_PTR(userdata);

        {
                _cleanup_(sd_fiber_timeout_unrefp) sd_future *timer = NULL;
                if (mode > 0) {
                        ASSERT_NOT_NULL(timer = sd_fiber_timeout(/* timeout= */ 0));
                        /* In the combined case, let cancellation be consumed before the timer fires. */
                        ASSERT_OK(sd_future_set_priority(timer, 100));
                }

                {
                        _cleanup_(sd_future_cancel_wait_unrefp) sd_future *last = NULL, *middle = NULL, *first = NULL;

                        ASSERT_OK(sd_future_new(sd_fiber_get_event(), &async_cancel_future_ops, &last));
                        ASSERT_OK(sd_future_new(sd_fiber_get_event(), &async_cancel_future_ops, &middle));
                        ASSERT_OK(sd_future_new(sd_fiber_get_event(), &stubborn_future_ops, &first));
                        StubbornFuture *sf = sd_future_get_private(first);
                        sf->cancels_needed = mode == 2 ? 3 : 2;
                }

                /* Each cleanup must forward the interruption to the next, even when the next await
                 * consumes it without yielding. A later timeout must not replace an earlier cancellation.
                 * The timer's scope is still open, so its -ETIME arrives here. */
                ASSERT_EQ(sd_fiber_yield(), mode == 1 ? -ETIME : -ECANCELED);
        }

        ASSERT_OK_ZERO(sd_fiber_yield());
        return 0;
}

TEST(fiber_cancel_wait_unref_chain) {
        for (unsigned mode = 0; mode < 3; mode++) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *f = NULL;

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                ASSERT_OK(sd_fiber_new(e, "cleanup-chain", cancel_wait_chain_fiber, &mode, &f));
                ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                if (mode != 1)
                        ASSERT_OK(sd_future_cancel(f));
                ASSERT_OK(sd_event_loop(e));
                ASSERT_OK_ZERO(sd_future_result(f));
        }
}

/* A future whose cancel is a no-op: it never resolves on its own, only when the test resolves it
 * explicitly. This lets the test stage an exact collision between an external cancellation of the
 * calling fiber and the awaited future resolving in the same event loop iteration — the case where
 * sd_fiber_await() returns with the future already RESOLVED yet the negative value came from the
 * cancellation, not the future. The future is resolved with 0 (success) so that its own completion
 * notification can't masquerade as the cancellation: only a correctly forwarded interruption makes
 * the calling fiber observe -ECANCELED after cleanup. */
typedef struct UncancellableFuture {
        bool *freed;
} UncancellableFuture;

static void uncancellable_free(sd_future *f) {
        UncancellableFuture *uf = ASSERT_PTR(sd_future_get_private(f));

        if (uf->freed)
                *uf->freed = true;
}

static int uncancellable_cancel(sd_future *f) {
        return 0; /* stays PENDING; the test drives resolution explicitly */
}

static const sd_future_ops uncancellable_future_ops = {
        .size = sizeof(sd_future_ops),
        .private_size = sizeof(UncancellableFuture),
        .free = uncancellable_free,
        .cancel = uncancellable_cancel,
};

TEST(future_from_private) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new(e, &uncancellable_future_ops, &f));
        ASSERT_PTR_EQ(sd_future_from_private(sd_future_get_private(f)), f);
        ASSERT_NULL(ASSERT_RETURN_EXPECTED(sd_future_from_private(NULL)));

        ASSERT_OK(sd_future_resolve(f, /* result= */ 0));
}

TEST(future_new_default_event) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_OK_ZERO(sd_event_default(/* ret= */ NULL));
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_future_new(/* e= */ NULL, &uncancellable_future_ops, &f)), EINVAL);
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_future_new(SD_EVENT_DEFAULT, &uncancellable_future_ops, &f)), ENOPKG);
        ASSERT_NULL(f);
        ASSERT_OK_ZERO(sd_event_default(/* ret= */ NULL));

        ASSERT_OK(sd_event_default(&e));
        ASSERT_OK(sd_future_new(SD_EVENT_DEFAULT, &uncancellable_future_ops, &f));
        ASSERT_PTR_EQ(sd_future_get_event(f), e);

        /* The future must own a reference to the actual loop, not retain the default-event sentinel. */
        e = sd_event_unref(e);
        ASSERT_OK_POSITIVE(sd_event_default(/* ret= */ NULL));
        ASSERT_OK(sd_future_resolve(f, 42));
        f = sd_future_unref(f);
        ASSERT_OK_ZERO(sd_event_default(/* ret= */ NULL));
}

static int default_event_fiber(void *userdata) {
        sd_event *e = ASSERT_PTR(userdata);
        _cleanup_(sd_future_cancel_wait_unrefp) sd_future *group = NULL, *child = NULL;

        ASSERT_PTR_EQ(sd_fiber_get_event(), e);
        ASSERT_OK(sd_future_group_new(SD_EVENT_DEFAULT, &group));
        ASSERT_OK(sd_future_new_defer(SD_EVENT_DEFAULT, -EIO, &child));
        ASSERT_PTR_EQ(sd_future_get_event(group), e);
        ASSERT_PTR_EQ(sd_future_get_event(child), e);
        ASSERT_OK(sd_future_group_add(group, child));

        /* Using the sentinel must not prevent the group from capturing and cancelling its parent. */
        ASSERT_ERROR(sd_fiber_suspend(), ECANCELED);
        ASSERT_ERROR(sd_future_result(group), EIO);
        return 0;
}

TEST(future_default_event_constructors) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_OK(sd_event_default(&e));
        ASSERT_OK(sd_fiber_new(SD_EVENT_DEFAULT, "default-event", default_event_fiber, e, &f));
        while (ASSERT_OK(sd_event_run(e, /* timeout= */ 0)) > 0)
                ;

        /* No exit-on-idle: the child error, not loop shutdown, must have resumed the parent. */
        ASSERT_EQ(sd_future_state(f), SD_FUTURE_RESOLVED);
        ASSERT_OK_ZERO(sd_future_result(f));
}

static int await_result_fiber(void *userdata) {
        int result;

        FOREACH_ARGUMENT(result, 0, 42, -ECANCELED, -ETIME, -EIO) {
                _cleanup_(sd_future_unrefp) sd_future *awaited = NULL;

                ASSERT_OK(sd_future_new_defer(sd_fiber_get_event(), result, &awaited));
                ASSERT_OK_ZERO(sd_fiber_await(awaited)); /* Pending. */
                ASSERT_EQ(sd_future_result(awaited), result);
                ASSERT_OK_ZERO(sd_fiber_await(awaited)); /* Already resolved. */
                ASSERT_OK_ZERO(sd_fiber_yield());

                /* An already-resolved future must leave an unrelated pending interruption alone. */
                ASSERT_OK(sd_fiber_resume(sd_fiber_get_current(), -ECANCELED));
                ASSERT_OK_ZERO(sd_fiber_await(awaited));
                ASSERT_ERROR(sd_fiber_yield(), ECANCELED);
        }

        return 0;
}

TEST(fiber_await_result) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_fiber_new(e, "await-result", await_result_fiber, /* userdata= */ NULL, &f));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(f));
}

static int await_borrowed_fiber(void *userdata) {
        _cleanup_(sd_future_unrefp) sd_future *target = sd_future_ref(ASSERT_PTR(userdata));
        int r;

        r = sd_fiber_await(target);
        if (r < 0)
                return r;

        return sd_future_result(target);
}

TEST(fiber_await_last_reference) {
        int result;

        FOREACH_ARGUMENT(result, 0, 42, -ECANCELED, -ETIME, -EIO) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                ASSERT_OK(sd_future_new_promise(e, &target));
                ASSERT_OK(sd_fiber_new(e, "await-borrowed", await_borrowed_fiber, target, &waiter));

                /* Suspend in await, so the waiter's own reference and the wait itself keep target alive. */
                ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                ASSERT_EQ(sd_future_state(waiter), SD_FUTURE_PENDING);

                /* Drop our reference while the wait is in flight: the waiter still reads the result. */
                ASSERT_OK(sd_future_resolve(target, result));
                target = sd_future_unref(target);

                ASSERT_OK(sd_event_loop(e));
                ASSERT_EQ(sd_future_result(waiter), result);
        }
}

TEST(future_new_promise) {
        /* A promise stays pending until its owner resolves it. A fiber awaits a promise, and the test
         * checks that the fiber stays suspended until the test resolves the promise with 42. The fiber
         * then has to see 42. Cancelling a second promise has to resolve it with -ECANCELED. */
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL, *cancelled = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new_promise(e, &target));
        ASSERT_OK(sd_fiber_new(e, "await-promise", await_borrowed_fiber, target, &waiter));

        while (ASSERT_OK(sd_event_run(e, /* timeout= */ 0)) > 0)
                ;
        ASSERT_EQ(sd_future_state(target), SD_FUTURE_PENDING);
        ASSERT_EQ(sd_future_state(waiter), SD_FUTURE_PENDING);

        ASSERT_OK(sd_future_resolve(target, 42));
        while (sd_future_state(waiter) == SD_FUTURE_PENDING)
                ASSERT_OK(sd_event_run(e, UINT64_MAX));
        ASSERT_EQ(sd_future_result(waiter), 42);

        ASSERT_OK(sd_future_new_promise(e, &cancelled));
        ASSERT_OK(sd_future_cancel(cancelled));
        ASSERT_ERROR(sd_future_result(cancelled), ECANCELED);
}

static int await_unowned_fiber(void *userdata) {
        return sd_fiber_await(ASSERT_PTR(userdata));
}

TEST(fiber_await_unowned) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_future_new_promise(e, &target));
        ASSERT_OK(sd_fiber_new(e, "await-unowned", await_unowned_fiber, target, &waiter));

        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(sd_future_state(waiter), SD_FUTURE_PENDING);

        /* The fiber holds no reference to target. After we drop ours, the reference that the wait holds
         * is the last one. sd_fiber_await() must not drop it before it reads the target's state. */
        ASSERT_OK(sd_future_resolve(target, /* result= */ 0));
        target = sd_future_unref(target);

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(waiter));
}

typedef struct AwaitInvalidState {
        sd_future *other;
        bool freed;
} AwaitInvalidState;

static void await_invalid_destroy(void *userdata) {
        AwaitInvalidState *s = ASSERT_PTR(userdata);

        s->freed = true;
}

static int await_invalid_fiber(void *userdata) {
        AwaitInvalidState *s = ASSERT_PTR(userdata);
        sd_future *other = s->other;
        _cleanup_(sd_future_unrefp) sd_future *synchronous = NULL;

        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_await(/* target= */ NULL)), EINVAL);
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_await(sd_fiber_get_current())), EDEADLK);
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_await(other)), EINVAL);
        ASSERT_NULL(sd_future_cancel_wait_unref(sd_future_ref(sd_fiber_get_current())));
        ASSERT_NULL(sd_future_cancel_wait_unref(sd_future_ref(other)));
        ASSERT_EQ(sd_future_state(other), SD_FUTURE_PENDING);

        ASSERT_OK(sd_future_resolve(other, 42));
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_await(other)), EINVAL);

        /* Cleanup only needs the same loop if cancellation actually has to wait. */
        ASSERT_NULL(sd_future_cancel_wait_unref(sd_future_ref(other)));
        ASSERT_OK(sd_future_new_defer(sd_future_get_event(other), /* result= */ 0, &synchronous));
        ASSERT_NULL(sd_future_cancel_wait_unref(TAKE_PTR(synchronous)));
        return 0;
}

TEST(fiber_await_invalid) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL, *other = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;
        AwaitInvalidState s = {};
        bool target_freed = false;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_new(&other));
        ASSERT_OK(sd_future_new(other, &uncancellable_future_ops, &target));
        UncancellableFuture *uf = sd_future_get_private(target);
        uf->freed = &target_freed;
        s.other = target;
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_await(target)), ESRCH);
        ASSERT_OK(sd_fiber_new(e, "await-invalid", await_invalid_fiber, &s, &waiter));
        ASSERT_OK(sd_fiber_set_destroy_callback(waiter, await_invalid_destroy));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(waiter));
        ASSERT_EQ(sd_future_result(target), 42);
        ASSERT_OK_ZERO(sd_event_run(other, /* timeout= */ 0));

        /* Invalid cleanup calls consume their owned references too, not just valid calls. */
        waiter = sd_future_unref(waiter);
        ASSERT_TRUE(s.freed);
        target = sd_future_unref(target);
        ASSERT_TRUE(target_freed);
}

TEST(fiber_get_awaiting) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new_promise(e, &target));
        ASSERT_NULL(ASSERT_RETURN_EXPECTED(sd_fiber_get_awaiting(target)));
        ASSERT_OK(sd_fiber_new(e, "get-awaiting", await_borrowed_fiber, target, &waiter));
        ASSERT_NULL(sd_fiber_get_awaiting(waiter));

        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_PTR_EQ(sd_fiber_get_awaiting(waiter), target);

        /* Resolution only queues the wake-up; the fiber keeps awaiting until it actually runs. */
        ASSERT_OK(sd_future_resolve(target, 42));
        ASSERT_PTR_EQ(sd_fiber_get_awaiting(waiter), target);

        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_NULL(sd_fiber_get_awaiting(waiter));
        ASSERT_EQ(sd_future_result(waiter), 42);
}

TEST(fiber_await_resumed_before_completion) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new_promise(e, &target));
        ASSERT_OK(sd_fiber_new(e, "await-resumed", await_borrowed_fiber, target, &waiter));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(sd_future_state(waiter), SD_FUTURE_PENDING);

        /* An unrelated successful resume is not completion of the target. The abandoned wait must
         * unlink the fiber from the target, so resolving the target later cannot resume the finished
         * fiber. */
        ASSERT_OK(sd_fiber_resume(waiter, 42));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_ERROR(sd_future_result(waiter), EBUSY);
        ASSERT_EQ(sd_future_state(target), SD_FUTURE_PENDING);
        ASSERT_OK(sd_future_resolve(target, /* result= */ 0));
        ASSERT_OK_ZERO(sd_event_run(e, /* timeout= */ 0));
}

static int cancel_wait_collision_fiber(void *userdata) {
        sd_future *mf = ASSERT_PTR(userdata);

        /* Take our own ref; cancel_wait_unref consumes one while the test keeps the original to
         * resolve mf and for final cleanup. */
        sd_future_cancel_wait_unref(sd_future_ref(mf));

        /* A genuine external cancellation coincided with mf resolving (with success). It must have
         * been re-queued, so this yield observes -ECANCELED rather than a clean 0. We use yield rather
         * than suspend deliberately: yield always reschedules promptly and completes before the loop
         * goes idle, so a *missing* re-queue surfaces as a clean 0 here — whereas a parked suspend
         * would instead be rescued by the event loop's exit-on-idle cancellation, masking the bug. */
        return sd_fiber_yield();
}

TEST(fiber_cancel_wait_unref_propagates_cancellation_colliding_with_resolve) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *mf = NULL;
        ASSERT_OK(sd_future_new(e, &uncancellable_future_ops, &mf));

        _cleanup_(sd_future_unrefp) sd_future *fib = NULL;
        ASSERT_OK(sd_fiber_new(e, "collision", cancel_wait_collision_fiber, mf, &fib));

        /* Drive the fiber to suspend inside cancel_wait_unref's await on mf (mf's no-op cancel leaves
         * it PENDING). */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        /* In one shot — with no loop dispatch in between — resolve mf successfully *and* cancel the
         * calling fiber. Both arm a resume for the next iteration, so the await returns -ECANCELED with
         * mf already RESOLVED: the exact collision. The genuine fiber cancellation must survive, and
         * mf's own 0 result must not be what the fiber ends up observing. */
        ASSERT_OK(sd_future_resolve(mf, /* result= */ 0));
        ASSERT_OK_POSITIVE(sd_future_cancel(fib));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(fib), ECANCELED);
}

/* Test: an interruption seen in one wait iteration must not be clobbered by the awaited future
 * resolving with its own negative result in a later iteration. cancel_wait_unref remembers
 * interruptions separately from the future's result, so mf's late -EIO resolution must not overwrite
 * the earlier -ECANCELED interruption. */
static int cancel_wait_keeps_interrupt_value_fiber(void *userdata) {
        sd_future *mf = ASSERT_PTR(userdata);

        sd_future_cancel_wait_unref(sd_future_ref(mf));

        /* Must observe the earlier -ECANCELED interruption, not mf's -EIO resolution. Yield (not
         * suspend) so a missing re-queue surfaces as a clean 0 rather than being masked by exit-on-idle
         * cancellation. */
        return sd_fiber_yield();
}

TEST(fiber_cancel_wait_unref_keeps_interrupt_value_over_later_resolution) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *mf = NULL;
        ASSERT_OK(sd_future_new(e, &uncancellable_future_ops, &mf));

        _cleanup_(sd_future_unrefp) sd_future *fib = NULL;
        ASSERT_OK(sd_fiber_new(e, "keep-interrupt", cancel_wait_keeps_interrupt_value_fiber, mf, &fib));

        /* Reach the first await on mf (no-op cancel leaves mf PENDING). */
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        /* Deliver an interruption while mf is still pending: cancel_wait_unref remembers -ECANCELED and
         * loops back to await mf again (now suspended in the second iteration). */
        ASSERT_OK_POSITIVE(sd_future_cancel(fib));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        /* Resolve mf with its own negative result. This is a completion, so it must
         * not overwrite the remembered -ECANCELED — with the bug, the fiber would observe -EIO. */
        ASSERT_OK(sd_future_resolve(mf, -EIO));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(fib), ECANCELED);
}

/* Test: signal mask is per-thread, not per-fiber. Changes one fiber makes via pthread_sigmask
 * must be visible to other fibers on the same thread, both while the modifying fiber is
 * suspended and after it resumes. The fiber switch (sigsetjmp/siglongjmp with savesigs=0)
 * deliberately doesn't save or restore the mask. */
static int sigmask_peer_fiber(void *userdata) {
        sigset_t set, current;

        /* The waiter blocked SIGUSR1 before await'ing us; the per-thread mask should still
         * have it blocked here. */
        ASSERT_OK_ZERO(-pthread_sigmask(SIG_SETMASK, NULL, &current));
        ASSERT_TRUE(sigismember(&current, SIGUSR1));

        ASSERT_OK(sigemptyset(&set));
        ASSERT_OK(sigaddset(&set, SIGUSR1));
        ASSERT_OK_ZERO(-pthread_sigmask(SIG_UNBLOCK, &set, NULL));

        return 0;
}

static int sigmask_waiter_fiber(void *userdata) {
        sd_future *peer = ASSERT_PTR(userdata);
        sigset_t set, current;

        ASSERT_OK(sigemptyset(&set));
        ASSERT_OK(sigaddset(&set, SIGUSR1));
        ASSERT_OK_ZERO(-pthread_sigmask(SIG_BLOCK, &set, NULL));

        ASSERT_OK_ZERO(-pthread_sigmask(SIG_SETMASK, NULL, &current));
        ASSERT_TRUE(sigismember(&current, SIGUSR1));

        int r = sd_fiber_await(peer);
        if (r < 0)
                return r;

        /* The peer unblocked SIGUSR1 while we were suspended. The change is per-thread, so
         * we must observe it here. */
        ASSERT_OK_ZERO(-pthread_sigmask(SIG_SETMASK, NULL, &current));
        ASSERT_FALSE(sigismember(&current, SIGUSR1));

        return 0;
}

TEST(fiber_signal_mask_is_per_thread) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        sigset_t saved;
        ASSERT_OK_ZERO(-pthread_sigmask(SIG_SETMASK, NULL, &saved));

        _cleanup_(sd_future_unrefp) sd_future *waiter = NULL, *peer = NULL;
        ASSERT_OK(sd_fiber_new(e, "sigmask-peer", sigmask_peer_fiber, /* userdata= */ NULL, &peer));
        ASSERT_OK(sd_future_set_priority(peer, 1));
        ASSERT_OK(sd_fiber_new(e, "sigmask-waiter", sigmask_waiter_fiber, peer, &waiter));
        ASSERT_OK(sd_future_set_priority(waiter, /* priority= */ 0));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(waiter));
        ASSERT_OK(sd_future_result(peer));

        ASSERT_OK_ZERO(-pthread_sigmask(SIG_SETMASK, &saved, NULL));
}

/* Test: log context is per-fiber. fiber_run() swaps the thread-local log context (and prefix) with
 * a per-fiber stash on entry and exit, so fields pushed by one fiber must not leak into another
 * fiber that runs while the first is suspended, and must be restored when the first resumes. */
static int log_context_peer_fiber(void *userdata) {
        size_t *peer_observed = ASSERT_PTR(userdata);

        /* The waiter pushed a field before await'ing us. If log context were shared across fibers,
         * we would observe it here. Record what we see and let the caller verify. */
        *peer_observed = log_context_num_fields();

        return 0;
}

static int log_context_waiter_fiber(void *userdata) {
        sd_future *peer = ASSERT_PTR(userdata);

        size_t before_push = log_context_num_fields();

        LOG_CONTEXT_PUSH("WAITER=here");
        size_t after_push = log_context_num_fields();
        if (after_push != before_push + 1)
                return -EBADF;

        int r = sd_fiber_await(peer);
        if (r < 0)
                return r;

        /* Our pushed field must be visible again after the peer ran and resumed us. */
        if (log_context_num_fields() != after_push)
                return -EBADF;

        return 0;
}

TEST(fiber_log_context_per_fiber) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        size_t baseline = log_context_num_fields();

        size_t peer_observed = 0;
        _cleanup_(sd_future_unrefp) sd_future *waiter = NULL, *peer = NULL;
        ASSERT_OK(sd_fiber_new(e, "log-peer", log_context_peer_fiber, &peer_observed, &peer));
        ASSERT_OK(sd_future_set_priority(peer, 1));
        ASSERT_OK(sd_fiber_new(e, "log-waiter", log_context_waiter_fiber, peer, &waiter));
        ASSERT_OK(sd_future_set_priority(waiter, /* priority= */ 0));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(waiter));
        ASSERT_OK(sd_future_result(peer));

        /* Inside the peer, only the peer's own FIBER= field (pushed by fiber_run) should have been
         * active — the waiter's WAITER= push must have been swapped out. */
        ASSERT_EQ(peer_observed, baseline + 1);

        /* The thread-local log context should be exactly as it was before the test ran. */
        ASSERT_EQ(log_context_num_fields(), baseline);
}

/* Test: LOG_CLAMP() is per-fiber too, i.e. must not leak into other fibers that run while the fiber that
 * established it is suspended, and must be in effect again once that one is resumed. */
static int log_clamp_peer_fiber(void *userdata) {
        int *peer_observed = ASSERT_PTR(userdata);

        *peer_observed = log_clamp_level(LOG_ERR);
        return 0;
}

static int log_clamp_waiter_fiber(void *userdata) {
        sd_future *peer = ASSERT_PTR(userdata);
        int r;

        LOG_CLAMP(LOG_DEBUG) {
                r = sd_fiber_await(peer);
                if (r < 0)
                        return r;

                if (log_clamp_level(LOG_ERR) != LOG_DEBUG)
                        return -EBADF;
        }

        return log_clamp_level(LOG_ERR) == LOG_ERR ? 0 : -EBADF;
}

TEST(fiber_log_clamp_per_fiber) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        int peer_observed = -1;
        _cleanup_(sd_future_unrefp) sd_future *waiter = NULL, *peer = NULL;
        ASSERT_OK(sd_fiber_new(e, "clamp-peer", log_clamp_peer_fiber, &peer_observed, &peer));
        ASSERT_OK(sd_future_set_priority(peer, 1));
        ASSERT_OK(sd_fiber_new(e, "clamp-waiter", log_clamp_waiter_fiber, peer, &waiter));
        ASSERT_OK(sd_future_set_priority(waiter, /* priority= */ 0));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(waiter));
        ASSERT_OK(sd_future_result(peer));

        ASSERT_EQ(peer_observed, LOG_ERR);
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);
}

/* Test: a child forked off from within a LOG_CLAMP() block on a fiber continues to execute that block, hence
 * the clamp must remain in effect there. */
static int log_clamp_fork_fiber(void *userdata) {
        int r;

        LOG_CLAMP(LOG_DEBUG) {
                _cleanup_(pidref_done) PidRef child = PIDREF_NULL;

                r = pidref_safe_fork("(clamp-fork)", FORK_LOG|FORK_DEATHSIG_SIGKILL, &child);
                if (r < 0)
                        return r;
                if (r == 0)
                        _exit(log_clamp_level(LOG_ERR) == LOG_DEBUG ? EXIT_SUCCESS : EXIT_FAILURE);

                r = pidref_wait_for_terminate_and_check("(clamp-fork)", &child, WAIT_LOG);
                if (r < 0)
                        return r;
                if (r != EXIT_SUCCESS)
                        return -EPROTO;

                if (log_clamp_level(LOG_ERR) != LOG_DEBUG)
                        return -EBADF;
        }

        return 0;
}

TEST(fiber_log_clamp_fork) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "clamp-fork", log_clamp_fork_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK(sd_future_result(f));
}

static int stack_overflow_fiber(void *userdata) {
        volatile char anchor;
        size_t pagesz = page_size();

        /* Walk one page at a time away from the fiber's current SP toward the guard page,
         * writing one byte per page until the kernel raises a fatal signal. On downward
         * stacks we walk to lower addresses (guard at the base); on upward stacks like
         * hppa we walk to higher addresses (guard at the top of the mapping). The 64 MiB
         * ceiling is purely a safety net so the test fails loudly instead of looping if
         * the guard isn't there. */
        for (size_t i = 1; i < (64U * U64_MB) / pagesz; i++) {
                uintptr_t off = i * pagesz;
                volatile char *p = (volatile char *) (STACK_GROWS_UP
                                                      ? (uintptr_t) &anchor + off
                                                      : (uintptr_t) &anchor - off);
                *p = 0;
        }
        return 0;
}

TEST(fiber_stack_guard) {
#if HAS_FEATURE_ADDRESS_SANITIZER
        return (void) log_tests_skipped("ASan intercepts deliberate stack OOB writes");
#endif
#if HAVE_VALGRIND_VALGRIND_H
        if (RUNNING_ON_VALGRIND)
                return (void) log_tests_skipped("Valgrind intercepts deliberate stack OOB writes");
#endif

        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int r = pidref_safe_fork("(stack-overflow)", FORK_RESET_SIGNALS|FORK_LOG, &pidref);
        ASSERT_OK(r);

        if (r == 0) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));

                _cleanup_(sd_future_unrefp) sd_future *f = NULL;
                ASSERT_OK(sd_fiber_new(e, "overflow", stack_overflow_fiber, /* userdata= */ NULL, &f));
                (void) sd_event_loop(e);
                _exit(EXIT_SUCCESS);    /* unreachable if the guard fires */
        }

        siginfo_t si;
        ASSERT_OK(pidref_wait_for_terminate(&pidref, &si));
        ASSERT_TRUE(IN_SET(si.si_code, CLD_KILLED, CLD_DUMPED));
        ASSERT_TRUE(IN_SET(si.si_status, SIGSEGV, SIGBUS));
}

static int counting_callback(sd_future *f, void *userdata) {
        int *counter = ASSERT_PTR(userdata);
        (*counter)++;
        return 0;
}

typedef struct SlotPriorityState {
        sd_future *target;
        sd_future_slot *slot;
        unsigned count;
        bool floating;
} SlotPriorityState;

static int slot_priority_callback(sd_future *f, void *userdata) {
        SlotPriorityState *s = ASSERT_PTR(userdata);

        ASSERT_EQ(sd_future_result(f), 42);
        ASSERT_EQ(s->count++, 0U);
        return 0;
}

static int slot_priority_probe(sd_event_source *source, void *userdata) {
        SlotPriorityState *s = ASSERT_PTR(userdata);

        ASSERT_EQ(s->count++, 1U);
        return 0;
}

static int slot_priority_register(void *userdata) {
        SlotPriorityState *s = ASSERT_PTR(userdata);

        return sd_future_add_callback(s->target, s->floating ? NULL : &s->slot, slot_priority_callback, s);
}

TEST(future_slot_inherits_fiber_priority) {
        bool floating, exiting;

        FOREACH_ARGUMENT(floating, false, true)
                FOREACH_ARGUMENT(exiting, false, true) {
                        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                        _cleanup_(sd_event_source_unrefp) sd_event_source *probe = NULL;
                        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *registrar = NULL;
                        SlotPriorityState s = { .floating = floating };

                        ASSERT_OK(sd_event_new(&e));
                        ASSERT_OK(sd_future_new_promise(e, &target));
                        s.target = target;

                        if (exiting)
                                ASSERT_OK(sd_event_add_exit(e, &probe, slot_priority_probe, &s));
                        else
                                ASSERT_OK(sd_event_add_defer(e, &probe, slot_priority_probe, &s));

                        ASSERT_OK(sd_fiber_new(e, "register-slot", slot_priority_register, &s, &registrar));
                        ASSERT_OK(sd_future_set_priority(registrar, -10));
                        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                        ASSERT_OK_ZERO(sd_future_result(registrar));
                        ASSERT_EQ(s.count, 0U);

                        /* Both slot sources must inherit the registrar's priority: its callback must
                         * overtake the older normal-priority probe during regular dispatch and exit. */
                        ASSERT_OK(sd_future_resolve(target, 42));
                        if (exiting)
                                ASSERT_OK(sd_event_exit(e, /* code= */ 0));
                        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                        ASSERT_OK(sd_event_loop(e));
                        ASSERT_EQ(s.count, 2U);
                        sd_future_slot_unref(s.slot);
                }
}

typedef struct ExitSlotState {
        sd_future *target;
        sd_future_slot *slot;
        int count;
        bool floating;
        bool resolved;
} ExitSlotState;

static int exit_slot_callback(sd_future *f, void *userdata) {
        ExitSlotState *s = ASSERT_PTR(userdata);

        ASSERT_EQ(sd_event_get_state(sd_future_get_event(f)), SD_EVENT_EXITING);
        ASSERT_EQ(sd_future_result(f), 42);
        s->count++;
        return 0;
}

static int exit_slot_setup(sd_event_source *source, void *userdata) {
        ExitSlotState *s = ASSERT_PTR(userdata);

        ASSERT_EQ(sd_event_get_state(sd_event_source_get_event(source)), SD_EVENT_EXITING);
        if (s->resolved)
                ASSERT_OK(sd_future_resolve(s->target, 42));

        ASSERT_OK(sd_future_add_callback(s->target, s->floating ? NULL : &s->slot, exit_slot_callback, s));
        if (!s->resolved)
                ASSERT_OK(sd_future_resolve(s->target, 42));

        ASSERT_EQ(s->count, 0);
        return 0;
}

TEST(future_slot_exit) {
        bool floating, resolved;

        FOREACH_ARGUMENT(floating, false, true)
                FOREACH_ARGUMENT(resolved, false, true) {
                        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                        _cleanup_(sd_event_source_unrefp) sd_event_source *exit_source = NULL;
                        _cleanup_(sd_future_unrefp) sd_future *target = NULL;

                        ASSERT_OK(sd_event_new(&e));
                        ASSERT_OK(sd_future_new_promise(e, &target));

                        ExitSlotState s = { .target = target, .floating = floating, .resolved = resolved };
                        ASSERT_OK(sd_event_add_exit(e, &exit_source, exit_slot_setup, &s));
                        ASSERT_OK(sd_event_exit(e, /* code= */ 0));
                        ASSERT_OK(sd_event_loop(e));
                        ASSERT_EQ(s.count, 1);
                        sd_future_slot_unref(s.slot);
                }
}

TEST(future_slot_exit_transition) {
        bool floating, resolved;
        unsigned phase;

        FOREACH_ARGUMENT(floating, false, true)
                FOREACH_ARGUMENT(resolved, false, true)
                        FOREACH_ARGUMENT(phase, 0u, 1u, 2u) {
                                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                                _cleanup_(sd_future_unrefp) sd_future *f = NULL;
                                _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot = NULL;
                                int count = 0;

                                ASSERT_OK(sd_event_new(&e));
                                ASSERT_OK(sd_future_new_promise(e, &f));

                                /* Request exit before queueing the callback, after queueing it, or after
                                 * dispatching it normally. It must run exactly once in every case. */
                                if (phase == 0)
                                        ASSERT_OK(sd_event_exit(e, /* code= */ 0));

                                if (resolved)
                                        ASSERT_OK(sd_future_resolve(f, 42));
                                ASSERT_OK(sd_future_add_callback(f, floating ? NULL : &slot, counting_callback, &count));
                                if (!resolved)
                                        ASSERT_OK(sd_future_resolve(f, 42));
                                ASSERT_EQ(count, 0);

                                if (phase == 2) {
                                        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                                        ASSERT_EQ(count, 1);
                                }
                                if (phase != 0)
                                        ASSERT_OK(sd_event_exit(e, /* code= */ 0));

                                ASSERT_OK(sd_event_loop(e));
                                ASSERT_EQ(count, 1);
                        }
}

TEST(future_resolve_twice) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot = NULL;
        int count = 0;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new_promise(e, &f));
        ASSERT_OK(sd_future_add_callback(f, &slot, counting_callback, &count));
        ASSERT_OK(sd_future_resolve(f, 42));
        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_future_resolve(f, /* result= */ 0)), ESTALE);
        ASSERT_EQ(sd_future_result(f), 42);
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(count, 1);

        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_future_resolve(f, -EINVAL)), ESTALE);
        ASSERT_EQ(sd_future_result(f), 42);
        ASSERT_OK_ZERO(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(count, 1);
}

TEST(future_resolve_after_fork) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;
        int r;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_future_new_promise(e, &target));
        ASSERT_OK(sd_fiber_new(e, "await-fork", await_borrowed_fiber, target, &waiter));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        /* In the child, the event loop belongs to the parent. sd_future_resolve() and sd_fiber_resume()
         * must still return 0 there instead of aborting. */
        r = ASSERT_OK(pidref_safe_fork("(resolve)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK_ZERO(sd_future_resolve(target, 42));
                ASSERT_OK_ZERO(sd_fiber_resume(waiter, /* result= */ 0));
                _exit(EXIT_SUCCESS);
        }

        ASSERT_OK_ZERO(sd_future_resolve(target, 42));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(sd_future_result(waiter), 42);
}

TEST(future_resolve_after_event_finished) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot = NULL;
        int count = 0;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new_promise(e, &f));
        ASSERT_OK(sd_future_add_callback(f, &slot, counting_callback, &count));
        ASSERT_OK(sd_event_exit(e, /* code= */ 0));
        ASSERT_OK(sd_event_loop(e));

        /* A finished loop never runs the callback, so resolving succeeds without scheduling it. */
        ASSERT_OK_ZERO(sd_future_resolve(f, 42));
        ASSERT_EQ(sd_future_result(f), 42);
        ASSERT_EQ(count, 0);
}

TEST(future_cancel_wait_unref_without_fiber) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &f));
        ASSERT_NULL(sd_future_cancel_wait_unref(sd_future_ref(f)));
        ASSERT_ERROR(sd_future_result(f), ECANCELED);
        ASSERT_NULL(sd_future_cancel_wait_unref(TAKE_PTR(f)));
        ASSERT_NULL(sd_future_cancel_wait_unref(NULL));
}

/* Two callbacks on the same future both fire on resolution; a third whose slot is
 * dropped before resolution never fires. */
TEST(future_slot_lifecycle) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL;
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &target));

        _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot_a = NULL;
        _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot_b = NULL;
        sd_future_slot *slot_c = NULL;
        int a = 0, b = 0, c = 0;

        ASSERT_OK(sd_future_add_callback(target, &slot_a, counting_callback, &a));
        ASSERT_OK(sd_future_add_callback(target, &slot_b, counting_callback, &b));
        ASSERT_OK(sd_future_add_callback(target, &slot_c, counting_callback, &c));
        sd_future_slot_unref(slot_c);

        ASSERT_OK(sd_event_loop(e));

        ASSERT_EQ(a, 1);
        ASSERT_EQ(b, 1);
        ASSERT_EQ(c, 0);
}

TEST(future_floating_slot_fires_on_resolve) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL;
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &target));

        int count = 0;
        ASSERT_OK(sd_future_add_callback(target, /* ret_slot= */ NULL, counting_callback, &count));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(count, 1);
}

static int defer_basic_fiber(void *userdata) {
        int *counter = ASSERT_PTR(userdata);
        _cleanup_(sd_future_unrefp) sd_future *defer = NULL;
        _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot = NULL;

        ASSERT_OK(sd_future_new_defer(sd_fiber_get_event(), /* result= */ 0, &defer));
        ASSERT_OK(sd_future_add_callback(defer, &slot, counting_callback, counter));
        return sd_fiber_await(defer);
}

TEST(future_new_defer_basic) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        int count = 0;
        _cleanup_(sd_future_unrefp) sd_future *driver = NULL;
        ASSERT_OK(sd_fiber_new(e, "driver", defer_basic_fiber, &count, &driver));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_EQ(count, 1);
        ASSERT_OK_ZERO(sd_future_result(driver));
}

/* sd_future_add_callback on a RESOLVED future defers the callback to the next event-loop
 * iteration; never fires inline. */
TEST(add_callback_resolved_no_fiber_defers) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL;
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &target));

        /* Drive the loop manually — sd_event_loop would transition to FINISHED and block
         * the subsequent sd_event_add_defer. */
        do
                ASSERT_OK(sd_event_run(e, /* timeout= */ 0));
        while (sd_future_state(target) == SD_FUTURE_PENDING);

        int count = 0;
        _cleanup_(sd_future_slot_unrefp) sd_future_slot *slot = NULL;
        ASSERT_OK(sd_future_add_callback(target, &slot, counting_callback, &count));
        ASSERT_EQ(count, 0);

        ASSERT_OK(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(count, 1);
}

/* Same as above with a floating slot — also defers. */
TEST(add_callback_resolved_no_fiber_floating_defers) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL;
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &target));

        do
                ASSERT_OK(sd_event_run(e, /* timeout= */ 0));
        while (sd_future_state(target) == SD_FUTURE_PENDING);

        int count = 0;
        ASSERT_OK(sd_future_add_callback(target, /* ret_slot= */ NULL, counting_callback, &count));
        ASSERT_EQ(count, 0);

        ASSERT_OK(sd_event_run(e, /* timeout= */ 0));
        ASSERT_EQ(count, 1);
}

typedef struct FloatingFreedState {
        sd_future *target;
        int fired_count;
} FloatingFreedState;

static int floating_freed_driver(void *userdata) {
        FloatingFreedState *s = ASSERT_PTR(userdata);

        ASSERT_OK(sd_fiber_await(s->target));
        ASSERT_EQ(sd_future_state(s->target), SD_FUTURE_RESOLVED);

        ASSERT_OK(sd_future_add_callback(s->target, /* ret_slot= */ NULL, counting_callback, &s->fired_count));

        /* Drop the last external ref before the defer tick. The future owns the floating
         * slot; freeing it must tear the slot's defer source down rather than leave it
         * firing with a stale userdata. */
        s->target = sd_future_unref(s->target);

        ASSERT_OK(sd_fiber_yield());
        return 0;
}

TEST(add_callback_resolved_in_fiber_floating_future_freed) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        FloatingFreedState s = {};
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &s.target));

        _cleanup_(sd_future_unrefp) sd_future *driver = NULL;
        ASSERT_OK(sd_fiber_new(e, "driver", floating_freed_driver, &s, &driver));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_EQ(s.fired_count, 0);
}

typedef struct DeferCancelState {
        sd_future *target;
        int fired_count;
} DeferCancelState;

static int defer_cancel_driver(void *userdata) {
        DeferCancelState *s = ASSERT_PTR(userdata);
        sd_future_slot *slot = NULL;

        (void) sd_fiber_await(s->target);
        ASSERT_EQ(sd_future_state(s->target), SD_FUTURE_RESOLVED);

        ASSERT_OK(sd_future_add_callback(s->target, &slot, counting_callback, &s->fired_count));

        /* Drop the slot before the defer fires; the wrapping slot owns the defer source. */
        sd_future_slot_unref(slot);

        ASSERT_OK(sd_fiber_yield());
        return 0;
}

TEST(defer_slot_cancel_before_fire) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *target = NULL;
        ASSERT_OK(sd_future_new_defer(e, /* result= */ 0, &target));

        DeferCancelState s = { .target = target };
        _cleanup_(sd_future_unrefp) sd_future *driver = NULL;
        ASSERT_OK(sd_fiber_new(e, "driver", defer_cancel_driver, &s, &driver));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_EQ(s.fired_count, 0);
}

/* Test: once -ECANCELED is queued on a fiber, a concurrent async wakeup with a different value
 * (e.g. a timer firing, an io_uring CQE result) must not overwrite it. The fiber observes
 * -ECANCELED on its next suspend, and the override value is dropped. */
static int sticky_cancel_fiber(void *userdata) {
        int r;

        /* Queue -ECANCELED on ourselves while RUNNING. */
        r = sd_fiber_resume(sd_fiber_get_current(), -ECANCELED);
        if (r < 0)
                return r;

        /* Try to override with a different value — must be a no-op. The return value of
         * sd_fiber_resume is 0 either way; what we care about is the value actually
         * observed by the next yield. */
        r = sd_fiber_resume(sd_fiber_get_current(), -EPIPE);
        if (r < 0)
                return r;

        /* Likewise: a positive override is also dropped. */
        r = sd_fiber_resume(sd_fiber_get_current(), 42);
        if (r < 0)
                return r;

        /* Next suspend consumes the stashed value: must be -ECANCELED, not -EPIPE or 42. */
        return sd_fiber_yield();
}

TEST(fiber_resume_cancellation_is_sticky) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "sticky", sticky_cancel_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ECANCELED);
}

/* Test: -ETIME (an SD_FIBER_TIMEOUT firing) is sticky just like -ECANCELED — a concurrent normal
 * completion (negative error or positive payload) must not overwrite a pending timeout. */
static int sticky_timeout_fiber(void *userdata) {
        int r;

        /* Queue -ETIME on ourselves while RUNNING. */
        r = sd_fiber_resume(sd_fiber_get_current(), -ETIME);
        if (r < 0)
                return r;

        /* Normal completions must not override the pending timeout. */
        r = sd_fiber_resume(sd_fiber_get_current(), -EPIPE);
        if (r < 0)
                return r;

        r = sd_fiber_resume(sd_fiber_get_current(), 42);
        if (r < 0)
                return r;

        /* Next suspend consumes the stashed value: must be -ETIME, not -EPIPE or 42. */
        return sd_fiber_yield();
}

TEST(fiber_resume_timeout_is_sticky) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *f = NULL;
        ASSERT_OK(sd_fiber_new(e, "sticky-timeout", sticky_timeout_fiber, /* userdata= */ NULL, &f));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(f), ETIME);
}

/* Test: -ECANCELED outranks -ETIME. A cancellation may escalate a pending timeout, but a timeout
 * may not downgrade a pending cancellation. */
static int timeout_then_cancel_fiber(void *userdata) {
        int r;

        r = sd_fiber_resume(sd_fiber_get_current(), -ETIME);
        if (r < 0)
                return r;

        /* Cancellation escalates the pending timeout. */
        r = sd_fiber_resume(sd_fiber_get_current(), -ECANCELED);
        if (r < 0)
                return r;

        return sd_fiber_yield();  /* must observe -ECANCELED */
}

static int cancel_then_timeout_fiber(void *userdata) {
        int r;

        r = sd_fiber_resume(sd_fiber_get_current(), -ECANCELED);
        if (r < 0)
                return r;

        /* Timeout must not downgrade the pending cancellation. */
        r = sd_fiber_resume(sd_fiber_get_current(), -ETIME);
        if (r < 0)
                return r;

        return sd_fiber_yield();  /* must still observe -ECANCELED */
}

TEST(fiber_resume_cancel_outranks_timeout) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        _cleanup_(sd_future_unrefp) sd_future *escalate = NULL, *keep = NULL;
        ASSERT_OK(sd_fiber_new(e, "escalate", timeout_then_cancel_fiber, /* userdata= */ NULL, &escalate));
        ASSERT_OK(sd_fiber_new(e, "keep", cancel_then_timeout_fiber, /* userdata= */ NULL, &keep));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_ERROR(sd_future_result(escalate), ECANCELED);
        ASSERT_ERROR(sd_future_result(keep), ECANCELED);
}

/* Test: sd_future_new_defer() refuses to create a future when the event loop has already
 * entered the EXITING/FINISHED phase — there's no future event-loop iteration left to fire
 * the defer source on. Returns -ECANCELED. */
TEST(future_new_defer_rejected_on_exiting_loop) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));

        /* Drive the loop to FINISHED by asking it to exit immediately. */
        ASSERT_OK(sd_event_exit(e, /* code= */ 0));
        ASSERT_OK(sd_event_loop(e));

        sd_future *f = NULL;
        ASSERT_ERROR(sd_future_new_defer(e, /* result= */ 0, &f), ECANCELED);
        ASSERT_NULL(f);
}

typedef struct AwaitInterrupted {
        sd_future *target;
        int await_result;
        int yield_result;
} AwaitInterrupted;

static int await_then_yield_fiber(void *userdata) {
        AwaitInterrupted *a = ASSERT_PTR(userdata);

        a->await_result = sd_fiber_await(a->target);
        a->yield_result = sd_fiber_yield();
        return 0;
}

TEST(fiber_await_completion_wins) {
        int interruption;

        FOREACH_ARGUMENT(interruption, -ECANCELED, -ETIME) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                ASSERT_OK(sd_future_new_promise(e, &target));

                AwaitInterrupted a = { .target = target };
                ASSERT_OK(sd_fiber_new(e, "completion-wins", await_then_yield_fiber, &a, &waiter));
                ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                ASSERT_PTR_EQ(sd_fiber_get_awaiting(waiter), target);

                /* The target resolves first, then the interruption arrives before the fiber runs. */
                ASSERT_OK(sd_future_resolve(target, 42));
                if (interruption == -ECANCELED)
                        ASSERT_OK(sd_future_cancel(waiter));
                else
                        ASSERT_OK(sd_fiber_resume(waiter, interruption));

                ASSERT_OK(sd_event_loop(e));
                ASSERT_OK_ZERO(a.await_result);
                ASSERT_EQ(a.yield_result, interruption);
        }
}

static int interrupted_fiber(void *userdata) {
        sd_future *self = sd_fiber_get_current();

        ASSERT_OK_ZERO(sd_fiber_interrupted());

        ASSERT_OK(sd_fiber_resume(self, -ETIME));
        ASSERT_ERROR(sd_fiber_interrupted(), ETIME);
        ASSERT_OK_ZERO(sd_fiber_interrupted());

        /* An ordinary wake-up value is not an interruption, so the next suspension point gets it. */
        ASSERT_OK(sd_fiber_resume(self, 5));
        ASSERT_OK_ZERO(sd_fiber_interrupted());
        ASSERT_EQ(sd_fiber_yield(), 5);
        return 0;
}

TEST(fiber_interrupted) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f = NULL;

        ASSERT_ERROR(ASSERT_RETURN_EXPECTED(sd_fiber_interrupted()), ESRCH);

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_fiber_new(e, "interrupted", interrupted_fiber, /* userdata= */ NULL, &f));
        ASSERT_OK(sd_event_loop(e));
        ASSERT_OK_ZERO(sd_future_result(f));
}

typedef struct TimeoutScope {
        sd_future *target;
        bool nested;
        int await_result;
        int outer_yield_result;
        int yield_result;
} TimeoutScope;

static int timeout_scope_fiber(void *userdata) {
        TimeoutScope *t = ASSERT_PTR(userdata);
        sd_future *outer = NULL, *inner;

        if (t->nested)
                ASSERT_NOT_NULL(outer = sd_fiber_timeout(/* timeout= */ 0));
        ASSERT_NOT_NULL(inner = sd_fiber_timeout(/* timeout= */ 0));

        t->await_result = sd_fiber_await(t->target);
        inner = sd_fiber_timeout_unref(inner);

        if (t->nested) {
                t->outer_yield_result = sd_fiber_yield();
                outer = sd_fiber_timeout_unref(outer);
        }

        t->yield_result = sd_fiber_yield();
        return 0;
}

TEST(fiber_timeout_unref_drops_queued_timeout) {
        FOREACH_ELEMENT(nested, ((const bool[]) { false, true })) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                ASSERT_OK(sd_future_new_promise(e, &target));

                TimeoutScope t = { .target = target, .nested = *nested };
                ASSERT_OK(sd_fiber_new(e, "timeout-scope", timeout_scope_fiber, &t, &waiter));
                ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));
                ASSERT_PTR_EQ(sd_fiber_get_awaiting(waiter), target);

                /* Every timer has to expire and wake the fiber before the fiber runs again, so that the
                 * fiber sees -ETIME although the target resolved. */
                ASSERT_OK(sd_future_set_priority(waiter, 1000));

                ASSERT_OK(sd_future_resolve(target, /* result= */ 0));
                ASSERT_OK(sd_event_loop(e));

                ASSERT_OK_ZERO(t.await_result);
                /* The inner scope keeps the -ETIME for the outer scope, whose timer expired too. The
                 * outer scope then reports it, and no -ETIME reaches the code after both scopes. */
                if (*nested)
                        ASSERT_ERROR(t.outer_yield_result, ETIME);
                ASSERT_OK_ZERO(t.yield_result);
        }
}

static int await_then_return_fiber(void *userdata) {
        int r;

        r = sd_fiber_await(ASSERT_PTR(userdata));
        if (r < 0)
                return r;

        return 7;
}

TEST(fiber_return_drops_queued_interruption) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *target = NULL, *waiter = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));
        ASSERT_OK(sd_future_new_promise(e, &target));
        ASSERT_OK(sd_fiber_new(e, "return-queued", await_then_return_fiber, target, &waiter));
        ASSERT_OK_POSITIVE(sd_event_run(e, /* timeout= */ 0));

        ASSERT_OK(sd_future_resolve(target, /* result= */ 0));
        ASSERT_OK(sd_future_cancel(waiter));

        ASSERT_OK(sd_event_loop(e));
        ASSERT_EQ(sd_future_result(waiter), 7);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
