/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/coredump.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "coredump-bpf.h"
#include "coredump-config.h"
#include "coredump-context.h"
#include "coredump-send.h"
#include "coredump-submit.h"
#include "coredump-worker.h"
#include "fd-util.h"
#include "io-util.h"
#include "pidref.h"
#include "process-util.h"
#include "signal-util.h"
#include "socket-util.h"
#include "special.h"
#include "tests.h"

/* Exercise the actual worker and its forked helper without loading BPF or writing to the journal. */
typedef enum Report {
        NO_SAMPLE,
        CORE_DISABLED,
        JOURNALD,
        FORWARD,
        ROUTE_ERROR,
        SUBMITTED,
        SUBMIT_ERROR,
        TIMEOUT,
} Report;

static Report report;

CoredumpBPFSample* coredump_bpf_take_sample(int map_fd, const CoredumpContext *context) {
        ASSERT_FALSE(IN_SET(report, JOURNALD, CORE_DISABLED));
        return report == NO_SAMPLE ? NULL : ASSERT_NOT_NULL(malloc(1));
}

int coredump_should_forward(CoredumpContext *context, PidRef *ret_leader) {
        return report == ROUTE_ERROR ? -EIO : report == FORWARD;
}

int coredump_submit_bpf(const CoredumpConfig *config, CoredumpContext *context) {
        ASSERT_LT(context->input_fd, 0);
        if (report == FORWARD)
                ASSERT_FALSE(config->enter_namespace);

        /* Use the inherited pidfd slot to tell the test whether we reached submission. */
        ASSERT_OK_ERRNO(eventfd_write(context->pidref.fd, 1));
        if (report == TIMEOUT)
                for (;;)
                        pause();

        return report == SUBMIT_ERROR ? -EIO : 0;
}

/* These two calls belong to the ordinary core path after the handshake. */
_noreturn_ int coredump_send_to_container(CoredumpContext *context) {
        assert_not_reached();
}

_noreturn_ int coredump_submit(const CoredumpConfig *config, CoredumpContext *context) {
        assert_not_reached();
}

static void test_handshake(CoredumpBacktraceMode mode, Report outcome, int expected, enum coredump_mark mark) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        _cleanup_(pidref_done) PidRef kernel = PIDREF_NULL;
        _cleanup_(coredump_context_done) CoredumpContext context = COREDUMP_CONTEXT_NULL;
        CoredumpConfig config = { .backtrace_mode = mode, .enter_namespace = true };
        int r;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pair));
        r = ASSERT_OK(pidref_safe_fork("(test-kernel)", FORK_DEATHSIG_SIGKILL|FORK_LOG, &kernel));
        if (r == 0) {
                pair[0] = safe_close(pair[0]);
                const struct coredump_req req = {
                        .size = COREDUMP_REQ_SIZE_VER0,
                        .size_ack = COREDUMP_ACK_SIZE_VER0,
                        .mask = COREDUMP_KERNEL|COREDUMP_WAIT|COREDUMP_USERSPACE|COREDUMP_REJECT,
                };
                ASSERT_OK(loop_write(pair[1], &req, req.size));

                struct coredump_ack ack = {};
                ASSERT_OK(loop_read_exact(pair[1], &ack, req.size_ack, /* do_poll= */ false));
                ASSERT_EQ(ack.size, req.size_ack);
                ASSERT_EQ(ack.mask, (uint64_t) expected);

                /* The kernel may close as soon as it has queued the confirmation. */
                ASSERT_OK(loop_write(pair[1], &mark, sizeof(mark)));
                pair[1] = safe_close(pair[1]);
                _exit(EXIT_SUCCESS);
        }

        pair[1] = safe_close(pair[1]);
        context.input_fd = TAKE_FD(pair[0]);
        context.rlimit = outcome == CORE_DISABLED ? 0 : UINT64_MAX;
        ASSERT_OK(fd_nonblock(context.input_fd, /* nonblock= */ true));
        context.pidref.fd = ASSERT_FD(eventfd(0, EFD_CLOEXEC|EFD_NONBLOCK));
        if (outcome == JOURNALD)
                context.unit = ASSERT_NOT_NULL(strdup(SPECIAL_JOURNALD_SERVICE));

        BLOCK_SIGNALS(SIGCHLD);
        report = outcome;
        r = coredump_handshake(&config, &context, /* bpf_map_fd= */ -EBADF);
        ASSERT_EQ(r, mark == COREDUMP_MARK_REQACK ? expected : -EOPNOTSUPP);
        ASSERT_OK_ZERO(pidref_wait_for_terminate_and_check("(test-kernel)", &kernel, WAIT_LOG));

        eventfd_t count;
        if (mode == COREDUMP_BACKTRACE_BPF_ONLY || IN_SET(outcome, SUBMITTED, SUBMIT_ERROR, TIMEOUT)) {
                ASSERT_OK_ERRNO(eventfd_read(context.pidref.fd, &count));
                ASSERT_EQ(count, 1U);
        } else
                ASSERT_ERROR_ERRNO(eventfd_read(context.pidref.fd, &count), EAGAIN);
}

TEST(handshake_ack) {
        const int core = COREDUMP_KERNEL|COREDUMP_WAIT;

        test_handshake(COREDUMP_BACKTRACE_CORE, NO_SAMPLE, core, COREDUMP_MARK_REQACK);
        test_handshake(COREDUMP_BACKTRACE_BPF_FIRST, SUBMITTED, COREDUMP_USERSPACE, COREDUMP_MARK_REQACK);
        test_handshake(COREDUMP_BACKTRACE_BPF_FIRST, SUBMITTED, COREDUMP_USERSPACE, COREDUMP_MARK_UNSUPPORTED);

        Report outcome;
        FOREACH_ARGUMENT(outcome, NO_SAMPLE, CORE_DISABLED, JOURNALD, FORWARD, ROUTE_ERROR, SUBMIT_ERROR, TIMEOUT)
                test_handshake(COREDUMP_BACKTRACE_BPF_FIRST, outcome, core, COREDUMP_MARK_REQACK);

        test_handshake(COREDUMP_BACKTRACE_BPF_ONLY, NO_SAMPLE, COREDUMP_REJECT, COREDUMP_MARK_REQACK);
        test_handshake(COREDUMP_BACKTRACE_BPF_ONLY, CORE_DISABLED, COREDUMP_REJECT, COREDUMP_MARK_REQACK);
        FOREACH_ARGUMENT(outcome, SUBMITTED, SUBMIT_ERROR, FORWARD)
                test_handshake(COREDUMP_BACKTRACE_BPF_ONLY, outcome, COREDUMP_USERSPACE, COREDUMP_MARK_REQACK);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
