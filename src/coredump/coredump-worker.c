/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/coredump.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sd-event.h"

#include "coredump-bpf.h"
#include "coredump-config.h"
#include "coredump-context.h"
#include "coredump-send.h"
#include "coredump-submit.h"
#include "coredump-worker.h"
#include "errno-util.h"
#include "event-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "log.h"
#include "memory-util.h"
#include "pidref.h"
#include "process-util.h"
#include "signal-util.h"
#include "socket-util.h"
#include "time-util.h"

#define COREDUMP_REQ_SIZE_MAX 4096u
#define COREDUMP_BPF_TIMEOUT_USEC (2 * USEC_PER_SEC)

typedef enum CoredumpHandshakeState {
        COREDUMP_HANDSHAKE_WAITING_REQUEST,
        COREDUMP_HANDSHAKE_WAITING_REPORT,
        COREDUMP_HANDSHAKE_SENDING_ACK,
        COREDUMP_HANDSHAKE_WAITING_MARKER,
        COREDUMP_HANDSHAKE_DONE,
        _COREDUMP_HANDSHAKE_STATE_MAX,
        _COREDUMP_HANDSHAKE_STATE_INVALID = -EINVAL,
} CoredumpHandshakeState;

typedef struct HandshakeContext {
        const CoredumpConfig *config;
        CoredumpContext *context;
        int bpf_map_fd;
        sd_event_source *socket;
        PidRef helper;
        usec_t deadline;
        CoredumpHandshakeState state;
        struct coredump_ack ack;
} HandshakeContext;

static void handshake_context_done(HandshakeContext *hc) {
        assert(hc);

        if (pidref_is_set(&hc->helper)) {
                /* The handshake may have been cancelled before we could send an ACK. Otherwise the
                 * helper was already signalled. Reap it if possible without delaying core processing. */
                if (hc->state == COREDUMP_HANDSHAKE_WAITING_REPORT)
                        (void) pidref_kill(&hc->helper, SIGKILL);
                (void) waitpid(hc->helper.pid, NULL, WNOHANG);
                pidref_done(&hc->helper);
        }
        sd_event_source_unref(hc->socket);
        safe_close(hc->bpf_map_fd);
}

static int handshake_prepare_ack(HandshakeContext *hc, bool reported) {
        int r;

        assert(hc);
        assert(IN_SET(hc->state, COREDUMP_HANDSHAKE_WAITING_REQUEST, COREDUMP_HANDSHAKE_WAITING_REPORT));

        /* Commit to a single reply before arming EPOLLOUT. In bpf-only the captured snapshot itself
         * counts as a dump, even when the journal didn't accept the report. */
        if (hc->config->backtrace_mode == COREDUMP_BACKTRACE_BPF_ONLY)
                hc->ack.mask = hc->context->bpf_sample ? COREDUMP_USERSPACE : COREDUMP_REJECT;
        else
                hc->ack.mask = reported ? COREDUMP_USERSPACE : COREDUMP_KERNEL | COREDUMP_WAIT;

        hc->state = COREDUMP_HANDSHAKE_SENDING_ACK;
        r = sd_event_source_set_io_events(hc->socket, EPOLLOUT);
        if (r < 0)
                return sd_event_exit(sd_event_source_get_event(hc->socket), r);

        return 0;
}

static int on_report_timeout(sd_event_source *s, uint64_t usec, void *userdata) {
        HandshakeContext *hc = ASSERT_PTR(userdata);

        if (hc->state != COREDUMP_HANDSHAKE_WAITING_REPORT)
                return 0;

        /* The helper may be stuck in filesystem IO. Do not wait for it to exit before replying. */
        (void) pidref_kill(&hc->helper, SIGKILL);
        return handshake_prepare_ack(hc, /* reported= */ false);
}

static int on_report_exit(sd_event_source *s, const siginfo_t *si, void *userdata) {
        HandshakeContext *hc = ASSERT_PTR(userdata);

        assert(si);

        pidref_done(&hc->helper);
        if (hc->state != COREDUMP_HANDSHAKE_WAITING_REPORT)
                return 0;

        /* The timer and the child can become ready together. Check the clock again, independently
         * of which callback the event loop dispatched first. */
        return handshake_prepare_ack(hc, si->si_code == CLD_EXITED && si->si_status == EXIT_SUCCESS &&
                                         now(CLOCK_MONOTONIC) < hc->deadline);
}

static int start_report(HandshakeContext *hc) {
        int r;

        assert(hc);
        assert(hc->bpf_map_fd < 0);

        sd_event *event = sd_event_source_get_event(hc->socket);
        CoredumpContext *context = hc->context;

        r = sd_event_add_time(event, /* ret= */ NULL, CLOCK_MONOTONIC, hc->deadline, /* accuracy= */ 1,
                              on_report_timeout, hc);
        if (r < 0)
                return r;

        r = sd_event_source_set_io_events(hc->socket, /* events= */ 0);
        if (r < 0)
                return r;

        r = pidref_safe_fork_full(
                        "(sd-bpf-report)",
                        /* stdio_fds= */ NULL,
                        (int[]) { context->pidref.fd, context->tidref.fd }, context->tidref.fd >= 0 ? 2 : 1,
                        FORK_DEATHSIG_SIGKILL|FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG,
                        &hc->helper);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Only the worker may answer the kernel. Do potentially blocking work, including
                 * routing and privilege changes, on a private copy of the crash metadata. */
                context->input_fd = -EBADF;
                CoredumpConfig config = *hc->config;
                if (context->bpf_sample && coredump_should_forward(context, /* ret_leader= */ NULL) != 0) {
                        if (config.backtrace_mode == COREDUMP_BACKTRACE_BPF_FIRST)
                                _exit(EXIT_FAILURE); /* Must forward, or could not determine the destination. */

                        /* Never use CoredumpReceive=yes to access files in the container. */
                        config.enter_namespace = false;
                }

                r = coredump_submit_bpf(&config, context);
                _exit(r < 0 ? EXIT_FAILURE : EXIT_SUCCESS);
        }

        r = event_add_child_pidref(event, /* ret= */ NULL, &hc->helper, WEXITED, on_report_exit, hc);
        if (r < 0) {
                (void) pidref_kill(&hc->helper, SIGKILL);
                return r;
        }

        hc->state = COREDUMP_HANDSHAKE_WAITING_REPORT;
        return 0;
}

static int handshake_process_request(HandshakeContext *hc, sd_event_source *s, int fd, uint32_t revents) {
        int r;

        assert(hc);
        assert(hc->state == COREDUMP_HANDSHAKE_WAITING_REQUEST);
        assert(s);
        assert(fd >= 0);
        assert(FLAGS_SET(revents, EPOLLIN));

        ssize_t n = next_datagram_size_fd(fd);
        if (n < 0) {
                if (ERRNO_IS_NEG_TRANSIENT(n))
                        return 0;
                return log_debug_errno(n, "Failed to determine coredump request size: %m");
        }

        /* Verify the acquired request size. */
        if (n < COREDUMP_REQ_SIZE_VER0)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Acquired coredump request size is too small (%zi < %i).",
                                       n, COREDUMP_REQ_SIZE_VER0);
        if ((size_t) n > COREDUMP_REQ_SIZE_MAX)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Acquired coredump request size is too large (%zi > %u).",
                                       n, COREDUMP_REQ_SIZE_MAX);

        union coredump_req_union {
                struct coredump_req req;
                uint8_t buf[COREDUMP_REQ_SIZE_MAX];
        } req = {};

        n = recv(fd, &req, n, /* flags= */ 0);
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;
                return log_debug_errno(errno, "Failed to receive coredump request: %m");
        }

        assert((size_t) n <= sizeof(req));

        /* Verify the received coredump request. */
        if (n < COREDUMP_REQ_SIZE_VER0)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Received coredump request size is too small (%zi < %i).",
                                       n, COREDUMP_REQ_SIZE_VER0);
        if ((size_t) n != req.req.size)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Received coredump request size does not match with the size specified in the request (%zi != %"PRIu32").",
                                       n, req.req.size);
        if (req.req.size_ack < COREDUMP_ACK_SIZE_VER0)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Received coredump request with too small ack size (%"PRIu32" < %i).",
                                       req.req.size_ack, COREDUMP_ACK_SIZE_VER0);
        if (!FLAGS_SET(req.req.mask, COREDUMP_KERNEL | COREDUMP_USERSPACE | COREDUMP_REJECT | COREDUMP_WAIT))
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Received coredump request with insufficient flags (%"PRIx64").",
                                       (uint64_t) req.req.mask);

        hc->ack.size = MIN(sizeof(hc->ack), req.req.size_ack);

        CoredumpBacktraceMode mode = hc->config->backtrace_mode;
        if (mode == COREDUMP_BACKTRACE_CORE ||
            (mode == COREDUMP_BACKTRACE_BPF_FIRST && coredump_context_is_journald(hc->context)))
                return handshake_prepare_ack(hc, /* reported= */ false);

        hc->deadline = usec_add(now(CLOCK_MONOTONIC), COREDUMP_BPF_TIMEOUT_USEC);

        /* Honor RLIMIT_CORE just as save_external_coredump() does, even for a saved PC alone. */
        if (hc->context->rlimit >= page_size())
                hc->context->bpf_sample = coredump_bpf_take_sample(hc->bpf_map_fd, hc->context);
        hc->bpf_map_fd = safe_close(hc->bpf_map_fd);

        if ((mode == COREDUMP_BACKTRACE_BPF_FIRST && !hc->context->bpf_sample) ||
            now(CLOCK_MONOTONIC) >= hc->deadline)
                return handshake_prepare_ack(hc, /* reported= */ false);

        r = start_report(hc);
        if (r < 0)
                return handshake_prepare_ack(hc, /* reported= */ false);
        return 0;
}

static int handshake_send_ack(HandshakeContext *hc, sd_event_source *s, int fd, uint32_t revents) {
        int r;

        assert(hc);
        assert(hc->state == COREDUMP_HANDSHAKE_SENDING_ACK);
        assert(s);
        assert(fd >= 0);
        assert(FLAGS_SET(revents, EPOLLOUT));

        ssize_t n = send(fd, &hc->ack, hc->ack.size, MSG_NOSIGNAL);
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;
                return log_debug_errno(errno, "Failed to send coredump ack: %m");
        }
        if ((size_t) n != hc->ack.size)
                return log_debug_errno(SYNTHETIC_ERRNO(ESTALE),
                                       "Sent size does not match with the size of coredump ack (%zi != %"PRIu32").",
                                       n, hc->ack.size);

        log_debug("Sent coredump ack, waiting for marker.");
        hc->state = COREDUMP_HANDSHAKE_WAITING_MARKER;

        r = sd_event_source_set_io_events(s, EPOLLIN);
        if (r < 0)
                return log_debug_errno(r, "Failed to set IO events: %m");

        return 0;
}

static int handshake_process_marker(HandshakeContext *hc, sd_event_source *s, int fd, uint32_t revents) {
        assert(hc);
        assert(hc->state == COREDUMP_HANDSHAKE_WAITING_MARKER);
        assert(s);
        assert(fd >= 0);
        assert(FLAGS_SET(revents, EPOLLIN));

        enum coredump_mark mark;
        ssize_t n = recv(fd, &mark, sizeof(mark), /* flags= */ 0);
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;
                return log_debug_errno(errno, "Failed to receive marker: %m");
        }
        if ((size_t) n != sizeof(mark))
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG), "Received marker with invalid size (%zi).", n);

        switch (mark) {
        case COREDUMP_MARK_REQACK:
                log_debug("Coredump ack accepted (mask=%"PRIx64").", (uint64_t) hc->ack.mask);
                hc->state = COREDUMP_HANDSHAKE_DONE;
                return 1;
        case COREDUMP_MARK_MINSIZE:
                return log_debug_errno(SYNTHETIC_ERRNO(ENOBUFS),
                                       "Sent coredump ack message is refused as its size is too small.");
        case COREDUMP_MARK_MAXSIZE:
                return log_debug_errno(SYNTHETIC_ERRNO(EMSGSIZE),
                                       "Sent coredump ack message is refused as its size is too large.");
        case COREDUMP_MARK_UNSUPPORTED:
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Sent coredump ack message is refused as it contains unsupported flags.");
        case COREDUMP_MARK_CONFLICTING:
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Sent coredump ack message is refused as it contains conflicting flags.");
        default:
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Sent coredump ack message is refused with unknown reason (%u).", mark);
        }
}

static int on_handshake_io(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        HandshakeContext *hc = ASSERT_PTR(userdata);
        int r;

        assert(s);
        assert(fd >= 0);

        /* After USERSPACE and REJECT the kernel can close immediately after queuing the marker. */
        if ((revents & (EPOLLHUP|EPOLLERR)) &&
            !(hc->state == COREDUMP_HANDSHAKE_WAITING_MARKER && (revents & EPOLLIN))) {
                log_debug("Received EPOLLHUP and/or EPOLLERR.");
                return sd_event_exit(sd_event_source_get_event(s), -EIO);
        }

        switch (hc->state) {
        case COREDUMP_HANDSHAKE_WAITING_REQUEST:
                r = handshake_process_request(hc, s, fd, revents);
                break;
        case COREDUMP_HANDSHAKE_SENDING_ACK:
                r = handshake_send_ack(hc, s, fd, revents);
                break;
        case COREDUMP_HANDSHAKE_WAITING_MARKER:
                r = handshake_process_marker(hc, s, fd, revents);
                break;
        default:
                assert_not_reached();
        }
        if (r != 0)
                return sd_event_exit(sd_event_source_get_event(s), r < 0 ? r : 0);

        return 0;
}

int coredump_handshake(const CoredumpConfig *config, CoredumpContext *context, int bpf_map_fd) {
        int r;

        assert(config);
        assert(context);
        assert(context->input_fd >= 0);

        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(handshake_context_done) HandshakeContext hc = {
                .config = config,
                .context = context,
                .bpf_map_fd = TAKE_FD(bpf_map_fd),
                .helper = PIDREF_NULL,
        };

        r = sd_event_new(&e);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate sd-event object: %m");

        r = sd_event_add_io(e, &hc.socket, context->input_fd, EPOLLIN, on_handshake_io, &hc);
        if (r < 0)
                return log_error_errno(r, "Failed to add IO event source for kernel coredump socket: %m");

        r = sd_event_set_signal_exit(e, true);
        if (r < 0)
                return log_error_errno(r, "Failed to enable signal event sources: %m");

        log_debug("Processing coredump request.");

        r = sd_event_loop(e);
        if (r < 0)
                return log_error_errno(r, "Failed to process coredump request: %m");

        if (hc.state != COREDUMP_HANDSHAKE_DONE) /* Maybe received SIGTERM/SIGINT. */
                return log_error_errno(SYNTHETIC_ERRNO(EIO), "Processing coredump request is cancelled.");

        return hc.ack.mask;
}

int coredump_worker(const CoredumpConfig *config, int coredump_fd, int bpf_map_fd, usec_t timestamp) {
        _cleanup_close_ int map_fd = TAKE_FD(bpf_map_fd);
        int r;

        assert(config);
        assert(coredump_fd >= 0);

        /* This invalidates both input file descriptors even on failure. */

        LogTarget saved_target = _LOG_TARGET_INVALID;
        if (!log_on_console()) {
                saved_target = log_get_target();
                log_set_target_and_open(LOG_TARGET_KMSG);
        }

        /* Set higher OOM score, we only protect the manager process. */
        r = set_oom_score_adjust(500);
        if (r < 0)
                log_debug_errno(r, "Failed to reset OOM score, ignoring: %m");

        _cleanup_(coredump_context_done) CoredumpContext context = COREDUMP_CONTEXT_NULL;
        context.input_fd = TAKE_FD(coredump_fd);
        context.timestamp = timestamp;

        r = coredump_context_parse_from_peer(&context);
        if (r < 0)
                return r;

        if (!coredump_context_is_journald(&context) && saved_target >= 0)
                log_set_target_and_open(saved_target);

        /* Log minimal metadata now, so it is not lost if the system is about to shut down. */
        log_info("Process "PID_FMT" (%s) of user "UID_FMT" terminated abnormally with signal %i/%s, processing...",
                 context.pidref.pid, context.comm, context.uid, context.signo,
                 signal_to_string(context.signo));

        r = coredump_handshake(config, &context, TAKE_FD(map_fd));
        if (r < 0)
                return r;
        if (!FLAGS_SET(r, COREDUMP_KERNEL))
                return 0;

        (void) fd_nonblock(context.input_fd, /* nonblock= */ false);

        if (coredump_send_to_container(&context) > 0)
                return 0;

        return coredump_submit(config, &context);
}
