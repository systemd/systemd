/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "ansi-color.h"
#include "ansi-seq.h"
#include "csi-inband-resize.h"
#include "env-util.h"
#include "errno-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "glyph-util.h"
#include "hexdecoct.h"
#include "hostname-setup.h"
#include "io-util.h"
#include "log.h"
#include "pretty-print.h"
#include "ptyfwd.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "terminal-util.h"
#include "time-util.h"

typedef enum AnsiColorState  {
        ANSI_COLOR_STATE_TEXT,
        ANSI_COLOR_STATE_ESC,
        ANSI_COLOR_STATE_CSI_SEQUENCE,
        ANSI_COLOR_STATE_OSC_SEQUENCE,
        ANSI_COLOR_STATE_OSC_SEQUENCE_TERMINATING,
        _ANSI_COLOR_STATE_MAX,
        _ANSI_COLOR_STATE_INVALID = -EINVAL,
} AnsiColorState;

/* Use the same limit as the AnsiSeqParser, so that a sequence that ptybrokerd considers too long (and hence
 * passes on unscathed) is considered too long by us as well, and vice versa. Note that for CSI sequences
 * the limit covers the parameter and intermediate bytes plus the final byte. */
#define ANSI_SEQUENCE_LENGTH_MAX ANSI_SEQ_STRING_MAX
#define ANSI_SEQUENCE_WINDOW_TITLE_MAX 128U

assert_cc(ANSI_SEQUENCE_LENGTH_MAX > ANSI_SEQUENCE_WINDOW_TITLE_MAX);

/* We don't list SIGHUP here because that's what you get when your tty has a hangup, and if we do we'll close
 * the pty too which already generates a hangup, and thus a SIGHUP, which means we'd generate SIGHUP twice,
 * once by us, and once by the kernel. */
const int pty_forward_signals[N_PTY_FORWARD_SIGNALS] = { SIGTERM, SIGINT, SIGQUIT, SIGTSTP, SIGCONT, SIGUSR1, SIGUSR2 };

struct PTYForward {
        sd_event *event;

        int input_fd;
        int output_fd;
        int master;

        PTYForwardFlags flags;

        sd_event_source *stdin_event_source;
        sd_event_source *stdout_event_source;
        sd_event_source *master_event_source;
        sd_event_source *sigwinch_event_source;
        sd_event_source *exit_event_source;
        sd_event_source *defer_event_source;

        struct termios saved_stdin_attr;
        struct termios saved_stdout_attr;

        bool close_input_fd:1;
        bool close_output_fd:1;

        bool saved_stdin:1;
        bool saved_stdout:1;

        bool stdin_readable:1;
        bool stdin_hangup:1;
        bool stdout_writable:1;
        bool stdout_hangup:1;
        bool master_readable:1;
        bool master_writable:1;
        /* The master is gone entirely (we got EOF or an error when reading from it), hence we neither
         * read from nor write to it anymore. */
        bool master_hangup:1;
        /* Writing to the master failed because the peer closed the connection (if the master is a
         * socket), hence we discard any input from now on, but continue reading the remaining output
         * from the master, until master_hangup is set. */
        bool master_write_hangup:1;
        bool master_is_socket:1;

        bool read_from_master:1;

        bool done:1;
        bool drain:1;

        bool last_char_set:1;
        char last_char;
        char last_char_safe;

        char in_buffer[LINE_MAX], *out_buffer;
        size_t out_buffer_size;
        size_t in_buffer_full, out_buffer_full;
        size_t out_buffer_write_len; /* The length of the output in the buffer except for the trailing
                                      * truncated OSC, CSI, or some (but not all) ESC sequence. */

        usec_t escape_timestamp;
        unsigned escape_counter;

        PTYForwardHangupHandler hangup_handler;
        void *hangup_userdata;
        PTYForwardHotkeyHandler hotkey_handler;
        void *hotkey_userdata;

        char *background_color;
        AnsiColorState ansi_color_state;
        char *csi_sequence;
        char *osc_sequence;

        char *title;           /* Window title to show by default */
        char *title_prefix;    /* If terminal client overrides window title, prefix this string */

        /* CSI 2048/48 (in-band window resize notifications): we implement the terminal side towards
         * the pty, i.e. we handle the requests to enable/disable/query the mode arriving via the master fd,
         * and generate size reports into the input stream while it is enabled. */
        bool inband_resize_enabled;               /* CSI 2048/48 is currently enabled */
        char *inband_resize_report;               /* A generated size report, waiting for insertion into the input stream */

        /* Tracks ANSI sequence boundaries on the input (stdin → master) stream, so that we know where
         * generated replies (CSI 2048/48, terminal query replies) may be inserted safely */
        AnsiSeqParser input_parser;

        /* PTY_FORWARD_ANSWER_QUERIES: we answer terminal queries arriving via the master fd ourselves */
        AnsiSeqParser query_parser;               /* Tracks + captures sequences on the output (master → stdout) stream */
        size_t query_start;                       /* Offset in out_buffer where the sequence query_parser is currently in started */

        /* Generated replies to queries (CSI 2048/48 DECRPM replies, terminal query replies), in the order
         * the queries were made, waiting for insertion into the input stream */
        char *replies;
        char *term;                               /* The terminfo name to report via XTGETTCAP, if any */
        bool cursor_known;                        /* Whether we know the cursor position for sure (directly after CUP) */
        unsigned cursor_row, cursor_column;
};

/* Our reply to DA1: VT220 with ANSI color */
#define DA1_REPLY "\x1B[?62;22c"

#define ESCAPE_USEC (1*USEC_PER_SEC)

/* Maximum size of the replies we keep queued for insertion into the input stream. Must be well below
 * LINE_MAX, since the queue is inserted into the input buffer in one go. */
#define REPLIES_MAX 1024U

static int pty_forward_add_defer(PTYForward *f);

static void pty_forward_inband_resize_disable(PTYForward *f) {
        assert(f);

        /* Disables CSI 2048/48, and drops a size report that has been generated already but not been
         * inserted into the input stream yet. A pending DECRPM reply is left in place however: it answers a
         * query made before, and the query deserves its answer. */
        f->inband_resize_enabled = false;
        f->inband_resize_report = mfree(f->inband_resize_report);
}

static void pty_forward_disconnect(PTYForward *f) {

        if (!f)
                return;

        f->stdin_event_source = sd_event_source_unref(f->stdin_event_source);
        f->stdout_event_source = sd_event_source_unref(f->stdout_event_source);
        f->master_event_source = sd_event_source_unref(f->master_event_source);
        f->sigwinch_event_source = sd_event_source_unref(f->sigwinch_event_source);
        f->exit_event_source = sd_event_source_unref(f->exit_event_source);
        f->defer_event_source = sd_event_source_unref(f->defer_event_source);
        f->event = sd_event_unref(f->event);

        if (f->output_fd >= 0) {
                if (f->saved_stdout)
                        (void) tcsetattr(f->output_fd, TCSANOW, &f->saved_stdout_attr);

                if (f->last_char_set && f->last_char != '\n') {
                        const char *s;

                        if (isatty_safe(f->output_fd) && f->last_char != '\r')
                                s = "\r\n";
                        else
                                s = "\n";
                        (void) loop_write(f->output_fd, s, SIZE_MAX);

                        f->last_char_set = true;
                        f->last_char = '\n';
                }

                if (colors_enabled()) {
                        if (f->title)
                                (void) loop_write(f->output_fd, ANSI_WINDOW_TITLE_POP, SIZE_MAX);

                        terminal_reset_ansi_seq(f->output_fd);
                }

                /* STDIN/STDOUT should not be non-blocking normally, so let's reset it */
                (void) fd_nonblock(f->output_fd, /* nonblock= */ false);

                if (f->close_output_fd)
                        f->output_fd = safe_close(f->output_fd);
        }

        if (f->input_fd >= 0) {
                if (f->saved_stdin)
                        (void) tcsetattr(f->input_fd, TCSANOW, &f->saved_stdin_attr);

                (void) fd_nonblock(f->input_fd, /* nonblock= */ false);
                if (f->close_input_fd)
                        f->input_fd = safe_close(f->input_fd);
        }

        f->saved_stdout = f->saved_stdin = false;

        f->out_buffer = mfree(f->out_buffer);
        f->out_buffer_size = 0;
        f->out_buffer_full = 0;
        f->out_buffer_write_len = 0;
        f->in_buffer_full = 0;

        f->csi_sequence = mfree(f->csi_sequence);
        f->osc_sequence = mfree(f->osc_sequence);
        f->ansi_color_state = _ANSI_COLOR_STATE_INVALID;

        pty_forward_inband_resize_disable(f);
        ansi_seq_parser_done(&f->input_parser);

        f->replies = mfree(f->replies);
        f->cursor_known = false;
        ansi_seq_parser_done(&f->query_parser);
        f->query_start = 0;
}

static int pty_forward_done(PTYForward *f, int rcode) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        assert(f);

        if (f->done)
                return 0;

        e = sd_event_ref(f->event);

        f->done = true;
        pty_forward_disconnect(f);

        if (f->hangup_handler)
                return f->hangup_handler(f, rcode, f->hangup_userdata);

        return sd_event_exit(e, rcode < 0 ? EXIT_FAILURE : rcode);
}

typedef enum RequestOperation {
        REQUEST_NOP,
        REQUEST_EXIT,
        REQUEST_HOTKEY_BASE,
        REQUEST_HOTKEY_A = REQUEST_HOTKEY_BASE + 'a',
        REQUEST_HOTKEY_Z = REQUEST_HOTKEY_BASE + 'z',
        _REQUEST_OPERATION_MAX,
        _REQUEST_OPERATION_INVALID = -EINVAL,
} RequestOperation;

static RequestOperation look_for_escape(PTYForward *f, const char *buffer, size_t n) {
        assert(f);
        assert(buffer);
        assert(n > 0);

        for (const char *p = buffer; p < buffer + n; p++) {

                switch (*p) {

                case 0x1D: { /* Check for ^] */
                        usec_t nw = now(CLOCK_MONOTONIC);

                        if (f->escape_counter == 0 || nw > usec_add(f->escape_timestamp, ESCAPE_USEC)) {
                                f->escape_timestamp = nw;
                                f->escape_counter = 1;
                        } else {
                                f->escape_counter++;

                                if (f->escape_counter >= 3)
                                        return REQUEST_EXIT;
                        }

                        break;
                }

                case 'a'...'z':
                        if (f->escape_counter == 2 &&
                            now(CLOCK_MONOTONIC) <= usec_add(f->escape_timestamp, ESCAPE_USEC)) {
                                f->escape_timestamp = 0;
                                f->escape_counter = 0;
                                return REQUEST_HOTKEY_BASE + *p;
                        }

                        _fallthrough_;

                default:
                        f->escape_timestamp = 0;
                        f->escape_counter = 0;
                }
        }

        return REQUEST_NOP;
}

static bool drained(PTYForward *f) {
        int q = 0;

        assert(f);

        if (f->done)
                return true;

        if (f->out_buffer_full > 0)
                return false;

        if (f->master_readable)
                return false;

        if (ioctl(f->master, TIOCINQ, &q) < 0)
                log_debug_errno(errno, "TIOCINQ failed on master: %m");
        else if (q > 0)
                return false;

        if (ioctl(f->master, TIOCOUTQ, &q) < 0)
                log_debug_errno(errno, "TIOCOUTQ failed on master: %m");
        else if (q > 0)
                return false;

        return true;
}

static char* background_color_sequence(PTYForward *f) {
        assert(f);
        assert(f->background_color);

        return strjoin("\x1B[", f->background_color, "m");
}

static int insert_string(PTYForward *f, size_t offset, const char *s) {
        assert(f);
        assert(offset <= f->out_buffer_full);
        assert(s);

        size_t l = strlen(s);
        assert(l <= INT_MAX); /* Make sure we can still return this */

        void *p = realloc(f->out_buffer, MAX(f->out_buffer_full + l, (size_t) LINE_MAX));
        if (!p)
                return -ENOMEM;

        f->out_buffer = p;
        f->out_buffer_size = MALLOC_SIZEOF_SAFE(f->out_buffer);

        memmove(f->out_buffer + offset + l, f->out_buffer + offset, f->out_buffer_full - offset);
        memcpy(f->out_buffer + offset, s, l);
        f->out_buffer_full += l;

        return (int) l;
}

static int insert_background_color(PTYForward *f, size_t offset) {
        _cleanup_free_ char *s = NULL;

        assert(f);

        if (FLAGS_SET(f->flags, PTY_FORWARD_DUMB_TERMINAL))
                return 0;

        if (!f->background_color)
                return 0;

        if (!shall_tint_background())
                return 0;

        s = background_color_sequence(f);
        if (!s)
                return -ENOMEM;

        return insert_string(f, offset, s);
}

static int is_csi_background_reset_sequence(const char *seq) {
        enum {
                COLOR_TOKEN_NO,
                COLOR_TOKEN_START,
                COLOR_TOKEN_8BIT,
                COLOR_TOKEN_24BIT_R,
                COLOR_TOKEN_24BIT_G,
                COLOR_TOKEN_24BIT_B,
        } token_state = COLOR_TOKEN_NO;

        bool b = false;
        int r;

        assert(seq);

        /* This parses CSI "m" sequences, and determines if they reset the background color. If so returns
         * 1. This can then be used to insert another sequence that sets the color to the desired
         * replacement. */

        for (;;) {
                _cleanup_free_ char *token = NULL;

                r = extract_first_word(&seq, &token, ";", EXTRACT_RELAX|EXTRACT_DONT_COALESCE_SEPARATORS|EXTRACT_RETAIN_ESCAPE);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                switch (token_state) {

                case COLOR_TOKEN_NO:

                        if (STR_IN_SET(token, "", "0", "00", "49"))
                                b = true; /* These tokens set the background back to normal */
                        else if (STR_IN_SET(token, "40", "41", "42", "43", "44", "45", "46", "47", "48"))
                                b = false; /* And these tokens set them to something other than normal */

                        if (STR_IN_SET(token, "38", "48", "58"))
                                token_state = COLOR_TOKEN_START; /* These tokens mean an 8bit or 24bit color will follow */
                        break;

                case COLOR_TOKEN_START:

                        if (STR_IN_SET(token, "5", "05"))
                                token_state = COLOR_TOKEN_8BIT; /* 8bit color */
                        else if (STR_IN_SET(token, "2", "02"))
                                token_state = COLOR_TOKEN_24BIT_R;  /* 24bit color */
                        else
                                token_state = COLOR_TOKEN_NO; /* something weird? */
                        break;

                case COLOR_TOKEN_24BIT_R:
                        token_state = COLOR_TOKEN_24BIT_G;
                        break;

                case COLOR_TOKEN_24BIT_G:
                        token_state = COLOR_TOKEN_24BIT_B;
                        break;

                case COLOR_TOKEN_8BIT:
                case COLOR_TOKEN_24BIT_B:
                        token_state = COLOR_TOKEN_NO;
                        break;
                }
        }

        return b;
}

static int insert_background_fix(PTYForward *f, size_t offset) {
        assert(f);

        if (FLAGS_SET(f->flags, PTY_FORWARD_DUMB_TERMINAL))
                return 0;

        if (!f->background_color)
                return 0;

        if (!shall_tint_background())
                return 0;

        if (!is_csi_background_reset_sequence(strempty(f->csi_sequence)))
                return 0;

        _cleanup_free_ char *s = NULL;
        s = strjoin(";", f->background_color);
        if (!s)
                return -ENOMEM;

        return insert_string(f, offset, s);
}

DEFINE_GETENV_BOOL_CACHED(shall_set_terminal_title, "SYSTEMD_ADJUST_TERMINAL_TITLE", true);

static int insert_window_title_fix(PTYForward *f, size_t offset) {
        assert(f);

        if (FLAGS_SET(f->flags, PTY_FORWARD_DUMB_TERMINAL))
                return 0;

        if (!f->title_prefix)
                return 0;

        if (!f->osc_sequence)
                return 0;

        const char *t = startswith(f->osc_sequence, "0;"); /* Set window title OSC sequence */
        if (!t)
                return 0;

        _cleanup_free_ char *joined = strjoin(ANSI_OSC "0;", f->title_prefix, t, ANSI_ST);
        if (!joined)
                return -ENOMEM;

        return insert_string(f, offset, joined);
}

static int pty_forward_flush_reply(PTYForward *f, char **reply) {
        assert(f);
        assert(reply);

        /* Inserts a pending generated reply into the input stream, but only at a safe position, i.e. never
         * in the middle of an ANSI sequence the terminal is currently sending us, and only if there's room
         * in the input buffer. Returns > 0 if the reply was inserted (and freed), 0 otherwise. */

        if (!*reply)
                return 0;

        if (f->input_parser.state != ANSI_SEQ_STATE_GROUND)
                return 0;

        size_t l = strlen(*reply);
        if (f->in_buffer_full + l > LINE_MAX)
                return 0;

        memcpy(f->in_buffer + f->in_buffer_full, *reply, l);
        f->in_buffer_full += l;

        *reply = mfree(*reply);
        return 1;
}

static int pty_forward_flush_replies(PTYForward *f) {
        int r, ret;

        assert(f);

        /* Inserts the pending generated replies into the input stream, if possible. Replies to queries go
         * first (in the order the queries were made), so that a CSI 2048/48 size report is never ahead of a
         * DECRPM reply. */

        ret = r = pty_forward_flush_reply(f, &f->replies);
        if (r < 0 || f->replies)
                return r;

        r = pty_forward_flush_reply(f, &f->inband_resize_report);
        if (r < 0)
                return r;

        return ret > 0 || r > 0;
}

static int pty_forward_get_winsize(PTYForward *f, struct winsize *ret) {
        assert(f);
        assert(ret);

        /* Take the dimensions from the master if we can (it's authoritative: explicitly set dimensions end
         * up there), with a fallback to the output fd (the master might not be a tty at all, for example
         * when we are forwarding a monitor stream of ptybrokerd). */
        if (ioctl(f->master, TIOCGWINSZ, ret) < 0 &&
            ioctl(f->output_fd, TIOCGWINSZ, ret) < 0)
                return -errno;

        return 0;
}

static int pty_forward_inband_resize_maybe_report(PTYForward *f) {
        int r;

        assert(f);

        /* Generates a size report if CSI 2048/48 is enabled */

        if (!f->inband_resize_enabled)
                return 0;

        struct winsize ws;
        r = pty_forward_get_winsize(f, &ws);
        if (r < 0) {
                log_debug_errno(r, "Failed to query terminal dimensions, ignoring: %m");
                return 0;
        }

        /* If an earlier report is still waiting for insertion into the input stream, it is outdated now,
         * hence replace it. */
        _cleanup_free_ char *report = NULL;
        r = inband_resize_format_report(
                        &(const InbandResizeReport) {
                                .lines = ws.ws_row,
                                .columns = ws.ws_col,
                                .height_pixels = ws.ws_ypixel,
                                .width_pixels = ws.ws_xpixel,
                        },
                        &report);
        if (r < 0)
                return log_debug_errno(r, "Failed to format window size report: %m");

        free_and_replace(f->inband_resize_report, report);

        return pty_forward_flush_replies(f);
}

static bool pty_forward_answers_queries(PTYForward *f) {
        assert(f);

        return FLAGS_SET(f->flags, PTY_FORWARD_ANSWER_QUERIES) &&
                !FLAGS_SET(f->flags, PTY_FORWARD_TRANSPARENT);
}

static bool pty_forward_query_pending(PTYForward *f) {
        assert(f);

        /* Returns true if we are in the middle of a sequence that might turn out to be a query we answer,
         * in which case the output from f->query_start on must be held back, so that we can excise it. */

        return pty_forward_answers_queries(f) && f->query_parser.state != ANSI_SEQ_STATE_GROUND;
}

static int pty_forward_queue_reply(PTYForward *f, const char *reply) {
        assert(f);
        assert(reply);

        /* Queues a reply to a query for insertion into the input stream, after all replies queued
         * earlier. Returns > 0 if the reply was queued, 0 if it was dropped. */

        /* Safety check: put a limit on the queue, so that a payload flooding us with queries while the
         * input stream is stalled can't make us grow the queue without bounds. */
        if (strlen_ptr(f->replies) + strlen(reply) > REPLIES_MAX) {
                log_debug("Too many pending replies, not answering query.");
                return 0;
        }

        if (!strextend(&f->replies, reply))
                return -ENOMEM;

        return 1;
}

static int pty_forward_inband_resize_process(PTYForward *f, size_t *i) {
        int r;

        assert(f);
        assert(i);
        assert(*i < f->out_buffer_full);

        /* Checks whether the CSI sequence that just completed at offset *i of the output buffer is a request
         * regarding CSI 2048/48. If so, consumes it: we implement the terminal side towards the pty, hence
         * such requests are addressed to us and must not leak to the outer terminal. If the request also
         * covers other modes, the sequence is rewritten to cover only those. Returns > 0 if the sequence was
         * consumed (and possibly rewritten), 0 otherwise. */

        if (FLAGS_SET(f->flags, PTY_FORWARD_TRANSPARENT))
                return 0;

        /* All CSI 2048/48 requests are DEC private mode sequences, hence quickly skip everything else */
        if (!f->csi_sequence || f->csi_sequence[0] != '?')
                return 0;

        _cleanup_free_ char *csi = strjoin(f->csi_sequence, CHAR_TO_STR(f->out_buffer[*i]));
        if (!csi)
                return -ENOMEM;

        _cleanup_free_ char *remaining = NULL;
        InbandResizeRequest request;
        r = inband_resize_parse_request(csi, &request, &remaining);
        if (r <= 0)
                return r;

        /* Excise the full sequence from the output buffer: CSI (2 bytes) + parameters + final byte. None of
         * it can have been flushed yet, since out_buffer_write_len is only advanced outside of ANSI
         * sequences. */
        size_t l = 2 + strlen(csi);
        assert(*i + 1 >= l);
        size_t begin = *i + 1 - l;
        assert(f->out_buffer_write_len <= begin);

        memmove(f->out_buffer + begin, f->out_buffer + *i + 1, f->out_buffer_full - *i - 1);
        f->out_buffer_full -= l;
        *i = begin - 1; /* NB: this may wrap around to SIZE_MAX if the sequence started the buffer, which the
                         * caller's loop increment brings back to 0 */

        /* If the query tracker is in the middle of a sequence that started within the excised range, then
         * hold back output from where the excised range began */
        if (pty_forward_query_pending(f))
                f->query_start = MIN(f->query_start, begin);

        if (remaining) {
                /* Put the request for the other modes back in */
                _cleanup_free_ char *s = strjoin("\x1B[", remaining);
                if (!s)
                        return -ENOMEM;

                r = insert_string(f, begin, s);
                if (r < 0)
                        return r;

                *i += r;
        }

        switch (request) {

        case INBAND_RESIZE_ENABLE:
                /* As per spec, enabling the mode results in an immediate report, even if it was enabled
                 * already */
                f->inband_resize_enabled = true;
                r = pty_forward_inband_resize_maybe_report(f);
                if (r < 0)
                        return r;
                break;

        case INBAND_RESIZE_DISABLE:
                pty_forward_inband_resize_disable(f);
                break;

        case INBAND_RESIZE_QUERY: {
                _cleanup_free_ char *reply = NULL;
                r = inband_resize_format_mode_report(
                                f->inband_resize_enabled ? INBAND_RESIZE_MODE_SET : INBAND_RESIZE_MODE_RESET,
                                &reply);
                if (r < 0)
                        return r;

                /* Queue the reply after any replies to earlier queries still waiting for insertion into
                 * the input stream, so that replies arrive in order. The request is consumed even if the
                 * queue is full: it's addressed to us, not to the outer terminal. */
                r = pty_forward_queue_reply(f, reply);
                if (r < 0)
                        return r;

                r = pty_forward_flush_replies(f);
                if (r < 0)
                        return r;
                break;
        }

        default:
                assert_not_reached();
        }

        return 1;
}

static bool parse_cup_parameters(const char *s, unsigned *ret_row, unsigned *ret_column) {
        unsigned v[2] = {};
        size_t k = 0;

        assert(s);
        assert(ret_row);
        assert(ret_column);

        /* Parses the payload of a CUP or HVP sequence, i.e. "[<row>][;<column>]H" (or …f). Missing or zero
         * parameters default to 1. */

        size_t n = strlen(s);
        if (n == 0 || !IN_SET(s[n-1], 'H', 'f'))
                return false;

        for (const char *q = s; q < s + n - 1; q++) {
                if (*q == ';') {
                        if (++k >= ELEMENTSOF(v))
                                return false;
                        continue;
                }

                int d = undecchar(*q);
                if (d < 0 || v[k] > (UINT_MAX - d) / 10)
                        return false;

                v[k] = v[k] * 10 + d;
        }

        *ret_row = MAX(v[0], 1U);
        *ret_column = MAX(v[1], 1U);
        return true;
}

static int pty_forward_answer_query(PTYForward *f, char introducer, const char *s) {
        _cleanup_free_ char *reply = NULL;
        struct winsize ws;

        assert(f);
        assert(s);

        /* Checks if the sequence that just completed is a terminal query we can answer, and if so, queues
         * the reply. Returns > 0 if so, in which case the query shall not be forwarded. */

        switch (introducer) {

        case 'P': { /* DCS */
                const char *p = startswith(s, "+q");
                if (!p)
                        return 0;

                /* XTGETTCAP: we only know the "name" capability, and only if we have a terminfo name to
                 * report. In all other cases we report the capability as unsupported, so that the program
                 * can apply its fallback logic right away. */
                if (f->term && ascii_strcasecmp_nn(p, strlen(p), XTGETTCAP_NAME_HEX, STRLEN(XTGETTCAP_NAME_HEX)) == 0) {
                        _cleanup_free_ char *hex = hexmem(f->term, strlen(f->term));
                        if (!hex)
                                return -ENOMEM;

                        reply = strjoin(ANSI_DCS XTGETTCAP_NAME_REPLY, hex, ANSI_ST);
                } else
                        reply = strdup(ANSI_DCS "0+r" ANSI_ST);
                if (!reply)
                        return -ENOMEM;

                break;
        }

        case '[': /* CSI */
                if (streq(s, "18t")) {
                        /* Report the size of the text area in characters */
                        if (pty_forward_get_winsize(f, &ws) < 0 || ws.ws_row == 0 || ws.ws_col == 0)
                                return 0;

                        if (asprintf(&reply, "\x1B[8;%u;%ut", ws.ws_row, ws.ws_col) < 0)
                                return -ENOMEM;

                } else if (STR_IN_SET(s, "c", "0c")) {
                        /* DA1 */
                        reply = strdup(DA1_REPLY);
                        if (!reply)
                                return -ENOMEM;

                } else if (streq(s, "6n")) {
                        /* DSR, cursor position report (CPR). We don't track the cursor position in general,
                         * hence we can only answer this directly after an absolute cursor positioning, which
                         * is what programs determining the terminal size do. */
                        if (!f->cursor_known)
                                return 0;

                        if (asprintf(&reply, "\x1B[%u;%uR", f->cursor_row, f->cursor_column) < 0)
                                return -ENOMEM;
                } else
                        return 0;

                break;

        default:
                return 0;
        }

        return pty_forward_queue_reply(f, reply);
}

static int pty_forward_query_process(PTYForward *f, size_t *i) {
        int r;

        assert(f);
        assert(i);
        assert(*i < f->out_buffer_full);

        /* Feeds the character at offset *i of the output buffer into our sequence tracker, and if it
         * completes a terminal query we can answer, answers it and excises the query from the output buffer.
         * Returns > 0 in that case, 0 otherwise. */

        if (!pty_forward_answers_queries(f))
                return 0;

        AnsiSeqState previous_state = f->query_parser.state;

        do {
                r = ansi_seq_parser_feed(&f->query_parser, f->out_buffer[*i]);
                if (r < 0)
                        return r;
                if (r == ANSI_SEQ_EVENT_RESTART) {
                        /* A string sequence got aborted by an ESC not followed by '\', and that ESC begins
                         * a new sequence. It precedes the current character, and is still in the buffer,
                         * since we held back output from where the aborted sequence began. */
                        assert(*i > 0);
                        assert(f->out_buffer[*i - 1] == 0x1B);
                        f->query_start = *i - 1;
                }
        } while (ANSI_SEQ_EVENT_NEEDS_REFEED(r));

        if (f->query_parser.state == ANSI_SEQ_STATE_ESC && f->out_buffer[*i] == 0x1B)
                /* An ESC moving the parser into ESC state always starts a new sequence (possibly after
                 * aborting the previous one): remember where, so that we can hold back output from there */
                f->query_start = *i;
        if (r == ANSI_SEQ_EVENT_TEXT) {
                /* Regular output moves the cursor, and we don't track where to */
                f->cursor_known = false;
                return 0;
        }
        if (r != ANSI_SEQ_EVENT_END)
                return 0;

        char introducer = f->query_parser.introducer;
        const char *s = ansi_seq_parser_string(&f->query_parser);
        if (!s) {
                f->cursor_known = false;
                return 0;
        }

        unsigned row, column;
        if (introducer == '[' && parse_cup_parameters(s, &row, &column)) {
                /* An absolute cursor positioning: now we know where the cursor is, taking into account
                 * that it is clamped to the terminal dimensions. */
                struct winsize ws;
                if (pty_forward_get_winsize(f, &ws) >= 0 && ws.ws_row > 0 && ws.ws_col > 0) {
                        f->cursor_known = true;
                        f->cursor_row = MIN(row, (unsigned) ws.ws_row);
                        f->cursor_column = MIN(column, (unsigned) ws.ws_col);
                } else
                        f->cursor_known = false;

                return 0;
        }

        r = pty_forward_answer_query(f, introducer, s);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Any other sequence might move the cursor, except for DECSC (save cursor) */
                if (introducer != '7')
                        f->cursor_known = false;
                return 0;
        }

        /* Excise the full query from the output buffer: introducer (2 bytes) + payload + terminator (for
         * string sequences: BEL or ST). None of it can have been flushed yet, since out_buffer_write_len is
         * only advanced outside of ANSI sequences. */
        size_t l = 2 + strlen(s);
        if (introducer == 'P')
                l += previous_state == ANSI_SEQ_STATE_STRING_ESC ? 2 : 1;
        assert(*i + 1 >= l);
        size_t begin = *i + 1 - l;
        assert(f->out_buffer_write_len <= begin);

        memmove(f->out_buffer + begin, f->out_buffer + *i + 1, f->out_buffer_full - *i - 1);
        f->out_buffer_full -= l;
        *i = begin - 1; /* NB: this may wrap around to SIZE_MAX if the sequence started the buffer, which the
                         * caller's loop increment brings back to 0 */
        return 1;
}

static int pty_forward_ansi_process(PTYForward *f, size_t offset) {
        int r;

        assert(f);
        assert(offset <= f->out_buffer_full);

        for (size_t i = offset; i < f->out_buffer_full; i++) {
                r = pty_forward_query_process(f, &i);
                if (r < 0)
                        return r;
                if (r > 0) {
                        /* The query has been excised, reset the color tracking state machine, which might
                         * still be in the middle of it. */
                        f->csi_sequence = mfree(f->csi_sequence);
                        f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        f->out_buffer_write_len = i + 1;
                        continue;
                }

                char c = f->out_buffer[i];

                switch (f->ansi_color_state) {

                case ANSI_COLOR_STATE_TEXT:
                        if (IN_SET(c, '\n', '\r')) {
                                /* Immediately after a newline (ASCII 10) or carriage return (ASCII 13) insert an
                                 * ANSI sequence set the background color back. */
                                r = insert_background_color(f, i+1);
                                if (r < 0)
                                        return r;
                                i += r;
                                f->last_char_safe = c;
                        } else if (c == 0x1B) /* ESC */
                                f->ansi_color_state = ANSI_COLOR_STATE_ESC;
                        else if (!char_is_cc(c))
                                f->last_char_safe = c;
                        break;

                case ANSI_COLOR_STATE_ESC:

                        if (c == '[')
                                f->ansi_color_state = ANSI_COLOR_STATE_CSI_SEQUENCE;
                        else if (c == ']')
                                f->ansi_color_state = ANSI_COLOR_STATE_OSC_SEQUENCE;
                        else if (c == 'c') {
                                /* "Full reset" aka "Reset to initial state" */
                                r = insert_background_color(f, i+1);
                                if (r < 0)
                                        return r;

                                i += r;

                                /* A full reset resets all modes, including CSI 2048/48 */
                                pty_forward_inband_resize_disable(f);

                                f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        } else
                                f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        break;

                case ANSI_COLOR_STATE_CSI_SEQUENCE:

                        if (c >= 0x20 && c <= 0x3F) {
                                /* If this is a "parameter" or "intermediary" byte (i.e. ranges 0x20…0x2F and
                                 * 0x30…0x3F) then we are still in the CSI sequence */

                                if (strlen_ptr(f->csi_sequence) + 1 >= ANSI_SEQUENCE_LENGTH_MAX) {
                                        /* Safety check: lets not accept unbounded CSI sequences (leave
                                         * room for the final byte) */

                                        f->csi_sequence = mfree(f->csi_sequence);
                                        f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                                } else if (!strextend(&f->csi_sequence, CHAR_TO_STR(c)))
                                        return -ENOMEM;
                        } else {
                                /* Otherwise, the CSI sequence is over */

                                if (c == 'p' && streq_ptr(f->csi_sequence, "!")) {

                                        /* CSI ! p → "Soft Reset", let's immediately fix our bg color again */
                                        r = insert_background_color(f, i+1);
                                        if (r < 0)
                                                return r;

                                        i += r;
                                } else if (c == 'm') {
                                        /* This is an "SGR" (Select Graphic Rendition) sequence. Patch in our background color. */
                                        r = insert_background_fix(f, i);
                                        if (r < 0)
                                                return r;

                                        i += r;
                                } else {
                                        /* Maybe a CSI 2048/48 request, which we handle ourselves */
                                        r = pty_forward_inband_resize_process(f, &i);
                                        if (r < 0)
                                                return r;
                                }

                                f->csi_sequence = mfree(f->csi_sequence);
                                f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        }
                        break;

                case ANSI_COLOR_STATE_OSC_SEQUENCE:

                        if ((uint8_t) c >= ' ') {
                                if (strlen_ptr(f->osc_sequence) >= ANSI_SEQUENCE_LENGTH_MAX) {
                                        /* Safety check: lets not accept unbounded OSC sequences */
                                        f->osc_sequence = mfree(f->osc_sequence);
                                        f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                                } else if (!strextend(&f->osc_sequence, CHAR_TO_STR(c)))
                                        return -ENOMEM;
                        } else if (c == '\x07') {
                                /* Otherwise, the OSC sequence is over
                                 *
                                 * There are three documented ways to end an OSC sequence:
                                 *     1. BEL aka ^G aka \x07
                                 *     2. \x9c
                                 *     3. \x1b\x5c
                                 * Note that we do not support \x9c here, because that's also a valid UTF8
                                 * codepoint, and that would create ambiguity. Various terminal emulators
                                 * similar do not support it. */

                                r = insert_window_title_fix(f, i+1);
                                if (r < 0)
                                        return r;
                                i += r;

                                f->osc_sequence = mfree(f->osc_sequence);
                                f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        } else if (c == '\x1b')
                                /* See the comment above. */
                                f->ansi_color_state = ANSI_COLOR_STATE_OSC_SEQUENCE_TERMINATING;
                        else {
                                /* Unexpected or unsupported OSC sequence. */
                                f->osc_sequence = mfree(f->osc_sequence);
                                f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        }
                        break;

                case ANSI_COLOR_STATE_OSC_SEQUENCE_TERMINATING:
                        if (c == '\x5c') {
                                r = insert_window_title_fix(f, i+1);
                                if (r < 0)
                                        return r;
                                i += r;
                        }

                        f->osc_sequence = mfree(f->osc_sequence);
                        f->ansi_color_state = ANSI_COLOR_STATE_TEXT;
                        break;

                default:
                        assert_not_reached();
                }

                /* Hold back output while we are in the middle of a sequence, so that we can still patch or
                 * excise it once it is complete. Note that the two state machines track sequences
                 * independently and hence might disagree on where they begin and end. Hence, never wait
                 * for both of them to be idle at the same time (which might never happen), but only hold
                 * back output from where the pending query sequence began. */
                if (f->ansi_color_state == ANSI_COLOR_STATE_TEXT) {
                        size_t n = pty_forward_query_pending(f) ? f->query_start : i + 1;

                        assert(n >= f->out_buffer_write_len);
                        f->out_buffer_write_len = n;
                }
        }

        return 0;
}

static void pty_forward_master_hangup(PTYForward *f) {
        assert(f);

        /* The master side is gone: stop all I/O on it */

        f->master_readable = f->master_writable = false;
        f->master_hangup = true;

        f->master_event_source = sd_event_source_unref(f->master_event_source);
}

static int do_shovel(PTYForward *f) {
        ssize_t k;
        int r;

        assert(f);

        if (f->out_buffer_size == 0 && !FLAGS_SET(f->flags, PTY_FORWARD_DUMB_TERMINAL)) {
                /* If the output hasn't been allocated yet, we are at the beginning of the first
                 * shovelling. Hence, possibly send some initial ANSI sequences. But do so only if we are
                 * talking to an actual TTY. */

                if (f->background_color && shall_tint_background()) {
                        /* Erase the first line when we start */
                        f->out_buffer = background_color_sequence(f);
                        if (!f->out_buffer)
                                return log_oom();

                        if (!strextend(&f->out_buffer, ANSI_ERASE_TO_END_OF_LINE))
                                return log_oom();
                }

                if (f->title) {
                        if (!strextend(&f->out_buffer,
                                       ANSI_WINDOW_TITLE_PUSH
                                       ANSI_OSC "2;", f->title, ANSI_ST))
                                return log_oom();
                }

                if (f->out_buffer) {
                        f->out_buffer_full = f->out_buffer_write_len = strlen(f->out_buffer);
                        f->out_buffer_size = MALLOC_SIZEOF_SAFE(f->out_buffer);
                }
        }

        if (f->out_buffer_size < LINE_MAX) {
                /* Make sure we always have room for at least one "line" */
                void *p = realloc(f->out_buffer, LINE_MAX);
                if (!p)
                        return log_oom();

                f->out_buffer = p;
                f->out_buffer_size = MALLOC_SIZEOF_SAFE(p);
        }

        for (;;) {
                bool did_something = false;

                /* If a generated reply is still waiting for insertion into the input stream, try again
                 * now: the input sequence tracker might have progressed or the input buffer might have
                 * drained since we last tried. Do this independently of stdin readability, so that a reply
                 * is never stuck just because the user doesn't type. */
                r = pty_forward_flush_replies(f);
                if (r < 0)
                        return r;
                if (r > 0)
                        did_something = true;

                if (f->stdin_readable && f->in_buffer_full < LINE_MAX) {

                        k = read(f->input_fd, f->in_buffer + f->in_buffer_full, LINE_MAX - f->in_buffer_full);
                        if (k < 0) {

                                if (errno == EAGAIN)
                                        f->stdin_readable = false;
                                else if (errno == EIO || ERRNO_IS_DISCONNECT(errno)) {
                                        f->stdin_readable = false;
                                        f->stdin_hangup = true;

                                        f->stdin_event_source = sd_event_source_unref(f->stdin_event_source);
                                } else
                                        return log_error_errno(errno, "Failed to read from pty input fd: %m");
                        } else if (k == 0) {
                                /* EOF on stdin */
                                f->stdin_readable = false;
                                f->stdin_hangup = true;

                                f->stdin_event_source = sd_event_source_unref(f->stdin_event_source);
                        } else {
                                if (!FLAGS_SET(f->flags, PTY_FORWARD_TRANSPARENT)) {
                                        RequestOperation q = REQUEST_NOP;

                                        /* Keep the input ANSI sequence tracker up-to-date, so that we know
                                         * where generated replies may be inserted safely */
                                        for (ssize_t j = 0; j < k; j++)
                                                (void) ansi_seq_parser_feed_harder(&f->input_parser, f->in_buffer[f->in_buffer_full + j]);

                                        if (ptyfwd_allow_hotkeys())
                                                /* Check if ^] has been pressed three times within one second. If we get this we quit
                                                 * immediately. */
                                                q = look_for_escape(f, f->in_buffer + f->in_buffer_full, k);

                                        f->in_buffer_full += (size_t) k;
                                        if (q < 0)
                                                return q;
                                        if (q == REQUEST_EXIT)
                                                return -ECANCELED;
                                        if (q >= REQUEST_HOTKEY_A && q <= REQUEST_HOTKEY_Z && f->hotkey_handler) {
                                                r = f->hotkey_handler(f, q - REQUEST_HOTKEY_BASE, f->hotkey_userdata);
                                                if (r < 0)
                                                        return r;
                                        }
                                } else
                                        f->in_buffer_full += (size_t) k;
                        }

                        /* If the master doesn't accept input anymore, what we read is discarded below, hence
                         * don't count that as progress, as we'd otherwise loop forever if stdin is always
                         * readable. */
                        if (!f->master_write_hangup)
                                did_something = true;
                }

                /* If writing to the master failed because the peer closed the connection, discard the
                 * pending input, as it can never be delivered. We continue to read from stdin (and might
                 * queue replies to queries) until we get EOF on the master, hence always keep the buffer
                 * empty, so that we can keep reading from stdin. This is particularly important to notice
                 * if ^] is pressed three times to disconnect. */
                if (f->master_write_hangup)
                        f->in_buffer_full = 0;
                else if (f->master_writable && f->in_buffer_full > 0) {

                        if (f->master_is_socket)
                                k = send(f->master, f->in_buffer, f->in_buffer_full, MSG_NOSIGNAL);
                        else
                                k = write(f->master, f->in_buffer, f->in_buffer_full);
                        if (k < 0) {

                                if (IN_SET(errno, EAGAIN, EIO))
                                        f->master_writable = false;
                                else if (ERRNO_IS_DISCONNECT(errno)) {
                                        /* If the master is a socket, the peer might have sent us more output
                                         * before closing the connection. Hence, only stop writing here, but
                                         * keep reading until we get EOF. */
                                        f->master_writable = false;
                                        f->master_write_hangup = true;
                                        f->in_buffer_full = 0;
                                } else
                                        return log_error_errno(errno, "Failed to write to pty master fd: %m");
                        } else {
                                assert(f->in_buffer_full >= (size_t) k);
                                memmove(f->in_buffer, f->in_buffer + k, f->in_buffer_full - k);
                                f->in_buffer_full -= k;
                        }

                        did_something = true;
                }

                if (f->master_readable && f->out_buffer_full < MIN(f->out_buffer_size, (size_t) LINE_MAX)) {

                        k = read(f->master, f->out_buffer + f->out_buffer_full, f->out_buffer_size - f->out_buffer_full);
                        if (k < 0) {

                                /* Note that EIO on the master device might be caused by vhangup() or
                                 * temporary closing of everything on the other side, we treat it like EAGAIN
                                 * here and try again, unless vhangup() is honored. */

                                if (errno == EAGAIN || (errno == EIO && !pty_forward_vhangup_honored(f)))
                                        f->master_readable = false;
                                else if (errno == EIO || ERRNO_IS_DISCONNECT(errno))
                                        pty_forward_master_hangup(f);
                                else
                                        return log_error_errno(errno, "Failed to read from pty master fd: %m");
                        } else if (k == 0)
                                /* EOF on master? (can only really happen if the master wasn't really a master) */
                                pty_forward_master_hangup(f);
                        else {
                                f->read_from_master = true;
                                size_t scan_index = f->out_buffer_full;
                                f->out_buffer_full += (size_t) k;

                                r = pty_forward_ansi_process(f, scan_index);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to scan for ANSI sequences: %m");
                        }

                        did_something = true;
                }

                if (f->stdout_writable && f->out_buffer_write_len > 0) {
                        assert(f->out_buffer_write_len <= f->out_buffer_full);

                        k = write(f->output_fd, f->out_buffer, f->out_buffer_write_len);
                        if (k < 0) {

                                if (errno == EAGAIN)
                                        f->stdout_writable = false;
                                else if (errno == EIO || ERRNO_IS_DISCONNECT(errno)) {
                                        f->stdout_writable = false;
                                        f->stdout_hangup = true;
                                        f->stdout_event_source = sd_event_source_unref(f->stdout_event_source);
                                } else
                                        return log_error_errno(errno, "Failed to write to pty output fd: %m");

                        } else {

                                if (k > 0 && f->last_char_safe != '\0') {
                                        if ((size_t) k == f->out_buffer_write_len)
                                                /* If we wrote all, then save the last safe character. */
                                                f->last_char = f->last_char_safe;
                                        else
                                                /* If we wrote partially, then tentatively save the last written character.
                                                 * Hopefully, we will write more in the next loop. */
                                                f->last_char = f->out_buffer[k-1];

                                        f->last_char_set = true;
                                }

                                assert(f->out_buffer_write_len >= (size_t) k);
                                memmove(f->out_buffer, f->out_buffer + k, f->out_buffer_full - k);
                                f->out_buffer_full -= k;
                                f->out_buffer_write_len -= k;

                                if (pty_forward_query_pending(f)) {
                                        assert(f->query_start >= (size_t) k);
                                        f->query_start -= k;
                                }
                        }

                        did_something = true;
                }

                if (!did_something)
                        break;
        }

        return 0;
}

static int shovel(PTYForward *f) {
        int r;

        assert(f);

        r = do_shovel(f);
        if (r < 0)
                return pty_forward_done(f, r);

        if (f->stdin_hangup || f->stdout_hangup || f->master_hangup) {
                /* Exit the loop if any side hung up and if there's
                 * nothing more to write or nothing we could write. */

                if ((f->out_buffer_write_len <= 0 || f->stdout_hangup) &&
                    (f->in_buffer_full <= 0 || f->master_hangup))
                        return pty_forward_done(f, /* rcode= */ 0);
        }

        /* If we were asked to drain, and there's nothing more to handle from the master, then call the callback
         * too. */
        if (f->drain && drained(f))
                return pty_forward_done(f, /* rcode= */ 0);

        return 0;
}

static int shovel_force(PTYForward *f) {
        assert(f);

        if (!f->master_hangup)
                f->master_writable = f->master_readable = true;
        if (!f->stdin_hangup && f->input_fd >= 0)
                f->stdin_readable = true;
        if (!f->stdout_hangup)
                f->stdout_writable = true;

        return shovel(f);
}

static int on_master_event(sd_event_source *e, int fd, uint32_t revents, void *userdata) {
        PTYForward *f = ASSERT_PTR(userdata);

        assert(e);
        assert(e == f->master_event_source);
        assert(fd >= 0);
        assert(fd == f->master);

        if (revents & (EPOLLIN|EPOLLHUP))
                f->master_readable = true;

        if (revents & (EPOLLOUT|EPOLLHUP))
                f->master_writable = true;

        return shovel(f);
}

static int on_stdin_event(sd_event_source *e, int fd, uint32_t revents, void *userdata) {
        PTYForward *f = ASSERT_PTR(userdata);

        assert(e);
        assert(e == f->stdin_event_source);
        assert(fd >= 0);
        assert(fd == f->input_fd);

        if (revents & (EPOLLIN|EPOLLHUP))
                f->stdin_readable = true;

        return shovel(f);
}

static int on_stdout_event(sd_event_source *e, int fd, uint32_t revents, void *userdata) {
        PTYForward *f = ASSERT_PTR(userdata);

        assert(e);
        assert(e == f->stdout_event_source);
        assert(fd >= 0);
        assert(fd == f->output_fd);

        if (revents & (EPOLLOUT|EPOLLHUP))
                f->stdout_writable = true;

        return shovel(f);
}

static int on_sigwinch_event(sd_event_source *e, const struct signalfd_siginfo *si, void *userdata) {
        PTYForward *f = ASSERT_PTR(userdata);
        struct winsize ws;

        assert(e);
        assert(e == f->sigwinch_event_source);

        /* The window size changed, let's forward that. */
        if (ioctl(f->output_fd, TIOCGWINSZ, &ws) >= 0)
                (void) ioctl(f->master, TIOCSWINSZ, &ws);

        /* If CSI 2048/48 is enabled, report the new size. (ignore failures) */
        if (pty_forward_inband_resize_maybe_report(f) > 0)
                (void) pty_forward_add_defer(f);

        return 0;
}

static int on_exit_event(sd_event_source *e, void *userdata) {
        PTYForward *f = ASSERT_PTR(userdata);

        assert(e);
        assert(e == f->exit_event_source);

        /* The event loop is exiting while the forwarder is still active. Force a final synchronous drain of
         * whatever is still buffered. shovel() may complete the drain and call pty_forward_done(), which
         * can free f via the hangup handler, so we must not touch f afterwards, only propagate the return
         * value, exactly like on_master_event() does. */
        f->drain = true;
        return shovel_force(f);
}

static int on_defer_event(sd_event_source *s, void *userdata) {
        PTYForward *f = ASSERT_PTR(userdata);
        return shovel_force(f);
}

static int pty_forward_add_defer(PTYForward *f) {
        assert(f);

        if (f->done)
                return 0;

        if (f->defer_event_source)
                return sd_event_source_set_enabled(f->defer_event_source, SD_EVENT_ONESHOT);

        return sd_event_add_defer(f->event, &f->defer_event_source, on_defer_event, f);
}

int pty_forward_new(
                sd_event *event,
                int master,
                PTYForwardFlags flags,
                PTYForward **ret) {

        _cleanup_(pty_forward_freep) PTYForward *f = NULL;
        struct winsize ws;
        int r;

        assert(master >= 0);
        assert(ret);

        if (!FLAGS_SET(flags, PTY_FORWARD_READ_ONLY)) {
                /* If stdin isn't actually opened for reading, or refers to the read end of a pipe (or
                 * socket) whose peer has already hung up, then there's nothing for us to forward — imply
                 * read-only mode. */
                r = RET_NERRNO(fcntl(STDIN_FILENO, F_GETFL));
                if (r < 0 && r != -EBADF)
                        return log_debug_errno(r, "Failed to query stdin flags: %m");
                if (r == -EBADF || (r & O_ACCMODE_STRICT) == O_WRONLY)
                        flags |= PTY_FORWARD_READ_ONLY;
                else {
                        r = pipe_eof(STDIN_FILENO);
                        if (r < 0)
                                log_debug_errno(r, "Failed to check whether stdin is at EOF, ignoring: %m");
                        else if (r > 0)
                                flags |= PTY_FORWARD_READ_ONLY;
                }
        }

        f = new(PTYForward, 1);
        if (!f)
                return -ENOMEM;

        *f = (PTYForward) {
                .flags = flags,
                .master = -EBADF,
                .input_fd = -EBADF,
                .output_fd = -EBADF,
                .query_parser.capture = true,
        };

        if (FLAGS_SET(flags, PTY_FORWARD_ANSWER_QUERIES)) {
                /* Report our own $TERM as terminfo name, if we have a meaningful one. Note that
                 * nspawn/vmspawn tell the payload TERM=dumb if terminal_is_dumb() is true (e.g. because
                 * our output is piped), hence don't claim anything else in that case. */
                const char *t = getenv("TERM");
                if (term_env_valid(t) && !terminal_is_dumb()) {
                        r = strdup_to(&f->term, t);
                        if (r < 0)
                                return r;
                }
        }

        if (event)
                f->event = sd_event_ref(event);
        else {
                r = sd_event_default(&f->event);
                if (r < 0)
                        return r;
        }

        if (FLAGS_SET(flags, PTY_FORWARD_READ_ONLY))
                f->output_fd = STDOUT_FILENO;
        else {
                /* If we shall be invoked in interactive mode, let's switch on non-blocking mode, so that we
                 * never end up staving one direction while we block on the other. However, let's be careful
                 * here and not turn on O_NONBLOCK for stdin/stdout directly, but of reopened copies of
                 * them. This has two advantages: when we are killed abruptly the stdin/stdout fds won't be
                 * left in O_NONBLOCK state for the next process using them. In addition, if some process
                 * running in the background wants to continue writing to our stdout it can do so without
                 * being confused by O_NONBLOCK. Regular file output is dup'ed instead, to keep the file offset
                 * shared with the caller. */

                f->input_fd = fd_dup_or_reopen_stdio_nonblock(STDIN_FILENO, O_RDONLY);
                if (f->input_fd < 0) {
                        /* Handle failures gracefully, after all certain fd types cannot be reopened
                         * (sockets, …) */
                        log_debug_errno(f->input_fd, "Failed to reopen stdin, using original fd: %m");

                        r = fd_nonblock(STDIN_FILENO, /* nonblock= */ true);
                        if (r < 0)
                                return r;

                        f->input_fd = STDIN_FILENO;
                } else
                        f->close_input_fd = true;

                f->output_fd = fd_dup_or_reopen_stdio_nonblock(STDOUT_FILENO, O_WRONLY);
                if (f->output_fd < 0) {
                        log_debug_errno(f->output_fd, "Failed to reopen stdout, using original fd: %m");

                        r = fd_nonblock(STDOUT_FILENO, /* nonblock= */ true);
                        if (r < 0)
                                return r;

                        f->output_fd = STDOUT_FILENO;
                } else
                        f->close_output_fd = true;
        }

        r = fd_nonblock(master, /* nonblock= */ true);
        if (r < 0)
                return r;

        f->master = master;

        /* If the master is a socket (e.g. the monitor connection to ptybrokerd), we write to it with
         * MSG_NOSIGNAL, so that we get EPIPE rather than SIGPIPE when the peer closed the connection. */
        r = fd_verify_socket(master);
        if (r < 0 && r != -ENOTSOCK)
                return r;
        f->master_is_socket = r >= 0;

        /* Disable color/window title setting unless we talk to a good TTY */
        if (!isatty_safe(f->output_fd) || get_color_mode() == COLOR_OFF)
                f->flags |= PTY_FORWARD_DUMB_TERMINAL;

        if (ioctl(f->output_fd, TIOCGWINSZ, &ws) < 0)
                /* If we can't get the resolution from the output fd, then use our internal, regular width/height,
                 * i.e. something derived from $COLUMNS and $LINES if set. */
                ws = (struct winsize) {
                        .ws_row = lines(),
                        .ws_col = columns(),
                };

        (void) ioctl(master, TIOCSWINSZ, &ws);

        if (!FLAGS_SET(flags, PTY_FORWARD_READ_ONLY)) {
                bool same;

                assert(f->input_fd >= 0);

                r = fd_inode_same(f->input_fd, f->output_fd);
                if (r < 0)
                        return r;
                same = r > 0;

                if (tcgetattr(f->input_fd, &f->saved_stdin_attr) >= 0) {
                        struct termios raw_stdin_attr;

                        f->saved_stdin = true;

                        raw_stdin_attr = f->saved_stdin_attr;
                        cfmakeraw(&raw_stdin_attr);

                        if (!same)
                                raw_stdin_attr.c_oflag = f->saved_stdin_attr.c_oflag;

                        (void) tcsetattr(f->input_fd, TCSANOW, &raw_stdin_attr);
                }

                if (!same && tcgetattr(f->output_fd, &f->saved_stdout_attr) >= 0) {
                        struct termios raw_stdout_attr;

                        f->saved_stdout = true;

                        raw_stdout_attr = f->saved_stdout_attr;
                        cfmakeraw(&raw_stdout_attr);
                        raw_stdout_attr.c_iflag = f->saved_stdout_attr.c_iflag;
                        raw_stdout_attr.c_lflag = f->saved_stdout_attr.c_lflag;
                        (void) tcsetattr(f->output_fd, TCSANOW, &raw_stdout_attr);
                }

                r = sd_event_add_io(f->event, &f->stdin_event_source, f->input_fd, EPOLLIN|EPOLLET, on_stdin_event, f);
                if (r < 0 && r != -EPERM)
                        return r;

                if (r >= 0)
                        (void) sd_event_source_set_description(f->stdin_event_source, "ptyfwd-stdin");
        }

        r = sd_event_add_io(f->event, &f->stdout_event_source, f->output_fd, EPOLLOUT|EPOLLET, on_stdout_event, f);
        if (r == -EPERM)
                /* stdout without epoll support. Likely redirected to regular file. */
                f->stdout_writable = true;
        else if (r < 0)
                return r;
        else
                (void) sd_event_source_set_description(f->stdout_event_source, "ptyfwd-stdout");

        r = sd_event_add_io(f->event, &f->master_event_source, master, EPOLLIN|EPOLLOUT|EPOLLET, on_master_event, f);
        if (r < 0)
                return r;

        (void) sd_event_source_set_description(f->master_event_source, "ptyfwd-master");

        r = sd_event_add_signal(f->event, &f->sigwinch_event_source, SIGWINCH|SD_EVENT_SIGNAL_PROCMASK, on_sigwinch_event, f);
        if (r < 0)
                return r;

        (void) sd_event_source_set_description(f->sigwinch_event_source, "ptyfwd-sigwinch");

        r = sd_event_add_exit(f->event, &f->exit_event_source, on_exit_event, f);
        if (r < 0)
                return r;

        (void) sd_event_source_set_description(f->exit_event_source, "ptyfwd-exit");

        *ret = TAKE_PTR(f);

        return 0;
}

PTYForward* pty_forward_free(PTYForward *f) {
        if (!f)
                return NULL;

        pty_forward_disconnect(f);
        free(f->background_color);
        free(f->title);
        free(f->title_prefix);
        free(f->term);

        return mfree(f);
}

int pty_forward_honor_vhangup(PTYForward *f) {
        assert(f);

        if ((f->flags & (PTY_FORWARD_IGNORE_VHANGUP | PTY_FORWARD_IGNORE_INITIAL_VHANGUP)) == 0)
                return 0; /* nothing changed. */

        f->flags &= ~(PTY_FORWARD_IGNORE_VHANGUP | PTY_FORWARD_IGNORE_INITIAL_VHANGUP);

        if (f->master_hangup)
                return 0;

        /* We shall now react to vhangup()s? Let's check if we might be in one. */
        return pty_forward_add_defer(f);
}

bool pty_forward_vhangup_honored(const PTYForward *f) {
        assert(f);

        if (FLAGS_SET(f->flags, PTY_FORWARD_IGNORE_VHANGUP))
                return false;

        if (FLAGS_SET(f->flags, PTY_FORWARD_IGNORE_INITIAL_VHANGUP) && !f->read_from_master)
                return false;

        return true;
}

void pty_forward_set_hangup_handler(PTYForward *f, PTYForwardHangupHandler cb, void *userdata) {
        assert(f);

        f->hangup_handler = cb;
        f->hangup_userdata = userdata;
}

void pty_forward_set_hotkey_handler(PTYForward *f, PTYForwardHotkeyHandler cb, void *userdata) {
        assert(f);

        f->hotkey_handler = cb;
        f->hotkey_userdata = userdata;
}

int pty_forward_drain(PTYForward *f) {
        assert(f);

        /* Starts draining the forwarder. This makes sure the handler function is called the next time the
         * number of unprocessed bytes hits zero. */

        f->drain = true;
        return pty_forward_add_defer(f);
}

int pty_forward_set_priority(PTYForward *f, int64_t priority) {
        int r;

        assert(f);

        if (f->stdin_event_source) {
                r = sd_event_source_set_priority(f->stdin_event_source, priority);
                if (r < 0)
                        return r;
        }

        if (f->stdout_event_source) {
                r = sd_event_source_set_priority(f->stdout_event_source, priority);
                if (r < 0)
                        return r;
        }

        r = sd_event_source_set_priority(f->master_event_source, priority);
        if (r < 0)
                return r;

        r = sd_event_source_set_priority(f->sigwinch_event_source, priority);
        if (r < 0)
                return r;

        return 0;
}

int pty_forward_set_width_height(PTYForward *f, unsigned width, unsigned height) {
        struct winsize ws;

        assert(f);

        if (width == UINT_MAX && height == UINT_MAX)
                return 0; /* noop */

        if (width != UINT_MAX &&
            (width == 0 || width > USHRT_MAX))
                return -ERANGE;

        if (height != UINT_MAX &&
            (height == 0 || height > USHRT_MAX))
                return -ERANGE;

        if (width == UINT_MAX || height == UINT_MAX) {
                if (ioctl(f->master, TIOCGWINSZ, &ws) < 0)
                        return -errno;

                if (width != UINT_MAX)
                        ws.ws_col = width;
                if (height != UINT_MAX)
                        ws.ws_row = height;
        } else
                ws = (struct winsize) {
                        .ws_row = height,
                        .ws_col = width,
                };

        if (ioctl(f->master, TIOCSWINSZ, &ws) < 0)
                return -errno;

        /* Make sure we ignore SIGWINCH window size events from now on */
        f->sigwinch_event_source = sd_event_source_unref(f->sigwinch_event_source);

        /* If CSI 2048/48 is enabled, report the new size */
        if (pty_forward_inband_resize_maybe_report(f) > 0)
                (void) pty_forward_add_defer(f);

        return 0;
}

int pty_forward_set_background_color(PTYForward *f, const char *color) {
        assert(f);

        return free_and_strdup(&f->background_color, color);
}

int pty_forward_set_title(PTYForward *f, const char *title) {
        assert(f);

        /* Refuse accepting a title when we already started shoveling */
        if (f->out_buffer_size > 0)
                return -EBUSY;

        if (!title) {
                f->title = mfree(f->title);
                return 0;
        }

        /* Truncate the title to 128 chars, since some terminal emulators really don't like overly long ANSI
         * sequences */
        _cleanup_free_ char *ellipsized = ellipsize(title, ANSI_SEQUENCE_WINDOW_TITLE_MAX, 66);
        if (!ellipsized)
                return -ENOMEM;

        return free_and_replace(f->title, ellipsized);
}

int pty_forward_set_titlef(PTYForward *f, const char *format, ...) {
        _cleanup_free_ char *title = NULL;
        va_list ap;
        int r;

        assert(f);
        assert(format);

        if (f->out_buffer_size > 0)
                return -EBUSY;

        va_start(ap, format);
        r = vasprintf(&title, format, ap);
        va_end(ap);
        if (r < 0)
                return -ENOMEM;

        return pty_forward_set_title(f, title);
}

int pty_forward_set_title_prefix(PTYForward *f, const char *title_prefix) {
        assert(f);

        return free_and_strdup(&f->title_prefix, title_prefix);
}

int pty_forward_set_window_title(
                PTYForward *f,
                Glyph circle,           /* e.g. GLYPH_GREEN_CIRCLE */
                const char *hostname,   /* Can be NULL, and obtained by gethostname_strict() in that case. */
                char * const *msg) {

        _cleanup_free_ char *hn = NULL, *dot = NULL, *joined = NULL;
        int r;

        assert(f);

        if (!shall_set_terminal_title())
                return 0;

        if (!hostname) {
                (void) gethostname_strict(&hn);
                hostname = hn;
        }

        if (circle >= 0 && emoji_enabled()) {
                dot = strjoin(glyph(circle), " ");
                if (!dot)
                        return -ENOMEM;
        }

        joined = strv_join(msg, " ");
        if (!joined)
                return -ENOMEM;

        r = pty_forward_set_titlef(f, "%s%s%s%s", strempty(dot), joined, hostname ? " on " : "", strempty(hostname));
        if (r < 0)
                return r;

        if (dot) {
                r = pty_forward_set_title_prefix(f, dot);
                if (r < 0)
                        return r;
        }

        return 0;
}

bool ptyfwd_allow_hotkeys(void) {
        static int cached = -1;
        int r;

        if (cached < 0) {
                r = secure_getenv_bool("SYSTEMD_PTYFWD_ALLOW_HOTKEYS");
                if (r < 0 && r != -ENXIO)
                        log_debug_errno(r, "Failed to parse SYSTEMD_PTYFWD_ALLOW_HOTKEYS, ignoring: %m");
                cached = r != 0;
        }

        return cached;
}
