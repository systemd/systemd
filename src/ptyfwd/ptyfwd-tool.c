/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "build.h"
#include "bus-util.h"
#include "env-util.h"
#include "event-util.h"
#include "fd-util.h"
#include "log.h"
#include "main-func.h"
#include "parse-argument.h"
#include "pidref.h"
#include "polkit-agent.h"
#include "process-util.h"
#include "ptybroker-client.h"
#include "ptyfwd.h"
#include "runtime-scope.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "terminal-util.h"
#include "verbs.h"

typedef enum ConsoleMode {
        CONSOLE_INTERACTIVE, /* Interactively forward the local terminal to the child (default) */
        CONSOLE_READ_ONLY,   /* Like interactive, but don't forward any input to the child */
        CONSOLE_BROKER,      /* Acquire a PTY from ptybrokerd, output is discarded/monitored */
        CONSOLE_BROKER_LOG,  /* Acquire a PTY from ptybrokerd, output is written to the logs */
        _CONSOLE_MODE_MAX,
        _CONSOLE_MODE_INVALID = -EINVAL,
} ConsoleMode;

static const char* const console_mode_table[_CONSOLE_MODE_MAX] = {
        [CONSOLE_INTERACTIVE] = "interactive",
        [CONSOLE_READ_ONLY]   = "read-only",
        [CONSOLE_BROKER]      = "broker",
        [CONSOLE_BROKER_LOG]  = "broker-log",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING(console_mode, ConsoleMode);

static bool arg_quiet = false;
static bool arg_ask_password = true;
static ConsoleMode arg_console = CONSOLE_INTERACTIVE;
static RuntimeScope arg_runtime_scope = RUNTIME_SCOPE_SYSTEM;
static char *arg_background = NULL;
static char *arg_title = NULL;
static char *arg_pty_name = NULL;

STATIC_DESTRUCTOR_REGISTER(arg_background, freep);
STATIC_DESTRUCTOR_REGISTER(arg_title, freep);
STATIC_DESTRUCTOR_REGISTER(arg_pty_name, freep);

COMMAND(
        "systemd-pty-forward\0",
        "Run command with a custom terminal background color or title.",
        .argspec = "COMMAND…\0",
        .man_page = "systemd-pty-forward(1)",
);

static int parse_argv(int argc, char *argv[], char ***remaining_args) {
        assert(argc >= 0);
        assert(argv);
        assert(remaining_args);

        OptionParser opts = { argc, argv, OPTION_PARSER_STOP_AT_FIRST_NONOPTION };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION('q', "quiet", NULL, "Suppress information messages during runtime"):
                        arg_quiet = true;
                        break;

                OPTION_COMMON_NO_ASK_PASSWORD:
                        arg_ask_password = false;
                        break;

                OPTION_LONG("read-only", NULL, NULL):
                        /* --read-only is kept for backwards compatibility, but is nowadays subsumed by
                         * --console=read-only. Hence keep parsing it, but hide it from --help. */
                        arg_console = CONSOLE_READ_ONLY;
                        break;

                OPTION_LONG("console", "MODE", "Console mode: interactive, read-only, broker, broker-log"):
                        arg_console = console_mode_from_string(opts.arg);
                        if (arg_console < 0)
                                return log_error_errno(arg_console, "Failed to parse --console= mode: %s", opts.arg);
                        break;

                OPTION_LONG("system", NULL, "Talk to system PTY broker"):
                        arg_runtime_scope = RUNTIME_SCOPE_SYSTEM;
                        break;

                OPTION_LONG("user", NULL, "Talk to per-user PTY broker"):
                        arg_runtime_scope = RUNTIME_SCOPE_USER;
                        break;

                OPTION_LONG("pty-name", "NAME", "Name to register the broker-allocated PTY under"):
                        r = free_and_strdup_warn(&arg_pty_name, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("background", "COLOR", "Set ANSI color for background"):
                        r = parse_background_argument(opts.arg, &arg_background);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("title", "TITLE", "Set terminal title"):
                        r = free_and_strdup_warn(&arg_title, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        if (option_parser_get_n_args(&opts) == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected command line, refusing.");

        *remaining_args = option_parser_get_args(&opts);
        return 1;
}

static int pty_forward_handler(PTYForward *f, int rcode, void *userdata) {
        sd_event *e = ASSERT_PTR(userdata);

        assert(f);

        if (rcode == -ECANCELED) {
                log_debug_errno(rcode, "PTY forwarder disconnected.");
                return sd_event_exit(e, EXIT_SUCCESS);
        } else if (rcode < 0) {
                (void) sd_event_exit(e, EXIT_FAILURE);
                return log_error_errno(rcode, "Error on PTY forwarding logic: %m");
        }

        return 0;
}

static int helper_on_exit(sd_event_source *s, const siginfo_t *si, void *userdata) {
        /* Add 128 to signal exit statuses to mimic shells. */
        return sd_event_exit(sd_event_source_get_event(s), si->si_status + (si->si_code == CLD_EXITED ? 0 : 128));
}

static int run(int argc, char *argv[]) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_close_ int pty_fd = -EBADF, peer_fd = -EBADF;
        _cleanup_(pty_forward_freep) PTYForward *forward = NULL;
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        _cleanup_(sd_event_source_unrefp) sd_event_source *child = NULL;
        sd_event_source **forward_signal_sources = NULL;
        size_t n_forward_signal_sources = 0;
        int r;

        CLEANUP_ARRAY(forward_signal_sources, n_forward_signal_sources, event_source_unref_many);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        _cleanup_strv_free_ char **l = strv_copy(args);
        if (!l)
                return log_oom();

        assert_se(!strv_isempty(l));

        r = sd_event_default(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to get event loop: %m");

        if (IN_SET(arg_console, CONSOLE_BROKER, CONSOLE_BROKER_LOG)) {
                /* In broker mode ptybrokerd owns the frontend of the PTY and takes care of its output
                 * itself. We forward the local terminal to the upgraded monitor connection (used as PTY
                 * forwarder "master"), and invoke the child on the acquired backend. */

                /* The broker's operations are gated by polkit, hence make sure an authentication agent is
                 * around in case we need to authenticate interactively. */
                (void) polkit_agent_open_if_enabled(BUS_TRANSPORT_LOCAL, arg_ask_password);

                r = pty_broker_acquire_pty(
                                arg_runtime_scope,
                                arg_console == CONSOLE_BROKER_LOG ? "log" : "null",
                                arg_pty_name,
                                arg_ask_password,
                                &pty_fd,
                                &peer_fd,
                                /* ret_name= */ NULL);
                if (r < 0)
                        return r;
        } else {
                pty_fd = openpt_allocate(O_RDWR|O_NOCTTY|O_NONBLOCK, /* ret_peer_path= */ NULL);
                if (pty_fd < 0)
                        return log_error_errno(pty_fd, "Failed to acquire pseudo tty: %m");

                peer_fd = pty_open_peer(pty_fd, O_RDWR|O_NOCTTY);
                if (peer_fd < 0)
                        return log_error_errno(peer_fd, "Failed to open pty peer: %m");
        }

        if (!arg_quiet && secure_getenv_bool("SYSTEMD_PTYFWD_ALLOW_HOTKEYS"))
                log_info("Press ^] three times within 1s to disconnect TTY.");

        /* Nothing can answer terminal queries in read-only mode, hence do so ourselves */
        r = pty_forward_new(
                        event,
                        pty_fd,
                        arg_console == CONSOLE_READ_ONLY ? PTY_FORWARD_READ_ONLY|PTY_FORWARD_ANSWER_QUERIES : 0,
                        &forward);
        if (r < 0)
                return log_error_errno(r, "Failed to create PTY forwarder: %m");

        if (!isempty(arg_background)) {
                r = pty_forward_set_background_color(forward, arg_background);
                if (r < 0)
                        return log_error_errno(r, "Failed to set background color: %m");
        }

        if (shall_set_terminal_title() && !isempty(arg_title)) {
                r = pty_forward_set_title(forward, arg_title);
                if (r < 0)
                        return log_error_errno(r, "Failed to set title: %m");
        }

        pty_forward_set_hangup_handler(forward, pty_forward_handler, event);

        r = pidref_safe_fork_full(
                        "(sd-ptyfwd)",
                        (int[]) { peer_fd, peer_fd, peer_fd },
                        /* except_fds= */ NULL,
                        /* n_except_fds= */ 0,
                        /* flags= */ FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_REARRANGE_STDIO,
                        &pidref);
        if (r < 0)
                return log_error_errno(r, "Failed to fork child: %m");
        if (r == 0) {
                r = terminal_new_session();
                if (r < 0)
                        return log_error_errno(r, "Failed to create new session: %m");

                r = execvp_safe(l[0], l);
                log_error_errno(r, "Failed to execute %s: %m", l[0]);
                _exit(EXIT_FAILURE);
        }

        /* NB: we keep the peer_fd open here: if a payload closes its stdin/stdout/stderr before exiting this
         * might otherwise trigger an early HUP (for example, if the pty pair is managed by the ptybroker),
         * which would kill the processes in question. Let's instead keep the pty open until the
         * child process died, and close it only then. */

        r = event_add_child_pidref(event, &child, &pidref, WEXITED, helper_on_exit, /* userdata= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to add child event source: %m");

        r = sd_event_source_set_child_process_own(child, /* own= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to take ownership of child process: %m");

        /* Make sure we don't forward signals to a dead child process by increasing the priority of the child
         * process event source. */
        r = sd_event_source_set_priority(child, SD_EVENT_PRIORITY_IMPORTANT);
        if (r < 0)
                return log_error_errno(r, "Failed to set child event source priority: %m");

        r = event_forward_signals(
                        event,
                        child,
                        pty_forward_signals, ELEMENTSOF(pty_forward_signals),
                        &forward_signal_sources, &n_forward_signal_sources);
        if (r < 0)
                return log_error_errno(r, "Failed to set up signal forwarding: %m");

        return sd_event_loop(event);
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
