/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-event.h"
#include "sd-json.h"

#include "alloc-util.h"
#include "build.h"
#include "env-util.h"
#include "escape.h"
#include "event-util.h"
#include "exit-status.h"
#include "fd-util.h"
#include "fdset.h"
#include "format-util.h"
#include "log.h"
#include "main-func.h"
#include "notify-recv.h"
#include "parse-util.h"
#include "pidref.h"
#include "process-util.h"
#include "signal-util.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"
#include "user-util.h"
#include "verbs.h"

static enum {
        ACTION_NOTIFY,
        ACTION_BOOTED,
        ACTION_FORK,
} arg_action = ACTION_NOTIFY;
static bool arg_ready = false;
static bool arg_reloading = false;
static bool arg_stopping = false;
static PidRef arg_pid = PIDREF_NULL;
static const char *arg_status = NULL;
static uid_t arg_uid = UID_INVALID;
static gid_t arg_gid = GID_INVALID;
static bool arg_no_block = false;
static char **arg_env = NULL;
static char **arg_exec = NULL;
static FDSet *arg_fds = NULL;
static char *arg_fdname = NULL;
static char *arg_fdstore_wipe = NULL;
static bool arg_quiet = false;

STATIC_DESTRUCTOR_REGISTER(arg_pid, pidref_done);
STATIC_DESTRUCTOR_REGISTER(arg_env, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_exec, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_fds, fdset_freep);
STATIC_DESTRUCTOR_REGISTER(arg_fdname, freep);
STATIC_DESTRUCTOR_REGISTER(arg_fdstore_wipe, freep);

COMMAND(
        "systemd-notify\0",
        "Notify the service manager about service status updates.",
        .argspec =
                "[VARIABLE=VALUE…]\0"
                "--exec [VARIABLE=VALUE…] ; -- CMDLINE…\0"
                "--fork -- CMDLINE…\0",
        .man_page = "systemd-notify(1)",
);

static int get_manager_pid(PidRef *ret) {
        int r;

        assert(ret);

        /* If we run as a service managed by systemd --user the $MANAGERPID environment variable points to
         * the service manager's PID. */
        const char *e = getenv("MANAGERPID");
        if (!e) {
                *ret = PIDREF_NULL;
                return 0;
        }

        _cleanup_(pidref_done) PidRef manager = PIDREF_NULL;
        r = pidref_set_pidstr(&manager, e);
        if (r < 0)
                return log_warning_errno(r, "$MANAGERPID is set to an invalid PID, ignoring: %s", e);

        e = getenv("MANAGERPIDFDID");
        if (e) {
                uint64_t manager_pidfd_id;

                r = safe_atou64(e, &manager_pidfd_id);
                if (r < 0)
                        return log_warning_errno(r, "$MANAGERPIDFDID is not set to a valid inode number, ignoring: %s", e);

                r = pidref_acquire_pidfd_id(&manager);
                if (r < 0)
                        return log_warning_errno(r, "Unable to acquire pidfd ID for manager: %m");

                if (manager_pidfd_id != manager.fd_id) {
                        log_debug("$MANAGERPIDFDID doesn't match process currently referenced by $MANAGERPID, suppressing.");
                        *ret = PIDREF_NULL;
                        return 0;
                }
        }

        *ret = TAKE_PIDREF(manager);
        return 1;
}

static int pidref_parent_if_applicable(PidRef *ret) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL, manager = PIDREF_NULL;
        int r;

        assert(ret);

        r = pidref_set_parent(&pidref);
        if (r < 0)
                return log_debug_errno(r, "Failed to create reference to our parent process: %m");

        /* Don't send from PID 1 or the service manager's PID (which might be distinct from 1, if we are a
         * --user service). That'd just be confusing for the service manager. */
        if (pidref.pid == 1)
                goto from_self;

        r = get_manager_pid(&manager);
        if (r > 0 && pidref_equal(&pidref, &manager))
                goto from_self;

        *ret = TAKE_PIDREF(pidref);
        return 0;

from_self:
        return pidref_set_self(ret);
}

static int parse_argv(int argc, char *argv[], char ***ret_args) {
        _cleanup_fdset_free_ FDSet *passed = NULL;
        bool do_exec = false;
        int r;

        assert(argc >= 0);
        assert(argv);

        OptionParser opts = { argc, argv };

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_LONG("ready", NULL,
                            "Inform the service manager about service start-up/reload completion"):
                        arg_ready = true;
                        break;

                OPTION_LONG("reloading", NULL,
                            "Inform the service manager about configuration reloading"):
                        arg_reloading = true;
                        break;

                OPTION_LONG("stopping", NULL,
                            "Inform the service manager about service shutdown"):
                        arg_stopping = true;
                        break;

                OPTION_FULL(OPTION_OPTIONAL_ARG, /* sc= */ 0, "pid", "PID",
                            "Set main PID of daemon"):
                        pidref_done(&arg_pid);

                        if (isempty(opts.arg) || streq(opts.arg, "auto"))
                                r = pidref_parent_if_applicable(&arg_pid);
                        else if (streq(opts.arg, "parent"))
                                r = pidref_set_parent(&arg_pid);
                        else if (streq(opts.arg, "self"))
                                r = pidref_set_self(&arg_pid);
                        else
                                r = pidref_set_pidstr(&arg_pid, opts.arg);
                        if (r < 0)
                                return log_error_errno(r, "Failed to refer to --pid='%s': %m", opts.arg);
                        break;

                OPTION_LONG("uid", "USER", "Set user to send from"):
                        r = get_user_creds(opts.arg, /* flags= */ 0, /* ret_username= */ NULL, &arg_uid, &arg_gid, /* ret_home= */ NULL, /* ret_shell= */ NULL);
                        if (r == -ESRCH) /* If the user doesn't exist, then accept it anyway as numeric */
                                r = parse_uid(opts.arg, &arg_uid);
                        if (r < 0)
                                return log_error_errno(r, "Can't resolve user '%s': %s", opts.arg, STRERROR_USER(r));
                        break;

                OPTION_LONG("status", "TEXT", "Set status text"):
                        arg_status = opts.arg;
                        break;

                OPTION_LONG("booted", NULL, "Check if the system was booted up with systemd"):
                        arg_action = ACTION_BOOTED;
                        break;

                OPTION_LONG("no-block", NULL, "Do not wait until operation finished"):
                        arg_no_block = true;
                        break;

                OPTION_LONG("exec", NULL, "Execute command line separated by ';' once done"):
                        do_exec = true;
                        break;

                OPTION_LONG("fd", "FD", "Pass specified file descriptor along with the message"): {
                        _cleanup_close_ int owned_fd = -EBADF;

                        int fdnr = parse_fd(opts.arg);
                        if (fdnr < 0)
                                return log_error_errno(fdnr, "Failed to parse file descriptor: %s", opts.arg);

                        if (!passed) {
                                /* Take possession of all passed fds */
                                r = fdset_new_fill(/* filter_cloexec= */ 0, &passed);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to take possession of passed file descriptors: %m");
                        }

                        if (fdnr < 3) {
                                /* For stdin/stdout/stderr we want to keep the fd, too, hence make a copy */
                                owned_fd = fcntl(fdnr, F_DUPFD_CLOEXEC, 3);
                                if (owned_fd < 0)
                                        return log_error_errno(errno, "Failed to duplicate file descriptor: %m");
                        } else {
                                /* Otherwise, move the fd over */
                                owned_fd = fdset_remove(passed, fdnr);
                                if (owned_fd < 0)
                                        return log_error_errno(owned_fd, "Specified file descriptor '%i' not passed or specified more than once: %m", fdnr);
                        }

                        if (!arg_fds) {
                                arg_fds = fdset_new();
                                if (!arg_fds)
                                        return log_oom();
                        }

                        r = fdset_consume(arg_fds, TAKE_FD(owned_fd));
                        if (r < 0)
                                return log_error_errno(r, "Failed to add file descriptor to set: %m");
                        break;
                }

                OPTION_LONG("fdname", "NAME", "Name to assign to passed file descriptors"):
                        if (!fdname_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "File descriptor name invalid: %s", opts.arg);

                        if (free_and_strdup(&arg_fdname, opts.arg) < 0)
                                return log_oom();

                        break;

                OPTION_LONG("fdstore-wipe", "GLOB", "Remove file descriptors from the store by name glob"): {
                        const char *pattern = isempty(opts.arg) ? "*" : opts.arg;

                        if (!fdname_glob_is_valid(pattern))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "File descriptor name pattern invalid: %s", opts.arg);

                        r = free_and_strdup_warn(&arg_fdstore_wipe, pattern);
                        if (r < 0)
                                return r;

                        break;
                }

                OPTION_LONG("fork", NULL, "Receive notifications from child rather than sending them"):
                        arg_action = ACTION_FORK;
                        break;

                OPTION('q', "quiet", NULL, "Do not show PID of child when forking"):
                        arg_quiet = true;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        bool have_env = arg_ready || arg_stopping || arg_reloading || arg_status || pidref_is_set(&arg_pid) ||
                !fdset_isempty(arg_fds) || arg_fdstore_wipe;

        char **args = option_parser_get_args(&opts);

        switch (arg_action) {

        case ACTION_NOTIFY: {
                if (arg_fdname && fdset_isempty(arg_fds))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No file descriptors passed, but --fdname= used, refusing.");
                if (arg_fdstore_wipe && !fdset_isempty(arg_fds))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--fdstore-wipe= may not be combined with --fd=, refusing.");

                size_t n_arg_env;

                if (do_exec) {
                        int i;

                        for (i = 0; args[i]; i++)
                                if (streq(args[i], ";"))
                                        break;

                        if (!args[i])
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "If --exec is used, argument list must contain ';' separator, refusing.");
                        if (!args[i + 1])
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Empty command line specified after ';' separator, refusing.");

                        arg_exec = strv_copy(args + i + 1);
                        if (!arg_exec)
                                return log_oom();

                        n_arg_env = i;
                } else
                        n_arg_env = strv_length(args);

                have_env = have_env || n_arg_env > 0;
                if (!have_env)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               do_exec ? "No notify message specified with --exec, refusing." :
                                                         "Nothing to notify about was specified.");

                if (n_arg_env > 0) {
                        arg_env = strv_copy_n(args, n_arg_env);
                        if (!arg_env)
                                return log_oom();
                }

                if (!fdset_isempty(passed))
                        log_warning("Warning: %u more file descriptors passed than referenced with --fd=.", fdset_size(passed));

                break;
        }

        case ACTION_BOOTED:
                if (!strv_isempty(args))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--booted takes no parameters, refusing.");

                break;

        case ACTION_FORK:
                if (strv_isempty(args))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--fork requires a command to be specified, refusing.");

                break;

        default:
                assert_not_reached();
        }

        if (have_env && arg_action != ACTION_NOTIFY)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "--ready, --reloading, --stopping, --pid=, --status=, --fd=, --fdstore-wipe= may not be combined with --fork or --booted, refusing.");

        *ret_args = args;

        return 1;
}

static int on_notify_socket(sd_event_source *s, int fd, unsigned event, void *userdata) {
        PidRef *child = ASSERT_PTR(userdata);
        int r;

        assert(s);
        assert(fd >= 0);

        _cleanup_free_ char *text = NULL;
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        r = notify_recv(fd, &text, /* ret_ucred= */ NULL, &pidref);
        if (r == -EAGAIN)
                return 0;
        if (r < 0)
                return r;

        if (!pidref_equal(child, &pidref)) {
                log_warning("Received notification message from unexpected process " PID_FMT " (expected " PID_FMT "), ignoring.",
                            pidref.pid, child->pid);
                return 0;
        }

        const char *p = find_line_startswith(text, "READY=1");
        if (!p || !IN_SET(*p, '\n', 0)) {
                if (!DEBUG_LOGGING)
                        return 0;

                _cleanup_free_ char *escaped = cescape(text);
                log_debug("Received notification message without READY=1, ignoring: %s", strna(escaped));
                return 0;
        }

        log_debug("Received READY=1, exiting.");
        return sd_event_exit(sd_event_source_get_event(s), EXIT_SUCCESS);
}

static int on_child(sd_event_source *s, const siginfo_t *si, void *userdata) {
        assert(s);
        assert(si);

        int ret;
        if (si->si_code == CLD_EXITED) {
                if (si->si_status != EXIT_SUCCESS)
                        log_debug("Child failed with exit status %i.", si->si_status);
                else
                        log_debug("Child exited successfully. (But no READY=1 message was sent!)");

                /* NB: we propagate success here if the child exited cleanly but never sent us READY=1. We
                 * are not a service manager after all, where this would be a protocol violation. We are just
                 * a shell tool to fork off stuff in the background, where I think it makes sense to allow
                 * clean early exit of forked off processes. */
                ret = si->si_status;

        } else if (IN_SET(si->si_code, CLD_KILLED, CLD_DUMPED))
                ret = log_debug_errno(SYNTHETIC_ERRNO(EPROTO),
                                      "Child terminated by signal %s.", signal_to_string(si->si_status));
        else
                ret = log_debug_errno(SYNTHETIC_ERRNO(EPROTO),
                                      "Child terminated due to unknown reason.");

        return sd_event_exit(sd_event_source_get_event(s), ret);
}

static int action_fork(char *const *_command) {
        static const int forward_signals[] = {
                SIGHUP,
                SIGTERM,
                SIGINT,
                SIGQUIT,
                SIGTSTP,
                SIGCONT,
                SIGUSR1,
                SIGUSR2,
        };

        int r;

        assert(!strv_isempty(_command));

        /* Make a copy, since pidref_safe_fork_full() will change argv[] further down. */
        _cleanup_strv_free_ char **command = strv_copy(_command);
        if (!command)
                return log_oom();

        _cleanup_free_ char *c = strv_join(command, " ");
        if (!c)
                return log_oom();

        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        r = sd_event_new(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate event loop: %m");

        _cleanup_(pidref_done) PidRef child = PIDREF_NULL;
        _cleanup_free_ char *addr_string = NULL;
        r = notify_socket_prepare(
                        event,
                        SD_EVENT_PRIORITY_NORMAL - 10, /* If we receive both the sd_notify() message and
                                                        * child exit notification, always process sd_notify()
                                                        * first, it's the more interesting, "positive"
                                                        * information. */
                        on_notify_socket,
                        &child,
                        &addr_string);
        if (r < 0)
                return log_error_errno(r, "Failed to prepare notify socket: %m");

        r = pidref_safe_fork_full(
                        "(notify)",
                        /* stdio_fds= */ (const int[]) { -EBADF, -EBADF, STDERR_FILENO },
                        /* except_fds= */ NULL,
                        /* n_except_fds= */ 0,
                        /* flags= */ FORK_REARRANGE_STDIO|FORK_LOG,
                        &child);
        if (r < 0)
                return log_error_errno(r, "Failed to fork child in order to execute '%s': %m", c);
        if (r == 0) {
                if (setenv("NOTIFY_SOCKET", addr_string, /* overwrite= */ true) < 0) {
                        log_error_errno(errno, "Failed to set $NOTIFY_SOCKET: %m");
                        _exit(EXIT_MEMORY);
                }

                log_debug("Executing: %s", c);
                r = execvp_safe(command[0], command);
                log_error_errno(r, "Failed to execute '%s': %m", c);
                _exit(EXIT_EXEC);
        }

        if (!arg_quiet) {
                printf(PID_FMT "\n", child.pid);
                fflush(stdout);
        }

        _cleanup_(sd_event_source_disable_unrefp) sd_event_source *child_event_source = NULL;
        r = event_add_child_pidref(event, &child_event_source, &child, WEXITED, on_child, /* userdata= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate child source: %m");

        /* Handle child exit before propagating the other signals below */
        r = sd_event_source_set_priority(child_event_source, SD_EVENT_PRIORITY_NORMAL - 5);
        if (r < 0)
                return log_error_errno(r, "Failed to change child event source priority: %m");

        sd_event_source **forward_signal_sources = NULL;
        size_t n_forward_signal_sources = 0;
        CLEANUP_ARRAY(forward_signal_sources, n_forward_signal_sources, event_source_unref_many);

        r = event_forward_signals(
                        event,
                        child_event_source,
                        forward_signals, ELEMENTSOF(forward_signals),
                        &forward_signal_sources, &n_forward_signal_sources);
        if (r < 0)
                return log_error_errno(r, "Failed to set up signal forwarding: %m");

        r = sd_event_loop(event);
        if (r < 0)
                return log_error_errno(r, "Failed to run event loop: %m");

        return r;
}

static int run(int argc, char* argv[]) {
        _cleanup_free_ char *status = NULL, *main_pid = NULL, *main_pidfd_id = NULL, *msg = NULL,
                       *monotonic_usec = NULL, *fdn = NULL, *fdstore_wipe = NULL;
        _cleanup_strv_free_ char **final_env = NULL;
        const char *our_env[11];
        size_t i = 0;
        char **args = NULL;  /* unnecessary initialization to appease gcc */
        int r;

        log_setup();

        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;
        assert(args);

        if (arg_action == ACTION_FORK)
                return action_fork(args);

        if (arg_action == ACTION_BOOTED) {
                r = sd_booted();
                if (r < 0)
                        log_debug_errno(r, "Failed to determine whether we are booted with systemd, assuming we aren't: %m");
                else
                        log_debug("The system %s booted with systemd.", r ? "was" : "was not");

                return r <= 0;
        }

        if (arg_reloading) {
                our_env[i++] = "RELOADING=1";

                if (asprintf(&monotonic_usec, "MONOTONIC_USEC=" USEC_FMT, now(CLOCK_MONOTONIC)) < 0)
                        return log_oom();

                our_env[i++] = monotonic_usec;
        }

        if (arg_ready)
                our_env[i++] = "READY=1";

        if (arg_stopping)
                our_env[i++] = "STOPPING=1";

        if (arg_status) {
                status = strjoin("STATUS=", arg_status);
                if (!status)
                        return log_oom();

                our_env[i++] = status;
        }

        if (pidref_is_set(&arg_pid)) {
                if (asprintf(&main_pid, "MAINPID="PID_FMT, arg_pid.pid) < 0)
                        return log_oom();

                our_env[i++] = main_pid;

                r = pidref_acquire_pidfd_id(&arg_pid);
                if (r < 0)
                        log_debug_errno(r, "Unable to acquire pidfd id of new main pid " PID_FMT ", ignoring: %m",
                                        arg_pid.pid);
                else {
                        if (asprintf(&main_pidfd_id, "MAINPIDFDID=%" PRIu64, arg_pid.fd_id) < 0)
                                return log_oom();

                        our_env[i++] = main_pidfd_id;
                }
        }

        if (arg_fdstore_wipe) {
                fdstore_wipe = strjoin("FDSTOREWIPE=", arg_fdstore_wipe);
                if (!fdstore_wipe)
                        return log_oom();

                our_env[i++] = fdstore_wipe;
        }

        if (!fdset_isempty(arg_fds)) {
                our_env[i++] = "FDSTORE=1";

                if (arg_fdname) {
                        fdn = strjoin("FDNAME=", arg_fdname);
                        if (!fdn)
                                return log_oom();

                        our_env[i++] = fdn;
                }
        }

        our_env[i++] = NULL;
        assert(i <= ELEMENTSOF(our_env));

        final_env = strv_env_merge((char**) our_env, arg_env);
        if (!final_env)
                return log_oom();
        assert(!strv_isempty(final_env));

        msg = strv_join(final_env, "\n");
        if (!msg)
                return log_oom();

        /* If this is requested change to the requested UID/GID. Note that we only change the real UID here, and leave
           the effective UID in effect (which is 0 for this to work). That's because we want the privileges to fake the
           ucred data, and sd_pid_notify() uses the real UID for filling in ucred. */

        if (arg_gid != GID_INVALID &&
            setregid(arg_gid, GID_INVALID) < 0)
                return log_error_errno(errno, "Failed to change GID: %m");

        if (arg_uid != UID_INVALID &&
            setreuid(arg_uid, UID_INVALID) < 0)
                return log_error_errno(errno, "Failed to change UID: %m");

        /* If --pid= is explicitly specified, use it as source pid. Otherwise, pretend the message originates
         * from our parent, i.e. --pid=auto */
        if (!pidref_is_set(&arg_pid))
                (void) pidref_parent_if_applicable(&arg_pid);

        if (fdset_isempty(arg_fds))
                r = sd_pid_notify(arg_pid.pid, /* unset_environment= */ false, msg);
        else {
                _cleanup_free_ int *a = NULL;
                int k;

                k = fdset_to_array(arg_fds, &a);
                if (k < 0)
                        return log_error_errno(k, "Failed to convert file descriptor set to array: %m");

                r = sd_pid_notify_with_fds(arg_pid.pid, /* unset_environment= */ false, msg, a, k);

        }
        if (r == -E2BIG)
                return log_error_errno(r, "Too many file descriptors passed.");
        if (r < 0)
                return log_error_errno(r, "Failed to notify service manager: %m");
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "No status data could be sent: $NOTIFY_SOCKET was not set");

        arg_fds = fdset_free(arg_fds); /* Close before we execute anything */

        if (!arg_no_block) {
                r = sd_pid_notify_barrier(arg_pid.pid, /* unset_environment= */ false, 5 * USEC_PER_SEC);
                if (r < 0)
                        return log_error_errno(r, "Failed to invoke barrier: %m");
                if (r == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "No status data could be sent: $NOTIFY_SOCKET was not set");
        }

        if (arg_exec) {
                r = execvp_safe(arg_exec[0], arg_exec);

                _cleanup_free_ char *cmdline = strv_join(arg_exec, " ");
                return log_error_errno(r, "Failed to execute command line: %s", strnull(cmdline));
        }

        /* The DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE() boilerplate will send the exit status via
         * sd_notify(). Which is normally fine, but very confusing in systemd-notify, whose purpose is to
         * send user-controllable notification messages, and not implicit ones. Let's turn if off, by
         * unsetting the $NOTIFY_SOCKET environment variable. */
        (void) unsetenv("NOTIFY_SOCKET");
        return 0;
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
