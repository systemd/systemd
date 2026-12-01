/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "fd-util.h"
#include "io-util.h"
#include "log.h"
#include "main-func.h"
#include "pidref.h"
#include "process-util.h"
#include "signal-util.h"
#include "strv.h"
#include "time-util.h"
#include "unit-name.h"
#include "varlink-io.systemd.HealthCheck.h"
#include "varlink-util.h"
#include "verbs.h"

/* The service manager waits 15s for the reply of a backend. That time also has to cover the start of this
 * service and the delivery of the reply, also on a loaded system. The command hence gets much less time. */
#define HEALTH_CHECK_EXEC_TIMEOUT_USEC (5 * USEC_PER_SEC)

COMMAND(
        "systemd-health-check-exec\0",
        "Report the exit status of a command as the health of a unit.",
        .argspec = "COMMAND [ARGUMENT…]\0",
        .man_page = "systemd-health-check-exec(8)",
        .flags = COMMAND_EXPERIMENTAL,
        .option_namespace = "common",
);

_noreturn_ static void run_command(char **command, const char *unit, int errno_fd) {
        int r = 0;

        assert(command);
        assert(unit);
        assert(errno_fd >= 0);

        /* A child process that fails in pidref_safe_fork_full() exits with EXIT_FAILURE, which is also
         * the exit status of a command that reports "bad". The child process hence writes 0 to the pipe
         * after pidref_safe_fork_full() returned, and the parent returns an error if the pipe is empty. */
        if (loop_write(errno_fd, &r, sizeof(r)) < 0)
                _exit(EXIT_FAILURE);

        /* FORK_CLOSE_ALL_FDS closed the socket that $LISTEN_FDS and $SYSTEMD_VARLINK_LISTEN refer to. A
         * command that evaluates the variables would use an unrelated or invalid file descriptor. */
        FOREACH_STRING(name, "LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES", "LISTEN_PIDFDID", "SYSTEMD_VARLINK_LISTEN")
                (void) unsetenv(name);

        /* The command gets its own process group, so that the processes it starts can be killed together
         * with it on a timeout. */
        if (setpgid(0, 0) < 0)
                r = log_debug_errno(errno, "Failed to create process group: %m");
        else if (setenv("HEALTH_CHECK_UNIT", unit, /* overwrite= */ true) < 0)
                r = log_debug_errno(errno, "Failed to set $HEALTH_CHECK_UNIT: %m");
        else {
                r = execvp_safe(command[0], command);
                log_debug_errno(r, "Failed to execute %s: %m", command[0]);
        }

        (void) loop_write(errno_fd, &r, sizeof(r));
        _exit(EXIT_FAILURE);
}

/* Reads what run_command() wrote to the pipe. Returns 0 if execve() succeeded, -ETIMEDOUT if the child
 * process neither reported an error nor called execve() before the deadline, and another negative errno if
 * the command could not be executed. */
static int read_child_error(int fd, usec_t deadline) {
        int buffer[2] = {};
        const size_t size = sizeof(buffer);
        size_t n = 0;
        int r;

        assert(fd >= 0);

        while (n < size) {
                usec_t left = usec_sub_unsigned(deadline, now(CLOCK_MONOTONIC));
                if (left == 0)
                        return -ETIMEDOUT;

                r = fd_wait_for_event(fd, POLLIN, left);
                if (r == -EINTR)
                        continue;
                if (r < 0)
                        return r;
                if (r == 0)
                        return -ETIMEDOUT;

                ssize_t k = read(fd, (uint8_t*) buffer + n, size - n);
                if (k < 0) {
                        if (IN_SET(errno, EINTR, EAGAIN))
                                continue;
                        return -errno;
                }
                if (k == 0) /* execve() or the exit of the child process closed the pipe. */
                        break;

                n += k;
        }

        if (n < sizeof(buffer[0]))
                return -EPROTO;
        if (n == size && buffer[1] < 0)
                return buffer[1];

        return 0;
}

static int vl_method_check_health(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "unit", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, 0, SD_JSON_MANDATORY },
                {}
        };

        char **command = ASSERT_PTR(userdata);
        const char *unit = NULL;
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &unit);
        if (r != 0)
                return r;

        if (!unit_name_is_valid(unit, UNIT_NAME_ANY))
                return sd_varlink_error_invalid_parameter_name(link, "unit");

        /* A child process that cannot execute the command exits with EXIT_FAILURE, which is also the exit
         * status of a command that reports "bad". The child process hence writes its errors to a pipe
         * that execve() closes. */
        _cleanup_close_pair_ int errno_pipe[2] = EBADF_PAIR;
        if (pipe2(errno_pipe, O_CLOEXEC) < 0)
                return log_error_errno(errno, "Failed to allocate pipe: %m");

        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        r = pidref_safe_fork_full(
                        "(health-check)",
                        /* stdio_fds= */ NULL,
                        &errno_pipe[1], 1,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGKILL|FORK_REOPEN_LOG|FORK_LOG,
                        &pidref);
        if (r < 0)
                return r;
        if (r == 0)
                run_command(command, unit, errno_pipe[1]);

        errno_pipe[1] = safe_close(errno_pipe[1]);

        /* pidref_wait_for_terminate_full() can only wait with a timeout if it has a pidfd. */
        if (pidref.fd < 0)
                return log_error_errno(SYNTHETIC_ERRNO(ENOMEDIUM),
                                       "Failed to acquire a pidfd for %s, cannot wait for it with a timeout.",
                                       command[0]);

        /* The deadline also applies to the time before execve(). The lookup of the command blocks without
         * a limit if the command is on a network file system whose server does not answer. */
        usec_t deadline = usec_add(now(CLOCK_MONOTONIC), HEALTH_CHECK_EXEC_TIMEOUT_USEC);

        r = read_child_error(errno_pipe[0], deadline);
        if (r < 0 && r != -ETIMEDOUT) {
                /* The command did not run, so nothing is known about the health of the unit. The service
                 * manager counts a Varlink error as "dont-know", and logs it. */
                log_debug_errno(r, "Health check of %s: failed to run %s: %m", unit, command[0]);
                return sd_varlink_error_errno(link, r);
        }

        _cleanup_free_ char *message = NULL;
        bool good = false;
        siginfo_t si = {};

        if (r >= 0) {
                usec_t left = usec_sub_unsigned(deadline, now(CLOCK_MONOTONIC));
                r = left == 0 ? -ETIMEDOUT : pidref_wait_for_terminate_full(&pidref, left, &si);
        }
        if (r == -ETIMEDOUT) {
                /* The process group does not exist yet if the child process did not reach setpgid().
                 * pidref_done_sigkill_wait() kills the child process itself. */
                (void) killpg(pidref.pid, SIGKILL);

                /* A command that does not finish is reported as "bad" and not as "dont_know". Otherwise a
                 * service that accepts requests but never answers them would never get a "bad" result.
                 * The price is that an overloaded system can produce a "bad" result for a working
                 * service. */
                if (asprintf(&message, "Command %s did not finish within %s.",
                             command[0], FORMAT_TIMESPAN(HEALTH_CHECK_EXEC_TIMEOUT_USEC, USEC_PER_SEC)) < 0)
                        return log_oom();
        } else if (r < 0)
                return log_error_errno(r, "Failed to wait for %s: %m", command[0]);
        else {
                pidref_done(&pidref);

                if (si.si_code == CLD_EXITED) {
                        good = si.si_status == 0;
                        r = asprintf(&message, "Command %s exited with status %i.", command[0], si.si_status);
                } else
                        r = asprintf(&message, "Command %s was terminated by signal %s.",
                                     command[0], signal_to_string(si.si_status));
                if (r < 0)
                        return log_oom();
        }

        /* The service manager logs the message of a "bad" result, with a rate limit. */
        log_debug("Health check of %s: %s", unit, message);

        r = sd_varlink_replybo(
                        link,
                        SD_JSON_BUILD_PAIR_STRING("health", good ? "good" : "bad"),
                        SD_JSON_BUILD_PAIR_STRING("message", message));
        if (r < 0)
                return r;

        /* A process that is blocked in the kernel does not exit on SIGKILL, and pidref_done_sigkill_wait()
         * then waits without a limit. Send the reply before that, so that the service manager gets it. */
        (void) sd_varlink_flush(link);
        return 0;
}

static int run(int argc, char *argv[]) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        char **args = NULL;
        int r;

        log_setup();

        r = common_parse_argv_mode(
                        argc, argv,
                        OPTION_PARSER_STOP_AT_FIRST_NONOPTION,
                        /* min_args= */ 1, /* max_args= */ SIZE_MAX,
                        &args);
        if (r <= 0)
                return r;

        /* sd_varlink_server_loop_auto() exits when the last connection is closed. With Accept=no every
         * health check would hence be a new start of the same service, which hits the start rate limit
         * after a few checks. Only Accept=yes is supported for that reason. */
        r = sd_varlink_invocation(SD_VARLINK_ALLOW_ACCEPT);
        if (r == -EISCONN)
                return log_error_errno(r, "Got a listening socket, but the socket unit has to set Accept=yes.");
        if (r < 0)
                return log_error_errno(r, "Failed to check if invoked in Varlink mode: %m");
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "This program can only run as a Varlink service.");

        /* pidref_safe_fork_full() renames the child process, which overwrites the memory of argv[]. The
         * command hence has to be copied before the first fork. */
        _cleanup_strv_free_ char **command = strv_copy(args);
        if (!command)
                return log_oom();

        /* The command runs with the privileges of this process, hence only root and the own user may
         * request a check. */
        r = varlink_server_new(
                        &server,
                        SD_VARLINK_SERVER_ROOT_ONLY|SD_VARLINK_SERVER_MYSELF_ONLY|SD_VARLINK_SERVER_INHERIT_USERDATA,
                        command);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface(server, &vl_interface_io_systemd_HealthCheck);
        if (r < 0)
                return log_error_errno(r, "Failed to add io.systemd.HealthCheck Varlink interface: %m");

        r = sd_varlink_server_bind_method(server, "io.systemd.HealthCheck.CheckHealth", vl_method_check_health);
        if (r < 0)
                return log_error_errno(r, "Failed to bind io.systemd.HealthCheck.CheckHealth Varlink method: %m");

        r = sd_varlink_server_loop_auto(server);
        if (r == -EPERM) {
                /* The connection of a client that is neither root nor the own user is refused with
                 * EPERM. Exiting with a failure would leave a failed service instance in the
                 * service manager for each such connection attempt. */
                log_notice("Refused connection of an unprivileged client.");
                return 0;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to run Varlink event loop: %m");

        return 0;
}

DEFINE_MAIN_FUNCTION(run);
