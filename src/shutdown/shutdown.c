/* SPDX-License-Identifier: LGPL-2.1-or-later */
/***
  Copyright © 2010 ProFUSION embedded systems
***/

#include <stdlib.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-json.h"
#include "sd-messages.h"

#include "alloc-util.h"
#include "async.h"
#include "binfmt-util.h"
#include "build.h"
#include "cgroup-setup.h"
#include "cgroup-util.h"
#include "constants.h"
#include "coredump-util.h"
#include "detach-dm.h"
#include "detach-loopback.h"
#include "detach-md.h"
#include "detach-swap.h"
#include "dlopen-note.h"
#include "errno-util.h"
#include "exec-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "initrd-util.h"
#include "killall.h"
#include "log.h"
#include "luo-util.h"
#include "main-func.h"
#include "options.h"
#include "parse-util.h"
#include "pidref.h"
#include "printk-util.h"
#include "process-util.h"
#include "reboot-util.h"
#include "rlimit-util.h"
#include "shutdown.h"
#include "signal-util.h"
#include "stop-motivation.h"
#include "string-util.h"
#include "switch-root.h"
#include "terminal-util.h"
#include "time-util.h"
#include "umount.h"
#include "verbs.h"
#include "virt.h"
#include "watchdog.h"

#define SYNC_PROGRESS_ATTEMPTS 3
#define SYNC_TIMEOUT_USEC (10*USEC_PER_SEC)
#define DEFAULT_MINIMUM_UPTIME_USEC (15U * USEC_PER_SEC)

static char *arg_verb = NULL;
static uint8_t arg_exit_code = 0;
static usec_t arg_timeout = DEFAULT_TIMEOUT_USEC;

STATIC_DESTRUCTOR_REGISTER(arg_verb, freep);

COMMAND(
        "systemd-shutdown\0",
        "Execute the final phase of system shutdown.",
        .argspec = "reboot|poweroff|halt|kexec|exit\0",
        .man_page = "systemd-shutdown(8)",
);

static int parse_argv(int argc, char *argv[]) {
        assert(argc >= 1);
        assert(argv);

        /* The interface is: the verb must stay in argv[1]. Any extra positional arguments
         * are warned about and ignored. See 4b5d8d0f22ae61ceb45a25391354ba53b43ee992.
         *
         * Note: when new options are added here, also add them to the exclusion list in proc-cmdline.c! */

        OptionParser opts = { argc, argv, OPTION_PARSER_RETURN_POSITIONAL_ARGS };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);

                OPTION_COMMON_LOG_LEVEL:
                        r = log_set_max_level_from_string(opts.arg);
                        if (r < 0)
                                log_warning_errno(r, "Failed to parse log level %s, ignoring: %m", opts.arg);

                        break;

                OPTION_COMMON_LOG_TARGET:
                        r = log_set_target_from_string(opts.arg);
                        if (r < 0)
                                log_warning_errno(r, "Failed to parse log target %s, ignoring: %m", opts.arg);

                        break;

                OPTION_LONG_FLAGS(OPTION_OPTIONAL_ARG, "log-color", "BOOL",
                                  "Highlight important messages"):
                        if (opts.arg) {
                                r = log_show_color_from_string(opts.arg);
                                if (r < 0)
                                        log_warning_errno(r, "Failed to parse log color setting %s, ignoring: %m", opts.arg);
                        } else
                                log_show_color(true);

                        break;

                OPTION_LONG_FLAGS(OPTION_OPTIONAL_ARG, "log-location", "BOOL",
                                  "Include code location in messages"):
                        if (opts.arg) {
                                r = log_show_location_from_string(opts.arg);
                                if (r < 0)
                                        log_warning_errno(r, "Failed to parse log location setting %s, ignoring: %m", opts.arg);
                        } else
                                log_show_location(true);

                        break;

                OPTION_LONG_FLAGS(OPTION_OPTIONAL_ARG, "log-time", "BOOL",
                                  "Prefix messages with current time"):
                        if (opts.arg) {
                                r = log_show_time_from_string(opts.arg);
                                if (r < 0)
                                        log_warning_errno(r, "Failed to parse log time setting %s, ignoring: %m", opts.arg);
                        } else
                                log_show_time(true);

                        break;

                OPTION_LONG("exit-code", "N",
                            "Exit code for reboot/kexec"):
                        r = safe_atou8(opts.arg, &arg_exit_code);
                        if (r < 0)
                                log_warning_errno(r, "Failed to parse exit code %s, ignoring: %m", opts.arg);

                        break;

                OPTION_LONG("timeout", "TIME",
                            "Overall shutdown timeout"):
                        r = parse_sec(opts.arg, &arg_timeout);
                        if (r < 0)
                                log_warning_errno(r, "Failed to parse shutdown timeout %s, ignoring: %m", opts.arg);

                        break;

                OPTION_POSITIONAL:
                        if (!arg_verb) {
                                arg_verb = strdup(opts.arg);
                                if (!arg_verb)
                                        return log_oom();
                        } else
                                log_warning("Got extraneous argument, ignoring.");
                        break;
                }

        if (!arg_verb)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Verb argument missing.");

        return 1; /* Further action */
}

static int switch_root_initramfs(void) {
        /* Do not detach the old root, because /run/initramfs/shutdown needs to access it.
         *
         * Disable sync() during switch-root, we after all sync'ed here plenty, and a dumb sync (as opposed
         * to the "smart" sync() we did here that looks at progress parameters) would defeat much of our
         * efforts here. As the new root will be /run/initramfs/, it is not necessary to mount /run/
         * recursively. */
        return switch_root(
                        /* new_root= */ "/run/initramfs",
                        /* old_root_after= */ "/oldroot",
                        /* flags= */ SWITCH_ROOT_DONT_SYNC);
}

/* Read the following fields from /proc/meminfo:
 *
 *  NFS_Unstable
 *  Writeback
 *  Dirty
 *
 * Return true if the sum of these fields is greater than the previous
 * value input. For all other issues, report the failure and indicate that
 * the sync is not making progress.
 */
static int sync_making_progress(unsigned long long *prev_dirty) {
        _cleanup_fclose_ FILE *f = NULL;
        unsigned long long val = 0;
        int r;

        assert(prev_dirty);

        f = fopen("/proc/meminfo", "re");
        if (!f)
                return log_warning_errno(errno, "Failed to open %s: %m", "/proc/meminfo");

        for (;;) {
                _cleanup_free_ char *line = NULL;
                unsigned long long ull;

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r < 0)
                        return log_warning_errno(r, "Failed to parse /proc/meminfo: %m");
                if (r == 0)
                        break;

                if (!first_word(line, "NFS_Unstable:") && !first_word(line, "Writeback:") && !first_word(line, "Dirty:"))
                        continue;

                errno = 0;
                if (sscanf(line, "%*s %llu %*s", &ull) != 1)
                        return log_warning_errno(errno_or_else(EIO), "Failed to parse /proc/meminfo field: %m");

                val += ull;
        }

        r = *prev_dirty > val;
        *prev_dirty = val;
        return r;
}

int sync_with_progress(int fd) {
        unsigned long long dirty = ULLONG_MAX;
        _cleanup_free_ char *path = NULL;
        const char *what;
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int r;

        /* Due to the possibility of the sync operation hanging, we fork a child process and monitor
         * the progress. If the timeout lapses, the assumption is that the particular sync stalled. */

        if (fd >= 0) {
                r = asynchronous_fsync(fd, &pidref);
                if (r < 0)
                        return log_error_errno(r, "Failed to fork fsync(): %m");

                (void) fd_get_path(fd, &path);
        } else {
                r = asynchronous_sync(&pidref);
                if (r < 0)
                        return log_error_errno(r, "Failed to fork sync(): %m");
        }

        what = path ?: "filesystems and block devices";
        log_info("Syncing %s.", what);

        /* Start monitoring the sync operation. If more than
         * SYNC_PROGRESS_ATTEMPTS lapse without progress being made,
         * we assume that the sync is stalled */
        for (unsigned checks = 0; checks < SYNC_PROGRESS_ATTEMPTS; checks++) {
                siginfo_t si;

                r = pidref_wait_for_terminate_full(&pidref, SYNC_TIMEOUT_USEC, &si);
                if (r >= 0 && si.si_code == CLD_EXITED && si.si_status == EXIT_SUCCESS)
                        /* Sync finished without error (sync() call itself does not return an error code) */
                        return 0;
                if (r != -ETIMEDOUT)
                        return log_error_errno(r < 0 ? r : SYNTHETIC_ERRNO(EPROTO),
                                               "Failed to sync %s: %m", what);

                /* Reset the check counter if we made some progress */
                if (sync_making_progress(&dirty) > 0)
                        checks = 0;
        }

        /* Only reached in the event of a timeout. We should issue a kill to the stray process. */
        r = log_error_errno(SYNTHETIC_ERRNO(ETIMEDOUT),
                            "Syncing %s - timed out, issuing SIGKILL to PID "PID_FMT".", what, pidref.pid);
        (void) pidref_kill(&pidref, SIGKILL);
        return r;
}

static void bump_sysctl_printk_log_level(int min_level) {
        /* Set the logging level to be able to see messages with log level smaller or equal to min_level */

        int current_lvl = sysctl_printk_read();
        if (current_lvl < 0 || current_lvl >= min_level + 1)
                return;

        (void) sysctl_printk_write(min_level + 1);
}

static void init_watchdog(void) {
        const char *s;
        int r;

        /* NB: we do not insist on $WATCHDOG_PID being set because old systemd versions didn't set it at all,
         * and we want to retain some basic compatibility between an old service manager and a new shutdown
         * binary. If it *is* set we'll insist on it being set to 1 however. */
        s = secure_getenv("WATCHDOG_PID");
        if (s) {
                pid_t pid;

                r = parse_pid(s, &pid);
                if (r < 0)
                        log_warning_errno(r, "Failed to parse $WATCHDOG_PID, ignoring: %s", s);
                else if (pid != getpid_cached())
                        return (void) log_warning("$WATCHDOG_PID set, but not to " PID_FMT ", skipping watchdog logic.",
                                                  getpid_cached());
        }

        s = secure_getenv("WATCHDOG_DEVICE");
        if (s) {
                r = watchdog_set_device(s);
                if (r < 0)
                        log_warning_errno(r, "Failed to set watchdog device to '%s', ignoring: %m", s);
        }

        s = secure_getenv("WATCHDOG_USEC");
        if (s) {
                usec_t usec;

                r = safe_atou64(s, &usec);
                if (r < 0)
                        log_warning_errno(r, "Failed to parse watchdog timeout '%s', ignoring: %m", s);
                else
                        (void) watchdog_setup(usec);
        }
}

static void notify_supervisor(void) {
        /* Notify VMM/container manager of the desired mode of reboot and the boot parameter */
        _cleanup_free_ char *reboot_parameter = NULL;
        int r;

        r = read_reboot_parameter(&reboot_parameter);
        if (r < 0 && r != -ENOENT)
                log_debug_errno(r, "Failed to read reboot parameter, ignoring: %m");

        if (reboot_parameter)
                (void) sd_notifyf(/* unset_environment= */ false,
                                  "EXIT_STATUS=%i\n"
                                  "X_SYSTEMD_SHUTDOWN=%s\n"
                                  "X_SYSTEMD_REBOOT_PARAMETER=%s",
                                  arg_exit_code, arg_verb, reboot_parameter);
        else
                (void) sd_notifyf(/* unset_environment= */ false,
                                  "EXIT_STATUS=%i\n"
                                  "X_SYSTEMD_SHUTDOWN=%s",
                                  arg_exit_code, arg_verb);
}

static void sleep_until_minimum_uptime(void) {
        uint64_t minimum_uptime_usec = DEFAULT_MINIMUM_UPTIME_USEC;
        int r;

        const char *e = secure_getenv("MINIMUM_UPTIME_USEC");
        if (e) {
                r = safe_atou64(e, &minimum_uptime_usec);
                if (r < 0)
                        log_warning_errno(r, "Failed to parse $MINIMUM_UPTIME_USEC, ignoring: %s", e);
        } else if (detect_virtualization() != VIRTUALIZATION_NONE)
                /* Enforce the minimum uptime, but don't bother with it in containers/VMs, since – unlike on
                 * bare metal – the screen output isn't flushed out immediately when we reboot (as real PC
                 * firmwares do). But skip only if there wasn't an explicit configuration, to let users
                 * override this. */
                return;

        if (minimum_uptime_usec <= 0) /* turned off? */
                return;

        for (;;) {
                usec_t n = now(CLOCK_BOOTTIME);
                if (n >= minimum_uptime_usec)
                        break;

                usec_t m = minimum_uptime_usec - n;
                log_notice("Delaying shutdown for %s, in order to reach minimum uptime of %s.",
                           FORMAT_TIMESPAN(m, USEC_PER_SEC),
                           FORMAT_TIMESPAN(minimum_uptime_usec, USEC_PER_SEC));

                /* Sleep for up to 3s, then show message again, as a progress indicator. */
                usleep_safe(MIN(m, 3 * USEC_PER_SEC));
        }
}

static int redirect_verb(bool in_container) {
        const char *verb;

        /* Some operations are not available in all contexts, let's replace them by the closest equivalent early
         * on, so that all code later on only has to deal with what we are actually going to do. */

        if (in_container && streq(arg_verb, "kexec"))
                verb = "reboot"; /* We cannot kexec in a container, do a regular reboot instead */
        else if (!in_container && streq(arg_verb, "exit"))
                verb = "poweroff"; /* We cannot exit() on the host, power off instead */
        else
                return 0;

        log_debug("Operation '%s' is not available here, using '%s' instead.", arg_verb, verb);

        if (free_and_strdup(&arg_verb, verb) < 0)
                return log_oom();

        return 1;
}

static int run(int argc, char *argv[]) {
        static const char* const dirs[] = {
                SYSTEM_SHUTDOWN_PATH,
                NULL
        };
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *luo_serialization = NULL;
        _cleanup_close_ int luo_session_fd = -EBADF;
        _cleanup_free_ int *luo_fds = NULL;
        _cleanup_free_ char *cgroup = NULL;
        dual_timestamp shutdown_late_start;
        size_t n_luo_fds = 0;
        StopMotivation motivation;
        int cmd, r;

        LIBMOUNT_NOTE(recommended);
        LIBSELINUX_NOTE(recommended);

        /* LUO will preserve these across kexec */
        dual_timestamp_now(&shutdown_late_start);

        /* If PID 1 passed us an LUO serialization fd, parse it first so we know which fds to keep open. */
        (void) luo_parse_serialization(&luo_serialization, &luo_fds, &n_luo_fds);

        /* Close random fds we might have get passed, just for paranoia, before we open any new fds, for
         * example for logging. After all this tool's purpose is about detaching any pinned resources, and
         * open file descriptors are the primary way to pin resources. Note that we don't really expect any
         * fds to be passed here, except for LUO fds that need to survive until kexec. */
        (void) close_all_fds(luo_fds, n_luo_fds);

        /* The log target defaults to console, but the original systemd process will pass its log target in through a
         * command line argument, which will override this default. Also, ensure we'll never log to the journal or
         * syslog, as these logging daemons are either already dead or will die very soon. */

        log_set_target(LOG_TARGET_CONSOLE);
        log_set_prohibit_ipc(true);
        log_parse_environment();

        r = parse_argv(argc, argv);
        if (getpid_cached() != 1) {
                /* If we're a normal user space process, our work is done. Either we hit an error, or were
                 * called with --help, --version, or another option that was handled by parse_argv(), or it
                 * looks like we're being asked to do some real work, but we should do that only as part of
                 * the real shutdown sequence. */
                if (r <= 0)
                        return r;
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Not executed by init (PID 1). Refusing to operate.");
        }

        log_set_always_reopen_console(true);

        /* Re-enable reboot on Ctrl-Alt-Delete, so that if close/broadcast_signal/umount/... stalls,
         * or an error is encountered and we freeze(), the user can still initiate a force reboot
         * through kernel. */
        (void) reboot(RB_ENABLE_CAD);

        if (r <= 0)
                goto error;

        log_open();

        umask(0022);

        bool in_container = detect_container() > 0;

        r = redirect_verb(in_container);
        if (r < 0)
                goto error;

        if (streq(arg_verb, "reboot")) {
                cmd = RB_AUTOBOOT;
                motivation = STOP_MOTIVATION_FINAL_REBOOT;
        } else if (streq(arg_verb, "poweroff")) {
                cmd = RB_POWER_OFF;
                motivation = STOP_MOTIVATION_FINAL_POWEROFF;
        } else if (streq(arg_verb, "halt")) {
                cmd = RB_HALT_SYSTEM;
                motivation = STOP_MOTIVATION_FINAL_HALT;
        } else if (streq(arg_verb, "kexec")) {
                cmd = LINUX_REBOOT_CMD_KEXEC;
                motivation = STOP_MOTIVATION_FINAL_KEXEC;
        } else if (streq(arg_verb, "exit")) {
                cmd = RB_POWER_OFF; /* Only in containers, see redirect_verb(). We'll not actually call reboot() then. */
                motivation = STOP_MOTIVATION_FINAL_EXIT;
        } else {
                r = log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Unknown action '%s'.", arg_verb);
                goto error;
        }

        (void) cg_get_root_path(&cgroup);

        /* If the logging messages are going to KMSG, and if we are not running from a container, then try to
         * update the sysctl kernel.printk current value in order to see "info" messages; This current log
         * level is not updated if already big enough.
         */
        if (!in_container &&
            IN_SET(log_get_target(),
                   LOG_TARGET_AUTO,
                   LOG_TARGET_JOURNAL_OR_KMSG,
                   LOG_TARGET_SYSLOG_OR_KMSG,
                   LOG_TARGET_KMSG))
                bump_sysctl_printk_log_level(LOG_WARNING);

        init_watchdog();

        /* Lock us into memory. If the first mlockall call fails, don't attempt it again. */
        if (safe_mlockall(MCL_FUTURE|MCL_ONFAULT) >= 0)
                (void) mlockall(MCL_CURRENT);

        /* We need to make mounts private so that we can MS_MOVE in unmount_all(). Kernel does not allow
         * MS_MOVE when parent mountpoints have shared propagation. */
        if (mount(/* source= */ NULL, "/", /* filesystemtype= */ NULL, MS_REC|MS_PRIVATE, /* data= */ NULL) < 0)
                log_warning_errno(errno, "Failed to make mounts private, ignoring: %m");

        /* Synchronize everything that is not written to disk yet at this point already. This is a good idea so that
         * slow IO is processed here already and the final process killing spree is not impacted by processes
         * desperately trying to sync IO to disk within their timeout. Do not remove this sync, data corruption will
         * result. */
        if (!in_container)
                (void) sync_with_progress(-EBADF);

        disable_coredumps();
        (void) disable_binfmt();

        log_info("Sending SIGTERM to remaining processes...");
        broadcast_signal(SIGTERM, motivation, /* wait_for_exit= */ true, /* send_sighup= */ true, arg_timeout);

        log_info("Sending SIGKILL to remaining processes...");
        broadcast_signal(SIGKILL, _STOP_MOTIVATION_INVALID, /* wait_for_exit= */ true, /* send_sighup= */ false, arg_timeout);

        bool need_umount = !in_container, need_swapoff = !in_container, need_loop_detach = !in_container,
             need_dm_detach = !in_container, need_md_detach = !in_container,
             can_exitrd = !in_container && !in_initrd() && access("/run/initramfs/shutdown", X_OK) >= 0;

        /* Unmount all mountpoints, swaps, and loopback devices */
        for (bool last_try = false;;) {
                bool changed = false;

                (void) watchdog_ping();

                /* Let's trim the cgroup tree on each iteration so that we leave an empty cgroup tree around,
                 * so that container managers get a nice notify event when we are down */
                if (cgroup)
                        (void) cg_trim(cgroup, /* delete_root= */ false);

                if (need_umount) {
                        log_info("Unmounting file systems.");
                        r = umount_all(&changed, last_try);
                        if (r == 0) {
                                need_umount = false;
                                log_info("All filesystems unmounted.");
                        } else if (r > 0)
                                log_info("Not all file systems unmounted, %d left.", r);
                        else
                                log_error_errno(r, "Unable to unmount file systems: %m");
                }

                if (need_swapoff) {
                        log_info("Deactivating swaps.");
                        r = swapoff_all(&changed);
                        if (r == 0) {
                                need_swapoff = false;
                                log_info("All swaps deactivated.");
                        } else if (r > 0)
                                log_info("Not all swaps deactivated, %d left.", r);
                        else
                                log_error_errno(r, "Unable to deactivate swaps: %m");
                }

                if (need_loop_detach) {
                        log_info("Detaching loop devices.");
                        r = loopback_detach_all(&changed, last_try);
                        if (r == 0) {
                                need_loop_detach = false;
                                log_info("All loop devices detached.");
                        } else if (r > 0)
                                log_info("Not all loop devices detached, %d left.", r);
                        else
                                log_error_errno(r, "Unable to detach loop devices: %m");
                }

                if (need_md_detach) {
                        log_info("Stopping MD devices.");
                        r = md_detach_all(&changed, last_try);
                        if (r == 0) {
                                need_md_detach = false;
                                log_info("All MD devices stopped.");
                        } else if (r > 0)
                                log_info("Not all MD devices stopped, %d left.", r);
                        else
                                log_error_errno(r, "Unable to stop MD devices: %m");
                }

                if (need_dm_detach) {
                        log_info("Detaching DM devices.");
                        r = dm_detach_all(&changed, last_try);
                        if (r == 0) {
                                need_dm_detach = false;
                                log_info("All DM devices detached.");
                        } else if (r > 0)
                                log_info("Not all DM devices detached, %d left.", r);
                        else
                                log_error_errno(r, "Unable to detach DM devices: %m");
                }

                if (!need_umount && !need_swapoff && !need_loop_detach && !need_dm_detach
                            && !need_md_detach) {
                        log_info("All filesystems, swaps, loop devices, MD devices and DM devices detached.");
                        /* Yay, done */
                        break;
                }

                if (!changed && !last_try && !can_exitrd) {
                        /* There are things we cannot get rid of. Loop one more time in which we will log
                         * with higher priority to inform the user. Note that we don't need to do this if
                         * there is an exitrd to switch to, because that one is likely to get rid of the
                         * remaining mounts. If not, it will log about them. */
                        last_try = true;
                        continue;
                }

                /* If in this iteration we didn't manage to unmount/deactivate anything, we simply give up */
                if (!changed) {
                        log_info("Cannot finalize remaining%s%s%s%s%s continuing.",
                                 need_umount ? " file systems," : "",
                                 need_swapoff ? " swap devices," : "",
                                 need_loop_detach ? " loop devices," : "",
                                 need_dm_detach ? " DM devices," : "",
                                 need_md_detach ? " MD devices," : "");
                        break;
                }

                log_debug("Couldn't finalize remaining %s%s%s%s%s trying again.",
                          need_umount ? " file systems," : "",
                          need_swapoff ? " swap devices," : "",
                          need_loop_detach ? " loop devices," : "",
                          need_dm_detach ? " DM devices," : "",
                          need_md_detach ? " MD devices," : "");
        }

        /* We're done with the watchdog. Note that the watchdog is explicitly not stopped here. It remains
         * active to guard against any issues during the rest of the shutdown sequence. Note that we
         * explicitly close the device with disarm=false here, before releasing the rest of the watchdog
         * data. */
        watchdog_close(/* disarm= */ false);
        watchdog_free_device();

        const char *arguments[] = {
                NULL, /* Filled in by execute_directories(), when needed */
                arg_verb,
                NULL,
        };
        (void) execute_directories(
                        "system-shutdown",
                        dirs,
                        DEFAULT_TIMEOUT_USEC,
                        /* callbacks= */ NULL,
                        /* callback_args= */ NULL,
                        (char**) arguments,
                        /* envp= */ NULL,
                        EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);

        (void) rlimit_nofile_safe();

        if (can_exitrd) {
                r = switch_root_initramfs();
                if (r >= 0) {
                        argv[0] = (char*) "/shutdown";
                        argv[1] = arg_verb; /* Always the verb, see parse_argv(). It might have been redirected. */

                        (void) setsid();
                        /* Preserve a graphical splash retained across the exitrd handoff. */
                        (void) make_console_stdio(/* switch_to_text= */ false);

                        log_info("Successfully changed into root pivot.\n"
                                 "Entering exitrd...");

                        execv("/shutdown", argv);
                        r = -errno;

                        /* The exitrd could not take over. Make subsequent diagnostics visible again. */
                        (void) make_console_stdio(/* switch_to_text= */ true);
                        log_error_errno(r, "Failed to execute shutdown binary: %m");
                } else
                        log_error_errno(r, "Failed to switch root to \"/run/initramfs\": %m");
        }

        if (need_umount || need_swapoff || need_loop_detach || need_dm_detach || need_md_detach)
                log_error("Unable to finalize remaining%s%s%s%s%s ignoring.",
                          need_umount ? " file systems," : "",
                          need_swapoff ? " swap devices," : "",
                          need_loop_detach ? " loop devices," : "",
                          need_dm_detach ? " DM devices," : "",
                          need_md_detach ? " MD devices," : "");

        /* The kernel will automatically flush ATA disks and suchlike on reboot(), but the file systems need
         * to be sync'ed explicitly in advance. So let's do this here, but not needlessly slow down
         * containers. Note that we sync'ed things already once above, but we did some more work since then
         * which might have caused IO, hence let's do it once more. Do not remove this sync, data corruption
         * will result. */
        if (!in_container)
                (void) sync_with_progress(-EBADF);

        notify_supervisor();

        sleep_until_minimum_uptime();

        /* This is conceptually where shutdown is complete and only the final syscall to bring the machine
         * down is left, so record the late shutdown timestamp here. */
        dual_timestamp shutdown_late_finish;
        dual_timestamp_now(&shutdown_late_finish);
        (void) luo_serialization_add_shutdown_timestamps(&luo_serialization, &shutdown_late_start, &shutdown_late_finish);

        /* In a container, prefer exiting over reboot(RB_POWER_OFF/RB_HALT_SYSTEM) when shutting down, so
         * that our exit status is propagated to the container manager. (For reboots we stick to reboot(),
         * since that is how the container manager learns that a reboot was requested.) */
        if (in_container && IN_SET(cmd, RB_POWER_OFF, RB_HALT_SYSTEM)) {
                log_info("Exiting container.");
                return arg_exit_code;
        }

        switch (cmd) {

        case LINUX_REBOOT_CMD_KEXEC:
                /* Preserve fd stores via the kernel Live Update Orchestrator before kexec.
                 * The session fd must stay open until the kexec syscall. */
                (void) luo_preserve_fd_stores(luo_serialization, &luo_session_fd);

                log_info("Rebooting with kexec.");

                (void) kexec();

                /* If we are still running, then the kexec can't have worked, let's fall through */
                cmd = RB_AUTOBOOT;
                _fallthrough_;

        case RB_AUTOBOOT:
                (void) reboot_with_parameter(REBOOT_LOG);
                log_info("Rebooting.");
                break;

        case RB_POWER_OFF:
                log_info("Powering off.");
                break;

        case RB_HALT_SYSTEM:
                log_info("Halting system.");
                break;

        default:
                assert_not_reached();
        }

        (void) reboot(cmd);
        if (ERRNO_IS_PRIVILEGE(errno) && in_container) {
                /* If we are in a container, and we lacked CAP_SYS_BOOT just exit, this will kill our
                 * container for good. */
                log_info("Exiting container.");
                return arg_exit_code;
        }

        r = log_error_errno(errno, "Failed to invoke reboot(): %m");

error:
        /* Do not leave a graphical splash covering the fatal error before freezing. */
        (void) make_console_stdio(/* switch_to_text= */ true);

        if (r == 0)
                log_struct(LOG_EMERG,
                           LOG_MESSAGE("Non-shutdown operation requested, cannot operate."),
                           LOG_MESSAGE_ID(SD_MESSAGE_SHUTDOWN_ERROR_STR));
        else
                log_struct_errno(LOG_EMERG, r,
                                 LOG_MESSAGE("Critical error while doing system shutdown: %m"),
                                 LOG_MESSAGE_ID(SD_MESSAGE_SHUTDOWN_ERROR_STR));
        freeze();
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
