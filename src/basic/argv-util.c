/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/prctl.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "argv-util.h"
#include "capability-util.h"
#include "fileio.h"
#include "log.h"
#include "memory-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "process-util.h"
#include "string-util.h"

int saved_argc = 0;
char **saved_argv = NULL;

void save_argc_argv(int argc, char **argv) {
        /* Protect against CVE-2021-4034 style attacks */
        assert_se(argc > 0);
        assert_se(argv);
        assert_se(argv[0]);

        saved_argc = argc;
        saved_argv = argv;
}

bool invoked_as(char *argv[], const char *token) {
        const char *progname = empty_to_null(secure_getenv("SYSTEMD_INVOKED_AS"));

        if (!progname && argv)
                progname = argv[0];

        if (isempty(progname) || isempty(token))
                return false;

        return strstr(last_path_component(progname), token);
}

bool invoked_by_systemd(void) {
        static int cached = -1;
        int r;

        if (cached >= 0)
                return cached;

        /* If the process is directly executed by PID1 (e.g. ExecStart= or generator), systemd-importd,
         * or systemd-homed, then $SYSTEMD_EXEC_PID= is set, and read the command line. */
        const char *e = getenv("SYSTEMD_EXEC_PID");
        if (!e)
                return (cached = false);

        if (streq(e, "*"))
                /* For testing. */
                return (cached = true);

        pid_t p;
        r = parse_pid(e, &p);
        if (r < 0) {
                /* We know that systemd sets the variable correctly. Something else must have set it. */
                log_debug_errno(r, "Failed to parse \"SYSTEMD_EXEC_PID=%s\", ignoring: %m", e);
                return (cached = false);
        }

        cached = getpid_cached() == p;
        return cached;
}

static int move_argv(const char *name, size_t size) {
        _cleanup_free_ char *line = NULL;
        int r;

        /* Changing ARG_START and ARG_END separately lets /proc/PID/cmdline readers see unrelated memory
         * between the two argument areas. PR_SET_MM_MAP changes both bounds atomically, but requires
         * us to supply the other memory layout fields too. */
        struct prctl_mm_map map = {
                .arg_start = PTR_TO_UINT64(name),
                .arg_end = PTR_TO_UINT64(name + size),
                .exe_fd = UINT32_MAX,
        };
        typeof(map.start_code) *const fields[] = {
                [26] = &map.start_code,
                [27] = &map.end_code,
                [28] = &map.start_stack,
                [45] = &map.start_data,
                [46] = &map.end_data,
                [47] = &map.start_brk,
                [50] = &map.env_start,
                [51] = &map.env_end,
        };

        r = read_full_virtual_file("/proc/self/stat", &line, /* ret_size= */ NULL);
        if (r < 0)
                return r;

        /* Skip pid and comm, which may contain spaces, parentheses and newlines. Field numbers
         * follow proc_pid_stat(5). */
        char *p = strrchr(line, ')');
        if (!p)
                return -EIO;

        for (size_t i = 3; i < ELEMENTSOF(fields); i++) {
                char *word = skip_leading_chars(p + 1, WHITESPACE);
                p = strpbrk(word, WHITESPACE);
                if (!p)
                        return -EIO;
                *p = 0;

                /* Don't race another thread changing the program break. */
                if (i == 20 && !streq(word, "1")) /* num_threads */
                        return -EBUSY;

                if (!fields[i])
                        continue;

                uint64_t v;
                r = safe_atou64(word, &v);
                if (r < 0)
                        return r;
                *fields[i] = v;
        }

        /* Query the kernel rather than libc's cached break, and don't allocate between the two calls. */
        long b = syscall(SYS_brk, 0UL);
        if (b == -1)
                return -errno;
        map.brk = (unsigned long) b;

        return prctl_safe(PR_SET_MM, PR_SET_MM_MAP, PTR_TO_ULONG(&map), sizeof(map), 0);
}

static int update_argv(const char name[], size_t l) {
        static int can_do = -1;
        int r;

        assert(name);
        assert(l < SIZE_MAX);

        if (can_do == 0)
                return 0;
        can_do = false; /* We'll set it to true only if the whole process works */

        /* We need CAP_SYS_RESOURCE to adjust ARG_END on subsequent renames. */
        r = have_effective_cap(CAP_SYS_RESOURCE);
        if (r < 0)
                return log_debug_errno(r, "Failed to check if we have enough privileges: %m");
        if (r == 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM),
                                       "Skipping PR_SET_MM, as we don't have privileges.");

        static size_t mm_size = 0;
        static char *mm = NULL;

        if (mm_size < l+1) {
                size_t nn_size;
                char *nn;

                nn_size = PAGE_ALIGN(l+1);
                if (nn_size >= SIZE_MAX)
                        return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "The requested argument is too long.");

                nn = mmap(NULL, nn_size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
                if (nn == MAP_FAILED)
                        return log_debug_errno(errno, "mmap() failed: %m");

                strncpy(nn, name, nn_size);

                r = move_argv(nn, l + 1);
                if (r < 0) {
                        munmap_safe(nn, nn_size);
                        return log_debug_errno(r, "Failed to move argument range, falling back to overwriting argv[]: %m");
                }

                munmap_safe(mm, mm_size);

                mm = nn;
                mm_size = nn_size;
        } else {
                strncpy(mm, name, mm_size);

                /* Update the end pointer, continuing regardless of any failure. */
                r = prctl_safe(PR_SET_MM, PR_SET_MM_ARG_END, (unsigned long) mm + l + 1, 0, 0);
                if (r < 0)
                        log_debug_errno(r, "PR_SET_MM_ARG_END failed, proceeding without: %m");
        }

        can_do = true;
        return 0;
}

int rename_process_full(const char *comm, const char *invocation) {
        bool truncated = false;
        int r;

        /* This is a like a poor man's setproctitle(). It changes the comm field by the name specified by
         * 'comm', and changes argv[0] and the glibc's internally used names of the process
         * (program_invocation_name and program_invocation_short_name) by the name specified by 'invocation'.
         * For the first one a limit of 16 chars applies; to the second one in many cases one of 10 (i.e.
         * length of "/sbin/init") — however with CAP_SYS_RESOURCE and PR_SET_MM_MAP it is unbounded; to the third one
         * 7 (i.e. the length of "systemd". If you pass a longer string it will likely be truncated.
         *
         * Returns 0 if a name was set but truncated, > 0 if it was set but not truncated. */

        if (isempty(comm))
                return -EINVAL; /* let's not confuse users unnecessarily with an empty name */

        if (!is_main_thread())
                return -EPERM; /* Let's not allow setting the process name from other threads than the main one, as we
                                * cache things without locking, and we make assumptions that PR_SET_NAME sets the
                                * process name that isn't correct on any other threads */

        size_t l = strlen(comm);

        /* First step, change the comm field. The main thread's comm is identical to the process comm. This means we
         * can use PR_SET_NAME, which sets the thread name for the calling thread. */
        r = proc_set_comm(comm);
        if (r < 0)
                log_debug_errno(r, "PR_SET_NAME failed: %m");
        if (l >= TASK_COMM_LEN) /* Linux userspace process names can be 15 chars at max */
                truncated = true;

        /* If nothing specified, fall back to comm. */
        if (isempty(invocation))
                invocation = comm;

        l = strlen(invocation);

        /* Second step, change glibc's ID of the process name. */
        if (program_invocation_name) {
                size_t k;

                k = strlen(program_invocation_name);
                strncpy(program_invocation_name, invocation, k);
                if (l > k)
                        truncated = true;

                /* Also update the short name. */
                char *p = strrchr(program_invocation_name, '/');
                program_invocation_short_name = p ? p + 1 : program_invocation_name;
        }

        /* Third step, completely replace the argv[] array the kernel maintains for us. This requires privileges, but
         * has the advantage that the argv[] array is exactly what we want it to be, and not filled up with zeros at
         * the end. This is the best option for changing /proc/self/cmdline. */
        (void) update_argv(invocation, l);

        /* Fourth step: in all cases we'll also update the original argv[], so that our own code gets it right too if
         * it still looks here */
        if (saved_argc > 0) {
                if (saved_argv[0]) {
                        size_t k;

                        k = strlen(saved_argv[0]);
                        strncpy(saved_argv[0], invocation, k);
                        if (l > k)
                                truncated = true;
                }

                for (int i = 1; i < saved_argc; i++) {
                        if (!saved_argv[i])
                                break;

                        memzero(saved_argv[i], strlen(saved_argv[i]));
                }
        }

        return !truncated;
}
