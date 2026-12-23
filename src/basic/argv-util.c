/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/prctl.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "argv-util.h"
#include "extract-word.h"
#include "fileio.h"
#include "log.h"
#include "memory-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "process-util.h"
#include "string-util.h"
#include "strxcpyx.h"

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

        /* Don't race another thread changing the program break. */
        r = get_process_threads(/* pid= */ 0);
        if (r < 0)
                return r;
        if (r != 1)
                return -EBUSY;

        r = read_full_virtual_file("/proc/self/stat", &line, /* ret_size= */ NULL);
        if (r < 0)
                return r;

        /* Skip pid and comm, which may contain spaces, parentheses and newlines. Field numbers
         * follow proc_pid_stat(5). */
        const char *p = strrchr(line, ')');
        if (!p)
                return -EIO;
        p++;

        for (size_t i = 3; i < ELEMENTSOF(fields); i++) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&p, &word, /* separators= */ NULL, EXTRACT_RETAIN_ESCAPE);
                if (r < 0)
                        return r;
                if (r == 0)
                        return -EIO;

                if (!fields[i])
                        continue;

                uint64_t v;
                r = safe_atou64(word, &v);
                if (r < 0)
                        return r;
                *fields[i] = v;
        }

        /* Query the kernel rather than libc's cached break, and don't allocate between the two calls.
         * Only -1 signals a syscall() error: on 32-bit systems a valid address may be negative as a long. */
        long b = syscall(SYS_brk, 0UL);
        if (b == -1)
                return -errno;
        map.brk = (unsigned long) b;

        r = prctl_safe(PR_SET_MM, PR_SET_MM_MAP, PTR_TO_ULONG(&map), sizeof(map), 0);
        if (r != -EINVAL || sizeof(map.auxv) != 4)
                return r;

        /* PR_SET_MM_MAP has no compat handler. A 64-bit kernel expects a wider auxv pointer and reads our
         * exe_fd as auxv_size. PR_SET_MM_MAP_SIZE can't distinguish the two layouts when tail padding
         * makes the 32-bit structure as large as the 64-bit one (e.g. armv7 on arm64). */
        struct {
                uint8_t addresses[offsetof(struct prctl_mm_map, auxv)];
                uint64_t auxv;
                uint32_t auxv_size;
                uint32_t exe_fd;
        } map64 = {
                /* Ignored with zero auxv_size. Make the 32-bit auxv_size invalid so a 32-bit kernel
                 * cannot interpret the following zero as exe_fd. */
                .auxv = UINT64_MAX,
                .exe_fd = UINT32_MAX,
        };

        assert_cc(offsetof(struct prctl_mm_map, auxv) == 88);
        assert_cc(voffsetof(map64, auxv) == 88);
        assert_cc(voffsetof(map64, auxv_size) == 96);
        assert_cc(voffsetof(map64, exe_fd) == 100);
        assert_cc(sizeof(map64) == 104);

        memcpy(map64.addresses, &map, sizeof(map64.addresses));

        return prctl_safe(PR_SET_MM, PR_SET_MM_MAP, PTR_TO_ULONG(&map64), sizeof(map64), 0);
}

static int update_argv(const char name[], size_t l) {
        static char *mm = NULL;
        static size_t mm_size = 0, mm_len = 0;
        char *nn = mm;
        size_t nn_size = mm_size;
        int r;

        assert(name);
        assert(l < SIZE_MAX);

        if (mm_size < l+1) {
                nn_size = PAGE_ALIGN(l+1);
                if (nn_size == SIZE_MAX) {
                        r = -EINVAL;
                        goto fail;
                }

                nn = mmap(NULL, nn_size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
                if (nn == MAP_FAILED) {
                        r = -errno;
                        goto fail;
                }
        }

        /* Clear the old title's tail while it is still visible in /proc/self/cmdline. */
        strncpy_exact(nn, name, MAX(l, mm_len) + 1);
        if (nn == mm && l == mm_len)
                return 0;

        /* Unlike PR_SET_MM_ARG_END, PR_SET_MM_MAP doesn't require CAP_SYS_RESOURCE. */
        r = move_argv(nn, l + 1);
        if (r < 0) {
                if (nn != mm)
                        munmap_safe(nn, nn_size);
                goto fail;
        }

        if (nn != mm) {
                munmap_safe(mm, mm_size);
                mm = nn;
                mm_size = nn_size;
        }
        mm_len = l;
        return 0;

fail:
        /* After the first successful move, the kernel no longer looks at the original argv[]. */
        if (mm)
                strnscpy(mm, mm_len + 1, name, l);

        return log_debug_errno(r, "Failed to update argument range, falling back to overwriting in place: %m");
}

int rename_process_full(const char *comm, const char *invocation) {
        bool truncated = false;
        int r;

        /* This is a like a poor man's setproctitle(). It changes the comm field by the name specified by
         * 'comm', and changes argv[0] and the glibc's internally used names of the process
         * (program_invocation_name and program_invocation_short_name) by the name specified by 'invocation'.
         * For the first one a limit of 16 chars applies; to the second one in many cases one of 10 (i.e.
         * length of "/sbin/init") — however with PR_SET_MM_MAP it is unbounded; to the third one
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
                strncpy_exact(program_invocation_name, invocation, k);
                if (l > k)
                        truncated = true;

                /* Also update the short name. */
                char *p = strrchr(program_invocation_name, '/');
                program_invocation_short_name = p ? p + 1 : program_invocation_name;
        }

        /* Third step, replace the kernel's argument range so /proc/self/cmdline contains the full title
         * without trailing empty arguments. */
        (void) update_argv(invocation, l);

        /* Fourth step: in all cases we'll also update the original argv[], so that our own code gets it right too if
         * it still looks here */
        if (saved_argc > 0) {
                if (saved_argv[0]) {
                        size_t k;

                        k = strlen(saved_argv[0]);
                        strncpy_exact(saved_argv[0], invocation, k);
                        if (l > k)
                                truncated = true;
                }

                for (int i = 1; i < saved_argc && saved_argv[i]; i++)
                        string_erase(saved_argv[i]);
        }

        return !truncated;
}
