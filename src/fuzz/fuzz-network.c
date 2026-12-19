/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "errno-util.h"
#include "format-util.h"
#include "fuzz-network.h"
#include "process-util.h"
#include "tests.h"

#if defined(__x86_64__)
#  define FUZZ_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#  define FUZZ_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__aarch64__)
#  define FUZZ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

#if defined(FUZZ_AUDIT_ARCH) && defined(__NR_socket)
_noreturn_ static void fuzz_network_violation(int sig, siginfo_t *si, void *ctx) {
        /* Fuzzers must feed input via buffers, pipes or AF_UNIX sockets instead. Only async-signal-safe
         * calls here. abort() makes the sanitizers report a crash with a stack trace. */
        const char *msg = "fuzz: a fuzz target tried to create a non-AF_UNIX socket\n";

        (void) write(STDERR_FILENO, msg, strlen(msg));
        abort();
}
#endif

/* Installs a seccomp filter in all threads (under systemd-nspawn only in this one): socket() and
 * socketpair() with an address family other than AF_UNIX crash the fuzzer, and io_uring_setup() fails, as
 * io_uring can create sockets too.
 *
 * Only native syscalls are checked. In i386 builds, the sanitizers run llvm-symbolizer, an x86-64 binary
 * that inherits the filter and must keep working. On i386, glibc uses socketcall(2), whose arguments
 * seccomp cannot see, so only direct calls are caught. On architectures other than x86-64, i386 and
 * aarch64, this does nothing.
 *
 * Fuzzers of code that uses netlink or network sockets call this first. It is only a backstop: they must
 * still keep that code away from real sockets. */
void fuzz_forbid_network(void) {
        static bool installed = false;

        if (installed)
                return;

#if defined(FUZZ_AUDIT_ARCH) && defined(__NR_socket)
        struct sock_filter filter[] = {
                /* 0 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
                /* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FUZZ_AUDIT_ARCH, 1, 0),
                /* 2 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
                /* 3 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                /* 4 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 4, 0),
                /* 5 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 3, 0),
                /* 6 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 1, 0),
                /* 7 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
                /* 8 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
                /* 9 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
                /* 10 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 1, 0),
                /* 11 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
                /* 12 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {
                .len = ELEMENTSOF(filter),
                .filter = filter,
        };
        struct sigaction sa = {
                .sa_sigaction = fuzz_network_violation,
                .sa_flags = SA_SIGINFO,
        };

        ASSERT_OK_ERRNO(sigaction(SIGSYS, &sa, NULL));
        ASSERT_OK_ERRNO(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        long r = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
        if (r < 0 && errno == EPERM)
                /* systemd-nspawn denies seccomp(2), but allows prctl(), which only filters this thread and
                 * the threads it creates later */
                r = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
        if (r < 0)
                /* Kernel without CONFIG_SECCOMP_FILTER, or qemu-user, which refuses seccomp. The filter is
                 * only a backstop, the fuzzer must not reach the network either way. */
                ASSERT_TRUE(IN_SET(errno, EINVAL, ENOSYS));
        else
                /* Otherwise the ID of a thread that the filter could not be applied to */
                ASSERT_EQ(r, 0L);
#endif

        installed = true;
}

/* Binds fd, an AF_UNIX datagram socket, to an address that reads as a netlink address with the given
 * port ID and multicast groups. Fuzzers send data from fd to code that expects it on a netlink socket
 * and checks the sender, e.g. that it is the kernel (port ID 0).
 *
 * nl_pad overlaps the first bytes of sun_path and is zero, so the address is abstract. */
int fuzz_bind_netlink_address(int fd, uint32_t nl_pid, uint32_t nl_groups) {
        static unsigned counter = 0;
        struct {
                struct sockaddr_nl nl;
                char unique[sizeof(struct sockaddr_un) - sizeof(struct sockaddr_nl)];
        } address = {
                .nl.nl_family = AF_UNIX,
                .nl.nl_pid = nl_pid,
                .nl.nl_groups = nl_groups,
        };
        int n;

        n = snprintf(address.unique, sizeof(address.unique),
                "fuzz/" PID_FMT "/%u", getpid_cached(), counter++);
        assert(n > 0 && (size_t) n < sizeof(address.unique));

        return RET_NERRNO(bind(fd, (const struct sockaddr*) &address, sizeof(address.nl) + n));
}
