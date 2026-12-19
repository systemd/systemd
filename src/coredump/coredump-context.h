/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "coredump-forward.h"
#include "iovec-wrapper.h"
#include "pidref.h"

typedef enum MetadataField {
        /* We use these as array indexes for our process metadata cache.
         *
         * The first indices of the cache stores the same metadata as the ones passed by the kernel via
         * argv[], i.e. the strings specified in our pattern defined in /proc/sys/kernel/core_pattern,
         * see core(5). */

        META_ARGV_PID,          /* %P: as seen in the initial pid namespace */
        META_ARGV_UID,          /* %u: as seen in the initial user namespace */
        META_ARGV_GID,          /* %g: as seen in the initial user namespace */
        META_ARGV_SIGNAL,       /* %s: number of signal causing dump */
        META_ARGV_TIMESTAMP,    /* %t: time of dump, expressed as seconds since the Epoch (we expand this to μs granularity) */
        META_ARGV_RLIMIT,       /* %c: core file size soft resource limit */
        _META_ARGV_REQUIRED,
        /* The fields below were added to kernel/core_pattern at later points, so they might be missing. */
        META_ARGV_HOSTNAME = _META_ARGV_REQUIRED,  /* %h: hostname */
        META_ARGV_DUMPABLE,     /* %d: as set by the kernel */
        META_ARGV_PIDFD,        /* %F: pidfd of the process, since v6.16 */
        META_ARGV_TID,          /* %I: TID of the crashing thread, as seen in the initial pid namespace */
        /* If new fields are added, they should be added here, to maintain compatibility
         * with callers which don't know about the new fields. */
        _META_ARGV_MAX,

        /* The following indexes are cached for a couple of special fields we use (and
         * thereby need to be retrieved quickly) for naming coredump files, and attaching
         * xattrs. Unlike the previous ones they are retrieved from the runtime
         * environment. */

        META_COMM = _META_ARGV_MAX,

        /* The rest are similar to the previous ones except that we won't fail if one of
         * them is missing in a message sent over the socket. */

        META_EXE,
        META_UNIT,
        META_PROC_AUXV,
        META_THREAD_NAME,
        META_CODE, /* code of signal causing dump (eg: 2 for SEGV_ACCERR). Since v7.1. */
        _META_MAX,
        _META_INVALID = -EINVAL,
} MetadataField;

struct CoredumpContext {
        PidRef pidref;     /* META_ARGV_PID and META_ARGV_PIDFD */
        uid_t uid;         /* META_ARGV_UID */
        gid_t gid;         /* META_ARGV_GID */
        int signo;         /* META_ARGV_SIGNAL */
        int code;          /* META_CODE */
        usec_t timestamp;  /* META_ARGV_TIMESTAMP */
        uint64_t rlimit;   /* META_ARGV_RLIMIT */
        char *hostname;    /* META_ARGV_HOSTNAME */
        unsigned dumpable; /* META_ARGV_DUMPABLE */
        PidRef tidref;     /* META_ARGV_TID */
        char *comm;        /* META_COMM */
        char *exe;         /* META_EXE */
        char *unit;        /* META_UNIT */
        char *auxv;        /* META_PROC_AUXV */
        size_t auxv_size;  /* META_PROC_AUXV */
        char *thread_name; /* META_THREAD_NAME */
        bool got_pidfd;    /* META_ARGV_PIDFD */
        int got_code;      /* META_CODE, tristate */
        bool same_pidns;
        bool forwarded;
        bool records;      /* input_fd carries COREDUMP_RECORDS with COREDUMP_SPARSE instead of a byte stream */
        int input_fd;
        int mount_tree_fd;
        struct iovec_wrapper iovw;
        int credentials_safe; /* tristate, determined locally by coredump_context_check_credentials() */
};

#define COREDUMP_CONTEXT_NULL                   \
        (CoredumpContext) {                     \
                .pidref = PIDREF_NULL,          \
                .uid = UID_INVALID,             \
                .gid = GID_INVALID,             \
                .tidref = PIDREF_NULL,          \
                .got_code = -1,                 \
                .mount_tree_fd = -EBADF,        \
                .input_fd = -EBADF,             \
                .credentials_safe = -1,         \
        }

void coredump_context_done(CoredumpContext *context);
bool coredump_context_is_pid1(CoredumpContext *context);
bool coredump_context_is_journald(CoredumpContext *context);
int coredump_context_build_iovw(CoredumpContext *context);
int coredump_context_parse_iovw(CoredumpContext *context);
int coredump_context_parse_from_argv(CoredumpContext *context, int argc, char **argv);
int coredump_context_parse_from_peer(CoredumpContext *context);
bool coredump_context_check_credentials(CoredumpContext *context);
