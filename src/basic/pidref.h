/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <signal.h>

#include "forward.h"

/* An embeddable structure carrying a reference to a process. Supposed to be used when tracking processes
 * continuously. This combines a PID, a modern Linux pidfd and the 64bit inode number of the pidfd into one
 * structure. Note that depending on kernel support the pidfd might not be initialized, and if it is
 * initialized then fd_id might still not be initialized (because the concept was added to the kernel much
 * later than pidfds themselves).
 *
 * There are three special states a PidRef can be in:
 *
 * 1. It can be *unset*. Use pidref_is_set() to detect this case. Most operations attempted on such a PidRef
 *    will fail with -ESRCH. Use PIDREF_NULL for initializing a PidRef in this state.
 *
 * 2. It can be marked as *automatic*. This is a special state indicating that a process reference is
 *    supposed to be derived automatically from the current context. This is used by the Varlink/JSON
 *    dispatcher as indication that a PidRef shall be derived from the connection peer, but might be
 *    otherwise used too. When marked *automatic* the PidRef will also be considered *unset*, hence most
 *    operations will fail with -ESRCH, as above.
 *
 * 3. It can be marked as *remote*. This is useful when deserializing a PidRef structure from an IPC message
 *    or similar, and it has been determined that the given PID definitely doesn't refer to a local
 *    process. In this case the PidRef logic will refrain from trying to acquire a pidfd for the
 *    process. Moreover, most operations will fail with -EREMOTE. Only PidRef structures that are not marked
 *    *unset* can be marked *remote*.
 *
 * A PidRef may also reference a *thread* rather than a process. In that case PIDREF_THREAD_MARKER is ORed
 * into the .pid field (i.e. the field carries the TID plus the marker), and the pidfd (if we have one) is
 * allocated with PIDFD_THREAD. Use pidref_is_thread() to detect this case, pidref_get_thread_id() to get
 * the TID, and pidref_get_pid_or_tid() to get the PID or TID without the marker, for use with kernel APIs
 * that accept either. Operations that make no sense on a thread fail with -EBADR when called for a thread
 * PidRef.
 */
typedef struct PidRef {
        pid_t pid;      /* > 0 if the PidRef is set, otherwise set to INT_MIN (PID_AUTOMATIC) if automatic
                         * mode is desired, or 0 otherwise. Has PIDREF_THREAD_MARKER set if this references
                         * a thread. */
        int fd;         /* only valid if pidfd are available in the kernel, and we manage to get an fd. If we
                         * know that the PID is not from the local machine we set this to -EREMOTE, otherwise
                         * we use -EBADF as indicator the fd is invalid. */
        uint64_t fd_id; /* the inode number of pidfd. only useful in kernel 6.9+ where pidfds live in
                           their own pidfs and each process comes with a unique inode number */
} PidRef;

#define PIDREF_NULL (PidRef) { .fd = -EBADF }

/* A special pidref value that we are using when a PID shall be automatically acquired from some surrounding
 * context, for example connection peer. Much like PIDREF_NULL it will be considered unset by
 * pidref_is_set(). */
#define PIDREF_AUTOMATIC (const PidRef) { .pid = (pid_t) INT_MIN, .fd = -EBADF }

/* Turns a pid_t into a PidRef structure on-the-fly *without* acquiring a pidfd for it. (As opposed to
 * pidref_set_pid() which does so *with* acquiring one, see below) */
#define PIDREF_MAKE_FROM_PID(x) (PidRef) { .pid = (x), .fd = -EBADF }

static inline bool pidref_is_set(const PidRef *pidref) {
        return pidref && pidref->pid > 0;
}

/* A bit set in the .pid field of a PidRef referencing a thread rather than a process. The kernel limits PIDs
 * and TIDs to PID_MAX_LIMIT (i.e. 2^22), hence this bit is never set in a real PID or TID. We use bit 30
 * (rather than bit 31) so that the .pid field of a thread PidRef remains positive, and hence pidref_is_set()
 * and similar checks continue to work. */
#define PIDREF_THREAD_MARKER ((pid_t) (INT32_C(1) << 30))

static inline bool pidref_is_thread(const PidRef *pidref) {
        return pidref_is_set(pidref) && FLAGS_SET(pidref->pid, PIDREF_THREAD_MARKER);
}

/* Returns the TID of a thread PidRef, -ESRCH if the PidRef is not set, and -EBADR if it references a process
 * rather than a thread. */
static inline pid_t pidref_get_thread_id(const PidRef *pidref) {
        if (!pidref_is_set(pidref))
                return -ESRCH;
        if (!pidref_is_thread(pidref))
                return -EBADR;

        return pidref->pid & ~PIDREF_THREAD_MARKER;
}

/* Returns the PID of a process PidRef or the TID of a thread PidRef, i.e. the .pid field with the thread
 * marker masked off. For use with APIs that accept either. Returns -ESRCH if the PidRef is not set. */
static inline pid_t pidref_get_pid_or_tid(const PidRef *pidref) {
        if (!pidref_is_set(pidref))
                return -ESRCH;

        return pidref->pid & ~PIDREF_THREAD_MARKER;
}

bool pidref_is_automatic(const PidRef *pidref);

static inline bool pidref_is_set_or_automatic(const PidRef *pidref) {
        return pidref_is_set(pidref) || pidref_is_automatic(pidref);
}

static inline bool pidref_is_remote(const PidRef *pidref) {
        /* If the fd is set to -EREMOTE we assume PidRef does not refer to a local PID, but on another
         * machine (and we just got the PidRef initialized due to deserialization of some RPC message) */
        return pidref_is_set(pidref) && pidref->fd == -EREMOTE;
}

int pidref_acquire_pidfd_id(PidRef *pidref);
bool pidref_equal(PidRef *a, PidRef *b);

typedef enum PidRefFlags {
        PIDREF_REFUSE_THREAD  = 1 << 0, /* Refuse to initialize a thread PidRef */
        PIDREF_REFUSE_PROCESS = 1 << 1, /* Refuse to initialize a process PidRef */
} PidRefFlags;

/* This turns a pid_t into a PidRef structure, and acquires a pidfd for it, if possible. (As opposed to
 * PIDREF_MAKE_FROM_PID() above, which does not acquire a pidfd.) Since a number by itself doesn't tell
 * whether it refers to a process or a thread, it is taken as PID and a process PidRef is initialized,
 * unless PIDREF_REFUSE_PROCESS is specified in flags, in which case it is taken as TID and a thread PidRef
 * is initialized. A zero PID refers to the calling process, or the calling thread if PIDREF_REFUSE_PROCESS
 * is specified. A PID with PIDREF_THREAD_MARKER set is refused with -ESRCH. */
int pidref_set_pid_full(PidRef *pidref, pid_t pid, PidRefFlags flags);
static inline int pidref_set_pid(PidRef *pidref, pid_t pid) {
        return pidref_set_pid_full(pidref, pid, PIDREF_REFUSE_THREAD);
}
int pidref_set_pidstr_full(PidRef *pidref, const char *pid, PidRefFlags flags);
static inline int pidref_set_pidstr(PidRef *pidref, const char *pid) {
        return pidref_set_pidstr_full(pidref, pid, PIDREF_REFUSE_THREAD);
}
int pidref_set_pid_and_pidfd_id(PidRef *pidref, pid_t pid, uint64_t pidfd_id);
/* These turn a pidfd into a PidRef: thread pidfds (i.e. those allocated with PIDFD_THREAD) into thread
 * PidRefs, and process pidfds into process PidRefs. Thread pidfds are refused with -EBADR if
 * PIDREF_REFUSE_THREAD is specified in flags, and process pidfds if PIDREF_REFUSE_PROCESS is specified. The
 * versions without the _full suffix refuse thread pidfds, so that thread pidfds received via IPC are not
 * silently turned into thread PidRefs by callers that expect a process. */
int pidref_set_pidfd_full(PidRef *pidref, int fd, PidRefFlags flags);
static inline int pidref_set_pidfd(PidRef *pidref, int fd) {
        return pidref_set_pidfd_full(pidref, fd, PIDREF_REFUSE_THREAD);
}
int pidref_set_pidfd_take_full(PidRef *pidref, int fd, PidRefFlags flags); /* takes ownership of the passed pidfd on success */
static inline int pidref_set_pidfd_take(PidRef *pidref, int fd) {
        return pidref_set_pidfd_take_full(pidref, fd, PIDREF_REFUSE_THREAD);
}
int pidref_set_pidfd_consume_full(PidRef *pidref, int fd, PidRefFlags flags); /* takes ownership of the passed pidfd in both success and failure */
static inline int pidref_set_pidfd_consume(PidRef *pidref, int fd) {
        return pidref_set_pidfd_consume_full(pidref, fd, PIDREF_REFUSE_THREAD);
}
int pidref_set_parent(PidRef *ret);
static inline int pidref_set_self(PidRef *pidref) {
        return pidref_set_pid(pidref, /* pid= */ 0);
}

bool pidref_is_self(PidRef *pidref);

void pidref_done(PidRef *pidref);
PidRef* pidref_free(PidRef *pidref);
void pidref_array_free(PidRef *array, size_t n);
DEFINE_TRIVIAL_CLEANUP_FUNC(PidRef*, pidref_free);

int pidref_copy(const PidRef *pidref, PidRef *ret);
int pidref_dup(const PidRef *pidref, PidRef **ret);

int pidref_new_from_pid(pid_t pid, PidRef **ret);

int pidref_kill(const PidRef *pidref, int sig);
int pidref_kill_and_sigcont(const PidRef *pidref, int sig);
int pidref_sigqueue(const PidRef *pidref, int sig, int value);

int pidref_wait_for_terminate_full(PidRef *pidref, usec_t timeout, siginfo_t *ret_si);
static inline int pidref_wait_for_terminate(PidRef *pidref, siginfo_t *ret_si) {
        return pidref_wait_for_terminate_full(pidref, USEC_INFINITY, ret_si);
}

static inline void pidref_done_sigterm_wait(PidRef *pidref) {
        if (!pidref_is_set(pidref))
                return;

        (void) pidref_kill(pidref, SIGTERM);
        (void) pidref_wait_for_terminate(pidref, /* ret_si= */ NULL);
        pidref_done(pidref);
}

static inline void pidref_done_sigkill_wait(PidRef *pidref) {
        if (!pidref_is_set(pidref))
                return;

        (void) pidref_kill(pidref, SIGKILL);
        (void) pidref_wait_for_terminate(pidref, /* ret_si= */ NULL);
        pidref_done(pidref);
}

static inline void pidref_done_sigkill_nowait(PidRef *pidref) {
        if (!pidref_is_set(pidref))
                return;

        (void) pidref_kill(pidref, SIGKILL);
        pidref_done(pidref);
}

int pidref_verify(const PidRef *pidref);

/* Returns the thread group ID, i.e. the PID of the process the referenced process or thread belongs to. For
 * a process PidRef this is the PID itself, unless the PidRef was initialized from a TID of a thread other
 * than the main thread without a pidfd, which the kernel would have refused. Returns -ESRCH if the process or
 * thread is gone. */
int pidref_get_tgid(const PidRef *pidref, pid_t *ret);

#define TAKE_PIDREF(p) TAKE_GENERIC((p), PidRef, PIDREF_NULL)

struct siphash;
void pidref_hash_func(const PidRef *pidref, struct siphash *state);
int pidref_compare_func(const PidRef *a, const PidRef *b);

extern const struct hash_ops pidref_hash_ops;
extern const struct hash_ops pidref_hash_ops_free; /* Has destructor call for pidref_free(), i.e. expects heap allocated PidRef as keys */
