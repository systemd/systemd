/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/magic.h>
#include <threads.h>
#include <unistd.h>

#include "sd-messages.h"

#include "alloc-util.h"
#include "chase.h"
#include "errno-util.h"
#include "escape.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "log.h"
#include "mountpoint-util.h"
#include "path-util.h"
#include "random-util.h"
#include "siphash24.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "user-util.h"

/* Flags that prevent us from taking any of the early shortcuts: either they change the path resolution
 * semantics (e.g. CHASE_NONEXISTENT, CHASE_PARENT, CHASE_STEP) or ask for per-component validation that a
 * single open() cannot provide (e.g. CHASE_SAFE, CHASE_NO_AUTOFS, CHASE_PROHIBIT_SYMLINKS).
 *
 * CHASE_NO_SYNC is included here because the shortcut paths use fstat(). Since fstat() cannot pass
 * AT_STATX_DONT_SYNC, it would still synchronize with the server and potentially block. By forcing the
 * slow path, we guarantee that chase_statx() is used, where the flag is honored.
 *
 * Notably, the following are *not* listed here:
 *   - CHASE_TRIGGER_AUTOFS: plain open() already triggers automounts, and O_PATH shortcuts can use
 *     XO_TRIGGER_AUTOMOUNT to tell xopenat_full() to use open_tree() instead.
 *   - CHASE_MUST_BE_{DIRECTORY,REGULAR,SOCKET}: xopenat_full() can enforce these via O_DIRECTORY,
 *     XO_REGULAR and XO_SOCKET. Shortcut callers that don't go through xopenat_full() (stat/access
 *     paths) must include CHASE_MUST_BE_ANY in their local mask to still bail on these. */
#define CHASE_NO_SHORTCUT_MASK                          \
        (CHASE_NONEXISTENT |                            \
         CHASE_NO_AUTOFS |                              \
         CHASE_SAFE |                                   \
         CHASE_STEP |                                   \
         CHASE_PROHIBIT_SYMLINKS |                      \
         CHASE_PARENT |                                 \
         CHASE_MKDIR_0755 |                             \
         CHASE_MKDIR_0700 |                             \
         CHASE_MKDIR_LABEL |                            \
         CHASE_MAX_MODE |                               \
         CHASE_NO_SYNC |                                \
         CHASE_MUST_BE_REGULAR_FS)

#define CHASE_MUST_BE_ANY \
        (CHASE_MUST_BE_DIRECTORY|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET|CHASE_MUST_BE_REGULAR_FS)

/* How many fds to the directories we came from to keep at most, see ChaseLevel */
#define CHASE_LEVEL_FDS_MAX 64U

static mode_t chase_mkdir_flags_to_mode(ChaseFlags flags) {
        /* Returns the access mode to create missing directories with, or 0 if we shall not create any */

        assert(!FLAGS_SET(flags, CHASE_MKDIR_0755|CHASE_MKDIR_0700));

        if (FLAGS_SET(flags, CHASE_MKDIR_0755))
                return 0755;
        if (FLAGS_SET(flags, CHASE_MKDIR_0700))
                return 0700;

        return 0;
}

static int chase_statx(int fd, ChaseFlags chase_flags, struct statx *ret) {
        int statx_flags = 0;

        /* Querying fresh attributes of a mount point root on a network file system (e.g. NFS) makes
         * the kernel revalidate them with the server, which blocks if the server is unreachable.
         * Hence, don't force a sync with the server if the caller explicitly asked us not to. */
        if (FLAGS_SET(chase_flags, CHASE_NO_SYNC))
                statx_flags |= AT_STATX_DONT_SYNC;

        return xstatx_full(fd,
                        /* path= */ NULL,
                        statx_flags,
                        XSTATX_MNT_ID_BEST,
                        STATX_TYPE|STATX_MODE|STATX_UID|STATX_INO,
                        /* optional_mask= */ 0,
                        /* mandatory_attributes= */ 0,
                        ret);
}

static bool chase_trailing_slash(const char *path) {
        return !isempty(path) && ENDSWITH_SET(path, "/", "/.");
}

static bool chase_nofollow_trailing_slash(const char *path, ChaseFlags flags) {
        /* The kernel follows a symlink that is the last component of a path ending in a slash, even with
         * O_NOFOLLOW or AT_SYMLINK_NOFOLLOW. We don't, hence such lookups can't take the shortcuts. */
        return FLAGS_SET(flags, CHASE_NOFOLLOW) && chase_trailing_slash(path);
}

static int chase_open_check_directory(ChaseFlags chase_flags, int open_flags, int conflict_error) {
        /* Like open(), a trailing slash requires a directory, which can't be created as a regular file. */
        if (chase_flags & (CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET))
                return conflict_error;
        if (FLAGS_SET(open_flags, O_CREAT) && !FLAGS_SET(open_flags, O_DIRECTORY))
                return -EISDIR;

        return 0;
}

static bool chase_strip_trailing_slash(char *p) {
        char *e;

        assert(p);

        /* chase_and_open*() pass CHASE_TRAIL_SLASH with CHASE_PARENT, which leaves the last component to
         * them, to learn whether it has to be a directory: because the path ends in a slash, or the target
         * of a symlink it ends in does. */
        e = endswith(p, "/");
        if (!e || e == p)
                return false;

        *e = 0;
        return true;
}

static int chase_unlinkat(int dir_fd, const char *name, int unlink_flags, const char *path) {
        int r;

        assert(name);

        /* With CHASE_PARENT chaseat() leaves the last component to us. Like unlink() and rmdir(), refuse to
         * remove anything named with a trailing slash that isn't a directory, and refuse "." */
        if (chase_trailing_slash(path)) {
                if (FLAGS_SET(unlink_flags, AT_REMOVEDIR)) {
                        /* rmdir() refuses "." as the last component, also when followed by slashes */
                        const char *e = path + strlen(path);
                        while (e > path && e[-1] == '/')
                                e--;
                        if (e - path >= 2 && e[-1] == '.' && e[-2] == '/')
                                return -EINVAL;
                } else {
                        r = is_dir_at(dir_fd, name, /* follow= */ false);
                        if (r < 0)
                                return r;

                        return r > 0 ? -EISDIR : -ENOTDIR;
                }
        }

        return RET_NERRNO(unlinkat(dir_fd, name, unlink_flags));
}

static int chase_openat2(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags) {
        /* Open the target of a chase operation via openat2(), translating the relevant ChaseFlags into
         * RESOLVE_* and O_* flags and verifying MUST_BE_REGULAR/SOCKET via fstat after the open. Returns
         * -EOPNOTSUPP when openat2() is unavailable (older kernels) or blocked by a seccomp filter
         * (notably systemd's own filter, which returns ENOSYS to force programs onto the openat()
         * fallback path) — the verdict is cached so subsequent calls in the same process skip the syscall
         * entirely. */

        static bool can_openat2 = true;
        int r;

        assert(path);
        assert(wildcard_fd_is_valid(dir_fd));

        if (!can_openat2)
                return -EOPNOTSUPP;

        /* openat2() can handle everything the regular shortcut handles, plus a real root boundary (via
         * RESOLVE_IN_ROOT), CHASE_PROHIBIT_SYMLINKS (via RESOLVE_NO_SYMLINKS), and CHASE_MUST_BE_REGULAR_FS.
         * It cannot model the other CHASE_NO_SHORTCUT flags, cannot trigger automounts on O_PATH fds, and
         * RESOLVE_IN_ROOT requires the dirfd to be the root. Bail out so the caller falls back to the
         * regular chase loop. */
        if ((chase_flags & (CHASE_NO_SHORTCUT_MASK & ~(CHASE_PROHIBIT_SYMLINKS|CHASE_MUST_BE_REGULAR_FS))) != 0)
                return -EOPNOTSUPP;
        if (FLAGS_SET(chase_flags, CHASE_TRIGGER_AUTOFS))
                return -EOPNOTSUPP;
        if (root_fd != XAT_FDROOT && root_fd != dir_fd)
                return -EOPNOTSUPP;

        _cleanup_close_ int dir_fd_local = -EBADF;
        if (dir_fd == XAT_FDROOT) {
                if (path_is_absolute(path))
                        dir_fd = AT_FDCWD;
                else {
                        dir_fd_local = xopenat(AT_FDCWD, "/", O_DIRECTORY|O_PATH);
                        if (dir_fd_local < 0)
                                return dir_fd_local;
                        dir_fd = dir_fd_local;
                }
        }

        struct open_how how = {
                .flags = O_PATH|O_CLOEXEC,
        };
        if (FLAGS_SET(chase_flags, CHASE_NOFOLLOW))
                how.flags |= O_NOFOLLOW;
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_DIRECTORY))
                how.flags |= O_DIRECTORY;
        if (root_fd != XAT_FDROOT)
                how.resolve |= RESOLVE_IN_ROOT;
        if (FLAGS_SET(chase_flags, CHASE_PROHIBIT_SYMLINKS))
                how.resolve |= RESOLVE_NO_SYMLINKS;

        _cleanup_close_ int fd = openat2_harder(dir_fd, path, &how);
        if (fd < 0) {
                /* ENOSYS: kernel too old or seccomp filter (systemd's filter returns ENOSYS).
                 * EPERM: Some seccomp profiles of container runtimes use EPERM rather than ENOSYS.
                 * But EPERM might also be returned because we can't access some component of the path. So
                 * we can't cache the result and skip using openat2() if it is blocked with EPERM. Instead
                 * we fall back to userspace chase() if we get EPERM.
                 * EAGAIN: still racing after the retries. Fall back to the regular chase loop, which
                 * keeps ".." inside the root boundary by returning to the directories it came from. Don't
                 * cache this — the condition is per-call, not a kernel/sandbox capability. */
                if (fd == -ENOSYS)
                        can_openat2 = false;
                if (IN_SET(fd, -ENOSYS, -EPERM, -EAGAIN))
                        return -EOPNOTSUPP;
                return fd;
        }

        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_REGULAR)) {
                r = fd_verify_regular(fd);
                if (r < 0)
                        return r;
        }
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_SOCKET)) {
                r = fd_verify_socket(fd);
                if (r < 0)
                        return r;
        }
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_REGULAR_FS)) {
                r = fd_verify_regular_fs(fd);
                if (r < 0)
                        return r;
        }

        return TAKE_FD(fd);
}

int chase_xopenat(int dir_fd, const char *path, ChaseFlags chase_flags, int open_flags, XOpenFlags xopen_flags, LabelContext *label_context) {
        /* An empty name reopens the directory, which open(2) refuses to create */
        if (isempty(path) && FLAGS_SET(open_flags, O_CREAT))
                return -EISDIR;

        if (FLAGS_SET(chase_flags, CHASE_NOFOLLOW))
                open_flags |= O_NOFOLLOW;
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_DIRECTORY))
                open_flags |= O_DIRECTORY;
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_REGULAR))
                xopen_flags |= XO_REGULAR;
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_SOCKET))
                xopen_flags |= XO_SOCKET;
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_REGULAR_FS))
                xopen_flags |= XO_REGULAR_FS;
        /* Only needed for O_PATH since plain open() already triggers automounts */
        if (FLAGS_SET(chase_flags, CHASE_TRIGGER_AUTOFS) && FLAGS_SET(open_flags, O_PATH))
                xopen_flags |= XO_TRIGGER_AUTOMOUNT;

        /* If we are asked to create the final directory, use the same access mode and labelling as for
         * the intermediary ones created by CHASE_MKDIR_0755/CHASE_MKDIR_0700. Regular files are not
         * affected. */
        mode_t mode = MODE_INVALID;
        if (FLAGS_SET(open_flags, O_CREAT|O_DIRECTORY)) {
                mode_t m = chase_mkdir_flags_to_mode(chase_flags);
                if (m != 0) {
                        mode = m;

                        if (FLAGS_SET(chase_flags, CHASE_MKDIR_LABEL))
                                xopen_flags |= XO_LABEL;
                }
        }

        return xopenat_full_label(dir_fd, path, open_flags, xopen_flags, mode, label_context);
}

static bool uid_unsafe_transition(uid_t a, uid_t b) {
        /* Returns true if the transition from a to b is safe, i.e. that we never transition from
         * unprivileged to privileged files or directories. Why bother? So that unprivileged code can't
         * symlink to privileged files making us believe we read something safe even though it isn't safe in
         * the specific context we open it in. */

        if (a == 0) /* Transitioning from privileged to unprivileged is always fine */
                return false;

        return a != b; /* Otherwise we need to stay within the same UID */
}

int statx_unsafe_transition(const struct statx *a, const struct statx *b) {
        assert(a);
        assert(b);

        if (!FLAGS_SET(a->stx_mask, STATX_UID) || !FLAGS_SET(b->stx_mask, STATX_UID))
                return -ENODATA;

        return uid_unsafe_transition(a->stx_uid, b->stx_uid);
}

bool stat_unsafe_transition(const struct stat *a, const struct stat *b) {
        assert(a);
        assert(b);

        return uid_unsafe_transition(a->st_uid, b->st_uid);
}

static int log_unsafe_transition(int a, int b, const char *path, ChaseFlags flags) {
        _cleanup_free_ char *n1 = NULL, *n2 = NULL, *user_a = NULL, *user_b = NULL;
        struct stat st;

        if (!FLAGS_SET(flags, CHASE_WARN))
                return -ENOLINK;

        (void) fd_get_path(a, &n1);
        (void) fd_get_path(b, &n2);

        if (fstat(a, &st) == 0)
                user_a = uid_to_name(st.st_uid);
        if (fstat(b, &st) == 0)
                user_b = uid_to_name(st.st_uid);

        return log_warning_errno(SYNTHETIC_ERRNO(ENOLINK),
                                 "Detected unsafe path transition %s (owned by %s) %s %s (owned by %s) during canonicalization of %s.",
                                 strna(n1), strna(user_a), glyph(GLYPH_ARROW_RIGHT), strna(n2), strna(user_b), path);
}

static int log_unexpected_mode(int fd, mode_t mode, mode_t max, const char *path, ChaseFlags flags) {
        _cleanup_free_ char *n = NULL;

        if (!FLAGS_SET(flags, CHASE_WARN))
                return -ENOLINK;

        (void) fd_get_path(fd, &n);

        return log_warning_errno(SYNTHETIC_ERRNO(ENOLINK),
                                 "Detected mode %04o exceeding %04o on %s during canonicalization of %s.",
                                 mode, max, strna(n), path);
}

static void log_negative_permissions(int fd, mode_t mode, const char *path) {
        _cleanup_free_ char *n = NULL, *n_escaped = NULL, *path_escaped = NULL;

        (void) fd_get_path(fd, &n);

        /* Unlike log_warning(), log_struct() doesn't split on newlines, hence escape the paths. */
        if (n)
                n_escaped = cescape(n);
        path_escaped = cescape(path);

        log_struct(LOG_WARNING,
                   LOG_MESSAGE("Unsupported negative group permissions %04o on '%s' during canonicalization of '%s'.",
                               mode & 07777, strna(n_escaped), strna(path_escaped)),
                   LOG_MESSAGE_ID(SD_MESSAGE_NEGATIVE_PERMISSIONS_STR));
}

/* CHASE_MAX_MODE enforces that no directory on the way, the starting directory and the root included, may
 * exceed 0775. The s{u,g}id and sticky bits are ignored. Regular files may not exceed 0664 and the special
 * bits are included in this. Symlinks aren't checked as their mode is irrelevant. */
static int chase_verify_mode(int fd, const struct statx *stx, const char *path, ChaseFlags flags) {
        mode_t mode, max;

        assert(stx);

        if (FLAGS_SET(flags, CHASE_WARN) &&
            !S_ISLNK(stx->stx_mode) &&
            mode_has_negative_permissions(stx->stx_mode))
                log_negative_permissions(fd, stx->stx_mode, path);

        if (!FLAGS_SET(flags, CHASE_MAX_MODE))
                return 0;

        if (S_ISDIR(stx->stx_mode)) {
                mode = stx->stx_mode & 0777;
                max = 0775;
        } else if (S_ISREG(stx->stx_mode)) {
                mode = stx->stx_mode & 07777;
                max = 0664;
        } else
                return 0;

        if ((mode & ~max) != 0)
                return log_unexpected_mode(fd, mode, max, path, flags);

        return 0;
}

static int log_autofs_mount_point(int fd, const char *path, ChaseFlags flags) {
        _cleanup_free_ char *n1 = NULL;

        if (!FLAGS_SET(flags, CHASE_WARN))
                return -EREMOTE;

        (void) fd_get_path(fd, &n1);

        return log_warning_errno(SYNTHETIC_ERRNO(EREMOTE),
                                 "Detected autofs mount point '%s' during canonicalization of '%s'.",
                                 strna(n1), path);
}

static int log_prohibited_symlink(int fd, ChaseFlags flags) {
        _cleanup_free_ char *n1 = NULL;

        assert(fd >= 0);

        if (!FLAGS_SET(flags, CHASE_WARN))
                return -ELOOP;

        (void) fd_get_path(fd, &n1);

        return log_warning_errno(SYNTHETIC_ERRNO(ELOOP),
                                 "Detected symlink where no symlink is allowed at '%s', refusing.",
                                 strna(n1));
}

static int log_dangling_symlink(int fd, const char *name, const char *path, ChaseFlags flags) {
        _cleanup_free_ char *n1 = NULL;

        if (!FLAGS_SET(flags, CHASE_WARN))
                return -ENOENT;

        (void) fd_get_path(fd, &n1);

        return log_warning_errno(SYNTHETIC_ERRNO(ENOENT),
                                 "Refusing to create '%s' in '%s' for the target of a dangling symlink during canonicalization of '%s'.",
                                 name, strna(n1), path);
}

/* The path still to walk is kept as a stack of frames, like the kernel's link_path_walk() does: the bottom
 * frame is the path we were called with, every frame above it is the target of a symlink we are following.
 * Only the top frame is consumed. A symlink that is the last component of its frame replaces that frame
 * instead of being pushed on top of it, hence every frame below the top still has components left.
 *
 * The symlink targets are kept one after the other in a single buffer, the topmost one last. That works because
 * the frames are only ever added and dropped at the top. As the buffer moves when it grows, the frames refer to it
 * by offset. */
typedef struct ChaseFrame {
        bool link;              /* a symlink target in ChaseFrames.buf, otherwise the path we were called with */
        size_t body;            /* where the target starts */
        size_t next;            /* where the part that is still to walk starts */
} ChaseFrame;

typedef struct ChaseFrames {
        const char *path;
        char *buf;
        size_t buf_len;         /* how much of buf the frames use */
        ChaseFrame frames[CHASE_LINKS_MAX + 1];
        size_t n;
} ChaseFrames;

static void chase_frames_done(ChaseFrames *f) {
        assert(f);

        f->buf = mfree(f->buf);
}

static const char* chase_frame_base(const ChaseFrames *f, const ChaseFrame *i) {
        assert(f);
        assert(i);

        return i->link ? f->buf : f->path;
}

static int chase_frames_next(ChaseFrames *f, const char **ret) {
        assert(f);
        assert(ret);

        /* Like path_find_first_component() on the concatenation of all frames, dropping the symlink
         * targets we are done with. */

        while (f->n > 0) {
                ChaseFrame *i = f->frames + f->n - 1;
                const char *base = chase_frame_base(f, i), *q = base + i->next;
                int r;

                r = path_find_first_component(&q, /* accept_dot_dot= */ true, ret);
                if (r < 0)
                        return r;

                i->next = q - base;
                if (r > 0)
                        return r;

                if (i->link)
                        f->buf_len = i->body;
                f->n--;
        }

        *ret = NULL;
        return 0;
}

static bool chase_frames_in_symlink(const ChaseFrames *f) {
        assert(f);
        assert(f->n > 0);

        /* Whether the component chase_frames_next() returned last is part of a symlink target */
        return f->frames[f->n - 1].link;
}

static bool chase_frames_last(const ChaseFrames *f) {
        assert(f);

        /* Whether the component chase_frames_next() returned last is the last one of the whole path */
        return f->n == 1 && isempty(chase_frame_base(f, f->frames) + f->frames[0].next);
}

static int chase_frames_push(ChaseFrames *f, int fd, const char **ret) {
        size_t off, end;
        bool replace;
        int r;

        assert(f);
        assert(f->n > 0);
        assert(fd >= 0);
        assert(ret);

        /* Reads the target of the symlink fd refers to into the buffer and walks it next. A symlink in tail
         * position replaces its frame, as nothing is left of it. */

        ChaseFrame *top = f->frames + f->n - 1;
        replace = isempty(chase_frame_base(f, top) + top->next);
        end = off = replace && top->link ? top->body : f->buf_len;

        r = readlinkat_append(fd, "", &f->buf, &end);
        if (r < 0)
                return r;

        f->buf_len = end + 1;

        if (!replace) {
                /* Every frame but the first one is a symlink counted against CHASE_LINKS_MAX */
                assert(f->n < ELEMENTSOF(f->frames));
                top = f->frames + f->n++;
        }

        *top = (ChaseFrame) {
                .link = true,
                .body = off,
                .next = off,
        };

        *ret = f->buf + off;
        return 0;
}

static int chase_frames_rest(const ChaseFrames *f, char **ret) {
        _cleanup_free_ char *s = NULL;

        assert(f);
        assert(ret);

        /* Concatenates what is left of all frames, top to bottom */
        for (size_t i = f->n; i > 0; i--)
                if (!path_extend(&s, chase_frame_base(f, f->frames + i - 1) + f->frames[i - 1].next))
                        return -ENOMEM;

        *ret = TAKE_PTR(s);
        return 0;
}

/* What statx_inode_same() and statx_mount_same() look at, and the hash of the file handle if we have one, i.e. what
 * identifies a directory */
typedef struct ChaseInode {
        uint64_t ino;
        uint64_t mnt_id;
        uint64_t handle;
        uint32_t dev_major;
        uint32_t dev_minor;
        uint32_t mask;
        uint16_t mode;
        bool has_handle;
} ChaseInode;

static ChaseInode chase_inode_from_statx(const struct statx *stx) {
        assert(stx);

        return (ChaseInode) {
                .ino = stx->stx_ino,
                .mnt_id = stx->stx_mnt_id,
                .dev_major = stx->stx_dev_major,
                .dev_minor = stx->stx_dev_minor,
                .mask = stx->stx_mask,
                .mode = stx->stx_mode,
        };
}

static bool chase_inode_same(const ChaseInode *i, const struct statx *stx) {
        assert(i);
        assert(stx);

        struct statx a = {
                .stx_ino = i->ino,
                .stx_mnt_id = i->mnt_id,
                .stx_dev_major = i->dev_major,
                .stx_dev_minor = i->dev_minor,
                .stx_mask = i->mask,
                .stx_mode = i->mode,
        };

        /* statx_mount_same() returns -ENODATA without mount ids, which counts as the same mount */
        return statx_inode_same(stx, &a) && statx_mount_same(stx, &a);
}

/* The file handles we looked up during a walk, see chase_handle() */
typedef struct ChaseHandles {
        int root;               /* > 0 if root_handle is the root's, 0 if it has none, < 0 if we didn't look yet */
        uint64_t root_handle;

        /* The file system that refused to give us a handle last, so that we don't keep asking it */
        bool refused;
        uint32_t refused_dev_major;
        uint32_t refused_dev_minor;
} ChaseHandles;

static int chase_handle(int fd, const struct statx *stx, ChaseHandles *h, uint64_t *ret) {
        static thread_local bool have_fid = true, have_handles = true, have_key = false;
        static thread_local uint8_t key[16];
        union {
                struct file_handle handle;
                uint8_t space[offsetof(struct file_handle, f_handle) + ORIGINAL_MAX_HANDLE_SZ];
        } fh;
        int mnt_id, r;

        assert(fd >= 0);
        assert(stx);
        assert(h);
        assert(ret);

        /* Unlike the inode number, the file handle of a directory isn't given to another one when it goes away, if
         * the file system has generation numbers, and a FUSE server can't change it. Returns 0 if there's none. */

        if (!have_handles ||
            (h->refused && h->refused_dev_major == stx->stx_dev_major && h->refused_dev_minor == stx->stx_dev_minor))
                return 0;

        for (;;) {
                fh.handle.handle_bytes = ORIGINAL_MAX_HANDLE_SZ;
                r = RET_NERRNO(name_to_handle_at(fd, "", &fh.handle, &mnt_id, AT_EMPTY_PATH|(have_fid ? AT_HANDLE_FID : 0)));
                if (r >= 0)
                        break;

                if (r == -EINVAL && have_fid) {
                        have_fid = false; /* AT_HANDLE_FID needs kernel 6.5 */
                        continue;
                }
                if (r == -ENOSYS || ERRNO_IS_NEG_PRIVILEGE(r)) {
                        have_handles = false; /* blocked by seccomp */
                        return 0;
                }
                if (is_name_to_handle_at_fatal_error(r))
                        return r;

                /* Not supported by the file system, or an autofs mount that wasn't triggered */
                h->refused = true;
                h->refused_dev_major = stx->stx_dev_major;
                h->refused_dev_minor = stx->stx_dev_minor;
                return 0;
        }

        /* A FUSE server picks the handles of its inodes, hence use a key it can't know, or it could find two handles
         * with the same hash */
        if (!have_key) {
                random_bytes(key, sizeof(key));
                have_key = true;
        }

        *ret = siphash24(&fh.handle, offsetof(struct file_handle, f_handle) + fh.handle.handle_bytes, key);
        return 1;
}

static int chase_is_root(int fd, const struct statx *stx, int root_fd, const struct statx *root_stx, ChaseHandles *h) {
        uint64_t handle;
        int r;

        assert(fd >= 0);
        assert(stx);
        assert(root_fd >= 0);
        assert(root_stx);
        assert(h);

        /* Both are open, hence their mount ids can't be another directory's, and neither can their file handles if
         * the file system has generation numbers. Their inode numbers can, and FUSE servers make them up. */

        if (stx->stx_dev_major != root_stx->stx_dev_major || stx->stx_dev_minor != root_stx->stx_dev_minor)
                return false;

        r = statx_mount_same(stx, root_stx);
        if (r == 0)
                return false;

        /* A mount has one root, and the kernel rather than the file system tells whether we are at it */
        if (r > 0 &&
            FLAGS_SET(stx->stx_attributes_mask & root_stx->stx_attributes_mask, STATX_ATTR_MOUNT_ROOT) &&
            FLAGS_SET(root_stx->stx_attributes, STATX_ATTR_MOUNT_ROOT))
                return FLAGS_SET(stx->stx_attributes, STATX_ATTR_MOUNT_ROOT);

        if (h->root < 0) {
                r = chase_handle(root_fd, root_stx, h, &h->root_handle);
                if (r < 0)
                        return r;

                h->root = r;
        }
        if (h->root > 0) {
                r = chase_handle(fd, stx, h, &handle);
                if (r < 0)
                        return r;
                if (r > 0)
                        return handle == h->root_handle;
        }

        return statx_inode_same(stx, root_stx);
}

/* The directories we descended from, to return to on "..". Under a root boundary we keep fds to the first
 * CHASE_LEVEL_FDS_MAX of them, and check that ".." still leads to the others. */
typedef struct ChaseLevel {
        int fd;
        ChaseInode inode;
        size_t done_len;        /* length of "done" while we were in the directory */
} ChaseLevel;

/* The first levels are kept inline. A deeper walk moves all of them to an array on the heap, which is what a size
 * beyond CHASE_LEVELS_INLINE says. */
#define CHASE_LEVELS_INLINE 32U

typedef struct ChaseLevels {
        union {
                ChaseLevel inline_levels[CHASE_LEVELS_INLINE];
                ChaseLevel *heap;
        };
        size_t size;            /* how many levels fit */
        size_t n;
} ChaseLevels;

static ChaseLevel* chase_levels_get(ChaseLevels *l) {
        assert(l);

        return l->size > CHASE_LEVELS_INLINE ? l->heap : l->inline_levels;
}

static ChaseLevel* chase_levels_top(ChaseLevels *l) {
        assert(l);

        return l->n > 0 ? chase_levels_get(l) + l->n - 1 : NULL;
}

static void chase_levels_clear(ChaseLevels *l) {
        ChaseLevel *levels;
        size_t i = 0;

        assert(l);

        /* The fds were opened one after the other, hence close each run of consecutive ones in one go */
        levels = chase_levels_get(l);
        while (i < l->n) {
                size_t j = i + 1;

                if (levels[i].fd >= 0)
                        while (j < l->n && levels[j].fd == levels[j - 1].fd + 1)
                                j++;

                if (j - i == 1 || close_range(levels[i].fd, levels[j - 1].fd, 0) < 0)
                        for (size_t k = i; k < j; k++)
                                safe_close(levels[k].fd);

                i = j;
        }

        l->n = 0;
}

static void chase_levels_done(ChaseLevels *l) {
        assert(l);

        chase_levels_clear(l);
        if (l->size > CHASE_LEVELS_INLINE)
                free(l->heap);
        l->size = CHASE_LEVELS_INLINE;
}

static int chase_levels_push(ChaseLevels *l, int fd, const ChaseInode *inode, size_t done_len) {
        assert(l);
        assert(inode);

        /* Takes ownership of fd, also on failure */
        if (l->n >= l->size) {
                size_t size = l->size * 2;
                ChaseLevel *levels;

                if (l->size > CHASE_LEVELS_INLINE)
                        levels = reallocarray(l->heap, size, sizeof(ChaseLevel));
                else {
                        /* Copy the inline levels before the pointer takes their place */
                        levels = new(ChaseLevel, size);
                        if (levels)
                                memcpy(levels, l->inline_levels, sizeof(l->inline_levels));
                }
                if (!levels) {
                        safe_close(fd);
                        return -ENOMEM;
                }

                l->heap = levels;
                l->size = size;
        }

        chase_levels_get(l)[l->n++] = (ChaseLevel) {
                .fd = fd,
                .inode = *inode,
                .done_len = done_len,
        };

        return 0;
}

/* The path resolved so far, "done" in chaseat(), is kept in one buffer together with its length, so that it can be
 * extended and truncated without going over it every time */
static void chase_done_truncate(char *done, size_t *done_len, size_t len) {
        assert(done);
        assert(done_len);
        assert(len <= *done_len);

        *done_len = len;
        done[len] = 0;
}

static int chase_open_dotdot(
                int fd,
                ChaseLevel *up,
                bool boundary,
                ChaseHandles *handles,
                ChaseFlags flags,
                struct statx *ret_stx) {

        _cleanup_close_ int fd_parent = -EBADF;
        bool held = up && up->fd >= 0;
        int r;

        assert(fd >= 0);
        assert(handles);
        assert(ret_stx);

        /* Under a root boundary we go back to the directory we came from, rather than to what ".." refers to now:
         * the latter is outside of the root if a directory we walked through was moved out of it meanwhile. That
         * is only possible below the directory we started from, above it we can only use what ".." is now. */
        if (held)
                fd_parent = TAKE_FD(up->fd);
        else {
                fd_parent = xopenat(fd, "..", O_NOFOLLOW|O_PATH|O_DIRECTORY);
                if (fd_parent < 0)
                        return fd_parent;
        }

        r = chase_statx(fd_parent, flags, ret_stx);
        if (r < 0)
                return r;

        if (boundary && up && !held) {
                bool same = chase_inode_same(&up->inode, ret_stx);

                /* The inode number might be another directory's by now, see chase_handle() */
                if (same && up->inode.has_handle) {
                        uint64_t handle;

                        r = chase_handle(fd_parent, ret_stx, handles, &handle);
                        if (r < 0)
                                return r;

                        same = r > 0 && handle == up->inode.handle;
                }

                if (!same)
                        return log_debug_errno(SYNTHETIC_ERRNO(EAGAIN),
                                               "\"..\" doesn't lead back to the directory we came from, refusing.");
        }

        return TAKE_FD(fd_parent);
}

int chaseat_full(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags flags,
                LabelContext *label_context,
                char **ret_path,
                int *ret_fd) {

        int r;

        assert(!FLAGS_SET(flags, CHASE_PREFIX_ROOT));
        assert(!FLAGS_SET(flags, CHASE_STEP|CHASE_EXTRACT_FILENAME));
        assert(!FLAGS_SET(flags, CHASE_NO_AUTOFS|CHASE_TRIGGER_AUTOFS));
        assert(wildcard_fd_is_valid(dir_fd));
        assert(wildcard_fd_is_valid(root_fd));
        /* AT_FDCWD for dir_fd is only allowed when there is no chroot boundary: otherwise the current
         * working directory might live outside root_fd's subtree. */
        assert(dir_fd != AT_FDCWD || IN_SET(root_fd, AT_FDCWD, XAT_FDROOT));

        if (FLAGS_SET(flags, CHASE_STEP))
                assert(!ret_fd);

        /* This function resolves symlinks of the path relative to the given directory file descriptor.
         * The root directory file descriptor sets the chroot boundary: symlinks may not escape it, and
         * absolute symlinks encountered during resolution are resolved relative to it. When the root fd is
         * XAT_FDROOT, symlinks are resolved relative to the host's root directory with no containment.
         *
         * Relative paths start at dir_fd, and absolute paths start at root_fd. If dir_fd is XAT_FDROOT,
         * relative paths also start at root_fd. With CHASE_EMPTY_PATH, an empty path refers to the inode
         * of dir_fd itself, including a file or symlink. Empty paths otherwise fail with -ENOENT.
         *
         * Note that we do not verify that dir_fd actually points to a descendant of root_fd. If dir_fd
         * lies outside the root_fd subtree, ".." traversal and absolute symlinks may still be clamped to
         * root_fd, leading to surprising results. Callers must ensure the relationship themselves.
         *
         * Absolute output paths start at root_fd. Relative output paths start at dir_fd unless an
         * absolute input path or dir_fd==XAT_FDROOT selected root_fd instead. An absolute symlink can
         * change a relative lookup to return an absolute output path.
         *
         * The following examples assume root_fd refers to /image and dir_fd refers to /image/a/b. The
         * directory /image/a/b/c/ and regular file /image/a/b/file exist. The symlink /image/a/b/link points
         * to /a, and /image/a/b/missing does not exist. The ret_fd column names the inode the returned
         * O_PATH fd refers to. The function's integer return value is a status, not that fd's number.
         *
         *    path          flags                                            ret_path     ret_fd refers to   return
         *    "file"        0                                                "file"       /image/a/b/file    1
         *    "c/../file"   0                                                "file"       /image/a/b/file    1
         *    ".."          0                                                ".."         /image/a/          1
         *    "/a"          0                                                "a"          /image/a/          1
         *    "link"        0                                                "/a"         /image/a/          1
         *    "file"        CHASE_PARENT                                     "file"       /image/a/b/        1
         *    "c/.."        CHASE_PARENT                                     "."          /image/a/b/        1
         *    ".."          CHASE_PARENT                                     ".."         /image/a/          1
         *    "/a/b/.."     CHASE_PARENT                                     "a"          /image/            1
         *    ".."          CHASE_EXTRACT_FILENAME                           unchanged    unchanged          -EINVAL
         *    ".."          CHASE_EXTRACT_FILENAME_HARDER                    "."          /image/a/          1
         *    ".."          CHASE_PARENT|CHASE_EXTRACT_FILENAME_HARDER       "."          /image/a/          1
         *    "/"           CHASE_PARENT                                     "."          /image/            1
         *    "missing"     0                                                unchanged    unchanged          -ENOENT
         *    "missing"     CHASE_NONEXISTENT                                "missing"    -EBADF             0
         *    "missing"     CHASE_PARENT                                     "missing"    /image/a/b/        1
         *    ""            CHASE_EMPTY_PATH                                 "."          /image/a/b/        1
         *    ""            0                                                unchanged    unchanged          -ENOENT
         *
         * If dir_fd instead refers to /image/a/b/file, an empty input path with CHASE_EMPTY_PATH returns 1,
         * ret_path=".", and an fd for that file. The input "." fails with -ENOTDIR because it requires a
         * directory lookup. An empty input path also preserves an O_PATH symlink fd without following it.
         *
         * Algorithmically this operates on a path buffer and a stack: "done" are the components of the path
         * we already processed and resolved symlinks, "." and ".." of. The stack holds the components we
         * still need to process: the input path at the bottom and the targets of the symlinks we are
         * following on top of it. On each iteration, we take one component from the top of the stack and
         * move it to "done", processing its special meaning each time. We always keep an O_PATH fd to the
         * component we are currently processing, thus keeping lookup races to a minimum.
         *
         * There are five ways to invoke this function:
         *
         * 1. Without CHASE_STEP or ret_fd: in this case the path is resolved and the normalized path is
         *    returned in `ret_path`. The return value is < 0 on error. If CHASE_NONEXISTENT is also set, 0
         *    is returned if the file doesn't exist, > 0 otherwise. If CHASE_NONEXISTENT is not set, >= 0 is
         *    returned if the destination was found, -ENOENT if it wasn't.
         *
         * 2. With ret_fd: in this case the destination is opened after chasing it as O_PATH and the file
         *    descriptor is stored in *ret_fd. This is useful to open files relative to some root
         *    directory. Note that the returned O_PATH file descriptors must be converted into a regular one
         *    (using fd_reopen() or such) before it can be used for reading/writing. If CHASE_NONEXISTENT
         *    is also set and the destination doesn't exist, 0 is returned and ret_fd is set to -EBADF.
         *
         * 3. With CHASE_STEP: in this case only a single step of the normalization is executed, i.e. only
         *    the first symlink or ".." component of the path is resolved, and the resulting path is
         *    returned. A ".." leading above the starting directory is kept as it is and is not a step. This
         *    is useful if a caller wants to trace the path through the file system verbosely.
         *    Returns < 0 on error, > 0 if the path is fully normalized, and == 0 for each normalization
         *    step. This may be combined with CHASE_NONEXISTENT, in which case 1 is returned when a component
         *    is not found.
         *
         * 4. With CHASE_SAFE: in this case the path must not contain unsafe transitions, i.e. transitions
         *    from unprivileged to privileged files or directories. In such cases the return value is
         *    -ENOLINK. If CHASE_WARN is also set, a warning describing the unsafe transition is emitted.
         *    CHASE_WARN cannot be used in PID 1.
         *
         * 5. With CHASE_NO_AUTOFS: in this case if an autofs mount point is encountered, path normalization
         *    is aborted and -EREMOTE is returned. If CHASE_WARN is also set, a warning showing the path of
         *    the mount point is emitted. CHASE_WARN cannot be used in PID 1.
         */

        if (isempty(path) && !FLAGS_SET(flags, CHASE_EMPTY_PATH))
                return -ENOENT;

        /* We treat AT_FDCWD as XAT_FDROOT for a more seamless migration for all callers of chaseat() before
         * it was reworked to support separate root_fd and dir_fd arguments. */
        if (root_fd == AT_FDCWD)
                root_fd = XAT_FDROOT;
        else {
                r = dir_fd_is_root(root_fd);
                if (r < 0)
                        return r;
                if (r > 0) {
                        if (dir_fd == root_fd)
                                dir_fd = XAT_FDROOT;
                        root_fd = XAT_FDROOT;
                }
        }

        /* If dir_fd points to the host's root directory and there is no chroot boundary, normalize it
         * to XAT_FDROOT so the shortcut path can kick in. chase() passes root_fd as dir_fd too, which we
         * checked above already. */
        if (dir_fd != root_fd) {
                r = dir_fd_is_root(dir_fd);
                if (r < 0)
                        return r;
                if (r > 0 && root_fd == XAT_FDROOT)
                        dir_fd = XAT_FDROOT;
        }

        /* dir_fd == XAT_FDROOT means "start at root_fd". An absolute path is always resolved relative to
         * root_fd, regardless of what dir_fd points to. */
        if (dir_fd == XAT_FDROOT || path_is_absolute(path))
                dir_fd = root_fd;

        /* The kernel follows a symlink that is the last component of a path ending in a slash despite
         * O_NOFOLLOW, and fails O_NOFOLLOW|O_DIRECTORY on a symlink with ENOTDIR where we return ELOOP. Hence
         * no shortcuts for those. */
        bool shortcut = !FLAGS_SET(flags, CHASE_NOFOLLOW) ||
                (!FLAGS_SET(flags, CHASE_MUST_BE_DIRECTORY) && !chase_trailing_slash(path));

        bool append_trail_slash = false;
        if (chase_trailing_slash(path)) {
                flags |= CHASE_MUST_BE_DIRECTORY;
                if (FLAGS_SET(flags, CHASE_TRAIL_SLASH))
                        append_trail_slash = true;
        } else if (!isempty(path) && (dot_or_dot_dot(path) || endswith(path, "/..")))
                flags |= CHASE_MUST_BE_DIRECTORY;

        if (FLAGS_SET(flags, CHASE_PARENT))
                flags |= CHASE_MUST_BE_DIRECTORY;

        /* Asking for two different access modes for created directories makes no sense */
        if (FLAGS_SET(flags, CHASE_MKDIR_0755|CHASE_MKDIR_0700))
                return -EINVAL;

        /* Labelling only applies to directories we create */
        if (FLAGS_SET(flags, CHASE_MKDIR_LABEL) && chase_mkdir_flags_to_mode(flags) == 0)
                return -EINVAL;

        /* If multiple flags are set now, fail immediately */
        if (FLAGS_SET(flags, CHASE_MUST_BE_DIRECTORY) + FLAGS_SET(flags, CHASE_MUST_BE_REGULAR) + FLAGS_SET(flags, CHASE_MUST_BE_SOCKET) > 1)
                return -EBADSLT;

        if (!ret_path && !isempty(path) && shortcut) {
                r = chase_openat2(root_fd, dir_fd, path, flags);
                if (r >= 0) {
                        if (ret_fd)
                                *ret_fd = r;
                        else
                                safe_close(r);

                        return 1;
                }
                if (r != -EOPNOTSUPP)
                        return r;
        }

        if (root_fd == XAT_FDROOT && !ret_path && !isempty(path) && (flags & CHASE_NO_SHORTCUT_MASK) == 0 && shortcut) {
                /* Shortcut the common case where we don't have a real root boundary and no fancy features
                 * are requested: open the target directly via xopenat_full() which applies any MUST_BE_*
                 * verification and automount triggering for us. */

                r = chase_xopenat(dir_fd, path, flags, O_PATH, /* xopen_flags= */ 0, label_context);
                if (r < 0)
                        return r;

                if (ret_fd)
                        *ret_fd = r;
                else
                        safe_close(r);

                return 1;
        }

        /* Decide whether to return an absolute or relative path.
         *
         * We return an absolute path only when there is no chroot boundary (root_fd == XAT_FDROOT)
         * and resolution starts from root — i.e. either dir_fd was XAT_FDROOT or path is absolute,
         * both of which caused dir_fd = root_fd above. In every other case we return a relative
         * path so the result keeps working when fed to an openat()-style call against dir_fd,
         * which would ignore dir_fd if handed an absolute path.
         *
         * When root_fd != XAT_FDROOT and an absolute symlink later causes resolution to escape
         * dir_fd, the loop below rebases onto root_fd and switches to an absolute result at that
         * point — it is not handled here.
         */
        bool need_absolute = (root_fd == XAT_FDROOT || dir_fd != root_fd) && (dir_fd == XAT_FDROOT || path_is_absolute(path));

        /* Without symlinks the resolved path can't get longer than the input plus a leading and a trailing slash */
        _cleanup_free_ char *done = new(char, strlen_ptr(path) + 3);
        if (!done)
                return -ENOMEM;
        size_t done_len = 0;
        r = path_buffer_append(&done, &done_len, need_absolute ? "/" : "");
        if (r < 0)
                return r;

        _cleanup_close_ int fd = fd_reopen(dir_fd, O_PATH | (isempty(path) ? 0 : O_DIRECTORY));
        if (fd < 0)
                return fd;

        if (isempty(path))
                path = ".";

        struct statx stx;
        r = chase_statx(fd, flags, &stx);
        if (r < 0)
                return r;

        /* The starting directory is part of the walk */
        r = chase_verify_mode(fd, &stx, path, flags);
        if (r < 0)
                return r;

        /* Remember stat data of the root, so that we can recognize it later during .. handling. Only
         * needed when there is an actual chroot boundary — with root_fd == XAT_FDROOT the boundary
         * check in the .. loop below is skipped and root_stx is never consulted. */
        struct statx root_stx;
        ChaseHandles handles = {
                .root = -1,
        };
        if (root_fd != XAT_FDROOT) {
                if (root_fd == dir_fd)
                        root_stx = stx;
                else {
                        r = chase_statx(root_fd, flags, &root_stx);
                        if (r < 0)
                                return r;
                }
        }

        _cleanup_(chase_frames_done) ChaseFrames frames = {
                .path = path,
                .n = 1,
        };
        _cleanup_(chase_levels_done) ChaseLevels levels = {
                .size = CHASE_LEVELS_INLINE,
        };

        bool exists = true;
        for (unsigned n_steps = 0, n_links = 0;; n_steps++) {
                _cleanup_close_ int child = -EBADF;
                struct statx stx_child;
                char first[NAME_MAX + 1];
                const char *e;

                /* Loops are caught by CHASE_LINKS_MAX, this bounds the total work */
                if (n_steps > CHASE_STEPS_MAX)
                        return -ELOOP;

                r = chase_frames_next(&frames, &e);
                if (r < 0)
                        return r;
                if (r == 0) /* We reached the end. */
                        break;

                /* path_find_first_component() refuses components longer than NAME_MAX */
                assert((size_t) r <= NAME_MAX);
                memcpy_suffix0(first, e, r);

                bool last = chase_frames_last(&frames);

                /* Two dots? Then chop off the last bit of what we already found out. */
                if (streq(first, "..")) {
                        _cleanup_close_ int fd_parent = -EBADF;
                        struct statx stx_parent;

                        /* Like any other component ".." can only be looked up in a directory */
                        if (!S_ISDIR(stx.stx_mode))
                                return -ENOTDIR;

                        /* If we already are at the top, then going up will not change anything. This is
                         * in-line with how the kernel handles this. We check this both by path and by
                         * inode/mount identity check. The latter is load-bearing if concurrent access of the
                         * root tree we operate in is allowed, where an inode is moved up the tree while we
                         * look at it, and thus get the current path wrong and think we are deeper down than
                         * we actually are.
                         *
                         * The path-based fast path is only valid when the caller started at the root fd:
                         * otherwise 'done' being empty just means we haven't descended past the starting
                         * dir_fd, not that we're at the chroot boundary. Once we descended from the
                         * starting directory we can't be at the top, see below. */
                        if (levels.n == 0 && root_fd != XAT_FDROOT) {
                                bool is_root = root_fd == dir_fd && empty_or_root(done);
                                if (!is_root) {
                                        r = chase_is_root(fd, &stx, root_fd, &root_stx, &handles);
                                        if (r < 0)
                                                return r;

                                        is_root = r > 0;
                                }
                                if (is_root) {
                                        if (FLAGS_SET(flags, CHASE_STEP))
                                                goto chased_one;
                                        continue;
                                }
                        }

                        ChaseLevel *up = chase_levels_top(&levels);
                        bool held = up && up->fd >= 0;

                        fd_parent = chase_open_dotdot(fd, up, root_fd != XAT_FDROOT, &handles, flags, &stx_parent);
                        if (fd_parent < 0)
                                return fd_parent;

                        /* If we opened the same directory, that _may_ indicate that we're at the host root
                         * directory. Let's confirm that in more detail with dir_fd_is_root(). And if so,
                         * going up won't change anything. */
                        if (!held && statx_inode_same(&stx_parent, &stx)) {
                                r = dir_fd_is_root(fd);
                                if (r < 0)
                                        return r;
                                if (r > 0) {
                                        if (FLAGS_SET(flags, CHASE_STEP))
                                                goto chased_one;
                                        continue;
                                }
                        }

                        bool above_start = levels.n == 0;
                        if (!above_start) {
                                levels.n--;
                                chase_done_truncate(done, &done_len, up->done_len);
                        } else if (need_absolute) {
                                /* 'done' says we are at the root, but ".." led elsewhere, i.e. a directory we
                                 * walked through was moved meanwhile. Go back to where 'done' says we are. */
                                safe_close(fd_parent);
                                fd_parent = fd_reopen(root_fd, O_PATH|O_DIRECTORY);
                                if (fd_parent < 0)
                                        return fd_parent;

                                r = chase_statx(fd_parent, flags, &stx_parent);
                                if (r < 0)
                                        return r;
                        } else {
                                /* We haven't descended past the starting dir_fd yet, or already went above it
                                 * (valid when root_fd is XAT_FDROOT, or when dir_fd was below root_fd to
                                 * start with), so record another '..' in 'done'. That's all 'done' holds here,
                                 * hence only its length can make it invalid. */
                                if (done_len >= PATH_MAX)
                                        return -EINVAL;

                                r = path_buffer_append(&done, &done_len, "..");
                                if (r < 0)
                                        return r;
                        }

                        /* A ".." above the starting directory stays in the path as it is. That's no step, or
                         * CHASE_STEP would return the same path over and over again. */
                        if (FLAGS_SET(flags, CHASE_STEP) && !above_start)
                                goto chased_one;

                        if (FLAGS_SET(flags, CHASE_SAFE)) {
                                r = statx_unsafe_transition(&stx, &stx_parent);
                                if (r < 0)
                                        return r;
                                if (r > 0)
                                        return log_unsafe_transition(fd, fd_parent, path, flags);
                        }

                        r = chase_verify_mode(fd_parent, &stx_parent, path, flags);
                        if (r < 0)
                                return r;

                        /* A final ".." leaves fd at the child of the resolved directory. A named result
                         * needs its parent, while a result without a filename needs the directory itself. */
                        if (FLAGS_SET(flags, CHASE_PARENT) && last) {
                                _cleanup_close_ int fd_grandparent = -EBADF;
                                struct statx stx_grandparent;

                                /* A normalized path ending in ".." has no filename to open in its parent.
                                 * The returned fd refers to the result itself, as it does for "." and "/".
                                 * The root directory must also remain inside the root boundary. */
                                bool stay = empty_or_root(done) || path_equal(last_path_component(done), "..");
                                if (!stay && root_fd != XAT_FDROOT) {
                                        r = chase_is_root(fd_parent, &stx_parent, root_fd, &root_stx, &handles);
                                        if (r < 0)
                                                return r;

                                        stay = r > 0;
                                }
                                if (stay) {
                                        stx = stx_parent;
                                        close_and_replace(fd, fd_parent);
                                        break;
                                }

                                fd_grandparent = chase_open_dotdot(fd_parent,
                                                                   chase_levels_top(&levels),
                                                                   root_fd != XAT_FDROOT,
                                                                   &handles,
                                                                   flags,
                                                                   &stx_grandparent);
                                if (fd_grandparent < 0)
                                        return fd_grandparent;

                                if (FLAGS_SET(flags, CHASE_SAFE)) {
                                        r = statx_unsafe_transition(&stx_parent, &stx_grandparent);
                                        if (r < 0)
                                                return r;
                                        if (r > 0)
                                                return log_unsafe_transition(fd_parent, fd_grandparent, path, flags);
                                }

                                r = chase_verify_mode(fd_grandparent, &stx_grandparent, path, flags);
                                if (r < 0)
                                        return r;

                                stx = stx_grandparent;
                                close_and_replace(fd, fd_grandparent);
                                break;
                        }

                        /* update fd and stat */
                        stx = stx_parent;
                        close_and_replace(fd, fd_parent);
                        continue;
                }

                /* Otherwise let's pin it by file descriptor, via O_PATH. */
                child = r = xopenat_full(fd, first,
                                         O_PATH|O_NOFOLLOW,
                                         FLAGS_SET(flags, CHASE_TRIGGER_AUTOFS) ? XO_TRIGGER_AUTOMOUNT : 0,
                                         MODE_INVALID);
                if (r < 0) {
                        _cleanup_free_ char *todo = NULL;

                        if (r != -ENOENT)
                                return r;
                        if ((flags & (CHASE_MKDIR_0755|CHASE_MKDIR_0700|CHASE_PARENT|CHASE_NONEXISTENT)) == 0)
                                return -ENOENT;

                        r = chase_frames_rest(&frames, &todo);
                        if (r < 0)
                                return r;

                        if (!isempty(todo) && !path_is_safe(todo)) /* Refuse parent/mkdir handling if suffix contains ".." or something weird */
                                return -ENOENT;

                        mode_t mkdir_mode = chase_mkdir_flags_to_mode(flags);
                        if (mkdir_mode != 0 && (!last || !(flags & (CHASE_PARENT|CHASE_NONEXISTENT)))) {
                                /* Not in the target of a dangling symlink, unless asked to */
                                if (!FLAGS_SET(flags, CHASE_MKDIR_DANGLING) &&
                                    chase_frames_in_symlink(&frames))
                                        return log_dangling_symlink(fd, first, path, flags);

                                child = xopenat_full_label(
                                                fd,
                                                first,
                                                O_DIRECTORY|O_CREAT|O_EXCL|O_NOFOLLOW|O_PATH,
                                                FLAGS_SET(flags, CHASE_MKDIR_LABEL) ? XO_LABEL : 0,
                                                mkdir_mode,
                                                label_context);
                                if (child < 0)
                                        return child;
                        } else if (FLAGS_SET(flags, CHASE_PARENT) && last) {
                                if (FLAGS_SET(flags, CHASE_REFUSE_DANGLING) && chase_frames_in_symlink(&frames))
                                        return -ELOOP;

                                r = path_buffer_append(&done, &done_len, first);
                                if (r < 0)
                                        return r;

                                break;
                        } else if (FLAGS_SET(flags, CHASE_NONEXISTENT)) {
                                r = path_buffer_append(&done, &done_len, first);
                                if (r < 0)
                                        return r;
                                r = path_buffer_append(&done, &done_len, todo);
                                if (r < 0)
                                        return r;

                                exists = false;
                                break;
                        } else
                                return -ENOENT;
                }

                r = chase_statx(child, flags, &stx_child);
                if (r < 0)
                        return r;

                if (FLAGS_SET(flags, CHASE_SAFE)) {
                        r = statx_unsafe_transition(&stx, &stx_child);
                        if (r < 0)
                                return r;
                        if (r > 0)
                                return log_unsafe_transition(fd, child, path, flags);
                }

                if (FLAGS_SET(flags, CHASE_NO_AUTOFS) &&
                    fd_is_fs_type(child, AUTOFS_SUPER_MAGIC) > 0)
                        return log_autofs_mount_point(child, path, flags);

                if (S_ISLNK(stx_child.stx_mode) && !(FLAGS_SET(flags, CHASE_NOFOLLOW) && last)) {
                        const char *destination;

                        if (FLAGS_SET(flags, CHASE_PROHIBIT_SYMLINKS))
                                return log_prohibited_symlink(child, flags);

                        if (++n_links > CHASE_LINKS_MAX)
                                return -ELOOP;

                        /* Walk the target next, but remain in the current directory */
                        r = chase_frames_push(&frames, child, &destination);
                        if (r < 0)
                                return r;
                        if (isempty(destination))
                                return -EINVAL;

                        if (path_is_absolute(destination)) {

                                /* An absolute destination. Start the loop from the beginning, but use the
                                 * root file descriptor as base. */

                                safe_close(fd);
                                fd = fd_reopen(root_fd, O_PATH|O_DIRECTORY);
                                if (fd < 0)
                                        return fd;

                                r = chase_statx(fd, flags, &stx);
                                if (r < 0)
                                        return r;

                                r = chase_verify_mode(fd, &stx, path, flags);
                                if (r < 0)
                                        return r;

                                if (dir_fd != root_fd)
                                        need_absolute = true;

                                done_len = 0;
                                r = path_buffer_append(&done, &done_len, need_absolute ? "/" : "");
                                if (r < 0)
                                        return r;

                                chase_levels_clear(&levels);
                        }

                        /* An absolute destination starts at the root directory, a relative one at the
                         * symlink's directory. Either way, check the symlink against that directory. */
                        if (FLAGS_SET(flags, CHASE_SAFE)) {
                                r = statx_unsafe_transition(&stx_child, &stx);
                                if (r < 0)
                                        return r;
                                if (r > 0)
                                        return log_unsafe_transition(child, fd, path, flags);
                        }

                        /* Like the kernel, require a directory if the target the path ends in ends in a slash,
                         * and keep the slash like one at the end of the path itself */
                        if (last && chase_trailing_slash(destination)) {
                                flags |= CHASE_MUST_BE_DIRECTORY;
                                if (FLAGS_SET(flags, CHASE_TRAIL_SLASH))
                                        append_trail_slash = true;
                        }

                        if (FLAGS_SET(flags, CHASE_STEP))
                                goto chased_one;

                        continue;
                }

                r = chase_verify_mode(child, &stx_child, path, flags);
                if (r < 0)
                        return r;

                /* If this is not a symlink, then let's just add the name we read to what we already verified. */
                size_t len = done_len;
                r = path_buffer_append(&done, &done_len, first);
                if (r < 0)
                        return r;

                if (FLAGS_SET(flags, CHASE_PARENT) && last)
                        break;

                /* And iterate again, but go one directory further down. */
                bool hold = root_fd != XAT_FDROOT && levels.n < CHASE_LEVEL_FDS_MAX;
                ChaseInode inode = chase_inode_from_statx(&stx);
                if (root_fd != XAT_FDROOT && !hold) {
                        /* We don't keep it open, hence its inode number might be given to another directory */
                        r = chase_handle(fd, &stx, &handles, &inode.handle);
                        if (r < 0)
                                return r;

                        inode.has_handle = r > 0;
                }

                r = chase_levels_push(&levels, hold ? TAKE_FD(fd) : -EBADF, &inode, len);
                if (r < 0)
                        return r;

                stx = stx_child;
                close_and_replace(fd, child);
        }

        if (exists) {
                if (FLAGS_SET(flags, CHASE_MUST_BE_DIRECTORY)) {
                        r = statx_verify_directory(&stx);
                        if (r < 0)
                                return r;
                }

                if (FLAGS_SET(flags, CHASE_MUST_BE_REGULAR)) {
                        r = statx_verify_regular(&stx);
                        if (r < 0)
                                return r;
                }

                if (FLAGS_SET(flags, CHASE_MUST_BE_SOCKET)) {
                        r = statx_verify_socket(&stx);
                        if (r < 0)
                                return r;
                }

                if (FLAGS_SET(flags, CHASE_MUST_BE_REGULAR_FS)) {
                        r = fd_verify_regular_fs(fd);
                        if (r < 0)
                                return r;
                }
        }

        if (ret_path) {
                if (FLAGS_SET(flags, CHASE_EXTRACT_FILENAME)) {
                        _cleanup_free_ char *f = NULL;

                        r = FLAGS_SET(flags, CHASE_EXTRACT_FILENAME_HARDER) ?
                                chase_split_prefix_filename(done_len > 0 ? done : ".", /* root= */ NULL, /* ret_dir= */ NULL, &f) :
                                path_extract_filename(done_len > 0 ? done : ".", &f);
                        if (r < 0)
                                return r;

                        free_and_replace(done, f);
                        done_len = strlen(done);
                }

                if (done_len == 0) {
                        assert(!need_absolute || FLAGS_SET(flags, CHASE_EXTRACT_FILENAME));
                        r = path_buffer_append(&done, &done_len, ".");
                        if (r < 0)
                                return r;
                }

                if (append_trail_slash) {
                        r = path_buffer_append(&done, &done_len, "/");
                        if (r < 0)
                                return r;
                }

                *ret_path = TAKE_PTR(done);
        }

        if (ret_fd) {
                if (exists) {
                        /* Return the O_PATH fd we currently are looking to the caller. It can translate it
                         * to a proper fd by opening /proc/self/fd/xyz. */
                        assert(fd >= 0);
                        *ret_fd = TAKE_FD(fd);
                } else
                        *ret_fd = -EBADF;
        }

        if (FLAGS_SET(flags, CHASE_STEP))
                return 1;

        return exists;

chased_one:
        if (ret_path) {
                _cleanup_free_ char *todo = NULL;
                const char *e, *p;

                if (done_len == 0) {
                        assert(!need_absolute);
                        r = path_buffer_append(&done, &done_len, append_trail_slash ? "./" : ".");
                        if (r < 0)
                                return r;
                }

                r = chase_frames_rest(&frames, &todo);
                if (r < 0)
                        return r;

                /* todo may contain slashes at the beginning. */
                p = todo;
                r = path_find_first_component(&p, /* accept_dot_dot= */ true, &e);
                if (r < 0)
                        return r;
                if (r == 0)
                        *ret_path = TAKE_PTR(done);
                else {
                        char *c;

                        c = path_join(done, e);
                        if (!c)
                                return -ENOMEM;

                        *ret_path = c;
                }
        }

        return 0;
}

int chase(const char *path, const char *root, ChaseFlags flags, char **ret_path, int *ret_fd) {
        _cleanup_free_ char *root_abs = NULL, *absolute = NULL, *p = NULL;
        _cleanup_close_ int fd = -EBADF, pfd = -EBADF;
        int r;

        assert(path);

        /* chase() includes the host path of root in ret_path unless CHASE_EXTRACT_FILENAME is set.
         * For an existing tree /image/a/b/file, root="/image", and flags=CHASE_PARENT, the results are:
         *
         *    path                  ret_path              ret_fd refers to  return
         *    "/image/a/b/file"     "/image/a/b/file"     /image/a/b        1
         *    "/image/a/b/.."       "/image/a"            /image            1
         *    "/image"              "/image"              /image            1
         *
         * CHASE_EXTRACT_FILENAME changes ret_path for "/image/a/b/file" to "file" without changing ret_fd.
         * CHASE_PREFIX_ROOT accepts "a/b/file" as input under root="/image". With no other flags, it returns
         * 1, ret_path="/image/a/b/file", and an fd for /image/a/b/file. An empty input path fails with
         * -EINVAL, even though chaseat() accepts an empty path to refer to its starting fd.
         */

        if (isempty(path))
                return -EINVAL;

        r = empty_or_root_harder_to_null(&root);
        if (r < 0)
                return r;

        /* A root directory of "/" or "" is identical to "/". */
        if (empty_or_root(root))
                root = "/";
        else {
                r = path_make_absolute_cwd(root, &root_abs);
                if (r < 0)
                        return r;

                /* Simplify the root directory, so that it has no duplicate slashes and nothing at the
                 * end. While we won't resolve the root path we still simplify it. */
                root = path_simplify(root_abs);

                assert(path_is_absolute(root));
                assert(!empty_or_root(root));

                if (FLAGS_SET(flags, CHASE_PREFIX_ROOT)) {
                        absolute = path_join(root, path);
                        if (!absolute)
                                return -ENOMEM;
                }
        }

        if (!absolute) {
                r = path_make_absolute_cwd(path, &absolute);
                if (r < 0)
                        return r;
        }

        path = path_startswith(absolute, root);
        if (!path)
                return log_full_errno(FLAGS_SET(flags, CHASE_WARN) ? LOG_WARNING : LOG_DEBUG,
                                      SYNTHETIC_ERRNO(ECHRNG),
                                      "Specified path '%s' is outside of specified root directory '%s', refusing to resolve.",
                                      absolute, root);

        if (empty_or_root(root))
                fd = XAT_FDROOT;
        else {
                fd = xopenat(AT_FDCWD, root, O_DIRECTORY|O_PATH);
                if (fd < 0)
                        return fd;
        }

        r = chaseat(fd, fd, path, (flags & ~CHASE_PREFIX_ROOT)|CHASE_EMPTY_PATH, ret_path ? &p : NULL, ret_fd ? &pfd : NULL);
        if (r < 0)
                return r;

        if (ret_path) {
                if (!FLAGS_SET(flags, CHASE_EXTRACT_FILENAME)) {

                        /* When "root" points to the root directory, the result of chaseat() is always
                         * absolute, hence it is not necessary to prefix with the root. When "root" points to
                         * a non-root directory, the result path is always normalized and relative, hence
                         * we can simply call path_join() and not necessary to call path_simplify().
                         * As a special case, chaseat() may return "." or "./", which are normalized too,
                         * but we need to drop "." before merging with root. */

                        if (empty_or_root(root))
                                assert(path_is_absolute(p));
                        else {
                                char *q;

                                assert(!path_is_absolute(p));

                                q = path_join(root, p + STR_IN_SET(p, ".", "./"));
                                if (!q)
                                        return -ENOMEM;

                                free_and_replace(p, q);
                        }
                }

                *ret_path = TAKE_PTR(p);
        }

        if (ret_fd)
                *ret_fd = TAKE_FD(pfd);

        return r;
}

int chaseat_make_absolute(const char *path, const char *base, char **ret) {
        char *q;
        int r;

        assert(path);
        assert(ret);

        /* A relative result can start with ".." when chaseat() starts below its root. The base may
         * describe a path inside another root. Looking it up on the host could inspect an unrelated inode.
         *
         * The following examples show the returned path and the function's integer return value. The
         * helper only adjusts leading ".." components; it does not resolve symlinks or interior "..".
         *
         *    path              base       *ret                     return
         *    "file"            "/a/b"     "/a/b/file"              0
         *    "./file"          "/a/b"     "/a/b/file"              0
         *    "."               "/a/b"     "/a/b"                   0
         *    ".."              "/a/b"     "/a"                     0
         *    "../file"         "/a/b"     "/a/file"                0
         *    "../../file"      "/a/b"     "/file"                  0
         *    "../../../file"   "/a/b"     "/file"                  0
         *    "../.."           "/a/b"     "/"                      0
         *    "file"            "/"        "/file"                  0
         *    "./file"          "/"        "/file"                  0
         *    "./"              "/"        "/"                      0
         *    "/file"           "/a/b"     "/file"                  0
         *    "/file"           NULL       "/file"                  0
         *    "sub/../file"     "/a/b"     "/a/b/sub/../file"       0
         *    "file"            NULL       unchanged                -EINVAL
         *
         * A relative base is made absolute using the current working directory. With cwd="/work",
         * path="../file" and base="a/b" return *ret="/work/a/file" and 0. If "/a/b" is a host symlink to
         * "/", the first example still returns "/a/b/file" because the prefix is not looked up.
         */
        if (!path_is_absolute(path)) {
                _cleanup_free_ char *base_abs = NULL;

                if (isempty(base))
                        return -EINVAL;

                r = path_make_absolute_cwd(base, &base_abs);
                if (r < 0)
                        return r;

                path_simplify(base_abs);

                const char *suffix;
                while ((suffix = path_startswith(path, ".."))) {
                        char *slash = strrchr(base_abs, '/');
                        assert(slash);
                        if (slash == base_abs)
                                slash[1] = 0;
                        else
                                *slash = 0;
                        path = suffix;
                }

                path += path[0] == '.' && IN_SET(path[1], '/', '\0');
                q = path_join(base_abs, streq(base_abs, "/") ? skip_leading_slash(path) : path);
        } else
                q = strdup(path);
        if (!q)
                return -ENOMEM;

        *ret = q;
        return 0;
}

int chase_split_prefix_filename(const char *path, const char *root, char **ret_dir, char **ret_filename) {
        _cleanup_free_ char *d = NULL, *f = NULL;
        const char *suffix = path;
        int r;

        /* CHASE_PARENT returns the resolved directory itself for paths without a final filename. The
         * filename must be "." relative to that fd, and the directory path must retain a trailing "..".
         *
         *    path           root       ret_dir        ret_filename
         *    "sub/file"     NULL       "sub"          "file"
         *    "file"         NULL       "."            "file"
         *    "."            NULL       "."            "."
         *    ".."           NULL       ".."           "."
         *    "/image/file"  "/image"   "/image"       "file"
         *    "/image"       "/image"   "/image"       "."
         */

        assert(path);
        assert(ret_dir || ret_filename);

        if (isempty(path))
                return -EINVAL;

        r = empty_or_root_harder_to_null(&root);
        if (r < 0 && r != -ENOENT)
                return r;

        if (!empty_or_root(root)) {
                _cleanup_free_ char *root_abs = NULL;

                r = path_make_absolute_cwd(root, &root_abs);
                if (r < 0)
                        return r;

                suffix = path_startswith(path, root_abs);
                if (!suffix)
                        return -EINVAL;
        }

        if (empty_or_root(suffix) || path_equal(suffix, ".") || path_equal(last_path_component(suffix), "..")) {
                if (ret_dir) {
                        d = strdup(path);
                        if (!d)
                                return -ENOMEM;
                }

                if (ret_filename) {
                        f = strdup(".");
                        if (!f)
                                return -ENOMEM;
                }

                r = 0;
        } else {
                r = path_split_prefix_filename(path, ret_dir ? &d : NULL, &f);
                if (r < 0)
                        return r;

                if (ret_dir && !d) {
                        d = strdup(".");
                        if (!d)
                                return -ENOMEM;
                }
        }

        if (ret_dir)
                *ret_dir = TAKE_PTR(d);
        if (ret_filename)
                *ret_filename = TAKE_PTR(f);

        return r;
}

int chase_and_open(
                const char *path,
                const char *root,
                ChaseFlags chase_flags,
                int open_flags,
                char **ret_path) {

        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL, *fname = NULL;
        const char *open_name = NULL;
        int r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));

        if (isempty(path) && !FLAGS_SET(chase_flags, CHASE_EMPTY_PATH))
                return -ENOENT;

        /* Same as chaseat(): a trailing slash asks for a directory. Check before creating anything. */
        if (chase_trailing_slash(path)) {
                r = chase_open_check_directory(chase_flags, open_flags, -EBADSLT);
                if (r < 0)
                        return r;
        }

        if (empty_or_root(root) && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0 &&
            !chase_nofollow_trailing_slash(path, chase_flags))
                /* Shortcut this call if none of the special features of this call are requested */
                return chase_xopenat(AT_FDCWD, path, chase_flags, open_flags, XO_EMPTY_PATH, /* label_context= */ NULL);

        /* The type of the last component is checked when opening it. Like open(), O_CREAT|O_EXCL doesn't
         * follow a symlink there, and O_CREAT through a dangling one is refused in the walk itself. */
        ChaseFlags extra = 0;
        if (FLAGS_SET(open_flags, O_CREAT|O_EXCL))
                extra = CHASE_NOFOLLOW;
        else if (FLAGS_SET(open_flags, O_CREAT) && !FLAGS_SET(chase_flags, CHASE_PARENT))
                extra = CHASE_REFUSE_DANGLING;
        r = chase(path, root, (CHASE_PARENT|CHASE_TRAIL_SLASH|extra|chase_flags)&~(CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET|CHASE_MUST_BE_REGULAR_FS), &p, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        bool directory = chase_strip_trailing_slash(p);

        if (!FLAGS_SET(chase_flags, CHASE_PARENT)) {
                if (FLAGS_SET(chase_flags, CHASE_EXTRACT_FILENAME))
                        /* chase() with CHASE_EXTRACT_FILENAME already returns just the filename in
                         * p — use it directly without redundant extraction. */
                        open_name = path_equal(p, ".") ? NULL : p;
                else {
                        r = chase_split_prefix_filename(p, root, /* ret_dir= */ NULL, &fname);
                        if (r < 0)
                                return r;
                        open_name = path_equal(fname, ".") ? NULL : fname;
                }

                if (directory && open_name) {
                        /* A slash in the path was checked above, this one is from a symlink target */
                        r = chase_open_check_directory(chase_flags, open_flags, -ENOTDIR);
                        if (r < 0)
                                return r;

                        chase_flags |= CHASE_MUST_BE_DIRECTORY;
                }
        }

        _cleanup_close_ int fd = chase_xopenat(path_fd, open_name, chase_flags, open_flags|O_NOFOLLOW, XO_EMPTY_PATH, /* label_context= */ NULL);
        if (fd < 0)
                return fd;

        if (ret_path) {
                if (directory && FLAGS_SET(chase_flags, CHASE_TRAIL_SLASH) && !strextend(&p, "/"))
                        return -ENOMEM;

                *ret_path = TAKE_PTR(p);
        }

        return TAKE_FD(fd);
}

int chase_and_opendir(const char *path, const char *root, ChaseFlags chase_flags, char **ret_path, DIR **ret_dir) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        DIR *d;
        int r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET)));
        assert(ret_dir);

        if (empty_or_root(root) && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0 &&
            !FLAGS_SET(chase_flags, CHASE_NOFOLLOW)) {
                /* Shortcut this call if none of the special features of this call are requested.
                 * opendir() always follows symlinks, hence not with CHASE_NOFOLLOW. */
                d = opendir(path);
                if (!d)
                        return -errno;

                *ret_dir = d;
                return 0;
        }

        r = chase(path, root, chase_flags|CHASE_MUST_BE_DIRECTORY, ret_path ? &p : NULL, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        d = xopendirat(path_fd, /* path= */ NULL, /* flags= */ 0);
        if (!d)
                return -errno;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        *ret_dir = d;
        return 0;
}

int chase_and_stat(const char *path, const char *root, ChaseFlags chase_flags, char **ret_path, struct stat *ret_stat) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        int r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));
        assert(ret_stat);

        if (empty_or_root(root) && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0 &&
            !chase_nofollow_trailing_slash(path, chase_flags))
                /* Shortcut this call if none of the special features of this call are requested. We can't
                 * take the shortcut if CHASE_MUST_BE_* is set because fstatat() alone does not verify the
                 * inode type. */
                return RET_NERRNO(fstatat(AT_FDCWD, path, ret_stat,
                                          FLAGS_SET(chase_flags, CHASE_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0));

        r = chase(path, root, chase_flags, ret_path ? &p : NULL, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        if (fstat(path_fd, ret_stat) < 0)
                return -errno;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return 0;
}

int chase_and_access(const char *path, const char *root, ChaseFlags chase_flags, int access_mode, char **ret_path) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        int r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));

        if (empty_or_root(root) && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0 &&
            !chase_nofollow_trailing_slash(path, chase_flags))
                /* Shortcut this call if none of the special features of this call are requested. */
                return RET_NERRNO(faccessat(AT_FDCWD, path, access_mode,
                                            FLAGS_SET(chase_flags, CHASE_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0));

        r = chase(path, root, chase_flags, ret_path ? &p : NULL, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        r = access_fd(path_fd, access_mode);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return 0;
}

int chase_and_fopen_unlocked(
                const char *path,
                const char *root,
                ChaseFlags chase_flags,
                const char *open_flags,
                char **ret_path,
                FILE **ret_file) {

        _cleanup_free_ char *final_path = NULL;
        _cleanup_close_ int fd = -EBADF;
        int mode_flags, r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_PARENT|CHASE_MUST_BE_DIRECTORY|CHASE_MUST_BE_SOCKET)));
        assert(open_flags);
        assert(ret_file);

        mode_flags = fopen_mode_to_flags(open_flags);
        if (mode_flags < 0)
                return mode_flags;

        fd = chase_and_open(path, root, chase_flags, mode_flags, ret_path ? &final_path : NULL);
        if (fd < 0)
                return fd;

        r = take_fdopen_unlocked(&fd, open_flags, ret_file);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(final_path);

        return 0;
}

int chase_and_unlink(const char *path, const char *root, ChaseFlags chase_flags, int unlink_flags, char **ret_path) {
        _cleanup_free_ char *p = NULL, *fname = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_PARENT|CHASE_MUST_BE_SOCKET|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_DIRECTORY|CHASE_EXTRACT_FILENAME|CHASE_MKDIR_0755|CHASE_MKDIR_0700|CHASE_MKDIR_LABEL)));

        fd = chase_and_open(path, root, chase_flags|CHASE_PARENT|CHASE_NOFOLLOW, O_PATH|O_DIRECTORY, &p);
        if (fd < 0)
                return fd;

        r = chase_split_prefix_filename(p, root, /* ret_dir= */ NULL, &fname);
        if (r < 0)
                return r;

        r = chase_unlinkat(fd, fname, unlink_flags, path);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return 0;
}

int chase_and_open_parent(const char *path, const char *root, ChaseFlags chase_flags, char **ret_filename) {
        int pfd, r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));

        r = chase(path, root, CHASE_PARENT|CHASE_EXTRACT_FILENAME|chase_flags, ret_filename, &pfd);
        if (r < 0)
                return r;

        return pfd;
}

int chase_and_openat_full(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags chase_flags,
                int open_flags,
                LabelContext *label_context,
                char **ret_path) {

        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL, *fname = NULL;
        const char *open_name = NULL;
        int r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_MUST_BE_SOCKET)));

        if (isempty(path) && !FLAGS_SET(chase_flags, CHASE_EMPTY_PATH))
                return -ENOENT;

        /* Same as chaseat(): a trailing slash asks for a directory. Check before creating anything. */
        if (chase_trailing_slash(path)) {
                r = chase_open_check_directory(chase_flags, open_flags, -EBADSLT);
                if (r < 0)
                        return r;
        }

        if (root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0 &&
            !chase_nofollow_trailing_slash(path, chase_flags))
                /* Shortcut this call if none of the special features of this call are requested */
                return chase_xopenat(dir_fd, path, chase_flags, open_flags, XO_EMPTY_PATH, label_context);

        /* Like open(), O_CREAT|O_EXCL doesn't follow a symlink at the end, and O_CREAT through a dangling
         * one is refused in the walk itself */
        ChaseFlags flags = chase_flags|CHASE_TRAIL_SLASH;
        if (!isempty(path))
                flags |= CHASE_PARENT;
        if (FLAGS_SET(open_flags, O_CREAT|O_EXCL))
                flags |= CHASE_NOFOLLOW;
        else if (FLAGS_SET(open_flags, O_CREAT) && !FLAGS_SET(chase_flags, CHASE_PARENT))
                flags |= CHASE_REFUSE_DANGLING;
        r = chaseat_full(root_fd, dir_fd, path, flags&~(CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS), label_context, &p, &path_fd);
        if (r < 0)
                return r;

        bool directory = chase_strip_trailing_slash(p);

        if (!FLAGS_SET(chase_flags, CHASE_PARENT)) {
                if (FLAGS_SET(chase_flags, CHASE_EXTRACT_FILENAME))
                        /* chaseat() with CHASE_EXTRACT_FILENAME already returns just the filename in
                         * p — use it directly without redundant extraction. */
                        open_name = path_equal(p, ".") ? NULL : p;
                else {
                        r = chase_split_prefix_filename(p, /* root= */ NULL, /* ret_dir= */ NULL, &fname);
                        if (r < 0)
                                return r;
                        open_name = path_equal(fname, ".") ? NULL : fname;
                }

                if (directory && open_name) {
                        /* A slash in the path was checked above, this one is from a symlink target */
                        r = chase_open_check_directory(chase_flags, open_flags, -ENOTDIR);
                        if (r < 0)
                                return r;

                        chase_flags |= CHASE_MUST_BE_DIRECTORY;
                }
        }

        _cleanup_close_ int fd = chase_xopenat(path_fd, open_name, chase_flags, open_flags|O_NOFOLLOW, XO_EMPTY_PATH, label_context);
        if (fd < 0)
                return fd;

        if (ret_path) {
                if (directory && FLAGS_SET(chase_flags, CHASE_TRAIL_SLASH) && !strextend(&p, "/"))
                        return -ENOMEM;

                *ret_path = TAKE_PTR(p);
        }

        return TAKE_FD(fd);
}

int chase_and_opendirat(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags, char **ret_path, DIR **ret_dir) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        DIR *d;
        int r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET)));
        assert(ret_dir);

        if (!isempty(path) && root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0 &&
            !FLAGS_SET(chase_flags, CHASE_NOFOLLOW)) {
                /* Shortcut this call if none of the special features of this call are requested.
                 * opendir() always follows symlinks, hence not with CHASE_NOFOLLOW. */
                d = opendir(path);
                if (!d)
                        return -errno;

                *ret_dir = d;
                return 0;
        }

        r = chaseat(root_fd, dir_fd, path, chase_flags|CHASE_MUST_BE_DIRECTORY, ret_path ? &p : NULL, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        d = xopendirat(path_fd, /* path= */ NULL, /* flags= */ 0);
        if (!d)
                return -errno;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        *ret_dir = d;
        return 0;
}

int chase_and_statat(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags, char **ret_path, struct stat *ret_stat) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        int r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));
        assert(ret_stat);

        if (!isempty(path) && root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0 &&
            !chase_nofollow_trailing_slash(path, chase_flags))
                /* Shortcut this call if none of the special features of this call are requested. We can't
                 * take the shortcut if CHASE_MUST_BE_* is set because fstatat() alone does not verify the
                 * inode type. */
                return RET_NERRNO(fstatat(AT_FDCWD, path, ret_stat,
                                          FLAGS_SET(chase_flags, CHASE_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0));

        r = chaseat(root_fd, dir_fd, path, chase_flags, ret_path ? &p : NULL, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        if (fstat(path_fd, ret_stat) < 0)
                return -errno;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return 0;
}

int chase_and_accessat(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags, int access_mode, char **ret_path) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        int r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));

        if (!isempty(path) && root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0 &&
            !chase_nofollow_trailing_slash(path, chase_flags))
                /* Shortcut this call if none of the special features of this call are requested. */
                return RET_NERRNO(faccessat(AT_FDCWD, path, access_mode,
                                            FLAGS_SET(chase_flags, CHASE_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0));

        r = chaseat(root_fd, dir_fd, path, chase_flags, ret_path ? &p : NULL, &path_fd);
        if (r < 0)
                return r;
        assert(path_fd >= 0);

        r = access_fd(path_fd, access_mode);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return 0;
}

int chase_and_fopenat_unlocked(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags chase_flags,
                const char *open_flags,
                char **ret_path,
                FILE **ret_file) {

        _cleanup_free_ char *final_path = NULL;
        _cleanup_close_ int fd = -EBADF;
        int mode_flags, r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_PARENT)));
        assert(open_flags);
        assert(ret_file);

        mode_flags = fopen_mode_to_flags(open_flags);
        if (mode_flags < 0)
                return mode_flags;

        fd = chase_and_openat(root_fd, dir_fd, path, chase_flags, mode_flags, ret_path ? &final_path : NULL);
        if (fd < 0)
                return fd;

        r = take_fdopen_unlocked(&fd, open_flags, ret_file);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(final_path);

        return 0;
}

int chase_and_unlinkat(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags, int unlink_flags, char **ret_path) {
        _cleanup_free_ char *p = NULL, *fname = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(path);
        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_PARENT|CHASE_MUST_BE_SOCKET|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_DIRECTORY|CHASE_EXTRACT_FILENAME|CHASE_MKDIR_0755|CHASE_MKDIR_0700|CHASE_MKDIR_LABEL)));

        fd = chase_and_openat(root_fd, dir_fd, path, chase_flags|CHASE_PARENT|CHASE_NOFOLLOW, O_PATH|O_DIRECTORY, &p);
        if (fd < 0)
                return fd;

        r = chase_split_prefix_filename(p, /* root= */ NULL, /* ret_dir= */ NULL, &fname);
        if (r < 0)
                return r;

        r = chase_unlinkat(fd, fname, unlink_flags, path);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return 0;
}

int chase_and_open_parent_at(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags, char **ret_filename) {
        int pfd, r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP)));

        r = chaseat(root_fd, dir_fd, path, CHASE_PARENT|CHASE_EXTRACT_FILENAME|chase_flags, ret_filename, &pfd);
        if (r < 0)
                return r;

        return pfd;
}
