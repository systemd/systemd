/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>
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
#include "path-util.h"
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

static int chase_statx_is_root(const struct statx *stx, const struct statx *root_stx) {
        assert(stx);
        assert(root_stx);

        if (!statx_inode_same(stx, root_stx))
                return false;

        return statx_mount_same(stx, root_stx);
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

        _cleanup_close_ int fd = openat2(dir_fd, path, &how, sizeof(how));
        if (fd < 0) {
                /* ENOSYS: kernel too old or seccomp filter (systemd's filter returns ENOSYS).
                 * EPERM: Some seccomp profiles of container runtimes use EPERM rather than ENOSYS.
                 * But EPERM might also be returned because we can't access some component of the path. So
                 * we can't cache the result and skip using openat2() if it is blocked with EPERM. Instead
                 * we fall back to userspace chase() if we get EPERM.
                 * EAGAIN: with RESOLVE_IN_ROOT the kernel returns this when a ".." component
                 * (typically from following a symlink like /etc/os-release → ../usr/lib/os-release)
                 * is processed and the global mount_lock or rename_lock seqcount changed during
                 * the walk. Any mount activity anywhere in the system bumps mount_lock, so this
                 * fires reliably while we're still setting up a mount tree. Fall back to the
                 * regular chase loop, which handles root boundaries without openat2(). Don't
                 * cache this — the condition is per-call, not a kernel/sandbox capability. */
                if (errno == ENOSYS)
                        can_openat2 = false;
                if (IN_SET(errno, ENOSYS, EPERM, EAGAIN))
                        return -EOPNOTSUPP;
                return -errno;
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

static int chaseat_walk(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags flags,
                LabelContext *label_context,
                char **ret_path,
                int *ret_fd,
                bool *final_from_symlink) {

        int r;

        /* The caller initializes *final_from_symlink to false; it is only meaningful on success, see
         * chaseat_internal() below. */
        assert(final_from_symlink);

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
         * Algorithmically this operates on two path buffers: "done" are the components of the path we
         * already processed and resolved symlinks, "." and ".." of. "todo" are the components of the path we
         * still need to process. On each iteration, we move one component from "todo" to "done", processing
         * its special meaning each time. We always keep an O_PATH fd to the component we are currently
         * processing, thus keeping lookup races to a minimum.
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
         *    returned. This is useful if a caller wants to trace the path through the file system verbosely.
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
                if (r > 0)
                        root_fd = XAT_FDROOT;
        }

        /* If dir_fd points to the host's root directory and there is no chroot boundary, normalize it
         * to XAT_FDROOT so the shortcut path can kick in. */
        r = dir_fd_is_root(dir_fd);
        if (r < 0)
                return r;
        if (r > 0 && root_fd == XAT_FDROOT)
                dir_fd = XAT_FDROOT;

        /* dir_fd == XAT_FDROOT means "start at root_fd". An absolute path is always resolved relative to
         * root_fd, regardless of what dir_fd points to. */
        if (dir_fd == XAT_FDROOT || path_is_absolute(path))
                dir_fd = root_fd;

        bool append_trail_slash = false;
        if (!isempty(path) && ENDSWITH_SET(path, "/", "/.")) {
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

        if (!ret_path && !isempty(path)) {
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

        if (root_fd == XAT_FDROOT && !ret_path && !isempty(path) && (flags & CHASE_NO_SHORTCUT_MASK) == 0) {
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

        _cleanup_free_ char *done = NULL;
        if (need_absolute) {
                done = strdup("/");
                if (!done)
                        return -ENOMEM;
        }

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
        if (root_fd != XAT_FDROOT) {
                if (root_fd == dir_fd)
                        root_stx = stx;
                else {
                        r = chase_statx(root_fd, flags, &root_stx);
                        if (r < 0)
                                return r;
                }
        }

        _cleanup_free_ char *buffer = strdup(path);
        if (!buffer)
                return -ENOMEM;

        const char *todo = buffer;
        bool exists = true;

        /* The length of the tail of 'todo' that stems from the caller's path rather than from the
         * destination of a symlink we followed. Only components in that tail are created by
         * CHASE_MKDIR_0755/CHASE_MKDIR_0700, so that we never create directories in locations a symlink
         * points us to. */
        size_t caller_todo_len = strlen(buffer);
        for (unsigned n_steps = 0;; n_steps++) {
                _cleanup_free_ char *first = NULL;
                _cleanup_close_ int child = -EBADF;
                struct statx stx_child;
                const char *e;

                /* If people change our tree behind our back, they might send us in circles. Put a limit on
                 * things */
                if (n_steps > CHASE_MAX)
                        return -ELOOP;

                r = path_find_first_component(&todo, /* accept_dot_dot= */ true, &e);
                if (r < 0)
                        return r;
                if (r == 0) /* We reached the end. */
                        break;

                first = strndup(e, r);
                if (!first)
                        return -ENOMEM;

                bool from_caller = strlen(e) <= caller_todo_len;

                /* Two dots? Then chop off the last bit of what we already found out. */
                if (streq(first, "..")) {
                        _cleanup_free_ char *parent = NULL;
                        _cleanup_close_ int fd_parent = -EBADF;
                        struct statx stx_parent;

                        /* If we already are at the top, then going up will not change anything. This is
                         * in-line with how the kernel handles this. We check this both by path and by
                         * inode/mount identity check. The latter is load-bearing if concurrent access of the
                         * root tree we operate in is allowed, where an inode is moved up the tree while we
                         * look at it, and thus get the current path wrong and think we are deeper down than
                         * we actually are.
                         *
                         * The path-based fast path is only valid when the caller started at the root fd:
                         * otherwise 'done' being empty just means we haven't descended past the starting
                         * dir_fd, not that we're at the chroot boundary. */
                        if (root_fd != XAT_FDROOT) {
                                bool is_root = root_fd == dir_fd && empty_or_root(done);
                                if (!is_root) {
                                        r = chase_statx_is_root(&stx, &root_stx);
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

                        fd_parent = xopenat(fd, "..", O_NOFOLLOW|O_PATH|O_DIRECTORY);
                        if (fd_parent < 0)
                                return fd_parent;

                        r = chase_statx(fd_parent, flags, &stx_parent);
                        if (r < 0)
                                return r;

                        /* If we opened the same directory, that _may_ indicate that we're at the host root
                         * directory. Let's confirm that in more detail with dir_fd_is_root(). And if so,
                         * going up won't change anything. */
                        if (statx_inode_same(&stx_parent, &stx)) {
                                r = dir_fd_is_root(fd);
                                if (r < 0)
                                        return r;
                                if (r > 0) {
                                        if (FLAGS_SET(flags, CHASE_STEP))
                                                goto chased_one;
                                        continue;
                                }
                        }

                        r = path_extract_directory(done, &parent);
                        if (r >= 0) {
                                assert(!need_absolute || path_is_absolute(parent));
                                free_and_replace(done, parent);
                        } else if (r == -EDESTADDRREQ) {
                                /* 'done' contains filename only (i.e. no slash). */
                                assert(!need_absolute);
                                done = mfree(done);
                        } else if (r == -EADDRNOTAVAIL) {
                                /* 'done' is "/". This branch should already be handled above via the
                                 * is_root check. */
                                assert_not_reached();
                        } else if (r == -EINVAL) {
                                /* 'done' is empty (we haven't descended past the starting dir_fd yet), or
                                 * ends with '..'. In both cases we're traversing above the starting point
                                 * (valid when root_fd is XAT_FDROOT, or when dir_fd was below root_fd to
                                 * start with), so record another '..' in 'done'. */
                                assert(!need_absolute);

                                if (!isempty(done) && !path_is_valid(done))
                                        return -EINVAL;

                                if (!path_extend(&done, ".."))
                                        return -ENOMEM;
                        } else
                                return r;

                        if (FLAGS_SET(flags, CHASE_STEP))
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
                        if (FLAGS_SET(flags, CHASE_PARENT) && isempty(todo)) {
                                _cleanup_close_ int fd_grandparent = -EBADF;
                                struct statx stx_grandparent;

                                /* A normalized path ending in ".." has no filename to open in its parent.
                                 * The returned fd refers to the result itself, as it does for "." and "/".
                                 * The root directory must also remain inside the root boundary. */
                                bool stay = empty_or_root(done) || path_equal(last_path_component(done), "..");
                                if (!stay && root_fd != XAT_FDROOT) {
                                        r = chase_statx_is_root(&stx_parent, &root_stx);
                                        if (r < 0)
                                                return r;

                                        stay = r > 0;
                                }
                                if (stay) {
                                        stx = stx_parent;
                                        close_and_replace(fd, fd_parent);
                                        break;
                                }

                                fd_grandparent = xopenat(fd_parent, "..", O_NOFOLLOW|O_PATH|O_DIRECTORY);
                                if (fd_grandparent < 0)
                                        return fd_grandparent;

                                r = chase_statx(fd_grandparent, flags, &stx_grandparent);
                                if (r < 0)
                                        return r;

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
                        if (r != -ENOENT)
                                return r;

                        if (!isempty(todo) && !path_is_safe(todo)) /* Refuse parent/mkdir handling if suffix contains ".." or something weird */
                                return r;

                        mode_t mkdir_mode = chase_mkdir_flags_to_mode(flags);
                        if (mkdir_mode != 0 && from_caller && (!isempty(todo) || !(flags & (CHASE_PARENT|CHASE_NONEXISTENT)))) {
                                child = xopenat_full_label(
                                                fd,
                                                first,
                                                O_DIRECTORY|O_CREAT|O_EXCL|O_NOFOLLOW|O_PATH,
                                                FLAGS_SET(flags, CHASE_MKDIR_LABEL) ? XO_LABEL : 0,
                                                mkdir_mode,
                                                label_context);
                                if (child < 0)
                                        return child;
                        } else if (FLAGS_SET(flags, CHASE_PARENT) && isempty(todo)) {
                                if (!path_extend(&done, first))
                                        return -ENOMEM;

                                *final_from_symlink = !from_caller;

                                break;
                        } else if (FLAGS_SET(flags, CHASE_NONEXISTENT)) {
                                if (!path_extend(&done, first, todo))
                                        return -ENOMEM;

                                exists = false;
                                break;
                        } else
                                return r;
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

                if (S_ISLNK(stx_child.stx_mode) && !(FLAGS_SET(flags, CHASE_NOFOLLOW) && isempty(todo))) {
                        _cleanup_free_ char *destination = NULL;

                        if (FLAGS_SET(flags, CHASE_PROHIBIT_SYMLINKS))
                                return log_prohibited_symlink(child, flags);

                        r = readlinkat_malloc(fd, first, &destination);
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

                                if (FLAGS_SET(flags, CHASE_SAFE)) {
                                        r = statx_unsafe_transition(&stx_child, &stx);
                                        if (r < 0)
                                                return r;
                                        if (r > 0)
                                                return log_unsafe_transition(child, fd, path, flags);
                                }

                                r = chase_verify_mode(fd, &stx, path, flags);
                                if (r < 0)
                                        return r;

                                if (dir_fd != root_fd)
                                        need_absolute = true;

                                r = free_and_strdup(&done, need_absolute ? "/" : NULL);
                                if (r < 0)
                                        return r;
                        }

                        /* Prefix what's left to do with what we just read, and start the loop again, but
                         * remain in the current directory. What's left of the caller's path remains at the
                         * end of the new buffer, minus any leading slashes path_extend() might merge. */
                        caller_todo_len = MIN(caller_todo_len, strlen(todo + strspn(todo, "/")));

                        if (!path_extend(&destination, todo))
                                return -ENOMEM;

                        free_and_replace(buffer, destination);
                        todo = buffer;

                        if (FLAGS_SET(flags, CHASE_STEP))
                                goto chased_one;

                        continue;
                }

                r = chase_verify_mode(child, &stx_child, path, flags);
                if (r < 0)
                        return r;

                /* If this is not a symlink, then let's just add the name we read to what we already verified. */
                if (!path_extend(&done, first))
                        return -ENOMEM;

                if (FLAGS_SET(flags, CHASE_PARENT) && isempty(todo))
                        break;

                /* And iterate again, but go one directory further down. */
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
                                chase_split_prefix_filename(done ?: ".", /* root= */ NULL, /* ret_dir= */ NULL, &f) :
                                path_extract_filename(done ?: ".", &f);
                        if (r < 0)
                                return r;

                        free_and_replace(done, f);
                }

                if (!done) {
                        assert(!need_absolute || FLAGS_SET(flags, CHASE_EXTRACT_FILENAME));
                        done = strdup(".");
                        if (!done)
                                return -ENOMEM;
                }

                if (append_trail_slash)
                        if (!strextend(&done, "/"))
                                return -ENOMEM;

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
                const char *e;

                if (!done) {
                        assert(!need_absolute);
                        done = strdup(append_trail_slash ? "./" : ".");
                        if (!done)
                                return -ENOMEM;
                }

                /* todo may contain slashes at the beginning. */
                r = path_find_first_component(&todo, /* accept_dot_dot= */ true, &e);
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

static int chaseat_internal(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags flags,
                LabelContext *label_context,
                char **ret_path,
                int *ret_fd,
                bool *ret_final_from_symlink) {

        bool final_from_symlink = false;
        int r;

        /* If ret_final_from_symlink is non-NULL, it is set to true if CHASE_PARENT is specified, the final
         * component does not exist, and it stems from the destination of a symlink we followed rather than
         * from the specified path itself. chase_and_open() and chase_and_openat_full() use this to refuse
         * creating the final directory in that case, like the CHASE_MKDIR_* logic refuses to create
         * missing intermediary directories referenced by symlink destinations. */

        r = chaseat_walk(root_fd, dir_fd, path, flags, label_context, ret_path, ret_fd, &final_from_symlink);
        if (r < 0)
                return r;

        if (ret_final_from_symlink)
                *ret_final_from_symlink = final_from_symlink;

        return r;
}

int chaseat_full(
                int root_fd,
                int dir_fd,
                const char *path,
                ChaseFlags flags,
                LabelContext *label_context,
                char **ret_path,
                int *ret_fd) {

        return chaseat_internal(root_fd, dir_fd, path, flags, label_context, ret_path, ret_fd, /* ret_final_from_symlink= */ NULL);
}

static int chase_internal(
                const char *path,
                const char *root,
                ChaseFlags flags,
                char **ret_path,
                int *ret_fd,
                bool *ret_final_from_symlink) {

        _cleanup_free_ char *root_abs = NULL, *absolute = NULL, *p = NULL;
        _cleanup_close_ int fd = -EBADF, pfd = -EBADF;
        bool final_from_symlink = false;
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

        r = chaseat_internal(
                        fd,
                        fd,
                        path,
                        (flags & ~CHASE_PREFIX_ROOT)|CHASE_EMPTY_PATH,
                        /* label_context= */ NULL,
                        ret_path ? &p : NULL,
                        ret_fd ? &pfd : NULL,
                        &final_from_symlink);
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
        if (ret_final_from_symlink)
                *ret_final_from_symlink = final_from_symlink;

        return r;
}

int chase(const char *path, const char *root, ChaseFlags flags, char **ret_path, int *ret_fd) {
        return chase_internal(path, root, flags, ret_path, ret_fd, /* ret_final_from_symlink= */ NULL);
}

static bool chase_refuse_create(ChaseFlags chase_flags, int open_flags, bool final_from_symlink) {
        /* Never create the final directory if its name stems from the destination of a symlink, under the
         * same rules CHASE_MKDIR_0755/CHASE_MKDIR_0700 apply to intermediary directories. Note that
         * chase_xopenat() implies O_DIRECTORY for CHASE_MUST_BE_DIRECTORY, hence do so here too. */
        if (FLAGS_SET(chase_flags, CHASE_MUST_BE_DIRECTORY))
                open_flags |= O_DIRECTORY;

        return final_from_symlink &&
                FLAGS_SET(open_flags, O_CREAT|O_DIRECTORY) &&
                chase_mkdir_flags_to_mode(chase_flags) != 0;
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

        if (empty_or_root(root) && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0)
                /* Shortcut this call if none of the special features of this call are requested */
                return chase_xopenat(AT_FDCWD, path, chase_flags, open_flags, XO_EMPTY_PATH, /* label_context= */ NULL);

        bool final_from_symlink;
        r = chase_internal(path, root, (CHASE_PARENT|chase_flags)&~(CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS), &p, &path_fd, &final_from_symlink);
        if (r < 0)
                return r;
        assert(path_fd >= 0);
        if (!FLAGS_SET(chase_flags, CHASE_PARENT) && chase_refuse_create(chase_flags, open_flags, final_from_symlink))
                return -ENOENT;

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
        }

        r = chase_xopenat(path_fd, open_name, chase_flags, open_flags|O_NOFOLLOW, XO_EMPTY_PATH, /* label_context= */ NULL);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return r;
}

int chase_and_opendir(const char *path, const char *root, ChaseFlags chase_flags, char **ret_path, DIR **ret_dir) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        DIR *d;
        int r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET)));
        assert(ret_dir);

        if (empty_or_root(root) && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0) {
                /* Shortcut this call if none of the special features of this call are requested */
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

        if (empty_or_root(root) && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0)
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

        if (empty_or_root(root) && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0)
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

        if (unlinkat(fd, fname, unlink_flags) < 0)
                return -errno;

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

        if (root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0)
                /* Shortcut this call if none of the special features of this call are requested */
                return chase_xopenat(dir_fd, path, chase_flags, open_flags, XO_EMPTY_PATH, label_context);

        ChaseFlags flags = chase_flags;
        if (!isempty(path))
                flags |= CHASE_PARENT;
        bool final_from_symlink;
        r = chaseat_internal(root_fd, dir_fd, path, flags&~(CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_REGULAR_FS), label_context, &p, &path_fd, &final_from_symlink);
        if (r < 0)
                return r;
        if (!FLAGS_SET(chase_flags, CHASE_PARENT) && chase_refuse_create(chase_flags, open_flags, final_from_symlink))
                return -ENOENT;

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
        }

        r = chase_xopenat(path_fd, open_name, chase_flags, open_flags|O_NOFOLLOW, XO_EMPTY_PATH, label_context);
        if (r < 0)
                return r;

        if (ret_path)
                *ret_path = TAKE_PTR(p);

        return r;
}

int chase_and_opendirat(int root_fd, int dir_fd, const char *path, ChaseFlags chase_flags, char **ret_path, DIR **ret_dir) {
        _cleanup_close_ int path_fd = -EBADF;
        _cleanup_free_ char *p = NULL;
        DIR *d;
        int r;

        assert(!(chase_flags & (CHASE_NONEXISTENT|CHASE_STEP|CHASE_MUST_BE_REGULAR|CHASE_MUST_BE_SOCKET)));
        assert(ret_dir);

        if (!isempty(path) && root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & CHASE_NO_SHORTCUT_MASK) == 0) {
                /* Shortcut this call if none of the special features of this call are requested */
                d = opendir(path);
                if (!d)
                        return -errno;

                *ret_dir = d;
                return 0;
        }

        r = chaseat(root_fd, dir_fd, path, chase_flags, ret_path ? &p : NULL, &path_fd);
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

        if (!isempty(path) && root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0)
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

        if (!isempty(path) && root_fd == XAT_FDROOT && dir_fd == AT_FDCWD && !ret_path && (chase_flags & (CHASE_NO_SHORTCUT_MASK|CHASE_MUST_BE_ANY)) == 0)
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

        if (unlinkat(fd, fname, unlink_flags) < 0)
                return -errno;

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
