/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/bpf.h>
#include <unistd.h>

#include "alloc-util.h"
#include "bpf-program.h"
#include "bpf-util.h"
#include "errno-util.h"
#include "escape.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fdset.h"
#include "fs-util.h"
#include "log.h"
#include "parse-util.h"
#include "path-util.h"
#include "serialize.h"
#include "set.h"
#include "string-table.h"
#include "string-util.h"

static const char *const bpf_cgroup_attach_type_table[__MAX_BPF_ATTACH_TYPE] = {
        [BPF_CGROUP_INET_INGRESS] =     "ingress",
        [BPF_CGROUP_INET_EGRESS] =      "egress",
        [BPF_CGROUP_INET_SOCK_CREATE] = "sock_create",
        [BPF_CGROUP_SOCK_OPS] =         "sock_ops",
        [BPF_CGROUP_DEVICE] =           "device",
        [BPF_CGROUP_INET4_BIND] =       "bind4",
        [BPF_CGROUP_INET6_BIND] =       "bind6",
        [BPF_CGROUP_INET4_CONNECT] =    "connect4",
        [BPF_CGROUP_INET6_CONNECT] =    "connect6",
        [BPF_CGROUP_INET4_POST_BIND] =  "post_bind4",
        [BPF_CGROUP_INET6_POST_BIND] =  "post_bind6",
        [BPF_CGROUP_UDP4_SENDMSG] =     "sendmsg4",
        [BPF_CGROUP_UDP6_SENDMSG] =     "sendmsg6",
        [BPF_CGROUP_SYSCTL] =           "sysctl",
        [BPF_CGROUP_UDP4_RECVMSG] =     "recvmsg4",
        [BPF_CGROUP_UDP6_RECVMSG] =     "recvmsg6",
        [BPF_CGROUP_GETSOCKOPT] =       "getsockopt",
        [BPF_CGROUP_SETSOCKOPT] =       "setsockopt",
};

DEFINE_STRING_TABLE_LOOKUP(bpf_cgroup_attach_type, int);

DEFINE_HASH_OPS_WITH_KEY_DESTRUCTOR(bpf_program_hash_ops, void, trivial_hash_func, trivial_compare_func, bpf_program_free);

#if HAVE_LIBBPF
int bpf_program_supported(void) {
        static int cached = 0;
        int r;

        if (cached != 0)
                return cached;

        /* This checks whether we can use libbpf, whether the bpf() system call works for us and whether the
         * kernel supports attaching BPF programs to cgroups. */

        r = dlopen_bpf(LOG_DEBUG);
        if (r < 0)
                return cached = r;

        /* First, check whether we may create BPF objects at all, by creating a trivial map. (This is subject to
         * the same restrictions for unprivileged users as loading BPF_PROG_TYPE_CGROUP_SKB programs.) */
        _cleanup_close_ int map_fd = compat_bpf_map_create(
                        BPF_MAP_TYPE_ARRAY,
                        /* map_name= */ NULL,
                        /* key_size= */ sizeof(uint32_t),
                        /* value_size= */ sizeof(uint32_t),
                        /* max_entries= */ 1,
                        /* opts= */ NULL);
        if (map_fd < 0)
                return cached = log_debug_errno(errno, "Can't create BPF map, assuming BPF is not supported: %m");

        /* Unfortunately the kernel allows us to create BPF objects, including BPF_PROG_TYPE_CGROUP_SKB
         * programs, even when CONFIG_CGROUP_BPF is turned off at kernel compilation time. This sucks of course:
         * why does it allow us to create a cgroup BPF program if we can't do a thing with it later?
         *
         * We detect this case by issuing the BPF_PROG_DETACH bpf() call with invalid file descriptors: if
         * CONFIG_CGROUP_BPF is turned off, then the call will fail early with EINVAL. If it is turned on the
         * parameters are validated however, and that'll fail with EBADF then.
         *
         * The check seems also important when we are running with sanitizers. With sanitizers (at least with
         * LLVM v20), the following check and other bpf() calls fails even if the kernel supports BPF. To
         * avoid unexpected fail when running with sanitizers, let's explicitly check if bpf() syscall works.
         *
         * BPF_CGROUP_INET_EGRESS is supported since kernel v4.10 (0e33661de493db325435d565a4a722120ae4cbf3). */

        if (sym_bpf_prog_detach2(/* prog_fd= */ -EBADF, /* attachable_fd= */ -EBADF, BPF_CGROUP_INET_EGRESS) < 0) {
                if (errno == EBADF) /* YAY! */
                        return cached = true;

                return cached = log_debug_errno(errno, "Didn't get EBADF from invalid BPF_PROG_DETACH call: %m");
        }

        return cached = log_debug_errno(SYNTHETIC_ERRNO(EBADE),
                                        "Wut? Kernel accepted our invalid BPF_PROG_DETACH call? Something is weird, assuming BPF is broken and hence not supported.");
}

int bpf_program_new_from_bpffs_path(const char *path, BPFProgram **ret) {
        _cleanup_(bpf_program_freep) BPFProgram *p = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(path);
        assert(ret);

        r = dlopen_bpf(LOG_DEBUG);
        if (r < 0)
                return r;

        fd = sym_bpf_obj_get(path);
        if (fd < 0)
                return -errno;

        p = new(BPFProgram, 1);
        if (!p)
                return -ENOMEM;

        *p = (BPFProgram) {
                .kernel_fd = TAKE_FD(fd),
        };

        *ret = TAKE_PTR(p);
        return 0;
}

int bpf_program_cgroup_attach(BPFProgram *p, int type, const char *path, uint32_t flags) {
        _cleanup_free_ char *copy = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(p);
        assert(p->kernel_fd >= 0);
        assert(type >= 0);
        assert(path);

        if (!IN_SET(flags, 0, BPF_F_ALLOW_OVERRIDE, BPF_F_ALLOW_MULTI))
                return -EINVAL;

        /* We need to track which cgroup the program is attached to, and we can only track one attachment, hence let's
        * refuse this early. */
        if (p->attached_path) {
                if (!path_equal(p->attached_path, path))
                        return -EBUSY;
                if (p->attached_type != type)
                        return -EBUSY;
                if (p->attached_flags != flags)
                        return -EBUSY;

                /* Here's a shortcut: if we previously attached this program already, then we don't have to do so
                 * again. Well, with one exception: if we are in BPF_F_ALLOW_OVERRIDE mode then someone else might have
                 * replaced our program since the last time, hence let's reattach it again, just to be safe. In flags
                 * == 0 mode this is not an issue since nobody else can replace our program in that case, and in flags
                 * == BPF_F_ALLOW_MULTI mode any other's program would be installed in addition to ours hence ours
                 * would remain in effect. */
                if (flags != BPF_F_ALLOW_OVERRIDE)
                        return 0;
        }

        r = dlopen_bpf(LOG_DEBUG);
        if (r < 0)
                return r;

        copy = strdup(path);
        if (!copy)
                return -ENOMEM;

        fd = xopenat(AT_FDCWD, path, O_DIRECTORY|O_RDONLY);
        if (fd < 0)
                return fd;

        if (sym_bpf_prog_attach(p->kernel_fd, fd, type, flags) < 0)
                return -errno;

        free_and_replace(p->attached_path, copy);
        p->attached_type = type;
        p->attached_flags = flags;

        return 0;
}

int bpf_program_cgroup_detach(BPFProgram *p) {
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(p);

        if (!p->attached_path)
                return -EUNATCH;

        fd = xopenat(AT_FDCWD, p->attached_path, O_DIRECTORY|O_RDONLY);
        if (fd < 0) {
                if (fd != -ENOENT)
                        return fd;

                /* If the cgroup does not exist anymore, then we don't have to explicitly detach, it got detached
                 * implicitly by the removal, hence don't complain */

        } else {
                r = dlopen_bpf(LOG_DEBUG);
                if (r < 0)
                        return r;

                /* If the program is not attached to the cgroup anymore (e.g. because the cgroup was removed
                 * and created again since), there's nothing to detach either */
                if (sym_bpf_prog_detach2(p->kernel_fd, fd, p->attached_type) < 0 && errno != ENOENT)
                        return -errno;
        }

        p->attached_path = mfree(p->attached_path);

        return 0;
}

int bpf_program_get_id_by_fd(int prog_fd, uint32_t *ret_id) {
        struct bpf_prog_info info = {};
        uint32_t info_len = sizeof(info);
        int r;

        assert(prog_fd >= 0);
        assert(ret_id);

        r = dlopen_bpf(LOG_DEBUG);
        if (r < 0)
                return r;

        if (sym_bpf_obj_get_info_by_fd(prog_fd, &info, &info_len) < 0)
                return -errno;

        *ret_id = info.id;
        return 0;
}

#else /* ! HAVE_LIBBPF */
int bpf_program_supported(void) {
        return false;
}

int bpf_program_new_from_bpffs_path(const char *path, BPFProgram **ret) {
        return -EOPNOTSUPP;
}

int bpf_program_cgroup_attach(BPFProgram *p, int type, const char *path, uint32_t flags) {
        return -EOPNOTSUPP;
}

int bpf_program_cgroup_detach(BPFProgram *p) {
        assert(p);

        if (!p->attached_path)
                return -EUNATCH;

        return -EOPNOTSUPP;
}

int bpf_program_get_id_by_fd(int prog_fd, uint32_t *ret_id) {
        return -EOPNOTSUPP;
}
#endif

BPFProgram *bpf_program_free(BPFProgram *p) {
        if (!p)
                return NULL;
        /* Unfortunately, the kernel currently doesn't implicitly detach BPF programs from their cgroups when the last
         * fd to the BPF program is closed. This has nasty side-effects since this means that abnormally terminated
         * programs that attached one of their BPF programs to a cgroup will leave this program pinned for good with
         * zero chance of recovery, until the cgroup is removed. This is particularly problematic if the cgroup in
         * question is the root cgroup (or any other cgroup belonging to a service that cannot be restarted during
         * operation, such as dbus), as the memory for the BPF program can only be reclaimed through a reboot. To
         * counter this, we track closely to which cgroup a program was attached to and will detach it on our own
         * whenever we close the BPF fd. */
        (void) bpf_program_cgroup_detach(p);

        safe_close(p->kernel_fd);
        free(p->attached_path);

        return mfree(p);
}

int bpf_program_detach_and_free(BPFProgram **p) {
        int r;

        assert(p);

        /* Like bpf_program_free(), but if detaching fails (e.g. because libbpf is not available), keeps the
         * program, so that we don't lose track of an attachment that remains in effect. */

        if (!*p)
                return 0;

        r = bpf_program_cgroup_detach(*p);
        if (r < 0 && r != -EUNATCH)
                return r;

        *p = bpf_program_free(*p);
        return 0;
}

int bpf_program_detach_and_free_set(Set **set) {
        BPFProgram *p;
        int r, ret = 0;

        assert(set);

        /* Same as above, but for a set of programs. Returns the first error, if any program had to be kept. */

        SET_FOREACH(p, *set) {
                r = bpf_program_cgroup_detach(p);
                if (r < 0 && r != -EUNATCH) {
                        RET_GATHER(ret, r);
                        continue;
                }

                assert_se(set_remove(*set, p) == p);
                bpf_program_free(p);
        }

        if (set_isempty(*set))
                *set = set_free(*set);

        return ret;
}

int bpf_program_serialize_attachment(
                FILE *f,
                FDSet *fds,
                const char *key,
                BPFProgram *p) {

        _cleanup_free_ char *escaped = NULL;
        int copy, r;

        if (!p || !p->attached_path)
                return 0;

        assert(p->kernel_fd >= 0);

        escaped = cescape(p->attached_path);
        if (!escaped)
                return -ENOMEM;

        copy = fdset_put_dup(fds, p->kernel_fd);
        if (copy < 0)
                return log_error_errno(copy, "Failed to add BPF kernel fd to serialize: %m");

        r = serialize_item_format(
                        f,
                        key,
                        "%i %s %s",
                        copy,
                        bpf_cgroup_attach_type_to_string(p->attached_type),
                        escaped);
        if (r < 0)
                return r;

        /* After serialization, let's forget the fact that this program is attached. The attachment — if you
         * so will — is now 'owned' by the serialization, and not us anymore. Why does that matter? Because
         * of BPF's less-than-ideal lifecycle handling: to detach a program from a cgroup we have to
         * explicitly do so, it's not done implicitly on close(). Now, since we are serializing here we don't
         * want the program to be detached while freeing things, so that the attachment can be retained after
         * deserializing again. bpf_program_free() implicitly detaches things, if attached_path is non-NULL,
         * hence we set it to NULL here. */

        p->attached_path = mfree(p->attached_path);
        return 0;
}

int bpf_program_serialize_attachment_set(FILE *f, FDSet *fds, const char *key, Set *set) {
        BPFProgram *p;
        int r;

        SET_FOREACH(p, set) {
                r = bpf_program_serialize_attachment(f, fds, key, p);
                if (r < 0)
                        return r;
        }

        return 0;
}

int bpf_program_deserialize_attachment(const char *v, FDSet *fds, BPFProgram **bpfp) {
        _cleanup_free_ char *sfd = NULL, *sat = NULL, *unescaped = NULL;
        _cleanup_(bpf_program_freep) BPFProgram *p = NULL;
        _cleanup_close_ int fd = -EBADF;
        ssize_t l;
        int ifd, at, r;

        assert(v);
        assert(bpfp);

        /* Extract first word: the fd number */
        r = extract_first_word(&v, &sfd, /* separators= */ NULL, /* flags= */ 0);
        if (r < 0)
                return r;
        if (r == 0)
                return -EINVAL;

        ifd = parse_fd(sfd);
        if (ifd < 0)
                return ifd;

        /* Extract second word: the attach type */
        r = extract_first_word(&v, &sat, /* separators= */ NULL, /* flags= */ 0);
        if (r < 0)
                return r;
        if (r == 0)
                return -EINVAL;

        at = bpf_cgroup_attach_type_from_string(sat);
        if (at < 0)
                return at;

        /* The rest is the path */
        if (isempty(v))
                return -EINVAL;

        l = cunescape(v, /* flags= */ 0, &unescaped);
        if (l < 0)
                return l;

        fd = fdset_remove(fds, ifd);
        if (fd < 0)
                return fd;

        p = new(BPFProgram, 1);
        if (!p)
                return -ENOMEM;

        *p = (BPFProgram) {
                .kernel_fd = TAKE_FD(fd),
                .attached_path = TAKE_PTR(unescaped),
                .attached_type = at,
        };

        if (*bpfp)
                bpf_program_free(*bpfp);

        *bpfp = TAKE_PTR(p);
        return 0;
}

int bpf_program_deserialize_attachment_set(const char *v, FDSet *fds, Set **bpfsetp) {
        BPFProgram *p = NULL;
        int r;

        assert(v);
        assert(bpfsetp);

        r = bpf_program_deserialize_attachment(v, fds, &p);
        if (r < 0)
                return r;

        r = set_ensure_consume(bpfsetp, &bpf_program_hash_ops, p);
        if (r < 0)
                return r;

        return 0;
}
