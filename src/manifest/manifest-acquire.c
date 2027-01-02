/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/magic.h>
#include <linux/msdos_fs.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "blockdev-util.h"
#include "build-path.h"
#include "chase.h"
#include "chattr-util.h"
#include "data-fd-util.h"
#include "devnum-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "hashmap.h"
#include "import-util.h"
#include "io-util.h"
#include "iovec-util.h"
#include "log.h"
#include "manifest-acquire.h"
#include "manifest-util.h"
#include "memstream-util.h"
#include "mkdir.h"
#include "nulstr-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"
#include "tmpfile-util.h"
#include "uapi16-manifest.h"
#include "user-util.h"
#include "web-util.h"
#include "xattr-util.h"

typedef struct AcquireDirectory {
        Uapi16Object object;
        bool created; /* Whether we created it, i.e. it still carries our restrictive initial access mode */
} AcquireDirectory;

typedef struct AcquireContext {
        const char *base_url;
        bool require_digest;
        int root_fd;

        /* Whether acquire_object_handler() failed (and logged about it already), rather than the reader */
        bool handler_failed;

        /* The fields we act on, everything else listed in the manifest is ignored */
        ManifestField fields;

        /* The directories we are currently in, starting with the top-level directory (whose name is NULL).
         * Their metadata is applied when we leave them, i.e. once their contents are complete, since
         * creating the contents changes the modification time, and immutable directories cannot get any
         * contents anymore. The manifest lists the file objects in tree order (which the reader enforces),
         * i.e. the contents of a directory immediately follow it, hence a stack suffices. */
        AcquireDirectory *directories;
        size_t n_directories;

        /* Directories we create are inaccessible to others until their contents are complete, as
         * those might be protected by the access mode of the directory alone. Once complete, they get
         * the access mode the manifest carries, or this one if it carries none. */
        mode_t directory_mode;

        /* The last directory that is marked invalid. Everything in it is invalid too, and as the manifest
         * is in tree order its contents immediately follow it. */
        char *invalid_directory;

        /* The first object we created for each inode token, so that we can hard link later ones to it:
         * inode token → InodeEntry */
        Hashmap *inodes;

        uint64_t n_acquired;
        uint64_t n_skipped_invalid;    /* Objects skipped, as they are marked invalid */
        uint64_t n_skipped_incomplete; /* Objects skipped, as the manifest lacks information about them */
        uint64_t n_skipped_by_fields;  /* Objects skipped, as their inode type is not selected via --field= */
        uint64_t n_metadata_incomplete; /* Inodes whose metadata could not be applied fully, as the file
                                         * system, the kernel or our privileges did not permit it */
} AcquireContext;

typedef struct InodeEntry {
        uint64_t token;
        mode_t type;
        char name[];
} InodeEntry;

static void acquire_context_done(AcquireContext *c) {
        assert(c);

        c->inodes = hashmap_free(c->inodes);
        c->invalid_directory = mfree(c->invalid_directory);

        FOREACH_ARRAY(d, c->directories, c->n_directories)
                uapi16_object_done(&d->object);

        c->directories = mfree(c->directories);
        c->n_directories = 0;
}

static int urlescape_path(const char *path, char **ret) {
        assert(path);
        assert(ret);

        /* Percent-encodes each component of the specified path, but leaves the slashes between them */

        _cleanup_(memstream_done) MemStream m = {};
        FILE *f = memstream_init(&m);
        if (!f)
                return -ENOMEM;

        for (const char *p = path; *p;) {
                size_t n = strcspn(p, "/");

                _cleanup_free_ char *word = strndup(p, n);
                if (!word)
                        return -ENOMEM;

                _cleanup_free_ char *escaped_word = urlescape(word);
                if (!escaped_word)
                        return -ENOMEM;

                fputs(escaped_word, f);

                p += n;
                if (*p == '/') {
                        fputc('/', f);
                        p++;
                }
        }

        return memstream_finalize(&m, ret, /* ret_size= */ NULL);
}

static int build_file_url(const char *base_url, const char *fn, char **ret) {
        int r;

        assert(base_url);
        assert(fn);
        assert(ret);

        /* "file" references are names relative to the location of the manifest, not URLs, hence
         * percent-encode them before appending them. */

        _cleanup_free_ char *escaped = NULL;
        r = urlescape_path(fn, &escaped);
        if (r < 0)
                return r;

        return import_url_change_last_component(base_url, escaped, ret);
}

static int pick_source(
                const Uapi16Object *o,
                const char *base_url,
                size_t *index,
                const Uapi16Contents **ret_contents,
                char **ret_url) {

        int r;

        assert(o);
        assert(base_url);
        assert(index);
        assert(ret_contents);
        assert(ret_url);

        /* Picks the first of the listed sources we can make use of, starting at the specified index, which
         * is moved past the selected source, so that the next call picks the next usable one. Returns the
         * selected source and the URL to acquire it from (NULL for inline data). If no sources are listed
         * the file is found next to the manifest under its own name, in which case NULL is returned as
         * source. Returns 0 (and NULL for both) if none of the (remaining) listed sources is usable. */

        if (o->n_contents == 0) {
                if (*index > 0)
                        goto none;

                r = build_file_url(base_url, o->name, ret_url);
                if (r < 0)
                        return log_error_errno(r, "Failed to build URL for '%s': %m", o->name);

                *index = 1;
                *ret_contents = NULL;
                return 1;
        }

        for (; *index < o->n_contents; (*index)++) {
                const Uapi16Contents *c = o->contents + *index;

                if (c->encoding && !uapi16_encoding_is_supported(c->encoding)) {
                        log_debug("Source of '%s' uses unsupported encoding '%s', ignoring.", o->name, c->encoding);
                        continue;
                }

                if (uapi16_contents_has_literal(c)) {
                        (*index)++;
                        *ret_contents = c;
                        *ret_url = NULL;
                        return 1;
                }

                const char *owned = http_headers_find_client_owned(c->http_headers);
                if (owned) {
                        log_debug("Source of '%s' has HTTP header field '%s' we manage ourselves, ignoring.", o->name, owned);
                        continue;
                }

                _cleanup_free_ char *url = NULL;
                if (c->url) {
                        /* Manifests may only reference remote resources by URL, but never local files */
                        if (!http_url_is_valid(c->url)) {
                                log_debug("Source of '%s' refers to unsupported URL '%s', ignoring.", o->name, c->url);
                                continue;
                        }

                        url = strdup(c->url);
                        if (!url)
                                return log_oom();
                } else {
                        /* "file" references are relative to the location of the manifest, and if not
                         * specified refer to the file of the object's name. */
                        const char *fn = c->file ?: o->name;

                        if (!uapi16_name_is_valid(fn)) {
                                log_debug("Source of '%s' refers to invalid file name '%s', ignoring.", o->name, fn);
                                continue;
                        }

                        r = build_file_url(base_url, fn, &url);
                        if (r < 0)
                                return log_error_errno(r, "Failed to build URL for '%s': %m", fn);
                }

                (*index)++;
                *ret_contents = c;
                *ret_url = TAKE_PTR(url);
                return 1;
        }

none:
        *ret_contents = NULL;
        *ret_url = NULL;
        return 0;
}

static int acquire_literal(AcquireContext *ctx, const Uapi16Object *o, const Uapi16Contents *c, int fd) {
        int r;

        assert(ctx);
        assert(o);
        assert(c);
        assert(fd >= 0);

        struct iovec data;
        r = uapi16_contents_extract_literal(c, o->name, &o->sha256, o->size, &data);
        if (r < 0)
                return r;

        if (!c->encoding) {
                r = loop_write(fd, data.iov_base, data.iov_len);
                if (r < 0)
                        return log_error_errno(r, "Failed to write '%s': %m", o->name);

                return 0;
        }

        /* Leave decoding to systemd-import, which reads the data from a sealed memory file on stdin, and
         * verifies the decoded result. */
        _cleanup_close_ int literal_fd = data_fd_from_iovec("manifest-literal", &data);
        if (literal_fd < 0)
                return log_error_errno(literal_fd, "Failed to allocate memory file for inline data: %m");

        _cleanup_strv_free_ char **cmdline = strv_new(
                        SYSTEMD_IMPORT_PATH,
                        "raw",
                        "--direct",
                        "--sync=no");
        if (!cmdline)
                return log_oom();

        if (strv_extendf(&cmdline, "--compression=%s", c->encoding) < 0)
                return log_oom();

        r = uapi16_contents_import_options(c, &o->sha256, o->size, &cmdline);
        if (r < 0)
                return log_oom();

        /* Don't let the decoded data grow beyond the size of the file (if we check it) */
        if (FLAGS_SET(ctx->fields, MANIFEST_FIELD_SIZE) && o->size != UINT64_MAX &&
            strv_extendf(&cmdline, "--size-max=%" PRIu64, o->size) < 0)
                return log_oom();

        /* We let the tool write into the file we created, via its fd, so that it cannot be swapped out
         * under us */
        if (strv_extend_many(&cmdline, "-", FORMAT_PROC_FD_PATH(fd)) < 0)
                return log_oom();

        r = pidref_safe_fork_full(
                        "(sd-import)",
                        (int[]) { literal_fd, STDOUT_FILENO, STDERR_FILENO },
                        &fd, 1,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO|FORK_CLOEXEC_OFF|FORK_LOG|FORK_WAIT,
                        /* ret= */ NULL);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child: the file fd is passed on through execve() */
                r = invoke_callout_binary(SYSTEMD_IMPORT_PATH, cmdline);
                log_error_errno(r, "Failed to execute %s tool: %m", SYSTEMD_IMPORT_PATH);
                _exit(EXIT_FAILURE);
        }

        return 0;
}

static int acquire_url(
                AcquireContext *ctx,
                const Uapi16Object *o,
                const Uapi16Contents *c, /* NULL if no sources are listed */
                const char *url,
                int fd) {

        _cleanup_close_ int http_headers_fd = -EBADF;
        int r;

        assert(ctx);
        assert(o);
        assert(url);
        assert(fd >= 0);

        const Uapi16Contents fallback = UAPI16_CONTENTS_NULL;
        if (!c)
                c = &fallback;

        _cleanup_strv_free_ char **cmdline = strv_new(
                        SYSTEMD_PULL_PATH,
                        "raw",
                        "--direct",   /* just download the specified URL, don't download anything else */
                        "--sync=no",
                        "--source-xattrs=no"); /* The manifest defines the extended attributes */
        if (!cmdline)
                return log_oom();

        r = uapi16_contents_pull_options(c, &o->sha256, o->size, &cmdline);
        if (r < 0)
                return log_oom();

        /* Don't let the download grow beyond the size of the file (if we check it) */
        if (FLAGS_SET(ctx->fields, MANIFEST_FIELD_SIZE) && o->size != UINT64_MAX) {
                r = strv_extendf(&cmdline, "--size-max=%" PRIu64, o->size);
                if (r < 0)
                        return log_oom();
        }

        r = strv_extendf(&cmdline, "--compression=%s", c->encoding ?: "none");
        if (r < 0)
                return log_oom();

        int except_fds[2] = { fd, -EBADF };
        size_t n_except_fds = 1;

        if (!strv_isempty(c->http_headers)) {
                /* The additional HTTP header fields might carry credentials, hence don't pass them on the
                 * command line (where everyone could see them), but via a sealed memory file. */
                _cleanup_(erase_and_freep) char *text = NULL;
                r = http_headers_format(c->http_headers, &text);
                if (r < 0)
                        return log_error_errno(r, "Failed to format HTTP header fields: %m");

                http_headers_fd = data_fd_from_iovec("manifest-http-headers", &IOVEC_MAKE_STRING(text));
                if (http_headers_fd < 0)
                        return log_error_errno(http_headers_fd, "Failed to allocate memory file for HTTP header fields: %m");

                r = strv_extendf(&cmdline, "--http-headers=%s", FORMAT_PROC_FD_PATH(http_headers_fd));
                if (r < 0)
                        return log_oom();

                except_fds[n_except_fds++] = http_headers_fd;
        }

        /* We let the tool write into the file we created, via its fd, so that it cannot be swapped out
         * under us */
        r = strv_extend_many(&cmdline, url, FORMAT_PROC_FD_PATH(fd));
        if (r < 0)
                return log_oom();

        r = pidref_safe_fork_full(
                        "(sd-pull)",
                        (int[]) { -EBADF, STDOUT_FILENO, STDERR_FILENO },
                        except_fds, n_except_fds,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO|FORK_CLOEXEC_OFF|FORK_LOG|FORK_WAIT,
                        /* ret= */ NULL);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child: the file fd (and the HTTP header field fd) are passed on through execve() */
                r = invoke_callout_binary(SYSTEMD_PULL_PATH, cmdline);
                log_error_errno(r, "Failed to execute %s tool: %m", SYSTEMD_PULL_PATH);
                _exit(EXIT_FAILURE);
        }

        return 0;
}

static void log_metadata_omitted(const Uapi16Object *o, int error, const char *what) {
        assert(o);
        assert(error < 0);
        assert(what);

        /* Metadata the file system, the kernel or our privileges do not permit to apply is skipped. The
         * inodes affected are counted, and the caller decides whether to fail eventually, see
         * --graceful. */
        log_warning_errno(error, "Failed to set %s of '%s', skipping: %m", what, empty_to_root(o->name));
}

static int apply_metadata(AcquireContext *c, const Uapi16Object *o, int fd) {
        bool omitted = false;
        int r;

        assert(c);
        assert(o);
        assert(fd >= 0);

        /* Applies ownership, access mode, extended attributes and timestamp. The specified fd may be an
         * O_PATH one. The inode flags and FAT attributes are applied later, see apply_late_flags(). Only
         * the fields selected via --field= are applied. Returns > 0 if some metadata could not be applied,
         * as the file system, the kernel or our privileges did not permit it, 0 if all was applied. */

        /* Ownership first, as changing it resets the setuid/setgid bits */
        uid_t uid = FLAGS_SET(c->fields, MANIFEST_FIELD_UID) ? o->uid : UID_INVALID;
        gid_t gid = FLAGS_SET(c->fields, MANIFEST_FIELD_GID) ? o->gid : GID_INVALID;
        if (uid_is_valid(uid) || gid_is_valid(gid)) {
                r = RET_NERRNO(fchownat(fd, "", uid, gid, AT_EMPTY_PATH));
                if (ERRNO_IS_NEG_PRIVILEGE(r)) {
                        log_metadata_omitted(o, r, "ownership");
                        omitted = true;
                } else if (r < 0)
                        return log_error_errno(r, "Failed to set ownership of '%s': %m", empty_to_root(o->name));
        }

        /* Before the access mode, which might not permit writing anymore. The manifest lists all "user"
         * extended attributes, hence remove any others. */
        if (FLAGS_SET(c->fields, MANIFEST_FIELD_USER_XATTR) && o->user_xattrs_set && o->type != S_IFLNK) {
                _cleanup_free_ char *list = NULL;
                r = listxattr_at_malloc(fd, /* path= */ NULL, AT_EMPTY_PATH, &list);
                if (r < 0 && !ERRNO_IS_NEG_NOT_SUPPORTED(r))
                        return log_error_errno(r, "Failed to list extended attributes of '%s': %m", empty_to_root(o->name));

                NULSTR_FOREACH(n, list) {
                        const char *k = startswith(n, "user.");
                        if (!k)
                                continue;

                        /* The reader sorts them */
                        if (uapi16_xattr_array_find(o->user_xattrs, o->n_user_xattrs, k))
                                continue;

                        r = xremovexattr(fd, /* path= */ NULL, AT_EMPTY_PATH, n);
                        if (r < 0 && r != -ENODATA)
                                return log_error_errno(r, "Failed to remove extended attribute '%s' of '%s': %m", n, empty_to_root(o->name));
                }
        }

        if (FLAGS_SET(c->fields, MANIFEST_FIELD_USER_XATTR) && o->user_xattrs_set)
                FOREACH_ARRAY(x, o->user_xattrs, o->n_user_xattrs) {
                        _cleanup_free_ char *n = strjoin("user.", x->name);
                        if (!n)
                                return log_oom();

                        r = xsetxattr_full(fd, /* path= */ NULL, AT_EMPTY_PATH, n, x->value.iov_base, x->value.iov_len, /* xattr_flags= */ 0);
                        if (ERRNO_IS_NEG_NOT_SUPPORTED(r) || ERRNO_IS_NEG_PRIVILEGE(r)) {
                                log_metadata_omitted(o, r, "extended attributes");
                                omitted = true;
                        } else if (r < 0)
                                return log_error_errno(r, "Failed to set extended attribute '%s' of '%s': %m", n, empty_to_root(o->name));
                }

        /* Symlinks have no access mode of their own, the manifest never carries one for them. If only the
         * read-only state is to be applied, drop the write bits. */
        if (o->type != S_IFLNK) {
                mode_t mode = MODE_INVALID;

                if (FLAGS_SET(c->fields, MANIFEST_FIELD_MODE) && o->mode != MODE_INVALID)
                        mode = o->mode;
                else if (FLAGS_SET(c->fields, MANIFEST_FIELD_READ_ONLY) && o->read_only > 0) {
                        struct stat st;

                        if (fstat(fd, &st) < 0)
                                return log_error_errno(errno, "Failed to stat '%s': %m", empty_to_root(o->name));

                        mode = st.st_mode & 07777 & ~0222;
                }

                if (mode != MODE_INVALID) {
                        /* Some file systems cannot represent every access mode (vfat for example), and
                         * refuse them with EPERM */
                        r = fchmod_opath(fd, mode);
                        if (ERRNO_IS_NEG_NOT_SUPPORTED(r) || ERRNO_IS_NEG_PRIVILEGE(r)) {
                                log_metadata_omitted(o, r, "access mode");
                                omitted = true;
                        } else if (r < 0)
                                return log_error_errno(r, "Failed to set access mode of '%s': %m", empty_to_root(o->name));
                }
        }

        if (FLAGS_SET(c->fields, MANIFEST_FIELD_MTIME) && o->mtime_nsec != NSEC_INFINITY) {
                struct timespec ts[2];

                timespec_store_nsec(ts + 0, o->mtime_nsec);
                ts[1] = ts[0];

                r = futimens_opath(fd, ts);
                if (r < 0)
                        return log_error_errno(r, "Failed to set modification time of '%s': %m", empty_to_root(o->name));
        }

        return omitted;
}

static int apply_late_flags(AcquireContext *c, const Uapi16Object *o, int fd) {
        bool omitted = false;
        int r;

        assert(c);
        assert(o);
        assert(IN_SET(o->type, S_IFREG, S_IFDIR));
        assert(fd >= 0);

        /* Applies the inode flags and FAT attributes, after everything else, as for example immutable inodes
         * cannot have their metadata changed anymore. Only regular files and directories carry them. The
         * read-only state is applied via the access mode, see apply_metadata(), which vfat maps to ATTR_RO.
         * The root directory of a FAT file system has no attributes. The fd must not be an O_PATH one, as
         * the ioctls require a real one. Returns > 0 if some flags could not be applied, as the file
         * system, the kernel or our privileges did not permit it. */

        unsigned flags_value, flags_mask;
        uapi16_object_inode_flags(o, &flags_value, &flags_mask);
        flags_mask &= manifest_fields_to_inode_flags(c->fields);

        uint32_t fat_value = 0, fat_mask = 0;
        if (o->name) {
                uapi16_object_fat_attrs(o, &fat_value, &fat_mask);
                fat_mask &= manifest_fields_to_fat_attrs(c->fields) & ~ATTR_RO;
        }

        if (flags_mask != 0) {
                r = chattr_fd(fd, flags_value, flags_mask);
                /* If the file system supports no inode flags, it has none set, which is fine if none shall be */
                if (ERRNO_IS_NEG_IOCTL_NOT_SUPPORTED(r) && (flags_value & flags_mask) == 0)
                        r = 0;
                if (ERRNO_IS_NEG_IOCTL_NOT_SUPPORTED(r) || ERRNO_IS_NEG_PRIVILEGE(r)) {
                        log_metadata_omitted(o, r, "inode flags");
                        omitted = true;
                } else if (r < 0)
                        return log_error_errno(r, "Failed to set inode flags of '%s': %m", empty_to_root(o->name));
        }

        if (fat_mask != 0) {
                /* The specification says the FAT-specific fields have no effect on other file systems */
                r = fd_is_fs_type(fd, MSDOS_SUPER_MAGIC);
                if (r < 0)
                        return log_error_errno(r, "Failed to determine file system type of '%s': %m", o->name);
                if (r == 0) {
                        log_debug("'%s' is not located on a FAT file system, not applying FAT attributes.", o->name);
                        return omitted;
                }

                uint32_t a;
                if (ioctl(fd, FAT_IOCTL_GET_ATTRIBUTES, &a) < 0)
                        return log_error_errno(errno, "Failed to read FAT attributes of '%s': %m", o->name);

                a = (a & ~fat_mask) | (fat_value & fat_mask);

                r = RET_NERRNO(ioctl(fd, FAT_IOCTL_SET_ATTRIBUTES, &a));
                if (ERRNO_IS_NEG_PRIVILEGE(r)) {
                        log_metadata_omitted(o, r, "FAT attributes");
                        omitted = true;
                } else if (r < 0)
                        return log_error_errno(r, "Failed to set FAT attributes of '%s': %m", o->name);
        }

        return omitted;
}

static int open_parent_directory(int root_fd, const char *name, char **ret_fn) {
        int fd;

        assert(root_fd >= 0);
        assert(name);
        assert(ret_fn);

        /* Creates the parent directories as needed, without leaving the target directory */
        fd = chase_and_open_parent_at(root_fd, root_fd, name, CHASE_MKDIR_0755|CHASE_NOFOLLOW, ret_fn);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open parent directory of '%s': %m", name);

        return fd;
}

static int acquire_regular_file_contents(
                AcquireContext *c,
                const Uapi16Object *o,
                const Uapi16Contents *contents,
                const char *url,
                int fd) {

        int r;

        assert(c);
        assert(o);
        assert(fd >= 0);

        /* Fills the specified file from the specified source, and checks it. */

        if (url)
                log_info("%s Acquiring %s from %s%s", glyph(GLYPH_DOWNLOAD), o->name, url, glyph(GLYPH_ELLIPSIS));
        else
                log_info("%s Writing %s from inline data%s", glyph(GLYPH_DOWNLOAD), o->name, glyph(GLYPH_ELLIPSIS));

        /* Both log about failures themselves */
        if (url)
                r = acquire_url(c, o, contents, url, fd);
        else
                r = acquire_literal(c, o, contents, fd);
        if (r < 0)
                return r;

        uint64_t size;
        r = get_inode_size(fd, &size);
        if (r < 0)
                return log_error_errno(r, "Failed to determine size of acquired '%s': %m", o->name);
        if (FLAGS_SET(c->fields, MANIFEST_FIELD_SIZE) && o->size != UINT64_MAX && size != o->size)
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Acquired '%s' has size %" PRIu64 ", but manifest says %" PRIu64 ", refusing.",
                                       o->name, size, o->size);

        return 0;
}

static int acquire_regular_file(AcquireContext *c, const Uapi16Object *object) {
        int r;

        assert(c);
        assert(object);

        /* The digest is only verified if selected via --field=, the size only checked. Note that the size
         * also determines which part of a source makes up the file, hence it is used for that anyway. */
        Uapi16Object filtered = *object;
        if (!FLAGS_SET(c->fields, MANIFEST_FIELD_HASH))
                filtered.sha256 = (struct iovec) {};
        const Uapi16Object *o = &filtered;

        if (c->require_digest && !iovec_is_set(&o->sha256))
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "File '%s' carries no SHA256 digest, but signature verification is enabled, refusing.", o->name);

        _cleanup_free_ char *fn = NULL;
        _cleanup_close_ int dir_fd = open_parent_directory(c->root_fd, o->name, &fn);
        if (dir_fd < 0)
                return dir_fd;

        /* Created with the access mode of any new file (subject to the umask), the one from the manifest is
         * applied below if selected. If O_TMPFILE is not supported, a temporary file name is returned, which
         * we have to remove again on failure. */
        _cleanup_free_ char *tmp = NULL;
        _cleanup_close_ int fd = open_tmpfile_linkable_at_full(dir_fd, fn, O_RDWR|O_CLOEXEC, 0666, &tmp);
        if (fd < 0)
                return log_error_errno(fd, "Failed to create temporary file for '%s': %m", o->name);

        CLEANUP_TMPFILE_AT(dir_fd, tmp);

        /* Try the usable sources in the order listed, until one works */
        int ret = 0;
        for (size_t index = 0;;) {
                const Uapi16Contents *contents = NULL;
                _cleanup_free_ char *url = NULL;
                r = pick_source(o, c->base_url, &index, &contents, &url);
                if (r < 0)
                        return r;
                if (r == 0) {
                        if (ret < 0) /* Failures have been logged already */
                                return log_error_errno(ret, "Failed to acquire '%s' from any of its sources.", o->name);

                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "File '%s' lists no source we can make use of.", o->name);
                }

                /* Start from scratch, in case a previous source left a partial file behind */
                if (ret < 0) {
                        if (ftruncate(fd, 0) < 0)
                                return log_error_errno(errno, "Failed to truncate '%s': %m", o->name);
                        if (lseek(fd, 0, SEEK_SET) < 0)
                                return log_error_errno(errno, "Failed to seek to beginning of '%s': %m", o->name);
                }

                ret = acquire_regular_file_contents(c, o, contents, url, fd);
                if (ret >= 0)
                        break;
        }

        r = apply_metadata(c, o, fd);
        if (r < 0)
                return r;
        bool metadata_incomplete = r > 0;

        r = link_tmpfile_at(fd, dir_fd, tmp, fn, LINK_TMPFILE_REPLACE);
        if (r < 0)
                return log_error_errno(r, "Failed to move '%s' into place: %m", o->name);

        tmp = mfree(tmp); /* disarm CLEANUP_TMPFILE_AT() */

        /* Last, as for example immutable files cannot have their metadata changed anymore. They cannot be
         * hard linked either, see acquire_hardlink() for how we deal with that. */
        r = apply_late_flags(c, o, fd);
        if (r < 0)
                return r;
        if (r > 0)
                metadata_incomplete = true;

        if (metadata_incomplete)
                c->n_metadata_incomplete++;

        return 0;
}

static int apply_metadata_at(AcquireContext *c, const Uapi16Object *o, int dir_fd, const char *fn) {
        int r;

        assert(c);
        assert(o);
        assert(dir_fd >= 0);
        assert(fn);

        /* For inodes we cannot open for reading or writing, i.e. symlinks, device nodes, FIFOs and sockets */

        _cleanup_close_ int fd = xopenat(dir_fd, fn, O_PATH|O_NOFOLLOW);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open '%s': %m", o->name);

        r = apply_metadata(c, o, fd);
        if (r < 0)
                return r;
        if (r > 0)
                c->n_metadata_incomplete++;

        return 0;
}

static int acquire_symlink(AcquireContext *c, const Uapi16Object *o) {
        int r;

        assert(c);
        assert(o);
        assert(o->type == S_IFLNK);

        if (!FLAGS_SET(c->fields, MANIFEST_FIELD_SYMLINK)) {
                log_debug("Skipping symlink '%s', as symlinks are not selected via --field=.", o->name);
                c->n_skipped_by_fields++;
                return 0;
        }

        /* The target of a symlink is always carried inline */
        const Uapi16Contents *contents = NULL;
        FOREACH_ARRAY(i, o->contents, o->n_contents)
                if (uapi16_contents_has_literal(i)) {
                        contents = i;
                        break;
                }
        if (!contents) {
                log_notice("Skipping symlink '%s', as the manifest does not carry its target.", o->name);
                c->n_skipped_incomplete++;
                return 0;
        }

        if (contents->encoding)
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Target of symlink '%s' is encoded, refusing.", o->name);

        _cleanup_free_ char *target = NULL;
        r = make_cstring(contents->literal.iov_base, contents->literal.iov_len, MAKE_CSTRING_REFUSE_TRAILING_NUL, &target);
        if (r < 0)
                return log_error_errno(r, "Target of symlink '%s' is not a valid string, refusing: %m", o->name);
        if (isempty(target))
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Target of symlink '%s' is empty, refusing.", o->name);

        _cleanup_free_ char *fn = NULL;
        _cleanup_close_ int dir_fd = open_parent_directory(c->root_fd, o->name, &fn);
        if (dir_fd < 0)
                return dir_fd;

        log_info("%s Creating symlink %s %s %s", glyph(GLYPH_DOWNLOAD), o->name, glyph(GLYPH_ARROW_RIGHT), target);

        r = symlinkat_atomic_full(target, dir_fd, fn, /* flags= */ 0);
        if (r < 0)
                return log_error_errno(r, "Failed to create symlink '%s': %m", o->name);

        r = apply_metadata_at(c, o, dir_fd, fn);
        if (r < 0)
                return r;

        return 1;
}

static int acquire_node(AcquireContext *c, const Uapi16Object *o) {
        dev_t devnum = 0;
        int r;

        assert(c);
        assert(o);
        assert(IN_SET(o->type, S_IFBLK, S_IFCHR, S_IFIFO, S_IFSOCK));

        if (IN_SET(o->type, S_IFBLK, S_IFCHR)) {
                if (!FLAGS_SET(c->fields, MANIFEST_FIELD_DEVICE)) {
                        log_debug("Skipping device node '%s', as device nodes are not selected via --field=.", o->name);
                        c->n_skipped_by_fields++;
                        return 0;
                }

                if (o->major == UINT64_MAX || o->minor == UINT64_MAX)
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Device node '%s' carries no device number, refusing.", o->name);
                if (!DEVICE_MAJOR_VALID(o->major) || !DEVICE_MINOR_VALID(o->minor))
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Device node '%s' carries invalid device number %" PRIu64 ":%" PRIu64 ", refusing.",
                                               o->name, o->major, o->minor);

                devnum = makedev(o->major, o->minor);
        }

        _cleanup_free_ char *fn = NULL;
        _cleanup_close_ int dir_fd = open_parent_directory(c->root_fd, o->name, &fn);
        if (dir_fd < 0)
                return dir_fd;

        log_info("%s Creating %s %s", glyph(GLYPH_DOWNLOAD), strna(inode_type_to_string(o->type)), o->name);

        /* Start out with restrictive access, the access mode from the manifest is applied below */
        r = mknodat_atomic(dir_fd, fn, o->type | 0600, devnum);
        if (r < 0)
                return log_error_errno(r, "Failed to create %s '%s': %m", strna(inode_type_to_string(o->type)), o->name);

        r = apply_metadata_at(c, o, dir_fd, fn);
        if (r < 0)
                return r;

        return 1;
}

static bool object_is_hardlinkable(AcquireContext *c, const Uapi16Object *o) {
        assert(c);
        assert(o);

        if (!FLAGS_SET(c->fields, MANIFEST_FIELD_HARDLINK))
                return false;

        /* An inode token of zero means the object is not subject to hard links, see
         * uapi16_object_validate() */
        return inode_type_can_hardlink(o->type) && !IN_SET(o->inode_token, 0, UINT64_MAX);
}

static int acquire_hardlink(AcquireContext *c, const Uapi16Object *o) {
        int r;

        assert(c);
        assert(o);

        /* Returns 0 if this is the first object with this inode token, i.e. it needs to be acquired. */

        if (!object_is_hardlinkable(c, o))
                return 0;

        InodeEntry *e = hashmap_get(c->inodes, &o->inode_token);
        if (!e)
                return 0;

        if (e->type != o->type)
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "'%s' is listed as hard link of '%s', but has a different inode type, refusing.",
                                       o->name, e->name);

        _cleanup_free_ char *source_fn = NULL;
        _cleanup_close_ int source_dir_fd = chase_and_open_parent_at(c->root_fd, c->root_fd, e->name, CHASE_NOFOLLOW, &source_fn);
        if (source_dir_fd < 0)
                return log_error_errno(source_dir_fd, "Failed to open parent directory of '%s': %m", e->name);

        _cleanup_free_ char *fn = NULL;
        _cleanup_close_ int dir_fd = open_parent_directory(c->root_fd, o->name, &fn);
        if (dir_fd < 0)
                return dir_fd;

        /* The inode flags of regular files are applied right away, see acquire_regular_file(), but immutable
         * and append-only inodes cannot be hard linked, hence lift these flags while we link */
        _cleanup_close_ int source_fd = -EBADF;
        unsigned lifted = 0;
        if (e->type == S_IFREG) {
                source_fd = xopenat(source_dir_fd, source_fn, O_RDONLY|O_NOFOLLOW|O_NOCTTY|O_NONBLOCK);
                if (source_fd < 0)
                        return log_error_errno(source_fd, "Failed to open '%s': %m", e->name);

                unsigned attrs;
                r = read_attr_fd(source_fd, &attrs);
                if (r >= 0)
                        lifted = attrs & (FS_IMMUTABLE_FL|FS_APPEND_FL);
                else if (!ERRNO_IS_NEG_IOCTL_NOT_SUPPORTED(r))
                        return log_error_errno(r, "Failed to read inode flags of '%s': %m", e->name);

                if (lifted != 0) {
                        r = chattr_fd(source_fd, /* value= */ 0, lifted);
                        if (r < 0)
                                return log_error_errno(r, "Failed to lift inode flags of '%s' to hard link it: %m", e->name);
                }
        }

        log_info("%s Linking %s %s %s", glyph(GLYPH_DOWNLOAD), o->name, glyph(GLYPH_ARROW_RIGHT), e->name);

        /* Note that linkat() does not follow symlinks unless asked to, i.e. links the symlink itself */
        r = linkat_replace(source_dir_fd, source_fn, dir_fd, fn);
        if (r < 0)
                log_error_errno(r, "Failed to link '%s' to '%s': %m", o->name, e->name);

        if (lifted != 0) {
                int q = chattr_fd(source_fd, lifted, lifted);
                if (q < 0)
                        RET_GATHER(r, log_error_errno(q, "Failed to restore inode flags of '%s': %m", e->name));
        }
        if (r < 0)
                return r;

        return 1;
}

static int remember_inode(AcquireContext *c, const Uapi16Object *o) {
        int r;

        assert(c);
        assert(o);

        /* Nothing to remember for objects not subject to hard links */
        if (!object_is_hardlinkable(c, o))
                return 0;

        size_t l = strlen(o->name);
        _cleanup_free_ InodeEntry *e = malloc(offsetof(InodeEntry, name) + l + 1);
        if (!e)
                return log_oom();

        e->token = o->inode_token;
        e->type = o->type;
        memcpy(e->name, o->name, l + 1);

        r = hashmap_ensure_put(&c->inodes, &uint64_hash_ops_value_free, &e->token, e);
        if (r < 0)
                return log_oom();

        TAKE_PTR(e);
        return 0;
}

static int acquire_directory(AcquireContext *c, Uapi16Object *o) {
        int r;

        assert(c);
        assert(o);
        assert(o->type == S_IFDIR);

        /* A directory may import its listing from a separate manifest instead of listing it inline. We do
         * not support that. */
        if (o->n_contents > 0)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Directory '%s' refers to a sub-manifest, which is not supported, refusing.", o->name);

        _cleanup_free_ char *fn = NULL;
        _cleanup_close_ int dir_fd = open_parent_directory(c->root_fd, o->name, &fn);
        if (dir_fd < 0)
                return dir_fd;

        /* Inaccessible to others until its contents are complete, see AcquireContext */
        bool created = true;
        if (mkdirat(dir_fd, fn, 0700) < 0) {
                if (errno != EEXIST)
                        return log_error_errno(errno, "Failed to create directory '%s': %m", o->name);

                created = false;
        }

        r = is_dir_at(dir_fd, fn, /* follow= */ false);
        if (r < 0)
                return log_error_errno(r, "Failed to check whether '%s' is a directory: %m", o->name);
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(ENOTDIR), "'%s' exists already and is not a directory, refusing.", o->name);

        /* The metadata is applied once we leave the directory again, see leave_directories() */
        if (!GREEDY_REALLOC(c->directories, c->n_directories + 1))
                return log_oom();

        c->directories[c->n_directories++] = (AcquireDirectory) {
                .object = TAKE_GENERIC(*o, Uapi16Object, UAPI16_OBJECT_NULL),
                .created = created,
        };
        return 0;
}

static int apply_directory_metadata(AcquireContext *c, const AcquireDirectory *d) {
        int r;

        assert(c);
        assert(d);

        const Uapi16Object *o = &d->object;

        /* Not an O_PATH fd, since we cannot change the metadata through that */
        _cleanup_close_ int fd = chase_and_openat(
                        c->root_fd,
                        c->root_fd,
                        strempty(o->name),
                        CHASE_MUST_BE_DIRECTORY|CHASE_NOFOLLOW|CHASE_EMPTY_PATH,
                        O_RDONLY,
                        /* ret_path= */ NULL);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open directory '%s': %m", empty_to_root(o->name));

        /* Drop our restrictive initial access mode, unless the manifest carries one (which might drop
         * the write bits on top, for the read-only state) */
        if (d->created &&
            !(FLAGS_SET(c->fields, MANIFEST_FIELD_MODE) && o->mode != MODE_INVALID) &&
            fchmod(fd, c->directory_mode) < 0)
                return log_error_errno(errno, "Failed to set access mode of '%s': %m", empty_to_root(o->name));

        r = apply_metadata(c, o, fd);
        if (r < 0)
                return r;
        bool metadata_incomplete = r > 0;

        /* Last, as for example immutable directories cannot have their metadata changed anymore */
        r = apply_late_flags(c, o, fd);
        if (r < 0)
                return r;
        if (r > 0)
                metadata_incomplete = true;

        if (metadata_incomplete)
                c->n_metadata_incomplete++;

        return 0;
}

static void abandon_directories(AcquireContext *c) {
        assert(c);

        /* On failure, give the directories we created, but did not complete, the default access mode,
         * unless the manifest carries one for them. Otherwise they'd remain inaccessible to others, even
         * after a later attempt to acquire into the same directory succeeds, as that finds them existing
         * already, and only applies the access mode the manifest carries, if any. */

        FOREACH_ARRAY(d, c->directories, c->n_directories) {
                if (!d->created ||
                    (FLAGS_SET(c->fields, MANIFEST_FIELD_MODE) && d->object.mode != MODE_INVALID))
                        continue;

                _cleanup_close_ int fd = chase_and_openat(
                                c->root_fd,
                                c->root_fd,
                                strempty(d->object.name),
                                CHASE_MUST_BE_DIRECTORY|CHASE_NOFOLLOW|CHASE_EMPTY_PATH,
                                O_RDONLY,
                                /* ret_path= */ NULL);
                if (fd < 0) {
                        log_debug_errno(fd, "Failed to open directory '%s', ignoring: %m", empty_to_root(d->object.name));
                        continue;
                }

                if (fchmod(fd, c->directory_mode) < 0)
                        log_debug_errno(errno, "Failed to set access mode of '%s', ignoring: %m", empty_to_root(d->object.name));
        }
}

static bool directory_contains(const Uapi16Object *d, const char *name) {
        assert(d);
        assert(name);

        if (!d->name) /* The top-level directory */
                return true;

        /* Strictly below it, i.e. not the directory itself */
        return !isempty(path_startswith(name, d->name));
}

static int leave_directories(AcquireContext *c, const char *name) {
        int r;

        assert(c);

        /* Leaves the directories the specified object is not located in (all of them if NULL), and applies
         * their metadata, as their contents are complete now */

        while (c->n_directories > 0) {
                AcquireDirectory *d = c->directories + c->n_directories - 1;

                if (name && directory_contains(&d->object, name))
                        break;

                r = apply_directory_metadata(c, d);
                uapi16_object_done(&d->object);
                c->n_directories--;
                if (r < 0)
                        return r;
        }

        return 0;
}

static int acquire_object(AcquireContext *c, Uapi16Object *o, size_t index) {
        int r;

        assert(c);
        assert(o);

        /* The leading object describes the manifest itself */
        if (index == 0) {
                r = uapi16_object_check_validity(o);
                if (r < 0)
                        return log_error_errno(r, "Manifest is marked invalid, refusing: %m");

                /* It also carries the metadata of the top-level directory, which is the first directory
                 * we are in, and the last one we leave. Copy what we need, as the reader continues to use
                 * the object (but only its features and ordering). */
                assert(c->n_directories == 1);

                Uapi16Object *root = &c->directories[0].object;
                assert(!root->name);
                root->mode = o->mode;
                root->uid = o->uid;
                root->gid = o->gid;
                root->mtime_nsec = o->mtime_nsec;
                root->read_only = o->read_only;
                root->flag_append_only = o->flag_append_only;
                root->flag_immutable = o->flag_immutable;
                root->flag_no_atime = o->flag_no_atime;
                root->flag_no_cow = o->flag_no_cow;
                root->flag_no_dump = o->flag_no_dump;
                root->user_xattrs = TAKE_PTR(o->user_xattrs);
                root->n_user_xattrs = TAKE_GENERIC(o->n_user_xattrs, size_t, 0);
                root->user_xattrs_set = o->user_xattrs_set;
                return 0;
        }

        /* Leave the directories we are done with */
        r = leave_directories(c, o->name);
        if (r < 0)
                return r;

        if (c->invalid_directory) {
                if (!isempty(path_startswith(o->name, c->invalid_directory))) {
                        log_debug("File '%s' is located in invalid directory '%s', skipping.", o->name, c->invalid_directory);
                        c->n_skipped_invalid++;
                        return 0;
                }

                c->invalid_directory = mfree(c->invalid_directory);
        }

        r = uapi16_object_check_validity(o);
        if (r < 0) {
                log_warning_errno(r, "File '%s' is marked invalid, skipping: %m", o->name);
                c->n_skipped_invalid++;

                if (o->type == S_IFDIR) {
                        assert(!c->invalid_directory);
                        if (strdup_to(&c->invalid_directory, o->name) < 0)
                                return log_oom();
                }

                return 0;
        }

        /* Later objects with the same inode token as an earlier one are hard links to it */
        r = acquire_hardlink(c, o);
        if (r < 0)
                return r;
        if (r > 0) {
                c->n_acquired++;
                return 0;
        }

        /* Objects are listed in tree order, hence directories are created before their contents */
        switch (o->type) {

        case S_IFDIR:
                r = acquire_directory(c, o);
                if (r < 0)
                        return r;
                break;

        case S_IFREG:
                r = acquire_regular_file(c, o);
                if (r < 0)
                        return r;
                break;

        case S_IFLNK:
                r = acquire_symlink(c, o);
                if (r < 0)
                        return r;
                if (r == 0) /* skipped, and counted */
                        return 0;
                break;

        case S_IFBLK:
        case S_IFCHR:
        case S_IFIFO:
        case S_IFSOCK:
                r = acquire_node(c, o);
                if (r < 0)
                        return r;
                if (r == 0) /* skipped, and counted */
                        return 0;
                break;

        default:
                assert_not_reached();
        }

        r = remember_inode(c, o);
        if (r < 0)
                return r;

        c->n_acquired++;
        return 0;
}

static int acquire_object_handler(Uapi16Object *o, size_t index, void *userdata) {
        AcquireContext *c = ASSERT_PTR(userdata);
        int r;

        r = acquire_object(c, o, index);
        if (r < 0)
                c->handler_failed = true;

        return r;
}

static int verify_object_handler(Uapi16Object *o, size_t index, void *userdata) {
        bool *handler_failed = ASSERT_PTR(userdata);
        int r;

        assert(o);

        /* We do not act on anything while the manifest is not authenticated yet */

        if (index == 0) {
                r = uapi16_object_check_validity(o);
                if (r < 0) {
                        *handler_failed = true;
                        return log_error_errno(r, "Manifest is marked invalid, refusing: %m");
                }
        }

        return 0;
}

/* The manifest is read only once, from a pipe if it is downloaded. While we verify its signature, we hence
 * keep a copy of everything read, so that we can act on the very same bytes once the verification
 * succeeded, rather than reading the manifest again, which might return something else then. This is the
 * read callback of a fopencookie() stream implementing that: it reads from the source, and writes whatever
 * it got to the copy before passing it on. */
typedef struct TeeCookie {
        int source_fd;
        int copy_fd;
} TeeCookie;

static ssize_t tee_cookie_read(void *cookie, char *buf, size_t size) {
        TeeCookie *t = ASSERT_PTR(cookie);
        int r;

        ssize_t n = read(t->source_fd, buf, size);
        if (n <= 0)
                return n;

        r = loop_write(t->copy_fd, buf, n);
        if (r < 0) {
                errno = -r;
                return -1;
        }

        return n;
}

static int spawn_pull(const char *url, PidRef *ret_pidref, int *ret_fd) {
        int r;

        assert(url);
        assert(ret_pidref);
        assert(ret_fd);

        _cleanup_close_pair_ int pfd[2] = EBADF_PAIR;
        if (pipe2(pfd, O_CLOEXEC) < 0)
                return log_error_errno(errno, "Failed to allocate pipe: %m");

        /* Build the command line before forking: the child renames itself, which might overwrite our
         * argv[], which the URL might point into. */
        _cleanup_strv_free_ char **cmdline = strv_new(
                        SYSTEMD_PULL_PATH,
                        "raw",
                        "--direct",           /* just download the specified URL, don't download anything else */
                        "--verify=no",        /* The signature is inline, and checked by us */
                        "--compression=none", /* Manifests are not compressed */
                        url,
                        "-");                 /* write to stdout */
        if (!cmdline)
                return log_oom();

        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        r = pidref_safe_fork_full(
                        "(sd-pull)",
                        (int[]) { -EBADF, pfd[1], STDERR_FILENO },
                        /* except_fds= */ NULL,
                        /* n_except_fds= */ 0,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO|FORK_LOG,
                        &pidref);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child */
                r = invoke_callout_binary(SYSTEMD_PULL_PATH, cmdline);
                log_error_errno(r, "Failed to execute %s tool: %m", SYSTEMD_PULL_PATH);
                _exit(EXIT_FAILURE);
        }

        *ret_pidref = TAKE_PIDREF(pidref);
        *ret_fd = TAKE_FD(pfd[0]);
        return 0;
}

static int fetch_manifest(
                const char *manifest,
                X509 *const *certificates,
                size_t n_certificates,
                FILE **ret_file,
                char **ret_base_url) {

        int r;

        assert(manifest);
        assert(ret_file);
        assert(ret_base_url);

        /* Reads the manifest, and authenticates it as we go, while writing a copy of it to a temporary file,
         * which is returned on success. The manifest might be large, hence we neither keep it in memory, nor
         * the objects it lists. We never act on a manifest before we have read it in full, i.e. up to the
         * trailer, and verified it, hence the caller is supposed to process the returned copy, which is only
         * accessible to us, in a second pass.
         *
         * We resolve "file" references relative to the location of the manifest, which we hence turn into a
         * URL if it's a local file, so that we can acquire everything the same way, via systemd-pull. */

        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        _cleanup_close_ int source_fd = -EBADF;
        _cleanup_free_ char *base_url = NULL;
        if (http_url_is_valid(manifest) || file_url_is_valid(manifest)) {
                log_info("%s Acquiring manifest %s%s", glyph(GLYPH_DOWNLOAD), manifest, glyph(GLYPH_ELLIPSIS));

                r = spawn_pull(manifest, &pidref, &source_fd);
                if (r < 0)
                        return r;

                base_url = strdup(manifest);
                if (!base_url)
                        return log_oom();
        } else {
                _cleanup_free_ char *abspath = NULL;
                r = path_make_absolute_cwd(manifest, &abspath);
                if (r < 0)
                        return log_error_errno(r, "Failed to make path '%s' absolute: %m", manifest);

                source_fd = xopenat(AT_FDCWD, abspath, O_RDONLY);
                if (source_fd < 0)
                        return log_error_errno(source_fd, "Failed to open manifest '%s': %m", abspath);

                /* Percent-encode the path, so that names with characters with a special meaning in URLs
                 * (or that may not appear in them) are passed through as they are */
                _cleanup_free_ char *escaped = NULL;
                r = urlescape_path(abspath, &escaped);
                if (r < 0)
                        return log_oom();

                base_url = strjoin("file://", escaped);
                if (!base_url)
                        return log_oom();
        }

        const char *vt;
        r = var_tmp_dir(&vt);
        if (r < 0)
                return log_error_errno(r, "Failed to determine temporary directory: %m");

        _cleanup_close_ int copy_fd = open_tmpfile_unlinkable(vt, O_RDWR|O_CLOEXEC);
        if (copy_fd < 0)
                return log_error_errno(copy_fd, "Failed to create temporary file in '%s': %m", vt);

        TeeCookie cookie = {
                .source_fd = source_fd,
                .copy_fd = copy_fd,
        };

        _cleanup_fclose_ FILE *tee = fopencookie(&cookie, "r", (cookie_io_functions_t) { .read = tee_cookie_read });
        if (!tee)
                return log_oom();

        /* Failures of the handler have been logged already */
        bool handler_failed = false;
        r = uapi16_manifest_read(tee, certificates, n_certificates, verify_object_handler, &handler_failed);
        if (r < 0)
                return handler_failed ? r : log_error_errno(r, "Failed to verify manifest '%s': %m", manifest);

        tee = safe_fclose(tee);

        if (pidref_is_set(&pidref)) {
                r = pidref_wait_for_terminate_and_check("(sd-pull)", &pidref, WAIT_LOG);
                if (r < 0)
                        return r;
                if (r != EXIT_SUCCESS)
                        return log_error_errno(SYNTHETIC_ERRNO(EPROTO), "Failed to download manifest %s.", manifest);

                pidref_done(&pidref);
        }

        if (lseek(copy_fd, 0, SEEK_SET) < 0)
                return log_error_errno(errno, "Failed to seek to beginning of manifest copy: %m");

        _cleanup_fclose_ FILE *f = NULL;
        r = take_fdopen_unlocked(&copy_fd, "r", &f);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate FILE object for manifest copy: %m");

        *ret_file = TAKE_PTR(f);
        *ret_base_url = TAKE_PTR(base_url);
        return 0;
}

int manifest_acquire(
                const char *manifest,
                const char *directory,
                X509 *const *certificates,
                size_t n_certificates,
                ManifestField fields,
                uint64_t *ret_n_metadata_incomplete) {

        int r;

        assert(manifest);
        assert(directory);
        assert(ret_n_metadata_incomplete);

        /* User and group names are never applied, they are only meaningful in the context of the user
         * database of the system the manifest was generated on. */
        if (fields & (MANIFEST_FIELD_USER_NAME|MANIFEST_FIELD_GROUP_NAME))
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Acquiring user and group names is not supported.");

        /* With signature verification the digests are what authenticates the files */
        if (n_certificates > 0 && !FLAGS_SET(fields, MANIFEST_FIELD_HASH))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Signature verification requires the 'hash' field to be selected.");

        _cleanup_free_ char *base_url = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        r = fetch_manifest(manifest, certificates, n_certificates, &f, &base_url);
        if (r < 0)
                return r;

        r = mkdir_parents(directory, 0755);
        if (r < 0)
                return log_error_errno(r, "Failed to create parent directories of '%s': %m", directory);

        /* Inaccessible to others until its contents are complete, see AcquireContext */
        bool root_created = true;
        if (mkdir(directory, 0700) < 0) {
                if (errno != EEXIST)
                        return log_error_errno(errno, "Failed to create directory '%s': %m", directory);

                root_created = false;
        }

        mode_t u;
        r = get_process_umask(/* pid= */ 0, &u);
        if (r < 0) {
                log_debug_errno(r, "Failed to determine umask, assuming 0022: %m");
                u = 0022;
        }

        _cleanup_close_ int root_fd = xopenat(AT_FDCWD, directory, O_DIRECTORY|O_RDONLY);
        if (root_fd < 0)
                return log_error_errno(root_fd, "Failed to open directory '%s': %m", directory);

        _cleanup_(acquire_context_done) AcquireContext c = {
                .base_url = base_url,
                .require_digest = n_certificates > 0,
                .root_fd = root_fd,
                .fields = fields,
                .directory_mode = 0777 & ~u,
        };

        /* The top-level directory is the first directory we are in, and the last one we leave. Its
         * metadata is filled in from the leading object of the manifest, but it's put in place already
         * now, so that abandon_directories() covers it too if we fail before getting that far. */
        if (!GREEDY_REALLOC(c.directories, 1))
                return log_oom();

        c.directories[c.n_directories++] = (AcquireDirectory) {
                .object = UAPI16_OBJECT_NULL,
                .created = root_created,
        };
        c.directories[0].object.type = S_IFDIR;

        /* The copy is authenticated already, and only accessible to us, hence don't verify it again.
         * Failures of the handler have been logged already. */
        r = uapi16_manifest_read(f, /* certificates= */ NULL, /* n_certificates= */ 0, acquire_object_handler, &c);
        if (r < 0) {
                abandon_directories(&c);
                return c.handler_failed ? r : log_error_errno(r, "Failed to process manifest '%s': %m", manifest);
        }

        /* Finally leave the directories we are still in, the top-level directory last */
        r = leave_directories(&c, /* name= */ NULL);
        if (r < 0) {
                abandon_directories(&c);
                return r;
        }

        log_info("Acquired %" PRIu64 " inodes.", c.n_acquired);
        if (c.n_skipped_by_fields > 0)
                log_info("Skipped %" PRIu64 " inodes, as their type is not selected via --field=.", c.n_skipped_by_fields);
        if (c.n_skipped_invalid > 0)
                log_notice("Skipped %" PRIu64 " inodes, as the manifest marks them invalid.", c.n_skipped_invalid);
        if (c.n_skipped_incomplete > 0)
                log_notice("Skipped %" PRIu64 " inodes, as the manifest lacks information about them.", c.n_skipped_incomplete);
        if (c.n_metadata_incomplete > 0)
                log_notice("Could not fully apply the metadata of %" PRIu64 " inodes, as the file system, the kernel or our privileges did not permit it.",
                           c.n_metadata_incomplete);

        *ret_n_metadata_incomplete = c.n_metadata_incomplete;
        return 0;
}
