/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/statfs.h>

#include "alloc-util.h"
#include "architecture.h"
#include "bitfield.h"
#include "chase.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "host-properties.h"
#include "log.h"
#include "parse-util.h"
#include "path-util.h"
#include "recurse-dir.h"
#include "stat-util.h"
#include "string-util.h"
#include "uapi16-manifest.h"
#include "vpick.h"
#include "xattr-match.h"

void pick_result_done(PickResult *p) {
        assert(p);

        free(p->path);
        safe_close(p->fd);
        free(p->version);

        *p = PICK_RESULT_NULL;
}

int pick_result_compare(const PickResult *a, const PickResult *b, PickFlags flags) {
        int d;

        assert(a);
        assert(b);

        /* Returns > 0 if 'a' is the better pick, < 0 if 'b' is the better pick, 0 if they are equal. */

        /* Prefer entries with tries left over those without */
        if (FLAGS_SET(flags, PICK_TRIES))
                d = CMP(a->tries_left != 0, b->tries_left != 0);
        else
                d = 0;

        /* Prefer newer versions */
        if (d == 0)
                d = strverscmp_improved(a->version, b->version);

        if (FLAGS_SET(flags, PICK_ARCHITECTURE)) {
                /* Prefer native architectures over non-native architectures */
                if (d == 0)
                        d = CMP(a->architecture == native_architecture(), b->architecture == native_architecture());

                /* Prefer secondary architectures over other architectures */
#ifdef ARCHITECTURE_SECONDARY
                if (d == 0)
                        d = CMP(a->architecture == ARCHITECTURE_SECONDARY, b->architecture == ARCHITECTURE_SECONDARY);
#endif
        }

        /* Prefer entries with more tries left */
        if (FLAGS_SET(flags, PICK_TRIES)) {
                if (d == 0)
                        d = CMP(a->tries_left, b->tries_left);

                /* Prefer entries with fewer attempts done so far */
                if (d == 0)
                        d = -CMP(a->tries_done, b->tries_done);
        }

        /* Finally, just compare the filenames as strings */
        if (d == 0)
                d = path_compare_filename(a->path, b->path);

        return d;
}

static int format_fname(
                const PickFilter *filter,
                PickFlags flags,
                char **ret) {

        _cleanup_free_ char *fn = NULL;
        int r;

        assert(filter);
        assert(ret);

        if (FLAGS_SET(flags, PICK_TRIES) || !filter->version) /* Underspecified? */
                return -ENOEXEC;

        /* The format for names we match goes like this:
         *
         *        <basename><suffix>
         *  or:
         *        <basename>_<version><suffix>
         *  or:
         *        <basename>_<version>_<architecture><suffix>
         *  or:
         *        <basename>_<architecture><suffix>
         *
         * (Note that basename can be empty, in which case the leading "_" is suppressed)
         *
         * Examples: foo.raw, foo_1.3-7.raw, foo_1.3-7_x86-64.raw, foo_x86-64.raw
         *
         * Why use "_" as separator here? Primarily because it is not used by Semver 2.0. In RPM it is used
         * for "unsortable" versions, i.e. doesn't show up in "sortable" versions, which we matter for this
         * usecase here. In Debian the underscore is not allowed (and it uses it itself for separating
         * fields).
         *
         * This is very close to Debian's way to name packages, but allows arbitrary suffixes, and makes the
         * architecture field redundant.
         *
         * Compare with RPM's "NEVRA" concept. Here we have "BVAS" (basename, version, architecture, suffix).
         */

        if (filter->basename) {
                fn = strdup(filter->basename);
                if (!fn)
                        return -ENOMEM;
        }

        if (filter->version) {
                if (isempty(fn)) {
                        r = free_and_strdup(&fn, filter->version);
                        if (r < 0)
                                return r;
                } else if (!strextend(&fn, "_", filter->version))
                        return -ENOMEM;
        }

        if (FLAGS_SET(flags, PICK_ARCHITECTURE) && filter->architecture >= 0) {
                const char *as = ASSERT_PTR(architecture_to_string(filter->architecture));
                if (isempty(fn)) {
                        r = free_and_strdup(&fn, as);
                        if (r < 0)
                                return r;
                } else if (!strextend(&fn, "_", as))
                        return -ENOMEM;
        }

        if (!isempty(filter->suffix))
                if (!strextend(&fn, filter->suffix))
                        return -ENOMEM;

        if (!filename_is_valid(fn))
                return -EINVAL;

        *ret = TAKE_PTR(fn);
        return 0;
}

static int errno_from_mode(uint32_t type_mask, mode_t found) {
        /* Returns the most appropriate error code if we are lookging for an inode of type of those in the
         * 'type_mask' but found 'found' instead.
         *
         * type_mask is a mask of 1U << DT_REG, 1U << DT_DIR, … flags, while found is a S_IFREG, S_IFDIR, …
         * mode value. */

        if (type_mask == 0) /* type doesn't matter */
                return 0;

        if (BIT_SET(type_mask, IFTODT(found)))
                return 0;

        if (type_mask == (UINT32_C(1) << DT_BLK))
                return -ENOTBLK;
        if (type_mask == (UINT32_C(1) << DT_DIR))
                return -ENOTDIR;
        if (type_mask == (UINT32_C(1) << DT_SOCK))
                return -ENOTSOCK;

        if (S_ISLNK(found))
                return -ELOOP;
        if (S_ISDIR(found))
                return -EISDIR;

        return -EBADF;
}

static int pin_choice(
                const char *root_path,
                int root_fd,
                int dir_fd,
                const char *inode_path,
                int _inode_fd, /* we always take ownership of the fd, even on failure */
                unsigned tries_left,
                unsigned tries_done,
                const PickFilter *filter,
                const XAttrMatchFilter *xattr_filter, /* NULL to ignore "user.uapi.match_…" xattrs */
                const Uapi16Object *object,           /* UAPI.16 manifest object describing the inode, or NULL */
                PickFlags flags,
                PickResult *ret) {

        _cleanup_close_ int inode_fd = TAKE_FD(_inode_fd);
        _cleanup_free_ char *resolved_path = NULL;
        int r;

        assert(wildcard_fd_is_valid(root_fd));
        assert(wildcard_fd_is_valid(dir_fd));
        assert(inode_path);
        assert(filter);
        assert(ret);

        if (inode_fd < 0 || FLAGS_SET(flags, PICK_RESOLVE)) {
                r = chaseat(root_fd,
                            dir_fd,
                            inode_path,
                            /* flags= */ 0,
                            FLAGS_SET(flags, PICK_RESOLVE) ? &resolved_path : NULL,
                            inode_fd < 0 ? &inode_fd : NULL);
                if (r < 0)
                        return r;

                if (resolved_path)
                        inode_path = resolved_path;
        }

        struct stat st;
        if (fstat(inode_fd, &st) < 0)
                return log_debug_errno(errno, "Failed to stat discovered inode '%s/%s': %m",
                                       empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

        if (filter->type_mask != 0 && !BIT_SET(filter->type_mask, IFTODT(st.st_mode))) {
                log_debug("Inode '%s/%s' has wrong type, found '%s'.",
                          empty_or_root_to_empty(root_path), skip_leading_slash(inode_path),
                          inode_type_to_string(st.st_mode));
                *ret = PICK_RESULT_NULL;
                return 0;
        }

        if (object) {
                /* If the inode is described by a manifest, make sure the manifest and the inode agree */

                if (((object->type ^ st.st_mode) & S_IFMT) != 0) {
                        log_debug("Inode '%s/%s' is of type '%s', but manifest says '%s', ignoring.",
                                  empty_or_root_to_empty(root_path), skip_leading_slash(inode_path),
                                  inode_type_to_string(st.st_mode), strna(inode_type_to_string(object->type)));
                        *ret = PICK_RESULT_NULL;
                        return 0;
                }

                /* We only support sources that cover the full file, hence if the size is known insist that
                 * it matches. */
                if (S_ISREG(st.st_mode) && object->size != UINT64_MAX && (uint64_t) st.st_size != object->size) {
                        log_debug("File '%s/%s' has size %" PRIu64 ", but manifest says %" PRIu64 ", ignoring.",
                                  empty_or_root_to_empty(root_path), skip_leading_slash(inode_path),
                                  (uint64_t) st.st_size, object->size);
                        *ret = PICK_RESULT_NULL;
                        return 0;
                }

                /* The manifest carries the extended attributes in place of the inode (after all it's
                 * typically used on file systems that do not support them). */
                r = xattr_match_filter_test_uapi16_object(xattr_filter, object);
                if (r < 0)
                        return r;
                if (r == 0) {
                        log_debug("Inode '%s/%s' is not suitable for this system according to manifest, ignoring.",
                                  empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));
                        *ret = PICK_RESULT_NULL;
                        return 0;
                }
        } else if (xattr_filter) {
                _cleanup_(xattr_match_lists_done) XAttrMatchLists lists = {};
                r = xattr_match_lists_read(inode_fd, "", xattr_filter->mask, &lists);
                if (ERRNO_IS_NEG_PRIVILEGE(r)) {
                        /* Unlike fstat() on the O_PATH fd, reading user xattrs requires read access to the
                         * inode. Don't let a single inaccessible entry fail the whole operation. */
                        log_debug_errno(r, "Not allowed to read 'user.uapi.match_*' extended attributes of '%s/%s', ignoring entry: %m",
                                        empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));
                        *ret = PICK_RESULT_NULL;
                        return 0;
                }
                if (r < 0)
                        return log_debug_errno(r, "Failed to read 'user.uapi.match_*' extended attributes of '%s/%s': %m",
                                               empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

                r = xattr_match_filter_test_lists(xattr_filter, lists, inode_path);
                if (r < 0)
                        return r;
                if (r == 0) {
                        log_debug("Inode '%s/%s' is not suitable for this system, ignoring.",
                                  empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));
                        *ret = PICK_RESULT_NULL;
                        return 0;
                }
        }

        _cleanup_(pick_result_done) PickResult result = {
                .fd = TAKE_FD(inode_fd),
                .st = st,
                .architecture = filter->architecture,
                .tries_left = tries_left,
                .tries_done = tries_done,
        };

        result.path = strdup(inode_path);
        if (!result.path)
                return log_oom_debug();

        r = strdup_to(&result.version, filter->version);
        if (r < 0)
                return r;

        *ret = TAKE_PICK_RESULT(result);
        return 1;
}

static int parse_tries(const char *s, unsigned *ret_tries_left, unsigned *ret_tries_done) {
        unsigned left, done;
        size_t n;

        assert(s);
        assert(ret_tries_left);
        assert(ret_tries_done);

        if (s[0] != '+')
                goto nomatch;

        s++;

        n = strspn(s, DIGITS);
        if (n == 0)
                goto nomatch;

        if (s[n] == 0) {
                if (safe_atou(s, &left) < 0)
                        goto nomatch;

                done = 0;
        } else if (s[n] == '-') {
                _cleanup_free_ char *c = NULL;

                c = strndup(s, n);
                if (!c)
                        return -ENOMEM;

                if (safe_atou(c, &left) < 0)
                        goto nomatch;

                s += n + 1;

                if (!in_charset(s, DIGITS))
                        goto nomatch;

                if (safe_atou(s, &done) < 0)
                        goto nomatch;
        } else
                goto nomatch;

        *ret_tries_left = left;
        *ret_tries_done = done;
        return 1;

nomatch:
        *ret_tries_left = *ret_tries_done = UINT_MAX;
        return 0;
}

static bool architecture_matches(const PickFilter *filter, Architecture a) {
        assert(filter);

        if (filter->architecture >= 0)
                return a == filter->architecture;

        if (a == native_architecture())
                return true;

#ifdef ARCHITECTURE_SECONDARY
        if (a == ARCHITECTURE_SECONDARY)
                return true;
#endif

        return a == _ARCHITECTURE_INVALID;
}

static int consider_entry(
                const char *root_path,
                int root_fd,
                int dir_fd,
                const char *inode_path,
                const char *name,           /* The name to match against the filter */
                const Uapi16Object *object, /* The manifest object, if the entry is from a manifest */
                const PickFilter *filter,
                const XAttrMatchFilter *xattr_filter,
                PickFlags flags,
                PickResult *best) {

        unsigned found_tries_done = UINT_MAX, found_tries_left = UINT_MAX;
        char *e;
        int r;

        assert(inode_path);
        assert(name);
        assert(filter);
        assert(best);

        /* Checks if the specified entry matches the filter, and if so, replaces 'best' if it is better. */

        _cleanup_free_ char *dname = strdup(name);
        if (!dname)
                return log_oom_debug();

        if (!isempty(filter->basename)) {
                e = startswith(dname, filter->basename);
                if (!e)
                        return 0;

                if (e[0] != '_')
                        return 0;

                e++;
        } else
                e = dname;

        if (!isempty(filter->suffix)) {
                char *sfx = endswith(e, filter->suffix);
                if (!sfx)
                        return 0;

                *sfx = 0;
        }

        if (FLAGS_SET(flags, PICK_TRIES)) {
                char *plus = strrchr(e, '+');
                if (plus) {
                        r = parse_tries(plus, &found_tries_left, &found_tries_done);
                        if (r < 0)
                                return r;
                        if (r > 0) /* Found and parsed, now chop off */
                                *plus = 0;
                }
        }

        Architecture a = _ARCHITECTURE_INVALID;
        if (FLAGS_SET(flags, PICK_ARCHITECTURE)) {
                char *underscore = strrchr(e, '_');

                if (underscore)
                        a = architecture_from_string(underscore + 1);

                if (!architecture_matches(filter, a)) {
                        log_debug("Found entry with architecture '%s' which is not what we are looking for, ignoring entry.",
                                  a < 0 ? "any" : architecture_to_string(a));
                        return 0;
                }

                /* Chop off architecture from string */
                if (underscore)
                        *underscore = 0;
        }

        if (!version_is_valid(e, /* flags= */ 0)) {
                log_debug("Version string '%s' of entry '%s' is invalid, ignoring entry.", e, name);
                return 0;
        }

        if (filter->version && !streq(filter->version, e)) {
                log_debug("Found entry with version string '%s', but was looking for '%s', ignoring entry.", e, filter->version);
                return 0;
        }

        _cleanup_free_ char *p = path_join(inode_path, name);
        if (!p)
                return log_oom_debug();

        _cleanup_(pick_result_done) PickResult found = PICK_RESULT_NULL;
        r = pin_choice(root_path,
                       root_fd,
                       dir_fd,
                       p,
                       /* _inode_fd= */ -EBADF,
                       found_tries_left,
                       found_tries_done,
                       &(const PickFilter) {
                               .type_mask = filter->type_mask,
                               .basename = filter->basename,
                               .version = empty_to_null(e),
                               .architecture = a,
                               .suffix = filter->suffix,
                       },
                       xattr_filter,
                       object,
                       flags,
                       &found);
        if (object && IN_SET(r, -ENOENT, -ENOTDIR, -ELOOP)) {
                /* Manifests might reference files that do not exist (anymore), or whose path is obstructed
                 * by something else, handle that gracefully */
                log_debug_errno(r, "File '%s/%s' referenced by manifest entry '%s' is not accessible, ignoring: %m",
                                empty_or_root_to_empty(root_path), skip_leading_slash(p), name);
                return 0;
        }
        if (r <= 0)
                return r;

        if (!best->path) {
                *best = TAKE_PICK_RESULT(found);
                return 0;
        }

        if (pick_result_compare(&found, best, flags) <= 0) {
                log_debug("Found entry '%s' but previously found entry '%s' matches better, hence skipping entry.", found.path, best->path);
                return 0;
        }

        pick_result_done(best);
        *best = TAKE_PICK_RESULT(found);
        return 0;
}

static int open_manifest(
                const char *root_path,
                int inode_fd,
                const char *inode_path,
                PickFlags flags,
                FILE **ret) {

        int r;

        assert(inode_fd >= 0);
        assert(inode_path);
        assert(ret);

        /* Opens the UAPI.16 manifest in the .v/ directory, if we shall use it. Returns 0 if not. */

        if (!FLAGS_SET(flags, PICK_UAPI16_MANIFEST)) {
                if (!FLAGS_SET(flags, PICK_UAPI16_MANIFEST_AUTO)) {
                        *ret = NULL;
                        return 0;
                }

                /* In automatic mode only use the manifest on file systems that do not support extended
                 * attributes and such, i.e. where the manifest is the only way to convey such metadata. */
                struct statfs sfs;
                r = xstatfsat(inode_fd, /* path= */ NULL, &sfs);
                if (r < 0)
                        return log_debug_errno(r, "Failed to determine file system type of '%s/%s': %m",
                                               empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

                if (!is_fs_types(&sfs, MSDOS_SUPER_MAGIC, EXFAT_SUPER_MAGIC)) {
                        *ret = NULL;
                        return 0;
                }
        }

        FILE *f;
        r = xfopenat_full(
                        inode_fd,
                        UAPI16_MANIFEST_FILENAME,
                        "re",
                        O_NOCTTY|O_NOFOLLOW,
                        XFOPEN_REGULAR,
                        /* bind_name= */ NULL,
                        &f);
        if (r == -ENOENT) {
                *ret = NULL;
                return 0;
        }
        if (r < 0)
                return log_debug_errno(r, "Failed to open '%s/%s/" UAPI16_MANIFEST_FILENAME "': %m",
                                       empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

        *ret = f;
        return 1;
}

typedef struct PickManifestEntries {
        Uapi16Object *objects;
        size_t n_objects;
        bool invalid;
} PickManifestEntries;

static void pick_manifest_entries_done(PickManifestEntries *e) {
        assert(e);

        uapi16_object_done_many(e->objects, e->n_objects);
        e->objects = mfree(e->objects);
        e->n_objects = 0;
}

static int manifest_object_handler(Uapi16Object *o, size_t index, void *userdata) {
        PickManifestEntries *e = ASSERT_PTR(userdata);
        int r;

        assert(o);

        if (index == 0) {
                /* The leading object describes the manifest itself. Honour its validity, by ignoring all
                 * entries of an invalid manifest. */
                r = uapi16_object_check_validity(o);
                if (r < 0) {
                        log_debug_errno(r, "Manifest is %s, ignoring all its entries.",
                                        r == -EHWPOISON ? "revoked" : "outside of its validity time window");
                        e->invalid = true;
                }

                return 0;
        }

        /* Bound resource usage: refuse manifests with an excessive number of entries (regardless of
         * whether we would ignore them or not, since even reading them costs) */
        if (index > PICK_ENTRIES_MAX)
                return log_debug_errno(SYNTHETIC_ERRNO(E2BIG),
                                       "Manifest has more than %u entries, refusing.", PICK_ENTRIES_MAX);

        if (e->invalid)
                return 0;

        /* We only care for direct children of the .v/ directory */
        if (!filename_is_valid(o->name)) {
                log_debug("Manifest entry '%s' does not refer to a direct child of the directory, ignoring.", o->name);
                return 0;
        }

        if (!IN_SET(o->type, S_IFREG, S_IFDIR)) {
                log_debug("Manifest entry '%s' is of type '%s', which is not supported, ignoring.",
                          o->name, strna(inode_type_to_string(o->type)));
                return 0;
        }

        r = uapi16_object_check_validity(o);
        if (r < 0) {
                log_debug_errno(r, "Manifest entry '%s' is %s, ignoring.",
                                o->name, r == -EHWPOISON ? "revoked" : "outside of its validity time window");
                return 0;
        }

        /* We only support entries whose contents are stored as they are in the file of their own name, so
         * that the picked path is always named after the entry, i.e. no redirection to other files, no
         * remote or literal sources, no encoded files and no sections of files. For directories "contents"
         * refers to a sub-manifest rather than to the directory itself, hence they are always found under
         * their own name. */
        if (o->type == S_IFREG && !uapi16_object_is_plain_file(o)) {
                log_debug("Manifest entry '%s' is not backed by an unencoded file of its own name, ignoring.", o->name);
                return 0;
        }

        if (!GREEDY_REALLOC(e->objects, e->n_objects + 1))
                return log_oom_debug();

        e->objects[e->n_objects++] = TAKE_GENERIC(*o, Uapi16Object, UAPI16_OBJECT_NULL);

        return 0;
}

static int make_choice_from_manifest(
                const char *root_path,
                int root_fd,
                int dir_fd,
                const char *inode_path,
                FILE *manifest,
                const PickFilter *filter,
                const XAttrMatchFilter *xattr_filter,
                PickFlags flags,
                PickResult *ret) {

        int r;

        assert(inode_path);
        assert(manifest);
        assert(filter);
        assert(ret);

        log_debug("Using manifest '%s/%s/" UAPI16_MANIFEST_FILENAME "' instead of directory listing.",
                  empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

        /* Note that we collect all entries first, and only consider them once the whole manifest is
         * successfully read, since uapi16_manifest_read() only validates the manifest's structure at the
         * end. */
        _cleanup_(pick_manifest_entries_done) PickManifestEntries e = {};
        r = uapi16_manifest_read(
                        manifest,
                        /* certificates= */ NULL,
                        /* n_certificates= */ 0,
                        LOG_DEBUG,
                        manifest_object_handler,
                        &e);
        if (r < 0)
                return log_debug_errno(r, "Failed to read manifest '%s/%s/" UAPI16_MANIFEST_FILENAME "': %m",
                                       empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

        _cleanup_(pick_result_done) PickResult best = PICK_RESULT_NULL;
        FOREACH_ARRAY(o, e.objects, e.n_objects) {
                r = consider_entry(
                                root_path,
                                root_fd,
                                dir_fd,
                                inode_path,
                                o->name,
                                o,
                                filter,
                                xattr_filter,
                                flags,
                                &best);
                if (r < 0)
                        return r;
        }

        if (!best.path) {
                *ret = PICK_RESULT_NULL;
                return 0;
        }

        *ret = TAKE_PICK_RESULT(best);
        return 1;
}

static int make_choice(
                const char *root_path,
                int root_fd,
                int dir_fd,
                const char *inode_path,
                int _inode_fd, /* we always take ownership of the fd, even on failure */
                const PickFilter *filter,
                const XAttrMatchFilter *xattr_filter,
                PickFlags flags,
                PickResult *ret) {

        _cleanup_close_ int inode_fd = TAKE_FD(_inode_fd);
        int r;

        assert(wildcard_fd_is_valid(root_fd));
        assert(wildcard_fd_is_valid(dir_fd));
        assert(inode_path);
        assert(filter);
        assert(ret);

        if (inode_fd < 0) {
                r = chaseat(root_fd, dir_fd, inode_path, /* flags= */ 0, /* ret_path= */ NULL, &inode_fd);
                if (r < 0)
                        return r;
        }

        /* If there's a manifest (and we are told to use it), then it replaces the directory listing
         * entirely, hence check for it before anything else, including the direct lookup below. */
        _cleanup_fclose_ FILE *manifest = NULL;
        r = open_manifest(root_path, inode_fd, inode_path, flags, &manifest);
        if (r < 0)
                return r;
        if (r > 0)
                return make_choice_from_manifest(
                                root_path,
                                root_fd,
                                dir_fd,
                                inode_path,
                                manifest,
                                filter,
                                xattr_filter,
                                flags,
                                ret);

        /* Maybe the filter is fully specified? Then we can generate the file name directly */
        _cleanup_free_ char *j = NULL;
        r = format_fname(filter, flags, &j);
        if (r >= 0) {
                _cleanup_free_ char *object_path = NULL;

                /* Yay! This worked! */
                _cleanup_free_ char *p = path_join(inode_path, j);
                if (!p)
                        return log_oom_debug();

                _cleanup_close_ int object_fd = -EBADF;
                r = chaseat(root_fd, dir_fd, p, /* flags= */ 0, &object_path, &object_fd);
                if (r == -ENOENT) {
                        *ret = PICK_RESULT_NULL;
                        return 0;
                }
                if (r < 0)
                        return log_debug_errno(r, "Failed to open '%s/%s': %m",
                                               empty_or_root_to_empty(root_path), skip_leading_slash(p));

                return pin_choice(
                                root_path,
                                root_fd,
                                dir_fd,
                                FLAGS_SET(flags, PICK_RESOLVE) ? object_path : p,
                                TAKE_FD(object_fd), /* unconditionally pass ownership of the fd */
                                /* tries_left= */ UINT_MAX,
                                /* tries_done= */ UINT_MAX,
                                filter,
                                xattr_filter,
                                /* object= */ NULL,
                                flags & ~PICK_RESOLVE,
                                ret);

        } else if (r != -ENOEXEC)
                return log_debug_errno(r, "Failed to format file name: %m");

        /* Underspecified, so we do our enumeration dance */

        /* inode_fd is an O_PATH fd, hence have it reopened */
        _cleanup_free_ DirectoryEntries *de = NULL;
        r = readdir_all_full(inode_fd, RECURSE_DIR_REOPEN, PICK_ENTRIES_MAX, &de);
        if (r == -E2BIG)
                return log_debug_errno(r, "Directory '%s/%s' has more than %u entries, refusing.",
                                       empty_or_root_to_empty(root_path), skip_leading_slash(inode_path),
                                       PICK_ENTRIES_MAX);
        if (r < 0)
                return log_debug_errno(r, "Failed to read directory '%s/%s': %m",
                                       empty_or_root_to_empty(root_path), skip_leading_slash(inode_path));

        _cleanup_(pick_result_done) PickResult best = PICK_RESULT_NULL;

        FOREACH_ARRAY(entry, de->entries, de->n_entries) {
                r = consider_entry(
                                root_path,
                                root_fd,
                                dir_fd,
                                inode_path,
                                (*entry)->d_name,
                                /* object= */ NULL,
                                filter,
                                xattr_filter,
                                flags,
                                &best);
                if (r < 0)
                        return r;
        }

        if (!best.path) { /* Everything was good, but we didn't find any suitable entry */
                *ret = PICK_RESULT_NULL;
                return 0;
        }

        *ret = TAKE_PICK_RESULT(best);
        return 1;
}

static int path_pick_one(
                const char *root_path,
                int root_fd,
                int dir_fd,
                const char *path,
                const PickFilter *filter,
                const XAttrMatchFilter *xattr_filter,
                PickFlags flags,
                PickResult *ret) {

        _cleanup_free_ char *filter_bname = NULL, *dir = NULL, *parent = NULL, *fname = NULL;
        const char *filter_suffix = NULL, *enumeration_path;
        uint32_t filter_type_mask;
        int r;

        assert(wildcard_fd_is_valid(root_fd));
        assert(wildcard_fd_is_valid(dir_fd));
        assert(path);
        assert(filter);
        assert(ret);

        /* Given a path, resolve .v/ subdir logic (if used!), and returns the choice made. This supports
         * three ways to be called:
         *
         * • with a path referring a directory of any name, and filter→basename *explicitly* specified, in
         *   which case we'll use a pattern "<filter→basename>_*<filter→suffix>" on the directory's files.
         *
         * • with no filter→basename explicitly specified and a path referring to a directory named in format
         *   "<somestring><filter→suffix>.v" . In this case the filter basename to search for inside the dir
         *   is derived from the directory name. Example: "/foo/bar/baz.suffix.v" → we'll search for
         *   "/foo/bar/baz.suffix.v/baz_*.suffix".
         *
         * • with a path whose penultimate component ends in ".v/". In this case the final component of the
         *   path refers to the pattern. Example: "/foo/bar/baz.v/waldo__.suffix" → we'll search for
         *   "/foo/bar/baz.v/waldo_*.suffix".
         */

        /* Explicit basename specified, then shortcut things and do .v mode regardless of the path name. */
        if (filter->basename)
                return make_choice(
                                root_path,
                                root_fd,
                                dir_fd,
                                path,
                                /* inode_fd= */ -EBADF,
                                filter,
                                xattr_filter,
                                flags,
                                ret);

        r = path_extract_filename(path, &fname);
        if (r < 0) {
                if (r != -EADDRNOTAVAIL) /* root dir or "." */
                        return r;

                /* If there's no path element we can derive a pattern off, the don't */
                goto bypass;
        }

        /* Remember if the path ends in a dash suffix */
        bool slash_suffix = r == O_DIRECTORY;

        const char *e = endswith(fname, ".v");
        if (e) {
                /* So a path in the form /foo/bar/baz.v is specified. In this case our search basename is
                 * "baz", possibly with a suffix chopped off if there's one specified. */
                filter_bname = strndup(fname, e - fname);
                if (!filter_bname)
                        return -ENOMEM;

                /* Chop off suffix, if specified */
                if (!isempty(filter->suffix)) {
                        char *f = endswith(filter_bname, filter->suffix);
                        if (f)
                                *f = 0;
                }

                filter_suffix = filter->suffix;
                filter_type_mask = filter->type_mask;

                enumeration_path = path;
        } else {
                /* The path does not end in '.v', hence see if the last element is a pattern. */

                char *wildcard = strrstr(fname, "___");
                if (!wildcard)
                        goto bypass; /* Not a pattern, then bypass */

                /* We found the '___' wildcard, hence everything after it is our filter suffix, and
                 * everything before is our filter basename */
                *wildcard = 0;
                filter_suffix = empty_to_null(wildcard + 3);

                filter_bname = TAKE_PTR(fname);

                r = path_extract_directory(path, &dir);
                if (r < 0) {
                        if (!IN_SET(r, -EDESTADDRREQ, -EADDRNOTAVAIL)) /* only filename specified (no dir), or root or "." */
                                return r;

                        goto bypass; /* No dir extractable, can't check if parent ends in ".v" */
                }

                r = path_extract_filename(dir, &parent);
                if (r < 0) {
                        if (r != -EADDRNOTAVAIL) /* root dir or "." */
                                return r;

                        goto bypass; /* Cannot extract fname from parent dir, can't check if it ends in ".v" */
                }

                e = endswith(parent, ".v");
                if (!e)
                        goto bypass; /* Doesn't end in ".v", shortcut */

                filter_type_mask = filter->type_mask;
                if (slash_suffix) {
                        /* If the pattern is suffixed by a / then we are looking for directories apparently. */
                        if (filter_type_mask != 0 && !BIT_SET(filter_type_mask, DT_DIR))
                                return log_debug_errno(SYNTHETIC_ERRNO(errno_from_mode(filter_type_mask, S_IFDIR)),
                                                       "Specified pattern ends in '/', but not looking for directories, refusing.");
                        filter_type_mask = UINT32_C(1) << DT_DIR;
                }

                enumeration_path = dir;
        }

        return make_choice(
                        root_path,
                        root_fd,
                        dir_fd,
                        enumeration_path,
                        /* inode_fd= */ -EBADF,
                        &(const PickFilter) {
                                .type_mask = filter_type_mask,
                                .basename = filter_bname,
                                .version = filter->version,
                                .architecture = filter->architecture,
                                .suffix = filter_suffix,
                        },
                        xattr_filter,
                        flags,
                        ret);

bypass:
        /* Don't make any choice, but just use the passed path literally. Since the path was explicitly
         * specified we also don't check the "user.uapi.match_…" xattrs here. */
        return pin_choice(
                        root_path,
                        root_fd,
                        dir_fd,
                        path,
                        /* inode_fd= */ -EBADF,
                        /* tries_left= */ UINT_MAX,
                        /* tries_done= */ UINT_MAX,
                        filter,
                        /* xattr_filter= */ NULL,
                        /* object= */ NULL,
                        flags,
                        ret);
}

int path_pick(const char *root_path,
              int root_fd,
              int dir_fd,
              const char *path,
              const PickFilter filters[],
              size_t n_filters,
              const char *match_root,
              PickFlags flags,
              PickResult *ret) {

        _cleanup_(pick_result_done) PickResult best = PICK_RESULT_NULL;
        int r;

        assert(wildcard_fd_is_valid(root_fd));
        assert(wildcard_fd_is_valid(dir_fd));
        assert(path);
        assert(filters || n_filters == 0);
        assert(ret);

        /* Entries in .v/ directories may be restricted to specific systems via "user.uapi.match_…" xattrs
         * (as set by systemd-sysupdate, see MatchXAttr= in sysupdate.transfer(5)). The properties of the
         * system are only loaded once an entry actually carries one of them, from match_root (or the host if
         * NULL). Note that this is deliberately separate from root_path: the directory we resolve paths in
         * is not necessarily the root of the system the entries are going to be used on. */
        _cleanup_(host_properties_done) HostProperties host = {};
        const XAttrMatchFilter xattr_filter = {
                .mask = XATTR_MATCH_MASK_ALL,
                .host = &host,
                .root = empty_to_null(match_root),
        };

        /* Iterate through all filters and pick the best result */
        for (size_t i = 0; i < n_filters; i++) {
                _cleanup_(pick_result_done) PickResult result = PICK_RESULT_NULL;

                r = path_pick_one(
                                root_path,
                                root_fd,
                                dir_fd,
                                path,
                                &filters[i],
                                FLAGS_SET(flags, PICK_IGNORE_XATTR_MATCH) ? NULL : &xattr_filter,
                                flags,
                                &result);
                if (r < 0)
                        return r;
                if (r == 0)
                        continue;

                if (!best.path) {
                        best = TAKE_PICK_RESULT(result);
                        continue;
                }

                if (pick_result_compare(&result, &best, flags) <= 0) {
                        log_debug("Found entry '%s' but previously found entry '%s' matches better, hence skipping entry.",
                                  result.path, best.path);
                        continue;
                }

                pick_result_done(&best);
                best = TAKE_PICK_RESULT(result);
        }

        if (!best.path) {
                *ret = PICK_RESULT_NULL;
                return 0;
        }

        *ret = TAKE_PICK_RESULT(best);
        return 1;
}

int path_pick_update_warn(
                char **path,
                const PickFilter filters[],
                size_t n_filters,
                PickFlags flags,
                PickResult *ret_result) {

        _cleanup_(pick_result_done) PickResult result = PICK_RESULT_NULL;
        int r;

        assert(path);
        assert(*path);
        assert(filters || n_filters == 0);

        /* This updates the first argument if needed! */

        r = path_pick(/* root_path= */ NULL,
                      /* root_fd= */ AT_FDCWD,
                      /* dir_fd= */ AT_FDCWD,
                      *path,
                      filters,
                      n_filters,
                      /* match_root= */ NULL,
                      flags,
                      &result);
        if (r == -ENOENT) {
                log_debug("Path '%s' doesn't exist, leaving as is.", *path);

                if (ret_result)
                        *ret_result = PICK_RESULT_NULL;
                return 0;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to pick version on path '%s': %m", *path);
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "No matching entries in versioned directory '%s' found.", *path);

        log_debug("Resolved versioned directory pattern '%s' to file '%s' as version '%s'.", result.path, *path, strna(result.version));

        if (ret_result) {
                r = free_and_strdup_warn(path, result.path);
                if (r < 0)
                        return r;

                *ret_result = TAKE_PICK_RESULT(result);
        } else
                free_and_replace(*path, result.path);

        return 1;
}

int path_uses_vpick(const char *path) {
        _cleanup_free_ char *dir = NULL, *parent = NULL, *fname = NULL;
        int r;

        assert(path);

        r = path_extract_filename(path, &fname);
        if (r == -EADDRNOTAVAIL)
                return 0;
        if (r < 0)
                return r;

        /* ...PATH/NAME.SUFFIX.v */
        if (endswith(fname, ".v"))
                return 1;

        /* ...PATH.v/NAME___.SUFFIX */
        if (!strrstr(fname, "___"))
                return 0;

        r = path_extract_directory(path, &dir);
        if (IN_SET(r, -EDESTADDRREQ, -EADDRNOTAVAIL)) /* only filename specified (no dir), or root or "." */
                return 0;
        if (r < 0)
                return r;

        r = path_extract_filename(dir, &parent);
        if (r == -EADDRNOTAVAIL)
                return 0;
        if (r < 0)
                return r;

        return !!endswith(parent, ".v");
}

const PickFilter pick_filter_image_raw[1] = {
        {
                .type_mask = (UINT32_C(1) << DT_REG) | (UINT32_C(1) << DT_BLK),
                .architecture = _ARCHITECTURE_INVALID,
                .suffix = ".raw",
        },
};

const PickFilter pick_filter_image_dir[1] = {
        {
                .type_mask = UINT32_C(1) << DT_DIR,
                .architecture = _ARCHITECTURE_INVALID,
        },
};

const PickFilter pick_filter_image_mstack[1] = {
        {
                .type_mask = UINT32_C(1) << DT_DIR,
                .architecture = _ARCHITECTURE_INVALID,
                .suffix = ".mstack",
        },
};
