/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "chase.h"
#include "devnum-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "json-util.h"
#include "lock-util.h"
#include "log.h"
#include "manifest-util.h"
#include "mountpoint-util.h"
#include "path-util.h"
#include "set.h"
#include "sha256.h"
#include "string-util.h"
#include "strv.h"
#include "sysupdate.h"
#include "sysupdate-cleanup.h"
#include "sysupdate-instance.h"
#include "sysupdate-manifest.h"
#include "sysupdate-resource.h"
#include "sysupdate-transfer.h"
#include "time-util.h"
#include "tmpfile-util.h"
#include "uapi16-manifest.h"

/* The features the manifests in target directories declare, i.e. which fields their file objects may carry.
 * We do not declare "mode", "uid" and "gid": the access mode and ownership of the files are not relevant for
 * their use by sysupdate/vpick, and are not maintained by all file systems we might install to (e.g. VFAT).
 * Note that by declaring "user-xattr" we state that file objects without extended attributes in the "user"
 * namespace listed have none. We accept that this does not always match the files, see
 * target_manifest_copy_object() for details. Also note that we do not declare "hardlink", as we never
 * install hardlinks, but that is part of the default set, hence we always have to declare the features
 * explicitly. */
#define TARGET_MANIFEST_FEATURES                                        \
        (MANIFEST_FIELD_SIZE|                                           \
         MANIFEST_FIELD_HASH|                                           \
         MANIFEST_FIELD_MTIME|                                          \
         MANIFEST_FIELD_USER_XATTR)

typedef struct TargetManifest {
        /* objects[0] is the manifest's leading object, describing the manifest itself. Initially the objects
         * of the existing manifest, then edited into the objects of the new one. */
        Uapi16Object *objects;
        size_t n_objects;

        /* The names of the objects retained or added so far, for quick lookups. Not owned, the strings are
         * the "name" fields of the objects above. */
        Set *names;

        /* Whether the existing manifest is signed */
        bool is_signed;

        /* Whether the manifest needs to be (re)written, i.e. whether we dropped or added entries, or the
         * existing manifest could not be parsed */
        bool changed;

        /* Whether the existing manifest only needs to be normalized, i.e. its leading object differs from
         * what we generate (e.g. other features, ordering or completeness declared), or entries list
         * undefined extended attribute namespaces. This alone is reason to rewrite an unsigned manifest, but
         * not to refuse operation because a signed manifest cannot be replaced. */
        bool header_changed;
} TargetManifest;

static void target_manifest_done(TargetManifest *m) {
        assert(m);

        m->names = set_free(m->names);
        uapi16_object_done_many(m->objects, m->n_objects);
        m->objects = mfree(m->objects);
        m->n_objects = 0;
}

static int target_manifest_object_handler(Uapi16Object *o, size_t index, void *userdata) {
        TargetManifest *m = ASSERT_PTR(userdata);

        assert(o);

        /* Note that we do not assert that index == m->n_objects here: uapi16_manifest_read() skips objects
         * of unknown types (which the spec permits), but counts them nonetheless. */

        if (!GREEDY_REALLOC(m->objects, m->n_objects + 1))
                return log_oom();

        m->objects[m->n_objects++] = TAKE_GENERIC(*o, Uapi16Object, UAPI16_OBJECT_NULL);
        return 0;
}

static int target_manifest_load(int dir_fd, const char *dir, TargetManifest *ret) {
        int r;

        assert(dir_fd >= 0);
        assert(dir);
        assert(ret);

        /* Loads the existing UAPI.16 manifest in the target directory, if there is one. If it cannot be
         * parsed we start from scratch, after all it's not our source of truth anyway: it's just a
         * reflection of what is in the directory. Whether it is signed is recorded, so that we can refuse
         * to replace it later on, if it needs to be changed: we cannot sign the updated manifest, and we
         * don't want to silently degrade a signed manifest to an unsigned one. */

        /* XO_REGULAR checks the inode type before actually opening it, so that we never block on a FIFO */
        _cleanup_close_ int fd = xopenat_full(dir_fd, UAPI16_MANIFEST_FILENAME, O_RDONLY|O_NOFOLLOW|O_NOCTTY, XO_REGULAR, MODE_INVALID);
        if (fd == -ENOENT) {
                *ret = (TargetManifest) {};
                return 0;
        }
        if (fd < 0)
                return log_error_errno(fd, "Failed to open '%s/" UAPI16_MANIFEST_FILENAME "': %m", dir);

        _cleanup_fclose_ FILE *f = take_fdopen(&fd, "r");
        if (!f)
                return log_error_errno(errno, "Failed to open '%s/" UAPI16_MANIFEST_FILENAME "': %m", dir);

        _cleanup_(target_manifest_done) TargetManifest m = {};
        r = uapi16_manifest_read(
                        f,
                        /* certificates= */ NULL,
                        /* n_certificates= */ 0,
                        target_manifest_object_handler,
                        &m);
        if (ERRNO_IS_NEG_RESOURCE(r) || IN_SET(r, -EIO, -EINTR))
                /* Not a parse error, but a resource shortage or I/O error (already logged): don't replace
                 * the manifest (which might be signed) because of a transient error. Everything else is
                 * considered a parse error: the parser may fail in many different ways on a corrupted
                 * manifest, and a list of them is bound to be incomplete. */
                return r;
        if (r < 0) {
                /* If the existing manifest is corrupted (or uses features we do not understand) we replace
                 * it, even if it might have been signed: a manifest we cannot parse is useless anyway, and
                 * the directory contents are the source of truth, not the manifest. The "never replace a
                 * signed manifest by an unsigned one" rule hence only applies to manifests we can parse. */
                log_warning_errno(r, "Failed to parse existing manifest '%s/" UAPI16_MANIFEST_FILENAME "', replacing it: %m", dir);
                *ret = (TargetManifest) {
                        .changed = true,
                };
                return 0;
        }

        m.is_signed = r != UAPI16_READ_UNSIGNED;

        /* If the existing manifest declares other features than we do, or doesn't declare the code point
         * ordering or incompleteness, or lists a modification time for the root directory (which we do not
         * maintain, see target_manifest_build_root()), its leading object needs to be rewritten (and its
         * objects are adjusted to our features when retained). */
        if (m.n_objects > 0 &&
            (m.objects[0].features != TARGET_MANIFEST_FEATURES ||
             m.objects[0].order != UAPI16_ORDER_CODEPOINT ||
             m.objects[0].complete != UAPI16_COMPLETE_NO ||
             sd_json_variant_by_key(m.objects[0].json, "mTimeNSec")))
                m.header_changed = true;

        *ret = TAKE_STRUCT(m);
        return 1;
}

static bool target_manifest_file_exists(int dir_fd, const char *dir, const char *name) {
        assert(dir_fd >= 0);
        assert(dir);
        assert(name);

        /* Checks whether the specified regular file exists. We only list regular files, hence anything else
         * of the same name (e.g. a directory or symlink that replaced the file) does not count. */

        struct stat st;
        if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                if (errno == ENOENT)
                        return false;

                /* Let's be conservative, and keep entries we cannot check */
                log_debug_errno(errno, "Failed to check if '%s/%s' exists, assuming it does: %m", dir, name);
                return true;
        }

        if (!S_ISREG(st.st_mode)) {
                log_debug("'%s/%s' is not a regular file, not considering it.", dir, name);
                return false;
        }

        return true;
}

static bool target_manifest_object_has_local_source(int dir_fd, const char *dir, const Uapi16Object *o) {
        assert(dir_fd >= 0);
        assert(dir);
        assert(o);

        /* Checks whether any of the sources the object lists is available locally, i.e. is literal data or a
         * file that exists. If the object lists no "contents" it refers to the file of its own name.
         * Otherwise each "contents" entry is an alternative source, and entries that refer to neither a
         * file, a URL nor literal data refer to the file of the object's name too, see the UAPI.16
         * specification. URL sources are not considered local. */

        if (o->n_contents == 0)
                return target_manifest_file_exists(dir_fd, dir, o->name);

        FOREACH_ARRAY(c, o->contents, o->n_contents) {
                if (uapi16_contents_has_literal(c))
                        return true;

                const char *fn = c->file ?: (c->url ? NULL : o->name);
                if (!fn)
                        continue;

                if (target_manifest_file_exists(dir_fd, dir, fn))
                        return true;
        }

        return false;
}

static int target_manifest_read_xattrs(int dir_fd, const char *dir, const char *name, sd_json_variant **ret) {
        int r;

        assert(dir_fd >= 0);
        assert(dir);
        assert(name);
        assert(ret);

        /* Reads the extended attributes in the "user" namespace of the installed file, and builds the
         * "extendedAttributes" field from them (or sets *ret to NULL if there are none, or if they cannot be
         * read or represented: we accept mismatches of the extended attributes, see
         * target_manifest_copy_object()). */

        _cleanup_close_ int fd = xopenat(dir_fd, name, O_PATH|O_NOFOLLOW);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open '%s/%s': %m", dir, name);

        Uapi16Xattr *x = NULL;
        size_t n = 0;
        CLEANUP_ARRAY(x, n, uapi16_xattr_array_free);

        r = manifest_read_user_xattrs(fd, &x, &n);
        if (r == -ENOMEM)
                return log_oom();
        if (r < 0) {
                log_debug_errno(r, "Failed to read extended attributes of '%s/%s'%s, not listing them in manifest: %m",
                                dir, name, r == -EUCLEAN ? " in a form representable in the manifest" : "");
                *ret = NULL;
                return 0;
        }

        if (n == 0) {
                *ret = NULL;
                return 0;
        }

        r = uapi16_xattrs_build_json(x, n, ret);
        if (r < 0)
                return log_error_errno(r, "Failed to build JSON object for extended attributes: %m");

        return 0;
}

static int target_manifest_build_object(
                const char *name,
                const struct stat *st,
                sd_json_variant *xattrs,
                sd_json_variant **ret) {

        int r;

        assert(name);
        assert(st);
        assert(ret);

        /* Generates a manifest object from what we know about the file anyway, i.e. without reading its
         * contents. A modification time we cannot express (i.e. before the epoch) is not listed. */

        nsec_t mtime = timespec_load_nsec(&st->st_mtim);
        r = sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_STRING("name", name),
                        SD_JSON_BUILD_PAIR_UNSIGNED("size", st->st_size),
                        SD_JSON_BUILD_PAIR_CONDITION(mtime != NSEC_INFINITY, "mTimeNSec", SD_JSON_BUILD_UNSIGNED(mtime)),
                        SD_JSON_BUILD_PAIR_CONDITION(!!xattrs, "extendedAttributes", SD_JSON_BUILD_VARIANT(xattrs)));
        if (r < 0)
                return log_error_errno(r, "Failed to build manifest object: %m");

        return 0;
}

static int target_manifest_strip_xattr_namespaces(sd_json_variant **v) {
        int r;

        assert(v);

        /* Removes all extended attribute namespaces but "user" from the JSON file object. The UAPI.16
         * specification currently defines only that one, and says that undefined namespace identifiers must
         * not be used. Parsers ignore them, hence they might show up in the objects we retain from existing
         * manifests. Returns > 0 if the object was changed. */

        sd_json_variant *x = sd_json_variant_by_key(*v, "extendedAttributes");
        if (!sd_json_variant_is_object(x))
                return 0;

        sd_json_variant *u = sd_json_variant_by_key(x, "user");
        if (sd_json_variant_elements(x) == (u ? 2U : 0U)) /* only "user" (or nothing at all) */
                return 0;

        if (!u) {
                r = sd_json_variant_filter(v, STRV_MAKE("extendedAttributes"));
                if (r < 0)
                        return r;

                return 1;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *y = NULL;
        r = sd_json_buildo(&y, SD_JSON_BUILD_PAIR_VARIANT("user", u));
        if (r < 0)
                return r;

        r = sd_json_variant_set_field(v, "extendedAttributes", y);
        if (r < 0)
                return r;

        return 1;
}

static int target_manifest_copy_object(
                const Instance *i,
                const char *name,
                const struct stat *st,
                bool copy_digest,
                sd_json_variant **ret) {

        int r;

        assert(i);
        assert(i->manifest_object);
        assert(name);
        assert(st);
        assert(ret);

        /* Copies the object from the source manifest, but drops the "contents" field, since the file is
         * now available locally under the object's name, and the sources listed in the source manifest are
         * relative to the source. Since the size and digest of the object might have been derived from the
         * "contents" field, set them explicitly, and patch in the name. The modification time is taken from
         * the installed file, as it is not necessarily the one the source manifest lists (e.g. if the source
         * pattern carries a timestamp). Fields of the features our manifest does not declare are dropped,
         * i.e. among others "mode", "uid", "gid", "readOnly", "userName" and "groupName" (as we neither
         * apply the ownership listed in the source manifest to the installed file, nor necessarily the access
         * mode) and "inodeToken" (which only has a meaning within the source manifest). The "mediaType"
         * field is dropped too, as the specification recommends against setting it on other than the root
         * object. If 'copy_digest' is false, the digest is dropped too, as we cannot vouch for it.
         *
         * The extended attributes in the "user" namespace are copied from the source manifest as they are,
         * and are not checked against the installed file. Note that this means the manifest might not match
         * the file in this regard, even though we declare the "user-xattr" feature (which states that the
         * listed extended attributes are all the file has), and we deliberately accept that: the file system
         * we install to might not support extended attributes at all (e.g. VFAT), and working around that is
         * one of the reasons for maintaining the manifest in the first place, as it allows consumers (e.g.
         * vpick's MatchXAttr= logic) to look at the manifest instead of the file. Hence it is essential that
         * we retain the extended attributes the source manifest lists. Conversely, the file might carry
         * extended attributes the source manifest does not list (e.g. systemd-pull sets "user.source_url"),
         * which we do not add either. In general we only update an entry if properties of the file that are
         * easy to determine definitely differ from what the source manifest lists, in a way that cannot be
         * explained by the target file system's feature set, such as the file size, see
         * target_manifest_make_object() and target_manifest_retain(). */

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *j = sd_json_variant_ref(i->manifest_object);
        r = uapi16_object_json_strip_features(&j, TARGET_MANIFEST_FEATURES);
        if (r < 0)
                return log_error_errno(r, "Failed to remove fields from manifest object: %m");

        r = target_manifest_strip_xattr_namespaces(&j);
        if (r < 0)
                return log_error_errno(r, "Failed to remove extended attribute namespaces from manifest object: %m");

        /* The specification recommends not to list the hash of empty files */
        r = sd_json_variant_filter(&j, STRV_MAKE("contents", "mediaType", "mTimeNSec", st->st_size == 0 || !copy_digest ? "sha256" : NULL));
        if (r < 0)
                return log_error_errno(r, "Failed to remove fields from manifest object: %m");

        nsec_t mtime = timespec_load_nsec(&st->st_mtim);
        r = sd_json_variant_merge_objectbo(
                        &j,
                        SD_JSON_BUILD_PAIR_STRING("name", name),
                        SD_JSON_BUILD_PAIR_UNSIGNED("size", st->st_size),
                        SD_JSON_BUILD_PAIR_CONDITION(mtime != NSEC_INFINITY, "mTimeNSec", SD_JSON_BUILD_UNSIGNED(mtime)),
                        SD_JSON_BUILD_PAIR_CONDITION(copy_digest && i->metadata.sha256sum_set && st->st_size > 0, "sha256",
                                                     SD_JSON_BUILD_HEX(i->metadata.sha256sum, sizeof(i->metadata.sha256sum))));
        if (r < 0)
                return log_error_errno(r, "Failed to patch manifest object: %m");

        *ret = TAKE_PTR(j);
        return 0;
}

static int target_manifest_make_object(
                Transfer *t,
                const Instance *i,
                int dir_fd,
                const char *dir,
                const char *name,
                const struct stat *st,
                sd_json_variant **ret) {

        int r;

        assert(t);
        assert(i);
        assert(dir_fd >= 0);
        assert(dir);
        assert(name);
        assert(st);
        assert(ret);

        /* Makes the manifest object for an installed instance. If the instance was acquired from a UAPI.16
         * manifest, copy the object from there, otherwise generate one ourselves. For target instances
         * (i.e. instances installed earlier, or acquired earlier and installed now) look for the object in
         * the source manifest by version. Since we did not verify the local file against that object in
         * this case, we only use it if the size matches: otherwise the file evidently is not what the source
         * manifest describes (e.g. because it was acquired from elsewhere), and we would vouch for a digest
         * it does not have. If the source manifest lists no size, we cannot tell, hence we copy the object,
         * but without the digest. */

        const Instance *origin = i;
        bool copy_digest = true;
        if (!origin->manifest_object && origin->resource != &t->source) {
                Instance *si = resource_find_instance(&t->source, i->metadata.version);
                if (si && si->manifest_object) {
                        if (si->metadata.size == UINT64_MAX) {
                                log_debug("Source manifest lists no size for '%s/%s', copying its object without digest.", dir, name);
                                origin = si;
                                copy_digest = false;
                        } else if (si->metadata.size == (uint64_t) st->st_size)
                                origin = si;
                        else
                                log_debug("Size of '%s/%s' differs from source manifest, not copying its object.", dir, name);
                }
        }

        if (origin->manifest_object)
                return target_manifest_copy_object(origin, name, st, copy_digest, ret);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *xattrs = NULL;
        r = target_manifest_read_xattrs(dir_fd, dir, name, &xattrs);
        if (r < 0)
                return r;

        return target_manifest_build_object(name, st, xattrs, ret);
}

static int target_manifest_add_raw(TargetManifest *m, const char *name, sd_json_variant *object) {
        assert(m);
        assert(object);

        /* Appends an object to the manifest, without adding the leading object first, see
         * target_manifest_add() for that. Note that this doesn't add a proper Uapi16Object to the array, but
         * merely a skeleton of one: only the .name and .json fields are initialized, the fields of the JSON
         * object are not parsed into the other fields. That's sufficient for writing out the manifest, as
         * only .json is written, and .name is used for sorting and the collision checks. */

        _cleanup_free_ char *n = NULL;
        if (name) {
                n = strdup(name);
                if (!n)
                        return log_oom();
        }

        if (!GREEDY_REALLOC(m->objects, m->n_objects + 1))
                return log_oom();

        Uapi16Object *o = m->objects + m->n_objects++;
        *o = UAPI16_OBJECT_NULL;
        o->name = TAKE_PTR(n);
        o->json = sd_json_variant_ref(object);

        if (o->name && set_ensure_put(&m->names, &string_hash_ops, o->name) < 0)
                return log_oom();

        m->changed = true;
        return 0;
}

static int target_manifest_build_root(sd_json_variant *existing, sd_json_variant **ret) {
        int r;

        assert(ret);

        /* Builds the leading object of the manifest, describing the manifest itself. If the existing manifest
         * had one, its fields are retained, except for those of features we do not declare. The
         * "features", "order" and "complete" fields are always set to what our manifests declare: we sort
         * the file objects in the code point ordering, see below, and we only list a selection of regular
         * files, in particular never directories, see transfer_update_manifest(). */

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *features = NULL;
        r = uapi16_features_build_json(TARGET_MANIFEST_FEATURES, &features);
        if (r < 0)
                return log_error_errno(r, "Failed to build features JSON array: %m");

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *j = sd_json_variant_ref(existing);
        if (j) {
                r = uapi16_object_json_strip_features(&j, TARGET_MANIFEST_FEATURES);
                if (r < 0)
                        return log_error_errno(r, "Failed to remove fields from manifest header object: %m");

                /* The modification time of the root directory changes whenever we install or remove files,
                 * or replace the manifest itself, hence we cannot keep it accurate: drop it, even though
                 * we declare the "mtime" feature (which only covers the fields that are listed). */
                r = sd_json_variant_filter(&j, STRV_MAKE("mTimeNSec"));
                if (r < 0)
                        return log_error_errno(r, "Failed to remove modification time from manifest header object: %m");
        }

        r = sd_json_variant_merge_objectbo(
                        &j,
                        SD_JSON_BUILD_PAIR("mediaType", JSON_BUILD_CONST_STRING(UAPI16_MANIFEST_MEDIA_TYPE)),
                        SD_JSON_BUILD_PAIR_VARIANT("features", features),
                        SD_JSON_BUILD_PAIR_STRING("order", uapi16_order_to_string(UAPI16_ORDER_CODEPOINT)),
                        SD_JSON_BUILD_PAIR_STRING("complete", uapi16_complete_to_string(UAPI16_COMPLETE_NO)));
        if (r < 0)
                return log_error_errno(r, "Failed to build manifest header object: %m");

        *ret = TAKE_PTR(j);
        return 0;
}

static int target_manifest_add(TargetManifest *m, const char *name, sd_json_variant *object) {
        int r;

        assert(m);
        assert(name);
        assert(object);

        /* Adds an object to the manifest. If the manifest is empty so far, adds the leading object of the
         * manifest, describing the manifest itself, first. */

        if (m->n_objects == 0) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *header = NULL;
                r = target_manifest_build_root(/* existing= */ NULL, &header);
                if (r < 0)
                        return r;

                r = target_manifest_add_raw(m, /* name= */ NULL, header);
                if (r < 0)
                        return r;
        }

        return target_manifest_add_raw(m, name, object);
}

#define TARGET_MANIFEST_LOCK_DIRECTORY "/run/systemd/sysupdate/manifest-lock"

static int target_manifest_lock(Context *c, int dir_fd, const char *dir, LockFile *ret) {
        int r;

        assert(c);
        assert(dir_fd >= 0);
        assert(dir);
        assert(ret);

        /* Takes a lock on the manifest of the target directory, so that concurrent updates of different
         * components sharing the same target directory (e.g. /var/lib/extensions/) do not lose each other's
         * changes to it. The component lock (see context_lock_component()) does not cover this. The lock
         * file is placed in /run/, named after the file system and FID of the target directory (or its inode
         * number if the file system does not support file handles), so that it is the same regardless which
         * path we reach the directory by. Like the component lock, returns 0 without taking a lock if we do
         * not operate on the host, as we have no place to put the lock then. */

        if (c->root || c->image) {
                *ret = LOCK_FILE_INIT;
                return 0;
        }

        struct stat st;
        if (fstat(dir_fd, &st) < 0)
                return log_error_errno(errno, "Failed to stat target directory '%s': %m", dir);

        _cleanup_free_ char *fn = NULL;
        _cleanup_free_ struct file_handle *fh = NULL;
        r = name_to_handle_at_try_fid(dir_fd, /* path= */ NULL, &fh, /* ret_mnt_id= */ NULL, /* ret_unique_mnt_id= */ NULL, AT_EMPTY_PATH);
        if (r < 0) {
                if (is_name_to_handle_at_fatal_error(r))
                        return log_error_errno(r, "Failed to acquire file handle of target directory '%s': %m", dir);

                log_debug_errno(r, "File system of target directory '%s' does not support file handles, locking manifest by inode number: %m", dir);

                if (asprintf(&fn, "inode-" DEVNUM_FORMAT_STR "-%" PRIu64, DEVNUM_FORMAT_VAL(st.st_dev), (uint64_t) st.st_ino) < 0)
                        return log_oom();
        } else {
                /* File handles may be long, hence hash them, to stay within the file name length limit */
                _cleanup_free_ char *h = sha256_direct_hex(fh->f_handle, fh->handle_bytes);
                if (!h)
                        return log_oom();

                if (asprintf(&fn, "fid-" DEVNUM_FORMAT_STR "-%i-%s", DEVNUM_FORMAT_VAL(st.st_dev), fh->handle_type, h) < 0)
                        return log_oom();
        }

        _cleanup_close_ int lock_dir_fd = chase_and_open(TARGET_MANIFEST_LOCK_DIRECTORY, /* root= */ NULL, CHASE_MKDIR_0755, O_DIRECTORY|O_CREAT, /* ret_path= */ NULL);
        if (lock_dir_fd < 0)
                return log_error_errno(lock_dir_fd, "Failed to open '%s': %m", TARGET_MANIFEST_LOCK_DIRECTORY);

        r = make_lock_file_at(lock_dir_fd, fn, LOCK_EX, ret);
        if (r < 0)
                return log_error_errno(r, "Failed to lock '%s/%s': %m", TARGET_MANIFEST_LOCK_DIRECTORY, fn);

        return 1;
}

static int target_manifest_retain(
                int dir_fd,
                const char *dir,
                TargetManifest *m,
                const char *added_name,
                Set **rebuild) {

        int r;

        assert(dir_fd >= 0);
        assert(dir);
        assert(m);
        assert(rebuild);

        /* Retains the existing entries (in place), unless they refer to files that are gone, or are not
         * regular files (we only list regular files). We drop the entry for the file we just installed
         * ('added_name'), since a new one is added for it. The leading object is always retained.
         *
         * Entries that refer to the file of their own name (i.e. list no "contents") and list a size which
         * differs from the size of the file are dropped too, and their names are added to 'rebuild', so that
         * new entries are generated for them: like when we copy objects from source manifests (see
         * target_manifest_copy_object()) we do not check every property of the retained entries against the
         * files, but only update them if properties that are easy to determine definitely differ, in a way
         * that cannot be explained by the feature set of the file system the files are located on. The size
         * is such a property, while e.g. the modification time (whose granularity depends on the file
         * system) and the extended attributes (which might not be supported by the file system at all) are
         * not. Entries of files that only differ in the latter are retained as they are. */

        size_t k = MIN(m->n_objects, 1U);
        for (size_t i = 1; i < m->n_objects; i++) {
                Uapi16Object *o = m->objects + i;
                bool keep = false;

                if (o->type != S_IFREG)
                        log_debug("Manifest entry '%s' is not a regular file, dropping entry.", o->name);
                else if (streq_ptr(o->name, added_name))
                        log_debug("Replacing manifest entry '%s'.", o->name);
                else if (set_contains(m->names, o->name))
                        log_debug("Dropping duplicate manifest entry '%s'.", o->name);
                else if (!target_manifest_object_has_local_source(dir_fd, dir, o))
                        log_debug("No local source of manifest entry '%s' exists anymore, dropping entry.", o->name);
                else {
                        struct stat st;

                        if (o->n_contents == 0 && o->size != UINT64_MAX &&
                            fstatat(dir_fd, o->name, &st, AT_SYMLINK_NOFOLLOW) >= 0 &&
                            S_ISREG(st.st_mode) && (uint64_t) st.st_size != o->size) {
                                log_debug("Size of '%s/%s' differs from manifest entry, regenerating entry.", dir, o->name);

                                if (set_put_strdup(rebuild, o->name) < 0)
                                        return log_oom();
                        } else
                                keep = true;
                }

                if (!keep) {
                        uapi16_object_done(o);
                        m->changed = true;
                        continue;
                }

                if (set_ensure_put(&m->names, &string_hash_ops, o->name) < 0)
                        return log_oom();

                /* Drop the fields of features our manifest doesn't declare. (If the existing manifest
                 * declares different features, we rewrite it anyway, see target_manifest_load().)
                 *
                 * Note that we deliberately do not do the reverse: if the existing manifest did not declare
                 * "user-xattr", the lack of user extended attributes in a retained entry carried no
                 * information, but under our leading object, which declares "user-xattr", it states that
                 * the file has none. We accept this mismatch, see above. */
                if ((o->features & ~TARGET_MANIFEST_FEATURES) != 0) {
                        r = uapi16_object_json_strip_features(&o->json, TARGET_MANIFEST_FEATURES);
                        if (r < 0)
                                return log_error_errno(r, "Failed to remove fields from manifest entry '%s': %m", o->name);
                }

                /* Undefined extended attribute namespaces are dropped too. That's a normalization only, like
                 * a leading object differing from ours, i.e. not reason enough to refuse operation if the
                 * existing manifest is signed. */
                r = target_manifest_strip_xattr_namespaces(&o->json);
                if (r < 0)
                        return log_error_errno(r, "Failed to remove extended attribute namespaces from manifest entry '%s': %m", o->name);
                if (r > 0)
                        m->header_changed = true;

                if (k != i)
                        m->objects[k] = TAKE_GENERIC(*o, Uapi16Object, UAPI16_OBJECT_NULL);
                k++;
        }
        m->n_objects = k;

        return 0;
}

static int target_manifest_rebuild(int dir_fd, const char *dir, TargetManifest *m, Set *rebuild) {
        int r;

        assert(dir_fd >= 0);
        assert(dir);
        assert(m);

        /* Generates new entries for the files whose retained entries we dropped because they evidently
         * describe something else, see target_manifest_retain(), unless entries have been added for them in
         * the meantime (i.e. because they are installed instances). */

        const char *name;
        SET_FOREACH(name, rebuild) {
                if (set_contains(m->names, name))
                        continue;

                struct stat st;
                if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                        if (errno == ENOENT)
                                continue;

                        return log_error_errno(errno, "Failed to stat '%s/%s': %m", dir, name);
                }
                if (!S_ISREG(st.st_mode))
                        continue;

                _cleanup_(sd_json_variant_unrefp) sd_json_variant *xattrs = NULL, *j = NULL;
                r = target_manifest_read_xattrs(dir_fd, dir, name, &xattrs);
                if (r < 0)
                        return r;

                r = target_manifest_build_object(name, &st, xattrs, &j);
                if (r < 0)
                        return r;

                log_debug("Regenerated manifest entry '%s'.", name);

                r = target_manifest_add(m, name, j);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int target_manifest_finish(Context *c, int dir_fd, const char *dir, TargetManifest *m) {
        int r;

        assert(c);
        assert(dir_fd >= 0);
        assert(dir);
        assert(m);

        /* Writes the edited manifest, if anything changed, or removes it if no entries are left. Returns > 0
         * if the manifest was written, 0 otherwise. */

        if (!m->changed) {
                if (!m->header_changed) {
                        log_debug("Manifest '%s/" UAPI16_MANIFEST_FILENAME "' is up-to-date.", dir);
                        return 0;
                }

                /* The manifest only needs to be normalized, its entries are up-to-date, hence leave a
                 * signed manifest as it is, rather than failing because we cannot re-sign it. */
                if (m->is_signed) {
                        log_debug("Signed manifest '%s/" UAPI16_MANIFEST_FILENAME "' differs from what we'd generate, but its entries are up-to-date, leaving it as it is.", dir);
                        return 0;
                }
        }

        if (m->is_signed)
                return log_error_errno(SYNTHETIC_ERRNO(EPERM),
                                       "Existing manifest '%s/" UAPI16_MANIFEST_FILENAME "' is signed, refusing to replace it by an unsigned one.", dir);

        /* If there's nothing to list, remove the manifest altogether instead of writing an empty one */
        if (m->n_objects <= 1) {
                if (unlinkat(dir_fd, UAPI16_MANIFEST_FILENAME, 0) < 0) {
                        if (errno != ENOENT)
                                return log_error_errno(errno, "Failed to remove empty manifest '%s/" UAPI16_MANIFEST_FILENAME "': %m", dir);
                } else
                        log_info("Removed manifest '%s/" UAPI16_MANIFEST_FILENAME "', since it would be empty.", dir);

                return 0;
        }

        /* Now write the new manifest, atomically replacing the old one */
        _cleanup_free_ char *tmp = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        r = fopen_tmpfile_linkable_at_full(dir_fd, UAPI16_MANIFEST_FILENAME, O_WRONLY, 0644, &tmp, &f);
        if (r < 0)
                return log_error_errno(r, "Failed to create temporary file for manifest in '%s': %m", dir);

        CLEANUP_TMPFILE_AT(dir_fd, tmp);

        _cleanup_(manifest_context_done) ManifestContext mc = MANIFEST_CONTEXT_NULL;
        mc.format = MANIFEST_FORMAT_UAPI16;
        mc.output = f;

        r = manifest_uapi16_begin(&mc);
        if (r < 0)
                return r;

        /* (Re)build the leading object, so that it declares our features and ordering */
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *root = NULL;
        r = target_manifest_build_root(m->objects[0].json, &root);
        if (r < 0)
                return r;
        JSON_VARIANT_REPLACE(m->objects[0].json, TAKE_PTR(root));

        /* Sort the entries the same way "systemd-manifest make" does, i.e. in the code point ordering, which
         * we declare. The leading object stays first, and directories are listed before the files in
         * them. */
        uapi16_object_sort_many(m->objects, m->n_objects);

        FOREACH_ARRAY(o, m->objects, m->n_objects) {
                r = manifest_uapi16_write_object(&mc, ASSERT_PTR(o->json));
                if (r < 0)
                        return r;
        }

        r = manifest_uapi16_end(&mc);
        if (r < 0)
                return r;

        r = flink_tmpfile_at(f, dir_fd, tmp, UAPI16_MANIFEST_FILENAME, LINK_TMPFILE_REPLACE|(c->sync ? LINK_TMPFILE_SYNC : 0));
        if (r < 0)
                return log_error_errno(r, "Failed to install manifest '%s/" UAPI16_MANIFEST_FILENAME "': %m", dir);

        tmp = mfree(tmp); /* disarm CLEANUP_TMPFILE_AT() */

        log_info("Updated manifest '%s/" UAPI16_MANIFEST_FILENAME "' (%zu entries).", dir, m->n_objects - 1);
        return 1;
}

int transfer_update_manifest(
                Transfer *t,
                const Instance *added) { /* The instance we just installed (to t->final_path), or NULL */

        int r;

        assert(t);

        /* Brings the UAPI.16 manifest in the target directory up to date, after we changed the directory's
         * contents, or to catch up with changes we failed to record earlier. Note that we never consult the
         * manifest to determine which instances are installed, we always look at the directory itself for
         * that. The manifest is just maintained for the benefit of other consumers. Entries already in the
         * manifest are retained as long as any of their sources is available locally, and entries for the
         * files that match our patterns but are not listed yet are appended, as is an entry for the file we
         * just installed, if any. If no entries remain, the manifest is removed instead. If nothing changed
         * the manifest is left as it is. The manifest is placed in the target directory (i.e. Path=), and
         * lists the regular files matching any of the patterns, hence entries might refer to files in
         * subdirectories. It lists regular files only though, never directories, not even those listed
         * files are located in: the manifest declares itself incomplete ("complete" set to "no"), which
         * makes this permissible. */

        if (t->write_manifest < 0)
                return 0;

        assert(t->write_manifest == MANIFEST_FORMAT_UAPI16);
        assert(t->target.type == RESOURCE_REGULAR_FILE);
        assert(!strv_isempty(t->target.patterns));

        const char *added_path = NULL;
        if (added)
                added_path = ASSERT_PTR(t->final_path);

        const char *dir = ASSERT_PTR(t->target.path);
        _cleanup_close_ int dir_fd = resource_open_directory(&t->target);
        if (dir_fd == -ENOENT && !added) {
                log_debug_errno(dir_fd, "Target directory '%s' does not exist, not updating manifest.", dir);
                return 0;
        }
        if (dir_fd < 0)
                return log_error_errno(dir_fd, "Failed to open target directory '%s': %m", dir);

        /* Hold the lock until we are done, i.e. from loading the existing manifest until replacing it */
        _cleanup_(release_lock_file) LockFile lock = LOCK_FILE_INIT;
        r = target_manifest_lock(t->context, dir_fd, dir, &lock);
        if (r < 0)
                return r;

        _cleanup_(target_manifest_done) TargetManifest m = {};
        r = target_manifest_load(dir_fd, dir, &m);
        if (r < 0)
                return r;

        const char *added_name = NULL;
        if (added) {
                added_name = path_startswith(added_path, dir);
                if (!uapi16_name_is_valid(added_name)) {
                        log_warning("Installed file '%s' cannot be listed in manifest of '%s', skipping.", added_path, dir);
                        added_name = NULL;
                }
        }

        /* First, retain the existing entries */
        _cleanup_set_free_ Set *rebuild = NULL;
        r = target_manifest_retain(dir_fd, dir, &m, added_name, &rebuild);
        if (r < 0)
                return r;

        /* Second, add entries for the installed instances that are not listed yet */
        FOREACH_ARRAY(ii, t->target.instances, t->target.n_instances) {
                Instance *i = *ii;

                if (i->is_partial || i->is_pending)
                        continue;

                const char *name = path_startswith(i->path, dir);
                if (!uapi16_name_is_valid(name)) {
                        log_debug("Instance '%s' cannot be listed in manifest of '%s', skipping.", i->path, dir);
                        continue;
                }

                if (streq_ptr(name, added_name) || set_contains(m.names, name))
                        continue;

                struct stat st;
                if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                        if (errno == ENOENT)
                                continue;

                        return log_error_errno(errno, "Failed to stat '%s': %m", i->path);
                }
                if (!S_ISREG(st.st_mode))
                        continue;

                _cleanup_(sd_json_variant_unrefp) sd_json_variant *j = NULL;
                r = target_manifest_make_object(t, i, dir_fd, dir, name, &st, &j);
                if (r < 0)
                        return r;

                log_debug("Adding manifest entry '%s'.", name);

                r = target_manifest_add(&m, name, j);
                if (r < 0)
                        return r;
        }

        /* Third, add the entry for the file we just installed */
        if (added_name) {
                struct stat st;
                if (fstatat(dir_fd, added_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
                        return log_error_errno(errno, "Failed to stat '%s': %m", added_path);

                _cleanup_(sd_json_variant_unrefp) sd_json_variant *j = NULL;
                r = target_manifest_make_object(t, added, dir_fd, dir, added_name, &st, &j);
                if (r < 0)
                        return r;

                log_debug("Adding manifest entry '%s'.", added_name);

                r = target_manifest_add(&m, added_name, j);
                if (r < 0)
                        return r;
        }

        /* Finally, regenerate the entries we dropped since they evidently were out of date */
        r = target_manifest_rebuild(dir_fd, dir, &m, rebuild);
        if (r < 0)
                return r;

        r = target_manifest_finish(t->context, dir_fd, dir, &m);
        if (r <= 0)
                return r;

        /* Record the manifest in the installdb like the files we install, so that the cleanup logic takes
         * care of it once no transfer maintains it anymore, see context_prune_manifest(). */
        (void) context_installdb_record(t->context, dir, STRV_MAKE(UAPI16_MANIFEST_FILENAME));
        return 0;
}

int context_prune_manifest(Context *c, int dir_fd, const char *dir) {
        int r;

        assert(c);
        assert(dir_fd >= 0);
        assert(dir);

        /* Called by the cleanup logic for a manifest we wrote earlier, which no transfer of the component
         * maintains anymore. Since other components might maintain the manifest too (e.g. if they share the
         * target directory, such as /var/lib/extensions/), we do not remove it, but only drop the entries
         * whose files are gone (i.e. typically the ones the cleanup logic just removed), the same way
         * transfer_update_manifest() does. Only if no entries are left the manifest is removed. */

        _cleanup_(release_lock_file) LockFile lock = LOCK_FILE_INIT;
        r = target_manifest_lock(c, dir_fd, dir, &lock);
        if (r < 0)
                return r;

        _cleanup_(target_manifest_done) TargetManifest m = {};
        r = target_manifest_load(dir_fd, dir, &m);
        if (r < 0)
                return r;
        if (r == 0 && !m.changed) /* No manifest (anymore). (An unparsable one is removed below.) */
                return 0;

        _cleanup_set_free_ Set *rebuild = NULL;
        r = target_manifest_retain(dir_fd, dir, &m, /* added_name= */ NULL, &rebuild);
        if (r < 0)
                return r;

        r = target_manifest_rebuild(dir_fd, dir, &m, rebuild);
        if (r < 0)
                return r;

        /* Unlike transfer_update_manifest() we only write the manifest if we actually dropped (or replaced)
         * entries, or could not parse it at all (in which case it is replaced, i.e. removed, as it is
         * useless anyway), but not merely to normalize it, since it might not be ours. */
        if (!m.changed) {
                log_debug("Manifest '%s/" UAPI16_MANIFEST_FILENAME "' lists no removed files, leaving it as it is.", dir);
                return 0;
        }

        r = target_manifest_finish(c, dir_fd, dir, &m);
        return r < 0 ? r : 0;
}
