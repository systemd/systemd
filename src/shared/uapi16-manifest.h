/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <linux/fs.h>
#include <sys/uio.h>

#include "sd-id128.h"
#include "sd-json.h"

#include "manifest-util.h"
#include "path-util.h"
#include "string-util.h"

typedef struct Uapi16Contents {
        char *file;
        char *url;
        char **http_headers;  /* name/value pairs of additional HTTP request header fields for "url" */
        struct iovec literal;
        char *encoding;
        uint64_t encoded_size;
        struct iovec encoded_sha256;
        uint64_t original_size;
        struct iovec original_sha256;
        uint64_t offset;
} Uapi16Contents;

#define UAPI16_CONTENTS_NULL (const Uapi16Contents) { \
                .encoded_size = UINT64_MAX,           \
                .original_size = UINT64_MAX,          \
        }

static inline bool uapi16_contents_has_literal(const Uapi16Contents *c) {
        /* An empty "literal" field is valid (it encodes empty data), hence check whether the field was set,
         * not whether it carries data: when decoding Base64 we always allocate a buffer, even for empty
         * data. */
        return c->literal.iov_base;
}

static inline bool uapi16_contents_is_range(const Uapi16Contents *c, uint64_t file_size) {
        /* Whether a file of the specified size (UINT64_MAX if not known) is (or might be) only a part of the
         * decoded source, i.e. the range [offset, offset+size) of it, as the specification defines it. This
         * is also the case if the size of the source is not known, as it might be larger than the file. If
         * the size of the file is not known, it extends to the end of the source. */
        return c->offset != 0 ||
                (file_size != UINT64_MAX && c->original_size != file_size);
}

/* Whether systemd-pull and systemd-import can decode the specified "encoding" of a source */
bool uapi16_encoding_is_supported(const char *encoding);

/* Appends the systemd-pull options that select and verify the part of the source that makes up a file */
int uapi16_contents_pull_options(
                const Uapi16Contents *c,
                const struct iovec *file_sha256,  /* NULL or unset if not known */
                uint64_t file_size,               /* UINT64_MAX if not known */
                char ***options);

/* Appends the systemd-import options that select and verify the part of encoded inline data that makes up
 * a file */
int uapi16_contents_import_options(
                const Uapi16Contents *c,
                const struct iovec *file_sha256,  /* NULL or unset if not known */
                uint64_t file_size,               /* UINT64_MAX if not known */
                char ***options);

/* Checks inline data, and cuts out the part that makes up a file, if not encoded */
int uapi16_contents_extract_literal(
                const Uapi16Contents *c,
                const char *name,
                const struct iovec *file_sha256,  /* NULL or unset if not known */
                uint64_t file_size,               /* UINT64_MAX if not known */
                struct iovec *ret);

/* An extended attribute in the "user" namespace */
typedef struct Uapi16Xattr {
        char *name;          /* The attribute name, without the "user." prefix */
        struct iovec value;
} Uapi16Xattr;

typedef enum Uapi16Validity {
        UAPI16_REVOKED,
        UAPI16_GOOD,
        _UAPI16_VALIDITY_MAX,
        _UAPI16_VALIDITY_INVALID = -EINVAL,
} Uapi16Validity;

/* The features of a manifest, i.e. which fields its file objects may carry, are expressed as ManifestField
 * bitmask. The features implied if the root file object does not declare any are exactly
 * _MANIFEST_FIELD_DEFAULT. */

/* Builds the JSON array for the "features" field, sorted as the specification recommends */
int uapi16_features_build_json(ManifestField features, sd_json_variant **ret);

/* The ordering of file objects a manifest declares in the "order" field of its root file object */
typedef enum Uapi16Order {
        UAPI16_ORDER_CODEPOINT,
        _UAPI16_ORDER_MAX,
        _UAPI16_ORDER_INVALID = -EINVAL,
        _UAPI16_ORDER_UNKNOWN = -EOPNOTSUPP, /* declared, but to a value we do not know */
} Uapi16Order;

DECLARE_STRING_TABLE_LOOKUP(uapi16_order, Uapi16Order);

typedef struct Uapi16Object {
        char *name;
        char *media_type;
        /* The features of the manifest the object is part of, i.e. as declared on the root file object (or
         * the default set, if not declared there) */
        ManifestField features;
        /* The ordering the manifest declares. Only set on the root file object, _UAPI16_ORDER_INVALID if not
         * declared, and _UAPI16_ORDER_UNKNOWN if declared to a value we do not know. */
        Uapi16Order order;
        mode_t type;  /* the inode type, i.e. S_IFREG, S_IFDIR, … – but no access mode bits */
        uint64_t size;
        mode_t mode;  /* the access bits, without inode type */
        uid_t uid;
        gid_t gid;
        char *user_name;
        char *group_name;
        uint64_t major, minor;
        nsec_t mtime_nsec;
        uint64_t inode_token;
        Uapi16Xattr *user_xattrs;  /* sorted by name */
        size_t n_user_xattrs;
        bool user_xattrs_set;      /* if false, the object conveys no information about "user" xattrs */
        char *gpt_label;
        sd_id128_t gpt_uuid;
        bool gpt_uuid_set;
        sd_id128_t gpt_type_uuid;
        bool gpt_type_uuid_set;
        sd_id128_t gpt_disk_uuid;
        bool gpt_disk_uuid_set;
        uint64_t gpt_flags;
        bool gpt_flags_set;
        int gpt_no_auto;
        int gpt_growfs;
        int read_only;
        /* FAT directory entry attributes (only reg + dir, never on the root object). Note that
         * ATTR_RO has no field of its own, the generic "readOnly" field is used for it. */
        int flag_hidden;
        int flag_system;
        int flag_archive;
        /* File system identity (only on the root object) */
        uint32_t fat_serial;
        bool fat_serial_set;
        sd_id128_t fs_uuid;
        bool fs_uuid_set;
        char *fs_label;
        /* Linux inode flags, see FS_IOC_GETFLAGS (only reg + dir) */
        int flag_append_only;
        int flag_immutable;
        int flag_no_atime;
        int flag_no_cow;
        int flag_no_dump;
        Uapi16Contents *contents;
        size_t n_contents;
        struct iovec sha256;
        usec_t valid_since_usec, valid_until_usec;
        Uapi16Validity validity;

        /* NB: we omit a bunch of UAPI.16 specified fields we currently don't intend to consume.  */
} Uapi16Object;

#define UAPI16_OBJECT_NULL (const Uapi16Object) {     \
                .features = _MANIFEST_FIELD_INVALID,  \
                .order = _UAPI16_ORDER_INVALID,       \
                .size = UINT64_MAX,                   \
                .mode = MODE_INVALID,                 \
                .uid = UID_INVALID,                   \
                .gid = GID_INVALID,                   \
                .major = UINT64_MAX,                  \
                .minor = UINT64_MAX,                  \
                .mtime_nsec = NSEC_INFINITY,          \
                .inode_token = UINT64_MAX,            \
                .read_only = -1,                      \
                .gpt_no_auto = -1,                    \
                .gpt_growfs = -1,                     \
                .flag_hidden = -1,                    \
                .flag_system = -1,                    \
                .flag_archive = -1,                   \
                .flag_append_only = -1,               \
                .flag_immutable = -1,                 \
                .flag_no_atime = -1,                  \
                .flag_no_cow = -1,                    \
                .flag_no_dump = -1,                   \
                .valid_until_usec = USEC_INFINITY,    \
                .validity = _UAPI16_VALIDITY_INVALID, \
        }

#define UAPI16_MANIFEST_FILENAME "Uapi16Manifest"
#define UAPI16_MANIFEST_SUFFIX ".Uapi16Manifest"
#define UAPI16_MANIFEST_MEDIA_TYPE "application/vnd.uapi.16.manifest"
#define UAPI16_SIGNATURE_MEDIA_TYPE "application/vnd.uapi.16.signature"
#define UAPI16_TRAILER_MEDIA_TYPE "application/vnd.uapi.16.trailer"

/* Returns true for the file name of the manifest when embedded in the file tree it covers (and its suffixed
 * variants). Note that should only be checked for top-level files. */
static inline bool uapi16_manifest_filename_is_reserved(const char *name) {
        return filename_is_valid(name) && /* refuse paths, insist on filenames */
                (streq(name, UAPI16_MANIFEST_FILENAME) ||
                 !isempty(startswith(name, UAPI16_MANIFEST_FILENAME ".")));
}

/* Returns true when this is a regular manifest with the .Uapi16Manifest suffix at any location */
static inline bool uapi16_manifest_filename_is_suffixed(const char *name) {
        return filename_is_valid(name) && /* refuse paths, insist on filenames */
                (endswith(name, UAPI16_MANIFEST_SUFFIX) || !isempty(strstr(name, UAPI16_MANIFEST_SUFFIX ".")));
}

/* The maximum length of the "name" field of a file object, in bytes */
#define UAPI16_NAME_MAX 4095U

/* Validates the "name" field of a file object: a normalized relative path, that is not reserved. */
bool uapi16_name_is_valid(const char *s) _pure_;

/* Validates the name of an extended attribute (without namespace prefix) */
bool uapi16_xattr_name_is_valid(const char *s) _pure_;

/* Validates the "fsLabel" field: valid UTF-8, no control characters */
bool uapi16_fs_label_is_valid(const char *s) _pure_;

/* Parses/formats the "fatSerial" field, i.e. a 32-bit FAT volume serial number formatted as "XXXX-XXXX" */
int uapi16_fat_serial_from_string(const char *s, uint32_t *ret);
#define UAPI16_FAT_SERIAL_STRING_MAX 10U
char* uapi16_fat_serial_to_string(uint32_t serial, char buf[static UAPI16_FAT_SERIAL_STRING_MAX]);

/* The Linux inode flags (FS_*_FL) and the FAT attributes (ATTR_*) the specification covers */
#define UAPI16_INODE_FLAGS_ALL (FS_APPEND_FL|FS_IMMUTABLE_FL|FS_NOATIME_FL|FS_NOCOW_FL|FS_NODUMP_FL)
#define UAPI16_FAT_ATTRS_ALL UINT32_C(0x27) /* ATTR_RO|ATTR_HIDDEN|ATTR_SYS|ATTR_ARCH, see linux/msdos_fs.h */

/* Maps a single Linux inode flag or FAT attribute to the name of the manifest field it is encoded in. Note
 * that ATTR_RO maps to the generic "readOnly" field. */
const char* uapi16_inode_flag_to_field(unsigned flag) _const_;
const char* uapi16_fat_attr_to_field(uint32_t attr) _const_;

/* Returns the Linux inode flags and FAT attributes an object requests in *ret_value, and the subset it
 * defines at all (i.e. where the field is set) in *ret_mask */
void uapi16_object_inode_flags(const Uapi16Object *o, unsigned *ret_value, unsigned *ret_mask);
void uapi16_object_fat_attrs(const Uapi16Object *o, uint32_t *ret_value, uint32_t *ret_mask);

/* Sets the boolean fields for all Linux inode flags or FAT attributes covered by the mask */
int uapi16_inode_flags_merge_json(sd_json_variant **v, unsigned flags, unsigned mask);
int uapi16_fat_attrs_merge_json(sd_json_variant **v, uint32_t attrs, uint32_t mask);

void uapi16_contents_done(Uapi16Contents *c);
void uapi16_xattr_done(Uapi16Xattr *x);
void uapi16_xattr_array_free(Uapi16Xattr *x, size_t n);

/* Sorts the array by name, and refuses duplicates with -ENOTUNIQ */
int uapi16_xattr_array_sort(Uapi16Xattr *x, size_t n);

/* Looks up an attribute by name (without the "user." prefix) in an array sorted with the above */
const Uapi16Xattr* uapi16_xattr_array_find(const Uapi16Xattr *x, size_t n, const char *name);

/* Builds the "extendedAttributes" field from a list of "user" namespace xattrs */
int uapi16_xattrs_build_json(const Uapi16Xattr *x, size_t n, sd_json_variant **ret);

void uapi16_object_done(Uapi16Object *o);
int uapi16_object_check_validity(Uapi16Object *o);

/* Parses a file object. 'root' must be NULL when parsing the root file object of a manifest (i.e. its first
 * object), and point to the already parsed root file object otherwise, since the manifest-wide fields
 * declared on it (i.e. "features") govern the other file objects. */
int dispatch_uapi16_object(sd_json_variant *v, const Uapi16Object *root, sd_json_dispatch_flags_t flags, Uapi16Object *ret);

DECLARE_STRING_TABLE_LOOKUP(uapi16_validity, Uapi16Validity);

/* Returns the "mediaType" field of an object in the JSON-SEQ stream, so that callers can tell file objects,
 * signature objects and objects of unknown type apart. Returns 0 if the object has no such field. */
int uapi16_object_media_type(sd_json_variant *v, const char **ret);

/* The specification also defines "openpgp" signatures, but we do not support those, and treat them like any
 * other signature of an unknown mechanism: they are ignored. */
typedef enum Uapi16SignatureMechanism {
        UAPI16_SIGNATURE_PKCS7,
        _UAPI16_SIGNATURE_MECHANISM_MAX,
        _UAPI16_SIGNATURE_MECHANISM_INVALID = -EINVAL,
} Uapi16SignatureMechanism;

DECLARE_STRING_TABLE_LOOKUP(uapi16_signature_mechanism, Uapi16SignatureMechanism);

typedef struct Uapi16Signature {
        char *media_type;
        Uapi16SignatureMechanism mechanism; /* _INVALID if the mechanism is not known to us */
        struct iovec key;                   /* Key identifier (fingerprint), may be unset */
        struct iovec data;                  /* The signature blob */
} Uapi16Signature;

#define UAPI16_SIGNATURE_NULL (const Uapi16Signature) {                 \
                .mechanism = _UAPI16_SIGNATURE_MECHANISM_INVALID,       \
        }

void uapi16_signature_done(Uapi16Signature *s);

/* Parses a signature object, i.e. an object with the UAPI16_SIGNATURE_MEDIA_TYPE media type. */
int dispatch_uapi16_signature_object(sd_json_variant *v, sd_json_dispatch_flags_t flags, Uapi16Signature *ret);

/* Streaming PKCS#7 signer: created once, fed the bytes of every record as they are generated, and finished
 * into a signature object. */
typedef struct Uapi16Signer Uapi16Signer;
int uapi16_signer_new(X509 *certificate, EVP_PKEY *private_key, Uapi16Signer **ret);
int uapi16_signer_feed(Uapi16Signer *s, const void *data, size_t size);
int uapi16_signer_finish(Uapi16Signer *s, sd_json_variant **ret);
Uapi16Signer* uapi16_signer_free(Uapi16Signer *s);
DEFINE_TRIVIAL_CLEANUP_FUNC(Uapi16Signer*, uapi16_signer_free);

/* Invoked by uapi16_manifest_read() for every file object of a manifest, in order. Index 0 is the manifest's
 * leading object describing the manifest itself. The handler may take possession of fields of the object. */
typedef int (*uapi16_object_handler_t)(Uapi16Object *o, size_t index, void *userdata);

/* Reads a UAPI.16 manifest from the specified stream, record by record, without ever holding more than one
 * record in memory, and enforces the structure of the manifest (leading object, file objects in tree order
 * and in the declared ordering, signature objects only after file objects, trailer last). Objects of unknown
 * media types are skipped. If certificates are
 * specified, a PKCS#7 signature by one of them is required. Note that it is only known at the very end
 * whether the signature checks out, i.e. after the handler has been called for all file objects: callers
 * must discard what they collected if this returns an error. */
int uapi16_manifest_read(
                FILE *f,
                X509 *const *certificates,
                size_t n_certificates,
                uapi16_object_handler_t handler,
                void *userdata);

/* The VOA role (see voa-util.h) UAPI.16 manifest verifiers are looked up for */
#define UAPI16_VOA_ROLE "manifest"

/* Loads the X.509 certificates to verify UAPI.16 manifest signatures against from the VOA hierarchy below
 * the specified root, i.e. from the *-certificate.pem files in the $os/manifest/$context/x509/ directories.
 * Only artifact verifiers are supported: certificates are trusted as they are, and not checked against
 * trust anchors. Returns 0 and an empty array if no certificates are found. */
int uapi16_load_voa_certificates(int root_fd, const char *context, X509 ***ret, size_t *ret_n);
void uapi16_certificates_free(X509 **certificates, size_t n);
