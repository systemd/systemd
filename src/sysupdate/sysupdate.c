/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <unistd.h>

#include "sd-bus.h"
#include "sd-daemon.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "build.h"
#include "bus-polkit.h"
#include "chase.h"
#include "conf-files.h"
#include "constants.h"
#include "discover-image.h"
#include "dissect-image.h"
#include "dlopen-note.h"
#include "dropin.h"
#include "env-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-table.h"
#include "format-util.h"
#include "fs-util.h"
#include "glyph-util.h"
#include "hashmap.h"
#include "hexdecoct.h"
#include "image-policy.h"
#include "json-util.h"
#include "lock-util.h"
#include "loop-util.h"
#include "main-func.h"
#include "mount-util.h"
#include "os-util.h"
#include "pager.h"
#include "parse-argument.h"
#include "parse-util.h"
#include "path-util.h"
#include "pretty-print.h"
#include "runtime-scope.h"
#include "set.h"
#include "siphash24.h"
#include "sort-util.h"
#include "stdio-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "sysupdate.h"
#include "sysupdate-cleanup.h"
#include "sysupdate-component.h"
#include "sysupdate-feature.h"
#include "sysupdate-instance.h"
#include "sysupdate-manifest.h"
#include "sysupdate-provider.h"
#include "sysupdate-target.h"
#include "sysupdate-transfer.h"
#include "sysupdate-update-set.h"
#include "sysupdate-util.h"
#include "uapi16-manifest.h"
#include "varlink-io.systemd.SysUpdate.h"
#include "varlink-util.h"
#include "verbs.h"
#include "xattr-match.h"

static char *arg_definitions = NULL;
static bool arg_sync = true;
static uint64_t arg_instances_max = UINT64_MAX;
static sd_json_format_flags_t arg_json_format_flags = SD_JSON_FORMAT_OFF;
static PagerFlags arg_pager_flags = 0;
static bool arg_legend = true;
static char *arg_root = NULL;
static char *arg_image = NULL;
static bool arg_reboot = false;
static int arg_cleanup = -1;
static SelectMode arg_feature_select = SELECT_EXPLICIT;
static char *arg_component = NULL;
static SelectMode arg_component_select = SELECT_EXPLICIT;
static int arg_verify = -1;
static ImagePolicy *arg_image_policy = NULL;
static bool arg_offline = false;
static char *arg_transfer_source = NULL;
static bool arg_varlink = false;
static unsigned arg_loop = 1;

STATIC_DESTRUCTOR_REGISTER(arg_definitions, freep);
STATIC_DESTRUCTOR_REGISTER(arg_root, freep);
STATIC_DESTRUCTOR_REGISTER(arg_image, freep);
STATIC_DESTRUCTOR_REGISTER(arg_component, freep);
STATIC_DESTRUCTOR_REGISTER(arg_image_policy, image_policy_freep);
STATIC_DESTRUCTOR_REGISTER(arg_transfer_source, freep);

COMMAND(
        "systemd-sysupdate\0",
        "Update OS images.",
        .man_page = "systemd-sysupdate(8)",
        .pager_flags = &arg_pager_flags,
        .flags = COMMAND_EXPERIMENTAL,
);

#define CONTEXT_NULL                                              \
        (Context) {                                               \
                .component_info = COMPONENT_NULL,                 \
                .sync = true,                                     \
                .instances_max = UINT64_MAX,                      \
                .verify = -1,                                     \
                .offline = true,                                  \
                .cleanup = -1,                                    \
                .root_fd = -EBADF,                                \
                .installdb_fd = -EBADF,                           \
                .target_identifier.class = _TARGET_CLASS_INVALID, \
        }

void context_done(Context *c) {
        assert(c);

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers)
                transfer_free(*tr);
        c->transfers = mfree(c->transfers);
        c->n_transfers = 0;

        FOREACH_ARRAY(tr, c->disabled_transfers, c->n_disabled_transfers)
                transfer_free(*tr);
        c->disabled_transfers = mfree(c->disabled_transfers);
        c->n_disabled_transfers = 0;

        c->features = hashmap_free(c->features);
        c->provider_components = hashmap_free(c->provider_components);
        c->component_provider = mfree(c->component_provider);

        FOREACH_ARRAY(us, c->update_sets, c->n_update_sets)
                update_set_free(*us);
        c->update_sets = mfree(c->update_sets);
        c->n_update_sets = 0;

        c->web_cache = hashmap_free(c->web_cache);

        host_properties_done(&c->host_properties);

        uapi16_certificates_free(c->manifest_certificates, c->n_manifest_certificates);
        c->manifest_certificates = NULL;
        c->n_manifest_certificates = 0;

        c->installdb_fd = safe_close(c->installdb_fd);
        c->root_fd = safe_close(c->root_fd);
        c->mounted_dir = umount_and_rmdir_and_free(c->mounted_dir);
        c->loop_device = loop_device_unref(c->loop_device);

        c->definitions = mfree(c->definitions);
        c->root = mfree(c->root);
        c->image = mfree(c->image);
        c->component = mfree(c->component);
        component_done(&c->component_info);
        c->image_policy = image_policy_free(c->image_policy);
        c->transfer_source = mfree(c->transfer_source);

        target_identifier_done(&c->target_identifier);

        c->link = sd_varlink_unref(c->link);
}

static int context_from_cmdline(Context *ret) {
        assert(ret);

        _cleanup_(context_done) Context context = CONTEXT_NULL;

        context.instances_max = arg_instances_max;
        context.sync = arg_sync;
        context.reboot = arg_reboot;
        context.verify = arg_verify;
        context.offline = arg_offline;
        context.cleanup = arg_cleanup;
        context.component_select = arg_component_select;
        context.feature_select = arg_feature_select;

        if (strdup_to(&context.definitions, arg_definitions) < 0)
                return log_oom();

        if (strdup_to(&context.root, arg_root) < 0)
                return log_oom();

        if (strdup_to(&context.image, arg_image) < 0)
                return log_oom();

        if (strdup_to(&context.component, arg_component) < 0)
                return log_oom();

        if (strdup_to(&context.transfer_source, arg_transfer_source) < 0)
                return log_oom();

        if (arg_image_policy) {
                context.image_policy = image_policy_copy(arg_image_policy);
                if (!context.image_policy)
                        return log_oom();
        }

        *ret = TAKE_GENERIC(context, Context, CONTEXT_NULL);
        return 0;
}

static int context_from_base(const Context *base, Context *ret) {
        assert(base);
        assert(ret);

        /* Copies the parameters of the specified context, but none of the loaded state. This is useful to
         * start over, for example because an update installed new definition files. */

        _cleanup_(context_done) Context context = CONTEXT_NULL;

        context.instances_max = base->instances_max;
        context.sync = base->sync;
        context.reboot = base->reboot;
        context.verify = base->verify;
        context.offline = base->offline;
        context.cleanup = base->cleanup;
        context.component_select = base->component_select;
        context.feature_select = base->feature_select;

        if (strdup_to(&context.definitions, base->definitions) < 0)
                return log_oom();

        if (strdup_to(&context.root, base->root) < 0)
                return log_oom();

        if (strdup_to(&context.image, base->image) < 0)
                return log_oom();

        if (strdup_to(&context.component, base->component) < 0)
                return log_oom();

        if (strdup_to(&context.transfer_source, base->transfer_source) < 0)
                return log_oom();

        if (base->image_policy) {
                context.image_policy = image_policy_copy(base->image_policy);
                if (!context.image_policy)
                        return log_oom();
        }

        /* If the base context has an image mounted, keep a reference to its loopback device, since the
         * device node is needed to resolve partition targets. We do not take over .mounted_dir however,
         * since the base context is responsible for unmounting it, and is expected to outlive us. */
        context.loop_device = loop_device_ref(base->loop_device);
        if (base->root_fd >= 0) {
                context.root_fd = fcntl(base->root_fd, F_DUPFD_CLOEXEC, 3);
                if (context.root_fd < 0)
                        return log_error_errno(errno, "Failed to duplicate root directory fd: %m");
        }

        /* Keep sending progress notifications to the same Varlink client, if any */
        context.link = sd_varlink_ref(base->link);
        context.iteration = base->iteration;

        *ret = TAKE_GENERIC(context, Context, CONTEXT_NULL);
        return 0;
}

static int context_from_base_with_component(const Context *base, const char *component, Context *ret) {
        int r;

        assert(base);
        assert(component);
        assert(ret);

        /* Copies the specified context, but changes the component to the specified one */

        _cleanup_(context_done) Context context = CONTEXT_NULL;
        r = context_from_base(base, &context);
        if (r < 0)
                return r;

        /* The new context is about the specified component only, hence neither inherit the definitions
         * directory override nor the component selection mode */
        context.definitions = mfree(context.definitions);
        context.component_select = SELECT_EXPLICIT;

        if (free_and_strdup(&context.component, component) < 0)
                return log_oom();

        *ret = TAKE_GENERIC(context, Context, CONTEXT_NULL);
        return 0;
}

/* Stores any long-running server state which needs to persist between varlink calls, such as state for
 * pending polkit requests */
typedef struct Server {
        sd_bus *system_bus;
        Hashmap *polkit_registry;
} Server;

#define SERVER_NULL \
        (Server) { \
                /* all fields fine with being initialised to NULL */ \
        }

static void server_done(Server *s) {
        assert(s);

        s->polkit_registry = hashmap_free(s->polkit_registry);
        s->system_bus = sd_bus_flush_close_unref(s->system_bus);
}

static int read_features(
                Context *c,
                const char **dirs) {

        int r;

        assert(c);

        ConfFile **files = NULL;
        size_t n_files = 0;
        CLEANUP_ARRAY(files, n_files, conf_file_free_array);

        r = conf_files_list_strv_full(
                        ".feature",
                        c->root,
                        CONF_FILES_REGULAR|CONF_FILES_FILTER_MASKED|CONF_FILES_WARN|CONF_FILES_DONT_PREFIX_ROOT,
                        dirs,
                        &files,
                        &n_files);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate sysupdate.d/*.feature definitions: %m");

        FOREACH_ARRAY(i, files, n_files) {
                ConfFile *e = *i;

                _cleanup_(feature_unrefp) Feature *f = feature_new();
                if (!f)
                        return log_oom();

                r = feature_read_definition(f, c->root, e->result, dirs);
                if (r < 0)
                        return r;

                r = hashmap_ensure_put(&c->features, &feature_hash_ops, f->id, f);
                if (r < 0)
                        return log_error_errno(r, "Failed to insert feature '%s' into map: %m", f->id);

                TAKE_PTR(f);
        }

        return 0;
}

static int context_add_transfer(Context *c, Transfer *t) {
        Transfer **appended;

        assert(c);
        assert(t);

        /* Adds the transfer to the context, sorting it into the enabled or disabled list. Consumes the
         * transfer on success. */

        /* Remember the position, so that we can determine it in O(1) when reporting progress */
        t->index = t->enabled ? c->n_transfers : SIZE_MAX;

        if (t->enabled)
                appended = GREEDY_REALLOC_APPEND(c->transfers, c->n_transfers, &t, 1);
        else
                appended = GREEDY_REALLOC_APPEND(c->disabled_transfers, c->n_disabled_transfers, &t, 1);
        if (!appended)
                return log_oom();

        return 0;
}

static int read_transfers(
                Context *c,
                const char **dirs,
                const char *suffix) {

        ConfFile **files = NULL;
        size_t n_files = 0;
        int r;

        CLEANUP_ARRAY(files, n_files, conf_file_free_array);

        assert(c);
        assert(dirs);
        assert(suffix);

        r = conf_files_list_strv_full(suffix, c->root,
                                      CONF_FILES_REGULAR|CONF_FILES_FILTER_MASKED|CONF_FILES_WARN|CONF_FILES_DONT_PREFIX_ROOT,
                                      dirs, &files, &n_files);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate sysupdate.d/*%s definitions: %m", suffix);

        FOREACH_ARRAY(i, files, n_files) {
                _cleanup_(transfer_freep) Transfer *t = NULL;
                ConfFile *e = *i;

                t = transfer_new(c);
                if (!t)
                        return log_oom();

                r = transfer_read_definition(t, e->result, dirs, c->features);
                if (r < 0)
                        return r;

                r = transfer_resolve_paths(t);
                if (r < 0)
                        return r;

                r = context_add_transfer(c, t);
                if (r < 0)
                        return r;
                TAKE_PTR(t);
        }

        return 0;
}

static bool context_operates_on_host(const Context *c) {
        assert(c);

        /* Component providers describe the running system, hence only consult them if we operate on the
         * host, and not when an explicit definitions directory was specified. */
        return !c->root && !c->image && !c->definitions;
}

static int context_read_definitions_from_provider(Context *c) {
        int r;

        assert(c);
        assert(c->component);

        /* Acquires the definition of the component we operate on from a component provider, the equivalent
         * of read_component(), read_features() and read_transfers() for the file system. Returns 0 if no
         * provider offers the component, > 0 if the definition was loaded. */

        _cleanup_free_ char *provider = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *target = NULL, *features = NULL, *transfers = NULL;
        r = provider_describe_component(c->component, &provider, &target, &features, &transfers);
        if (r == -ENOENT) {
                log_debug("No component provider offers component '%s'.", c->component);
                return 0;
        }
        if (r < 0)
                return r;

        _cleanup_free_ char *origin = path_join(VARLINK_DIR_SYSUPDATE_PROVIDER, provider);
        if (!origin)
                return log_oom();

        r = component_from_json(&c->component_info, target, origin);
        if (r < 0)
                return r;

        sd_json_variant *e;
        JSON_VARIANT_ARRAY_FOREACH(e, features) {
                _cleanup_(feature_unrefp) Feature *f = feature_new();
                if (!f)
                        return log_oom();

                r = feature_from_json(f, e, origin);
                if (r < 0)
                        return r;

                r = hashmap_ensure_put(&c->features, &feature_hash_ops, f->id, f);
                if (r == -EEXIST)
                        return log_error_errno(r, "Feature '%s' of component '%s' defined more than once by provider '%s', refusing.", f->id, c->component, provider);
                if (r < 0)
                        return log_error_errno(r, "Failed to insert feature '%s' into map: %m", f->id);

                TAKE_PTR(f);
        }

        JSON_VARIANT_ARRAY_FOREACH(e, transfers) {
                _cleanup_(transfer_freep) Transfer *t = transfer_new(c);
                if (!t)
                        return log_oom();

                r = transfer_from_json(t, e, origin, c->features);
                if (r < 0)
                        return r;

                r = transfer_resolve_paths(t);
                if (r < 0)
                        return r;

                r = context_add_transfer(c, t);
                if (r < 0)
                        return r;
                TAKE_PTR(t);
        }

        log_debug("Loaded definition of component '%s' from provider '%s'.", c->component, provider);

        c->component_provider = TAKE_PTR(provider);
        return 1;
}

static int read_component(Context *c) {
        assert(c);

        /* Read a component description file, but only if we actually operate on a component */
        if (c->definitions || !c->component)
                return 0;

        return component_read_definition(&c->component_info, c->component, c->root);
}

typedef enum ReadDefinitionsFlags {
        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS = 1 << 0, /* fail unless there's at least one enabled transfer */
        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS     = 1 << 1, /* fail unless there's at least one transfer */
        READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT = 1 << 2, /* fail if component is disabled */
} ReadDefinitionsFlags;

static int context_read_definitions(Context *c, ReadDefinitionsFlags flags) {
        _cleanup_strv_free_ char **dirs = NULL;
        int r;

        assert(c);

        /* Returns -ESRCH if READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS is set and no (enabled, if
         * READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS is set) transfers are defined, i.e. if there's nothing
         * to update for the selected target or component. We use a dedicated error code for this, rather
         * than -ENOENT, so that callers can distinguish this from other cases where something is not found,
         * for example a specific version. Returns -EHOSTDOWN if READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT
         * is set and the component is disabled. */

        if (c->definitions)
                dirs = strv_new(c->definitions);
        else if (c->component) {
                char **l = CONF_PATHS_STRV("");
                size_t i = 0;

                dirs = new0(char*, strv_length(l) + 1);
                if (!dirs)
                        return log_oom();

                STRV_FOREACH(dir, l) {
                        char *j;

                        j = strjoin(*dir, "sysupdate.", c->component, ".d");
                        if (!j)
                                return log_oom();

                        dirs[i++] = j;
                }
        } else
                dirs = strv_new(CONF_PATHS("sysupdate.d"));
        if (!dirs)
                return log_oom();

        r = read_component(c);
        if (r < 0)
                return r;
        bool component_file_found = r > 0;

        r = read_features(c, (const char**) dirs);
        if (r < 0)
                return r;

        r = read_transfers(c, (const char**) dirs, ".transfer");
        if (r < 0)
                return r;

        if (c->n_transfers + c->n_disabled_transfers == 0) {
                /* Backwards-compat: If no .transfer defs are found, fall back to trying .conf! */
                r = read_transfers(c, (const char**) dirs, ".conf");
                if (r < 0)
                        return r;

                if (c->n_transfers + c->n_disabled_transfers > 0)
                        log_warning("As of v257, transfer definitions should have the '.transfer' extension.");
        }

        /* If the file system defines nothing for the component (i.e. we loaded neither a component file
         * nor any feature or transfer definitions above), ask the component providers. */
        if (c->component && context_operates_on_host(c) &&
            !component_file_found &&
            hashmap_isempty(c->features) &&
            c->n_transfers + c->n_disabled_transfers == 0) {
                r = context_read_definitions_from_provider(c);
                if (r < 0)
                        return r;
        }

        if (FLAGS_SET(flags, READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS) &&
            c->n_transfers + (FLAGS_SET(flags, READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS) ? 0 : c->n_disabled_transfers) == 0) {
                c->missing_transfers = true;
                if (c->component)
                        return log_error_errno(SYNTHETIC_ERRNO(ESRCH),
                                               "No transfer definitions for component '%s' found.",
                                               c->component);

                return log_error_errno(SYNTHETIC_ERRNO(ESRCH),
                                       "No transfer definitions found.");
        }

        if (FLAGS_SET(flags, READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT) && c->component_info.enabled == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EHOSTDOWN), "Component is disabled.");

        return 0;
}

static int context_load_installed_instances(Context *c) {
        int r;

        assert(c);

        log_debug("Discovering installed instances%s", glyph(GLYPH_ELLIPSIS));

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers) {
                Transfer *t = *tr;

                r = resource_load_instances(
                                &t->target,
                                c->verify >= 0 ? c->verify : t->verify != 0,
                                /* certificates= */ NULL,
                                /* n_certificates= */ 0,
                                &c->web_cache,
                                &(const XAttrMatchFilter) {
                                        .mask = resource_xattr_match_mask(&t->target),
                                        .host = &c->host_properties,
                                        .root = c->root,
                                },
                                /* match_partition_type= */ NULL);
                if (r < 0)
                        return r;
        }

        FOREACH_ARRAY(tr, c->disabled_transfers, c->n_disabled_transfers) {
                Transfer *t = *tr;

                r = resource_load_instances(
                                &t->target,
                                c->verify >= 0 ? c->verify : t->verify != 0,
                                /* certificates= */ NULL,
                                /* n_certificates= */ 0,
                                &c->web_cache,
                                &(const XAttrMatchFilter) {
                                        .mask = resource_xattr_match_mask(&t->target),
                                        .host = &c->host_properties,
                                        .root = c->root,
                                },
                                /* match_partition_type= */ NULL);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int context_load_manifest_certificates(Context *c) {
        int r;

        assert(c);

        /* Loads the certificates UAPI.16 manifests may be signed with, from the VOA hierarchy */

        if (c->manifest_certificates_loaded)
                return 0;

        r = uapi16_load_voa_certificates(
                        c->root_fd,
                        SYSUPDATE_VOA_CONTEXT,
                        &c->manifest_certificates,
                        &c->n_manifest_certificates);
        if (r < 0)
                return r;

        c->manifest_certificates_loaded = true;
        return 0;
}

static int context_load_available_instances(Context *c) {
        int r;

        assert(c);

        log_info("Discovering available instances%s", glyph(GLYPH_ELLIPSIS));

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers) {
                Transfer *t = *tr;
                bool verify = c->verify >= 0 ? c->verify : t->verify != 0;

                /* UAPI.16 manifests carry their signatures inline, which we verify ourselves, against the
                 * certificates from the VOA hierarchy */
                if (verify && RESOURCE_IS_URL(t->source.type) && t->source.manifest_format == MANIFEST_FORMAT_UAPI16) {
                        r = context_load_manifest_certificates(c);
                        if (r < 0)
                                return r;

                        if (c->n_manifest_certificates == 0)
                                return log_error_errno(SYNTHETIC_ERRNO(ENOKEY),
                                                       "Transfer '%s' requires verification of the UAPI.16 manifest signature, but no certificates found in the VOA hierarchy (role '%s', context '%s'), refusing.",
                                                       t->id, UAPI16_VOA_ROLE, SYSUPDATE_VOA_CONTEXT);
                }

                r = resource_load_instances(
                                &t->source,
                                verify,
                                c->manifest_certificates,
                                c->n_manifest_certificates,
                                &c->web_cache,
                                &(const XAttrMatchFilter) {
                                        .mask = resource_xattr_match_mask(&t->source),
                                        .host = &c->host_properties,
                                        .root = c->root,
                                },
                                t->target.partition_type_set ? &t->target.partition_type : NULL);
                if (r < 0)
                        return r;
        }

        return 0;
}

static const char* component_min_version(const Context *c) {
        const char *v;

        assert(c);

        /* Returns the effective minimum version of the component we operate on, i.e. the highest of the
         * minimum versions configured for the component itself and for all of its enabled transfers: a
         * version older than any of them is obsolete for the component as a whole. */

        v = c->component_info.min_version;

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers) {
                const Transfer *t = *tr;

                if (t->min_version && (!v || strverscmp_improved(t->min_version, v) > 0))
                        v = t->min_version;
        }

        return v;
}

static const char* component_max_version(const Context *c) {
        const char *v;

        assert(c);

        /* Likewise, the effective maximum version: the lowest of the maximum versions configured for the
         * component itself and for all of its enabled transfers. */

        v = c->component_info.max_version;

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers) {
                const Transfer *t = *tr;

                if (t->max_version && (!v || strverscmp_improved(t->max_version, v) < 0))
                        v = t->max_version;
        }

        return v;
}

bool component_version_is_protected(const Context *c, const char *version) {
        assert(c);
        assert(version);

        /* A version is protected if the component we operate on or any of its enabled transfers lists it */

        if (strv_contains(c->component_info.protected_versions, version))
                return true;

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers)
                if (strv_contains((*tr)->protected_versions, version))
                        return true;

        return false;
}

static int context_discover_update_sets_by_flag(Context *c, UpdateSetFlags flags) {
        _cleanup_free_ char *boundary = NULL;
        bool newest_found = false;
        int r;

        assert(c);
        assert(IN_SET(flags, UPDATE_AVAILABLE, UPDATE_INSTALLED));

        /* Versions are visited from newest to oldest below, hence the first eligible available version we
         * encounter is the newest one, and becomes the candidate. Start afresh in each pass, the rules at
         * the end of this function reinstate a pending/partial installation as candidate if nothing better
         * is available. */
        c->candidate = NULL;

        const char *min_version = component_min_version(c), *max_version = component_max_version(c);

        for (;;) {
                _cleanup_free_ Instance **cursor_instances = NULL;
                bool skip = false;
                UpdateSetFlags extra_flags = 0;
                _cleanup_free_ char *cursor = NULL;
                UpdateSet *us = NULL;

                /* First, let's find the newest version that's older than the boundary. */
                FOREACH_ARRAY(tr, c->transfers, c->n_transfers) {
                        Resource *rr;

                        assert(*tr);

                        if (flags == UPDATE_AVAILABLE)
                                rr = &(*tr)->source;
                        else {
                                assert(flags == UPDATE_INSTALLED);
                                rr = &(*tr)->target;
                        }

                        FOREACH_ARRAY(inst, rr->instances, rr->n_instances) {
                                Instance *i = *inst; /* Sorted newest-to-oldest */

                                assert(i);

                                if (boundary && strverscmp_improved(i->metadata.version, boundary) >= 0)
                                        continue; /* Not older than the boundary */

                                if (cursor && strverscmp_improved(i->metadata.version, cursor) <= 0)
                                        break; /* Not newer than the cursor. The same will be true for all
                                                * subsequent instances (due to sorting) so let's skip to the
                                                * next transfer. */

                                if (free_and_strdup(&cursor, i->metadata.version) < 0)
                                        return log_oom();

                                break; /* All subsequent instances will be older than this one */
                        }

                        if (flags == UPDATE_AVAILABLE && !cursor)
                                break; /* This transfer didn't have a version older than the boundary,
                                        * so any older-than-boundary version that might exist in a different
                                        * transfer must always be incomplete. For reasons described below,
                                        * we don't include incomplete versions for AVAILABLE updates. So we
                                        * are completely done looking. */
                }

                if (!cursor) /* We didn't find anything older than the boundary, so we're done. */
                        break;

                cursor_instances = new0(Instance*, c->n_transfers);
                if (!cursor_instances)
                        return log_oom();

                /* Now let's find all the instances that match the version of the cursor, if we have them */
                for (size_t k = 0; k < c->n_transfers; k++) {
                        Transfer *t = c->transfers[k];
                        Instance *match = NULL;

                        assert(t);

                        if (flags == UPDATE_AVAILABLE) {
                                match = resource_find_instance(&t->source, cursor);
                                if (!match) {
                                        /* When we're looking for updates to download, we don't offer
                                         * incomplete versions at all. The server wants to send us an update
                                         * with parts of the OS missing. For robustness sake, let's not do
                                         * that. */
                                        skip = true;
                                        break;
                                }
                        } else {
                                assert(flags == UPDATE_INSTALLED);

                                match = resource_find_instance(&t->target, cursor);
                                if (!match && !(extra_flags & (UPDATE_PARTIAL|UPDATE_PENDING)))
                                        /* When we're looking for installed versions, let's be robust and treat
                                         * an incomplete installation as an installation. Otherwise, there are
                                         * situations that can lead to sysupdate wiping the currently booted OS.
                                         * See https://github.com/systemd/systemd/issues/33339 */
                                        extra_flags |= UPDATE_INCOMPLETE;
                        }

                        cursor_instances[k] = match;

                        /* Partial or pending updates by definition are not incomplete, they’re
                         * partial/pending instead. While an individual Instance cannot be both partial and
                         * pending, an UpdateSet as a whole can contain both partial and pending instances. */
                        assert(!match || !(match->is_partial && match->is_pending));

                        if (match && match->is_partial)
                                extra_flags = (extra_flags | UPDATE_PARTIAL) & ~UPDATE_INCOMPLETE;

                        if (match && match->is_pending)
                                extra_flags = (extra_flags | UPDATE_PENDING) & ~UPDATE_INCOMPLETE;
                }

                if (min_version && strverscmp_improved(min_version, cursor) > 0)
                        extra_flags |= UPDATE_OBSOLETE;

                if (max_version && strverscmp_improved(cursor, max_version) > 0)
                        extra_flags |= UPDATE_TOO_NEW;

                if (component_version_is_protected(c, cursor))
                        extra_flags |= UPDATE_PROTECTED;

                r = free_and_strdup_warn(&boundary, cursor);
                if (r < 0)
                        return r;

                if (skip)
                        continue;

                /* See if we already have this update set in our table */
                FOREACH_ARRAY(update_set, c->update_sets, c->n_update_sets) {
                        UpdateSet *u = *update_set;

                        if (strverscmp_improved(u->version, cursor) != 0)
                                continue;

                        /* Merge in what we've learned and continue onto the next version */

                        if (FLAGS_SET(u->flags, UPDATE_INCOMPLETE) ||
                            FLAGS_SET(u->flags, UPDATE_PARTIAL) ||
                            FLAGS_SET(u->flags, UPDATE_PENDING)) {
                                assert(u->n_instances == c->n_transfers);

                                /* Incomplete updates will have picked NULL instances for the transfers that
                                 * are missing. Now we have more information, so let's try to fill them in. */

                                for (size_t j = 0; j < u->n_instances; j++) {
                                        if (!u->instances[j])
                                                u->instances[j] = cursor_instances[j];

                                        /* Make sure that the list is full if the update is AVAILABLE */
                                        assert(flags != UPDATE_AVAILABLE || u->instances[j]);
                                }
                        }

                        u->flags |= flags | extra_flags;

                        /* If this is an installed version that is incomplete and just became marked as
                         * available, and if there is no newer candidate available, we promote this to be the
                         * candidate. Ignore partial or pending status on the update set. */
                        if (!c->candidate &&
                            FLAGS_SET(u->flags, UPDATE_INSTALLED|UPDATE_INCOMPLETE|UPDATE_AVAILABLE) &&
                            (u->flags & (UPDATE_OBSOLETE|UPDATE_TOO_NEW)) == 0)
                                c->candidate = u;

                        skip = true;
                        newest_found = true;
                        break;
                }

                if (skip)
                        continue;

                /* Doesn't exist yet, let's add it */
                if (!GREEDY_REALLOC(c->update_sets, c->n_update_sets + 1))
                        return log_oom();

                us = new(UpdateSet, 1);
                if (!us)
                        return log_oom();

                *us = (UpdateSet) {
                        .flags = flags | (newest_found ? 0 : UPDATE_NEWEST) | extra_flags,
                        .version = TAKE_PTR(cursor),
                        .instances = TAKE_PTR(cursor_instances),
                        .n_instances = c->n_transfers,
                };

                c->update_sets[c->n_update_sets++] = us;

                newest_found = true;

                /* Remember which one is the newest installed */
                if ((us->flags & (UPDATE_NEWEST|UPDATE_INSTALLED)) == (UPDATE_NEWEST|UPDATE_INSTALLED))
                        c->newest_installed = us;

                /* Remember which is the newest available (and not installed) version that is neither obsolete
                 * nor too new, which we declare the "candidate". It may be partial or pending. */
                if (!c->candidate &&
                    (us->flags & (UPDATE_INSTALLED|UPDATE_AVAILABLE|UPDATE_OBSOLETE|UPDATE_TOO_NEW)) == UPDATE_AVAILABLE)
                        c->candidate = us;
        }

        /* Newest installed is newer than or equal to candidate? Then suppress the candidate */
        if (c->newest_installed && !FLAGS_SET(c->newest_installed->flags, UPDATE_INCOMPLETE) &&
            c->candidate && strverscmp_improved(c->newest_installed->version, c->candidate->version) >= 0)
                c->candidate = NULL;

        /* Newest installed is still pending or partial and no candidate is set? Then it becomes the candidate. */
        if (c->newest_installed &&
            (c->newest_installed->flags & (UPDATE_PENDING|UPDATE_PARTIAL)) &&
            !c->candidate)
                c->candidate = c->newest_installed;

        return 0;
}

static int context_discover_update_sets(Context *c, bool log_progress) {
        int r;

        assert(c);

        if (log_progress)
                log_info("Determining installed update sets%s", glyph(GLYPH_ELLIPSIS));

        r = context_discover_update_sets_by_flag(c, UPDATE_INSTALLED);
        if (r < 0)
                return r;

        if (!c->offline) {
                if (log_progress)
                        log_info("Determining available update sets%s", glyph(GLYPH_ELLIPSIS));

                r = context_discover_update_sets_by_flag(c, UPDATE_AVAILABLE);
                if (r < 0)
                        return r;
        }

        typesafe_qsort(c->update_sets, c->n_update_sets, update_set_cmp);

        /* Now that the selection is final, mark the candidate, so that the flags tell the whole story */
        if (c->candidate)
                c->candidate->flags |= UPDATE_CANDIDATE;

        return 0;
}

static int context_show_table(Context *c) {
        _cleanup_(table_unrefp) Table *t = NULL;
        int r;

        assert(c);

        t = table_new("", "version", "installed", "available", "assessment");
        if (!t)
                return log_oom();

        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, /* column= */ 0), 100);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 2), 50);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 3), 50);

        FOREACH_ARRAY(update_set, c->update_sets, c->n_update_sets) {
                UpdateSet *us = *update_set;
                const char *color;

                color = update_set_flags_to_color(us->flags);

                r = table_add_many(t,
                                   TABLE_STRING,    update_set_flags_to_glyph(us->flags),
                                   TABLE_SET_COLOR, color,
                                   TABLE_STRING,    us->version,
                                   TABLE_SET_COLOR, color,
                                   TABLE_STRING,    glyph_check_mark_space(FLAGS_SET(us->flags, UPDATE_INSTALLED)),
                                   TABLE_SET_COLOR, color,
                                   TABLE_STRING,    glyph_check_mark_space(FLAGS_SET(us->flags, UPDATE_AVAILABLE)),
                                   TABLE_SET_COLOR, color,
                                   TABLE_STRING,    FORMAT_UPDATE_SET_FLAGS(us->flags),
                                   TABLE_SET_COLOR, color);
                if (r < 0)
                        return table_log_add_error(r);
        }

        return table_print_with_pager(t, arg_json_format_flags, arg_pager_flags, arg_legend);
}

static UpdateSet* context_update_set_by_version(Context *c, const char *version) {
        assert(c);
        assert(version);

        FOREACH_ARRAY(update_set, c->update_sets, c->n_update_sets)
                if (streq((*update_set)->version, version))
                        return *update_set;

        return NULL;
}

static int context_show_version(Context *c, const char *version) {
        bool show_fs_columns = false, show_partition_columns = false,
                have_fs_attributes = false, have_partition_attributes = false,
                have_size = false, have_tries = false, have_no_auto = false,
                have_read_only = false, have_growfs = false, have_sha256 = false;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;
        _cleanup_(table_unrefp) Table *t = NULL;
        _cleanup_strv_free_ char **changelog_urls = NULL;
        UpdateSet *us;
        int r;

        assert(c);
        assert(version);

        us = context_update_set_by_version(c, version);
        if (!us)
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Update '%s' not found.", version);

        if (arg_json_format_flags & (SD_JSON_FORMAT_OFF|SD_JSON_FORMAT_PRETTY|SD_JSON_FORMAT_PRETTY_AUTO))
                pager_open(arg_pager_flags);

        t = table_new("type", "path", "ptuuid", "ptflags", "mtime", "mode", "size", "tries-done", "tries-left", "noauto", "ro", "growfs", "sha256");
        if (!t)
                return log_oom();

        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 3), 100);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 4), 100);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 5), 100);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 6), 100);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 7), 100);
        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 8), 100);
        table_set_ersatz_string(t, TABLE_ERSATZ_DASH);

        /* Starting in v257, these fields would be automatically formatted with underscores. This would have
         * been a breaking change, so to avoid that let's hard-code their original names. */
        (void) table_set_json_field_name(t, 7, "tries-done");
        (void) table_set_json_field_name(t, 8, "tries-left");

        /* Determine if the target will make use of partition/fs attributes for any of the transfers */
        FOREACH_ARRAY(transfer, c->transfers, c->n_transfers) {
                Transfer *tr = *transfer;

                if (tr->target.type == RESOURCE_PARTITION)
                        show_partition_columns = true;
                if (RESOURCE_IS_FILESYSTEM(tr->target.type))
                        show_fs_columns = true;

                STRV_FOREACH(changelog, tr->changelog) {
                        assert(*changelog);

                        _cleanup_free_ char *changelog_url = strreplace(*changelog, "@v", version);
                        if (!changelog_url)
                                return log_oom();

                        /* Avoid duplicates */
                        if (strv_contains(changelog_urls, changelog_url))
                                continue;

                        /* changelog_urls takes ownership of expanded changelog_url */
                        r = strv_consume(&changelog_urls, TAKE_PTR(changelog_url));
                        if (r < 0)
                                return log_oom();
                }
        }

        FOREACH_ARRAY(inst, us->instances, us->n_instances) {
                Instance *i = *inst;

                if (!i) {
                        assert(us->flags & (UPDATE_INCOMPLETE|UPDATE_PARTIAL|UPDATE_PENDING));
                        continue;
                }

                r = table_add_many(t,
                                   TABLE_STRING, resource_type_to_string(i->resource->type),
                                   TABLE_PATH, i->path);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.partition_uuid_set) {
                        have_partition_attributes = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_UUID, &i->metadata.partition_uuid);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.partition_flags_set) {
                        have_partition_attributes = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_UINT64_HEX, &i->metadata.partition_flags);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.mtime_nsec != NSEC_INFINITY) {
                        have_fs_attributes = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_TIMESTAMP, &(usec_t) { i->metadata.mtime_nsec / NSEC_PER_USEC });
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.mode != MODE_INVALID) {
                        have_fs_attributes = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_MODE, &i->metadata.mode);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.size != UINT64_MAX) {
                        have_size = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_SIZE, &i->metadata.size);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.tries_done != UINT64_MAX) {
                        have_tries = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_UINT64, &i->metadata.tries_done);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.tries_left != UINT64_MAX) {
                        have_tries = true;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_UINT64, &i->metadata.tries_left);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.no_auto >= 0) {
                        bool b;

                        have_no_auto = true;
                        b = i->metadata.no_auto;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_BOOLEAN, &b);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);
                if (i->metadata.read_only >= 0) {
                        bool b;

                        have_read_only = true;
                        b = i->metadata.read_only;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_BOOLEAN, &b);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.growfs >= 0) {
                        bool b;

                        have_growfs = true;
                        b = i->metadata.growfs;
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_BOOLEAN, &b);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);

                if (i->metadata.sha256sum_set) {
                        _cleanup_free_ char *formatted = NULL;

                        have_sha256 = true;

                        formatted = hexmem(i->metadata.sha256sum, sizeof(i->metadata.sha256sum));
                        if (!formatted)
                                return log_oom();

                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_STRING, formatted);
                } else
                        r = table_add_cell(t, /* ret_cell= */ NULL, TABLE_EMPTY, /* data= */ NULL);
                if (r < 0)
                        return table_log_add_error(r);
        }

        /* Hide the fs/partition columns if we don't have any data to show there */
        if (!have_fs_attributes)
                show_fs_columns = false;
        if (!have_partition_attributes)
                show_partition_columns = false;

        if (!show_partition_columns)
                (void) table_hide_column_from_display(t, 2, 3);
        if (!show_fs_columns)
                (void) table_hide_column_from_display(t, 4, 5);
        if (!have_size)
                (void) table_hide_column_from_display(t, 6);
        if (!have_tries)
                (void) table_hide_column_from_display(t, 7, 8);
        if (!have_no_auto)
                (void) table_hide_column_from_display(t, 9);
        if (!have_read_only)
                (void) table_hide_column_from_display(t, 10);
        if (!have_growfs)
                (void) table_hide_column_from_display(t, 11);
        if (!have_sha256)
                (void) table_hide_column_from_display(t, 12);

        if (!sd_json_format_enabled(arg_json_format_flags)) {
                printf("%s%s%s Version: %s\n"
                       "    State: %s%s%s\n"
                       "Installed: %s%s%s%s%s%s%s\n"
                       "Available: %s%s\n"
                       "Protected: %s%s%s\n"
                       " Obsolete: %s%s%s\n"
                       "  Too new: %s%s%s\n",
                       strempty(update_set_flags_to_color(us->flags)), update_set_flags_to_glyph(us->flags), ansi_normal(), us->version,
                       strempty(update_set_flags_to_color(us->flags)), FORMAT_UPDATE_SET_FLAGS(us->flags), ansi_normal(),
                       yes_no(us->flags & UPDATE_INSTALLED), FLAGS_SET(us->flags, UPDATE_INSTALLED|UPDATE_NEWEST) ? " (newest)" : "",
                       FLAGS_SET(us->flags, UPDATE_INCOMPLETE) ? ansi_highlight_yellow() : "", FLAGS_SET(us->flags, UPDATE_INCOMPLETE) ? " (incomplete)" : "", ansi_normal(),
                       FLAGS_SET(us->flags, UPDATE_INSTALLED|UPDATE_PENDING) ? " (pending)" : "", FLAGS_SET(us->flags, UPDATE_INSTALLED|UPDATE_PARTIAL) ? " (partial)" : "",
                       yes_no(us->flags & UPDATE_AVAILABLE), (us->flags & (UPDATE_INSTALLED|UPDATE_AVAILABLE|UPDATE_NEWEST)) == (UPDATE_AVAILABLE|UPDATE_NEWEST) ? " (newest)" : "",
                       FLAGS_SET(us->flags, UPDATE_INSTALLED|UPDATE_PROTECTED) ? ansi_highlight() : "", yes_no(FLAGS_SET(us->flags, UPDATE_INSTALLED|UPDATE_PROTECTED)), ansi_normal(),
                       us->flags & UPDATE_OBSOLETE ? ansi_highlight_red() : "", yes_no(us->flags & UPDATE_OBSOLETE), ansi_normal(),
                       us->flags & UPDATE_TOO_NEW ? ansi_highlight_red() : "", yes_no(us->flags & UPDATE_TOO_NEW), ansi_normal());

                STRV_FOREACH(url, changelog_urls) {
                        _cleanup_free_ char *changelog_link = NULL;
                        r = terminal_urlify(*url, /* text= */ NULL, &changelog_link);
                        if (r < 0)
                                return log_oom();
                        printf("ChangeLog: %s\n", changelog_link);
                }
                printf("\n");

                return table_print_with_pager(t, arg_json_format_flags, arg_pager_flags, arg_legend);
        } else {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *t_json = NULL;

                r = table_to_json(t, &t_json);
                if (r < 0)
                        return log_error_errno(r, "failed to convert table to JSON: %m");

                r = sd_json_buildo(&json, SD_JSON_BUILD_PAIR_STRING("version", us->version),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("newest", FLAGS_SET(us->flags, UPDATE_NEWEST)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("available", FLAGS_SET(us->flags, UPDATE_AVAILABLE)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("installed", FLAGS_SET(us->flags, UPDATE_INSTALLED)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("partial", FLAGS_SET(us->flags, UPDATE_PARTIAL)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("pending", FLAGS_SET(us->flags, UPDATE_PENDING)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("obsolete", FLAGS_SET(us->flags, UPDATE_OBSOLETE)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("tooNew", FLAGS_SET(us->flags, UPDATE_TOO_NEW)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("candidate", FLAGS_SET(us->flags, UPDATE_CANDIDATE)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("protected", FLAGS_SET(us->flags, UPDATE_PROTECTED)),
                                          SD_JSON_BUILD_PAIR_BOOLEAN("incomplete", FLAGS_SET(us->flags, UPDATE_INCOMPLETE)),
                                          SD_JSON_BUILD_PAIR_STRV("changelogUrls", changelog_urls),
                                          SD_JSON_BUILD_PAIR_VARIANT("contents", t_json));
                if (r < 0)
                        return log_error_errno(r, "Failed to create JSON: %m");

                r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print JSON: %m");

                return 0;
        }
}

static int context_vacuum(
                Context *c,
                uint64_t space,
                const char *extra_protected_version,
                bool manifest_errors_fatal) {

        size_t disabled_count = 0;
        int r, count = 0, manifest_ret = 0;

        assert(c);

        /* Brings the manifests of the transfers we removed instances of up to date right away. If that fails,
         * the removal is in place nonetheless, hence continue, and propagate the error at the end, unless
         * manifest_errors_fatal is false, in which case the failure is only logged: the caller then
         * guarantees that the manifests are brought up to date later on, see context_update_manifests(). */

        if (space == 0)
                log_info("Making room%s", glyph(GLYPH_ELLIPSIS));
        else
                log_info("Making room for %" PRIu64 " updates%s", space, glyph(GLYPH_ELLIPSIS));

        FOREACH_ARRAY(tr, c->transfers, c->n_transfers) {
                Transfer *t = *tr;

                /* Don't bother clearing out space if we're not going to be downloading anything */
                if (extra_protected_version && resource_find_instance(&t->target, extra_protected_version))
                        continue;

                r = transfer_vacuum(t, space, extra_protected_version);
                if (r < 0) {
                        /* Some instances might have been removed before the failure, hence bring the manifest
                         * up to date nonetheless. Failures to do so are logged, the vacuum failure is what we
                         * report. */
                        (void) transfer_update_manifest(t, /* added= */ NULL);
                        return r;
                }
                if (r > 0)
                        RET_GATHER(manifest_ret, transfer_update_manifest(t, /* added= */ NULL));

                count = MAX(count, r);
        }

        FOREACH_ARRAY(tr, c->disabled_transfers, c->n_disabled_transfers) {
                r = transfer_vacuum(*tr, UINT64_MAX /* wipe all instances */, /* extra_protected_version= */ NULL);
                if (r < 0) {
                        (void) transfer_update_manifest(*tr, /* added= */ NULL); /* see above */
                        return r;
                }
                if (r > 0) {
                        RET_GATHER(manifest_ret, transfer_update_manifest(*tr, /* added= */ NULL));
                        disabled_count++;
                }
        }

        if (!sd_json_format_enabled(arg_json_format_flags)) {
                if (count > 0 && disabled_count > 0)
                        log_info("Removed %i instances, and %zu disabled transfers.", count, disabled_count);
                else if (count > 0)
                        log_info("Removed %i instances.", count);
                else if (disabled_count > 0)
                        log_info("Removed %zu disabled transfers.", disabled_count);
                else
                        log_info("Found nothing to remove.");
        } else {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;

                r = sd_json_buildo(&json,
                                   SD_JSON_BUILD_PAIR_INTEGER("removed", count),
                                   SD_JSON_BUILD_PAIR_UNSIGNED("disabledTransfers", disabled_count));
                if (r < 0)
                        return log_error_errno(r, "Failed to create JSON: %m");

                r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print JSON: %m");
        }

        return manifest_errors_fatal ? manifest_ret : 0;
}

typedef enum ProcessImageFlags {
        PROCESS_IMAGE_READ_ONLY = 1 << 0,
} ProcessImageFlags;

static int context_process_image(
                Context *c,
                ProcessImageFlags flags) {

        _cleanup_(loop_device_unrefp) LoopDevice *loop_device = NULL;
        _cleanup_(umount_and_rmdir_and_freep) char *mounted_dir = NULL;
        _cleanup_close_ int root_fd = -EBADF;
        int r;

        assert(c);

        if (c->root_fd >= 0)
                return 0;

        if (c->root) {
                root_fd = xopenat(AT_FDCWD, c->root, O_DIRECTORY|O_PATH);
                if (root_fd < 0)
                        return log_error_errno(root_fd, "Failed to open root directory '%s': %m", c->root);

                c->root_fd = TAKE_FD(root_fd);
                return 0;
        }
        if (!c->image) {
                c->root_fd = XAT_FDROOT;
                return 0;
        }

        assert(!c->mounted_dir);
        assert(!c->loop_device);

        r = mount_image_privately_interactively(
                        c->image,
                        c->image_policy,
                        (FLAGS_SET(flags, PROCESS_IMAGE_READ_ONLY) ? DISSECT_IMAGE_READ_ONLY : 0) |
                        DISSECT_IMAGE_FSCK |
                        DISSECT_IMAGE_MKDIR |
                        DISSECT_IMAGE_GROWFS |
                        DISSECT_IMAGE_RELAX_VAR_CHECK |
                        DISSECT_IMAGE_USR_NO_ROOT |
                        DISSECT_IMAGE_GENERIC_ROOT |
                        DISSECT_IMAGE_REQUIRE_ROOT |
                        DISSECT_IMAGE_ALLOW_USERSPACE_VERITY,
                        &mounted_dir,
                        &root_fd,
                        &loop_device);
        if (r < 0)
                return r;

        c->root = strdup(mounted_dir);
        if (!c->root)
                return log_oom();

        c->root_fd = TAKE_FD(root_fd);
        c->mounted_dir = TAKE_PTR(mounted_dir);
        c->loop_device = TAKE_PTR(loop_device);

        return 0;
}

static int context_list_components(Context *context, char ***ret_component_names, bool *ret_has_default_component);

static int context_load_offline(
                Context *context,
                ProcessImageFlags process_image_flags,
                ReadDefinitionsFlags read_definitions_flags) {
        int r;

        assert(context);

        /* Sets up a context object and initializes everything we can initialize offline, i.e. without
         * checking on the update source (i.e. the Internet) what versions are available. Propagates -ESRCH
         * and -EHOSTDOWN from context_read_definitions(), see there. */

        context->missing_transfers = false;
        r = context_process_image(context, process_image_flags);
        if (r < 0)
                return r;

        r = context_read_definitions(context, read_definitions_flags);
        if (r < 0)
                return r;

        r = context_load_installed_instances(context);
        if (r < 0)
                return r;

        return 0;
}

static int context_load_online(
                Context *context,
                ProcessImageFlags process_image_flags,
                ReadDefinitionsFlags read_definitions_flags) {

        int r;

        assert(context);

        /* Like context_load_offline(), but also communicates with the update source looking for new
         * versions (as long as --offline is not specified on the command line). */

        r = context_load_offline(
                        context,
                        process_image_flags,
                        read_definitions_flags);
        if (r < 0)
                return r;

        if (!context->offline) {
                r = context_load_available_instances(context);
                if (r < 0)
                        return r;
        }

        r = context_discover_update_sets(context, /* log_progress= */ true);
        if (r < 0)
                return r;

        return 0;
}

static bool image_type_can_sysupdate(ImageType image_type) {
        /* systemd-sysupdate doesn't support mstack images yet */
        return IN_SET(image_type, IMAGE_DIRECTORY, IMAGE_SUBVOLUME, IMAGE_RAW, IMAGE_BLOCK);
}

/* Assumes validation of the image has already been done */
static int context_load_paths_from_image(Context *context, Image *image) {
        assert(context);
        assert(image);

        assert(!context->root);
        assert(!context->image);

        switch (image->type) {
        case IMAGE_DIRECTORY:
        case IMAGE_SUBVOLUME:
                context->root = strdup(image->path);
                if (!context->root)
                        return log_oom();
                return 0;
        case IMAGE_RAW:
        case IMAGE_BLOCK:
                context->image = strdup(image->path);
                if (!context->image)
                        return log_oom();
                return 0;
        default:
                assert_not_reached();
        }
}

static void target_identifier_hash_func(const TargetIdentifier *t, struct siphash *state) {
        assert(t);

        siphash24_compress_typesafe(t->class, state);
        siphash24_compress_string(t->name, state);
}

static int target_identifier_compare_func(const TargetIdentifier *x, const TargetIdentifier *y) {
        int r;

        assert(x);
        assert(y);

        r = CMP(x->class, y->class);
        if (r != 0)
                return r;

        return strcmp(x->name, y->name);
}

/* This is basically a presentational struct to collect together all the data for the
 * user-visible Target type in varlink/D-Bus. The data comes from Transfers and UpdateSets. */
typedef struct Target {
        TargetIdentifier identifier;

        char *current_version;
        bool current_version_is_pending;
        char **all_versions;
        char **appstream_urls;
} Target;

static void target_done(Target *t) {
        assert(t);

        target_identifier_done(&t->identifier);
        t->current_version = mfree(t->current_version);
        t->all_versions = strv_free(t->all_versions);
        t->appstream_urls = strv_free(t->appstream_urls);
}

static Target *target_free(Target *t) {
        if (!t)
                return NULL;

        target_done(t);
        return mfree(t);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(Target*, target_free);

static int target_new(TargetClass class, const char *name, Target **ret) {
        _cleanup_(target_freep) Target *t = NULL;

        assert(name);
        assert(ret);

        t = new(Target, 1);
        if (!t)
                return -ENOMEM;

        *t = (Target) {
                .identifier = {
                        .class = class,
                        .name = strdup(name),
                },
        };

        if (!t->identifier.name)
                return -ENOMEM;

        *ret = TAKE_PTR(t);
        return 0;
}

static void target_hash_func(const Target *t, struct siphash *state) {
        assert(t);

        target_identifier_hash_func(&t->identifier, state);
}

static int target_compare_func(const Target *x, const Target *y) {
        assert(x);
        assert(y);

        return target_identifier_compare_func(&x->identifier, &y->identifier);
}

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(target_hash_ops,
                                              Target, target_hash_func, target_compare_func,
                                              Target, target_free);

/* Needs context_load_online() to have been called on `context`, or context_load_offline()
 * plus context_discover_update_sets(). */
static int context_build_target(Context *context, TargetClass class, const char *name, Target **ret) {
        _cleanup_(target_freep) Target *t = NULL;
        _cleanup_strv_free_ char **versions = NULL, **appstream_urls = NULL;
        const char *current = NULL;
        bool current_is_pending = false;
        int r;

        assert(context);
        assert(class >= 0);
        assert(name);

        FOREACH_ARRAY(update_set, context->update_sets, context->n_update_sets) {
                UpdateSet *us = *update_set;

                if (FLAGS_SET(us->flags, UPDATE_INSTALLED) &&
                    FLAGS_SET(us->flags, UPDATE_NEWEST)) {
                        current = us->version;
                        current_is_pending = FLAGS_SET(us->flags, UPDATE_PENDING);
                }

                r = strv_extend(&versions, us->version);
                if (r < 0)
                        return log_oom();
        }

        r = target_new(class, name, &t);
        if (r < 0)
                return log_oom();

        if (current) {
                t->current_version = strdup(current);
                if (!t->current_version)
                        return log_oom();
        }

        t->current_version_is_pending = current_is_pending;
        t->all_versions = TAKE_PTR(versions);

        FOREACH_ARRAY(tr, context->transfers, context->n_transfers)
                STRV_FOREACH(appstream_url, (*tr)->appstream) {
                        /* Avoid duplicates */
                        if (strv_contains(appstream_urls, *appstream_url))
                                continue;

                        r = strv_extend(&appstream_urls, *appstream_url);
                        if (r < 0)
                                return log_oom();
                }

        t->appstream_urls = TAKE_PTR(appstream_urls);

        if (ret)
                *ret = TAKE_PTR(t);

        return 0;
}

static int enumerate_image_class(Context *context, RuntimeScope runtime_scope, TargetClass class, Set **targets) {
        _cleanup_hashmap_free_ Hashmap *images = NULL;
        Image *image;
        int r;

        assert(context);
        assert(runtime_scope >= 0 && runtime_scope < _RUNTIME_SCOPE_MAX && runtime_scope != RUNTIME_SCOPE_GLOBAL);
        assert(class >= 0 && class < _TARGET_CLASS_MAX);

        r = image_discover(runtime_scope, (ImageClass) class, /* root= */ NULL, &images);
        if (r < 0)
                return r;

        HASHMAP_FOREACH(image, images) {
                _cleanup_(target_freep) Target *t = NULL;
                bool have = false;
                _cleanup_(context_done) Context image_context = CONTEXT_NULL;

                if (image_is_host(image))
                        continue; /* We already enroll the host ourselves */

                if (!image_type_can_sysupdate(image->type))
                        continue;

                r = context_load_paths_from_image(&image_context, image);
                if (r < 0)
                        return r;

                image_context.verify = context->verify;
                image_context.offline = true;

                if (context->image_policy) {
                        image_context.image_policy = image_policy_copy(context->image_policy);
                        if (!image_context.image_policy)
                                return log_oom();
                }

                /* Load the components in a separate Context specific to the given Image before
                 * committing to loading that state to the main Context. */
                r = context_load_offline(
                                &image_context,
                                PROCESS_IMAGE_READ_ONLY,
                                /* read_definitions_flags= */ 0);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_warning_errno(r, "Failed to load broken image ‘%s’, skipping it: %m", image->path);
                        continue;
                }

                r = context_list_components(&image_context, /* ret_component_names= */ NULL, &have);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_warning_errno(r, "Failed to list components in broken image ‘%s’, skipping it: %m", image->path);
                        continue;
                }
                if (!have) {
                        log_debug("Skipping %s because it has no default component", image->path);
                        continue;
                }

                r = context_discover_update_sets(&image_context, /* log_progress= */ false);
                if (r < 0)
                        return r;

                r = context_build_target(&image_context, class, image->name, &t);
                if (r < 0)
                        return r;

                r = set_ensure_consume(targets, &target_hash_ops, TAKE_PTR(t));
                if (r < 0)
                        return r;
        }

        return 0;
}

static int context_enumerate_components(Context *context, Set **targets) {
        _cleanup_strv_free_ char **component_names = NULL;
        bool have_default_component;
        int r;

        assert(context);

        r = context_list_components(context, &component_names, &have_default_component);
        if (r < 0)
                return r;

        if (have_default_component) {
                _cleanup_(target_freep) Target *t = NULL;

                r = context_build_target(context, TARGET_HOST, "host", &t);
                if (r < 0)
                        return r;

                r = set_ensure_consume(targets, &target_hash_ops, TAKE_PTR(t));
                if (r < 0)
                        return r;
        }

        STRV_FOREACH(component, component_names) {
                _cleanup_(target_freep) Target *t = NULL;
                _cleanup_(context_done) Context component_context = CONTEXT_NULL;

                r = context_from_base_with_component(context, *component, &component_context);
                if (r < 0)
                        return r;

                component_context.offline = true;

                /* Load the component in a separate Context specific to its sysupdate.$component.d
                 * directory. */
                r = context_load_offline(
                                &component_context,
                                PROCESS_IMAGE_READ_ONLY,
                                /* read_definitions_flags= */ 0);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_warning_errno(r, "Failed to load broken component ‘%s’, skipping it: %m", *component);
                        continue;
                }

                r = context_discover_update_sets(&component_context, /* log_progress= */ false);
                if (r < 0)
                        return r;

                r = context_build_target(&component_context, TARGET_COMPONENT, *component, &t);
                if (r < 0)
                        return r;

                r = set_ensure_consume(targets, &target_hash_ops, TAKE_PTR(t));
                if (r < 0)
                        return r;
        }

        return 0;
}

static int context_enumerate_targets(Context *context, Set **targets) {
        static const TargetClass discoverable_classes[] = {
                TARGET_MACHINE,
                TARGET_PORTABLE,
                TARGET_SYSEXT,
                TARGET_CONFEXT,
        };
        int r;

        assert(context);

        FOREACH_ARRAY(class, discoverable_classes, ELEMENTSOF(discoverable_classes)) {
                r = enumerate_image_class(context, RUNTIME_SCOPE_SYSTEM, *class, targets);
                if (r < 0)
                        return r;
        }

        r = context_enumerate_components(context, targets);
        if (r < 0)
                return r;

        return 0;
}

static int context_load_paths_from_target(Context *context) {
        int r;

        assert(context);
        assert(context->target_identifier.class != _TARGET_CLASS_INVALID);

        /* Returns -ESRCH if the specified target doesn't exist. */

        /* These shouldn’t have been set up some other way first */
        assert(!context->component);
        assert(!context->root);
        assert(!context->image);

        switch (context->target_identifier.class) {
        case TARGET_MACHINE:
        case TARGET_PORTABLE:
        case TARGET_SYSEXT:
        case TARGET_CONFEXT: {
                _cleanup_hashmap_free_ Hashmap *images = NULL;
                Image *image, *selected_image = NULL;

                /* These are all image-based target classes, so first find the corresponding image. */
                r = image_discover(RUNTIME_SCOPE_SYSTEM, (ImageClass) context->target_identifier.class, /* root= */ NULL, &images);
                if (r < 0)
                        return r;

                HASHMAP_FOREACH(image, images) {
                        bool have = false;
                        _cleanup_(context_done) Context image_context = CONTEXT_NULL;

                        if (image_is_host(image))
                                continue; /* We already enroll the host ourselves */

                        if (!image_type_can_sysupdate(image->type))
                                continue;

                        if (!streq(image->name, context->target_identifier.name))
                                continue;

                        r = context_load_paths_from_image(&image_context, image);
                        if (r < 0)
                                return r;

                        image_context.verify = context->verify;
                        image_context.offline = true;

                        if (context->image_policy) {
                                image_context.image_policy = image_policy_copy(context->image_policy);
                                if (!image_context.image_policy)
                                        return log_oom();
                        }

                        /* Load the components in a separate Context specific to the given Image before
                         * committing to loading that state to the main Context. */
                        r = context_load_offline(&image_context, /* process_image_flags= */ 0, /* read_definitions_flags= */ 0);
                        if (r < 0)
                                return r;

                        r = context_list_components(&image_context, /* ret_component_names= */ NULL, &have);
                        if (r < 0)
                                return r;
                        if (!have) {
                                log_debug("Skipping %s because it has no default component", image->path);
                                continue;
                        }

                        /* This is the match we were looking for */
                        selected_image = image;
                        break;
                }

                if (!selected_image)
                        return -ESRCH;

                r = context_load_paths_from_image(context, selected_image);
                if (r < 0)
                        return r;

                break;
        }
        case TARGET_HOST:
                /* No additional setup needed */
                break;
        case TARGET_COMPONENT: {
                _cleanup_strv_free_ char **component_names = NULL;

                r = context_list_components(context, &component_names, /* ret_has_default_component= */ NULL);
                if (r < 0)
                        return r;

                if (!strv_contains(component_names, context->target_identifier.name))
                        return -ESRCH;

                context->component = strdup(context->target_identifier.name);
                if (!context->component)
                        return log_oom();
                break;
        }
        default:
                assert_not_reached();
        }

        return 0;
}

/* Load a Context to point to the target given by the TargetIdentifier. The TargetIdentifier will have been
 * syntactically validated by dispatch_target_identifier(), but might still point to components which don’t
 * exist, images which the user isn’t privileged to access, etc. This function validates the TargetIdentifier
 * against an enumerated list of known targets, which are safe to update without additional permissions. */
static int context_load_online_from_target(
                Context *context,
                ProcessImageFlags process_image_flags,
                ReadDefinitionsFlags read_definitions_flags) {
        int r;

        assert(context);
        assert(context->target_identifier.class != _TARGET_CLASS_INVALID);

        r = context_load_paths_from_target(context);
        if (r < 0)
                return r;

        return context_load_online(context, process_image_flags, read_definitions_flags);
}

static int context_load_offline_from_target(
                Context *context,
                ProcessImageFlags process_image_flags,
                ReadDefinitionsFlags read_definitions_flags) {
        int r;

        assert(context);
        assert(context->target_identifier.class != _TARGET_CLASS_INVALID);

        r = context_load_paths_from_target(context);
        if (r < 0)
                return r;

        return context_load_offline(context, process_image_flags, read_definitions_flags);
}

typedef enum UpdatePhase {
        UPDATE_PHASE_WAITING_FOR_LOCK,
        UPDATE_PHASE_PREPARING,
        UPDATE_PHASE_VACUUMING,
        UPDATE_PHASE_ACQUIRING,
        UPDATE_PHASE_INSTALLING,
        UPDATE_PHASE_NOTIFYING,
        _UPDATE_PHASE_MAX,
        _UPDATE_PHASE_INVALID = -EINVAL,
} UpdatePhase;

static const char* const update_phase_table[_UPDATE_PHASE_MAX] = {
        [UPDATE_PHASE_WAITING_FOR_LOCK] = "waiting-for-lock",
        [UPDATE_PHASE_PREPARING]        = "preparing",
        [UPDATE_PHASE_VACUUMING]        = "vacuuming",
        [UPDATE_PHASE_ACQUIRING]        = "acquiring",
        [UPDATE_PHASE_INSTALLING]       = "installing",
        [UPDATE_PHASE_NOTIFYING]        = "notifying",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(update_phase, UpdatePhase);

static size_t context_transfer_index(const Context *c, const Transfer *t) {
        assert(c);
        assert(t);

        assert(t->index < c->n_transfers);
        assert(c->transfers[t->index] == t);

        return t->index;
}

static unsigned context_overall_progress(const Context *c, size_t i, unsigned percent) {
        uint64_t base, scaled;
        unsigned overall;

        assert(c);
        assert(i < c->n_transfers);
        assert(percent <= 100);

        /* Calculates the progress across all transfers, from the progress of the i-th transfer */

        base = (100 * 100 * i) / c->n_transfers;
        scaled = (100 * percent) / c->n_transfers;
        overall = (unsigned) ((base + scaled) / 100);
        assert(overall <= 100);

        return overall;
}

static void context_notify_phase(
                const Context *c,
                UpdatePhase phase,
                const Transfer *t,
                const char *version,
                const TransferProgressInfo *progress) {

        int r;

        assert(c);
        assert(phase >= 0);
        assert(phase < _UPDATE_PHASE_MAX);
        assert(!progress || progress->percent <= 100);

        /* Sends a progress notification to the Varlink client, if there is one. Note that failures here are
         * deliberately ignored: a client that went away (or is slow to read) must never affect the update
         * itself, we just stop telling it about it. */

        if (!c->link)
                return;

        /* If a transfer is specified, also report its position among all transfers of the version, and,
         * if known, the progress across all of them, so that clients don't have to know the list of
         * transfers in advance to show the overall progress. */
        size_t i = t ? context_transfer_index(c, t) : SIZE_MAX;
        unsigned overall = t && progress ? context_overall_progress(c, i, progress->percent) : UINT_MAX;

        r = sd_varlink_notifybo(
                        c->link,
                        JSON_BUILD_PAIR_ENUM("phase", update_phase_to_string(phase)),
                        JSON_BUILD_PAIR_UNSIGNED_NON_ZERO("iteration", c->iteration),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("component", c->component),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("transfer", t ? t->id : NULL),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("version", version),
                        SD_JSON_BUILD_PAIR_CONDITION(!!progress, "progress", SD_JSON_BUILD_UNSIGNED(progress ? progress->percent : 0)),
                        JSON_BUILD_PAIR_UNSIGNED_NOT_EQUAL("overallProgress", overall, UINT_MAX),
                        SD_JSON_BUILD_PAIR_CONDITION(!!t, "doneTransfers", SD_JSON_BUILD_UNSIGNED(i)),
                        SD_JSON_BUILD_PAIR_CONDITION(!!t, "totalTransfers", SD_JSON_BUILD_UNSIGNED(c->n_transfers)),
                        JSON_BUILD_PAIR_UNSIGNED_NOT_EQUAL("timeElapsedUSec", progress ? progress->time_elapsed : USEC_INFINITY, USEC_INFINITY),
                        JSON_BUILD_PAIR_UNSIGNED_NOT_EQUAL("timeTotalUSec", progress ? progress->time_total : USEC_INFINITY, USEC_INFINITY),
                        JSON_BUILD_PAIR_UNSIGNED_NOT_EQUAL("doneBytes", progress ? progress->done_bytes : UINT64_MAX, UINT64_MAX),
                        JSON_BUILD_PAIR_UNSIGNED_NOT_EQUAL("totalBytes", progress ? progress->total_bytes : UINT64_MAX, UINT64_MAX),
                        JSON_BUILD_PAIR_UNSIGNED_NOT_EQUAL("bytesPerSec", progress ? progress->bytes_per_sec : UINT64_MAX, UINT64_MAX));
        if (r < 0) {
                log_debug_errno(r, "Failed to enqueue Varlink progress notification, ignoring: %m");
                return;
        }

        /* We are running synchronously inside the method handler, and the event loop of the Varlink
         * server is not dispatched while we do, hence write out the notification here, but without letting
         * a client that doesn't read stall the update. If the client disconnected (or processing failed,
         * in which case the connection is closed), all further notifications will fail (and be ignored). */
        r = varlink_process_nonblocking(c->link);
        if (r < 0)
                log_debug_errno(r, "Failed to process Varlink connection, ignoring: %m");
}

static char* transfer_progress_info_format(const TransferProgressInfo *info) {
        _cleanup_free_ char *s = NULL;

        assert(info);

        /* Formats " (… of …, … left, …/s)" from the parts the helper told us about. This is purely cosmetic,
         * hence if we run out of memory we just show less. */

        if (info->done_bytes != UINT64_MAX) {
                if (info->total_bytes != UINT64_MAX)
                        (void) strextendf_with_separator(&s, ", ", "%s of %s", FORMAT_BYTES(info->done_bytes), FORMAT_BYTES(info->total_bytes));
                else
                        (void) strextend_with_separator(&s, ", ", FORMAT_BYTES(info->done_bytes));
        }

        if (info->time_total != USEC_INFINITY && info->time_elapsed != USEC_INFINITY) {
                usec_t time_left = usec_sub_unsigned(info->time_total, info->time_elapsed);

                /* Only show seconds granularity for the last hour, minutes are good enough otherwise */
                (void) strextendf_with_separator(&s, ", ", "%s left", FORMAT_TIMESPAN(time_left, time_left >= USEC_PER_HOUR ? USEC_PER_MINUTE : USEC_PER_SEC));
        }

        if (info->bytes_per_sec != UINT64_MAX)
                (void) strextendf_with_separator(&s, ", ", "%s/s", FORMAT_BYTES(info->bytes_per_sec));

        if (!s)
                return NULL;

        return strjoin(" (", s, ")");
}

static int context_on_acquire_progress(const Transfer *t, const Instance *inst, const TransferProgressInfo *info) {
        const Context *c = ASSERT_PTR(t->context);
        size_t n = c->n_transfers;

        assert(info);

        size_t i = context_transfer_index(c, t);
        unsigned overall = context_overall_progress(c, i, info->percent);

        log_debug("Transfer %zu/%zu is %u%% complete (%u%% overall).", i+1, n, info->percent, overall);

        _cleanup_free_ char *suffix = transfer_progress_info_format(info);

        (void) draw_progress_barf(
                        info->percent,
                        "%s%s%s %s %s%s",
                        strempty(c->component),
                        c->component ? "/" : "",
                        t->id,
                        glyph(GLYPH_ARROW_RIGHT),
                        inst->metadata.version,
                        strempty(suffix));

        context_notify_phase(c, UPDATE_PHASE_ACQUIRING, t, inst->metadata.version, info);

        return sd_notifyf(/* unset_environment= */ false, "X_SYSUPDATE_PROGRESS=%u\n"
                                              "X_SYSUPDATE_TRANSFERS_LEFT=%zu\n"
                                              "X_SYSUPDATE_TRANSFERS_DONE=%zu\n"
                                              "STATUS=Updating to '%s' (%u%% complete).",
                                              overall, n - i, i, inst->metadata.version, overall);
}

static int context_process_partial_and_pending(Context *c, const char *version);

static int context_acquire(
                Context *c,
                const char *version) {

        UpdateSet *us = NULL;
        int r;

        assert(c);

        if (version) {
                us = context_update_set_by_version(c, version);
                if (!us)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Update '%s' not found.", version);
        } else {
                if (!c->candidate) {
                        log_info("No update needed.");

                        return 0;
                }

                us = c->candidate;
        }

        if (FLAGS_SET(us->flags, UPDATE_INCOMPLETE))
                log_info("Selected update '%s' is already installed, but incomplete. Repairing.", us->version);
        else if (FLAGS_SET(us->flags, UPDATE_PARTIAL)) {
                return log_error_errno(SYNTHETIC_ERRNO(EUCLEAN), "Selected update '%s' is already acquired and partially installed. Vacuum it to try installing again.", us->version);
        } else if (FLAGS_SET(us->flags, UPDATE_PENDING)) {
                log_info("Selected update '%s' is already acquired and pending installation.", us->version);

                return context_process_partial_and_pending(c, version);
        } else if (FLAGS_SET(us->flags, UPDATE_INSTALLED)) {
                log_info("Selected update '%s' is already installed. Skipping update.", us->version);

                return 0;
        }

        if (!FLAGS_SET(us->flags, UPDATE_AVAILABLE))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is not available, refusing.", us->version);
        if (FLAGS_SET(us->flags, UPDATE_OBSOLETE))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is obsolete, refusing.", us->version);
        if (FLAGS_SET(us->flags, UPDATE_TOO_NEW))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is newer than permitted, refusing.", us->version);

        if (!FLAGS_SET(us->flags, UPDATE_NEWEST))
                log_notice("Selected update '%s' is not the newest, proceeding anyway.", us->version);
        if (c->newest_installed && strverscmp_improved(c->newest_installed->version, us->version) > 0)
                log_notice("Selected update '%s' is older than newest installed version, proceeding anyway.", us->version);

        log_info("Selected update '%s' for install.", us->version);

        _cleanup_free_ InstanceMetadata *metadata = new0(InstanceMetadata, c->n_transfers);
        if (!metadata)
                return log_oom();

        /* Compute up the temporary paths before vacuuming so we don't vacuum anything if we fail to compute
         * any paths because of failed validations (e.g. exceeding the gpt partition label size). */
        for (size_t i = 0; i < c->n_transfers; i++) {
                Instance *inst = us->instances[i];
                Transfer *t = c->transfers[i];

                assert(inst);

                r = transfer_compute_temporary_paths(t, inst, metadata + i);
                if (r < 0)
                        return r;
        }

        (void) sd_notifyf(/* unset_environment= */ false,
                          "READY=1\n"
                          "X_SYSUPDATE_VERSION=%s\n"
                          "STATUS=Making room for '%s'.", us->version, us->version);

        context_notify_phase(c, UPDATE_PHASE_VACUUMING, /* t= */ NULL, us->version, /* progress= */ NULL);

        /* Let's make some room. We make sure for each transfer we have one free space to fill. While
         * removing stuff we'll protect the version we are trying to acquire. Why that? Maybe an earlier
         * download succeeded already, in which case we shouldn't remove it just to acquire it again */
        r = context_vacuum(
                        c,
                        /* space= */ 1,
                        /* extra_protected_version= */ us->version,
                        /* manifest_errors_fatal= */ false);
        if (r < 0)
                return r;

        if (c->sync)
                sync();

        (void) sd_notifyf(/* unset_environment= */ false,
                          "STATUS=Updating to '%s'.", us->version);

        /* There should now be one instance picked for each transfer, and the order is the same */
        assert(us->n_instances == c->n_transfers);

        for (size_t i = 0; i < c->n_transfers; i++) {
                Instance *inst = us->instances[i];
                Transfer *t = c->transfers[i];

                assert(inst); /* ditto */

                if (inst->resource == &t->target) { /* a present transfer in an incomplete installation */
                        assert(FLAGS_SET(us->flags, UPDATE_INCOMPLETE));
                        continue;
                }

                context_notify_phase(c, UPDATE_PHASE_ACQUIRING, t, us->version, /* progress= */ NULL);

                r = transfer_acquire_instance(t, inst, metadata + i, context_on_acquire_progress, c);
                clear_progress_bar(/* prefix= */ NULL);
                if (r < 0)
                        return r;
        }

        if (c->sync)
                sync();

        return 1;
}

/* Check to see if we have an update set acquired and pending installation. */
static int context_process_partial_and_pending(
                Context *c,
                const char *version) {

        UpdateSet *us = NULL;
        int r;

        assert(c);

        if (version) {
                us = context_update_set_by_version(c, version);
                if (!us)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Update '%s' not found.", version);
        } else {
                if (!c->candidate) {
                        log_info("No update needed.");

                        return 0;
                }

                us = c->candidate;
        }

        if (FLAGS_SET(us->flags, UPDATE_INCOMPLETE))
                log_info("Selected update '%s' is already installed, but incomplete. Repairing.", us->version);
        else if ((us->flags & (UPDATE_PARTIAL|UPDATE_PENDING|UPDATE_INSTALLED)) == UPDATE_INSTALLED) {
                log_info("Selected update '%s' is already installed. Skipping update.", us->version);

                return 0;
        }

        if (FLAGS_SET(us->flags, UPDATE_PARTIAL))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is only partially downloaded, refusing.", us->version);
        if (!FLAGS_SET(us->flags, UPDATE_PENDING))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is not pending installation, refusing.", us->version);

        if (FLAGS_SET(us->flags, UPDATE_OBSOLETE))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is obsolete, refusing.", us->version);
        if (FLAGS_SET(us->flags, UPDATE_TOO_NEW))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Selected update '%s' is newer than permitted, refusing.", us->version);

        if (!FLAGS_SET(us->flags, UPDATE_NEWEST))
                log_notice("Selected update '%s' is not the newest, proceeding anyway.", us->version);
        if (c->newest_installed && strverscmp_improved(c->newest_installed->version, us->version) > 0)
                log_notice("Selected update '%s' is older than newest installed version, proceeding anyway.", us->version);

        log_info("Selected update '%s' for install.", us->version);

        /* There should now be one instance picked for each transfer, and the order is the same */
        assert(us->n_instances == c->n_transfers);

        for (size_t i = 0; i < c->n_transfers; i++) {
                Instance *inst = us->instances[i];
                Transfer *t = c->transfers[i];

                assert(inst);

                r = transfer_process_partial_and_pending_instance(t, inst);
                if (r < 0)
                        return r;
        }

        return 1;
}

static int notify_subscribers_reply(
                sd_varlink *link,
                sd_json_variant *reply,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        assert(link);

        if (error_id)
                log_warning("Notification subscriber '%s' returned error, ignoring: %s",
                            strna(sd_varlink_get_description(link)), error_id);

        return 0;
}

static int context_notify_subscribers(Context *c, UpdateSet *us) {
        int r;

        assert(c);

        /* Subscribers are only interested in updates of the host, not of some image or directory tree */
        if (c->root)
                return 0;

        /* 'us' is NULL when we are forced to notify even though no update was applied (via
         * SYSTEMD_SYSUPDATE_FORCE_NOTIFY=1). In that case we send neither a version nor a resource list. */

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *resources = NULL;
        if (us)
                for (size_t i = 0; i < c->n_transfers; i++) {
                        Instance *inst = us->instances[i];
                        Transfer *t = c->transfers[i];

                        if (inst->resource == &t->target &&
                            !inst->is_pending)
                                continue;

                        /* Report where the resource was installed *to* (not the source it came from): the
                         * final on-disk path for filesystem targets, the partition device node for partition
                         * targets. */
                        const char *target_path =
                                RESOURCE_IS_FILESYSTEM(t->target.type) ? t->final_path :
                                t->target.type == RESOURCE_PARTITION ? t->partition_info.device :
                                NULL;

                        r = sd_json_variant_append_arraybo(
                                        &resources,
                                        SD_JSON_BUILD_PAIR_STRING("transfer", t->id),
                                        SD_JSON_BUILD_PAIR_CONDITION(!!target_path, "path", SD_JSON_BUILD_STRING(target_path)));
                        if (r < 0)
                                return log_warning_errno(r, "Failed to build sysupdate notify resources list, skipping notification: %m");
                }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *params = NULL;
        r = sd_json_buildo(
                        &params,
                        SD_JSON_BUILD_PAIR_CONDITION(!!c->component, "component", SD_JSON_BUILD_STRING(c->component)),
                        SD_JSON_BUILD_PAIR_CONDITION(!!us, "version", SD_JSON_BUILD_STRING(us ? us->version : NULL)),
                        SD_JSON_BUILD_PAIR_CONDITION(!!resources, "resources", SD_JSON_BUILD_VARIANT(resources)));
        if (r < 0)
                return log_warning_errno(r, "Failed to build sysupdate notify parameters, skipping notification: %m");

        ssize_t n = varlink_execute_directory(
                        VARLINK_DIR_SYSUPDATE_NOTIFY_HOOK,
                        "io.systemd.SysUpdate.Notify.OnCompletedUpdate",
                        params,
                        /* more= */ false,
                        /* timeout_usec= */ 5 * USEC_PER_MINUTE,
                        notify_subscribers_reply,
                        /* userdata= */ NULL);
        if (n < 0)
                log_debug_errno(n, "Failed to dispatch sysupdate notification to %s, ignoring: %m",
                                VARLINK_DIR_SYSUPDATE_NOTIFY_HOOK);
        else if (n > 0)
                log_debug("Dispatched sysupdate notification to %zi subscribers in %s.", n, VARLINK_DIR_SYSUPDATE_NOTIFY_HOOK);

        return 0;
}

static int context_update_manifests(Context *c, UpdateSet *us, size_t n_installed) {
        int ret = 0;

        assert(c);
        assert(us || n_installed == 0);

        /* Brings the manifests in the target directories of all transfers (including disabled ones) up to
         * date. If 'us' is non-NULL, the first 'n_installed' transfers just installed their instance of it.
         * Continues on failure, so that a failure to update one manifest does not prevent the others from
         * being updated. Note that transfers which don't write a manifest are no-ops here, and the manifests
         * are only written if they actually changed. */

        for (size_t i = 0; i < c->n_transfers; i++) {
                Transfer *t = c->transfers[i];
                Instance *inst = i < n_installed ? us->instances[i] : NULL;

                /* Instances that were already installed earlier are picked up like any other installed
                 * instance */
                if (inst && inst->resource == &t->target && !inst->is_pending)
                        inst = NULL;

                RET_GATHER(ret, transfer_update_manifest(t, inst));
        }

        /* Also catch up on the manifests of disabled transfers, whose instances are removed by
         * context_vacuum() */
        FOREACH_ARRAY(tr, c->disabled_transfers, c->n_disabled_transfers)
                RET_GATHER(ret, transfer_update_manifest(*tr, /* added= */ NULL));

        return ret;
}

static int context_install(
                Context *c,
                const char *version,
                UpdateSet **ret_applied) {

        UpdateSet *us = NULL;
        int r;

        assert(c);

        if (version) {
                us = context_update_set_by_version(c, version);
                if (!us)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Update '%s' not found.", version);
        } else {
                if (!c->candidate) {
                        log_info("No update needed.");

                        return 0;
                }

                us = c->candidate;
        }

        (void) sd_notifyf(/* unset_environment=*/ false,
                          "READY=1\n"
                          "X_SYSUPDATE_VERSION=%s\n"
                          "STATUS=Installing '%s'.", us->version, us->version);

        context_notify_phase(c, UPDATE_PHASE_INSTALLING, /* t= */ NULL, us->version, /* progress= */ NULL);

        for (size_t i = 0; i < c->n_transfers; i++) {
                Instance *inst = us->instances[i];
                Transfer *t = c->transfers[i];

                if (inst->resource == &t->target &&
                    !inst->is_pending)
                        continue;

                r = transfer_install_instance(t, inst);
                if (r < 0) {
                        /* Make sure the manifests reflect what we installed so far nonetheless */
                        (void) context_update_manifests(c, us, i);
                        return r;
                }
        }

        /* Update the manifests only once everything else is in place, so that failing to do so does not
         * leave the update half-installed. If that fails, the update is in place nonetheless, hence
         * complete the installation, and propagate the error only at the end. The next run will try to
         * bring the manifests up to date again. */
        int ret = context_update_manifests(c, us, c->n_transfers);

        log_info("%s Successfully installed update '%s'.", glyph(GLYPH_SPARKLES), us->version);

        (void) sd_notifyf(/* unset_environment= */ false,
                          "STATUS=Installed '%s'.", us->version);

        if (ret_applied)
                *ret_applied = us;

        return ret < 0 ? ret : 1;
}

static int context_get_transfers_for_feature(Context *context, const char *feature_id, char ***ret_transfers) {
        int r;

        assert(context);
        assert(feature_id);

        FOREACH_ARRAY(tr, context->transfers, context->n_transfers) {
                Transfer *t = *tr;

                if (!strv_contains(t->features, feature_id) && !strv_contains(t->requisite_features, feature_id))
                        continue;

                r = strv_extend(ret_transfers, t->id);
                if (r < 0)
                        return log_oom();
        }

        FOREACH_ARRAY(tr, context->disabled_transfers, context->n_disabled_transfers) {
                Transfer *t = *tr;

                if (!strv_contains(t->features, feature_id) && !strv_contains(t->requisite_features, feature_id))
                        continue;

                r = strv_extend(ret_transfers, t->id);
                if (r < 0)
                        return log_oom();
        }

        return 0;
}

static JSON_DISPATCH_ENUM_DEFINE(dispatch_target_class, TargetClass, target_class_from_string);

static int dispatch_target_identifier(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        TargetIdentifier *t = ASSERT_PTR(userdata);
        static const sd_json_dispatch_field dispatch[] = {
                { "class", SD_JSON_VARIANT_STRING, dispatch_target_class,   voffsetof(*t, class), SD_JSON_MANDATORY },
                { "name",  SD_JSON_VARIANT_STRING, sd_json_dispatch_string, voffsetof(*t, name),  SD_JSON_NULLABLE  },
                {}
        };
        int r;

        /* For methods where the target is optional, leave the class unset to indicate that it was omitted */
        if (sd_json_variant_is_null(variant)) {
                target_identifier_done(t);
                t->class = _TARGET_CLASS_INVALID;
                return 0;
        }

        r = sd_json_dispatch(variant, dispatch, flags, t);
        if (r < 0)
                return r;

        /* Name is mandatory unless class is `host` */
        if ((t->class == TARGET_HOST) != (!t->name))
                return json_log(variant, flags, SYNTHETIC_ERRNO(ENXIO), "Target name does not match class.");

        if (t->class == TARGET_COMPONENT && !component_name_valid(t->name))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "Component name invalid: %s", t->name);

        return 0;
}

static int verify_polkit(Context *context, sd_varlink *link, const char *action, const char **details) {
        int r;
        Server *s = ASSERT_PTR(sd_varlink_get_userdata(ASSERT_PTR(link)));

        assert(context);

        if (!s->system_bus) {
                r = sd_bus_open_system_with_description(&s->system_bus, "sysupdate-system");
                if (r < 0)
                        return log_error_errno(r, "Failed to get system bus connection: %m");

                r = sd_bus_attach_event(s->system_bus, sd_varlink_get_event(link), SD_EVENT_PRIORITY_NORMAL);
                if (r < 0)
                        return log_error_errno(r, "Failed to attach system bus to event loop: %m");
        }

        return varlink_verify_polkit_async(link,
                        s->system_bus,
                        action,
                        details,
                        &s->polkit_registry);
}

static size_t polkit_details_add_target(const Context *c, const char **details, size_t n) {
        assert(c);
        assert(details);

        /* Appends the polkit detail pairs identifying the target to the NULL terminated details list at
         * position n, and returns the new number of entries. Polkit details cannot contain NULL entries in
         * the middle, hence the optional pairs are added one by one. The caller must reserve space for 3
         * pairs. */

        details[n++] = "class";
        details[n++] = target_class_to_string(c->target_identifier.class);

        if (c->target_identifier.name) {
                details[n++] = "name";
                details[n++] = c->target_identifier.name;
        }

        /* Without a target all components are updated too, let polkit rules distinguish that from an
         * update of the host's default installation only. */
        if (c->component_select == SELECT_ALL) {
                details[n++] = "components";
                details[n++] = "all";
        }

        return n;
}

VERB(verb_list, "list", "[VERSION]\0", VERB_ANY, 2, VERB_DEFAULT,
     "Show installed and available versions");
static int verb_list(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        const char *version;
        int r;

        assert(argc <= 2);
        version = argc >= 2 ? argv[1] : NULL;

        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (context.component_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-all/--component-suggested currently not supported for '%s'.", argv[0]);

        r = context_load_online(
                        &context,
                        PROCESS_IMAGE_READ_ONLY,
                        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS);
        if (r < 0)
                return r;

        if (version)
                return context_show_version(&context, version);
        else if (!sd_json_format_enabled(arg_json_format_flags))
                return context_show_table(&context);
        else {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;
                _cleanup_(target_freep) Target *target = NULL;

                /* We’re just using this to get the versions and appstream URLs, so the class
                 * and name don’t matter, which means we can avoid trying to rebuild them from
                 * the command line context. Arbitrarily choose the host. */
                r = context_build_target(&context, TARGET_HOST, "host", &target);
                if (r < 0)
                        return r;

                r = sd_json_buildo(&json,
                                   SD_JSON_BUILD_PAIR_STRING(target->current_version_is_pending ? "current+pending" : "current", target->current_version),
                                   SD_JSON_BUILD_PAIR_STRV("all", target->all_versions),
                                   SD_JSON_BUILD_PAIR_STRV("appStream", target->appstream_urls));
                if (r < 0)
                        return log_error_errno(r, "Failed to create JSON: %m");

                r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print JSON: %m");

                return 0;
        }
}

static int feature_to_json(Context *context, const Feature *f, sd_json_variant **ret);

VERB(verb_features, "features", "[FEATURE]\0", VERB_ANY, 2, 0,
     "Show optional features");
static int verb_features(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        _cleanup_(table_unrefp) Table *table = NULL;
        const char *feature_id;
        Feature *f;
        int r;

        assert(argc <= 2);
        feature_id = argc >= 2 ? argv[1] : NULL;

        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (context.component_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-all/--component-suggested currently not supported for '%s'.", argv[0]);

        r = context_load_offline(
                        &context,
                        PROCESS_IMAGE_READ_ONLY,
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS);
        if (r < 0)
                return r;

        if (feature_id) {
                _cleanup_strv_free_ char **transfers = NULL;

                f = hashmap_get(context.features, feature_id);
                if (!f)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT),
                                               "Optional feature not found: %s",
                                               feature_id);

                if (sd_json_format_enabled(arg_json_format_flags)) {
                        _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;

                        r = feature_to_json(&context, f, &json);
                        if (r < 0)
                                return r;

                        r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                        if (r < 0)
                                return log_error_errno(r, "Failed to print JSON: %m");

                        return 0;
                }

                table = table_new_vertical();
                if (!table)
                        return log_oom();

                r = context_get_transfers_for_feature(&context, f->id, &transfers);
                if (r < 0)
                        return r;

                r = table_add_many(table,
                                   TABLE_FIELD, "Name",
                                   TABLE_STRING, f->id,
                                   TABLE_FIELD, "Enabled",
                                   TABLE_BOOLEAN, f->enabled);
                if (r < 0)
                        return table_log_add_error(r);

                r = feature_is_suggested(f);
                if (r < 0) {
                        errno = -r; /* Let's make %m below show this error */
                        _cleanup_free_ char *k = asprintf_safe("error (%m)");
                        r = table_add_many(table,
                                           TABLE_FIELD, "Suggested",
                                           TABLE_STRING, k);
                } else
                        r = table_add_many(table,
                                           TABLE_FIELD, "Suggested",
                                           TABLE_BOOLEAN, r);
                if (r < 0)
                        return table_log_add_error(r);

                if (f->description) {
                        r = table_add_many(table, TABLE_FIELD, "Description", TABLE_STRING, f->description);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                if (!strv_isempty(f->documentation)) {
                        r = table_add_many(table,
                                           TABLE_FIELD, "Documentation",
                                           TABLE_STRV_WRAPPED, f->documentation);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                if (f->appstream) {
                        r = table_add_many(table,
                                           TABLE_FIELD, "AppStream",
                                           TABLE_STRING, f->appstream,
                                           TABLE_SET_URL, f->appstream);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                if (!strv_isempty(transfers)) {
                        r = table_add_many(table, TABLE_FIELD, "Transfers", TABLE_STRV_WRAPPED, transfers);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                return table_print_with_pager(table, arg_json_format_flags, arg_pager_flags, arg_legend);
        } else if (FLAGS_SET(arg_json_format_flags, SD_JSON_FORMAT_OFF)) {
                table = table_new("enabled", "suggested", "feature", "description", "documentation");
                if (!table)
                        return log_oom();

                table_set_ersatz_string(table, TABLE_ERSATZ_DASH);

                HASHMAP_FOREACH(f, context.features) {
                        r = table_add_many(table,
                                           TABLE_BOOLEAN_CHECKMARK, f->enabled,
                                           TABLE_SET_COLOR, ansi_highlight_green_red(f->enabled));
                        if (r < 0)
                                return table_log_add_error(r);

                        r = feature_is_suggested(f);
                        if (r < 0)
                                r = table_add_many(table, TABLE_EMPTY);
                        else
                                r = table_add_many(table, TABLE_BOOLEAN_CHECKMARK, r);
                        if (r < 0)
                                return table_log_add_error(r);

                        r = table_add_many(table,
                                           TABLE_STRING, f->id,
                                           TABLE_STRING, f->description,
                                           TABLE_STRV_WRAPPED, f->documentation);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                r = table_print_with_pager(table, arg_json_format_flags, arg_pager_flags, arg_legend);
                if (r < 0)
                        return r;

                if (arg_legend) {
                        if (table_isempty(table))
                                log_info("No features.");
                        else
                                printf("\n%zu features listed.\n", table_get_rows(table) - 1);
                }
        } else {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;
                _cleanup_strv_free_ char **features = NULL;

                HASHMAP_FOREACH(f, context.features) {
                        r = strv_extend(&features, f->id);
                        if (r < 0)
                                return log_oom();
                }

                r = sd_json_buildo(&json, SD_JSON_BUILD_PAIR_STRV("features", features));
                if (r < 0)
                        return log_error_errno(r, "Failed to create JSON: %m");

                r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print JSON: %m");
        }

        return 0;
}

static int make_dropin_dir(Context *c, char **ret) {
        _cleanup_free_ char *dir = NULL;

        assert(c);
        assert(ret);

        /* Returns the (writable) directory where feature definitions live, so that we can drop our
         * 'Enabled=' override right next to them. This mirrors the directory logic in
         * context_read_definitions(), but settles on a single writable location below /etc. */

        if (c->definitions)
                dir = strdup(c->definitions); /* --root= is not supported for this for now */
        else if (c->component) {
                _cleanup_free_ char *n = strjoin("sysupdate.", c->component, ".d");
                if (!n)
                        return log_oom();

                dir = path_join(SYSCONF_DIR, n);
        } else
                dir = strdup(SYSCONF_DIR "/sysupdate.d");
        if (!dir)
                return log_oom();

        *ret = TAKE_PTR(dir);
        return 0;
}

static const char *context_component_display(const Context *c) {
        assert(c);

        return c->component ?: "<default>";
}

static int write_enablement_dropin(
                const Context *c,
                const char *dir,
                const char *filename,
                const char *section,
                const char *verb,
                bool enable) {

        _cleanup_free_ char *path = NULL, *name = NULL;
        int r;

        r = drop_in_file(dir, filename, 50, "systemd-sysupdate-enabled", /* ret_unit_dir= */ NULL, &path);
        if (r < 0)
                return r;

        _cleanup_close_ int pfd = chase_and_open_parent_at(c->root_fd, c->root_fd, path, CHASE_MKDIR_0755|CHASE_NOFOLLOW, &name);
        if (pfd < 0)
                return pfd;

        return write_string_filef_at(pfd, name, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC|WRITE_STRING_FILE_LABEL,
                                     "# Generated via 'systemd-sysupdate %s'\n\n[%s]\nEnabled=%s\n",
                                     verb, section, yes_no(enable));
}

static int context_enable_feature(
                Context *c,
                const char *argv0,
                bool enable,
                char **features) {

        int r;

        assert(c);
        assert(argv0);

        _cleanup_free_ char **l = NULL;
        switch (c->feature_select) {

        case SELECT_EXPLICIT:
                break;

        case SELECT_ALL: {
                assert(!features);

                Feature *f;
                HASHMAP_FOREACH(f, c->features)
                        if (strv_push(&l, f->id) < 0)
                                return log_oom();

                features = l;
                break;
        }

        case SELECT_SUGGESTED: {
                assert(!features);

                Feature *f;
                HASHMAP_FOREACH(f, c->features) {
                        r = feature_is_suggested(f);
                        if (r < 0) {
                                log_warning_errno(r, "Failed to determine if feature '%s' of component '%s' is suggested, skipping: %m", f->id, context_component_display(c));
                                continue;
                        }
                        if (r == 0) {
                                log_debug("Feature '%s' of component '%s' is not suggested, skipping.", f->id, context_component_display(c));
                                continue;
                        }

                        log_info("%s feature '%s' of component '%s'.", enable ? "Enabling" : "Disabling", f->id, context_component_display(c));

                        if (strv_push(&l, f->id) < 0)
                                return log_oom();
                }

                features = l;
                break;
        }

        default:
                assert_not_reached();
        }

        if (strv_isempty(features)) {
                log_debug("No features selected.");
                return 0;
        }

        if (c->component_provider)
                return log_error_errno(SYNTHETIC_ERRNO(EROFS),
                                       "Component '%s' is provided by '%s', cannot change the enablement state of its features from the file system.",
                                       c->component, c->component_provider);

        _cleanup_free_ char *dropin_dir = NULL;
        r = make_dropin_dir(c, &dropin_dir);
        if (r < 0)
                return r;

        int ret = 0;
        STRV_FOREACH(name, features) {
                if (!hashmap_contains(c->features, *name)) {
                        RET_GATHER(ret, log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Optional feature not found in component '%s': %s", context_component_display(c), *name));
                        continue;
                }

                _cleanup_free_ char *fname = strjoin(*name, ".feature");
                if (!fname)
                        return log_oom();

                /* We assume that no sysadmin will name their config 50-systemd-sysupdate-enabled.conf */
                r = write_enablement_dropin(c, dropin_dir, fname, "Feature", argv0, enable);
                if (r < 0) {
                        RET_GATHER(ret, log_error_errno(r, "Failed to write drop-in for feature '%s': %m", *name));
                        continue;
                }

                log_info("Feature '%s' %s.", *name, enabled_disabled(enable));
        }

        return ret;
}

VERB(verb_enable_feature, "enable-feature", "FEATURE…\0", 1, VERB_ANY, 0,
     "Enable optional feature");
VERB(verb_enable_feature, "disable-feature", "FEATURE…\0", 1, VERB_ANY, 0,
     "Disable optional feature");
static int verb_enable_feature(int argc, char *argv[], uintptr_t _data, void *userdata) {
        bool enable = streq(argv[0], "enable-feature");
        int r;

        _cleanup_(context_done) Context context = CONTEXT_NULL;
        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (!IN_SET(context.component_select, SELECT_EXPLICIT, SELECT_ALL))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--component-suggested is not supported for '%s'.", argv[0]);
        if (context.definitions)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "The --definitions= switch may not be combined with '%s'.", argv[0]);

        char **features;
        if (argc > 1 && context.feature_select == SELECT_EXPLICIT) {
                features = strv_skip(argv, 1);

                STRV_FOREACH(name, features)
                        if (!feature_name_valid(*name))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Feature name invalid: %s", *name);

        } else if (argc <= 1 && context.feature_select != SELECT_EXPLICIT)
                features = NULL;
        else
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Either specify features as positional parameter or via --feature-all/--feature-suggested, not both.");

        r = context_load_offline(
                        &context,
                        /* process_image_flags= */ 0,
                        /* read_definitions_flags= */ 0);
        if (r < 0)
                return r;

        switch (context.component_select) {

        case SELECT_EXPLICIT:
                return context_enable_feature(&context, argv[0], enable, features);

        case SELECT_ALL: {
                _cleanup_strv_free_ char **component_names = NULL;
                bool has_default_component;
                r = context_list_components(&context, &component_names, &has_default_component);
                if (r < 0)
                        return r;

                if (strv_isempty(component_names) && !has_default_component) {
                        log_debug("No components selected.");
                        return 0;
                }

                int ret = 0;
                if (has_default_component)
                        RET_GATHER(ret, context_enable_feature(&context, argv[0], enable, features));

                STRV_FOREACH(name, component_names) {
                        _cleanup_(context_done) Context cc = CONTEXT_NULL;

                        r = context_from_base_with_component(&context, *name, &cc);
                        if (r < 0) {
                                RET_GATHER(ret, r);
                                continue;
                        }

                        r = context_load_offline(
                                        &cc,
                                        /* process_image_flags= */ 0,
                                        /* read_definitions_flags= */ 0);
                        if (r < 0) {
                                RET_GATHER(ret, r);
                                continue;
                        }

                        if (cc.component_provider) {
                                log_notice("Component '%s' is provided by '%s', skipping since the enablement state of its features cannot be changed from the file system.",
                                           *name, cc.component_provider);
                                continue;
                        }

                        RET_GATHER(ret, context_enable_feature(&cc, argv[0], enable, features));
                }

                return ret;
        }

        default:
                assert_not_reached();
        }
}

static int feature_to_json(Context *context, const Feature *f, sd_json_variant **ret) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_strv_free_ char **transfers = NULL;
        int suggested;
        int r;

        assert(context);
        assert(f);
        assert(ret);

        r = context_get_transfers_for_feature(context, f->id, &transfers);
        if (r < 0)
                return r;

        suggested = feature_is_suggested(f);
        if (suggested < 0)
                log_debug_errno(suggested,
                                "Failed to determine whether feature '%s' is suggested, omitting field: %m",
                                f->id);

        /* FIXME: Long term we’d like to support an array of AppStream URLs, but currently the D-Bus interface
         * doesn’t support that and neither do the internals of sysupdate. So just expose 0 or 1 URLs for now. */

        r = sd_json_variant_merge_objectbo(
                        &v,
                        SD_JSON_BUILD_PAIR_STRING("id", f->id),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("description", f->description),
                        JSON_BUILD_PAIR_STRV_NON_EMPTY("documentation", f->documentation),
                        JSON_BUILD_PAIR_STRV_NON_EMPTY("appStream", STRV_MAKE(f->appstream)),
                        SD_JSON_BUILD_PAIR_BOOLEAN("enabled", f->enabled),
                        SD_JSON_BUILD_PAIR_CONDITION(suggested >= 0, "suggested", SD_JSON_BUILD_BOOLEAN(suggested > 0)),
                        JSON_BUILD_PAIR_STRV_NON_EMPTY("transfers", transfers));
        if (r < 0)
                return log_oom();

        *ret = TAKE_PTR(v);
        return 1;
}

static int vl_method_list_features(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        Feature *f;
        int r;

        assert(link);

        static const sd_json_dispatch_field dispatch_table[] = {
                { "target", SD_JSON_VARIANT_OBJECT, dispatch_target_identifier, voffsetof(context, target_identifier), SD_JSON_MANDATORY },
                {},
        };

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &context);
        if (r != 0)
                return r;

        /* Listing features doesn’t require a polkit check */

        if (secure_getenv_bool("SYSTEMD_SYSUPDATE_NO_VERIFY") > 0)
                context.verify = 0;

        /* ListFeatures is always offline */
        context.offline = true;

        r = context_load_offline_from_target(
                        &context,
                        PROCESS_IMAGE_READ_ONLY,
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS);
        if (r == -ESRCH)
                return sd_varlink_error(link, "io.systemd.SysUpdate.NoSuchTarget", /* parameters= */ NULL);
        if (r < 0)
                return r;

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *l = NULL;

        HASHMAP_FOREACH(f, context.features) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

                r = feature_to_json(&context, f, &v);
                if (r < 0)
                        return r;

                r = sd_json_variant_append_array(&l, v);
                if (r < 0)
                        return r;
        }

        if (!l) {
                r = sd_json_variant_new_array(&l, /* array= */ NULL, 0);
                if (r < 0)
                        return r;
        }

        return sd_varlink_replybo(link,
                        SD_JSON_BUILD_PAIR_VARIANT("features", l));
}

typedef struct ComponentAvailable {
        char *component;   /* NULL for the default, component-less installation */
        char *available;   /* NULL if no new version is available */
} ComponentAvailable;

static void component_available_array_free(ComponentAvailable *array, size_t n) {
        FOREACH_ARRAY(i, array, n) {
                free(i->component);
                free(i->available);
        }

        free(array);
}

static int component_available_to_json(const ComponentAvailable *ca, sd_json_variant **ret) {
        assert(ca);
        assert(ret);

        return sd_json_buildo(
                        ret,
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("component", ca->component),
                        SD_JSON_BUILD_PAIR_STRING("available", ca->available)); /* NULL → null */
}

static int component_available_array_add(
                ComponentAvailable **array,
                size_t *n,
                const char *component,
                const UpdateSet *candidate) {

        assert(array);
        assert(n);

        _cleanup_free_ char *cn = NULL, *cv = NULL;
        if (strdup_to(&cn, component) < 0 ||
            strdup_to(&cv, candidate ? candidate->version : NULL) < 0)
                return log_oom();

        if (!GREEDY_REALLOC(*array, *n + 1))
                return log_oom();

        (*array)[(*n)++] = (ComponentAvailable) {
                .component = TAKE_PTR(cn),
                .available = TAKE_PTR(cv),
        };

        return 0;
}

static int context_check_new_all(
                Context *c,
                ComponentAvailable **ret_components,
                size_t *ret_n_components) {

        int r;

        assert(c);
        assert(c->component_select == SELECT_ALL);
        assert(ret_components);
        assert(ret_n_components);

        /* Checks for a new version of the default, component-less installation (if there is one) and of
         * every enabled component. Returns an array with one entry for each of them, in this order, with the
         * new version available, or NULL if there is none. If checking an individual component fails, this
         * is logged, and the other components are still checked. In that case the array is returned
         * nonetheless (without an entry for the failed components), along with the first such error. */

        ComponentAvailable *components = NULL;
        size_t n_components = 0;
        CLEANUP_ARRAY(components, n_components, component_available_array_free);
        int ret = 0;

        /* Check the default installation first. This also ensures the image (if any) is mounted and
         * c->root is set, so that we enumerate the components inside the image rather than on the
         * host. A missing default installation (ESRCH) is not an error in this mode. */
        r = context_load_online(
                        c,
                        PROCESS_IMAGE_READ_ONLY,
                        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS);
        if (r < 0 && r != -ESRCH)
                return r;
        if (r >= 0) {
                r = component_available_array_add(&components, &n_components, /* component= */ NULL, c->candidate);
                if (r < 0)
                        return r;
        }

        _cleanup_strv_free_ char **component_names = NULL;
        r = context_list_components(c, &component_names, /* ret_has_default_component= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate components: %m");

        STRV_FOREACH(name, component_names) {
                _cleanup_(context_done) Context cc = CONTEXT_NULL;

                r = context_from_base_with_component(c, *name, &cc);
                if (r < 0)
                        return r;

                r = context_load_online(
                                &cc,
                                PROCESS_IMAGE_READ_ONLY,
                                READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                                READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS|
                                READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT);
                if (IN_SET(r, -EHOSTDOWN, -ESRCH)) { /* Component disabled or without transfers → skip it */
                        log_debug_errno(r, "Skipping component '%s': %m", *name);
                        continue;
                }
                if (r < 0) {
                        RET_GATHER(ret, log_warning_errno(r, "Failed to check component '%s' for new versions, continuing with next component: %m", *name));
                        continue;
                }

                r = component_available_array_add(&components, &n_components, *name, cc.candidate);
                if (r < 0)
                        return r;
        }

        *ret_components = TAKE_PTR(components);
        *ret_n_components = TAKE_GENERIC(n_components, size_t, 0);
        return ret;
}

VERB_NOARG(verb_check_new, "check-new",
           "Check if there's a new version available");
static int verb_check_new(int argc, char *argv[], uintptr_t _data, void *userdata) {
        int r;

        assert(argc <= 1);

        _cleanup_(context_done) Context context = CONTEXT_NULL;
        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (!IN_SET(context.component_select, SELECT_EXPLICIT, SELECT_ALL))
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-suggested currently not supported for '%s'.", argv[0]);

        if (context.component_select == SELECT_ALL) {
                ComponentAvailable *components = NULL;
                size_t n_components = 0;
                CLEANUP_ARRAY(components, n_components, component_available_array_free);

                /* If only some components could be checked, show them, but fail in the end nonetheless */
                int ret = context_check_new_all(&context, &components, &n_components);
                if (ret < 0 && n_components == 0)
                        return ret;

                bool any = false;
                FOREACH_ARRAY(i, components, n_components)
                        if (i->available) {
                                any = true;
                                break;
                        }

                if (!sd_json_format_enabled(arg_json_format_flags)) {
                        if (n_components == 0) {
                                log_info("No components defined.");
                                return EXIT_FAILURE;
                        }

                        _cleanup_(table_unrefp) Table *t = table_new("component", "available");
                        if (!t)
                                return log_oom();

                        table_set_ersatz_string(t, TABLE_ERSATZ_DASH);

                        FOREACH_ARRAY(i, components, n_components) {
                                r = table_add_many(
                                                t,
                                                TABLE_STRING, i->component ?: "<default>",
                                                TABLE_SET_COLOR, i->component ? NULL : ansi_highlight(),
                                                TABLE_STRING, i->available);
                                if (r < 0)
                                        return table_log_add_error(r);
                        }

                        r = table_print_with_pager(t, arg_json_format_flags, arg_pager_flags, arg_legend);
                        if (r < 0)
                                return r;
                } else {
                        _cleanup_(sd_json_variant_unrefp) sd_json_variant *array = NULL;

                        r = sd_json_variant_new_array(&array, /* array= */ NULL, 0);
                        if (r < 0)
                                return log_oom();

                        FOREACH_ARRAY(i, components, n_components) {
                                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

                                r = component_available_to_json(i, &v);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to create JSON: %m");

                                r = sd_json_variant_append_array(&array, v);
                                if (r < 0)
                                        return log_oom();
                        }

                        r = sd_json_variant_dump(array, arg_json_format_flags, stdout, /* prefix= */ NULL);
                        if (r < 0)
                                return log_error_errno(r, "Failed to print JSON: %m");
                }

                if (ret < 0)
                        return ret;

                /* As in the single component case, return success only if there's a new version available */
                return any ? EXIT_SUCCESS : EXIT_FAILURE;
        }

        r = context_load_online(
                        &context,
                        PROCESS_IMAGE_READ_ONLY,
                        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS);
        if (r < 0)
                return r;

        if (!sd_json_format_enabled(arg_json_format_flags)) {
                if (!context.candidate) {
                        log_debug("No candidate found.");
                        return EXIT_FAILURE;
                }

                puts(context.candidate->version);
        } else {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;

                if (context.candidate)
                        r = sd_json_buildo(&json, SD_JSON_BUILD_PAIR_STRING("available", context.candidate->version));
                else
                        r = sd_json_buildo(&json, SD_JSON_BUILD_PAIR_NULL("available"));
                if (r < 0)
                        return log_error_errno(r, "Failed to create JSON: %m");

                r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print JSON: %m");

                if (!context.candidate)
                        return EXIT_FAILURE;
        }

        return EXIT_SUCCESS;
}

static int vl_method_check_new(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        int r;

        assert(link);

        static const sd_json_dispatch_field dispatch_table[] = {
                { "target", SD_JSON_VARIANT_OBJECT, dispatch_target_identifier, voffsetof(context, target_identifier), SD_JSON_NULLABLE },
                VARLINK_DISPATCH_POLKIT_FIELD,
                {},
        };

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &context);
        if (r != 0)
                return r;

        /* If no target is specified, check the host's default installation and all of its enabled
         * components, and send one reply for each. */
        if (context.target_identifier.class < 0) {
                if (!FLAGS_SET(flags, SD_VARLINK_METHOD_MORE))
                        return sd_varlink_error(link, SD_VARLINK_ERROR_EXPECTED_MORE, /* parameters= */ NULL);

                context.target_identifier.class = TARGET_HOST;
                context.component_select = SELECT_ALL;
        }

        r = verify_polkit(&context, link, "org.freedesktop.sysupdate1.check",
                        (const char**) STRV_MAKE(
                                        "class", target_class_to_string(context.target_identifier.class),
                                        "offline", "0",
                                        context.target_identifier.name ? "name" : NULL, context.target_identifier.name));
        if (r <= 0)
                return r;

        if (secure_getenv_bool("SYSTEMD_SYSUPDATE_NO_VERIFY") > 0)
                context.verify = 0;

        /* CheckNew is always online */
        context.offline = false;

        if (context.component_select == SELECT_ALL) {
                ComponentAvailable *components = NULL;
                size_t n_components = 0;
                CLEANUP_ARRAY(components, n_components, component_available_array_free);

                r = context_load_paths_from_target(&context);
                if (r < 0)
                        return r;

                /* If only some components could be checked, reply for them, and return the error afterwards */
                int ret = context_check_new_all(&context, &components, &n_components);
                if (ret < 0 && n_components == 0)
                        return ret;

                /* Send one reply for each component we checked, including those without a new version, so
                 * that the client sees the full list. If there's nothing to check at all, return an error
                 * rather than an empty reply, since the latter would be indistinguishable from the reply for
                 * the default installation without a new version available. */
                r = sd_varlink_set_sentinel(link, "io.systemd.SysUpdate.NoSuchTarget");
                if (r < 0)
                        return r;

                FOREACH_ARRAY(i, components, n_components) {
                        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

                        r = component_available_to_json(i, &v);
                        if (r < 0)
                                return r;

                        r = sd_varlink_reply(link, v);
                        if (r < 0)
                                return r;
                }

                return ret;
        }

        r = context_load_online_from_target(
                        &context,
                        PROCESS_IMAGE_READ_ONLY,
                        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT);
        if (r == -ESRCH)
                return sd_varlink_error(link, "io.systemd.SysUpdate.NoSuchTarget", /* parameters= */ NULL);
        if (r == -EHOSTDOWN)
                return sd_varlink_error(link, "io.systemd.SysUpdate.ComponentDisabled", /* parameters= */ NULL);
        if (r < 0)
                return r;

        if (context.candidate)
                r = sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_STRING("available", context.candidate->version));
        else
                r = sd_varlink_error(link, "io.systemd.SysUpdate.NoUpdateNeeded", /* parameters= */ NULL);
        if (r < 0)
                return r;

        return 0;
}

typedef enum UpdateActionFlags {
        UPDATE_ACTION_ACQUIRE = 1 << 0,
        UPDATE_ACTION_INSTALL = 1 << 1,
        _UPDATE_ACTION_INVALID = -EINVAL,
} UpdateActionFlags;

/* UpdateActionFlags is a bit mask, and the values of bit masks are generally not dense, hence we do not
 * use a string table here, but map them manually. These functions work just like the ones generated for
 * string tables though, and hence can be used with JSON_DISPATCH_ENUM_DEFINE(). */
static const char* update_action_to_string(UpdateActionFlags a) {
        if (a == (UPDATE_ACTION_ACQUIRE|UPDATE_ACTION_INSTALL))
                return "update";
        if (a == UPDATE_ACTION_ACQUIRE)
                return "acquire";
        if (a == UPDATE_ACTION_INSTALL)
                return "install";

        return NULL;
}

static UpdateActionFlags update_action_from_string(const char *s) {
        if (streq_ptr(s, "update"))
                return UPDATE_ACTION_ACQUIRE|UPDATE_ACTION_INSTALL;
        if (streq_ptr(s, "acquire"))
                return UPDATE_ACTION_ACQUIRE;
        if (streq_ptr(s, "install"))
                return UPDATE_ACTION_INSTALL;

        return _UPDATE_ACTION_INVALID;
}

#define SYSUPDATE_LOCK_DIRECTORY "/run/systemd/sysupdate/lock"

static int context_lock_component(Context *c, LockFile *ret) {
        int r;

        assert(c);
        assert(ret);

        /* Takes a lock on the component (or the default, component-less installation) we are about to
         * update, so that concurrent updates of the same component (e.g. from the update timer and from an
         * interactive invocation) are serialized. The lock is to be kept as long as the update runs, and
         * released with release_lock_file(), which also removes the lock file again. Returns 0 without
         * taking a lock if we do not operate on the host, as we have no place to put the lock then. */

        if (c->root || c->image) {
                *ret = LOCK_FILE_INIT;
                return 0;
        }

        _cleanup_free_ char *fn = c->component ? strjoin("component-", c->component) : strdup("default");
        if (!fn)
                return log_oom();

        /* Open the lock directory, creating it (and its parents) if needed */
        _cleanup_close_ int dfd = chase_and_open(SYSUPDATE_LOCK_DIRECTORY, /* root= */ NULL, CHASE_MKDIR_0755, O_DIRECTORY|O_CREAT, /* ret_path= */ NULL);
        if (dfd < 0)
                return log_error_errno(dfd, "Failed to open '%s': %m", SYSUPDATE_LOCK_DIRECTORY);

        r = make_lock_file_at(dfd, fn, LOCK_EX|LOCK_NB, ret);
        if (r == -EBUSY) {
                if (c->component)
                        log_info("Component '%s' is currently being updated by another process, waiting.", c->component);
                else
                        log_info("Default installation is currently being updated by another process, waiting.");

                /* Let the client know why nothing is happening, then wait for the lock. Also signal
                 * readiness to sysupdated, which replies to the D-Bus method call only once we did so, and
                 * hence would otherwise let it time out while we wait. */
                (void) sd_notify(/* unset_environment= */ false,
                                 "READY=1\n"
                                 "STATUS=Waiting for another update to finish.");

                context_notify_phase(c, UPDATE_PHASE_WAITING_FOR_LOCK, /* t= */ NULL, /* version= */ NULL, /* progress= */ NULL);

                r = make_lock_file_at(dfd, fn, LOCK_EX, ret);
        }
        if (r < 0)
                return log_error_errno(r, "Failed to lock '%s/%s': %m", SYSUPDATE_LOCK_DIRECTORY, fn);

        return 1;
}

static int context_update(
                Context *c,
                const char *version,
                const char *booted_version,
                UpdateActionFlags action_flags,
                bool *installed,
                bool *reboot_needed) {

        UpdateSet *applied = NULL;
        bool updated = false;
        int r, ret = 0;

        assert(c);
        assert(installed);

        /* Sets *installed to true if an update was installed, even if a later step (e.g. the installdb
         * cleanup) failed. Doesn't reboot on its own, but sets *reboot_needed (if non-NULL) to true if a
         * booted version is specified and the installed version warrants a reboot. It never resets
         * *installed or *reboot_needed to false, so that they can be accumulated over multiple calls.
         *
         * Returns -ESRCH if no transfers are defined for the selected target or component (after still
         * doing the installdb cleanup; not for the default component with --component-all), -EHOSTDOWN
         * if the component is disabled, and -ENOENT if the specified version is not found. */

        _cleanup_(release_lock_file) LockFile lock = LOCK_FILE_INIT;
        r = context_lock_component(c, &lock);
        if (r < 0)
                return r;

        context_notify_phase(c, UPDATE_PHASE_PREPARING, /* t= */ NULL, version, /* progress= */ NULL);

        r = context_load_online(
                        c,
                        /* process_image_flags= */ 0,
                        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT);
        if (r < 0) {
                if (!c->missing_transfers)
                        return r;

                /* Only a completed lookup may declare previously installed resources orphaned. The
                 * default component is optional with --component-all. */
                assert(r == -ESRCH);
                if (c->component_select != SELECT_ALL)
                        ret = r;
        } else {
                if (FLAGS_SET(action_flags, UPDATE_ACTION_ACQUIRE))
                        r = context_acquire(c, version);
                else
                        r = context_process_partial_and_pending(c, version);
                if (r < 0) {
                        /* context_acquire() might have removed instances before failing, without bringing
                         * the manifests up to date (see context_vacuum()), hence catch up on them now. The
                         * failure is what we report though, failures to update manifests are logged. */
                        (void) context_update_manifests(c, /* us= */ NULL, /* n_installed= */ 0);
                        return r;
                }

                if (FLAGS_SET(action_flags, UPDATE_ACTION_INSTALL) && r > 0) { /* installation of update indicated */
                        r = context_install(c, version, &applied);
                        if (applied) /* Might be set even on failure, if only the manifests couldn't be updated */
                                updated = *installed = true;
                        if (r < 0) {
                                if (!applied)
                                        return r;

                                RET_GATHER(ret, r);
                        }
                }

                /* If we didn't install anything (including if we only acquired), bring the manifests up to
                 * date nonetheless, since context_acquire() might have removed instances, and an earlier run
                 * might have failed to update them */
                if (!applied)
                        RET_GATHER(ret, context_update_manifests(c, /* us= */ NULL, /* n_installed= */ 0));

                if (updated) {
                        context_notify_phase(c, UPDATE_PHASE_NOTIFYING, /* t= */ NULL, applied->version, /* progress= */ NULL);
                        (void) context_notify_subscribers(c, applied);
                }

                /* context_install() sets 'applied' only if it actually applied an update. If nothing was
                 * applied but SYSTEMD_SYSUPDATE_FORCE_NOTIFY=1 is set, still notify subscribers (without a
                 * resource list), so e.g. a kernel/policy refresh can be triggered unconditionally. */
                if (FLAGS_SET(action_flags, UPDATE_ACTION_INSTALL) && !updated &&
                    secure_getenv_bool_default("SYSTEMD_SYSUPDATE_FORCE_NOTIFY", /* default_value= */ false)) {
                        context_notify_phase(c, UPDATE_PHASE_NOTIFYING, /* t= */ NULL, /* version= */ NULL, /* progress= */ NULL);
                        (void) context_notify_subscribers(c, /* us= */ NULL);
                }
        }

        if (c->cleanup > 0) {
                RET_GATHER(ret, installdb_cleanup_component(c));

                /* The cleanup might have removed files listed in manifests, hence catch up */
                RET_GATHER(ret, context_update_manifests(c, /* us= */ NULL, /* n_installed= */ 0));
        }

        if (updated && booted_version) {
                /* We installed something, yay */

                assert(applied);

                if (strverscmp_improved(applied->version, booted_version) > 0) {
                        log_notice("Newly installed version is newer than booted version, reboot needed.");
                        if (reboot_needed)
                                *reboot_needed = true;
                } else if (strverscmp_improved(applied->version, booted_version) == 0 &&
                           FLAGS_SET(applied->flags, UPDATE_INCOMPLETE)) {
                        log_notice("Currently booted version was incomplete and has been repaired, reboot needed.");
                        if (reboot_needed)
                                *reboot_needed = true;
                } else
                        log_info("Booted version is newer or identical to newly installed version, no reboot needed.");
        }

        return ret;
}

static int context_update_iteration(
                Context *context,
                const char *version,
                const char *booted_version,
                UpdateActionFlags action_flags,
                bool *installed,
                bool *reboot_needed,
                int *error) {

        int r;

        assert(context);
        assert(installed);
        assert(error);

        /* Runs a single update iteration on the selected component(s). Returns 0 on success, < 0 on a
         * failure that shall abort the update logic. Sets *installed to true if anything was installed, even
         * on failure, since something might have been installed before something else failed. Failures of
         * individual components with FailureAction=continue are not returned, but merged into *error, so
         * that the caller can return them at the very end. */

        switch (context->component_select) {

        case SELECT_EXPLICIT:
                return context_update(context, version, booted_version, action_flags, installed, reboot_needed);

        case SELECT_ALL: {
                /* Update the default, component-less installation first (if any). Running it before the
                 * enumeration below also ensures the image (if any) is mounted and context->root is set, so
                 * that we enumerate the components inside the image rather than on the host. A missing
                 * default installation (ESRCH) is not an error in this mode. */
                r = context_update(context, version, booted_version, action_flags, installed, reboot_needed);
                if (r < 0) {
                        if (!wildcard_fd_is_valid(context->root_fd))
                                return r; /* No target in which to enumerate the remaining components. */
                        RET_GATHER(*error, r);
                }

                _cleanup_strv_free_ char **component_names = NULL;
                r = context_list_components(context, &component_names, /* ret_has_default_component= */ NULL);
                if (r < 0)
                        return r;

                STRV_FOREACH(name, component_names) {
                        _cleanup_(context_done) Context cc = CONTEXT_NULL;

                        r = context_from_base_with_component(context, *name, &cc);
                        if (r < 0) {
                                RET_GATHER(*error, r);
                                continue;
                        }

                        /* The booted version refers to the default installation only, hence don't pass it
                         * for components. */
                        bool component_installed = false;
                        r = context_update(&cc, version, /* booted_version= */ NULL, action_flags, &component_installed, reboot_needed);
                        if (component_installed)
                                *installed = true;
                        if (r == -EHOSTDOWN) /* Component disabled → skip it in the "all" case. */
                                continue;
                        if (r < 0) {
                                /* context_update() already logged about the failure */
                                if (cc.component_info.failure_action == COMPONENT_FAILURE_FAIL)
                                        return log_debug_errno(r, "Failed to update component '%s', aborting: %m", *name);

                                log_debug_errno(r, "Failed to update component '%s', continuing with next component: %m", *name);
                                RET_GATHER(*error, r);
                        }
                        if (component_installed) {
                                if (cc.component_info.success_action == COMPONENT_SUCCESS_RESTART) {
                                        /* The component asked us to start from the beginning after it
                                         * has been updated successfully, for example because it makes
                                         * new transfer files available. Hence, finish this iteration
                                         * early, and skip the remaining components. */
                                        log_info("Component '%s' updated successfully, finishing update iteration early.", *name);
                                        break;
                                }
                        }
                }

                return 0;
        }

        default:
                assert_not_reached();
        }
}

static int context_update_loop(
                Context *context,
                const char *version,
                const char *booted_version,
                UpdateActionFlags action_flags,
                unsigned loop,
                bool *installed,
                bool *reboot_needed) {

        int r, ret = 0;

        assert(context);
        assert(loop >= 1);

        /* Runs up to 'loop' update iterations, until a stable state is reached. Doesn't reboot on its own,
         * but returns whether a reboot is needed, if the booted version is specified. Note that
         * *installed and *reboot_needed (if non-NULL) are only ever set to true, never reset to false, hence
         * they must be initialized by the caller. They are updated even on failure, since an update might
         * have been installed before something else failed. */

        for (unsigned iteration = 1;; iteration++) {
                _cleanup_(context_done) Context copy = CONTEXT_NULL;
                Context *c;

                if (iteration == 1)
                        /* The first iteration operates on the original context, so that the image (if any)
                         * is mounted there, and remains mounted for all later iterations. */
                        c = context;
                else {
                        /* Start from scratch in later iterations, so that we pick up any new or changed
                         * definitions (and components) the previous iteration installed. */
                        r = context_from_base(context, &copy);
                        if (r < 0) {
                                RET_GATHER(ret, r);
                                break;
                        }

                        c = &copy;
                }

                if (loop > 1)
                        log_debug("Starting update iteration %u of at most %u.", iteration, loop);

                c->iteration = iteration;

                bool iteration_installed = false;
                r = context_update_iteration(c, version, booted_version, action_flags, &iteration_installed, reboot_needed, &ret);
                if (iteration_installed && installed)
                        *installed = true;
                if (r < 0) {
                        RET_GATHER(ret, r);
                        break;
                }
                if (!iteration_installed) {
                        if (iteration > 1)
                                log_info("No further updates installed, stable state reached after %u iterations.", iteration);
                        break;
                }

                if (iteration >= loop) {
                        if (loop > 1)
                                log_notice("Maximum number of update iterations (%u) reached, not looking for further updates.", loop);
                        break;
                }
        }

        return ret;
}

static int verb_update_impl(int argc, char **argv, UpdateActionFlags action_flags) {
        const char *version;
        int r;

        assert(argc <= 2);
        version = argc >= 2 ? argv[1] : NULL;

        _cleanup_(context_done) Context context = CONTEXT_NULL;
        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (!IN_SET(context.component_select, SELECT_EXPLICIT, SELECT_ALL))
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-suggested currently not supported for '%s'.", argv[0]);

        if (context.instances_max < 2)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                      "The --instances-max= argument must be >= 2 while updating");

        /* Only installing updates can make new updates available (e.g. because new definitions have been
         * installed), hence looping makes no sense if we only acquire. */
        if (arg_loop > 1 && !FLAGS_SET(action_flags, UPDATE_ACTION_INSTALL))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "The --loop= switch is not supported for '%s'.", argv[0]);

        _cleanup_free_ char *booted_version = NULL;
        if (context.reboot) {
                /* We already checked in parse_argv() that --component=/--component-all/--component-suggested
                 * are not combined with --reboot */
                assert(!context.component);
                assert(context.component_select == SELECT_EXPLICIT);

                /* If automatic reboot on completion is requested, let's first determine the currently booted image */

                r = parse_os_release(context.root, "IMAGE_VERSION", &booted_version);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse /etc/os-release: %m");
                if (!booted_version)
                        return log_error_errno(SYNTHETIC_ERRNO(ENODATA), "/etc/os-release lacks IMAGE_VERSION field.");
        }

        bool reboot_needed = false;
        int ret = context_update_loop(&context, version, booted_version, action_flags, arg_loop, /* installed= */ NULL, &reboot_needed);

        if (reboot_needed) {
                log_notice("Rebooting.");
                RET_GATHER(ret, reboot_now());
        }

        return ret;
}

static JSON_DISPATCH_ENUM_DEFINE(dispatch_update_action, UpdateActionFlags, update_action_from_string);

typedef struct UpdateParameters {
        Context context;
        char *version;
        UpdateActionFlags action_flags;
        unsigned loop;
} UpdateParameters;

static void update_parameters_done(UpdateParameters *p) {
        assert(p);

        context_done(&p->context);
        p->version = mfree(p->version);
}

static int vl_method_update(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        _cleanup_(update_parameters_done) UpdateParameters p = {
                .context = CONTEXT_NULL,
                .action_flags = _UPDATE_ACTION_INVALID,
                .loop = 1,
        };
        int r;

        assert(link);

        static const sd_json_dispatch_field dispatch_table[] = {
                { "target",  SD_JSON_VARIANT_OBJECT,        dispatch_target_identifier, offsetof(UpdateParameters, context.target_identifier), SD_JSON_NULLABLE },
                { "version", SD_JSON_VARIANT_STRING,        sd_json_dispatch_string,    offsetof(UpdateParameters, version),                   SD_JSON_NULLABLE },
                { "action",  SD_JSON_VARIANT_STRING,        dispatch_update_action,     offsetof(UpdateParameters, action_flags),              SD_JSON_NULLABLE },
                { "loop",    _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint,      offsetof(UpdateParameters, loop),                      SD_JSON_NULLABLE },
                { "cleanup", SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate,  offsetof(UpdateParameters, context.cleanup),           SD_JSON_NULLABLE },
                VARLINK_DISPATCH_POLKIT_FIELD,
                {},
        };

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (p.action_flags < 0) /* not specified → default */
                p.action_flags = UPDATE_ACTION_ACQUIRE|UPDATE_ACTION_INSTALL;

        /* If no target is specified, update the host's default installation and all of its enabled
         * components, like "update --component-all". */
        if (p.context.target_identifier.class < 0) {
                p.context.target_identifier.class = TARGET_HOST;
                p.context.component_select = SELECT_ALL;
        }

        if (p.version && !version_is_valid(p.version, VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS))
                return sd_varlink_error_invalid_parameter_name(link, "version");
        if (p.loop == UINT_MAX) /* explicitly set to null → default */
                p.loop = 1;
        if (p.loop == 0)
                return sd_varlink_error_invalid_parameter_name(link, "loop");
        /* Only installing updates can make new updates available, hence looping makes no sense if we only
         * acquire. */
        if (p.loop > 1 && !FLAGS_SET(p.action_flags, UPDATE_ACTION_INSTALL))
                return sd_varlink_error_invalid_parameter_name(link, "loop");

        const char *details[6 * 2 + 1] = {
                "offline", one_zero(!FLAGS_SET(p.action_flags, UPDATE_ACTION_ACQUIRE)),
                "cleanup", one_zero(p.context.cleanup > 0),
        };
        size_t n_details = polkit_details_add_target(&p.context, details, 4);
        if (p.version) {
                details[n_details++] = "version";
                details[n_details++] = p.version;
        }
        assert(n_details < ELEMENTSOF(details));

        /* We don’t have a separate polkit action for acquire/install as they are both effectively (part of)
         * an update anyway. */
        r = verify_polkit(&p.context, link,
                          p.version ? "org.freedesktop.sysupdate1.update-to-version" : "org.freedesktop.sysupdate1.update",
                          details);
        if (r <= 0)
                return r;

        /* The cleanup removes resources of components that are no longer installed, which is close to
         * vacuuming, hence require the same privileges for it. Only pass the details that identify the
         * target though, the others are about the update and irrelevant for the cleanup. */
        if (p.context.cleanup > 0) {
                const char *vacuum_details[3 * 2 + 1] = {};
                assert_se(polkit_details_add_target(&p.context, vacuum_details, 0) < ELEMENTSOF(vacuum_details));

                r = verify_polkit(&p.context, link, "org.freedesktop.sysupdate1.vacuum", vacuum_details);
                if (r <= 0)
                        return r;
        }

        log_debug("Executing '%s' action.", update_action_to_string(p.action_flags));

        if (secure_getenv_bool("SYSTEMD_SYSUPDATE_NO_VERIFY") > 0)
                p.context.verify = 0;

        /* If we shall only install, then do so from what has already been acquired, like "update --offline" */
        p.context.offline = !FLAGS_SET(p.action_flags, UPDATE_ACTION_ACQUIRE);

        r = context_load_paths_from_target(&p.context);
        if (r == -ESRCH)
                return sd_varlink_error(link, "io.systemd.SysUpdate.NoSuchTarget", /* parameters= */ NULL);
        if (r < 0)
                return r;

        /* If we update the host's default installation, determine the booted version, so that we can tell
         * whether a reboot is needed afterwards. If it cannot be determined, we just don't report that. */
        _cleanup_free_ char *booted_version = NULL;
        if (p.context.target_identifier.class == TARGET_HOST) {
                r = parse_os_release(/* root= */ NULL, "IMAGE_VERSION", &booted_version);
                if (r < 0)
                        log_debug_errno(r, "Failed to read IMAGE_VERSION from /etc/os-release, not determining whether a reboot is needed: %m");
                else if (!booted_version)
                        log_debug("/etc/os-release lacks IMAGE_VERSION field, not determining whether a reboot is needed.");
        }

        /* Progress notifications are only sent if the client asked for them */
        if (FLAGS_SET(flags, SD_VARLINK_METHOD_MORE))
                p.context.link = sd_varlink_ref(link);

        bool installed = false, reboot_needed = false;
        r = context_update_loop(&p.context, p.version, booted_version, p.action_flags, p.loop, &installed, &reboot_needed);

        /* Don't send any further notifications from here on */
        p.context.link = sd_varlink_unref(p.context.link);

        /* Like CheckNew(), report an explicitly specified target without (enabled) definitions as
         * nonexistent, and a disabled component as such. */
        if (p.context.component_select == SELECT_EXPLICIT && !installed) {
                if (r == -ESRCH)
                        return sd_varlink_error(link, "io.systemd.SysUpdate.NoSuchTarget", /* parameters= */ NULL);
                if (r == -EHOSTDOWN)
                        return sd_varlink_error(link, "io.systemd.SysUpdate.ComponentDisabled", /* parameters= */ NULL);
        }
        if (r < 0)
                return r;

        r = sd_varlink_replybo(
                        link,
                        SD_JSON_BUILD_PAIR_BOOLEAN("installed", installed),
                        SD_JSON_BUILD_PAIR_CONDITION(!!booted_version, "rebootNeeded", SD_JSON_BUILD_BOOLEAN(reboot_needed)));
        if (r < 0)
                /* The client might have disconnected in the meantime, which is fine, the update is done anyway */
                log_debug_errno(r, "Failed to send Varlink reply, ignoring: %m");

        return 0;
}

VERB(verb_update, "update", "[VERSION]\0", VERB_ANY, 2, 0,
     "Install new version now");
static int verb_update(int argc, char *argv[], uintptr_t _data, void *userdata) {
        UpdateActionFlags flags = UPDATE_ACTION_INSTALL;

        if (!arg_offline)
                flags |= UPDATE_ACTION_ACQUIRE;

        return verb_update_impl(argc, argv, flags);
}

VERB(verb_acquire, "acquire", "[VERSION]\0", VERB_ANY, 2, 0,
     "Acquire (download) new version now");
static int verb_acquire(int argc, char *argv[], uintptr_t _data, void *userdata) {
        return verb_update_impl(argc, argv, UPDATE_ACTION_ACQUIRE);
}

VERB_NOARG(verb_vacuum, "vacuum",
           "Make room, by deleting old versions");
static int verb_vacuum(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        int r;

        assert(argc <= 1);

        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (context.component_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-all/--component-suggested currently not supported for '%s'.", argv[0]);

        if (context.instances_max < 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                      "The --instances-max= argument must be >= 1 while vacuuming");

        /* Vacuuming changes the same instances as an update does, hence serialize it with updates */
        _cleanup_(release_lock_file) LockFile lock = LOCK_FILE_INIT;
        r = context_lock_component(&context, &lock);
        if (r < 0)
                return r;

        r = context_load_offline(
                        &context,
                        /* process_image_flags= */ 0,
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS);
        if (r < 0)
                return r;

        return context_vacuum(&context, /* space= */ 0, /* extra_protected_version= */ NULL, /* manifest_errors_fatal= */ true);
}

VERB_NOARG(verb_cleanup, "cleanup", "Clean up orphaned files");
static int verb_cleanup(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        int r;

        assert(argc <= 1);

        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.cleanup == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invocation of 'cleanup' with --cleanup=no is contradictory, refusing.");

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (!IN_SET(context.component_select, SELECT_EXPLICIT, SELECT_ALL))
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-suggested currently not supported for '%s'.", argv[0]);

        /* The cleanup changes the same instances and installdb as an update does, hence serialize it with
         * updates. */
        _cleanup_(release_lock_file) LockFile lock = LOCK_FILE_INIT;
        r = context_lock_component(&context, &lock);
        if (r < 0)
                return r;

        r = context_load_offline(
                        &context,
                        /* process_image_flags= */ 0,
                        /* read_definitions_flags= */ 0);
        if (r < 0)
                return r;

        int ret = 0;
        RET_GATHER(ret, installdb_cleanup_component(&context));
        /* The cleanup might have removed files listed in manifests, hence catch up */
        RET_GATHER(ret, context_update_manifests(&context, /* us= */ NULL, /* n_installed= */ 0));
        release_lock_file(&lock);

        if (context.component_select == SELECT_ALL) {
                _cleanup_strv_free_ char **z = NULL;
                r = installdb_list_components(&context, &z);
                if (r < 0)
                        return log_error_errno(r, "Failed to enumerate components: %m");

                STRV_FOREACH(i, z) {
                        _cleanup_(context_done) Context component_context = CONTEXT_NULL;

                        r = context_from_cmdline(&component_context);
                        if (r < 0)
                                return r;

                        /* Override the component with our iter. This needs to be done in a fresh Context
                         * as the installdb_fd and other state are specific to the component. */
                        r = free_and_strdup_warn(&component_context.component, *i);
                        if (r < 0)
                                return r;

                        _cleanup_(release_lock_file) LockFile component_lock = LOCK_FILE_INIT;
                        r = context_lock_component(&component_context, &component_lock);
                        if (r < 0)
                                return r;

                        r = context_load_offline(
                                        &component_context,
                                        /* process_image_flags= */ 0,
                                        /* read_definitions_flags= */ 0);
                        if (r == -EHOSTUNREACH) {
                                /* We cannot tell whether the component still exists, hence better not
                                 * clean up after it, but continue with the other components. */
                                RET_GATHER(ret, r);
                                continue;
                        }
                        if (r < 0)
                                return r;

                        RET_GATHER(ret, installdb_cleanup_component(&component_context));
                        RET_GATHER(ret, context_update_manifests(&component_context, /* us= */ NULL, /* n_installed= */ 0));
                }
        }

        return ret;
}

VERB(verb_pending_or_reboot, "pending", NULL, 1, 1, 0,
     "Report whether a newer version is installed than currently booted");
VERB(verb_pending_or_reboot, "reboot", NULL, 1, 1, 0,
     "Reboot if a newer version is installed than booted");
static int verb_pending_or_reboot(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        _cleanup_free_ char *booted_version = NULL;
        int r;

        assert(argc == 1);

        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.image || context.root)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "The --root=/--image= switches may not be combined with the '%s' operation.", argv[0]);

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (context.component || context.component_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "The --component=, --component-all and --component-suggested switches may not be combined with the '%s' operation, which only applies to the booted OS version.", argv[0]);

        r = context_load_offline(
                        &context,
                        /* process_image_flags= */ 0,
                        READ_DEFINITIONS_REQUIRES_ENABLED_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ANY_TRANSFERS|
                        READ_DEFINITIONS_REQUIRES_ENABLED_COMPONENT);
        if (r < 0)
                return r;

        log_info("Determining installed update sets%s", glyph(GLYPH_ELLIPSIS));

        r = context_discover_update_sets_by_flag(&context, UPDATE_INSTALLED);
        if (r < 0)
                return r;
        if (!context.newest_installed)
                return log_error_errno(SYNTHETIC_ERRNO(ENODATA), "Couldn't find any suitable installed versions.");

        r = parse_os_release(context.root, "IMAGE_VERSION", &booted_version);
        if (r < 0) /* yes, context.root is NULL here, but we have to pass something, and it's a lot more readable
                    * if we see what the first argument is about */
                return log_error_errno(r, "Failed to parse /etc/os-release: %m");
        if (!booted_version)
                return log_error_errno(SYNTHETIC_ERRNO(ENODATA), "/etc/os-release lacks IMAGE_VERSION= field.");

        r = strverscmp_improved(context.newest_installed->version, booted_version);
        if (r > 0) {
                log_notice("Newest installed version '%s' is newer than booted version '%s'.%s",
                           context.newest_installed->version, booted_version,
                           streq(argv[0], "pending") ? " Reboot recommended." : "");

                if (streq(argv[0], "reboot"))
                        return reboot_now();

                return EXIT_SUCCESS;
        } else if (r == 0)
                log_info("Newest installed version '%s' matches booted version '%s'.",
                         context.newest_installed->version, booted_version);
        else
                log_warning("Newest installed version '%s' is older than booted version '%s'.",
                            context.newest_installed->version, booted_version);

        if (streq(argv[0], "pending")) /* When called as 'pending' tell the caller via failure exit code that there's nothing newer installed */
                return EXIT_FAILURE;

        return EXIT_SUCCESS;
}

static int context_list_components(Context *context, char ***ret_component_names, bool *ret_has_default_component) {
        int r;

        assert(context);

        _cleanup_strv_free_ char **z = NULL;
        r = get_component_list(context->root, &z);
        if (r < 0)
                return r;

        if (ret_component_names && context_operates_on_host(context)) {
                ProviderComponent *pc;

                /* Also ask the component providers, but only once per context */
                if (!context->provider_components_loaded) {
                        r = provider_list_components(&context->provider_components);
                        if (r < 0)
                                return r;

                        context->provider_components_loaded = true;

                        /* Components defined in the file system take precedence over those offered by providers */
                        HASHMAP_FOREACH(pc, context->provider_components)
                                if (strv_contains(z, pc->name)) {
                                        log_debug("Component '%s' is defined in the file system, ignoring the definition offered by provider '%s'.",
                                                  pc->name, pc->provider);
                                        provider_component_free(hashmap_remove(context->provider_components, pc->name));
                                }
                }

                HASHMAP_FOREACH(pc, context->provider_components)
                        if (strv_extend(&z, pc->name) < 0)
                                return log_oom();

                strv_sort(z);
        }

        if (ret_component_names)
                *ret_component_names = TAKE_PTR(z);

        /* Does the system have at least one transfer file in sysupdate.d, which can be considered the
         * default component-less installation? */
        if (ret_has_default_component)
                *ret_has_default_component =
                        !context->definitions &&
                        !context->component &&
                        context->n_transfers + context->n_disabled_transfers > 0;

        return 0;
}

static int context_component_is_suggested(Context *c) {
        assert(c);

        /* Only applies to components, not to the main system */
        if (!c->component)
                return -ENOTTY;

        return component_is_suggested(&c->component_info);
}

static int context_component_to_json(Context *base, const char *name, sd_json_variant **ret, char **ret_provider) {
        _cleanup_(context_done) Context cc = CONTEXT_NULL;
        int r;

        assert(base);
        assert(name);
        assert(ret);

        /* Loads the specified component in a sub-context of the specified base context, and serializes its
         * metadata. If the component fails to load, returns 0 with the result set to NULL. Optionally, also
         * returns the name of the provider the component was loaded from, if any. */

        r = context_from_base_with_component(base, name, &cc);
        if (r < 0)
                return r;

        r = context_load_offline(
                        &cc,
                        /* process_image_flags= */ 0,
                        /* read_definitions_flags= */ 0);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                log_debug_errno(r, "Failed to load component '%s', not reporting its metadata: %m", name);
                *ret = NULL;
                if (ret_provider)
                        *ret_provider = NULL;
                return 0;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        r = component_to_json(&cc.component_info, &v);
        if (r < 0)
                return r;

        r = strdup_to_full(ret_provider, cc.component_provider);
        if (r < 0)
                return log_oom();

        *ret = TAKE_PTR(v);
        return 0;
}

static int context_components_to_json(Context *base, char **component_names, sd_json_variant **ret, sd_json_variant **ret_providers) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *l = NULL, *providers = NULL;
        int r;

        assert(base);
        assert(ret);

        /* Serializes the metadata of each of the specified components into an array, each object carrying
         * the component's name. Components that fail to load are skipped. Optionally, also returns an object
         * mapping the names of the components loaded from a provider to the provider's name. */

        STRV_FOREACH(i, component_names) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                _cleanup_free_ char *provider = NULL;

                r = context_component_to_json(base, *i, &v, &provider);
                if (r < 0)
                        return r;
                if (!v)
                        continue;

                r = sd_json_variant_set_field_string(&v, "name", *i);
                if (r < 0)
                        return log_oom();

                r = sd_json_variant_append_array(&l, v);
                if (r < 0)
                        return log_oom();

                if (provider) {
                        r = sd_json_variant_set_field_string(&providers, *i, provider);
                        if (r < 0)
                                return log_oom();
                }
        }

        if (!l) {
                r = sd_json_variant_new_array(&l, /* array= */ NULL, 0);
                if (r < 0)
                        return log_oom();
        }

        if (ret_providers)
                *ret_providers = TAKE_PTR(providers);

        *ret = TAKE_PTR(l);
        return 0;
}

VERB_NOARG(verb_components, "components",
           "Show list of components");
static int verb_components(int argc, char *argv[], uintptr_t _data, void *userdata) {
        int r;

        assert(argc <= 1);

        _cleanup_(context_done) Context context = CONTEXT_NULL;
        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (context.component_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "--component-all/--component-suggested currently not supported for '%s'.", argv[0]);
        if (context.definitions)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "The --definitions= switch may not be combined with '%s'.", argv[0]);

        r = context_load_offline(
                        &context,
                        /* process_image_flags= */ 0,
                        /* read_definitions_flags= */ 0);
        if (r < 0)
                return r;

        _cleanup_strv_free_ char **component_names = NULL;
        bool has_default_component = false;
        r = context_list_components(&context, &component_names, &has_default_component);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate components: %m");

        if (!sd_json_format_enabled(arg_json_format_flags)) {
                if (!has_default_component && strv_isempty(component_names)) {
                        log_info("No components defined.");
                        return 0;
                }

                _cleanup_(table_unrefp) Table *t = table_new("enabled", "suggested", "component", "description", "documentation");
                if (!t)
                        return log_oom();

                table_set_ersatz_string(t, TABLE_ERSATZ_DASH);

                if (has_default_component) {
                        r = table_add_many(
                                        t,
                                        TABLE_EMPTY,
                                        TABLE_EMPTY,
                                        TABLE_STRING, "<default>",
                                        TABLE_SET_COLOR, ansi_highlight(),
                                        TABLE_STRING, "Default Component",
                                        TABLE_EMPTY);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                STRV_FOREACH(i, component_names) {
                        _cleanup_(context_done) Context cc = CONTEXT_NULL;

                        r = context_from_base_with_component(
                                        &context,
                                        *i,
                                        &cc);
                        if (r < 0)
                                return r;

                        r = context_load_offline(
                                        &cc,
                                        /* process_image_flags= */ 0,
                                        /* read_definitions_flags= */ 0);
                        if (r == -ENOMEM)
                                return r;
                        if (r < 0)
                                continue;

                        r = table_add_many(
                                        t,
                                        TABLE_BOOLEAN_CHECKMARK, cc.component_info.enabled != 0,
                                        TABLE_SET_COLOR, ansi_highlight_green_red(cc.component_info.enabled != 0));
                        if (r < 0)
                                return table_log_add_error(r);

                        r = context_component_is_suggested(&cc);
                        if (r < 0)
                                r = table_add_many(t, TABLE_EMPTY);
                        else
                                r = table_add_many(t, TABLE_BOOLEAN_CHECKMARK, r);
                        if (r < 0)
                                return table_log_add_error(r);

                        r = table_add_many(
                                        t,
                                        TABLE_STRING, *i,
                                        TABLE_STRING, cc.component_info.description,
                                        TABLE_STRV_WRAPPED, cc.component_info.documentation);
                        if (r < 0)
                                return table_log_add_error(r);
                }

                return table_print_with_pager(t, arg_json_format_flags, arg_pager_flags, arg_legend);
        } else {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL, *details = NULL, *providers = NULL;

                r = context_components_to_json(&context, component_names, &details, &providers);
                if (r < 0)
                        return r;

                r = sd_json_buildo(&json,
                                   SD_JSON_BUILD_PAIR_BOOLEAN("default", has_default_component),
                                   SD_JSON_BUILD_PAIR_STRV("components", component_names),
                                   SD_JSON_BUILD_PAIR_VARIANT("details", details),
                                   JSON_BUILD_PAIR_VARIANT_NON_NULL("providers", providers));
                if (r < 0)
                        return log_error_errno(r, "Failed to create JSON: %m");

                r = sd_json_variant_dump(json, arg_json_format_flags, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to print JSON: %m");
        }

        return 0;
}

static int vl_method_list_targets(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        _cleanup_(context_done) Context context = CONTEXT_NULL;
        _cleanup_set_free_ Set *targets = NULL;
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, /* dispatch_table= */ NULL, /* userdata= */ NULL);
        if (r != 0)
                return r;

        /* Listing targets doesn’t require a polkit check */

        if (secure_getenv_bool("SYSTEMD_SYSUPDATE_NO_VERIFY") > 0)
                context.verify = 0;

        /* ListTargets is always offline */
        context.offline = true;

        r = context_load_offline(
                        &context,
                        PROCESS_IMAGE_READ_ONLY,
                        /* read_definitions_flags= */ 0);
        if (r < 0)
                return r;

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *l = NULL;

        r = context_discover_update_sets(&context, /* log_progress= */ false);
        if (r < 0)
                return r;

        r = context_enumerate_targets(&context, &targets);
        if (r < 0)
                return r;

        /* Sort to ensure consistent ordering */
        size_t n;
        _cleanup_free_ Target **sorted = NULL;
        r = set_dump_sorted(targets, (void***) &sorted, &n);
        if (r < 0)
                return log_oom();

        FOREACH_ARRAY(p, sorted, n) {
                Target *target = *p;
                const char *name = (target->identifier.class != TARGET_HOST) ? target->identifier.name : NULL;
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *tj = NULL;

                r = sd_json_buildo(&tj,
                                SD_JSON_BUILD_PAIR_OBJECT("id",
                                                JSON_BUILD_PAIR_ENUM("class", target_class_to_string(target->identifier.class)),
                                                SD_JSON_BUILD_PAIR_STRING("name", name)),
                                JSON_BUILD_PAIR_STRING_NON_EMPTY("currentVersion", target->current_version),
                                SD_JSON_BUILD_PAIR_BOOLEAN("currentVersionIsPending", target->current_version_is_pending),
                                JSON_BUILD_PAIR_STRV_NON_EMPTY("allVersions", target->all_versions),
                                JSON_BUILD_PAIR_STRV_NON_EMPTY("appStream", target->appstream_urls));
                if (r < 0)
                        return r;

                /* For components, also report their metadata, as further fields of the target object */
                if (target->identifier.class == TARGET_COMPONENT) {
                        _cleanup_(sd_json_variant_unrefp) sd_json_variant *component = NULL;

                        r = context_component_to_json(&context, name, &component, /* ret_provider= */ NULL);
                        if (r < 0)
                                return r;

                        if (component) {
                                r = sd_json_variant_merge_object(&tj, component);
                                if (r < 0)
                                        return r;
                        }
                }

                r = sd_json_variant_append_array(&l, tj);
                if (r < 0)
                        return r;
        }

        if (!l) {
                r = sd_json_variant_new_array(&l, /* array= */ NULL, 0);
                if (r < 0)
                        return r;
        }

        return sd_varlink_replybo(link,
                        SD_JSON_BUILD_PAIR_VARIANT("targets", l));
}

VERB(verb_enable_component, "enable-component", "COMPONENT…\0", 1, VERB_ANY, 0,
     "Enable component");
VERB(verb_enable_component, "disable-component", "COMPONENT…\0", 1, VERB_ANY, 0,
     "Disable component");
static int verb_enable_component(int argc, char *argv[], uintptr_t _data, void *userdata) {
        bool enable = streq(argv[0], "enable-component");
        int r;

        _cleanup_(context_done) Context context = CONTEXT_NULL;
        r = context_from_cmdline(&context);
        if (r < 0)
                return r;

        if (context.feature_select != SELECT_EXPLICIT)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--feature-all/--feature-suggested is not supported for '%s'.", argv[0]);
        if (context.definitions)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "The --definitions= switch may not be combined with '%s'.", argv[0]);

        char **arguments, *array[2];
        if (argc > 1) {
                if (context.component || context.component_select != SELECT_EXPLICIT)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Either specify component names as positional parameter or via --component=/--component-all/--component-suggested, not both.");

                arguments = strv_skip(argv, 1);

        } else if (context.component_select == SELECT_EXPLICIT) {
                if (!context.component)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No component specified.");

                array[0] = context.component;
                array[1] = NULL;
                arguments = array;
        } else {
                assert(!context.component);
                arguments = NULL;
        }

        STRV_FOREACH(name, arguments)
                if (!component_name_valid(*name))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Component name invalid: %s", *name);

        r = context_load_offline(
                        &context,
                        /* process_image_flags= */ 0,
                        /* read_definitions_flags= */ 0);
        if (r < 0)
                return r;

        _cleanup_strv_free_ char **component_names = NULL;
        r = context_list_components(&context, &component_names, /* ret_has_default_component= */ NULL);
        if (r < 0)
                return r;

        _cleanup_strv_free_ char **selected = NULL;

        switch (context.component_select) {

        case SELECT_EXPLICIT:
                STRV_FOREACH(name, arguments) {
                        if (!strv_contains(component_names, *name))
                                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Component not found: %s", *name);

                        ProviderComponent *pc = hashmap_get(context.provider_components, *name);
                        if (pc)
                                return log_error_errno(SYNTHETIC_ERRNO(EROFS),
                                                       "Component '%s' is provided by '%s', cannot change its enablement state from the file system.",
                                                       *name, pc->provider);
                }
                break;

        case SELECT_ALL:
                assert(!arguments);

                STRV_FOREACH(name, component_names) {
                        ProviderComponent *pc = hashmap_get(context.provider_components, *name);
                        if (pc) {
                                log_notice("Component '%s' is provided by '%s', skipping since its enablement state cannot be changed from the file system.",
                                           *name, pc->provider);
                                continue;
                        }

                        if (strv_extend(&selected, *name) < 0)
                                return log_oom();
                }

                arguments = selected;
                break;

        case SELECT_SUGGESTED:
                assert(!arguments);
                STRV_FOREACH(name, component_names) {
                        _cleanup_(context_done) Context cc = CONTEXT_NULL;

                        r = context_from_base_with_component(&context, *name, &cc);
                        if (r < 0)
                                return r;

                        r = context_load_offline(
                                        &cc,
                                        /* process_image_flags= */ 0,
                                        /* read_definitions_flags= */ 0);
                        if (r < 0)
                                continue;

                        r = context_component_is_suggested(&cc);
                        if (r < 0) {
                                log_warning_errno(r, "Failed to determine whether '%s' is suggested, skipping: %m", *name);
                                continue;
                        }
                        if (r == 0) {
                                log_debug("Component '%s' is not suggested, skipping.", *name);
                                continue;
                        }

                        if (cc.component_provider) {
                                log_notice("Component '%s' is provided by '%s', skipping since its enablement state cannot be changed from the file system.",
                                           *name, cc.component_provider);
                                continue;
                        }

                        log_info("%s '%s'.", enable ? "Enabling" : "Disabling", *name);

                        if (strv_extend(&selected, *name) < 0)
                                return log_oom();
                }

                arguments = selected;
                break;

        default:
                assert_not_reached();
        }

        if (strv_isempty(arguments)) {
                log_info("No components selected.");
                return 0;
        }

        /* Component definition files live directly below the configuration directories, hence the drop-in
         * goes right next to them below /etc. */
        STRV_FOREACH(name, arguments) {
                _cleanup_free_ char *fname = strjoin("sysupdate.", *name, ".component");
                if (!fname)
                        return log_oom();

                /* We assume that no sysadmin will name their config 50-systemd-sysupdate-enabled.conf */
                r = write_enablement_dropin(&context, SYSCONF_DIR, fname, "Component", argv[0], enable);
                if (r < 0)
                        return log_error_errno(r, "Failed to write drop-in for component '%s': %m", *name);

                log_info("Component '%s' %s.", *name, enabled_disabled(enable));
        }

        return 0;
}

VERB_COMMON_HELP_AUTO_HIDDEN();

static int parse_argv(int argc, char *argv[], char ***remaining_args) {
        assert(argc >= 0);
        assert(argv);
        assert(remaining_args);

        OptionParser opts = { argc, argv };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION('C', "component", "NAME",
                       "Select component to update"):
                        if (isempty(opts.arg)) {
                                arg_component = mfree(arg_component);
                                arg_component_select = SELECT_EXPLICIT;
                                break;
                        }

                        if (!component_name_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Component name invalid: %s", opts.arg);

                        r = free_and_strdup_warn(&arg_component, opts.arg);
                        if (r < 0)
                                return r;

                        arg_component_select = SELECT_EXPLICIT;
                        break;

                OPTION('A', "component-all", NULL, "Select all components"):
                        arg_component = mfree(arg_component);
                        arg_component_select = SELECT_ALL;
                        break;

                OPTION('S', "component-suggested", NULL, "Select all suggested components"):
                        arg_component = mfree(arg_component);
                        arg_component_select = SELECT_SUGGESTED;
                        break;

                OPTION('a', "feature-all", NULL, "Select all features"):
                        arg_feature_select = SELECT_ALL;
                        break;

                OPTION('s', "feature-suggested", NULL, "Select all suggested features"):
                        arg_feature_select = SELECT_SUGGESTED;
                        break;

                OPTION_LONG("definitions", "DIR",
                            "Find transfer definitions in specified directory"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_definitions);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("root", "PATH",
                            "Operate on an alternate filesystem root"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_root);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("image", "PATH",
                            "Operate on disk image as filesystem root"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_image);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("image-policy", "POLICY",
                            "Specify disk image dissection policy"):
                        r = parse_image_policy_argument(opts.arg, &arg_image_policy);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("transfer-source", "PATH",
                            "Specify the directory to transfer sources from"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_transfer_source);
                        if (r < 0)
                                return r;

                        break;

                OPTION('m', "instances-max", "INT",
                       "How many instances to maintain"):
                        r = safe_atou64(opts.arg, &arg_instances_max);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --instances-max= parameter: %s", opts.arg);

                        break;

                OPTION_LONG("sync", "BOOL",
                            "Controls whether to sync data to disk"):
                        r = parse_boolean_argument("--sync=", opts.arg, &arg_sync);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("verify", "BOOL",
                            "Force signature verification on or off"): {
                        bool b;

                        r = parse_boolean_argument("--verify=", opts.arg, &b);
                        if (r < 0)
                                return r;

                        arg_verify = b;
                        break;
                }

                OPTION_LONG("reboot", NULL,
                            "Reboot after updating to newer version"):
                        arg_reboot = true;
                        break;

                OPTION_LONG("offline", NULL,
                            "Do not fetch metadata from the network"):
                        arg_offline = true;
                        break;

                OPTION_LONG("loop", "N",
                            "Repeat update until no further updates are installed, at most N times"):
                        r = safe_atou(opts.arg, &arg_loop);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --loop= parameter: %s", opts.arg);
                        if (arg_loop == 0)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "The --loop= parameter must be greater than zero.");

                        break;

                OPTION_LONG("cleanup", "BOOL", "Clean up orphaned files after completing update"): {
                        bool b;

                        r = parse_boolean_argument("--cleanup=", opts.arg, &b);
                        if (r < 0)
                                return r;

                        arg_cleanup = b;
                        break;
                }

                OPTION_COMMON_NO_PAGER:
                        arg_pager_flags |= PAGER_DISABLE;
                        break;

                OPTION_COMMON_NO_LEGEND:
                        arg_legend = false;
                        break;

                OPTION_COMMON_JSON:
                        r = parse_json_argument(opts.arg, &arg_json_format_flags);
                        if (r <= 0)
                                return r;

                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(arg_json_format_flags);
                }

        if (arg_image && arg_root)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Please specify either --root= or --image=, the combination of both is not supported.");

        if (arg_image || arg_root) {
                if (arg_reboot)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "The --reboot switch may not be combined with --root= or --image=.");

                if (arg_definitions)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "The --definitions= switch may not be combined with --root= or --image=.");
        }

        if ((arg_component || arg_component_select != SELECT_EXPLICIT)) {
                if (arg_reboot)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "The --reboot switch may not be combined with --component=/--component-all/--component-suggested, as automatic reboots only apply to the booted OS version.");

                if (arg_definitions)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "The --definitions= and --component=/--component-all/--component-suggested switches may not be combined.");
        }

        r = sd_varlink_invocation(SD_VARLINK_ALLOW_ACCEPT);
        if (r < 0)
                return log_error_errno(r, "Failed to check if invoked in Varlink mode: %m");
        if (r > 0)
                arg_varlink = true;

        *remaining_args = option_parser_get_args(&opts);
        return 1;
}

static int vl_server(void) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *varlink_server = NULL;
        _cleanup_(server_done) Server server = SERVER_NULL;
        int r;

        r = varlink_server_new(&varlink_server,
                               SD_VARLINK_SERVER_ACCOUNT_UID|SD_VARLINK_SERVER_INHERIT_USERDATA,
                               &server);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface(varlink_server, &vl_interface_io_systemd_SysUpdate);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interface: %m");

        r = sd_varlink_server_bind_method_many(
                        varlink_server,
                        "io.systemd.SysUpdate.CheckNew",     vl_method_check_new,
                        "io.systemd.SysUpdate.ListFeatures", vl_method_list_features,
                        "io.systemd.SysUpdate.ListTargets",  vl_method_list_targets,
                        "io.systemd.SysUpdate.Update",       vl_method_update);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink method: %m");

        r = sd_varlink_server_loop_auto(varlink_server);
        if (r < 0)
                return log_error_errno(r, "Failed to run Varlink event loop: %m");

        return 0;
}

static int run(int argc, char *argv[]) {
        int r;

        LIBAPPARMOR_NOTE(recommended);
        LIBAUDIT_NOTE(recommended);
        LIBBLKID_NOTE(recommended);
        LIBCRYPTO_NOTE(suggested);
        LIBCRYPTSETUP_NOTE(suggested);
        LIBFDISK_NOTE(recommended);
        LIBMOUNT_NOTE(recommended);
        LIBSELINUX_NOTE(recommended);
        TPM2_NOTE(suggested);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        if (arg_varlink)
                return vl_server(); /* Invocation as Varlink service */

        return dispatch_verb(args, NULL);
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
