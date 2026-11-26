/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "host-properties.h"
#include "sysupdate-component.h"
#include "sysupdate-forward.h"
#include "sysupdate-target.h"

/* The VOA context (see voa-util.h) UAPI.16 manifest certificates are looked up in */
#define SYSUPDATE_VOA_CONTEXT "sysupdate"

typedef enum SelectMode {
        SELECT_EXPLICIT,       /* Only explicitly specified features/components */
        SELECT_ALL,            /* All available features/components */
        SELECT_SUGGESTED,      /* All suggested features/components */
        _SELECT_MODE_MAX,
        _SELECT_MODE_INVALID = -EINVAL,
} SelectMode;

typedef struct Context {
        /* Parameters/Command line arguments: */
        char *definitions;
        bool sync;
        uint64_t instances_max;
        char *root;
        char *image;
        bool reboot;
        int cleanup;
        char *component;
        SelectMode component_select;
        SelectMode feature_select;
        int verify;
        ImagePolicy *image_policy;
        bool offline;
        char *transfer_source;

        /* Loaded state: */
        int root_fd; /* -EBADF until the target is opened, XAT_FDROOT when operating on the host */
        LoopDevice *loop_device;
        char *mounted_dir;

        Component component_info; /* Metadata about the component we operate on, if any */

        Transfer **transfers;
        size_t n_transfers;

        Transfer **disabled_transfers;
        size_t n_disabled_transfers;
        bool missing_transfers; /* Definition lookup completed but found no applicable transfers */

        Hashmap *features; /* Defined features, keyed by ID */

        Hashmap *provider_components; /* Components offered by component providers (and not defined in the file system), keyed by name */
        bool provider_components_loaded;
        char *component_provider; /* If the component we operate on came from a provider, the provider's socket name */

        UpdateSet **update_sets;
        size_t n_update_sets;

        UpdateSet *newest_installed, *candidate;

        Hashmap *web_cache; /* Cache for downloaded resources, keyed by URL */

        HostProperties host_properties; /* Loaded lazily, for MatchXAttr= */

        X509 **manifest_certificates; /* Loaded lazily from the VOA hierarchy, for verifying UAPI.16 manifest signatures */
        size_t n_manifest_certificates;
        bool manifest_certificates_loaded;

        int installdb_fd;

        TargetIdentifier target_identifier;

        sd_varlink *link; /* If set, progress notifications are sent to this Varlink connection */
        unsigned iteration; /* The current update iteration (1-based), reported in progress notifications */
} Context;

void context_done(Context *c);

bool component_version_is_protected(const Context *c, const char *version);
