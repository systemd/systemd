/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"

#include "alloc-util.h"
#include "bus-object.h"
#include "bus-polkit.h"
#include "hashmap.h"
#include "log.h"
#include "resolved-dnssd.h"
#include "resolved-dnssd-bus.h"
#include "resolved-manager.h"
#include "strv.h"

static int dnssd_masked_service_on_bus_track(sd_bus_track *t, void *userdata) {
        DnssdMaskedService *mask = ASSERT_PTR(userdata);
        Manager *m = ASSERT_PTR(mask->manager);

        assert(t);

        log_debug("Client that unregistered DNS-SD service '%s' vanished, loading it again.", mask->id);

        /* Drop the mask from the manager first, as the file is not loaded while it is masked. */
        hashmap_remove_value(m->dnssd_masked_services, mask->id, mask);
        mask->manager = NULL;

        (void) dnssd_load_one(m, mask->id);
        dnssd_masked_service_free(mask);

        manager_refresh_rrs(m);

        return 0;
}

static int dnssd_mask_service(Manager *m, const char *id, sd_bus_message *message) {
        int r;

        assert(m);
        assert(id);
        assert(message);

        _cleanup_(dnssd_masked_service_freep) DnssdMaskedService *mask = new(DnssdMaskedService, 1);
        if (!mask)
                return -ENOMEM;

        *mask = (DnssdMaskedService) {
                .id = strdup(id),
        };
        if (!mask->id)
                return -ENOMEM;

        /* The mask is dropped when the client disconnects from the bus. */
        r = sd_bus_track_new(sd_bus_message_get_bus(message), &mask->bus_track, dnssd_masked_service_on_bus_track, mask);
        if (r < 0)
                return r;

        r = sd_bus_track_add_sender(mask->bus_track, message);
        if (r < 0)
                return r;

        /* Drop the previous mask, if any. */
        dnssd_masked_service_free(hashmap_get(m->dnssd_masked_services, id));

        r = hashmap_ensure_put(&m->dnssd_masked_services, &dnssd_masked_service_hash_ops, mask->id, mask);
        if (r < 0)
                return r;

        mask->manager = m;
        TAKE_PTR(mask);
        return 0;
}

int bus_dnssd_method_unregister(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        DnssdRegisteredService *s = ASSERT_PTR(userdata);
        Manager *m;
        int r;

        assert(message);

        m = s->manager;

        /* The client that registered the service can unregister it without authentication. */
        const char *sender = sd_bus_message_get_sender(message);
        if (!sender || !sd_bus_track_contains(s->bus_track, sender)) {
                r = bus_verify_polkit_async(
                                message,
                                "org.freedesktop.resolve1.unregister-service",
                                /* details= */ NULL,
                                &m->polkit_registry,
                                error);
                if (r < 0)
                        return r;
                if (r == 0)
                        return 1; /* Polkit will call us back */
        }

        /* If the service is loaded from a .dnssd file, or replaced or hides such a service, do not load
         * the file again as long as the client is connected. */
        if (s->config_source == RESOLVE_CONFIG_SOURCE_FILE || s->shadows_file) {
                r = dnssd_mask_service(m, s->id, message);
                if (r < 0)
                        return r;
        }

        dnssd_registered_service_unregister(s, /* restore_file= */ false);

        return sd_bus_reply_method_return(message, /* types= */ NULL);
}

static int dnssd_object_find(sd_bus *bus, const char *path, const char *interface, void *userdata, void **found, sd_bus_error *error) {
        _cleanup_free_ char *name = NULL;
        Manager *m = ASSERT_PTR(userdata);
        DnssdRegisteredService *service;
        int r;

        assert(bus);
        assert(path);
        assert(interface);
        assert(found);

        r = sd_bus_path_decode(path, "/org/freedesktop/resolve1/dnssd", &name);
        if (r <= 0)
                return 0;

        service = hashmap_get(m->dnssd_registered_services, name);
        if (!service)
                return 0;

        *found = service;
        return 1;
}

static int dnssd_node_enumerator(sd_bus *bus, const char *path, void *userdata, char ***nodes, sd_bus_error *error) {
        _cleanup_strv_free_ char **l = NULL;
        Manager *m = ASSERT_PTR(userdata);
        DnssdRegisteredService *service;
        unsigned c = 0;
        int r;

        assert(bus);
        assert(path);
        assert(nodes);

        l = new0(char*, hashmap_size(m->dnssd_registered_services) + 1);
        if (!l)
                return -ENOMEM;

        HASHMAP_FOREACH(service, m->dnssd_registered_services) {
                char *p;

                r = sd_bus_path_encode("/org/freedesktop/resolve1/dnssd", service->id, &p);
                if (r < 0)
                        return r;

                l[c++] = p;
        }

        l[c] = NULL;
        *nodes = TAKE_PTR(l);

        return 1;
}

static const sd_bus_vtable dnssd_vtable[] = {
        SD_BUS_VTABLE_START(0),

        SD_BUS_METHOD("Unregister", NULL, NULL, bus_dnssd_method_unregister, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_SIGNAL("Conflicted", NULL, 0),

        SD_BUS_VTABLE_END
};

const BusObjectImplementation dnssd_object = {
        "/org/freedesktop/resolve1/dnssd",
        "org.freedesktop.resolve1.DnssdService",
        .fallback_vtables = BUS_FALLBACK_VTABLES({dnssd_vtable, dnssd_object_find}),
        .node_enumerator = dnssd_node_enumerator,
};
