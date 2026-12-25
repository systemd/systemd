/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"

#include "alloc-util.h"
#include "bus-object.h"
#include "bus-polkit.h"
#include "hashmap.h"
#include "resolved-dnssd.h"
#include "resolved-dnssd-bus.h"
#include "resolved-manager.h"
#include "strv.h"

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

        /* Mask the service loaded from the .dnssd file with the same ID, if any, so that it is not published
         * again on reload. */
        r = dnssd_registered_service_mask(s, RESOLVE_CONFIG_SOURCE_DBUS, /* link= */ NULL);
        if (r < 0)
                return r;

        return sd_bus_reply_method_return(message, /* types= */ NULL);
}

int bus_dnssd_send_conflicted(DnssdRegisteredService *s) {
        Manager *m = ASSERT_PTR(ASSERT_PTR(s)->manager);
        int r;

        if (sd_bus_is_ready(m->bus) <= 0)
                return 0;

        _cleanup_free_ char *path = NULL;
        r = sd_bus_path_encode("/org/freedesktop/resolve1/dnssd", s->id, &path);
        if (r < 0)
                return r;

        return sd_bus_emit_signal(m->bus, path, "org.freedesktop.resolve1.DnssdService", "Conflicted", /* types= */ NULL);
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
        if (!service || dnssd_registered_service_is_mask(service))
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

                if (dnssd_registered_service_is_mask(service))
                        continue;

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
