/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "bus-polkit.h"
#include "dns-domain.h"
#include "dns-rr.h"
#include "hashmap.h"
#include "json-util.h"
#include "list.h"
#include "log.h"
#include "path-util.h"
#include "resolve-util.h"
#include "resolved-conf.h"
#include "resolved-dnssd.h"
#include "resolved-dnssd-varlink.h"
#include "resolved-manager.h"
#include "string-table.h"
#include "strv.h"

static const char* const resolve_config_source_table[_RESOLVE_CONFIG_SOURCE_MAX] = {
        [RESOLVE_CONFIG_SOURCE_FILE]     = "file",
        [RESOLVE_CONFIG_SOURCE_NETWORKD] = "networkd",
        [RESOLVE_CONFIG_SOURCE_DBUS]     = "dbus",
        [RESOLVE_CONFIG_SOURCE_VARLINK]  = "varlink",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(resolve_config_source, ResolveConfigSource);

static int dnssd_txt_item_build_json(const DnsTxtItem *i, sd_json_variant **ret) {
        assert(i);
        assert(ret);

        /* An item is either "key" without a value, or "key=value" (RFC 6763 section 6.4). */
        const uint8_t *eq = memchr(i->data, '=', i->length);
        size_t key_length = eq ? (size_t) (eq - i->data) : i->length;

        _cleanup_free_ char *key = memdup_suffix0(i->data, key_length);
        if (!key)
                return -ENOMEM;

        if (!eq)
                return sd_json_buildo(ret, SD_JSON_BUILD_PAIR_STRING("key", key));

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_STRING("key", key),
                        SD_JSON_BUILD_PAIR_BASE64("data", eq + 1, i->length - key_length - 1));
}

static int dnssd_txt_data_build_json(const DnssdTxtData *txt_data, sd_json_variant **ret) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *array = NULL;
        int r;

        assert(txt_data);
        assert(ret);

        LIST_FOREACH(items, i, txt_data->txts) {
                /* Skip the single empty string of an empty TXT record (RFC 6763 section 6.1). */
                if (i->length == 0)
                        continue;

                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                r = dnssd_txt_item_build_json(i, &v);
                if (r < 0)
                        return r;

                r = sd_json_variant_append_array(&array, v);
                if (r < 0)
                        return r;
        }

        return sd_json_buildo(ret, JSON_BUILD_PAIR_VARIANT_NON_NULL("items", array));
}

static int dnssd_registered_service_build_json_txt(const DnssdRegisteredService *s, sd_json_variant **ret) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *array = NULL;
        int r;

        assert(s);
        assert(ret);

        LIST_FOREACH(items, txt_data, s->txt_data_items) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                r = dnssd_txt_data_build_json(txt_data, &v);
                if (r < 0)
                        return r;

                r = sd_json_variant_append_array(&array, v);
                if (r < 0)
                        return r;
        }

        /* Omit a single empty TXT record, as it is the default. */
        if (sd_json_variant_elements(array) == 1 &&
            sd_json_variant_is_blank_object(sd_json_variant_by_index(array, /* index= */ 0)))
                array = sd_json_variant_unref(array);

        *ret = TAKE_PTR(array);
        return 0;
}

static int list_dnssd_service_one(sd_varlink *link, Manager *m, DnssdRegisteredService *s) {
        int r;

        assert(link);
        assert(m);
        assert(s);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *txt = NULL;
        r = dnssd_registered_service_build_json_txt(s, &txt);
        if (r < 0)
                return r;

        /* The instance name cannot be rendered e.g. when it becomes too long after a hostname change. */
        _cleanup_free_ char *instance_name = NULL;
        (void) dnssd_render_instance_name(m, s, &instance_name);

        return sd_varlink_replybo(
                        link,
                        SD_JSON_BUILD_PAIR_STRING("id", s->id),
                        SD_JSON_BUILD_PAIR_OBJECT(
                                        "context",
                                        SD_JSON_BUILD_PAIR_STRING("name", s->name_template),
                                        SD_JSON_BUILD_PAIR_STRING("type", s->type),
                                        JSON_BUILD_PAIR_STRV_NON_EMPTY("subtypes", s->subtypes),
                                        SD_JSON_BUILD_PAIR_UNSIGNED("port", s->port),
                                        SD_JSON_BUILD_PAIR_UNSIGNED("priority", s->priority),
                                        SD_JSON_BUILD_PAIR_UNSIGNED("weight", s->weight),
                                        JSON_BUILD_PAIR_VARIANT_NON_NULL("txt", txt)),
                        SD_JSON_BUILD_PAIR_OBJECT(
                                        "runtime",
                                        SD_JSON_BUILD_PAIR_STRING("source", resolve_config_source_to_string(s->config_source)),
                                        JSON_BUILD_PAIR_STRING_NON_EMPTY("instanceName", instance_name),
                                        SD_JSON_BUILD_PAIR_BOOLEAN("withdrawn", s->withdrawn)));
}

int vl_method_list_dnssd_services(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "id", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, 0, SD_JSON_NULLABLE },
                {}
        };

        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));
        const char *id = NULL;
        int r;

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &id);
        if (r != 0)
                return r;

        r = sd_varlink_set_sentinel(link, "io.systemd.Resolve.NoSuchDNSSDService");
        if (r < 0)
                return r;

        if (id) {
                DnssdRegisteredService *s = hashmap_get(m->dnssd_registered_services, id);
                if (!s || dnssd_registered_service_is_mask(s))
                        return 0;

                return list_dnssd_service_one(link, m, s);
        }

        if (!FLAGS_SET(flags, SD_VARLINK_METHOD_MORE))
                return sd_varlink_error(link, SD_VARLINK_ERROR_EXPECTED_MORE, /* parameters= */ NULL);

        DnssdRegisteredService *s;
        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                if (dnssd_registered_service_is_mask(s))
                        continue;

                r = list_dnssd_service_one(link, m, s);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int json_dispatch_dnssd_txt_item(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        DnssdTxtData *txt_data = ASSERT_PTR(userdata);
        struct {
                const char *key;
                sd_json_variant *data;
        } p = {};
        static const sd_json_dispatch_field dispatch_table[] = {
                { "key",  SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string,  voffsetof(p, key),  SD_JSON_MANDATORY },
                { "data", SD_JSON_VARIANT_STRING, sd_json_dispatch_variant_noref, voffsetof(p, data), SD_JSON_NULLABLE  },
                {}
        };
        int r;

        r = sd_json_dispatch(variant, dispatch_table, flags, &p);
        if (r < 0)
                return r;

        /* A null value makes the key a boolean attribute, an empty one makes it a key with an empty value. */
        _cleanup_free_ void *data = NULL;
        size_t size = 0;
        bool has_value = p.data && !sd_json_variant_is_null(p.data);
        if (has_value) {
                r = sd_json_variant_unbase64(p.data, &data, &size);
                if (r < 0)
                        return json_log(p.data, flags, r, "Invalid Base64 data for TXT key '%s'.", p.key);
        }

        r = dnssd_txt_data_add_item(txt_data, p.key, has_value ? (data ?: "") : NULL, size);
        if (r == -EINVAL)
                return json_log(variant, flags, r, "TXT key '%s' is invalid.", p.key);
        if (r == -EEXIST)
                return json_log(variant, flags, r, "Duplicate TXT key '%s'.", p.key);
        if (r == -E2BIG)
                return json_log(variant, flags, r, "TXT item for key '%s' is too long (maximum is %i bytes).",
                                p.key, DNS_CHARACTER_STRING_MAX);
        if (r == -EMSGSIZE)
                return json_log(variant, flags, r, "TXT record is too large (maximum is %u bytes).", DNSSD_TXT_SIZE_MAX);
        if (r < 0)
                return json_log_oom(variant, flags);

        return 0;
}

static int json_dispatch_dnssd_txt_record(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        DnssdRegisteredService *service = ASSERT_PTR(userdata);
        static const sd_json_dispatch_field dispatch_table[] = {
                { "items", SD_JSON_VARIANT_ARRAY, sd_json_dispatch_variant_noref, 0, SD_JSON_NULLABLE },
                {}
        };
        int r;

        sd_json_variant *array = NULL;
        r = sd_json_dispatch(variant, dispatch_table, flags, &array);
        if (r < 0)
                return r;

        _cleanup_(dnssd_txtdata_freep) DnssdTxtData *txt_data = new0(DnssdTxtData, 1);
        if (!txt_data)
                return json_log_oom(variant, flags);

        sd_json_variant *i;
        JSON_VARIANT_ARRAY_FOREACH(i, array) {
                r = json_dispatch_dnssd_txt_item(name, i, flags, txt_data);
                if (r < 0)
                        return r;
        }

        /* A record without items consists of a single empty string (RFC 6763 section 6.1). */
        if (!txt_data->txts) {
                r = dns_txt_item_new_empty(&txt_data->txts);
                if (r < 0)
                        return json_log_oom(variant, flags);
        }

        LIST_APPEND(items, service->txt_data_items, TAKE_PTR(txt_data));
        return 0;
}

static int json_dispatch_dnssd_txt(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        DnssdRegisteredService *service = ASSERT_PTR(userdata);
        int r;

        if (sd_json_variant_is_null(variant))
                return 0;

        if (sd_json_variant_elements(variant) > dnssd_txt_records_max())
                return json_log(variant, flags, SYNTHETIC_ERRNO(E2BIG),
                                "Too many TXT records (maximum is %u).", dnssd_txt_records_max());

        sd_json_variant *i;
        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                r = json_dispatch_dnssd_txt_record(name, i, flags, service);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int json_dispatch_dnssd_service_context(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        DnssdRegisteredService *service = *ASSERT_PTR((DnssdRegisteredService**) userdata);
        static const sd_json_dispatch_field dispatch_table[] = {
                { "name",     SD_JSON_VARIANT_STRING,   sd_json_dispatch_string, offsetof(DnssdRegisteredService, name_template), SD_JSON_MANDATORY                     },
                { "type",     SD_JSON_VARIANT_STRING,   sd_json_dispatch_string, offsetof(DnssdRegisteredService, type),          SD_JSON_MANDATORY                     },
                { "subtypes", SD_JSON_VARIANT_ARRAY,    sd_json_dispatch_strv,   offsetof(DnssdRegisteredService, subtypes),      SD_JSON_NULLABLE                      },
                { "port",     SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint16, offsetof(DnssdRegisteredService, port),          SD_JSON_MANDATORY                     },
                { "priority", SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint16, offsetof(DnssdRegisteredService, priority),      SD_JSON_NULLABLE|SD_JSON_NULL_TO_ZERO },
                { "weight",   SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint16, offsetof(DnssdRegisteredService, weight),        SD_JSON_NULLABLE|SD_JSON_NULL_TO_ZERO },
                { "txt",      SD_JSON_VARIANT_ARRAY,    json_dispatch_dnssd_txt, 0,                                               SD_JSON_NULLABLE                      },
                {}
        };
        int r;

        assert(service);

        r = sd_json_dispatch(variant, dispatch_table, flags, service);
        if (r < 0)
                return r;

        if (!dnssd_srv_type_is_valid_full(service->type, /* strict= */ true))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "DNS-SD service type '%s' is invalid.", service->type);

        /* Check the number of subtypes first, as the duplicate check below takes quadratic time. */
        if (strv_length(service->subtypes) > dnssd_subtypes_max())
                return json_log(variant, flags, SYNTHETIC_ERRNO(E2BIG),
                                "Too many DNS-SD service subtypes (maximum is %u).", dnssd_subtypes_max());

        STRV_FOREACH(subtype, service->subtypes) {
                if (!dns_subtype_name_is_valid(*subtype))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "DNS-SD service subtype '%s' is invalid.", *subtype);

                if (strv_contains_case(subtype + 1, *subtype))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "Duplicate DNS-SD service subtype '%s'.", *subtype);
        }

        /* Port 0 is used only by placeholder SRV records (RFC 6763 section 8). */
        if (service->port == 0)
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "DNS-SD service port must not be zero.");

        return 0;
}

int vl_method_register_dnssd_service(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));
        int r;

        if (m->mdns_support != RESOLVE_SUPPORT_YES)
                return sd_varlink_error(link, "io.systemd.Resolve.MulticastDNSDisabled", /* parameters= */ NULL);

        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service = new0(DnssdRegisteredService, 1);
        if (!service)
                return -ENOMEM;

        struct {
                const char *id;
                DnssdRegisteredService *service;
                int bind_to_connection;
        } p = {
                .service = service,
                .bind_to_connection = -1,
        };
        static const sd_json_dispatch_field dispatch_table[] = {
                VARLINK_DISPATCH_POLKIT_FIELD,
                { "id",               SD_JSON_VARIANT_STRING,  sd_json_dispatch_const_string,       voffsetof(p, id),                 SD_JSON_MANDATORY },
                { "context",          SD_JSON_VARIANT_OBJECT,  json_dispatch_dnssd_service_context, voffsetof(p, service),            SD_JSON_MANDATORY },
                { "bindToConnection", SD_JSON_VARIANT_BOOLEAN, sd_json_dispatch_tristate,           voffsetof(p, bind_to_connection), SD_JSON_NULLABLE  },
                {}
        };

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (!filename_part_is_valid(p.id))
                return sd_varlink_error_invalid_parameter_name(link, "id");

        /* The instance name template may contain invalid specifiers, or may be too long when rendered. */
        r = dnssd_render_instance_name(m, service, /* ret= */ NULL);
        if (r < 0) {
                log_debug_errno(r, "Failed to render instance name of DNS-SD service '%s': %m", p.id);
                return sd_varlink_error_invalid_parameter_name(link, "context");
        }

        r = varlink_verify_polkit_async(
                        link,
                        m->bus,
                        "org.freedesktop.resolve1.register-service",
                        /* details= */ NULL,
                        &m->polkit_registry);
        if (r <= 0)
                return r;

        service->id = strdup(p.id);
        if (!service->id)
                return -ENOMEM;

        service->config_source = RESOLVE_CONFIG_SOURCE_VARLINK;
        if (p.bind_to_connection != 0)
                service->varlink = sd_varlink_ref(link);

        r = dnssd_registered_service_add(m, service, /* replace= */ true);
        if (r == -E2BIG)
                return sd_varlink_error(link, "io.systemd.Resolve.TooManyDNSSDServices", /* parameters= */ NULL);
        if (r < 0)
                return r;

        TAKE_PTR(service);

        manager_refresh_rrs(m);

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

int vl_method_unregister_dnssd_service(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));
        struct {
                const char *id;
                int bind_to_connection;
        } p = {
                .bind_to_connection = -1,
        };
        static const sd_json_dispatch_field dispatch_table[] = {
                VARLINK_DISPATCH_POLKIT_FIELD,
                { "id",               SD_JSON_VARIANT_STRING,  sd_json_dispatch_const_string, voffsetof(p, id),                 SD_JSON_MANDATORY },
                { "bindToConnection", SD_JSON_VARIANT_BOOLEAN, sd_json_dispatch_tristate,     voffsetof(p, bind_to_connection), SD_JSON_NULLABLE  },
                {}
        };
        int r;

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        DnssdRegisteredService *s = hashmap_get(m->dnssd_registered_services, p.id);
        if (!s || dnssd_registered_service_is_mask(s))
                return sd_varlink_error(link, "io.systemd.Resolve.NoSuchDNSSDService", /* parameters= */ NULL);

        /* The client that registered the service may unregister it via the same connection without
         * authentication. */
        if (s->varlink != link) {
                r = varlink_verify_polkit_async(
                                link,
                                m->bus,
                                "org.freedesktop.resolve1.unregister-service",
                                /* details= */ NULL,
                                &m->polkit_registry);
                if (r <= 0)
                        return r;
        }

        r = dnssd_registered_service_mask(s, RESOLVE_CONFIG_SOURCE_VARLINK, p.bind_to_connection != 0 ? link : NULL);
        if (r < 0)
                return r;

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

int vl_method_revert_dnssd_services(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));
        static const sd_json_dispatch_field dispatch_table[] = {
                VARLINK_DISPATCH_POLKIT_FIELD,
                {}
        };
        int r;

        r = sd_varlink_dispatch(link, parameters, dispatch_table, /* userdata= */ NULL);
        if (r != 0)
                return r;

        r = varlink_verify_polkit_async(
                        link,
                        m->bus,
                        "org.freedesktop.resolve1.revert-services",
                        /* details= */ NULL,
                        &m->polkit_registry);
        if (r <= 0)
                return r;

        r = dnssd_revert(m);
        if (r < 0)
                return r;

        log_info("Varlink client reverted DNS-SD services.");

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

void dnssd_varlink_disconnect(Manager *m, sd_varlink *link) {
        assert(m);
        assert(link);

        /* Unregisters the services and masks bound to the connection. Unregistering a service may restore
         * another one, hence look up the next one from the beginning each time. */

        for (;;) {
                DnssdRegisteredService *s, *found = NULL;

                HASHMAP_FOREACH(s, m->dnssd_registered_services)
                        if (s->varlink == link) {
                                found = s;
                                break;
                        }

                if (!found)
                        return;

                log_debug("Varlink client of DNS-SD service '%s' vanished, unregistering.", found->id);
                dnssd_registered_service_unregister(found);
        }
}
