/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "dns-rr.h"
#include "hashmap.h"
#include "json-util.h"
#include "list.h"
#include "resolved-conf.h"
#include "resolved-dnssd.h"
#include "resolved-dnssd-varlink.h"
#include "resolved-manager.h"
#include "string-table.h"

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
