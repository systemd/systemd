/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "conf-files.h"
#include "conf-parser.h"
#include "constants.h"
#include "dns-answer.h"
#include "dns-def.h"
#include "dns-domain.h"
#include "dns-rr.h"
#include "env-util.h"
#include "errno-util.h"
#include "extract-word.h"
#include "hashmap.h"
#include "hexdecoct.h"
#include "log.h"
#include "parse-util.h"
#include "path-util.h"
#include "random-util.h"
#include "resolved-conf.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-zone.h"
#include "resolved-dnssd.h"
#include "resolved-dnssd-bus.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "set.h"
#include "specifier.h"
#include "stdio-util.h"
#include "string-util.h"
#include "strv.h"
#include "utf8.h"

#define DNSSD_SERVICE_DIRS ((const char* const*) CONF_PATHS_STRV("systemd/dnssd"))

DnssdTxtData* dnssd_txtdata_free(DnssdTxtData *txt_data) {
        if (!txt_data)
                return NULL;

        dns_resource_record_unref(txt_data->rr);
        dns_txt_item_free_all(txt_data->txts);

        return mfree(txt_data);
}

static DnssdTxtData* dnssd_txtdata_free_all(DnssdTxtData *txt_data) {
        DnssdTxtData *next;

        if (!txt_data)
                return NULL;

        next = txt_data->items_next;

        dnssd_txtdata_free(txt_data);

        return dnssd_txtdata_free_all(next);
}

static void dnssd_registered_service_unref_rrs(DnssdRegisteredService *s) {
        assert(s);

        s->ptr_rr = dns_resource_record_unref(s->ptr_rr);
        s->enumeration_ptr_rr = dns_resource_record_unref(s->enumeration_ptr_rr);
        FOREACH_ARRAY(rr, s->sub_ptr_rrs, s->n_sub_ptr_rrs)
                dns_resource_record_unref(*rr);
        s->sub_ptr_rrs = mfree(s->sub_ptr_rrs);
        s->n_sub_ptr_rrs = 0;
        s->srv_rr = dns_resource_record_unref(s->srv_rr);
        LIST_FOREACH(items, txt_data, s->txt_data_items)
                txt_data->rr = dns_resource_record_unref(txt_data->rr);
}

DnssdRegisteredService* dnssd_registered_service_free(DnssdRegisteredService *service) {
        if (!service)
                return NULL;

        if (service->manager)
                hashmap_remove_value(service->manager->dnssd_registered_services, service->id, service);

        sd_bus_track_unref(service->bus_track);
        sd_varlink_unref(service->varlink);

        dnssd_registered_service_unref_rrs(service);
        dnssd_txtdata_free_all(service->txt_data_items);

        free(service->path);
        free(service->id);
        free(service->type);
        strv_free(service->subtypes);
        free(service->name_template);

        return mfree(service);
}

DEFINE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
        dnssd_registered_service_hash_ops,
        char,
        string_hash_func,
        string_compare_func,
        DnssdRegisteredService,
        dnssd_registered_service_free);

DEFINE_PRIVATE_HASH_OPS_WITH_KEY_DESTRUCTOR(
        dnssd_rr_key_hash_ops,
        DnsResourceKey,
        dns_resource_key_hash_func,
        dns_resource_key_compare_func,
        dns_resource_key_unref);

static int dnssd_rr_set_put(Set **s, DnsResourceRecord *rr) {
        assert(s);

        if (!rr)
                return 0;

        return set_ensure_consume(s, &dns_resource_record_hash_ops, dns_resource_record_ref(rr));
}

static int dnssd_rr_key_set_put(Set **s, DnsResourceRecord *rr) {
        assert(s);

        if (!rr)
                return 0;

        return set_ensure_consume(s, &dnssd_rr_key_hash_ops, dns_resource_key_ref(rr->key));
}

static int dnssd_registered_services_collect_rrs(Manager *m, Set **ret_rrs, Set **ret_unique_keys) {
        _cleanup_set_free_ Set *rrs = NULL, *unique_keys = NULL;
        int r;

        assert(m);
        assert(ret_rrs);
        assert(ret_unique_keys);

        /* Collects the RRs of all services, and the keys of their unique RRs, i.e. the ones other than
         * PTRs, so that the ones still provided by them are looked up in constant time when another service
         * is withdrawn. */

        DnssdRegisteredService *s;
        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                FOREACH_ELEMENT(rr, ((DnsResourceRecord*[]) { s->ptr_rr, s->enumeration_ptr_rr, s->srv_rr })) {
                        r = dnssd_rr_set_put(&rrs, *rr);
                        if (r < 0)
                                return r;
                }

                FOREACH_ARRAY(rr, s->sub_ptr_rrs, s->n_sub_ptr_rrs) {
                        r = dnssd_rr_set_put(&rrs, *rr);
                        if (r < 0)
                                return r;
                }

                r = dnssd_rr_key_set_put(&unique_keys, s->srv_rr);
                if (r < 0)
                        return r;

                LIST_FOREACH(items, txt_data, s->txt_data_items) {
                        r = dnssd_rr_set_put(&rrs, txt_data->rr);
                        if (r < 0)
                                return r;

                        r = dnssd_rr_key_set_put(&unique_keys, txt_data->rr);
                        if (r < 0)
                                return r;
                }
        }

        *ret_rrs = TAKE_PTR(rrs);
        *ret_unique_keys = TAKE_PTR(unique_keys);
        return 0;
}

static void dnssd_zone_remove_rr(DnsScope *scope, Set *provided_rrs, DnsResourceRecord *rr) {
        assert(scope);

        if (!rr)
                return;

        /* Keep the RR if it is still provided by another service. */
        if (set_contains(provided_rrs, rr))
                return;

        dns_zone_remove_rr(&scope->zone, rr);
}

static int dnssd_registered_service_make_goodbye(
                DnssdRegisteredService *service,
                DnsScope *scope,
                Set *provided_rrs,
                Set *provided_unique_keys,
                DnsAnswer **ret) {

        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        int r;

        assert(service);
        assert(scope);
        assert(ret);

        /* Collects those of the service's RRs that are established in the scope's zone (or under
         * re-verification, in which case they are still served from the zone), flagged as goodbye (TTL 0),
         * so that only this service is withdrawn, and only where we actually asserted ownership of the
         * records, i.e. not while a record is still being probed for uniqueness, was withdrawn again after
         * a conflict, or was never published in this scope in the first place. Records at a name that lost
         * a conflict, and PTRs to such a name, are not included either, as the name is the winner's now.
         * RRs still provided by other services, e.g. the ones loaded again on reload, or the type
         * enumeration PTR while another service of the type is left, are not included. Neither are unique
         * RRs whose name and type are still provided by other services, e.g. the TXT records of a service
         * whose TXT data changed on reload: the goodbye carries the cache-flush bit, hence peers would also
         * drop the RRs that stay (RFC 6762 section 10.2). Instead, the announcement of the RRs that stay
         * flushes the old ones from peer caches (RFC 6762 section 8.4). */

        size_t n_rrs = 3 + service->n_sub_ptr_rrs;
        LIST_FOREACH(items, txt_data, service->txt_data_items)
                n_rrs++;

        answer = dns_answer_new(n_rrs);
        if (!answer)
                return -ENOMEM;

        _cleanup_free_ DnsResourceRecord **rrs = new(DnsResourceRecord*, 3 + service->n_sub_ptr_rrs);
        if (!rrs)
                return -ENOMEM;

        size_t k = 0;
        rrs[k++] = service->ptr_rr;
        rrs[k++] = service->enumeration_ptr_rr;
        rrs[k++] = service->srv_rr;
        FOREACH_ARRAY(rr, service->sub_ptr_rrs, service->n_sub_ptr_rrs)
                rrs[k++] = *rr;

        FOREACH_ARRAY(rr, rrs, k) {
                if (!*rr)
                        continue;

                DnsZoneItem *i = dns_zone_get(&scope->zone, *rr);
                if (!i || !dns_scope_wants_announce_item(i, /* goodbye= */ true, /* exiting= */ false))
                        continue;

                bool ptr = dns_resource_key_is_dnssd_ptr((*rr)->key);
                if (ptr ? set_contains(provided_rrs, *rr) : set_contains(provided_unique_keys, (*rr)->key))
                        continue;

                r = dns_answer_add(answer, *rr, /* ifindex= */ 0,
                                   ptr ? DNS_ANSWER_GOODBYE : (DNS_ANSWER_GOODBYE|DNS_ANSWER_CACHE_FLUSH),
                                   /* rrsig= */ NULL);
                if (r < 0)
                        return r;
        }

        LIST_FOREACH(items, txt_data, service->txt_data_items) {
                if (!txt_data->rr)
                        continue;

                DnsZoneItem *i = dns_zone_get(&scope->zone, txt_data->rr);
                if (!i || !dns_scope_wants_announce_item(i, /* goodbye= */ true, /* exiting= */ false))
                        continue;

                if (set_contains(provided_unique_keys, txt_data->rr->key))
                        continue;

                r = dns_answer_add(answer, txt_data->rr, /* ifindex= */ 0,
                                   DNS_ANSWER_GOODBYE|DNS_ANSWER_CACHE_FLUSH, /* rrsig= */ NULL);
                if (r < 0)
                        return r;
        }

        *ret = TAKE_PTR(answer);
        return 0;
}

static void dnssd_registered_service_withdraw_full(
                Manager *m,
                DnssdRegisteredService *service,
                Set *provided_rrs,
                Set *provided_unique_keys) {

        Link *l;
        int r;

        assert(m);
        assert(service);

        /* Sends goodbye messages for the service, and removes its RRs from all mDNS zones, except for the
         * RRs in provided_rrs, i.e. the ones still provided by other services. See
         * dnssd_registered_service_make_goodbye() for provided_unique_keys. The service must be already
         * dropped from the manager. */

        HASHMAP_FOREACH(l, m->links)
                FOREACH_ELEMENT(scope, ((DnsScope*[]) { l->mdns_ipv4_scope, l->mdns_ipv6_scope })) {
                        if (!*scope)
                                continue;

                        _cleanup_(dns_answer_unrefp) DnsAnswer *goodbye = NULL;

                        r = dnssd_registered_service_make_goodbye(service, *scope, provided_rrs, provided_unique_keys, &goodbye);
                        if (r >= 0)
                                r = dns_scope_send_goodbye(*scope, goodbye);
                        if (r < 0)
                                log_warning_errno(r, "Failed to send goodbye messages, ignoring: %m");

                        dnssd_zone_remove_rr(*scope, provided_rrs, service->ptr_rr);
                        dnssd_zone_remove_rr(*scope, provided_rrs, service->enumeration_ptr_rr);
                        FOREACH_ARRAY(rr, service->sub_ptr_rrs, service->n_sub_ptr_rrs)
                                dnssd_zone_remove_rr(*scope, provided_rrs, *rr);
                        dnssd_zone_remove_rr(*scope, provided_rrs, service->srv_rr);
                        LIST_FOREACH(items, txt_data, service->txt_data_items)
                                dnssd_zone_remove_rr(*scope, provided_rrs, txt_data->rr);
                }
}

static void dnssd_registered_service_withdraw(Manager *m, DnssdRegisteredService *service) {
        int r;

        assert(m);
        assert(service);

        _cleanup_set_free_ Set *provided_rrs = NULL, *provided_unique_keys = NULL;
        r = dnssd_registered_services_collect_rrs(m, &provided_rrs, &provided_unique_keys);
        if (r < 0)
                log_warning_errno(r, "Failed to collect resource records of DNS-SD services, ignoring: %m");

        dnssd_registered_service_withdraw_full(m, service, provided_rrs, provided_unique_keys);
}

static void dnssd_overridden_service_put(Manager *m, DnssdRegisteredService *service) {
        int r;

        assert(m);
        assert(service);
        assert(!service->manager);

        /* Keeps a service loaded from a .dnssd file and overridden by a service registered at runtime with
         * the same ID, to restore it when the latter is unregistered. This takes the ownership of the
         * passed object. */

        service->withdrawn = false;

        dnssd_registered_service_free(hashmap_remove(m->dnssd_overridden_services, service->id));

        r = hashmap_ensure_put(&m->dnssd_overridden_services, &dnssd_registered_service_hash_ops, service->id, service);
        if (r < 0) {
                log_warning_errno(r, "Failed to keep overridden DNS-SD service '%s', ignoring: %m", service->id);
                dnssd_registered_service_free(service);
        }
}

static bool dnssd_overridden_service_restore(Manager *m, const char *id) {
        int r;

        assert(m);
        assert(id);

        DnssdRegisteredService *service = hashmap_remove(m->dnssd_overridden_services, id);
        if (!service)
                return false;

        r = dnssd_registered_service_add(m, service, /* replace= */ false);
        if (r < 0) {
                log_warning_errno(r, "Failed to restore DNS-SD service '%s', ignoring: %m", id);
                dnssd_registered_service_free(service);
                return false;
        }

        return true;
}

void dnssd_registered_service_unregister(DnssdRegisteredService *service) {
        Manager *m = ASSERT_PTR(ASSERT_PTR(service)->manager);

        /* Takes the service out of service: sends goodbye messages for it, removes its RRs from all mDNS
         * zones, and drops it from the manager. If the service overrides a service loaded from a .dnssd
         * file, the latter is restored. Note that this also frees the passed object. */

        /* Drop the service from the manager first, hence its RRs are not considered to be still provided,
         * and the subsequent refresh will not simply add its RRs back. */
        hashmap_remove_value(m->dnssd_registered_services, service->id, service);
        service->manager = NULL;

        /* Restore the overridden service before withdrawing this one, so that goodbye messages are sent
         * only for the RRs not provided by the restored service. */
        (void) dnssd_overridden_service_restore(m, service->id);

        dnssd_registered_service_withdraw(m, service);
        dnssd_registered_service_free(service);

        manager_refresh_rrs(m);
}

static int dnssd_id_from_path(const char *path, char **ret_id) {
        int r;

        assert(path);
        assert(ret_id);

        _cleanup_free_ char *fn = NULL;
        r = path_extract_filename(path, &fn);
        if (r < 0)
                return r;

        char *d = endswith(fn, ".dnssd");
        if (!d)
                return -EINVAL;

        *d = '\0';

        *ret_id = TAKE_PTR(fn);
        return 0;
}

#define DNSSD_SERVICES_MAX_DEFAULT 1024U

unsigned dnssd_services_max(void) {
        static unsigned cached = 0;
        int r;

        /* The limit applies to all services, both loaded from .dnssd files and registered at runtime. */

        if (cached > 0)
                return cached;

        uint64_t value;
        r = secure_getenv_uint64("SYSTEMD_RESOLVED_DNSSD_SERVICES_MAX", &value);
        if (r < 0 && r != -ENXIO)
                log_warning_errno(r, "Failed to parse environment variable $SYSTEMD_RESOLVED_DNSSD_SERVICES_MAX, ignoring: %m");
        if (r < 0 || value == 0)
                cached = DNSSD_SERVICES_MAX_DEFAULT;
        else
                cached = MIN(value, (uint64_t) UINT_MAX);

        return cached;
}

static int dnssd_registered_service_ensure_txt(DnssdRegisteredService *service) {
        int r;

        assert(service);

        /* A service without TXT records still has an empty one (RFC 6763 section 6.1). */

        if (service->txt_data_items)
                return 0;

        _cleanup_(dnssd_txtdata_freep) DnssdTxtData *txt_data = new0(DnssdTxtData, 1);
        if (!txt_data)
                return -ENOMEM;

        r = dns_txt_item_new_empty(&txt_data->txts);
        if (r < 0)
                return r;

        LIST_PREPEND(items, service->txt_data_items, TAKE_PTR(txt_data));
        return 0;
}

int dnssd_registered_service_add(Manager *m, DnssdRegisteredService *service, bool replace) {
        int r;

        assert(m);
        assert(service);
        assert(service->id);
        assert(!service->manager);

        /* Attaches the service to the manager, and creates its RRs. They are published on the next
         * manager_refresh_rrs(). If a service with the same ID exists already, it is replaced if replace is
         * true, and -EEXIST is returned otherwise. Returns -E2BIG if there are too many services. */

        /* A mask is replaced by any registration. */
        DnssdRegisteredService *old = hashmap_get(m->dnssd_registered_services, service->id);
        if (old && !replace && !dnssd_registered_service_is_mask(old))
                return -EEXIST;

        if (!old && hashmap_size(m->dnssd_registered_services) >= dnssd_services_max())
                return -E2BIG;

        if (!dnssd_registered_service_is_mask(service)) {
                r = dnssd_registered_service_ensure_txt(service);
                if (r < 0)
                        return r;
        }

        /* If the service replaces one renamed on conflict, and the name is unchanged, keep the new name.
         * Otherwise, the service would probe the name it lost again, and would be renamed to yet another
         * name. */
        if (old && old->name_suffix > 0 && streq_ptr(old->name_template, service->name_template))
                service->name_suffix = old->name_suffix;

        service->manager = m;

        r = dnssd_update_rrs(service);
        if (r >= 0) {
                if (old)
                        r = hashmap_replace(m->dnssd_registered_services, service->id, service);
                else
                        r = hashmap_ensure_put(&m->dnssd_registered_services, &dnssd_registered_service_hash_ops, service->id, service);
        }
        if (r < 0) {
                service->manager = NULL;
                return r;
        }

        if (old) {
                /* Send goodbye messages for the RRs of the old service not provided by the new one. */
                old->manager = NULL;
                dnssd_registered_service_withdraw(m, old);

                if (old->config_source == RESOLVE_CONFIG_SOURCE_FILE)
                        dnssd_overridden_service_put(m, old);
                else
                        dnssd_registered_service_free(old);
        }

        return 0;
}

int dnssd_registered_service_mask(DnssdRegisteredService *service, ResolveConfigSource source, sd_varlink *link) {
        Manager *m = ASSERT_PTR(ASSERT_PTR(service)->manager);
        int r;

        /* Unregisters the service. If the service is loaded from a .dnssd file or overrides one, it is
         * replaced with a mask, so that the service loaded from the file is not published, even on reload,
         * until the mask is unregistered. If link is non-NULL, the mask is bound to it, and unregistered when
         * the client disconnects. Returns 1 if masked, 0 if simply unregistered. On success, the passed
         * object is freed, or kept to be restored later if it is loaded from a .dnssd file. */

        if (service->config_source != RESOLVE_CONFIG_SOURCE_FILE &&
            !hashmap_contains(m->dnssd_overridden_services, service->id)) {
                dnssd_registered_service_unregister(service);
                return 0;
        }

        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *mask = new0(DnssdRegisteredService, 1);
        if (!mask)
                return -ENOMEM;

        mask->config_source = source;
        mask->varlink = sd_varlink_ref(link);
        mask->id = strdup(service->id);
        if (!mask->id)
                return -ENOMEM;

        r = dnssd_registered_service_add(m, mask, /* replace= */ true);
        if (r < 0)
                return r;

        TAKE_PTR(mask);
        manager_refresh_rrs(m);
        return 1;
}

static int dnssd_registered_service_load(Manager *manager, const char *path) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service = NULL;
        _cleanup_free_ char *dropin_dirname = NULL;
        int r;

        assert(manager);
        assert(path);

        service = new0(DnssdRegisteredService, 1);
        if (!service)
                return log_oom();

        service->path = strdup(path);
        if (!service->path)
                return log_oom();

        r = dnssd_id_from_path(path, &service->id);
        if (r < 0)
                return log_warning_errno(r, "Failed to extract DNS-SD service id from '%s', ignoring: %m", path);

        dropin_dirname = strjoin(service->id, ".dnssd.d");
        if (!dropin_dirname)
                return log_oom();

        r = config_parse_many(
                        STRV_MAKE_CONST(path),
                        DNSSD_SERVICE_DIRS,
                        dropin_dirname,
                        "Service\0",
                        config_item_perf_lookup, resolved_dnssd_gperf_lookup,
                        CONFIG_PARSE_WARN,
                        service);
        if (r < 0)
                return r; /* config_parse_many() already logged. */

        if (!service->name_template)
                return log_warning_errno(SYNTHETIC_ERRNO(EINVAL),
                                         "%s: Service instance name is not specified, ignoring file.", path);

        if (!service->type)
                return log_warning_errno(SYNTHETIC_ERRNO(EINVAL),
                                         "%s: Service type is not specified, ignoring file.", path);

        /* Port 0 is used only by placeholder SRV records (RFC 6763 section 8). */
        if (service->port == 0)
                return log_warning_errno(SYNTHETIC_ERRNO(EINVAL),
                                         "%s: Service port is not specified, ignoring file.", path);

        /* Services registered or masked at runtime take precedence over .dnssd files. */
        DnssdRegisteredService *existing = hashmap_get(manager->dnssd_registered_services, service->id);
        if (existing && existing->config_source != RESOLVE_CONFIG_SOURCE_FILE) {
                log_debug("DNS-SD service '%s' is %s at runtime, not publishing %s.",
                          service->id, dnssd_registered_service_is_mask(existing) ? "masked" : "registered", path);
                dnssd_overridden_service_put(manager, TAKE_PTR(service));
                return 0;
        }

        r = dnssd_registered_service_add(manager, service, /* replace= */ false);
        if (r == -ENOMEM)
                return log_oom();
        if (r == -E2BIG)
                return log_warning_errno(r, "%s: Too many DNS-SD services (maximum is %u), ignoring file.",
                                         path, dnssd_services_max());
        if (r < 0)
                return log_warning_errno(r, "Failed to add DNS-SD service '%s', ignoring: %m", service->id);

        TAKE_PTR(service);

        return 0;
}

static int specifier_dnssd_hostname(char specifier, const void *data, const char *root, const void *userdata, char **ret) {
        const Manager *m = ASSERT_PTR(userdata);
        int r;

        assert(m->llmnr_hostname);

        /* The hostname is stored escaped, e.g. an IDN label as "b\195\188cher", but the instance name is
         * escaped as a whole later. */
        const char *p = m->llmnr_hostname;
        char label[DNS_LABEL_MAX + 1];
        r = dns_label_unescape(&p, label, sizeof(label), /* flags= */ 0);
        if (r < 0)
                return r;

        return strdup_to(ret, label);
}

static size_t dnssd_name_template_base_length(const char *template) {
        assert(template);

        /* Returns the length of the template without the trailing digits. */

        size_t n = strlen(template);
        while (n > 0 && ascii_isdigit(template[n - 1]))
                n--;

        return n;
}

void dnssd_registered_service_next_name(DnssdRegisteredService *s) {
        assert(s);
        assert(s->name_template);

        /* Picks a new name on conflict. The trailing number of the template, if any, is increased, e.g.
         * "Printer 2" → "Printer 7", and a number is appended otherwise. The original template is kept. */

        uint64_t u = s->name_suffix;
        if (u == 0 &&
            safe_atou64_full(s->name_template + dnssd_name_template_base_length(s->name_template), 10, &u) < 0)
                u = 0;
        if (u == 0 || u > UINT64_MAX - 11)
                u = 1;

        /* Similar to manager_next_random_name(), add a random value 1..10, see the comment there. */
        uint64_t a;
        random_bytes(&a, sizeof(a));
        s->name_suffix = u + 1 + a % 10;
}

int dnssd_render_instance_name(Manager *m, DnssdRegisteredService *s, char **ret) {
        static const Specifier specifier_table[] = {
                { 'a', specifier_architecture,   NULL },
                { 'b', specifier_boot_id,        NULL },
                { 'B', specifier_os_build_id,    NULL },
                { 'H', specifier_dnssd_hostname, NULL },
                { 'm', specifier_machine_id,     NULL },
                { 'o', specifier_os_id,          NULL },
                { 'v', specifier_kernel_release, NULL },
                { 'w', specifier_os_version_id,  NULL },
                { 'W', specifier_os_variant_id,  NULL },
                {}
        };
        _cleanup_free_ char *name = NULL;
        int r;

        assert(m);
        assert(s);
        assert(s->name_template);

        _cleanup_free_ char *base = NULL;
        const char *template = s->name_template;
        if (s->name_suffix > 0) {
                base = strndup(s->name_template, dnssd_name_template_base_length(s->name_template));
                if (!base)
                        return log_oom_debug();

                template = base;
        }

        r = specifier_printf(template, DNS_LABEL_MAX, specifier_table, /* root= */ NULL, m, &name);
        if (r < 0)
                return log_debug_errno(r, "Failed to replace specifiers: %m");

        if (s->name_suffix > 0) {
                char suffix[DECIMAL_STR_MAX(uint64_t)];
                xsprintf(suffix, "%" PRIu64, s->name_suffix);
                size_t k = strlen(suffix);

                /* Truncate the name at a character boundary, so that the result fits in a label. */
                size_t n = strlen(name);
                while (n > 0 && n + k > DNS_LABEL_MAX)
                        n -= utf8_last_length(name, n);
                name[n] = '\0';

                if (!strextend(&name, suffix))
                        return log_oom_debug();
        }

        if (!dns_service_name_is_valid(name))
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Service instance name '%s' is invalid.",
                                       name);

        if (ret)
                *ret = TAKE_PTR(name);

        return 0;
}

int dnssd_load(Manager *manager) {
        _cleanup_strv_free_ char **files = NULL;
        int r;

        assert(manager);

        if (manager->mdns_support != RESOLVE_SUPPORT_YES)
                return 0;

        r = conf_files_list_strv(&files, ".dnssd", /* root= */ NULL, CONF_FILES_WARN, DNSSD_SERVICE_DIRS);
        if (r < 0)
                return log_error_errno(r, "Failed to enumerate .dnssd files: %m");

        STRV_FOREACH_BACKWARDS(f, files)
                (void) dnssd_registered_service_load(manager, *f);

        return 0;
}

int dnssd_reload(Manager *m) {
        int r;

        assert(m);

        /* Drops the services loaded from .dnssd files, and loads the files again. */

        /* Allocate the array in advance, so that no service is lost on allocation failure after it is taken
         * out of the hashmap. */
        _cleanup_free_ DnssdRegisteredService **old =
                new0(DnssdRegisteredService*, hashmap_size(m->dnssd_registered_services));
        if (!old)
                return log_oom();

        size_t n_old = 0;
        DnssdRegisteredService *s;
        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                if (s->config_source != RESOLVE_CONFIG_SOURCE_FILE)
                        continue;

                hashmap_remove_value(m->dnssd_registered_services, s->id, s);
                s->manager = NULL;
                old[n_old++] = s;
        }

        /* The overridden services are loaded again too. They are not published, hence simply drop them. */
        m->dnssd_overridden_services = hashmap_free(m->dnssd_overridden_services);

        (void) dnssd_load(m);

        FOREACH_ARRAY(i, old, n_old) {
                DnssdRegisteredService *s_new = hashmap_get(m->dnssd_registered_services, (*i)->id);

                /* If the service was renamed on conflict, and the file still configures the same name, keep
                 * the new name. Otherwise, the service would probe the name it lost again, and would be
                 * renamed to yet another name. This must be done before the RRs are collected below. */
                if ((*i)->name_suffix > 0 &&
                    s_new &&
                    s_new->config_source == RESOLVE_CONFIG_SOURCE_FILE &&
                    streq(s_new->name_template, (*i)->name_template)) {

                        s_new->name_suffix = (*i)->name_suffix;

                        r = dnssd_update_rrs(s_new);
                        if (r < 0)
                                log_warning_errno(r, "Failed to create resource records for DNS-SD service '%s', ignoring: %m",
                                                  s_new->id);
                }
        }

        /* Withdraw the old services after the files are loaded again, so that goodbye messages are sent
         * only for the RRs that are not provided by the new services anymore. */
        _cleanup_set_free_ Set *provided_rrs = NULL, *provided_unique_keys = NULL;
        r = dnssd_registered_services_collect_rrs(m, &provided_rrs, &provided_unique_keys);
        if (r < 0)
                log_warning_errno(r, "Failed to collect resource records of DNS-SD services, ignoring: %m");

        FOREACH_ARRAY(i, old, n_old) {
                dnssd_registered_service_withdraw_full(m, *i, provided_rrs, provided_unique_keys);
                dnssd_registered_service_free(*i);
        }

        manager_refresh_rrs(m);

        return 0;
}

int dnssd_revert(Manager *m) {
        int r;

        assert(m);

        /* Drops the services and masks registered at runtime, and restores the services loaded from .dnssd
         * files they override. */

        /* Allocate the array in advance, so that no service is lost on allocation failure after it is taken
         * out of the hashmap. */
        _cleanup_free_ DnssdRegisteredService **old =
                new0(DnssdRegisteredService*, hashmap_size(m->dnssd_registered_services));
        if (!old)
                return -ENOMEM;

        size_t n_old = 0;
        DnssdRegisteredService *s;
        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                if (s->config_source == RESOLVE_CONFIG_SOURCE_FILE)
                        continue;

                hashmap_remove_value(m->dnssd_registered_services, s->id, s);
                s->manager = NULL;
                old[n_old++] = s;
        }

        /* Restore the overridden services before withdrawing the old ones, so that goodbye messages are sent
         * only for the RRs not provided by the restored services. */
        FOREACH_ARRAY(i, old, n_old)
                (void) dnssd_overridden_service_restore(m, (*i)->id);

        _cleanup_set_free_ Set *provided_rrs = NULL, *provided_unique_keys = NULL;
        r = dnssd_registered_services_collect_rrs(m, &provided_rrs, &provided_unique_keys);
        if (r < 0)
                log_warning_errno(r, "Failed to collect resource records of DNS-SD services, ignoring: %m");

        FOREACH_ARRAY(i, old, n_old) {
                dnssd_registered_service_withdraw_full(m, *i, provided_rrs, provided_unique_keys);
                dnssd_registered_service_free(*i);
        }

        manager_refresh_rrs(m);

        return 0;
}

static int dnssd_make_ptr_rr(const char *name, const char *target, DnsResourceRecord **ret) {
        assert(name);
        assert(target);
        assert(ret);

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr =
                dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, name);
        if (!rr)
                return -ENOMEM;

        rr->ttl = MDNS_DEFAULT_TTL;
        rr->ptr.name = strdup(target);
        if (!rr->ptr.name)
                return -ENOMEM;

        *ret = TAKE_PTR(rr);
        return 0;
}

int dnssd_update_rrs(DnssdRegisteredService *s) {
        _cleanup_free_ char *n = NULL, *service_name = NULL, *full_name = NULL, *sub_name = NULL;
        int r;

        assert(s);
        assert(s->manager);

        if (dnssd_registered_service_is_mask(s))
                return 0;

        assert(s->txt_data_items);

        dnssd_registered_service_unref_rrs(s);

        r = dnssd_render_instance_name(s->manager, s, &n);
        if (r < 0)
                return r;

        r = dns_name_concat(s->type, "local", /* flags= */ 0, &service_name);
        if (r < 0)
                return r;
        /* The instance name and the subtype may contain dots and backslashes (RFC 6763 sections 4.1.1 and
         * 7.2), hence they need to be escaped as single labels. */
        r = dns_service_join(n, s->type, "local", &full_name);
        if (r < 0)
                return r;
        if (!strv_isempty(s->subtypes)) {
                r = dns_name_concat("_sub", service_name, /* flags= */ 0, &sub_name);
                if (r < 0)
                        return r;
        }

        LIST_FOREACH(items, txt_data, s->txt_data_items) {
                txt_data->rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_TXT,
                                                            full_name);
                if (!txt_data->rr)
                        goto oom;

                txt_data->rr->ttl = MDNS_DEFAULT_TTL;
                txt_data->rr->txt.items = dns_txt_item_copy(txt_data->txts);
                if (!txt_data->rr->txt.items)
                        goto oom;
        }

        r = dnssd_make_ptr_rr(service_name, full_name, &s->ptr_rr);
        if (r < 0)
                goto fail;

        r = dnssd_make_ptr_rr("_services._dns-sd._udp.local", service_name, &s->enumeration_ptr_rr);
        if (r < 0)
                goto fail;

        if (!strv_isempty(s->subtypes)) {
                s->sub_ptr_rrs = new0(DnsResourceRecord*, strv_length(s->subtypes));
                if (!s->sub_ptr_rrs)
                        goto oom;

                STRV_FOREACH(subtype, s->subtypes) {
                        _cleanup_free_ char *escaped_subtype = NULL;
                        r = dns_label_escape_new(*subtype, strlen(*subtype), &escaped_subtype);
                        if (r < 0)
                                goto fail;

                        _cleanup_free_ char *selective_name = NULL;
                        r = dns_name_concat(escaped_subtype, sub_name, /* flags= */ 0, &selective_name);
                        if (r < 0)
                                goto fail;

                        r = dnssd_make_ptr_rr(selective_name, full_name, &s->sub_ptr_rrs[s->n_sub_ptr_rrs]);
                        if (r < 0)
                                goto fail;

                        s->n_sub_ptr_rrs++;
                }
        }

        s->srv_rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_SRV,
                                                 full_name);
        if (!s->srv_rr)
                goto oom;

        s->srv_rr->ttl = MDNS_DEFAULT_TTL;
        s->srv_rr->srv.priority = s->priority;
        s->srv_rr->srv.weight = s->weight;
        s->srv_rr->srv.port = s->port;
        s->srv_rr->srv.name = strdup(s->manager->mdns_hostname);
        if (!s->srv_rr->srv.name)
                goto oom;

        return 0;

oom:
        r = -ENOMEM;
fail:
        dnssd_registered_service_unref_rrs(s);
        return r;
}

static bool dnssd_txt_key_is_valid(const char *key) {
        /* RFC 6763 section 6.4: the key must be at least one character long, and consist of printable
         * US-ASCII characters (0x20-0x7E) except for '='. */

        if (isempty(key))
                return false;

        for (const char *p = key; *p; p++)
                if ((unsigned char) *p < 0x20 || (unsigned char) *p > 0x7E || *p == '=')
                        return false;

        return true;
}

static bool dnssd_txt_items_contain_key(DnsTxtItem *items, const char *key) {
        assert(key);

        /* Keys are case-insensitive (RFC 6763 section 6.4). */

        size_t n = strlen(key);
        LIST_FOREACH(items, i, items)
                if (i->length >= n &&
                    ascii_strcasecmp_n((const char*) i->data, key, n) == 0 &&
                    (i->length == n || i->data[n] == '='))
                        return true;

        return false;
}

/* RFC 6763 section 6.8: Having multiple TXT records for a service is very rare. Hence, a small limit is
 * enough by default. */
#define DNSSD_TXT_RECORDS_MAX_DEFAULT 16U

unsigned dnssd_txt_records_max(void) {
        static unsigned cached = 0;
        int r;

        if (cached > 0)
                return cached;

        uint64_t value;
        r = secure_getenv_uint64("SYSTEMD_RESOLVED_DNSSD_TXT_RECORDS_MAX", &value);
        if (r < 0 && r != -ENXIO)
                log_warning_errno(r, "Failed to parse environment variable $SYSTEMD_RESOLVED_DNSSD_TXT_RECORDS_MAX, ignoring: %m");
        if (r < 0 || value == 0)
                cached = DNSSD_TXT_RECORDS_MAX_DEFAULT;
        else
                cached = MIN(value, (uint64_t) UINT_MAX);

        return cached;
}

/* A service usually has only a few subtypes (RFC 6763 section 7.1). Hence, a small limit is enough by
 * default. */
#define DNSSD_SUBTYPES_MAX_DEFAULT 16U

unsigned dnssd_subtypes_max(void) {
        static unsigned cached = 0;
        int r;

        if (cached > 0)
                return cached;

        uint64_t value;
        r = secure_getenv_uint64("SYSTEMD_RESOLVED_DNSSD_SUBTYPES_MAX", &value);
        if (r < 0 && r != -ENXIO)
                log_warning_errno(r, "Failed to parse environment variable $SYSTEMD_RESOLVED_DNSSD_SUBTYPES_MAX, ignoring: %m");
        if (r < 0 || value == 0)
                cached = DNSSD_SUBTYPES_MAX_DEFAULT;
        else
                cached = MIN(value, (uint64_t) UINT_MAX);

        return cached;
}

static int dnssd_txt_item_new_from_data(const char *key, const void *data, const size_t size, DnsTxtItem **ret_item) {
        size_t length;
        DnsTxtItem *i;

        assert(key);
        assert(data || size == 0);
        assert(ret_item);

        length = strlen(key);

        /* NULL data means the key has no value, which is different from an empty value. */
        if (data)
                length += size + 1; /* size of data plus '=' */

        if (length > DNS_CHARACTER_STRING_MAX)
                return -E2BIG;

        i = malloc0(offsetof(DnsTxtItem, data) + length + 1); /* for safety reasons we add an extra NUL byte */
        if (!i)
                return -ENOMEM;

        memcpy(i->data, key, strlen(key));
        if (data) {
                memcpy(i->data + strlen(key), "=", 1);
                memcpy(i->data + strlen(key) + 1, data, size);
        }
        i->length = length;

        *ret_item = TAKE_PTR(i);

        return 0;
}

int dnssd_txt_data_add_item(DnssdTxtData *txt_data, const char *key, const void *data, size_t size) {
        int r;

        assert(txt_data);
        assert(key);
        assert(data || size == 0);

        /* Appends an item to the TXT record. NULL data means the key has no value. Returns -EINVAL if the
         * key is invalid, -EEXIST if the key is already in the record, -E2BIG if the item is too long, and
         * -EMSGSIZE if the record would become too large. */

        if (!dnssd_txt_key_is_valid(key))
                return -EINVAL;

        /* RFC 6763 section 6.4 says a key should not appear more than once in a TXT record. */
        if (dnssd_txt_items_contain_key(txt_data->txts, key))
                return -EEXIST;

        _cleanup_free_ DnsTxtItem *i = NULL;
        r = dnssd_txt_item_new_from_data(key, data, size, &i);
        if (r < 0)
                return r;

        size_t txt_size = 1 + i->length; /* length octet and data */
        DnsTxtItem *last = NULL;
        LIST_FOREACH(items, j, txt_data->txts) {
                txt_size += 1 + j->length;
                last = j;
        }
        if (txt_size > DNSSD_TXT_SIZE_MAX)
                return -EMSGSIZE;

        LIST_INSERT_AFTER(items, txt_data->txts, last, TAKE_PTR(i));
        return 0;
}

int dnssd_signal_conflict(Manager *manager, const char *name) {
        DnssdRegisteredService *s;
        int r, ret = 0;

        assert(manager);

        /* Mark all services under the name, as they all lost it. */

        HASHMAP_FOREACH(s, manager->dnssd_registered_services) {
                /* Already awaiting a new name, or without records after a failed render. */
                if (s->withdrawn || !s->srv_rr)
                        continue;

                if (dns_name_equal(dns_resource_key_name(s->srv_rr->key), name) <= 0)
                        continue;

                /* Mark the service even if the bus is not ready, so that it is renamed. */
                s->withdrawn = true;

                r = bus_dnssd_send_conflicted(s);
                if (r < 0)
                        RET_GATHER(ret, log_error_errno(r, "Failed to send Conflicted signal for DNS-SD service '%s': %m", s->id));
        }

        return ret;
}

int config_parse_dnssd_name(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        static const Specifier specifier_table[] = {
                { 'a', specifier_architecture,    NULL },
                { 'b', specifier_boot_id,         NULL },
                { 'B', specifier_os_build_id,     NULL },
                { 'H', specifier_hostname,        NULL }, /* We will use specifier_dnssd_hostname(). */
                { 'm', specifier_machine_id,      NULL },
                { 'o', specifier_os_id,           NULL },
                { 'v', specifier_kernel_release,  NULL },
                { 'w', specifier_os_version_id,   NULL },
                { 'W', specifier_os_variant_id,   NULL },
                {}
        };
        DnssdRegisteredService *s = ASSERT_PTR(userdata);
        _cleanup_free_ char *name = NULL;
        int r;

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue)) {
                s->name_template = mfree(s->name_template);
                return 0;
        }

        r = specifier_printf(rvalue, DNS_LABEL_MAX, specifier_table, /* root= */ NULL, /* userdata= */ NULL, &name);
        if (r < 0) {
                log_syntax(unit, LOG_WARNING, filename, line, r,
                           "Invalid service instance name template '%s', ignoring assignment: %m", rvalue);
                return 0;
        }

        if (!dns_service_name_is_valid(name)) {
                log_syntax(unit, LOG_WARNING, filename, line, 0,
                           "Service instance name template '%s' renders to invalid name '%s'. Ignoring assignment.",
                           rvalue, name);
                return 0;
        }

        return free_and_strdup_warn(&s->name_template, rvalue);
}

int config_parse_dnssd_type(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        DnssdRegisteredService *s = ASSERT_PTR(userdata);
        int r;

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue)) {
                s->type = mfree(s->type);
                return 0;
        }

        if (!dnssd_srv_type_is_valid_full(rvalue, /* strict= */ true)) {
                log_syntax(unit, LOG_WARNING, filename, line, 0, "Invalid service type, ignoring: %s", rvalue);
                return 0;
        }

        r = free_and_strdup(&s->type, rvalue);
        if (r < 0)
                return log_oom();

        return 0;
}

int config_parse_dnssd_subtype(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        DnssdRegisteredService *s = ASSERT_PTR(userdata);
        int r;

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue)) {
                s->subtypes = strv_free(s->subtypes);
                return 0;
        }

        _cleanup_strv_free_ char **l = NULL;
        size_t n = strv_length(s->subtypes);
        for (const char *p = rvalue;;) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&p, &word, /* separators= */ NULL,
                                       EXTRACT_UNQUOTE|EXTRACT_CUNESCAPE|EXTRACT_UNESCAPE_RELAX);
                if (r == -ENOMEM)
                        return log_oom();
                if (r < 0) {
                        log_syntax(unit, LOG_WARNING, filename, line, r, "Invalid syntax, ignoring: %s", rvalue);
                        return 0;
                }
                if (r == 0)
                        break;

                if (!dns_subtype_name_is_valid(word)) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0, "Invalid service subtype, ignoring: %s", word);
                        continue;
                }

                /* DNS names are case-insensitive. */
                if (strv_contains_case(s->subtypes, word) || strv_contains_case(l, word)) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0, "Duplicate service subtype, ignoring: %s", word);
                        continue;
                }

                if (n >= dnssd_subtypes_max()) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0,
                                   "Too many service subtypes (maximum is %u), ignoring assignment.",
                                   dnssd_subtypes_max());
                        return 0;
                }

                if (strv_consume(&l, TAKE_PTR(word)) < 0)
                        return log_oom();
                n++;
        }

        /* Apply the words only after the whole value is parsed, as invalid syntax makes it ignored. */
        if (strv_extend_strv_consume(&s->subtypes, TAKE_PTR(l), /* filter_duplicates= */ false) < 0)
                return log_oom();

        return 0;
}

int config_parse_dnssd_txt(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        _cleanup_(dnssd_txtdata_freep) DnssdTxtData *txt_data = NULL;
        DnssdRegisteredService *s = ASSERT_PTR(userdata);

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue)) {
                /* Flush out collected items */
                s->txt_data_items = dnssd_txtdata_free_all(s->txt_data_items);
                return 0;
        }

        size_t n_txt = 0;
        LIST_FOREACH(items, t, s->txt_data_items)
                n_txt++;
        if (n_txt >= dnssd_txt_records_max()) {
                log_syntax(unit, LOG_WARNING, filename, line, 0,
                           "Too many TXT records (maximum is %u), ignoring assignment.",
                           dnssd_txt_records_max());
                return 0;
        }

        txt_data = new0(DnssdTxtData, 1);
        if (!txt_data)
                return log_oom();

        for (const char *p = rvalue;;) {
                _cleanup_free_ char *word = NULL, *key = NULL, *value = NULL;
                _cleanup_free_ void *decoded = NULL;
                size_t length = 0;
                int r;

                r = extract_first_word(&p, &word, /* separators= */ NULL,
                                       EXTRACT_UNQUOTE|EXTRACT_CUNESCAPE|EXTRACT_UNESCAPE_RELAX);
                if (r == 0)
                        break;
                if (r == -ENOMEM)
                        return log_oom();
                if (r < 0) {
                        log_syntax(unit, LOG_WARNING, filename, line, r, "Invalid syntax, ignoring: %s", rvalue);
                        return 0;
                }

                /* Note, "key" (without "=") and "key=" (with empty value) have different meanings. */
                r = split_pair(word, "=", &key, &value);
                if (r == -ENOMEM)
                        return log_oom();
                if (r == -EINVAL)
                        key = TAKE_PTR(word);

                switch (ltype) {

                case DNS_TXT_ITEM_DATA:
                        if (value) {
                                r = unbase64mem(value, &decoded, &length);
                                if (r == -ENOMEM)
                                        return log_oom();
                                if (r < 0) {
                                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                                   "Invalid base64 encoding, ignoring: %s", value);
                                        continue;
                                }
                        }

                        r = dnssd_txt_data_add_item(txt_data, key, decoded, length);
                        break;

                case DNS_TXT_ITEM_TEXT:
                        r = dnssd_txt_data_add_item(txt_data, key, value, strlen_ptr(value));
                        break;

                default:
                        assert_not_reached();
                }
                switch (r) {
                case 0:
                        break;
                case -ENOMEM:
                        return log_oom();
                case -EINVAL:
                        log_syntax(unit, LOG_WARNING, filename, line, r, "Invalid key, ignoring: %s", key);
                        break;
                case -EEXIST:
                        log_syntax(unit, LOG_WARNING, filename, line, r, "Duplicate key, ignoring: %s", key);
                        break;
                case -E2BIG:
                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                   "TXT item for key '%s' is too long (maximum is %i bytes), ignoring.",
                                   key, DNS_CHARACTER_STRING_MAX);
                        break;
                case -EMSGSIZE:
                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                   "TXT record is too large (maximum is %u bytes), ignoring assignment.",
                                   DNSSD_TXT_SIZE_MAX);
                        return 0;
                default:
                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                   "Failed to create TXT item for key '%s', ignoring: %m", key);
                }
        }

        if (txt_data->txts) {
                LIST_PREPEND(items, s->txt_data_items, txt_data);
                TAKE_PTR(txt_data);
        }

        return 0;
}
