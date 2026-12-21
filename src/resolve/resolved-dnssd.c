/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"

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
#include "path-util.h"
#include "resolved-conf.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-zone.h"
#include "resolved-dnssd.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "resolved-mdns.h"
#include "set.h"
#include "specifier.h"
#include "string-util.h"
#include "strv.h"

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

DnssdRegisteredService* dnssd_registered_service_free(DnssdRegisteredService *service) {
        if (!service)
                return NULL;

        if (service->manager)
                hashmap_remove_value(service->manager->dnssd_registered_services, service->id, service);

        sd_bus_track_unref(service->bus_track);

        dns_resource_record_unref(service->ptr_rr);
        dns_resource_record_unref(service->sub_ptr_rr);
        dns_resource_record_unref(service->srv_rr);

        dnssd_txtdata_free_all(service->txt_data_items);

        free(service->path);
        free(service->id);
        free(service->type);
        free(service->subtype);
        free(service->name_template);
        free(service->config_name_template);

        return mfree(service);
}

DEFINE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
        dnssd_registered_service_hash_ops,
        char,
        string_hash_func,
        string_compare_func,
        DnssdRegisteredService,
        dnssd_registered_service_free);

/* The service type's enumeration PTR (RFC 6763 section 9), identical to the announced one. */
static int dnssd_registered_service_enumeration_ptr_new(
                const DnssdRegisteredService *s,
                DnsResourceRecord **ret) {

        _cleanup_free_ char *service_name = NULL;
        int r;

        assert(s);
        assert(ret);

        r = dns_name_concat(s->type, "local", /* flags= */ 0, &service_name);
        if (r < 0)
                return r;

        return mdns_enumeration_service_ptr_new(service_name, ret);
}

/* Collect the records a registered service publishes itself, as plain records: the per-scope withdrawal
 * assigns the goodbye flags. */
static int dnssd_registered_service_own_rrs(const DnssdRegisteredService *s, DnsAnswer **answer) {
        DnsResourceRecord *rr;
        int r;

        assert(s);
        assert(answer);

        FOREACH_ARGUMENT(rr, s->ptr_rr, s->sub_ptr_rr, s->srv_rr) {
                if (!rr)
                        continue;

                r = dns_answer_add_extend(answer, rr, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL);
                if (r < 0)
                        return r;
        }

        LIST_FOREACH(items, txt_data, s->txt_data_items) {
                if (!txt_data->rr)
                        continue;

                r = dns_answer_add_extend(answer, txt_data->rr, /* ifindex= */ 0, /* flags= */ 0,
                                          /* rrsig= */ NULL);
                if (r < 0)
                        return r;
        }

        return 0;
}

/* The same, plus its type's enumeration PTR (RFC 6763 section 9). */
static int dnssd_registered_service_collect_rrs(const DnssdRegisteredService *s, DnsAnswer **answer) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *enumeration_rr = NULL;
        int r;

        assert(s);
        assert(answer);

        r = dnssd_registered_service_enumeration_ptr_new(s, &enumeration_rr);
        if (r < 0)
                return r;

        r = dns_answer_add_extend(answer, enumeration_rr, /* ifindex= */ 0, /* flags= */ 0,
                                  /* rrsig= */ NULL);
        if (r < 0)
                return r;

        return dnssd_registered_service_own_rrs(s, answer);
}

/* Withdraw the records on every mDNS scope. Best effort: failures are logged, the records go away either
 * way. */
static void dnssd_withdraw_rrs(Manager *m, DnsAnswer *answer) {
        assert(m);

        if (dns_answer_isempty(answer))
                return;

        log_debug("Withdrawing %zu DNS-SD record(s).", dns_answer_size(answer));

        FOREACH_MDNS_SCOPE(scope, m->dns_scopes)
                dns_scope_withdraw_rrs(scope, answer);
}

/* Collect the records of every registered service but 'except', their types' enumeration PTRs
 * included, into a set: a record that another service still publishes must not be withdrawn. */
static int dnssd_collect_published_rrs(Manager *m, const DnssdRegisteredService *except, Set **ret) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *published = NULL;
        _cleanup_set_free_ Set *index = NULL;
        DnssdRegisteredService *s;
        DnsResourceRecord *rr;
        int r;

        assert(m);
        assert(ret);

        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                /* A service whose records failed to render publishes nothing, not even its type's
                 * enumeration PTR. */
                if (s == except || !s->srv_rr)
                        continue;

                r = dnssd_registered_service_collect_rrs(s, &published);
                if (r < 0)
                        return r;
        }

        DNS_ANSWER_FOREACH(rr, published) {
                /* The set takes its own reference, as 'published' is freed on return. */
                r = set_ensure_consume(&index, &dns_resource_record_hash_ops, dns_resource_record_ref(rr));
                if (r < 0)
                        return r;
        }

        *ret = TAKE_PTR(index);
        return 0;
}

/* Take a record out of every mDNS zone without a goodbye, as other data under its name and type replaces it
 * (RFC 6762 section 8.4). Only that data's announcement carries the cache-flush bit that drops the old
 * record from peer caches, so mark the scopes that held it as owing one: the link update after a reload
 * announces them anyway, and after an unregister the announcement pass does, e.g. for the TXT of another
 * service configured with the same name and type. */
static void dnssd_remove_superseded_rr(Manager *m, DnsResourceRecord *rr) {
        assert(m);
        assert(rr);

        FOREACH_MDNS_SCOPE(scope, m->dns_scopes) {
                if (!dns_zone_get(&scope->zone, rr))
                        continue;

                dns_zone_remove_rr(&scope->zone, rr);
                scope->announced = false;
        }
}

/* Withdraw the candidate records that no registered service other than 'except' publishes identically. */
int dnssd_withdraw_filtered(Manager *m, DnsAnswer *candidates, const DnssdRegisteredService *except) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *stale = NULL, *superseded = NULL;
        _cleanup_set_free_ Set *published = NULL, *published_keys = NULL;
        DnsResourceRecord *rr;
        DnsAnswerItem *item;
        int r, ret = 0;

        assert(m);

        /* A reload on a host without .dnssd services has nothing to withdraw: skip building the index. */
        if (dns_answer_isempty(candidates))
                return 0;

        r = dnssd_collect_published_rrs(m, except, &published);
        if (r < 0) {
                /* Without the index, a goodbye could hit records that another service still publishes,
                 * so send none. On reload, take every candidate out of the zones: the link update after
                 * the reload puts back what is still registered. On unregister, the caller does that. */
                if (!except)
                        DNS_ANSWER_FOREACH_ITEM(item, candidates)
                                FOREACH_MDNS_SCOPE(scope, m->dns_scopes)
                                        dns_zone_remove_rr(&scope->zone, item->rr);
                return r;
        }

        /* The names and types of the unique records still published. The keys belong to the records in
         * 'published', which outlives this set. If the set cannot be built, the records below just get
         * their goodbyes. */
        SET_FOREACH(rr, published)
                if (!dns_resource_key_is_dnssd_ptr(rr->key) &&
                    set_ensure_put(&published_keys, &dns_resource_key_hash_ops, rr->key) < 0) {
                        published_keys = set_free(published_keys);
                        break;
                }

        DNS_ANSWER_FOREACH_ITEM(item, candidates) {
                if (set_contains(published, item->rr))
                        continue;

                /* A unique record that a remaining service publishes with other data, e.g. an SRV with a
                 * new port after a reload, gets no goodbye (RFC 6762 section 8.4): the new record's
                 * announcement carries the cache-flush bit, which drops it from peer caches. It leaves the
                 * zones only once the goodbyes are picked, so that a PTR to its name, e.g. a subtype PTR
                 * that the reload dropped, is judged with it still there. */
                if (set_contains(published_keys, item->rr->key)) {
                        if (dns_answer_add_extend_full(&superseded, item->rr, item->ifindex, item->flags,
                                                       item->rrsig, item->until) < 0)
                                dnssd_remove_superseded_rr(m, item->rr);
                        continue;
                }

                r = dns_answer_add_extend_full(&stale, item->rr, item->ifindex,
                                               item->flags, item->rrsig, item->until);
                if (r < 0) {
                        /* Skip the goodbye for this record, but still remove it from the zones,
                         * since on reload nothing else does. */
                        FOREACH_MDNS_SCOPE(scope, m->dns_scopes)
                                dns_zone_remove_rr(&scope->zone, item->rr);
                        RET_GATHER(ret, r);
                }
        }

        /* What was collected still goes out. */
        dnssd_withdraw_rrs(m, stale);

        DNS_ANSWER_FOREACH(rr, superseded)
                dnssd_remove_superseded_rr(m, rr);

        return ret;
}

/* Take the service's records out of every mDNS zone, without a goodbye. Its type's enumeration PTR
 * stays. */
static void dnssd_registered_service_remove_from_zones(DnssdRegisteredService *s) {
        DnsResourceRecord *rr;

        assert(s);
        assert(s->manager);

        FOREACH_MDNS_SCOPE(scope, s->manager->dns_scopes) {
                FOREACH_ARGUMENT(rr, s->ptr_rr, s->sub_ptr_rr, s->srv_rr)
                        dns_zone_remove_rr(&scope->zone, rr);

                LIST_FOREACH(items, txt_data, s->txt_data_items)
                        dns_zone_remove_rr(&scope->zone, txt_data->rr);
        }
}

/* Withdraw the service's records with a goodbye. Whatever fails, they still leave the zones, so that
 * resolved does not keep answering and re-announcing for a service that is gone; the caller's refresh then
 * drops the type's enumeration PTR. */
static int dnssd_registered_service_withdraw(DnssdRegisteredService *s) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        int r;

        assert(s);
        assert(s->manager);

        r = dnssd_registered_service_collect_rrs(s, &answer);
        if (r < 0) {
                dnssd_registered_service_remove_from_zones(s);
                return r;
        }

        r = dnssd_withdraw_filtered(s->manager, answer, s);
        if (r < 0)
                dnssd_registered_service_remove_from_zones(s);

        return r;
}

void dnssd_registered_service_unregister(DnssdRegisteredService *service) {
        int r;

        assert(service);

        Manager *m = ASSERT_PTR(service->manager);

        /* Takes the service out of service: withdraws its records from the mDNS zones, with goodbyes where
         * due, and drops it from the manager. Note that this also frees the passed object. */

        r = dnssd_registered_service_withdraw(service);
        if (r < 0)
                log_warning_errno(r, "Failed to send goodbye messages, ignoring: %m");

        /* This drops the service from the manager's hashmap, hence the refresh below will not simply add
         * its RRs back. */
        dnssd_registered_service_free(service);

        /* Only after a failed withdrawal, for the type enumeration PTR it may have left behind: the
         * refresh puts every other service back into probing. */
        if (r < 0) {
                manager_refresh_rrs(m);
                return;
        }

        /* The withdrawal stops the service's probes without completing them, so none of them runs the
         * announcement pass that a probe runs when it ends without an answer. Other services may be waiting
         * for that pass: to be announced after their own probing, or renamed after a conflict. Run it on the
         * scopes that still owe an announcement. */
        FOREACH_MDNS_SCOPE(scope, m->dns_scopes)
                if (!scope->announced && link_get_mdns_support(scope->link) == RESOLVE_SUPPORT_YES)
                        (void) dns_scope_announce(scope, /* goodbye= */ false);
}

void dnssd_registered_service_clear_on_reload(Hashmap *services) {
        DnssdRegisteredService *service;

        HASHMAP_FOREACH(service, services)
                if (service->config_source == RESOLVE_CONFIG_SOURCE_FILE) {
                        hashmap_remove(services, service->id);
                        dnssd_registered_service_free(service);
                }
}

/* A reload loads the .dnssd files anew, which gives a service renamed after a conflict its configured name
 * back: it would probe the name it lost and lose again. Note the new names, keyed by the service and the
 * name its file configured, so that dnssd_restore_renamed_names() can keep them. Best effort. */
void dnssd_snapshot_renamed_names(Manager *m, Hashmap **ret) {
        _cleanup_hashmap_free_ Hashmap *renamed = NULL;
        DnssdRegisteredService *s;
        int r;

        assert(m);
        assert(ret);

        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                _cleanup_free_ char *key = NULL, *name_template = NULL;

                if (s->config_source != RESOLVE_CONFIG_SOURCE_FILE || !s->config_name_template ||
                    streq(s->name_template, s->config_name_template))
                        continue;

                key = strjoin(s->id, "\n", s->config_name_template);
                name_template = strdup(s->name_template);
                if (!key || !name_template) {
                        log_oom_debug();
                        continue;
                }

                r = hashmap_ensure_put(&renamed, &string_hash_ops_free_free, key, name_template);
                if (r < 0) {
                        log_debug_errno(r,
                                        "Failed to note the new name of DNS-SD service '%s', ignoring: %m",
                                        s->id);
                        continue;
                }

                TAKE_PTR(key);
                TAKE_PTR(name_template);
        }

        *ret = TAKE_PTR(renamed);
}

/* Give the services loaded anew the names noted by dnssd_snapshot_renamed_names(), where the file still
 * configures the same name. */
void dnssd_restore_renamed_names(Manager *m, Hashmap *renamed) {
        DnssdRegisteredService *s;
        int r;

        assert(m);

        if (hashmap_isempty(renamed))
                return;

        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                _cleanup_free_ char *key = NULL;
                const char *name_template;

                if (s->config_source != RESOLVE_CONFIG_SOURCE_FILE || !s->config_name_template)
                        continue;

                key = strjoin(s->id, "\n", s->config_name_template);
                if (!key) {
                        log_oom_debug();
                        continue;
                }

                name_template = hashmap_get(renamed, key);
                if (!name_template)
                        continue;

                r = free_and_strdup(&s->name_template, name_template);
                if (r < 0) {
                        log_oom_debug();
                        continue;
                }

                r = dnssd_update_rrs(s);
                if (r < 0)
                        log_warning_errno(r, "Failed to render renamed DNS-SD service '%s', ignoring: %m",
                                          s->id);
        }
}

/* Collect the records of all services loaded from .dnssd files. Best effort: a failure for one service
 * does not stop the others. */
void dnssd_snapshot_file_service_rrs(Manager *m, DnsAnswer **ret) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnssdRegisteredService *s;
        int r;

        assert(m);
        assert(ret);

        HASHMAP_FOREACH(s, m->dnssd_registered_services) {
                if (s->config_source != RESOLVE_CONFIG_SOURCE_FILE)
                        continue;

                r = dnssd_registered_service_collect_rrs(s, &answer);
                if (r < 0)
                        log_warning_errno(r, "Failed to snapshot DNS-SD service '%s', ignoring: %m", s->id);
        }

        *ret = TAKE_PTR(answer);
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

static int dnssd_registered_service_load(Manager *manager, const char *path) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service = NULL;
        _cleanup_(dnssd_txtdata_freep) DnssdTxtData *txt_data = NULL;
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

        service->config_name_template = strdup(service->name_template);
        if (!service->config_name_template)
                return log_oom();

        if (!service->type)
                return log_warning_errno(SYNTHETIC_ERRNO(EINVAL),
                                         "%s: Service type is not specified, ignoring file.", path);

        /* Port 0 is used only by placeholder SRV records (RFC 6763 section 8). */
        if (service->port == 0)
                return log_warning_errno(SYNTHETIC_ERRNO(EINVAL),
                                         "%s: Service port is not specified, ignoring file.", path);

        if (!service->txt_data_items) {
                txt_data = new0(DnssdTxtData, 1);
                if (!txt_data)
                        return log_oom();

                r = dns_txt_item_new_empty(&txt_data->txts);
                if (r < 0)
                        return log_oom();

                LIST_PREPEND(items, service->txt_data_items, txt_data);
                TAKE_PTR(txt_data);
        }

        if (hashmap_size(manager->dnssd_registered_services) >= dnssd_services_max())
                return log_warning_errno(SYNTHETIC_ERRNO(E2BIG),
                                         "%s: Too many DNS-SD services (maximum is %u), ignoring file.",
                                         path, dnssd_services_max());

        r = hashmap_ensure_put(&manager->dnssd_registered_services, &dnssd_registered_service_hash_ops, service->id, service);
        if (r < 0)
                return log_warning_errno(r, "Failed to add DNS-SD service '%s', ignoring: %m", service->id);

        service->manager = manager;

        r = dnssd_update_rrs(service);
        if (r < 0)
                return log_warning_errno(r, "Failed to create resource records for DNS-SD service '%s', ignoring: %m", service->id);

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

static int dnssd_render_name_template(Manager *m, const char *name_template, size_t max, char **ret) {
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

        assert(m);
        assert(name_template);
        assert(ret);

        return specifier_printf(name_template, max, specifier_table, /* root= */ NULL, m, ret);
}

int dnssd_render_instance_name(Manager *m, DnssdRegisteredService *s, char **ret) {
        _cleanup_free_ char *name = NULL;
        int r;

        assert(m);
        assert(s);
        assert(s->name_template);

        r = dnssd_render_name_template(m, s->name_template, DNS_LABEL_MAX, &name);
        if (r < 0)
                return log_debug_errno(r, "Failed to replace specifiers: %m");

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

int dnssd_update_rrs(DnssdRegisteredService *s) {
        _cleanup_free_ char *n = NULL, *service_name = NULL, *full_name = NULL, *sub_name = NULL, *selective_name = NULL;
        int r;

        assert(s);
        assert(s->txt_data_items);
        assert(s->manager);

        s->ptr_rr = dns_resource_record_unref(s->ptr_rr);
        s->sub_ptr_rr = dns_resource_record_unref(s->sub_ptr_rr);
        s->srv_rr = dns_resource_record_unref(s->srv_rr);
        LIST_FOREACH(items, txt_data, s->txt_data_items)
                txt_data->rr = dns_resource_record_unref(txt_data->rr);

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
        if (s->subtype) {
                r = dns_name_concat("_sub", service_name, /* flags= */ 0, &sub_name);
                if (r < 0)
                        return r;

                _cleanup_free_ char *escaped_subtype = NULL;
                r = dns_label_escape_new(s->subtype, strlen(s->subtype), &escaped_subtype);
                if (r < 0)
                        return r;

                r = dns_name_concat(escaped_subtype, sub_name, /* flags= */ 0, &selective_name);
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

        s->ptr_rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR,
                                                 service_name);
        if (!s->ptr_rr)
                goto oom;

        s->ptr_rr->ttl = MDNS_DEFAULT_TTL;
        s->ptr_rr->ptr.name = strdup(full_name);
        if (!s->ptr_rr->ptr.name)
                goto oom;

        if (selective_name) {
                s->sub_ptr_rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, selective_name);
                if (!s->sub_ptr_rr)
                        goto oom;

                s->sub_ptr_rr->ttl = MDNS_DEFAULT_TTL;
                s->sub_ptr_rr->ptr.name = strdup(full_name);
                if (!s->sub_ptr_rr->ptr.name)
                        goto oom;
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
        LIST_FOREACH(items, txt_data, s->txt_data_items)
                txt_data->rr = dns_resource_record_unref(txt_data->rr);
        s->ptr_rr = dns_resource_record_unref(s->ptr_rr);
        s->sub_ptr_rr = dns_resource_record_unref(s->sub_ptr_rr);
        s->srv_rr = dns_resource_record_unref(s->srv_rr);
        return -ENOMEM;
}

/* Add the service's records, rendered already, to the mDNS scopes of every link that publishes. The other
 * services' records stay as they are: a full refresh would put them all back into probing. */
void dnssd_registered_service_add_to_scopes(DnssdRegisteredService *s) {
        assert(s);
        assert(s->manager);

        FOREACH_MDNS_SCOPE(scope, s->manager->dns_scopes) {
                if (link_get_mdns_support(scope->link) != RESOLVE_SUPPORT_YES)
                        continue;

                dns_scope_add_dnssd_registered_service(scope, s);

                /* Announce right away if nothing needs probing, as otherwise nothing would. While
                 * something probes, this returns early, and a probe that runs out of attempts announces. */
                (void) dns_scope_announce(scope, /* goodbye= */ false);
        }
}

bool dnssd_txt_key_is_valid(const char *key) {
        /* RFC 6763 section 6.4: the key must be at least one character long, and consist of printable
         * US-ASCII characters (0x20-0x7E) except for '='. */

        if (isempty(key))
                return false;

        for (const char *p = key; *p; p++)
                if ((unsigned char) *p < 0x20 || (unsigned char) *p > 0x7E || *p == '=')
                        return false;

        return true;
}

bool dnssd_txt_items_contain_key(DnsTxtItem *items, const char *key) {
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

/* Where the number at the end of a name or name template starts, at its trailing digits. The end of the
 * name if there is no number. */
const char* dnssd_name_number(const char *name) {
        const char *p;

        assert(name);

        p = strchr(name, 0);
        while (p > name && ascii_isdigit(p[-1]))
                p--;

        return p;
}

/* A renamed service's template is the old one with a new number at its end, which can render to a name
 * too long for a label. If it does, shorten the rendered name in front of the number until it fits, as
 * Avahi does, and return that, with '%' escaped, as the template: the service keeps that name, its
 * specifiers expanded. */
int dnssd_fit_name_template(Manager *m, const char *name_template, char **ret) {
        _cleanup_free_ char *name = NULL, *prefix = NULL, *t = NULL;
        size_t n, digits, cut;
        int r;

        assert(m);
        assert(name_template);
        assert(ret);

        r = dnssd_render_name_template(m, name_template, SIZE_MAX, &name);
        if (r < 0)
                return r;

        n = strlen(name);
        if (n <= DNS_LABEL_MAX) {
                t = strdup(name_template);
                if (!t)
                        return -ENOMEM;

                *ret = TAKE_PTR(t);
                return 0;
        }

        /* The number at the end of the template renders as it is. */
        digits = strlen(dnssd_name_number(name_template));
        if (digits == 0 || digits >= DNS_LABEL_MAX)
                return -ENAMETOOLONG;

        /* Cut between characters, not inside a UTF-8 sequence. */
        cut = DNS_LABEL_MAX - digits;
        while (cut > 0 && ((uint8_t) name[cut] & 0xc0) == 0x80)
                cut--;

        prefix = strndup(name, cut);
        if (!prefix)
                return -ENOMEM;

        t = strreplace(prefix, "%", "%%");
        if (!t || !strextend(&t, name + n - digits))
                return -ENOMEM;

        *ret = TAKE_PTR(t);
        return 0;
}

/* Find the links where 'name' lost a conflict, on either family: the name is another host's there. */
static int dnssd_find_lost_links(Manager *m, const char *name, Set **ret) {
        _cleanup_set_free_ Set *lost = NULL;
        int r;

        assert(m);
        assert(name);
        assert(ret);

        FOREACH_MDNS_SCOPE(scope, m->dns_scopes) {
                if (!dns_zone_name_lost(&scope->zone, name))
                        continue;

                r = set_ensure_put(&lost, /* hash_ops= */ NULL, scope->link);
                if (r < 0)
                        return r;
        }

        *ret = TAKE_PTR(lost);
        return 0;
}

/* Take a service's records under its old name, 'old_rrs', out of the zones after it lost a conflict. On a
 * link where it lost, on either family, they leave without a goodbye: the name is the winner's there, and
 * the winner publishes the same PTR. Elsewhere they leave with one, like any withdrawal, so that peers
 * there do not keep listing the old name. Its type's enumeration PTR stays, and so do the records another
 * service publishes too, e.g. one configured with the same name and type. */
static void dnssd_withdraw_old_name(
                DnssdRegisteredService *s,
                DnsResourceRecord *old_srv,
                DnsAnswer *old_rrs) {

        _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
        _cleanup_set_free_ Set *published = NULL, *lost = NULL;
        DnsResourceRecord *rr;
        int r;

        assert(s);
        assert(s->manager);
        assert(old_srv);

        r = dnssd_collect_published_rrs(s->manager, s, &published);
        if (r < 0)
                goto silently;

        DNS_ANSWER_FOREACH(rr, old_rrs) {
                if (set_contains(published, rr))
                        continue;

                r = dns_answer_add_extend(&gone, rr, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL);
                if (r < 0)
                        goto silently;
        }

        /* Find the links where it lost before anything leaves a zone. */
        r = dnssd_find_lost_links(s->manager, dns_resource_key_name(old_srv->key), &lost);
        if (r < 0)
                goto silently;

        FOREACH_MDNS_SCOPE(scope, s->manager->dns_scopes) {
                if (!set_contains(lost, scope->link)) {
                        dns_scope_withdraw_rrs(scope, gone);
                        continue;
                }

                DNS_ANSWER_FOREACH(rr, gone)
                        dns_zone_remove_rr(&scope->zone, rr);
        }

        return;

silently:
        /* Without knowing where it lost and what the other services publish, any goodbye could hit a record
         * that the winner or another service still publishes. */
        log_debug_errno(r,
                        "Failed to pick goodbyes for the old name of DNS-SD service '%s', sending none: %m",
                        s->id);
        FOREACH_MDNS_SCOPE(scope, s->manager->dns_scopes)
                DNS_ANSWER_FOREACH(rr, old_rrs)
                        dns_zone_remove_rr(&scope->zone, rr);
}

/* Give the service a new name after it lost a conflict, and move its records over to it. If the new name
 * fails to render, the service keeps its old name and records. */
int dnssd_registered_service_rename(DnssdRegisteredService *s, const char *name_template) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *old_srv = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *old_rrs = NULL;
        _cleanup_free_ char *t = NULL;
        DnsResourceRecord *rr;
        int r;

        assert(s);
        assert(s->manager);
        assert(s->srv_rr);
        assert(name_template);

        r = dnssd_fit_name_template(s->manager, name_template, &t);
        if (r < 0)
                return r;

        /* Hold on to the records under the old name, which dnssd_update_rrs() drops, to take them out of
         * the zones once the new ones are rendered. */
        r = dnssd_registered_service_own_rrs(s, &old_rrs);
        if (r < 0)
                return r;
        old_srv = dns_resource_record_ref(s->srv_rr);

        SWAP_TWO(s->name_template, t);
        r = dnssd_update_rrs(s);
        if (r < 0) {
                /* Back to the old name, whose records are still in the zones. */
                SWAP_TWO(s->name_template, t);
                if (dnssd_update_rrs(s) < 0)
                        /* Rendering it again can only run out of memory, which leaves the service without
                         * records until the next refresh. Take the old ones out of the zones then, as
                         * nothing else would: the service no longer knows them. */
                        FOREACH_MDNS_SCOPE(scope, s->manager->dns_scopes)
                                DNS_ANSWER_FOREACH(rr, old_rrs)
                                        dns_zone_remove_rr(&scope->zone, rr);
                return r;
        }

        dnssd_withdraw_old_name(s, old_srv, old_rrs);
        s->withdrawn = false;

        dnssd_registered_service_add_to_scopes(s);
        return 0;
}

static int dnssd_txt_item_new_from_string(const char *key, const char *value, DnsTxtItem **ret_item) {
        return dnssd_txt_item_new_from_data(key, value, strlen_ptr(value), ret_item);
}

int dnssd_txt_item_new_from_data(const char *key, const void *data, const size_t size, DnsTxtItem **ret_item) {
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
                return -EINVAL;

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

int dnssd_signal_conflict(Manager *manager, const char *name) {
        DnssdRegisteredService *s;
        bool found = false;
        int r, ret = 0;

        assert(manager);

        /* Mark every service under the name: services with identical records share the zone items, and one
         * left unmarked would keep the lost name, as nothing would rename it. */
        HASHMAP_FOREACH(s, manager->dnssd_registered_services) {
                _cleanup_free_ char *path = NULL;

                /* Already awaiting a new name, or without records after a failed render. */
                if (s->withdrawn || !s->srv_rr)
                        continue;

                if (dns_name_equal(dns_resource_key_name(s->srv_rr->key), name) <= 0)
                        continue;

                s->withdrawn = true;
                found = true;

                /* Early in boot the bus may not be up yet. Only the signal needs it, not the rename. */
                if (sd_bus_is_ready(manager->bus) <= 0)
                        continue;

                r = sd_bus_path_encode("/org/freedesktop/resolve1/dnssd", s->id, &path);
                if (r < 0) {
                        RET_GATHER(ret, log_error_errno(r, "Can't get D-BUS object path: %m"));
                        continue;
                }

                r = sd_bus_emit_signal(manager->bus,
                                       path,
                                       "org.freedesktop.resolve1.DnssdService",
                                       "Conflicted",
                                       /* types= */ NULL);
                if (r < 0)
                        RET_GATHER(ret, log_error_errno(r, "Cannot emit signal: %m"));
        }

        if (found)
                manager_schedule_dnssd_rename(manager, /* conflict= */ true);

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

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue)) {
                s->subtype = mfree(s->subtype);
                return 0;
        }

        if (!dns_subtype_name_is_valid(rvalue)) {
                log_syntax(unit, LOG_WARNING, filename, line, 0, "Invalid service subtype, ignoring: %s", rvalue);
                return 0;
        }

        return free_and_strdup_warn(&s->subtype, rvalue);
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
        DnsTxtItem *last = NULL;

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

        size_t txt_size = 0;
        for (const char *p = rvalue;;) {
                _cleanup_free_ char *word = NULL, *key = NULL, *value = NULL;
                _cleanup_free_ void *decoded = NULL;
                size_t length = 0;
                DnsTxtItem *i;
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

                if (!dnssd_txt_key_is_valid(key)) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0, "Invalid key, ignoring: %s", key);
                        continue;
                }

                /* RFC 6763 section 6.4 says a key should not appear more than once in a TXT record. */
                if (dnssd_txt_items_contain_key(txt_data->txts, key)) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0, "Duplicate key, ignoring: %s", key);
                        continue;
                }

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

                        r = dnssd_txt_item_new_from_data(key, decoded, length, &i);
                        break;

                case DNS_TXT_ITEM_TEXT:
                        r = dnssd_txt_item_new_from_string(key, value, &i);
                        break;

                default:
                        assert_not_reached();
                }
                if (r == -ENOMEM)
                        return log_oom();
                if (r < 0) {
                        log_syntax(unit, LOG_WARNING, filename, line, r,
                                   "Failed to create TXT item for key '%s', ignoring: %m", key);
                        continue;
                }

                LIST_INSERT_AFTER(items, txt_data->txts, last, i);
                last = i;

                /* Refuse a too large record as soon as possible, so that the duplicate key check above does
                 * not take quadratic time on a huge number of keys. */
                assert(i->length <= DNS_CHARACTER_STRING_MAX);
                txt_size += 1 + i->length; /* length octet and data */
                if (txt_size > DNSSD_TXT_SIZE_MAX) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0,
                                   "TXT record is too large (maximum is %u bytes), ignoring assignment.",
                                   DNSSD_TXT_SIZE_MAX);
                        return 0;
                }
        }

        if (txt_data->txts) {
                LIST_PREPEND(items, s->txt_data_items, txt_data);
                TAKE_PTR(txt_data);
        }

        return 0;
}
