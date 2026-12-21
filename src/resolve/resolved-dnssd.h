/* SPDX-License-Identifier: LGPL-2.1-or-later */

#pragma once

#include "list.h"
#include "resolved-conf.h"
#include "resolved-forward.h"

typedef enum DnsTxtItemType {
        DNS_TXT_ITEM_TEXT,
        DNS_TXT_ITEM_DATA,
        _DNS_TXT_ITEM_MAX,
        _DNS_TXT_ITEM_INVALID = -EINVAL,
} DnsTxtItemType;

typedef struct DnssdTxtData {
        DnsResourceRecord *rr;

        LIST_HEAD(DnsTxtItem, txts);

        LIST_FIELDS(DnssdTxtData, items);
} DnssdTxtData;

/* RFC 6763 section 6.2: Using TXT records larger than 1300 bytes is NOT RECOMMENDED. As we announce the
 * records, let's refuse them. */
#define DNSSD_TXT_SIZE_MAX 1300U

typedef struct DnssdRegisteredService {
        char *path;
        char *id;
        char *name_template;
        /* The name a .dnssd file configures, which a rename after a conflict leaves as it is. Unset for a
         * service registered via D-Bus. */
        char *config_name_template;
        char *type;
        char *subtype;
        uint16_t port;
        uint16_t priority;
        uint16_t weight;

        DnsResourceRecord *ptr_rr;
        DnsResourceRecord *sub_ptr_rr;
        DnsResourceRecord *srv_rr;

        /* Section 6.8 of RFC 6763 allows having service
         * instances with multiple TXT resource records. */
        LIST_HEAD(DnssdTxtData, txt_data_items);

        Manager *manager;

        /* Tracks the D-Bus client that registered the service, so that it can be unregistered when the
         * client disconnects from the bus. Only set for services registered via D-Bus. */
        sd_bus_track *bus_track;

        /* Services registered via D-Bus are not removed on reload */
        ResolveConfigSource config_source;

        bool withdrawn:1;
        uid_t originator;
} DnssdRegisteredService;

extern const struct hash_ops dnssd_registered_service_hash_ops;

void dnssd_snapshot_file_service_rrs(Manager *m, DnsAnswer **ret);
void dnssd_snapshot_renamed_names(Manager *m, Hashmap **ret);
void dnssd_restore_renamed_names(Manager *m, Hashmap *renamed);
int dnssd_withdraw_filtered(Manager *m, DnsAnswer *candidates, const DnssdRegisteredService *except);

DnssdTxtData* dnssd_txtdata_free(DnssdTxtData *txt_data);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdTxtData*, dnssd_txtdata_free);

DnssdRegisteredService* dnssd_registered_service_free(DnssdRegisteredService *service);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdRegisteredService*, dnssd_registered_service_free);

void dnssd_registered_service_unregister(DnssdRegisteredService *service);
void dnssd_registered_service_clear_on_reload(Hashmap *services);

int dnssd_render_instance_name(Manager *m, DnssdRegisteredService *s, char **ret);
unsigned dnssd_services_max(void);
const char* dnssd_name_number(const char *name);
/* Only for test-resolved-dnssd */
int dnssd_fit_name_template(Manager *m, const char *name_template, char **ret);
int dnssd_load(Manager *manager);
bool dnssd_txt_key_is_valid(const char *key);
bool dnssd_txt_items_contain_key(DnsTxtItem *items, const char *key);
unsigned dnssd_txt_records_max(void);
int dnssd_txt_item_new_from_data(const char *key, const void *data, size_t size, DnsTxtItem **ret_item);
int dnssd_update_rrs(DnssdRegisteredService *s);
void dnssd_registered_service_add_to_scopes(DnssdRegisteredService *s);
int dnssd_registered_service_rename(DnssdRegisteredService *s, const char *name_template);
int dnssd_signal_conflict(Manager *manager, const char *name);

const struct ConfigPerfItem* resolved_dnssd_gperf_lookup(const char *str, GPERF_LEN_TYPE length);

CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_name);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_subtype);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_type);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_txt);
