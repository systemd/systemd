/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "dns-def.h"
#include "dns-domain.h"
#include "dns-rr.h"
#include "list.h"
#include "log.h"
#include "resolved-dnssd.h"
#include "resolved-manager.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"

static int parse_txt(DnssdRegisteredService *service, DnsTxtItemType type, const char *s) {
        log_debug("/* %s(%s) */", type == DNS_TXT_ITEM_TEXT ? "TxtText" : "TxtData", s);

        return config_parse_dnssd_txt("test", "test.dnssd", 1, "Service", 1,
                                      type == DNS_TXT_ITEM_TEXT ? "TxtText" : "TxtData",
                                      type, s, /* data= */ NULL, service);
}

static void check_txt_data(const DnssdTxtData *txt_data, char * const *expected) {
        size_t n = 0;

        ASSERT_NOT_NULL(txt_data);

        LIST_FOREACH(items, i, txt_data->txts) {
                ASSERT_LT(n, strv_length(expected));
                ASSERT_MEMEQ_NN(i->data, i->length, expected[n], strlen(expected[n]));
                n++;
        }

        ASSERT_EQ(n, strv_length(expected));
}

static void test_txt_one(DnsTxtItemType type, const char *s, char * const *expected) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));

        ASSERT_OK(parse_txt(service, type, s));

        if (strv_isempty(expected)) {
                ASSERT_NULL(service->txt_data_items);
                return;
        }

        check_txt_data(service->txt_data_items, expected);
        ASSERT_NULL(service->txt_data_items->items_next);
}

TEST(config_parse_dnssd_txt_text) {
        test_txt_one(DNS_TXT_ITEM_TEXT, "key", STRV_MAKE("key"));
        test_txt_one(DNS_TXT_ITEM_TEXT, "key=", STRV_MAKE("key="));
        test_txt_one(DNS_TXT_ITEM_TEXT, "key=value", STRV_MAKE("key=value"));
        test_txt_one(DNS_TXT_ITEM_TEXT, "key=a=b", STRV_MAKE("key=a=b"));
        test_txt_one(DNS_TXT_ITEM_TEXT, "\"key=a b\"", STRV_MAKE("key=a b"));
        test_txt_one(DNS_TXT_ITEM_TEXT, "a b= c=d u= p=",
                     STRV_MAKE("a", "b=", "c=d", "u=", "p="));
        test_txt_one(DNS_TXT_ITEM_TEXT, "' k\"ey ~=value'", STRV_MAKE(" k\"ey ~=value"));

        /* Invalid keys are ignored. */
        test_txt_one(DNS_TXT_ITEM_TEXT, "=", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_TEXT, "=value", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_TEXT, "\"\"", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_TEXT, "k\xc3\xa9y=value", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_TEXT, "k\\x01y=value", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_TEXT, "k\\x7fy=value", /* expected= */ NULL);

        /* Duplicate keys are ignored. Keys are case-insensitive. */
        test_txt_one(DNS_TXT_ITEM_TEXT, "a A=1 a= b ab=2 B=3", STRV_MAKE("a", "b", "ab=2"));
        test_txt_one(DNS_TXT_ITEM_TEXT, "a =value k\xc3\xa9y=value b", STRV_MAKE("a", "b"));

        /* Invalid syntax makes the whole line ignored. */
        test_txt_one(DNS_TXT_ITEM_TEXT, "\"key=value", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_TEXT, "a \"key=value", /* expected= */ NULL);
}

TEST(config_parse_dnssd_txt_data) {
        test_txt_one(DNS_TXT_ITEM_DATA, "key", STRV_MAKE("key"));
        test_txt_one(DNS_TXT_ITEM_DATA, "key=", STRV_MAKE("key="));
        test_txt_one(DNS_TXT_ITEM_DATA, "key=dmFsdWU=", STRV_MAKE("key=value"));
        test_txt_one(DNS_TXT_ITEM_DATA, "a b= c=ZA==",
                     STRV_MAKE("a", "b=", "c=d"));

        /* Invalid keys and invalid base64 values are ignored. */
        test_txt_one(DNS_TXT_ITEM_DATA, "=", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_DATA, "=dmFsdWU=", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_DATA, "k\xc3\xa9y=dmFsdWU=", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_DATA, "key=!!!", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_DATA, "a=MQ== A b=", STRV_MAKE("a=1", "b="));
        test_txt_one(DNS_TXT_ITEM_DATA, "a k\xc3\xa9y=dmFsdWU= key=!!! b", STRV_MAKE("a", "b"));

        /* Invalid syntax makes the whole line ignored. */
        test_txt_one(DNS_TXT_ITEM_DATA, "\"key=dmFsdWU=", /* expected= */ NULL);
        test_txt_one(DNS_TXT_ITEM_DATA, "a \"key=dmFsdWU=", /* expected= */ NULL);
}

TEST(config_parse_dnssd_txt_too_long) {
        /* Each TXT item ("key=value") can be at most 255 bytes long (RFC 6763 section 6.1). */
        _cleanup_free_ char *v = ASSERT_NOT_NULL(strrep("a", DNS_CHARACTER_STRING_MAX - STRLEN("key=")));
        _cleanup_free_ char *s = ASSERT_NOT_NULL(strjoin("key=", v));
        _cleanup_free_ char *t = ASSERT_NOT_NULL(strjoin("key=", v, "a"));

        test_txt_one(DNS_TXT_ITEM_TEXT, s, STRV_MAKE(s));
        test_txt_one(DNS_TXT_ITEM_TEXT, t, /* expected= */ NULL);
}

TEST(config_parse_dnssd_txt_too_many) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));

        /* Each assignment creates a TXT record. The ones beyond the limit are ignored. */
        for (unsigned k = 0; k <= dnssd_txt_records_max(); k++)
                ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, "key=value"));

        size_t n = 0;
        LIST_FOREACH(items, t, service->txt_data_items)
                n++;
        ASSERT_EQ(n, (size_t) dnssd_txt_records_max());
}

TEST(config_parse_dnssd_txt_too_large) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));

        /* A TXT record can be at most 1300 bytes (RFC 6763 section 6.2). Each item takes one length octet
         * in addition to its data, hence 5 items of 252 bytes and one of 34 bytes make 1300 bytes. */
        _cleanup_free_ char *v = ASSERT_NOT_NULL(strrep("v", 250));
        _cleanup_free_ char *w = ASSERT_NOT_NULL(strrep("w", 32));
        _cleanup_free_ char *s = ASSERT_NOT_NULL(strjoin("a=", v, " b=", v, " c=", v, " d=", v, " e=", v, " f=", w));

        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, s));
        ASSERT_NOT_NULL(service->txt_data_items);
        size_t size = 0;
        LIST_FOREACH(items, i, service->txt_data_items->txts)
                size += 1 + i->length;
        ASSERT_EQ(size, (size_t) DNSSD_TXT_SIZE_MAX);

        /* Reset, and then try one byte more. */
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, ""));
        _cleanup_free_ char *x = ASSERT_NOT_NULL(strrep("x", 33));
        _cleanup_free_ char *t = ASSERT_NOT_NULL(strjoin("a=", v, " b=", v, " c=", v, " d=", v, " e=", v, " f=", x));
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, t));
        ASSERT_NULL(service->txt_data_items);
}

TEST(config_parse_dnssd_txt_multiple) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));

        /* Each assignment creates a separate TXT RR. The latest one comes first. */
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, "a=1 b"));
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_DATA, "c=Mw== d="));
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, "e="));

        DnssdTxtData *item = service->txt_data_items;
        check_txt_data(item, STRV_MAKE("e="));
        item = item->items_next;
        check_txt_data(item, STRV_MAKE("c=3", "d="));
        item = item->items_next;
        check_txt_data(item, STRV_MAKE("a=1", "b"));
        item = item->items_next;
        ASSERT_NULL(item);

        /* An empty assignment clears all previous assignments, including ones made by the other setting. */
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, ""));
        ASSERT_NULL(service->txt_data_items);

        /* Assignments after that work as usual. */
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, "f"));
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_DATA, "g=Zw=="));

        item = service->txt_data_items;
        check_txt_data(item, STRV_MAKE("g=g"));
        item = item->items_next;
        check_txt_data(item, STRV_MAKE("f"));
        item = item->items_next;
        ASSERT_NULL(item);

        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_DATA, ""));
        ASSERT_NULL(service->txt_data_items);
}

TEST(dnssd_update_rrs) {
        Manager manager = {
                .llmnr_hostname = (char*) "myhost",
                .mdns_hostname = (char*) "myhost.local",
        };
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *service =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));

        service->manager = &manager;
        service->name_template = ASSERT_NOT_NULL(strdup("Printer v1.0\\2 on %H"));
        service->type = ASSERT_NOT_NULL(strdup("_ipp._tcp"));
        service->subtype = ASSERT_NOT_NULL(strdup("_print.er"));
        service->port = 631;
        ASSERT_OK(parse_txt(service, DNS_TXT_ITEM_TEXT, "key=value"));

        ASSERT_OK(dnssd_update_rrs(service));

        /* The instance name may contain dots and backslashes, and must be a single label. */
        const char *full_name = dns_resource_key_name(service->srv_rr->key);
        _cleanup_free_ char *name = NULL, *type = NULL, *domain = NULL;
        ASSERT_OK(dns_service_split(full_name, &name, &type, &domain));
        ASSERT_STREQ(name, "Printer v1.0\\2 on myhost");
        ASSERT_STREQ(type, "_ipp._tcp");
        ASSERT_STREQ(domain, "local");

        ASSERT_OK_POSITIVE(dns_name_equal(dns_resource_key_name(service->txt_data_items->rr->key), full_name));
        ASSERT_OK_POSITIVE(dns_name_equal(dns_resource_key_name(service->ptr_rr->key), "_ipp._tcp.local"));
        ASSERT_OK_POSITIVE(dns_name_equal(service->ptr_rr->ptr.name, full_name));

        /* The subtype may contain dots, and must be a single label. */
        const char *p = dns_resource_key_name(service->sub_ptr_rr->key);
        char label[DNS_LABEL_MAX + 1];
        ASSERT_OK_POSITIVE(dns_label_unescape(&p, label, sizeof(label), /* flags= */ 0));
        ASSERT_STREQ(label, "_print.er");
        ASSERT_OK_POSITIVE(dns_name_equal(p, "_sub._ipp._tcp.local"));
        ASSERT_OK_POSITIVE(dns_name_equal(service->sub_ptr_rr->ptr.name, full_name));

        /* The hostname is stored escaped, and must not be escaped twice. */
        manager.llmnr_hostname = (char*) "b\\195\\188cher";
        ASSERT_OK(dnssd_update_rrs(service));

        _cleanup_free_ char *name2 = NULL;
        ASSERT_OK(dns_service_split(dns_resource_key_name(service->srv_rr->key), &name2, /* ret_type= */ NULL, /* ret_domain= */ NULL));
        ASSERT_STREQ(name2, "Printer v1.0\\2 on b\xc3\xbc" "cher");
}

/* Fit 'name_template' into a label and check what the result renders to. */
static void assert_fits_as(const char *name_template, const char *expected) {
        Manager manager = {};
        _cleanup_free_ char *t = NULL, *name = NULL;

        ASSERT_OK(dnssd_fit_name_template(&manager, name_template, &t));

        DnssdRegisteredService s = { .name_template = t };
        ASSERT_OK(dnssd_render_instance_name(&manager, &s, &name));
        ASSERT_STREQ(name, expected);
}

TEST(dnssd_fit_name_template) {
        _cleanup_free_ char *x62 = NULL, *x60 = NULL, *x55 = NULL, *x64 = NULL, *d63 = NULL,
                *t = NULL, *expected = NULL, *arch = NULL, *pad = NULL, *fitted = NULL;
        DnssdRegisteredService arch_only = { .name_template = (char*) "%a" };
        Manager manager = {};

        ASSERT_NOT_NULL(x62 = strrep("x", 62));
        ASSERT_NOT_NULL(x60 = strrep("x", 60));
        ASSERT_NOT_NULL(x55 = strrep("x", 55));
        ASSERT_NOT_NULL(x64 = strrep("x", 64));
        ASSERT_NOT_NULL(d63 = strrep("1", 63));

        /* A name that fits keeps its template, specifiers included. */
        assert_fits_as("Printer 2", "Printer 2");
        ASSERT_OK(dnssd_fit_name_template(&manager, "50%% Printer 2", &t));
        ASSERT_STREQ(t, "50%% Printer 2");
        t = mfree(t);

        /* Also when it takes up all 63 bytes of a label. */
        ASSERT_OK(dnssd_render_instance_name(&manager, &arch_only, &arch));
        ASSERT_NOT_NULL(pad = strrep("x", DNS_LABEL_MAX - strlen(arch) - 3));
        ASSERT_NOT_NULL(t = strjoin("%a ", pad, "10"));
        ASSERT_OK(dnssd_fit_name_template(&manager, t, &fitted));
        ASSERT_STREQ(fitted, t);
        t = mfree(t);

        /* A number of 63 digits leaves no room for a name in front of it. */
        ASSERT_NOT_NULL(expected = strjoin("x", d63));
        ASSERT_ERROR(dnssd_fit_name_template(&manager, expected, &t), ENAMETOOLONG);
        expected = mfree(expected);

        /* A name a byte too long loses a byte in front of the number, which stays whole. */
        ASSERT_NOT_NULL(t = strjoin(x62, "10"));
        ASSERT_NOT_NULL(expected = strjoin(x62 + 1, "10"));
        assert_fits_as(t, expected);
        t = mfree(t);
        expected = mfree(expected);

        /* The cut does not split a character: the two bytes of the é go together. */
        ASSERT_NOT_NULL(t = strjoin(x60, "\xc3\xa9", "10"));
        ASSERT_NOT_NULL(expected = strjoin(x60, "10"));
        assert_fits_as(t, expected);
        t = mfree(t);
        expected = mfree(expected);

        /* Nor the three of the €. */
        ASSERT_NOT_NULL(t = strjoin(x60 + 1, "\xe2\x82\xac", "10"));
        ASSERT_NOT_NULL(expected = strjoin(x60 + 1, "10"));
        assert_fits_as(t, expected);
        t = mfree(t);
        expected = mfree(expected);

        /* A '%' in the shortened part stays escaped, so that the template renders to the same name rather
         * than to the OS ID in place of "%o". */
        ASSERT_NOT_NULL(t = strjoin("50%%off ", x55, "10"));
        ASSERT_NOT_NULL(expected = strjoin("50%off ", x55 + 1, "10"));
        assert_fits_as(t, expected);
        t = mfree(t);

        /* A name without a number at its end is not shortened. */
        ASSERT_ERROR(dnssd_fit_name_template(&manager, x64, &t), ENAMETOOLONG);
}

static void service_init(DnssdRegisteredService *s, Manager *m, const char *name_template) {
        DnssdTxtData *txt;

        assert(s);

        *s = (DnssdRegisteredService) {
                .manager = m,
                .type = (char*) "_http._tcp",
                .port = 80,
        };

        ASSERT_NOT_NULL(txt = new0(DnssdTxtData, 1));
        ASSERT_OK(dns_txt_item_new_empty(&txt->txts));
        LIST_PREPEND(items, s->txt_data_items, txt);
        ASSERT_NOT_NULL(s->name_template = strdup(name_template));
        ASSERT_OK(dnssd_update_rrs(s));
}

static void service_done(DnssdRegisteredService *s) {
        s->ptr_rr = dns_resource_record_unref(s->ptr_rr);
        s->srv_rr = dns_resource_record_unref(s->srv_rr);
        s->name_template = mfree(s->name_template);
        LIST_CLEAR(items, s->txt_data_items, dnssd_txtdata_free);
}

/* The number a rename appends can make the name too long for a label: the rename shortens it in front of
 * the number, and moves the records over to the new name. */
TEST(dnssd_registered_service_rename) {
        _cleanup_free_ char *x63 = NULL, *t = NULL, *expected = NULL;
        Manager manager = {
                .mdns_hostname = (char*) "host.local",
        };
        DnssdRegisteredService s;

        ASSERT_NOT_NULL(x63 = strrep("x", 63));
        service_init(&s, &manager, x63);

        ASSERT_NOT_NULL(t = strjoin(x63, "2"));
        ASSERT_OK(dnssd_registered_service_rename(&s, t));
        ASSERT_NOT_NULL(expected = strjoin(x63 + 1, "2._http._tcp.local"));
        ASSERT_STREQ(dns_resource_key_name(s.srv_rr->key), expected);
        ASSERT_STREQ(s.ptr_rr->ptr.name, expected);

        service_done(&s);
}

/* A new name that fails to render leaves the service with its old name and records. */
TEST(dnssd_registered_service_rename_to_a_bad_name) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *old_srv = NULL;
        Manager manager = {
                .mdns_hostname = (char*) "host.local",
        };
        DnssdRegisteredService s;

        service_init(&s, &manager, "Printer");
        old_srv = dns_resource_record_ref(s.srv_rr);

        /* A control character is not allowed in an instance name (RFC 6763 section 4.1.1). */
        ASSERT_ERROR(dnssd_registered_service_rename(&s, "Printer\001"), EINVAL);
        ASSERT_STREQ(s.name_template, "Printer");
        ASSERT_NOT_NULL(s.srv_rr);
        ASSERT_OK_POSITIVE(dns_resource_record_equal(s.srv_rr, old_srv));

        service_done(&s);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
