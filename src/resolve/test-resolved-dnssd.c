/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "dns-def.h"
#include "dns-rr.h"
#include "list.h"
#include "resolved-dnssd.h"
#include "resolved-manager.h"
#include "string-util.h"
#include "tests.h"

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
        _cleanup_free_ char *x62 = NULL, *x60 = NULL, *x58 = NULL, *x55 = NULL, *x64 = NULL, *d63 = NULL,
                *t = NULL, *expected = NULL, *arch = NULL, *pad = NULL, *fitted = NULL;
        DnssdRegisteredService arch_only = { .name_template = (char*) "%a" };
        Manager manager = {};

        ASSERT_NOT_NULL(x62 = strrep("x", 62));
        ASSERT_NOT_NULL(x60 = strrep("x", 60));
        ASSERT_NOT_NULL(x58 = strrep("x", 58));
        ASSERT_NOT_NULL(x55 = strrep("x", 55));
        ASSERT_NOT_NULL(x64 = strrep("x", 64));
        ASSERT_NOT_NULL(d63 = strrep("1", 63));

        /* A name that fits keeps its template, specifiers and escapes included. */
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

        /* A decimal escape stays whole: cut after its second digit, it would take the number's first. */
        ASSERT_NOT_NULL(t = strjoin(x58, "\\064y", "10"));
        ASSERT_NOT_NULL(expected = strjoin(x58, "10"));
        assert_fits_as(t, expected);
        t = mfree(t);
        expected = mfree(expected);

        /* The digits of an escape right in front of the number are not part of it. */
        ASSERT_NOT_NULL(t = strjoin(x58, "\\065", "10"));
        ASSERT_NOT_NULL(expected = strjoin(x58, "10"));
        assert_fits_as(t, expected);
        t = mfree(t);
        expected = mfree(expected);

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

        /* Nor an escape: a backslash cut off from its character would escape the number's first digit. */
        ASSERT_NOT_NULL(t = strjoin(x60, "\\.", "10"));
        ASSERT_NOT_NULL(expected = strjoin(x60, "10"));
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

        /* An escape starting with a digit takes three digits. */
        ASSERT_ERROR(dnssd_registered_service_rename(&s, "Printer\\1x"), EINVAL);
        ASSERT_STREQ(s.name_template, "Printer");
        ASSERT_NOT_NULL(s.srv_rr);
        ASSERT_OK_POSITIVE(dns_resource_record_equal(s.srv_rr, old_srv));

        service_done(&s);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
