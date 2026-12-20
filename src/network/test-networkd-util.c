/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "env-file.h"
#include "hashmap.h"
#include "networkd-link.h"
#include "networkd-manager.h"
#include "networkd-ndisc.h"
#include "networkd-network.h"
#include "networkd-state-file.h"
#include "networkd-util.h"
#include "ordered-set.h"
#include "path-util.h"
#include "rm-rf.h"
#include "set.h"
#include "string-util.h"
#include "tests.h"
#include "tmpfile-util.h"

TEST(network_config_state_to_string_alloc) {
        for (unsigned i = 1; i <= NETWORK_CONFIG_STATE_REMOVING; i <<= 1) {
                _cleanup_free_ char *x;

                ASSERT_OK_ZERO(network_config_state_to_string_alloc(i, &x));
                log_debug("%u → %s", i, x);
        }

        _cleanup_free_ char *x;
        ASSERT_OK_ZERO(network_config_state_to_string_alloc(~0u, &x));
        log_debug("%u → %s", ~0u, x);
};

TEST(ndisc_domains_state_file) {
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &dir));

        Manager manager = { .state_file = path_join(dir, "state") };
        Network network = { .filename = (char[]) { "test.network" } };
        Link link = {
                .manager = &manager,
                .network = &network,
                .ifindex = 1,
                .carrier_state = LINK_CARRIER_STATE_OFF,
                .state_file = path_join(dir, "link"),
        };
        ASSERT_NOT_NULL(manager.state_file);
        ASSERT_NOT_NULL(link.state_file);
        ASSERT_OK(hashmap_ensure_put(&manager.links_by_index, /* hash_ops= */ NULL, INT_TO_PTR(link.ifindex), &link));

        /* The two-label name must remain distinct from the single label he\.he. */
        ASSERT_OK(ordered_set_put_strdup(&network.search_domains, "he.he"));

        FOREACH_STRING(domain, "he\\.he", "\\000\\001\\002\\003\\004", "example.org", "a\\\\b", "a\\..b",
                       "12345678901234567890123456789012345678901234567890123456789012\\.") {
                _cleanup_free_ char *search = ASSERT_NOT_NULL(strjoin("he.he ", domain));
                _cleanup_free_ NDiscDNSSL *dnssl = malloc0(ALIGN(sizeof(NDiscDNSSL)) + strlen(domain) + 1);
                ASSERT_NOT_NULL(dnssl);
                strcpy(ndisc_dnssl_domain(dnssl), domain);
                ASSERT_OK(set_ensure_put(&link.ndisc_dnssl, /* hash_ops= */ NULL, dnssl));

                UseDomains use;
                FOREACH_ARGUMENT(use, USE_DOMAINS_YES, USE_DOMAINS_ROUTE) {
                        const char *key = use == USE_DOMAINS_YES ? "DOMAINS" : "ROUTE_DOMAINS";

                        network.ndisc_use_domains = use;
                        ASSERT_OK(link_save_and_clean_full(&link, /* also_save_manager= */ true));

                        FOREACH_STRING(path, link.state_file, manager.state_file) {
                                _cleanup_free_ char *value = NULL;

                                ASSERT_OK(parse_env_file(NULL, path, key, &value));
                                ASSERT_STREQ(value, use == USE_DOMAINS_YES ? search : domain);
                        }
                }

                set_clear(link.ndisc_dnssl);
        }

        ordered_set_free(network.search_domains);
        set_free(link.ndisc_dnssl);
        hashmap_free(manager.links_by_index);
        free(link.state_file);
        free(manager.state_file);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
