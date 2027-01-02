/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/if.h>

#include "sd-event.h"
#include "sd-netlink.h"

#include "alloc-util.h"
#include "dns-packet.h"
#include "fileio.h"
#include "netlink-internal.h"
#include "path-util.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-search-domain.h"
#include "resolved-dns-server.h"
#include "resolved-dns-transport-dns.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "rm-rf.h"
#include "set.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

DEFINE_TRIVIAL_CLEANUP_FUNC(LinkAddress*, link_address_free);

/* ================================================================
 * link_new()
 * ================================================================ */

TEST(link_new) {
        Manager manager = {};
        _cleanup_(link_freep) Link *link = NULL;

        ASSERT_OK(link_new(&manager, &link, 1));
        ASSERT_NOT_NULL(link);
}

/* ================================================================
 * link_save_user() / link_load_user()
 * ================================================================ */

TEST(link_user_dns_names) {
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        Manager manager = {};
        DnsSearchDomain *d;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &dir));
        _cleanup_free_ char *path = ASSERT_NOT_NULL(path_join(dir, "link"));
        Link link = { .manager = &manager, .ifindex = 1, .state_file = path };

        /* A literal dot in one label must not turn into a label separator on reload. */
        ASSERT_OK(dns_search_domain_new(&manager, &d, DNS_SEARCH_DOMAIN_LINK, &link, /* delegate= */ NULL, "a.b"));
        ASSERT_OK(dns_search_domain_new(&manager, &d, DNS_SEARCH_DOMAIN_LINK, &link, /* delegate= */ NULL, "c\\\\d"));
        ASSERT_OK(dns_search_domain_new(&manager, &d, DNS_SEARCH_DOMAIN_LINK, &link, /* delegate= */ NULL, "a\\.b"));
        d->route_only = true;
        ASSERT_OK(link_put_dnssec_negative_trust_anchor(&link.dnssec_negative_trust_anchors, "a\\.b"));
        ASSERT_OK(link_put_dnssec_negative_trust_anchor(&link.dnssec_negative_trust_anchors, "c\\032d"));
        ASSERT_OK(link_put_dnssec_negative_trust_anchor(&link.dnssec_negative_trust_anchors, "foo com"));
        ASSERT_OK_ZERO(link_put_dnssec_negative_trust_anchor(&link.dnssec_negative_trust_anchors, "foo\\032com"));
        ASSERT_ERROR(link_put_dnssec_negative_trust_anchor(&link.dnssec_negative_trust_anchors, "bad..name"), EINVAL);
        ASSERT_STREQ(set_get(link.dnssec_negative_trust_anchors, "foo com"), "foo\\032com");

        ASSERT_OK(link_save_user(&link));
        link_flush_settings(&link);
        ASSERT_OK(link_load_user(&link));

        ASSERT_EQ(link.n_search_domains, 3U);
        ASSERT_OK_POSITIVE(dns_search_domain_find(link.search_domains, "a.b", &d));
        ASSERT_FALSE(d->route_only);
        ASSERT_OK_POSITIVE(dns_search_domain_find(link.search_domains, "c\\\\d", &d));
        ASSERT_FALSE(d->route_only);
        ASSERT_OK_POSITIVE(dns_search_domain_find(link.search_domains, "a\\.b", &d));
        ASSERT_TRUE(d->route_only);
        ASSERT_EQ(set_size(link.dnssec_negative_trust_anchors), 3U);
        ASSERT_TRUE(set_contains(link.dnssec_negative_trust_anchors, "a\\.b"));
        ASSERT_FALSE(set_contains(link.dnssec_negative_trust_anchors, "a.b"));
        ASSERT_TRUE(set_contains(link.dnssec_negative_trust_anchors, "c\\032d"));
        ASSERT_STREQ(set_get(link.dnssec_negative_trust_anchors, "foo com"), "foo\\032com");

        link_flush_settings(&link);

        /* A quote at the start of NTAS= must not be interpreted as shell quoting. */
        link.loaded = false;
        ASSERT_OK(link_put_dnssec_negative_trust_anchor(&link.dnssec_negative_trust_anchors, "\"foo.com"));
        ASSERT_STREQ(set_get(link.dnssec_negative_trust_anchors, "\"foo.com"), "\\034foo.com");
        ASSERT_OK(link_save_user(&link));
        link_flush_settings(&link);
        ASSERT_OK(link_load_user(&link));
        ASSERT_EQ(set_size(link.dnssec_negative_trust_anchors), 1U);
        ASSERT_STREQ(set_get(link.dnssec_negative_trust_anchors, "\"foo.com"), "\\034foo.com");

        link_flush_settings(&link);

        /* Older state files may contain names that have not been normalized. */
        link.loaded = false;
        ASSERT_OK(write_string_file(path, "NTAS=example.org. bad..name", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK(link_load_user(&link));
        ASSERT_EQ(set_size(link.dnssec_negative_trust_anchors), 1U);
        ASSERT_STREQ(set_get(link.dnssec_negative_trust_anchors, "example.org"), "example.org");

        link_flush_settings(&link);
}

TEST(link_set_dnssec_negative_trust_anchors) {
        Link link = { .ifindex = 1 };

        /* A malformed name from networkd must not discard the other anchors. */
        char **names = STRV_MAKE("example.org", "a..b", "example.net", "example.org.", "a\\.\\.b");
        ASSERT_OK(link_set_dnssec_negative_trust_anchors(&link, names));
        ASSERT_EQ(set_size(link.dnssec_negative_trust_anchors), 3U);
        ASSERT_TRUE(set_contains(link.dnssec_negative_trust_anchors, "example.org"));
        ASSERT_TRUE(set_contains(link.dnssec_negative_trust_anchors, "example.net"));
        ASSERT_TRUE(set_contains(link.dnssec_negative_trust_anchors, "a\\.\\.b"));

        ASSERT_OK(link_set_dnssec_negative_trust_anchors(&link, STRV_MAKE("a..b")));
        ASSERT_TRUE(set_isempty(link.dnssec_negative_trust_anchors));
        link_flush_settings(&link);
}

/* ================================================================
 * link_process_rtnl()
 * ================================================================ */

TEST(link_process_rtnl) {
        Manager manager = {};
        _cleanup_(link_freep) Link *link = NULL;
        _cleanup_(sd_netlink_unrefp) sd_netlink *nl = NULL;
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *msg = NULL;

        ASSERT_OK(link_new(&manager, &link, 1));
        ASSERT_NOT_NULL(link);

        ASSERT_OK(netlink_open_family(&nl, AF_INET));
        nl->protocol = NETLINK_ROUTE;

        ASSERT_OK(sd_rtnl_message_new_link(nl, &msg, RTM_NEWLINK, 1));
        ASSERT_NOT_NULL(msg);
        message_seal(msg);

        ASSERT_OK(link_process_rtnl(link, msg));
}

/* ================================================================
 * link_relevant()
 * ================================================================ */

TEST(link_relevant) {
        Manager manager = {};
        _cleanup_(link_freep) Link *link = NULL;
        _cleanup_(link_address_freep) LinkAddress *address = NULL;

        ASSERT_OK(link_new(&manager, &link, 1));
        ASSERT_NOT_NULL(link);

        link->flags = IFF_LOOPBACK;
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ true));
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        link->flags = IFF_UP;
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ true));
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        link->flags = IFF_UP | IFF_LOWER_UP;
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ true));
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        link->flags = IFF_UP | IFF_LOWER_UP | IFF_MULTICAST;
        link->operstate = IF_OPER_UP;

        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ true));
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        union in_addr_union ip = { .in.s_addr = htobe32(0xc0a84301) };
        union in_addr_union bcast = { .in.s_addr = htobe32(0xc0a843ff) };

        ASSERT_OK(link_address_new(link, &address, AF_INET, &ip, &bcast));
        ASSERT_NOT_NULL(address);

        ASSERT_TRUE(link_relevant(link, AF_INET, /* local_multicast= */ true));
        ASSERT_TRUE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        link->flags = IFF_UP | IFF_LOWER_UP;
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ true));
        ASSERT_TRUE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        link->is_managed = true;
        ASSERT_FALSE(link_relevant(link, AF_INET, /* local_multicast= */ false));

        link->networkd_operstate = LINK_OPERSTATE_DEGRADED_CARRIER;
        ASSERT_TRUE(link_relevant(link, AF_INET, /* local_multicast= */ false));
}

/* ================================================================
 * link_find_address()
 * ================================================================ */

TEST(link_find_address) {
        Manager manager = {};
        _cleanup_(link_freep) Link *link = NULL;
        _cleanup_(link_address_freep) LinkAddress *v4addr = NULL, *v6addr = NULL, *ret_addr = NULL;

        union in_addr_union ipv4 = { .in.s_addr = htobe32(0xc0a84301) };
        union in_addr_union ipv6 = { .in6.s6_addr = { 0xf2, 0x34, 0x32, 0x2e, 0xb8, 0x25, 0x38, 0x35, 0x2f, 0xd7, 0xdb, 0x7b, 0x28, 0x7e, 0x60, 0xbb } };

        ASSERT_OK(link_new(&manager, &link, 1));
        ASSERT_NOT_NULL(link);

        ASSERT_OK(link_address_new(link, &v4addr, AF_INET, &ipv4, &ipv4));
        ASSERT_NOT_NULL(v4addr);
        ASSERT_OK(link_address_new(link, &v6addr, AF_INET6, &ipv6, &ipv6));
        ASSERT_NOT_NULL(v6addr);

        ret_addr = link_find_address(link, AF_INET, &ipv4);
        ASSERT_TRUE(ret_addr == v4addr);

        ret_addr = link_find_address(link, AF_INET6, &ipv6);
        ASSERT_TRUE(ret_addr == v6addr);

        ret_addr = link_find_address(link, AF_INET6, &ipv4);
        ASSERT_NULL(ret_addr);
}

/* ================================================================
 * link_allocate_scopes()
 * ================================================================ */

typedef struct LinkAllocEnv {
        Manager manager;
        int ifindex;
        Link *link;
        union in_addr_union ip_addr;
        LinkAddress *address;
        DnsServerType server_type;
        union in_addr_union server_addr;
        char *server_name;
        uint16_t server_port;
        DnsServer *server;
} LinkAllocEnv;

static void link_alloc_env_teardown(LinkAllocEnv *env) {
        ASSERT_NOT_NULL(env);

        free(env->server_name);
        link_address_free(env->address);
        dns_server_unref(env->server);
        sd_event_unref(env->manager.event);
}

static void link_alloc_env_setup(LinkAllocEnv *env, int family, DnsServerType server_type) {
        Link *link = NULL;

        ASSERT_NOT_NULL(env);

        env->manager = (Manager) {};
        env->ifindex = 1;

        ASSERT_OK(sd_event_new(&env->manager.event));
        ASSERT_NOT_NULL(env->manager.event);

        ASSERT_OK(link_new(&env->manager, &env->link, env->ifindex));
        ASSERT_NOT_NULL(env->link);
        env->link->flags = IFF_UP | IFF_LOWER_UP;
        env->link->operstate = IF_OPER_UP;

        env->ip_addr.in.s_addr = htobe32(0xc0a84301);
        ASSERT_OK(link_address_new(env->link, &env->address, family, &env->ip_addr, &env->ip_addr));
        ASSERT_NOT_NULL(env->address);

        env->server_type = server_type;
        env->server_addr.in.s_addr = htobe32(0x7f000001);
        env->server_name = strdup("localhost");
        env->server_port = 53;

        if (server_type == DNS_SERVER_LINK)
                link = env->link;

        ASSERT_OK(dns_server_new(&env->manager, &env->server, env->server_type,
                        link, /* delegate= */ NULL, family, &env->server_addr, env->server_port,
                        env->ifindex, env->server_name, RESOLVE_CONFIG_SOURCE_DBUS));

        ASSERT_NOT_NULL(env->server);
}

TEST(link_allocate_scopes_resets_manager_dns_server) {
        _cleanup_(link_alloc_env_teardown) LinkAllocEnv env = {};

        link_alloc_env_setup(&env, AF_INET, DNS_SERVER_SYSTEM);

        env.link->unicast_relevant = false;
        env.manager.dns_servers->verified_feature_level = (DnsServerFeatureLevel) {
                .transport = DNS_TRANSPORT_DNS,
                .edns = DNS_SERVER_EDNS_LEVEL_EDNS0,
                .ipproto = IPPROTO_UDP,
        };
        env.manager.dns_servers->possible_feature_level = (DnsServerFeatureLevel) {
                .transport = DNS_TRANSPORT_DNS,
                .edns = DNS_SERVER_EDNS_LEVEL_DO,
                .ipproto = IPPROTO_UDP,
        };
        DnsTransportDns *d = ASSERT_PTR(DNS_TRANSPORT_TO_DNS(env.manager.dns_servers->transports[DNS_TRANSPORT_DNS]));
        d->received_udp_fragment_max = 1024u;
        d->n_failed_udp = 2;
        d->n_failed_tcp = 2;
        d->packet_truncated = true;

        link_allocate_scopes(env.link);

        ASSERT_TRUE(env.link->unicast_relevant);
        ASSERT_FALSE(dns_server_feature_level_is_valid(env.manager.dns_servers->verified_feature_level));
        ASSERT_TRUE(dns_server_feature_level_equal(env.manager.dns_servers->possible_feature_level, dns_server_feature_level_best()));
        ASSERT_EQ(d->received_udp_fragment_max, DNS_PACKET_UNICAST_SIZE_MAX);
        ASSERT_EQ(d->n_failed_udp, 0u);
        ASSERT_EQ(d->n_failed_tcp, 0u);
        ASSERT_FALSE(d->packet_truncated);

        ASSERT_FALSE(env.manager.dns_servers->packet_bad_opt);
        ASSERT_FALSE(env.manager.dns_servers->packet_rrsig_missing);
        ASSERT_FALSE(env.manager.dns_servers->packet_do_off);
        ASSERT_FALSE(env.manager.dns_servers->warned_downgrade);

        ASSERT_NULL(env.link->unicast_scope);
        ASSERT_NULL(env.link->llmnr_ipv4_scope);
        ASSERT_NULL(env.link->llmnr_ipv6_scope);
        ASSERT_NULL(env.link->mdns_ipv4_scope);
        ASSERT_NULL(env.link->mdns_ipv6_scope);
}

TEST(link_allocate_scopes_unicast) {
        _cleanup_(link_alloc_env_teardown) LinkAllocEnv env = {};

        link_alloc_env_setup(&env, AF_INET, DNS_SERVER_LINK);

        env.link->unicast_relevant = true;
        env.link->dns_servers->verified_feature_level = (DnsServerFeatureLevel) {
                .transport = DNS_TRANSPORT_DNS,
                .edns = DNS_SERVER_EDNS_LEVEL_EDNS0,
                .ipproto = IPPROTO_UDP,
        };
        env.link->dns_servers->possible_feature_level = (DnsServerFeatureLevel) {
                .transport = DNS_TRANSPORT_DNS,
                .edns = DNS_SERVER_EDNS_LEVEL_DO,
                .ipproto = IPPROTO_UDP,
        };
        DnsTransportDns *d = ASSERT_PTR(DNS_TRANSPORT_TO_DNS(env.link->dns_servers->transports[DNS_TRANSPORT_DNS]));
        d->received_udp_fragment_max = 1024u;
        d->n_failed_udp = 2;
        d->n_failed_tcp = 2;
        d->packet_truncated = true;

        link_allocate_scopes(env.link);

        ASSERT_TRUE(env.link->unicast_relevant);
        ASSERT_FALSE(dns_server_feature_level_is_valid(env.link->dns_servers->verified_feature_level));
        ASSERT_TRUE(dns_server_feature_level_equal(env.link->dns_servers->possible_feature_level, dns_server_feature_level_best()));
        ASSERT_EQ(d->received_udp_fragment_max, DNS_PACKET_UNICAST_SIZE_MAX);
        ASSERT_EQ(d->n_failed_udp, 0u);
        ASSERT_EQ(d->n_failed_tcp, 0u);
        ASSERT_FALSE(d->packet_truncated);

        ASSERT_FALSE(env.link->dns_servers->packet_bad_opt);
        ASSERT_FALSE(env.link->dns_servers->packet_rrsig_missing);
        ASSERT_FALSE(env.link->dns_servers->packet_do_off);
        ASSERT_FALSE(env.link->dns_servers->warned_downgrade);

        ASSERT_NULL(env.link->llmnr_ipv4_scope);
        ASSERT_NULL(env.link->llmnr_ipv6_scope);
        ASSERT_NULL(env.link->mdns_ipv4_scope);
        ASSERT_NULL(env.link->mdns_ipv6_scope);

        ASSERT_TRUE(env.link->unicast_scope->link == env.link);
        ASSERT_EQ(env.link->unicast_scope->protocol, DNS_PROTOCOL_DNS);
        ASSERT_EQ(env.link->unicast_scope->family, AF_UNSPEC);
}

TEST(link_allocate_scopes_llmnr_ipv4) {
        _cleanup_(link_alloc_env_teardown) LinkAllocEnv env = {};

        link_alloc_env_setup(&env, AF_INET, DNS_SERVER_LINK);

        env.link->flags |= IFF_MULTICAST;
        env.link->llmnr_support = RESOLVE_SUPPORT_YES;
        env.manager.llmnr_support = RESOLVE_SUPPORT_YES;

        link_allocate_scopes(env.link);

        ASSERT_NOT_NULL(env.link->unicast_scope);
        ASSERT_NULL(env.link->llmnr_ipv6_scope);
        ASSERT_NULL(env.link->mdns_ipv4_scope);
        ASSERT_NULL(env.link->mdns_ipv6_scope);

        ASSERT_TRUE(env.link->llmnr_ipv4_scope->link == env.link);
        ASSERT_EQ(env.link->llmnr_ipv4_scope->protocol, DNS_PROTOCOL_LLMNR);
        ASSERT_EQ(env.link->llmnr_ipv4_scope->family, AF_INET);
}

TEST(link_allocate_scopes_llmnr_ipv6) {
        _cleanup_(link_alloc_env_teardown) LinkAllocEnv env = {};

        link_alloc_env_setup(&env, AF_INET6, DNS_SERVER_LINK);

        env.link->flags |= IFF_MULTICAST;
        env.link->llmnr_support = RESOLVE_SUPPORT_YES;
        env.manager.llmnr_support = RESOLVE_SUPPORT_YES;

        link_allocate_scopes(env.link);

        ASSERT_NOT_NULL(env.link->unicast_scope);
        ASSERT_NULL(env.link->llmnr_ipv4_scope);
        ASSERT_NULL(env.link->mdns_ipv4_scope);
        ASSERT_NULL(env.link->mdns_ipv6_scope);

        ASSERT_TRUE(env.link->llmnr_ipv6_scope->link == env.link);
        ASSERT_EQ(env.link->llmnr_ipv6_scope->protocol, DNS_PROTOCOL_LLMNR);
        ASSERT_EQ(env.link->llmnr_ipv6_scope->family, AF_INET6);
}

TEST(link_allocate_scopes_mdns_ipv4) {
        _cleanup_(link_alloc_env_teardown) LinkAllocEnv env = {};

        link_alloc_env_setup(&env, AF_INET, DNS_SERVER_LINK);

        env.link->flags |= IFF_MULTICAST;
        env.link->mdns_support = RESOLVE_SUPPORT_YES;
        env.manager.mdns_support = RESOLVE_SUPPORT_YES;

        link_allocate_scopes(env.link);

        ASSERT_NOT_NULL(env.link->unicast_scope);
        ASSERT_NULL(env.link->llmnr_ipv4_scope);
        ASSERT_NULL(env.link->llmnr_ipv6_scope);
        ASSERT_NULL(env.link->mdns_ipv6_scope);

        ASSERT_TRUE(env.link->mdns_ipv4_scope->link == env.link);
        ASSERT_EQ(env.link->mdns_ipv4_scope->protocol, DNS_PROTOCOL_MDNS);
        ASSERT_EQ(env.link->mdns_ipv4_scope->family, AF_INET);
}

TEST(link_allocate_scopes_mdns_ipv6) {
        _cleanup_(link_alloc_env_teardown) LinkAllocEnv env = {};

        link_alloc_env_setup(&env, AF_INET6, DNS_SERVER_LINK);

        env.link->flags |= IFF_MULTICAST;
        env.link->mdns_support = RESOLVE_SUPPORT_YES;
        env.manager.mdns_support = RESOLVE_SUPPORT_YES;

        link_allocate_scopes(env.link);

        ASSERT_NOT_NULL(env.link->unicast_scope);
        ASSERT_NULL(env.link->llmnr_ipv4_scope);
        ASSERT_NULL(env.link->llmnr_ipv6_scope);
        ASSERT_NULL(env.link->mdns_ipv4_scope);

        ASSERT_TRUE(env.link->mdns_ipv6_scope->link == env.link);
        ASSERT_EQ(env.link->mdns_ipv6_scope->protocol, DNS_PROTOCOL_MDNS);
        ASSERT_EQ(env.link->mdns_ipv6_scope->family, AF_INET6);
}

DEFINE_TEST_MAIN(LOG_DEBUG)
