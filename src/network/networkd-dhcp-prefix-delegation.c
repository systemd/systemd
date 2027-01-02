/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/ipv6_route.h>
#include <linux/rtnetlink.h>

#include "sd-dhcp-client.h"
#include "sd-dhcp6-client.h"
#include "sd-netlink.h"
#include "sd-radv.h"

#include "alloc-util.h"
#include "dhcp6-lease-internal.h"
#include "errno-util.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "in-addr-prefix-util.h"
#include "networkd-address.h"
#include "networkd-address-generation.h"
#include "networkd-dhcp-common.h"
#include "networkd-dhcp-prefix-delegation.h"
#include "networkd-dhcp6.h"
#include "networkd-link.h"
#include "networkd-manager.h"
#include "networkd-queue.h"
#include "networkd-radv.h"
#include "networkd-route.h"
#include "networkd-route-util.h"
#include "networkd-setlink.h"
#include "ordered-set.h"
#include "parse-util.h"
#include "set.h"
#include "siphash24.h"
#include "string-util.h"
#include "strv.h"
#include "tunnel.h"

bool link_dhcp_pd_is_enabled(Link *link) {
        assert(link);

        if (!link->network)
                return false;

        return link->network->dhcp_pd;
}

bool dhcp_pd_is_uplink(Link *link, Link *target, bool accept_auto) {
        assert(link);
        assert(target);

        if (!link_dhcp_pd_is_enabled(link))
                return false;

        if (link->network->dhcp_pd_uplink_name)
                return streq_ptr(target->ifname, link->network->dhcp_pd_uplink_name) ||
                        strv_contains(target->alternative_names, link->network->dhcp_pd_uplink_name);

        if (link->network->dhcp_pd_uplink_index > 0)
                return target->ifindex == link->network->dhcp_pd_uplink_index;

        if (link->network->dhcp_pd_uplink_index == UPLINK_INDEX_SELF)
                return link == target;

        assert(link->network->dhcp_pd_uplink_index == UPLINK_INDEX_AUTO);
        return accept_auto;
}

static void link_remove_dhcp_pd_subnet_prefix(Link *link, const struct in6_addr *prefix) {
        void *key;

        assert(link);
        assert(link->manager);
        assert(prefix);

        if (hashmap_get(link->manager->links_by_dhcp_pd_subnet_prefix, prefix) != link)
                return;

        hashmap_remove2(link->manager->links_by_dhcp_pd_subnet_prefix, prefix, &key);
        free(key);
}

static int link_add_dhcp_pd_subnet_prefix(Link *link, const struct in6_addr *prefix) {
        _cleanup_free_ struct in6_addr *copy = NULL;
        int r;

        assert(link);
        assert(prefix);

        copy = newdup(struct in6_addr, prefix, 1);
        if (!copy)
                return -ENOMEM;

        r = hashmap_ensure_put(&link->manager->links_by_dhcp_pd_subnet_prefix, &in6_addr_hash_ops_free, copy, link);
        if (r < 0)
                return r;
        if (r > 0)
                TAKE_PTR(copy);

        return 0;
}

static int link_get_by_dhcp_pd_subnet_prefix(Manager *manager, const struct in6_addr *prefix, Link **ret) {
        Link *link;

        assert(manager);
        assert(prefix);

        link = hashmap_get(manager->links_by_dhcp_pd_subnet_prefix, prefix);
        if (!link)
                return -ENODEV;

        if (ret)
                *ret = link;
        return 0;
}

static int dhcp_pd_get_assigned_subnet_prefix(Link *link, const struct in6_addr *pd_prefix, uint8_t pd_prefix_len, struct in6_addr *ret) {
        assert(link);
        assert(link->manager);
        assert(pd_prefix);

        if (!link_dhcp_pd_is_enabled(link))
                return -ENOENT;

        if (link->network->dhcp_pd_assign) {
                Address *address;

                SET_FOREACH(address, link->addresses) {
                        if (address->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                                continue;
                        assert(address->family == AF_INET6);

                        if (in6_addr_prefix_covers(pd_prefix, pd_prefix_len, &address->in_addr.in6) <= 0)
                                continue;

                        if (ret) {
                                struct in6_addr prefix = address->in_addr.in6;

                                in6_addr_mask(&prefix, 64);
                                *ret = prefix;
                        }
                        return 0;
                }
        } else {
                Route *route;

                SET_FOREACH(route, link->manager->routes) {
                        if (route->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                                continue;
                        assert(route->family == AF_INET6);

                        if (route->nexthop.ifindex != link->ifindex)
                                continue;

                        if (in6_addr_prefix_covers(pd_prefix, pd_prefix_len, &route->dst.in6) > 0) {
                                if (ret)
                                        *ret = route->dst.in6;
                                return 0;
                        }
                }
        }

        return -ENOENT;
}

static void dhcp_pd_route_modify_nft_set(Route *route, Link *link, bool add) {
        int r;

        assert(route);
        assert(link);
        assert(link->manager);
        assert(link->network);

        if (!link->manager->nfnl)
                return;

        if (route->family != AF_INET6)
                return;

        if (route->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                return;

        /* When Assign=yes, address_modify_nft_set() manages the NFT set, not this function. */
        if (link->network->dhcp_pd_assign)
                return;

        NFTSetContext *nft_set_context = &link->network->dhcp_pd_nft_set_context;

        FOREACH_ARRAY(nft_set, nft_set_context->sets, nft_set_context->n_sets) {
                assert(nft_set);

                switch (nft_set->source) {
                case NFT_SET_SOURCE_ADDRESS:
                        /* Should be already warned in network_adjust_dhcp_prefix_delegation(). */
                        continue;
                case NFT_SET_SOURCE_PREFIX:
                        r = nft_set_element_modify_iprange(link->manager->nfnl, add, nft_set->nfproto, route->family, nft_set->table, nft_set->set,
                                                           &route->dst, route->dst_prefixlen);
                        break;
                case NFT_SET_SOURCE_IFINDEX: {
                        uint32_t ifindex = link->ifindex;
                        r = nft_set_element_modify_any(link->manager->nfnl, add, nft_set->nfproto, nft_set->table, nft_set->set,
                                                       &ifindex, sizeof(ifindex));
                        break;
                }
                default:
                        assert_not_reached();
                }

                if (r < 0)
                        log_warning_errno(r, "Failed to %s NFT set entry: family %s, table %s, set %s, IP prefix %s, ignoring: %m",
                                          add ? "add" : "delete",
                                          nfproto_to_string(nft_set->nfproto), nft_set->table, nft_set->set,
                                          IN_ADDR_PREFIX_TO_STRING(route->family, &route->dst, route->dst_prefixlen));
                else
                        log_debug("%s NFT set entry: family %s, table %s, set %s, IP prefix %s",
                                  add ? "Added" : "Deleted",
                                  nfproto_to_string(nft_set->nfproto), nft_set->table, nft_set->set,
                                  IN_ADDR_PREFIX_TO_STRING(route->family, &route->dst, route->dst_prefixlen));
        }
}

static bool dhcp_pd_withdraw_prefix(
                Link *link,
                const struct in6_addr *prefix,
                usec_t lifetime_valid_usec,
                bool deprecate) {

        int r;

        assert(link);
        assert(prefix);

        if (!link->radv)
                return false;

        if (!deprecate) {
                sd_radv_remove_prefix(link->radv, prefix, 64);
                return false;
        }

        r = radv_deprecate_prefix(link, prefix, 64, lifetime_valid_usec);
        if (r < 0) {
                log_link_warning_errno(link, r,
                                       "Failed to deprecate prefix %s in IPv6 Router Advertisement, ignoring: %m",
                                       IN6_ADDR_PREFIX_TO_STRING(prefix, 64));
                return false;
        }

        return r > 0;
}

static bool dhcp_pd_prefix_in_use(Link *link, const struct in6_addr *prefix) {
        Address *a;

        assert(link);
        assert(prefix);

        /* Marking is per address, e.g. one with a changed Token= may replace a marked one in the same
         * /64. */
        SET_FOREACH(a, link->addresses)
                if (a->source == NETWORK_CONFIG_SOURCE_DHCP_PD && !address_is_marked(a) &&
                    (address_exists(a) || address_is_requesting(a)) &&
                    in6_addr_prefix_covers(prefix, 64, &a->in_addr.in6) > 0)
                        return true;

        return false;
}

/* When stale is true, deprecate the prefixes where dhcp_pd_assign_subnet_prefix() announced them, see
 * radv_deprecate_prefix(), instead of dropping them from the RA. */
static int dhcp_pd_remove_full(Link *link, bool only_marked, bool stale) {
        bool deprecate, deprecated = false;
        int r, ret = 0;

        assert(link);
        assert(link->manager);

        if (!link_dhcp_pd_is_enabled(link))
                return 0;

        if (!only_marked)
                link->dhcp_pd_configured = false;

        deprecate = stale && link->network->dhcp_pd_announce;

        if (!link->network->dhcp_pd_assign) {
                Route *route;

                SET_FOREACH(route, link->manager->routes) {
                        if (route->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                                continue;
                        if (route->nexthop.ifindex != link->ifindex)
                                continue;
                        if (only_marked && !route_is_marked(route))
                                continue;

                        if (dhcp_pd_withdraw_prefix(link, &route->dst.in6, route->lifetime_usec, deprecate))
                                deprecated = true;

                        link_remove_dhcp_pd_subnet_prefix(link, &route->dst.in6);

                        /* Remove NFTSet entries before removing the route */
                        dhcp_pd_route_modify_nft_set(route, link, /* add= */ false);

                        RET_GATHER(ret, route_remove_and_cancel(route, link->manager));
                }
        } else {
                Address *address;

                SET_FOREACH(address, link->addresses) {
                        struct in6_addr prefix;

                        if (address->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                                continue;
                        if (only_marked && !address_is_marked(address))
                                continue;

                        prefix = address->in_addr.in6;
                        in6_addr_mask(&prefix, 64);

                        if (!only_marked || !dhcp_pd_prefix_in_use(link, &prefix)) {
                                if (dhcp_pd_withdraw_prefix(link, &prefix,
                                                            address->lifetime_valid_usec, deprecate))
                                        deprecated = true;

                                link_remove_dhcp_pd_subnet_prefix(link, &prefix);
                        }

                        RET_GATHER(ret, address_remove_and_cancel(address, link));
                }
        }

        if (deprecated && sd_radv_is_running(link->radv)) {
                r = sd_radv_send(link->radv);
                if (r < 0)
                        log_link_warning_errno(link, r,
                                               "Failed to announce deprecated prefixes, ignoring: %m");
        }

        if (!only_marked)
                /* Also drop pending requests when the lease is lost or the client is stopped. */
                RET_GATHER(ret, link_drop_requests(link, NETWORK_CONFIG_SOURCE_DHCP_PD));

        return ret;
}

int dhcp_pd_remove(Link *link, bool only_marked) {
        Link *uplink;

        assert(link);

        if (!link_dhcp_pd_is_enabled(link))
                return 0;

        /* Marked prefixes were not assigned again from the current lease, so they are stale. */
        return dhcp_pd_remove_full(link, only_marked,
                                   only_marked && dhcp_pd_find_uplink(link, &uplink) >= 0 && uplink != link);
}

static int dhcp_pd_check_ready(Link *link);

static int dhcp_pd_address_ready_callback(Address *address) {
        Address *a;

        assert(address);
        assert(address->link);

        SET_FOREACH(a, address->link->addresses)
                if (a->source == NETWORK_CONFIG_SOURCE_DHCP_PD)
                        a->callback = NULL;

        return dhcp_pd_check_ready(address->link);
}

static int dhcp_pd_check_ready(Link *link) {
        int r;

        assert(link);
        assert(link->network);

        if (link->dhcp_pd_messages > 0) {
                log_link_debug(link, "%s(): DHCP-PD addresses and routes are not set.", __func__);
                return 0;
        }

        if (link->network->dhcp_pd_assign) {
                bool has_ready = false;
                Address *address;

                SET_FOREACH(address, link->addresses) {
                        if (address->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                                continue;
                        if (address_is_ready(address)) {
                                has_ready = true;
                                break;
                        }
                }

                if (!has_ready) {
                        SET_FOREACH(address, link->addresses)
                                if (address->source == NETWORK_CONFIG_SOURCE_DHCP_PD)
                                        address->callback = dhcp_pd_address_ready_callback;

                        log_link_debug(link, "%s(): no DHCP-PD address is ready.", __func__);
                        return 0;
                }
        }

        link->dhcp_pd_configured = true;

        log_link_debug(link, "DHCP-PD addresses and routes set.");

        r = dhcp_pd_remove(link, /* only_marked= */ true);
        if (r < 0)
                return r;

        link_check_ready(link);
        return 1;
}

static int dhcp_pd_route_handler(sd_netlink *rtnl, sd_netlink_message *m, Request *req, Link *link, Route *route) {
        int r;

        assert(req);
        assert(link);
        assert(route);

        r = route_configure_handler_internal(m, req, route);
        if (r <= 0)
                return r;

        /* Update NFTSet entries when route is successfully configured */
        dhcp_pd_route_modify_nft_set(route, link, /* add= */ true);

        r = dhcp_pd_check_ready(link);
        if (r < 0)
                link_enter_failed(link);

        return 1;
}

static int dhcp_pd_request_route(Link *link, const struct in6_addr *prefix, usec_t lifetime_usec) {
        _cleanup_(route_unrefp) Route *route = NULL;
        Route *existing;
        int r;

        assert(link);
        assert(link->manager);
        assert(link->network);
        assert(prefix);

        if (link->network->dhcp_pd_assign)
                return 0;

        r = route_new(&route);
        if (r < 0)
                return r;

        route->source = NETWORK_CONFIG_SOURCE_DHCP_PD;
        route->family = AF_INET6;
        route->dst.in6 = *prefix;
        route->dst_prefixlen = 64;
        route->protocol = RTPROT_DHCP;
        route->priority = link->network->dhcp_pd_route_metric;
        route->lifetime_usec = lifetime_usec;

        r = route_adjust_nexthops(route, link);
        if (r < 0)
                return r;

        if (route_get(link->manager, route, &existing) < 0)
                link->dhcp_pd_configured = false;
        else
                route_unmark(existing);

        r = link_request_route(link, route, &link->dhcp_pd_messages, dhcp_pd_route_handler);
        if (r < 0)
                return log_link_error_errno(link, r, "Failed to request DHCP-PD prefix route: %m");

        return 0;
}

static int dhcp_pd_address_handler(sd_netlink *rtnl, sd_netlink_message *m, Request *req, Link *link, Address *address) {
        int r;

        assert(link);
        assert(address);

        r = address_configure_handler_internal(m, link, address);
        if (r <= 0)
                return r;

        r = dhcp_pd_check_ready(link);
        if (r < 0)
                link_enter_failed(link);

        return 1;
}

static void log_dhcp_pd_address(Link *link, const Address *address) {
        assert(address);
        assert(address->family == AF_INET6);

        int log_level = address_get_harder(link, address, /* ret= */ NULL) >= 0 ? LOG_DEBUG : LOG_INFO;

        if (log_level < log_get_max_level())
                return;

        log_link_full(link, log_level, "DHCP-PD address %s (valid %s, preferred %s)",
                      IN6_ADDR_PREFIX_TO_STRING(&address->in_addr.in6, address->prefixlen),
                      FORMAT_LIFETIME(address->lifetime_valid_usec),
                      FORMAT_LIFETIME(address->lifetime_preferred_usec));
}

static int dhcp_pd_request_address_one(Address *address, Link *link) {
        Address *existing;

        assert(address);
        assert(link);

        log_dhcp_pd_address(link, address);

        if (address_get(link, address, &existing) < 0)
                link->dhcp_pd_configured = false;
        else
                address_unmark(existing);

        return link_request_address(link, address, &link->dhcp_pd_messages, dhcp_pd_address_handler, /* ret= */ NULL);
}

int dhcp_pd_reconfigure_address(Address *address, Link *link) {
        int r;

        assert(address);
        assert(address->source == NETWORK_CONFIG_SOURCE_DHCP_PD);
        assert(link);

        r = regenerate_address(address, link);
        if (r <= 0)
                return r;

        r = dhcp_pd_request_address_one(address, link);
        if (r < 0)
                return r;

        if (!link->dhcp_pd_configured)
                link_set_state(link, LINK_STATE_CONFIGURING);

        link_check_ready(link);
        return 0;
}

static int dhcp_pd_request_address(
                Link *link,
                const struct in6_addr *prefix,
                usec_t lifetime_preferred_usec,
                usec_t lifetime_valid_usec) {

        int r;

        assert(link);
        assert(link->network);
        assert(prefix);

        if (!link->network->dhcp_pd_assign)
                return 0;

        _cleanup_hashmap_free_ Hashmap *tokens_by_address = NULL;
        r = dhcp_pd_generate_addresses(link, prefix, &tokens_by_address);
        if (r < 0)
                return log_link_warning_errno(link, r, "Failed to generate addresses for acquired DHCP delegated prefix: %m");

        IPv6Token *token;
        struct in6_addr *a;
        HASHMAP_FOREACH_KEY(token, a, tokens_by_address) {
                _cleanup_(address_unrefp) Address *address = NULL;

                r = address_new(&address);
                if (r < 0)
                        return log_link_error_errno(link, r, "Failed to allocate address for DHCP delegated prefix: %m");

                address->source = NETWORK_CONFIG_SOURCE_DHCP_PD;
                address->family = AF_INET6;
                address->in_addr.in6 = *a;
                address->prefixlen = 64;
                address->lifetime_preferred_usec = lifetime_preferred_usec;
                address->lifetime_valid_usec = lifetime_valid_usec;
                SET_FLAG(address->flags, IFA_F_MANAGETEMPADDR, link->network->dhcp_pd_manage_temporary_address);
                address->route_metric = link->network->dhcp_pd_route_metric;
                address->token = ipv6_token_ref(token);

                r = free_and_strdup_warn(&address->netlabel, link->network->dhcp_pd_netlabel);
                if (r < 0)
                        return r;

                r = dhcp_pd_request_address_one(address, link);
                if (r < 0)
                        return log_link_error_errno(link, r, "Failed to request DHCP delegated prefix address: %m");
        }

        return 0;
}

static int dhcp_pd_calculate_subnet_prefix(
                const struct in6_addr *pd_prefix,
                uint8_t pd_prefix_len,
                uint64_t subnet_id,
                struct in6_addr *ret) {

        struct in6_addr prefix;

        assert(pd_prefix);
        assert(pd_prefix_len <= 64);
        assert(ret);

        if (subnet_id >= UINT64_C(1) << (64 - pd_prefix_len))
                return -ERANGE;

        prefix = *pd_prefix;

        if (pd_prefix_len < 32)
                prefix.s6_addr32[0] |= htobe32(subnet_id >> 32);

        prefix.s6_addr32[1] |= htobe32(subnet_id & 0xffffffff);

        *ret = prefix;
        return 0;
}

static int dhcp_pd_get_preferred_subnet_prefix(
                Link *link,
                const struct in6_addr *pd_prefix,
                uint8_t pd_prefix_len,
                struct in6_addr *ret) {

        struct in6_addr prefix;
        Link *assigned_link;
        int r;

        assert(link);
        assert(link->manager);
        assert(link->network);
        assert(pd_prefix);
        assert(ret);

        if (link->network->dhcp_pd_subnet_id >= 0) {
                /* If the link has a preference for a particular subnet id try to allocate that */

                r = dhcp_pd_calculate_subnet_prefix(pd_prefix, pd_prefix_len, link->network->dhcp_pd_subnet_id, &prefix);
                if (r < 0)
                        return log_link_warning_errno(link, r,
                                                      "subnet id %" PRIi64 " is out of range. Only have %" PRIu64 " subnets.",
                                                      link->network->dhcp_pd_subnet_id, UINT64_C(1) << (64 - pd_prefix_len));

                *ret = prefix;
                return 0;
        }

        if (dhcp_pd_get_assigned_subnet_prefix(link, pd_prefix, pd_prefix_len, ret) >= 0)
                return 0;

        for (uint64_t n = 0; ; n++) {
                /* If we do not have an allocation preference just iterate
                 * through the address space and return the first free prefix. */

                r = dhcp_pd_calculate_subnet_prefix(pd_prefix, pd_prefix_len, n, &prefix);
                if (r < 0)
                        return log_link_warning_errno(link, r,
                                                      "Couldn't find a suitable prefix. Ran out of address space.");

                /* Do not use explicitly requested subnet IDs. Note that the corresponding link may not
                 * appear yet. So, we need to check the ID is not used in any .network files. */
                if (set_contains(link->manager->dhcp_pd_subnet_ids, &n))
                        continue;

                /* Check that the prefix is not assigned to another link. */
                if (link_get_by_dhcp_pd_subnet_prefix(link->manager, &prefix, &assigned_link) < 0 ||
                    assigned_link == link)
                        break;
        }

        r = link_add_dhcp_pd_subnet_prefix(link, &prefix);
        if (r < 0)
                return log_link_warning_errno(link, r, "Failed to save acquired free subnet prefix: %m");

        *ret = prefix;
        return 0;
}

static int dhcp_pd_assign_subnet_prefix(
                Link *link,
                const struct in6_addr *pd_prefix,
                uint8_t pd_prefix_len,
                usec_t lifetime_preferred_usec,
                usec_t lifetime_valid_usec,
                bool is_uplink) {

        struct in6_addr prefix;
        int r;

        assert(link);
        assert(link->network);
        assert(pd_prefix);

        r = dhcp_pd_get_preferred_subnet_prefix(link, pd_prefix, pd_prefix_len, &prefix);
        if (r < 0)
                return r == -ERANGE ? 0 : r;

        const char *pretty = IN6_ADDR_PREFIX_TO_STRING(&prefix, 64);

        if (link_radv_enabled(link) && link->network->dhcp_pd_announce) {
                if (is_uplink)
                        log_link_debug(link, "Ignoring Announce= setting on upstream interface.");
                else {
                        r = radv_add_prefix(link, &prefix, 64, lifetime_preferred_usec, lifetime_valid_usec);
                        if (r < 0)
                                return log_link_warning_errno(link, r,
                                                              "Failed to assign/update prefix %s to IPv6 Router Advertisement: %m",
                                                              pretty);
                }
        }

        r = dhcp_pd_request_route(link, &prefix, lifetime_valid_usec);
        if (r < 0)
                return log_link_warning_errno(link, r,
                                              "Failed to assign/update route for prefix %s: %m", pretty);

        r = dhcp_pd_request_address(link, &prefix, lifetime_preferred_usec, lifetime_valid_usec);
        if (r < 0)
                return log_link_warning_errno(link, r,
                                              "Failed to assign/update address for prefix %s: %m", pretty);

        log_link_debug(link, "Assigned prefix %s", pretty);
        return 1;
}

static int dhcp_pd_prepare(Link *link) {
        if (!IN_SET(link->state, LINK_STATE_CONFIGURING, LINK_STATE_CONFIGURED))
                return 0;

        if (!link_dhcp_pd_is_enabled(link))
                return 0;

        if (link_radv_enabled(link) && link->network->dhcp_pd_announce && !link->radv)
                return 0;

        link_mark_addresses(link, NETWORK_CONFIG_SOURCE_DHCP_PD);
        manager_mark_routes(link->manager, link, NETWORK_CONFIG_SOURCE_DHCP_PD);

        return 1;
}

static int dhcp_pd_finalize(Link *link) {
        int r;

        if (!IN_SET(link->state, LINK_STATE_CONFIGURING, LINK_STATE_CONFIGURED))
                return 0;

        if (link->dhcp_pd_messages == 0) {
                link->dhcp_pd_configured = false;

                r = dhcp_pd_remove(link, /* only_marked= */ true);
                if (r < 0)
                        return r;
        }

        if (!link->dhcp_pd_configured)
                link_set_state(link, LINK_STATE_CONFIGURING);

        link_check_ready(link);
        return 0;
}

static void dhcp_pd_mark_unreachable_route(Manager *manager, NetworkConfigSource source) {
        assert(manager);

        Route *route;
        SET_FOREACH(route, manager->routes) {
                if (route->source != source)
                        continue;
                if (route->family != AF_INET6)
                        continue;
                if (route->nexthop.ifindex != 0) /* IPv6 unreachable has 0 ifindex. */
                        continue;
                if (!route_type_is_reject(route->type))
                        continue;

                route_mark(route);
        }
}

static int dhcp_pd_remove_unreachable_route(Manager *manager, NetworkConfigSource source, bool only_marked) {
        int ret = 0;

        assert(manager);

        Route *route;
        SET_FOREACH(route, manager->routes) {
                if (route->source != source)
                        continue;
                if (route->family != AF_INET6)
                        continue;
                if (route->nexthop.ifindex != 0) /* IPv6 unreachable has 0 ifindex. */
                        continue;
                if (!route_type_is_reject(route->type))
                        continue;
                if (only_marked && !route_is_marked(route))
                        continue;

                RET_GATHER(ret, route_remove_and_cancel(route, manager));
        }

        return ret;
}

static void dhcp_pd_prefix_lost(Link *uplink, NetworkConfigSource source) {
        Link *link;
        int r;

        assert(uplink);
        assert(uplink->manager);

        HASHMAP_FOREACH(link, uplink->manager->links_by_index) {
                if (link->state == LINK_STATE_LINGER)
                        continue;
                if (!dhcp_pd_is_uplink(link, uplink, /* accept_auto= */ true))
                        continue;

                r = dhcp_pd_remove_full(link, /* only_marked= */ false, /* stale= */ link != uplink);
                if (r < 0)
                        link_enter_failed(link);
        }

        (void) dhcp_pd_remove_unreachable_route(uplink->manager, source, /* only_marked= */ false);

        set_clear(uplink->dhcp_pd_prefixes);
}

void dhcp4_pd_prefix_lost(Link *uplink) {
        Link *tunnel;

        assert(uplink);
        assert(uplink->manager);

        dhcp_pd_prefix_lost(uplink, NETWORK_CONFIG_SOURCE_DHCP4);

        if (uplink->dhcp4_6rd_tunnel_name &&
            link_get_by_name(uplink->manager, uplink->dhcp4_6rd_tunnel_name, &tunnel) >= 0 &&
            tunnel != uplink && tunnel->state != LINK_STATE_LINGER)
                (void) link_remove(tunnel);
}

static bool dhcp4_pd_uplink_is_ready(Link *link);
static void dhcp4_calculate_pd_prefix(
                const struct in_addr *ipv4address,
                uint8_t ipv4masklen,
                const struct in6_addr *sixrd_prefix,
                uint8_t sixrd_prefixlen,
                struct in6_addr *ret_pd_prefix,
                uint8_t *ret_pd_prefixlen);
static int dhcp6_request_unreachable_route(
                Link *link,
                const struct in6_addr *addr,
                uint8_t prefixlen,
                usec_t lifetime_usec,
                const union in_addr_union *server_address);

static int dhcp6_pd_prefix_set_add(Set **prefixes, const struct in_addr_prefix *prefix) {
        assert(prefixes);
        assert(prefix);

        if (prefix->family != AF_INET6 || prefix->prefixlen > 128)
                return 0;

        return in_addr_prefix_add(prefixes, prefix);
}

static bool dhcp6_pd_prefix_set_contains(Set *prefixes, const struct in_addr_prefix *prefix) {
        struct in_addr_prefix normalized;

        assert(prefix);

        if (!prefixes || prefix->family != AF_INET6 || prefix->prefixlen > 128)
                return false;

        normalized = *prefix;
        (void) in6_addr_mask(&normalized.address.in6, normalized.prefixlen);
        return set_contains(prefixes, &normalized);
}

typedef struct DHCP6PDRejectRouteKey {
        struct in_addr_prefix prefix;
        uint32_t table;
        uint8_t type;
} DHCP6PDRejectRouteKey;

static void dhcp6_pd_reject_route_key_hash_func(const DHCP6PDRejectRouteKey *k, struct siphash *state) {
        assert(k);

        siphash24_compress_typesafe(k->prefix.prefixlen, state);
        siphash24_compress_typesafe(k->prefix.address.in6, state);
        siphash24_compress_typesafe(k->table, state);
        siphash24_compress_typesafe(k->type, state);
}

static int dhcp6_pd_reject_route_key_compare_func(const DHCP6PDRejectRouteKey *a, const DHCP6PDRejectRouteKey *b) {
        int r;

        assert(a);
        assert(b);

        r = CMP(a->table, b->table);
        if (r != 0)
                return r;

        r = CMP(a->type, b->type);
        if (r != 0)
                return r;

        r = CMP(a->prefix.prefixlen, b->prefix.prefixlen);
        if (r != 0)
                return r;

        return memcmp(&a->prefix.address.in6, &b->prefix.address.in6, sizeof(struct in6_addr));
}

DEFINE_PRIVATE_HASH_OPS_WITH_KEY_DESTRUCTOR(
                dhcp6_pd_reject_route_key_hash_ops_free,
                DHCP6PDRejectRouteKey,
                dhcp6_pd_reject_route_key_hash_func,
                dhcp6_pd_reject_route_key_compare_func,
                free);

static int dhcp6_pd_reject_route_set_add(
                Set **keys,
                const struct in_addr_prefix *prefix,
                uint32_t table,
                uint8_t type) {

        _cleanup_free_ DHCP6PDRejectRouteKey *copy = NULL;

        assert(keys);
        assert(prefix);

        if (prefix->family != AF_INET6 || prefix->prefixlen > 128 || !route_type_is_reject(type))
                return 0;

        copy = new(DHCP6PDRejectRouteKey, 1);
        if (!copy)
                return -ENOMEM;

        *copy = (DHCP6PDRejectRouteKey) {
                .prefix = *prefix,
                .table = table,
                .type = type,
        };
        (void) in6_addr_mask(&copy->prefix.address.in6, copy->prefix.prefixlen);

        return set_ensure_consume(keys, &dhcp6_pd_reject_route_key_hash_ops_free, TAKE_PTR(copy));
}

static bool dhcp6_pd_reject_route_set_contains(Set *keys, const Route *route) {
        assert(route);

        if (!keys ||
            route->source != NETWORK_CONFIG_SOURCE_DHCP6 ||
            route->family != AF_INET6 ||
            route->nexthop.ifindex != 0 || /* IPv6 unreachable has 0 ifindex. */
            !route_type_is_reject(route->type) ||
            route->dst_prefixlen > 128)
                return false;

        DHCP6PDRejectRouteKey key = {
                .prefix = {
                        .family = AF_INET6,
                        .prefixlen = route->dst_prefixlen,
                        .address.in6 = route->dst.in6,
                },
                .table = route->table,
                .type = route->type,
        };
        (void) in6_addr_mask(&key.prefix.address.in6, key.prefix.prefixlen);
        return set_contains(keys, &key);
}

static bool dhcp6_pd_prefix_set_covers(
                Set *prefixes,
                const bool prefixlens[65],
                const struct in6_addr *address) {

        assert(prefixlens);
        assert(address);

        if (!prefixes)
                return false;

        /* DHCP_PD addresses and routes are always /64. Prefixes longer than /64 are not assigned. */
        for (unsigned prefixlen = 0; prefixlen <= 64; prefixlen++) {
                if (!prefixlens[prefixlen])
                        continue;

                struct in_addr_prefix prefix = {
                        .family = AF_INET6,
                        .prefixlen = prefixlen,
                        .address.in6 = *address,
                };
                (void) in6_addr_mask(&prefix.address.in6, prefix.prefixlen);

                if (set_contains(prefixes, &prefix))
                        return true;
        }

        return false;
}

static int link_add_dhcp6_pd_prefixes_to_set(Link *link, Set **prefixes) {
        struct in_addr_prefix *p;
        int r;

        assert(link);
        assert(prefixes);

        SET_FOREACH(p, link->dhcp6_pd_prefixes) {
                r = dhcp6_pd_prefix_set_add(prefixes, p);
                if (r < 0)
                        return r;
        }

        FOREACH_DHCP6_PD_PREFIX(link->dhcp6_lease) {
                struct in_addr_prefix pd_prefix = { .family = AF_INET6 };
                uint8_t pd_prefix_len;

                r = sd_dhcp6_lease_get_pd_prefix(link->dhcp6_lease, &pd_prefix.address.in6, &pd_prefix_len);
                if (r < 0)
                        continue;

                pd_prefix.prefixlen = pd_prefix_len;
                r = dhcp6_pd_prefix_set_add(prefixes, &pd_prefix);
                if (r < 0)
                        return r;
        }

        return 0;
}

static bool dhcp6_pd_link_is_active_uplink(Link *link) {
        assert(link);

        return IN_SET(link->state, LINK_STATE_CONFIGURING, LINK_STATE_CONFIGURED) &&
                link_dhcp6_pd_can_acquire(link);
}

static int dhcp6_pd_get_retained_prefixes(Manager *manager, Link *exclude, Set **ret_prefixes, Set **ret_reject) {
        _cleanup_set_free_ Set *prefixes = NULL, *reject = NULL;
        Link *other;
        int r;

        assert(manager);

        HASHMAP_FOREACH(other, manager->links_by_index) {
                if (other == exclude)
                        continue;

                if (dhcp6_pd_link_is_active_uplink(other) && !set_isempty(other->dhcp6_pd_prefixes)) {
                        uint32_t table = link_get_dhcp6_route_table(other);
                        uint8_t type = other->network->dhcp6_pd_prefix_route_type;
                        struct in_addr_prefix *p;

                        SET_FOREACH(p, other->dhcp6_pd_prefixes) {
                                if (ret_prefixes) {
                                        r = dhcp6_pd_prefix_set_add(&prefixes, p);
                                        if (r < 0)
                                                return r;
                                }

                                if (ret_reject && type != RTN_UNSPEC) {
                                        r = dhcp6_pd_reject_route_set_add(&reject, p, table, type);
                                        if (r < 0)
                                                return r;
                                }
                        }
                }

                if (ret_prefixes && dhcp4_pd_uplink_is_ready(other)) {
                        uint8_t ipv4masklen, sixrd_prefixlen, pd_prefixlen;
                        struct in6_addr sixrd_prefix, pd_prefix;
                        struct in_addr ipv4address;

                        if (sd_dhcp_lease_get_address(other->dhcp_lease, &ipv4address) >= 0 &&
                            sd_dhcp_lease_get_6rd(other->dhcp_lease, &ipv4masklen, &sixrd_prefixlen,
                                                  &sixrd_prefix, /* ret_br_addresses= */ NULL,
                                                  /* ret_n_br_addresses= */ NULL) >= 0) {
                                dhcp4_calculate_pd_prefix(&ipv4address, ipv4masklen, &sixrd_prefix, sixrd_prefixlen,
                                                          &pd_prefix, &pd_prefixlen);
                                if (pd_prefixlen <= 64) {
                                        r = dhcp6_pd_prefix_set_add(&prefixes, &(const struct in_addr_prefix) {
                                                .family = AF_INET6,
                                                .prefixlen = pd_prefixlen,
                                                .address.in6 = pd_prefix,
                                        });
                                        if (r < 0)
                                                return r;
                                }
                        }
                }
        }

        if (ret_prefixes)
                *ret_prefixes = TAKE_PTR(prefixes);
        if (ret_reject)
                *ret_reject = TAKE_PTR(reject);
        return 0;
}

int dhcp6_pd_find_retaining_reject_uplink(Manager *manager, Link *exclude, const Route *route, Link **ret) {
        Link *other;

        assert(manager);
        assert(route);

        if (route->source != NETWORK_CONFIG_SOURCE_DHCP6 ||
            route->family != AF_INET6 ||
            route->nexthop.ifindex != 0 ||
            !route_type_is_reject(route->type) ||
            route->dst_prefixlen > 128)
                return -ENOENT;

        struct in_addr_prefix prefix = {
                .family = AF_INET6,
                .prefixlen = route->dst_prefixlen,
                .address.in6 = route->dst.in6,
        };

        HASHMAP_FOREACH(other, manager->links_by_index) {
                if (other == exclude)
                        continue;
                if (!dhcp6_pd_link_is_active_uplink(other))
                        continue;
                if (other->network->dhcp6_pd_prefix_route_type != route->type ||
                    link_get_dhcp6_route_table(other) != route->table)
                        continue;
                if (!dhcp6_pd_prefix_set_contains(other->dhcp6_pd_prefixes, &prefix))
                        continue;

                if (ret)
                        *ret = other;
                return 0;
        }

        return -ENOENT;
}

int dhcp6_pd_requeue_reject_route(Link *uplink, const Route *route) {
        union in_addr_union server_address;
        usec_t lifetime_valid_usec;
        int r;

        assert(uplink);
        assert(route);

        if (!uplink->network || !uplink->dhcp6_lease)
                return 0;

        r = sd_dhcp6_lease_get_server_address(uplink->dhcp6_lease, &server_address.in6);
        if (r < 0)
                return r;

        lifetime_valid_usec = route->lifetime_usec;
        FOREACH_DHCP6_PD_PREFIX(uplink->dhcp6_lease) {
                struct in6_addr pd_prefix;
                uint8_t pd_prefix_len;

                if (sd_dhcp6_lease_get_pd_prefix(uplink->dhcp6_lease, &pd_prefix, &pd_prefix_len) < 0)
                        continue;
                if (pd_prefix_len != route->dst_prefixlen)
                        continue;
                (void) in6_addr_mask(&pd_prefix, pd_prefix_len);
                if (!in6_addr_equal(&pd_prefix, &route->dst.in6))
                        continue;

                (void) sd_dhcp6_lease_get_pd_lifetime_timestamp(
                                uplink->dhcp6_lease, CLOCK_BOOTTIME,
                                /* ret_lifetime_preferred= */ NULL, &lifetime_valid_usec);
                break;
        }

        return dhcp6_request_unreachable_route(uplink, &route->dst.in6, route->dst_prefixlen,
                                               lifetime_valid_usec, &server_address);
}

bool manager_has_other_dhcp6_pd_uplink(Manager *manager, Link *exclude) {
        Link *other;

        assert(manager);

        HASHMAP_FOREACH(other, manager->links_by_index) {
                if (other == exclude)
                        continue;
                if (dhcp6_pd_link_is_active_uplink(other))
                        return true;
        }

        return false;
}

DEFINE_PRIVATE_HASH_OPS_WITH_KEY_DESTRUCTOR(
                request_pointer_hash_ops,
                Request,
                trivial_hash_func,
                trivial_compare_func,
                request_unref);

DEFINE_PRIVATE_HASH_OPS_WITH_KEY_DESTRUCTOR(
                route_pointer_hash_ops,
                Route,
                trivial_hash_func,
                trivial_compare_func,
                route_unref);

DEFINE_PRIVATE_HASH_OPS_WITH_KEY_DESTRUCTOR(
                address_pointer_hash_ops,
                Address,
                trivial_hash_func,
                trivial_compare_func,
                address_unref);

typedef struct DHCP6PDPrefixDrop {
        Manager *manager;
        Link *uplink;

        Set *target_prefixes;
        Set *previous_prefixes;
        Set *keep_prefixes;
        Set *retained_prefixes;
        Set *retained_reject;
        bool prefixlens[65];
        bool keep_prefixlens[65];
        bool retained_prefixlens[65];

        Set *requests;
        Set *routes;
        Set *addresses;

        Set *dhcp6_links;
        Set *touched_links;
        Set *radv_links;
        Set *nft_ifindex_links;
        Set *remaining_active_links;
} DHCP6PDPrefixDrop;

static void dhcp6_pd_prefix_drop_done(DHCP6PDPrefixDrop *d) {
        if (!d)
                return;

        d->remaining_active_links = set_free(d->remaining_active_links);
        d->nft_ifindex_links = set_free(d->nft_ifindex_links);
        d->radv_links = set_free(d->radv_links);
        d->touched_links = set_free(d->touched_links);
        d->dhcp6_links = set_free(d->dhcp6_links);
        d->addresses = set_free(d->addresses);
        d->routes = set_free(d->routes);
        d->requests = set_free(d->requests);
        d->target_prefixes = set_free(d->target_prefixes);
}

static bool dhcp6_pd_route_is_reject_for_prefixes(Set *prefixes, const Route *route) {
        assert(route);

        if (route->source != NETWORK_CONFIG_SOURCE_DHCP6 ||
            route->family != AF_INET6 ||
            route->nexthop.ifindex != 0 || /* IPv6 unreachable has 0 ifindex. */
            !route_type_is_reject(route->type))
                return false;

        return dhcp6_pd_prefix_set_contains(prefixes, &(struct in_addr_prefix) {
                .family = AF_INET6,
                .prefixlen = route->dst_prefixlen,
                .address.in6 = route->dst.in6,
        });
}

static bool dhcp6_pd_prefix_object_is_dropped(
                const DHCP6PDPrefixDrop *d,
                Link *link,
                const struct in6_addr *address) {

        assert(d);
        assert(link);
        assert(address);

        if (!dhcp6_pd_prefix_set_covers(d->previous_prefixes, d->prefixlens, address))
                return false;

        if (dhcp6_pd_prefix_set_covers(d->keep_prefixes, d->keep_prefixlens, address))
                return false;

        /* A link explicitly bound to the uplink that lost the prefix must not keep an old object
         * merely because another uplink delegates an overlapping prefix. When the uplink is selected
         * automatically, preserve objects covered by another active uplink's retained prefix. */
        if (dhcp_pd_is_uplink(link, d->uplink, /* accept_auto= */ false))
                return true;

        return !dhcp6_pd_prefix_set_covers(d->retained_prefixes, d->retained_prefixlens, address);
}

static bool dhcp6_pd_link_is_affected(const DHCP6PDPrefixDrop *d, Link *link) {
        assert(d);
        assert(d->uplink);
        assert(link);

        return dhcp_pd_is_uplink(link, d->uplink, /* accept_auto= */ true);
}

static void dhcp6_pd_prefix_drop_mark_radv_link(DHCP6PDPrefixDrop *d, Link *link) {
        assert(d);
        assert(link);

        if (link == d->uplink || !link->network || !link->network->dhcp_pd_announce || !link->radv)
                return;

        assert_se(set_put(d->radv_links, link) >= 0);
}

static int dhcp6_pd_prefix_drop_touch_link(DHCP6PDPrefixDrop *d, Link *link) {
        assert(d);
        assert(link);

        return set_ensure_put(&d->touched_links, /* hash_ops= */ NULL, link);
}

static void dhcp6_pd_route_remove_nft_set_element(const Route *route, Link *link, bool only_ifindex) {
        int r;

        assert(link);
        assert(link->manager);
        assert(link->network);

        if (!link->manager->nfnl || link->network->dhcp_pd_assign)
                return;

        NFTSetContext *nft_set_context = &link->network->dhcp_pd_nft_set_context;
        FOREACH_ARRAY(nft_set, nft_set_context->sets, nft_set_context->n_sets) {
                assert(nft_set);

                if (only_ifindex) {
                        if (nft_set->source != NFT_SET_SOURCE_IFINDEX)
                                continue;

                        uint32_t ifindex = link->ifindex;
                        r = nft_set_element_modify_any(link->manager->nfnl, /* add= */ false,
                                                       nft_set->nfproto, nft_set->table, nft_set->set,
                                                       &ifindex, sizeof(ifindex));
                        if (r < 0)
                                log_warning_errno(r, "Failed to delete NFT set entry: family %s, table %s, set %s, ifindex %i, ignoring: %m",
                                                  nfproto_to_string(nft_set->nfproto), nft_set->table, nft_set->set, link->ifindex);
                        else
                                log_debug("Deleted NFT set entry: family %s, table %s, set %s, ifindex %i",
                                          nfproto_to_string(nft_set->nfproto), nft_set->table, nft_set->set, link->ifindex);
                } else {
                        assert(route);

                        if (nft_set->source != NFT_SET_SOURCE_PREFIX)
                                continue;

                        r = nft_set_element_modify_iprange(link->manager->nfnl, /* add= */ false,
                                                           nft_set->nfproto, route->family, nft_set->table, nft_set->set,
                                                           &route->dst, route->dst_prefixlen);
                        if (r < 0)
                                log_warning_errno(r, "Failed to delete NFT set entry: family %s, table %s, set %s, IP prefix %s, ignoring: %m",
                                                  nfproto_to_string(nft_set->nfproto), nft_set->table, nft_set->set,
                                                  IN_ADDR_PREFIX_TO_STRING(route->family, &route->dst, route->dst_prefixlen));
                        else
                                log_debug("Deleted NFT set entry: family %s, table %s, set %s, IP prefix %s",
                                          nfproto_to_string(nft_set->nfproto), nft_set->table, nft_set->set,
                                          IN_ADDR_PREFIX_TO_STRING(route->family, &route->dst, route->dst_prefixlen));
                }
        }
}

static int dhcp6_pd_prefix_drop_stage_request(DHCP6PDPrefixDrop *d, Request *req) {
        int r;

        assert(d);
        assert(req);

        if (req->type == REQUEST_TYPE_ROUTE) {
                Route *route = ASSERT_PTR(req->userdata);
                Link *link = req->link;

                if (dhcp6_pd_route_is_reject_for_prefixes(d->target_prefixes, route) &&
                    !dhcp6_pd_reject_route_set_contains(d->retained_reject, route)) {
                        r = set_ensure_consume(&d->requests, &request_pointer_hash_ops, request_ref(req));
                        if (r < 0)
                                return r;

                        if (link && link != d->uplink && req->counter == &link->dhcp6_messages) {
                                r = set_ensure_put(&d->dhcp6_links, /* hash_ops= */ NULL, link);
                                if (r < 0)
                                        return r;
                        }

                        return 1;
                }

                if (link &&
                    route->source == NETWORK_CONFIG_SOURCE_DHCP_PD &&
                    route->family == AF_INET6 &&
                    route->dst_prefixlen == 64 &&
                    dhcp6_pd_link_is_affected(d, link) &&
                    dhcp6_pd_prefix_object_is_dropped(d, link, &route->dst.in6)) {
                        r = set_ensure_consume(&d->requests, &request_pointer_hash_ops, request_ref(req));
                        if (r < 0)
                                return r;

                        r = dhcp6_pd_prefix_drop_touch_link(d, link);
                        if (r < 0)
                                return r;

                        return 1;
                }
        } else if (req->type == REQUEST_TYPE_ADDRESS) {
                Address *address = ASSERT_PTR(req->userdata);
                Link *link = req->link;

                if (link &&
                    address->source == NETWORK_CONFIG_SOURCE_DHCP_PD &&
                    address->family == AF_INET6 &&
                    dhcp6_pd_link_is_affected(d, link) &&
                    dhcp6_pd_prefix_object_is_dropped(d, link, &address->in_addr.in6)) {
                        r = set_ensure_consume(&d->requests, &request_pointer_hash_ops, request_ref(req));
                        if (r < 0)
                                return r;

                        r = dhcp6_pd_prefix_drop_touch_link(d, link);
                        if (r < 0)
                                return r;

                        return 1;
                }
        }

        return 0;
}

static int dhcp6_pd_prefix_drop_stage_requests(DHCP6PDPrefixDrop *d) {
        Request *req;
        int r;

        assert(d);

        ORDERED_SET_FOREACH(req, d->manager->request_queue) {
                r = dhcp6_pd_prefix_drop_stage_request(d, req);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int dhcp6_pd_prefix_drop_stage_routes(DHCP6PDPrefixDrop *d) {
        Route *route;
        int r;

        assert(d);

        SET_FOREACH(route, d->manager->routes) {
                if (dhcp6_pd_route_is_reject_for_prefixes(d->target_prefixes, route) &&
                    !dhcp6_pd_reject_route_set_contains(d->retained_reject, route)) {
                        Request *req = NULL;

                        if (route_get_request(d->manager, route, &req) >= 0 &&
                            ((Route*) ASSERT_PTR(req->userdata))->source != NETWORK_CONFIG_SOURCE_DHCP6)
                                continue;

                        r = set_ensure_consume(&d->routes, &route_pointer_hash_ops, route_ref(route));
                        if (r < 0)
                                return r;

                        continue;
                }

                if (route->source != NETWORK_CONFIG_SOURCE_DHCP_PD ||
                    route->family != AF_INET6 ||
                    route->dst_prefixlen != 64)
                        continue;

                Link *link;
                if (link_get_by_index(d->manager, route->nexthop.ifindex, &link) < 0)
                        continue;
                if (link->state == LINK_STATE_LINGER || !dhcp6_pd_link_is_affected(d, link))
                        continue;
                if (!dhcp6_pd_prefix_object_is_dropped(d, link, &route->dst.in6))
                        continue;

                Request *req = NULL;
                if (route_get_request(d->manager, route, &req) >= 0 &&
                    ((Route*) ASSERT_PTR(req->userdata))->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                        continue;

                r = set_ensure_consume(&d->routes, &route_pointer_hash_ops, route_ref(route));
                if (r < 0)
                        return r;

                r = dhcp6_pd_prefix_drop_touch_link(d, link);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int dhcp6_pd_prefix_drop_stage_addresses(DHCP6PDPrefixDrop *d) {
        Link *link;
        int r;

        assert(d);

        HASHMAP_FOREACH(link, d->manager->links_by_index) {
                if (link->state == LINK_STATE_LINGER || !dhcp6_pd_link_is_affected(d, link))
                        continue;

                Address *address;
                SET_FOREACH(address, link->addresses) {
                        if (address->source != NETWORK_CONFIG_SOURCE_DHCP_PD || address->family != AF_INET6)
                                continue;
                        if (!dhcp6_pd_prefix_object_is_dropped(d, link, &address->in_addr.in6))
                                continue;

                        Request *req = NULL;
                        if (address_get_request(link, address, &req) >= 0 &&
                            ((Address*) ASSERT_PTR(req->userdata))->source != NETWORK_CONFIG_SOURCE_DHCP_PD)
                                continue;

                        r = set_ensure_consume(&d->addresses, &address_pointer_hash_ops, address_ref(address));
                        if (r < 0)
                                return r;

                        r = dhcp6_pd_prefix_drop_touch_link(d, link);
                        if (r < 0)
                                return r;
                }
        }

        return 0;
}

static int dhcp6_pd_prefix_drop_remove_existing_routes(DHCP6PDPrefixDrop *d) {
        Route *route;
        int ret = 0;

        assert(d);

        SET_FOREACH(route, d->routes) {
                if (route->source == NETWORK_CONFIG_SOURCE_DHCP_PD) {
                        Link *link;

                        if (link_get_by_index(d->manager, route->nexthop.ifindex, &link) >= 0 && link->network) {
                                if (dhcp_pd_withdraw_prefix(
                                                link, &route->dst.in6, route->lifetime_usec,
                                                /* deprecate= */ link != d->uplink && link->network->dhcp_pd_announce))
                                        dhcp6_pd_prefix_drop_mark_radv_link(d, link);
                                link_remove_dhcp_pd_subnet_prefix(link, &route->dst.in6);
                                dhcp6_pd_route_remove_nft_set_element(route, link, /* only_ifindex= */ false);
                                assert_se(set_put(d->nft_ifindex_links, link) >= 0);
                        }
                }

                RET_GATHER(ret, route_remove_and_cancel(route, d->manager));
        }

        return ret;
}

static int dhcp6_pd_prefix_drop_remove_existing_addresses(DHCP6PDPrefixDrop *d) {
        Address *address;
        int ret = 0;

        assert(d);

        SET_FOREACH(address, d->addresses) {
                Link *link = ASSERT_PTR(address->link);

                if (link->network) {
                        struct in6_addr subnet_prefix = address->in_addr.in6;

                        (void) in6_addr_mask(&subnet_prefix, 64);
                        if (dhcp_pd_withdraw_prefix(
                                        link, &subnet_prefix, address->lifetime_valid_usec,
                                        /* deprecate= */ link != d->uplink && link->network->dhcp_pd_announce))
                                dhcp6_pd_prefix_drop_mark_radv_link(d, link);
                        link_remove_dhcp_pd_subnet_prefix(link, &subnet_prefix);
                }

                RET_GATHER(ret, address_remove_and_cancel(address, link));
        }

        return ret;
}

static int dhcp6_pd_prefix_drop_remove_requests(DHCP6PDPrefixDrop *d) {
        Request *req;
        int ret = 0;

        assert(d);

        SET_FOREACH(req, d->requests) {
                if (!req->manager)
                        continue; /* Already cancelled while an existing object was removed. */

                bool waiting = req->waiting_reply;
                Link *link = req->link;

                if (req->type == REQUEST_TYPE_ROUTE) {
                        Route *route = ASSERT_PTR(req->userdata);
                        Route *existing = NULL;

                        if (route->source == NETWORK_CONFIG_SOURCE_DHCP_PD && link && link->network) {
                                if (dhcp_pd_withdraw_prefix(
                                                link, &route->dst.in6, route->lifetime_usec,
                                                /* deprecate= */ link != d->uplink && link->network->dhcp_pd_announce))
                                        dhcp6_pd_prefix_drop_mark_radv_link(d, link);
                                link_remove_dhcp_pd_subnet_prefix(link, &route->dst.in6);
                        }

                        request_detach(req);

                        if (route_get(d->manager, route, &existing) >= 0)
                                route_cancel_requesting(existing);
                        else if (waiting && (route->nexthop.ifindex == 0 || !link || link->state != LINK_STATE_LINGER))
                                RET_GATHER(ret, route_remove(route, d->manager));
                } else if (req->type == REQUEST_TYPE_ADDRESS) {
                        Address *address = ASSERT_PTR(req->userdata);
                        Address *existing = NULL;

                        if (link && link->network) {
                                struct in6_addr subnet_prefix = address->in_addr.in6;

                                (void) in6_addr_mask(&subnet_prefix, 64);
                                if (dhcp_pd_withdraw_prefix(
                                                link, &subnet_prefix, address->lifetime_valid_usec,
                                                /* deprecate= */ link != d->uplink && link->network->dhcp_pd_announce))
                                        dhcp6_pd_prefix_drop_mark_radv_link(d, link);
                                link_remove_dhcp_pd_subnet_prefix(link, &subnet_prefix);
                        }

                        request_detach(req);

                        if (link && address_get(link, address, &existing) >= 0)
                                address_cancel_requesting(existing);
                        else if (waiting && link && link->state != LINK_STATE_LINGER)
                                RET_GATHER(ret, address_remove(address, link));
                }
        }

        return ret;
}

static int dhcp6_pd_drop_prefixes(
                Manager *manager,
                Link *uplink,
                Set *prefixes,
                Set *keep_prefixes,
                Set **ret_radv_links) {

        _cleanup_set_free_ Set *retained_prefixes = NULL, *retained_reject = NULL;
        _cleanup_(dhcp6_pd_prefix_drop_done) DHCP6PDPrefixDrop d = {
                .manager = manager,
                .uplink = uplink,
        };
        struct in_addr_prefix *prefix;
        int ret = 0, r;

        assert(manager);
        assert(uplink);

        if (!prefixes || set_isempty(prefixes))
                return 0;

        r = dhcp6_pd_get_retained_prefixes(manager, uplink, &retained_prefixes, &retained_reject);
        if (r < 0)
                return r;

        bool lost_subnets = false;
        SET_FOREACH(prefix, prefixes) {
                if (dhcp6_pd_prefix_set_contains(keep_prefixes, prefix))
                        continue;

                if (prefix->prefixlen <= 64) {
                        d.prefixlens[prefix->prefixlen] = true;
                        lost_subnets = true;
                }

                r = dhcp6_pd_prefix_set_add(&d.target_prefixes, prefix);
                if (r < 0)
                        return r;
        }

        if (!lost_subnets && set_isempty(d.target_prefixes))
                return 0;

        d.previous_prefixes = prefixes;
        d.keep_prefixes = keep_prefixes;
        d.retained_prefixes = retained_prefixes;
        d.retained_reject = retained_reject;
        SET_FOREACH(prefix, keep_prefixes)
                if (prefix->prefixlen <= 64)
                        d.keep_prefixlens[prefix->prefixlen] = true;
        SET_FOREACH(prefix, retained_prefixes)
                if (prefix->prefixlen <= 64)
                        d.retained_prefixlens[prefix->prefixlen] = true;

        r = dhcp6_pd_prefix_drop_stage_requests(&d);
        if (r < 0)
                return r;
        r = dhcp6_pd_prefix_drop_stage_routes(&d);
        if (r < 0)
                return r;
        if (lost_subnets) {
                r = dhcp6_pd_prefix_drop_stage_addresses(&d);
                if (r < 0)
                        return r;
        }

        if (!set_isempty(d.touched_links)) {
                size_t n = set_size(d.touched_links);

                r = set_ensure_allocated(&d.remaining_active_links, /* hash_ops= */ NULL);
                if (r < 0)
                        return r;
                r = set_reserve(d.remaining_active_links, n);
                if (r < 0)
                        return r;

                r = set_ensure_allocated(&d.radv_links, /* hash_ops= */ NULL);
                if (r < 0)
                        return r;
                r = set_reserve(d.radv_links, n);
                if (r < 0)
                        return r;

                r = set_ensure_allocated(&d.nft_ifindex_links, /* hash_ops= */ NULL);
                if (r < 0)
                        return r;
                r = set_reserve(d.nft_ifindex_links, n);
                if (r < 0)
                        return r;
        }

        /* No operation below may allocate bookkeeping state that could fail halfway through. */
        RET_GATHER(ret, dhcp6_pd_prefix_drop_remove_existing_routes(&d));
        RET_GATHER(ret, dhcp6_pd_prefix_drop_remove_existing_addresses(&d));
        RET_GATHER(ret, dhcp6_pd_prefix_drop_remove_requests(&d));

        /* Drop the final references to staged requests so their message counters are decremented
         * before readiness is evaluated. */
        d.requests = set_free(d.requests);

        if (!set_isempty(d.touched_links)) {
                Route *route;

                SET_FOREACH(route, manager->routes) {
                        Link *owner;

                        if (route->source != NETWORK_CONFIG_SOURCE_DHCP_PD ||
                            route->family != AF_INET6 ||
                            route->dst_prefixlen != 64 ||
                            !route_exists(route))
                                continue;
                        if (link_get_by_index(manager, route->nexthop.ifindex, &owner) < 0)
                                continue;
                        if (!set_contains(d.touched_links, owner))
                                continue;

                        assert_se(set_put(d.remaining_active_links, owner) >= 0);
                }
        }

        Link *link;
        SET_FOREACH(link, d.touched_links) {
                if (!link->network || IN_SET(link->state, LINK_STATE_FAILED, LINK_STATE_LINGER)) {
                        link->dhcp_pd_configured = false;
                        continue;
                }

                bool active = false;
                if (link->network->dhcp_pd_assign) {
                        Address *address;

                        SET_FOREACH(address, link->addresses)
                                if (address->source == NETWORK_CONFIG_SOURCE_DHCP_PD && address_exists(address)) {
                                        active = true;
                                        break;
                                }
                } else
                        active = set_contains(d.remaining_active_links, link);

                if (!active) {
                        link->dhcp_pd_configured = false;

                        if (set_contains(d.nft_ifindex_links, link))
                                dhcp6_pd_route_remove_nft_set_element(/* route= */ NULL, link, /* only_ifindex= */ true);

                        if (set_isempty(keep_prefixes) &&
                            !link->network->dhcp_pd_uplink_name &&
                            link->network->dhcp_pd_uplink_index == 0) {
                                r = dhcp_request_prefix_delegation(link);
                                if (r < 0)
                                        link_enter_failed(link);
                        }
                } else if (link->dhcp_pd_messages == 0) {
                        link->dhcp_pd_configured = false;
                        if (dhcp_pd_check_ready(link) < 0)
                                link_enter_failed(link);
                }
        }

        SET_FOREACH(link, d.dhcp6_links) {
                if (!link->network || !link->dhcp6_lease || IN_SET(link->state, LINK_STATE_FAILED, LINK_STATE_LINGER)) {
                        if (!link->network || !link->dhcp6_lease)
                                link->dhcp6_configured = false;
                        continue;
                }

                if (link->dhcp6_messages == 0 && !link->dhcp6_configured && dhcp6_check_ready(link) < 0)
                        link_enter_failed(link);
        }

        if (ret_radv_links)
                *ret_radv_links = TAKE_PTR(d.radv_links);
        else
                SET_FOREACH(link, d.radv_links)
                        if (sd_radv_is_running(link->radv)) {
                                r = sd_radv_send(link->radv);
                                if (r < 0)
                                        log_link_warning_errno(link, r, "Failed to announce deprecated prefixes, ignoring: %m");
                        }

        return ret;
}

int dhcp6_pd_prefix_lost(Link *uplink) {
        _cleanup_set_free_ Set *prefixes = NULL;
        int r;

        assert(uplink);
        assert(uplink->manager);

        r = link_add_dhcp6_pd_prefixes_to_set(uplink, &prefixes);
        if (r < 0)
                return r;

        /* Clear uplink->dhcp6_pd_prefixes before dropping so dhcp6_pd_uplink_is_ready(uplink) returns
         * false if an :auto downstream link fails over to another uplink during cleanup. */
        uplink->dhcp6_pd_prefixes = set_free(uplink->dhcp6_pd_prefixes);

        r = dhcp6_pd_drop_prefixes(uplink->manager, uplink, prefixes, /* keep_prefixes= */ NULL, /* ret_radv_links= */ NULL);
        if (r < 0) {
                /* Remember the full set of prefixes, including those that only existed in the lease,
                 * so that a later retry does not depend on the lease staying around. */
                set_free_and_replace(uplink->dhcp6_pd_prefixes, prefixes);
                return r;
        }

        return 0;
}

void dhcp_pd_drop_link(Link *link) {
        struct in6_addr *prefix;
        Link *l;
        int r;

        assert(link);
        assert(link->manager);

        HASHMAP_FOREACH_KEY(l, prefix, link->manager->links_by_dhcp_pd_subnet_prefix)
                if (l == link) {
                        hashmap_remove(link->manager->links_by_dhcp_pd_subnet_prefix, prefix);
                        free(prefix);
                }

        if (link->dhcp6_client) {
                (void) sd_dhcp6_client_set_callback(link->dhcp6_client, /* cb= */ NULL, /* userdata= */ NULL);
                (void) sd_dhcp6_client_stop(link->dhcp6_client);
        }

        if (sd_dhcp6_lease_has_pd_prefix(link->dhcp6_lease) || !set_isempty(link->dhcp6_pd_prefixes)) {
                r = dhcp6_pd_prefix_lost(link);
                if (r < 0)
                        log_link_warning_errno(link, r, "Failed to drop DHCPv6 delegated prefixes, ignoring: %m");
        }
        link->dhcp6_lease = sd_dhcp6_lease_unref(link->dhcp6_lease);

        if (sd_dhcp_lease_has_6rd(link->dhcp_lease)) {
                dhcp4_pd_prefix_lost(link);
                if (IN_SET(link->state, LINK_STATE_FAILED, LINK_STATE_LINGER))
                        link->dhcp_lease = sd_dhcp_lease_unref(link->dhcp_lease);
        }
}

static int dhcp4_unreachable_route_handler(sd_netlink *rtnl, sd_netlink_message *m, Request *req, Link *link, Route *route) {
        int r;

        assert(req);
        assert(link);
        assert(route);

        r = route_configure_handler_internal(m, req, route);
        if (r <= 0)
                return r;

        r = dhcp4_check_ready(link);
        if (r < 0)
                link_enter_failed(link);

        return 1;
}

static int dhcp6_unreachable_route_handler(sd_netlink *rtnl, sd_netlink_message *m, Request *req, Link *link, Route *route) {
        int r;

        assert(req);
        assert(link);
        assert(route);

        r = route_configure_handler_internal(m, req, route);
        if (r <= 0)
                return r;

        r = dhcp6_check_ready(link);
        if (r < 0)
                link_enter_failed(link);

        return 1;
}

static int dhcp_request_unreachable_route(
                Link *link,
                const struct in6_addr *addr,
                uint8_t prefixlen,
                usec_t lifetime_usec,
                NetworkConfigSource source,
                const union in_addr_union *server_address,
                uint8_t type, /* RTN_* */
                unsigned *counter,
                route_netlink_handler_t callback,
                bool *configured) {

        _cleanup_(route_unrefp) Route *route = NULL;
        Route *existing;
        int r;

        assert(link);
        assert(link->manager);
        assert(addr);
        assert(IN_SET(source, NETWORK_CONFIG_SOURCE_DHCP4, NETWORK_CONFIG_SOURCE_DHCP6));
        assert(server_address);
        assert(type == RTN_UNSPEC || route_type_is_reject(type));
        assert(counter);
        assert(callback);
        assert(configured);

        if (type == RTN_UNSPEC)
                return 0; /* Disabled. */

        if (prefixlen >= 64) {
                log_link_debug(link, "Not adding a blocking route for DHCP delegated prefix %s since the prefix has length >= 64.",
                               IN6_ADDR_PREFIX_TO_STRING(addr, prefixlen));
                return 0;
        }

        r = route_new(&route);
        if (r < 0)
                return log_oom();

        route->source = source;
        route->provider = *server_address;
        route->family = AF_INET6;
        route->dst.in6 = *addr;
        route->dst_prefixlen = prefixlen;
        route->type = type;
        route->protocol = RTPROT_DHCP;
        route->priority = IP6_RT_PRIO_USER;
        route->lifetime_usec = lifetime_usec;
        if (source == NETWORK_CONFIG_SOURCE_DHCP6 && !route->table_set)
                route->table = link_get_dhcp6_route_table(link);

        r = route_adjust_nexthops(route, link);
        if (r < 0)
                return r;

        if (route_get(link->manager, route, &existing) < 0 ||
            !route_exists(existing) ||
            existing->type != route->type)
                *configured = false;
        else
                route_unmark(existing);

        r = link_request_route(link, route, counter, callback);
        if (r < 0)
                return log_link_error_errno(link, r, "Failed to request unreachable route for DHCP delegated prefix %s: %m",
                                            IN6_ADDR_PREFIX_TO_STRING(addr, prefixlen));

        return 0;
}

static int dhcp4_request_unreachable_route(
                Link *link,
                const struct in6_addr *addr,
                uint8_t prefixlen,
                usec_t lifetime_usec,
                const union in_addr_union *server_address) {

        assert(link);
        assert(link->network);

        return dhcp_request_unreachable_route(link, addr, prefixlen, lifetime_usec,
                                              NETWORK_CONFIG_SOURCE_DHCP4, server_address,
                                              link->network->dhcp_6rd_prefix_route_type,
                                              &link->dhcp4_messages, dhcp4_unreachable_route_handler,
                                              &link->dhcp4_configured);
}

static int dhcp6_request_unreachable_route(
                Link *link,
                const struct in6_addr *addr,
                uint8_t prefixlen,
                usec_t lifetime_usec,
                const union in_addr_union *server_address) {

        assert(link);
        assert(link->network);

        return dhcp_request_unreachable_route(link, addr, prefixlen, lifetime_usec,
                                              NETWORK_CONFIG_SOURCE_DHCP6, server_address,
                                              link->network->dhcp6_pd_prefix_route_type,
                                              &link->dhcp6_messages, dhcp6_unreachable_route_handler,
                                              &link->dhcp6_configured);
}

static void dhcp_pd_prefix_log(Link *link, Set *known_prefixes, const struct in_addr_prefix *prefix) {
        assert(link);
        assert(prefix);

        int log_level = set_contains(known_prefixes, prefix) ? LOG_DEBUG :
                        prefix->prefixlen > 64 || prefix->prefixlen < 48 ? LOG_WARNING : LOG_INFO;
        log_link_full(link,
                      log_level,
                      "DHCP: received delegated prefix %s%s",
                      IN6_ADDR_PREFIX_TO_STRING(&prefix->address.in6, prefix->prefixlen),
                      prefix->prefixlen > 64 ? " with prefix length > 64, ignoring." :
                      prefix->prefixlen < 48 ? " with prefix length < 48, looks unusual.": "");
}

static int dhcp_pd_prefix_add(Link *link, const struct in6_addr *prefix, uint8_t prefixlen) {
        struct in_addr_prefix *p;
        int r;

        assert(link);
        assert(prefix);

        p = new(struct in_addr_prefix, 1);
        if (!p)
                return log_oom();

        *p = (struct in_addr_prefix) {
                .family = AF_INET6,
                .prefixlen = prefixlen,
                .address.in6 = *prefix,
        };

        dhcp_pd_prefix_log(link, link->dhcp_pd_prefixes, p);

        /* Store PD prefix even if prefixlen > 64, not to make logged at warning level so frequently. */
        r = set_ensure_consume(&link->dhcp_pd_prefixes, &in_addr_prefix_hash_ops_free, p);
        if (r < 0)
                return log_link_error_errno(link, r, "Failed to store DHCP delegated prefix %s: %m",
                                            IN6_ADDR_PREFIX_TO_STRING(prefix, prefixlen));
        return 0;
}

static int dhcp4_pd_request_default_gateway_on_6rd_tunnel(Link *link, const struct in_addr *br_address, usec_t lifetime_usec) {
        _cleanup_(route_unrefp) Route *route = NULL;
        Route *existing;
        int r;

        assert(link);
        assert(link->manager);
        assert(br_address);

        r = route_new(&route);
        if (r < 0)
                return log_link_debug_errno(link, r, "Failed to allocate default gateway for DHCP delegated prefix: %m");

        route->source = NETWORK_CONFIG_SOURCE_DHCP_PD;
        route->family = AF_INET6;
        route->nexthop.family = AF_INET6;
        route->nexthop.gw.in6.s6_addr32[3] = br_address->s_addr;
        route->scope = RT_SCOPE_UNIVERSE;
        route->protocol = RTPROT_DHCP;
        route->priority = IP6_RT_PRIO_USER;
        route->lifetime_usec = lifetime_usec;

        r = route_adjust_nexthops(route, link);
        if (r < 0)
                return r;

        if (route_get(link->manager, route, &existing) < 0) /* This is a new route. */
                link->dhcp_pd_configured = false;
        else
                route_unmark(existing);

        r = link_request_route(link, route, &link->dhcp_pd_messages, dhcp_pd_route_handler);
        if (r < 0)
                return log_link_debug_errno(link, r, "Failed to request default gateway for DHCP delegated prefix: %m");

        return 0;
}

static void dhcp4_calculate_pd_prefix(
                const struct in_addr *ipv4address,
                uint8_t ipv4masklen,
                const struct in6_addr *sixrd_prefix,
                uint8_t sixrd_prefixlen,
                struct in6_addr *ret_pd_prefix,
                uint8_t *ret_pd_prefixlen) {

        struct in6_addr pd_prefix;

        assert(ipv4address);
        assert(ipv4masklen <= 32);
        assert(sixrd_prefix);
        assert(32 - ipv4masklen + sixrd_prefixlen <= 128);
        assert(ret_pd_prefix);

        pd_prefix = *sixrd_prefix;
        for (unsigned i = 0; i < (unsigned) (32 - ipv4masklen); i++)
                if (ipv4address->s_addr & htobe32(UINT32_C(1) << (32 - ipv4masklen - i - 1)))
                        pd_prefix.s6_addr[(i + sixrd_prefixlen) / 8] |= 1 << (7 - (i + sixrd_prefixlen) % 8);

        *ret_pd_prefix = pd_prefix;
        if (ret_pd_prefixlen)
                *ret_pd_prefixlen = 32 - ipv4masklen + sixrd_prefixlen;
}

static int dhcp4_pd_assign_subnet_prefix(Link *link, Link *uplink) {
        uint8_t ipv4masklen, sixrd_prefixlen, pd_prefixlen;
        struct in6_addr sixrd_prefix, pd_prefix;
        const struct in_addr *br_addresses;
        struct in_addr ipv4address;
        usec_t lifetime_usec;
        int r;

        assert(link);
        assert(uplink);
        assert(uplink->manager);
        assert(uplink->dhcp_lease);

        r = sd_dhcp_lease_get_address(uplink->dhcp_lease, &ipv4address);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get DHCPv4 address: %m");

        r = sd_dhcp_lease_get_lifetime_timestamp(uplink->dhcp_lease, CLOCK_BOOTTIME, &lifetime_usec);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get lifetime of DHCPv4 lease: %m");

        r = sd_dhcp_lease_get_6rd(uplink->dhcp_lease, &ipv4masklen, &sixrd_prefixlen, &sixrd_prefix, &br_addresses, /* ret_n_br_addresses= */ NULL);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get DHCPv4 6rd option: %m");

        dhcp4_calculate_pd_prefix(&ipv4address, ipv4masklen, &sixrd_prefix, sixrd_prefixlen, &pd_prefix, &pd_prefixlen);

        if (pd_prefixlen > 64)
                return 0;

        r = dhcp_pd_prepare(link);
        if (r <= 0)
                return r;

        if (streq_ptr(uplink->dhcp4_6rd_tunnel_name, link->ifname)) {
                r = dhcp4_pd_request_default_gateway_on_6rd_tunnel(link, &br_addresses[0], lifetime_usec);
                if (r < 0)
                        return r;
        }

        r = dhcp_pd_assign_subnet_prefix(link, &pd_prefix, pd_prefixlen, lifetime_usec, lifetime_usec, /* is_uplink= */ false);
        if (r < 0)
                return r;

        return dhcp_pd_finalize(link);
}

static int dhcp4_pd_6rd_tunnel_create_handler(sd_netlink *rtnl, sd_netlink_message *m, Link *link) {
        int r;

        assert(m);
        assert(link);
        assert(link->manager);
        assert(link->dhcp4_6rd_tunnel_name);

        if (IN_SET(link->state, LINK_STATE_FAILED, LINK_STATE_LINGER))
                return 0;

        r = sd_netlink_message_get_errno(m);
        if (r < 0) {
                log_link_message_warning_errno(link, m, r, "Failed to create tunnel device for DHCPv4 6rd");
                link_enter_failed(link);
                return 0;
        }

        return 0;
}

int dhcp4_pd_prefix_acquired(Link *uplink) {
        uint8_t ipv4masklen, sixrd_prefixlen, pd_prefixlen;
        struct in6_addr sixrd_prefix, pd_prefix;
        struct in_addr ipv4address;
        union in_addr_union server_address;
        const struct in_addr *br_addresses;
        usec_t lifetime_usec;
        Link *link;
        int r;

        assert(uplink);
        assert(uplink->manager);
        assert(uplink->dhcp_lease);

        r = sd_dhcp_lease_get_address(uplink->dhcp_lease, &ipv4address);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get DHCPv4 address: %m");

        r = sd_dhcp_lease_get_lifetime_timestamp(uplink->dhcp_lease, CLOCK_BOOTTIME, &lifetime_usec);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get lifetime of DHCPv4 lease: %m");

        r = sd_dhcp_lease_get_server_identifier(uplink->dhcp_lease, &server_address.in);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get server address of DHCPv4 lease: %m");

        r = sd_dhcp_lease_get_6rd(uplink->dhcp_lease, &ipv4masklen, &sixrd_prefixlen, &sixrd_prefix, &br_addresses, /* ret_n_br_addresses= */ NULL);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get DHCPv4 6rd option: %m");

        if (DEBUG_LOGGING)
                log_link_debug(uplink, "DHCPv4: 6rd option is acquired: IPv4_masklen=%u, 6rd_prefix=%s, br_address="IPV4_ADDRESS_FMT_STR,
                               ipv4masklen,
                               IN6_ADDR_PREFIX_TO_STRING(&sixrd_prefix, sixrd_prefixlen),
                               IPV4_ADDRESS_FMT_VAL(*br_addresses));

        /* Calculate PD prefix */
        dhcp4_calculate_pd_prefix(&ipv4address, ipv4masklen, &sixrd_prefix, sixrd_prefixlen, &pd_prefix, &pd_prefixlen);

        /* Register and log PD prefix */
        r = dhcp_pd_prefix_add(uplink, &pd_prefix, pd_prefixlen);
        if (r < 0)
                return r;

        /* Request unreachable route */
        dhcp_pd_mark_unreachable_route(uplink->manager, NETWORK_CONFIG_SOURCE_DHCP4);
        r = dhcp4_request_unreachable_route(uplink, &pd_prefix, pd_prefixlen, lifetime_usec, &server_address);
        if (r < 0)
                return r;
        (void) dhcp_pd_remove_unreachable_route(uplink->manager, NETWORK_CONFIG_SOURCE_DHCP4, /* only_marked= */ true);

        /* Create or update 6rd SIT tunnel device. */
        r = dhcp4_pd_create_6rd_tunnel(uplink, dhcp4_pd_6rd_tunnel_create_handler);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to create or update 6rd SIT tunnel: %m");

        /* Then, assign subnet prefixes to downstream interfaces. */
        HASHMAP_FOREACH(link, uplink->manager->links_by_index) {
                if (link->state == LINK_STATE_LINGER)
                        continue;
                if (!dhcp_pd_is_uplink(link, uplink, /* accept_auto= */ true))
                        continue;

                r = dhcp4_pd_assign_subnet_prefix(link, uplink);
                if (r < 0) {
                        /* When failed on the upstream interface (i.e., the case link == uplink),
                         * immediately abort the assignment of the prefixes. As, the all assigned
                         * prefixes will be dropped soon in link_enter_failed(), and it is meaningless
                         * to continue the assignment. */
                        if (link == uplink)
                                return r;

                        link_enter_failed(link);
                }
        }

        return 0;
}

static int dhcp6_pd_assign_subnet_prefixes(Link *link, Link *uplink) {
        int r;

        assert(link);
        assert(uplink);
        assert(uplink->dhcp6_lease);

        r = dhcp_pd_prepare(link);
        if (r <= 0)
                return r;

        FOREACH_DHCP6_PD_PREFIX(uplink->dhcp6_lease) {
                usec_t lifetime_preferred_usec, lifetime_valid_usec;
                struct in6_addr pd_prefix;
                uint8_t pd_prefix_len;

                r = sd_dhcp6_lease_get_pd_prefix(uplink->dhcp6_lease, &pd_prefix, &pd_prefix_len);
                if (r < 0)
                        return r;

                if (pd_prefix_len > 64)
                        continue;

                /* Mask prefix for safety. */
                r = in6_addr_mask(&pd_prefix, pd_prefix_len);
                if (r < 0)
                        return r;

                r = sd_dhcp6_lease_get_pd_lifetime_timestamp(uplink->dhcp6_lease, CLOCK_BOOTTIME,
                                                             &lifetime_preferred_usec, &lifetime_valid_usec);
                if (r < 0)
                        return r;

                r = dhcp_pd_assign_subnet_prefix(link, &pd_prefix, pd_prefix_len,
                                                 lifetime_preferred_usec, lifetime_valid_usec,
                                                 /* is_uplink= */ link == uplink);
                if (r < 0)
                        return r;
        }

        return dhcp_pd_finalize(link);
}

static bool dhcp6_pd_reject_route_is_outdated(
                Link *uplink,
                Set *retained_reject,
                bool has_other_pending_pd_uplink,
                const Route *route) {

        assert(uplink);
        assert(uplink->network);
        assert(route);

        if (route->source != NETWORK_CONFIG_SOURCE_DHCP6 ||
            route->family != AF_INET6 ||
            route->nexthop.ifindex != 0 || /* IPv6 unreachable has 0 ifindex. */
            !route_type_is_reject(route->type))
                return false;

        if (dhcp6_pd_reject_route_set_contains(retained_reject, route))
                return false;

        if (dhcp6_pd_route_is_reject_for_prefixes(uplink->dhcp6_pd_prefixes, route))
                return route->type != uplink->network->dhcp6_pd_prefix_route_type ||
                        route->table != link_get_dhcp6_route_table(uplink);

        /* Drop unowned reject routes (e.g. deserialized before a restart) only when no other
         * uplink is still pending or waiting to re-acquire its DHCPv6-PD lease. */
        return !has_other_pending_pd_uplink;
}

static int dhcp6_pd_drop_outdated_reject_routes(Link *uplink) {
        _cleanup_set_free_ Set *retained_reject = NULL, *routes = NULL, *requests = NULL, *dhcp6_links = NULL;
        bool has_other_pending_pd_uplink = false;
        Link *other;
        Route *route;
        Request *req;
        int r, ret = 0;

        assert(uplink);
        assert(uplink->manager);
        assert(uplink->network);

        /* Drop reject routes and pending reject route requests that do not match the current settings
         * of the uplink, e.g. when RouteTable= or UnassignedSubnetPolicy= is changed, and any unowned
         * DHCPv6 reject routes that no active or pending uplink retains. */

        r = dhcp6_pd_get_retained_prefixes(uplink->manager, uplink, /* ret_prefixes= */ NULL, &retained_reject);
        if (r < 0)
                return r;

        HASHMAP_FOREACH(other, uplink->manager->links_by_index) {
                if (other == uplink)
                        continue;
                if (other->state == LINK_STATE_PENDING ||
                    (dhcp6_pd_link_is_active_uplink(other) && set_isempty(other->dhcp6_pd_prefixes))) {
                        has_other_pending_pd_uplink = true;
                        break;
                }
        }

        ORDERED_SET_FOREACH(req, uplink->manager->request_queue) {
                if (req->type != REQUEST_TYPE_ROUTE)
                        continue;

                Route *req_route = ASSERT_PTR(req->userdata);
                if (!dhcp6_pd_reject_route_is_outdated(uplink, retained_reject, has_other_pending_pd_uplink, req_route))
                        continue;

                r = set_ensure_consume(&requests, &request_pointer_hash_ops, request_ref(req));
                if (r < 0)
                        return r;

                if (req->link && req->link != uplink && req->counter == &req->link->dhcp6_messages) {
                        r = set_ensure_put(&dhcp6_links, /* hash_ops= */ NULL, req->link);
                        if (r < 0)
                                return r;
                }
        }

        SET_FOREACH(route, uplink->manager->routes) {
                if (!dhcp6_pd_reject_route_is_outdated(uplink, retained_reject, has_other_pending_pd_uplink, route))
                        continue;

                Request *existing_req = NULL;
                if (route_get_request(uplink->manager, route, &existing_req) >= 0 &&
                    ((Route*) ASSERT_PTR(existing_req->userdata))->source != NETWORK_CONFIG_SOURCE_DHCP6)
                        continue;

                r = set_ensure_consume(&routes, &route_pointer_hash_ops, route_ref(route));
                if (r < 0)
                        return r;
        }

        SET_FOREACH(route, routes)
                RET_GATHER(ret, route_remove_and_cancel(route, uplink->manager));

        SET_FOREACH(req, requests) {
                if (!req->manager)
                        continue;

                bool waiting = req->waiting_reply;
                Route *req_route = ASSERT_PTR(req->userdata);
                Route *existing = NULL;

                request_detach(req);

                if (route_get(uplink->manager, req_route, &existing) >= 0)
                        route_cancel_requesting(existing);
                else if (waiting)
                        RET_GATHER(ret, route_remove(req_route, uplink->manager));
        }

        requests = set_free(requests);

        SET_FOREACH(other, dhcp6_links) {
                if (!other->network || !other->dhcp6_lease || IN_SET(other->state, LINK_STATE_FAILED, LINK_STATE_LINGER)) {
                        if (!other->network || !other->dhcp6_lease)
                                other->dhcp6_configured = false;
                        continue;
                }

                if (other->dhcp6_messages == 0 && !other->dhcp6_configured && dhcp6_check_ready(other) < 0)
                        link_enter_failed(other);
        }

        return ret;
}

int dhcp6_pd_prefix_acquired(Link *uplink) {
        _cleanup_set_free_ Set *current_prefixes = NULL, *radv_links = NULL;
        union in_addr_union server_address;
        Link *link;
        int r;

        assert(uplink);
        assert(uplink->dhcp6_lease);
        assert(uplink->manager);

        if (!uplink->network || !uplink->network->dhcp6_use_pd_prefix)
                return 0;

        r = sd_dhcp6_lease_get_server_address(uplink->dhcp6_lease, &server_address.in6);
        if (r < 0)
                return log_link_warning_errno(uplink, r, "Failed to get server address of DHCPv6 lease: %m");

        /* First, collect and log acquired prefixes. */
        FOREACH_DHCP6_PD_PREFIX(uplink->dhcp6_lease) {
                struct in6_addr pd_prefix;
                uint8_t pd_prefix_len;

                r = sd_dhcp6_lease_get_pd_prefix(uplink->dhcp6_lease, &pd_prefix, &pd_prefix_len);
                if (r < 0)
                        return r;

                /* Mask prefix for safety. */
                r = in6_addr_mask(&pd_prefix, pd_prefix_len);
                if (r < 0)
                        return log_link_error_errno(uplink, r, "Failed to mask DHCPv6 delegated prefix: %m");

                struct in_addr_prefix entry = {
                        .family = AF_INET6,
                        .prefixlen = pd_prefix_len,
                        .address.in6 = pd_prefix,
                };

                dhcp_pd_prefix_log(uplink, uplink->dhcp6_pd_prefixes, &entry);

                r = dhcp6_pd_prefix_set_add(&current_prefixes, &entry);
                if (r < 0)
                        return log_oom();
        }

        _cleanup_set_free_ Set *old_prefixes = TAKE_PTR(uplink->dhcp6_pd_prefixes);

        r = dhcp6_pd_drop_prefixes(uplink->manager, uplink, old_prefixes, current_prefixes, &radv_links);
        if (r < 0) {
                /* Keep the old prefixes tracked, so that a later lease stop or link removal path can
                 * retry dropping any prefix that could not be removed here. */
                uplink->dhcp6_pd_prefixes = TAKE_PTR(old_prefixes);
                return r;
        }

        uplink->dhcp6_pd_prefixes = TAKE_PTR(current_prefixes);

        /* Prune outdated reject routes and pending requests before queueing new ones, as IPv6
         * route_compare_func() does not distinguish route->type. */
        (void) dhcp6_pd_drop_outdated_reject_routes(uplink);

        /* Request reject routes for the current prefixes. */
        FOREACH_DHCP6_PD_PREFIX(uplink->dhcp6_lease) {
                usec_t lifetime_valid_usec;
                struct in6_addr pd_prefix;
                uint8_t pd_prefix_len;

                r = sd_dhcp6_lease_get_pd_prefix(uplink->dhcp6_lease, &pd_prefix, &pd_prefix_len);
                if (r < 0)
                        return r;

                r = in6_addr_mask(&pd_prefix, pd_prefix_len);
                if (r < 0)
                        return log_link_error_errno(uplink, r, "Failed to mask DHCPv6 delegated prefix: %m");

                r = sd_dhcp6_lease_get_pd_lifetime_timestamp(uplink->dhcp6_lease, CLOCK_BOOTTIME,
                                                             /* ret_lifetime_preferred= */ NULL, &lifetime_valid_usec);
                if (r < 0)
                        return r;

                r = dhcp6_request_unreachable_route(uplink, &pd_prefix, pd_prefix_len,
                                                    lifetime_valid_usec, &server_address);
                if (r < 0)
                        return r;
        }

        /* Then, assign subnet prefixes. */
        HASHMAP_FOREACH(link, uplink->manager->links_by_index) {
                if (link->state == LINK_STATE_LINGER)
                        continue;
                if (!dhcp_pd_is_uplink(link, uplink, /* accept_auto= */ true))
                        continue;

                r = dhcp6_pd_assign_subnet_prefixes(link, uplink);
                if (r < 0) {
                        /* When failed on the upstream interface (i.e., the case link == uplink),
                         * immediately abort the assignment of the prefixes. As, the all assigned
                         * prefixes will be dropped soon in link_enter_failed(), and it is meaningless
                         * to continue the assignment. */
                        if (link == uplink)
                                return r;

                        link_enter_failed(link);
                }
        }

        /* Send a single RA containing both deprecated old prefixes and newly assigned prefixes. */
        SET_FOREACH(link, radv_links)
                if (IN_SET(link->state, LINK_STATE_CONFIGURING, LINK_STATE_CONFIGURED) &&
                    sd_radv_is_running(link->radv)) {
                        r = sd_radv_send(link->radv);
                        if (r < 0)
                                log_link_warning_errno(link, r, "Failed to announce deprecated prefixes, ignoring: %m");
                }

        return 0;
}

static bool dhcp4_pd_uplink_is_ready(Link *link) {
        assert(link);

        if (!link->network)
                return false;

        if (!link->network->dhcp_use_6rd)
                return false;

        if (!IN_SET(link->state, LINK_STATE_CONFIGURING, LINK_STATE_CONFIGURED))
                return false;

        if (!link->dhcp_client)
                return false;

        if (sd_dhcp_client_is_running(link->dhcp_client) <= 0)
                return false;

        return sd_dhcp_lease_has_6rd(link->dhcp_lease);
}

static bool dhcp6_pd_uplink_is_ready(Link *link) {
        assert(link);

        if (!dhcp6_pd_link_is_active_uplink(link))
                return false;

        if (!link->dhcp6_client)
                return false;

        if (sd_dhcp6_client_is_running(link->dhcp6_client) <= 0)
                return false;

        if (set_isempty(link->dhcp6_pd_prefixes))
                return false;

        return sd_dhcp6_lease_has_pd_prefix(link->dhcp6_lease);
}

int dhcp_pd_find_uplink(Link *link, Link **ret) {
        Link *uplink = NULL;
        int r = 0;

        assert(link);
        assert(link->manager);
        assert(link_dhcp_pd_is_enabled(link));
        assert(ret);

        if (link->network->dhcp_pd_uplink_name)
                r = link_get_by_name(link->manager, link->network->dhcp_pd_uplink_name, &uplink);
        else if (link->network->dhcp_pd_uplink_index > 0)
                r = link_get_by_index(link->manager, link->network->dhcp_pd_uplink_index, &uplink);
        else if (link->network->dhcp_pd_uplink_index == UPLINK_INDEX_SELF)
                uplink = link;
        if (r < 0)
                return r;

        if (uplink) {
                if (dhcp4_pd_uplink_is_ready(uplink)) {
                        *ret = uplink;
                        return AF_INET;
                }

                if (dhcp6_pd_uplink_is_ready(uplink)) {
                        *ret = uplink;
                        return AF_INET6;
                }

                return -EBUSY;
        }

        HASHMAP_FOREACH(uplink, link->manager->links_by_index) {
                /* Assume that there exists at most one link which acquired delegated prefixes. */
                if (dhcp4_pd_uplink_is_ready(uplink)) {
                        *ret = uplink;
                        return AF_INET;
                }

                if (dhcp6_pd_uplink_is_ready(uplink)) {
                        *ret = uplink;
                        return AF_INET6;
                }
        }

        return -ENODEV;
}

int dhcp_request_prefix_delegation(Link *link) {
        Link *uplink;
        int r;

        assert(link);

        if (!link_dhcp_pd_is_enabled(link))
                return 0;

        r = dhcp_pd_find_uplink(link, &uplink);
        if (r < 0)
                return 0;

        log_link_debug(link, "Requesting subnets of delegated prefixes acquired by DHCPv%c client on %s",
                       r == AF_INET ? '4' : '6', uplink->ifname);

        return r == AF_INET ?
                dhcp4_pd_assign_subnet_prefix(link, uplink) :
                dhcp6_pd_assign_subnet_prefixes(link, uplink);
}

int link_drop_dhcp_pd_config(Link *link, Network *network) {
        assert(link);
        assert(link->network);

        if (link->network == network)
                return 0; /* .network file is unchanged. It is not necessary to reconfigure the client. */

        if (!link_dhcp_pd_is_enabled(link)) /* Disabled now, drop all configs. */
                return dhcp_pd_remove(link, /* only_marked= */ false);

        /* If previously explicitly disabled, then there is nothing we need to drop.
         * If this is called on start up, we do not know the previous settings, assume nothing changed. */
        if (!network || !network->dhcp_pd)
                return 0;

        /* If at least one setting is changed, then drop all configurations. */
        if (link->network->dhcp_pd_assign != network->dhcp_pd_assign ||
            (link->network->dhcp_pd_assign &&
             (link->network->dhcp_pd_manage_temporary_address != network->dhcp_pd_manage_temporary_address ||
              !set_equal(link->network->dhcp_pd_tokens, network->dhcp_pd_tokens))) ||
            link->network->dhcp_pd_subnet_id != network->dhcp_pd_subnet_id ||
            link->network->dhcp_pd_route_metric != network->dhcp_pd_route_metric ||
            link->network->dhcp_pd_uplink_index != network->dhcp_pd_uplink_index ||
            !streq_ptr(link->network->dhcp_pd_uplink_name, network->dhcp_pd_uplink_name))
                return dhcp_pd_remove(link, /* only_marked= */ false);

        return 0;
}

void network_adjust_dhcp_prefix_delegation(Network *network) {
        assert(network);

        if (!network->dhcp_pd)
                return;

        if (network->dhcp_pd_assign)
                return;

        /* If Assign=no, then DHCPv6 PD will create routes instead of addresses.
         * NFTSet=address:... is not supported in this case. */

        FOREACH_ARRAY(nft_set, network->dhcp_pd_nft_set_context.sets, network->dhcp_pd_nft_set_context.n_sets)
                if (nft_set->source == NFT_SET_SOURCE_ADDRESS) {
                        log_warning("%s: In [DHCPPrefixDelegation] section, when Assign= is disabled, "
                                    "NFTSet=address:... is not supported and will be ignored.",
                                    network->filename);
                        break;
                }
}

int config_parse_dhcp_pd_subnet_id(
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

        int64_t *p = ASSERT_PTR(data);
        uint64_t t;
        int r;

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue) || streq(rvalue, "auto")) {
                *p = -1;
                return 0;
        }

        r = safe_atoux64(rvalue, &t);
        if (r < 0)
                return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);
        if (t > INT64_MAX) {
                log_syntax(unit, LOG_WARNING, filename, line, 0,
                           "Invalid subnet id '%s', ignoring assignment.",
                           rvalue);
                return 0;
        }

        *p = (int64_t) t;

        return 0;
}

int config_parse_dhcp_pd_prefix_route_type(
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

        uint8_t *p = ASSERT_PTR(data);
        int r;

        assert(filename);
        assert(lvalue);
        assert(rvalue);

        if (isempty(rvalue)) {
                *p = RTN_UNREACHABLE; /* Defaults to unreachable. */
                return 0;
        }

        if (streq(rvalue, "none")) {
                *p = RTN_UNSPEC; /* Indicate that the route is disabled. */
                return 0;
        }

        r = route_type_from_string(rvalue);
        if (r < 0)
                return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);

        if (!route_type_is_reject(r)) {
                log_syntax(unit, LOG_WARNING, filename, line, 0,
                           "Invalid route type is specified to %s=, ignoring assignment: %s",
                           lvalue, rvalue);
                return 0;
        }

        *p = r;
        return 0;
}
