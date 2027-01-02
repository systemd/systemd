/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "networkd-forward.h"

bool link_dhcp_pd_is_enabled(Link *link);
bool dhcp_pd_is_uplink(Link *link, Link *target, bool accept_auto);
int dhcp_pd_find_uplink(Link *link, Link **ret);
int dhcp_pd_remove(Link *link, bool only_marked);
int dhcp_request_prefix_delegation(Link *link);
int link_drop_dhcp_pd_config(Link *link, Network *network);
int dhcp4_pd_prefix_acquired(Link *uplink);
int dhcp6_pd_prefix_acquired(Link *uplink);
void dhcp4_pd_prefix_lost(Link *uplink);
int dhcp6_pd_prefix_lost(Link *uplink);
void dhcp_pd_drop_link(Link *link);
int dhcp6_pd_find_retaining_reject_uplink(Manager *manager, Link *exclude, const Route *route, Link **ret);
int dhcp6_pd_requeue_reject_route(Link *uplink, const Route *route);
bool manager_has_other_dhcp6_pd_uplink(Manager *manager, Link *exclude);
int dhcp_pd_reconfigure_address(Address *address, Link *link);
void network_adjust_dhcp_prefix_delegation(Network *network);

CONFIG_PARSER_PROTOTYPE(config_parse_dhcp_pd_subnet_id);
CONFIG_PARSER_PROTOTYPE(config_parse_dhcp_pd_prefix_route_type);
