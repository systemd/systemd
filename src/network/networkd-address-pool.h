/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "networkd-forward.h"
#include "in-addr-util.h"

typedef struct AddressPool {
        Manager *manager;

        int family;
        unsigned prefixlen;
        union in_addr_union in_addr;
} AddressPool;

int address_pool_setup_default(Manager *m);
int address_pool_acquire(Manager *m, int family, unsigned prefixlen, union in_addr_union *found);
bool address_pool_prefix_is_taken(
                Manager *m,
                const Link *ignore,
                const union in_addr_union *ignore_provider,
                int family,
                const union in_addr_union *u,
                unsigned prefixlen);
