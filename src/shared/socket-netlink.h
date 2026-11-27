/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "in-addr-util.h"
#include "socket-util.h"

int make_socket_fd_full(int log_level, const char *address, int type, XSocketFlags flags);
static inline int make_socket_fd(int log_level, const char *address, int type) {
        return make_socket_fd_full(log_level, address, type, /* flags= */ 0);
}

int socket_address_parse(SocketAddress *a, const char *s);
int socket_address_parse_and_warn(SocketAddress *a, const char *s);
int socket_address_parse_netlink(SocketAddress *a, const char *s);

bool socket_address_is(const SocketAddress *a, const char *s, int type);
bool socket_address_is_netlink(const SocketAddress *a, const char *s);

int in_addr_port_ifindex_name_from_string_auto(
                const char *s,
                int *ret_family,
                union in_addr_union *ret_address,
                uint16_t *ret_port,
                int *ret_ifindex,
                char **ret_server_name);
static inline int in_addr_ifindex_name_from_string_auto(const char *s, int *family, union in_addr_union *ret, int *ifindex, char **server_name) {
        return in_addr_port_ifindex_name_from_string_auto(s, family, ret, /* ret_port= */ NULL, ifindex, server_name);
}
static inline int in_addr_ifindex_from_string_auto(const char *s, int *family, union in_addr_union *ret, int *ifindex) {
        return in_addr_ifindex_name_from_string_auto(s, family, ret, ifindex, /* server_name= */ NULL);
}

/* The maximum number of URI fragment parameters we accept for one address, see in_addr_full_new_from_uri().
 * Addresses come from unprivileged callers, and checking parameters for duplicates is quadratic. */
#define IN_ADDR_FULL_PARAMS_MAX 32U

struct in_addr_full {
        int family;
        union in_addr_union address;
        uint16_t port;
        int ifindex;
        char *server_name;
        /* Only set for addresses given in URI form, see in_addr_full_new_from_uri(). */
        char *scheme;           /* Lower case, without "://" */
        char *path;             /* Without the leading "/" */
        char *query;            /* Without the leading "?" */
        char **params;          /* Fragment parameters other than name= and ifname=, as "key=value" */
        char *cached_server_string; /* Should not be handled directly, but through in_addr_full_to_string(). */
};

struct in_addr_full* in_addr_full_free(struct in_addr_full *a);
DEFINE_TRIVIAL_CLEANUP_FUNC(struct in_addr_full*, in_addr_full_free);
void in_addr_full_free_array(struct in_addr_full **array, size_t n);
int in_addr_full_new(int family, const union in_addr_union *a, uint16_t port, int ifindex, const char *server_name, struct in_addr_full **ret);
int in_addr_full_new_from_string(const char *s, struct in_addr_full **ret);
int in_addr_full_new_from_uri(const char *s, struct in_addr_full **ret);
const char* in_addr_full_to_string(struct in_addr_full *a);
int in_addr_full_params_to_json(const struct in_addr_full *a, sd_json_variant **ret);

int netns_get_nsid(int netnsfd, uint32_t *ret);

int af_unix_get_qlen(int fd, uint32_t *ret);
