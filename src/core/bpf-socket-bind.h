/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"

#define BPF_SOCKET_BIND_IPV4_LINK_KEY "ipv4-socket-bind-bpf-link"
#define BPF_SOCKET_BIND_IPV6_LINK_KEY "ipv6-socket-bind-bpf-link"

int bpf_socket_bind_supported(void);

/* Add BPF link fd created before daemon-reload or daemon-reexec.  FDs will be closed at the end of
 * socket_bind_install. */
int bpf_socket_bind_add_initial_link_fd(Unit *u, int fd);

int bpf_socket_bind_install(Unit *u);

int bpf_socket_bind_serialize(Unit *u, FILE *f, FDSet *fds);
