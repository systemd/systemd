/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"

int bpf_firewall_supported(void);

int bpf_firewall_compile(Unit *u);
int bpf_firewall_install(Unit *u);
int bpf_firewall_load_custom(Unit *u);

int bpf_firewall_read_accounting(int map_fd, uint64_t *ret_bytes, uint64_t *ret_packets);
int bpf_firewall_reset_accounting(int map_fd);

void emit_bpf_firewall_warning(Unit *u);

void bpf_firewall_detach(Unit *u, CGroupRuntime *crt);
void bpf_firewall_orphan_links(Manager *m, CGroupRuntime *crt);
void bpf_firewall_drop_orphaned_links(Manager *m, uint64_t cgroup_id);
int bpf_firewall_serialize_orphaned_links(Manager *m, FILE *f, FDSet *fds);
int bpf_firewall_deserialize_orphaned_link(Manager *m, const char *value, FDSet *fds);
void bpf_firewall_close(CGroupRuntime *crt);
