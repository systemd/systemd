/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "cgroup.h"
#include "core-forward.h"

typedef struct BPFDeviceRule {
        char type;                           /* 'b' or 'c' */
        unsigned major;                      /* UINT_MAX for any */
        unsigned minor;                      /* UINT_MAX for any */
        CGroupDevicePermissions permissions;
} BPFDeviceRule;

typedef struct BPFDeviceAllowList {
        BPFDeviceRule *rules;
        size_t n_rules;
} BPFDeviceAllowList;

void bpf_devices_allow_list_done(BPFDeviceAllowList *l);

int bpf_devices_allow_list_device(BPFDeviceAllowList *l, const char *node, CGroupDevicePermissions p);
int bpf_devices_allow_list_major(BPFDeviceAllowList *l, const char *name, char type, CGroupDevicePermissions p);
int bpf_devices_allow_list_static(BPFDeviceAllowList *l);

int bpf_devices_supported(void);
void emit_bpf_devices_warning(Unit *u);

/* Attaches a device filter that permits access only to the devices on the allow list to the cgroup, and
 * then detaches the filter previously installed, if there is any. If the allow list is NULL, the cgroup
 * gets no filter, i.e. only the previous filter is detached. *link_fd is the BPF link of the installed
 * filter, and is updated accordingly. */
int bpf_devices_install(const BPFDeviceAllowList *l, const char *cgroup_path, int *link_fd);
