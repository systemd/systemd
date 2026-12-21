/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* A BPF program loaded by somebody else and pinned to the BPF file system, and its attachment to a cgroup,
 * managed via libbpf. Programs of our own are built with libbpf and attached via BPF links, see src/bpf/. */
typedef struct BPFProgram {
        /* The loaded BPF program */
        int kernel_fd;

        /* The cgroup path the program is attached to, if it is attached. If non-NULL bpf_program_free()
         * will detach on destruction. */
        char *attached_path;
        int attached_type;
        uint32_t attached_flags;
} BPFProgram;

/* Checks whether libbpf is available, we may use the bpf() system call and the kernel supports cgroup BPF
 * programs */
int bpf_program_supported(void);

int bpf_program_new_from_bpffs_path(const char *path, BPFProgram **ret);
BPFProgram *bpf_program_free(BPFProgram *p);

int bpf_program_cgroup_attach(BPFProgram *p, int type, const char *path, uint32_t flags);
int bpf_program_cgroup_detach(BPFProgram *p);
int bpf_program_detach_and_free(BPFProgram **p);
int bpf_program_detach_and_free_set(Set **set);

int bpf_program_get_id_by_fd(int prog_fd, uint32_t *ret_id);

int bpf_program_serialize_attachment(FILE *f, FDSet *fds, const char *key, BPFProgram *p);
int bpf_program_serialize_attachment_set(FILE *f, FDSet *fds, const char *key, Set *set);
int bpf_program_deserialize_attachment(const char *v, FDSet *fds, BPFProgram **bpfp);
int bpf_program_deserialize_attachment_set(const char *v, FDSet *fds, Set **bpfsetp);

extern const struct hash_ops bpf_program_hash_ops;

DECLARE_STRING_TABLE_LOOKUP(bpf_cgroup_attach_type, int);

DEFINE_TRIVIAL_CLEANUP_FUNC(BPFProgram*, bpf_program_free);
