/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef struct MachineCredential {
        char *id;
        char *data;
        size_t size;
} MachineCredential;

typedef struct MachineCredentialContext {
        MachineCredential *credentials;
        size_t n_credentials;
} MachineCredentialContext;

void machine_credential_context_done(MachineCredentialContext *ctx);

MachineCredential* machine_credential_find(MachineCredentialContext *ctx, const char *id);

/* Sums up the sizes of all credentials, returns -EOVERFLOW if that doesn't fit into 64 bit */
int machine_credential_context_total_size(const MachineCredentialContext *ctx, uint64_t *ret);

int machine_credential_add(MachineCredentialContext *ctx, const char *id, const char *value, size_t size);

int machine_credential_split(const char *s, char **ret_id, const char **ret_value);
int machine_credential_read(const char *source, struct iovec *ret);

int machine_credential_set(MachineCredentialContext *ctx, const char *cred_str);
int machine_credential_load(MachineCredentialContext *ctx, const char *cred_path);
