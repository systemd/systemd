/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "coredump-forward.h"

int coredump_handshake(const CoredumpConfig *config, CoredumpContext *context, int bpf_map_fd);
int coredump_worker(const CoredumpConfig *config, int coredump_fd, int bpf_map_fd, usec_t timestamp);
