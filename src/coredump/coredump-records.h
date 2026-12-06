/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* Positive return values of coredump_copy_records(), 0 means the whole coredump was written. */
#define COREDUMP_RECORDS_TRUNCATED  1  /* stopped at max_size */
#define COREDUMP_RECORDS_INCOMPLETE 2  /* the kernel didn't send all of it */

int coredump_copy_records(int input_fd, int output_fd, uint64_t max_size);
