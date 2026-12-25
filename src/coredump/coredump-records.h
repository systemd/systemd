/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef enum CoredumpRecordsResult {
        COREDUMP_RECORDS_COMPLETE,      /* the whole coredump was written */
        COREDUMP_RECORDS_TRUNCATED,     /* stopped at max_size */
        COREDUMP_RECORDS_INCOMPLETE,    /* the kernel didn't send all of it */
        _COREDUMP_RECORDS_RESULT_MAX,
        _COREDUMP_RECORDS_RESULT_INVALID = -EINVAL,
        _COREDUMP_RECORDS_RESULT_ERRNO_MAX = -ERRNO_MAX, /* Ensure the whole errno range fits into this enum */
} CoredumpRecordsResult;

CoredumpRecordsResult coredump_copy_records(int input_fd, int output_fd, uint64_t max_size);
