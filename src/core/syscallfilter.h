/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

typedef struct SyscallFilterContext {
        Hashmap* filter;
        int filter_errno;
        bool allow_list;
        Hashmap *log;
        bool log_allow_list; /* Log listed system calls */
} SyscallFilterContext;
