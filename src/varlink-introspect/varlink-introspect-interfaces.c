/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <string.h>

#include "sd-varlink-idl.h"

#include "alloc-util.h"
#include "memory-util.h"
#include "sort-util.h"
#include "varlink-introspect-interfaces.h"

static int interface_compare(const sd_varlink_interface * const *a, const sd_varlink_interface * const *b) {
        assert(a);
        assert(b);

        return strcmp((*a)->name, (*b)->name);
}

int varlink_idl_interfaces_prepare(const sd_varlink_interface ***ret) {
        const sd_varlink_interface * const *start = __start_SYSTEMD_VARLINK_INTERFACES,
                                     * const *stop = __stop_SYSTEMD_VARLINK_INTERFACES;
        size_t n = start && stop ? (size_t) (stop - start) : 0;
        const sd_varlink_interface **table;

        assert(ret);

        table = new0(const sd_varlink_interface *, n + 1);
        if (!table)
                return -ENOMEM;

        memcpy_safe(table, start, n * sizeof(*table));

        typesafe_qsort(table, n, interface_compare);

        /* Terminate the array, so that callers can iterate until they see NULL. */
        table[n] = NULL;
        *ret = table;

        return 0;
}
