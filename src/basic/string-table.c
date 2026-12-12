/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>

#include "alloc-util.h"
#include "extract-word.h"
#include "parse-util.h"
#include "stdio-util.h"
#include "string-table.h"
#include "string-util.h"

const char* string_table_lookup_to_string(const char * const *table, size_t len, ssize_t i) {
        if (i < 0 || i >= (ssize_t) len)
                return NULL;

        assert(table);

        return table[i];
}

ssize_t string_table_lookup_from_string(const char * const *table, size_t len, const char *key) {
        assert_return(table, -EINVAL);

        if (!key)
                return -EINVAL;

        for (size_t i = 0; i < len; ++i)
                if (streq_ptr(table[i], key))
                        return (ssize_t) i;

        return -EINVAL;
}

ssize_t string_table_lookup_from_string_with_boolean(const char * const *table, size_t len, const char *key, ssize_t yes) {
        if (!key)
                return -EINVAL;

        int b = parse_boolean(key);
        if (b == 0)
                return 0;
        if (b > 0)
                return yes;

        return string_table_lookup_from_string(table, len, key);
}

int string_table_lookup_to_string_fallback(const char * const *table, size_t len, ssize_t i, size_t max, char **ret) {
        char *s;

        assert(table);
        assert(ret);

        if (i < 0 || i > (ssize_t) max)
                return -ERANGE;

        if (i < (ssize_t) len && table[i])
                s = strdup(table[i]);
        else
                s = asprintf_safe("%zd", i);
        if (!s)
                return -ENOMEM;

        *ret = s;
        return 0;
}

ssize_t string_table_lookup_from_string_fallback(const char * const *table, size_t len, const char *s, size_t max) {
        if (!s)
                return -EINVAL;

        ssize_t i = string_table_lookup_from_string(table, len, s);
        if (i >= 0)
                return i;

        unsigned u;
        if (safe_atou(s, &u) < 0)
                return -EINVAL;
        if (u > max)
                return -EINVAL;

        return u;
}

int string_table_mask_from_string(
                const char *s,
                string_table_mask_lookup_t lookup,
                uint64_t all,
                uint64_t niche,
                uint64_t def,
                uint64_t *mask) {

        int r;

        assert(s);
        assert(lookup);
        assert(mask);

        /* Parses a comma-separated list of items into a bit mask, looking up each item via the specified
         * callback, with the special items "all" (selecting the bits of the specified "all" mask) and "none".
         * Items prefixed with "+" are added to the mask, those prefixed with "-" removed from it, and so are
         * plain items, with one exception: if the mask still has the niche value, i.e. no list has been parsed
         * into it yet, it is resolved to the default first, and if the first item is not prefixed the mask is
         * reset instead. This way, when parsing repeated uses of a command line option, the first plain list
         * replaces the default, a list of only prefixed items modifies it, and repeated uses accumulate. */

        uint64_t m = *mask;
        bool may_reset = false, first = true;

        if (m == niche) {
                m = def;
                may_reset = true;
        }

        for (;;) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&s, &word, ",", EXTRACT_DONT_COALESCE_SEPARATORS);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                const char *n = word;
                bool add = true, relative = false;
                if (n[0] == '+') {
                        n++;
                        relative = true;
                } else if (n[0] == '-') {
                        n++;
                        add = false;
                        relative = true;
                }

                if (first && !relative && may_reset)
                        m = 0;
                first = false;

                uint64_t b;
                if (streq(n, "all"))
                        b = all;
                else if (streq(n, "none"))
                        b = 0;
                else {
                        r = lookup(n, &b);
                        if (r < 0)
                                return r;
                }

                SET_FLAG(m, b, add);
        }

        *mask = m;
        return 0;
}
