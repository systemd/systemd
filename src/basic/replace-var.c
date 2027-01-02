/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "replace-var.h"
#include "string-util.h"

/*
 * Generic infrastructure for replacing @FOO@ style variables in
 * strings. Will call a callback for each replacement.
 *
 * A variable may also be a list of names separated by single colons, as in @FOO:BAR@. The list is passed to
 * the callback unmodified, and it's up to the callback to pick one of the names.
 */

static int get_variable(const char *b, char **r) {
        size_t k = 0;
        char *t;

        assert(b);
        assert(r);

        if (*b != '@')
                return 0;

        do {
                size_t n = strspn(b + k + 1, UPPERCASE_LETTERS "_");
                if (n == 0) /* Lists with empty names are not variables */
                        return 0;

                k += n + 1;
        } while (b[k] == ':');

        if (b[k] != '@')
                return 0;

        t = strndup(b + 1, k - 1);
        if (!t)
                return -ENOMEM;

        *r = t;
        return 1;
}

char* replace_var(const char *text, char *(*lookup)(const char *variable, void *userdata), void *userdata) {
        char *r, *t;
        const char *f;
        size_t l;

        assert(text);
        assert(lookup);

        l = strlen(text);
        r = new(char, l+1);
        if (!r)
                return NULL;

        f = text;
        t = r;
        while (*f) {
                _cleanup_free_ char *v = NULL, *n = NULL;
                char *a;
                int k;
                size_t skip, d, nl;

                k = get_variable(f, &v);
                if (k < 0)
                        goto oom;
                if (k == 0) {
                        *(t++) = *(f++);
                        continue;
                }

                n = lookup(v, userdata);
                if (!n)
                        goto oom;

                skip = strlen(v) + 2;

                d = t - r;
                nl = l - skip + strlen(n);
                a = realloc(r, nl + 1);
                if (!a)
                        goto oom;

                l = nl;
                r = a;
                t = r + d;

                t = stpcpy(t, n);
                f += skip;
        }

        *t = 0;
        return r;

oom:
        return mfree(r);
}
