/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "chase.h"
#include "coredumpctl-util.h"
#include "log.h"
#include "path-util.h"
#include "string-util.h"
#include "utf8.h"

bool coredump_path_is_valid(const char *path) {
        assert(path);

        /* Checks whether the specified path (as stored in the COREDUMP_FILENAME= journal field) refers to a file
         * systemd-coredump could have written, i.e. one placed directly inside /var/lib/systemd/coredump/. This
         * is a purely textual check, supposed to be done before the path is resolved in any way. */

        const char *e = path_startswith(path, "/var/lib/systemd/coredump/");
        if (!e)
                return false;

        /* Refuses empty names, "..", and anything in subdirectories */
        if (!filename_is_valid(e))
                return false;

        /* systemd-coredump escapes all special characters when generating the file name */
        return utf8_is_printable_newline(path, strlen(path), /* allow_newline= */ false);
}

char* escape_field(const char *value) {
        /* Escapes a journal field we expect to be a single line, for output on a terminal. */
        return utf8_escape_non_printable_full(strempty(value), SIZE_MAX, UTF8_ESCAPE_TAB_NEWLINE);
}

int resolve_filename(const char *root, char **p) {
        char *resolved = NULL;
        int r;

        assert(p);

        if (!*p)
                return 0;

        r = chase(*p, root, CHASE_PREFIX_ROOT|CHASE_NONEXISTENT, &resolved, /* ret_fd= */ NULL);
        if (r < 0) {
                _cleanup_free_ char *escaped = escape_field(*p);
                return log_error_errno(r, "Failed to resolve \"%s%s\": %m", strempty(root), strna(escaped));
        }

        free_and_replace(*p, resolved);

        /* chase() with flag CHASE_NONEXISTENT will return 0 if the file doesn't exist and 1 if it does.
         * Return that to the caller. */
        return r;
}

int retrieve(const void *data, size_t len, const char *name, char **var) {
        size_t ident;
        char *v;

        assert(var);

        ident = strlen(name) + 1; /* name + "=" */

        if (len < ident)
                return 0;

        if (memcmp(data, name, ident - 1) != 0)
                return 0;

        if (((const char*) data)[ident - 1] != '=')
                return 0;

        v = strndup((const char*) data + ident, len - ident);
        if (!v)
                return log_oom();

        free_and_replace(*var, v);
        return 1;
}
