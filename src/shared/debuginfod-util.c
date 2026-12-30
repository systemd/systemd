/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>

#include "alloc-util.h"
#include "debuginfod-util.h"
#include "extract-word.h"
#include "log.h"
#include "path-util.h"
#include "string-util.h"
#include "web-util.h"

static int debuginfod_get_base_url(char **ret) {
        int r;

        assert(ret);

        /* Returns > 0 if there's a base URL to use, and 0 (and NULL) if there's none, i.e. if $DEBUGINFOD_URLS
         * (or the default picked at build time, if that's not set) contains no valid URL. */

        const char *e = secure_getenv("DEBUGINFOD_URLS") ?: DEFAULT_DEBUGINFOD_URL;

        /* This is a whitespace separated list, which besides URLs may also contain policy tags such as
         * "ima:enforcing", see debuginfod-client-config(7). Use the first URL. */
        for (const char *p = e;;) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&p, &word, /* separators= */ NULL, EXTRACT_RETAIN_ESCAPE);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                if (!http_url_is_valid(word))
                        continue;

                if (!endswith(word, "/") && !strextend(&word, "/"))
                        return -ENOMEM;

                *ret = TAKE_PTR(word);
                return 1;
        }

        /* We are called for each log message shown, hence log this only once */
        log_once(LOG_DEBUG, "No valid debuginfod server URL in '%s', not generating source links.", e);

        *ret = NULL;
        return 0;
}

static int escape_source_path(const char *path, char **ret) {
        _cleanup_free_ char *result = NULL;
        int r;

        assert(ret);

        /* Escapes each component of the path. Returns 0 (and NULL) if this is not a valid path to a file. */

        if (!path_is_valid(path)) {
                *ret = NULL;
                return 0;
        }

        for (const char *p = path;;) {
                _cleanup_free_ char *component = NULL, *escaped = NULL;
                const char *c;

                r = path_find_first_component(&p, /* accept_dot_dot= */ false, &c);
                if (r < 0) {
                        *ret = NULL;
                        return 0;
                }
                if (r == 0)
                        break;

                component = strndup(c, r);
                if (!component)
                        return -ENOMEM;

                escaped = urlescape(component);
                if (!escaped)
                        return -ENOMEM;

                if (!strextend(&result, "/", escaped))
                        return -ENOMEM;
        }

        *ret = TAKE_PTR(result);
        return !!*ret;
}

int debuginfod_make_source_url(const char *build_id, const char *code_file, const char *code_line, char **ret) {
        _cleanup_free_ char *base_url = NULL, *path = NULL, *url = NULL;
        int r;

        assert(ret);

        /* Generates a debuginfod URL for the specified source code location. Returns 0 (and NULL) if that's not
         * possible, because no server is configured or because the location is not valid. Note that the
         * location is typically taken from log messages, i.e. controlled by whoever generated them. */

        if (isempty(build_id) || !in_charset(build_id, HEXDIGITS) ||
            isempty(code_line) || !in_charset(code_line, DIGITS)) {
                *ret = NULL;
                return 0;
        }

        r = escape_source_path(code_file, &path);
        if (r < 0)
                return r;
        if (r == 0) {
                *ret = NULL;
                return 0;
        }

        r = debuginfod_get_base_url(&base_url);
        if (r < 0)
                return r;
        if (r == 0) {
                *ret = NULL;
                return 0;
        }

        /* Note that debuginfod currently insists on the full source path as recorded in the debug information,
         * i.e. including the compilation directory. We don't know that one, since CODE_FILE= is relative to the
         * root of the source tree for our own messages. Once debuginfod supports queries by partial path we
         * should switch to that, see https://sourceware.org/bugzilla/show_bug.cgi?id=27669. */
        url = strjoin(base_url, "buildid/", build_id, "/source", path, "#line=", code_line);
        if (!url)
                return -ENOMEM;

        *ret = TAKE_PTR(url);
        return 1;
}
