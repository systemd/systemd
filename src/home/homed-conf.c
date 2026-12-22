/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "conf-parser.h"
#include "extract-word.h"
#include "home-util.h"
#include "homed-conf.h"
#include "string-util.h"
#include "strv.h"
#include "user-record.h"

int manager_parse_config_file(Manager *m) {

        assert(m);

        return config_parse_standard_file_with_dropins(
                        "systemd/homed.conf",
                        "Home\0",
                        config_item_perf_lookup, homed_gperf_lookup,
                        CONFIG_PARSE_WARN,
                        m);
}

DEFINE_CONFIG_PARSE_ENUM_WITH_DEFAULT(config_parse_default_storage, user_storage, UserStorage, _USER_STORAGE_INVALID);

int config_parse_default_file_system_type(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        char **s = ASSERT_PTR(data);

        assert(rvalue);

        if (!isempty(rvalue) && !supported_fstype(rvalue)) {
                log_syntax(unit, LOG_WARNING, filename, line, 0, "Unsupported file system, ignoring: %s", rvalue);
                return 0;
        }

        return free_and_strdup_warn(s, empty_to_null(rvalue));
}

int config_parse_self_modifiable_blobs(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) {

        _cleanup_strv_free_ char **names = NULL;
        char ***blobs = ASSERT_PTR(data);
        int r;

        assert(rvalue);

        if (isempty(rvalue)) {
                names = strv_copy((char**) user_record_default_self_modifiable_blobs());
                if (!names)
                        return log_oom();

                return strv_free_and_replace(*blobs, names);
        }

        for (const char *p = rvalue;;) {
                _cleanup_free_ char *word = NULL;

                r = extract_first_word(&p, &word, /* separators= */ NULL, EXTRACT_UNQUOTE|EXTRACT_RETAIN_ESCAPE);
                if (r < 0)
                        return log_syntax_parse_error(unit, filename, line, r, lvalue, rvalue);
                if (r == 0)
                        break;

                if (!suitable_blob_filename(word)) {
                        log_syntax(unit, LOG_WARNING, filename, line, 0,
                                   "Invalid blob filename, ignoring: '%s'", word);
                        continue;
                }

                r = strv_consume(&names, TAKE_PTR(word));
                if (r < 0)
                        return log_oom();
        }

        r = strv_extend_strv(blobs, names, /* filter_duplicates= */ true);
        if (r < 0)
                return log_oom();

        return 0;
}
