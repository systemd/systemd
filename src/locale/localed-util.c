/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/stat.h>
#include <unistd.h>

#include "sd-bus.h"

#include "alloc-util.h"
#include "env-file.h"
#include "escape.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "hashmap.h"
#include "kbd-util.h"
#include "localed-util.h"
#include "log.h"
#include "mkdir.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "tmpfile-util.h"
#include "xkbcommon-util.h"

#if HAVE_LOCALEGEN
#include "copy.h"
#include "process-util.h"
#endif

int x11_context_verify_and_warn(const X11Context *xc, sd_bus_error *error) {
        int r;

        assert(xc);

        if (!x11_context_is_safe(xc)) {
                if (error)
                        sd_bus_error_set(error, SD_BUS_ERROR_INVALID_ARGS, "Invalid X11 keyboard layout.");
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid X11 keyboard layout.");
        }

        r = verify_xkb_rmlvo(xc->model, xc->layout, xc->variant, xc->options);
        if (r == -EOPNOTSUPP) {
                log_notice_errno(r, "Cannot verify if new keymap is correct, libxkbcommon.so unavailable.");
                return 0;
        }
        if (r < 0) {
                if (error)
                        sd_bus_error_set_errnof(error, r, "Specified keymap cannot be compiled, refusing as invalid.");
                return log_error_errno(r,
                                       "Cannot compile XKB keymap for x11 keyboard layout "
                                       "(model='%s' / layout='%s' / variant='%s' / options='%s'): %m",
                                       strempty(xc->model), strempty(xc->layout), strempty(xc->variant), strempty(xc->options));
        }

        return 0;
}

int x11_context_verify(const X11Context *xc) {
        /* Like the above, but only logs at debug level */

        BLOCK_LOG_CLAMP(LOG_DEBUG);

        return x11_context_verify_and_warn(xc, /* error= */ NULL);
}

static int verify_keymap(const char *keymap, sd_bus_error *error) {
        int r;

        assert(keymap);

        r = keymap_exists(keymap); /* This also verifies that the keymap name is kosher. */
        if (r <= 0) {
                _cleanup_free_ char *escaped = cescape(keymap);
                if (r < 0) {
                        if (error)
                                sd_bus_error_set_errnof(error, r, "Failed to check keymap %s: %m", strna(escaped));
                        return log_error_errno(r, "Failed to check keymap %s: %m", strna(escaped));
                }
                if (error)
                        sd_bus_error_setf(error, SD_BUS_ERROR_FAILED, "Keymap %s is not installed.", strna(escaped));
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Keymap %s is not installed.", strna(escaped));
        }

        return 0;
}

int vc_context_verify_and_warn(const VCContext *vc, sd_bus_error *error) {
        int r;

        assert(vc);

        if (vc->keymap) {
                r = verify_keymap(vc->keymap, error);
                if (r < 0)
                        return r;
        }

        if (vc->toggle) {
                r = verify_keymap(vc->toggle, error);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int vc_context_verify(const VCContext *vc) {
        /* Like the above, but only logs at debug level */

        BLOCK_LOG_CLAMP(LOG_DEBUG);

        return vc_context_verify_and_warn(vc, /* error= */ NULL);
}

void context_clear(Context *c) {
        assert(c);

        locale_context_clear(&c->locale_context);
        x11_context_clear(&c->x11_from_xorg);
        x11_context_clear(&c->x11_from_vc);
        vc_context_clear(&c->vc);

        c->locale_cache = sd_bus_message_unref(c->locale_cache);
        c->x11_cache = sd_bus_message_unref(c->x11_cache);
        c->vc_cache = sd_bus_message_unref(c->vc_cache);

        c->polkit_registry = hashmap_free(c->polkit_registry);
};

X11Context *context_get_x11_context(Context *c) {
        assert(c);

        if (!x11_context_isempty(&c->x11_from_vc))
                return &c->x11_from_vc;

        if (!x11_context_isempty(&c->x11_from_xorg))
                return &c->x11_from_xorg;

        return &c->x11_from_vc;
}

int locale_read_data(Context *c, sd_bus_message *m) {
        assert(c);

        /* Do not try to re-read the file within single bus operation. */
        if (m) {
                if (m == c->locale_cache)
                        return 0;

                sd_bus_message_unref(c->locale_cache);
                c->locale_cache = sd_bus_message_ref(m);
        }

        return locale_context_load(&c->locale_context, LOCALE_LOAD_LOCALE_CONF | LOCALE_LOAD_ENVIRONMENT | LOCALE_LOAD_SIMPLIFY);
}

int vconsole_read_data(Context *c, sd_bus_message *m) {
        int r;

        assert(c);

        /* Do not try to re-read the file within single bus operation. */
        if (m) {
                if (m == c->vc_cache)
                        return 0;

                sd_bus_message_unref(c->vc_cache);
                c->vc_cache = sd_bus_message_ref(m);
        }

        _cleanup_close_ int fd = xopenat(AT_FDCWD, etc_vconsole_conf(), O_PATH);
        if (fd == -ENOENT) {
                c->vc_stat = (struct stat) {};
                vc_context_clear(&c->vc);
                x11_context_clear(&c->x11_from_vc);
                return 0;
        }
        if (fd < 0)
                return fd;

        struct stat st;
        if (fstat(fd, &st) < 0)
                return -errno;

        /* If the file is not changed, then we do not need to re-read */
        if (stat_inode_unmodified(&c->vc_stat, &st))
                return 0;

        _cleanup_(vc_context_clear) VCContext vc = {};
        _cleanup_(x11_context_clear) X11Context xc = {};
        r = parse_env_file_fd(
                        fd, etc_vconsole_conf(),
                        "KEYMAP",        &vc.keymap,
                        "KEYMAP_TOGGLE", &vc.toggle,
                        "XKBLAYOUT",     &xc.layout,
                        "XKBMODEL",      &xc.model,
                        "XKBVARIANT",    &xc.variant,
                        "XKBOPTIONS",    &xc.options);
        if (r < 0)
                return r;

        /* Do not fail when the .conf file contains an invalid setting, but discard the stored settings and
         * save the stat to avoid re-reading it in the future. */
        if (vc_context_verify(&vc) < 0)
                vc_context_clear(&vc);

        if (x11_context_verify(&xc) < 0)
                x11_context_clear(&xc);

        c->vc_stat = st;
        vc_context_replace(&c->vc, &vc);
        x11_context_replace(&c->x11_from_vc, &xc);
        return 0;
}

int x11_read_data(Context *c, sd_bus_message *m) {
        int r;

        assert(c);

        /* Do not try to re-read the file within single bus operation. */
        if (m) {
                if (m == c->x11_cache)
                        return 0;

                sd_bus_message_unref(c->x11_cache);
                c->x11_cache = sd_bus_message_ref(m);
        }

        _cleanup_close_ int fd = xopenat(AT_FDCWD, "/etc/X11/xorg.conf.d/00-keyboard.conf", O_PATH);
        if (fd == -ENOENT) {
                c->x11_stat = (struct stat) {};
                x11_context_clear(&c->x11_from_xorg);
                return 0;
        }
        if (fd < 0)
                return fd;

        struct stat st;
        if (fstat(fd, &st) < 0)
                return -errno;

        /* If the file is not changed, then we do not need to re-read */
        if (stat_inode_unmodified(&c->x11_stat, &st))
                return 0;

        _cleanup_fclose_ FILE *f = NULL;
        r = fdopen_independent(fd, "re", &f);
        if (r < 0)
                return r;

        _cleanup_(x11_context_clear) X11Context xc = {};
        bool in_section = false;
        for (;;) {
                _cleanup_free_ char *line = NULL;

                r = read_stripped_line(f, LONG_LINE_MAX, &line);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                if (IN_SET(line[0], 0, '#'))
                        continue;

                if (in_section && first_word(line, "Option")) {
                        _cleanup_strv_free_ char **a = NULL;

                        r = strv_split_full(&a, line, WHITESPACE, EXTRACT_UNQUOTE);
                        if (r < 0)
                                return r;

                        if (strv_length(a) == 3) {
                                char **p = NULL;

                                if (streq(a[1], "XkbLayout"))
                                        p = &xc.layout;
                                else if (streq(a[1], "XkbModel"))
                                        p = &xc.model;
                                else if (streq(a[1], "XkbVariant"))
                                        p = &xc.variant;
                                else if (streq(a[1], "XkbOptions"))
                                        p = &xc.options;

                                if (p)
                                        free_and_replace(*p, a[2]);
                        }

                } else if (!in_section && first_word(line, "Section")) {
                        _cleanup_strv_free_ char **a = NULL;

                        r = strv_split_full(&a, line, WHITESPACE, EXTRACT_UNQUOTE);
                        if (r < 0)
                                return -ENOMEM;

                        if (strv_length(a) == 2 && streq(a[1], "InputClass"))
                                in_section = true;

                } else if (in_section && first_word(line, "EndSection"))
                        in_section = false;
        }

        x11_context_normalize(&xc);

        /* Do not fail when the .conf file contains an invalid setting, but discard the stored settings and
         * save the stat to avoid re-reading it in the future. */
        if (x11_context_verify(&xc) < 0)
                x11_context_clear(&xc);

        c->x11_stat = st;
        x11_context_replace(&c->x11_from_xorg, &xc);
        return 0;
}

int vconsole_write_data(Context *c) {
        _cleanup_strv_free_ char **l = NULL;
        const X11Context *xc;
        int r;

        assert(c);

        xc = context_get_x11_context(c);

        r = load_env_file(NULL, etc_vconsole_conf(), &l);
        if (r < 0 && r != -ENOENT)
                return r;

        r = vconsole_serialize(&c->vc, xc, &l);
        if (r < 0)
                return r;

        if (strv_isempty(l)) {
                if (unlink(etc_vconsole_conf()) < 0)
                        return errno == ENOENT ? 0 : -errno;

                c->vc_stat = (struct stat) {};
                return 0;
        }

        r = write_vconsole_conf(AT_FDCWD, etc_vconsole_conf(), l);
        if (r < 0)
                return r;

        if (stat(etc_vconsole_conf(), &c->vc_stat) < 0)
                return -errno;

        return 0;
}

int x11_write_data(Context *c) {
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_(unlink_and_freep) char *temp_path = NULL;
        const X11Context *xc;
        int r;

        assert(c);

        xc = context_get_x11_context(c);
        if (x11_context_isempty(xc)) {
                if (unlink("/etc/X11/xorg.conf.d/00-keyboard.conf") < 0)
                        return errno == ENOENT ? 0 : -errno;

                c->x11_stat = (struct stat) {};
                return 0;
        }

        (void) mkdir_p_full("/etc/X11/xorg.conf.d", 0755, MKDIR_LABEL);
        r = fopen_temporary("/etc/X11/xorg.conf.d/00-keyboard.conf", &f, &temp_path);
        if (r < 0)
                return r;

        (void) fchmod(fileno(f), 0644);

        fputs("# Written by systemd-localed(8), read by systemd-localed and Xorg. It's\n"
              "# probably wise not to edit this file manually. Use localectl(1) to\n"
              "# update this file.\n"
              "Section \"InputClass\"\n"
              "        Identifier \"system-keyboard\"\n"
              "        MatchIsKeyboard \"on\"\n", f);

        if (!isempty(xc->layout))
                fprintf(f, "        Option \"XkbLayout\" \"%s\"\n", xc->layout);

        if (!isempty(xc->model))
                fprintf(f, "        Option \"XkbModel\" \"%s\"\n", xc->model);

        if (!isempty(xc->variant))
                fprintf(f, "        Option \"XkbVariant\" \"%s\"\n", xc->variant);

        if (!isempty(xc->options))
                fprintf(f, "        Option \"XkbOptions\" \"%s\"\n", xc->options);

        fputs("EndSection\n", f);

        r = fflush_sync_and_check(f);
        if (r < 0)
                return r;

        if (rename(temp_path, "/etc/X11/xorg.conf.d/00-keyboard.conf") < 0)
                return -errno;

        if (stat("/etc/X11/xorg.conf.d/00-keyboard.conf", &c->x11_stat) < 0)
                return -errno;

        return 0;
}

bool locale_gen_check_available(void) {
#if HAVE_LOCALEGEN
        if (access(LOCALEGEN_PATH, X_OK) < 0) {
                if (errno != ENOENT)
                        log_warning_errno(errno, "Unable to determine whether " LOCALEGEN_PATH " exists and is executable, assuming it is not: %m");
                return false;
        }
        if (access("/etc/locale.gen", F_OK) < 0) {
                if (errno != ENOENT)
                        log_warning_errno(errno, "Unable to determine whether /etc/locale.gen exists, assuming it does not: %m");
                return false;
        }
        return true;
#else
        return false;
#endif
}

const char* locale_utf8_codeset_end(const char *dot) {
        /* If the codeset starting at the given '.' is a UTF-8 codeset, i.e. ".UTF-8" or
         * ".utf8" in any case, followed by the end of the string or a modifier ('@'),
         * return the position just after the codeset. Otherwise, return NULL. */

        assert(dot);
        assert(*dot == '.');

        const char *e = startswith_no_case(dot, ".UTF-8");
        if (!e)
                e = startswith_no_case(dot, ".utf8");
        return e && IN_SET(*e, '\0', '@') ? e : NULL;
}

#if HAVE_LOCALEGEN
static bool locale_encoding_is_utf8_or_unspecified(const char *locale) {
        /* Only a '.' before the modifier ('@') starts the codeset. */

        assert(locale);

        const char *c = memchr(locale, '.', strchrnul(locale, '@') - locale);
        if (!c)
                return true;

        return locale_utf8_codeset_end(c);
}
#endif

int locale_strip_utf8_codeset(const char *name, char **ret) {
        /* Returns a copy of the locale name with the UTF-8 codeset removed, e.g. "sr_RS.UTF-8"
         * → "sr_RS" or "ca_ES.UTF-8@valencia" → "ca_ES@valencia". The name is copied
         * unmodified if it has no or a non-UTF-8 codeset. */

        assert(name);
        assert(ret);

        _cleanup_free_ char *s = strdup(name);
        if (!s)
                return -ENOMEM;

        /* Only a '.' before the modifier ('@') starts the codeset. */
        char *dot = memchr(s, '.', strchrnul(s, '@') - s);
        if (dot) {
                const char *e = locale_utf8_codeset_end(dot);
                if (e)
                        memmove(dot, e, strlen(e) + 1);
        }

        *ret = TAKE_PTR(s);
        return 0;
}

int locale_gen_locale_supported(const char *locale, const char *supported_file, char **ret_entry) {
        /* Check whether the given locale is listed in the given SUPPORTED file, and return
         * the corresponding locale-gen entry (e.g. "sr_RS.UTF-8 UTF-8") in *ret_entry.
         *
         * Distributions list locale names in SUPPORTED with or without the codeset (e.g.
         * "sr_RS.UTF-8 UTF-8" or "sr_RS UTF-8"). The codeset spelling does not matter, as
         * localedef normalizes it, but a locale listed with a codeset is not installed
         * under the name without one, so the requested name must have a codeset, too.
         *
         * Returns 1 if the locale is supported, 0 if it is not (with *ret_entry set to NULL),
         * -EINVAL for locale templates without country code, -EOPNOTSUPP specifically in case
         * the distributor has not provided us with a SUPPORTED file to check the locale for
         * validity, and another negative errno on failure. */

        int r;

        assert(locale);
        assert(supported_file);
        assert(ret_entry);

        /* Locale templates without country code are never supported */
        if (!strstr(locale, "_"))
                return -EINVAL;

        _cleanup_free_ char *name = NULL;
        r = locale_strip_utf8_codeset(locale, &name);
        if (r < 0)
                return r;

        _cleanup_fclose_ FILE *f = fopen(supported_file, "re");
        if (!f) {
                if (errno == ENOENT)
                        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Unable to check validity of locale %s: %s does not exist",
                                               locale, supported_file);
                return -errno;
        }

        for (;;) {
                _cleanup_free_ char *line = NULL, *listed_name = NULL, *listed = NULL, *codeset = NULL;
                r = read_stripped_line(f, LONG_LINE_MAX, &line);
                if (r < 0)
                        return log_debug_errno(r, "Failed to read %s: %m", supported_file);
                if (r == 0) {
                        *ret_entry = NULL;
                        return 0;
                }

                /* Each line in SUPPORTED is "<locale name> <codeset>", e.g. "sr_RS.UTF-8 UTF-8"
                 * or "sr_RS UTF-8". Only consider UTF-8 entries, as we only ever generate
                 * UTF-8 locales. */
                const char *p = line;
                r = extract_many_words(&p, /* separateors= */ NULL, /* flags= */ 0, &listed_name, &codeset);
                if (r < 0)
                        return log_debug_errno(r, "Failed to parse %s: %m", supported_file);
                if (r != 2 || !strcaseeq(codeset, "UTF-8"))
                        continue;

                r = locale_strip_utf8_codeset(listed_name, &listed);
                if (r < 0)
                        return r;

                /* localedef normalizes the codeset, so its spelling does not matter, but a
                 * locale listed with a codeset is not installed under the name without one. */
                if (!strcaseeq(listed, name) || (strchr(listed_name, '.') && !strchr(locale, '.')))
                        continue;

                char *entry = strjoin(listed_name, " UTF-8");
                if (!entry)
                        return -ENOMEM;
                *ret_entry = entry;
                return 1;
        }
}

int locale_gen_enable_locale(const char *locale) {
#if HAVE_LOCALEGEN
        _cleanup_fclose_ FILE *fr = NULL, *fw = NULL;
        _cleanup_(unlink_and_freep) char *temp_path = NULL;
        _cleanup_free_ char *locale_entry = NULL;
        bool locale_enabled = false, first_line = false;
        bool write_new = false;
        int r;

        if (isempty(locale))
                return 0;

        if (!locale_encoding_is_utf8_or_unspecified(locale))
                return -ENOEXEC; /* We do not process non-UTF-8 locale */

        r = locale_gen_locale_supported(locale, "/usr/share/i18n/SUPPORTED", &locale_entry);
        if (r == 0)
                return -EINVAL;
        if (r == -EOPNOTSUPP) {
                /* Without a SUPPORTED file we cannot check or canonicalize the entry, so
                 * just append the codeset to the requested locale name. */
                locale_entry = strjoin(locale, " UTF-8");
                if (!locale_entry)
                        return -ENOMEM;
        } else if (r < 0)
                return r;

        fr = fopen("/etc/locale.gen", "re");
        if (!fr) {
                if (errno != ENOENT)
                        return -errno;
                write_new = true;
        }

        r = fopen_temporary("/etc/locale.gen", &fw, &temp_path);
        if (r < 0)
                return r;

        if (write_new)
                (void) fchmod(fileno(fw), 0644);
        else {
                /* apply mode & xattrs of the original file to new file */
                r = copy_access(fileno(fr), fileno(fw));
                if (r < 0)
                        return r;
                r = copy_xattr(fileno(fr), NULL, fileno(fw), NULL, COPY_ALL_XATTRS);
                if (r < 0)
                        log_debug_errno(r, "Failed to copy all xattrs from old to new /etc/locale.gen file, ignoring: %m");
        }

        if (!write_new) {
                /* The config file ends with a line break, which we do not want to include before potentially appending a new locale
                * instead of uncommenting an existing line. By prepending linebreaks, we can avoid buffering this file but can still write
                * a nice config file without empty lines */
                first_line = true;
                for (;;) {
                        _cleanup_free_ char *line = NULL;
                        char *line_locale;

                        r = read_line(fr, LONG_LINE_MAX, &line);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                break;

                        if (locale_enabled) {
                                /* Just complete writing the file if the new locale was already enabled */
                                if (!first_line)
                                        fputc('\n', fw);
                                fputs(line, fw);
                                first_line = false;
                                continue;
                        }

                        line_locale = strstrip(line);
                        if (isempty(line_locale)) {
                                fputc('\n', fw);
                                first_line = false;
                                continue;
                        }

                        if (line_locale[0] == '#')
                                line_locale = strstrip(line_locale + 1);
                        else if (strcaseeq_ptr(line_locale, locale_entry))
                                return 0; /* the file already had our locale activated, so skip updating it */

                        if (strcaseeq_ptr(line_locale, locale_entry)) {
                                /* Uncomment existing line for new locale */
                                if (!first_line)
                                        fputc('\n', fw);
                                fputs(locale_entry, fw);
                                locale_enabled = true;
                                first_line = false;
                                continue;
                        }

                        /* The line was not for the locale we want to enable, just copy it */
                        if (!first_line)
                                fputc('\n', fw);
                        fputs(line, fw);
                        first_line = false;
                }
        }

        /* Add locale to enable to the end of the file if it was not found as commented line */
        if (!locale_enabled) {
                if (!write_new)
                        fputc('\n', fw);
                fputs(locale_entry, fw);
        }
        fputc('\n', fw);

        r = fflush_sync_and_check(fw);
        if (r < 0)
                return r;

        if (rename(temp_path, "/etc/locale.gen") < 0)
                return -errno;
        temp_path = mfree(temp_path);

        return 0;
#else
        return -EOPNOTSUPP;
#endif
}

int locale_gen_run(void) {
#if HAVE_LOCALEGEN
        int r;

        r = pidref_safe_fork(
                        "(locale-gen)",
                        FORK_RESET_SIGNALS|FORK_RLIMIT_NOFILE_SAFE|FORK_CLOSE_ALL_FDS|FORK_LOG|FORK_WAIT,
                        /* ret= */ NULL);
        if (r < 0)
                return r;
        if (r == 0) {
                execl(LOCALEGEN_PATH, LOCALEGEN_PATH, NULL);
                _exit(EXIT_FAILURE);
        }

        return 0;
#else
        return -EOPNOTSUPP;
#endif
}
