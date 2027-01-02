/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"
#include "sd-varlink-idl.h"

#include "alloc-util.h"
#include "json-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "varlink-idl-util.h"

#include "varlink-introspect-interfaces.h"

static const sd_varlink_interface *find_interface(
                const sd_varlink_interface **interfaces,
                const char *name) {

        assert(interfaces);
        assert(name);

        for (const sd_varlink_interface **i = interfaces; *i; i++)
                if (streq((*i)->name, name))
                        return *i;

        return NULL;
}

static sd_json_variant *find_symbol_json(sd_json_variant *interface_json, const char *kind, const char *name) {
        sd_json_variant *symbols;

        assert(interface_json);
        assert(kind);
        assert(name);

        symbols = sd_json_variant_by_key(interface_json, "symbols");
        assert(symbols);
        assert(sd_json_variant_is_array(symbols));

        size_t n = sd_json_variant_elements(symbols);
        for (size_t i = 0; i < n; i++) {
                sd_json_variant *s = sd_json_variant_by_index(symbols, i);
                const char *k = sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(s, "kind")));
                const char *n2 = sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(s, "name")));

                if (streq(k, kind) && streq(n2, name))
                        return s;
        }

        return NULL;
}

/* The generated table must be complete, sorted and free of
 * duplicates. */
TEST(table_complete_and_sorted) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));

        const char *last = NULL;

        for (const sd_varlink_interface **i = interfaces; *i; i++) {
                const char *name = (*i)->name;

                ASSERT_TRUE(varlink_idl_interface_name_is_valid(name));
                ASSERT_TRUE(!last || strcmp(last, name) < 0);

                last = name;
        }

        /* Prove that there's at least one interface and not all interfaces. */
        ASSERT_PTR(find_interface(interfaces, "io.systemd"));
        ASSERT_PTR(find_interface(interfaces, "org.varlink.service"));
        ASSERT_PTR(find_interface(interfaces, "io.systemd.Hostname"));
        ASSERT_PTR(find_interface(interfaces, "io.systemd.Unit"));
        ASSERT_NULL(find_interface(interfaces, "io.systemd.Nonexistent"));
}

TEST(consistent) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));

        for (const sd_varlink_interface **i = interfaces; *i; i++)
                ASSERT_OK(varlink_idl_consistent(*i, LOG_ERR));
}

TEST(format_roundtrip) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));

        for (const sd_varlink_interface **i = interfaces; *i; i++) {
                _cleanup_(sd_varlink_interface_freep) sd_varlink_interface *parsed = NULL;
                _cleanup_free_ char *text = NULL, *text2 = NULL;

                /* The canonical formatting must survive a parse/format cycle unchanged, since
                 * the exported IDL artifacts are consumed verbatim by the doc pipeline. */
                ASSERT_OK(sd_varlink_idl_format(*i, &text));
                ASSERT_OK(sd_varlink_idl_parse(text, /* reterr_line= */ NULL, /* reterr_column= */ NULL, &parsed));
                ASSERT_OK(varlink_idl_consistent(parsed, LOG_ERR));
                ASSERT_OK(sd_varlink_idl_format(parsed, &text2));

                ASSERT_STREQ(text, text2);
        }
}

TEST(json_deterministic) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));

        for (const sd_varlink_interface **i = interfaces; *i; i++) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v1 = NULL, *v2 = NULL;
                _cleanup_free_ char *s1 = NULL, *s2 = NULL;

                ASSERT_OK(sd_varlink_idl_format_json(*i, &v1));
                ASSERT_OK(sd_varlink_idl_format_json(*i, &v2));

                /* Textual (not just semantic) equality matters: the JSON is consumed by the
                 * doc pipeline and must be byte-for-byte reproducible. */
                ASSERT_OK(sd_json_variant_format(v1, SD_JSON_FORMAT_PRETTY, &s1));
                ASSERT_OK(sd_json_variant_format(v2, SD_JSON_FORMAT_PRETTY, &s2));
                ASSERT_STREQ(s1, s2);

                ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(v1, "name")), (*i)->name);
        }
}

TEST(json_schema) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        sd_json_variant *describe;
        sd_json_variant *output;

        /* Spot-check the documented schema against an interface we know well. */
        ASSERT_OK(sd_varlink_idl_format_json(ASSERT_PTR(find_interface(interfaces, "io.systemd.Hostname")), &v));

        describe = ASSERT_PTR(find_symbol_json(v, "method", "Describe"));
        output = ASSERT_PTR(sd_json_variant_by_key(describe, "output"));
        ASSERT_TRUE(sd_json_variant_is_array(output));

        bool found_hostname_field = false;
        size_t count = sd_json_variant_elements(output);
        for (size_t i = 0; i < count; i++) {
                sd_json_variant *f = sd_json_variant_by_index(output, i);

                if (!streq(sd_json_variant_string(sd_json_variant_by_key(f, "name")), "Hostname"))
                        continue;

                ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(f, "type")), "string");
                /* Absent key means the flag is unset. */
                sd_json_variant *nullable = sd_json_variant_by_key(f, "nullable");
                ASSERT_TRUE(!nullable || !sd_json_variant_boolean(nullable));
                found_hostname_field = true;
        }
        ASSERT_TRUE(found_hostname_field);

        /* Nullable fields must be flagged as such: StaticHostname is nullable. */
        bool found_static_hostname = false;
        for (size_t i = 0; i < count; i++) {
                sd_json_variant *f = sd_json_variant_by_index(output, i);

                if (!streq(sd_json_variant_string(sd_json_variant_by_key(f, "name")), "StaticHostname"))
                        continue;

                ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(f, "nullable"))));
                found_static_hostname = true;
        }
        ASSERT_TRUE(found_static_hostname);

        /* The interface carries a top-level comment. */
        ASSERT_STREQ(
                sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(v, "comment"))),
                "APIs for querying and changing the system hostname and related machine metadata.");
}

TEST(json_experimental) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL, *plain = NULL;

        ASSERT_OK(sd_varlink_idl_format_json(ASSERT_PTR(find_interface(interfaces, "io.systemd.FirstBoot")), &v));
        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(v, "experimental"))));

        v = sd_json_variant_unref(v);
        ASSERT_OK(sd_varlink_idl_format_json(ASSERT_PTR(find_interface(interfaces, "io.systemd.MachineInstance")), &v));

        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(
                sd_json_variant_by_key(ASSERT_PTR(find_symbol_json(v, "type", "Memory")), "experimental"))));

        sd_json_variant *set_memory = ASSERT_PTR(find_symbol_json(v, "method", "SetMemory"));
        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(set_memory, "experimental"))));

        sd_json_variant *flags = ASSERT_PTR(sd_json_variant_by_key(set_memory, "flags"));
        ASSERT_EQ(sd_json_variant_elements(flags), (size_t) 1);
        ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_index(flags, /* index= */ 0))), "supports-more");

        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(
                sd_json_variant_by_key(ASSERT_PTR(find_symbol_json(v, "error", "Superseded")), "experimental"))));

        sd_json_variant *outputs = ASSERT_PTR(sd_json_variant_by_key(
                        ASSERT_PTR(find_symbol_json(v, "method", "Describe")), "output"));
        bool found = false;
        for (size_t i = 0; i < sd_json_variant_elements(outputs); i++) {
                sd_json_variant *f = sd_json_variant_by_index(outputs, i);

                if (!streq(sd_json_variant_string(sd_json_variant_by_key(f, "name")), "memory"))
                        continue;

                ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(f, "experimental"))));
                ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(f, "namedType"))), "Memory");
                found = true;
        }
        ASSERT_TRUE(found);

        ASSERT_OK(sd_varlink_idl_format_json(ASSERT_PTR(find_interface(interfaces, "io.systemd.Hostname")), &plain));
        ASSERT_NULL(sd_json_variant_by_key(plain, "experimental"));
}

static const char* const interface_keys[] = {
        "mediaType", "name", "comment", "experimental", "symbols", NULL,
};

static const char* const symbol_keys[] = {
        "kind", "name", "comment", "experimental", "flags",
        "typeKind", "input", "output", "fields", "values", NULL,
};

static const char* const field_keys[] = {
        "name", "comment", "experimental",
        "type", "namedType", "struct", "enum",
        "nullable", "array", "map", NULL,
};

static const char* const enum_value_keys[] = {
        "name", "comment", "experimental", NULL,
};

static const char* const primitive_types[] = {
        "bool", "int", "float", "string", "object", "any", NULL,
};

static const char* const symbol_kinds[] = {
        "method", "error", "type", NULL,
};

static const char* const flag_names[] = {
        "supports-more", "requires-more", "supports-upgrade", "requires-upgrade", NULL,
};

static int key_index(const char *key, const char* const*set) {
        for (size_t i = 0; set[i]; i++)
                if (streq(key, set[i]))
                        return (int) i;

        return -1;
}

static void check_keys(sd_json_variant *v, const char* const*allowed, const char *what) {
        const char *key;
        sd_json_variant *e;

        ASSERT_TRUE(sd_json_variant_is_object(v));

        JSON_VARIANT_OBJECT_FOREACH(key, e, v) {
                (void) e;

                if (key_index(key, allowed) < 0)
                        log_test_failed("%s: unexpected key '%s'", what, key);
        }
}

static void check_markers(sd_json_variant *v, const char *what) {
        FOREACH_STRING(marker, "nullable", "array", "map", "experimental") {
                sd_json_variant *e = sd_json_variant_by_key(v, marker);

                if (!e)
                        continue;

                if (!sd_json_variant_is_boolean(e) || !sd_json_variant_boolean(e))
                        log_test_failed("%s: marker '%s' must be true", what, marker);
        }
}

static void check_enum_values(sd_json_variant *v, const char *what) {
        sd_json_variant *i;

        ASSERT_TRUE(sd_json_variant_is_array(v));

        JSON_VARIANT_ARRAY_FOREACH(i, v) {
                check_keys(i, enum_value_keys, what);
                check_markers(i, what);
                ASSERT_TRUE(sd_json_variant_is_string(sd_json_variant_by_key(i, "name")));
        }
}

static void check_field(sd_json_variant *v, const char *what) {
        sd_json_variant *type, *named_type, *struct_type, *enum_type, *f;

        check_keys(v, field_keys, what);
        check_markers(v, what);

        ASSERT_TRUE(sd_json_variant_is_string(sd_json_variant_by_key(v, "name")));

        type = sd_json_variant_by_key(v, "type");
        named_type = sd_json_variant_by_key(v, "namedType");
        struct_type = sd_json_variant_by_key(v, "struct");
        enum_type = sd_json_variant_by_key(v, "enum");

        if (!!type + !!named_type + !!struct_type + !!enum_type != 1)
                log_test_failed("%s: field needs exactly one of type/namedType/struct/enum", what);

        if (type) {
                ASSERT_TRUE(sd_json_variant_is_string(type));

                if (key_index(sd_json_variant_string(type), primitive_types) < 0)
                        log_test_failed("%s: unknown primitive type '%s'", what, strna(sd_json_variant_string(type)));
        }

        if (named_type)
                ASSERT_TRUE(sd_json_variant_is_string(named_type));

        if (struct_type) {
                ASSERT_TRUE(sd_json_variant_is_array(struct_type));

                JSON_VARIANT_ARRAY_FOREACH(f, struct_type)
                        check_field(f, what);
        }

        if (enum_type)
                check_enum_values(enum_type, what);
}

static void check_fields(sd_json_variant *v, const char *what) {
        sd_json_variant *i;

        ASSERT_TRUE(sd_json_variant_is_array(v));

        JSON_VARIANT_ARRAY_FOREACH(i, v)
                check_field(i, what);
}

static void check_flags(sd_json_variant *v, const char *what) {
        sd_json_variant *i;
        int last = -1;

        ASSERT_TRUE(sd_json_variant_is_array(v));

        JSON_VARIANT_ARRAY_FOREACH(i, v) {
                const char *s;
                int idx;

                ASSERT_TRUE(sd_json_variant_is_string(i));
                s = sd_json_variant_string(i);

                idx = key_index(s, flag_names);
                if (idx < 0)
                        log_test_failed("%s: unknown call flag '%s'", what, strna(s));
                if (idx <= last)
                        log_test_failed("%s: call flags must be in canonical order without duplicates", what);

                last = idx;
        }
}

static void check_symbol(sd_json_variant *v, const char *what) {
        const char *kind;
        sd_json_variant *input, *output, *fields, *values, *flags, *type_kind;

        check_keys(v, symbol_keys, what);
        check_markers(v, what);

        ASSERT_TRUE(sd_json_variant_is_string(sd_json_variant_by_key(v, "name")));

        kind = sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(v, "kind")));
        if (key_index(kind, symbol_kinds) < 0)
                log_test_failed("%s: unknown symbol kind '%s'", what, strna(kind));

        input = sd_json_variant_by_key(v, "input");
        output = sd_json_variant_by_key(v, "output");
        fields = sd_json_variant_by_key(v, "fields");
        values = sd_json_variant_by_key(v, "values");
        flags = sd_json_variant_by_key(v, "flags");
        type_kind = sd_json_variant_by_key(v, "typeKind");

        if (input)
                check_fields(input, what);
        if (output)
                check_fields(output, what);
        if (fields)
                check_fields(fields, what);
        if (values)
                check_enum_values(values, what);
        if (flags)
                check_flags(flags, what);

        if (streq(kind, "method")) {
                ASSERT_NULL(type_kind);
                ASSERT_NULL(fields);
                ASSERT_NULL(values);
                return;
        }

        if (streq(kind, "error")) {
                ASSERT_NOT_NULL(fields);
                ASSERT_NULL(input);
                ASSERT_NULL(output);
                ASSERT_NULL(values);
                return;
        }

        ASSERT_NOT_NULL(type_kind);
        ASSERT_NULL(flags);
        ASSERT_NULL(input);
        ASSERT_NULL(output);

        if (streq(sd_json_variant_string(type_kind), "struct")) {
                ASSERT_NOT_NULL(fields);
                ASSERT_NULL(values);
        } else if (streq(sd_json_variant_string(type_kind), "enum")) {
                ASSERT_NOT_NULL(values);
                ASSERT_NULL(fields);
        } else
                log_test_failed("%s: unknown type kind '%s'", what, strna(sd_json_variant_string(type_kind)));
}

TEST(json_shape_rules) {
        _cleanup_free_ const sd_varlink_interface **interfaces = NULL;

        ASSERT_OK(varlink_idl_interfaces_prepare(&interfaces));

        for (const sd_varlink_interface **i = interfaces; *i; i++) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                sd_json_variant *symbols;
                const char *media_type, *name;

                ASSERT_OK(sd_varlink_idl_format_json(*i, &v));

                check_keys(v, interface_keys, (*i)->name);
                check_markers(v, (*i)->name);

                media_type = ASSERT_PTR(sd_json_variant_string(sd_json_variant_by_key(v, "mediaType")));
                ASSERT_STREQ(media_type, "application/vnd.uapi.20.interface");

                name = ASSERT_PTR(sd_json_variant_string(sd_json_variant_by_key(v, "name")));
                ASSERT_STREQ(name, (*i)->name);

                symbols = sd_json_variant_by_key(v, "symbols");
                if (!symbols)
                        continue;

                ASSERT_TRUE(sd_json_variant_is_array(symbols));

                sd_json_variant *symbol;
                JSON_VARIANT_ARRAY_FOREACH(symbol, symbols)
                        check_symbol(symbol, (*i)->name);
        }
}

TEST(json_inline_types) {
        _cleanup_(sd_varlink_interface_freep) sd_varlink_interface *i = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

        ASSERT_OK(sd_varlink_idl_parse(
                        "interface io.test.Inline\n"
                        "method Inline(\n"
                        "        inlineStruct: (a: ?int, b: string),\n"
                        "        inlineEnum: ?[](one, two),\n"
                        "        mapOfStrings: ?[string]string\n"
                        ") -> ()\n",
                        /* reterr_line= */ NULL,
                        /* reterr_column= */ NULL,
                        &i));

        ASSERT_OK(sd_varlink_idl_format_json(i, &v));

        sd_json_variant *method = ASSERT_PTR(find_symbol_json(v, "method", "Inline"));
        sd_json_variant *input = ASSERT_PTR(sd_json_variant_by_key(method, "input"));
        ASSERT_EQ(sd_json_variant_elements(input), (size_t) 3);

        sd_json_variant *f = ASSERT_PTR(sd_json_variant_by_index(input, /* index= */ 0));
        sd_json_variant *inline_struct = ASSERT_PTR(sd_json_variant_by_key(f, "struct"));
        ASSERT_NULL(sd_json_variant_by_key(f, "type"));

        ASSERT_EQ(sd_json_variant_elements(inline_struct), (size_t) 2);
        sd_json_variant *a = ASSERT_PTR(sd_json_variant_by_index(inline_struct, /* index= */ 0));
        ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(a, "name"))), "a");
        ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(a, "type"))), "int");
        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(a, "nullable"))));

        f = ASSERT_PTR(sd_json_variant_by_index(input, 1));
        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(f, "nullable"))));
        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(f, "array"))));

        sd_json_variant *inline_enum = ASSERT_PTR(sd_json_variant_by_key(f, "enum"));
        ASSERT_EQ(sd_json_variant_elements(inline_enum), (size_t) 2);
        ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(
                        ASSERT_PTR(sd_json_variant_by_index(inline_enum, 1)), "name"))), "two");

        _cleanup_(sd_varlink_interface_freep) sd_varlink_interface *empty = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *e = NULL;

        ASSERT_OK(sd_varlink_idl_parse(
                        "interface io.test.Empty\n",
                        /* reterr_line= */ NULL,
                        /* reterr_column= */ NULL,
                        &empty));
        ASSERT_OK(sd_varlink_idl_format_json(empty, &e));
        ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(e, "name"))), "io.test.Empty");
        /* The key set is fixed: an interface without symbols carries an empty array. */
        sd_json_variant *symbols = ASSERT_PTR(sd_json_variant_by_key(e, "symbols"));
        ASSERT_TRUE(sd_json_variant_is_array(symbols));
        ASSERT_EQ(sd_json_variant_elements(symbols), (size_t) 0);

        f = ASSERT_PTR(sd_json_variant_by_index(input, 2));
        ASSERT_TRUE(sd_json_variant_boolean(ASSERT_PTR(sd_json_variant_by_key(f, "map"))));
        ASSERT_STREQ(sd_json_variant_string(ASSERT_PTR(sd_json_variant_by_key(f, "type"))), "string");
}

DEFINE_TEST_MAIN(LOG_INFO);
