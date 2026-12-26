---
title: Varlink API Style
category: Contributing
layout: default
SPDX-License-Identifier: LGPL-2.1-or-later
---

# General guideline

- New Varlink APIs and extensions to existing APIs must follow the
  [UAPI.20 Varlink IPC](https://uapi-group.org/specifications/specs/varlink/),
  respecting its requirements, recommendations and permitted exceptions. The
  guidelines below supplement it with systemd-specific conventions.

- Varlink field names should use camelCase. This guideline does not apply to
  well-known and documented configuration options, such as those defined in
  [systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html),
  where existing naming conventions should be preserved for
  compatibility and clarity.

- Every field and method should include meaningful documentation. It's
  acceptable to reference existing documentation where appropriate.
  Documentation may be omitted only when the meaning is self-evident, even to
  someone not already familiar with Varlink interface/method.

- Varlink fields should optimize toward clarity:
  * avoid abbreviations: `cacheDir` -> `cacheDirectory`
  * prefer string values over numeric codes when possible,
    to make interfaces more self-descriptive and easier to understand.

# Documentation

Each interface needs a manual page. The page holds the description, the security
notes, the examples, the IDL, the symbol details, the cross-references, and the
history. The IDL block is plain: the comments are stripped and rendered as the
details list below it, so each concept is described once. The tool also marks
experimental interfaces, symbols and fields, because the stripped block no longer
carries the marker.

Add a page for a new interface:

1. Add the interface to `man/rules/meson.build`. Use the build condition that
   provides the interface.
2. Create the page:

   ```
   tools/update-varlink-docs.py --build-dir build --scaffold man/io.systemd.Foo.xml
   ```

3. Write the description, the security section, and the examples. The description
   states what the interface is for and which service serves it on which socket. A
   page that is not written yet says "This is underdocumented, a contribution is
   welcome to expand this description." instead of guessing.
4. Document each method, type, and error: write an IDL comment, which becomes the
   description of its entry in the details list. A symbol with a comment counts as
   documented. Add prose to the description for facts that the IDL cannot carry, for
   example the socket and the service. Do not repeat the symbol descriptions in the
   prose. If you cannot write the text yet, add the symbol to
   `tools/varlink_ignorelist`.
5. Regenerate the IDL, the details list, and the cross-references:

   ```
   ninja -C build update-varlink-docs
   ```

6. Write the history section:

   ```
   tools/update-varlink-docs.py --build-dir build --backfill-history man/io.systemd.Foo.xml
   ```

7. Check the result:

   ```
   meson test -C build varlink-docs-fresh
   ```

The test fails in these cases:

- A page does not match the compiled IDL.
- An interface has no page.
- A page is not in `man/rules/meson.build`.
- A symbol has no IDL comment and no mention in the prose, and is not in the ignore list.
- A symbol has no history entry.

Use `varlinkctl introspect --json=pretty` to read a definition as JSON. The tool
parses the textual IDL and converts it locally. Process that data directly. Do not
parse the IDL text.

# Interface structure

- Varlink methods should consider splitting their output into 'context' and
  'runtime' sections. The guiding principle is simple: if a property makes
  sense to include in a configuration (e.g. unit file), it belongs to 'context';
  otherwise, it goes under 'runtime'. This split ensures a consistent and
  reusable structure. Functions that describe an object can produce context
  data that other functions can later consume to create a similar object.

  Example: `io.systemd.Unit.List` outputs unit configuration, which can later
  be reused to create another unit via `io.systemd.Unit.StartTransient`.
  The `io.systemd.Unit.StartTransient` call should accept only the 'context'
  portion of the output, without requiring any runtime data such as state
  (e.g. pid) or statistics.

- Following the guideline above, any field within 'context' should be nullable
  by default. This ensures that when a context structure is used as input, the
  caller is not required to provide every field explicitly. Omitted fields are
  automatically assigned their default values, allowing partial context
  definitions to be valid and simplifying reuse across different operations.
  Fields that cannot logically be omitted in input (e.g. a unit type) may remain
  non-nullable.

- Input may accept multiple representations of the same information. Output
  should be normalized and must not include the same information in multiple
  forms. Every output field in a reusable context must be accepted on input,
  so that the context can be fed back without conversion or removal of fields.
  For example, the context returned by `io.systemd.Unit.List` must be usable
  as input to `io.systemd.Unit.StartTransient`. The same principle applies to
  other interfaces that share structures between output and input.

# Dispatching input

- Prefer dispatching method parameters into a structure that holds parsed
  values, not `sd_json_variant` objects that the method handler parses later.
  Before writing a custom dispatch callback, check the generic
  `sd_json_dispatch_*()` helpers and the internal ones in
  `src/libsystemd/sd-json/json-util.h`, e.g. `json_dispatch_pidref()`,
  `json_dispatch_const_unit_name()` or `JSON_DISPATCH_ENUM_DEFINE`. Keep a
  variant only if the handler needs it, for example to report a
  method-specific error: `io.systemd.VarlinkMonitor.Acquire` keeps `filters`
  as a variant and parses it with access to the connection, so it can return
  `BadFilter` saying whether the number of filters or a path exceeded its
  limit. `sd_json_dispatch_variant()` stores the JSON `null` variant for an
  explicit `null`, so such code must check `sd_json_variant_is_null()` to
  handle `null` like an absent field.

- To find out whether an optional field was set, prefer a sentinel value that
  callers cannot send. The dispatchers store one for `null`: `NULL` for
  strings, `UID_INVALID` for UIDs, and a negative value for
  `sd_json_dispatch_tristate()` and for enums. Initializing the field to the
  same value covers absent fields. A typed dispatch table entry only passes
  `null` to the dispatcher if it sets `SD_JSON_NULLABLE`, so set it for every
  optional field. For lists, `NULL` also stands for `[]`, but for an optional
  list `[]` is not the same as `null`. In PID 1, use
  `varlink_dispatch_strv_preserve_empty()` from `src/core/varlink-common.h` if
  `[]` resets the setting.

- The integer dispatchers store a sentinel for `null` too (`UINT64_MAX`,
  `UINT32_MAX` or -1), but callers can send that value. For example,
  `"UMask": 4294967295` would read as absent and be silently ignored instead of
  refused. For integers, write a small dispatch callback for the field instead,
  unless the sentinel sent by a caller may behave like an absent field. The
  callback takes the whole parameter structure (offset 0 in the dispatch
  table), and writes the parsed value along with a boolean that indicates that
  it was set. An explicit `null` must leave that boolean unset, so that `null`
  and an absent field behave the same. In PID 1,
  `DEFINE_VARLINK_DISPATCH_SETTABLE` from `src/core/varlink-common.h` defines
  such a callback for a field `foo` with a sibling `foo_set` member, as used
  for `UMask`, and `DEFINE_VARLINK_APPLY_SETTABLE` applies the field only if
  it was set.

- If parsing a parameter opens file descriptors or allocates a lot of memory,
  authorize the caller first, so that unprivileged callers cannot exhaust
  resources. `io.systemd.Unit.StartTransient` first dispatches only
  `context.ID` for the polkit check, and once authorized it dispatches the
  remaining settings and resolves the stdio file descriptor indices. The early
  steps pass `SD_JSON_ALLOW_EXTENSIONS` to skip the other fields. The last step
  dispatches the whole object without it, so that unknown fields are still
  refused, and uses a `NULL` callback for fields that were already parsed.
  Each step still dispatches into parsed values.

# Enums

- Enum fields in the codebase must be exposed as string values in Varlink, not
  as their underlying integer representations. Use `SD_VARLINK_DEFINE_ENUM_TYPE`
  to declare an enum type in the Varlink specification.

- Enum inputs and outputs must use the values declared in the IDL. When deriving
  enum values from internal names, replace dashes with underscores.
  `JSON_BUILD_STRING_UNDERSCORIFY` outputs a stringified enum value with dashes
  converted to underscores. Use `JSON_DISPATCH_ENUM_DEFINE` for input
  conversion: it first tries the value as-is via the supplied conversion
  function, and if that fails, replaces underscores with dashes and retries.

- Existing string-typed inputs may continue accepting dashed aliases for
  compatibility. Converting such an input to an enum would break clients that
  use the dashed spelling.

- An internal enum may be exposed as a simple string field instead of a Varlink
  enum type when the field is output-only and never provided or controlled by
  the user. However, such fields should avoid using dashes to keep values
  representable as enum members.

  For example, in `io.systemd.Unit`, configuration settings that users select
  in unit files (e.g. `ProtectSystem`, `ExecInputType`) should be proper Varlink
  enum types. Runtime state fields that only the engine determines (e.g.
  `ActiveState`, `SubState`) may remain plain strings.

- Under these rules, new inputs exposing internal enums accept only the declared
  spelling. Accepting both dashed and underscored forms is limited to existing
  string-typed inputs. Supporting both forms in new inputs would require either
  adding alias support to IDL validation or an explicit exception permitting
  string-typed inputs.

- A Varlink string field that has a finite set of possible values may later be
  converted into an enum without introducing a breaking change. This allows the
  interface to evolve from loosely defined string values to a more explicit and
  type-safe enumeration once the valid options are well established.

# Experimental interfaces

- New interfaces, methods, errors, types, fields and enum values may be marked
  as experimental with `SD_VARLINK_EXPERIMENTAL`, using the `_FULL` variants of
  the definition macros, or the field flags. Experimental items may change
  incompatibly or be removed without advance notice. The marker is shown as a
  `# [Experimental]` comment in the interface description, and is purely
  informational: calls to experimental methods are not refused.

- Mark a whole interface as experimental with `SD_VARLINK_DEFINE_INTERFACE_FULL`
  if it belongs to a component that is documented as experimental. Otherwise,
  mark only the items that are experimental.

- Non-experimental items must not depend on experimental ones: a field that is
  not experimental (and is not part of an experimental method, type, error or
  interface) must not refer to an experimental type. Experimental fields of
  non-experimental methods, types and errors must be nullable, so that callers
  and implementations of the stable parts can ignore them. Experimental enum
  values are only permitted in experimental enums, since a non-experimental
  field of the enum type might otherwise carry them. These rules are checked by
  `varlinkctl validate-idl`, and by the unit tests for the interfaces shipped
  with systemd.

- To stabilize an item, drop the marker. Any experimental types it uses then
  need to be stabilized too.

# Obsolete interfaces

- Interfaces, methods, errors, types, fields and enum values that are only kept
  for compatibility, e.g. because they no longer have any effect or have been
  replaced by something else, may be marked as obsolete with
  `SD_VARLINK_OBSOLETE`, in the same way as experimental ones. The marker is
  shown as a `# [Obsolete]` comment in the interface description, and is purely
  informational: obsolete methods may still be called, and obsolete fields and
  enum values are still accepted. New clients should not use them.

- Marking an item as obsolete does not take it out of the stability promise. If
  an obsolete item has been replaced by something else, say so in its comment.
