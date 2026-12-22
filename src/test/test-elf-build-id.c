/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <link.h>
#include <string.h>

#include "assert-util.h"
#include "elf-build-id.h"
#include "string-util.h"
#include "tests.h"

typedef struct TestNote {
        ElfW(Nhdr) header;
        char name[4];
        uint8_t id[BUILD_ID_STRING_MAX];
} TestNote;

static const char* note_read(const TestNote *note, char buf[static BUILD_ID_STRING_MAX]) {
        return read_build_id_string_internal((const BuildIdRef*) note, buf);
}

TEST(read_build_id_string) {
        const TestNote good = {
                .header.n_type = NT_GNU_BUILD_ID,
                .header.n_namesz = 4,
                .header.n_descsz = 20,
                .name = "GNU",
                .id = {
                        0x00, 0x01, 0x0a, 0x10, 0x7f, 0x80, 0xa0, 0xff, 0xde, 0xad,
                        0xbe, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
                },
        };
        char buf[BUILD_ID_STRING_MAX];
        TestNote note;

        ASSERT_NULL(note_read(/* note= */ NULL, buf));
        ASSERT_STREQ(note_read(&good, buf), "00010a107f80a0ffdeadbeef123456789abcdef0");

        note = good;
        note.header.n_type = NT_GNU_ABI_TAG;
        ASSERT_NULL(note_read(&note, buf));

        note = good;
        note.header.n_namesz = 5;
        ASSERT_NULL(note_read(&note, buf));

        note = good;
        memcpy(note.name, "FOO", 4);
        ASSERT_NULL(note_read(&note, buf));

        /* The largest ID that fits, and the first one that doesn't */
        note = good;
        note.header.n_descsz = (BUILD_ID_STRING_MAX - 1) / 2;
        ASSERT_EQ(strlen(ASSERT_PTR(note_read(&note, buf))), BUILD_ID_STRING_MAX - 1);
        note.header.n_descsz++;
        ASSERT_NULL(note_read(&note, buf));
        note.header.n_descsz = UINT32_MAX;
        ASSERT_NULL(note_read(&note, buf));
}

TEST(build_id_ref_self) {
        const char *id = read_build_id_string(BUILD_ID_REF_SELF);

#if HAVE_BUILD_ID_SYMBOL
        ASSERT_NOT_NULL(id);
        log_info("Build ID of this test is %s.", id);
        ASSERT_FALSE(isempty(id));
        ASSERT_TRUE(in_charset(id, LOWERCASE_HEXDIGITS));
#else
        ASSERT_NULL(id);
#endif
}

DEFINE_TEST_MAIN(LOG_DEBUG);
