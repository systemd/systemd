/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <link.h>
#include <string.h>

#include "elf-build-id.h"
#include "hexdecoct.h"

static const uint8_t* read_build_id(const BuildIdRef *ref, size_t *ret_size) {
        const ElfW(Nhdr) *note = (const ElfW(Nhdr)*) ref;

        assert(ret_size);

        if (!ref)
                return NULL;

        if (note->n_type != NT_GNU_BUILD_ID || note->n_namesz != sizeof(ELF_NOTE_GNU))
                return NULL;

        const uint8_t *name = (const uint8_t*) ref + sizeof(*note);
        if (memcmp(name, ELF_NOTE_GNU, sizeof(ELF_NOTE_GNU)) != 0)
                return NULL;

        *ret_size = note->n_descsz;
        return name + sizeof(ELF_NOTE_GNU);
}

const char* read_build_id_string_internal(const BuildIdRef *ref, char buf[static BUILD_ID_STRING_MAX]) {
        const uint8_t *raw;
        size_t sz;

        assert(buf);

        raw = read_build_id(ref, &sz);
        if (!raw)
                return NULL;

        if (sz > (BUILD_ID_STRING_MAX - 1) / 2)
                return NULL;

        for (size_t i = 0; i < sz; i++) {
                buf[i*2] = hexchar(raw[i] >> 4);
                buf[i*2+1] = hexchar(raw[i] & 0xF);
        }
        buf[sz*2] = 0;

        return buf;
}
