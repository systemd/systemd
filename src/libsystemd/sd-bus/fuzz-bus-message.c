/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"

#include "alloc-util.h"
#include "bus-message.h"
#include "env-util.h"
#include "fuzz.h"
#include "memstream-util.h"
#include "tests.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_(memstream_done) MemStream ms = {};
        _cleanup_(sd_bus_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_free_ void *buffer = NULL;
        FILE *g = NULL;
        int r;

        fuzz_setup_logging();

        r = sd_bus_new(&bus);
        ASSERT_OK(r);

        buffer = ASSERT_NOT_NULL(memdup(data, size));

        r = bus_message_from_malloc(bus, buffer, size, /* fds= */ NULL, /* n_fds= */ 0, /* got_ctrunc= */ false, /* label= */ NULL, &m);
        if (r == -EBADMSG)
                return 0;
        ASSERT_OK(r);
        TAKE_PTR(buffer);

        if (secure_getenv_bool("SYSTEMD_FUZZ_OUTPUT") <= 0)
                g = ASSERT_NOT_NULL(memstream_init(&ms));

        (void) sd_bus_message_dump(m, g, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        if (sd_bus_message_dump_json(m, SD_BUS_MESSAGE_DUMP_WITH_HEADER, &v) >= 0)
                (void) sd_json_variant_dump(v, SD_JSON_FORMAT_PRETTY | SD_JSON_FORMAT_COLOR_AUTO, g, /* prefix= */ NULL);

        r = sd_bus_message_rewind(m, /* complete= */ true);
        ASSERT_OK(r);

        return 0;
}
