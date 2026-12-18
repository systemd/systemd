/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-json.h"
#include "sd-lldp-rx.h"

#include "fd-util.h"
#include "fuzz.h"
#include "lldp-network.h"
#include "lldp-rx-internal.h"
#include "memstream-util.h"
#include "socket-util.h"
#include "tests.h"

static int test_fd[2] = EBADF_PAIR;

int lldp_network_bind_raw_socket(int ifindex) {
        int r = xsocketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, /* protocol= */ 0, test_fd);
        if (r < 0)
                return r;

        return test_fd[0];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_lldp_rx_unrefp) sd_lldp_rx *lldp_rx = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_(memstream_done) MemStream m = {};
        FILE *f;

        if (outside_size_range(size, /* lower= */ 0, 2048))
                return 0;

        fuzz_setup_logging();

        ASSERT_OK_ZERO(sd_event_new(&e));
        ASSERT_OK(sd_lldp_rx_new(&lldp_rx));
        ASSERT_OK(sd_lldp_rx_set_ifindex(lldp_rx, 42));
        ASSERT_OK(sd_lldp_rx_attach_event(lldp_rx, e, /* priority= */ 0));
        ASSERT_OK(sd_lldp_rx_start(lldp_rx));

        ASSERT_EQ(write(test_fd[1], data, size), (ssize_t) size);
        ASSERT_OK(sd_event_run(e, /* timeout= */ 0));

        ASSERT_OK(lldp_rx_build_neighbors_json(lldp_rx, &v));
        f = ASSERT_NOT_NULL(memstream_init(&m));
        (void) sd_json_variant_dump(v, SD_JSON_FORMAT_PRETTY|SD_JSON_FORMAT_COLOR, f, /* prefix= */ NULL);

        ASSERT_OK(sd_lldp_rx_stop(lldp_rx));
        ASSERT_OK(sd_lldp_rx_detach_event(lldp_rx));
        test_fd[1] = safe_close(test_fd[1]);

        return 0;
}
