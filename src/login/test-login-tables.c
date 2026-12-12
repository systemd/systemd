/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-event.h"

#include "alloc-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "logind.h"
#include "logind-action.h"
#include "logind-button.h"
#include "logind-device.h"
#include "logind-seat.h"
#include "logind-session.h"
#include "logind-user.h"
#include "mkdir.h"
#include "rm-rf.h"
#include "sleep-config.h"
#include "test-tables.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

static void test_sleep_handle_action(void) {
        for (HandleAction action = _HANDLE_ACTION_SLEEP_FIRST; action < _HANDLE_ACTION_SLEEP_LAST; action++) {
                const HandleActionData *data;
                const char *sleep_operation_str, *handle_action_str;

                ASSERT_NOT_NULL(data = handle_action_lookup(action));

                ASSERT_NOT_NULL(handle_action_str = handle_action_to_string(action));
                ASSERT_NOT_NULL(sleep_operation_str = sleep_operation_to_string(data->sleep_operation));

                ASSERT_STREQ(handle_action_str, sleep_operation_str);
        }
}

static int dummy_time_handler(sd_event_source *s, uint64_t usec, void *userdata) {
        return 0;
}

static void event_source_destroyed(void *userdata) {
        bool *destroyed = ASSERT_NOT_NULL(userdata);

        *destroyed = true;
}

/* Verify that each Button owns its long-press timers, and freeing one Button does not affect another's. */
static void test_button_free_cancels_long_press(void) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(hashmap_freep) Hashmap *buttons = NULL;
        _cleanup_free_ Manager *m = NULL;
        Button *b, *b2;
        bool b_timer_destroyed = false;

        ASSERT_NOT_NULL(m = new0(Manager, 1));
        ASSERT_OK(sd_event_new(&e));
        ASSERT_NOT_NULL(buttons = hashmap_new(&string_hash_ops));
        m->event = e;
        m->buttons = buttons;

        ASSERT_NOT_NULL(b = button_new(m, "test-button"));
        ASSERT_NOT_NULL(b2 = button_new(m, "other-button"));

        /* Arm a power-key timer for each Button and track destruction of the first timer. */
        ASSERT_OK(sd_event_add_time_relative(e, &b->power_key_long_press_event_source, CLOCK_MONOTONIC,
                                             10 * USEC_PER_SEC, /* accuracy= */ 0, dummy_time_handler, &b_timer_destroyed));
        ASSERT_OK(sd_event_source_set_destroy_callback(b->power_key_long_press_event_source, event_source_destroyed));
        ASSERT_OK(sd_event_add_time_relative(e, &b2->power_key_long_press_event_source, CLOCK_MONOTONIC,
                                             10 * USEC_PER_SEC, /* accuracy= */ 0, dummy_time_handler, b2));

        /* Freeing b must cancel the timer b armed. */
        button_free(b);
        ASSERT_TRUE(b_timer_destroyed);

        /* ... but freeing b must not touch a timer owned by another Button. */
        ASSERT_NOT_NULL(b2->power_key_long_press_event_source);

        button_free(b2);
}

/* Verify that seat_free() does not leave itself on the GC queue when draining a device re-queues it:
 * device_detach() calls seat_add_to_gc_queue() once the seat loses its last master device, so a
 * seat_free() that dropped itself from the queue before that drain would leave the freed seat dangling
 * at the queue head for the next manager_gc() pass. */
static void test_seat_free_dequeues_on_device_detach(void) {
        _cleanup_(hashmap_freep) Hashmap *seats = NULL;
        _cleanup_(hashmap_freep) Hashmap *devices = NULL;
        _cleanup_free_ Manager *m = NULL;
        Seat *s;
        Device *d;

        ASSERT_NOT_NULL(m = new0(Manager, 1));
        ASSERT_NOT_NULL(seats = hashmap_new(&string_hash_ops));
        ASSERT_NOT_NULL(devices = hashmap_new(&string_hash_ops));
        m->seats = seats;
        m->devices = devices;

        ASSERT_OK(seat_new(m, "seattest", &s));

        /* A non-master device: the seat has no master, so detaching it re-queues the seat for GC. */
        ASSERT_NOT_NULL(d = device_new(m, "/sys/devices/platform/test-seat-device", /* master= */ false));
        device_attach(d, s);

        /* Mimic manager_gc() having popped the seat off the queue right before freeing it. */
        ASSERT_FALSE(s->in_gc_queue);
        ASSERT_NULL(m->seat_gc_queue);

        seat_free(s);

        /* Freeing the seat drained the device, which re-queued the (now freed) seat. seat_free() must
         * have removed it again, otherwise the queue head is a dangling pointer. */
        ASSERT_NULL(m->seat_gc_queue);
}

static void test_runtime_directory_inodes(void) {
        _cleanup_(rm_rf_physical_and_freep) char *root = NULL;
        _cleanup_close_ int rfd = -EBADF;
        Manager m = {};

        ASSERT_OK(rfd = mkdtemp_open("/tmp/test-logind-XXXXXX", /* flags= */ 0, &root));
        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/etc/systemd", UID_INVALID, GID_INVALID, 0755));

        manager_reset_config(&m);
        ASSERT_OK(manager_parse_config_file(&m, root));
        uint64_t default_size = m.runtime_dir_size;

        /* Simulate a percentage rounding to zero without relying on host memory. */
        manager_reset_config(&m);
        m.runtime_dir_size = 0;
        ASSERT_OK(manager_parse_config_file(&m, root));
        ASSERT_EQ(m.runtime_dir_size, 0U);
        ASSERT_EQ(m.runtime_dir_inodes, DIV_ROUND_UP(default_size, 4096));

        const struct {
                const char *config;
                uint64_t size;
                uint64_t inodes;
        } cases[] = {
                { "[Login]\n", default_size, DIV_ROUND_UP(default_size, 4096) },
                { "[Login]\nRuntimeDirectoryInodesMax=10000\n", default_size, 10000 },
                { "[Login]\nRuntimeDirectorySize=1G\n", 1073741824, 262144 },
                { "[Login]\nRuntimeDirectorySize=512M\n", 536870912, 131072 },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=10000\n",
                        1073741824, 10000,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectoryInodesMax=10000\n"
                        "RuntimeDirectorySize=1G\n",
                        1073741824, 10000,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=0\n",
                        1073741824, 0,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=invalid\n",
                        1073741824, 262144,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=512M\n"
                        "RuntimeDirectoryInodesMax=invalid\n",
                        536870912, 131072,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=10000\n"
                        "RuntimeDirectoryInodesMax=invalid\n",
                        1073741824, 10000,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectorySize=\n",
                        default_size, DIV_ROUND_UP(default_size, 4096),
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=10000\n"
                        "RuntimeDirectoryInodesMax=\n",
                        1073741824, 262144,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=18446744073709551615\n",
                        1073741824, 262144,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=10000\n"
                        "RuntimeDirectoryInodesMax=18446744073709551615\n",
                        1073741824, 10000,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=10000\n"
                        "RuntimeDirectoryInodesMax=\n"
                        "RuntimeDirectoryInodesMax=20000\n",
                        1073741824, 20000,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=0\n"
                        "RuntimeDirectoryInodesMax=\n",
                        1073741824, 262144,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectoryInodesMax=10000\n"
                        "RuntimeDirectorySize=\n",
                        default_size, 10000,
                },
                {
                        "[Login]\n"
                        "RuntimeDirectorySize=1G\n"
                        "RuntimeDirectorySize=18446744073709551615\n",
                        1073741824, 262144,
                },
                /* Reload after removing the explicit inode limit. */
                { "[Login]\nRuntimeDirectorySize=1G\n", 1073741824, 262144 },
        };

        for (size_t i = 0; i < ELEMENTSOF(cases); i++) {
                log_info("Runtime directory test case %zu", i);

                ASSERT_OK_ZERO(write_string_file_at(rfd, "etc/systemd/logind.conf", cases[i].config,
                                                    WRITE_STRING_FILE_CREATE | WRITE_STRING_FILE_TRUNCATE));

                manager_reset_config(&m);
                ASSERT_OK(manager_parse_config_file(&m, root));

                ASSERT_EQ(m.runtime_dir_size, cases[i].size);
                ASSERT_EQ(m.runtime_dir_inodes, cases[i].inodes);
        }

        /* Reset explicit limits through a drop-in. */
        ASSERT_OK_ZERO(write_string_file_at(rfd, "etc/systemd/logind.conf",
                                            "[Login]\n"
                                            "RuntimeDirectorySize=1G\n"
                                            "RuntimeDirectoryInodesMax=10000\n",
                                            WRITE_STRING_FILE_CREATE | WRITE_STRING_FILE_TRUNCATE));

        ASSERT_OK_POSITIVE(mkdir_p_root(root, "/etc/systemd/logind.conf.d", UID_INVALID, GID_INVALID, 0755));
        ASSERT_OK_ZERO(write_string_file_at(rfd, "etc/systemd/logind.conf.d/99-reset.conf",
                                            "[Login]\n"
                                            "RuntimeDirectorySize=\n"
                                            "RuntimeDirectoryInodesMax=\n",
                                            WRITE_STRING_FILE_CREATE | WRITE_STRING_FILE_TRUNCATE));

        manager_reset_config(&m);
        ASSERT_OK(manager_parse_config_file(&m, root));
        ASSERT_EQ(m.runtime_dir_size, default_size);
        ASSERT_EQ(m.runtime_dir_inodes, DIV_ROUND_UP(default_size, 4096));
}

int main(int argc, char **argv) {
        test_setup_logging(LOG_DEBUG);

        test_table(HandleAction, handle_action, HANDLE_ACTION);
        test_table(InhibitMode, inhibit_mode, INHIBIT_MODE);
        test_table(KillWhom, kill_whom, KILL_WHOM);
        test_table(SessionClass, session_class, SESSION_CLASS);
        test_table(SessionState, session_state, SESSION_STATE);
        test_table(SessionType, session_type, SESSION_TYPE);
        test_table(UserState, user_state, USER_STATE);

        test_runtime_directory_inodes();
        test_sleep_handle_action();
        test_button_free_cancels_long_press();
        test_seat_free_dequeues_on_device_detach();

        return EXIT_SUCCESS;
}
