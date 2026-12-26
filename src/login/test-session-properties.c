/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Usage:
 * ./test-session-properties <SESSION-OBJECT-PATH> [<TTY>]
 * e.g.,
 * ./test-session-properties /org/freedesktop/login1/session/_32 /dev/tty2
 */

#include <fcntl.h>

#include "sd-bus.h"
#include "sd-device.h"

#include "alloc-util.h"
#include "argv-util.h"
#include "bus-common-errors.h"
#include "bus-locator.h"
#include "bus-util.h"
#include "device-util.h"
#include "devnum-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "string-util.h"
#include "tests.h"
#include "time-util.h"

static const char *arg_tty = NULL;

static BusLocator session;

/* Tests org.freedesktop.logind.Session SetType */
TEST(set_type) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus* bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        const char* types[] = {"tty", "x11", "wayland", "mir", "web"};
        _cleanup_free_ char *type = NULL, *type2 = NULL;

        ASSERT_OK(sd_bus_open_system(&bus));

        /* Default type is set */
        ASSERT_OK(bus_get_property_string(bus, &session, "Type", /* reterr_error= */ NULL, &type));
        ASSERT_STREQ(type, "tty");

        /* Type can only be set by the session controller (which we're not ATM) */
        ASSERT_FAIL(bus_call_method(bus, &session, "SetType", &error, /* ret_reply= */ NULL, "s", "x11"));
        ASSERT_TRUE(sd_bus_error_has_name(&error, BUS_ERROR_NOT_IN_CONTROL));

        ASSERT_OK(bus_call_method(bus, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* All defined session types can be set */
        FOREACH_ELEMENT(i, types) {
                type = mfree(type);
                ASSERT_OK(bus_call_method(bus, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", *i));
                ASSERT_OK(bus_get_property_string(bus, &session, "Type", /* reterr_error= */ NULL, &type));
                ASSERT_STREQ(type, *i);
        }

        /* An unknown type is rejected */
        sd_bus_error_free(&error);
        ASSERT_FAIL(bus_call_method(bus, &session, "SetType", &error, /* ret_reply= */ NULL, "s", "hello"));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_INVALID_ARGS));
        ASSERT_OK(bus_get_property_string(bus, &session, "Type", /* reterr_error= */ NULL, &type2));

        /* Type is reset to the original value when we release control of the session */
        ASSERT_NOT_STREQ(type, "tty");
        ASSERT_OK(bus_call_method(bus, &session, "ReleaseControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, /* types= */ NULL));
        type = mfree(type);
        ASSERT_OK(bus_get_property_string(bus, &session, "Type", /* reterr_error= */ NULL, &type));
        ASSERT_STREQ(type, "tty");
}

static char* get_display_of_user(sd_bus *bus) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *user_reply = NULL, *display_reply = NULL;
        const char *user_path, *id, *display_path;
        uint32_t uid;
        char *ret;

        ASSERT_OK(sd_bus_get_property(bus, session.destination, session.path, session.interface, "User",
                                      /* reterr_error= */ NULL, &user_reply, "(uo)"));
        ASSERT_OK(sd_bus_message_read(user_reply, "(uo)", &uid, &user_path));

        ASSERT_OK(sd_bus_get_property(bus, session.destination, user_path, "org.freedesktop.login1.User", "Display",
                                      /* reterr_error= */ NULL, &display_reply, "(so)"));
        ASSERT_OK(sd_bus_message_read(display_reply, "(so)", &id, &display_path));

        ret = strdup(id);
        ASSERT_NOT_NULL(ret);
        return ret;
}

/* Tests that SetType elects the user's display again */
TEST(set_type_display) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus* bus = NULL;
        _cleanup_free_ char *id = NULL, *display = NULL;

        ASSERT_OK(sd_bus_open_system(&bus));
        ASSERT_OK(bus_get_property_string(bus, &session, "Id", /* reterr_error= */ NULL, &id));

        ASSERT_OK(bus_call_method(bus, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* A session made graphical is preferred over the user's text sessions as the display */
        ASSERT_OK(bus_call_method(bus, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", "wayland"));
        display = get_display_of_user(bus);
        ASSERT_STREQ(display, id);

        ASSERT_OK(bus_call_method(bus, &session, "ReleaseControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, /* types= */ NULL));
}

/* Tests org.freedesktop.logind.Session SetDisplay */
TEST(set_display) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus* bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_free_ char *display = NULL;

        ASSERT_OK(sd_bus_open_system(&bus));

        /* Display is unset by default */
        ASSERT_OK(bus_get_property_string(bus, &session, "Display", /* reterr_error= */ NULL, &display));
        ASSERT_STREQ(display, "");

        /* Display can only be set by the session controller (which we're not ATM) */
        ASSERT_FAIL(bus_call_method(bus, &session, "SetDisplay", &error, /* ret_reply= */ NULL, "s", ":0"));
        ASSERT_TRUE(sd_bus_error_has_name(&error, BUS_ERROR_NOT_IN_CONTROL));

        ASSERT_OK(bus_call_method(bus, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* Display can only be set on a graphical session */
        ASSERT_OK(bus_call_method(bus, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", "tty"));
        sd_bus_error_free(&error);
        ASSERT_FAIL(bus_call_method(bus, &session, "SetDisplay", &error, /* ret_reply= */ NULL, "s", ":0"));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_NOT_SUPPORTED));

        ASSERT_OK(bus_call_method(bus, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", "x11"));

        /* Non-empty display can be set */
        ASSERT_OK(bus_call_method(bus, &session, "SetDisplay", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", ":0"));
        display = mfree(display);
        ASSERT_OK(bus_get_property_string(bus, &session, "Display", /* reterr_error= */ NULL, &display));
        ASSERT_STREQ(display, ":0");

        /* Empty display can be set too */
        ASSERT_OK(bus_call_method(bus, &session, "SetDisplay", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", ""));
        display = mfree(display);
        ASSERT_OK(bus_get_property_string(bus, &session, "Display", /* reterr_error= */ NULL, &display));
        ASSERT_STREQ(display, "");
}

/* Tests org.freedesktop.logind.Session SetTTY */
TEST(set_tty) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus* bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_free_ char *tty = NULL;
        int fd;

        if (!arg_tty)
                return;

        fd = ASSERT_OK(xopenat(AT_FDCWD, arg_tty, O_RDWR|O_NOCTTY));

        ASSERT_OK(sd_bus_open_system(&bus));

        /* tty can only be set by the session controller (which we're not ATM) */
        ASSERT_FAIL(bus_call_method(bus, &session, "SetTTY", &error, /* ret_reply= */ NULL, "h", fd));
        ASSERT_TRUE(sd_bus_error_has_name(&error, BUS_ERROR_NOT_IN_CONTROL));

        ASSERT_OK(bus_call_method(bus, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* tty can be set */
        ASSERT_OK(bus_call_method(bus, &session, "SetTTY", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "h", fd));
        tty = mfree(tty);
        ASSERT_OK(bus_get_property_string(bus, &session, "TTY", /* reterr_error= */ NULL, &tty));
        ASSERT_STREQ(tty, "tty2");
}

/* Tests org.freedesktop.logind.Session SetIdleHint */
TEST(set_idle_hint) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus* bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        int idle_hint;
        time_t stamp, idle_since1, idle_since2;

        ASSERT_OK(sd_bus_open_system(&bus));

        /* Idle hint is not set by default */
        ASSERT_OK(bus_get_property_trivial(bus, &session, "IdleHint", /* reterr_error= */ NULL, 'b', &idle_hint));
        ASSERT_FALSE(idle_hint);

        ASSERT_OK(bus_call_method(bus, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* Idle hint can only be set on a graphical session */
        ASSERT_OK(bus_call_method(bus, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", "tty"));
        ASSERT_FAIL(bus_call_method(bus, &session, "SetIdleHint", &error, /* ret_reply= */ NULL, "b", true));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_NOT_SUPPORTED));

        ASSERT_OK(bus_call_method(bus, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", "x11"));

        stamp = now(CLOCK_MONOTONIC);

        /* Idle hint can be set */
        ASSERT_OK(bus_call_method(bus, &session, "SetIdleHint", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));
        ASSERT_OK(bus_get_property_trivial(bus, &session, "IdleHint", /* reterr_error= */ NULL, 'b', &idle_hint));
        ASSERT_TRUE(idle_hint);
        ASSERT_OK(bus_get_property_trivial(bus, &session, "IdleSinceHintMonotonic", /* reterr_error= */ NULL, 't', &idle_since1));
        ASSERT_GE(idle_since1, stamp);

        /* Repeated setting doesn't change anything */
        ASSERT_OK(bus_call_method(bus, &session, "SetIdleHint", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));
        ASSERT_OK(bus_get_property_trivial(bus, &session, "IdleHint", /* reterr_error= */ NULL, 'b', &idle_hint));
        ASSERT_TRUE(idle_hint);
        ASSERT_OK(bus_get_property_trivial(bus, &session, "IdleSinceHintMonotonic", /* reterr_error= */ NULL, 't', &idle_since2));
        ASSERT_EQ(idle_since2, idle_since1);

        /* Idle hint can be unset */
        ASSERT_OK(bus_call_method(bus, &session, "SetIdleHint", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", false));
        ASSERT_OK(bus_get_property_trivial(bus, &session, "IdleHint", /* reterr_error= */ NULL, 'b', &idle_hint));
        ASSERT_FALSE(idle_hint);
}

/* Takes the first device matching subsystem/sysname that this session is allowed to take,
 * returning its devnum in *ret. */
static bool take_first_available_device(sd_bus *bus, const char *subsystem, const char *sysname, dev_t *ret) {
        _cleanup_(sd_device_enumerator_unrefp) sd_device_enumerator *e = NULL;

        assert(bus);
        assert(subsystem);
        assert(sysname);
        assert(ret);

        ASSERT_OK(sd_device_enumerator_new(&e));
        ASSERT_OK(sd_device_enumerator_add_match_subsystem(e, subsystem, /* match= */ true));
        ASSERT_OK(sd_device_enumerator_add_match_sysname(e, sysname));

        FOREACH_DEVICE(e, d) {
                dev_t devnum;

                if (sd_device_get_devnum(d, &devnum) < 0)
                        continue;

                /* Take it once; skip devices that aren't takeable for this session. */
                if (bus_call_method(bus, &session, "TakeDevice", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "uu",
                                    (uint32_t) major(devnum), (uint32_t) minor(devnum)) < 0)
                        continue;

                *ret = devnum;
                return true;
        }

        return false;
}

/* Tests org.freedesktop.logind.Session TakeDevice/ReleaseDevice: a duplicate TakeDevice for a
 * device the caller already holds must be rejected without tearing down the live device. */
TEST(take_device) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_free_ char *id = NULL, *path = NULL, *line = NULL, *contents = NULL;
        dev_t found_dev = 0;

        ASSERT_OK(sd_bus_open_system(&bus));
        ASSERT_OK(bus_call_method(bus, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* Take a device on the session's seat. Input event devices (e.g. the ACPI power button and
         * the keyboard) and DRM cards belong to the seat and can be taken by its controller. */
        if (!take_first_available_device(bus, "input", "event*", &found_dev) &&
            !take_first_available_device(bus, "drm", "card*", &found_dev)) {
                log_notice("No takeable seat device found, skipping %s.", __func__);
                ASSERT_OK(bus_call_method(bus, &session, "ReleaseControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, /* types= */ NULL));
                return;
        }

        /* A duplicate TakeDevice must be rejected with 'device already taken' ... */
        ASSERT_FAIL(bus_call_method(bus, &session, "TakeDevice", &error, /* ret_reply= */ NULL, "uu",
                                    (uint32_t) major(found_dev), (uint32_t) minor(found_dev)));
        ASSERT_TRUE(sd_bus_error_has_name(&error, BUS_ERROR_DEVICE_IS_TAKEN));

        /* ... and must NOT tear down the original entry, i.e. the session state file must still list it (and
         * logind hence finds it again after a restart), and it must be possible to release it. */
        ASSERT_OK(bus_get_property_string(bus, &session, "Id", /* reterr_error= */ NULL, &id));
        ASSERT_NOT_NULL(path = strjoin("/run/systemd/sessions/", id));
        ASSERT_NOT_NULL(line = strjoin("DEVICES=\"", FORMAT_DEVNUM(found_dev), "\""));
        ASSERT_OK(read_full_file(path, &contents, /* ret_size= */ NULL));
        ASSERT_NOT_NULL(find_line(contents, line));
        ASSERT_OK(bus_call_method(bus, &session, "ReleaseDevice", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "uu",
                                  (uint32_t) major(found_dev), (uint32_t) minor(found_dev)));

        ASSERT_OK(bus_call_method(bus, &session, "ReleaseControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, /* types= */ NULL));
}

/* Tests org.freedesktop.logind.Session TakeControl with force=true: the new controller must be tracked,
 * so that control is released again once it disconnects. */
TEST(take_control_force) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus_a = NULL, *bus_b = NULL, *bus_c = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_free_ char *type = NULL, *name_a = NULL;
        const char *unique_a;
        usec_t deadline;
        int r;

        ASSERT_OK(sd_bus_open_system(&bus_a));
        ASSERT_OK(bus_call_method(bus_a, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        /* A second client may not take control without force ... */
        ASSERT_OK(sd_bus_open_system(&bus_b));
        ASSERT_ERROR(bus_call_method(bus_b, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", false), EBUSY);

        /* ... but may with it */
        ASSERT_OK(bus_call_method(bus_b, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", true));

        ASSERT_OK(bus_get_property_string(bus_b, &session, "Type", /* reterr_error= */ NULL, &type));

        /* The old controller lost control ... */
        ASSERT_FAIL(bus_call_method(bus_a, &session, "SetType", &error, /* ret_reply= */ NULL, "s", type));
        ASSERT_TRUE(sd_bus_error_has_name(&error, BUS_ERROR_NOT_IN_CONTROL));

        /* ... and its disconnecting must not affect the new controller, i.e. the old controller's tracking
         * object must be gone. Wait until the bus broker has processed the disconnect: any
         * NameOwnerChanged signal it sends to logind for that is then queued before our next call. */
        ASSERT_OK(sd_bus_get_unique_name(bus_a, &unique_a));
        ASSERT_NOT_NULL(name_a = strdup(unique_a));
        bus_a = sd_bus_flush_close_unref(bus_a);

        deadline = usec_add(now(CLOCK_MONOTONIC), 30 * USEC_PER_SEC);
        while (ASSERT_OK(bus_name_has_owner(bus_b, name_a, /* reterr_error= */ NULL)) > 0) {
                ASSERT_LT(now(CLOCK_MONOTONIC), deadline);
                (void) usleep_safe(100 * USEC_PER_MSEC);
        }

        ASSERT_OK(bus_call_method(bus_b, &session, "SetType", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "s", type));

        /* Once the new controller disconnects, control must be released again */
        bus_b = sd_bus_flush_close_unref(bus_b);

        ASSERT_OK(sd_bus_open_system(&bus_c));
        deadline = usec_add(now(CLOCK_MONOTONIC), 30 * USEC_PER_SEC);
        for (;;) {
                r = bus_call_method(bus_c, &session, "TakeControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, "b", false);
                if (r != -EBUSY)
                        break;

                ASSERT_LT(now(CLOCK_MONOTONIC), deadline);
                (void) usleep_safe(100 * USEC_PER_MSEC);
        }
        ASSERT_OK(r);

        ASSERT_OK(bus_call_method(bus_c, &session, "ReleaseControl", /* reterr_error= */ NULL, /* ret_reply= */ NULL, /* types= */ NULL));
}

static int intro(void) {
        if (saved_argc <= 1)
                return EXIT_FAILURE;

        session = (BusLocator) {
                .destination = "org.freedesktop.login1",
                .path = saved_argv[1],
                .interface = "org.freedesktop.login1.Session",
        };

        if (saved_argc > 2)
                arg_tty = saved_argv[2];

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
