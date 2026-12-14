/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-device.h"

#include "device-private.h"
#include "hashmap.h"
#include "logind.h"
#include "logind-button.h"
#include "set.h"
#include "strv.h"
#include "tests.h"

/* The connector type is what decides whether a display can plausibly belong to a docking setup */
TEST(drm_connector_is_external) {
        FOREACH_STRING(sysname,
                       "card0-Component-1",
                       "card0-Composite-1",
                       "card0-DIN-1",
                       "card0-DP-1",
                       "card0-DVI-A-1",
                       "card0-DVI-D-1",
                       "card0-DVI-I-1",
                       "card0-HDMI-A-1",
                       "card0-HDMI-B-1",
                       "card0-SVIDEO-1",
                       "card0-TV-1",
                       "card0-VGA-1")
                ASSERT_TRUE(drm_connector_is_external(sysname));

        /* Panels wired into the chassis, plus the writeback connector. */
        FOREACH_STRING(sysname,
                       "card0-DSI-1",
                       "card0-LVDS-1",
                       "card0-Writeback-1",
                       "card0-eDP-1")
                ASSERT_FALSE(drm_connector_is_external(sysname));

        /* Names that do not carry a connector type at all. */
        FOREACH_STRING(sysname, "card0", "", "-", "card0-")
                ASSERT_FALSE(drm_connector_is_external(sysname));
}

/* 'enabled' reports whether a DRM master currently drives the connector. Note
 * that this is false when the output is put to sleep via DPMS. We use it
 * nevertheless because it is the only thing that can disambiguate connectors
 * whose hotplug detection reports "unknown". */
TEST(drm_connector_is_active) {
        ASSERT_TRUE(drm_connector_is_active("connected", "enabled"));

        /* VGA and some DVI connectors cannot detect whether anything is attached. Trust the modeset. */
        ASSERT_TRUE(drm_connector_is_active("unknown", "enabled"));

        /* A monitor that is attached but asleep, i.e. https://github.com/systemd/systemd/issues/41898. */
        ASSERT_FALSE(drm_connector_is_active("connected", "disabled"));

        ASSERT_FALSE(drm_connector_is_active("disconnected", "enabled"));

        /* A missing attribute tells us nothing, so it shouldn't be interpreted as a display being
         * present. */
        ASSERT_FALSE(drm_connector_is_active(/* status= */ NULL, "enabled"));
        ASSERT_FALSE(drm_connector_is_active("connected", /* enabled= */ NULL));
        ASSERT_FALSE(drm_connector_is_active(/* status= */ NULL, /* enabled= */ NULL));
}

static void process_dock_event(Manager *m, const char *path, const char *action, bool tagged) {
        _cleanup_(sd_device_unrefp) sd_device *d = NULL;
        _cleanup_strv_free_ char **properties = NULL;

        properties = strv_new(path, action, "SUBSYSTEM=usb", "SEQNUM=1", "TAGS=:seat:docked:",
                              tagged ? "CURRENT_TAGS=:seat:docked:" : "CURRENT_TAGS=:seat:");
        ASSERT_NOT_NULL(properties);
        ASSERT_OK(device_new_from_strv(&d, properties));
        ASSERT_OK(manager_process_dock_device(m, d));
}

TEST(dock_devices) {
        Manager m = {};
        const char *a = "DEVPATH=/devices/usb1/1-1", *b = "DEVPATH=/devices/usb1/1-2";

        ASSERT_FALSE(manager_has_docking_station(&m));
        process_dock_event(&m, a, "ACTION=add", /* tagged= */ false);
        ASSERT_FALSE(manager_has_docking_station(&m));
        process_dock_event(&m, a, "ACTION=change", /* tagged= */ true);
        ASSERT_TRUE(manager_has_docking_station(&m));

        /* A rule change can drop the current tag without removing the device. */
        process_dock_event(&m, a, "ACTION=change", /* tagged= */ false);
        ASSERT_FALSE(manager_has_docking_station(&m));
        process_dock_event(&m, a, "ACTION=remove", /* tagged= */ false);

        process_dock_event(&m, a, "ACTION=add", /* tagged= */ true);
        ASSERT_TRUE(manager_has_docking_station(&m));
        process_dock_event(&m, a, "ACTION=change", /* tagged= */ true);
        ASSERT_EQ(set_size(m.dock_devices), 1U);

        process_dock_event(&m, b, "ACTION=add", /* tagged= */ true);
        ASSERT_EQ(set_size(m.dock_devices), 2U);
        process_dock_event(&m, a, "ACTION=remove", /* tagged= */ true);
        ASSERT_TRUE(manager_has_docking_station(&m));
        process_dock_event(&m, b, "ACTION=remove", /* tagged= */ true);
        ASSERT_FALSE(manager_has_docking_station(&m));

        process_dock_event(&m, a, "ACTION=add", /* tagged= */ true);
        ASSERT_TRUE(manager_has_docking_station(&m));
        set_free(m.dock_devices);
}

TEST(dock_switch) {
        Manager m = {};
        Button button = {};

        ASSERT_OK(hashmap_ensure_put(&m.buttons, &string_hash_ops, "event0", &button));
        ASSERT_FALSE(manager_has_docking_station(&m));
        button.docked = true;
        ASSERT_TRUE(manager_has_docking_station(&m));
        button.docked = false;
        ASSERT_FALSE(manager_has_docking_station(&m));
        hashmap_free(m.buttons);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
