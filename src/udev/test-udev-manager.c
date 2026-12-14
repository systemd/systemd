/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-device.h"

#include "alloc-util.h"
#include "device-private.h"
#include "strv.h"
#include "tests.h"
#include "udev-config.h"
#include "udev-manager.h"

TEST(devpath_conflict) {
        ASSERT_FALSE(devpath_conflict(NULL, NULL));
        ASSERT_FALSE(devpath_conflict(NULL, "/devices/pci0000:00/0000:00:1c.4"));
        ASSERT_FALSE(devpath_conflict("/devices/pci0000:00/0000:00:1c.4", NULL));
        ASSERT_FALSE(devpath_conflict("/devices/pci0000:00/0000:00:1c.4",
                                      "/devices/pci0000:00/0000:00:00.0"));
        ASSERT_FALSE(devpath_conflict("/devices/virtual/net/veth99", "/devices/virtual/net/veth999"));

        ASSERT_TRUE(devpath_conflict("/devices/pci0000:00/0000:00:1c.4",
                                     "/devices/pci0000:00/0000:00:1c.4"));
        ASSERT_TRUE(devpath_conflict("/devices/pci0000:00/0000:00:1c.4",
                                     "/devices/pci0000:00/0000:00:1c.4/0000:3c:00.0"));
        ASSERT_TRUE(devpath_conflict("/devices/pci0000:00/0000:00:1c.4/0000:3c:00.0/nvme/nvme0/nvme0n1",
                                     "/devices/pci0000:00/0000:00:1c.4/0000:3c:00.0/nvme/nvme0/nvme0n1/nvme0n1p1"));
}

TEST(worker_free_detaches_event) {
        /* worker_free() must clear the back-pointer of the event it is processing, otherwise the event is
         * left referencing the freed worker. This happens e.g. on manager_free(), which frees the workers
         * before the events still referencing them. */

        Worker *worker = ASSERT_PTR(new0(Worker, 1));
        worker->pidref = PIDREF_NULL;

        _cleanup_free_ Event *event = ASSERT_PTR(new0(Event, 1));

        worker->event = event;
        event->worker = worker;

        worker_free(worker);

        ASSERT_NULL(event->worker);
}

static int queue_event(Manager *manager, uint64_t seqnum) {
        _cleanup_strv_free_ char **strv = ASSERT_PTR(strv_new(
                        "ACTION=add",
                        "DEVPATH=/devices/virtual/net/lo",
                        "SUBSYSTEM=net"));
        ASSERT_OK(strv_extendf(&strv, "SEQNUM=%" PRIu64, seqnum));

        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        ASSERT_OK(device_new_from_strv(&dev, strv));
        return event_queue_insert(manager, dev);
}

TEST(event_queue_insert_reorder) {
        /* When an event with a smaller SEQNUM is queued, the blockers of already queued events with larger
         * SEQNUM are dropped. A processed event may be kept alive only as the blocker of such an event,
         * hence dropping the blocker frees it. */

        _cleanup_(manager_freep) Manager *manager = ASSERT_PTR(manager_new());

        ASSERT_OK(queue_event(manager, 1));
        ASSERT_OK(queue_event(manager, 3));

        Event *e1 = ASSERT_PTR(manager->events);
        Event *e3 = ASSERT_PTR(manager->last_event);
        ASSERT_PTR_EQ(e1->event_next, e3);

        event_find_blocker(e3);
        ASSERT_PTR_EQ(e3->blocker, e1);

        /* Once processed, SEQNUM=1 is only referenced by SEQNUM=3, and kept in the list. */
        ASSERT_NULL(event_enter_processed(e1));
        ASSERT_EQ(e1->state, (EventState) EVENT_PROCESSED);
        ASSERT_PTR_EQ(manager->events, e1);
        ASSERT_PTR_EQ(e1->event_next, e3);
        ASSERT_PTR_EQ(manager->last_event, e3);
        ASSERT_PTR_EQ(e3->blocker, e1);

        /* Queueing an already queued SEQNUM fails, and does not drop the blocker of SEQNUM=3. */
        ASSERT_ERROR(queue_event(manager, 1), EALREADY);
        ASSERT_PTR_EQ(manager->events, e1);
        ASSERT_PTR_EQ(e1->event_next, e3);
        ASSERT_PTR_EQ(manager->last_event, e3);
        ASSERT_PTR_EQ(e3->blocker, e1);

        /* Queueing SEQNUM=2 drops the blocker of SEQNUM=3, and SEQNUM=1 is freed. */
        ASSERT_OK(queue_event(manager, 2));
        Event *e2 = ASSERT_PTR(manager->events);
        ASSERT_EQ(e2->seqnum, UINT64_C(2));
        ASSERT_PTR_EQ(e2->event_next, e3);
        ASSERT_PTR_EQ(manager->last_event, e3);
        ASSERT_NULL(e3->blocker);

        event_find_blocker(e3);
        ASSERT_PTR_EQ(e3->blocker, e2);
}

TEST(manager_load_merges_children_max) {
        _cleanup_(manager_freep) Manager *manager = ASSERT_PTR(manager_new());
        char *argv[] = {
                (char*) "systemd-udevd",
                (char*) "--children-max=1",
                NULL,
        };

        ASSERT_OK_POSITIVE(manager_load(manager, ELEMENTSOF(argv) - 1, argv));
        ASSERT_EQ(manager->config.children_max, 1U);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
