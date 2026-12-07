/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-varlink.h"

#include "metrics.h"
#include "report-cgroup.h"

int report_cgroup_tasks_send(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit) {

        /* Each of these is the only value in its family, so they're sent without fields, like the
         * original TasksCurrent family */
        static const struct {
                const char *attribute;
                CGroupMetricFamily family;
        } single_attributes[] = {
                { "pids.current", CGROUP_TASKS_CURRENT },
                { "pids.max",     CGROUP_TASKS_MAX     },
                { "pids.peak",    CGROUP_TASKS_PEAK    },
        };
        static const CGroupKeyedMetric tasks_events[] = {
                { "max", NULL,        CGROUP_TASKS_EVENTS, 1 },
        };
        static const CGroupKeyedMetric tasks_events_local[] = {
                { "max", "max_local", CGROUP_TASKS_EVENTS, 1 },
        };
        int r;

        assert(mf);
        assert(link);
        assert(path);
        assert(unit);

        FOREACH_ELEMENT(a, single_attributes) {
                r = send_cgroup_attribute(mf + a->family, link, path, unit, a->attribute, /* type= */ NULL);
                if (r < 0)
                        return r;
        }

        r = send_cgroup_keyed_attribute(mf, link, path, unit, "pids.events", tasks_events, ELEMENTSOF(tasks_events));
        if (r < 0)
                return r;

        r = send_cgroup_keyed_attribute(mf, link, path, unit, "pids.events.local", tasks_events_local, ELEMENTSOF(tasks_events_local));
        if (r < 0)
                return r;

        return 0;
}
