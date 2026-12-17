/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <gnu/libc-version.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "sd-id128.h"

#include "alloc-util.h"
#include "apparmor-util.h"
#include "architecture.h"
#include "battery-util.h"
#include "cgroup-util.h"
#include "condition.h"
#include "confidential-virt.h"
#include "cpu-set-util.h"
#include "efivars.h"
#include "env-util.h"
#include "errno-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "hostname-setup.h"
#include "id128-util.h"
#include "ima-util.h"
#include "libaudit-util.h"
#include "limits-util.h"
#include "log.h"
#include "mkdir.h"
#include "nulstr-util.h"
#include "os-util.h"
#include "path-util.h"
#include "psi-util.h"
#include "rm-rf.h"
#include "runtime-scope.h"
#include "selinux-util.h"
#include "smack-util.h"
#include "stdio-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "tomoyo-util.h"
#include "uid-classification.h"
#include "user-util.h"
#include "virt.h"

TEST(condition_test_list) {
        Condition *condition, *sibling;
        Architecture arch, other_arch;

        ASSERT_OK(arch = uname_architecture());

        ASSERT_OK_POSITIVE(condition_test_list(/* first= */ NULL, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ true, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_ARCHITECTURE, architecture_to_string(arch), /* trigger= */ true, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_POSITIVE(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_ARCHITECTURE, architecture_to_string(arch), /* trigger= */ true, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ true, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_POSITIVE(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ true, /* negate= */ false)));
        ASSERT_ERROR(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ true, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_PATH_EXISTS, "/thiscertainlywontexist", /* trigger= */ false, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_ZERO(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ true, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_PATH_EXISTS, "/bin/sh", /* trigger= */ false, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_ERROR(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL), EINVAL);
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS, "/thiscertainlywontexist", /* trigger= */ false, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ false, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_ZERO(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_PATH_EXISTS, "/thiscertainlywontexist", /* trigger= */ false, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_ZERO(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS, "/bin/sh", /* trigger= */ false, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_ARCHITECTURE, architecture_to_string(arch), /* trigger= */ false, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_POSITIVE(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_ARCHITECTURE, architecture_to_string(arch), /* trigger= */ true, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_ERROR(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL), EINVAL);
        condition_free_list(condition);

        other_arch = arch == ARCHITECTURE_X86_64 ? ARCHITECTURE_X86 : ARCHITECTURE_X86_64;
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_NOT_NULL((sibling = condition_new(CONDITION_ARCHITECTURE, architecture_to_string(other_arch), /* trigger= */ true, /* negate= */ false)));
        LIST_APPEND(conditions, condition, sibling);
        ASSERT_OK_ZERO(condition_test_list(condition, environ, RUNTIME_SCOPE_SYSTEM, /* to_string= */ NULL, /* logger= */ NULL, /* userdata= */ NULL));
        condition_free_list(condition);
}

TEST(condition_test_path) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        Condition *condition;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS, "/bin/sh", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS, "/bin/s?", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS_GLOB, "/bin/s?", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS_GLOB, "/bin/s?", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS, "/thiscertainlywontexist", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_EXISTS, "/thiscertainlywontexist", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_DIRECTORY, "/bin", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_DIRECTORY_NOT_EMPTY, "/bin", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FILE_NOT_EMPTY, "/bin/sh", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FILE_IS_EXECUTABLE, "/bin/sh", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FILE_IS_EXECUTABLE, "/etc/passwd", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_MOUNT_POINT, "/proc", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_MOUNT_POINT, "/", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_MOUNT_POINT, t, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_READ_WRITE, "/tmp", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_ENCRYPTED, "/sys", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        if (access("/run/dbus/system_bus_socket", F_OK) >= 0) {
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_SOCKET, "/run/dbus/system_bus_socket", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
        }

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_SOCKET, "/sys", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_PATH_IS_SYMBOLIC_LINK, "/dev/stdout", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_control_group_hierarchy) {
        Condition *condition;

        ASSERT_NOT_NULL(condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, "v1", /* trigger= */ false, /* negate= */ false));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL(condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, "v2", /* trigger= */ false, /* negate= */ false));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_control_group_controller_v1) {
        Condition *condition;

        /* Unlike other unknown controllers, the ones of cgroup v1 make the condition fail */
        FOREACH_STRING(s, "cpuacct", "blkio", "devices", "cpu cpuacct", "thisisnotarealcontroller devices") {
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, s, /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, s, /* trigger= */ false, /* negate= */ true)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
        }
}

TEST(condition_test_control_group_controller) {
        Condition *condition;
        CGroupMask system_mask;
        _cleanup_free_ char *controller_name = NULL;

        if (cg_is_available() <= 0)
                return (void) log_tests_skipped("cgroupfs v2 is not mounted");

        /* Invalid controllers are ignored */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, "thisisnotarealcontroller", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, "thisisnotarealcontroller", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_OK(cg_mask_supported(&system_mask));

        /* Individual valid controllers one by one */
        for (CGroupController controller = 0; controller < _CGROUP_CONTROLLER_MAX; controller++) {
                const char *local_controller_name = cgroup_controller_to_string(controller);
                log_info("chosen controller is '%s'", local_controller_name);
                if (system_mask & CGROUP_CONTROLLER_TO_MASK(controller)) {
                        log_info("this controller is available");
                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, local_controller_name, /* trigger= */ false, /* negate= */ false)));
                        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        condition_free(condition);

                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, local_controller_name, /* trigger= */ false, /* negate= */ true)));
                        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        condition_free(condition);
                } else {
                        log_info("this controller is unavailable");
                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, local_controller_name, /* trigger= */ false, /* negate= */ false)));
                        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        condition_free(condition);

                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, local_controller_name, /* trigger= */ false, /* negate= */ true)));
                        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        condition_free(condition);
                }
        }

        /* Multiple valid controllers at the same time */
        ASSERT_OK(cg_mask_to_string(system_mask, &controller_name));

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, strempty(controller_name), /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CONTROL_GROUP_CONTROLLER, strempty(controller_name), /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_ac_power) {
        Condition *condition;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_AC_POWER, "true", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), on_ac_power());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_AC_POWER, "false", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_NE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), on_ac_power());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_AC_POWER, "false", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), on_ac_power());
        condition_free(condition);
}

TEST(condition_test_host) {
        _cleanup_free_ char *hostname = NULL;
        Condition *condition;
        sd_id128_t id;
        int r;

        r = sd_id128_get_machine(&id);
        if (ERRNO_IS_NEG_MACHINE_ID_UNSET(r))
                return (void) log_tests_skipped("/etc/machine-id missing");
        ASSERT_OK(r);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_HOST, SD_ID128_TO_STRING(id), /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_HOST, "garbage value jjjjjjjjjjjjjj", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_HOST, SD_ID128_TO_STRING(id), /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((hostname = gethostname_malloc()));

        /* if hostname looks like an id128 then skip testing it */
        if (id128_is_valid(hostname))
                return (void) log_notice("hostname is an id128, skipping test");

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_HOST, hostname, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_fraction) {
        Condition *condition;
        int r;

        /* The 0%/100% boundaries are deterministic and short-circuit before the machine ID is even
         * read, so these run everywhere. */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, "0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, "100%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* A tag does not change the boundary behaviour. */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, "sometag 0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, "sometag 100%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Negation flips the boundaries. */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, "100%", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, "0%", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Malformed values must propagate an error rather than silently passing or failing. */
        FOREACH_STRING(bad,
                       "",                  /* empty */
                       "abc",               /* not a number */
                       "30",                /* missing percent sign */
                       "30 %",              /* percent token is just '%' */
                       "150%",              /* out of range */
                       "tag 30% extra",     /* trailing garbage */
                       "a b 30%") {         /* unquoted multi-word tag → trailing garbage */
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, bad, /* trigger= */ false, /* negate= */ false)));
                ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
        }

        sd_id128_t id;
        r = sd_id128_get_machine(&id);
        if (ERRNO_IS_NEG_MACHINE_ID_UNSET(r))
                return (void) log_tests_skipped("/etc/machine-id missing");
        ASSERT_OK(r);

        /* Distribution check: for a fixed machine ID, varying the tag spreads results uniformly, so
         * about PERCENT of the tags match. This is the statistical dual of the production scenario,
         * where the tag is fixed and the machine ID varies across a fleet, and it also pins down the
         * direction of the comparison (a higher percentage matches more, not fewer). The result is
         * deterministic for a given machine ID, and the slack is many standard deviations wide, so
         * this does not flake. */
        static const unsigned percentages[] = { 1, 20, 50, 80 };
        FOREACH_ELEMENT(pct, percentages) {
                const unsigned n = 10000, slack = 3 * n / 100;  /* ±3 percentage points */
                unsigned match = 0;

                for (unsigned i = 0; i < n; i++) {
                        char param[64];
                        xsprintf(param, "tag-%u %u%%", i, *pct);

                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FRACTION, param, /* trigger= */ false, /* negate= */ false)));
                        r = ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        match += r > 0;
                        condition_free(condition);
                }

                unsigned expected = *pct * n / 100;
                ASSERT_TRUE(match + slack >= expected);
                ASSERT_TRUE(expected + slack >= match);
        }
}

TEST(condition_test_architecture) {
        Condition *condition;
        const char *sa;
        Architecture a;

        ASSERT_OK(a = uname_architecture());
        ASSERT_NOT_NULL((sa = architecture_to_string(a)));

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_ARCHITECTURE, sa, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_ARCHITECTURE, "garbage value", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_ARCHITECTURE, sa, /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_firmware) {
        Condition *condition;

        /* Empty parameter */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* uefi parameter */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "uefi", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), is_efi_boot());
        condition_free(condition);
}

TEST(condition_test_firmware_device_tree) {
        Condition *condition;
        bool is_device_tree_system;

        /* device-tree parameter */
        is_device_tree_system = access("/sys/firmware/devicetree/", F_OK) == 0;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "device-tree", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), is_device_tree_system);
        condition_free(condition);

        /* device-tree-compatible parameter */
        if (!is_device_tree_system) {
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "device-tree-compatible()", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
        } else {
                _cleanup_free_ char *dtcompat = NULL;
                _cleanup_strv_free_ char **dtcompatlist = NULL;
                size_t dtcompat_size;
                int r;

                r = read_full_virtual_file("/proc/device-tree/compatible", &dtcompat, &dtcompat_size);
                if (r < 0) {
                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "device-tree-compatible()", /* trigger= */ false, /* negate= */ false)));
                        if (r == -ENOENT)
                                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        else
                                ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        condition_free(condition);
                        return;
                }

                dtcompatlist = strv_parse_nulstr(dtcompat, dtcompat_size);

                STRV_FOREACH(c, dtcompatlist) {
                        _cleanup_free_ char *expression = NULL;

                        ASSERT_NOT_NULL((expression = strjoin("device-tree-compatible(", *c, ")")));
                        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
                        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                        condition_free(condition);
                }
        }
}

TEST(condition_test_firmware_smbios) {
        Condition *condition;
        _cleanup_free_ char *bios_vendor = NULL, *bios_version = NULL;
        const char *expression;

        /* smbios-field parameter */
        /* Test some malformed smbios-field arguments */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field()", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed=)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(malformed=)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(not_existing=nothing garbage)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        /* Test not existing SMBIOS field */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, "smbios-field(not_existing=nothing)", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Test with bios_vendor, if available */
        if (read_virtual_file("/sys/class/dmi/id/bios_vendor", SIZE_MAX, &bios_vendor, /* ret_size= */ NULL) <= 0)
                return;

        /* remove trailing newline */
        strstrip(bios_vendor);

        /* Check if the bios_vendor contains any spaces we should quote */
        const char *quote = strchr(bios_vendor, ' ') ? "\"" : "";

        /* Test equality / inequality using fnmatch() */
        expression = strjoina("smbios-field(bios_vendor $= ", quote,  bios_vendor, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_vendor$=", quote, bios_vendor, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_vendor !$= ", quote, bios_vendor, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_vendor!$=", quote, bios_vendor, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_vendor $= ", quote,  bios_vendor, "*", quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Test version comparison with bios_version, if available */
        if (read_virtual_file("/sys/class/dmi/id/bios_version", SIZE_MAX, &bios_version, /* ret_size= */ NULL) <= 0)
                return;

        /* remove trailing newline */
        strstrip(bios_version);

        /* Check if the bios_version contains any spaces we should quote */
        quote = strchr(bios_version, ' ') ? "\"" : "";

        expression = strjoina("smbios-field(bios_version = ", quote, bios_version, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_version != ", quote, bios_version, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_version <= ", quote, bios_version, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_version >= ", quote, bios_version, quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_version < ", quote, bios_version, ".1", quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        expression = strjoina("smbios-field(bios_version > ", quote, bios_version, ".1", quote, ")");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_FIRMWARE, expression, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_kernel_command_line) {
        Condition *condition;
        int r;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_KERNEL_COMMAND_LINE, "thisreallyshouldntbeonthekernelcommandline", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        if (ERRNO_IS_PRIVILEGE(r))
                return;
        ASSERT_OK_ZERO(r);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_KERNEL_COMMAND_LINE, "andthis=neither", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_kernel_version) {
        Condition *condition;
        struct utsname u;
        const char *v;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "*thisreallyshouldntbeinthekernelversion*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* An artificially empty condition. It evaluates to true, but normally
         * such condition cannot be created, because the condition list is reset instead. */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_OK_ERRNO(uname(&u));

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, u.release, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        strshorten(u.release, 4);
        strcpy(strchr(u.release, 0), "*");

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, u.release, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* 0.1.2 would be a very very very old kernel */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "> 0.1.2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, ">0.1.2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "'>0.1.2' '<9.0.0'", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "> 0.1.2 < 9.0.0", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, ">", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, ">= 0.1.2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "< 0.1.2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "<= 0.1.2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "= 0.1.2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* 4711.8.15 is a very very very future kernel */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "< 4711.8.15", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "<= 4711.8.15", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "= 4711.8.15", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "> 4711.8.15", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, " >= 4711.8.15", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_OK_ERRNO(uname(&u));

        v = strjoina(">=", u.release);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("=  ", u.release);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("<=", u.release);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("> ", u.release);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("<   ", u.release);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_version) {
        Condition *condition;
        const char *v;
        char ver[8];

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd *thisreallyshouldntbeinthesystemdversion*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd *", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* An artificially empty condition. It evaluates to true, but normally
         * such condition cannot be created, because the condition list is reset instead. */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* 42 would be a very very very old systemd release */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd > 42", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd>42", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd '>42' '<9000'", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd > 42 < 9000", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd>", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd >= 42", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd < 42", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd <= 42", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd = 42", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* 9000 is a very very very future systemd release */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd < 9000", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd <= 9000", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd = 9000", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd > 9000", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "systemd >= 9000", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        xsprintf(ver, "%d", PROJECT_VERSION);

        v = strjoina("systemd>=", ver);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("systemd =  ", ver);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("systemd<=", ver);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("systemd > ", ver);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("systemd  <   ", ver);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Test glibc version */
        bool has = !isempty(gnu_get_libc_version());

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "glibc > 1", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), has);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "glibc < 2", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), !has);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "glibc < 9999", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "glibc > 9999", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        v = strjoina("glibc = ", gnu_get_libc_version());
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        if (has)
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        else
                ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        v = strjoina("glibc != ", gnu_get_libc_version());
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, v, /* trigger= */ false, /* negate= */ false)));
        if (has)
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        else
                ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "glibc $= ?*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), has);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VERSION, "glibc !$= ?*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), !has);
        condition_free(condition);
}

TEST(condition_test_credential) {
        _cleanup_(rm_rf_physical_and_freep) char *n1 = NULL, *n2 = NULL;
        _cleanup_free_ char *d1 = NULL, *d2 = NULL, *j = NULL;
        Condition *condition;

        ASSERT_OK(free_and_strdup(&d1, getenv("CREDENTIALS_DIRECTORY")));
        ASSERT_OK(free_and_strdup(&d2, getenv("ENCRYPTED_CREDENTIALS_DIRECTORY")));

        ASSERT_OK_ERRNO(unsetenv("CREDENTIALS_DIRECTORY"));
        ASSERT_OK_ERRNO(unsetenv("ENCRYPTED_CREDENTIALS_DIRECTORY"));

        /* Without a scope, only the credential directories from the environment are checked, which keeps
         * this independent of the host's credential stores. Those are covered by the next test. */

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "definitelymissing", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, _RUNTIME_SCOPE_INVALID));
        condition_free(condition);

        /* invalid */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "..", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, _RUNTIME_SCOPE_INVALID));
        condition_free(condition);

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &n1));
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &n2));

        ASSERT_OK_ERRNO(setenv("CREDENTIALS_DIRECTORY", n1, /* overwrite= */ true));
        ASSERT_OK_ERRNO(setenv("ENCRYPTED_CREDENTIALS_DIRECTORY", n2, /* overwrite= */ true));

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "stillmissing", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, _RUNTIME_SCOPE_INVALID));
        condition_free(condition);

        ASSERT_NOT_NULL((j = path_join(n1, "existing")));
        ASSERT_OK(touch(j));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "existing", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, _RUNTIME_SCOPE_INVALID));
        condition_free(condition);
        free(j);

        ASSERT_NOT_NULL((j = path_join(n2, "existing-encrypted")));
        ASSERT_OK(touch(j));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "existing-encrypted", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, _RUNTIME_SCOPE_INVALID));
        condition_free(condition);

        ASSERT_OK(set_unset_env("CREDENTIALS_DIRECTORY", d1, /* overwrite= */ true));
        ASSERT_OK(set_unset_env("ENCRYPTED_CREDENTIALS_DIRECTORY", d2, /* overwrite= */ true));
}

TEST(condition_test_credential_store) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *saved = NULL, *j = NULL;
        Condition *condition;

        /* The user scope credential stores are below $XDG_CONFIG_HOME, which we can redirect */
        ASSERT_OK(free_and_strdup(&saved, getenv("XDG_CONFIG_HOME")));
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        ASSERT_OK_ERRNO(setenv("XDG_CONFIG_HOME", t, /* overwrite= */ true));

        ASSERT_NOT_NULL((j = path_join(t, "credstore", "instore")));
        ASSERT_OK(mkdir_parents(j, 0700));
        ASSERT_OK(touch(j));
        j = mfree(j);

        ASSERT_NOT_NULL((j = path_join(t, "credstore.encrypted", "instore-encrypted")));
        ASSERT_OK(mkdir_parents(j, 0700));
        ASSERT_OK(touch(j));

        FOREACH_STRING(name, "instore", "instore-encrypted") {
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, name, /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_USER));
                /* without a service manager scope, the credential stores are not searched */
                ASSERT_OK_ZERO(condition_test(condition, environ, _RUNTIME_SCOPE_INVALID));
                condition_free(condition);
        }

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "notinstore", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_USER));
        condition_free(condition);

        ASSERT_OK(set_unset_env("XDG_CONFIG_HOME", saved, /* overwrite= */ true));
}

TEST(condition_test_credential_store_error) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *saved_config = NULL, *saved_runtime = NULL, *config = NULL, *j = NULL;
        Condition *condition;

        /* A broken credential store must not hide a match in a later one. $XDG_CONFIG_HOME/credstore is
         * searched before $XDG_RUNTIME_DIR/credstore; make the former a file, so that it fails with ENOTDIR
         * (unlike EACCES, this also works as root). */
        ASSERT_OK(free_and_strdup(&saved_config, getenv("XDG_CONFIG_HOME")));
        ASSERT_OK(free_and_strdup(&saved_runtime, getenv("XDG_RUNTIME_DIR")));
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        ASSERT_NOT_NULL((config = path_join(t, "config")));
        ASSERT_OK_ERRNO(setenv("XDG_CONFIG_HOME", config, /* overwrite= */ true));
        ASSERT_OK_ERRNO(setenv("XDG_RUNTIME_DIR", t, /* overwrite= */ true));

        ASSERT_NOT_NULL((j = path_join(config, "credstore")));
        ASSERT_OK(mkdir_parents(j, 0700));
        ASSERT_OK(touch(j));
        j = mfree(j);

        ASSERT_NOT_NULL((j = path_join(t, "credstore", "inruntime")));
        ASSERT_OK(mkdir_parents(j, 0700));
        ASSERT_OK(touch(j));

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "inruntime", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_USER));
        condition_free(condition);

        /* if it is not found anywhere, the error is reported */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "nowhere", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_USER), ENOTDIR);
        condition_free(condition);

        ASSERT_OK(set_unset_env("XDG_CONFIG_HOME", saved_config, /* overwrite= */ true));
        ASSERT_OK(set_unset_env("XDG_RUNTIME_DIR", saved_runtime, /* overwrite= */ true));
}

TEST(condition_test_credential_store_inaccessible) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *saved_config = NULL, *saved_creds = NULL, *store = NULL, *own = NULL, *j = NULL;
        Condition *condition;

        if (geteuid() == 0)
                return (void) log_tests_skipped("root can access any directory");

        /* Credentials in a credential store that the caller cannot access are just invisible, while an
         * inaccessible own credentials directory is still an error. */
        ASSERT_OK(free_and_strdup(&saved_config, getenv("XDG_CONFIG_HOME")));
        ASSERT_OK(free_and_strdup(&saved_creds, getenv("CREDENTIALS_DIRECTORY")));
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &t));
        ASSERT_OK_ERRNO(setenv("XDG_CONFIG_HOME", t, /* overwrite= */ true));
        ASSERT_OK_ERRNO(unsetenv("CREDENTIALS_DIRECTORY"));

        ASSERT_NOT_NULL((store = path_join(t, "credstore")));
        ASSERT_NOT_NULL((j = path_join(store, "hidden")));
        ASSERT_OK(mkdir_parents(j, 0700));
        ASSERT_OK(touch(j));
        ASSERT_OK_ERRNO(chmod(store, 0000));

        FOREACH_STRING(name, "hidden", "nowhere") {
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, name, /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_USER));
                condition_free(condition);
        }

        ASSERT_NOT_NULL((own = path_join(t, "own")));
        ASSERT_OK_ERRNO(mkdir(own, 0000));
        ASSERT_OK_ERRNO(setenv("CREDENTIALS_DIRECTORY", own, /* overwrite= */ true));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CREDENTIAL, "nowhere", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_USER), EACCES);
        condition_free(condition);

        /* let the cleanup remove everything */
        ASSERT_OK_ERRNO(chmod(store, 0700));
        ASSERT_OK_ERRNO(chmod(own, 0700));

        ASSERT_OK(set_unset_env("XDG_CONFIG_HOME", saved_config, /* overwrite= */ true));
        ASSERT_OK(set_unset_env("CREDENTIALS_DIRECTORY", saved_creds, /* overwrite= */ true));
}

TEST(condition_test_cpufeature) {
        Condition *condition;

        switch (uname_architecture()) {
        case ARCHITECTURE_X86:
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "fpu", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "x86.fpu", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "bogus.fpu", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
                break;
        case ARCHITECTURE_X86_64:
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "fpu", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "x86-64.fpu", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "bogus.fpu", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
                break;
        case ARCHITECTURE_ARM64: {
                int expected = native_architecture() == ARCHITECTURE_ARM64;

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "fp", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), expected);
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "asimd", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), expected);
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "arm64.asimd", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), expected);
                condition_free(condition);

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "bogus.asimd", /* trigger= */ false, /* negate= */ false)));
                ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
                condition_free(condition);
                break;
        }
        default:
                ;
        }

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "bogus.featurethatshouldnotexist", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "somecpufeaturethatreallydoesntmakesense", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_FEATURE, "a", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_security) {
        Condition *condition;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "garbage oifdsjfoidsjoj", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "selinux", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_NE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), mac_selinux_use());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "apparmor", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), mac_apparmor_use());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "tomoyo", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), mac_tomoyo_use());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "ima", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), use_ima());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "smack", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), mac_smack_use());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "audit", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), use_audit());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "uefi-secureboot", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), is_efi_secure_boot());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_SECURITY, "cvm", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM),
                     (detect_confidential_virtualization() != CONFIDENTIAL_VIRTUALIZATION_NONE));
        condition_free(condition);
}

TEST(print_securities) {
        log_info("------ enabled security technologies ------");
        log_info("SELinux: %s", yes_no(mac_selinux_use()));
        log_info("AppArmor: %s", yes_no(mac_apparmor_use()));
        log_info("Tomoyo: %s", yes_no(mac_tomoyo_use()));
        log_info("IMA: %s", yes_no(use_ima()));
        log_info("SMACK: %s", yes_no(mac_smack_use()));
        log_info("Audit: %s", yes_no(use_audit()));
        log_info("UEFI secure boot: %s", yes_no(is_efi_secure_boot()));
        log_info("Confidential VM: %s", yes_no
                 (detect_confidential_virtualization() != CONFIDENTIAL_VIRTUALIZATION_NONE));
        log_info("-------------------------------------------");
}

TEST(condition_test_virtualization) {
        Condition *condition;
        int r;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VIRTUALIZATION, "garbage oifdsjfoidsjoj", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        if (ERRNO_IS_PRIVILEGE(r))
                return;
        log_info("ConditionVirtualization=garbage → %i", r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VIRTUALIZATION, "container", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionVirtualization=container → %i", r);
        ASSERT_OK_EQ(r, !!detect_container());
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VIRTUALIZATION, "vm", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionVirtualization=vm → %i", r);
        ASSERT_OK_EQ(r, (detect_vm() && !detect_container()));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_VIRTUALIZATION, "private-users", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionVirtualization=private-users → %i", r);
        ASSERT_OK_EQ(r, !!running_in_userns());
        condition_free(condition);

        NULSTR_FOREACH(virt,
                       "kvm\0"
                       "amazon\0"
                       "qemu\0"
                       "bochs\0"
                       "xen\0"
                       "uml\0"
                       "vmware\0"
                       "oracle\0"
                       "microsoft\0"
                       "zvm\0"
                       "parallels\0"
                       "bhyve\0"
                       "vm_other\0") {

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_VIRTUALIZATION, virt, /* trigger= */ false, /* negate= */ false)));
                r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
                log_info("ConditionVirtualization=%s → %i", virt, r);
                ASSERT_OK(r);
                condition_free(condition);
        }
}

TEST(condition_test_user) {
        Condition *condition;
        char* uid;
        char* username;
        int r;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, "garbage oifdsjfoidsjoj", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=garbage → %i", r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);

        ASSERT_OK_POSITIVE(asprintf(&uid, "%"PRIu32, UINT32_C(0xFFFF)));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, uid, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=%s → %i", uid, r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);
        free(uid);

        ASSERT_OK_POSITIVE(asprintf(&uid, "%u", (unsigned)getuid()));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, uid, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=%s → %i", uid, r);
        ASSERT_OK_POSITIVE(r);
        condition_free(condition);
        free(uid);

        ASSERT_OK_POSITIVE(asprintf(&uid, "%u", (unsigned)getuid()+1));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, uid, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=%s → %i", uid, r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);
        free(uid);

        ASSERT_NOT_NULL((username = getusername_malloc()));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, username, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=%s → %i", username, r);
        ASSERT_OK_POSITIVE(r);
        condition_free(condition);
        free(username);

        username = (char*)(geteuid() == 0 ? NOBODY_USER_NAME : "root");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, username, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=%s → %i", username, r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_USER, "@system", /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionUser=@system → %i", r);
        if (uid_is_system(getuid()) || uid_is_system(geteuid()))
                ASSERT_OK_POSITIVE(r);
        else
                ASSERT_OK_ZERO(r);
        condition_free(condition);
}

TEST(condition_test_group) {
        Condition *condition;
        char gid[DECIMAL_STR_MAX(uint32_t)];
        gid_t *gids, max_gid;
        int ngroups, r, i;
        int ngroups_max;

        xsprintf(gid, "%u", UINT32_C(0xFFFF));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_GROUP, gid, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionGroup=%s → %i", gid, r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);

        xsprintf(gid, "%u", getgid());
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_GROUP, gid, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionGroup=%s → %i", gid, r);
        ASSERT_OK_POSITIVE(r);
        condition_free(condition);

        ngroups_max = ASSERT_OK(sysconf_ngroups_max());
        ASSERT_GT(ngroups_max, 0);

        gids = newa(gid_t, ngroups_max);

        ngroups = ASSERT_OK_ERRNO(getgroups(ngroups_max, gids));

        max_gid = getgid();
        for (i = 0; i < ngroups; i++) {
                _cleanup_free_ char *name = NULL;

                xsprintf(gid, "%u", gids[i]);
                ASSERT_NOT_NULL((condition = condition_new(CONDITION_GROUP, gid, /* trigger= */ false, /* negate= */ false)));
                r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
                log_info("ConditionGroup=%s → %i", gid, r);
                ASSERT_OK_POSITIVE(r);
                condition_free(condition);
                max_gid = gids[i] > max_gid ? gids[i] : max_gid;

                ASSERT_NOT_NULL((name = gid_to_name(gids[i])));
                if (STR_IN_SET(name, "sbuild", "buildd"))
                        return; /* Debian package build in chroot, groupnames won't match, skip */

                ASSERT_NOT_NULL((condition = condition_new(CONDITION_GROUP, name, /* trigger= */ false, /* negate= */ false)));
                r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
                log_info("ConditionGroup=%s → %i", name, r);
                ASSERT_OK_POSITIVE(r);
                condition_free(condition);
                max_gid = gids[i] > max_gid ? gids[i] : max_gid;
        }

        xsprintf(gid, "%u", max_gid + 1);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_GROUP, gid, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionGroup=%s → %i", gid, r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);

        /* In an unprivileged user namespace with the current user mapped to root, all the auxiliary groups
         * of the user will be mapped to the nobody group, which means the user in the user namespace is in
         * both the root and the nobody group, meaning the next test can't work, so let's skip it in that
         * case. */
        if (in_group(NOBODY_GROUP_NAME) && in_group("root"))
                return (void) log_tests_skipped("user is in both root and nobody group");

        const char *groupname = getegid() == 0 ? NOBODY_GROUP_NAME : "root";
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_GROUP, groupname, /* trigger= */ false, /* negate= */ false)));
        r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
        log_info("ConditionGroup=%s → %i", groupname, r);
        ASSERT_OK_ZERO(r);
        condition_free(condition);
}

static void test_condition_test_cpus_one(const char *s, bool result) {
        Condition *condition;

        log_debug("%s=%s", condition_type_to_string(CONDITION_CPUS), s);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPUS, s, /* trigger= */ false, /* negate= */ false)));

        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), result);
        condition_free(condition);
}

TEST(condition_test_cpus) {
        _cleanup_free_ char *t = NULL;
        int cpus;

        cpus = ASSERT_OK(cpus_in_affinity_mask());

        test_condition_test_cpus_one("> 0", /* result= */ true);
        test_condition_test_cpus_one(">= 0", /* result= */ true);
        test_condition_test_cpus_one("!= 0", /* result= */ true);
        test_condition_test_cpus_one("<= 0", /* result= */ false);
        test_condition_test_cpus_one("< 0", /* result= */ false);
        test_condition_test_cpus_one("= 0", /* result= */ false);

        test_condition_test_cpus_one("> 100000", /* result= */ false);
        test_condition_test_cpus_one("= 100000", /* result= */ false);
        test_condition_test_cpus_one(">= 100000", /* result= */ false);
        test_condition_test_cpus_one("< 100000", /* result= */ true);
        test_condition_test_cpus_one("!= 100000", /* result= */ true);
        test_condition_test_cpus_one("<= 100000", /* result= */ true);

        ASSERT_OK(asprintf(&t, "= %i", cpus));
        test_condition_test_cpus_one(t, /* result= */ true);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "<= %i", cpus));
        test_condition_test_cpus_one(t, /* result= */ true);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, ">= %i", cpus));
        test_condition_test_cpus_one(t, /* result= */ true);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "!= %i", cpus));
        test_condition_test_cpus_one(t, /* result= */ false);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "< %i", cpus));
        test_condition_test_cpus_one(t, /* result= */ false);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "> %i", cpus));
        test_condition_test_cpus_one(t, /* result= */ false);
        t = mfree(t);
}

static void test_condition_test_memory_one(const char *s, bool result) {
        Condition *condition;

        log_debug("%s=%s", condition_type_to_string(CONDITION_MEMORY), s);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY, s, /* trigger= */ false, /* negate= */ false)));

        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), result);
        condition_free(condition);
}

TEST(condition_test_memory) {
        _cleanup_free_ char *t = NULL;
        uint64_t memory;

        memory = physical_memory();

        test_condition_test_memory_one("> 0", /* result= */ true);
        test_condition_test_memory_one(">= 0", /* result= */ true);
        test_condition_test_memory_one("!= 0", /* result= */ true);
        test_condition_test_memory_one("<= 0", /* result= */ false);
        test_condition_test_memory_one("< 0", /* result= */ false);
        test_condition_test_memory_one("= 0", /* result= */ false);

        test_condition_test_memory_one("> 18446744073709547520", /* result= */ false);
        test_condition_test_memory_one("= 18446744073709547520", /* result= */ false);
        test_condition_test_memory_one(">= 18446744073709547520", /* result= */ false);
        test_condition_test_memory_one("< 18446744073709547520", /* result= */ true);
        test_condition_test_memory_one("!= 18446744073709547520", /* result= */ true);
        test_condition_test_memory_one("<= 18446744073709547520", /* result= */ true);

        test_condition_test_memory_one("> 100T", /* result= */ false);
        test_condition_test_memory_one("= 100T", /* result= */ false);
        test_condition_test_memory_one(">= 100T", /* result= */ false);
        test_condition_test_memory_one("< 100T", /* result= */ true);
        test_condition_test_memory_one("!= 100T", /* result= */ true);
        test_condition_test_memory_one("<= 100T", /* result= */ true);

        test_condition_test_memory_one("> 100 T", /* result= */ false);
        test_condition_test_memory_one("= 100 T", /* result= */ false);
        test_condition_test_memory_one(">= 100 T", /* result= */ false);
        test_condition_test_memory_one("< 100 T", /* result= */ true);
        test_condition_test_memory_one("!= 100 T", /* result= */ true);
        test_condition_test_memory_one("<= 100 T", /* result= */ true);

        test_condition_test_memory_one("> 100 T 1 G", /* result= */ false);
        test_condition_test_memory_one("= 100 T 1 G", /* result= */ false);
        test_condition_test_memory_one(">= 100 T 1 G", /* result= */ false);
        test_condition_test_memory_one("< 100 T 1 G", /* result= */ true);
        test_condition_test_memory_one("!= 100 T 1 G", /* result= */ true);
        test_condition_test_memory_one("<= 100 T 1 G", /* result= */ true);

        ASSERT_OK(asprintf(&t, "= %" PRIu64, memory));
        test_condition_test_memory_one(t, /* result= */ true);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "<= %" PRIu64, memory));
        test_condition_test_memory_one(t, /* result= */ true);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, ">= %" PRIu64, memory));
        test_condition_test_memory_one(t, /* result= */ true);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "!= %" PRIu64, memory));
        test_condition_test_memory_one(t, /* result= */ false);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "< %" PRIu64, memory));
        test_condition_test_memory_one(t, /* result= */ false);
        t = mfree(t);

        ASSERT_OK(asprintf(&t, "> %" PRIu64, memory));
        test_condition_test_memory_one(t, /* result= */ false);
        t = mfree(t);
}

static void test_condition_test_environment_one(const char *s, bool result) {
        Condition *condition;

        log_debug("%s=%s", condition_type_to_string(CONDITION_ENVIRONMENT), s);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_ENVIRONMENT, s, /* trigger= */ false, /* negate= */ false)));

        ASSERT_OK_EQ(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), result);
        condition_free(condition);
}

TEST(condition_test_environment) {
        ASSERT_OK_ERRNO(setenv("EXISTINGENVVAR", "foo", false));

        test_condition_test_environment_one("MISSINGENVVAR", /* result= */ false);
        test_condition_test_environment_one("MISSINGENVVAR=foo", /* result= */ false);
        test_condition_test_environment_one("MISSINGENVVAR=", /* result= */ false);

        test_condition_test_environment_one("EXISTINGENVVAR", /* result= */ true);
        test_condition_test_environment_one("EXISTINGENVVAR=foo", /* result= */ true);
        test_condition_test_environment_one("EXISTINGENVVAR=bar", /* result= */ false);
        test_condition_test_environment_one("EXISTINGENVVAR=", /* result= */ false);
}

TEST(condition_test_os_release) {
        _cleanup_strv_free_ char **os_release_pairs = NULL;
        _cleanup_free_ char *version_id = NULL;
        const char *key_value_pair;
        Condition *condition;

        /* Should not happen, but it's a test so we don't know the environment. */
        if (load_os_release_pairs(/* root= */ NULL, &os_release_pairs) < 0)
                return;
        if (strv_length(os_release_pairs) < 2)
                return;

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "_THISHOPEFULLYWONTEXIST=01234 56789", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRONG FORMAT", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRONG!<>=FORMAT", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRONG FORMAT=", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRONG =FORMAT", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRONG = FORMAT", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRONGFORMAT=   ", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "WRO NG=FORMAT", /* trigger= */ false, /* negate= */ false)));
        ASSERT_ERROR(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM), EINVAL);
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Test shell style globs */

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "ID_LIKE$=*THISHOPEFULLYWONTEXIST*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "ID_THISHOPEFULLYWONTEXIST$=*rhel*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "ID_LIKE!$=*THISHOPEFULLYWONTEXIST*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, "ID_THISHOPEFULLYWONTEXIST!$=*rhel*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* load_os_release_pairs() removes quotes, we have to add them back,
         * otherwise we get a string: "PRETTY_NAME=Debian GNU/Linux 10 (buster)"
         * which is wrong, as the value is not quoted anymore. */
        const char *quote = strchr(os_release_pairs[1], ' ') ? "\"" : "";
        key_value_pair = strjoina(os_release_pairs[0], "=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina(os_release_pairs[0], "!=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Test fnmatch() operators */
        key_value_pair = strjoina(os_release_pairs[0], "$=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina(os_release_pairs[0], "!$=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Some distros (eg: Arch) do not set VERSION_ID */
        if (parse_os_release(NULL, "VERSION_ID", &version_id) <= 0)
                return;

        key_value_pair = strjoina("VERSION_ID", "=", version_id);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "!=", version_id);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "<=", version_id);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", ">=", version_id);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "<", version_id, ".1");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", ">", version_id, ".1");
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "=", version_id, " ", os_release_pairs[0], "=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "!=", version_id, " ", os_release_pairs[0], "=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "=", version_id, " ", os_release_pairs[0], "!=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "!=", version_id, " ", os_release_pairs[0], "!=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        key_value_pair = strjoina("VERSION_ID", "<", version_id, ".1", " ", os_release_pairs[0], "=", quote, os_release_pairs[1], quote);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_OS_RELEASE, key_value_pair, /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_machine_tag) {
        Condition *condition;

        /* etc_machine_info() caches the path on first use, so redirect it before anything reads it and
         * rewrite the same file (truncating) for each scenario rather than switching paths. */
        _cleanup_free_ char *saved = NULL;
        ASSERT_OK(free_and_strdup(&saved, getenv("SYSTEMD_ETC_MACHINE_INFO")));

        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &d));

        _cleanup_free_ char *f = path_join(d, "machine-info");
        ASSERT_NOT_NULL(f);
        ASSERT_OK_ERRNO(setenv("SYSTEMD_ETC_MACHINE_INFO", f, /* overwrite= */ true));

        ASSERT_OK(write_string_file(f, "TAGS=\"webserver:frontend:berlin\"\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        /* Exact match */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "webserver", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Glob match */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "front*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* No match */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "database", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Negation matches when the tag is absent, ... */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "database", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* ... and does not match when the tag is present */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "webserver", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Invalid tags in the file are ignored (matching the Tags D-Bus property) */
        ASSERT_OK(write_string_file(f, "TAGS=\"in valid:good\"\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "in valid", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "good", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* No tags configured at all → never matches */
        ASSERT_OK(write_string_file(f, "PRETTY_HOSTNAME=\"x\"\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "webserver", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Key/value (parameterized) tags */
        ASSERT_OK(write_string_file(f, "TAGS=\"role=webserver:env=prod:berlin\"\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        /* Exact match of a key/value tag */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role=webserver", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Glob on the value */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role=web*", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Glob on the key */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "*=prod", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* A bare key does not match an assignment (the "=" is part of the tag) */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Right key, wrong value → no match */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role=database", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* A plain (non-parameterized) tag still matches alongside key/value tags */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "berlin", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Negation against a key/value tag */
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role=database", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role=webserver", /* trigger= */ false, /* negate= */ true)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Conflicting values for the same key: graceful parsing keeps the last value and drops the rest,
         * so only "env=prod" remains visible. */
        ASSERT_OK(write_string_file(f, "TAGS=\"env=staging:env=dev:env=prod\"\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "env=prod", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "env=staging", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        /* Invalid key/value tags in the file are ignored, valid ones still match */
        ASSERT_OK(write_string_file(f, "TAGS=\"bad-=x:role=good\"\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "bad-=x", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MACHINE_TAG, "role=good", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_OK(set_unset_env("SYSTEMD_ETC_MACHINE_INFO", saved, /* overwrite= */ true));
}

TEST(condition_test_psi) {
        Condition *condition;
        CGroupMask mask;

        if (!is_pressure_supported())
                return (void) log_notice("Pressure Stall Information (PSI) is not supported, skipping %s", __func__);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "sbarabau", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "10%sbarabau", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "10% sbarabau", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "-10", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "10%/10min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "10min/10%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "10% 5min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "/5min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_IO_PRESSURE, "10s /   ", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "100%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "0.0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "100%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "0.0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "0.01%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "0.0%/10sec", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "100.0% / 1min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_IO_PRESSURE, "50.0% / 1min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        if (cg_is_available() <= 0)
                return (void) log_tests_skipped("cgroupfs v2 is not mounted");

        if (cg_mask_supported(&mask) < 0)
                return (void) log_notice("Failed to get supported cgroup controllers, skipping %s", __func__);

        if (!FLAGS_SET(mask, CGROUP_MASK_MEMORY))
                return (void) log_notice("Requires the cgroup memory controller, skipping %s", __func__);

        if (!FLAGS_SET(mask, CGROUP_MASK_CPU))
                return (void) log_notice("Requires the cgroup CPU controller, skipping %s", __func__);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, " : / ", /* trigger= */ false, /* negate= */ false)));
        ASSERT_FAIL(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "hopefullythisisnotarealone.slice:100% / 10sec", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK_POSITIVE(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_CPU_PRESSURE, "-.slice:100.0% / 1min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "-.slice:0.0%/5min", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_MEMORY_PRESSURE, "-.slice:100.0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        ASSERT_NOT_NULL((condition = condition_new(CONDITION_IO_PRESSURE, "-.slice:0.0%", /* trigger= */ false, /* negate= */ false)));
        ASSERT_OK(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

TEST(condition_test_kernel_module_loaded) {
        Condition *condition;
        int r;

        condition = ASSERT_NOT_NULL(condition_new(CONDITION_KERNEL_MODULE_LOADED, "", /* trigger= */ false, /* negate= */ false));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        condition = ASSERT_NOT_NULL(condition_new(CONDITION_KERNEL_MODULE_LOADED, "..", /* trigger= */ false, /* negate= */ false));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);

        if (access("/sys/module/", F_OK) < 0)
                return (void) log_tests_skipped("/sys/module not available, skipping.");

        FOREACH_STRING(m, "random", "vfat", "fat", "cec", "binfmt_misc", "binfmt-misc") {
                condition = ASSERT_NOT_NULL(condition_new(CONDITION_KERNEL_MODULE_LOADED, m, /* trigger= */ false, /* negate= */ false));
                r = condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM);
                ASSERT_OK(r);
                condition_free(condition);

                log_notice("kmod %s is loaded: %s", m, yes_no(r));
        }

        condition = ASSERT_NOT_NULL(condition_new(CONDITION_KERNEL_MODULE_LOADED, "idefinitelydontexist", /* trigger= */ false, /* negate= */ false));
        ASSERT_OK_ZERO(condition_test(condition, environ, RUNTIME_SCOPE_SYSTEM));
        condition_free(condition);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
