/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "cgroup.h"
#include "cgroup-util.h"
#include "manager.h"
#include "rm-rf.h"
#include "slice.h"
#include "tests.h"
#include "unit.h"

#define ASSERT_CGROUP_MASK(got, expected) \
        log_cgroup_mask(got, expected); \
        ASSERT_EQ(got, (CGroupMask) (expected))

static void log_cgroup_mask(CGroupMask got, CGroupMask expected) {
        _cleanup_free_ char *e_store = NULL, *g_store = NULL;

        ASSERT_OK(cg_mask_to_string(expected, &e_store));
        log_info("Expected mask: %s", e_store);
        ASSERT_OK(cg_mask_to_string(got, &g_store));
        log_info("Got mask: %s", g_store);
}

TEST_RET(cgroup_mask, .sd_booted = true) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        Unit *son, *daughter, *parent, *root, *grandchild, *parent_deep, *nomem_parent, *nomem_leaf;
        int r;

        r = enter_cgroup_subroot(/* ret_cgroup= */ NULL);
        if (r == -ENOMEDIUM)
                return log_tests_skipped("cgroupfs not available");

        /* Prepare the manager. */
        _cleanup_free_ char *unit_dir = NULL;
        ASSERT_OK(get_testdata_dir("test-cgroup-mask", &unit_dir));
        ASSERT_OK(setenv_unit_path(unit_dir));
        ASSERT_NOT_NULL(runtime_dir = setup_fake_runtime_dir());
        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_BASIC, &m);
        if (IN_SET(r, -EPERM, -EACCES)) {
                log_error_errno(r, "manager_new: %m");
                return log_tests_skipped("cannot create manager");
        }

        ASSERT_OK(r);

        /* Turn off all kinds of default accounting, so that we can
         * verify the masks resulting of our configuration and nothing
         * else. */
        m->defaults.memory_accounting =
                m->defaults.io_accounting =
                m->defaults.tasks_accounting = false;
        m->defaults.tasks_max = CGROUP_TASKS_MAX_UNSET;

        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        /* Load units and verify hierarchy. */
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "parent.slice", /* path= */ NULL, LOG_ERR, &parent));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "son.service", /* path= */ NULL, LOG_ERR, &son));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "daughter.service", /* path= */ NULL, LOG_ERR, &daughter));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "grandchild.service", /* path= */ NULL, LOG_ERR, &grandchild));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "parent-deep.slice", /* path= */ NULL, LOG_ERR, &parent_deep));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "nomem.slice", /* path= */ NULL, LOG_ERR, &nomem_parent));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "nomemleaf.service", /* path= */ NULL, LOG_ERR, &nomem_leaf));
        ASSERT_PTR_EQ(UNIT_GET_SLICE(son), parent);
        ASSERT_PTR_EQ(UNIT_GET_SLICE(daughter), parent);
        ASSERT_PTR_EQ(UNIT_GET_SLICE(parent_deep), parent);
        ASSERT_PTR_EQ(UNIT_GET_SLICE(grandchild), parent_deep);
        ASSERT_PTR_EQ(UNIT_GET_SLICE(nomem_leaf), nomem_parent);
        root = UNIT_GET_SLICE(parent);
        ASSERT_PTR_EQ(UNIT_GET_SLICE(nomem_parent), root);

        /* Verify per-unit cgroups settings. */
        ASSERT_CGROUP_MASK(unit_get_own_mask(son), CGROUP_MASK_CPU);
        ASSERT_CGROUP_MASK(unit_get_own_mask(grandchild), 0);
        ASSERT_CGROUP_MASK(unit_get_own_mask(parent_deep), CGROUP_MASK_MEMORY);
        ASSERT_CGROUP_MASK(unit_get_own_mask(parent), CGROUP_MASK_IO);
        ASSERT_CGROUP_MASK(unit_get_own_mask(nomem_parent), 0);
        ASSERT_CGROUP_MASK(unit_get_own_mask(nomem_leaf), (CGROUP_MASK_IO | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_own_mask(root), 0);
        ASSERT_TRUE(unit_has_startup_cgroup_constraints(son));
        ASSERT_FALSE(unit_has_startup_cgroup_constraints(daughter));

        /* Verify aggregation of member masks */
        ASSERT_CGROUP_MASK(unit_get_members_mask(son), 0);
        ASSERT_CGROUP_MASK(unit_get_members_mask(daughter), 0);
        ASSERT_CGROUP_MASK(unit_get_members_mask(grandchild), 0);
        ASSERT_CGROUP_MASK(unit_get_members_mask(parent_deep), 0);
        ASSERT_CGROUP_MASK(unit_get_members_mask(parent), (CGROUP_MASK_CPU | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_members_mask(nomem_parent), (CGROUP_MASK_IO | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_members_mask(nomem_leaf), 0);
        ASSERT_CGROUP_MASK(unit_get_members_mask(root), (CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY));

        /* Verify aggregation of sibling masks. */
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(son), (CGROUP_MASK_CPU | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(daughter), (CGROUP_MASK_CPU | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(grandchild), 0);
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(parent_deep), (CGROUP_MASK_CPU | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(parent), (CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(nomem_parent), (CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(nomem_leaf), (CGROUP_MASK_IO | CGROUP_MASK_MEMORY));
        ASSERT_CGROUP_MASK(unit_get_siblings_mask(root), (CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY));

        /* Verify aggregation of target masks. */
        ASSERT_CGROUP_MASK(unit_get_target_mask(son), ((CGROUP_MASK_CPU | CGROUP_MASK_MEMORY) & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_target_mask(daughter), ((CGROUP_MASK_CPU | CGROUP_MASK_MEMORY) & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_target_mask(grandchild), 0);
        ASSERT_CGROUP_MASK(unit_get_target_mask(parent_deep), ((CGROUP_MASK_CPU | CGROUP_MASK_MEMORY) & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_target_mask(parent), ((CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY) & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_target_mask(nomem_parent), ((CGROUP_MASK_CPU | CGROUP_MASK_IO) & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_target_mask(nomem_leaf), (CGROUP_MASK_IO & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_target_mask(root), ((CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY) & m->cgroup_supported));

        /* Verify aggregation of enable masks. */
        ASSERT_CGROUP_MASK(unit_get_enable_mask(son), 0);
        ASSERT_CGROUP_MASK(unit_get_enable_mask(daughter), 0);
        ASSERT_CGROUP_MASK(unit_get_enable_mask(grandchild), 0);
        ASSERT_CGROUP_MASK(unit_get_enable_mask(parent_deep), 0);
        ASSERT_CGROUP_MASK(unit_get_enable_mask(parent), ((CGROUP_MASK_CPU | CGROUP_MASK_MEMORY) & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_enable_mask(nomem_parent), (CGROUP_MASK_IO & m->cgroup_supported));
        ASSERT_CGROUP_MASK(unit_get_enable_mask(nomem_leaf), 0);
        ASSERT_CGROUP_MASK(unit_get_enable_mask(root), ((CGROUP_MASK_CPU | CGROUP_MASK_IO | CGROUP_MASK_MEMORY) & m->cgroup_supported));

        return 0;
}

TEST_RET(cgroup_realize_family) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        Unit *root, *parent, *keep, *a, *b, *u;
        int r;

        ASSERT_NOT_NULL(runtime_dir = setup_fake_runtime_dir());
        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "-.slice", &root));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "test.slice", &parent));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "test-keep.slice", &keep));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "test-a.slice", &a));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "test-b.slice", &b));
        root->load_state = UNIT_LOADED;
        parent->load_state = UNIT_LOADED;
        ASSERT_OK(unit_add_dependency(parent, UNIT_IN_SLICE, root, /* add_reference= */ true, UNIT_DEPENDENCY_IMPLICIT));
        FOREACH_ARGUMENT(u, keep, a, b) {
                u->load_state = UNIT_LOADED;
                ASSERT_OK(unit_add_dependency(u, UNIT_IN_SLICE, parent, /* add_reference= */ true, UNIT_DEPENDENCY_IMPLICIT));
        }
        SLICE(a)->cgroup_context.cpu_weight = SLICE(b)->cgroup_context.cpu_weight = CGROUP_WEIGHT_DEFAULT;

        /* Model already realized cgroups. The minimal manager has no supported controllers, so checking
         * their masks requires no access to cgroupfs. */
        CGroupRuntime *rt = ASSERT_PTR(unit_setup_cgroup_runtime(root));
        CGroupRuntime *p = ASSERT_PTR(unit_setup_cgroup_runtime(parent));
        CGroupRuntime *k = ASSERT_PTR(unit_setup_cgroup_runtime(keep));
        ASSERT_NOT_NULL(rt->cgroup_path = strdup("/"));
        ASSERT_NOT_NULL(p->cgroup_path = strdup("/test.slice"));
        ASSERT_NOT_NULL(k->cgroup_path = strdup("/test.slice/test-keep.slice"));
        rt->cgroup_invalidated_mask = p->cgroup_invalidated_mask = k->cgroup_invalidated_mask = 0;
        SLICE(keep)->state = SLICE_ACTIVE;

        ASSERT_TRUE(FLAGS_SET(unit_get_members_mask(parent), CGROUP_MASK_CPU));
        ASSERT_TRUE(FLAGS_SET(unit_get_members_mask(root), CGROUP_MASK_CPU));
        unit_free(a);
        ASSERT_FALSE(p->cgroup_members_mask_valid); /* No eager scan of the active sibling. */
        ASSERT_FALSE(rt->cgroup_members_mask_valid);
        ASSERT_TRUE(parent->in_cgroup_realize_queue);
        ASSERT_TRUE(root->in_cgroup_realize_queue);
        ASSERT_TRUE(parent->cgroup_members_need_check);
        ASSERT_TRUE(root->cgroup_members_need_check);
        ASSERT_PTR_EQ(m->cgroup_realize_queue, parent);
        ASSERT_PTR_EQ(parent->cgroup_realize_queue_next, root);
        ASSERT_TRUE(FLAGS_SET(unit_get_members_mask(parent), CGROUP_MASK_CPU));
        ASSERT_TRUE(FLAGS_SET(unit_get_members_mask(root), CGROUP_MASK_CPU));
        unit_free(b);
        ASSERT_FALSE(p->cgroup_members_mask_valid); /* Invalidate again even though the slice is queued. */
        ASSERT_FALSE(rt->cgroup_members_mask_valid);
        ASSERT_FALSE(FLAGS_SET(unit_get_members_mask(parent), CGROUP_MASK_CPU));
        ASSERT_FALSE(FLAGS_SET(unit_get_members_mask(root), CGROUP_MASK_CPU));
        ASSERT_PTR_EQ(m->cgroup_realize_queue, parent);
        ASSERT_PTR_EQ(parent->cgroup_realize_queue_next, root);

        /* Synchronously realizing the slice must not cancel the deferred check of the surviving member. */
        ASSERT_OK(unit_realize_cgroup(parent));
        unit_invalidate_cgroup_members_masks(keep);
        ASSERT_EQ(manager_dispatch_cgroup_realize_queue(m), 0U);
        ASSERT_TRUE(k->cgroup_members_mask_valid);
        ASSERT_FALSE(parent->cgroup_members_need_check);
        ASSERT_FALSE(root->cgroup_members_need_check);
        ASSERT_NULL(m->cgroup_realize_queue);
        return 0;
}

static void test_cg_mask_to_string_one(CGroupMask mask, const char *t) {
        _cleanup_free_ char *b = NULL;

        ASSERT_OK(cg_mask_to_string(mask, &b));
        ASSERT_STREQ(b, t);
}

TEST(cg_mask_to_string) {
        test_cg_mask_to_string_one(/* mask= */ 0, NULL);
        test_cg_mask_to_string_one(_CGROUP_MASK_ALL, "cpu cpuset io memory pids bpf-firewall bpf-devices bpf-foreign bpf-socket-bind bpf-restrict-network-interfaces bpf-bind-network-interface");
        test_cg_mask_to_string_one(CGROUP_MASK_CPU, "cpu");
        test_cg_mask_to_string_one(CGROUP_MASK_CPUSET, "cpuset");
        test_cg_mask_to_string_one(CGROUP_MASK_IO, "io");
        test_cg_mask_to_string_one(CGROUP_MASK_MEMORY, "memory");
        test_cg_mask_to_string_one(CGROUP_MASK_PIDS, "pids");
        test_cg_mask_to_string_one(CGROUP_MASK_CPU|CGROUP_MASK_CPUSET, "cpu cpuset");
        test_cg_mask_to_string_one(CGROUP_MASK_CPU|CGROUP_MASK_PIDS, "cpu pids");
        test_cg_mask_to_string_one(CGROUP_MASK_CPUSET|CGROUP_MASK_PIDS, "cpuset pids");
        test_cg_mask_to_string_one(CGROUP_MASK_IO|CGROUP_MASK_MEMORY, "io memory");
}

TEST(cg_mask_from_string) {
        CGroupMask mask;

        ASSERT_OK(cg_mask_from_string("cpu cpuset io memory pids", &mask));
        ASSERT_CGROUP_MASK(mask, CGROUP_MASK_V2);

        /* A manager that still knew the cgroup v1 controllers may have serialized them */
        ASSERT_OK(cg_mask_from_string("cpu cpuacct io blkio memory devices pids", &mask));
        ASSERT_CGROUP_MASK(mask, CGROUP_MASK_CPU|CGROUP_MASK_IO|CGROUP_MASK_MEMORY|CGROUP_MASK_PIDS);
}

static void cgroup_device_permissions_test_normalize(const char *a, const char *b) {
        ASSERT_STREQ(cgroup_device_permissions_to_string(cgroup_device_permissions_from_string(a)), b);
}

TEST(cgroup_device_permissions) {
        for (CGroupDevicePermissions p = 0; p < _CGROUP_DEVICE_PERMISSIONS_MAX; p++) {
                const char *s;

                ASSERT_NOT_NULL(s = cgroup_device_permissions_to_string(p));
                ASSERT_EQ(cgroup_device_permissions_from_string(s), p);
        }

        cgroup_device_permissions_test_normalize("", "");
        cgroup_device_permissions_test_normalize("rw", "rw");
        cgroup_device_permissions_test_normalize("wr", "rw");
        cgroup_device_permissions_test_normalize("wwrr", "rw");
        cgroup_device_permissions_test_normalize("mmmmmmmmmmmmmm", "m");
        cgroup_device_permissions_test_normalize("mmmmrrrrmmmwwmwmwmwmwmrmrmr", "rwm");

        ASSERT_ERROR(cgroup_device_permissions_from_string(NULL), EINVAL);
        ASSERT_ERROR(cgroup_device_permissions_from_string("rwq"), EINVAL);
        ASSERT_ERROR(cgroup_device_permissions_from_string("RW"), EINVAL);
        ASSERT_EQ(cgroup_device_permissions_from_string(""), 0);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
