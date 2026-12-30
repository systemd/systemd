/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>

#include "sd-bus.h"

#include "alloc-util.h"
#include "fileio.h"
#include "manager.h"
#include "manager-dump.h"
#include "mount.h"
#include "path-util.h"
#include "rm-rf.h"
#include "service.h"
#include "slice.h"
#include "special.h"
#include "string-util.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "unit-serialize.h"

static void verify_dependency_atoms(void) {
        UnitDependencyAtom combined = 0, multi_use_atoms = 0;

        /* Let's guarantee that our dependency type/atom translation tables are fully correct */

        for (UnitDependency d = 0; d < _UNIT_DEPENDENCY_MAX; d++) {
                UnitDependencyAtom a;
                UnitDependency reverse;
                bool has_superset = false;

                a = ASSERT_OK(unit_dependency_to_atom(d));

                for (UnitDependency t = 0; t < _UNIT_DEPENDENCY_MAX; t++) {
                        UnitDependencyAtom b;

                        if (t == d)
                                continue;

                        b = ASSERT_OK(unit_dependency_to_atom(t));

                        if ((a & b) == a) {
                                has_superset = true;
                                break;
                        }
                }

                reverse = unit_dependency_from_unique_atom(a);
                ASSERT_TRUE(reverse == _UNIT_DEPENDENCY_INVALID || reverse >= 0);

                ASSERT_EQ(reverse < 0, has_superset); /* If one dependency type is a superset of another,
                                                      * then the reverse mapping is not unique, verify
                                                      * that. */

                log_info("Verified dependency type: %s", unit_dependency_to_string(d));

                multi_use_atoms |= combined & a;
                combined |= a;
        }

        /* Make sure all atoms are used, i.e. there's at least one dependency type that references it. */
        ASSERT_EQ(combined, _UNIT_DEPENDENCY_ATOM_MAX);

        for (UnitDependencyAtom a = 1; a <= _UNIT_DEPENDENCY_ATOM_MAX; a <<= 1) {

                if (multi_use_atoms & a) {
                        /* If an atom is used by multiple dep types, then mapping the atom to a dependency is
                         * not unique and *must* fail */
                        ASSERT_EQ(unit_dependency_from_unique_atom(a), _UNIT_DEPENDENCY_INVALID);
                        continue;
                }

                /* If only a single dep type uses specific atom, let's guarantee our mapping table is
                complete, and thus the atom can be mapped to the single dep type that is used. */
                ASSERT_OK(unit_dependency_from_unique_atom(a));
        }
}

TEST(engine) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error err = SD_BUS_ERROR_NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        Unit *a = NULL, *b = NULL, *c = NULL, *d = NULL, *e = NULL, *g = NULL,
                *h = NULL, *i = NULL, *a_conj = NULL, *unit_with_multiple_dashes = NULL, *stub = NULL,
                *tomato = NULL, *sauce = NULL, *fruit = NULL, *zupa = NULL;
        Job *j;
        int r;

        /* prepare the test */
        _cleanup_free_ char *unit_dir = NULL;
        ASSERT_OK(get_testdata_dir("test-engine", &unit_dir));
        ASSERT_OK(setenv_unit_path(unit_dir));
        ASSERT_NOT_NULL(runtime_dir = setup_fake_runtime_dir());

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_BASIC, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        printf("Load1:\n");
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "a.service", /* path= */ NULL, LOG_ERR, &a));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "b.service", /* path= */ NULL, LOG_ERR, &b));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "c.service", /* path= */ NULL, LOG_ERR, &c));
        manager_dump_units(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test1: (Trivial)\n");
        r = manager_add_job(m, JOB_START, c, JOB_REPLACE, &err, &j);
        if (sd_bus_error_is_set(&err))
                log_error("error: %s: %s", err.name, err.message);
        ASSERT_OK_ZERO(r);
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Load2:\n");
        manager_clear_jobs(m);
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "d.service", /* path= */ NULL, LOG_ERR, &d));
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "e.service", /* path= */ NULL, LOG_ERR, &e));
        manager_dump_units(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test2: (Cyclic Order, Unfixable)\n");
        ASSERT_ERROR(manager_add_job(m, JOB_START, d, JOB_REPLACE, /* reterr_error= */ NULL, &j), EDEADLK);
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test3: (Cyclic Order, Fixable, Garbage Collector)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_START, e, JOB_REPLACE, /* reterr_error= */ NULL, &j));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test4: (Identical transaction)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_START, e, JOB_FAIL, /* reterr_error= */ NULL, &j));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Load3:\n");
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "g.service", /* path= */ NULL, LOG_ERR, &g));
        manager_dump_units(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test5: (Colliding transaction, fail)\n");
        ASSERT_ERROR(manager_add_job(m, JOB_START, g, JOB_FAIL, /* reterr_error= */ NULL, &j), EDEADLK);

        printf("Test6: (Colliding transaction, replace)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_START, g, JOB_REPLACE, /* reterr_error= */ NULL, &j));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test7: (Unmergeable job type, fail)\n");
        ASSERT_ERROR(manager_add_job(m, JOB_STOP, g, JOB_FAIL, /* reterr_error= */ NULL, &j), EDEADLK);

        printf("Test8: (Mergeable job type, fail)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_RESTART, g, JOB_FAIL, /* reterr_error= */ NULL, &j));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test9: (Unmergeable job type, replace)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_STOP, g, JOB_REPLACE, /* reterr_error= */ NULL, &j));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Load4:\n");
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "h.service", /* path= */ NULL, LOG_ERR, &h));
        manager_dump_units(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test10: (Unmergeable job type of auxiliary job, fail)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_START, h, JOB_FAIL, /* reterr_error= */ NULL, &j));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Load5:\n");
        manager_clear_jobs(m);
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "i.service", /* path= */ NULL, LOG_ERR, &i));
        SERVICE(a)->state = SERVICE_RUNNING;
        SERVICE(d)->state = SERVICE_RUNNING;
        manager_dump_units(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test11: (Start/stop job ordering, execution cycle)\n");
        ASSERT_OK_ZERO(manager_add_job(m, JOB_START, i, JOB_FAIL, /* reterr_error= */ NULL, &j));
        ASSERT_TRUE(unit_has_job_type(a, JOB_STOP));
        ASSERT_TRUE(unit_has_job_type(d, JOB_STOP));
        ASSERT_TRUE(unit_has_job_type(b, JOB_START));
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        printf("Load6:\n");
        manager_clear_jobs(m);
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "a-conj.service", /* path= */ NULL, LOG_ERR, &a_conj));
        SERVICE(a)->state = SERVICE_DEAD;
        manager_dump_units(m, stdout, /* patterns= */ NULL, "\t");

        printf("Test12: (Trivial cycle, Unfixable)\n");
        ASSERT_ERROR(manager_add_job(m, JOB_START, a_conj, JOB_REPLACE, /* reterr_error= */ NULL, &j), EDEADLK);
        manager_dump_jobs(m, stdout, /* patterns= */ NULL, "\t");

        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), b));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(b, UNIT_RELOAD_PROPAGATED_FROM), a));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), c));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(c, UNIT_RELOAD_PROPAGATED_FROM), a));

        ASSERT_OK(unit_add_dependency(a, UNIT_PROPAGATES_RELOAD_TO, b, /* add_reference= */ true, UNIT_DEPENDENCY_UDEV));
        ASSERT_OK(unit_add_dependency(a, UNIT_PROPAGATES_RELOAD_TO, c, /* add_reference= */ true, UNIT_DEPENDENCY_PROC_SWAP));

        ASSERT_TRUE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), b));
        ASSERT_TRUE(hashmap_contains(unit_get_dependencies(b, UNIT_RELOAD_PROPAGATED_FROM), a));
        ASSERT_TRUE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), c));
        ASSERT_TRUE(hashmap_contains(unit_get_dependencies(c, UNIT_RELOAD_PROPAGATED_FROM), a));

        unit_remove_dependencies(a, UNIT_DEPENDENCY_UDEV);

        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), b));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(b, UNIT_RELOAD_PROPAGATED_FROM), a));
        ASSERT_TRUE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), c));
        ASSERT_TRUE(hashmap_contains(unit_get_dependencies(c, UNIT_RELOAD_PROPAGATED_FROM), a));

        unit_remove_dependencies(a, UNIT_DEPENDENCY_PROC_SWAP);

        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), b));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(b, UNIT_RELOAD_PROPAGATED_FROM), a));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(a, UNIT_PROPAGATES_RELOAD_TO), c));
        ASSERT_FALSE(hashmap_contains(unit_get_dependencies(c, UNIT_RELOAD_PROPAGATED_FROM), a));

        ASSERT_OK(manager_load_unit(m, "unit-with-multiple-dashes.service", /* path= */ NULL, NULL, &unit_with_multiple_dashes));

        ASSERT_STRV_EQ_SET(unit_with_multiple_dashes->documentation, "man:test", "man:override2", "man:override3");
        ASSERT_STREQ(unit_with_multiple_dashes->description, "override4");

        /* Now merge a synthetic unit into the existing one */
        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "merged.service", &stub));
        ASSERT_OK(unit_add_dependency_by_name(stub, UNIT_AFTER, SPECIAL_BASIC_TARGET, /* add_reference= */ true, UNIT_DEPENDENCY_FILE));
        ASSERT_OK(unit_add_dependency_by_name(stub, UNIT_AFTER, "quux.target", /* add_reference= */ true, UNIT_DEPENDENCY_FILE));
        ASSERT_OK(unit_add_dependency_by_name(stub, UNIT_AFTER, SPECIAL_ROOT_SLICE, /* add_reference= */ true, UNIT_DEPENDENCY_FILE));
        ASSERT_OK(unit_add_dependency_by_name(stub, UNIT_REQUIRES, "non-existing.mount", /* add_reference= */ true, UNIT_DEPENDENCY_FILE));
        ASSERT_OK(unit_add_dependency_by_name(stub, UNIT_ON_FAILURE, "non-existing-on-failure.target", /* add_reference= */ true, UNIT_DEPENDENCY_FILE));
        ASSERT_OK(unit_add_dependency_by_name(stub, UNIT_ON_SUCCESS, "non-existing-on-success.target", /* add_reference= */ true, UNIT_DEPENDENCY_FILE));

        log_info("/* Merging a+stub, dumps before */");
        unit_dump(a, stderr, /* prefix= */ NULL);
        unit_dump(stub, stderr, /* prefix= */ NULL);
        ASSERT_OK(unit_merge(a, stub));
        log_info("/* Dump of merged a+stub */");
        unit_dump(a, stderr, /* prefix= */ NULL);

        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_AFTER, manager_get_unit(m, SPECIAL_BASIC_TARGET)));
        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_AFTER, manager_get_unit(m, "quux.target")));
        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_AFTER, manager_get_unit(m, SPECIAL_ROOT_SLICE)));
        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_PULL_IN_START, manager_get_unit(m, "non-existing.mount")));
        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_RETROACTIVE_START_REPLACE, manager_get_unit(m, "non-existing.mount")));
        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_ON_FAILURE, manager_get_unit(m, "non-existing-on-failure.target")));
        ASSERT_NOT_NULL(unit_has_dependency(manager_get_unit(m, "non-existing-on-failure.target"), UNIT_ATOM_ON_FAILURE_OF, a));
        ASSERT_NOT_NULL(unit_has_dependency(a, UNIT_ATOM_ON_SUCCESS, manager_get_unit(m, "non-existing-on-success.target")));
        ASSERT_NOT_NULL(unit_has_dependency(manager_get_unit(m, "non-existing-on-success.target"), UNIT_ATOM_ON_SUCCESS_OF, a));
        ASSERT_NULL(unit_has_dependency(a, UNIT_ATOM_ON_FAILURE, manager_get_unit(m, SPECIAL_BASIC_TARGET)));
        ASSERT_NULL(unit_has_dependency(a, UNIT_ATOM_ON_SUCCESS, manager_get_unit(m, SPECIAL_BASIC_TARGET)));
        ASSERT_NULL(unit_has_dependency(a, UNIT_ATOM_ON_FAILURE_OF, manager_get_unit(m, SPECIAL_BASIC_TARGET)));
        ASSERT_NULL(unit_has_dependency(a, UNIT_ATOM_ON_SUCCESS_OF, manager_get_unit(m, SPECIAL_BASIC_TARGET)));
        ASSERT_NULL(unit_has_dependency(a, UNIT_ATOM_PROPAGATES_RELOAD_TO, manager_get_unit(m, "non-existing-on-failure.target")));

        ASSERT_TRUE(unit_has_name(a, "a.service"));
        ASSERT_TRUE(unit_has_name(a, "merged.service"));

        unsigned mm = 1;
        Unit *other;

        UNIT_FOREACH_DEPENDENCY(other, a, UNIT_ATOM_AFTER) {
                mm *= unit_has_name(other, SPECIAL_BASIC_TARGET) ? 3 : 1;
                mm *= unit_has_name(other, "quux.target") ? 5 : 1;
                mm *= unit_has_name(other, SPECIAL_ROOT_SLICE) ? 7 : 1;
        }

        UNIT_FOREACH_DEPENDENCY(other, a, UNIT_ATOM_ON_FAILURE)
                mm *= unit_has_name(other, "non-existing-on-failure.target") ? 11 : 1;

        UNIT_FOREACH_DEPENDENCY(other, a, UNIT_ATOM_PULL_IN_START)
                mm *= unit_has_name(other, "non-existing.mount") ? 13 : 1;

        ASSERT_EQ(mm, 3U*5U*7U*11U*13U);

        verify_dependency_atoms();

        /* Test adding multiple Slice= dependencies; only the last should remain */
        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "tomato.service", &tomato));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "sauce.slice", &sauce));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "fruit.slice", &fruit));
        ASSERT_OK(unit_new_for_name(m, sizeof(Slice), "zupa.slice", &zupa));

        unit_set_slice(tomato, sauce);
        unit_set_slice(tomato, fruit);
        unit_set_slice(tomato, zupa);

        ASSERT_PTR_EQ(UNIT_GET_SLICE(tomato), zupa);
        ASSERT_NULL(unit_has_dependency(tomato, UNIT_ATOM_IN_SLICE, sauce));
        ASSERT_NULL(unit_has_dependency(tomato, UNIT_ATOM_IN_SLICE, fruit));
        ASSERT_NOT_NULL(unit_has_dependency(tomato, UNIT_ATOM_IN_SLICE, zupa));

        ASSERT_NULL(unit_has_dependency(tomato, UNIT_ATOM_REFERENCES, sauce));
        ASSERT_NULL(unit_has_dependency(tomato, UNIT_ATOM_REFERENCES, fruit));
        ASSERT_NOT_NULL(unit_has_dependency(tomato, UNIT_ATOM_REFERENCES, zupa));

        ASSERT_NULL(unit_has_dependency(sauce, UNIT_ATOM_SLICE_OF, tomato));
        ASSERT_NULL(unit_has_dependency(fruit, UNIT_ATOM_SLICE_OF, tomato));
        ASSERT_NOT_NULL(unit_has_dependency(zupa, UNIT_ATOM_SLICE_OF, tomato));

        ASSERT_NULL(unit_has_dependency(sauce, UNIT_ATOM_REFERENCED_BY, tomato));
        ASSERT_NULL(unit_has_dependency(fruit, UNIT_ATOM_REFERENCED_BY, tomato));
        ASSERT_NOT_NULL(unit_has_dependency(zupa, UNIT_ATOM_REFERENCED_BY, tomato));
}

static void assert_mount_network_deps(Manager *m, Unit *u, bool expect_network) {
        Unit *remote_fs, *remote_fs_pre, *local_fs, *local_fs_pre, *network, *network_online;

        ASSERT_OK(manager_load_unit(m, SPECIAL_REMOTE_FS_TARGET, /* path= */ NULL, /* reterr_error= */ NULL, &remote_fs));
        ASSERT_OK(manager_load_unit(m, SPECIAL_REMOTE_FS_PRE_TARGET, /* path= */ NULL, /* reterr_error= */ NULL, &remote_fs_pre));
        ASSERT_OK(manager_load_unit(m, SPECIAL_LOCAL_FS_TARGET, /* path= */ NULL, /* reterr_error= */ NULL, &local_fs));
        ASSERT_OK(manager_load_unit(m, SPECIAL_LOCAL_FS_PRE_TARGET, /* path= */ NULL, /* reterr_error= */ NULL, &local_fs_pre));
        ASSERT_OK(manager_load_unit(m, SPECIAL_NETWORK_TARGET, /* path= */ NULL, /* reterr_error= */ NULL, &network));
        ASSERT_OK(manager_load_unit(m, SPECIAL_NETWORK_ONLINE_TARGET, /* path= */ NULL, /* reterr_error= */ NULL, &network_online));

        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_BEFORE, remote_fs), expect_network);
        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_AFTER, remote_fs_pre), expect_network);
        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_AFTER, network), expect_network);
        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_AFTER, network_online), expect_network);
        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_PULL_IN_START_IGNORED, network_online), expect_network);
        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_BEFORE, local_fs), !expect_network);
        ASSERT_EQ(!!unit_has_dependency(u, UNIT_ATOM_AFTER, local_fs_pre), !expect_network);
}

static Unit* reload_mount_with_mountinfo(
                Manager *m,
                Unit *old,
                const char *name,
                const char *where,
                const char *what,
                const char *options,
                const char *fstype) {

        Unit *u = NULL;

        unit_free(old);

        ASSERT_OK(unit_new_for_name(m, sizeof(Mount), name, &u));
        ASSERT_OK(free_and_strdup(&u->source_path, "/proc/self/mountinfo"));
        ASSERT_OK(free_and_strdup(&MOUNT(u)->where, where));
        ASSERT_OK(free_and_strdup(&MOUNT(u)->parameters_proc_self_mountinfo.what, what));
        ASSERT_OK(free_and_strdup(&MOUNT(u)->parameters_proc_self_mountinfo.options, options));
        ASSERT_OK(free_and_strdup(&MOUNT(u)->parameters_proc_self_mountinfo.fstype, fstype));
        MOUNT(u)->from_proc_self_mountinfo = true;
        ASSERT_OK(unit_load(u));
        ASSERT_EQ(u->load_state, UNIT_LOADED);

        return u;
}

TEST(mount_fragment_netdev) {
        _cleanup_(rm_rf_physical_and_freep) char *unit_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_free_ char *unit_file1 = NULL, *unit_file2 = NULL;
        Unit *mnt, *nfs_mnt;
        int r;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-engine-mount-XXXXXX", &unit_dir));

        ASSERT_NOT_NULL(unit_file1 = path_join(unit_dir, "data-media.mount"));
        ASSERT_OK(write_string_file(
                        unit_file1,
                        "[Mount]\n"
                        "What=dummy-fuse-src\n"
                        "Where=/data/media\n"
                        "Type=fuse.dummy\n"
                        "Options=rw,_netdev\n",
                        WRITE_STRING_FILE_CREATE));

        ASSERT_NOT_NULL(unit_file2 = path_join(unit_dir, "tmp-deptest.mount"));
        ASSERT_OK(write_string_file(
                        unit_file2,
                        "[Mount]\n"
                        "What=192.168.0.1:/tmp/mnt\n"
                        "Where=/tmp/deptest\n"
                        "Type=nfs\n",
                        WRITE_STRING_FILE_CREATE));

        ASSERT_OK(setenv_unit_path(unit_dir));

        r = manager_new(RUNTIME_SCOPE_SYSTEM, MANAGER_TEST_RUN_MINIMAL|MANAGER_TEST_DONT_OPEN_EXECUTOR, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        r = manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_startup");
        ASSERT_OK(r);

        /* 1. Before mounting, _netdev in the unit fragment orders the FUSE mount as a network mount. */
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "data-media.mount", /* path= */ NULL, LOG_ERR, &mnt));
        assert_mount_network_deps(m, mnt, /* expect_network= */ true);

        /* Simulate /proc/self/mountinfo appearing without _netdev (and with an altered mount source string,
         * as done by FUSE helpers like mergerfs or squashfuse) and load with mountinfo parameters active. */
        mnt = reload_mount_with_mountinfo(
                        m, mnt, "data-media.mount", "/data/media",
                        "altered-fuse-src", "rw,relatime", "fuse.dummy");
        assert_mount_network_deps(m, mnt, /* expect_network= */ true);

        /* 2. Conversely, when a unit fragment has Type=nfs without Options=_netdev, /proc/self/mountinfo
         * takes precedence (local when mounted as tmpfs, network when mounted with _netdev from utab). */
        ASSERT_OK(manager_load_startable_unit_or_warn(m, "tmp-deptest.mount", /* path= */ NULL, LOG_ERR, &nfs_mnt));
        assert_mount_network_deps(m, nfs_mnt, /* expect_network= */ true);

        nfs_mnt = reload_mount_with_mountinfo(
                        m, nfs_mnt, "tmp-deptest.mount", "/tmp/deptest",
                        "tmpfs", "rw", "tmpfs");
        assert_mount_network_deps(m, nfs_mnt, /* expect_network= */ false);

        nfs_mnt = reload_mount_with_mountinfo(
                        m, nfs_mnt, "tmp-deptest.mount", "/tmp/deptest",
                        "/dev/loop0", "rw,_netdev", "ext4");
        assert_mount_network_deps(m, nfs_mnt, /* expect_network= */ true);
}

static int intro(void) {
        int r;

        r = enter_cgroup_subroot(/* ret_cgroup= */ NULL);
        if (r == -ENOMEDIUM)
                return log_tests_skipped("cgroupfs not available");
        if (r < 0)
                log_debug_errno(r, "Failed to enter cgroup subroot, ignoring: %m");

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
