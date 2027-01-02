/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "automount.h"
#include "cgroup.h"
#include "ioprio-util.h"
#include "kill.h"
#include "mount.h"
#include "numa-util.h"
#include "path.h"
#include "process-util.h"
#include "scope.h"
#include "service.h"
#include "socket.h"
#include "swap.h"
#include "tests.h"
#include "test-varlink-idl-util.h"
#include "timer.h"
#include "unit.h"
#include "varlink-idl-common.h"
#include "varlink-idl-util.h"
#include "varlink-io.systemd.Unit.h"

TEST(acquire_reference_requires_more) {
        const sd_varlink_symbol *method = ASSERT_NOT_NULL(
                        varlink_idl_find_symbol(&vl_interface_io_systemd_Unit, SD_VARLINK_METHOD, "AcquireReference"));

        ASSERT_TRUE(FLAGS_SET(method->symbol_flags, SD_VARLINK_REQUIRES_MORE));
}

TEST(unit_enums_idl) {
        /* ExecContext enums */
        TEST_IDL_ENUM(ExecInput, exec_input, vl_type_ExecInputType);
        TEST_IDL_ENUM_TO_STRING(ExecOutput, exec_output, vl_type_ExecOutputType);
        TEST_IDL_ENUM(ExecUtmpMode, exec_utmp_mode, vl_type_ExecUtmpMode);
        TEST_IDL_ENUM(ExecPreserveMode, exec_preserve_mode, vl_type_ExecPreserveMode);
        TEST_IDL_ENUM(ExecKeyringMode, exec_keyring_mode, vl_type_ExecKeyringMode);
        TEST_IDL_ENUM(ExecMemoryTHP, exec_memory_thp, vl_type_MemoryTHP);
        TEST_IDL_ENUM(ProtectProc, protect_proc, vl_type_ProtectProc);
        TEST_IDL_ENUM(ProcSubset, proc_subset, vl_type_ProcSubset);
        TEST_IDL_ENUM(ProtectSystem, protect_system, vl_type_ProtectSystem);
        TEST_IDL_ENUM(ProtectHome, protect_home, vl_type_ProtectHome);
        TEST_IDL_ENUM(PrivateTmp, private_tmp, vl_type_PrivateTmp);
        TEST_IDL_ENUM(PrivateUsers, private_users, vl_type_PrivateUsers);
        TEST_IDL_ENUM(ProtectHostname, protect_hostname, vl_type_ProtectHostname);
        TEST_IDL_ENUM(ProtectControlGroups, protect_control_groups, vl_type_ProtectControlGroups);
        TEST_IDL_ENUM(PrivatePIDs, private_pids, vl_type_PrivatePIDs);
        TEST_IDL_ENUM(PrivateBPF, private_bpf, vl_type_PrivateBPF);

        /* sched_policy table has gaps (SCHED_IDLE=5, SCHED_EXT=7), so only test from_string direction */
        TEST_IDL_ENUM_FROM_STRING(int, sched_policy, vl_type_CPUSchedulingPolicy);
        /* ioprio_class uses _alloc variant for to_string, so only test from_string direction */
        TEST_IDL_ENUM_FROM_STRING(int, ioprio_class, vl_type_IOSchedulingClass);
        TEST_IDL_ENUM(int, mpol, vl_type_NUMAPolicy);

        /* mount_propagation_flag has non-standard from_string API, test manually */
        test_enum_to_string_name("shared", &vl_type_MountPropagationFlag);
        test_enum_to_string_name("slave", &vl_type_MountPropagationFlag);
        test_enum_to_string_name("private", &vl_type_MountPropagationFlag);

        /* KillContext enums */
        TEST_IDL_ENUM(KillMode, kill_mode, vl_type_KillMode);

        /* CGroupContext enums */
        TEST_IDL_ENUM(CGroupDevicePolicy, cgroup_device_policy, vl_type_CGroupDevicePolicy);
        TEST_IDL_ENUM(ManagedOOMMode, managed_oom_mode, vl_type_ManagedOOMMode);
        TEST_IDL_ENUM(ManagedOOMPreference, managed_oom_preference, vl_type_ManagedOOMPreference);
        TEST_IDL_ENUM(CGroupPressureWatch, cgroup_pressure_watch, vl_type_CGroupPressureWatch);
        /* The IDL still lists the cgroup v1 controllers, so only test the to_string direction */
        TEST_IDL_ENUM_TO_STRING(CGroupController, cgroup_controller, vl_type_CGroupController);

        /* AutomountRuntime enums */
        TEST_IDL_ENUM(AutomountResult, automount_result, vl_type_AutomountResult);

        /* MountRuntime enums */
        TEST_IDL_ENUM(MountResult, mount_result, vl_type_MountResult);

        /* ServiceContext enums */
        TEST_IDL_ENUM(ServiceType, service_type, vl_type_ServiceType);
        TEST_IDL_ENUM(ServiceExitType, service_exit_type, vl_type_ServiceExitType);
        TEST_IDL_ENUM(ServiceRestart, service_restart, vl_type_ServiceRestart);
        TEST_IDL_ENUM(ServiceRestartMode, service_restart_mode, vl_type_ServiceRestartMode);
        TEST_IDL_ENUM(ServiceTimeoutFailureMode, service_timeout_failure_mode, vl_type_ServiceTimeoutFailureMode);

        /* ServiceRuntime enums */
        TEST_IDL_ENUM(NotifyAccess, notify_access, vl_type_NotifyAccess);
        TEST_IDL_ENUM(ServiceResult, service_result, vl_type_ServiceResult);

        /* PathContext enums */
        TEST_IDL_ENUM(PathType, path_type, vl_type_PathType);

        /* PathRuntime enums */
        TEST_IDL_ENUM(PathResult, path_result, vl_type_PathResult);

        /* ScopeRuntime enums */
        TEST_IDL_ENUM(ScopeResult, scope_result, vl_type_ScopeResult);

        /* SocketContext enums */
        TEST_IDL_ENUM(SocketAddressBindIPv6Only, socket_address_bind_ipv6_only, vl_type_SocketBindIPv6Only);
        TEST_IDL_ENUM(SocketTimestamping, socket_timestamping, vl_type_SocketTimestamping);
        TEST_IDL_ENUM(SocketDeferTrigger, socket_defer_trigger, vl_type_SocketDeferTrigger);

        /* SocketRuntime enums */
        TEST_IDL_ENUM(SocketResult, socket_result, vl_type_SocketResult);

        /* SwapRuntime enums */
        TEST_IDL_ENUM(SwapResult, swap_result, vl_type_SwapResult);

        /* TimerContext enums */
        for (TimerBase b = 0; b < _TIMER_BASE_MAX; b++) {
                _cleanup_free_ char *s = ASSERT_NOT_NULL(timer_base_to_usec_string(b));
                test_enum_to_string_name(s, &vl_type_TimerBase);
        }

        /* TimerRuntime enums */
        TEST_IDL_ENUM(TimerResult, timer_result, vl_type_TimerResult);

        /* UnitContext enums */
        TEST_IDL_ENUM(CollectMode, collect_mode, vl_type_CollectMode);
        TEST_IDL_ENUM(EmergencyAction, emergency_action, vl_type_EmergencyAction);
        TEST_IDL_ENUM(JobMode, job_mode, vl_type_JobMode);

        /* Kill() enums. Not exported, since io.systemd.Machine has its own KillWhom. */
        const sd_varlink_symbol *kw = ASSERT_NOT_NULL(
                        varlink_idl_find_symbol(&vl_interface_io_systemd_Unit, SD_VARLINK_ENUM_TYPE, "KillWhom"));
        TEST_IDL_ENUM(KillWhom, kill_whom, *kw);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
