#!/usr/bin/env python3
"""Hostile structural contract for the live service anchor and activation loop."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
HEADER = (ROOT / "kernel/core/service_bootstrap_live.h").read_text(encoding="utf-8")
SOURCE = (ROOT / "kernel/core/service_bootstrap_live.cpp").read_text(encoding="utf-8")
BRINGUP = (ROOT / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
MAIN = (ROOT / "kernel/core/main.cpp").read_text(encoding="utf-8")
KERNEL_CMAKE = (ROOT / "kernel/CMakeLists.txt").read_text(encoding="utf-8")
PROFILE_RUNNER = (ROOT / "tools/test/profile-boot-smoke.sh").read_text(encoding="utf-8")
FULL_RUNNER = (ROOT / "tools/test/ctest-boot-smoke.sh").read_text(encoding="utf-8")
STAGE_HOST = (ROOT / "tests/host/test_service_bootstrap_stage.cpp").read_text(encoding="utf-8")


def function_body(source: str, name: str) -> str:
    match = re.search(rf"\b{name}\s*\([^)]*\)\s*\{{", source)
    if match is None:
        raise AssertionError(f"missing function {name}")
    opening = source.find("{", match.start())
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[opening + 1 : index]
    raise AssertionError(f"unterminated function {name}")


class ServiceBootstrapLiveContract(unittest.TestCase):
    def test_fixed_storage_is_small_explicit_and_build_frozen(self) -> None:
        for token in (
            "kServiceBootstrapLiveServiceCapacityV1 = 5",
            "kServiceBootstrapLiveImageBytesPerServiceV1 = 64ULL * 1024ULL",
            "kServiceBootstrapLiveRegionsPerServiceV1 = 8",
            "kServiceBootstrapLiveTotalArtifactByteCapacityV1 = 256ULL * 1024ULL",
            "kServiceBootstrapLiveBanksPerServiceV1 = 2",
            "images[kServiceBootstrapLiveServiceCapacityV1][kServiceBootstrapLiveBanksPerServiceV1]",
            "pages[kServiceBootstrapLiveServiceCapacityV1][kServiceBootstrapLiveBanksPerServiceV1]",
            "plan_storage[kServiceBootstrapLiveServiceCapacityV1][kServiceBootstrapLiveBanksPerServiceV1]",
            "admissions[kServiceBootstrapLiveServiceCapacityV1][kServiceBootstrapLiveBanksPerServiceV1]",
            "admission_storage[kServiceBootstrapLiveServiceCapacityV1][kServiceBootstrapLiveBanksPerServiceV1]",
            "active_bank_indices[kServiceBootstrapLiveServiceCapacityV1]",
        ):
            self.assertIn(token, HEADER + SOURCE)
        self.assertRegex(
            SOURCE,
            r"regions\[kServiceBootstrapLiveServiceCapacityV1\]\s*"
            r"\[kServiceBootstrapLiveBanksPerServiceV1\]\s*"
            r"\[kServiceBootstrapLiveRegionsPerServiceV1\]",
        )
        self.assertIn(
            "static_assert(kServiceBootstrapLiveBanksPerServiceV1 == kServiceBootstrapStageBankCapacityV1)",
            HEADER,
        )
        self.assertIn("kBootServicePackageArtifactCount == kServiceBootstrapLiveServiceCapacityV1", SOURCE)
        self.assertIn("kBootServicePackageTotalArtifactBytes <=", SOURCE)
        self.assertIn("static_assert(generated::kBootServicePackageBootstrapPlansBound)", SOURCE)
        self.assertIn("static_assert(generated::kBootServicePackageProcessPublicationBound)", SOURCE)
        self.assertIn("static_assert(generated::kBootServicePackageEndpointReadinessBound)", SOURCE)
        for forbidden in ("KMalloc(", "KFree(", "malloc(", "new ", "std::vector"):
            self.assertNotIn(forbidden, SOURCE)

    def test_frame_hooks_publish_canonical_outputs_and_pair_cleanup(self) -> None:
        allocate = function_body(SOURCE, "AllocateLiveFrame")
        release = function_body(SOURCE, "ReleaseLiveFrame")
        ordered = (
            "*frame_out = loader::kLoadImageInvalidFrame",
            "*writable_page_out = nullptr",
            "mm::AllocateFrame()",
            "mm::PhysToVirt(frame)",
        )
        cursor = 0
        for token in ordered:
            found = allocate.find(token, cursor)
            self.assertGreaterEqual(found, 0, token)
            cursor = found + len(token)
        self.assertIn("mm::FreeFrame(frame)", release)
        self.assertIn("++g_service_bootstrap_live.release_count", release)

    def test_one_shot_count_preflight_stage_and_runtime_are_ordered(self) -> None:
        initialize = function_body(SOURCE, "ServiceBootstrapLiveInitializeV1")
        order = (
            "BeginOneShotInitialize()",
            "ServiceBootstrapGeneratedServiceCountV1()",
            "result.generated_service_count != kServiceBootstrapLiveServiceCapacityV1",
            "BuildInitialSlotDescriptors(slots)",
            "ServiceBootstrapStageGeneratedV1",
            "ServiceRuntimeInitializeKernelV1",
            "ServiceBootstrapLiveStateV1::RuntimeOpenCompatibilityRequired",
            "ServiceControlPlatformInstallKernelV1()",
        )
        cursor = 0
        for token in order:
            found = initialize.find(token, cursor)
            self.assertGreaterEqual(found, 0, token)
            cursor = found + len(token)
        self.assertIn("__atomic_compare_exchange_n", SOURCE)

    def test_service_control_install_observes_published_live_state_and_fails_terminally(self) -> None:
        initialize = function_body(SOURCE, "ServiceBootstrapLiveInitializeV1")
        publish = initialize.index("LiveStateStore(ServiceBootstrapLiveStateV1::RuntimeOpenCompatibilityRequired)")
        install = initialize.index("ServiceControlPlatformInstallKernelV1()")
        failure = initialize.index("ServiceBootstrapLiveStatusV1::ServiceControlPlatformFailed")
        terminal = initialize.index("LiveStateStore(ServiceBootstrapLiveStateV1::Failed)", failure)
        self.assertLess(publish, install)
        self.assertLess(install, failure)
        self.assertLess(failure, terminal)
        self.assertIn("ServiceControlPlatformAdapterStatusV1 platform_status", HEADER)

    def test_runtime_failure_discards_only_still_private_stage(self) -> None:
        initialize = function_body(SOURCE, "ServiceBootstrapLiveInitializeV1")
        runtime_failure = initialize[initialize.index("result.runtime.status != ServiceRuntimeStatusV1::Ok") :]
        self.assertLess(runtime_failure.index("ServiceBootstrapStageDiscardV1"),
                        runtime_failure.index("LiveStateStore(ServiceBootstrapLiveStateV1::Failed)"))
        self.assertIn("RuntimeFailedStageDiscardFailed", runtime_failure)
        self.assertIn("cannot be reset", initialize)

    def test_live_owner_restage_selects_only_inactive_bank_and_commits_selector_last(self) -> None:
        restage = function_body(SOURCE, "ServiceBootstrapLiveRestageV1")
        ordered = (
            "LiveOwnerOperationGuard operation",
            "ServiceBootstrapStageFindServiceV1",
            "service.activation_generation != expected_activation_generation",
            "const u8 active_bank = g_service_bootstrap_live.active_bank_indices[service_index]",
            "const u8 inactive_bank = static_cast<u8>(1u - active_bank)",
            "row.image != &g_service_bootstrap_live.images[service_index][active_bank]",
            "loader::LoadImageInspect(retired_image, &retired_snapshot)",
            "retired_snapshot.target_owned_pages != 0",
            "loader::LoadImageCanResetQuiescent(retired_image)",
            "loader::ExecAdmissionCanResetQuiescent(retired_admission)",
            "BuildSlotDescriptor(service_index, inactive_bank)",
            "ServiceBootstrapStageRestageV1",
            "result.stage.status != ServiceBootstrapStageStatus::Ok",
            "g_service_bootstrap_live.active_bank_indices[service_index] = inactive_bank",
        )
        cursor = 0
        for token in ordered:
            found = restage.find(token, cursor)
            self.assertGreaterEqual(found, 0, token)
            cursor = found + len(token)

        selector_commit = "g_service_bootstrap_live.active_bank_indices[service_index] = inactive_bank"
        self.assertEqual(restage.count(selector_commit), 1)
        success_tail = restage[restage.index("result.stage.status != ServiceBootstrapStageStatus::Ok") :]
        self.assertLess(success_tail.index("return result"), success_tail.index(selector_commit))

    def test_retired_target_gate_is_lifecycle_policy_not_fake_frame_authority(self) -> None:
        for token in (
            "old Process and its",
            "target ledger is already the sole frame owner",
            "clears observer metadata without freeing or reusing frames",
            "ServiceBootstrapLiveRetiredTargetTeardownV1::TeardownComplete",
            "ServiceBootstrapLiveRestageStatusV1::RetiredTargetTeardownRequired",
        ):
            self.assertIn(token, HEADER + SOURCE)

    def test_owner_operation_gate_does_not_hold_a_spinlock_across_restage(self) -> None:
        self.assertIn("operation_busy", SOURCE)
        self.assertIn("__atomic_compare_exchange_n(&g_service_bootstrap_live.operation_busy", SOURCE)
        self.assertIn("LiveOwnerOperationGuard", SOURCE)
        self.assertNotIn("SpinLock", SOURCE)

    def test_lower_host_fixture_covers_six_alternations_stale_failure_and_retired_lifetime(self) -> None:
        for token in (
            "constexpr u32 kRestageCycles = 6",
            "const u32 replacement_bank = 1u - active_bank",
            "ServiceBootstrapStageStatus::StaleActivationGeneration",
            "ExpectRowUnchanged",
            "retired_snapshot.target_owned_pages",
            "Publication does not clear the old bank",
        ):
            self.assertIn(token, STAGE_HOST)

    def test_anchor_activates_services_in_topological_order(self) -> None:
        self.assertIn("ServiceBootstrapActivateV1", SOURCE)
        self.assertIn("ServiceBootstrapLiveActivateAllV1", SOURCE)
        self.assertIn("static_assert(generated::kBootServicePackageActivationReady)", SOURCE)
        self.assertIn("process_count", HEADER)
        self.assertIn("published_endpoint_count", HEADER)

    def test_boot_call_is_unique_and_precedes_compatibility_manager(self) -> None:
        self.assertEqual(BRINGUP.count("ServiceBootstrapLiveInitializeV1()"), 1)
        early = function_body(BRINGUP, "BootBringupEarly")
        mem_paging = function_body(BRINGUP, "BootBringupMemPaging")
        devices = function_body(BRINGUP, "BootBringupDevices")
        self.assertLess(devices.index("ServiceBootstrapLiveInitializeV1()"), devices.index("ServiceManagerInit()"))
        self.assertIn("duetos::uptr mb_info_phys = multiboot_info;", early)
        self.assertIn("FrameAllocatorInit(mb_info_phys, &boot_layout);", early)
        self.assertIn("FrameAllocatorInit(mb_info_phys);", early)
        self.assertLess(mem_paging.index("RunInitArray()"), mem_paging.index("PagingInit()"))
        main_order = ("BootBringupEarly(", "BootBringupMemPaging(", "BootBringupDevices(")
        cursor = 0
        for token in main_order:
            found = MAIN.find(token, cursor)
            self.assertGreaterEqual(found, 0, token)
            cursor = found + len(token)

    def test_fallback_log_never_claims_service_readiness(self) -> None:
        devices = function_body(BRINGUP, "BootBringupDevices")
        self.assertIn("activation disabled, compatibility manager retained", devices)
        self.assertIn("live anchor failed; compatibility manager retained", devices)
        self.assertIn("service_bootstrap.status == ServiceBootstrapLiveStatusV1::StageFailed", devices)
        self.assertIn("service_bootstrap.status == ServiceBootstrapLiveStatusV1::RuntimeFailed", devices)
        self.assertNotIn("services ready", devices)
        self.assertIn("RuntimeOpenCompatibilityRequired", HEADER)
        for explicit_zero in (
            "snapshot.activation_ready = 0",
            "snapshot.process_count = 0",
            "snapshot.published_endpoint_count = 0",
            "snapshot.dormant_service_count = 0",
        ):
            self.assertIn(explicit_zero, SOURCE)

    def test_dormant_dependency_satisfies_start_order_and_report_is_emitted(self) -> None:
        wait = function_body(SOURCE, "WaitForDependencies")
        self.assertIn("!ServiceReadinessSatisfiesStartOrder(dep_inspect.snapshot.readiness.readiness)", wait)
        self.assertNotIn("DependencyDormant", SOURCE)
        self.assertNotIn("ServiceReadinessAdmitsClients", wait)
        self.assertIn("return ServiceBootBlockReason::DependencyBlocked;", wait)
        self.assertNotIn("default:", wait)
        self.assertNotIn(".ready", wait)
        activate = function_body(SOURCE, "ServiceBootstrapLiveActivateAllV1")
        self.assertIn("WaitForDependencies(", activate)
        self.assertLess(activate.index("for (u32 topo_index"), activate.index("EmitBootReport(authority, blocked)"))
        self.assertIn("all boot services activated", activate)
        report = function_body(SOURCE, "EmitBootReport")
        require = ("ServiceBootReportFormatLine", "KLOG_INFO(\"svcboot\"", "ServiceBootReportFormatSummary",
                   "boot_report_published, 1u, __ATOMIC_RELEASE")
        cursor = 0
        for token in require:
            found = report.find(token, cursor)
            self.assertGreaterEqual(found, 0, token)
            cursor = found + len(token)
        # klog keeps the message pointer: lines live in static storage.
        self.assertIn("constinit ServiceBootReportLinesV1 g_service_boot_report_lines", SOURCE)
        self.assertIn("ServiceBootstrapLiveReportRowAtV1", HEADER)
        self.assertIn("u8 dormant_service_count", HEADER)

    def test_every_qemu_runner_requires_the_live_anchor(self) -> None:
        marker = "package staged and runtime open; activation disabled, compatibility manager retained"
        self.assertIn(marker, BRINGUP)
        self.assertIn(marker, PROFILE_RUNNER)
        self.assertIn(marker, FULL_RUNNER)
        self.assertIn("live anchor failed; compatibility manager retained", BRINGUP)

    def test_source_is_in_both_kernel_stages_via_configure_depends_glob(self) -> None:
        self.assertRegex(KERNEL_CMAKE, r"file\(GLOB_RECURSE DUETOS_KERNEL_SHARED_SOURCES")
        self.assertIn("CONFIGURE_DEPENDS", KERNEL_CMAKE)
        self.assertIn('"${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"', KERNEL_CMAKE)
        self.assertIn("add_executable(duetos-kernel-stage1", KERNEL_CMAKE)
        self.assertIn("add_executable(duetos-kernel", KERNEL_CMAKE)
        self.assertIn("add_dependencies(duetos-kernel-stage1 duetos-service-package-data)", KERNEL_CMAKE)
        self.assertIn("add_dependencies(duetos-kernel duetos-service-package-data)", KERNEL_CMAKE)


if __name__ == "__main__":
    unittest.main()
