// Hosted ASan+UBSan & MSVC /W4 /WX portable unit tests for Wave 24 Track 10:
//   1. UEFI vs Legacy BIOS S3 FACS waking-vector planner (`AcpiWakePlanVector`),
//      32-bit vs 64-bit mutual exclusion, low-1 MiB / <0xA0000 wake page selection,
//      and FACS `HardwareSignature` verification
//      (kernel/arch/x86_64/acpi_wakeup.h)
//   2. S0ix Modern Standby state machine (`Active -> ScreenOff -> Lps0Entry ->
//      DeepIdle -> Lps0Exit -> Active`), ACPI LPS0 `_DSM` Intel/MS & AMD UUID
//      codecs, MWAIT sub-C-state / PC10 hint planner & residency accounting,
//      spurious-wake recovery, per-device veto & reverse-order rollback, and
//      `PowerEnterS0ix()` / `PowerS0ixState()` wiring alongside S3
//      (kernel/power/s0ix_state.{h,cpp}, kernel/power/suspend.{h,cpp})
//   3. ACPI EC `_Qxx` event classification, bounded ring queue, re-entrancy guard,
//      rate-limited storm throttling & cooldown recovery, and ACPI power routing
//      (kernel/acpi/ec.{h,cpp}, kernel/acpi/acpi_power.{h,cpp})
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/power/s0ix_state.cpp
//   - kernel/power/suspend.cpp
//   - kernel/acpi/ec.cpp
//   - kernel/acpi/acpi_power.cpp

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_power.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "acpi/ec.h"
#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "log/klog.h"
#include "power/s0ix_state.h"
#include "power/suspend.h"

#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>

using namespace duetos_host_test;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct MockPlatform
{
    bool has_s3 = false;
    u64 facs_addr = 0ULL;
    u64 cpus_online = 1ULL;
    duetos::arch::AcpiWakeContext wake_ctx{};

    bool has_ecdt = false;
    duetos::acpi::AcpiEcdtInfo ecdt{};
    u8 ec_pending_queries[16]{};
    u32 ec_query_head = 0u;
    u32 ec_query_count = 0u;
    u8 ec_last_cmd = 0u;
    bool ec_obf_ready = false;
    u8 ec_data_latch = 0u;
    u64 mock_now_ns = 1000000ULL;

    void Reset()
    {
        has_s3 = false;
        facs_addr = 0ULL;
        cpus_online = 1ULL;
        wake_ctx = duetos::arch::AcpiWakeContext{};
        has_ecdt = false;
        ecdt = duetos::acpi::AcpiEcdtInfo{};
        ec_query_head = 0u;
        ec_query_count = 0u;
        ec_last_cmd = 0u;
        ec_obf_ready = false;
        ec_data_latch = 0u;
        mock_now_ns = 1000000ULL;
        duetos::power::PowerSuspendResetForHostTest();
        duetos::acpi::AcpiPowerResetRoutingForHostTest();
        duetos::acpi::AcpiEcResetForHostTest();
    }

    void PushEcQuery(u8 q)
    {
        if (ec_query_count < 16u)
        {
            ec_pending_queries[(ec_query_head + ec_query_count) % 16u] = q;
            ++ec_query_count;
        }
    }
};

MockPlatform g_plat{};

u8 MockEcInb(u16 port)
{
    if (port == 0x66u)
    {
        return g_plat.ec_obf_ready ? 0x01u : 0x00u; // IBF=0, OBF=ec_obf_ready
    }
    if (port == 0x62u)
    {
        g_plat.ec_obf_ready = false;
        return g_plat.ec_data_latch;
    }
    return 0u;
}

void MockEcOutb(u16 port, u8 val)
{
    if (port == 0x66u)
    {
        g_plat.ec_last_cmd = val;
        if (val == 0x84u) // CMD_QUERY
        {
            if (g_plat.ec_query_count > 0u)
            {
                g_plat.ec_data_latch = g_plat.ec_pending_queries[g_plat.ec_query_head];
                g_plat.ec_query_head = (g_plat.ec_query_head + 1u) % 16u;
                --g_plat.ec_query_count;
            }
            else
            {
                g_plat.ec_data_latch = 0u;
            }
            g_plat.ec_obf_ready = true;
        }
    }
}

u64 MockNowNs()
{
    g_plat.mock_now_ns += 100000ULL;
    return g_plat.mock_now_ns;
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    WriteLe32(p + 4, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4)) << 32u);
}

std::array<u8, 64> MakeSyntheticFacs(u8 version, u32 hw_sig, u32 flags, u32 vec32, u64 xvec64, u32 ospm_flags)
{
    using namespace duetos::arch;
    std::array<u8, 64> buf{};
    buf[0] = static_cast<u8>('F');
    buf[1] = static_cast<u8>('A');
    buf[2] = static_cast<u8>('C');
    buf[3] = static_cast<u8>('S');
    WriteLe32(buf.data() + kFacsOffLength, 64u);
    WriteLe32(buf.data() + kFacsOffHardwareSignature, hw_sig);
    WriteLe32(buf.data() + kFacsOffFirmwareWakingVector, vec32);
    WriteLe32(buf.data() + kFacsOffFlags, flags);
    WriteLe64(buf.data() + kFacsOffXFirmwareWakingVector, xvec64);
    buf[kFacsOffVersion] = version;
    WriteLe32(buf.data() + kFacsOffOspmFlags, ospm_flags);
    return buf;
}

// ---------------------------------------------------------------------------
// 1. UEFI vs Legacy BIOS FACS Waking-Vector Planner & HardwareSignature
// ---------------------------------------------------------------------------

void TestUefiFacsWakePlanner()
{
    using namespace duetos::arch;

    // Custom low-memory wake page bounds: UEFI strict (< 0xA0000) vs legacy (< 1 MiB).
    EXPECT_TRUE(AcpiWakeCustomLowPageValid(0x9000ULL, 0x1000ULL, true));
    EXPECT_TRUE(AcpiWakeCustomLowPageValid(0x9F000ULL, 0x1000ULL, true));
    EXPECT_FALSE(AcpiWakeCustomLowPageValid(0xA0000ULL, 0x1000ULL, true));   // VGA hole rejected in UEFI mode
    EXPECT_TRUE(AcpiWakeCustomLowPageValid(0xA0000ULL, 0x1000ULL, false));   // Legacy permits < 1 MiB
    EXPECT_FALSE(AcpiWakeCustomLowPageValid(0x8000ULL, 0x1000ULL, true));    // AP trampoline collision
    EXPECT_FALSE(AcpiWakeCustomLowPageValid(0x9010ULL, 0x1000ULL, true));    // Not 4 KiB aligned
    EXPECT_FALSE(AcpiWakeCustomLowPageValid(0x100000ULL, 0x1000ULL, false)); // >= 1 MiB

    // Low-memory region selector: prefers 0x9000, falls back to lowest Available, then NVS/Reserved.
    {
        const LowMemWakePageCandidate regions1[] = {
            {0x0000ULL, 0x8000ULL, LowMemPageRegionKind::Available},
            {0x9000ULL, 0x2000ULL, LowMemPageRegionKind::AcpiNvs},
            {0x10000ULL, 0x10000ULL, LowMemPageRegionKind::Available},
        };
        EXPECT_EQ(AcpiSelectLowMemWakePage(regions1, 3u), 0x9000ULL);
        EXPECT_EQ(AcpiSelectLowMemWakePage(regions1, 3u, kAcpiWakePhys, /*allow_reserved_or_nvs=*/false), 0x10000ULL);

        const LowMemWakePageCandidate regions2[] = {
            {0x0000ULL, 0x9000ULL, LowMemPageRegionKind::Unusable},
            {0xB000ULL, 0x2000ULL, LowMemPageRegionKind::Reserved},
            {0x14000ULL, 0x3000ULL, LowMemPageRegionKind::Available},
        };
        // Available beats Reserved when preferred 0x9000 is absent.
        EXPECT_EQ(AcpiSelectLowMemWakePage(regions2, 3u), 0x14000ULL);

        const LowMemWakePageCandidate regions3[] = {
            {0xA0000ULL, 0x40000ULL, LowMemPageRegionKind::Available}, // Above 640 KiB
            {0x12000ULL, 0x1000ULL, LowMemPageRegionKind::AcpiNvs},
        };
        EXPECT_EQ(AcpiSelectLowMemWakePage(regions3, 2u), 0x12000ULL);
        EXPECT_EQ(AcpiSelectLowMemWakePage(regions3, 2u, kAcpiWakePhys, false), 0ULL);
    }

    // FACS HardwareSignature verification.
    auto facs = MakeSyntheticFacs(/*version=*/2u, /*hw_sig=*/0xABCD1234u, kFacsFlag64BitWakeSupported, 0x9000u,
                                  0x0000000180009000ULL, kFacsOspmFlag64BitWake);
    const FacsHardwareSignatureCheck sig_ok =
        FacsVerifyHardwareSignature(facs.data(), static_cast<u32>(facs.size()), 0xABCD1234u);
    EXPECT_TRUE(sig_ok.valid);
    EXPECT_TRUE(sig_ok.matched);
    EXPECT_EQ(sig_ok.actual, 0xABCD1234u);

    const FacsHardwareSignatureCheck sig_bad =
        FacsVerifyHardwareSignature(facs.data(), static_cast<u32>(facs.size()), 0xDEAD0001u);
    EXPECT_TRUE(sig_bad.valid);
    EXPECT_FALSE(sig_bad.matched);

    // Planner Case 1: UEFI + prefer_64bit_wake=true + 64BIT_WAKE_SUPPORTED_F -> LongMode64.
    {
        AcpiWakePlanRequest req{};
        EXPECT_TRUE(FacsParseHeaderMetadata(facs.data(), static_cast<u32>(facs.size()), &req));
        req.firmware_mode = AcpiWakeFirmwareMode::Uefi;
        req.prefer_64bit_wake = true;
        req.verify_hardware_signature = true;
        req.expected_hardware_signature = 0xABCD1234u;
        req.real_mode_wake_phys = 0x9000ULL;
        req.wake64_entry_phys = 0x0000000240008000ULL;

        const AcpiWakeVectorPlan plan = AcpiWakePlanVector(req);
        EXPECT_EQ(static_cast<int>(plan.status), static_cast<int>(AcpiWakePlanStatus::Ok));
        EXPECT_EQ(static_cast<int>(plan.kind), static_cast<int>(AcpiWakeVectorKind::LongMode64));
        EXPECT_EQ(plan.firmware_waking_vector, 0u);
        EXPECT_EQ(plan.x_firmware_waking_vector, 0x0000000240008000ULL);
        EXPECT_TRUE(plan.clear_firmware_waking_vector);
        EXPECT_FALSE(plan.clear_x_firmware_waking_vector);
        EXPECT_TRUE(plan.set_ospm_64bit_wake_flag);
        EXPECT_FALSE(plan.clear_ospm_64bit_wake_flag);

        const FacsWakeArmResult applied = FacsApplyWakePlan(facs.data(), static_cast<u32>(facs.size()), plan);
        EXPECT_EQ(static_cast<int>(applied.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0x0000000240008000ULL);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags) & kFacsOspmFlag64BitWake, kFacsOspmFlag64BitWake);
    }

    // Planner Case 2: Switch same FACS back to UEFI 32-bit RealMode -> zeroes X vector & clears 64BIT_WAKE_F.
    {
        AcpiWakePlanRequest req{};
        EXPECT_TRUE(FacsParseHeaderMetadata(facs.data(), static_cast<u32>(facs.size()), &req));
        req.firmware_mode = AcpiWakeFirmwareMode::Uefi;
        req.prefer_64bit_wake = false;
        req.verify_hardware_signature = true;
        req.expected_hardware_signature = 0xABCD1234u;
        req.real_mode_wake_phys = 0x12000ULL; // Custom low page < 0xA0000

        const AcpiWakeVectorPlan plan = AcpiWakePlanVector(req);
        EXPECT_EQ(static_cast<int>(plan.status), static_cast<int>(AcpiWakePlanStatus::Ok));
        EXPECT_EQ(static_cast<int>(plan.kind), static_cast<int>(AcpiWakeVectorKind::RealMode32));
        EXPECT_EQ(plan.firmware_waking_vector, 0x12000u);
        EXPECT_EQ(plan.x_firmware_waking_vector, 0ULL);
        EXPECT_TRUE(plan.clear_x_firmware_waking_vector);
        EXPECT_TRUE(plan.clear_ospm_64bit_wake_flag);

        const FacsWakeArmResult applied = FacsApplyWakePlan(facs.data(), static_cast<u32>(facs.size()), plan);
        EXPECT_EQ(static_cast<int>(applied.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0x12000u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0ULL);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags) & kFacsOspmFlag64BitWake, 0u);
    }

    // Planner Case 3: Legacy BIOS never selects 64-bit wake even when FACS advertises it.
    {
        AcpiWakePlanRequest req{};
        EXPECT_TRUE(FacsParseHeaderMetadata(facs.data(), static_cast<u32>(facs.size()), &req));
        req.firmware_mode = AcpiWakeFirmwareMode::LegacyBios;
        req.prefer_64bit_wake = true;
        req.real_mode_wake_phys = 0x9000ULL;
        req.wake64_entry_phys = 0x0000000240008000ULL;

        const AcpiWakeVectorPlan plan = AcpiWakePlanVector(req);
        EXPECT_EQ(static_cast<int>(plan.status), static_cast<int>(AcpiWakePlanStatus::Ok));
        EXPECT_EQ(static_cast<int>(plan.kind), static_cast<int>(AcpiWakeVectorKind::RealMode32));
        EXPECT_EQ(plan.firmware_waking_vector, 0x9000u);
        EXPECT_TRUE(plan.clear_x_firmware_waking_vector);

        // Without real-mode fallback, Legacy BIOS rejects 64-bit-only request.
        req.real_mode_wake_phys = 0ULL;
        EXPECT_EQ(static_cast<int>(AcpiWakePlanVector(req).status),
                  static_cast<int>(AcpiWakePlanStatus::Unsupported64BitWake));
    }

    // Planner Case 4: Negative rejections (HardwareSignature mismatch, unaligned, >= 1 MiB, non-canonical 64-bit).
    {
        AcpiWakePlanRequest req{};
        EXPECT_TRUE(FacsParseHeaderMetadata(facs.data(), static_cast<u32>(facs.size()), &req));
        req.firmware_mode = AcpiWakeFirmwareMode::Uefi;
        req.verify_hardware_signature = true;
        req.expected_hardware_signature = 0x11112222u;
        EXPECT_EQ(static_cast<int>(AcpiWakePlanVector(req).status),
                  static_cast<int>(AcpiWakePlanStatus::HardwareSignatureMismatch));

        req.verify_hardware_signature = false;
        req.real_mode_wake_phys = 0x9008ULL; // unaligned
        EXPECT_EQ(static_cast<int>(AcpiWakePlanVector(req).status),
                  static_cast<int>(AcpiWakePlanStatus::InvalidWakePage));

        req.real_mode_wake_phys = 0x100000ULL; // >= 1 MiB
        EXPECT_EQ(static_cast<int>(AcpiWakePlanVector(req).status),
                  static_cast<int>(AcpiWakePlanStatus::InvalidWakePage));

        req.prefer_64bit_wake = true;
        req.wake64_entry_phys = 0x0000000100000008ULL; // unaligned 64-bit entry
        EXPECT_EQ(static_cast<int>(AcpiWakePlanVector(req).status),
                  static_cast<int>(AcpiWakePlanStatus::InvalidWakePage));

        req.wake64_entry_phys = (1ULL << 52); // exceeds 52-bit physical ceiling
        EXPECT_EQ(static_cast<int>(AcpiWakePlanVector(req).status),
                  static_cast<int>(AcpiWakePlanStatus::InvalidWakePage));
    }
}

// ---------------------------------------------------------------------------
// 2. S0ix Modern Standby State Machine, LPS0 _DSM, MWAIT, Veto & Suspend Wiring
// ---------------------------------------------------------------------------

struct S0ixTestContext
{
    u32 dsm_count = 0u;
    u32 dsm_fns[16]{};
    duetos::power::Lps0DsmVendor last_vendor = duetos::power::Lps0DsmVendor::IntelMicrosoft;
    u32 fail_dsm_fn = 0xFFFFFFFFu;

    u32 quiesce_seq[8]{};
    u32 quiesce_count = 0u;
    u32 resume_seq[8]{};
    u32 resume_count = 0u;
    u32 veto_dev_idx = 0xFFFFFFFFu;

    u32 spurious_before_wake = 0u;
    u32 wake_source_to_deliver = duetos::power::kS0ixWakeLid;
    u32 spurious_source = duetos::power::kS0ixWakeNetworkWol;
    u64 per_idle_ns = 250000ULL;
    u64 per_pc10_ns = 200000ULL;
    u32 observed_mwait_hint = 0u;
};

bool TestS0ixDsmHook(const duetos::power::Lps0DsmCall& call, void* ctx)
{
    auto* c = static_cast<S0ixTestContext*>(ctx);
    c->last_vendor = call.vendor;
    if (c->dsm_count < 16u)
    {
        c->dsm_fns[c->dsm_count] = call.function_index;
    }
    ++c->dsm_count;
    return call.function_index != c->fail_dsm_fn;
}

duetos::power::S0ixIdleWakeResult TestS0ixIdleHook(const duetos::power::MwaitPlan& plan, u32 /*armed*/, u32 retry_idx,
                                                   void* ctx)
{
    auto* c = static_cast<S0ixTestContext*>(ctx);
    c->observed_mwait_hint = plan.eax_hint;
    duetos::power::S0ixIdleWakeResult r{};
    r.elapsed_ns = c->per_idle_ns;
    r.pc10_delta_ns = c->per_pc10_ns;
    r.wake_sources = (retry_idx < c->spurious_before_wake) ? c->spurious_source : c->wake_source_to_deliver;
    r.hardware_error = false;
    return r;
}

template <u32 kIdx> duetos::power::S0ixDeviceVerdict TestQuiesceDev(void* ctx)
{
    auto* c = static_cast<S0ixTestContext*>(ctx);
    c->quiesce_seq[c->quiesce_count++] = kIdx;
    return (c->veto_dev_idx == kIdx) ? duetos::power::S0ixDeviceVerdict::Veto : duetos::power::S0ixDeviceVerdict::Ready;
}

template <u32 kIdx> void TestResumeDev(void* ctx)
{
    auto* c = static_cast<S0ixTestContext*>(ctx);
    c->resume_seq[c->resume_count++] = kIdx;
}

void TestS0ixCodecMwaitAndStateMachine()
{
    using namespace duetos::power;

    // A) ACPI LPS0 _DSM UUID wire-format verification (Intel/MS + AMD).
    // Intel/MS c4eb40a0-6cd2-11e2-bcfd-0800200c9a66:
    const u8 expected_intel[16] = {0xA0, 0x40, 0xEB, 0xC4, 0xD2, 0x6C, 0xE2, 0x11,
                                   0xBC, 0xFD, 0x08, 0x00, 0x20, 0x0C, 0x9A, 0x66};
    // AMD e3f32452-febc-43ce-9039-932122d37721:
    const u8 expected_amd[16] = {0x52, 0x24, 0xF3, 0xE3, 0xBC, 0xFE, 0xCE, 0x43,
                                 0x90, 0x39, 0x93, 0x21, 0x22, 0xD3, 0x77, 0x21};

    const Lps0DsmCall c_enum = EncodeLps0DsmCall(Lps0DsmVendor::IntelMicrosoft, Lps0DsmFunction::Enum);
    EXPECT_TRUE(c_enum.valid);
    EXPECT_EQ(c_enum.function_index, 0u);
    EXPECT_TRUE(std::memcmp(c_enum.uuid_bytes, expected_intel, 16) == 0);
    EXPECT_TRUE(Lps0UuidMatches(c_enum.uuid_bytes, Lps0DsmVendor::IntelMicrosoft));
    EXPECT_FALSE(Lps0UuidMatches(c_enum.uuid_bytes, Lps0DsmVendor::Amd));

    const Lps0DsmCall c_amd = EncodeLps0DsmCall(Lps0DsmVendor::Amd, Lps0DsmFunction::Entry);
    EXPECT_TRUE(c_amd.valid);
    EXPECT_EQ(c_amd.function_index, 5u);
    EXPECT_TRUE(std::memcmp(c_amd.uuid_bytes, expected_amd, 16) == 0);
    EXPECT_TRUE(Lps0UuidMatches(c_amd.uuid_bytes, Lps0DsmVendor::Amd));

    // Function-mask decoding & gating (bit 0 must be set + target bit).
    const u8 raw_mask[2] = {0x61u, 0x00u}; // bits 0 (Enum), 5 (Entry), 6 (Exit)
    const u32 decoded_mask = Lps0DecodeFunctionMask(raw_mask, sizeof(raw_mask));
    EXPECT_EQ(decoded_mask, 0x61u);
    EXPECT_TRUE(
        EncodeLps0DsmCall(Lps0DsmVendor::IntelMicrosoft, Lps0DsmFunction::Entry, decoded_mask).supported_by_mask);
    EXPECT_TRUE(
        EncodeLps0DsmCall(Lps0DsmVendor::IntelMicrosoft, Lps0DsmFunction::Exit, decoded_mask).supported_by_mask);
    EXPECT_FALSE(
        EncodeLps0DsmCall(Lps0DsmVendor::IntelMicrosoft, Lps0DsmFunction::ScreenOff, decoded_mask).supported_by_mask);
    EXPECT_FALSE(
        EncodeLps0DsmCall(Lps0DsmVendor::IntelMicrosoft, static_cast<Lps0DsmFunction>(2u), kLps0DsmMaskAllStandard)
            .valid);

    // B) MWAIT hint codec & deepest-hint CPUID.05H planner.
    EXPECT_EQ(EncodeMwaitHint(kMwaitCstateC1, 1u), 0x01u);
    EXPECT_EQ(EncodeMwaitHint(kMwaitCstateC6, 0u), 0x20u);
    EXPECT_EQ(EncodeMwaitHint(kMwaitCstateC7, 3u), 0x33u);
    EXPECT_EQ(EncodeMwaitHint(kMwaitCstateC10, 0u), 0x60u);
    EXPECT_EQ(DecodeMwaitHintCstate(0x60u), kMwaitCstateC10);
    EXPECT_EQ(DecodeMwaitHintSubstate(0x33u), u8(3));

    const MwaitPlan pc10 = PlanDeepestMwaitHint(0x3u, 0x11142120u, true);
    EXPECT_TRUE(pc10.supported);
    EXPECT_TRUE(pc10.pc10_capable);
    EXPECT_EQ(pc10.eax_hint, 0x60u);
    EXPECT_EQ(pc10.ecx_extensions, kMwaitEcxBreakOnInterrupt);

    const MwaitPlan c8_capped = PlanDeepestMwaitHint(0x3u, 0x11142120u, /*prefer_pc10=*/false);
    EXPECT_TRUE(c8_capped.supported);
    EXPECT_EQ(c8_capped.target_cstate, kMwaitCstateC8);
    EXPECT_EQ(c8_capped.eax_hint, 0x40u);

    EXPECT_FALSE(PlanDeepestMwaitHint(0x0u, 0x11142120u, true).supported);
    EXPECT_EQ(ComputePc10ResidencyDelta(1000ULL, 3500ULL), 2500ULL);
    EXPECT_EQ(ComputePc10ResidencyDelta(4000ULL, 3500ULL), 0ULL);

    MwaitPlan probed{};
    EXPECT_TRUE(S0ixProbeCpuMwait(&probed, true));
    EXPECT_TRUE(probed.pc10_capable);

    // C) Wake-source mask validation.
    EXPECT_EQ(S0ixSanitizeWakeMask(0xFFFF0000u | kS0ixWakeRtc | kS0ixWakeEcQuery), kS0ixWakeRtc | kS0ixWakeEcQuery);
    EXPECT_TRUE(S0ixWakeEventMatchesMask(kS0ixWakeLid | kS0ixWakeEcQuery, kS0ixWakeEcQuery));
    EXPECT_FALSE(S0ixWakeEventMatchesMask(kS0ixWakeLid | kS0ixWakeEcQuery, kS0ixWakeNetworkWol));

    // D) Full state machine cycle: Active -> ScreenOff -> Lps0Entry -> DeepIdle -> Lps0Exit -> Active
    //    with 3 spurious wakes (unmasked NetworkWoL) followed by qualifying EC _Qxx wake.
    S0ixStateMachine sm{};
    S0ixConfig cfg{};
    cfg.dsm_vendor = Lps0DsmVendor::Amd;
    cfg.max_spurious_wakes = 5u;
    cfg.mwait_plan = pc10;
    sm.Configure(cfg);

    S0ixTestContext ctx{};
    ctx.spurious_before_wake = 3u;
    ctx.spurious_source = kS0ixWakeNetworkWol;
    ctx.wake_source_to_deliver = kS0ixWakeEcQuery;

    EXPECT_TRUE(sm.RegisterDevice("gpu", &TestQuiesceDev<0>, &TestResumeDev<0>, &ctx));
    EXPECT_TRUE(sm.RegisterDevice("nvme", &TestQuiesceDev<1>, &TestResumeDev<1>, &ctx));
    EXPECT_TRUE(sm.RegisterDevice("hid", &TestQuiesceDev<2>, &TestResumeDev<2>, &ctx));

    const S0ixPlatformHooks hooks{&TestS0ixDsmHook, &TestS0ixIdleHook, &ctx};
    const u32 armed = kS0ixWakePowerButton | kS0ixWakeLid | kS0ixWakeEcQuery;
    const S0ixOutcome out = sm.RunCycle(/*platform_s0ix_capable=*/true, armed, hooks);
    EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::Resumed));
    EXPECT_EQ(static_cast<int>(sm.State()), static_cast<int>(S0ixState::Active));

    // Verify exact 6-state trace.
    EXPECT_EQ(sm.LastTransitionCount(), 6u);
    EXPECT_EQ(static_cast<int>(sm.TransitionAt(0u)), static_cast<int>(S0ixState::Active));
    EXPECT_EQ(static_cast<int>(sm.TransitionAt(1u)), static_cast<int>(S0ixState::ScreenOff));
    EXPECT_EQ(static_cast<int>(sm.TransitionAt(2u)), static_cast<int>(S0ixState::Lps0Entry));
    EXPECT_EQ(static_cast<int>(sm.TransitionAt(3u)), static_cast<int>(S0ixState::DeepIdle));
    EXPECT_EQ(static_cast<int>(sm.TransitionAt(4u)), static_cast<int>(S0ixState::Lps0Exit));
    EXPECT_EQ(static_cast<int>(sm.TransitionAt(5u)), static_cast<int>(S0ixState::Active));

    // Verify AMD LPS0 _DSM call order: ScreenOff(3) -> Entry(5) -> Exit(6) -> ScreenOn(4).
    EXPECT_EQ(static_cast<int>(ctx.last_vendor), static_cast<int>(Lps0DsmVendor::Amd));
    EXPECT_EQ(ctx.dsm_count, 4u);
    EXPECT_EQ(ctx.dsm_fns[0], 3u);
    EXPECT_EQ(ctx.dsm_fns[1], 5u);
    EXPECT_EQ(ctx.dsm_fns[2], 6u);
    EXPECT_EQ(ctx.dsm_fns[3], 4u);

    // Forward quiesce (0,1,2) and strict reverse resume (2,1,0).
    EXPECT_EQ(ctx.quiesce_count, 3u);
    EXPECT_EQ(ctx.quiesce_seq[0], 0u);
    EXPECT_EQ(ctx.quiesce_seq[1], 1u);
    EXPECT_EQ(ctx.quiesce_seq[2], 2u);
    EXPECT_EQ(ctx.resume_count, 3u);
    EXPECT_EQ(ctx.resume_seq[0], 2u);
    EXPECT_EQ(ctx.resume_seq[1], 1u);
    EXPECT_EQ(ctx.resume_seq[2], 0u);

    // Residency + spurious-wake accounting (3 spurious + 1 qualifying = 4 idle slices).
    EXPECT_EQ(ctx.observed_mwait_hint, 0x60u);
    EXPECT_EQ(sm.Stats().total_cycles_entered, 1ULL);
    EXPECT_EQ(sm.Stats().total_cycles_resumed, 1ULL);
    EXPECT_EQ(sm.Stats().total_spurious_wakes, 3ULL);
    EXPECT_EQ(sm.Stats().last_wake_sources, kS0ixWakeEcQuery);
    EXPECT_EQ(sm.Stats().deep_idle_ns, 1000000ULL);
    EXPECT_EQ(sm.Stats().pc10_residency_ns, 800000ULL);

    // E) Spurious-wake budget exhaustion cleanly exits via Lps0Exit -> Active.
    ctx = S0ixTestContext{};
    ctx.spurious_before_wake = 100u; // exceeds max_spurious_wakes (5)
    const S0ixOutcome exh = sm.RunCycle(true, armed, hooks);
    EXPECT_EQ(static_cast<int>(exh), static_cast<int>(S0ixOutcome::SpuriousWakeExhausted));
    EXPECT_EQ(static_cast<int>(sm.State()), static_cast<int>(S0ixState::Active));
    EXPECT_EQ(ctx.resume_count, 3u);
    EXPECT_EQ(ctx.dsm_count, 4u); // 3, 5, 6, 4

    // F) Quiesce-time veto on device 2 rolls back devices 1 then 0 and calls ScreenOn(4).
    ctx = S0ixTestContext{};
    ctx.veto_dev_idx = 2u;
    const S0ixOutcome veto_out = sm.RunCycle(true, armed, hooks);
    EXPECT_EQ(static_cast<int>(veto_out), static_cast<int>(S0ixOutcome::DeviceVetoed));
    EXPECT_EQ(static_cast<int>(sm.State()), static_cast<int>(S0ixState::Active));
    EXPECT_STREQ(sm.Stats().last_veto_name, "hid");
    EXPECT_EQ(ctx.resume_count, 2u);
    EXPECT_EQ(ctx.resume_seq[0], 1u);
    EXPECT_EQ(ctx.resume_seq[1], 0u);
    EXPECT_EQ(ctx.dsm_count, 2u);
    EXPECT_EQ(ctx.dsm_fns[0], 3u); // ScreenOff
    EXPECT_EQ(ctx.dsm_fns[1], 4u); // ScreenOn rollback

    // G) LPS0 Entry _DSM (fn 5) failure rolls back all 3 quiesced devices (2,1,0) & sends ScreenOn(4).
    ctx = S0ixTestContext{};
    ctx.fail_dsm_fn = 5u;
    const S0ixOutcome dsm_fail = sm.RunCycle(true, armed, hooks);
    EXPECT_EQ(static_cast<int>(dsm_fail), static_cast<int>(S0ixOutcome::Lps0DsmFailed));
    EXPECT_EQ(static_cast<int>(sm.State()), static_cast<int>(S0ixState::Active));
    EXPECT_EQ(ctx.resume_count, 3u);
    EXPECT_EQ(ctx.resume_seq[0], 2u);
    EXPECT_EQ(ctx.resume_seq[1], 1u);
    EXPECT_EQ(ctx.resume_seq[2], 0u);

    // H) Permanent veto blocks immediately before any quiesce or DSM call.
    ctx = S0ixTestContext{};
    EXPECT_TRUE(sm.RegisterVeto("legacy-dma", "no D0ix state save"));
    EXPECT_EQ(static_cast<int>(sm.RunCycle(true, armed, hooks)), static_cast<int>(S0ixOutcome::DeviceVetoed));
    EXPECT_EQ(ctx.dsm_count, 0u);
    EXPECT_EQ(ctx.quiesce_count, 0u);
    EXPECT_STREQ(sm.Stats().last_veto_name, "legacy-dma");

    // I) Run production S0ixSelfTest() directly.
    S0ixSelfTest();
}

void TestSuspendS0ixWiring()
{
    using namespace duetos::power;

    // 1. Without FADT bit 21, PowerEnterS0ix refuses with Unsupported.
    g_plat.Reset();
    EXPECT_EQ(static_cast<int>(PowerS0ixState()), static_cast<int>(S0ixState::Active));
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix()), static_cast<int>(S0ixOutcome::Unsupported));

    // 2. With FADT bit 21 set, PowerEnterS0ix runs cleanly while S3 check still reports S0ixReady.
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable | kFadtFlagHwReducedAcpi, true);
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeNone)), static_cast<int>(S0ixOutcome::NoWakeSources));
    EXPECT_TRUE(PowerS0ixSetWakeMask(kS0ixWakeRtc | kS0ixWakePowerButton));
    EXPECT_FALSE(PowerS0ixSetWakeMask(kS0ixWakeNone));

    S0ixTestContext ctx{};
    ctx.wake_source_to_deliver = kS0ixWakeRtc;
    const S0ixPlatformHooks hooks{&TestS0ixDsmHook, &TestS0ixIdleHook, &ctx};
    EXPECT_TRUE(PowerS0ixRegisterDevice("igpu", &TestQuiesceDev<0>, &TestResumeDev<0>, &ctx));
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixUseConfiguredWakeMask, &hooks)),
              static_cast<int>(S0ixOutcome::Resumed));
    EXPECT_EQ(static_cast<int>(PowerS0ixState()), static_cast<int>(S0ixState::Active));
    EXPECT_EQ(PowerS0ixStats().total_cycles_resumed, 1ULL);
    EXPECT_EQ(PowerS0ixStats().last_wake_sources, kS0ixWakeRtc);

    // 3. S0ix veto does NOT break S3 PowerSuspendCheck on dual-mode hardware!
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    EXPECT_TRUE(PowerS0ixVeto("s0ix-only-blocker", "deep idle incompatible"));
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeRtc, &hooks)), static_cast<int>(S0ixOutcome::DeviceVetoed));
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::Cycled));
    g_plat.Reset();
}

// ---------------------------------------------------------------------------
// 3. ACPI EC `_Qxx` Event Classification, Re-Entrancy, Storm & Power Routing
// ---------------------------------------------------------------------------

struct PowerCallbackLog
{
    u32 battery = 0u;
    u32 ac = 0u;
    u32 lid = 0u;
    u32 thermal = 0u;
    i32 brightness_delta_sum = 0;
    u32 hotkey = 0u;
    u8 last_hotkey_code = 0u;
};

void CbBattery(u8, void* ctx)
{
    ++static_cast<PowerCallbackLog*>(ctx)->battery;
}
void CbAc(u8, void* ctx)
{
    ++static_cast<PowerCallbackLog*>(ctx)->ac;
}
void CbLid(u8, void* ctx)
{
    ++static_cast<PowerCallbackLog*>(ctx)->lid;
}
void CbThermal(u8, void* ctx)
{
    ++static_cast<PowerCallbackLog*>(ctx)->thermal;
}
void CbBrightness(i32 delta, u8, void* ctx)
{
    static_cast<PowerCallbackLog*>(ctx)->brightness_delta_sum += delta;
}
void CbHotkey(u8 code, void* ctx)
{
    auto* log = static_cast<PowerCallbackLog*>(ctx);
    ++log->hotkey;
    log->last_hotkey_code = code;
}

struct ReentrantCtx
{
    duetos::acpi::EcQueryEventRouter* router = nullptr;
    u32 invocations = 0u;
    u32 nested_drain_return = 99u;
};

void ReentrantHandler(const duetos::acpi::EcQueryEvent&, void* ctx)
{
    auto* r = static_cast<ReentrantCtx*>(ctx);
    ++r->invocations;
    r->nested_drain_return = r->router->Drain(8u);
}

void TestEcQueryEventRouterAndPowerRouting()
{
    using namespace duetos::acpi;

    g_plat.Reset();

    // A) Default classification & custom OEM binding.
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x00u)), static_cast<int>(EcQueryEventKind::Unknown));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x10u)),
              static_cast<int>(EcQueryEventKind::BrightnessDown));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x11u)),
              static_cast<int>(EcQueryEventKind::BrightnessUp));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x20u)),
              static_cast<int>(EcQueryEventKind::AcAdapterChange));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x30u)),
              static_cast<int>(EcQueryEventKind::BatteryThreshold));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x40u)),
              static_cast<int>(EcQueryEventKind::LidStateChange));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x50u)), static_cast<int>(EcQueryEventKind::ThermalTrip));
    EXPECT_EQ(static_cast<int>(AcpiEcClassifyDefaultQueryCode(0x6Au)), static_cast<int>(EcQueryEventKind::Hotkey));

    EXPECT_FALSE(AcpiEcBindQueryCode(0x00u, EcQueryEventKind::Hotkey));
    EXPECT_TRUE(AcpiEcBindQueryCode(0x88u, EcQueryEventKind::LidStateChange));
    EXPECT_EQ(static_cast<int>(AcpiEcEventRouter().Classify(0x88u)),
              static_cast<int>(EcQueryEventKind::LidStateChange));

    // B) Storm throttling + cooldown recovery.
    EcStormPolicy storm{};
    storm.max_events_per_window = 4u;
    storm.window_ns = 1000000ULL;   // 1 ms window
    storm.cooldown_ns = 5000000ULL; // 5 ms cooldown
    storm.max_dispatch_per_drain = 16u;
    AcpiEcSetStormPolicy(storm);

    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x00u, 1000ULL)),
              static_cast<int>(EcQueryEnqueueStatus::IgnoredZero));
    for (u32 i = 0u; i < 4u; ++i)
    {
        EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(static_cast<u8>(0x30u), 1000ULL + i * 100ULL)),
                  static_cast<int>(EcQueryEnqueueStatus::Enqueued));
    }
    // 5th event in same 1 ms window triggers storm throttle!
    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x30u, 1500ULL)),
              static_cast<int>(EcQueryEnqueueStatus::StormThrottled));
    EXPECT_TRUE(AcpiEcEventStats().storm_active);
    EXPECT_EQ(AcpiEcEventStats().storm_activations, 1ULL);

    // Event during cooldown is dropped.
    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x40u, 1500ULL + 2000000ULL)),
              static_cast<int>(EcQueryEnqueueStatus::StormThrottled));
    EXPECT_EQ(AcpiEcEventStats().storm_dropped, 2ULL);

    // Event after cooldown expires recovers cleanly!
    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x40u, 1500ULL + 5000000ULL)),
              static_cast<int>(EcQueryEnqueueStatus::Enqueued));
    EXPECT_FALSE(AcpiEcEventStats().storm_active);
    EXPECT_EQ(AcpiEcDrainEventQueue(16u), 5u);

    // C) Bounded queue overflow (capacity = 32).
    g_plat.Reset();
    EcStormPolicy high_limit{};
    high_limit.max_events_per_window = 100u;
    high_limit.window_ns = 1000000ULL;
    high_limit.cooldown_ns = 1000000ULL;
    high_limit.max_dispatch_per_drain = 32u;
    AcpiEcSetStormPolicy(high_limit);
    for (u32 i = 0u; i < kEcQueryQueueCapacity; ++i)
    {
        EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x60u, 1000ULL + i)),
                  static_cast<int>(EcQueryEnqueueStatus::Enqueued));
    }
    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x60u, 2000ULL)),
              static_cast<int>(EcQueryEnqueueStatus::QueueFull));
    EXPECT_EQ(AcpiEcEventStats().queue_overflow_dropped, 1ULL);
    EXPECT_EQ(AcpiEcDrainEventQueue(32u), kEcQueryQueueCapacity);
    EXPECT_EQ(AcpiEcEventStats().pending_depth, 0u);

    // D) Re-entrancy guard prevents recursive Drain() corruption.
    EcQueryEventRouter re_router{};
    ReentrantCtx re_ctx{&re_router, 0u, 99u};
    EXPECT_TRUE(
        re_router.RegisterHandler("reentrant-test", EcQueryEventKind::Unknown, true, &ReentrantHandler, &re_ctx));
    EXPECT_EQ(static_cast<int>(re_router.Enqueue(0x20u, 100ULL)), static_cast<int>(EcQueryEnqueueStatus::Enqueued));
    EXPECT_EQ(static_cast<int>(re_router.Enqueue(0x30u, 200ULL)), static_cast<int>(EcQueryEnqueueStatus::Enqueued));
    EXPECT_EQ(re_router.Drain(8u), 2u);
    EXPECT_EQ(re_ctx.invocations, 2u);
    EXPECT_EQ(re_ctx.nested_drain_return, 0u);
    EXPECT_EQ(re_router.Stats().reentrant_blocked, 2ULL);

    // E) End-to-end live EC ECDT init -> CMD_QUERY drain -> ACPI Power Routing!
    g_plat.Reset();
    g_plat.has_ecdt = true;
    g_plat.ecdt.control_space_id = 1u; // SystemIO
    g_plat.ecdt.data_space_id = 1u;
    g_plat.ecdt.control_address = 0x66u;
    g_plat.ecdt.data_address = 0x62u;
    g_plat.ecdt.gpe_bit = 0x17u;
    std::memcpy(g_plat.ecdt.ec_id, "\\_SB.PCI0.EC0", 14u);
    AcpiEcSetHostHooksForHostTest(&MockEcInb, &MockEcOutb, &MockNowNs);
    AcpiEcInit();
    EXPECT_TRUE(AcpiEcPresent());

    PowerCallbackLog cb_log{};
    AcpiPowerRouteCallbacks cbs{&CbBattery, &CbAc, &CbLid, &CbThermal, &CbBrightness, &CbHotkey, &cb_log};
    EXPECT_TRUE(AcpiPowerInstallEcRouting(&cbs));

    // Queue all 7 classified EC query types onto the simulated EC controller.
    g_plat.PushEcQuery(0x30u); // BatteryThreshold
    g_plat.PushEcQuery(0x21u); // AcAdapterChange
    g_plat.PushEcQuery(0x41u); // LidStateChange
    g_plat.PushEcQuery(0x52u); // ThermalTrip
    g_plat.PushEcQuery(0x11u); // BrightnessUp (+1)
    g_plat.PushEcQuery(0x11u); // BrightnessUp (+1)
    g_plat.PushEcQuery(0x10u); // BrightnessDown (-1)
    g_plat.PushEcQuery(0x6Du); // Hotkey

    u32 drained = 0u;
    while (AcpiEcDispatchPendingQuery())
    {
        ++drained;
    }
    EXPECT_EQ(drained, 8u);
    EXPECT_EQ(cb_log.battery, 1u);
    EXPECT_EQ(cb_log.ac, 1u);
    EXPECT_EQ(cb_log.lid, 1u);
    EXPECT_EQ(cb_log.thermal, 1u);
    EXPECT_EQ(cb_log.brightness_delta_sum, 1);
    EXPECT_EQ(cb_log.hotkey, 1u);
    EXPECT_EQ(cb_log.last_hotkey_code, u8(0x6Du));

    const AcpiPowerEventRoutingStats rt_stats = AcpiPowerGetRoutingStats();
    EXPECT_EQ(rt_stats.total_routed, 8ULL);
    EXPECT_EQ(rt_stats.battery_refreshes, 1ULL);
    EXPECT_EQ(rt_stats.ac_refreshes, 1ULL);
    EXPECT_EQ(rt_stats.lid_refreshes, 1ULL);
    EXPECT_EQ(rt_stats.thermal_trips, 1ULL);
    EXPECT_EQ(rt_stats.brightness_up, 2ULL);
    EXPECT_EQ(rt_stats.brightness_down, 1ULL);
    EXPECT_EQ(rt_stats.hotkeys, 1ULL);
    EXPECT_EQ(static_cast<int>(rt_stats.last_action), static_cast<int>(AcpiPowerActionKind::DispatchHotkey));

    // F) Run production AcpiEcSelfTest() and AcpiPowerSelfTest() directly.
    g_plat.Reset();
    AcpiEcSelfTest();
    AcpiPowerSelfTest();
}

// ---------------------------------------------------------------------------
// H7 / B16: EC transactions from two tasks must not interleave.
//
// StrictEc models the EC_SC / EC_DATA handshake as a state machine and
// counts every protocol violation: a command written while another
// transaction is mid-flight, a data byte written in the wrong phase, or a
// data read with no byte ready. Status reads yield the host thread, which
// widens the window between the steps of one transaction.
// ---------------------------------------------------------------------------

constexpr u16 kStrictEcCmd = 0x366u;
constexpr u16 kStrictEcData = 0x362u;

struct StrictEc
{
    enum class Phase : u8
    {
        Idle,
        ReadCmd,
        ReadReady,
        WriteCmd,
        WriteAddr,
    };
    std::mutex lock;
    Phase phase = Phase::Idle;
    bool obf = false;
    u8 latch = 0u;
    u8 write_addr = 0u;
    u8 mem[256]{};
    u32 violations = 0u;
};

StrictEc g_strict_ec;
std::atomic<u64> g_strict_now_ns{0ULL};

u8 StrictEcInb(u16 port)
{
    if (port == kStrictEcCmd)
    {
        u8 status = 0u;
        {
            std::lock_guard<std::mutex> g(g_strict_ec.lock);
            status = g_strict_ec.obf ? 0x01u : 0x00u; // IBF always drained
        }
        std::this_thread::yield();
        return status;
    }
    if (port == kStrictEcData)
    {
        std::lock_guard<std::mutex> g(g_strict_ec.lock);
        if (!g_strict_ec.obf || g_strict_ec.phase != StrictEc::Phase::ReadReady)
            ++g_strict_ec.violations;
        g_strict_ec.obf = false;
        g_strict_ec.phase = StrictEc::Phase::Idle;
        return g_strict_ec.latch;
    }
    return 0u; // port 0x80 delay reads
}

void StrictEcOutb(u16 port, u8 val)
{
    std::lock_guard<std::mutex> g(g_strict_ec.lock);
    if (port == kStrictEcCmd)
    {
        if (g_strict_ec.phase != StrictEc::Phase::Idle || g_strict_ec.obf)
            ++g_strict_ec.violations;
        if (val == 0x80u)
            g_strict_ec.phase = StrictEc::Phase::ReadCmd;
        else if (val == 0x81u)
            g_strict_ec.phase = StrictEc::Phase::WriteCmd;
        else
            ++g_strict_ec.violations;
        return;
    }
    if (port != kStrictEcData)
        return;
    switch (g_strict_ec.phase)
    {
    case StrictEc::Phase::ReadCmd:
        g_strict_ec.latch = g_strict_ec.mem[val];
        g_strict_ec.obf = true;
        g_strict_ec.phase = StrictEc::Phase::ReadReady;
        break;
    case StrictEc::Phase::WriteCmd:
        g_strict_ec.write_addr = val;
        g_strict_ec.phase = StrictEc::Phase::WriteAddr;
        break;
    case StrictEc::Phase::WriteAddr:
        g_strict_ec.mem[g_strict_ec.write_addr] = val;
        g_strict_ec.phase = StrictEc::Phase::Idle;
        break;
    default:
        ++g_strict_ec.violations;
        break;
    }
}

u64 StrictNowNs()
{
    // 0.1 ms per poll: a stalled handshake times out after ~1000 polls.
    return g_strict_now_ns.fetch_add(100000ULL) + 100000ULL;
}

void TestEcTransactionsSerialized()
{
    using namespace duetos::acpi;
    g_plat.Reset();
    g_plat.has_ecdt = true;
    g_plat.ecdt.control_space_id = 1u;
    g_plat.ecdt.data_space_id = 1u;
    g_plat.ecdt.control_address = kStrictEcCmd;
    g_plat.ecdt.data_address = kStrictEcData;
    std::memcpy(g_plat.ecdt.ec_id, "\\_SB.EC0", 9u);
    {
        std::lock_guard<std::mutex> g(g_strict_ec.lock);
        g_strict_ec.phase = StrictEc::Phase::Idle;
        g_strict_ec.obf = false;
        g_strict_ec.violations = 0u;
        g_strict_ec.mem[0x10] = 0xA1u;
        g_strict_ec.mem[0x20] = 0x00u;
    }
    AcpiEcSetHostHooksForHostTest(&StrictEcInb, &StrictEcOutb, &StrictNowNs);
    AcpiEcInit();
    EXPECT_TRUE(AcpiEcPresent());

    constexpr u32 kIters = 2000u;
    std::atomic<u32> failures{0u};
    std::thread reader(
        [&]()
        {
            for (u32 i = 0; i < kIters; ++i)
            {
                u8 v = 0u;
                if (!AcpiEcRead(0x10u, &v) || v != 0xA1u)
                    failures.fetch_add(1u);
            }
        });
    std::thread writer(
        [&]()
        {
            for (u32 i = 0; i < kIters; ++i)
            {
                const u8 want = static_cast<u8>(i & 0x7Fu);
                u8 back = 0xFFu;
                if (!AcpiEcWrite(0x20u, want) || !AcpiEcRead(0x20u, &back) || back != want)
                    failures.fetch_add(1u);
            }
        });
    reader.join();
    writer.join();

    u32 violations = 0u;
    {
        std::lock_guard<std::mutex> g(g_strict_ec.lock);
        violations = g_strict_ec.violations;
    }
    EXPECT_EQ(violations, 0u);
    EXPECT_EQ(failures.load(), 0u);
    g_plat.Reset();
}

// ---------------------------------------------------------------------------
// H7 / U19: the kernel deep-idle hook's wake attribution
// (S0ixCompleteIdleWake) must report only observed, armed causes. A plain
// interrupt (scheduler tick) with no decoded cause is spurious even when
// RTC is armed; RunCycle then re-enters idle and, with no real cause,
// ends SpuriousWakeExhausted instead of Resumed.
// ---------------------------------------------------------------------------

struct NoCauseIdleCtx
{
    u32 calls = 0u;
};

duetos::power::S0ixIdleWakeResult NoCauseIdleHook(const duetos::power::MwaitPlan& plan, u32 armed, u32, void* ctx)
{
    ++static_cast<NoCauseIdleCtx*>(ctx)->calls;
    // What KernelDeepIdleHook reports after a tick: no EC cause drained.
    return duetos::power::S0ixCompleteIdleWake(plan, armed, 1000ULL, duetos::power::kS0ixWakeNone, 0u);
}

bool AcceptDsm(const duetos::power::Lps0DsmCall& call, void*)
{
    return call.valid;
}

void TestDeepIdleWakeAttribution()
{
    using namespace duetos::power;
    const MwaitPlan plan = PlanDeepestMwaitHint(0x3u, 0x11142120u, true);
    const u32 lid_rtc = kS0ixWakeLid | kS0ixWakeRtc;

    EXPECT_EQ(S0ixCompleteIdleWake(plan, lid_rtc, 1000ULL, kS0ixWakeNone, 0u).wake_sources, kS0ixWakeNone);
    EXPECT_EQ(S0ixCompleteIdleWake(plan, kS0ixWakeLid, 1000ULL, kS0ixWakeNone, 0u).wake_sources, kS0ixWakeNone);
    EXPECT_EQ(S0ixCompleteIdleWake(plan, lid_rtc, 1000ULL, kS0ixWakeLid, 0x40u).wake_sources, kS0ixWakeLid);
    // An observed but unarmed cause is not a qualifying wake.
    EXPECT_EQ(S0ixCompleteIdleWake(plan, kS0ixWakeRtc, 1000ULL, kS0ixWakeLid, 0x40u).wake_sources, kS0ixWakeNone);
    const S0ixIdleWakeResult r = S0ixCompleteIdleWake(plan, lid_rtc, 2500ULL, kS0ixWakeLid, 0x40u);
    EXPECT_EQ(r.elapsed_ns, 2500ULL);
    EXPECT_EQ(r.pc10_delta_ns, 2500ULL);
    EXPECT_EQ(static_cast<u32>(r.ec_query_code), 0x40u);

    S0ixStateMachine sm{};
    S0ixConfig cfg{};
    cfg.max_spurious_wakes = 3u;
    sm.Configure(cfg);
    NoCauseIdleCtx ctx{};
    const S0ixPlatformHooks hooks{&AcceptDsm, &NoCauseIdleHook, &ctx};
    const S0ixOutcome out = sm.RunCycle(true, lid_rtc, hooks);
    EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::SpuriousWakeExhausted));
    EXPECT_EQ(ctx.calls, 4u);
    EXPECT_EQ(sm.Stats().total_cycles_resumed, 0ULL);
    EXPECT_EQ(sm.Stats().total_spurious_wakes, 4ULL);
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel symbol stubs for linked production TUs
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void LapicResume() {}
void IoApicResume() {}
void HpetResume() {}
u64 TssCurrentRsp0()
{
    return 0xFFFF800000100000ULL;
}
u64 SmpCpusOnline()
{
    return g_plat.cpus_online;
}
AcpiWakeContext& AcpiWakeContextGet()
{
    return g_plat.wake_ctx;
}
bool AcpiWakeArm()
{
    return true;
}
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext*, void (*)())
{
    return 0u;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void Ps2KeyboardResume() {}
void Ps2MouseResume() {}
} // namespace duetos::drivers::input

namespace duetos::acpi
{
bool AcpiSleepTypeFor(u8 state, u8* slp_typa, u8* slp_typb)
{
    if (state != 3u || !g_plat.has_s3)
    {
        return false;
    }
    if (slp_typa != nullptr)
    {
        *slp_typa = 5u;
    }
    if (slp_typb != nullptr)
    {
        *slp_typb = 5u;
    }
    return true;
}
u64 FacsAddress()
{
    return g_plat.facs_addr;
}
u32 AcpiRunSleepPrep(u8)
{
    return 0u;
}
void AcpiSleepWriteControl(u8, u8) {}
bool AcpiEcdtGet(AcpiEcdtInfo* out)
{
    if (!g_plat.has_ecdt || out == nullptr)
    {
        return false;
    }
    *out = g_plat.ecdt;
    return true;
}
bool AcpiFindTablePhys(const char*, u64*, u32*)
{
    return false;
}
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
u32 Pm1aEventPort()
{
    return 0u;
}
u8 Pm1EventLen()
{
    return 0u;
}
u32 AmlNamespaceCount()
{
    return 0u;
}
const AmlNamespaceEntry* AmlNamespaceEntryAt(u32)
{
    return nullptr;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char*)
{
    return nullptr;
}
u32 AmlRegionCount()
{
    return 0u;
}
const AmlRegionInfo* AmlRegionAt(u32)
{
    return nullptr;
}
void AmlRegisterRegionHandler(AmlRegionSpace, AmlRegionHandler, void*) {}
::duetos::core::Result<void> AmlEvaluate(const char*, const AmlValue*, u32, AmlValue*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}
bool AmlEvaluateInteger(const char*, u64*, const AmlValue*, u32)
{
    return false;
}
bool AmlEvaluatePackageInts(const char*, u64*, u32, u32*, const AmlValue*, u32)
{
    return false;
}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0ULL), m_slot(-1)
{
}
TraceScope::~TraceScope() {}
} // namespace duetos::core

int main()
{
    TestUefiFacsWakePlanner();
    TestS0ixCodecMwaitAndStateMachine();
    TestSuspendS0ixWiring();
    TestEcQueryEventRouterAndPowerRouting();
    TestEcTransactionsSerialized();
    TestDeepIdleWakeAttribution();
    return finish_main("power_s0ix_uefi_s3_wave24");
}
