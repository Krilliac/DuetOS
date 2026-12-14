// Hosted ASan+UBSan & MSVC /W4 /WX portable unit tests for Wave 25 Track 09:
//   1. 32-bit vs 64-bit ACPI FACS waking-vector planning (`PlanAcpiWakeVector`)
//      and checked writes (`WriteAcpiWakeVectorChecked`) with volatile
//      read-back verification, extended-FACS support, zero-write validation
//      rejections, and exact rollback of all three FACS fields on write failure
//      (kernel/arch/x86_64/acpi_wakeup.h)
//   2. Live `PowerEnterS0ix` / `PowerEnterS0ixBudgeted` / `S0ixEnterRequest`
//      entry/exit flow backed by `S0ixStateMachine`: `PowerSuspendModeProbe()`
//      gating, `PowerSuspendRegister` prepare/veto/reverse-resume ordering,
//      `PowerSuspendVeto` enforcement, LPS0 DSM + S0ix device rollback, and
//      `idle_budget_ms` expiration
//      (kernel/power/s0ix_state.{h,cpp}, kernel/power/suspend.{h,cpp})
//   3. Live EC `_Qxx` wake-cause delivery into S0ix via `AcpiPowerDrainEcWakeSources`
//      with storm-throttling protection and cooldown recovery
//      (kernel/acpi/ec.{h,cpp}, kernel/acpi/acpi_power.{h,cpp})
//   4. S3-vs-S0ix mode dispatch (`PowerSuspendModeProbe` + `PowerSuspendSystem`)
//      preserving the S3 refusal contract on dual-mode platforms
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
#include <cstdlib>
#include <cstring>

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
    bool wake_arm_succeeds = true;
    bool s3_sleep_succeeds = false;
    u32 s3_enter_calls = 0u;
    duetos::arch::AcpiWakeContext wake_ctx{};

    bool has_ecdt = false;
    duetos::acpi::AcpiEcdtInfo ecdt{};
    u8 ec_pending_queries[16]{};
    u32 ec_query_head = 0u;
    u32 ec_query_count = 0u;
    bool ec_obf_ready = false;
    u8 ec_data_latch = 0u;
    u64 mock_now_ns = 1000000ULL;

    void Reset()
    {
        has_s3 = false;
        facs_addr = 0ULL;
        cpus_online = 1ULL;
        wake_arm_succeeds = true;
        s3_sleep_succeeds = false;
        s3_enter_calls = 0u;
        wake_ctx = duetos::arch::AcpiWakeContext{};
        has_ecdt = false;
        ecdt = duetos::acpi::AcpiEcdtInfo{};
        ec_query_head = 0u;
        ec_query_count = 0u;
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
        return g_plat.ec_obf_ready ? 0x01u : 0x00u;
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
    if (port == 0x66u && val == 0x84u)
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

template <u32 kLen>
std::array<u8, kLen> MakeFacsBuffer(u8 version, u32 hw_sig, u32 flags, u32 vec32, u64 xvec64, u32 ospm_flags)
{
    using namespace duetos::arch;
    std::array<u8, kLen> buf{};
    buf[0] = static_cast<u8>('F');
    buf[1] = static_cast<u8>('A');
    buf[2] = static_cast<u8>('C');
    buf[3] = static_cast<u8>('S');
    WriteLe32(buf.data() + kFacsOffLength, kLen);
    WriteLe32(buf.data() + kFacsOffHardwareSignature, hw_sig);
    WriteLe32(buf.data() + kFacsOffFirmwareWakingVector, vec32);
    WriteLe32(buf.data() + kFacsOffFlags, flags);
    WriteLe64(buf.data() + kFacsOffXFirmwareWakingVector, xvec64);
    buf[kFacsOffVersion] = version;
    WriteLe32(buf.data() + kFacsOffOspmFlags, ospm_flags);
    return buf;
}

// ---------------------------------------------------------------------------
// 1. 32-bit vs 64-bit FACS Wake-Vector Planning & Checked Write / Rollback
// ---------------------------------------------------------------------------

struct FaultyFacsIoCtx
{
    u8* buf = nullptr;
    bool drop_vec32_write = false;
    bool drop_xvec64_write = false;
    bool drop_ospm_write = false;
    u32 write32_calls = 0u;
    u32 write64_calls = 0u;
};

u32 FaultyRead32(u32 off, void* ctx)
{
    auto* c = static_cast<FaultyFacsIoCtx*>(ctx);
    return ReadLe32(c->buf + off);
}

void FaultyWrite32(u32 off, u32 val, void* ctx)
{
    auto* c = static_cast<FaultyFacsIoCtx*>(ctx);
    ++c->write32_calls;
    if (c->drop_vec32_write && off == duetos::arch::kFacsOffFirmwareWakingVector)
    {
        // Drop only the first attempt (arm); allow the rollback restore write.
        c->drop_vec32_write = false;
        return;
    }
    if (c->drop_ospm_write && off == duetos::arch::kFacsOffOspmFlags)
    {
        c->drop_ospm_write = false;
        return;
    }
    WriteLe32(c->buf + off, val);
}

u64 FaultyRead64(u32 off, void* ctx)
{
    auto* c = static_cast<FaultyFacsIoCtx*>(ctx);
    return ReadLe64(c->buf + off);
}

void FaultyWrite64(u32 off, u64 val, void* ctx)
{
    auto* c = static_cast<FaultyFacsIoCtx*>(ctx);
    ++c->write64_calls;
    if (c->drop_xvec64_write && off == duetos::arch::kFacsOffXFirmwareWakingVector)
    {
        c->drop_xvec64_write = false;
        return;
    }
    WriteLe64(c->buf + off, val);
}

void TestFacsWakePlannerAndCheckedRollback()
{
    using namespace duetos::arch;

    // A) UEFI 32-bit real-mode plan clears stale 64-bit vector & 64BIT_WAKE_F.
    {
        auto facs = MakeFacsBuffer<64u>(/*version=*/2u, /*hw_sig=*/0x13572468u, kFacsFlag64BitWakeSupported,
                                        /*vec32=*/0x0000A000u, /*xvec64=*/0x00000001BEEF0000ULL,
                                        /*ospm_flags=*/kFacsOspmFlag64BitWake | 0x04u);

        const AcpiWakeVectorPlan plan = PlanAcpiWakeVector(
            facs.data(), static_cast<u32>(facs.size()), AcpiWakeFirmwareMode::Uefi, /*prefer_64bit_wake=*/false,
            /*real_mode_wake_phys=*/0x9000ULL, /*wake64_entry_phys=*/0ULL, /*verify_hardware_signature=*/true,
            /*expected_hardware_signature=*/0x13572468u);
        EXPECT_EQ(static_cast<int>(plan.status), static_cast<int>(AcpiWakePlanStatus::Ok));
        EXPECT_EQ(static_cast<int>(plan.kind), static_cast<int>(AcpiWakeVectorKind::RealMode32));
        EXPECT_EQ(plan.firmware_waking_vector, 0x9000u);
        EXPECT_EQ(plan.x_firmware_waking_vector, 0ULL);

        // Inject a read-back failure on FIRMWARE_WAKING_VECTOR AFTER X_FIRMWARE_WAKING_VECTOR
        // and OspmFlags were mutated -> must roll back ALL 3 fields bit-for-bit!
        FaultyFacsIoCtx fctx{facs.data(), /*drop_vec32=*/true, /*drop_xvec64=*/false, /*drop_ospm=*/false, 0u, 0u};
        const FacsIoOps fio{&FaultyRead32, &FaultyWrite32, &FaultyRead64, &FaultyWrite64, &fctx};
        const FacsWakeArmResult fail_res =
            WriteAcpiWakeVectorChecked(facs.data(), static_cast<u32>(facs.size()), plan, &fio);
        EXPECT_EQ(static_cast<int>(fail_res.status), static_cast<int>(FacsWakePolicyStatus::WriteDidNotStick));
        EXPECT_TRUE(fail_res.rolled_back);
        EXPECT_EQ(fail_res.prev_vector32, 0x0000A000u);
        EXPECT_EQ(fail_res.prev_x_vector64, 0x00000001BEEF0000ULL);
        EXPECT_EQ(fail_res.prev_ospm_flags, kFacsOspmFlag64BitWake | 0x04u);
        // Exact bit-for-bit rollback confirmed on FACS memory!
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0x0000A000u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0x00000001BEEF0000ULL);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags), kFacsOspmFlag64BitWake | 0x04u);

        // Now perform a clean checked write (no fault) -> succeeds, preserves unrelated OspmFlags bit 2.
        const FacsWakeArmResult ok_res = WriteAcpiWakeVectorChecked(facs.data(), static_cast<u32>(facs.size()), plan);
        EXPECT_EQ(static_cast<int>(ok_res.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_FALSE(ok_res.rolled_back);
        EXPECT_EQ(ok_res.written_vector32, 0x9000u);
        EXPECT_EQ(ok_res.written_x_vector64, 0ULL);
        EXPECT_TRUE(ok_res.cleared_x_vector);
        EXPECT_TRUE(ok_res.cleared_64bit_ospm_flag);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0x9000u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0ULL);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags), 0x04u);
    }

    // B) UEFI 64-bit long-mode plan + fault-injected rollback on X_FIRMWARE_WAKING_VECTOR.
    {
        auto facs = MakeFacsBuffer<128u>(/*version=*/2u, /*hw_sig=*/0xCAFEBABEu, kFacsFlag64BitWakeSupported,
                                         /*vec32=*/0x9000u, /*xvec64=*/0ULL, /*ospm_flags=*/0x08u);

        const AcpiWakeVectorPlan plan64 = PlanAcpiWakeVector(
            facs.data(), static_cast<u32>(facs.size()), AcpiWakeFirmwareMode::Uefi, /*prefer_64bit_wake=*/true,
            /*real_mode_wake_phys=*/0x9000ULL, /*wake64_entry_phys=*/0x0000000280004000ULL,
            /*verify_hardware_signature=*/true, /*expected_hardware_signature=*/0xCAFEBABEu);
        EXPECT_EQ(static_cast<int>(plan64.status), static_cast<int>(AcpiWakePlanStatus::Ok));
        EXPECT_EQ(static_cast<int>(plan64.kind), static_cast<int>(AcpiWakeVectorKind::LongMode64));
        EXPECT_EQ(plan64.firmware_waking_vector, 0u);
        EXPECT_EQ(plan64.x_firmware_waking_vector, 0x0000000280004000ULL);
        EXPECT_TRUE(plan64.set_ospm_64bit_wake_flag);

        // Fault on 64-bit X_FIRMWARE_WAKING_VECTOR write after 32-bit vector was zeroed -> exact rollback!
        FaultyFacsIoCtx fctx{facs.data(), /*drop_vec32=*/false, /*drop_xvec64=*/true, /*drop_ospm=*/false, 0u, 0u};
        const FacsIoOps fio{&FaultyRead32, &FaultyWrite32, &FaultyRead64, &FaultyWrite64, &fctx};
        const FacsWakeArmResult rb64 =
            WriteAcpiWakeVectorChecked(facs.data(), static_cast<u32>(facs.size()), plan64, &fio);
        EXPECT_EQ(static_cast<int>(rb64.status), static_cast<int>(FacsWakePolicyStatus::WriteDidNotStick));
        EXPECT_TRUE(rb64.rolled_back);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0x9000u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0ULL);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags), 0x08u);

        // Clean 64-bit write on extended 128-byte FACS succeeds.
        const FacsWakeArmResult ok64 = WriteAcpiWakeVectorChecked(facs.data(), static_cast<u32>(facs.size()), plan64);
        EXPECT_EQ(static_cast<int>(ok64.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_FALSE(ok64.rolled_back);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0x0000000280004000ULL);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags), 0x08u | kFacsOspmFlag64BitWake);
    }

    // C) Corrupt FACS signature / truncated length -> zero mutations, rejected cleanly.
    {
        auto bad_sig = MakeFacsBuffer<64u>(1u, 0x1111u, 0u, 0x5555u, 0x9999ULL, 0u);
        bad_sig[0] = static_cast<u8>('X');
        const AcpiWakeVectorPlan bad_plan = PlanAcpiWakeVector(bad_sig.data(), static_cast<u32>(bad_sig.size()),
                                                               AcpiWakeFirmwareMode::Uefi, false, 0x9000ULL);
        EXPECT_EQ(static_cast<int>(bad_plan.status), static_cast<int>(AcpiWakePlanStatus::InvalidFacs));
        const FacsWakeArmResult r_bad =
            WriteAcpiWakeVectorChecked(bad_sig.data(), static_cast<u32>(bad_sig.size()), bad_plan);
        EXPECT_EQ(static_cast<int>(r_bad.status), static_cast<int>(FacsWakePolicyStatus::BadSignature));
        EXPECT_EQ(ReadLe32(bad_sig.data() + kFacsOffFirmwareWakingVector), 0x5555u);
        EXPECT_EQ(ReadLe64(bad_sig.data() + kFacsOffXFirmwareWakingVector), 0x9999ULL);

        auto trunc = MakeFacsBuffer<64u>(1u, 0x1111u, 0u, 0x7777u, 0x8888ULL, 0u);
        WriteLe32(trunc.data() + kFacsOffLength, 32u); // < 64
        const AcpiWakeVectorPlan trunc_plan = PlanAcpiWakeVector(trunc.data(), static_cast<u32>(trunc.size()),
                                                                 AcpiWakeFirmwareMode::Uefi, false, 0x9000ULL);
        EXPECT_EQ(static_cast<int>(trunc_plan.status), static_cast<int>(AcpiWakePlanStatus::InvalidFacs));
        // Even if a caller passes a pre-built valid plan against a truncated FACS, WriteAcpiWakeVectorChecked rejects it.
        AcpiWakeVectorPlan forced_valid{};
        forced_valid.status = AcpiWakePlanStatus::Ok;
        forced_valid.kind = AcpiWakeVectorKind::RealMode32;
        forced_valid.firmware_waking_vector = 0x9000u;
        const FacsWakeArmResult r_trunc =
            WriteAcpiWakeVectorChecked(trunc.data(), static_cast<u32>(trunc.size()), forced_valid);
        EXPECT_EQ(static_cast<int>(r_trunc.status), static_cast<int>(FacsWakePolicyStatus::TruncatedLength));
        EXPECT_EQ(ReadLe32(trunc.data() + kFacsOffFirmwareWakingVector), 0x7777u);
    }
}

// ---------------------------------------------------------------------------
// 2. Live PowerEnterS0ix Prepare / Veto / Reverse-Resume Ordering & Idle Budget
// ---------------------------------------------------------------------------

struct OrderLog
{
    static constexpr u32 kCap = 64u;
    u32 events[kCap]{};
    u32 count = 0u;
    u32 refuse_drv = 0xFFFFFFFFu;
    u32 veto_s0ix_dev = 0xFFFFFFFFu;
    u32 fail_dsm_fn = 0xFFFFFFFFu;
    u32 spurious_slices = 0u;
    u64 slice_ns = 1000000ULL; // 1 ms per idle slice
    u32 wake_mask_to_return = duetos::power::kS0ixWakeRtc;

    void Reset()
    {
        count = 0u;
        refuse_drv = 0xFFFFFFFFu;
        veto_s0ix_dev = 0xFFFFFFFFu;
        fail_dsm_fn = 0xFFFFFFFFu;
        spurious_slices = 0u;
        slice_ns = 1000000ULL;
        wake_mask_to_return = duetos::power::kS0ixWakeRtc;
    }

    void Push(u32 tag)
    {
        if (count < kCap)
        {
            events[count++] = tag;
        }
    }
};

// Event tag encoding:
//   100+i = PowerSuspendRegister prepare(i)
//   200+i = PowerSuspendRegister resume(i)
//   300+fn = LPS0 _DSM(fn)
//   400+i = S0ix device quiesce(i)
//   500+i = S0ix device resume(i)
//   600    = DeepIdle entered
OrderLog g_order{};

template <u32 kIdx> duetos::power::SuspendVerdict DrvPrepare()
{
    g_order.Push(100u + kIdx);
    return (g_order.refuse_drv == kIdx) ? duetos::power::SuspendVerdict::Refuse : duetos::power::SuspendVerdict::Ready;
}

template <u32 kIdx> void DrvResume()
{
    g_order.Push(200u + kIdx);
}

template <u32 kIdx> duetos::power::S0ixDeviceVerdict S0ixDevQuiesce(void*)
{
    g_order.Push(400u + kIdx);
    return (g_order.veto_s0ix_dev == kIdx) ? duetos::power::S0ixDeviceVerdict::Veto
                                           : duetos::power::S0ixDeviceVerdict::Ready;
}

template <u32 kIdx> void S0ixDevResume(void*)
{
    g_order.Push(500u + kIdx);
}

bool OrderedDsmHook(const duetos::power::Lps0DsmCall& call, void*)
{
    g_order.Push(300u + call.function_index);
    return call.function_index != g_order.fail_dsm_fn;
}

duetos::power::S0ixIdleWakeResult OrderedIdleHook(const duetos::power::MwaitPlan&, u32, u32 retry_idx, void*)
{
    g_order.Push(600u);
    duetos::power::S0ixIdleWakeResult r{};
    r.elapsed_ns = g_order.slice_ns;
    r.pc10_delta_ns = g_order.slice_ns / 2ULL;
    r.wake_sources = (retry_idx < g_order.spurious_slices) ? duetos::power::kS0ixWakeNone : g_order.wake_mask_to_return;
    r.hardware_error = false;
    return r;
}

void TestLivePowerEnterS0ixOrderingVetoAndBudget()
{
    using namespace duetos::power;

    g_plat.Reset();
    g_order.Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable | kFadtFlagHwReducedAcpi, true);
    EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::S0ixReady));

    EXPECT_TRUE(PowerSuspendRegister("drv0", &DrvPrepare<0>, &DrvResume<0>));
    EXPECT_TRUE(PowerSuspendRegister("drv1", &DrvPrepare<1>, &DrvResume<1>));
    EXPECT_TRUE(PowerSuspendRegister("drv2", &DrvPrepare<2>, &DrvResume<2>));
    EXPECT_TRUE(PowerS0ixRegisterDevice("s0_gpu", &S0ixDevQuiesce<0>, &S0ixDevResume<0>));
    EXPECT_TRUE(PowerS0ixRegisterDevice("s0_nvme", &S0ixDevQuiesce<1>, &S0ixDevResume<1>));

    const S0ixPlatformHooks hooks{&OrderedDsmHook, &OrderedIdleHook, nullptr, nullptr};

    // A) Full live S0ix cycle: forward prepare -> ScreenOff -> forward S0ix quiesce ->
    //    Lps0Entry -> DeepIdle -> Lps0Exit -> reverse S0ix resume -> ScreenOn -> reverse drv resume!
    {
        const S0ixOutcome out = PowerEnterS0ixBudgeted(50u, kS0ixWakeRtc | kS0ixWakeEcQuery, &hooks);
        EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::Resumed));
        EXPECT_EQ(static_cast<int>(PowerS0ixState()), static_cast<int>(S0ixState::Active));

        const u32 expected[] = {
            100u, 101u, 102u, // drv0, drv1, drv2 prepare
            303u,             // LPS0 ScreenOff (fn 3)
            400u, 401u,       // s0_gpu, s0_nvme quiesce
            305u,             // LPS0 Entry (fn 5)
            600u,             // DeepIdle
            306u,             // LPS0 Exit (fn 6)
            501u, 500u,       // s0_nvme, s0_gpu reverse resume
            304u,             // LPS0 ScreenOn (fn 4)
            202u, 201u, 200u, // drv2, drv1, drv0 strict reverse resume
        };
        EXPECT_EQ(g_order.count, static_cast<u32>(sizeof(expected) / sizeof(expected[0])));
        for (u32 i = 0u; i < g_order.count && i < static_cast<u32>(sizeof(expected) / sizeof(expected[0])); ++i)
        {
            EXPECT_EQ(g_order.events[i], expected[i]);
        }
        EXPECT_EQ(PowerS0ixStats().last_idle_budget_ms, 50ULL);
    }

    // B) PowerSuspendRegister prepare refusal on drv2 rolls back drv1 -> drv0 in reverse order
    //    and never invokes LPS0 DSM or S0ix devices.
    {
        g_order.Reset();
        g_order.refuse_drv = 2u;
        const S0ixOutcome out = PowerEnterS0ix(S0ixEnterRequest{25u, kS0ixWakeRtc, &hooks});
        EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::DeviceVetoed));
        EXPECT_STREQ(PowerS0ixStats().last_veto_name, "drv2");
        EXPECT_EQ(PowerS0ixStats().total_vetoes, 1ULL);
        EXPECT_EQ(PowerS0ixStats().total_rollbacks, 2ULL);

        const u32 expected[] = {100u, 101u, 102u, 201u, 200u};
        EXPECT_EQ(g_order.count, static_cast<u32>(sizeof(expected) / sizeof(expected[0])));
        for (u32 i = 0u; i < g_order.count; ++i)
        {
            EXPECT_EQ(g_order.events[i], expected[i]);
        }
    }

    // C) Inner S0ix device veto (s0_nvme) rolls back s0_gpu, sends ScreenOn, AND
    //    resumes all 3 PowerSuspendRegister drivers in strict reverse order!
    {
        g_order.Reset();
        g_order.veto_s0ix_dev = 1u;
        const S0ixOutcome out = PowerEnterS0ixBudgeted(10u, kS0ixWakeRtc, &hooks);
        EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::DeviceVetoed));
        EXPECT_STREQ(PowerS0ixStats().last_veto_name, "s0_nvme");

        const u32 expected[] = {
            100u, 101u, 102u, // drv0..2 prepare
            303u,             // ScreenOff
            400u, 401u,       // s0_gpu ok, s0_nvme veto
            500u,             // s0_gpu rollback
            304u,             // ScreenOn rollback
            202u, 201u, 200u, // drv2..0 reverse resume
        };
        EXPECT_EQ(g_order.count, static_cast<u32>(sizeof(expected) / sizeof(expected[0])));
        for (u32 i = 0u; i < g_order.count; ++i)
        {
            EXPECT_EQ(g_order.events[i], expected[i]);
        }
    }

    // D) Idle budget enforcement stops spurious-wake loop at budget_ms (2 ms = 2 slices)
    //    even though max_spurious_wakes is 16, and resumes all drivers cleanly.
    {
        g_order.Reset();
        g_order.spurious_slices = 100u;
        g_order.slice_ns = 1000000ULL; // 1 ms per slice
        const S0ixOutcome out = PowerEnterS0ixBudgeted(/*idle_budget_ms=*/2u, kS0ixWakeLid, &hooks);
        EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::SpuriousWakeExhausted));
        EXPECT_EQ(PowerS0ixStats().total_budget_expirations, 1ULL);
        EXPECT_EQ(PowerS0ixStats().last_spurious_retries, 2u);
        EXPECT_EQ(PowerS0ixStats().last_cycle_idle_ns, 2000000ULL);
        // Confirm drv2, drv1, drv0 resumed at the end.
        EXPECT_TRUE(g_order.count >= 3u);
        EXPECT_EQ(g_order.events[g_order.count - 3u], 202u);
        EXPECT_EQ(g_order.events[g_order.count - 2u], 201u);
        EXPECT_EQ(g_order.events[g_order.count - 1u], 200u);
    }

    // E) Permanent PowerSuspendVeto blocks PowerEnterS0ix immediately with 0 prepare calls!
    {
        g_order.Reset();
        EXPECT_TRUE(PowerSuspendVeto("legacy-nic", "controller lacks resume path"));
        const S0ixOutcome out = PowerEnterS0ixBudgeted(10u, kS0ixWakeRtc, &hooks);
        EXPECT_EQ(static_cast<int>(out), static_cast<int>(S0ixOutcome::DeviceVetoed));
        EXPECT_EQ(g_order.count, 0u);
        EXPECT_STREQ(PowerS0ixStats().last_veto_name, "legacy-nic");
        // Refusal contract also holds for S3!
        EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::DeviceRefused));
    }
}

// ---------------------------------------------------------------------------
// 3. EC `_Qxx` Wake-Cause Routing into S0ix with Storm Protection
// ---------------------------------------------------------------------------

struct EcS0ixWakeCtx
{
    u32 lid_cb_hits = 0u;
    u32 thermal_cb_hits = 0u;
    u32 wake_cb_hits = 0u;
    u32 last_wake_cb_mask = 0u;
    u8 last_wake_cb_code = 0u;
    u32 idle_calls = 0u;
    u8 inject_on_retry = 0u;
    u64 inject_ts_ns = 0ULL;
};

void OnEcLid(u8, void* ctx)
{
    ++static_cast<EcS0ixWakeCtx*>(ctx)->lid_cb_hits;
}

void OnEcThermal(u8, void* ctx)
{
    ++static_cast<EcS0ixWakeCtx*>(ctx)->thermal_cb_hits;
}

void OnEcWakeCause(u8 code, u32 mask, void* ctx)
{
    auto* c = static_cast<EcS0ixWakeCtx*>(ctx);
    ++c->wake_cb_hits;
    c->last_wake_cb_code = code;
    c->last_wake_cb_mask = mask;
}

duetos::power::S0ixIdleWakeResult EcAwareIdleHook(const duetos::power::MwaitPlan&, u32, u32 retry_idx, void* ctx)
{
    auto* c = static_cast<EcS0ixWakeCtx*>(ctx);
    ++c->idle_calls;
    if (retry_idx == 1u && c->inject_on_retry != 0u)
    {
        (void)duetos::acpi::AcpiEcInjectQueryEvent(c->inject_on_retry, c->inject_ts_ns);
    }
    duetos::power::S0ixIdleWakeResult r{};
    r.elapsed_ns = 1000000ULL;
    r.pc10_delta_ns = 800000ULL;
    r.wake_sources = duetos::power::kS0ixWakeNone; // rely on live EC poll_wake_cause!
    return r;
}

u32 EcPollWakeCauseHook(u8* out_ec_query_code, void*)
{
    return duetos::acpi::AcpiPowerDrainEcWakeSources(16u, out_ec_query_code);
}

void TestEcWakeRoutingAndStormProtection()
{
    using namespace duetos::acpi;
    using namespace duetos::power;

    g_plat.Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);

    // Bring up simulated ECDT-backed EC + install ACPI power routing.
    g_plat.has_ecdt = true;
    g_plat.ecdt.control_space_id = 1u;
    g_plat.ecdt.data_space_id = 1u;
    g_plat.ecdt.control_address = 0x66u;
    g_plat.ecdt.data_address = 0x62u;
    g_plat.ecdt.gpe_bit = 0x17u;
    std::memcpy(g_plat.ecdt.ec_id, "\\_SB.PCI0.EC0", 14u);
    AcpiEcSetHostHooksForHostTest(&MockEcInb, &MockEcOutb, &MockNowNs);
    AcpiEcInit();
    EXPECT_TRUE(AcpiEcPresent());

    EcS0ixWakeCtx wctx{};
    AcpiPowerRouteCallbacks rcbs{};
    rcbs.on_lid = &OnEcLid;
    rcbs.on_thermal = &OnEcThermal;
    rcbs.on_wake_cause = &OnEcWakeCause;
    rcbs.ctx = &wctx;
    EXPECT_TRUE(AcpiPowerInstallEcRouting(&rcbs));

    // Configure strict storm window: max 2 events / 1 ms, 5 ms cooldown.
    EcStormPolicy pol{};
    pol.max_events_per_window = 2u;
    pol.window_ns = 1000000ULL;
    pol.cooldown_ns = 5000000ULL;
    pol.max_dispatch_per_drain = 16u;
    AcpiEcSetStormPolicy(pol);

    const S0ixPlatformHooks hooks{nullptr, &EcAwareIdleHook, &wctx, &EcPollWakeCauseHook};

    // A) Retry 0 gets only brightness (0x11, non-wake -> spurious); retry 1 gets Lid (0x40) -> wakes S0ix!
    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x11u, 100000ULL)),
              static_cast<int>(EcQueryEnqueueStatus::Enqueued));
    wctx.inject_on_retry = 0x40u; // LidStateChange
    wctx.inject_ts_ns = 200000ULL;

    const S0ixOutcome woke = PowerEnterS0ixBudgeted(10u, kS0ixWakeLid | kS0ixWakeEcQuery, &hooks);
    EXPECT_EQ(static_cast<int>(woke), static_cast<int>(S0ixOutcome::Resumed));
    EXPECT_EQ(PowerS0ixStats().last_wake_sources, kS0ixWakeLid | kS0ixWakeEcQuery);
    EXPECT_EQ(PowerS0ixStats().last_ec_wake_query, u8(0x40u));
    EXPECT_EQ(PowerS0ixStats().total_ec_wakes, 1ULL);
    EXPECT_EQ(PowerS0ixStats().last_spurious_retries, 1u);
    EXPECT_EQ(wctx.lid_cb_hits, 1u);
    EXPECT_EQ(wctx.wake_cb_hits, 1u);
    EXPECT_EQ(wctx.last_wake_cb_code, u8(0x40u));
    EXPECT_EQ(wctx.last_wake_cb_mask, kAcpiPowerWakeLid | kAcpiPowerWakeEcQuery);

    // B) Trigger EC storm: 3rd event inside the same 1 ms window (t=300us) trips storm throttle!
    EXPECT_EQ(static_cast<int>(AcpiEcInjectQueryEvent(0x50u, 300000ULL)),
              static_cast<int>(EcQueryEnqueueStatus::StormThrottled));
    EXPECT_TRUE(AcpiEcEventStats().storm_active);
    EXPECT_EQ(AcpiEcEventStats().storm_activations, 1ULL);
    EXPECT_EQ(AcpiEcEventStats().storm_dropped, 1ULL);

    // During cooldown (t=2.3ms < 5.3ms), even a Lid query is storm-throttled and MUST NOT wake S0ix!
    wctx.inject_on_retry = 0x41u;
    wctx.inject_ts_ns = 2300000ULL;
    const S0ixOutcome blocked = PowerEnterS0ixBudgeted(/*idle_budget_ms=*/2u, kS0ixWakeLid | kS0ixWakeEcQuery, &hooks);
    EXPECT_EQ(static_cast<int>(blocked), static_cast<int>(S0ixOutcome::SpuriousWakeExhausted));
    EXPECT_TRUE(AcpiEcEventStats().storm_active);
    EXPECT_EQ(AcpiEcEventStats().storm_dropped, 2ULL);
    EXPECT_EQ(wctx.lid_cb_hits, 1u);

    // C) After cooldown expires (t=6.0ms >= 5.3ms), EC thermal query (0x50) recovers and wakes S0ix!
    wctx.inject_on_retry = 0x50u; // ThermalTrip -> kS0ixWakeEcQuery
    wctx.inject_ts_ns = 6000000ULL;
    const S0ixOutcome recovered = PowerEnterS0ixBudgeted(10u, kS0ixWakeEcQuery, &hooks);
    EXPECT_EQ(static_cast<int>(recovered), static_cast<int>(S0ixOutcome::Resumed));
    EXPECT_FALSE(AcpiEcEventStats().storm_active);
    EXPECT_EQ(PowerS0ixStats().last_wake_sources, kS0ixWakeEcQuery);
    EXPECT_EQ(PowerS0ixStats().last_ec_wake_query, u8(0x50u));
    EXPECT_EQ(PowerS0ixStats().total_ec_wakes, 2ULL);
    EXPECT_EQ(wctx.thermal_cb_hits, 1u);
}

// ---------------------------------------------------------------------------
// 4. S3-vs-S0ix Mode Dispatch & S3 Refusal Contract Preservation
// ---------------------------------------------------------------------------

void TestS3VsS0ixModeDispatch()
{
    using namespace duetos::power;

    // Case 1: Unsupported platform (neither S3 nor S0ix).
    g_plat.Reset();
    {
        EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::Unsupported));
        const PowerSuspendDispatchResult r = PowerSuspendSystem(10u);
        EXPECT_EQ(static_cast<int>(r.mode), static_cast<int>(SuspendMode::Unsupported));
        EXPECT_FALSE(r.used_s0ix);
        EXPECT_FALSE(r.succeeded);
    }

    // Case 2: S0ix-only platform -> dispatches to S0ix and runs registered driver prepare/resume.
    g_plat.Reset();
    g_order.Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable | kFadtFlagHwReducedAcpi, true);
    EXPECT_TRUE(PowerSuspendRegister("drv0", &DrvPrepare<0>, &DrvResume<0>));
    {
        EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::S0ixReady));
        const S0ixPlatformHooks hooks{&OrderedDsmHook, &OrderedIdleHook, nullptr, nullptr};
        const PowerSuspendDispatchResult r = PowerSuspendSystem(20u, kS0ixWakeRtc, &hooks);
        EXPECT_EQ(static_cast<int>(r.mode), static_cast<int>(SuspendMode::S0ixReady));
        EXPECT_TRUE(r.used_s0ix);
        EXPECT_EQ(static_cast<int>(r.s0ix_outcome), static_cast<int>(S0ixOutcome::Resumed));
        EXPECT_TRUE(r.succeeded);
        EXPECT_EQ(g_plat.s3_enter_calls, 0u);
        EXPECT_EQ(g_order.events[0], 100u);
        EXPECT_EQ(g_order.events[g_order.count - 1u], 200u);
    }

    // Case 3: S3-only platform -> dispatches to S3; PowerEnterS0ix refuses as Unsupported.
    g_plat.Reset();
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    g_plat.s3_sleep_succeeds = true;
    {
        EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::S3));
        EXPECT_EQ(static_cast<int>(PowerEnterS0ixBudgeted(10u)), static_cast<int>(S0ixOutcome::Unsupported));

        const PowerSuspendDispatchResult r = PowerSuspendSystem(10u);
        EXPECT_EQ(static_cast<int>(r.mode), static_cast<int>(SuspendMode::S3));
        EXPECT_FALSE(r.used_s0ix);
        EXPECT_EQ(static_cast<int>(r.s3_outcome), static_cast<int>(SuspendOutcome::Cycled));
        EXPECT_TRUE(r.succeeded);
        EXPECT_EQ(g_plat.s3_enter_calls, 1u);
        EXPECT_EQ(g_plat.wake_ctx.resume_count, 1u);
    }

    // Case 4: Dual-mode platform (S3 + S0ix) with an S3 PowerSuspendVeto ->
    // PowerSuspendSystem MUST refuse via S3 DeviceRefused and NEVER silently fall back to S0ix!
    g_plat.Reset();
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    g_plat.s3_sleep_succeeds = true;
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    EXPECT_TRUE(PowerSuspendVeto("nvme-unrestorable", "cannot restore controller"));
    {
        EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::S3));
        const PowerSuspendDispatchResult r = PowerSuspendSystem(10u);
        EXPECT_EQ(static_cast<int>(r.mode), static_cast<int>(SuspendMode::S3));
        EXPECT_FALSE(r.used_s0ix);
        EXPECT_EQ(static_cast<int>(r.s3_outcome), static_cast<int>(SuspendOutcome::DeviceRefused));
        EXPECT_FALSE(r.succeeded);
        EXPECT_EQ(g_plat.s3_enter_calls, 0u);
        EXPECT_EQ(PowerS0ixStats().total_cycles_entered, 0ULL);
    }

    // Case 5 (H7 / U18): with neither S3 nor S0ix available the dispatcher
    // must report the S3 gate's precise refusal, the same one the UI's
    // former direct PowerSuspendToRam call showed, not a blanket
    // NoAcpiSleepState.
    g_plat.Reset();
    g_plat.has_s3 = true; // \_S3 package present, but no FACS waking vector
    {
        EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::Unsupported));
        const PowerSuspendDispatchResult r = PowerSuspendSystem(10u);
        EXPECT_EQ(static_cast<int>(r.s3_outcome), static_cast<int>(SuspendOutcome::NoWakingVector));
        EXPECT_FALSE(r.succeeded);
        EXPECT_EQ(g_plat.s3_enter_calls, 0u);
    }
    g_plat.Reset();
    EXPECT_TRUE(PowerSuspendVeto("nvme-unrestorable", "cannot restore controller"));
    {
        const PowerSuspendDispatchResult r = PowerSuspendSystem(10u);
        EXPECT_EQ(static_cast<int>(r.mode), static_cast<int>(SuspendMode::Unsupported));
        EXPECT_EQ(static_cast<int>(r.s3_outcome), static_cast<int>(SuspendOutcome::DeviceRefused));
        EXPECT_FALSE(r.used_s0ix);
        EXPECT_EQ(g_plat.s3_enter_calls, 0u);
    }

    g_plat.Reset();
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
    return g_plat.wake_arm_succeeds;
}
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)())
{
    ++g_plat.s3_enter_calls;
    if (enter_sleep != nullptr)
    {
        enter_sleep();
    }
    if (g_plat.s3_sleep_succeeds && ctx != nullptr)
    {
        ++ctx->resume_count;
        return 1u;
    }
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
    TestFacsWakePlannerAndCheckedRollback();
    TestLivePowerEnterS0ixOrderingVetoAndBudget();
    TestEcWakeRoutingAndStormProtection();
    TestS3VsS0ixModeDispatch();
    return finish_main("uefi_s3_s0ix_resume_wave25");
}
