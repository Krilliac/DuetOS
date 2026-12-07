/*
 * DuetOS — ACPI display backlight controller runtime wrapper.
 *
 * Wires the freestanding `BacklightController` policy in `backlight.h` to the
 * AML evaluators (`AcpiBacklightLevels`, `AcpiBacklightGet`, `AcpiBacklightSet`)
 * in `kernel/acpi/acpi_power.h`.
 *
 * Concurrency & lock discipline:
 *   - `g_backlight_io_mutex` (`sched::Mutex`) serializes ACPI AML calls and
 *     mutations to `g_controller`.
 *   - `g_backlight_lock` (`sync::SpinLock`) guards ONLY `g_initialized` and the
 *     small `g_cached_snapshot` copy. It is NEVER held across AML calls or log
 *     output (`check-spinlock-log-order.py` clean).
 *   - `BacklightSnapshotRead()` takes only `g_backlight_lock`, so UI repaint
 *     paths under `CompositorLock()` never block or evaluate AML.
 */

#include "drivers/power/backlight.h"

#include "acpi/acpi_power.h"
#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_gpu.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"

namespace duetos::drivers::power
{

namespace
{

sync::SpinLock g_backlight_lock{};
constinit sched::Mutex g_backlight_io_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

constinit bool g_initialized = false;
constinit BacklightController g_controller{};
constinit BacklightSnapshot g_cached_snapshot = {BacklightStatus::Unavailable, kBacklightLevelUnknown, false,
                                                 BacklightLevelTable{{}, 0u}};

class BacklightIoGuard
{
  public:
    BacklightIoGuard()
    {
        sched::Task* me = sched::CurrentTask();
        if (me == nullptr || g_backlight_io_mutex.owner == me)
        {
            m_owns = false;
            return;
        }
        sched::MutexLock(&g_backlight_io_mutex);
        m_owns = true;
    }

    ~BacklightIoGuard()
    {
        if (m_owns)
        {
            sched::MutexUnlock(&g_backlight_io_mutex);
        }
    }

    BacklightIoGuard(const BacklightIoGuard&) = delete;
    BacklightIoGuard& operator=(const BacklightIoGuard&) = delete;

  private:
    bool m_owns = false;
};

bool AcpiReadLevelsThunk(void* /*ctx*/, u32* levels, u32 cap, u32* count)
{
    return acpi::AcpiBacklightLevels(levels, cap, count);
}

bool AcpiGetLevelThunk(void* /*ctx*/, u32* level)
{
    return acpi::AcpiBacklightGet(level);
}

bool AcpiSetLevelThunk(void* /*ctx*/, u32 level)
{
    return acpi::AcpiBacklightSet(level);
}

constexpr BacklightOps kAcpiBacklightOps = {
    AcpiReadLevelsThunk,
    AcpiGetLevelThunk,
    AcpiSetLevelThunk,
    nullptr,
};

struct IntelPwmBackendCtx
{
    const gpu::GpuInfo* gpu = nullptr;
    bool inverted = false;
};

constinit IntelPwmBackendCtx g_intel_pwm_ctx{};
constinit AmdDcnPwmProbeResult g_amd_dcn_probe{};

bool IntelPwmReadLevelsThunk(void* ctx_ptr, u32* levels, u32 cap, u32* count)
{
    auto* ctx = static_cast<IntelPwmBackendCtx*>(ctx_ptr);
    if (ctx == nullptr || ctx->gpu == nullptr || levels == nullptr || count == nullptr)
        return false;
    // Expose safe integer percentage steps [1..100] so the panel is never driven to 0 duty.
    u32 n = 0u;
    for (u32 pct = kIntelBlcPwmMinSafePercent; pct <= static_cast<u32>(kBacklightMaxPercent) && n < cap; ++pct)
        levels[n++] = pct;
    *count = n;
    return n > 0u;
}

bool IntelPwmGetLevelThunk(void* ctx_ptr, u32* level)
{
    auto* ctx = static_cast<IntelPwmBackendCtx*>(ctx_ptr);
    if (ctx == nullptr || ctx->gpu == nullptr || level == nullptr)
        return false;
    const u32 ctl1 = gpu::intel::IntelReg32(*ctx->gpu, kIntelBlcPwmPchCtl1);
    const u32 ctl2 = gpu::intel::IntelReg32(*ctx->gpu, kIntelBlcPwmPchCtl2);
    const IntelPchPwmState st = IntelPchPwmDecode(ctl1, ctl2);
    if (!st.valid)
        return false;
    const u8 pct = IntelPchPwmDutyToPercent(st.duty, st.freq, ctx->inverted);
    if (pct > kBacklightMaxPercent)
        return false;
    *level = static_cast<u32>(pct);
    return true;
}

bool IntelPwmSetLevelThunk(void* ctx_ptr, u32 level)
{
    auto* ctx = static_cast<IntelPwmBackendCtx*>(ctx_ptr);
    if (ctx == nullptr || ctx->gpu == nullptr || gpu::intel::IntelSafeModeEnabled())
        return false;
    const u32 cur_ctl2 = gpu::intel::IntelReg32(*ctx->gpu, kIntelBlcPwmPchCtl2);
    if (cur_ctl2 == 0xFFFFFFFFu || ((cur_ctl2 >> kIntelBlcPwmFreqShift) & 0xFFFFu) == 0u)
        return false;
    const u32 updated = IntelPchPwmUpdateCtl2DutyOnly(cur_ctl2, static_cast<i32>(level), ctx->inverted);
    gpu::intel::IntelReg32Write(*ctx->gpu, kIntelBlcPwmPchCtl2, updated);
    const u32 readback = gpu::intel::IntelReg32(*ctx->gpu, kIntelBlcPwmPchCtl2);
    return readback != 0xFFFFFFFFu && (readback & kIntelBlcPwmFreqMask) == (cur_ctl2 & kIntelBlcPwmFreqMask);
}

// Probe ACPI `_BCL` first. Only when ACPI `_BCL` is absent, try a verified
// Intel PCH/iGPU BAR0 MMIO PWM panel (`BLC_PWM_PCH_CTL1`/`CTL2`), plus a
// read-only AMD DCN PWM level observation if an AMD GPU BAR5 is mapped.
// Keeps QEMU (no ACPI `_BCL`, no Intel/AMD GPU) strictly `Unavailable`.
void ProbeBacklightUnlocked()
{
    g_intel_pwm_ctx = IntelPwmBackendCtx{};
    g_amd_dcn_probe = AmdDcnPwmProbeResult{};

    if (g_controller.Probe(kAcpiBacklightOps, BacklightStatus::AvailableAcpi))
        return;

    // Fallback 1: Intel PCH / Gen9+ PWM backlight (gated on live Intel BAR0 + verified gen + !intel_safe).
    if (!gpu::intel::IntelSafeModeEnabled())
    {
        const u64 gpu_count = gpu::GpuCount();
        for (u64 i = 0u; i < gpu_count; ++i)
        {
            const gpu::GpuInfo& g = gpu::Gpu(i);
            if (g.vendor_id != gpu::kVendorIntel || g.mmio_virt == nullptr || !g.mmio_live)
                continue;
            if (!gpu::intel::IntelForcewakeProfile(g.device_id).verified_gen)
                continue;
            const u32 ctl1 = gpu::intel::IntelReg32(g, kIntelBlcPwmPchCtl1);
            const u32 ctl2 = gpu::intel::IntelReg32(g, kIntelBlcPwmPchCtl2);
            const IntelPchPwmState st = IntelPchPwmDecode(ctl1, ctl2);
            if (!st.valid)
                continue;

            g_intel_pwm_ctx = IntelPwmBackendCtx{&g, st.inverted};
            const BacklightOps intel_ops = {
                IntelPwmReadLevelsThunk,
                IntelPwmGetLevelThunk,
                IntelPwmSetLevelThunk,
                &g_intel_pwm_ctx,
            };
            if (g_controller.Probe(intel_ops, BacklightStatus::AvailableVendorPwm))
                return;
        }
    }

    // Fallback 2 (read-only observation): AMD DCN PWM level probe via mapped BAR5.
    void* amd_bar5 = gpu::amd::MmioRegs();
    if (amd_bar5 != nullptr)
    {
        const u32 raw = gpu::amd::AmdReg32(amd_bar5, kAmdDcnBl1PwmCurrentLevel);
        g_amd_dcn_probe = AmdDcnPwmDecodeLevel(raw);
    }
}

void PublishSnapshot(const BacklightSnapshot& snap, bool initialized)
{
    sync::SpinLockGuard guard(g_backlight_lock);
    g_cached_snapshot = snap;
    g_initialized = initialized;
}

bool FastCheckUnavailable()
{
    sync::SpinLockGuard guard(g_backlight_lock);
    return g_initialized && (g_cached_snapshot.status == BacklightStatus::Unavailable);
}

} // namespace

void BacklightInit()
{
    BacklightSnapshot snap{};
    AmdDcnPwmProbeResult amd_probe{};
    bool did_probe = false;
    {
        BacklightIoGuard io_guard;
        bool already_init = false;
        {
            sync::SpinLockGuard guard(g_backlight_lock);
            already_init = g_initialized;
        }
        if (!already_init)
        {
            ProbeBacklightUnlocked();
            snap = g_controller.Snapshot();
            amd_probe = g_amd_dcn_probe;
            PublishSnapshot(snap, true);
            did_probe = true;
        }
    }

    if (!did_probe)
        return;

    if (snap.status == BacklightStatus::AvailableAcpi)
    {
        arch::SerialWrite("[backlight] source=acpi-bcl levels=");
        arch::SerialWriteHex(snap.table.count);
        if (snap.level_valid)
        {
            arch::SerialWrite(" current=");
            arch::SerialWriteHex(snap.level_pct);
        }
        else
        {
            arch::SerialWrite(" current=unknown");
        }
        arch::SerialWrite("\n");
        KLOG_INFO_V("drivers/backlight", "ACPI _BCL backlight ready; level count", snap.table.count);
    }
    else if (snap.status == BacklightStatus::AvailableVendorPwm)
    {
        arch::SerialWrite("[backlight] source=intel-pch-pwm levels=");
        arch::SerialWriteHex(snap.table.count);
        if (snap.level_valid)
        {
            arch::SerialWrite(" current=");
            arch::SerialWriteHex(snap.level_pct);
        }
        else
        {
            arch::SerialWrite(" current=unknown");
        }
        arch::SerialWrite("\n");
        KLOG_INFO_V("drivers/backlight", "Intel PCH PWM backlight ready; level count", snap.table.count);
    }
    else
    {
        if (amd_probe.valid)
        {
            arch::SerialWrite("[backlight] amd-dcn read-only pwm level=");
            arch::SerialWriteHex(amd_probe.level_pct);
            arch::SerialWrite("\n");
        }
        arch::SerialWrite("[backlight] source=unavailable (no ACPI _BCL)\n");
        KLOG_INFO("drivers/backlight", "no ACPI _BCL backlight device on this platform");
    }
}

void BacklightTeardown()
{
    {
        BacklightIoGuard io_guard;
        g_intel_pwm_ctx = IntelPwmBackendCtx{};
        g_amd_dcn_probe = AmdDcnPwmProbeResult{};
        g_controller.Reset();
        PublishSnapshot(g_controller.Snapshot(), false);
    }
    KLOG_INFO("drivers/backlight", "backlight fault domain torn down");
}

BacklightSnapshot BacklightSnapshotRead()
{
    sync::SpinLockGuard guard(g_backlight_lock);
    return g_cached_snapshot;
}

BacklightOpResult BacklightRefresh(u8* out_pct)
{
    if (FastCheckUnavailable())
    {
        if (out_pct != nullptr)
            *out_pct = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightIoGuard io_guard;
    if (!g_controller.probed)
    {
        ProbeBacklightUnlocked();
    }
    const BacklightOpResult res = g_controller.Refresh(out_pct);
    PublishSnapshot(g_controller.Snapshot(), true);
    return res;
}

BacklightOpResult BacklightGetPercent(u8* out_pct)
{
    if (FastCheckUnavailable())
    {
        if (out_pct != nullptr)
            *out_pct = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }
    const BacklightSnapshot snap = BacklightSnapshotRead();
    if (BacklightIsAvailable(snap.status) && snap.level_valid)
    {
        if (out_pct != nullptr)
            *out_pct = snap.level_pct;
        return BacklightOpResult::Ok;
    }
    return BacklightRefresh(out_pct);
}

BacklightOpResult BacklightSetPercent(i32 requested_pct, u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        if (!g_controller.probed)
        {
            ProbeBacklightUnlocked();
        }
        res = g_controller.SetPercent(requested_pct, &applied);
        PublishSnapshot(g_controller.Snapshot(), true);
    }

    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        KLOG_INFO_V("drivers/backlight", "backlight set level_pct", applied);
    }
    else if (res == BacklightOpResult::HardwareError)
    {
        KLOG_WARN_V("drivers/backlight", "backlight set failed; requested_pct", BacklightClampPercent(requested_pct));
    }
    return res;
}

BacklightOpResult BacklightStepUp(u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        if (!g_controller.probed)
        {
            ProbeBacklightUnlocked();
        }
        res = g_controller.StepUp(&applied);
        PublishSnapshot(g_controller.Snapshot(), true);
    }

    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        KLOG_INFO_V("drivers/backlight", "backlight step up -> level_pct", applied);
    }
    else if (res == BacklightOpResult::HardwareError)
    {
        KLOG_WARN("drivers/backlight", "backlight step up failed");
    }
    return res;
}

BacklightOpResult BacklightStepDown(u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        if (!g_controller.probed)
        {
            ProbeBacklightUnlocked();
        }
        res = g_controller.StepDown(&applied);
        PublishSnapshot(g_controller.Snapshot(), true);
    }

    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        KLOG_INFO_V("drivers/backlight", "backlight step down -> level_pct", applied);
    }
    else if (res == BacklightOpResult::HardwareError)
    {
        KLOG_WARN("drivers/backlight", "backlight step down failed");
    }
    return res;
}

namespace
{

::duetos::core::Result<void> InitBacklightModule()
{
    BacklightInit();
    (void)::duetos::security::RegisterDriverDomain(
        "drivers/power.backlight",
        []() -> ::duetos::core::Result<void>
        {
            BacklightInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            BacklightTeardown();
            return {};
        });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/power.backlight", InitBacklightModule)

} // namespace duetos::drivers::power
