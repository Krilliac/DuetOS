/*
 * DuetOS — Intel iGPU forcewake + GT-init. See intel_forcewake.h.
 *
 * The masked-bit encoders are verified at COMPILE time by the
 * static_asserts below (the bug-prone part — a wrong shift would fail
 * the build). The MMIO handshake is gated behind a live Intel BAR0 and
 * is unverified on silicon (no Intel model in QEMU).
 */

#include "drivers/gpu/intel_forcewake.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/intel_gpu.h"
#include "log/klog.h"
#include "time/timekeeper.h"

namespace duetos::drivers::gpu::intel
{

// Compile-time proof of the masked-bit encoding and Gen9..Xe2 ForceWake
// profile selection. If any of these trip, the build fails — the tables
// and encoders can never ship wrong.
static_assert(MaskedBitEnable(kFwKernelBit) == 0x00010001u, "fw kernel enable");
static_assert(MaskedBitDisable(kFwKernelBit) == 0x00010000u, "fw kernel disable");
static_assert(MaskedBitEnable(kFwFallbackBit) == 0x80008000u, "fw fallback enable");
static_assert(MaskedBitDisable(kFwFallbackBit) == 0x80000000u, "fw fallback disable");
static_assert(MaskedBitEnable(kIntelStopRing) == 0x01000100u, "stop_ring enable");
static_assert(MaskedBitDisable(kIntelStopRing) == 0x01000000u, "stop_ring disable");

static_assert(IntelForcewakeProfile(0x1916u).gen == IntelGpuGen::Gen9, "SKL gen9");
static_assert(IntelForcewakeProfile(0x1916u).gt.ack == 0x130044u, "SKL gt ack");
static_assert(!IntelForcewakeProfile(0x1916u).has_media_vdbox, "SKL legacy media");
static_assert(IntelForcewakeProfile(0x8A52u).gen == IntelGpuGen::Gen11, "ICL gen11");
static_assert(IntelForcewakeProfile(0x8A52u).media.set == 0xA540u, "ICL vdbox0 set");
static_assert(IntelForcewakeProfile(0x9A49u).gen == IntelGpuGen::Gen12XeLp, "TGL gen12");
static_assert(!IntelForcewakeProfile(0x9A49u).needs_fallback_wa, "TGL no fallback WA");
static_assert(IntelForcewakeProfile(0x4680u).gen == IntelGpuGen::Gen12XeLp, "ADL gen12");
static_assert(IntelForcewakeProfile(0x56A0u).gen == IntelGpuGen::XeHpgAlchemist, "DG2 alchemist");
static_assert(IntelForcewakeProfile(0x56A0u).is_discrete, "DG2 discrete");
static_assert(IntelForcewakeProfile(0x7D55u).gen == IntelGpuGen::XeLpgMeteorLake, "MTL xe-lpg");
static_assert(IntelForcewakeProfile(0x7D55u).gt.ack == 0x0DF0u, "MTL gt ack");
static_assert(IntelForcewakeProfile(0x64A0u).gen == IntelGpuGen::Xe2Battlemage, "LNL xe2");
static_assert(IntelForcewakeProfile(0xE20Bu).gen == IntelGpuGen::Xe2Battlemage, "BMG xe2");
static_assert(IntelForcewakeProfile(0xE20Bu).gt.ack == 0x0DF0u, "BMG gt ack");
static_assert(IntelForcewakeProfile(0xE20Bu).is_discrete, "BMG discrete");
static_assert(!IntelForcewakeProfile(0x0000u).verified_gen, "unknown unverified");

namespace
{

bool IsLiveIntelBar0(const GpuInfo& g)
{
    return g.vendor_id == kVendorIntel && g.mmio_virt != nullptr && g.mmio_live;
}

// Poll an ack register's `bit` until it matches `want_set`, or the
// 50 ms forcewake timeout elapses. Mirrors Bringup's poll: the iter
// cap is the backstop when Timekeeper hasn't selected a source yet
// (MonotonicNs() == 0).
bool PollAck(const GpuInfo& g, u64 ack, u32 bit, bool want_set)
{
    constexpr u64 kTimeoutNs = 50ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        if (((IntelReg32(g, ack) & bit) != 0) == want_set)
            return true;
        asm volatile("pause" ::: "memory");
        if (start_ns != 0)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > start_ns && (now - start_ns) > kTimeoutNs)
                break;
        }
    }
    return false;
}

} // namespace

bool ForcewakeGetWithPolicy(const GpuInfo& g, const ForcewakeDomain& d, bool use_fallback_wa)
{
    if (!IsLiveIntelBar0(g))
        return false;

    // Standard get: wait the ack clear, request KERNEL, wait the ack
    // set. (We don't hard-fail if the initial clear-wait times out —
    // i915 only warns; the request below is what matters.)
    (void)PollAck(g, d.ack, kFwKernelBit, /*want_set=*/false);
    IntelReg32Write(g, d.set, MaskedBitEnable(kFwKernelBit));
    if (PollAck(g, d.ack, kFwKernelBit, /*want_set=*/true))
        return true;

    if (!use_fallback_wa)
        return false;

    // Gen9–11 erratum (WaRsForcewakeAddDelayForAck): the primary ack
    // can be missed. Coax it via the FALLBACK bit, re-sample the real
    // KERNEL ack, then drop the fallback request.
    (void)PollAck(g, d.ack, kFwFallbackBit, /*want_set=*/false);
    IntelReg32Write(g, d.set, MaskedBitEnable(kFwFallbackBit));
    (void)PollAck(g, d.ack, kFwFallbackBit, /*want_set=*/true);
    const bool acked = (IntelReg32(g, d.ack) & kFwKernelBit) != 0;
    IntelReg32Write(g, d.set, MaskedBitDisable(kFwFallbackBit));
    return acked;
}

bool ForcewakeGet(const GpuInfo& g, const ForcewakeDomain& d)
{
    return ForcewakeGetWithPolicy(g, d, /*use_fallback_wa=*/true);
}

void ForcewakePut(const GpuInfo& g, const ForcewakeDomain& d)
{
    if (!IsLiveIntelBar0(g))
        return;
    IntelReg32Write(g, d.set, MaskedBitDisable(kFwKernelBit));
}

bool ForcewakeGetForRing(const GpuInfo& g)
{
    if (!IsLiveIntelBar0(g))
        return false;
    const ForcewakeProfile prof = IntelForcewakeProfile(g.device_id);
    if (!prof.verified_gen)
    {
        KLOG_WARN_V("drivers/gpu/intel", "forcewake skipped for unverified Intel device_id", g.device_id);
        return false;
    }

    const bool render = ForcewakeGetWithPolicy(g, prof.render, prof.needs_fallback_wa);
    const bool gt = ForcewakeGetWithPolicy(g, prof.gt, prof.needs_fallback_wa);
    if (render && gt)
    {
        arch::SerialWrite("[gpu/intel/fw] render+gt forcewake held (gen=");
        arch::SerialWrite(prof.gen_name);
        arch::SerialWrite(")\n");
        return true;
    }
    KLOG_WARN_2V("drivers/gpu/intel", "forcewake ack missing (ring may not execute)", "render",
                 static_cast<u64>(render), "gt", static_cast<u64>(gt));
    return false;
}

void ForcewakePutForRing(const GpuInfo& g)
{
    const ForcewakeProfile prof = IntelForcewakeProfile(g.device_id);
    if (!prof.verified_gen) // ForcewakeGetForRing requested nothing
        return;
    ForcewakePut(g, prof.gt);
    ForcewakePut(g, prof.render);
}

void IntelRingUnstop(const GpuInfo& g)
{
    if (!IsLiveIntelBar0(g))
        return;
    IntelReg32Write(g, kIntelRcsMiMode, MaskedBitDisable(kIntelStopRing));
    constexpr u32 kIterCap = 1u << 16;
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        if ((IntelReg32(g, kIntelRcsMiMode) & kIntelModeIdle) == 0)
            return;
        asm volatile("pause" ::: "memory");
    }
    KLOG_WARN("drivers/gpu/intel", "RING_MI_MODE still parked after STOP_RING clear");
}

void IntelForcewakeSelfTest()
{
    // The encoders and Gen9..Xe2 profiles are already proven by the
    // static_asserts above; emit the grep-able boot sentinel and re-check
    // domain distinctness + profile selection at runtime.
    const ForcewakeProfile skl = IntelForcewakeProfile(0x1916u);
    const ForcewakeProfile adl = IntelForcewakeProfile(0x4680u);
    const ForcewakeProfile bmg = IntelForcewakeProfile(0xE20Bu);
    const bool table_ok = kFwRender.set != 0 && kFwRender.ack != 0 && kFwGt.set != kFwRender.set &&
                          kFwGt.ack != kFwRender.ack && kFwMedia.set != 0 && kFwMedia.ack != 0 &&
                          kFwMediaVdbox0.set == 0xA540u && kFwGtMtl.ack == 0x0DF0u && skl.verified_gen &&
                          adl.has_media_vdbox && bmg.use_mtl_gt_ack;
    if (table_ok)
    {
        arch::SerialWrite(
            "[gpu/intel/fw] selftest PASS (masked-bit encoders compile-verified + Gen9..Xe2 domain profiles)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4657u /* 'FW' */);
    arch::SerialWrite("[gpu/intel/fw] selftest FAIL (domain table)\n");
}

} // namespace duetos::drivers::gpu::intel
