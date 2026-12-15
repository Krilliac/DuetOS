/*
 * DuetOS — memory zones (plan C1 + C1-followup).
 *
 * See `zone.h` for the public contract. The Dma and Dma32 zones
 * route through `AllocateFrameInRange(max_phys)` so a returned
 * frame's physical address is genuinely below the requested
 * ceiling (16 MiB for Dma, 4 GiB for Dma32). Normal forwards to
 * the global pool; Mmio always returns kNullFrame. Stats track
 * allocs / frees / oom per zone for diagnostics.
 */

#include "mm/zone.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"

namespace duetos::mm
{

namespace
{

constinit ZoneStats g_stats[static_cast<u32>(Zone::Count)] = {};

bool IsValid(Zone z)
{
    return static_cast<u32>(z) < static_cast<u32>(Zone::Count);
}

} // namespace

const char* ZoneName(Zone z)
{
    switch (z)
    {
    case Zone::Dma:
        return "dma";
    case Zone::Dma32:
        return "dma32";
    case Zone::Normal:
        return "normal";
    case Zone::Mmio:
        return "mmio";
    default:
        return "?";
    }
}

PhysAddr AllocateZoneFrame(Zone zone)
{
    if (!IsValid(zone))
    {
        KLOG_WARN_V("mm/zone", "AllocateZoneFrame: invalid zone enumerator", static_cast<u64>(zone));
        return kNullFrame;
    }
    if (zone == Zone::Mmio)
    {
        // Reserved enumerator — no backing pool by design (the
        // self-test exercises this path explicitly to assert the
        // OOM counter increments). Trace, not warn — a "warning"
        // implies surprise, but every alloc against Mmio returning
        // kNullFrame is the documented contract.
        ++g_stats[static_cast<u32>(zone)].oom;
        KLOG_TRACE("mm/zone", "AllocateZoneFrame: Mmio zone has no backing pool");
        return kNullFrame;
    }
    // Per-zone physical-address ceilings (C1-followup). The frame
    // allocator's `AllocateFrameInRange(max_phys)` honours the
    // ceiling by clamping the bitmap search; zero means "no
    // ceiling" and is the Normal-zone path.
    PhysAddr max_phys = 0; // Normal: no constraint
    if (zone == Zone::Dma)
        max_phys = kZoneDmaCeiling; // < 16 MiB (legacy ISA DMA)
    else if (zone == Zone::Dma32)
        max_phys = kZoneDma32Ceiling; // < 4 GiB (PCIe DMA)
    auto f_r = AllocateFrameInRange(max_phys);
    if (!f_r)
    {
        ++g_stats[static_cast<u32>(zone)].oom;
        KLOG_WARN_S("mm/zone", "AllocateZoneFrame: out of frames", "zone", ZoneName(zone));
        // AllocateZoneFrame keeps its sentinel contract: kNullFrame
        // signals "no frame in this zone" (the Mmio path above relies
        // on it too). Translate the Result error at this boundary.
        return kNullFrame;
    }
    const PhysAddr f = f_r.value();
    // Ceiling postcondition. `AllocateFrameInRange` promises a
    // frame below `max_phys` (when max_phys > 0); a regression
    // in its bitmap search would land DMA traffic at memory the
    // device cannot address. The self-test verifies this on
    // every boot but a runtime KASSERT catches an in-production
    // drift. zero `max_phys` means "no ceiling" (Normal zone).
    KASSERT_WITH_VALUE(max_phys == 0 || f < max_phys, "mm/zone", "alloc: frame above zone ceiling", f);
    ++g_stats[static_cast<u32>(zone)].allocs;
    KLOG_TRACE_V("mm/zone", "AllocateZoneFrame: granted frame", f);
    return f;
}

void FreeZoneFrame(Zone zone, PhysAddr frame)
{
    if (!IsValid(zone) || frame == kNullFrame)
    {
        KLOG_DEBUG("mm/zone", "FreeZoneFrame: ignored (invalid zone or null frame)");
        return;
    }
    FreeFrame(frame);
    ++g_stats[static_cast<u32>(zone)].frees;
    KLOG_TRACE_V("mm/zone", "FreeZoneFrame: returned frame", frame);
}

ZoneStats ZoneStatsRead(Zone zone)
{
    if (!IsValid(zone))
    {
        return {};
    }
    return g_stats[static_cast<u32>(zone)];
}

void ZoneSelfTest()
{
    KLOG_TRACE_SCOPE("mm/zone", "ZoneSelfTest");
    KLOG_INFO("mm/zone", "self-test: per-zone allocate + free + stats");
    arch::SerialWrite("[mm/zone] self-test: per-zone allocate + free + stats\n");

    const u64 dma_free = FreeFramesInRange(kZoneDmaCeiling);
    KLOG_DEBUG_V("mm/zone", "boot: Zone::Dma (<16 MiB) free frames", dma_free);
    bool dma_skipped = false;

    for (u32 i = 0; i < static_cast<u32>(Zone::Count); ++i)
    {
        const Zone z = static_cast<Zone>(i);
        if (z == Zone::Dma && dma_free == 0)
        {
            // Standard x86_64 kernel images extend well past 16 MiB (~64 MiB
            // release / ~110 MiB debug), covering the entire legacy-ISA DMA
            // window. No driver depends on Zone::Dma; report an explicit SKIP
            // instead of a misleading WARN, while keeping Dma32 and Normal
            // ceiling checks mandatory below.
            dma_skipped = true;
            arch::SerialWrite("[mm/zone] self-test SKIP (Zone::Dma: 0 free frames <16 MiB; "
                              "kernel image covers legacy ISA DMA window)\n");
            KLOG_INFO("mm/zone", "Zone::Dma SKIP: 0 free frames <16 MiB (kernel image covers legacy ISA DMA window)");
            continue;
        }
        const ZoneStats before = ZoneStatsRead(z);
        const PhysAddr f = AllocateZoneFrame(z);
        if (z == Zone::Mmio)
        {
            // Mmio always fails — verify oom advanced + frame
            // returned kNullFrame.
            if (f != kNullFrame)
            {
                core::Panic("mm/zone", "self-test: mmio returned non-null frame");
            }
            const ZoneStats after = ZoneStatsRead(z);
            if (after.oom != before.oom + 1)
            {
                core::Panic("mm/zone", "self-test: mmio oom counter didn't advance");
            }
            continue;
        }
        if (f == kNullFrame)
        {
            core::PanicWithValue("mm/zone", "self-test: allocate returned null for available zone",
                                 static_cast<u64>(z));
        }
        // Verify the per-zone physical-address ceiling actually
        // holds: a frame from Zone::Dma must be below 16 MiB, a
        // frame from Zone::Dma32 must be below 4 GiB. Normal has
        // no ceiling.
        if (z == Zone::Dma && f >= kZoneDmaCeiling)
            core::PanicWithValue("mm/zone", "self-test: Dma zone returned a frame above 16 MiB", f);
        if (z == Zone::Dma32 && f >= kZoneDma32Ceiling)
            core::PanicWithValue("mm/zone", "self-test: Dma32 zone returned a frame above 4 GiB", f);
        FreeZoneFrame(z, f);
        const ZoneStats after = ZoneStatsRead(z);
        if (after.allocs != before.allocs + 1)
        {
            core::Panic("mm/zone", "self-test: allocs counter didn't advance");
        }
        if (after.frees != before.frees + 1)
        {
            core::Panic("mm/zone", "self-test: frees counter didn't advance");
        }
    }

    if (dma_skipped)
    {
        arch::SerialWrite(
            "[mm/zone] self-test OK (Dma32/Normal/Mmio verified; Zone::Dma skipped — 0 free frames <16 MiB).\n");
        KLOG_INFO("mm/zone", "self-test OK (Dma32/Normal/Mmio verified; Zone::Dma skipped - 0 free frames <16 MiB)");
    }
    else
    {
        arch::SerialWrite("[mm/zone] self-test OK (4 zones × allocate + free + stats + ceiling verified).\n");
        KLOG_INFO("mm/zone", "self-test OK (4 zones x allocate + free + stats verified)");
    }
}

} // namespace duetos::mm
