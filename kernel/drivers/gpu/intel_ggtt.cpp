/*
 * DuetOS — Intel iGPU GGTT manager. See intel_ggtt.h.
 *
 * EncodeGgttPte is proven at COMPILE time (static_asserts below). The
 * GgttInit / GgttMapPage BAR-alias writes are gated on a live Intel
 * device and unverified on silicon (no Intel model in QEMU).
 */

#include "drivers/gpu/intel_ggtt.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/intel_gpu.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/zone.h"

namespace duetos::drivers::gpu::intel
{

// Compile-time proof of the 64-bit GGTT PTE encoder across Gen9–Xe2.
static_assert(EncodeGgttPte(0x12345000ull) == 0x12345001ull, "ggtt pte present + addr");
static_assert(EncodeGgttPte(0) == 0x1ull, "ggtt pte present on null");
static_assert(EncodeGgttPte(0x12345ABCull) == 0x12345001ull, "ggtt pte page-aligns the address");
static_assert((EncodeGgttPte(0x1000ull) & kGgttLocalMem) == 0, "ggtt pte LM bit stays clear for iGPU");
static_assert((EncodeGgttPte(0xFFFF000012345000ull) >> 48) == 0, "ggtt pte masks upper bits [63:48]");
static_assert(EncodeGgttPteForGen(0x00003FFF12345000ull, IntelGpuGen::Gen9) == 0x00003FFF12345001ull, "gen9 46-bit pa");
static_assert(EncodeGgttPteForGen(0x0000800012345000ull, IntelGpuGen::Gen12XeLp) == 0x0000800012345001ull,
              "gen12 48-bit pa");
static_assert(EncodeGgttPteForGen(0x12345000ull, IntelGpuGen::XeHpgAlchemist, 0u, true) == 0x12345003ull,
              "dg2 local mem bit");
static_assert(EncodeGgttPteForGen(0x12345000ull, IntelGpuGen::XeLpgMeteorLake, 2u, false) == 0x12345011ull,
              "mtl pat[1:0] bits 4:3");
static_assert(EncodeGgttPteForGen(0x12345000ull, IntelGpuGen::Xe2Battlemage, 5u, false) ==
                  (0x12345009ull | kGgttXe2PatBit2),
              "xe2 pat[2:0] bits 52 + 4:3");
static_assert(GgttPhysAddrSupported(0x00003FFFFFFFF000ull, IntelGpuGen::Gen9), "gen9 max 46-bit pa");
static_assert(!GgttPhysAddrSupported(0x0000400000000000ull, IntelGpuGen::Gen9), "gen9 rejects >46-bit pa");
static_assert(GgttPhysAddrSupported(0x0000FFFFFFFFF000ull, IntelGpuGen::Xe2Battlemage), "xe2 max 48-bit pa");

namespace
{

bool g_ready = false;
IntelGpuGen g_gen = IntelGpuGen::Unknown;
u64 g_gtt_offset = 0; // byte offset of the PTE table within BAR0
u64 g_va_lo_idx = 0;  // first slot of our high window
u64 g_va_hi_idx = 0;  // one past the last slot
u64 g_next_idx = 0;   // next free slot
mm::DmaBuffer g_scratch = {};

// The GPU caches translations. This write drops them, and because it is
// uncached it also pushes the PTE writes before it out to the device.
void InvalidateGgtt(const GpuInfo& g)
{
    constexpr u64 kGfxFlshCntlGen6 = 0x101008; // Linux v6.12 intel_gt_regs.h
    constexpr u32 kGfxFlshCntlEn = 1u << 0;
    IntelReg32Write(g, kGfxFlshCntlGen6, kGfxFlshCntlEn);
    (void)IntelReg32(g, kGfxFlshCntlGen6);
}

} // namespace

u64 GgttInit(const GpuInfo& g)
{
    if (g_ready)
        return g_va_hi_idx - g_va_lo_idx;
    const u64 mapped = BoundedBar0MapSize(g.vendor_id, g.mmio_size);
    if (g.vendor_id != kVendorIntel || g.mmio_virt == nullptr || !g.mmio_live || mapped < 0x400000u ||
        g.mmio_size > mapped)
    {
        KLOG_WARN("drivers/gpu/intel",
                  "GGTT: BAR0 unmapped, non-Intel, < 4 MiB, or exceeds mapped window -- init skipped");
        return 0;
    }
    const ForcewakeProfile prof = IntelForcewakeProfile(g.device_id);
    if (!prof.verified_gen)
    {
        KLOG_WARN_V("drivers/gpu/intel", "GGTT: unverified Intel device_id -- init skipped", g.device_id);
        return 0;
    }
    g_gen = prof.gen;

    // PTEs occupy the upper half of BAR0 (GTTMMADR). Because we already verified
    // g.mmio_size <= mapped, the entire PTE table lies within the mapped window.
    g_gtt_offset = mapped / 2u;
    const u64 total_slots = (mapped - g_gtt_offset) / 8u;

    // Allocate + scratch-fill ONLY the top 1/8 of the GVA space. The
    // firmware framebuffer + stolen memory live in the low aperture
    // slots; clobbering them would kill the display. Allocating high
    // keeps the screen alive.
    g_va_lo_idx = (total_slots * 7) / 8;
    g_va_hi_idx = total_slots;
    g_next_idx = g_va_lo_idx;

    auto sr = mm::AllocDmaCoherent(0x1000u, mm::Zone::Normal);
    if (!sr.has_value())
    {
        KLOG_WARN("drivers/gpu/intel", "GGTT: scratch page alloc failed");
        return 0;
    }
    if (!GgttPhysAddrSupported(sr.value().phys, g_gen))
    {
        mm::FreeDmaCoherent(sr.value());
        KLOG_WARN("drivers/gpu/intel", "GGTT: scratch page phys exceeds generation PA width");
        return 0;
    }
    g_scratch = sr.value();
    const u64 scratch_pte = EncodeGgttPteForGen(g_scratch.phys, g_gen, /*pat_index=*/0u, /*local_mem=*/false);
    for (u64 i = g_va_lo_idx; i < g_va_hi_idx; ++i)
        IntelReg64Write(g, g_gtt_offset + i * 8, scratch_pte);
    (void)IntelReg64(g, g_gtt_offset + g_va_lo_idx * 8); // posting read flushes the WC writes
    InvalidateGgtt(g);

    g_ready = true;
    arch::SerialWrite("[gpu/intel/ggtt] init pte_table_off=");
    arch::SerialWriteHex(g_gtt_offset);
    arch::SerialWrite(" window_slots=");
    arch::SerialWriteHex(g_va_hi_idx - g_va_lo_idx);
    arch::SerialWrite(" base_gva=");
    arch::SerialWriteHex(g_va_lo_idx * 0x1000ull);
    arch::SerialWrite(" gen=");
    arch::SerialWrite(prof.gen_name);
    arch::SerialWrite("\n");
    return g_va_hi_idx - g_va_lo_idx;
}

u64 GgttMapPage(const GpuInfo& g, u64 host_phys)
{
    const u64 mapped = BoundedBar0MapSize(g.vendor_id, g.mmio_size);
    if (!g_ready || g.vendor_id != kVendorIntel || g.mmio_virt == nullptr || !g.mmio_live || g.mmio_size > mapped ||
        g_gtt_offset > mapped || (mapped - g_gtt_offset) < 8u)
    {
        return 0;
    }
    if (!GgttPhysAddrSupported(host_phys, g_gen))
    {
        KLOG_WARN_V("drivers/gpu/intel", "GGTT map: phys unaligned or out of gen PA range", host_phys);
        return 0;
    }
    const u64 max_mapped_slots = (mapped - g_gtt_offset) / 8u;
    if (g_next_idx >= g_va_hi_idx || g_next_idx >= max_mapped_slots)
    {
        KLOG_WARN("drivers/gpu/intel", "GGTT map: high window exhausted");
        return 0;
    }
    const u64 idx = g_next_idx++;
    IntelReg64Write(g, g_gtt_offset + idx * 8u,
                    EncodeGgttPteForGen(host_phys, g_gen, /*pat_index=*/0u, /*local_mem=*/false));
    (void)IntelReg64(g, g_gtt_offset + idx * 8u); // posting read
    InvalidateGgtt(g);
    return idx * 0x1000ull;
}

bool GgttReady()
{
    return g_ready;
}

void IntelGgttSelfTest()
{
    // Encoder already compile-proven above; this emits the grep-able
    // sentinel and re-checks at runtime across Gen9..Xe2 for completeness.
    const bool ok =
        EncodeGgttPte(0x12345000ull) == 0x12345001ull && EncodeGgttPte(0) == 0x1ull &&
        EncodeGgttPte(0x12345ABCull) == 0x12345001ull && (EncodeGgttPte(0x1000ull) & kGgttLocalMem) == 0 &&
        EncodeGgttPteForGen(0x12345000ull, IntelGpuGen::XeLpgMeteorLake, 2u, false) == 0x12345011ull &&
        EncodeGgttPteForGen(0x12345000ull, IntelGpuGen::Xe2Battlemage, 5u, false) == (0x12345009ull | kGgttXe2PatBit2);
    if (ok)
    {
        arch::SerialWrite("[gpu/intel/ggtt] selftest PASS (Gen9..Xe2 64-bit PTE encode compile-verified)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x6754u /* 'gt' */);
    arch::SerialWrite("[gpu/intel/ggtt] selftest FAIL (PTE encode)\n");
}

#if defined(DUETOS_HOST_TEST)
void GgttResetForTest()
{
    g_ready = false;
    g_gen = IntelGpuGen::Unknown;
    g_gtt_offset = 0u;
    g_va_lo_idx = 0u;
    g_va_hi_idx = 0u;
    g_next_idx = 0u;
    g_scratch = {};
}
#endif

} // namespace duetos::drivers::gpu::intel
