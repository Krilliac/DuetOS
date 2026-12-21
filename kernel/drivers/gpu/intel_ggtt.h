#pragma once

#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_forcewake.h"
#include "util/types.h"

/*
 * DuetOS — Intel iGPU Global GTT (GGTT) manager (Gen9–Xe2/Battlemage).
 *
 * The GGTT is the GPU's flat page table for global (kernel-visible)
 * graphics addresses. It lives in the UPPER HALF of BAR0 (the
 * GTTMMADR aperture): on Gen12 BAR0 is 16 MiB with PTEs starting at
 * +8 MiB; generically the PTEs begin at `mmio_size/2`. 8 MiB of PTEs
 * × 8 B = 1,048,576 entries → 4 GiB of GPU VA. Software writes PTEs
 * through the BAR alias (MMIO), never to host RAM — there is no
 * host-RAM copy the GPU reads.
 *
 * 64-bit GGTT PTE format across Gen9–Xe2:
 *   - Bit 0     : Present (`kGgttPresent`)
 *   - Bit 1     : Local Memory (`kGgttLocalMem`, 0 for system DRAM / iGPU)
 *   - Bits 4:3  : PAT[1:0] on Meteor Lake (Xe-LPG) and Xe2 (LNL/BMG)
 *   - Bit 52    : PAT[2] on Xe2 (LNL/BMG); PAT index 0 = coherent WB
 *   - Bits 45:12: 46-bit physical page frame on Gen9–Gen11
 *   - Bits 47:12: 48-bit physical page frame on Gen12–Xe2
 *
 * v0 posture — DO NOT clobber the firmware display. The UEFI GOP left
 * the panel scanning out of a framebuffer mapped in the LOW aperture
 * GGTT slots. So we scratch-fill and allocate from a HIGH window only
 * (well above the GMADR aperture), leaving the firmware's low mappings
 * intact. That keeps the screen alive while we own a private VA range.
 *
 * Verification ceiling: EncodeGgttPte and EncodeGgttPteForGen are proven
 * at compile time (static_assert) + host unit tests + boot self-test.
 * GgttInit / GgttMapPage touch the BAR alias and are real-hardware-only.
 */

namespace duetos::drivers::gpu::intel
{

// 64-bit GGTT PTE fields across Gen9–Xe2.
inline constexpr u64 kGgttPresent = 1ull << 0;
inline constexpr u64 kGgttLocalMem = 1ull << 1;
inline constexpr u64 kGgttPageMask = ~0xFFFull;
inline constexpr u64 kGgttAddrMask46 = 0x00003FFFFFFFF000ull; // Gen9–Gen11: bits [45:12]
inline constexpr u64 kGgttAddrMask48 = 0x0000FFFFFFFFF000ull; // Gen12–Xe2:  bits [47:12]
inline constexpr u32 kGgttMtlPatLoShift = 3u;                 // MTL/Xe2 PAT[1:0] in bits [4:3]
inline constexpr u64 kGgttXe2PatBit2 = 1ull << 52;            // Xe2 PAT[2] in bit 52

constexpr u64 EncodeGgttPte(u64 host_phys)
{
    return (host_phys & kGgttAddrMask48) | kGgttPresent;
}

constexpr u64 GgttPhysAddrMaskForGen(IntelGpuGen gen)
{
    switch (gen)
    {
    case IntelGpuGen::Gen9:
    case IntelGpuGen::Gen11:
        return kGgttAddrMask46;
    case IntelGpuGen::Gen12XeLp:
    case IntelGpuGen::XeHpgAlchemist:
    case IntelGpuGen::XeLpgMeteorLake:
    case IntelGpuGen::Xe2Battlemage:
    case IntelGpuGen::Unknown:
        break;
    }
    return kGgttAddrMask48;
}

constexpr bool GgttPhysAddrSupported(u64 host_phys, IntelGpuGen gen)
{
    if ((host_phys & 0xFFFull) != 0ull)
        return false;
    const u64 mask = GgttPhysAddrMaskForGen(gen);
    return (host_phys & ~mask) == 0ull;
}

// Generation-aware 64-bit GGTT PTE encoder for Gen9–Xe2/Battlemage.
// Keeps LM clear for system DRAM (`local_mem == false`) and encodes
// MTL/Xe2 PAT index bits cleanly without clobbering reserved upper bits.
constexpr u64 EncodeGgttPteForGen(u64 host_phys, IntelGpuGen gen, u8 pat_index = 0u, bool local_mem = false)
{
    u64 pte = (host_phys & GgttPhysAddrMaskForGen(gen)) | kGgttPresent;
    switch (gen)
    {
    case IntelGpuGen::Gen9:
    case IntelGpuGen::Gen11:
        // Gen9/11 iGPU GGTT PTEs never carry local-memory or MTL PAT bits.
        return pte;
    case IntelGpuGen::Gen12XeLp:
    case IntelGpuGen::XeHpgAlchemist:
        if (local_mem)
            pte |= kGgttLocalMem;
        return pte;
    case IntelGpuGen::XeLpgMeteorLake:
        if (local_mem)
            pte |= kGgttLocalMem;
        pte |= static_cast<u64>(pat_index & 0x3u) << kGgttMtlPatLoShift;
        return pte;
    case IntelGpuGen::Xe2Battlemage:
        if (local_mem)
            pte |= kGgttLocalMem;
        pte |= static_cast<u64>(pat_index & 0x3u) << kGgttMtlPatLoShift;
        if ((pat_index & 0x4u) != 0u)
            pte |= kGgttXe2PatBit2;
        return pte;
    case IntelGpuGen::Unknown:
        break;
    }
    return EncodeGgttPte(host_phys);
}

// Initialise the GGTT manager: locate the page table at BAR0
// `mmio_size/2`, allocate a scratch page, and scratch-fill ONLY the
// high VA window we'll allocate from (NOT the whole table — the low
// slots hold the firmware framebuffer). Returns the number of slots in
// our window, or 0 on failure. Idempotent. MMIO + DMA, real-HW only.
u64 GgttInit(const GpuInfo& g);

// Map one host-physical 4 KiB page into the GGTT high window; returns
// the page-aligned GPU virtual address, or 0 on failure (not
// initialised / window exhausted / unaligned phys). MMIO, real-HW only.
u64 GgttMapPage(const GpuInfo& g, u64 host_phys);

// True once GgttInit has succeeded this boot.
bool GgttReady();

// Pure boot self-test of EncodeGgttPte. Device-independent; PASSes
// under QEMU. Emits `[gpu/intel/ggtt] selftest PASS`.
void IntelGgttSelfTest();

#if defined(DUETOS_HOST_TEST)
void GgttResetForTest();
#endif

} // namespace duetos::drivers::gpu::intel
