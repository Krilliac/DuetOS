#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 physical frame allocator.
 *
 * Backs the arch-neutral allocation API declared in mm/frame_allocator.h
 * (AllocateFrame, AllocateContiguousFrames[InRange], FreeFrame, ...) with
 * one bitmap per RAM region. The x86_64 implementation
 * (mm/frame_allocator.cpp) is Multiboot2/ACPI-SRAT/sched-coupled and is
 * not part of the aarch64 build; arch-neutral consumers link against this
 * one unchanged.
 *
 * Coverage: every DTB /memory range is tracked, whatever its address or
 * size (no window cap). Ranges are sorted and merged when they touch, so a
 * contiguous run may cross a DTB range boundary but never a hole.
 *
 * Ownership: the bitmaps live in RAM (placed by PmmInit in the first gap
 * that avoids the kernel image, the DTB and every firmware reservation)
 * and are reached through the direct map, so PmmInit must run after
 * MmuInitFinal. The bitmap storage itself is then reserved.
 *
 * Free policy: FreeFrame / FreeContiguousFrames panic unless every frame
 * is RAM (inside a region), outside every reserved range (kernel, DTB,
 * firmware, bitmap) and currently allocated. PmmCheckFree reports the same
 * verdict without side effects, for self-tests and defensive callers.
 *
 * Concurrency: one IRQ-safe spinlock (hw/spinlock.h) around every entry
 * point; safe from any CPU and from IRQ context. Allocation is a next-fit
 * word scan (single frames) / first-fit run search (contiguous): O(frames)
 * worst case, no allocation of its own.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kPmmMaxRegions = PlatformInfo::kMaxMem;
// kernel image + DTB + bitmap storage + every firmware reservation.
inline constexpr u32 kPmmMaxReserved = PlatformInfo::kMaxReserved + 4;

enum class PmmFreeCheck : u8
{
    kOk = 0,
    kMisaligned,   // not 4 KiB aligned, zero count or overflowing run
    kNotRam,       // some frame lies in a hole or outside every region
    kReserved,     // some frame overlaps a reserved range
    kNotAllocated, // some frame is already free (double free)
};

const char* PmmFreeCheckName(PmmFreeCheck c);

struct PmmStats
{
    u32 region_count;    // merged RAM regions
    u32 reserved_ranges; // entries in the reserved list
    u64 lowest_pa;       // base of the lowest region
    u64 highest_pa_end;  // end of the highest region
    u64 ram_frames;      // frames inside every region
    u64 free_frames;     // currently free
    u64 reserved_frames; // RAM frames reserved at init
    u64 bitmap_pa;       // bitmap storage (reserved)
    u64 bitmap_bytes;
};

/// Build the regions from `info.mem`, place the bitmaps, then reserve
/// [kernel_pa, kernel_pa + kernel_bytes), the DTB, every firmware range
/// and the bitmap storage. Must run exactly once, after MmuInitFinal and
/// before any allocation. Panics on a layout it cannot represent.
void PmmInit(const PlatformInfo& info, u64 kernel_pa, u64 kernel_bytes);

PmmStats PmmGetStats();

/// Would freeing `count` frames at `pa` be accepted? No side effects.
PmmFreeCheck PmmCheckFree(u64 pa, u64 count);

/// Synthetic sparse layout (a range far above 4 GiB, a hole, unsorted and
/// touching ranges, reservations straddling a hole) driven through the
/// same allocator core on a private bitmap, then the live allocator's
/// verdicts for kernel/DTB/bitmap/hole frames. Prints the [pmm] selftest
/// lines; returns false on any mismatch.
bool PmmSelfTest(u64 kernel_pa, u64 dtb_pa);

} // namespace duetos::arch::aarch64::hw
