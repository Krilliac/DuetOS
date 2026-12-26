#pragma once

#include "util/types.h"
#include "mm/frame_allocator.h"
#include "mm/high_map.h"

/*
 * DuetOS — kernel direct-map helpers.
 *
 * Two kernel maps of physical memory:
 *   - low:  [0, 1 GiB) at KERNEL_VIRTUAL_BASE (0xFFFFFFFF80000000), installed
 *           by boot.S. Holds the kernel image, heap, stacks, page tables and
 *           everything a device may write to.
 *   - high: RAM above 1 GiB at kHighMapBase + phys, built by
 *           PagingMapHighMemory (mm/high_map.h). Holds user pages and caches.
 *
 * Constraints:
 *   - PhysToVirt accepts any address in the low map and any RAM in the high
 *     map. Holes and device memory above 1 GiB panic; use MapMmio for those.
 *   - VirtToPhys accepts addresses inside either map and panics otherwise.
 *
 * Context: kernel. Safe at any IRQ level — purely arithmetic.
 */

namespace duetos::mm
{

inline constexpr u64 kKernelVirtualBase = 0xFFFFFFFF80000000ULL;
inline constexpr u64 kDirectMapBytes = 1ULL * 1024 * 1024 * 1024; // 1 GiB
static_assert(kDirectMapBytes == kHighMapFirstPhys, "the high map starts where the low map ends");

/// Register the physical KASLR slide applied by the direct UEFI loader
/// to the linked higher-half kernel range `[linked_start_phys, linked_end_phys)`.
/// When `phys_slide != 0`, `VirtToPhys` translates higher-half VAs inside
/// `[kKernelVirtualBase + linked_start_phys, kKernelVirtualBase + linked_end_phys)`
/// to `(va - kKernelVirtualBase) + phys_slide` so DMA staging buffers in
/// `.bss`/`.data` resolve to their true physical RAM frames.
/// Passing `phys_slide == 0` clears the slide (legacy Multiboot2/GRUB path).
/// Invalid or out-of-direct-map ranges are rejected without mutating state.
void SetKernelPhysSlide(PhysAddr linked_start_phys, PhysAddr linked_end_phys, u64 phys_slide);

/// Make the high map known to PhysToVirt / VirtToPhys. Call once, during
/// single-CPU boot, after the page tables that map `runs` are live.
void PublishHighPhysMap(const HighMapRuns& runs);

/// Non-panicking translation of a kernel virtual address inside the low map
/// (including any active UEFI KASLR physical slide). Returns false if `virt` is
/// outside `[kKernelVirtualBase, kKernelVirtualBase + kDirectMapBytes)`, if
/// `out_phys == nullptr`, or if the slid physical address exceeds `kDirectMapBytes`.
/// Drivers use it to ask whether a buffer may go to a device as it is, so it
/// refuses the high map: a 32-bit device cannot reach memory above 4 GiB.
bool TryVirtToPhys(uptr virt, PhysAddr* out_phys);

/// Translate a physical address to its kernel virtual alias. Panics if `phys`
/// is above 1 GiB and not RAM in the high map.
void* PhysToVirt(PhysAddr phys);

/// Translate a kernel virtual address inside either map back to its physical
/// address (accounting for any active UEFI KASLR physical slide on the linked
/// kernel image window). Panics if the input is in neither map; returns 0 if a
/// slid translation overflows `kDirectMapBytes`.
PhysAddr VirtToPhys(const void* virt);

} // namespace duetos::mm
