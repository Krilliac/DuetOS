#pragma once

#include "util/types.h"
#include "mm/frame_allocator.h"

/*
 * DuetOS — kernel direct-map helpers.
 *
 * Until a managed page-table API exists, the kernel relies on the static
 * higher-half mapping installed by boot.S: the first 1 GiB of physical RAM
 * is aliased at KERNEL_VIRTUAL_BASE (0xFFFFFFFF80000000). These helpers
 * convert between physical and virtual addresses inside that window.
 *
 * Constraints (v0):
 *   - Only valid for physical addresses in [0, 1 GiB).
 *   - Only valid for virtual addresses in [KERNEL_VIRTUAL_BASE, +1 GiB).
 *   - Out-of-range inputs trigger a kernel panic — callers that need to map
 *     arbitrary physical pages must wait for the page-table API.
 *
 * Context: kernel. Safe at any IRQ level — purely arithmetic.
 */

namespace duetos::mm
{

inline constexpr u64 kKernelVirtualBase = 0xFFFFFFFF80000000ULL;
inline constexpr u64 kDirectMapBytes = 1ULL * 1024 * 1024 * 1024; // 1 GiB

/// Register the physical KASLR slide applied by the direct UEFI loader
/// to the linked higher-half kernel range `[linked_start_phys, linked_end_phys)`.
/// When `phys_slide != 0`, `VirtToPhys` translates higher-half VAs inside
/// `[kKernelVirtualBase + linked_start_phys, kKernelVirtualBase + linked_end_phys)`
/// to `(va - kKernelVirtualBase) + phys_slide` so DMA staging buffers in
/// `.bss`/`.data` resolve to their true physical RAM frames.
/// Passing `phys_slide == 0` clears the slide (legacy Multiboot2/GRUB path).
/// Invalid or out-of-direct-map ranges are rejected without mutating state.
void SetKernelPhysSlide(PhysAddr linked_start_phys, PhysAddr linked_end_phys, u64 phys_slide);

/// Non-panicking translation of a kernel virtual address inside the direct map
/// (including any active UEFI KASLR physical slide). Returns false if `virt` is
/// outside `[kKernelVirtualBase, kKernelVirtualBase + kDirectMapBytes)`, if
/// `out_phys == nullptr`, or if the slid physical address exceeds `kDirectMapBytes`.
bool TryVirtToPhys(uptr virt, PhysAddr* out_phys);

/// Translate a physical address inside the 1 GiB direct map to its kernel
/// virtual alias. Panics if `phys >= 1 GiB`.
void* PhysToVirt(PhysAddr phys);

/// Translate a kernel virtual address inside the direct map back to its
/// physical address (accounting for any active UEFI KASLR physical slide on
/// the linked kernel image window). Panics if the input is outside the
/// direct-map window; returns 0 if a slid translation overflows `kDirectMapBytes`.
PhysAddr VirtToPhys(const void* virt);

} // namespace duetos::mm
