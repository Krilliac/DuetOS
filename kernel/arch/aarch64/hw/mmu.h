#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 final kernel translation tables.
 *
 * Replaces boot.S's early tables (identity + 2 MiB-block kernel window +
 * 1 GiB direct-map blocks) with exact 4 KiB-granule tables built through
 * the portable `Arm64MmuMapper` (kernel/arch/aarch64/mmu_arm64.h):
 *
 *   TTBR1  kKernelVBase + off   kernel image, 4 KiB pages, W^X:
 *                               .text RX, .rodata R, .data/.bss/stack RW XN
 *          kPhysMapBase + PA    every DTB /memory range, normal WB, RW XN
 *                               (2 MiB blocks where aligned, else 4 KiB);
 *                               the alias of the kernel's .text/.rodata
 *                               is RO XN (no writable view of code)
 *          kPhysMapBase + PA    UART, GIC, virtio-mmio, PCIe ECAM and the first
 *                               2 MiB of the PCIe 32-bit MMIO window,
 *                               device-nGnRnE, RW XN
 *   TTBR0  disabled (TCR_EL1.EPD0 = 1) - the identity map is dropped; EL0
 *          address spaces will re-enable it per process.
 *
 * Ownership: one static mapper (BSS, 256 KiB table pool) owned by this
 * module. Boot CPU only, IRQs masked during the switch.
 */

namespace duetos::arch::aarch64::hw
{

struct MmuSummary
{
    u64 ttbr1_pa;
    u32 table_pages_used;
    u64 kernel_pages_rx;
    u64 kernel_pages_ro;
    u64 kernel_pages_rw;
    u64 direct_map_bytes;
    u64 kernel_alias_ro_bytes; // direct-map alias of .text/.rodata mapped RO XN
};

/// Build the final tables and switch TTBR1 to them (break-before-make via
/// the identity alias), then disable TTBR0 walks. Panics if any mapping
/// fails or the post-build software walk disagrees with the intent.
MmuSummary MmuInitFinal(const PlatformInfo& info, u64 kernel_pa);

/// TTBR0_EL1 value for threads without an EL0 address space: the mapper's
/// empty TTBR0 root with ASID 0 (every low-VA access faults at level 0).
u64 MmuKernelTtbr0();

/// On the calling CPU: TTBR0 = MmuKernelTtbr0(), TCR_EL1.EPD0 = 0, so
/// per-process TTBR0 roots (user.cpp) are walked. The boot CPU calls it
/// before SMP bring-up; secondaries inherit the TCR value.
void MmuEnableTtbr0Walks();

/// Runtime 4 KiB TTBR1 mapping of `pa` at `va` (normal WB, inner
/// shareable, EL1 RW, XN) for the kernel-stack area (kstack.cpp). Table
/// pages come from the static mapper pool. Serialised by an internal
/// IrqSpinLock; callable from any CPU in thread or IRQ context after
/// MmuInitFinal. The new entry is published with DSB ISHST + ISB (an
/// invalid entry is never cached, so no TLBI is needed). False on a pool
/// exhaustion or an already-mapped VA.
bool MmuMapKernelPage(u64 va, u64 pa);

/// Remove a MmuMapKernelPage mapping and invalidate it on every CPU
/// (TLBI VAAE1IS + DSB ISH). Returns the PA it mapped, 0 if none.
u64 MmuUnmapKernelPage(u64 va);

/// Table pages still free in the static mapper pool.
u32 MmuFreeTablePages();

} // namespace duetos::arch::aarch64::hw
