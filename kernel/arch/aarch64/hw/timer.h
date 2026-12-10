#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 periodic tick on the ARM generic timer.
 *
 * Drives the portable `Arm64GenericTimer` contract (kernel/arch/aarch64/
 * timer_arm64.h) with real system-register ops. The ops are backed by the
 * EL1 *virtual* timer (CNTV_*, PPI 11 / INTID 27 on QEMU virt) rather than
 * the physical one: CNTV is always accessible from EL1, including under a
 * hypervisor (KVM) that keeps CNTHCTL_EL2.EL1PCEN clear. boot.S zeroes
 * CNTVOFF_EL2 when it owns EL2, so virtual == physical count there.
 *
 * Every CPU re-arms its own (banked) CNTV deadline from its tick IRQ; the
 * global tick count is advanced by CPU 0 only and read with a relaxed
 * atomic load (u64, single-copy atomic on AArch64).
 */

namespace duetos::arch::aarch64::hw
{

/// Program a `hz` periodic tick on `intid` (from the DTB timer node) and
/// enable it at the GIC. Returns false if CNTFRQ_EL0 is 0 or the GIC
/// refused the INTID. IRQs are left masked; the caller unmasks.
bool TimerInit(u32 intid, u32 hz);

/// Enable the tick PPI at this CPU's GIC interface and arm this CPU's
/// CNTV timer (secondaries, after GicInitThisCpu). IRQs stay masked.
bool TimerStartThisCpu();

/// Called from every CPU's tick IRQ after the re-arm (IRQ context).
void TimerSetTickHook(void (*hook)());

u64 TimerFrequencyHz();
u64 TimerTicks();
u64 TimerNowNs();

} // namespace duetos::arch::aarch64::hw
