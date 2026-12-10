#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 SMP bring-up (PSCI CPU_ON) and cross-CPU self-test.
 *
 * SmpBootSecondaries starts every CPU listed under /cpus (except the boot
 * CPU) through PSCI CPU_ON at hw/secondary.S, one at a time:
 *   - CpuLocal slot (percpu.h), 16 KiB stack from the PMM (it becomes the
 *     CPU's idle-thread stack), SecondaryBootBlock (one frame, cleaned to
 *     PoC because the CPU reads it with the MMU off);
 *   - the CPU drops to EL1, turns the MMU on with the early identity map
 *     (TTBR0) + the final kernel tables (TTBR1), jumps high, retires the
 *     identity map, brings up its GIC CPU interface / redistributor, its
 *     generic timer and the reschedule SGI, then enters its idle loop;
 *   - the boot CPU waits (bounded) for CpuLocal::online, then frees the
 *     boot block.
 * The reschedule SGI (kSgiReschedule) is installed as the scheduler's
 * remote kick.
 *
 * Context: boot CPU, thread context (sched running), IRQs enabled. Not
 * reentrant; call once.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kSgiReschedule = 1; // kSgiPanicStop (panic.h) = 2, kSgiNmiTest (nmi.h) = 3

/// Layout fixed by hw/secondary.S.
struct SecondaryBootBlock
{
    u64 mair;
    u64 tcr; // EPD0 clear: the identity map is walked until SecondaryMainC
    u64 ttbr0_identity_pa;
    u64 ttbr1_pa;
    u64 sctlr;
    u64 stack_top;
    u64 cpu_local;
    u64 entry;
    u64 vbar;
};
static_assert(sizeof(SecondaryBootBlock) == 0x48, "SecondaryBootBlock must match secondary.S");

/// Returns the number of CPUs online afterwards (>= 1). Prints one line
/// per CPU and the [smp] summary.
u32 SmpBootSecondaries(const PlatformInfo& info);

/// Install the reschedule and panic-stop SGI handlers on the calling CPU (boot CPU; the
/// secondaries do it in their entry path).
bool SmpInstallReschedSgi();

/// Cross-CPU self-test: one thread per online CPU hammering one
/// IrqSpinLock-protected counter (the total must be exact), plus the
/// reschedule-IPI counters. Prints the [smp] line.
bool SmpSelfTest();

} // namespace duetos::arch::aarch64::hw
