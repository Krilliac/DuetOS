#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 pseudo-NMI (GICv3 priority masking).
 *
 * With a GICv3, IRQ masking goes through ICC_PMR_EL1 (hw.h): an
 * IrqSpinLock section runs with PMR = 0x80 and PSTATE.I clear, so an
 * interrupt configured at kGicNmiPriority (0x20, GicEnableNmi) is still
 * taken. Two SGIs are NMI class: kSgiPanicStop (panic.h), so the panic
 * stop reaches a CPU spinning with IRQs masked, and kSgiNmiTest, used by
 * the self-test below. The IRQ vector (traps.cpp) recognises an entry from
 * a PMR-masked context and returns without the preemption point. GICv2 has
 * no such mechanism: masking stays on PSTATE.I (DAIF fallback) and the
 * NMI-class SGIs run at the normal priority.
 *
 * Concurrency: counters are per-CPU relaxed atomics; the handler takes no
 * lock (it can interrupt any masked section, the console's included).
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kSgiNmiTest = 3;

/// SGI kSgiNmiTest handler (installed on every CPU by smp.cpp, NMI class).
void NmiTestSgiHandler(void* ctx, u32 intid);

/// traps.cpp: an IRQ exception was taken from a PMR-masked EL1 context
/// (i.e. it delivered an NMI-class interrupt).
void NmiNoteMaskedEntry();

/// GICv3: a pinned thread holds an IrqSpinLock for 30 ms (PMR masked,
/// PSTATE.I clear); it sends itself SGI kSgiNmiTest and CPU 0 sends
/// another. Both must be handled inside the section, with the PMR still
/// masked, while no timer tick is taken until the lock is released.
/// GICv2: prints the DAIF-fallback line. Prints the [nmi] line.
bool NmiSelfTest();

} // namespace duetos::arch::aarch64::hw
