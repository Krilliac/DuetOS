#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 panic: stop-the-world.
 *
 * core::Panic / core::PanicWithValue (hw/panic.cpp) on any CPU:
 *   1. mask DAIF and claim the panic (first CPU wins; a CPU that panics
 *      while another one already is just stops itself, a nested panic on
 *      the owning CPU prints one line and halts);
 *   2. print "[panic] <subsystem>: <message>" with the console in panic
 *      mode (no locks);
 *   3. send SGI kSgiPanicStop to every other online CPU; each one counts
 *      itself stopped in its SGI handler and parks (DAIF masked, WFE);
 *   4. wait up to kPanicStopTimeoutMs for them and print
 *      "[panic] CPU n stopping the other CPUs: SGI 2 sent to k CPU(s),
 *      j stopped" and "[panic] aarch64: all N CPUs halted" (or how many
 *      did not answer: a CPU spinning with IRQs masked cannot take an SGI
 *      - there is no pseudo-NMI in this tier);
 *   5. power off through PSCI when PanicSetPowerOff(true) was called
 *      (bootargs duetos.panic_test / duetos.panic_poweroff), else halt.
 *
 * Context: any (thread, IRQ, trap, early boot before the GIC: step 3 is
 * skipped then). No allocation, no locks.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kSgiPanicStop = 2;
inline constexpr u64 kPanicStopTimeoutMs = 200;

/// SGI kSgiPanicStop handler (installed on every CPU by smp.cpp).
void PanicStopSgiHandler(void* ctx, u32 intid);

/// The boot CPU has per-CPU state and the stop SGI installed: panics
/// from here on identify their CPU and stop the others.
void PanicMarkStopSgiReady();

/// Power the machine off at the end of a panic instead of halting.
void PanicSetPowerOff(bool power_off);

} // namespace duetos::arch::aarch64::hw
