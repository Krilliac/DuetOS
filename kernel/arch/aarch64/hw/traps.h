#pragma once

#include "arch/aarch64/exc_dispatch.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 exception handlers (C++ side of exceptions.S).
 *
 * exceptions.S saves an `Arm64TrapFrame` (exc_dispatch.h, 288 bytes) and
 * calls the extern "C" entry points defined in traps.cpp:
 *   EL1 sync  -> decode ESR_EL1, print ESR/FAR/ELR/SPSR + class name;
 *                an armed boot self-check fault is resumed at ELR+4,
 *                anything else panics with a register dump
 *   EL1 IRQ   -> GicHandlePendingIrqs()
 *   EL0 sync  -> UserSyncException (user.cpp): SVC dispatch, or kill the
 *                process on any fault
 *   EL0 IRQ   -> GicHandlePendingIrqs() + preemption check
 *   FIQ / SError / SP0 / AArch32 vectors -> print + panic
 *
 * Context: exception context, IRQs masked by hardware on entry. No
 * allocation; console output only.
 */

namespace duetos::arch::aarch64::hw
{

/// Boot self-check of the vector table: executes a BRK #0xD0E7, a load
/// from `unmapped_va` and a store to `readonly_va` (a read-only mapping),
/// each of which must trap, print its syndrome, and resume. The BRK also
/// checks that TPIDRRO_EL0 (the EL1 sync entry's scratch, EL0-readable)
/// reads back 0 afterwards. Returns true
/// if all three traps were observed and TPIDRRO_EL0 was cleared.
bool TrapSelfTest(u64 unmapped_va, u64 readonly_va);

/// Print ESR/FAR/ELR/SPSR, the exception class and (for aborts) the
/// decoded fault status of `frame`.
void TrapPrintSyndrome(const char* origin, const Arm64TrapFrame* frame);

/// Synchronous exceptions taken at EL1 so far (including expected ones).
u64 TrapSyncCount();

} // namespace duetos::arch::aarch64::hw
