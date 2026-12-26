#pragma once

#include "util/types.h"

/*
 * kernel/diag/panic_wait.h
 *
 * "Wait for debugger" gate that the panic path consults before
 * its end. When the boot cmdline contains `panic_wait=gdb`, the
 * kernel emits a loud sentinel + INT3 first, so an attached GDB
 * stub (QEMU `-s` or the kernel's own KGDB) catches the panic
 * state interactively. After the GDB session continues, or with
 * no stub there, the panic ends as always: the wait for the
 * key on the panic screen, or a halt. The chipset watchdog stays
 * held, so the box does not reboot by itself.
 *
 * Cost of the feature when disabled: a single byte-load on the
 * panic path — irrelevant compared to the serial-dump work
 * that already happens before this gate.
 *
 * Used by: core/panic.cpp (Panic / PanicWithValue / recursive
 * panic short-circuit).
 */

// GAP: a kernel CPU exception (end of TrapDispatch) does not ask this gate -- revisit when that path gets the panic
// screen.

namespace duetos::diag
{

/// Parse the boot cmdline for `panic_wait=gdb` and latch the
/// flag. Called once during boot from the cmdline-consumer in
/// kernel/core/main.cpp (or boot_bringup.cpp), AFTER
/// FindBootCmdline has cached the pointer. Idempotent. Safe to
/// call before serial is initialised — only sets a bool, no
/// I/O.
void PanicWaitInitFromCmdline(const char* cmdline);

/// True iff the panic-wait gate is armed. Read by the panic
/// paths. Always false on a default boot. Branchlessly cheap.
bool PanicWaitArmed();

/// Wait-for-debugger entry. Emits a sentinel line to the panic-
/// mode serial console, executes INT3 once so an attached GDB
/// stub gets control, and returns when the debugger continues.
/// The kernel's own stub (DUETOS_GDB_SERVER) waits here for a
/// debugger to attach; without a stub this returns at once. The
/// caller then ends the panic.
///
/// Safe at any interrupt level. Idempotent —
/// recursive panic short-circuits via PanicInProgress already.
void PanicWaitForDebugger();

} // namespace duetos::diag
