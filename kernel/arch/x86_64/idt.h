#pragma once

#include "util/types.h"

/*
 * DuetOS x86_64 Interrupt Descriptor Table.
 *
 * A single 256-entry IDT shared by all CPUs. Each AP loads its own
 * IDTR pointing at the same global table during bring-up via
 * `IdtLoadForCurrent` (see below). Vectors 0..31 are wired to the
 * CPU-exception stubs in exceptions.S; later vectors are filled in
 * by the IRQ layer as drivers register handlers.
 *
 * Context: kernel, called exactly once during early bring-up, after
 * GdtInit().
 */

namespace duetos::arch
{

/// Install the IDT and load it with lidt. Depends on `kKernelCodeSelector`
/// from gdt.h already being the active CS. BSP-only: builds the global
/// gate table once, then loads this CPU's IDTR.
void IdtInit();

/// Load THIS CPU's IDTR with the already-built global IDT. IDTR is a
/// per-CPU register but the table is shared, so each AP calls this
/// during bring-up (after its GDT load, before enabling interrupts).
/// Without it an AP has no valid IDT and the first interrupt triple-
/// faults. No-op-safe only after IdtInit() has run on the BSP.
void IdtLoadForCurrent();

/// Late-bound gate install for vectors that don't have a matching slot in
/// `isr_stub_table` (e.g. the LAPIC spurious vector at 0xFF). The handler
/// must be a real ISR stub: it has to push a fake error code + vector, set
/// up a TrapFrame, and tail into `isr_common`. Type is fixed to a DPL=0
/// interrupt gate.
void IdtSetGate(u8 vector, u64 handler);

/// The native/Win32 `int 0x80` syscall gate: the only vector user code may
/// raise with `int N`.
inline constexpr u8 kIdtUserSyscallVector = 0x80;

/// User-gate allowlist. True only for vectors that are part of the
/// user-kernel ABI, i.e. may carry a DPL=3 gate. Today that is exactly
/// 0x80. Vector 0x2E (the legacy NT `int 0x2E` gate) is deliberately NOT
/// on the list: it is also the remapped legacy IRQ14 vector (32 + 14), so a
/// DPL=3 gate there would let user code fake a device interrupt. It stays a
/// DPL=0 gate; user `int 0x2E` takes #GP and the ring-3 fault path (see
/// wiki/reference/Design-Decisions.md "IDT vector 0x2E stays DPL0"). Pure;
/// safe in any context.
[[nodiscard]] inline constexpr bool IdtVectorIsUserAbiGate(u8 vector) noexcept
{
    return vector == kIdtUserSyscallVector;
}

/// Same as IdtSetGate, but installs a DPL=3 interrupt gate — which is what
/// makes `int N` legal from ring 3. Used by the syscall gate at vector
/// 0x80. A DPL=0 gate on a user-reachable vector would #GP(vector) on every
/// `int` from ring 3, which is the correct posture for vectors the user
/// has no business touching. Panics (KASSERT) unless
/// `IdtVectorIsUserAbiGate(vector)`: widening the user ABI means editing
/// that allowlist, not calling this with a new vector.
void IdtSetUserGate(u8 vector, u64 handler);

/// Patch an existing gate's IST field so the CPU switches to the
/// indexed IST stack before entering the handler. `ist` is 1..7
/// (0 would disable IST for that gate). Call AFTER IdtInit AND
/// AFTER TssInit — the IST entry in the TSS must hold a valid
/// stack pointer before the first delivery on `vector` or the CPU
/// faults on the empty-stack dereference.
void IdtSetIst(u8 vector, u8 ist);

/// FNV-1a hash over every byte of the 256-entry IDT. Used by the
/// runtime invariant checker to detect any silent modification
/// of the descriptor table (rootkit-style handler swap, data-
/// corruption bug, etc.) after baseline. Called from a stable
/// point AFTER all IDT mutations — typically from
/// `RuntimeCheckerInit`.
u64 IdtHash();

/// Raw byte base of the 4096-byte IDT table. The runtime-checker
/// Heal path uses this to snapshot + restore the table verbatim
/// when a hijack is detected. Not exposed to general callers —
/// direct access bypasses IdtSetGate's validation.
u8* IdtRawBase();

} // namespace duetos::arch
