#pragma once

#include "util/types.h"

/*
 * DuetOS — fullscreen panic UI ("Blue Screen of Death").
 *
 * Called from `Panic()` / `PanicWithValue()` (kernel/core/panic.cpp)
 * AFTER the serial / minidump dump is complete, BEFORE the final
 * `arch::Halt()`. Replaces what was previously "halt forever with
 * no on-screen signal" with a fullscreen panel that shows:
 *
 *   - Title strip ("DUETOS — A FATAL ERROR OCCURRED")
 *   - Subsystem + message + optional value
 *   - Faulting RIP, symbolised via util::ResolveAddress
 *   - Selected register snapshot (RSP, RBP)
 *   - Tail of the kernel log ring (last ~20 entries) via
 *     `klog::DumpLogRingTo` with a buffered sink
 *   - Footer "PRESS ANY KEY TO REBOOT", and whether the chipset
 *     watchdog reboots the machine by itself or panic_wait=gdb
 *     stops for a debugger first
 *
 * On any key from the PS/2 controller that is pressed once the
 * screen has been up for two seconds (panic_key.h), issues an
 * 8042 reset (write 0xFE to port 0x64). The classic x86 reset trick — works
 * on every host platform the framebuffer console works on,
 * needs no ACPI dependency.
 *
 * Constraints:
 *   - Must NOT acquire compositor / scheduler / heap locks.
 *     `Panic()` may be called with those held. The BSOD writes
 *     directly to the framebuffer via Framebuffer* primitives,
 *     which are documented as panic-safe (no internal locking,
 *     no allocation).
 *   - Must NOT allocate from the heap. All buffers are static
 *     globals or stack-local.
 *   - Must NOT depend on IRQs. The PS/2 poll uses 8042 status-
 *     port polling, not the normal IRQ-driven keyboard reader.
 *   - Must tolerate an absent framebuffer. If
 *     `FramebufferAvailable()` returns false (boot before video
 *     init, or unusual UEFI handoff), the function returns
 *     immediately and the caller falls through to `arch::Halt()`
 *     as before.
 *
 * Studied ToaruOS for prior art on fullscreen-panic UIs — no
 * direct equivalent there; the panel layout below is original
 * DuetOS work.
 *
 * Context: kernel. Called only from the panic path. Painting
 * returns, so that the panic path can still end a smoke run, hand
 * over to a debugger or start the chipset watchdog's countdown.
 * The wait for the key is a call of its own, made last: it never
 * returns when there is a screen.
 */

namespace duetos::diag
{

/// Render the BSOD, with interrupts off, and return. `subsystem` and
/// `message` are the same strings passed to `Panic()`; `rip` is
/// the address the diagnostic dump used (typically the panic
/// site's return address). If `has_value` is true, `value` is
/// shown alongside the message (matching `PanicWithValue`).
void BsodRender(const char* subsystem, const char* message, duetos::u64 rip, duetos::u64 rsp, duetos::u64 rbp,
                duetos::u64 value, bool has_value);

/// Poll the 8042 until a key is pressed, then reset the machine. The last
/// step of a panic. Returns only when there is no framebuffer.
void BsodWaitForKey();

} // namespace duetos::diag
