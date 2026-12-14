#pragma once

#include "util/types.h"

/*
 * DuetOS — RFLAGS allow-list for user-supplied ring-3 register state.
 *
 * Every path that copies an RFLAGS value chosen by user code (or by an
 * operator) into a frame that iretq will load at CPL 0 keeps only the flags
 * user code may legitimately carry: the arithmetic flags, DF and RF. It then
 * forces reserved bit 1 and IF. Everything else is cleared: IOPL (port-I/O
 * privilege), NT (nested-task iret), TF (surprise single-step), VM (iretq
 * into virtual-8086 is a #GP at best), AC and ID. Dropping AC is policy: the
 * kernel entry path executes clac, so a user AC never reaches CPL 0 code, but
 * nothing in DuetOS's user ABI wants alignment-check faults switched on from
 * a restored context. RF is kept, as Linux's FIX_EFLAGS keeps it: it only
 * suppresses an instruction breakpoint for one instruction, and the debugger
 * relies on it to resume past an execute breakpoint without re-firing it.
 * An allow-list, not a clear-list: a flag added to the architecture later
 * stays cleared until someone decides otherwise.
 *
 * Users: the Linux rt_sigreturn restore, SYS_THREAD_SET_CONTEXT
 * (kernel/syscall/syscall.cpp) and the debugger's register write
 * (kernel/debug/breakpoints.cpp).
 *
 * Pure and constexpr: host-tested by tests/host/test_user_rflags_w2p.cpp.
 */

namespace duetos::arch
{

/// Resume flag: suppresses instruction-breakpoint matches for one instruction.
inline constexpr u64 kRflagsRf = 1ULL << 16;

/// CF PF AF ZF SF DF OF + RF: the flags a ring-3 context may carry across.
inline constexpr u64 kUserRflagsAllowMask = 0x0CD5u | kRflagsRf;

/// Reserved bit 1 (always 1) + IF (a user frame never resumes with IRQs off).
inline constexpr u64 kUserRflagsForced = 0x0202u;

[[nodiscard]] constexpr u64 SanitizeUserRflags(u64 requested)
{
    return (requested & kUserRflagsAllowMask) | kUserRflagsForced;
}

} // namespace duetos::arch
