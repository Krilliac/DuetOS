#pragma once

#include "util/types.h"

/*
 * DuetOS — RFLAGS allow-list for user-supplied ring-3 register state.
 *
 * Every path that copies an RFLAGS value chosen by user code (or by an
 * operator) into a frame that iretq will load at CPL 0 keeps only the flags
 * user code may legitimately set: the arithmetic flags and DF. It then forces
 * reserved bit 1 and IF. Everything else is cleared: IOPL (port-I/O
 * privilege), NT (nested-task iret), TF (surprise single-step), RF, VM (iretq
 * into virtual-8086 is a #GP at best), AC (SMAP is defeated while AC=1 at
 * CPL 0) and ID. An allow-list, not a clear-list: a flag added to the
 * architecture later stays cleared until someone decides otherwise.
 *
 * Users: the Linux rt_sigreturn restore, SYS_THREAD_SET_CONTEXT
 * (kernel/syscall/syscall.cpp) and the debugger's register write
 * (kernel/debug/breakpoints.cpp).
 *
 * Pure and constexpr: host-tested by tests/host/test_user_rflags_w2p.cpp.
 */

namespace duetos::arch
{

/// CF PF AF ZF SF DF OF: the flags a ring-3 context may carry across.
inline constexpr u64 kUserRflagsAllowMask = 0x0CD5u;

/// Reserved bit 1 (always 1) + IF (a user frame never resumes with IRQs off).
inline constexpr u64 kUserRflagsForced = 0x0202u;

[[nodiscard]] constexpr u64 SanitizeUserRflags(u64 requested)
{
    return (requested & kUserRflagsAllowMask) | kUserRflagsForced;
}

} // namespace duetos::arch
