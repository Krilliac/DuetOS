#pragma once

/*
 * DuetOS - user GS-base ceiling (x86_64).
 *
 * isr_common's CPL0 swapgs-recovery gate (exceptions.S) decides which GS
 * base is live from the sign of IA32_GS_BASE: bit 63 set means the kernel's
 * PerCpu pointer. That test is sound only while no user GS base can have
 * bit 63 set. Ring 3 cannot write the GS base itself (CR4.FSGSBASE is never
 * enabled, arch_prctl(ARCH_SET_GS) is refused), so every kernel writer of a
 * user GS base goes through this ceiling:
 *   - sched::SchedSetUserGsOverride refuses a kernel-half override;
 *   - the scheduler's context restore loads IA32_KERNEL_GS_BASE through
 *     ResolveResumeUserGsBase (a kernel-half value becomes 0);
 *   - the EnterUserMode* stubs (usermode.S) pass the GS base through
 *     SchedSanitizeEntryGsBase and keep an inline backstop clamp.
 *
 * Pure and constexpr: host-tested by tests/host/test_dp21_user_gs_base.cpp.
 */

#include "mm/uaccess_bounds.h"
#include "util/types.h"

namespace duetos::arch
{

/// First address of the non-canonical gap (hardware canonical limit, not the
/// mapping policy's kUserVaTopExclusive): a user GS base must be below.
inline constexpr u64 kUserGsBaseCeiling = mm::kUserCanonicalTopExclusive;

[[nodiscard]] constexpr bool UserGsBaseAllowed(u64 gs_base)
{
    return gs_base < kUserGsBaseCeiling;
}

/// The user GS base a resuming task's return-to-user swapgs will load:
/// the per-thread override if set, else the process-wide TEB base, else 0.
/// A value at or above the ceiling is replaced by 0 and `refused` is set.
[[nodiscard]] constexpr u64 ResolveResumeUserGsBase(u64 task_override, u64 process_gs_base, bool& refused)
{
    const u64 wanted = (task_override != 0) ? task_override : process_gs_base;
    refused = !UserGsBaseAllowed(wanted);
    return refused ? 0 : wanted;
}

} // namespace duetos::arch
