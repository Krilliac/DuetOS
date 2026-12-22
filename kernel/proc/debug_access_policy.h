#pragma once

#include "util/types.h"

/*
 * DuetOS - cross-process debug access policy (pure).
 *
 * A debugger that can write another process's memory or register file
 * can run arbitrary code with that process's authority, so debug access
 * is an authority TRANSFER. It is allowed only when the transfer cannot
 * widen the caller (Linux ptrace_may_access cap_issubset, extended to
 * the DuetOS monotonic ceiling):
 *
 *   - the caller's effective set holds kCapDebug;
 *   - target effective  is a subset of caller effective;
 *   - target ceiling    is a subset of caller ceiling (bounds every
 *     lease the target could still acquire after this check).
 *
 * Callers re-evaluate this at every use of a foreign process/thread
 * handle, not only at open, because caps change after open.
 */

namespace duetos::core
{

inline constexpr bool CapBitsSubset(u64 inner, u64 outer)
{
    return (inner & ~outer) == 0;
}

// The subset rule on its own: the target holds no authority the caller lacks.
// A creator needs exactly this (no debug capability) to control its own child.
inline constexpr bool AuthorityWithin(u64 caller_effective, u64 caller_ceiling, u64 target_effective,
                                      u64 target_ceiling)
{
    return CapBitsSubset(target_effective, caller_effective) && CapBitsSubset(target_ceiling, caller_ceiling);
}

inline constexpr bool DebugAccessAllowed(u64 caller_effective, u64 caller_ceiling, u64 target_effective,
                                         u64 target_ceiling, u64 debug_bit)
{
    if (debug_bit == 0 || (caller_effective & debug_bit) == 0)
        return false;
    return AuthorityWithin(caller_effective, caller_ceiling, target_effective, target_ceiling);
}

} // namespace duetos::core
