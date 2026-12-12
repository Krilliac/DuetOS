#pragma once

#include "util/types.h"

namespace duetos::mm
{

// x86_64 user virtual-address limits. Every kernel copy of these limits must
// name one of the constants below; tools/test/test-user-va-ceiling-contract.py
// rejects a re-introduced literal copy.
//
// Hardware boundary: with 4-level paging the canonical low half ends at 2^47.
// Use these only for "is this in the user half at all" sanity checks (a
// mapping helper that would otherwise write a kernel-half PTE).
inline constexpr u64 kUserCanonicalTopExclusive = 0x0000800000000000ULL;
inline constexpr u64 kUserCanonicalMax = kUserCanonicalTopExclusive - 1;

// Policy boundary: the last canonical page is never mappable, as Linux keeps
// TASK_SIZE_MAX = 2^47 - PAGE_SIZE. An instruction ending exactly at 2^47
// (`syscall` at 0x7FFFFFFFFFFE, `int 0x80`, `int3`, a single-step trap) would
// leave a non-canonical return RIP, and `iretq` would raise #GP at CPL0 after
// swapgs -- a ring-3 kernel crash. Every user-supplied address that may become
// a mapping, an image range, or a user-copy target is bounded by these.
inline constexpr u64 kUserVaTopExclusive = kUserCanonicalTopExclusive - 0x1000ULL; // 0x00007FFFFFFFF000
inline constexpr u64 kUserVaMax = kUserVaTopExclusive - 1;                         // 0x00007FFFFFFFEFFF
inline constexpr u64 kUserVaLastPage = kUserVaTopExclusive - 0x1000ULL;            // 0x00007FFFFFFFE000

static_assert(kUserVaTopExclusive == 0x00007FFFFFFFF000ULL, "user VA ceiling must match Linux TASK_SIZE_MAX");

// Strict 32-bit addressable limit for PE32 (CS=0x3B) compat-mode processes.
inline constexpr u64 kPe32UserMax = 0x00000000FFFFFFFFULL;

// True when `rip` may be loaded by a 64-bit `iretq` to ring 3 without a #GP:
// bits 63..47 clear (the canonical low half). Every ring-3 return stub
// enforces the same predicate in assembly (`shr rax, 47; jnz`).
[[nodiscard]] constexpr bool IsCanonicalUserReturnRip(u64 rip)
{
    return (rip >> 47) == 0;
}

[[nodiscard]] constexpr u64 UserMaxAddressForMode(bool is_pe32)
{
    return is_pe32 ? kPe32UserMax : kUserVaMax;
}

[[nodiscard]] constexpr bool IsUserAddressRangeForLimit(u64 addr, u64 len, u64 user_max)
{
    if (len == 0)
    {
        return true; // zero-byte copy is trivially valid
    }
    if (addr > user_max)
    {
        return false;
    }
    if ((len - 1) > (user_max - addr))
    {
        return false;
    }
    return true;
}

[[nodiscard]] constexpr bool IsUserAddressRangeForMode(u64 addr, u64 len, bool is_pe32)
{
    return IsUserAddressRangeForLimit(addr, len, UserMaxAddressForMode(is_pe32));
}

} // namespace duetos::mm
