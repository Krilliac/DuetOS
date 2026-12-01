#pragma once

#include "util/types.h"

namespace duetos::mm
{

// Canonical low-half user address limit on x86_64.
inline constexpr u64 kCanonicalUserMax = 0x00007FFFFFFFFFFFULL;

// Strict 32-bit addressable limit for PE32 (CS=0x3B) compat-mode processes.
inline constexpr u64 kPe32UserMax = 0x00000000FFFFFFFFULL;

[[nodiscard]] constexpr u64 UserMaxAddressForMode(bool is_pe32)
{
    return is_pe32 ? kPe32UserMax : kCanonicalUserMax;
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
