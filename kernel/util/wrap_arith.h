#pragma once

#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS — small arithmetic helpers whose unsigned wrap is the point.
 *
 * Each one is the smallest unit that wraps by design, so callers stay fully
 * covered by the integer sanitizer (x86_64-debug-san) and only the helper is
 * exempt (DUETOS_NO_SANITIZE_UWRAP: unsigned classes only, a no-op outside
 * the integer-sanitizer build).
 */

namespace duetos::util
{

/// True when the free-running counter `now` has reached or passed `deadline`,
/// correct across a 2^64 wrap as long as the two are less than 2^63 apart.
/// The deadline is normally `now_at_arm + timeout`, which itself may wrap.
DUETOS_NO_SANITIZE_UWRAP constexpr bool CounterReached(u64 now, u64 deadline)
{
    return static_cast<i64>(now - deadline) >= 0;
}

/// 0xFF when `bit` is 1, 0x00 when it is 0 (constant-time select mask).
DUETOS_NO_SANITIZE_UWRAP constexpr u8 MaskFromBit8(u8 bit)
{
    return static_cast<u8>(0u - bit);
}

/// All-ones when `bit` is 1, zero when it is 0 (constant-time select mask).
DUETOS_NO_SANITIZE_UWRAP constexpr u64 MaskFromBit64(u64 bit)
{
    return ~(bit - u64{1});
}

/// Two's-complement magnitude of a NEGATIVE signed value, as unsigned: the
/// only form of `0 - x` / `-x` that is also defined for INT_MIN.
DUETOS_NO_SANITIZE_UWRAP constexpr u32 NegatedMagnitude32(i32 negative_value)
{
    return 0u - static_cast<u32>(negative_value);
}

DUETOS_NO_SANITIZE_UWRAP constexpr u64 NegatedMagnitude64(i64 negative_value)
{
    return 0ull - static_cast<u64>(negative_value);
}

/// `v << n` for u32 where bits shifted out of the top are discarded by design
/// (bit buffers, packed two's-complement fields). `n` must be below 32.
DUETOS_NO_SANITIZE_UWRAP constexpr u32 ShlWrap32(u32 v, u32 n)
{
    return v << n;
}

/// `a - b` for u32 values that wrap mod 2^32 (sequence/timestamp compares).
DUETOS_NO_SANITIZE_UWRAP constexpr u32 WrapSub32(u32 a, u32 b)
{
    return a - b;
}

/// `a - b` for u64 values that wrap mod 2^64 (sequence compares).
DUETOS_NO_SANITIZE_UWRAP constexpr u64 WrapSub64(u64 a, u64 b)
{
    return a - b;
}

} // namespace duetos::util
