#pragma once

#include "util/types.h"

/*
 * DuetOS -- soft-float runtime (IEEE 754 binary64), integer code only.
 *
 * The kernel is built with -mgeneral-regs-only and the scheduler does not save
 * vector state for kernel code, so `double` cannot be used. The JavaScript
 * engine needs binary64: ECMA-262 defines every Number as one.
 *
 * Unlike Sf32 (util/soft_float.h, made for shaders) this is a full binary64:
 *   - subnormals, signed zeros and infinities; every NaN result is the one
 *     canonical quiet NaN; no exception flags
 *   - Add, Sub, Mul, Div, Rem, Sqrt, the integer conversions and
 *     Sf64FromDecimal round correctly, to nearest even. Rem is fmod: exact,
 *     with the sign of the dividend
 *   - Exp, Log*, Pow, Cbrt, Sin, Cos, Tan compute with about 110 bits and round
 *     once, so the error is below 0.501 units in the last place
 *   - decimal output is exact: the shortest text that reads back as the same
 *     number, or a given count of correctly rounded digits
 *
 * No heap, no global state, no floating point registers: any context. The
 * longest calls (decimal text of a value that needs exact big-number work) take
 * a few microseconds and about 2 KiB of stack.
 */

namespace duetos::core
{

/// Bit pattern of a binary64: sign 63, exponent 62..52 (bias 1023), fraction.
struct Sf64
{
    u64 bits;
};

inline constexpr Sf64 kSf64Zero{0};
inline constexpr Sf64 kSf64NegZero{0x8000000000000000ULL};
inline constexpr Sf64 kSf64Inf{0x7FF0000000000000ULL};
inline constexpr Sf64 kSf64NaN{0x7FF8000000000000ULL};

constexpr bool Sf64IsNaN(Sf64 x)
{
    return (x.bits & 0x7FFFFFFFFFFFFFFFULL) > 0x7FF0000000000000ULL;
}
constexpr bool Sf64IsInf(Sf64 x)
{
    return (x.bits & 0x7FFFFFFFFFFFFFFFULL) == 0x7FF0000000000000ULL;
}
constexpr bool Sf64IsFinite(Sf64 x)
{
    return (x.bits & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL;
}
constexpr bool Sf64IsZero(Sf64 x)
{
    return (x.bits & 0x7FFFFFFFFFFFFFFFULL) == 0;
}
/// The sign bit; also set for -0.
constexpr bool Sf64IsNegative(Sf64 x)
{
    return (x.bits >> 63) != 0;
}
constexpr Sf64 Sf64Neg(Sf64 x)
{
    return Sf64{x.bits ^ 0x8000000000000000ULL};
}
constexpr Sf64 Sf64Abs(Sf64 x)
{
    return Sf64{x.bits & 0x7FFFFFFFFFFFFFFFULL};
}

Sf64 Sf64Add(Sf64 a, Sf64 b);
Sf64 Sf64Sub(Sf64 a, Sf64 b);
Sf64 Sf64Mul(Sf64 a, Sf64 b);
Sf64 Sf64Div(Sf64 a, Sf64 b);
Sf64 Sf64Rem(Sf64 a, Sf64 b);
Sf64 Sf64Sqrt(Sf64 x);

/// Ordered comparisons: false when either side is NaN; -0 equals +0.
bool Sf64Equal(Sf64 a, Sf64 b);
bool Sf64LessThan(Sf64 a, Sf64 b);

Sf64 Sf64Trunc(Sf64 x);
Sf64 Sf64Floor(Sf64 x);
Sf64 Sf64Ceil(Sf64 x);
/// Nearest integer, halves towards +infinity (ECMA-262 Math.round); -0 is kept.
Sf64 Sf64RoundHalfUp(Sf64 x);
bool Sf64IsIntegral(Sf64 x);

Sf64 Sf64FromI64(i64 v);
Sf64 Sf64FromU64(u64 v);
/// Truncates. NaN gives 0; values outside i64 give the nearest end of its range.
i64 Sf64ToI64(Sf64 x);
/// ECMA-262 ToUint32: truncates, then takes the value modulo 2^32.
u32 Sf64ToU32Wrap(Sf64 x);

Sf64 Sf64Exp(Sf64 x);
Sf64 Sf64Log(Sf64 x);
Sf64 Sf64Log2(Sf64 x);
Sf64 Sf64Log10(Sf64 x);
/// ECMA-262 Number::exponentiate, so 1 ** Infinity is NaN (C's pow gives 1).
Sf64 Sf64Pow(Sf64 x, Sf64 y);
Sf64 Sf64Cbrt(Sf64 x);
Sf64 Sf64Sin(Sf64 x);
Sf64 Sf64Cos(Sf64 x);
Sf64 Sf64Tan(Sf64 x);

/// `digits` holds decimal digits and at most one '.', nothing else. Returns
/// digits * 10^exp10, correctly rounded for a text of any length.
Sf64 Sf64FromDecimal(const char* digits, u32 len, i64 exp10);

/// Most digits Sf64ShortestDigits writes.
inline constexpr u32 kSf64ShortestMax = 17;

/// The shortest decimal that reads back as `x`, and the closest one of that
/// length. `x` must be finite and above zero. Writes the digits without leading
/// or trailing zeros and returns their count; the value is
/// 0.DIGITS * 10^point.
u32 Sf64ShortestDigits(Sf64 x, char (&out)[kSf64ShortestMax], i32& point);

/// Correctly rounded digits of a finite `x` above zero; a tie goes up. With
/// `afterPoint` the last digit has weight 10^-count, otherwise `count` digits
/// are written. Returns the number of digits (0: the value rounds to zero), or
/// `cap` + 1 when they do not fit. The value is 0.DIGITS * 10^point.
u32 Sf64RoundedDigits(Sf64 x, bool afterPoint, u32 count, char* out, u32 cap, i32& point);

/// Boot self-test: fixed vectors for the arithmetic and both text directions.
/// Panics on a mismatch, prints `[util/soft_double] self-test PASS` otherwise.
void Sf64SelfTest();

} // namespace duetos::core
