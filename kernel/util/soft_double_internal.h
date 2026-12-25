#pragma once

#include "util/compiler.h"
#include "util/soft_double.h"

/*
 * Shared by soft_double.cpp (arithmetic, elementary functions) and
 * soft_double_text.cpp (decimal text). Not for other users.
 */

namespace duetos::core::sf64
{

inline constexpr u64 kFracMask = 0x000FFFFFFFFFFFFFULL;
inline constexpr u64 kHidden = 0x0010000000000000ULL;

struct U128
{
    u64 hi;
    u64 lo;
};

inline U128 Mul64(u64 a, u64 b)
{
#if defined(__SIZEOF_INT128__)
    __extension__ typedef unsigned __int128 Wide;
    const Wide p = static_cast<Wide>(a) * b;
    return {static_cast<u64>(p >> 64), static_cast<u64>(p)};
#else
    const u64 al = a & 0xFFFFFFFFu, ah = a >> 32, bl = b & 0xFFFFFFFFu, bh = b >> 32;
    const u64 ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    const u64 mid = (ll >> 32) + (lh & 0xFFFFFFFFu) + (hl & 0xFFFFFFFFu);
    return {hh + (lh >> 32) + (hl >> 32) + (mid >> 32), (mid << 32) | (ll & 0xFFFFFFFFu)};
#endif
}

DUETOS_NO_SANITIZE_UWRAP constexpr U128 Add128(U128 a, U128 b)
{
    const u64 lo = a.lo + b.lo;
    return {a.hi + b.hi + (lo < a.lo ? 1u : 0u), lo};
}
DUETOS_NO_SANITIZE_UWRAP constexpr U128 Sub128(U128 a, U128 b)
{
    return {a.hi - b.hi - (a.lo < b.lo ? 1u : 0u), a.lo - b.lo};
}
constexpr bool Less128(U128 a, U128 b)
{
    return a.hi != b.hi ? a.hi < b.hi : a.lo < b.lo;
}
DUETOS_NO_SANITIZE_UWRAP constexpr U128 Shl128(U128 a, u32 n)
{
    if (n == 0)
        return a;
    if (n >= 128)
        return {0, 0};
    if (n >= 64)
        return {a.lo << (n - 64), 0};
    return {(a.hi << n) | (a.lo >> (64 - n)), a.lo << n};
}
DUETOS_NO_SANITIZE_UWRAP constexpr U128 Shr128(U128 a, u32 n)
{
    if (n == 0)
        return a;
    if (n >= 128)
        return {0, 0};
    if (n >= 64)
        return {0, a.hi >> (n - 64)};
    return {a.hi >> n, (a.lo >> n) | (a.hi << (64 - n))};
}
/// a / d for a small divisor (d < 2^32), rounded down.
DUETOS_NO_SANITIZE_UWRAP constexpr U128 DivSmall128(U128 a, u32 d)
{
    const u64 q3 = a.hi / d;
    u64 rem = a.hi % d;
    rem = (rem << 32) | (a.lo >> 32);
    const u64 q1 = rem / d;
    rem = ((rem % d) << 32) | (a.lo & 0xFFFFFFFFu);
    return {q3, (q1 << 32) + rem / d};
}
/// Upper half of the 256-bit product, at most 2 too small.
DUETOS_NO_SANITIZE_UWRAP inline U128 MulHi128(U128 a, U128 b)
{
    const U128 hh = Mul64(a.hi, b.hi);
    const U128 hl = Mul64(a.hi, b.lo);
    const U128 lh = Mul64(a.lo, b.hi);
    const u64 mid = hl.lo + lh.lo;
    return Add128(hh, Add128({0, hl.hi}, {0, lh.hi + (mid < hl.lo ? 1u : 0u)}));
}

/// Bit length minus one; `v` must not be 0.
constexpr u32 TopBit(u64 v)
{
    return 63u - static_cast<u32>(__builtin_clzll(v));
}

/// A positive extended-precision value m * 2^(exp - 127); the top bit of m is
/// set, so it lies in [2^exp, 2^(exp + 1)).
struct Ext
{
    U128 m;
    i32 exp;
};

inline Ext ExtMul(const Ext& a, const Ext& b)
{
    const U128 p = MulHi128(a.m, b.m);
    if ((p.hi >> 63) != 0)
        return {p, a.exp + b.exp + 1};
    return {Shl128(p, 1), a.exp + b.exp};
}

/// The magnitude of a finite value above zero.
struct Parts
{
    u64 mant; // 53 bits, top bit set
    i32 exp;  // value = mant * 2^exp
};
inline Parts Split(Sf64 x)
{
    const u64 frac = x.bits & kFracMask;
    const i32 biased = static_cast<i32>((x.bits >> 52) & 0x7FFu);
    if (biased != 0)
        return {frac | kHidden, biased - 1075};
    const u32 up = 52u - TopBit(frac);
    return {frac << up, -1074 - static_cast<i32>(up)};
}

/// sig * 2^exp rounded to nearest even. `sig` is not 0; `sticky` says that the
/// true value is a little larger than that.
Sf64 RoundPack(bool neg, u64 sig, i32 exp, bool sticky);

} // namespace duetos::core::sf64
