#include "util/soft_double_internal.h"

/*
 * DuetOS -- binary64 arithmetic and elementary functions in integer code. See
 * soft_double.h for the contract.
 *
 * The elementary functions work on 128-bit fixed-point values. In the comments
 * "Qa.b" is a value with a integer bits and b fraction bits.
 */

namespace duetos::core
{

using namespace sf64;

namespace sf64
{

DUETOS_NO_SANITIZE_UWRAP Sf64 RoundPack(bool neg, u64 sig, i32 exp, bool sticky)
{
    const u64 sign = neg ? kSf64NegZero.bits : 0;
    const u32 up = 63u - TopBit(sig);
    sig <<= up;
    exp -= static_cast<i32>(up);
    const i32 top = exp + 63; // value is in [2^top, 2^(top + 1))
    if (top > 1023)
        return {sign | kSf64Inf.bits};
    if (top < -1075)
        return {sign}; // below half of the smallest subnormal
    // Bits below the result's last place: 11, more for a subnormal (at most 64).
    const u32 drop = top >= -1022 ? 11u : static_cast<u32>(11 - 1022 - top);
    const u64 kept = drop == 64 ? 0 : sig >> drop;
    const u64 rest = drop == 64 ? sig : sig << (64 - drop);
    constexpr u64 kHalf = 1ULL << 63;
    const bool roundUp = rest > kHalf || (rest == kHalf && (sticky || (kept & 1u) != 0));
    const u64 biased = top >= -1022 ? static_cast<u64>(top + 1022) : 0;
    // The hidden bit of `kept` adds one to the exponent field, and so does a
    // carry out of the fraction: up to infinity, or from subnormal to normal.
    return {sign | ((biased << 52) + kept + (roundUp ? 1u : 0u))};
}

} // namespace sf64

namespace
{

constexpr U128 kLn2Q118 = {0x002C5C85FDF473DEULL, 0x6AF278ECE600FCBEULL};
constexpr u64 kInvLn2Q63 = 0xB8AA3B295C17F0BBULL;
constexpr Ext kInvLn2 = {{0xB8AA3B295C17F0BBULL, 0xBE87FED0691D3E89ULL}, 0};
constexpr Ext kInvLn10 = {{0xDE5BD8A937287195ULL, 0x355BAAAFAD33DC32ULL}, -2};
constexpr Ext kPiHalf = {{0xC90FDAA22168C234ULL, 0xC4C6628B80DC1CD1ULL}, 0};
constexpr Sf64 kOne = {0x3FF0000000000000ULL};

// 2/pi as a binary fraction, most significant word first: enough for the
// largest exponent plus 190 bits of result.
constexpr u64 kTwoOverPi[19] = {
    0xA2F9836E4E441529ULL, 0xFC2757D1F534DDC0ULL, 0xDB6295993C439041ULL, 0xFE5163ABDEBBC561ULL, 0xB7246E3A424DD2E0ULL,
    0x06492EEA09D1921CULL, 0xFE1DEB1CB129A73EULL, 0xE88235F52EBB4484ULL, 0xE99C7026B45F7E41ULL, 0x3991D639835339F4ULL,
    0x9C845F8BBDF9283BULL, 0x1FF897FFDE05980FULL, 0xEF2F118B5A0A6D1FULL, 0x6D367ECF27CB09B7ULL, 0x4F463F669E5FEA2DULL,
    0x7527BAC7EBE5F17BULL, 0x3D0739F78A5292EAULL, 0x6BFB5FB11F8D5D08ULL, 0x56033046FC7B6BABULL,
};

// (hi * 2^64 + lo) / d for hi < d and d with its top bit set.
DUETOS_NO_SANITIZE_UWRAP u64 DivWide(u64 hi, u64 lo, u64 d, u64& rem)
{
    const u64 dh = d >> 32, dl = d & 0xFFFFFFFFu;
    u64 q = 0;
    for (u32 half = 0; half < 2; ++half)
    {
        const u64 next = half == 0 ? lo >> 32 : lo & 0xFFFFFFFFu;
        u64 digit = hi / dh;
        u64 r = hi % dh;
        while (digit > 0xFFFFFFFFu || digit * dl > ((r << 32) | next))
        {
            --digit;
            r += dh;
            if (r > 0xFFFFFFFFu)
                break;
        }
        hi = ((hi << 32) | next) - digit * d; // modulo 2^64: the true value is below d
        q = (q << 32) | digit;
    }
    rem = hi;
    return q;
}

Ext ExtFromParts(const Parts& p)
{
    return {{p.mant << 11, 0}, p.exp + 52};
}

Sf64 ExtToSf64(bool neg, const Ext& v)
{
    return RoundPack(neg, v.m.hi, v.exp - 63, v.m.lo != 0);
}

// `m` must not be 0; m * 2^(exp - 127).
DUETOS_NO_SANITIZE_UWRAP Ext ExtNormalize(U128 m, i32 exp)
{
    const u32 up = m.hi != 0 ? 63u - TopBit(m.hi) : 127u - TopBit(m.lo);
    return {Shl128(m, up), exp - static_cast<i32>(up)};
}

DUETOS_NO_SANITIZE_UWRAP Ext ExtDiv(const Ext& a, const Ext& b)
{
    // One quotient bit per step. One bit of headroom keeps the shifted
    // remainder, which is below 2 * d, inside 128 bits.
    U128 rem = Shr128(a.m, 1);
    const U128 d = Shr128(b.m, 1);
    U128 q = {0, 0};
    for (u32 i = 0; i < 128; ++i)
    {
        q = Shl128(q, 1);
        if (!Less128(rem, d))
        {
            rem = Sub128(rem, d);
            q.lo |= 1u;
        }
        rem = Shl128(rem, 1);
    }
    return ExtNormalize(q, a.exp - b.exp);
}

// ---- exp and log ----

constexpr U128 kOneQ126 = {1ULL << 62, 0};
constexpr U128 kOneQ127 = {1ULL << 63, 0};

// e^x for x = p, or -p when `neg`; the result has the sign `negResult`.
Sf64 ExpOf(bool neg, const Ext& p, bool negResult)
{
    if (p.exp >= 10) // |x| >= 1024
        return Sf64{(negResult ? kSf64NegZero.bits : 0) | (neg ? 0 : kSf64Inf.bits)};
    if (p.exp < -64)
        return negResult ? Sf64Neg(kOne) : kOne;
    const U128 x = Shr128(p.m, static_cast<u32>(9 - p.exp)); // Q10.118
    // x = n * ln2 + r with 0 <= r < ln2; the estimate of n is at most one low.
    i32 n = static_cast<i32>(Mul64(x.hi, kInvLn2Q63).hi >> 53);
    U128 multiple = Mul64(kLn2Q118.lo, static_cast<u64>(n));
    multiple.hi += kLn2Q118.hi * static_cast<u64>(n);
    if (Less128(x, multiple)) // the constants are rounded
    {
        --n;
        multiple = Sub128(multiple, kLn2Q118);
    }
    U128 r = Sub128(x, multiple);
    while (!Less128(r, kLn2Q118))
    {
        r = Sub128(r, kLn2Q118);
        ++n;
    }
    if (neg)
    {
        // -(n * ln2 + r) = -(n + 1) * ln2 + (ln2 - r)
        r = Sub128(kLn2Q118, r);
        n = -(n + 1);
    }
    const U128 t = Shl128(r, 10); // Q0.128, at most ln2
    // Horner form of the Taylor series: 1 + t(1 + t/2(1 + t/3(...))).
    U128 acc = kOneQ126;
    for (u32 k = 26; k >= 1; --k)
        acc = Add128(kOneQ126, DivSmall128(MulHi128(acc, t), k));
    return RoundPack(negResult, acc.hi, n - 62, acc.lo != 0);
}

struct SignedExt
{
    Ext v;
    bool neg;
    bool zero;
};

// Natural logarithm of a finite x above zero.
SignedExt LogOf(Sf64 x)
{
    const Parts parts = Split(x);
    i32 e = parts.exp + 52;
    u64 one = kHidden;
    if (parts.mant > 0x0016A09E667F3BCDULL) // above sqrt(2): use m / 2, just below 1
    {
        one <<= 1;
        ++e;
    }
    const bool below = parts.mant < one;
    const u64 num = below ? one - parts.mant : parts.mant - one;
    SignedExt out = {{{0, 0}, 0}, below, num == 0};
    if (num != 0)
    {
        // log(m) = 2 atanh(s) = 2s(1 + s^2/3 + s^4/5 + ...), s = (m - 1)/(m + 1), |s| < 0.172.
        const u64 den = parts.mant + one;
        const u32 numUp = 62u - TopBit(num); // one bit below the top: smaller than the divisor
        const u32 denUp = 63u - TopBit(den);
        U128 q = {0, 0};
        u64 rem = 0;
        q.hi = DivWide(num << numUp, 0, den << denUp, rem);
        q.lo = DivWide(rem, 0, den << denUp, rem);
        const Ext s = ExtNormalize(q, static_cast<i32>(denUp) - static_cast<i32>(numUp) - 1);
        const U128 t = Shr128(MulHi128(s.m, s.m), static_cast<u32>(-2 * (s.exp + 1))); // s^2, Q0.128
        U128 acc = {0, 0};
        for (u32 k = 23; k >= 1; --k)
            acc = Add128(DivSmall128(kOneQ127, 2 * k + 1), MulHi128(acc, t));
        acc = Add128(kOneQ127, MulHi128(acc, t));
        out.v = ExtMul(s, {acc, 0});
        ++out.v.exp;
    }
    if (e == 0)
        return out;
    // e * ln2 + log(m) in Q10.118. |log(m)| <= ln2 / 2, so the sign is that of e.
    const u64 mag = static_cast<u64>(e < 0 ? -e : e);
    U128 sum = Mul64(kLn2Q118.lo, mag);
    sum.hi += kLn2Q118.hi * mag;
    if (num != 0)
    {
        const U128 part = Shr128(out.v.m, static_cast<u32>(9 - out.v.exp));
        sum = (e < 0) == below ? Add128(sum, part) : Sub128(sum, part);
    }
    return {ExtNormalize(sum, 9), e < 0, false};
}

Sf64 LogScaled(Sf64 x, const Ext* scale)
{
    if (Sf64IsNaN(x))
        return kSf64NaN;
    if (Sf64IsZero(x))
        return Sf64Neg(kSf64Inf);
    if (Sf64IsNegative(x))
        return kSf64NaN;
    if (Sf64IsInf(x))
        return x;
    const SignedExt r = LogOf(x);
    if (r.zero)
        return kSf64Zero;
    return ExtToSf64(r.neg, scale ? ExtMul(r.v, *scale) : r.v);
}

// ---- sin and cos ----

// x = quadrant * pi/2 + r with |r| <= pi/4, for a finite x that is not zero.
struct Reduced
{
    Ext r; // |r|
    bool neg;
    u32 quadrant; // modulo 4, of |x|
};

DUETOS_NO_SANITIZE_UWRAP Reduced ReduceQuadrant(Sf64 x)
{
    const Parts parts = Split(x);
    // |x| * 2/pi = mant * 2^exp * sum(w[i] * 2^(-64(i + 1))). Leave out the words
    // whose product is a multiple of 4; four more give 190 fraction bits, and no
    // binary64 comes closer to a multiple of pi/2 than about 2^-61.
    const u32 first = parts.exp > 2 ? static_cast<u32>(parts.exp - 2) / 64u : 0u;
    u64 prod[5] = {}; // least significant word first
    u64 carry = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        const U128 p = Mul64(kTwoOverPi[first + 3u - i], parts.mant);
        prod[i] = p.lo + carry;
        carry = p.hi + (prod[i] < carry ? 1u : 0u);
    }
    prod[4] = carry;
    // Number of fraction bits in prod: at least 190.
    const u32 fracBits = static_cast<u32>(64 * static_cast<i32>(first + 4u) - parts.exp);
    Reduced out = {{{0, 0}, 0}, false, 0};
    if (fracBits <= 317)
    {
        const u32 word = fracBits / 64u, bit = fracBits % 64u;
        u64 whole = prod[word] >> bit;
        if (bit > 61 && word < 4)
            whole |= prod[word + 1] << (64u - bit);
        out.quadrant = static_cast<u32>(whole & 3u);
        prod[word] &= (1ULL << bit) - 1u;
        for (u32 i = word + 1; i < 5; ++i)
            prod[i] = 0;
        const u32 halfBit = fracBits - 1;
        if (((prod[halfBit / 64u] >> (halfBit % 64u)) & 1u) != 0)
        {
            // Above one half: count from the next multiple instead.
            u64 borrow = 0;
            for (u32 i = 0; i < 5; ++i)
            {
                const u64 from = i == word ? 1ULL << bit : 0;
                const u64 take = prod[i] + borrow;
                borrow = (take < borrow || from < take) ? 1u : 0u;
                prod[i] = from - take;
            }
            out.quadrant = (out.quadrant + 1u) & 3u;
            out.neg = true;
        }
    }
    u32 high = 4;
    while (high > 0 && prod[high] == 0)
        --high;
    const u32 up = 63u - TopBit(prod[high] | 1u);
    const u64 w1 = high >= 1 ? prod[high - 1] : 0;
    const u64 w2 = high >= 2 ? prod[high - 2] : 0;
    U128 m = Shl128({prod[high], w1}, up);
    if (up != 0)
        m.lo |= w2 >> (64u - up);
    const Ext frac = {m, static_cast<i32>(high * 64u + 63u - up) - static_cast<i32>(fracBits)};
    out.r = ExtMul(frac, kPiHalf);
    return out;
}

// 1 - t/d1(1 - t/d2(...)) with d_k = (2k + first)(2k + first - 1); Q1.127.
U128 AlternatingSeries(U128 t, u32 first)
{
    U128 acc = kOneQ127;
    for (u32 k = 14; k >= 1; --k)
    {
        const u32 n = 2 * k + first;
        acc = Sub128(kOneQ127, DivSmall128(MulHi128(acc, t), n * (n - 1)));
    }
    return acc;
}

U128 SquareQ128(const Ext& r)
{
    return Shr128(MulHi128(r.m, r.m), static_cast<u32>(-2 * (r.exp + 1)));
}
Ext SinOf(const Ext& r)
{
    // The series is 1 for a tiny r, and never below 0.9.
    return ExtMul(r, ExtNormalize(AlternatingSeries(SquareQ128(r), 1), 0));
}
Ext CosOf(const Ext& r)
{
    return ExtNormalize(AlternatingSeries(SquareQ128(r), 0), 0);
}

} // namespace

// ---- arithmetic ----

DUETOS_NO_SANITIZE_UWRAP Sf64 Sf64Add(Sf64 a, Sf64 b)
{
    if (!Sf64IsFinite(a) || !Sf64IsFinite(b))
    {
        if (Sf64IsNaN(a) || Sf64IsNaN(b) || (Sf64IsInf(a) && Sf64IsInf(b) && a.bits != b.bits))
            return kSf64NaN;
        return Sf64IsInf(a) ? a : b;
    }
    if (Sf64IsZero(a) || Sf64IsZero(b))
    {
        if (Sf64IsZero(a) && Sf64IsZero(b))
            return Sf64{a.bits & b.bits}; // -0 only for -0 + -0
        return Sf64IsZero(a) ? b : a;
    }
    if (Sf64Abs(a).bits < Sf64Abs(b).bits)
    {
        const Sf64 t = a;
        a = b;
        b = t;
    }
    const Parts x = Split(a), y = Split(b);
    // Ten bits below the last place; what the shift drops is kept as one bit.
    const u64 big = x.mant << 10;
    const u64 full = y.mant << 10;
    const u32 dist = static_cast<u32>(x.exp - y.exp);
    u64 small = 1;
    if (dist < 64)
    {
        small = full >> dist;
        if ((small << dist) != full)
            small |= 1u;
    }
    const bool neg = Sf64IsNegative(a);
    const u64 sum = neg == Sf64IsNegative(b) ? big + small : big - small;
    if (sum == 0)
        return kSf64Zero;
    return RoundPack(neg, sum, x.exp - 10, false);
}

Sf64 Sf64Sub(Sf64 a, Sf64 b)
{
    return Sf64Add(a, Sf64Neg(b));
}

DUETOS_NO_SANITIZE_UWRAP Sf64 Sf64Mul(Sf64 a, Sf64 b)
{
    const u64 sign = (a.bits ^ b.bits) & kSf64NegZero.bits;
    if (!Sf64IsFinite(a) || !Sf64IsFinite(b))
    {
        if (Sf64IsNaN(a) || Sf64IsNaN(b) || Sf64IsZero(a) || Sf64IsZero(b))
            return kSf64NaN;
        return {sign | kSf64Inf.bits};
    }
    if (Sf64IsZero(a) || Sf64IsZero(b))
        return {sign};
    const Parts x = Split(a), y = Split(b);
    const U128 p = Mul64(x.mant << 11, y.mant << 11);
    return RoundPack(sign != 0, p.hi, x.exp + y.exp + 42, p.lo != 0);
}

DUETOS_NO_SANITIZE_UWRAP Sf64 Sf64Div(Sf64 a, Sf64 b)
{
    const u64 sign = (a.bits ^ b.bits) & kSf64NegZero.bits;
    if (Sf64IsNaN(a) || Sf64IsNaN(b) || (Sf64IsInf(a) && Sf64IsInf(b)) || (Sf64IsZero(a) && Sf64IsZero(b)))
        return kSf64NaN;
    if (Sf64IsInf(a) || Sf64IsZero(b))
        return {sign | kSf64Inf.bits};
    if (Sf64IsZero(a) || Sf64IsInf(b))
        return {sign};
    const Parts x = Split(a), y = Split(b);
    u64 rem = 0;
    const u64 q = DivWide(x.mant << 10, 0, y.mant << 11, rem); // x / y * 2^63
    return RoundPack(sign != 0, q, x.exp - y.exp - 63, rem != 0);
}

DUETOS_NO_SANITIZE_UWRAP Sf64 Sf64Rem(Sf64 a, Sf64 b)
{
    if (!Sf64IsFinite(a) || Sf64IsNaN(b) || Sf64IsZero(b))
        return kSf64NaN;
    if (Sf64Abs(a).bits < Sf64Abs(b).bits)
        return a;
    const bool neg = Sf64IsNegative(a);
    const Parts x = Split(a), y = Split(b);
    u64 rem = x.mant % y.mant;
    for (u32 left = static_cast<u32>(x.exp - y.exp); left != 0 && rem != 0;)
    {
        const u32 step = left < 11 ? left : 11; // rem has at most 53 bits
        rem = (rem << step) % y.mant;
        left -= step;
    }
    return rem == 0 ? Sf64{neg ? kSf64NegZero.bits : 0} : RoundPack(neg, rem, y.exp, false);
}

DUETOS_NO_SANITIZE_UWRAP Sf64 Sf64Sqrt(Sf64 x)
{
    if (Sf64IsNaN(x) || Sf64IsZero(x))
        return Sf64IsNaN(x) ? kSf64NaN : x;
    if (Sf64IsNegative(x))
        return kSf64NaN;
    if (Sf64IsInf(x))
        return x;
    Parts p = Split(x);
    if ((p.exp & 1) != 0)
    {
        p.mant <<= 1;
        --p.exp;
    }
    // Digit by digit: the 55-bit root of mant * 2^56, two bits at a time.
    U128 rest = Shl128({0, p.mant}, 56 + 18);
    u64 root = 0;
    u64 rem = 0;
    for (u32 i = 0; i < 55; ++i)
    {
        rem = (rem << 2) | (rest.hi >> 62);
        rest = Shl128(rest, 2);
        const u64 trial = (root << 2) | 1u;
        root <<= 1;
        if (rem >= trial)
        {
            rem -= trial;
            root |= 1u;
        }
    }
    return RoundPack(false, root, p.exp / 2 - 28, rem != 0);
}

bool Sf64Equal(Sf64 a, Sf64 b)
{
    if (Sf64IsNaN(a) || Sf64IsNaN(b))
        return false;
    return a.bits == b.bits || (Sf64IsZero(a) && Sf64IsZero(b));
}

bool Sf64LessThan(Sf64 a, Sf64 b)
{
    if (Sf64IsNaN(a) || Sf64IsNaN(b) || (Sf64IsZero(a) && Sf64IsZero(b)))
        return false;
    if (Sf64IsNegative(a) != Sf64IsNegative(b))
        return Sf64IsNegative(a);
    return Sf64IsNegative(a) ? b.bits < a.bits : a.bits < b.bits;
}

// ---- integers ----

DUETOS_NO_SANITIZE_UWRAP Sf64 Sf64Trunc(Sf64 x)
{
    const i32 e = static_cast<i32>((x.bits >> 52) & 0x7FFu) - 1023;
    if (e >= 52)
        return Sf64IsNaN(x) ? kSf64NaN : x;
    if (e < 0)
        return {x.bits & kSf64NegZero.bits};
    return {x.bits & ~(kFracMask >> e)};
}

bool Sf64IsIntegral(Sf64 x)
{
    return Sf64IsFinite(x) && Sf64Trunc(x).bits == x.bits;
}

Sf64 Sf64Floor(Sf64 x)
{
    const Sf64 t = Sf64Trunc(x);
    return Sf64IsNegative(x) && Sf64LessThan(x, t) ? Sf64Sub(t, kOne) : t;
}

Sf64 Sf64Ceil(Sf64 x)
{
    if (Sf64IsNaN(x))
        return kSf64NaN; // the negation below would set its sign
    return Sf64Neg(Sf64Floor(Sf64Neg(x)));
}

Sf64 Sf64RoundHalfUp(Sf64 x)
{
    const Sf64 t = Sf64Floor(x);
    if (!Sf64IsFinite(x) || t.bits == x.bits)
        return t;
    constexpr Sf64 kHalf = {0x3FE0000000000000ULL};
    if (Sf64LessThan(Sf64Sub(x, t), kHalf))
        return t;
    const Sf64 up = Sf64Add(t, kOne);
    return Sf64IsZero(up) && Sf64IsNegative(x) ? kSf64NegZero : up;
}

Sf64 Sf64FromU64(u64 v)
{
    return v == 0 ? kSf64Zero : RoundPack(false, v, 0, false);
}

Sf64 Sf64FromI64(i64 v)
{
    if (v >= 0)
        return Sf64FromU64(static_cast<u64>(v));
    return RoundPack(true, static_cast<u64>(-(v + 1)) + 1u, 0, false);
}

i64 Sf64ToI64(Sf64 x)
{
    if (Sf64IsNaN(x))
        return 0;
    const bool neg = Sf64IsNegative(x);
    const i32 e = static_cast<i32>((x.bits >> 52) & 0x7FFu) - 1023;
    if (e < 0)
        return 0;
    if (e >= 63)
        return neg ? -9223372036854775807LL - 1LL : 9223372036854775807LL;
    const u64 mant = (x.bits & kFracMask) | kHidden;
    const i64 mag = static_cast<i64>(e >= 52 ? mant << (e - 52) : mant >> (52 - e));
    return neg ? -mag : mag;
}

DUETOS_NO_SANITIZE_UWRAP u32 Sf64ToU32Wrap(Sf64 x)
{
    const i32 e = static_cast<i32>((x.bits >> 52) & 0x7FFu) - 1023;
    if (e < 0 || e >= 84) // below 1; a multiple of 2^32, an infinity or NaN
        return 0;
    const u64 mant = (x.bits & kFracMask) | kHidden;
    const u32 mag = static_cast<u32>(e >= 52 ? mant << (e - 52) : mant >> (52 - e));
    return Sf64IsNegative(x) ? 0u - mag : mag;
}

// ---- elementary functions ----

Sf64 Sf64Exp(Sf64 x)
{
    if (Sf64IsNaN(x))
        return kSf64NaN;
    if (Sf64IsInf(x))
        return Sf64IsNegative(x) ? kSf64Zero : x;
    if (Sf64IsZero(x))
        return kOne;
    return ExpOf(Sf64IsNegative(x), ExtFromParts(Split(x)), false);
}

Sf64 Sf64Log(Sf64 x)
{
    return LogScaled(x, nullptr);
}
Sf64 Sf64Log2(Sf64 x)
{
    return LogScaled(x, &kInvLn2);
}
Sf64 Sf64Log10(Sf64 x)
{
    return LogScaled(x, &kInvLn10);
}

Sf64 Sf64Pow(Sf64 x, Sf64 y)
{
    if (Sf64IsNaN(y))
        return kSf64NaN;
    if (Sf64IsZero(y))
        return kOne;
    if (Sf64IsNaN(x))
        return kSf64NaN;
    const Sf64 mag = Sf64Abs(x);
    const bool yNeg = Sf64IsNegative(y);
    if (Sf64IsInf(y))
    {
        if (mag.bits == kOne.bits)
            return kSf64NaN;
        return Sf64LessThan(kOne, mag) != yNeg ? kSf64Inf : kSf64Zero;
    }
    const bool integral = Sf64IsIntegral(y);
    // Odd: halving leaves a fraction. No odd integer is above 2^53.
    const bool odd = integral && Sf64Abs(y).bits < 0x4340000000000000ULL && (Sf64ToI64(y) & 1) != 0;
    const bool neg = Sf64IsNegative(x) && odd;
    const u64 sign = neg ? kSf64NegZero.bits : 0;
    if (Sf64IsZero(x) || Sf64IsInf(x))
        return {sign | (Sf64IsZero(x) == yNeg ? kSf64Inf.bits : 0)};
    if (Sf64IsNegative(x) && !integral)
        return kSf64NaN;
    const SignedExt log = LogOf(mag);
    if (log.zero)
        return {sign | kOne.bits};
    return ExpOf(log.neg != yNeg, ExtMul(log.v, ExtFromParts(Split(y))), neg);
}

Sf64 Sf64Cbrt(Sf64 x)
{
    if (!Sf64IsFinite(x) || Sf64IsZero(x))
        return Sf64IsNaN(x) ? kSf64NaN : x;
    const SignedExt log = LogOf(Sf64Abs(x));
    if (log.zero)
        return x;
    return ExpOf(log.neg, ExtNormalize(DivSmall128(log.v.m, 3), log.v.exp), Sf64IsNegative(x));
}

Sf64 Sf64Sin(Sf64 x)
{
    if (!Sf64IsFinite(x) || Sf64IsZero(x))
        return Sf64IsZero(x) ? x : kSf64NaN;
    const Reduced q = ReduceQuadrant(x);
    const bool useCos = (q.quadrant & 1u) != 0;
    bool neg = Sf64IsNegative(x) != (q.quadrant >= 2);
    if (!useCos && q.neg)
        neg = !neg;
    return ExtToSf64(neg, useCos ? CosOf(q.r) : SinOf(q.r));
}

Sf64 Sf64Cos(Sf64 x)
{
    if (!Sf64IsFinite(x))
        return kSf64NaN;
    if (Sf64IsZero(x))
        return kOne;
    const Reduced q = ReduceQuadrant(x);
    const bool useSin = (q.quadrant & 1u) != 0;
    bool neg = q.quadrant == 1 || q.quadrant == 2;
    if (useSin && q.neg)
        neg = !neg;
    return ExtToSf64(neg, useSin ? SinOf(q.r) : CosOf(q.r));
}

Sf64 Sf64Tan(Sf64 x)
{
    if (!Sf64IsFinite(x) || Sf64IsZero(x))
        return Sf64IsZero(x) ? x : kSf64NaN;
    const Reduced q = ReduceQuadrant(x);
    const bool odd = (q.quadrant & 1u) != 0;
    const bool neg = (Sf64IsNegative(x) != odd) != q.neg;
    const Ext s = SinOf(q.r), c = CosOf(q.r);
    return ExtToSf64(neg, odd ? ExtDiv(c, s) : ExtDiv(s, c));
}

} // namespace duetos::core
