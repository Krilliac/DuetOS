#include "util/soft_double_internal.h"

/*
 * DuetOS -- decimal text for binary64 (soft_double.h). Both directions first
 * compute with a 128-bit approximation whose error bound is known. Only when
 * that bound cannot decide a digit or the rounding (long inputs, exact ties)
 * they repeat the work with big integers.
 */

namespace duetos::core
{

using namespace sf64;

namespace
{

// 10^(2^i) and 10^-(2^i), rounded to 128 bits.
constexpr Ext kPow10[9] = {
    {{0xA000000000000000ULL, 0}, 3},
    {{0xC800000000000000ULL, 0}, 6},
    {{0x9C40000000000000ULL, 0}, 13},
    {{0xBEBC200000000000ULL, 0}, 26},
    {{0x8E1BC9BF04000000ULL, 0}, 53},
    {{0x9DC5ADA82B70B59DULL, 0xF020000000000000ULL}, 106},
    {{0xC2781F49FFCFA6D5ULL, 0x3CBF6B71C76B25FBULL}, 212},
    {{0x93BA47C980E98CDFULL, 0xC66F336C36B10137ULL}, 425},
    {{0xAA7EEBFB9DF9DE8DULL, 0xDDBB901B98FEEAB8ULL}, 850},
};
constexpr Ext kPow10Inverse[9] = {
    {{0xCCCCCCCCCCCCCCCCULL, 0xCCCCCCCCCCCCCCCDULL}, -4},   {{0xA3D70A3D70A3D70AULL, 0x3D70A3D70A3D70A4ULL}, -7},
    {{0xD1B71758E219652BULL, 0xD3C36113404EA4A9ULL}, -14},  {{0xABCC77118461CEFCULL, 0xFDC20D2B36BA7C3DULL}, -27},
    {{0xE69594BEC44DE15BULL, 0x4C2EBE687989A9B4ULL}, -54},  {{0xCFB11EAD453994BAULL, 0x67DE18EDA5814AF2ULL}, -107},
    {{0xA87FEA27A539E9A5ULL, 0x3F2398D747B36224ULL}, -213}, {{0xDDD0467C64BCE4A0ULL, 0xAC7CB3F6D05DDBDFULL}, -426},
    {{0xC0314325637A1939ULL, 0xFA911155FEFB5309ULL}, -851},
};

// 10^n for |n| < 512. At most nine truncated products: the relative error is
// below 2^-120.
Ext Pow10Ext(i32 n)
{
    const Ext* table = n < 0 ? kPow10Inverse : kPow10;
    u32 left = static_cast<u32>(n < 0 ? -n : n);
    Ext r = {{1ULL << 63, 0}, 0};
    for (u32 i = 0; left != 0; ++i, left >>= 1)
        if ((left & 1u) != 0)
            r = ExtMul(r, table[i]);
    return r;
}

// Unsigned integer of up to 3072 bits. The largest one needed is an input of
// kMaxDigits digits, or a 54-bit value times 5^1100: below 2700 bits.
struct Big
{
    static constexpr u32 kLimbs = 96;
    u32 n;
    u32 w[kLimbs];

    explicit Big(u64 v) : n(0)
    {
        for (; v != 0; v >>= 32)
            w[n++] = static_cast<u32>(v);
    }
    void MulAdd(u32 mul, u32 add)
    {
        u64 carry = add;
        for (u32 i = 0; i < n; ++i)
        {
            carry += static_cast<u64>(w[i]) * mul;
            w[i] = static_cast<u32>(carry);
            carry >>= 32;
        }
        if (carry != 0 && n < kLimbs)
            w[n++] = static_cast<u32>(carry);
    }
    void MulPow5(u32 exp)
    {
        for (; exp >= 13; exp -= 13)
            MulAdd(1220703125u, 0);
        u32 rest = 1;
        for (; exp != 0; --exp)
            rest *= 5;
        MulAdd(rest, 0);
    }
    DUETOS_NO_SANITIZE_UWRAP void Shl(u32 bits)
    {
        if (n == 0 || bits == 0)
            return;
        const u32 limbs = bits / 32u, up = bits % 32u;
        if (n + limbs + 1 > kLimbs)
            return; // not reachable, see above
        w[n] = 0;
        for (u32 i = n + 1; i-- > 0;)
        {
            const u32 low = (i > 0 && up != 0) ? w[i - 1] >> (32u - up) : 0;
            w[i + limbs] = (w[i] << up) | low;
        }
        for (u32 i = 0; i < limbs; ++i)
            w[i] = 0;
        n += limbs + 1;
        Trim();
    }
    void Trim()
    {
        while (n != 0 && w[n - 1] == 0)
            --n;
    }
    // *this -= q * b; the result must not be negative.
    DUETOS_NO_SANITIZE_UWRAP void SubMul(const Big& b, u32 q)
    {
        u64 carry = 0;
        u64 borrow = 0;
        for (u32 i = 0; i < n; ++i)
        {
            carry += i < b.n ? static_cast<u64>(b.w[i]) * q : 0;
            const u64 d = static_cast<u64>(w[i]) - (carry & 0xFFFFFFFFu) - borrow;
            w[i] = static_cast<u32>(d);
            borrow = (d >> 32) & 1u;
            carry >>= 32;
        }
        Trim();
    }
};

int Compare(const Big& a, const Big& b)
{
    if (a.n != b.n)
        return a.n < b.n ? -1 : 1;
    for (u32 i = a.n; i > 0; --i)
        if (a.w[i - 1] != b.w[i - 1])
            return a.w[i - 1] < b.w[i - 1] ? -1 : 1;
    return 0;
}

// Sign of (a + b) - c.
int CompareSum(const Big& a, const Big& b, const Big& c)
{
    Big sum = a;
    u64 carry = 0;
    for (u32 i = 0; i < b.n || carry != 0; ++i)
    {
        if (i >= Big::kLimbs)
            break;
        carry += (i < a.n ? a.w[i] : 0u);
        carry += (i < b.n ? b.w[i] : 0u);
        sum.w[i] = static_cast<u32>(carry);
        if (i >= sum.n)
            sum.n = i + 1;
        carry >>= 32;
    }
    return Compare(sum, c);
}

// floor(log10(x)) or one less: floor(E * log10(2)) for x in [2^E, 2^(E + 1)).
i32 EstimateLog10(const Parts& p)
{
    constexpr i64 kLog2Q40 = 330985980541LL; // log10(2) * 2^40
    return static_cast<i32>((static_cast<i64>(p.exp + 52) * kLog2Q40) >> 40);
}

// Next digit of r / s, both scaled so that the top limb of s is in [2^27, 2^28).
u32 TakeDigit(Big& r, const Big& s)
{
    u32 digit = 0;
    if (r.n == s.n)
    {
        digit = r.w[r.n - 1] / (s.w[s.n - 1] + 1u);
        if (digit != 0)
            r.SubMul(s, digit);
    }
    while (Compare(r, s) >= 0)
    {
        r.SubMul(s, 1);
        ++digit;
    }
    return digit;
}

// Shift that brings the top limb of `s` into [2^27, 2^28).
u32 ScaleShift(const Big& s)
{
    const u32 top = TopBit(s.w[s.n - 1]);
    return (27u + 32u - top) % 32u;
}

[[gnu::noinline]] u32 ShortestExact(const Parts& p, bool narrowBelow, i32 est, char* out, i32& point)
{
    const bool even = (p.mant & 1u) == 0;
    // In units of a quarter of the last place: x = r / s, half gaps mUp / s and mDown / s.
    Big r(p.mant * 4u);
    Big s(4);
    Big mUp(2);
    Big mDown(narrowBelow ? 1u : 2u);
    u32 numShift = p.exp > 0 ? static_cast<u32>(p.exp) : 0u;
    u32 denShift = p.exp < 0 ? static_cast<u32>(-p.exp) : 0u;
    if (est >= 0)
    {
        s.MulPow5(static_cast<u32>(est));
        denShift += static_cast<u32>(est);
    }
    else
    {
        const u32 up = static_cast<u32>(-est);
        r.MulPow5(up);
        mUp.MulPow5(up);
        mDown.MulPow5(up);
        numShift += up;
    }
    const u32 both = numShift < denShift ? numShift : denShift;
    numShift -= both;
    denShift -= both;
    s.Shl(denShift);
    r.Shl(numShift);
    mUp.Shl(numShift);
    mDown.Shl(numShift);
    Big tenS = s;
    tenS.MulAdd(10, 0);
    const int edge = CompareSum(r, mUp, tenS);
    if (edge > 0 || (edge == 0 && even))
    {
        s = tenS;
        ++est;
    }
    point = est + 1;
    const u32 scale = ScaleShift(s);
    s.Shl(scale);
    r.Shl(scale);
    mUp.Shl(scale);
    mDown.Shl(scale);
    u32 count = 0;
    for (;;)
    {
        u32 digit = TakeDigit(r, s);
        const int low = Compare(r, mDown);
        const int high = CompareSum(r, mUp, s);
        const bool stopLow = low < 0 || (low == 0 && even);
        const bool stopHigh = high > 0 || (high == 0 && even);
        if (!stopLow && !stopHigh && count + 1 < kSf64ShortestMax)
        {
            out[count++] = static_cast<char>('0' + digit);
            r.MulAdd(10, 0);
            mUp.MulAdd(10, 0);
            mDown.MulAdd(10, 0);
            continue;
        }
        // Both ends allowed: the closer one, and of two equally close the even
        // one (ECMA-262 Number::toString step 5).
        const int half = stopLow && stopHigh ? CompareSum(r, r, s) : 0;
        if (stopHigh && (!stopLow || half > 0 || (half == 0 && (digit & 1u) != 0)))
            ++digit;
        out[count++] = static_cast<char>('0' + digit);
        return count;
    }
}

// The same with 128-bit fixed point; 0 when the error bound cannot decide.
u32 ShortestFast(const Parts& p, bool narrowBelow, char* out, i32& point)
{
    constexpr U128 kOne = {1ULL << 59, 0}; // Q5.123
    i32 est = EstimateLog10(p);
    U128 r{}, mUp{};
    for (u32 attempt = 0;; ++attempt)
    {
        const Ext scale = Pow10Ext(-est);
        const Ext v = ExtMul({{p.mant << 11, 0}, p.exp + 52}, scale);
        r = Shr128(v.m, static_cast<u32>(4 - v.exp));
        mUp = Shr128(scale.m, static_cast<u32>(4 - (scale.exp + p.exp - 1)));
        const U128 sum = Add128(r, mUp);
        // At 10 or above: one more digit before the point. A sum that is 10
        // within the error is left to the exact code.
        if (sum.hi == (10ULL << 59) || sum.hi == (10ULL << 59) - 1u)
            return 0;
        if (sum.hi < (10ULL << 59))
            break;
        if (attempt != 0)
            return 0;
        ++est;
    }
    point = est + 1;
    U128 mDown = narrowBelow ? Shr128(mUp, 1) : mUp;
    U128 err = {0, 1u << 9}; // r is below 20 * 2^123, off by less than 2^-120 of that
    u32 count = 0;
    while (count < kSf64ShortestMax)
    {
        u32 digit = static_cast<u32>(r.hi >> 59);
        r.hi &= (1ULL << 59) - 1u;
        const U128 rest = Sub128(kOne, r); // distance to the next digit up
        const bool stopLow = Less128(r, mDown);
        const bool stopHigh = Less128(rest, mUp);
        const U128 gapLow = stopLow ? Sub128(mDown, r) : Sub128(r, mDown);
        const U128 gapHigh = stopHigh ? Sub128(mUp, rest) : Sub128(rest, mUp);
        if (Less128(gapLow, err) || Less128(gapHigh, err))
            return 0;
        if (stopLow || stopHigh)
        {
            const bool up = Less128(rest, r);
            if (stopLow && stopHigh && Less128(up ? Sub128(r, rest) : Sub128(rest, r), err))
                return 0;
            if (stopHigh && (!stopLow || up))
                ++digit;
            if (digit > 9)
                return 0;
            out[count++] = static_cast<char>('0' + digit);
            return count;
        }
        out[count++] = static_cast<char>('0' + digit);
        auto times10 = [](U128 v) { return Add128(Shl128(v, 3), Shl128(v, 1)); };
        r = times10(r);
        mUp = times10(mUp);
        mDown = times10(mDown);
        err = times10(err);
    }
    return 0;
}

// Digits kept from the input. A value half way between two neighbours has at
// most 767 significant digits, so any later digit only says "a little more".
constexpr u32 kMaxDigits = 780;

struct DecimalScan
{
    u32 first; // index of the first digit that is not a leading zero
    u32 count; // significant digits, at most kMaxDigits + 1
    i64 exp;   // value = the first `count` digits as an integer * 10^exp
    bool more; // a digit after those is not zero
};

[[gnu::noinline]] Sf64 DecideExact(const char* digits, const DecimalScan& d, Sf64 low, Sf64 high)
{
    // low < value < high are neighbours: compare the value with their midpoint.
    Big value(0);
    u32 taken = 0;
    for (u32 i = d.first; taken < d.count; ++i)
    {
        if (digits[i] == '.')
            continue;
        if (value.n == 0)
            value = Big(static_cast<u64>(digits[i] - '0'));
        else
            value.MulAdd(10, static_cast<u32>(digits[i] - '0'));
        ++taken;
    }
    i64 exp10 = d.exp;
    if (d.more)
    {
        value.MulAdd(10, 1);
        --exp10;
    }
    // Midpoint: (2 * mant + 1) * 2^(exp - 1) with low = mant * 2^exp.
    const u64 frac = low.bits & kFracMask;
    const i32 biased = static_cast<i32>((low.bits >> 52) & 0x7FFu);
    Big mid(((biased != 0 ? frac | kHidden : frac) << 1) | 1u);
    i32 midShift = (biased != 0 ? biased : 1) - 1076;
    if (exp10 >= 0)
        value.MulPow5(static_cast<u32>(exp10));
    else
        mid.MulPow5(static_cast<u32>(-exp10));
    midShift -= static_cast<i32>(exp10);
    if (midShift >= 0)
        mid.Shl(static_cast<u32>(midShift));
    else
        value.Shl(static_cast<u32>(-midShift));
    const int side = Compare(value, mid);
    if (side == 0)
        return (low.bits & 1u) == 0 ? low : high;
    return side < 0 ? low : high;
}

} // namespace

Sf64 Sf64FromDecimal(const char* digits, u32 len, i64 exp10)
{
    DecimalScan d = {0, 0, 0, false};
    u64 lead = 0; // the first 19 significant digits
    u32 leadCount = 0;
    bool leadMore = false;
    bool sawDot = false;
    for (u32 i = 0; i < len; ++i)
    {
        if (digits[i] == '.')
        {
            sawDot = true;
            continue;
        }
        const u32 v = static_cast<u32>(digits[i] - '0');
        if (d.count == 0 && v == 0)
        {
            d.exp -= sawDot ? 1 : 0;
            continue;
        }
        if (d.count == 0)
            d.first = i;
        if (d.count < kMaxDigits)
        {
            ++d.count;
            d.exp -= sawDot ? 1 : 0;
            if (leadCount < 19)
            {
                lead = lead * 10u + v;
                ++leadCount;
            }
            else
            {
                leadMore = leadMore || v != 0;
            }
        }
        else
        {
            d.more = d.more || v != 0;
            d.exp += sawDot ? 0 : 1;
        }
    }
    if (lead == 0)
        return kSf64Zero;
    // Clamp before adding: past these ends the result is certain, and with at
    // most 2^32 digits d.exp stays far inside i64.
    constexpr i64 kFar = 1LL << 40;
    d.exp += exp10 > kFar ? kFar : (exp10 < -kFar ? -kFar : exp10);
    const i64 leadExp = d.exp + static_cast<i64>(d.count - leadCount);
    if (leadExp > 310)
        return kSf64Inf;
    if (leadExp < -345) // below 10^19 * 10^-346
        return kSf64Zero;
    leadMore = leadMore || d.more;
    if (!leadMore && lead <= (1ULL << 53) && leadExp >= -22 && leadExp <= 22)
    {
        // Both sides are exact, so one operation rounds once.
        u64 pow = 1;
        const u32 mag = static_cast<u32>(leadExp < 0 ? -leadExp : leadExp);
        if (mag <= 19)
        {
            for (u32 i = 0; i < mag; ++i)
                pow *= 10u;
            const Sf64 a = Sf64FromU64(lead), b = Sf64FromU64(pow);
            // 10^19 = 5^19 * 2^19 and 5^19 < 2^53: exact as a binary64.
            return leadExp < 0 ? Sf64Div(a, b) : Sf64Mul(a, b);
        }
    }
    // value is in [lead, lead + leadMore] * 10^leadExp * (1 +- 2^-118).
    const Ext scale = Pow10Ext(static_cast<i32>(leadExp));
    auto product = [&](u64 mant) -> Ext
    {
        const u32 up = 63u - TopBit(mant);
        return ExtMul({{mant << up, 0}, static_cast<i32>(63u - up)}, scale);
    };
    Ext lowEnd = product(lead);
    Ext highEnd = product(lead + (leadMore ? 1u : 0u));
    lowEnd.m = Sub128(lowEnd.m, {0, 1u << 10});
    if ((lowEnd.m.hi >> 63) == 0) // crossed a power of two
        lowEnd = {{~0ULL, ~0ULL << 11}, lowEnd.exp - 1};
    const U128 raised = Add128(highEnd.m, {0, 1u << 10});
    highEnd = (raised.hi >> 63) != 0 ? Ext{raised, highEnd.exp} : Ext{{1ULL << 63, 1u << 10}, highEnd.exp + 1};
    const Sf64 low = RoundPack(false, lowEnd.m.hi, lowEnd.exp - 63, lowEnd.m.lo != 0);
    const Sf64 high = RoundPack(false, highEnd.m.hi, highEnd.exp - 63, highEnd.m.lo != 0);
    if (low.bits == high.bits)
        return low;
    return DecideExact(digits, d, low, high);
}

u32 Sf64ShortestDigits(Sf64 x, char (&out)[kSf64ShortestMax], i32& point)
{
    const Parts p = Split(x);
    // At a power of two the gap below is half the gap above, except where the
    // numbers below are subnormal and have the same gap.
    const u64 biased = (x.bits >> 52) & 0x7FFu;
    const bool narrowBelow = (x.bits & kFracMask) == 0 && biased > 1;
    // Split normalises subnormals, but their gap is that of the raw fraction.
    const Parts raw = biased != 0 ? p : Parts{x.bits & kFracMask, -1074};
    u32 count = biased != 0 ? ShortestFast(p, narrowBelow, out, point) : 0;
    if (count == 0)
        count = ShortestExact(raw, narrowBelow, EstimateLog10(p), out, point);
    return count;
}

u32 Sf64RoundedDigits(Sf64 x, bool afterPoint, u32 count, char* out, u32 cap, i32& point)
{
    const Parts p = Split(x);
    i32 est = EstimateLog10(p);
    Big r(p.mant);
    Big s(1);
    u32 numShift = p.exp > 0 ? static_cast<u32>(p.exp) : 0u;
    u32 denShift = p.exp < 0 ? static_cast<u32>(-p.exp) : 0u;
    if (est >= 0)
    {
        s.MulPow5(static_cast<u32>(est));
        denShift += static_cast<u32>(est);
    }
    else
    {
        r.MulPow5(static_cast<u32>(-est));
        numShift += static_cast<u32>(-est);
    }
    const u32 both = numShift < denShift ? numShift : denShift;
    r.Shl(numShift - both);
    s.Shl(denShift - both);
    {
        Big tenS = s;
        tenS.MulAdd(10, 0);
        if (Compare(r, tenS) >= 0)
        {
            s = tenS;
            ++est;
        }
    }
    const u32 scale = ScaleShift(s);
    r.Shl(scale);
    s.Shl(scale);
    point = est + 1; // now r / s is in [1, 10)

    const i64 wanted = afterPoint ? static_cast<i64>(point) + count : static_cast<i64>(count);
    if (wanted < 0)
        return 0;
    if (wanted > cap)
        return cap + 1;
    if (wanted == 0)
    {
        // Below 10^-count: one half of that or more rounds up to it.
        r.MulAdd(2, 0);
        s.MulAdd(10, 0);
        if (Compare(r, s) < 0)
            return 0;
        if (cap == 0)
            return 1;
        out[0] = '1';
        ++point;
        return 1;
    }
    u32 n = static_cast<u32>(wanted);
    for (u32 i = 0; i < n; ++i)
    {
        out[i] = r.n == 0 ? '0' : static_cast<char>('0' + TakeDigit(r, s));
        if (i + 1 < n)
            r.MulAdd(10, 0);
    }
    r.MulAdd(2, 0);
    if (Compare(r, s) < 0)
        return n;
    u32 i = n;
    while (i > 0 && out[i - 1] == '9')
        out[--i] = '0';
    if (i > 0)
    {
        ++out[i - 1];
        return n;
    }
    // 99..9 became 100..0: one more digit before the point.
    out[0] = '1';
    ++point;
    if (!afterPoint)
        return n;
    if (n >= cap)
        return cap + 1;
    out[n] = '0';
    return n + 1;
}

} // namespace duetos::core
