#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: tagged-number arithmetic + truthiness.
 *
 * Integers stay exact (i64) as long as the operation cannot overflow
 * 53 bits (the JS safe-integer range — beyond that, JS doubles lose
 * integer precision too, so falling to Sf32 there is acceptable). Any
 * fractional operand or out-of-range result promotes to Sf32.
 */

namespace duetos::web::js
{

using namespace duetos::core;

// Beyond +/-2^53 JS itself can't represent consecutive integers, so
// past this we drop to the soft-float path. Multiplication checks a
// tighter bound to avoid i64 overflow before the range test.
static constexpr i64 kSafeInt = (i64(1) << 53);
static constexpr i64 kI64Min = (-9223372036854775807LL - 1LL);

static bool IsSafeIntVal(i64 x)
{
    return x >= -kSafeInt && x <= kSafeInt;
}

Sf32 NumberToSf32(const JsValue& v)
{
    if (v.type != JsType::Number)
        return Sf32QNaN();
    if (v.as.num.isInt)
    {
        const i64 n = v.as.num.ival;
        // Sf32FromI32 covers the common small-int range; for larger
        // magnitudes we lose precision but that's the documented GAP.
        if (n >= -2147483647LL && n <= 2147483647LL)
            return Sf32FromI32(i32(n));
        // Large integer: scale via two halves to keep it finite.
        const bool neg = n < 0;
        u64 mag = neg ? u64(-(n + 1)) + 1 : u64(n);
        Sf32 hi = Sf32FromU32(u32(mag >> 32));
        Sf32 two32 = Sf32FromBits(0x4F800000u); // 2^32
        Sf32 lo = Sf32FromU32(u32(mag & 0xFFFFFFFFu));
        Sf32 r = Sf32Add(Sf32Mul(hi, two32), lo);
        return neg ? Sf32Neg(r) : r;
    }
    return v.as.num.fval;
}

bool NumberAsI64(const JsValue& v, i64& out)
{
    if (v.type == JsType::Number && v.as.num.isInt)
    {
        out = v.as.num.ival;
        return true;
    }
    return false;
}

static bool BothInt(const JsValue& a, const JsValue& b, i64& x, i64& y)
{
    return NumberAsI64(a, x) && NumberAsI64(b, y);
}

JsValue NumAdd(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && IsSafeIntVal(x) && IsSafeIntVal(y))
    {
        const i64 r = static_cast<i64>(static_cast<u64>(x) + static_cast<u64>(y));
        if (IsSafeIntVal(r))
            return JsValue::Int(r);
    }
    return JsValue::Float(Sf32Add(NumberToSf32(a), NumberToSf32(b)));
}

JsValue NumSub(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && IsSafeIntVal(x) && IsSafeIntVal(y))
    {
        const i64 r = static_cast<i64>(static_cast<u64>(x) - static_cast<u64>(y));
        if (IsSafeIntVal(r))
            return JsValue::Int(r);
    }
    return JsValue::Float(Sf32Sub(NumberToSf32(a), NumberToSf32(b)));
}

JsValue NumMul(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y))
    {
        // Only take the int path when the operands are small enough
        // that the product can't overflow i64 and stays safe-int.
        if (x > -3037000499LL && x < 3037000499LL && y > -3037000499LL && y < 3037000499LL)
        {
            const i64 r = x * y;
            if (IsSafeIntVal(r))
                return JsValue::Int(r);
        }
    }
    return JsValue::Float(Sf32Mul(NumberToSf32(a), NumberToSf32(b)));
}

JsValue NumDiv(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && y != 0 && !(x == kI64Min && y == -1) && (x % y) == 0)
    {
        const i64 q = x / y;
        if (IsSafeIntVal(q))
            return JsValue::Int(q);
    }
    return JsValue::Float(Sf32Div(NumberToSf32(a), NumberToSf32(b)));
}

JsValue NumMod(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && y != 0)
    {
        if (x == kI64Min && y == -1)
            return JsValue::Int(0);
        return JsValue::Int(x % y);
    }
    // Float remainder: a - trunc(a/b)*b
    Sf32 fa = NumberToSf32(a), fb = NumberToSf32(b);
    Sf32 q = Sf32Div(fa, fb);
    // trunc toward zero
    i32 qi = Sf32ToI32(q);
    Sf32 prod = Sf32Mul(Sf32FromI32(qi), fb);
    return JsValue::Float(Sf32Sub(fa, prod));
}

JsValue NumNeg(const JsValue& a)
{
    i64 x;
    if (NumberAsI64(a, x) && x != kI64Min && IsSafeIntVal(x))
        return JsValue::Int(-x);
    return JsValue::Float(Sf32Neg(NumberToSf32(a)));
}

JsValue NumPow(const JsValue& base, const JsValue& exp)
{
    // An exponent of +0 or -0 gives 1 for every base, NaN included.
    if (exp.IsNumber() && (exp.as.num.isInt ? exp.as.num.ival == 0 : Sf32IsZero(exp.as.num.fval)))
        return JsValue::Int(1);
    // Exact integer path for small non-negative exponents, promoting to Sf32
    // when the product would exceed JS's safe-integer range (2^53 - 1).
    if (base.IsNumber() && base.as.num.isInt && exp.IsNumber() && exp.as.num.isInt && exp.as.num.ival >= 0 &&
        exp.as.num.ival < 64)
    {
        constexpr i64 kSafeMax = (1LL << 53) - 1;
        const i64 b = base.as.num.ival;
        const u64 absBase = b < 0 ? static_cast<u64>(-(b + 1)) + 1ULL : static_cast<u64>(b);
        i64 r = 1;
        bool overflow = false;
        for (i64 k = 0; k < exp.as.num.ival; ++k)
        {
            const u64 absR = r < 0 ? static_cast<u64>(-(r + 1)) + 1ULL : static_cast<u64>(r);
            if (absBase != 0 && absR > static_cast<u64>(kSafeMax) / absBase)
            {
                overflow = true;
                break;
            }
            r *= b;
        }
        if (!overflow)
            return JsValue::Int(r);
    }
    // GAP: Sf32Pow takes positive bases only: a negative base off the exact path gives NaN ((-2)**62, (-2.5)**2),
    // and 0 to a negative power gives 0 instead of Infinity -- revisit with |base|**exp and the sign from the parity.
    return JsValue::Float(Sf32Pow(NumberToSf32(base), NumberToSf32(exp)));
}

u32 NumToU32(const JsValue& v)
{
    if (v.as.num.isInt)
        return static_cast<u32>(static_cast<u64>(v.as.num.ival)); // two's complement: already modulo 2^32
    const u32 bits = v.as.num.fval.bits;
    const u32 biased = (bits >> 23) & 0xFFu;
    if (biased == 0xFFu || biased < 127u)
        return 0; // NaN, infinity, or |x| < 1
    // |x| = mant * 2^shift with a 24-bit mantissa; dropping bits truncates.
    const u32 mant = (bits & 0x7FFFFFu) | 0x800000u;
    const i32 shift = static_cast<i32>(biased) - 150;
    u32 mag = 0;
    if (shift < 0)
        mag = mant >> -shift;
    else if (shift < 32)
        mag = mant << shift;
    return (bits >> 31) != 0 ? 0u - mag : mag;
}

bool NumIsNaN(const JsValue& v)
{
    return v.type == JsType::Number && !v.as.num.isInt && Sf32IsNaN(v.as.num.fval);
}

int NumCompare(const JsValue& a, const JsValue& b)
{
    if (NumIsNaN(a) || NumIsNaN(b))
        return 2;
    i64 x, y;
    if (BothInt(a, b, x, y))
        return x < y ? -1 : (x > y ? 1 : 0);
    Sf32 fa = NumberToSf32(a), fb = NumberToSf32(b);
    if (Sf32Equal(fa, fb))
        return 0;
    return Sf32LessThan(fa, fb) ? -1 : 1;
}

bool ToBoolean(const JsValue& v)
{
    switch (v.type)
    {
    case JsType::Undefined:
    case JsType::Null:
        return false;
    case JsType::Boolean:
        return v.as.boolean;
    case JsType::Number:
        if (v.as.num.isInt)
            return v.as.num.ival != 0;
        return !Sf32IsZero(v.as.num.fval) && !Sf32IsNaN(v.as.num.fval);
    case JsType::String:
        return v.as.str && v.as.str->len != 0;
    case JsType::Object:
    case JsType::Function:
    case JsType::Symbol:
        return true;
    }
    return false;
}

} // namespace duetos::web::js
