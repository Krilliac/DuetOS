#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: number arithmetic + truthiness. Integers take a fast
 * path; everything else goes through util/soft_double.h.
 */

namespace duetos::web::js
{

using namespace duetos::core;

// Every integer up to this magnitude is a binary64 value, and so is each sum,
// difference and exact quotient of two of them that stays in the range.
static constexpr i64 kSafeInt = (i64(1) << 53);

static JsValue NegZero()
{
    JsValue v{};
    v.type = JsType::Number;
    v.as.num.isInt = false;
    v.as.num.fval = kSf64NegZero;
    return v;
}

JsValue NumberFromF64(Sf64 f)
{
    constexpr u64 k2e53 = 0x4340000000000000ULL;
    if (Sf64Abs(f).bits <= k2e53 && f.bits != kSf64NegZero.bits && Sf64Trunc(f).bits == f.bits)
        return JsValue::Int(Sf64ToI64(f));
    JsValue v{};
    v.type = JsType::Number;
    v.as.num.isInt = false;
    v.as.num.fval = f;
    return v;
}

Sf64 NumberToF64(const JsValue& v)
{
    if (v.type != JsType::Number)
        return kSf64NaN;
    return v.as.num.isInt ? Sf64FromI64(v.as.num.ival) : v.as.num.fval;
}

static bool BothInt(const JsValue& a, const JsValue& b, i64& x, i64& y)
{
    if (!a.IsNumber() || !b.IsNumber() || !a.as.num.isInt || !b.as.num.isInt)
        return false;
    x = a.as.num.ival;
    y = b.as.num.ival;
    return true;
}

static bool IsSafeIntVal(i64 x)
{
    return x >= -kSafeInt && x <= kSafeInt;
}

JsValue NumAdd(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && IsSafeIntVal(x + y)) // both are at most 2^53: no overflow
        return JsValue::Int(x + y);
    return JsValue::Float(Sf64Add(NumberToF64(a), NumberToF64(b)));
}

JsValue NumSub(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && IsSafeIntVal(x - y))
        return JsValue::Int(x - y);
    return JsValue::Float(Sf64Sub(NumberToF64(a), NumberToF64(b)));
}

JsValue NumMul(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y))
    {
        constexpr i64 kFactor = 3037000499LL; // its square fits in i64
        if (x > -kFactor && x < kFactor && y > -kFactor && y < kFactor)
        {
            const i64 r = x * y;
            if (r == 0 && (x < 0 || y < 0))
                return NegZero();
            if (IsSafeIntVal(r))
                return JsValue::Int(r);
        }
    }
    return JsValue::Float(Sf64Mul(NumberToF64(a), NumberToF64(b)));
}

JsValue NumDiv(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && y != 0 && x != 0 && (x % y) == 0)
        return JsValue::Int(x / y);
    return JsValue::Float(Sf64Div(NumberToF64(a), NumberToF64(b)));
}

JsValue NumMod(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y) && y != 0)
    {
        const i64 r = x % y;
        return r == 0 && x < 0 ? NegZero() : JsValue::Int(r);
    }
    return JsValue::Float(Sf64Rem(NumberToF64(a), NumberToF64(b)));
}

JsValue NumNeg(const JsValue& a)
{
    if (a.IsNumber() && a.as.num.isInt)
        return a.as.num.ival == 0 ? NegZero() : JsValue::Int(-a.as.num.ival);
    return JsValue::Float(Sf64Neg(NumberToF64(a)));
}

JsValue NumPow(const JsValue& base, const JsValue& exp)
{
    // Small integer powers without the logarithm.
    i64 b, e;
    if (BothInt(base, exp, b, e) && e >= 0 && e < 64)
    {
        const u64 mag = static_cast<u64>(b < 0 ? -b : b);
        u64 r = 1;
        i64 k = 0;
        for (; k < e; ++k)
        {
            if (mag != 0 && r > static_cast<u64>(kSafeInt) / mag)
                break;
            r *= mag;
        }
        if (k == e)
            return JsValue::Int(b < 0 && (e & 1) != 0 ? -static_cast<i64>(r) : static_cast<i64>(r));
    }
    return JsValue::Float(Sf64Pow(NumberToF64(base), NumberToF64(exp)));
}

u32 NumToU32(const JsValue& v)
{
    if (v.as.num.isInt)
        return static_cast<u32>(static_cast<u64>(v.as.num.ival)); // two's complement: already modulo 2^32
    return Sf64ToU32Wrap(v.as.num.fval);
}

bool NumIsNaN(const JsValue& v)
{
    return v.type == JsType::Number && !v.as.num.isInt && Sf64IsNaN(v.as.num.fval);
}

int NumCompare(const JsValue& a, const JsValue& b)
{
    i64 x, y;
    if (BothInt(a, b, x, y))
        return x < y ? -1 : (x > y ? 1 : 0);
    const Sf64 fa = NumberToF64(a), fb = NumberToF64(b);
    if (Sf64IsNaN(fa) || Sf64IsNaN(fb))
        return 2;
    if (Sf64Equal(fa, fb))
        return 0;
    return Sf64LessThan(fa, fb) ? -1 : 1;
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
        return !Sf64IsZero(v.as.num.fval) && !Sf64IsNaN(v.as.num.fval);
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
