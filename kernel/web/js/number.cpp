#include "util/random.h"
#include "util/soft_double.h"
#include "util/string.h"
#include "web/js/builtins.h"
#include "web/js/interp.h"

/*
 * DuetOS -- kernel/web/js: the Number type's text forms (ECMA-262 6.1.6.1.20
 * and 21.1.3) and Math. The arithmetic itself is in value.cpp on top of
 * util/soft_double.h.
 */

namespace duetos::web::js
{

using namespace duetos::core;

namespace
{

constexpr char kDigitChars[] = "0123456789abcdefghijklmnopqrstuvwxyz";
constexpr Sf64 kF64One = {0x3FF0000000000000ULL};
constexpr Sf64 kF64Half = {0x3FE0000000000000ULL};

// A fixed buffer that ignores what does not fit.
struct TextOut
{
    char* data;
    u32 cap;
    u32 len = 0;

    void Put(char c)
    {
        if (len < cap)
            data[len++] = c;
    }
    void Put(const char* s)
    {
        for (; *s; ++s)
            Put(*s);
    }
    void Put(const char* s, u32 n)
    {
        for (u32 i = 0; i < n; ++i)
            Put(s[i]);
    }
    void Fill(char c, i64 n)
    {
        for (i64 i = 0; i < n; ++i)
            Put(c);
    }
    void PutU64(u64 v, u32 radix)
    {
        char tmp[64];
        u32 t = 0;
        do
        {
            tmp[t++] = kDigitChars[v % radix];
            v /= radix;
        } while (v != 0);
        while (t != 0)
            Put(tmp[--t]);
    }
    // d[.ddd]e+x
    void PutExponential(const char* digits, u32 n, i32 exp)
    {
        Put(digits[0]);
        if (n > 1)
        {
            Put('.');
            Put(digits + 1, n - 1);
        }
        Put('e');
        Put(exp < 0 ? '-' : '+');
        PutU64(static_cast<u64>(exp < 0 ? -exp : exp), 10);
    }
};

Sf64 F64(const JsValue& v)
{
    return NumberToF64(v);
}

Result<JsValue> NumberText(Interp& I, const JsValue& v)
{
    char buf[kNumberTextMax];
    return MakeStrVal(I.arena, buf, ValueToChars(v, buf, kNumberTextMax));
}

bool IsFiniteNumber(const JsValue& v)
{
    return v.as.num.isInt || Sf64IsFinite(v.as.num.fval);
}

// The digit-count argument of toFixed and its kin: ToIntegerOrInfinity, then
// -1 for everything outside [min, 100].
Result<i64> DigitCountArg(Interp& I, const JsValue& arg, i64 min)
{
    if (arg.type == JsType::Undefined)
        return min == 0 ? 0LL : -1LL;
    JS_TRY_ASSIGN(const JsValue n, ToNumber(I, arg));
    const i64 count = n.as.num.isInt ? n.as.num.ival : Sf64ToI64(n.as.num.fval);
    return count >= min && count <= 100 ? count : -1LL;
}

Result<JsValue> DigitCountError(Interp& I, const char* msg)
{
    return ThrowRangeError(I, msg, ErrorCode::InvalidArgument);
}

Result<JsValue> NumToFixed(Interp& I, const JsValue& x, const JsValue& arg)
{
    JS_TRY_ASSIGN(const i64 places, DigitCountArg(I, arg, 0));
    if (places < 0)
        return DigitCountError(I, "toFixed() digits argument must be between 0 and 100");
    constexpr Sf64 k1e21 = {0x444B1AE4D6E2EF50ULL};
    if (!IsFiniteNumber(x) || !Sf64LessThan(Sf64Abs(F64(x)), k1e21))
        return NumberText(I, x);
    char buf[144];
    TextOut out{buf, sizeof(buf)};
    if (x.as.num.isInt)
    {
        const i64 v = x.as.num.ival;
        if (v < 0)
            out.Put('-');
        out.PutU64(v < 0 ? static_cast<u64>(-(v + 1)) + 1u : static_cast<u64>(v), 10);
        if (places != 0)
            out.Put('.');
        out.Fill('0', places);
        return MakeStrVal(I.arena, buf, out.len);
    }
    const Sf64 f = x.as.num.fval;
    if (Sf64IsNegative(f) && !Sf64IsZero(f))
        out.Put('-');
    char digits[128];
    i32 point = 0;
    const u32 n = Sf64IsZero(f)
                      ? 0
                      : Sf64RoundedDigits(Sf64Abs(f), true, static_cast<u32>(places), digits, sizeof(digits), point);
    I.ChargeBulk(kNumberTextItems);
    // The digits end `places` after the point, so `n - places` stand before it.
    const u32 whole = n > places ? n - static_cast<u32>(places) : 0;
    if (whole == 0)
        out.Put('0');
    out.Put(digits, whole);
    if (places != 0)
    {
        out.Put('.');
        out.Fill('0', places - static_cast<i64>(n - whole));
        out.Put(digits + whole, n - whole);
    }
    return MakeStrVal(I.arena, buf, out.len);
}

Result<JsValue> NumToPrecision(Interp& I, const JsValue& x, const JsValue& arg)
{
    if (arg.type == JsType::Undefined)
        return NumberText(I, x);
    JS_TRY_ASSIGN(const i64 p, DigitCountArg(I, arg, 1));
    if (!IsFiniteNumber(x))
        return NumberText(I, x);
    if (p < 0)
        return DigitCountError(I, "toPrecision() argument must be between 1 and 100");
    const Sf64 f = F64(x);
    char digits[100];
    i32 point = 1;
    const u32 n = static_cast<u32>(p);
    if (Sf64IsZero(f))
        memset(digits, '0', n);
    else
        Sf64RoundedDigits(Sf64Abs(f), false, n, digits, sizeof(digits), point);
    I.ChargeBulk(kNumberTextItems);
    char buf[144];
    TextOut out{buf, sizeof(buf)};
    if (Sf64IsNegative(f) && !Sf64IsZero(f))
        out.Put('-');
    const i32 exp = point - 1;
    if (exp < -6 || exp >= p)
    {
        out.PutExponential(digits, n, exp);
    }
    else if (point <= 0)
    {
        out.Put("0.");
        out.Fill('0', -point);
        out.Put(digits, n);
    }
    else
    {
        const u32 whole = static_cast<u32>(point);
        out.Put(digits, whole);
        if (whole < n)
        {
            out.Put('.');
            out.Put(digits + whole, n - whole);
        }
    }
    return MakeStrVal(I.arena, buf, out.len);
}

Result<JsValue> NumToExponential(Interp& I, const JsValue& x, const JsValue& arg)
{
    JS_TRY_ASSIGN(const i64 places, DigitCountArg(I, arg, 0));
    if (!IsFiniteNumber(x))
        return NumberText(I, x);
    if (places < 0)
        return DigitCountError(I, "toExponential() argument must be between 0 and 100");
    const Sf64 f = F64(x);
    char digits[101];
    i32 point = 1;
    u32 n = static_cast<u32>(places) + 1u;
    if (Sf64IsZero(f))
    {
        memset(digits, '0', n);
    }
    else if (arg.type == JsType::Undefined)
    {
        char shortest[kSf64ShortestMax];
        n = Sf64ShortestDigits(Sf64Abs(f), shortest, point);
        memcpy(digits, shortest, n);
    }
    else
    {
        Sf64RoundedDigits(Sf64Abs(f), false, n, digits, sizeof(digits), point);
    }
    I.ChargeBulk(kNumberTextItems);
    char buf[144];
    TextOut out{buf, sizeof(buf)};
    if (Sf64IsNegative(f) && !Sf64IsZero(f))
        out.Put('-');
    out.PutExponential(digits, n, point - 1);
    return MakeStrVal(I.arena, buf, out.len);
}

u32 DigitOf(char c)
{
    return static_cast<u32>(c <= '9' ? c - '0' : c - 'a' + 10);
}

// A fraction or a value above 2^53 in another base than 10: digits until they
// tell the number from its neighbours.
Result<JsValue> RadixText(Interp& I, Sf64 f, u32 radix)
{
    // 2^1024 has 1024 binary digits before the point, 2^-1074 has 1074 after it.
    constexpr u32 kWhole = 1030, kFraction = 1100;
    char* const buf = static_cast<char*>(I.arena.Alloc(kWhole + kFraction, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    const bool neg = Sf64IsNegative(f);
    f = Sf64Abs(f);
    const Sf64 base = Sf64FromU64(radix);
    Sf64 whole = Sf64Floor(f);
    Sf64 rest = Sf64Sub(f, whole);
    // Half the distance to the next number, but at least the smallest number.
    Sf64 delta = Sf64Mul(kF64Half, Sf64Sub(Sf64{f.bits + 1}, f));
    if (Sf64IsZero(delta) || !Sf64IsFinite(delta))
        delta = Sf64{1};
    u32 end = kWhole; // the point goes to buf[kWhole], digits follow
    if (!Sf64LessThan(rest, delta))
    {
        buf[end++] = '.';
        do
        {
            rest = Sf64Mul(rest, base);
            delta = Sf64Mul(delta, base);
            const u32 digit = static_cast<u32>(Sf64ToI64(rest));
            buf[end++] = kDigitChars[digit];
            rest = Sf64Sub(rest, Sf64FromU64(digit));
            const bool upper = Sf64LessThan(kF64Half, rest) || (Sf64Equal(rest, kF64Half) && (digit & 1u) != 0);
            if (upper && Sf64LessThan(kF64One, Sf64Add(rest, delta)))
            {
                // Round up; a digit that overflows is dropped.
                while (--end != kWhole && DigitOf(buf[end]) + 1u == radix)
                {
                }
                if (end == kWhole)
                    whole = Sf64Add(whole, kF64One);
                else
                {
                    buf[end] = kDigitChars[DigitOf(buf[end]) + 1u];
                    ++end;
                }
                break;
            }
        } while (!Sf64LessThan(rest, delta) && end < kWhole + kFraction);
    }
    u32 begin = kWhole;
    constexpr Sf64 k2e53 = {0x4340000000000000ULL};
    // Digits below the precision of the value are zeros. These are the steps,
    // and so the digits, of V8; ECMA-262 leaves them to the implementation.
    for (Sf64 q = Sf64Div(whole, base); !Sf64LessThan(q, k2e53) && begin > 64; q = Sf64Div(whole, base))
    {
        whole = q;
        buf[--begin] = '0';
    }
    do
    {
        const Sf64 rem = Sf64Rem(whole, base);
        buf[--begin] = kDigitChars[static_cast<u32>(Sf64ToI64(rem))];
        whole = Sf64Div(Sf64Sub(whole, rem), base);
    } while (Sf64LessThan(kSf64Zero, whole));
    if (neg)
        buf[--begin] = '-';
    I.ChargeBulk(static_cast<u64>(end - begin) * 16u);
    return MakeStrVal(I.arena, buf + begin, end - begin);
}

Result<JsValue> NumToString(Interp& I, const JsValue& x, const JsValue& arg)
{
    i64 radix = 10;
    if (arg.type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(const JsValue r, ToNumber(I, arg));
        radix = r.as.num.isInt ? r.as.num.ival : Sf64ToI64(r.as.num.fval);
        if (radix < 2 || radix > 36)
            return DigitCountError(I, "toString() radix argument must be between 2 and 36");
    }
    if (radix == 10 || !IsFiniteNumber(x))
        return NumberText(I, x);
    if (!x.as.num.isInt && !Sf64IsZero(x.as.num.fval))
        return RadixText(I, x.as.num.fval, static_cast<u32>(radix));
    const i64 v = x.as.num.isInt ? x.as.num.ival : 0;
    char buf[72];
    TextOut out{buf, sizeof(buf)};
    if (v < 0)
        out.Put('-');
    out.PutU64(v < 0 ? static_cast<u64>(-(v + 1)) + 1u : static_cast<u64>(v), static_cast<u32>(radix));
    return MakeStrVal(I.arena, buf, out.len);
}

// ---- Math ----

Result<JsValue> MathMinMax(Interp& I, const JsValue* args, u32 argc, bool wantMax)
{
    Sf64 best = wantMax ? Sf64Neg(kSf64Inf) : kSf64Inf;
    JsValue result = JsValue::Float(best);
    bool nan = false;
    for (u32 i = 0; i < argc; ++i) // every argument is converted, also after a NaN
    {
        JS_TRY_ASSIGN(const JsValue v, ToNumber(I, args[i]));
        nan = nan || NumIsNaN(v);
        const int order = nan ? 0 : NumCompare(v, result);
        // -0 counts as less than +0.
        const bool zeroWins = order == 0 && !nan && !v.as.num.isInt != wantMax && Sf64IsZero(F64(v));
        if ((wantMax ? order > 0 : order < 0) || zeroWins)
            result = v;
    }
    return nan ? JsValue::Float(kSf64NaN) : result;
}

Result<JsValue> MathHypot(Interp& I, const JsValue* args, u32 argc)
{
    if (argc == 0)
        return JsValue::Int(0);
    Sf64* mags = I.arena.NewArray<Sf64>(argc); // each argument is converted once
    if (!mags)
        return Err{ErrorCode::OutOfMemory};
    Sf64 largest = kSf64Zero;
    bool nan = false;
    for (u32 i = 0; i < argc; ++i)
    {
        JS_TRY_ASSIGN(const JsValue v, ToNumber(I, args[i]));
        mags[i] = Sf64Abs(F64(v));
        nan = nan || Sf64IsNaN(mags[i]);
        if (Sf64LessThan(largest, mags[i]))
            largest = mags[i];
    }
    if (Sf64IsInf(largest))
        return JsValue::Float(largest); // even beside a NaN
    if (nan)
        return JsValue::Float(kSf64NaN);
    if (Sf64IsZero(largest))
        return JsValue::Int(0);
    // Scale by a power of two near the largest, which rounds nothing, so that no
    // square overflows or vanishes.
    const u64 field = largest.bits >> 52;
    const u64 scale = field < 1 ? 1 : (field > 2045 ? 2045 : field); // whose reciprocal is a normal number too
    const Sf64 down = {(2046u - scale) << 52};
    const Sf64 up = {scale << 52};
    Sf64 total = kSf64Zero;
    for (u32 i = 0; i < argc; ++i)
    {
        const Sf64 q = Sf64Mul(mags[i], down);
        total = Sf64Add(total, Sf64Mul(q, q));
    }
    return JsValue::Float(Sf64Mul(Sf64Sqrt(total), up));
}

} // namespace

u32 WriteNumberText(Sf64 v, char* out, u32 cap)
{
    TextOut t{out, cap};
    if (Sf64IsNaN(v))
    {
        t.Put("NaN");
        return t.len;
    }
    if (Sf64IsZero(v))
    {
        t.Put('0'); // -0 as well
        return t.len;
    }
    if (Sf64IsNegative(v))
        t.Put('-');
    if (Sf64IsInf(v))
    {
        t.Put("Infinity");
        return t.len;
    }
    char digits[kSf64ShortestMax];
    i32 point = 0;
    const u32 n = Sf64ShortestDigits(Sf64Abs(v), digits, point);
    const i32 count = static_cast<i32>(n);
    if (point > 21 || point <= -6)
    {
        t.PutExponential(digits, n, point - 1);
    }
    else if (point <= 0)
    {
        t.Put("0.");
        t.Fill('0', -point);
        t.Put(digits, n);
    }
    else if (count <= point)
    {
        t.Put(digits, n);
        t.Fill('0', point - count);
    }
    else
    {
        t.Put(digits, static_cast<u32>(point));
        t.Put('.');
        t.Put(digits + point, static_cast<u32>(count - point));
    }
    return t.len;
}

Result<JsValue> CallNumberNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsValue a0 = argc > 0 ? args[0] : JsValue::Undefined();
    switch (id)
    {
    case kNumToFixed:
    case kNumToString:
    case kExtNumToPrecision:
    case kExtNumToExponential:
        if (!recv.IsNumber())
            return ThrowTypeError(I, "Number.prototype method called on a value that is not a number");
        if (id == kNumToFixed)
            return NumToFixed(I, recv, a0);
        if (id == kNumToString)
            return NumToString(I, recv, a0);
        return id == kExtNumToPrecision ? NumToPrecision(I, recv, a0) : NumToExponential(I, recv, a0);
    // The Number predicates convert nothing: anything but a number is false.
    case kExtNumIsInteger:
        return JsValue::Bool(a0.IsNumber() && (a0.as.num.isInt || Sf64IsIntegral(a0.as.num.fval)));
    case kExtNumIsSafeInteger:
        return JsValue::Bool(a0.IsNumber() &&
                             (a0.as.num.isInt ? a0.as.num.ival > -(1LL << 53) && a0.as.num.ival < (1LL << 53)
                                              : Sf64IsZero(a0.as.num.fval)));
    case kExtNumIsFinite:
        return JsValue::Bool(a0.IsNumber() && IsFiniteNumber(a0));
    case kExtNumIsNaN:
        return JsValue::Bool(NumIsNaN(a0));
    case kMathMax:
    case kMathMin:
        return MathMinMax(I, args, argc, id == kMathMax);
    case kExtMathHypot:
        return MathHypot(I, args, argc);
    case kMathRandom:
        // 53 random bits: every multiple of 2^-53 in [0, 1), never 1.
        return JsValue::Float(Sf64Mul(Sf64FromU64(RandomU64() >> 11), Sf64{0x3CA0000000000000ULL}));
    default:
        break;
    }
    JS_TRY_ASSIGN(const JsValue num, ToNumber(I, a0));
    if (id == kMathPow)
    {
        JS_TRY_ASSIGN(const JsValue exp, ToNumber(I, argc > 1 ? args[1] : JsValue::Undefined()));
        return NumPow(num, exp);
    }
    if (num.as.num.isInt)
    {
        switch (id)
        {
        case kMathFloor:
        case kMathCeil:
        case kMathRound:
        case kExtMathTrunc:
            return num;
        case kMathAbs:
            return num.as.num.ival < 0 ? NumNeg(num) : num;
        default:
            break;
        }
    }
    const Sf64 x = F64(num);
    switch (id)
    {
    case kMathFloor:
        return JsValue::Float(Sf64Floor(x));
    case kMathCeil:
        return JsValue::Float(Sf64Ceil(x));
    case kMathRound:
        return JsValue::Float(Sf64RoundHalfUp(x));
    case kExtMathTrunc:
        return JsValue::Float(Sf64Trunc(x));
    case kMathAbs:
        return JsValue::Float(Sf64Abs(x));
    case kExtMathSign:
        if (Sf64IsNaN(x) || Sf64IsZero(x))
            return num; // -0 stays
        return JsValue::Int(Sf64IsNegative(x) ? -1 : 1);
    case kMathSqrt:
        return JsValue::Float(Sf64Sqrt(x));
    default:
        break;
    }
    I.ChargeBulk(kElementaryFnItems);
    switch (id)
    {
    case kMathSin:
        return JsValue::Float(Sf64Sin(x));
    case kMathCos:
        return JsValue::Float(Sf64Cos(x));
    case kMathTan:
        return JsValue::Float(Sf64Tan(x));
    case kMathLog:
        return JsValue::Float(Sf64Log(x));
    case kMathExp:
        return JsValue::Float(Sf64Exp(x));
    case kExtMathLog2:
        return JsValue::Float(Sf64Log2(x));
    case kExtMathLog10:
        return JsValue::Float(Sf64Log10(x));
    default: // kExtMathCbrt
        return JsValue::Float(Sf64Cbrt(x));
    }
}

} // namespace duetos::web::js
