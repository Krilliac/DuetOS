#include "web/js/interp.h"

#include "util/string.h"
#include "web/js/builtins.h"
#include "web/js/regexp.h"
#include "web/js/utf16.h"

/*
 * DuetOS — kernel/web/js: value <-> text conversion, equality, and
 * numeric-text parsing. Split out of interp.cpp to keep the tree-walker
 * (interp.cpp) focused purely on AST evaluation.
 *
 * Covers:
 *   - MakeString / ToJsString / ValueToChars  (value -> JS string)
 *   - TypeofString
 *   - StrictEquals / LooseEquals              (=== and == semantics)
 *   - ParseNumberText                          (numeric-literal parse)
 *
 * See value.h for the two stored forms of a number.
 */

namespace duetos::web::js
{

using namespace duetos::core;

// Bounds-checked string length narrowing (`usize` -> `u32`) for MSVC `/W4 /WX`
// and Clang `-Wconversion` cleanliness.
static u32 StrLenU32(const char* s)
{
    const duetos::usize len = duetos::core::StrLen(s);
    return len > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<u32>(len);
}

// ----------------------- string helpers -----------------------

JsString* MakeString(Arena& a, const char* s, u32 n)
{
    JsString* js = a.New<JsString>();
    if (!js)
        return nullptr;
    char* buf = static_cast<char*>(a.Alloc(static_cast<u64>(n) + 1u, 1));
    if (!buf)
        return nullptr;
    const u32 outLen = CanonicalizeWtf8Copy(s, n, buf);
    buf[outLen] = '\0';
    js->data = buf;
    js->len = outLen;
    return js;
}

void ConsoleBuf::PutZ(const char* s)
{
    while (*s)
        PutC(*s++);
}

// Write an i64 as decimal. Returns chars written.
static u32 WriteI64(i64 v, char* out, u32 cap)
{
    if (cap == 0)
        return 0;
    char tmp[24];
    u32 t = 0;
    bool neg = v < 0;
    u64 mag = neg ? (u64(-(v + 1)) + 1) : u64(v);
    if (mag == 0)
        tmp[t++] = '0';
    while (mag)
    {
        tmp[t++] = char('0' + (mag % 10));
        mag /= 10;
    }
    u32 o = 0;
    if (neg && o < cap)
        out[o++] = '-';
    while (t && o < cap)
        out[o++] = tmp[--t];
    return o;
}

// ----------------------- catchable error helpers -----------------------

JsValue MakeErrorObject(Interp& I, const char* name, const char* msg)
{
    JsObject* o = ObjNew(I.arena, false);
    if (!o)
        return JsValue::Undefined();
    o->proto = I.errorProto ? I.errorProto : I.objectProto;
    const char* n = name ? name : "Error";
    const char* m = msg ? msg : "";
    JsString* ns = MakeString(I.arena, n, StrLenU32(n));
    JsString* ms = MakeString(I.arena, m, StrLenU32(m));
    if (!ns || !ms)
        return JsValue::Undefined();
    if (!ObjSet(o, I.arena, "name", 4, JsValue::Str(ns)))
        return JsValue::Undefined();
    if (!ObjSet(o, I.arena, "message", 7, JsValue::Str(ms)))
        return JsValue::Undefined();
    return JsValue::Obj(o);
}

Result<JsValue> ThrowError(Interp& I, const char* name, const char* msg, ErrorCode uncaughtCode)
{
    JsValue errObj = MakeErrorObject(I, name, msg);
    if (errObj.type != JsType::Object)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::OutOfMemory};
    }
    I.pendingThrow = errObj;
    I.hasPendingThrow = true;
    return Err{uncaughtCode};
}

Result<JsValue> ThrowTypeError(Interp& I, const char* msg)
{
    return ThrowError(I, "TypeError", msg, ErrorCode::BadState);
}

Result<JsValue> ThrowRangeError(Interp& I, const char* msg, ErrorCode uncaughtCode)
{
    return ThrowError(I, "RangeError", msg, uncaughtCode);
}

// ----------------------- object-to-primitive -----------------------

// Is this value a JS primitive (neither Object nor Function)?
// Used to validate the return value of [Symbol.toPrimitive], valueOf(), and
// toString() per ES2023 §7.1.1 (a Function is an Object, not a primitive).
static bool IsPrimitiveValue(const JsValue& v)
{
    return v.type != JsType::Object && v.type != JsType::Function;
}

// Invoke a callable JsValue with the given receiver and args,
// dispatching native / host-callback / JS-closure exactly as EvalCall
// does. Used to drive [Symbol.toPrimitive](hint) / valueOf() / toString().
static Result<JsValue> CallCoercionMethod(Interp& I, const JsValue& callee, const JsValue& recv, const JsValue* args,
                                          u32 argc)
{
    if (!I.Tick())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (NativeStackLow())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Overflow};
    }
    if (I.nativeDepth >= kMaxNativeReentry)
        return ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
    NativeDepthGuard guard(I);

    JsFunction* fn = callee.as.fn;
    if (!fn)
        return ThrowTypeError(I, "Value is not a function");
    if (fn->nativeId == kNativeCallback && fn->nativeCall)
    {
        I.arena.Poison(); // DP-13: host callback may retain JsValues in C++ state
        return fn->nativeCall(I, recv, args, argc, fn->nativeCtx);
    }
    if (fn->nativeId != 0)
        return CallNative(I, fn->nativeId, recv, args, argc);
    return CallFunction(I, fn, args, argc, recv);
}

// ES2023 §7.1.1 ToPrimitive(input, preferredType):
//   1. Primitives return unchanged.
//   2. Check own/inherited `[Symbol.toPrimitive]` first. If present and
//      neither null nor undefined, it must be callable and return a
//      primitive (otherwise throws a catchable TypeError), receiving the
//      hint string `"default"`, `"number"`, or `"string"`.
//   3. Otherwise fall back to OrdinaryToPrimitive (`toString`/`valueOf`
//      for `"string"` hint; `valueOf`/`toString` for `"number"`/`"default"`
//      hint). If neither method returns a primitive, throw a catchable
//      TypeError.
Result<JsValue> ToPrimitive(Interp& I, const JsValue& v, PrimHint hint)
{
    if (v.type != JsType::Object)
        return v;
    if (!v.as.obj)
        return ThrowTypeError(I, "Cannot convert object to primitive value");

    JS_TRY_ASSIGN(JsValue exotic, GetSymbolMember(I, v, kSymToPrimitive));
    if (exotic.type != JsType::Undefined && exotic.type != JsType::Null)
    {
        if (!exotic.IsCallable())
            return ThrowTypeError(I, "Symbol.toPrimitive is not a function");
        const char* hintText = "default";
        if (hint == PrimHint::Number)
            hintText = "number";
        else if (hint == PrimHint::String)
            hintText = "string";
        JsString* hintStr = MakeString(I.arena, hintText, StrLenU32(hintText));
        if (!hintStr)
            return Err{ErrorCode::OutOfMemory};
        JsValue arg = JsValue::Str(hintStr);
        JS_TRY_ASSIGN(JsValue res, CallCoercionMethod(I, exotic, v, &arg, 1));
        if (!IsPrimitiveValue(res))
            return ThrowTypeError(I, "Cannot convert object to primitive value");
        return res;
    }

    // ES2023 §21.4.4.45 Date.prototype[@@toPrimitive]: Date objects treat
    // "default" hint as "string" (toString -> valueOf), while "number" hint
    // still prefers valueOf -> toString.
    const bool isDateDefault = (hint == PrimHint::Default && v.as.obj != nullptr && v.as.obj->isDate);
    const bool preferString = (hint == PrimHint::String || isDateDefault);
    const char* order[2];
    if (preferString)
    {
        order[0] = "toString";
        order[1] = "valueOf";
    }
    else
    {
        order[0] = "valueOf";
        order[1] = "toString";
    }

    for (u32 i = 0; i < 2; ++i)
    {
        const char* name = order[i];
        u32 nameLen = StrLenU32(name);
        JS_TRY_ASSIGN(JsValue method, GetMember(I, v, name, nameLen));
        if (!method.IsCallable())
            continue;
        JS_TRY_ASSIGN(JsValue r, CallCoercionMethod(I, method, v, nullptr, 0));
        if (IsPrimitiveValue(r))
            return r;
    }

    return ThrowTypeError(I, "Cannot convert object to primitive value");
}

Result<JsValue> ToPrimitive(Interp& I, const JsValue& v, bool stringHint)
{
    return ToPrimitive(I, v, stringHint ? PrimHint::String : PrimHint::Default);
}

static constexpr u32 kMaxValueToCharsDepth = 32;

static u32 ValueToCharsRec(const JsValue& v, char* out, u32 cap, const JsObject** visited, u32 depth)
{
    if (cap == 0)
        return 0;
    auto lit = [&](const char* s) -> u32
    {
        u32 i = 0;
        for (; s[i] && i < cap; ++i)
            out[i] = s[i];
        return i;
    };
    switch (v.type)
    {
    case JsType::Undefined:
        return lit("undefined");
    case JsType::Null:
        return lit("null");
    case JsType::Boolean:
        return lit(v.as.boolean ? "true" : "false");
    case JsType::Number:
        if (v.as.num.isInt)
            return WriteI64(v.as.num.ival, out, cap);
        return WriteNumberText(v.as.num.fval, out, cap);
    case JsType::String:
    {
        if (!v.as.str)
            return 0;
        u32 n = v.as.str->len < cap ? v.as.str->len : cap;
        for (u32 i = 0; i < n; ++i)
            out[i] = v.as.str->data[i];
        return n;
    }
    case JsType::Function:
        return lit("function");
    case JsType::Symbol:
    {
        u32 o = lit("Symbol(");
        if (v.as.sym && v.as.sym->desc)
        {
            for (u32 i = 0; i < v.as.sym->descLen && o < cap; ++i)
                out[o++] = v.as.sym->desc[i];
        }
        if (o < cap)
            out[o++] = ')';
        return o;
    }
    case JsType::Object:
    {
        // An arguments object is stored as an Array but is not one.
        if (v.as.obj && v.as.obj->isArguments)
            return lit("[object Arguments]");
        if (v.as.obj && v.as.obj->isArray)
        {
            if (depth >= kMaxValueToCharsDepth)
                return 0;
            for (u32 d = 0; d < depth; ++d)
                if (visited[d] == v.as.obj)
                    return 0; // cyclic array -> "" per ES2023
            visited[depth] = v.as.obj;
            // join elements with ',' like Array.toString
            u32 o = 0;
            for (u32 i = 0; i < v.as.obj->length && o < cap; ++i)
            {
                if (i)
                    out[o++] = ',';
                o += ValueToCharsRec(v.as.obj->elems[i], out + o, cap - o, visited, depth + 1);
            }
            return o;
        }
        // A RegExp stringifies as /source/flags (its JsRegExp payload),
        // matching RegExp.prototype.toString.
        if (v.as.obj && v.as.obj->regexp)
        {
            const JsRegExp* re = v.as.obj->regexp;
            u32 o = 0;
            if (o < cap)
                out[o++] = '/';
            for (u32 i = 0; i < re->sourceLen && o < cap; ++i)
                out[o++] = re->source[i];
            if (o < cap)
                out[o++] = '/';
            for (u32 i = 0; i < re->flagsLen && o < cap; ++i)
                out[o++] = re->flags[i];
            return o;
        }
        return lit("[object Object]");
    }
    }
    return 0;
}

u32 ValueToChars(const JsValue& v, char* out, u32 cap)
{
    const JsObject* visited[kMaxValueToCharsDepth];
    return ValueToCharsRec(v, out, cap, visited, 0);
}

Result<JsString*> ToJsStringResult(Interp& I, const JsValue& v)
{
    if (v.type == JsType::String)
    {
        if (!v.as.str)
            return Err{ErrorCode::OutOfMemory};
        return v.as.str;
    }
    if (v.type == JsType::Symbol)
    {
        Result<JsValue> te = ThrowTypeError(I, "Cannot convert a Symbol value to a string");
        return Err{te.error()};
    }
    JsValue prim = v;
    if (v.type == JsType::Object)
    {
        JS_TRY_ASSIGN(JsValue p, ToPrimitive(I, v, PrimHint::String));
        prim = p;
        if (prim.type == JsType::Symbol)
        {
            Result<JsValue> te = ThrowTypeError(I, "Cannot convert a Symbol value to a string");
            return Err{te.error()};
        }
    }
    if (prim.type == JsType::String)
    {
        if (!prim.as.str)
            return Err{ErrorCode::OutOfMemory};
        return prim.as.str;
    }
    if (prim.type == JsType::Number && !prim.as.num.isInt)
        I.ChargeBulk(kNumberTextItems);
    char buf[256];
    u32 n = ValueToChars(prim, buf, static_cast<u32>(sizeof(buf)));
    JsString* s = MakeString(I.arena, buf, n);
    if (!s)
        return Err{ErrorCode::OutOfMemory};
    return s;
}

JsString* ToJsString(Interp& I, const JsValue& v)
{
    if (v.type == JsType::String)
        return v.as.str;
    // An object coerces through ToPrimitive (string hint): a use
    // [Symbol.toPrimitive]/toString()/valueOf() wins over the structural form.
    // ToJsString has no Result channel, so a method error falls back to the
    // structural form without leaking a pending throw into unrelated callers.
    JsValue prim = v;
    if (v.type == JsType::Object)
    {
        const bool savedHas = I.hasPendingThrow;
        const JsValue savedVal = I.pendingThrow;
        Result<JsValue> p = ToPrimitive(I, v, PrimHint::String);
        if (p)
            prim = p.value();
        else
        {
            I.hasPendingThrow = savedHas;
            I.pendingThrow = savedVal;
        }
    }
    if (prim.type == JsType::String)
        return prim.as.str;
    if (prim.type == JsType::Number && !prim.as.num.isInt)
        I.ChargeBulk(kNumberTextItems);
    char buf[256];
    u32 n = ValueToChars(prim, buf, static_cast<u32>(sizeof(buf)));
    return MakeString(I.arena, buf, n);
}

const char* TypeofString(const JsValue& v)
{
    switch (v.type)
    {
    case JsType::Undefined:
        return "undefined";
    case JsType::Null:
        return "object"; // JS quirk
    case JsType::Boolean:
        return "boolean";
    case JsType::Number:
        return "number";
    case JsType::String:
        return "string";
    case JsType::Function:
        return "function";
    case JsType::Object:
        return "object";
    case JsType::Symbol:
        return "symbol";
    }
    return "undefined";
}

// ----------------------- equality -----------------------

static bool StrEq(const JsString* a, const JsString* b, u32& looked)
{
    looked = 0;
    if (a == b)
        return true;
    if (!a || !b)
        return (!a || a->len == 0) && (!b || b->len == 0);
    if (a->len == b->len)
    {
        while (looked < a->len && a->data[looked] == b->data[looked])
            ++looked;
        if (looked == a->len)
            return true;
    }
    if (JsStrIsAscii(a) && JsStrIsAscii(b))
        return false;
    // The second walk starts over: count the longer of the two.
    u32 decoded = 0;
    const bool equal = CompareStringsUtf16(a, b, &decoded) == 0;
    if (decoded > looked)
        looked = decoded;
    return equal;
}

bool StrictEquals(const JsValue& a, const JsValue& b, u32* looked)
{
    if (looked)
        *looked = 0;
    if (a.type != b.type)
        return false;
    switch (a.type)
    {
    case JsType::Undefined:
    case JsType::Null:
        return true;
    case JsType::Boolean:
        return a.as.boolean == b.as.boolean;
    case JsType::Number:
        return NumCompare(a, b) == 0;
    case JsType::String:
    {
        u32 compared = 0;
        const bool equal = StrEq(a.as.str, b.as.str, compared);
        if (looked)
            *looked = compared;
        return equal;
    }
    case JsType::Object:
        return a.as.obj == b.as.obj;
    case JsType::Function:
        return a.as.fn == b.as.fn;
    case JsType::Symbol:
        return a.as.sym && b.as.sym && a.as.sym->id == b.as.sym->id;
    }
    return false;
}

bool StrictEquals(Interp& I, const JsValue& a, const JsValue& b)
{
    u32 looked = 0;
    const bool equal = StrictEquals(a, b, &looked);
    I.ChargeBulk(looked);
    return equal;
}

int CompareStringsCharged(Interp& I, const JsString* a, const JsString* b)
{
    u32 looked = 0;
    const int order = CompareStringsUtf16(a, b, &looked);
    I.ChargeBulk(looked);
    return order;
}

static JsValue StringToNumberValue(Interp& I, const JsString* str);

// Loose == with full ToPrimitive / StringToNumber / Symbol semantics and
// exception propagation.
Result<bool> LooseEqualsResult(Interp& I, const JsValue& a, const JsValue& b)
{
    if (a.type == b.type)
        return StrictEquals(I, a, b);
    if ((a.type == JsType::Null && b.type == JsType::Undefined) ||
        (a.type == JsType::Undefined && b.type == JsType::Null))
        return true;

    // boolean -> number
    if (a.type == JsType::Boolean)
        return LooseEqualsResult(I, JsValue::Int(a.as.boolean ? 1 : 0), b);
    if (b.type == JsType::Boolean)
        return LooseEqualsResult(I, a, JsValue::Int(b.as.boolean ? 1 : 0));

    // number vs string
    if (a.type == JsType::Number && b.type == JsType::String)
    {
        const JsValue bn = StringToNumberValue(I, b.as.str);
        return NumCompare(a, bn) == 0;
    }
    if (a.type == JsType::String && b.type == JsType::Number)
        return LooseEqualsResult(I, b, a);

    // object vs (number/string/symbol): coerce object via ToPrimitive(default).
    if (a.type == JsType::Object && (b.type == JsType::Number || b.type == JsType::String || b.type == JsType::Symbol))
    {
        JS_TRY_ASSIGN(JsValue p, ToPrimitive(I, a, PrimHint::Default));
        return LooseEqualsResult(I, p, b);
    }
    if (b.type == JsType::Object && (a.type == JsType::Number || a.type == JsType::String || a.type == JsType::Symbol))
        return LooseEqualsResult(I, b, a);

    return false;
}

bool LooseEquals(Interp& I, const JsValue& a, const JsValue& b)
{
    const bool savedHas = I.hasPendingThrow;
    const JsValue savedVal = I.pendingThrow;
    Result<bool> r = LooseEqualsResult(I, a, b);
    if (r)
        return r.value();
    I.hasPendingThrow = savedHas;
    I.pendingThrow = savedVal;
    return false;
}

// ----------------------- number-text parse & ToNumber -----------------------

// Bytes of the white space or line terminator (ECMA-262 12.2, 12.3) that
// begins at `s`, 0 for anything else.
static u32 JsSpaceBytes(const char* s, u32 len)
{
    if (len == 0)
        return 0;
    const u8 a = static_cast<u8>(s[0]);
    if (a == ' ' || (a >= '\t' && a <= '\r'))
        return 1;
    if (len >= 2 && a == 0xC2u && static_cast<u8>(s[1]) == 0xA0u)
        return 2; // U+00A0
    if (len < 3)
        return 0;
    const u32 seq =
        (static_cast<u32>(a) << 16) | (static_cast<u32>(static_cast<u8>(s[1])) << 8) | static_cast<u8>(s[2]);
    const bool space = (seq >= 0xE28080u && seq <= 0xE2808Au) || // U+2000 .. U+200A
                       seq == 0xE280A8u || seq == 0xE280A9u ||   // U+2028, U+2029
                       seq == 0xE280AFu || seq == 0xE2819Fu ||   // U+202F, U+205F
                       seq == 0xE19A80u || seq == 0xE38080u ||   // U+1680, U+3000
                       seq == 0xEFBBBFu;                         // U+FEFF
    return space ? 3 : 0;
}

u32 LeadingJsSpace(const char* s, u32 len)
{
    u32 i = 0;
    while (const u32 n = JsSpaceBytes(s + i, len - i))
        i += n;
    return i;
}

void TrimJsSpace(const char* s, u32 len, u32& i, u32& e)
{
    i = LeadingJsSpace(s, len);
    e = len;
    for (u32 n = 1; n != 0;)
    {
        n = 0;
        for (u32 k = 1; k <= 3 && k <= e - i; ++k)
            if (JsSpaceBytes(s + e - k, k) == k)
                n = k;
        e -= n;
    }
}

static bool SliceEqLit(const char* s, u32 len, const char* lit)
{
    u32 n = StrLenU32(lit);
    if (len != n)
        return false;
    for (u32 i = 0; i < n; ++i)
        if (s[i] != lit[i])
            return false;
    return true;
}

static u32 DigitOf(char c)
{
    if (c >= '0' && c <= '9')
        return static_cast<u32>(c - '0');
    if (c >= 'a' && c <= 'z')
        return static_cast<u32>(c - 'a' + 10);
    if (c >= 'A' && c <= 'Z')
        return static_cast<u32>(c - 'A' + 10);
    return 0xFFu;
}

Sf64 DigitsToF64(const char* s, u32 len, u32 radix)
{
    if (radix == 10)
        return Sf64FromDecimal(s, len, 0);
    // v holds the leading digits. Once it is full, digits of a power of two
    // only move the exponent, and a lost bit that is set makes v odd: with at
    // least 58 bits in v that decides the rounding correctly.
    const bool exact = (radix & (radix - 1u)) == 0;
    const u32 bits = 31u - static_cast<u32>(__builtin_clz(radix));
    u64 v = 0;
    u64 shift = 0;
    Sf64 f = kSf64Zero;
    bool full = false;
    for (u32 i = 0; i < len; ++i)
    {
        const u32 d = DigitOf(s[i]);
        if (!full && v < (1ULL << 58))
        {
            v = v * radix + d;
            continue;
        }
        if (exact)
        {
            v |= d != 0 ? 1u : 0u;
            shift += bits;
        }
        else
        {
            // GAP: one rounding per digit past 2^58 in a base that is neither
            // 10 nor a power of two -- ECMA-262 allows it.
            f = Sf64Add(Sf64Mul(full ? f : Sf64FromU64(v), Sf64FromU64(radix)), Sf64FromU64(d));
            if (Sf64IsInf(f))
                return f;
        }
        full = true;
    }
    if (!full || !exact)
        return full ? f : Sf64FromU64(v);
    if (shift > 1023) // v is at least 2^58
        return kSf64Inf;
    return Sf64Mul(Sf64FromU64(v), Sf64{(shift + 1023u) << 52});
}

// Digits [start, end) of `radix`; false when one is missing or out of range.
static bool ParseRadixInt(const char* s, u32 start, u32 end, u32 radix, JsValue& out)
{
    if (start >= end)
        return false;
    for (u32 k = start; k < end; ++k)
        if (DigitOf(s[k]) >= radix)
            return false;
    out = JsValue::Float(DigitsToF64(s + start, end - start, radix));
    return true;
}

bool ParseNumberText(const char* s, u32 len, JsValue& out)
{
    if (!s)
        return false;
    u32 i = 0;
    u32 e = len;
    TrimJsSpace(s, len, i, e);
    if (i >= e)
        return false;

    const bool sawSign = s[i] == '+' || s[i] == '-';
    const bool neg = s[i] == '-';
    if (sawSign)
        ++i;
    if (SliceEqLit(s + i, e - i, "Infinity"))
    {
        out = JsValue::Float(neg ? Sf64Neg(kSf64Inf) : kSf64Inf);
        return true;
    }

    // Unsigned 0x/0X (hex), 0b/0B (binary), 0o/0O (octal) per ES2023 StringNumericLiteral.
    if (!sawSign && e - i > 2 && s[i] == '0')
    {
        const char p = s[i + 1];
        if (p == 'x' || p == 'X')
            return ParseRadixInt(s, i + 2, e, 16, out);
        if (p == 'b' || p == 'B')
            return ParseRadixInt(s, i + 2, e, 2, out);
        if (p == 'o' || p == 'O')
            return ParseRadixInt(s, i + 2, e, 8, out);
    }

    // Digits with at most one '.', then an exponent.
    const u32 start = i;
    bool sawDot = false;
    u32 digits = 0;
    u64 small = 0; // the value while it is an integer below 10^15
    for (; i < e; ++i)
    {
        const char c = s[i];
        if (c == '.' && !sawDot)
        {
            sawDot = true;
            continue;
        }
        if (c < '0' || c > '9')
            break;
        ++digits;
        if (digits <= 15)
            small = small * 10u + static_cast<u64>(c - '0');
    }
    if (digits == 0)
        return false;
    const u32 mantissaEnd = i;
    i64 exp10 = 0;
    if (i < e)
    {
        if (s[i] != 'e' && s[i] != 'E')
            return false;
        ++i;
        const bool expNeg = i < e && s[i] == '-';
        if (i < e && (s[i] == '+' || s[i] == '-'))
            ++i;
        if (i >= e)
            return false;
        for (; i < e; ++i)
        {
            if (s[i] < '0' || s[i] > '9')
                return false;
            // The text may have up to 2^32 digits, so an exponent is only
            // known to decide the result far beyond that.
            if (exp10 < (1LL << 40))
                exp10 = exp10 * 10 + static_cast<i64>(s[i] - '0');
        }
        if (expNeg)
            exp10 = -exp10;
    }
    if (!sawDot && exp10 == 0 && digits <= 15)
    {
        out = JsValue::Int(static_cast<i64>(small));
        if (neg)
            out = NumNeg(out);
        return true;
    }
    const Sf64 mag = Sf64FromDecimal(s + start, mantissaEnd - start, exp10);
    out = JsValue::Float(neg ? Sf64Neg(mag) : mag);
    return true;
}

static JsValue StringToNumberValue(Interp& I, const JsString* str)
{
    if (!str || !str->data)
        return JsValue::Int(0);
    const char* s = str->data;
    const u32 len = str->len;
    I.ChargeBulk(len);
    u32 i = 0;
    u32 e = len;
    TrimJsSpace(s, len, i, e);
    // ES2023 §7.1.4.1.1: empty or whitespace-only string coerces to +0.
    if (i >= e)
        return JsValue::Int(0);
    JsValue out;
    if (!ParseNumberText(s + i, e - i, out))
        return JsValue::Float(kSf64NaN);
    I.ChargeBulk(BigDigitItems(e - i));
    return out;
}

Result<JsValue> ToNumber(Interp& I, const JsValue& v)
{
    switch (v.type)
    {
    case JsType::Number:
        return v;
    case JsType::Undefined:
    case JsType::Function:
        return JsValue::Float(kSf64NaN);
    case JsType::Null:
        return JsValue::Int(0);
    case JsType::Boolean:
        return JsValue::Int(v.as.boolean ? 1 : 0);
    case JsType::String:
        return StringToNumberValue(I, v.as.str);
    case JsType::Symbol:
        return ThrowTypeError(I, "Cannot convert a Symbol value to a number");
    case JsType::Object:
    {
        JS_TRY_ASSIGN(JsValue prim, ToPrimitive(I, v, PrimHint::Number));
        return ToNumber(I, prim);
    }
    }
    return JsValue::Float(kSf64NaN);
}

} // namespace duetos::web::js
