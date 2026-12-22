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
 * See value.h for the tagged-number (int / Sf32) model and its GAP.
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

// Write an Sf32 in a simple fixed/decimal form. Not spec-exact (GAP)
// but readable: integer part + up to 6 fractional digits, trimmed.
static u32 WriteSf32(Sf32 v, char* out, u32 cap)
{
    if (Sf32IsNaN(v))
    {
        const char* s = "NaN";
        u32 i = 0;
        for (; s[i] && i < cap; ++i)
            out[i] = s[i];
        return i;
    }
    if (Sf32IsInf(v))
    {
        const char* s = Sf32IsNegative(v) ? "-Infinity" : "Infinity";
        u32 i = 0;
        for (; s[i] && i < cap; ++i)
            out[i] = s[i];
        return i;
    }
    u32 o = 0;
    bool neg = Sf32IsNegative(v) && !Sf32IsZero(v);
    if (neg && o < cap)
        out[o++] = '-';
    Sf32 a = Sf32Abs(v);
    i32 ip = Sf32ToI32(Sf32Floor(a));
    o += WriteI64(ip, out + o, cap - o);
    // fractional part
    Sf32 frac = Sf32Sub(a, Sf32Floor(a));
    if (!Sf32IsZero(frac))
    {
        if (o < cap)
            out[o++] = '.';
        Sf32 ten = Sf32FromI32(10);
        u32 digits = 0;
        // up to 6 digits, stop when frac becomes ~0
        while (digits < 6 && !Sf32IsZero(frac) && o < cap)
        {
            frac = Sf32Mul(frac, ten);
            i32 d = Sf32ToI32(Sf32Floor(frac));
            if (d < 0)
                d = 0;
            if (d > 9)
                d = 9;
            out[o++] = char('0' + d);
            frac = Sf32Sub(frac, Sf32FromI32(d));
            digits++;
        }
        // trim trailing zeros
        while (o > 0 && out[o - 1] == '0')
            o--;
        if (o > 0 && out[o - 1] == '.')
            o--;
    }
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
        return WriteSf32(v.as.num.fval, out, cap);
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

static bool IsAsciiJsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static void TrimJsSpace(const char* s, u32 len, u32& i, u32& e)
{
    i = 0;
    e = len;
    while (i < e)
    {
        if (IsAsciiJsSpace(s[i]))
        {
            ++i;
            continue;
        }
        // UTF-8 NBSP (C2 A0)
        if (i + 1 < e && static_cast<u8>(s[i]) == 0xC2u && static_cast<u8>(s[i + 1]) == 0xA0u)
        {
            i += 2;
            continue;
        }
        // UTF-8 BOM (EF BB BF) or LS/PS (E2 80 A8 / A9)
        if (i + 2 < e && ((static_cast<u8>(s[i]) == 0xEFu && static_cast<u8>(s[i + 1]) == 0xBBu &&
                           static_cast<u8>(s[i + 2]) == 0xBFu) ||
                          (static_cast<u8>(s[i]) == 0xE2u && static_cast<u8>(s[i + 1]) == 0x80u &&
                           (static_cast<u8>(s[i + 2]) == 0xA8u || static_cast<u8>(s[i + 2]) == 0xA9u))))
        {
            i += 3;
            continue;
        }
        break;
    }
    while (e > i)
    {
        if (IsAsciiJsSpace(s[e - 1]))
        {
            --e;
            continue;
        }
        if (e >= i + 2 && static_cast<u8>(s[e - 2]) == 0xC2u && static_cast<u8>(s[e - 1]) == 0xA0u)
        {
            e -= 2;
            continue;
        }
        if (e >= i + 3 && ((static_cast<u8>(s[e - 3]) == 0xEFu && static_cast<u8>(s[e - 2]) == 0xBBu &&
                            static_cast<u8>(s[e - 1]) == 0xBFu) ||
                           (static_cast<u8>(s[e - 3]) == 0xE2u && static_cast<u8>(s[e - 2]) == 0x80u &&
                            (static_cast<u8>(s[e - 1]) == 0xA8u || static_cast<u8>(s[e - 1]) == 0xA9u))))
        {
            e -= 3;
            continue;
        }
        break;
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

static bool ParseRadixInt(const char* s, u32 start, u32 end, u32 radix, bool& isInt, i64& iv, Sf32& fv)
{
    if (start >= end)
        return false;
    static constexpr u64 kSafeMax = (u64(1) << 53);
    u64 v = 0;
    bool overflow = false;
    Sf32 sf = Sf32Zero();
    Sf32 radF = Sf32FromU32(radix);
    for (u32 k = start; k < end; ++k)
    {
        char c = s[k];
        u32 d = 0;
        if (c >= '0' && c <= '9')
            d = static_cast<u32>(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = static_cast<u32>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            d = static_cast<u32>(c - 'A' + 10);
        else
            return false;
        if (d >= radix)
            return false;
        if (!overflow)
        {
            if (v > (kSafeMax - d) / radix)
            {
                overflow = true;
                sf = NumberToSf32(JsValue::Int(static_cast<i64>(v)));
                sf = Sf32Add(Sf32Mul(sf, radF), Sf32FromU32(d));
            }
            else
            {
                v = v * radix + d;
            }
        }
        else if (!Sf32IsInf(sf)) // stays infinite: no soft-float work for the rest of a long text
        {
            sf = Sf32Add(Sf32Mul(sf, radF), Sf32FromU32(d));
        }
    }
    if (!overflow)
    {
        isInt = true;
        iv = static_cast<i64>(v);
    }
    else
    {
        isInt = false;
        fv = sf;
    }
    return true;
}

// num / den rounded once, to nearest even. `num` must not be 0 and `den` is at
// most 10^9, so the result is always a normal number.
static Sf32 DivideRounded(u64 num, u32 den)
{
    i32 exp = 0;
    for (; (num >> 63) == 0; --exp)
        num <<= 1;
    u64 q = num / den;
    u32 sticky = (num % den) != 0 ? 1u : 0u;
    for (; (q >> 32) != 0; ++exp)
    {
        sticky |= static_cast<u32>(q & 1u);
        q >>= 1;
    }
    // q keeps 32 bits; Sf32FromU32 rounds them, and a power of two scales exactly.
    return Sf32Mul(Sf32FromU32(static_cast<u32>(q) | sticky), Sf32FromBits(static_cast<u32>(127 + exp) << 23));
}

bool ParseNumberText(const char* s, u32 len, bool& isInt, i64& iv, Sf32& fv)
{
    if (!s)
        return false;
    u32 i = 0;
    u32 e = len;
    TrimJsSpace(s, len, i, e);
    if (i >= e)
        return false;

    bool sawSign = false;
    bool neg = false;
    if (s[i] == '+' || s[i] == '-')
    {
        sawSign = true;
        neg = (s[i] == '-');
        i++;
    }
    if (i >= e)
        return false;

    // Infinity / +Infinity / -Infinity
    if (SliceEqLit(s + i, e - i, "Infinity"))
    {
        isInt = false;
        fv = neg ? Sf32Neg(Sf32Inf()) : Sf32Inf();
        return true;
    }

    // Unsigned 0x/0X (hex), 0b/0B (binary), 0o/0O (octal) per ES2023 StringNumericLiteral.
    if (!sawSign && e - i > 2 && s[i] == '0')
    {
        char p = s[i + 1];
        if (p == 'x' || p == 'X')
            return ParseRadixInt(s, i + 2, e, 16, isInt, iv, fv);
        if (p == 'b' || p == 'B')
            return ParseRadixInt(s, i + 2, e, 2, isInt, iv, fv);
        if (p == 'o' || p == 'O')
            return ParseRadixInt(s, i + 2, e, 8, isInt, iv, fv);
    }

    static constexpr u64 kSafeMax = (u64(1) << 53);
    bool sawDot = false;
    bool sawExp = false;
    bool sawMantissaDigit = false;
    bool sawExpDigit = false;
    bool intOverflow = false;
    u64 intPart = 0;
    Sf32 intFloat = Sf32Zero();
    bool fractional = false;
    // Fraction digits as an integer over a power of ten. Nine significant ones
    // cover binary32 and 10^9 is an exact binary32 value; the leading zeros of a
    // small number do not count, they move into `fracShift` instead.
    u32 fracNum = 0;
    u32 fracDen = 1;
    i64 fracShift = 0;
    Sf32 ten = Sf32FromI32(10);

    int expSign = 1;
    i64 expVal = 0;

    for (u32 k = i; k < e; ++k)
    {
        char c = s[k];
        if (c >= '0' && c <= '9')
        {
            u32 d = static_cast<u32>(c - '0');
            if (sawExp)
            {
                sawExpDigit = true;
                if (expVal < 1000)
                    expVal = expVal * 10 + static_cast<i64>(d);
            }
            else if (sawDot)
            {
                sawMantissaDigit = true;
                if (fracDen < 1000000000u)
                {
                    fracNum = fracNum * 10u + d;
                    fracDen *= 10u;
                }
                else if (intPart == 0 && !intOverflow && fracNum < 100000000u)
                {
                    fracNum = fracNum * 10u + d;
                    --fracShift;
                }
                if (d != 0)
                    fractional = true;
            }
            else
            {
                sawMantissaDigit = true;
                if (!intOverflow)
                {
                    if (intPart > (kSafeMax - d) / 10u)
                    {
                        intOverflow = true;
                        intFloat = NumberToSf32(JsValue::Int(static_cast<i64>(intPart)));
                        intFloat = Sf32Add(Sf32Mul(intFloat, ten), Sf32FromU32(d));
                    }
                    else
                    {
                        intPart = intPart * 10u + d;
                    }
                }
                else if (!Sf32IsInf(intFloat))
                {
                    intFloat = Sf32Add(Sf32Mul(intFloat, ten), Sf32FromU32(d));
                }
            }
        }
        else if (c == '.' && !sawDot && !sawExp)
        {
            sawDot = true;
        }
        else if ((c == 'e' || c == 'E') && !sawExp && sawMantissaDigit)
        {
            sawExp = true;
            if (k + 1 < e && (s[k + 1] == '+' || s[k + 1] == '-'))
            {
                expSign = (s[k + 1] == '-') ? -1 : 1;
                ++k;
            }
        }
        else
        {
            return false;
        }
    }
    if (!sawMantissaDigit || (sawExp && !sawExpDigit))
        return false;

    if (!sawDot && !sawExp && !fractional && !intOverflow)
    {
        isInt = true;
        iv = neg ? -static_cast<i64>(intPart) : static_cast<i64>(intPart);
        return true;
    }

    // Float path
    Sf32 baseInt = intOverflow ? intFloat : NumberToSf32(JsValue::Int(static_cast<i64>(intPart)));
    Sf32 val = baseInt;
    if (fracNum != 0)
    {
        // One division of the whole decimal while it is exact as an integer.
        if (!intOverflow && intPart <= (kSafeMax - fracNum) / fracDen)
            val = DivideRounded(intPart * fracDen + fracNum, fracDen);
        else
            val = Sf32Add(baseInt, Sf32Div(Sf32FromU32(fracNum), Sf32FromU32(fracDen)));
    }
    const i64 exp10 = expSign * expVal + fracShift;
    if (exp10 != 0 && !Sf32IsZero(val))
    {
        // Scale iteratively rather than computing 10^expVal into a single
        // factor: 10^39 overflows binary32 to +Inf even when the final scaled
        // value (e.g. 1e10 * 1e-40 = 1e-30 or 1e-10 * 1e40 = 1e30) fits.
        const i64 absExp = exp10 < 0 ? -exp10 : exp10;
        const i64 steps = absExp > 100 ? 100 : absExp;
        for (i64 q = 0; q < steps; ++q)
        {
            val = (exp10 < 0) ? Sf32Div(val, ten) : Sf32Mul(val, ten);
            if (Sf32IsZero(val) || Sf32IsInf(val))
                break;
        }
    }
    if (neg)
        val = Sf32Neg(val);
    isInt = false;
    fv = val;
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
    bool isInt = false;
    i64 iv = 0;
    Sf32 fv = Sf32Zero();
    if (ParseNumberText(s + i, e - i, isInt, iv, fv))
        return isInt ? JsValue::Int(iv) : JsValue::Float(fv);
    return JsValue::Float(Sf32QNaN());
}

Result<JsValue> ToNumber(Interp& I, const JsValue& v)
{
    switch (v.type)
    {
    case JsType::Number:
        return v;
    case JsType::Undefined:
    case JsType::Function:
        return JsValue::Float(Sf32QNaN());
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
    return JsValue::Float(Sf32QNaN());
}

} // namespace duetos::web::js
