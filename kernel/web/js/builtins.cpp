#include "web/js/builtins.h"

#include "time/timekeeper.h"
#include "util/random.h"
#include "util/string.h"
#include "web/js/object.h"
#include "web/js/regexp.h"

/*
 * DuetOS — kernel/web/js: builtin functions and member resolution.
 *
 * GAP: JSON.stringify covers number/string/bool/null/array/flat-object;
 *      nested-object recursion is shallow-bounded by the step budget.
 *      JSON.parse handles the full grammar but returns undefined (rather
 *      than throwing) on malformed input — the engine has no try/catch.
 * GAP: String/Array methods operate on ASCII; no Unicode awareness.
 */

namespace duetos::web::js
{

using namespace duetos::core;

// Helper: make a bound native JsFunction.
static JsValue NativeFnVal(Interp& I, u16 id, const char* name)
{
    JsFunction* fn = I.arena.New<JsFunction>();
    if (!fn)
        return JsValue::Undefined();
    fn->nativeId = id;
    fn->name = name;
    return JsValue::Fn(fn);
}

// Build a builtin namespace object (Math / JSON / console) holding
// native-fn properties.
static JsObject* MakeNamespace(Interp& I)
{
    return ObjNew(I.arena, false);
}

// Create a plain object carrying Object.prototype as its [[Prototype]].
JsObject* NewPlainObject(Interp& I)
{
    JsObject* o = ObjNew(I.arena, false);
    if (o)
        o->proto = I.objectProto;
    return o;
}

// Advance a byte offset in `data[0..len)` by one UTF-8 code point when
// `unicode` is true, or one byte otherwise (ES AdvanceStringIndex).
static u32 ReAdvanceIndex(const char* data, u32 len, u32 index, bool unicode)
{
    if (index >= len)
        return index + 1;
    if (!unicode)
        return index + 1;
    u32 cp = 0;
    u32 step = 1;
    DecodeUtf8At(data, len, index, cp, step);
    return index + (step ? step : 1u);
}

static i64 ToInt(const JsValue& v);
static bool NameEq(const char* a, u32 an, const char* lit);

static u32 CoerceLastIndex(const JsValue& v)
{
    if (v.type == JsType::Number)
    {
        if (v.as.num.isInt)
        {
            if (v.as.num.ival <= 0)
                return 0;
            if (v.as.num.ival > 0xFFFFFFFFLL)
                return 0xFFFFFFFFu;
            return static_cast<u32>(v.as.num.ival);
        }
        if (Sf32IsNaN(v.as.num.fval))
            return 0;
        i32 iv = Sf32ToI32(v.as.num.fval);
        return iv > 0 ? static_cast<u32>(iv) : 0;
    }
    i64 iv = ToInt(v);
    if (iv <= 0)
        return 0;
    if (iv > 0xFFFFFFFFLL)
        return 0xFFFFFFFFu;
    return static_cast<u32>(iv);
}

static Result<bool> RegExpHostSet(Interp& I, JsObject* o, const char* key, u32 keyLen, const JsValue& val)
{
    if (o && o->regexp && NameEq(key, keyLen, "lastIndex"))
    {
        u32 li = CoerceLastIndex(val);
        o->regexp->lastIndex = li;
        if (ObjHas(o, "lastIndex", 9))
            ObjSet(o, I.arena, "lastIndex", 9, JsValue::Int(static_cast<i64>(li)));
        return true;
    }
    return false;
}

static u32 RegExpGetLastIndex(JsObject* o)
{
    JsValue pv{};
    if (ObjGet(o, "lastIndex", 9, pv))
    {
        u32 li = CoerceLastIndex(pv);
        o->regexp->lastIndex = li;
        return li;
    }
    return o->regexp->lastIndex;
}

static void RegExpSetLastIndex(Interp& I, JsObject* o, u32 li)
{
    o->regexp->lastIndex = li;
    if (ObjHas(o, "lastIndex", 9))
        ObjSet(o, I.arena, "lastIndex", 9, JsValue::Int(static_cast<i64>(li)));
}

// Build a RegExp object from source + flags. The object is a plain
// JsObject (inherits Object.prototype) tagged with its compiled program
// via JsObject::regexp; test/exec/match/etc. dispatch on that tag.
Result<JsValue> MakeRegExp(Interp& I, const char* src, u32 srcLen, const char* flags, u32 flagsLen)
{
    Result<ReProgram*> pr = ReCompile(I.arena, src, srcLen, flags, flagsLen);
    if (!pr)
        return Err{pr.error()};

    JsObject* o = NewPlainObject(I);
    if (!o)
        return Err{ErrorCode::OutOfMemory};
    JsRegExp* re = I.arena.New<JsRegExp>();
    if (!re)
        return Err{ErrorCode::OutOfMemory};
    re->prog = pr.value();
    // Canonical ES flag ordering: "gimsuy".
    char canonFlags[8];
    u32 canonLen = 0;
    if (re->prog->global)
        canonFlags[canonLen++] = 'g';
    if (re->prog->ignoreCase)
        canonFlags[canonLen++] = 'i';
    if (re->prog->multiline)
        canonFlags[canonLen++] = 'm';
    if (re->prog->dotAll)
        canonFlags[canonLen++] = 's';
    if (re->prog->unicode)
        canonFlags[canonLen++] = 'u';
    if (re->prog->sticky)
        canonFlags[canonLen++] = 'y';
    // Copy the source/flags text into the arena so the object owns it.
    JsString* s = MakeString(I.arena, src, srcLen);
    JsString* f = MakeString(I.arena, canonFlags, canonLen);
    if (!s || !f)
        return Err{ErrorCode::OutOfMemory};
    re->source = s->data;
    re->sourceLen = s->len;
    re->flags = f->data;
    re->flagsLen = f->len;
    re->lastIndex = 0;
    o->regexp = re;
    o->hostSet = RegExpHostSet;
    return JsValue::Obj(o);
}

Result<void> InstallBuiltins(Interp& I)
{
    Arena& a = I.arena;
    Env* g = I.global;

    // Object.prototype: the shared root of the prototype chain. It has
    // no [[Prototype]] of its own (proto stays null = chain end) and
    // carries the inherited toString/valueOf. Created first so every
    // plain object below (and via NewPlainObject) can inherit it.
    JsObject* objectProto = ObjNew(a, false);
    if (!objectProto)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(objectProto, a, "toString", 8, NativeFnVal(I, kObjToString, "toString"));
    ObjSet(objectProto, a, "valueOf", 7, NativeFnVal(I, kObjValueOf, "valueOf"));
    ObjSet(objectProto, a, "hasOwnProperty", 14, NativeFnVal(I, kObjHasOwnProperty, "hasOwnProperty"));
    I.objectProto = objectProto;

    // Object global, with Object.prototype reachable as a property.
    JsObject* objectCtor = ObjNew(a, false);
    if (!objectCtor)
        return Err{ErrorCode::OutOfMemory};
    objectCtor->proto = objectProto;
    ObjSet(objectCtor, a, "prototype", 9, JsValue::Obj(objectProto));
    ObjSet(objectCtor, a, "keys", 4, NativeFnVal(I, kObjKeys, "keys"));
    ObjSet(objectCtor, a, "values", 6, NativeFnVal(I, kObjValues, "values"));
    ObjSet(objectCtor, a, "entries", 7, NativeFnVal(I, kObjEntries, "entries"));
    ObjSet(objectCtor, a, "assign", 6, NativeFnVal(I, kObjAssign, "assign"));
    EnvDefine(g, a, "Object", 6, JsValue::Obj(objectCtor));

    // Array global with Array.isArray
    JsObject* arrayCtor = MakeNamespace(I);
    if (!arrayCtor)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(arrayCtor, a, "isArray", 7, NativeFnVal(I, kArrIsArray, "isArray"));
    EnvDefine(g, a, "Array", 5, JsValue::Obj(arrayCtor));

    // String global with String.fromCharCode
    JsObject* stringCtor = MakeNamespace(I);
    if (!stringCtor)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(stringCtor, a, "fromCharCode", 12, NativeFnVal(I, kStrFromCharCode, "fromCharCode"));
    EnvDefine(g, a, "String", 6, JsValue::Obj(stringCtor));

    // console = { log: <native> }
    JsObject* console = MakeNamespace(I);
    if (!console)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(console, a, "log", 3, NativeFnVal(I, kConsoleLog, "log"));
    EnvDefine(g, a, "console", 7, JsValue::Obj(console));

    // global free functions
    EnvDefine(g, a, "parseInt", 8, NativeFnVal(I, kParseInt, "parseInt"));
    EnvDefine(g, a, "parseFloat", 10, NativeFnVal(I, kParseFloat, "parseFloat"));
    EnvDefine(g, a, "isNaN", 5, NativeFnVal(I, kIsNaN, "isNaN"));
    EnvDefine(g, a, "isFinite", 8, NativeFnVal(I, kIsFinite, "isFinite"));

    // Math
    JsObject* math = MakeNamespace(I);
    if (!math)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(math, a, "floor", 5, NativeFnVal(I, kMathFloor, "floor"));
    ObjSet(math, a, "ceil", 4, NativeFnVal(I, kMathCeil, "ceil"));
    ObjSet(math, a, "abs", 3, NativeFnVal(I, kMathAbs, "abs"));
    ObjSet(math, a, "max", 3, NativeFnVal(I, kMathMax, "max"));
    ObjSet(math, a, "min", 3, NativeFnVal(I, kMathMin, "min"));
    ObjSet(math, a, "pow", 3, NativeFnVal(I, kMathPow, "pow"));
    ObjSet(math, a, "sqrt", 4, NativeFnVal(I, kMathSqrt, "sqrt"));
    ObjSet(math, a, "round", 5, NativeFnVal(I, kMathRound, "round"));
    ObjSet(math, a, "random", 6, NativeFnVal(I, kMathRandom, "random"));
    ObjSet(math, a, "sin", 3, NativeFnVal(I, kMathSin, "sin"));
    ObjSet(math, a, "cos", 3, NativeFnVal(I, kMathCos, "cos"));
    ObjSet(math, a, "tan", 3, NativeFnVal(I, kMathTan, "tan"));
    ObjSet(math, a, "log", 3, NativeFnVal(I, kMathLog, "log"));
    ObjSet(math, a, "exp", 3, NativeFnVal(I, kMathExp, "exp"));
    EnvDefine(g, a, "Math", 4, JsValue::Obj(math));

    // Date — the callable global (new Date() / Date()) is the native ctor
    // function. Its sole static, Date.now, is resolved specially in
    // GetMemberImpl's Function path (a JsFunction has no property map, so
    // the static can't be a stored property). Per-instance getters
    // dispatch via GetMemberImpl on a Date-tagged object
    // (JsObject::isDate), mirroring the RegExp special-case.
    EnvDefine(g, a, "Date", 4, NativeFnVal(I, kDateCtor, "Date"));

    // RegExp(pattern[, flags]) — callable to build a regex from strings.
    // (The /.../ literal path goes through MakeRegExp directly.)
    EnvDefine(g, a, "RegExp", 6, NativeFnVal(I, kRegExpCtor, "RegExp"));

    // JSON
    JsObject* json = MakeNamespace(I);
    if (!json)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(json, a, "stringify", 9, NativeFnVal(I, kJsonStringify, "stringify"));
    ObjSet(json, a, "parse", 5, NativeFnVal(I, kJsonParse, "parse"));
    EnvDefine(g, a, "JSON", 4, JsValue::Obj(json));

    return {};
}

// ----------------------- member resolution -----------------------

static bool NameEq(const char* a, u32 an, const char* lit)
{
    u32 ln = duetos::core::StrLen(lit);
    if (an != ln)
        return false;
    for (u32 i = 0; i < an; ++i)
        if (a[i] != lit[i])
            return false;
    return true;
}

Result<JsValue> GetMemberImpl(Interp& I, const JsValue& obj, const char* key, u32 keyLen)
{
    if (obj.type == JsType::String)
    {
        if (NameEq(key, keyLen, "length"))
            return JsValue::Int(obj.as.str ? static_cast<i64>(obj.as.str->len) : 0);
        if (NameEq(key, keyLen, "charAt"))
            return NativeFnVal(I, kStrCharAt, "charAt");
        if (NameEq(key, keyLen, "charCodeAt"))
            return NativeFnVal(I, kStrCharCodeAt, "charCodeAt");
        if (NameEq(key, keyLen, "indexOf"))
            return NativeFnVal(I, kStrIndexOf, "indexOf");
        if (NameEq(key, keyLen, "lastIndexOf"))
            return NativeFnVal(I, kStrLastIndexOf, "lastIndexOf");
        if (NameEq(key, keyLen, "slice"))
            return NativeFnVal(I, kStrSlice, "slice");
        if (NameEq(key, keyLen, "substring"))
            return NativeFnVal(I, kStrSubstring, "substring");
        if (NameEq(key, keyLen, "toUpperCase"))
            return NativeFnVal(I, kStrToUpper, "toUpperCase");
        if (NameEq(key, keyLen, "toLowerCase"))
            return NativeFnVal(I, kStrToLower, "toLowerCase");
        if (NameEq(key, keyLen, "split"))
            return NativeFnVal(I, kStrSplit, "split");
        if (NameEq(key, keyLen, "replace"))
            return NativeFnVal(I, kStrReplace, "replace");
        if (NameEq(key, keyLen, "replaceAll"))
            return NativeFnVal(I, kStrReplaceAll, "replaceAll");
        if (NameEq(key, keyLen, "trim"))
            return NativeFnVal(I, kStrTrim, "trim");
        if (NameEq(key, keyLen, "trimStart") || NameEq(key, keyLen, "trimLeft"))
            return NativeFnVal(I, kStrTrimStart, "trimStart");
        if (NameEq(key, keyLen, "trimEnd") || NameEq(key, keyLen, "trimRight"))
            return NativeFnVal(I, kStrTrimEnd, "trimEnd");
        if (NameEq(key, keyLen, "startsWith"))
            return NativeFnVal(I, kStrStartsWith, "startsWith");
        if (NameEq(key, keyLen, "endsWith"))
            return NativeFnVal(I, kStrEndsWith, "endsWith");
        if (NameEq(key, keyLen, "includes"))
            return NativeFnVal(I, kStrIncludes, "includes");
        if (NameEq(key, keyLen, "repeat"))
            return NativeFnVal(I, kStrRepeat, "repeat");
        if (NameEq(key, keyLen, "padStart"))
            return NativeFnVal(I, kStrPadStart, "padStart");
        if (NameEq(key, keyLen, "padEnd"))
            return NativeFnVal(I, kStrPadEnd, "padEnd");
        if (NameEq(key, keyLen, "match"))
            return NativeFnVal(I, kStrMatch, "match");
        if (NameEq(key, keyLen, "search"))
            return NativeFnVal(I, kStrSearch, "search");
        return JsValue::Undefined();
    }
    if (obj.type == JsType::Number)
    {
        // Number.prototype methods dispatch on a Number receiver, mirroring
        // the String special-case above. toString/valueOf are also wired so
        // a Number coerces through the same path as other primitives.
        if (NameEq(key, keyLen, "toFixed"))
            return NativeFnVal(I, kNumToFixed, "toFixed");
        if (NameEq(key, keyLen, "toString"))
            return NativeFnVal(I, kNumToString, "toString");
        if (NameEq(key, keyLen, "valueOf"))
            return NativeFnVal(I, kObjValueOf, "valueOf");
        return JsValue::Undefined();
    }
    if (obj.type == JsType::Function)
    {
        // Statics on a native constructor function. The Date ctor exposes
        // Date.now / Date.parse / Date.UTC; a JsFunction has no property map,
        // so this is the only place the statics can be resolved.
        if (obj.as.fn && obj.as.fn->nativeId == kDateCtor)
        {
            if (NameEq(key, keyLen, "now"))
                return NativeFnVal(I, kDateNow, "now");
            if (NameEq(key, keyLen, "parse"))
                return NativeFnVal(I, kDateParse, "parse");
            if (NameEq(key, keyLen, "UTC"))
                return NativeFnVal(I, kDateUTC, "UTC");
        }
        return JsValue::Undefined();
    }
    if (obj.type == JsType::Object)
    {
        JsObject* o = obj.as.obj;
        // RegExp instances: test/exec methods + source/flags/global/
        // lastIndex accessors. Checked before the host/array paths since a
        // regex object is a plain object that happens to carry a program.
        if (o->regexp)
        {
            JsRegExp* re = o->regexp;
            if (NameEq(key, keyLen, "test"))
                return NativeFnVal(I, kReTest, "test");
            if (NameEq(key, keyLen, "exec"))
                return NativeFnVal(I, kReExec, "exec");
            if (NameEq(key, keyLen, "source"))
                return JsValue::Str(MakeString(I.arena, re->source, re->sourceLen));
            if (NameEq(key, keyLen, "flags"))
                return JsValue::Str(MakeString(I.arena, re->flags, re->flagsLen));
            if (NameEq(key, keyLen, "global"))
                return JsValue::Bool(re->prog->global);
            if (NameEq(key, keyLen, "ignoreCase"))
                return JsValue::Bool(re->prog->ignoreCase);
            if (NameEq(key, keyLen, "multiline"))
                return JsValue::Bool(re->prog->multiline);
            if (NameEq(key, keyLen, "dotAll"))
                return JsValue::Bool(re->prog->dotAll);
            if (NameEq(key, keyLen, "unicode"))
                return JsValue::Bool(re->prog->unicode);
            if (NameEq(key, keyLen, "sticky"))
                return JsValue::Bool(re->prog->sticky);
            if (NameEq(key, keyLen, "lastIndex"))
                return JsValue::Int(static_cast<i64>(RegExpGetLastIndex(o)));
            // other keys fall through to the plain property map below
        }
        // Date instances: the UTC getters/setters dispatch on the isDate tag
        // (the epoch-ms time value lives in JsObject::dateMs). Checked before
        // the host/array paths since a Date is a plain object.
        if (o->isDate)
        {
            if (NameEq(key, keyLen, "getTime") || NameEq(key, keyLen, "valueOf"))
                return NativeFnVal(I, kDateGetTime, "getTime");
            if (NameEq(key, keyLen, "getFullYear") || NameEq(key, keyLen, "getUTCFullYear"))
                return NativeFnVal(I, kDateGetFullYear, "getFullYear");
            if (NameEq(key, keyLen, "getMonth") || NameEq(key, keyLen, "getUTCMonth"))
                return NativeFnVal(I, kDateGetMonth, "getMonth");
            if (NameEq(key, keyLen, "getDate") || NameEq(key, keyLen, "getUTCDate"))
                return NativeFnVal(I, kDateGetDate, "getDate");
            if (NameEq(key, keyLen, "getDay") || NameEq(key, keyLen, "getUTCDay"))
                return NativeFnVal(I, kDateGetDay, "getDay");
            if (NameEq(key, keyLen, "getHours") || NameEq(key, keyLen, "getUTCHours"))
                return NativeFnVal(I, kDateGetHours, "getHours");
            if (NameEq(key, keyLen, "getMinutes") || NameEq(key, keyLen, "getUTCMinutes"))
                return NativeFnVal(I, kDateGetMinutes, "getMinutes");
            if (NameEq(key, keyLen, "getSeconds") || NameEq(key, keyLen, "getUTCSeconds"))
                return NativeFnVal(I, kDateGetSeconds, "getSeconds");
            if (NameEq(key, keyLen, "getMilliseconds") || NameEq(key, keyLen, "getUTCMilliseconds"))
                return NativeFnVal(I, kDateGetMilliseconds, "getMilliseconds");
            if (NameEq(key, keyLen, "setTime"))
                return NativeFnVal(I, kDateSetTime, "setTime");
            if (NameEq(key, keyLen, "setFullYear") || NameEq(key, keyLen, "setUTCFullYear"))
                return NativeFnVal(I, kDateSetFullYear, "setFullYear");
            if (NameEq(key, keyLen, "setMonth") || NameEq(key, keyLen, "setUTCMonth"))
                return NativeFnVal(I, kDateSetMonth, "setMonth");
            if (NameEq(key, keyLen, "setDate") || NameEq(key, keyLen, "setUTCDate"))
                return NativeFnVal(I, kDateSetDate, "setDate");
            if (NameEq(key, keyLen, "setHours") || NameEq(key, keyLen, "setUTCHours"))
                return NativeFnVal(I, kDateSetHours, "setHours");
            if (NameEq(key, keyLen, "setMinutes") || NameEq(key, keyLen, "setUTCMinutes"))
                return NativeFnVal(I, kDateSetMinutes, "setMinutes");
            if (NameEq(key, keyLen, "setSeconds") || NameEq(key, keyLen, "setUTCSeconds"))
                return NativeFnVal(I, kDateSetSeconds, "setSeconds");
            if (NameEq(key, keyLen, "setMilliseconds") || NameEq(key, keyLen, "setUTCMilliseconds"))
                return NativeFnVal(I, kDateSetMilliseconds, "setMilliseconds");
            if (NameEq(key, keyLen, "toISOString") || NameEq(key, keyLen, "toUTCString") ||
                NameEq(key, keyLen, "toJSON"))
                return NativeFnVal(I, kDateToISOString, "toISOString");
            // other keys fall through to the plain property map below
        }
        // Host objects (DOM elements) resolve members through their C++
        // hook first. A non-Undefined result wins; Undefined falls
        // through so an ad-hoc JS property set on the host object (or a
        // shared method below) can still be read.
        if (o->hostGet)
        {
            Result<JsValue> hr = o->hostGet(I, o, key, keyLen);
            if (!hr)
                return hr;
            if (hr.value().type != JsType::Undefined)
                return hr.value();
        }
        if (o->isArray)
        {
            if (NameEq(key, keyLen, "length"))
                return JsValue::Int(static_cast<i64>(o->length));
            if (NameEq(key, keyLen, "push"))
                return NativeFnVal(I, kArrPush, "push");
            if (NameEq(key, keyLen, "pop"))
                return NativeFnVal(I, kArrPop, "pop");
            if (NameEq(key, keyLen, "shift"))
                return NativeFnVal(I, kArrShift, "shift");
            if (NameEq(key, keyLen, "unshift"))
                return NativeFnVal(I, kArrUnshift, "unshift");
            if (NameEq(key, keyLen, "join"))
                return NativeFnVal(I, kArrJoin, "join");
            if (NameEq(key, keyLen, "indexOf"))
                return NativeFnVal(I, kArrIndexOf, "indexOf");
            if (NameEq(key, keyLen, "includes"))
                return NativeFnVal(I, kArrIncludes, "includes");
            if (NameEq(key, keyLen, "slice"))
                return NativeFnVal(I, kArrSlice, "slice");
            if (NameEq(key, keyLen, "concat"))
                return NativeFnVal(I, kArrConcat, "concat");
            if (NameEq(key, keyLen, "reverse"))
                return NativeFnVal(I, kArrReverse, "reverse");
            if (NameEq(key, keyLen, "map"))
                return NativeFnVal(I, kArrMap, "map");
            if (NameEq(key, keyLen, "filter"))
                return NativeFnVal(I, kArrFilter, "filter");
            if (NameEq(key, keyLen, "forEach"))
                return NativeFnVal(I, kArrForEach, "forEach");
            if (NameEq(key, keyLen, "find"))
                return NativeFnVal(I, kArrFind, "find");
            if (NameEq(key, keyLen, "findIndex"))
                return NativeFnVal(I, kArrFindIndex, "findIndex");
            if (NameEq(key, keyLen, "some"))
                return NativeFnVal(I, kArrSome, "some");
            if (NameEq(key, keyLen, "every"))
                return NativeFnVal(I, kArrEvery, "every");
            if (NameEq(key, keyLen, "reduce"))
                return NativeFnVal(I, kArrReduce, "reduce");
        }
        // Own property, then walk the prototype chain iteratively. The
        // loop (never recursion) keeps the native frame flat — see the
        // native-stack budget note in CallFunction.
        JsValue v{};
        for (const JsObject* cur = o; cur; cur = cur->proto)
            if (ObjGet(cur, key, keyLen, v))
                return v;
        return JsValue::Undefined();
    }
    return JsValue::Undefined();
}

// ----------------------- native dispatch -----------------------

static JsValue ArgOr(const JsValue* args, u32 argc, u32 i)
{
    return i < argc ? args[i] : JsValue::Undefined();
}

// Write an unsigned 64-bit value as decimal into `out` (no sign, no
// NUL). Returns chars written; writes nothing if cap is 0.
static u32 WriteU64Dec(u64 v, char* out, u32 cap)
{
    char tmp[24];
    u32 t = 0;
    if (v == 0)
        tmp[t++] = '0';
    while (v)
    {
        tmp[t++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    u32 o = 0;
    while (t && o < cap)
        out[o++] = tmp[--t];
    return o;
}

// ToInteger: number -> i64 (truncate), else parse string / NaN -> 0.
static i64 ToInt(const JsValue& v)
{
    if (v.type == JsType::Number)
    {
        if (v.as.num.isInt)
            return v.as.num.ival;
        return Sf32ToI32(v.as.num.fval);
    }
    return 0;
}

// Map a single character to its digit value in [0, 35], or -1 if it is
// not an alphanumeric digit char.
static int DigitVal(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 10;
    return -1;
}

// Lenient radix-aware integer prefix parse for parseInt: skip leading
// whitespace, optional sign, consume the leading run of digits valid in
// `radix`, ignore trailing garbage ("42px" -> 42). `radix == 0` selects
// 16 when the text begins with a 0x/0X prefix, else 10. A radix of 16
// also tolerates (and skips) a leading 0x/0X. Returns false (NaN) only
// when no valid leading digit is present or the radix is out of range.
static bool ParseIntPrefix(const char* s, u32 len, int radix, i64& out)
{
    u32 i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n'))
        ++i;
    bool neg = false;
    if (i < len && (s[i] == '+' || s[i] == '-'))
    {
        neg = (s[i] == '-');
        ++i;
    }
    // 0x / 0X prefix handling: consumed when radix is auto-detect (0) or
    // explicitly 16; ignored for any other radix.
    if (i + 1 < len && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X') && (radix == 0 || radix == 16))
    {
        radix = 16;
        i += 2;
    }
    if (radix == 0)
        radix = 10;
    if (radix < 2 || radix > 36)
        return false;
    if (i >= len)
        return false;
    int d0 = DigitVal(s[i]);
    if (d0 < 0 || d0 >= radix)
        return false;
    i64 v = 0;
    while (i < len)
    {
        int d = DigitVal(s[i]);
        if (d < 0 || d >= radix)
            break;
        v = v * radix + d;
        ++i;
    }
    out = neg ? -v : v;
    return true;
}

// Lenient leading-number prefix parse for parseFloat: consume the
// longest leading numeric run (digits, one dot, optional exponent),
// ignore trailing garbage. Delegates the numeric conversion to
// ParseNumberText on the trimmed prefix.
static bool ParseFloatPrefix(const char* s, u32 len, bool& isInt, i64& iv, Sf32& fv)
{
    u32 i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n'))
        ++i;
    u32 start = i;
    if (i < len && (s[i] == '+' || s[i] == '-'))
        ++i;
    bool sawDigit = false, sawDot = false, sawExp = false;
    while (i < len)
    {
        char c = s[i];
        if (c >= '0' && c <= '9')
        {
            sawDigit = true;
            ++i;
        }
        else if (c == '.' && !sawDot && !sawExp)
        {
            sawDot = true;
            ++i;
        }
        else if ((c == 'e' || c == 'E') && sawDigit && !sawExp)
        {
            sawExp = true;
            ++i;
            if (i < len && (s[i] == '+' || s[i] == '-'))
                ++i;
        }
        else
        {
            break;
        }
    }
    if (!sawDigit)
        return false;
    return ParseNumberText(s + start, i - start, isInt, iv, fv);
}

static Result<JsValue> ConsoleLog(Interp& I, const JsValue* args, u32 argc)
{
    char buf[256];
    for (u32 i = 0; i < argc; ++i)
    {
        if (i)
            I.console.PutC(' ');
        u32 n = ValueToChars(args[i], buf, sizeof(buf));
        I.console.Put(buf, n);
    }
    I.console.PutC('\n');
    return JsValue::Undefined();
}

static Result<JsValue> StrCharAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    i64 idx = ToInt(ArgOr(args, argc, 0));
    if (!s || idx < 0 || idx >= static_cast<i64>(s->len))
        return JsValue::Str(MakeString(I.arena, "", 0));
    char c = s->data[idx];
    return JsValue::Str(MakeString(I.arena, &c, 1));
}

static Result<JsValue> StrIndexOf(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String)
        return JsValue::Int(-1);
    const JsString* needle = n.as.str;
    i64 from = argc >= 2 ? ToInt(args[1]) : 0;
    if (from < 0)
        from = 0;
    if (needle->len == 0)
        return JsValue::Int(from <= static_cast<i64>(s->len) ? from : static_cast<i64>(s->len));
    if (needle->len > s->len || from > static_cast<i64>(s->len - needle->len))
        return JsValue::Int(-1);
    for (u32 i = static_cast<u32>(from); i + needle->len <= s->len; ++i)
    {
        bool eq = true;
        for (u32 j = 0; j < needle->len; ++j)
            if (s->data[i + j] != needle->data[j])
            {
                eq = false;
                break;
            }
        if (eq)
            return JsValue::Int(static_cast<i64>(i));
    }
    return JsValue::Int(-1);
}

static Result<JsValue> StrLastIndexOf(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String)
        return JsValue::Int(-1);
    const JsString* needle = n.as.str;
    i64 maxStart = static_cast<i64>(s->len) - static_cast<i64>(needle->len);
    if (maxStart < 0)
        return JsValue::Int(-1);
    i64 from = argc >= 2 ? ToInt(args[1]) : maxStart;
    if (from > maxStart)
        from = maxStart;
    if (from < 0)
        return JsValue::Int(needle->len == 0 ? 0 : -1);
    for (i64 i = from; i >= 0; --i)
    {
        bool eq = true;
        for (u32 j = 0; j < needle->len; ++j)
            if (s->data[static_cast<u32>(i) + j] != needle->data[j])
            {
                eq = false;
                break;
            }
        if (eq)
            return JsValue::Int(i);
    }
    return JsValue::Int(-1);
}

static Result<JsValue> StrSlice(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    i64 len = static_cast<i64>(s->len);
    i64 start = ToInt(ArgOr(args, argc, 0));
    i64 end = (argc >= 2 && args[1].type != JsType::Undefined) ? ToInt(args[1]) : len;
    if (start < 0)
        start = len + start;
    if (end < 0)
        end = len + end;
    if (start < 0)
        start = 0;
    if (end > len)
        end = len;
    if (start >= end)
        return JsValue::Str(MakeString(I.arena, "", 0));
    return JsValue::Str(MakeString(I.arena, s->data + start, static_cast<u32>(end - start)));
}

static Result<JsValue> StrSubstring(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    i64 len = static_cast<i64>(s->len);
    i64 start = argc >= 1 ? ToInt(args[0]) : 0;
    i64 end = (argc >= 2 && args[1].type != JsType::Undefined) ? ToInt(args[1]) : len;
    if (start < 0)
        start = 0;
    if (end < 0)
        end = 0;
    if (start > len)
        start = len;
    if (end > len)
        end = len;
    if (start > end)
    {
        i64 tmp = start;
        start = end;
        end = tmp;
    }
    return JsValue::Str(MakeString(I.arena, s->data + start, static_cast<u32>(end - start)));
}

static Result<JsValue> StrStartsWith(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String)
        return JsValue::Bool(false);
    const JsString* pat = n.as.str;
    i64 pos = argc >= 2 ? ToInt(args[1]) : 0;
    if (pos < 0)
        pos = 0;
    if (static_cast<u64>(pos) + pat->len > s->len)
        return JsValue::Bool(false);
    for (u32 i = 0; i < pat->len; ++i)
        if (s->data[static_cast<u32>(pos) + i] != pat->data[i])
            return JsValue::Bool(false);
    return JsValue::Bool(true);
}

static Result<JsValue> StrEndsWith(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String)
        return JsValue::Bool(false);
    const JsString* pat = n.as.str;
    i64 endPos = (argc >= 2 && args[1].type != JsType::Undefined) ? ToInt(args[1]) : static_cast<i64>(s->len);
    if (endPos < 0)
        endPos = 0;
    if (endPos > static_cast<i64>(s->len))
        endPos = static_cast<i64>(s->len);
    if (static_cast<i64>(pat->len) > endPos)
        return JsValue::Bool(false);
    u32 start = static_cast<u32>(endPos) - pat->len;
    for (u32 i = 0; i < pat->len; ++i)
        if (s->data[start + i] != pat->data[i])
            return JsValue::Bool(false);
    return JsValue::Bool(true);
}

static Result<JsValue> StrIncludes(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    Result<JsValue> idx = StrIndexOf(I, recv, args, argc);
    if (!idx)
        return idx;
    return JsValue::Bool(idx.value().as.num.ival >= 0);
}

static Result<JsValue> StrRepeat(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    i64 count = ToInt(ArgOr(args, argc, 0));
    if (count < 0 || count > 65536)
        return Err{ErrorCode::InvalidArgument};
    if (count == 0 || s->len == 0)
        return JsValue::Str(MakeString(I.arena, "", 0));
    u64 outLen64 = static_cast<u64>(s->len) * static_cast<u64>(count);
    if (outLen64 > 256 * 1024)
        return Err{ErrorCode::OutOfMemory};
    u32 outLen = static_cast<u32>(outLen64);
    char* buf = static_cast<char*>(I.arena.Alloc(outLen + 1, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    for (i64 c = 0; c < count; ++c)
        for (u32 i = 0; i < s->len; ++i)
            buf[o++] = s->data[i];
    buf[o] = '\0';
    return JsValue::Str(MakeString(I.arena, buf, o));
}

static Result<JsValue> StrPad(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, bool padStart)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    i64 targetLen = ToInt(ArgOr(args, argc, 0));
    if (targetLen <= static_cast<i64>(s->len))
        return recv;
    if (targetLen > 256 * 1024)
        return Err{ErrorCode::OutOfMemory};
    const char* fill = " ";
    u32 fillLen = 1;
    if (argc >= 2 && args[1].type == JsType::String && args[1].as.str)
    {
        fill = args[1].as.str->data;
        fillLen = args[1].as.str->len;
    }
    if (fillLen == 0)
        return recv;
    u32 outLen = static_cast<u32>(targetLen);
    u32 padLen = outLen - s->len;
    char* buf = static_cast<char*>(I.arena.Alloc(outLen + 1, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    if (padStart)
    {
        for (u32 i = 0; i < padLen; ++i)
            buf[o++] = fill[i % fillLen];
        for (u32 i = 0; i < s->len; ++i)
            buf[o++] = s->data[i];
    }
    else
    {
        for (u32 i = 0; i < s->len; ++i)
            buf[o++] = s->data[i];
        for (u32 i = 0; i < padLen; ++i)
            buf[o++] = fill[i % fillLen];
    }
    buf[o] = '\0';
    return JsValue::Str(MakeString(I.arena, buf, o));
}

static Result<JsValue> StrFromCharCode(Interp& I, const JsValue* args, u32 argc)
{
    char* buf = static_cast<char*>(I.arena.Alloc(argc + 1, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < argc; ++i)
        buf[i] = static_cast<char>(ToInt(args[i]) & 0xFF);
    buf[argc] = '\0';
    return JsValue::Str(MakeString(I.arena, buf, argc));
}

static Result<JsValue> StrCase(Interp& I, const JsValue& recv, bool upper)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    char* buf = static_cast<char*>(I.arena.Alloc(s->len + 1, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < s->len; ++i)
    {
        char c = s->data[i];
        if (upper && c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
        else if (!upper && c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + 32);
        buf[i] = c;
    }
    buf[s->len] = '\0';
    return JsValue::Str(MakeString(I.arena, buf, s->len));
}

// Forward decls for the regex-aware delegations (definitions live in the
// RegExp-runtime section below). StrSplit / StrReplace dispatch to these
// when handed a regex argument.
static Result<JsValue> ReReplace(Interp& I, const JsString* s, JsObject* reObj, const JsValue& repV, bool forceGlobal);
static Result<JsValue> ReSplit(Interp& I, const JsString* s, JsObject* reObj);

static Result<JsValue> StrSplit(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsObject* arr = ObjNew(I.arena, true);
    if (!arr || !s)
        return JsValue::Obj(arr);
    JsValue sep = ArgOr(args, argc, 0);
    // Regex separator: delegate to the regex splitter.
    if (sep.type == JsType::Object && sep.as.obj && sep.as.obj->regexp)
        return ReSplit(I, s, sep.as.obj);
    if (sep.type != JsType::String || sep.as.str->len == 0)
    {
        // split("") -> each char; split(undefined) -> whole string
        if (sep.type == JsType::String && sep.as.str->len == 0)
        {
            for (u32 i = 0; i < s->len; ++i)
                ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + i, 1)));
        }
        else
        {
            ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data, s->len)));
        }
        return JsValue::Obj(arr);
    }
    const JsString* d = sep.as.str;
    u32 start = 0;
    for (u32 i = 0; i + d->len <= s->len;)
    {
        bool eq = true;
        for (u32 j = 0; j < d->len; ++j)
            if (s->data[i + j] != d->data[j])
            {
                eq = false;
                break;
            }
        if (eq)
        {
            ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + start, i - start)));
            i += d->len;
            start = i;
        }
        else
        {
            ++i;
        }
    }
    ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + start, s->len - start)));
    return JsValue::Obj(arr);
}

static Result<JsValue> StrCharCodeAt(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    i64 idx = ToInt(ArgOr(args, argc, 0));
    if (!s || idx < 0 || idx >= static_cast<i64>(s->len))
        return JsValue::Float(Sf32QNaN());
    return JsValue::Int(static_cast<i64>(static_cast<unsigned char>(s->data[idx])));
}

// String.prototype.replace / replaceAll. A regex pattern routes through
// ReReplace (which honors the `g` flag, `$&`/`$1` substitutions, and
// function replacers); a string pattern replaces either the FIRST
// occurrence (replace) or EVERY occurrence (replaceAll), supporting both
// string replacements and function replacers `fn(match, offset, string)`.
static Result<JsValue> StrReplaceImpl(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, bool all)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    JsValue patV = ArgOr(args, argc, 0);
    JsValue repV = ArgOr(args, argc, 1);
    // Regex pattern: delegate to the regex replacer.
    if (patV.type == JsType::Object && patV.as.obj && patV.as.obj->regexp)
        return ReReplace(I, s, patV.as.obj, repV, all);
    if (patV.type != JsType::String || !patV.as.str)
        return JsValue::Str(MakeString(I.arena, s->data, s->len));
    const JsString* pat = patV.as.str;
    const bool fnRep = repV.IsCallable();
    const JsString* repStr = nullptr;
    char repTmp[64];
    JsString repSynth{};
    if (!fnRep)
    {
        if (repV.type == JsType::String && repV.as.str)
            repStr = repV.as.str;
        else
        {
            u32 n = ValueToChars(repV, repTmp, sizeof(repTmp));
            repSynth.data = repTmp;
            repSynth.len = n;
            repStr = &repSynth;
        }
    }

    char* out = nullptr;
    u32 outLen = 0, outCap = 0;
    auto append = [&](const char* src, u32 n) -> bool
    {
        if (outLen + n + 1 > outCap)
        {
            u32 nc = outCap ? outCap * 2 : 64;
            while (nc < outLen + n + 1)
                nc *= 2;
            char* nb = static_cast<char*>(I.arena.Alloc(nc, 1));
            if (!nb)
                return false;
            for (u32 i = 0; i < outLen; ++i)
                nb[i] = out[i];
            out = nb;
            outCap = nc;
        }
        for (u32 i = 0; i < n; ++i)
            out[outLen + i] = src[i];
        outLen += n;
        return true;
    };

    u32 pos = 0;
    bool matchedAny = false;
    while (pos <= s->len)
    {
        u32 at = s->len + 1;
        if (pat->len == 0)
            at = pos;
        else if (pos + pat->len <= s->len)
        {
            for (u32 i = pos; i + pat->len <= s->len; ++i)
            {
                bool eq = true;
                for (u32 j = 0; j < pat->len; ++j)
                    if (s->data[i + j] != pat->data[j])
                    {
                        eq = false;
                        break;
                    }
                if (eq)
                {
                    at = i;
                    break;
                }
            }
        }
        if (at > s->len)
            break;
        matchedAny = true;
        if (!append(s->data + pos, at - pos))
            return Err{ErrorCode::OutOfMemory};
        if (fnRep)
        {
            JsValue cbArgs[3] = {
                JsValue::Str(MakeString(I.arena, s->data + at, pat->len)),
                JsValue::Int(static_cast<i64>(at)),
                recv,
            };
            Result<JsValue> r = CallFunction(I, repV.as.fn, cbArgs, 3, JsValue::Undefined());
            if (!r)
                return r;
            JsValue rv = r.value();
            if (rv.type == JsType::String && rv.as.str)
            {
                if (!append(rv.as.str->data, rv.as.str->len))
                    return Err{ErrorCode::OutOfMemory};
            }
            else
            {
                char cbuf[64];
                u32 cn = ValueToChars(rv, cbuf, sizeof(cbuf));
                if (!append(cbuf, cn))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        else
        {
            for (u32 i = 0; i < repStr->len; ++i)
            {
                char rc = repStr->data[i];
                if (rc == '$' && i + 1 < repStr->len)
                {
                    char nx = repStr->data[i + 1];
                    if (nx == '&')
                    {
                        if (!append(s->data + at, pat->len))
                            return Err{ErrorCode::OutOfMemory};
                        ++i;
                        continue;
                    }
                    if (nx == '$')
                    {
                        if (!append("$", 1))
                            return Err{ErrorCode::OutOfMemory};
                        ++i;
                        continue;
                    }
                }
                if (!append(&rc, 1))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        if (!all)
        {
            pos = at + pat->len;
            break;
        }
        if (pat->len == 0)
        {
            if (at < s->len)
            {
                if (!append(s->data + at, 1))
                    return Err{ErrorCode::OutOfMemory};
                pos = at + 1;
            }
            else
                break;
        }
        else
        {
            pos = at + pat->len;
        }
    }
    if (!matchedAny)
        return JsValue::Str(MakeString(I.arena, s->data, s->len));
    if (pos < s->len)
        if (!append(s->data + pos, s->len - pos))
            return Err{ErrorCode::OutOfMemory};
    return JsValue::Str(MakeString(I.arena, out ? out : "", outLen));
}

// String.prototype.trim / trimStart / trimEnd — strip leading and/or
// trailing ASCII whitespace plus UTF-8 NBSP (\xC2\xA0) and UTF-8 BOM
// (\xEF\xBB\xBF).
static u32 WsPrefixBytes(const char* d, u32 len)
{
    if (len == 0)
        return 0;
    char c = d[0];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v')
        return 1;
    if (len >= 2 && static_cast<u8>(d[0]) == 0xC2 && static_cast<u8>(d[1]) == 0xA0)
        return 2;
    if (len >= 3 && static_cast<u8>(d[0]) == 0xEF && static_cast<u8>(d[1]) == 0xBB && static_cast<u8>(d[2]) == 0xBF)
        return 3;
    return 0;
}

static u32 WsSuffixBytes(const char* d, u32 start, u32 end)
{
    if (end <= start)
        return 0;
    char c = d[end - 1];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v')
        return 1;
    if (end - start >= 2 && static_cast<u8>(d[end - 2]) == 0xC2 && static_cast<u8>(d[end - 1]) == 0xA0)
        return 2;
    if (end - start >= 3 && static_cast<u8>(d[end - 3]) == 0xEF && static_cast<u8>(d[end - 2]) == 0xBB &&
        static_cast<u8>(d[end - 1]) == 0xBF)
        return 3;
    return 0;
}

static Result<JsValue> StrTrimImpl(Interp& I, const JsValue& recv, bool trimLeft, bool trimRight)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Str(MakeString(I.arena, "", 0));
    u32 start = 0;
    u32 end = s->len;
    if (trimLeft)
    {
        while (start < end)
        {
            u32 step = WsPrefixBytes(s->data + start, end - start);
            if (step == 0)
                break;
            start += step;
        }
    }
    if (trimRight)
    {
        while (end > start)
        {
            u32 step = WsSuffixBytes(s->data, start, end);
            if (step == 0)
                break;
            end -= step;
        }
    }
    return JsValue::Str(MakeString(I.arena, s->data + start, end - start));
}

static Result<JsValue> ArrJoin(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsValue sepV = ArgOr(args, argc, 0);
    const char* sep = ",";
    u32 sepLen = 1;
    if (sepV.type == JsType::String)
    {
        sep = sepV.as.str->data;
        sepLen = sepV.as.str->len;
    }
    char out[512];
    u32 o = 0;
    for (u32 i = 0; i < arr->length && o < sizeof(out); ++i)
    {
        if (i)
            for (u32 k = 0; k < sepLen && o < sizeof(out); ++k)
                out[o++] = sep[k];
        if (arr->elems[i].type != JsType::Undefined && arr->elems[i].type != JsType::Null)
            o += ValueToChars(arr->elems[i], out + o, static_cast<u32>(sizeof(out)) - o);
    }
    return JsValue::Str(MakeString(I.arena, out, o));
}

static Result<JsValue> ArrIndexOf(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsValue target = ArgOr(args, argc, 0);
    i64 from = argc >= 2 ? ToInt(args[1]) : 0;
    if (from < 0)
        from = static_cast<i64>(arr->length) + from;
    if (from < 0)
        from = 0;
    for (u32 i = static_cast<u32>(from); i < arr->length; ++i)
        if (StrictEquals(arr->elems[i], target))
            return JsValue::Int(static_cast<i64>(i));
    return JsValue::Int(-1);
}

static Result<JsValue> ArrIncludes(Interp&, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsValue target = ArgOr(args, argc, 0);
    i64 from = argc >= 2 ? ToInt(args[1]) : 0;
    if (from < 0)
        from = static_cast<i64>(arr->length) + from;
    if (from < 0)
        from = 0;
    bool targetNaN = NumIsNaN(target);
    for (u32 i = static_cast<u32>(from); i < arr->length; ++i)
    {
        if (targetNaN && NumIsNaN(arr->elems[i]))
            return JsValue::Bool(true);
        if (StrictEquals(arr->elems[i], target))
            return JsValue::Bool(true);
    }
    return JsValue::Bool(false);
}

// Array.prototype.slice — shallow copy of [start, end) with negative
// indices counting from the end (matching String.prototype.slice).
static Result<JsValue> ArrSlice(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    i64 len = static_cast<i64>(arr->length);
    i64 start = ToInt(ArgOr(args, argc, 0));
    i64 end = (argc >= 2 && args[1].type != JsType::Undefined) ? ToInt(args[1]) : len;
    if (start < 0)
        start = len + start;
    if (end < 0)
        end = len + end;
    if (start < 0)
        start = 0;
    if (end > len)
        end = len;
    for (i64 i = start; i < end; ++i)
        if (!ArrPush(out, I.arena, arr->elems[i]))
            return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(out);
}

static Result<JsValue> ArrConcat(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < arr->length; ++i)
        if (!ArrPush(out, I.arena, arr->elems[i]))
            return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < argc; ++i)
    {
        if (args[i].type == JsType::Object && args[i].as.obj && args[i].as.obj->isArray)
        {
            JsObject* sub = args[i].as.obj;
            for (u32 j = 0; j < sub->length; ++j)
                if (!ArrPush(out, I.arena, sub->elems[j]))
                    return Err{ErrorCode::OutOfMemory};
        }
        else
        {
            if (!ArrPush(out, I.arena, args[i]))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    return JsValue::Obj(out);
}

static Result<JsValue> ArrReverse(Interp&, const JsValue& recv)
{
    JsObject* arr = recv.as.obj;
    for (u32 i = 0; i < arr->length / 2; ++i)
    {
        u32 j = arr->length - 1 - i;
        JsValue tmp = arr->elems[i];
        arr->elems[i] = arr->elems[j];
        arr->elems[j] = tmp;
    }
    return recv;
}

static Result<JsValue> ArrShift(Interp&, const JsValue& recv)
{
    JsObject* arr = recv.as.obj;
    if (arr->length == 0)
        return JsValue::Undefined();
    JsValue first = arr->elems[0];
    for (u32 i = 1; i < arr->length; ++i)
        arr->elems[i - 1] = arr->elems[i];
    --arr->length;
    return first;
}

static Result<JsValue> ArrUnshift(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    if (argc == 0)
        return JsValue::Int(static_cast<i64>(arr->length));
    u32 oldLen = arr->length;
    for (u32 i = 0; i < argc; ++i)
        if (!ArrPush(arr, I.arena, JsValue::Undefined()))
            return Err{ErrorCode::OutOfMemory};
    for (u32 i = oldLen; i > 0; --i)
        arr->elems[i - 1 + argc] = arr->elems[i - 1];
    for (u32 i = 0; i < argc; ++i)
        arr->elems[i] = args[i];
    return JsValue::Int(static_cast<i64>(arr->length));
}

// Array higher-order helpers — invoke a user callback per element.
static Result<JsValue> ArrHof(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, u16 which)
{
    JsObject* arr = recv.as.obj;
    JsValue cbv = ArgOr(args, argc, 0);
    if (!cbv.IsCallable())
        return Err{ErrorCode::BadState};
    JsFunction* cb = cbv.as.fn;

    JsObject* result = nullptr;
    if (which == kArrMap || which == kArrFilter)
    {
        result = ObjNew(I.arena, true);
        if (!result)
            return Err{ErrorCode::OutOfMemory};
    }
    for (u32 i = 0; i < arr->length; ++i)
    {
        JsValue elem = arr->elems[i];
        JsValue cbArgs[3] = {elem, JsValue::Int(static_cast<i64>(i)), recv};
        Result<JsValue> r = CallFunction(I, cb, cbArgs, 3, JsValue::Undefined());
        if (!r)
            return r;
        JsValue rv = r.value();
        if (which == kArrMap)
            ArrPush(result, I.arena, rv);
        else if (which == kArrFilter)
        {
            if (ToBoolean(rv))
                ArrPush(result, I.arena, elem);
        }
        else if (which == kArrFind)
        {
            if (ToBoolean(rv))
                return elem;
        }
        else if (which == kArrFindIndex)
        {
            if (ToBoolean(rv))
                return JsValue::Int(static_cast<i64>(i));
        }
        else if (which == kArrSome)
        {
            if (ToBoolean(rv))
                return JsValue::Bool(true);
        }
        else if (which == kArrEvery)
        {
            if (!ToBoolean(rv))
                return JsValue::Bool(false);
        }
        // forEach: discard
    }
    if (which == kArrMap || which == kArrFilter)
        return JsValue::Obj(result);
    if (which == kArrFindIndex)
        return JsValue::Int(-1);
    if (which == kArrSome)
        return JsValue::Bool(false);
    if (which == kArrEvery)
        return JsValue::Bool(true);
    return JsValue::Undefined();
}

static Result<JsValue> ArrReduce(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsValue cbv = ArgOr(args, argc, 0);
    if (!cbv.IsCallable())
        return Err{ErrorCode::BadState};
    JsFunction* cb = cbv.as.fn;
    u32 idx = 0;
    JsValue acc = JsValue::Undefined();
    if (argc >= 2)
    {
        acc = args[1];
    }
    else
    {
        if (arr->length == 0)
            return Err{ErrorCode::BadState};
        acc = arr->elems[0];
        idx = 1;
    }
    for (; idx < arr->length; ++idx)
    {
        JsValue cbArgs[4] = {acc, arr->elems[idx], JsValue::Int(static_cast<i64>(idx)), recv};
        Result<JsValue> r = CallFunction(I, cb, cbArgs, 4, JsValue::Undefined());
        if (!r)
            return r;
        acc = r.value();
    }
    return acc;
}

// --------------------- Number.prototype.* ---------------------

// Number.prototype.toString(radix). For radix 10 (or absent) this
// defers to the canonical ValueToChars form. For radix 2..36 it formats
// the integer part and (when the receiver is a non-integer float) up to
// 12 fractional base-`radix` digits after '.'.
static Result<JsValue> NumToString(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    int radix = 10;
    if (argc >= 1 && args[0].type == JsType::Number)
        radix = static_cast<int>(ToInt(args[0]));
    if (radix < 2 || radix > 36)
        return Err{ErrorCode::InvalidArgument};
    if (radix == 10 ||
        (recv.IsNumber() && !recv.as.num.isInt && (Sf32IsNaN(recv.as.num.fval) || Sf32IsInf(recv.as.num.fval))))
    {
        char buf[64];
        u32 n = ValueToChars(recv, buf, sizeof(buf));
        return JsValue::Str(MakeString(I.arena, buf, n));
    }
    // Non-decimal radix: format the integer part, then any fractional part.
    bool neg = false;
    u64 mag = 0;
    Sf32 frac = Sf32Zero();
    bool hasFrac = false;
    if (recv.IsNumber() && !recv.as.num.isInt)
    {
        Sf32 fv = recv.as.num.fval;
        neg = Sf32IsNegative(fv) && !Sf32IsZero(fv);
        Sf32 absV = Sf32Abs(fv);
        Sf32 intF = Sf32Floor(absV);
        mag = static_cast<u64>(Sf32ToU32(intF));
        frac = Sf32Sub(absV, intF);
        hasFrac = !Sf32IsZero(frac);
    }
    else
    {
        i64 v = ToInt(recv);
        neg = v < 0;
        mag = neg ? (static_cast<u64>(-(v + 1)) + 1) : static_cast<u64>(v);
    }
    char tmp[72];
    u32 t = 0;
    if (mag == 0)
        tmp[t++] = '0';
    const char* kDigits = "0123456789abcdefghijklmnopqrstuvwxyz";
    while (mag)
    {
        tmp[t++] = kDigits[mag % static_cast<u64>(radix)];
        mag /= static_cast<u64>(radix);
    }
    char out[96];
    u32 o = 0;
    if (neg)
        out[o++] = '-';
    while (t)
        out[o++] = tmp[--t];
    if (hasFrac)
    {
        out[o++] = '.';
        Sf32 radF = Sf32FromI32(radix);
        for (u32 k = 0; k < 12 && !Sf32IsZero(frac) && o + 1 < sizeof(out); ++k)
        {
            frac = Sf32Mul(frac, radF);
            i32 d = Sf32ToI32(Sf32Floor(frac));
            if (d < 0)
                d = 0;
            if (d >= radix)
                d = radix - 1;
            out[o++] = kDigits[d];
            frac = Sf32Sub(frac, Sf32FromI32(d));
        }
    }
    return JsValue::Str(MakeString(I.arena, out, o));
}

// Number.prototype.toFixed(digits): fixed-point decimal with exactly
// `digits` fractional places, 0..20 clamped. Uses exact i64 scaling
// (round-half-up) for integer receivers — exact — and Sf32 scaling for
// fractional receivers. GAP: rounding is round-half-AWAY-from-zero (the
// straightforward kernel form), whereas V8's toFixed uses the IEEE-754
// shortest-round-trip rounding; the two can differ in the last digit on
// values not exactly representable in binary32. Fractional receivers
// also carry only ~7 significant digits (the engine's binary32 GAP).
static Result<JsValue> NumToFixed(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    i64 digits = (argc >= 1) ? ToInt(args[0]) : 0;
    if (digits < 0)
        digits = 0;
    if (digits > 20)
        digits = 20;

    // NaN / Infinity render textually, ignoring the digit count.
    if (recv.IsNumber() && !recv.as.num.isInt)
    {
        Sf32 f = recv.as.num.fval;
        if (Sf32IsNaN(f) || Sf32IsInf(f))
        {
            char buf[16];
            u32 n = ValueToChars(recv, buf, sizeof(buf));
            return JsValue::Str(MakeString(I.arena, buf, n));
        }
    }

    // pow10 fits in i64 for digits<=18; clamp the int fast-path there.
    i64 pow10 = 1;
    bool pow10Fits = digits <= 18;
    if (pow10Fits)
        for (i64 k = 0; k < digits; ++k)
            pow10 *= 10;

    char out[96];
    u32 o = 0;

    if (recv.IsNumber() && recv.as.num.isInt && pow10Fits)
    {
        // Exact integer path: the fractional digits are all zero.
        i64 v = recv.as.num.ival;
        if (v < 0)
        {
            out[o++] = '-';
            v = -v;
        }
        o += WriteU64Dec(static_cast<u64>(v), out + o, sizeof(out) - o);
        if (digits > 0)
        {
            out[o++] = '.';
            for (i64 k = 0; k < digits; ++k)
                out[o++] = '0';
        }
        return JsValue::Str(MakeString(I.arena, out, o));
    }

    // Fractional / large path: scale by 10^digits, round, split. Done in
    // Sf32 — carries the engine's binary32 precision (documented GAP).
    Sf32 val = NumberToSf32(recv);
    bool neg = Sf32IsNegative(val) && !Sf32IsZero(val);
    Sf32 mag = Sf32Abs(val);
    Sf32 scale = Sf32One();
    Sf32 ten = Sf32FromI32(10);
    for (i64 k = 0; k < digits; ++k)
        scale = Sf32Mul(scale, ten);
    // round-half-away: floor(mag*scale + 0.5)
    Sf32 scaled = Sf32Mul(mag, scale);
    Sf32 half = Sf32FromBits(0x3F000000u); // 0.5
    Sf32 rounded = Sf32Floor(Sf32Add(scaled, half));
    // Extract the scaled integer. ToI32 saturates beyond ~2.1e9; for the
    // common UI range (prices, percentages) this is ample. GAP: values
    // whose scaled magnitude exceeds INT32_MAX saturate.
    u64 scaledInt = static_cast<u64>(Sf32ToU32(rounded));

    if (neg && scaledInt != 0)
        out[o++] = '-';
    if (digits == 0 || !pow10Fits)
    {
        o += WriteU64Dec(scaledInt, out + o, sizeof(out) - o);
        return JsValue::Str(MakeString(I.arena, out, o));
    }
    u64 intPart = scaledInt / static_cast<u64>(pow10);
    u64 fracPart = scaledInt % static_cast<u64>(pow10);
    o += WriteU64Dec(intPart, out + o, sizeof(out) - o);
    out[o++] = '.';
    // Zero-pad the fractional part to exactly `digits` places.
    char fbuf[24];
    u32 fn = WriteU64Dec(fracPart, fbuf, sizeof(fbuf));
    for (i64 k = fn; k < digits; ++k)
        out[o++] = '0';
    for (u32 k = 0; k < fn; ++k)
        out[o++] = fbuf[k];
    return JsValue::Str(MakeString(I.arena, out, o));
}

// JSON.stringify (shallow + flat objects/arrays). GAP: nested objects
// recurse but cycle detection is absent (the step budget bounds it).
static u32 JsonStr(Interp& I, const JsValue& v, char* out, u32 cap);

static u32 JsonStrEscaped(const JsString* s, char* out, u32 cap)
{
    u32 o = 0;
    if (o < cap)
        out[o++] = '"';
    for (u32 i = 0; i < s->len && o + 2 < cap; ++i)
    {
        char c = s->data[i];
        if (c == '"' || c == '\\')
        {
            out[o++] = '\\';
            out[o++] = c;
        }
        else if (c == '\n')
        {
            out[o++] = '\\';
            out[o++] = 'n';
        }
        else
            out[o++] = c;
    }
    if (o < cap)
        out[o++] = '"';
    return o;
}

static u32 JsonStr(Interp& I, const JsValue& v, char* out, u32 cap)
{
    if (cap == 0)
        return 0;
    switch (v.type)
    {
    case JsType::Null:
    case JsType::Undefined:
    {
        const char* s = "null";
        u32 i = 0;
        for (; s[i] && i < cap; ++i)
            out[i] = s[i];
        return i;
    }
    case JsType::Boolean:
    case JsType::Number:
        return ValueToChars(v, out, cap);
    case JsType::String:
        return JsonStrEscaped(v.as.str, out, cap);
    case JsType::Object:
    {
        JsObject* o = v.as.obj;
        u32 used = 0;
        if (o->isArray)
        {
            out[used++] = '[';
            for (u32 i = 0; i < o->length && used < cap; ++i)
            {
                if (i && used < cap)
                    out[used++] = ',';
                used += JsonStr(I, o->elems[i], out + used, cap - used);
            }
            if (used < cap)
                out[used++] = ']';
            return used;
        }
        out[used++] = '{';
        bool first = true;
        for (PropChunk* c = o->head; c; c = c->next)
        {
            for (u32 i = 0; i < PropChunk::kSlots; ++i)
            {
                if (!c->slots[i].used)
                    continue;
                if (!first && used < cap)
                    out[used++] = ',';
                first = false;
                JsString tmp{c->slots[i].key, c->slots[i].keyLen};
                used += JsonStrEscaped(&tmp, out + used, cap - used);
                if (used < cap)
                    out[used++] = ':';
                used += JsonStr(I, c->slots[i].value, out + used, cap - used);
            }
        }
        if (used < cap)
            out[used++] = '}';
        return used;
    }
    default:
        return 0;
    }
}

// ----------------------- JSON.parse -----------------------

static bool IsHexDigit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int HexDigitVal(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return c - 'A' + 10;
}

// Encode a Unicode code point as UTF-8 into `out`; returns the byte
// count written (1..4). Astral code points (>= 0x10000, produced by
// combining a surrogate pair in JsonReadString) take the 4-byte form. A
// lone surrogate half (0xD800-0xDFFF) still encodes as 3-byte WTF-8 —
// see the JsonParse note.
static u32 EncodeUtf8(u32 cp, char* out)
{
    if (cp < 0x80)
    {
        out[0] = static_cast<char>(cp);
        return 1;
    }
    if (cp < 0x800)
    {
        out[0] = static_cast<char>(0xC0 | (cp >> 6));
        out[1] = static_cast<char>(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000)
    {
        out[0] = static_cast<char>(0xE0 | (cp >> 12));
        out[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out[2] = static_cast<char>(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = static_cast<char>(0xF0 | (cp >> 18));
    out[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
    out[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out[3] = static_cast<char>(0x80 | (cp & 0x3F));
    return 4;
}

// Recursive-descent JSON reader over a NUL-bounded char span. `pos`
// walks the input; `ok` clears on any malformed token so the top-level
// entry can return undefined gracefully (the engine has no exceptions).
struct JsonReader
{
    Interp& I;
    const char* s;
    u32 n;
    u32 pos;
    bool ok;

    char Peek() const { return pos < n ? s[pos] : '\0'; }
    char Adv() { return pos < n ? s[pos++] : '\0'; }
    void SkipWs()
    {
        while (pos < n)
        {
            char c = s[pos];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
                ++pos;
            else
                break;
        }
    }
    bool Match(const char* lit, u32 len)
    {
        if (pos + len > n)
            return false;
        for (u32 i = 0; i < len; ++i)
            if (s[pos + i] != lit[i])
                return false;
        pos += len;
        return true;
    }
};

static JsValue JsonReadValue(JsonReader& r);

static JsValue JsonReadString(JsonReader& r)
{
    // Caller has verified the opening quote. Decode escapes into the
    // arena; the decoded form is never longer than the source span.
    r.Adv(); // opening quote
    const u32 maxLen = r.n - r.pos;
    char* buf = static_cast<char*>(r.I.arena.Alloc(maxLen + 1, 1));
    if (!buf)
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    u32 out = 0;
    while (r.pos < r.n)
    {
        char c = r.Adv();
        if (c == '"')
        {
            buf[out] = '\0';
            return JsValue::Str(MakeString(r.I.arena, buf, out));
        }
        if (c == '\\')
        {
            char e = r.Adv();
            switch (e)
            {
            case '"':
                buf[out++] = '"';
                break;
            case '\\':
                buf[out++] = '\\';
                break;
            case '/':
                buf[out++] = '/';
                break;
            case 'n':
                buf[out++] = '\n';
                break;
            case 't':
                buf[out++] = '\t';
                break;
            case 'r':
                buf[out++] = '\r';
                break;
            case 'b':
                buf[out++] = '\b';
                break;
            case 'f':
                buf[out++] = '\f';
                break;
            case 'u':
            {
                // \uXXXX — decode a 16-bit unit, combining a high+low
                // surrogate pair (\uD800-\uDBFF followed by \uDC00-\uDFFF)
                // into the single astral code point it encodes, then emit
                // UTF-8. A lone / mismatched surrogate is emitted as-is
                // (3-byte WTF-8) — the engine has no exceptions so the
                // lenient form is preferable to rejecting the document.
                if (r.pos + 4 > r.n)
                {
                    r.ok = false;
                    return JsValue::Undefined();
                }
                u32 cp = 0;
                for (u32 k = 0; k < 4; ++k)
                {
                    char h = r.Adv();
                    if (!IsHexDigit(h))
                    {
                        r.ok = false;
                        return JsValue::Undefined();
                    }
                    cp = (cp << 4) | static_cast<u32>(HexDigitVal(h));
                }
                // High surrogate: look ahead for a "\uXXXX" low surrogate.
                if (cp >= 0xD800 && cp <= 0xDBFF && r.pos + 6 <= r.n && r.s[r.pos] == '\\' && r.s[r.pos + 1] == 'u')
                {
                    u32 lo = 0;
                    bool loOk = true;
                    for (u32 k = 0; k < 4; ++k)
                    {
                        char h = r.s[r.pos + 2 + k];
                        if (!IsHexDigit(h))
                        {
                            loOk = false;
                            break;
                        }
                        lo = (lo << 4) | static_cast<u32>(HexDigitVal(h));
                    }
                    if (loOk && lo >= 0xDC00 && lo <= 0xDFFF)
                    {
                        r.pos += 6; // consume the "\uXXXX" low half
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                }
                out += EncodeUtf8(cp, buf + out);
                break;
            }
            default:
                r.ok = false;
                return JsValue::Undefined();
            }
        }
        else if (static_cast<unsigned char>(c) < 0x20)
        {
            // Raw control chars are not legal inside a JSON string.
            r.ok = false;
            return JsValue::Undefined();
        }
        else
        {
            buf[out++] = c;
        }
    }
    r.ok = false; // unterminated string
    return JsValue::Undefined();
}

static JsValue JsonReadNumber(JsonReader& r)
{
    const u32 start = r.pos;
    if (r.Peek() == '-')
        r.Adv();
    while (r.pos < r.n)
    {
        char c = r.s[r.pos];
        if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-')
            ++r.pos;
        else
            break;
    }
    bool isInt;
    i64 iv;
    Sf32 fv;
    if (!ParseNumberText(r.s + start, r.pos - start, isInt, iv, fv))
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    return isInt ? JsValue::Int(iv) : JsValue::Float(fv);
}

static JsValue JsonReadArray(JsonReader& r)
{
    r.Adv(); // '['
    JsObject* arr = ObjNew(r.I.arena, true);
    if (!arr)
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    r.SkipWs();
    if (r.Peek() == ']')
    {
        r.Adv();
        return JsValue::Obj(arr);
    }
    for (;;)
    {
        JsValue v = JsonReadValue(r);
        if (!r.ok)
            return JsValue::Undefined();
        if (!ArrPush(arr, r.I.arena, v))
        {
            r.ok = false;
            return JsValue::Undefined();
        }
        r.SkipWs();
        char c = r.Adv();
        if (c == ',')
        {
            r.SkipWs();
            continue;
        }
        if (c == ']')
            break;
        r.ok = false;
        return JsValue::Undefined();
    }
    return JsValue::Obj(arr);
}

static JsValue JsonReadObject(JsonReader& r)
{
    r.Adv(); // '{'
    JsObject* obj = NewPlainObject(r.I);
    if (!obj)
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    r.SkipWs();
    if (r.Peek() == '}')
    {
        r.Adv();
        return JsValue::Obj(obj);
    }
    for (;;)
    {
        r.SkipWs();
        if (r.Peek() != '"')
        {
            r.ok = false;
            return JsValue::Undefined();
        }
        JsValue key = JsonReadString(r);
        if (!r.ok)
            return JsValue::Undefined();
        r.SkipWs();
        if (r.Adv() != ':')
        {
            r.ok = false;
            return JsValue::Undefined();
        }
        JsValue val = JsonReadValue(r);
        if (!r.ok)
            return JsValue::Undefined();
        if (!ObjSet(obj, r.I.arena, key.as.str->data, key.as.str->len, val))
        {
            r.ok = false;
            return JsValue::Undefined();
        }
        r.SkipWs();
        char c = r.Adv();
        if (c == ',')
            continue;
        if (c == '}')
            break;
        r.ok = false;
        return JsValue::Undefined();
    }
    return JsValue::Obj(obj);
}

static JsValue JsonReadValue(JsonReader& r)
{
    r.SkipWs();
    char c = r.Peek();
    switch (c)
    {
    case '"':
        return JsonReadString(r);
    case '{':
        return JsonReadObject(r);
    case '[':
        return JsonReadArray(r);
    case 't':
        if (r.Match("true", 4))
            return JsValue::Bool(true);
        break;
    case 'f':
        if (r.Match("false", 5))
            return JsValue::Bool(false);
        break;
    case 'n':
        if (r.Match("null", 4))
            return JsValue::Null();
        break;
    default:
        if (c == '-' || (c >= '0' && c <= '9'))
            return JsonReadNumber(r);
        break;
    }
    r.ok = false;
    return JsValue::Undefined();
}

// JSON.parse(text): returns the parsed value, or undefined on any
// malformed input (the engine surfaces parse errors as undefined rather
// than throwing — it has no try/catch). A 𐀀 surrogate pair is
// combined into its astral code point and emitted as 4-byte UTF-8; a
// lone surrogate half is emitted as 3-byte WTF-8 (lenient, not rejected).
static JsValue JsonParse(Interp& I, const JsValue* args, u32 argc)
{
    JsValue v = ArgOr(args, argc, 0);
    if (v.type != JsType::String || !v.as.str)
        return JsValue::Undefined();
    JsonReader r{I, v.as.str->data, v.as.str->len, 0, true};
    JsValue result = JsonReadValue(r);
    if (!r.ok)
        return JsValue::Undefined();
    r.SkipWs();
    if (r.pos != r.n) // trailing garbage after the value
        return JsValue::Undefined();
    return result;
}

// ----------------------- RegExp runtime -----------------------

// The per-match VM step budget, capped to the interpreter's remaining
// budget so a regex can never out-run the global execution bound. A
// representative cost is then charged back against I.stepBudget so a
// script that runs many regexes still terminates.
static u64 ReBudget(Interp& I)
{
    u64 b = I.stepBudget < kReDefaultSteps ? I.stepBudget : kReDefaultSteps;
    return b;
}

// Charge `consumed`-ish work back against the interpreter budget. We
// don't thread the exact VM step count back out; charging a flat
// proportional amount keeps the accounting simple while ensuring forward
// progress toward Timeout under a regex-heavy loop.
static void ReCharge(Interp& I, u32 inputLen)
{
    u64 cost = 64 + static_cast<u64>(inputLen);
    I.stepBudget = (I.stepBudget > cost) ? (I.stepBudget - cost) : 0;
}

// Coerce an argument to the regex object it denotes: a regex value passes
// through; any other value is compiled as a literal source string (no
// flags). Returns null on a bad pattern.
static JsObject* AsRegExp(Interp& I, const JsValue& v)
{
    if (v.type == JsType::Object && v.as.obj && v.as.obj->regexp)
        return v.as.obj;
    JsString* s = ToJsString(I, v);
    if (!s)
        return nullptr;
    Result<JsValue> r = MakeRegExp(I, s->data, s->len, "", 0);
    if (!r || r.value().type != JsType::Object)
        return nullptr;
    return r.value().as.obj;
}

// Build the exec() result array: [whole, group1, group2, ...] plus an
// `index` property. Unmatched groups become undefined.
static Result<JsValue> ReBuildMatchArray(Interp& I, const JsString* s, const ReProgram* prog, const ReMatch& m)
{
    JsObject* arr = ObjNew(I.arena, true);
    if (!arr)
        return Err{ErrorCode::OutOfMemory};
    for (u32 gi = 0; gi < prog->groupCount; ++gi)
    {
        u32 a = m.caps[2 * gi];
        u32 b = m.caps[2 * gi + 1];
        if (a == kReNoCap || b == kReNoCap || b < a)
        {
            if (!ArrPush(arr, I.arena, JsValue::Undefined()))
                return Err{ErrorCode::OutOfMemory};
        }
        else
        {
            if (!ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + a, b - a))))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    ObjSet(arr, I.arena, "index", 5, JsValue::Int(static_cast<i64>(m.start)));
    return JsValue::Obj(arr);
}

// String.prototype.replace / replaceAll with a regex pattern. Supports
// `$&` (whole match), `$$` (literal '$'), and `$1`..`$9` (captures) in a
// string replacement, or a callable function replacer
// `fn(match, p1..pn, offset, string)`. A `g` flag (or `forceGlobal` from
// replaceAll) replaces every non-overlapping match, else only the first.
static Result<JsValue> ReReplace(Interp& I, const JsString* s, JsObject* reObj, const JsValue& repV, bool forceGlobal)
{
    JsRegExp* re = reObj->regexp;
    const ReProgram* prog = re->prog;
    const bool fnRep = repV.IsCallable();
    const JsString* rep = nullptr;
    char repTmp[64];
    JsString repSynth{};
    if (!fnRep)
    {
        if (repV.type == JsType::String && repV.as.str)
            rep = repV.as.str;
        else
        {
            u32 n = ValueToChars(repV, repTmp, sizeof(repTmp));
            repSynth.data = repTmp;
            repSynth.len = n;
            rep = &repSynth;
        }
    }

    char* out = nullptr;
    u32 outLen = 0, outCap = 0;
    auto append = [&](const char* src, u32 n) -> bool
    {
        if (outLen + n + 1 > outCap)
        {
            u32 nc = outCap ? outCap * 2 : 64;
            while (nc < outLen + n + 1)
                nc *= 2;
            char* nb = static_cast<char*>(I.arena.Alloc(nc, 1));
            if (!nb)
                return false;
            for (u32 i = 0; i < outLen; ++i)
                nb[i] = out[i];
            out = nb;
            outCap = nc;
        }
        for (u32 i = 0; i < n; ++i)
            out[outLen + i] = src[i];
        outLen += n;
        return true;
    };

    const bool global = prog->global || forceGlobal;
    u32 copyFrom = 0;
    u32 pos = 0;
    if (global)
    {
        RegExpSetLastIndex(I, reObj, 0);
    }
    else if (prog->sticky)
    {
        pos = RegExpGetLastIndex(reObj);
        if (pos > s->len)
        {
            RegExpSetLastIndex(I, reObj, 0);
            return JsValue::Str(MakeString(I.arena, s->data, s->len));
        }
    }

    bool any = false;
    while (pos <= s->len)
    {
        ReMatch m = ReExec(I.arena, prog, s->data, s->len, pos, ReBudget(I));
        ReCharge(I, s->len);
        if (!m.matched)
        {
            if (!global && prog->sticky)
                RegExpSetLastIndex(I, reObj, 0);
            break;
        }
        // copy the gap before the match
        if (!append(s->data + copyFrom, m.start - copyFrom))
            return Err{ErrorCode::OutOfMemory};
        if (fnRep)
        {
            JsValue cbArgs[kReMaxGroups + 2];
            u32 cbArgc = 0;
            cbArgs[cbArgc++] = JsValue::Str(MakeString(I.arena, s->data + m.start, m.end - m.start));
            for (u32 gi = 1; gi < prog->groupCount && gi < kReMaxGroups; ++gi)
            {
                u32 a = m.caps[2 * gi], b = m.caps[2 * gi + 1];
                if (a != kReNoCap && b != kReNoCap && b >= a)
                    cbArgs[cbArgc++] = JsValue::Str(MakeString(I.arena, s->data + a, b - a));
                else
                    cbArgs[cbArgc++] = JsValue::Undefined();
            }
            cbArgs[cbArgc++] = JsValue::Int(static_cast<i64>(m.start));
            cbArgs[cbArgc++] = JsValue::Str(MakeString(I.arena, s->data, s->len));
            Result<JsValue> r = CallFunction(I, repV.as.fn, cbArgs, cbArgc, JsValue::Undefined());
            if (!r)
                return r;
            JsValue rv = r.value();
            if (rv.type == JsType::String && rv.as.str)
            {
                if (!append(rv.as.str->data, rv.as.str->len))
                    return Err{ErrorCode::OutOfMemory};
            }
            else
            {
                char cbuf[64];
                u32 cn = ValueToChars(rv, cbuf, sizeof(cbuf));
                if (!append(cbuf, cn))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        else
        {
            // expand the replacement, honoring $&, $$, and $1..$9
            for (u32 i = 0; i < rep->len; ++i)
            {
                char rc = rep->data[i];
                if (rc == '$' && i + 1 < rep->len)
                {
                    char nx = rep->data[i + 1];
                    if (nx == '&')
                    {
                        if (!append(s->data + m.start, m.end - m.start))
                            return Err{ErrorCode::OutOfMemory};
                        ++i;
                        continue;
                    }
                    if (nx == '$')
                    {
                        if (!append("$", 1))
                            return Err{ErrorCode::OutOfMemory};
                        ++i;
                        continue;
                    }
                    if (nx >= '1' && nx <= '9')
                    {
                        u32 gi = static_cast<u32>(nx - '0');
                        if (gi < prog->groupCount)
                        {
                            u32 a = m.caps[2 * gi], b = m.caps[2 * gi + 1];
                            if (a != kReNoCap && b != kReNoCap && b >= a)
                                if (!append(s->data + a, b - a))
                                    return Err{ErrorCode::OutOfMemory};
                        }
                        ++i;
                        continue;
                    }
                }
                if (!append(&rc, 1))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        any = true;
        copyFrom = m.end;
        if (!global)
        {
            if (prog->sticky)
                RegExpSetLastIndex(I, reObj, m.end);
            break;
        }
        // advance; guard against a zero-width match looping forever
        // (in 'u' mode, advance by a full UTF-8 code point).
        if (m.end > m.start)
            pos = m.end;
        else
            pos = ReAdvanceIndex(s->data, s->len, m.end, prog->unicode);
    }
    if (global)
        RegExpSetLastIndex(I, reObj, 0);
    // tail
    if (copyFrom < s->len)
        if (!append(s->data + copyFrom, s->len - copyFrom))
            return Err{ErrorCode::OutOfMemory};
    (void)any;
    return JsValue::Str(MakeString(I.arena, out ? out : "", outLen));
}

// String.prototype.split with a regex separator. Splits at every match and
// splices capture groups in the separator into the result array per ES spec.
static Result<JsValue> ReSplit(Interp& I, const JsString* s, JsObject* reObj)
{
    JsObject* arr = ObjNew(I.arena, true);
    if (!arr)
        return Err{ErrorCode::OutOfMemory};
    // Per ES RegExp.prototype[@@split], split always scans the whole string
    // regardless of the separator's 'y' flag while preserving 'u'/'i'/'m'/'s'.
    ReProgram scanProg = *reObj->regexp->prog;
    scanProg.sticky = false;
    u32 last = 0, pos = 0;
    while (pos <= s->len)
    {
        ReMatch m = ReExec(I.arena, &scanProg, s->data, s->len, pos, ReBudget(I));
        ReCharge(I, s->len);
        if (!m.matched)
            break;
        if (m.end == last)
        {
            // zero-width separator match at current boundary: advance by a
            // full UTF-8 code point ('u' mode) or byte to make progress.
            if (pos >= s->len)
                break;
            pos = ReAdvanceIndex(s->data, s->len, pos, scanProg.unicode);
            continue;
        }
        if (m.end == m.start && m.start == s->len)
            break;
        if (!ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + last, m.start - last))))
            return Err{ErrorCode::OutOfMemory};
        for (u32 gi = 1; gi < scanProg.groupCount; ++gi)
        {
            u32 a = m.caps[2 * gi];
            u32 b = m.caps[2 * gi + 1];
            if (a == kReNoCap || b == kReNoCap || b < a)
            {
                if (!ArrPush(arr, I.arena, JsValue::Undefined()))
                    return Err{ErrorCode::OutOfMemory};
            }
            else
            {
                if (!ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + a, b - a))))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        last = m.end;
        if (m.end == m.start)
        {
            if (m.end >= s->len)
                break;
            pos = ReAdvanceIndex(s->data, s->len, m.end, scanProg.unicode);
        }
        else
        {
            pos = m.end;
        }
    }
    if (!ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + last, s->len - last))))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(arr);
}

// ----------------------- Date runtime -----------------------
//
// A Date carries one number: `dateMs`, milliseconds since the Unix epoch
// (UTC). The getters derive the civil calendar from it on demand with a
// standard days-from-epoch algorithm; the setters and ISO-8601 parser use
// the exact inverse (`CivilToMs`).

// Read the wall clock as milliseconds since the Unix epoch. Built on the
// kernel's CMOS-RTC FILETIME source (100ns ticks since 1601). Returns 0
// when the RTC is unavailable (FILETIME == 0) so Date degrades to the
// epoch rather than faulting — matching browser.cpp::NowUnix.
static i64 DateNowMs()
{
    constexpr u64 kFiletimePerMs = 10000ULL;                 // 100ns ticks per ms
    constexpr u64 kFiletimeUnixOffsetMs = 11644473600000ULL; // ms 1601->1970
    const u64 ft = duetos::time::RealtimeFiletime();
    if (ft == 0)
        return 0; // RTC unavailable — epoch
    const u64 ms1601 = ft / kFiletimePerMs;
    if (ms1601 <= kFiletimeUnixOffsetMs)
        return 0;
    return static_cast<i64>(ms1601 - kFiletimeUnixOffsetMs);
}

// Floor-divide / floor-mod for signed values (epoch ms can be negative
// for pre-1970 dates). C++ `/` and `%` truncate toward zero, which is
// wrong for the calendar arithmetic below when the numerator is negative.
static i64 FloorDiv(i64 a, i64 b)
{
    i64 q = a / b;
    if ((a % b != 0) && ((a < 0) != (b < 0)))
        --q;
    return q;
}
static i64 FloorMod(i64 a, i64 b)
{
    i64 r = a % b;
    if (r != 0 && ((r < 0) != (b < 0)))
        r += b;
    return r;
}

// Broken-down UTC calendar fields derived from epoch milliseconds.
struct CivilTime
{
    i64 year;    // full year, e.g. 1970
    i64 month;   // 0..11 (0 = January)
    i64 day;     // 1..31
    i64 weekday; // 0..6 (0 = Sunday)
    i64 hour;    // 0..23
    i64 minute;  // 0..59
    i64 second;  // 0..59
    i64 millis;  // 0..999
};

// Convert epoch ms to broken-down UTC fields. The date math is Howard
// Hinnant's well-known days-from-epoch inverse (civil_from_days), which
// is exact for the full proleptic-Gregorian range and handles negative
// day counts (pre-1970) correctly.
static CivilTime CivilFromMs(i64 ms)
{
    i64 days = FloorDiv(ms, 86400000LL);
    i64 rem = FloorMod(ms, 86400000LL); // ms into the day, always >= 0

    CivilTime ct{};
    ct.hour = rem / 3600000LL;
    rem %= 3600000LL;
    ct.minute = rem / 60000LL;
    rem %= 60000LL;
    ct.second = rem / 1000LL;
    ct.millis = rem % 1000LL;

    // Weekday: 1970-01-01 was a Thursday (4). Floor-mod keeps it in 0..6
    // even for negative `days`.
    ct.weekday = FloorMod(days + 4, 7);

    // civil_from_days: shift the era so the leap-day lands at the end of a
    // 400-year cycle, then unwind year/month/day.
    i64 z = days + 719468; // shift epoch to 0000-03-01
    i64 era = FloorDiv(z, 146097);
    i64 doe = z - era * 146097;                                      // [0, 146096]
    i64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    i64 y = yoe + era * 400;
    i64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    i64 mp = (5 * doy + 2) / 153;                      // [0, 11], Mar=0
    ct.day = doy - (153 * mp + 2) / 5 + 1;             // [1, 31]
    ct.month = mp < 10 ? mp + 3 : mp - 9;              // [1, 12], Jan=1
    ct.year = y + (ct.month <= 2 ? 1 : 0);
    ct.month -= 1; // JS months are 0-based
    return ct;
}

// Exact inverse of CivilFromMs (Howard Hinnant's days_from_civil).
// `month0` is 0-based (0 = January); handles out-of-range month/day
// overflow (e.g. month 12 -> next year Jan) by normalizing `month0`.
static i64 CivilToMs(i64 year, i64 month0, i64 day, i64 hour, i64 minute, i64 second, i64 millis)
{
    year += FloorDiv(month0, 12);
    i64 m = FloorMod(month0, 12) + 1; // 1..12
    i64 y = year - (m <= 2 ? 1 : 0);
    i64 era = FloorDiv(y, 400);
    i64 yoe = y - era * 400;                                    // [0, 399]
    i64 doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + day - 1; // [0, 365]
    i64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;            // [0, 146096]
    i64 days = era * 146097 + doe - 719468;
    return days * 86400000LL + hour * 3600000LL + minute * 60000LL + second * 1000LL + millis;
}

// Parse an ISO-8601 / RFC-3339 date string:
//   "YYYY-MM-DD"
//   "YYYY-MM-DDTHH:MM"
//   "YYYY-MM-DDTHH:MM:SS"
//   "YYYY-MM-DDTHH:MM:SS.mmm"
// with optional trailing "Z" or "+HH:MM" / "-HH:MM" / "+HHMM" offset (and
// optional space instead of 'T'). Returns true and writes `*outMs` on
// success.
static bool ParseDateString(const char* s, u32 len, i64& outMs)
{
    u32 i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
        ++i;
    while (len > i && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\n' || s[len - 1] == '\r'))
        --len;

    auto readDigits = [&](u32 count, i64& outVal) -> bool
    {
        if (i + count > len)
            return false;
        i64 v = 0;
        for (u32 k = 0; k < count; ++k)
        {
            char c = s[i + k];
            if (c < '0' || c > '9')
                return false;
            v = v * 10 + (c - '0');
        }
        i += count;
        outVal = v;
        return true;
    };

    bool negYear = false;
    if (i < len && (s[i] == '+' || s[i] == '-'))
    {
        negYear = (s[i] == '-');
        ++i;
    }
    i64 year = 0, month = 1, day = 1, hour = 0, minute = 0, second = 0, millis = 0;
    if (!readDigits(4, year))
        return false;
    if (negYear)
        year = -year;
    if (i < len && s[i] == '-')
    {
        ++i;
        if (!readDigits(2, month) || month < 1 || month > 12)
            return false;
        if (i < len && s[i] == '-')
        {
            ++i;
            if (!readDigits(2, day) || day < 1 || day > 31)
                return false;
        }
    }

    i64 tzOffsetMs = 0;
    if (i < len && (s[i] == 'T' || s[i] == 't' || s[i] == ' '))
    {
        ++i;
        if (!readDigits(2, hour) || hour > 24 || i >= len || s[i] != ':')
            return false;
        ++i;
        if (!readDigits(2, minute) || minute > 59)
            return false;
        if (i < len && s[i] == ':')
        {
            ++i;
            if (!readDigits(2, second) || second > 60)
                return false;
            if (i < len && s[i] == '.')
            {
                ++i;
                u32 scale = 100;
                bool anyFrac = false;
                while (i < len && s[i] >= '0' && s[i] <= '9')
                {
                    anyFrac = true;
                    if (scale > 0)
                    {
                        millis += (s[i] - '0') * static_cast<i64>(scale);
                        scale /= 10;
                    }
                    ++i;
                }
                if (!anyFrac)
                    return false;
            }
        }
        if (i < len && (s[i] == 'Z' || s[i] == 'z'))
        {
            ++i;
        }
        else if (i < len && (s[i] == '+' || s[i] == '-'))
        {
            bool negTz = (s[i] == '-');
            ++i;
            i64 tzH = 0, tzM = 0;
            if (!readDigits(2, tzH) || tzH > 23)
                return false;
            if (i < len && s[i] == ':')
                ++i;
            if (i < len && s[i] >= '0' && s[i] <= '9')
            {
                if (!readDigits(2, tzM) || tzM > 59)
                    return false;
            }
            tzOffsetMs = (tzH * 60 + tzM) * 60000LL;
            if (negTz)
                tzOffsetMs = -tzOffsetMs;
        }
    }
    if (i != len)
        return false;
    outMs = CivilToMs(year, month - 1, day, hour, minute, second, millis) - tzOffsetMs;
    return true;
}

static i64 DateFromFieldsArgs(const JsValue* args, u32 argc)
{
    i64 y = argc >= 1 ? ToInt(args[0]) : 1970;
    if (y >= 0 && y <= 99)
        y += 1900;
    i64 m = argc >= 2 ? ToInt(args[1]) : 0;
    i64 d = argc >= 3 ? ToInt(args[2]) : 1;
    i64 h = argc >= 4 ? ToInt(args[3]) : 0;
    i64 min = argc >= 5 ? ToInt(args[4]) : 0;
    i64 s = argc >= 6 ? ToInt(args[5]) : 0;
    i64 ms = argc >= 7 ? ToInt(args[6]) : 0;
    return CivilToMs(y, m, d, h, min, s, ms);
}

// Construct a Date object:
//   `new Date()` / `Date()` -> now
//   `new Date(ms)` -> epoch ms
//   `new Date("YYYY-MM-DD...")` -> parsed ISO-8601 UTC epoch ms
//   `new Date(y, m[, d, h, min, s, ms])` -> UTC calendar fields
static Result<JsValue> DateConstruct(Interp& I, const JsValue* args, u32 argc)
{
    JsObject* o = NewPlainObject(I);
    if (!o)
        return Err{ErrorCode::OutOfMemory};
    o->isDate = true;
    if (argc == 0)
        o->dateMs = DateNowMs();
    else if (argc >= 2)
        o->dateMs = DateFromFieldsArgs(args, argc);
    else
    {
        JsValue a0 = args[0];
        if (a0.type == JsType::Number)
            o->dateMs = a0.as.num.isInt ? a0.as.num.ival : static_cast<i64>(Sf32ToI32(a0.as.num.fval));
        else if (a0.type == JsType::String && a0.as.str)
        {
            i64 parsed = 0;
            o->dateMs = ParseDateString(a0.as.str->data, a0.as.str->len, parsed) ? parsed : 0;
        }
        else
            o->dateMs = 0;
    }
    return JsValue::Obj(o);
}

// Dispatch the calendar getters (getFullYear/getMonth/.../getMilliseconds) on
// a Date receiver. Returns NaN if the receiver isn't a Date.
static Result<JsValue> DateGetField(const JsValue& recv, u16 id)
{
    if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->isDate)
        return JsValue::Float(Sf32QNaN());
    CivilTime ct = CivilFromMs(recv.as.obj->dateMs);
    switch (id)
    {
    case kDateGetFullYear:
        return JsValue::Int(ct.year);
    case kDateGetMonth:
        return JsValue::Int(ct.month);
    case kDateGetDate:
        return JsValue::Int(ct.day);
    case kDateGetDay:
        return JsValue::Int(ct.weekday);
    case kDateGetHours:
        return JsValue::Int(ct.hour);
    case kDateGetMinutes:
        return JsValue::Int(ct.minute);
    case kDateGetSeconds:
        return JsValue::Int(ct.second);
    case kDateGetMilliseconds:
        return JsValue::Int(ct.millis);
    default:
        return JsValue::Float(Sf32QNaN());
    }
}

static Result<JsValue> DateSetField(const JsValue& recv, u16 id, const JsValue* args, u32 argc)
{
    if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->isDate)
        return JsValue::Float(Sf32QNaN());
    if (id == kDateSetTime)
    {
        recv.as.obj->dateMs = ToInt(ArgOr(args, argc, 0));
        return JsValue::Int(recv.as.obj->dateMs);
    }
    CivilTime ct = CivilFromMs(recv.as.obj->dateMs);
    switch (id)
    {
    case kDateSetFullYear:
        if (argc >= 1)
            ct.year = ToInt(args[0]);
        if (argc >= 2)
            ct.month = ToInt(args[1]);
        if (argc >= 3)
            ct.day = ToInt(args[2]);
        break;
    case kDateSetMonth:
        if (argc >= 1)
            ct.month = ToInt(args[0]);
        if (argc >= 2)
            ct.day = ToInt(args[1]);
        break;
    case kDateSetDate:
        if (argc >= 1)
            ct.day = ToInt(args[0]);
        break;
    case kDateSetHours:
        if (argc >= 1)
            ct.hour = ToInt(args[0]);
        if (argc >= 2)
            ct.minute = ToInt(args[1]);
        if (argc >= 3)
            ct.second = ToInt(args[2]);
        if (argc >= 4)
            ct.millis = ToInt(args[3]);
        break;
    case kDateSetMinutes:
        if (argc >= 1)
            ct.minute = ToInt(args[0]);
        if (argc >= 2)
            ct.second = ToInt(args[1]);
        if (argc >= 3)
            ct.millis = ToInt(args[2]);
        break;
    case kDateSetSeconds:
        if (argc >= 1)
            ct.second = ToInt(args[0]);
        if (argc >= 2)
            ct.millis = ToInt(args[1]);
        break;
    case kDateSetMilliseconds:
        if (argc >= 1)
            ct.millis = ToInt(args[0]);
        break;
    default:
        break;
    }
    recv.as.obj->dateMs = CivilToMs(ct.year, ct.month, ct.day, ct.hour, ct.minute, ct.second, ct.millis);
    return JsValue::Int(recv.as.obj->dateMs);
}

// Date.prototype.toISOString -> "YYYY-MM-DDTHH:MM:SS.mmmZ" (UTC).
static Result<JsValue> DateToISOString(Interp& I, const JsValue& recv)
{
    if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->isDate)
        return JsValue::Str(MakeString(I.arena, "Invalid Date", 12));
    i64 ms = recv.as.obj->dateMs;
    CivilTime ct = CivilFromMs(ms);
    i64 millis = FloorMod(ms, 1000LL);

    // Fixed-width zero-padded fields. Year is 4 digits (GAP: years
    // outside 0..9999 are not given the ES +NNNNNN extended form).
    char buf[28];
    u32 o = 0;
    auto pad = [&](i64 v, u32 width)
    {
        char tmp[8];
        u32 t = 0;
        u64 uv = v < 0 ? 0 : static_cast<u64>(v);
        if (uv == 0)
            tmp[t++] = '0';
        while (uv)
        {
            tmp[t++] = static_cast<char>('0' + (uv % 10));
            uv /= 10;
        }
        for (u32 k = t; k < width; ++k)
            buf[o++] = '0';
        while (t)
            buf[o++] = tmp[--t];
    };
    pad(ct.year, 4);
    buf[o++] = '-';
    pad(ct.month + 1, 2);
    buf[o++] = '-';
    pad(ct.day, 2);
    buf[o++] = 'T';
    pad(ct.hour, 2);
    buf[o++] = ':';
    pad(ct.minute, 2);
    buf[o++] = ':';
    pad(ct.second, 2);
    buf[o++] = '.';
    pad(millis, 3);
    buf[o++] = 'Z';
    return JsValue::Str(MakeString(I.arena, buf, o));
}

// SEC-101: receiver type-confusion guard. The String/Array prototype
// methods are first-class values (GetMemberImpl hands them back as
// JsFunction), so a script can detach one and re-invoke it on a
// receiver of the wrong tag — `var f = [].push; f(1)` gives recv =
// Undefined (null union), and `o.f = "x".charCodeAt; o.f(0)` gives recv
// = an arbitrary JsObject*. The String handlers blind-cast recv.as.str
// and the Array handlers recv.as.obj, so a mismatched receiver is a
// kernel null-deref / wild-pointer read. Reject up front, exactly as
// the Date/RegExp handlers already do (kObjToString/kNumToString stay
// type-generic by contract and read no pointer through recv).
// Contract: the kStr*/kArr* ids are contiguous groups in NativeFn
// (builtins.h) — keep new members inside their group.
static inline bool IsStringReceiverNative(u16 id)
{
    return id >= kStrCharAt && id <= kStrSearch;
}
static inline bool IsArrayReceiverNative(u16 id)
{
    return id >= kArrPush && id <= kArrReduce;
}

Result<JsValue> CallNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    if (IsStringReceiverNative(id) && recv.type != JsType::String)
        return Err{::duetos::core::ErrorCode::BadState};
    if (IsArrayReceiverNative(id) && (recv.type != JsType::Object || recv.as.obj == nullptr || !recv.as.obj->isArray))
        return Err{::duetos::core::ErrorCode::BadState};
    switch (id)
    {
    case kConsoleLog:
        return ConsoleLog(I, args, argc);

    case kParseInt:
    {
        JsValue v = ArgOr(args, argc, 0);
        // Radix argument (arg[1]): 0 (or absent) auto-detects 0x/decimal.
        int radix = 0;
        if (argc >= 2 && args[1].type == JsType::Number)
            radix = static_cast<int>(ToInt(args[1]));
        if (v.type == JsType::Number)
        {
            // parseInt(number) with no/decimal radix truncates toward
            // zero; a non-trivial radix re-parses the decimal text form.
            if (radix == 0 || radix == 10)
                return JsValue::Int(ToInt(v));
            char buf[32];
            u32 n = ValueToChars(v, buf, sizeof(buf));
            i64 iv;
            if (ParseIntPrefix(buf, n, radix, iv))
                return JsValue::Int(iv);
            return JsValue::Float(Sf32QNaN());
        }
        if (v.type == JsType::String)
        {
            i64 iv;
            if (ParseIntPrefix(v.as.str->data, v.as.str->len, radix, iv))
                return JsValue::Int(iv);
        }
        return JsValue::Float(Sf32QNaN());
    }
    case kParseFloat:
    {
        JsValue v = ArgOr(args, argc, 0);
        if (v.type == JsType::Number)
            return v;
        if (v.type == JsType::String)
        {
            bool isInt;
            i64 iv;
            Sf32 fv;
            if (ParseFloatPrefix(v.as.str->data, v.as.str->len, isInt, iv, fv))
                return isInt ? JsValue::Int(iv) : JsValue::Float(fv);
        }
        return JsValue::Float(Sf32QNaN());
    }
    case kIsNaN:
    {
        JsValue v = ArgOr(args, argc, 0);
        return JsValue::Bool(NumIsNaN(v) || v.type != JsType::Number);
    }
    case kIsFinite:
    {
        // isFinite(v): true only for an actual finite Number. Integer
        // payloads are always finite; a float payload must be neither
        // NaN nor +/-Infinity. Non-numbers are not finite (no coercion —
        // matches Number.isFinite rather than the coercing global, which
        // is the safer subset for real-page scripts).
        JsValue v = ArgOr(args, argc, 0);
        if (v.type != JsType::Number)
            return JsValue::Bool(false);
        if (v.as.num.isInt)
            return JsValue::Bool(true);
        return JsValue::Bool(!Sf32IsNaN(v.as.num.fval) && !Sf32IsInf(v.as.num.fval));
    }

    case kMathFloor:
    {
        JsValue v = ArgOr(args, argc, 0);
        if (v.IsNumber() && v.as.num.isInt)
            return v;
        return JsValue::Int(Sf32ToI32(Sf32Floor(NumberToSf32(v))));
    }
    case kMathCeil:
    {
        JsValue v = ArgOr(args, argc, 0);
        if (v.IsNumber() && v.as.num.isInt)
            return v;
        return JsValue::Int(Sf32ToI32(Sf32Ceil(NumberToSf32(v))));
    }
    case kMathRound:
    {
        JsValue v = ArgOr(args, argc, 0);
        if (v.IsNumber() && v.as.num.isInt)
            return v;
        return JsValue::Int(Sf32ToI32(Sf32Round(NumberToSf32(v))));
    }
    case kMathAbs:
    {
        JsValue v = ArgOr(args, argc, 0);
        if (v.IsNumber() && v.as.num.isInt)
            return JsValue::Int(v.as.num.ival < 0 ? -v.as.num.ival : v.as.num.ival);
        return JsValue::Float(Sf32Abs(NumberToSf32(v)));
    }
    case kMathMax:
    case kMathMin:
    {
        if (argc == 0)
            return JsValue::Float(id == kMathMax ? Sf32Neg(Sf32Inf()) : Sf32Inf());
        JsValue best = args[0];
        for (u32 i = 1; i < argc; ++i)
        {
            int cmp = NumCompare(args[i], best);
            if ((id == kMathMax && cmp > 0) || (id == kMathMin && cmp < 0))
                best = args[i];
        }
        return best;
    }
    case kMathPow:
    {
        JsValue b = ArgOr(args, argc, 0);
        JsValue e = ArgOr(args, argc, 1);
        // exact integer fast-path for small non-negative exponents
        if (b.IsNumber() && b.as.num.isInt && e.IsNumber() && e.as.num.isInt && e.as.num.ival >= 0 &&
            e.as.num.ival < 31)
        {
            i64 r = 1;
            for (i64 k = 0; k < e.as.num.ival; ++k)
                r *= b.as.num.ival;
            return JsValue::Int(r);
        }
        return JsValue::Float(Sf32Pow(NumberToSf32(b), NumberToSf32(e)));
    }
    case kMathSqrt:
        return JsValue::Float(Sf32Sqrt(NumberToSf32(ArgOr(args, argc, 0))));
    case kMathSin:
        return JsValue::Float(Sf32Sin(NumberToSf32(ArgOr(args, argc, 0))));
    case kMathCos:
        return JsValue::Float(Sf32Cos(NumberToSf32(ArgOr(args, argc, 0))));
    case kMathTan:
    {
        // tan(x) = sin(x) / cos(x). The soft-float lib has no Sf32Tan, so
        // we compose it; Sf32Div yields +/-Inf at the cos==0 poles, which
        // is the correct JS result (Math.tan(PI/2) ~ a huge finite value
        // in real JS too, since PI/2 isn't exactly representable).
        Sf32 x = NumberToSf32(ArgOr(args, argc, 0));
        return JsValue::Float(Sf32Div(Sf32Sin(x), Sf32Cos(x)));
    }
    case kMathLog:
        return JsValue::Float(Sf32Log(NumberToSf32(ArgOr(args, argc, 0))));
    case kMathExp:
        return JsValue::Float(Sf32Exp(NumberToSf32(ArgOr(args, argc, 0))));
    case kMathRandom:
    {
        // A double in [0, 1) from the kernel PRNG. We take 24 random bits
        // (the binary32 mantissa width) and scale by 2^-24 so the result
        // is always strictly < 1 and exactly representable in Sf32 — this
        // avoids any rounding that could land on 1.0. Non-deterministic by
        // nature; the self-test asserts the RANGE, never a specific value.
        u32 bits24 = static_cast<u32>(duetos::core::RandomU64() & 0xFFFFFFu);
        Sf32 num = Sf32FromU32(bits24);
        Sf32 denom = Sf32FromU32(1u << 24); // 16777216.0, exact in binary32
        return JsValue::Float(Sf32Div(num, denom));
    }

    case kDateCtor:
        return DateConstruct(I, args, argc);
    case kDateNow:
        return JsValue::Int(DateNowMs());
    case kDateParse:
    {
        JsValue a0 = ArgOr(args, argc, 0);
        if (a0.type == JsType::String && a0.as.str)
        {
            i64 ms = 0;
            if (ParseDateString(a0.as.str->data, a0.as.str->len, ms))
                return JsValue::Int(ms);
        }
        return JsValue::Float(Sf32QNaN());
    }
    case kDateUTC:
        if (argc == 0)
            return JsValue::Float(Sf32QNaN());
        return JsValue::Int(DateFromFieldsArgs(args, argc));
    case kDateGetTime:
        if (recv.type == JsType::Object && recv.as.obj && recv.as.obj->isDate)
            return JsValue::Int(recv.as.obj->dateMs);
        return JsValue::Float(Sf32QNaN());
    case kDateGetFullYear:
    case kDateGetMonth:
    case kDateGetDate:
    case kDateGetDay:
    case kDateGetHours:
    case kDateGetMinutes:
    case kDateGetSeconds:
    case kDateGetMilliseconds:
        return DateGetField(recv, id);
    case kDateSetTime:
    case kDateSetFullYear:
    case kDateSetMonth:
    case kDateSetDate:
    case kDateSetHours:
    case kDateSetMinutes:
    case kDateSetSeconds:
    case kDateSetMilliseconds:
        return DateSetField(recv, id, args, argc);
    case kDateToISOString:
        return DateToISOString(I, recv);

    case kNumToFixed:
        return NumToFixed(I, recv, args, argc);
    case kNumToString:
        return NumToString(I, recv, args, argc);

    case kStrCharAt:
        return StrCharAt(I, recv, args, argc);
    case kStrCharCodeAt:
        return StrCharCodeAt(I, recv, args, argc);
    case kStrIndexOf:
        return StrIndexOf(I, recv, args, argc);
    case kStrLastIndexOf:
        return StrLastIndexOf(I, recv, args, argc);
    case kStrSlice:
        return StrSlice(I, recv, args, argc);
    case kStrSubstring:
        return StrSubstring(I, recv, args, argc);
    case kStrToUpper:
        return StrCase(I, recv, true);
    case kStrToLower:
        return StrCase(I, recv, false);
    case kStrSplit:
        return StrSplit(I, recv, args, argc);
    case kStrReplace:
        return StrReplaceImpl(I, recv, args, argc, false);
    case kStrReplaceAll:
        return StrReplaceImpl(I, recv, args, argc, true);
    case kStrTrim:
        return StrTrimImpl(I, recv, true, true);
    case kStrTrimStart:
        return StrTrimImpl(I, recv, true, false);
    case kStrTrimEnd:
        return StrTrimImpl(I, recv, false, true);
    case kStrStartsWith:
        return StrStartsWith(I, recv, args, argc);
    case kStrEndsWith:
        return StrEndsWith(I, recv, args, argc);
    case kStrIncludes:
        return StrIncludes(I, recv, args, argc);
    case kStrRepeat:
        return StrRepeat(I, recv, args, argc);
    case kStrPadStart:
        return StrPad(I, recv, args, argc, true);
    case kStrPadEnd:
        return StrPad(I, recv, args, argc, false);
    case kStrFromCharCode:
        return StrFromCharCode(I, args, argc);

    case kStrMatch:
    {
        // String.prototype.match(re). Non-global: returns the exec-style
        // array (with `index`) or null (honoring sticky `lastIndex` per ES).
        // Global: resets `lastIndex`, collects all matched substrings (or null
        // when none), advancing zero-width matches by a code point in 'u' mode.
        const JsString* s = recv.as.str;
        if (!s)
            return JsValue::Null();
        JsObject* reObj = AsRegExp(I, ArgOr(args, argc, 0));
        if (!reObj)
            return Err{ErrorCode::InvalidArgument};
        const ReProgram* prog = reObj->regexp->prog;
        if (!prog->global)
        {
            u32 startAt = prog->sticky ? RegExpGetLastIndex(reObj) : 0;
            if (prog->sticky && startAt > s->len)
            {
                RegExpSetLastIndex(I, reObj, 0);
                return JsValue::Null();
            }
            ReMatch m = ReExec(I.arena, prog, s->data, s->len, startAt, ReBudget(I));
            ReCharge(I, s->len);
            if (!m.matched)
            {
                if (prog->sticky)
                    RegExpSetLastIndex(I, reObj, 0);
                return JsValue::Null();
            }
            if (prog->sticky)
                RegExpSetLastIndex(I, reObj, m.end);
            return ReBuildMatchArray(I, s, prog, m);
        }
        RegExpSetLastIndex(I, reObj, 0);
        JsObject* arr = ObjNew(I.arena, true);
        if (!arr)
            return Err{ErrorCode::OutOfMemory};
        u32 pos = 0;
        bool any = false;
        while (pos <= s->len)
        {
            ReMatch m = ReExec(I.arena, prog, s->data, s->len, pos, ReBudget(I));
            ReCharge(I, s->len);
            if (!m.matched)
                break;
            any = true;
            if (!ArrPush(arr, I.arena, JsValue::Str(MakeString(I.arena, s->data + m.start, m.end - m.start))))
                return Err{ErrorCode::OutOfMemory};
            pos = (m.end > m.start) ? m.end : ReAdvanceIndex(s->data, s->len, m.end, prog->unicode);
        }
        RegExpSetLastIndex(I, reObj, 0);
        if (!any)
            return JsValue::Null();
        return JsValue::Obj(arr);
    }
    case kStrSearch:
    {
        // String.prototype.search(re): index of the first match, or -1.
        // Preserves re.lastIndex per ES spec; sticky regexes match only at 0.
        const JsString* s = recv.as.str;
        if (!s)
            return JsValue::Int(-1);
        JsObject* reObj = AsRegExp(I, ArgOr(args, argc, 0));
        if (!reObj)
            return Err{ErrorCode::InvalidArgument};
        ReMatch m = ReExec(I.arena, reObj->regexp->prog, s->data, s->len, 0, ReBudget(I));
        ReCharge(I, s->len);
        return JsValue::Int(m.matched ? static_cast<i64>(m.start) : -1);
    }

    case kReTest:
    {
        // RegExp.prototype.test(str): true if the pattern matches. With
        // `g` or `y`, starts at lastIndex (failing & resetting if > len),
        // updates lastIndex = match.end on match, resets to 0 on miss.
        if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->regexp)
            return Err{ErrorCode::BadState};
        JsObject* reObj = recv.as.obj;
        JsRegExp* re = reObj->regexp;
        JsString* s = ToJsString(I, ArgOr(args, argc, 0));
        if (!s)
            return Err{ErrorCode::OutOfMemory};
        const bool stateful = re->prog->global || re->prog->sticky;
        u32 startAt = stateful ? RegExpGetLastIndex(reObj) : 0;
        if (stateful && startAt > s->len)
        {
            RegExpSetLastIndex(I, reObj, 0);
            return JsValue::Bool(false);
        }
        ReMatch m = ReExec(I.arena, re->prog, s->data, s->len, startAt, ReBudget(I));
        ReCharge(I, s->len);
        if (stateful)
            RegExpSetLastIndex(I, reObj, m.matched ? m.end : 0);
        return JsValue::Bool(m.matched);
    }
    case kReExec:
    {
        // RegExp.prototype.exec(str): the match array (+ `index`) or null.
        if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->regexp)
            return Err{ErrorCode::BadState};
        JsObject* reObj = recv.as.obj;
        JsRegExp* re = reObj->regexp;
        JsString* s = ToJsString(I, ArgOr(args, argc, 0));
        if (!s)
            return Err{ErrorCode::OutOfMemory};
        const bool stateful = re->prog->global || re->prog->sticky;
        u32 startAt = stateful ? RegExpGetLastIndex(reObj) : 0;
        if (stateful && startAt > s->len)
        {
            RegExpSetLastIndex(I, reObj, 0);
            return JsValue::Null();
        }
        ReMatch m = ReExec(I.arena, re->prog, s->data, s->len, startAt, ReBudget(I));
        ReCharge(I, s->len);
        if (!m.matched)
        {
            if (stateful)
                RegExpSetLastIndex(I, reObj, 0);
            return JsValue::Null();
        }
        if (stateful)
            RegExpSetLastIndex(I, reObj, m.end);
        return ReBuildMatchArray(I, s, re->prog, m);
    }
    case kRegExpCtor:
    {
        // RegExp(pattern[, flags]). A regex first-arg is re-wrapped with
        // (possibly new) flags; a string first-arg compiles directly.
        JsValue p = ArgOr(args, argc, 0);
        JsValue f = ArgOr(args, argc, 1);
        const char* flags = "";
        u32 flagsLen = 0;
        if (f.type == JsType::String)
        {
            flags = f.as.str->data;
            flagsLen = f.as.str->len;
        }
        else if (argc >= 2 && f.type != JsType::Undefined)
        {
            JsString* fs = ToJsString(I, f);
            if (!fs)
                return Err{ErrorCode::OutOfMemory};
            flags = fs->data;
            flagsLen = fs->len;
        }
        if (p.type == JsType::Object && p.as.obj && p.as.obj->regexp)
        {
            JsRegExp* src = p.as.obj->regexp;
            if (argc < 2 || f.type == JsType::Undefined)
            {
                flags = src->flags;
                flagsLen = src->flagsLen;
            }
            return MakeRegExp(I, src->source, src->sourceLen, flags, flagsLen);
        }
        if (argc == 0 || p.type == JsType::Undefined)
            return MakeRegExp(I, "", 0, flags, flagsLen);
        JsString* ps = ToJsString(I, p);
        if (!ps)
            return Err{ErrorCode::OutOfMemory};
        return MakeRegExp(I, ps->data, ps->len, flags, flagsLen);
    }

    case kArrPush:
    {
        for (u32 i = 0; i < argc; ++i)
            if (!ArrPush(recv.as.obj, I.arena, args[i]))
                return Err{ErrorCode::OutOfMemory};
        return JsValue::Int(static_cast<i64>(recv.as.obj->length));
    }
    case kArrPop:
    {
        JsObject* arr = recv.as.obj;
        if (arr->length == 0)
            return JsValue::Undefined();
        JsValue v = arr->elems[--arr->length];
        return v;
    }
    case kArrShift:
        return ArrShift(I, recv);
    case kArrUnshift:
        return ArrUnshift(I, recv, args, argc);
    case kArrJoin:
        return ArrJoin(I, recv, args, argc);
    case kArrIndexOf:
        return ArrIndexOf(I, recv, args, argc);
    case kArrIncludes:
        return ArrIncludes(I, recv, args, argc);
    case kArrSlice:
        return ArrSlice(I, recv, args, argc);
    case kArrConcat:
        return ArrConcat(I, recv, args, argc);
    case kArrReverse:
        return ArrReverse(I, recv);
    case kArrMap:
        return ArrHof(I, recv, args, argc, kArrMap);
    case kArrFilter:
        return ArrHof(I, recv, args, argc, kArrFilter);
    case kArrForEach:
        return ArrHof(I, recv, args, argc, kArrForEach);
    case kArrFind:
        return ArrHof(I, recv, args, argc, kArrFind);
    case kArrFindIndex:
        return ArrHof(I, recv, args, argc, kArrFindIndex);
    case kArrSome:
        return ArrHof(I, recv, args, argc, kArrSome);
    case kArrEvery:
        return ArrHof(I, recv, args, argc, kArrEvery);
    case kArrReduce:
        return ArrReduce(I, recv, args, argc);
    case kArrIsArray:
    {
        JsValue arg = ArgOr(args, argc, 0);
        return JsValue::Bool(arg.type == JsType::Object && arg.as.obj != nullptr && arg.as.obj->isArray);
    }

    case kJsonStringify:
    {
        char out[1024];
        u32 n = JsonStr(I, ArgOr(args, argc, 0), out, sizeof(out));
        return JsValue::Str(MakeString(I.arena, out, n));
    }
    case kJsonParse:
        return JsonParse(I, args, argc);

    case kObjToString:
        // Object.prototype.toString — the structural string form. Arrays
        // override this with their own join in GetMemberImpl/ValueToChars;
        // a plain object yields "[object Object]".
        return JsValue::Str(MakeString(I.arena, "[object Object]", 15));
    case kObjValueOf:
        // Object.prototype.valueOf returns `this` unchanged: a primitive
        // receiver passes through, an object receiver stays an object so
        // ToPrimitive falls on to toString.
        return recv;
    case kObjHasOwnProperty:
    {
        if (recv.type != JsType::Object || !recv.as.obj)
            return JsValue::Bool(false);
        JsString* ks = ToJsString(I, ArgOr(args, argc, 0));
        if (!ks)
            return JsValue::Bool(false);
        if (recv.as.obj->isArray)
        {
            i64 idx = -1;
            if (ParseIntPrefix(ks->data, ks->len, 10, idx) && idx >= 0 && idx < static_cast<i64>(recv.as.obj->length))
                return JsValue::Bool(true);
        }
        return JsValue::Bool(ObjHas(recv.as.obj, ks->data, ks->len));
    }

    case kObjKeys:
    case kObjValues:
    case kObjEntries:
    {
        // Object.keys / values / entries(obj): own enumerable properties in
        // strict insertion order (ChunkSet appends chunks at the tail).
        JsObject* result = ObjNew(I.arena, true);
        if (!result)
            return Err{ErrorCode::OutOfMemory};
        JsValue arg = ArgOr(args, argc, 0);
        if (arg.type != JsType::Object || !arg.as.obj)
            return JsValue::Obj(result);
        JsObject* o = arg.as.obj;
        auto pushEntry = [&](const char* k, u32 kl, const JsValue& val) -> bool
        {
            if (id == kObjKeys)
                return ArrPush(result, I.arena, JsValue::Str(MakeString(I.arena, k, kl)));
            if (id == kObjValues)
                return ArrPush(result, I.arena, val);
            JsObject* pair = ObjNew(I.arena, true);
            if (!pair)
                return false;
            if (!ArrPush(pair, I.arena, JsValue::Str(MakeString(I.arena, k, kl))))
                return false;
            if (!ArrPush(pair, I.arena, val))
                return false;
            return ArrPush(result, I.arena, JsValue::Obj(pair));
        };
        if (o->isArray)
        {
            char num[12];
            for (u32 i = 0; i < o->length; ++i)
            {
                u32 n = 0;
                if (i == 0)
                    num[n++] = '0';
                else
                {
                    char rev[12];
                    u32 t = 0;
                    for (u32 v = i; v; v /= 10)
                        rev[t++] = static_cast<char>('0' + (v % 10));
                    while (t)
                        num[n++] = rev[--t];
                }
                if (!pushEntry(num, n, o->elems[i]))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        // Named own properties (chunks are insertion-ordered).
        for (PropChunk* c = o->head; c; c = c->next)
            for (u32 i = 0; i < PropChunk::kSlots; ++i)
                if (c->slots[i].used)
                    if (!pushEntry(c->slots[i].key, c->slots[i].keyLen, c->slots[i].value))
                        return Err{ErrorCode::OutOfMemory};
        return JsValue::Obj(result);
    }

    case kObjAssign:
    {
        JsValue targetV = ArgOr(args, argc, 0);
        if (targetV.type != JsType::Object || !targetV.as.obj)
            return targetV;
        JsObject* target = targetV.as.obj;
        for (u32 a = 1; a < argc; ++a)
        {
            if (args[a].type != JsType::Object || !args[a].as.obj)
                continue;
            JsObject* src = args[a].as.obj;
            for (PropChunk* c = src->head; c; c = c->next)
                for (u32 i = 0; i < PropChunk::kSlots; ++i)
                    if (c->slots[i].used)
                        if (!ObjSet(target, I.arena, c->slots[i].key, c->slots[i].keyLen, c->slots[i].value))
                            return Err{ErrorCode::OutOfMemory};
        }
        return targetV;
    }

    default:
        return Err{ErrorCode::Unsupported};
    }
}

} // namespace duetos::web::js
