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

// Bounds-checked string length narrowing (`usize` -> `u32`) for MSVC `/W4 /WX`
// and Clang `-Wconversion` cleanliness.
static u32 StrLenU32(const char* s)
{
    const duetos::usize len = duetos::core::StrLen(s);
    return len > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<u32>(len);
}

// Wave 24 extended native IDs (private to builtins.cpp; strictly below
// kNativeCallback = 0xFFFF and covered by the SEC-101 receiver guards).
static constexpr u16 kExtStrAt = 0x8000u;
static constexpr u16 kExtArrAt = 0x8010u;
static constexpr u16 kExtArrFlat = 0x8011u;
static constexpr u16 kExtArrFlatMap = 0x8012u;
static constexpr u16 kExtArrFindLast = 0x8013u;
static constexpr u16 kExtArrFindLastIndex = 0x8014u;
static constexpr u16 kExtObjFromEntries = 0x8020u;
static constexpr u16 kExtObjHasOwn = 0x8021u;
static constexpr u16 kExtObjIs = 0x8022u;

// Helper: allocate a JsString and wrap it in JsValue, surfacing OutOfMemory on null.
static Result<JsValue> MakeStrVal(Arena& a, const char* s, u32 n)
{
    JsString* js = MakeString(a, s, n);
    if (!js)
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Str(js);
}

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

    // Reset dynamic VM stack & regex scratch pointers in case the arena was rewound in place.
    I.frameChunks = nullptr;
    I.frameChunkCount = 0;
    I.frameTop = 0;
    I.frameArenaBase = nullptr;
    I.frameArenaStamp = 0;
    I.argChunks = nullptr;
    I.argChunkCount = 0;
    I.argTop = 0;
    I.argArenaBase = nullptr;
    I.argArenaStamp = 0;
    I.reScratch = ReScratch{};
    I.nativeDepth = 0;
    I.hasPendingThrow = false;
    I.pendingThrow = JsValue::Undefined();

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

    // Error.prototype (inherits Object.prototype, provides Error.prototype.toString).
    JsObject* errorProto = ObjNew(a, false);
    if (!errorProto)
        return Err{ErrorCode::OutOfMemory};
    errorProto->proto = objectProto;
    JsString* errDefName = MakeString(a, "Error", 5);
    JsString* errDefMsg = MakeString(a, "", 0);
    if (!errDefName || !errDefMsg)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(errorProto, a, "name", 4, JsValue::Str(errDefName));
    ObjSet(errorProto, a, "message", 7, JsValue::Str(errDefMsg));
    ObjSet(errorProto, a, "toString", 8, NativeFnVal(I, kErrToString, "toString"));
    I.errorProto = errorProto;

    // Well-known Symbol.toPrimitive.
    JsSymbol* symTp = a.New<JsSymbol>();
    if (!symTp)
        return Err{ErrorCode::OutOfMemory};
    symTp->id = kSymToPrimitive;
    symTp->desc = "Symbol.toPrimitive";
    symTp->descLen = 18;
    I.symToPrimitive = symTp;
    I.nextSymbolId = 16;

    // Object global, with Object.prototype reachable as a property.
    JsObject* objectCtor = ObjNew(a, false);
    if (!objectCtor)
        return Err{ErrorCode::OutOfMemory};
    objectCtor->proto = objectProto;
    ObjSet(objectCtor, a, "prototype", 9, JsValue::Obj(objectProto));
    ObjSet(objectCtor, a, "keys", 4, NativeFnVal(I, kObjKeys, "keys"));
    ObjSet(objectCtor, a, "values", 6, NativeFnVal(I, kObjValues, "values"));
    ObjSet(objectCtor, a, "entries", 7, NativeFnVal(I, kObjEntries, "entries"));
    ObjSet(objectCtor, a, "fromEntries", 11, NativeFnVal(I, kExtObjFromEntries, "fromEntries"));
    ObjSet(objectCtor, a, "hasOwn", 6, NativeFnVal(I, kExtObjHasOwn, "hasOwn"));
    ObjSet(objectCtor, a, "is", 2, NativeFnVal(I, kExtObjIs, "is"));
    ObjSet(objectCtor, a, "assign", 6, NativeFnVal(I, kObjAssign, "assign"));
    EnvDefine(g, a, "Object", 6, JsValue::Obj(objectCtor));

    // Array global constructor (with Array.isArray static resolved on kArrCtor).
    EnvDefine(g, a, "Array", 5, NativeFnVal(I, kArrCtor, "Array"));

    // Symbol global (with Symbol.toPrimitive static resolved on kSymbolCtor).
    EnvDefine(g, a, "Symbol", 6, NativeFnVal(I, kSymbolCtor, "Symbol"));

    // Error / TypeError / RangeError constructors.
    EnvDefine(g, a, "Error", 5, NativeFnVal(I, kErrorCtor, "Error"));
    EnvDefine(g, a, "TypeError", 9, NativeFnVal(I, kTypeErrorCtor, "TypeError"));
    EnvDefine(g, a, "RangeError", 10, NativeFnVal(I, kRangeErrorCtor, "RangeError"));

    // Global numeric constants.
    EnvDefine(g, a, "Infinity", 8, JsValue::Float(Sf32Inf()));
    EnvDefine(g, a, "NaN", 3, JsValue::Float(Sf32QNaN()));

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
    u32 ln = StrLenU32(lit);
    if (an != ln)
        return false;
    for (u32 i = 0; i < an; ++i)
        if (a[i] != lit[i])
            return false;
    return true;
}

static bool ParseCanonicalIndex(const char* s, u32 len, u32& outIdx)
{
    if (!s || len == 0 || len > 10)
        return false;
    if (len == 1)
    {
        if (s[0] < '0' || s[0] > '9')
            return false;
        outIdx = static_cast<u32>(s[0] - '0');
        return true;
    }
    if (s[0] < '1' || s[0] > '9')
        return false;
    u64 v = 0;
    for (u32 i = 0; i < len; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + static_cast<u64>(s[i] - '0');
        if (v >= static_cast<u64>(kMaxArrayIndex))
            return false;
    }
    outIdx = static_cast<u32>(v);
    return true;
}

Result<JsValue> GetSymbolMember(Interp& I, const JsValue& obj, u32 symId)
{
    if (obj.type == JsType::Null)
        return ThrowTypeError(I, "Cannot read properties of null");
    if (obj.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot read properties of undefined");
    if (obj.type == JsType::Object && obj.as.obj)
    {
        JsValue v{};
        for (const JsObject* cur = obj.as.obj; cur; cur = cur->proto)
            if (ObjGetSym(cur, symId, v))
                return v;
    }
    return JsValue::Undefined();
}

Result<JsValue> GetMemberImpl(Interp& I, const JsValue& obj, const char* key, u32 keyLen)
{
    if (obj.type == JsType::Null)
        return ThrowTypeError(I, "Cannot read properties of null");
    if (obj.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot read properties of undefined");
    if (obj.type == JsType::Symbol)
    {
        if (NameEq(key, keyLen, "description"))
        {
            if (obj.as.sym && obj.as.sym->desc)
                return MakeStrVal(I.arena, obj.as.sym->desc, obj.as.sym->descLen);
            return JsValue::Undefined();
        }
        if (NameEq(key, keyLen, "toString"))
            return NativeFnVal(I, kSymToString, "toString");
        if (NameEq(key, keyLen, "valueOf"))
            return NativeFnVal(I, kObjValueOf, "valueOf");
        return JsValue::Undefined();
    }
    if (obj.type == JsType::String)
    {
        if (NameEq(key, keyLen, "length"))
            return JsValue::Int(obj.as.str ? static_cast<i64>(obj.as.str->len) : 0);
        if (NameEq(key, keyLen, "at"))
            return NativeFnVal(I, kExtStrAt, "at");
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
        // Statics on native constructor functions (Date.*, Array.*, Symbol.*).
        if (obj.as.fn && obj.as.fn->nativeId == kDateCtor)
        {
            if (NameEq(key, keyLen, "now"))
                return NativeFnVal(I, kDateNow, "now");
            if (NameEq(key, keyLen, "parse"))
                return NativeFnVal(I, kDateParse, "parse");
            if (NameEq(key, keyLen, "UTC"))
                return NativeFnVal(I, kDateUTC, "UTC");
        }
        if (obj.as.fn && obj.as.fn->nativeId == kArrCtor)
        {
            if (NameEq(key, keyLen, "isArray"))
                return NativeFnVal(I, kArrIsArray, "isArray");
        }
        if (obj.as.fn && obj.as.fn->nativeId == kSymbolCtor)
        {
            if (NameEq(key, keyLen, "toPrimitive"))
                return I.symToPrimitive ? JsValue::Sym(I.symToPrimitive) : JsValue::Undefined();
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
                return MakeStrVal(I.arena, re->source, re->sourceLen);
            if (NameEq(key, keyLen, "flags"))
                return MakeStrVal(I.arena, re->flags, re->flagsLen);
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
            if (NameEq(key, keyLen, "toString"))
                return NativeFnVal(I, kObjToString, "toString");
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
                NameEq(key, keyLen, "toJSON") || NameEq(key, keyLen, "toString"))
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
            if (NameEq(key, keyLen, "at"))
                return NativeFnVal(I, kExtArrAt, "at");
            if (NameEq(key, keyLen, "flat"))
                return NativeFnVal(I, kExtArrFlat, "flat");
            if (NameEq(key, keyLen, "flatMap"))
                return NativeFnVal(I, kExtArrFlatMap, "flatMap");
            if (NameEq(key, keyLen, "findLast"))
                return NativeFnVal(I, kExtArrFindLast, "findLast");
            if (NameEq(key, keyLen, "findLastIndex"))
                return NativeFnVal(I, kExtArrFindLastIndex, "findLastIndex");
            if (NameEq(key, keyLen, "toString"))
                return NativeFnVal(I, kArrJoin, "toString");
            if (NameEq(key, keyLen, "valueOf"))
                return NativeFnVal(I, kObjValueOf, "valueOf");
        }
        // Own property, then walk the prototype chain iteratively. The
        // loop (never recursion) keeps the native frame flat.
        JsValue v{};
        for (const JsObject* cur = o; cur; cur = cur->proto)
            if (ObjGet(cur, key, keyLen, v))
                return v;
        // Host/namespace objects created via bare ObjNew(arena, false) have
        // proto == nullptr; inherit Object.prototype's toString/valueOf/hasOwnProperty
        // unless overridden by an own property above.
        if (o != I.objectProto && o->proto == nullptr && I.objectProto != nullptr)
        {
            if (ObjGet(I.objectProto, key, keyLen, v))
                return v;
        }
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
    static constexpr u64 kSafeMax = (u64(1) << 53);
    u64 v = 0;
    const u64 urad = static_cast<u64>(radix);
    while (i < len)
    {
        int d = DigitVal(s[i]);
        if (d < 0 || d >= radix)
            break;
        const u64 ud = static_cast<u64>(d);
        if (v > (kSafeMax - ud) / urad)
            v = kSafeMax;
        else
            v = v * urad + ud;
        ++i;
    }
    out = neg ? -static_cast<i64>(v) : static_cast<i64>(v);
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

// ToIntegerOrInfinity with full ToNumber coercion and exception propagation.
static Result<i64> ToIntResult(Interp& I, const JsValue& v, bool& isPosInf, bool& isNegInf)
{
    isPosInf = false;
    isNegInf = false;
    if (v.type == JsType::Undefined)
        return 0LL;
    JS_TRY_ASSIGN(JsValue num, ToNumber(I, v));
    if (num.as.num.isInt)
        return num.as.num.ival;
    const Sf32 f = num.as.num.fval;
    if (Sf32IsNaN(f) || Sf32IsZero(f))
        return 0LL;
    if (Sf32IsInf(f))
    {
        isPosInf = !Sf32IsNegative(f);
        isNegInf = Sf32IsNegative(f);
        return 0LL;
    }
    return static_cast<i64>(Sf32ToI32(f));
}

static Result<JsValue> ConsoleLog(Interp& I, const JsValue* args, u32 argc)
{
    char buf[256];
    for (u32 i = 0; i < argc; ++i)
    {
        if (i)
            I.console.PutC(' ');
        u32 n = ValueToChars(args[i], buf, static_cast<u32>(sizeof(buf)));
        I.console.Put(buf, n);
    }
    I.console.PutC('\n');
    return JsValue::Undefined();
}

static Result<JsValue> StrAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return JsValue::Undefined();
    bool posInf = false;
    bool negInf = false;
    JS_TRY_ASSIGN(i64 idx, ToIntResult(I, ArgOr(args, argc, 0), posInf, negInf));
    if (posInf || negInf)
        return JsValue::Undefined();
    const i64 len = static_cast<i64>(s->len);
    if (idx < 0)
        idx += len;
    if (idx < 0 || idx >= len)
        return JsValue::Undefined();
    char c = s->data[idx];
    return MakeStrVal(I.arena, &c, 1);
}

static Result<JsValue> StrCharAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    i64 idx = ToInt(ArgOr(args, argc, 0));
    if (!s || idx < 0 || idx >= static_cast<i64>(s->len))
        return MakeStrVal(I.arena, "", 0);
    char c = s->data[idx];
    return MakeStrVal(I.arena, &c, 1);
}

static Result<JsValue> StrIndexOf(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String || !n.as.str)
        return JsValue::Int(-1);
    const JsString* needle = n.as.str;
    i64 from = argc >= 2 ? ToInt(args[1]) : 0;
    if (from < 0)
        from = 0;
    if (needle->len == 0)
        return JsValue::Int(from <= static_cast<i64>(s->len) ? from : static_cast<i64>(s->len));
    if (needle->len > s->len || from > static_cast<i64>(s->len - needle->len))
        return JsValue::Int(-1);
    u32 work = 0;
    for (u32 i = static_cast<u32>(from); i + needle->len <= s->len; ++i)
    {
        bool eq = true;
        for (u32 j = 0; j < needle->len; ++j)
        {
            if ((++work & 63u) == 0u && !I.Tick())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            if (s->data[i + j] != needle->data[j])
            {
                eq = false;
                break;
            }
        }
        if (eq)
            return JsValue::Int(static_cast<i64>(i));
    }
    return JsValue::Int(-1);
}

static Result<JsValue> StrLastIndexOf(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String || !n.as.str)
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
    u32 work = 0;
    for (i64 i = from; i >= 0; --i)
    {
        bool eq = true;
        for (u32 j = 0; j < needle->len; ++j)
        {
            if ((++work & 63u) == 0u && !I.Tick())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            if (s->data[static_cast<u32>(i) + j] != needle->data[j])
            {
                eq = false;
                break;
            }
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
        return MakeStrVal(I.arena, "", 0);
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
        return MakeStrVal(I.arena, "", 0);
    return MakeStrVal(I.arena, s->data + start, static_cast<u32>(end - start));
}

static Result<JsValue> StrSubstring(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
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
    return MakeStrVal(I.arena, s->data + start, static_cast<u32>(end - start));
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
        return MakeStrVal(I.arena, "", 0);
    JsValue countArg = ArgOr(args, argc, 0);
    if (countArg.type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsValue cn, ToNumber(I, countArg));
        if (!cn.as.num.isInt && Sf32IsInf(cn.as.num.fval))
            return ThrowRangeError(I, "Invalid count value", ErrorCode::InvalidArgument);
        countArg = cn;
    }
    i64 count = ToInt(countArg);
    if (count < 0 || count > 65536)
        return ThrowRangeError(I, "Invalid count value", ErrorCode::InvalidArgument);
    if (count == 0 || s->len == 0)
        return MakeStrVal(I.arena, "", 0);
    u64 outLen64 = static_cast<u64>(s->len) * static_cast<u64>(count);
    if (outLen64 > 256u * 1024u)
        return ThrowRangeError(I, "Invalid string length", ErrorCode::InvalidArgument);
    u32 outLen = static_cast<u32>(outLen64);
    char* buf = static_cast<char*>(I.arena.Alloc(outLen + 1, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    for (i64 c = 0; c < count; ++c)
        for (u32 i = 0; i < s->len; ++i)
            buf[o++] = s->data[i];
    buf[o] = '\0';
    return MakeStrVal(I.arena, buf, o);
}

static Result<JsValue> StrPad(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, bool padStart)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
    bool posInf = false;
    bool negInf = false;
    JS_TRY_ASSIGN(i64 targetLen, ToIntResult(I, ArgOr(args, argc, 0), posInf, negInf));
    if (posInf)
        return ThrowRangeError(I, "Invalid string length", ErrorCode::InvalidArgument);
    if (negInf || targetLen <= static_cast<i64>(s->len))
        return recv;
    if (targetLen > 256 * 1024)
        return ThrowRangeError(I, "Invalid string length", ErrorCode::InvalidArgument);
    const char* fill = " ";
    u32 fillLen = 1;
    if (argc >= 2 && args[1].type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsString * fs, ToJsStringResult(I, args[1]));
        fill = fs->data;
        fillLen = fs->len;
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
    return MakeStrVal(I.arena, buf, o);
}

static Result<JsValue> StrFromCharCode(Interp& I, const JsValue* args, u32 argc)
{
    char* buf = static_cast<char*>(I.arena.Alloc(argc + 1, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < argc; ++i)
        buf[i] = static_cast<char>(ToInt(args[i]) & 0xFF);
    buf[argc] = '\0';
    return MakeStrVal(I.arena, buf, argc);
}

static Result<JsValue> StrCase(Interp& I, const JsValue& recv, bool upper)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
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
    return MakeStrVal(I.arena, buf, s->len);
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
    if (!arr)
        return Err{ErrorCode::OutOfMemory};
    if (!s)
        return JsValue::Obj(arr);
    JsValue sep = ArgOr(args, argc, 0);
    // Regex separator: delegate to the regex splitter.
    if (sep.type == JsType::Object && sep.as.obj && sep.as.obj->regexp)
        return ReSplit(I, s, sep.as.obj);
    if (sep.type != JsType::String || !sep.as.str || sep.as.str->len == 0)
    {
        // split("") -> each char; split(undefined) -> whole string
        if (sep.type == JsType::String && sep.as.str && sep.as.str->len == 0)
        {
            for (u32 i = 0; i < s->len; ++i)
            {
                if ((i & 63u) == 0u && !I.Tick())
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                JS_TRY_ASSIGN(JsValue ch, MakeStrVal(I.arena, s->data + i, 1));
                if (!ArrPush(arr, I.arena, ch))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        else
        {
            JS_TRY_ASSIGN(JsValue whole, MakeStrVal(I.arena, s->data, s->len));
            if (!ArrPush(arr, I.arena, whole))
                return Err{ErrorCode::OutOfMemory};
        }
        return JsValue::Obj(arr);
    }
    const JsString* d = sep.as.str;
    u32 start = 0;
    u32 work = 0;
    for (u32 i = 0; i + d->len <= s->len;)
    {
        bool eq = true;
        for (u32 j = 0; j < d->len; ++j)
        {
            if ((++work & 63u) == 0u && !I.Tick())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            if (s->data[i + j] != d->data[j])
            {
                eq = false;
                break;
            }
        }
        if (eq)
        {
            JS_TRY_ASSIGN(JsValue seg, MakeStrVal(I.arena, s->data + start, i - start));
            if (!ArrPush(arr, I.arena, seg))
                return Err{ErrorCode::OutOfMemory};
            i += d->len;
            start = i;
        }
        else
        {
            ++i;
        }
    }
    JS_TRY_ASSIGN(JsValue tail, MakeStrVal(I.arena, s->data + start, s->len - start));
    if (!ArrPush(arr, I.arena, tail))
        return Err{ErrorCode::OutOfMemory};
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
        return MakeStrVal(I.arena, "", 0);
    JsValue patV = ArgOr(args, argc, 0);
    JsValue repV = ArgOr(args, argc, 1);
    // Regex pattern: delegate to the regex replacer.
    if (patV.type == JsType::Object && patV.as.obj && patV.as.obj->regexp)
        return ReReplace(I, s, patV.as.obj, repV, all);
    if (patV.type != JsType::String || !patV.as.str)
        return MakeStrVal(I.arena, s->data, s->len);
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
            u32 n = ValueToChars(repV, repTmp, static_cast<u32>(sizeof(repTmp)));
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
    u32 work = 0;
    bool matchedAny = false;
    while (pos <= s->len)
    {
        if (!I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        u32 at = s->len + 1;
        if (pat->len == 0)
            at = pos;
        else if (pos + pat->len <= s->len)
        {
            for (u32 i = pos; i + pat->len <= s->len; ++i)
            {
                bool eq = true;
                for (u32 j = 0; j < pat->len; ++j)
                {
                    if ((++work & 63u) == 0u && !I.Tick())
                    {
                        I.hasPendingThrow = false;
                        return Err{ErrorCode::Timeout};
                    }
                    if (s->data[i + j] != pat->data[j])
                    {
                        eq = false;
                        break;
                    }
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
            JS_TRY_ASSIGN(JsValue matchStr, MakeStrVal(I.arena, s->data + at, pat->len));
            JsValue cbArgs[3] = {
                matchStr,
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
                u32 cn = ValueToChars(rv, cbuf, static_cast<u32>(sizeof(cbuf)));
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
        return MakeStrVal(I.arena, s->data, s->len);
    if (pos < s->len)
        if (!append(s->data + pos, s->len - pos))
            return Err{ErrorCode::OutOfMemory};
    return MakeStrVal(I.arena, out ? out : "", outLen);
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
        return MakeStrVal(I.arena, "", 0);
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
    return MakeStrVal(I.arena, s->data + start, end - start);
}

static Result<JsValue> ArrJoin(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsValue sepV = ArgOr(args, argc, 0);
    const char* sep = ",";
    u32 sepLen = 1;
    if (argc >= 1 && sepV.type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsString * sepStr, ToJsStringResult(I, sepV));
        sep = sepStr->data;
        sepLen = sepStr->len;
    }
    char out[512];
    const u32 outCap = static_cast<u32>(sizeof(out));
    u32 o = 0;
    for (u32 i = 0; i < arr->length && o < outCap; ++i)
    {
        if (i)
            for (u32 k = 0; k < sepLen && o < outCap; ++k)
                out[o++] = sep[k];
        if (arr->elems[i].type != JsType::Undefined && arr->elems[i].type != JsType::Null)
            o += ValueToChars(arr->elems[i], out + o, outCap - o);
    }
    return MakeStrVal(I.arena, out, o);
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
    if (from >= static_cast<i64>(arr->length))
        return JsValue::Int(-1);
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
    if (from >= static_cast<i64>(arr->length))
        return JsValue::Bool(false);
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
        return ThrowTypeError(I, "Callback is not a function");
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
        {
            if (!ArrPush(result, I.arena, rv))
                return Err{ErrorCode::OutOfMemory};
        }
        else if (which == kArrFilter)
        {
            if (ToBoolean(rv))
                if (!ArrPush(result, I.arena, elem))
                    return Err{ErrorCode::OutOfMemory};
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
        return ThrowTypeError(I, "Callback is not a function");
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
            return ThrowTypeError(I, "Reduce of empty array with no initial value");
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

static Result<JsValue> ArrAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    bool posInf = false;
    bool negInf = false;
    JS_TRY_ASSIGN(i64 idx, ToIntResult(I, ArgOr(args, argc, 0), posInf, negInf));
    if (posInf || negInf)
        return JsValue::Undefined();
    const i64 len = static_cast<i64>(arr->length);
    if (idx < 0)
        idx += len;
    if (idx < 0 || idx >= len)
        return JsValue::Undefined();
    return arr->elems[idx];
}

static constexpr u32 kMaxFlatDepth = 64u;

static Result<void> FlattenIntoArray(Interp& I, JsObject* out, const JsObject* src, u32 depth, u32 recDepth)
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
    if (recDepth >= kMaxFlatDepth)
    {
        Result<JsValue> re = ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
        return Err{re.error()};
    }
    for (u32 i = 0; i < src->length; ++i)
    {
        if ((i & 63u) == 0u && !I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        const JsValue& elem = src->elems[i];
        if (depth > 0 && elem.type == JsType::Object && elem.as.obj && elem.as.obj->isArray)
        {
            JS_TRY(FlattenIntoArray(I, out, elem.as.obj, depth - 1u, recDepth + 1u));
        }
        else
        {
            if (out->length >= kMaxArrayIndex - 1u)
            {
                Result<JsValue> re = ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
                return Err{re.error()};
            }
            if (!ArrPush(out, I.arena, elem))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    return {};
}

static Result<JsValue> ArrFlat(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    u32 depth = 1u;
    if (argc >= 1 && args[0].type != JsType::Undefined)
    {
        bool posInf = false;
        bool negInf = false;
        JS_TRY_ASSIGN(i64 d, ToIntResult(I, args[0], posInf, negInf));
        if (posInf)
            depth = kMaxFlatDepth;
        else if (negInf || d <= 0)
            depth = 0u;
        else if (d > static_cast<i64>(kMaxFlatDepth))
            depth = kMaxFlatDepth;
        else
            depth = static_cast<u32>(d);
    }
    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    JS_TRY(FlattenIntoArray(I, out, arr, depth, 0u));
    return JsValue::Obj(out);
}

static Result<JsValue> ArrFlatMap(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsObject* arr = recv.as.obj;
    JsValue cbv = ArgOr(args, argc, 0);
    if (!cbv.IsCallable())
        return ThrowTypeError(I, "Callback is not a function");
    JsFunction* cb = cbv.as.fn;
    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    const u32 origLen = arr->length;
    for (u32 i = 0; i < origLen && i < arr->length; ++i)
    {
        JsValue elem = arr->elems[i];
        JsValue cbArgs[3] = {elem, JsValue::Int(static_cast<i64>(i)), recv};
        Result<JsValue> r = CallFunction(I, cb, cbArgs, 3, JsValue::Undefined());
        if (!r)
            return r;
        JsValue rv = r.value();
        if (rv.type == JsType::Object && rv.as.obj && rv.as.obj->isArray)
        {
            const JsObject* sub = rv.as.obj;
            for (u32 j = 0; j < sub->length; ++j)
            {
                if ((j & 63u) == 0u && !I.Tick())
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                if (out->length >= kMaxArrayIndex - 1u)
                    return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
                if (!ArrPush(out, I.arena, sub->elems[j]))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        else
        {
            if (out->length >= kMaxArrayIndex - 1u)
                return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
            if (!ArrPush(out, I.arena, rv))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    return JsValue::Obj(out);
}

static Result<JsValue> ArrFindLast(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, bool wantIndex)
{
    JsObject* arr = recv.as.obj;
    JsValue cbv = ArgOr(args, argc, 0);
    if (!cbv.IsCallable())
        return ThrowTypeError(I, "Callback is not a function");
    JsFunction* cb = cbv.as.fn;
    const u32 origLen = arr->length;
    for (u32 k = origLen; k > 0u; --k)
    {
        if (!I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        const u32 idx = k - 1u;
        JsValue elem = (idx < arr->length) ? arr->elems[idx] : JsValue::Undefined();
        JsValue cbArgs[3] = {elem, JsValue::Int(static_cast<i64>(idx)), recv};
        Result<JsValue> r = CallFunction(I, cb, cbArgs, 3, JsValue::Undefined());
        if (!r)
            return r;
        if (ToBoolean(r.value()))
            return wantIndex ? JsValue::Int(static_cast<i64>(idx)) : elem;
    }
    return wantIndex ? JsValue::Int(-1) : JsValue::Undefined();
}

static Result<JsValue> ObjFromEntries(Interp& I, const JsValue* args, u32 argc)
{
    JsValue iterable = ArgOr(args, argc, 0);
    if (iterable.type != JsType::Object || !iterable.as.obj || !iterable.as.obj->isArray)
        return ThrowTypeError(I, "Object.fromEntries requires an array of entries");
    JsObject* out = NewPlainObject(I);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    const JsObject* entries = iterable.as.obj;
    for (u32 i = 0; i < entries->length; ++i)
    {
        if ((i & 63u) == 0u && !I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        const JsValue& entry = entries->elems[i];
        if (entry.type != JsType::Object || !entry.as.obj)
            return ThrowTypeError(I, "Iterator value is not an entry object");
        JsValue keyV = JsValue::Undefined();
        JsValue valV = JsValue::Undefined();
        if (entry.as.obj->isArray)
        {
            ArrGet(entry.as.obj, 0u, keyV);
            ArrGet(entry.as.obj, 1u, valV);
        }
        else
        {
            JS_TRY_ASSIGN(JsValue kv, GetMember(I, entry, "0", 1u));
            JS_TRY_ASSIGN(JsValue vv, GetMember(I, entry, "1", 1u));
            keyV = kv;
            valV = vv;
        }
        if (keyV.type == JsType::Symbol && keyV.as.sym)
        {
            if (!ObjSetSym(out, I.arena, keyV.as.sym->id, valV))
                return Err{ErrorCode::OutOfMemory};
        }
        else
        {
            JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, keyV));
            if (!ObjSet(out, I.arena, ks->data, ks->len, valV))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    return JsValue::Obj(out);
}

static Result<JsValue> ObjHasOwn(Interp& I, const JsValue* args, u32 argc)
{
    JsValue target = ArgOr(args, argc, 0);
    if (target.type == JsType::Null || target.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot convert undefined or null to object");
    JsValue keyArg = ArgOr(args, argc, 1);
    if (keyArg.type == JsType::Symbol && keyArg.as.sym)
    {
        if (target.type == JsType::Object && target.as.obj)
            return JsValue::Bool(ObjHasSym(target.as.obj, keyArg.as.sym->id));
        return JsValue::Bool(false);
    }
    JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, keyArg));
    if (target.type == JsType::String && target.as.str)
    {
        if (NameEq(ks->data, ks->len, "length"))
            return JsValue::Bool(true);
        u32 uIdx = 0;
        if (ParseCanonicalIndex(ks->data, ks->len, uIdx) && uIdx < target.as.str->len)
            return JsValue::Bool(true);
        return JsValue::Bool(false);
    }
    if (target.type != JsType::Object || !target.as.obj)
        return JsValue::Bool(false);
    if (target.as.obj->isArray)
    {
        if (NameEq(ks->data, ks->len, "length"))
            return JsValue::Bool(true);
        u32 uIdx = 0;
        if (ParseCanonicalIndex(ks->data, ks->len, uIdx) && uIdx < target.as.obj->length)
            return JsValue::Bool(true);
    }
    return JsValue::Bool(ObjHas(target.as.obj, ks->data, ks->len));
}

static Result<JsValue> ObjIs(const JsValue* args, u32 argc)
{
    JsValue a = ArgOr(args, argc, 0);
    JsValue b = ArgOr(args, argc, 1);
    if (a.type != b.type)
        return JsValue::Bool(false);
    if (a.type == JsType::Number)
    {
        if (NumIsNaN(a) && NumIsNaN(b))
            return JsValue::Bool(true);
        auto isNegZero = [](const JsValue& v) -> bool
        { return !v.as.num.isInt && Sf32IsZero(v.as.num.fval) && Sf32IsNegative(v.as.num.fval); };
        auto isAnyZero = [](const JsValue& v) -> bool
        { return v.as.num.isInt ? (v.as.num.ival == 0) : Sf32IsZero(v.as.num.fval); };
        if (isAnyZero(a) && isAnyZero(b))
            return JsValue::Bool(isNegZero(a) == isNegZero(b));
        return JsValue::Bool(NumCompare(a, b) == 0);
    }
    return JsValue::Bool(StrictEquals(a, b));
}

// --------------------- Number.prototype.* ---------------------

// Number.prototype.toString(radix). For radix 10 (or absent) this
// defers to the canonical ValueToChars form. For radix 2..36 it formats
// the integer part and (when the receiver is a non-integer float) up to
// 12 fractional base-`radix` digits after '.'.
static Result<JsValue> NumToString(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    if (!recv.IsNumber())
        return ThrowTypeError(I, "Number.prototype.toString requires a Number receiver");
    int radix = 10;
    if (argc >= 1 && args[0].type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsValue rn, ToNumber(I, args[0]));
        if (!rn.as.num.isInt && (Sf32IsNaN(rn.as.num.fval) || Sf32IsInf(rn.as.num.fval)))
            return ThrowRangeError(I, "toString() radix argument must be between 2 and 36", ErrorCode::InvalidArgument);
        i64 r64 = ToInt(rn);
        if (r64 < 2 || r64 > 36)
            return ThrowRangeError(I, "toString() radix argument must be between 2 and 36", ErrorCode::InvalidArgument);
        radix = static_cast<int>(r64);
    }
    if (radix == 10 ||
        (recv.IsNumber() && !recv.as.num.isInt && (Sf32IsNaN(recv.as.num.fval) || Sf32IsInf(recv.as.num.fval))))
    {
        char buf[64];
        u32 n = ValueToChars(recv, buf, static_cast<u32>(sizeof(buf)));
        return MakeStrVal(I.arena, buf, n);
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
        for (u32 k = 0; k < 12 && !Sf32IsZero(frac) && o + 1 < static_cast<u32>(sizeof(out)); ++k)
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
    return MakeStrVal(I.arena, out, o);
}

// Number.prototype.toFixed(digits): fixed-point decimal with exactly
// `digits` fractional places (0..100 per ES2023; throws catchable
// RangeError outside [0, 100]). Uses exact i64 scaling (round-half-up)
// for integer receivers — exact — and Sf32 scaling for fractional
// receivers.
static Result<JsValue> NumToFixed(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    if (!recv.IsNumber())
        return ThrowTypeError(I, "Number.prototype.toFixed requires a Number receiver");
    i64 digits = 0;
    if (argc >= 1 && args[0].type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsValue dn, ToNumber(I, args[0]));
        if (!dn.as.num.isInt)
        {
            if (Sf32IsNaN(dn.as.num.fval))
                digits = 0;
            else if (Sf32IsInf(dn.as.num.fval))
                return ThrowRangeError(I, "toFixed() digits argument must be between 0 and 100",
                                       ErrorCode::InvalidArgument);
            else
                digits = static_cast<i64>(Sf32ToI32(dn.as.num.fval));
        }
        else
        {
            digits = dn.as.num.ival;
        }
    }
    if (digits < 0 || digits > 100)
        return ThrowRangeError(I, "toFixed() digits argument must be between 0 and 100", ErrorCode::InvalidArgument);

    // NaN / Infinity render textually, ignoring the digit count.
    if (recv.IsNumber() && !recv.as.num.isInt)
    {
        Sf32 f = recv.as.num.fval;
        if (Sf32IsNaN(f) || Sf32IsInf(f))
        {
            char buf[16];
            u32 n = ValueToChars(recv, buf, static_cast<u32>(sizeof(buf)));
            return MakeStrVal(I.arena, buf, n);
        }
    }

    char out[144];
    const u32 outCap = static_cast<u32>(sizeof(out));
    u32 o = 0;

    if (recv.IsNumber() && recv.as.num.isInt)
    {
        // Exact integer path: the fractional digits are all zero.
        i64 v = recv.as.num.ival;
        u64 mag = 0;
        if (v < 0)
        {
            out[o++] = '-';
            mag = static_cast<u64>(-(v + 1)) + 1;
        }
        else
        {
            mag = static_cast<u64>(v);
        }
        o += WriteU64Dec(mag, out + o, outCap - o);
        if (digits > 0 && o < outCap)
        {
            out[o++] = '.';
            for (i64 k = 0; k < digits && o < outCap; ++k)
                out[o++] = '0';
        }
        return MakeStrVal(I.arena, out, o);
    }

    // pow10 fits in i64 for digits <= 9 (and scaledInt fits u32 up to ~2e9).
    const i64 fracDigits = digits <= 9 ? digits : 9;
    i64 pow10 = 1;
    for (i64 k = 0; k < fracDigits; ++k)
        pow10 *= 10;

    // Fractional / large path: scale by 10^fracDigits, round, split. Done in
    // Sf32 — carries the engine's binary32 precision (documented GAP).
    Sf32 val = NumberToSf32(recv);
    bool neg = Sf32IsNegative(val) && !Sf32IsZero(val);
    Sf32 mag = Sf32Abs(val);
    Sf32 scale = Sf32One();
    Sf32 ten = Sf32FromI32(10);
    for (i64 k = 0; k < fracDigits; ++k)
        scale = Sf32Mul(scale, ten);
    // round-half-away: floor(mag*scale + 0.5)
    Sf32 scaled = Sf32Mul(mag, scale);
    Sf32 half = Sf32FromBits(0x3F000000u); // 0.5
    Sf32 rounded = Sf32Floor(Sf32Add(scaled, half));
    u64 scaledInt = static_cast<u64>(Sf32ToU32(rounded));

    if (neg && scaledInt != 0)
        out[o++] = '-';
    if (digits == 0)
    {
        o += WriteU64Dec(scaledInt, out + o, outCap - o);
        return MakeStrVal(I.arena, out, o);
    }
    u64 intPart = scaledInt / static_cast<u64>(pow10);
    u64 fracPart = scaledInt % static_cast<u64>(pow10);
    o += WriteU64Dec(intPart, out + o, outCap - o);
    if (o < outCap)
        out[o++] = '.';
    char fbuf[24];
    u32 fn = WriteU64Dec(fracPart, fbuf, static_cast<u32>(sizeof(fbuf)));
    for (i64 k = fn; k < fracDigits && o < outCap; ++k)
        out[o++] = '0';
    for (u32 k = 0; k < fn && o < outCap; ++k)
        out[o++] = fbuf[k];
    for (i64 k = fracDigits; k < digits && o < outCap; ++k)
        out[o++] = '0';
    return MakeStrVal(I.arena, out, o);
}

// JSON.stringify with cycle detection and bounded nesting depth (max 32).
static constexpr u32 kMaxJsonDepth = 32;

static Result<u32> JsonStrRec(Interp& I, const JsValue& v, char* out, u32 cap, const JsObject** visited, u32 depth);

static u32 JsonStrEscaped(const JsString* s, char* out, u32 cap)
{
    u32 o = 0;
    if (o < cap)
        out[o++] = '"';
    for (u32 i = 0; s && i < s->len && o + 2 < cap; ++i)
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

static Result<u32> JsonStrRec(Interp& I, const JsValue& v, char* out, u32 cap, const JsObject** visited, u32 depth)
{
    if (!I.Tick())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (cap == 0)
        return 0u;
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
        if (!o)
            return 0u;
        for (u32 d = 0; d < depth; ++d)
        {
            if (visited[d] == o)
            {
                Result<JsValue> te = ThrowTypeError(I, "Converting circular structure to JSON");
                return Err{te.error()};
            }
        }
        if (NativeStackLow())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Overflow};
        }
        if (depth >= kMaxJsonDepth)
        {
            Result<JsValue> re = ThrowRangeError(I, "JSON.stringify nesting too deep", ErrorCode::Overflow);
            return Err{re.error()};
        }
        visited[depth] = o;
        u32 used = 0;
        if (o->isArray)
        {
            out[used++] = '[';
            for (u32 i = 0; i < o->length && used < cap; ++i)
            {
                if (i && used < cap)
                    out[used++] = ',';
                JS_TRY_ASSIGN(u32 w, JsonStrRec(I, o->elems[i], out + used, cap - used, visited, depth + 1));
                used += w;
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
                if (!c->slots[i].used || c->slots[i].symId != 0)
                    continue;
                if (!first && used < cap)
                    out[used++] = ',';
                first = false;
                JsString tmp{c->slots[i].key, c->slots[i].keyLen};
                used += JsonStrEscaped(&tmp, out + used, cap - used);
                if (used < cap)
                    out[used++] = ':';
                JS_TRY_ASSIGN(u32 w, JsonStrRec(I, c->slots[i].value, out + used, cap - used, visited, depth + 1));
                used += w;
            }
        }
        if (used < cap)
            out[used++] = '}';
        return used;
    }
    default:
        return 0u;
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
static constexpr u32 kMaxJsonParseDepth = 64;

struct JsonReader
{
    Interp& I;
    const char* s;
    u32 n;
    u32 pos;
    u32 depth;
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
            JsString* js = MakeString(r.I.arena, buf, out);
            if (!js)
            {
                r.ok = false;
                return JsValue::Undefined();
            }
            return JsValue::Str(js);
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
    bool isInt = false;
    i64 iv = 0;
    Sf32 fv = Sf32Zero();
    if (!ParseNumberText(r.s + start, r.pos - start, isInt, iv, fv))
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    return isInt ? JsValue::Int(iv) : JsValue::Float(fv);
}

static JsValue JsonReadArray(JsonReader& r)
{
    if (r.depth >= kMaxJsonParseDepth || NativeStackLow())
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    ++r.depth;
    r.Adv(); // '['
    JsObject* arr = ObjNew(r.I.arena, true);
    if (!arr)
    {
        --r.depth;
        r.ok = false;
        return JsValue::Undefined();
    }
    r.SkipWs();
    if (r.Peek() == ']')
    {
        r.Adv();
        --r.depth;
        return JsValue::Obj(arr);
    }
    for (;;)
    {
        JsValue v = JsonReadValue(r);
        if (!r.ok)
        {
            --r.depth;
            return JsValue::Undefined();
        }
        if (!ArrPush(arr, r.I.arena, v))
        {
            --r.depth;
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
        --r.depth;
        r.ok = false;
        return JsValue::Undefined();
    }
    --r.depth;
    return JsValue::Obj(arr);
}

static JsValue JsonReadObject(JsonReader& r)
{
    if (r.depth >= kMaxJsonParseDepth || NativeStackLow())
    {
        r.ok = false;
        return JsValue::Undefined();
    }
    ++r.depth;
    r.Adv(); // '{'
    JsObject* obj = NewPlainObject(r.I);
    if (!obj)
    {
        --r.depth;
        r.ok = false;
        return JsValue::Undefined();
    }
    r.SkipWs();
    if (r.Peek() == '}')
    {
        r.Adv();
        --r.depth;
        return JsValue::Obj(obj);
    }
    for (;;)
    {
        r.SkipWs();
        if (r.Peek() != '"')
        {
            --r.depth;
            r.ok = false;
            return JsValue::Undefined();
        }
        JsValue key = JsonReadString(r);
        if (!r.ok || key.type != JsType::String || !key.as.str)
        {
            --r.depth;
            r.ok = false;
            return JsValue::Undefined();
        }
        r.SkipWs();
        if (r.Adv() != ':')
        {
            --r.depth;
            r.ok = false;
            return JsValue::Undefined();
        }
        JsValue val = JsonReadValue(r);
        if (!r.ok)
        {
            --r.depth;
            return JsValue::Undefined();
        }
        if (!ObjSet(obj, r.I.arena, key.as.str->data, key.as.str->len, val))
        {
            --r.depth;
            r.ok = false;
            return JsValue::Undefined();
        }
        r.SkipWs();
        char c = r.Adv();
        if (c == ',')
            continue;
        if (c == '}')
            break;
        --r.depth;
        r.ok = false;
        return JsValue::Undefined();
    }
    --r.depth;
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
    JsonReader r{I, v.as.str->data, v.as.str->len, 0, 0, true};
    JsValue result = JsonReadValue(r);
    if (!r.ok)
        return JsValue::Undefined();
    r.SkipWs();
    if (r.pos != r.n) // trailing garbage after the value
        return JsValue::Undefined();
    return result;
}

// ----------------------- RegExp runtime -----------------------

// Per-match VM cap so a single pathological regex degrades to no-match
// cleanly while STILL deducting exact VM steps from I.stepBudget (so a
// ReDoS loop hits ErrorCode::Timeout with zero amplification).
static constexpr u64 kRePerCallCap = 500'000;

static Result<ReMatch> RunRe(Interp& I, const ReProgram* prog, const char* data, u32 len, u32 startAt)
{
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    const u64 callCap = I.stepBudget < kRePerCallCap ? I.stepBudget : kRePerCallCap;
    u64 rem = callCap;
    bool timedOut = false;
    ReMatch m = ReExecBudgeted(I.arena, &I.reScratch, prog, data, len, startAt, rem, timedOut);
    const u64 spent = callCap - rem;
    const u64 charge = spent > 0 ? spent : 1u;
    I.stepBudget = (I.stepBudget > charge) ? (I.stepBudget - charge) : 0;
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    return m;
}

// Coerce an argument to the regex object it denotes: a regex value passes
// through; any other value is coerced via ToJsStringResult (propagating
// Timeout / OutOfMemory / throws) and compiled as a pattern.
static Result<JsObject*> AsRegExp(Interp& I, const JsValue& v)
{
    if (v.type == JsType::Object && v.as.obj && v.as.obj->regexp)
        return v.as.obj;
    JS_TRY_ASSIGN(JsString * s, ToJsStringResult(I, v));
    JS_TRY_ASSIGN(JsValue reVal, MakeRegExp(I, s->data, s->len, "", 0));
    if (reVal.type != JsType::Object || !reVal.as.obj)
        return Err{ErrorCode::InvalidArgument};
    return reVal.as.obj;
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
            JS_TRY_ASSIGN(JsValue capStr, MakeStrVal(I.arena, s->data + a, b - a));
            if (!ArrPush(arr, I.arena, capStr))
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
            u32 n = ValueToChars(repV, repTmp, static_cast<u32>(sizeof(repTmp)));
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
            return MakeStrVal(I.arena, s->data, s->len);
        }
    }

    bool any = false;
    while (pos <= s->len)
    {
        JS_TRY_ASSIGN(ReMatch m, RunRe(I, prog, s->data, s->len, pos));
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
            JS_TRY_ASSIGN(JsValue mStr, MakeStrVal(I.arena, s->data + m.start, m.end - m.start));
            cbArgs[cbArgc++] = mStr;
            for (u32 gi = 1; gi < prog->groupCount && gi < kReMaxGroups; ++gi)
            {
                u32 a = m.caps[2 * gi], b = m.caps[2 * gi + 1];
                if (a != kReNoCap && b != kReNoCap && b >= a)
                {
                    JS_TRY_ASSIGN(JsValue gStr, MakeStrVal(I.arena, s->data + a, b - a));
                    cbArgs[cbArgc++] = gStr;
                }
                else
                    cbArgs[cbArgc++] = JsValue::Undefined();
            }
            cbArgs[cbArgc++] = JsValue::Int(static_cast<i64>(m.start));
            JS_TRY_ASSIGN(JsValue wholeStr, MakeStrVal(I.arena, s->data, s->len));
            cbArgs[cbArgc++] = wholeStr;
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
                u32 cn = ValueToChars(rv, cbuf, static_cast<u32>(sizeof(cbuf)));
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
    return MakeStrVal(I.arena, out ? out : "", outLen);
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
        JS_TRY_ASSIGN(ReMatch m, RunRe(I, &scanProg, s->data, s->len, pos));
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
        JS_TRY_ASSIGN(JsValue segStr, MakeStrVal(I.arena, s->data + last, m.start - last));
        if (!ArrPush(arr, I.arena, segStr))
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
                JS_TRY_ASSIGN(JsValue gStr, MakeStrVal(I.arena, s->data + a, b - a));
                if (!ArrPush(arr, I.arena, gStr))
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
    JS_TRY_ASSIGN(JsValue tailStr, MakeStrVal(I.arena, s->data + last, s->len - last));
    if (!ArrPush(arr, I.arena, tailStr))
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

// ES2023 TimeClip limit: +/- 8,640,000,000,000,000 ms (~years -271821..+275760).
static constexpr i64 kMaxDateMs = 8640000000000000LL;
static constexpr i64 kInvalidDateMs = -9223372036854775807LL - 1LL;

static bool CheckedAddI64(i64 a, i64 b, i64& out)
{
    constexpr i64 kMax = 9223372036854775807LL;
    constexpr i64 kMin = -9223372036854775807LL - 1LL;
    if ((b > 0 && a > kMax - b) || (b < 0 && a < kMin - b))
        return false;
    out = a + b;
    return true;
}

static bool CheckedMulPosI64(i64 a, i64 posB, i64& out)
{
    constexpr i64 kMax = 9223372036854775807LL;
    constexpr i64 kMin = -9223372036854775807LL - 1LL;
    if (a > kMax / posB || a < kMin / posB)
        return false;
    out = a * posB;
    return true;
}

static i64 TimeClipMs(i64 ms)
{
    if (ms < -kMaxDateMs || ms > kMaxDateMs)
        return kInvalidDateMs;
    return ms;
}

// Exact inverse of CivilFromMs (Howard Hinnant's days_from_civil).
// `month0` is 0-based (0 = January); handles out-of-range month/day
// overflow (e.g. month 12 -> next year Jan) by normalizing `month0`, and
// guards every step against signed i64 overflow and ES TimeClip bounds.
static i64 CivilToMs(i64 year, i64 month0, i64 day, i64 hour, i64 minute, i64 second, i64 millis)
{
    i64 ySum = 0;
    if (!CheckedAddI64(year, FloorDiv(month0, 12), ySum))
        return kInvalidDateMs;
    i64 m = FloorMod(month0, 12) + 1; // 1..12
    i64 y = 0;
    if (!CheckedAddI64(ySum, (m <= 2 ? -1 : 0), y))
        return kInvalidDateMs;
    i64 era = FloorDiv(y, 400);
    i64 yoe = y - era * 400; // [0, 399]
    i64 doyBase = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 - 1;
    i64 doy = 0;
    if (!CheckedAddI64(doyBase, day, doy))
        return kInvalidDateMs;
    i64 doe = 0;
    if (!CheckedAddI64(yoe * 365 + yoe / 4 - yoe / 100, doy, doe))
        return kInvalidDateMs;
    i64 eraDays = 0;
    if (!CheckedMulPosI64(era, 146097, eraDays))
        return kInvalidDateMs;
    i64 days0 = 0;
    i64 days = 0;
    if (!CheckedAddI64(eraDays, doe, days0) || !CheckedAddI64(days0, -719468, days))
        return kInvalidDateMs;
    i64 dayMs = 0, hourMs = 0, minMs = 0, secMs = 0;
    if (!CheckedMulPosI64(days, 86400000LL, dayMs) || !CheckedMulPosI64(hour, 3600000LL, hourMs) ||
        !CheckedMulPosI64(minute, 60000LL, minMs) || !CheckedMulPosI64(second, 1000LL, secMs))
        return kInvalidDateMs;
    i64 total = 0;
    if (!CheckedAddI64(dayMs, hourMs, total) || !CheckedAddI64(total, minMs, total) ||
        !CheckedAddI64(total, secMs, total) || !CheckedAddI64(total, millis, total))
        return kInvalidDateMs;
    return TimeClipMs(total);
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
    i64 baseMs = CivilToMs(year, month - 1, day, hour, minute, second, millis);
    if (baseMs == kInvalidDateMs)
        return false;
    i64 adjMs = 0;
    if (!CheckedAddI64(baseMs, -tzOffsetMs, adjMs))
        return false;
    outMs = TimeClipMs(adjMs);
    return outMs != kInvalidDateMs;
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
        {
            if (a0.as.num.isInt)
                o->dateMs = TimeClipMs(a0.as.num.ival);
            else if (Sf32IsNaN(a0.as.num.fval) || Sf32IsInf(a0.as.num.fval))
                o->dateMs = kInvalidDateMs;
            else
                o->dateMs = TimeClipMs(static_cast<i64>(Sf32ToI32(a0.as.num.fval)));
        }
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
    if (recv.as.obj->dateMs == kInvalidDateMs || recv.as.obj->dateMs < -kMaxDateMs || recv.as.obj->dateMs > kMaxDateMs)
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
        recv.as.obj->dateMs = TimeClipMs(ToInt(ArgOr(args, argc, 0)));
        if (recv.as.obj->dateMs == kInvalidDateMs)
            return JsValue::Float(Sf32QNaN());
        return JsValue::Int(recv.as.obj->dateMs);
    }
    if (recv.as.obj->dateMs == kInvalidDateMs || recv.as.obj->dateMs < -kMaxDateMs || recv.as.obj->dateMs > kMaxDateMs)
        return JsValue::Float(Sf32QNaN());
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
    if (recv.as.obj->dateMs == kInvalidDateMs)
        return JsValue::Float(Sf32QNaN());
    return JsValue::Int(recv.as.obj->dateMs);
}

// Date.prototype.toISOString -> "YYYY-MM-DDTHH:MM:SS.mmmZ" (UTC), or
// "+YYYYYY-MM-DDTHH:MM:SS.mmmZ" / "-YYYYYY-..." for extended years within
// ES TimeClip. Out-of-range dates throw a catchable RangeError.
static Result<JsValue> DateToISOString(Interp& I, const JsValue& recv)
{
    if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->isDate)
        return MakeStrVal(I.arena, "Invalid Date", 12);
    i64 ms = recv.as.obj->dateMs;
    if (ms == kInvalidDateMs || ms < -kMaxDateMs || ms > kMaxDateMs)
        return ThrowRangeError(I, "Invalid time value", ErrorCode::InvalidArgument);
    CivilTime ct = CivilFromMs(ms);
    i64 millis = FloorMod(ms, 1000LL);

    char buf[48];
    u32 o = 0;
    auto pushCh = [&](char c)
    {
        if (o < static_cast<u32>(sizeof(buf)))
            buf[o++] = c;
    };
    auto padU64 = [&](u64 uv, u32 width)
    {
        char tmp[24];
        u32 t = 0;
        if (uv == 0)
            tmp[t++] = '0';
        while (uv && t < static_cast<u32>(sizeof(tmp)))
        {
            tmp[t++] = static_cast<char>('0' + (uv % 10));
            uv /= 10;
        }
        for (u32 k = t; k < width; ++k)
            pushCh('0');
        while (t)
            pushCh(tmp[--t]);
    };
    if (ct.year < 0 || ct.year > 9999)
    {
        pushCh(ct.year < 0 ? '-' : '+');
        const u64 absY = ct.year < 0 ? static_cast<u64>(-(ct.year + 1)) + 1ULL : static_cast<u64>(ct.year);
        padU64(absY, 6);
    }
    else
    {
        padU64(static_cast<u64>(ct.year), 4);
    }
    pushCh('-');
    padU64(static_cast<u64>(ct.month + 1), 2);
    pushCh('-');
    padU64(static_cast<u64>(ct.day), 2);
    pushCh('T');
    padU64(static_cast<u64>(ct.hour), 2);
    pushCh(':');
    padU64(static_cast<u64>(ct.minute), 2);
    pushCh(':');
    padU64(static_cast<u64>(ct.second), 2);
    pushCh('.');
    padU64(static_cast<u64>(millis), 3);
    pushCh('Z');
    return MakeStrVal(I.arena, buf, o);
}

static Result<JsValue> JsonStringify(Interp& I, const JsValue* args, u32 argc)
{
    char out[1024];
    const JsObject* visited[kMaxJsonDepth];
    JS_TRY_ASSIGN(u32 n, JsonStrRec(I, ArgOr(args, argc, 0), out, static_cast<u32>(sizeof(out)), visited, 0));
    return MakeStrVal(I.arena, out, n);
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
    return (id >= kStrCharAt && id <= kStrSearch) || id == kExtStrAt;
}
static inline bool IsArrayReceiverNative(u16 id)
{
    return (id >= kArrPush && id <= kArrReduce) || (id >= kExtArrAt && id <= kExtArrFindLastIndex);
}

Result<JsValue> CallNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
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
    NativeDepthGuard nativeGuard(I);
    if (IsStringReceiverNative(id) && recv.type != JsType::String)
        return ThrowTypeError(I, "String method called on incompatible receiver");
    if (IsArrayReceiverNative(id) && (recv.type != JsType::Object || recv.as.obj == nullptr || !recv.as.obj->isArray))
        return ThrowTypeError(I, "Array method called on incompatible receiver");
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
        {
            i64 r64 = ToInt(args[1]);
            if (r64 != 0 && (r64 < 2 || r64 > 36))
                return JsValue::Float(Sf32QNaN());
            radix = static_cast<int>(r64);
        }
        if (v.type == JsType::Number)
        {
            // parseInt(number) with no/decimal radix truncates toward
            // zero; a non-trivial radix re-parses the decimal text form.
            if (radix == 0 || radix == 10)
                return JsValue::Int(ToInt(v));
            char buf[32];
            u32 n = ValueToChars(v, buf, static_cast<u32>(sizeof(buf)));
            i64 iv = 0;
            if (ParseIntPrefix(buf, n, radix, iv))
                return JsValue::Int(iv);
            return JsValue::Float(Sf32QNaN());
        }
        if (v.type == JsType::String)
        {
            i64 iv = 0;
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
            bool isInt = false;
            i64 iv = 0;
            Sf32 fv = Sf32Zero();
            if (ParseFloatPrefix(v.as.str->data, v.as.str->len, isInt, iv, fv))
                return isInt ? JsValue::Int(iv) : JsValue::Float(fv);
        }
        return JsValue::Float(Sf32QNaN());
    }
    case kIsNaN:
    {
        JS_TRY_ASSIGN(JsValue num, ToNumber(I, ArgOr(args, argc, 0)));
        return JsValue::Bool(NumIsNaN(num));
    }
    case kIsFinite:
    {
        JS_TRY_ASSIGN(JsValue num, ToNumber(I, ArgOr(args, argc, 0)));
        if (num.as.num.isInt)
            return JsValue::Bool(true);
        return JsValue::Bool(!Sf32IsNaN(num.as.num.fval) && !Sf32IsInf(num.as.num.fval));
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
        {
            constexpr i64 kI64Min = -9223372036854775807LL - 1LL;
            if (v.as.num.ival == kI64Min)
                return JsValue::Float(Sf32Abs(NumberToSf32(v)));
            return JsValue::Int(v.as.num.ival < 0 ? -v.as.num.ival : v.as.num.ival);
        }
        return JsValue::Float(Sf32Abs(NumberToSf32(v)));
    }
    case kMathMax:
    case kMathMin:
    {
        if (argc == 0)
            return JsValue::Float(id == kMathMax ? Sf32Neg(Sf32Inf()) : Sf32Inf());
        JsValue best = args[0];
        if (!best.IsNumber() || NumIsNaN(best))
            return JsValue::Float(Sf32QNaN());
        for (u32 i = 1; i < argc; ++i)
        {
            if (!args[i].IsNumber() || NumIsNaN(args[i]))
                return JsValue::Float(Sf32QNaN());
            int cmp = NumCompare(args[i], best);
            if (cmp == 2)
                return JsValue::Float(Sf32QNaN());
            if ((id == kMathMax && cmp > 0) || (id == kMathMin && cmp < 0))
                best = args[i];
        }
        return best;
    }
    case kMathPow:
    {
        JsValue b = ArgOr(args, argc, 0);
        JsValue e = ArgOr(args, argc, 1);
        // exact integer fast-path for small non-negative exponents, promoting to
        // Sf32 if the product would exceed JS's safe-integer range (2^53 - 1).
        if (b.IsNumber() && b.as.num.isInt && e.IsNumber() && e.as.num.isInt && e.as.num.ival >= 0 &&
            e.as.num.ival < 31)
        {
            constexpr i64 kSafeMax = (1LL << 53) - 1;
            const i64 base = b.as.num.ival;
            const u64 absBase = base < 0 ? static_cast<u64>(-(base + 1)) + 1ULL : static_cast<u64>(base);
            i64 r = 1;
            bool overflow = false;
            for (i64 k = 0; k < e.as.num.ival; ++k)
            {
                const u64 absR = r < 0 ? static_cast<u64>(-(r + 1)) + 1ULL : static_cast<u64>(r);
                if (absBase != 0 && absR > static_cast<u64>(kSafeMax) / absBase)
                {
                    overflow = true;
                    break;
                }
                r *= base;
            }
            if (!overflow)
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
    {
        if (argc == 0)
            return JsValue::Float(Sf32QNaN());
        i64 ms = DateFromFieldsArgs(args, argc);
        if (ms == kInvalidDateMs)
            return JsValue::Float(Sf32QNaN());
        return JsValue::Int(ms);
    }
    case kDateGetTime:
        if (recv.type == JsType::Object && recv.as.obj && recv.as.obj->isDate)
        {
            if (recv.as.obj->dateMs == kInvalidDateMs)
                return JsValue::Float(Sf32QNaN());
            return JsValue::Int(recv.as.obj->dateMs);
        }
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

    case kExtStrAt:
        return StrAt(I, recv, args, argc);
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
        JS_TRY_ASSIGN(JsObject * reObj, AsRegExp(I, ArgOr(args, argc, 0)));
        const ReProgram* prog = reObj->regexp->prog;
        if (!prog->global)
        {
            u32 startAt = prog->sticky ? RegExpGetLastIndex(reObj) : 0;
            if (prog->sticky && startAt > s->len)
            {
                RegExpSetLastIndex(I, reObj, 0);
                return JsValue::Null();
            }
            JS_TRY_ASSIGN(ReMatch m, RunRe(I, prog, s->data, s->len, startAt));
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
            JS_TRY_ASSIGN(ReMatch m, RunRe(I, prog, s->data, s->len, pos));
            if (!m.matched)
                break;
            any = true;
            JS_TRY_ASSIGN(JsValue seg, MakeStrVal(I.arena, s->data + m.start, m.end - m.start));
            if (!ArrPush(arr, I.arena, seg))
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
        JS_TRY_ASSIGN(JsObject * reObj, AsRegExp(I, ArgOr(args, argc, 0)));
        JS_TRY_ASSIGN(ReMatch m, RunRe(I, reObj->regexp->prog, s->data, s->len, 0));
        return JsValue::Int(m.matched ? static_cast<i64>(m.start) : -1);
    }

    case kReTest:
    {
        // RegExp.prototype.test(str): true if the pattern matches. With
        // `g` or `y`, starts at lastIndex (failing & resetting if > len),
        // updates lastIndex = match.end on match, resets to 0 on miss.
        if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->regexp)
            return ThrowTypeError(I, "RegExp method called on incompatible receiver");
        JsObject* reObj = recv.as.obj;
        JsRegExp* re = reObj->regexp;
        JS_TRY_ASSIGN(JsString * s, ToJsStringResult(I, ArgOr(args, argc, 0)));
        const bool stateful = re->prog->global || re->prog->sticky;
        u32 startAt = stateful ? RegExpGetLastIndex(reObj) : 0;
        if (stateful && startAt > s->len)
        {
            RegExpSetLastIndex(I, reObj, 0);
            return JsValue::Bool(false);
        }
        JS_TRY_ASSIGN(ReMatch m, RunRe(I, re->prog, s->data, s->len, startAt));
        if (stateful)
            RegExpSetLastIndex(I, reObj, m.matched ? m.end : 0);
        return JsValue::Bool(m.matched);
    }
    case kReExec:
    {
        // RegExp.prototype.exec(str): the match array (+ `index`) or null.
        if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->regexp)
            return ThrowTypeError(I, "RegExp method called on incompatible receiver");
        JsObject* reObj = recv.as.obj;
        JsRegExp* re = reObj->regexp;
        JS_TRY_ASSIGN(JsString * s, ToJsStringResult(I, ArgOr(args, argc, 0)));
        const bool stateful = re->prog->global || re->prog->sticky;
        u32 startAt = stateful ? RegExpGetLastIndex(reObj) : 0;
        if (stateful && startAt > s->len)
        {
            RegExpSetLastIndex(I, reObj, 0);
            return JsValue::Null();
        }
        JS_TRY_ASSIGN(ReMatch m, RunRe(I, re->prog, s->data, s->len, startAt));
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
        if (f.type == JsType::String && f.as.str)
        {
            flags = f.as.str->data;
            flagsLen = f.as.str->len;
        }
        else if (argc >= 2 && f.type != JsType::Undefined)
        {
            JS_TRY_ASSIGN(JsString * fs, ToJsStringResult(I, f));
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
        JS_TRY_ASSIGN(JsString * ps, ToJsStringResult(I, p));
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
    case kExtArrAt:
        return ArrAt(I, recv, args, argc);
    case kExtArrFlat:
        return ArrFlat(I, recv, args, argc);
    case kExtArrFlatMap:
        return ArrFlatMap(I, recv, args, argc);
    case kExtArrFindLast:
        return ArrFindLast(I, recv, args, argc, false);
    case kExtArrFindLastIndex:
        return ArrFindLast(I, recv, args, argc, true);
    case kArrIsArray:
    {
        JsValue arg = ArgOr(args, argc, 0);
        return JsValue::Bool(arg.type == JsType::Object && arg.as.obj != nullptr && arg.as.obj->isArray);
    }
    case kArrCtor:
    {
        JsObject* arr = ObjNew(I.arena, true);
        if (!arr)
            return Err{ErrorCode::OutOfMemory};
        if (argc == 1 && args[0].type == JsType::Number)
        {
            const JsValue& lv = args[0];
            i64 len = -1;
            if (lv.as.num.isInt)
            {
                len = lv.as.num.ival;
            }
            else
            {
                const Sf32 f = lv.as.num.fval;
                if (Sf32IsNaN(f) || Sf32IsInf(f) || (Sf32IsNegative(f) && !Sf32IsZero(f)))
                    return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
                const Sf32 fl = Sf32Floor(f);
                if (!Sf32Equal(f, fl))
                    return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
                len = static_cast<i64>(Sf32ToU32(fl));
            }
            if (len < 0 || len >= static_cast<i64>(kMaxArrayIndex))
                return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
            if (len > 0 && !ArrResize(arr, I.arena, static_cast<u32>(len)))
                return Err{ErrorCode::OutOfMemory};
            return JsValue::Obj(arr);
        }
        for (u32 i = 0; i < argc; ++i)
            if (!ArrPush(arr, I.arena, args[i]))
                return Err{ErrorCode::OutOfMemory};
        return JsValue::Obj(arr);
    }
    case kSymbolCtor:
    {
        JsSymbol* sym = I.arena.New<JsSymbol>();
        if (!sym)
            return Err{ErrorCode::OutOfMemory};
        sym->id = I.nextSymbolId++;
        sym->desc = nullptr;
        sym->descLen = 0;
        if (argc >= 1 && args[0].type != JsType::Undefined)
        {
            JS_TRY_ASSIGN(JsString * ds, ToJsStringResult(I, args[0]));
            sym->desc = ds->data;
            sym->descLen = ds->len;
        }
        return JsValue::Sym(sym);
    }
    case kSymToString:
    {
        if (recv.type != JsType::Symbol || !recv.as.sym)
            return ThrowTypeError(I, "Symbol.prototype.toString requires a Symbol receiver");
        char buf[256];
        u32 n = ValueToChars(recv, buf, static_cast<u32>(sizeof(buf)));
        JsString* s = MakeString(I.arena, buf, n);
        if (!s)
            return Err{ErrorCode::OutOfMemory};
        return JsValue::Str(s);
    }
    case kErrorCtor:
    case kTypeErrorCtor:
    case kRangeErrorCtor:
    {
        const char* ename = (id == kTypeErrorCtor) ? "TypeError" : (id == kRangeErrorCtor ? "RangeError" : "Error");
        const char* emsg = "";
        if (argc >= 1 && args[0].type != JsType::Undefined)
        {
            JS_TRY_ASSIGN(JsString * ms, ToJsStringResult(I, args[0]));
            emsg = ms->data;
        }
        JsValue err = MakeErrorObject(I, ename, emsg);
        if (err.type != JsType::Object)
            return Err{ErrorCode::OutOfMemory};
        return err;
    }
    case kErrToString:
    {
        if (recv.type != JsType::Object || !recv.as.obj)
            return ThrowTypeError(I, "Error.prototype.toString requires an object receiver");
        JS_TRY_ASSIGN(JsValue nv, GetMember(I, recv, "name", 4));
        JS_TRY_ASSIGN(JsValue mv, GetMember(I, recv, "message", 7));
        const char* ns = "Error";
        u32 nl = 5;
        if (nv.type != JsType::Undefined)
        {
            JS_TRY_ASSIGN(JsString * s, ToJsStringResult(I, nv));
            ns = s->data;
            nl = s->len;
        }
        const char* ms = "";
        u32 ml = 0;
        if (mv.type != JsType::Undefined)
        {
            JS_TRY_ASSIGN(JsString * s, ToJsStringResult(I, mv));
            ms = s->data;
            ml = s->len;
        }
        if (nl == 0)
            return MakeStrVal(I.arena, ms, ml);
        if (ml == 0)
            return MakeStrVal(I.arena, ns, nl);
        const u32 total = nl + 2 + ml;
        char* buf = static_cast<char*>(I.arena.Alloc(total + 1, 1));
        if (!buf)
            return Err{ErrorCode::OutOfMemory};
        for (u32 i = 0; i < nl; ++i)
            buf[i] = ns[i];
        buf[nl] = ':';
        buf[nl + 1] = ' ';
        for (u32 i = 0; i < ml; ++i)
            buf[nl + 2 + i] = ms[i];
        buf[total] = '\0';
        JsString* js = I.arena.New<JsString>();
        if (!js)
            return Err{ErrorCode::OutOfMemory};
        js->data = buf;
        js->len = total;
        return JsValue::Str(js);
    }

    case kJsonStringify:
        return JsonStringify(I, args, argc);
    case kJsonParse:
        return JsonParse(I, args, argc);

    case kObjToString:
        // Object.prototype.toString — the structural string form. RegExp
        // instances render as /source/flags; plain objects yield "[object Object]".
        if (recv.type == JsType::Object && recv.as.obj && recv.as.obj->regexp)
        {
            char buf[256];
            u32 n = ValueToChars(recv, buf, static_cast<u32>(sizeof(buf)));
            return MakeStrVal(I.arena, buf, n);
        }
        return MakeStrVal(I.arena, "[object Object]", 15);
    case kObjValueOf:
        // Object.prototype.valueOf returns `this` unchanged: a primitive
        // receiver passes through, an object receiver stays an object so
        // ToPrimitive falls on to toString.
        return recv;
    case kObjHasOwnProperty:
    {
        if (recv.type != JsType::Object || !recv.as.obj)
            return JsValue::Bool(false);
        JsValue keyArg = ArgOr(args, argc, 0);
        if (keyArg.type == JsType::Symbol && keyArg.as.sym)
            return JsValue::Bool(ObjHasSym(recv.as.obj, keyArg.as.sym->id));
        JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, keyArg));
        if (recv.as.obj->isArray)
        {
            u32 uIdx = 0;
            if (ParseCanonicalIndex(ks->data, ks->len, uIdx) && uIdx < recv.as.obj->length)
                return JsValue::Bool(true);
        }
        return JsValue::Bool(ObjHas(recv.as.obj, ks->data, ks->len));
    }
    case kExtObjFromEntries:
        return ObjFromEntries(I, args, argc);
    case kExtObjHasOwn:
        return ObjHasOwn(I, args, argc);
    case kExtObjIs:
        return ObjIs(args, argc);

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
            {
                JsString* ks = MakeString(I.arena, k, kl);
                return ks != nullptr && ArrPush(result, I.arena, JsValue::Str(ks));
            }
            if (id == kObjValues)
                return ArrPush(result, I.arena, val);
            JsObject* pair = ObjNew(I.arena, true);
            if (!pair)
                return false;
            JsString* ks = MakeString(I.arena, k, kl);
            if (!ks || !ArrPush(pair, I.arena, JsValue::Str(ks)))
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
        // Named own string properties (chunks are insertion-ordered; skip Symbols).
        for (PropChunk* c = o->head; c; c = c->next)
            for (u32 i = 0; i < PropChunk::kSlots; ++i)
                if (c->slots[i].used && c->slots[i].symId == 0)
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
                    {
                        if (c->slots[i].symId != 0)
                        {
                            if (!ObjSetSym(target, I.arena, c->slots[i].symId, c->slots[i].value))
                                return Err{ErrorCode::OutOfMemory};
                        }
                        else if (!ObjSet(target, I.arena, c->slots[i].key, c->slots[i].keyLen, c->slots[i].value))
                            return Err{ErrorCode::OutOfMemory};
                    }
        }
        return targetV;
    }

    default:
        return Err{ErrorCode::Unsupported};
    }
}

} // namespace duetos::web::js
