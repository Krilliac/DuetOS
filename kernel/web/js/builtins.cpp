#include "web/js/builtins.h"

#include "time/timekeeper.h"
#include "util/random.h"
#include "util/string.h"
#include "web/js/object.h"
#include "web/js/promise.h"
#include "web/js/regexp.h"
#include "web/js/utf16.h"

/*
 * DuetOS — kernel/web/js: builtin functions and member resolution.
 *
 * JSON.stringify implements replacer (function or key array), indent
 * (number or string), toJSON, getters, omission of undefined / function /
 * symbol members, cycle detection (TypeError) and a nesting cap
 * (kMaxJsonDepth, RangeError). JSON.parse implements the full grammar,
 * throws SyntaxError on malformed input, RangeError past
 * kMaxJsonParseDepth, and supports a reviver.
 * String methods index by UTF-16 code unit over WTF-8 storage (utf16.h).
 * GAP: Array/Date/RegExp/Error instances have no subclassable builtin
 *      prototype objects (see object.h); `class X extends Array` gets a
 *      plain object instance.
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
static constexpr u16 kExtArrSort = 0x8015u;
static constexpr u16 kExtArrSplice = 0x8016u;
static constexpr u16 kExtObjFromEntries = 0x8020u;
static constexpr u16 kExtObjHasOwn = 0x8021u;
static constexpr u16 kExtObjIs = 0x8022u;
// Hidden destructuring helpers (bound under '%' names the lexer can't produce).
static constexpr u16 kExtIterToArray = 0x8030u;
static constexpr u16 kExtReqObj = 0x8031u;
static constexpr u16 kExtObjRest = 0x8032u;
static constexpr u16 kExtToKey = 0x8033u;
// Object reflection API.
static constexpr u16 kExtObjGetProto = 0x8040u;
static constexpr u16 kExtObjSetProto = 0x8041u;
static constexpr u16 kExtObjCreate = 0x8042u;
static constexpr u16 kExtObjDefProp = 0x8043u;
static constexpr u16 kExtObjDefProps = 0x8044u;
static constexpr u16 kExtObjGetOwnDesc = 0x8045u;
static constexpr u16 kExtObjGetOwnNames = 0x8046u;
static constexpr u16 kExtObjFreeze = 0x8047u;
static constexpr u16 kExtObjIsFrozen = 0x8048u;
static constexpr u16 kExtObjPreventExt = 0x8049u;
static constexpr u16 kExtObjIsExtensible = 0x804Au;
static constexpr u16 kExtObjSeal = 0x804Bu;
static constexpr u16 kExtObjIsSealed = 0x804Cu;
static constexpr u16 kExtObjIsProtoOf = 0x804Du;
static constexpr u16 kExtObjPropIsEnum = 0x804Eu;
// Iteration / array statics.
static constexpr u16 kExtArrFrom = 0x8050u;
static constexpr u16 kExtArrOf = 0x8051u;
static constexpr u16 kExtArrValues = 0x8052u;
static constexpr u16 kExtArrKeys = 0x8053u;
static constexpr u16 kExtArrEntries = 0x8054u;
static constexpr u16 kExtStrIter = 0x8055u;
static constexpr u16 kExtIterSelf = 0x8056u;
// String additions.
static constexpr u16 kExtStrRaw = 0x8060u;
static constexpr u16 kExtStrFromCodePoint = 0x8061u;
static constexpr u16 kExtStrCodePointAt = 0x8062u;
static constexpr u16 kExtStrSubstr = 0x8063u;
static constexpr u16 kExtSyntaxErrorCtor = 0x8070u;
static constexpr u16 kExtFnToString = 0x8071u;
static constexpr u16 kExtUriErrorCtor = 0x8072u;
// Core globals, dispatched as one range by CallCoreGlobal. (0x8080 to 0x808F
// belong to promise.cpp.)
static constexpr u16 kExtCoreFirst = 0x8090u;
static constexpr u16 kExtObjectCtor = 0x8090u;
static constexpr u16 kExtStringCtor = 0x8091u;
static constexpr u16 kExtNumberCtor = 0x8092u;
static constexpr u16 kExtBooleanCtor = 0x8093u;
static constexpr u16 kExtEncodeUri = 0x8094u;
static constexpr u16 kExtEncodeUriComponent = 0x8095u;
static constexpr u16 kExtDecodeUri = 0x8096u;
static constexpr u16 kExtDecodeUriComponent = 0x8097u;
static constexpr u16 kExtNumIsInteger = 0x8098u;
static constexpr u16 kExtNumIsSafeInteger = 0x8099u;
static constexpr u16 kExtNumIsFinite = 0x809Au;
static constexpr u16 kExtNumIsNaN = 0x809Bu;
static constexpr u16 kExtMathHypot = 0x809Cu;
static constexpr u16 kExtMathTrunc = 0x809Du;
static constexpr u16 kExtMathSign = 0x809Eu;
static constexpr u16 kExtMathLog2 = 0x809Fu;
static constexpr u16 kExtMathLog10 = 0x80A0u;
static constexpr u16 kExtMathCbrt = 0x80A1u;
static constexpr u16 kExtCoreLast = kExtMathCbrt;

Result<JsValue> MakeStrVal(Arena& a, const char* s, u32 n)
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

// Mark every current own property of `o` non-enumerable (builtin
// prototype / namespace members are not enumerable in real engines).
static void MarkAllNonEnum(JsObject* o)
{
    for (PropChunk* c = o ? o->head : nullptr; c; c = c->next)
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
            if (c->slots[i].used)
                c->slots[i].attrs = static_cast<u8>(c->slots[i].attrs | kPropNonEnum);
}

// Create a global constructor and return the object holding its statics
// (nullptr when out of memory).
static JsObject* DefineCtor(Interp& I, u16 id, const char* name)
{
    const JsValue ctor = NativeFnVal(I, id, name);
    if (ctor.type != JsType::Function || !EnvDefine(I.global, I.arena, name, StrLenU32(name), ctor))
        return nullptr;
    return FunctionProps(I, ctor.as.fn);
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
static bool TickArraySearch(Interp& I);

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
    I.ChargeBulk(srcLen);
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
    ObjSet(objectProto, a, "isPrototypeOf", 13, NativeFnVal(I, kExtObjIsProtoOf, "isPrototypeOf"));
    ObjSet(objectProto, a, "propertyIsEnumerable", 20, NativeFnVal(I, kExtObjPropIsEnum, "propertyIsEnumerable"));
    MarkAllNonEnum(objectProto);
    objectProto->nullProto = true;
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
    MarkAllNonEnum(errorProto);
    I.errorProto = errorProto;

    // Well-known Symbol.toPrimitive.
    JsSymbol* symTp = a.New<JsSymbol>();
    if (!symTp)
        return Err{ErrorCode::OutOfMemory};
    symTp->id = kSymToPrimitive;
    symTp->desc = "Symbol.toPrimitive";
    symTp->descLen = 18;
    I.symToPrimitive = symTp;
    JsSymbol* symIt = a.New<JsSymbol>();
    if (!symIt)
        return Err{ErrorCode::OutOfMemory};
    symIt->id = kSymIterator;
    symIt->desc = "Symbol.iterator";
    symIt->descLen = 15;
    I.symIterator = symIt;
    I.nextSymbolId = 16;
    I.flowTarget = nullptr;

    // Object global; FunctionPrototypeObject knows its `prototype`.
    JsObject* objectCtor = DefineCtor(I, kExtObjectCtor, "Object");
    JsValue objectCtorVal{};
    if (!objectCtor || !EnvGet(g, "Object", 6, objectCtorVal) ||
        !ObjDefine(objectProto, a, "constructor", 11, objectCtorVal, kPropNonEnum))
        return Err{ErrorCode::OutOfMemory};
    ObjSet(objectCtor, a, "keys", 4, NativeFnVal(I, kObjKeys, "keys"));
    ObjSet(objectCtor, a, "values", 6, NativeFnVal(I, kObjValues, "values"));
    ObjSet(objectCtor, a, "entries", 7, NativeFnVal(I, kObjEntries, "entries"));
    ObjSet(objectCtor, a, "fromEntries", 11, NativeFnVal(I, kExtObjFromEntries, "fromEntries"));
    ObjSet(objectCtor, a, "hasOwn", 6, NativeFnVal(I, kExtObjHasOwn, "hasOwn"));
    ObjSet(objectCtor, a, "is", 2, NativeFnVal(I, kExtObjIs, "is"));
    ObjSet(objectCtor, a, "assign", 6, NativeFnVal(I, kObjAssign, "assign"));
    ObjSet(objectCtor, a, "getPrototypeOf", 14, NativeFnVal(I, kExtObjGetProto, "getPrototypeOf"));
    ObjSet(objectCtor, a, "setPrototypeOf", 14, NativeFnVal(I, kExtObjSetProto, "setPrototypeOf"));
    ObjSet(objectCtor, a, "create", 6, NativeFnVal(I, kExtObjCreate, "create"));
    ObjSet(objectCtor, a, "defineProperty", 14, NativeFnVal(I, kExtObjDefProp, "defineProperty"));
    ObjSet(objectCtor, a, "defineProperties", 16, NativeFnVal(I, kExtObjDefProps, "defineProperties"));
    ObjSet(objectCtor, a, "getOwnPropertyDescriptor", 24,
           NativeFnVal(I, kExtObjGetOwnDesc, "getOwnPropertyDescriptor"));
    ObjSet(objectCtor, a, "getOwnPropertyNames", 19, NativeFnVal(I, kExtObjGetOwnNames, "getOwnPropertyNames"));
    ObjSet(objectCtor, a, "freeze", 6, NativeFnVal(I, kExtObjFreeze, "freeze"));
    ObjSet(objectCtor, a, "isFrozen", 8, NativeFnVal(I, kExtObjIsFrozen, "isFrozen"));
    ObjSet(objectCtor, a, "seal", 4, NativeFnVal(I, kExtObjSeal, "seal"));
    ObjSet(objectCtor, a, "isSealed", 8, NativeFnVal(I, kExtObjIsSealed, "isSealed"));
    ObjSet(objectCtor, a, "preventExtensions", 17, NativeFnVal(I, kExtObjPreventExt, "preventExtensions"));
    ObjSet(objectCtor, a, "isExtensible", 12, NativeFnVal(I, kExtObjIsExtensible, "isExtensible"));
    MarkAllNonEnum(objectCtor);

    // Hidden destructuring helpers (see parser.cpp LowerBinding).
    EnvDefine(g, a, "%iterToArray", 12, NativeFnVal(I, kExtIterToArray, "iterToArray"));
    EnvDefine(g, a, "%reqObj", 7, NativeFnVal(I, kExtReqObj, "reqObj"));
    EnvDefine(g, a, "%objRest", 8, NativeFnVal(I, kExtObjRest, "objRest"));
    EnvDefine(g, a, "%toKey", 6, NativeFnVal(I, kExtToKey, "toKey"));
    EnvDefine(g, a, "SyntaxError", 11, NativeFnVal(I, kExtSyntaxErrorCtor, "SyntaxError"));

    // Array global constructor (with Array.isArray static resolved on kArrCtor).
    EnvDefine(g, a, "Array", 5, NativeFnVal(I, kArrCtor, "Array"));

    // Symbol global (with Symbol.toPrimitive static resolved on kSymbolCtor).
    EnvDefine(g, a, "Symbol", 6, NativeFnVal(I, kSymbolCtor, "Symbol"));

    // Error / TypeError / RangeError constructors.
    const JsValue errorCtor = NativeFnVal(I, kErrorCtor, "Error");
    if (!ObjDefine(errorProto, a, "constructor", 11, errorCtor, kPropNonEnum))
        return Err{ErrorCode::OutOfMemory};
    EnvDefine(g, a, "Error", 5, errorCtor);
    EnvDefine(g, a, "URIError", 8, NativeFnVal(I, kExtUriErrorCtor, "URIError"));
    EnvDefine(g, a, "TypeError", 9, NativeFnVal(I, kTypeErrorCtor, "TypeError"));
    EnvDefine(g, a, "RangeError", 10, NativeFnVal(I, kRangeErrorCtor, "RangeError"));

    // Global numeric constants.
    EnvDefine(g, a, "Infinity", 8, JsValue::Float(Sf32Inf()));
    EnvDefine(g, a, "NaN", 3, JsValue::Float(Sf32QNaN()));

    JsObject* stringCtor = DefineCtor(I, kExtStringCtor, "String");
    if (!stringCtor)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(stringCtor, a, "fromCharCode", 12, NativeFnVal(I, kStrFromCharCode, "fromCharCode"));
    ObjSet(stringCtor, a, "fromCodePoint", 13, NativeFnVal(I, kExtStrFromCodePoint, "fromCodePoint"));
    ObjSet(stringCtor, a, "raw", 3, NativeFnVal(I, kExtStrRaw, "raw"));
    MarkAllNonEnum(stringCtor);

    // console: every level goes to the one page console.
    JsObject* console = MakeNamespace(I);
    if (!console)
        return Err{ErrorCode::OutOfMemory};
    ObjSet(console, a, "log", 3, NativeFnVal(I, kConsoleLog, "log"));
    ObjSet(console, a, "info", 4, NativeFnVal(I, kConsoleLog, "info"));
    ObjSet(console, a, "warn", 4, NativeFnVal(I, kConsoleLog, "warn"));
    ObjSet(console, a, "error", 5, NativeFnVal(I, kConsoleLog, "error"));
    ObjSet(console, a, "debug", 5, NativeFnVal(I, kConsoleLog, "debug"));
    EnvDefine(g, a, "console", 7, JsValue::Obj(console));

    // global free functions
    const JsValue parseIntFn = NativeFnVal(I, kParseInt, "parseInt");
    const JsValue parseFloatFn = NativeFnVal(I, kParseFloat, "parseFloat");
    EnvDefine(g, a, "parseInt", 8, parseIntFn);
    EnvDefine(g, a, "parseFloat", 10, parseFloatFn);
    EnvDefine(g, a, "isNaN", 5, NativeFnVal(I, kIsNaN, "isNaN"));
    EnvDefine(g, a, "isFinite", 8, NativeFnVal(I, kIsFinite, "isFinite"));
    EnvDefine(g, a, "encodeURI", 9, NativeFnVal(I, kExtEncodeUri, "encodeURI"));
    EnvDefine(g, a, "encodeURIComponent", 18, NativeFnVal(I, kExtEncodeUriComponent, "encodeURIComponent"));
    EnvDefine(g, a, "decodeURI", 9, NativeFnVal(I, kExtDecodeUri, "decodeURI"));
    EnvDefine(g, a, "decodeURIComponent", 18, NativeFnVal(I, kExtDecodeUriComponent, "decodeURIComponent"));

    JsObject* numberCtor = DefineCtor(I, kExtNumberCtor, "Number");
    if (!numberCtor || !DefineCtor(I, kExtBooleanCtor, "Boolean"))
        return Err{ErrorCode::OutOfMemory};
    ObjSet(numberCtor, a, "isInteger", 9, NativeFnVal(I, kExtNumIsInteger, "isInteger"));
    ObjSet(numberCtor, a, "isSafeInteger", 13, NativeFnVal(I, kExtNumIsSafeInteger, "isSafeInteger"));
    ObjSet(numberCtor, a, "isFinite", 8, NativeFnVal(I, kExtNumIsFinite, "isFinite"));
    ObjSet(numberCtor, a, "isNaN", 5, NativeFnVal(I, kExtNumIsNaN, "isNaN"));
    ObjSet(numberCtor, a, "parseInt", 8, parseIntFn);
    ObjSet(numberCtor, a, "parseFloat", 10, parseFloatFn);
    ObjSet(numberCtor, a, "MAX_SAFE_INTEGER", 16, JsValue::Int((1LL << 53) - 1));
    ObjSet(numberCtor, a, "MIN_SAFE_INTEGER", 16, JsValue::Int(-((1LL << 53) - 1)));
    ObjSet(numberCtor, a, "POSITIVE_INFINITY", 17, JsValue::Float(Sf32Inf()));
    ObjSet(numberCtor, a, "NEGATIVE_INFINITY", 17, JsValue::Float(Sf32Neg(Sf32Inf())));
    ObjSet(numberCtor, a, "NaN", 3, JsValue::Float(Sf32QNaN()));
    MarkAllNonEnum(numberCtor);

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
    ObjSet(math, a, "trunc", 5, NativeFnVal(I, kExtMathTrunc, "trunc"));
    ObjSet(math, a, "sign", 4, NativeFnVal(I, kExtMathSign, "sign"));
    ObjSet(math, a, "hypot", 5, NativeFnVal(I, kExtMathHypot, "hypot"));
    ObjSet(math, a, "log2", 4, NativeFnVal(I, kExtMathLog2, "log2"));
    ObjSet(math, a, "log10", 5, NativeFnVal(I, kExtMathLog10, "log10"));
    ObjSet(math, a, "cbrt", 4, NativeFnVal(I, kExtMathCbrt, "cbrt"));
    ObjSet(math, a, "PI", 2, JsValue::Float(Sf32{0x40490FDBu}));
    ObjSet(math, a, "E", 1, JsValue::Float(Sf32{0x402DF854u}));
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

    RESULT_TRY(InstallPromise(I));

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
    const JsObject* start = nullptr;
    if (obj.type == JsType::Object && obj.as.obj)
        start = obj.as.obj;
    else if (obj.type == JsType::Function && obj.as.fn)
        start = obj.as.fn->props;
    PropMeter meter(I);
    for (const JsObject* cur = start; cur; cur = cur->proto)
    {
        const Prop* pr = ObjFindOwnSym(cur, symId, meter);
        if (!pr)
            continue;
        if (pr->attrs & kPropAccessor)
        {
            if (!pr->getter)
                return JsValue::Undefined();
            return CallFunction(I, pr->getter, nullptr, 0, obj);
        }
        return pr->value;
    }
    if (symId == kSymIterator)
    {
        if (obj.type == JsType::String)
            return NativeFnVal(I, kExtStrIter, "[Symbol.iterator]");
        if (obj.type == JsType::Object && obj.as.obj && obj.as.obj->isArray)
            return NativeFnVal(I, kExtArrValues, "values");
    }
    return JsValue::Undefined();
}

// `name` of a bound function: "bound " once per bind() level, then the name of
// the function underneath. A loop, never recursion: a page can stack bind()
// calls far deeper than a kernel stack, so every level costs a step instead.
static Result<JsValue> BoundFnName(Interp& I, const JsFunction* fn)
{
    u64 levels = 0;
    JsFunction* target = nullptr;
    PropMeter meter(I);
    do
    {
        if (!I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        ++levels;
        target = static_cast<const JsBoundFn*>(fn->nativeCtx)->target;
        fn = target;
    } while (fn->fnKind == kFnBound && fn->nativeCtx && !(fn->props && ObjFindOwn(fn->props, "name", 4, meter)));
    JS_TRY_ASSIGN(JsValue name, GetMember(I, JsValue::Fn(target), "name", 4));
    // Only a String names it; anything else is the empty name, unconverted.
    const u32 nameLen = name.type == JsType::String ? name.as.str->len : 0u;
    const u64 total = levels * 6u + nameLen;
    if (total > 0xFFFFFFFEULL)
        return Err{ErrorCode::OutOfMemory};
    I.ChargeBulk(total / kBulkBytesPerItem); // a plain property read, no native call that charges its result
    char* buf = static_cast<char*>(I.arena.Alloc(total + 1u, 1));
    JsString* js = I.arena.New<JsString>();
    if (!buf || !js)
        return Err{ErrorCode::OutOfMemory};
    for (u64 i = 0; i < levels; ++i)
        memcpy(buf + i * 6u, "bound ", 6);
    if (nameLen != 0)
        memcpy(buf + levels * 6u, name.as.str->data, nameLen);
    js->data = buf;
    js->len = static_cast<u32>(total);
    return JsValue::Str(js);
}

// Statics of the native constructors that keep none in `props`. `id` is the
// function's NativeFn, for Symbol the well-known symbol.
struct CtorStatic
{
    u16 ctor;
    const char* name;
    u16 id;
};

static constexpr CtorStatic kCtorStatics[] = {
    {kArrCtor, "from", kExtArrFrom},         {kArrCtor, "of", kExtArrOf},
    {kArrCtor, "isArray", kArrIsArray},      {kDateCtor, "now", kDateNow},
    {kDateCtor, "parse", kDateParse},        {kDateCtor, "UTC", kDateUTC},
    {kSymbolCtor, "iterator", kSymIterator}, {kSymbolCtor, "toPrimitive", kSymToPrimitive},
};

// Compares names only, so a query needs no script memory. Null: no such static.
static const CtorStatic* FindCtorStatic(const JsFunction* fn, const char* key, u32 keyLen)
{
    for (const CtorStatic& st : kCtorStatics)
        if (st.ctor == fn->nativeId && NameEq(key, keyLen, st.name))
            return &st;
    return nullptr;
}

static JsValue NativeCtorStatic(Interp& I, const JsFunction* fn, const char* key, u32 keyLen)
{
    const CtorStatic* st = FindCtorStatic(fn, key, keyLen);
    if (!st)
        return JsValue::Undefined();
    if (st->ctor != kSymbolCtor)
        return NativeFnVal(I, st->id, st->name);
    JsSymbol* sym = st->id == kSymIterator ? I.symIterator : I.symToPrimitive;
    return sym ? JsValue::Sym(sym) : JsValue::Undefined();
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
        u32 sIdx = 0;
        if (ParseCanonicalIndex(key, keyLen, sIdx))
        {
            if (sIdx < JsStrUnitLen(obj.as.str))
                return JsStrSliceUnits(I, obj.as.str, sIdx, sIdx + 1u);
            return JsValue::Undefined();
        }
        if (NameEq(key, keyLen, "length"))
            return JsValue::Int(static_cast<i64>(JsStrUnitLen(obj.as.str)));
        if (NameEq(key, keyLen, "at"))
            return NativeFnVal(I, kExtStrAt, "at");
        if (NameEq(key, keyLen, "codePointAt"))
            return NativeFnVal(I, kExtStrCodePointAt, "codePointAt");
        if (NameEq(key, keyLen, "substr"))
            return NativeFnVal(I, kExtStrSubstr, "substr");
        if (NameEq(key, keyLen, "toString") || NameEq(key, keyLen, "valueOf"))
            return NativeFnVal(I, kObjValueOf, "valueOf");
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
    if (obj.type == JsType::Function && obj.as.fn)
    {
        JsFunction* fn = obj.as.fn;
        // Own properties first (prototype, class statics, ad-hoc props), then
        // the parent class's statics through the props [[Prototype]] chain.
        PropMeter meter(I);
        for (const JsObject* cur = fn->props; cur; cur = cur->proto)
        {
            const Prop* pr = ObjFindOwn(cur, key, keyLen, meter);
            if (!pr)
                continue;
            if (pr->attrs & kPropAccessor)
                return pr->getter ? CallFunction(I, pr->getter, nullptr, 0, obj)
                                  : Result<JsValue>{JsValue::Undefined()};
            return pr->value;
        }
        if (NameEq(key, keyLen, "prototype"))
        {
            JsObject* po = FunctionPrototypeObject(I, fn);
            return po ? JsValue::Obj(po) : JsValue::Undefined();
        }
        if (NameEq(key, keyLen, "name"))
        {
            if (fn->nativeId == 0 && fn->node)
                return MakeStrVal(I.arena, fn->node->str ? fn->node->str : "", fn->node->str ? fn->node->strLen : 0);
            if (fn->fnKind == kFnBound && fn->nativeCtx)
                return BoundFnName(I, fn);
            return MakeStrVal(I.arena, fn->name ? fn->name : "", fn->name ? StrLenU32(fn->name) : 0);
        }
        if (NameEq(key, keyLen, "length"))
        {
            if (fn->nativeId == 0 && fn->node)
                return JsValue::Int(fn->node->numI);
            if (fn->fnKind == kFnBound && fn->nativeCtx)
                return JsValue::Int(static_cast<const JsBoundFn*>(fn->nativeCtx)->length);
            return JsValue::Int(0);
        }
        if (NameEq(key, keyLen, "call"))
            return NativeFnVal(I, kFnCall, "call");
        if (NameEq(key, keyLen, "apply"))
            return NativeFnVal(I, kFnApply, "apply");
        if (NameEq(key, keyLen, "bind"))
            return NativeFnVal(I, kFnBind, "bind");
        if (NameEq(key, keyLen, "toString"))
            return NativeFnVal(I, kExtFnToString, "toString");
        if (NameEq(key, keyLen, "hasOwnProperty"))
            return NativeFnVal(I, kObjHasOwnProperty, "hasOwnProperty");
        if (NameEq(key, keyLen, "valueOf"))
            return NativeFnVal(I, kObjValueOf, "valueOf");
        if (NameEq(key, keyLen, "isPrototypeOf"))
            return NativeFnVal(I, kExtObjIsProtoOf, "isPrototypeOf");
        if (NameEq(key, keyLen, "propertyIsEnumerable"))
            return NativeFnVal(I, kExtObjPropIsEnum, "propertyIsEnumerable");
        return NativeCtorStatic(I, fn, key, keyLen);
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
            I.arena.Poison(); // DP-13: host hook may retain JsValues in C++ state
            const ArenaWorkGuard work(I);
            Result<JsValue> hr = o->hostGet(I, o, key, keyLen);
            if (!hr)
                return hr;
            if (hr.value().type != JsType::Undefined)
                return hr.value();
        }
        if (o->isArray)
        {
            u32 aIdx = 0;
            if (ParseCanonicalIndex(key, keyLen, aIdx))
                return aIdx < o->length ? o->elems[aIdx] : JsValue::Undefined();
            if (NameEq(key, keyLen, "length"))
                return JsValue::Int(static_cast<i64>(o->length));
        }
        if (o->isArray && !o->isArguments)
        {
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
            if (NameEq(key, keyLen, "sort"))
                return NativeFnVal(I, kExtArrSort, "sort");
            if (NameEq(key, keyLen, "splice"))
                return NativeFnVal(I, kExtArrSplice, "splice");
            if (NameEq(key, keyLen, "toString"))
                return NativeFnVal(I, kArrJoin, "toString");
            if (NameEq(key, keyLen, "valueOf"))
                return NativeFnVal(I, kObjValueOf, "valueOf");
            if (NameEq(key, keyLen, "values"))
                return NativeFnVal(I, kExtArrValues, "values");
            if (NameEq(key, keyLen, "keys"))
                return NativeFnVal(I, kExtArrKeys, "keys");
            if (NameEq(key, keyLen, "entries"))
                return NativeFnVal(I, kExtArrEntries, "entries");
        }
        // Own property, then walk the prototype chain iteratively. The
        // loop (never recursion) keeps the native frame flat. Accessor
        // properties run their getter with the ORIGINAL receiver as `this`.
        auto readProp = [&](const Prop* pr) -> Result<JsValue>
        {
            if (pr->attrs & kPropAccessor)
            {
                if (!pr->getter)
                    return JsValue::Undefined();
                return CallFunction(I, pr->getter, nullptr, 0, obj);
            }
            return pr->value;
        };
        PropMeter meter(I);
        // Arrays, dates and regexes have no prototype object of their own to hold
        // `constructor`; without this they would all claim to be `Object`.
        const char* ctorName = o->isArguments ? nullptr
                               : o->isArray   ? "Array"
                                              : (o->isDate ? "Date" : (o->regexp ? "RegExp" : nullptr));
        if (ctorName && NameEq(key, keyLen, "constructor") && !ObjFindOwn(o, key, keyLen, meter))
        {
            JsValue ctor = JsValue::Undefined();
            EnvGet(I.global, ctorName, StrLenU32(ctorName), ctor);
            return ctor;
        }
        for (const JsObject* cur = o; cur; cur = cur->proto)
        {
            if (const Prop* pr = ObjFindOwn(cur, key, keyLen, meter))
                return readProp(pr);
        }
        if (NameEq(key, keyLen, "__proto__"))
        {
            if (o->proto)
                return JsValue::Obj(o->proto);
            if (o->nullProto || o == I.objectProto || !I.objectProto)
                return JsValue::Null();
            return JsValue::Obj(I.objectProto);
        }
        // Host/namespace objects created via bare ObjNew(arena, false) have
        // proto == nullptr; inherit Object.prototype's toString/valueOf/hasOwnProperty
        // unless overridden by an own property above (Object.create(null)
        // objects set nullProto and get no such fallback).
        if (o != I.objectProto && o->proto == nullptr && !o->nullProto && I.objectProto != nullptr)
        {
            if (const Prop* pr = ObjFindOwn(I.objectProto, key, keyLen, meter))
                return readProp(pr);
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
// `i` receives how much of the text was read.
static bool ParseIntPrefix(const char* s, u32 len, int radix, i64& out, u32& i)
{
    i = 0;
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
// ParseNumberText on the trimmed prefix, after charging for it.
static bool ParseFloatPrefix(Interp& I, const char* s, u32 len, bool& isInt, i64& iv, Sf32& fv)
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
    I.ChargeBulk(i);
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
        if (args[i].type == JsType::String && args[i].as.str)
        {
            // A string prints at its full length (the console buffer is
            // the only bound), not clipped to the scratch buffer.
            I.ChargeBulk(args[i].as.str->len);
            I.console.Put(args[i].as.str->data, args[i].as.str->len);
            continue;
        }
        u32 n = ValueToChars(args[i], buf, static_cast<u32>(sizeof(buf)));
        I.console.Put(buf, n);
    }
    I.console.PutC('\n');
    return JsValue::Undefined();
}

// ----------------------- UTF-16 string views -----------------------
//
// String methods index by UTF-16 code unit (utf16.h maps units to WTF-8
// bytes). A slice boundary that splits a surrogate pair yields the lone
// half as a 3-byte WTF-8 sequence; ConcatStrings re-fuses adjacent halves.

// The single code unit `u` as a string (a lone surrogate stays 3 bytes).
static Result<JsValue> UnitString(Interp& I, u32 u)
{
    char buf[4];
    const u32 n = Wtf8Encode(u, buf);
    return MakeStrVal(I.arena, buf, n);
}

// A unit index into a non-ASCII string is found by walking: charge that walk,
// before it is made. One walk is the most a script gets on credit.
static void ChargeUnitSeek(Interp& I, const JsString* s, u32 unit)
{
    I.ChargeBulk(JsStrSeekUnits(s, unit));
}

// Unit index of the regular expression match at byte `b`, charged the same way.
static JsValue MatchIndex(Interp& I, const JsString* s, u32 b)
{
    I.ChargeBulk(JsStrSeekBytes(s, b));
    return JsValue::Int(static_cast<i64>(JsStrByteToUnit(s, b)));
}

// Substring by code-unit range [us, ue) (clamped by the caller).
Result<JsValue> JsStrSliceUnits(Interp& I, const JsString* s, u32 us, u32 ue)
{
    if (!s || us >= ue)
        return MakeStrVal(I.arena, "", 0);
    if (JsStrIsAscii(s))
        return MakeStrVal(I.arena, s->data + us, ue - us);
    // Head: a low surrogate when `us` splits a pair; tail: a high one. Each is
    // read right after its own seek, while that is where the string stands.
    bool midS = false;
    bool midE = false;
    char head[4];
    char tail[4];
    u32 headLen = 0;
    u32 tailLen = 0;
    ChargeUnitSeek(I, s, us);
    u32 coreS = JsStrUnitToByte(s, us, &midS);
    if (ue - us == 1u) // s[i]: no second walk
    {
        const u32 n = Wtf8SeqLen(s->data, s->len, coreS);
        return n == 4u ? UnitString(I, JsStrUnitAt(s, us)) : MakeStrVal(I.arena, s->data + coreS, n);
    }
    if (midS)
    {
        headLen = Wtf8Encode(JsStrUnitAt(s, us), head);
        coreS += 4u;
    }
    ChargeUnitSeek(I, s, ue);
    u32 coreE = JsStrUnitToByte(s, ue, &midE);
    if (midE)
        tailLen = Wtf8Encode(JsStrUnitAt(s, ue - 1u), tail);
    if (coreE < coreS)
        coreE = coreS;
    const u32 total = headLen + (coreE - coreS) + tailLen;
    char* buf = static_cast<char*>(I.arena.Alloc(static_cast<u64>(total) + 1u, 1));
    JsString* out = I.arena.New<JsString>();
    if (!buf || !out)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    for (u32 i = 0; i < headLen; ++i)
        buf[o++] = head[i];
    for (u32 i = coreS; i < coreE; ++i)
        buf[o++] = s->data[i];
    for (u32 i = 0; i < tailLen; ++i)
        buf[o++] = tail[i];
    out->data = buf;
    out->len = o;
    return JsValue::Str(out);
}

// Advance `cur` / `curUnit` forward to `targetUnit`, metering every 64 units
// against `I.Tick()`. Returns false on step-budget timeout.
static bool AdvanceCursorUnits(Interp& I, const JsString* s, Utf16Cursor& cur, u32& curUnit, u32 targetUnit, u32& work)
{
    while (curUnit < targetUnit)
    {
        if ((++work & 63u) == 0u && !I.Tick())
            return false;
        if (NextUtf16Unit(s, cur) < 0)
            break;
        ++curUnit;
    }
    return true;
}

// Position a streaming UTF-16 cursor at code-unit index `targetUnit` with
// `I.Tick()` metering. Returns false on step-budget timeout.
static bool SeekCursorToUnit(Interp& I, const JsString* s, u32 targetUnit, u32& work, Utf16Cursor& out)
{
    out = Utf16Cursor{0, 0};
    u32 curUnit = 0;
    return AdvanceCursorUnits(I, s, out, curUnit, targetUnit, work);
}

// Match `needle` against `s` starting at UTF-16 cursor `sc` (passed by value).
// Returns 1 on match, 0 on mismatch, -1 on step-budget timeout.
static int MatchUnitsAt(Interp& I, const JsString* s, Utf16Cursor sc, const JsString* needle, u32& work)
{
    Utf16Cursor nc{0, 0};
    for (;;)
    {
        const i32 nu = NextUtf16Unit(needle, nc);
        if (nu < 0)
            return 1;
        if ((++work & 63u) == 0u && !I.Tick())
            return -1;
        const i32 su = NextUtf16Unit(s, sc);
        if (su != nu)
            return 0;
    }
}

// Advance `cur`/`curUnit` strictly forward until `needle` (`nlen > 0`) matches
// at `curUnit` (returning 1 with `cur` positioned at the match start), no match
// remains (0), or stepBudget expires (-1). Shares `work` across calls so short
// matches cannot evade `I.Tick()` metering and never re-scans from byte 0.
static int FindUnitsFromCursor(Interp& I, const JsString* s, Utf16Cursor& cur, u32& curUnit, u32 slen,
                               const JsString* needle, u32 nlen, u32& work)
{
    if (nlen == 0u || nlen > slen)
        return 0;
    const u32 maxStart = slen - nlen;
    while (curUnit <= maxStart)
    {
        if ((++work & 63u) == 0u && !I.Tick())
            return -1;
        const int r = MatchUnitsAt(I, s, cur, needle, work);
        if (r != 0)
            return r;
        (void)NextUtf16Unit(s, cur);
        ++curUnit;
    }
    return 0;
}

// Materialize `[curUnit, endUnit)` directly from active cursor `cur` as a
// canonical WTF-8 JsString, advancing `cur`/`curUnit` to `endUnit` in O(len)
// time (never re-scanning from byte 0) with full `I.Tick()` metering.
static Result<JsValue> SliceFromCursor(Interp& I, const JsString* s, Utf16Cursor& cur, u32& curUnit, u32 endUnit,
                                       u32& work)
{
    if (curUnit >= endUnit)
        return MakeStrVal(I.arena, "", 0);
    Utf16Cursor scan = cur;
    u64 needBytes = 0;
    for (u32 u = curUnit; u < endUnit; ++u)
    {
        if ((++work & 63u) == 0u && !I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        const i32 cu = NextUtf16Unit(s, scan);
        if (cu < 0)
            break;
        const u32 c = static_cast<u32>(cu);
        needBytes += (c < 0x80u) ? 1u : ((c < 0x800u) ? 2u : 3u);
    }
    if (needBytes > 0xFFFFFFFFULL - 1u)
        return Err{ErrorCode::OutOfMemory};
    JsString* js = I.arena.New<JsString>();
    char* buf = static_cast<char*>(I.arena.Alloc(needBytes + 1u, 1));
    if (!js || !buf)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    while (curUnit < endUnit)
    {
        if ((++work & 63u) == 0u && !I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        const i32 cu = NextUtf16Unit(s, cur);
        if (cu < 0)
            break;
        ++curUnit;
        o += Wtf8Encode(static_cast<u32>(cu), buf + o);
    }
    const u32 canonLen = CanonicalizeWtf8Copy(buf, o, buf);
    buf[canonLen] = '\0';
    js->data = buf;
    js->len = canonLen;
    return JsValue::Str(js);
}

// Clamp a relative (possibly negative) unit index into [0, len].
static u32 ClampRel(i64 v, u32 len)
{
    if (v < 0)
        v += static_cast<i64>(len);
    if (v < 0)
        return 0;
    if (v > static_cast<i64>(len))
        return len;
    return static_cast<u32>(v);
}

static u32 ClampAbs(i64 v, u32 len)
{
    if (v < 0)
        return 0;
    if (v > static_cast<i64>(len))
        return len;
    return static_cast<u32>(v);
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
    const i64 len = static_cast<i64>(JsStrUnitLen(s));
    if (idx < 0)
        idx += len;
    if (idx < 0 || idx >= len)
        return JsValue::Undefined();
    ChargeUnitSeek(I, s, static_cast<u32>(idx));
    return UnitString(I, JsStrUnitAt(s, static_cast<u32>(idx)));
}

static Result<JsValue> StrCharAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    i64 idx = ToInt(ArgOr(args, argc, 0));
    if (!s || idx < 0 || idx >= static_cast<i64>(JsStrUnitLen(s)))
        return MakeStrVal(I.arena, "", 0);
    ChargeUnitSeek(I, s, static_cast<u32>(idx));
    return UnitString(I, JsStrUnitAt(s, static_cast<u32>(idx)));
}

// UTF-16 code-unit substring search. Pure-ASCII pairs take the direct byte
// fast path; non-ASCII strings stream UTF-16 code units through Utf16Cursor so
// lone surrogate halves inside canonical 4-byte astral sequences match at
// their exact UTF-16 unit index (BS53 / FL-web-dom-css-followups).
// Returns the matched UTF-16 unit index or -1.
static Result<i64> FindUnits(Interp& I, const JsString* s, const JsString* needle, u32 fromUnit, bool last,
                             u32 lastStartUnit)
{
    const u32 slen = JsStrUnitLen(s);
    const u32 nlen = JsStrUnitLen(needle);
    if (nlen > slen)
        return static_cast<i64>(-1);
    if (nlen == 0)
    {
        const u32 pos = !last ? fromUnit : lastStartUnit;
        return static_cast<i64>(pos <= slen ? pos : slen);
    }
    const u32 maxStart = slen - nlen;
    u32 work = 0;
    if (JsStrIsAscii(s) && JsStrIsAscii(needle))
    {
        auto matchAsciiAt = [&](u32 i) -> int
        {
            for (u32 j = 0; j < nlen; ++j)
            {
                if ((++work & 63u) == 0u && !I.Tick())
                    return -1;
                if (s->data[i + j] != needle->data[j])
                    return 0;
            }
            return 1;
        };
        if (!last)
        {
            for (u32 i = fromUnit; i <= maxStart; ++i)
            {
                const int r = matchAsciiAt(i);
                if (r < 0)
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                if (r)
                    return static_cast<i64>(i);
            }
            return static_cast<i64>(-1);
        }
        const u32 start = lastStartUnit < maxStart ? lastStartUnit : maxStart;
        for (i64 i = start; i >= 0; --i)
        {
            const int r = matchAsciiAt(static_cast<u32>(i));
            if (r < 0)
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            if (r)
                return i;
        }
        return static_cast<i64>(-1);
    }
    if (!last)
    {
        if (fromUnit > maxStart)
            return static_cast<i64>(-1);
        Utf16Cursor cur{0, 0};
        if (!SeekCursorToUnit(I, s, fromUnit, work, cur))
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        u32 curUnit = fromUnit;
        const int r = FindUnitsFromCursor(I, s, cur, curUnit, slen, needle, nlen, work);
        if (r < 0)
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        return r ? static_cast<i64>(curUnit) : static_cast<i64>(-1);
    }
    // Rightmost match in [0, start] via a single forward cursor sweep (avoids
    // O(n^2) backward WTF-8 re-seeking while visiting every candidate unit).
    const u32 start = lastStartUnit < maxStart ? lastStartUnit : maxStart;
    Utf16Cursor cur{0, 0};
    i64 best = -1;
    for (u32 u = 0; u <= start; ++u)
    {
        if ((++work & 63u) == 0u && !I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        const int r = MatchUnitsAt(I, s, cur, needle, work);
        if (r < 0)
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        if (r)
            best = static_cast<i64>(u);
        (void)NextUtf16Unit(s, cur);
    }
    return best;
}

static Result<JsValue> StrIndexOf(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String || !n.as.str)
        return JsValue::Int(-1);
    const JsString* needle = n.as.str;
    const u32 len = JsStrUnitLen(s);
    const u32 from = ClampAbs(argc >= 2 ? ToInt(args[1]) : 0, len);
    if (needle->len == 0)
        return JsValue::Int(static_cast<i64>(from));
    JS_TRY_ASSIGN(i64 u, FindUnits(I, s, needle, from, false, 0));
    return JsValue::Int(u);
}

static Result<JsValue> StrLastIndexOf(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String || !n.as.str)
        return JsValue::Int(-1);
    const JsString* needle = n.as.str;
    const u32 len = JsStrUnitLen(s);
    const u32 nlen = JsStrUnitLen(needle);
    if (nlen > len)
        return JsValue::Int(-1);
    // ECMA-262 String.prototype.lastIndexOf: undefined or NaN position -> +Infinity (len).
    i64 from = static_cast<i64>(len);
    if (argc >= 2 && args[1].type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsValue pn, ToNumber(I, args[1]));
        if (pn.as.num.isInt)
            from = pn.as.num.ival;
        else if (!Sf32IsNaN(pn.as.num.fval))
            from = ToInt(pn);
    }
    if (from > static_cast<i64>(len - nlen))
        from = static_cast<i64>(len - nlen);
    if (from < 0)
        from = 0;
    if (needle->len == 0)
        return JsValue::Int(from);
    JS_TRY_ASSIGN(i64 u, FindUnits(I, s, needle, 0, true, static_cast<u32>(from)));
    return JsValue::Int(u);
}

static Result<JsValue> StrSlice(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
    const u32 len = JsStrUnitLen(s);
    const u32 start = ClampRel(ToInt(ArgOr(args, argc, 0)), len);
    const u32 end = (argc >= 2 && args[1].type != JsType::Undefined) ? ClampRel(ToInt(args[1]), len) : len;
    return JsStrSliceUnits(I, s, start, end);
}

static Result<JsValue> StrSubstring(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
    const u32 len = JsStrUnitLen(s);
    u32 start = argc >= 1 ? ClampAbs(ToInt(args[0]), len) : 0;
    u32 end = (argc >= 2 && args[1].type != JsType::Undefined) ? ClampAbs(ToInt(args[1]), len) : len;
    if (start > end)
    {
        const u32 tmp = start;
        start = end;
        end = tmp;
    }
    return JsStrSliceUnits(I, s, start, end);
}

// String.prototype.substr(start, length) (Annex B).
static Result<JsValue> StrSubstr(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
    const u32 len = JsStrUnitLen(s);
    const u32 start = ClampRel(ToInt(ArgOr(args, argc, 0)), len);
    u32 count = len - start;
    if (argc >= 2 && args[1].type != JsType::Undefined)
        count = ClampAbs(ToInt(args[1]), len - start);
    return JsStrSliceUnits(I, s, start, start + count);
}

// Whether `text` starts with all of `pat` (both ASCII, and long enough).
static Result<JsValue> AsciiStartsWith(Interp& I, const char* text, const JsString* pat)
{
    u32 same = 0;
    while (same < pat->len && text[same] == pat->data[same])
        ++same;
    I.ChargeBulk(same);
    return JsValue::Bool(same == pat->len);
}

static Result<JsValue> StrStartsWith(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String || !n.as.str)
        return JsValue::Bool(false);
    const JsString* pat = n.as.str;
    const u32 slen = JsStrUnitLen(s);
    const u32 plen = JsStrUnitLen(pat);
    const u32 pos = ClampAbs(argc >= 2 ? ToInt(args[1]) : 0, slen);
    if (plen > slen - pos)
        return JsValue::Bool(false);
    if (plen == 0)
        return JsValue::Bool(true);
    if (JsStrIsAscii(s) && JsStrIsAscii(pat))
        return AsciiStartsWith(I, s->data + pos, pat);
    u32 work = 0;
    Utf16Cursor cur{0, 0};
    if (!SeekCursorToUnit(I, s, pos, work, cur))
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    const int r = MatchUnitsAt(I, s, cur, pat, work);
    if (r < 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    return JsValue::Bool(r != 0);
}

static Result<JsValue> StrEndsWith(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsValue n = ArgOr(args, argc, 0);
    if (!s || n.type != JsType::String || !n.as.str)
        return JsValue::Bool(false);
    const JsString* pat = n.as.str;
    const u32 slen = JsStrUnitLen(s);
    const u32 plen = JsStrUnitLen(pat);
    const u32 endU = (argc >= 2 && args[1].type != JsType::Undefined) ? ClampAbs(ToInt(args[1]), slen) : slen;
    if (plen > endU)
        return JsValue::Bool(false);
    if (plen == 0)
        return JsValue::Bool(true);
    const u32 startU = endU - plen;
    if (JsStrIsAscii(s) && JsStrIsAscii(pat))
        return AsciiStartsWith(I, s->data + startU, pat);
    u32 work = 0;
    Utf16Cursor cur{0, 0};
    if (!SeekCursorToUnit(I, s, startU, work, cur))
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    const int r = MatchUnitsAt(I, s, cur, pat, work);
    if (r < 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    return JsValue::Bool(r != 0);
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
    const u32 sUnits = JsStrUnitLen(s);
    if (negInf || targetLen <= static_cast<i64>(sUnits))
        return recv;
    if (targetLen > 256 * 1024)
        return ThrowRangeError(I, "Invalid string length", ErrorCode::InvalidArgument);
    const JsString* fill = nullptr;
    if (argc >= 2 && args[1].type != JsType::Undefined)
    {
        JS_TRY_ASSIGN(JsString * fs, ToJsStringResult(I, args[1]));
        fill = fs;
    }
    else
    {
        fill = MakeString(I.arena, " ", 1);
        if (!fill)
            return Err{ErrorCode::OutOfMemory};
    }
    const u32 fillUnits = JsStrUnitLen(fill);
    if (fillUnits == 0)
        return recv;
    const u32 padUnits = static_cast<u32>(targetLen) - sUnits;
    // Whole repetitions of `fill`, then a unit-exact partial copy.
    const u32 reps = padUnits / fillUnits;
    JS_TRY_ASSIGN(JsValue partV, JsStrSliceUnits(I, fill, 0, padUnits % fillUnits));
    const JsString* part = partV.as.str;
    const u64 padBytes = static_cast<u64>(reps) * fill->len + part->len;
    const u64 total = padBytes + s->len;
    if (total > 0x0FFFFFFFu)
        return ThrowRangeError(I, "Invalid string length", ErrorCode::InvalidArgument);
    char* buf = static_cast<char*>(I.arena.Alloc(total + 1u, 1));
    JsString* out = I.arena.New<JsString>();
    if (!buf || !out)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    auto putPad = [&]()
    {
        for (u32 r = 0; r < reps; ++r)
            for (u32 i = 0; i < fill->len; ++i)
                buf[o++] = fill->data[i];
        for (u32 i = 0; i < part->len; ++i)
            buf[o++] = part->data[i];
    };
    if (padStart)
        putPad();
    for (u32 i = 0; i < s->len; ++i)
        buf[o++] = s->data[i];
    if (!padStart)
        putPad();
    out->data = buf;
    out->len = o;
    return JsValue::Str(out);
}

// String.fromCharCode(...units): each argument is a UTF-16 code unit
// (ToUint16); an adjacent high+low surrogate pair fuses into one astral
// code point, a lone half stays a 3-byte WTF-8 sequence.
static Result<JsValue> StrFromCharCode(Interp& I, const JsValue* args, u32 argc)
{
    char* buf = static_cast<char*>(I.arena.Alloc(static_cast<u64>(argc) * 3u + 1u, 1));
    JsString* out = I.arena.New<JsString>();
    if (!buf || !out)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    for (u32 i = 0; i < argc; ++i)
    {
        u32 u = static_cast<u32>(ToInt(args[i]) & 0xFFFF);
        if (u >= 0xD800u && u <= 0xDBFFu && i + 1 < argc)
        {
            const u32 lo = static_cast<u32>(ToInt(args[i + 1]) & 0xFFFF);
            if (lo >= 0xDC00u && lo <= 0xDFFFu)
            {
                u = 0x10000u + ((u - 0xD800u) << 10) + (lo - 0xDC00u);
                ++i;
            }
        }
        o += Wtf8Encode(u, buf + o); // astral: 4 bytes for 2 args (<= 6)
    }
    out->data = buf;
    out->len = o;
    return JsValue::Str(out);
}

// String.fromCodePoint(...cps): RangeError for a non-integer or a value
// outside 0..0x10FFFF.
static Result<JsValue> StrFromCodePoint(Interp& I, const JsValue* args, u32 argc)
{
    char* buf = static_cast<char*>(I.arena.Alloc(static_cast<u64>(argc) * 4u + 1u, 1));
    JsString* out = I.arena.New<JsString>();
    if (!buf || !out)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    bool prevWasHigh = false;
    u32 prevHigh = 0;
    for (u32 i = 0; i < argc; ++i)
    {
        if (!TickArraySearch(I)) // each argument can be a long text
            return Err{ErrorCode::Timeout};
        JS_TRY_ASSIGN(JsValue nv, ToNumber(I, args[i]));
        if (!nv.as.num.isInt || nv.as.num.ival < 0 || nv.as.num.ival > 0x10FFFF)
            return ThrowRangeError(I, "Invalid code point", ErrorCode::InvalidArgument);
        const u32 cp = static_cast<u32>(nv.as.num.ival);
        // WTF-8 canonicalization: fuse an adjacent high + low surrogate pair
        // into the 4-byte astral sequence, matching StrFromCharCode / ConcatStrings.
        if (prevWasHigh && cp >= 0xDC00u && cp <= 0xDFFFu)
        {
            o -= 3u;
            const u32 astral = 0x10000u + ((prevHigh - 0xD800u) << 10) + (cp - 0xDC00u);
            o += Wtf8Encode(astral, buf + o);
            prevWasHigh = false;
        }
        else
        {
            o += Wtf8Encode(cp, buf + o);
            prevWasHigh = (cp >= 0xD800u && cp <= 0xDBFFu);
            prevHigh = cp;
        }
    }
    out->data = buf;
    out->len = o;
    return JsValue::Str(out);
}

// String.prototype.codePointAt(i): the code point starting at unit i (a
// high surrogate followed by a low one combines), else the unit itself.
static Result<JsValue> StrCodePointAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    const i64 idx = ToInt(ArgOr(args, argc, 0));
    const u32 len = JsStrUnitLen(s);
    if (!s || idx < 0 || idx >= static_cast<i64>(len))
        return JsValue::Undefined();
    ChargeUnitSeek(I, s, static_cast<u32>(idx));
    const u32 u = JsStrUnitAt(s, static_cast<u32>(idx));
    if (u >= 0xD800u && u <= 0xDBFFu && static_cast<u32>(idx) + 1u < len)
    {
        const u32 lo = JsStrUnitAt(s, static_cast<u32>(idx) + 1u);
        if (lo >= 0xDC00u && lo <= 0xDFFFu)
            return JsValue::Int(static_cast<i64>(0x10000u + ((u - 0xD800u) << 10) + (lo - 0xDC00u)));
    }
    return JsValue::Int(static_cast<i64>(u));
}

// Simple (1:1) case mapping for Latin-1, Latin Extended-A, Greek and
// Cyrillic. GAP: other scripts and multi-char expansions (other than
// U+00DF -> "SS") are left unchanged.
static u32 MapCase(u32 cp, bool upper)
{
    if (cp < 0x80u)
    {
        if (upper && cp >= 'a' && cp <= 'z')
            return cp - 32u;
        if (!upper && cp >= 'A' && cp <= 'Z')
            return cp + 32u;
        return cp;
    }
    if (upper)
    {
        if ((cp >= 0xE0u && cp <= 0xFEu && cp != 0xF7u))
            return cp - 0x20u;
        if (cp == 0xFFu)
            return 0x178u;
        if (cp == 0xB5u)
            return 0x39Cu;
        if (cp >= 0x100u && cp <= 0x17Fu)
        {
            if (cp == 0x131u)
                return 'I';
            if (cp == 0x17Fu)
                return 'S';
            const bool oddLower = (cp >= 0x139u && cp <= 0x148u) || (cp >= 0x179u && cp <= 0x17Eu);
            if (cp == 0x130u || cp == 0x138u || cp == 0x149u || cp == 0x178u)
                return cp;
            if (oddLower)
                return (cp & 1u) ? cp : cp - 1u;
            return (cp & 1u) ? cp - 1u : cp;
        }
        if (cp >= 0x3B1u && cp <= 0x3C9u)
            return cp == 0x3C2u ? 0x3A3u : cp - 0x20u;
        if (cp >= 0x3ACu && cp <= 0x3AFu)
            return cp == 0x3ACu ? 0x386u : cp - 0x25u;
        if (cp == 0x3CCu)
            return 0x38Cu;
        if (cp == 0x3CDu || cp == 0x3CEu)
            return cp - 0x3Fu;
        if (cp >= 0x430u && cp <= 0x44Fu)
            return cp - 0x20u;
        if (cp >= 0x450u && cp <= 0x45Fu)
            return cp - 0x50u;
        return cp;
    }
    if ((cp >= 0xC0u && cp <= 0xDEu && cp != 0xD7u))
        return cp + 0x20u;
    if (cp == 0x178u)
        return 0xFFu;
    if (cp >= 0x100u && cp <= 0x17Fu)
    {
        if (cp == 0x130u)
            return 'i';
        const bool oddLower = (cp >= 0x139u && cp <= 0x148u) || (cp >= 0x179u && cp <= 0x17Eu);
        if (cp == 0x131u || cp == 0x138u || cp == 0x149u || cp == 0x17Fu)
            return cp;
        if (oddLower)
            return (cp & 1u) ? cp + 1u : cp;
        return (cp & 1u) ? cp : cp + 1u;
    }
    if (cp >= 0x391u && cp <= 0x3A9u && cp != 0x3A2u)
        return cp + 0x20u;
    if (cp == 0x386u)
        return 0x3ACu;
    if (cp >= 0x388u && cp <= 0x38Au)
        return cp + 0x25u;
    if (cp == 0x38Cu)
        return 0x3CCu;
    if (cp == 0x38Eu || cp == 0x38Fu)
        return cp + 0x3Fu;
    if (cp >= 0x410u && cp <= 0x42Fu)
        return cp + 0x20u;
    if (cp >= 0x400u && cp <= 0x40Fu)
        return cp + 0x50u;
    return cp;
}

static Result<JsValue> StrCase(Interp& I, const JsValue& recv, bool upper)
{
    const JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
    // Worst case: every byte is U+00DF (2 bytes) -> "SS" (2 bytes); all
    // other mappings stay within the same UTF-8 length class or shrink
    // (U+0131 / U+017F -> ASCII), and U+00FF -> U+0178 stays 2 bytes.
    char* buf = static_cast<char*>(I.arena.Alloc(static_cast<u64>(s->len) + 1u, 1));
    JsString* out = I.arena.New<JsString>();
    if (!buf || !out)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    for (u32 i = 0; i < s->len;)
    {
        u32 cp = 0;
        const u32 n = Wtf8Decode(s->data, s->len, i, cp);
        if (n == 1 && cp >= 0x80u)
        {
            buf[o++] = s->data[i]; // ill-formed byte: copied through
            ++i;
            continue;
        }
        if (upper && cp == 0xDFu)
        {
            buf[o++] = 'S';
            buf[o++] = 'S';
        }
        else
        {
            char tmp[4];
            const u32 m = Wtf8Encode(MapCase(cp, upper), tmp);
            for (u32 k = 0; k < m; ++k)
                buf[o++] = tmp[k];
        }
        i += n;
    }
    out->data = buf;
    out->len = o;
    return JsValue::Str(out);
}

// Forward decls for the regex-aware delegations (definitions live in the
// RegExp-runtime section below). StrSplit / StrReplace dispatch to these
// when handed a regex argument.
static Result<JsValue> ReReplace(Interp& I, JsString* s, JsObject* reObj, const JsValue& repV, bool forceGlobal);
static Result<JsValue> ReSplit(Interp& I, const JsString* s, JsObject* reObj);

static Result<JsValue> StrSplit(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    JsObject* arr = ObjNew(I.arena, true);
    if (!arr)
        return Err{ErrorCode::OutOfMemory};
    if (!s)
        return JsValue::Obj(arr);
    I.ChargeBulk(s->len); // the parts add up to the text, however little is searched
    JsValue sep = ArgOr(args, argc, 0);
    // Regex separator: delegate to the regex splitter.
    if (sep.type == JsType::Object && sep.as.obj && sep.as.obj->regexp)
        return ReSplit(I, s, sep.as.obj);
    if (sep.type != JsType::String || !sep.as.str || sep.as.str->len == 0)
    {
        // split("") -> each char; split(undefined) -> whole string
        if (sep.type == JsType::String && sep.as.str && sep.as.str->len == 0)
        {
            // One pass over the text; every element is a new string, which is
            // worth a step.
            Utf16Cursor cur;
            for (i32 unit = NextUtf16Unit(s, cur); unit >= 0; unit = NextUtf16Unit(s, cur))
            {
                if (!I.Tick())
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                JS_TRY_ASSIGN(JsValue ch, UnitString(I, static_cast<u32>(unit)));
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
    if (JsStrIsAscii(s) && JsStrIsAscii(d))
    {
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
    const u32 slen = JsStrUnitLen(s);
    const u32 dlen = JsStrUnitLen(d);
    Utf16Cursor segCur{0, 0};
    Utf16Cursor searchCur{0, 0};
    u32 segUnit = 0;
    u32 searchUnit = 0;
    u32 work = 0;
    while (searchUnit <= slen)
    {
        const int found = FindUnitsFromCursor(I, s, searchCur, searchUnit, slen, d, dlen, work);
        if (found < 0)
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        if (found == 0)
            break;
        const u32 matchU = searchUnit;
        JS_TRY_ASSIGN(JsValue seg, SliceFromCursor(I, s, segCur, segUnit, matchU, work));
        if (!ArrPush(arr, I.arena, seg))
            return Err{ErrorCode::OutOfMemory};
        if (!AdvanceCursorUnits(I, s, searchCur, searchUnit, matchU + dlen, work))
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        segCur = searchCur;
        segUnit = searchUnit;
    }
    JS_TRY_ASSIGN(JsValue tail, SliceFromCursor(I, s, segCur, segUnit, slen, work));
    if (!ArrPush(arr, I.arena, tail))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(arr);
}

static Result<JsValue> StrCharCodeAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsString* s = recv.as.str;
    i64 idx = ToInt(ArgOr(args, argc, 0));
    if (!s || idx < 0 || idx >= static_cast<i64>(JsStrUnitLen(s)))
        return JsValue::Float(Sf32QNaN());
    ChargeUnitSeek(I, s, static_cast<u32>(idx));
    return JsValue::Int(static_cast<i64>(JsStrUnitAt(s, static_cast<u32>(idx))));
}

// String.prototype.replace / replaceAll. A regex pattern routes through
// ReReplace (which honors the `g` flag, `$&`/`$1` substitutions, and
// function replacers); a string pattern replaces either the FIRST
// occurrence (replace) or EVERY occurrence (replaceAll), supporting both
// string replacements and function replacers `fn(match, offset, string)`.
static Result<JsValue> StrReplaceImpl(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, bool all)
{
    JsString* s = recv.as.str;
    if (!s)
        return MakeStrVal(I.arena, "", 0);
    JsValue patV = ArgOr(args, argc, 0);
    JsValue repV = ArgOr(args, argc, 1);
    // Regex pattern: delegate to the regex replacer.
    if (patV.type == JsType::Object && patV.as.obj && patV.as.obj->regexp)
        return ReReplace(I, s, patV.as.obj, repV, all);
    if (patV.type != JsType::String || !patV.as.str)
        return recv;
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
        const u64 need = static_cast<u64>(outLen) + static_cast<u64>(n) + 1u;
        if (need > 0xFFFFFFFFULL)
            return false;
        if (need > static_cast<u64>(outCap))
        {
            u64 nc = outCap ? static_cast<u64>(outCap) * 2u : 64u;
            while (nc < need)
                nc *= 2u;
            if (nc > 0xFFFFFFFFULL)
                nc = need;
            char* nb = static_cast<char*>(I.arena.Alloc(nc, 1));
            if (!nb)
                return false;
            for (u32 i = 0; i < outLen; ++i)
                nb[i] = out[i];
            out = nb;
            outCap = static_cast<u32>(nc);
        }
        for (u32 i = 0; i < n; ++i)
            out[outLen + i] = src[i];
        outLen += n;
        return true;
    };

    auto finish = [&]() -> Result<JsValue>
    {
        I.ChargeBulk(outLen);
        return MakeStrVal(I.arena, out ? out : "", outLen);
    };

    const bool asciiPair = JsStrIsAscii(s) && JsStrIsAscii(pat);
    const u32 slen = JsStrUnitLen(s);
    const u32 plen = JsStrUnitLen(pat);
    u32 work = 0;
    bool matchedAny = false;

    auto emitReplacement = [&](const JsValue& matchStr, u32 matchOffset) -> Result<void>
    {
        if (fnRep)
        {
            JsValue cbArgs[3] = {
                matchStr,
                JsValue::Int(static_cast<i64>(matchOffset)),
                recv,
            };
            Result<JsValue> r = CallFunction(I, repV.as.fn, cbArgs, 3, JsValue::Undefined());
            if (!r)
                return Err{r.error()};
            JsValue rv = r.value();
            if (rv.type == JsType::String && rv.as.str)
            {
                I.ChargeBulk(rv.as.str->len);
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
            return {};
        }
        I.ChargeBulk(repStr->len);
        for (u32 i = 0; i < repStr->len; ++i)
        {
            char rc = repStr->data[i];
            if (rc == '$' && i + 1 < repStr->len)
            {
                char nx = repStr->data[i + 1];
                if (nx == '&')
                {
                    if (!append(pat->data, pat->len))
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
        return {};
    };

    if (asciiPair)
    {
        u32 pos = 0;
        while (pos <= s->len)
        {
            if (!I.Tick())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            u32 at = s->len + 1u;
            if (pat->len == 0u)
            {
                at = pos;
            }
            else if (pat->len <= s->len - pos)
            {
                const u32 maxStart = s->len - pat->len;
                for (u32 i = pos; i <= maxStart; ++i)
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
            JsValue matchStr = JsValue::Undefined();
            if (fnRep)
            {
                JS_TRY_ASSIGN(matchStr, MakeStrVal(I.arena, s->data + at, pat->len));
            }
            JS_TRY(emitReplacement(matchStr, at));
            if (!all)
            {
                pos = at + pat->len;
                break;
            }
            if (pat->len == 0u)
            {
                if (at < s->len)
                {
                    if (!append(s->data + at, 1))
                        return Err{ErrorCode::OutOfMemory};
                    pos = at + 1u;
                }
                else
                {
                    break;
                }
            }
            else
            {
                pos = at + pat->len;
            }
        }
        if (!matchedAny)
            return recv;
        if (pos < s->len && !append(s->data + pos, s->len - pos))
            return Err{ErrorCode::OutOfMemory};
        return finish();
    }

    // Streaming non-ASCII UTF-16 path: single strictly-forward pass via
    // emitCur/searchCur sharing `work` (O(N), zero from-byte-0 re-scans,
    // metered against `I.Tick()`).
    auto appendFromCursor = [&](Utf16Cursor& cur, u32& curUnit, u32 targetUnit) -> Result<void>
    {
        char enc[4];
        while (curUnit < targetUnit)
        {
            if ((++work & 63u) == 0u && !I.Tick())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            const i32 cu = NextUtf16Unit(s, cur);
            if (cu < 0)
                break;
            ++curUnit;
            const u32 nb = Wtf8Encode(static_cast<u32>(cu), enc);
            if (!append(enc, nb))
                return Err{ErrorCode::OutOfMemory};
        }
        return {};
    };

    Utf16Cursor emitCur{0, 0};
    Utf16Cursor searchCur{0, 0};
    u32 emitUnit = 0;
    u32 searchUnit = 0;
    while (emitUnit <= slen)
    {
        if (!I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        u32 atU = slen + 1u;
        if (plen == 0u)
        {
            atU = emitUnit;
        }
        else if (plen <= slen - searchUnit)
        {
            const int found = FindUnitsFromCursor(I, s, searchCur, searchUnit, slen, pat, plen, work);
            if (found < 0)
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            if (found != 0)
                atU = searchUnit;
        }
        if (atU > slen)
            break;
        matchedAny = true;
        JS_TRY(appendFromCursor(emitCur, emitUnit, atU));
        JsValue matchStr = JsValue::Undefined();
        if (fnRep)
        {
            JS_TRY_ASSIGN(matchStr, SliceFromCursor(I, s, emitCur, emitUnit, atU + plen, work));
        }
        else if (!AdvanceCursorUnits(I, s, emitCur, emitUnit, atU + plen, work))
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        JS_TRY(emitReplacement(matchStr, atU));
        if (!all)
            break;
        if (plen == 0u)
        {
            if (atU < slen)
            {
                JS_TRY(appendFromCursor(emitCur, emitUnit, atU + 1u));
            }
            else
            {
                break;
            }
        }
        searchCur = emitCur;
        searchUnit = emitUnit;
    }
    if (!matchedAny)
        return recv;
    if (emitUnit < slen)
        JS_TRY(appendFromCursor(emitCur, emitUnit, slen));
    return finish();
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
    I.ChargeBulk(s->len); // the white space skipped and the rest copied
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

// Nested-array bound for join (each level is one native frame).
static constexpr u32 kMaxJoinDepth = 32;

// Array.prototype.join core. Converts every element exactly once (ToString
// can run script via toString / Symbol.toPrimitive, so it must not be
// repeated), remembers the pieces, then builds the result at its exact
// length: no fixed cap, no silent truncation. undefined / null elements
// contribute the empty string. A nested array joins recursively with ",";
// an array already being joined further up (`visited[0..depth)`, a cyclic
// reference) contributes the empty string, as every browser does.
static Result<JsString*> ArrJoinImpl(Interp& I, JsObject* arr, const char* sep, u32 sepLen, const JsObject** visited,
                                     u32 depth)
{
    if (!I.Tick())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (depth >= kMaxJoinDepth || NativeStackLow())
    {
        Result<JsValue> re = ThrowRangeError(I, "Array nesting too deep to join", ErrorCode::Overflow);
        return Err{re.error()};
    }
    visited[depth] = arr;
    JsString* res = I.arena.New<JsString>();
    if (!res)
        return Err{ErrorCode::OutOfMemory};
    const u32 count = arr->length;
    if (count == 0)
    {
        res->data = "";
        res->len = 0;
        return res;
    }
    JsString** parts = I.arena.NewArray<JsString*>(count);
    if (!parts)
        return Err{ErrorCode::OutOfMemory};
    u64 total = 0;
    for (u32 i = 0; i < count; ++i)
    {
        if (i)
            total += sepLen;
        // A toString callback may have shrunk the array: holes read as empty.
        if (i >= arr->length)
            continue;
        const JsValue el = arr->elems[i];
        if (el.type == JsType::Undefined || el.type == JsType::Null)
            continue;
        if (el.type == JsType::Object && el.as.obj && el.as.obj->isArray && !el.as.obj->isArguments)
        {
            bool cyclic = false;
            for (u32 d = 0; d <= depth && !cyclic; ++d)
                cyclic = (visited[d] == el.as.obj);
            if (cyclic)
                continue;
            JS_TRY_ASSIGN(JsString * nested, ArrJoinImpl(I, el.as.obj, ",", 1, visited, depth + 1));
            parts[i] = nested;
        }
        else
        {
            JS_TRY_ASSIGN(JsString * piece, ToJsStringResult(I, el));
            parts[i] = piece;
        }
        if (parts[i])
            total += parts[i]->len;
    }
    if (total >= 0xFFFFFFFFull)
        return Err{ErrorCode::OutOfMemory};
    char* out = static_cast<char*>(I.arena.Alloc(total + 1, 1));
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    for (u32 i = 0; i < count; ++i)
    {
        if (i)
            for (u32 k = 0; k < sepLen; ++k)
                out[o++] = sep[k];
        if (parts[i])
            for (u32 k = 0; k < parts[i]->len; ++k)
                out[o++] = parts[i]->data[k];
    }
    o = CanonicalizeWtf8Copy(out, o, out);
    out[o] = '\0';
    res->data = out;
    res->len = o;
    return res;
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
    const JsObject* visited[kMaxJoinDepth];
    JS_TRY_ASSIGN(JsString * joined, ArrJoinImpl(I, arr, sep, sepLen, visited, 0));
    return JsValue::Str(joined);
}

// One element of a search through an array (or an argument list): false when the
// budget is gone, also when the element before used it up.
static bool TickArraySearch(Interp& I)
{
    if (I.ChargeBulk(1))
        return true;
    I.hasPendingThrow = false;
    return false;
}

static Result<JsValue> ArrIndexOf(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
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
    {
        if (!TickArraySearch(I))
            return Err{ErrorCode::Timeout};
        if (StrictEquals(I, arr->elems[i], target)) // a long string costs more: StrictEquals adds it
            return JsValue::Int(static_cast<i64>(i));
    }
    return JsValue::Int(-1);
}

static Result<JsValue> ArrIncludes(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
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
        if (!TickArraySearch(I))
            return Err{ErrorCode::Timeout};
        if (targetNaN && NumIsNaN(arr->elems[i]))
            return JsValue::Bool(true);
        if (StrictEquals(I, arr->elems[i], target))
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

// ECMA-262 IsArray: `arguments` uses array storage but is not an Array.
static bool IsArrayVal(const JsValue& v)
{
    return v.type == JsType::Object && v.as.obj && v.as.obj->isArray && !v.as.obj->isArguments;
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
        if (IsArrayVal(args[i]))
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

static Result<JsValue> ArrReverse(Interp& I, const JsValue& recv)
{
    JsObject* arr = recv.as.obj;
    I.ChargeBulk(arr->length);
    for (u32 i = 0; i < arr->length / 2; ++i)
    {
        u32 j = arr->length - 1 - i;
        JsValue tmp = arr->elems[i];
        arr->elems[i] = arr->elems[j];
        arr->elems[j] = tmp;
    }
    return recv;
}

static Result<JsValue> ArrShift(Interp& I, const JsValue& recv)
{
    JsObject* arr = recv.as.obj;
    if (arr->length == 0)
        return JsValue::Undefined();
    I.ChargeBulk(arr->length);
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
    I.ChargeBulk(static_cast<u64>(oldLen) + argc);
    for (u32 i = 0; i < argc; ++i)
        if (!ArrPush(arr, I.arena, JsValue::Undefined()))
            return Err{ErrorCode::OutOfMemory};
    for (u32 i = oldLen; i > 0; --i)
        arr->elems[i - 1 + argc] = arr->elems[i - 1];
    I.arena.NoteMutation(arr); // DP-13: stores the caller's values directly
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
        if (depth > 0 && IsArrayVal(elem))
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
        if (IsArrayVal(rv))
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

// ES2019+ Array.prototype.sort([comparefn]): stable in-place iterative
// bottom-up merge sort. `undefined` elements sort to the end without invoking
// `comparefn`. Without `comparefn`, defined elements are converted once via
// ToJsStringResult and ordered lexicographically by UTF-16 code units.
// With `comparefn`, each comparison runs inside CallFunction's arena scope so
// an allocating comparator reclaims its per-call temporaries cleanly.
static Result<JsValue> ArrSort(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    JsFunction* cmp = nullptr;
    if (argc >= 1 && args[0].type != JsType::Undefined)
    {
        if (!args[0].IsCallable())
            return ThrowTypeError(I, "The comparison function must be either a function or undefined");
        cmp = args[0].as.fn;
    }
    JsObject* arr = recv.as.obj;
    const u32 n = arr->length;
    if (n <= 1u)
        return recv;
    I.ChargeBulk(n); // counting, gathering and writing back; comparisons tick on their own

    u32 defCount = 0;
    for (u32 i = 0; i < n; ++i)
        if (arr->elems[i].type != JsType::Undefined)
            ++defCount;
    if (defCount == 0u)
        return recv;

    constexpr u32 kInlineSort = 32u;
    JsValue stackItems[kInlineSort];
    JsValue stackTmp[kInlineSort];
    JsString* stackKeys[kInlineSort];
    JsString* stackTmpKeys[kInlineSort];

    JsValue* src = stackItems;
    JsValue* dst = stackTmp;
    JsString** srcKeys = stackKeys;
    JsString** dstKeys = stackTmpKeys;
    if (defCount > kInlineSort)
    {
        src = I.arena.NewArray<JsValue>(defCount);
        dst = I.arena.NewArray<JsValue>(defCount);
        if (!src || !dst)
            return Err{ErrorCode::OutOfMemory};
        if (!cmp)
        {
            srcKeys = I.arena.NewArray<JsString*>(defCount);
            dstKeys = I.arena.NewArray<JsString*>(defCount);
            if (!srcKeys || !dstKeys)
                return Err{ErrorCode::OutOfMemory};
        }
    }

    u32 di = 0;
    for (u32 i = 0; i < n; ++i)
    {
        if (arr->elems[i].type != JsType::Undefined)
            src[di++] = arr->elems[i];
    }

    // GAP: default (comparator-less) sort pre-converts each defined element
    // once via ToJsStringResult (O(N) bounded-arena trade-off vs ECMA-262
    // CompareArrayElements converting on every comparison).
    if (!cmp && defCount > 1u)
    {
        for (u32 i = 0; i < defCount; ++i)
        {
            if ((i & 63u) == 0u && !I.Tick())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, src[i]));
            srcKeys[i] = ks;
        }
    }

    for (u32 width = 1u; width < defCount;)
    {
        u32 left = 0u;
        while (left < defCount)
        {
            const u32 mid = (defCount - left > width) ? (left + width) : defCount;
            const u32 right = (defCount - mid > width) ? (mid + width) : defCount;
            u32 i = left;
            u32 j = mid;
            u32 k = left;
            while (i < mid && j < right)
            {
                if (!I.Tick())
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                bool takeRight = false;
                if (cmp)
                {
                    // Wrap comparator + ToNumber in a comparison-level arena scope so
                    // comparators returning freshly allocated strings/objects (kept by
                    // CallFunction's ScopeEndKeeping) rewind cleanly once converted.
                    const u64 cmpMark = I.arena.Mark();
                    const u64 cmpSaved = I.arena.ScopeBegin();
                    JsValue cbArgs[2] = {src[i], src[j]};
                    Result<JsValue> cv = CallFunction(I, cmp, cbArgs, 2, JsValue::Undefined());
                    if (!cv)
                    {
                        I.arena.ScopeAbandon(cmpSaved);
                        return cv;
                    }
                    Result<JsValue> nv = ToNumber(I, cv.value());
                    if (!nv)
                    {
                        I.arena.ScopeAbandon(cmpSaved);
                        return nv;
                    }
                    I.arena.ScopeEnd(cmpMark, cmpSaved);
                    const JsValue& num = nv.value();
                    if (num.as.num.isInt)
                        takeRight = num.as.num.ival > 0;
                    else
                        takeRight = !Sf32IsNaN(num.as.num.fval) && !Sf32IsZero(num.as.num.fval) &&
                                    !Sf32IsNegative(num.as.num.fval);
                }
                else
                {
                    takeRight = CompareStringsCharged(I, srcKeys[i], srcKeys[j]) > 0;
                }
                if (takeRight)
                {
                    dst[k] = src[j];
                    if (!cmp)
                        dstKeys[k] = srcKeys[j];
                    ++j;
                }
                else
                {
                    dst[k] = src[i];
                    if (!cmp)
                        dstKeys[k] = srcKeys[i];
                    ++i;
                }
                ++k;
            }
            while (i < mid)
            {
                dst[k] = src[i];
                if (!cmp)
                    dstKeys[k] = srcKeys[i];
                ++i;
                ++k;
            }
            while (j < right)
            {
                dst[k] = src[j];
                if (!cmp)
                    dstKeys[k] = srcKeys[j];
                ++j;
                ++k;
            }
            left = right;
        }
        JsValue* tv = src;
        src = dst;
        dst = tv;
        if (!cmp)
        {
            JsString** tk = srcKeys;
            srcKeys = dstKeys;
            dstKeys = tk;
        }
        if (width >= defCount - width)
            break;
        width *= 2u;
    }

    if (arr->frozen)
        return ThrowTypeError(I, "Cannot modify a frozen array");
    for (u32 i = 0; i < defCount; ++i)
        if (!ArrSet(arr, I.arena, i, src[i]))
            return Err{ErrorCode::OutOfMemory};
    for (u32 i = defCount; i < n; ++i)
        if (!ArrSet(arr, I.arena, i, JsValue::Undefined()))
            return Err{ErrorCode::OutOfMemory};
    return recv;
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
            if (!ObjSetSym(out, I.arena, keyV.as.sym->id, valV, PropMeter(I)))
                return Err{ErrorCode::OutOfMemory};
        }
        else
        {
            JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, keyV));
            if (!ObjSet(out, I.arena, ks->data, ks->len, valV, PropMeter(I)))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    return JsValue::Obj(out);
}

static Result<JsValue> ObjIs(Interp& I, const JsValue* args, u32 argc)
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
    return JsValue::Bool(StrictEquals(I, a, b));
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

// Decimal text of a u32 into buf (no NUL); returns length.
static u32 U32Dec(u32 v, char* buf)
{
    char rev[12];
    u32 t = 0;
    do
    {
        rev[t++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    u32 n = 0;
    while (t)
        buf[n++] = rev[--t];
    return n;
}

static bool ArrHasKeyStr(const JsObject* arr, const char* k, u32 kl, PropWork* work)
{
    for (u32 i = 0; arr && i < arr->length; ++i)
    {
        const JsValue& e = arr->elems[i];
        if (e.type == JsType::String && e.as.str && e.as.str->len == kl)
        {
            bool eq = true;
            u32 j = 0;
            for (; j < kl && eq; ++j)
                eq = e.as.str->data[j] == k[j];
            work->keyBytes += j;
            if (eq)
                return true;
        }
    }
    return false;
}

// JSON.stringify: one pass into a growable arena buffer. toJSON hooks,
// replacer functions and getters may have side effects, so the result
// cannot be measured in a dry run first. Nesting is bounded by
// kMaxJsonDepth (RangeError past it), cycles throw TypeError.
static constexpr u32 kMaxJsonDepth = 32;
static constexpr u32 kMaxJsonOutput = 0x0FFFFFFFu; // 256 MiB hard cap

// Output sink. Grows by doubling in the arena (abandoned buffers stay in
// the bump arena until the realm is torn down: total waste < 1x the
// final size). `oom` latches on allocation failure / the hard cap.
struct JsonSink
{
    Arena* arena;
    char* out;
    u32 cap;
    u32 len;
    bool oom;

    bool Reserve(u64 extra)
    {
        if (oom)
            return false;
        const u64 need = static_cast<u64>(len) + extra;
        if (need <= cap)
            return true;
        if (need > kMaxJsonOutput)
        {
            oom = true;
            return false;
        }
        u64 nc = cap ? cap : 256u;
        while (nc < need)
            nc *= 2u;
        if (nc > static_cast<u64>(kMaxJsonOutput) + 1u)
            nc = static_cast<u64>(kMaxJsonOutput) + 1u;
        char* nb = static_cast<char*>(arena->Alloc(nc, 1));
        if (!nb)
        {
            oom = true;
            return false;
        }
        for (u32 i = 0; i < len; ++i)
            nb[i] = out[i];
        out = nb;
        cap = static_cast<u32>(nc);
        return true;
    }
    void Put(char c)
    {
        if (Reserve(1))
            out[len++] = c;
    }
    void PutN(const char* s, u32 n)
    {
        if (!Reserve(n))
            return;
        for (u32 i = 0; i < n; ++i)
            out[len++] = s[i];
    }
};

// Per-call stringify state. Stack-owned by JsonStringify; `stack` holds
// the objects currently being serialized (cycle detection).
struct JsonCtx
{
    Interp& I;
    JsonSink sink;
    JsFunction* replacerFn;    // replacer function, or null
    const JsObject* allowKeys; // replacer array as a list of key strings, or null
    char gap[10];
    u32 gapLen;
    const JsObject* stack[kMaxJsonDepth];
    u32 depth;
};

// A JSON string literal: quotes, backslashes and every control character
// below 0x20 are escaped (RFC 8259 section 7), and a lone surrogate
// (3-byte WTF-8 ED A0..BF xx) is written as a \uXXXX escape
// (well-formed JSON.stringify), so the output always parses.
static void JsonStrEscaped(const char* data, u32 len, JsonSink& sink)
{
    static const char kHex[] = "0123456789abcdef";
    sink.Put('"');
    for (u32 i = 0; data && i < len; ++i)
    {
        const char c = data[i];
        const unsigned char uc = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\')
        {
            sink.Put('\\');
            sink.Put(c);
        }
        else if (c == '\n')
            sink.PutN("\\n", 2);
        else if (c == '\r')
            sink.PutN("\\r", 2);
        else if (c == '\t')
            sink.PutN("\\t", 2);
        else if (c == '\b')
            sink.PutN("\\b", 2);
        else if (c == '\f')
            sink.PutN("\\f", 2);
        else if (uc < 0x20)
        {
            sink.PutN("\\u00", 4);
            sink.Put(kHex[uc >> 4]);
            sink.Put(kHex[uc & 0xF]);
        }
        else if (uc == 0xED && i + 2 < len && (static_cast<unsigned char>(data[i + 1]) & 0xE0u) == 0xA0u)
        {
            u32 cp = 0;
            Wtf8Decode(data, len, i, cp);
            sink.PutN("\\u", 2);
            sink.Put(kHex[(cp >> 12) & 0xF]);
            sink.Put(kHex[(cp >> 8) & 0xF]);
            sink.Put(kHex[(cp >> 4) & 0xF]);
            sink.Put(kHex[cp & 0xF]);
            i += 2;
        }
        else
            sink.Put(c);
    }
    sink.Put('"');
}

static void JsonNewline(JsonCtx& c, u32 level)
{
    if (!c.gapLen)
        return;
    c.sink.Put('\n');
    for (u32 d = 0; d < level; ++d)
        c.sink.PutN(c.gap, c.gapLen);
}

static Result<bool> JsonSerializeProp(JsonCtx& c, const JsValue& holder, JsString* key, JsValue v);

// Own enumerable string keys of `o` in insertion order (the snapshot the
// spec takes before serializing any member).
static Result<JsObject*> JsonOwnKeys(Interp& I, const JsObject* o)
{
    JsObject* keys = ObjNew(I.arena, true);
    if (!keys)
        return Err{ErrorCode::OutOfMemory};
    ChargeOwnSlots(I, o);
    char ibuf[12];
    for (u32 i = 0; o->isArray && i < o->length; ++i) // `arguments`
    {
        JsString* ks = MakeString(I.arena, ibuf, U32Dec(i, ibuf));
        if (!ks || !ArrPush(keys, I.arena, JsValue::Str(ks)))
            return Err{ErrorCode::OutOfMemory};
    }
    for (const PropChunk* ch = o->head; ch; ch = ch->next)
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            const Prop& pr = ch->slots[i];
            if (!pr.used || pr.symId != 0 || (pr.attrs & kPropNonEnum))
                continue;
            JsString* ks = MakeString(I.arena, pr.key, pr.keyLen);
            if (!ks || !ArrPush(keys, I.arena, JsValue::Str(ks)))
                return Err{ErrorCode::OutOfMemory};
        }
    return keys;
}

static Result<void> JsonSerializeObject(JsonCtx& c, const JsValue& v)
{
    Interp& I = c.I;
    JsObject* o = v.as.obj;
    for (u32 d = 0; d < c.depth; ++d)
        if (c.stack[d] == o)
        {
            Result<JsValue> te = ThrowTypeError(I, "Converting circular structure to JSON");
            return Err{te.error()};
        }
    if (NativeStackLow())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Overflow};
    }
    if (c.depth >= kMaxJsonDepth)
    {
        Result<JsValue> re = ThrowRangeError(I, "JSON.stringify nesting too deep", ErrorCode::Overflow);
        return Err{re.error()};
    }
    c.stack[c.depth++] = o;
    const u32 level = c.depth;
    char ibuf[12];
    if (IsArrayVal(v))
    {
        c.sink.Put('[');
        // Re-read the length each step: a toJSON / replacer may mutate it.
        for (u32 i = 0; i < o->length; ++i)
        {
            if (i)
                c.sink.Put(',');
            JsonNewline(c, level);
            JsString* ks = MakeString(I.arena, ibuf, U32Dec(i, ibuf));
            if (!ks)
                return Err{ErrorCode::OutOfMemory};
            JS_TRY_ASSIGN(bool wrote, JsonSerializeProp(c, v, ks, o->elems[i]));
            if (!wrote)
                c.sink.PutN("null", 4);
        }
        if (o->length)
            JsonNewline(c, level - 1);
        c.sink.Put(']');
    }
    else
    {
        const JsObject* keys = c.allowKeys;
        if (!keys)
        {
            JS_TRY_ASSIGN(keys, JsonOwnKeys(I, o));
        }
        c.sink.Put('{');
        bool any = false;
        for (u32 k = 0; k < keys->length; ++k)
        {
            JsString* ks = keys->elems[k].as.str;
            JS_TRY_ASSIGN(JsValue member, GetMember(I, v, ks->data, ks->len));
            const u32 mark = c.sink.len;
            if (any)
                c.sink.Put(',');
            JsonNewline(c, level);
            JsonStrEscaped(ks->data, ks->len, c.sink);
            c.sink.Put(':');
            if (c.gapLen)
                c.sink.Put(' ');
            JS_TRY_ASSIGN(bool wrote, JsonSerializeProp(c, v, ks, member));
            if (wrote)
                any = true;
            else if (!c.sink.oom)
                c.sink.len = mark; // omitted member: roll the separator/key back
        }
        if (any)
            JsonNewline(c, level - 1);
        c.sink.Put('}');
    }
    --c.depth;
    if (c.sink.oom)
        return Err{ErrorCode::OutOfMemory};
    return {};
}

// SerializeJSONProperty: writes `v` (after toJSON / replacer) and returns
// true, or returns false for a value JSON omits (undefined / function /
// symbol), writing nothing.
static Result<bool> JsonSerializeProp(JsonCtx& c, const JsValue& holder, JsString* key, JsValue v)
{
    Interp& I = c.I;
    if (!I.Tick())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (v.type == JsType::Object && v.as.obj)
    {
        JS_TRY_ASSIGN(JsValue tj, GetMember(I, v, "toJSON", 6));
        if (tj.IsCallable())
        {
            JsValue a[1] = {JsValue::Str(key)};
            JS_TRY_ASSIGN(v, CallFunction(I, tj.as.fn, a, 1, v));
        }
    }
    if (c.replacerFn)
    {
        JsValue a[2] = {JsValue::Str(key), v};
        JS_TRY_ASSIGN(v, CallFunction(I, c.replacerFn, a, 2, holder));
    }
    switch (v.type)
    {
    case JsType::Null:
        c.sink.PutN("null", 4);
        return true;
    case JsType::Number:
        // JSON has no NaN / Infinity literals: both serialize as null.
        if (!v.as.num.isInt && (Sf32IsNaN(v.as.num.fval) || Sf32IsInf(v.as.num.fval)))
        {
            c.sink.PutN("null", 4);
            return true;
        }
        [[fallthrough]];
    case JsType::Boolean:
    {
        char tmp[64];
        const u32 n = ValueToChars(v, tmp, static_cast<u32>(sizeof(tmp)));
        c.sink.PutN(tmp, n);
        return true;
    }
    case JsType::String:
        JsonStrEscaped(v.as.str ? v.as.str->data : nullptr, v.as.str ? v.as.str->len : 0, c.sink);
        return true;
    case JsType::Object:
        if (!v.as.obj)
        {
            c.sink.PutN("null", 4);
            return true;
        }
        JS_TRY(JsonSerializeObject(c, v));
        return true;
    default:
        // undefined / function / symbol: omitted (null inside arrays).
        return false;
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
// walks the input; `ok` clears on any failure and the oom / deep /
// stackLow flags tell JsonParse which error to raise (SyntaxError when
// none is set).
static constexpr u32 kMaxJsonParseDepth = 64;

struct JsonReader
{
    Interp& I;
    const char* s;
    u32 n;
    u32 pos;
    u32 depth;
    bool ok;
    bool oom;      // allocation failure (uncatchable OutOfMemory)
    bool deep;     // nesting past kMaxJsonParseDepth (RangeError)
    bool stackLow; // native stack guard tripped (uncatchable Overflow)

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
    // Size the buffer to THIS string's source span (up to its closing
    // unescaped quote), not to the rest of the document: sizing by the
    // remaining input made a document with many strings cost O(n^2) arena
    // and fail (as "malformed") at a few KiB.
    u32 spanEnd = r.pos;
    while (spanEnd < r.n && r.s[spanEnd] != '"')
    {
        if (r.s[spanEnd] == '\\' && spanEnd + 1 < r.n)
            ++spanEnd;
        ++spanEnd;
    }
    const u32 maxLen = spanEnd - r.pos;
    char* buf = static_cast<char*>(r.I.arena.Alloc(static_cast<u64>(maxLen) + 1, 1));
    if (!buf)
    {
        r.oom = true;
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
            JsString* js = r.I.arena.New<JsString>(); // adopt buf: no second copy
            if (!js)
            {
                r.oom = true;
                r.ok = false;
                return JsValue::Undefined();
            }
            js->data = buf;
            js->len = out;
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
                // (3-byte WTF-8): a lone UTF-16 code unit, exactly what
                // the spec's JSON.parse produces.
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
        r.deep = r.depth >= kMaxJsonParseDepth;
        r.stackLow = !r.deep;
        r.ok = false;
        return JsValue::Undefined();
    }
    ++r.depth;
    r.Adv(); // '['
    JsObject* arr = ObjNew(r.I.arena, true);
    if (!arr)
    {
        --r.depth;
        r.oom = true;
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
            r.oom = true;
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
        r.deep = r.depth >= kMaxJsonParseDepth;
        r.stackLow = !r.deep;
        r.ok = false;
        return JsValue::Undefined();
    }
    ++r.depth;
    r.Adv(); // '{'
    JsObject* obj = NewPlainObject(r.I);
    if (!obj)
    {
        --r.depth;
        r.oom = true;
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
        if (!ObjSet(obj, r.I.arena, key.as.str->data, key.as.str->len, val, PropMeter(r.I)))
        {
            --r.depth;
            r.oom = true;
            r.ok = false;
            return JsValue::Undefined();
        }
        // Each new key is compared with every earlier one, so a single parse
        // can cost more than the budget: stop here, JsonParse reports it.
        if (r.I.stepBudget == 0)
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

// InternalizeJSONProperty (the reviver walk). Recursion depth is bounded
// by the parsed nesting (kMaxJsonParseDepth) plus whatever the reviver
// grafts in, so it carries its own cap and a native-stack check.
static Result<JsValue> JsonInternalize(Interp& I, JsFunction* reviver, const JsValue& holder, JsString* key, u32 depth)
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
    if (depth > 2u * kMaxJsonParseDepth)
        return ThrowRangeError(I, "JSON.parse reviver nesting too deep", ErrorCode::Overflow);
    JS_TRY_ASSIGN(JsValue val, GetMember(I, holder, key->data, key->len));
    if (val.type == JsType::Object && val.as.obj)
    {
        JsObject* o = val.as.obj;
        char ibuf[12];
        if (o->isArray)
        {
            for (u32 i = 0; i < o->length; ++i)
            {
                JsString* ks = MakeString(I.arena, ibuf, U32Dec(i, ibuf));
                if (!ks)
                    return Err{ErrorCode::OutOfMemory};
                JS_TRY_ASSIGN(JsValue nv, JsonInternalize(I, reviver, val, ks, depth + 1));
                // Dense arrays have no holes: a dropped element reads undefined.
                if (i < o->length && !ArrSet(o, I.arena, i, nv))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        else
        {
            JS_TRY_ASSIGN(JsObject * keys, JsonOwnKeys(I, o));
            for (u32 k = 0; k < keys->length; ++k)
            {
                JsString* ks = keys->elems[k].as.str;
                JS_TRY_ASSIGN(JsValue nv, JsonInternalize(I, reviver, val, ks, depth + 1));
                if (nv.type == JsType::Undefined)
                    ObjDeleteOwn(o, ks->data, ks->len, PropMeter(I));
                else if (!ObjSet(o, I.arena, ks->data, ks->len, nv, PropMeter(I)))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
    }
    JsValue a[2] = {JsValue::Str(key), val};
    return CallFunction(I, reviver, a, 2, holder);
}

// JSON.parse(text[, reviver]). Malformed input throws a catchable
// SyntaxError naming the byte offset; nesting past kMaxJsonParseDepth
// throws RangeError; allocation failure is the uncatchable OutOfMemory.
// A 𐀀-style surrogate pair is combined into its astral code
// point (4-byte UTF-8); a lone surrogate half is kept as 3-byte WTF-8,
// i.e. a lone UTF-16 code unit in the engine's string model.
static Result<JsValue> JsonParse(Interp& I, const JsValue* args, u32 argc)
{
    JS_TRY_ASSIGN(JsString * text, ToJsStringResult(I, ArgOr(args, argc, 0)));
    I.ChargeBulk(text->len);
    JsonReader r{I, text->data, text->len, 0, 0, true, false, false, false};
    JsValue result = JsonReadValue(r);
    if (r.ok)
    {
        r.SkipWs();
        if (r.pos != r.n) // trailing garbage after the value
            r.ok = false;
    }
    if (!r.ok)
    {
        if (r.oom)
            return Err{ErrorCode::OutOfMemory};
        if (I.stepBudget == 0)
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        if (r.stackLow)
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Overflow};
        }
        if (r.deep)
            return ThrowRangeError(I, "JSON.parse nesting too deep", ErrorCode::Overflow);
        char msg[80];
        const char* pre =
            (r.pos >= r.n) ? "Unexpected end of JSON input at position " : "Unexpected token in JSON at position ";
        u32 m = 0;
        for (; pre[m]; ++m)
            msg[m] = pre[m];
        m += U32Dec(r.pos, msg + m);
        msg[m] = '\0';
        return ThrowError(I, "SyntaxError", msg);
    }
    const JsValue reviver = ArgOr(args, argc, 1);
    if (!reviver.IsCallable())
        return result;
    JsObject* root = NewPlainObject(I);
    JsString* emptyKey = MakeString(I.arena, "", 0);
    if (!root || !emptyKey || !ObjSet(root, I.arena, "", 0, result))
        return Err{ErrorCode::OutOfMemory};
    return JsonInternalize(I, reviver.as.fn, JsValue::Obj(root), emptyKey, 0);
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

// The `groups` object of a match: { name: capture } (null prototype) for
// a pattern with named groups, else undefined. `caps` holds the already
// materialized captures (index g = group g).
static Result<JsValue> ReBuildGroups(Interp& I, const ReProgram* prog, const JsObject* caps)
{
    if (!prog->groupNames)
        return JsValue::Undefined();
    JsObject* g = ObjNew(I.arena, false);
    if (!g)
        return Err{ErrorCode::OutOfMemory};
    g->nullProto = true;
    for (u32 gi = 1; gi < prog->groupCount && gi < kReMaxGroups; ++gi)
    {
        if (!prog->groupNames[gi])
            continue;
        const JsValue v = gi < caps->length ? caps->elems[gi] : JsValue::Undefined();
        if (!ObjSet(g, I.arena, prog->groupNames[gi], prog->groupNameLens[gi], v, PropMeter(I)))
            return Err{ErrorCode::OutOfMemory};
    }
    return JsValue::Obj(g);
}

// Build the exec() result array: [whole, group1, group2, ...] plus
// `index` (UTF-16 units) and `groups` properties. Unmatched groups become
// undefined.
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
    ObjSet(arr, I.arena, "index", 5, MatchIndex(I, s, m.start));
    JS_TRY_ASSIGN(JsValue groups, ReBuildGroups(I, prog, arr));
    if (!ObjSet(arr, I.arena, "groups", 6, groups))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(arr);
}

// String.prototype.replace / replaceAll with a regex pattern. Supports
// `$&` (whole match), `$$` (literal '$'), and `$1`..`$9` (captures) in a
// string replacement, or a callable function replacer
// `fn(match, p1..pn, offset, string)`. A `g` flag (or `forceGlobal` from
// replaceAll) replaces every non-overlapping match, else only the first.
// A function replacer gets `s` itself, and so does the caller when nothing
// matches: strings do not change, so neither needs a copy.
static Result<JsValue> ReReplace(Interp& I, JsString* s, JsObject* reObj, const JsValue& repV, bool forceGlobal)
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
            return JsValue::Str(s);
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
            JsValue cbArgs[kReMaxGroups + 3];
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
            cbArgs[cbArgc++] = MatchIndex(I, s, m.start);
            cbArgs[cbArgc++] = JsValue::Str(s);
            if (prog->groupNames)
            {
                JS_TRY_ASSIGN(JsValue mArr, ReBuildMatchArray(I, s, prog, m));
                JS_TRY_ASSIGN(JsValue groups, GetMember(I, mArr, "groups", 6));
                cbArgs[cbArgc++] = groups;
            }
            Result<JsValue> r = CallFunction(I, repV.as.fn, cbArgs, cbArgc, JsValue::Undefined());
            if (!r)
                return r;
            JsValue rv = r.value();
            if (rv.type == JsType::String && rv.as.str)
            {
                I.ChargeBulk(rv.as.str->len);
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
            I.ChargeBulk(rep->len); // also when it adds nothing to the result
            bool unclosed = false;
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
                    if (nx == '<' && prog->groupNames && !unclosed)
                    {
                        // $<name>: the named capture (empty when unmatched
                        // or unknown); an unterminated `$<` is literal.
                        u32 close = i + 2;
                        while (close < rep->len && rep->data[close] != '>')
                            ++close;
                        if (close < rep->len)
                        {
                            const char* nm = rep->data + i + 2;
                            const u32 nl = close - (i + 2);
                            for (u32 gi = 1; gi < prog->groupCount && gi < kReMaxGroups; ++gi)
                            {
                                if (!prog->groupNames[gi] || prog->groupNameLens[gi] != nl)
                                    continue;
                                bool eq = true;
                                for (u32 j = 0; j < nl && eq; ++j)
                                    eq = prog->groupNames[gi][j] == nm[j];
                                if (!eq)
                                    continue;
                                u32 a = m.caps[2 * gi], b = m.caps[2 * gi + 1];
                                if (a != kReNoCap && b != kReNoCap && b >= a)
                                    if (!append(s->data + a, b - a))
                                        return Err{ErrorCode::OutOfMemory};
                                break;
                            }
                            i = close;
                            continue;
                        }
                        unclosed = true; // no `>` left for a later `$<` either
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
    if (!any)
        return JsValue::Str(s);
    // tail
    if (copyFrom < s->len)
        if (!append(s->data + copyFrom, s->len - copyFrom))
            return Err{ErrorCode::OutOfMemory};
    I.ChargeBulk(outLen);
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
            I.ChargeBulk(a0.as.str->len);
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

// Build JsonCtx::allowKeys from a replacer array: string and number
// entries become keys (first occurrence wins), everything else is skipped.
static Result<JsObject*> JsonAllowList(Interp& I, const JsObject* arr)
{
    JsObject* keys = ObjNew(I.arena, true);
    if (!keys)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < arr->length; ++i)
    {
        const JsValue& e = arr->elems[i];
        if (e.type != JsType::String && e.type != JsType::Number)
            continue;
        JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, e));
        if (!I.ChargeBulk(keys->length))
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        if (ArrHasKeyStr(keys, ks->data, ks->len, PropMeter(I)))
            continue;
        if (!ArrPush(keys, I.arena, JsValue::Str(ks)))
            return Err{ErrorCode::OutOfMemory};
    }
    return keys;
}

static Result<JsValue> JsonStringify(Interp& I, const JsValue* args, u32 argc)
{
    JsonCtx c{I, JsonSink{&I.arena, nullptr, 0, 0, false}, nullptr, nullptr, {}, 0, {}, 0};
    const JsValue replacer = ArgOr(args, argc, 1);
    if (replacer.IsCallable())
        c.replacerFn = replacer.as.fn;
    else if (IsArrayVal(replacer))
    {
        JS_TRY_ASSIGN(JsObject * keys, JsonAllowList(I, replacer.as.obj));
        c.allowKeys = keys;
    }
    const JsValue space = ArgOr(args, argc, 2);
    if (space.type == JsType::Number)
    {
        i64 n = ToInt(space);
        n = n < 0 ? 0 : (n > 10 ? 10 : n);
        for (i64 i = 0; i < n; ++i)
            c.gap[c.gapLen++] = ' ';
    }
    else if (space.type == JsType::String && space.as.str)
    {
        // First 10 code units; never split a multi-byte sequence.
        const JsString* sp = space.as.str;
        u32 units = 0;
        for (u32 i = 0; i < sp->len && units < 10;)
        {
            const u32 n = Wtf8SeqLen(sp->data, sp->len, i);
            const u32 w = (n == 4) ? 2u : 1u;
            if (units + w > 10 || c.gapLen + n > sizeof(c.gap))
                break;
            for (u32 k = 0; k < n; ++k)
                c.gap[c.gapLen++] = sp->data[i + k];
            units += w;
            i += n;
        }
    }
    JsObject* wrapper = NewPlainObject(I);
    JsString* emptyKey = MakeString(I.arena, "", 0);
    const JsValue value = ArgOr(args, argc, 0);
    if (!wrapper || !emptyKey || !ObjSet(wrapper, I.arena, "", 0, value))
        return Err{ErrorCode::OutOfMemory};
    JS_TRY_ASSIGN(bool wrote, JsonSerializeProp(c, JsValue::Obj(wrapper), emptyKey, value));
    if (c.sink.oom)
        return Err{ErrorCode::OutOfMemory};
    if (!wrote)
        return JsValue::Undefined();
    if (!c.sink.Reserve(1)) // room for the NUL terminator
        return Err{ErrorCode::OutOfMemory};
    c.sink.out[c.sink.len] = '\0';
    JsString* res = I.arena.New<JsString>();
    if (!res)
        return Err{ErrorCode::OutOfMemory};
    res->data = c.sink.out ? c.sink.out : "";
    res->len = c.sink.len;
    return JsValue::Str(res);
}

// ----------------------- ES2015+ object model helpers -----------------------

JsObject* FunctionProps(Interp& I, JsFunction* fn)
{
    if (!fn)
        return nullptr;
    if (!fn->props)
    {
        I.arena.NoteMutation(fn); // DP-13: stored pointer into a possibly older function
        fn->props = ObjNew(I.arena, false);
        if (fn->props)
            fn->props->nullProto = true;
    }
    return fn->props;
}

JsObject* FunctionPrototypeObject(Interp& I, JsFunction* fn)
{
    if (!fn)
        return nullptr;
    if (fn->nativeId == kExtPromiseCtor)
        return I.promiseProto;
    if (fn->nativeId == kExtObjectCtor)
        return I.objectProto;
    if (fn->nativeId == kErrorCtor || fn->nativeId == kTypeErrorCtor || fn->nativeId == kRangeErrorCtor ||
        fn->nativeId == kExtSyntaxErrorCtor || fn->nativeId == kExtUriErrorCtor)
        return I.errorProto;
    if (fn->nativeId != 0 || !fn->node || fn->node->kind == Ast::Arrow || fn->fnKind == kFnMethod)
        return nullptr;
    JsObject* props = FunctionProps(I, fn);
    if (!props)
        return nullptr;
    if (const Prop* pr = ObjFindOwn(props, "prototype", 9))
        return (pr->value.type == JsType::Object) ? pr->value.as.obj : nullptr;
    JsObject* proto = NewPlainObject(I);
    if (!proto || !ObjDefine(proto, I.arena, "constructor", 11, JsValue::Fn(fn), kPropNonEnum) ||
        !ObjDefine(props, I.arena, "prototype", 9, JsValue::Obj(proto), kPropNonEnum))
        return nullptr;
    return proto;
}

// The object whose own properties back `v` (plain object / array / a
// function's props), or null for primitives.
static JsObject* PropsOf(Interp& I, const JsValue& v)
{
    if (v.type == JsType::Object)
        return v.as.obj;
    if (v.type == JsType::Function)
        return FunctionProps(I, v.as.fn);
    return nullptr;
}

// Read an own property slot honouring accessors (receiver = `recv`).
static Result<JsValue> ReadSlot(Interp& I, const Prop& pr, const JsValue& recv)
{
    if (pr.attrs & kPropAccessor)
    {
        if (!pr.getter)
            return JsValue::Undefined();
        return CallFunction(I, pr.getter, nullptr, 0, recv);
    }
    return pr.value;
}

// The engine's own slots never surface to scripts through reflection. They are
// marked, not recognised by their key: any key can belong to a page ('%20').
// Loops that skip kPropNonEnum need no extra test, an internal slot has both.
static bool IsInternalProp(const Prop& pr)
{
    return (pr.attrs & kPropInternal) != 0;
}

// Own-property test behind Object.hasOwn and hasOwnProperty.
static Result<JsValue> HasOwn(Interp& I, const JsValue& target, const JsValue& keyArg)
{
    if (target.type == JsType::Null || target.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot convert undefined or null to object");
    JsFunction* fn = target.type == JsType::Function ? target.as.fn : nullptr;
    const JsObject* o = target.type == JsType::Object ? target.as.obj : (fn ? fn->props : nullptr);
    if (keyArg.type == JsType::Symbol && keyArg.as.sym)
        return JsValue::Bool(ObjHasSym(o, keyArg.as.sym->id, PropMeter(I)));
    JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, keyArg));
    const Prop* pr = o ? ObjFindOwn(o, ks->data, ks->len, PropMeter(I)) : nullptr;
    if (pr && !IsInternalProp(*pr))
        return JsValue::Bool(true);
    if (fn)
    {
        // These are own properties too, but not stored in `props`.
        if (NameEq(ks->data, ks->len, "name") || NameEq(ks->data, ks->len, "length"))
            return JsValue::Bool(true);
        if (NameEq(ks->data, ks->len, "prototype"))
            return JsValue::Bool(FunctionPrototypeObject(I, fn) != nullptr);
        return JsValue::Bool(FindCtorStatic(fn, ks->data, ks->len) != nullptr);
    }
    // Strings, arrays and `arguments` have indices and a length.
    u32 len = 0;
    if (target.type == JsType::String && target.as.str)
        len = JsStrUnitLen(target.as.str);
    else if (o && o->isArray)
        len = o->length;
    else
        return JsValue::Bool(false);
    u32 idx = 0;
    return JsValue::Bool(NameEq(ks->data, ks->len, "length") ||
                         (ParseCanonicalIndex(ks->data, ks->len, idx) && idx < len));
}

static bool ArrHasSym(const JsObject* arr, u32 symId)
{
    for (u32 i = 0; arr && i < arr->length; ++i)
        if (arr->elems[i].type == JsType::Symbol && arr->elems[i].as.sym && arr->elems[i].as.sym->id == symId)
            return true;
    return false;
}

// A one-code-point string slice starting at byte `i` of `s`.
static Result<JsValue> CodePointStringAt(Interp& I, const JsString* s, u32 i, u32& advance)
{
    advance = Wtf8SeqLen(s->data, s->len, i);
    return MakeStrVal(I.arena, s->data + i, advance);
}

Result<void> IterOpen(Interp& I, const JsValue& v, IterCursor& c)
{
    c = IterCursor{};
    if (v.type == JsType::Object && v.as.obj && v.as.obj->isArray && !ObjFindOwnSym(v.as.obj, kSymIterator))
    {
        c.kind = kIterArray;
        c.src = v;
        return {};
    }
    if (v.type == JsType::String)
    {
        c.kind = kIterString;
        c.src = v;
        return {};
    }
    if (v.type == JsType::Object || v.type == JsType::Function)
    {
        JS_TRY_ASSIGN(JsValue method, GetSymbolMember(I, v, kSymIterator));
        if (method.IsCallable())
        {
            JS_TRY_ASSIGN(JsValue it, CallFunction(I, method.as.fn, nullptr, 0, v));
            if (it.type != JsType::Object && it.type != JsType::Function)
            {
                Result<JsValue> te = ThrowTypeError(I, "Result of the Symbol.iterator method is not an object");
                return Err{te.error()};
            }
            JS_TRY_ASSIGN(JsValue next, GetMember(I, it, "next", 4));
            c.kind = kIterGeneric;
            c.iter = it;
            c.next = next;
            return {};
        }
        if (v.type == JsType::Object && v.as.obj && v.as.obj->hostGet)
        {
            JS_TRY_ASSIGN(JsValue len, GetMember(I, v, "length", 6));
            if (len.IsNumber())
            {
                c.kind = kIterArrayLike;
                c.src = v;
                return {};
            }
        }
    }
    Result<JsValue> te = ThrowTypeError(I, "value is not iterable");
    return Err{te.error()};
}

Result<bool> IterStep(Interp& I, IterCursor& c, JsValue& out)
{
    switch (c.kind)
    {
    case kIterArray:
    {
        const JsObject* a = c.src.as.obj;
        if (c.idx >= a->length)
            return false;
        out = a->elems[c.idx++];
        return true;
    }
    case kIterString:
    {
        const JsString* s = c.src.as.str;
        if (!s || c.idx >= s->len)
            return false;
        u32 adv = 0;
        JS_TRY_ASSIGN(out, CodePointStringAt(I, s, c.idx, adv));
        c.idx += adv;
        return true;
    }
    case kIterArrayLike:
    {
        JS_TRY_ASSIGN(JsValue len, GetMember(I, c.src, "length", 6));
        if (!len.IsNumber() || !len.as.num.isInt || static_cast<i64>(c.idx) >= len.as.num.ival)
            return false;
        char buf[12];
        const u32 n = U32Dec(c.idx, buf);
        JS_TRY_ASSIGN(out, GetMember(I, c.src, buf, n));
        c.idx++;
        return true;
    }
    case kIterGeneric:
    {
        if (!c.next.IsCallable())
        {
            Result<JsValue> te = ThrowTypeError(I, "iterator.next is not a function");
            return Err{te.error()};
        }
        JS_TRY_ASSIGN(JsValue res, CallFunction(I, c.next.as.fn, nullptr, 0, c.iter));
        if (res.type != JsType::Object)
        {
            Result<JsValue> te = ThrowTypeError(I, "Iterator result is not an object");
            return Err{te.error()};
        }
        JS_TRY_ASSIGN(JsValue done, GetMember(I, res, "done", 4));
        if (ToBoolean(done))
        {
            c.kind = 0;
            return false;
        }
        JS_TRY_ASSIGN(out, GetMember(I, res, "value", 5));
        return true;
    }
    default:
        return false;
    }
}

Result<void> IterClose(Interp& I, IterCursor& c)
{
    if (c.kind != kIterGeneric)
        return {};
    c.kind = 0;
    JS_TRY_ASSIGN(JsValue ret, GetMember(I, c.iter, "return", 6));
    if (ret.IsCallable())
        JS_TRY(CallFunction(I, ret.as.fn, nullptr, 0, c.iter));
    return {};
}

Result<JsObject*> IterToArray(Interp& I, const JsValue& v)
{
    IterCursor c{};
    JS_TRY(IterOpen(I, v, c));
    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    for (;;)
    {
        if (!I.Tick())
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        JsValue x{};
        JS_TRY_ASSIGN(bool more, IterStep(I, c, x));
        if (!more)
            break;
        if (!ArrPush(out, I.arena, x))
            return Err{ErrorCode::OutOfMemory};
    }
    return out;
}

Result<JsObject*> ForInKeys(Interp& I, const JsValue& v)
{
    JsObject* keys = ObjNew(I.arena, true);
    JsObject* seen = ObjNew(I.arena, false);
    if (!keys || !seen)
        return Err{ErrorCode::OutOfMemory};
    const ArenaWorkGuard work(I); // reached from the for-in statement, not through CallNative
    char buf[12];
    if (v.type == JsType::String)
    {
        const u32 n = JsStrUnitLen(v.as.str);
        for (u32 i = 0; i < n; ++i)
        {
            JsString* ks = MakeString(I.arena, buf, U32Dec(i, buf));
            if (!ks || !ArrPush(keys, I.arena, JsValue::Str(ks)))
                return Err{ErrorCode::OutOfMemory};
        }
        return keys;
    }
    const JsObject* cur =
        (v.type == JsType::Object) ? v.as.obj : (v.type == JsType::Function ? v.as.fn->props : nullptr);
    // Shadowed names are recorded in `seen` even when non-enumerable, so
    // an own non-enumerable prop hides an enumerable inherited one.
    for (u32 depth = 0; cur && depth < 256; cur = cur->proto, ++depth)
    {
        if (cur->isArray)
        {
            for (u32 i = 0; i < cur->length; ++i)
            {
                const u32 n = U32Dec(i, buf);
                if (!I.ChargeBulk(seen->propCount)) // `seen` is scanned once per key
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                PropMeter meter(I, PropMeter::kKeysOnly); // the slots of `seen` are charged above
                if (ObjHas(seen, buf, n, meter))
                    continue;
                JsString* ks = MakeString(I.arena, buf, n);
                if (!ks || !ObjSet(seen, I.arena, buf, n, JsValue::Bool(true), meter) ||
                    !ArrPush(keys, I.arena, JsValue::Str(ks)))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        ChargeOwnSlots(I, cur);
        for (const PropChunk* c = cur->head; c; c = c->next)
            for (u32 i = 0; i < PropChunk::kSlots; ++i)
            {
                const Prop& pr = c->slots[i];
                if (pr.used && !I.ChargeBulk(seen->propCount))
                {
                    I.hasPendingThrow = false;
                    return Err{ErrorCode::Timeout};
                }
                PropMeter meter(I, PropMeter::kKeysOnly);
                if (!pr.used || pr.symId != 0 || IsInternalProp(pr) || ObjHas(seen, pr.key, pr.keyLen, meter))
                    continue;
                if (!ObjSet(seen, I.arena, pr.key, pr.keyLen, JsValue::Bool(true), meter))
                    return Err{ErrorCode::OutOfMemory};
                if (pr.attrs & kPropNonEnum)
                    continue;
                JsString* ks = MakeString(I.arena, pr.key, pr.keyLen);
                if (!ks || !ArrPush(keys, I.arena, JsValue::Str(ks)))
                    return Err{ErrorCode::OutOfMemory};
            }
    }
    return keys;
}

Result<void> CopyDataProperties(Interp& I, JsObject* target, const JsValue& src, const JsObject* excluded)
{
    if (!target || src.type == JsType::Null || src.type == JsType::Undefined)
        return {};
    // Each copied key scans `excluded` and, for an object target, its own
    // property chain.
    const auto chargeKey = [&I, target, excluded]() -> bool
    { return I.ChargeBulk(1u + (excluded ? excluded->length : 0u) + (target->isArray ? 0u : target->propCount)); };
    char buf[12];
    if (src.type == JsType::String)
    {
        const JsString* s = src.as.str;
        u32 unit = 0;
        for (u32 i = 0; s && i < s->len;)
        {
            u32 adv = 0;
            JS_TRY_ASSIGN(JsValue ch, CodePointStringAt(I, s, i, adv));
            const u32 n = U32Dec(unit, buf);
            if (!chargeKey())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            PropMeter meter(I, PropMeter::kKeysOnly); // chargeKey has the slots
            if (!ArrHasKeyStr(excluded, buf, n, meter) && !ObjSet(target, I.arena, buf, n, ch, meter))
                return Err{ErrorCode::OutOfMemory};
            unit += (adv == 4) ? 2u : 1u;
            i += adv;
        }
        return {};
    }
    const JsObject* o =
        (src.type == JsType::Object) ? src.as.obj : (src.type == JsType::Function ? src.as.fn->props : nullptr);
    if (!o)
        return {};
    if (o->isArray)
    {
        for (u32 i = 0; i < o->length; ++i)
        {
            const u32 n = U32Dec(i, buf);
            if (!chargeKey())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            PropMeter meter(I, PropMeter::kKeysOnly);
            if (ArrHasKeyStr(excluded, buf, n, meter))
                continue;
            if (target->isArray)
            {
                if (!ArrSet(target, I.arena, i, o->elems[i]))
                    return Err{ErrorCode::OutOfMemory};
            }
            else if (!ObjSet(target, I.arena, buf, n, o->elems[i], meter))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    ChargeOwnSlots(I, o);
    for (const PropChunk* c = o->head; c; c = c->next)
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            const Prop& pr = c->slots[i];
            if (!pr.used || (pr.attrs & kPropNonEnum))
                continue;
            if (!chargeKey())
            {
                I.hasPendingThrow = false;
                return Err{ErrorCode::Timeout};
            }
            PropMeter meter(I, PropMeter::kKeysOnly);
            if (pr.symId ? ArrHasSym(excluded, pr.symId) : ArrHasKeyStr(excluded, pr.key, pr.keyLen, meter))
                continue;
            JS_TRY_ASSIGN(JsValue val, ReadSlot(I, pr, src));
            const bool ok = pr.symId ? ObjSetSym(target, I.arena, pr.symId, val, meter)
                                     : ObjSet(target, I.arena, pr.key, pr.keyLen, val, meter);
            if (!ok)
                return Err{ErrorCode::OutOfMemory};
        }
    return {};
}

Result<bool> HasPropertyOp(Interp& I, const JsValue& obj, const JsValue& key)
{
    if (obj.type != JsType::Object && obj.type != JsType::Function)
    {
        Result<JsValue> te = ThrowTypeError(I, "Cannot use 'in' operator to search for a key in a non-object");
        return Err{te.error()};
    }
    JS_TRY_ASSIGN(JsValue k, ToPropertyKeyValue(I, key));
    const JsObject* start = PropsOf(I, obj);
    PropMeter meter(I);
    if (k.type == JsType::Symbol)
    {
        for (const JsObject* cur = start; cur; cur = cur->proto)
            if (ObjFindOwnSym(cur, k.as.sym->id, meter))
                return true;
        if (k.as.sym->id == kSymIterator && obj.type == JsType::Object && obj.as.obj->isArray)
            return true;
        return false;
    }
    const JsString* ks = k.as.str;
    if (obj.type == JsType::Object && obj.as.obj->isArray)
    {
        u32 idx = 0;
        if (ParseCanonicalIndex(ks->data, ks->len, idx))
            return idx < obj.as.obj->length;
        if (NameEq(ks->data, ks->len, "length"))
            return true;
    }
    for (const JsObject* cur = start; cur; cur = cur->proto)
        if (ObjFindOwn(cur, ks->data, ks->len, meter))
            return true;
    if (obj.type == JsType::Object && obj.as.obj && !obj.as.obj->proto && !obj.as.obj->nullProto && I.objectProto &&
        ObjFindOwn(I.objectProto, ks->data, ks->len, meter))
        return true;
    if (obj.type == JsType::Object && obj.as.obj && obj.as.obj->nullProto)
        return false;
    // Builtin members dispatched specially (array methods, function call /
    // apply, host-object properties) still count as present.
    JS_TRY_ASSIGN(JsValue v, GetMember(I, obj, ks->data, ks->len));
    return v.type != JsType::Undefined;
}

Result<bool> InstanceOfOp(Interp& I, const JsValue& v, const JsValue& ctor)
{
    if (ctor.type != JsType::Function || !ctor.as.fn)
    {
        Result<JsValue> te = ThrowTypeError(I, "Right-hand side of 'instanceof' is not callable");
        return Err{te.error()};
    }
    JsFunction* fn = ctor.as.fn;
    for (u32 guard = 0; fn->fnKind == kFnBound && fn->nativeCtx && guard < 16; ++guard)
        fn = static_cast<const JsBoundFn*>(fn->nativeCtx)->target;
    const bool isObjectCtor = fn->nativeId == kExtObjectCtor;
    if (v.type == JsType::Function)
        return isObjectCtor;
    if (v.type != JsType::Object || !v.as.obj)
        return false;
    const JsObject* o = v.as.obj;
    if (isObjectCtor)
    {
        // Built-in objects without a prototype link inherit Object.prototype.
        u64 links = 0;
        const JsObject* last = o;
        for (; last->proto && (last == o || last != I.objectProto); last = last->proto)
            ++links;
        I.ChargeBulk(links);
        return last == I.objectProto ? last != o : !last->nullProto;
    }
    switch (fn->nativeId)
    {
    case kArrCtor:
        return o->isArray && !o->isArguments;
    case kDateCtor:
        return o->isDate;
    case kRegExpCtor:
        return o->regexp != nullptr;
    case kTypeErrorCtor:
    case kRangeErrorCtor:
    case kExtSyntaxErrorCtor:
    case kExtUriErrorCtor:
    {
        if (!I.errorProto || !ProtoChainHas(I, o, I.errorProto))
            return false;
        JS_TRY_ASSIGN(JsValue nm, GetMember(I, v, "name", 4));
        const char* want = fn->nativeId == kTypeErrorCtor     ? "TypeError"
                           : fn->nativeId == kRangeErrorCtor  ? "RangeError"
                           : fn->nativeId == kExtUriErrorCtor ? "URIError"
                                                              : "SyntaxError";
        return nm.type == JsType::String && nm.as.str && NameEq(nm.as.str->data, nm.as.str->len, want);
    }
    default:
        break;
    }
    const JsObject* proto = FunctionPrototypeObject(I, fn);
    if (!proto)
    {
        if (fn->nativeId != 0)
            return false;
        Result<JsValue> te = ThrowTypeError(I, "Function has non-object prototype in instanceof check");
        return Err{te.error()};
    }
    return ProtoChainHas(I, o->proto, proto);
}

// ----------------------- iterator objects -----------------------

// State behind an Array / String iterator object's native next().
// Arena-owned; lives as long as the iterator object.
struct BuiltinIterState
{
    JsValue src;
    u32 idx; // array: element index; string: byte offset
    u8 mode; // 0 values, 1 keys, 2 entries
    bool done;
};

static Result<JsValue> MakeIterResult(Interp& I, const JsValue& value, bool done)
{
    JsObject* r = NewPlainObject(I);
    if (!r || !ObjSet(r, I.arena, "value", 5, value) || !ObjSet(r, I.arena, "done", 4, JsValue::Bool(done)))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(r);
}

static Result<JsValue> BuiltinIterNext(Interp& I, const JsValue&, const JsValue*, u32, void* ctx)
{
    BuiltinIterState* st = static_cast<BuiltinIterState*>(ctx);
    if (!st || st->done)
        return MakeIterResult(I, JsValue::Undefined(), true);
    if (st->src.type == JsType::String)
    {
        const JsString* s = st->src.as.str;
        if (!s || st->idx >= s->len)
        {
            st->done = true;
            return MakeIterResult(I, JsValue::Undefined(), true);
        }
        u32 adv = 0;
        JS_TRY_ASSIGN(JsValue ch, CodePointStringAt(I, s, st->idx, adv));
        st->idx += adv;
        return MakeIterResult(I, ch, false);
    }
    const JsObject* a = st->src.as.obj;
    if (!a || st->idx >= a->length)
    {
        st->done = true;
        return MakeIterResult(I, JsValue::Undefined(), true);
    }
    const u32 i = st->idx++;
    if (st->mode == 1)
        return MakeIterResult(I, JsValue::Int(static_cast<i64>(i)), false);
    if (st->mode == 2)
    {
        JsObject* pair = ObjNew(I.arena, true);
        if (!pair || !ArrPush(pair, I.arena, JsValue::Int(static_cast<i64>(i))) || !ArrPush(pair, I.arena, a->elems[i]))
            return Err{ErrorCode::OutOfMemory};
        return MakeIterResult(I, JsValue::Obj(pair), false);
    }
    return MakeIterResult(I, a->elems[i], false);
}

static Result<JsValue> MakeBuiltinIterator(Interp& I, const JsValue& src, u8 mode)
{
    BuiltinIterState* st = I.arena.New<BuiltinIterState>();
    JsObject* it = NewPlainObject(I);
    JsFunction* next = I.arena.New<JsFunction>();
    if (!st || !it || !next)
        return Err{ErrorCode::OutOfMemory};
    st->src = src;
    st->mode = mode;
    next->nativeId = kNativeCallback;
    next->nativeCall = BuiltinIterNext;
    next->nativeCtx = st;
    next->name = "next";
    if (!ObjDefine(it, I.arena, "next", 4, JsValue::Fn(next), kPropNonEnum) ||
        !ObjSetSym(it, I.arena, kSymIterator, NativeFnVal(I, kExtIterSelf, "[Symbol.iterator]")))
        return Err{ErrorCode::OutOfMemory};
    if (Prop* sp = ObjFindOwnSym(it, kSymIterator))
        sp->attrs = kPropNonEnum;
    return JsValue::Obj(it);
}

// ----------------------- Function.prototype.bind -----------------------

// Native fallback for a bound function reached outside the VM call frame
// (CallFunction from a builtin such as Array.prototype.map). The VM
// itself unwraps kFnBound iteratively (interp.cpp Call frame).
static Result<JsValue> BoundCallThunk(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* ctx)
{
    const JsBoundFn* bd = static_cast<const JsBoundFn*>(ctx);
    if (!bd || !bd->target)
        return ThrowTypeError(I, "Bound function has no target");
    const u32 total = bd->argc + argc;
    JsValue* merged = total ? I.arena.NewArray<JsValue>(total) : nullptr;
    if (total && !merged)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < bd->argc; ++i)
        merged[i] = bd->args[i];
    for (u32 i = 0; i < argc; ++i)
        merged[bd->argc + i] = args[i];
    return CallFunction(I, bd->target, merged, total, bd->thisVal);
}

static Result<JsValue> FnBind(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    if (recv.type != JsType::Function || !recv.as.fn)
        return ThrowTypeError(I, "Bind must be called on a function");
    JsBoundFn* bd = I.arena.New<JsBoundFn>();
    JsFunction* bf = I.arena.New<JsFunction>();
    if (!bd || !bf)
        return Err{ErrorCode::OutOfMemory};
    bd->target = recv.as.fn;
    bd->thisVal = ArgOr(args, argc, 0);
    bd->argc = argc > 1 ? argc - 1 : 0;
    if (bd->argc)
    {
        bd->args = I.arena.NewArray<JsValue>(bd->argc);
        if (!bd->args)
            return Err{ErrorCode::OutOfMemory};
        for (u32 i = 0; i < bd->argc; ++i)
            bd->args[i] = args[i + 1];
    }
    // A bound target answers from its own `length`, so this is one level deep.
    JS_TRY_ASSIGN(JsValue tl, GetMember(I, recv, "length", 6));
    const i64 len = (tl.IsNumber() && tl.as.num.isInt ? tl.as.num.ival : 0) - static_cast<i64>(bd->argc);
    bd->length = len > 0 ? len : 0;
    bf->nativeId = kNativeCallback;
    bf->nativeCall = BoundCallThunk;
    bf->nativeCtx = bd;
    bf->fnKind = kFnBound;
    bf->name = "bound";
    return JsValue::Fn(bf);
}

// ----------------------- Object reflection API -----------------------

static Result<JsValue> RequireObjectArg(Interp& I, const JsValue& v, const char* what)
{
    if (v.type != JsType::Object && v.type != JsType::Function)
        return ThrowTypeError(I, what);
    return v;
}

static JsValue ProtoValueOf(Interp& I, const JsValue& v)
{
    if (v.type == JsType::Object && v.as.obj)
    {
        const JsObject* o = v.as.obj;
        if (o->proto)
            return JsValue::Obj(o->proto);
        if (o->nullProto || o == I.objectProto || o->isArray)
            return JsValue::Null();
        return I.objectProto ? JsValue::Obj(I.objectProto) : JsValue::Null();
    }
    if (v.type == JsType::Function && v.as.fn && v.as.fn->props)
    {
        // Only the slot `extends` marked: a page may use the same key itself.
        const Prop* pr = ObjFindOwn(v.as.fn->props, "%parent", 7, PropMeter(I));
        if (pr && IsInternalProp(*pr))
            return pr->value;
    }
    return JsValue::Null();
}

// Has `desc` an own-or-inherited `key`?
static Result<bool> DescHas(Interp& I, const JsValue& desc, const char* key, u32 keyLen)
{
    JsString* ks = MakeString(I.arena, key, keyLen);
    if (!ks)
        return Err{ErrorCode::OutOfMemory};
    return HasPropertyOp(I, desc, JsValue::Str(ks));
}

static Result<void> ThrowTypeErrorVoid(Interp& I, const char* msg)
{
    Result<JsValue> te = ThrowTypeError(I, msg);
    return Err{te.error()};
}

static Result<void> DefinePropertyFromDesc(Interp& I, const JsValue& target, const JsValue& keyV, const JsValue& desc)
{
    JS_TRY(RequireObjectArg(I, desc, "Property description must be an object"));
    JsObject* o = PropsOf(I, target);
    if (!o)
        return Err{ErrorCode::OutOfMemory};
    JS_TRY_ASSIGN(JsValue key, ToPropertyKeyValue(I, keyV));
    JS_TRY_ASSIGN(bool hasGet, DescHas(I, desc, "get", 3));
    JS_TRY_ASSIGN(bool hasSet, DescHas(I, desc, "set", 3));
    JS_TRY_ASSIGN(bool hasValue, DescHas(I, desc, "value", 5));
    JS_TRY_ASSIGN(bool hasWritable, DescHas(I, desc, "writable", 8));
    JS_TRY_ASSIGN(bool hasEnum, DescHas(I, desc, "enumerable", 10));
    JS_TRY_ASSIGN(bool hasConfig, DescHas(I, desc, "configurable", 12));
    if ((hasGet || hasSet) && (hasValue || hasWritable))
        return ThrowTypeErrorVoid(
            I, "Invalid property descriptor. Cannot both specify accessors and a value or writable attribute");
    JsValue getV{}, setV{}, valV{}, wV{}, eV{}, cV{};
    if (hasGet)
    {
        JS_TRY_ASSIGN(getV, GetMember(I, desc, "get", 3));
    }
    if (hasSet)
    {
        JS_TRY_ASSIGN(setV, GetMember(I, desc, "set", 3));
    }
    if (hasValue)
    {
        JS_TRY_ASSIGN(valV, GetMember(I, desc, "value", 5));
    }
    if (hasWritable)
    {
        JS_TRY_ASSIGN(wV, GetMember(I, desc, "writable", 8));
    }
    if (hasEnum)
    {
        JS_TRY_ASSIGN(eV, GetMember(I, desc, "enumerable", 10));
    }
    if (hasConfig)
    {
        JS_TRY_ASSIGN(cV, GetMember(I, desc, "configurable", 12));
    }
    if ((hasGet && getV.type != JsType::Undefined && !getV.IsCallable()) ||
        (hasSet && setV.type != JsType::Undefined && !setV.IsCallable()))
        return ThrowTypeErrorVoid(I, "Getter/setter must be a function");

    PropMeter meter(I);
    Prop* existing = nullptr;
    if (key.type == JsType::Symbol)
        existing = ObjFindOwnSym(o, key.as.sym->id, meter);
    else
    {
        u32 idx = 0;
        if (o->isArray && ParseCanonicalIndex(key.as.str->data, key.as.str->len, idx))
        {
            // Dense array elements carry no per-slot attributes: a data
            // descriptor stores the value; index accessors are a GAP.
            if (o->frozen)
                return ThrowTypeErrorVoid(I, "Cannot redefine property");
            if (hasValue && !ArrSet(o, I.arena, idx, valV))
                return Err{ErrorCode::OutOfMemory};
            return {};
        }
        existing = ObjFindOwn(o, key.as.str->data, key.as.str->len, meter);
    }
    if (existing && (existing->attrs & kPropNonConfig))
    {
        // A non-configurable property only allows a value change (or
        // dropping `writable`) on a writable data property.
        const bool enumChange = hasEnum && ToBoolean(eV) == ((existing->attrs & kPropNonEnum) != 0);
        const bool cfgChange = hasConfig && ToBoolean(cV);
        if (!(existing->attrs & kPropAccessor) && !(existing->attrs & kPropReadOnly) && !hasGet && !hasSet &&
            !enumChange && !cfgChange)
        {
            if (hasValue)
            {
                I.arena.NoteMutation(existing); // DP-13
                existing->value = valV;
            }
            if (hasWritable && !ToBoolean(wV))
                existing->attrs = static_cast<u8>(existing->attrs | kPropReadOnly);
            return {};
        }
        return ThrowTypeErrorVoid(I, "Cannot redefine property");
    }
    if (!existing && o->nonExtensible)
        return ThrowTypeErrorVoid(I, "Cannot define property, object is not extensible");
    // Absent fields default to false for a NEW property, else keep the old.
    const u8 old = existing ? existing->attrs : static_cast<u8>(kPropNonEnum | kPropReadOnly | kPropNonConfig);
    u8 attrs = 0;
    if (hasEnum ? !ToBoolean(eV) : (old & kPropNonEnum) != 0)
        attrs = static_cast<u8>(attrs | kPropNonEnum);
    if (hasConfig ? !ToBoolean(cV) : (old & kPropNonConfig) != 0)
        attrs = static_cast<u8>(attrs | kPropNonConfig);
    if (hasGet || hasSet)
    {
        if (key.type == JsType::Symbol)
            return {}; // symbol-keyed accessors: GAP (silently ignored)
        JsFunction* g = hasGet && getV.IsCallable() ? getV.as.fn : nullptr;
        JsFunction* st = hasSet && setV.IsCallable() ? setV.as.fn : nullptr;
        if (existing && (existing->attrs & kPropAccessor))
        {
            // Explicit `get: undefined` / `set: undefined` clears that half.
            if (hasGet && !g)
                existing->getter = nullptr;
            if (hasSet && !st)
                existing->setter = nullptr;
        }
        else if (existing)
        {
            // data -> accessor: drop the old value first.
            existing->value = JsValue::Undefined();
        }
        if (!ObjDefineAccessor(o, I.arena, key.as.str->data, key.as.str->len, g, st, attrs, meter))
            return Err{ErrorCode::OutOfMemory};
        return {};
    }
    const bool wasAccessor = existing && (existing->attrs & kPropAccessor);
    if (hasWritable ? !ToBoolean(wV) : (wasAccessor || (old & kPropReadOnly) != 0))
        attrs = static_cast<u8>(attrs | kPropReadOnly);
    const JsValue value = hasValue ? valV : (existing && !wasAccessor ? existing->value : JsValue::Undefined());
    if (key.type == JsType::Symbol)
    {
        if (!ObjSetSym(o, I.arena, key.as.sym->id, value, meter))
            return Err{ErrorCode::OutOfMemory};
        if (Prop* pr = ObjFindOwnSym(o, key.as.sym->id, meter))
            pr->attrs = attrs;
        return {};
    }
    if (!ObjDefine(o, I.arena, key.as.str->data, key.as.str->len, value, attrs, meter))
        return Err{ErrorCode::OutOfMemory};
    return {};
}

static Result<void> DefinePropertiesFrom(Interp& I, const JsValue& target, const JsValue& props)
{
    JS_TRY(RequireObjectArg(I, props, "Property descriptors must be an object"));
    const JsObject* po = PropsOf(I, props);
    ChargeOwnSlots(I, po);
    for (const PropChunk* c = po ? po->head : nullptr; c; c = c->next)
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            const Prop& pr = c->slots[i];
            if (!pr.used || (pr.attrs & kPropNonEnum))
                continue;
            JS_TRY_ASSIGN(JsValue d, ReadSlot(I, pr, props));
            JsValue k{};
            if (pr.symId)
            {
                JsSymbol* sym = I.arena.New<JsSymbol>();
                if (!sym)
                    return Err{ErrorCode::OutOfMemory};
                sym->id = pr.symId;
                k = JsValue::Sym(sym);
            }
            else
            {
                JsString* ks = MakeString(I.arena, pr.key, pr.keyLen);
                if (!ks)
                    return Err{ErrorCode::OutOfMemory};
                k = JsValue::Str(ks);
            }
            JS_TRY(DefinePropertyFromDesc(I, target, k, d));
        }
    return {};
}

static Result<JsValue> GetOwnPropertyDescriptor(Interp& I, const JsValue& target, const JsValue& keyV)
{
    if (target.type != JsType::Object && target.type != JsType::Function)
        return JsValue::Undefined();
    JsObject* o = PropsOf(I, target);
    JS_TRY_ASSIGN(JsValue key, ToPropertyKeyValue(I, keyV));
    JsObject* d = NewPlainObject(I);
    if (!d || !o)
        return Err{ErrorCode::OutOfMemory};
    auto setB = [&](const char* k, u32 kl, bool b) { return ObjSet(d, I.arena, k, kl, JsValue::Bool(b)); };
    const Prop* pr = nullptr;
    if (key.type == JsType::Symbol)
        pr = ObjFindOwnSym(o, key.as.sym->id, PropMeter(I));
    else
    {
        u32 idx = 0;
        if (o->isArray && ParseCanonicalIndex(key.as.str->data, key.as.str->len, idx))
        {
            if (idx >= o->length)
                return JsValue::Undefined();
            if (!ObjSet(d, I.arena, "value", 5, o->elems[idx]) || !setB("writable", 8, !o->frozen) ||
                !setB("enumerable", 10, true) || !setB("configurable", 12, !o->frozen))
                return Err{ErrorCode::OutOfMemory};
            return JsValue::Obj(d);
        }
        if (o->isArray && NameEq(key.as.str->data, key.as.str->len, "length"))
        {
            if (!ObjSet(d, I.arena, "value", 5, JsValue::Int(static_cast<i64>(o->length))) ||
                !setB("writable", 8, !o->frozen) || !setB("enumerable", 10, false) || !setB("configurable", 12, false))
                return Err{ErrorCode::OutOfMemory};
            return JsValue::Obj(d);
        }
        pr = ObjFindOwn(o, key.as.str->data, key.as.str->len, PropMeter(I));
    }
    if (!pr || IsInternalProp(*pr))
        return JsValue::Undefined();
    bool ok = true;
    if (pr->attrs & kPropAccessor)
    {
        ok = ObjSet(d, I.arena, "get", 3, pr->getter ? JsValue::Fn(pr->getter) : JsValue::Undefined()) &&
             ObjSet(d, I.arena, "set", 3, pr->setter ? JsValue::Fn(pr->setter) : JsValue::Undefined());
    }
    else
    {
        ok = ObjSet(d, I.arena, "value", 5, pr->value) && setB("writable", 8, !(pr->attrs & kPropReadOnly));
    }
    ok = ok && setB("enumerable", 10, !(pr->attrs & kPropNonEnum)) &&
         setB("configurable", 12, !(pr->attrs & kPropNonConfig));
    if (!ok)
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(d);
}

static Result<JsValue> GetOwnPropertyNames(Interp& I, const JsValue& target)
{
    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    const JsObject* o = (target.type == JsType::Object)
                            ? target.as.obj
                            : (target.type == JsType::Function ? target.as.fn->props : nullptr);
    char buf[12];
    if (target.type == JsType::String)
    {
        const u32 n = JsStrUnitLen(target.as.str);
        for (u32 i = 0; i < n; ++i)
        {
            JsString* ks = MakeString(I.arena, buf, U32Dec(i, buf));
            if (!ks || !ArrPush(out, I.arena, JsValue::Str(ks)))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    if (o && o->isArray)
    {
        for (u32 i = 0; i < o->length; ++i)
        {
            JsString* ks = MakeString(I.arena, buf, U32Dec(i, buf));
            if (!ks || !ArrPush(out, I.arena, JsValue::Str(ks)))
                return Err{ErrorCode::OutOfMemory};
        }
        JsString* ls = MakeString(I.arena, "length", 6);
        if (!ls || !ArrPush(out, I.arena, JsValue::Str(ls)))
            return Err{ErrorCode::OutOfMemory};
    }
    ChargeOwnSlots(I, o);
    for (const PropChunk* c = o ? o->head : nullptr; c; c = c->next)
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            const Prop& pr = c->slots[i];
            if (!pr.used || pr.symId || IsInternalProp(pr))
                continue;
            JsString* ks = MakeString(I.arena, pr.key, pr.keyLen);
            if (!ks || !ArrPush(out, I.arena, JsValue::Str(ks)))
                return Err{ErrorCode::OutOfMemory};
        }
    return JsValue::Obj(out);
}

// Object.freeze / seal / preventExtensions (level 2 / 1 / 0).
static JsValue SetIntegrity(Interp& I, const JsValue& target, int level)
{
    JsObject* o = PropsOf(I, target);
    if (!o)
        return target;
    ChargeOwnSlots(I, o);
    o->nonExtensible = true;
    if (level >= 1)
        for (PropChunk* c = o->head; c; c = c->next)
            for (u32 i = 0; i < PropChunk::kSlots; ++i)
            {
                Prop& pr = c->slots[i];
                if (!pr.used)
                    continue;
                pr.attrs = static_cast<u8>(pr.attrs | kPropNonConfig);
                if (level >= 2 && !(pr.attrs & kPropAccessor))
                    pr.attrs = static_cast<u8>(pr.attrs | kPropReadOnly);
            }
    if (level >= 2 && o->isArray)
        o->frozen = true;
    return target;
}

static bool TestIntegrity(Interp& I, const JsValue& target, int level)
{
    JsObject* o = PropsOf(I, target);
    if (!o)
        return true; // primitives are frozen / sealed / non-extensible
    ChargeOwnSlots(I, o);
    if (!o->nonExtensible)
        return false;
    if (level >= 1 && o->isArray && o->length > 0 && !o->frozen)
        return false;
    for (const PropChunk* c = o->head; c; c = c->next)
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            const Prop& pr = c->slots[i];
            if (!pr.used || IsInternalProp(pr))
                continue;
            if (!(pr.attrs & kPropNonConfig))
                return false;
            if (level >= 2 && !(pr.attrs & kPropAccessor) && !(pr.attrs & kPropReadOnly))
                return false;
        }
    return true;
}

static Result<JsValue> ObjectApi(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsValue a0 = ArgOr(args, argc, 0);
    const JsValue a1 = ArgOr(args, argc, 1);
    switch (id)
    {
    case kExtObjGetProto:
        if (a0.type == JsType::Null || a0.type == JsType::Undefined)
            return ThrowTypeError(I, "Cannot convert undefined or null to object");
        return ProtoValueOf(I, a0);
    case kExtObjSetProto:
    {
        if (a0.type == JsType::Null || a0.type == JsType::Undefined)
            return ThrowTypeError(I, "Object.setPrototypeOf called on null or undefined");
        if (a1.type != JsType::Object && a1.type != JsType::Null)
            return ThrowTypeError(I, "Object prototype may only be an Object or null");
        if (a0.type != JsType::Object || !a0.as.obj)
            return a0;
        JsObject* o = a0.as.obj;
        I.arena.NoteMutation(o); // DP-13: [[Prototype]] link is a stored pointer
        if (a1.type == JsType::Null)
        {
            if (o->nonExtensible && (o->proto || !o->nullProto))
                return ThrowTypeError(I, "Object is not extensible");
            o->proto = nullptr;
            o->nullProto = true;
            return a0;
        }
        if (ProtoChainHas(I, a1.as.obj, o))
            return ThrowTypeError(I, "Cyclic __proto__ value");
        if (o->nonExtensible && o->proto != a1.as.obj)
            return ThrowTypeError(I, "Object is not extensible");
        o->proto = a1.as.obj;
        o->nullProto = false;
        return a0;
    }
    case kExtObjCreate:
    {
        if (a0.type != JsType::Object && a0.type != JsType::Null)
            return ThrowTypeError(I, "Object prototype may only be an Object or null");
        JsObject* o = ObjNew(I.arena, false);
        if (!o)
            return Err{ErrorCode::OutOfMemory};
        if (a0.type == JsType::Null)
            o->nullProto = true;
        else
            o->proto = a0.as.obj;
        if (a1.type != JsType::Undefined)
            JS_TRY(DefinePropertiesFrom(I, JsValue::Obj(o), a1));
        return JsValue::Obj(o);
    }
    case kExtObjDefProp:
        JS_TRY(RequireObjectArg(I, a0, "Object.defineProperty called on non-object"));
        JS_TRY(DefinePropertyFromDesc(I, a0, a1, ArgOr(args, argc, 2)));
        return a0;
    case kExtObjDefProps:
        JS_TRY(RequireObjectArg(I, a0, "Object.defineProperties called on non-object"));
        JS_TRY(DefinePropertiesFrom(I, a0, a1));
        return a0;
    case kExtObjGetOwnDesc:
        return GetOwnPropertyDescriptor(I, a0, a1);
    case kExtObjGetOwnNames:
        if (a0.type == JsType::Null || a0.type == JsType::Undefined)
            return ThrowTypeError(I, "Cannot convert undefined or null to object");
        return GetOwnPropertyNames(I, a0);
    case kExtObjFreeze:
        return SetIntegrity(I, a0, 2);
    case kExtObjSeal:
        return SetIntegrity(I, a0, 1);
    case kExtObjPreventExt:
        return SetIntegrity(I, a0, 0);
    case kExtObjIsFrozen:
        return JsValue::Bool(TestIntegrity(I, a0, 2));
    case kExtObjIsSealed:
        return JsValue::Bool(TestIntegrity(I, a0, 1));
    case kExtObjIsExtensible:
    {
        const JsObject* o = PropsOf(I, a0);
        return JsValue::Bool(o && !o->nonExtensible);
    }
    case kExtObjIsProtoOf:
    {
        const JsObject* p = PropsOf(I, recv);
        const JsObject* o = PropsOf(I, a0);
        if (!p || !o)
            return JsValue::Bool(false);
        if (ProtoChainHas(I, o->proto, p))
            return JsValue::Bool(true);
        // Functions and objects without a prototype link inherit Object.prototype.
        return JsValue::Bool(p == I.objectProto && o != p &&
                             (a0.type == JsType::Function || (!o->proto && !o->nullProto)));
    }
    case kExtObjPropIsEnum:
    {
        const JsObject* o = PropsOf(I, recv);
        if (!o)
            return JsValue::Bool(false);
        JS_TRY_ASSIGN(JsValue key, ToPropertyKeyValue(I, a0));
        if (key.type == JsType::Symbol)
        {
            const Prop* pr = ObjFindOwnSym(o, key.as.sym->id, PropMeter(I));
            return JsValue::Bool(pr && !(pr->attrs & kPropNonEnum));
        }
        u32 idx = 0;
        if (o->isArray && ParseCanonicalIndex(key.as.str->data, key.as.str->len, idx))
            return JsValue::Bool(idx < o->length);
        const Prop* pr = ObjFindOwn(o, key.as.str->data, key.as.str->len, PropMeter(I));
        return JsValue::Bool(pr && !(pr->attrs & kPropNonEnum));
    }
    default:
        return Err{ErrorCode::Unsupported};
    }
}

// Append `b` (n bytes) to the arena string `acc`, returning the new string.
static Result<JsString*> AppendBytes(Interp& I, const JsString* acc, const char* b, u32 n)
{
    const u64 total = static_cast<u64>(acc->len) + n;
    if (total > 0x0FFFFFFFu)
    {
        Result<JsValue> re = ThrowRangeError(I, "Invalid string length");
        return Err{re.error()};
    }
    char* nb = static_cast<char*>(I.arena.Alloc(total + 1u, 1));
    if (!nb)
        return Err{ErrorCode::OutOfMemory};
    for (u32 k = 0; k < acc->len; ++k)
        nb[k] = acc->data[k];
    for (u32 k = 0; k < n; ++k)
        nb[acc->len + k] = b[k];
    // Arena memory is zero-filled, so nb[total] is the NUL terminator.
    JsString* out = I.arena.New<JsString>();
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    out->data = nb;
    out->len = static_cast<u32>(total);
    return out;
}

// String.raw(strings, ...subs)
static Result<JsValue> StrRaw(Interp& I, const JsValue* args, u32 argc)
{
    const JsValue strings = ArgOr(args, argc, 0);
    if (strings.type != JsType::Object && strings.type != JsType::Function)
        return ThrowTypeError(I, "Cannot convert undefined or null to object");
    JS_TRY_ASSIGN(JsValue raw, GetMember(I, strings, "raw", 3));
    if (raw.type != JsType::Object || !raw.as.obj)
        return ThrowTypeError(I, "Cannot convert undefined or null to object");
    JS_TRY_ASSIGN(JsValue lenV, GetMember(I, raw, "length", 6));
    const i64 n = (lenV.IsNumber() && lenV.as.num.isInt && lenV.as.num.ival > 0) ? lenV.as.num.ival : 0;
    JsString* acc = MakeString(I.arena, "", 0);
    if (!acc)
        return Err{ErrorCode::OutOfMemory};
    char buf[12];
    for (i64 i = 0; i < n && i < static_cast<i64>(kMaxArrayIndex); ++i)
    {
        JS_TRY_ASSIGN(JsValue seg, GetMember(I, raw, buf, U32Dec(static_cast<u32>(i), buf)));
        JS_TRY_ASSIGN(JsString * segS, ToJsStringResult(I, seg));
        JS_TRY_ASSIGN(acc, AppendBytes(I, acc, segS->data, segS->len));
        if (i + 1 < n && static_cast<u64>(i) + 1u < argc)
        {
            JS_TRY_ASSIGN(JsString * sub, ToJsStringResult(I, args[i + 1]));
            JS_TRY_ASSIGN(acc, AppendBytes(I, acc, sub->data, sub->len));
        }
    }
    return JsValue::Str(acc);
}

static Result<JsValue> Es6Native(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsValue a0 = ArgOr(args, argc, 0);
    switch (id)
    {
    case kExtIterToArray:
    {
        // %iterToArray(v[, limit]): limit = element count of a rest-less
        // array pattern; the iterator is closed once that many are taken.
        if (a0.type == JsType::Object && a0.as.obj && a0.as.obj->isArray && !ObjFindOwnSym(a0.as.obj, kSymIterator))
            return a0;
        const JsValue lim = ArgOr(args, argc, 1);
        if (!lim.IsNumber() || !lim.as.num.isInt)
        {
            JS_TRY_ASSIGN(JsObject * arr, IterToArray(I, a0));
            return JsValue::Obj(arr);
        }
        IterCursor cur{};
        JS_TRY(IterOpen(I, a0, cur));
        JsObject* arr = ObjNew(I.arena, true);
        if (!arr)
            return Err{ErrorCode::OutOfMemory};
        bool done = false;
        for (i64 k = 0; k < lim.as.num.ival; ++k)
        {
            JsValue x{};
            JS_TRY_ASSIGN(bool more, IterStep(I, cur, x));
            if (!more)
            {
                done = true;
                break;
            }
            if (!ArrPush(arr, I.arena, x))
                return Err{ErrorCode::OutOfMemory};
        }
        if (!done)
            JS_TRY(IterClose(I, cur));
        return JsValue::Obj(arr);
    }
    case kExtReqObj:
        if (a0.type == JsType::Null || a0.type == JsType::Undefined)
            return ThrowTypeError(I, a0.type == JsType::Null ? "Cannot destructure 'null' as it is null."
                                                             : "Cannot destructure 'undefined' as it is undefined.");
        return a0;
    case kExtObjRest:
    {
        JsObject* o = NewPlainObject(I);
        if (!o)
            return Err{ErrorCode::OutOfMemory};
        const JsValue ex = ArgOr(args, argc, 1);
        JS_TRY(CopyDataProperties(I, o, a0, ex.type == JsType::Object ? ex.as.obj : nullptr));
        return JsValue::Obj(o);
    }
    case kExtToKey:
        return ToPropertyKeyValue(I, a0);
    case kFnCall:
        if (recv.type != JsType::Function || !recv.as.fn)
            return ThrowTypeError(I, "Function.prototype.call called on non-function");
        return CallFunction(I, recv.as.fn, argc > 1 ? args + 1 : nullptr, argc > 1 ? argc - 1 : 0, a0);
    case kFnApply:
    {
        if (recv.type != JsType::Function || !recv.as.fn)
            return ThrowTypeError(I, "Function.prototype.apply called on non-function");
        const JsValue list = ArgOr(args, argc, 1);
        if (list.type == JsType::Undefined || list.type == JsType::Null)
            return CallFunction(I, recv.as.fn, nullptr, 0, a0);
        if (list.type != JsType::Object || !list.as.obj)
            return ThrowTypeError(I, "CreateListFromArrayLike called on non-object");
        JsObject* arr = list.as.obj;
        if (!arr->isArray)
        {
            JS_TRY_ASSIGN(arr, IterToArray(I, list));
        }
        return CallFunction(I, recv.as.fn, arr->elems, arr->length, a0);
    }
    case kFnBind:
        return FnBind(I, recv, args, argc);
    case kExtFnToString:
    {
        char buf[256];
        const u32 n = ValueToChars(recv, buf, static_cast<u32>(sizeof(buf)));
        return MakeStrVal(I.arena, buf, n);
    }
    case kExtArrFrom:
    case kExtArrOf:
    {
        JsObject* out = nullptr;
        if (id == kExtArrOf)
        {
            out = ObjNew(I.arena, true);
            for (u32 i = 0; out && i < argc; ++i)
                if (!ArrPush(out, I.arena, args[i]))
                    return Err{ErrorCode::OutOfMemory};
        }
        else if (a0.type == JsType::Object && a0.as.obj && !a0.as.obj->isArray && !a0.as.obj->hostGet &&
                 !ObjFindOwnSym(a0.as.obj, kSymIterator))
        {
            // Array-like: { length: n, 0: .., 1: .. }
            JS_TRY_ASSIGN(JsValue lenV, GetMember(I, a0, "length", 6));
            JS_TRY_ASSIGN(JsValue lenN, ToNumber(I, lenV));
            const i64 n = (lenN.IsNumber() && lenN.as.num.isInt) ? lenN.as.num.ival : 0;
            if (n < 0 || n >= static_cast<i64>(kMaxArrayIndex))
                return ThrowRangeError(I, "Invalid array length");
            out = ObjNew(I.arena, true);
            char buf[12];
            for (i64 i = 0; out && i < n; ++i)
            {
                JS_TRY_ASSIGN(JsValue el, GetMember(I, a0, buf, U32Dec(static_cast<u32>(i), buf)));
                if (!ArrPush(out, I.arena, el))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
        else
        {
            JS_TRY_ASSIGN(out, IterToArray(I, a0));
        }
        if (!out)
            return Err{ErrorCode::OutOfMemory};
        const JsValue mapFn = ArgOr(args, argc, 1);
        if (id == kExtArrFrom && mapFn.IsCallable())
        {
            for (u32 i = 0; i < out->length; ++i)
            {
                JsValue cargs[2] = {out->elems[i], JsValue::Int(static_cast<i64>(i))};
                JS_TRY_ASSIGN(out->elems[i], CallFunction(I, mapFn.as.fn, cargs, 2, ArgOr(args, argc, 2)));
            }
        }
        return JsValue::Obj(out);
    }
    case kExtArrValues:
    case kExtArrKeys:
    case kExtArrEntries:
        if (recv.type != JsType::Object || !recv.as.obj || !recv.as.obj->isArray)
            return ThrowTypeError(I, "Array iterator method called on incompatible receiver");
        return MakeBuiltinIterator(I, recv, static_cast<u8>(id == kExtArrValues ? 0 : (id == kExtArrKeys ? 1 : 2)));
    case kExtStrIter:
        if (recv.type != JsType::String)
            return ThrowTypeError(I, "String iterator called on incompatible receiver");
        return MakeBuiltinIterator(I, recv, 0);
    case kExtIterSelf:
        return recv;
    case kExtStrRaw:
        return StrRaw(I, args, argc);
    case kExtSyntaxErrorCtor:
    case kExtUriErrorCtor:
    {
        const char* emsg = "";
        if (argc >= 1 && args[0].type != JsType::Undefined)
        {
            JS_TRY_ASSIGN(JsString * ms, ToJsStringResult(I, args[0]));
            emsg = ms->data;
        }
        JsValue err = MakeErrorObject(I, id == kExtUriErrorCtor ? "URIError" : "SyntaxError", emsg);
        if (err.type != JsType::Object)
            return Err{ErrorCode::OutOfMemory};
        return err;
    }
    default:
        return ObjectApi(I, id, recv, args, argc);
    }
}

// ----------------------- core globals -----------------------

// `new Number(5)` and friends give the primitive.
// GAP: no String / Number / Boolean wrapper objects -- revisit when a page
// needs `typeof new String('') === 'object'`.
static Result<JsValue> StringCall(Interp& I, const JsValue* args, u32 argc)
{
    if (argc == 0)
        return MakeStrVal(I.arena, "", 0);
    if (args[0].type != JsType::Symbol || !args[0].as.sym)
    {
        JS_TRY_ASSIGN(JsString * s, ToJsStringResult(I, args[0]));
        return JsValue::Str(s);
    }
    // String(symbol) is the one conversion of a symbol that does not throw.
    const JsSymbol* sym = args[0].as.sym;
    char* buf = static_cast<char*>(I.arena.Alloc(static_cast<u64>(sym->descLen) + 8u, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    u32 n = 0;
    for (const char* p = "Symbol("; *p; ++p)
        buf[n++] = *p;
    for (u32 i = 0; i < sym->descLen; ++i)
        buf[n++] = sym->desc[i];
    buf[n++] = ')';
    return MakeStrVal(I.arena, buf, n);
}

// The exact integer value of a number, if it has one that fits in 2^53.
static bool ExactInt(const JsValue& v, i64& out)
{
    constexpr i64 kMax = 1LL << 53;
    if (v.as.num.isInt)
    {
        out = v.as.num.ival;
        return out >= -kMax && out <= kMax;
    }
    const Sf32 f = v.as.num.fval;
    if (Sf32IsZero(f))
    {
        out = 0;
        return true;
    }
    const i32 shift = static_cast<i32>((f.bits >> 23) & 0xFFu) - 150; // value = mant * 2^shift
    const u64 mant = (f.bits & 0x7FFFFFu) | 0x800000u;
    u64 mag = 0;
    if (shift >= 0 && shift < 30)
        mag = mant << shift;
    else if (shift < 0 && shift > -24 && (mant & ((1ULL << -shift) - 1ULL)) == 0)
        mag = mant >> -shift;
    else
        return false; // a fraction, an infinity, NaN, or too large
    out = Sf32IsNegative(f) ? -static_cast<i64>(mag) : static_cast<i64>(mag);
    return true;
}

static bool IsIntegral(const JsValue& v)
{
    if (v.type != JsType::Number)
        return false;
    if (v.as.num.isInt)
        return true;
    const Sf32 f = v.as.num.fval;
    return !Sf32IsNaN(f) && !Sf32IsInf(f) && Sf32Equal(f, Sf32Floor(f));
}

static JsValue MathTrunc(const JsValue& v)
{
    if (IsIntegral(v))
        return v;
    const Sf32 f = v.as.num.fval;
    if (Sf32IsNaN(f) || Sf32IsInf(f))
        return v;
    const i64 mag = Sf32ToI32(Sf32Floor(Sf32Abs(f))); // a fraction implies |f| < 2^23
    return JsValue::Int(Sf32IsNegative(f) ? -mag : mag);
}

// Largest r with r^n <= v (n = 2 or 3).
static u64 IntRoot(u64 v, u32 n)
{
    u64 lo = 0;
    u64 hi = n == 2 ? 0xFFFFFFFFULL : 2097151ULL; // hi^n fits in 64 bits
    while (lo < hi)
    {
        const u64 mid = lo + (hi - lo + 1) / 2;
        const u64 p = n == 2 ? mid * mid : mid * mid * mid;
        if (p <= v)
            lo = mid;
        else
            hi = mid - 1;
    }
    return lo;
}

static Result<JsValue> MathHypot(Interp& I, const JsValue* args, u32 argc)
{
    // Integers first: 3,4 must give exactly 5.
    u64 sum = 0;
    bool exact = true;
    Sf32 largest = Sf32Zero();
    bool nan = false;
    bool inf = false;
    Sf32* mags = I.arena.NewArray<Sf32>(argc); // each argument is converted once
    if (argc != 0 && !mags)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < argc; ++i)
    {
        JS_TRY_ASSIGN(const JsValue v, ToNumber(I, args[i]));
        i64 n = 0;
        exact = exact && ExactInt(v, n) && n > -(1LL << 26) && n < (1LL << 26) && sum < (1ULL << 53);
        if (exact)
            sum += static_cast<u64>(n * n);
        const Sf32 mag = Sf32Abs(NumberToSf32(v));
        mags[i] = mag;
        inf = inf || Sf32IsInf(mag);
        nan = nan || Sf32IsNaN(mag);
        if (Sf32LessThan(largest, mag))
            largest = mag;
    }
    if (inf)
        return JsValue::Float(largest); // even beside a NaN
    if (nan)
        return JsValue::Float(Sf32QNaN());
    if (exact)
    {
        const u64 root = IntRoot(sum, 2);
        if (root * root == sum)
            return JsValue::Int(static_cast<i64>(root));
    }
    if (Sf32IsZero(largest))
        return JsValue::Int(0);
    // Scaled by the largest argument so that no square overflows.
    Sf32 total = Sf32Zero();
    for (u32 i = 0; i < argc; ++i)
    {
        const Sf32 q = Sf32Div(mags[i], largest);
        total = Sf32Add(total, Sf32Mul(q, q));
    }
    return JsValue::Float(Sf32Mul(largest, Sf32Sqrt(total)));
}

// log2 / log10 with an exact answer for the exact powers.
static JsValue MathLogBase(const JsValue& v, u32 base)
{
    i64 n = 0;
    if (ExactInt(v, n) && n > 0)
    {
        i64 power = 0;
        while (n % static_cast<i64>(base) == 0)
        {
            n /= static_cast<i64>(base);
            ++power;
        }
        if (n == 1)
            return JsValue::Int(power);
    }
    const Sf32 f = NumberToSf32(v);
    const u32 biased = (f.bits >> 23) & 0xFFu;
    if (base == 2 && !Sf32IsNegative(f) && (f.bits & 0x7FFFFFu) == 0 && biased != 0 && biased != 0xFFu)
        return JsValue::Int(static_cast<i64>(biased) - 127); // 0.5, 0.25, ...
    return JsValue::Float(Sf32Div(Sf32Log(f), Sf32Log(Sf32FromU32(base))));
}

static JsValue MathCbrt(const JsValue& v)
{
    i64 n = 0;
    if (ExactInt(v, n))
    {
        const u64 mag = static_cast<u64>(n < 0 ? -n : n);
        const i64 root = static_cast<i64>(IntRoot(mag, 3));
        if (static_cast<u64>(root * root * root) == mag)
            return JsValue::Int(n < 0 ? -root : root);
    }
    const Sf32 f = NumberToSf32(v);
    if (Sf32IsNaN(f) || Sf32IsInf(f))
        return JsValue::Float(f);
    const Sf32 root = Sf32Pow(Sf32Abs(f), Sf32Div(Sf32One(), Sf32FromU32(3)));
    return JsValue::Float(Sf32IsNegative(f) ? Sf32Neg(root) : root);
}

static bool IsOneOf(char c, const char* set)
{
    for (; *set; ++set)
        if (*set == c)
            return true;
    return false;
}

static constexpr char kUriReserved[] = ";/?:@&=+$,#";

static Result<JsValue> UriError(Interp& I)
{
    return ThrowError(I, "URIError", "URI malformed");
}

// A string value over an arena buffer the caller filled.
static Result<JsValue> OwnedStr(Interp& I, char* buf, u32 len)
{
    JsString* s = I.arena.New<JsString>();
    if (!s)
        return Err{ErrorCode::OutOfMemory};
    buf[len] = '\0';
    s->data = buf;
    s->len = len;
    return JsValue::Str(s);
}

// ECMA-262 19.2.6.5 Encode. `component` also escapes the reserved characters.
static Result<JsValue> UriEncode(Interp& I, const JsValue& v, bool component)
{
    JS_TRY_ASSIGN(const JsString* s, ToJsStringResult(I, v));
    const auto stays = [component](char c)
    {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || IsOneOf(c, "-_.!~*'()") ||
               (!component && IsOneOf(c, kUriReserved));
    };
    I.ChargeBulk(s->len); // every character is looked at, also when the string is malformed
    u64 need = 0;
    for (u32 i = 0; i < s->len; ++i)
    {
        // Strings are WTF-8: ED A0..BF starts a surrogate without its partner.
        if (static_cast<u8>(s->data[i]) == 0xEDu && i + 1u < s->len && static_cast<u8>(s->data[i + 1u]) >= 0xA0u)
            return UriError(I);
        need += stays(s->data[i]) ? 1u : 3u;
    }
    if (need >= 0xFFFFFFFFULL)
        return Err{ErrorCode::OutOfMemory};
    char* out = static_cast<char*>(I.arena.Alloc(need + 1u, 1));
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    u32 n = 0;
    for (u32 i = 0; i < s->len; ++i)
    {
        const char c = s->data[i];
        if (stays(c))
        {
            out[n++] = c;
            continue;
        }
        constexpr char kHex[] = "0123456789ABCDEF";
        out[n++] = '%';
        out[n++] = kHex[static_cast<u8>(c) >> 4];
        out[n++] = kHex[static_cast<u8>(c) & 15u];
    }
    return OwnedStr(I, out, n);
}

// The byte of a `%XX` at data[at], or -1.
static i32 PercentByte(const JsString* s, u32 at)
{
    if (at + 2u >= s->len || s->data[at] != '%')
        return -1;
    i32 v = 0;
    for (u32 i = 1; i <= 2; ++i)
    {
        const char c = s->data[at + i];
        i32 d = 0;
        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (c >= 'a' && c <= 'f')
            d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            d = c - 'A' + 10;
        else
            return -1;
        v = v * 16 + d;
    }
    return v;
}

// ECMA-262 19.2.6.6 Decode. The escaped bytes must be valid UTF-8: no overlong
// form, no surrogate, nothing above U+10FFFF. decodeURI keeps the escape of a
// reserved character.
static Result<JsValue> UriDecode(Interp& I, const JsValue& v, bool component)
{
    JS_TRY_ASSIGN(const JsString* s, ToJsStringResult(I, v));
    I.ChargeBulk(s->len);
    char* out = static_cast<char*>(I.arena.Alloc(static_cast<u64>(s->len) + 1u, 1));
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    u32 n = 0;
    u32 i = 0;
    while (i < s->len)
    {
        if (s->data[i] != '%')
        {
            out[n++] = s->data[i++];
            continue;
        }
        const i32 lead = PercentByte(s, i);
        if (lead < 0)
            return UriError(I);
        if (lead < 0x80)
        {
            const char c = static_cast<char>(lead);
            if (!component && IsOneOf(c, kUriReserved))
            {
                for (u32 k = 0; k < 3; ++k)
                    out[n++] = s->data[i + k];
            }
            else
            {
                out[n++] = c;
            }
            i += 3u;
            continue;
        }
        const u32 count = lead >= 0xF0 ? 4u : (lead >= 0xE0 ? 3u : 2u);
        if (lead < 0xC2 || lead > 0xF4)
            return UriError(I);
        for (u32 k = 0; k < count; ++k)
        {
            const i32 b = PercentByte(s, i);
            // The second byte's range rules out overlong forms and surrogates.
            i32 lo = k == 0 ? lead : 0x80;
            i32 hi = k == 0 ? lead : 0xBF;
            if (k == 1 && lead == 0xE0)
                lo = 0xA0;
            else if (k == 1 && lead == 0xED)
                hi = 0x9F;
            else if (k == 1 && lead == 0xF0)
                lo = 0x90;
            else if (k == 1 && lead == 0xF4)
                hi = 0x8F;
            if (b < lo || b > hi)
                return UriError(I);
            out[n++] = static_cast<char>(b);
            i += 3u;
        }
    }
    return OwnedStr(I, out, n);
}

static Result<JsValue> ArrSplice(Interp& I, const JsValue& recv, const JsValue* args, u32 argc)
{
    bool startHigh = false;
    bool startLow = false;
    JS_TRY_ASSIGN(const i64 start, ToIntResult(I, ArgOr(args, argc, 0), startHigh, startLow));
    bool countHigh = false;
    bool countLow = false;
    JS_TRY_ASSIGN(const i64 count, ToIntResult(I, ArgOr(args, argc, 1), countHigh, countLow));
    // Both conversions can run page code, so the array is read only from here on.
    JsObject* arr = recv.as.obj;
    if (arr->frozen)
        return ThrowTypeError(I, "Cannot modify a frozen array");
    const i64 len = static_cast<i64>(arr->length);
    i64 at = start < 0 ? len + start : start;
    if (startLow || at < 0)
        at = 0;
    if (startHigh || at > len)
        at = len;
    i64 remove = 0;
    if (argc == 1 || countHigh || count > len - at)
        remove = len - at;
    else if (argc > 1 && !countLow && count > 0)
        remove = count;
    if (argc == 0)
        remove = 0;
    const i64 insert = argc > 2 ? static_cast<i64>(argc) - 2 : 0;

    JsObject* out = ObjNew(I.arena, true);
    if (!out)
        return Err{ErrorCode::OutOfMemory};
    for (i64 k = 0; k < remove; ++k)
        if (!ArrPush(out, I.arena, arr->elems[at + k]))
            return Err{ErrorCode::OutOfMemory};
    if (remove == 0 && insert == 0)
        return JsValue::Obj(out);
    if (insert != remove)
        I.ChargeBulk(static_cast<u64>(len - at)); // the tail moves

    for (i64 k = remove; k < insert; ++k)
        if (!ArrPush(arr, I.arena, JsValue::Undefined()))
            return Err{ErrorCode::OutOfMemory};
    I.arena.NoteMutation(arr); // DP-13: stores the caller's values directly
    if (insert > remove)
    {
        for (i64 k = len; k > at + remove; --k)
            arr->elems[k - 1 + insert - remove] = arr->elems[k - 1];
    }
    else if (insert < remove)
    {
        for (i64 k = at + remove; k < len; ++k)
            arr->elems[k + insert - remove] = arr->elems[k];
        for (i64 k = len + insert - remove; k < len; ++k)
            arr->elems[k] = JsValue::Undefined();
        arr->length = static_cast<u32>(len + insert - remove);
    }
    for (i64 k = 0; k < insert; ++k)
        arr->elems[at + k] = args[k + 2];
    return JsValue::Obj(out);
}

static Result<JsValue> CallCoreGlobal(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsValue a0 = ArgOr(args, argc, 0);
    switch (id)
    {
    case kExtArrSplice:
        return ArrSplice(I, recv, args, argc);
    case kExtObjectCtor:
    {
        // GAP: a primitive argument comes back unwrapped, see StringCall.
        if (a0.type != JsType::Undefined && a0.type != JsType::Null)
            return a0;
        JsObject* o = NewPlainObject(I);
        if (!o)
            return Err{ErrorCode::OutOfMemory};
        return JsValue::Obj(o);
    }
    case kExtStringCtor:
        return StringCall(I, args, argc);
    case kExtNumberCtor:
        return argc == 0 ? Result<JsValue>{JsValue::Int(0)} : ToNumber(I, a0);
    case kExtBooleanCtor:
        return JsValue::Bool(ToBoolean(a0));
    case kExtEncodeUri:
    case kExtEncodeUriComponent:
        return UriEncode(I, a0, id == kExtEncodeUriComponent);
    case kExtDecodeUri:
    case kExtDecodeUriComponent:
        return UriDecode(I, a0, id == kExtDecodeUriComponent);
    // The Number predicates convert nothing: anything but a number is false.
    case kExtNumIsInteger:
        return JsValue::Bool(IsIntegral(a0));
    case kExtNumIsSafeInteger:
    {
        i64 n = 0;
        return JsValue::Bool(IsIntegral(a0) && ExactInt(a0, n) && n > -(1LL << 53) && n < (1LL << 53));
    }
    case kExtNumIsFinite:
        return JsValue::Bool(a0.type == JsType::Number &&
                             (a0.as.num.isInt || (!Sf32IsNaN(a0.as.num.fval) && !Sf32IsInf(a0.as.num.fval))));
    case kExtNumIsNaN:
        return JsValue::Bool(a0.type == JsType::Number && NumIsNaN(a0));
    case kExtMathHypot:
        return MathHypot(I, args, argc);
    default:
        break;
    }
    JS_TRY_ASSIGN(const JsValue num, ToNumber(I, a0));
    switch (id)
    {
    case kExtMathTrunc:
        return MathTrunc(num);
    case kExtMathSign:
    {
        const int cmp = NumCompare(num, JsValue::Int(0));
        return cmp == 2 || cmp == 0 ? num : JsValue::Int(cmp > 0 ? 1 : -1); // NaN and -0 stay
    }
    case kExtMathLog2:
        return MathLogBase(num, 2);
    case kExtMathLog10:
        return MathLogBase(num, 10);
    default: // kExtMathCbrt, the last id of the range
        return MathCbrt(num);
    }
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
    return (id >= kStrCharAt && id <= kStrSearch) || id == kExtStrAt || id == kExtStrCodePointAt || id == kExtStrSubstr;
}
static inline bool IsArrayReceiverNative(u16 id)
{
    return (id >= kArrPush && id <= kArrReduce) || (id >= kExtArrAt && id <= kExtArrSplice);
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
    const ArenaWorkGuard work(I);
    if (id >= kExtPromiseFirst && id <= kExtPromiseLast)
        return CallPromiseNative(I, id, recv, args, argc);
    if (IsStringReceiverNative(id) && recv.type != JsType::String)
        return ThrowTypeError(I, "String method called on incompatible receiver");
    if (IsArrayReceiverNative(id) && (recv.type != JsType::Object || recv.as.obj == nullptr || !recv.as.obj->isArray))
        return ThrowTypeError(I, "Array method called on incompatible receiver");
    if ((id == kArrPush || id == kArrPop || id == kArrShift || id == kArrUnshift || id == kArrReverse ||
         id == kExtArrSort) &&
        recv.as.obj->frozen)
        return ThrowTypeError(I, "Cannot modify a frozen array");
    if (id == kExtArrSplice || (id >= kExtCoreFirst && id <= kExtCoreLast))
        return CallCoreGlobal(I, id, recv, args, argc);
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
            u32 looked = 0;
            if (ParseIntPrefix(buf, n, radix, iv, looked))
                return JsValue::Int(iv);
            return JsValue::Float(Sf32QNaN());
        }
        if (v.type == JsType::String && v.as.str)
        {
            i64 iv = 0;
            u32 looked = 0;
            const bool parsed = ParseIntPrefix(v.as.str->data, v.as.str->len, radix, iv, looked);
            I.ChargeBulk(looked);
            if (parsed)
                return JsValue::Int(iv);
        }
        return JsValue::Float(Sf32QNaN());
    }
    case kParseFloat:
    {
        JsValue v = ArgOr(args, argc, 0);
        if (v.type == JsType::Number)
            return v;
        if (v.type == JsType::String && v.as.str)
        {
            bool isInt = false;
            i64 iv = 0;
            Sf32 fv = Sf32Zero();
            if (ParseFloatPrefix(I, v.as.str->data, v.as.str->len, isInt, iv, fv))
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
        return NumPow(ArgOr(args, argc, 0), ArgOr(args, argc, 1));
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
            I.ChargeBulk(a0.as.str->len);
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
    case kExtStrCodePointAt:
        return StrCodePointAt(I, recv, args, argc);
    case kExtStrSubstr:
        return StrSubstr(I, recv, args, argc);
    case kExtStrFromCodePoint:
        return StrFromCodePoint(I, args, argc);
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
        return m.matched ? MatchIndex(I, s, m.start) : JsValue::Int(-1);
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
        Result<JsValue> made = MakeRegExp(I, ps->data, ps->len, flags, flagsLen);
        // A runtime-built pattern that fails to compile is a catchable
        // SyntaxError (regex LITERALS still fail at parse time).
        if (!made && made.error() == ErrorCode::InvalidArgument)
            return ThrowError(I, "SyntaxError", "Invalid regular expression");
        return made;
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
    case kExtArrSort:
        return ArrSort(I, recv, args, argc);
    case kArrIsArray:
    {
        JsValue arg = ArgOr(args, argc, 0);
        return JsValue::Bool(IsArrayVal(arg));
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
        // instances render as /source/flags, an arguments object has its own tag;
        // plain objects yield "[object Object]".
        if (recv.type == JsType::Object && recv.as.obj && recv.as.obj->regexp)
        {
            char buf[256];
            u32 n = ValueToChars(recv, buf, static_cast<u32>(sizeof(buf)));
            return MakeStrVal(I.arena, buf, n);
        }
        if (recv.type == JsType::Object && recv.as.obj && recv.as.obj->isArguments)
            return MakeStrVal(I.arena, "[object Arguments]", 18);
        return MakeStrVal(I.arena, "[object Object]", 15);
    case kObjValueOf:
        // Object.prototype.valueOf returns `this` unchanged: a primitive
        // receiver passes through, an object receiver stays an object so
        // ToPrimitive falls on to toString.
        return recv;
    case kObjHasOwnProperty:
        return HasOwn(I, recv, ArgOr(args, argc, 0));
    case kExtObjFromEntries:
        return ObjFromEntries(I, args, argc);
    case kExtObjHasOwn:
        return HasOwn(I, ArgOr(args, argc, 0), ArgOr(args, argc, 1));
    case kExtObjIs:
        return ObjIs(I, args, argc);

    case kObjKeys:
    case kObjValues:
    case kObjEntries:
    {
        // Object.keys / values / entries(obj): own enumerable string-keyed
        // properties -- array indices / string indices first, then named
        // props in insertion order. Getters run (values / entries).
        JsObject* result = ObjNew(I.arena, true);
        if (!result)
            return Err{ErrorCode::OutOfMemory};
        const JsValue arg = ArgOr(args, argc, 0);
        if (arg.type == JsType::Null || arg.type == JsType::Undefined)
            return ThrowTypeError(I, "Cannot convert undefined or null to object");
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
        char num[12];
        if (arg.type == JsType::String && arg.as.str)
        {
            const u32 n = JsStrUnitLen(arg.as.str);
            for (u32 i = 0; i < n; ++i)
            {
                JsValue ch = JsValue::Undefined();
                if (id != kObjKeys)
                {
                    JS_TRY_ASSIGN(ch, JsStrSliceUnits(I, arg.as.str, i, i + 1u));
                }
                if (!pushEntry(num, U32Dec(i, num), ch))
                    return Err{ErrorCode::OutOfMemory};
            }
            return JsValue::Obj(result);
        }
        const JsObject* o = (arg.type == JsType::Object)                  ? arg.as.obj
                            : (arg.type == JsType::Function && arg.as.fn) ? arg.as.fn->props
                                                                          : nullptr;
        if (!o)
            return JsValue::Obj(result);
        if (o->isArray)
            for (u32 i = 0; i < o->length; ++i)
                if (!pushEntry(num, U32Dec(i, num), o->elems[i]))
                    return Err{ErrorCode::OutOfMemory};
        ChargeOwnSlots(I, o);
        for (const PropChunk* c = o->head; c; c = c->next)
            for (u32 i = 0; i < PropChunk::kSlots; ++i)
            {
                const Prop& pr = c->slots[i];
                if (!pr.used || pr.symId != 0 || (pr.attrs & kPropNonEnum))
                    continue;
                JsValue val = JsValue::Undefined();
                if (id != kObjKeys)
                {
                    JS_TRY_ASSIGN(val, ReadSlot(I, pr, arg));
                }
                if (!pushEntry(pr.key, pr.keyLen, val))
                    return Err{ErrorCode::OutOfMemory};
            }
        return JsValue::Obj(result);
    }

    case kObjAssign:
    {
        // Object.assign(target, ...sources): own enumerable props (string
        // and symbol keyed) are read with getters and written with [[Set]]
        // semantics (setters run, read-only props are skipped).
        const JsValue targetV = ArgOr(args, argc, 0);
        if (targetV.type == JsType::Null || targetV.type == JsType::Undefined)
            return ThrowTypeError(I, "Cannot convert undefined or null to object");
        if (targetV.type != JsType::Object && targetV.type != JsType::Function)
            return targetV;
        char num[12];
        for (u32 a = 1; a < argc; ++a)
        {
            const JsValue src = args[a];
            if (src.type == JsType::String && src.as.str)
            {
                const u32 n = JsStrUnitLen(src.as.str);
                for (u32 i = 0; i < n; ++i)
                {
                    JS_TRY_ASSIGN(JsValue ch, JsStrSliceUnits(I, src.as.str, i, i + 1u));
                    JS_TRY(SetMember(I, targetV, num, U32Dec(i, num), ch));
                }
                continue;
            }
            const JsObject* so = (src.type == JsType::Object)                  ? src.as.obj
                                 : (src.type == JsType::Function && src.as.fn) ? src.as.fn->props
                                                                               : nullptr;
            if (!so)
                continue;
            if (so->isArray)
                for (u32 i = 0; i < so->length; ++i)
                    JS_TRY(SetMember(I, targetV, num, U32Dec(i, num), so->elems[i]));
            ChargeOwnSlots(I, so);
            for (const PropChunk* c = so->head; c; c = c->next)
                for (u32 i = 0; i < PropChunk::kSlots; ++i)
                {
                    const Prop& pr = c->slots[i];
                    if (!pr.used || (pr.attrs & kPropNonEnum))
                        continue;
                    JS_TRY_ASSIGN(JsValue val, ReadSlot(I, pr, src));
                    if (pr.symId != 0)
                    {
                        JsObject* to = PropsOf(I, targetV);
                        if (!to || !ObjSetSym(to, I.arena, pr.symId, val, PropMeter(I)))
                            return Err{ErrorCode::OutOfMemory};
                    }
                    else
                    {
                        JS_TRY(SetMember(I, targetV, pr.key, pr.keyLen, val));
                    }
                }
        }
        return targetV;
    }

    case kFnCall:
    case kFnApply:
    case kFnBind:
        return Es6Native(I, id, recv, args, argc);

    default:
        if (id >= kExtIterToArray && id <= kExtUriErrorCtor && id != kExtStrFromCodePoint && id != kExtStrCodePointAt &&
            id != kExtStrSubstr)
            return Es6Native(I, id, recv, args, argc);
        return Err{ErrorCode::Unsupported};
    }
}

} // namespace duetos::web::js
