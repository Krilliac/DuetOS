#pragma once

#include "util/result.h"
#include "web/js/interp.h"
#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: builtin function/object registry.
 *
 * Native functions are JsFunctions with nativeId != 0. The interpreter
 * dispatches them through CallNative. String/Array "methods" are also
 * native functions, bound to a receiver at member-access time.
 */

namespace duetos::web::js
{

using duetos::core::Result;

// Native function identifiers. 0 is reserved for "not native".
//
// kNativeCallback is a reserved sentinel: a JsFunction carrying it is
// dispatched through its `nativeCall` C++ callback pointer rather than
// the closed switch in CallNative. Host embedders (the DOM bindings in
// js_dom.cpp) use it to expose arbitrary native methods without
// growing this enum. It sits at the top of the u16 space so it can
// never collide with a real builtin id.
enum NativeFn : u16
{
    kNativeNone = 0,
    // global
    kConsoleLog,
    kParseInt,
    kParseFloat,
    kIsNaN,
    kIsFinite,
    // Math.*
    kMathFloor,
    kMathCeil,
    kMathAbs,
    kMathMax,
    kMathMin,
    kMathPow,
    kMathSqrt,
    kMathRound,
    kMathRandom,
    kMathSin,
    kMathCos,
    kMathTan,
    kMathLog,
    kMathExp,
    // Number.prototype.*  (receiver = the number)
    kNumToFixed,
    kNumToString,
    // String.prototype.*  (receiver = the string)
    kStrCharAt,
    kStrCharCodeAt,
    kStrIndexOf,
    kStrLastIndexOf,
    kStrSlice,
    kStrSubstring,
    kStrToUpper,
    kStrToLower,
    kStrSplit,
    kStrReplace,
    kStrReplaceAll,
    kStrTrim,
    kStrTrimStart,
    kStrTrimEnd,
    kStrStartsWith,
    kStrEndsWith,
    kStrIncludes,
    kStrRepeat,
    kStrPadStart,
    kStrPadEnd,
    kStrMatch,
    kStrSearch,
    // String.* statics
    kStrFromCharCode,
    // RegExp.prototype.*  (receiver = the regex object)
    kReTest,
    kReExec,
    kRegExpCtor, // RegExp(pattern[, flags]) free/constructor call
    // Array.prototype.*  (receiver = the array)
    kArrPush,
    kArrPop,
    kArrShift,
    kArrUnshift,
    kArrJoin,
    kArrIndexOf,
    kArrIncludes,
    kArrSlice,
    kArrConcat,
    kArrReverse,
    kArrMap,
    kArrFilter,
    kArrForEach,
    kArrFind,
    kArrFindIndex,
    kArrSome,
    kArrEvery,
    kArrReduce,
    // Array.* statics + ctor
    kArrIsArray,
    kArrCtor,
    // Symbol ctor + prototype
    kSymbolCtor,
    kSymToString,
    // Error / TypeError / RangeError ctors + prototype
    kErrorCtor,
    kTypeErrorCtor,
    kRangeErrorCtor,
    kErrToString,
    // JSON.*
    kJsonStringify,
    kJsonParse,
    // Object.prototype.*  (receiver = the object)
    kObjToString,
    kObjValueOf,
    kObjHasOwnProperty,
    // Object.* statics (receiver = undefined; arg[0] = the object)
    kObjKeys,
    kObjValues,
    kObjEntries,
    kObjAssign,
    // Date — ctor (new Date / Date()), the Date.now / Date.parse / Date.UTC
    // statics, and the UTC getters/setters (receiver = the Date object
    // carrying JsObject::dateMs).
    kDateCtor,
    kDateNow,
    kDateParse,
    kDateUTC,
    kDateGetTime,
    kDateGetFullYear,
    kDateGetMonth,
    kDateGetDate,
    kDateGetDay,
    kDateGetHours,
    kDateGetMinutes,
    kDateGetSeconds,
    kDateGetMilliseconds,
    kDateSetTime,
    kDateSetFullYear,
    kDateSetMonth,
    kDateSetDate,
    kDateSetHours,
    kDateSetMinutes,
    kDateSetSeconds,
    kDateSetMilliseconds,
    kDateToISOString,
    // Function.prototype.call / apply / bind (receiver = the function).
    // The interpreter unwraps call/apply/bound functions in its call frame
    // so JS -> JS calls through them stay on the iterative frame stack.
    kFnCall,
    kFnApply,
    kFnBind,
    // Sentinel: dispatch via JsFunction::nativeCall (host embedding).
    // Parked at the top of the u16 space so it never collides with a
    // real builtin id added above.
    kNativeCallback = 0xFFFF,
};

// Install all builtins into I.global. Implemented in builtins.cpp.
Result<void> InstallBuiltins(Interp& I);

// Compile `src`/`flags` into a RegExp object (a JsObject tagged with a
// JsRegExp). Used by the interpreter for a `/pattern/flags` literal and by
// the `new RegExp(...)`-style path. Returns InvalidArgument on a bad
// pattern/flag. Implemented in builtins.cpp.
Result<JsValue> MakeRegExp(Interp& I, const char* src, u32 srcLen, const char* flags, u32 flagsLen);

// Member resolution for primitives & builtin objects. Returns a bound
// native function for methods, or a value for properties (e.g.
// String.length, Array.length). Implemented in builtins.cpp.
Result<JsValue> GetMemberImpl(Interp& I, const JsValue& obj, const char* key, u32 keyLen);

// Dispatch a native call. `recv` is the method receiver (or undefined
// for free functions). Implemented in builtins.cpp.
Result<JsValue> CallNative(Interp& I, u16 nativeId, const JsValue& recv, const JsValue* args, u32 argc);

// Date.prototype.toString and the other text forms, see builtins.cpp.
inline constexpr u16 kExtDateTextFirst = 0x80F0u;

// Number and Math functions outside the enum above, in one range with
// kMathFloor .. kNumToString (number.cpp).
inline constexpr u16 kExtNumberFirst = 0x80E0u;
inline constexpr u16 kExtNumToPrecision = 0x80E0u;
inline constexpr u16 kExtNumToExponential = 0x80E1u;
inline constexpr u16 kExtNumIsInteger = 0x80E2u;
inline constexpr u16 kExtNumIsSafeInteger = 0x80E3u;
inline constexpr u16 kExtNumIsFinite = 0x80E4u;
inline constexpr u16 kExtNumIsNaN = 0x80E5u;
inline constexpr u16 kExtMathHypot = 0x80E6u;
inline constexpr u16 kExtMathTrunc = 0x80E7u;
inline constexpr u16 kExtMathSign = 0x80E8u;
inline constexpr u16 kExtMathLog2 = 0x80E9u;
inline constexpr u16 kExtMathLog10 = 0x80EAu;
inline constexpr u16 kExtMathCbrt = 0x80EBu;
inline constexpr u16 kExtNumberLast = kExtMathCbrt;
Result<JsValue> CallNumberNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc);

} // namespace duetos::web::js
