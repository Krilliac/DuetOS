#pragma once

#include "util/result.h"
#include "util/soft_double.h"
#include "util/types.h"

/*
 * DuetOS — kernel/web/js: the JS value model.
 *
 * NUMBER REPRESENTATION:
 *   A JS Number is an IEEE-754 binary64. The kernel is built without
 *   floating point registers, so the arithmetic is integer code
 *   (`Sf64`, util/soft_double.h). To keep loop counters and indices
 *   fast, JsValue stores a number in one of two forms, and every number
 *   has exactly ONE of them:
 *     isInt   an integer with magnitude <= 2^53, except -0
 *     !isInt  everything else: fractions, larger values, -0, the
 *             infinities, NaN
 *   JsValue::Float picks the form, so a caller may pass it any result.
 *   Code that asks "is this an integer index?" need only look at isInt.
 *
 * Strings, objects, arrays, and functions are arena-allocated and
 * referred to by pointer. JsValue is a small trivially-copyable tag +
 * union, safe to pass by value and store in the arena.
 */

namespace duetos::web::js
{

using duetos::core::Sf64;

class Arena;
struct JsObject;
struct AstNode;
struct Env;
struct Interp;
struct JsValue;

// The number `f` in its one stored form (see the top of this file).
JsValue NumberFromF64(Sf64 f);

// ---- host embedding (DOM bindings etc.) ----
//
// A native C++ callback invoked when JS calls a host function value.
// `recv` is the method receiver (the host object the method was read
// from), `args`/`argc` the JS-evaluated arguments, `ctx` the opaque
// pointer the host stashed on the JsFunction at creation time. The
// engine dispatches these when JsFunction::nativeId == kNativeCallback
// (see builtins.h). Returns a Result so the host can surface errors
// through the same Result<> channel the rest of the engine uses.
using JsNativeCall = duetos::core::Result<JsValue> (*)(Interp& I, const JsValue& recv, const JsValue* args, u32 argc,
                                                       void* ctx);

// Host property get/set hooks attached to a host JsObject. `Get`
// resolves a member name to a value (return Undefined for a miss).
// `Set` returns true if it handled the write (false => fall back to
// the plain property map). Both reach the backing C++ object via
// `self->hostData`.
using JsHostGet = duetos::core::Result<JsValue> (*)(Interp& I, JsObject* self, const char* key, u32 keyLen);
using JsHostSet = duetos::core::Result<bool> (*)(Interp& I, JsObject* self, const char* key, u32 keyLen,
                                                 const JsValue& v);

enum class JsType : u8
{
    Undefined = 0,
    Null,
    Boolean,
    Number,
    String,
    Object, // plain object OR array (JsObject::isArray distinguishes)
    Function,
    Symbol,
};

// Well-known symbol IDs (user-created Symbol() calls allocate IDs >= 16).
inline constexpr u32 kSymToPrimitive = 1;
inline constexpr u32 kSymIterator = 2;

// A JS Symbol primitive: unique identity by `id`, optional arena-owned description.
struct JsSymbol
{
    u32 id;
    const char* desc; // nullable; NUL-terminated when non-null
    u32 descLen;
};

// A heap string: length-prefixed, arena-allocated, NUL-terminated for
// convenience. Not interned.
//
// STRING MODEL: storage is WTF-8 (UTF-8 that may also carry a lone
// UTF-16 surrogate as a 3-byte ED A0..BF xx sequence), but every
// JS-visible position and length is in UTF-16 CODE UNITS, exactly as
// the language specifies: an astral code point (4 UTF-8 bytes) counts
// as 2 units, a BMP code point (1..3 bytes) as 1. web/js/utf16.h maps
// between unit indices and byte offsets; `unitLen`/`unitState` cache
// the unit length (state 0 = not yet computed, 1 = pure ASCII so
// units == bytes, 2 = non-ASCII and unitLen is valid). `seekUnit` /
// `seekByte` remember the character last looked up in a non-ASCII string (its
// first unit and first byte), so reading near it does not start over.
struct JsString
{
    const char* data; // arena-owned, NUL-terminated
    u32 len;          // BYTES (not code units)
    mutable u32 unitLen = 0;
    mutable u8 unitState = 0;
    // 1 = this header is the `s` of a JsOwnedStr (object.h): one variable slot
    // references it and nothing else does. Cleared when the variable is read.
    mutable u8 owned = 0;
    mutable u32 seekUnit = 0;
    mutable u32 seekByte = 0;
};

static_assert(sizeof(JsString) == 32, "JsString::owned fits in the padding");

// A closure: an AST function/arrow node + the lexical environment it
// captured at definition time.
struct JsFunction
{
    const AstNode* node; // FunctionExpr / ArrowExpr / FunctionDecl body
    Env* closure;        // captured environment (lexical scope chain)
    // Native builtins set `native` non-null and ignore node/closure.
    // The dispatcher (NativeId) selects which C++ routine runs.
    u16 nativeId; // 0 == not native; see builtins.h NativeFn enum
    const char* name;

    // Host-callback dispatch. When nativeId == kNativeCallback the
    // interpreter calls `nativeCall(I, recv, args, argc, nativeCtx)`
    // instead of the closed builtin switch — this is how DOM methods
    // (getElementById, appendChild, …) plug C++ into JS without
    // growing the NativeFn enum. nativeCtx carries per-method state.
    JsNativeCall nativeCall = nullptr;
    void* nativeCtx = nullptr;

    // Functions are objects: `props` holds own properties (`prototype`,
    // class statics, ad-hoc `f.x = 1`). Created lazily on first write or
    // first `prototype` read; for a class constructor its `proto` link is
    // the parent class's props so statics inherit.
    JsObject* props = nullptr;
    // Class constructor: the Ast::Class node (instance fields to run at
    // construction). Null for ordinary functions.
    const AstNode* cls = nullptr;
    // kFnKind* (see below).
    u8 fnKind = 0;
    // nativeCall tells the arena itself (Poison / RetainOutside /
    // NoteMutation) when it keeps a JsValue in C++ state. Left false, the
    // interpreter assumes that every call keeps something, and the memory of
    // the calling scope stays allocated.
    bool hostNotes = false;
};

// JsFunction::fnKind values.
inline constexpr u8 kFnPlain = 0;        // ordinary function / arrow / native
inline constexpr u8 kFnClassBase = 1;    // class constructor without `extends`
inline constexpr u8 kFnClassDerived = 2; // class constructor with `extends`
inline constexpr u8 kFnMethod = 3;       // class/object method, getter, setter: not constructible
inline constexpr u8 kFnBound = 4;        // Function.prototype.bind result (nativeCtx = JsBoundFn*)

struct JsValue
{
    JsType type;

    union
    {
        bool boolean;
        struct
        {
            bool isInt; // true: use ival; false: use fval
            i64 ival;
            Sf64 fval;
        } num;
        JsString* str;
        JsObject* obj; // Object or Array
        JsFunction* fn;
        JsSymbol* sym;
    } as;

    // ---- constructors (value semantics) ----
    static JsValue Undefined()
    {
        JsValue v{};
        v.type = JsType::Undefined;
        return v;
    }
    static JsValue Null()
    {
        JsValue v{};
        v.type = JsType::Null;
        return v;
    }
    static JsValue Bool(bool b)
    {
        JsValue v{};
        v.type = JsType::Boolean;
        v.as.boolean = b;
        return v;
    }
    static JsValue Int(i64 n)
    {
        JsValue v{};
        v.type = JsType::Number;
        v.as.num.isInt = true;
        v.as.num.ival = n;
        return v;
    }
    static JsValue Float(Sf64 f) { return NumberFromF64(f); }
    static JsValue Str(JsString* s)
    {
        JsValue v{};
        v.type = JsType::String;
        v.as.str = s;
        return v;
    }
    static JsValue Obj(JsObject* o)
    {
        JsValue v{};
        v.type = JsType::Object;
        v.as.obj = o;
        return v;
    }
    static JsValue Fn(JsFunction* f)
    {
        JsValue v{};
        v.type = JsType::Function;
        v.as.fn = f;
        return v;
    }
    static JsValue Sym(JsSymbol* s)
    {
        JsValue v{};
        v.type = JsType::Symbol;
        v.as.sym = s;
        return v;
    }

    bool IsNumber() const { return type == JsType::Number; }
    bool IsCallable() const { return type == JsType::Function; }
};

// -------- number helpers (the tagged-number arithmetic core) --------

// The binary64 value of a number; NaN for any other type.
Sf64 NumberToF64(const JsValue& v);

// Arithmetic on two JS numbers (both operands must be numbers). Integer
// operands with an integer result stay integers throughout.
JsValue NumAdd(const JsValue& a, const JsValue& b);
JsValue NumSub(const JsValue& a, const JsValue& b);
JsValue NumMul(const JsValue& a, const JsValue& b);
JsValue NumDiv(const JsValue& a, const JsValue& b);
JsValue NumMod(const JsValue& a, const JsValue& b);
JsValue NumNeg(const JsValue& a);
// `**` / Math.pow.
JsValue NumPow(const JsValue& base, const JsValue& exp);
// ECMA-262 7.1.7 ToUint32 of a number (ToInt32 is the same bits as an i32).
u32 NumToU32(const JsValue& v);

// Number ordering: -1 a<b, 0 a==b, 1 a>b, 2 unordered (NaN).
int NumCompare(const JsValue& a, const JsValue& b);

// True if the number is NaN (only fval can be NaN; ints never are).
bool NumIsNaN(const JsValue& v);

// Truthiness per JS: 0/NaN/""/null/undefined/false are falsy.
bool ToBoolean(const JsValue& v);

} // namespace duetos::web::js
