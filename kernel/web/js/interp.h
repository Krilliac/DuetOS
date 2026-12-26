#pragma once

#include "util/result.h"
#include "web/js/arena.h"
#include "web/js/ast.h"
#include "web/js/object.h"
#include "web/js/regexp.h"
#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: interpreter internals shared by interp.cpp
 * and builtins.cpp. Not part of the public API (engine.h).
 *
 * NOTE on the local TRY macros below: the kernel-wide RESULT_TRY_ASSIGN
 * pastes a fixed `_resta___LINE__` identifier (it does NOT expand
 * __LINE__), so it can only appear once per scope. The interpreter
 * needs several propagations inside one scope (an expression with two
 * sub-evaluations, etc.), so we define JS_TRY / JS_TRY_ASSIGN that use
 * __COUNTER__ to mint a unique temporary name per use.
 */

// Two-level expansion so __COUNTER__ actually expands before paste.
#define JS_TRY_CAT2(a, b) a##b
#define JS_TRY_CAT(a, b) JS_TRY_CAT2(a, b)

// Inner forms take an already-unique temporary name so the expression
// is evaluated exactly once.
#define JS_TRY_IMPL(tmp, expr)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        auto tmp = (expr);                                                                                             \
        if (!tmp)                                                                                                      \
            return ::duetos::core::Err{tmp.error(), tmp.location()};                                                   \
    } while (0)

#define JS_TRY_ASSIGN_IMPL(tmp, decl, expr)                                                                            \
    auto tmp = (expr);                                                                                                 \
    if (!tmp)                                                                                                          \
        return ::duetos::core::Err{tmp.error(), tmp.location()};                                                       \
    decl = tmp.take() // NOLINT(bugprone-macro-parentheses)

#define JS_TRY(expr) JS_TRY_IMPL(JS_TRY_CAT(_jstry_, __COUNTER__), expr)
#define JS_TRY_ASSIGN(decl, expr) JS_TRY_ASSIGN_IMPL(JS_TRY_CAT(_jsta_, __COUNTER__), decl, expr)

namespace duetos::web::js
{

using duetos::core::ErrorCode;
using duetos::core::Result;

// Append-only console buffer the interpreter writes into; the engine
// hands the final NUL-terminated contents back to the caller.
struct ConsoleBuf
{
    char* data;
    u32 cap;
    u32 len;

    void PutC(char c)
    {
        if (len + 1 < cap)
            data[len++] = c;
    }
    void Put(const char* s, u32 n)
    {
        for (u32 i = 0; i < n; ++i)
            PutC(s[i]);
    }
    void PutZ(const char* s);
};

// Completion signals propagated up the tree walk without C++
// exceptions (kernel: -fno-exceptions). Every Eval* returns a Result
// whose value is the completion; the Flow tells the statement loop
// whether to break/continue/return.
enum class Flow : u8
{
    Normal,
    Break,
    Continue,
    Return,
};

// Maximum C++ native-reentry depth (e.g. ToPrimitive -> native toString ->
// ToPrimitive, or nested Array.map -> JS -> Array.map) to prevent kernel
// stack exhaustion via pure-C++ re-entrant loops.
inline constexpr u32 kMaxNativeReentry = 32;

struct EvalFrame;

enum class PrimHint : u8
{
    Default = 0,
    Number,
    String,
};

struct Microtask;
struct Coroutine;

struct Interp
{
    Arena& arena;
    ConsoleBuf& console;
    Env* global;

    // Shared Object.prototype — the default [[Prototype]] handed to
    // every plain object (see NewPlainObject). Installed by
    // InstallBuiltins; null before that (the engine creates no plain
    // objects before builtins are installed).
    JsObject* objectProto = nullptr;

    // Array.prototype, once a script has asked for it (builtins.cpp
    // ArrayPrototype); null until then.
    JsObject* arrayProto = nullptr;

    // Shared Error.prototype (inherits Object.prototype, carries toString).
    JsObject* errorProto = nullptr;

    // Well-known Symbol.toPrimitive / Symbol.iterator instances and the
    // user-symbol id counter.
    JsSymbol* symToPrimitive = nullptr;
    JsSymbol* symIterator = nullptr;
    u32 nextSymbolId = 16;

    // The Break / Continue node whose completion is propagating (its
    // str/strLen is the target label, null for an unlabelled jump).
    // Meaningful only while flow is Break or Continue.
    const AstNode* flowTarget = nullptr;

    // Arena-backed dynamic execution frame & call-argument stacks.
    // Chunks are allocated lazily out of I.arena so JS recursion runs
    // iteratively in O(1) native C++ stack space and teardown frees
    // everything cleanly with zero leaks. `frameArenaStamp`/`argArenaStamp`
    // detect an in-place arena rewind (as in JsDomContext::Create).
    EvalFrame** frameChunks = nullptr;
    u32 frameChunkCount = 0;
    u32 frameTop = 0;
    const u8* frameArenaBase = nullptr;
    u64 frameArenaStamp = 0;

    JsValue** argChunks = nullptr;
    u32 argChunkCount = 0;
    u32 argTop = 0;
    const u8* argArenaBase = nullptr;
    u64 argArenaStamp = 0;

    // Generators and async functions (coroutine.h): the body that is running
    // now, whether RunVm returned because it suspended, the value that unwinds
    // a body for generator.return(), and the prototype of generator objects.
    Coroutine* curCo = nullptr;
    bool coSuspended = false;
    JsObject* coReturnMarker = nullptr;
    JsObject* generatorProto = nullptr;

    // Reusable RegExp VM scratch buffers (cached in I.arena across matches).
    ReScratch reScratch{};

    // Map / Set / WeakMap / WeakSet (web/js/collections.h, indexed by CollKind):
    // the constructors, and their prototypes once a page has used them.
    JsFunction* collectionCtors[4] = {};
    JsObject* collectionProtos[4] = {};

    // Promise job queue (web/js/promise.h): FIFO + free list of drained nodes.
    JsObject* promiseProto = nullptr;
    Microtask* mtHead = nullptr;
    Microtask* mtTail = nullptr;
    Microtask* mtFree = nullptr;
    u32 mtCount = 0;
    bool mtDraining = false;

    u64 stepBudget; // decremented each evaluated node; 0 => Timeout
    u32 depth;      // current JS call depth
    u32 maxDepth;
    u32 nativeDepth = 0; // current C++ native-reentry depth (capped at kMaxNativeReentry)

    // Set when a Flow::Return propagates so the caller can read it.
    JsValue returnValue;
    Flow flow;

    // Catchable-exception channel. A `throw expr` or engine-thrown
    // TypeError / RangeError sets pendingThrow to the thrown JS value,
    // sets hasPendingThrow, and returns an Err so the throw rides the
    // existing Err-unwind path up to the nearest `try`. `hasPendingThrow`
    // is THE discriminator between a catchable JS throw and an uncatchable
    // engine fault (Timeout / OutOfMemory / native-stack guard): `catch`
    // clears+binds ONLY when hasPendingThrow is true, so a runaway-loop
    // Timeout propagates straight THROUGH try/catch/finally uncaught.
    JsValue pendingThrow;
    bool hasPendingThrow = false;

    // Items handled by engine loops since the last whole step (0..63).
    u32 bulkItems = 0;

    Interp(Arena& a, ConsoleBuf& c) : arena(a), console(c), global(nullptr) {}

    bool Tick()
    {
        if (stepBudget == 0)
            return false;
        --stepBudget;
        return true;
    }

    // Charge work an engine loop does on behalf of the page: 1 step per 64
    // items, remainder carried over, so a script cannot buy a long scan for
    // the price of one call. Returns false when the budget is spent. The
    // budget saturates at 0, so a caller whose single pass is short may ignore
    // the result: the next Tick() raises the Timeout.
    bool ChargeBulk(u64 items)
    {
        const u64 total = items + bulkItems;
        bulkItems = static_cast<u32>(total & 63u);
        const u64 steps = total / 64u;
        stepBudget = steps < stepBudget ? stepBudget - steps : 0;
        return stepBudget != 0;
    }
};

// Bytes of string scan or arena growth that count as one ChargeBulk item.
inline constexpr u32 kBulkBytesPerItem = 8;

// Property maps are linear chunk chains. Ordinary lookups stay free: one
// operation is charged for slots once it has looked at more than this many
// along the whole prototype chain, and for key bytes from kFreeKeyBytes on.
inline constexpr u32 kFreePropScan = 256;
inline constexpr u32 kFreeKeyBytes = 64;

// Meters the lookups of one operation and charges them when it goes out of
// scope. Pass it as the `work` argument; for a single lookup a temporary does
// (`ObjHas(o, k, n, PropMeter(I))`).
class PropMeter
{
  public:
    enum Mode : u8
    {
        kSlotsAndKeys,
        kKeysOnly, // the caller charges the slots itself
    };
    explicit PropMeter(Interp& interp, Mode mode = kSlotsAndKeys) : I(interp), m_mode(mode) {}
    ~PropMeter()
    {
        if (m_mode == kSlotsAndKeys && m_work.slots > kFreePropScan)
            I.ChargeBulk(m_work.slots);
        if (m_work.keyBytes >= kFreeKeyBytes)
            I.ChargeBulk(m_work.keyBytes / kBulkBytesPerItem);
    }
    operator PropWork*() { return &m_work; }
    PropMeter(const PropMeter&) = delete;
    PropMeter& operator=(const PropMeter&) = delete;

  private:
    Interp& I;
    PropWork m_work{};
    Mode m_mode;
};

// A variable lookup costs the same way, over every scope up to the one that has
// the name.
using ScopeMeter = PropMeter;

// Charges a walk over all own slots of `o` (keys, copy, freeze). Slots of
// deleted properties stay in the chain, so propCount would be too low.
inline void ChargeOwnSlots(Interp& I, const JsObject* o)
{
    u64 slots = 0;
    for (const PropChunk* c = o ? o->head : nullptr; c; c = c->next)
        slots += PropChunk::kSlots;
    I.ChargeBulk(slots);
}

// True when `target` is `from` or on its prototype chain; one item per link.
inline bool ProtoChainHas(Interp& I, const JsObject* from, const JsObject* target)
{
    u64 links = 0;
    const JsObject* cur = from;
    for (; cur && cur != target; cur = cur->proto)
        ++links;
    I.ChargeBulk(links);
    return cur != nullptr;
}

// Charges the JS-arena bytes a native call or a host hook leaves behind. Every
// builtin that copies, slices, enumerates or serialises allocates its result,
// so this one guard at the dispatch point meters them all.
struct ArenaWorkGuard
{
    Interp& I;
    const u64 before;
    explicit ArenaWorkGuard(Interp& interp) : I(interp), before(interp.arena.Used()) {}
    ~ArenaWorkGuard()
    {
        const u64 after = I.arena.Used();
        if (after > before)
            I.ChargeBulk((after - before) / kBulkBytesPerItem);
    }
    ArenaWorkGuard(const ArenaWorkGuard&) = delete;
    ArenaWorkGuard& operator=(const ArenaWorkGuard&) = delete;
};

// DP-13: call before a host callback / a property hook of a host object.
inline void NoteHostCall(Interp& I, const JsFunction* fn)
{
    if (!fn->hostNotes)
        I.arena.Poison();
}
inline void NoteHostHook(Interp& I, const JsObject* o)
{
    if (!HostKindNotes(o->hostKind))
        I.arena.Poison();
}

// Function.prototype.bind payload (JsFunction::nativeCtx of a kFnBound
// function). Arena-owned; `args` holds `argc` pre-bound arguments.
struct JsBoundFn
{
    JsFunction* target;
    JsValue thisVal;
    JsValue* args;
    u32 argc;
    // ECMA-262 20.2.3.2: max(0, target length - bound arguments), computed
    // once when bind() runs so that reading it never walks the chain.
    i64 length;
};

// ---- iteration protocol (builtins.cpp) ----
//
// A cursor over any iterable. Arrays and strings take index fast paths
// (arrays have no patchable prototype in this engine, so the default
// array iterator is the only possible one); everything else goes through
// obj[Symbol.iterator]() / next(). Host objects without Symbol.iterator
// but with a numeric `length` iterate as array-likes (DOM collections are
// iterable in real browsers).
inline constexpr u8 kIterArray = 1;
inline constexpr u8 kIterString = 2; // idx = BYTE offset; yields whole code points
inline constexpr u8 kIterGeneric = 3;
inline constexpr u8 kIterArrayLike = 4;

struct IterCursor
{
    u8 kind = 0;
    JsValue src{}; // array / string / array-like
    u32 idx = 0;
    JsValue iter{}; // generic: iterator object
    JsValue next{}; // generic: its next() method
};

// GetIterator: TypeError ("... is not iterable") for a non-iterable.
Result<void> IterOpen(Interp& I, const JsValue& v, IterCursor& c);
// IteratorStep: true + *out when a value was produced, false when done. With
// `sent` (`yield*`) it is what next() gets, and *out is also set when done.
Result<bool> IterStep(Interp& I, IterCursor& c, JsValue& out, const JsValue* sent = nullptr);
// IteratorClose for an early exit (break/return): calls iter.return().
Result<void> IterClose(Interp& I, IterCursor& c);
// Drain an iterable into a fresh array (spread / destructuring / Array.from).
Result<JsObject*> IterToArray(Interp& I, const JsValue& v);
// for-in key list: own then inherited enumerable string keys (deduped).
Result<JsObject*> ForInKeys(Interp& I, const JsValue& v);
// CopyDataProperties (object spread / rest): own enumerable props of `src`
// (getters invoked) onto `target`, skipping keys present in `excluded`
// (an array of key strings, nullable).
Result<void> CopyDataProperties(Interp& I, JsObject* target, const JsValue& src, const JsObject* excluded);
// `key in obj` and `v instanceof ctor`.
Result<bool> HasPropertyOp(Interp& I, const JsValue& obj, const JsValue& key);
Result<bool> InstanceOfOp(Interp& I, const JsValue& v, const JsValue& ctor);
// The lazily created own-property object of a function (never null unless
// the arena is exhausted).
JsObject* FunctionProps(Interp& I, JsFunction* fn);
// F.prototype as an object (lazily created for ordinary functions), or
// nullptr when F has no object-valued prototype.
JsObject* FunctionPrototypeObject(Interp& I, JsFunction* fn);
// [[Set]] obj.key = v through accessors / read-only checks (interp.cpp).
Result<JsValue> SetMember(Interp& I, const JsValue& obj, const char* key, u32 keyLen, const JsValue& v);
// ES2023 ToPropertyKey into a string or symbol JsValue (ints stringified).
Result<JsValue> ToPropertyKeyValue(Interp& I, const JsValue& v);
// Substring by UTF-16 code-unit range [us, ue) of a WTF-8 string (a split
// surrogate pair yields its lone half). Defined in builtins.cpp.
Result<JsValue> JsStrSliceUnits(Interp& I, const JsString* s, u32 us, u32 ue);

// True when the current C++ stack frame is within kJsStackGuardMargin of a
// kstack-arena slot's guard page. Checked on C++ native-reentry boundaries.
bool NativeStackLow();

// RAII guard for Interp::nativeDepth on C++ re-entrant native boundaries.
struct NativeDepthGuard
{
    Interp& I;
    explicit NativeDepthGuard(Interp& interp) : I(interp) { ++I.nativeDepth; }
    ~NativeDepthGuard() { --I.nativeDepth; }
};

// Evaluate an expression node to a value.
Result<JsValue> EvalExpr(Interp& I, const AstNode* n, Env* env);
// Evaluate a statement; sets I.flow / I.returnValue as needed. The
// returned value is the statement completion value (for ExprStmt).
Result<JsValue> EvalStmt(Interp& I, const AstNode* n, Env* env);
// Run a function/arrow body with bound params.
Result<JsValue> CallFunction(Interp& I, JsFunction* fn, const JsValue* args, u32 argc, const JsValue& thisArr);

// Create a plain (non-array) object with I.objectProto as its
// [[Prototype]]. Use this instead of bare ObjNew(I.arena, false) so the
// object inherits Object.prototype's toString/valueOf. Returns nullptr
// on arena exhaustion.
JsObject* NewPlainObject(Interp& I);

// Builtins: install console/Math/parseInt/etc into the global env.
Result<void> InstallBuiltins(Interp& I);
// Dispatch a native function call by nativeId. `recvKind`/`recv`
// carry the method receiver for String/Array methods.
Result<JsValue> CallNative(Interp& I, u16 nativeId, const JsValue& recv, const JsValue* args, u32 argc);

// Create a JS Error object `{ name, message }` inheriting I.errorProto.
JsValue MakeErrorObject(Interp& I, const char* name, const char* msg);
// Raise a catchable JS Error object into I.pendingThrow / I.hasPendingThrow.
// Returns Err{uncaughtCode} (or Err{OutOfMemory} if allocation fails).
Result<JsValue> ThrowError(Interp& I, const char* name, const char* msg, ErrorCode uncaughtCode = ErrorCode::BadState);
Result<JsValue> ThrowTypeError(Interp& I, const char* msg);
Result<JsValue> ThrowRangeError(Interp& I, const char* msg, ErrorCode uncaughtCode = ErrorCode::InvalidArgument);

// Resolve a member/method on a value (handles String.length,
// Array.length, builtin-object members, and String/Array methods by
// returning a bound native JsFunction). Throws catchable TypeError on
// null/undefined. Returns Undefined for misses.
Result<JsValue> GetMember(Interp& I, const JsValue& obj, const char* key, u32 keyLen);
// Resolve a Symbol-keyed property on a value, walking the prototype chain.
Result<JsValue> GetSymbolMember(Interp& I, const JsValue& obj, u32 symId);

// ---- coercion ----
// ES2023 ToPrimitive: checks [Symbol.toPrimitive](hint) first, then falls
// back to OrdinaryToPrimitive (valueOf/toString), throwing a catchable
// TypeError if conversion yields a non-primitive.
Result<JsValue> ToPrimitive(Interp& I, const JsValue& v, PrimHint hint);
Result<JsValue> ToPrimitive(Interp& I, const JsValue& v, bool stringHint);
// ES2023 ToNumber: coerces primitives/strings (whitespace-trimmed decimal,
// hex/bin/oct, signs, Infinity, NaN, "" -> 0) and objects (via ToPrimitive)
// to a JS Number; throws catchable TypeError on Symbol.
Result<JsValue> ToNumber(Interp& I, const JsValue& v);
// ES2023 ToString with exception propagation (throws catchable TypeError on
// Symbol or failing ToPrimitive).
Result<JsString*> ToJsStringResult(Interp& I, const JsValue& v);

// ---- value <-> text ----
// Coerce any value to its JS string form into the arena.
JsString* ToJsString(Interp& I, const JsValue& v);
// Write a value's string form into a caller buffer (NUL-terminated).
u32 ValueToChars(const JsValue& v, char* out, u32 cap);
// Allocate an arena JsString from raw chars.
JsString* MakeString(Arena& a, const char* s, u32 n);
// The same as a String value, or OutOfMemory. Use this wherever the result
// becomes a JsValue: consumers rely on a String value having a string.
Result<JsValue> MakeStrVal(Arena& a, const char* s, u32 n);

// Strict (===) and loose (==) equality. Both charge the string bytes they
// compare, so no caller can compare long strings for free. The form without an
// Interp charges nothing: `looked` receives how many bytes the caller owes.
bool StrictEquals(Interp& I, const JsValue& a, const JsValue& b);
bool StrictEquals(const JsValue& a, const JsValue& b, u32* looked);
// Ordering as CompareStringsUtf16, charged the same way.
int CompareStringsCharged(Interp& I, const JsString* a, const JsString* b);
bool LooseEquals(Interp& I, const JsValue& a, const JsValue& b);
Result<bool> LooseEqualsResult(Interp& I, const JsValue& a, const JsValue& b);

// `typeof` operator string.
const char* TypeofString(const JsValue& v);

// StringNumericLiteral (ECMA-262 7.1.4.1) around optional white space, correctly
// rounded. Returns false if the text is not a number.
bool ParseNumberText(const char* s, u32 len, JsValue& out);
// Bytes of white space and line terminators at the start of `s`.
u32 LeadingJsSpace(const char* s, u32 len);
// s[i, e) is s without the white space around it (String.prototype.trim).
void TrimJsSpace(const char* s, u32 len, u32& i, u32& e);
// The number that a run of digits of `radix` spells: correctly rounded for 10
// and for powers of two, close to it for the others. Digits only.
Sf64 DigitsToF64(const char* s, u32 len, u32 radix);
// Number::toString(v, 10) without a NUL; never more than kNumberTextMax bytes.
inline constexpr u32 kNumberTextMax = 32;
u32 WriteNumberText(Sf64 v, char* out, u32 cap);
// ChargeBulk items for work far above that of an ordinary step: decimal text of
// a number that is not a small integer, and one elementary function.
inline constexpr u32 kNumberTextItems = 4 * 64;
// What reading a number of `digits` digits costs on top of its characters: past
// 19 of them the exact value takes big-number work, which grows up to about 770
// digits (more cannot change the result).
inline constexpr u32 BigDigitItems(u32 digits)
{
    return digits > 19 ? 8u * (digits < 770 ? digits : 770) : 0;
}
inline constexpr u32 kElementaryFnItems = 4 * 64;

} // namespace duetos::web::js
