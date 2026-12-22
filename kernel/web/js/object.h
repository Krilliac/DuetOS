#pragma once

#include "web/js/arena.h"
#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: objects, arrays, and lexical environments.
 *
 * Objects are open-addressed string-keyed property maps backed by a
 * growable (chained-chunk) slot array out of the arena. Arrays share
 * the JsObject type but set `isArray` and maintain a dense `length`
 * plus integer-indexed slots stored under decimal-string keys; the
 * fast path for `arr[i]` indexes the dense vector directly.
 *
 * Environments are the lexical scope chain: a parent pointer plus a
 * small property map of bindings. Closures capture an Env pointer.
 *
 * Plain objects carry a `proto` ([[Prototype]]) pointer; member lookup
 * walks that chain iteratively (see GetMemberImpl). The shared
 * Object.prototype (installed in builtins.cpp) gives every plain object
 * a real toString/valueOf.
 *
 * Prototypes are mutable (Object.create / getPrototypeOf /
 * setPrototypeOf / the `__proto__` accessor). Each Prop carries
 * attribute bits (non-enumerable / read-only / non-configurable) and
 * may be an ACCESSOR (getter/setter JsFunction pair) instead of a data
 * slot; GetMemberImpl / WriteMember invoke accessors with the original
 * receiver as `this`. Symbol-keyed properties are supported via
 * Prop::symId (Symbol.toPrimitive, Symbol.iterator, computed keys).
 *
 * GAP: arrays, strings and functions still dispatch their builtin
 * methods specially in GetMemberImpl rather than through real
 * Array/String/Function.prototype objects, so Object.getPrototypeOf on
 * an array/function yields null and patching a builtin prototype is not
 * possible.
 */

namespace duetos::web::js
{

// Prop::attrs bits. Zero (the arena-zeroed default) is an ordinary
// enumerable, writable, configurable data property, so every existing
// ObjSet caller keeps its old meaning.
inline constexpr u8 kPropNonEnum = 1u;   // skipped by for-in / Object.keys / JSON / spread
inline constexpr u8 kPropReadOnly = 2u;  // data property: writes are silently ignored (sloppy mode)
inline constexpr u8 kPropNonConfig = 4u; // defineProperty may not redefine it
inline constexpr u8 kPropAccessor = 8u;  // getter/setter pair; `value` is unused
inline constexpr u8 kPropInternal = 16u; // the engine's own slot (a derived class's parent link), not a script property

struct Prop
{
    const char* key; // arena-owned, NUL-terminated (null for symbol keys)
    u32 keyLen;
    u32 symId; // 0 = string key; >0 = JsSymbol::id
    JsValue value;
    bool used;
    u8 attrs;           // kProp* bits
    JsFunction* getter; // kPropAccessor only (nullable)
    JsFunction* setter; // kPropAccessor only (nullable)
};

// A chunk of property slots. Objects chain chunks as they grow so we
// never need to realloc inside the arena.
struct PropChunk
{
    static constexpr u32 kSlots = 8;
    Prop slots[kSlots];
    PropChunk* next;
};

// A RegExp instance's runtime payload: the compiled program, the
// original source/flags text (for .source / .toString), and the mutable
// `lastIndex` used by the `g` flag's stateful exec/test. Defined in
// regexp.h; carried by a JsObject whose `regexp` field is non-null.
struct JsRegExp;

// Host-object kind tag (D-S1). Names the C++ type behind JsObject::hostData.
//
// A host-callback native (nativeId == kNativeCallback) receives its `this`
// and its arguments from the caller, and page JS chooses both freely through
// Function.prototype.call / apply / bind and Reflect.apply. A native that
// static_casts `recv.as.obj->hostData` without checking what kind of object
// it got therefore reinterprets one host payload as another (an event's
// EventState as an element's NodeBind, and so on): a type-confused pointer
// write in kernel context. The rule:
//   * every site that installs `hostData` does it through ObjSetHost, which
//     records the kind together with the payload;
//   * every native reads a caller-supplied object's payload only through
//     ObjHostData / JsValueHostData with the kind it expects, and treats a
//     nullptr as "wrong object" (throw a TypeError).
// Zero (the arena-zeroed default) is "not a host object": ObjHostData never
// returns a payload for it, so an object that skipped ObjSetHost fails closed.
// Add new kinds at the end; the values are not persisted anywhere.
enum class JsHostKind : u8
{
    None = 0,
    DomNode = 1,          // web/js_dom.cpp NodeBind: element / text / document wrapper
    DomClassList = 2,     // web/js_dom.cpp NodeBind of the owning element: element.classList facade
    DomEvent = 3,         // web/js_dom.cpp EventState: listener event object
    PrivBinding = 4,      // web/priv_binding.h priv::PrivBind: duetos / window / fs / proc / net / kernel
    DomStyle = 5,         // web/js_dom.cpp NodeBind of the owning element: element.style facade
    DomDataset = 6,       // web/js_dom.cpp NodeBind of the owning element: element.dataset facade
    DomComputedStyle = 7, // web/js_dom.cpp NodeBind of the element: read-only getComputedStyle result
    Promise = 8,          // web/js/promise.cpp PromiseData: Promise instance
};

// SEC-002: dense-array index upper bound. ECMAScript indices run 0..2^32-2,
// but DuetOS bounds the dense fast path far lower so `idx + 1` and the
// capacity doubling in ArrEnsure can never wrap a u32. Indices at/above this
// are treated as ordinary string-keyed properties. Shared by interp.cpp's
// index assignment fast path and object.cpp's ArrSet/ArrEnsure.
inline constexpr u32 kMaxArrayIndex = 1u << 24;

struct JsObject
{
    bool isArray;
    // A function's `arguments`: array storage (elems / length), but not an
    // Array to the page -- Array.isArray is false and it has no array methods.
    bool isArguments = false;
    PropChunk* head; // linked list of property chunks (named props)
    u32 propCount;

    // Non-null iff this object is a RegExp instance. A regex object is a
    // plain JsObject (so it can still carry ad-hoc props) tagged with its
    // compiled program here; builtins dispatch test/exec on it.
    JsRegExp* regexp = nullptr;

    // Date instance tag. A Date is a plain JsObject (so it can still carry
    // ad-hoc props) whose `isDate` flag is set and whose `dateMs` carries
    // its time value — milliseconds since the Unix epoch (UTC). The
    // getTime/getFullYear/... methods dispatch on this tag in
    // GetMemberImpl, mirroring the RegExp special-case above.
    bool isDate = false;
    i64 dateMs = 0;

    // [[Prototype]] — the next link in the prototype chain, or null at
    // the chain's end. Plain objects get Object.prototype here at
    // creation; member lookup (GetMemberImpl) walks this iteratively.
    JsObject* proto;

    // True when the chain end is DELIBERATE (Object.create(null),
    // Object.setPrototypeOf(o, null)): suppresses the implicit
    // Object.prototype fallback GetMemberImpl gives bare ObjNew objects.
    bool nullProto = false;
    // Object.preventExtensions / seal / freeze: new properties are
    // silently rejected by WriteMember.
    bool nonExtensible = false;
    // Object.freeze on an array: dense elements (which carry no per-slot
    // attributes) become read-only and the length is fixed.
    bool frozen = false;
    // Host-object kind tag (see the host embedding block below). Declared
    // here so it sits in the padding after the flags instead of growing
    // every arena-allocated JsObject.
    JsHostKind hostKind = JsHostKind::None;

    // Dense array storage. For arrays, elements 0..length-1 live here.
    JsValue* elems;
    u32 length;   // logical array length
    u32 elemsCap; // capacity of `elems`

    // ---- host embedding (DOM bindings etc.) ----
    // When `hostGet`/`hostSet` are non-null this object is a host
    // object: member reads/writes route to the C++ hooks first, with
    // `hostData` carrying the backing native pointer (a DOM Node*).
    // A miss in `hostGet` (Undefined) falls through to the plain
    // property map, so a host object can still hold ad-hoc JS props.
    // `hostKind` (declared with the flags above) names hostData's C++ type;
    // set both through ObjSetHost and read hostData from caller-supplied
    // values only through ObjHostData / JsValueHostData (see JsHostKind).
    void* hostData = nullptr;
    JsHostGet hostGet = nullptr;
    JsHostSet hostSet = nullptr;
};

// Lexical environment. `vars` is a small property map of name->value.
// `isVarScope` marks function/program/field-init roots where `var`
// declarations hoist and bind; block/loop/catch scopes leave it false.
struct Env
{
    Env* parent;
    PropChunk* head;
    u32 count;
    bool isVarScope;
};

// What one or more property lookups cost: slots looked at (plus one per
// object) and key bytes compared or copied. Lookups are linear, so both can be
// large when a page wants them to be. Every function below that searches for a
// key adds to `work` when it is given; code that has an Interp and a key chosen
// by the page passes a PropMeter (interp.h), which charges the step budget.
struct PropWork
{
    u64 slots = 0;
    u64 keyBytes = 0;
};

// ---- object property access ----
bool ObjGet(const JsObject* o, const char* key, u32 keyLen, JsValue& out, PropWork* work = nullptr);
bool ObjSet(JsObject* o, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work = nullptr);
bool ObjHas(const JsObject* o, const char* key, u32 keyLen, PropWork* work = nullptr);
bool ObjGetSym(const JsObject* o, u32 symId, JsValue& out, PropWork* work = nullptr);
bool ObjSetSym(JsObject* o, Arena& a, u32 symId, const JsValue& v, PropWork* work = nullptr);
bool ObjHasSym(const JsObject* o, u32 symId, PropWork* work = nullptr);
JsObject* ObjNew(Arena& a, bool isArray);

// Own-property slot lookup (string / symbol key); nullptr when absent.
// The slot stays valid for the object's (arena) lifetime.
Prop* ObjFindOwn(const JsObject* o, const char* key, u32 keyLen, PropWork* work = nullptr);
Prop* ObjFindOwnSym(const JsObject* o, u32 symId, PropWork* work = nullptr);
// Define (or redefine) an own DATA property with explicit attrs.
bool ObjDefine(JsObject* o, Arena& a, const char* key, u32 keyLen, const JsValue& v, u8 attrs,
               PropWork* work = nullptr);
// Define (or merge into) an own ACCESSOR property. A null getter/setter
// keeps the existing half when the property is already an accessor
// (so `get x` and `set x` in one literal combine).
bool ObjDefineAccessor(JsObject* o, Arena& a, const char* key, u32 keyLen, JsFunction* getter, JsFunction* setter,
                       u8 attrs, PropWork* work = nullptr);
// Remove an own string-keyed property (slot is freed for reuse).
// Returns true when a property was removed.
bool ObjDeleteOwn(JsObject* o, const char* key, u32 keyLen, PropWork* work = nullptr);

// ---- host objects (see JsHostKind) ----
// Turn `o` into a host object of `kind` backed by `data`. `kind` must not be
// None and `data` must not be null (both are refused: returns false and
// leaves `o` unchanged). `hostGet` / `hostSet` may be null. The payload is
// borrowed: the caller keeps ownership and must keep it alive for as long
// as `o` is reachable (in practice both live in the same JS arena).
bool ObjSetHost(JsObject* o, JsHostKind kind, void* data, JsHostGet hostGet, JsHostSet hostSet);
// Checked payload read: `o->hostData` iff `o` is non-null and tagged
// `kind` (which must not be None); nullptr otherwise.
void* ObjHostData(const JsObject* o, JsHostKind kind);
// Same check on a JS value: nullptr unless `v` is an Object tagged `kind`.
// Use this on every native's `recv` and object arguments.
void* JsValueHostData(const JsValue& v, JsHostKind kind);

// ---- array helpers ----
bool ArrPush(JsObject* arr, Arena& a, const JsValue& v);
bool ArrGet(const JsObject* arr, u32 idx, JsValue& out);
bool ArrSet(JsObject* arr, Arena& a, u32 idx, const JsValue& v);
bool ArrResize(JsObject* arr, Arena& a, u32 newLen);

// ---- environment ----
Env* EnvNew(Arena& a, Env* parent);
bool EnvGet(const Env* e, const char* key, u32 keyLen, JsValue& out, PropWork* work = nullptr);
// True iff `key` is bound directly on `e` (does not walk parent scopes).
bool EnvHasOwn(const Env* e, const char* key, u32 keyLen, PropWork* work = nullptr);
// Define a NEW binding in this exact scope (var/let/const/param).
bool EnvDefine(Env* e, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work = nullptr);
// Assign to an EXISTING binding, walking the parent chain. Returns
// false if the name is not bound anywhere (caller may auto-global).
bool EnvAssign(Env* e, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work = nullptr);
// Define a binding that EnvAssign leaves alone (sloppy mode: no error).
bool EnvDefineReadOnly(Env* e, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work = nullptr);
// Clone `src`'s own bindings into a fresh lexical Env (parent = `parent`),
// sharing `src`'s immutable arena-allocated key strings. Used for ES6
// per-iteration `for (let ...)` environments.
Env* EnvCloneOwn(Arena& a, const Env* src, Env* parent);
// Copy current slot values from `src` back into `dst` (which must have the
// same own-slot layout, i.e., `src` was cloned from `dst`), firing the DP-13
// write barrier only when a copied value holds an arena pointer.
void EnvCopyValues(Arena& a, Env* dst, const Env* src);

} // namespace duetos::web::js
