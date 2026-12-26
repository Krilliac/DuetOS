#pragma once

// DuetOS - kernel/web: JS DOM binding internals shared by js_dom.cpp (tree,
// events, timers, contexts) and js_dom_cssom.cpp (element.style, dataset,
// geometry, getComputedStyle). Not a public header: include it only from
// kernel/web/js_dom*.cpp.
//
// Context: kernel. Every entry point runs under the lock that serialises the
// owning context's JS (the browser's CompositorLock); nothing here is
// thread-safe on its own. All memory is owned by the context's JS arena or
// the page's DOM arena; nothing here frees.

#include "util/result.h"
#include "util/types.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/js/interp.h"
#include "web/js/object.h"
#include "web/js/value.h"
#include "web/js_dom.h"

namespace duetos::web::js_dom_detail
{

using duetos::core::Result;

// ---------------------------------------------------------------------------
// Binding context: ties the JS interpreter, the DOM arena (for
// mutations), and a small Node->wrapper cache together for one eval.
// ---------------------------------------------------------------------------

struct NodeBind; // fwd

// One addEventListener registration: a JS listener bound to a (Node,
// type) pair. `type` is a JS-arena copy (no interning table - the cap is
// small enough that a linear scan is fine). `fn` is the stored listener
// (normally a JS closure; a native callback is accepted too).
//
// `capture` selects which phase the listener fires in (capture-phase,
// outermost->target, vs the default bubble-phase, target->outermost) and is
// part of the listener's identity per the DOM spec - (type, fn, capture)
// is the key removeEventListener matches on. `once` removes the listener
// the first time it fires (in either phase). `passive` suppresses
// preventDefault() calls made while the listener is executing.
struct Listener
{
    Node* node = nullptr;
    const char* type = nullptr; // JS-arena copy, NUL-terminated
    js::JsFunction* fn = nullptr;
    bool live = false;    // false once removeEventListener clears the slot
    bool capture = false; // true: fire in the capture phase, not the bubble phase
    bool once = false;    // true: auto-remove after the first fire
    bool passive = false; // true: ignore preventDefault() inside this listener
    // The event handler `on<type>` of the node (js_dom_props.cpp), not an
    // addEventListener registration: at most one per node and type, `fn` is
    // replaced in place and may be null, `return false` cancels the event.
    bool handler = false;
};

struct DomCtx
{
    Document* doc = nullptr;
    js::Arena* js = nullptr; // JS scratch arena (wrappers, transient values)
    Arena* dom = nullptr;    // DOM arena (new nodes/attrs/strings persist)

    // Set true whenever a DOM-tree mutation lands (setAttribute /
    // textContent / innerHTML / classList - classList routes through
    // SetAttribute). The browser consumes+clears it after a click dispatch
    // (JsDomContextConsumeDirty) to decide whether to re-lay-out the page so
    // a handler's change reaches the screen. Read-and-cleared, not latched.
    bool domMutated = false;

    // Node -> wrapper identity map (D-S21), so `x === x` holds for every
    // node a script touches, not just the first few hundred. Open-addressed
    // with linear probing; each slot holds the wrapper JsObject* and the key
    // is the Node* in its NodeBind. The table lives in the JS arena next to
    // the wrappers it indexes and doubles at half load; an outgrown table is
    // abandoned in the bump arena, so the waste is bounded by the live
    // table's size. Single-threaded: owned by one context, touched only by
    // that context's eval / dispatch / timer pump.
    js::JsObject** wrapSlots = nullptr; // JS-arena array of wrapCap entries (null = empty)
    u32 wrapCap = 0;                    // 0 before the first wrap, else a power of two
    u32 wrapCount = 0;

    // Event-listener registry. A flat table is fine: dispatch walks the
    // ancestor chain and scans this list per node, and the cap bounds a
    // hostile script that registers in a loop. Removed and fired-`once`
    // entries are tombstoned (live = false) and compacted away when the
    // outermost dispatch starts and ends, or when a top-level registration
    // finds the table full (CompactListeners); registrations past
    // kMaxListeners LIVE entries are dropped (matching the parser's
    // arena-exhaustion "stop growing rather than fault" discipline) and
    // reported once in the page console (WarnCapOnce). The table lives in
    // the JS arena and doubles from kInitialListeners to kMaxListeners; an
    // outgrown table is abandoned in the bump arena (bounded by the live
    // table's size) and indices are preserved, so a dispatch walking by
    // index survives a registration made from inside a listener.
    static constexpr u32 kInitialListeners = 32;
    static constexpr u32 kMaxListeners = 512;
    Listener* listeners = nullptr; // JS-arena array of listenerCap entries
    u32 listenerCap = 0;
    u32 listenerCount = 0;
    // FireNodePhase loops in progress (nested by re-entrant dispatch). Each
    // loop walks listener slots by index, so compaction waits until it is 0.
    u32 dispatchDepth = 0;

    // Reusable ancestor-path scratch for deep (>64) event dispatches, owned
    // by the tab's JS arena and pinned so inner loop/call scopes never rewind
    // it. `ancScratchUsed` tracks the active prefix so sequential deep
    // dispatches reuse the same slice with zero per-dispatch arena growth and
    // nested re-entrant deep dispatches cannot clobber an outer dispatch's
    // snapshot.
    Node** ancScratch = nullptr;
    u32 ancScratchCap = 0;
    u32 ancScratchUsed = 0;

    // DP-13: what this struct keeps of the JS arena is noted where it is stored
    // (JsFunction::hostNotes): the wrapper map, the listener table and the timers.

    // Timers (setTimeout / setInterval). Callbacks are JS closures living in
    // this context's JS arena, so they persist exactly like listeners. The
    // browser's event loop pumps them through JsDomContextRunTimers with its
    // monotonic millisecond clock; `clockMs` is the last time it reported, and
    // a timer created now becomes due at clockMs + max(delay, 1) (the 1 ms
    // floor means a callback that re-arms itself can never starve the loop).
    struct Timer
    {
        js::JsFunction* fn = nullptr;
        u64 dueMs = 0;
        u32 intervalMs = 0; // 0 = one-shot (setTimeout), else setInterval period
        u32 id = 0;
        bool live = false;
    };
    static constexpr u32 kMaxTimers = 64;
    Timer timers[kMaxTimers] = {};
    u8 capWarned = 0; // kWarn* bits already reported to the page console

    // Last browser layout published through JsDomContextSetLayout (geometry /
    // getComputedStyle). NOT owned: the DisplayList and the StyleMap arrays live
    // in the browser's layout arena, which the browser invalidates (SetLayout with
    // nullptr) before it rewinds that arena.
    const DisplayList* layout = nullptr;
    StyleMap layoutStyles{};
    i32 layoutScrollY = 0;
    u32 nextTimerId = 1;
    u64 clockMs = 0;
    JsDomUrlResolver resolveUrl = nullptr; // JsDomContextSetUrlResolver
};

struct NodeBind
{
    Node* node = nullptr;
    DomCtx* ctx = nullptr;
};

// ---------------------------------------------------------------------------
// Helpers defined in js_dom.cpp and used by js_dom_cssom.cpp and
// js_dom_props.cpp.
// ---------------------------------------------------------------------------

DomCtx* CtxOf(void* nativeCtx);
NodeBind* NodeOf(const js::JsValue& v, const void* nctx);
NodeBind* ClassListOf(const js::JsValue& v, const void* nctx);
NodeBind* StyleOf(const js::JsValue& v, const void* nctx);
Result<js::JsValue> IllegalInvocation(js::Interp& I);
Result<js::JsValue> NotANode(js::Interp& I);
u32 Slen(const char* s);
bool KeyIs(const char* key, u32 keyLen, const char* lit);
const char* JsCopyStr(js::Arena& a, const char* s, u32 n);
char* ScratchChars(DomCtx& ctx, char* stackBuf, u32 stackCap, u32 need);
// Attribute access on behalf of a script: both charge the attributes stepped
// over and the value bytes (Interp::ChargeBulk), so a caller may scan or copy
// the value once without a charge of its own.
const char* ReadAttr(js::Interp& I, const Node* el, const char* name);
bool SetAttribute(js::Interp& I, DomCtx& ctx, Node* el, const char* name, u32 nameLen, const char* val, u32 valLen);
js::JsValue Method(DomCtx& ctx, js::JsNativeCall cb, const char* name);
js::JsValue ArgOr(const js::JsValue* a, u32 c, u32 i);
Result<js::JsString*> ArgStr(js::Interp& I, const js::JsValue* args, u32 argc, u32 i);
js::JsValue WrapDomNode(DomCtx& ctx, Node* node);
Node* NewTextNode(DomCtx& ctx, const char* text, u32 len);
Node* NewFragment(DomCtx& ctx);
void RemoveAttributeOf(js::Interp& I, DomCtx& ctx, Node* el, const char* name);
// The DOM's pre-insert: `child` (or a fragment's children) goes before `ref`,
// at the end when `ref` is null. A refused insertion throws the DOM error.
Result<void> InsertChecked(js::Interp& I, DomCtx& ctx, Node* parent, Node* child, Node* ref);
void DetachNode(js::Interp& I, DomCtx& ctx, Node* child);
// The next listener slot, the last of the table; nullptr (reported once in the
// page console) when the table is full. Keeps the arena's open scopes.
Listener* ReserveListener(js::Interp& I, DomCtx& ctx);

// ---------------------------------------------------------------------------
// CSSOM-lite entry points defined in js_dom_cssom.cpp and used by js_dom.cpp
// (ElemHostGet and the context's global install).
// ---------------------------------------------------------------------------

js::JsValue MakeStyleFacade(DomCtx& ctx, NodeBind* owner);
js::JsValue MakeDatasetFacade(DomCtx& ctx, NodeBind* owner);
Result<js::JsValue> MGetBoundingClientRect(js::Interp& I, const js::JsValue& recv, const js::JsValue* args, u32 argc,
                                           void* nctx);
Result<js::JsValue> BoxExtent(js::Interp& I, const DomCtx& ctx, const Node* el, bool width);
Result<js::JsValue> MGetComputedStyle(js::Interp& I, const js::JsValue& recv, const js::JsValue* args, u32 argc,
                                      void* nctx);

// ---------------------------------------------------------------------------
// Entry points defined in js_dom_props.cpp and used by js_dom.cpp.
// ---------------------------------------------------------------------------

// Property hooks; false: not one of theirs.
Result<bool> DomPropGet(js::Interp& I, DomCtx& ctx, Node* node, const char* key, u32 keyLen, js::JsValue& out);
Result<bool> DomPropSet(js::Interp& I, DomCtx& ctx, Node* node, const char* key, u32 keyLen, const js::JsValue& v);
// Before an event of `type` is dispatched to `target`: give each `on<type>`
// attribute on the event's path its listener slot. A dispatch that wants to
// skip an event nobody listens for must call this first.
void CompileHandlersOnPath(js::Interp& I, DomCtx& ctx, Node* target, const char* type);
// After an attribute was set or removed by a script.
void HandlerAttrChanged(DomCtx& ctx, const Node* node, const char* attr);
// Whether an `on<type>` attribute that has no slot yet is on the path.
bool PathHasHandlerAttr(const DomCtx& ctx, const Node* target, const char* type);

} // namespace duetos::web::js_dom_detail
