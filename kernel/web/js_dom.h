#pragma once

/*
 * DuetOS — kernel/web: JavaScript ⇄ DOM bindings.
 *
 * This is the layer that turns the standalone JS interpreter
 * (kernel/web/js/) into a *scripting* engine: it installs a live
 * `document` object into a fresh JS global env and exposes the parsed
 * DOM tree (kernel/web/dom.h) to script. A script can now read and
 * MUTATE the page — `getElementById`, `setAttribute`, `textContent`,
 * `createElement`/`appendChild`, etc. — and the effects land in the
 * real Node tree, not a copy.
 *
 * Memory model: DOM nodes/attrs/strings created by a script
 * (createElement, createTextNode, setAttribute, textContent=, …) are
 * carved out of the *DOM* arena passed to JsRunOnDocument — the same
 * arena that owns the document — so the mutations outlive the eval.
 * Transient JS values (strings the script computes, the wrapper
 * objects, arrays returned by getElementsByTagName) live in a separate
 * JS scratch arena reclaimed when the eval returns.
 *
 * Bounded execution: the underlying engine's step budget still applies
 * (a runaway script returns Timeout instead of hanging the boot).
 *
 * REAL surface (see the per-method comments in js_dom.cpp):
 *   document.getElementById / getElementsByTagName /
 *           getElementsByClassName / querySelector / querySelectorAll
 *           (full CSS selector engine: combinators, multi-class, attrs,
 *            structural pseudos, :empty, :not, :has, selector lists) /
 *           createElement / createTextNode / body / documentElement
 *   Element: tagName, id, className (get/set), getAttribute /
 *           setAttribute / hasAttribute / removeAttribute, textContent
 *           (get/set), children / childNodes, firstChild / lastChild /
 *           parentNode / parentElement / nextSibling / previousSibling /
 *           firstElementChild / lastElementChild / nextElementSibling /
 *           previousElementSibling, appendChild / removeChild /
 *           insertBefore / replaceChild / remove / cloneNode / contains,
 *           innerHTML (get = serialize, set = parse-and-replace),
 *           querySelector / querySelectorAll / matches / closest /
 *           getElementsByTagName / getElementsByClassName,
 *           classList.add / remove / contains / toggle / replace / item /
 *           length,
 *   CSSOM: element.style (cssText get/set, setProperty / getPropertyValue /
 *           removeProperty, camelCase property reads/writes), dataset
 *           (data-* read/write), getComputedStyle (display, position, color,
 *           background-color, font-size, width, height).
 *   Geometry: getBoundingClientRect, offsetWidth / offsetHeight,
 *           clientWidth / clientHeight (from the last layout).
 *   Promise: native Promise (then / catch / finally, resolve / reject / all /
 *           race) and queueMicrotask.
 *   Timers: setTimeout / setInterval / clearTimeout / clearInterval, driven by
 *           the browser event loop via JsDomContextRunTimers (below).
 *           A microtask checkpoint (Promise jobs) runs after EVERY timer
 *           callback, at the end of RunScript and after each event dispatch;
 *           microtasks share the pump's kJsDomTimerPumpStepBudget.
 *           addEventListener / removeEventListener / dispatchEvent /
 *           click() — capture + target + bubble phases, once + passive
 *           listener options, stopPropagation / preventDefault, and an
 *           event object exposing type / target / currentTarget /
 *           defaultPrevented / bubbles / key / code / keyCode / which and the
 *           modifier flags.
 *   Properties (js_dom_props.cpp): those that mirror an attribute (href, src,
 *           hidden, disabled, title, ...), on<event> handlers as property and
 *           as attribute, nodeType / nodeName / nodeValue / data /
 *           ownerDocument, append / prepend / replaceChildren / before /
 *           after / replaceWith, insertAdjacentHTML / Element / Text,
 *           createDocumentFragment.
 *
 * GAP (deliberately out of scope for this slice):
 *   - At most 512 live event listeners and 64 pending timers per context: the
 *     listener table grows in the JS arena (32 -> 512); a registration past
 *     either cap is dropped (undefined return) and reported ONCE per context in
 *     the page console ("[web] ... dropped: ... table full").
 *   - Live HTMLCollection semantics (children/childNodes/getElementsBy*
 *     and querySelectorAll all return snapshots, not live collections).
 *   - CSSOM remainder: no shorthand expansion, no !important, no
 *     `delete el.dataset.x`; getComputedStyle covers only display, position,
 *     color, background-color, font-size, width and height, and geometry /
 *     computed values come from the last layout (no forced reflow).
 *   - Network (fetch / XMLHttpRequest): Promise exists (web/js/promise.h) but
 *     there is no fetch() yet (a ring-0 network surface needs an embedder hook).
 *   - An unhandled rejection is dropped silently (also the one of an async
 *     function that throws and whose promise nobody reads).
 *   - setTimeout/setInterval do not forward extra arguments to the callback
 *     and take no string-eval form (the callback must be a function).
 *   - The rest of the HTMLElement property surface (offsetTop/Left,
 *     scrollTop, value, checked, ...).
 */

#include "util/result.h"
#include "util/types.h"
// display_list.h comes in here, before the `Document` alias below: GCC's -Wshadow
// reports ScrollPin::Document as shadowing the alias when it is declared after it.
#include "web/display_list.h"
#include "web/dom.h"

namespace duetos::web
{

struct DisplayList;
struct StyleMap;

// Privileged-Origin Mode binding (kernel/web/priv_binding.*). Forward-declared
// so the install hook below can take it without js_dom.h pulling in the whole
// privilege-engine header set.
namespace priv
{
struct PrivBind;
}

using duetos::core::ErrorCode;
using duetos::core::Result;

// The DOM root is a Node with NodeKind::Document. Alias for readability
// at the binding boundary — a "Document" is just that synthetic root.
using Document = Node;

/// Result of running a script against a document: the success/error
/// status plus the captured console output (already written into the
/// caller's buffer). `consoleLen` is the byte count (excluding NUL).
struct JsDomResult
{
    Result<void> status;
    u32 consoleLen = 0;
};

/*
 * Install a `document` binding for `doc` into a fresh JS global env and
 * evaluate `script` (length `len`) against the LIVE DOM. New DOM nodes
 * the script creates are allocated out of `domArena` (must be the arena
 * that owns `doc`, so mutations persist). `console_out` receives the
 * script's console.log output (NUL-terminated, truncated to
 * console_cap-1).
 *
 * Returns the eval status in `JsDomResult::status` — Ok on success, or
 * the engine's error (InvalidArgument syntax error, Timeout runaway,
 * OutOfMemory, BadState runtime type error).
 */
JsDomResult JsRunOnDocument(Document* doc, const char* script, u32 len, Arena& domArena, char* console_out,
                            u32 console_cap);

/*
 * Retained per-tab DOM+JS contexts. Unlike JsRunOnDocument (one-shot: build an
 * interpreter, run one script, discard everything), each JsDomContext
 * PERSISTS its own JS interpreter, global env, arena backing store, and DOM
 * binding listener table + wrapper cache across multiple RunScript calls,
 * across the run→dispatch gap, and across tab switches.
 *
 * Contexts live in a bounded table of `kJsDomMaxTabs` independent slots keyed
 * by caller-assigned `tab_id` (clean create / switch / destroy lifecycle with
 * zero leaks). Each tab owns an isolated JS arena so scripts, globals, and
 * event listeners in one tab never clobber another tab.
 *
 * Lifetime contract the caller (apps/browser.cpp) must honor:
 *   - The DOM nodes live in `domArena` (the tab's persistent render arena that
 *     owns `doc`), NOT in the context's JS arena. The browser keeps that arena
 *     + `doc` alive for as long as the tab's context is live. DispatchClick
 *     takes a raw Node* into that tree.
 *   - A tab's JS arena (listeners, closures, wrapper cache) is reset ONLY by
 *     CreateForTab on the same `tab_id` (navigation/reload) or DestroyForTab
 *     (tab close). Switching active tabs preserves every open tab's context.
 */
struct JsDomContext;

inline constexpr u32 kJsDomMaxTabs = 16;
inline constexpr u32 kJsDomDefaultTabId = 0;
inline constexpr u32 kJsDomInvalidTabId = 0xFFFFFFFFu;

/*
 * (Re)create the retained context bound to `doc` for the default tab slot
 * (`kJsDomDefaultTabId`). Equivalent to `JsDomContextCreateForTab(
 * kJsDomDefaultTabId, doc, domArena, console_out, console_cap)`.
 */
JsDomContext* JsDomContextCreate(Document* doc, Arena& domArena, char* console_out, u32 console_cap);

/*
 * Create or replace the retained context for `tab_id` in the bounded per-tab
 * table (`kJsDomMaxTabs` slots). If `tab_id` already owns a slot, that slot is
 * cleanly reset in place (navigation/reload); otherwise a free slot is claimed.
 * Sets `tab_id` as the active tab context. Returns null if `doc` is null,
 * `tab_id == kJsDomInvalidTabId`, all `kJsDomMaxTabs` slots are occupied by
 * other tabs, or builtins fail to install.
 */
JsDomContext* JsDomContextCreateForTab(u32 tab_id, Document* doc, Arena& domArena, char* console_out, u32 console_cap);

/*
 * Look up an existing live context by `tab_id`, or null if none exists.
 */
JsDomContext* JsDomContextFindForTab(u32 tab_id);

/*
 * Switch the active context handle to `tab_id` without disturbing any other
 * tab's state. Returns the newly active context, or null if `tab_id` is not
 * live (leaving the previous active tab unchanged).
 */
JsDomContext* JsDomContextSwitchTab(u32 tab_id);

/*
 * Return the currently active tab context (or null if none) and its tab_id
 * (or `kJsDomInvalidTabId`).
 */
JsDomContext* JsDomContextActive();
u32 JsDomContextActiveTabId();

/*
 * Destroy and reclaim a tab's context slot cleanly (arena rewound, listeners
 * and wrapper cache cleared, slot freed). Idempotent; safe on unknown/null.
 */
void JsDomContextDestroyForTab(u32 tab_id);
void JsDomContextDestroy(JsDomContext* ctx);
void JsDomContextDestroyAll();

/*
 * Number of currently live per-tab contexts in the table (0..kJsDomMaxTabs).
 */
u32 JsDomContextLiveCount();

/*
 * Lex/parse/evaluate `script` (length `len`) against the RETAINED
 * interpreter + global env + DOM binding. Listeners the script registers
 * via addEventListener PERSIST in the context for a later DispatchClick.
 * Returns the eval status (Ok, or InvalidArgument syntax error / Timeout
 * runaway / Overflow recursion / OutOfMemory / BadState runtime error).
 * A null / dead context returns InvalidArgument.
 */
Result<void> JsDomContextRunScript(JsDomContext* ctx, const char* script, u32 len);

/*
 * Dispatch a "click" event to `target` through the retained listener
 * table, bubbling up the ancestor chain exactly like the scripted
 * element.click() path. Returns true iff a listener called
 * preventDefault() (so the browser knows whether to follow the default
 * action, e.g. a link navigation). A null / dead context, or a null
 * target, returns false.
 */
bool JsDomContextDispatchClick(JsDomContext* ctx, Node* target);

/*
 * Dispatch an arbitrary mouse/UI event (e.g. "mousedown", "mouseup", "click")
 * or keyboard event ("keydown", "keyup") to `target` through the retained
 * listener table with capture + bubble phases. Returns true iff a non-passive
 * listener called preventDefault().
 */
bool JsDomContextDispatchEvent(JsDomContext* ctx, Node* target, const char* type);
/*
 * A keyboard event; a null `target` means the page's <body>. The strings are
 * copied. JsDomContextHasListener tells whether any listener for `type` is
 * registered: the browser asks before it dispatches, so a key press on a page
 * that does not listen costs nothing.
 */
struct JsDomKeyInfo
{
    const char* code = ""; // KeyboardEvent.code
    bool ctrl = false;
    bool shift = false;
    bool alt = false;
    bool meta = false;
};
bool JsDomContextDispatchKey(JsDomContext* ctx, Node* target, const char* type, const char* key, u32 keyCode,
                             const JsDomKeyInfo& info = {});
bool JsDomContextHasListener(const JsDomContext* ctx, const char* type);

/*
 * How `a.href` and `img.src` become absolute: the embedder writes the address
 * that `ref` (never null) names on the current page to `out`, NUL-terminated,
 * and returns true. False (not a web address, or longer than `cap`): the script
 * reads the attribute as it is. Without a resolver it always does.
 */
using JsDomUrlResolver = bool (*)(const char* ref, char* out, u32 cap);
void JsDomContextSetUrlResolver(JsDomContext* ctx, JsDomUrlResolver resolver);

/*
 * Timers. The embedder (the browser event loop) owns time: it passes a
 * monotonic millisecond clock. Call JsDomContextSetClock (or RunTimers, which
 * sets it) BEFORE running a script so setTimeout/setInterval delays are
 * measured from "now" rather than from 0.
 *
 * JsDomContextRunTimers fires every timer whose due time is <= `nowMs`
 * (earliest first, at most 32 per call), re-arming intervals, and returns the
 * number fired. Each call refills the interpreter with a fresh
 * kJsDomTimerPumpStepBudget shared by all callbacks of that pump (the pump
 * runs under the compositor lock, so it is far below a script's budget); once
 * it is spent the pump stops and any still-due timers fire on the next call. A timer registered by a callback becomes due at least 1 ms
 * later, so it fires on a later pump, never in the same one. A callback that
 * throws is dropped silently and the loop continues. Callbacks may mutate the
 * DOM; check JsDomContextConsumeDirty afterwards.
 *
 * JsDomContextNextTimerDue reports the earliest due time (false when no timer
 * is pending) so the loop can sleep until then.
 */
inline constexpr u64 kJsDomTimerPumpStepBudget = 500'000;
void JsDomContextSetClock(JsDomContext* ctx, u64 nowMs);
u32 JsDomContextRunTimers(JsDomContext* ctx, u64 nowMs);
bool JsDomContextNextTimerDue(JsDomContext* ctx, u64* dueMs);

/*
 * Read-and-clear the context's "DOM was mutated" flag. Returns true iff a
 * DOM-tree mutation (setAttribute / textContent / innerHTML / classList)
 * has landed since the last consume. The browser calls this right after a
 * click dispatch: a true result means the retained DOM changed, so the
 * page must be re-laid-out for the change to reach the screen. A null
 * context returns false. Idempotent after a true (clears the flag).
 */
bool JsDomContextConsumeDirty(JsDomContext* ctx);

/*
 * Number of promise jobs queued on the context and not yet run (walks the
 * queue, bounded by js::kMaxPendingMicrotasks + 1). Non-zero only between a
 * checkpoint that faulted (Timeout / OutOfMemory keeps the rest of the queue)
 * and the next checkpoint. A slot reset (JsDomContextDestroy, or
 * JsDomContextCreateForTab replacing a tab's page) drops the queue, so a
 * fresh context reports 0. Diagnostics and tests; a null context returns 0.
 * Same lock as every other entry point.
 */
u32 JsDomContextPendingMicrotasks(const JsDomContext* ctx);

/*
 * Publish the page's last layout to the context so element geometry
 * (getBoundingClientRect / offset* / client*) and getComputedStyle can read it.
 * `dl` and `styles` are NOT owned: the DisplayList and the StyleMap's arrays
 * live in the browser's layout arena, so the browser MUST call
 * JsDomContextSetLayout(ctx, nullptr, nullptr, 0) BEFORE it rewinds or reuses
 * that arena, then republish after the new LayoutDocument. The StyleMap struct
 * is copied; only the arrays it points at must stay alive. `scrollY` is the
 * viewport scroll at publish time (rects are viewport-relative); the browser
 * refreshes it on scroll through JsDomContextSetScrollY.
 * PRECONDITION: call under the same lock that serialises JS entry into this
 * context (the browser's CompositorLock); the layout pointers and the scroll
 * offset are read by script without further synchronisation.
 * GAP: a script that throws still leaves its queued promise jobs pending until
 * the next microtask checkpoint (HTML runs the checkpoint even after a throw).
 * GAP: values reflect the LAST browser layout; there is no forced synchronous
 * reflow, so geometry read right after a DOM mutation is stale until the
 * browser re-lays out.
 */
void JsDomContextSetLayout(JsDomContext* ctx, const DisplayList* dl, const StyleMap* styles, i32 scrollY);

/*
 * Update only the published viewport scroll offset (no relayout happened). A
 * no-op when no layout is published. Same locking precondition as SetLayout.
 */
void JsDomContextSetScrollY(JsDomContext* ctx, i32 scrollY);

/*
 * Install the Privileged-Origin Mode `window.duetos.*` host binding onto the
 * retained context's live JS global env (spec §13.7). Called by the browser
 * ONLY when a tab arms (PrivConfigCurrent().available && tab armed). The
 * host objects are carved out of the context's JS arena, so they persist
 * across later DispatchClick calls and are reclaimed on the next Create (a
 * navigation/reload) — which is exactly the per-navigation teardown: a
 * disarm clears the cap scope (so the broker fail-closes every call) and
 * reloads, rebuilding the context without the binding. Returns false if the
 * context is null/not-live or the binding could not be installed. A page on a
 * non-armed tab never has this called, so `window.duetos === undefined`.
 */
bool JsDomContextInstallPrivBinding(JsDomContext* ctx, priv::PrivBind* bind);

/*
 * Boot self-test. Parses a small HTML document, runs a battery of
 * scripts, and asserts the JS↔DOM effects both via the returned console
 * buffer and by re-walking the live DOM (getElementById textContent,
 * setAttribute round-trip, textContent mutation, createElement +
 * appendChild growth, getElementsByTagName length, getElementsByClassName,
 * querySelector/querySelectorAll, classList add/remove/contains/toggle,
 * addEventListener + click() firing, event bubbling, capture-phase
 * dispatch firing ancestor-before-target, `once` listeners firing exactly
 * once across two dispatches, stopPropagation, removeEventListener
 * (including capture being part of listener identity), event.target
 * identity, console.log of a DOM value). Emits `[js-dom-selftest] PASS (N/N)` on
 * success; on any
 * failure fires KBP_PROBE_V(kBootSelftestFail, idx) and emits a FAIL
 * line. Wired into boot_bringup via DUETOS_BOOT_SELFTEST after the JS
 * engine self-test.
 */
void JsDomSelfTest();

} // namespace duetos::web
