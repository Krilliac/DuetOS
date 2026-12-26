#pragma once

#include "util/result.h"
#include "util/types.h"
#include "web/js/interp.h"

/*
 * DuetOS - kernel/web/js: Promise + the microtask (job) queue.
 *
 * A Promise is a JsObject tagged JsHostKind::Promise whose hostData is a
 * PromiseData (state, value, pending reactions). Settling turns reactions
 * into Microtasks on the Interp FIFO; the EMBEDDER drains the queue at a
 * checkpoint (JsEval end, JsDomContextRunScript end, after every timer
 * callback and host event dispatch) via DrainMicrotasks.
 *
 * Bounds: <= kMaxPendingMicrotasks queued jobs (OutOfMemory past it); each
 * drained job costs one Interp::stepBudget step plus its callback's steps,
 * so a self-requeueing chain dies with Timeout. Drained nodes go to a free
 * list. DP-13: Enqueue retains JsValues in Interp state -> Arena::RetainForTurn()
 * (an embedder whose turn ends with jobs still queued calls Arena::Poison());
 * reaction-list / value writes -> Arena::NoteMutation(data).
 *
 * Context: kernel, single-threaded per Interp.
 */

namespace duetos::web::js
{

inline constexpr u32 kMaxPendingMicrotasks = 4096;

// Private native ids (below kNativeCallback, covered by the SEC-101 guards).
inline constexpr u16 kExtPromiseFirst = 0x8080u;
inline constexpr u16 kExtPromiseCtor = 0x8080u;
inline constexpr u16 kExtPromiseResolve = 0x8081u;
inline constexpr u16 kExtPromiseReject = 0x8082u;
inline constexpr u16 kExtPromiseAll = 0x8083u;
inline constexpr u16 kExtPromiseRace = 0x8084u;
inline constexpr u16 kExtPromiseThen = 0x8085u;
inline constexpr u16 kExtPromiseCatch = 0x8086u;
inline constexpr u16 kExtPromiseFinally = 0x8087u;
inline constexpr u16 kExtQueueMicrotask = 0x8088u;
inline constexpr u16 kExtPromiseLast = 0x8088u;

enum class MicrotaskKind : u8
{
    Reaction,
    Finally,
    ResolveThenable,
    Callback,
};

struct Microtask
{
    MicrotaskKind kind;
    bool rejected;       // Reaction/Finally: source promise was rejected
    JsFunction* handler; // nullptr = pass the outcome through
    JsObject* derived;   // promise settled with the outcome (nullptr = none)
    JsValue arg;         // settled value / reason
    JsValue thenable;    // ResolveThenable: `this` for handler
    Microtask* next;
};

Result<void> InstallPromise(Interp& I);
Result<JsObject*> NewPromise(Interp& I);
Result<void> ResolvePromise(Interp& I, JsObject* p, const JsValue& v);
Result<void> RejectPromise(Interp& I, JsObject* p, const JsValue& reason);
/// Attach reactions to `value` (wrapped via Promise.resolve semantics) without
/// allocating a derived promise. Used by Promise.all/race, await and fetch.
Result<void> PromiseSubscribe(Interp& I, const JsValue& value, JsFunction* onFulfilled, JsFunction* onRejected);
Result<JsValue> CallPromiseNative(Interp& I, u16 id, const JsValue& thisVal, const JsValue* args, u32 argc);
/// Run queued jobs (FIFO, including jobs they enqueue) until empty. Returns
/// the job count, or Timeout / OutOfMemory on an engine fault (the remaining
/// queue is kept for the next checkpoint). Re-entrant calls are no-ops.
Result<u32> DrainMicrotasks(Interp& I);
bool IsPromise(const JsValue& v);

} // namespace duetos::web::js
