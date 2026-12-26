#pragma once

#include "web/js/interp.h"

/*
 * DuetOS -- kernel/web/js: generators (`function*`) and async functions.
 *
 * Both run their body as a COROUTINE. The interpreter keeps every evaluation
 * on one frame stack and one argument stack (interp.cpp), so a body that stops
 * at `yield` or `await` has its part of both stacks moved into a block the
 * Coroutine owns, and moved back when it goes on. A body that is running sits
 * on the shared stacks like any call.
 *
 *   generator   calling the function makes the iterator object; next(),
 *               throw() and return() resume the body
 *   async       calling the function makes a promise and runs the body at
 *               once; `await v` suspends it and subscribes to `v`, whose
 *               settlement resumes it from the microtask queue
 *
 * Bounds: a suspended body costs arena memory only (its frames, at most
 * kMaxEvalFrames), and the arena is the page's budget. A body that is running
 * adds one native RunVm, so at most kMaxNativeReentry bodies can be running
 * inside each other, and half as many when each is resumed by a script's own
 * call of next(), which is a native call too. An
 * async function that calls itself before its first `await`, or a generator
 * that delegates to itself, more often than that gets a RangeError.
 *
 * DP-13 (arena.h): a suspended body holds pointers to values of any age, so
 * a suspend counts as a mutation of the Coroutine: a scope that began after it
 * was made is kept, one that contains it can go with it. The iteration scopes
 * of the body's own loops are closed kept when it suspends inside them, so
 * what one pass of such a loop allocates stays until the page goes.
 *
 * GAP: async generators and `for await`; generator functions have no
 * `prototype`, so `instanceof` and adding methods to it do not work; a
 * generator's parameter defaults and patterns are evaluated by the first
 * next(), not by the call -- revisit when a page needs them.
 *
 * Context: kernel, single-threaded per Interp.
 */

namespace duetos::web::js
{

inline constexpr u8 kCoStart = 0;     // the body has not begun
inline constexpr u8 kCoSuspended = 1; // stopped at a `yield` / `await`
inline constexpr u8 kCoRunning = 2;
inline constexpr u8 kCoDone = 3;

struct Coroutine
{
    JsFunction* fn;
    Env* env; // parameters and `this`, bound at the call
    u8 state; // kCo*
    // Saved while suspended: frames[0] is the body's JsCall frame.
    void* frames; // EvalFrame[frameCap]
    u32 frameCount;
    u32 frameCap;
    JsValue* args; // call arguments that were half collected
    u32 argCount;
    u32 argCap;
    // While running: where its part of the two stacks begins.
    u32 entryBase;
    u32 argEntry;
    JsValue returnValue; // generator.return(v) in progress
    // Async function only.
    JsObject* promise;
    JsFunction* onFulfilled;
    JsFunction* onRejected;
};

enum class CoResumeMode : u8
{
    Next,   // the `yield` / `await` evaluates to the value
    Throw,  // it throws the value
    Return, // it returns the value, running `finally` blocks
};

/// Call a generator or async function whose arguments are bound in `env`:
/// returns the generator object, or the promise after the body's first run.
Result<JsValue> CoStart(Interp& I, JsFunction* fn, Env* env);

/// Run the body until it suspends (`suspended`: the result is the operand of
/// the `yield` / `await`), returns (the result is its value) or throws.
/// Defined in interp.cpp.
Result<JsValue> CoResume(Interp& I, Coroutine* co, CoResumeMode mode, const JsValue& v, bool& suspended);

/// The coroutine behind `iter` if it is a generator object and `next` is the
/// built-in next(), else nullptr.
Coroutine* GeneratorOf(const JsValue& iter, const JsValue& next);

// Private native ids (below kNativeCallback), after those of collections.h:
// %GeneratorPrototype% methods.
inline constexpr u16 kExtGeneratorFirst = 0x8120u;
inline constexpr u16 kExtGeneratorNext = 0x8120u;
inline constexpr u16 kExtGeneratorThrow = 0x8121u;
inline constexpr u16 kExtGeneratorReturn = 0x8122u;
inline constexpr u16 kExtGeneratorSelf = 0x8123u; // [Symbol.iterator]()
inline constexpr u16 kExtGeneratorLast = 0x8123u;
Result<JsValue> CallGeneratorNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc);

} // namespace duetos::web::js
