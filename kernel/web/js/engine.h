#pragma once

#include "util/result.h"
#include "util/types.h"
#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: public engine API.
 *
 * A from-scratch tree-walking JavaScript interpreter CORE (language
 * only; DOM bindings are a later swarm). Evaluate a script, capture
 * its completion value and any `console.log` output.
 *
 * Bounded execution: every interpreter step decrements a budget. A
 * runaway script (`while(true){}`) hits the budget and returns
 * ErrorCode::Timeout instead of hanging the caller — CRITICAL for not
 * wedging the boot. Recursion depth is separately capped to bound the
 * native C++ stack.
 *
 * See value.h for the (tagged int / Sf32) number model and its GAP.
 */

namespace duetos::web::js
{

using duetos::core::ErrorCode;
using duetos::core::Result;

// Per-eval limits. Generous enough for deep recursion and the self-test
// battery, tight enough that a hostile loop dies in well under a schedule
// tick. JS function calls run on an arena-backed iterative execution-frame
// stack (O(1) native C++ stack depth), so kMaxCallDepth is enforced by the
// VM and raises a catchable RangeError cleanly instead of smashing the
// kernel stack.
inline constexpr u64 kDefaultStepBudget = 5'000'000;
inline constexpr u32 kMaxCallDepth = 512;
// SEC-007: coarse parser-recursion backstop. The parser still recurses on
// the native C++ stack; on a kstack-arena worker the frame-address guard
// (kJsStackGuardMargin, below) is the true limit, while boot-context
// threads run on a larger non-arena stack bounded by kMaxParseDepth.
inline constexpr u32 kMaxParseDepth = 200;

// Native (kernel) stack-overflow guard margin (bytes) used by the parser
// (SEC-007) and by C++-reentrant native callbacks (e.g. nested Array.map).
// Pure JS-to-JS calls execute iteratively on the arena-backed dynamic
// call-frame stack in interp.cpp and consume O(1) native stack, so deep
// JS recursion (256..512+ frames) runs safely and raises a catchable
// RangeError at EvalConfig::maxDepth without ever approaching the guard
// page.
inline constexpr u64 kJsStackGuardMargin = 24u * 1024u;

// Total arena bytes the engine carves for one eval (tokens + AST +
// dynamic call-frame stack + runtime values + console buffer headroom).
// Caller may pass its own.
inline constexpr u64 kDefaultArenaBytes = 1024 * 1024;

struct EvalConfig
{
    u64 stepBudget = kDefaultStepBudget;
    u32 maxDepth = kMaxCallDepth;
};

/*
 * Evaluate `src` (length `len`). On success, *out receives the
 * completion value and `console_out` receives the captured
 * console.log output (NUL-terminated, truncated to console_cap-1).
 *
 * `scratch`/`scratchLen` is the arena backing store. If `scratch` is
 * null, the engine uses an internal static buffer (single-threaded
 * boot/self-test use only). Real concurrent callers must pass their
 * own buffer.
 *
 * Errors:
 *   InvalidArgument — lex/parse error (bad syntax)
 *   Timeout         — step budget exhausted (runaway script)
 *   Overflow        — call-depth limit hit (runaway recursion)
 *   OutOfMemory     — arena exhausted
 *   BadState        — a runtime type error (e.g. calling a non-fn)
 */
Result<void> JsEval(const char* src, u32 len, JsValue* out, char* console_out, u32 console_cap,
                    const EvalConfig& cfg = EvalConfig{}, u8* scratch = nullptr, u64 scratchLen = 0);

// Convenience for callers/tests that only want the console output and
// a coarse string form of the result. Writes the result's ToString
// into result_out (NUL-terminated, truncated).
Result<void> JsEvalToString(const char* src, u32 len, char* result_out, u32 result_cap, char* console_out,
                            u32 console_cap, const EvalConfig& cfg = EvalConfig{});

/*
 * Boot self-test. Evaluates a battery of snippets and asserts results
 * (arithmetic/precedence, closures, recursion, loops, string/array
 * methods, objects, ternary/logical short-circuit, typeof, ===vs==,
 * and the step-budget killing an infinite loop). Emits
 *   [js-selftest] PASS (N/N snippets)
 * on success; on any failure fires KBP_PROBE_V(kBootSelftestFail,...)
 * and emits a FAIL line. Wired into boot_bringup via
 * DUETOS_BOOT_SELFTEST after the browser/net self-tests.
 */
void JsSelfTest();

} // namespace duetos::web::js
