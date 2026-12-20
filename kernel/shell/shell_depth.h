#pragma once

#include "util/types.h"

/*
 * DuetOS kernel shell: per-invocation-chain recursion depths.
 *
 * Dispatch recurses (history recall, pipe stages, `source` -> script ->
 * Dispatch) and caps each kind of recursion. Those caps used to live in
 * function-local statics, shared by every caller. Dispatch is NOT single-
 * consumer: the keyboard, serial, terminal and OSK input paths call
 * ShellSubmit, and the drsh network task calls Dispatch directly, each on
 * its own task. A shared non-atomic counter bumped from two tasks can lose
 * an update and wrap, after which every pipe / recall / source is refused
 * (or a cap is silently lifted).
 *
 * A DispatchChain is the depth state of ONE invocation chain: all nested
 * Dispatch calls on the same task share it, a Dispatch on another task gets
 * its own. Each Dispatch (and CmdSource) holds a DispatchChain on its frame;
 * the first one on a task claims a slot keyed by the task, nested ones join
 * it, and the last one out frees it. Only the owning task touches a claimed
 * slot's counters, so they need no lock; the claim / free of the slot key is
 * an acquire / release atomic, which orders one owner's last use before the
 * next owner's first.
 *
 * Context: task context only (never IRQ). Thread affinity: a DispatchChain
 * is used only by the task that constructed it; non-copyable, non-movable.
 * When every slot is taken (kDispatchChainSlots concurrent shell tasks) the
 * chain is not Ok() and the caller refuses the command (fails closed).
 */

namespace duetos::core::shell::internal
{

inline constexpr u32 kDispatchChainSlots = 16;
// Most nested Dispatch frames one chain may hold. Measured with
// -fstack-usage on the x86_64-debug build (KASAN + UBSAN, the largest
// frames; re-measured 2026-12-19 with the quote-aware tokenizer): Dispatch
// 1880 B (its argv stays kMaxArgs; the kMaxLineTokens argv and the fold
// buffer of echo / set / alias sit in the leaf DispatchFreeText, 920 B,
// once per chain); per level it adds its wrapper, CmdSource 4776 (at most
// 8 levels, kMaxSourceDepth), the multi-ABI pipeline 3880 or the builtin
// pipe stage 1416 (together at most 8, kMaxPipeDepth), CmdScript 920,
// CmdRepeat 904, CmdWatch 888, CmdAssert 664, CmdTime 344. Worst mix at
// 16: 8 x (1880 + 4776) + 8 x (1880 + 3880) = 99,328 B of the 131,072 B
// task stack (kKernelStackPages = 32), leaving ~31 KiB for the frames
// below the shell, the innermost command and interrupts. 24 leaves too
// little (worst mix 121,728 B, ~9 KiB free). 16 still holds the largest
// legitimate chain: a full pipe (9 frames) under `source` and a wrapper
// (11).
// A `source` level also holds the script interpreter's frames, which the
// mix above leaves out: ScriptExecute 40 + ExecuteRange 104, and per open
// control block ExecuteForBlock 920 / ExecuteIfBlock 200 /
// ExecuteWhileBlock 168 plus one more ExecuteRange. One `for` around the
// inner `source` at all 8 levels adds 8 x 1168 = 9,344 B (108,672 B).
// GAP: script control blocks nest without a cap (a 64-line script can open
// ~31 `for` blocks, ~32 KiB per `source` level), so a hostile script can
// still exceed the budget above - revisit: cap block nesting in
// shell_script.cpp and count it in this mix.
inline constexpr u32 kMaxDispatchNesting = 16;

struct DispatchDepths
{
    u32 history; // nested `!` history recalls
    u32 pipe;    // nested pipe stages
    u32 source;  // nested `source` scripts
};

class DispatchChain
{
  public:
    DispatchChain();
    ~DispatchChain();
    DispatchChain(const DispatchChain&) = delete;
    DispatchChain& operator=(const DispatchChain&) = delete;

    bool Ok() const { return m_slot != nullptr; }
    // Precondition: Ok().
    DispatchDepths& Depths();
    // Index of this chain's slot, in [0, kDispatchChainSlots): stable for
    // the chain's lifetime and unique among live chains, so it can name
    // per-chain resources (the pipe file, shell_pipe.h). Precondition: Ok().
    u32 Index() const;
    // Live DispatchChain frames of this chain (1 = outermost). Dispatch
    // caps it so wrapper loops (`alias t=time t`) cannot exhaust the
    // kernel stack. Precondition: Ok().
    u32 Nesting() const;

  private:
    struct Slot* m_slot;
};

/// Key identifying the calling task (never 0). Kernel: derived from
/// sched::CurrentTaskId(); hosted tests provide their own definition.
u64 ShellChainKey();

/// Number of claimed slots (diagnostics / tests).
u32 DispatchChainSlotsInUse();

} // namespace duetos::core::shell::internal
