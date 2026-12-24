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
// -fstack-usage on the x86_64-debug build (KASAN + UBSAN; 2026-12-23):
// Dispatch 2040 B (its argv stays kMaxArgs; the kMaxLineTokens argv and the
// fold buffer of echo / set / alias sit in the leaf DispatchFreeText, 920 B,
// once per chain). Each level adds what it recurses through:
//   - `source` (at most 8, kMaxSourceDepth): CmdSource 584 + ScriptExecute 72
//     + ExecuteRange 184 + ExecuteOneCommand 216 = 1056
//   - a pipe (at most 8, kMaxPipeDepth): the multi-ABI pipeline 3880, or the
//     builtin stage 872 + CaptureAndPublish 152
//   - another wrapper: CmdRepeat 904, CmdTime 344 (CmdScript, CmdWatch and
//     CmdAssert: under 1 KiB when last measured)
// Script control blocks add, across the whole chain and not per level, at most
// kMaxScriptBlockDepth x (ExecuteForBlock 984 + ExecuteRange 184) = 18,688 B
// (ExecuteIfBlock 280 and ExecuteWhileBlock 232 are smaller).
// Worst mix at 16: 8 x (2040 + 1056) + 8 x (2040 + 3880) + 18,688 = 90,816 B
// of the 131,072 B task stack (kKernelStackPages = 32), leaving ~39 KiB. On a
// drsh task ShellChannelService's frame and line / output buffers take about
// 16.4 KiB of that, so about 23 KiB is left for the other frames below the
// shell, the innermost command and interrupts. 16 holds
// the largest legitimate chain: a full pipe (9 frames) under `source` and a
// wrapper (11).
inline constexpr u32 kMaxDispatchNesting = 16;

// Script control blocks (`if` / `while` / `for`, all kinds together) one chain
// may hold open, `source`d scripts included. A script that would need more
// runs none of its lines (shell_script.cpp).
inline constexpr u32 kMaxScriptBlockDepth = 16;

struct DispatchDepths
{
    u32 history; // nested `!` history recalls
    u32 pipe;    // nested pipe stages
    u32 source;  // nested `source` scripts
    u32 blocks;  // open script control blocks
};

/// Answers whether the command running on the installing task's chain must end
/// (ShellStopRequested). Called on that task, possibly while it holds a
/// filesystem guard: it may take spinlocks only (drsh asks the socket layer
/// and hands it a probe frame without waiting), never block or print.
using ShellStopHookFn = bool (*)(void* ctx);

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
    friend class DispatchStopHook;
    struct Slot* m_slot;
};

/// Installs a stop hook on the calling task's chain for the object's lifetime
/// (drsh, around Dispatch). The chain it holds is not a nesting level. When no
/// chain slot is free nothing is installed and Installed() is false: the
/// caller must not run the command, which nothing could stop.
/// Task context; used only by the constructing task; `ctx` is borrowed.
class DispatchStopHook
{
  public:
    DispatchStopHook(ShellStopHookFn hook, void* ctx);
    ~DispatchStopHook();
    DispatchStopHook(const DispatchStopHook&) = delete;
    DispatchStopHook& operator=(const DispatchStopHook&) = delete;

    bool Installed() const { return m_chain.Ok(); }

  private:
    DispatchChain m_chain;
};

/// True when the calling task's chain has a stop hook and it says stop.
bool ShellChainStopRequested();

/// Key identifying the calling task (never 0). Kernel: derived from
/// sched::CurrentTaskId(); hosted tests provide their own definition.
u64 ShellChainKey();

/// Number of claimed slots (diagnostics / tests).
u32 DispatchChainSlotsInUse();

} // namespace duetos::core::shell::internal
