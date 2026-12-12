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
// Most nested Dispatch frames one chain may hold. Each level keeps a few
// kInputMax line buffers (a pipe stage adds 768 bytes), so the cap keeps a
// wrapper loop well inside the 128 KiB (kKernelStackPages) task stack
// while leaving room for an 8-stage pipe (kMaxPipeDepth) under a `source`
// and a wrapper.
inline constexpr u32 kMaxDispatchNesting = 24;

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
