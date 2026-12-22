#pragma once

#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/types.h"

/*
 * DuetOS - per-object list of multi-object waiters.
 *
 * WHAT
 *   A `KWaitList` sits inside every object that a multi-object wait can
 *   name (event, semaphore, mutex, thread row, process, console input).
 *   A waiting task links one `KWaitBlock` into each list it cares about,
 *   and all of its blocks point at one `KMultiWaiter` on which it sleeps.
 *   `KWaitListSignal` wakes every waiter linked at that moment.
 *
 * NO LOST WAKES
 *   A source changes its state first and signals second. A waiter links
 *   itself first and reads the state second. Both use the list lock, so
 *   either the signal sees the block, or the waiter sees the new state.
 *   The waiter samples `KMultiWaiter::sequence` before it reads any state
 *   and blocks only while the sequence is unchanged, which closes the
 *   window between the read and the sleep.
 *
 * OWNERSHIP AND LIFETIME
 *   Blocks and waiters live on the waiting task's kernel stack; nothing
 *   is allocated. `KWaitListRemove` takes the list lock, so when it
 *   returns no signaler can still hold a pointer to the block or, once
 *   every block is removed, to the waiter. The waiter must keep the
 *   object that embeds the list alive until then.
 *
 *   The signaler needs the object as well. An event or a semaphore signals
 *   while it holds its `inner` mutex, because a woken waiter may drop the
 *   last reference as soon as it has had that mutex. Every other source
 *   holds a reference to the object across the signal.
 *
 * LOCK ORDER
 *   event / semaphore `inner` -> KWaitList::lock -> g_sched_lock. Never
 *   signal with a scheduler or wait-list lock held.
 */

namespace duetos::ipc
{

/// One sleeping task. `sequence` counts signals and is only ever advanced.
struct KMultiWaiter
{
    u64 sequence;
    sched::WaitQueue queue;
};

/// Link between one waiter and one list. Guarded by the list's lock.
struct KWaitBlock
{
    KWaitBlock* next;
    KWaitBlock* prev;
    KMultiWaiter* waiter;
};

/// Zero-initialised is the valid empty state.
struct KWaitList
{
    sync::SpinLock lock;
    KWaitBlock* head;
};

/// Link `block` for `waiter`. O(1), any task context, does not block.
void KWaitListAdd(KWaitList* list, KWaitBlock* block, KMultiWaiter* waiter);

/// Unlink `block`. It must be linked on `list`.
void KWaitListRemove(KWaitList* list, KWaitBlock* block);

/// Tell every linked waiter to look at its objects again. Call it after
/// the state change, and while something keeps the object that embeds the
/// list alive. An empty list costs one uncontended lock.
void KWaitListSignal(KWaitList* list);

} // namespace duetos::ipc
