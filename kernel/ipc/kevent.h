#pragma once

#include "ipc/kobject.h"
#include "sched/sched.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — concrete `KEvent` kernel object, v0 (plan A3-followup).
 *
 * WHAT
 *   Second concrete `KObject` subclass (after `KMutex`). A binary
 *   signaling primitive: tasks block on it until it's signaled,
 *   then either one waiter (auto-reset) or all waiters
 *   (manual-reset) wake up.
 *
 * MAPS TO
 *   - Win32 `CreateEvent` / `SetEvent` / `ResetEvent` / `WaitForSingleObject`
 *   - POSIX condition-variable + bool flag idiom (the canonical
 *     "wait until something happens" primitive).
 *
 * WHY
 *   The existing `Process::win32_events` array is Win32-shaped
 *   (kWaitObject0 / kWaitTimeout, eight slots, reachable only
 *   from SYS_EVENT_*). A native (non-Win32) workload that wants
 *   "wake-me-on-condition" has nowhere to go. KEvent is that
 *   home — every ABI front-end converges on the same refcounted,
 *   handle-tabled, type-tagged primitive.
 *
 * ABI ROUTING
 *   `SYS_EVENT_*` resolves a generation-tagged handle through the
 *   process HandleTable and calls this object directly. The ABI
 *   adapter translates the explicit wait result without owning a
 *   second event state machine.
 *
 * RESET SEMANTICS
 *   - `manual_reset == true`: `Set` wakes EVERY waiter and the
 *     event STAYS signaled until `Reset` clears it. New waiters
 *     arriving after `Set` see the signaled state and return
 *     immediately.
 *   - `manual_reset == false`: `Set` wakes ONE waiter and
 *     atomically clears `signaled` for that wakeup (the woken
 *     task observes the event as cleared). If no waiter is
 *     queued, the event stays signaled until exactly one waiter
 *     consumes it.
 *
 * THREADING
 *   `Set` / `Reset` / `Wait` all serialise through the embedded
 *   `sched::Mutex`. The condvar's broadcast (manual) or signal
 *   (auto) handles the wakeup. No spinning on the wait side.
 */

namespace duetos::ipc
{

enum class KEventWaitResult : u8
{
    Signaled,
    TimedOut,
    Cancelled,
    Failed,
};

struct KEvent
{
    /// MUST be first — `KObject*` ↔ `KEvent*` cast shape.
    KObject base;

    sched::Mutex inner;
    sched::Condvar cv;
    bool manual_reset;
    bool signaled;
    /// Count of `KEventSet` calls (wraps). Read/written under `inner`.
    /// Lets a waiter that snapshotted it before blocking recognise a
    /// Set that was already undone by a Reset (PulseEvent) by the time
    /// it reacquired the mutex -- see KEventWaitTimedSince.
    u64 set_epoch;
};

/// Allocate + zero-init + KObjectInit a fresh KEvent. Caller
/// hands the returned reference to a HandleTable. Returns
/// `Err{ErrorCode::OutOfMemory}` on heap exhaustion.
::duetos::core::Result<KEvent*> KEventCreate(bool manual_reset, bool initially_signaled);

/// Signal the event. Manual-reset wakes every waiter; auto-reset
/// wakes exactly one waiter (or signals "stays-signaled" until a
/// future waiter consumes it). Idempotent — calling `Set` on an
/// already-signaled manual-reset event is a no-op.
void KEventSet(KEvent* e);

/// Clear the signal (Win32 ResetEvent). Applies to both reset modes:
/// an auto-reset event Set with no waiter queued keeps its pending
/// signal until a wait consumes it or this call drops it.
void KEventReset(KEvent* e);

/// Block until the event is signaled. On auto-reset, atomically
/// clears the signal before returning so only one waiter
/// consumes a single `Set`. Wakes immediately if the event is
/// already signaled at the time of the call. Cooperative task
/// cancellation returns `Cancelled` only after the companion
/// mutex is reacquired and the operation's object pin is dropped.
KEventWaitResult KEventWait(KEvent* e);

/// Timed variant. Blocks at most `ticks` timer ticks for the
/// event to signal. The result distinguishes signal consumption,
/// timeout, cooperative cancellation, and invalid/lifetime failure.
/// The deadline is computed once at entry and respected across
/// spurious wakeups + race-losses against other waiters. `ticks ==
/// 0` is "test only" — returns `Signaled` iff the event is already
/// signaled at call time (and consumes it on auto-reset), otherwise
/// `TimedOut` without blocking.
///
/// Backs the timed-wait variant of WaitForSingleObject on an
/// event handle through `SYS_EVENT_WAIT`.
KEventWaitResult KEventWaitTimed(KEvent* e, u64 ticks);

/// Snapshot `set_epoch` under the inner mutex. Pair with
/// KEventWaitTimedSince to build a wait that cannot miss a pulse that
/// lands after the snapshot. Returns 0 for a null event.
u64 KEventSetEpoch(KEvent* e);

/// Like KEventWaitTimed (`infinite` ignores `ticks`), but for a
/// MANUAL-reset event the wait is also satisfied when any Set happened
/// after `epoch_snapshot` was taken, even if a Reset has since cleared
/// `signaled` (PulseEvent semantics: a pulse releases every thread
/// that was waiting when it fired). Auto-reset events ignore the
/// snapshot -- a Set there is a single token consumed by exactly one
/// waiter, so treating an already-consumed Set as ours would let two
/// waiters both succeed on one signal. Backs the atomic
/// SignalObjectAndWait path in SYS_WIN32_EXT_OP.
KEventWaitResult KEventWaitTimedSince(KEvent* e, u64 ticks, bool infinite, u64 epoch_snapshot);

/// Non-blocking peek at the signaled state. Locks the inner
/// mutex briefly. Returns the current value of `signaled` —
/// race-prone by design (caller is expected to be a poll loop
/// such as WaitForMultipleObjects that re-tests). Does not
/// consume the signal even on auto-reset events.
bool KEventIsSignaled(KEvent* e);

/// If `e` is auto-reset, atomically clear `signaled`; if
/// manual-reset, no-op. Locks the inner mutex briefly. Used by
/// WaitForMultipleObjects after the wait set is satisfied to
/// claim the wakeup on auto-reset slots while leaving manual-
/// reset slots latched (Win32 contract).
void KEventClearAutoReset(KEvent* e);

/// Boot-time self-test. Allocates one auto-reset and one
/// manual-reset KEvent on the heap, inserts both into a synthetic
/// HandleTable, exercises the Set / Reset / consume semantics
/// without spawning waiter tasks (the v0 test verifies the state
/// machine on the fast path — Wait-with-blocking is exercised
/// once a future contention test spawns a waiter), removes both,
/// asserts destroy fires twice. Panics on any mismatch.
void KEventSelfTest();

} // namespace duetos::ipc
