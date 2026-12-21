#pragma once

#include "ipc/kobject.h"
#include "ipc/kwait_list.h"
#include "util/types.h"

/*
 * DuetOS - blocking wait on up to 64 objects at once.
 *
 * WHAT
 *   The one implementation behind SYS_WAIT_MULTI, and so behind Win32
 *   WaitForMultipleObjects(Ex) and NtWaitForMultipleObjects.
 *
 * SEMANTICS (as on NT)
 *   - Wait-any takes the lowest-index object that is ready and consumes
 *     that one only: an auto-reset event is cleared, a semaphore loses
 *     one permit, a mutex becomes owned by the caller (recursively if it
 *     already is).
 *   - Wait-all consumes every object in one step, or none. It never holds
 *     part of the set while it sleeps. One object may not appear twice.
 *   - A ready object wins over a pending alert, and an alert wins over a
 *     timeout.
 *   - A manual-reset event that was set and reset again while a wait-any
 *     slept still ends the wait (PulseEvent).
 *
 * OWNERSHIP AND THREAD AFFINITY
 *   The caller owns one reference per object for the whole call, so
 *   closing a handle during the wait is harmless. Runs in the context of
 *   the waiting task, which must hold no lock. A cancelled (killed) task
 *   gets `Cancelled` and unwinds normally. No allocation: about 6 KiB of
 *   the 128 KiB kernel stack at the maximum count.
 */

namespace duetos::ipc
{

inline constexpr u32 kMultiWaitMax = 64;

enum class KWaitKind : u8
{
    Event,
    Semaphore,
    Mutex,
    /// A state read through a callback and never consumed: thread exit,
    /// process exit, console input, or a handle that is always ready.
    Latch,
};

struct KWaitItem
{
    KWaitKind kind;
    /// Event, Semaphore, Mutex: the object, referenced by the caller.
    KObject* object;
    /// Latch: returns the current state. May take spinlocks, must not
    /// sleep. `context` and `key` are its arguments and its identity.
    bool (*ready)(void* context, u64 key);
    void* context;
    u64 key;
    /// Latch: the list signalled when the state changes, or null when it
    /// never does.
    KWaitList* list;
};

struct KMultiWaitRequest
{
    const KWaitItem* items;
    u32 count; ///< 0 is allowed only with `alerted` set.
    bool wait_all;
    bool infinite;
    u64 ticks; ///< Ignored when `infinite`. 0 tests and never sleeps.
    /// Optional alert source. `alerted` follows the rules of `ready`.
    bool (*alerted)(void* context);
    void* alert_context;
    KWaitList* alert_list;
};

enum class KMultiWaitStatus : u8
{
    Signaled,
    Abandoned, ///< Signaled, and a taken mutex had lost its owner.
    TimedOut,
    Alerted,
    Cancelled,
    Invalid, ///< Bad count, or a duplicate object in a wait-all.
};

struct KMultiWaitResult
{
    KMultiWaitStatus status;
    u32 index; ///< Wait-any: which item. Wait-all: 0.
};

KMultiWaitResult KMultiWait(const KMultiWaitRequest& request);

} // namespace duetos::ipc
