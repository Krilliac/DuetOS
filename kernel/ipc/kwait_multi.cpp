/*
 * DuetOS - blocking wait on several objects. See kwait_multi.h for the
 * contract and kwait_list.h for the wake protocol.
 */

#include "ipc/kwait_multi.h"

#include "core/panic.h"
#include "ipc/kevent.h"
#include "ipc/kmutex.h"
#include "ipc/ksemaphore.h"
#include "sched/sched.h"

namespace duetos::ipc
{

namespace
{

constexpr u64 kMaxRelativeWaitTicks = (~u64{0}) >> 1;

/// Per-call state, on the waiting task's stack.
struct WaitState
{
    KMultiWaiter waiter;
    KWaitBlock blocks[kMultiWaitMax + 1]; // + 1 for the alert list
    /// Wait-any: `KEvent::set_epoch` when the wait first saw the event.
    u64 epochs[kMultiWaitMax];
    /// Wait-all: events and semaphores in lock order, then the mutexes.
    u8 locked_order[kMultiWaitMax];
    u8 mutex_items[kMultiWaitMax];
    u32 locked_count;
    u32 mutex_count;
};

KEvent* AsEvent(const KWaitItem& item)
{
    return reinterpret_cast<KEvent*>(item.object);
}

KSemaphore* AsSemaphore(const KWaitItem& item)
{
    return reinterpret_cast<KSemaphore*>(item.object);
}

KMutex* AsMutex(const KWaitItem& item)
{
    return reinterpret_cast<KMutex*>(item.object);
}

KWaitList* ListOf(const KWaitItem& item)
{
    switch (item.kind)
    {
    case KWaitKind::Event:
        return &AsEvent(item)->waiters;
    case KWaitKind::Semaphore:
        return &AsSemaphore(item)->waiters;
    case KWaitKind::Mutex:
        return &AsMutex(item)->waiters;
    case KWaitKind::Latch:
        return item.list;
    }
    return nullptr;
}

bool SameObject(const KWaitItem& a, const KWaitItem& b)
{
    if (a.kind != b.kind)
        return false;
    if (a.kind == KWaitKind::Latch)
        return a.ready == b.ready && a.context == b.context && a.key == b.key;
    return a.object == b.object;
}

bool HasDuplicate(const KMultiWaitRequest& request)
{
    for (u32 i = 1; i < request.count; ++i)
        for (u32 j = 0; j < i; ++j)
            if (SameObject(request.items[i], request.items[j]))
                return true;
    return false;
}

/// Consume `item` if it is ready. `first` marks the pass that runs before
/// the wait can sleep, which is when the event epoch is recorded.
bool TryTake(const KWaitItem& item, u64* epoch, bool first, bool* abandoned)
{
    switch (item.kind)
    {
    case KWaitKind::Event:
    {
        KEvent* e = AsEvent(item);
        sched::MutexLock(&e->inner);
        if (first)
            *epoch = e->set_epoch;
        const bool pulsed = e->manual_reset && e->set_epoch != *epoch;
        const bool taken = e->signaled || pulsed;
        if (taken && !e->manual_reset)
            e->signaled = false;
        sched::MutexUnlock(&e->inner);
        return taken;
    }
    case KWaitKind::Semaphore:
    {
        KSemaphore* s = AsSemaphore(item);
        sched::MutexLock(&s->inner);
        const bool taken = s->count > 0;
        if (taken)
            --s->count;
        sched::MutexUnlock(&s->inner);
        return taken;
    }
    case KWaitKind::Mutex:
    {
        KMutex* m = AsMutex(item);
        return KMutexTryAcquireAll(&m, 1, abandoned);
    }
    case KWaitKind::Latch:
        return item.ready(item.context, item.key);
    }
    return false;
}

bool TryAny(const KMultiWaitRequest& request, WaitState& state, bool first, KMultiWaitResult* result)
{
    for (u32 i = 0; i < request.count; ++i)
    {
        bool abandoned = false;
        if (TryTake(request.items[i], &state.epochs[i], first, &abandoned))
        {
            *result = {abandoned ? KMultiWaitStatus::Abandoned : KMultiWaitStatus::Signaled, i};
            return true;
        }
    }
    return false;
}

/// Order the objects that have an inner lock by address, so two wait-alls
/// over the same objects cannot deadlock on each other.
void PrepareAll(const KMultiWaitRequest& request, WaitState& state)
{
    for (u32 i = 0; i < request.count; ++i)
    {
        const KWaitItem& item = request.items[i];
        if (item.kind == KWaitKind::Mutex)
        {
            state.mutex_items[state.mutex_count++] = static_cast<u8>(i);
            continue;
        }
        if (item.kind == KWaitKind::Latch)
            continue;
        u32 at = state.locked_count++;
        while (at > 0 && reinterpret_cast<uptr>(request.items[state.locked_order[at - 1]].object) >
                             reinterpret_cast<uptr>(item.object))
        {
            state.locked_order[at] = state.locked_order[at - 1];
            --at;
        }
        state.locked_order[at] = static_cast<u8>(i);
    }
}

bool TryAll(const KMultiWaitRequest& request, WaitState& state, KMultiWaitResult* result)
{
    // Latches are read first and without a lock: thread and process exit
    // never revert, so a true answer stays true while the rest is taken.
    for (u32 i = 0; i < request.count; ++i)
    {
        const KWaitItem& item = request.items[i];
        if (item.kind == KWaitKind::Latch && !item.ready(item.context, item.key))
            return false;
    }

    // Lock every event and semaphore, stopping at the first that is not
    // ready. While all locks are held nobody else can consume or reset.
    bool ready = true;
    u32 held = 0;
    while (ready && held < state.locked_count)
    {
        const KWaitItem& item = request.items[state.locked_order[held]];
        if (item.kind == KWaitKind::Event)
        {
            sched::MutexLock(&AsEvent(item)->inner);
            ready = AsEvent(item)->signaled;
        }
        else
        {
            sched::MutexLock(&AsSemaphore(item)->inner);
            ready = AsSemaphore(item)->count > 0;
        }
        ++held;
    }

    // Mutexes last: taking them is the only step that can still fail, and
    // it takes all of them or none.
    bool abandoned = false;
    if (ready && state.mutex_count != 0)
    {
        KMutex* mutexes[kMultiWaitMax];
        for (u32 i = 0; i < state.mutex_count; ++i)
            mutexes[i] = AsMutex(request.items[state.mutex_items[i]]);
        ready = KMutexTryAcquireAll(mutexes, state.mutex_count, &abandoned);
    }

    while (held > 0)
    {
        const KWaitItem& item = request.items[state.locked_order[--held]];
        if (item.kind == KWaitKind::Event)
        {
            KEvent* e = AsEvent(item);
            if (ready && !e->manual_reset)
                e->signaled = false;
            sched::MutexUnlock(&e->inner);
        }
        else
        {
            KSemaphore* s = AsSemaphore(item);
            if (ready)
                --s->count;
            sched::MutexUnlock(&s->inner);
        }
    }
    if (ready)
        *result = {abandoned ? KMultiWaitStatus::Abandoned : KMultiWaitStatus::Signaled, 0};
    return ready;
}

} // namespace

namespace
{

// Nothing but latches (a thread or process to exit, a key, nothing at all):
// with no timeout such a wait is as long as what it waits for, not a hang.
// An event, semaphore or mutex that nobody signals stays reportable.
bool OnlyLatches(const KMultiWaitRequest& request)
{
    for (u32 i = 0; i < request.count; ++i)
        if (request.items[i].kind != KWaitKind::Latch)
            return false;
    return true;
}

} // namespace

KMultiWaitResult KMultiWait(const KMultiWaitRequest& request)
{
    const bool alertable = request.alerted != nullptr;
    if (request.count > kMultiWaitMax || (request.count == 0 && !alertable))
        return {KMultiWaitStatus::Invalid, 0};
    // With one object the two modes mean the same, and wait-any also
    // honours PulseEvent.
    const bool wait_all = request.wait_all && request.count > 1;
    if (wait_all && HasDuplicate(request))
        return {KMultiWaitStatus::Invalid, 0};

    WaitState state{};
    if (wait_all)
        PrepareAll(request, state);

    // One look at everything. Fills `result` and returns true when the
    // wait is over.
    KMultiWaitResult result{KMultiWaitStatus::TimedOut, 0};
    const auto settled = [&](bool first) -> bool
    {
        if (wait_all ? TryAll(request, state, &result) : TryAny(request, state, first, &result))
            return true;
        if (alertable && request.alerted(request.alert_context))
        {
            result = {KMultiWaitStatus::Alerted, 0};
            return true;
        }
        return false;
    };

    // Most calls end here, before any list is touched.
    if (settled(true) || (!request.infinite && request.ticks == 0))
        return result;

    state.waiter.queue.idle_wait = request.infinite && OnlyLatches(request);

    const u64 start = sched::SchedNowTicks();
    const u64 budget = request.ticks > kMaxRelativeWaitTicks ? kMaxRelativeWaitTicks : request.ticks;

    for (u32 i = 0; i < request.count; ++i)
        if (KWaitList* list = ListOf(request.items[i]))
            KWaitListAdd(list, &state.blocks[i], &state.waiter);
    if (request.alert_list != nullptr)
        KWaitListAdd(request.alert_list, &state.blocks[kMultiWaitMax], &state.waiter);

    for (;;)
    {
        const u64 observed = __atomic_load_n(&state.waiter.sequence, __ATOMIC_ACQUIRE);
        if (settled(false))
            break;

        sched::WaitQueueBlockResult blocked;
        if (request.infinite)
        {
            blocked = sched::WaitQueueBlockIfSequenceUnchangedCancellable(&state.waiter.queue, &state.waiter.sequence,
                                                                          observed);
        }
        else
        {
            const u64 elapsed = sched::SchedNowTicks() - start;
            if (elapsed >= budget)
            {
                result = {KMultiWaitStatus::TimedOut, 0};
                break;
            }
            blocked = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
                &state.waiter.queue, &state.waiter.sequence, observed, budget - elapsed);
        }
        if (blocked == sched::WaitQueueBlockResult::Cancelled)
        {
            result = {KMultiWaitStatus::Cancelled, 0};
            break;
        }
        // Woken, SequenceChanged and TimedOut all look again first, so a
        // signal that races the deadline is not dropped.
    }

    for (u32 i = 0; i < request.count; ++i)
        if (KWaitList* list = ListOf(request.items[i]))
            KWaitListRemove(list, &state.blocks[i]);
    if (request.alert_list != nullptr)
        KWaitListRemove(request.alert_list, &state.blocks[kMultiWaitMax]);
    return result;
}

} // namespace duetos::ipc
