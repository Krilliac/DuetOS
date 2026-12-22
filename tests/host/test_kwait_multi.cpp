// test_kwait_multi.cpp - the multi-object wait under real concurrency.
//
// Links the shipping kwait_multi.cpp, kwait_list.cpp, kevent.cpp,
// ksemaphore.cpp and kmutex.cpp. Only the layer below them is replaced: one
// std::mutex stands in for g_sched_lock and each "task" is a host thread, so
// the wake protocol, the take-one-or-all rules and the ownership ledger run
// with true parallelism. Waits in the stress cases are infinite: a lost wake
// shows up as the watchdog abort, not as a slow pass.

#include "host_test_helper.h"

#include "ipc/handle_table.h"
#include "ipc/kevent.h"
#include "ipc/kmutex.h"
#include "ipc/kobject.h"
#include "ipc/ksemaphore.h"
#include "ipc/kwait_multi.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace duetos::sched
{
struct Task
{
    u64 id = 0;
    bool killed = false;
    bool woken = false;
    WaitQueue* blocked_on = nullptr;
    Task* next = nullptr;
    AbandonableOwnershipNode* ledger = nullptr;
    std::condition_variable cv;
};
} // namespace duetos::sched

namespace
{
using namespace duetos;
using sched::Task;
using sched::WaitQueue;
using sched::WaitQueueBlockResult;

std::mutex g_sched;
thread_local Task* t_self = nullptr;
std::atomic<u64> g_next_tid{1};
std::atomic<int> g_live_objects{0};
std::atomic<int> g_blocks{0}; // how often any task slept on something other than a mutex
std::mutex g_kobject;
/// Set by a task whose MutexUnlock must not return before the flag is true:
/// an interrupt that lands right after the unlock and lasts that long.
thread_local const std::atomic<bool>* t_unlock_returns_after = nullptr;

u64 NowTicks()
{
    using namespace std::chrono;
    return static_cast<u64>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

[[noreturn]] void Die(const char* what)
{
    std::fprintf(stderr, "FAIL: %s\n", what);
    std::abort();
}

/// Widen the window between a waiter's last look at its objects and its
/// sleep, where an unprotected signal would get lost.
void Jitter()
{
    thread_local u32 n = 0;
    if (++n % 3 == 0)
        std::this_thread::yield();
}

void Enqueue(WaitQueue* wq, Task* t)
{
    t->next = nullptr;
    t->woken = false;
    t->blocked_on = wq;
    if (wq->tail != nullptr)
        wq->tail->next = t;
    else
        wq->head = t;
    wq->tail = t;
}

void Dequeue(Task* t)
{
    WaitQueue* wq = t->blocked_on;
    Task* prev = nullptr;
    for (Task* it = wq->head; it != t; it = it->next)
        prev = it;
    (prev != nullptr ? prev->next : wq->head) = t->next;
    if (wq->tail == t)
        wq->tail = prev;
    t->next = nullptr;
    t->blocked_on = nullptr;
}

Task* WakeHead(WaitQueue* wq)
{
    Task* t = wq->head;
    if (t != nullptr)
    {
        Dequeue(t);
        t->woken = true;
        t->cv.notify_one();
    }
    return t;
}

// Caller holds g_sched through `lock` and has not enqueued yet.
WaitQueueBlockResult BlockLocked(std::unique_lock<std::mutex>& lock, WaitQueue* wq, bool timed, u64 ticks,
                                 bool cancellable)
{
    Task* self = t_self;
    if (cancellable && self->killed)
        return WaitQueueBlockResult::Cancelled;
    Enqueue(wq, self);
    const auto done = [&] { return self->woken || (cancellable && self->killed); };
    // The largest tick counts mean "forever"; keep them inside chrono's range.
    if (!timed || ticks > 1000000)
        self->cv.wait(lock, done);
    else
        self->cv.wait_for(lock, std::chrono::milliseconds(ticks), done);
    if (self->woken)
        return cancellable && self->killed ? WaitQueueBlockResult::Cancelled : WaitQueueBlockResult::Woken;
    Dequeue(self);
    return cancellable && self->killed ? WaitQueueBlockResult::Cancelled : WaitQueueBlockResult::TimedOut;
}

/// A sleep a polling waiter would repeat. Sleeping on a mutex is not one: a
/// woken waiter may find its waker still inside the object's lock.
WaitQueueBlockResult ParkLocked(std::unique_lock<std::mutex>& lock, WaitQueue* wq, bool timed, u64 ticks,
                                bool cancellable)
{
    if (!(cancellable && t_self->killed))
        ++g_blocks;
    return BlockLocked(lock, wq, timed, ticks, cancellable);
}

void UnlockLocked(sched::Mutex* m)
{
    if (m->owner != t_self)
        Die("mutex unlocked by a task that does not own it");
    m->owner = WakeHead(&m->waiters); // FIFO hand-off
}

void LockLocked(std::unique_lock<std::mutex>& lock, sched::Mutex* m)
{
    if (m->owner == t_self)
        Die("mutex self-deadlock");
    if (m->owner == nullptr)
        m->owner = t_self;
    else
        (void)BlockLocked(lock, &m->waiters, false, 0, false);
}
} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "FAIL: Panic: %s: %s\n", subsystem, message);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64)
{
    Panic(subsystem, message);
}
void DebugPanicOrWarn(const char* subsystem, const char* message)
{
    Panic(subsystem, message);
}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogA2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    ++g_live_objects;
    return std::malloc(bytes);
}
void KFree(void* ptr)
{
    --g_live_objects;
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    const u32 ticket = __atomic_fetch_add(&lock.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&lock.now_serving, __ATOMIC_ACQUIRE) != ticket)
        std::this_thread::yield();
    return {};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    __atomic_fetch_add(&lock.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return NowTicks();
}
u64 CurrentTaskId()
{
    return t_self->id;
}
u64 WaitQueueWakeAll(WaitQueue* wq)
{
    std::lock_guard<std::mutex> guard(g_sched);
    u64 n = 0;
    while (WakeHead(wq) != nullptr)
        ++n;
    return n;
}
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue* wq, const u64* sequence, u64 observed)
{
    Jitter();
    std::unique_lock<std::mutex> lock(g_sched);
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return false;
    return ParkLocked(lock, wq, false, 0, false) == WaitQueueBlockResult::Woken;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue* wq, const u64* sequence, u64 observed)
{
    Jitter();
    std::unique_lock<std::mutex> lock(g_sched);
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return WaitQueueBlockResult::SequenceChanged;
    return ParkLocked(lock, wq, false, 0, true);
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence,
                                                                         u64 observed, u64 ticks)
{
    Jitter();
    std::unique_lock<std::mutex> lock(g_sched);
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return WaitQueueBlockResult::SequenceChanged;
    return ParkLocked(lock, wq, true, ticks, true);
}
void MutexLock(Mutex* m)
{
    std::unique_lock<std::mutex> lock(g_sched);
    LockLocked(lock, m);
}
void MutexUnlock(Mutex* m)
{
    {
        std::lock_guard<std::mutex> guard(g_sched);
        UnlockLocked(m);
    }
    while (t_unlock_returns_after != nullptr && !t_unlock_returns_after->load())
        std::this_thread::yield();
}
bool MutexTryLockAll(Mutex* const* mutexes, u32 count)
{
    std::lock_guard<std::mutex> guard(g_sched);
    for (u32 i = 0; i < count; ++i)
        if (mutexes[i]->owner != nullptr)
            return false;
    for (u32 i = 0; i < count; ++i)
        mutexes[i]->owner = t_self;
    return true;
}
MutexAcquireResult MutexLockTimedCancellable(Mutex* m, u64 ticks)
{
    std::unique_lock<std::mutex> lock(g_sched);
    if (m->owner == nullptr)
    {
        m->owner = t_self;
        return MutexAcquireResult::Acquired;
    }
    if (ticks == 0)
        return MutexAcquireResult::TimedOut;
    const WaitQueueBlockResult r = BlockLocked(lock, &m->waiters, true, ticks, true);
    if (r == WaitQueueBlockResult::Cancelled)
    {
        if (m->owner == t_self)
            UnlockLocked(m); // cancelled after the hand-off: pass it on
        return MutexAcquireResult::Cancelled;
    }
    return r == WaitQueueBlockResult::Woken ? MutexAcquireResult::Acquired : MutexAcquireResult::TimedOut;
}
MutexAcquireResult MutexLockCancellable(Mutex* m)
{
    return MutexLockTimedCancellable(m, ~u64{0});
}
bool MutexAbandon(Mutex* m)
{
    std::lock_guard<std::mutex> guard(g_sched);
    if (m->owner == nullptr)
        return false;
    m->owner = WakeHead(&m->waiters);
    return true;
}
void CondvarSignal(Condvar* cv)
{
    std::lock_guard<std::mutex> guard(g_sched);
    (void)WakeHead(&cv->waiters);
}
u64 CondvarBroadcast(Condvar* cv)
{
    return WaitQueueWakeAll(&cv->waiters);
}
WaitQueueBlockResult CondvarWaitTimeoutCancellable(Condvar* cv, Mutex* m, u64 ticks)
{
    std::unique_lock<std::mutex> lock(g_sched);
    UnlockLocked(m);
    const WaitQueueBlockResult r = ParkLocked(lock, &cv->waiters, true, ticks, true);
    LockLocked(lock, m);
    return r;
}
WaitQueueBlockResult CondvarWaitCancellable(Condvar* cv, Mutex* m)
{
    return CondvarWaitTimeoutCancellable(cv, m, ~u64{0});
}
bool SchedTrackCurrentAbandonableOwnership(AbandonableOwnershipNode* node)
{
    std::lock_guard<std::mutex> guard(g_sched);
    if (node->owner != nullptr || node->prev != nullptr || node->next != nullptr)
        return false;
    node->owner = t_self;
    node->next = t_self->ledger;
    if (node->next != nullptr)
        node->next->prev = node;
    t_self->ledger = node;
    return true;
}
bool SchedUntrackCurrentAbandonableOwnership(AbandonableOwnershipNode* node)
{
    std::lock_guard<std::mutex> guard(g_sched);
    if (node->owner != t_self)
        return false;
    (node->prev != nullptr ? node->prev->next : t_self->ledger) = node->next;
    if (node->next != nullptr)
        node->next->prev = node->prev;
    node->owner = nullptr;
    node->prev = node->next = nullptr;
    return true;
}
// Referenced only by the boot self-tests in the linked TUs.
u32 SchedAbandonOwnedByTask(Task*)
{
    Die("SchedAbandonOwnedByTask unexpected");
}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    Die("SchedCreate unexpected");
}
void SchedYield()
{
    std::this_thread::yield();
}
[[noreturn]] void SchedExit()
{
    Die("SchedExit unexpected");
}
KillResult SchedKillByTid(u64, u32)
{
    Die("SchedKillByTid unexpected");
}
} // namespace duetos::sched

namespace duetos::ipc
{
void KObjectInit(KObject* obj, KObjectType type, KObjectDestroyFn destroy)
{
    obj->type = type;
    obj->refcount = 1;
    obj->handle_count = 0;
    obj->destroy = destroy;
}
bool KObjectAcquire(KObject* obj)
{
    std::lock_guard<std::mutex> guard(g_kobject);
    if (obj->refcount == 0)
        return false;
    ++obj->refcount;
    return true;
}
void KObjectRelease(KObject* obj)
{
    bool last = false;
    {
        std::lock_guard<std::mutex> guard(g_kobject);
        last = --obj->refcount == 0;
    }
    if (last)
        obj->destroy(obj);
}
u32 KObjectRefcount(const KObject* obj)
{
    std::lock_guard<std::mutex> guard(g_kobject);
    return obj->refcount;
}
u64 TypeAllowedRights(KObjectType)
{
    Die("TypeAllowedRights unexpected");
}
::duetos::core::Result<Handle> HandleTableInsert(HandleTable&, KObject*, u64)
{
    Die("HandleTableInsert unexpected");
}
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType, u64)
{
    Die("HandleTableLookupRef unexpected");
}
::duetos::core::Result<void> HandleTableRemove(HandleTable&, Handle)
{
    Die("HandleTableRemove unexpected");
}
u32 HandleTableLiveCount(HandleTable&)
{
    Die("HandleTableLiveCount unexpected");
}
} // namespace duetos::ipc

namespace
{
using namespace duetos::ipc;

/// A host thread that is also a scheduler task. The task outlives the thread
/// body, and its mutexes are abandoned at the end as the reaper does.
class Runner
{
  public:
    explicit Runner(std::function<void()> body)
    {
        m_task.id = g_next_tid++;
        m_thread = std::thread(
            [this, body = std::move(body)]
            {
                t_self = &m_task;
                body();
                Abandon();
            });
    }
    ~Runner() { Join(); }
    void Join()
    {
        if (m_thread.joinable())
            m_thread.join();
    }
    void Kill()
    {
        std::lock_guard<std::mutex> guard(g_sched);
        m_task.killed = true;
        m_task.cv.notify_one();
    }
    void WaitUntilParkedOn(KWaitList* list)
    {
        for (;;)
        {
            {
                sync::SpinLockGuard list_guard(list->lock);
                std::lock_guard<std::mutex> guard(g_sched);
                if (list->head != nullptr && m_task.blocked_on == &list->head->waiter->queue)
                    return;
            }
            std::this_thread::yield();
        }
    }

    /// Block until the task sleeps, then say whether it marked that sleep as
    /// one the hung-task detector has to leave alone.
    bool ParkedIdle()
    {
        for (;;)
        {
            {
                std::lock_guard<std::mutex> guard(g_sched);
                if (m_task.blocked_on != nullptr)
                    return m_task.blocked_on->idle_wait;
            }
            std::this_thread::yield();
        }
    }

  private:
    void Abandon()
    {
        for (;;)
        {
            sched::AbandonableOwnershipNode* node = nullptr;
            {
                std::lock_guard<std::mutex> guard(g_sched);
                node = m_task.ledger;
                if (node == nullptr)
                    return;
                m_task.ledger = node->next;
                if (node->next != nullptr)
                    node->next->prev = nullptr;
                node->owner = nullptr;
                node->prev = node->next = nullptr;
            }
            node->abandon(node);
        }
    }
    Task m_task;
    std::thread m_thread;
};

KEvent* Event(bool manual, bool set = false)
{
    return KEventCreate(manual, set).value();
}
KSemaphore* Semaphore(u32 count, u32 max)
{
    return KSemaphoreCreate(count, max).value();
}
KMutex* Mutant()
{
    return KMutexCreate().value();
}

KWaitItem Item(KEvent* e)
{
    KWaitItem item{};
    item.kind = KWaitKind::Event;
    item.object = &e->base;
    return item;
}
KWaitItem Item(KSemaphore* s)
{
    KWaitItem item{};
    item.kind = KWaitKind::Semaphore;
    item.object = &s->base;
    return item;
}
KWaitItem Item(KMutex* m)
{
    KWaitItem item{};
    item.kind = KWaitKind::Mutex;
    item.object = &m->base;
    return item;
}

constexpr u64 kForever = ~u64{0};

KMultiWaitResult Wait(std::initializer_list<KWaitItem> items, bool all, u64 ticks = kForever)
{
    KMultiWaitRequest request{};
    request.items = items.begin();
    request.count = static_cast<u32>(items.size());
    request.wait_all = all;
    request.infinite = ticks == kForever;
    request.ticks = ticks;
    return KMultiWait(request);
}

bool Is(const KMultiWaitResult& r, KMultiWaitStatus status, u32 index = 0)
{
    return r.status == status && r.index == index;
}

/// Drop the last reference. Everything a wait borrowed must be back.
template <typename T> void Drop(T* object)
{
    EXPECT_TRUE(KObjectRefcount(&object->base) == 1);
    EXPECT_TRUE(object->waiters.head == nullptr);
    KObjectRelease(&object->base);
}

void TestAnyTakesOneObject()
{
    KEvent* e = Event(false, true);
    KEvent* manual = Event(true, true);
    KSemaphore* s = Semaphore(2, 2);
    EXPECT_TRUE(Is(Wait({Item(s), Item(e)}, false, 0), KMultiWaitStatus::Signaled, 0));
    EXPECT_TRUE(KSemaphoreCount(s) == 1 && KEventIsSignaled(e));
    EXPECT_TRUE(Is(Wait({Item(s), Item(e)}, false, 0), KMultiWaitStatus::Signaled, 0));
    EXPECT_TRUE(Is(Wait({Item(s), Item(e)}, false, 0), KMultiWaitStatus::Signaled, 1));
    EXPECT_TRUE(Is(Wait({Item(s), Item(e)}, false, 0), KMultiWaitStatus::TimedOut));
    EXPECT_TRUE(Is(Wait({Item(s), Item(manual)}, false, 0), KMultiWaitStatus::Signaled, 1));
    EXPECT_TRUE(KEventIsSignaled(manual));
    // The same object twice is fine for wait-any.
    KEventSet(e);
    EXPECT_TRUE(Is(Wait({Item(e), Item(e)}, false, 0), KMultiWaitStatus::Signaled, 0));
    EXPECT_TRUE(Is(Wait({Item(e), Item(e)}, false, 5), KMultiWaitStatus::TimedOut));
    Drop(e);
    Drop(manual);
    Drop(s);
}

void TestAllIsOneStep()
{
    KEvent* e = Event(false, true);
    KSemaphore* s = Semaphore(1, 1);
    KMutex* m = Mutant();
    KEvent* gate = Event(false);
    EXPECT_TRUE(Is(Wait({Item(e), Item(m), Item(s), Item(gate)}, true, 5), KMultiWaitStatus::TimedOut));
    EXPECT_TRUE(KEventIsSignaled(e) && KSemaphoreCount(s) == 1 && !KMutexHeld(m));
    KEventSet(gate);
    EXPECT_TRUE(Is(Wait({Item(e), Item(m), Item(s), Item(gate)}, true), KMultiWaitStatus::Signaled));
    EXPECT_TRUE(!KEventIsSignaled(e) && !KEventIsSignaled(gate) && KSemaphoreCount(s) == 0 && KMutexHeld(m));

    // Owned already: the wait adds one level, so two releases balance it.
    KEventSet(e);
    EXPECT_TRUE(Is(Wait({Item(e), Item(m)}, true, 0), KMultiWaitStatus::Signaled));
    EXPECT_TRUE(KMutexRelease(m) && KMutexRelease(m) && !KMutexRelease(m));

    EXPECT_TRUE(Is(Wait({Item(e), Item(e)}, true, 0), KMultiWaitStatus::Invalid));
    Drop(e);
    Drop(s);
    Drop(m);
    Drop(gate);
}

void TestTimeoutIsNotEarly()
{
    KEvent* e = Event(false);
    const u64 start = NowTicks();
    EXPECT_TRUE(Is(Wait({Item(e)}, false, 60), KMultiWaitStatus::TimedOut));
    EXPECT_TRUE(NowTicks() - start >= 60);
    Drop(e);
}

/// Every way to make an object ready ends a wait that is already parked.
void TestEverySourceWakesAParkedWaiter()
{
    KEvent* e = Event(false);
    KEvent* never = Event(false);
    KSemaphore* s = Semaphore(0, 8);
    KMutex* m = Mutant();
    const auto check = [&](KWaitItem item, KWaitList* list, const std::function<void()>& make_ready)
    {
        for (const bool all : {false, true})
        {
            KEvent* other = Event(true, all); // wait-all: the rest is ready already
            KMultiWaitResult got{};
            Runner waiter([&] { got = Wait({Item(other), item}, all); });
            waiter.WaitUntilParkedOn(list);
            make_ready();
            waiter.Join();
            EXPECT_TRUE(Is(got, KMultiWaitStatus::Signaled, all ? 0 : 1));
            Drop(other);
        }
    };
    check(Item(e), &e->waiters, [&] { KEventSet(e); });
    check(Item(s), &s->waiters, [&] { KSemaphoreRelease(s, 1); });
    check(Item(s), &s->waiters, [&] { EXPECT_TRUE(KSemaphoreTryRelease(s, 1, nullptr)); });
    for (int i = 0; i < 2; ++i)
    {
        // The waiter dies owning the mutex, so the next owner sees it abandoned.
        KMutexWaitResult r = KMutexAcquire(m);
        EXPECT_TRUE(r == KMutexWaitResult::Acquired || r == KMutexWaitResult::Abandoned);
        KMultiWaitResult got{};
        Runner waiter([&] { got = Wait({Item(never), Item(m)}, false); });
        waiter.WaitUntilParkedOn(&m->waiters);
        EXPECT_TRUE(KMutexRelease(m));
        waiter.Join();
        EXPECT_TRUE(Is(got, KMultiWaitStatus::Signaled, 1));
    }
    Drop(e);
    Drop(never);
    Drop(s);
    Drop(m);
}

/// The whole point of the blocking engine: a parked wait sleeps once.
void TestParkedWaitDoesNotPoll()
{
    KEvent* never = Event(false);
    KEvent* e = Event(false);
    for (const u64 ticks : {kForever, u64{5000}})
    {
        const int before = g_blocks.load();
        KMultiWaitResult got{};
        Runner waiter([&] { got = Wait({Item(never), Item(e)}, false, ticks); });
        waiter.WaitUntilParkedOn(&e->waiters);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        KEventSet(e);
        waiter.Join();
        EXPECT_TRUE(Is(got, KMultiWaitStatus::Signaled, 1));
        EXPECT_TRUE(g_blocks.load() - before == 1);
    }
    Drop(never);
    Drop(e);
}

void TestPulseEndsWaitAny()
{
    KEvent* never = Event(false);
    KEvent* pulsed = Event(true);
    KMultiWaitResult got{};
    Runner waiter([&] { got = Wait({Item(never), Item(pulsed)}, false); });
    waiter.WaitUntilParkedOn(&pulsed->waiters);
    KEventSet(pulsed);
    KEventReset(pulsed);
    waiter.Join();
    EXPECT_TRUE(Is(got, KMultiWaitStatus::Signaled, 1));
    Drop(never);
    Drop(pulsed);
}

void TestKilledWaiterUnlinks()
{
    KEvent* e = Event(false);
    KMutex* m = Mutant();
    EXPECT_TRUE(KMutexAcquire(m) == KMutexWaitResult::Acquired);
    KMultiWaitResult got{};
    Runner waiter([&] { got = Wait({Item(e), Item(m)}, false); });
    waiter.WaitUntilParkedOn(&e->waiters);
    waiter.Kill();
    waiter.Join();
    EXPECT_TRUE(got.status == KMultiWaitStatus::Cancelled);
    EXPECT_TRUE(KMutexRelease(m));
    Drop(e);
    Drop(m);
}

void TestAbandonedMutex()
{
    for (const bool all : {false, true})
    {
        KEvent* e = Event(true, all);
        KMutex* m = Mutant();
        KSemaphore* go = Semaphore(0, 1);
        Runner owner(
            [&]
            {
                EXPECT_TRUE(KMutexAcquire(m) == KMutexWaitResult::Acquired);
                EXPECT_TRUE(KSemaphoreAcquire(go) == KSemaphoreWaitResult::Acquired);
            });
        while (!KMutexHeld(m))
            std::this_thread::yield();
        KMultiWaitResult got{};
        Runner waiter([&] { got = Wait({Item(e), Item(m)}, all); });
        waiter.WaitUntilParkedOn(&m->waiters);
        KSemaphoreRelease(go, 1);
        waiter.Join();
        EXPECT_TRUE(Is(got, KMultiWaitStatus::Abandoned, all ? 0 : 1));
        // The second waiter died owning it too.
        EXPECT_TRUE(KMutexAcquireTimed(m, 1000) == KMutexWaitResult::Abandoned && KMutexRelease(m));
        owner.Join();
        Drop(e);
        Drop(m);
        Drop(go);
    }
}

void TestLatchAndAlert()
{
    struct Source
    {
        std::atomic<bool> on{false};
        KWaitList list{};
    } latch, alert;
    KEvent* e = Event(false);

    KWaitItem items[2] = {Item(e), KWaitItem{}};
    items[1].kind = KWaitKind::Latch;
    items[1].ready = [](void* context, u64) { return static_cast<Source*>(context)->on.load(); };
    items[1].context = &latch;
    items[1].list = &latch.list;

    KMultiWaitRequest request{};
    request.items = items;
    request.count = 2;
    request.infinite = true;
    request.alerted = [](void* context) { return static_cast<Source*>(context)->on.load(); };
    request.alert_context = &alert;
    request.alert_list = &alert.list;

    for (Source* source : {&latch, &alert})
    {
        KMultiWaitResult got{};
        Runner waiter([&] { got = KMultiWait(request); });
        waiter.WaitUntilParkedOn(&source->list);
        source->on = true;
        KWaitListSignal(&source->list);
        waiter.Join();
        EXPECT_TRUE(source == &latch ? Is(got, KMultiWaitStatus::Signaled, 1)
                                     : got.status == KMultiWaitStatus::Alerted);
        latch.on = false;
    }
    // A ready object wins over a pending alert, which wins over a timeout.
    request.infinite = false;
    EXPECT_TRUE(KMultiWait(request).status == KMultiWaitStatus::Alerted);
    KEventSet(e);
    EXPECT_TRUE(Is(KMultiWait(request), KMultiWaitStatus::Signaled, 0));
    // An alertable sleep has no object at all.
    request.count = 0;
    EXPECT_TRUE(KMultiWait(request).status == KMultiWaitStatus::Alerted);
    request.alerted = nullptr;
    EXPECT_TRUE(KMultiWait(request).status == KMultiWaitStatus::Invalid);
    EXPECT_TRUE(latch.list.head == nullptr && alert.list.head == nullptr);
    Drop(e);
}

/// A wait for an exit, or for nothing at all, lasts as long as it lasts: a
/// parked service and a shell behind a long command are not hung. A wait that
/// somebody has to signal stays visible to the detector, and so does a timed one.
void TestOnlyOpenEndedLatchWaitsAreIdle()
{
    KWaitItem never{};
    never.kind = KWaitKind::Latch;
    never.ready = [](void*, u64) { return false; };
    KEvent* e = Event(false);

    struct Case
    {
        std::initializer_list<KWaitItem> items;
        u64 ticks;
        bool idle;
    };
    const Case cases[] = {
        {{never}, kForever, true},    {{never, never}, kForever, true},    {{never}, u64{5000000}, false},
        {{Item(e)}, kForever, false}, {{never, Item(e)}, kForever, false},
    };
    for (const Case& c : cases)
    {
        KMultiWaitResult got{};
        Runner waiter([&] { got = Wait(c.items, false, c.ticks); });
        EXPECT_TRUE(waiter.ParkedIdle() == c.idle);
        waiter.Kill();
        waiter.Join();
        EXPECT_TRUE(got.status == KMultiWaitStatus::Cancelled);
    }
    Drop(e);
}

void StressAutoResetWakesExactlyOne()
{
    constexpr int kRounds = 20000;
    KEvent* token = Event(false);
    KEvent* stop = Event(true);
    std::atomic<int> hits{0};
    {
        std::vector<std::unique_ptr<Runner>> waiters;
        for (int i = 0; i < 4; ++i)
            waiters.push_back(std::make_unique<Runner>(
                [&]
                {
                    while (Wait({Item(token), Item(stop)}, false).index == 0)
                        ++hits;
                }));
        for (int round = 1; round <= kRounds; ++round)
        {
            KEventSet(token);
            while (hits.load() < round)
                std::this_thread::yield();
        }
        KEventSet(stop);
    }
    EXPECT_TRUE(hits.load() == kRounds);
    Drop(token);
    Drop(stop);
}

/// One waiter per event and nobody to cover for it: a single signal lost
/// between the last look and the sleep stops the game for good.
void StressPingPong()
{
    constexpr int kRounds = 40000;
    KEvent* ping = Event(false);
    KEvent* pong = Event(false);
    KEvent* never = Event(false);
    Runner other(
        [&]
        {
            for (int i = 0; i < kRounds; ++i)
            {
                if (Wait({Item(never), Item(ping)}, false).index != 1)
                    Die("ping");
                KEventSet(pong);
            }
        });
    for (int i = 0; i < kRounds; ++i)
    {
        KEventSet(ping);
        if (Wait({Item(never), Item(pong)}, false).index != 1)
            Die("pong");
    }
    other.Join();
    Drop(ping);
    Drop(pong);
    Drop(never);
}

/// Wait-alls that name the same objects in opposite orders.
void StressOppositeOrderWaitAll()
{
    constexpr int kRounds = 10000;
    KEvent* a = Event(false, true);
    KEvent* b = Event(false, true);
    KSemaphore* s = Semaphore(1, 1);
    int guarded = 0;
    {
        std::vector<std::unique_ptr<Runner>> tasks;
        for (int t = 0; t < 4; ++t)
            tasks.push_back(std::make_unique<Runner>(
                [&, t]
                {
                    for (int i = 0; i < kRounds; ++i)
                    {
                        const KMultiWaitResult r = (t & 1) != 0 ? Wait({Item(a), Item(s), Item(b)}, true)
                                                                : Wait({Item(b), Item(s), Item(a)}, true);
                        if (!Is(r, KMultiWaitStatus::Signaled))
                            Die("wait-all failed");
                        ++guarded;
                        KEventSet(b);
                        KSemaphoreRelease(s, 1);
                        KEventSet(a);
                    }
                }));
    }
    EXPECT_TRUE(guarded == 4 * kRounds);
    Drop(a);
    Drop(b);
    Drop(s);
}

void StressSemaphorePermitsAreConserved()
{
    constexpr int kPermits = 40000;
    KSemaphore* a = Semaphore(0, kPermits);
    KSemaphore* b = Semaphore(0, kPermits);
    KEvent* stop = Event(true);
    std::atomic<int> taken{0};
    {
        std::vector<std::unique_ptr<Runner>> waiters;
        for (int i = 0; i < 4; ++i)
            waiters.push_back(std::make_unique<Runner>(
                [&]
                {
                    while (Wait({Item(a), Item(b), Item(stop)}, false).index != 2)
                        ++taken;
                }));
        // Single-object waiters compete for the same permits.
        waiters.push_back(std::make_unique<Runner>(
            [&]
            {
                while (!KEventIsSignaled(stop))
                    if (KSemaphoreAcquireTimed(a, 1) == KSemaphoreWaitResult::Acquired)
                        ++taken;
            }));
        for (int i = 0; i < kPermits / 4; ++i)
        {
            KSemaphoreRelease(a, 3);
            KSemaphoreRelease(b, 1);
        }
        while (taken.load() < kPermits)
            std::this_thread::yield();
        KEventSet(stop);
    }
    EXPECT_TRUE(taken.load() == kPermits && KSemaphoreCount(a) == 0 && KSemaphoreCount(b) == 0);
    Drop(a);
    Drop(b);
    Drop(stop);
}

/// Overlapping wait-alls in opposite orders, wait-anys and single waits on the
/// same mutexes. Ends only if nobody deadlocks or livelocks, and the plain
/// (non-atomic) counters are right only if exclusion held.
void StressMutexesAreExclusive()
{
    constexpr int kRounds = 5000;
    KMutex* m[3] = {Mutant(), Mutant(), Mutant()};
    KSemaphore* tray = Semaphore(2, 2);
    int guarded[3] = {};
    int expected[3] = {};
    {
        std::vector<std::unique_ptr<Runner>> tasks;
        for (int t = 0; t < 3; ++t)
        {
            const int x = t;
            const int y = (t + 1) % 3;
            expected[x] += kRounds;
            expected[y] += kRounds;
            tasks.push_back(std::make_unique<Runner>(
                [&, x, y]
                {
                    for (int i = 0; i < kRounds; ++i)
                    {
                        if (!Is(Wait({Item(m[y]), Item(tray), Item(m[x])}, true), KMultiWaitStatus::Signaled))
                            Die("wait-all on mutexes failed");
                        ++guarded[x];
                        ++guarded[y];
                        if (!KMutexRelease(m[x]) || !KMutexRelease(m[y]))
                            Die("wait-all did not own its mutexes");
                        KSemaphoreRelease(tray, 1);
                    }
                }));
        }
        std::atomic<int> any_hits[3] = {};
        tasks.push_back(std::make_unique<Runner>(
            [&]
            {
                for (int i = 0; i < kRounds; ++i)
                {
                    const KMultiWaitResult r = Wait({Item(m[0]), Item(m[1]), Item(m[2])}, false);
                    if (r.status != KMultiWaitStatus::Signaled)
                        Die("wait-any on mutexes failed");
                    ++guarded[r.index];
                    ++any_hits[r.index];
                    if (!KMutexRelease(m[r.index]))
                        Die("wait-any did not own its mutex");
                }
            }));
        tasks.push_back(std::make_unique<Runner>(
            [&]
            {
                for (int i = 0; i < kRounds; ++i)
                {
                    if (KMutexAcquire(m[1]) != KMutexWaitResult::Acquired)
                        Die("single acquire failed");
                    ++guarded[1];
                    (void)KMutexRelease(m[1]);
                }
            }));
        expected[1] += kRounds;
        for (auto& task : tasks)
            task->Join();
        for (int i = 0; i < 3; ++i)
            expected[i] += any_hits[i].load();
    }
    for (int i = 0; i < 3; ++i)
    {
        EXPECT_TRUE(guarded[i] == expected[i]);
        Drop(m[i]);
    }
    EXPECT_TRUE(KSemaphoreCount(tray) == 2);
    Drop(tray);
}

/// `signal` runs on a task that has only a raw pointer to the object, as the
/// `bench wakeup` worker has. `wait_and_drop` waits and then gives up the last
/// reference. The signalling task is held right after its unlock until that
/// has happened, so whatever it still does to the object is a use after free.
void SignalThenLoseTheObject(const std::function<void()>& signal, const std::function<void()>& wait_and_drop)
{
    std::atomic<bool> dropped{false};
    Runner signaler(
        [&]
        {
            t_unlock_returns_after = &dropped;
            signal();
            t_unlock_returns_after = nullptr;
        });
    wait_and_drop();
    dropped = true;
    signaler.Join();
}

void TestSignalIsDoneWithTheObjectAtTheUnlock()
{
    for (const bool manual_reset : {false, true})
    {
        KEvent* e = Event(manual_reset);
        SignalThenLoseTheObject([e] { KEventSet(e); },
                                [e]
                                {
                                    EXPECT_TRUE(KEventWait(e) == KEventWaitResult::Signaled);
                                    Drop(e);
                                });
        // The multi-object wait never parks here: it asks until it is ready.
        e = Event(manual_reset);
        SignalThenLoseTheObject([e] { KEventSet(e); },
                                [e]
                                {
                                    while (!Is(Wait({Item(e)}, false, 0), KMultiWaitStatus::Signaled))
                                        std::this_thread::yield();
                                    Drop(e);
                                });
    }

    KSemaphore* s = Semaphore(0, 2);
    SignalThenLoseTheObject([s] { KSemaphoreRelease(s, 1); },
                            [s]
                            {
                                EXPECT_TRUE(KSemaphoreAcquire(s) == KSemaphoreWaitResult::Acquired);
                                Drop(s);
                            });
    s = Semaphore(0, 2);
    SignalThenLoseTheObject(
        [s]
        {
            u32 previous = 9;
            EXPECT_TRUE(KSemaphoreTryRelease(s, 2, &previous) && previous == 0);
        },
        [s]
        {
            EXPECT_TRUE(KSemaphoreAcquire(s) == KSemaphoreWaitResult::Acquired);
            Drop(s);
        });

    // The mutex signals after its unlock and relies on the holder reference.
    KMutex* m = Mutant();
    std::atomic<bool> held{false};
    SignalThenLoseTheObject(
        [m, &held]
        {
            EXPECT_TRUE(KMutexAcquire(m) == KMutexWaitResult::Acquired);
            held = true;
            EXPECT_TRUE(KMutexRelease(m));
        },
        [m, &held]
        {
            while (!held)
                std::this_thread::yield();
            EXPECT_TRUE(KMutexAcquire(m) == KMutexWaitResult::Acquired);
            EXPECT_TRUE(KMutexRelease(m));
            KObjectRelease(&m->base); // the signalling task still holds one
        });
}

/// The last handle goes away while a waiter is parked and signals race the
/// wake-up, so a waiter that returned too early would leave a dangling block.
void StressCloseWhileWaiting()
{
    for (int i = 0; i < 2000; ++i)
    {
        KEvent* e = Event(false);
        KEvent* other = Event(false);
        (void)KObjectAcquire(&e->base); // the waiter's references
        (void)KObjectAcquire(&other->base);
        KMultiWaitResult got{};
        Runner waiter(
            [&]
            {
                got = Wait({Item(other), Item(e)}, false);
                KObjectRelease(&other->base);
                KObjectRelease(&e->base);
            });
        KObjectRelease(&other->base);
        KEventSet(e);
        KEventSet(e);
        KObjectRelease(&e->base);
        waiter.Join();
        if (!Is(got, KMultiWaitStatus::Signaled, 1))
            Die("wait lost the signal of a closed event");
    }
}
} // namespace

int main(int argc, char** argv)
{
    // A shorter limit is handy when a deliberate defect is being checked.
    const int watchdog_seconds = argc > 1 ? std::atoi(argv[1]) : 120;
    Task main_task;
    main_task.id = g_next_tid++;
    t_self = &main_task;

    std::atomic<bool> finished{false};
    std::thread watchdog(
        [&]
        {
            for (int i = 0; i < watchdog_seconds * 10 && !finished; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (!finished)
                Die("watchdog: a wait never returned (lost wake or deadlock)");
        });

    TestAnyTakesOneObject();
    TestAllIsOneStep();
    TestTimeoutIsNotEarly();
    TestEverySourceWakesAParkedWaiter();
    TestParkedWaitDoesNotPoll();
    TestPulseEndsWaitAny();
    TestKilledWaiterUnlinks();
    TestAbandonedMutex();
    TestLatchAndAlert();
    TestOnlyOpenEndedLatchWaitsAreIdle();
    StressAutoResetWakesExactlyOne();
    StressPingPong();
    StressOppositeOrderWaitAll();
    StressSemaphorePermitsAreConserved();
    StressMutexesAreExclusive();
    StressCloseWhileWaiting();
    TestSignalIsDoneWithTheObjectAtTheUnlock();
    EXPECT_TRUE(g_live_objects.load() == 0);

    finished = true;
    watchdog.join();
    return duetos_host_test::finish_main("kwait_multi");
}
