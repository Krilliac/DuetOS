// Host unit test for kernel/sched/workpool.cpp count_total underflow/overflow
// UBSan fix (lock order lane.lock -> inner held across count_total updates).
//
// Compiles the real production kernel/sched/workpool.cpp TU against real
// std::thread workers and std::mutex / std::condition_variable primitives:
//   1. Deterministic reproducer of the pre-fix race where TryPushToLane
//      released lane.lock before locking p->inner, letting a woken worker pop
//      the item and execute `--p->count_total` from 0 -> UINT64_MAX
//      (sub-overflow) followed by producer `++p->count_total` (add-overflow).
//   2. Multi-producer / multi-worker SMP stress test with dynamic lock-order
//      checking (never inner -> lane.lock, never CondvarWait under lane.lock).
//   3. Kernel boot WorkPoolSelfTest() under host sanitizers.

#include "host_test_helper.h"

#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "sched/workpool.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;

struct WorkerExitSignal
{
};

std::mutex g_sched_map_lock;
std::unordered_map<const void*, std::unique_ptr<std::mutex>> g_mutex_map;
std::unordered_map<const void*, std::unique_ptr<std::condition_variable>> g_cv_map;

std::mutex g_threads_lock;
std::vector<std::thread> g_worker_threads;
std::atomic<u64> g_next_tid{1};

// Lock-order and race-window instrumentation.
std::atomic<bool> g_capture_next_inner{false};
std::atomic<const void*> g_inner_mutex{nullptr};
std::atomic<u64> g_lock_order_violations{0};
std::atomic<u64> g_condvar_wait_with_lane_lock{0};
std::atomic<u64> g_lane_unlock_before_inner{0};
std::atomic<u32> g_worker_condvar_waiters{0};

thread_local bool t_is_worker = false;
thread_local bool t_woke_from_condvar = false;
thread_local bool t_locked_inner_under_lane = false;

// Locks this thread holds, oldest first. A fixed array on purpose: with
// mingw-w64 (emutls + winpthreads) a thread_local destructor can run after the
// thread's TLS block is gone. The std::vector that used to live here made this
// test abort with STATUS_HEAP_CORRUPTION (0xc0000374) in 40 of 40 runs.
struct HeldLocks
{
    static constexpr std::size_t kCap = 16;
    const void* items[kCap];
    std::size_t count;

    void Clear() { count = 0; }
    bool Empty() const { return count == 0; }
    bool Contains(const void* lock) const { return std::find(items, items + count, lock) != items + count; }
    bool HoldsOnly(const void* lock) const { return count == 1 && items[0] == lock; }
    void Push(const void* lock)
    {
        if (count == kCap)
        {
            std::fprintf(stderr, "FAIL: a thread holds more than %zu locks\n", kCap);
            std::abort();
        }
        items[count++] = lock;
    }
    // Drops the newest entry for `lock`; does nothing when it is not held.
    void Remove(const void* lock)
    {
        for (std::size_t i = count; i > 0; --i)
        {
            if (items[i - 1] == lock)
            {
                std::copy(items + i, items + count, items + i - 1);
                --count;
                return;
            }
        }
    }
};
static_assert(std::is_trivially_destructible_v<HeldLocks>,
              "host-test thread_local must be trivially destructible (mingw emutls heap corruption)");
thread_local HeldLocks t_held_locks = {};

// Deterministic race-test choreography state (Test 1).
std::mutex g_choreo_lock;
std::condition_variable g_choreo_cv;
bool g_worker_poised = false;
bool g_release_poised_worker = false;
bool g_item3_started = false;

std::atomic<bool> g_arm_pause_worker_wake{false};
std::atomic<bool> g_arm_item3_race{false};
std::atomic<std::uint64_t> g_item1_worker_tag{0};
thread_local std::uint64_t t_worker_tag = 0;

std::mutex& HostMutexFor(const void* key)
{
    std::lock_guard<std::mutex> lk(g_sched_map_lock);
    auto& slot = g_mutex_map[key];
    if (!slot)
    {
        slot = std::make_unique<std::mutex>();
    }
    return *slot;
}

std::condition_variable& HostCvFor(const void* key)
{
    std::lock_guard<std::mutex> lk(g_sched_map_lock);
    auto& slot = g_cv_map[key];
    if (!slot)
    {
        slot = std::make_unique<std::condition_variable>();
    }
    return *slot;
}

void JoinAllHostWorkers()
{
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lk(g_threads_lock);
        threads.swap(g_worker_threads);
    }
    for (auto& th : threads)
    {
        if (th.joinable())
        {
            th.join();
        }
    }
}

void ReleasePoisedWorker()
{
    std::lock_guard<std::mutex> lk(g_choreo_lock);
    g_release_poised_worker = true;
    g_choreo_cv.notify_all();
}

void ResetInstrumentationForNewPool()
{
    g_inner_mutex.store(nullptr, std::memory_order_release);
    g_capture_next_inner.store(true, std::memory_order_release);
    g_worker_condvar_waiters.store(0, std::memory_order_release);
    g_arm_pause_worker_wake.store(false, std::memory_order_release);
    g_arm_item3_race.store(false, std::memory_order_release);
    g_item1_worker_tag.store(0, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(g_choreo_lock);
        g_worker_poised = false;
        g_release_poised_worker = false;
        g_item3_started = false;
    }
}

} // namespace

namespace duetos::core
{

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC [%s]: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC [%s]: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}

void Log(LogLevel, const char*, const char*, const char*, u32) {}

void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}

} // namespace duetos::core

namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    if (bytes == 0)
    {
        return nullptr;
    }
    return std::malloc(static_cast<std::size_t>(bytes));
}

void KFree(void* ptr)
{
    std::free(ptr);
}

} // namespace duetos::mm

namespace duetos::arch
{

u64 SmpCpusOnline()
{
    return 4;
}

} // namespace duetos::arch

namespace duetos::sched
{

bool SchedSetAffinity(Task*, u32)
{
    return true;
}

TaskCreateResult SchedCreatePrepared(TaskEntry entry, void* arg, const char*, TaskPrepareFn prepare, void* context,
                                     TaskPriority)
{
    if (prepare != nullptr)
    {
        prepare(nullptr, context);
    }
    const u64 tid = g_next_tid.fetch_add(1, std::memory_order_relaxed);
    std::thread th(
        [entry, arg, tid]()
        {
            t_is_worker = true;
            t_worker_tag = tid;
            t_woke_from_condvar = false;
            t_locked_inner_under_lane = false;
            t_held_locks.Clear();
            try
            {
                entry(arg);
            }
            catch (const WorkerExitSignal&)
            {
            }
        });
    {
        std::lock_guard<std::mutex> lk(g_threads_lock);
        g_worker_threads.push_back(std::move(th));
    }
    return TaskCreateResult{true, tid};
}

[[noreturn]] void SchedExit()
{
    throw WorkerExitSignal{};
}

void MutexLock(Mutex* m)
{
    if (g_capture_next_inner.exchange(false, std::memory_order_acq_rel))
    {
        g_inner_mutex.store(m, std::memory_order_release);
    }

    const void* inner = g_inner_mutex.load(std::memory_order_acquire);
    if (inner != nullptr)
    {
        if (m != inner)
        {
            if (t_held_locks.Contains(inner))
            {
                g_lock_order_violations.fetch_add(1, std::memory_order_relaxed);
            }
        }
        else
        {
            if (!t_held_locks.Empty())
            {
                t_locked_inner_under_lane = true;
                if (g_arm_item3_race.load(std::memory_order_acquire) && !t_is_worker)
                {
                    // Fixed path: lane lock is still held while entering
                    // p->inner. Unpark the poised worker now and yield briefly
                    // so it genuinely contends on lane.lock while count_total
                    // is still 0; lane.lock must block it until ++count_total.
                    ReleasePoisedWorker();
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            }
        }
    }

    HostMutexFor(m).lock();
    t_held_locks.Push(m);
    if (inner != nullptr && m != inner)
    {
        t_locked_inner_under_lane = false;
    }
}

void MutexUnlock(Mutex* m)
{
    const void* inner = g_inner_mutex.load(std::memory_order_acquire);
    t_held_locks.Remove(m);
    const bool held_empty_after = t_held_locks.Empty();
    const bool locked_inner_during_hold = t_locked_inner_under_lane;

    HostMutexFor(m).unlock();

    // Deterministic race hook A: park the woken worker right after
    // MutexUnlock(&p->inner) following CondvarWait(&p->not_empty), poised to
    // enter the TryPopFromLane scan with zero locks held.
    if (t_is_worker && inner != nullptr && m == inner && held_empty_after && t_woke_from_condvar)
    {
        t_woke_from_condvar = false;
        if (t_worker_tag != g_item1_worker_tag.load(std::memory_order_acquire) &&
            g_arm_pause_worker_wake.exchange(false, std::memory_order_acq_rel))
        {
            std::unique_lock<std::mutex> lk(g_choreo_lock);
            g_worker_poised = true;
            g_choreo_cv.notify_all();
            g_choreo_cv.wait_for(lk, std::chrono::seconds(5), []() { return g_release_poised_worker; });
        }
    }

    // Deterministic race hook B: if the submitter dropped lane.lock BEFORE
    // locking p->inner (the pre-fix bug), unpark the poised worker immediately
    // and hold the submitter until the worker pops item 3 and decrements
    // count_total from 0 -> UINT64_MAX (triggering UBSan sub-overflow and then
    // producer add-overflow).
    if (!t_is_worker && inner != nullptr && m != inner && g_arm_item3_race.load(std::memory_order_acquire))
    {
        if (!locked_inner_during_hold)
        {
            g_lane_unlock_before_inner.fetch_add(1, std::memory_order_relaxed);
            ReleasePoisedWorker();
            std::unique_lock<std::mutex> lk(g_choreo_lock);
            g_choreo_cv.wait_for(lk, std::chrono::milliseconds(500), []() { return g_item3_started; });
        }
    }
}

void CondvarWait(Condvar* cv, Mutex* m)
{
    if (!t_held_locks.HoldsOnly(m))
    {
        g_condvar_wait_with_lane_lock.fetch_add(1, std::memory_order_relaxed);
    }
    if (t_is_worker)
    {
        g_worker_condvar_waiters.fetch_add(1, std::memory_order_acq_rel);
    }
    std::mutex& mu = HostMutexFor(m);
    std::condition_variable& cond = HostCvFor(cv);
    std::unique_lock<std::mutex> ul(mu, std::adopt_lock);
    cond.wait(ul);
    ul.release();
    if (t_is_worker)
    {
        g_worker_condvar_waiters.fetch_sub(1, std::memory_order_acq_rel);
        t_woke_from_condvar = true;
    }
}

void CondvarSignal(Condvar* cv)
{
    HostCvFor(cv).notify_one();
}

u64 CondvarBroadcast(Condvar* cv)
{
    HostCvFor(cv).notify_all();
    return 1;
}

} // namespace duetos::sched

namespace
{

bool WaitUntilWorkerWaiters(u32 expected)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (g_worker_condvar_waiters.load(std::memory_order_acquire) != expected)
    {
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

struct Item1Gate
{
    std::mutex mu;
    std::condition_variable cv;
    bool running = false;
    bool release = false;
};

void Item1Callback(void* arg)
{
    auto* gate = static_cast<Item1Gate*>(arg);
    g_item1_worker_tag.store(t_worker_tag, std::memory_order_release);
    std::unique_lock<std::mutex> lk(gate->mu);
    gate->running = true;
    gate->cv.notify_all();
    gate->cv.wait_for(lk, std::chrono::seconds(5), [gate]() { return gate->release; });
}

void Item2Callback(void* arg)
{
    auto* done = static_cast<std::atomic<bool>*>(arg);
    done->store(true, std::memory_order_release);
}

void Item3Callback(void* arg)
{
    auto* ran = static_cast<std::atomic<bool>*>(arg);
    {
        std::lock_guard<std::mutex> lk(g_choreo_lock);
        g_item3_started = true;
        g_choreo_cv.notify_all();
    }
    ran->store(true, std::memory_order_release);
}

// ---------------------------------------------------------------------------
// Test 1: Deterministic TryPushToLane / TryPopFromLane count_total race
// ---------------------------------------------------------------------------
void TestDeterministicCountTotalRace()
{
    ResetInstrumentationForNewPool();

    duetos::sched::WorkPool* p = duetos::sched::WorkPoolCreate(2, 4, "wp-race");
    EXPECT_NE(p, nullptr);
    if (p == nullptr)
    {
        return;
    }

    // Both workers must be parked on p->not_empty before we start.
    EXPECT_TRUE(WaitUntilWorkerWaiters(2));

    // Occupy one worker inside Item1Callback while the other stays parked.
    Item1Gate gate1{};
    duetos::sched::WorkPoolSubmit(p, &Item1Callback, &gate1);
    {
        std::unique_lock<std::mutex> lk(gate1.mu);
        const bool ok = gate1.cv.wait_for(lk, std::chrono::seconds(5), [&gate1]() { return gate1.running; });
        EXPECT_TRUE(ok);
    }
    EXPECT_TRUE(WaitUntilWorkerWaiters(1));

    // Wake the second worker with Item 2 and park it right after
    // MutexUnlock(&p->inner), poised to scan lanes in TryPopFromLane.
    std::atomic<bool> item2_done{false};
    g_arm_pause_worker_wake.store(true, std::memory_order_release);
    duetos::sched::WorkPoolSubmit(p, &Item2Callback, &item2_done);
    {
        std::unique_lock<std::mutex> lk(g_choreo_lock);
        const bool poised = g_choreo_cv.wait_for(lk, std::chrono::seconds(5), []() { return g_worker_poised; });
        EXPECT_TRUE(poised);
    }

    // Release Worker 1: it finishes Item 1, steals and finishes Item 2, and
    // drains the pool to count_total == 0, active == 0 while Worker 2 stays
    // poised at the TryPopFromLane scan.
    {
        std::lock_guard<std::mutex> lk(gate1.mu);
        gate1.release = true;
        gate1.cv.notify_all();
    }
    duetos::sched::WorkPoolDrain(p);
    EXPECT_TRUE(item2_done.load(std::memory_order_acquire));
    EXPECT_EQ(duetos::sched::WorkPoolPending(p), 0u);
    EXPECT_EQ(duetos::sched::WorkPoolActive(p), 0u);

    // Submit Item 3 with Worker 2 poised to race into TryPopFromLane.
    // Under the buggy code (lane.lock released before p->inner), Worker 2
    // steals Item 3 while count_total == 0, causing `--p->count_total`
    // (0 -> UINT64_MAX, UBSan sub-overflow) and then producer `++p->count_total`
    // (UINT64_MAX -> 0, UBSan add-overflow), plus g_lane_unlock_before_inner > 0.
    std::atomic<bool> item3_ran{false};
    g_arm_item3_race.store(true, std::memory_order_release);
    duetos::sched::WorkPoolSubmit(p, &Item3Callback, &item3_ran);
    ReleasePoisedWorker();
    duetos::sched::WorkPoolDrain(p);
    g_arm_item3_race.store(false, std::memory_order_release);

    EXPECT_TRUE(item3_ran.load(std::memory_order_acquire));
    EXPECT_EQ(duetos::sched::WorkPoolPending(p), 0u);
    EXPECT_EQ(duetos::sched::WorkPoolActive(p), 0u);
    EXPECT_EQ(g_lane_unlock_before_inner.load(std::memory_order_acquire), 0u);
    EXPECT_EQ(g_lock_order_violations.load(std::memory_order_acquire), 0u);
    EXPECT_EQ(g_condvar_wait_with_lane_lock.load(std::memory_order_acquire), 0u);

    duetos::sched::WorkPoolShutdown(p);
    JoinAllHostWorkers();
}

// ---------------------------------------------------------------------------
// Test 2: High-contention multi-producer / multi-worker SMP stress
// ---------------------------------------------------------------------------
void StressItem(void* arg)
{
    auto* counter = static_cast<std::atomic<u64>*>(arg);
    counter->fetch_add(1, std::memory_order_relaxed);
}

void TestSmpStressAndLockOrder()
{
    ResetInstrumentationForNewPool();

    constexpr u32 kWorkers = 4;
    constexpr u32 kCapacity = 4; // small queue forces heavy contention + space_avail waits
    constexpr u32 kProducers = 4;
    constexpr u64 kItemsPerProducer = 500;

    duetos::sched::WorkPool* p = duetos::sched::WorkPoolCreate(kWorkers, kCapacity, "wp-stress");
    EXPECT_NE(p, nullptr);
    if (p == nullptr)
    {
        return;
    }

    std::atomic<u64> completed{0};
    std::vector<std::thread> producers;
    producers.reserve(kProducers);
    for (u32 prod = 0; prod < kProducers; ++prod)
    {
        producers.emplace_back(
            [p, &completed, prod]()
            {
                for (u64 i = 0; i < kItemsPerProducer; ++i)
                {
                    if ((i + prod) % 5u == 0u)
                    {
                        while (!duetos::sched::WorkPoolTrySubmit(p, &StressItem, &completed))
                        {
                            std::this_thread::yield();
                        }
                    }
                    else
                    {
                        duetos::sched::WorkPoolSubmit(p, &StressItem, &completed);
                    }
                }
            });
    }
    for (auto& th : producers)
    {
        th.join();
    }

    duetos::sched::WorkPoolDrain(p);
    EXPECT_EQ(completed.load(std::memory_order_acquire), kProducers * kItemsPerProducer);
    EXPECT_EQ(duetos::sched::WorkPoolPending(p), 0u);
    EXPECT_EQ(duetos::sched::WorkPoolActive(p), 0u);
    EXPECT_EQ(g_lock_order_violations.load(std::memory_order_acquire), 0u);
    EXPECT_EQ(g_condvar_wait_with_lane_lock.load(std::memory_order_acquire), 0u);

    duetos::sched::WorkPoolShutdown(p);
    JoinAllHostWorkers();
}

// ---------------------------------------------------------------------------
// Test 3: Kernel WorkPoolSelfTest() under host sanitizers
// ---------------------------------------------------------------------------
void TestKernelSelfTest()
{
    ResetInstrumentationForNewPool();
    duetos::sched::WorkPoolSelfTest();
    JoinAllHostWorkers();
    EXPECT_EQ(g_lock_order_violations.load(std::memory_order_acquire), 0u);
    EXPECT_EQ(g_condvar_wait_with_lane_lock.load(std::memory_order_acquire), 0u);
}

} // namespace

int main()
{
    TestDeterministicCountTotalRace();
    TestSmpStressAndLockOrder();
    TestKernelSelfTest();
    return ::duetos_host_test::finish_main("workpool_ubsan");
}
