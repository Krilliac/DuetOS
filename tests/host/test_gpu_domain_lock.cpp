// test_gpu_domain_lock.cpp -- hosted (ASan+UBSan, and TSan) tests for the
// drivers/gpu domain ownership word (kernel/drivers/gpu/gpu_domain_lock.h).
//
// The word serialises a GPU driver-domain restart against flush, DPMS,
// modeset and record readers. Covered here, on the real core:
//   - recursion, foreign-owner refusal, non-owner release;
//   - the non-recursive panic acquire;
//   - the bounded wait (clock deadline, and the iteration backstop when the
//     clock reads 0);
//   - real threads: a "restart" thread and several "flush" threads share a
//     model of the device state the restart tears down and rebuilds; no
//     flush may ever observe the half-rebuilt state.

#include "host_test_helper.h"

#include "drivers/gpu/gpu_domain_lock.h"

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u64;
using duetos::drivers::gpu::GpuDomainLockCore;

namespace
{

constexpr u64 kA = 0xA;
constexpr u64 kB = 0xB;

void TestRecursionAndOwnership()
{
    GpuDomainLockCore lock;
    EXPECT_FALSE(lock.Held());
    EXPECT_FALSE(lock.TryAcquire(0)); // 0 is "free", never an owner
    EXPECT_TRUE(lock.TryAcquire(kA));
    EXPECT_TRUE(lock.HeldBy(kA));
    EXPECT_FALSE(lock.HeldBy(kB));
    EXPECT_TRUE(lock.TryAcquire(kA)); // re-entry by the owner
    EXPECT_FALSE(lock.TryAcquire(kB));
    EXPECT_FALSE(lock.Release(kB)); // non-owner release changes nothing
    EXPECT_TRUE(lock.HeldBy(kA));
    EXPECT_TRUE(lock.Release(kA));
    EXPECT_TRUE(lock.HeldBy(kA)); // one level still held
    EXPECT_FALSE(lock.TryAcquire(kB));
    EXPECT_TRUE(lock.Release(kA));
    EXPECT_FALSE(lock.Held());
    EXPECT_FALSE(lock.Release(kA)); // already free
    EXPECT_TRUE(lock.TryAcquire(kB));
    EXPECT_TRUE(lock.Release(kB));
}

// Panic / BSOD callers: never re-enter, not even for the owning task.
void TestNoRecurse()
{
    GpuDomainLockCore lock;
    EXPECT_TRUE(lock.TryAcquireNoRecurse(kA));
    EXPECT_FALSE(lock.TryAcquireNoRecurse(kA)); // the owner itself is refused
    EXPECT_FALSE(lock.TryAcquireNoRecurse(kB));
    EXPECT_TRUE(lock.Release(kA));
    EXPECT_FALSE(lock.Held());

    EXPECT_TRUE(lock.TryAcquire(kA));
    EXPECT_FALSE(lock.TryAcquireNoRecurse(kA));
    EXPECT_TRUE(lock.Release(kA));
    EXPECT_FALSE(lock.TryAcquireNoRecurse(0));
}

// The bounded wait gives up at its budget, and at the iteration backstop
// when there is no clock; it never spins forever.
void TestBoundedWait()
{
    GpuDomainLockCore lock;
    EXPECT_TRUE(lock.TryAcquire(kA));

    // Fake clock: +1 ms per relax. Budget 5 ms -> exactly 5 relaxes.
    u64 clock = 1;
    u32 relaxes = 0;
    const bool got = lock.TryAcquireFor(
        kB, 5'000'000ull, 1u << 20, [&]() -> u64 { return clock; },
        [&]()
        {
            ++relaxes;
            clock += 1'000'000ull;
        });
    EXPECT_FALSE(got);
    EXPECT_EQ(relaxes, 5u);

    // Dead clock (reads 0): ends at the iteration cap.
    relaxes = 0;
    EXPECT_FALSE(lock.TryAcquireFor(kB, 5'000'000ull, 64u, []() -> u64 { return 0; }, [&]() { ++relaxes; }));
    EXPECT_EQ(relaxes, 64u);

    // Budget 0 is one attempt, no relax.
    relaxes = 0;
    EXPECT_FALSE(lock.TryAcquireFor(kB, 0, 64u, []() -> u64 { return 1; }, [&]() { ++relaxes; }));
    EXPECT_EQ(relaxes, 0u);

    // The owner re-enters at once; a waiter gets it when the holder lets go
    // inside the budget (released on the third relax).
    EXPECT_TRUE(lock.TryAcquireFor(kA, 0, 64u, []() -> u64 { return 1; }, []() {}));
    EXPECT_TRUE(lock.Release(kA));
    relaxes = 0;
    clock = 1;
    const bool handed = lock.TryAcquireFor(
        kB, 100'000'000ull, 1u << 20, [&]() -> u64 { return clock; },
        [&]()
        {
            clock += 1'000'000ull;
            if (++relaxes == 3)
                EXPECT_TRUE(lock.Release(kA));
        });
    EXPECT_TRUE(handed);
    EXPECT_EQ(relaxes, 3u);
    EXPECT_TRUE(lock.HeldBy(kB));
    EXPECT_TRUE(lock.Release(kB));
}

// Model of the restart window. `up` and `generation` stand for the controlq
// / scanout state: a restart takes it down, rebuilds it, and brings it back
// up. A flush that runs inside that window would drive a device that is
// being reset. With the lock every flush sees up == true and an even
// generation; without it (the pre-fix code) it does not.
struct DeviceModel
{
    GpuDomainLockCore lock;
    bool up = true;
    u64 generation = 0; // odd while a restart is rebuilding
    std::atomic<u32> torn{0};
    std::atomic<u32> flushes{0};
    std::atomic<u32> dropped{0};
    std::atomic<bool> stop{false};
};

u64 RealNowNs()
{
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()) | 1u;
}

void RestartThread(DeviceModel* m, u32 rounds)
{
    const u64 me = 0x1000;
    for (u32 i = 0; i < rounds; ++i)
    {
        const bool held =
            m->lock.TryAcquireFor(me, 2'000'000'000ull, 1u << 30, RealNowNs, []() { std::this_thread::yield(); });
        EXPECT_TRUE(held);
        if (!held)
            break;
        // GpuShutdown: device down, state dropped.
        m->up = false;
        ++m->generation;
        std::this_thread::yield();
        // GpuInit re-enters through the public entry points (recursion).
        EXPECT_TRUE(m->lock.TryAcquire(me));
        ++m->generation;
        m->up = true;
        EXPECT_TRUE(m->lock.Release(me));
        EXPECT_TRUE(m->lock.Release(me));
        std::this_thread::yield();
    }
    m->stop.store(true, std::memory_order_release);
}

void FlushThread(DeviceModel* m, u64 me)
{
    while (!m->stop.load(std::memory_order_acquire))
    {
        // Short budget, like a compositor flush: wait a little, else drop.
        if (!m->lock.TryAcquireFor(me, 2'000'000ull, 1u << 30, RealNowNs, []() { std::this_thread::yield(); }))
        {
            m->dropped.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        if (!m->up || (m->generation & 1u) != 0)
            m->torn.fetch_add(1, std::memory_order_relaxed);
        m->flushes.fetch_add(1, std::memory_order_relaxed);
        EXPECT_TRUE(m->lock.Release(me));
    }
}

void TestRestartExcludesFlushOnRealThreads()
{
    DeviceModel m;
    constexpr u32 kRounds = 2000;
    std::vector<std::thread> flushers;
    for (u64 t = 0; t < 3; ++t)
        flushers.emplace_back(FlushThread, &m, 0x2000 + t);
    std::thread restart(RestartThread, &m, kRounds);
    restart.join();
    for (std::thread& t : flushers)
        t.join();

    EXPECT_EQ(m.torn.load(), 0u);
    EXPECT_EQ(m.generation, static_cast<u64>(kRounds) * 2u);
    EXPECT_TRUE(m.up);
    EXPECT_TRUE(m.flushes.load() > 0u);
    EXPECT_FALSE(m.lock.Held());
}

} // namespace

int main()
{
    TestRecursionAndOwnership();
    TestNoRecurse();
    TestBoundedWait();
    TestRestartExcludesFlushOnRealThreads();
    return ::duetos_host_test::finish_main("gpu_domain_lock");
}
