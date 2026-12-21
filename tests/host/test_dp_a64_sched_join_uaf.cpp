// SPDX-License-Identifier: MIT
//
// Behavioral multi-threaded host regression test for gm:s05:00:
// Compiles FreeThread, ThreadWaitDead, and SchedFinishSwitchC verbatim from
// kernel/arch/aarch64/hw/sched.cpp under ASan + UBSan.
//
// Deterministically reproduces the race where waiter W sets prev->join_waiter,
// returns early from Block() (e.g., pending wake / BeginGroupExit), observes
// prev->state == kDead right after SchedFinishSwitchC releases pc->rq_lock,
// exits ThreadWaitDead, and is freed by FreeThread(W) before SchedFinishSwitchC
// calls hw::Wake(waiter) -> heap-use-after-free on unfixed code.

#include "host_test_helper.h"

#include "util/types.h"

#include <atomic>
#include <chrono>
#include <thread>

namespace duetos::arch::aarch64::hw
{

enum class ThreadState : u8
{
    kReady = 0,
    kRunning,
    kBlocked,
    kSleeping,
    kExiting,
    kDead,
};

struct Thread
{
    u32 id = 0;
    ThreadState state = ThreadState::kReady;
    u8 cpu = 0;
    bool detached = false;
    bool owns_stack = false;
    u32 kstack_slot = ~0u;
    Thread* join_waiter = nullptr;
};

struct HostLock
{
    std::atomic<u32> next{0};
    std::atomic<u32> owner{0};
    void (*on_unlock_no_irq)(HostLock*) = nullptr;

    u64 LockIrqSave()
    {
        const u32 t = next.fetch_add(1u, std::memory_order_relaxed);
        while (owner.load(std::memory_order_acquire) != t)
        {
            std::this_thread::yield();
        }
        return 0ULL;
    }

    void UnlockIrqRestore(u64) { owner.fetch_add(1u, std::memory_order_release); }

    void LockNoIrq() { (void)LockIrqSave(); }

    void UnlockNoIrq()
    {
        owner.fetch_add(1u, std::memory_order_release);
        if (on_unlock_no_irq != nullptr)
        {
            on_unlock_no_irq(this);
        }
    }
};

struct CpuLocal
{
    u32 index = 0;
    HostLock rq_lock;
    Thread* switch_prev = nullptr;
};

struct SchedStats
{
    u64 threads_exited = 0;
};

// Matches sched.cpp's join lock (unused on unfixed RED build; used on fixed GREEN build).
HostLock g_join_lock{};

namespace
{

CpuLocal g_cpus[2]{};
SchedStats g_stats{};
thread_local CpuLocal* tls_cpu = nullptr;
thread_local Thread* tls_current = nullptr;

std::atomic<bool> g_waiter_registered{false};
std::atomic<bool> g_pc_unlocked_after_dead{false};
std::atomic<bool> g_waiter_freed{false};
std::atomic<u32> g_wake_calls{0};
std::atomic<u32> g_wake_on_freed_detected{0};
Thread* g_tracked_prev = nullptr;
Thread* g_tracked_waiter = nullptr;

void StatAdd(u64* field, u64 n = 1)
{
    __atomic_fetch_add(field, n, __ATOMIC_RELAXED);
}

CpuLocal* ThisCpu()
{
    return tls_cpu;
}

CpuLocal* CpuByIndex(u32 idx)
{
    return (idx < 2u) ? &g_cpus[idx] : nullptr;
}

Thread* CurrentThread()
{
    return tls_current;
}

CpuLocal* LockHome(Thread* t, u64* daif)
{
    const u32 cpu = __atomic_load_n(&t->cpu, __ATOMIC_ACQUIRE);
    CpuLocal* c = CpuByIndex(cpu);
    *daif = c->rq_lock.LockIrqSave();
    return c;
}

void KstackFree(u32) {}
void FpRelease(Thread*) {}
void HeapFree(void* p)
{
    delete static_cast<Thread*>(p);
}

void Block()
{
    // Signal CPU 0 that prev->join_waiter is now installed, then wait until
    // CPU 0 has published prev->state == kDead and released pc->rq_lock
    // (simulating an early wake via wake_pending / BeginGroupExit right as
    // SchedFinishSwitchC releases pc->rq_lock).
    g_waiter_registered.store(true, std::memory_order_release);
    while (!g_pc_unlocked_after_dead.load(std::memory_order_acquire))
    {
        std::this_thread::yield();
    }
}

void Wake(Thread* t)
{
    if (t == nullptr)
    {
        return;
    }
    if (t == g_tracked_waiter && g_waiter_freed.load(std::memory_order_acquire))
    {
        g_wake_on_freed_detected.fetch_add(1u, std::memory_order_relaxed);
    }
    // Same first dereference as real sched.cpp Wake() -> LockHome(t): reads t->cpu.
    // Under ASan, if t was already freed by FreeThread(waiter), this triggers
    // heap-use-after-free immediately.
    u64 daif = 0;
    CpuLocal* tc = LockHome(t, &daif);
    tc->rq_lock.UnlockIrqRestore(daif);
    g_wake_calls.fetch_add(1u, std::memory_order_release);
}

void OnPcRqUnlockNoIrq(HostLock*)
{
    if (g_tracked_prev != nullptr && g_tracked_prev->state == ThreadState::kDead &&
        !g_pc_unlocked_after_dead.exchange(true, std::memory_order_acq_rel))
    {
        // Give CPU 1's waiter thread a generous window to re-enter ThreadWaitDead,
        // observe kDead, return, and call FreeThread(waiter) if no outer lock
        // serializes the wake. On fixed code, CPU 1 blocks on g_join_lock until
        // after Wake(waiter), so this window expires cleanly with g_waiter_freed == false.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(40);
        while (!g_waiter_freed.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::yield();
        }
    }
}

#include "dpa64_sched_free_thread.inc"
#include "dpa64_sched_wait_dead.inc"

} // namespace

} // namespace duetos::arch::aarch64::hw

namespace hw = ::duetos::arch::aarch64::hw;

#include "dpa64_sched_finish_switch.inc"

namespace
{

void TestFinishSwitchCannotUafExitingWaiter()
{
    using namespace duetos::arch::aarch64::hw;

    g_cpus[0].index = 0;
    g_cpus[1].index = 1;
    g_cpus[0].rq_lock.on_unlock_no_irq = &OnPcRqUnlockNoIrq;
    g_cpus[1].rq_lock.on_unlock_no_irq = nullptr;

    g_waiter_registered.store(false, std::memory_order_relaxed);
    g_pc_unlocked_after_dead.store(false, std::memory_order_relaxed);
    g_waiter_freed.store(false, std::memory_order_relaxed);
    g_wake_calls.store(0, std::memory_order_relaxed);
    g_wake_on_freed_detected.store(0, std::memory_order_relaxed);

    auto* prev = new Thread{};
    prev->id = 10;
    prev->cpu = 0;
    prev->state = ThreadState::kExiting;
    prev->detached = false;

    auto* waiter = new Thread{};
    waiter->id = 11;
    waiter->cpu = 1;
    waiter->state = ThreadState::kRunning;
    waiter->detached = false;

    g_tracked_prev = prev;
    g_tracked_waiter = waiter;

    // CPU 1: waiter installs prev->join_waiter, returns early from Block(),
    // observes kDead, returns from ThreadWaitDead, and is freed immediately.
    std::thread waiter_thr(
        [&]
        {
            tls_cpu = &g_cpus[1];
            tls_current = waiter;
            const duetos::u32 blocks = ThreadWaitDead(prev);
            EXPECT_EQ(blocks, 1u);
            // Simulate waiter exiting and being freed immediately after returning
            // from ThreadWaitDead -> Join -> SysThreadJoin.
            FreeThread(waiter);
            g_waiter_freed.store(true, std::memory_order_release);
        });

    // Wait until waiter has installed prev->join_waiter = waiter.
    while (!g_waiter_registered.load(std::memory_order_acquire))
    {
        std::this_thread::yield();
    }

    // CPU 0: run SchedFinishSwitchC with c->rq_lock held (as SwitchFromLocked does).
    tls_cpu = &g_cpus[0];
    g_cpus[0].switch_prev = prev;
    g_cpus[0].rq_lock.LockNoIrq();
    SchedFinishSwitchC();

    waiter_thr.join();

    EXPECT_EQ(g_wake_on_freed_detected.load(std::memory_order_acquire), 0u);
    EXPECT_EQ(g_wake_calls.load(std::memory_order_acquire), 1u);
    EXPECT_TRUE(prev->join_waiter == nullptr);

    g_tracked_prev = nullptr;
    g_tracked_waiter = nullptr;
    delete prev;
}

} // namespace

int main()
{
    TestFinishSwitchCannotUafExitingWaiter();
    return ::duetos_host_test::finish_main("test_dp_a64_sched_join_uaf");
}
