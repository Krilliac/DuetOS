#include "drivers/gpu/gpu_domain.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <thread>
#else
#include "arch/arch_cpu.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "sched/sched.h"
#include "time/timekeeper.h"
#endif

/*
 * DuetOS -- drivers/gpu domain lock instance. The kernel branch names the
 * owner by scheduler task id; the host-test branch by thread, with a real
 * clock and a real yield, so threaded host tests exercise the same core.
 */

namespace duetos::drivers::gpu
{

namespace
{

constinit GpuDomainLockCore g_domain_lock{};

// Backstop for a wait with no clock source selected yet.
constexpr u32 kDomainWaitIterCap = 1u << 22;

// Test-only cap on every wait budget (0 = none). Plain word, written by a
// self-test around its own calls; accessed through __atomic builtins.
constinit u64 g_test_budget_cap_ns = 0;

u64 EffectiveBudget(u64 budget_ns)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const u64 cap = g_test_budget_cap_ns;
#else
    const u64 cap = __atomic_load_n(&g_test_budget_cap_ns, __ATOMIC_ACQUIRE);
#endif
    return (cap != 0 && budget_ns > cap) ? cap : budget_ns;
}

#if defined(DUETOS_HOST_TEST)

std::atomic<bool> g_test_in_panic{false};

u64 OwnerToken()
{
    static thread_local char t_token = 0;
    return static_cast<u64>(reinterpret_cast<uintptr_t>(&t_token));
}

bool InPanic()
{
    return g_test_in_panic.load(std::memory_order_acquire);
}

u64 NowNs()
{
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()) | 1u;
}

void Relax()
{
    std::this_thread::yield();
}

[[noreturn]] void NonOwnerUnlock()
{
    std::fprintf(stderr, "HOST PANIC [drivers/gpu]: domain lock released by non-owner\n");
    std::abort();
}

#else

// Token for code that runs before the scheduler publishes task ids (the
// boot-time GpuInit): single-threaded, so one sentinel is exact. It cannot
// collide with `task id + 1`.
constexpr u64 kBootOwnerToken = 1ull << 63;

u64 OwnerToken()
{
    const u64 tid = ::duetos::sched::CurrentTaskId();
    return (tid == ~0ull) ? kBootOwnerToken : tid + 1;
}

bool InPanic()
{
    return ::duetos::arch::PanicInProgress();
}

u64 NowNs()
{
    return ::duetos::time::MonotonicNs();
}

// Yield only where that is legal: scheduler running and interrupts on (an
// IRQ-save spinlock holder has them off). Otherwise pause.
void Relax()
{
    if (::duetos::sched::CurrentTaskId() != ~0ull && ::duetos::arch::InterruptsEnabled())
        ::duetos::sched::SchedYield();
    else
        ::duetos::arch::CpuRelaxHint();
}

[[noreturn]] void NonOwnerUnlock()
{
    ::duetos::core::Panic("drivers/gpu", "domain lock released by non-owner");
}

#endif

} // namespace

bool GpuDomainTryLockFor(u64 budget_ns)
{
    const u64 me = OwnerToken();
    if (InPanic())
        return g_domain_lock.TryAcquireNoRecurse(me);
    return g_domain_lock.TryAcquireFor(me, EffectiveBudget(budget_ns), kDomainWaitIterCap, NowNs, Relax);
}

void GpuDomainUnlock()
{
    if (!g_domain_lock.Release(OwnerToken()))
        NonOwnerUnlock();
}

bool GpuDomainLockHeld()
{
    return g_domain_lock.HeldBy(OwnerToken());
}

bool GpuDomainInPanic()
{
    return InPanic();
}

GpuDomainLockCore& GpuDomainLockForTest()
{
    return g_domain_lock;
}

void GpuDomainTestSetBudgetCap(u64 cap_ns)
{
#if defined(_MSC_VER) && !defined(__clang__)
    g_test_budget_cap_ns = cap_ns;
#else
    __atomic_store_n(&g_test_budget_cap_ns, cap_ns, __ATOMIC_RELEASE);
#endif
}

#if defined(DUETOS_HOST_TEST)
void GpuDomainTestSetPanic(bool in_panic)
{
    g_test_in_panic.store(in_panic, std::memory_order_release);
}
#endif

} // namespace duetos::drivers::gpu
