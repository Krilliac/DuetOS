// tests/host/test_spinlock_unowned_init.cpp
//
// kernel/sync/spinlock.{h,cpp}: a lock that was only zeroed (`SpinLock x{}`,
// a memset object, .bss) has no owner. The ticket is taken before the owner is
// written, so on the first acquisition by another CPU, CPU 0 must see "busy",
// never "held by me". The production functions are lifted; only the CPU number,
// the interrupt flag and the diagnostics are stand-ins.

#include "sync/spinlock.h"

#include "host_test_helper.h"

#include <atomic>
#include <cstring>
#include <memory>
#include <thread>

namespace
{
thread_local duetos::u32 t_cpu = 0;
std::atomic<int> g_panics{0};
} // namespace

namespace duetos::cpu
{
static u32 CurrentCpuIdOrBsp()
{
    return t_cpu;
}
} // namespace duetos::cpu

namespace duetos::arch
{
static void Cli() {}
static void Sti() {}
} // namespace duetos::arch

namespace duetos::core
{
void DebugPanicOrWarn(const char*, const char*)
{
    g_panics.fetch_add(1);
}
} // namespace duetos::core

namespace duetos::sync
{
void LockdepBeforeAcquire(LockClass) {}
void LockdepAfterAcquire(LockClass) {}
void LockdepBeforeRelease(LockClass) {}
static constexpr u64 kRflagsIfBit = 1ULL << 9;
static u64 ReadRflags()
{
    return kRflagsIfBit;
}
static void HeldLocksPush(SpinLock&, u64) {}
static void HeldLocksPop(SpinLock&) {}
static void EmitSelfDeadlockDiag(const SpinLock&, u64) {}
struct SelfDeadlockPanic
{
};
[[noreturn]] static void PanicSpinlock(const char*)
{
    throw SelfDeadlockPanic{};
}
#include "sui_held.inc"
#include "sui_held_by_self.inc"
#include "sui_acquire.inc"
#include "sui_release.inc"
#include "sui_try_impl.inc"
#include "sui_try.inc"
} // namespace duetos::sync

using namespace duetos;
using sync::SpinLock;

namespace
{

// The state after another CPU took ticket 0 and before it wrote the owner.
void OtherCpuTookTicket(SpinLock& lock)
{
    lock.next_ticket = 1;
}

void ExpectBusyForEveryCpu(SpinLock& lock)
{
    // 0 (the BSP), 1, the last CPU number, and one past any real one.
    for (u32 cpu : {0u, 1u, 255u, 0xFFFFFFFEu})
    {
        t_cpu = cpu;
        const auto r = sync::SpinLockTryAcquire(lock);
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_TRUE(r.error() == core::ErrorCode::Busy);
    }
    t_cpu = 0;
}

void TestWindowOfFirstAcquire()
{
    SpinLock braces{};
    OtherCpuTookTicket(braces);
    ExpectBusyForEveryCpu(braces);

    // Process, KEvent and friends are zeroed as a whole.
    alignas(SpinLock) unsigned char raw[sizeof(SpinLock)];
    std::memset(raw, 0, sizeof(raw));
    SpinLock* zeroed = reinterpret_cast<SpinLock*>(raw);
    OtherCpuTookTicket(*zeroed);
    ExpectBusyForEveryCpu(*zeroed);

    SpinLock spelled{.next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = 0};
    OtherCpuTookTicket(spelled);
    ExpectBusyForEveryCpu(spelled);
}

void TestRealSelfDeadlockIsStillFound()
{
    for (u32 cpu : {0u, 1u, 255u})
    {
        t_cpu = cpu;
        SpinLock lock{};
        const sync::IrqFlags flags = sync::SpinLockAcquire(lock);
        EXPECT_TRUE(lock.owner_cpu == cpu);
        const auto again = sync::SpinLockTryAcquire(lock);
        EXPECT_FALSE(again.has_value());
        if (!again.has_value())
            EXPECT_TRUE(again.error() == core::ErrorCode::Deadlock);
        bool panicked = false;
        try
        {
            (void)sync::SpinLockAcquire(lock);
        }
        catch (const sync::SelfDeadlockPanic&)
        {
            panicked = true;
        }
        EXPECT_TRUE(panicked);

        // Another CPU can neither take it nor release it.
        t_cpu = cpu + 1;
        const auto other = sync::SpinLockTryAcquire(lock);
        EXPECT_FALSE(other.has_value());
        if (!other.has_value())
            EXPECT_TRUE(other.error() == core::ErrorCode::Busy);
        const int before = g_panics.load();
        sync::SpinLockRelease(lock, flags);
        EXPECT_EQ(g_panics.load(), before + 1);

        t_cpu = cpu;
        sync::SpinLockRelease(lock, flags);
        EXPECT_TRUE(lock.owner_cpu == 0xFFFFFFFFu);
        EXPECT_TRUE(lock.next_ticket == lock.now_serving);
    }
    t_cpu = 0;
}

// Two CPUs meet on a lock nobody used before, over and over.
void TestTwoCpusOnFreshLocks()
{
    constexpr u32 kRounds = 20000;
    auto locks = std::make_unique<SpinLock[]>(kRounds);
    auto values = std::make_unique<int[]>(kRounds);
    std::atomic<u32> ready[2] = {0, 0};
    std::atomic<int> false_self{0};
    const auto body = [&](u32 cpu)
    {
        t_cpu = cpu;
        for (u32 i = 0; i < kRounds; ++i)
        {
            ready[cpu].store(i + 1);
            while (ready[1 - cpu].load() < i + 1)
                std::this_thread::yield();
            auto r = sync::SpinLockTryAcquire(locks[i]);
            if (!r.has_value() && r.error() == core::ErrorCode::Deadlock)
            {
                false_self.fetch_add(1);
                continue;
            }
            if (!r.has_value())
                r = sync::SpinLockAcquire(locks[i]);
            ++values[i];
            sync::SpinLockRelease(locks[i], r.value());
        }
    };
    std::thread one(body, 1u);
    body(0u);
    one.join();
    EXPECT_EQ(false_self.load(), 0);
    int lost = 0;
    for (u32 i = 0; i < kRounds; ++i)
        lost += values[i] != 2;
    EXPECT_EQ(lost, 0);
}

} // namespace

int main()
{
    TestWindowOfFirstAcquire();
    TestRealSelfDeadlockIsStillFound();
    TestTwoCpusOnFreshLocks();
    return ::duetos_host_test::finish_main("spinlock_unowned_init");
}
