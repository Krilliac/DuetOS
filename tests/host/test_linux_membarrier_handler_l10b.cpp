/*
 * Hosted handler-level test: real DoMembarrier (syscall_mm.cpp) and real
 * vfork completion table primitives (syscall_clone.cpp) extracted verbatim
 * via host_kernel_function, including TSan stress over concurrent
 * VforkReserve / LinuxVforkRelease / VforkReleased / VforkFree.
 */

#include "host_test_helper.h"

#include "proc/process.h"
#include "subsystems/linux/linux_membarrier_rules.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <atomic>
#include <thread>
#include <vector>

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;

namespace
{
duetos::core::Process g_proc{};
u32 g_grace_calls = 0;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& l)
{
    const u32 ticket = __atomic_fetch_add(&l.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&l.now_serving, __ATOMIC_ACQUIRE) != ticket)
        std::this_thread::yield();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& l, IrqFlags)
{
    __atomic_fetch_add(&l.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{

namespace
{
void MembarrierGracePeriod()
{
    ++g_grace_calls;
}

constexpr u32 kVforkSlotCap = 64;
struct VforkSlot
{
    u64 child_pid;
    bool in_use;
    bool released;
};
constinit VforkSlot g_vfork_slots[kVforkSlotCap] = {};
constinit sync::SpinLock g_vfork_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassUnclassified,
};

#include "lmb_vfork_reserve.inc"
#include "lmb_vfork_released.inc"
#include "lmb_vfork_free.inc"
} // namespace

#include "lmb_do_membarrier.inc"
#include "lmb_vfork_release.inc"

} // namespace duetos::subsystems::linux::internal

int main()
{
    using namespace duetos::subsystems::linux::internal;
    g_proc = {};
    g_grace_calls = 0;

    // 1. DoMembarrier behavior.
    EXPECT_EQ(DoMembarrier(0, 0), 25);
    EXPECT_EQ(DoMembarrier(8, 0), kEPERM);
    EXPECT_EQ(g_grace_calls, 0u);
    EXPECT_EQ(DoMembarrier(1, 0), 0); // GLOBAL
    EXPECT_EQ(g_grace_calls, 1u);
    EXPECT_EQ(DoMembarrier(16, 0), 0); // REGISTER_PRIVATE_EXPEDITED
    EXPECT_EQ(g_proc.linux_membarrier_registered, 1u);
    EXPECT_EQ(DoMembarrier(8, 0), 0); // PRIVATE_EXPEDITED
    EXPECT_EQ(g_grace_calls, 2u);
    EXPECT_EQ(DoMembarrier(0, 1), kEINVAL);
    EXPECT_EQ(DoMembarrier(2, 0), kEINVAL);

    // 2. Vfork completion table lifecycle + early release before wait.
    const i32 s = VforkReserve(42);
    EXPECT_TRUE(s >= 0);
    EXPECT_FALSE(VforkReleased(static_cast<u32>(s)));
    LinuxVforkRelease(99); // unrelated pid
    EXPECT_FALSE(VforkReleased(static_cast<u32>(s)));
    LinuxVforkRelease(42);
    EXPECT_TRUE(VforkReleased(static_cast<u32>(s)));
    VforkFree(static_cast<u32>(s));

    // 3. TSan stress: concurrent reserve / release / poll / free across 4 threads.
    constexpr int kThreads = 4;
    constexpr int kIters = 1000;
    std::atomic<u32> ok_ops{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [t, &ok_ops]
            {
                for (int i = 0; i < kIters; ++i)
                {
                    const u64 pid = 1000ull + static_cast<u64>(t) * 10000ull + static_cast<u64>(i);
                    const i32 slot = VforkReserve(pid);
                    EXPECT_TRUE(slot >= 0);
                    if (slot >= 0)
                    {
                        EXPECT_FALSE(VforkReleased(static_cast<u32>(slot)));
                        LinuxVforkRelease(pid);
                        EXPECT_TRUE(VforkReleased(static_cast<u32>(slot)));
                        VforkFree(static_cast<u32>(slot));
                        ok_ops.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
    }
    for (auto& th : threads)
        th.join();
    EXPECT_EQ(ok_ops.load(), static_cast<u32>(kThreads * kIters));

    return duetos_host_test::finish_main("linux_membarrier_handler_l10b");
}
