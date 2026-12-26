// A futex word in a shared page belongs to every process that maps the page:
// a wake in one process must reach a waiter in another, at any address. The
// waiter pool, LinuxFutexWakeAddress() and DoFutex() are the real code from
// syscall_misc.cpp; address spaces are a model, one thread per "process".

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/cow.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>

using namespace duetos;

namespace
{
constexpr u64 kUserRw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
constexpr u64 kSharedRw = kUserRw | mm::kPageUserShared;

std::mutex g_mm; // page tables and frame contents
std::map<std::pair<const mm::AddressSpace*, u64>, u64> g_ptes;
std::map<u64, u32> g_words; // by physical address
std::mutex g_futex_lock_model;
std::atomic<bool> g_freeze{false}; // no wait step ends by itself
thread_local std::atomic<bool>* t_parked = nullptr;
thread_local core::Process* t_process = nullptr;

struct Proc
{
    core::Process process;
    explicit Proc(u64 pid)
    {
        process.pid = pid;
        process.as = reinterpret_cast<mm::AddressSpace*>(pid << 20);
    }
    void Map(u64 va, u64 frame, u64 flags)
    {
        std::lock_guard<std::mutex> guard(g_mm);
        g_ptes[{process.as, va}] = frame | flags;
    }
};

// Physical address of `va` in the current process, 0 if not mapped. g_mm held.
u64 PhysOf(u64 va)
{
    const auto it = g_ptes.find({t_process->as, va & ~u64{4095}});
    return it == g_ptes.end() ? 0 : (it->second & mm::kCowPteAddrMask) | (va & 4095);
}
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return t_process;
}
// Signals: test_linux_wait_signals.
void ProcessLinuxSignalWaitRegister(Process*, Process::LinuxSignalWait*) {}
void ProcessLinuxSignalWaitUnregister(Process*, Process::LinuxSignalWait*) {}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    const u64 va = reinterpret_cast<u64>(src);
    if (va >= (u64{1} << 40)) // a timespec on the test's own stack
    {
        std::memcpy(dst, src, len);
        return true;
    }
    std::lock_guard<std::mutex> guard(g_mm);
    const u64 phys = PhysOf(va);
    if (phys == 0 || len != 4)
        return false;
    std::memcpy(dst, &g_words[phys], 4);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::lock_guard<std::mutex> guard(g_mm);
    const u64 phys = PhysOf(reinterpret_cast<u64>(dst));
    if (phys == 0 || len != 4)
        return false;
    std::memcpy(&g_words[phys], src, 4);
    return true;
}
u64 AddressSpaceProbePteRaw(const AddressSpace* as, u64 va)
{
    EXPECT_EQ(va & 4095, u64{0});
    std::lock_guard<std::mutex> guard(g_mm);
    const auto it = g_ptes.find({as, va});
    return it == g_ptes.end() ? 0 : it->second;
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_futex_lock_model.lock();
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_futex_lock_model.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
// One tick of the model lasts a millisecond.
u64 SchedNowTicks()
{
    return static_cast<u64>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64 ticks)
{
    if (t_parked != nullptr)
        *t_parked = true;
    const u64 end = SchedNowTicks() + ticks;
    WaitQueueBlockResult result = WaitQueueBlockResult::TimedOut;
    while (SchedNowTicks() < end || g_freeze.load())
    {
        if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        {
            result = WaitQueueBlockResult::SequenceChanged;
            break;
        }
        std::this_thread::yield();
    }
    return result;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
i64 LinuxFutexWakeAddress(core::Process* proc, u64 uaddr, u32 max_wake, u32 bitset = 0xFFFFFFFFu);
u64 NowNs()
{
    return sched::SchedNowTicks() * 10'000'000ULL;
}
bool LinuxWaitInterrupted(core::Process*)
{
    return false;
}
u64 LinuxWaitClampTicks(const core::Process*, u64 deadline_tick, u64 max_step)
{
    const u64 now = sched::SchedNowTicks();
    if (now >= deadline_tick)
        return 0;
    return deadline_tick - now < max_step ? deadline_tick - now : max_step;
}
#include "lfs_wait_on_object.inc"
constexpr i64 kFutexEtimedout = -110;
constexpr u64 kMiscUserHalfMaxExclusive = ::duetos::mm::kUserCanonicalTopExclusive;
#include "lfs_ns_to_ticks.inc"
#include "lfs_sign_extend12.inc"
// The extracted span ends with the name of the function after the pool.
#include "lfs_waiter_pool.inc"
(u64);
#include "lfs_wake_address.inc"
#include "lfs_do_futex.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
namespace li = ::duetos::subsystems::linux::internal;

constexpr u64 kWait = 0;
constexpr u64 kWake = 1;
constexpr u64 kCmpRequeue = 4;
constexpr u64 kWakeOp = 5;
constexpr u64 kPrivate = 0x80;

constexpr u64 kVa = 0x10000;
constexpr u64 kFrame = 0x7000000;

// FUTEX_WAIT(value 0) in `proc`, on its own thread, for at most two seconds.
class Waiter
{
  public:
    Waiter(Proc& proc, u64 uaddr, u64 op = kWait)
    {
        m_thread = std::thread(
            [this, &proc, uaddr, op]
            {
                t_process = &proc.process;
                t_parked = &m_parked;
                const i64 timeout[2] = {20, 0}; // 2000 model ticks
                m_result = li::DoFutex(uaddr, op, 0, reinterpret_cast<u64>(timeout), 0, 0);
                m_done = true;
            });
        while (!m_parked.load() && !m_done.load())
            std::this_thread::yield();
    }
    ~Waiter() { m_thread.join(); }
    i64 Result()
    {
        while (!m_done.load())
            std::this_thread::yield();
        return m_result;
    }
    bool Done() const { return m_done.load(); }

  private:
    std::atomic<bool> m_parked{false};
    std::atomic<bool> m_done{false};
    i64 m_result = 0;
    std::thread m_thread;
};

i64 Futex(Proc& proc, u64 uaddr, u64 op, u64 val, u64 val2 = 0, u64 uaddr2 = 0, u64 val3 = 0)
{
    t_process = &proc.process;
    return li::DoFutex(uaddr, op, val, val2, uaddr2, val3);
}

void Reset()
{
    std::lock_guard<std::mutex> guard(g_mm);
    g_ptes.clear();
    g_words.clear();
}

void WakeCrossesProcesses(u64 other_va, u64 flags)
{
    Reset();
    Proc parent(1), child(2);
    parent.Map(kVa, kFrame, flags);
    child.Map(other_va, kFrame, flags);
    Waiter waiter(child, other_va + 8);
    EXPECT_EQ(Futex(parent, kVa + 12, kWake, 1), i64{0}); // another word of the page
    EXPECT_EQ(Futex(parent, kVa + 8, kWake, 1), i64{1});
    EXPECT_EQ(waiter.Result(), i64{0});
}

void TestWakeCrossesProcesses()
{
    WakeCrossesProcesses(kVa, kSharedRw);
    WakeCrossesProcesses(0x5550000, kSharedRw);
    WakeCrossesProcesses(0x5550000, kUserRw | mm::kPageUserBorrowed); // memfd, System V
}

// The lock that made this visible: the child sleeps on a mutex the parent holds.
void TestUnlockReachesTheOtherSide()
{
    Reset();
    Proc parent(1), child(2);
    parent.Map(kVa, kFrame, kSharedRw);
    child.Map(kVa, kFrame, kSharedRw);
    Waiter first(child, kVa);
    Waiter second(parent, kVa);
    EXPECT_EQ(Futex(parent, kVa, kWake, 0x7FFFFFFF), i64{2});
    EXPECT_EQ(first.Result(), i64{0});
    EXPECT_EQ(second.Result(), i64{0});
}

void TestPrivatePagesStayApart()
{
    Reset();
    Proc parent(1), child(2);
    parent.Map(kVa, kFrame, kUserRw);
    child.Map(kVa, kFrame, kUserRw); // same frame, copy-on-write after fork
    Waiter waiter(child, kVa);
    EXPECT_EQ(Futex(parent, kVa, kWake, 1), i64{0});
    // A copy-on-write break moves the page, not the futex.
    child.Map(kVa, kFrame + 4096, kUserRw);
    EXPECT_EQ(Futex(child, kVa, kWake | kPrivate, 1), i64{1});
    EXPECT_EQ(waiter.Result(), i64{0});
}

// FUTEX_PRIVATE_FLAG names the word by address space, on a shared page too.
void TestPrivateFlag()
{
    Reset();
    Proc parent(1), child(2);
    parent.Map(kVa, kFrame, kSharedRw);
    child.Map(kVa, kFrame, kSharedRw);
    Waiter waiter(child, kVa, kWait | kPrivate);
    EXPECT_EQ(Futex(parent, kVa, kWake | kPrivate, 1), i64{0});
    EXPECT_EQ(Futex(child, kVa, kWake | kPrivate, 1), i64{1});
    EXPECT_EQ(waiter.Result(), i64{0});
}

void TestRequeueAndWakeOp()
{
    Reset();
    Proc parent(1), child(2);
    for (Proc* p : {&parent, &child})
        p->Map(kVa, kFrame, kSharedRw);
    {
        // The caller cannot know where the other process maps the second word,
        // so a waiter there is woken instead of moved.
        Waiter foreign(child, kVa);
        EXPECT_EQ(Futex(parent, kVa, kCmpRequeue, 0, 1, kVa + 64, 0), i64{1});
        EXPECT_EQ(foreign.Result(), i64{0});
    }
    {
        Waiter own(parent, kVa);
        EXPECT_EQ(Futex(parent, kVa, kCmpRequeue, 0, 1, kVa + 64, 0), i64{1});
        EXPECT_FALSE(own.Done());
        EXPECT_EQ(Futex(child, kVa, kWake, 1), i64{0});
        EXPECT_EQ(Futex(child, kVa + 64, kWake, 1), i64{1});
        EXPECT_EQ(own.Result(), i64{0});
    }
    {
        // FUTEX_OP_SET 1, wake one on each word if the old value was 0.
        Waiter first(child, kVa);
        Waiter second(child, kVa + 64);
        EXPECT_EQ(Futex(parent, kVa, kWakeOp, 1, 1, kVa + 64, 1u << 12), i64{2});
        EXPECT_EQ(first.Result(), i64{0});
        EXPECT_EQ(second.Result(), i64{0});
    }
}

// The page behind a sleeping waiter goes away (madvise, munmap or MAP_FIXED by
// another thread) and its frame serves somebody else.
void TestFrameReuse()
{
    Reset();
    Proc sleeper(1), a(2), b(3);
    sleeper.Map(kVa, kFrame, kSharedRw);
    g_freeze = true; // keep the stale waiter asleep until the wake below
    Waiter stale(sleeper, kVa);
    sleeper.Map(kVa, kFrame + 4096, kSharedRw);
    a.Map(kVa, kFrame, kSharedRw);
    b.Map(kVa, kFrame, kSharedRw);
    {
        Waiter waiter(a, kVa);
        EXPECT_EQ(Futex(b, kVa, kWake, 1), i64{1});
        g_freeze = false;
        EXPECT_EQ(waiter.Result(), i64{0}); // not taken by the stale one
    }
    // It may have missed a wake meanwhile, so its wait ends and the program looks again.
    EXPECT_EQ(stale.Result(), i64{0});
}
} // namespace

int main()
{
    TestWakeCrossesProcesses();
    TestUnlockReachesTheOtherSide();
    TestPrivatePagesStayApart();
    TestPrivateFlag();
    TestRequeueAndWakeOp();
    TestFrameReuse();
    return ::duetos_host_test::finish_main("linux_futex_shared");
}
