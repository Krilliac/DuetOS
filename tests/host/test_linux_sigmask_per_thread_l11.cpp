// L11 Commit 5 (U16): per-thread Linux blocked signal mask, per-thread
// sigsuspend saved mask, sender-side target selection, clone/fork mask
// inheritance, thread-exit retargeting, ForceSigsegv thread-directedness,
// and concurrent TSan mask read/write safety.
//
// Compiles the real kernel functions verbatim via host_kernel_function().
#include "host_test_helper.h"
#include "proc/process.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/signal_deliver.h"

#include <atomic>
#include <cstring>
#include <thread>

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace duetos::sched
{
struct Task
{
    u64 id = 0;
    const core::Process* process = nullptr;
    bool dead = false;
    std::atomic<u64> linux_sig_blocked{0};
    std::atomic<u64> linux_sig_saved_blocked{0};
    std::atomic<bool> linux_sig_saved_active{false};
};
} // namespace duetos::sched

namespace
{

constexpr u32 kMaxFakeTasks = 8;
duetos::core::Process g_proc{};
duetos::sched::Task g_tasks[kMaxFakeTasks]{};
duetos::sched::Task* g_current_task = &g_tasks[0];

u64 g_shared_pending = 0;
u64 g_thread_pending[kMaxFakeTasks]{};
u64 g_wake_waiters_calls = 0;
u64 g_poll_wake_calls = 0;
u64 g_sched_target_calls = 0;
u64 g_kill_calls = 0;
u8 g_group_exit_sig = 0;
u64 g_alarm_checks = 0;

bool g_capture_deliver = false;
u32 g_captured_signo = 0;
i32 g_captured_code = 0;
u64 g_captured_tid = 0;
bool g_drain_thread_before_claim = false;
u64 g_install_handler_before_claim = 0;

constexpr u64 Bit(u32 sig)
{
    return 1ULL << (sig - 1u);
}

u32 TaskSlot(u64 tid)
{
    for (u32 i = 0; i < kMaxFakeTasks; ++i)
    {
        if (g_tasks[i].id == tid)
            return i;
    }
    return kMaxFakeTasks;
}

void ResetAll()
{
    std::memset(&g_proc, 0, sizeof(g_proc));
    g_proc.pid = 42;
    g_proc.linux_vdso_rt_sigreturn_va = 0x7FFF0000ULL;
    for (u32 i = 0; i < kMaxFakeTasks; ++i)
    {
        g_tasks[i].id = 0;
        g_tasks[i].process = nullptr;
        g_tasks[i].dead = false;
        g_tasks[i].linux_sig_blocked.store(0, std::memory_order_relaxed);
        g_tasks[i].linux_sig_saved_blocked.store(0, std::memory_order_relaxed);
        g_tasks[i].linux_sig_saved_active.store(false, std::memory_order_relaxed);
        g_thread_pending[i] = 0;
    }
    g_tasks[0].id = 101;
    g_tasks[0].process = &g_proc;
    g_tasks[1].id = 102;
    g_tasks[1].process = &g_proc;
    g_current_task = &g_tasks[0];
    g_shared_pending = 0;
    g_wake_waiters_calls = 0;
    g_poll_wake_calls = 0;
    g_sched_target_calls = 0;
    g_kill_calls = 0;
    g_group_exit_sig = 0;
    g_alarm_checks = 0;
    g_capture_deliver = false;
    g_captured_signo = 0;
    g_captured_code = 0;
    g_captured_tid = 0;
    g_drain_thread_before_claim = false;
    g_install_handler_before_claim = 0;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
Task* CurrentTask()
{
    return g_current_task;
}
u64 CurrentTaskId()
{
    return (g_current_task != nullptr) ? g_current_task->id : 0;
}
u64 SchedLinuxSigBlocked(const Task* task)
{
    return (task == nullptr) ? 0 : task->linux_sig_blocked.load(std::memory_order_acquire);
}
void SchedLinuxSigBlockedStore(Task* task, u64 mask)
{
    if (task != nullptr)
        task->linux_sig_blocked.store(mask, std::memory_order_release);
}
u64 SchedLinuxSigSavedBlocked(const Task* task)
{
    return (task == nullptr) ? 0 : task->linux_sig_saved_blocked.load(std::memory_order_acquire);
}
void SchedLinuxSigSavedBlockedStore(Task* task, u64 mask)
{
    if (task != nullptr)
        task->linux_sig_saved_blocked.store(mask, std::memory_order_release);
}
bool SchedLinuxSigSavedActive(const Task* task)
{
    return (task != nullptr) && task->linux_sig_saved_active.load(std::memory_order_acquire);
}
void SchedLinuxSigSavedActiveStore(Task* task, bool active)
{
    if (task != nullptr)
        task->linux_sig_saved_active.store(active, std::memory_order_release);
}
u64 SchedLinuxSignalTarget(const core::Process* process, u64 sig_bit, u64 thread_tid)
{
    ++g_sched_target_calls;
    if (process == nullptr || sig_bit == 0)
        return 0;
    for (u32 i = 0; i < kMaxFakeTasks; ++i)
    {
        const Task& t = g_tasks[i];
        if (t.id == 0 || t.process != process || t.dead)
            continue;
        if (thread_tid != 0 && t.id != thread_tid)
            continue;
        if ((SchedLinuxSigBlocked(&t) & sig_bit) == 0)
        {
            if (g_drain_thread_before_claim && thread_tid != 0)
            {
                g_thread_pending[i] &= ~sig_bit;
            }
            if (g_install_handler_before_claim != 0)
            {
                for (u32 s = 1; s <= 64; ++s)
                {
                    if ((sig_bit & Bit(s)) != 0)
                    {
                        g_proc.linux_sigactions[s].handler_va = g_install_handler_before_claim;
                    }
                }
            }
            return t.id;
        }
        if (thread_tid != 0)
            return 0;
    }
    return 0;
}
u64 SchedKillByProcess(core::Process*, u32)
{
    ++g_kill_calls;
    return 1;
}
} // namespace duetos::sched

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
bool ProcessMayDebug(const Process*, const Process*)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
u64 ProcessLinuxSignalPendingSnapshot(const Process*)
{
    return g_shared_pending;
}
u64 ProcessLinuxThreadSignalPendingSnapshot(const Process*, u64 tid)
{
    const u32 slot = TaskSlot(tid);
    return (slot < kMaxFakeTasks) ? g_thread_pending[slot] : 0;
}
i64 ProcessLinuxSignalSend(Process*, const LinuxSigInfo& info, u64 target_tid, bool, bool* queued_out,
                           bool* thread_directed_out)
{
    if (queued_out != nullptr)
        *queued_out = true;
    const u64 bit = ProcessLinuxSignalBit(info.signo);
    bool directed = false;
    if (target_tid != 0)
    {
        const u32 slot = TaskSlot(target_tid);
        if (slot < kMaxFakeTasks)
        {
            g_thread_pending[slot] |= bit;
            directed = true;
        }
    }
    if (!directed)
    {
        g_shared_pending |= bit;
    }
    if (thread_directed_out != nullptr)
        *thread_directed_out = directed;
    return 0;
}
bool ProcessLinuxPublishGroupExit(Process*, bool was_signaled, u8 exit_signal, u32)
{
    if (was_signaled && g_group_exit_sig == 0)
        g_group_exit_sig = exit_signal;
    return true;
}
void ProcessLinuxSignalNotifyWaiters(Process*)
{
    ++g_wake_waiters_calls;
}
bool ProcessLinuxSignalClaimPending(Process*, u32 signum)
{
    const u64 bit = ProcessLinuxSignalBit(signum);
    if ((g_shared_pending & bit) == 0)
        return false;
    g_shared_pending &= ~bit;
    return true;
}
bool ProcessLinuxThreadSignalClaim(Process*, u64 tid, u32 signum, LinuxSigInfo*, bool* has_info_out)
{
    const u32 slot = TaskSlot(tid);
    const u64 bit = ProcessLinuxSignalBit(signum);
    if (slot >= kMaxFakeTasks || (g_thread_pending[slot] & bit) == 0)
        return false;
    g_thread_pending[slot] &= ~bit;
    if (has_info_out != nullptr)
        *has_info_out = false;
    return true;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{

constexpr i64 kEINVAL = -22;
constexpr i64 kEPERM = -1;

::duetos::sync::SpinLock g_signal_deliver_lock{};

void LinuxPollEventWake()
{
    ++g_poll_wake_calls;
}
void LinuxAlarmCheckAndRaise(core::Process*)
{
    ++g_alarm_checks;
}
u64 LinuxSignalGetHandlerVa(const core::Process* p, u32 signum)
{
    return (p != nullptr && signum < core::Process::kLinuxSignalCount) ? p->linux_sigactions[signum].handler_va : 0;
}
bool LinuxClaimSignal(core::Process*, u64, u64, LinuxClaimedSignal*)
{
    return false;
}
i64 LinuxSignalDeliverInfo(core::Process* target, const core::LinuxSigInfo& info, u64 target_tid, bool override_rlimit,
                           bool* queued_out);

// Real kernel functions (extracted verbatim by CMake).
#include "l11_sig_fatal_default.inc"
#include "l11_sig_deliver_info.inc"

constexpr u32 kSIGKILL = 9;
constexpr u32 kSIGSEGV = 11;
constexpr u32 kSIGSTOP = 19;
constexpr u64 kSigIgn = 1;
constexpr u64 kSaRestorer = 0x04000000ULL;

namespace force_hook
{
i64 LinuxSignalDeliverInfo(core::Process* target, const core::LinuxSigInfo& info, u64 target_tid, bool override_rlimit,
                           bool* queued_out)
{
    if (g_capture_deliver)
    {
        g_captured_signo = info.signo;
        g_captured_code = info.code;
        g_captured_tid = target_tid;
        return 0;
    }
    return internal::LinuxSignalDeliverInfo(target, info, target_tid, override_rlimit, queued_out);
}
#include "l11_force_sigsegv.inc"
} // namespace force_hook

#include "l11_pick_eligible.inc"
#include "l11_clone_init_sig.inc"
#include "l11_retarget_exit.inc"
#include "l11_update_mask.inc"
#include "l11_pending_for_thread.inc"
#include "l11_wait_interrupted.inc"
#include "l11_sigsuspend_begin.inc"
#include "l11_sigsuspend_restore.inc"

} // namespace duetos::subsystems::linux::internal

namespace
{

using namespace duetos::subsystems::linux::internal;

void TestPerThreadMaskIsolationAndPick()
{
    ResetAll();
    g_proc.linux_sigactions[10].handler_va = 0x401000ULL; // SIGUSR1 caught

    // T1 blocks SIGUSR1; T2 must still have an empty mask.
    g_current_task = &g_tasks[0];
    u64 old = 999;
    EXPECT_TRUE(LinuxSignalUpdateMask(&g_proc, 0 /*SIG_BLOCK*/, true, Bit(10), &old));
    EXPECT_EQ(old, 0ULL);
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[0]), Bit(10));
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[1]), 0ULL);

    // Process-directed SIGUSR1: T1 ignores it while blocked; T2 sees it deliverable!
    g_shared_pending = Bit(10);
    u64 dropped = 0;
    u64 rearm = 0;
    bool fatal = false;
    g_current_task = &g_tasks[0];
    EXPECT_EQ(PickEligible(&g_proc, 101, dropped, rearm, fatal), 0u);
    EXPECT_FALSE(LinuxWaitInterrupted(&g_proc));

    g_current_task = &g_tasks[1];
    EXPECT_EQ(PickEligible(&g_proc, 102, dropped, rearm, fatal), 10u);
    EXPECT_FALSE(fatal);
    EXPECT_TRUE(LinuxWaitInterrupted(&g_proc));
}

void TestSenderFatalDefaultAndLockAvoidance()
{
    ResetAll();
    const duetos::core::LinuxSigInfo chld{17, 0, duetos::core::kLinuxSiUserCode, 1, 0, 0, 0};
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, chld, 0, true, nullptr), 0);
    // Non-fatal default (SIGCHLD) must NEVER take g_sched_lock (SchedLinuxSignalTarget)!
    EXPECT_EQ(g_sched_target_calls, 0ULL);
    EXPECT_EQ(g_kill_calls, 0ULL);

    // SIGTERM with both threads blocking it -> stays pending, no kill.
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[0], Bit(15));
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[1], Bit(15));
    const duetos::core::LinuxSigInfo term{15, 0, duetos::core::kLinuxSiUserCode, 1, 0, 0, 0};
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_sched_target_calls, 1ULL);
    EXPECT_EQ(g_kill_calls, 0ULL);

    // Thread-directed SIGTERM to T1 (blocked in T1, unblocked in T2) -> stays pending!
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[1], 0);
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 101, true, nullptr), 0);
    EXPECT_EQ(g_kill_calls, 0ULL);

    // Process-directed SIGTERM while T2 does NOT block it -> kills process!
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_kill_calls, 1ULL);
    EXPECT_EQ(g_group_exit_sig, 15u);

    // I2 (r3): Thread-directed fatal signal drained by a racing waiter MUST NOT
    // fall through and claim an unrelated process-wide pending signal!
    ResetAll();
    g_shared_pending = Bit(15);
    g_drain_thread_before_claim = true;
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 102, true, nullptr), 0);
    EXPECT_EQ(g_kill_calls, 0ULL);
    EXPECT_EQ(g_shared_pending, Bit(15));

    // I2 (r3): Concurrent rt_sigaction installing a handler before claim
    // suppresses fatal group exit and leaves the signal pending for delivery.
    ResetAll();
    g_install_handler_before_claim = 0x401000ULL;
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_kill_calls, 0ULL);
    EXPECT_EQ(g_shared_pending, Bit(15));
}

void TestForceSigsegvDirectednessAndMaskIsolation()
{
    // (a) Non-fatal directedness test: ForceSigsegv aims SI_KERNEL SIGSEGV at
    // CurrentTaskId() (never target_tid == 0) and unblocks SIGSEGV on self.
    ResetAll();
    g_capture_deliver = true;
    g_current_task = &g_tasks[0];
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[0], Bit(11) | Bit(10));
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[1], Bit(11) | Bit(12));
    force_hook::ForceSigsegv(&g_proc, 10, false, 0);
    EXPECT_EQ(g_captured_signo, 11u);
    EXPECT_EQ(g_captured_code, duetos::core::kLinuxSiKernelCode);
    EXPECT_EQ(g_captured_tid, 101ULL);
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[0]), Bit(10));
    // (b) Mask isolation: T2's blocked mask MUST be completely untouched!
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[1]), Bit(11) | Bit(12));
}

void TestCloneInitRetargetAndConcurrentSigsuspend()
{
    ResetAll();
    // Clone inherits creator's blocked mask and clears saved mask.
    g_tasks[2].id = 103;
    g_tasks[2].process = &g_proc;
    duetos::sched::SchedLinuxSigSavedBlockedStore(&g_tasks[2], Bit(15));
    duetos::sched::SchedLinuxSigSavedActiveStore(&g_tasks[2], true);
    LinuxCloneInitThreadSignalState(&g_tasks[2], Bit(10) | Bit(12));
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[2]), Bit(10) | Bit(12));
    EXPECT_EQ(duetos::sched::SchedLinuxSigSavedBlocked(&g_tasks[2]), 0ULL);
    EXPECT_FALSE(duetos::sched::SchedLinuxSigSavedActive(&g_tasks[2]));

    // Blocking a shared pending signal wakes siblings (retarget_shared_pending).
    g_shared_pending = Bit(10);
    g_current_task = &g_tasks[0];
    EXPECT_TRUE(LinuxSignalUpdateMask(&g_proc, 0 /*SIG_BLOCK*/, true, Bit(10), nullptr));
    EXPECT_EQ(g_wake_waiters_calls, 1ULL);
    EXPECT_EQ(g_poll_wake_calls, 1ULL);

    // Exiting thread masks all signals and wakes siblings if shared pending != 0.
    LinuxSignalRetargetOnThreadExit(&g_proc, 101);
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[0]), ~0ULL);
    EXPECT_EQ(g_wake_waiters_calls, 2ULL);

    // Concurrent per-thread sigsuspend on T2 and T3 simultaneously!
    g_current_task = &g_tasks[1];
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[1], Bit(10));
    EXPECT_TRUE(LinuxSigsuspendBegin(&g_proc, 102, Bit(12)));
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[1]), Bit(12));

    g_current_task = &g_tasks[2];
    duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[2], Bit(15));
    EXPECT_TRUE(LinuxSigsuspendBegin(&g_proc, 103, Bit(14)));
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[2]), Bit(14));

    // Each thread independently restores its own original mask.
    LinuxSigsuspendRestoreIfPending(&g_proc, 103);
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[2]), Bit(15));
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[1]), Bit(12));

    g_current_task = &g_tasks[1];
    LinuxSigsuspendRestoreIfPending(&g_proc, 102);
    EXPECT_EQ(duetos::sched::SchedLinuxSigBlocked(&g_tasks[1]), Bit(10));
}

void TestConcurrentAtomicMaskReadWriteTsan()
{
    ResetAll();
    std::atomic<bool> reader_ready{false};
    std::atomic<bool> stop{false};
    std::thread writer(
        [&]()
        {
            while (!reader_ready.load(std::memory_order_acquire))
            {
            }
            for (u32 i = 0; i < 20000; ++i)
            {
                const u64 m = (i & 1u) ? Bit(15) : 0ULL;
                duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[0], m);
                duetos::sched::SchedLinuxSigBlockedStore(&g_tasks[1], m ^ Bit(15));
            }
            stop.store(true, std::memory_order_release);
        });
    u64 observed = 0;
    reader_ready.store(true, std::memory_order_release);
    while (!stop.load(std::memory_order_acquire))
    {
        observed += duetos::sched::SchedLinuxSignalTarget(&g_proc, Bit(15), 0);
    }
    writer.join();
    EXPECT_TRUE(observed > 0ULL);
}

} // namespace

int main()
{
    TestPerThreadMaskIsolationAndPick();
    TestSenderFatalDefaultAndLockAvoidance();
    TestForceSigsegvDirectednessAndMaskIsolation();
    TestCloneInitRetargetAndConcurrentSigsuspend();
    TestConcurrentAtomicMaskReadWriteTsan();
    return duetos_host_test::finish_main("linux_sigmask_per_thread_l11");
}
