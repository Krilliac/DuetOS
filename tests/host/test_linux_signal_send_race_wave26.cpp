// Hosted ASan + UBSan tests for the production Linux signal publication in
// kernel/proc/process.cpp (ProcessLinuxSignalSend / ProcessLinuxSignalUnclaim
// compiled verbatim via host_kernel_function) and the pure queue rules in
// kernel/proc/linux_sigqueue.h:
//   - review K3: two concurrent kill(SIGUSR1) must coalesce into ONE pending
//     instance. A second sender that runs after the first dropped the leaf
//     lock but before the process bit was published used to queue a second
//     siginfo entry -> double delivery. The interleaving is forced
//     deterministically from the publication / wake hook.
//   - review K4: rolling back a claimed instance onto a full queue must never
//     drop another signal's queued siginfo.
//   - review K5: a file-mmap access past EOF raises SIGBUS (BUS_ADRERR) with
//     si_addr = the faulting address; the queued fault instance must surface
//     si_addr, not a sender overlay.

#include "host_test_helper.h"

#include "proc/linux_sigqueue.h"
#include "proc/process.h"
#include "subsystems/linux/signal_deliver.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>

namespace
{
int g_lock_depth = 0;
// Runs once, at the moment the first sender publishes / wakes: the second
// concurrent sender.
void (*g_hook)() = nullptr;

void RunHook()
{
    if (g_hook != nullptr)
    {
        auto h = g_hook;
        g_hook = nullptr;
        h();
    }
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_lock_depth;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_lock_depth;
}
} // namespace duetos::sync

namespace duetos::core
{

bool ProcessLinuxSignalRaisePending(Process* process, u32 signum)
{
    // Pre-fix publication path: runs after the leaf lock was dropped. The
    // concurrent sender gets in before the bit lands.
    EXPECT_EQ(g_lock_depth, 0);
    RunHook();
    __atomic_fetch_or(&process->linux_pending_signals, ProcessLinuxSignalBit(signum), __ATOMIC_RELEASE);
    return true;
}

void ProcessLinuxSignalRestorePending(Process* process, u64 signal_mask)
{
    __atomic_fetch_or(&process->linux_pending_signals, signal_mask, __ATOMIC_RELEASE);
}

void ProcessLinuxSignalNotifyWaiters(Process*)
{
    EXPECT_EQ(g_lock_depth, 0); // wakes run with no spinlock held
    RunHook();
}

#include "lss_rlimit_effective.inc"
#include "lss_signal_send.inc"
#include "lss_signal_unclaim.inc"

} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::core;

constexpr u32 kSigUsr1 = 10;
constexpr u32 kSigRt = 40;

Process* g_proc = nullptr;

Process* NewProcess()
{
    auto* p = static_cast<Process*>(std::calloc(1, sizeof(Process)));
    p->linux_rlimit_sigpending_cur = kLinuxSigQueueCap;
    return p;
}

LinuxSigInfo KillInfo(u32 signo, i32 pid)
{
    LinuxSigInfo info{};
    info.signo = signo;
    info.code = kLinuxSiUserCode;
    info.pid = pid;
    return info;
}

void SecondKill()
{
    (void)ProcessLinuxSignalSend(g_proc, KillInfo(kSigUsr1, 222), 0, true, nullptr);
}

void TestConcurrentStandardKillCoalesces()
{
    g_proc = NewProcess();
    g_hook = &SecondKill;
    EXPECT_EQ(ProcessLinuxSignalSend(g_proc, KillInfo(kSigUsr1, 111), 0, true, nullptr), 0);
    EXPECT_TRUE(g_hook == nullptr); // the concurrent sender ran
    EXPECT_EQ(g_proc->linux_pending_signals & ProcessLinuxSignalBit(kSigUsr1), ProcessLinuxSignalBit(kSigUsr1));
    // One pending standard signal = at most one queued siginfo.
    EXPECT_EQ(LinuxSigQueueCountFor(g_proc->linux_sigqueue, kSigUsr1, 0), 1u);
    EXPECT_EQ(g_proc->linux_sigqueue.entries[0].info.pid, 111);
    std::free(g_proc);
    g_proc = nullptr;
}

void SecondRtSend()
{
    LinuxSigInfo info = KillInfo(kSigRt, 333);
    info.code = kLinuxSiQueueCode;
    (void)ProcessLinuxSignalSend(g_proc, info, 0, false, nullptr);
}

void TestConcurrentRealtimeSendsBothQueue()
{
    g_proc = NewProcess();
    g_hook = &SecondRtSend;
    LinuxSigInfo info = KillInfo(kSigRt, 444);
    info.code = kLinuxSiQueueCode;
    EXPECT_EQ(ProcessLinuxSignalSend(g_proc, info, 0, false, nullptr), 0);
    // Real-time signals queue one instance per send.
    EXPECT_EQ(LinuxSigQueueCountFor(g_proc->linux_sigqueue, kSigRt, 0), 2u);
    std::free(g_proc);
    g_proc = nullptr;
}

void TestUnclaimOnFullQueueKeepsOthersInfo()
{
    Process* p = NewProcess();
    // Another signal's instances fill the queue completely.
    for (u32 i = 0; i < kLinuxSigQueueCap; ++i)
    {
        LinuxSigQueueEntry e{};
        e.info = KillInfo(35, static_cast<i32>(1000 + i));
        EXPECT_TRUE(LinuxSigQueuePush(&p->linux_sigqueue, e));
    }
    // Roll back a claimed SIGUSR1 instance whose delivery failed.
    const LinuxSigInfo claimed = KillInfo(kSigUsr1, 555);
    ProcessLinuxSignalUnclaim(p, 0, kSigUsr1, &claimed);
    // Every queued signal-35 instance survives (none dropped for room) ...
    EXPECT_EQ(LinuxSigQueueCountFor(p->linux_sigqueue, 35, 0), kLinuxSigQueueCap);
    EXPECT_EQ(p->linux_sigqueue.entries[kLinuxSigQueueCap - 1].info.pid, static_cast<i32>(1000 + kLinuxSigQueueCap - 1));
    // ... and the rolled-back signal is still pending (delivered without
    // queued info, as a queue-full send would have been).
    EXPECT_EQ(p->linux_pending_signals & ProcessLinuxSignalBit(kSigUsr1), ProcessLinuxSignalBit(kSigUsr1));
    std::free(p);
}

void TestUnclaimWithRoomRestoresAtHead()
{
    Process* p = NewProcess();
    LinuxSigQueueEntry other{};
    other.info = KillInfo(35, 7);
    EXPECT_TRUE(LinuxSigQueuePush(&p->linux_sigqueue, other));
    const LinuxSigInfo claimed = KillInfo(kSigUsr1, 9);
    ProcessLinuxSignalUnclaim(p, 0, kSigUsr1, &claimed);
    EXPECT_EQ(p->linux_sigqueue.count, 2u);
    EXPECT_EQ(p->linux_sigqueue.entries[0].info.signo, kSigUsr1);
    EXPECT_EQ(p->linux_sigqueue.entries[1].info.signo, 35u);
    std::free(p);
}

void TestSigbusQueuedInstanceReportsFaultAddress()
{
    namespace lx = duetos::subsystems::linux::internal;
    static_assert(lx::kLinuxSigbus == 7u);
    static_assert(lx::kLinuxBusAdrerr == 2);
    lx::LinuxSiginfoT si{};
    constexpr u64 kAddr = 0x7F12'3456'7000ULL;
    lx::LinuxFillQueuedSiginfo(&si, lx::kLinuxSigbus, 0, lx::kLinuxBusAdrerr, 77, 0, 0, kAddr, 0);
    EXPECT_EQ(si.si_signo, 7);
    EXPECT_EQ(si.si_code, 2);
    EXPECT_EQ(si.fields.sigfault.si_addr, kAddr);
    // A user-sent SIGBUS (kill: si_code <= 0) keeps the sender fields.
    lx::LinuxSiginfoT sent{};
    lx::LinuxFillQueuedSiginfo(&sent, lx::kLinuxSigbus, 0, kLinuxSiUserCode, 77, 1000, 0, 0, 0);
    EXPECT_EQ(sent.fields.kill.si_pid, 77);
    EXPECT_EQ(sent.fields.kill.si_uid, 1000u);
}

} // namespace

int main()
{
    TestConcurrentStandardKillCoalesces();
    TestConcurrentRealtimeSendsBothQueue();
    TestUnclaimOnFullQueueKeepsOthersInfo();
    TestUnclaimWithRoomRestoresAtHead();
    TestSigbusQueuedInstanceReportsFaultAddress();
    return duetos_host_test::finish_main("linux_signal_send_race_wave26");
}
