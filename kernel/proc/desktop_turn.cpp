#include "proc/desktop_turn.h"

#include "drivers/video/widget.h"
#include "log/klog.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::core
{

namespace
{

constexpr u64 kPollTicks = 10; // 100 ms, only while a program is in its grace time
constexpr u32 kPidsPerPage = 64;

constinit sched::WaitQueue g_wait = {};
constinit u64 g_wake_seq = 0;              // atomic
constinit sync::SpinLock g_wake_lock = {}; // only for its interrupts-off hold around the wake

// The smallest process ids above `after`, ascending: SchedEnumerate calls back
// under g_sched_lock, once per task, in no useful order.
struct PidPage
{
    u64 after;
    u32 count;
    u64 pids[kPidsPerPage];
};

void InsertPid(PidPage& page, u64 pid)
{
    if (pid <= page.after)
        return;
    u32 at = page.count;
    while (at > 0 && page.pids[at - 1] > pid)
        --at;
    if ((at > 0 && page.pids[at - 1] == pid) || at == kPidsPerPage)
        return;
    if (page.count < kPidsPerPage)
        ++page.count;
    for (u32 i = page.count - 1; i > at; --i)
        page.pids[i] = page.pids[i - 1];
    page.pids[at] = pid;
}

void CollectStale(const sched::SchedTaskInfo& info, void* cookie)
{
    if (info.has_process && DesktopTurnStale(info.desktop_turn))
        InsertPid(*static_cast<PidPage*>(cookie), info.owner_pid);
}

void CollectCurrent(const sched::SchedTaskInfo& info, void* cookie)
{
    if (info.has_process && info.desktop_turn != 0 && info.desktop_turn == DesktopTurnNow())
        InsertPid(*static_cast<PidPage*>(cookie), info.owner_pid);
}

// Ask the program to close, or kill it once its time is up. True while it
// still has time. A killed one needs no second look: the kill closed it for
// new tasks and stays pending for one that waits inside the kernel.
bool AskOrKill(u64 pid, u64 now_ns)
{
    const ScopedProcessRef process(sched::SchedFindProcessByPidRetained(pid));
    if (!process || ProcessTerminationLoad(process.Get()) != ProcessTerminationState::Open)
        return false;
    if (process->desktop_close_by_ns == 0)
    {
        process->desktop_close_by_ns = now_ns + kDesktopCloseGraceNs;
        const u32 windows = drivers::video::WindowPostCloseByOwner(pid);
        KLOG_INFO_V("desktop-turn", "user switch: program asked to close, pid", pid);
        KLOG_DEBUG_V("desktop-turn", "windows asked", windows);
        return true;
    }
    if (now_ns < process->desktop_close_by_ns)
        return true;
    (void)sched::SchedKillByProcess(process.Get());
    KLOG_INFO_V("desktop-turn", "user switch: program did not close in time and was ended, pid", pid);
    return false;
}

void DesktopTurnWake()
{
    (void)__atomic_add_fetch(&g_wake_seq, 1, __ATOMIC_ACQ_REL);
    sync::SpinLockGuard guard(g_wake_lock);
    (void)sched::WaitQueueWakeAll(&g_wait);
}

void WorkerTask(void*)
{
    sched::SchedExemptCurrentFromHungTask(); // it waits until somebody leaves, which may take days
    for (;;)
    {
        // Read before the round: a turn that ends during it wakes at once.
        const u64 seen = __atomic_load_n(&g_wake_seq, __ATOMIC_ACQUIRE);
        if (DesktopTurnPass(time::MonotonicNs()))
            sched::SchedSleepTicks(kPollTicks);
        else
            (void)sched::WaitQueueBlockIfSequenceUnchanged(&g_wait, &g_wake_seq, seen);
    }
}

} // namespace

bool DesktopTurnPrepareChild(Process* child, void* turn)
{
    if (child == nullptr || turn == nullptr)
        return false;
    if (const u64 number = *static_cast<const u64*>(turn); number != 0)
        child->desktop_turn = number;
    return true;
}

u32 DesktopTurnProgramCount()
{
    u32 total = 0;
    PidPage page{};
    do
    {
        page.after = page.count != 0 ? page.pids[page.count - 1] : 0;
        page.count = 0;
        sched::SchedEnumerate(&CollectCurrent, &page);
        total += page.count;
    } while (page.count == kPidsPerPage);
    return total;
}

bool DesktopTurnPass(u64 now_ns)
{
    bool waiting = false;
    PidPage page{};
    do
    {
        page.after = page.count != 0 ? page.pids[page.count - 1] : 0;
        page.count = 0;
        sched::SchedEnumerate(&CollectStale, &page);
        for (u32 i = 0; i < page.count; ++i)
            waiting = AskOrKill(page.pids[i], now_ns) || waiting;
    } while (page.count == kPidsPerPage);
    return waiting;
}

void DesktopTurnWorkerStart()
{
    AuthSetDesktopEndHook(&DesktopTurnWake);
    // Its first round looks after a turn that ended before the hook was there.
    if (sched::SchedCreate(&WorkerTask, nullptr, "desktop-turn") == nullptr)
        KLOG_ERROR("desktop-turn", "no worker: programs are not ended at a user switch");
}

} // namespace duetos::core
