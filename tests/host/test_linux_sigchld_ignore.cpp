// Host test for a Linux parent that does not wait: SIGCHLD set to SIG_IGN, or
// SA_NOCLDWAIT, means a child leaves no zombie. Extracted verbatim from
// proc/process.cpp: child registration (fork), QueueLinuxParentExit (the final
// reap of a child) and ProcessClaimLinuxChild (wait4).
//
// Reproduced fault: the parent's row for the child stayed Exited for a wait
// that never came. The rows ran out and every later fork failed with EAGAIN.

#include "host_test_helper.h"

#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/signal_deliver.h"

#include <memory>

#undef KASSERT
#define KASSERT(cond, subsys, msg) EXPECT_TRUE(cond)

namespace
{
using duetos::u32;
using duetos::u64;
u32 g_wakes = 0;
u32 g_action_reads_under_lock = 0;
bool g_child_lock_held = false;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_child_lock_held = true;
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_child_lock_held = false;
}
} // namespace duetos::sync

namespace duetos::sched
{
u64 WaitQueueWakeAll(WaitQueue*)
{
    ++g_wakes;
    return 0;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
void LinuxSignalExchangeAction(core::Process* p, u32 signum, const core::Process::LinuxSigAction* new_action,
                               core::Process::LinuxSigAction* old_action_out)
{
    // The real one takes the signal lock, which must not nest here.
    g_action_reads_under_lock += g_child_lock_held ? 1 : 0;
    EXPECT_TRUE(new_action == nullptr);
    *old_action_out = p->linux_sigactions[signum];
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return ProcessLifecycleState::Private;
}
void ProcessRetain(Process*) {}
void ProcessRelease(Process*) {}
ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* p) : m_process(p) {}
ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess() {}
void ScopedProcessRuntimeAccess::Unlock() {}
u64 ProcessLinuxPgid(const Process*)
{
    return 1;
}
u64 ProcessLinuxSid(const Process*)
{
    return 1;
}
void AdvanceLinuxChildEventLocked(Process* parent)
{
    ++parent->linux_child_event_sequence;
}
#include "lsi_clear_relation.inc"
#include "lsi_claim.inc"
#include "lsi_finalize.inc"
#include "lsi_group_exit_status.inc"
#include "lsi_publish.inc"
#include "lsi_queue_exit.inc"
#include "lsi_register.inc"
} // namespace duetos::core

namespace
{
using namespace duetos;
using core::Process;

constexpr u32 kSigChld = 17;
constexpr u64 kSaNocldwait = 0x2;
constexpr u32 kChildren = 100;

std::unique_ptr<Process> NewParent(u64 handler, u64 flags)
{
    auto p = std::make_unique<Process>();
    p->pid = 10;
    p->linux_rlimit_nproc_cur = ~u64{0};
    p->linux_sigactions[kSigChld].handler_va = handler;
    p->linux_sigactions[kSigChld].flags = flags;
    return p;
}

// fork, then the child's final reap. False: fork said EAGAIN.
bool ForkAndExit(Process& parent, u64 pid)
{
    auto child = std::make_unique<Process>();
    child->pid = pid;
    child->linux_cpu_utime_ticks = 5;
    if (!core::ProcessRegisterLinuxChildRelation(&parent, child.get(), ~u64{0}))
        return false;
    const u64 sequence = parent.linux_child_event_sequence;
    // The parent comes back either way: SIGCHLD and the wait queue need it.
    EXPECT_TRUE(core::QueueLinuxParentExit(child.get()) == &parent);
    EXPECT_TRUE(child->linux_parent == nullptr);
    EXPECT_TRUE(parent.linux_child_event_sequence > sequence);
    return true;
}

core::LinuxChildWaitResult Wait(Process& parent, Process::LinuxChildExit& exit)
{
    u64 token = 0, sequence = 0;
    return core::ProcessClaimLinuxChild(&parent, -1, &exit, &token, &sequence);
}

void NoZombies(u64 handler, u64 flags)
{
    auto parent = NewParent(handler, flags);
    u32 forked = 0;
    for (u32 i = 0; i < kChildren; ++i)
        forked += ForkAndExit(*parent, 100 + i) ? 1 : 0;
    EXPECT_EQ(forked, kChildren);
    EXPECT_EQ(parent->linux_child_relation_count, u64{0});
    Process::LinuxChildExit exit{};
    EXPECT_TRUE(Wait(*parent, exit) == core::LinuxChildWaitResult::NoMatchingChild); // ECHILD
    // getrusage(RUSAGE_CHILDREN) counts only children that were waited for.
    EXPECT_EQ(parent->linux_cpu_children_utime_ticks, u64{0});
}

void ZombieIsKept(u64 handler, u64 flags)
{
    auto parent = NewParent(handler, flags);
    EXPECT_TRUE(ForkAndExit(*parent, 200));
    EXPECT_EQ(parent->linux_child_relation_count, u64{1});
    Process::LinuxChildExit exit{};
    EXPECT_TRUE(Wait(*parent, exit) == core::LinuxChildWaitResult::Exited);
    EXPECT_EQ(exit.pid, u64{200});
    EXPECT_EQ(exit.utime_ticks, u64{5});
}
} // namespace

int main()
{
    NoZombies(1, 0);                   // SIG_IGN
    NoZombies(0x401000, kSaNocldwait); // a handler, and no zombies
    NoZombies(0, kSaNocldwait);
    ZombieIsKept(0, 0); // SIG_DFL ignores the signal, not the child
    ZombieIsKept(0x401000, 0);
    EXPECT_EQ(g_action_reads_under_lock, 0u);
    return ::duetos_host_test::finish_main("linux_sigchld_ignore");
}
