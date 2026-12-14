// w2o: sched::CurrentTask() must be migration-safe, and AdaptiveMutex's
// publication must survive a preemption + cross-CPU migration at every
// interrupt window of a Lock/Unlock pair.
//
// Root cause pinned here: CurrentTask() resolved the per-CPU block (GSBASE
// via RDMSR) and then loaded `->current_task` as two separate steps with
// interrupts enabled. A timer IRQ between the two could preempt the task,
// a peer CPU could steal it, and the resumed load then returned the OLD
// CPU's current task: another task's identity. AdaptiveMutexUnlock computed
// that identity outside its publication lock, saw "not the published owner",
// took the non-owner branch, released the scheduler mutex anyway (the
// scheduler's own owner test runs IRQ-off and was correct) and left the
// stale published owner behind. The next acquirer then panicked with
// "published owner already set after scheduler acquire" (pe-winapi:4,
// task kcyclic-low).
//
// The fixture compiles the production CurrentTask/CurrentTaskId from
// kernel/sched/sched.cpp and PublishOwner/AdaptiveMutexLock/
// AdaptiveMutexUnlock from kernel/sync/adaptive_mutex.cpp against a
// deterministic two-CPU model: an armed "IRQ" fires at the first interrupt
// window that occurs with IF=1 and migrates the running task to the peer
// CPU while the source CPU switches to another task.
#include "host_test_helper.h"

#include "util/types.h"

#include <cstdio>

namespace duetos
{

namespace sched
{
struct Task
{
    u64 id;
};
struct Mutex
{
    Task* owner;
};
} // namespace sched

namespace cpu
{
struct PerCpu
{
    u32 cpu_id;
    sched::Task* current_task;
};
} // namespace cpu

namespace sim
{
constexpr u64 kRflagsIf = 1ULL << 9;

bool g_if = true;
u32 g_running_cpu = 0;
cpu::PerCpu g_cpus[2] = {{0, nullptr}, {1, nullptr}};
sched::Task* g_actual = nullptr; // ground truth: the task whose code is executing
sched::Task* g_switch_in = nullptr;
// Fire the migration at the Nth interrupt window seen with IF=1 (0-based);
// negative means disarmed.
int g_fire_at = -1;
int g_windows = 0;
int g_migrations = 0;

void ResetCpus(sched::Task* running, sched::Task* peer_cpu_task)
{
    g_if = true;
    g_running_cpu = 0;
    g_cpus[0].current_task = running;
    g_cpus[1].current_task = peer_cpu_task;
    g_actual = running;
    g_fire_at = -1;
    g_windows = 0;
    g_migrations = 0;
}

// One instruction boundary at which a pending interrupt may be taken.
void IrqWindow()
{
    if (!g_if)
    {
        return;
    }
    const int index = g_windows++;
    if (index != g_fire_at)
    {
        return;
    }
    // Timer preemption: the source CPU switches to g_switch_in while a peer
    // CPU steals the preempted task and resumes it.
    const u32 dst = 1u - g_running_cpu;
    g_cpus[g_running_cpu].current_task = g_switch_in;
    g_cpus[dst].current_task = g_actual;
    g_running_cpu = dst;
    ++g_migrations;
}
} // namespace sim

namespace cpu
{
bool BspInstalled()
{
    return true;
}
PerCpu* CurrentCpu()
{
    // The RDMSR has resolved this CPU's block; the caller's dereference of
    // `->current_task` is a later instruction, so an IRQ may land between.
    PerCpu* p = &sim::g_cpus[sim::g_running_cpu];
    sim::IrqWindow();
    return p;
}
} // namespace cpu

namespace arch
{
u64 ReadRflags()
{
    return sim::g_if ? (sim::kRflagsIf | 2u) : 2u;
}
void Cli()
{
    sim::g_if = false;
}
void Sti()
{
    sim::g_if = true;
    sim::IrqWindow();
}
} // namespace arch

namespace sched
{
inline Task*& Current()
{
    return cpu::CurrentCpu()->current_task;
}
#include "w2o_current_task.inc"
#include "w2o_current_task_id.inc"

// The scheduler mutex decides ownership under g_sched_lock with IRQs off,
// i.e. against the true running task.
int g_nonowner_unlocks = 0;
void MutexLock(Mutex* m)
{
    EXPECT_TRUE(m->owner == nullptr);
    m->owner = sim::g_actual;
}
bool MutexTryLock(Mutex* m)
{
    if (m->owner != nullptr)
    {
        return false;
    }
    m->owner = sim::g_actual;
    return true;
}
void MutexUnlock(Mutex* m)
{
    if (m->owner != sim::g_actual)
    {
        ++g_nonowner_unlocks;
        return;
    }
    m->owner = nullptr;
}
} // namespace sched

namespace sync
{
struct SpinLock
{
    bool held;
};
struct IrqFlags
{
    u64 rflags;
};
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    const IrqFlags flags{arch::ReadRflags()};
    arch::Cli();
    EXPECT_FALSE(lock.held);
    lock.held = true;
    return flags;
}
void SpinLockRelease(SpinLock& lock, IrqFlags flags)
{
    lock.held = false;
    if ((flags.rflags & sim::kRflagsIf) != 0)
    {
        arch::Sti();
    }
}

struct AdaptiveMutex
{
    sched::Mutex m_mutex;
    SpinLock m_publication_lock;
    u64 m_published_owner_id;
    bool m_published_held;
};

struct AdaptivePanic
{
    const char* message;
};
[[noreturn]] void PanicAdaptive(const char* message)
{
    throw AdaptivePanic{message};
}

int g_warns = 0;
} // namespace sync
} // namespace duetos

#define KLOG_WARN_V(subsys, msg, val)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
        ++::duetos::sync::g_warns;                                                                                     \
    } while (0)
#define KLOG_DEBUG_V(subsys, msg, val)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
    } while (0)

namespace duetos::sync
{
#include "w2o_publish_owner.inc"
#include "w2o_adaptive_lock.inc"
#include "w2o_adaptive_unlock.inc"
} // namespace duetos::sync

namespace
{
using duetos::u64;
using duetos::sched::Task;
namespace sim = duetos::sim;

Task g_self{7};
Task g_other{11};
Task g_peer_idle{1};

// (1) The identity read itself, with the migration landing in every window
// a single CurrentTask() call exposes, from both IF=1 and IF=0 callers.
void CheckCurrentTaskIdentity()
{
    for (int fire = 0; fire < 4; ++fire)
    {
        sim::ResetCpus(&g_self, &g_peer_idle);
        sim::g_switch_in = &g_other;
        sim::g_fire_at = fire;
        Task* const seen = duetos::sched::CurrentTask();
        EXPECT_TRUE(seen == &g_self);
        EXPECT_EQ(duetos::sched::CurrentTaskId(), g_self.id);
        EXPECT_TRUE(sim::g_if); // interrupt state restored for an IF=1 caller
    }

    sim::ResetCpus(&g_self, &g_peer_idle);
    sim::g_switch_in = &g_other;
    sim::g_if = false;
    sim::g_fire_at = 0;
    EXPECT_TRUE(duetos::sched::CurrentTask() == &g_self);
    EXPECT_FALSE(sim::g_if); // never enables interrupts for an IF=0 caller
    EXPECT_EQ(sim::g_migrations, 0);
}

// (2) The observed failure: task A's Lock/Unlock pair is preempted and
// migrated at interrupt window `fire`; task B then acquires the same mutex.
// Every window must leave the publication and the scheduler mutex coherent.
bool RunHandoffScenario(int fire, bool& migrated)
{
    duetos::sync::AdaptiveMutex m{};
    duetos::sched::g_nonowner_unlocks = 0;
    duetos::sync::g_warns = 0;
    sim::ResetCpus(&g_self, &g_peer_idle);
    sim::g_switch_in = &g_other;
    sim::g_fire_at = fire;

    bool ok = true;
    try
    {
        duetos::sync::AdaptiveMutexLock(m);
        duetos::sync::AdaptiveMutexUnlock(m);
        migrated = sim::g_migrations != 0;
        EXPECT_FALSE(m.m_published_held);
        EXPECT_TRUE(m.m_mutex.owner == nullptr);
        EXPECT_EQ(duetos::sync::g_warns, 0);

        // Task B runs on whatever CPU A left and takes the mutex.
        sim::g_fire_at = -1;
        sim::g_cpus[sim::g_running_cpu].current_task = &g_other;
        sim::g_actual = &g_other;
        duetos::sync::AdaptiveMutexLock(m);
        EXPECT_EQ(m.m_published_owner_id, g_other.id);
        duetos::sync::AdaptiveMutexUnlock(m);
        EXPECT_FALSE(m.m_published_held);
    }
    catch (const duetos::sync::AdaptivePanic& panic)
    {
        std::fprintf(stderr, "window %d: panic \"%s\"\n", fire, panic.message);
        ok = false;
    }
    EXPECT_EQ(duetos::sched::g_nonowner_unlocks, 0);
    return ok;
}

void CheckEveryInterruptWindow()
{
    int fired = 0;
    for (int fire = 0; fire < 64; ++fire)
    {
        bool migrated = false;
        EXPECT_TRUE(RunHandoffScenario(fire, migrated));
        if (!migrated)
        {
            break; // past the last window of the pair
        }
        ++fired;
    }
    // The pair must expose several windows; zero would mean the model never
    // exercised a migration and the loop above proved nothing.
    std::printf("adaptive-mutex windows exercised: %d\n", fired);
    EXPECT_TRUE(fired >= 4);
}
} // namespace

int main()
{
    CheckCurrentTaskIdentity();
    CheckEveryInterruptWindow();
    return duetos_host_test::finish_main("sched_current_task_migration_w2o");
}
