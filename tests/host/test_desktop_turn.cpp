// OD-30: what happens to the programs of a turn at the desktop that is over.
//
// Real code: kernel/proc/desktop_turn.cpp (the worker's round and the count),
// ProcessRunPublicationGateAtSchedulerPublication (proc/process.cpp: the last
// check before a program starts) and WindowPostCloseByOwner (video/widget.cpp).
// The scheduler is a model: a list of processes under one lock, as
// PublishCreatedTask, SchedEnumerate and SchedKillByProcess use g_sched_lock.
#include "host_test_helper.h"

#if defined(DESKTOP_TURN_BUILT)

#include "drivers/video/widget.h"
#include "log/klog.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdlib>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

using namespace duetos;

namespace model
{
struct Entry
{
    core::Process* process;
    u32 tasks;
    bool killed;
    bool stuck; // a kill does not end it: it waits inside the kernel
};
std::mutex g_sched;
std::vector<Entry> g_live;
std::map<u64, u32> g_closes; // pid -> close requests
std::map<u64, u32> g_kills;  // pid -> kill calls
std::atomic<int> g_refs{0};
u64 g_next_pid = 10;
core::AuthDesktopEndHook g_hook = nullptr;
u32 g_workers = 0;
u32 g_wakes = 0;

// Like ProcessCreate: a zeroed Process.
core::Process* Make(u64 turn, u64 pid = 0)
{
    auto* p = static_cast<core::Process*>(std::calloc(1, sizeof(core::Process)));
    p->pid = p->process_identity = pid != 0 ? pid : g_next_pid++;
    p->desktop_turn = turn;
    return p;
}
} // namespace model

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch
namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void AuthSetDesktopEndHook(AuthDesktopEndHook hook)
{
    model::g_hook = hook;
}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
ProcessLifecycleState ProcessLifecycleLoad(const Process* p)
{
    return p->lifecycle_state;
}
ProcessTerminationState ProcessTerminationLoad(const Process* p)
{
    // The real one reads it atomically; here the model's lock is not held.
    return static_cast<ProcessTerminationState>(
        __atomic_load_n(reinterpret_cast<const u32*>(&p->termination_state), __ATOMIC_ACQUIRE));
}
ProcessKey ProcessKeySnapshot(const Process* p)
{
    return ProcessKey{p->process_identity, p->pid};
}
void ProcessRelease(Process* p)
{
    if (p != nullptr)
        --model::g_refs;
}
#include "dtn_publication_gate.inc"
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1;
}
} // namespace duetos::time

namespace duetos::sched
{
void SchedEnumerate(SchedEnumCb cb, void* cookie)
{
    std::lock_guard<std::mutex> hold(model::g_sched);
    SchedTaskInfo kernel_task{};
    cb(kernel_task, cookie);
    for (const model::Entry& e : model::g_live)
        for (u32 t = 0; t < e.tasks; ++t)
        {
            SchedTaskInfo info{};
            info.has_process = true;
            info.owner_pid = e.process->pid;
            info.desktop_turn = e.process->desktop_turn;
            cb(info, cookie);
        }
}
core::Process* SchedFindProcessByPidRetained(u64 pid)
{
    std::lock_guard<std::mutex> hold(model::g_sched);
    for (const model::Entry& e : model::g_live)
        if (e.process->pid == pid)
        {
            ++model::g_refs;
            return e.process;
        }
    return nullptr;
}
u64 SchedKillByProcess(core::Process* target, u32)
{
    std::lock_guard<std::mutex> hold(model::g_sched);
    ++model::g_kills[target->pid];
    __atomic_store_n(reinterpret_cast<u32*>(&target->termination_state),
                     static_cast<u32>(core::ProcessTerminationState::Closed), __ATOMIC_RELEASE);
    for (model::Entry& e : model::g_live)
        if (e.process == target)
            e.killed = true;
    return 1;
}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    ++model::g_workers;
    return {true, 1};
}
void SchedSleepTicks(u64) {}
void SchedExemptCurrentFromHungTask() {}
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64*, u64)
{
    return false;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    ++model::g_wakes;
    return 0;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{
struct Win
{
    bool alive;
    u64 pid;
    WindowHandle parent;
    u32 closes;
};
std::vector<Win> g_wins;
int g_lock = 0;
void CompositorLock()
{
    EXPECT_EQ(g_lock++, 0);
}
void CompositorUnlock()
{
    EXPECT_EQ(--g_lock, 0);
}
u32 WindowRegistryCount()
{
    return static_cast<u32>(g_wins.size());
}
bool WindowIsAlive(WindowHandle h)
{
    return g_wins[h].alive;
}
u64 WindowOwnerPid(WindowHandle h)
{
    return g_wins[h].pid;
}
WindowHandle WindowGetParent(WindowHandle h)
{
    return g_wins[h].parent;
}
bool WindowPostMessage(WindowHandle h, u32 message, u64, u64)
{
    EXPECT_EQ(g_lock, 1);
    EXPECT_EQ(message, 0x0010u);
    ++g_wins[h].closes;
    return true;
}
namespace real
{
#include "dtn_post_close.inc"
} // namespace real
u32 WindowPostCloseByOwner(u64 pid)
{
    ++model::g_closes[pid];
    return real::WindowPostCloseByOwner(pid);
}
} // namespace duetos::drivers::video

namespace
{
using core::DesktopTurnNow;
using core::DesktopTurnPass;
constexpr u64 kSecond = 1'000'000'000ull;

core::Process* Run(u64 turn, u32 tasks = 1, u64 pid = 0)
{
    core::Process* p = model::Make(turn, pid);
    std::lock_guard<std::mutex> hold(model::g_sched);
    model::g_live.push_back({p, tasks, false, false});
    return p;
}
// What the reaper does: a killed program that is not stuck is gone.
void Reap()
{
    std::lock_guard<std::mutex> hold(model::g_sched);
    std::erase_if(model::g_live,
                  [](const model::Entry& e)
                  {
                      if (!e.killed || e.stuck)
                          return false;
                      std::free(e.process);
                      return true;
                  });
}
void Reset()
{
    for (const model::Entry& e : model::g_live)
        std::free(e.process);
    model::g_live.clear();
    model::g_closes.clear();
    model::g_kills.clear();
    drivers::video::g_wins.clear();
}
void NextTurn()
{
    EXPECT_TRUE(core::DesktopTurnEnd(DesktopTurnNow()));
}

void TestCloseThenKill()
{
    Reset();
    const u64 mine = Run(DesktopTurnNow(), 3)->pid;
    const u64 system = Run(0)->pid;
    EXPECT_FALSE(DesktopTurnPass(kSecond));
    EXPECT_TRUE(model::g_closes.empty());
    EXPECT_EQ(core::DesktopTurnProgramCount(), 1u);

    NextTurn();
    EXPECT_EQ(core::DesktopTurnProgramCount(), 0u);
    const u64 next = Run(DesktopTurnNow())->pid;
    EXPECT_TRUE(DesktopTurnPass(kSecond));
    EXPECT_EQ(model::g_closes[mine], 1u);
    EXPECT_TRUE(DesktopTurnPass(3 * kSecond));
    EXPECT_TRUE(DesktopTurnPass(6 * kSecond - 1));
    EXPECT_TRUE(model::g_kills.empty());
    EXPECT_FALSE(DesktopTurnPass(6 * kSecond));
    EXPECT_EQ(model::g_kills[mine], 1u);
    EXPECT_EQ(model::g_closes[mine], 1u);
    Reap();
    EXPECT_FALSE(DesktopTurnPass(7 * kSecond));
    EXPECT_EQ(model::g_kills.size(), 1u);
    EXPECT_EQ(model::g_closes.size(), 1u);
    EXPECT_EQ(model::g_live.size(), 2u);
    EXPECT_EQ(model::g_closes.count(system) + model::g_closes.count(next), 0u);
    EXPECT_EQ(model::g_refs.load(), 0);
}

void TestAProgramThatClosesIsNotKilled()
{
    Reset();
    const u64 pid = Run(DesktopTurnNow())->pid;
    NextTurn();
    EXPECT_TRUE(DesktopTurnPass(0)); // the clock may read 0
    model::g_live[0].killed = true;  // it exits by itself
    Reap();
    EXPECT_FALSE(DesktopTurnPass(kSecond));
    EXPECT_EQ(model::g_closes[pid], 1u);
    EXPECT_TRUE(model::g_kills.empty());
}

// It waits inside the kernel: the kill stays pending, the worker does not.
void TestAStuckProgram()
{
    Reset();
    const u64 pid = Run(DesktopTurnNow())->pid;
    model::g_live[0].stuck = true;
    NextTurn();
    EXPECT_TRUE(DesktopTurnPass(kSecond));
    EXPECT_FALSE(DesktopTurnPass(10 * kSecond));
    Reap();
    EXPECT_FALSE(DesktopTurnPass(20 * kSecond));
    EXPECT_EQ(model::g_kills[pid], 1u);
    EXPECT_EQ(model::g_live.size(), 1u);
}

void TestASecondSwitchHasItsOwnGrace()
{
    Reset();
    const u64 first = Run(DesktopTurnNow())->pid;
    NextTurn();
    const u64 second = Run(DesktopTurnNow())->pid;
    EXPECT_TRUE(DesktopTurnPass(kSecond));
    NextTurn();
    EXPECT_TRUE(DesktopTurnPass(4 * kSecond));
    EXPECT_TRUE(DesktopTurnPass(6 * kSecond));
    EXPECT_EQ(model::g_kills[first], 1u);
    EXPECT_EQ(model::g_kills.count(second), 0u);
    Reap();
    EXPECT_FALSE(DesktopTurnPass(9 * kSecond));
    EXPECT_EQ(model::g_kills[second], 1u);
}

// Any number of programs, in any order in the scheduler's list.
void TestManyPrograms()
{
    for (const u32 count : {0u, 1u, 63u, 64u, 65u, 128u, 200u})
    {
        Reset();
        const u64 turn = DesktopTurnNow();
        for (u32 i = 0; i < count; ++i)
        {
            (void)Run(turn, 1 + i % 3, 1000 + (i * 71) % 1009);
            (void)Run(0);
        }
        EXPECT_EQ(core::DesktopTurnProgramCount(), count);
        NextTurn();
        EXPECT_EQ(DesktopTurnPass(kSecond), count != 0);
        EXPECT_EQ(model::g_closes.size(), count);
        EXPECT_FALSE(DesktopTurnPass(6 * kSecond));
        EXPECT_EQ(model::g_kills.size(), count);
        for (const auto& [pid, kills] : model::g_kills)
            EXPECT_EQ(kills, 1u);
        Reap();
        EXPECT_EQ(model::g_live.size(), count);
    }
}

void TestCloseGoesToTheProgramsOwnTopLevelWindows()
{
    namespace video = drivers::video;
    constexpr video::WindowHandle kNone = video::kWindowInvalid;
    video::g_wins = {{true, 7, kNone, 0}, {true, 7, 0, 0},     {false, 7, kNone, 0},
                     {true, 0, kNone, 0}, {true, 8, kNone, 0}, {true, 7, kNone, 0}};
    EXPECT_EQ(video::real::WindowPostCloseByOwner(7), 2u);
    const u32 want[] = {1, 0, 0, 0, 0, 1};
    for (u32 i = 0; i < 6; ++i)
        EXPECT_EQ(video::g_wins[i].closes, want[i]);
    EXPECT_EQ(video::real::WindowPostCloseByOwner(0), 0u);
    EXPECT_EQ(video::g_wins[3].closes, 0u);
}

u32 g_gate_calls = 0;
bool Gate(core::ProcessKey, void*)
{
    ++g_gate_calls;
    return true;
}

// The program was still being loaded when its turn ended: it does not start.
void TestAStaleProgramIsNotPublished()
{
    const u64 turn = DesktopTurnNow();
    for (const u64 of : {turn, u64{0}})
    {
        core::Process* p = model::Make(of);
        EXPECT_TRUE(core::ProcessRunPublicationGateAtSchedulerPublication(p));
        std::free(p);
    }
    core::Process* p = model::Make(turn);
    p->publication_gate = &Gate;
    p->publication_gate_context = p;
    core::Process* boot = model::Make(0);
    boot->publication_gate = &Gate;
    NextTurn();
    EXPECT_FALSE(core::ProcessRunPublicationGateAtSchedulerPublication(p));
    EXPECT_EQ(g_gate_calls, 0u);
    EXPECT_TRUE(p->publication_gate == nullptr && p->publication_gate_context == nullptr);
    EXPECT_TRUE(core::ProcessRunPublicationGateAtSchedulerPublication(boot));
    EXPECT_EQ(g_gate_calls, 1u);
    std::free(p);
    std::free(boot);
}

void TestTurnNumbers()
{
    const u64 now = DesktopTurnNow();
    EXPECT_FALSE(core::DesktopTurnEnd(0));
    EXPECT_FALSE(core::DesktopTurnEnd(now - 1));
    EXPECT_FALSE(core::DesktopTurnEnd(now + 1));
    EXPECT_EQ(DesktopTurnNow(), now);
    core::Process* p = model::Make(0);
    u64 turn = now;
    EXPECT_TRUE(core::DesktopTurnPrepareChild(p, &turn));
    EXPECT_EQ(p->desktop_turn, now);
    turn = 0; // a launcher that names no turn leaves the inherited one
    EXPECT_TRUE(core::DesktopTurnPrepareChild(p, &turn));
    EXPECT_EQ(p->desktop_turn, now);
    EXPECT_FALSE(core::DesktopTurnPrepareChild(nullptr, &turn));
    EXPECT_FALSE(core::DesktopTurnPrepareChild(p, nullptr));
    std::free(p);
}

// Programs start on two CPUs while turns end on a third: whatever got through
// before the turn ended is closed by the next round, nothing gets in later.
void TestStartsDuringASwitch()
{
    Reset();
    std::atomic<bool> done{false};
    std::atomic<u32> started{0};
    std::atomic<u64> next_pid{100000};
    const auto launcher = [&]
    {
        while (!done.load() || started.load() == 0)
        {
            core::Process* p = model::Make(DesktopTurnNow(), next_pid.fetch_add(1));
            std::this_thread::yield();
            std::lock_guard<std::mutex> hold(model::g_sched); // PublishCreatedTask
            if (core::ProcessRunPublicationGateAtSchedulerPublication(p))
            {
                model::g_live.push_back({p, 1, false, false});
                started.fetch_add(1);
            }
            else
                std::free(p);
        }
    };
    std::thread a(launcher);
    std::thread b(launcher);
    for (u32 round = 1; round <= 60; ++round)
    {
        std::this_thread::yield();
        NextTurn();
        const u64 turn = DesktopTurnNow();
        const u64 at = round * 100 * kSecond;
        (void)DesktopTurnPass(at);
        (void)DesktopTurnPass(at + 5 * kSecond);
        std::lock_guard<std::mutex> hold(model::g_sched);
        for (const model::Entry& e : model::g_live)
            EXPECT_TRUE(e.process->desktop_turn == turn || e.killed);
        std::erase_if(model::g_live,
                      [](const model::Entry& e)
                      {
                          if (e.killed)
                              std::free(e.process);
                          return e.killed;
                      });
    }
    done.store(true);
    a.join();
    b.join();
    EXPECT_TRUE(started.load() > 0u);
    EXPECT_EQ(model::g_refs.load(), 0);
    Reset();
}
} // namespace

int main()
{
    core::DesktopTurnWorkerStart();
    EXPECT_EQ(model::g_workers, 1u);
    EXPECT_TRUE(model::g_hook != nullptr);
    if (model::g_hook != nullptr)
        model::g_hook();
    EXPECT_EQ(model::g_wakes, 1u);
    EXPECT_FALSE(DesktopTurnPass(kSecond)); // nothing has begun
    EXPECT_FALSE(core::DesktopTurnEnd(0));
    EXPECT_EQ(DesktopTurnNow(), 0u);
    core::DesktopTurnOpen();
    TestCloseThenKill();
    TestAProgramThatClosesIsNotKilled();
    TestAStuckProgram();
    TestASecondSwitchHasItsOwnGrace();
    TestManyPrograms();
    TestCloseGoesToTheProgramsOwnTopLevelWindows();
    TestAStaleProgramIsNotPublished();
    TestTurnNumbers();
    TestStartsDuringASwitch();
    return duetos_host_test::finish_main("desktop_turn");
}

#else // the tree before OD-30 has nothing that ends a program at a user switch

int main()
{
    const bool programs_of_the_user_before_are_ended = false;
    EXPECT_TRUE(programs_of_the_user_before_are_ended);
    return duetos_host_test::finish_main("desktop_turn");
}

#endif
