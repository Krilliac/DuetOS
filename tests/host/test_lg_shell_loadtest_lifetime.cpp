// Fleet 2026-12-19, lane LG-shell-commands (E-B4, E-U6).
//
// Includes kernel/shell/shell_loadtest.cpp verbatim. The scheduler fake
// runs every SchedCreate'd worker on a real std::thread, optionally held
// at a gate before its entry runs (a worker the scheduler has not run
// yet); SchedExit unwinds the thread. arch/x86_64/cpu.h is shadowed by
// the host shim (cli/sti are privileged).
//
// E-B4: RunCpuLoad waited a bounded budget for workers to stop, then
// freed the worker table even if a worker was still running; that worker
// then read its stop flag / cleared its active bit in freed memory. The
// fake KFree flags any free that happens while another worker thread is
// still running.
// E-U6: the boot stress driver and `loadtest cpu|mix` share RunCpuLoad
// and one global worker table. A second run started while the first was
// in its window replaced the table under the first run's workers. A
// second concurrent run must now be refused without spawning.

#include "host_test_helper.h"

#include "shell/shell_loadtest.cpp"

#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <mutex>
#include <thread>

namespace
{
struct WorkerExit
{
};

std::mutex g_mu;
std::condition_variable g_cv;
std::deque<std::thread> g_threads; // deque: references survive push_back
bool g_gate_mode = false;
duetos::u32 g_gate_open_upto = 0; // workers with index < this may start
std::atomic<duetos::u32> g_creates{0};
std::atomic<int> g_live_workers{0};
thread_local bool t_is_worker = false;

std::atomic<int> g_allocs{0};
std::atomic<int> g_frees{0};
std::atomic<int> g_free_violations{0};
bool g_check_frees = false;

std::atomic<duetos::u64> g_now{0};
bool g_pause_armed = false;
std::thread::id g_pause_thread{};
bool g_paused = false;
bool g_pause_release = false;

std::atomic<duetos::i32> g_exit{0};
} // namespace

// ---------------------------------------------------------------
// Fakes for everything shell_loadtest.cpp links against.
// ---------------------------------------------------------------
namespace duetos::drivers::video
{
void ConsoleWrite(const char*) {}
void ConsoleWriteln(const char*) {}
void ConsoleWriteChar(char) {}
} // namespace duetos::drivers::video

namespace duetos::arch
{
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool ShellInterruptRequested()
{
    return false;
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
void ShellSetExit(i32 code)
{
    g_exit.store(code);
}
bool RequireAdmin(const char*)
{
    return true;
}
void WriteU64Dec(u64) {}
void WriteU64Hex(u64, u32) {}
void WriteI64Dec(i64) {}
} // namespace duetos::core::shell::internal

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    g_allocs.fetch_add(1);
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* p)
{
    if (p == nullptr)
        return;
    // Every block this TU frees in cpu mode is worker bookkeeping, so a
    // free while another worker thread can still run is the B4 bug.
    const int others = g_live_workers.load() - (t_is_worker ? 1 : 0);
    if (g_check_frees && others > 0)
        g_free_violations.fetch_add(1);
    g_frees.fetch_add(1);
    std::free(p);
}
KernelHeapStats KernelHeapStatsRead()
{
    return KernelHeapStats{};
}
u64 FreeFramesCount()
{
    return 0;
}
} // namespace duetos::mm

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char*, TaskPriority)
{
    const u32 idx = g_creates.fetch_add(1);
    g_live_workers.fetch_add(1);
    std::lock_guard<std::mutex> lk(g_mu);
    g_threads.emplace_back(
        [entry, arg, idx]
        {
            t_is_worker = true;
            {
                std::unique_lock<std::mutex> wait_lk(g_mu);
                g_cv.wait(wait_lk, [idx] { return !g_gate_mode || idx < g_gate_open_upto; });
            }
            try
            {
                entry(arg);
            }
            catch (const WorkerExit&)
            {
            }
            g_live_workers.fetch_sub(1);
        });
    return TaskCreateResult{true, 1000 + idx};
}
[[noreturn]] void SchedExit()
{
    throw WorkerExit{};
}
void SchedSleepTicks(u64 ticks)
{
    g_now.fetch_add(ticks);
    {
        std::unique_lock<std::mutex> lk(g_mu);
        if (g_pause_armed && std::this_thread::get_id() == g_pause_thread)
        {
            g_pause_armed = false;
            g_paused = true;
            g_cv.notify_all();
            g_cv.wait(lk, [] { return g_pause_release; });
        }
    }
    std::this_thread::yield();
}
u64 SchedNowTicks()
{
    return g_now.load();
}
SchedStats SchedStatsRead()
{
    return SchedStats{};
}
void SchedYield() {}
} // namespace duetos::sched

namespace
{
namespace sh = duetos::core::shell::internal;
using duetos::u32;

void ResetModel(bool gate_mode)
{
    std::lock_guard<std::mutex> lk(g_mu);
    g_gate_mode = gate_mode;
    g_gate_open_upto = 0;
    g_creates.store(0);
    g_allocs.store(0);
    g_frees.store(0);
    g_free_violations.store(0);
    g_pause_armed = false;
    g_paused = false;
    g_pause_release = false;
}

void OpenGateAndJoin(u32 idx)
{
    std::thread* th = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        if (g_gate_open_upto < idx + 1)
            g_gate_open_upto = idx + 1;
        th = &g_threads[idx];
        g_cv.notify_all();
    }
    th->join();
}

void JoinAllWorkers()
{
    const u32 n = g_creates.load();
    for (u32 i = 0; i < n; ++i)
        OpenGateAndJoin(i);
    std::lock_guard<std::mutex> lk(g_mu);
    g_threads.clear();
}

// E-B4: both workers are still unscheduled when the owner's cleanup
// budget runs out. Nothing may be freed while they can still run; once
// they have run and exited, everything allocated is freed exactly once.
void TestWorkersOutliveCleanupBudget()
{
    ResetModel(true);
    g_check_frees = true;
    sh::StressDriverCpu(1, 2);
    EXPECT_EQ(g_creates.load(), 2u);
    EXPECT_EQ(g_free_violations.load(), 0);

    // Let them run one at a time; each sees the stop flag and exits.
    OpenGateAndJoin(0);
    EXPECT_EQ(g_free_violations.load(), 0);
    OpenGateAndJoin(1);
    EXPECT_EQ(g_free_violations.load(), 0);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_threads.clear();
    }
    EXPECT_EQ(g_live_workers.load(), 0);
    EXPECT_EQ(g_frees.load(), g_allocs.load());
    EXPECT_EQ(__atomic_load_n(&sh::g_active_workers, __ATOMIC_RELAXED), 0u);
    g_check_frees = false;
}

// E-U6: run A (the boot stress driver) is inside its window when run B
// (`loadtest cpu`) starts. B must be refused without spawning, and A's
// workers must still be served by A's bookkeeping.
void TestConcurrentRunRefused()
{
    ResetModel(true);
    g_check_frees = true;
    std::thread owner_a(
        []
        {
            {
                std::lock_guard<std::mutex> lk(g_mu);
                g_pause_thread = std::this_thread::get_id();
                g_pause_armed = true;
            }
            sh::StressDriverCpu(1, 2);
        });
    {
        std::unique_lock<std::mutex> lk(g_mu);
        g_cv.wait(lk, [] { return g_paused; });
    }
    EXPECT_EQ(g_creates.load(), 2u);

    g_exit.store(0);
    char a0[] = "loadtest";
    char a1[] = "cpu";
    char a2[] = "1";
    char a3[] = "2";
    char* argv[] = {a0, a1, a2, a3};
    sh::CmdLoadTest(4, argv);
    EXPECT_EQ(g_creates.load(), 2u);
    EXPECT_EQ(g_exit.load(), 1);
    EXPECT_EQ(g_free_violations.load(), 0);

    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_pause_release = true;
        g_cv.notify_all();
    }
    owner_a.join();
    JoinAllWorkers();
    EXPECT_EQ(g_free_violations.load(), 0);
    EXPECT_EQ(g_live_workers.load(), 0);
    EXPECT_EQ(g_frees.load(), g_allocs.load());
    EXPECT_EQ(__atomic_load_n(&sh::g_active_workers, __ATOMIC_RELAXED), 0u);
    g_check_frees = false;
}

// A normal run (workers scheduled at once) after the above: the driver
// is free again, the workers spin until stopped, nothing leaks.
void TestNormalRunAfterwards()
{
    ResetModel(false);
    g_exit.store(0);
    sh::StressDriverCpu(1, 3);
    EXPECT_EQ(g_creates.load(), 3u);
    EXPECT_EQ(g_exit.load(), 0);
    JoinAllWorkers();
    EXPECT_EQ(g_live_workers.load(), 0);
    EXPECT_EQ(g_frees.load(), g_allocs.load());
    EXPECT_EQ(__atomic_load_n(&sh::g_active_workers, __ATOMIC_RELAXED), 0u);
}
} // namespace

int main()
{
    TestWorkersOutliveCleanupBudget();
    TestConcurrentRunRefused();
    TestNormalRunAfterwards();
    return duetos_host_test::finish_main("lg_shell_loadtest_lifetime");
}
