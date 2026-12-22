// tests/host/test_shell_child_wait.cpp
//
// ShellDrainAndWaitChild and the two functions behind it, taken as is from
// kernel/shell/shell_dispatch.cpp, against a scripted child: a Ctrl+C ends a
// child that prints nothing (a package tool in the middle of a long copy),
// output arrives in order, and the pipe reference is dropped once.

#include "host_test_helper.h"

#include "drivers/video/console.h"
#include "ipc/pipe_pool.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"

#include <algorithm>
#include <cstring>
#include <string>

namespace
{

using namespace duetos;

constexpr u32 kPipe = 5;
constexpr u64 kPid = 77;

alignas(16) unsigned char g_child_storage[64];
duetos::core::Process* const g_child = reinterpret_cast<duetos::core::Process*>(g_child_storage);

// The child prints `output` at tick `prints_at` and exits with `exit_code` at
// tick `exits_at`, unless it is killed first. Only sleeping moves the clock.
struct World
{
    u64 tick = 0;
    u64 prints_at = 0;
    u64 exits_at = 0;
    u32 exit_code = 0;
    std::string output;
    u64 interrupt_at = ~0ULL;

    size_t read_pos = 0;
    bool interrupt_taken = false;
    bool killed = false;
    int read_releases = 0;
    std::string console;

    bool Exited() const { return killed || tick >= exits_at; }
} g_world;

i64 ReadPipe(u8* dst, u64 len, bool may_wait)
{
    if (may_wait && !g_world.Exited() &&
        (g_world.tick < g_world.prints_at || g_world.read_pos == g_world.output.size()))
    {
        // A blocking read sleeps until the child prints or exits, and a
        // Ctrl+C does not wake it.
        const bool more = g_world.read_pos < g_world.output.size();
        g_world.tick = more ? g_world.prints_at : g_world.exits_at;
    }
    if (g_world.tick >= g_world.prints_at && g_world.read_pos < g_world.output.size())
    {
        const size_t n = std::min<size_t>(len, g_world.output.size() - g_world.read_pos);
        std::memcpy(dst, g_world.output.data() + g_world.read_pos, n);
        g_world.read_pos += n;
        return static_cast<i64>(n);
    }
    return g_world.Exited() ? 0 : duetos::ipc::kPipeErrWouldBlock;
}

} // namespace

namespace duetos::drivers::video
{
void ConsoleWriteChar(char c)
{
    g_world.console += c;
}
void ConsoleWriteln(const char* s)
{
    g_world.console += s;
    g_world.console += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::ipc
{
i64 PipeReadKernel(u32 idx, u8* dst, u64 len)
{
    EXPECT_EQ(idx, kPipe);
    return ReadPipe(dst, len, /*may_wait=*/true);
}
i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len)
{
    EXPECT_EQ(idx, kPipe);
    return ReadPipe(dst, len, /*may_wait=*/false);
}
void PipeReleaseRead(u32 idx)
{
    EXPECT_EQ(idx, kPipe);
    ++g_world.read_releases;
}
} // namespace duetos::ipc

namespace duetos::sched
{
void SchedSleepTicks(u64 ticks)
{
    g_world.tick += ticks;
}
bool SchedProcessAlive(u64 pid)
{
    EXPECT_EQ(pid, kPid);
    return !g_world.Exited();
}
u64 SchedKillByProcess(core::Process* target, u32 exit_code)
{
    EXPECT_TRUE(target == g_child);
    if (!g_world.Exited())
    {
        g_world.killed = true;
        g_world.exit_code = exit_code;
    }
    return 1;
}
} // namespace duetos::sched

namespace duetos::core
{
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return g_world.Exited() ? ProcessLifecycleState::Exited : ProcessLifecycleState::Published;
}
u32 ProcessWin32ExitCodeSnapshot(const Process*)
{
    return g_world.exit_code;
}
void ProcessRelease(Process*) {}
bool ShellInterruptRequested()
{
    if (g_world.interrupt_taken || g_world.tick < g_world.interrupt_at)
        return false;
    g_world.interrupt_taken = true;
    return true;
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;
#include "shell_drain_pipe.inc"
#include "shell_wait_children.inc"
#include "shell_drain_and_wait.inc"
} // namespace duetos::core::shell::internal

namespace
{

i32 Run()
{
    duetos::core::ScopedProcessRef child(g_child);
    const i32 rc = duetos::core::shell::internal::ShellDrainAndWaitChild(kPipe, child, kPid);
    EXPECT_EQ(g_world.read_releases, 1);
    return rc;
}

void TestInterruptEndsASilentChild()
{
    g_world = World{};
    g_world.exits_at = 40000; // copies for 400 s without a word
    g_world.interrupt_at = 100;
    EXPECT_EQ(Run(), 130);
    EXPECT_TRUE(g_world.killed);
    EXPECT_TRUE(g_world.tick <= 110u); // within a tenth of a second, not at the end of the copy
    EXPECT_EQ(g_world.console, std::string("^C\n"));
}

void TestOutputAndExitCode()
{
    g_world = World{};
    g_world.output = std::string(3000, 'x') + "end\n"; // more than one read
    g_world.prints_at = 50;
    g_world.exits_at = 90;
    g_world.exit_code = 7;
    EXPECT_EQ(Run(), 7);
    EXPECT_FALSE(g_world.killed);
    EXPECT_EQ(g_world.console, g_world.output);
}

} // namespace

int main()
{
    TestInterruptEndsASilentChild();
    TestOutputAndExitCode();
    return duetos_host_test::finish_main("shell_child_wait");
}
