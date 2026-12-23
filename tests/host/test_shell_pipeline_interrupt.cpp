// SPDX-License-Identifier: MIT
//
// Lane n-rv-cat: Ctrl+C ends the whole line, so also the rest of a pipe. The
// command to the right of the bar must not run on what the stopped command to
// its left had printed so far, "^C" goes to the screen and not into the pipe,
// and `$?` is 130.
//
// Real kernel code under test: the builtin pipe stage (shell_pipe.cpp), the
// pipeline with external programs (ExecuteMultiAbiPipeline and what it calls,
// verbatim from shell_dispatch.cpp), shell_interrupt.cpp and the console
// capture. Doubles: the commands, the kernel pipes, the child processes.

#include "host_test_helper.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "drivers/video/console_capture.h"
#include "fs/tmpfs.h"
#include "ipc/pipe_pool.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "shell/shell_interrupt.h"
#include "shell/shell_pipe.h"
#include "shell/shell_tokenize.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;

namespace
{
std::string g_screen;                     // what reached the console uncaptured
std::vector<std::string> g_ran;           // the lines the command runner got
std::map<std::string, std::string> g_tmp; // private tmpfs files
int g_published = 0;
std::size_t g_last_published = 0;
bool g_key = false;                        // a Ctrl+C waits at the keyboard
std::map<std::string, std::string> g_logs; // public tmpfs files (`script`)
int g_endless_reads = 0;                   // reads of the `endless` program's pipe
bool g_overran = false;                    // the reader never stopped by itself

struct Pipe
{
    int read_refs = 1;
    int write_refs = 1;
    std::string data;
    bool endless = false; // `linuxexec endless` refills it for ever
};
std::vector<Pipe> g_pipes;

struct Child
{
    std::string line;
    bool alive = true;
    u32 exit_code = 0;
};
std::vector<Child> g_children;
alignas(16) unsigned char g_child_storage[8][16];

core::Process* ProcessOf(std::size_t i)
{
    return reinterpret_cast<core::Process*>(g_child_storage[i]);
}
Child& ChildOf(const core::Process* p)
{
    for (std::size_t i = 0; i < g_children.size(); ++i)
    {
        if (ProcessOf(i) == p)
            return g_children[i];
    }
    std::abort();
}
} // namespace

namespace duetos::drivers::video
{
namespace capture
{
u64 CaptureTaskKey()
{
    return 1;
}
bool CaptureTaskAlive(u64)
{
    return true;
}
} // namespace capture
bool ConsoleBeginCapture(char* buf, u32 cap, u32* len_out)
{
    return capture::Begin(buf, cap, len_out);
}
void ConsoleEndCapture()
{
    capture::End();
}
void ConsoleWriteChar(char c)
{
    if (!capture::CaptureChar(c))
        g_screen += c;
}
void ConsoleWrite(const char* s)
{
    for (; *s != '\0'; ++s)
        ConsoleWriteChar(*s);
}
void ConsoleWriteln(const char* s)
{
    ConsoleWrite(s);
    ConsoleWriteChar('\n');
}
} // namespace duetos::drivers::video

namespace duetos::fs
{
bool TmpFsWritePrivate(const char* name, const char* bytes, u32 len)
{
    ++g_published;
    g_last_published = len;
    g_tmp[name] = std::string(bytes, len);
    return true;
}
bool TmpFsWrite(const char* name, const char* bytes, u32 len)
{
    g_logs[name] = std::string(bytes, len < kTmpFsContentMax ? len : kTmpFsContentMax);
    return true;
}
bool TmpFsUnlink(const char* name)
{
    return g_tmp.erase(name) != 0;
}
} // namespace duetos::fs

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::ipc
{
i32 PipeAlloc()
{
    g_pipes.emplace_back();
    return static_cast<i32>(g_pipes.size() - 1);
}
i64 PipeReadKernelTimeout(u32 idx, u8* dst, u64 len, u64)
{
    Pipe& p = g_pipes.at(idx);
    if (p.endless)
    {
        // Far past any limit: the reader is not going to stop by itself.
        if (++g_endless_reads > 5000)
        {
            g_overran = true;
            for (Child& c : g_children)
                c.alive = false;
            return 0;
        }
        std::memset(dst, 'y', static_cast<std::size_t>(len));
        return static_cast<i64>(len);
    }
    if (p.data.empty())
        return p.write_refs == 0 ? 0 : kPipeErrWouldBlock;
    const u64 n = len < p.data.size() ? len : p.data.size();
    std::memcpy(dst, p.data.data(), static_cast<std::size_t>(n));
    p.data.erase(0, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    g_pipes.at(idx).data.append(reinterpret_cast<const char*>(src), static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
void PipeReleaseRead(u32 idx)
{
    --g_pipes.at(idx).read_refs;
}
void PipeReleaseWrite(u32 idx)
{
    --g_pipes.at(idx).write_refs;
}
} // namespace duetos::ipc

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 11;
}
void SchedSleepTicks(u64) {}
bool SchedProcessAlive(u64 pid)
{
    return g_children.at(static_cast<std::size_t>(pid - 100)).alive;
}
u64 SchedKillByProcess(core::Process* target, u32 exit_code)
{
    Child& c = ChildOf(target);
    if (c.alive)
    {
        c.alive = false;
        c.exit_code = exit_code;
    }
    return 1;
}
} // namespace duetos::sched

namespace duetos::core
{
ProcessLifecycleState ProcessLifecycleLoad(const Process* p)
{
    return ChildOf(p).alive ? ProcessLifecycleState::Published : ProcessLifecycleState::Exited;
}
u32 ProcessWin32ExitCodeSnapshot(const Process* p)
{
    return ChildOf(p).exit_code;
}
void ProcessRelease(Process*) {}

namespace shell::internal
{
constinit bool g_interrupt = false;
i32 g_exit = 0;
i32 ShellLastExit()
{
    return g_exit;
}
void ShellSetExit(i32 code)
{
    g_exit = code;
}
EnvSlot* EnvFind(const char*)
{
    return nullptr;
}
AliasSlot* AliasFind(const char*)
{
    return nullptr;
}
bool RequireAdmin(const char*)
{
    return true;
}
// `linuxexec quick` prints and exits; `linuxexec stays` prints, closes its
// output and goes on.
bool ShellSpawnExternalStage(ShellExternalKind, u32 argc, char** argv, const SpawnStdioPipeConfig& stdio, u64* out_pid,
                             Process** out_retained_proc)
{
    EXPECT_TRUE(argc >= 2u);
    const std::string name = argv[1];
    if (stdio.streams[1].end == StdioPipeEnd::Write)
    {
        g_pipes.at(stdio.streams[1].pipe_idx).data += name == "flood" ? std::string(3000, 'z') : name + " output\n";
        g_pipes.at(stdio.streams[1].pipe_idx).endless = name == "endless";
    }
    g_children.push_back(Child{name, name == "stays" || name == "endless", 0});
    *out_pid = 100 + g_children.size() - 1;
    *out_retained_proc = ProcessOf(g_children.size() - 1);
    return true;
}
void Dispatch(char* line);
const char* TmpLeaf(const char* path)
{
    return std::strncmp(path, "/tmp/", 5) == 0 ? path + 5 : nullptr;
}
bool JoinArgsOrRefuse(const char*, u32 argc, char** argv, u32 first, char* out, u32 cap)
{
    std::string joined;
    for (u32 a = first; a < argc; ++a)
        joined += (a > first ? std::string(" ") : std::string()) + argv[a];
    if (joined.size() + 1 > cap)
        return false;
    std::memcpy(out, joined.c_str(), joined.size() + 1);
    return true;
}
void WriteU64Dec(u64 v)
{
    drivers::video::ConsoleWrite(std::to_string(v).c_str());
}

namespace
{
using drivers::video::ConsoleWrite;
using drivers::video::ConsoleWriteChar;
using drivers::video::ConsoleWriteln;
#include "spi_scratch.inc"
#include "spi_tokenize.inc"
#include "spi_expand_alias.inc"
#include "spi_format_exit.inc"
#include "spi_split.inc"
#include "spi_kill_children.inc"
#include "spi_drain.inc"
#include "spi_wait.inc"
#include "spi_execute.inc"
} // namespace

#include "spi_cmd_script.inc"

// The command runner: splits at the first bar like the real Dispatch.
// `loop` prints until Ctrl+C the way `seq` does, `cat` the way of the commands
// that use ShellStopRequested, `quiet` never looks. `pause` takes the press.
void Dispatch(char* line)
{
    if (const i32 bar = ShellFindUnquoted(line, '|'); bar >= 0)
    {
        std::string left(line, static_cast<std::size_t>(bar));
        const std::string right = line + bar + 2;
        while (!left.empty() && left.back() == ' ')
            left.pop_back();
        EXPECT_TRUE(RunBuiltinPipeStage(left.data(), right.c_str(), 0, &Dispatch) != PipeStageResult::CaptureBusy);
        return;
    }
    ShellSetExit(0);
    g_ran.emplace_back(line);
    if (ShellFirstWordIs(line, "big")) // "big N": prints N bytes
    {
        for (int n = std::atoi(line + 4); n > 0; --n)
            ConsoleWriteChar('b');
        return;
    }
    if (ShellFirstWordIs(line, "loop") || ShellFirstWordIs(line, "cat"))
    {
        g_key = true;
        for (int i = 0; i < 1000; ++i) // more than the capture holds
            ConsoleWrite("data ");
        if (ShellFirstWordIs(line, "cat"))
        {
            EXPECT_TRUE(ShellStopRequested());
            return;
        }
        EXPECT_TRUE(ShellInterruptRequested());
        ConsoleWriteln("^C");
        return;
    }
    if (ShellFirstWordIs(line, "quiet"))
    {
        g_key = true;
        ConsoleWrite("half");
        return;
    }
    if (ShellFirstWordIs(line, "pause"))
    {
        g_key = true;
        EXPECT_TRUE(ShellInterruptRequested());
        ShellInterruptTaken();
    }
    ConsoleWrite("ok\n");
}
} // namespace shell::internal
} // namespace duetos::core

namespace
{
using namespace duetos::core::shell::internal;

bool TakeKey()
{
    const bool key = g_key;
    g_key = false;
    return key;
}

void Reset()
{
    g_screen.clear();
    g_ran.clear();
    g_tmp.clear();
    g_pipes.clear();
    g_children.clear();
    g_published = 0;
    g_key = false;
    g_exit = 0;
}

// One submitted line on the reader task.
void Submit(std::string line, bool external)
{
    std::printf("  %s\n", line.c_str());
    Reset();
    core::ShellInterruptLineBegin();
    if (external)
        ExecuteMultiAbiPipeline(line.c_str(), 0);
    else
        Dispatch(line.data());
    core::ShellInterruptLineEnd();
    EXPECT_TRUE(g_tmp.empty());
    EXPECT_EQ(drivers::video::capture::ActiveCaptures(), 0u);
    for (const Pipe& p : g_pipes)
    {
        EXPECT_EQ(p.read_refs, 0);
        EXPECT_EQ(p.write_refs, 0);
    }
    for (const Child& c : g_children)
        EXPECT_FALSE(c.alive);
}

void ExpectStopped(std::size_t commands_run)
{
    EXPECT_EQ(g_ran.size(), commands_run);
    EXPECT_TRUE(g_screen == "^C\n");
    EXPECT_EQ(g_exit, 130);
}

void TestBuiltinPipe()
{
    for (const char* stopped : {"loop", "cat F", "quiet"})
    {
        Submit(std::string(stopped) + " | echo STILL", false);
        ExpectStopped(1);
        EXPECT_EQ(g_published, 0);
        Submit(std::string(stopped) + " | wc | echo STILL", false);
        ExpectStopped(1);
        Submit(std::string("print | ") + stopped + " | echo STILL", false);
        ExpectStopped(2);
        EXPECT_EQ(g_published, 1);
    }
    Submit("print | wc | echo RUN", false);
    EXPECT_EQ(g_ran.size(), 3u);
    EXPECT_TRUE(g_ran.back() == "echo RUN /tmp/__pipe00__");
    EXPECT_EQ(g_exit, 0);
    Submit("pause | echo RUN", false); // this press only ends the pause
    EXPECT_EQ(g_ran.size(), 2u);
    EXPECT_EQ(g_exit, 0);
}

void TestExternalPipe()
{
    for (const char* stopped : {"loop", "cat F", "quiet"})
    {
        Submit(std::string(stopped) + " | linuxexec quick", true);
        ExpectStopped(1);
        EXPECT_TRUE(g_children.empty());
        Submit(std::string(stopped) + " | wc | linuxexec quick", true);
        ExpectStopped(1);
        EXPECT_TRUE(g_children.empty());
        // The program to the left still runs or has ended: no other one starts.
        for (const char* first : {"linuxexec stays | ", "linuxexec quick | "})
        {
            Submit(std::string(first) + stopped + " | linuxexec quick", true);
            ExpectStopped(1);
            EXPECT_EQ(g_children.size(), 1u);
        }
    }
    Submit("linuxexec quick | wc | linuxexec quick", true);
    EXPECT_EQ(g_children.size(), 2u);
    EXPECT_TRUE(g_screen == "quick output\n");
    EXPECT_EQ(g_exit, 0);
}
// A builtin after a program gets all of its output (not the first 512 bytes);
// output that the 4096-byte kernel pipe to a program cannot carry is refused.
void TestProgramPipeNeverCuts()
{
    Submit("linuxexec flood | sink", true);
    EXPECT_EQ(g_published, 1);
    EXPECT_EQ(g_last_published, std::size_t{3000});

    Submit("big 4096 | linuxexec quick", true);
    EXPECT_EQ(g_children.size(), std::size_t{1});
    EXPECT_EQ(g_pipes.at(0).data.size(), std::size_t{4096});

    Submit("big 4097 | linuxexec quick", true);
    EXPECT_EQ(g_children.size(), std::size_t{0});
    EXPECT_TRUE(g_screen.find("SHELL: PIPE OUTPUT TOO LARGE (MAX 4096 BYTES)") != std::string::npos);
    EXPECT_EQ(g_exit, 1);
}

// A program that never ends on the left of a builtin: the builtin's buffer
// fills, the program is ended and the right side does not run.
void TestEndlessProgramIsEnded()
{
    g_endless_reads = 0;
    g_overran = false;
    Submit("linuxexec endless | sink", true);
    EXPECT_FALSE(g_overran);
    EXPECT_EQ(g_published, 0);
    EXPECT_EQ(g_exit, 1);
    EXPECT_TRUE(g_screen == "SHELL: PIPE OUTPUT TOO LARGE (MAX 262144 BYTES), RIGHT SIDE NOT RUN\n");
}

// `script` stores what a command printed in full, or nothing.
void TestScriptLogNeverCuts()
{
    char cmd[] = "script";
    char log[] = "/tmp/log";
    char big[] = "big";
    for (const int n : {512, 513, 4000})
    {
        std::printf("  script /tmp/log big %d\n", n);
        Reset();
        g_logs.clear();
        std::string count = std::to_string(n);
        char* argv[] = {cmd, log, big, count.data()};
        CmdScript(4, argv);
        EXPECT_EQ(drivers::video::capture::ActiveCaptures(), 0u);
        if (n <= 512)
        {
            EXPECT_EQ(g_logs["log"].size(), std::size_t{512});
            EXPECT_EQ(g_exit, 0);
        }
        else
        {
            EXPECT_TRUE(g_logs.empty());
            EXPECT_TRUE(g_screen == "SCRIPT: COMMAND RAN, OUTPUT TOO LARGE (MAX 512 BYTES), LOG NOT WRITTEN\n");
            EXPECT_EQ(g_exit, 1);
        }
    }
}
} // namespace

// Ctrl+C asks the chain's stop hook first (shell_depth.cpp): one task here.
namespace duetos::core::shell::internal
{
duetos::u64 ShellChainKey()
{
    return 1;
}
} // namespace duetos::core::shell::internal

int main()
{
    EXPECT_TRUE(core::ShellInterruptRegisterReader(&TakeKey));
    TestBuiltinPipe();
    TestExternalPipe();
    TestProgramPipeNeverCuts();
    TestEndlessProgramIsEnded();
    TestScriptLogNeverCuts();
    return ::duetos_host_test::finish_main("shell_pipeline_interrupt");
}
