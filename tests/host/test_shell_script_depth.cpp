/*
 * Hosted test for script block nesting (kernel/shell/shell_script.cpp,
 * compiled whole). Every open `if` / `while` / `for` recurses the
 * interpreter, so a script could run the 128 KiB kernel task stack out. At
 * most kMaxScriptBlockDepth blocks may be open in one chain, `source`d
 * scripts included; a script that needs more runs none of its lines.
 */

#include "host_test_helper.h"

#include "drivers/video/console.h"
#include "log/klog.h"
#include "shell/shell.h"
#include "shell/shell_depth.h"
#include "sched/sched.h"
#include "shell/shell_internal.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace duetos;

namespace
{
std::string g_console;
std::vector<std::string> g_ran;
i32 g_exit = 0;
std::vector<std::string> g_inner; // what `source inner` runs
u32 g_blocks = 0;                 // the chain's open script blocks
bool g_session_gone = false;      // what the drsh stop hook answers
u32 g_sleeps = 0;

bool SessionGone(void*)
{
    return g_session_gone;
}

void Execute(const std::vector<std::string>& script)
{
    static char lines[4][128][core::shell::internal::kScriptLineMax];
    static u32 level = 0;
    if (level >= 4 || script.size() > 128)
    {
        EXPECT_TRUE(false);
        return;
    }
    char(*buf)[core::shell::internal::kScriptLineMax] = lines[level];
    for (std::size_t i = 0; i < script.size(); ++i)
        std::snprintf(buf[i], sizeof(buf[i]), "%s", script[i].c_str());
    ++level;
    core::shell::internal::ScriptExecute(buf, static_cast<u32>(script.size()), g_blocks);
    --level;
}
} // namespace

namespace duetos::core
{
extern bool g_interrupt; // defined below with the Ctrl+C fakes
}

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    // A wait that does not end is broken off so the test can report it.
    if (++g_sleeps >= 1000u)
        duetos::core::g_interrupt = true;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{
void ConsoleWriteChar(char c)
{
    g_console.push_back(c);
}
void ConsoleWrite(const char* text)
{
    g_console += text;
}
void ConsoleWriteln(const char* text)
{
    g_console += text;
    g_console += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
// The local console's Ctrl+C state shell_interrupt.cpp reads: no reader task.
struct Reader
{
    bool stopped;
    bool in_line;
    bool (*poll)();
};
Reader* ReaderOfThisTask()
{
    return nullptr;
}
bool g_interrupt = false;
void ShellInterruptTaken() {}
#include "ssd_interrupt_requested.inc"
namespace shell::internal
{
using drivers::video::ConsoleWriteln;
#include "ssd_cmd_pause.inc"
void ShellSetExit(i32 code)
{
    g_exit = code;
}
i32 ShellLastExit()
{
    return g_exit;
}
bool EnvSet(const char*, const char*)
{
    return true;
}
void ShellWriteMaskedLine(const char*) {}
void Dispatch(char* line)
{
    g_ran.emplace_back(line);
    g_exit = std::strcmp(line, "false") == 0 ? 1 : 0;
    if (std::strcmp(line, "drop-session") == 0)
        g_session_gone = true;
    if (std::strcmp(line, "pause") == 0)
        CmdPause();
    if (std::strcmp(line, "source inner") == 0)
        Execute(g_inner);
}
u64 ShellChainKey()
{
    return 1;
}
} // namespace shell::internal
} // namespace duetos::core

namespace
{
namespace sh = core::shell::internal;

// `depth` blocks around `body`; kinds cycle for / if / while.
std::vector<std::string> Nested(u32 depth, const std::string& body, bool mixed = true)
{
    std::vector<std::string> open = {"echo first"};
    std::vector<std::string> close;
    for (u32 i = 0; i < depth; ++i)
    {
        const u32 kind = mixed ? i % 3u : 0u;
        open.push_back(kind == 0 ? "for v in x ; do" : (kind == 1 ? "if true ; then" : "while false ; do"));
        close.insert(close.begin(), kind == 1 ? "fi" : "done");
    }
    open.push_back(body);
    open.insert(open.end(), close.begin(), close.end());
    return open;
}

u32 Count(const std::string& line)
{
    u32 n = 0;
    for (const std::string& r : g_ran)
        n += r == line ? 1u : 0u;
    return n;
}

void Run(const std::vector<std::string>& script)
{
    g_console.clear();
    g_ran.clear();
    g_exit = 0;
    Execute(script);
    EXPECT_EQ(g_blocks, 0u);
}

void TestDepthLimit()
{
    static_assert(sh::kMaxScriptBlockDepth == 16u);
    Run(Nested(16, "echo deepest", /*mixed=*/false));
    EXPECT_EQ(Count("echo deepest"), 1u);
    EXPECT_EQ(g_exit, 0);
    for (const bool mixed : {false, true})
    {
        Run(Nested(17, "echo deepest", mixed));
        EXPECT_TRUE(g_ran.empty()); // not even the line before the blocks
        EXPECT_EQ(g_exit, 2);
        EXPECT_TRUE(g_console == "SCRIPT: BLOCKS NEST DEEPER THAN 16, NOTHING RUN\n");
    }
    // Blocks side by side do not add up.
    std::vector<std::string> flat;
    for (int i = 0; i < 40; ++i)
    {
        flat.push_back("if true ; then");
        flat.push_back("echo flat");
        flat.push_back("fi");
    }
    Run(flat);
    EXPECT_EQ(Count("echo flat"), 40u);
}

// The blocks open around a `source` count against the script it runs.
void TestDepthCountsAcrossSource()
{
    g_inner = Nested(6, "echo inner", /*mixed=*/false);
    Run(Nested(10, "source inner", /*mixed=*/false));
    EXPECT_EQ(Count("echo inner"), 1u);
    g_inner = Nested(7, "echo inner", /*mixed=*/false);
    Run(Nested(10, "source inner", /*mixed=*/false));
    EXPECT_EQ(Count("echo inner"), 0u);
    EXPECT_EQ(Count("echo first"), 1u); // the outer script's only
    EXPECT_TRUE(g_console == "SCRIPT: BLOCKS NEST DEEPER THAN 16, NOTHING RUN\n");
}
// A drsh session that stops ends a `while true` script as a whole, and `pause`.
void TestStopHook()
{
    const sh::DispatchStopHook hook(&SessionGone, nullptr);
    g_session_gone = false;
    Run({"while true ; do", "echo body", "drop-session", "echo not-this", "done", "echo after"});
    EXPECT_EQ(Count("echo body"), 1u);
    EXPECT_EQ(Count("echo not-this"), 0u);
    EXPECT_EQ(Count("echo after"), 0u);
    EXPECT_EQ(Count("true"), 1u);

    g_sleeps = 0;
    g_session_gone = true;
    core::shell::internal::CmdPause();
    EXPECT_EQ(g_sleeps, 0u);
    g_session_gone = false;
}
} // namespace

int main()
{
    TestStopHook();
    TestDepthLimit();
    TestDepthCountsAcrossSource();
    return ::duetos_host_test::finish_main("shell_script_depth");
}
