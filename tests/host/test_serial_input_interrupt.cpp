// SPDX-License-Identifier: MIT
//
// Lane n-rv-cat: a shell command typed on COM1 runs on the serial-input task,
// which is also the only one that turns a received 0x03 into ShellInterrupt.
// ShellInterruptRequested has to look at the received bytes itself and keep
// the others for the pump.
//
// Real kernel code under test: kernel/core/serial_input.cpp, whole, and
// ShellInterrupt / ShellInterruptRequested. Doubles: the receive ring, the
// shell's line editor, the login gate and the sleep, which feeds the next step.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/serial_input.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/login.h"
#include "shell/shell.h"

#include <deque>
#include <string>

#include "shell/shell_interrupt.h"

using namespace duetos;

namespace
{
std::deque<u8> g_rx;       // received, not read yet
std::string g_line;        // the shell's edit buffer
std::string g_lines;       // lines that ran, one per row
std::string g_type_during; // bytes that arrive while the next command runs
bool g_login = false;
bool g_saw_interrupt = false; // the running command found Ctrl+C
u32 g_step = 0;

void Type(const std::string& bytes)
{
    for (const char c : bytes)
        g_rx.push_back(static_cast<u8>(c));
}
} // namespace

namespace duetos::arch
{
bool SerialRxStart(void (*)())
{
    return true;
}
bool SerialUartPresent()
{
    return true;
}
i32 SerialRxTake()
{
    if (g_rx.empty())
        return -1;
    const u8 byte = g_rx.front();
    g_rx.pop_front();
    return byte;
}
u64 SerialRxDropped()
{
    return 0;
}
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::drivers::video
{
void CompositorLock() {}
void CompositorUnlock() {}
void ConsoleEnableSerialMirror(bool) {}
void ConsoleWriteln(const char*) {}
} // namespace duetos::drivers::video

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool LoginIsActive()
{
    return g_login;
}
bool LoginFeedKeyFromSerial(u16)
{
    return true;
}
bool AuthTaskChannelBind(u64, AuthChannel)
{
    return true;
}
void AuthTaskChannelUnbind(u64) {}
void ShellSerialEditBegin() {}
void ShellSerialEditEnd() {}
void ShellFeedChar(char c)
{
    g_line += c;
}
void ShellBackspace() {}
void ShellTabComplete() {}
void ShellHistoryPrev() {}
void ShellHistoryNext() {}

namespace shell::internal
{
constinit bool g_interrupt = false;
void ShellSetExit(i32) {}
} // namespace shell::internal

// A command that prints for a while and checks for Ctrl+C.
void ShellSubmit()
{
    ShellInterruptLineBegin();
    g_lines += g_line;
    g_line.clear();
    const std::string arriving = g_type_during;
    g_type_during.clear();
    g_saw_interrupt = false;
    std::size_t next = 0;
    for (u32 i = 0; i < 100 + arriving.size() && !g_saw_interrupt; ++i)
    {
        if (next < arriving.size())
            g_rx.push_back(static_cast<u8>(arriving[next++]));
        g_saw_interrupt = ShellInterruptRequested();
    }
    while (next < arriving.size())
        g_rx.push_back(static_cast<u8>(arriving[next++]));
    g_lines += g_saw_interrupt ? " ^C\n" : "\n";
    ShellInterruptLineEnd();
}
} // namespace duetos::core

namespace duetos::sched
{
void SchedExemptCurrentFromHungTask() {}
u64 CurrentTaskId()
{
    return 21;
}
void SchedSleepTicks(u64) {}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char*, TaskPriority)
{
    entry(arg); // never returns: the last step below ends the test
    std::abort();
}

// The pump has read everything and sleeps: check, then set up the next step.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    switch (g_step++)
    {
    case 0:
        g_type_during = "ls\r\x03pwd\r";
        Type("cat big\r");
        break;
    case 1:
        // The Ctrl+C ended `cat big` only; what came with it runs in order.
        EXPECT_TRUE(g_lines == "cat big ^C\nls\npwd\n");
        EXPECT_TRUE(core::shell::internal::g_interrupt == false);
        g_lines.clear();
        g_type_during = std::string(5000, 'x') + "\x03";
        Type("cat big\r");
        break;
    case 2:
        EXPECT_TRUE(g_saw_interrupt); // behind more bytes than any buffer holds
        EXPECT_TRUE(g_line.size() >= 1024 && g_line.find_first_not_of('x') == std::string::npos);
        g_line.clear();
        g_type_during = "echo";
        Type("cat big\r");
        break;
    case 3:
        EXPECT_FALSE(g_saw_interrupt);
        EXPECT_TRUE(g_line == "echo");
        std::exit(::duetos_host_test::finish_main("serial_input_interrupt"));
    }
    return WaitQueueBlockResult::Woken;
}
} // namespace duetos::sched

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
    core::SerialInputStart();
    EXPECT_EQ(g_step, 4u); // only reached when no pump task was started
    return ::duetos_host_test::finish_main("serial_input_interrupt");
}
