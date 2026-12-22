// tests/host/test_win_msgbox_console.cpp
//
// The kernel's trace line for a message box: a program without the console
// capability prints nothing (the call itself still succeeds, and is not
// counted as a sandbox violation), and with it the program's text cannot leave
// its quotes: one line, no control bytes. DoWinMsgBox is the kernel's own
// code, extracted from window_syscall.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "proc/process.h"
#include "syscall/syscall.h"

#include <cstring>
#include <memory>
#include <string>

using duetos::u32;
using duetos::u64;

namespace
{
std::string g_serial;
bool g_has_console_cap = false;
u32 g_denials = 0;
std::unique_ptr<duetos::core::Process> g_process;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* str)
{
    g_serial += str;
}
void SerialWriteHex(u64)
{
    g_serial += "0x7";
}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_process.get();
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process != nullptr && cap == kCapSerialConsole && g_has_console_cap;
}
u64 RecordSandboxDenial(Cap)
{
    return ++g_denials;
}
} // namespace duetos::core

namespace duetos::subsystems::win32
{
bool CopyUserString(char* kdst, u64 cap, u64 user_ptr)
{
    if (user_ptr == 0)
        return false;
    std::strncpy(kdst, reinterpret_cast<const char*>(user_ptr), cap - 1u);
    kdst[cap - 1u] = '\0';
    return true;
}
#include "win_msgbox_console_handler.inc"
} // namespace duetos::subsystems::win32

namespace
{
u64 Call(const char* text, const char* caption)
{
    g_serial.clear();
    duetos::arch::TrapFrame frame{};
    frame.rdi = reinterpret_cast<u64>(text);
    frame.rsi = reinterpret_cast<u64>(caption);
    duetos::subsystems::win32::DoWinMsgBox(&frame);
    return frame.rax;
}

void CheckOneCleanLine()
{
    EXPECT_FALSE(g_serial.empty());
    u32 quotes = 0;
    for (std::size_t i = 0; i < g_serial.size(); ++i)
    {
        const unsigned char c = static_cast<unsigned char>(g_serial[i]);
        const bool last = (i + 1u == g_serial.size());
        EXPECT_TRUE(last ? c == '\n' : (c >= 0x20u && c <= 0x7Eu));
        quotes += (c == '"') ? 1u : 0u;
    }
    EXPECT_EQ(quotes, 4u); // caption="..." text="..."
}
} // namespace

int main()
{
    g_process = std::make_unique<duetos::core::Process>();
    g_process->pid = 7u;

    // Without the capability the console stays silent.
    g_has_console_cap = false;
    EXPECT_EQ(Call("Hello", "Title"), 1u);
    EXPECT_TRUE(g_serial.empty());
    EXPECT_EQ(g_denials, 0u);

    // With it: the text as given, for an ordinary box.
    g_has_console_cap = true;
    EXPECT_EQ(Call("Hello", "Title"), 1u);
    EXPECT_TRUE(g_serial == "[msgbox] pid=0x7 caption=\"Title\" text=\"Hello\"\n");
    EXPECT_EQ(Call(nullptr, nullptr), 1u);
    EXPECT_TRUE(g_serial == "[msgbox] pid=0x7 caption=\"MessageBox\" text=\"\"\n");

    // Control bytes, quotes and high bytes do not get through, in either field
    // and at any length.
    (void)Call("a\r\nb\x1b[2Jc\x7f\x80\xff", "x\"\ny");
    CheckOneCleanLine();
    const std::string longest(duetos::core::kWinMsgBoxTextMax, '\n');
    (void)Call(longest.c_str(), longest.c_str());
    CheckOneCleanLine();
    EXPECT_TRUE(g_serial.size() > duetos::core::kWinMsgBoxTextMax);

    return duetos_host_test::finish_main("win_msgbox_console");
}
