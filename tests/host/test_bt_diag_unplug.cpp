// Hosted test for `bt events` while the adapter it prints goes away or is
// replaced: the command must print what it copied and stop, never assert and
// never mix two adapters in one line.
// Real code: kernel/net/bluetooth/diag.cpp and CmdBt from
// kernel/shell/shell_bluetooth.cpp, taken verbatim by CMake.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hci.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>

namespace
{
std::string g_console;
std::function<void(const char*)> g_on_write; // runs before each console write
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::printf("FAIL: kernel panic from %s: %s\n", subsystem, message);
    std::exit(1);
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64)
{
    Panic(subsystem, message);
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

// The kernel's parser is Rust; the diagnostics only need the split.
namespace duetos::net::bluetooth
{
bool HciParseEventHeader(const u8* buf, u32 buf_len, HciEventHeader* out)
{
    if (buf_len < 2u || buf_len < 2u + buf[1])
        return false;
    *out = HciEventHeader{};
    out->event_code = buf[0];
    out->parameter_total_length = buf[1];
    out->parameters = buf + 2;
    return true;
}
} // namespace duetos::net::bluetooth

namespace duetos::drivers::usb
{
bool BtusbProbe()
{
    return false;
}
} // namespace duetos::drivers::usb

namespace duetos::shell_under_test
{

void ConsoleWrite(const char* s)
{
    if (g_on_write)
        g_on_write(s);
    g_console += s;
}
void ConsoleWriteln(const char* s)
{
    ConsoleWrite(s);
    g_console += '\n';
}
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
void WriteHexU8(u8 v)
{
    g_console += std::to_string(v);
}
void WriteHexU16(u16 v)
{
    g_console += std::to_string(v);
}
void WriteBdAddr(const u8*) {}
bool StrEq(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}
bool RequireAdmin(const char*)
{
    return true;
}
bool CmdBtHost(u32, char**)
{
    return false;
}
void BtPrintBtusb() {}
void BtPrintHidKeyboards() {}

#include "bdu_cmd_bt.inc"

} // namespace duetos::shell_under_test

namespace
{

using namespace duetos;
using namespace duetos::net::bluetooth;

u32 PlugAdapter(const char* name, u16 manufacturer, u32 events)
{
    const u32 slot = BluetoothDiagRegisterAdapter(BluetoothTransport::Loopback).value();
    HciReadLocalVersion v{};
    v.manufacturer_name = manufacturer;
    BluetoothDiagStampLocalVersion(slot, v);
    BluetoothDiagSetName(slot, name);
    for (u32 i = 0; i < events; ++i)
    {
        const u8 raw[2] = {kEvtNumberOfCompletedPackets, 0};
        HciEventHeader h{};
        EXPECT_TRUE(HciParseEventHeader(raw, sizeof(raw), &h));
        BluetoothDiagRecordEvent(slot, h);
    }
    return slot;
}

u32 CountInConsole(const char* what)
{
    u32 n = 0;
    for (std::size_t at = g_console.find(what); at != std::string::npos; at = g_console.find(what, at + 1u))
        ++n;
    return n;
}

void RunBtEvents(std::function<void(const char*)> on_write)
{
    g_console.clear();
    g_on_write = std::move(on_write);
    char cmd[] = "bt";
    char arg[] = "events";
    char* argv[] = {cmd, arg};
    duetos::shell_under_test::CmdBt(2u, argv);
    g_on_write = nullptr;
}

void TestAllEventsPrinted()
{
    const u32 slot = PlugAdapter("one", 111, 3);
    RunBtEvents(nullptr);
    EXPECT_EQ(CountInConsole("seq="), 3u);
    EXPECT_EQ(CountInConsole("mfr=111"), 1u);
    BluetoothDiagUnregisterAdapter(slot);
}

void TestAdapterReplacedWhilePrintingItsLine()
{
    const u32 slot = PlugAdapter("one", 111, 0);
    bool swapped = false;
    RunBtEvents(
        [&](const char* text)
        {
            if (swapped || std::strcmp(text, "\" mfr=") != 0)
                return;
            swapped = true;
            BluetoothDiagUnregisterAdapter(slot);
            EXPECT_EQ(PlugAdapter("two", 222, 0), slot);
        });
    EXPECT_TRUE(swapped);
    EXPECT_EQ(CountInConsole("name=\"one\" mfr=111"), 1u);
    BluetoothDiagUnregisterAdapter(slot);
}

void TestAdapterUnpluggedWhilePrintingEvents()
{
    const u32 slot = PlugAdapter("one", 111, 3);
    bool unplugged = false;
    RunBtEvents(
        [&](const char* text)
        {
            if (unplugged || std::strstr(text, "seq=") == nullptr)
                return;
            unplugged = true;
            BluetoothDiagUnregisterAdapter(slot);
        });
    EXPECT_TRUE(unplugged);
    EXPECT_EQ(CountInConsole("seq="), 1u);
    EXPECT_EQ(BluetoothDiagAdapterCount(), 0u);
}

} // namespace

int main()
{
    BluetoothDiagSelfTest();
    TestAllEventsPrinted();
    TestAdapterReplacedWhilePrintingItsLine();
    TestAdapterUnpluggedWhilePrintingEvents();
    return duetos_host_test::finish_main("bt_diag_unplug");
}
