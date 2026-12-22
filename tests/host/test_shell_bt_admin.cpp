// Host test for kernel/shell/shell_bluetooth.cpp: every `bt` subcommand that
// starts a radio, admits a device or answers a pairing needs admin (a paired
// input device can type into the system); the status views do not.

#include "host_test_helper.h"

#include "drivers/serial/bt_uart16550.h"
#include "drivers/usb/btusb.h"
#include "drivers/video/console.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hid.h"
#include "sched/sched.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <string>
#include <vector>

namespace
{
bool g_admin = false;
duetos::u32 g_refused = 0u;
duetos::u32 g_actions = 0u; // calls that reach a driver or the host stack

bool Act()
{
    ++g_actions;
    return true;
}
} // namespace

namespace duetos::drivers::video
{
void ConsoleWrite(const char*) {}
void ConsoleWriteln(const char*) {}
void ConsoleWriteChar(char) {}
} // namespace duetos::drivers::video

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::core
{
bool ShellInterruptRequested()
{
    return false;
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
bool RequireAdmin(const char*)
{
    if (!g_admin)
        ++g_refused;
    return g_admin;
}
void WriteU64Dec(u64) {}
void WriteI64Dec(i64) {}
bool ParseU64Str(const char* s, u64* out)
{
    char* end = nullptr;
    *out = std::strtoull(s, &end, 0);
    return end != s && *end == '\0';
}
} // namespace duetos::core::shell::internal

namespace duetos::drivers::serial
{
bool BtUart16550Attach(u16, u32, u32)
{
    return Act();
}
} // namespace duetos::drivers::serial

namespace duetos::drivers::usb
{
bool BtusbProbe()
{
    return Act();
}
BtusbStats BtusbStatsRead()
{
    return {};
}
} // namespace duetos::drivers::usb

namespace duetos::net::bluetooth
{
bool BtHostStartDiscovery()
{
    return Act();
}
u32 BtHostScanSnapshot(BtHostNearbyDevice*, u32)
{
    return 0u;
}
u32 BtHostKnownSnapshot(BtHostKnownDevice*, u32)
{
    (void)Act();
    return 0u;
}
bool BtHostConnect(const LeAddress&)
{
    return Act();
}
bool BtHostDisconnect(u16)
{
    return Act();
}
bool BtHostForget(const LeAddress&)
{
    return Act();
}
bool BtHostConfirm(u16, bool)
{
    return Act();
}
bool BtHostPasskey(u16, u32)
{
    return Act();
}
BtHostStats BtHostStatsRead()
{
    return {};
}
u64 BtHidUnauthorizedDrops()
{
    return 0u;
}
u32 BtHidConnectionCount()
{
    return 0u;
}
BtHidConnectionInfo BtHidConnectionAt(u32)
{
    return {};
}
const char* BluetoothTransportName(BluetoothTransport)
{
    return "";
}
u32 BluetoothDiagAdapterCount()
{
    return 0u;
}
const BluetoothAdapter& BluetoothDiagAdapter(u32)
{
    static const BluetoothAdapter none{};
    return none;
}
u32 BluetoothDiagEventRingFill(u32)
{
    return 0u;
}
const BluetoothEventRecord& BluetoothDiagEventRingAt(u32, u32)
{
    static const BluetoothEventRecord none{};
    return none;
}
} // namespace duetos::net::bluetooth

namespace
{

void Run(std::vector<std::string> args)
{
    std::vector<char*> argv;
    for (std::string& a : args)
        argv.push_back(a.data());
    g_refused = 0u;
    g_actions = 0u;
    duetos::core::shell::internal::CmdBt(static_cast<duetos::u32>(argv.size()), argv.data());
}

} // namespace

int main()
{
    const std::vector<std::vector<std::string>> gated = {
        {"bt", "probe"},
        {"bt", "scan"},
        {"bt", "devices"},
        {"bt", "connect", "AA:BB:CC:DD:EE:FF"},
        {"bt", "disconnect", "64"},
        {"bt", "forget", "AA:BB:CC:DD:EE:FF", "public"},
        {"bt", "confirm", "64", "yes"},
        {"bt", "passkey", "64", "123456"},
        {"bt", "uart", "760", "115200"},
    };
    for (const auto& line : gated)
    {
        g_admin = false;
        Run(line);
        EXPECT_EQ(g_refused, 1u);
        EXPECT_EQ(g_actions, 0u);
        g_admin = true;
        Run(line);
        EXPECT_EQ(g_actions, 1u);
    }
    g_admin = false;
    for (const char* view : {"host", "events"})
    {
        Run({"bt", view});
        EXPECT_EQ(g_refused, 0u);
        EXPECT_EQ(g_actions, 0u);
    }
    return duetos_host_test::finish_main("shell_bt_admin");
}
