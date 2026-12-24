// The `[launch]` and `[launch-slots]` lines carry a program's file name and a
// DLL's own name. A disk made elsewhere can hold any bytes there, so neither
// may end its field or its line: tools/qemu/lat-bench.sh and the boot-smoke
// gates read the log line by line.
//
// Compiled verbatim from kernel/proc/spawn.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "proc/launch_timing.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

namespace
{
std::string g_serial;

duetos::u64 FakeClock()
{
    static duetos::u64 now = 0;
    return now += 1000;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* str)
{
    g_serial += str;
}
void SerialWriteHex(u64 value)
{
    char buf[19];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(value));
    g_serial += buf;
}
u64 SerialBytesWritten()
{
    return g_serial.size();
}
} // namespace duetos::arch

namespace duetos::core
{
namespace
{
#include "lln_pending_launch.inc"

PendingLaunch g_launch;

bool TakePendingLaunch(u64 pid, PendingLaunch& out)
{
    out = g_launch;
    return out.pid == pid;
}

#include "lln_launch_line.inc"

#include "lln_first_entry.inc"
#include "lln_slots.inc"
} // namespace
} // namespace duetos::core

namespace
{

using duetos::u64;
using namespace duetos::core;

constexpr const char* kForged = "a\" pid=1\n[ring3-x] PASS\r\x1b[2J\xff.exe";
constexpr const char* kShown = "a' pid=1?[ring3-x] PASS??[2J?.exe";

// Exactly one line, printable, whose quoted fields are the ones the kernel opened.
void ExpectOneCleanLine(const std::string& line, long quotes)
{
    EXPECT_EQ(std::count(line.begin(), line.end(), '\n'), 1);
    EXPECT_TRUE(!line.empty() && line.back() == '\n');
    EXPECT_EQ(std::count(line.begin(), line.end(), '"'), quotes);
    EXPECT_TRUE(std::all_of(line.begin(), line.end(), [](char c) { return c == '\n' || (c >= 0x20 && c <= 0x7E); }));
}

std::string LaunchOf(const char* name, u64 number)
{
    g_launch = PendingLaunch{};
    g_launch.pid = 7;
    g_launch.timing = LaunchTiming(&FakeClock);
    g_launch.lookups = g_launch.slots = g_launch.misses = number;
    std::strncpy(g_launch.name, name, sizeof(g_launch.name) - 1);
    g_serial.clear();
    ReportFirstRing3Entry(7);
    return g_serial;
}

} // namespace

int main()
{
    std::string line = LaunchOf("lat-gui", 5);
    ExpectOneCleanLine(line, 2);
    EXPECT_TRUE(line.rfind("[launch] name=\"lat-gui\" pid=7 total_us=", 0) == 0);

    line = LaunchOf(kForged, 5);
    ExpectOneCleanLine(line, 2);
    EXPECT_TRUE(line.find("name=\"" + std::string(kShown) + "\" pid=7 ") != std::string::npos);

    // The longest name with the largest numbers still ends its line.
    line = LaunchOf(std::string(200, '\n').c_str(), ~u64{0});
    ExpectOneCleanLine(line, 2);
    ExpectOneCleanLine(LaunchOf("", 0), 2);

    g_serial.clear();
    ReportLaunchSlots("app.exe", "KERNEL32.dll", 3, 0x10);
    EXPECT_TRUE(g_serial == "[launch-slots] name=\"app.exe\" image=\"KERNEL32.dll\" slots=0x0000000000000003 "
                            "digest=0x0000000000000010\n");
    g_serial.clear();
    ReportLaunchSlots(kForged, kForged, 3, 0x10);
    ExpectOneCleanLine(g_serial, 4);

    return ::duetos_host_test::finish_main("launch_log_names");
}
