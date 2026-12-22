// SPDX-License-Identifier: MIT
//
// Lane n-rv-cat: `bench disk` runs on the task that reads the keyboard, so it
// has to end at Ctrl+C and within a bounded time however slow the disk is and
// whatever MIB asks for, and a failed run has to show in $?.
//
// Real kernel code under test: kernel/shell/shell_bench_disk.cpp, whole.
// Doubles: one block device with a price per read, the clock it moves, the
// frame allocator, the heap, the console and the log.

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "shell/shell_internal.h"

#include <string>

using namespace duetos;

namespace
{
constexpr u64 kSectors = 1u << 20; // 512 MiB
constexpr u64 kSecondNs = 1'000'000'000ull;

std::string g_console;
u64 g_now_ns = 0;
u64 g_read_ns = 0;            // price of one read
u64 g_reads = 0;              // reads so far
u64 g_fail_at = ~u64{0};      // this read and all after it fail
u64 g_interrupt_at = ~u64{0}; // Ctrl+C is pressed during this read
bool g_no_frames = false;
bool g_no_heap = false;
i32 g_exit = 0;
alignas(4096) u8 g_data[1u << 20];
constexpr u64 kRunaway = 200'000; // reads that prove the command does not stop
} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsPartition(u32)
{
    return false;
}
const char* BlockDeviceName(u32)
{
    return "usb0";
}
u32 BlockDeviceSectorSize(u32)
{
    return 512;
}
u64 BlockDeviceSectorCount(u32)
{
    return kSectors;
}
i32 BlockDeviceRead(u32, u64 lba, u32 count, void*)
{
    EXPECT_TRUE(count != 0 && lba + count <= kSectors);
    ++g_reads;
    g_now_ns += g_read_ns;
    return g_reads >= g_fail_at || g_reads > kRunaway ? -1 : 0;
}
} // namespace duetos::drivers::storage

namespace duetos::mm
{
core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    EXPECT_EQ(count * 4096u, sizeof(g_data));
    if (g_no_frames)
        return core::Err{core::ErrorCode::OutOfMemory};
    return PhysAddr{0x100000};
}
void FreeContiguousFrames(PhysAddr, u64) {}
void* PhysToVirt(PhysAddr)
{
    return g_data;
}
void* KMalloc(u64 bytes)
{
    return g_no_heap ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_now_ns;
}
} // namespace duetos::time

namespace duetos::drivers::video
{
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
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}

bool ShellInterruptRequested()
{
    return g_reads >= g_interrupt_at;
}

namespace shell::internal
{
void ShellSetExit(i32 code)
{
    g_exit = code;
}
bool ShellStopRequested()
{
    if (!ShellInterruptRequested())
        return false;
    drivers::video::ConsoleWriteln("^C");
    ShellSetExit(130);
    return true;
}
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
bool ParseU64Str(const char* s, u64* out)
{
    char* end = nullptr;
    *out = std::strtoull(s, &end, 10);
    return end != s && *end == '\0';
}
} // namespace shell::internal
} // namespace duetos::core

namespace
{
void Run(const char* handle, const char* mib)
{
    char bench[] = "bench";
    char disk[] = "disk";
    std::string h = handle != nullptr ? handle : "";
    std::string m = mib != nullptr ? mib : "";
    char* argv[] = {bench, disk, h.data(), m.data()};
    g_console.clear();
    g_reads = 0;
    g_now_ns = kSecondNs;
    g_exit = 0;
    core::shell::internal::BenchDisk(handle == nullptr ? 2u : (mib == nullptr ? 3u : 4u), argv);
}

bool Printed(const char* text)
{
    return g_console.find(text) != std::string::npos;
}

void TestHealthyDisk()
{
    g_read_ns = 1'000'000; // 1 ms
    Run("0", "64");
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(Printed("sequential: "));
    EXPECT_TRUE(Printed("p50 1000 us"));
    EXPECT_EQ(g_reads, u64{1 + 64 + 2000}); // size probe, 1 MiB requests, samples
    Run(nullptr, nullptr);
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_reads, u64{1 + 64 + 2000});
}

// 64 GiB from a stick that takes a second per MiB is 18 hours.
void TestSlowDiskIsBoundedInTime()
{
    g_read_ns = kSecondNs;
    Run("0", "65536");
    EXPECT_TRUE(g_now_ns - kSecondNs <= 60 * kSecondNs);
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(Printed("sequential: 1 MiB/s") || Printed("sequential: 0 MiB/s"));
    EXPECT_TRUE(Printed("p50 1000000 us")); // over the samples there was time for
}

void TestInterrupt()
{
    g_read_ns = 1'000'000;
    for (const u64 at : {u64{10}, u64{1 + 64 + 10}}) // in the sequential pass, in the samples
    {
        g_interrupt_at = at;
        Run(nullptr, nullptr);
        EXPECT_TRUE(g_reads <= at + 1);
        EXPECT_EQ(g_exit, 130);
        EXPECT_TRUE(Printed("^C\n"));
        EXPECT_TRUE(g_console.find("^C") == g_console.rfind("^C"));
    }
    g_interrupt_at = ~u64{0};
}

void TestFailuresShowInTheExitCode()
{
    g_read_ns = 1'000'000;
    for (const u64 at : {u64{1}, u64{10}, u64{1 + 64 + 10}}) // probe, sequential, samples
    {
        g_fail_at = at;
        Run("0", "64");
        EXPECT_EQ(g_exit, 1);
        EXPECT_TRUE(Printed("read failed"));
    }
    g_fail_at = ~u64{0};
    for (const char* mib : {"0", "65537", "x"})
    {
        Run("0", mib);
        EXPECT_EQ(g_exit, 2);
        EXPECT_EQ(g_reads, u64{0});
    }
    Run("1", "64"); // no such disk
    EXPECT_EQ(g_exit, 2);
    g_no_frames = true;
    Run("0", "1");
    EXPECT_EQ(g_exit, 1);
    g_no_frames = false;
    g_no_heap = true;
    Run("0", "1");
    EXPECT_EQ(g_exit, 1);
    g_no_heap = false;
}
} // namespace

int main()
{
    TestHealthyDisk();
    TestSlowDiskIsBoundedInTime();
    TestInterrupt();
    TestFailuresShowInTheExitCode();
    return ::duetos_host_test::finish_main("shell_bench_disk");
}
