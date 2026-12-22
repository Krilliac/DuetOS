// linux-getrandom-contract: getrandom(2) as Linux v6.12 drivers/char/random.c
// defines it. DoGetRandom is compiled verbatim from syscall_misc.cpp.
//
// Before the fix the flags were ignored (0x80 returned data, GRND_NONBLOCK on
// an unseeded pool returned data) and a request stopped at 4096 bytes. Callers
// that treat a short read as an error, which getrandom(2) allows for requests
// up to 256 bytes only when a signal arrives, got short key files.

#include "host_test_helper.h"

#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/random.h"

#include <cstring>
#include <vector>

namespace
{
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

bool g_seeded = true;
u32 g_warns = 0;
u64 g_copied = 0;
u64 g_copies = 0;
u64 g_fail_copy = 0;       // 1-based CopyToUser call that faults; 0 = none
u64 g_interrupt_after = 0; // a signal is pending once this many bytes were copied; 0 = never
bool g_kill = false;
std::vector<u8> g_out;
} // namespace

namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warns;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool RandomIsSeeded()
{
    return g_seeded;
}
void RandomFillBytes(void* buf, u64 len)
{
    std::memset(buf, 0xA5, len);
}
Process* CurrentProcess()
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::sched
{
bool SchedCurrentTaskKillPending()
{
    return g_kill;
}
} // namespace duetos::sched

namespace duetos::mm
{
bool CopyToUser(void*, const void* src, u64 len)
{
    if (++g_copies == g_fail_copy)
        return false;
    const auto* p = static_cast<const u8*>(src);
    g_out.insert(g_out.end(), p, p + len);
    g_copied += len;
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::linux::internal
{
bool LinuxWaitInterrupted(::duetos::core::Process*)
{
    return g_interrupt_after != 0 && g_copied >= g_interrupt_after;
}
#include "lgr_do_getrandom.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
constexpr u64 kNonblock = 1;
constexpr u64 kRandom = 2;
constexpr u64 kInsecure = 4;

i64 Get(u64 count, u64 flags)
{
    g_out.clear();
    g_copied = 0;
    g_copies = 0;
    return duetos::subsystems::linux::internal::DoGetRandom(0x10000, count, flags);
}

void TestFlags()
{
    g_seeded = true;
    EXPECT_EQ(Get(16, 0x80), static_cast<i64>(-22));
    EXPECT_EQ(Get(16, 8), static_cast<i64>(-22));
    EXPECT_EQ(Get(16, kRandom | kInsecure), static_cast<i64>(-22));
    EXPECT_EQ(Get(0, 0x80), static_cast<i64>(-22)); // the flags are looked at first
    EXPECT_EQ(Get(16, 0), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kNonblock), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kNonblock | kRandom), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kInsecure), static_cast<i64>(16));
    EXPECT_EQ(Get(0, 0), static_cast<i64>(0));
    // The kernel argument is `unsigned int`: a caller's upper register half is not a flag.
    EXPECT_EQ(Get(16, 0xFFFFFFFF00000000ull), static_cast<i64>(16));
}

void TestUnseeded()
{
    g_seeded = false;
    EXPECT_EQ(Get(16, kNonblock), static_cast<i64>(-11));
    EXPECT_EQ(Get(16, kNonblock | kRandom), static_cast<i64>(-11));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(0));
    EXPECT_EQ(Get(16, kInsecure), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kInsecure | kNonblock), static_cast<i64>(16));
    // Blocking here could hang for ever, so it goes on and says so once.
    g_warns = 0;
    EXPECT_EQ(Get(16, 0), static_cast<i64>(16));
    EXPECT_EQ(Get(16, 0), static_cast<i64>(16));
    EXPECT_EQ(g_warns, static_cast<u32>(1));
    g_seeded = true;
}

void TestLength()
{
    EXPECT_EQ(Get(8192, 0), static_cast<i64>(8192));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(8192));
    EXPECT_EQ(Get(5001, 0), static_cast<i64>(5001));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(5001));
    EXPECT_EQ(Get(u64{40} << 20, 0), static_cast<i64>((u64{32} << 20) - 1)); // getrandom(2) limit
}

void TestFaultAndSignal()
{
    g_fail_copy = 1;
    EXPECT_EQ(Get(8192, 0), static_cast<i64>(-14));
    g_fail_copy = 3;
    const i64 partial = Get(8192, 0);
    EXPECT_TRUE(partial > 0 && partial < 8192);
    EXPECT_EQ(static_cast<u64>(partial), g_copied);
    EXPECT_EQ(g_copies, static_cast<u64>(3));
    g_fail_copy = 0;

    // Up to 256 bytes always arrive whole; a longer request stops early.
    g_interrupt_after = 1;
    EXPECT_EQ(Get(256, 0), static_cast<i64>(256));
    const i64 cut = Get(1u << 20, 0);
    EXPECT_TRUE(cut >= 256 && cut <= 4096);
    g_interrupt_after = 0;
    g_kill = true;
    const i64 killed = Get(1u << 20, 0);
    EXPECT_TRUE(killed >= 256 && killed <= 4096);
    g_kill = false;
}
} // namespace

int main()
{
    TestFlags();
    TestUnseeded();
    TestLength();
    TestFaultAndSignal();
    return duetos_host_test::finish_main("linux_getrandom_contract");
}
