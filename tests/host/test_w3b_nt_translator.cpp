// Hosted ASan + UBSan test, wave-3 lane w3b-j: the NT translator
// (kernel/subsystems/translation/translate.cpp). The handlers and telemetry
// helpers below are extracted verbatim (host_kernel_function) and run against
// recording fakes.
//
// B47  NtTerminateThread ignored its handle: "terminate that thread" ran the
//      caller's own exit. A foreign handle must now leave the caller alive;
//      NULL and NtCurrentThread() (-2) still exit the calling thread.
// B48  NtQuerySystemTime reported ns-since-boot / 100 (a date in 1601), and
//      an absolute NtDelayExecution deadline was diffed against uptime, so a
//      deadline one second away slept for centuries. Both now use the wall
//      clock (time::RealtimeFiletime, the SYS_GETTIME_FT source).
// B58  BumpOverhead / BumpHits / ShouldLogMiss were plain read-modify-write
//      and lost updates when several CPUs hit the translator at once.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "sched/sched.h"
#include "subsystems/translation/translate.h"

#include <cstring>
#include <thread>
#include <vector>

namespace
{
using duetos::i64;
using duetos::u32;
using duetos::u64;

// 2026-12-13 00:00:00 UTC as a FILETIME: (1765584000 + 11644473600) s * 1e7.
constexpr u64 kNowFiletime = (1765584000ull + 11644473600ull) * 10'000'000ull;
// Ten minutes of uptime: what the old code mistook for "now".
constexpr u64 kUptimeNs = 600ull * 1'000'000'000ull;

u64 g_realtime_ft = kNowFiletime;
u64 g_sleep_ticks = 0;
u32 g_sleep_calls = 0;
u32 g_exit_calls = 0;
u64 g_exit_status = 0;
i64 g_user_interval = 0;
i64 g_user_time_out = 0;

void Reset()
{
    g_realtime_ft = kNowFiletime;
    g_sleep_ticks = 0;
    g_sleep_calls = 0;
    g_exit_calls = 0;
    g_exit_status = 0;
    g_user_interval = 0;
    g_user_time_out = 0;
}
} // namespace

// "User" memory is two fixed host variables addressed through fake pointers.
constexpr u64 kUserIntervalAddr = 0x1000;
constexpr u64 kUserTimeAddr = 0x2000;

namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (reinterpret_cast<u64>(user_src) != kUserIntervalAddr || len != sizeof(i64))
        return false;
    std::memcpy(kernel_dst, &g_user_interval, sizeof(i64));
    return true;
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (reinterpret_cast<u64>(user_dst) != kUserTimeAddr || len != sizeof(i64))
        return false;
    std::memcpy(&g_user_time_out, kernel_src, sizeof(i64));
    return true;
}
} // namespace duetos::mm

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return g_realtime_ft;
}
} // namespace duetos::time

namespace duetos::sched
{
void SchedSleepTicks(u64 ticks)
{
    ++g_sleep_calls;
    g_sleep_ticks = ticks;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux
{
u64 LinuxNowNs()
{
    return kUptimeNs;
}
i64 LinuxExit(u64 status)
{
    ++g_exit_calls;
    g_exit_status = status;
    return 0;
}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::translation
{
namespace
{
// translate.cpp's file-local NTSTATUS constants and telemetry structs
// (identical copies: the extracted bodies below name them).
constexpr i64 kStatusSuccess = 0;
constexpr i64 kStatusUnsuccessful = static_cast<i64>(0xC0000001ll);
constexpr i64 kStatusNotImplemented = static_cast<i64>(0xC0000002ll);
constexpr i64 kStatusInvalidParam = static_cast<i64>(0xC000000Dll);

struct OverheadTally
{
    u64 calls = 0;
    u64 cycles_total = 0;
    u64 cycles_max = 0;
};

struct MissSampleTable
{
    u32 seen[1024] = {};
    u32 suppressed[1024] = {};
    u64 emitted_total = 0;
    u64 suppressed_total = 0;
    u64 suppressed_reported = 0;
};

#include "w3b_nt_saturating_bump.inc"
#include "w3b_nt_bump_overhead.inc"
#include "w3b_nt_bump_hits.inc"
#include "w3b_nt_should_log_miss.inc"
#include "w3b_nt_delay_execution.inc"
#include "w3b_nt_query_system_time.inc"
#include "w3b_nt_terminate_thread.inc"
} // namespace
} // namespace duetos::subsystems::translation

namespace tx = duetos::subsystems::translation;

namespace
{
void TestTerminateThreadHandle()
{
    duetos::arch::TrapFrame f{};
    f.rdx = 0x77;

    // A foreign / local thread handle: refused, the caller keeps running.
    Reset();
    f.rsi = 0x40;
    EXPECT_EQ(tx::NtDoTerminateThread(&f), tx::kStatusNotImplemented);
    EXPECT_EQ(g_exit_calls, 0u);

    // NtCurrentProcess() (-1) is not a thread handle either.
    Reset();
    f.rsi = static_cast<u64>(-1);
    EXPECT_EQ(tx::NtDoTerminateThread(&f), tx::kStatusNotImplemented);
    EXPECT_EQ(g_exit_calls, 0u);

    // NtCurrentThread() and NULL both end the calling thread with the status.
    Reset();
    f.rsi = static_cast<u64>(-2);
    EXPECT_EQ(tx::NtDoTerminateThread(&f), 0);
    EXPECT_EQ(g_exit_calls, 1u);
    EXPECT_EQ(g_exit_status, 0x77u);
    Reset();
    f.rsi = 0;
    EXPECT_EQ(tx::NtDoTerminateThread(&f), 0);
    EXPECT_EQ(g_exit_calls, 1u);
}

void TestQuerySystemTime()
{
    Reset();
    duetos::arch::TrapFrame f{};
    f.rsi = kUserTimeAddr;
    EXPECT_EQ(tx::NtDoQuerySystemTime(&f), tx::kStatusSuccess);
    EXPECT_EQ(static_cast<u64>(g_user_time_out), kNowFiletime);

    f.rsi = 0;
    EXPECT_EQ(tx::NtDoQuerySystemTime(&f), tx::kStatusInvalidParam);
}

void TestDelayExecution()
{
    duetos::arch::TrapFrame f{};
    f.rdx = kUserIntervalAddr;

    // Absolute deadline two seconds from now: 200 ticks of 10 ms.
    Reset();
    g_user_interval = static_cast<i64>(kNowFiletime + 2ull * 10'000'000ull);
    EXPECT_EQ(tx::NtDoDelayExecution(&f), tx::kStatusSuccess);
    EXPECT_EQ(g_sleep_calls, 1u);
    EXPECT_EQ(g_sleep_ticks, 200u);

    // A deadline already in the past returns without sleeping.
    Reset();
    g_user_interval = static_cast<i64>(kNowFiletime - 10'000'000ull);
    EXPECT_EQ(tx::NtDoDelayExecution(&f), tx::kStatusSuccess);
    EXPECT_EQ(g_sleep_calls, 0u);

    // No wall clock: an absolute wait cannot be honoured.
    Reset();
    g_realtime_ft = 0;
    g_user_interval = static_cast<i64>(kNowFiletime + 10'000'000ull);
    EXPECT_EQ(tx::NtDoDelayExecution(&f), tx::kStatusUnsuccessful);
    EXPECT_EQ(g_sleep_calls, 0u);

    // Relative waits stay monotonic: -15 ms rounds up to 2 ticks.
    Reset();
    g_user_interval = -150'000;
    EXPECT_EQ(tx::NtDoDelayExecution(&f), tx::kStatusSuccess);
    EXPECT_EQ(g_sleep_ticks, 2u);

    // The most negative interval caps to the maximum sleep instead of
    // wrapping the tick round-up to zero.
    Reset();
    g_user_interval = -static_cast<i64>(0x7FFFFFFFFFFFFFFFLL) - 1;
    EXPECT_EQ(tx::NtDoDelayExecution(&f), tx::kStatusSuccess);
    EXPECT_EQ(g_sleep_calls, 1u);
    EXPECT_TRUE(g_sleep_ticks > 1'000'000'000ull);
}

constexpr u32 kThreads = 8;
constexpr u32 kIters = 200'000;

void TestCountersUnderContention()
{
    static tx::OverheadTally tally;
    static tx::HitTable hits;
    static tx::MissSampleTable misses;
    std::memset(&hits, 0, sizeof(hits));

    std::vector<std::thread> workers;
    for (u32 t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [t]
            {
                for (u32 i = 0; i < kIters; ++i)
                {
                    tx::BumpOverhead(tally, (t == 3 && i == 777) ? 999'999ull : 5ull);
                    tx::BumpHits(hits, 0x12);
                    (void)tx::ShouldLogMiss(misses, 0x34);
                }
            });
    }
    for (auto& w : workers)
        w.join();

    const u64 total = static_cast<u64>(kThreads) * kIters;
    EXPECT_EQ(tally.calls, total);
    EXPECT_EQ(tally.cycles_total, (total - 1) * 5ull + 999'999ull);
    EXPECT_EQ(tally.cycles_max, 999'999ull);
    EXPECT_EQ(static_cast<u64>(hits.buckets[0x12]), total);
    EXPECT_EQ(static_cast<u64>(misses.seen[0x34]), total);
    // Every call is either emitted or suppressed, never both or neither.
    EXPECT_EQ(misses.emitted_total + misses.suppressed_total, total);
    EXPECT_EQ(static_cast<u64>(misses.suppressed[0x34]), misses.suppressed_total);

    // A saturated hit slot pins instead of wrapping.
    hits.buckets[0x55] = 0xFFFFFFFEu;
    tx::BumpHits(hits, 0x55);
    tx::BumpHits(hits, 0x55);
    EXPECT_EQ(hits.buckets[0x55], 0xFFFFFFFFu);
}
} // namespace

int main()
{
    TestTerminateThreadHandle();
    TestQuerySystemTime();
    TestDelayExecution();
    TestCountersUnderContention();
    return duetos_host_test::finish_main("w3b_nt_translator");
}
