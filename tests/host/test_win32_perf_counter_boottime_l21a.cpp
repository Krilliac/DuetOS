// Hosted test (L21a): SYS_PERF_COUNTER (GetTickCount*, 32-bit QPC,
// NtQueryPerformanceCounter) must include the S3 sleep total, because
// Windows counts standby / hibernate time in both tick counts and
// QueryPerformanceCounter. Real DoPerfCounter body from time_syscall.cpp
// against a scripted tick counter and S3 sleep total.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "arch/x86_64/rtc.h"
#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "syscall/time_syscall.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <cstdlib>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::time
{
u64 g_fake_ticks = 0;
u64 g_fake_sleep_ns = 0;
u64 TickCount()
{
    return g_fake_ticks;
}
u64 BoottimeOffsetNs()
{
    return g_fake_sleep_ns;
}
} // namespace duetos::time

namespace duetos::core
{
#include "l21a_do_perf_counter.inc"
} // namespace duetos::core

namespace
{

using namespace duetos;

u64 Call(u64 ticks, u64 sleep_ns)
{
    time::g_fake_ticks = ticks;
    time::g_fake_sleep_ns = sleep_ns;
    arch::TrapFrame f{};
    core::DoPerfCounter(&f);
    return f.rax;
}

void TestNoSleep()
{
    EXPECT_EQ(Call(100, 0), 100ULL);
}

void TestSleepCounted()
{
    // 1 s awake (100 ticks) + 330 s asleep (33000 ticks).
    EXPECT_EQ(Call(100, 330ULL * 1'000'000'000ULL), 33'100ULL);
}

void TestSaturates()
{
    EXPECT_EQ(Call(~u64{0} - 5, ~u64{0}), ~u64{0});
}

} // namespace

int main()
{
    TestNoSleep();
    TestSleepCounted();
    TestSaturates();
    return duetos_host_test::finish_main("win32_perf_counter_boottime_l21a");
}
