// QueryPerformanceCounter must count S3 sleep, on both kernel32 DLLs. The
// 64-bit one returns SYS_NOW_NS; the 32-bit one extends the low word of it
// with SYS_PERF_COUNTER ticks (kernel32_32_qpc.h). When only the ticks counted
// sleep, the 32-bit result moved by the nearest multiple of 2^32 ns instead of
// the time asleep. Real DoNowNs and DoPerfCounter bodies, scripted clocks.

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

#include "../../userland/libs/kernel32_32/kernel32_32_qpc.h"

#include <cstdlib>
#include <initializer_list>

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
u64 g_awake_ns = 0;
u64 g_sleep_ns = 0;
u64 TickCount()
{
    return g_awake_ns / 10'000'000ULL;
}
u64 MonotonicNs()
{
    return g_awake_ns;
}
u64 BoottimeOffsetNs()
{
    return g_sleep_ns;
}
u64 BoottimeNs()
{
    return g_awake_ns + g_sleep_ns;
}
} // namespace duetos::time

namespace duetos::core
{
#include "gwa_do_now_ns.inc"
#include "gwa_do_perf_counter.inc"
} // namespace duetos::core

namespace
{

using namespace duetos;

u64 NowNs()
{
    arch::TrapFrame f{};
    core::DoNowNs(&f);
    return f.rax;
}

u64 Pe32Qpc(Duet32QpcState* st)
{
    arch::TrapFrame f{};
    core::DoPerfCounter(&f);
    return Duet32QpcExtendHinted(st, static_cast<unsigned>(NowNs()), static_cast<unsigned>(f.rax));
}

} // namespace

int main()
{
    constexpr u64 kSecond = 1'000'000'000ULL;
    for (const u64 asleep : {1ULL, 2ULL, 3ULL, 7ULL, 330ULL})
    {
        time::g_awake_ns = 20 * kSecond;
        time::g_sleep_ns = 0;
        Duet32QpcState st{};
        const u64 before64 = NowNs();
        const u64 before32 = Pe32Qpc(&st);
        time::g_awake_ns += kSecond / 2;
        time::g_sleep_ns = asleep * kSecond;
        const u64 elapsed = asleep * kSecond + kSecond / 2;
        EXPECT_EQ(NowNs() - before64, elapsed);
        EXPECT_EQ(Pe32Qpc(&st) - before32, elapsed);
    }
    return duetos_host_test::finish_main("gwa_qpc_sleep");
}
