// Hosted test (L21a): KUSER_SHARED_DATA TickCountQuad / InterruptTime, which
// PEs read inline for GetTickCount64-style uptime, were seeded from the
// scheduler tick alone, so a process started after an S3 sleep saw an uptime
// without the time asleep. Windows tick count and interrupt time include
// sleep. Real proc_env.cpp Win32KuserSharedDataPopulate against a scripted
// tick counter and S3 sleep total (time::BoottimeOffsetNs).

#include "host_test_helper.h"

#include "subsystems/win32/proc_env.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <array>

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

namespace
{

using namespace duetos;
using namespace duetos::win32;

u64 ReadLe(const std::array<u8, 4096>& page, u64 off, unsigned bytes)
{
    u64 v = 0;
    for (unsigned i = 0; i < bytes; ++i)
        v |= static_cast<u64>(page[off + i]) << (8 * i);
    return v;
}

std::array<u8, 4096> Populate(u64 ticks, u64 sleep_ns)
{
    time::g_fake_ticks = ticks;
    time::g_fake_sleep_ns = sleep_ns;
    std::array<u8, 4096> page{};
    Win32KuserSharedDataPopulate(page.data());
    return page;
}

void TestNoSleep()
{
    const auto page = Populate(100, 0); // 1 s of 10 ms ticks
    EXPECT_EQ(ReadLe(page, kKusdTickCountQuadOff, 8), 1'000ULL);
    EXPECT_EQ(ReadLe(page, kKusdInterruptTimeOff, 4), 10'000'000ULL);
}

void TestSleepCounted()
{
    // 1 s awake + 330 s asleep in S3.
    const auto page = Populate(100, 330ULL * 1'000'000'000ULL);
    EXPECT_EQ(ReadLe(page, kKusdTickCountQuadOff, 8), 331'000ULL);
    const u64 it = ReadLe(page, kKusdInterruptTimeOff, 4) | (ReadLe(page, kKusdInterruptTimeOff + 4, 4) << 32);
    EXPECT_EQ(it, 331'000ULL * 10'000ULL);
    // KSYSTEM_TIME torn-read contract: High1Time == High2Time.
    EXPECT_EQ(ReadLe(page, kKusdInterruptTimeOff + 4, 4), ReadLe(page, kKusdInterruptTimeOff + 8, 4));
}

void TestSaturates()
{
    const auto page = Populate(100, ~u64{0});
    EXPECT_EQ(ReadLe(page, kKusdTickCountQuadOff, 8), ~u64{0} / 1'000'000ULL);
}

} // namespace

int main()
{
    TestNoSleep();
    TestSleepCounted();
    TestSaturates();
    return duetos_host_test::finish_main("win32_kusd_boottime_l21a");
}
