// Hosted test (L21a): the end-to-end no-clocksource boot. TimekeeperInit runs
// on a box where every TSC rate source is zero (no HPET, no PM timer, no CPUID
// 0x15/0x16 rate, no hypervisor leaf): it must return with no clocksource
// (MonotonicNs() == 0) and then TimekeeperAdoptLateTscRate with the rate the
// timer bring-up measured must register the TSC. Real timekeeper.cpp +
// clocksource.cpp + realtime.cpp against scripted fakes. The only host input
// is the hypervisor CPUID probe: on a host that exposes a VMware/KVM
// frequency leaf TimekeeperInit legitimately registers the TSC itself, and
// the test says so and checks that path instead of passing silently.

#include "l21a_time_fakes.h"

#define TscRead L21aFakeTscRead
#include "../../kernel/time/clocksource.cpp"
#include "../../kernel/time/timekeeper.cpp"
#include "../../kernel/time/realtime.cpp"
#undef TscRead

using namespace duetos;

namespace
{

constexpr u64 kRate = 2'400'000'000ULL;

void TestInitThenAdopt()
{
    l21a::g_fake_cpu_info = {}; // tsc_hz_cpuid == 0
    l21a::g_fake_tsc = 1'000'000'000ULL;
    time::TimekeeperInit();

    if (time::ClocksourceCurrent() != nullptr)
    {
        // Host hypervisor leaf supplied a rate: Init registered the TSC itself,
        // so the late path must refuse (a source already exists).
        std::fprintf(stderr, "timekeeper_zero_sources_l21a: host hypervisor TSC leaf; checking the registered path\n");
        EXPECT_FALSE(time::TimekeeperAdoptLateTscRate(kRate, true));
        return;
    }

    // All sources zero: Init left no clocksource, the clock reads 0 and the
    // TSC rate is unknown.
    EXPECT_EQ(time::MonotonicNs(), 0ULL);
    EXPECT_FALSE(time::TscCalibrated());

    // The timer bring-up's measured rate is what gets adopted.
    EXPECT_TRUE(time::TimekeeperAdoptLateTscRate(kRate, true));
    EXPECT_TRUE(time::TscCalibrated());
    const time::Clocksource* cs = time::ClocksourceCurrent();
    EXPECT_TRUE(cs != nullptr && std::strcmp(cs->name, "tsc") == 0);
    l21a::g_fake_tsc += kRate; // 2.4e9 cycles at 2.4 GHz
    EXPECT_EQ(time::MonotonicNs(), 1'000'000'000ULL);
}

} // namespace

int main()
{
    TestInitThenAdopt();
    return duetos_host_test::finish_main("timekeeper_zero_sources_l21a");
}
