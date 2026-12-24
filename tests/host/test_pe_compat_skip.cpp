// PeCompatSmokeObserve (kernel/proc/ring3_smoke.cpp): a battery program that
// could not run its checks prints "[label] SKIP reason". The row must count as
// skipped, not as passed and not as failed.
#include <cstdio>
#include <cstring>

#include "util/types.h"

namespace duetos::core
{
struct PeCompatEntry
{
    const char* label;
};
constexpr PeCompatEntry kPeCompatBattery[] = {{"ring3-a-smoke"}, {"ring3-b-smoke"}};
constexpr u32 kPeCompatBatteryCount = 2;
constexpr u64 kPeCompatLabelMax = 48;
enum class PeCompatState : u8
{
    Skipped = 0,
    NoVerdict,
    Awaiting,
    Pass,
    FailReported,
    FailSilent,
    Pending,
};
u8 g_pe_compat_state[kPeCompatBatteryCount];
bool g_pe_compat_armed = true;

#include "pe_compat_skip_observe.inc"
} // namespace duetos::core

using namespace duetos::core;

static int g_failed = 0;

static void Expect(int line, PeCompatState from, const char* text, PeCompatState want)
{
    g_pe_compat_state[0] = static_cast<duetos::u8>(PeCompatState::Awaiting);
    g_pe_compat_state[1] = static_cast<duetos::u8>(from);
    PeCompatSmokeObserve(text, std::strlen(text));
    if (g_pe_compat_state[1] != static_cast<duetos::u8>(want) ||
        g_pe_compat_state[0] != static_cast<duetos::u8>(PeCompatState::Awaiting))
    {
        std::fprintf(stderr, "FAIL %s:%d '%s' left state %u\n", __FILE__, line, text, g_pe_compat_state[1]);
        ++g_failed;
    }
}

int main()
{
    using S = PeCompatState;
    Expect(__LINE__, S::Awaiting, "[ring3-b-smoke] PASS\r\n", S::Pass);
    Expect(__LINE__, S::Awaiting, "[ring3-b-smoke] FAIL\r\n", S::FailReported);
    Expect(__LINE__, S::Awaiting, "[ring3-b-smoke] SKIP login gate up\r\n", S::Skipped);
    Expect(__LINE__, S::Pending, "[ring3-b-smoke] SKIP login gate up\r\n", S::Skipped);
    // A verdict that is already in stands, and prose is no verdict.
    Expect(__LINE__, S::FailReported, "[ring3-b-smoke] SKIP login gate up\r\n", S::FailReported);
    Expect(__LINE__, S::Awaiting, "[ring3-b-smoke] skipping\r\n", S::Awaiting);
    if (g_failed == 0)
        std::printf("test_pe_compat_skip: PASS\n");
    return g_failed == 0 ? 0 : 1;
}
