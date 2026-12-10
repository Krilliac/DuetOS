// test_kernel32_32_qpc_hint.cpp - hosted unit test for the tick-hinted
// QueryPerformanceCounter epoch extension in
//   userland/libs/kernel32_32/kernel32_32_qpc.h (Duet32QpcExtendHinted)
//
// The plain extender (test_kernel32_32_time.cpp) is exact only while
// the caller polls inside one 2^32 ns wrap. The hinted form folds in
// the 100 Hz kernel tick so wraps slept through are counted too.
// Properties pinned here:
//   1. identical to the plain extender while polling fast;
//   2. a gap of several wraps is recovered exactly (to tick accuracy);
//   3. a constant offset between the two clocks is irrelevant;
//   4. a NULL state degrades to the raw low word.

#include "host_test_helper.h"

#include "../../userland/libs/kernel32_32/kernel32_32_qpc.h"

using namespace duetos_host_test;

namespace
{

constexpr unsigned long long kWrap = 0x1'0000'0000ULL;
constexpr unsigned long long kTickNs = 10'000'000ULL;

// Simulated true clock: `ns` since boot; the tick clock is the same
// instant floored to 10 ms plus a fixed boot offset in ticks.
unsigned long long hinted(Duet32QpcState* st, unsigned long long ns, unsigned tick_offset)
{
    const unsigned low = static_cast<unsigned>(ns & 0xFFFF'FFFFull);
    const unsigned tick = static_cast<unsigned>(ns / kTickNs) + tick_offset;
    return Duet32QpcExtendHinted(st, low, tick);
}

} // namespace

int main()
{
    // ---- Fast polling matches the plain extender. -----------------
    {
        Duet32QpcState a{};
        Duet32QpcState b{};
        for (unsigned long long ns = 1000; ns < 3 * kWrap; ns += 700'000'000ull)
        {
            const unsigned low = static_cast<unsigned>(ns & 0xFFFF'FFFFull);
            EXPECT_EQ(hinted(&a, ns, 0u), Duet32QpcExtend(&b, low));
        }
    }

    // ---- A multi-wrap gap is recovered. ---------------------------
    {
        Duet32QpcState st{};
        const unsigned long long t0 = 2 * kWrap + 123'456'789ull;
        const unsigned long long first = hinted(&st, t0, 0u);
        const unsigned long long t1 = t0 + 5 * kWrap + 777'000'000ull;
        const unsigned long long second = hinted(&st, t1, 0u);
        EXPECT_EQ(second - first, t1 - t0);
        // The plain extender loses the five skipped wraps.
        Duet32QpcState plain{};
        Duet32QpcExtend(&plain, static_cast<unsigned>(t0 & 0xFFFF'FFFFull));
        const unsigned long long lossy = Duet32QpcExtend(&plain, static_cast<unsigned>(t1 & 0xFFFF'FFFFull));
        EXPECT_TRUE(second > lossy);
    }

    // ---- A fixed offset between the clocks does not matter. -------
    {
        Duet32QpcState st{};
        const unsigned long long t0 = 40'000'000'000ull;
        const unsigned long long first = hinted(&st, t0, 5000u);
        const unsigned long long t1 = t0 + 3 * kWrap + 100ull;
        EXPECT_EQ(hinted(&st, t1, 5000u) - first, t1 - t0);
    }

    // ---- Tick counter wrapping across the gap still works. --------
    {
        Duet32QpcState st{};
        const unsigned long long t0 = 1'000'000'000ull;
        const unsigned off = 0xFFFF'FF00u; // tick wraps almost immediately
        const unsigned long long first = hinted(&st, t0, off);
        const unsigned long long t1 = t0 + 2 * kWrap + 5'000'000'000ull;
        EXPECT_EQ(hinted(&st, t1, off) - first, t1 - t0);
    }

    // ---- A tick that never advances behaves like the plain form. --
    {
        Duet32QpcState st{};
        Duet32QpcExtendHinted(&st, 100u, 7u);
        EXPECT_EQ(Duet32QpcExtendHinted(&st, 200u, 7u), 200ull);
        EXPECT_EQ(Duet32QpcExtendHinted(&st, 5u, 7u), kWrap + 5ull);
    }

    // ---- NULL state. ----------------------------------------------
    {
        EXPECT_EQ(Duet32QpcExtendHinted(nullptr, 0xDEAD'BEEFu, 1u), 0xDEAD'BEEFull);
    }

    return duetos_host_test::finish_main("kernel32_32_qpc_hint");
}
