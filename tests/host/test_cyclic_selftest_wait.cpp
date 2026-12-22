// Hosted test: how long the boot cyclic self-test waits before grading
// (CyclicSelfTestKeepWaiting, kernel/time/cyclic.h, used by
// CyclicSelfTestFinish in kernel/time/cyclic.cpp).
//
// Once every cyclic has fired often enough there is nothing left to wait
// for; a cyclic that has not is given until the deadline, then graded.
#include "host_test_helper.h"
#include "time/cyclic.h"

using duetos::time::CyclicSelfTestKeepWaiting;
using duetos::time::kCyclicSelfTestFires;

namespace
{

constexpr duetos::u32 kMet = kCyclicSelfTestFires;
constexpr duetos::u64 kDeadline = 125;

void TestStopsAsSoonAsEveryCyclicHasFired()
{
    EXPECT_FALSE(CyclicSelfTestKeepWaiting(kMet, kMet, kMet, 100, kDeadline));
    EXPECT_FALSE(CyclicSelfTestKeepWaiting(kMet + 50, kMet + 50, kMet + 30, 100, kDeadline));
}

void TestWaitsForASlowCyclicUpToTheDeadline()
{
    EXPECT_TRUE(CyclicSelfTestKeepWaiting(kMet - 1, kMet, kMet, 100, kDeadline));
    EXPECT_TRUE(CyclicSelfTestKeepWaiting(kMet, kMet - 1, kMet, 100, kDeadline));
    EXPECT_TRUE(CyclicSelfTestKeepWaiting(kMet, kMet, kMet - 1, kDeadline - 1, kDeadline));
    // At the cap the wait ends and the self-test fails on the low count.
    EXPECT_FALSE(CyclicSelfTestKeepWaiting(0, 0, 0, kDeadline, kDeadline));
    EXPECT_FALSE(CyclicSelfTestKeepWaiting(kMet, kMet, 0, kDeadline + 1, kDeadline));
}

} // namespace

int main()
{
    TestStopsAsSoonAsEveryCyclicHasFired();
    TestWaitsForASlowCyclicUpToTheDeadline();
    return ::duetos_host_test::finish_main("cyclic_selftest_wait");
}
