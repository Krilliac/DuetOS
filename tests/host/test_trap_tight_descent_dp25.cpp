// DP-25: the runaway trap-recursion detector (kernel/arch/x86_64/trap_recursion.h)
// counts only NESTED tight descents, per CPU. Sequential traps that each
// returned (TightDescentForget) never build a run, so the boot thread's
// deepening call chain sampled by successive timer IRQs cannot panic the
// machine; a genuine fault loop or nested-IRQ storm still trips.
//
// The kernel-side wiring (per-CPU array, forget on return, IST skip) is pinned
// by tools/test/test-trap-recursion-percpu-contract.py: this test never compiles
// traps.cpp.

#include "arch/x86_64/trap_recursion.h"

#include "host_test_helper.h"

namespace
{

using duetos::u64;
using duetos::arch::kMaxTightRecursion;
using duetos::arch::kTightDescentBytes;
using duetos::arch::TightDescentForget;
using duetos::arch::TightDescentObserve;
using duetos::arch::TightDescentState;

static_assert(kTightDescentBytes > 32 && kTightDescentBytes < 0x5000, "test steps assume a window in (32, 0x5000)");
static_assert(kMaxTightRecursion >= 2, "test assumes a threshold of at least 2");

// A genuine single-stack fault loop (each frame window/2 lower, none returns)
// trips exactly when the run passes kMaxTightRecursion.
void TestGenuineLoopTrips()
{
    TightDescentState s{};
    const u64 step = kTightDescentBytes / 2;
    u64 frame = 0x7F0000;
    u64 run = 0;
    for (u64 i = 0; i <= kMaxTightRecursion; ++i)
    {
        run = TightDescentObserve(s, frame, kTightDescentBytes);
        EXPECT_TRUE(run <= kMaxTightRecursion);
        frame -= step;
    }
    run = TightDescentObserve(s, frame, kTightDescentBytes);
    EXPECT_EQ(run, kMaxTightRecursion + 1);
}

// The DP-25 boot-thread shape: one task's stack deepening by window/2 per
// IRQ, each IRQ returning before the next. The pre-fix detector (no forget)
// trips on this sequence; with the forget on return it never counts.
void TestSequentialDeepeningDoesNotTrip()
{
    TightDescentState no_forget{};
    TightDescentState with_forget{};
    u64 frame = 0x7F0000;
    u64 no_forget_max = 0;
    for (u64 i = 0; i < 4 * (kMaxTightRecursion + 1); ++i)
    {
        const u64 a = TightDescentObserve(no_forget, frame, kTightDescentBytes);
        no_forget_max = (a > no_forget_max) ? a : no_forget_max;
        EXPECT_EQ(TightDescentObserve(with_forget, frame, kTightDescentBytes), 0u);
        TightDescentForget(with_forget);
        frame -= kTightDescentBytes / 2;
    }
    // Scenario sanity: without the forget step this is a false positive.
    EXPECT_TRUE(no_forget_max > kMaxTightRecursion);
}

// A nested-IRQ storm (no dispatch returns before the next nests) still trips.
void TestNestedStormStillTrips()
{
    TightDescentState s{};
    u64 frame = 0x7F0000;
    u64 run = 0;
    for (u64 i = 0; i <= kMaxTightRecursion + 1; ++i)
    {
        run = TightDescentObserve(s, frame, kTightDescentBytes);
        frame -= kTightDescentBytes / 2;
    }
    EXPECT_TRUE(run > kMaxTightRecursion);
}

// Two CPUs alternate; the merged sequence descends by window/4 per trap, so a
// single shared state trips although neither CPU nests more than
// kMaxTightRecursion times. Per-CPU state never trips on the same sequence.
void TestCrossCpuInterleaveDoesNotTrip()
{
    const u64 step = kTightDescentBytes / 4;
    const u64 observations = 2 * (kMaxTightRecursion + 1);
    TightDescentState shared{};
    TightDescentState per_cpu[2]{};
    u64 frame = 0x7F0000;
    u64 shared_max = 0;
    u64 per_cpu_max = 0;
    for (u64 i = 0; i < observations; ++i)
    {
        const u64 a = TightDescentObserve(shared, frame, kTightDescentBytes);
        const u64 b = TightDescentObserve(per_cpu[i % 2], frame, kTightDescentBytes);
        shared_max = (a > shared_max) ? a : shared_max;
        per_cpu_max = (b > per_cpu_max) ? b : per_cpu_max;
        frame -= step;
    }
    EXPECT_TRUE(shared_max > kMaxTightRecursion); // pre-DP-25 shape
    EXPECT_TRUE(per_cpu_max <= kMaxTightRecursion);
}

// A fault loop in the dispatcher prologue (before the IRQ nest scope, e.g.
// the cancellation guard or the RIP-integrity guard constructors) never
// returns, so no forget runs between the frames: it still trips. A nest-depth
// gate would have missed it.
void TestPrologueLoopTrips()
{
    TightDescentState s{};
    u64 frame = 0x900000;
    u64 max_run = 0;
    for (u64 i = 0; i < kMaxTightRecursion + 4; ++i)
    {
        const u64 r = TightDescentObserve(s, frame, kTightDescentBytes);
        max_run = (r > max_run) ? r : max_run;
        frame -= 0x1290; // one TrapDispatch frame (UBSAN debug) per fault
    }
    EXPECT_TRUE(max_run > kMaxTightRecursion);
}

// A single inject-style kernel fault on a task stack (one trap, returns)
// leaves the state clean: the next trap seeds a fresh run.
void TestSingleTrapThenReturnResets()
{
    TightDescentState s{};
    for (u64 i = 0; i < kMaxTightRecursion; ++i)
    {
        (void)TightDescentObserve(s, 0x7F0000 - i * 0x100, kTightDescentBytes);
    }
    EXPECT_EQ(s.run, kMaxTightRecursion - 1);
    TightDescentForget(s);
    EXPECT_EQ(s.run, 0u);
    EXPECT_EQ(s.last_frame, 0u);
    EXPECT_EQ(TightDescentObserve(s, 0x7E0000, kTightDescentBytes), 0u);
}

void TestResets()
{
    TightDescentState s{};
    EXPECT_EQ(TightDescentObserve(s, 0x5000, kTightDescentBytes), 0u);      // first observation
    EXPECT_EQ(TightDescentObserve(s, 0x5000 - 16, kTightDescentBytes), 1u); // tight descent
    EXPECT_EQ(TightDescentObserve(s, 0x5000 - 16, kTightDescentBytes), 0u); // equal frame resets
    EXPECT_EQ(TightDescentObserve(s, 0x5000 - 32, kTightDescentBytes), 1u);
    EXPECT_EQ(TightDescentObserve(s, 0x6000, kTightDescentBytes), 0u); // higher frame resets
    EXPECT_EQ(TightDescentObserve(s, 0x6000 - kTightDescentBytes, kTightDescentBytes),
              0u); // a descent of exactly the window resets
}

} // namespace

int main()
{
    TestGenuineLoopTrips();
    TestSequentialDeepeningDoesNotTrip();
    TestNestedStormStillTrips();
    TestCrossCpuInterleaveDoesNotTrip();
    TestPrologueLoopTrips();
    TestSingleTrapThenReturnResets();
    TestResets();
    return ::duetos_host_test::finish_main("trap_tight_descent_dp25");
}
