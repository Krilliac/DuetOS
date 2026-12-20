// SPDX-License-Identifier: MIT
//
// L21b (core-diag-util:pmu-bridge-no-cpu-pid-frames): the PMU NMI sampler's
// bounded frame-pointer walk, diag::PerfWalkFramePointers (header-inline in
// kernel/diag/perf_profile.h, the same code the NMI handler runs).
//
// The walk runs in NMI context, where a #PF's iretq would unmask NMIs, so it
// must never read outside the [lo, hi) range the caller proved mapped. It
// must also stop when rbp is not a frame pointer (an asm stub or a prologue
// was interrupted): the saved "return address" is then not kernel text, and
// recording it would put stack garbage into the profile. The fake stack below
// is a host array; ASan flags any read outside it.

#include "host_test_helper.h"

#include "diag/perf_profile.h"
#include "util/types.h"

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::diag::kPerfMaxCallers;
using duetos::diag::PerfWalkFramePointers;

constexpr u64 kTextLo = 0xFFFFFFFF80000000ULL;
constexpr u64 kTextHi = 0xFFFFFFFF80100000ULL;
constexpr u64 kRet1 = kTextLo + 0x1111;
constexpr u64 kRet2 = kTextLo + 0x2222;
constexpr u64 kRet3 = kTextLo + 0x3333;

alignas(16) u64 g_stack[64];

u64 Addr(u32 slot)
{
    return reinterpret_cast<u64>(&g_stack[slot]);
}

// Three linked frames: [8] -> [20] -> [40]; [40]'s saved rbp points past the
// top of the range, which ends the walk.
void BuildChain()
{
    for (u64& w : g_stack)
    {
        w = 0;
    }
    g_stack[8] = Addr(20);
    g_stack[9] = kRet1;
    g_stack[20] = Addr(40);
    g_stack[21] = kRet2;
    g_stack[40] = Addr(63) + 64; // outside [lo, hi)
    g_stack[41] = kRet3;
}

void TestWalksChain()
{
    BuildChain();
    const u64 lo = Addr(0);
    const u64 hi = Addr(0) + sizeof(g_stack);
    u64 out[kPerfMaxCallers] = {};
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 3u);
    EXPECT_EQ(out[0], kRet1);
    EXPECT_EQ(out[1], kRet2);
    EXPECT_EQ(out[2], kRet3);
    // Cap.
    u64 two[2] = {};
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, two, 2u), 2u);
    EXPECT_EQ(two[1], kRet2);
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, two, 0u), 0u);
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, nullptr, 2u), 0u);
}

void TestRefusesBadStart()
{
    BuildChain();
    const u64 lo = Addr(0);
    const u64 hi = Addr(0) + sizeof(g_stack);
    u64 out[kPerfMaxCallers] = {};
    EXPECT_EQ(PerfWalkFramePointers(Addr(8) + 4, lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 0u);  // misaligned
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), Addr(9), hi, kTextLo, kTextHi, out, kPerfMaxCallers), 0u); // below lo
    EXPECT_EQ(PerfWalkFramePointers(hi - 8, lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 0u); // frame crosses hi
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, lo + 8, kTextLo, kTextHi, out, kPerfMaxCallers), 0u); // < 16 B
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), hi, lo, kTextLo, kTextHi, out, kPerfMaxCallers), 0u);     // hi < lo
    // The range ends exactly at frame 1's top: frame 0 and 1 are read, the
    // walk then refuses [40] because it lies at or above hi.
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, Addr(22), kTextLo, kTextHi, out, kPerfMaxCallers), 2u);
}

void TestStopsOnNonTextReturn()
{
    // The NMI interrupted code that does not keep rbp as a frame pointer:
    // [8] looks like a frame but its "return address" is a stack value.
    BuildChain();
    const u64 lo = Addr(0);
    const u64 hi = Addr(0) + sizeof(g_stack);
    u64 out[kPerfMaxCallers] = {};
    g_stack[21] = Addr(30); // data, not text
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 1u);
    EXPECT_EQ(out[0], kRet1);
    g_stack[9] = 0; // zero return address: also not text
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 0u);
    g_stack[9] = kTextHi; // one past the end of text
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 0u);
    g_stack[9] = kTextLo; // first byte of text is text
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 1u);
}

void TestStopsOnNonAscendingChain()
{
    BuildChain();
    const u64 lo = Addr(0);
    const u64 hi = Addr(0) + sizeof(g_stack);
    u64 out[kPerfMaxCallers] = {};
    g_stack[20] = Addr(8); // loops back down
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 2u);
    g_stack[20] = Addr(20); // self loop
    EXPECT_EQ(PerfWalkFramePointers(Addr(8), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), 2u);
    // A deep chain never exceeds the cap even when every frame is valid.
    for (u32 i = 0; i + 2 < 64; i += 2)
    {
        g_stack[i] = Addr(i + 2);
        g_stack[i + 1] = kTextLo + i;
    }
    EXPECT_EQ(PerfWalkFramePointers(Addr(0), lo, hi, kTextLo, kTextHi, out, kPerfMaxCallers), kPerfMaxCallers);
    EXPECT_EQ(out[kPerfMaxCallers - 1], kTextLo + 2 * (kPerfMaxCallers - 1));
}

} // namespace

int main()
{
    static_assert(sizeof(duetos::diag::PerfSample) == 80, "perf ring slot layout");
    TestWalksChain();
    TestRefusesBadStart();
    TestStopsOnNonTextReturn();
    TestStopsOnNonAscendingChain();
    return duetos_host_test::finish_main("perf_frames_l21b");
}
