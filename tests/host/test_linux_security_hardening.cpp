/*
 * Hosted unit tests for Linux subsystem, scheduler, and sync security hardening.
 *
 * Covers pure freestanding security invariants in:
 *   - kernel/subsystems/linux/signal_deliver.h (C1 canonical user-VA validation,
 *     clone/clone3 stack overflow checks, sigreturn RIP/RSP validation,
 *     C2 vmsplice iov bounds & byte cap, H2 per-TID signal frame stack isolation)
 *   - kernel/sync/rcu.h (H6 per-CPU SMP quiescent-state grace-period tracking)
 */

#include "host_test_helper.h"
#include "subsystems/linux/signal_deliver.h"
#include "sync/rcu.h"

#include <cstdint>

using namespace duetos;
using namespace duetos::subsystems::linux::internal;
using namespace duetos::sync;

namespace
{

void TestC1CanonicalAndSigactionValidation()
{
    // Exact lower-half canonical boundary.
    EXPECT_TRUE(LinuxIsCanonicalUserVa(0));
    EXPECT_TRUE(LinuxIsCanonicalUserVa(0x0000000000401000ULL));
    EXPECT_TRUE(LinuxIsCanonicalUserVa(0x00007FFFFFFFFFFFULL));

    // Non-canonical hole and kernel half must be rejected.
    EXPECT_FALSE(LinuxIsCanonicalUserVa(kLinuxUserHalfLimit));
    EXPECT_FALSE(LinuxIsCanonicalUserVa(0x0000800000000001ULL));
    EXPECT_FALSE(LinuxIsCanonicalUserVa(0x4141414141414141ULL));
    EXPECT_FALSE(LinuxIsCanonicalUserVa(0xFFFF800000000000ULL));
    EXPECT_FALSE(LinuxIsCanonicalUserVa(0xFFFFFFFF80100000ULL));
    EXPECT_FALSE(LinuxIsCanonicalUserVa(~u64{0}));

    // sigaction handler: SIG_DFL (0), SIG_IGN (1), or canonical user VA.
    EXPECT_TRUE(LinuxValidateSigactionHandler(0));
    EXPECT_TRUE(LinuxValidateSigactionHandler(1));
    EXPECT_TRUE(LinuxValidateSigactionHandler(0x0000000000402000ULL));
    EXPECT_FALSE(LinuxValidateSigactionHandler(0x4141414141414141ULL));
    EXPECT_FALSE(LinuxValidateSigactionHandler(0xFFFFFFFF80000000ULL));

    // sigaction restorer: checked whenever SA_RESTORER is set and VA != 0.
    EXPECT_TRUE(LinuxValidateSigactionRestorer(0, 0x4141414141414141ULL));
    EXPECT_TRUE(LinuxValidateSigactionRestorer(kLinuxSaRestorerFlag, 0));
    EXPECT_TRUE(LinuxValidateSigactionRestorer(kLinuxSaRestorerFlag, 0x00007FFF00001000ULL));
    EXPECT_FALSE(LinuxValidateSigactionRestorer(kLinuxSaRestorerFlag, 0x0000800000000000ULL));
    EXPECT_FALSE(LinuxValidateSigactionRestorer(kLinuxSaRestorerFlag, 0x5555555555555555ULL));
    EXPECT_FALSE(LinuxValidateSigactionRestorer(kLinuxSaRestorerFlag, 0xFFFFFFFF80001000ULL));

    // rt_sigreturn restored RIP and RSP must both be canonical user VAs.
    EXPECT_TRUE(LinuxValidateSigreturnAddresses(0x0000000000401234ULL, 0x00007FFFFFFFE000ULL));
    EXPECT_FALSE(LinuxValidateSigreturnAddresses(0x4141414141414141ULL, 0x00007FFFFFFFE000ULL));
    EXPECT_FALSE(LinuxValidateSigreturnAddresses(0x0000000000401234ULL, 0x4141414141414141ULL));
    EXPECT_FALSE(LinuxValidateSigreturnAddresses(0xFFFFFFFF80001000ULL, 0x00007FFFFFFFE000ULL));
    EXPECT_FALSE(LinuxValidateSigreturnAddresses(0x0000000000401234ULL, 0xFFFF800000001000ULL));
}

void TestC1CloneAndClone3StackValidation()
{
    // clone() child_stack must be non-zero and a canonical user VA. Alignment is
    // not checked: musl's __clone passes (top & -16) - 8 (8 mod 16).
    EXPECT_FALSE(LinuxValidateCloneStack(0));
    EXPECT_TRUE(LinuxValidateCloneStack(0x00007FFFFFFFE008ULL));
    EXPECT_TRUE(LinuxValidateCloneStack(0x00007FFFFFFFE000ULL));
    EXPECT_FALSE(LinuxValidateCloneStack(0x0000800000000000ULL));
    EXPECT_FALSE(LinuxValidateCloneStack(0x4141414141414140ULL));
    EXPECT_FALSE(LinuxValidateCloneStack(0xFFFFFFFF80001000ULL));

    // clone3() fork-style (0, 0) yields 0.
    u64 top = 123;
    EXPECT_TRUE(LinuxComputeClone3StackTop(0, 0, &top));
    EXPECT_EQ(top, 0u);

    // Valid user stack region.
    EXPECT_TRUE(LinuxComputeClone3StackTop(0x0000700000000000ULL, 0x10000ULL, &top));
    EXPECT_EQ(top, 0x0000700000010000ULL);
    EXPECT_TRUE(LinuxValidateCloneStack(top));

    // Null base with nonzero size must be rejected.
    EXPECT_FALSE(LinuxComputeClone3StackTop(0, 0x10000ULL, &top));
    // Non-canonical base must be rejected.
    EXPECT_FALSE(LinuxComputeClone3StackTop(0x0000800000000000ULL, 0x1000ULL, &top));
    // Reaching or crossing kLinuxUserHalfLimit must be rejected.
    EXPECT_FALSE(LinuxComputeClone3StackTop(0x00007FFFFFFF0000ULL, 0x10000ULL, &top));
    EXPECT_FALSE(LinuxComputeClone3StackTop(0x00007FFFFFFF0000ULL, 0x20000ULL, &top));
    // Unsigned u64 wraparound back into canonical lower half must be rejected.
    EXPECT_FALSE(LinuxComputeClone3StackTop(0x0000700000000000ULL, 0xFFFF900000010000ULL, &top));
    EXPECT_FALSE(LinuxComputeClone3StackTop(0x0000000000100000ULL, ~u64{0}, &top));
    EXPECT_FALSE(LinuxComputeClone3StackTop(0x0000000000100000ULL, 0x1000ULL, nullptr));
}

void TestC2VmspliceBoundsAndCap()
{
    u64 addr = 0;

    // Valid iov array entries.
    EXPECT_TRUE(LinuxVmspliceIovAddress(0x0000000000500000ULL, 0, 4, &addr));
    EXPECT_EQ(addr, 0x0000000000500000ULL);
    EXPECT_TRUE(LinuxVmspliceIovAddress(0x0000000000500000ULL, 3, 4, &addr));
    EXPECT_EQ(addr, 0x0000000000500030ULL);

    // Reject nr_segs > kLinuxVmspliceMaxSegs (1024), OOB index, null base,
    // non-canonical base, and boundary-crossing iov elements.
    EXPECT_FALSE(LinuxVmspliceIovAddress(0x0000000000500000ULL, 0, kLinuxVmspliceMaxSegs + 1, &addr));
    EXPECT_FALSE(LinuxVmspliceIovAddress(0x0000000000500000ULL, 4, 4, &addr));
    EXPECT_FALSE(LinuxVmspliceIovAddress(0, 0, 1, &addr));
    EXPECT_FALSE(LinuxVmspliceIovAddress(0x0000800000000000ULL, 0, 1, &addr));
    EXPECT_FALSE(LinuxVmspliceIovAddress(kLinuxUserHalfLimit - 8ULL, 0, 1, &addr));
    EXPECT_TRUE(LinuxVmspliceIovAddress(kLinuxUserHalfLimit - 16ULL, 0, 1, &addr));
    EXPECT_FALSE(LinuxVmspliceIovAddress(kLinuxUserHalfLimit - 16ULL, 1, 2, &addr));

    // Per-call transfer cap prevents UINT64_MAX livelock / i64 overflow.
    EXPECT_EQ(LinuxVmspliceClampChunk(0, ~u64{0}), kLinuxVmspliceMaxBytes);
    EXPECT_EQ(LinuxVmspliceClampChunk(0, 128), 128u);
    EXPECT_EQ(LinuxVmspliceClampChunk(kLinuxVmspliceMaxBytes - 10, 4096), 10u);
    EXPECT_EQ(LinuxVmspliceClampChunk(kLinuxVmspliceMaxBytes, 1), 0u);
    EXPECT_EQ(LinuxVmspliceClampChunk(kLinuxVmspliceMaxBytes + 100, 1), 0u);
}

void TestH2PerTidSignalFrameStackIsolation()
{
    constexpr u32 kCap = 8;
    u64 vas[kCap] = {};
    u64 tids[kCap] = {};
    u32 depth = 0;

    // Interleaved pushes from sibling CLONE_THREAD tasks (tid 10 and tid 20).
    EXPECT_TRUE(LinuxSignalFrameSlotPush(vas, tids, &depth, kCap, 10, 0x1000));
    EXPECT_TRUE(LinuxSignalFrameSlotPush(vas, tids, &depth, kCap, 20, 0x2000));
    EXPECT_TRUE(LinuxSignalFrameSlotPush(vas, tids, &depth, kCap, 10, 0x1100));
    EXPECT_EQ(depth, 3u);

    // Unrelated thread 30 cannot pop or hijack thread 10/20's frames.
    u64 taken = 0;
    EXPECT_FALSE(LinuxSignalFrameSlotTake(vas, tids, &depth, 30, &taken));
    EXPECT_EQ(depth, 3u);

    // Thread 10 pops LIFO (0x1100, then 0x1000) without disturbing thread 20.
    EXPECT_TRUE(LinuxSignalFrameSlotTake(vas, tids, &depth, 10, &taken));
    EXPECT_EQ(taken, 0x1100ULL);
    EXPECT_EQ(depth, 2u);

    EXPECT_TRUE(LinuxSignalFrameSlotTake(vas, tids, &depth, 10, &taken));
    EXPECT_EQ(taken, 0x1000ULL);
    EXPECT_EQ(depth, 1u);

    // Thread 10 now has no frames left; it MUST NOT steal thread 20's 0x2000.
    EXPECT_FALSE(LinuxSignalFrameSlotTake(vas, tids, &depth, 10, &taken));
    EXPECT_EQ(depth, 1u);

    // Thread 20 pops its own frame cleanly.
    EXPECT_TRUE(LinuxSignalFrameSlotTake(vas, tids, &depth, 20, &taken));
    EXPECT_EQ(taken, 0x2000ULL);
    EXPECT_EQ(depth, 0u);

    // Exhaust capacity -> push fails closed at cap without clobbering existing entries.
    for (u32 i = 0; i < kCap; ++i)
    {
        EXPECT_TRUE(LinuxSignalFrameSlotPush(vas, tids, &depth, kCap, 10, 0x3000 + i * 0x100));
    }
    EXPECT_FALSE(LinuxSignalFrameSlotPush(vas, tids, &depth, kCap, 10, 0x9999));
    EXPECT_EQ(depth, kCap);
    EXPECT_TRUE(LinuxSignalFrameSlotTake(vas, tids, &depth, 10, &taken));
    EXPECT_EQ(taken, 0x3000ULL + (kCap - 1) * 0x100ULL);
}

void TestH6RcuPerCpuGracePeriodTracking()
{
    // 1. Single-CPU UP (mirrors boot RcuSelfTest before SmpStartAps).
    {
        RcuGraceTracker<8> rcu{};
        const bool up_online[8] = {true};
        const u64 gp1 = rcu.RequestGracePeriodLocked(up_online, 1);
        EXPECT_EQ(gp1, 1u);
        EXPECT_FALSE(rcu.AdvanceGracePeriodLocked(up_online, 1));
        EXPECT_FALSE(rcu.IsGraceCompleted(gp1));

        rcu.RecordQuiescentTick(0);
        EXPECT_TRUE(rcu.AdvanceGracePeriodLocked(up_online, 1));
        EXPECT_TRUE(rcu.IsGraceCompleted(gp1));
    }

    // 2. 4-CPU SMP: rapid ticks on CPU 0 must NEVER complete a grace period
    // while CPUs 1..3 have not passed a quiescent state.
    {
        RcuGraceTracker<8> rcu{};
        const bool smp4[8] = {true, true, true, true};
        const u64 gp1 = rcu.RequestGracePeriodLocked(smp4, 4);
        EXPECT_EQ(gp1, 1u);

        for (u32 i = 0; i < 64; ++i)
        {
            rcu.RecordQuiescentTick(0);
            EXPECT_FALSE(rcu.AdvanceGracePeriodLocked(smp4, 4));
            EXPECT_FALSE(rcu.IsGraceCompleted(gp1));
        }

        // A second callback queued while GP 1 is in progress MUST wait for GP 2
        // (CPU 0 already ticked for GP 1 before this enqueue).
        const u64 gp2 = rcu.RequestGracePeriodLocked(smp4, 4);
        EXPECT_EQ(gp2, 2u);

        // CPUs 1 and 2 tick — CPU 3 still hasn't -> GP 1 still incomplete.
        rcu.RecordQuiescentTick(1);
        rcu.RecordQuiescentTick(2);
        EXPECT_FALSE(rcu.AdvanceGracePeriodLocked(smp4, 4));
        EXPECT_FALSE(rcu.IsGraceCompleted(gp1));

        // CPU 3 ticks -> GP 1 completes AND GP 2 automatically starts.
        rcu.RecordQuiescentTick(3);
        EXPECT_TRUE(rcu.AdvanceGracePeriodLocked(smp4, 4));
        EXPECT_TRUE(rcu.IsGraceCompleted(gp1));
        EXPECT_FALSE(rcu.IsGraceCompleted(gp2));

        // GP 2 requires fresh ticks from ALL 4 online CPUs (including CPU 0).
        rcu.RecordQuiescentTick(1);
        rcu.RecordQuiescentTick(2);
        rcu.RecordQuiescentTick(3);
        EXPECT_FALSE(rcu.AdvanceGracePeriodLocked(smp4, 4));
        EXPECT_FALSE(rcu.IsGraceCompleted(gp2));

        rcu.RecordQuiescentTick(0);
        EXPECT_TRUE(rcu.AdvanceGracePeriodLocked(smp4, 4));
        EXPECT_TRUE(rcu.IsGraceCompleted(gp2));
    }

    // 3. Offline / unbooted CPU slots must not stall grace periods.
    {
        RcuGraceTracker<8> rcu{};
        const bool sparse_online[8] = {true, false, true, false};
        const u64 gp1 = rcu.RequestGracePeriodLocked(sparse_online, 4);
        rcu.RecordQuiescentTick(0);
        EXPECT_FALSE(rcu.AdvanceGracePeriodLocked(sparse_online, 4));
        rcu.RecordQuiescentTick(2);
        EXPECT_TRUE(rcu.AdvanceGracePeriodLocked(sparse_online, 4));
        EXPECT_TRUE(rcu.IsGraceCompleted(gp1));
    }
}

} // namespace

int main()
{
    TestC1CanonicalAndSigactionValidation();
    TestC1CloneAndClone3StackValidation();
    TestC2VmspliceBoundsAndCap();
    TestH2PerTidSignalFrameStackIsolation();
    TestH6RcuPerCpuGracePeriodTracking();
    return duetos_host_test::finish_main("linux_security_hardening");
}
