// SPDX-License-Identifier: MIT
//
// Host tests for Win32 secondary thread guarded stack planning, permanent
// inter-slot guard gaps, dwStackSize clamping, and slot reclamation.

#include "host_test_helper.h"

#include "proc/user_stack.h"

#include <cstdint>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::core::kUserStackCommitMinPages;
using duetos::core::kUserStackGrowStep;
using duetos::core::kUserStackGuardPages;
using duetos::core::kUserStackReserveMax;
using duetos::core::kUserStackReserveMin;
using duetos::core::kUserStackSlotGapPages;
using duetos::core::kUserStackThreadArenaBase;
using duetos::core::kUserStackThreadArenaLimit;
using duetos::core::UserStackArena;
using duetos::core::UserStackClassify;
using duetos::core::UserStackFault;
using duetos::core::UserStackPlanThreadAt;
using duetos::core::UserStackPlanThreadReserveBytes;
using duetos::core::UserStackRange;
using duetos::core::UserStackRangeIsValid;
using duetos::core::UserStackRangesDisjoint;
using duetos::core::UserStackThreadSlotFootprint;

constexpr u64 kPage = kUserStackGrowStep;
constexpr u64 kInitialCommit = kUserStackCommitMinPages * kPage;
constexpr u64 kErrNotPresentWrite = 0x2ULL | 0x4ULL;

struct FakeAsReservations
{
    static constexpr u32 kCap = 64;
    struct Entry
    {
        bool active;
        u64 lo;
        u64 hi;
    };
    Entry entries[kCap]{};

    bool Reserve(u64 lo, u64 hi)
    {
        if (lo >= hi)
        {
            return false;
        }
        for (u32 i = 0; i < kCap; ++i)
        {
            if (entries[i].active && !(hi <= entries[i].lo || lo >= entries[i].hi))
            {
                return false;
            }
        }
        for (u32 i = 0; i < kCap; ++i)
        {
            if (!entries[i].active)
            {
                entries[i] = Entry{true, lo, hi};
                return true;
            }
        }
        return false;
    }

    bool Release(u64 lo, u64 hi)
    {
        for (u32 i = 0; i < kCap; ++i)
        {
            if (entries[i].active && entries[i].lo == lo && entries[i].hi == hi)
            {
                entries[i] = Entry{false, 0, 0};
                return true;
            }
        }
        return false;
    }

    u32 ActiveCount() const
    {
        u32 n = 0;
        for (u32 i = 0; i < kCap; ++i)
        {
            if (entries[i].active)
            {
                ++n;
            }
        }
        return n;
    }
};

void TestThreadReserveSizingAndClamping()
{
    bool clamped = true;
    EXPECT_EQ(UserStackPlanThreadReserveBytes(0, &clamped), kUserStackReserveMin);
    EXPECT_FALSE(clamped);

    EXPECT_EQ(UserStackPlanThreadReserveBytes(1, &clamped), kUserStackReserveMin);
    EXPECT_TRUE(clamped);

    EXPECT_EQ(UserStackPlanThreadReserveBytes(kUserStackReserveMin, &clamped), kUserStackReserveMin);
    EXPECT_FALSE(clamped);

    EXPECT_EQ(UserStackPlanThreadReserveBytes(kUserStackReserveMin + 1, &clamped), kUserStackReserveMin + kPage);
    EXPECT_TRUE(clamped);

    const u64 one_mib = 1024ULL * 1024ULL;
    EXPECT_EQ(UserStackPlanThreadReserveBytes(one_mib, &clamped), one_mib);
    EXPECT_FALSE(clamped);

    EXPECT_EQ(UserStackPlanThreadReserveBytes(kUserStackReserveMax, &clamped), kUserStackReserveMax);
    EXPECT_FALSE(clamped);

    EXPECT_EQ(UserStackPlanThreadReserveBytes(kUserStackReserveMax + 1, &clamped), kUserStackReserveMax);
    EXPECT_TRUE(clamped);

    EXPECT_EQ(UserStackPlanThreadReserveBytes(~0ULL, &clamped), kUserStackReserveMax);
    EXPECT_TRUE(clamped);
}

void TestSlotPlanHasPermanentInterSlotGuardGap()
{
    bool clamped = true;
    const u64 slot0_lo = kUserStackThreadArenaBase;
    const UserStackRange r0 = UserStackPlanThreadAt(slot0_lo, 0, kInitialCommit, &clamped);
    EXPECT_FALSE(clamped);
    EXPECT_TRUE(UserStackRangeIsValid(r0));

    const u64 gap_bytes = kUserStackSlotGapPages * kPage;
    EXPECT_EQ(r0.guard_lo, slot0_lo + gap_bytes);
    EXPECT_EQ(r0.reserve_lo, r0.guard_lo + kUserStackGuardPages * kPage);
    EXPECT_EQ(r0.top, slot0_lo + UserStackThreadSlotFootprint(0, nullptr));

    const u64 slot1_lo = r0.top;
    const UserStackRange r1 = UserStackPlanThreadAt(slot1_lo, 128ULL * 1024ULL, kInitialCommit, &clamped);
    EXPECT_FALSE(clamped);
    EXPECT_TRUE(UserStackRangeIsValid(r1));
    EXPECT_TRUE(UserStackRangesDisjoint(r0, r1));
    EXPECT_EQ(r0.top + gap_bytes, r1.guard_lo);
    EXPECT_TRUE(r1.guard_lo > r0.top);

    // Every page inside the inter-slot gap [r0.top, r1.guard_lo) must be
    // classified as NotStack for both threads so no fault can map it.
    for (u64 p = r0.top; p < r1.guard_lo; p += kPage)
    {
        EXPECT_EQ(UserStackClassify(r0, p + 8, kErrNotPresentWrite, r0.commit_lo + 16), UserStackFault::NotStack);
        EXPECT_EQ(UserStackClassify(r1, p + 8, kErrNotPresentWrite, r1.commit_lo + 16), UserStackFault::NotStack);
    }

    // Arena limit keeps at least kUserStackSlotGapPages unmapped below the main TEB.
    EXPECT_EQ(kUserStackThreadArenaLimit + gap_bytes, 0x70000000ULL);
}

void TestGuardTakenCommitDoesNotBridgeToSiblingStack()
{
    UserStackRange r0 = UserStackPlanThreadAt(kUserStackThreadArenaBase, 0, kInitialCommit);
    UserStackRange r1 = UserStackPlanThreadAt(r0.top, 0, kInitialCommit);
    EXPECT_TRUE(UserStackRangeIsValid(r0));
    EXPECT_TRUE(UserStackRangeIsValid(r1));

    // Thread 1 recurses down to reserve_lo, then triggers its one-shot SEH
    // guard fault which flips guard_taken=true and maps [guard_lo, reserve_lo).
    r1.commit_lo = r1.reserve_lo;
    EXPECT_EQ(UserStackClassify(r1, r1.reserve_lo - 16, kErrNotPresentWrite, r1.reserve_lo + 32),
              UserStackFault::Guard);
    r1.guard_taken = true;

    // A second overflow below r1.guard_lo lands in the permanent unmapped
    // inter-slot gap [r0.top, r1.guard_lo) and must be rejected as NotStack,
    // leaving r0's mapped writable stack completely isolated.
    EXPECT_EQ(UserStackClassify(r1, r1.guard_lo - 8, kErrNotPresentWrite, r1.guard_lo + 32), UserStackFault::NotStack);
    EXPECT_EQ(UserStackClassify(r0, r1.guard_lo - 8, kErrNotPresentWrite, r1.guard_lo + 32), UserStackFault::NotStack);
    EXPECT_EQ(UserStackClassify(r0, r0.top - 8, kErrNotPresentWrite, r1.guard_lo + 32), UserStackFault::NotStack);
}

void TestArenaReclaimsAcrossOver2000CyclesWithoutExhaustion()
{
    UserStackArena arena{};
    arena.Init();
    FakeAsReservations fake_as{};
    const u64 default_footprint = UserStackThreadSlotFootprint(0, nullptr);

    for (u32 iter = 0; iter < 2500; ++iter)
    {
        u64 slot_lo = 0;
        UserStackRange stack{};
        EXPECT_TRUE(arena.AllocateWithProbe(
            0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slot_lo, &stack));
        EXPECT_EQ(slot_lo, kUserStackThreadArenaBase);
        EXPECT_EQ(stack.guard_lo, kUserStackThreadArenaBase + kUserStackSlotGapPages * kPage);
        EXPECT_EQ(stack.top, kUserStackThreadArenaBase + default_footprint);

        // Demand growth inside the reclaimed slot stays confined to its reserve.
        EXPECT_EQ(UserStackClassify(stack, stack.commit_lo - 8, kErrNotPresentWrite, stack.commit_lo + 64),
                  UserStackFault::Grow);
        EXPECT_EQ(UserStackClassify(stack, stack.guard_lo - 8, kErrNotPresentWrite, stack.guard_lo + 64),
                  UserStackFault::NotStack);

        EXPECT_TRUE(arena.MarkReclaimable(slot_lo));
        EXPECT_TRUE(fake_as.Release(stack.guard_lo, stack.top));
    }

    EXPECT_EQ(arena.bump_cursor, kUserStackThreadArenaBase + default_footprint);
    EXPECT_EQ(arena.count, 1u);
    EXPECT_EQ(fake_as.ActiveCount(), 0u);
}

void TestArenaSkipsPendingReaperSlotAndReclaimsLater()
{
    UserStackArena arena{};
    arena.Init();
    FakeAsReservations fake_as{};

    u64 slot_a = 0;
    UserStackRange range_a{};
    EXPECT_TRUE(arena.AllocateWithProbe(
        0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slot_a, &range_a));

    u64 slot_b = 0;
    UserStackRange range_b{};
    EXPECT_TRUE(arena.AllocateWithProbe(
        0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slot_b, &range_b));
    EXPECT_EQ(slot_b, range_a.top);

    // Thread A has exited in ProcessPublishWin32ThreadExit (slot is Reclaimable),
    // but ReaperMain has NOT yet released range_a from AddressSpace.
    EXPECT_TRUE(arena.MarkReclaimable(slot_a));

    // Spawning Thread C must probe A, observe the AS conflict, abort A back to
    // Reclaimable without corrupting A, and bump-allocate C cleanly after B.
    u64 slot_c = 0;
    UserStackRange range_c{};
    EXPECT_TRUE(arena.AllocateWithProbe(
        0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slot_c, &range_c));
    EXPECT_EQ(slot_c, range_b.top);
    EXPECT_TRUE(UserStackRangesDisjoint(range_a, range_c));
    EXPECT_TRUE(UserStackRangesDisjoint(range_b, range_c));

    // Now ReaperMain finishes releasing A; Thread D immediately reuses slot_a.
    EXPECT_TRUE(fake_as.Release(range_a.guard_lo, range_a.top));
    u64 slot_d = 0;
    UserStackRange range_d{};
    EXPECT_TRUE(arena.AllocateWithProbe(
        0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slot_d, &range_d));
    EXPECT_EQ(slot_d, slot_a);
    EXPECT_EQ(range_d.top, range_a.top);
    EXPECT_TRUE(UserStackRangesDisjoint(range_d, range_b));
    EXPECT_TRUE(UserStackRangesDisjoint(range_d, range_c));
}

void TestArenaCoalescesAdjacentRunsAndSplitsOversizedSlot()
{
    UserStackArena arena{};
    arena.Init();
    FakeAsReservations fake_as{};

    u64 s0 = 0;
    u64 s1 = 0;
    u64 s2 = 0;
    UserStackRange r0{};
    UserStackRange r1{};
    UserStackRange r2{};
    EXPECT_TRUE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s0, &r0));
    EXPECT_TRUE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s1, &r1));
    EXPECT_TRUE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s2, &r2));
    const u64 high_water = arena.bump_cursor;

    // Exit and reap slots 0 and 1 (two adjacent 64 KiB slots = 192 KiB span).
    EXPECT_TRUE(arena.MarkReclaimable(s0));
    EXPECT_TRUE(arena.MarkReclaimable(s1));
    EXPECT_TRUE(fake_as.Release(r0.guard_lo, r0.top));
    EXPECT_TRUE(fake_as.Release(r1.guard_lo, r1.top));

    // Request a 128 KiB stack (160 KiB footprint < 192 KiB span across s0+s1):
    // must coalesce/consume [s0, r_big.top) without advancing bump_cursor, and
    // preserve the leftover Reclaimable tail strictly disjoint from s2.
    const u64 big_reserve = 128ULL * 1024ULL;
    u64 s_big = 0;
    UserStackRange r_big{};
    EXPECT_TRUE(arena.AllocateWithProbe(
        big_reserve, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s_big, &r_big));
    EXPECT_EQ(s_big, s0);
    EXPECT_EQ(arena.bump_cursor, high_water);
    EXPECT_TRUE(r_big.top < s2);
    EXPECT_TRUE(UserStackRangesDisjoint(r_big, r2));

    // Free the 128 KiB stack and allocate a single 64 KiB stack inside it.
    EXPECT_TRUE(arena.MarkReclaimable(s_big));
    EXPECT_TRUE(fake_as.Release(r_big.guard_lo, r_big.top));
    u64 s_small = 0;
    UserStackRange r_small{};
    EXPECT_TRUE(arena.AllocateWithProbe(
        0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s_small, &r_small));
    EXPECT_EQ(s_small, s0);
    EXPECT_EQ(arena.bump_cursor, high_water);
    EXPECT_TRUE(UserStackRangesDisjoint(r_small, r2));
}

void TestArenaSequentialIncreasingSizesNeverOverflowLedger()
{
    UserStackArena arena{};
    arena.Init();
    FakeAsReservations fake_as{};

    for (u32 i = 0; i < 100; ++i)
    {
        const u64 req = kUserStackReserveMin + static_cast<u64>(i % 48) * kPage;
        u64 slot_lo = 0;
        UserStackRange stack{};
        EXPECT_TRUE(arena.AllocateWithProbe(
            req, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slot_lo, &stack));
        EXPECT_TRUE(UserStackRangeIsValid(stack));
        EXPECT_TRUE(arena.MarkReclaimable(slot_lo));
        EXPECT_TRUE(fake_as.Release(stack.guard_lo, stack.top));
    }
    EXPECT_TRUE(arena.count <= UserStackArena::kCapacity);
    EXPECT_TRUE(arena.bump_cursor < kUserStackThreadArenaLimit);
}

void TestArenaRollbackAndExhaustion()
{
    UserStackArena arena{};
    const u64 footprint = UserStackThreadSlotFootprint(0, nullptr);
    const u64 tiny_limit = kUserStackThreadArenaBase + 2 * footprint;
    arena.Init(kUserStackThreadArenaBase, tiny_limit);
    FakeAsReservations fake_as{};

    // Failed AS reservation on a fresh bump must roll bump_cursor back cleanly.
    u64 rolled_lo = 0;
    UserStackRange rolled_range{};
    EXPECT_FALSE(arena.AllocateWithProbe(0, kInitialCommit, [](u64, u64) { return false; }, &rolled_lo, &rolled_range));
    EXPECT_EQ(arena.bump_cursor, kUserStackThreadArenaBase);
    EXPECT_EQ(arena.count, 0u);

    // Fill the two-slot arena completely, verify the 3rd fails, then free #1 and retry.
    u64 s0 = 0;
    u64 s1 = 0;
    u64 s2 = 0;
    UserStackRange r0{};
    UserStackRange r1{};
    UserStackRange r2{};
    EXPECT_TRUE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s0, &r0));
    EXPECT_TRUE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s1, &r1));
    EXPECT_FALSE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s2, &r2));

    EXPECT_TRUE(arena.MarkReclaimable(s0));
    EXPECT_TRUE(fake_as.Release(r0.guard_lo, r0.top));
    EXPECT_TRUE(
        arena.AllocateWithProbe(0, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &s2, &r2));
    EXPECT_EQ(s2, s0);
}

void TestTwentyFourConcurrentMixedStackSizesAndReclaim()
{
    constexpr u32 kWin32ThreadCap = 24u;
    UserStackArena arena{};
    arena.Init();
    FakeAsReservations fake_as{};

    u64 slots[kWin32ThreadCap]{};
    UserStackRange ranges[kWin32ThreadCap]{};
    const u64 custom_sizes[4] = {0ULL, 256ULL * 1024ULL, 512ULL * 1024ULL, 1024ULL * 1024ULL};

    for (u32 i = 0; i < kWin32ThreadCap; ++i)
    {
        const u64 req = custom_sizes[i % 4u];
        EXPECT_TRUE(arena.AllocateWithProbe(
            req, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slots[i], &ranges[i]));
        EXPECT_TRUE(UserStackRangeIsValid(ranges[i]));
        EXPECT_TRUE(ranges[i].top < 0x70000000ULL);
        const u64 expected_reserve = (req == 0ULL) ? kUserStackReserveMin : req;
        EXPECT_EQ(ranges[i].top - ranges[i].reserve_lo, expected_reserve);
        for (u32 j = 0; j < i; ++j)
        {
            EXPECT_TRUE(UserStackRangesDisjoint(ranges[i], ranges[j]));
        }
    }
    EXPECT_EQ(fake_as.ActiveCount(), kWin32ThreadCap);
    const u64 high_water = arena.bump_cursor;
    EXPECT_TRUE(high_water < kUserStackThreadArenaLimit);

    // Reclaim all 24 slots and re-allocate 24 custom 256 KiB stacks without
    // advancing the arena high-water mark beyond what the reclaimed span holds.
    for (u32 i = 0; i < kWin32ThreadCap; ++i)
    {
        EXPECT_TRUE(arena.MarkReclaimable(slots[i]));
        EXPECT_TRUE(fake_as.Release(ranges[i].guard_lo, ranges[i].top));
    }
    EXPECT_EQ(fake_as.ActiveCount(), 0u);

    for (u32 i = 0; i < kWin32ThreadCap; ++i)
    {
        EXPECT_TRUE(arena.AllocateWithProbe(
            256ULL * 1024ULL, kInitialCommit, [&](u64 lo, u64 hi) { return fake_as.Reserve(lo, hi); }, &slots[i],
            &ranges[i]));
        EXPECT_EQ(ranges[i].top - ranges[i].reserve_lo, 256ULL * 1024ULL);
        for (u32 j = 0; j < i; ++j)
        {
            EXPECT_TRUE(UserStackRangesDisjoint(ranges[i], ranges[j]));
        }
    }
    EXPECT_EQ(fake_as.ActiveCount(), kWin32ThreadCap);
    EXPECT_EQ(arena.bump_cursor, high_water);
}

} // namespace

int main()
{
    TestThreadReserveSizingAndClamping();
    TestSlotPlanHasPermanentInterSlotGuardGap();
    TestGuardTakenCommitDoesNotBridgeToSiblingStack();
    TestArenaReclaimsAcrossOver2000CyclesWithoutExhaustion();
    TestArenaSkipsPendingReaperSlotAndReclaimsLater();
    TestArenaCoalescesAdjacentRunsAndSplitsOversizedSlot();
    TestArenaSequentialIncreasingSizesNeverOverflowLedger();
    TestArenaRollbackAndExhaustion();
    TestTwentyFourConcurrentMixedStackSizesAndReclaim();
    return duetos_host_test::finish_main("test_user_stack_guard");
}
