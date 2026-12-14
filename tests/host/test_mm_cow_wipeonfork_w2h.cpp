// Hosted test for kernel/mm/cow.h (deep-pass B21): MADV_WIPEONFORK on a page
// an earlier fork already made copy-on-write (W=0 + Cow) must give the child
// a writable, private zero page -- not a read-only non-COW page whose first
// write faults fatally. Drives the same constexpr functions the fork path in
// kernel/mm/address_space.cpp applies (classify -> parent-after -> child
// flags -> write-fault decision), with runtime inputs so the RED build runs.

#include "host_test_helper.h"

#include "mm/cow.h"

using namespace duetos;
using namespace duetos::mm;

namespace
{

constexpr u64 kFrame = 0x0000'0012'3456'7000ULL;

// Opaque to the optimizer: the values reach the functions at runtime.
volatile u64 g_sink_pte = 0;
u64 Runtime(u64 v)
{
    g_sink_pte = v;
    return g_sink_pte;
}

struct ForkOutcome
{
    CowForkKind kind;
    u64 child_flags;
};

ForkOutcome Fork(u64 parent_pte)
{
    const CowForkKind kind = CowClassifyForFork(parent_pte, false);
    const u64 parent_after = CowParentPteAfterFork(parent_pte, kind);
    return ForkOutcome{kind, CowChildFlagsForFork(parent_after, kind)};
}

// The child's zero frame is exclusive (sharers == 0).
bool ChildFirstWriteSucceeds(u64 child_flags)
{
    const u64 child_pte = kFrame | child_flags;
    if ((child_pte & kCowPteWritable) != 0)
        return true; // direct write
    return CowDecideWriteFault(child_pte, 0) == CowFaultAction::ReuseInPlace;
}

void TestWipeOnForkOfCowPage()
{
    // Writable private page, MADV_WIPEONFORK. A first fork (before the
    // advice, or of another child) made it W=0 + Cow in the parent.
    const u64 rw =
        Runtime(kFrame | kCowPtePresent | kCowPteUser | kCowPteWritable | kCowPteEverWritable | kCowPteNoExecute);
    const ForkOutcome first = Fork(rw);
    EXPECT_TRUE(first.kind == CowForkKind::ShareCow);
    const u64 parent_cow = CowParentPteAfterFork(rw, first.kind) | kPageUserWipeOnFork;
    EXPECT_EQ(parent_cow & kCowPteWritable, 0u);
    EXPECT_EQ(parent_cow & kPageUserCow, kPageUserCow);

    const ForkOutcome wipe = Fork(Runtime(parent_cow));
    EXPECT_TRUE(wipe.kind == CowForkKind::WipeZero);
    // Writable, not COW (the frame is a fresh private zero page).
    EXPECT_EQ(wipe.child_flags & kCowPteWritable, kCowPteWritable);
    EXPECT_EQ(wipe.child_flags & kPageUserCow, 0u);
    EXPECT_TRUE(ChildFirstWriteSucceeds(wipe.child_flags));
    // Protection and policy otherwise carried over; no stale A/D, no frame.
    EXPECT_EQ(wipe.child_flags & kCowPteNoExecute, kCowPteNoExecute);
    EXPECT_EQ(wipe.child_flags & kCowPteEverWritable, kCowPteEverWritable);
    EXPECT_EQ(wipe.child_flags & kPageUserWipeOnFork, kPageUserWipeOnFork);
    EXPECT_EQ(wipe.child_flags & kCowPteAddrMask, 0u);
    EXPECT_EQ(wipe.child_flags & (kCowPteAccessed | kCowPteDirty), 0u);
}

void TestWipeOnForkOfWritablePage()
{
    const u64 rw =
        Runtime(kFrame | kCowPtePresent | kCowPteUser | kCowPteWritable | kCowPteDirty | kPageUserWipeOnFork);
    const ForkOutcome wipe = Fork(rw);
    EXPECT_TRUE(wipe.kind == CowForkKind::WipeZero);
    EXPECT_EQ(wipe.child_flags & kCowPteWritable, kCowPteWritable);
    EXPECT_EQ(wipe.child_flags & kPageUserCow, 0u);
    EXPECT_TRUE(ChildFirstWriteSucceeds(wipe.child_flags));
    // The parent keeps its own writable page untouched.
    EXPECT_EQ(CowParentPteAfterFork(rw, wipe.kind), rw);
}

void TestWipeOnForkOfReadOnlyPageStaysReadOnly()
{
    const u64 ro = Runtime(kFrame | kCowPtePresent | kCowPteUser | kPageUserWipeOnFork);
    const ForkOutcome wipe = Fork(ro);
    EXPECT_TRUE(wipe.kind == CowForkKind::WipeZero);
    EXPECT_EQ(wipe.child_flags & (kCowPteWritable | kPageUserCow), 0u);
    // A write to it is a genuine protection fault, as in the parent.
    EXPECT_TRUE(CowDecideWriteFault(kFrame | wipe.child_flags, 0) == CowFaultAction::NotCow);
}

} // namespace

int main()
{
    TestWipeOnForkOfCowPage();
    TestWipeOnForkOfWritablePage();
    TestWipeOnForkOfReadOnlyPageStaysReadOnly();
    return duetos_host_test::finish_main("mm_cow_wipeonfork_w2h");
}
