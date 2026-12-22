// SPDX-License-Identifier: MIT
//
// Giving back a user-VA reservation while a kernel write lease covers part of
// it. Runs the production mm/address_space.cpp on the real frame allocator and
// heap (mm_host_world.h). Callers treat a false from
// AddressSpaceReleaseUserReservation as a broken invariant and stop the
// machine, so an ordinary lease of a sibling thread must never produce one;
// and no page may go back to the allocator while the lease can still write it.

#include "mm_as_host_world.h"

#include <cstring>

using namespace duetos;
using namespace mm_world;
using namespace as_world;

namespace
{
using mm::AddressSpaceWriteLeaseStatus;

constexpr u64 kLo = 0x50000000ULL;
constexpr u64 kHi = kLo + 4 * kPage; // two uncommitted pages, two committed
constexpr u64 kCommitLo = kLo + 2 * kPage;

bool Present(const mm::AddressSpace* as, u64 va)
{
    return (mm::AddressSpaceProbePteRaw(as, va) & mm::kPagePresent) != 0;
}

// The shape of a thread stack: [kLo, kHi) reserved, its two top pages mapped.
mm::AddressSpaceReservationToken ReserveStack(mm::AddressSpace* as)
{
    mm::AddressSpaceReservationToken token{};
    EXPECT_TRUE(mm::AddressSpaceReserveUserRange(as, kLo, kHi, &token));
    for (u64 va = kCommitLo; va < kHi; va += kPage)
    {
        auto frame = mm::AllocateFrame();
        EXPECT_TRUE(frame.has_value());
        EXPECT_TRUE(mm::AddressSpaceMapReservedUserPage(as, token, va, frame.value(), kUserRw));
    }
    return token;
}

void TestReleaseWithoutLease()
{
    mm::AddressSpace* as = BootAddressSpace();
    const auto token = ReserveStack(as);
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    EXPECT_FALSE(Present(as, kCommitLo));
    EXPECT_FALSE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    mm::AddressSpaceReservationToken again{};
    EXPECT_TRUE(mm::AddressSpaceReserveUserRange(as, kLo, kHi, &again));
}

void TestReleaseUnderLease()
{
    mm::AddressSpace* as = BootAddressSpace();
    const auto token = ReserveStack(as);

    // Leasing a page of a live reservation is ordinary stack use.
    mm::AddressSpaceWriteLease first{};
    mm::AddressSpaceWriteLease second{};
    EXPECT_TRUE(mm::AddressSpaceAcquireWriteLease(as, kCommitLo + 8, 56, &first) == AddressSpaceWriteLeaseStatus::Ok);
    EXPECT_TRUE(mm::AddressSpaceAcquireWriteLease(as, kHi - 64, 56, &second) == AddressSpaceWriteLeaseStatus::Ok);
    const mm::PhysAddr leased_frame = mm::AddressSpaceLookupUserFrame(as, kCommitLo);

    // The owner gives the range up. That succeeds, and the leased page stays.
    EXPECT_TRUE(mm::FrameAllocatorTaskAccountingBegin());
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    EXPECT_TRUE(Present(as, kCommitLo));
    EXPECT_EQ(mm::FrameAllocatorTaskAccountingEnd().task_freed, u64{0});

    // From here on the token is dead and nothing new gets into the range.
    EXPECT_FALSE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    EXPECT_FALSE(mm::AddressSpaceReservationMatches(as, token, kLo, kHi));
    EXPECT_FALSE(mm::AddressSpaceCommitUserReservation(as, token, kLo, kHi));
    mm::AddressSpaceReservationToken other{};
    EXPECT_FALSE(mm::AddressSpaceReserveUserRange(as, kLo, kHi, &other));
    auto spare = mm::AllocateFrame();
    EXPECT_FALSE(mm::AddressSpaceMapReservedUserPage(as, token, kLo, spare.value(), kUserRw));
    EXPECT_FALSE(mm::AddressSpaceMapUserPage(as, kLo, spare.value(), kUserRw));
    mm::FreeFrame(spare.value());
    mm::AddressSpaceWriteLease late{};
    EXPECT_TRUE(mm::AddressSpaceAcquireWriteLease(as, kCommitLo + 128, 8, &late) ==
                AddressSpaceWriteLeaseStatus::Unmapped);

    // The lease holders finish their stores into frames nobody else owns.
    const u64 value = 0x1122334455667788ULL;
    EXPECT_TRUE(mm::AddressSpaceCopyToWriteLease(first, 0, &value, sizeof(value)));
    EXPECT_EQ(std::memcmp(static_cast<u8*>(mm::PhysToVirt(leased_frame)) + 8, &value, sizeof(value)), 0);

    EXPECT_TRUE(mm::AddressSpaceReleaseWriteLease(&first));
    EXPECT_TRUE(Present(as, kHi - kPage)); // the second lease still holds the range
    EXPECT_TRUE(mm::AddressSpaceCopyToWriteLease(second, 0, &value, sizeof(value)));
    EXPECT_TRUE(mm::FrameAllocatorTaskAccountingBegin());
    EXPECT_TRUE(mm::AddressSpaceReleaseWriteLease(&second));
    EXPECT_TRUE(mm::FrameAllocatorTaskAccountingEnd().task_freed >= 2); // both pages, and their page tables

    // The last lease finished the release.
    EXPECT_FALSE(Present(as, kCommitLo));
    EXPECT_FALSE(Present(as, kHi - kPage));
    EXPECT_EQ(mm::AddressSpaceUserPageCount(as), u64{0});
    EXPECT_TRUE(mm::AddressSpaceReserveUserRange(as, kLo, kHi, &other));
}

void TestLeaseElsewhereDoesNotDelay()
{
    mm::AddressSpace* as = BootAddressSpace();
    const auto token = ReserveStack(as);
    auto frame = mm::AllocateFrame();
    EXPECT_TRUE(mm::AddressSpaceMapUserPage(as, kHi + kPage, frame.value(), kUserRw));
    mm::AddressSpaceWriteLease lease{};
    EXPECT_TRUE(mm::AddressSpaceAcquireWriteLease(as, kHi + kPage, 8, &lease) == AddressSpaceWriteLeaseStatus::Ok);
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    EXPECT_FALSE(Present(as, kCommitLo));
    EXPECT_TRUE(mm::AddressSpaceReleaseWriteLease(&lease));
}

// A lease dropped where the task must not sleep cannot edit the page tables.
// The next user of the range, or exec, finishes the release instead.
void TestLeaseDroppedInAtomicContext(bool exec)
{
    mm::AddressSpace* as = BootAddressSpace();
    const auto token = ReserveStack(as);
    mm::AddressSpaceWriteLease lease{};
    EXPECT_TRUE(mm::AddressSpaceAcquireWriteLease(as, kCommitLo, 8, &lease) == AddressSpaceWriteLeaseStatus::Ok);
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    ++CriticalDepth();
    EXPECT_TRUE(mm::AddressSpaceReleaseWriteLease(&lease));
    --CriticalDepth();
    EXPECT_TRUE(Present(as, kCommitLo));
    if (exec)
    {
        mm::AddressSpaceClearUserMappings(as);
    }
    mm::AddressSpaceReservationToken next{};
    EXPECT_TRUE(mm::AddressSpaceReserveUserRange(as, kLo, kHi, &next));
    EXPECT_FALSE(Present(as, kCommitLo));
}

// The lease also holds the address space; its release may be the last one.
void TestLeaseOutlivesTheOwner()
{
    mm::AddressSpace* as = BootAddressSpace();
    const u64 destroyed = mm::AddressSpaceStatsRead().destroyed;
    const auto token = ReserveStack(as);
    mm::AddressSpaceWriteLease lease{};
    EXPECT_TRUE(mm::AddressSpaceAcquireWriteLease(as, kCommitLo, 8, &lease) == AddressSpaceWriteLeaseStatus::Ok);
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(as, token, kLo, kHi));
    mm::AddressSpaceRelease(as);
    EXPECT_EQ(mm::AddressSpaceStatsRead().destroyed, destroyed);
    EXPECT_TRUE(mm::AddressSpaceReleaseWriteLease(&lease));
    EXPECT_EQ(mm::AddressSpaceStatsRead().destroyed, destroyed + 1);
}
} // namespace

int main()
{
    RunIsolated("release without a lease", TestReleaseWithoutLease);
    RunIsolated("release under two leases", TestReleaseUnderLease);
    RunIsolated("lease outside the range", TestLeaseElsewhereDoesNotDelay);
    RunIsolated("lease dropped in atomic context, then reserve", [] { TestLeaseDroppedInAtomicContext(false); });
    RunIsolated("lease dropped in atomic context, then exec", [] { TestLeaseDroppedInAtomicContext(true); });
    RunIsolated("lease outlives the owner", TestLeaseOutlivesTheOwner);
    return duetos_host_test::finish_main("test_as_reservation_lease");
}
