// Changing the protection of one page must not read the owned-page ledger: a
// program with a full heap calls it once per page, so a scan per call makes one
// mprotect quadratic. Who owns the page is a bit in its PTE.
//
// The production functions of mm/address_space.cpp run verbatim on a model
// address space whose ledger counts every row that is read. The protect call for
// borrowed pages runs too: it has to leave that bit in place.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/cow.h"
#include "mm/paging.h"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <vector>

namespace duetos::mm::ledger_cost
{
// Everything below shadows the kernel's own names for the included functions.
u64 g_rows_read = 0;
u32 g_flushes = 0;
u32 g_sharers = 0;
bool g_busy = false; // a reservation or write lease covers the page

struct Row
{
    u64 vaddr;
};

struct CountedLedger
{
    std::map<u64, u64>* leaves;
    // Row i of a ledger filled in address order.
    Row operator[](u32 i) const;
};

struct AddressSpace
{
    int regions_lock;
    CountedLedger regions;
    u16 region_count;
    std::map<u64, u64>* pml4_virt;
};

constexpr u64 kBase = 0x40000000;
constexpr u16 kRows = 65534;
constexpr u64 kBorrowedVa = 0x10000000;

Row CountedLedger::operator[](u32 i) const
{
    ++g_rows_read;
    return Row{kBase + i * u64{4096}};
}

struct AddressSpaceMutationGuard
{
    explicit AddressSpaceMutationGuard(AddressSpace&) {}
    ~AddressSpaceMutationGuard() {}
};
struct ScopedTaskIrqEnableForShootdown
{
    ScopedTaskIrqEnableForShootdown() {}
    ~ScopedTaskIrqEnableForShootdown() {}
};
namespace sync
{
struct SpinLockGuard
{
    explicit SpinLockGuard(int&) {}
    ~SpinLockGuard() {}
};
} // namespace sync

constexpr u64 kAddrMask = 0x000FFFFFFFFFF000ULL;

bool RangeOverlapsReservation(const AddressSpace*, u64, u64)
{
    return g_busy;
}
bool RangeOverlapsWriteLease(AddressSpace*, u64, u64)
{
    return false;
}
u64* WalkToPteIn(std::map<u64, u64>* leaves, u64 virt, std::nullptr_t)
{
    const auto it = leaves->find(virt);
    return it == leaves->end() ? nullptr : &it->second;
}
u32 PageRefSharers(PhysAddr)
{
    return g_sharers;
}
void TlbShootdownAddr(AddressSpace*, u64)
{
    ++g_flushes;
}
void TlbShootdownRange(AddressSpace*, u64, u64)
{
    ++g_flushes;
}
void PanicAs(const char* message, u64 value)
{
    std::printf("unexpected panic: %s (%llx)\n", message, static_cast<unsigned long long>(value));
    std::abort();
}

#undef KLOG_ONCE_WARN
#define KLOG_ONCE_WARN(subsys, msg) static_cast<void>(0)
#undef KASSERT
#define KASSERT(cond, subsys, msg) EXPECT_TRUE(cond)

#include "mpl_flip_jit_page.inc"
#include "mpl_mark_jit_page.inc"
#include "mpl_protect_borrowed_range.inc"
#include "mpl_protect_owned_leaf.inc"

constexpr u64 kRo = kPagePresent | kPageUser | kPageNoExecute;
constexpr u64 kRw = kRo | kPageWritable | kPageUserEverWritable;
constexpr u64 kFrame = 0xABC000;

std::map<u64, u64> g_leaves;
AddressSpace g_as{0, {&g_leaves}, kRows, &g_leaves};

void Reset()
{
    g_leaves.clear();
    for (u32 i = 0; i < kRows; ++i)
        g_leaves[kBase + i * u64{4096}] = kFrame | kRw;
    g_leaves[kBorrowedVa] = kFrame | kRw | kPageUserBorrowed;
    g_rows_read = 0;
    g_flushes = 0;
    g_busy = false;
}

void TestCostDoesNotGrowWithTheLedger()
{
    Reset();
    const u64 last = kBase + (kRows - 1) * u64{4096};
    EXPECT_TRUE(ProtectOwnedUserLeaf(&g_as, last, kRo, false));
    EXPECT_EQ(g_leaves[last] & kPageWritable, u64{0});
    EXPECT_EQ(g_leaves[last] & kAddrMask, kFrame);
    std::printf("protect: %llu ledger rows read\n", static_cast<unsigned long long>(g_rows_read));
    EXPECT_TRUE(g_rows_read <= 8);

    g_rows_read = 0;
    EXPECT_TRUE(AddressSpaceMarkJitPage(&g_as, last - 4096));
    EXPECT_TRUE(AddressSpaceFlipJitPage(&g_as, last - 4096, true));
    EXPECT_EQ(g_leaves[last - 4096] & (kPageWritable | kPageNoExecute), u64{0});
    std::printf("JIT mark and flip: %llu ledger rows read\n", static_cast<unsigned long long>(g_rows_read));
    EXPECT_TRUE(g_rows_read <= 8);
    EXPECT_EQ(g_flushes, 3u);
}

// Only the owner of a borrowed page may change its protection.
void TestBorrowedPagesAreRefused()
{
    Reset();
    const u64 before = g_leaves[kBorrowedVa];
    EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, kBorrowedVa, kRo, false));
    EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, kBorrowedVa, kRo, true));
    EXPECT_TRUE(!AddressSpaceMarkJitPage(&g_as, kBorrowedVa));
    EXPECT_EQ(g_leaves[kBorrowedVa], before);
    g_leaves[kBorrowedVa] |= kPageUserJit;
    EXPECT_TRUE(!AddressSpaceFlipJitPage(&g_as, kBorrowedVa, true));
    EXPECT_EQ(g_leaves[kBorrowedVa], before | kPageUserJit);
    EXPECT_EQ(g_flushes, 0u);
}

// The owner of borrowed pages may change their protection. They stay borrowed:
// madvise, futex, mremap and the owned-page calls all ask that bit.
void TestBorrowedProtectKeepsTheOwner()
{
    Reset();
    // Pages 0..2 of the range; page 3 lies behind it.
    std::vector<PhysAddr> frames;
    for (u64 page = 0; page < 4; ++page)
    {
        g_leaves[kBorrowedVa + page * 4096] = (kFrame + page * 4096) | kRw | kPageUserBorrowed;
        frames.push_back(kFrame + page * 4096);
    }
    const u64 rounds[] = {kRo, kRo | kPageWritable, kRo, kRo};
    for (const u64 flags : rounds)
    {
        EXPECT_TRUE(AddressSpaceProtectBorrowedRangeExpected(&g_as, kBorrowedVa, frames.data(), 3, flags));
        for (u64 page = 0; page < 3; ++page)
        {
            const u64 leaf = g_leaves[kBorrowedVa + page * 4096];
            EXPECT_EQ(leaf, frames[page] | flags | kPageUserEverWritable | kPageUserBorrowed);
            EXPECT_TRUE(UserPteIsSharedObject(leaf));
            EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, kBorrowedVa + page * 4096, kRo, false));
        }
    }
    EXPECT_EQ(g_leaves[kBorrowedVa + 3 * 4096], frames[3] | kRw | kPageUserBorrowed);
    EXPECT_EQ(g_flushes, 4u);

    // A page that was never writable stays clean, and every other bit that
    // describes the mapping survives as well.
    g_leaves[kBorrowedVa] = frames[0] | kPagePresent | kPageUser | kPageUserSoftPolicyMask;
    EXPECT_TRUE(AddressSpaceProtectBorrowedRangeExpected(&g_as, kBorrowedVa, frames.data(), 1, kRo));
    EXPECT_EQ(g_leaves[kBorrowedVa], frames[0] | kRo | kPageUserSoftPolicyMask);
}

// A refused call changes no page of the range.
void TestBorrowedProtectRefusals()
{
    Reset();
    const u64 last_user_page = 0x0000800000000000ULL - 4096;
    const PhysAddr frames[] = {kFrame, kFrame + 4096};
    const PhysAddr swapped[] = {kFrame, kFrame + 2 * 4096};
    g_leaves[kBorrowedVa + 4096] = (kFrame + 4096) | kRw | kPageUserBorrowed;
    g_leaves[last_user_page] = kFrame | kRw | kPageUserBorrowed;
    const std::map<u64, u64> before = g_leaves;
    const auto protect = [](u64 va, const PhysAddr* expected, u64 count, u64 flags)
    { return AddressSpaceProtectBorrowedRangeExpected(&g_as, va, expected, count, flags); };
    EXPECT_TRUE(!protect(kBorrowedVa, frames, 0, kRo));
    EXPECT_TRUE(!protect(kBorrowedVa, frames, kMaxBorrowedRangePages + 1, kRo));
    EXPECT_TRUE(!protect(kBorrowedVa, nullptr, 2, kRo));
    EXPECT_TRUE(!protect(kBorrowedVa, swapped, 2, kRo));
    EXPECT_TRUE(!protect(kBorrowedVa + 4096, frames + 1, 2, kPagePresent | kPageNoExecute)); // no user bit
    EXPECT_TRUE(!protect(kBorrowedVa, frames, 2, kPagePresent | kPageUser));                 // was writable
    EXPECT_TRUE(!protect(kBorrowedVa, frames, 2, kPagePresent | kPageUser | kPageWritable));
    const PhysAddr with_hole[] = {kFrame + 4096, kFrame + 2 * 4096};
    EXPECT_TRUE(!protect(kBorrowedVa + 4096, with_hole, 2, kRo)); // second page is absent
    g_busy = true;
    EXPECT_TRUE(!protect(kBorrowedVa, frames, 2, kRo));
    g_busy = false;
    EXPECT_TRUE(g_leaves == before);
    EXPECT_EQ(g_flushes, 0u);
    EXPECT_TRUE(protect(last_user_page, frames, 1, kRo));

    std::vector<PhysAddr> most;
    for (u64 page = 0; page < kMaxBorrowedRangePages; ++page)
    {
        most.push_back(kFrame + page * 4096);
        g_leaves[kBorrowedVa + page * 4096] = most.back() | kRw | kPageUserBorrowed;
    }
    EXPECT_TRUE(protect(kBorrowedVa, most.data(), most.size(), kRo));
    EXPECT_EQ(g_leaves[kBorrowedVa + (most.size() - 1) * 4096],
              most.back() | kRo | kPageUserEverWritable | kPageUserBorrowed);
}

void TestAbsentAndBusyPagesAreRefused()
{
    Reset();
    EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, 0x20000000, kRo, false));
    EXPECT_TRUE(!AddressSpaceMarkJitPage(&g_as, 0x20000000));
    EXPECT_TRUE(!AddressSpaceFlipJitPage(&g_as, 0x20000000, true));
    g_leaves[0x20000000] = 0; // table there, leaf empty
    EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, 0x20000000, kRo, false));
    EXPECT_EQ(g_leaves[0x20000000], u64{0});
    g_busy = true;
    EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, kBase, kRo, false));
    EXPECT_TRUE(!AddressSpaceMarkJitPage(&g_as, kBase));
    EXPECT_EQ(g_flushes, 0u);
}

// Narrowing to no-access and back keeps the frame and the policy bits.
void TestNoAccessRoundTrip()
{
    Reset();
    EXPECT_TRUE(ProtectOwnedUserLeaf(&g_as, kBase, kRo, true));
    EXPECT_EQ(g_leaves[kBase] & kPageUser, u64{0});
    EXPECT_TRUE(ProtectOwnedUserLeaf(&g_as, kBase, kRw, false));
    EXPECT_EQ(g_leaves[kBase] & (kAddrMask | kRw), kFrame | kRw);
    EXPECT_TRUE(!ProtectOwnedUserLeaf(&g_as, kBase, kPagePresent | kPageUser, false)); // W^X stays sticky
}
} // namespace duetos::mm::ledger_cost

int main()
{
    using namespace duetos::mm::ledger_cost;
    TestCostDoesNotGrowWithTheLedger();
    TestBorrowedPagesAreRefused();
    TestBorrowedProtectKeepsTheOwner();
    TestBorrowedProtectRefusals();
    TestAbsentAndBusyPagesAreRefused();
    TestNoAccessRoundTrip();
    return ::duetos_host_test::finish_main("mm_protect_ledger_cost");
}
