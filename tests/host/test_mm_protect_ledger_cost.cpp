// Changing the protection of one page must not read the owned-page ledger: a
// program with a full heap calls it once per page, so a scan per call makes one
// mprotect quadratic. Who owns the page is a bit in its PTE.
//
// The three production functions of mm/address_space.cpp run verbatim on a model
// address space whose ledger counts every row that is read.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/cow.h"
#include "mm/paging.h"

#include <cstdio>
#include <map>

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

#undef KLOG_ONCE_WARN
#define KLOG_ONCE_WARN(subsys, msg) static_cast<void>(0)
#undef KASSERT
#define KASSERT(cond, subsys, msg) EXPECT_TRUE(cond)

#include "mpl_flip_jit_page.inc"
#include "mpl_mark_jit_page.inc"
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
    TestAbsentAndBusyPagesAreRefused();
    TestNoAccessRoundTrip();
    return ::duetos_host_test::finish_main("mm_protect_ledger_cost");
}
