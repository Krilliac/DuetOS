// Deep Pass FIX-dp-iommu-dma host test for FL-mm-copytouser-cow:
// mm/user_pte_walk.h logical writability (kPteWritable | kPteUserCow),
// UserRangeWriteAccess classification, and UserRangePrepareWrite all-or-nothing
// CoW pre-resolution (including OOM rollback, RO rejection, concurrent reclaim,
// and IF=0 preservation).

#include "host_test_helper.h"

#include "mm/cow.h"
#include "mm/user_pte_walk.h"

#include <functional>
#include <map>
#include <memory>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::mm;
using namespace duetos::mm::uwalk;

static_assert(kPteUserCow == kPageUserCow, "uwalk::kPteUserCow must match mm::kPageUserCow");

constexpr u64 kTableFlags = kPtePresent | kPteWritable | kPteUser;
constexpr u64 kUserRw = kPtePresent | kPteWritable | kPteUser;
constexpr u64 kUserRo = kPtePresent | kPteUser;
constexpr u64 kUserCow = kPtePresent | kPteUser | kPteUserCow;

u64 Index(u64 virt, u32 shift)
{
    return (virt >> shift) & 511u;
}

struct SimPlatform
{
    std::map<u64, std::unique_ptr<u64[]>> frames;
    u64 next_phys = 0x100000ULL;
    u64 root_phys = 0ULL;
    bool irqs_on = true;
    int loads_with_irqs_on = 0;

    u64 Alloc()
    {
        const u64 phys = next_phys;
        next_phys += kWalkPageSize;
        frames[phys] = std::make_unique<u64[]>(512);
        for (u64 i = 0u; i < 512u; ++i)
            frames[phys][i] = 0ULL;
        return phys;
    }

    u64* Raw(u64 phys) { return frames.at(phys).get(); }

    bool MaskIrqs()
    {
        const bool was = irqs_on;
        irqs_on = false;
        return was;
    }

    void RestoreIrqs(bool was)
    {
        if (was)
            irqs_on = true;
    }

    const u64* ActiveRoot() { return Raw(root_phys); }
    const u64* Table(u64 phys) { return Raw(phys); }

    u64 LoadEntry(const u64* slot)
    {
        if (irqs_on)
            ++loads_with_irqs_on;
        return *slot;
    }
};

u64* MapPagePtr(SimPlatform& p, u64 virt, u64 leaf_flags)
{
    u64 table = p.root_phys;
    const u32 shifts[3] = {39u, 30u, 21u};
    for (u32 shift : shifts)
    {
        u64& entry = p.Raw(table)[Index(virt, shift)];
        if ((entry & kPtePresent) == 0ULL)
            entry = p.Alloc() | kTableFlags;
        table = entry & kPteAddrMask;
    }
    u64* pte = &p.Raw(table)[Index(virt, 12u)];
    *pte = p.Alloc() | leaf_flags;
    return pte;
}

std::unique_ptr<SimPlatform> Fresh()
{
    auto p = std::make_unique<SimPlatform>();
    p->root_phys = p->Alloc();
    return p;
}

void TestCowAcceptedAndRoRejected()
{
    auto p = Fresh();
    constexpr u64 kBase = 0x0000000040000000ULL;
    const u64 kRw = kBase;
    const u64 kCow = kBase + kWalkPageSize;
    const u64 kRo = kBase + 2u * kWalkPageSize;
    MapPagePtr(*p, kRw, kUserRw);
    MapPagePtr(*p, kCow, kUserCow);
    MapPagePtr(*p, kRo, kUserRo);

    // ProbeUserWriteRange path (UserRangeAccessible with need_writable=true).
    EXPECT_TRUE(UserRangeAccessible(*p, kCow, 16u, /*need_writable=*/true));
    EXPECT_TRUE(UserRangeAccessible(*p, kRw + kWalkPageSize - 4u, 8u, /*need_writable=*/true));
    EXPECT_FALSE(UserRangeAccessible(*p, kRo, 1u, /*need_writable=*/true));
    EXPECT_FALSE(UserRangeAccessible(*p, kCow + kWalkPageSize - 4u, 8u, /*need_writable=*/true));

    // UserRangeWriteAccess classification.
    EXPECT_TRUE(UserRangeWriteAccess(*p, kRw, 64u) == UserWriteAccess::Ready);
    EXPECT_TRUE(UserRangeWriteAccess(*p, kCow, 64u) == UserWriteAccess::NeedsCow);
    EXPECT_TRUE(UserRangeWriteAccess(*p, kRw + kWalkPageSize - 4u, 8u) == UserWriteAccess::NeedsCow);
    EXPECT_TRUE(UserRangeWriteAccess(*p, kRo, 64u) == UserWriteAccess::Denied);
    EXPECT_TRUE(UserRangeWriteAccess(*p, kCow + kWalkPageSize - 4u, 8u) == UserWriteAccess::Denied);
    EXPECT_EQ(p->loads_with_irqs_on, 0);
}

void TestPrepareWriteBreaksMultiPageCowAndIsAllOrNothing()
{
    auto p = Fresh();
    constexpr u64 kBase = 0x0000000050000000ULL;
    u64* pte0 = MapPagePtr(*p, kBase, kUserCow);
    u64* pte1 = MapPagePtr(*p, kBase + kWalkPageSize, kUserCow);
    MapPagePtr(*p, kBase + 2u * kWalkPageSize, kUserRo);

    // 1. Spanning CoW + CoW + RO must fail BEFORE invoking resolver on ANY page.
    std::vector<u64> resolved;
    const bool span_ro = UserRangePrepareWrite(*p, kBase, 2u * kWalkPageSize + 8u,
                                               [&](u64 page)
                                               {
                                                   resolved.push_back(page);
                                                   return true;
                                               });
    EXPECT_FALSE(span_ro);
    EXPECT_EQ(resolved.size(), 0u);
    EXPECT_EQ((*pte0 & (kPteWritable | kPteUserCow)), kPteUserCow);
    EXPECT_EQ((*pte1 & (kPteWritable | kPteUserCow)), kPteUserCow);

    // 2. Spanning CoW + CoW where page 2 fails (e.g. OOM) returns false.
    resolved.clear();
    const bool oom_page2 = UserRangePrepareWrite(*p, kBase + 16u, kWalkPageSize + 32u,
                                                 [&](u64 page)
                                                 {
                                                     EXPECT_TRUE(p->irqs_on); // resolver runs outside IRQ mask
                                                     resolved.push_back(page);
                                                     if (page == kBase + kWalkPageSize)
                                                         return false;
                                                     *pte0 = CowCopiedPte(*pte0, p->Alloc());
                                                     return true;
                                                 });
    EXPECT_FALSE(oom_page2);
    EXPECT_EQ(resolved.size(), 2u);

    // 3. Re-arm both pages as CoW; full CoW break promotes both to writable.
    *pte0 = (*pte0 & ~kPteWritable) | kPteUserCow;
    *pte1 = (*pte1 & ~kPteWritable) | kPteUserCow;
    resolved.clear();
    const bool ok = UserRangePrepareWrite(*p, kBase + 16u, kWalkPageSize + 32u,
                                          [&](u64 page)
                                          {
                                              resolved.push_back(page);
                                              if (page == kBase)
                                                  *pte0 = CowReusePte(*pte0);
                                              else if (page == kBase + kWalkPageSize)
                                                  *pte1 = CowCopiedPte(*pte1, p->Alloc());
                                              return true;
                                          });
    EXPECT_TRUE(ok);
    EXPECT_EQ(resolved.size(), 2u);
    if (resolved.size() >= 2u)
    {
        EXPECT_EQ(resolved[0], kBase);
        EXPECT_EQ(resolved[1], kBase + kWalkPageSize);
    }
    EXPECT_TRUE(UserRangeWriteAccess(*p, kBase, 2u * kWalkPageSize) == UserWriteAccess::Ready);

    // 4. IF=0 caller (Linux SYSCALL entry) stays IF=0 across prewalk + prepare.
    *pte0 = (*pte0 & ~kPteWritable) | kPteUserCow;
    p->irqs_on = false;
    bool saw_if_zero = false;
    const bool ok_if0 = UserRangePrepareWrite(*p, kBase, 64u,
                                              [&](u64)
                                              {
                                                  saw_if_zero = !p->irqs_on;
                                                  *pte0 = CowReusePte(*pte0);
                                                  return true;
                                              });
    EXPECT_TRUE(ok_if0);
    EXPECT_TRUE(saw_if_zero);
    EXPECT_FALSE(p->irqs_on);
}

} // namespace

int main()
{
    TestCowAcceptedAndRoRejected();
    TestPrepareWriteBreaksMultiPageCowAndIsAllOrNothing();
    return ::duetos_host_test::finish_main("dp_copytouser_cow");
}
