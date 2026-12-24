// g-win-draw: the pages the kernel holds for a process (Direct2D targets) and
// the pages it has mapped share one budget. mremap asks how much is left
// before it moves anything, so that answer must count both.
#include "host_test_helper.h"

#include "util/types.h"

using duetos::u32;
using duetos::u64;

namespace sync
{
struct SpinLock
{
};
struct SpinLockGuard
{
    explicit SpinLockGuard(SpinLock&) {}
};
} // namespace sync

struct AddressSpace
{
    mutable sync::SpinLock regions_lock;
    u64 frame_budget;
    u64 kernel_pages;
    u32 region_count;
};

#define KASSERT(cond, subsys, msg) EXPECT_TRUE(cond)
#include "gwd_charge_kernel_pages.inc"
#include "gwd_frame_budget_free.inc"
#include "gwd_uncharge_kernel_pages.inc"

int main()
{
    AddressSpace as{{}, 10, 0, 4};
    EXPECT_EQ(AddressSpaceFrameBudgetFree(nullptr), 0ULL);
    EXPECT_EQ(AddressSpaceFrameBudgetFree(&as), 6ULL);
    EXPECT_FALSE(AddressSpaceChargeKernelPages(nullptr, 1));
    EXPECT_FALSE(AddressSpaceChargeKernelPages(&as, 7));
    EXPECT_FALSE(AddressSpaceChargeKernelPages(&as, ~0ULL));
    EXPECT_TRUE(AddressSpaceChargeKernelPages(&as, 5));
    EXPECT_EQ(AddressSpaceFrameBudgetFree(&as), 1ULL);
    EXPECT_FALSE(AddressSpaceChargeKernelPages(&as, 2));
    EXPECT_TRUE(AddressSpaceChargeKernelPages(&as, 1));
    EXPECT_EQ(AddressSpaceFrameBudgetFree(&as), 0ULL);
    EXPECT_FALSE(AddressSpaceChargeKernelPages(&as, 1));
    EXPECT_TRUE(AddressSpaceChargeKernelPages(&as, 0));
    AddressSpaceUnchargeKernelPages(&as, 6);
    EXPECT_EQ(AddressSpaceFrameBudgetFree(&as), 6ULL);
    return duetos_host_test::finish_main("gwd_page_budget");
}
