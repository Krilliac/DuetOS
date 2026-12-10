// SPDX-License-Identifier: MIT
//
// Hosted regression test for failure-ledger row FL-17 (wave 26b):
// IommuCreateDeviceDomain (the "assign a device to a domain" entry point in
// kernel/drivers/iommu/iommu.cpp) must report Busy while a slot for the same
// (segment, bdf) is still `destroying`. Without that, a create racing a
// destroy could be handed the backend domain id the destroyer is still
// tearing down (backend-ID ABA) and bind a stale/freed domain.
//
// iommu.cpp is #included into this TU (not linked) so the test can put a
// registry slot into the `destroying` state directly: the host build of
// IommuDetectedVendor() takes the backend mutex that a parked destroyer would
// hold, so a thread-parked destroyer cannot reach the registry scan on the
// host. A correct implementation returns Busy from the registry scan before
// touching the backend; a regression that ignores `destroying` slots goes on
// to assign a fresh backend domain for the same bdf.
//
// Define FL17_IOMMU_SRC to point the include at a different copy of the file
// (used to prove the test fails against a mutated copy).
//
// Linked production TUs (DUETOS_HOST_TEST=1): vtd.cpp, vtd_paging.cpp,
// amdvi.cpp, dmar.cpp, ivrs.cpp (+ iommu.cpp via include).

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/iommu/vtd_regs.h"

#include <array>
#include <cstdlib>
#include <cstring>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

#ifndef FL17_IOMMU_SRC
#define FL17_IOMMU_SRC "drivers/iommu/iommu.cpp"
#endif
#include FL17_IOMMU_SRC

namespace duetos::drivers::iommu
{
// Test hooks into the production registry (anonymous-namespace state of iommu.cpp).
u32 TestSlotInUseCount()
{
    u32 n = 0u;
    for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
    {
        const UnifiedDomainSlot& s = g_unified_domains[i];
        if (s.active || s.destroying || s.creating)
            ++n;
    }
    return n;
}
// Move the active slot owning `domain_id` to `destroying` (what a destroyer
// that already claimed the slot but has not finished backend teardown leaves).
bool TestMarkDestroying(u16 domain_id)
{
    for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
    {
        UnifiedDomainSlot& s = g_unified_domains[i];
        if (s.active && s.domain_id == domain_id)
        {
            s.active = false;
            s.destroying = true;
            return true;
        }
    }
    return false;
}
// Put a `destroying` slot back to `active` (destroy revert path).
bool TestMarkActive(u16 domain_id)
{
    for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
    {
        UnifiedDomainSlot& s = g_unified_domains[i];
        if (s.destroying && s.domain_id == domain_id)
        {
            s.active = true;
            s.destroying = false;
            return true;
        }
    }
    return false;
}
// Make the slot `creating` (another creator holds the reservation).
bool TestMarkCreating(u16 domain_id)
{
    for (u32 i = 0u; i < kIommuMaxDeviceDomains; ++i)
    {
        UnifiedDomainSlot& s = g_unified_domains[i];
        if (s.active && s.domain_id == domain_id)
        {
            s.active = false;
            s.creating = true;
            return true;
        }
    }
    return false;
}
} // namespace duetos::drivers::iommu

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;

constexpr u32 kFrames = 256u;
constexpr u64 kBasePhys = 0x0000000010000000ULL;

struct Pool
{
    alignas(4096) std::array<std::array<u8, 4096>, kFrames> frames{};
    std::array<bool, kFrames> in_use{};
};

Pool g_pool;

u64 PoolAlloc(void*)
{
    for (u32 i = 0u; i < kFrames; ++i)
    {
        if (!g_pool.in_use[i])
        {
            g_pool.in_use[i] = true;
            g_pool.frames[i].fill(0u);
            return kBasePhys + static_cast<u64>(i) * 4096ULL;
        }
    }
    return 0ULL;
}

void PoolFree(void*, u64 phys)
{
    const u64 idx = (phys - kBasePhys) / 4096ULL;
    if (idx >= kFrames)
        std::abort();
    g_pool.in_use[idx] = false;
}

void* PoolPhysToVirt(void*, u64 phys)
{
    const u64 idx = (phys - kBasePhys) / 4096ULL;
    if (idx >= kFrames)
        std::abort();
    return g_pool.frames[idx].data() + (phys & 0xFFFULL);
}

void WriteU32(u8* buf, u32 off, u32 v)
{
    std::memcpy(buf + off, &v, sizeof(v));
}

void TestCreateIsBusyWhileSameBdfSlotDestroying()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;

    IommuResetForHostTest();
    VtdResetForHostTest();
    AmdViResetForHostTest();
    DmarResetForHostTest();
    IvrsResetForHostTest();

    PageTableMemOps ops{};
    ops.alloc_frame = &PoolAlloc;
    ops.free_frame = &PoolFree;
    ops.phys_to_virt = &PoolPhysToVirt;

    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_pt = true;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    auto st_r = VtdPagingBuildWithOps(ops, bcfg);
    ASSERT_TRUE(st_r.has_value());
    VtdPagingState st = st_r.value();

    alignas(8) static std::array<u8, 0x1000> fake_mmio{};
    WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = fake_mmio.data();
    vinfo.cap_raw = kCapDrd | kCapDwd;
    vinfo.iotlb_register_offset = 0x800u;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(vinfo));
    IommuAttachVtdHostBackend(ops, &st);
    IommuSetPolicyMode(IommuPolicyMode::Strict);

    constexpr u8 kBus = 1u;
    constexpr u8 kDev = 4u;
    u16 dom = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &dom).has_value());
    EXPECT_NE(dom, 0u);

    // Idempotent while active: same handle back.
    u16 again = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &again).has_value());
    EXPECT_EQ(again, dom);

    ASSERT_TRUE(TestSlotInUseCount() == 1u);

    // --- FL-17: same (segment, bdf) while the slot is `destroying`. ---
    ASSERT_TRUE(TestMarkDestroying(dom));
    u16 busy_id = 0xFFFFu;
    auto busy = IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &busy_id);
    ASSERT_TRUE(!busy.has_value());
    EXPECT_EQ(busy.error(), core::ErrorCode::Busy);
    EXPECT_EQ(busy_id, 0u);                 // out param cleared, never a stale/new handle
    EXPECT_EQ(TestSlotInUseCount(), 1u);    // no second slot / backend domain was reserved

    // The block is scoped to the destroying (segment, bdf): another bdf and
    // another segment are unaffected.
    u16 other_bdf = 0u;
    EXPECT_TRUE(IommuCreateDeviceDomain(0u, kBus, static_cast<u8>(kDev + 1u), 0u, &other_bdf).has_value());
    EXPECT_NE(other_bdf, 0u);
    EXPECT_NE(other_bdf, dom);
    u16 other_func = 0u;
    EXPECT_TRUE(IommuCreateDeviceDomain(0u, kBus, kDev, 1u, &other_func).has_value());
    EXPECT_NE(other_func, 0u);
    EXPECT_EQ(TestSlotInUseCount(), 3u);

    // Still Busy after the neighbours were created (no state was disturbed).
    u16 busy_again = 0xFFFFu;
    auto busy2 = IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &busy_again);
    ASSERT_TRUE(!busy2.has_value());
    EXPECT_EQ(busy2.error(), core::ErrorCode::Busy);

    // Destroy revert (destroying -> active): the original handle comes back
    // idempotently, proving the Busy path did not allocate a competing slot.
    ASSERT_TRUE(TestMarkActive(dom));
    u16 reverted = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &reverted).has_value());
    EXPECT_EQ(reverted, dom);

    // A `creating` reservation is Busy too (sibling state of the same check).
    ASSERT_TRUE(TestMarkCreating(dom));
    u16 busy3 = 0xFFFFu;
    auto cr = IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &busy3);
    ASSERT_TRUE(!cr.has_value());
    EXPECT_EQ(cr.error(), core::ErrorCode::Busy);
    EXPECT_EQ(busy3, 0u);

    // After a real destroy the bdf is free again and gets a fresh handle.
    {
        EXPECT_TRUE(IommuDestroyDeviceDomain(other_bdf, IommuDetachMode::RestoreDefault).has_value());
        u16 fresh = 0u;
        EXPECT_TRUE(IommuCreateDeviceDomain(0u, kBus, static_cast<u8>(kDev + 1u), 0u, &fresh).has_value());
        EXPECT_NE(fresh, 0u);
        EXPECT_NE(fresh, other_bdf); // handle ids are monotonic, never reused
    }
}

} // namespace

int main()
{
    TestCreateIsBusyWhileSameBdfSlotDestroying();
    return ::duetos_host_test::finish_main("iommu_assign_destroying_wave26b");
}
