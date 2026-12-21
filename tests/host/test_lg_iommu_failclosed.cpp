// Hosted tests, lane LG-iommu-hardening (linked with DUETOS_HOST_TEST=1):
//
//   1. `iommu=off` is resolved by the boot policy parser (last token wins);
//      the boot path used a raw token search as well, so
//      `iommu=off iommu=strict` skipped IOMMU activation although the
//      resolved policy was Strict.
//   2. A DMAR/IVRS table that is present but refused by the parser fails the
//      boot under DUETOS_IOMMU_REQUIRE (verdict function).
//   3. The VT-d base identity map must not use level-3 1 GiB leaves when the
//      hardware lacks SLLPS 1 GiB support (the PS bit is reserved there and
//      DMA faults once translation is on). 2 MiB leaves are used instead, and
//      a unit with neither fails closed.

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/vtd_paging.h"

#include <array>
#include <cstdlib>
#include <vector>

// ASSERT_TRUE in host_test_helper.h returns an int (main-only); stop in void helpers.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: REQUIRE(%s)\n", __FILE__, __LINE__, #cond);                            \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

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

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;
using namespace duetos::drivers::iommu::vtd_paging;
using duetos::core::BootIommuEnableSkipped;
using duetos::core::ErrorCode;

void TestIommuOffLastTokenWins()
{
    EXPECT_TRUE(BootIommuEnableSkipped("iommu=off"));
    EXPECT_TRUE(BootIommuEnableSkipped("quiet iommu=off"));
    EXPECT_TRUE(BootIommuEnableSkipped("iommu=strict iommu=off"));
    // The resolved policy is Strict: activation must NOT be skipped.
    EXPECT_FALSE(BootIommuEnableSkipped("iommu=off iommu=strict"));
    EXPECT_FALSE(BootIommuEnableSkipped("iommu=off iommu=passthrough"));
    EXPECT_FALSE(BootIommuEnableSkipped("iommu=strict"));
    EXPECT_FALSE(BootIommuEnableSkipped(""));
    EXPECT_FALSE(BootIommuEnableSkipped(nullptr));
    // Not a whole token.
    EXPECT_FALSE(BootIommuEnableSkipped("xiommu=off"));
    EXPECT_FALSE(BootIommuEnableSkipped("iommu=offx"));
    // hw-safe=1 defaults to Off unless the operator chose a mode.
    EXPECT_TRUE(BootIommuEnableSkipped("hw-safe=1"));
    EXPECT_FALSE(BootIommuEnableSkipped("hw-safe=1 iommu=strict"));
}

void TestFirmwareTableVerdict()
{
    EXPECT_FALSE(IommuApplyFirmwareTableVerdict(true, true, false, false).has_value());
    EXPECT_FALSE(IommuApplyFirmwareTableVerdict(true, false, true, false).has_value());
    EXPECT_FALSE(IommuApplyFirmwareTableVerdict(true, true, true, false).has_value());
    auto r = IommuApplyFirmwareTableVerdict(true, true, false, false);
    EXPECT_TRUE(!r.has_value() && r.error() == ErrorCode::BadState);
    EXPECT_TRUE(IommuApplyFirmwareTableVerdict(true, false, false, false).has_value());
    // No table seen, but a root entry that may be one could not be read.
    EXPECT_FALSE(IommuApplyFirmwareTableVerdict(true, false, false, true).has_value());
    EXPECT_TRUE(IommuApplyFirmwareTableVerdict(false, false, false, true).has_value());
    // Without REQUIRE a rejected table only means "no IOMMU".
    EXPECT_TRUE(IommuApplyFirmwareTableVerdict(false, true, true, false).has_value());
    EXPECT_TRUE(IommuApplyFirmwareTableVerdict(false, false, false, false).has_value());
}

struct BigPool
{
    static constexpr u32 kFrames = 1400u;
    static constexpr u64 kBase = 0x0000000010000000ULL;
    std::vector<std::array<u8, 4096>> frames = std::vector<std::array<u8, 4096>>(kFrames);
    std::vector<bool> used = std::vector<bool>(kFrames, false);
    u32 live = 0u;

    static u64 Alloc(void* ctx)
    {
        auto* self = static_cast<BigPool*>(ctx);
        for (u32 i = 0; i < kFrames; ++i)
        {
            if (!self->used[i])
            {
                self->used[i] = true;
                self->frames[i].fill(0u);
                ++self->live;
                return kBase + static_cast<u64>(i) * 4096ULL;
            }
        }
        return 0ULL;
    }
    static void Free(void* ctx, u64 phys)
    {
        auto* self = static_cast<BigPool*>(ctx);
        const u64 idx = (phys - kBase) / 4096ULL;
        if (phys < kBase || idx >= kFrames || !self->used[idx])
            std::abort();
        self->used[idx] = false;
        --self->live;
    }
    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<BigPool*>(ctx);
        const u64 idx = (phys - kBase) / 4096ULL;
        if (phys < kBase || idx >= kFrames)
            std::abort();
        return self->frames[idx].data() + (phys & 0xFFFULL);
    }
    PageTableMemOps Ops() { return PageTableMemOps{&Alloc, &Free, &PhysToVirt, this}; }
};

VtdPagingBuildConfig BaseCfg(bool g1, bool m2)
{
    VtdPagingBuildConfig cfg{};
    cfg.policy = IommuPolicyMode::Strict;
    cfg.hw_supports_39bit = true;
    cfg.hw_supports_48bit = true;
    cfg.hw_supports_1g = g1;
    cfg.hw_supports_2m = m2;
    cfg.strict_unity_only = false;
    return cfg;
}

u32 CountLevel3Leaves(const PageTableMemOps& ops, u64 pdpt_phys)
{
    const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    u32 leaves = 0u;
    for (u32 i = 0u; i < kPdptEntries; ++i)
    {
        if ((pdpt[i] & kPtePageSize) != 0ULL)
            ++leaves;
    }
    return leaves;
}

void TestBaseIdentityMapHonoursSllps()
{
    // Control: with 1 GiB support the base map is 512 level-3 leaves.
    {
        static BigPool pool;
        const PageTableMemOps ops = pool.Ops();
        auto r = VtdPagingBuildWithOps(ops, BaseCfg(true, true));
        REQUIRE(r.has_value());
        EXPECT_EQ(CountLevel3Leaves(ops, r.value().pdpt_phys), 512u);
    }
    // No 1 GiB support: no level-3 PS leaf may exist; the identity map still
    // translates every address 1:1 through 2 MiB leaves.
    {
        static BigPool pool;
        const PageTableMemOps ops = pool.Ops();
        auto r = VtdPagingBuildWithOps(ops, BaseCfg(false, true));
        REQUIRE(r.has_value());
        const VtdPagingState st = r.value();
        EXPECT_EQ(CountLevel3Leaves(ops, st.pdpt_phys), 0u);
        for (const u64 iova :
             {0x1000ULL, 0x40123456ULL, 0x7FFFFFFFULL, 0x80000000ULL, 0x1234567000ULL, 0x7FFFFFF000ULL})
        {
            auto w = VtdWalkWithOps(ops, st, 0u, 2u, 0u, iova, true);
            EXPECT_TRUE(w.has_value() && w.value() == iova);
        }
    }
    // Neither 1 GiB nor 2 MiB leaves: 4 KiB tables for 512 GiB cannot be
    // built; fail closed instead of programming reserved bits, leak-free.
    {
        static BigPool pool;
        const PageTableMemOps ops = pool.Ops();
        auto r = VtdPagingBuildWithOps(ops, BaseCfg(false, false));
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_TRUE(r.error() == ErrorCode::Unsupported);
        EXPECT_EQ(pool.live, 0u);
    }
}

// A unity region (RMRR) of at least 1 GiB, 1 GiB aligned, pre-mapped into an
// isolated per-device domain must follow the hardware SLLPS bits exactly like
// the base identity map: no level-3 PS leaf without 1 GiB support.
u32 AssignWithGiBUnity(bool g1, bool m2, bool* assigned)
{
    static BigPool pool;
    pool = BigPool{};
    const PageTableMemOps ops = pool.Ops();
    auto r = VtdPagingBuildWithOps(ops, BaseCfg(g1, m2));
    REQUIRE(r.has_value());
    VtdPagingState st = r.value();
    REQUIRE(st.agaw_levels == 3u);
    UnityRange unity[1]{};
    unity[0].phys_start = 1ULL << 30u;
    unity[0].phys_end = 2ULL << 30u;
    unity[0].segment = 0u;
    unity[0].devid_start = static_cast<u16>((1u << 8u) | (4u << 3u));
    unity[0].devid_end = unity[0].devid_start;
    unity[0].global = false;
    VtdDeviceDomain domains[2]{};
    auto d = VtdAssignDeviceDomainWithOps(ops, st, domains, 2u, 0u, 1u, 4u, 0u, unity, 1u);
    *assigned = d.has_value();
    if (!d.has_value())
        return 0u;
    for (const VtdDeviceDomain& dom : domains)
    {
        if (dom.active)
            return CountLevel3Leaves(ops, dom.slpt_root_phys);
    }
    return 0u;
}

void TestIsolatedDomainUnityHonoursSllps()
{
    bool ok = false;
    EXPECT_EQ(AssignWithGiBUnity(true, true, &ok), 1u); // control: one 1 GiB leaf
    EXPECT_TRUE(ok);
    EXPECT_EQ(AssignWithGiBUnity(false, true, &ok), 0u); // 2 MiB leaves only
    EXPECT_TRUE(ok);
}

} // namespace

int main()
{
    TestIommuOffLastTokenWins();
    TestFirmwareTableVerdict();
    TestBaseIdentityMapHonoursSllps();
    TestIsolatedDomainUnityHonoursSllps();
    return ::duetos_host_test::finish_main("lg_iommu_failclosed");
}
