// Hosted tests for the DP-20 VT-d domain model in
// kernel/drivers/iommu/vtd_paging.cpp (linked with DUETOS_HOST_TEST=1):
//
//   1. Strict unity-only default domain: a BDF no driver attached translates
//      ONLY its unity regions; the 512 GiB identity lives in the separate
//      legacy tree (before DP-20 Strict identity-mapped every BDF).
//   2. An isolated domain reaches exactly the pages mapped into it: not the
//      page before or after, not another device's buffer, not an arbitrary
//      address below 512 GiB.
//   3. Domain ids stay below the CAP.ND limit, are handed out round robin (no
//      immediate reuse after destroy) and a quarantined id (failed destroy
//      flush) is never handed out again.
//   4. With the full 16-bit space, 64 devices attach and the 65th fails
//      closed (backend capacity = the unified table's 64).

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/vtd_paging.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <vector>

// ASSERT_TRUE in host_test_helper.h returns an int (main-only); these tests
// stop inside void helpers instead.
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

struct FramePool
{
    static constexpr u32 kFrames = 2048u;
    static constexpr u64 kBase = 0x0000000010000000ULL;
    std::vector<std::array<u8, 4096>> frames = std::vector<std::array<u8, 4096>>(kFrames);
    std::vector<bool> used = std::vector<bool>(kFrames, false);

    static u64 Alloc(void* ctx)
    {
        auto* self = static_cast<FramePool*>(ctx);
        for (u32 i = 0; i < kFrames; ++i)
        {
            if (!self->used[i])
            {
                self->used[i] = true;
                self->frames[i].fill(0u);
                return kBase + static_cast<u64>(i) * 4096ULL;
            }
        }
        return 0ULL;
    }
    static void Free(void* ctx, u64 phys)
    {
        auto* self = static_cast<FramePool*>(ctx);
        const u64 idx = (phys - kBase) / 4096ULL;
        if (phys < kBase || idx >= kFrames || !self->used[idx])
            std::abort();
        self->used[idx] = false;
    }
    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<FramePool*>(ctx);
        const u64 idx = (phys - kBase) / 4096ULL;
        if (phys < kBase || idx >= kFrames)
            std::abort();
        return self->frames[idx].data() + (phys & 0xFFFULL);
    }
    PageTableMemOps Ops() { return PageTableMemOps{&Alloc, &Free, &PhysToVirt, this}; }
};

constexpr u64 kUnityStart = 0x000A0000ULL; // firmware region every device keeps
constexpr u64 kUnityEnd = 0x000C0000ULL;

struct Fixture
{
    FramePool pool;
    PageTableMemOps ops = pool.Ops();
    UnityRange unity[1]{};
    VtdPagingState st{};
    std::vector<VtdDeviceDomain> doms = std::vector<VtdDeviceDomain>(kMaxIsolatedDomains);

    bool Build(bool unity_only, u32 did_limit)
    {
        unity[0].phys_start = kUnityStart;
        unity[0].phys_end = kUnityEnd;
        unity[0].global = true;
        VtdPagingBuildConfig cfg{};
        cfg.policy = IommuPolicyMode::Strict;
        cfg.hw_supports_39bit = true;
        cfg.hw_supports_48bit = true;
        cfg.unity_regions = unity;
        cfg.unity_region_count = 1u;
        cfg.strict_unity_only = unity_only;
        cfg.domain_id_limit = did_limit;
        auto r = VtdPagingBuildWithOps(ops, cfg);
        if (!r.has_value())
            return false;
        st = r.value();
        return true;
    }
    ::duetos::core::Result<u16> Assign(u8 bus, u8 dev, u8 func)
    {
        return VtdAssignDeviceDomainWithOps(ops, st, doms.data(), kMaxIsolatedDomains, 0u, bus, dev, func, unity, 1u);
    }
    VtdDeviceDomain* Find(u16 did)
    {
        for (auto& d : doms)
        {
            if (d.active && d.domain_id == did)
                return &d;
        }
        return nullptr;
    }
    bool Walks(u8 bus, u8 dev, u8 func, u64 addr) { return VtdWalkWithOps(ops, st, bus, dev, func, addr).has_value(); }
};

void TestUnattachedBdfReachesOnlyUnity()
{
    Fixture f;
    REQUIRE(f.Build(/*unity_only=*/true, 0u));
    EXPECT_TRUE(f.st.default_unity_only);
    EXPECT_NE(f.st.legacy_slpt_root, 0ULL);

    EXPECT_TRUE(f.Walks(0u, 5u, 0u, kUnityStart));
    EXPECT_TRUE(f.Walks(0u, 5u, 0u, kUnityEnd - 0x1000ULL));
    EXPECT_FALSE(f.Walks(0u, 5u, 0u, kUnityEnd));
    EXPECT_FALSE(f.Walks(0u, 5u, 0u, 0x00100000ULL));
    EXPECT_FALSE(f.Walks(0u, 5u, 0u, 0x40000000ULL));
    EXPECT_FALSE(f.Walks(3u, 0u, 0u, 0x0000007FFFFFF000ULL));

    // The legacy tree still identity-maps the whole 512 GiB window.
    auto legacy = VtdWalkRootWithOps(f.ops, f.st.legacy_slpt_root, f.st.agaw_levels, 0x0000004012345000ULL);
    REQUIRE(legacy.has_value());
    EXPECT_EQ(legacy.value(), 0x0000004012345000ULL);

    // A legacy-identity device reaches arbitrary memory again, others do not.
    VtdContextChange change{};
    REQUIRE(VtdAssignLegacyIdentityWithOps(f.ops, f.st, 0u, 0x14u, 0u, &change).has_value());
    EXPECT_TRUE(f.Walks(0u, 0x14u, 0u, 0x40000000ULL));
    EXPECT_FALSE(f.Walks(0u, 0x15u, 0u, 0x40000000ULL));

    // Without strict_unity_only (Passthrough fallback / older callers) the
    // default domain is the identity table and there is no legacy tree.
    Fixture g;
    REQUIRE(g.Build(/*unity_only=*/false, 0u));
    EXPECT_FALSE(g.st.default_unity_only);
    EXPECT_TRUE(g.Walks(0u, 5u, 0u, 0x40000000ULL));
    EXPECT_FALSE(VtdAssignLegacyIdentityWithOps(g.ops, g.st, 0u, 0x14u, 0u, &change).has_value());
}

void TestIsolatedDomainReachesOnlyItsPages()
{
    Fixture f;
    REQUIRE(f.Build(true, 0u));
    auto a = f.Assign(0u, 2u, 0u);
    auto b = f.Assign(0u, 3u, 0u);
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    VtdDeviceDomain* da = f.Find(a.value());
    VtdDeviceDomain* db = f.Find(b.value());
    REQUIRE(da != nullptr && db != nullptr);

    constexpr u64 kBufA = 0x01230000ULL; // 2 pages
    constexpr u64 kBufB = 0x04560000ULL;
    REQUIRE(VtdMapDevicePagesWithOps(f.ops, *da, kBufA, kBufA, 2u, true, true).has_value());
    REQUIRE(VtdMapDevicePagesWithOps(f.ops, *db, kBufB, kBufB, 1u, true, true).has_value());

    auto in = VtdWalkWithOps(f.ops, f.st, 0u, 2u, 0u, kBufA + 0x1234ULL);
    REQUIRE(in.has_value());
    EXPECT_EQ(in.value(), kBufA + 0x1234ULL);
    EXPECT_FALSE(f.Walks(0u, 2u, 0u, kBufA - 0x1000ULL));
    EXPECT_FALSE(f.Walks(0u, 2u, 0u, kBufA + 0x2000ULL));
    EXPECT_FALSE(f.Walks(0u, 2u, 0u, kBufB));
    EXPECT_FALSE(f.Walks(0u, 3u, 0u, kBufA));
    EXPECT_FALSE(f.Walks(0u, 2u, 0u, 0x0000003000000000ULL));
    EXPECT_TRUE(f.Walks(0u, 2u, 0u, kUnityStart)); // unity regions preserved
}

void TestDomainIdLimitRoundRobinQuarantine()
{
    // CAP.ND = 0: 16 domain ids, 0..2 reserved -> 13 isolated ids (3..15).
    EXPECT_EQ(VtdDomainIdLimitFromCap(0u), 16u);
    EXPECT_EQ(VtdDomainIdLimitFromCap(2u), 256u);
    EXPECT_EQ(VtdDomainIdLimitFromCap(6u), 0x10000u);
    EXPECT_EQ(VtdDomainIdLimitFromCap(7u), 0x10000u);

    Fixture f;
    REQUIRE(f.Build(true, VtdDomainIdLimitFromCap(0u)));
    std::vector<u16> dids;
    for (u8 dev = 1u; dev <= 13u; ++dev)
    {
        auto r = f.Assign(1u, dev, 0u);
        REQUIRE(r.has_value());
        EXPECT_TRUE(r.value() >= kFirstIsolatedDomainId && r.value() < 16u);
        dids.push_back(r.value());
    }
    EXPECT_FALSE(f.Assign(1u, 14u, 0u).has_value()); // id space exhausted

    // Destroy the first two; quarantine one of them (its flush "failed").
    REQUIRE(VtdDestroyDeviceDomainWithOps(f.ops, f.st, f.doms.data(), kMaxIsolatedDomains, dids[0]).has_value());
    REQUIRE(VtdDestroyDeviceDomainWithOps(f.ops, f.st, f.doms.data(), kMaxIsolatedDomains, dids[1]).has_value());
    EXPECT_TRUE(VtdQuarantineDomainId(f.st, dids[0]));
    auto again = f.Assign(1u, 20u, 0u);
    REQUIRE(again.has_value());
    EXPECT_EQ(again.value(), dids[1]); // only non-quarantined free id
    EXPECT_FALSE(f.Assign(1u, 21u, 0u).has_value());
}

void TestRoundRobinNoImmediateReuse()
{
    Fixture f;
    REQUIRE(f.Build(true, 0u));
    auto a = f.Assign(2u, 1u, 0u);
    REQUIRE(a.has_value());
    REQUIRE(VtdDestroyDeviceDomainWithOps(f.ops, f.st, f.doms.data(), kMaxIsolatedDomains, a.value()).has_value());
    auto b = f.Assign(2u, 1u, 0u);
    REQUIRE(b.has_value());
    EXPECT_NE(b.value(), a.value());
}

void TestSixtyFourDevicesThenFailClosed()
{
    Fixture f;
    REQUIRE(f.Build(true, 0u));
    u32 ok = 0u;
    for (u32 i = 0u; i < kMaxIsolatedDomains; ++i)
    {
        if (f.Assign(static_cast<u8>(4u + i / 32u), static_cast<u8>(i % 32u), 0u).has_value())
            ++ok;
    }
    EXPECT_EQ(ok, 64u);
    EXPECT_EQ(kMaxIsolatedDomains, 64u);
    EXPECT_FALSE(f.Assign(9u, 0u, 0u).has_value());
    EXPECT_FALSE(f.Walks(9u, 0u, 0u, 0x40000000ULL)); // unattached stays blocked
}

} // namespace

int main()
{
    TestUnattachedBdfReachesOnlyUnity();
    TestIsolatedDomainReachesOnlyItsPages();
    TestDomainIdLimitRoundRobinQuarantine();
    TestRoundRobinNoImmediateReuse();
    TestSixtyFourDevicesThenFailClosed();
    return duetos_host_test::finish_main("iommu_domain_id_wrap");
}
