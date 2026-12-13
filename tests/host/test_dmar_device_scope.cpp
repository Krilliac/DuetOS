// Hosted tests for DMAR device scopes (queue i, DP-20) in
// kernel/drivers/iommu/dmar.cpp. The byte-level scope parser is Rust
// (dmar_rust/src/lib.rs, its own unit tests cover truncated / zero-length /
// odd / overflowing scopes); this covers the C++ consumers:
//
//   1. An RMRR whose scopes are resolvable PCI endpoints becomes one unity
//      record per listed device, so an isolated domain only receives the
//      RMRRs firmware listed for it (before: every RMRR, segment-wide).
//   2. No scope, an incomplete scope list, a sub-hierarchy scope or an
//      unresolvable bridge path keeps the RMRR segment-wide (fail-safe for
//      the device that needs it).
//   3. Multi-hop paths resolve through each bridge's secondary bus.
//   4. IOAPIC source-ids come from the DRHD IOAPIC scope.
//   5. End to end through the VT-d host backend: only the scoped device's
//      isolated domain maps the RMRR.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/iommu/vtd_regs.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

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
namespace dm = duetos::drivers::iommu::dmar;

constexpr u64 kRmrrA = 0x7A000000ULL; // scoped to 00:14.0 and 00:02.0
constexpr u64 kRmrrB = 0x7B000000ULL; // no scope

// 00:1C.0 is a bridge with secondary bus 3; nothing else answers.
bool FakeBridge(u16 segment, u8 bus, u8 dev, u8 func, u8* secondary_out)
{
    if (segment == 0u && bus == 0u && dev == 0x1Cu && func == 0u)
    {
        *secondary_out = 3u;
        return true;
    }
    return false;
}

void Reset()
{
    IommuResetForHostTest();
    VtdResetForHostTest();
    DmarResetForHostTest();
    DmarSetBridgeSecondaryBusFn(&FakeBridge);
}

u32 Collect(UnityRange* out, u32 cap)
{
    return DmarCollectUnityRegions(out, cap);
}

void TestEndpointScopesNarrowRmrr()
{
    Reset();
    REQUIRE(DmarAddRmrrForHostTest(0u, kRmrrA, kRmrrA + 0xFFFFULL));
    const u8 p14[] = {0x14u, 0u};
    const u8 p02[] = {0x02u, 0u};
    REQUIRE(DmarAddScopeForHostTest(true, 0u, dm::kDmarScopePciEndpoint, 0u, 0u, p14, 1u));
    REQUIRE(DmarAddScopeForHostTest(true, 0u, dm::kDmarScopePciEndpoint, 0u, 0u, p02, 1u));
    REQUIRE(DmarAddRmrrForHostTest(0u, kRmrrB, kRmrrB + 0xFFFULL));

    UnityRange u[8]{};
    const u32 n = Collect(u, 8u);
    EXPECT_EQ(n, 3u);
    EXPECT_EQ(u[0].phys_start, kRmrrA);
    EXPECT_EQ(u[0].devid_start, 0x00A0u); // 00:14.0
    EXPECT_EQ(u[0].devid_end, 0x00A0u);
    EXPECT_EQ(u[1].devid_start, 0x0010u); // 00:02.0
    EXPECT_FALSE(u[0].global);
    EXPECT_TRUE(UnityRangeMatchesDevice(u[0], 0u, 0x00A0u));
    EXPECT_FALSE(UnityRangeMatchesDevice(u[0], 0u, 0x00A8u));
    EXPECT_FALSE(UnityRangeMatchesDevice(u[1], 0u, 0x00A0u));
    // The unscoped RMRR stays segment-wide.
    EXPECT_EQ(u[2].phys_start, kRmrrB);
    EXPECT_EQ(u[2].devid_start, 0x0000u);
    EXPECT_EQ(u[2].devid_end, 0xFFFFu);
}

void TestFallbacksStaySegmentWide()
{
    const u8 p14[] = {0x14u, 0u};
    const u8 bad_bridge[] = {0x1Du, 0u, 0x00u, 0u}; // 00:1D.0 does not answer
    // Incomplete list.
    Reset();
    REQUIRE(DmarAddRmrrForHostTest(0u, kRmrrA, kRmrrA + 0xFFFULL));
    REQUIRE(DmarAddScopeForHostTest(true, 0u, dm::kDmarScopePciEndpoint, 0u, 0u, p14, 1u));
    DmarSetScopeIncompleteForHostTest(true, 0u);
    UnityRange u[4]{};
    EXPECT_EQ(Collect(u, 4u), 1u);
    EXPECT_EQ(u[0].devid_end, 0xFFFFu);
    // Sub-hierarchy scope.
    Reset();
    REQUIRE(DmarAddRmrrForHostTest(0u, kRmrrA, kRmrrA + 0xFFFULL));
    REQUIRE(DmarAddScopeForHostTest(true, 0u, dm::kDmarScopePciSubHierarchy, 0u, 0u, p14, 1u));
    EXPECT_EQ(Collect(u, 4u), 1u);
    EXPECT_EQ(u[0].devid_end, 0xFFFFu);
    // A bridge on the path does not answer.
    Reset();
    REQUIRE(DmarAddRmrrForHostTest(0u, kRmrrA, kRmrrA + 0xFFFULL));
    REQUIRE(DmarAddScopeForHostTest(true, 0u, dm::kDmarScopePciEndpoint, 0u, 0u, bad_bridge, 2u));
    EXPECT_EQ(Collect(u, 4u), 1u);
    EXPECT_EQ(u[0].devid_end, 0xFFFFu);
}

void TestMultiHopPathAndIoapicSid()
{
    Reset();
    dm::DuetosDmarScope sc{};
    sc.scope_type = dm::kDmarScopePciEndpoint;
    sc.start_bus = 0u;
    sc.path_len = 2u;
    sc.path[0] = 0x1Cu; // bridge 00:1C.0 -> bus 3
    sc.path[1] = 0u;
    sc.path[2] = 0x00u; // 03:00.0
    sc.path[3] = 0u;
    u16 bdf = 0u;
    EXPECT_TRUE(DmarResolveScopeBdf(sc, 0u, &bdf));
    EXPECT_EQ(bdf, 0x0300u);
    sc.path_len = 0u;
    EXPECT_FALSE(DmarResolveScopeBdf(sc, 0u, &bdf));
    sc.path_len = 1u;
    sc.path[0] = 32u; // device number out of range
    EXPECT_FALSE(DmarResolveScopeBdf(sc, 0u, &bdf));

    REQUIRE(DmarAddDrhdForHostTest(dm::kDmarDrhdFlagIncludePciAll, 0u, 0xFED90000ULL));
    const u8 pio[] = {0x1Fu, 0u};
    REQUIRE(DmarAddScopeForHostTest(false, 0u, dm::kDmarScopeHpet, 0u, 0xF0u, pio, 1u));
    REQUIRE(DmarAddScopeForHostTest(false, 0u, dm::kDmarScopeIoapic, 2u, 0xF0u, pio, 1u));
    u16 sid = 0u;
    EXPECT_TRUE(DmarIoapicSourceId(2u, &sid));
    EXPECT_EQ(sid, 0xF0F8u);                    // F0:1F.0
    EXPECT_FALSE(DmarIoapicSourceId(0u, &sid)); // HPET enumeration id 0 is not an IOAPIC
    EXPECT_FALSE(DmarIoapicSourceId(9u, &sid));
}

// --- VT-d host backend: RMRR reaches only the scoped device's domain -------

struct FramePool
{
    static constexpr u32 kFrames = 512u;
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
        self->used[(phys - kBase) / 4096ULL] = false;
    }
    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<FramePool*>(ctx);
        const u64 idx = (phys - kBase) / 4096ULL;
        if (phys < kBase || idx >= kFrames)
            std::abort();
        return self->frames[idx].data() + (phys & 0xFFFULL);
    }
};

void TestIsolatedDomainsGetOnlyTheirRmrr()
{
    Reset();
    REQUIRE(DmarAddRmrrForHostTest(0u, kRmrrA, kRmrrA + 0xFFFULL));
    const u8 p14[] = {0x14u, 0u};
    REQUIRE(DmarAddScopeForHostTest(true, 0u, dm::kDmarScopePciEndpoint, 0u, 0u, p14, 1u));

    static FramePool pool;
    PageTableMemOps ops{&FramePool::Alloc, &FramePool::Free, &FramePool::PhysToVirt, &pool};
    UnityRange unity[4]{};
    const u32 nu = Collect(unity, 4u);
    vtd_paging::VtdPagingBuildConfig cfg{};
    cfg.policy = IommuPolicyMode::Strict;
    cfg.hw_supports_48bit = true;
    cfg.unity_regions = unity;
    cfg.unity_region_count = nu;
    cfg.strict_unity_only = true;
    auto st_r = vtd_paging::VtdPagingBuildWithOps(ops, cfg);
    REQUIRE(st_r.has_value());
    static vtd_paging::VtdPagingState st;
    st = st_r.value();

    alignas(8) static std::array<u8, 0x1000> mmio{};
    std::memset(mmio.data(), 0, mmio.size());
    const u32 gsts = vtd::kGstsTes | vtd::kGstsRtps;
    std::memcpy(mmio.data() + vtd::kRegGsts, &gsts, sizeof(gsts));
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = mmio.data();
    vinfo.cap_raw = vtd::kCapDrd | vtd::kCapDwd;
    vinfo.iotlb_register_offset = 0x800u;
    REQUIRE(VtdRegisterFakeIommuForHostTest(vinfo));
    IommuAttachVtdHostBackend(ops, &st);
    IommuSetPolicyMode(IommuPolicyMode::Strict);

    u16 dom_scoped = 0u;
    u16 dom_other = 0u;
    REQUIRE(IommuCreateDeviceDomain(0u, 0u, 0x14u, 0u, &dom_scoped).has_value());
    REQUIRE(IommuCreateDeviceDomain(0u, 0u, 0x15u, 0u, &dom_other).has_value());
    EXPECT_TRUE(vtd_paging::VtdWalkWithOps(ops, st, 0u, 0x14u, 0u, kRmrrA).has_value());
    EXPECT_FALSE(vtd_paging::VtdWalkWithOps(ops, st, 0u, 0x15u, 0u, kRmrrA).has_value());
    // The shared default domain keeps every RMRR (a driverless device may need it).
    EXPECT_TRUE(vtd_paging::VtdWalkWithOps(ops, st, 0u, 0x16u, 0u, kRmrrA).has_value());
    IommuResetForHostTest();
}

} // namespace

int main()
{
    TestEndpointScopesNarrowRmrr();
    TestFallbacksStaySegmentWide();
    TestMultiHopPathAndIoapicSid();
    TestIsolatedDomainsGetOnlyTheirRmrr();
    return duetos_host_test::finish_main("dmar_device_scope");
}
