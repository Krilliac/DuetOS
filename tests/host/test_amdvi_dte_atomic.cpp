// Hosted tests for the DP-20 AMD-Vi device-table changes in
// kernel/drivers/iommu/amdvi.cpp (linked with DUETOS_HOST_TEST=1):
//
//   1. AmdViWriteDte never exposes a torn translation: every intermediate DTE
//      the IOMMU could fetch either grants nothing (IR=IW=0) or is exactly the
//      old or the new entry.
//   2. Domain assign / destroy keep the interrupt-remapping qwords (2, 3).
//      Before DP-20 assign re-encoded the whole DTE (dropping IV + the IRT
//      root) and FailClosed destroy wrote an all-zero DTE (V=0, which does not
//      block DMA).
//   3. FailClosed destroy leaves the blocked DTE (V=1, TV=1, Mode=0, IR=IW=0).
//   4. Strict unity-only default domain + legacy identity (DID 2) walks.
//   5. Isolated domain-id allocation: round robin (no immediate reuse after a
//      destroy) and quarantined ids are skipped.
//   6. Fault suppression sets only DTE bit 97 (SuppressFault).

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/amdvi_regs.h"
#include "drivers/iommu/iommu.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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
using namespace duetos::drivers::iommu::amdvi;

// 4 KiB frame pool with a real free list so destroy/assign cycles do not run dry.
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
                return kBase + u64(i) * 4096ULL;
            }
        }
        return 0ULL;
    }
    static void Free(void* ctx, u64 phys)
    {
        auto* self = static_cast<FramePool*>(ctx);
        self->used[static_cast<std::size_t>((phys - kBase) / 4096ULL)] = false;
    }
    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<FramePool*>(ctx);
        if (phys < kBase || phys >= kBase + u64(kFrames) * 4096ULL)
            std::abort();
        const u64 off = phys - kBase;
        return self->frames[static_cast<std::size_t>(off / 4096ULL)].data() + (off & 0xFFFULL);
    }
    PageTableMemOps Ops()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = &Alloc;
        ops.free_frame = &Free;
        ops.phys_to_virt = &PhysToVirt;
        ops.ctx = this;
        return ops;
    }
};

constexpr u64 kDtePhys = 0x0000000020000000ULL;
constexpr u32 kDteEntries = 128u;
// An interrupt-remapping setup as AmdViEnableIntrRemapForDevice leaves it:
// IV + IntTabLen + IRT root in qword 2, plus a pass bit.
constexpr u64 kIrQ2 = kDteQ2Iv | (8ULL << 1) | 0x0000000012345000ULL | kDteQ2InitPass;
constexpr u64 kIrQ3 = 0x00000000000000A5ULL;

// ---- 1. torn-write freedom -----------------------------------------------------

AmdViDte g_observed{};
AmdViDte g_old{};
AmdViDte g_new{};
u32 g_stores = 0;
u32 g_unsafe = 0;
u32 g_q0_stores = 0;

bool SameDte(const AmdViDte& a, const AmdViDte& b)
{
    return std::memcmp(&a, &b, sizeof(AmdViDte)) == 0;
}

void RecordStore(const AmdViDte*, u32 qword, u64 value)
{
    ++g_stores;
    if (qword == 0u)
        ++g_q0_stores;
    g_observed.qword[qword] = value;
    // What the IOMMU could fetch right now: anything granting access must be
    // a complete old or new entry.
    const bool grants = (g_observed.qword[0] & (kDteQ0Ir | kDteQ0Iw)) != 0u ||
                        (g_observed.qword[0] & kDteQ0Valid) == 0u; // V=0 does not translate (passthrough)
    if (grants && !SameDte(g_observed, g_old) && !SameDte(g_observed, g_new))
        ++g_unsafe;
}

void TestWriteDteNeverTorn()
{
    AmdViDteConfig a{};
    a.mode = kDteMode4Level;
    a.page_table_root = 0x0000000011111000ULL;
    a.domain_id = 3;
    AmdViDteConfig b = a;
    b.page_table_root = 0x0000000022222000ULL;
    b.domain_id = 4;
    AmdViDte slot = EncodeDte(a);
    slot.qword[2] = kIrQ2;
    slot.qword[3] = kIrQ3;
    g_old = slot;
    g_observed = slot;
    g_new = AmdViComposeDtePreservingIr(slot, b);
    g_stores = g_unsafe = g_q0_stores = 0;
    AmdViSetDteStoreHookForHostTest(&RecordStore);
    AmdViWriteDte(&slot, g_new);
    AmdViSetDteStoreHookForHostTest(nullptr);
    EXPECT_EQ(g_stores, 5u);
    EXPECT_EQ(g_q0_stores, 2u); // block first, publish last
    EXPECT_EQ(g_unsafe, 0u);
    EXPECT_TRUE(SameDte(slot, g_new));
    EXPECT_EQ(slot.qword[2], kIrQ2);
    EXPECT_EQ(slot.qword[3], kIrQ3);

    // From an empty (V=0) slot the intermediate state is blocked, not V=0.
    AmdViDte empty{};
    g_old = empty;
    g_observed = empty;
    g_new = EncodeDte(b);
    g_unsafe = 0;
    AmdViSetDteStoreHookForHostTest(&RecordStore);
    AmdViWriteDte(&empty, g_new);
    AmdViSetDteStoreHookForHostTest(nullptr);
    EXPECT_EQ(g_unsafe, 0u);
}

void TestBlockedDte()
{
    AmdViDte cur{};
    cur.qword[0] =
        kDteQ0Valid | kDteQ0Tv | kDteQ0Ir | kDteQ0Iw | (u64(kDteMode4Level) << kDteQ0ModeShift) | 0x0000000033333000ULL;
    cur.qword[1] = 7u | kDteQ1IotlbEnable;
    cur.qword[2] = kIrQ2;
    cur.qword[3] = kIrQ3;
    const AmdViDte blk = AmdViBlockedDte(cur);
    EXPECT_EQ(blk.qword[0], kDteQ0Valid | kDteQ0Tv);
    EXPECT_EQ(blk.qword[0] & kDteQ0ModeMask, 0u);
    EXPECT_EQ(blk.qword[1], 7u);
    EXPECT_EQ(blk.qword[2], kIrQ2);
    EXPECT_EQ(blk.qword[3], kIrQ3);
}

// ---- 2-6. through the production assign / destroy builders --------------------

struct AmdFixture
{
    FramePool pool;
    alignas(32) std::array<AmdViDte, kDteEntries> dte{};
    UnityRange unity[1]{};
    AmdViPagingState paging{};
    AmdViDeviceDomain domains[8]{};
    AmdViDidAllocator dids{};

    bool Build(bool unity_only)
    {
        unity[0] = {0x000A0000ULL, 0x000C0000ULL, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};
        AmdViPagingBuildConfig cfg{};
        cfg.policy = IommuPolicyMode::Strict;
        cfg.unity_regions = unity;
        cfg.unity_region_count = 1u;
        cfg.strict_unity_only = unity_only;
        auto r = AmdViPagingBuildWithOps(pool.Ops(), dte.data(), kDtePhys, static_cast<u32>(sizeof(dte)), cfg);
        if (!r.has_value())
            return false;
        paging = r.value();
        return true;
    }
    core::Result<u16> Assign(u16 devid)
    {
        return AmdViAssignDeviceDomainWithOps(pool.Ops(), dte.data(), kDteEntries, domains, 8u, 0u, devid, unity, 1u,
                                              &dids);
    }
    core::Result<void> Destroy(u16 did, IommuDetachMode mode)
    {
        return AmdViDestroyDeviceDomainWithOps(pool.Ops(), dte.data(), kDteEntries, paging, domains, 8u, did, mode);
    }
};

void TestAssignDestroyPreserveInterruptRemap()
{
    AmdFixture f;
    REQUIRE(f.Build(/*unity_only=*/true));
    const u16 devid = 0x0010u;
    f.dte[devid].qword[2] = kIrQ2;
    f.dte[devid].qword[3] = kIrQ3;

    auto did = f.Assign(devid);
    REQUIRE(did.has_value());
    EXPECT_EQ(did.value(), kAmdViFirstIsolatedDomainId);
    EXPECT_EQ(f.dte[devid].qword[2], kIrQ2); // RED before DP-20: re-encoded to IV=0
    EXPECT_EQ(f.dte[devid].qword[3], kIrQ3);

    REQUIRE(f.Destroy(did.value(), IommuDetachMode::FailClosed).has_value());
    const AmdViDteConfig blk = DecodeDte(f.dte[devid]);
    EXPECT_TRUE(blk.valid && blk.tv); // RED before DP-20: all-zero DTE (V=0)
    EXPECT_EQ(blk.mode, 0u);
    EXPECT_FALSE(blk.ir || blk.iw);
    EXPECT_EQ(f.dte[devid].qword[2], kIrQ2);
    EXPECT_FALSE(AmdViWalkWithOps(f.pool.Ops(), f.dte.data(), kDteEntries, devid, 0x000A1000ULL, false).has_value());

    auto again = f.Assign(devid);
    REQUIRE(again.has_value());
    REQUIRE(f.Destroy(again.value(), IommuDetachMode::RestoreDefault).has_value());
    EXPECT_EQ(f.dte[devid].qword[2], kIrQ2);
    EXPECT_EQ(f.dte[devid].qword[3], kIrQ3);
    EXPECT_EQ(f.dte[devid].qword[1] & kDteQ1DomainIdMask, u64(kAmdViDefaultDomainId));
}

void TestUnityOnlyDefaultAndLegacyIdentity()
{
    AmdFixture f;
    REQUIRE(f.Build(/*unity_only=*/true));
    EXPECT_TRUE(f.paging.default_unity_only);
    EXPECT_NE(f.paging.legacy_pml4_phys, 0u);
    const auto ops = f.pool.Ops();
    // Default domain: the unity region only; arbitrary RAM is unreachable.
    auto unity = AmdViWalkWithOps(ops, f.dte.data(), kDteEntries, 0x0018u, 0x000A2000ULL, true);
    EXPECT_TRUE(unity.has_value() && unity.value() == 0x000A2000ULL);
    EXPECT_FALSE(AmdViWalkWithOps(ops, f.dte.data(), kDteEntries, 0x0018u, 0x00300000ULL, false).has_value());
    // Legacy identity (DID 2) for an unconverted driver: the old 512 GiB map.
    EXPECT_TRUE(AmdViAssignLegacyIdentityWithOps(f.dte.data(), kDteEntries, f.paging, 0x0018u).has_value());
    EXPECT_EQ(f.dte[0x0018u].qword[1] & kDteQ1DomainIdMask, u64(kAmdViLegacyIdentityDomainId));
    auto ram = AmdViWalkWithOps(ops, f.dte.data(), kDteEntries, 0x0018u, 0x00300000ULL, true);
    EXPECT_TRUE(ram.has_value() && ram.value() == 0x00300000ULL);
    // A neighbour stays on the unity-only default.
    EXPECT_FALSE(AmdViWalkWithOps(ops, f.dte.data(), kDteEntries, 0x0019u, 0x00300000ULL, false).has_value());

    // Without the unity-only build (Passthrough fallback / old config) there is
    // no legacy tree to assign.
    AmdFixture g;
    REQUIRE(g.Build(/*unity_only=*/false));
    EXPECT_FALSE(AmdViAssignLegacyIdentityWithOps(g.dte.data(), kDteEntries, g.paging, 0x0018u).has_value());
    auto old_default = AmdViWalkWithOps(g.pool.Ops(), g.dte.data(), kDteEntries, 0x0018u, 0x00300000ULL, true);
    EXPECT_TRUE(old_default.has_value());
}

void TestDomainIdRoundRobinAndQuarantine()
{
    AmdFixture f;
    REQUIRE(f.Build(true));
    auto a = f.Assign(0x0020u);
    REQUIRE(a.has_value());
    EXPECT_EQ(a.value(), 3u);
    REQUIRE(f.Destroy(a.value(), IommuDetachMode::FailClosed).has_value());
    // The just-freed DID is not handed out again immediately (stale IOTLB
    // entries tagged with it can only be trusted gone after a full flush).
    auto b = f.Assign(0x0028u);
    REQUIRE(b.has_value());
    EXPECT_EQ(b.value(), 4u);
    EXPECT_TRUE(AmdViQuarantineDomainId(f.dids, 5u));
    auto c = f.Assign(0x0030u);
    REQUIRE(c.has_value());
    EXPECT_EQ(c.value(), 6u); // 5 quarantined: skipped forever
}

void TestSuppressFaultBitOnly()
{
    AmdFixture f;
    REQUIRE(f.Build(true));
    const AmdViDte before = f.dte[0x0040u];
    EXPECT_TRUE(AmdViSetDteSuppressFaultWithOps(f.dte.data(), kDteEntries, 0x0040u).has_value());
    EXPECT_EQ(f.dte[0x0040u].qword[1], before.qword[1] | kDteQ1SuppressFault);
    EXPECT_EQ(f.dte[0x0040u].qword[0], before.qword[0]);
    EXPECT_EQ(f.dte[0x0040u].qword[2], before.qword[2]);
    EXPECT_FALSE(AmdViSetDteSuppressFaultWithOps(f.dte.data(), kDteEntries, 0x0400u).has_value());
}

} // namespace

int main()
{
    TestWriteDteNeverTorn();
    TestBlockedDte();
    TestAssignDestroyPreserveInterruptRemap();
    TestUnityOnlyDefaultAndLegacyIdentity();
    TestDomainIdRoundRobinAndQuarantine();
    TestSuppressFaultBitOnly();
    return duetos_host_test::finish_main("amdvi_dte_atomic");
}
