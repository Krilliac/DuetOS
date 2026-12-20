// Hosted unit tests for Wave 23 Track 8 (IOMMU Bare-Metal Hardening):
//   1. Runtime policy modes (Strict / Passthrough / Off) & critical unity
//      region registry (UEFI GOP linear framebuffer >512 GiB + xHCI buffers)
//   2. RMRR & IVMD unity range builders (`BuildRmrrUnityRange`, `MergeUnityRegions`)
//      and >512 GiB 4-level identity/unity page-table mapping on VT-d & AMD-Vi
//   3. Passthrough hardware mode (VT-d ECAP.PT TT=0x2, AMD-Vi DTE Mode=0) and
//      512 GiB + unity identity fallback when hardware lacks PT support
//   4. Per-BDF isolation domains preserving matching RMRR/IVMD/GOP unity pages
//      (fail-closed against unity overwrite/unmap) + invalidation helpers
//   5. BIOS-pre-enabled IOMMU safe re-init (clean disable before reprogramming)
//   6. IVHD IOAPIC/HPET SpecialDevice decode + VT-d/AMD-Vi IRTE & IRTA builders
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/drivers/iommu/iommu.cpp
//   - kernel/drivers/iommu/vtd.cpp
//   - kernel/drivers/iommu/vtd_paging.cpp
//   - kernel/drivers/iommu/amdvi.cpp
//   - kernel/drivers/iommu/dmar.cpp
//   - kernel/drivers/iommu/ivrs.cpp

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
#include "drivers/iommu/amdvi_regs.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/iommu/vtd_regs.h"
#include "mm/dma.h"

#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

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

// Deterministic in-memory 4 KiB frame pool backing PageTableMemOps so the exact
// production VT-d and AMD-Vi page-table builders and walkers run under host tests.
struct FakeFramePool
{
    static constexpr u32 kMaxFrames = 256u;
    static constexpr u64 kBasePhys = 0x0000000010000000ULL;

    alignas(4096) std::array<std::array<u8, 4096>, kMaxFrames> frames{};
    u32 next_free = 0u;
    u32 alloc_cap = kMaxFrames;
    bool spinlock_held = false;
    u32 allocs_under_lock = 0u;

    void Reset()
    {
        next_free = 0u;
        alloc_cap = kMaxFrames;
        spinlock_held = false;
        allocs_under_lock = 0u;
        for (auto& f : frames)
            f.fill(0u);
    }

    static u64 Alloc(void* ctx)
    {
        auto* self = static_cast<FakeFramePool*>(ctx);
        if (self->spinlock_held)
            ++self->allocs_under_lock;
        if (self->next_free >= kMaxFrames || self->next_free >= self->alloc_cap)
            return 0ULL;
        const u32 idx = self->next_free++;
        self->frames[idx].fill(0u);
        return kBasePhys + static_cast<u64>(idx) * 4096ULL;
    }

    static void Free(void*, u64) {}

    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<FakeFramePool*>(ctx);
        if (phys < kBasePhys)
            std::abort();
        const u64 off = phys - kBasePhys;
        const u32 idx = static_cast<u32>(off / 4096ULL);
        if (idx >= kMaxFrames)
            std::abort();
        return self->frames[idx].data() + (off & 0xFFFULL);
    }

    PageTableMemOps Ops()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = &FakeFramePool::Alloc;
        ops.free_frame = &FakeFramePool::Free;
        ops.phys_to_virt = &FakeFramePool::PhysToVirt;
        ops.ctx = this;
        return ops;
    }

    PageTableMemOps PhysOnlyOps()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = nullptr;
        ops.free_frame = nullptr;
        ops.phys_to_virt = &FakeFramePool::PhysToVirt;
        ops.ctx = this;
        return ops;
    }
};

// Host-test mirror of the kernel PreallocFramePool contract: reserves frames
// from FakeFramePool while spinlock_held==false, then serves PopFrame() under
// spinlock_held==true with zero underlying frame-allocator invocations.
struct HostPreallocPool
{
    FakeFramePool* backing = nullptr;
    std::array<u64, 32> reserved{};
    u32 count = 0u;
    u32 used = 0u;

    bool Reserve(FakeFramePool& pool, u32 n)
    {
        backing = &pool;
        count = 0u;
        used = 0u;
        if (n > reserved.size())
            return false;
        for (u32 i = 0u; i < n; ++i)
        {
            const u64 f = FakeFramePool::Alloc(&pool);
            if (f == 0ULL)
                return false;
            reserved[count++] = f;
        }
        return true;
    }

    static u64 Pop(void* ctx)
    {
        auto* self = static_cast<HostPreallocPool*>(ctx);
        if (self == nullptr || self->used >= self->count)
            return 0ULL;
        return self->reserved[self->used++];
    }

    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<HostPreallocPool*>(ctx);
        return FakeFramePool::PhysToVirt(self->backing, phys);
    }

    PageTableMemOps Ops()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = &HostPreallocPool::Pop;
        ops.free_frame = nullptr;
        ops.phys_to_virt = &HostPreallocPool::PhysToVirt;
        ops.ctx = this;
        return ops;
    }
};

void WriteLe16(std::vector<u8>& buf, usize off, u16 v)
{
    buf[off + 0u] = static_cast<u8>(v & 0xFFu);
    buf[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(std::vector<u8>& buf, usize off, u32 v)
{
    buf[off + 0u] = static_cast<u8>(v & 0xFFu);
    buf[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
    buf[off + 2u] = static_cast<u8>((v >> 16u) & 0xFFu);
    buf[off + 3u] = static_cast<u8>((v >> 24u) & 0xFFu);
}

// ---------------------------------------------------------------------------
// 1. Policy Modes, Critical Unity Registry & MergeUnityRegions
// ---------------------------------------------------------------------------

void TestPolicyModesAndUnityRegistry()
{
    IommuResetForHostTest();

    // Default policy is Strict.
    EXPECT_EQ(IommuGetPolicyMode(), IommuPolicyMode::Strict);
    EXPECT_STREQ(IommuPolicyModeName(IommuPolicyMode::Strict), "strict");
    EXPECT_STREQ(IommuPolicyModeName(IommuPolicyMode::Passthrough), "passthrough");
    EXPECT_STREQ(IommuPolicyModeName(IommuPolicyMode::Off), "off");

    // Parse valid & invalid policy strings.
    IommuPolicyMode parsed = IommuPolicyMode::Strict;
    EXPECT_TRUE(IommuParsePolicyMode("off", &parsed));
    EXPECT_EQ(parsed, IommuPolicyMode::Off);
    EXPECT_TRUE(IommuParsePolicyMode("disabled", &parsed));
    EXPECT_EQ(parsed, IommuPolicyMode::Off);
    EXPECT_TRUE(IommuParsePolicyMode("passthrough", &parsed));
    EXPECT_EQ(parsed, IommuPolicyMode::Passthrough);
    EXPECT_TRUE(IommuParsePolicyMode("pt", &parsed));
    EXPECT_EQ(parsed, IommuPolicyMode::Passthrough);
    EXPECT_TRUE(IommuParsePolicyMode("strict", &parsed));
    EXPECT_EQ(parsed, IommuPolicyMode::Strict);
    EXPECT_FALSE(IommuParsePolicyMode("bogus", &parsed));
    EXPECT_FALSE(IommuParsePolicyMode(nullptr, &parsed));
    EXPECT_FALSE(IommuParsePolicyMode("strict", nullptr));

    // Off policy disables IommuEnableEffective and makes IommuEnableAtBoot a clean Ok no-op.
    IommuSetPolicyMode(IommuPolicyMode::Off);
    EXPECT_EQ(IommuGetPolicyMode(), IommuPolicyMode::Off);
    EXPECT_FALSE(IommuEnableEffective());
    auto off_r = IommuEnableAtBoot();
    EXPECT_TRUE(off_r.has_value());

    // Register UEFI GOP framebuffer above 512 GiB + unaligned xHCI BIOS handoff buffer.
    constexpr u64 kHighGopPhys = 0x0000008000000000ULL; // 512 GiB
    constexpr u64 kHighGopBytes = 32ULL * 1024ULL * 1024ULL;
    EXPECT_TRUE(IommuRegisterCriticalUnityRegion(kHighGopPhys, kHighGopBytes, "uefi-gop-fb"));
    // Exact duplicate is idempotent.
    EXPECT_TRUE(IommuRegisterCriticalUnityRegion(kHighGopPhys, kHighGopBytes, "uefi-gop-fb"));
    EXPECT_EQ(IommuCriticalUnityRegionCount(), 1u);

    EXPECT_TRUE(IommuRegisterCriticalUnityRegion(0x000000007F000123ULL, 0x1500ULL, "xhci-handoff"));
    EXPECT_EQ(IommuCriticalUnityRegionCount(), 2u);

    const IommuUnityRegion* r0 = IommuCriticalUnityRegion(0u);
    ASSERT_TRUE(r0 != nullptr);
    EXPECT_EQ(r0->phys_start, kHighGopPhys);
    EXPECT_EQ(r0->phys_end, kHighGopPhys + kHighGopBytes);
    EXPECT_TRUE(r0->global && r0->read && r0->write);
    EXPECT_STREQ(r0->tag, "uefi-gop-fb");

    const IommuUnityRegion* r1 = IommuCriticalUnityRegion(1u);
    ASSERT_TRUE(r1 != nullptr);
    EXPECT_EQ(r1->phys_start, 0x000000007F000000ULL);
    EXPECT_EQ(r1->phys_end, 0x000000007F002000ULL);
    EXPECT_STREQ(r1->tag, "xhci-handoff");

    // Reject malformed critical unity registrations.
    EXPECT_FALSE(IommuRegisterCriticalUnityRegion(0x1000ULL, 0ULL, "zero"));
    EXPECT_FALSE(IommuRegisterCriticalUnityRegion(~0ULL - 0x100ULL, 0x200ULL, "wrap"));
    EXPECT_FALSE(IommuRegisterCriticalUnityRegion(1ULL << 52, 0x1000ULL, "over52"));
    EXPECT_EQ(IommuCriticalUnityRegionCount(), 2u);

    // MergeUnityRegions: unsorted + overlapping + adjacent coalescing.
    UnityRange raw[5]{};
    raw[0] = {0x000C0000ULL, 0x000D0000ULL, 0u, 0u, 0xFFFFu, true, false, false};
    raw[1] = {0x000A0000ULL, 0x000B0000ULL, 0u, 0u, 0xFFFFu, true, true, false};
    raw[2] = {0x000B0000ULL, 0x000C0000ULL, 0u, 0u, 0xFFFFu, true, false, false}; // adjacent to raw[1] & raw[0]
    raw[3] = {kHighGopPhys, kHighGopPhys + kHighGopBytes, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};
    raw[4] = {0x000A8000ULL, 0x000B8000ULL, 0u, 0u, 0xFFFFu, true, true, false}; // overlapping inside

    UnityRange merged[8]{};
    const u32 m = MergeUnityRegions(raw, 5u, merged, 8u);
    EXPECT_EQ(m, 2u);
    EXPECT_EQ(merged[0].phys_start, 0x000A0000ULL);
    EXPECT_EQ(merged[0].phys_end, 0x000D0000ULL);
    EXPECT_TRUE(merged[0].read && merged[0].write);
    EXPECT_EQ(merged[1].phys_start, kHighGopPhys);
    EXPECT_EQ(merged[1].phys_end, kHighGopPhys + kHighGopBytes);

    // Boundary overlap checks.
    EXPECT_FALSE(UnityRegionsOverlapSpan(merged, m, 0x0009F000ULL, 0x000A0000ULL));
    EXPECT_TRUE(UnityRegionsOverlapSpan(merged, m, 0x0009F000ULL, 0x000A1000ULL));
    EXPECT_TRUE(UnityRegionsOverlapSpan(merged, m, 0x000CF000ULL, 0x000D1000ULL));
    EXPECT_FALSE(UnityRegionsOverlapSpan(merged, m, 0x000D0000ULL, 0x000D1000ULL));

    IommuResetForHostTest();
}

// ---------------------------------------------------------------------------
// 2. DMAR BuildRmrrUnityRange & >512 GiB Unity Planning on VT-d & AMD-Vi
// ---------------------------------------------------------------------------

void TestRmrrBuilderAndHighUnityMapping()
{
    // BuildRmrrUnityRange: inclusive limit_address semantics (Intel VT-d §8.4).
    const DmarRmrrRange low = BuildRmrrUnityRange(0u, 0x000A0000ULL, 0x000BFFFFULL, 48u);
    EXPECT_TRUE(low.valid);
    EXPECT_EQ(low.phys_start, 0x000A0000ULL);
    EXPECT_EQ(low.phys_end, 0x000C0000ULL);
    EXPECT_FALSE(low.above_512gib);

    // Unaligned inclusive bounds expand outward to exact 4 KiB pages.
    const DmarRmrrRange unal = BuildRmrrUnityRange(1u, 0x00100123ULL, 0x00101000ULL, 48u);
    EXPECT_TRUE(unal.valid);
    EXPECT_EQ(unal.segment, 1u);
    EXPECT_EQ(unal.phys_start, 0x00100000ULL);
    EXPECT_EQ(unal.phys_end, 0x00102000ULL);

    // >512 GiB RMRR aperture.
    const DmarRmrrRange high = BuildRmrrUnityRange(0u, 0x0000010000004000ULL, 0x0000010000006FFFULL, 48u);
    EXPECT_TRUE(high.valid);
    EXPECT_TRUE(high.above_512gib);
    EXPECT_EQ(high.phys_start, 0x0000010000004000ULL);
    EXPECT_EQ(high.phys_end, 0x0000010000007000ULL);

    // Reject inverted, overflowing, and >HAW bounds.
    EXPECT_FALSE(BuildRmrrUnityRange(0u, 0x2000ULL, 0x1000ULL, 48u).valid);
    EXPECT_FALSE(BuildRmrrUnityRange(0u, 0x1000ULL, ~0ULL, 52u).valid);
    EXPECT_FALSE(BuildRmrrUnityRange(0u, 0x0000010000000000ULL, 0x0000010000001FFFULL, 39u).valid);

    // DmarCollectUnityRegions host-test seeding.
    DmarResetForHostTest();
    EXPECT_TRUE(DmarAddRmrrForHostTest(0u, 0x000A0000ULL, 0x000BFFFFULL, 47u));
    EXPECT_TRUE(DmarAddRmrrForHostTest(0u, 0x0000010000004000ULL, 0x0000010000006FFFULL, 47u));
    EXPECT_EQ(DmarMaxPhysBits(), 48u);
    UnityRange rmrr_out[4]{};
    const u32 n_rmrr = DmarCollectUnityRegions(rmrr_out, 4u);
    EXPECT_EQ(n_rmrr, 2u);
    EXPECT_EQ(rmrr_out[1].phys_start, 0x0000010000004000ULL);
    EXPECT_EQ(rmrr_out[1].phys_end, 0x0000010000007000ULL);
    DmarResetForHostTest();

    // VT-d 4-level >512 GiB GOP + high RMRR unity mapping + Passthrough modes.
    {
        using namespace duetos::drivers::iommu::vtd_paging;
        static FakeFramePool vtd_pool;
        vtd_pool.Reset();
        const PageTableMemOps vtd_ops = vtd_pool.Ops();

        UnityRange vtd_unity[2]{};
        vtd_unity[0] = {0x0000008000000000ULL, 0x0000008002000000ULL, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};
        vtd_unity[1] = {0x0000010000004000ULL, 0x0000010000007000ULL, 0u, 0u, 0xFFFFu, true, true, false};

        VtdPagingBuildConfig strict_cfg{};
        strict_cfg.policy = IommuPolicyMode::Strict;
        strict_cfg.hw_supports_pt = true;
        strict_cfg.hw_supports_39bit = true;
        strict_cfg.hw_supports_48bit = true;
        strict_cfg.unity_regions = vtd_unity;
        strict_cfg.unity_region_count = 2u;

        auto st_r = VtdPagingBuildWithOps(vtd_ops, strict_cfg);
        ASSERT_TRUE(st_r.has_value());
        const VtdPagingState st = st_r.value();
        EXPECT_EQ(st.agaw_levels, 4u);
        EXPECT_NE(st.pml4_phys, 0ULL);
        EXPECT_FALSE(st.passthrough_hw);
        EXPECT_EQ(st.high_unity_region_count, 2u);

        // Base [0, 512 GiB) identity walk.
        auto w_low = VtdWalkWithOps(vtd_ops, st, 0u, 2u, 0u, 0x40123456ULL, true);
        EXPECT_TRUE(w_low.has_value() && w_low.value() == 0x40123456ULL);
        // High GOP BAR >512 GiB (2 MiB leaf).
        auto w_gop = VtdWalkWithOps(vtd_ops, st, 0u, 2u, 0u, 0x0000008001234567ULL, true);
        EXPECT_TRUE(w_gop.has_value() && w_gop.value() == 0x0000008001234567ULL);
        // Just past GOP BAR -> NotFound.
        auto w_gop_oob = VtdWalkWithOps(vtd_ops, st, 0u, 2u, 0u, 0x0000008002000000ULL, false);
        EXPECT_FALSE(w_gop_oob.has_value());
        EXPECT_EQ(w_gop_oob.error(), core::ErrorCode::NotFound);
        // High RMRR >1 TiB (4 KiB leaf).
        auto w_rmrr = VtdWalkWithOps(vtd_ops, st, 0u, 2u, 0u, 0x0000010000005123ULL, true);
        EXPECT_TRUE(w_rmrr.has_value() && w_rmrr.value() == 0x0000010000005123ULL);
        auto w_rmrr_before = VtdWalkWithOps(vtd_ops, st, 0u, 2u, 0u, 0x0000010000003000ULL, false);
        EXPECT_FALSE(w_rmrr_before.has_value());
        EXPECT_EQ(w_rmrr_before.error(), core::ErrorCode::NotFound);

        // VT-d Passthrough mode with ECAP.PT supported (TT=0x2).
        VtdPagingBuildConfig pt_hw_cfg = strict_cfg;
        pt_hw_cfg.policy = IommuPolicyMode::Passthrough;
        pt_hw_cfg.hw_supports_pt = true;
        auto pt_hw_r = VtdPagingBuildWithOps(vtd_ops, pt_hw_cfg);
        ASSERT_TRUE(pt_hw_r.has_value());
        EXPECT_TRUE(pt_hw_r.value().passthrough_hw);
        EXPECT_FALSE(pt_hw_r.value().passthrough_fallback_identity);
        auto w_pt = VtdWalkWithOps(vtd_ops, pt_hw_r.value(), 3u, 5u, 1u, 0x0000123456789000ULL, true);
        EXPECT_TRUE(w_pt.has_value() && w_pt.value() == 0x0000123456789000ULL);

        // VT-d Passthrough mode WITHOUT ECAP.PT -> falls back to 512 GiB identity + high unity.
        VtdPagingBuildConfig pt_fb_cfg = strict_cfg;
        pt_fb_cfg.policy = IommuPolicyMode::Passthrough;
        pt_fb_cfg.hw_supports_pt = false;
        auto pt_fb_r = VtdPagingBuildWithOps(vtd_ops, pt_fb_cfg);
        ASSERT_TRUE(pt_fb_r.has_value());
        EXPECT_FALSE(pt_fb_r.value().passthrough_hw);
        EXPECT_TRUE(pt_fb_r.value().passthrough_fallback_identity);
        EXPECT_EQ(pt_fb_r.value().high_unity_region_count, 2u);
        auto w_fb_gop = VtdWalkWithOps(vtd_ops, pt_fb_r.value(), 0u, 0u, 0u, 0x0000008000500000ULL, true);
        EXPECT_TRUE(w_fb_gop.has_value() && w_fb_gop.value() == 0x0000008000500000ULL);
    }

    // AMD-Vi >512 GiB IVMD + GOP unity mapping + Passthrough vs Identity fallback.
    {
        using namespace duetos::drivers::iommu::amdvi;
        static FakeFramePool amd_pool;
        amd_pool.Reset();
        const PageTableMemOps amd_ops = amd_pool.Ops();
        alignas(32) std::array<AmdViDte, 128> dte_tab{};

        UnityRange amd_unity[2]{};
        amd_unity[0] = {
            0x0000008010000000ULL, 0x0000008010400000ULL, kUnitySegmentAll, 0x0010u, 0x0010u, true, true, false};
        amd_unity[1] = {0x0000020000000000ULL, 0x0000020000004000ULL, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};

        AmdViPagingBuildConfig amd_cfg{};
        amd_cfg.policy = IommuPolicyMode::Strict;
        amd_cfg.allow_hw_passthrough = true;
        amd_cfg.unity_regions = amd_unity;
        amd_cfg.unity_region_count = 2u;

        auto amd_st_r = AmdViPagingBuildWithOps(amd_ops, dte_tab.data(), 0x0000000020000000ULL,
                                                static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), amd_cfg);
        ASSERT_TRUE(amd_st_r.has_value());
        EXPECT_EQ(amd_st_r.value().high_unity_region_count, 2u);
        EXPECT_FALSE(amd_st_r.value().passthrough_hw);

        auto aw_low = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x100005000ULL, true);
        EXPECT_TRUE(aw_low.has_value() && aw_low.value() == 0x100005000ULL);
        auto aw_ivmd = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x0000008010234567ULL, true);
        EXPECT_TRUE(aw_ivmd.has_value() && aw_ivmd.value() == 0x0000008010234567ULL);
        auto aw_gop = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0020u, 0x0000020000002ABCULL, true);
        EXPECT_TRUE(aw_gop.has_value() && aw_gop.value() == 0x0000020000002ABCULL);
        auto aw_miss = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0020u, 0x0000020000004000ULL, false);
        EXPECT_FALSE(aw_miss.has_value());
        EXPECT_EQ(aw_miss.error(), core::ErrorCode::NotFound);

        // AMD-Vi Passthrough Mode=0 vs Identity fallback.
        AmdViPagingBuildConfig amd_pt_cfg = amd_cfg;
        amd_pt_cfg.policy = IommuPolicyMode::Passthrough;
        amd_pt_cfg.allow_hw_passthrough = true;
        auto amd_pt_r = AmdViPagingBuildWithOps(amd_ops, dte_tab.data(), 0x0000000020000000ULL,
                                                static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), amd_pt_cfg);
        ASSERT_TRUE(amd_pt_r.has_value());
        EXPECT_TRUE(amd_pt_r.value().passthrough_hw);
        EXPECT_EQ(DecodeDte(dte_tab[0]).mode, kDteModeDisabled);
        auto aw_pt = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0u, 0x00003456789AB000ULL, true);
        EXPECT_TRUE(aw_pt.has_value() && aw_pt.value() == 0x00003456789AB000ULL);

        amd_pt_cfg.allow_hw_passthrough = false;
        auto amd_fb_r = AmdViPagingBuildWithOps(amd_ops, dte_tab.data(), 0x0000000020000000ULL,
                                                static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), amd_pt_cfg);
        ASSERT_TRUE(amd_fb_r.has_value());
        EXPECT_FALSE(amd_fb_r.value().passthrough_hw);
        EXPECT_TRUE(amd_fb_r.value().passthrough_fallback_identity);
        EXPECT_EQ(DecodeDte(dte_tab[0]).mode, kDteMode4Level);
    }
}

// ---------------------------------------------------------------------------
// 3. Per-Device Isolation Domains Preserving Unity Mappings (VT-d & AMD-Vi)
// ---------------------------------------------------------------------------

void TestPerDeviceIsolationDomains()
{
    // A. Intel VT-d per-BDF isolation domain + bus context-table split + unity protection.
    {
        using namespace duetos::drivers::iommu::vtd_paging;
        static FakeFramePool vtd_pool;
        vtd_pool.Reset();
        const PageTableMemOps vtd_ops = vtd_pool.Ops();

        UnityRange vtd_unity[3]{};
        // Segment 0 RMRR (low)
        vtd_unity[0] = {0x000A0000ULL, 0x000C0000ULL, 0u, 0u, 0xFFFFu, true, true, false};
        // Global UEFI GOP BAR >512 GiB
        vtd_unity[1] = {0x0000008000000000ULL, 0x0000008000400000ULL, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};
        // Segment 1 RMRR (must NOT leak into segment 0 device!)
        vtd_unity[2] = {0x000E0000ULL, 0x000F0000ULL, 1u, 0u, 0xFFFFu, true, true, false};

        VtdPagingBuildConfig cfg{};
        cfg.policy = IommuPolicyMode::Strict;
        cfg.hw_supports_39bit = true;
        cfg.hw_supports_48bit = true;
        cfg.unity_regions = vtd_unity;
        cfg.unity_region_count = 3u;

        auto st_r = VtdPagingBuildWithOps(vtd_ops, cfg);
        ASSERT_TRUE(st_r.has_value());
        VtdPagingState st = st_r.value();

        VtdDeviceDomain vtd_domains[4]{};
        auto dom_r = VtdAssignDeviceDomainWithOps(vtd_ops, st, vtd_domains, 4u, /*segment=*/0u, /*bus=*/1u, /*dev=*/4u,
                                                  /*func=*/0u, vtd_unity, 3u);
        ASSERT_TRUE(dom_r.has_value());
        EXPECT_EQ(dom_r.value(), kFirstIsolatedDomainId);

        // Re-assigning same BDF is idempotent.
        auto dom_again = VtdAssignDeviceDomainWithOps(vtd_ops, st, vtd_domains, 4u, 0u, 1u, 4u, 0u, vtd_unity, 3u);
        EXPECT_TRUE(dom_again.has_value() && dom_again.value() == kFirstIsolatedDomainId);

        // Sibling device on a DIFFERENT bus with same dev:func still uses shared Domain 1!
        auto sib_walk = VtdWalkWithOps(vtd_ops, st, /*bus=*/2u, /*dev=*/4u, /*func=*/0u, 0x00100000ULL, true);
        EXPECT_TRUE(sib_walk.has_value() && sib_walk.value() == 0x00100000ULL);

        // Isolated device (1:4.0) cannot touch arbitrary unmapped RAM or segment-1 RMRR.
        auto iso_deny_ram = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x00100000ULL, false);
        EXPECT_FALSE(iso_deny_ram.has_value());
        EXPECT_EQ(iso_deny_ram.error(), core::ErrorCode::NotFound);
        auto iso_deny_seg1 = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x000E1000ULL, false);
        EXPECT_FALSE(iso_deny_seg1.has_value());

        // Isolated device STILL has its matching segment-0 RMRR and high GOP BAR identity-mapped!
        auto iso_rmrr = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x000A1234ULL, true);
        EXPECT_TRUE(iso_rmrr.has_value() && iso_rmrr.value() == 0x000A1234ULL);
        auto iso_gop = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x0000008000234567ULL, true);
        EXPECT_TRUE(iso_gop.has_value() && iso_gop.value() == 0x0000008000234567ULL);

        // Map 2 non-unity DMA pages [0x00200000 -> 0x01000000] (RO) and verify translation + write-deny.
        auto map_r = VtdMapDevicePagesWithOps(vtd_ops, vtd_domains[0], 0x00200000ULL, 0x01000000ULL, 2u, true, false);
        EXPECT_TRUE(map_r.has_value());
        auto w_dma_rd = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x00201ABCULL, false);
        EXPECT_TRUE(w_dma_rd.has_value() && w_dma_rd.value() == 0x01001ABCULL);
        auto w_dma_wr = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x00201ABCULL, true);
        EXPECT_FALSE(w_dma_wr.has_value());
        EXPECT_EQ(w_dma_wr.error(), core::ErrorCode::PermissionDenied);

        // Fail-closed: cannot overwrite or unmap unity-protected RMRR / GOP pages!
        auto bad_ovw = VtdMapDevicePagesWithOps(vtd_ops, vtd_domains[0], 0x000A0000ULL, 0x05000000ULL, 1u, true, true);
        EXPECT_FALSE(bad_ovw.has_value());
        EXPECT_EQ(bad_ovw.error(), core::ErrorCode::PermissionDenied);
        auto bad_unmap = VtdUnmapDevicePagesWithOps(vtd_ops, vtd_domains[0], 0x0009F000ULL, 2u);
        EXPECT_FALSE(bad_unmap.has_value());
        EXPECT_EQ(bad_unmap.error(), core::ErrorCode::PermissionDenied);
        // Unity page remains intact.
        auto still_rmrr = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x000A0000ULL, true);
        EXPECT_TRUE(still_rmrr.has_value() && still_rmrr.value() == 0x000A0000ULL);

        // Unmapping non-unity DMA pages succeeds cleanly without touching unity pages.
        auto unmap_ok = VtdUnmapDevicePagesWithOps(vtd_ops, vtd_domains[0], 0x00200000ULL, 2u);
        EXPECT_TRUE(unmap_ok.has_value());
        auto after_unmap = VtdWalkWithOps(vtd_ops, st, 1u, 4u, 0u, 0x00200000ULL, false);
        EXPECT_FALSE(after_unmap.has_value());
        EXPECT_EQ(after_unmap.error(), core::ErrorCode::NotFound);
    }

    // B. AMD-Vi per-DeviceID isolation domain + device-scoped IVMD + global GOP preservation.
    {
        using namespace duetos::drivers::iommu::amdvi;
        static FakeFramePool amd_pool;
        amd_pool.Reset();
        const PageTableMemOps amd_ops = amd_pool.Ops();
        alignas(32) std::array<AmdViDte, 128> dte_tab{};

        UnityRange amd_unity[3]{};
        // Single-device IVMD for devid 0x0010
        amd_unity[0] = {0x000C0000ULL, 0x000D0000ULL, kUnitySegmentAll, 0x0010u, 0x0010u, true, true, false};
        // Single-device IVMD for devid 0x0020 (must NOT appear in 0x0010's isolated domain)
        amd_unity[1] = {0x000D0000ULL, 0x000E0000ULL, kUnitySegmentAll, 0x0020u, 0x0020u, true, true, false};
        // Global GOP BAR >512 GiB
        amd_unity[2] = {0x0000009000000000ULL, 0x0000009000200000ULL, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};

        AmdViPagingBuildConfig acfg{};
        acfg.policy = IommuPolicyMode::Strict;
        acfg.unity_regions = amd_unity;
        acfg.unity_region_count = 3u;
        auto ast_r = AmdViPagingBuildWithOps(amd_ops, dte_tab.data(), 0x0000000020000000ULL,
                                             static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), acfg);
        ASSERT_TRUE(ast_r.has_value());

        AmdViDeviceDomain amd_domains[4]{};
        auto adom_r =
            AmdViAssignDeviceDomainWithOps(amd_ops, dte_tab.data(), 128u, amd_domains, 4u, 0u, 0x0010u, amd_unity, 3u);
        ASSERT_TRUE(adom_r.has_value());
        EXPECT_EQ(adom_r.value(), kAmdViFirstIsolatedDomainId);

        // devid 0x0010 keeps its own IVMD + global GOP, rejects other device's IVMD and arbitrary RAM.
        auto aw_own = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x000C2000ULL, true);
        EXPECT_TRUE(aw_own.has_value() && aw_own.value() == 0x000C2000ULL);
        auto aw_gop = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x0000009000123000ULL, true);
        EXPECT_TRUE(aw_gop.has_value() && aw_gop.value() == 0x0000009000123000ULL);
        auto aw_other = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x000D2000ULL, false);
        EXPECT_FALSE(aw_other.has_value());
        auto aw_ram = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x00300000ULL, false);
        EXPECT_FALSE(aw_ram.has_value());

        // Map / walk / fail-closed unity check / unmap on AMD-Vi isolated domain.
        EXPECT_TRUE(AmdViMapDevicePagesWithOps(amd_ops, amd_domains[0], 0x00400000ULL, 0x02000000ULL, 2u, true, true)
                        .has_value());
        auto aw_mapped = AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x00401555ULL, true);
        EXPECT_TRUE(aw_mapped.has_value() && aw_mapped.value() == 0x02001555ULL);

        auto amd_bad_unmap = AmdViUnmapDevicePagesWithOps(amd_ops, amd_domains[0], 0x000C0000ULL, 1u);
        EXPECT_FALSE(amd_bad_unmap.has_value());
        EXPECT_EQ(amd_bad_unmap.error(), core::ErrorCode::PermissionDenied);

        EXPECT_TRUE(AmdViUnmapDevicePagesWithOps(amd_ops, amd_domains[0], 0x00400000ULL, 2u).has_value());
        EXPECT_FALSE(AmdViWalkWithOps(amd_ops, dte_tab.data(), 128u, 0x0010u, 0x00400000ULL, false).has_value());

        // Verify AmdViCompletePaging enqueues INVALIDATE_DEVTAB_ENTRY + INVALIDATE_IOMMU_PAGES + COMPLETION_WAIT.
        alignas(16) std::array<u8, kMmioWindowBytes> mmio{};
        AmdViCommandRing4K cmd_ring{};
        u64 cw_word = 0ULL;
        AmdViIommuInfo info{};
        info.register_mmio = mmio.data();
        info.cmd_buf_virt = &cmd_ring;
        info.completion_phys = 0x0000000010600000ULL;
        info.completion_virt = &cw_word;

        auto flush_r = AmdViCompletePaging(info, 0x0010u, 2u, 0x00400000ULL, /*invalidate_devtab=*/true,
                                           /*all_pages=*/false, /*wait_hw_ready=*/false);
        EXPECT_TRUE(flush_r.has_value());
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry));
        EXPECT_EQ(cmd_ring.entries[0].qword[0] & 0xFFFFULL, 0x0010ULL);
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[1]), static_cast<u8>(AmdViCmdOpcode::InvalidateIommuPages));
        EXPECT_EQ((cmd_ring.entries[1].qword[0] >> 32u) & 0xFFFFULL, 2ULL);
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[2]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));
    }
}

// ---------------------------------------------------------------------------
// 4. BIOS Pre-Enabled IOMMU Safe Re-Init (VT-d & AMD-Vi)
// ---------------------------------------------------------------------------

void TestBiosPreEnabledSafeReInit()
{
    // A. VT-d BIOS-pre-enabled with foreign root table -> cleanly disables & reprograms.
    {
        using namespace duetos::drivers::iommu::vtd;
        alignas(8) std::array<u8, 0x1000> vtd_mmio{};
        auto vtd_w32 = [&](u32 off, u32 v) { std::memcpy(vtd_mmio.data() + off, &v, sizeof(v)); };
        auto vtd_r32 = [&](u32 off) -> u32
        {
            u32 v = 0u;
            std::memcpy(&v, vtd_mmio.data() + off, sizeof(v));
            return v;
        };
        auto vtd_w64 = [&](u32 off, u64 v) { std::memcpy(vtd_mmio.data() + off, &v, sizeof(v)); };
        auto vtd_r64 = [&](u32 off) -> u64
        {
            u64 v = 0ULL;
            std::memcpy(&v, vtd_mmio.data() + off, sizeof(v));
            return v;
        };

        VtdIommuInfo vinfo{};
        vinfo.register_mmio = vtd_mmio.data();
        vinfo.cap_raw = kCapRwbf | kCapDrd | kCapDwd;
        vinfo.fault_record_offset = 0x400u;
        vinfo.num_fault_records = 4u;
        vinfo.iotlb_register_offset = 0x800u;

        // Firmware left translation ON with a foreign BootServices root table.
        vtd_w32(kRegGsts, kGstsTes | kGstsRtps);
        vtd_w64(kRegRtaddr, 0x0000000090000000ULL);

        bool vtd_disabled_pre = false;
        auto vr = VtdProgramOneMmio(vinfo, 0x0000000020000000ULL, 0u, kVtdFaultIrqVector, /*wait_hw_ready=*/false,
                                    &vtd_disabled_pre);
        EXPECT_TRUE(vr.has_value());
        EXPECT_TRUE(vtd_disabled_pre);
        EXPECT_EQ(vtd_r64(kRegRtaddr), 0x0000000020000000ULL);
        EXPECT_EQ(vtd_r32(kRegGcmd) & kGcmdTe, kGcmdTe);
        EXPECT_EQ(vtd_r64(kRegCcmd), kCcmdIcc | kCcmdCirgGlobal);
        EXPECT_EQ(vtd_r64(vinfo.iotlb_register_offset + kRegIotlbOffset),
                  kIotlbIvt | kIotlbIirgGlobal | kVtdIotlbDr | kVtdIotlbDw);
        EXPECT_EQ(vtd_r32(kRegFectl) & kFectlIm, 0u);

        // Calling again with OUR root table already active is an idempotent no-op.
        bool vtd_disabled_again = true;
        auto vr2 = VtdProgramOneMmio(vinfo, 0x0000000020000000ULL, 0u, kVtdFaultIrqVector, /*wait_hw_ready=*/false,
                                     &vtd_disabled_again);
        EXPECT_TRUE(vr2.has_value());
        EXPECT_FALSE(vtd_disabled_again);
    }

    // B. AMD-Vi BIOS-pre-enabled with foreign DeviceTableBase -> cleanly disables & reprograms.
    {
        using namespace duetos::drivers::iommu::amdvi;
        alignas(16) std::array<u8, kMmioWindowBytes> amd_mmio{};
        AmdViCommandRing4K cmd_ring{};
        AmdViEventRing4K ev_ring{};
        u64 cw_word = 0ULL;
        auto amd_w64 = [&](u32 off, u64 v) { std::memcpy(amd_mmio.data() + off, &v, sizeof(v)); };
        auto amd_r64 = [&](u32 off) -> u64
        {
            u64 v = 0ULL;
            std::memcpy(&v, amd_mmio.data() + off, sizeof(v));
            return v;
        };

        AmdViIommuInfo ainfo{};
        ainfo.register_mmio = amd_mmio.data();
        ainfo.ia_sup = true;
        ainfo.cmd_buf_phys = 0x0000000010400000ULL;
        ainfo.cmd_buf_virt = &cmd_ring;
        ainfo.event_log_phys = 0x0000000010500000ULL;
        ainfo.event_log_virt = &ev_ring;
        ainfo.completion_phys = 0x0000000010600000ULL;
        ainfo.completion_virt = &cw_word;

        AmdViPagingState apaging{};
        apaging.dev_table_phys = 0x0000000020000000ULL;
        apaging.dev_table_bytes = 64u * 1024u;
        apaging.dev_table_entries = 2048u;

        // Seed BIOS-pre-enabled state with foreign DeviceTableBase.
        amd_w64(kRegControl, kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn);
        amd_w64(kRegDeviceTableBase, EncodeDeviceTableBase(0x0000000090000000ULL, 64u * 1024u));

        bool amd_disabled_pre = false;
        auto ar = AmdViProgramOneMmio(ainfo, apaging, /*wait_hw_ready=*/false, &amd_disabled_pre);
        EXPECT_TRUE(ar.has_value());
        EXPECT_TRUE(amd_disabled_pre);
        EXPECT_TRUE(ainfo.enabled);
        EXPECT_EQ(amd_r64(kRegDeviceTableBase), EncodeDeviceTableBase(apaging.dev_table_phys, apaging.dev_table_bytes));
        EXPECT_EQ(amd_r64(kRegControl) & kCtrlIommuEn, kCtrlIommuEn);
        EXPECT_EQ(amd_r64(kRegCmdTail), 32ULL);

        // Second call with matching bases is idempotent (CmdTail unchanged).
        bool amd_disabled_again = true;
        auto ar2 = AmdViProgramOneMmio(ainfo, apaging, /*wait_hw_ready=*/false, &amd_disabled_again);
        EXPECT_TRUE(ar2.has_value());
        EXPECT_FALSE(amd_disabled_again);
        EXPECT_EQ(amd_r64(kRegCmdTail), 32ULL);
    }
}

// ---------------------------------------------------------------------------
// 5. IVHD IOAPIC/HPET SpecialDevice Decode & VT-d / AMD-Vi IRTE Builders
// ---------------------------------------------------------------------------

void TestIvhdSpecialDevicesAndInterruptRemap()
{
    // Construct a synthetic raw IVRS buffer with:
    //   - Fixed IVHD (0x10): 4B Select + 8B AliasSelect + 8B SpecialDevice (IOAPIC handle=2 -> 0x00A0)
    //   - Full IVHD (0x40): variable-length 0xF0 ACPI HID (uid_len=4 -> 26B) +
    //                       SpecialDevice (HPET handle=0 -> 0x00A1) +
    //                       SpecialDevice (IOAPIC handle=3 -> 0x0108, segment=1)
    std::vector<u8> ivrs(48u, 0u);
    ivrs[0] = 'I';
    ivrs[1] = 'V';
    ivrs[2] = 'R';
    ivrs[3] = 'S';

    // Block 1: IVHD fixed (24B header + 4B Select + 8B AliasSelect + 8B SpecialDevice = 44B)
    const usize b1 = ivrs.size();
    ivrs.resize(b1 + 44u, 0u);
    ivrs[b1 + 0u] = ivrs::kIvrsTypeIvhdFixed;
    WriteLe16(ivrs, b1 + 2u, 44u);
    WriteLe16(ivrs, b1 + 4u, 0x0002u); // iommu_device_id
    WriteLe16(ivrs, b1 + 16u, 0u);     // pci_segment
    // Device entry 0 (+24): Select (type 0x02, 4 bytes)
    ivrs[b1 + 24u] = 0x02u;
    // Device entry 1 (+28): AliasSelect (type 0x42, 8 bytes)
    ivrs[b1 + 28u] = 0x42u;
    // Device entry 2 (+36): SpecialDevice (type 0x48, 8 bytes) -> IOAPIC handle=2, source_devid=0x00A0
    ivrs[b1 + 36u] = kIvhdDevEntrySpecialDevice;
    ivrs[b1 + 39u] = 0x05u; // dte_setting
    ivrs[b1 + 40u] = 0x02u; // handle (IOAPIC ID 2)
    WriteLe16(ivrs, b1 + 41u, 0x00A0u);
    ivrs[b1 + 43u] = static_cast<u8>(IvrsSpecialDeviceVariety::IoApic);

    // Block 2: IVHD full 0x40 (40B header + 26B ACPI HID 0xF0 + 2 * 8B SpecialDevice = 82B)
    const usize b2 = ivrs.size();
    ivrs.resize(b2 + 82u, 0u);
    ivrs[b2 + 0u] = ivrs::kIvrsTypeIvhdFull;
    WriteLe16(ivrs, b2 + 2u, 82u);
    WriteLe16(ivrs, b2 + 4u, 0x0102u);
    WriteLe16(ivrs, b2 + 16u, 1u); // segment 1
    // Device entry 0 (+40): ACPI HID 0xF0 (22 + uid_len=4 = 26 bytes)
    ivrs[b2 + 40u] = kIvhdDevEntryAcpiHid;
    ivrs[b2 + 40u + 21u] = 4u;
    // Device entry 1 (+66): SpecialDevice HPET handle=0 -> source_devid=0x00A1
    ivrs[b2 + 66u] = kIvhdDevEntrySpecialDevice;
    ivrs[b2 + 70u] = 0x00u; // HPET #0
    WriteLe16(ivrs, b2 + 71u, 0x00A1u);
    ivrs[b2 + 73u] = static_cast<u8>(IvrsSpecialDeviceVariety::Hpet);
    // Device entry 2 (+74): SpecialDevice IOAPIC handle=3 -> source_devid=0x0108
    ivrs[b2 + 74u] = kIvhdDevEntrySpecialDevice;
    ivrs[b2 + 78u] = 0x03u; // IOAPIC ID 3
    WriteLe16(ivrs, b2 + 79u, 0x0108u);
    ivrs[b2 + 81u] = static_cast<u8>(IvrsSpecialDeviceVariety::IoApic);

    WriteLe32(ivrs, 4u, static_cast<u32>(ivrs.size()));

    IvrsSpecialDevice parsed[8]{};
    const u32 count = IvrsParseSpecialDevices(ivrs.data(), ivrs.size(), parsed, 8u);
    EXPECT_EQ(count, 3u);

    u16 devid = 0u;
    u16 seg = 0xFFFFu;
    EXPECT_TRUE(IvrsMatchSpecialDevice(parsed, count, IvrsSpecialDeviceVariety::IoApic, 2u, &devid, &seg));
    EXPECT_EQ(devid, 0x00A0u);
    EXPECT_EQ(seg, 0u);

    EXPECT_TRUE(IvrsMatchSpecialDevice(parsed, count, IvrsSpecialDeviceVariety::Hpet, 0u, &devid, &seg));
    EXPECT_EQ(devid, 0x00A1u);
    EXPECT_EQ(seg, 1u);

    EXPECT_TRUE(AmdViMatchSpecialDeviceId(parsed, count, IvrsSpecialDeviceVariety::IoApic, 3u, &devid));
    EXPECT_EQ(devid, 0x0108u);

    EXPECT_FALSE(AmdViMatchSpecialDeviceId(parsed, count, IvrsSpecialDeviceVariety::Hpet, 7u, &devid));
    EXPECT_FALSE(IvrsMatchSpecialDevice(parsed, count, IvrsSpecialDeviceVariety::Unknown, 0u, &devid));

    // Malformed / bad signature / truncated IVRS returns 0 cleanly.
    std::vector<u8> bad = ivrs;
    bad[0] = 'X';
    EXPECT_EQ(IvrsParseSpecialDevices(bad.data(), bad.size(), parsed, 8u), 0u);
    EXPECT_EQ(IvrsParseSpecialDevices(ivrs.data(), 32u, parsed, 8u), 0u);

    // Intel VT-d IRTE (xAPIC & x2APIC) + IRTA_REG + capability validation.
    VtdIrteConfig xapic_irte{};
    xapic_irte.present = true;
    xapic_irte.level_trigger = true;
    xapic_irte.delivery_mode = VtdIrteDeliveryMode::Fixed;
    xapic_irte.vector = 0x45u;
    xapic_irte.dest_apic_id = 0x0Cu;
    xapic_irte.x2apic = false;
    xapic_irte.source_id = 0xF000u;
    xapic_irte.sq = 1u;
    xapic_irte.svt = VtdIrteSvt::ExactSid;

    const VtdIrte enc_xapic = EncodeVtdIrte(xapic_irte);
    EXPECT_EQ((enc_xapic.lo >> 40u) & 0xFFULL, 0x0CULL);
    EXPECT_EQ((enc_xapic.lo >> 16u) & 0xFFULL, 0x45ULL);
    EXPECT_EQ(enc_xapic.hi & 0xFFFFULL, 0xF000ULL);
    const VtdIrteConfig dec_xapic = DecodeVtdIrte(enc_xapic, /*x2apic=*/false);
    EXPECT_TRUE(dec_xapic.present && dec_xapic.level_trigger);
    EXPECT_EQ(dec_xapic.vector, 0x45u);
    EXPECT_EQ(dec_xapic.dest_apic_id, 0x0Cu);
    EXPECT_EQ(dec_xapic.source_id, 0xF000u);
    EXPECT_EQ(dec_xapic.sq, 1u);
    EXPECT_EQ(dec_xapic.svt, VtdIrteSvt::ExactSid);

    VtdIrteConfig x2apic_irte = xapic_irte;
    x2apic_irte.x2apic = true;
    x2apic_irte.dest_apic_id = 0x123456ABu;
    const VtdIrte enc_x2 = EncodeVtdIrte(x2apic_irte);
    EXPECT_EQ(enc_x2.lo >> 32u, 0x123456ABULL);
    const VtdIrteConfig dec_x2 = DecodeVtdIrte(enc_x2, /*x2apic=*/true);
    EXPECT_EQ(dec_x2.dest_apic_id, 0x123456ABu);

    auto irta256 = VtdComputeIrtaReg(0x0000000030000000ULL, 256u, true);
    ASSERT_TRUE(irta256.has_value());
    EXPECT_EQ(irta256.value(), 0x0000000030000000ULL | kVtdIrtaEime | 7ULL);
    auto irta64k = VtdComputeIrtaReg(0x0000000040000000ULL, 65536u, false);
    ASSERT_TRUE(irta64k.has_value());
    EXPECT_EQ(irta64k.value(), 0x0000000040000000ULL | 15ULL);
    EXPECT_FALSE(VtdComputeIrtaReg(0ULL, 256u, false).has_value());
    EXPECT_FALSE(VtdComputeIrtaReg(0x30000100ULL, 256u, false).has_value());
    EXPECT_FALSE(VtdComputeIrtaReg(0x30000000ULL, 300u, false).has_value());
    EXPECT_FALSE(VtdComputeIrtaReg(0x30000000ULL, 1u, false).has_value());
    EXPECT_FALSE(VtdComputeIrtaReg(0x30000000ULL, 131072u, false).has_value());

    VtdIommuInfo vcap{};
    vcap.intr_remap = true;
    vcap.queued_invalidation = true;
    vcap.extended_intr_mode = true;
    EXPECT_TRUE(VtdInterruptRemapReady(vcap, kVtdDmarFlagIntrRemap, false));
    EXPECT_TRUE(VtdInterruptRemapReady(vcap, kVtdDmarFlagIntrRemap, true));
    EXPECT_FALSE(VtdInterruptRemapReady(vcap, kVtdDmarFlagIntrRemap | kVtdDmarFlagX2ApicOptOut, true));
    vcap.queued_invalidation = false;
    EXPECT_FALSE(VtdInterruptRemapReady(vcap, kVtdDmarFlagIntrRemap, false));

    // AMD-Vi 4-byte & 16-byte IRTE + capability validation.
    AmdViIrteConfig air4{};
    air4.remap_en = true;
    air4.sup_iopf = true;
    air4.int_type = AmdViIntType::Fixed;
    air4.rq_eoi = true;
    air4.logical_dest = false;
    air4.dest_apic_id = 0x07u;
    air4.vector = 0x62u;
    const u32 enc4 = EncodeAmdViIrte4B(air4);
    const AmdViIrteConfig dec4 = DecodeAmdViIrte4B(enc4);
    EXPECT_TRUE(dec4.remap_en && dec4.sup_iopf && dec4.rq_eoi && !dec4.logical_dest && !dec4.guest_mode);
    EXPECT_EQ(dec4.int_type, AmdViIntType::Fixed);
    EXPECT_EQ(dec4.dest_apic_id, 0x07u);
    EXPECT_EQ(dec4.vector, 0x62u);

    AmdViIrteConfig air16 = air4;
    air16.dest_apic_id = 0xAB123456u; // full 32-bit x2APIC destination ID
    air16.vector = 0x9Au;
    const AmdViIrte16B enc16 = EncodeAmdViIrte16B(air16);
    EXPECT_EQ((enc16.qword[0] >> 8u) & 0x00FFFFFFULL, 0x00123456ULL);
    EXPECT_EQ(enc16.qword[1] & 0xFFULL, 0x9AULL);
    EXPECT_EQ((enc16.qword[1] >> 56u) & 0xFFULL, 0xABULL);
    const AmdViIrteConfig dec16 = DecodeAmdViIrte16B(enc16);
    EXPECT_TRUE(dec16.remap_en && dec16.sup_iopf && dec16.rq_eoi);
    EXPECT_EQ(dec16.dest_apic_id, 0xAB123456u);
    EXPECT_EQ(dec16.vector, 0x9Au);

    AmdViIommuInfo acap{};
    acap.register_base_phys = 0xFEB80000ULL;
    acap.ga_sup = true;
    acap.xt_sup = true;
    EXPECT_TRUE(AmdViInterruptRemapReady(acap, true, true));
    acap.xt_sup = false;
    EXPECT_FALSE(AmdViInterruptRemapReady(acap, true, true));
    EXPECT_TRUE(AmdViInterruptRemapReady(acap, false, true));
    acap.ga_sup = false;
    EXPECT_FALSE(AmdViInterruptRemapReady(acap, false, true));
    EXPECT_TRUE(AmdViInterruptRemapReady(acap, false, false));
}

// ---------------------------------------------------------------------------
// 6. Mid-Loop MapDevicePages Rollback & Zero-Alloc-Under-Spinlock Verification
// ---------------------------------------------------------------------------

void TestMapRollbackAndLockFreePrealloc()
{
    // A. VT-d: mid-loop OOM rollback across a 2 MiB PT boundary + prealloc under lock.
    {
        using namespace duetos::drivers::iommu::vtd_paging;
        static FakeFramePool pool;
        pool.Reset();
        const PageTableMemOps ops = pool.Ops();

        UnityRange unity[1]{};
        unity[0] = {0x000A0000ULL, 0x000C0000ULL, 0u, 0u, 0xFFFFu, true, true, false};

        VtdPagingBuildConfig cfg{};
        cfg.policy = IommuPolicyMode::Strict;
        cfg.hw_supports_39bit = true;
        cfg.hw_supports_48bit = true;
        cfg.unity_regions = unity;
        cfg.unity_region_count = 1u;
        auto st_r = VtdPagingBuildWithOps(ops, cfg);
        ASSERT_TRUE(st_r.has_value());
        VtdPagingState st = st_r.value();

        // Assign isolated domain using pre-allocated frames while spinlock_held == true.
        HostPreallocPool pre{};
        ASSERT_TRUE(pre.Reserve(pool, 10u));
        VtdDeviceDomain domains[4]{};
        pool.spinlock_held = true;
        auto dom_r = VtdAssignDeviceDomainWithOps(pre.Ops(), st, domains, 4u, 0u, 0u, 5u, 0u, unity, 1u);
        pool.spinlock_held = false;
        ASSERT_TRUE(dom_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);

        // Pre-map an unrelated page at 0x00100000 (creates PDPT/PD/PT #0).
        ASSERT_TRUE(pre.Reserve(pool, 4u));
        pool.spinlock_held = true;
        auto base_r = VtdMapDevicePagesWithOps(pre.Ops(), domains[0], 0x00100000ULL, 0x01000000ULL, 1u, true, true);
        pool.spinlock_held = false;
        ASSERT_TRUE(base_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);
        EXPECT_EQ(domains[0].mapped_page_count, 1u);

        // Now map 3 pages crossing the 2 MiB boundary [0x001FF000, 0x00202000):
        //   i=0 (0x001FF000) reuses PT #0 (0 allocs) -> succeeds
        //   i=1 (0x00200000) needs PT #1 (1 alloc)  -> OOM because alloc_cap == next_free!
        pool.alloc_cap = pool.next_free;
        auto oom_r = VtdMapDevicePagesWithOps(ops, domains[0], 0x001FF000ULL, 0x02000000ULL, 3u, true, true);
        EXPECT_FALSE(oom_r.has_value());
        EXPECT_EQ(oom_r.error(), core::ErrorCode::OutOfMemory);
        EXPECT_EQ(domains[0].mapped_page_count, 1u);

        // Page 0 (0x001FF000) MUST have been rolled back; existing page & unity stay intact.
        auto w_rb = VtdWalkWithOps(pool.PhysOnlyOps(), st, 0u, 5u, 0u, 0x001FF000ULL, false);
        EXPECT_FALSE(w_rb.has_value());
        EXPECT_EQ(w_rb.error(), core::ErrorCode::NotFound);
        auto w_keep = VtdWalkWithOps(pool.PhysOnlyOps(), st, 0u, 5u, 0u, 0x00100000ULL, true);
        EXPECT_TRUE(w_keep.has_value() && w_keep.value() == 0x01000000ULL);
        auto w_unity = VtdWalkWithOps(pool.PhysOnlyOps(), st, 0u, 5u, 0u, 0x000A1000ULL, true);
        EXPECT_TRUE(w_unity.has_value() && w_unity.value() == 0x000A1000ULL);

        // Restore pool cap, retry via prealloc under lock, and unmap using PhysOnlyOps (alloc_frame == nullptr).
        pool.alloc_cap = FakeFramePool::kMaxFrames;
        ASSERT_TRUE(pre.Reserve(pool, 4u));
        pool.spinlock_held = true;
        auto retry_r = VtdMapDevicePagesWithOps(pre.Ops(), domains[0], 0x001FF000ULL, 0x02000000ULL, 3u, true, true);
        pool.spinlock_held = false;
        ASSERT_TRUE(retry_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);
        EXPECT_EQ(domains[0].mapped_page_count, 4u);

        pool.spinlock_held = true;
        auto unmap_r = VtdUnmapDevicePagesWithOps(pool.PhysOnlyOps(), domains[0], 0x001FF000ULL, 3u);
        pool.spinlock_held = false;
        ASSERT_TRUE(unmap_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);
        EXPECT_EQ(domains[0].mapped_page_count, 1u);
    }

    // B. AMD-Vi: mid-loop OOM rollback across a 2 MiB PT boundary + prealloc under lock.
    {
        using namespace duetos::drivers::iommu::amdvi;
        static FakeFramePool pool;
        pool.Reset();
        const PageTableMemOps ops = pool.Ops();
        alignas(32) std::array<AmdViDte, 128> dte_tab{};

        UnityRange unity[1]{};
        unity[0] = {0x000C0000ULL, 0x000D0000ULL, kUnitySegmentAll, 0x0008u, 0x0008u, true, true, false};

        AmdViPagingBuildConfig acfg{};
        acfg.policy = IommuPolicyMode::Strict;
        acfg.unity_regions = unity;
        acfg.unity_region_count = 1u;
        auto ast_r = AmdViPagingBuildWithOps(ops, dte_tab.data(), 0x0000000020000000ULL,
                                             static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), acfg);
        ASSERT_TRUE(ast_r.has_value());

        // Assign isolated domain using pre-allocated frames while spinlock_held == true.
        HostPreallocPool pre{};
        ASSERT_TRUE(pre.Reserve(pool, 10u));
        AmdViDeviceDomain domains[4]{};
        pool.spinlock_held = true;
        auto dom_r =
            AmdViAssignDeviceDomainWithOps(pre.Ops(), dte_tab.data(), 128u, domains, 4u, 0u, 0x0008u, unity, 1u);
        pool.spinlock_held = false;
        ASSERT_TRUE(dom_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);

        // Pre-map 0x00100000 (ensures PML4/PDPT/PD/PT #0 exist).
        ASSERT_TRUE(pre.Reserve(pool, 4u));
        pool.spinlock_held = true;
        auto base_r = AmdViMapDevicePagesWithOps(pre.Ops(), domains[0], 0x00100000ULL, 0x03000000ULL, 1u, true, true);
        pool.spinlock_held = false;
        ASSERT_TRUE(base_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);
        EXPECT_EQ(domains[0].mapped_page_count, 1u);

        // Map 3 pages crossing [0x001FF000, 0x00202000) with zero frames remaining:
        //   i=0 succeeds in PT #0, i=1 fails allocating PT #1 -> must roll back i=0!
        pool.alloc_cap = pool.next_free;
        auto oom_r = AmdViMapDevicePagesWithOps(ops, domains[0], 0x001FF000ULL, 0x04000000ULL, 3u, true, true);
        EXPECT_FALSE(oom_r.has_value());
        EXPECT_EQ(oom_r.error(), core::ErrorCode::OutOfMemory);
        EXPECT_EQ(domains[0].mapped_page_count, 1u);

        auto aw_rb = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0008u, 0x001FF000ULL, false);
        EXPECT_FALSE(aw_rb.has_value());
        EXPECT_EQ(aw_rb.error(), core::ErrorCode::NotFound);
        auto aw_keep = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0008u, 0x00100000ULL, true);
        EXPECT_TRUE(aw_keep.has_value() && aw_keep.value() == 0x03000000ULL);
        auto aw_unity = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0008u, 0x000C1000ULL, true);
        EXPECT_TRUE(aw_unity.has_value() && aw_unity.value() == 0x000C1000ULL);

        // Restore pool cap, retry under lock via prealloc, and unmap using PhysOnlyOps.
        pool.alloc_cap = FakeFramePool::kMaxFrames;
        ASSERT_TRUE(pre.Reserve(pool, 4u));
        pool.spinlock_held = true;
        auto retry_r = AmdViMapDevicePagesWithOps(pre.Ops(), domains[0], 0x001FF000ULL, 0x04000000ULL, 3u, true, true);
        pool.spinlock_held = false;
        ASSERT_TRUE(retry_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);
        EXPECT_EQ(domains[0].mapped_page_count, 4u);

        pool.spinlock_held = true;
        auto unmap_r = AmdViUnmapDevicePagesWithOps(pool.PhysOnlyOps(), domains[0], 0x001FF000ULL, 3u);
        pool.spinlock_held = false;
        ASSERT_TRUE(unmap_r.has_value());
        EXPECT_EQ(pool.allocs_under_lock, 0u);
        EXPECT_EQ(domains[0].mapped_page_count, 1u);
    }
}

} // namespace

// H7 / U22: the UI's "IOMMU active" status must come from the enable
// outcome, not eligibility. Boot continues after a failed
// IommuEnableAtBoot (unless DUETOS_IOMMU_REQUIRE), so translation-active
// must stay false then, and become true only after an Ok enable.
void TestTranslationActiveTracksEnableOutcome()
{
    using namespace duetos::drivers::iommu;
    IommuResetForHostTest();
    EXPECT_FALSE(IommuTranslationActive());

    IommuSetDetectedVendorForHostTest(IommuVendor::Intel);
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    IommuSetEnableResultForHostTest(false);
    auto failed = IommuEnableAtBoot();
    EXPECT_FALSE(failed.has_value());
    EXPECT_FALSE(IommuTranslationActive());

    IommuSetEnableResultForHostTest(true);
    auto ok = IommuEnableAtBoot();
    EXPECT_TRUE(ok.has_value());
    EXPECT_TRUE(IommuTranslationActive());

    // Policy off: Ok no-op, translation never reported active.
    IommuResetForHostTest();
    IommuSetDetectedVendorForHostTest(IommuVendor::Intel);
    IommuSetEnableResultForHostTest(true);
    IommuSetPolicyMode(IommuPolicyMode::Off);
    EXPECT_TRUE(IommuEnableAtBoot().has_value());
    EXPECT_FALSE(IommuTranslationActive());

    // No IOMMU present: Ok no-op, not active.
    IommuResetForHostTest();
    IommuSetEnableResultForHostTest(true);
    EXPECT_TRUE(IommuEnableAtBoot().has_value());
    EXPECT_FALSE(IommuTranslationActive());
    IommuResetForHostTest();
}

// DP-20 fault path: records reach IommuFaultPoll, resolve to the attached
// driver's tag, IommuLastFaultFor returns sid / address / direction, and the
// storm threshold switches the source's VT-d context entry to FPD exactly at
// the threshold (the translation itself is untouched).
namespace dp20_fault
{
using namespace duetos;
using namespace duetos::drivers::iommu;

u64 g_resolver_calls = 0u;
const char* FakeResolver(u16 segment, u16 bdf, u64* count_out)
{
    ++g_resolver_calls;
    if (segment == 0u && bdf == 0x00F8u)
    {
        *count_out = g_resolver_calls;
        return "ahci";
    }
    if (segment == 0u && bdf == 0x0030u)
    {
        // An attached device whose registry count already reached the storm
        // threshold (its fault-source entry was evicted and recreated).
        *count_out = duetos::mm::kDmaFaultStormThreshold;
        return "nic";
    }
    *count_out = 0u;
    return nullptr;
}

struct Pool
{
    static constexpr u32 kFrames = 256u;
    static constexpr u64 kBase = 0x0000000010000000ULL;
    std::vector<std::array<u8, 4096>> frames = std::vector<std::array<u8, 4096>>(kFrames);
    std::vector<bool> used = std::vector<bool>(kFrames, false);
    static u64 Alloc(void* ctx)
    {
        auto* self = static_cast<Pool*>(ctx);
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
    static void Free(void* ctx, u64 phys) { static_cast<Pool*>(ctx)->used[(phys - kBase) / 4096ULL] = false; }
    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<Pool*>(ctx);
        return self->frames[(phys - kBase) / 4096ULL].data() + (phys & 0xFFFULL);
    }
};

u64 ContextLow(const PageTableMemOps& ops, const vtd_paging::VtdPagingState& st, u8 bus, u8 devfn)
{
    const auto* root = static_cast<const u64*>(ops.phys_to_virt(ops.ctx, st.root_table_phys));
    const u64 ctx_phys = root[2u * bus] & ~0xFFFULL;
    const auto* ctx = static_cast<const u64*>(ops.phys_to_virt(ops.ctx, ctx_phys));
    return ctx[2u * devfn];
}
} // namespace dp20_fault

// ASSERT_TRUE in this file returns from the enclosing function; this test
// stops the binary instead.
#define DP20_REQUIRE(cond)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: DP20_REQUIRE(%s)\n", __FILE__, __LINE__, #cond);                       \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

void TestDmaFaultRingTagAndStorm()
{
    using namespace dp20_fault;
    IommuResetForHostTest();
    IommuSetFaultTagResolver(&FakeResolver);
    g_resolver_calls = 0u;

    IommuFaultRecord(IommuVendor::Intel, 0u, 0x00F8u, 0x12345000ULL, 6u, true);
    IommuFaultRecord(IommuVendor::Amd, 0u, 0x0010u, 0x00ABC000ULL, 0x20u, false);
    EXPECT_EQ(IommuFaultPoll(), 2u);
    EXPECT_EQ(IommuFaultPoll(), 0u); // drained
    IommuFaultInfo info{};
    DP20_REQUIRE(IommuLastFaultFor(0x00F8u, &info));
    EXPECT_TRUE(info.vendor == IommuVendor::Intel);
    EXPECT_EQ(info.sid, 0x00F8u);
    EXPECT_EQ(info.addr, 0x12345000ULL);
    EXPECT_EQ(info.reason, 6u);
    EXPECT_TRUE(info.write);
    DP20_REQUIRE(IommuLastFaultFor(0x0010u, &info));
    EXPECT_TRUE(info.vendor == IommuVendor::Amd);
    EXPECT_FALSE(info.write);
    EXPECT_FALSE(IommuLastFaultFor(0x0011u, &info));
    EXPECT_EQ(g_resolver_calls, 2u);

    // Storm: VT-d host backend, source 00:05.0 sits in the default domain.
    static Pool pool;
    PageTableMemOps ops{&Pool::Alloc, &Pool::Free, &Pool::PhysToVirt, &pool};
    vtd_paging::VtdPagingBuildConfig cfg{};
    cfg.policy = IommuPolicyMode::Strict;
    cfg.hw_supports_48bit = true;
    cfg.strict_unity_only = true;
    auto st_r = vtd_paging::VtdPagingBuildWithOps(ops, cfg);
    DP20_REQUIRE(st_r.has_value());
    static vtd_paging::VtdPagingState st;
    st = st_r.value();
    alignas(8) static std::array<u8, 0x1000> mmio{};
    const u32 gsts = vtd::kGstsTes | vtd::kGstsRtps;
    std::memcpy(mmio.data() + vtd::kRegGsts, &gsts, sizeof(gsts));
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = mmio.data();
    vinfo.cap_raw = vtd::kCapDrd | vtd::kCapDwd;
    vinfo.iotlb_register_offset = 0x800u;
    DP20_REQUIRE(VtdRegisterFakeIommuForHostTest(vinfo));
    IommuAttachVtdHostBackend(ops, &st);

    constexpr u16 kSid = 0x0028u; // 00:05.0
    const u64 before = ContextLow(ops, st, 0u, 0x28u);
    EXPECT_EQ(before & vtd_paging::kCteLowFpd, 0ULL);
    for (u64 i = 1u; i < duetos::mm::kDmaFaultStormThreshold; ++i)
        IommuFaultRecord(IommuVendor::Intel, 0u, kSid, 0x40000000ULL + i * 0x1000ULL, 6u, true);
    (void)IommuFaultPoll();
    EXPECT_EQ(ContextLow(ops, st, 0u, 0x28u) & vtd_paging::kCteLowFpd, 0ULL); // threshold - 1: still reporting
    IommuFaultRecord(IommuVendor::Intel, 0u, kSid, 0x50000000ULL, 6u, true);
    (void)IommuFaultPoll();
    const u64 after = ContextLow(ops, st, 0u, 0x28u);
    EXPECT_NE(after & vtd_paging::kCteLowFpd, 0ULL);
    EXPECT_EQ(after & ~vtd_paging::kCteLowFpd, before & ~vtd_paging::kCteLowFpd); // translation unchanged
    DP20_REQUIRE(IommuLastFaultFor(kSid, &info));
    EXPECT_EQ(info.count, duetos::mm::kDmaFaultStormThreshold);

    // Storm evasion: faults spread over more requester ids than the source
    // table holds must not evict the suppressed source (it would re-earn its
    // log burst and a second suppression with its count reset).
    for (u16 i = 0u; i < 40u; ++i)
    {
        IommuFaultRecord(IommuVendor::Intel, 0u, static_cast<u16>(0x0100u + i), 0x60000000ULL, 6u, false);
        (void)IommuFaultPoll();
    }
    DP20_REQUIRE(IommuLastFaultFor(kSid, &info));
    EXPECT_EQ(info.count, duetos::mm::kDmaFaultStormThreshold);
    IommuFaultRecord(IommuVendor::Intel, 0u, kSid, 0x70000000ULL, 6u, true);
    (void)IommuFaultPoll();
    DP20_REQUIRE(IommuLastFaultFor(kSid, &info));
    EXPECT_EQ(info.count, duetos::mm::kDmaFaultStormThreshold + 1u); // kept counting, not reset

    // An attached device whose registry count is at the threshold is
    // suppressed on its first fault in the (fresh) source entry.
    EXPECT_EQ(ContextLow(ops, st, 0u, 0x30u) & vtd_paging::kCteLowFpd, 0ULL);
    IommuFaultRecord(IommuVendor::Intel, 0u, 0x0030u, 0x71000000ULL, 6u, true);
    EXPECT_EQ(IommuFaultPoll(), 1u);
    EXPECT_NE(ContextLow(ops, st, 0u, 0x30u) & vtd_paging::kCteLowFpd, 0ULL);
    IommuSetFaultTagResolver(nullptr);
    IommuResetForHostTest();
}

// DP-20 interrupt-remap enable serialisation (acceptance A8): IrEnableGuard
// (iommu.h) is the writer lock both vendor enable paths take. Under heavy
// contention exactly one holder at a time may own it, every owner releases it
// on scope exit, and a non-owner never clears the owner's flag.
void TestIrEnableGuardSerialises()
{
    using duetos::drivers::iommu::IrEnableGuard;
    static bool flag = false;
    std::atomic<int> inside{0};
    std::atomic<int> max_inside{0};
    std::atomic<int> owned{0};
    std::atomic<int> busy{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t)
    {
        threads.emplace_back(
            [&]
            {
                for (int i = 0; i < 20000; ++i)
                {
                    IrEnableGuard g(&flag);
                    if (!g.Owned())
                    {
                        busy.fetch_add(1);
                        continue;
                    }
                    owned.fetch_add(1);
                    const int now = inside.fetch_add(1) + 1;
                    int prev = max_inside.load();
                    while (now > prev && !max_inside.compare_exchange_weak(prev, now))
                    {
                    }
                    inside.fetch_sub(1);
                }
            });
    }
    for (auto& th : threads)
        th.join();
    EXPECT_EQ(max_inside.load(), 1);
    EXPECT_TRUE(owned.load() > 0);
    EXPECT_EQ(owned.load() + busy.load(), 8 * 20000);
    EXPECT_FALSE(__atomic_load_n(&flag, __ATOMIC_ACQUIRE)); // released by the last owner
}

// DP-20 legacy identity allow-list: only functions a DuetOS driver binds get
// the 512 GiB identity domain; a class code alone is not enough.
void TestLegacyIdentityAllowList()
{
    using duetos::drivers::iommu::IommuLegacyIdentityCandidate;
    EXPECT_TRUE(IommuLegacyIdentityCandidate(0x1B36u, 0x0Cu, 0x03u, 0x30u));  // QEMU xHCI
    EXPECT_TRUE(IommuLegacyIdentityCandidate(0x8086u, 0x0Cu, 0x03u, 0x40u));  // USB4 NHI
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x8086u, 0x0Cu, 0x03u, 0x20u)); // EHCI: no driver
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x8086u, 0x0Cu, 0x03u, 0x00u)); // UHCI: no driver
    EXPECT_TRUE(IommuLegacyIdentityCandidate(0x10DEu, 0x03u, 0x00u, 0x00u));  // NVIDIA VGA
    EXPECT_TRUE(IommuLegacyIdentityCandidate(0x1AF4u, 0x03u, 0x80u, 0x00u));  // virtio-gpu
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x1234u, 0x03u, 0x00u, 0x00u)); // QEMU std-VGA
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0xDEADu, 0x03u, 0x00u, 0x00u)); // unknown display vendor
    EXPECT_TRUE(IommuLegacyIdentityCandidate(0x8086u, 0x02u, 0x80u, 0x00u));  // iwlwifi
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0xDEADu, 0x02u, 0x80u, 0x00u)); // unknown Wi-Fi vendor
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x8086u, 0x02u, 0x00u, 0x00u)); // wired NIC: converted
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x8086u, 0x01u, 0x06u, 0x01u)); // AHCI: converted
    // SD hosts (sdhci_pci) attach their own isolated domain: never legacy identity.
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x1B36u, 0x08u, 0x05u, 0x01u)); // QEMU sdhci-pci
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x8086u, 0x08u, 0x05u, 0x00u));
    EXPECT_FALSE(IommuLegacyIdentityCandidate(0x10ECu, 0x08u, 0x05u, 0x01u)); // Realtek card reader
}

int main()
{
    TestTranslationActiveTracksEnableOutcome();
    TestLegacyIdentityAllowList();
    TestIrEnableGuardSerialises();
    TestDmaFaultRingTagAndStorm();
    TestPolicyModesAndUnityRegistry();
    TestRmrrBuilderAndHighUnityMapping();
    TestPerDeviceIsolationDomains();
    TestBiosPreEnabledSafeReInit();
    TestIvhdSpecialDevicesAndInterruptRemap();
    TestMapRollbackAndLockFreePrealloc();
    return ::duetos_host_test::finish_main("iommu_hw_wave23");
}
