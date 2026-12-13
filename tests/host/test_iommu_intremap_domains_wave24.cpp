// Hosted unit tests for Wave 24 Track 9:
//   IOMMU Interrupt Remapping (`intremap`) Tables/MSI/IOAPIC Encoding &
//   Unified Per-Device DMA Isolation Domains (Intel VT-d + AMD-Vi).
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

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;

struct FakeFramePool
{
    static constexpr u32 kMaxFrames = 256u;
    static constexpr u64 kBasePhys = 0x0000000010000000ULL;

    alignas(4096) std::array<std::array<u8, 4096>, kMaxFrames> frames{};
    std::array<bool, kMaxFrames> in_use{};
    u32 alloc_count = 0u;
    u32 free_count = 0u;

    void Reset()
    {
        alloc_count = 0u;
        free_count = 0u;
        in_use.fill(false);
        for (auto& f : frames)
            f.fill(0u);
    }

    static u64 Alloc(void* ctx)
    {
        auto* self = static_cast<FakeFramePool*>(ctx);
        for (u32 i = 0u; i < kMaxFrames; ++i)
        {
            if (!self->in_use[i])
            {
                self->in_use[i] = true;
                self->frames[i].fill(0u);
                ++self->alloc_count;
                return kBasePhys + static_cast<u64>(i) * 4096ULL;
            }
        }
        return 0ULL;
    }

    static void Free(void* ctx, u64 phys)
    {
        auto* self = static_cast<FakeFramePool*>(ctx);
        if (phys < kBasePhys)
            std::abort();
        const u64 off = phys - kBasePhys;
        const u32 idx = static_cast<u32>(off / 4096ULL);
        if (idx >= kMaxFrames || !self->in_use[idx])
            std::abort();
        self->in_use[idx] = false;
        ++self->free_count;
    }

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

u32 ReadU32(const u8* buf, u32 off)
{
    u32 v = 0u;
    std::memcpy(&v, buf + off, sizeof(v));
    return v;
}

u64 ReadU64(const u8* buf, u32 off)
{
    u64 v = 0ULL;
    std::memcpy(&v, buf + off, sizeof(v));
    return v;
}

void WriteU32(u8* buf, u32 off, u32 v)
{
    std::memcpy(buf + off, &v, sizeof(v));
}

void ResetAllHostState()
{
    IommuResetForHostTest();
    VtdResetForHostTest();
    AmdViResetForHostTest();
    DmarResetForHostTest();
    IvrsResetForHostTest();
}

// ---------------------------------------------------------------------------
// 1. Unified VT-d Per-Device DMA Isolation Domains (Policy, Unity, Teardown)
// ---------------------------------------------------------------------------

void TestUnifiedVtdDeviceDomainsLifecycle()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;

    ResetAllHostState();

    static FakeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();

    // Register UEFI GOP > 512 GiB critical unity region + segment-0 DMAR RMRR.
    constexpr u64 kHighGopBase = 0x0000008000000000ULL;
    constexpr u64 kHighGopSize = 4ULL * 1024ULL * 1024ULL;
    ASSERT_TRUE(IommuRegisterCriticalUnityRegion(kHighGopBase, kHighGopSize, "uefi-gop-fb"));
    ASSERT_TRUE(DmarAddRmrrForHostTest(/*segment=*/0u, 0x000A0000ULL, 0x000BFFFFULL, /*haw=*/47u));

    UnityRange build_unity[2]{};
    build_unity[0] = {0x000A0000ULL, 0x000C0000ULL, 0u, 0u, 0xFFFFu, true, true, false};
    build_unity[1] = {kHighGopBase, kHighGopBase + kHighGopSize, kUnitySegmentAll, 0u, 0xFFFFu, true, true, true};

    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_pt = true;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    bcfg.unity_regions = build_unity;
    bcfg.unity_region_count = 2u;

    auto st_r = VtdPagingBuildWithOps(ops, bcfg);
    ASSERT_TRUE(st_r.has_value());
    VtdPagingState st = st_r.value();

    // Register a fake enabled VT-d MMIO window (non-CM so invalidations are domain-selective).
    alignas(8) std::array<u8, 0x1000> fake_mmio{};
    WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = fake_mmio.data();
    vinfo.cap_raw = kCapDrd | kCapDwd;
    vinfo.caching_mode = false;
    vinfo.iotlb_register_offset = 0x800u;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(vinfo));

    IommuAttachVtdHostBackend(ops, &st);
    EXPECT_EQ(IommuDetectedVendor(), IommuVendor::Intel);

    // A. Policy::Off refuses domain creation fail-closed.
    IommuSetPolicyMode(IommuPolicyMode::Off);
    u16 dom_id = 0xFFFFu;
    auto off_r = IommuCreateDeviceDomain(0u, 1u, 4u, 0u, &dom_id);
    EXPECT_FALSE(off_r.has_value());
    EXPECT_EQ(off_r.error(), core::ErrorCode::Unsupported);
    EXPECT_EQ(dom_id, 0u);

    // B. Policy::Passthrough returns shared passthrough handle without switching CTE.
    IommuSetPolicyMode(IommuPolicyMode::Passthrough);
    auto pt_r = IommuCreateDeviceDomain(0u, 1u, 4u, 0u, &dom_id);
    ASSERT_TRUE(pt_r.has_value());
    EXPECT_EQ(dom_id, kIommuPassthroughDomainId);
    IommuDomainInfo pt_info{};
    EXPECT_TRUE(IommuGetDeviceDomainInfo(dom_id, &pt_info));
    EXPECT_TRUE(pt_info.active && pt_info.passthrough);
    EXPECT_TRUE(IommuMapDeviceRange(dom_id, 0x00400000ULL, 0x00400000ULL, 0x2000ULL, kIommuPermReadWrite).has_value());
    // Passthrough still refuses unmapping registered critical unity regions.
    auto pt_unmap_unity = IommuUnmapDeviceRange(dom_id, kHighGopBase, 0x1000ULL);
    EXPECT_FALSE(pt_unmap_unity.has_value());
    EXPECT_EQ(pt_unmap_unity.error(), core::ErrorCode::PermissionDenied);
    EXPECT_TRUE(IommuUnmapDeviceRange(dom_id, 0x00400000ULL, 0x2000ULL).has_value());
    EXPECT_TRUE(IommuDestroyDeviceDomain(dom_id).has_value());

    // C. Policy::Strict isolates device (1:4.0), pins RMRR + critical GOP unity, flushes CCMD/IOTLB.
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    auto strict_r = IommuCreateDeviceDomain(0u, 1u, 4u, 0u, &dom_id);
    ASSERT_TRUE(strict_r.has_value());
    EXPECT_EQ(dom_id, 2u);

    // Idempotent second call for same BDF returns the same domain_id.
    u16 dom_id_dup = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 4u, 0u, &dom_id_dup).has_value());
    EXPECT_EQ(dom_id_dup, dom_id);

    // 1:4.0 is the first isolated device on bus 1, so Root[1] was repointed to
    // a cloned context table. VT-d rev 4.1 Table 25 ("Changes to a root-table
    // entry") requires a GLOBAL context-cache + IOTLB flush. The previous
    // expectation (domain-selective on the NEW DID 2) encoded a bug: the
    // device's cached context entry is tagged with its OLD DID 1, so a flush
    // on DID 2 never reaches it and the device keeps the shared identity map.
    const u64 ccmd = ReadU64(fake_mmio.data(), kRegCcmd);
    EXPECT_EQ(ccmd, kCcmdIcc | kCcmdCirgGlobal);
    const u64 iotlb = ReadU64(fake_mmio.data(), vinfo.iotlb_register_offset + kRegIotlbOffset);
    EXPECT_EQ(iotlb, kIotlbIvt | kIotlbIirgGlobal | kVtdIotlbDr | kVtdIotlbDw);

    // Isolated device can access pinned RMRR and >512 GiB GOP, but NOT arbitrary unmapped RAM.
    auto w_rmrr = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x000A5123ULL, true);
    EXPECT_TRUE(w_rmrr.has_value() && w_rmrr.value() == 0x000A5123ULL);
    auto w_gop = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, kHighGopBase + 0x123456ULL, true);
    EXPECT_TRUE(w_gop.has_value() && w_gop.value() == kHighGopBase + 0x123456ULL);
    auto w_deny = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x00500000ULL, false);
    EXPECT_FALSE(w_deny.has_value());
    EXPECT_EQ(w_deny.error(), core::ErrorCode::NotFound);

    // Unrelated device on bus 2 still walks shared identity Domain 1.
    auto w_other = VtdWalkWithOps(pool.PhysOnlyOps(), st, 2u, 4u, 0u, 0x00500000ULL, true);
    EXPECT_TRUE(w_other.has_value() && w_other.value() == 0x00500000ULL);

    // Parameter validation: alignment, zero size, bad perm_flags, 64-bit overflow, domain 1 under Strict.
    EXPECT_EQ(IommuMapDeviceRange(dom_id, 0x200000ULL, 0x1000000ULL, 0ULL, kIommuPermRead).error(),
              core::ErrorCode::InvalidArgument);
    EXPECT_EQ(IommuMapDeviceRange(dom_id, 0x200100ULL, 0x1000000ULL, 0x1000ULL, kIommuPermRead).error(),
              core::ErrorCode::InvalidArgument);
    EXPECT_EQ(IommuMapDeviceRange(dom_id, 0x200000ULL, 0x1000000ULL, 0x1000ULL, 0u).error(),
              core::ErrorCode::InvalidArgument);
    EXPECT_EQ(IommuMapDeviceRange(dom_id, 0x200000ULL, 0x1000000ULL, 0x1000ULL, 0xFFu).error(),
              core::ErrorCode::InvalidArgument);
    EXPECT_EQ(IommuMapDeviceRange(dom_id, ~0ULL - 0xFFFULL, 0x1000000ULL, 0x2000ULL, kIommuPermRead).error(),
              core::ErrorCode::Overflow);
    EXPECT_EQ(
        IommuMapDeviceRange(kIommuPassthroughDomainId, 0x200000ULL, 0x200000ULL, 0x1000ULL, kIommuPermRead).error(),
        core::ErrorCode::InvalidArgument);
    EXPECT_EQ(IommuUnmapDeviceRange(dom_id, ~0ULL - 0xFFFULL, 0x2000ULL).error(), core::ErrorCode::Overflow);

    // Map 2 RO pages and 1 RW page; verify translations, RO write-deny, and domain info.
    ASSERT_TRUE(IommuMapDeviceRange(dom_id, 0x00200000ULL, 0x01000000ULL, 0x2000ULL, kIommuPermRead).has_value());
    ASSERT_TRUE(IommuMapDeviceRange(dom_id, 0x00300000ULL, 0x02000000ULL, 0x1000ULL, kIommuPermReadWrite).has_value());
    auto w_ro_r = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x00201ABCULL, false);
    EXPECT_TRUE(w_ro_r.has_value() && w_ro_r.value() == 0x01001ABCULL);
    auto w_ro_w = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x00201ABCULL, true);
    EXPECT_FALSE(w_ro_w.has_value());
    EXPECT_EQ(w_ro_w.error(), core::ErrorCode::PermissionDenied);
    auto w_rw = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x00300555ULL, true);
    EXPECT_TRUE(w_rw.has_value() && w_rw.value() == 0x02000555ULL);

    IommuDomainInfo dinfo{};
    ASSERT_TRUE(IommuGetDeviceDomainInfo(dom_id, &dinfo));
    EXPECT_EQ(dinfo.vendor, IommuVendor::Intel);
    EXPECT_EQ(dinfo.unity_region_count, 2u);
    EXPECT_EQ(dinfo.mapped_page_count, 3u);

    // Refuse overwriting or unmapping pinned RMRR and critical GOP unity ranges.
    EXPECT_EQ(IommuMapDeviceRange(dom_id, 0x000A0000ULL, 0x05000000ULL, 0x1000ULL, kIommuPermReadWrite).error(),
              core::ErrorCode::PermissionDenied);
    EXPECT_EQ(IommuUnmapDeviceRange(dom_id, 0x0009F000ULL, 0x2000ULL).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(IommuUnmapDeviceRange(dom_id, kHighGopBase, 0x1000ULL).error(), core::ErrorCode::PermissionDenied);
    EXPECT_TRUE(VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x000A0000ULL, true).has_value());

    // Unmap regular DMA range cleanly.
    ASSERT_TRUE(IommuUnmapDeviceRange(dom_id, 0x00200000ULL, 0x2000ULL).has_value());
    EXPECT_FALSE(VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x00200000ULL, false).has_value());
    ASSERT_TRUE(IommuGetDeviceDomainInfo(dom_id, &dinfo));
    EXPECT_EQ(dinfo.mapped_page_count, 1u);

    // D. Destroy domain (FailClosed) -> CTE cleared, frames freed, double-destroy fails, slot reused!
    const u32 frees_before = pool.free_count;
    ASSERT_TRUE(IommuDestroyDeviceDomain(dom_id, IommuDetachMode::FailClosed).has_value());
    EXPECT_TRUE(pool.free_count > frees_before);
    EXPECT_FALSE(IommuGetDeviceDomainInfo(dom_id, &dinfo));
    EXPECT_FALSE(VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 4u, 0u, 0x000A0000ULL, false).has_value());
    EXPECT_EQ(IommuDestroyDeviceDomain(dom_id).error(), core::ErrorCode::NotFound);

    // Re-create domain on another device -> reclaims the freed table slot while
    // issuing a distinct monotonic unified domain_id (FL-10 ABA prevention), so
    // a stale destroy against `dom_id` cannot harm the newly created domain.
    u16 reused_dom_id = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 5u, 0u, &reused_dom_id).has_value());
    EXPECT_NE(reused_dom_id, dom_id);
    EXPECT_NE(reused_dom_id, kIommuPassthroughDomainId);
    EXPECT_EQ(IommuDestroyDeviceDomain(dom_id).error(), core::ErrorCode::NotFound);
    EXPECT_TRUE(IommuGetDeviceDomainInfo(reused_dom_id, &dinfo));
    EXPECT_FALSE(VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 5u, 0u, 0x00500000ULL, false).has_value());

    // Destroy with RestoreDefault -> device (1:5.0) returns to shared identity Domain 1.
    ASSERT_TRUE(IommuDestroyDeviceDomain(reused_dom_id, IommuDetachMode::RestoreDefault).has_value());
    auto w_restored = VtdWalkWithOps(pool.PhysOnlyOps(), st, 1u, 5u, 0u, 0x00500000ULL, true);
    EXPECT_TRUE(w_restored.has_value() && w_restored.value() == 0x00500000ULL);

    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 2. Unified AMD-Vi Per-Device DMA Isolation Domains (IVMD, Command Ring, Reuse)
// ---------------------------------------------------------------------------

void TestUnifiedAmdViDeviceDomainsLifecycle()
{
    using namespace duetos::drivers::iommu::amdvi;

    ResetAllHostState();

    static FakeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();

    alignas(32) std::array<AmdViDte, 128> dte_tab{};
    constexpr u64 kHighGopBase = 0x0000009000000000ULL;
    constexpr u64 kHighGopSize = 2ULL * 1024ULL * 1024ULL;
    ASSERT_TRUE(IommuRegisterCriticalUnityRegion(kHighGopBase, kHighGopSize, "amd-gop-fb"));

    // Device-scoped IVMD for devid 0x0010 (0:2.0) and a separate IVMD for devid 0x0020 (0:4.0).
    UnityRange ivmd_unity[2]{};
    ivmd_unity[0] = {0x000C0000ULL, 0x000D0000ULL, kUnitySegmentAll, 0x0010u, 0x0010u, true, true, false};
    ivmd_unity[1] = {0x000D0000ULL, 0x000E0000ULL, kUnitySegmentAll, 0x0020u, 0x0020u, true, true, false};

    AmdViPagingBuildConfig acfg{};
    acfg.policy = IommuPolicyMode::Strict;
    acfg.unity_regions = ivmd_unity;
    acfg.unity_region_count = 2u;
    auto ast_r = AmdViPagingBuildWithOps(ops, dte_tab.data(), 0x0000000020000000ULL,
                                         static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), acfg);
    ASSERT_TRUE(ast_r.has_value());
    const AmdViPagingState ast = ast_r.value();

    alignas(16) std::array<u8, kMmioWindowBytes> amd_mmio{};
    static AmdViCommandRing4K cmd_ring;
    for (u32 i = 0u; i < kRing4KEntries; ++i)
        cmd_ring.entries[i] = AmdViCommand{};
    u64 cw_word = 0ULL;

    AmdViIommuInfo ainfo{};
    ainfo.register_base_phys = 0xFEB80000ULL;
    ainfo.register_mmio = amd_mmio.data();
    ainfo.cmd_buf_virt = &cmd_ring;
    ainfo.completion_phys = 0x0000000010600000ULL;
    ainfo.completion_virt = &cw_word;
    ainfo.enabled = true;

    IommuAttachAmdViHostBackend(ops, dte_tab.data(), 128u, &ast, ivmd_unity, 2u, &ainfo);
    EXPECT_EQ(IommuDetectedVendor(), IommuVendor::Amd);

    // Create isolated domain for devid 0x0010 (bus=0, dev=2, func=0).
    u16 dom_id = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 0u, 2u, 0u, &dom_id).has_value());
    EXPECT_EQ(dom_id, 2u);

    // Verify INVALIDATE_DEVTAB_ENTRY(0x0010) + INVALIDATE_IOMMU_PAGES(hardware DID) + COMPLETION_WAIT.
    // DP-20: hardware DID 2 is the legacy-identity domain, isolated DIDs start at 3.
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry));
    EXPECT_EQ(cmd_ring.entries[0].qword[0] & 0xFFFFULL, 0x0010ULL);
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[1]), static_cast<u8>(AmdViCmdOpcode::InvalidateIommuPages));
    EXPECT_EQ((cmd_ring.entries[1].qword[0] >> 32u) & 0xFFFFULL, static_cast<u64>(kAmdViFirstIsolatedDomainId));
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[2]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));

    // Own IVMD + global >512 GiB GOP are pinned; other device's IVMD and unmapped RAM are blocked.
    auto w_ivmd = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, 0x000C3456ULL, true);
    EXPECT_TRUE(w_ivmd.has_value() && w_ivmd.value() == 0x000C3456ULL);
    auto w_gop = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, kHighGopBase + 0x5000ULL, true);
    EXPECT_TRUE(w_gop.has_value() && w_gop.value() == kHighGopBase + 0x5000ULL);
    EXPECT_FALSE(AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, 0x000D2000ULL, false).has_value());
    EXPECT_FALSE(AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, 0x00400000ULL, false).has_value());

    // Map 2 RW pages, refuse IVMD unmap, then unmap regular DMA pages.
    ASSERT_TRUE(IommuMapDeviceRange(dom_id, 0x00400000ULL, 0x03000000ULL, 0x2000ULL, kIommuPermReadWrite).has_value());
    auto w_dma = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, 0x00401777ULL, true);
    EXPECT_TRUE(w_dma.has_value() && w_dma.value() == 0x03001777ULL);
    EXPECT_EQ(IommuUnmapDeviceRange(dom_id, 0x000C0000ULL, 0x1000ULL).error(), core::ErrorCode::PermissionDenied);
    ASSERT_TRUE(IommuUnmapDeviceRange(dom_id, 0x00400000ULL, 0x2000ULL).has_value());
    EXPECT_FALSE(AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, 0x00400000ULL, false).has_value());

    // DP-20: a failed IOTLB invalidation is the caller's error on both map and
    // unmap (the AMD path used to drop it and report success, so DmaUnmapRange
    // -> FreeDmaCoherent returned frames the IOTLB could still reach). Break
    // the command ring so AmdViCompletePaging fails.
    ASSERT_TRUE(IommuMapDeviceRange(dom_id, 0x00500000ULL, 0x03100000ULL, 0x1000ULL, kIommuPermReadWrite).has_value());
    ainfo.cmd_buf_virt = nullptr;
    EXPECT_FALSE(IommuUnmapDeviceRange(dom_id, 0x00500000ULL, 0x1000ULL).has_value());
    EXPECT_FALSE(IommuMapDeviceRange(dom_id, 0x00600000ULL, 0x03200000ULL, 0x1000ULL, kIommuPermReadWrite).has_value());
    ainfo.cmd_buf_virt = &cmd_ring;
    // The failed map's PTE stays until an unmap with a working flush removes it.
    EXPECT_TRUE(IommuUnmapDeviceRange(dom_id, 0x00600000ULL, 0x1000ULL).has_value());

    // Teardown FailClosed -> blocked DTE (V=1, TV=1, Mode=0, IR=IW=0: a V=0 DTE
    // would not translate, DP-20), frames freed, DevTab + IOTLB flushed.
    const u32 frees_before = pool.free_count;
    ASSERT_TRUE(IommuDestroyDeviceDomain(dom_id, IommuDetachMode::FailClosed).has_value());
    EXPECT_TRUE(pool.free_count > frees_before);
    const AmdViDteConfig blocked = DecodeDte(dte_tab[0x0010u]);
    EXPECT_TRUE(blocked.valid && blocked.tv);
    EXPECT_EQ(blocked.mode, 0u);
    EXPECT_FALSE(blocked.ir);
    EXPECT_FALSE(blocked.iw);
    EXPECT_FALSE(AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0010u, 0x000C0000ULL, false).has_value());

    // Reuse freed slot for devid 0x0020 (0:4.0) with a monotonic unified domain_id
    // (FL-10 ABA prevention) and destroy with RestoreDefault -> shared Domain 1 restored.
    u16 dom2 = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 0u, 4u, 0u, &dom2).has_value());
    EXPECT_NE(dom2, dom_id);
    EXPECT_NE(dom2, kIommuPassthroughDomainId);
    EXPECT_EQ(IommuDestroyDeviceDomain(dom_id).error(), core::ErrorCode::NotFound);
    EXPECT_TRUE(AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0020u, 0x000D5000ULL, true).has_value());
    ASSERT_TRUE(IommuDestroyDeviceDomain(dom2, IommuDetachMode::RestoreDefault).has_value());
    const AmdViDteConfig restored = DecodeDte(dte_tab[0x0020u]);
    EXPECT_TRUE(restored.valid && restored.tv && restored.domain_id == kAmdViDefaultDomainId);
    auto w_rest = AmdViWalkWithOps(pool.PhysOnlyOps(), dte_tab.data(), 128u, 0x0020u, 0x00600000ULL, true);
    EXPECT_TRUE(w_rest.has_value() && w_rest.value() == 0x00600000ULL);

    ResetAllHostState();
}

// DP-20: the unified domain-id cursor wraps at 0xFFFE back to the first
// unified id, never handing out 0xFFFF, 0 or the passthrough id 1, and skips
// ids still live after the wrap.
void TestUnifiedDomainIdWrapAt0xFFFE()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;

    ResetAllHostState();
    static FakeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();
    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    auto st_r = VtdPagingBuildWithOps(ops, bcfg);
    ASSERT_TRUE(st_r.has_value());
    static VtdPagingState st;
    st = st_r.value();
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

    IommuSetNextUnifiedDomainIdForHostTest(0xFFFEu);
    u16 a = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 1u, 0u, &a).has_value());
    EXPECT_EQ(a, 0xFFFEu);
    u16 b = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 2u, 0u, &b).has_value());
    EXPECT_EQ(b, 2u); // wrapped past 0xFFFF, 0 and the passthrough id 1
    IommuSetNextUnifiedDomainIdForHostTest(0xFFFEu);
    u16 c = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 3u, 0u, &c).has_value());
    EXPECT_EQ(c, 3u); // 0xFFFE and 2 are still live: skipped
    EXPECT_TRUE(IommuDestroyDeviceDomain(a).has_value());
    EXPECT_TRUE(IommuDestroyDeviceDomain(b).has_value());
    EXPECT_TRUE(IommuDestroyDeviceDomain(c).has_value());
    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 3. VT-d Interrupt Remapping Table Manager, MSI/IOAPIC Encoders, SID & IEC
// ---------------------------------------------------------------------------

void TestVtdIntrRemapTableAndEncoders()
{
    using namespace duetos::drivers::iommu::vtd;

    alignas(16) std::array<VtdIrte, 16> irte_buf{};
    VtdIntrRemapTable tbl{};

    // Init rejects invalid args.
    EXPECT_FALSE(tbl.Init(nullptr, 0x20000000ULL, 16u, false).has_value());
    EXPECT_FALSE(tbl.Init(irte_buf.data(), 0x20000100ULL, 16u, false).has_value());
    EXPECT_FALSE(tbl.Init(irte_buf.data(), 0x20000000ULL, 12u, false).has_value());

    // Init in xAPIC mode (16 entries -> IRTA size = 3).
    ASSERT_TRUE(tbl.Init(irte_buf.data(), 0x20000000ULL, 16u, /*x2apic_eime=*/false).has_value());
    EXPECT_TRUE(tbl.Initialized());
    EXPECT_EQ(tbl.Capacity(), 16u);
    EXPECT_EQ(tbl.IrtaReg(), 0x20000000ULL | 3ULL);

    // Allocate slot 0, verify x2APIC dest > 0xFF rejected in xAPIC table.
    auto s0_r = tbl.AllocSlot();
    ASSERT_TRUE(s0_r.has_value());
    EXPECT_EQ(s0_r.value(), 0u);

    VtdIrteConfig bad_dest{};
    bad_dest.vector = 0x50u;
    bad_dest.dest_apic_id = 0x100u;
    EXPECT_EQ(tbl.ProgramSlot(0u, bad_dest).error(), core::ErrorCode::InvalidArgument);

    VtdIrteConfig good_cfg{};
    good_cfg.present = true;
    good_cfg.level_trigger = true;
    good_cfg.delivery_mode = VtdIrteDeliveryMode::Fixed;
    good_cfg.vector = 0x55u;
    good_cfg.dest_apic_id = 0x09u;
    good_cfg.source_id = 0x0120u;
    good_cfg.sq = kVtdSqVerifyAll16;
    good_cfg.svt = VtdIrteSvt::ExactSid;
    ASSERT_TRUE(tbl.ProgramSlot(0u, good_cfg).has_value());
    auto read0 = tbl.ReadSlot(0u);
    ASSERT_TRUE(read0.has_value());
    EXPECT_EQ(read0.value().vector, 0x55u);
    EXPECT_EQ(read0.value().dest_apic_id, 0x09u);
    EXPECT_EQ(read0.value().source_id, 0x0120u);

    // Contiguous 4-slot block must be naturally aligned at index 4 (since 0 is occupied).
    auto blk_r = tbl.AllocContiguous(4u);
    ASSERT_TRUE(blk_r.has_value());
    EXPECT_EQ(blk_r.value(), 4u);
    EXPECT_EQ(tbl.AllocatedCount(), 5u);

    // Exhaust remaining slots, verify OutOfMemory, then free & reuse slot 0.
    for (u32 i = 0u; i < 11u; ++i)
        EXPECT_TRUE(tbl.AllocSlot().has_value());
    EXPECT_EQ(tbl.AllocSlot().error(), core::ErrorCode::OutOfMemory);
    ASSERT_TRUE(tbl.FreeSlot(0u).has_value());
    EXPECT_EQ(irte_buf[0].lo, 0ULL);
    EXPECT_EQ(tbl.FreeSlot(0u).error(), core::ErrorCode::NotFound);
    auto reused_r = tbl.AllocSlot();
    ASSERT_TRUE(reused_r.has_value());
    EXPECT_EQ(reused_r.value(), 0u);

    // Remappable MSI address & data encoding with bit 4 format, SHV, and 16-bit handle split.
    const std::array<u16, 6> handles = {0u, 1u, 0x00ABu, 0x7FFFu, 0x8000u, 0xFFFFu};
    for (u16 h : handles)
    {
        for (int shv_i = 0; shv_i < 2; ++shv_i)
        {
            const bool shv = (shv_i != 0);
            const u32 addr = VtdEncodeRemappableMsiAddress(h, shv);
            EXPECT_EQ(addr & kVtdMsiRemapBaseMask, kVtdMsiRemapBase);
            EXPECT_NE(addr & kVtdMsiRemapFormatBit, 0u);
            EXPECT_EQ((addr & kVtdMsiRemapShvBit) != 0u, shv);
            EXPECT_EQ((addr >> kVtdMsiRemapHandleLoShift) & kVtdMsiRemapHandleLoMask, static_cast<u32>(h) & 0x7FFFu);
            EXPECT_EQ((addr & kVtdMsiRemapHandleHiBit) != 0u, (h & 0x8000u) != 0u);

            u16 dec_h = 0u;
            bool dec_shv = !shv;
            ASSERT_TRUE(VtdDecodeRemappableMsiAddress(addr, &dec_h, &dec_shv));
            EXPECT_EQ(dec_h, h);
            EXPECT_EQ(dec_shv, shv);
        }
    }
    EXPECT_EQ(VtdEncodeRemappableMsiData(0x0007u), 0x0007u);
    EXPECT_FALSE(VtdDecodeRemappableMsiAddress(0xFEE01000u, nullptr, nullptr)); // bit 4 = 0 (compat)
    EXPECT_FALSE(VtdDecodeRemappableMsiAddress(0xFEF00010u, nullptr, nullptr)); // bad base

    // Remappable IOAPIC RTE encoding & round-trip (handle[14:0] in 63:49, format bit 48, handle[15] in bit 11).
    const u64 rte = VtdEncodeRemappableIoapicRte(0x8123u, 0x64u, /*level_trigger=*/true, /*active_low=*/true,
                                                 /*masked=*/false);
    EXPECT_NE(rte & kVtdIoapicRteRemapFormat, 0ULL);
    EXPECT_NE(rte & kVtdIoapicRteHandleHiBit, 0ULL);
    EXPECT_EQ((rte >> kVtdIoapicRteHandleLoShift) & kVtdIoapicRteHandleLoMask, 0x0123ULL);
    u16 dec_rte_h = 0u;
    u8 dec_rte_vec = 0u;
    bool dec_lvl = false;
    bool dec_low = false;
    bool dec_mask = true;
    ASSERT_TRUE(VtdDecodeRemappableIoapicRte(rte, &dec_rte_h, &dec_rte_vec, &dec_lvl, &dec_low, &dec_mask));
    EXPECT_EQ(dec_rte_h, 0x8123u);
    EXPECT_EQ(dec_rte_vec, 0x64u);
    EXPECT_TRUE(dec_lvl && dec_low && !dec_mask);
    EXPECT_FALSE(VtdDecodeRemappableIoapicRte(0x0000000000000045ULL, nullptr));

    // Source-ID verification (SVT / SID / SQ per VT-d §5.1.4).
    VtdIrteConfig sid_cfg{};
    sid_cfg.svt = VtdIrteSvt::None;
    sid_cfg.source_id = 0x0120u;
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x9999u));

    sid_cfg.svt = VtdIrteSvt::ExactSid;
    sid_cfg.sq = kVtdSqVerifyAll16;
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x0120u));
    EXPECT_FALSE(VtdValidateIrteSourceId(sid_cfg, 0x0124u));

    sid_cfg.sq = kVtdSqIgnoreBit2;
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x0124u));
    EXPECT_FALSE(VtdValidateIrteSourceId(sid_cfg, 0x0121u));

    sid_cfg.sq = kVtdSqIgnoreBits2To1;
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x0126u));
    EXPECT_FALSE(VtdValidateIrteSourceId(sid_cfg, 0x0121u));

    sid_cfg.sq = kVtdSqIgnoreBits2To0;
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x0127u));
    EXPECT_FALSE(VtdValidateIrteSourceId(sid_cfg, 0x0128u));

    sid_cfg.svt = VtdIrteSvt::BusRange;
    sid_cfg.source_id = 0x0205u; // StartBus=0x02, EndBus=0x05
    EXPECT_FALSE(VtdValidateIrteSourceId(sid_cfg, 0x0100u));
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x0218u));
    EXPECT_TRUE(VtdValidateIrteSourceId(sid_cfg, 0x05FFu));
    EXPECT_FALSE(VtdValidateIrteSourceId(sid_cfg, 0x0600u));

    // IEC Invalidation Descriptor & QI Wait Descriptor + IRTA MMIO programming.
    const VtdQiDescriptor iec_global = tbl.MakeGlobalInvalidateDesc();
    EXPECT_EQ(iec_global.lo, kVtdQiTypeIecInvalidate);
    EXPECT_EQ(iec_global.hi, 0ULL);

    const VtdQiDescriptor iec_idx = tbl.MakeSlotInvalidateDesc(0x0040u, /*index_mask=*/2u);
    EXPECT_EQ(iec_idx.lo & 0xFULL, kVtdQiTypeIecInvalidate);
    EXPECT_NE(iec_idx.lo & kVtdQiIecGranIndex, 0ULL);
    EXPECT_EQ((iec_idx.lo >> kVtdQiIecImShift) & kVtdQiIecImMask, 2ULL);
    EXPECT_EQ((iec_idx.lo >> kVtdQiIecIidxShift) & 0xFFFFULL, 0x0040ULL);
    EXPECT_EQ(iec_idx.hi, 0ULL);

    const VtdQiDescriptor wait_dsc = VtdMakeQiWaitDesc(0x10500004ULL, 0xA5A51234u, true, true, true);
    EXPECT_EQ(wait_dsc.lo & 0xFULL, kVtdQiTypeWait);
    EXPECT_NE(wait_dsc.lo & (kVtdQiWaitIf | kVtdQiWaitSw | kVtdQiWaitFn), 0ULL);
    EXPECT_EQ(wait_dsc.lo >> 32u, 0xA5A51234ULL);
    EXPECT_EQ(wait_dsc.hi, 0x10500004ULL);

    alignas(8) std::array<u8, 0x1000> fake_mmio{};
    WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo info{};
    info.register_mmio = fake_mmio.data();
    ASSERT_TRUE(VtdProgramIrtaOnMmio(info, 0x20000000ULL, 256u, true, /*wait_hw_ready=*/false).has_value());
    EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIrta), 0x20000000ULL | kVtdIrtaEime | 7ULL);
    EXPECT_EQ(ReadU32(fake_mmio.data(), kRegGcmd), kGcmdTe | kGcmdSirtp);
}

// ---------------------------------------------------------------------------
// 4. AMD-Vi 4B/16B IRTE Table Manager, DTE Programming & INVALIDATE_INT_TABLE
// ---------------------------------------------------------------------------

void TestAmdViIntrRemapTableAndCommands()
{
    using namespace duetos::drivers::iommu::amdvi;

    // A. 4-byte legacy IRTE table (64 entries -> IntTabLen=6).
    alignas(64) std::array<u32, 64> irte4_buf{};
    AmdViIntrRemapTable tbl4{};
    EXPECT_FALSE(tbl4.Init4B(irte4_buf.data(), 0x30000020ULL, 64u, 0x0018u).has_value()); // not 64B aligned
    ASSERT_TRUE(tbl4.Init4B(irte4_buf.data(), 0x30000040ULL, 64u, 0x0018u).has_value());
    EXPECT_EQ(tbl4.Mode(), AmdViIrteMode::Legacy4B);
    EXPECT_EQ(tbl4.IntTabLen(), 6u);
    EXPECT_EQ(tbl4.DeviceId(), 0x0018u);

    AmdViIrteConfig bad4{};
    bad4.dest_apic_id = 0x123u; // > 8-bit rejected in 4B legacy mode
    EXPECT_EQ(tbl4.AllocAndProgram(bad4).error(), core::ErrorCode::InvalidArgument);
    EXPECT_EQ(tbl4.AllocatedCount(), 0u);

    AmdViIrteConfig cfg4{};
    cfg4.remap_en = true;
    cfg4.sup_iopf = true;
    cfg4.int_type = AmdViIntType::Fixed;
    cfg4.rq_eoi = true;
    cfg4.dest_apic_id = 0x0Du;
    cfg4.vector = 0x71u;
    auto idx4_r = tbl4.AllocAndProgram(cfg4);
    ASSERT_TRUE(idx4_r.has_value());
    EXPECT_EQ(idx4_r.value(), 0u);

    // Program DTE Qword 2 while preserving Qwords 0/1 and legacy pass-through flags.
    AmdViDteConfig dte_cfg = AmdViBuildDefaultDteConfig(IommuPolicyMode::Strict, 0x0000000020000000ULL, false);
    dte_cfg.domain_id = 5u;
    AmdViDte dte = EncodeDte(dte_cfg);
    ASSERT_TRUE(tbl4.ProgramDte(&dte, /*enable_remap=*/true, /*ignore_unmapped=*/true).has_value());

    const AmdViDteConfig dec_dma = DecodeDte(dte);
    EXPECT_TRUE(dec_dma.valid && dec_dma.tv && dec_dma.domain_id == 5u &&
                dec_dma.page_table_root == 0x0000000020000000ULL);
    EXPECT_TRUE(dec_dma.iv && dec_dma.init_pass && dec_dma.ext_int_pass && dec_dma.nmi_pass && dec_dma.lint0_pass &&
                dec_dma.lint1_pass);

    const AmdViDteIntRemapConfig dec_ir = AmdViDecodeDteIntrRemap(dte);
    EXPECT_TRUE(dec_ir.iv && dec_ir.ignore_unmapped);
    EXPECT_EQ(dec_ir.int_tab_len, 6u);
    EXPECT_EQ(dec_ir.int_table_root_phys, 0x30000040ULL);
    EXPECT_EQ(dec_ir.int_ctl, kAmdViDteIntCtlRemap);

    // MSI vector remapping lookup on 4B table.
    auto lk4 = tbl4.LookupMsiVector(AmdViEncodeMsiAddress(), AmdViEncodeMsiDataForIrte(idx4_r.value()));
    ASSERT_TRUE(lk4.has_value());
    EXPECT_EQ(lk4.value().dest_apic_id, 0x0Du);
    EXPECT_EQ(lk4.value().vector, 0x71u);
    EXPECT_TRUE(lk4.value().rq_eoi);
    EXPECT_EQ(tbl4.LookupMsiVector(AmdViEncodeMsiAddress(), 1u).error(), core::ErrorCode::NotFound);
    EXPECT_EQ(tbl4.LookupMsiVector(0xFEF00000u, 0u).error(), core::ErrorCode::InvalidArgument);

    // B. 16-byte GA / x2APIC IRTE table (256 entries -> IntTabLen=8).
    alignas(64) static std::array<AmdViIrte16B, 256> irte16_buf{};
    AmdViIntrRemapTable tbl16{};
    ASSERT_TRUE(tbl16.Init16B(irte16_buf.data(), 0x40000000ULL, 256u, 0x00A0u).has_value());
    EXPECT_EQ(tbl16.Mode(), AmdViIrteMode::Ga16B);
    EXPECT_EQ(tbl16.IntTabLen(), 8u);

    AmdViIrteConfig cfg16{};
    cfg16.remap_en = true;
    cfg16.int_type = AmdViIntType::Fixed;
    cfg16.rq_eoi = false;
    cfg16.dest_apic_id = 0xDEADBEEFu;
    cfg16.vector = 0x9Eu;
    auto idx16_r = tbl16.AllocAndProgram(cfg16);
    ASSERT_TRUE(idx16_r.has_value());
    auto lk16 = tbl16.LookupMsiVector(AmdViEncodeMsiAddress(), AmdViEncodeMsiDataForIrte(idx16_r.value()));
    ASSERT_TRUE(lk16.has_value());
    EXPECT_EQ(lk16.value().dest_apic_id, 0xDEADBEEFu);
    EXPECT_EQ(lk16.value().vector, 0x9Eu);

    // Validation of bad DTE IR configs.
    AmdViDteIntRemapConfig bad_dte_ir{};
    bad_dte_ir.iv = true;
    bad_dte_ir.int_tab_len = 12u; // > 11 invalid
    bad_dte_ir.int_table_root_phys = 0x40000000ULL;
    bad_dte_ir.int_ctl = kAmdViDteIntCtlRemap;
    EXPECT_FALSE(AmdViProgramDteIntrRemap(&dte, bad_dte_ir).has_value());
    bad_dte_ir.int_tab_len = 8u;
    bad_dte_ir.int_ctl = 3u; // reserved
    EXPECT_FALSE(AmdViProgramDteIntrRemap(&dte, bad_dte_ir).has_value());
    bad_dte_ir.int_ctl = kAmdViDteIntCtlRemap;
    bad_dte_ir.int_table_root_phys = 0ULL; // iv=1 requires non-zero root
    EXPECT_FALSE(AmdViProgramDteIntrRemap(&dte, bad_dte_ir).has_value());

    // C. INVALIDATE_INTERRUPT_TABLE command-ring descriptor & ring enqueue.
    const AmdViCommand inv_cmd = tbl16.MakeInvalidateCommand();
    EXPECT_EQ(CommandOpcode(inv_cmd), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
    EXPECT_EQ(inv_cmd.qword[0] & 0xFFFFULL, 0x00A0ULL);
    EXPECT_EQ(inv_cmd.qword[1], 0ULL);

    alignas(16) std::array<u8, kMmioWindowBytes> mmio{};
    static AmdViCommandRing4K cmd_ring;
    for (u32 i = 0u; i < kRing4KEntries; ++i)
        cmd_ring.entries[i] = AmdViCommand{};
    u64 cw_word = 0ULL;

    AmdViIommuInfo info{};
    info.register_mmio = mmio.data();
    info.cmd_buf_virt = &cmd_ring;
    info.completion_phys = 0x10600000ULL;
    info.completion_virt = &cw_word;

    ASSERT_TRUE(AmdViInvalidateInterruptTable(info, 0x00A0u, /*wait_hw_ready=*/false).has_value());
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
    EXPECT_EQ(cmd_ring.entries[0].qword[0] & 0xFFFFULL, 0x00A0ULL);
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[1]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));
}

// ---------------------------------------------------------------------------
// 5. Unified Interrupt Remapping Facade & Non-Fatal Read-Only Boot Probe
// ---------------------------------------------------------------------------

void TestUnifiedIntrRemapFacadeAndBootProbe()
{
    using namespace duetos::drivers::iommu::amdvi;

    ResetAllHostState();

    // A. No IOMMU -> read-only probe reports unsupported cleanly.
    const IommuIntrRemapProbeSummary none_probe = IommuProbeIntrRemap();
    EXPECT_TRUE(none_probe.probed);
    EXPECT_EQ(none_probe.vendor, IommuVendor::None);
    EXPECT_FALSE(none_probe.supported);
    EXPECT_EQ(none_probe.unit_count, 0u);

    // B. QEMU virtual Intel IOMMU without IR support -> non-fatal unsupported probe.
    VtdIommuInfo qemu_vtd{};
    qemu_vtd.register_base_phys = 0xFED90000ULL;
    qemu_vtd.intr_remap = false;
    qemu_vtd.queued_invalidation = false;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(qemu_vtd));
    const IommuIntrRemapProbeSummary vtd_no_ir = IommuProbeIntrRemap();
    EXPECT_EQ(vtd_no_ir.vendor, IommuVendor::Intel);
    EXPECT_FALSE(vtd_no_ir.supported);
    EXPECT_EQ(vtd_no_ir.unit_count, 1u);
    EXPECT_EQ(vtd_no_ir.ir_ready_units, 0u);

    // C. VT-d unit with IR + QI + EIM -> probe reports supported + x2APIC, facade routes MSI & IOAPIC.
    VtdResetForHostTest();
    VtdIommuInfo full_vtd{};
    full_vtd.register_base_phys = 0xFED90000ULL;
    full_vtd.intr_remap = true;
    full_vtd.queued_invalidation = true;
    full_vtd.extended_intr_mode = true;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(full_vtd));
    const IommuIntrRemapProbeSummary vtd_ok = IommuProbeIntrRemap();
    EXPECT_TRUE(vtd_ok.supported && vtd_ok.x2apic_supported);
    EXPECT_EQ(vtd_ok.ir_ready_units, 1u);

    alignas(16) std::array<VtdIrte, 32> vtd_irtes{};
    VtdIntrRemapTable vtd_tbl{};
    ASSERT_TRUE(vtd_tbl.Init(vtd_irtes.data(), 0x22000000ULL, 32u, /*x2apic_eime=*/true).has_value());
    IommuAttachVtdIntrRemapTable(&vtd_tbl);

    IommuIntrRemapRequest req{};
    req.source_id = 0x0308u;
    req.vector = 0x61u;
    req.dest_apic_id = 0x00010002u;
    req.delivery_mode = IommuIntrDeliveryMode::Fixed;
    req.level_trigger = true;
    req.is_ioapic = true;
    req.active_low = true;

    auto vtd_h_r = IommuAllocIntrRemapEntry(req);
    ASSERT_TRUE(vtd_h_r.has_value());
    const IommuIntrRemapHandle vh = vtd_h_r.value();
    EXPECT_EQ(vh.vendor, IommuVendor::Intel);
    EXPECT_TRUE(vh.x2apic);
    u16 dec_msi_h = 0u;
    bool dec_msi_shv = true;
    EXPECT_TRUE(VtdDecodeRemappableMsiAddress(vh.msi_addr_lo, &dec_msi_h, &dec_msi_shv));
    EXPECT_EQ(dec_msi_h, vh.handle);
    EXPECT_FALSE(dec_msi_shv);
    u16 dec_io_h = 0u;
    u8 dec_io_vec = 0u;
    EXPECT_TRUE(VtdDecodeRemappableIoapicRte(vh.ioapic_rte, &dec_io_h, &dec_io_vec));
    EXPECT_EQ(dec_io_h, vh.handle);
    EXPECT_EQ(dec_io_vec, 0x61u);

    // Reject invalid low vector for Fixed, but permit vector 0 for NMI.
    IommuIntrRemapRequest bad_vec = req;
    bad_vec.vector = 0x05u;
    EXPECT_EQ(IommuAllocIntrRemapEntry(bad_vec).error(), core::ErrorCode::InvalidArgument);
    IommuIntrRemapRequest nmi_req = req;
    nmi_req.delivery_mode = IommuIntrDeliveryMode::Nmi;
    nmi_req.vector = 0u;
    auto nmi_h = IommuAllocIntrRemapEntry(nmi_req);
    ASSERT_TRUE(nmi_h.has_value());
    EXPECT_TRUE(IommuFreeIntrRemapEntry(nmi_h.value()).has_value());
    EXPECT_TRUE(IommuFreeIntrRemapEntry(vh).has_value());
    EXPECT_EQ(IommuFreeIntrRemapEntry(vh).error(), core::ErrorCode::NotFound);

    // D. AMD-Vi probe + unified facade alloc/free with INVALIDATE_INTERRUPT_TABLE ring verification.
    ResetAllHostState();
    AmdViIommuInfo amd_probe_unit{};
    amd_probe_unit.register_base_phys = 0xFEB80000ULL;
    amd_probe_unit.ga_sup = true;
    amd_probe_unit.xt_sup = true;
    ASSERT_TRUE(AmdViRegisterFakeIommuForHostTest(amd_probe_unit));
    const IommuIntrRemapProbeSummary amd_ok = IommuProbeIntrRemap();
    EXPECT_EQ(amd_ok.vendor, IommuVendor::Amd);
    EXPECT_TRUE(amd_ok.supported && amd_ok.ga_16b_supported && amd_ok.x2apic_supported);

    alignas(16) std::array<u8, kMmioWindowBytes> amd_mmio{};
    static AmdViCommandRing4K cmd_ring;
    for (u32 i = 0u; i < kRing4KEntries; ++i)
        cmd_ring.entries[i] = AmdViCommand{};
    u64 cw_word = 0ULL;
    AmdViIommuInfo flush_unit = amd_probe_unit;
    flush_unit.register_mmio = amd_mmio.data();
    flush_unit.cmd_buf_virt = &cmd_ring;
    flush_unit.completion_phys = 0x10600000ULL;
    flush_unit.completion_virt = &cw_word;

    static FakeFramePool dummy_pool;
    dummy_pool.Reset();
    alignas(32) std::array<AmdViDte, 32> dummy_dtes{};
    AmdViPagingState dummy_st{};
    IommuAttachAmdViHostBackend(dummy_pool.Ops(), dummy_dtes.data(), 32u, &dummy_st, nullptr, 0u, &flush_unit);

    alignas(64) std::array<AmdViIrte16B, 32> amd_irtes{};
    AmdViIntrRemapTable amd_tbl{};
    ASSERT_TRUE(amd_tbl.Init16B(amd_irtes.data(), 0x44000000ULL, 32u, 0x00A0u).has_value());
    ASSERT_TRUE(IommuAttachAmdViIntrRemapTable(&amd_tbl));

    IommuIntrRemapRequest areq{};
    areq.source_id = 0x00A0u;
    areq.vector = 0x77u;
    areq.dest_apic_id = 0x12345678u;
    areq.level_trigger = true;
    areq.is_ioapic = true;
    auto ah_r = IommuAllocIntrRemapEntry(areq);
    ASSERT_TRUE(ah_r.has_value());
    const IommuIntrRemapHandle ah = ah_r.value();
    EXPECT_EQ(ah.vendor, IommuVendor::Amd);
    EXPECT_TRUE(ah.x2apic);
    EXPECT_EQ(ah.msi_addr_lo, kAmdViMsiBaseAddr);
    EXPECT_EQ(ah.msi_data, static_cast<u32>(ah.handle));
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
    EXPECT_EQ(cmd_ring.entries[0].qword[0] & 0xFFFFULL, 0x00A0ULL);

    auto alk = amd_tbl.LookupMsiVector(ah.msi_addr_lo, ah.msi_data);
    ASSERT_TRUE(alk.has_value());
    EXPECT_EQ(alk.value().dest_apic_id, 0x12345678u);
    EXPECT_EQ(alk.value().vector, 0x77u);

    ASSERT_TRUE(IommuFreeIntrRemapEntry(ah).has_value());
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[2]), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
    EXPECT_EQ(IommuFreeIntrRemapEntry(ah).error(), core::ErrorCode::NotFound);

    // Off policy refuses new IR allocations.
    IommuSetPolicyMode(IommuPolicyMode::Off);
    EXPECT_EQ(IommuAllocIntrRemapEntry(areq).error(), core::ErrorCode::Unsupported);

    ResetAllHostState();
}

} // namespace

int main()
{
    TestUnifiedVtdDeviceDomainsLifecycle();
    TestUnifiedAmdViDeviceDomainsLifecycle();
    TestUnifiedDomainIdWrapAt0xFFFE();
    TestVtdIntrRemapTableAndEncoders();
    TestAmdViIntrRemapTableAndCommands();
    TestUnifiedIntrRemapFacadeAndBootProbe();
    return ::duetos_host_test::finish_main("iommu_intremap_domains_wave24");
}
