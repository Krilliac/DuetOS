// Hosted test for drivers-misc:iommu-bridge-alias (lane L18). A conventional
// PCI function behind a PCIe-to-PCI bridge reaches the IOMMU with the bridge's
// alias requester id (secondary, 00.0). DmaOpsAttach must give that alias id a
// domain that translates exactly the driver's buffers (mirrored map / unmap),
// and must refuse, fail closed, any attach that would let two functions share
// a requester id: a sibling behind the same bridge, the function that really
// sits at the alias id (either attach order), or an id the legacy-identity
// walk already gave identity. Over the real resolver, a topology a hostile
// function can forge (a second claimant of a bus) and an unreadable topology
// (rescan in flight) refuse the attach.
//
// iommu.cpp is #included (the alias link table and DmaOps* are file-local)
// over the real VT-d host backend; translation is checked with the real
// software walker (VtdWalkWithOps: root -> context -> SLPT).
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

#include "drivers/iommu/iommu.cpp"

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;
namespace pci = duetos::drivers::pci;

constexpr u32 kFrames = 512u;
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

PageTableMemOps g_ops{};
vtd_paging::VtdPagingState g_st{};

constexpr u64 kBufA = 0x40000000ULL; // driver A's DMA buffer
constexpr u64 kBufOther = 0x40200000ULL;

// Fresh Strict host VT-d backend, no aliases.
bool SetUp()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;
    IommuResetForHostTest();
    VtdResetForHostTest();
    AmdViResetForHostTest();
    DmarResetForHostTest();
    IvrsResetForHostTest();
    for (u32 i = 0u; i < kFrames; ++i)
        g_pool.in_use[i] = false;

    g_ops = PageTableMemOps{};
    g_ops.alloc_frame = &PoolAlloc;
    g_ops.free_frame = &PoolFree;
    g_ops.phys_to_virt = &PoolPhysToVirt;

    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_pt = true;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    bcfg.strict_unity_only = true;
    auto st_r = VtdPagingBuildWithOps(g_ops, bcfg);
    if (!st_r.has_value())
        return false;
    g_st = st_r.value();

    alignas(8) static std::array<u8, 0x1000> fake_mmio{};
    WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = fake_mmio.data();
    vinfo.cap_raw = kCapDrd | kCapDwd;
    vinfo.iotlb_register_offset = 0x800u;
    if (!VtdRegisterFakeIommuForHostTest(vinfo))
        return false;
    IommuAttachVtdHostBackend(g_ops, &g_st);
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    return true;
}

bool Translates(u8 bus, u8 dev, u8 func, u64 iova)
{
    auto r = vtd_paging::VtdWalkWithOps(g_ops, g_st, bus, dev, func, iova, /*require_write=*/true);
    return r.has_value() && r.value() == iova;
}

u32 SlotsInUse()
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

// 06:01.0 behind a bridge reaches the IOMMU as 05:00.0.
void TestAliasDomainMirrorsDriverBuffers()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);

    auto h = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(h.has_value());
    const u16 handle = h.value();
    EXPECT_NE(u32{IommuDmaAliasDomainForHostTest(handle)}, 0u);
    EXPECT_EQ(SlotsInUse(), 2u); // own id + alias id

    ASSERT_TRUE(DmaOpsMap(handle, kBufA, 0x1000u, true).has_value());
    EXPECT_TRUE(Translates(0x06u, 0x01u, 0u, kBufA));      // own id
    EXPECT_TRUE(Translates(0x05u, 0x00u, 0u, kBufA));      // alias id: pre-fix this faulted
    EXPECT_FALSE(Translates(0x05u, 0x00u, 0u, kBufOther)); // and nothing else
    EXPECT_FALSE(Translates(0x06u, 0x01u, 0u, kBufOther));

    // A fault on the alias id is reported under the device that owns it.
    EXPECT_EQ(u32{AliasOwnerSid(0u, 0x0500u)}, 0x0608u);
    EXPECT_EQ(u32{AliasOwnerSid(0u, 0x0700u)}, 0x0700u);

    ASSERT_TRUE(DmaOpsUnmap(handle, kBufA, 0x1000u).has_value());
    EXPECT_FALSE(Translates(0x05u, 0x00u, 0u, kBufA));
    EXPECT_FALSE(Translates(0x06u, 0x01u, 0u, kBufA));

    ASSERT_TRUE(DmaOpsDetach(handle).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(handle)}, 0u);
    EXPECT_EQ(u32{AliasOwnerSid(0u, 0x0500u)}, 0x0500u);
}

// Two functions behind one PCIe-to-PCI bridge share its alias id: the second
// attach is refused and leaves no domain behind.
void TestSiblingSharingAliasRefused()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u); // 05:01.0
    IommuSetDmaAliasForHostTest(0x0510u, 0x0500u); // 05:02.0
    auto a = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(DmaOpsMap(a.value(), kBufA, 0x1000u, true).has_value());
    const u32 before = SlotsInUse();

    auto b = DmaOpsAttach(0u, 0x05u, 0x02u, 0u, "test-b");
    EXPECT_FALSE(b.has_value());
    if (!b.has_value())
        EXPECT_TRUE(b.error() == core::ErrorCode::BadState);
    EXPECT_EQ(SlotsInUse(), before);
    EXPECT_FALSE(Translates(0x05u, 0x02u, 0u, kBufA)); // B never reaches A's buffer
    EXPECT_TRUE(Translates(0x05u, 0x00u, 0u, kBufA));  // A's alias untouched
}

// The function really at 05:00.0 attaches after a sibling claimed 05:00.0 as
// its alias: refused (pre-fix it would have been handed the same domain).
void TestOwnIdEqualsLiveAliasRefused()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u);
    auto a = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(DmaOpsMap(a.value(), kBufA, 0x1000u, true).has_value());

    auto x = DmaOpsAttach(0u, 0x05u, 0x00u, 0u, "test-x");
    EXPECT_FALSE(x.has_value());
    if (!x.has_value())
        EXPECT_TRUE(x.error() == core::ErrorCode::BadState);
    EXPECT_TRUE(Translates(0x05u, 0x00u, 0u, kBufA)); // still A's alias domain
    EXPECT_EQ(SlotsInUse(), 2u);
}

// Reverse order: 05:00.0 attaches first with its own domain, then the sibling
// whose alias is 05:00.0 must be refused instead of sharing that domain.
void TestAliasEqualsLiveOwnIdRefused()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u);
    auto x = DmaOpsAttach(0u, 0x05u, 0x00u, 0u, "test-x");
    ASSERT_TRUE(x.has_value());
    ASSERT_TRUE(DmaOpsMap(x.value(), kBufOther, 0x1000u, true).has_value());

    auto a = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a.has_value());
    if (!a.has_value())
        EXPECT_TRUE(a.error() == core::ErrorCode::BadState);
    EXPECT_EQ(SlotsInUse(), 1u); // A's own domain was released fail-closed
    EXPECT_TRUE(Translates(0x05u, 0x00u, 0u, kBufOther));
    EXPECT_FALSE(Translates(0x05u, 0x01u, 0u, kBufOther));
}

// An id the legacy-identity walk gave identity (an unconverted function's
// alias) is never claimed by a converted attach, as alias or as own id.
void TestLegacyAliasRefused()
{
    ASSERT_TRUE(SetUp());
    EXPECT_TRUE(RecordLegacyAlias(0x0700u));
    EXPECT_FALSE(RecordLegacyAlias(0x0700u)); // recorded once
    IommuSetDmaAliasForHostTest(0x0708u, 0x0700u);
    auto a = DmaOpsAttach(0u, 0x07u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a.has_value());
    auto x = DmaOpsAttach(0u, 0x07u, 0x00u, 0u, "test-x");
    EXPECT_FALSE(x.has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
    // Another segment's 07:00.0 is a different requester.
    auto other_seg = DmaOpsAttach(1u, 0x07u, 0x00u, 0u, "test-y");
    EXPECT_TRUE(other_seg.has_value());
}

// The alias half of a map fails (its domain is gone): the primary half is
// rolled back, so the frame is reachable through neither id.
void TestAliasMapFailureRollsBack()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto h = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(h.has_value());
    const u16 alias_domain = IommuDmaAliasDomainForHostTest(h.value());
    ASSERT_TRUE(alias_domain != 0u);
    ASSERT_TRUE(IommuDestroyDeviceDomain(alias_domain, IommuDetachMode::FailClosed).has_value());

    EXPECT_FALSE(DmaOpsMap(h.value(), kBufA, 0x1000u, true).has_value());
    EXPECT_FALSE(Translates(0x06u, 0x01u, 0u, kBufA));
    EXPECT_FALSE(Translates(0x05u, 0x00u, 0u, kBufA));
}

pci::DmaAliasBridge HostBridge(u8 bus, u8 dev, u8 sec, u8 sub, pci::DmaAliasBridgeKind kind)
{
    pci::DmaAliasBridge b{};
    b.bdf = pci::DmaAliasEncodeBdf(bus, dev, 0u);
    b.secondary_bus = sec;
    b.subordinate_bus = sub;
    b.class_code = pci::kDmaAliasClassBridge;
    b.subclass = pci::kDmaAliasSubclassPciToPci;
    b.kind = kind;
    return b;
}

// Reviewer PoC topology through the real resolver: hostile H at 01:00.0 under
// root port 00:1c.0 claims bus 2, which root port 00:1d.0 really owns, and an
// NVMe at 02:00.0 attaches. Pre-fix: the attach succeeded with a mirrored
// domain at H's id 01:00.0, so H could DMA into every NVMe buffer. Post-fix:
// refused (Corrupt), no domain anywhere, nothing reachable from H's id.
void TestHostileBridgeClaimRefused()
{
    ASSERT_TRUE(SetUp());
    const pci::DmaAliasBridge topo[] = {
        HostBridge(0x00u, 0x1Cu, 0x01u, 0x01u, pci::DmaAliasBridgeKind::PcieForwarding),
        HostBridge(0x01u, 0x00u, 0x02u, 0x02u, pci::DmaAliasBridgeKind::OwnId), // H
        HostBridge(0x00u, 0x1Du, 0x02u, 0x02u, pci::DmaAliasBridgeKind::PcieForwarding),
    };
    IommuSetDmaAliasBridgesForHostTest(topo, 3u);

    auto nvme = DmaOpsAttach(0u, 0x02u, 0x00u, 0u, "test-nvme");
    EXPECT_FALSE(nvme.has_value());
    if (!nvme.has_value())
        EXPECT_TRUE(nvme.error() == core::ErrorCode::Corrupt);
    EXPECT_EQ(SlotsInUse(), 0u);
    if (nvme.has_value())
    {
        // Pre-fix path: show the leak the refusal closes.
        ASSERT_TRUE(DmaOpsMap(nvme.value(), kBufA, 0x1000u, true).has_value());
        EXPECT_FALSE(Translates(0x01u, 0x00u, 0u, kBufA)); // H reaches the NVMe buffer
    }
    // The refused attach reserved nothing: H itself and an unrelated function
    // still attach with their own ids.
    auto other = DmaOpsAttach(0u, 0x01u, 0x00u, 0u, "test-h");
    EXPECT_TRUE(other.has_value());
}

// The same resolver over a well-formed topology still yields the alias.
void TestRealResolverAliasStillAttaches()
{
    ASSERT_TRUE(SetUp());
    const pci::DmaAliasBridge topo[] = {
        HostBridge(0x00u, 0x1Eu, 0x05u, 0x05u, pci::DmaAliasBridgeKind::PcieToPci),
    };
    IommuSetDmaAliasBridgesForHostTest(topo, 1u);
    auto h = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(h.has_value());
    EXPECT_EQ(SlotsInUse(), 2u);
    ASSERT_TRUE(DmaOpsMap(h.value(), kBufA, 0x1000u, true).has_value());
    EXPECT_TRUE(Translates(0x05u, 0x00u, 0u, kBufA));
}

// A rescan in flight: the alias is unknown, so the attach is refused (Busy)
// instead of attaching the own id and leaving the alias id unclaimed.
void TestTopologyBusyRefused()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasTopologyBusyForHostTest(true);
    auto a = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a.has_value());
    if (!a.has_value())
        EXPECT_TRUE(a.error() == core::ErrorCode::Busy);
    EXPECT_EQ(SlotsInUse(), 0u);
    IommuSetDmaAliasTopologyBusyForHostTest(false);
    auto b = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    EXPECT_TRUE(b.has_value()); // nothing was left reserved
}

// A detach whose alias domain is already gone (NotFound) still releases the
// claim; handle 0 never resolves to an alias domain; the function re-attaches.
// Pre-fix the claim stayed with handle 0 for ever and re-attach was Busy.
void TestDetachRetryReleasesClaim()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto h = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(h.has_value());
    const u16 alias_domain = IommuDmaAliasDomainForHostTest(h.value());
    ASSERT_TRUE(alias_domain != 0u);
    ASSERT_TRUE(IommuDestroyDeviceDomain(alias_domain, IommuDetachMode::FailClosed).has_value());

    EXPECT_TRUE(DmaOpsDetach(h.value()).has_value());
    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(0u)}, 0u);
    EXPECT_EQ(SlotsInUse(), 0u);
    auto again = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_TRUE(again.has_value());
    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(0u)}, 0u);
}

// A function behind a bridge faults with its alias id; the fault is still
// found under the function's own id (the AHCI DMA fault probe looks it up
// that way). Pre-fix IommuLastFaultFor matched the faulting id only.
void TestAliasFaultFoundUnderOwner()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto h = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(h.has_value());
    IommuFaultInfo info{};
    EXPECT_FALSE(IommuLastFaultFor(0x0608u, &info));

    IommuFaultRecord(IommuVendor::Intel, 0u, 0x0500u, kBufOther, 6u, true);
    (void)IommuFaultPoll();
    EXPECT_TRUE(IommuLastFaultFor(0x0608u, &info));
    EXPECT_EQ(info.addr, kBufOther);
    EXPECT_EQ(u32{info.sid}, 0x0500u); // the record keeps the id that faulted
    // An unrelated function does not see it.
    EXPECT_FALSE(IommuLastFaultFor(0x0700u, &info));
}

// An id that already has a domain created outside DmaOpsAttach (no DMA-id
// claim, e.g. a direct IommuCreateDeviceDomain) is never taken as a
// sibling's alias: sharing it would hand the sibling that domain's buffers
// or let the alias create replace its context entry.
void TestAliasIdWithUnclaimedDomainRefused()
{
    ASSERT_TRUE(SetUp());
    u16 direct = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 0x05u, 0x00u, 0u, &direct).has_value());
    ASSERT_TRUE(IommuMapDeviceRange(direct, kBufOther, kBufOther, 0x1000u, kIommuPermReadWrite).has_value());
    EXPECT_EQ(SlotsInUse(), 1u);

    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u); // 05:01.0 -> alias 05:00.0
    auto a = DmaOpsAttach(0u, 0x05u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a.has_value());
    if (!a.has_value())
        EXPECT_TRUE(a.error() == core::ErrorCode::BadState);
    EXPECT_EQ(SlotsInUse(), 1u);                          // only the direct domain
    EXPECT_TRUE(Translates(0x05u, 0x00u, 0u, kBufOther)); // its mapping untouched
    EXPECT_FALSE(Translates(0x05u, 0x01u, 0u, kBufOther));
    ASSERT_TRUE(IommuDestroyDeviceDomain(direct, IommuDetachMode::FailClosed).has_value());
}

// FL-l18-alias-stale-handle + FL-l18-alias-retry-handle-ambiguous. A detach
// destroys the own domain but the alias destroy fails: the claim stays pending
// with a live alias domain and holds `stale` in `retry_handle`. When the 16-bit
// domain-id cursor wraps onto `stale`, AllocUnifiedDomainIdLocked must keep
// `stale` out of rotation until A's pending claim is retired, so the next
// attach gets a distinct id, is never mirrored into the leftover alias domain,
// and A's retry stays unambiguous even while B is live.
void TestStaleHandleAfterPartialDetach()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto a = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    const u16 stale = a.value();
    const u16 alias_domain = IommuDmaAliasDomainForHostTest(stale);
    ASSERT_TRUE(alias_domain != 0u);

    // Partial detach: the alias destroy fails, the own domain goes.
    IommuFailDomainDestroyForHostTest(alias_domain);
    auto d = DmaOpsDetach(stale);
    EXPECT_FALSE(d.has_value());
    if (!d.has_value())
        EXPECT_TRUE(d.error() == core::ErrorCode::IoError);
    EXPECT_EQ(SlotsInUse(), 1u); // only the alias domain is left
    IommuDomainInfo info{};
    EXPECT_FALSE(IommuGetDeviceDomainInfo(stale, &info));
    EXPECT_TRUE(IommuGetDeviceDomainInfo(alias_domain, &info));
    // The destroyed handle no longer resolves to the alias domain.
    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(stale)}, 0u);

    // Cursor wraps onto the pending retry_handle: 07:00.0 (no alias) MUST skip
    // `stale` (and live `alias_domain`) and receive a distinct id.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto b = DmaOpsAttach(0u, 0x07u, 0x00u, 0u, "test-b");
    ASSERT_TRUE(b.has_value());
    EXPECT_TRUE(b.value() != stale);
    EXPECT_TRUE(b.value() != alias_domain);
    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(b.value())}, 0u);
    ASSERT_TRUE(DmaOpsMap(b.value(), kBufOther, 0x1000u, true).has_value());
    EXPECT_TRUE(Translates(0x07u, 0x00u, 0u, kBufOther));
    EXPECT_FALSE(Translates(0x05u, 0x00u, 0u, kBufOther)); // not mirrored into A's alias domain
    ASSERT_TRUE(DmaOpsUnmap(b.value(), kBufOther, 0x1000u).has_value());

    // B's detach releases B's claim and leaves A's pending claim alone.
    EXPECT_TRUE(DmaOpsDetach(b.value()).has_value());
    EXPECT_FALSE(IommuGetDeviceDomainInfo(b.value(), &info)); // B's domain is gone
    EXPECT_TRUE(IommuGetDeviceDomainInfo(alias_domain, &info));
    EXPECT_EQ(SlotsInUse(), 1u);
    auto a_again = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a_again.has_value()); // A's ids are still reserved
    if (!a_again.has_value())
        EXPECT_TRUE(a_again.error() == core::ErrorCode::Busy);
    auto b_again = DmaOpsAttach(0u, 0x07u, 0x00u, 0u, "test-b");
    EXPECT_TRUE(b_again.has_value()); // B's claim was released
    if (b_again.has_value())
        EXPECT_TRUE(DmaOpsDetach(b_again.value()).has_value());

    // A's retry with the handle it still holds finishes the teardown.
    IommuFailDomainDestroyForHostTest(0u);
    EXPECT_TRUE(DmaOpsDetach(stale).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
    // Once A's pending claim is retired, `stale` is eligible for reuse again.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto a_final = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_TRUE(a_final.has_value());
    if (a_final.has_value())
        EXPECT_EQ(u32{a_final.value()}, u32{stale});
}

// FL-l18-alias-retry-handle-ambiguous: neither a direct IommuCreateDeviceDomain
// nor another DmaOpsAttach can reuse a pending claim's retry_handle while that
// claim is still awaiting retry. A's retry while both peers are live retires A
// unambiguously without disturbing either peer, and only after A retires can
// the handle be handed out again.
void TestStaleHandleRetryWhileIdReused()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto a = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    const u16 stale = a.value();
    const u16 alias_domain = IommuDmaAliasDomainForHostTest(stale);
    ASSERT_TRUE(alias_domain != 0u);
    IommuFailDomainDestroyForHostTest(alias_domain);
    EXPECT_FALSE(DmaOpsDetach(stale).has_value());

    // A retry that fails again keeps the claim pending and findable.
    EXPECT_FALSE(DmaOpsDetach(stale).has_value());
    EXPECT_EQ(SlotsInUse(), 1u);

    // Direct IommuCreateDeviceDomain must also skip the pending retry_handle.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    u16 direct = 0u;
    ASSERT_TRUE(IommuCreateDeviceDomain(0u, 0x07u, 0x00u, 0u, &direct).has_value());
    EXPECT_TRUE(direct != stale);
    EXPECT_TRUE(direct != alias_domain);

    // Another DmaOpsAttach must likewise skip the pending retry_handle.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto peer = DmaOpsAttach(0u, 0x08u, 0x00u, 0u, "test-peer");
    ASSERT_TRUE(peer.has_value());
    EXPECT_TRUE(peer.value() != stale);
    EXPECT_TRUE(peer.value() != alias_domain);
    EXPECT_TRUE(peer.value() != direct);

    // A's retry succeeds while both `direct` and `peer` are live and leaves
    // both untouched (pre-fix, if `peer` had been handed `stale`, A's retry
    // tore down `peer` instead of retiring A's pending claim).
    IommuFailDomainDestroyForHostTest(0u);
    EXPECT_TRUE(DmaOpsDetach(stale).has_value());
    IommuDomainInfo info{};
    EXPECT_TRUE(IommuGetDeviceDomainInfo(direct, &info));        // untouched
    EXPECT_TRUE(IommuGetDeviceDomainInfo(peer.value(), &info));  // untouched
    EXPECT_FALSE(IommuGetDeviceDomainInfo(alias_domain, &info)); // A's alias domain is gone
    EXPECT_EQ(SlotsInUse(), 2u);
    ASSERT_TRUE(DmaOpsDetach(peer.value()).has_value());
    ASSERT_TRUE(IommuDestroyDeviceDomain(direct, IommuDetachMode::FailClosed).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);

    // Now that A's pending claim has retired, `stale` can be issued again.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto a_final = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_TRUE(a_final.has_value());
    if (a_final.has_value())
        EXPECT_EQ(u32{a_final.value()}, u32{stale});
}

// FL-l18-alias-stale-handle + FL-l18-alias-retry-handle-ambiguous, flush-failure
// path. The own destroy detaches the backend domain and then fails its flush:
// the call returns an error and the unified slot is released, while the claim
// stays pending with `stale` in `retry_handle`. AllocUnifiedDomainIdLocked
// keeps `stale` reserved until A's retry retires the claim.
void TestStaleHandleAfterOwnFlushFailure()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto a = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    const u16 stale = a.value();
    ASSERT_TRUE(IommuDmaAliasDomainForHostTest(stale) != 0u);

    IommuFailDomainDestroyFlushForHostTest(stale);
    auto d = DmaOpsDetach(stale);
    EXPECT_FALSE(d.has_value()); // the failed flush is reported
    if (!d.has_value())
        EXPECT_TRUE(d.error() == core::ErrorCode::Timeout);
    EXPECT_EQ(SlotsInUse(), 0u); // both unified slots released
    IommuFailDomainDestroyFlushForHostTest(0u);
    auto a_busy = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a_busy.has_value()); // ids stay reserved after the failed flush
    if (!a_busy.has_value())
        EXPECT_TRUE(a_busy.error() == core::ErrorCode::Busy);

    // Cursor wraps onto the pending retry_handle: 07:00.0 MUST skip `stale`.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto b = DmaOpsAttach(0u, 0x07u, 0x00u, 0u, "test-b");
    ASSERT_TRUE(b.has_value());
    EXPECT_TRUE(b.value() != stale);
    ASSERT_TRUE(DmaOpsMap(b.value(), kBufOther, 0x1000u, true).has_value());
    EXPECT_TRUE(Translates(0x07u, 0x00u, 0u, kBufOther));
    ASSERT_TRUE(DmaOpsUnmap(b.value(), kBufOther, 0x1000u).has_value());

    // B's detach releases B's claim, not A's pending one.
    EXPECT_TRUE(DmaOpsDetach(b.value()).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
    auto a_still = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_FALSE(a_still.has_value()); // A's claim is still pending
    if (!a_still.has_value())
        EXPECT_TRUE(a_still.error() == core::ErrorCode::Busy);
    auto b_again = DmaOpsAttach(0u, 0x07u, 0x00u, 0u, "test-b");
    EXPECT_TRUE(b_again.has_value()); // B's claim was released
    IommuDomainInfo info{};
    if (b_again.has_value())
    {
        EXPECT_TRUE(IommuGetDeviceDomainInfo(b_again.value(), &info)); // a live domain, not a dangling handle
        EXPECT_TRUE(DmaOpsDetach(b_again.value()).has_value());
    }

    // A's retry with the handle it still holds finds nothing left to destroy
    // and releases the claim; afterwards `stale` is allocatable again.
    EXPECT_TRUE(DmaOpsDetach(stale).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto a_final = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_TRUE(a_final.has_value());
    if (a_final.has_value())
        EXPECT_EQ(u32{a_final.value()}, u32{stale});
}

// Same path with both flushes failing (one hung invalidation queue fails
// both): both unified slots are released, `stale` stays reserved in
// `retry_handle` until retired, while `stale_alias` (zeroed on the claim) can
// be reused by an unrelated function without any cross-claim interference.
void TestStaleHandleAfterOwnAndAliasFlushFailure()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto a = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    const u16 stale = a.value();
    const u16 stale_alias = IommuDmaAliasDomainForHostTest(stale);
    ASSERT_TRUE(stale_alias != 0u);

    IommuFailDomainDestroyFlushForHostTest(stale);
    IommuFailDomainDestroyFlushForHostTest(stale_alias);
    auto d = DmaOpsDetach(stale);
    EXPECT_FALSE(d.has_value());
    if (!d.has_value())
        EXPECT_TRUE(d.error() == core::ErrorCode::Timeout);
    EXPECT_EQ(SlotsInUse(), 0u);
    IommuFailDomainDestroyFlushForHostTest(0u);
    // Neither released id resolves through the pending claim any more.
    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(stale)}, 0u);
    EXPECT_FALSE(Translates(0x06u, 0x01u, 0u, kBufA)); // fail-closed detach
    EXPECT_FALSE(Translates(0x05u, 0x00u, 0u, kBufA));

    // Cursor wraps onto `stale`: 07:00.0 skips pending `stale`.
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto b = DmaOpsAttach(0u, 0x07u, 0x00u, 0u, "test-b");
    ASSERT_TRUE(b.has_value());
    EXPECT_TRUE(b.value() != stale);
    // `stale_alias` was zeroed on A's claim and is safe to reuse by 08:00.0
    // (if B did not already take it).
    IommuSetNextUnifiedDomainIdForHostTest(stale_alias);
    auto c = DmaOpsAttach(0u, 0x08u, 0x00u, 0u, "test-c");
    ASSERT_TRUE(c.has_value());
    EXPECT_TRUE(c.value() != stale);
    EXPECT_TRUE(c.value() != b.value());

    EXPECT_EQ(u32{IommuDmaAliasDomainForHostTest(b.value())}, 0u);
    ASSERT_TRUE(DmaOpsMap(b.value(), kBufOther, 0x1000u, true).has_value());
    EXPECT_TRUE(Translates(0x07u, 0x00u, 0u, kBufOther));
    EXPECT_FALSE(Translates(0x08u, 0x00u, 0u, kBufOther)); // not mirrored into C's domain
    ASSERT_TRUE(DmaOpsUnmap(b.value(), kBufOther, 0x1000u).has_value());

    // B's detach leaves C's domain alone.
    EXPECT_TRUE(DmaOpsDetach(b.value()).has_value());
    IommuDomainInfo info{};
    EXPECT_TRUE(IommuGetDeviceDomainInfo(c.value(), &info));
    EXPECT_EQ(SlotsInUse(), 1u);

    // A's retry (no domain id left in its claim) leaves C's domain alone
    // too and releases A's ids.
    EXPECT_TRUE(DmaOpsDetach(stale).has_value());
    EXPECT_TRUE(IommuGetDeviceDomainInfo(c.value(), &info));
    ASSERT_TRUE(DmaOpsMap(c.value(), kBufOther, 0x1000u, true).has_value());
    EXPECT_TRUE(Translates(0x08u, 0x00u, 0u, kBufOther));
    ASSERT_TRUE(DmaOpsUnmap(c.value(), kBufOther, 0x1000u).has_value());
    EXPECT_TRUE(DmaOpsDetach(c.value()).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
    IommuSetNextUnifiedDomainIdForHostTest(stale);
    auto a_final = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    EXPECT_TRUE(a_final.has_value());
    if (a_final.has_value())
        EXPECT_EQ(u32{a_final.value()}, u32{stale});
}

// The alias destroy alone fails its flush: the alias slot is released while
// the own domain is destroyed cleanly. The claim stays pending with no
// domain id in it, and a retry never destroys the function that was handed
// the released alias-domain id. Pre-fix the retry destroyed that domain.
void TestAliasFlushFailureRetryLeavesReusedIdAlone()
{
    ASSERT_TRUE(SetUp());
    IommuSetDmaAliasForHostTest(0x0608u, 0x0500u);
    auto a = DmaOpsAttach(0u, 0x06u, 0x01u, 0u, "test-a");
    ASSERT_TRUE(a.has_value());
    const u16 stale = a.value();
    const u16 stale_alias = IommuDmaAliasDomainForHostTest(stale);
    ASSERT_TRUE(stale_alias != 0u);

    IommuFailDomainDestroyFlushForHostTest(stale_alias);
    auto d = DmaOpsDetach(stale);
    EXPECT_FALSE(d.has_value());
    if (!d.has_value())
        EXPECT_TRUE(d.error() == core::ErrorCode::Timeout);
    EXPECT_EQ(SlotsInUse(), 0u);
    IommuFailDomainDestroyFlushForHostTest(0u);

    IommuSetNextUnifiedDomainIdForHostTest(stale_alias);
    auto c = DmaOpsAttach(0u, 0x08u, 0x00u, 0u, "test-c");
    ASSERT_TRUE(c.has_value());
    ASSERT_TRUE(c.value() == stale_alias);

    EXPECT_TRUE(DmaOpsDetach(stale).has_value()); // A's retry
    IommuDomainInfo info{};
    EXPECT_TRUE(IommuGetDeviceDomainInfo(c.value(), &info)); // C's domain untouched
    EXPECT_EQ(SlotsInUse(), 1u);
    EXPECT_TRUE(DmaOpsDetach(c.value()).has_value());
    EXPECT_EQ(SlotsInUse(), 0u);
}

} // namespace

int main()
{
    TestAliasDomainMirrorsDriverBuffers();
    TestSiblingSharingAliasRefused();
    TestOwnIdEqualsLiveAliasRefused();
    TestAliasEqualsLiveOwnIdRefused();
    TestLegacyAliasRefused();
    TestAliasMapFailureRollsBack();
    TestHostileBridgeClaimRefused();
    TestRealResolverAliasStillAttaches();
    TestTopologyBusyRefused();
    TestDetachRetryReleasesClaim();
    TestAliasFaultFoundUnderOwner();
    TestAliasIdWithUnclaimedDomainRefused();
    TestStaleHandleAfterPartialDetach();
    TestStaleHandleRetryWhileIdReused();
    TestStaleHandleAfterOwnFlushFailure();
    TestStaleHandleAfterOwnAndAliasFlushFailure();
    TestAliasFlushFailureRetryLeavesReusedIdAlone();
    return ::duetos_host_test::finish_main("test_iommu_bridge_alias");
}
