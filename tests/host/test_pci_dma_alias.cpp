// Hosted test for the pure DMA requester-id alias resolver
// (kernel/drivers/pci/pci_dma_alias.h, lane L18 drivers-misc:iommu-bridge-alias).
// A PCIe-to-PCI bridge aliases the functions on its conventional bus to
// (secondary, 00.0); a conventional PCI-to-PCI bridge substitutes its own id;
// root / switch ports forward the id unchanged; the topmost substitution wins.
// A bus claimed by two type-1 functions, a claimant that is not a PCI-to-PCI
// bridge by class, or a claimant whose bus window does not nest inside its
// parent's is refused (Untrusted) instead of resolved.

#include "host_test_helper.h"

#include "drivers/pci/pci_dma_alias.h"

using duetos::u16;
using duetos::u32;
using duetos::u8;
using namespace duetos::drivers::pci;

namespace
{

DmaAliasBridge Bridge(u8 bus, u8 dev, u8 sec, u8 sub, DmaAliasBridgeKind kind)
{
    DmaAliasBridge b{};
    b.bdf = DmaAliasEncodeBdf(bus, dev, 0u);
    b.secondary_bus = sec;
    b.subordinate_bus = sub;
    b.class_code = kDmaAliasClassBridge;
    b.subclass = kDmaAliasSubclassPciToPci;
    b.kind = kind;
    return b;
}

// Resolved alias, or kUntrusted when the resolver refuses the topology.
constexpr u32 kUntrusted = 0xFFFF0000u;

u32 ResolveWith(u16 bdf, const DmaAliasBridge* br, u32 n, const DmaAliasRootBuses& roots)
{
    u16 alias = 0xFFFFu;
    if (DmaAliasResolve(bdf, br, n, roots, &alias) != DmaAliasStatus::Resolved)
    {
        EXPECT_EQ(u32{alias}, u32{bdf}); // refused: the out value is the own id, never a guess
        return kUntrusted;
    }
    return alias;
}

constexpr DmaAliasRootBuses kSingleRoot{nullptr, 0u, true};

u32 Resolve(u16 bdf, const DmaAliasBridge* br, u32 n)
{
    return ResolveWith(bdf, br, n, kSingleRoot);
}

void TestClassify()
{
    EXPECT_TRUE(DmaAliasClassifyBridge(false, 0u) == DmaAliasBridgeKind::OwnId);
    EXPECT_TRUE(DmaAliasClassifyBridge(true, kPcieTypeRootPort) == DmaAliasBridgeKind::PcieForwarding);
    EXPECT_TRUE(DmaAliasClassifyBridge(true, kPcieTypeUpstreamPort) == DmaAliasBridgeKind::PcieForwarding);
    EXPECT_TRUE(DmaAliasClassifyBridge(true, kPcieTypeDownstreamPort) == DmaAliasBridgeKind::PcieForwarding);
    EXPECT_TRUE(DmaAliasClassifyBridge(true, kPcieTypePcieToPciBridge) == DmaAliasBridgeKind::PcieToPci);
    EXPECT_TRUE(DmaAliasClassifyBridge(true, kPcieTypePciToPcieBridge) == DmaAliasBridgeKind::OwnId);
    EXPECT_EQ(u32{DmaAliasEncodeBdf(0x05u, 0x01u, 0x2u)}, 0x050Au);
}

void TestPcieEndpointHasNoAlias()
{
    // 00:1c.0 root port -> bus 1 endpoint.
    const DmaAliasBridge br[] = {Bridge(0x00u, 0x1Cu, 0x01u, 0x01u, DmaAliasBridgeKind::PcieForwarding)};
    const u16 ep = DmaAliasEncodeBdf(0x01u, 0x00u, 0u);
    EXPECT_EQ(Resolve(ep, br, 1u), u32{ep});
    EXPECT_EQ(Resolve(ep, nullptr, 0u), u32{ep});
    EXPECT_TRUE(DmaAliasResolve(ep, br, 1u, kSingleRoot, nullptr) == DmaAliasStatus::Untrusted);
}

void TestBehindPcieToPciBridge()
{
    // 00:1e.0 PCIe-to-PCI bridge, secondary 0x05; device 05:01.0 -> 05:00.0.
    const DmaAliasBridge br[] = {Bridge(0x00u, 0x1Eu, 0x05u, 0x05u, DmaAliasBridgeKind::PcieToPci)};
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), br, 1u), 0x0500u);
    // The function at 05:00.0 itself resolves to its own id (== the alias).
    EXPECT_EQ(Resolve(0x0500u, br, 1u), 0x0500u);
}

void TestConventionalUnderPcieToPci()
{
    // root port 00:1c.0 (sec 1) -> PCIe-to-PCI 01:00.0 (sec 2)
    //   -> conventional PCI-to-PCI 02:03.0 (sec 3) -> device 03:04.0.
    const DmaAliasBridge br[] = {
        Bridge(0x00u, 0x1Cu, 0x01u, 0x03u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x01u, 0x00u, 0x02u, 0x03u, DmaAliasBridgeKind::PcieToPci),
        Bridge(0x02u, 0x03u, 0x03u, 0x03u, DmaAliasBridgeKind::OwnId),
    };
    // Topmost substitution: the PCIe-to-PCI bridge's (secondary 2, 00.0).
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x03u, 0x04u, 0u), br, 3u), 0x0200u);
}

void TestConventionalOnlyChain()
{
    // conventional 00:1e.0 (sec 4) -> conventional 04:02.0 (sec 5) -> 05:07.1.
    const DmaAliasBridge br[] = {
        Bridge(0x04u, 0x02u, 0x05u, 0x05u, DmaAliasBridgeKind::OwnId),
        Bridge(0x00u, 0x1Eu, 0x04u, 0x05u, DmaAliasBridgeKind::OwnId),
    };
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x05u, 0x07u, 1u), br, 2u), u32{DmaAliasEncodeBdf(0, 0x1Eu, 0)});
}

void TestWideHotplugWindowStillResolves()
{
    // A root port that reserves buses 1..0x10 for hot-plug; a PCIe-to-PCI
    // bridge at 01:00.0 owns bus 2. Nesting holds, so the alias resolves.
    const DmaAliasBridge br[] = {
        Bridge(0x00u, 0x1Cu, 0x01u, 0x10u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x01u, 0x00u, 0x02u, 0x02u, DmaAliasBridgeKind::PcieToPci),
    };
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x02u, 0x01u, 0u), br, 2u), 0x0200u);
}

void TestMalformedTopologyRefused()
{
    // Bridge claiming its own bus as secondary.
    const DmaAliasBridge self_loop[] = {Bridge(0x03u, 0x00u, 0x03u, 0x03u, DmaAliasBridgeKind::OwnId)};
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x03u, 0x01u, 0u), self_loop, 1u), kUntrusted);
    // A 2-cycle: each claims the other's bus.
    const DmaAliasBridge cycle[] = {
        Bridge(0x07u, 0x00u, 0x08u, 0x08u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x08u, 0x00u, 0x07u, 0x07u, DmaAliasBridgeKind::PcieForwarding),
    };
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x08u, 0x02u, 0u), cycle, 2u), kUntrusted);
    // Subordinate below secondary.
    const DmaAliasBridge inverted[] = {Bridge(0x00u, 0x1Cu, 0x05u, 0x04u, DmaAliasBridgeKind::PcieToPci)};
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), inverted, 1u), kUntrusted);
    // Unconfigured bridge (secondary 0) claims nothing and is never a parent.
    const DmaAliasBridge unconfigured[] = {Bridge(0x00u, 0x02u, 0x00u, 0x00u, DmaAliasBridgeKind::PcieToPci)};
    EXPECT_EQ(Resolve(0x0010u, unconfigured, 1u), 0x0010u);
}

// Reviewer case: root port P1 00:1c.0 (bus 1) holds hostile H at 01:00.0, a
// "conventional bridge" (type 1, class 06/04, no PCIe cap) whose bus-number
// register claims secondary 2; root port P2 00:1d.0 owns bus 2 with an NVMe
// at 02:00.0. Pre-fix the first claimant in table order won and the NVMe
// resolved to H's own id (0x0100). Refused in every table order.
void TestDuplicateClaimantRefused()
{
    const DmaAliasBridge p1 = Bridge(0x00u, 0x1Cu, 0x01u, 0x01u, DmaAliasBridgeKind::PcieForwarding);
    const DmaAliasBridge h = Bridge(0x01u, 0x00u, 0x02u, 0x02u, DmaAliasBridgeKind::OwnId);
    const DmaAliasBridge p2 = Bridge(0x00u, 0x1Du, 0x02u, 0x02u, DmaAliasBridgeKind::PcieForwarding);
    const u16 nvme = DmaAliasEncodeBdf(0x02u, 0x00u, 0u);
    const DmaAliasBridge dfs_order[] = {p1, h, p2};
    EXPECT_EQ(Resolve(nvme, dfs_order, 3u), kUntrusted);
    const DmaAliasBridge parent_first[] = {p2, p1, h};
    EXPECT_EQ(Resolve(nvme, parent_first, 3u), kUntrusted);
    // H inside a wide hot-plug window (so its own range check passes): the
    // second claim of bus 2 alone still refuses.
    const DmaAliasBridge wide_p1 = Bridge(0x00u, 0x1Cu, 0x01u, 0x10u, DmaAliasBridgeKind::PcieForwarding);
    const DmaAliasBridge in_window[] = {wide_p1, h, p2};
    EXPECT_EQ(Resolve(nvme, in_window, 3u), kUntrusted);
    // Without H the same NVMe resolves to its own id.
    const DmaAliasBridge clean[] = {p1, p2};
    EXPECT_EQ(Resolve(nvme, clean, 2u), u32{nvme});
}

// Reviewer legacy-walk case: legacy function at 04:00.0 behind conventional
// 00:1e.0 (bus 4) while H at 01:00.0 also claims bus 4. Refused (pre-fix H's
// id 0x0100 got the legacy identity mapping).
void TestDuplicateClaimantLegacyRefused()
{
    const DmaAliasBridge br[] = {
        Bridge(0x00u, 0x1Cu, 0x01u, 0x01u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x01u, 0x00u, 0x04u, 0x04u, DmaAliasBridgeKind::OwnId),
        Bridge(0x00u, 0x1Eu, 0x04u, 0x04u, DmaAliasBridgeKind::OwnId),
    };
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x04u, 0x00u, 0u), br, 3u), kUntrusted);
}

// Out-of-range claimants: the only claimant of the victim's bus, but its
// window does not nest inside the window of the bridge above it.
void TestOutOfRangeClaimantRefused()
{
    // H at 01:00.0 under P1 (window 1..1) claims bus 3.
    const DmaAliasBridge sec_outside[] = {
        Bridge(0x00u, 0x1Cu, 0x01u, 0x01u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x01u, 0x00u, 0x03u, 0x03u, DmaAliasBridgeKind::OwnId),
    };
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x03u, 0x00u, 0u), sec_outside, 2u), kUntrusted);
    // H's secondary is inside P1's window (1..4) but its subordinate is not.
    const DmaAliasBridge sub_outside[] = {
        Bridge(0x00u, 0x1Cu, 0x01u, 0x04u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x01u, 0x00u, 0x03u, 0x09u, DmaAliasBridgeKind::OwnId),
    };
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x03u, 0x00u, 0u), sub_outside, 2u), kUntrusted);
    // The only claimant of bus 1 sits on bus 2: its window is not above it.
    const DmaAliasBridge not_above[] = {Bridge(0x02u, 0x00u, 0x01u, 0x01u, DmaAliasBridgeKind::OwnId)};
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x01u, 0x05u, 0u), not_above, 1u), kUntrusted);
}

// Reviewer root-bus case: the victim sits on a second root bus 0x40 (no real
// parent at all); H at 01:00.0 claims 0x40. Pre-fix: alias 0x0100 in any
// table order.
void TestRootBusVictimRefused()
{
    const DmaAliasBridge br[] = {
        Bridge(0x00u, 0x1Cu, 0x01u, 0x01u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x01u, 0x00u, 0x40u, 0x40u, DmaAliasBridgeKind::OwnId),
    };
    const u16 victim = DmaAliasEncodeBdf(0x40u, 0x03u, 0u);
    EXPECT_EQ(Resolve(victim, br, 2u), kUntrusted);
    // Without H the root-bus victim keeps its own id.
    EXPECT_EQ(Resolve(victim, br, 1u), u32{victim});
}

// A type-1 function that is not class 06h/04h is never accepted as a parent.
void TestNonBridgeClassRefused()
{
    DmaAliasBridge odd = Bridge(0x00u, 0x05u, 0x06u, 0x06u, DmaAliasBridgeKind::OwnId);
    odd.class_code = 0x08u;
    odd.subclass = 0x80u;
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x06u, 0x00u, 0u), &odd, 1u), kUntrusted);
    odd.class_code = kDmaAliasClassBridge;
    odd.subclass = 0x07u; // CardBus class on a type-1 header
    EXPECT_EQ(Resolve(DmaAliasEncodeBdf(0x06u, 0x00u, 0u), &odd, 1u), kUntrusted);
}

// Resolve() with the root buses the firmware declares (ACPI host bridges).
u32 ResolveRooted(u16 bdf, const DmaAliasBridge* br, u32 n, const u8* roots, u32 root_count)
{
    return ResolveWith(bdf, br, n, DmaAliasRootBuses{roots, root_count, true});
}

// LG-14: two root buses, 0x00 and 0x40. H is a type-1 function that sits
// directly on root bus 0, so no bridge window above it bounds its claim; its
// bus-number register names the other root bus. It is the only claimant.
void TestForgedClaimOfRootBusRefused()
{
    const u8 roots[] = {0x00u, 0x40u};
    const u16 victim = DmaAliasEncodeBdf(0x40u, 0x03u, 0u);
    const DmaAliasBridgeKind kinds[] = {DmaAliasBridgeKind::OwnId, DmaAliasBridgeKind::PcieToPci,
                                        DmaAliasBridgeKind::PcieForwarding};
    for (const DmaAliasBridgeKind kind : kinds)
    {
        const DmaAliasBridge exact = Bridge(0x00u, 0x05u, 0x40u, 0x40u, kind);
        EXPECT_EQ(ResolveRooted(victim, &exact, 1u, roots, 2u), kUntrusted);
        const DmaAliasBridge wide = Bridge(0x00u, 0x05u, 0x40u, 0xFFu, kind);
        EXPECT_EQ(ResolveRooted(victim, &wide, 1u, roots, 2u), kUntrusted);
    }
    // The victim sits below a real root port of root bus 0x40: the forged
    // claim is met one hop further up.
    const DmaAliasBridge below[] = {
        Bridge(0x40u, 0x01u, 0x41u, 0x41u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x00u, 0x05u, 0x40u, 0x50u, DmaAliasBridgeKind::OwnId),
    };
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x41u, 0x00u, 0u), below, 2u, roots, 2u), kUntrusted);
    // A claim of a bus past the other root bus (nobody else claims 0x41)
    // crosses that root as well.
    const DmaAliasBridge past = Bridge(0x00u, 0x05u, 0x41u, 0x41u, DmaAliasBridgeKind::OwnId);
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x41u, 0x00u, 0u), &past, 1u, roots, 2u), kUntrusted);
    // H's own children, below a window that swallows the other root bus.
    const DmaAliasBridge swallow = Bridge(0x00u, 0x05u, 0x05u, 0x40u, DmaAliasBridgeKind::OwnId);
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), &swallow, 1u, roots, 2u), kUntrusted);
    // Three roots, forged claim from the middle one.
    const u8 three[] = {0x80u, 0x00u, 0x40u};
    const DmaAliasBridge middle = Bridge(0x40u, 0x05u, 0x80u, 0x80u, DmaAliasBridgeKind::OwnId);
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x80u, 0x03u, 0u), &middle, 1u, three, 3u), kUntrusted);
}

// Real bridges of either root bus resolve as they do with one root bus.
void TestRealBridgesOfTwoRootsResolve()
{
    const u8 roots[] = {0x00u, 0x40u};
    const DmaAliasBridge br[] = {
        Bridge(0x00u, 0x1Eu, 0x05u, 0x05u, DmaAliasBridgeKind::OwnId),
        Bridge(0x00u, 0x1Cu, 0x06u, 0x3Fu, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x40u, 0x02u, 0x41u, 0x42u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x41u, 0x00u, 0x42u, 0x42u, DmaAliasBridgeKind::PcieToPci),
    };
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), br, 4u, roots, 2u),
              u32{DmaAliasEncodeBdf(0x00u, 0x1Eu, 0u)});
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x06u, 0x00u, 0u), br, 4u, roots, 2u), 0x0600u);
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x42u, 0x03u, 0u), br, 4u, roots, 2u), 0x4200u);
    EXPECT_EQ(ResolveRooted(DmaAliasEncodeBdf(0x40u, 0x03u, 0u), br, 4u, roots, 2u), 0x4018u);
}

// Firmware declares a host bridge whose bus number could not be read: an own
// id stays provable, an id rewritten by a bridge does not.
void TestUnknownRootBusRefusesRewrittenIds()
{
    const u8 roots[] = {0x00u};
    const DmaAliasRootBuses partial{roots, 1u, false};
    const DmaAliasBridge conventional = Bridge(0x00u, 0x1Eu, 0x05u, 0x05u, DmaAliasBridgeKind::OwnId);
    EXPECT_EQ(ResolveWith(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), &conventional, 1u, partial), kUntrusted);
    const DmaAliasBridge to_pci = Bridge(0x00u, 0x1Eu, 0x05u, 0x05u, DmaAliasBridgeKind::PcieToPci);
    EXPECT_EQ(ResolveWith(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), &to_pci, 1u, partial), kUntrusted);
    const DmaAliasBridge port = Bridge(0x00u, 0x1Cu, 0x05u, 0x05u, DmaAliasBridgeKind::PcieForwarding);
    EXPECT_EQ(ResolveWith(DmaAliasEncodeBdf(0x05u, 0x00u, 0u), &port, 1u, partial), 0x0500u);
    EXPECT_EQ(ResolveWith(0x0010u, &conventional, 1u, partial), 0x0010u);
}

} // namespace

int main()
{
    TestClassify();
    TestPcieEndpointHasNoAlias();
    TestBehindPcieToPciBridge();
    TestConventionalUnderPcieToPci();
    TestConventionalOnlyChain();
    TestWideHotplugWindowStillResolves();
    TestMalformedTopologyRefused();
    TestDuplicateClaimantRefused();
    TestDuplicateClaimantLegacyRefused();
    TestOutOfRangeClaimantRefused();
    TestRootBusVictimRefused();
    TestNonBridgeClassRefused();
    TestForgedClaimOfRootBusRefused();
    TestRealBridgesOfTwoRootsResolve();
    TestUnknownRootBusRefusesRewrittenIds();
    return ::duetos_host_test::finish_main("test_pci_dma_alias");
}
