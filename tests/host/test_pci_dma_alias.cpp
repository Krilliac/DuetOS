// Hosted test for the pure DMA requester-id alias resolver
// (kernel/drivers/pci/pci_dma_alias.h, lane L18 drivers-misc:iommu-bridge-alias).
// A PCIe-to-PCI bridge aliases the functions on its conventional bus to
// (secondary, 00.0); a conventional PCI-to-PCI bridge substitutes its own id;
// root / switch ports forward the id unchanged; the topmost substitution wins.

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
    b.kind = kind;
    return b;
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
    EXPECT_EQ(u32{DmaAliasResolve(ep, br, 1u)}, u32{ep});
    EXPECT_EQ(u32{DmaAliasResolve(ep, nullptr, 0u)}, u32{ep});
}

void TestBehindPcieToPciBridge()
{
    // 00:1e.0 PCIe-to-PCI bridge, secondary 0x05; device 05:01.0 -> 05:00.0.
    const DmaAliasBridge br[] = {Bridge(0x00u, 0x1Eu, 0x05u, 0x05u, DmaAliasBridgeKind::PcieToPci)};
    EXPECT_EQ(u32{DmaAliasResolve(DmaAliasEncodeBdf(0x05u, 0x01u, 0u), br, 1u)}, 0x0500u);
    // The function at 05:00.0 itself resolves to its own id (== the alias).
    EXPECT_EQ(u32{DmaAliasResolve(0x0500u, br, 1u)}, 0x0500u);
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
    EXPECT_EQ(u32{DmaAliasResolve(DmaAliasEncodeBdf(0x03u, 0x04u, 0u), br, 3u)}, 0x0200u);
}

void TestConventionalOnlyChain()
{
    // conventional 00:1e.0 (sec 4) -> conventional 04:02.0 (sec 5) -> 05:07.1.
    const DmaAliasBridge br[] = {
        Bridge(0x04u, 0x02u, 0x05u, 0x05u, DmaAliasBridgeKind::OwnId),
        Bridge(0x00u, 0x1Eu, 0x04u, 0x05u, DmaAliasBridgeKind::OwnId),
    };
    EXPECT_EQ(u32{DmaAliasResolve(DmaAliasEncodeBdf(0x05u, 0x07u, 1u), br, 2u)}, u32{DmaAliasEncodeBdf(0, 0x1Eu, 0)});
}

void TestMalformedTopologyTerminates()
{
    // Bridge claiming its own bus as secondary, and a 2-cycle.
    const DmaAliasBridge self_loop[] = {Bridge(0x03u, 0x00u, 0x03u, 0x03u, DmaAliasBridgeKind::OwnId)};
    EXPECT_EQ(u32{DmaAliasResolve(DmaAliasEncodeBdf(0x03u, 0x01u, 0u), self_loop, 1u)}, 0x0300u);
    const DmaAliasBridge cycle[] = {
        Bridge(0x07u, 0x00u, 0x08u, 0x08u, DmaAliasBridgeKind::PcieForwarding),
        Bridge(0x08u, 0x00u, 0x07u, 0x07u, DmaAliasBridgeKind::PcieForwarding),
    };
    const u16 dev = DmaAliasEncodeBdf(0x08u, 0x02u, 0u);
    EXPECT_EQ(u32{DmaAliasResolve(dev, cycle, 2u)}, u32{dev}); // bounded, forwarding keeps the id
    // Unconfigured bridge (secondary 0) is never a parent.
    const DmaAliasBridge unconfigured[] = {Bridge(0x00u, 0x02u, 0x00u, 0x00u, DmaAliasBridgeKind::PcieToPci)};
    EXPECT_EQ(u32{DmaAliasResolve(0x0010u, unconfigured, 1u)}, 0x0010u);
}

} // namespace

int main()
{
    TestClassify();
    TestPcieEndpointHasNoAlias();
    TestBehindPcieToPciBridge();
    TestConventionalUnderPcieToPci();
    TestConventionalOnlyChain();
    TestMalformedTopologyTerminates();
    return ::duetos_host_test::finish_main("test_pci_dma_alias");
}
