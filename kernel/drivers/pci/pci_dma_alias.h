#pragma once

#include "util/types.h"

/*
 * DuetOS — PCI DMA requester-id aliasing (pure, host-testable).
 *
 * The IOMMU sees the requester id (RID) that reaches the root complex, not
 * necessarily the id of the function that issued the DMA:
 *   - a PCIe-to-PCI/PCI-X bridge (PCIe Device/Port Type 7) takes ownership
 *     of conventional-PCI transactions as (secondary bus, 00.0);
 *   - a conventional PCI-to-PCI bridge (no PCIe capability) and a
 *     PCI/PCI-X-to-PCIe bridge (type 8) forward with their own RID;
 *   - root ports and switch ports forward the requester's id unchanged.
 * The topmost substitution is the one the IOMMU sees (Linux
 * pci_for_each_dma_alias). The function's own RID stays valid too (PCI-X
 * secondaries keep it), so the IOMMU layer translates both.
 *
 * Used by pci.cpp (over the cached device table), the IOMMU legacy-identity
 * walk (over a direct config scan) and tests/host.
 *
 * GAP: no quirk table — bridges that hide their PCIe capability (Linux
 * PCI_DEV_FLAG_PCIE_BRIDGE_ALIAS) and functions that DMA with a sibling
 * function's id (Ricoh/Marvell DMA-alias quirks) resolve to their own RID —
 * revisit when such hardware shows up in the test fleet.
 * GAP: IVRS alias entries (IVHD 0x42/0x43) are not consulted — AMD aliases
 * come from PCI topology only — revisit with an ivrs alias table query.
 *
 * Context: any (pure).
 */

namespace duetos::drivers::pci
{

inline constexpr u8 kDmaAliasPciCapIdPcie = 0x10u;
inline constexpr u8 kDmaAliasHeaderTypeBridge = 0x01u;

// PCIe Capabilities register (cap + 0x02) Device/Port Type, bits 7:4.
inline constexpr u8 kPcieTypeRootPort = 0x4u;
inline constexpr u8 kPcieTypeUpstreamPort = 0x5u;
inline constexpr u8 kPcieTypeDownstreamPort = 0x6u;
inline constexpr u8 kPcieTypePcieToPciBridge = 0x7u;
inline constexpr u8 kPcieTypePciToPcieBridge = 0x8u;

// Walk bound: deeper than any real bridge chain; stops a cyclic or
// misprogrammed bus-number set from looping.
inline constexpr u32 kDmaAliasMaxDepth = 32u;

enum class DmaAliasBridgeKind : u8
{
    PcieForwarding, // root port / switch port: requester id unchanged
    PcieToPci,      // alias = (secondary bus, 00.0)
    OwnId,          // conventional PCI-to-PCI or PCI-to-PCIe: alias = bridge RID
};

struct DmaAliasBridge
{
    u16 bdf; // the bridge's own requester id
    u8 secondary_bus;
    u8 subordinate_bus;
    DmaAliasBridgeKind kind;
};

inline constexpr u16 DmaAliasEncodeBdf(u8 bus, u8 dev, u8 func)
{
    return static_cast<u16>((static_cast<u16>(bus) << 8u) | static_cast<u16>((dev & 0x1Fu) << 3u) |
                            static_cast<u16>(func & 0x7u));
}

inline constexpr DmaAliasBridgeKind DmaAliasClassifyBridge(bool has_pcie_cap, u8 pcie_port_type)
{
    if (!has_pcie_cap)
    {
        return DmaAliasBridgeKind::OwnId;
    }
    switch (pcie_port_type)
    {
    case kPcieTypePcieToPciBridge:
        return DmaAliasBridgeKind::PcieToPci;
    case kPcieTypePciToPcieBridge:
        return DmaAliasBridgeKind::OwnId;
    default:
        return DmaAliasBridgeKind::PcieForwarding;
    }
}

/// Requester id the IOMMU sees for DMA issued by `bdf`, given every type-1
/// bridge in the segment. Returns `bdf` itself when nothing upstream
/// rewrites it. Bounded by kDmaAliasMaxDepth hops.
inline u16 DmaAliasResolve(u16 bdf, const DmaAliasBridge* bridges, u32 count)
{
    u16 alias = bdf;
    u8 bus = static_cast<u8>(bdf >> 8u);
    for (u32 depth = 0u; depth < kDmaAliasMaxDepth && bridges != nullptr; ++depth)
    {
        const DmaAliasBridge* parent = nullptr;
        for (u32 i = 0u; i < count; ++i)
        {
            // Secondary 0 is an unconfigured bridge; bus 0 is always a root bus.
            if (bridges[i].secondary_bus != 0u && bridges[i].secondary_bus == bus)
            {
                parent = &bridges[i];
                break;
            }
        }
        if (parent == nullptr)
        {
            break; // reached a root bus
        }
        switch (parent->kind)
        {
        case DmaAliasBridgeKind::PcieToPci:
            alias = static_cast<u16>(static_cast<u16>(parent->secondary_bus) << 8u);
            break;
        case DmaAliasBridgeKind::OwnId:
            alias = parent->bdf;
            break;
        case DmaAliasBridgeKind::PcieForwarding:
            break;
        }
        const u8 parent_bus = static_cast<u8>(parent->bdf >> 8u);
        if (parent_bus == bus)
        {
            break; // bridge claims its own bus as secondary: malformed
        }
        bus = parent_bus;
    }
    return alias;
}

} // namespace duetos::drivers::pci
