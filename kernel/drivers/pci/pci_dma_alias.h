#pragma once

#include "util/types.h"

/*
 * DuetOS -- PCI DMA requester-id aliasing (pure, host-testable).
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
 * Used by pci.cpp (PciDmaAlias, over the cached device table), by the
 * DUETOS_HOST_TEST branch of iommu.cpp and by tests/host.
 *
 * GAP: no quirk table -- bridges that hide their PCIe capability (Linux
 * PCI_DEV_FLAG_PCIE_BRIDGE_ALIAS) and functions that DMA with a sibling
 * function's id (Ricoh/Marvell DMA-alias quirks) resolve to their own RID --
 * revisit when such hardware shows up in the test fleet.
 * GAP: IVRS alias entries (IVHD 0x42/0x43) are not consulted -- AMD aliases
 * come from PCI topology only -- revisit with an ivrs alias table query.
 *
 * Context: any (pure).
 */

namespace duetos::drivers::pci
{

inline constexpr u8 kDmaAliasPciCapIdPcie = 0x10u;
inline constexpr u8 kDmaAliasHeaderTypeBridge = 0x01u;
// Class code of a PCI-to-PCI bridge (base class 06h, subclass 04h). Only a
// function with this class is ever accepted as an alias parent.
inline constexpr u8 kDmaAliasClassBridge = 0x06u;
inline constexpr u8 kDmaAliasSubclassPciToPci = 0x04u;

// PCIe Capabilities register (cap + 0x02) Device/Port Type, bits 7:4.
inline constexpr u8 kPcieTypeRootPort = 0x4u;
inline constexpr u8 kPcieTypeUpstreamPort = 0x5u;
inline constexpr u8 kPcieTypeDownstreamPort = 0x6u;
inline constexpr u8 kPcieTypePcieToPciBridge = 0x7u;
inline constexpr u8 kPcieTypePciToPcieBridge = 0x8u;

// Walk bound: deeper than any real bridge chain. Every accepted hop moves to
// a strictly lower bus, so the walk ends anyway; the bound only caps work.
inline constexpr u32 kDmaAliasMaxDepth = 32u;

enum class DmaAliasBridgeKind : u8
{
    PcieForwarding, // root port / switch port: requester id unchanged
    PcieToPci,      // alias = (secondary bus, 00.0)
    OwnId,          // conventional PCI-to-PCI or PCI-to-PCIe: alias = bridge RID
};

/// One header-type-1 function of the segment. The table handed to
/// DmaAliasResolve must hold EVERY type-1 function (whatever its class), so
/// that a second function claiming a bus is seen.
struct DmaAliasBridge
{
    u16 bdf; // the function's own requester id
    u8 secondary_bus;
    u8 subordinate_bus;
    u8 class_code; // config 0x0B
    u8 subclass;   // config 0x0A
    DmaAliasBridgeKind kind;
};

/// Root buses of the segment, from firmware (ACPI host bridges,
/// acpi/pci_roots.h), never from config space: a forged claim of a root bus
/// looks exactly like a real bridge there. Bus 0 is a root bus whether it is
/// listed or not, so {nullptr, 0, true} describes a single-root machine.
struct DmaAliasRootBuses
{
    const u8* buses; // not owned, any order
    u32 count;
    bool complete; // false: a host bridge exists whose bus number is unknown
};

enum class DmaAliasStatus : u8
{
    Resolved,  // *alias_out is the id the IOMMU sees (may be the function's own)
    Untrusted, // the bus claims upstream of the function do not form one
               // well-nested tree: the caller must refuse the attach and grant
               // no alias identity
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

namespace dma_alias_detail
{

inline constexpr u32 kNoClaimant = 0xFFFFFFFFu;
inline constexpr u32 kSeveralClaimants = 0xFFFFFFFEu;

/// Index of the one table entry whose secondary bus is `bus`, kNoClaimant
/// when none, kSeveralClaimants when more than one. Secondary 0 is an
/// unconfigured bridge (it claims nothing); bus 0 is always a root bus.
inline u32 FindClaimant(u8 bus, const DmaAliasBridge* bridges, u32 count)
{
    u32 found = kNoClaimant;
    for (u32 i = 0u; i < count; ++i)
    {
        if (bridges[i].secondary_bus == 0u || bridges[i].secondary_bus != bus)
        {
            continue;
        }
        if (found != kNoClaimant)
        {
            return kSeveralClaimants;
        }
        found = i;
    }
    return found;
}

/// A host bridge decodes one contiguous bus range that starts at its root
/// bus, so the buses below a function reach at most to the next root bus. A
/// window that holds a root bus, or lies past one, belongs to another host
/// bridge.
inline bool WindowCrossesRootBus(u8 own_bus, u8 subordinate_bus, const DmaAliasRootBuses& roots)
{
    for (u32 i = 0u; roots.buses != nullptr && i < roots.count; ++i)
    {
        if (roots.buses[i] > own_bus && roots.buses[i] <= subordinate_bus)
        {
            return true;
        }
    }
    return false;
}

/// A claimant is trusted as a parent only when it is a PCI-to-PCI bridge by
/// class, its [secondary, subordinate] window lies above its own bus and
/// below the next root bus, and that window nests inside the window of the
/// one bridge that owns its own bus ((secondary, subordinate] of that
/// bridge).
inline bool ParentTrusted(const DmaAliasBridge& b, const DmaAliasBridge* bridges, u32 count,
                          const DmaAliasRootBuses& roots)
{
    if (b.class_code != kDmaAliasClassBridge || b.subclass != kDmaAliasSubclassPciToPci)
    {
        return false;
    }
    const u8 own_bus = static_cast<u8>(b.bdf >> 8u);
    if (b.secondary_bus <= own_bus || b.subordinate_bus < b.secondary_bus)
    {
        return false;
    }
    if (WindowCrossesRootBus(own_bus, b.subordinate_bus, roots))
    {
        return false;
    }
    const u32 up = FindClaimant(own_bus, bridges, count);
    if (up == kSeveralClaimants)
    {
        return false;
    }
    if (up != kNoClaimant)
    {
        const DmaAliasBridge& g = bridges[up];
        if (b.secondary_bus <= g.secondary_bus || b.subordinate_bus > g.subordinate_bus)
        {
            return false;
        }
    }
    return true;
}

} // namespace dma_alias_detail

/// Requester id the IOMMU sees for DMA issued by `bdf`, given every type-1
/// function in the segment and the segment's root buses. Resolved with
/// `*alias_out == bdf` when nothing upstream rewrites it.
///
/// Fail closed (Untrusted, `*alias_out = bdf`, which the caller must not
/// use): a bus upstream of `bdf` claimed by two type-1 functions, a claimant
/// that is not class 06h/04h, a claimant whose window is not above its own
/// bus, reaches another root bus or does not nest inside its parent's window,
/// or a walk deeper than kDmaAliasMaxDepth. Any of these lets a
/// device-controlled bus-number register name a requester id the IOMMU would
/// then map the victim's buffers at, so the attach must be refused instead.
/// With `roots.complete` false a rewritten id is refused too: the bridge that
/// rewrites it may sit on another root bus than the function.
inline DmaAliasStatus DmaAliasResolve(u16 bdf, const DmaAliasBridge* bridges, u32 count, const DmaAliasRootBuses& roots,
                                      u16* alias_out)
{
    using namespace dma_alias_detail;
    if (alias_out == nullptr)
    {
        return DmaAliasStatus::Untrusted;
    }
    *alias_out = bdf;
    if (bridges == nullptr)
    {
        count = 0u;
    }
    u16 alias = bdf;
    u8 bus = static_cast<u8>(bdf >> 8u);
    for (u32 depth = 0u; depth < kDmaAliasMaxDepth; ++depth)
    {
        const u32 idx = FindClaimant(bus, bridges, count);
        if (idx == kNoClaimant)
        {
            // Reached a root bus.
            if (alias != bdf && !roots.complete)
            {
                return DmaAliasStatus::Untrusted;
            }
            *alias_out = alias;
            return DmaAliasStatus::Resolved;
        }
        if (idx == kSeveralClaimants || !ParentTrusted(bridges[idx], bridges, count, roots))
        {
            return DmaAliasStatus::Untrusted;
        }
        const DmaAliasBridge& parent = bridges[idx];
        switch (parent.kind)
        {
        case DmaAliasBridgeKind::PcieToPci:
            alias = static_cast<u16>(static_cast<u16>(parent.secondary_bus) << 8u);
            break;
        case DmaAliasBridgeKind::OwnId:
            alias = parent.bdf;
            break;
        case DmaAliasBridgeKind::PcieForwarding:
            break;
        }
        bus = static_cast<u8>(parent.bdf >> 8u); // strictly below `bus` (ParentTrusted)
    }
    return DmaAliasStatus::Untrusted;
}

} // namespace duetos::drivers::pci
