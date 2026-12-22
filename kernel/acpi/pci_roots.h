#pragma once

#include "util/types.h"

/*
 * DuetOS -- PCI root buses from the ACPI namespace.
 *
 * Every PCI host bridge is an ACPI device with _HID or _CID PNP0A03 (PCI) or
 * PNP0A08 (PCIe). This file reads the bus number each one starts at, for
 * segment group 0. The IOMMU alias resolver needs it: a type-1 function that
 * claims another host bridge's root bus as its secondary bus cannot be told
 * from a real bridge by config space alone (drivers/pci/pci_dma_alias.h).
 *
 * Bus number: _BBN when it is present, readable and not 0; else the first bus
 * range in _CRS (firmware that leaves _BBN at 0 on every root still describes
 * the ranges there); else 0. _BBN goes first: it is one integer, while _CRS is
 * often a method that patches a template and needs far more of the interpreter.
 *
 * GAP: the namespace table holds kMaxAmlNsEntries objects, and the walker skips
 * the bodies of If / Else / While and stops a TermList at an opcode it does not
 * know. A host bridge in a part that was not indexed is missing here (a full
 * table is logged). So is one whose _HID / _CID method the interpreter cannot
 * run: it is not known to be a host bridge -- revisit when the walk can evaluate
 * conditions.
 *
 * Context: process context, after AmlNamespaceBuild (evaluates AML).
 */

namespace duetos::acpi
{

inline constexpr u32 kMaxPciRootBuses = 256u;

/// First bus of the first Word Address Space descriptor of type "bus number
/// range" (ACPI 6.5 6.4.3.5.3) in a _CRS buffer. False when there is none
/// before the End Tag, the end of the buffer, or a truncated descriptor.
constexpr bool AmlParseCrsBusStart(const u8* buf, u32 len, u8* out_bus)
{
    constexpr u8 kWordAddressSpace = 0x88u;
    constexpr u8 kResourceTypeBus = 0x02u;
    constexpr u32 kWordAddressSpaceMinLen = 13u; // through _LEN, without a resource source
    if (buf == nullptr || out_bus == nullptr)
    {
        return false;
    }
    u32 pos = 0u;
    while (pos < len)
    {
        const u8 tag = buf[pos];
        if ((tag & 0x80u) == 0u)
        {
            if (((tag >> 3u) & 0x0Fu) == 0x0Fu)
            {
                return false; // End Tag
            }
            pos += 1u + (tag & 0x07u);
            continue;
        }
        if (len - pos < 3u)
        {
            return false;
        }
        const u32 item_len = static_cast<u32>(buf[pos + 1u]) | (static_cast<u32>(buf[pos + 2u]) << 8u);
        if (item_len > len - pos - 3u)
        {
            return false;
        }
        if (tag == kWordAddressSpace && item_len >= kWordAddressSpaceMinLen && buf[pos + 3u] == kResourceTypeBus)
        {
            const u32 min_bus = static_cast<u32>(buf[pos + 8u]) | (static_cast<u32>(buf[pos + 9u]) << 8u);
            const u32 bus_count = static_cast<u32>(buf[pos + 14u]) | (static_cast<u32>(buf[pos + 15u]) << 8u);
            if (bus_count != 0u && min_bus <= 0xFFu)
            {
                *out_bus = static_cast<u8>(min_bus);
                return true;
            }
        }
        pos += 3u + item_len;
    }
    return false;
}

/// Write the root bus of every present PCI host bridge in segment group 0 to
/// `buses` (each bus once, namespace order) and their number to `*count`.
///
/// Returns false when the machine has more than one host bridge and at least
/// one bus number is not known: a _BBN that does not evaluate with no bus
/// range in _CRS, two host bridges on one bus, more buses than `cap`, or a
/// full namespace table. With at most one host bridge the answer is always
/// {0} and true, and no _BBN / _CRS method is run.
bool AcpiPciRootBuses(u8* buses, u32 cap, u32* count);

} // namespace duetos::acpi
