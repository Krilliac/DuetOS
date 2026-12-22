#pragma once

#include "drivers/pci/pci.h"
#include "util/types.h"

/*
 * Is there still a card in the slot?
 *
 * The NIC drivers mark a card as gone when its registers read as all ones.
 * That alone does not prove it stopped writing to memory: the function may be
 * there with only its MMIO decode off or its link down for a moment. A vendor
 * id that reads as ones does prove it: no function claims the address, and one
 * that comes back has been reset, which clears its bus-master enable bit.
 */

namespace duetos::drivers::net
{

/// True when no PCI function answers at `address`. Reads the id several times,
/// so that one lost read is not taken for a removed card. Task context.
inline bool PciFunctionAbsent(pci::DeviceAddress address)
{
    constexpr u32 kReads = 4;
    for (u32 i = 0; i < kReads; ++i)
    {
        if (pci::PciConfigRead32(address, 0x00) != 0xFFFFFFFFu)
            return false;
    }
    return true;
}

} // namespace duetos::drivers::net
