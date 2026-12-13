#pragma once

/*
 * DuetOS — shared network-stack binding for USB Ethernet class drivers
 * (CDC-ECM, RNDIS).
 *
 * PCI NICs bind the stack slot equal to their NIC-registry index, so
 * they fill slots from 0 upwards. A USB NIC therefore takes the
 * highest free slot (never slot 0, the first PCI NIC's), and two USB
 * NICs online together get distinct slots instead of both claiming a
 * hard-coded one. The bind result is checked: NetStackBindInterface
 * refuses an occupied slot, and a slot taken between the
 * InterfaceIsBound probe and the bind just moves the search on.
 *
 * Context: task context (driver bring-up). Thread-safe to the extent
 * NetStackBindInterface is.
 */

#include "net/stack.h"
#include "util/types.h"

namespace duetos::drivers::usb
{

inline bool UsbNetBindFreeInterface(const net::MacAddress& mac, net::NetTxFn tx, u32* out_iface)
{
    if (out_iface == nullptr || tx == nullptr)
        return false;
    const net::Ipv4Address unassigned{{0, 0, 0, 0}};
    for (u32 slot = net::kMaxNetInterfaces - 1; slot >= 1; --slot)
    {
        if (!net::InterfaceIsBound(slot) && net::NetStackBindInterface(slot, mac, unassigned, tx))
        {
            *out_iface = slot;
            return true;
        }
    }
    return false;
}

} // namespace duetos::drivers::usb
