#pragma once

/*
 * DuetOS — shared network-stack binding for USB Ethernet class drivers
 * (CDC-ECM, RNDIS).
 *
 * PCI NICs bind the stack slot equal to their NIC-registry index, so
 * they fill slots from 0 upwards. A USB NIC therefore takes the
 * highest free slot (never slot 0, the first PCI NIC's), and two USB
 * NICs online together get distinct slots instead of both claiming a
 * hard-coded one. The bind result is checked: NetStackBindInterfaceOwned
 * refuses an occupied slot, and a slot taken between the
 * InterfaceIsBound probe and the bind just moves the search on.
 *
 * The binding is the owned (generation-bearing) kind so a detach can
 * NetStackUnbindInterface it: the stack closes admission and drains
 * callbacks, and a later device bound to the same slot gets a fresh
 * generation that delayed work from the old one cannot reach.
 *
 * The binding is marked removable: its lease cannot take public
 * addresses away from a built-in NIC (net/removable_iface.h).
 *
 * Context: task context (driver bring-up). Thread-safe to the extent
 * NetStackBindInterfaceOwned is.
 */

#include "net/removable_iface.h"
#include "net/stack.h"
#include "util/types.h"

namespace duetos::drivers::usb
{

inline bool UsbNetBindFreeInterface(const net::MacAddress& mac, net::NetTxContextFn tx, void* driver_context,
                                    net::NetInterfaceBinding* out_binding)
{
    if (out_binding == nullptr || tx == nullptr)
        return false;
    const net::Ipv4Address unassigned{{0, 0, 0, 0}};
    for (u32 slot = net::kMaxNetInterfaces - 1; slot >= 1; --slot)
    {
        if (!net::InterfaceIsBound(slot) &&
            net::NetStackBindInterfaceOwned(slot, mac, unassigned, tx, driver_context, out_binding))
        {
            net::InterfaceMarkRemovable(*out_binding); // it has no address yet, so no route used it
            return true;
        }
    }
    *out_binding = net::kInvalidNetInterfaceBinding;
    return false;
}

/// Ticks a USB NIC detach waits for admitted stack callbacks to drain.
inline constexpr u64 kUsbNetUnbindDrainTicks = 100;

} // namespace duetos::drivers::usb
