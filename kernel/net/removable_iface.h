#pragma once

/*
 * DuetOS - which network interfaces are removable (USB) adapters, and the
 * addresses such an adapter may claim as its own network.
 *
 * Whoever plugs an adapter in also runs its DHCP server, and an on-link match
 * beats every gateway. So while a built-in NIC has a gateway, a removable one
 * is chosen only for private-range neighbours, and never for the built-in
 * NIC's own gateway or DNS server (Ipv4ConfigForTargetRead).
 *
 * The mark is the binding's generation: it ends with the binding, and a
 * built-in NIC that takes the slot later is not affected.
 *
 * Context: any. Lock-free.
 */

#include "net/stack.h"
#include "util/types.h"

namespace duetos::net
{

namespace removable_iface_detail
{
inline constinit u64 g_generation[kMaxNetInterfaces] = {};

#if defined(_MSC_VER) && !defined(__clang__) // hosted tests only
inline u64 Load(const volatile u64* value)
{
    return *value;
}
inline void Store(volatile u64* value, u64 desired)
{
    *value = desired;
}
#else
inline u64 Load(const u64* value)
{
    return __atomic_load_n(value, __ATOMIC_ACQUIRE);
}
inline void Store(u64* value, u64 desired)
{
    __atomic_store_n(value, desired, __ATOMIC_RELEASE);
}
#endif
} // namespace removable_iface_detail

inline void InterfaceMarkRemovable(NetInterfaceBinding binding)
{
    if (NetInterfaceBindingIsValid(binding) && binding.iface_index < kMaxNetInterfaces)
        removable_iface_detail::Store(&removable_iface_detail::g_generation[binding.iface_index], binding.generation);
}

/// `generation`: the interface's current one.
inline bool InterfaceIsRemovable(u32 iface_index, u64 generation)
{
    return iface_index < kMaxNetInterfaces && generation != 0 &&
           removable_iface_detail::Load(&removable_iface_detail::g_generation[iface_index]) == generation;
}

/// Private (RFC 1918), link-local (169.254/16) or carrier-grade NAT (100.64/10).
constexpr bool Ipv4IsPrivateRange(Ipv4Address ip)
{
    const u8 a = ip.octets[0];
    const u8 b = ip.octets[1];
    return a == 10 || (a == 172 && (b & 0xF0) == 16) || (a == 192 && b == 168) || (a == 169 && b == 254) ||
           (a == 100 && (b & 0xC0) == 64);
}

} // namespace duetos::net
