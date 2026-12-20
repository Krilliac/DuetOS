#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS - fixed-capacity RX datagram ring for the WireGuard UDP worker.
 *
 * Pure data structure: no locking, no allocation, no kernel calls. The owner
 * (net/wireguard_udp.cpp) serialises Push (RX task) and Pop (wg worker) with
 * one spinlock. Datagrams larger than kWgUdpMaxDatagram or arriving while the
 * ring is full are dropped and counted; the ring never blocks the RX path.
 */

namespace duetos::net
{

inline constexpr u32 kWgUdpRingSlots = 16;
inline constexpr u32 kWgUdpMaxDatagram = 1472; ///< 1500 MTU - 20 IPv4 - 8 UDP.

struct WgUdpRxSlot
{
    Ipv4Address src_ip;
    u16 src_port;
    u16 len;
    u8 data[kWgUdpMaxDatagram];
};

struct WgUdpRing
{
    WgUdpRxSlot slots[kWgUdpRingSlots];
    u32 head;  ///< next slot to pop
    u32 count; ///< occupied slots
    u64 dropped_full;
    u64 dropped_oversize;
};

inline void WgUdpRingReset(WgUdpRing& r)
{
    r.head = 0;
    r.count = 0;
    r.dropped_full = 0;
    r.dropped_oversize = 0;
}

/// Copy one datagram in. False (and a drop counter bump) when oversize, null
/// with nonzero length, empty, or the ring is full.
inline bool WgUdpRingPush(WgUdpRing& r, Ipv4Address src_ip, u16 src_port, const void* data, u64 len)
{
    if (len == 0 || data == nullptr)
        return false;
    if (len > kWgUdpMaxDatagram)
    {
        ++r.dropped_oversize;
        return false;
    }
    if (r.count >= kWgUdpRingSlots)
    {
        ++r.dropped_full;
        return false;
    }
    WgUdpRxSlot& s = r.slots[(r.head + r.count) % kWgUdpRingSlots];
    s.src_ip = src_ip;
    s.src_port = src_port;
    s.len = static_cast<u16>(len);
    const u8* in = static_cast<const u8*>(data);
    for (u64 i = 0; i < len; ++i)
        s.data[i] = in[i];
    ++r.count;
    return true;
}

/// Copy the oldest datagram out and free its slot. False when empty.
inline bool WgUdpRingPop(WgUdpRing& r, WgUdpRxSlot* out)
{
    if (r.count == 0 || out == nullptr)
        return false;
    const WgUdpRxSlot& s = r.slots[r.head];
    out->src_ip = s.src_ip;
    out->src_port = s.src_port;
    out->len = s.len;
    for (u16 i = 0; i < s.len; ++i)
        out->data[i] = s.data[i];
    r.head = (r.head + 1) % kWgUdpRingSlots;
    --r.count;
    return true;
}

inline constexpr u32 kWgUdpLoadHigh = 12; ///< enter under-load at >= this many queued
inline constexpr u32 kWgUdpLoadLow = 4;   ///< leave under-load at <= this many queued

/// Cookie-defence hysteresis: stay under load until the ring has drained to the
/// low mark; a full-ring drop since the last evaluation forces under load.
inline constexpr bool WgUdpNextUnderLoad(bool currently_under_load, u32 queued, bool dropped_since_last)
{
    if (dropped_since_last || queued >= kWgUdpLoadHigh)
        return true;
    if (queued <= kWgUdpLoadLow)
        return false;
    return currently_under_load;
}

} // namespace duetos::net
