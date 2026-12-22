#pragma once

#include "util/types.h"

/*
 * DuetOS - COM1 receive ring: UART to whoever reads COM1.
 *
 * One producer and one consumer at a time; serial.cpp serialises both sides
 * under one lock. A full ring drops the NEWEST byte and counts it: the producer
 * never moves the consumer's cursor. Pure and host-tested
 * (tests/host/test_serial_rx_ring.cpp). Zero-initialisation is complete.
 */

namespace duetos::arch
{

inline constexpr u32 kSerialRxRingBytes = 1024; // about 90 ms at 115200 baud
static_assert((kSerialRxRingBytes & (kSerialRxRingBytes - 1u)) == 0u, "size must be a power of two");

struct SerialRxRing
{
    u8 bytes[kSerialRxRingBytes];
    u32 head; // producer-owned, free-running
    u32 tail; // consumer-owned, free-running
    u64 dropped;
};

inline void SerialRxRingPush(SerialRxRing& r, u8 byte)
{
    const u32 head = __atomic_load_n(&r.head, __ATOMIC_RELAXED);
    if (head - __atomic_load_n(&r.tail, __ATOMIC_ACQUIRE) == kSerialRxRingBytes)
    {
        (void)__atomic_add_fetch(&r.dropped, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    r.bytes[head & (kSerialRxRingBytes - 1u)] = byte;
    __atomic_store_n(&r.head, head + 1u, __ATOMIC_RELEASE);
}

/// The oldest byte, or -1 when the ring is empty. The slot is wiped: login
/// passwords and the boot passphrase pass through here.
inline i32 SerialRxRingPop(SerialRxRing& r)
{
    const u32 tail = __atomic_load_n(&r.tail, __ATOMIC_RELAXED);
    if (tail == __atomic_load_n(&r.head, __ATOMIC_ACQUIRE))
        return -1;
    u8& slot = r.bytes[tail & (kSerialRxRingBytes - 1u)];
    const u8 byte = slot;
    slot = 0;
    __atomic_store_n(&r.tail, tail + 1u, __ATOMIC_RELEASE);
    return static_cast<i32>(byte);
}

/// Forget (and wipe) everything received so far. Ends because the caller keeps
/// the producer out.
inline void SerialRxRingClear(SerialRxRing& r)
{
    while (SerialRxRingPop(r) >= 0)
    {
    }
}

} // namespace duetos::arch
