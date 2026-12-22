/*
 * DuetOS - a blocking stream read that can be called off.
 *
 * SocketRecvStream blocks for the socket's whole receive timeout, and a peer
 * that sends one byte now and then re-arms it for ever. Give the socket a
 * short timeout (SocketSetRecvTimeout(idx, kStreamRecvPollTicks)) and read
 * through StreamRecvPolled: between waits it asks `stopped`, and a peer that
 * stays silent for `idle_ticks` still ends in kStreamRecvTimedOut.
 *
 * Pure control flow: no locks, no allocation, runs on the caller's task.
 */

#pragma once

#include "util/types.h"

namespace duetos::net
{

inline constexpr u64 kStreamRecvPollTicks = 25;     // 250 ms at the 100 Hz tick
inline constexpr u64 kStreamRecvIdleTicks = 3000;   // 30 s of silence
inline constexpr i64 kStreamRecvTimedOut = -110;    // -ETIMEDOUT, what SocketRecvStream returns
inline constexpr i64 kStreamRecvInterrupted = -125; // -ECANCELED

/// `recv` is one SocketRecvStream call; `stopped` returns true to call the
/// read off. A timed-out recv consumed no data, so calling it again is safe.
template <typename Recv, typename Stopped>
i64 StreamRecvPolled(const Recv& recv, const Stopped& stopped, u64 idle_ticks = kStreamRecvIdleTicks)
{
    for (u64 waited = 0;;)
    {
        if (stopped())
            return kStreamRecvInterrupted;
        const i64 n = recv();
        if (n != kStreamRecvTimedOut)
            return n;
        waited += kStreamRecvPollTicks;
        if (waited >= idle_ticks)
            return n;
    }
}

} // namespace duetos::net
