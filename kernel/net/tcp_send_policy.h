#pragma once

#include "util/types.h"

/*
 * DuetOS - TCP sender decision policy (pure: no locks, no allocation, no TCB table).
 *
 * Split out so the decisions that gate wire traffic are pinned by hosted tests (tests/host/test_tcp_send_policy.cpp):
 *   - SenderMaySend: RFC 9293 3.8.6.2.1 sender SWS avoidance (MUST-38) + Nagle (3.7.4, SHLD-7).
 *   - KeepAliveDecide: RFC 1122 4.2.3.6 / RFC 9293 3.8.4 keep-alive with a bounded probe count.
 * Callers (DrainSendBuffer, TimerTick) hold g_tcb_lock; nothing here touches shared state.
 */

namespace duetos::net::tcp
{

struct SendDecisionInput
{
    u32 queued;          // D: bytes in sndbuf not yet sequenced
    u32 usable;          // U: EffectiveSendWindow - in_flight
    u32 eff_mss;         // Eff.snd.MSS (SegmentPayloadCap)
    u32 max_snd_wnd;     // Max(SND.WND) the peer has ever offered
    u32 in_flight;       // SND.NXT - SND.UNA
    bool push;           // TCP_NODELAY set, or a local close is queued behind the data
    bool override_fired; // SWS override timeout expired (RFC 9293 3.8.6.2.1 (4))
};

// RFC 9293 3.8.6.2.1: the override timeout SHOULD be 0.1 - 1.0 s.
inline constexpr u32 kSwsOverrideMs = 500;

// True when the sender may put min(D, U, eff_mss) bytes on the wire now.
inline bool SenderMaySend(const SendDecisionInput& in)
{
    if (in.queued == 0 || in.usable == 0)
        return false;
    const u32 sendable = (in.queued < in.usable) ? in.queued : in.usable;
    // (1) A maximum-sized segment can go.
    if (in.eff_mss != 0 && sendable >= in.eff_mss)
        return true;
    // (2) Everything queued fits. Nagle: with unacknowledged data in flight a sub-MSS tail waits for the ACK unless
    // the data is pushed (TCP_NODELAY or a queued close).
    if (in.queued <= in.usable && (in.push || in.in_flight == 0))
        return true;
    // (3) At least Fs = 1/2 of the largest window the peer ever offered.
    if (in.max_snd_wnd != 0 && static_cast<u64>(sendable) * 2u >= in.max_snd_wnd)
        return true;
    // (4) The override timeout fired: release what the window allows.
    return in.override_fired;
}

// RFC 1122 4.2.3.6: the keep-alive idle interval MUST default to no less than two hours.
// GAP: no per-socket TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT or Win32 SIO_KEEPALIVE_VALS; these defaults are
// fixed - revisit when an application needs to tune them.
inline constexpr u32 kKeepAliveIdleMs = 7'200'000;
inline constexpr u32 kKeepAliveIntervalMs = 75'000;
inline constexpr u32 kKeepAliveMaxProbes = 9;

enum class KeepAliveAction : u8
{
    None,
    Probe,
    Drop,
};

// `synchronized`: Established or CloseWait. `tx_idle`: no unacknowledged and no queued data; while data is
// outstanding the retransmit timer owns liveness.
inline KeepAliveAction KeepAliveDecide(bool enabled, bool synchronized, bool tx_idle, u64 now, u64 deadline,
                                       u32 unanswered)
{
    if (!enabled || !synchronized || !tx_idle || deadline == 0 || now < deadline)
        return KeepAliveAction::None;
    return (unanswered >= kKeepAliveMaxProbes) ? KeepAliveAction::Drop : KeepAliveAction::Probe;
}

} // namespace duetos::net::tcp
