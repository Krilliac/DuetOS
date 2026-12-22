/*
 * DuetOS - when a polling DNS caller re-sends, waits or gives up.
 *
 * The stack runs a few lookups at once. A receipt reads back superseded when
 * its lookup was pushed out, failed, or its interface was rebound (net/stack.h,
 * DnsResult): the name may still be fine. Every in-kernel poller (browser
 * fetches, revocation fetches) therefore needs the same policy, kept here as a
 * pure per-tick step so host tests can drive it.
 *
 * Usage: send, then once per scheduler tick read the receipt and, if it is
 * not resolved, call DnsRetryTick; on Resend, send again and keep polling the
 * new receipt. NetDnsResultWait returns at once for a decided lookup: sleep a
 * tick then, or the policy's waits pass in no time. Stop at once on
 * `no_such_name`. No allocation, no locks; the state is caller-owned.
 */

#pragma once

#include "util/types.h"

namespace duetos::net
{

struct DnsRetryPolicy
{
    u32 resend_ticks;    // re-send a silent query after this long (lost datagram)
    u32 max_resends;     // ... at most this often; the stack repeats the same packet, so a late answer still counts
    u32 answer_ticks;    // wait this long for the answer to the last query
    u32 supersede_ticks; // pushed out by another lookup: let that one finish first
    u32 max_supersedes;  // ... and ask again at most this often
    u32 total_ticks;     // hard limit for the whole lookup
};

// 5 s for the last answer, as a resolver that is slow but alive needs.
inline constexpr DnsRetryPolicy kDnsRetryBrowser{120, 2, 500, 15, 4, 900};
// Runs inside a TLS handshake and soft-fails, so it only covers being
// superseded and stays close to its 3 s wait.
inline constexpr DnsRetryPolicy kDnsRetryRevocation{300, 0, 300, 15, 4, 450};

struct DnsRetryState
{
    u32 since_send = 0;
    u32 resends = 0;
    u32 superseded_for = 0;
    u32 supersedes = 0;
    u32 total = 0;
};

enum class DnsRetryStep : u8
{
    Wait,
    Resend,
    GiveUp,
};

constexpr DnsRetryStep DnsRetryTick(const DnsRetryPolicy& policy, DnsRetryState& st, bool superseded)
{
    if (++st.total >= policy.total_ticks)
        return DnsRetryStep::GiveUp;
    if (superseded)
    {
        // Re-sending at once could displace the other lookup in turn, and the
        // two would trade a slot until both ran out of attempts.
        if (++st.superseded_for < policy.supersede_ticks)
            return DnsRetryStep::Wait;
        if (st.supersedes >= policy.max_supersedes)
            return DnsRetryStep::GiveUp;
        ++st.supersedes;
    }
    else
    {
        ++st.since_send;
        if (st.resends >= policy.max_resends)
            return (st.since_send >= policy.answer_ticks) ? DnsRetryStep::GiveUp : DnsRetryStep::Wait;
        if (st.since_send < policy.resend_ticks)
            return DnsRetryStep::Wait;
        ++st.resends;
    }
    st.since_send = 0;
    st.superseded_for = 0;
    return DnsRetryStep::Resend;
}

} // namespace duetos::net
