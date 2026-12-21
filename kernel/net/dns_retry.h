/*
 * DuetOS - when a polling DNS caller re-sends, waits or gives up.
 *
 * The stack has ONE global DNS query slot: a new query supersedes whatever
 * is pending, whoever sent it (net/stack.h, DnsQueryReceipt). Every in-kernel
 * poller (browser fetches, revocation fetches) therefore needs the same
 * policy, kept here as a pure per-tick step so host tests can drive it.
 *
 * Usage: send, then once per scheduler tick read the receipt and, if it is
 * not resolved, call DnsRetryTick; on Resend, send again and keep polling the
 * new receipt. No allocation, no locks; the state is caller-owned.
 */

#pragma once

#include "util/types.h"

namespace duetos::net
{

struct DnsRetryPolicy
{
    u32 resend_ticks; // re-send a silent query after this long (lost datagram)
    u32 max_sends;    // datagrams sent in total, the first one included
    u32 total_ticks;  // hard limit for the whole lookup
};

inline constexpr DnsRetryPolicy kDnsRetryBrowser{120, 3, 500};

struct DnsRetryState
{
    u32 sends = 1; // the caller already sent the first query
    u32 since_send = 0;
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
    ++st.since_send;
    if (++st.total >= policy.total_ticks)
        return DnsRetryStep::GiveUp;
    if (superseded || (st.since_send >= policy.resend_ticks && st.sends < policy.max_sends))
    {
        if (st.sends >= policy.max_sends)
            return DnsRetryStep::GiveUp;
        ++st.sends;
        st.since_send = 0;
        return DnsRetryStep::Resend;
    }
    return DnsRetryStep::Wait;
}

} // namespace duetos::net
