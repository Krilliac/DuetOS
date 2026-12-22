#pragma once

#include "util/types.h"

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
#include "sched/sched.h"
#endif

/*
 * DuetOS - bounds for one directory listing from a network server.
 *
 * NfsListDirStream and Smb2ListDirStream hold their mount slot while they ask
 * the server for page after page, so a server that never ends the listing
 * blocks every other user of the mount. The page cap alone does not help: at
 * one reply per timeout it takes days to reach. Each listing therefore owns a
 * NetfsListGuard and asks it after every page that did not end the listing.
 *
 * Task context, one owner (the listing's stack frame), no allocation.
 */

namespace duetos::net
{

/// Longest time one listing may take, in transport clock ticks (60 s at 100 Hz).
inline constexpr u64 kNetfsListDirMaxTicks = 6000u;

class NetfsListGuard
{
  public:
    /// `ticks` is the transport's clock; null (an in-memory transport) means
    /// no time limit.
    NetfsListGuard(u64 (*ticks)(void*), void* ctx)
        : m_ticks(ticks), m_ctx(ctx), m_start((ticks != nullptr) ? ticks(ctx) : 0u)
    {
    }

    /// Call after a page that was not the last. `delivered` is the number of
    /// names handed to the caller so far. False: give up, the listing is
    /// incomplete.
    bool MayContinue(u32 delivered)
    {
        // Only "." and ".." are withheld from the caller, so an honest server
        // sends at most two pages that deliver nothing.
        if (delivered == m_delivered && ++m_empty_pages > 2u)
        {
            return false;
        }
        m_delivered = delivered;
        if (m_ticks != nullptr)
        {
            const u64 now = m_ticks(m_ctx);
            if (now > m_start && now - m_start >= kNetfsListDirMaxTicks)
            {
                return false;
            }
        }
#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
        if (sched::SchedCurrentTaskKillPending())
        {
            return false;
        }
#endif
        return true;
    }

  private:
    u64 (*m_ticks)(void*);
    void* m_ctx;
    u64 m_start;
    u32 m_delivered = 0u;
    u32 m_empty_pages = 0u;
};

} // namespace duetos::net
