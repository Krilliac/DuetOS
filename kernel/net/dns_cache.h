#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS — answer cache of the DNS client (net/stack.cpp).
 *
 * A fixed table: no allocation, no locks, no I/O. The stack owns the one instance and calls it with g_dns_lock held.
 * It stores only what DnsOnUdp accepted, that is an answer that matched a query of ours in resolver address, port,
 * transaction id and question, and only the addresses of the name that was asked. mDNS and DoH/DoQ answers never
 * come here.
 *
 * An entry belongs to one resolver on one generation of one interface, so an answer from one network is never used on
 * another. Processes share the cache, as on other systems: a process that may use the network can tell from the
 * timing that a name was looked up recently, but not by whom.
 */

namespace duetos::net
{

inline constexpr u32 kDnsCacheEntries = 128;
inline constexpr u32 kDnsCacheAddrs = 4;
inline constexpr u32 kDnsWireNameMax = kDnsMaxName + 2;
inline constexpr u64 kDnsTicksPerSecond = 100;
/// Bounds on what a server may ask for. The upper one also limits how long a forged answer could live.
inline constexpr u32 kDnsCacheMinTtlSecs = 5;
inline constexpr u32 kDnsCacheMaxTtlSecs = 3600;
/// A "no such name" is kept just long enough to stop a page from asking for the same dead host again and again.
inline constexpr u32 kDnsCacheNegativeSecs = 5;

/// ASCII-lower-case a wire-format name in place, so equal names have equal bytes. Label lengths (at most 63) are below
/// 'A' and stay as they are.
void DnsWireLower(u8* name, u32 len);

/// What an entry belongs to. `name` is a lower-case wire name; the caller keeps the storage.
struct DnsCacheKey
{
    NetInterfaceBinding binding;
    Ipv4Address resolver;
    const u8* name;
    u32 name_len;
};

enum class DnsCacheHit : u8
{
    Miss = 0,
    Address,
    NoSuchName,
};

class DnsCache
{
  public:
    /// Look `key` up at `now` (ticks). On Address, `*out` is one of the stored addresses; they take turns.
    DnsCacheHit Lookup(const DnsCacheKey& key, u64 now, Ipv4Address* out);

    /// Store `count` addresses for `ttl_secs`, clamped to the bounds above; a TTL of 0 stores nothing (RFC 1035 3.2.1).
    /// Replaces the entry of the same key, else an expired one, else the one unused for longest.
    void Insert(const DnsCacheKey& key, const Ipv4Address* addrs, u32 count, u32 ttl_secs, u64 now);

    /// Store "this name has no address".
    void InsertNoSuchName(const DnsCacheKey& key, u64 now);

    void Flush();

    /// Copy the live entry in slot `index` for a listing. False for an empty or expired slot.
    bool Read(u32 index, u64 now, DnsCacheView* out) const;

  private:
    struct Entry
    {
        bool in_use;
        u8 addr_count; // 0 = the name does not exist
        u8 next_addr;
        u8 name_len;
        u32 hash;
        NetInterfaceBinding binding;
        Ipv4Address resolver;
        Ipv4Address addrs[kDnsCacheAddrs];
        u64 expires;
        u64 last_use; // m_uses at the last hit; orders eviction
        u8 name[kDnsWireNameMax];
    };
    static_assert(kDnsWireNameMax <= 0xFF);

    Entry* Find(const DnsCacheKey& key, u32 hash);
    void Store(const DnsCacheKey& key, const Ipv4Address* addrs, u32 count, u64 expires, u64 now);

    Entry m_entries[kDnsCacheEntries] = {};
    u64 m_uses = 0;
};

} // namespace duetos::net
