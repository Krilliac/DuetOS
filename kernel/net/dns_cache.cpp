#include "net/dns_cache.h"

#include "util/compiler.h"
#include "util/string.h"

namespace duetos::net
{

namespace
{

// FNV-1a. Only a quick reject before the byte compare; a collision costs one compare.
DUETOS_NO_SANITIZE_WRAP u32 HashName(const u8* name, u32 len)
{
    u32 h = 2166136261u;
    for (u32 i = 0; i < len; ++i)
        h = (h ^ name[i]) * 16777619u;
    return h;
}

bool BytesEqual(const u8* a, const u8* b, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

bool AddressEqual(Ipv4Address a, Ipv4Address b)
{
    return BytesEqual(a.octets, b.octets, 4);
}

} // namespace

void DnsWireLower(u8* name, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        if (name[i] >= 'A' && name[i] <= 'Z')
            name[i] = static_cast<u8>(name[i] + ('a' - 'A'));
}

DnsCache::Entry* DnsCache::Find(const DnsCacheKey& key, u32 hash)
{
    for (Entry& e : m_entries)
        if (e.in_use && e.hash == hash && e.name_len == key.name_len &&
            NetInterfaceBindingEqual(e.binding, key.binding) && AddressEqual(e.resolver, key.resolver) &&
            BytesEqual(e.name, key.name, key.name_len))
            return &e;
    return nullptr;
}

DnsCacheHit DnsCache::Lookup(const DnsCacheKey& key, u64 now, Ipv4Address* out)
{
    Entry* const e = Find(key, HashName(key.name, key.name_len));
    if (e == nullptr)
        return DnsCacheHit::Miss;
    if (now >= e->expires)
    {
        e->in_use = false;
        return DnsCacheHit::Miss;
    }
    e->last_use = ++m_uses;
    if (e->addr_count == 0)
        return DnsCacheHit::NoSuchName;
    *out = e->addrs[e->next_addr];
    e->next_addr = static_cast<u8>((e->next_addr + 1) % e->addr_count);
    return DnsCacheHit::Address;
}

void DnsCache::Insert(const DnsCacheKey& key, const Ipv4Address* addrs, u32 count, u32 ttl_secs, u64 now)
{
    if (count == 0 || ttl_secs == 0)
        return;
    const u32 at_least = (ttl_secs < kDnsCacheMinTtlSecs) ? kDnsCacheMinTtlSecs : ttl_secs;
    const u32 ttl = (at_least > kDnsCacheMaxTtlSecs) ? kDnsCacheMaxTtlSecs : at_least;
    Store(key, addrs, (count > kDnsCacheAddrs) ? kDnsCacheAddrs : count, now + ttl * kDnsTicksPerSecond, now);
}

void DnsCache::InsertNoSuchName(const DnsCacheKey& key, u64 now)
{
    Store(key, nullptr, 0, now + kDnsCacheNegativeSecs * kDnsTicksPerSecond, now);
}

void DnsCache::Store(const DnsCacheKey& key, const Ipv4Address* addrs, u32 count, u64 expires, u64 now)
{
    if (key.name_len == 0 || key.name_len > kDnsWireNameMax)
        return;
    const u32 hash = HashName(key.name, key.name_len);
    Entry* e = Find(key, hash);
    if (e == nullptr)
    {
        e = &m_entries[0];
        for (Entry& candidate : m_entries)
        {
            if (!candidate.in_use || now >= candidate.expires)
            {
                e = &candidate;
                break;
            }
            if (candidate.last_use < e->last_use)
                e = &candidate;
        }
    }
    e->in_use = true;
    e->addr_count = static_cast<u8>(count);
    e->next_addr = 0;
    e->name_len = static_cast<u8>(key.name_len);
    e->hash = hash;
    e->binding = key.binding;
    e->resolver = key.resolver;
    for (u32 i = 0; i < count; ++i)
        e->addrs[i] = addrs[i];
    e->expires = expires;
    e->last_use = ++m_uses;
    memcpy(e->name, key.name, key.name_len);
}

void DnsCache::Flush()
{
    // Names say where the user has been: erase them, not only the in_use marks.
    for (Entry& e : m_entries)
        e = {};
}

bool DnsCache::Read(u32 index, u64 now, DnsCacheView* out) const
{
    if (index >= kDnsCacheEntries || out == nullptr)
        return false;
    const Entry& e = m_entries[index];
    if (!e.in_use || now >= e.expires)
        return false;
    *out = {};
    out->addr_count = e.addr_count;
    for (u32 i = 0; i < e.addr_count; ++i)
        out->addrs[i] = e.addrs[i];
    out->ttl_secs = static_cast<u32>((e.expires - now + kDnsTicksPerSecond - 1) / kDnsTicksPerSecond);
    // Wire labels back to dotted text. The query encoder admitted printable ASCII only.
    u32 w = 0;
    for (u32 at = 0; at < e.name_len && e.name[at] != 0;)
    {
        const u32 label = e.name[at++];
        if (label > e.name_len - at || w + label + 1 >= sizeof(out->name))
            return false;
        if (w != 0)
            out->name[w++] = '.';
        for (u32 i = 0; i < label; ++i)
            out->name[w++] = static_cast<char>(e.name[at++]);
    }
    out->name[w] = '\0';
    return true;
}

} // namespace duetos::net
