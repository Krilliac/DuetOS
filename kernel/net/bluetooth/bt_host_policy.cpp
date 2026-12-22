#include "net/bluetooth/bt_host_policy.h"

#include "net/bluetooth/gatt.h"

namespace duetos::net::bluetooth
{

namespace
{

constexpr u16 kAppearanceHidFirst = 0x03C0u;
constexpr u16 kAppearanceHidLast = 0x03CFu;
constexpr u64 kHeld = ~static_cast<u64>(0u);

} // namespace

BtAutoConnectPolicy BtDefaultAutoConnectPolicy()
{
    BtAutoConnectPolicy p{};
    p.reconnect_bonded_hid = true;
    return p;
}

SmpAddress BtToSmpAddress(const LeAddress& a)
{
    SmpAddress out{};
    out.type = static_cast<u8>(a.type & 0x01u);
    for (u32 i = 0u; i < 6u; ++i)
        out.addr[i] = a.addr[i];
    return out;
}

bool BtSameAddress(const SmpAddress& a, const SmpAddress& b)
{
    bool same = a.type == b.type;
    for (u32 i = 0u; i < 6u; ++i)
        same = same && a.addr[i] == b.addr[i];
    return same;
}

bool BtIsHidAdvertiser(const LeScanResult& r)
{
    if (LeAdvHasUuid16(r.ad, kGattUuidHidService))
        return true;
    return r.ad.has_appearance && r.ad.appearance >= kAppearanceHidFirst && r.ad.appearance <= kAppearanceHidLast;
}

bool BtShouldAutoConnect(const BtAutoConnectPolicy& p, const LeScanResult& r, const SmpBondStore& store)
{
    if (!p.reconnect_bonded_hid || !r.connectable || (r.event_type != kLeAdvDirectInd && !BtIsHidAdvertiser(r)))
        return false;
    const SmpBond* b = store.Find(BtToSmpAddress(r.addr));
    // Only a bond that would itself be trusted for input is worth an
    // automatic reconnect; anything else waits for the user.
    return BtBondTrustedForInput(b);
}

bool BtBondTrustedForInput(const SmpBond* bond)
{
    return bond != nullptr && bond->valid && bond->has_ltk && (bond->authenticated || bond->user_approved);
}

void BtReconnectBackoff::Clear()
{
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
        entries_[i] = {};
}

const BtReconnectBackoff::Entry* BtReconnectBackoff::Find(const SmpAddress& bond_peer) const
{
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        if (entries_[i].live && BtSameAddress(entries_[i].peer, bond_peer))
            return &entries_[i];
    }
    return nullptr;
}

bool BtReconnectBackoff::Blocked(const SmpAddress& bond_peer, u64 now_ms) const
{
    const Entry* e = Find(bond_peer);
    return e != nullptr && now_ms < e->until_ms;
}

BtReconnectBackoff::Entry& BtReconnectBackoff::FindOrAdd(const SmpAddress& bond_peer)
{
    // As many entries as bonds, so a full table holds one of a removed bond:
    // reuse the entry that ends first.
    Entry* e = &entries_[0];
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        Entry& c = entries_[i];
        if (c.live && BtSameAddress(c.peer, bond_peer))
            return c;
        if (e->live && (!c.live || c.until_ms < e->until_ms))
            e = &c;
    }
    *e = {};
    e->live = true;
    e->peer = bond_peer;
    return *e;
}

void BtReconnectBackoff::Failed(const SmpAddress& bond_peer, u64 now_ms)
{
    Entry& e = FindOrAdd(bond_peer);
    if (e.until_ms == kHeld)
        return;
    u64 delay = kBtReconnectDelayMs;
    for (u32 i = 0u; i < e.failures && delay < kBtReconnectMaxDelayMs; ++i)
        delay *= 2u;
    ++e.failures;
    e.until_ms = now_ms + (delay < kBtReconnectMaxDelayMs ? delay : kBtReconnectMaxDelayMs);
}

void BtReconnectBackoff::Hold(const SmpAddress& bond_peer)
{
    FindOrAdd(bond_peer).until_ms = kHeld;
}

bool BtReconnectBackoff::Held(const SmpAddress& bond_peer) const
{
    const Entry* e = Find(bond_peer);
    return e != nullptr && e->until_ms == kHeld;
}

void BtReconnectBackoff::Succeeded(const SmpAddress& bond_peer)
{
    Entry* e = const_cast<Entry*>(Find(bond_peer));
    if (e != nullptr)
        *e = {};
}

} // namespace duetos::net::bluetooth
