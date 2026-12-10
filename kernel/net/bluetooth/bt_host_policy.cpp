#include "net/bluetooth/bt_host_policy.h"

#include "net/bluetooth/gatt.h"

namespace duetos::net::bluetooth
{

namespace
{

constexpr u16 kAppearanceHidFirst = 0x03C0u;
constexpr u16 kAppearanceHidLast = 0x03CFu;

} // namespace

BtAutoConnectPolicy BtDefaultAutoConnectPolicy()
{
    BtAutoConnectPolicy p{};
    p.reconnect_bonded_hid = true;
    return p;
}

bool BtIsHidAdvertiser(const LeScanResult& r)
{
    if (LeAdvHasUuid16(r.ad, kGattUuidHidService))
        return true;
    return r.ad.has_appearance && r.ad.appearance >= kAppearanceHidFirst && r.ad.appearance <= kAppearanceHidLast;
}

bool BtShouldAutoConnect(const BtAutoConnectPolicy& p, const LeScanResult& r, const SmpBondStore& store)
{
    if (!p.reconnect_bonded_hid || !r.connectable || !BtIsHidAdvertiser(r))
        return false;
    SmpAddress a{};
    a.type = static_cast<u8>(r.addr.type & 0x01u); // identity forms 2/3 -> public/random
    for (u32 i = 0u; i < 6u; ++i)
        a.addr[i] = r.addr.addr[i];
    const SmpBond* b = store.Find(a);
    // Only a bond that would itself be trusted for input is worth an
    // automatic reconnect; anything else waits for the user.
    return BtBondTrustedForInput(b);
}

bool BtBondTrustedForInput(const SmpBond* bond)
{
    return bond != nullptr && bond->valid && bond->has_ltk && (bond->authenticated || bond->user_approved);
}

} // namespace duetos::net::bluetooth
