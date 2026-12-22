// tests/host/test_bt_input_trust.cpp
//
// Bluetooth input-device trust (security review: auto-connect + silent
// Just Works let any nearby "keyboard" inject keystrokes):
//   - bt_host_policy: an unknown HID advertiser is never auto-connected;
//     only bonded, trusted HID devices are reconnected; trust requires a
//     MITM-authenticated or user-approved bond.
//   - hid.cpp input gate: with authorization required, reports from an
//     unauthorized link never reach the input subsystem on any delivery
//     path (ATT SDU, raw ACL, classic HIDP); an authorized link's do; a
//     handle reused after disconnect starts untrusted.
// The SMP side (Just Works waits for user approval) is in test_bt_smp.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "net/bluetooth/bt_host_policy.h"
#include "net/bluetooth/gatt.h"
#include "net/bluetooth/hid.h"
#include "sync/spinlock.h"

#include <cstring>

namespace
{

duetos::u32 g_kbd_events = 0u;

const char* LowerMap()
{
    static char map[256] = {};
    map[0x04] = 'a';
    return map;
}

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::input
{
const char* Ps2KeyboardActiveLowerMap()
{
    return LowerMap();
}
const char* Ps2KeyboardActiveUpperMap()
{
    return LowerMap();
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Ps2KeyboardActiveLowerMap(), Ps2KeyboardActiveUpperMap(), nullptr};
    return map;
}
void KeyboardInjectEvent(const KeyEvent&)
{
    ++g_kbd_events;
}
} // namespace duetos::drivers::input

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

LeScanResult HidAdvertiser(u8 last_addr_byte)
{
    LeScanResult r{};
    r.live = true;
    r.addr.type = 0u;
    for (u8 i = 0; i < 6; ++i)
        r.addr.addr[i] = static_cast<u8>(0x10u + i);
    r.addr.addr[0] = last_addr_byte;
    r.event_type = kLeAdvInd;
    r.connectable = true;
    r.ad.uuid16_count = 1u;
    r.ad.uuid16[0] = kGattUuidHidService;
    return r;
}

SmpBond BondFor(const LeScanResult& r, bool authenticated, bool approved)
{
    SmpBond b{};
    b.valid = true;
    b.peer.type = r.addr.type;
    std::memcpy(b.peer.addr, r.addr.addr, 6);
    b.has_ltk = true;
    std::memset(b.ltk, 0x5A, 16);
    b.key_size = 16u;
    b.secure_connections = true;
    b.authenticated = authenticated;
    b.user_approved = approved;
    return b;
}

void TestAutoConnectPolicy()
{
    const BtAutoConnectPolicy def = BtDefaultAutoConnectPolicy();
    SmpBondStore store{};
    store.Clear();

    // An unknown device advertising the HID service is never connected.
    const LeScanResult stranger = HidAdvertiser(0xA1);
    EXPECT_TRUE(BtIsHidAdvertiser(stranger));
    EXPECT_FALSE(BtShouldAutoConnect(def, stranger, store));
    // ... nor one claiming a HID appearance (keyboard 0x03C1).
    LeScanResult by_appearance = HidAdvertiser(0xA2);
    by_appearance.ad.uuid16_count = 0u;
    by_appearance.ad.has_appearance = true;
    by_appearance.ad.appearance = 0x03C1u;
    EXPECT_TRUE(BtIsHidAdvertiser(by_appearance));
    EXPECT_FALSE(BtShouldAutoConnect(def, by_appearance, store));

    // A bonded, authenticated keyboard is reconnected.
    const LeScanResult known = HidAdvertiser(0xB1);
    EXPECT_TRUE(store.Store(BondFor(known, true, false)) == SmpBondStoreResult::Stored);
    EXPECT_TRUE(BtShouldAutoConnect(def, known, store));
    // A user-approved Just Works bond is reconnected too.
    const LeScanResult approved = HidAdvertiser(0xB2);
    EXPECT_TRUE(store.Store(BondFor(approved, false, true)) == SmpBondStoreResult::Stored);
    EXPECT_TRUE(BtShouldAutoConnect(def, approved, store));
    // An unapproved Just Works bond is not worth reconnecting.
    const LeScanResult weak = HidAdvertiser(0xB3);
    EXPECT_TRUE(store.Store(BondFor(weak, false, false)) == SmpBondStoreResult::Stored);
    EXPECT_FALSE(BtShouldAutoConnect(def, weak, store));
    // The stranger is still a stranger with other bonds present.
    EXPECT_FALSE(BtShouldAutoConnect(def, stranger, store));

    // Bonded but not connectable / not HID / reconnect switched off.
    LeScanResult nonconn = known;
    nonconn.connectable = false;
    EXPECT_FALSE(BtShouldAutoConnect(def, nonconn, store));
    LeScanResult not_hid = known;
    not_hid.ad.uuid16_count = 0u;
    EXPECT_FALSE(BtShouldAutoConnect(def, not_hid, store));
    BtAutoConnectPolicy off = def;
    off.reconnect_bonded_hid = false;
    EXPECT_FALSE(BtShouldAutoConnect(off, known, store));
}

void TestBondTrust()
{
    const LeScanResult r = HidAdvertiser(0xC1);
    EXPECT_FALSE(BtBondTrustedForInput(nullptr));
    SmpBond b = BondFor(r, false, false);
    EXPECT_FALSE(BtBondTrustedForInput(&b)); // silent Just Works
    b.user_approved = true;
    EXPECT_TRUE(BtBondTrustedForInput(&b));
    b.user_approved = false;
    b.authenticated = true;
    EXPECT_TRUE(BtBondTrustedForInput(&b));
    b.valid = false;
    EXPECT_FALSE(BtBondTrustedForInput(&b));
    b.valid = true;
    b.has_ltk = false;
    EXPECT_FALSE(BtBondTrustedForInput(&b));
}

// ATT Handle Value Notification on handle 0x002A carrying a boot report
// with usage 0x04 ('a') pressed.
const u8 kNotifyA[] = {0x1B, 0x2A, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
const u8 kNotifyUp[] = {0x1B, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

// The same notification as a raw HCI ACL packet (PB=10 start).
void AclNotify(u16 handle, const u8* sdu, u32 sdu_len, u8* out, u32* out_len)
{
    out[0] = static_cast<u8>(handle & 0xFFu);
    out[1] = static_cast<u8>(((handle >> 8) & 0x0Fu) | 0x20u);
    const u32 l2 = 4u + sdu_len;
    out[2] = static_cast<u8>(l2 & 0xFFu);
    out[3] = static_cast<u8>(l2 >> 8);
    out[4] = static_cast<u8>(sdu_len & 0xFFu);
    out[5] = static_cast<u8>(sdu_len >> 8);
    out[6] = 0x04u; // ATT CID
    out[7] = 0x00u;
    std::memcpy(out + 8, sdu, sdu_len);
    *out_len = 8u + sdu_len;
}

void TestHidInputGate()
{
    BtHidInit();
    BtHidSetRequireAuthorizedInput(true);
    const u16 acl = 0x0040u;
    EXPECT_TRUE(BtHidRegisterLeKeyboard(acl, 0x002Au).has_value());

    // Unauthorized link: every delivery path drops before the input queue.
    const u64 drops0 = BtHidUnauthorizedDrops();
    g_kbd_events = 0u;
    EXPECT_FALSE(BtHidDeliverAttSdu(acl, kNotifyA, sizeof(kNotifyA), false));
    u8 pkt[64];
    u32 n = 0;
    AclNotify(acl, kNotifyA, sizeof(kNotifyA), pkt, &n);
    BtHidDeliverAcl(pkt, n);
    EXPECT_EQ(g_kbd_events, 0u);
    EXPECT_EQ(BtHidUnauthorizedDrops() - drops0, 2u);

    // Authorized (bond authenticated / user-approved): keystrokes flow.
    EXPECT_TRUE(BtHidSetLinkAuthorized(acl, true));
    EXPECT_TRUE(BtHidLinkAuthorized(acl));
    EXPECT_TRUE(BtHidDeliverAttSdu(acl, kNotifyA, sizeof(kNotifyA), false));
    EXPECT_TRUE(g_kbd_events > 0u);
    (void)BtHidDeliverAttSdu(acl, kNotifyUp, sizeof(kNotifyUp), false);
    const u32 after_att = g_kbd_events;
    AclNotify(acl, kNotifyA, sizeof(kNotifyA), pkt, &n);
    BtHidDeliverAcl(pkt, n);
    EXPECT_TRUE(g_kbd_events > after_att);
    (void)BtHidDeliverAttSdu(acl, kNotifyUp, sizeof(kNotifyUp), false);

    // Revoked: dropped again.
    EXPECT_TRUE(BtHidSetLinkAuthorized(acl, false));
    g_kbd_events = 0u;
    EXPECT_FALSE(BtHidDeliverAttSdu(acl, kNotifyA, sizeof(kNotifyA), false));
    EXPECT_EQ(g_kbd_events, 0u);

    // Disconnect clears trust: a new link reusing the handle is untrusted.
    EXPECT_TRUE(BtHidSetLinkAuthorized(acl, true));
    BtHidUnregister(acl);
    EXPECT_FALSE(BtHidLinkAuthorized(acl));
    EXPECT_TRUE(BtHidRegisterLeKeyboard(acl, 0x002Au).has_value());
    EXPECT_FALSE(BtHidDeliverAttSdu(acl, kNotifyA, sizeof(kNotifyA), false));
    EXPECT_EQ(g_kbd_events, 0u);
    BtHidUnregister(acl);

    // Classic HIDP path is gated the same way.
    const u16 cacl = 0x0050u;
    EXPECT_TRUE(BtHidRegisterClassicKeyboard(cacl, 0x0045u).has_value());
    const u8 hidp[] = {0xA1, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
    EXPECT_FALSE(BtHidDeliverHidpSdu(cacl, 0x0045u, hidp, sizeof(hidp)));
    EXPECT_EQ(g_kbd_events, 0u);
    EXPECT_TRUE(BtHidSetLinkAuthorized(cacl, true));
    EXPECT_TRUE(BtHidDeliverHidpSdu(cacl, 0x0045u, hidp, sizeof(hidp)));
    EXPECT_TRUE(g_kbd_events > 0u);
    BtHidUnregister(cacl);

    // Authorization table is bounded and reports exhaustion.
    u32 granted = 0;
    for (u16 h = 0x0100u; h < 0x0100u + kBtHidMaxConnections + 2u; ++h)
    {
        if (BtHidSetLinkAuthorized(h, true))
            ++granted;
    }
    EXPECT_EQ(granted, kBtHidMaxConnections);
    for (u16 h = 0x0100u; h < 0x0100u + kBtHidMaxConnections + 2u; ++h)
        BtHidUnregister(h);

    // With enforcement off (protocol self-tests) delivery is unchanged.
    BtHidSetRequireAuthorizedInput(false);
    EXPECT_TRUE(BtHidRegisterLeKeyboard(acl, 0x002Au).has_value());
    g_kbd_events = 0u;
    EXPECT_TRUE(BtHidDeliverAttSdu(acl, kNotifyA, sizeof(kNotifyA), false));
    EXPECT_TRUE(g_kbd_events > 0u);
    BtHidUnregister(acl);
}

} // namespace

int main()
{
    TestAutoConnectPolicy();
    TestBondTrust();
    TestHidInputGate();
    return duetos_host_test::finish_main("bt_input_trust");
}
