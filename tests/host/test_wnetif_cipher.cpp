#include "net/wireless/wnetif.h"

#include "crypto_host_shims.h"
#include "host_test_helper.h"
#include "net/stack.h"

#include <cstring>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::ErrorCode;
using duetos::net::Ipv4Address;
using duetos::net::MacAddress;
using duetos::net::NetTxFn;
using duetos::net::wireless::CcmpProtect;
using duetos::net::wireless::GcmpProtect;
using duetos::net::wireless::kCcmpOverheadBytes;
using duetos::net::wireless::kGcmpOverheadBytes;
using duetos::net::wireless::kPackedSuiteCcmp128;
using duetos::net::wireless::kPackedSuiteGcmp128;
using duetos::net::wireless::kWNetif80211Hdr;
using duetos::net::wireless::kWNetifEthHdr;
using duetos::net::wireless::kWNetifMaxFrame;
using duetos::net::wireless::kWNetifSnapBytes;
using duetos::net::wireless::WirelessDevice;
using duetos::net::wireless::WNetifBind;
using duetos::net::wireless::WNetifCipher;
using duetos::net::wireless::WNetifCipherFromSuite;
using duetos::net::wireless::WNetifCtx;
using duetos::net::wireless::WNetifDecap;
using duetos::net::wireless::WNetifEncap;
using duetos::net::wireless::WNetifEncapGroup;
using duetos::net::wireless::WNetifInjectDecrypted;

u32 g_rx_calls = 0;
u32 g_last_rx_iface = 0;
u64 g_last_rx_len = 0;
u8 g_last_rx_buf[256] = {};
NetTxFn g_last_tx_fn = nullptr;
u32 g_tx_calls = 0;
u32 g_last_tx_len = 0;

} // namespace

namespace duetos::net
{
bool NetStackBindInterface(u32, MacAddress, Ipv4Address, NetTxFn tx)
{
    g_last_tx_fn = tx;
    return true;
}

void NetStackInjectRx(u32 iface_index, const void* frame, u64 len)
{
    ++g_rx_calls;
    g_last_rx_iface = iface_index;
    g_last_rx_len = len;
    if (frame != nullptr && len <= sizeof(g_last_rx_buf))
        std::memcpy(g_last_rx_buf, frame, static_cast<std::size_t>(len));
}
} // namespace duetos::net

namespace
{

void TestSuiteMapping()
{
    auto c = WNetifCipherFromSuite(kPackedSuiteCcmp128);
    EXPECT_TRUE(c.has_value());
    if (c.has_value())
        EXPECT_EQ(c.value(), WNetifCipher::Ccmp128);

    auto g = WNetifCipherFromSuite(kPackedSuiteGcmp128);
    EXPECT_TRUE(g.has_value());
    if (g.has_value())
        EXPECT_EQ(g.value(), WNetifCipher::Gcmp128);

    // Unsupported suites must fail closed.
    EXPECT_FALSE(WNetifCipherFromSuite(0x000FAC01u).has_value()); // WEP-40
    EXPECT_FALSE(WNetifCipherFromSuite(0x000FAC02u).has_value()); // TKIP
    EXPECT_FALSE(WNetifCipherFromSuite(0x000FAC09u).has_value()); // GCMP-256
    EXPECT_FALSE(WNetifCipherFromSuite(0x000FAC0Au).has_value()); // CCMP-256
    EXPECT_FALSE(WNetifCipherFromSuite(0x0050F204u).has_value()); // vendor OUI
}

void TestEncapDecapBothCiphersAndDirections()
{
    static const u8 kTk[16] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                               0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01};
    static const u8 kSta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    static const u8 kAp[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    static const u8 kPeer[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};

    const bool kDirs[2] = {false, true};
    for (u32 di = 0; di < 2u; ++di)
    {
        const bool from_ds = kDirs[di];
        u8 eth[60] = {};
        if (from_ds)
        {
            std::memcpy(eth, kSta, 6);
            std::memcpy(eth + 6, kPeer, 6);
        }
        else
        {
            std::memcpy(eth, kPeer, 6);
            std::memcpy(eth + 6, kSta, 6);
        }
        eth[12] = 0x08u;
        eth[13] = 0x00u;
        for (u32 i = kWNetifEthHdr; i < sizeof(eth); ++i)
            eth[i] = static_cast<u8>(i ^ 0x5Au);

        const u32 l3_len = static_cast<u32>(sizeof(eth)) - kWNetifEthHdr;

        u8 wire_ccmp[256] = {};
        u32 len_ccmp = 0;
        EXPECT_TRUE(WNetifEncap(kTk, WNetifCipher::Ccmp128, kSta, kAp, from_ds, 11u, eth, sizeof(eth), wire_ccmp,
                                sizeof(wire_ccmp), &len_ccmp)
                        .has_value());
        EXPECT_EQ(len_ccmp, kWNetif80211Hdr + kWNetifSnapBytes + l3_len + kCcmpOverheadBytes);

        u8 wire_gcmp[256] = {};
        u32 len_gcmp = 0;
        EXPECT_TRUE(WNetifEncap(kTk, WNetifCipher::Gcmp128, kSta, kAp, from_ds, 11u, eth, sizeof(eth), wire_gcmp,
                                sizeof(wire_gcmp), &len_gcmp)
                        .has_value());
        EXPECT_EQ(len_gcmp, kWNetif80211Hdr + kWNetifSnapBytes + l3_len + kGcmpOverheadBytes);
        EXPECT_EQ(len_gcmp - len_ccmp, static_cast<u32>(8u));

        // Round-trip both ciphers.
        u8 back[256] = {};
        u32 back_len = 0;
        u64 pn = 0;
        EXPECT_TRUE(WNetifDecap(kTk, WNetifCipher::Ccmp128, kSta, kAp, from_ds, wire_ccmp, len_ccmp, &pn, back,
                                sizeof(back), &back_len)
                        .has_value());
        EXPECT_EQ(pn, static_cast<u64>(11u));
        EXPECT_EQ(back_len, static_cast<u32>(sizeof(eth)));
        EXPECT_EQ(std::memcmp(back, eth, sizeof(eth)), 0);

        std::memset(back, 0, sizeof(back));
        EXPECT_TRUE(WNetifDecap(kTk, WNetifCipher::Gcmp128, kSta, kAp, from_ds, wire_gcmp, len_gcmp, &pn, back,
                                sizeof(back), &back_len)
                        .has_value());
        EXPECT_EQ(pn, static_cast<u64>(11u));
        EXPECT_EQ(back_len, static_cast<u32>(sizeof(eth)));
        EXPECT_EQ(std::memcmp(back, eth, sizeof(eth)), 0);

        // Cross-cipher mismatch must fail.
        EXPECT_FALSE(WNetifDecap(kTk, WNetifCipher::Gcmp128, kSta, kAp, from_ds, wire_ccmp, len_ccmp, &pn, back,
                                 sizeof(back), &back_len)
                         .has_value());
        EXPECT_FALSE(WNetifDecap(kTk, WNetifCipher::Ccmp128, kSta, kAp, from_ds, wire_gcmp, len_gcmp, &pn, back,
                                 sizeof(back), &back_len)
                         .has_value());

        // Opposite direction must fail.
        EXPECT_FALSE(WNetifDecap(kTk, WNetifCipher::Ccmp128, kSta, kAp, !from_ds, wire_ccmp, len_ccmp, &pn, back,
                                 sizeof(back), &back_len)
                         .has_value());

        // Tampered ciphertext must fail.
        wire_ccmp[kWNetif80211Hdr + 10u] ^= 0x01u;
        EXPECT_FALSE(WNetifDecap(kTk, WNetifCipher::Ccmp128, kSta, kAp, from_ds, wire_ccmp, len_ccmp, &pn, back,
                                 sizeof(back), &back_len)
                         .has_value());
    }

    // Invalid cipher enum rejected across encap/decap/bind.
    const auto kBogus = static_cast<WNetifCipher>(99u);
    u8 eth[32] = {};
    u8 wire[128] = {};
    u32 out_len = 0;
    u64 pn = 0;
    auto r1 = WNetifEncap(kTk, kBogus, kSta, kAp, false, 1u, eth, sizeof(eth), wire, sizeof(wire), &out_len);
    EXPECT_FALSE(r1.has_value());
    EXPECT_EQ(r1.error(), ErrorCode::Unsupported);
    auto r2 = WNetifDecap(kTk, kBogus, kSta, kAp, false, wire, sizeof(wire), &pn, eth, sizeof(eth), &out_len);
    EXPECT_FALSE(r2.has_value());
    EXPECT_EQ(r2.error(), ErrorCode::Unsupported);

    WirelessDevice wdev{};
    EXPECT_EQ(WNetifBind(&wdev, 1u, kSta, kAp, kTk, kBogus), nullptr);
}

void TestBindAndInjectReplay()
{
    static const u8 kTk[16] = {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                               0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40};
    static const u8 kSta[6] = {0x02, 0x01, 0x02, 0x03, 0x04, 0x05};
    static const u8 kAp[6] = {0x02, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5};
    WirelessDevice wdev{};

    u8 eth[48] = {};
    std::memcpy(eth, kSta, 6);
    std::memcpy(eth + 6, kAp, 6);
    eth[12] = 0x08u;
    eth[13] = 0x06u;
    for (u32 i = kWNetifEthHdr; i < sizeof(eth); ++i)
        eth[i] = static_cast<u8>(i);

    const WNetifCipher kCiphers[2] = {WNetifCipher::Ccmp128, WNetifCipher::Gcmp128};
    for (u32 ci = 0; ci < 2u; ++ci)
    {
        const WNetifCipher cipher = kCiphers[ci];
        g_rx_calls = 0;
        const u32 iface = (cipher == WNetifCipher::Ccmp128) ? 2u : 3u;
        WNetifCtx* ctx = WNetifBind(&wdev, iface, kSta, kAp, kTk, cipher);
        EXPECT_NE(ctx, nullptr);
        if (ctx == nullptr)
            continue;
        EXPECT_EQ(ctx->cipher, cipher);

        u8 wire[256] = {};
        u32 wire_len = 0;
        EXPECT_TRUE(
            WNetifEncap(kTk, cipher, kSta, kAp, /*from_ds=*/true, 5u, eth, sizeof(eth), wire, sizeof(wire), &wire_len)
                .has_value());
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, wire_len).has_value());
        EXPECT_EQ(ctx->rx_frames, static_cast<u64>(1u));
        EXPECT_EQ(ctx->rx_pn_seen, static_cast<u64>(5u));
        EXPECT_EQ(g_rx_calls, static_cast<u32>(1u));
        EXPECT_EQ(g_last_rx_iface, iface);
        EXPECT_EQ(g_last_rx_len, static_cast<u64>(sizeof(eth)));
        EXPECT_EQ(std::memcmp(g_last_rx_buf, eth, sizeof(eth)), 0);

        // Replay of PN=5 must fail and count rx_replays.
        EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, wire_len).has_value());
        EXPECT_EQ(ctx->rx_replays, static_cast<u64>(1u));
        EXPECT_EQ(g_rx_calls, static_cast<u32>(1u));

        // Tampered frame must fail and count rx_auth_fail.
        wire[wire_len - 1u] ^= 0x80u;
        EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, wire_len).has_value());
        EXPECT_EQ(ctx->rx_auth_fail, static_cast<u64>(1u));
    }
}

void TestTxTrampolineBoundsAndRebind()
{
    static const u8 kTk1[16] = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                                0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0};
    static const u8 kTk2[16] = {0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
                                0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60};
    static const u8 kSta[6] = {0x02, 0x21, 0x22, 0x23, 0x24, 0x25};
    static const u8 kAp[6] = {0x02, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5};

    WirelessDevice wdev{};
    wdev.ops.SendDataFrame = [](WirelessDevice*, const u8*, u32 len) -> duetos::core::Result<void>
    {
        ++g_tx_calls;
        g_last_tx_len = len;
        return {};
    };

    g_last_tx_fn = nullptr;
    g_tx_calls = 0;
    g_last_tx_len = 0;
    WNetifCtx* ctx = WNetifBind(&wdev, 2u, kSta, kAp, kTk1, WNetifCipher::Ccmp128);
    EXPECT_NE(ctx, nullptr);
    EXPECT_NE(g_last_tx_fn, nullptr);
    if (ctx == nullptr || g_last_tx_fn == nullptr)
        return;

    const u8 dummy[64] = {};
    EXPECT_TRUE(g_last_tx_fn(2u, dummy, sizeof(dummy)));
    EXPECT_EQ(g_tx_calls, static_cast<u32>(1u));
    EXPECT_EQ(g_last_tx_len, static_cast<u32>(sizeof(dummy)));

    // Null frame, len > kWNetifMaxFrame, and 64-bit truncation trap MUST fail closed.
    EXPECT_FALSE(g_last_tx_fn(2u, nullptr, sizeof(dummy)));
    EXPECT_FALSE(g_last_tx_fn(2u, dummy, static_cast<u64>(kWNetifMaxFrame) + 1ull));
    EXPECT_FALSE(g_last_tx_fn(2u, dummy, (1ull << 32) | 64ull));
    EXPECT_EQ(g_tx_calls, static_cast<u32>(1u));

    // Re-binding the same interface replaces the TK and resets cipher/replay state.
    WNetifCtx* ctx2 = WNetifBind(&wdev, 2u, kSta, kAp, kTk2, WNetifCipher::Gcmp128);
    EXPECT_EQ(ctx2, ctx);
    EXPECT_EQ(ctx2->cipher, WNetifCipher::Gcmp128);
    EXPECT_EQ(std::memcmp(ctx2->tk, kTk2, 16u), 0);
}

// ---------------------------------------------------------------------------
// Group-addressed frames from the AP (IEEE 802.11-2020 12.5.3.4): decrypted
// with the GTK the Key ID names, against that key's own replay counter.
// ---------------------------------------------------------------------------
constexpr u8 kGrpSta[6] = {0x02, 0x31, 0x32, 0x33, 0x34, 0x35};
constexpr u8 kGrpAp[6] = {0x02, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5};
constexpr u8 kGrpPeer[6] = {0x02, 0x99, 0x98, 0x97, 0x96, 0x95};
constexpr u8 kBroadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
constexpr u8 kGrpTk[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
constexpr u8 kGtkA[16] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                          0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
constexpr u8 kGtkB[16] = {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
                          0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF};
constexpr u8 kZeroRsc[8] = {};

// The AP's side of the link, built from the cipher primitives alone so the
// test does not depend on the encapsulation helpers it checks. The MSDU is an
// ARP request ("who has ... tell ..."); its bytes do not matter to the netif.
u32 ApFrame(WNetifCipher cipher, const u8 key[16], u8 key_id, const u8 a1[6], const u8 a3[6], u64 pn, u8 (&wire)[256],
            bool more_fragments = false, u16 sequence_control = 0)
{
    u8 hdr[kWNetif80211Hdr] = {0x08, 0x42}; // Data, Protected | FromDS
    hdr[1] = static_cast<u8>(hdr[1] | (more_fragments ? 0x04u : 0u));
    hdr[22] = static_cast<u8>(sequence_control);
    hdr[23] = static_cast<u8>(sequence_control >> 8u);
    std::memcpy(hdr + 4, a1, 6);
    std::memcpy(hdr + 10, kGrpAp, 6);
    std::memcpy(hdr + 16, a3, 6);
    u8 msdu[36] = {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01};
    std::memcpy(msdu + 16, a3, 6);
    std::memcpy(wire, hdr, sizeof(hdr));
    u32 body = 0;
    auto r = (cipher == WNetifCipher::Ccmp128) ? CcmpProtect(key, hdr, sizeof(hdr), pn, msdu, sizeof(msdu),
                                                             wire + sizeof(hdr), sizeof(wire) - sizeof(hdr), &body)
                                               : GcmpProtect(key, kGrpAp, pn, hdr, sizeof(hdr), msdu, sizeof(msdu),
                                                             wire + sizeof(hdr), sizeof(wire) - sizeof(hdr), &body);
    EXPECT_TRUE(r.has_value());
    // The Key ID (bits 6..7 of the KeyId octet) is outside AAD and nonce.
    wire[sizeof(hdr) + 3u] = static_cast<u8>(wire[sizeof(hdr) + 3u] | (key_id << 6u));
    return static_cast<u32>(sizeof(hdr)) + body;
}

bool InstallGtk(WNetifCtx* ctx, u8 key_id, const u8 gtk[16], WNetifCipher cipher, const u8 rsc[8])
{
    return WNetifInstallGroupKey(ctx, key_id, gtk, cipher, rsc).has_value();
}

// The AP-side helper the software access point uses produces the same frame.
void TestEncapGroupMatchesTheWireFormat()
{
    const u8 l3[28] = {0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x99, 0x98, 0x97, 0x96, 0x95};
    u8 eth[42] = {};
    std::memcpy(eth, kBroadcast, 6);
    std::memcpy(eth + 6, kGrpPeer, 6);
    eth[12] = 0x08u;
    eth[13] = 0x06u;
    std::memcpy(eth + 14, l3, sizeof(l3));
    for (const WNetifCipher cipher : {WNetifCipher::Ccmp128, WNetifCipher::Gcmp128})
    {
        u8 want[256] = {};
        u8 got[256] = {};
        const u32 want_len = ApFrame(cipher, kGtkA, 2u, kBroadcast, kGrpPeer, 77u, want);
        u32 got_len = 0;
        EXPECT_TRUE(
            WNetifEncapGroup(kGtkA, 2u, cipher, kGrpAp, 77u, eth, sizeof(eth), got, sizeof(got), &got_len).has_value());
        EXPECT_EQ(got_len, want_len);
        EXPECT_EQ(std::memcmp(got, want, want_len), 0);

        // Neither helper takes the other one's frames.
        EXPECT_FALSE(WNetifEncap(kGrpTk, cipher, kGrpSta, kGrpAp, /*from_ds=*/true, 1u, eth, sizeof(eth), got,
                                 sizeof(got), &got_len)
                         .has_value());
        EXPECT_FALSE(
            WNetifEncapGroup(kGtkA, 0u, cipher, kGrpAp, 1u, eth, sizeof(eth), got, sizeof(got), &got_len).has_value());
        std::memcpy(eth, kGrpSta, 6);
        EXPECT_FALSE(
            WNetifEncapGroup(kGtkA, 1u, cipher, kGrpAp, 1u, eth, sizeof(eth), got, sizeof(got), &got_len).has_value());
        std::memcpy(eth, kBroadcast, 6);
    }
}

void TestGroupFramesFromAp()
{
    WirelessDevice wdev{};
    const WNetifCipher kCiphers[2] = {WNetifCipher::Ccmp128, WNetifCipher::Gcmp128};
    for (const WNetifCipher cipher : kCiphers)
    {
        WNetifCtx* ctx = WNetifBind(&wdev, 2u, kGrpSta, kGrpAp, kGrpTk, cipher);
        EXPECT_NE(ctx, nullptr);
        if (ctx == nullptr)
            return;
        EXPECT_TRUE(InstallGtk(ctx, 1u, kGtkA, cipher, kZeroRsc));
        g_rx_calls = 0;
        u8 wire[256] = {};

        // A broadcast ARP request from a peer behind the AP reaches the stack
        // as an 802.3 broadcast from that peer.
        u32 len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpPeer, 100u, wire);
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(g_rx_calls, 1u);
        EXPECT_EQ(g_last_rx_len, static_cast<u64>(14u + 28u));
        EXPECT_EQ(std::memcmp(g_last_rx_buf, kBroadcast, 6), 0);
        EXPECT_EQ(std::memcmp(g_last_rx_buf + 6, kGrpPeer, 6), 0);
        EXPECT_EQ(g_last_rx_buf[12], static_cast<u8>(0x08u));
        EXPECT_EQ(g_last_rx_buf[13], static_cast<u8>(0x06u));
        EXPECT_EQ(ctx->rx_auth_fail, static_cast<u64>(0u));

        // Multicast takes the same path.
        const u8 mdns[6] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB};
        len = ApFrame(cipher, kGtkA, 1u, mdns, kGrpPeer, 101u, wire);
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(g_rx_calls, 2u);
        EXPECT_EQ(std::memcmp(g_last_rx_buf, mdns, 6), 0);

        // Replayed group frame: refused and counted.
        EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(ctx->rx_replays, static_cast<u64>(1u));
        EXPECT_EQ(g_rx_calls, 2u);

        // The two counters are separate: a unicast PN below the group PN is new.
        len = ApFrame(cipher, kGrpTk, 0u, kGrpSta, kGrpPeer, 5u, wire);
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(g_rx_calls, 3u);
        EXPECT_EQ(ctx->rx_pn_seen, static_cast<u64>(5u));

        // Our own broadcast, relayed back by the AP, is not a frame for us.
        len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpSta, 102u, wire);
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(g_rx_calls, 3u);
        EXPECT_EQ(ctx->rx_auth_fail, static_cast<u64>(0u));

        // Rekey: Key ID 2 is unknown until its GTK is installed; Key ID 1 keeps
        // working beside it for the frames still queued under the old key.
        len = ApFrame(cipher, kGtkB, 2u, kBroadcast, kGrpPeer, 1u, wire);
        EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_TRUE(InstallGtk(ctx, 2u, kGtkB, cipher, kZeroRsc));
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpPeer, 103u, wire);
        EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(g_rx_calls, 5u);
    }
}

// There is no reassembly, so a genuine fragment must not pass for a whole frame (the ciphers authenticate it as is).
void TestFragmentsAreRefused()
{
    WirelessDevice wdev{};
    for (const WNetifCipher cipher : {WNetifCipher::Ccmp128, WNetifCipher::Gcmp128})
    {
        WNetifCtx* ctx = WNetifBind(&wdev, 2u, kGrpSta, kGrpAp, kGrpTk, cipher);
        EXPECT_NE(ctx, nullptr);
        if (ctx == nullptr)
            return;
        EXPECT_TRUE(InstallGtk(ctx, 1u, kGtkA, cipher, kZeroRsc));
        g_rx_calls = 0;
        u8 wire[256] = {};
        u64 pn = 1;
        struct Case
        {
            bool more;
            u16 sequence_control; // fragment number in bits 0..3, sequence number above
            bool whole;
        };
        const Case kCases[] = {{true, 0x0000, false},  {true, 0x0001, false},  {false, 0x0001, false},
                               {false, 0x0008, false}, {false, 0x000F, false}, {false, 0xFFFF, false},
                               {false, 0x0010, true},  {false, 0xFFF0, true}};
        u32 delivered = 0;
        for (const Case& c : kCases)
        {
            u32 len = ApFrame(cipher, kGrpTk, 0u, kGrpSta, kGrpPeer, pn, wire, c.more, c.sequence_control);
            u8 eth[256] = {};
            u32 eth_len = 0;
            u64 seen = 0;
            EXPECT_EQ(WNetifDecap(kGrpTk, cipher, kGrpSta, kGrpAp, true, wire, len, &seen, eth, sizeof(eth), &eth_len)
                          .has_value(),
                      c.whole);
            EXPECT_EQ(WNetifInjectDecrypted(ctx, wire, len).has_value(), c.whole);
            len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpPeer, pn, wire, c.more, c.sequence_control);
            EXPECT_EQ(WNetifInjectDecrypted(ctx, wire, len).has_value(), c.whole);
            delivered += c.whole ? 2u : 0u;
            EXPECT_EQ(g_rx_calls, delivered);
            ++pn;
        }
    }
}

void TestGroupKeyMisuseRefused()
{
    WirelessDevice wdev{};
    const WNetifCipher cipher = WNetifCipher::Ccmp128;
    WNetifCtx* ctx = WNetifBind(&wdev, 2u, kGrpSta, kGrpAp, kGrpTk, cipher);
    EXPECT_NE(ctx, nullptr);
    if (ctx == nullptr)
        return;
    const u8 rsc[8] = {10, 0, 0, 0, 0, 0, 0, 0};
    EXPECT_TRUE(InstallGtk(ctx, 1u, kGtkA, cipher, rsc));
    g_rx_calls = 0;
    u8 wire[256] = {};

    struct Case
    {
        const u8* key;
        u8 key_id;
        const u8* a1;
    };
    // Group frame under the pairwise key, unicast frame under the GTK, and a
    // unicast frame under the right key but a group Key ID.
    const Case kCases[] = {
        {kGrpTk, 0u, kBroadcast}, {kGrpTk, 1u, kBroadcast}, {kGtkA, 0u, kBroadcast},
        {kGtkA, 0u, kGrpSta},     {kGtkA, 1u, kGrpSta},     {kGrpTk, 1u, kGrpSta},
    };
    for (const Case& c : kCases)
    {
        const u64 fails = ctx->rx_auth_fail;
        const u32 len = ApFrame(cipher, c.key, c.key_id, c.a1, kGrpPeer, 50u, wire);
        EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
        EXPECT_EQ(ctx->rx_auth_fail, fails + 1u);
    }
    EXPECT_EQ(g_rx_calls, 0u);

    // The key's receive sequence counter is the floor: what the AP sent before
    // we joined is a replay for us.
    u32 len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpPeer, 10u, wire);
    EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_EQ(ctx->rx_replays, static_cast<u64>(1u));
    len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpPeer, 11u, wire);
    EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_EQ(g_rx_calls, 1u);

    // Installing the same key again (repeated handshake message), even under
    // another Key ID, must not reopen the window.
    EXPECT_TRUE(InstallGtk(ctx, 1u, kGtkA, cipher, kZeroRsc));
    EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_TRUE(InstallGtk(ctx, 2u, kGtkA, cipher, kZeroRsc));
    len = ApFrame(cipher, kGtkA, 2u, kBroadcast, kGrpPeer, 11u, wire);
    EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_EQ(g_rx_calls, 1u);

    // A key is good for one Key ID, the latest: the ID is not authenticated,
    // so with two of them a frame would pass once under each.
    len = ApFrame(cipher, kGtkA, 2u, kBroadcast, kGrpPeer, 12u, wire);
    EXPECT_TRUE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_EQ(g_rx_calls, 2u);
    wire[kWNetif80211Hdr + 3u] = static_cast<u8>((wire[kWNetif80211Hdr + 3u] & 0x3Fu) | (1u << 6));
    EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_EQ(g_rx_calls, 2u);
    g_rx_calls = 1;

    // Key ID 0 is the pairwise key's, 4 does not exist.
    EXPECT_FALSE(InstallGtk(ctx, 0u, kGtkB, cipher, kZeroRsc));
    EXPECT_FALSE(InstallGtk(ctx, 4u, kGtkB, cipher, kZeroRsc));
    EXPECT_EQ(std::memcmp(ctx->tk, kGrpTk, 16), 0);

    // A new association starts without group keys.
    ctx = WNetifBind(&wdev, 2u, kGrpSta, kGrpAp, kGrpTk, cipher);
    EXPECT_NE(ctx, nullptr);
    len = ApFrame(cipher, kGtkA, 1u, kBroadcast, kGrpPeer, 200u, wire);
    EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, len).has_value());
    EXPECT_EQ(g_rx_calls, 1u);

    // Too short to hold a header and a Key ID.
    EXPECT_FALSE(WNetifInjectDecrypted(ctx, wire, kWNetif80211Hdr + 3u).has_value());
}

} // namespace

int main()
{
    TestSuiteMapping();
    TestEncapDecapBothCiphersAndDirections();
    TestBindAndInjectReplay();
    TestTxTrampolineBoundsAndRebind();
    TestEncapGroupMatchesTheWireFormat();
    TestGroupFramesFromAp();
    TestFragmentsAreRefused();
    TestGroupKeyMisuseRefused();
    return ::duetos_host_test::finish_main("wnetif_cipher");
}
