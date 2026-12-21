#include "net/wireless/wnetif.h"

#include "crypto_host_shims.h"
#include "host_test_helper.h"
#include "net/stack.h"

#include <cstring>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::ErrorCode;
using duetos::net::Ipv4Address;
using duetos::net::MacAddress;
using duetos::net::NetTxFn;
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

} // namespace

int main()
{
    TestSuiteMapping();
    TestEncapDecapBothCiphersAndDirections();
    TestBindAndInjectReplay();
    TestTxTrampolineBoundsAndRebind();
    return ::duetos_host_test::finish_main("wnetif_cipher");
}
