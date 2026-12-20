// tests/host/test_net_wireguard_bbr_nat_wave16.cpp
//
// Wave 16 Track 3 host regression test suite covering:
//   1. Freestanding RFC 8439 ChaCha20-Poly1305, HChaCha20, and XChaCha20-Poly1305.
//   2. Freestanding RFC 7693 BLAKE2s-256, keyed MAC, HMAC-BLAKE2s, and WireGuard KDF1/2/3.
//   3. WireGuard Noise_IKpsk2 tunnel engine (Type 1/2/3/4, PSK, TAI64N replay,
//      64-bit sliding anti-replay window, AllowedIPs IPv4/IPv6 LPM, cookie challenge,
//      session rotation / rekey timers).
//   4. Integer-only TCP BBR v1 congestion control (Startup -> Drain -> ProbeBw -> ProbeRtt,
//      windowed max-BW filter, 8-phase gain cycle, fixed-point Q8 pacing/BDP/cwnd).
//   5. Stateful NAT / Conntrack (SNAT/DNAT TCP/UDP/ICMP, RFC 1624 incremental checksums,
//      port-pool allocation & exhaustion, loopback/non-routable guards, idle-timeout GC).

#include "host_test_helper.h"

#include "crypto/blake2s.h"
#include "crypto/chacha20_poly1305.h"
#include "crypto/wipe.h"
#include "crypto/x25519.h"
#include "crypto_host_shims.h"
#include "net/firewall.h"
#include "net/nat.h"
#include "net/stack.h"
#include "net/tcp_bbr.h"
#include "net/wireguard.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"

#include <cstring>

namespace
{

duetos::u64 g_fake_ticks = 1000;
duetos::u64 g_prng_state = 0xD0E70516CAFEBABEULL;

duetos::u64 NextPrng()
{
    duetos::u64 x = g_prng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_prng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

} // namespace

// Host shims for kernel-only primitives referenced by wireguard.cpp and nat.cpp.
namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    lock.owner_cpu = 0;
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    lock.owner_cpu = 0xFFFFFFFFu;
}

} // namespace duetos::sync

namespace duetos::time
{

u64 TickCount()
{
    return g_fake_ticks;
}

} // namespace duetos::time

namespace duetos::core
{

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr || len == 0)
        return;
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = static_cast<u8>(NextPrng() & 0xFFu);
}

u64 RandomU64()
{
    return NextPrng();
}

bool RandomIsSeeded()
{
    return true;
}

} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::crypto;
using namespace duetos::net;

bool BytesEq(const u8* a, const u8* b, u64 len)
{
    for (u64 i = 0; i < len; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

u16 LoadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | static_cast<u16>(p[1]));
}

void StoreBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

u16 RefIpv4Checksum(const u8* hdr, u32 ihl)
{
    u32 sum = 0;
    for (u32 i = 0; i + 1 < ihl; i += 2)
    {
        if (i == 10u)
            continue;
        sum += (static_cast<u32>(hdr[i]) << 8) | hdr[i + 1];
    }
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u16>(~sum & 0xFFFFu);
}

u16 RefTcpUdpChecksum(Ipv4Address src, Ipv4Address dst, u8 proto, const u8* l4, u64 l4_len)
{
    u32 sum = 0;
    sum += (static_cast<u32>(src.octets[0]) << 8) | src.octets[1];
    sum += (static_cast<u32>(src.octets[2]) << 8) | src.octets[3];
    sum += (static_cast<u32>(dst.octets[0]) << 8) | dst.octets[1];
    sum += (static_cast<u32>(dst.octets[2]) << 8) | dst.octets[3];
    sum += proto;
    sum += static_cast<u32>(l4_len);
    for (u64 i = 0; i + 1 < l4_len; i += 2)
        sum += (static_cast<u32>(l4[i]) << 8) | l4[i + 1];
    if ((l4_len & 1u) != 0)
        sum += static_cast<u32>(l4[l4_len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    u16 res = static_cast<u16>(~sum & 0xFFFFu);
    if (proto == kIpProtoUdp && res == 0u)
        res = 0xFFFFu;
    return res;
}

u16 RefIcmpChecksum(const u8* icmp, u64 len)
{
    u32 sum = 0;
    for (u64 i = 0; i + 1 < len; i += 2)
    {
        if (i == 2u)
            continue;
        sum += (static_cast<u32>(icmp[i]) << 8) | icmp[i + 1];
    }
    if ((len & 1u) != 0)
        sum += static_cast<u32>(icmp[len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u16>(~sum & 0xFFFFu);
}

// =========================================================================
// 1. RFC 8439 ChaCha20-Poly1305 & HChaCha20 / XChaCha20-Poly1305 KATs
// =========================================================================

void TestChaCha20Poly1305()
{
    // RFC 8439 §2.3.2 ChaCha20 block function test vector (counter = 1).
    {
        static constexpr u8 kKey[32] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        };
        static constexpr u8 kNonce[12] = {
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4A, 0x00, 0x00, 0x00, 0x00,
        };
        static constexpr u8 kWant[64] = {
            0x10, 0xF1, 0xE7, 0xE4, 0xD1, 0x3B, 0x59, 0x15, 0x50, 0x0F, 0xDD, 0x1F, 0xA3, 0x20, 0x71, 0xC4,
            0xC7, 0xD1, 0xF4, 0xC7, 0x33, 0xC0, 0x68, 0x03, 0x04, 0x22, 0xAA, 0x9A, 0xC3, 0xD4, 0x6C, 0x4E,
            0xD2, 0x82, 0x64, 0x46, 0x07, 0x9F, 0xAA, 0x09, 0x14, 0xC2, 0xD7, 0x05, 0xD9, 0x8B, 0x02, 0xA2,
            0xB5, 0x12, 0x9C, 0xD1, 0xDE, 0x16, 0x4E, 0xB9, 0xCB, 0xD0, 0x83, 0xE8, 0xA2, 0x50, 0x3C, 0x4E,
        };
        u8 out[64]{};
        ChaCha20Block(kKey, 1u, kNonce, out);
        EXPECT_TRUE(BytesEq(out, kWant, sizeof(kWant)));
    }

    // RFC 8439 §2.5.2 Poly1305 test vector.
    {
        static constexpr u8 kOtk[32] = {
            0x85, 0xD6, 0xBE, 0x78, 0x57, 0x55, 0x6D, 0x33, 0x7F, 0x44, 0x52, 0xFE, 0x42, 0xD5, 0x06, 0xA8,
            0x01, 0x03, 0x80, 0x8A, 0xFB, 0x0D, 0xB2, 0xFD, 0x4A, 0xBF, 0xF6, 0xAF, 0x41, 0x49, 0xF5, 0x1B,
        };
        static constexpr char kMsg[] = "Cryptographic Forum Research Group";
        static constexpr u8 kWantTag[16] = {
            0xA8, 0x06, 0x1D, 0xC1, 0x30, 0x51, 0x36, 0xC6, 0xC2, 0x2B, 0x8B, 0xAF, 0x0C, 0x01, 0x27, 0xA9,
        };
        u8 tag[16]{};
        Poly1305Mac(kOtk, reinterpret_cast<const u8*>(kMsg), sizeof(kMsg) - 1, tag);
        EXPECT_TRUE(BytesEq(tag, kWantTag, sizeof(kWantTag)));
    }

    // RFC 8439 §2.8.2 AEAD seal/open + tamper leaves pt_out untouched + in-place + empty PT.
    {
        static constexpr u8 kKey[32] = {
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
        };
        static constexpr u8 kNonce[12] = {
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        };
        static constexpr u8 kAad[12] = {
            0x50, 0x51, 0x52, 0x53, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
        };
        static constexpr char kPt[] =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen "
            "would be it.";
        static constexpr u64 kPtLen = sizeof(kPt) - 1;
        static constexpr u8 kWantTag[16] = {
            0x1A, 0xE1, 0x0B, 0x59, 0x4F, 0x09, 0xE2, 0x6A, 0x7E, 0x90, 0x2E, 0xCB, 0xD0, 0x60, 0x06, 0x91,
        };

        u8 buf[kPtLen];
        std::memcpy(buf, kPt, kPtLen);
        u8 tag[16]{};
        // In-place seal.
        EXPECT_TRUE(ChaCha20Poly1305Seal(kKey, kNonce, kAad, sizeof(kAad), buf, kPtLen, buf, tag));
        EXPECT_TRUE(BytesEq(tag, kWantTag, sizeof(kWantTag)));

        // Tampered AAD must fail without modifying sentinel output buffer.
        u8 bad_aad[12];
        std::memcpy(bad_aad, kAad, sizeof(kAad));
        bad_aad[5] ^= 0x40u;
        u8 sentinel[kPtLen];
        std::memset(sentinel, 0xCC, sizeof(sentinel));
        EXPECT_FALSE(ChaCha20Poly1305Open(kKey, kNonce, bad_aad, sizeof(bad_aad), buf, kPtLen, tag, sentinel));
        for (u64 i = 0; i < kPtLen; ++i)
            EXPECT_EQ(sentinel[i], 0xCCu);

        // In-place open.
        EXPECT_TRUE(ChaCha20Poly1305Open(kKey, kNonce, kAad, sizeof(kAad), buf, kPtLen, tag, buf));
        EXPECT_TRUE(BytesEq(buf, reinterpret_cast<const u8*>(kPt), kPtLen));

        // Empty plaintext with non-empty AAD.
        u8 empty_tag[16]{};
        EXPECT_TRUE(ChaCha20Poly1305Seal(kKey, kNonce, kAad, sizeof(kAad), nullptr, 0, nullptr, empty_tag));
        EXPECT_TRUE(ChaCha20Poly1305Open(kKey, kNonce, kAad, sizeof(kAad), nullptr, 0, empty_tag, nullptr));
        empty_tag[15] ^= 1u;
        EXPECT_FALSE(ChaCha20Poly1305Open(kKey, kNonce, kAad, sizeof(kAad), nullptr, 0, empty_tag, nullptr));
    }

    // Kernel SelfTest PASS line.
    g_crypto_serial.clear();
    ChaCha20Poly1305SelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[chacha20-poly1305-selftest] PASS") != std::string::npos);
}

// =========================================================================
// 2. RFC 7693 BLAKE2s-256, MAC, HMAC, and WireGuard KDF1/2/3 KATs
// =========================================================================

void TestBlake2s()
{
    static constexpr u8 kWantEmpty[32] = {
        0x69, 0x21, 0x7A, 0x30, 0x79, 0x90, 0x80, 0x94, 0xE1, 0x11, 0x21, 0xD0, 0x42, 0x35, 0x4A, 0x7C,
        0x1F, 0x55, 0xB6, 0x48, 0x2C, 0xA1, 0xA5, 0x1E, 0x1B, 0x25, 0x0D, 0xFD, 0x1E, 0xD0, 0xEE, 0xF9,
    };
    static constexpr u8 kWantAbc[32] = {
        0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B, 0xA3, 0x4E, 0xEB, 0x45, 0x2F,
        0x37, 0x45, 0x8B, 0x20, 0x9E, 0xD6, 0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C, 0x86, 0x67, 0x59, 0x82,
    };
    static constexpr u8 kWantMac16[16] = {
        0xC4, 0x4B, 0xC1, 0xA2, 0x01, 0xF2, 0xFF, 0x37, 0x4D, 0x10, 0xED, 0xA1, 0x52, 0x44, 0xAD, 0x8A,
    };
    static constexpr u8 kWantHmac[32] = {
        0x93, 0x22, 0x3B, 0x67, 0x8A, 0x78, 0xC2, 0x24, 0x89, 0x60, 0xDB, 0x5E, 0xB8, 0x7F, 0x1B, 0x9F,
        0x6C, 0x8E, 0x53, 0x99, 0xB2, 0x60, 0xC6, 0xCA, 0x85, 0xF9, 0x95, 0x30, 0x58, 0xA0, 0xE5, 0x8F,
    };

    u8 out[32]{};
    EXPECT_TRUE(Blake2sHash(nullptr, 0, out, 32));
    EXPECT_TRUE(BytesEq(out, kWantEmpty, 32));

    const u8 abc[3] = {'a', 'b', 'c'};
    EXPECT_TRUE(Blake2sHash(abc, 3, out, 32));
    EXPECT_TRUE(BytesEq(out, kWantAbc, 32));

    // Streaming across 64-byte block boundaries (exact 64B, 65B, 128B) must match one-shot.
    u8 msg[130];
    for (u32 i = 0; i < sizeof(msg); ++i)
        msg[i] = static_cast<u8>(i * 7u + 3u);
    const u64 test_lens[] = {64u, 65u, 128u, 130u};
    for (u64 len : test_lens)
    {
        u8 one_shot[32]{};
        u8 streamed[32]{};
        EXPECT_TRUE(Blake2sHash(msg, len, one_shot, 32));
        Blake2sCtx ctx{};
        EXPECT_TRUE(Blake2sInit(ctx, 32));
        for (u64 i = 0; i < len; ++i)
            Blake2sUpdate(ctx, msg + i, 1);
        Blake2sFinal(ctx, streamed);
        EXPECT_TRUE(BytesEq(one_shot, streamed, 32));
    }

    // Keyed BLAKE2s MAC (16-byte) and HMAC-BLAKE2s-256 against Python hashlib/hmac vectors.
    u8 key[32];
    for (u32 i = 0; i < 32; ++i)
        key[i] = static_cast<u8>(i);
    u8 mac16[16]{};
    static constexpr char kWgStr[] = "WireGuard";
    EXPECT_TRUE(Blake2sMac(key, 32, reinterpret_cast<const u8*>(kWgStr), sizeof(kWgStr) - 1, mac16, 16));
    EXPECT_TRUE(BytesEq(mac16, kWantMac16, 16));

    static constexpr char kNoiseStr[] = "Noise_IKpsk2";
    u8 hmac_out[32]{};
    Blake2sHmac(key, 32, reinterpret_cast<const u8*>(kNoiseStr), sizeof(kNoiseStr) - 1, hmac_out);
    EXPECT_TRUE(BytesEq(hmac_out, kWantHmac, 32));

    // Aliasing safety: Kdf2(ck, in, ck, k) must match non-aliased Kdf2.
    u8 ck_alias[32];
    u8 ck_sep[32];
    u8 k_alias[32];
    u8 k_sep[32];
    std::memcpy(ck_alias, key, 32);
    Blake2sKdf2(key, abc, 3, ck_sep, k_sep);
    Blake2sKdf2(ck_alias, abc, 3, ck_alias, k_alias);
    EXPECT_TRUE(BytesEq(ck_alias, ck_sep, 32));
    EXPECT_TRUE(BytesEq(k_alias, k_sep, 32));

    // Invalid parameter rejection.
    Blake2sCtx bad_ctx{};
    EXPECT_FALSE(Blake2sInit(bad_ctx, 0));
    EXPECT_FALSE(Blake2sInit(bad_ctx, 33));
    EXPECT_FALSE(Blake2sInit(bad_ctx, 32, key, 33));
    EXPECT_FALSE(Blake2sInit(bad_ctx, 32, nullptr, 16));

    g_crypto_serial.clear();
    Blake2sSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[blake2s-selftest] PASS") != std::string::npos);
}

// =========================================================================
// 3. WireGuard Noise_IKpsk2 Protocol Engine
// =========================================================================

void TestWireGuardReplayWindow()
{
    using namespace duetos::net::wireguard;

    ReplayWindow w{};
    ReplayWindowReset(w);

    // Counter 0 accepted once, duplicate rejected.
    EXPECT_TRUE(ReplayWindowCheck(w, 0));
    EXPECT_TRUE(ReplayWindowAccept(w, 0));
    EXPECT_FALSE(ReplayWindowCheck(w, 0));
    EXPECT_FALSE(ReplayWindowAccept(w, 0));

    // Jump to 100: window now covers [37..100].
    EXPECT_TRUE(ReplayWindowAccept(w, 100));
    EXPECT_FALSE(ReplayWindowCheck(w, 100));
    EXPECT_FALSE(ReplayWindowCheck(w, 36)); // too old (100 - 36 == 64)
    EXPECT_TRUE(ReplayWindowCheck(w, 37));  // oldest valid edge (100 - 37 == 63)
    EXPECT_TRUE(ReplayWindowAccept(w, 37));
    EXPECT_FALSE(ReplayWindowAccept(w, 37)); // duplicate edge rejected
    EXPECT_TRUE(ReplayWindowAccept(w, 75));
    EXPECT_FALSE(ReplayWindowAccept(w, 75));

    // Jump forward by > 64 resets bitmap cleanly.
    EXPECT_TRUE(ReplayWindowAccept(w, 500));
    EXPECT_FALSE(ReplayWindowCheck(w, 436));
    EXPECT_TRUE(ReplayWindowAccept(w, 437));

    // Near-wraparound counters rejected.
    EXPECT_FALSE(ReplayWindowCheck(w, kRejectAfterMessages));
    EXPECT_FALSE(ReplayWindowAccept(w, kRejectAfterMessages));
    EXPECT_FALSE(ReplayWindowCheck(w, 0xFFFFFFFFFFFFFFFFULL));
}

void TestWireGuardProtocol()
{
    using namespace duetos::net::wireguard;

    Reset();

    u8 priv_i[kWgKeyBytes];
    u8 priv_r[kWgKeyBytes];
    u8 psk[kWgKeyBytes];
    for (u32 i = 0; i < kWgKeyBytes; ++i)
    {
        priv_i[i] = static_cast<u8>(0x21u + i);
        priv_r[i] = static_cast<u8>(0x71u + i);
        psk[i] = static_cast<u8>(0xC1u + i);
    }

    const i32 if_i = CreateInterface(priv_i, 51820);
    const i32 if_r = CreateInterface(priv_r, 51821);
    EXPECT_TRUE(if_i >= 0 && if_r >= 0);

    u8 pub_i[kWgKeyBytes]{};
    u8 pub_r[kWgKeyBytes]{};
    EXPECT_TRUE(GetInterfacePublicKey(static_cast<u32>(if_i), pub_i));
    EXPECT_TRUE(GetInterfacePublicKey(static_cast<u32>(if_r), pub_r));

    const Ipv4Address ep_i = {{203, 0, 113, 10}};
    const Ipv4Address ep_r = {{203, 0, 113, 20}};
    const i32 peer_r = AddPeer(static_cast<u32>(if_i), pub_r, psk, ep_r, 51821);
    const i32 peer_i = AddPeer(static_cast<u32>(if_r), pub_i, psk, ep_i, 51820);
    EXPECT_TRUE(peer_r >= 0 && peer_i >= 0);

    // AllowedIPs IPv4 & IPv6 LPM tests with multiple peers on responder.
    u8 priv_other[kWgKeyBytes];
    u8 pub_other[kWgKeyBytes]{};
    for (u32 i = 0; i < kWgKeyBytes; ++i)
        priv_other[i] = static_cast<u8>(0x44u + i);
    X25519Base(pub_other, priv_other);
    const i32 peer_other = AddPeer(static_cast<u32>(if_r), pub_other, nullptr, {{203, 0, 113, 30}}, 51822);
    EXPECT_TRUE(peer_other >= 0);

    EXPECT_TRUE(AddAllowedIp4(static_cast<u32>(if_r), static_cast<u32>(peer_other), {{10, 0, 0, 0}}, 8));
    EXPECT_TRUE(AddAllowedIp4(static_cast<u32>(if_r), static_cast<u32>(peer_i), {{10, 0, 1, 0}}, 24));
    EXPECT_FALSE(AddAllowedIp4(static_cast<u32>(if_r), static_cast<u32>(peer_i), {{10, 0, 1, 0}}, 33));

    EXPECT_EQ(LookupAllowedIp4(static_cast<u32>(if_r), {{10, 0, 1, 42}}), peer_i);
    EXPECT_EQ(LookupAllowedIp4(static_cast<u32>(if_r), {{10, 0, 2, 42}}), peer_other);
    EXPECT_EQ(LookupAllowedIp4(static_cast<u32>(if_r), {{192, 168, 1, 1}}), -1);

    const Ipv6Address v6_broad = {{0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    const Ipv6Address v6_spec = {{0xFD, 0x00, 0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}};
    const Ipv6Address v6_other = {{0xFD, 0x00, 0x99, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    EXPECT_TRUE(AddAllowedIp6(static_cast<u32>(if_r), static_cast<u32>(peer_other), v6_broad, 16));
    EXPECT_TRUE(AddAllowedIp6(static_cast<u32>(if_r), static_cast<u32>(peer_i), v6_spec, 128));
    EXPECT_FALSE(AddAllowedIp6(static_cast<u32>(if_r), static_cast<u32>(peer_i), v6_spec, 129));
    EXPECT_EQ(LookupAllowedIp6(static_cast<u32>(if_r), v6_spec), peer_i);
    EXPECT_EQ(LookupAllowedIp6(static_cast<u32>(if_r), v6_other), peer_other);
    EXPECT_TRUE(PeerAllowsIp6(static_cast<u32>(if_r), static_cast<u32>(peer_i), v6_spec));
    EXPECT_FALSE(PeerAllowsIp6(static_cast<u32>(if_r), static_cast<u32>(peer_i), v6_other));

    // Under-load cookie challenge/response.
    EXPECT_TRUE(SetUnderLoad(static_cast<u32>(if_r), true));
    u8 init_pkt[kWgMsgInitiationBytes]{};
    u8 resp_pkt[kWgMsgResponseBytes]{};
    u8 cookie_pkt[kWgMsgCookieReplyBytes]{};
    u32 out_peer = 999;

    EXPECT_EQ(CreateInitiation(static_cast<u32>(if_i), static_cast<u32>(peer_r), 1000, init_pkt), WgStatus::Ok);
    EXPECT_EQ(ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 1000, &out_peer),
              WgStatus::CookieRequired);

    // Tampered MAC1 fails before cookie check.
    init_pkt[120] ^= 0xFFu;
    EXPECT_EQ(ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 1000, &out_peer),
              WgStatus::BadMac1);
    init_pkt[120] ^= 0xFFu;

    EXPECT_EQ(CreateCookieReply(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 1000, cookie_pkt),
              WgStatus::Ok);

    // Tampered cookie reply rejected.
    cookie_pkt[40] ^= 0x01u;
    EXPECT_EQ(
        ConsumeCookieReply(static_cast<u32>(if_i), static_cast<u32>(peer_r), cookie_pkt, sizeof(cookie_pkt), 1001),
        WgStatus::DecryptFailed);
    cookie_pkt[40] ^= 0x01u;

    EXPECT_EQ(
        ConsumeCookieReply(static_cast<u32>(if_i), static_cast<u32>(peer_r), cookie_pkt, sizeof(cookie_pkt), 1001),
        WgStatus::Ok);

    // Retry initiation with valid MAC2.
    EXPECT_EQ(CreateInitiation(static_cast<u32>(if_i), static_cast<u32>(peer_r), 1002, init_pkt), WgStatus::Ok);
    // Wrong source IP must fail MAC2.
    EXPECT_EQ(ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), {{203, 0, 113, 99}}, 51820, 1002,
                                &out_peer),
              WgStatus::BadMac2);
    // Right source IP succeeds.
    EXPECT_EQ(ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 1002, &out_peer),
              WgStatus::Ok);
    EXPECT_EQ(out_peer, static_cast<u32>(peer_i));

    // Replaying exact same initiation fails TAI64N monotonicity.
    EXPECT_EQ(ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 1003, &out_peer),
              WgStatus::BadTimestamp);

    // Complete handshake response.
    EXPECT_EQ(CreateResponse(static_cast<u32>(if_r), static_cast<u32>(peer_i), 1003, resp_pkt), WgStatus::Ok);
    EXPECT_EQ(ConsumeResponse(static_cast<u32>(if_i), resp_pkt, sizeof(resp_pkt), ep_r, 51821, 1004, &out_peer),
              WgStatus::Ok);
    EXPECT_EQ(out_peer, static_cast<u32>(peer_r));
    EXPECT_TRUE(PeerHasActiveSession(static_cast<u32>(if_i), static_cast<u32>(peer_r)));

    // Bidirectional transport: IPv6 inner packet from Initiator -> Responder (promotes Responder's next->current).
    u8 inner_v6[44]{};
    inner_v6[0] = 0x60;
    for (u32 i = 0; i < 16; ++i)
        inner_v6[8 + i] = v6_spec.octets[i];
    inner_v6[40] = 'W';
    inner_v6[41] = 'G';
    inner_v6[42] = 'V';
    inner_v6[43] = '6';

    u8 wire[128]{};
    u8 plain[128]{};
    u64 wire_len = 0;
    u64 plain_len = 0;
    EXPECT_EQ(EncryptTransport(static_cast<u32>(if_i), static_cast<u32>(peer_r), inner_v6, sizeof(inner_v6), 1005, wire,
                               sizeof(wire), &wire_len),
              WgStatus::Ok);
    EXPECT_EQ(DecryptTransportRouted(static_cast<u32>(if_r), wire, wire_len, 1005, plain, sizeof(plain), &plain_len,
                                     &out_peer),
              WgStatus::Ok);
    EXPECT_EQ(plain_len, sizeof(inner_v6));
    EXPECT_TRUE(BytesEq(plain, inner_v6, sizeof(inner_v6)));
    EXPECT_TRUE(PeerHasActiveSession(static_cast<u32>(if_r), static_cast<u32>(peer_i)));

    // Duplicate packet rejected by anti-replay window.
    EXPECT_EQ(DecryptTransportRouted(static_cast<u32>(if_r), wire, wire_len, 1006, plain, sizeof(plain), &plain_len,
                                     &out_peer),
              WgStatus::ReplayRejected);

    // Responder -> Initiator empty keepalive + normal message.
    EXPECT_EQ(EncryptTransport(static_cast<u32>(if_r), static_cast<u32>(peer_i), nullptr, 0, 1006, wire, sizeof(wire),
                               &wire_len),
              WgStatus::Ok);
    EXPECT_EQ(wire_len, static_cast<u64>(kWgMsgTransportHeaderBytes + kWgTagBytes));
    EXPECT_EQ(
        DecryptTransport(static_cast<u32>(if_i), wire, wire_len, 1006, plain, sizeof(plain), &plain_len, &out_peer),
        WgStatus::Ok);
    EXPECT_EQ(plain_len, 0ULL);

    // Rekey timer at 120s sets needs_rekey; reject timer at 180s wipes keypair.
    EXPECT_FALSE(PeerNeedsRekey(static_cast<u32>(if_i), static_cast<u32>(peer_r)));
    TimerTick(1004 + kRekeyAfterTimeTicks);
    EXPECT_TRUE(PeerNeedsRekey(static_cast<u32>(if_i), static_cast<u32>(peer_r)));
    TimerTick(1004 + kRejectAfterTimeTicks + 1);
    EXPECT_FALSE(PeerHasActiveSession(static_cast<u32>(if_i), static_cast<u32>(peer_r)));
    EXPECT_EQ(EncryptTransport(static_cast<u32>(if_i), static_cast<u32>(peer_r), inner_v6, sizeof(inner_v6),
                               1004 + kRejectAfterTimeTicks + 1, wire, sizeof(wire), &wire_len),
              WgStatus::KeyExpired);

    // Kernel SelfTest PASS line.
    g_crypto_serial.clear();
    WireGuardSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[wireguard-selftest] PASS") != std::string::npos);
}

// =========================================================================
// 4. TCP BBR v1 Congestion Control
// =========================================================================

void TestTcpBbr()
{
    using namespace duetos::net::tcp;

    // Fixed-point pacing rate & BDP math.
    EXPECT_EQ(BbrComputePacingRate(1'000'000ULL, kBbrGainScale), 1'000'000ULL);
    EXPECT_EQ(BbrComputePacingRate(1'000'000ULL, 320u), 1'250'000ULL); // 5/4
    EXPECT_EQ(BbrComputePacingRate(1'000'000ULL, 192u), 750'000ULL);   // 3/4
    EXPECT_EQ(BbrComputeBdp(1'000'000ULL, 10u), 100'000u);             // 1 MB/s * 100 ms = 100 KB

    // Windowed max-BW filter expires old peak after > kBbrBwWindowRtts rounds.
    {
        BbrMaxFilter f{};
        EXPECT_EQ(BbrMaxFilterUpdate(f, 1, 500'000ULL, 10), 500'000ULL);
        EXPECT_EQ(BbrMaxFilterUpdate(f, 5, 200'000ULL, 10), 500'000ULL);
        EXPECT_EQ(BbrMaxFilterUpdate(f, 8, 300'000ULL, 10), 500'000ULL);
        // Round 12: dt = 12 - 1 = 11 > 10 -> old 500k peak expires, 300k takes over.
        EXPECT_EQ(BbrMaxFilterUpdate(f, 12, 250'000ULL, 10), 300'000ULL);
    }

    // Full Startup -> Drain -> ProbeBw (full 8-phase wrap) -> ProbeRtt -> ProbeBw cycle.
    constexpr u32 kMss = 1460u;
    BbrState bbr{};
    BbrInit(bbr, kMss, 1000);
    u32 cwnd = 10u * kMss;
    u64 now = 1000;

    EXPECT_EQ(bbr.mode, BbrMode::Startup);
    EXPECT_EQ(bbr.pacing_gain, kBbrHighGain);

    // Growing bandwidth stays in Startup.
    now += 10;
    cwnd = BbrOnAck(bbr, BbrRateSample{10'000u, 10u, 10u, 10'000u, kMss, false, false}, cwnd, now);
    EXPECT_EQ(bbr.mode, BbrMode::Startup);
    EXPECT_EQ(bbr.btl_bw_bps, 100'000ULL);

    now += 10;
    cwnd = BbrOnAck(bbr, BbrRateSample{20'000u, 10u, 10u, 20'000u, kMss, false, false}, cwnd, now);
    EXPECT_EQ(bbr.mode, BbrMode::Startup);
    EXPECT_EQ(bbr.btl_bw_bps, 200'000ULL);

    // Flat bandwidth for 3 rounds triggers full pipe -> Drain.
    for (u32 r = 0; r < 10 && bbr.mode == BbrMode::Startup; ++r)
    {
        now += 10;
        cwnd = BbrOnAck(bbr, BbrRateSample{20'000u, 10u, 10u, 40'000u, kMss, false, false}, cwnd, now);
    }
    EXPECT_EQ(bbr.mode, BbrMode::Drain);
    EXPECT_TRUE(bbr.full_bw_reached);
    EXPECT_EQ(bbr.pacing_gain, kBbrDrainGain);

    // Drain finishes when inflight <= BDP (20,000 B).
    now += 10;
    cwnd = BbrOnAck(bbr, BbrRateSample{10'000u, 10u, 10u, 15'000u, kMss, false, false}, cwnd, now);
    EXPECT_EQ(bbr.mode, BbrMode::ProbeBw);

    // Verify all 8 ProbeBw gain phases [5/4, 3/4, 1, 1, 1, 1, 1, 1] and wraparound.
    for (u32 phase = 0; phase < kBbrProbeBwCycleLen; ++phase)
    {
        EXPECT_EQ(bbr.cycle_idx, static_cast<u8>(phase));
        EXPECT_EQ(bbr.pacing_gain, kBbrProbeBwGains[phase]);
        now += 10;
        cwnd = BbrOnAck(bbr, BbrRateSample{20'000u, 10u, 10u, 25'000u, kMss, false, false}, cwnd, now);
    }
    EXPECT_EQ(bbr.cycle_idx, 0u);

    // Loss does NOT halve cwnd under BBR.
    const u32 pre_loss_cwnd = cwnd;
    const u32 post_loss_cwnd = BbrOnLoss(bbr, pre_loss_cwnd, kMss);
    EXPECT_EQ(post_loss_cwnd, pre_loss_cwnd);

    // Min-RTT expiry triggers ProbeRtt, clamping cwnd to 4 * MSS, then restores on exit.
    now += kBbrMinRttWinTicks + 20u;
    cwnd = BbrOnAck(bbr, BbrRateSample{kMss, 10u, 15u, 4u * kMss, kMss, false, false}, cwnd, now);
    EXPECT_EQ(bbr.mode, BbrMode::ProbeRtt);
    EXPECT_EQ(cwnd, 4u * kMss);

    now += kBbrProbeRttDurTicks + 10u;
    cwnd = BbrOnAck(bbr, BbrRateSample{4u * kMss, 10u, 10u, 4u * kMss, kMss, false, false}, cwnd, now);
    EXPECT_EQ(bbr.mode, BbrMode::ProbeBw);
    EXPECT_TRUE(cwnd >= pre_loss_cwnd);

    g_crypto_serial.clear();
    TcpBbrSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[tcp-bbr-selftest] PASS") != std::string::npos);
}

// =========================================================================
// 5. Stateful NAT / Conntrack & RFC 1624 Incremental Checksums
// =========================================================================

void TestStatefulNat()
{
    using namespace duetos::net::nat;

    // RFC 1624 incremental checksum checks against full RFC 1071 recompute.
    {
        u8 hdr[20]{};
        hdr[0] = 0x45;
        StoreBe16(hdr + 2, 40);
        hdr[8] = 64;
        hdr[9] = kIpProtoTcp;
        hdr[12] = 10;
        hdr[13] = 0;
        hdr[14] = 0;
        hdr[15] = 2;
        hdr[16] = 198;
        hdr[17] = 51;
        hdr[18] = 100;
        hdr[19] = 1;
        const u16 orig_csum = RefIpv4Checksum(hdr, 20);
        const Ipv4Address new_src = {{203, 0, 113, 99}};
        const u16 inc_csum = ChecksumUpdateIpv4(orig_csum, {{10, 0, 0, 2}}, new_src);
        hdr[12] = 203;
        hdr[13] = 0;
        hdr[14] = 113;
        hdr[15] = 99;
        EXPECT_EQ(inc_csum, RefIpv4Checksum(hdr, 20));
    }

    NatReset();

    // Non-routable xlate_ip rejected when adding rules.
    {
        NatRule bad{};
        bad.type = NatType::Snat;
        bad.proto = kIpProtoTcp;
        bad.match_ip = {{10, 0, 0, 0}};
        bad.match_prefix = 8;
        bad.xlate_ip = {{127, 0, 0, 1}};
        EXPECT_EQ(NatAddRule(bad), kNatMaxRules);
        bad.xlate_ip = {{224, 0, 0, 1}};
        EXPECT_EQ(NatAddRule(bad), kNatMaxRules);
        bad.xlate_ip = {{169, 254, 1, 1}};
        EXPECT_EQ(NatAddRule(bad), kNatMaxRules);
        // Cycle-1 regression: SNAT rule with xlate_port_lo > kNatPortPoolMax and xlate_port_hi == 0 rejected.
        bad.xlate_ip = {{203, 0, 113, 9}};
        bad.xlate_port_lo = 62000;
        bad.xlate_port_hi = 0;
        EXPECT_EQ(NatAddRule(bad), kNatMaxRules);
    }

    // SNAT rule with a 2-port pool (to verify allocation, uniqueness, and exhaustion).
    NatRule snat{};
    snat.type = NatType::Snat;
    snat.proto = 0; // TCP/UDP/ICMP
    snat.match_ip = {{10, 10, 0, 0}};
    snat.match_prefix = 16;
    snat.xlate_ip = {{203, 0, 113, 7}};
    snat.xlate_port_lo = 50000;
    snat.xlate_port_hi = 50001;
    EXPECT_TRUE(NatAddRule(snat) < kNatMaxRules);

    // DNAT rule: 203.0.113.7:8080 -> 10.10.0.50:80 (TCP).
    NatRule dnat{};
    dnat.type = NatType::Dnat;
    dnat.proto = kIpProtoTcp;
    dnat.match_ip = {{203, 0, 113, 7}};
    dnat.match_prefix = 32;
    dnat.match_port = 8080;
    dnat.xlate_ip = {{10, 10, 0, 50}};
    dnat.xlate_port_lo = 80;
    EXPECT_TRUE(NatAddRule(dnat) < kNatMaxRules);

    // --- UDP SNAT + reverse SNAT + checksum verification ---
    u8 udp_pkt[32]{};
    udp_pkt[0] = 0x45;
    StoreBe16(udp_pkt + 2, 32);
    udp_pkt[8] = 64;
    udp_pkt[9] = kIpProtoUdp;
    udp_pkt[12] = 10;
    udp_pkt[13] = 10;
    udp_pkt[14] = 0;
    udp_pkt[15] = 5;
    udp_pkt[16] = 198;
    udp_pkt[17] = 51;
    udp_pkt[18] = 100;
    udp_pkt[19] = 9;
    StoreBe16(udp_pkt + 10, RefIpv4Checksum(udp_pkt, 20));
    StoreBe16(udp_pkt + 20, 12345);
    StoreBe16(udp_pkt + 22, 53);
    StoreBe16(udp_pkt + 24, 12);
    udp_pkt[28] = 'P';
    udp_pkt[29] = 'I';
    udp_pkt[30] = 'N';
    udp_pkt[31] = 'G';
    StoreBe16(udp_pkt + 26, RefTcpUdpChecksum({{10, 10, 0, 5}}, {{198, 51, 100, 9}}, kIpProtoUdp, udp_pkt + 20, 12));

    EXPECT_EQ(NatTranslateEgress(udp_pkt, sizeof(udp_pkt), 2000), NatResult::Translated);
    const u16 mapped_udp_port = LoadBe16(udp_pkt + 20);
    EXPECT_TRUE(mapped_udp_port == 50000 || mapped_udp_port == 50001);
    EXPECT_EQ(LoadBe16(udp_pkt + 10), RefIpv4Checksum(udp_pkt, 20));
    const u16 inc_udp_csum = LoadBe16(udp_pkt + 26);
    StoreBe16(udp_pkt + 26, 0);
    EXPECT_EQ(inc_udp_csum, RefTcpUdpChecksum({{203, 0, 113, 7}}, {{198, 51, 100, 9}}, kIpProtoUdp, udp_pkt + 20, 12));

    // Port-pool exhaustion on UDP: 2nd client gets other port, 3rd client drops.
    u8 udp2[32];
    std::memcpy(udp2, udp_pkt, sizeof(udp2));
    udp2[12] = 10;
    udp2[13] = 10;
    udp2[14] = 0;
    udp2[15] = 6;
    StoreBe16(udp2 + 20, 12346);
    EXPECT_EQ(NatTranslateEgress(udp2, sizeof(udp2), 2001), NatResult::Translated);
    EXPECT_NE(LoadBe16(udp2 + 20), mapped_udp_port);

    u8 udp3[32];
    std::memcpy(udp3, udp_pkt, sizeof(udp3));
    udp3[12] = 10;
    udp3[13] = 10;
    udp3[14] = 0;
    udp3[15] = 7;
    StoreBe16(udp3 + 20, 12347);
    EXPECT_EQ(NatTranslateEgress(udp3, sizeof(udp3), 2002), NatResult::Dropped);
    EXPECT_EQ(NatStatsRead().port_alloc_failures, 1ULL);

    // --- ICMP Echo SNAT + reverse SNAT ---
    u8 icmp_pkt[28]{};
    icmp_pkt[0] = 0x45;
    StoreBe16(icmp_pkt + 2, 28);
    icmp_pkt[8] = 64;
    icmp_pkt[9] = kIpProtoIcmp;
    icmp_pkt[12] = 10;
    icmp_pkt[13] = 10;
    icmp_pkt[14] = 0;
    icmp_pkt[15] = 8;
    icmp_pkt[16] = 198;
    icmp_pkt[17] = 51;
    icmp_pkt[18] = 100;
    icmp_pkt[19] = 9;
    StoreBe16(icmp_pkt + 10, RefIpv4Checksum(icmp_pkt, 20));
    icmp_pkt[20] = 8; // Echo Request
    StoreBe16(icmp_pkt + 24, 0x1234);
    StoreBe16(icmp_pkt + 26, 1);
    StoreBe16(icmp_pkt + 22, RefIcmpChecksum(icmp_pkt + 20, 8));

    EXPECT_EQ(NatTranslateEgress(icmp_pkt, sizeof(icmp_pkt), 2010), NatResult::Translated);
    const u16 mapped_icmp_id = LoadBe16(icmp_pkt + 24);
    EXPECT_EQ(LoadBe16(icmp_pkt + 10), RefIpv4Checksum(icmp_pkt, 20));
    EXPECT_EQ(LoadBe16(icmp_pkt + 22), RefIcmpChecksum(icmp_pkt + 20, 8));

    // ICMP Echo Reply reverse translation restores original client IP + Echo ID.
    u8 icmp_rep[28]{};
    icmp_rep[0] = 0x45;
    StoreBe16(icmp_rep + 2, 28);
    icmp_rep[8] = 64;
    icmp_rep[9] = kIpProtoIcmp;
    icmp_rep[12] = 198;
    icmp_rep[13] = 51;
    icmp_rep[14] = 100;
    icmp_rep[15] = 9;
    icmp_rep[16] = 203;
    icmp_rep[17] = 0;
    icmp_rep[18] = 113;
    icmp_rep[19] = 7;
    StoreBe16(icmp_rep + 10, RefIpv4Checksum(icmp_rep, 20));
    icmp_rep[20] = 0; // Echo Reply
    StoreBe16(icmp_rep + 24, mapped_icmp_id);
    StoreBe16(icmp_rep + 26, 1);
    StoreBe16(icmp_rep + 22, RefIcmpChecksum(icmp_rep + 20, 8));

    EXPECT_EQ(NatTranslateIngress(icmp_rep, sizeof(icmp_rep), 2012), NatResult::Translated);
    EXPECT_EQ(icmp_rep[16], 10u);
    EXPECT_EQ(icmp_rep[19], 8u);
    EXPECT_EQ(LoadBe16(icmp_rep + 24), 0x1234u);
    EXPECT_EQ(LoadBe16(icmp_rep + 22), RefIcmpChecksum(icmp_rep + 20, 8));

    // --- DNAT TCP Ingress + Reverse-DNAT Egress ---
    u8 dnat_in[40]{};
    dnat_in[0] = 0x45;
    StoreBe16(dnat_in + 2, 40);
    dnat_in[8] = 64;
    dnat_in[9] = kIpProtoTcp;
    dnat_in[12] = 198;
    dnat_in[13] = 51;
    dnat_in[14] = 100;
    dnat_in[15] = 55;
    dnat_in[16] = 203;
    dnat_in[17] = 0;
    dnat_in[18] = 113;
    dnat_in[19] = 7;
    StoreBe16(dnat_in + 10, RefIpv4Checksum(dnat_in, 20));
    StoreBe16(dnat_in + 20, 44444);
    StoreBe16(dnat_in + 22, 8080);
    dnat_in[32] = 0x50;
    dnat_in[33] = firewall::kTcpSyn;
    StoreBe16(dnat_in + 36, RefTcpUdpChecksum({{198, 51, 100, 55}}, {{203, 0, 113, 7}}, kIpProtoTcp, dnat_in + 20, 20));

    EXPECT_EQ(NatTranslateIngress(dnat_in, sizeof(dnat_in), 2020), NatResult::Translated);
    EXPECT_EQ(dnat_in[16], 10u);
    EXPECT_EQ(dnat_in[17], 10u);
    EXPECT_EQ(dnat_in[18], 0u);
    EXPECT_EQ(dnat_in[19], 50u);
    EXPECT_EQ(LoadBe16(dnat_in + 22), 80u);
    EXPECT_EQ(LoadBe16(dnat_in + 10), RefIpv4Checksum(dnat_in, 20));
    const u16 inc_dnat_tcp = LoadBe16(dnat_in + 36);
    StoreBe16(dnat_in + 36, 0);
    EXPECT_EQ(inc_dnat_tcp, RefTcpUdpChecksum({{198, 51, 100, 55}}, {{10, 10, 0, 50}}, kIpProtoTcp, dnat_in + 20, 20));

    // Internal server replies: reverse-DNAT rewrites src back to 203.0.113.7:8080.
    u8 dnat_out[40]{};
    dnat_out[0] = 0x45;
    StoreBe16(dnat_out + 2, 40);
    dnat_out[8] = 64;
    dnat_out[9] = kIpProtoTcp;
    dnat_out[12] = 10;
    dnat_out[13] = 10;
    dnat_out[14] = 0;
    dnat_out[15] = 50;
    dnat_out[16] = 198;
    dnat_out[17] = 51;
    dnat_out[18] = 100;
    dnat_out[19] = 55;
    StoreBe16(dnat_out + 10, RefIpv4Checksum(dnat_out, 20));
    StoreBe16(dnat_out + 20, 80);
    StoreBe16(dnat_out + 22, 44444);
    dnat_out[32] = 0x50;
    dnat_out[33] = firewall::kTcpSyn | firewall::kTcpAck;
    StoreBe16(dnat_out + 36,
              RefTcpUdpChecksum({{10, 10, 0, 50}}, {{198, 51, 100, 55}}, kIpProtoTcp, dnat_out + 20, 20));

    EXPECT_EQ(NatTranslateEgress(dnat_out, sizeof(dnat_out), 2025), NatResult::Translated);
    EXPECT_EQ(dnat_out[12], 203u);
    EXPECT_EQ(dnat_out[15], 7u);
    EXPECT_EQ(LoadBe16(dnat_out + 20), 8080u);
    EXPECT_EQ(LoadBe16(dnat_out + 10), RefIpv4Checksum(dnat_out, 20));

    // Loopback & non-routable packet drops via NatFirewallHook.
    u8 bad_pkt[28]{};
    bad_pkt[0] = 0x45;
    StoreBe16(bad_pkt + 2, 28);
    bad_pkt[9] = kIpProtoUdp;
    bad_pkt[12] = 127;
    bad_pkt[15] = 1;
    bad_pkt[16] = 198;
    bad_pkt[19] = 1;
    EXPECT_FALSE(NatFirewallHook(firewall::Direction::Egress, bad_pkt, sizeof(bad_pkt)));

    bad_pkt[12] = 169;
    bad_pkt[13] = 254;
    bad_pkt[14] = 1;
    bad_pkt[15] = 1;
    EXPECT_FALSE(NatFirewallHook(firewall::Direction::Egress, bad_pkt, sizeof(bad_pkt)));

    // Non-first IPv4 fragment (fragment offset != 0) is rejected cleanly as Untranslated.
    u8 frag_pkt[32];
    std::memcpy(frag_pkt, udp_pkt, sizeof(frag_pkt));
    frag_pkt[12] = 10;
    frag_pkt[13] = 10;
    frag_pkt[14] = 0;
    frag_pkt[15] = 5;
    StoreBe16(frag_pkt + 6, 0x0010u); // non-zero fragment offset
    EXPECT_EQ(NatTranslateEgress(frag_pkt, sizeof(frag_pkt), 2026), NatResult::Untranslated);

    // GC reaps all entries once idle past max timeout.
    const u32 reaped = NatGc(2025 + kNatTimeoutTcpEstTicks + 100);
    EXPECT_EQ(reaped, 4u);
    NatEntry snap[8]{};
    EXPECT_EQ(NatConntrackSnapshot(snap, 8), 0u);

    g_crypto_serial.clear();
    NatSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[net/nat-selftest] PASS") != std::string::npos);
}

} // namespace

int main()
{
    TestChaCha20Poly1305();
    TestBlake2s();
    TestWireGuardReplayWindow();
    TestWireGuardProtocol();
    TestTcpBbr();
    TestStatefulNat();
    return duetos_host_test::finish_main("test_net_wireguard_bbr_nat_wave16");
}
