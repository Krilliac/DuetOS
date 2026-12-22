// tests/host/test_net_wireguard_seam.cpp
//
// Covers the transport-agnostic datagram seam in kernel/net/wireguard.cpp
// (lane L13a): InputDatagram, StartHandshake, SendInner, ServiceTimers,
// CreateInterfaceGenerated, the cookie-reply path, and the pure tunnel
// helpers ClampTcpSynMssIpv4, IsTunnelExemptIpv4 and IsUdpFromPort.
// Two interfaces in one process talk through an in-memory loopback sink.

#include "host_test_helper.h"

#include "crypto/x25519.h"
#include "crypto_host_shims.h"
#include "net/stack.h"
#include "net/wireguard.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"

#include <cstring>

namespace
{
duetos::u64 g_prng_state = 0x1357924680ACEBDFULL;
bool g_seeded = true;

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
    return 1000;
}
} // namespace duetos::time

namespace duetos::core
{
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; buf != nullptr && i < len; ++i)
    {
        p[i] = static_cast<u8>(NextPrng() & 0xFFu);
    }
}
u64 RandomU64()
{
    return NextPrng();
}
bool RandomIsSeeded()
{
    return g_seeded;
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::wireguard;

constexpr u32 kA = 0;
constexpr u32 kB = 1;
const Ipv4Address kIpA = {{10, 0, 0, 1}};
const Ipv4Address kIpB = {{10, 0, 0, 2}};
constexpr u16 kPortA = 51820;
constexpr u16 kPortB = 51821;

struct Datagram
{
    u32 from;
    Ipv4Address dst_ip;
    u16 dst_port;
    u64 len;
    u8 data[1600];
};

Datagram g_q[16];
u32 g_q_count = 0;
bool g_send_ok = true;
u32 g_delivered_count = 0;
u32 g_delivered_iface = 0xFFFFu;
u64 g_delivered_len = 0;
u8 g_delivered[1600];

bool SendUdp(void*, u32 iface_id, Ipv4Address dst_ip, u16 dst_port, const u8* data, u64 len)
{
    if (!g_send_ok || g_q_count >= 16 || len > sizeof(g_q[0].data))
    {
        return false;
    }
    Datagram& d = g_q[g_q_count++];
    d.from = iface_id;
    d.dst_ip = dst_ip;
    d.dst_port = dst_port;
    d.len = len;
    std::memcpy(d.data, data, len);
    return true;
}

void DeliverInner(void*, u32 iface_id, u32, const u8* pkt, u64 len)
{
    ++g_delivered_count;
    g_delivered_iface = iface_id;
    g_delivered_len = len;
    std::memcpy(g_delivered, pkt, len);
}

const WgDatagramSink kSink = {SendUdp, DeliverInner, nullptr};

// Deliver every queued datagram (and whatever it triggers) until the queue drains.
// Returns the status of the last InputDatagram call.
WgStatus Pump(u64 now)
{
    WgStatus last = WgStatus::Ok;
    u32 guard = 0;
    while (g_q_count != 0 && guard++ < 32)
    {
        const Datagram d = g_q[0];
        for (u32 i = 1; i < g_q_count; ++i)
        {
            g_q[i - 1] = g_q[i];
        }
        --g_q_count;
        const u32 to = (d.from == kA) ? kB : kA;
        const Ipv4Address src_ip = (d.from == kA) ? kIpA : kIpB;
        const u16 src_port = (d.from == kA) ? kPortA : kPortB;
        last = InputDatagram(to, d.data, d.len, src_ip, src_port, now, kSink);
    }
    return last;
}

void Setup(bool b_under_load, bool seeded_at_create = true)
{
    Reset();
    g_q_count = 0;
    g_send_ok = true;
    g_delivered_count = 0;
    u8 priv_a[kWgKeyBytes];
    u8 priv_b[kWgKeyBytes];
    for (u32 i = 0; i < kWgKeyBytes; ++i)
    {
        priv_a[i] = static_cast<u8>(0x31u + i);
        priv_b[i] = static_cast<u8>(0x91u + i);
    }
    g_seeded = seeded_at_create;
    EXPECT_EQ(CreateInterface(priv_a, kPortA), 0);
    EXPECT_EQ(CreateInterface(priv_b, kPortB), 1);
    g_seeded = true;
    u8 pub_a[kWgKeyBytes];
    u8 pub_b[kWgKeyBytes];
    EXPECT_TRUE(GetInterfacePublicKey(kA, pub_a));
    EXPECT_TRUE(GetInterfacePublicKey(kB, pub_b));
    EXPECT_EQ(AddPeer(kA, pub_b, nullptr, kIpB, kPortB), 0);
    EXPECT_EQ(AddPeer(kB, pub_a, nullptr, kIpA, kPortA), 0);
    EXPECT_TRUE(AddAllowedIp4(kA, 0, {{10, 9, 0, 2}}, 32));
    EXPECT_TRUE(AddAllowedIp4(kB, 0, {{10, 9, 0, 1}}, 32));
    if (b_under_load)
    {
        EXPECT_TRUE(SetUnderLoad(kB, true));
    }
}

// Minimal IPv4 packet: header only + payload bytes.
u32 BuildIpv4(u8* p, Ipv4Address src, Ipv4Address dst, u8 proto, u32 payload_len)
{
    std::memset(p, 0, 20u + payload_len);
    p[0] = 0x45;
    const u32 total = 20u + payload_len;
    p[2] = static_cast<u8>(total >> 8);
    p[3] = static_cast<u8>(total & 0xFFu);
    p[8] = 64;
    p[9] = proto;
    std::memcpy(p + 12, src.octets, 4);
    std::memcpy(p + 16, dst.octets, 4);
    return total;
}

void TestHandshakeAndData()
{
    Setup(false);
    u8 pkt[64];
    const u32 n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    u32 peer = 99;
    // No session yet: the packet is dropped, one initiation goes out.
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink, &peer) == WgStatus::NoSession);
    EXPECT_EQ(peer, 0u);
    EXPECT_EQ(g_q_count, 1u);
    EXPECT_EQ(g_q[0].len, static_cast<u64>(kWgMsgInitiationBytes));
    // A second packet within REKEY_TIMEOUT must not send a second initiation.
    EXPECT_TRUE(SendInner(kA, pkt, n, 1100, kSink) == WgStatus::NoSession);
    EXPECT_EQ(g_q_count, 1u);

    EXPECT_TRUE(Pump(1200) == WgStatus::Ok);
    EXPECT_TRUE(PeerHasActiveSession(kA, 0));
    EXPECT_TRUE(PeerHasActiveSession(kB, 0));
    EXPECT_TRUE(AnyPeerActiveSession());
    EXPECT_EQ(g_delivered_count, 0u); // keepalive is not delivered

    EXPECT_TRUE(SendInner(kA, pkt, n, 1300, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1300) == WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);
    EXPECT_EQ(g_delivered_iface, kB);
    EXPECT_EQ(g_delivered_len, static_cast<u64>(n));
    EXPECT_TRUE(std::memcmp(g_delivered, pkt, n) == 0);

    // Reverse direction.
    u8 back[64];
    const u32 bn = BuildIpv4(back, {{10, 9, 0, 2}}, {{10, 9, 0, 1}}, 17, 8);
    EXPECT_TRUE(SendInner(kB, back, bn, 1400, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1400) == WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 2u);
    EXPECT_EQ(g_delivered_iface, kA);
}

void TestSendInnerRejections()
{
    Setup(false);
    u8 pkt[64];
    // Destination not owned by any peer.
    u32 n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{192, 168, 77, 1}}, 17, 8);
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) == WgStatus::AllowedIpRejected);
    EXPECT_EQ(g_q_count, 0u);
    // Not an IP packet / empty / null.
    pkt[0] = 0x10;
    EXPECT_TRUE(SendInner(kA, pkt, 40, 1000, kSink) == WgStatus::InvalidArg);
    EXPECT_TRUE(SendInner(kA, nullptr, 40, 1000, kSink) == WgStatus::InvalidArg);
    EXPECT_TRUE(SendInner(kA, pkt, 0, 1000, kSink) == WgStatus::InvalidArg);
    EXPECT_TRUE(SendInner(kA, pkt, kWgMaxPayloadBytes + 1u, 1000, kSink) == WgStatus::InvalidArg);

    // A refusing transport surfaces as TransportFailed, never as Ok.
    n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    g_send_ok = false;
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) == WgStatus::TransportFailed);
    g_send_ok = true;
}

void TestInputDatagramGarbage()
{
    Setup(false);
    u8 junk[32] = {};
    EXPECT_TRUE(InputDatagram(kA, junk, 4, kIpB, kPortB, 1000, kSink) == WgStatus::InvalidArg);  // short
    EXPECT_TRUE(InputDatagram(kA, junk, 32, kIpB, kPortB, 1000, kSink) == WgStatus::InvalidArg); // type 0
    junk[0] = kWgMsgTransport;
    junk[2] = 1; // reserved bytes must be zero
    EXPECT_TRUE(InputDatagram(kA, junk, 32, kIpB, kPortB, 1000, kSink) == WgStatus::InvalidArg);
    EXPECT_TRUE(InputDatagram(9, junk, 32, kIpB, kPortB, 1000, kSink) == WgStatus::InvalidArg);
    junk[2] = 0;
    EXPECT_TRUE(InputDatagram(kA, junk, 32, kIpB, kPortB, 1000, kSink) == WgStatus::NotFound); // unknown receiver
    // Cookie reply with no matching pending initiation must not touch auth_failures.
    u8 cookie[kWgMsgCookieReplyBytes] = {};
    cookie[0] = kWgMsgCookieReply;
    const u64 before = StatsRead().auth_failures;
    EXPECT_TRUE(InputDatagram(kA, cookie, sizeof(cookie), kIpB, kPortB, 1000, kSink) == WgStatus::NotFound);
    EXPECT_EQ(StatsRead().auth_failures, before);
    EXPECT_EQ(g_q_count, 0u);
}

void TestCookieFlow()
{
    Setup(true);
    u8 pkt[64];
    const u32 n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) == WgStatus::NoSession);
    // B is under load: it answers the initiation with a cookie reply, no response.
    EXPECT_TRUE(Pump(1000) == WgStatus::Ok);
    EXPECT_EQ(StatsRead().cookie_replies_tx, 1u);
    EXPECT_EQ(StatsRead().cookie_replies_rx, 1u);
    EXPECT_FALSE(PeerHasActiveSession(kA, 0));
    // Retry after REKEY_TIMEOUT carries a valid MAC2 and is accepted.
    EXPECT_TRUE(StartHandshake(kA, 0, 1000 + kRekeyTimeoutTicks, kSink) == WgStatus::Ok);
    EXPECT_EQ(g_q_count, 1u);
    EXPECT_TRUE(Pump(1000 + kRekeyTimeoutTicks) == WgStatus::Ok);
    EXPECT_TRUE(PeerHasActiveSession(kA, 0));
    EXPECT_TRUE(PeerHasActiveSession(kB, 0));
}

void TestRateLimitResetOnRemovePeer()
{
    Setup(false);
    EXPECT_TRUE(StartHandshake(kA, 0, 2000, kSink) == WgStatus::Ok);
    EXPECT_EQ(g_q_count, 1u);
    g_q_count = 0;
    EXPECT_TRUE(StartHandshake(kA, 0, 2100, kSink) == WgStatus::Ok);
    EXPECT_EQ(g_q_count, 0u); // suppressed
    u8 pub_b[kWgKeyBytes];
    EXPECT_TRUE(GetInterfacePublicKey(kB, pub_b));
    EXPECT_TRUE(RemovePeer(kA, 0));
    EXPECT_EQ(AddPeer(kA, pub_b, nullptr, kIpB, kPortB), 0);
    EXPECT_TRUE(StartHandshake(kA, 0, 2200, kSink) == WgStatus::Ok);
    EXPECT_EQ(g_q_count, 1u); // a fresh peer in the same slot is not rate-limited by its predecessor
    EXPECT_TRUE(StartHandshake(kA, 7, 2200, kSink) == WgStatus::NotFound);
}

void TestServiceTimersRekey()
{
    Setup(false);
    EXPECT_TRUE(StartHandshake(kA, 0, 1000, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1000) == WgStatus::Ok);
    EXPECT_TRUE(PeerHasActiveSession(kA, 0));
    g_q_count = 0;
    // Before the rekey age nothing is sent.
    ServiceTimers(1000 + 1000, kSink);
    EXPECT_EQ(g_q_count, 0u);
    // After REKEY_AFTER_TIME only the session initiator (A) renews; the responder waits.
    const u64 t = 1000 + kRekeyAfterTimeTicks + 1;
    ServiceTimers(t, kSink);
    EXPECT_TRUE(PeerNeedsRekey(kA, 0));
    EXPECT_TRUE(PeerNeedsRekey(kB, 0));
    EXPECT_TRUE(PeerShouldInitiateRekey(kA, 0, t));
    EXPECT_FALSE(PeerShouldInitiateRekey(kB, 0, t));
    EXPECT_EQ(g_q_count, 1u);
    EXPECT_EQ(g_q[0].len, static_cast<u64>(kWgMsgInitiationBytes));
    EXPECT_EQ(g_q[0].from, kA);
    // Pump the initiation: the rekey completes and the new session is live on both ends.
    const WgStats before = StatsRead();
    EXPECT_TRUE(Pump(t) == WgStatus::Ok);
    const WgStats after = StatsRead();
    EXPECT_EQ(after.handshakes_init_rx, before.handshakes_init_rx + 1);
    EXPECT_EQ(after.handshakes_resp_rx, before.handshakes_resp_rx + 1);
    EXPECT_TRUE(PeerHasActiveSession(kA, 0));
    EXPECT_TRUE(PeerHasActiveSession(kB, 0));
    EXPECT_FALSE(PeerNeedsRekey(kA, 0));
    // Responder fallback: if the initiator never renews, B steps in after the grace period.
    Setup(false);
    EXPECT_TRUE(StartHandshake(kA, 0, 1000, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1000) == WgStatus::Ok);
    g_q_count = 0;
    TimerTick(1000 + kRekeyAfterTimeTicks + 1);
    EXPECT_FALSE(PeerShouldInitiateRekey(kB, 0, 1000 + kRekeyAfterTimeTicks + 1));
    EXPECT_TRUE(PeerShouldInitiateRekey(kB, 0, 1000 + kRekeyAfterTimeTicks + kRekeyTimeoutTicks + 1));
}

// Capture the wire bytes of the first queued datagram (no delivery).
Datagram TakeQueued()
{
    Datagram d = g_q[0];
    for (u32 i = 1; i < g_q_count; ++i)
        g_q[i - 1] = g_q[i];
    --g_q_count;
    return d;
}

// Establish A<->B and return with no datagrams queued.
void Establish()
{
    Setup(false);
    EXPECT_TRUE(StartHandshake(kA, 0, 1000, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1000) == WgStatus::Ok);
    EXPECT_TRUE(PeerHasActiveSession(kA, 0) && PeerHasActiveSession(kB, 0));
    g_delivered_count = 0;
}

void TestTransportReplayAndTamper()
{
    Establish();
    u8 pkt[64];
    const u32 n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    EXPECT_TRUE(SendInner(kA, pkt, n, 1300, kSink) == WgStatus::Ok);
    const Datagram d = TakeQueued();
    EXPECT_EQ(d.data[0], static_cast<u8>(kWgMsgTransport));

    // Tampered ciphertext: authentication fails, nothing delivered.
    Datagram bad = d;
    bad.data[bad.len - 1] ^= 0x01;
    const WgStats s0 = StatsRead();
    EXPECT_TRUE(InputDatagram(kB, bad.data, bad.len, kIpA, kPortA, 1300, kSink) != WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 0u);
    EXPECT_EQ(StatsRead().auth_failures, s0.auth_failures + 1);

    // The genuine datagram is delivered once; the replay is dropped and counted.
    EXPECT_TRUE(InputDatagram(kB, d.data, d.len, kIpA, kPortA, 1300, kSink) == WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);
    const WgStats s1 = StatsRead();
    EXPECT_TRUE(InputDatagram(kB, d.data, d.len, kIpA, kPortA, 1300, kSink) != WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);
    EXPECT_EQ(StatsRead().replay_drops, s1.replay_drops + 1);
}

void TestInnerSourceOutsideAllowedIps()
{
    Establish();
    u8 pkt[64];
    // B is only allowed to send from 10.9.0.2/32; 10.9.0.77 must be dropped by A on receipt.
    const u32 n = BuildIpv4(pkt, {{10, 9, 0, 77}}, {{10, 9, 0, 1}}, 17, 8);
    EXPECT_TRUE(SendInner(kB, pkt, n, 1300, kSink) == WgStatus::Ok);
    const WgStats s0 = StatsRead();
    EXPECT_TRUE(Pump(1300) != WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 0u);
    EXPECT_EQ(StatsRead().allowed_ip_drops, s0.allowed_ip_drops + 1);
}

void TestInnerLengthValidation()
{
    Establish();
    u8 pkt[96];
    u32 n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8); // total 28

    // Padded plaintext: only the packet the IP header describes is delivered.
    std::memset(pkt + n, 0xEE, 12);
    EXPECT_TRUE(SendInner(kA, pkt, n + 12, 1300, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1300) == WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);
    EXPECT_EQ(g_delivered_len, static_cast<u64>(n));

    // Total length larger than the plaintext: rejected.
    n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    pkt[2] = 0;
    pkt[3] = 200;
    EXPECT_TRUE(SendInner(kA, pkt, n, 1301, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1301) != WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);

    // Total length below the header length (1..19): rejected, never delivered truncated.
    n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    pkt[2] = 0;
    pkt[3] = 1;
    EXPECT_TRUE(SendInner(kA, pkt, n, 1302, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1302) != WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);

    // IHL below 5 words: rejected.
    n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    pkt[0] = 0x44;
    EXPECT_TRUE(SendInner(kA, pkt, n, 1303, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1303) != WgStatus::Ok);
    EXPECT_EQ(g_delivered_count, 1u);
}

void TestNoActiveSessionAfterSelfTest()
{
    g_seeded = true;
    WireGuardSelfTest();
    // The boot selftest must leave no live session behind: the top strip / Control Center
    // derive "wg up" from AnyPeerActiveSession, not from cumulative counters.
    EXPECT_FALSE(AnyPeerActiveSession());
}

void TestInterfaceGeneration()
{
    Reset();
    u8 priv[kWgKeyBytes];
    for (u32 i = 0; i < kWgKeyBytes; ++i)
        priv[i] = static_cast<u8>(0x44u + i);
    EXPECT_EQ(InterfaceGeneration(0), 0u);
    EXPECT_EQ(CreateInterface(priv, 51820), 0);
    const u32 g1 = InterfaceGeneration(0);
    EXPECT_TRUE(g1 != 0u);
    EXPECT_TRUE(DestroyInterface(0));
    EXPECT_EQ(InterfaceGeneration(0), 0u);
    EXPECT_EQ(CreateInterface(priv, 51820), 0);
    EXPECT_TRUE(InterfaceGeneration(0) != g1); // same slot, new incarnation
}

void TestEndpointAccessors()
{
    Setup(false);
    EXPECT_EQ(InterfaceListenPort(kA), kPortA);
    EXPECT_EQ(InterfaceListenPort(kB), kPortB);
    EXPECT_EQ(InterfaceListenPort(3), 0u);
    EXPECT_EQ(InterfaceListenPort(40), 0u);
    Ipv4Address ip{};
    u16 port = 0;
    EXPECT_TRUE(GetPeerEndpoint(kA, 0, &ip, &port));
    EXPECT_EQ(port, kPortB);
    EXPECT_EQ(ip.octets[3], 2u);
    EXPECT_FALSE(GetPeerEndpoint(kA, 5, &ip, &port));
    EXPECT_FALSE(GetPeerEndpoint(kA, 0, nullptr, &port));
}

void TestCreateInterfaceGenerated()
{
    Reset();
    g_seeded = false;
    EXPECT_EQ(CreateInterfaceGenerated(51830), -1);
    g_seeded = true;
    const i32 id = CreateInterfaceGenerated(51830);
    EXPECT_TRUE(id >= 0);
    EXPECT_EQ(InterfaceListenPort(static_cast<u32>(id)), 51830u);
    u8 pub[kWgKeyBytes] = {};
    EXPECT_TRUE(GetInterfacePublicKey(static_cast<u32>(id), pub));
    u8 zero[kWgKeyBytes] = {};
    EXPECT_TRUE(std::memcmp(pub, zero, kWgKeyBytes) != 0);
}

// ---- pure helpers ----------------------------------------------------------

u16 Fold(u32 sum)
{
    while ((sum >> 16) != 0)
    {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<u16>(sum);
}

// Full TCP checksum over pseudo header + segment; a packet with a correct
// checksum field sums to 0xFFFF.
u16 TcpSum(const u8* ip, u32 tcp_len)
{
    u32 sum = 0;
    for (u32 i = 12; i < 20; i += 2)
    {
        sum += (static_cast<u32>(ip[i]) << 8) | ip[i + 1];
    }
    sum += 6u + tcp_len;
    const u8* t = ip + 20;
    for (u32 i = 0; i + 1 < tcp_len; i += 2)
    {
        sum += (static_cast<u32>(t[i]) << 8) | t[i + 1];
    }
    if ((tcp_len & 1u) != 0)
    {
        sum += static_cast<u32>(t[tcp_len - 1]) << 8;
    }
    return Fold(sum);
}

// IPv4 + 24-byte TCP SYN with an MSS option (and a NOP,NOP,... pad variant).
u32 BuildSyn(u8* p, u16 mss, bool with_mss_first)
{
    std::memset(p, 0, 64);
    const u32 total = 20u + 24u;
    p[0] = 0x45;
    p[2] = 0;
    p[3] = static_cast<u8>(total);
    p[8] = 64;
    p[9] = 6;
    const u8 src[4] = {10, 9, 0, 1};
    const u8 dst[4] = {10, 9, 0, 2};
    std::memcpy(p + 12, src, 4);
    std::memcpy(p + 16, dst, 4);
    u8* t = p + 20;
    t[0] = 0x30;
    t[1] = 0x39;
    t[3] = 80;
    t[12] = 6u << 4; // 24-byte header
    t[13] = 0x02;    // SYN
    t[14] = 0xFF;
    t[15] = 0xFF;
    if (with_mss_first)
    {
        t[20] = 2;
        t[21] = 4;
        t[22] = static_cast<u8>(mss >> 8);
        t[23] = static_cast<u8>(mss & 0xFFu);
    }
    else
    {
        t[20] = 1; // NOP x4 : no MSS option
        t[21] = 1;
        t[22] = 1;
        t[23] = 1;
    }
    // Fix the TCP checksum so the segment verifies.
    t[16] = 0;
    t[17] = 0;
    const u16 s = static_cast<u16>(~TcpSum(p, 24));
    t[16] = static_cast<u8>(s >> 8);
    t[17] = static_cast<u8>(s & 0xFFu);
    return total;
}

void TestClampMss()
{
    u8 p[64];
    u32 n = BuildSyn(p, 1460, true);
    EXPECT_EQ(TcpSum(p, 24), 0xFFFFu); // fixture sanity
    EXPECT_TRUE(ClampTcpSynMssIpv4(p, n, kWgTunnelMss));
    EXPECT_EQ((static_cast<u32>(p[42]) << 8) | p[43], static_cast<u32>(kWgTunnelMss));
    EXPECT_EQ(TcpSum(p, 24), 0xFFFFu); // incremental checksum still verifies
    // Already small enough: untouched.
    n = BuildSyn(p, 1200, true);
    u8 copy[64];
    std::memcpy(copy, p, 64);
    EXPECT_FALSE(ClampTcpSynMssIpv4(p, n, kWgTunnelMss));
    EXPECT_TRUE(std::memcmp(p, copy, 64) == 0);
    // No MSS option.
    n = BuildSyn(p, 0, false);
    EXPECT_FALSE(ClampTcpSynMssIpv4(p, n, kWgTunnelMss));
    // Not a SYN.
    n = BuildSyn(p, 1460, true);
    p[33] = 0x10;
    EXPECT_FALSE(ClampTcpSynMssIpv4(p, n, kWgTunnelMss));
    // Truncated buffer and non-TCP.
    n = BuildSyn(p, 1460, true);
    EXPECT_FALSE(ClampTcpSynMssIpv4(p, n - 4, kWgTunnelMss));
    p[9] = 17;
    EXPECT_FALSE(ClampTcpSynMssIpv4(p, n, kWgTunnelMss));
    EXPECT_FALSE(ClampTcpSynMssIpv4(nullptr, 0, kWgTunnelMss));
    // Malformed option length must stop the walk, not loop or read out of bounds.
    n = BuildSyn(p, 1460, true);
    p[41] = 0; // option kind 2 with length 0
    p[40] = 5;
    EXPECT_FALSE(ClampTcpSynMssIpv4(p, n, kWgTunnelMss));
}

void TestTunnelExempt()
{
    u8 p[64];
    u32 n = BuildIpv4(p, {{10, 0, 0, 1}}, {{255, 255, 255, 255}}, 17, 8);
    EXPECT_TRUE(IsTunnelExemptIpv4(p, n));
    n = BuildIpv4(p, {{10, 0, 0, 1}}, {{224, 0, 0, 251}}, 17, 8);
    EXPECT_TRUE(IsTunnelExemptIpv4(p, n));
    n = BuildIpv4(p, {{10, 0, 0, 1}}, {{239, 255, 255, 250}}, 17, 8);
    EXPECT_FALSE(IsTunnelExemptIpv4(p, n)); // wider multicast scopes stay in the tunnel
    // Source 0.0.0.0 is not an exemption by itself: a socket on a carrier without an address would
    // otherwise send every packet outside the tunnel. Only with a broadcast destination.
    n = BuildIpv4(p, {{0, 0, 0, 0}}, {{10, 0, 0, 2}}, 17, 8);
    EXPECT_FALSE(IsTunnelExemptIpv4(p, n));
    n = BuildIpv4(p, {{0, 0, 0, 0}}, {{255, 255, 255, 255}}, 17, 8);
    EXPECT_TRUE(IsTunnelExemptIpv4(p, n));
    n = BuildIpv4(p, {{10, 0, 0, 1}}, {{10, 0, 0, 2}}, 17, 8);
    p[20] = 0;
    p[21] = 68;
    p[22] = 0;
    p[23] = 67;
    // A bare 68 -> 67 port match no longer exempts: a local sender must not escape the tunnel to
    // an arbitrary host by choosing DHCP ports.
    EXPECT_FALSE(IsTunnelExemptIpv4(p, n));
    p[21] = 5000 & 0xFF;
    p[20] = 5000 >> 8;
    p[23] = 53;
    p[22] = 0;
    EXPECT_FALSE(IsTunnelExemptIpv4(p, n));
    EXPECT_FALSE(IsTunnelExemptIpv4(p, 10));
    EXPECT_FALSE(IsTunnelExemptIpv4(nullptr, 0));
    p[0] = 0x60;
    EXPECT_FALSE(IsTunnelExemptIpv4(p, n));
}

void TestUdpFromPort()
{
    u8 p[64];
    u32 n = BuildIpv4(p, {{10, 0, 0, 1}}, {{10, 0, 0, 2}}, 17, 8);
    p[20] = static_cast<u8>(kWgDefaultPort >> 8);
    p[21] = static_cast<u8>(kWgDefaultPort & 0xFFu);
    EXPECT_TRUE(IsUdpFromPort(p, n, kWgDefaultPort));
    EXPECT_FALSE(IsUdpFromPort(p, n, 51821));
    EXPECT_FALSE(IsUdpFromPort(p, 24, kWgDefaultPort)); // truncated UDP header
    p[9] = 6;
    EXPECT_FALSE(IsUdpFromPort(p, n, kWgDefaultPort));
    p[9] = 17;
    p[7] = 8; // non-first fragment: no UDP header present
    EXPECT_FALSE(IsUdpFromPort(p, n, kWgDefaultPort));
    EXPECT_FALSE(IsUdpFromPort(nullptr, 0, kWgDefaultPort));
}

} // namespace

// No credited entropy: an ephemeral key would come from clock readings.
void TestUnseededPoolSendsNoHandshake()
{
    Setup(false);
    u8 init[kWgMsgInitiationBytes];
    g_seeded = false;
    EXPECT_TRUE(CreateInitiation(kA, 0, 1000, init) != WgStatus::Ok);
    u8 pkt[64];
    const u32 n = BuildIpv4(pkt, {{10, 9, 0, 1}}, {{10, 9, 0, 2}}, 17, 8);
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) != WgStatus::Ok);
    EXPECT_EQ(g_q_count, 0u);
    g_seeded = true;

    // The responder side, with an initiation that arrived earlier.
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) == WgStatus::NoSession);
    EXPECT_EQ(g_q_count, 1u);
    g_seeded = false;
    EXPECT_TRUE(Pump(1100) != WgStatus::Ok);
    EXPECT_EQ(g_q_count, 0u);
    EXPECT_FALSE(AnyPeerActiveSession());
    g_seeded = true;

    // An explicit key (tests, known answers) does not need the pool.
    u8 eph[kWgKeyBytes];
    std::memset(eph, 0x42, sizeof(eph));
    g_seeded = false;
    EXPECT_TRUE(CreateInitiation(kA, 0, 9000, init, eph) == WgStatus::Ok);
    g_seeded = true;

    // Nor does an interface under load answer with a cookie: its nonce and its
    // secret would come from the same clock readings.
    Setup(true);
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) == WgStatus::NoSession);
    EXPECT_EQ(g_q_count, 1u);
    g_seeded = false;
    EXPECT_TRUE(Pump(1000) != WgStatus::Ok);
    EXPECT_EQ(g_q_count, 0u);
    EXPECT_EQ(StatsRead().cookie_replies_tx, 0u);
    EXPECT_FALSE(RotateCookieSecret(kB, 1000));
    g_seeded = true;

    // An interface made before the pool was seeded has no cookie secret. It
    // draws one with its first timer tick after that, and only then answers.
    Setup(true, /*seeded_at_create=*/false);
    EXPECT_TRUE(SendInner(kA, pkt, n, 1000, kSink) == WgStatus::NoSession);
    EXPECT_TRUE(Pump(1000) != WgStatus::Ok);
    EXPECT_EQ(StatsRead().cookie_replies_tx, 0u);
    ServiceTimers(1100, kSink);
    g_q_count = 0;
    EXPECT_TRUE(StartHandshake(kA, 0, 1000 + kRekeyTimeoutTicks, kSink) == WgStatus::Ok);
    EXPECT_TRUE(Pump(1000 + kRekeyTimeoutTicks) == WgStatus::Ok);
    EXPECT_EQ(StatsRead().cookie_replies_tx, 1u);
}

int main()
{
    TestHandshakeAndData();
    TestSendInnerRejections();
    TestInputDatagramGarbage();
    TestCookieFlow();
    TestRateLimitResetOnRemovePeer();
    TestServiceTimersRekey();
    TestEndpointAccessors();
    TestCreateInterfaceGenerated();
    TestClampMss();
    TestTunnelExempt();
    TestUdpFromPort();
    TestTransportReplayAndTamper();
    TestInnerSourceOutsideAllowedIps();
    TestInnerLengthValidation();
    TestInterfaceGeneration();
    TestUnseededPoolSendsNoHandshake();
    TestNoActiveSessionAfterSelfTest();
    return duetos_host_test::finish_main("test_net_wireguard_seam");
}
