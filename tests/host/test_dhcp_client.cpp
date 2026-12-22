// The DHCP client over time (RFC 2131 4.1, 3.1, 4.4.5): lost messages, a
// silent server, a refusal, renewal and expiry. Runs the real stack.cpp with a
// clock the test moves, and the registry functions of drivers/net/net.cpp that
// start DHCP when a cable is plugged in.

#include "host_test_helper.h"

#include "drivers/net/net.h"
#include "log/klog.h"
#include "net/firewall.h"
#include "net/stack.h"
#include "sync/spinlock.h"
#include "time/tick.h"

#include <cstring>
#include <vector>

namespace duetos::net
{
// Defined in stack.cpp; the IPv4 RX path is its only kernel caller.
void NetUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);
} // namespace duetos::net

namespace
{
using namespace duetos;
using namespace duetos::net;

constexpr u64 kSecond = 100; // kTickFrequencyHz
constexpr u8 kOffer = 2, kAck = 5, kNak = 6;

const MacAddress kOurMac{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
const MacAddress kServerMac{{0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01}};
const Ipv4Address kServerA{{10, 7, 0, 66}};
const Ipv4Address kServerB{{10, 7, 0, 1}};
const Ipv4Address kLeased{{10, 7, 0, 55}};
const Ipv4Address kBroadcast{{255, 255, 255, 255}};
const Ipv4Address kNone{};

bool Same(Ipv4Address a, Ipv4Address b)
{
    return std::memcmp(a.octets, b.octets, 4) == 0;
}

struct Sent
{
    u64 tick;
    u8 type;
    u32 xid;
    Ipv4Address source, target, ciaddr;
    bool to_all;       // Ethernet broadcast
    bool names_server; // option 54 present
};
std::vector<Sent> g_sent;
bool g_link_accepts = true;
std::vector<u8> g_dns_query; // the last one sent, from its UDP header on
NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;

bool RecordTx(void*, u32, const void* frame, u64 length)
{
    const auto* const f = static_cast<const u8*>(frame);
    if (!g_link_accepts)
        return false;
    if (length > 14 + 20 + 8 + 12 && f[12] == 0x08 && f[13] == 0x00 && f[23] == 17 && f[36] == 0 && f[37] == 53)
        g_dns_query.assign(f + 34, f + 34 + ((u32(f[38]) << 8) | f[39]));
    if (length < 14 + 20 + 8 + 244 || f[12] != 0x08 || f[13] != 0x00 || f[23] != 17 || f[37] != 67)
        return true;
    const u8* const d = f + 42;
    Sent sent{};
    sent.tick = time::g_host_ticks;
    sent.xid = (u32(d[4]) << 24) | (u32(d[5]) << 16) | (u32(d[6]) << 8) | d[7];
    std::memcpy(sent.source.octets, f + 26, 4);
    std::memcpy(sent.target.octets, f + 30, 4);
    std::memcpy(sent.ciaddr.octets, d + 12, 4);
    sent.to_all = f[0] == 0xFF;
    for (u64 o = 240; 42 + o + 1 < length && d[o] != 255; o += 2u + d[o + 1])
    {
        if (d[o] == 53)
            sent.type = d[o + 2];
        if (d[o] == 54)
            sent.names_server = true;
    }
    g_sent.push_back(sent);
    return true;
}

u32 CountOf(u8 type)
{
    u32 n = 0;
    for (const Sent& sent : g_sent)
        n += sent.type == type ? 1u : 0u;
    return n;
}

void PutSeconds(u8* out, u32 seconds)
{
    for (u32 i = 0; i < 4; ++i)
        out[i] = static_cast<u8>(seconds >> (24 - 8 * i));
}

// Options 58 and 59 of the next replies.
constexpr u32 kLeftOut = 0xFFFFFFFFu;
u32 g_renewal_seconds = kLeftOut;
u32 g_rebinding_seconds = kLeftOut;
// Options 3 and 6.
Ipv4Address g_router = kServerB;
Ipv4Address g_dns = kServerB;

// One reply on the wire. lease_seconds 0 leaves option 51 out.
void Reply(u8 type, u32 xid, Ipv4Address server, Ipv4Address yiaddr, u32 lease_seconds)
{
    u8 f[14 + 20 + 8 + 304] = {};
    std::memset(f, 0xFF, 6);
    std::memcpy(f + 6, kServerMac.octets, 6);
    f[12] = 0x08;
    u8* const ip = f + 14;
    ip[0] = 0x45;
    ip[2] = static_cast<u8>((sizeof(f) - 14) >> 8);
    ip[3] = static_cast<u8>(sizeof(f) - 14);
    ip[8] = 64;
    ip[9] = 17;
    std::memcpy(ip + 12, server.octets, 4);
    std::memcpy(ip + 16, kBroadcast.octets, 4);
    u32 sum = 0;
    for (u32 i = 0; i < 20; i += 2)
        sum += (u32(ip[i]) << 8) | ip[i + 1];
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    ip[10] = static_cast<u8>(~sum >> 8);
    ip[11] = static_cast<u8>(~sum);
    u8* const udp = ip + 20;
    udp[1] = 67;
    udp[3] = 68;
    udp[4] = static_cast<u8>((8 + 304) >> 8);
    udp[5] = static_cast<u8>(8 + 304);
    u8* const d = udp + 8;
    d[0] = 2;
    d[1] = 1;
    d[2] = 6;
    for (u32 i = 0; i < 4; ++i)
        d[4 + i] = static_cast<u8>(xid >> (24 - 8 * i));
    std::memcpy(d + 16, yiaddr.octets, 4);
    std::memcpy(d + 28, kOurMac.octets, 6);
    const u8 cookie[4] = {0x63, 0x82, 0x53, 0x63};
    std::memcpy(d + 236, cookie, 4);
    u32 o = 240;
    const auto put = [&](u8 code, u8 length, const u8* value)
    {
        d[o++] = code;
        d[o++] = length;
        for (u8 i = 0; i < length; ++i)
            d[o++] = value[i];
    };
    const u8 mask[4] = {255, 255, 255, 0};
    put(53, 1, &type);
    put(54, 4, server.octets);
    if (type != kNak)
    {
        put(1, 4, mask);
        put(3, 4, g_router.octets);
        put(6, 4, g_dns.octets);
    }
    if (lease_seconds != 0)
    {
        u8 lease[4];
        PutSeconds(lease, lease_seconds);
        put(51, 4, lease);
    }
    const auto put_time = [&](u8 code, u32 value)
    {
        if (value == kLeftOut)
            return;
        u8 seconds[4];
        PutSeconds(seconds, value);
        put(code, 4, seconds);
    };
    put_time(58, g_renewal_seconds);
    put_time(59, g_rebinding_seconds);
    d[o] = 255;
    NetStackInjectRx(0, f, sizeof(f));
}

// The desktop's 1 Hz health poll.
void Wait(u64 seconds)
{
    for (u64 i = 0; i < seconds; ++i)
    {
        time::g_host_ticks += kSecond;
        DhcpTick();
    }
}

void NewInterface()
{
    if (g_binding.generation != 0)
        (void)NetStackUnbindInterface(g_binding, 100);
    g_binding = kInvalidNetInterfaceBinding;
    g_sent.clear();
    g_link_accepts = true;
    time::g_host_ticks += 1000 * kSecond;
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kOurMac, kNone, RecordTx, nullptr, &g_binding));
}

void Lease(u32 seconds)
{
    NewInterface();
    EXPECT_TRUE(DhcpStart(0));
    if (g_sent.empty())
        return;
    const u32 xid = g_sent.back().xid;
    Reply(kOffer, xid, kServerB, kLeased, seconds);
    Reply(kAck, xid, kServerB, kLeased, seconds);
    EXPECT_TRUE(DhcpLeaseRead(0).valid);
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
    g_sent.clear();
}

void TestLostDiscoverIsSentAgain()
{
    NewInterface();
    EXPECT_TRUE(DhcpStart(0));
    Wait(10);
    EXPECT_TRUE(CountOf(1) >= 2u);
    for (const Sent& sent : g_sent)
        EXPECT_EQ(sent.xid, g_sent[0].xid);
    // It backs off: about 4, 8, 16, 32 and then every 64 seconds.
    Wait(600);
    EXPECT_TRUE(CountOf(1) >= 8u);
    EXPECT_TRUE(CountOf(1) <= 18u);
}

void TestDiscoverTheDriverRefusedIsSentAgain()
{
    NewInterface();
    g_link_accepts = false;
    (void)DhcpStart(0);
    g_link_accepts = true;
    Wait(10);
    EXPECT_TRUE(CountOf(1) >= 1u);
}

void TestSilentServerDoesNotBlockTheRealOne()
{
    NewInterface();
    EXPECT_TRUE(DhcpStart(0));
    const u32 first = g_sent[0].xid;
    Reply(kOffer, first, kServerA, kLeased, 3600);
    EXPECT_EQ(CountOf(3), 1u);
    Wait(40);
    EXPECT_EQ(CountOf(3), 3u);
    EXPECT_TRUE(CountOf(1) >= 2u);
    const u32 second = g_sent.back().xid;
    EXPECT_NE(second, first);
    Reply(kOffer, second, kServerB, kLeased, 3600);
    Reply(kAck, second, kServerB, kLeased, 3600);
    EXPECT_TRUE(DhcpLeaseRead(0).valid);
    EXPECT_TRUE(Same(DhcpLeaseRead(0).server, kServerB));
}

void TestRefusalStartsOver()
{
    NewInterface();
    EXPECT_TRUE(DhcpStart(0));
    const u32 first = g_sent[0].xid;
    Reply(kOffer, first, kServerB, kLeased, 3600);
    Reply(kNak, first, kServerA, kNone, 0); // not the server we asked
    Wait(2);
    EXPECT_EQ(CountOf(1), 1u);
    Reply(kNak, first, kServerB, kNone, 0);
    Wait(2);
    EXPECT_EQ(CountOf(1), 2u);
    EXPECT_NE(g_sent.back().xid, first);
}

void TestUserCanAskAgain()
{
    NewInterface();
    EXPECT_TRUE(DhcpStart(0));
    EXPECT_FALSE(DhcpStart(0));
    time::g_host_ticks += 5 * kSecond;
    EXPECT_TRUE(DhcpStart(0));
    EXPECT_EQ(CountOf(1), 2u);
}

void TestRenewalKeepsTheAddress()
{
    Lease(3600);
    Wait(1790);
    EXPECT_TRUE(g_sent.empty());
    Wait(15);
    EXPECT_EQ(g_sent.size(), 1u);
    if (g_sent.empty())
        return;
    // T1: straight to our server, from our address, without options 50 and 54.
    const Sent renew = g_sent[0];
    EXPECT_EQ(renew.type, 3u);
    EXPECT_TRUE(Same(renew.target, kServerB));
    EXPECT_TRUE(Same(renew.source, kLeased));
    EXPECT_TRUE(Same(renew.ciaddr, kLeased));
    EXPECT_FALSE(renew.to_all);
    EXPECT_FALSE(renew.names_server);
    EXPECT_TRUE(DhcpLeaseRead(0).valid); // still ours while we ask
    Reply(kAck, renew.xid, kServerA, kLeased, 3600);
    Reply(kAck, renew.xid, kServerB, kLeased, 7200);
    EXPECT_EQ(DhcpLeaseRead(0).lease_secs, 7200u);
    g_sent.clear();
    Wait(3500);
    EXPECT_TRUE(g_sent.empty());
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
}

void TestExpiryDropsTheAddress()
{
    Lease(3600);
    Wait(3140);
    for (const Sent& sent : g_sent)
        EXPECT_FALSE(sent.to_all);
    EXPECT_TRUE(g_sent.size() <= 20u);
    Wait(20); // T2 at 3150 s: any server may answer
    EXPECT_TRUE(!g_sent.empty() && g_sent.back().to_all);
    EXPECT_TRUE(DhcpLeaseRead(0).valid);
    Wait(435);
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
    Wait(10);
    EXPECT_FALSE(DhcpLeaseRead(0).valid);
    EXPECT_TRUE(Same(InterfaceIp(0), kNone));
    EXPECT_TRUE(InterfaceIpv4ConfigRead(0).source == Ipv4ConfigSource::None);
    EXPECT_TRUE(CountOf(1) >= 1u); // and it looks for a new one
}

void TestRefusedRenewalDropsTheAddress()
{
    Lease(3600);
    Wait(1805);
    if (!g_sent.empty())
        Reply(kNak, g_sent.back().xid, kServerB, kNone, 0);
    EXPECT_FALSE(DhcpLeaseRead(0).valid);
    EXPECT_TRUE(Same(InterfaceIp(0), kNone));
    Wait(2);
    EXPECT_EQ(CountOf(1), 1u);
}

void TestAskingAgainDoesNotMakeALeaseEternal()
{
    Lease(3600);
    EXPECT_TRUE(DhcpStart(0));
    Wait(3500);
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
    Wait(110);
    EXPECT_TRUE(Same(InterfaceIp(0), kNone));
}

void LeaseWithTimes(u32 seconds, u32 renewal, u32 rebinding)
{
    g_renewal_seconds = renewal;
    g_rebinding_seconds = rebinding;
    Lease(seconds);
    g_renewal_seconds = kLeftOut;
    g_rebinding_seconds = kLeftOut;
}

u32 CountToAll()
{
    u32 n = 0;
    for (const Sent& sent : g_sent)
        n += sent.to_all ? 1u : 0u;
    return n;
}

void TestServerChoosesRenewalAndRebindingTimes()
{
    LeaseWithTimes(3600, 600, 1200);
    Wait(590);
    EXPECT_TRUE(g_sent.empty());
    Wait(15);
    EXPECT_EQ(g_sent.size(), 1u);
    Wait(590); // 1195 s: still asking only our server
    EXPECT_EQ(CountToAll(), 0u);
    Wait(15);
    EXPECT_EQ(CountToAll(), 1u);
    EXPECT_TRUE(DhcpLeaseRead(0).valid);
}

// A server may send one of the two; the other one keeps its default.
void TestEachTimeCountsByItself()
{
    LeaseWithTimes(3600, 600, kLeftOut);
    Wait(590);
    EXPECT_TRUE(g_sent.empty());
    Wait(15);
    EXPECT_EQ(g_sent.size(), 1u);
    Wait(2535); // 3140 s; T2 is 3150 s
    EXPECT_EQ(CountToAll(), 0u);
    Wait(20);
    EXPECT_EQ(CountToAll(), 1u);

    LeaseWithTimes(3600, kLeftOut, 2400);
    Wait(1790);
    EXPECT_TRUE(g_sent.empty());
    Wait(15);
    EXPECT_EQ(g_sent.size(), 1u);
    Wait(585); // 2390 s
    EXPECT_EQ(CountToAll(), 0u);
    Wait(20);
    EXPECT_EQ(CountToAll(), 1u);
}

// The old lease runs out while a new exchange waits for its ACK, and the ACK
// comes in while the client gives the old address up. Whatever the order, a
// valid lease has its address on the interface.
u32 g_releases_until_ack = 0;
u32 g_ack_xid = 0;
void AckAfterRelease()
{
    if (g_releases_until_ack == 0 || --g_releases_until_ack != 0)
        return;
    sync::g_host_after_release = nullptr;
    Reply(kAck, g_ack_xid, kServerB, kLeased, 3600);
}

void TestAckDuringExpiryKeepsTheAddress()
{
    u32 arrived_inside = 0;
    for (u32 release = 1; release <= 6; ++release)
    {
        Lease(3600);
        Wait(3590);
        EXPECT_TRUE(DhcpStart(0));
        const u32 xid = g_sent.back().xid;
        Reply(kOffer, xid, kServerB, kLeased, 3600);
        Wait(9);
        EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
        g_ack_xid = xid;
        g_releases_until_ack = release;
        sync::g_host_after_release = AckAfterRelease;
        Wait(1); // the old lease ends here
        sync::g_host_after_release = nullptr;
        if (g_releases_until_ack == 0)
            ++arrived_inside;
        else
            Reply(kAck, xid, kServerB, kLeased, 3600);
        EXPECT_TRUE(DhcpLeaseRead(0).valid);
        EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
        EXPECT_TRUE(InterfaceIpv4ConfigRead(0).source == Ipv4ConfigSource::Dhcp);
    }
    EXPECT_TRUE(arrived_inside >= 3u);
}

void AskDns(const char* name)
{
    g_dns_query.clear();
    DnsQueryReceipt receipt = kInvalidDnsQueryReceipt;
    ArpInsert(0, kServerB, kServerMac); // the clock may have moved past the last one
    EXPECT_TRUE(NetDnsQueryA(0, kServerB, name, &receipt));
    EXPECT_FALSE(g_dns_query.empty());
}

void AnswerDns()
{
    if (g_dns_query.size() < 20)
        return;
    std::vector<u8> m(g_dns_query.begin() + 8, g_dns_query.end());
    m[2] = 0x81;
    m[3] = 0x80;
    m[7] = 1; // one answer: the name of the question, type A, an hour, 198.51.100.7
    const u8 answer[] = {0xC0, 12, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 198, 51, 100, 7};
    m.insert(m.end(), answer, answer + sizeof(answer));
    NetUdpDispatch(0, kServerB, 53, static_cast<u16>((g_dns_query[0] << 8) | g_dns_query[1]), m.data(), m.size());
}

u32 CachedNames()
{
    u32 slots = 0;
    u32 live = 0;
    DnsCacheView view{};
    (void)NetDnsCacheRead(0, &view, &slots);
    for (u32 i = 0; i < slots; ++i)
        live += NetDnsCacheRead(i, &view, nullptr) ? 1u : 0u;
    return live;
}

// A lease with one cached name and a second query on the wire.
void LeaseWithCachedName(u32 seconds)
{
    Lease(seconds);
    EXPECT_EQ(CachedNames(), 0u); // a new lease can mean another network
    AskDns("one.example");
    AnswerDns();
    EXPECT_EQ(CachedNames(), 1u);
}

void TestRenewalKeepsTheDnsCache()
{
    LeaseWithCachedName(600);
    Wait(305);
    EXPECT_EQ(g_sent.size(), 1u);
    if (g_sent.empty())
        return;
    AskDns("two.example"); // under way while the lease is renewed
    Reply(kAck, g_sent.back().xid, kServerB, kLeased, 600);
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
    EXPECT_EQ(CachedNames(), 1u);
    AnswerDns();
    EXPECT_EQ(CachedNames(), 2u);
}

void TestAnotherConfigurationEmptiesTheDnsCache()
{
    const Ipv4Address other{{10, 7, 0, 9}};
    for (Ipv4Address* changed : {&g_router, &g_dns})
    {
        LeaseWithCachedName(600);
        Wait(305);
        EXPECT_EQ(g_sent.size(), 1u);
        AskDns("two.example");
        *changed = other;
        if (!g_sent.empty())
            Reply(kAck, g_sent.back().xid, kServerB, kLeased, 600);
        *changed = kServerB;
        EXPECT_EQ(CachedNames(), 0u);
        AnswerDns();
        EXPECT_EQ(CachedNames(), 0u);
    }
    // Asked from scratch, the same values can come from another network.
    LeaseWithCachedName(600);
    EXPECT_TRUE(DhcpStart(0));
    const u32 xid = g_sent.back().xid;
    Reply(kOffer, xid, kServerB, kLeased, 600);
    EXPECT_EQ(CachedNames(), 1u);
    Reply(kAck, xid, kServerB, kLeased, 600);
    EXPECT_EQ(CachedNames(), 0u);
}

void TestDroppedAddressEmptiesTheDnsCache()
{
    LeaseWithCachedName(600);
    Wait(598);
    EXPECT_EQ(CachedNames(), 1u);
    AskDns("two.example");
    Wait(3); // the lease ran out
    EXPECT_TRUE(Same(InterfaceIp(0), kNone));
    EXPECT_EQ(CachedNames(), 0u);
    AnswerDns();
    EXPECT_EQ(CachedNames(), 0u);

    LeaseWithCachedName(600);
    Wait(305);
    if (!g_sent.empty())
        Reply(kNak, g_sent.back().xid, kServerB, kNone, 0);
    EXPECT_TRUE(Same(InterfaceIp(0), kNone));
    EXPECT_EQ(CachedNames(), 0u);
}

// T1 < T2 < lease, or neither counts: 1/2 and 7/8 of the lease then.
void TestSenselessTimesAreIgnored()
{
    constexpr u32 kTimes[][2] = {{1200, 600}, {600, 600}, {600, 3600}, {600, 7200}, {0, 600}};
    for (const auto& times : kTimes)
    {
        LeaseWithTimes(3600, times[0], times[1]);
        Wait(1790);
        EXPECT_TRUE(g_sent.empty());
        Wait(15);
        EXPECT_EQ(g_sent.size(), 1u);
        Wait(1335); // 3140 s; T2 is 3150 s
        EXPECT_EQ(CountToAll(), 0u);
        Wait(20);
        EXPECT_EQ(CountToAll(), 1u);
    }
}

// Suspend to RAM: the tick stands still, the server's clock does not.
void Sleep(u64 seconds)
{
    time::g_host_sleep_ns += seconds * 1'000'000'000ull;
}

void TestLeaseRunsOutDuringSleep()
{
    Lease(3600);
    Wait(600);
    Sleep(8 * 3600);
    Wait(1);
    EXPECT_FALSE(DhcpLeaseRead(0).valid);
    EXPECT_TRUE(Same(InterfaceIp(0), kNone));
    EXPECT_EQ(CountOf(1), 1u);
    if (g_sent.empty())
        return;
    // The new lease counts from after the sleep.
    const u32 xid = g_sent.back().xid;
    Reply(kOffer, xid, kServerB, kLeased, 3600);
    Reply(kAck, xid, kServerB, kLeased, 3600);
    g_sent.clear();
    Wait(1790);
    EXPECT_TRUE(g_sent.empty());
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
}

void TestSleepCountsTowardsRenewal()
{
    Lease(3600);
    Wait(600);
    Sleep(1250); // 1850 s of 3600: past T1
    Wait(1);
    EXPECT_EQ(g_sent.size(), 1u);
    EXPECT_EQ(CountToAll(), 0u);
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
    Sleep(1400); // 3251 s: past T2
    Wait(1);
    EXPECT_EQ(CountToAll(), 1u);
    EXPECT_TRUE(Same(InterfaceIp(0), kLeased));
}

// A full tunnel owns every address, the DHCP server's included. The renewal is
// about the address of the card underneath and must not go into the tunnel.
u32 g_tunnel_claims = 0;
bool TunnelOwns(const u8*, u64)
{
    return true;
}
bool TunnelClaim(const u8*, u64)
{
    ++g_tunnel_claims;
    return true;
}
constinit const Ipv4EgressHooks kFullTunnel{.owns = TunnelOwns, .claim = TunnelClaim};

void TestRenewalDoesNotEnterATunnel()
{
    Lease(3600);
    NetStackSetIpv4EgressHook(&kFullTunnel);
    Wait(1805);
    NetStackSetIpv4EgressHook(nullptr);
    EXPECT_EQ(g_tunnel_claims, 0u);
    EXPECT_EQ(g_sent.size(), 1u);
}

void TestEndlessLeaseIsLeftAlone()
{
    Lease(0xFFFFFFFFu);
    time::g_host_ticks += 0xFFFFFFFFull * kSecond;
    Wait(5);
    EXPECT_TRUE(g_sent.empty());
    EXPECT_TRUE(DhcpLeaseRead(0).valid);
}
} // namespace

namespace duetos::drivers::virtio
{
void VirtioNetHealthPoll() {}
} // namespace duetos::drivers::virtio

namespace duetos::drivers::net
{
void PcnetHealthPoll() {}
void Rtl8125HealthPoll() {}
void IntelWiredHealthPoll() {}

namespace
{
#include "dhc_registry_state.inc"
sync::SpinLock g_nic_registry_lock{};
NicRegistryState g_nic_registry_state = NicRegistryState::Stopped;
NicInfo g_nics[1];
u64 g_nic_count = 0;
void E1000HealthPoll() {}
} // namespace

#include "dhc_health_poll.inc"
#include "dhc_set_link.inc"

namespace
{
void TestPluggingInTheCableStartsDhcp()
{
    NewInterface();
    g_nic_registry_state = NicRegistryState::Running;
    g_nic_count = 1;
    g_nics[0].driver_online = true;
    g_nics[0].link_up = false;
    NetRegistrySetLinkState(0, true);
    EXPECT_EQ(CountOf(1), 1u);
    NetRegistrySetLinkState(0, true);
    EXPECT_EQ(CountOf(1), 1u);
    NetRegistrySetLinkState(0, false);
    EXPECT_EQ(CountOf(1), 1u);
}

// A NIC without packet I/O (the Intel I2xx probe driver) reports its link but
// never binds its stack slot. A USB adapter can own the slot with that number,
// and its lease has nothing to do with this cable.
void TestALinkWithoutAStackBindingStartsNothing()
{
    NewInterface(); // slot 0 is bound, by someone else
    g_nic_registry_state = NicRegistryState::Running;
    g_nic_count = 1;
    g_nics[0].driver_online = false;
    g_nics[0].link_up = false;
    NetRegistrySetLinkState(0, true);
    EXPECT_EQ(CountOf(1), 0u);
    EXPECT_TRUE(g_nics[0].link_up);
}

// USB adapters are not in this registry, and it may be stopped.
void TestHealthPollServesEveryInterface()
{
    NewInterface();
    g_nic_registry_state = NicRegistryState::Stopped;
    EXPECT_TRUE(DhcpStart(0));
    for (u32 i = 0; i < 10; ++i)
    {
        time::g_host_ticks += kSecond;
        NetHealthPoll();
    }
    EXPECT_TRUE(CountOf(1) >= 2u);
}
} // namespace
} // namespace duetos::drivers::net

int main()
{
    NetStackInit();
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);
    TestLostDiscoverIsSentAgain();
    TestDiscoverTheDriverRefusedIsSentAgain();
    TestSilentServerDoesNotBlockTheRealOne();
    TestRefusalStartsOver();
    TestUserCanAskAgain();
    TestRenewalKeepsTheAddress();
    TestExpiryDropsTheAddress();
    TestRefusedRenewalDropsTheAddress();
    TestAskingAgainDoesNotMakeALeaseEternal();
    TestServerChoosesRenewalAndRebindingTimes();
    TestEachTimeCountsByItself();
    TestAckDuringExpiryKeepsTheAddress();
    TestSenselessTimesAreIgnored();
    TestRenewalKeepsTheDnsCache();
    TestAnotherConfigurationEmptiesTheDnsCache();
    TestDroppedAddressEmptiesTheDnsCache();
    TestLeaseRunsOutDuringSleep();
    TestSleepCountsTowardsRenewal();
    TestRenewalDoesNotEnterATunnel();
    TestEndlessLeaseIsLeftAlone();
    duetos::drivers::net::TestPluggingInTheCableStartsDhcp();
    duetos::drivers::net::TestALinkWithoutAStackBindingStartsNothing();
    duetos::drivers::net::TestHealthPollServesEveryInterface();
    if (g_binding.generation != 0)
        (void)NetStackUnbindInterface(g_binding, 100);
    return duetos_host_test::finish_main("dhcp_client");
}
