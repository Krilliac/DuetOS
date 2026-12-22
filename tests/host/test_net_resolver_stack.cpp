// tests/host/test_net_resolver_stack.cpp
//
// The system name resolver end to end on a host: the real stack (NetDnsQueryA and its route hook,
// the UDP/IPv4/Ethernet TX and RX paths, the ingress firewall), the real policy module, the real
// kernel binding (policy storage, DoH transport glue), the real mDNS responder service and the
// real `resolver` shell command. Only the NIC (wg_host_rig.h) and the TLS record layer (scripted
// below) are fakes.
//
//   - no hook / plain name: an RFC 1035 query to the caller's resolver on UDP 53 with RD set;
//   - `*.local`: a one-shot query to 224.0.0.251:5353 at 01:00:5e:00:00:fb with no flags, never a
//     packet to the unicast resolver; the answer is accepted from the responder's own address,
//     with the cache-flush bit set, and under a default-deny ingress firewall;
//   - a 5353 reply to another port, and a port-53 reply to the mDNS query, are not accepted;
//   - an IPv4 literal is answered with no packet;
//   - DoH: strict by default (TLS failure refuses the lookup, no UDP/53 packet), fallback only
//     when configured, a good answer is published with no UDP/53 packet, a nested lookup made by
//     the TLS layer during the exchange is refused instead of recursing;
//   - mDNS responder: off by default (5353 unbound), multicast answer for a 5353 query, unicast
//     no-cache-flush answer for an on-link legacy query, nothing for an off-link legacy query or
//     another host's name, replies rate limited, unbound again after stop;
//   - `resolver`: status open to everyone, every change and the responder admin-only.

#include "doq_test_server.h"
#include "wg_host_rig.h"

#include "net/firewall.h"
#include "net/ipv4_multicast.h"
#include "net/mdns.h"
#include "net/mdns_service.h"
#include "net/name_resolver.h"
#include "net/tls_socket.h"
#include "security/auth.h"
#include "shell/shell_resolver.h"
#include "time/timekeeper.h"

#include <algorithm>
#include <cstdio>
#include <string>

// The login session as the resolver sees it: only the generation matters.
duetos::u64 g_session_generation = 1;

namespace duetos::core
{
AuthSessionSnapshot AuthCurrentSession()
{
    return AuthSessionSnapshot{true, AuthRole::User, AuthChannel::Local, g_session_generation};
}
} // namespace duetos::core

namespace
{

using namespace wg_rig;
namespace res = duetos::net::resolver;
namespace mdns = duetos::net::mdns;
using duetos::core::shell::internal::CmdResolver;
using duetos::core::shell::internal::SetShellResolverHostHooks;

constexpr Ipv4Address kResolverIp = kPlainIp; // on-link, ARP pre-seeded by the rig
constexpr Ipv4Address kGroup{{224, 0, 0, 251}};
constexpr Ipv4Address kDohIp{{10, 0, 0, 9}};

// ---- scripted TLS layer (the only fake below the resolver) ------------------------------------

struct FakeTls
{
    bool connect_ok = true;
    bool nested_lookup = false; // make a lookup from inside the handshake, as revocation checking does
    bool nested_result = true;  // what that nested NetDnsQueryA returned
    u32 connects = 0;
    u32 closes = 0;
    u32 last_ip = 0;
    u16 last_port = 0;
    std::string last_host;
    std::string request;
    std::vector<u8> response;
    size_t read_pos = 0;
    u8 answer[4] = {93, 184, 216, 34};
    bool negative = false; // answer NXDOMAIN
};
FakeTls g_tls;

struct Sent
{
    Ipv4Address dst_ip;
    MacAddress dst_mac;
    u16 sport;
    u16 dport;
    std::vector<u8> payload;
};

struct DoqWireBridge
{
    doq_test::DoqTestServer* server = nullptr;
    Ipv4Address server_ip = kDohIp;
    u16 server_port = res::kResolverDefaultDoqPort;
    u32 packets_to_server = 0;
};
DoqWireBridge g_doq_bridge;

void WireUdp(MacAddress dst_mac, Ipv4Address src, Ipv4Address dst, u16 sport, u16 dport,
             const std::vector<u8>& payload);

void DoqOnTxFrame(const u8* frame, u64 len)
{
    if (g_doq_bridge.server == nullptr)
        return;
    if (len < 42 || frame[12] != 0x08 || frame[13] != 0x00 || frame[14 + 9] != 17)
        return;
    const u8* ip = frame + 14;
    const u64 ihl = static_cast<u64>(ip[0] & 0x0F) * 4;
    if (ihl < 20 || len < 14 + ihl + 8)
        return;
    if (std::memcmp(ip + 16, g_doq_bridge.server_ip.octets, 4) != 0)
        return;
    const u8* u = ip + ihl;
    const u16 sport = Be16(u);
    const u16 dport = Be16(u + 2);
    const u16 ulen = Be16(u + 4);
    if (dport != g_doq_bridge.server_port || ulen < 8 || 14 + ihl + ulen > len)
        return;
    ++g_doq_bridge.packets_to_server;
    (void)g_doq_bridge.server->OnClientDatagram(u + 8, static_cast<usize>(ulen - 8));
    while (!g_doq_bridge.server->outbox.empty())
    {
        const doq_test::Bytes reply = std::move(g_doq_bridge.server->outbox.front());
        g_doq_bridge.server->outbox.pop_front();
        WireUdp(kOurMac, g_doq_bridge.server_ip, kOurIp, g_doq_bridge.server_port, sport, reply);
    }
}

u32 CountUdpPort(const std::vector<Sent>& sent, u16 dport)
{
    u32 n = 0;
    for (const Sent& s : sent)
    {
        if (s.dport == dport)
            ++n;
    }
    return n;
}

// Every UDP datagram the node put on the wire since the last ClearWire().
std::vector<Sent> SentUdp()
{
    std::vector<Sent> out;
    for (const Packet& f : g_rig.frames)
    {
        const u8* b = f.bytes.data();
        if (f.bytes.size() < 42 || b[12] != 0x08 || b[13] != 0x00 || b[14 + 9] != 17)
            continue;
        const u8* ip = b + 14;
        const u8* u = ip + 20;
        Sent s{};
        std::memcpy(s.dst_mac.octets, b, 6);
        std::memcpy(s.dst_ip.octets, ip + 16, 4);
        s.sport = Be16(u);
        s.dport = Be16(u + 2);
        s.payload.assign(u + 8, u + Be16(u + 4));
        out.push_back(std::move(s));
    }
    return out;
}

// Deliver one UDP datagram to the node as an Ethernet frame from the wire.
void WireUdp(MacAddress dst_mac, Ipv4Address src, Ipv4Address dst, u16 sport, u16 dport, const std::vector<u8>& payload)
{
    std::vector<u8> f(14 + 20 + 8 + payload.size(), 0);
    std::memcpy(f.data(), dst_mac.octets, 6);
    std::memcpy(f.data() + 6, kPlainMac.octets, 6);
    f[12] = 0x08;
    PutIpv4(f.data() + 14, src, dst, 17, static_cast<u16>(20 + 8 + payload.size()));
    u8* u = f.data() + 34;
    u[0] = static_cast<u8>(sport >> 8);
    u[1] = static_cast<u8>(sport & 0xFF);
    u[2] = static_cast<u8>(dport >> 8);
    u[3] = static_cast<u8>(dport & 0xFF);
    const u16 ulen = static_cast<u16>(8 + payload.size());
    u[4] = static_cast<u8>(ulen >> 8);
    u[5] = static_cast<u8>(ulen & 0xFF);
    if (!payload.empty())
        std::memcpy(u + 8, payload.data(), payload.size());
    NetStackInjectRx(g_rig.binding, f.data(), f.size());
}

// A DNS response to `query` carrying one A record. `rr_class` lets a test set the cache-flush bit.
std::vector<u8> AnswerFor(const std::vector<u8>& query, const u8 ip[4], u16 rr_class = 0x0001, bool aa = false)
{
    std::vector<u8> r(query);
    r[2] = aa ? 0x84 : 0x81;
    r[3] = aa ? 0x00 : 0x80;
    r[7] = 1;
    const u8 rr[] = {0xC0,
                     0x0C,
                     0x00,
                     0x01,
                     static_cast<u8>(rr_class >> 8),
                     static_cast<u8>(rr_class & 0xFF),
                     0x00,
                     0x00,
                     0x00,
                     0x0A,
                     0x00,
                     0x04,
                     ip[0],
                     ip[1],
                     ip[2],
                     ip[3]};
    r.insert(r.end(), rr, rr + sizeof(rr));
    return r;
}

bool g_admin = false;
std::string g_out;
i32 g_exit = -99;

bool IsAdmin()
{
    return g_admin;
}

void Capture(const char* text, void*)
{
    g_out += text;
}

bool Has(const char* needle)
{
    return g_out.find(needle) != std::string::npos;
}

template <typename... A> i32 Resolver(A... args)
{
    const char* list[] = {"resolver", args...};
    char storage[8][160];
    char* argv[8];
    const u32 argc = static_cast<u32>(sizeof(list) / sizeof(list[0]));
    for (u32 i = 0; i < argc; ++i)
    {
        std::snprintf(storage[i], sizeof(storage[i]), "%s", list[i]);
        argv[i] = storage[i];
    }
    g_out.clear();
    g_exit = -99;
    CmdResolver(argc, argv);
    return g_exit;
}

DnsQueryReceipt g_receipt = kInvalidDnsQueryReceipt;

bool Query(const char* name)
{
    ClearWire();
    return NetDnsQueryA(0, kResolverIp, name, &g_receipt);
}

// ---- tests -------------------------------------------------------------------------------------

void TestMulticastMac()
{
    EXPECT_TRUE(Ipv4IsMulticast(kGroup));
    EXPECT_FALSE(Ipv4IsMulticast(Ipv4Address{{223, 255, 255, 255}}));
    EXPECT_FALSE(Ipv4IsMulticast(Ipv4Address{{240, 0, 0, 1}}));
    const MacAddress a = Ipv4MulticastMac(kGroup);
    const u8 want_a[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
    EXPECT_EQ(std::memcmp(a.octets, want_a, 6), 0);
    // Only the low 23 bits map: 239.255.255.250 loses the top bit of its second octet.
    const MacAddress b = Ipv4MulticastMac(Ipv4Address{{239, 255, 255, 250}});
    const u8 want_b[6] = {0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa};
    EXPECT_EQ(std::memcmp(b.octets, want_b, 6), 0);
}

// With no hook installed the stack behaves exactly as before the resolver existed.
void TestNoHookIsPlainUdp()
{
    NetDnsSetRouteHook(nullptr);
    EXPECT_TRUE(Query("printer.local"));
    const std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() == 1)
    {
        EXPECT_EQ(sent[0].dport, 53u);
        EXPECT_EQ(std::memcmp(sent[0].dst_ip.octets, kResolverIp.octets, 4), 0);
        EXPECT_EQ(sent[0].payload[2] & 0x01, 0x01); // RD
    }
}

void TestPlainNameGoesToUdp53()
{
    EXPECT_TRUE(Query("host.example"));
    const std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() != 1)
        return;
    EXPECT_EQ(sent[0].dport, 53u);
    EXPECT_EQ(std::memcmp(sent[0].dst_ip.octets, kResolverIp.octets, 4), 0);
    EXPECT_EQ(std::memcmp(sent[0].dst_mac.octets, kPlainMac.octets, 6), 0);
    EXPECT_EQ(sent[0].payload[2] & 0x01, 0x01);
    const u8 ip[4] = {192, 0, 2, 7};
    WireUdp(kOurMac, kResolverIp, kOurIp, 53, sent[0].sport, AnswerFor(sent[0].payload, ip));
    const DnsResult r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);
    EXPECT_EQ(std::memcmp(r.ip.octets, ip, 4), 0);
}

// What plain DNS answered is reused, but not across a change of policy or of the login session.
void TestCacheFollowsPolicyAndSession()
{
    const u8 ip[4] = {192, 0, 2, 8};
    const auto packets = [&]
    {
        EXPECT_TRUE(Query("cached.example"));
        const std::vector<Sent> sent = SentUdp();
        if (!sent.empty())
            WireUdp(kOurMac, kResolverIp, kOurIp, 53, sent[0].sport, AnswerFor(sent[0].payload, ip));
        const DnsResult r = NetDnsResultRead(g_receipt);
        EXPECT_TRUE(r.resolved);
        EXPECT_EQ(std::memcmp(r.ip.octets, ip, 4), 0);
        return sent.size();
    };
    EXPECT_EQ(packets(), 1u);
    EXPECT_EQ(packets(), 0u);
    res::PolicySetMdns(true);
    EXPECT_EQ(packets(), 1u);
    EXPECT_EQ(packets(), 0u);
    res::PolicyClearDoh();
    EXPECT_EQ(packets(), 1u);
    res::PolicyClearDoq();
    EXPECT_EQ(packets(), 1u);
    EXPECT_EQ(packets(), 0u);
    ++g_session_generation;
    EXPECT_EQ(packets(), 1u);
    EXPECT_EQ(packets(), 0u);
    SetShellResolverHostHooks(IsAdmin, Capture, nullptr, &g_exit);
    g_admin = false;
    EXPECT_EQ(Resolver("cache"), 1);
    EXPECT_EQ(Resolver("flush"), 1);
    EXPECT_EQ(packets(), 0u);
    g_admin = true;
    EXPECT_EQ(Resolver("cache"), 0);
    EXPECT_TRUE(Has("cached.example 192.0.2.8 ttl="));
    // The next user lists the cache before anything was looked up: the names of the last one are gone.
    ++g_session_generation;
    EXPECT_EQ(Resolver("cache"), 0);
    EXPECT_FALSE(Has("cached.example"));
    EXPECT_TRUE(Has("RESOLVER CACHE: 0 names"));
    EXPECT_EQ(packets(), 1u);
    EXPECT_EQ(Resolver("flush"), 0);
    EXPECT_EQ(packets(), 1u);
}

// `resolver lookup` of names nobody answers: each one gives its place back, so a program still gets one.
void TestShellLookupHoldsNoPlace()
{
    SetShellResolverHostHooks(IsAdmin, Capture, nullptr, &g_exit);
    for (u32 i = 0; i < 8; ++i)
        EXPECT_EQ(Resolver("lookup", ("dead" + std::to_string(i) + ".example").c_str()), 1);
    ClearWire();
    DnsQueryReceipt mine = kInvalidDnsQueryReceipt;
    EXPECT_TRUE(NetDnsQueryA(0, kResolverIp, "alive.example", 41, &mine));
    EXPECT_EQ(SentUdp().size(), 1u);
}

// The resolver answers every query at once with a bare rcode.
u8 g_rcode = 0;
void RcodeOnTxFrame(const u8* frame, u64)
{
    if (frame[12] != 0x08 || frame[13] != 0x00 || frame[14 + 9] != 17 || Be16(frame + 36) != 53)
        return;
    std::vector<u8> reply(frame + 42, frame + 34 + Be16(frame + 38));
    reply[2] = 0x81;
    reply[3] = static_cast<u8>(0x80 | g_rcode);
    Ipv4Address asked{};
    std::memcpy(asked.octets, frame + 30, 4);
    WireUdp(kOurMac, asked, kOurIp, 53, Be16(frame + 34), reply);
}

// `resolver lookup` says why there is no address: a resolver that cannot answer is not a silent one.
void TestShellLookupSaysWhy()
{
    SetShellResolverHostHooks(IsAdmin, Capture, nullptr, &g_exit);
    EXPECT_EQ(Resolver("lookup", "silent.example"), 1);
    EXPECT_TRUE(Has(": no answer)"));
    g_rig.on_tx_frame = &RcodeOnTxFrame;
    for (const u8 rcode : {u8(2), u8(5)})
    {
        g_rcode = rcode;
        EXPECT_EQ(Resolver("lookup", "failing.example"), 1);
        EXPECT_TRUE(Has(": the server could not answer)"));
    }
    g_rcode = 3;
    EXPECT_EQ(Resolver("lookup", "missing.example"), 1);
    EXPECT_TRUE(Has(": no such name)"));
    g_rig.on_tx_frame = nullptr;
}

void TestLocalGoesToMdnsOnly()
{
    const res::ResolverCounters before = res::CountersRead();
    EXPECT_TRUE(Query("printer.local"));
    const std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u); // exactly one packet, and it is not to the unicast resolver
    if (sent.size() != 1)
        return;
    EXPECT_EQ(sent[0].dport, 5353u);
    EXPECT_EQ(std::memcmp(sent[0].dst_ip.octets, kGroup.octets, 4), 0);
    const u8 want_mac[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
    EXPECT_EQ(std::memcmp(sent[0].dst_mac.octets, want_mac, 6), 0);
    EXPECT_TRUE(sent[0].sport != 5353u); // one-shot: a legacy unicast querier
    EXPECT_EQ(sent[0].payload[2], 0u);   // no RD, no flags
    EXPECT_EQ(sent[0].payload[3], 0u);
    EXPECT_EQ(res::CountersRead().mdns, before.mdns + 1);

    const u8 ip[4] = {10, 0, 0, 77};
    const Ipv4Address responder{{10, 0, 0, 77}};
    // A port-53 packet from the configured resolver must not satisfy an mDNS query.
    WireUdp(kOurMac, kResolverIp, kOurIp, 53, sent[0].sport, AnswerFor(sent[0].payload, ip, 0x0001, true));
    EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);
    // A 5353 packet to another port must not either.
    WireUdp(kOurMac, responder, kOurIp, 5353, static_cast<u16>(sent[0].sport ^ 1u),
            AnswerFor(sent[0].payload, ip, 0x0001, true));
    EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);

    // One host of many cannot say that nobody has the name.
    std::vector<u8> failure = AnswerFor(sent[0].payload, ip, 0x0001, true);
    failure[3] |= 2;
    WireUdp(kOurMac, responder, kOurIp, 5353, sent[0].sport, failure);
    EXPECT_FALSE(NetDnsResultRead(g_receipt).superseded);

    // The real reply: from the responder's own address (not the group, not the resolver), with the
    // cache-flush bit set, arriving while the ingress default policy is deny.
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);
    // Under default-deny the exemption is exactly the expected reply: 5353 to another port is denied.
    const u64 denied_start = firewall::FwStatsRead().ingress_denied;
    WireUdp(kOurMac, responder, kOurIp, 5353, static_cast<u16>(sent[0].sport ^ 1u),
            AnswerFor(sent[0].payload, ip, 0x0001, true));
    EXPECT_EQ(firewall::FwStatsRead().ingress_denied, denied_start + 1);
    WireUdp(kOurMac, responder, kOurIp, 5353, sent[0].sport, AnswerFor(sent[0].payload, ip, 0x8001, true));
    EXPECT_EQ(firewall::FwStatsRead().ingress_denied, denied_start + 1);
    const DnsResult r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);
    EXPECT_EQ(std::memcmp(r.ip.octets, ip, 4), 0);

    // Once answered the exemption is gone: under the same default-deny policy a second 5353
    // datagram to that port is an ordinary unsolicited packet and the firewall denies it.
    const u64 denied_before = firewall::FwStatsRead().ingress_denied;
    WireUdp(kOurMac, responder, kOurIp, 5353, sent[0].sport, AnswerFor(sent[0].payload, ip, 0x8001, true));
    EXPECT_EQ(firewall::FwStatsRead().ingress_denied, denied_before + 1);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
}

// mDNS is link-local: an answer whose source is outside the interface subnet (a routed host that
// guessed the port and query ID, or saw the query) is ignored, both by the answer parser and by
// the firewall exemption for the expected reply. The same answer from an on-link host is taken.
void TestMdnsOffLinkAnswerDropped()
{
    EXPECT_TRUE(Query("camera.local"));
    const std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() != 1)
        return;
    const u8 evil[4] = {198, 51, 100, 66};
    const u8 good[4] = {10, 0, 0, 78};
    const Ipv4Address off_link{{198, 51, 100, 9}};
    const Ipv4Address on_link{{10, 0, 0, 78}};

    // Ingress policy allow: the datagram reaches the DNS client, which must not take it.
    WireUdp(kOurMac, off_link, kOurIp, 5353, sent[0].sport, AnswerFor(sent[0].payload, evil, 0x8001, true));
    EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);

    // Ingress policy deny: an off-link source does not get the expected-reply exemption.
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);
    const u64 denied = firewall::FwStatsRead().ingress_denied;
    WireUdp(kOurMac, off_link, kOurIp, 5353, sent[0].sport, AnswerFor(sent[0].payload, evil, 0x8001, true));
    EXPECT_EQ(firewall::FwStatsRead().ingress_denied, denied + 1);
    EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);

    // The query is still open, and the on-link responder's answer is exempt and accepted.
    WireUdp(kOurMac, on_link, kOurIp, 5353, sent[0].sport, AnswerFor(sent[0].payload, good, 0x8001, true));
    EXPECT_EQ(firewall::FwStatsRead().ingress_denied, denied + 1);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    const DnsResult r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);
    EXPECT_EQ(std::memcmp(r.ip.octets, good, 4), 0);
}

void TestMdnsRoutingOffUsesDns()
{
    res::PolicySetMdns(false);
    EXPECT_TRUE(Query("printer.local"));
    const std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() == 1)
        EXPECT_EQ(sent[0].dport, 53u);
    res::PolicySetMdns(true);
}

void TestLiteralNeedsNoPacket()
{
    EXPECT_TRUE(Query("192.0.2.55"));
    EXPECT_EQ(SentUdp().size(), 0u);
    const DnsResult r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);
    const u8 want[4] = {192, 0, 2, 55};
    EXPECT_EQ(std::memcmp(r.ip.octets, want, 4), 0);
    // Not a literal: these go to the wire as names.
    EXPECT_TRUE(Query("1.2.3"));
    EXPECT_EQ(SentUdp().size(), 1u);
    // An unusable literal is refused rather than published.
    EXPECT_FALSE(Query("0.0.0.0"));
    EXPECT_FALSE(Query("224.0.0.251"));
    EXPECT_EQ(SentUdp().size(), 0u);
}

void TestDohStrictAndFallback()
{
    const u8 server[4] = {10, 0, 0, 9};
    // Rejected configurations leave DoH off.
    const u8 zero[4] = {0, 0, 0, 0};
    EXPECT_FALSE(res::PolicySetDoh(zero, 443, "dns.example", false));
    EXPECT_FALSE(res::PolicySetDoh(server, 0, "dns.example", false));
    EXPECT_FALSE(res::PolicySetDoh(server, 443, "", false));
    const std::string too_long(res::kResolverHostCap, 'a');
    EXPECT_FALSE(res::PolicySetDoh(server, 443, too_long.c_str(), false));
    EXPECT_FALSE(res::PolicySnapshot().doh_enabled);

    EXPECT_TRUE(res::PolicySetDoh(server, 8443, "dns.example", false));
    EXPECT_TRUE(res::PolicySnapshot().doh_enabled);

    // Strict: the TLS connection fails, the lookup is refused, and nothing reaches UDP/53.
    g_tls = FakeTls{};
    g_tls.connect_ok = false;
    res::ResolverCounters before = res::CountersRead();
    EXPECT_FALSE(Query("secret.example"));
    EXPECT_EQ(SentUdp().size(), 0u);
    EXPECT_EQ(g_tls.connects, 1u);
    EXPECT_EQ(res::CountersRead().doh_failed, before.doh_failed + 1);
    EXPECT_EQ(res::CountersRead().refused, before.refused + 1);
    EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);

    // A good exchange: answered over the (fake) TLS connection to the configured server and host.
    g_tls = FakeTls{};
    before = res::CountersRead();
    EXPECT_TRUE(Query("secret.example"));
    EXPECT_EQ(SentUdp().size(), 0u);
    EXPECT_EQ(g_tls.connects, 1u);
    EXPECT_EQ(g_tls.closes, 1u);
    EXPECT_EQ(g_tls.last_port, 8443u);
    EXPECT_EQ(g_tls.last_ip, 10u | (9u << 24));
    EXPECT_TRUE(g_tls.last_host == "dns.example");
    EXPECT_TRUE(g_tls.request.find("POST /dns-query HTTP/1.1\r\n") == 0);
    EXPECT_TRUE(g_tls.request.find("Host: dns.example\r\n") != std::string::npos);
    EXPECT_TRUE(g_tls.request.find("secret") != std::string::npos); // the name is in the DNS body only
    DnsResult r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);
    EXPECT_EQ(std::memcmp(r.ip.octets, g_tls.answer, 4), 0);
    EXPECT_EQ(res::CountersRead().doh_ok, before.doh_ok + 1);

    // A valid negative answer is final, even with fallback allowed.
    EXPECT_TRUE(res::PolicySetDoh(server, 8443, "dns.example", true));
    g_tls = FakeTls{};
    g_tls.negative = true;
    before = res::CountersRead();
    EXPECT_FALSE(Query("missing.example"));
    EXPECT_EQ(SentUdp().size(), 0u);
    EXPECT_EQ(res::CountersRead().doh_negative, before.doh_negative + 1);

    // Fallback policy: a transport failure does go to UDP/53.
    g_tls = FakeTls{};
    g_tls.connect_ok = false;
    before = res::CountersRead();
    EXPECT_TRUE(Query("public.example"));
    std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() == 1)
        EXPECT_EQ(sent[0].dport, 53u);
    EXPECT_EQ(res::CountersRead().doh_fallback, before.doh_fallback + 1);

    // .local and literals never go to the DoH server.
    g_tls = FakeTls{};
    EXPECT_TRUE(Query("printer.local"));
    EXPECT_EQ(g_tls.connects, 0u);
    sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() == 1)
        EXPECT_EQ(sent[0].dport, 5353u);
    EXPECT_TRUE(Query("192.0.2.1"));
    EXPECT_EQ(g_tls.connects, 0u);

    // A lookup made by the TLS layer while the exchange is in flight (revocation checking does
    // this) is refused under the strict policy: it neither recurses into DoH nor leaks to UDP/53.
    EXPECT_TRUE(res::PolicySetDoh(server, 8443, "dns.example", false));
    g_tls = FakeTls{};
    g_tls.nested_lookup = true;
    EXPECT_TRUE(Query("secret.example"));
    EXPECT_EQ(g_tls.connects, 1u);
    EXPECT_FALSE(g_tls.nested_result);
    EXPECT_EQ(SentUdp().size(), 0u);
    r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);

    res::PolicyClearDoh();
    EXPECT_FALSE(res::PolicySnapshot().doh_enabled);
    EXPECT_EQ(res::PolicySnapshot().doh_host[0], '\0');
    EXPECT_TRUE(Query("host.example"));
    EXPECT_EQ(SentUdp().size(), 1u);
}

struct DoqNestedLookupCtx
{
    bool ran = false;
    bool result = true;
};

bool DoqNestedLookupHook(void* ctx)
{
    auto* c = static_cast<DoqNestedLookupCtx*>(ctx);
    if (!c->ran)
    {
        c->ran = true;
        DnsQueryReceipt nested = kInvalidDnsQueryReceipt;
        c->result = NetDnsQueryA(0, kResolverIp, "ocsp-doq.example", &nested);
    }
    return true;
}

void TestDoqStrictAndFallback()
{
    const u8 server[4] = {10, 0, 0, 9};
    const u8 zero[4] = {0, 0, 0, 0};
    const u8 mcast[4] = {224, 0, 0, 1};

    // Off by default, strict by default, default port 853, zero listening sockets.
    EXPECT_FALSE(res::PolicySnapshot().doq_enabled);
    EXPECT_FALSE(res::PolicySnapshot().doq_fallback_udp);
    EXPECT_EQ(res::PolicySnapshot().doq_port, 853u);
    EXPECT_FALSE(NetUdpPortBoundByKernel(853));

    // Rejected configurations leave DoQ off (including RFC 9250 port 53 and RFC 6066 IP/trailing-dot SNI).
    EXPECT_FALSE(res::PolicySetDoq(zero, 853, "tls13-ec.duetos.test", false));
    EXPECT_FALSE(res::PolicySetDoq(mcast, 853, "tls13-ec.duetos.test", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 0, "tls13-ec.duetos.test", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 53, "tls13-ec.duetos.test", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 853, "", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 853, "bad host.test", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 853, "9.9.9.9", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 853, "01.02.03.04", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 853, "-bad.example", false));
    EXPECT_FALSE(res::PolicySetDoq(server, 853, "tls13-ec.duetos.test.", false));
    const std::string too_long(res::kResolverHostCap, 'a');
    EXPECT_FALSE(res::PolicySetDoq(server, 853, too_long.c_str(), false));
    EXPECT_FALSE(res::PolicySnapshot().doq_enabled);

    g_rig.on_tx_frame = &DoqOnTxFrame;

    // 1. Default verifier (no host test override): self-signed test cert fails real x509::Verify
    //    against the embedded root store, strict refuses lookup, and zero UDP/53 packets leave.
    res::SetDoqHostTestVerifier(nullptr, nullptr);
    EXPECT_TRUE(res::PolicySetDoq(server, 853, "tls13-ec.duetos.test", false));
    {
        doq_test::DoqTestServer srv{};
        srv.Reset();
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_FALSE(Query("untrusted-root.example"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_TRUE(CountUdpPort(SentUdp(), 853) >= 1u);
        EXPECT_EQ(res::CountersRead().doq_failed, before.doq_failed + 1);
        EXPECT_EQ(res::CountersRead().refused, before.refused + 1);
        EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);
    }

    // Install real X.509 anchor verifier for the test server's EC cert.
    doq_test::AnchorVerifyCtx vctx{};
    vctx.anchor_der = doq_test::kTestRootCaDer;
    vctx.anchor_len = sizeof(doq_test::kTestRootCaDer);
    vctx.now_unix = doq_test::kTestNowUnix;
    res::SetDoqHostTestVerifier(&doq_test::RealX509AnchorVerify, &vctx);

    // 2. Strict timeout: silent server refuses lookup, zero UDP/53 packets, zero listening sockets.
    {
        doq_test::DoqTestServer srv{};
        srv.cfg.silent = true;
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_FALSE(Query("silent-doq.example"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_TRUE(CountUdpPort(SentUdp(), 853) >= 1u);
        EXPECT_EQ(res::CountersRead().doq_failed, before.doq_failed + 1);
        EXPECT_EQ(res::CountersRead().refused, before.refused + 1);
        EXPECT_FALSE(NetDnsResultRead(g_receipt).resolved);
        EXPECT_FALSE(NetUdpPortBoundByKernel(853));
    }

    // 3. Strict hostname mismatch: real X.509 VerifyWithAnchor rejects wrong hostname, zero UDP/53.
    EXPECT_TRUE(res::PolicySetDoq(server, 853, "wrong-host.duetos.test", false));
    {
        doq_test::DoqTestServer srv{};
        vctx.calls = 0;
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_FALSE(Query("bad-host-doq.example"));
        EXPECT_TRUE(vctx.calls >= 1u);
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_EQ(res::CountersRead().doq_failed, before.doq_failed + 1);
        EXPECT_EQ(res::CountersRead().refused, before.refused + 1);
    }

    // 4. Full real RFC 9250 DoQ exchange over the real UDP/IPv4/Ethernet stack.
    EXPECT_TRUE(res::PolicySetDoq(server, 853, "tls13-ec.duetos.test", false));
    {
        doq_test::DoqTestServer srv{};
        vctx.calls = 0;
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_TRUE(Query("secret-doq.example"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_TRUE(CountUdpPort(SentUdp(), 853) >= 2u);
        EXPECT_EQ(vctx.calls, 1u);
        EXPECT_TRUE(srv.close_received);
        EXPECT_EQ(srv.close_error_code, 0u);
        const DnsResult r = NetDnsResultRead(g_receipt);
        EXPECT_TRUE(r.resolved);
        EXPECT_EQ(std::memcmp(r.ip.octets, srv.cfg.answer_ipv4, 4), 0);
        EXPECT_EQ(res::CountersRead().doq_ok, before.doq_ok + 1);
        EXPECT_FALSE(NetUdpPortBoundByKernel(853));
    }

    // 5. Precedence: with both DoQ and DoH enabled, DoQ wins and DoH is never contacted.
    EXPECT_TRUE(res::PolicySetDoh(server, 8443, "dns.example", false));
    {
        doq_test::DoqTestServer srv{};
        g_tls = FakeTls{};
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_TRUE(Query("precedence.example"));
        EXPECT_EQ(g_tls.connects, 0u);
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_EQ(res::CountersRead().doq_ok, before.doq_ok + 1);
    }
    res::PolicyClearDoh();

    // 6. Valid negative DoQ answer (NXDOMAIN) is final, even with fallback enabled.
    EXPECT_TRUE(res::PolicySetDoq(server, 853, "tls13-ec.duetos.test", true));
    {
        doq_test::DoqTestServer srv{};
        srv.cfg.answer_nxdomain = true;
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_FALSE(Query("missing-doq.example"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_EQ(res::CountersRead().doq_negative, before.doq_negative + 1);
        EXPECT_EQ(res::CountersRead().doq_fallback, before.doq_fallback);
    }

    // 7. Explicit fallback policy: a transport timeout falls back to UDP/53.
    {
        doq_test::DoqTestServer srv{};
        srv.cfg.silent = true;
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        const res::ResolverCounters before = res::CountersRead();
        EXPECT_TRUE(Query("public-doq.example"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 1u);
        EXPECT_EQ(res::CountersRead().doq_fallback, before.doq_fallback + 1);
    }

    // 8. .local and IPv4 literals bypass DoQ completely.
    {
        doq_test::DoqTestServer srv{};
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        EXPECT_TRUE(Query("printer.local"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 5353), 1u);
        EXPECT_EQ(CountUdpPort(SentUdp(), 853), 0u);
        EXPECT_TRUE(Query("192.0.2.1"));
        EXPECT_EQ(SentUdp().size(), 0u);
    }

    // 9. Nested lookup made during DoQ cert verification is refused under BOTH strict AND
    //    fallback policies: no recursion and no UDP/53 leak, while the outer DoQ exchange succeeds.
    for (int mode = 0; mode < 2; ++mode)
    {
        const bool allow_fallback = (mode == 1);
        EXPECT_TRUE(res::PolicySetDoq(server, 853, "tls13-ec.duetos.test", allow_fallback));
        doq_test::DoqTestServer srv{};
        srv.Reset();
        DoqNestedLookupCtx nctx{};
        vctx.on_verify_hook = &DoqNestedLookupHook;
        vctx.hook_ctx = &nctx;
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 853, 0};
        EXPECT_TRUE(Query(allow_fallback ? "nested-fallback-outer.example" : "nested-outer.example"));
        vctx.on_verify_hook = nullptr;
        vctx.hook_ctx = nullptr;
        EXPECT_TRUE(nctx.ran);
        EXPECT_FALSE(nctx.result);
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        const DnsResult r = NetDnsResultRead(g_receipt);
        EXPECT_TRUE(r.resolved);
        EXPECT_EQ(std::memcmp(r.ip.octets, srv.cfg.answer_ipv4, 4), 0);
    }

    // 10. PolicyClearDoq restores plain UDP/53.
    g_doq_bridge.server = nullptr;
    g_rig.on_tx_frame = nullptr;
    res::SetDoqHostTestVerifier(nullptr, nullptr);
    res::PolicyClearDoq();
    EXPECT_FALSE(res::PolicySnapshot().doq_enabled);
    EXPECT_EQ(res::PolicySnapshot().doq_host[0], '\0');
    EXPECT_TRUE(Query("host.example"));
    EXPECT_EQ(CountUdpPort(SentUdp(), 53), 1u);
}

std::vector<u8> MdnsQueryFor(const char* name)
{
    u8 q[256];
    usize n = 0;
    EXPECT_TRUE(mdns::MdnsBuildQuery(name, mdns::kDnsTypeA, false, q, sizeof(q), &n));
    return std::vector<u8>(q, q + n);
}

void TestMdnsResponder()
{
    const MacAddress group_mac = Ipv4MulticastMac(kGroup);
    const Ipv4Address querier = kPlainIp;

    // Off by default: nothing bound, and a query is not answered.
    EXPECT_FALSE(mdns::MdnsServiceActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(mdns::kMdnsPort));
    ClearWire();
    WireUdp(group_mac, querier, kGroup, 5353, 5353, MdnsQueryFor("duetos.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    EXPECT_EQ(SentUdp().size(), 0u);

    // Label validation, then a refused start when a socket already holds the port.
    EXPECT_FALSE(mdns::MdnsServiceStart(0, "bad.label"));
    EXPECT_FALSE(mdns::MdnsServiceStart(0, "-x"));
    EXPECT_FALSE(mdns::MdnsServiceStart(0, ""));
    EXPECT_FALSE(mdns::MdnsServiceStart(7, "duetos"));
    const i32 s = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    EXPECT_TRUE(s >= 0);
    EXPECT_TRUE(SocketBind(static_cast<u32>(s), Ipv4Address{}, mdns::kMdnsPort));
    EXPECT_FALSE(mdns::MdnsServiceStart(0, "duetos"));
    EXPECT_FALSE(mdns::MdnsServiceActive());
    SocketRelease(static_cast<u32>(s));

    EXPECT_TRUE(mdns::MdnsServiceStart(0, "duetos"));
    EXPECT_TRUE(mdns::MdnsServiceActive());
    EXPECT_TRUE(NetUdpPortBoundByKernel(mdns::kMdnsPort));
    EXPECT_FALSE(mdns::MdnsServiceStart(0, "duetos")); // already running
    char name[64];
    mdns::MdnsServiceHostname(name, sizeof(name));
    EXPECT_STREQ(name, "duetos.local");

    // Standard query (source port 5353): multicast answer carrying our address.
    ClearWire();
    WireUdp(group_mac, querier, kGroup, 5353, 5353, MdnsQueryFor("duetos.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() == 1)
    {
        EXPECT_EQ(sent[0].dport, 5353u);
        EXPECT_EQ(sent[0].sport, 5353u);
        EXPECT_EQ(std::memcmp(sent[0].dst_ip.octets, kGroup.octets, 4), 0);
        EXPECT_EQ(std::memcmp(sent[0].dst_mac.octets, group_mac.octets, 6), 0);
        mdns::MdnsPacket pkt{};
        EXPECT_TRUE(mdns::MdnsDecodePacket(sent[0].payload.data(), sent[0].payload.size(), &pkt));
        EXPECT_EQ(pkt.answer_count, 1u);
        EXPECT_EQ(std::memcmp(pkt.answers[0].ipv4, kOurIp.octets, 4), 0);
        EXPECT_TRUE(pkt.answers[0].cache_flush);
    }

    // Legacy unicast query from an on-link host: unicast answer to its port, no cache-flush.
    ClearWire();
    WireUdp(group_mac, querier, kGroup, 40000, 5353, MdnsQueryFor("duetos.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() == 1)
    {
        EXPECT_EQ(sent[0].dport, 40000u);
        EXPECT_EQ(std::memcmp(sent[0].dst_ip.octets, querier.octets, 4), 0);
        EXPECT_EQ(std::memcmp(sent[0].dst_mac.octets, kPlainMac.octets, 6), 0);
        mdns::MdnsPacket pkt{};
        EXPECT_TRUE(mdns::MdnsDecodePacket(sent[0].payload.data(), sent[0].payload.size(), &pkt));
        EXPECT_EQ(pkt.question_count, 1u);
        EXPECT_EQ(pkt.answer_count, 1u);
        EXPECT_FALSE(pkt.answers[0].cache_flush);
    }

    // Legacy unicast query whose source is off-link: no packet leaves (no reflection off the link).
    ClearWire();
    mdns::MdnsServiceStats before = mdns::MdnsServiceStatsRead();
    WireUdp(group_mac, Ipv4Address{{198, 51, 100, 9}}, kGroup, 40000, 5353, MdnsQueryFor("duetos.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    EXPECT_EQ(SentUdp().size(), 0u);
    EXPECT_EQ(mdns::MdnsServiceStatsRead().off_link_refused, before.off_link_refused + 1);

    // Someone else's name: silence.
    ClearWire();
    WireUdp(group_mac, querier, kGroup, 5353, 5353, MdnsQueryFor("other.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    EXPECT_EQ(SentUdp().size(), 0u);

    // Rate limit: a burst inside one second gets at most kMdnsRepliesPerSecond replies.
    g_rig.now += 1000; // a fresh window
    ClearWire();
    before = mdns::MdnsServiceStatsRead();
    for (u32 i = 0; i < mdns::kMdnsRepliesPerSecond + 4; ++i)
    {
        WireUdp(group_mac, querier, kGroup, 5353, 5353, MdnsQueryFor("duetos.local"));
        mdns::MdnsServiceHostTestWorkerPass();
    }
    EXPECT_EQ(SentUdp().size(), static_cast<size_t>(mdns::kMdnsRepliesPerSecond));
    EXPECT_EQ(mdns::MdnsServiceStatsRead().rate_limited, before.rate_limited + 4);
    g_rig.now += 1000;
    ClearWire();
    WireUdp(group_mac, querier, kGroup, 5353, 5353, MdnsQueryFor("duetos.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    EXPECT_EQ(SentUdp().size(), 1u);

    // Stop releases the port and the name.
    mdns::MdnsServiceStop();
    EXPECT_FALSE(mdns::MdnsServiceActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(mdns::kMdnsPort));
    mdns::MdnsServiceHostname(name, sizeof(name));
    EXPECT_STREQ(name, "");
    ClearWire();
    WireUdp(group_mac, querier, kGroup, 5353, 5353, MdnsQueryFor("duetos.local"));
    mdns::MdnsServiceHostTestWorkerPass();
    EXPECT_EQ(SentUdp().size(), 0u);
    mdns::MdnsServiceStop(); // idempotent
}

// Our own one-shot querier against our own responder's answer format (the legacy-unicast reply
// built by the real MdnsResponder) - the two halves agree on the wire.
void TestQuerierAcceptsOwnResponderFormat()
{
    EXPECT_TRUE(Query("nas.local"));
    const std::vector<Sent> sent = SentUdp();
    EXPECT_EQ(sent.size(), 1u);
    if (sent.size() != 1)
        return;
    static mdns::MdnsResponder peer;
    const u8 peer_ip[4] = {10, 0, 0, 44};
    EXPECT_TRUE(peer.Init("nas.local", peer_ip, nullptr));
    u8 reply[512];
    usize reply_len = 0;
    EXPECT_TRUE(peer.HandleQueryFrom(sent[0].payload.data(), sent[0].payload.size(), sent[0].sport, reply,
                                     sizeof(reply), &reply_len));
    WireUdp(kOurMac, Ipv4Address{{10, 0, 0, 44}}, kOurIp, 5353, sent[0].sport,
            std::vector<u8>(reply, reply + reply_len));
    const DnsResult r = NetDnsResultRead(g_receipt);
    EXPECT_TRUE(r.resolved);
    EXPECT_EQ(std::memcmp(r.ip.octets, peer_ip, 4), 0);
}

void TestShellResolver()
{
    SetShellResolverHostHooks(IsAdmin, Capture, nullptr, &g_exit);

    // Status is open to a non-admin line and shows the defaults.
    g_admin = false;
    EXPECT_EQ(Resolver("status"), 0);
    EXPECT_TRUE(Has("mdns routing  : on"));
    EXPECT_TRUE(Has("mdns responder: off (no listener)"));
    EXPECT_TRUE(Has("doh           : off"));
    EXPECT_TRUE(Has("doq           : off"));

    // Every change is refused for a non-admin line and changes nothing.
    EXPECT_EQ(Resolver("mdns", "off"), 1);
    EXPECT_TRUE(Has("DENIED"));
    EXPECT_TRUE(res::PolicySnapshot().mdns_enabled);
    EXPECT_EQ(Resolver("doh", "on", "10.0.0.9", "dns.example"), 1);
    EXPECT_FALSE(res::PolicySnapshot().doh_enabled);
    EXPECT_EQ(Resolver("doq", "on", "10.0.0.9", "tls13-ec.duetos.test"), 1);
    EXPECT_FALSE(res::PolicySnapshot().doq_enabled);
    EXPECT_EQ(Resolver("mdns", "respond", "on"), 1);
    EXPECT_FALSE(mdns::MdnsServiceActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(mdns::kMdnsPort));

    g_admin = true;
    // Argument validation.
    EXPECT_EQ(Resolver("bogus"), 2);
    EXPECT_EQ(Resolver("mdns", "maybe"), 2);
    EXPECT_EQ(Resolver("doh", "on", "10.0.0", "dns.example"), 2);
    EXPECT_EQ(Resolver("doh", "on", "10.0.0.9", "dns.example", "0"), 2);
    EXPECT_EQ(Resolver("doh", "on", "10.0.0.9", "dns.example", "443", "sometimes"), 2);
    EXPECT_EQ(Resolver("doh", "on", "0.0.0.0", "dns.example"), 2);
    EXPECT_FALSE(res::PolicySnapshot().doh_enabled);
    EXPECT_EQ(Resolver("lookup"), 2);

    EXPECT_EQ(Resolver("doh", "on", "10.0.0.9", "dns.example"), 0);
    EXPECT_TRUE(Has("strict"));
    res::ResolverPolicy p = res::PolicySnapshot();
    EXPECT_TRUE(p.doh_enabled);
    EXPECT_FALSE(p.doh_fallback_udp);
    EXPECT_EQ(p.doh_port, 443u);
    EXPECT_STREQ(p.doh_host, "dns.example");
    EXPECT_EQ(Resolver("doh", "on", "10.0.0.9", "dns.example", "8443", "fallback"), 0);
    p = res::PolicySnapshot();
    EXPECT_TRUE(p.doh_fallback_udp);
    EXPECT_EQ(p.doh_port, 8443u);
    EXPECT_EQ(Resolver("status"), 0);
    EXPECT_TRUE(Has("doh           : on 10.0.0.9:8443 host dns.example (fallback to UDP on failure)"));

    // `lookup` goes through the same front end: answered over the scripted DoH connection.
    g_tls = FakeTls{};
    ClearWire();
    EXPECT_EQ(Resolver("lookup", "www.example"), 0);
    EXPECT_TRUE(Has("RESOLVER LOOKUP OK www.example -> 93.184.216.34 (via doh)"));
    EXPECT_EQ(SentUdp().size(), 0u);
    EXPECT_EQ(Resolver("lookup", "192.0.2.9"), 0);
    EXPECT_TRUE(Has("(via literal)"));

    EXPECT_EQ(Resolver("doh", "off"), 0);
    EXPECT_FALSE(res::PolicySnapshot().doh_enabled);

    // DoQ CLI validation, strict default, custom port + fallback, live lookup, off.
    EXPECT_EQ(Resolver("doq", "on", "10.0.0", "tls13-ec.duetos.test"), 2);
    EXPECT_EQ(Resolver("doq", "on", "10.0.0.9", "tls13-ec.duetos.test", "0"), 2);
    EXPECT_EQ(Resolver("doq", "on", "10.0.0.9", "tls13-ec.duetos.test", "853", "sometimes"), 2);
    EXPECT_EQ(Resolver("doq", "on", "0.0.0.0", "tls13-ec.duetos.test"), 2);
    EXPECT_FALSE(res::PolicySnapshot().doq_enabled);

    EXPECT_EQ(Resolver("doq", "on", "10.0.0.9", "tls13-ec.duetos.test"), 0);
    EXPECT_TRUE(Has("strict"));
    p = res::PolicySnapshot();
    EXPECT_TRUE(p.doq_enabled);
    EXPECT_FALSE(p.doq_fallback_udp);
    EXPECT_EQ(p.doq_port, 853u);
    EXPECT_STREQ(p.doq_host, "tls13-ec.duetos.test");
    EXPECT_EQ(Resolver("doq", "on", "10.0.0.9", "tls13-ec.duetos.test", "8853", "fallback"), 0);
    p = res::PolicySnapshot();
    EXPECT_TRUE(p.doq_fallback_udp);
    EXPECT_EQ(p.doq_port, 8853u);
    EXPECT_EQ(Resolver("status"), 0);
    EXPECT_TRUE(Has("doq           : on 10.0.0.9:8853 host tls13-ec.duetos.test (fallback to UDP on failure)"));

    {
        doq_test::AnchorVerifyCtx vctx{};
        vctx.anchor_der = doq_test::kTestRootCaDer;
        vctx.anchor_len = sizeof(doq_test::kTestRootCaDer);
        vctx.now_unix = doq_test::kTestNowUnix;
        res::SetDoqHostTestVerifier(&doq_test::RealX509AnchorVerify, &vctx);
        doq_test::DoqTestServer srv{};
        g_doq_bridge = DoqWireBridge{&srv, kDohIp, 8853, 0};
        g_rig.on_tx_frame = &DoqOnTxFrame;
        ClearWire();
        EXPECT_EQ(Resolver("lookup", "www.example"), 0);
        EXPECT_TRUE(Has("RESOLVER LOOKUP OK www.example -> 93.184.216.34 (via doq)"));
        EXPECT_EQ(CountUdpPort(SentUdp(), 53), 0u);
        EXPECT_TRUE(CountUdpPort(SentUdp(), 8853) >= 2u);
        g_rig.on_tx_frame = nullptr;
        g_doq_bridge.server = nullptr;
        res::SetDoqHostTestVerifier(nullptr, nullptr);
    }

    EXPECT_EQ(Resolver("doq", "off"), 0);
    EXPECT_FALSE(res::PolicySnapshot().doq_enabled);

    EXPECT_EQ(Resolver("mdns", "off"), 0);
    EXPECT_FALSE(res::PolicySnapshot().mdns_enabled);
    EXPECT_EQ(Resolver("mdns", "on"), 0);
    EXPECT_TRUE(res::PolicySnapshot().mdns_enabled);

    EXPECT_EQ(Resolver("mdns", "respond", "on", "bad.label"), 1);
    EXPECT_FALSE(mdns::MdnsServiceActive());
    EXPECT_EQ(Resolver("mdns", "respond", "on", "lab"), 0);
    EXPECT_TRUE(mdns::MdnsServiceActive());
    EXPECT_EQ(Resolver("status"), 0);
    EXPECT_TRUE(Has("mdns responder: on (UDP 5353, publishing lab.local)"));
    // A non-admin line cannot stop it either.
    g_admin = false;
    EXPECT_EQ(Resolver("mdns", "respond", "off"), 1);
    EXPECT_TRUE(mdns::MdnsServiceActive());
    g_admin = true;
    EXPECT_EQ(Resolver("mdns", "respond", "off"), 0);
    EXPECT_FALSE(mdns::MdnsServiceActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(mdns::kMdnsPort));
}

} // namespace

// ---- the scripted TLS record layer --------------------------------------------------------------

namespace duetos::net::tls
{

i32 TlsSocketConnect(TlsSocketState*, const char* host, u32 ip_be, u16 port)
{
    ++g_tls.connects;
    g_tls.last_host = host;
    g_tls.last_ip = ip_be;
    g_tls.last_port = port;
    if (g_tls.nested_lookup)
    {
        DnsQueryReceipt nested = kInvalidDnsQueryReceipt;
        g_tls.nested_result = NetDnsQueryA(0, kResolverIp, "ocsp.example", &nested);
    }
    if (!g_tls.connect_ok)
        return -1;
    return SocketAlloc(kSocketDomainInet, kSocketTypeStream);
}

i64 TlsSocketSend(TlsSocketState*, const u8* pt, u32 len)
{
    g_tls.request.append(reinterpret_cast<const char*>(pt), len);
    return static_cast<i64>(len);
}

i64 TlsSocketRecv(TlsSocketState*, u8* buf, u32 cap)
{
    if (g_tls.response.empty())
    {
        // Build the HTTP response from the DNS message in the POST body.
        const size_t body_at = g_tls.request.find("\r\n\r\n");
        if (body_at == std::string::npos)
            return -1;
        const std::vector<u8> query(g_tls.request.begin() + static_cast<long>(body_at) + 4, g_tls.request.end());
        if (query.size() < 12)
            return -1;
        std::vector<u8> dns;
        if (g_tls.negative)
        {
            dns = query;
            dns[2] = 0x81;
            dns[3] = 0x83; // NXDOMAIN
        }
        else
        {
            dns = AnswerFor(query, g_tls.answer);
        }
        const std::string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: " +
                                std::to_string(dns.size()) + "\r\n\r\n";
        g_tls.response.assign(hdr.begin(), hdr.end());
        g_tls.response.insert(g_tls.response.end(), dns.begin(), dns.end());
    }
    if (g_tls.read_pos >= g_tls.response.size())
        return 0;
    const size_t take = std::min<size_t>(cap, g_tls.response.size() - g_tls.read_pos);
    std::memcpy(buf, g_tls.response.data() + g_tls.read_pos, take);
    g_tls.read_pos += take;
    return static_cast<i64>(take);
}

void TlsSocketClose(TlsSocketState*)
{
    ++g_tls.closes;
}

} // namespace duetos::net::tls

namespace duetos::time
{
u64 RealtimeUnixFloored()
{
    return doq_test::kTestNowUnix;
}
} // namespace duetos::time

int main()
{
    SetupStack();
    ArpInsert(0, Ipv4Address{{10, 0, 0, 77}}, MacAddress{{0x52, 0x54, 0, 0, 0, 0x77}});
    TestMulticastMac();
    TestNoHookIsPlainUdp();
    res::ResolverInit();
    res::ResolverInit(); // idempotent
    TestPlainNameGoesToUdp53();
    TestCacheFollowsPolicyAndSession();
    TestShellLookupHoldsNoPlace();
    TestShellLookupSaysWhy();
    TestLocalGoesToMdnsOnly();
    TestMdnsOffLinkAnswerDropped();
    TestMdnsRoutingOffUsesDns();
    TestLiteralNeedsNoPacket();
    TestDohStrictAndFallback();
    TestDoqStrictAndFallback();
    TestMdnsResponder();
    TestQuerierAcceptsOwnResponderFormat();
    TestShellResolver();
    return ::duetos_host_test::finish_main("net_resolver_stack");
}
