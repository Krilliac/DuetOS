// Covers: kernel/net/stack.cpp (DNS client), kernel/net/dns_cache.cpp (net-dns-cache):
//   - an answer is reused until its TTL ends, and only for the same name, resolver and interface binding;
//   - several lookups run at once, identical ones share a packet, and each receipt reads only its own answer;
//   - nothing that fails the transaction checks (source, port, id, question) can complete a lookup or be cached;
//   - one process cannot push another one's lookup out.

#include "tcp_wire_harness.h"
#include "time/tick.h" // w2i_tick_shim: controllable TickCount()

#include <string>

namespace duetos::net
{
// Defined in stack.cpp; the IPv4 RX path is its only kernel caller.
void NetUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);
} // namespace duetos::net

namespace
{

using namespace tcp_wire;

constexpr u64 kPidA = 41;
constexpr u64 kPidB = 42;
constexpr u64 kSecond = 100; // ticks
const Ipv4Address kResolver = kPeerIp;
const Ipv4Address kOtherResolver{{10, 0, 0, 21}};

// ASSERT_TRUE returns a value; these test bodies return void.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        const bool ok_ = (cond);                                                                                       \
        EXPECT_TRUE(ok_);                                                                                              \
        if (!ok_)                                                                                                      \
            return;                                                                                                    \
    } while (false)

struct Query
{
    u16 port = 0;
    u16 id = 0;
    std::vector<u8> question; // name, type, class
};

// Every DNS query transmitted since the last call.
std::vector<Query> TakeQueries()
{
    std::vector<Query> out;
    for (const Captured& c : g_frames)
    {
        const u8* b = c.bytes.data();
        if (c.bytes.size() < 14 + 20 + 8 + 12 || b[12] != 0x08 || b[23] != 17)
            continue;
        const u8* udp = b + 34;
        if (((u32(udp[2]) << 8) | udp[3]) != 53)
            continue;
        const u32 dns_len = ((u32(udp[4]) << 8) | udp[5]) - 8;
        Query q;
        q.port = u16((u32(udp[0]) << 8) | udp[1]);
        q.id = u16((u32(udp[8]) << 8) | udp[9]);
        q.question.assign(udp + 8 + 12, udp + 8 + dns_len);
        out.push_back(q);
    }
    g_frames.clear();
    return out;
}

struct Rr
{
    std::vector<u8> owner; // wire name; empty = pointer to the question
    u32 ttl;
    std::vector<u8> rdata;
    u16 type = 1;
};

std::vector<u8> Wire(const char* name)
{
    std::vector<u8> out;
    std::string label;
    for (const char* p = name;; ++p)
    {
        if (*p != '.' && *p != '\0')
        {
            label += *p;
            continue;
        }
        out.push_back(u8(label.size()));
        out.insert(out.end(), label.begin(), label.end());
        label.clear();
        if (*p == '\0')
            break;
    }
    out.push_back(0);
    return out;
}

std::vector<u8> Reply(const Query& q, const std::vector<Rr>& answers, u8 rcode = 0)
{
    std::vector<u8> m = {u8(q.id >> 8), u8(q.id), 0x81, u8(0x80 | rcode), 0, 1, 0, u8(answers.size()), 0, 0, 0, 0};
    m.insert(m.end(), q.question.begin(), q.question.end());
    for (const Rr& rr : answers)
    {
        if (rr.owner.empty())
            m.insert(m.end(), {0xC0, 12});
        else
            m.insert(m.end(), rr.owner.begin(), rr.owner.end());
        m.insert(m.end(), {0, u8(rr.type), 0, 1, u8(rr.ttl >> 24), u8(rr.ttl >> 16), u8(rr.ttl >> 8), u8(rr.ttl), 0,
                           u8(rr.rdata.size())});
        m.insert(m.end(), rr.rdata.begin(), rr.rdata.end());
    }
    return m;
}

void Deliver(const Query& q, const std::vector<u8>& m, Ipv4Address from = kResolver)
{
    NetUdpDispatch(0, from, 53, q.port, m.data(), m.size());
}

DnsQueryReceipt Ask(const char* name, u64 owner = kDnsOwnerKernel, Ipv4Address resolver = kResolver)
{
    DnsQueryReceipt r = kInvalidDnsQueryReceipt;
    EXPECT_TRUE(NetDnsQueryA(0, resolver, name, owner, &r));
    EXPECT_EQ(r.owner, owner);
    return r;
}

u32 Last(DnsQueryReceipt r)
{
    const DnsResult d = NetDnsResultRead(r);
    return d.resolved ? d.ip.octets[3] : 0;
}

// The clock only moves here, so an ARP entry that aged out would make the next query wait forever: keep both fresh.
void Advance(u64 ticks)
{
    duetos::time::g_w2i_test_ticks += ticks;
    ArpInsert(0, kResolver, kPeerMac);
    ArpInsert(0, kOtherResolver, kPeerMac);
}

void Prepare()
{
    ResetStack();
    ArpInsert(0, kOtherResolver, kPeerMac);
    g_frames.clear();
}

// Resolve `name` through one packet; returns the number of packets it took.
u32 Resolve(const char* name, u8 last, u32 ttl)
{
    const DnsQueryReceipt r = Ask(name);
    const std::vector<Query> q = TakeQueries();
    if (!q.empty())
        Deliver(q[0], Reply(q[0], {{{}, ttl, {198, 51, 100, last}}}));
    EXPECT_TRUE(NetDnsResultRead(r).resolved);
    return u32(q.size());
}

void TestReuseUntilTtlEnds()
{
    Prepare();
    EXPECT_EQ(Resolve("www.example", 1, 30), 1u);
    DnsQueryReceipt r = Ask("WWW.Example."); // names compare without case, and the root dot adds nothing
    EXPECT_EQ(TakeQueries().size(), 0u);
    EXPECT_EQ(Last(r), 1u);
    Advance(29 * kSecond);
    EXPECT_EQ(Last(Ask("www.example", kPidA)), 1u);
    EXPECT_EQ(TakeQueries().size(), 0u);
    Advance(2 * kSecond);
    EXPECT_EQ(Resolve("www.example", 2, 86400), 1u);
    // An hour is the longest any answer is believed.
    Advance(3599 * kSecond);
    EXPECT_EQ(Last(Ask("www.example")), 2u);
    EXPECT_EQ(TakeQueries().size(), 0u);
    Advance(2 * kSecond);
    EXPECT_EQ(Resolve("www.example", 3, 0), 1u);
    // TTL 0 means use once (RFC 1035 3.2.1).
    EXPECT_EQ(Resolve("www.example", 4, 0), 1u);
    // The top bit makes a TTL zero (RFC 2181 8), not very long.
    EXPECT_EQ(Resolve("sign.example", 5, 0x80000100u), 1u);
    EXPECT_EQ(Resolve("sign.example", 5, 0x80000100u), 1u);
}

void TestCnameChain()
{
    Prepare();
    const DnsQueryReceipt r = Ask("alias.example");
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    const std::vector<u8> target = Wire("real.example");
    Deliver(q[0], Reply(q[0], {{{}, 10, target, 5},
                               {Wire("victim.example"), 3600, {203, 0, 113, 66}},
                               {target, 3600, {198, 51, 100, 7}},
                               {target, 3600, {198, 51, 100, 8}}}));
    EXPECT_EQ(Last(r), 7u);
    // Both addresses are kept and take turns.
    const u32 first = Last(Ask("alias.example"));
    const u32 second = Last(Ask("alias.example"));
    EXPECT_TRUE(first != second && first + second == 15u);
    EXPECT_EQ(TakeQueries().size(), 0u);
    // Records for other names in the same message are not believed, and neither is the chain's target.
    (void)Ask("victim.example");
    (void)Ask("real.example");
    EXPECT_EQ(TakeQueries().size(), 2u);
    // The shortest TTL of the chain counts.
    Advance(11 * kSecond);
    (void)Ask("alias.example");
    EXPECT_EQ(TakeQueries().size(), 1u);
}

void TestLookupsRunSideBySide()
{
    Prepare();
    const DnsQueryReceipt a = Ask("a.example", kPidA);
    const DnsQueryReceipt b = Ask("b.example", kPidB);
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 2u);
    EXPECT_TRUE(q[0].port != q[1].port);
    EXPECT_FALSE(NetDnsResultRead(a).superseded);
    Deliver(q[1], Reply(q[1], {{{}, 60, {198, 51, 100, 22}}}));
    EXPECT_EQ(Last(a), 0u);
    EXPECT_EQ(Last(b), 22u);
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 11}}}));
    EXPECT_EQ(Last(a), 11u);
    EXPECT_EQ(Last(b), 22u);
    DnsQueryReceipt forged = a;
    forged.owner = kPidB;
    EXPECT_FALSE(NetDnsResultRead(forged).resolved);
}

void TestIdenticalLookupsShareAPacket()
{
    Prepare();
    const DnsQueryReceipt a = Ask("same.example", kPidA);
    const DnsQueryReceipt b = Ask("Same.example", kPidB);
    std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    EXPECT_TRUE(a.transaction != b.transaction);
    // A caller that asks again after a second without an answer gets the packet sent again, unchanged: a second id or
    // port in flight for the same question would give a forger more chances (RFC 5452 5).
    Advance(kSecond + 1);
    const DnsQueryReceipt again = Ask("same.example", kPidA);
    const std::vector<Query> resent = TakeQueries();
    REQUIRE(resent.size() == 1u);
    EXPECT_EQ(resent[0].id, q[0].id);
    EXPECT_EQ(resent[0].port, q[0].port);
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 9}}}));
    EXPECT_EQ(Last(a), 9u);
    EXPECT_EQ(Last(b), 9u);
    EXPECT_EQ(Last(again), 9u);
    DnsQueryReceipt forged = a;
    forged.owner = kPidB;
    EXPECT_FALSE(NetDnsResultRead(forged).resolved);
}

void TestForgeriesNeverEnter()
{
    Prepare();
    const DnsQueryReceipt r = Ask("bank.example");
    std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    const std::vector<Rr> evil = {{{}, 3600, {203, 0, 113, 66}}};
    Query wrong = q[0];
    wrong.id ^= 1;
    Deliver(wrong, Reply(wrong, evil));
    wrong = q[0];
    wrong.port ^= 1;
    Deliver(wrong, Reply(wrong, evil));
    wrong = q[0];
    wrong.question = Wire("tank.example");
    wrong.question.insert(wrong.question.end(), {0, 1, 0, 1});
    Deliver(wrong, Reply(wrong, evil));
    Deliver(q[0], Reply(q[0], evil), kOtherResolver);
    Deliver(q[0], Reply(q[0], {}, 3), kOtherResolver); // a forged "no such name" is no better
    EXPECT_EQ(Last(r), 0u);
    EXPECT_FALSE(NetDnsResultRead(r).superseded);
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 5}}}));
    EXPECT_EQ(Last(r), 5u);
    // The transaction is over: a later message with the right numbers changes neither the receipt nor the cache.
    Deliver(q[0], Reply(q[0], evil));
    EXPECT_EQ(Last(r), 5u);
    EXPECT_EQ(Last(Ask("bank.example")), 5u);
}

void TestNoSuchNameIsRememberedBriefly()
{
    Prepare();
    const DnsQueryReceipt r = Ask("missing.example");
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    Deliver(q[0], Reply(q[0], {}, 3));
    EXPECT_FALSE(NetDnsResultRead(r).resolved);
    EXPECT_TRUE(NetDnsResultRead(r).superseded); // no answer will come: stop waiting
    const DnsQueryReceipt cached = Ask("missing.example");
    EXPECT_EQ(TakeQueries().size(), 0u);
    EXPECT_FALSE(NetDnsResultRead(cached).resolved);
    EXPECT_TRUE(NetDnsResultRead(cached).superseded);
    Advance(6 * kSecond);
    EXPECT_EQ(Resolve("missing.example", 3, 60), 1u);
    // A server failure says nothing about the name.
    const DnsQueryReceipt f = Ask("failing.example");
    const std::vector<Query> fq = TakeQueries();
    REQUIRE(fq.size() == 1u);
    Deliver(fq[0], Reply(fq[0], {}, 2));
    EXPECT_FALSE(NetDnsResultRead(f).superseded);
}

void TestCacheBelongsToOneNetwork()
{
    Prepare();
    EXPECT_EQ(Resolve("net.example", 1, 3600), 1u);
    (void)Ask("net.example", kDnsOwnerKernel, kOtherResolver);
    EXPECT_EQ(TakeQueries().size(), 1u);
    const DnsQueryReceipt cached = Ask("net.example");
    EXPECT_EQ(Last(cached), 1u);
    Prepare(); // unbind and bind again
    EXPECT_FALSE(NetDnsResultRead(cached).resolved);
    (void)Ask("net.example");
    EXPECT_EQ(TakeQueries().size(), 1u);
}

void TestOneProcessCannotEvictAnother()
{
    Prepare();
    const DnsQueryReceipt mine = Ask("mine.example", kPidB);
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    DnsQueryReceipt last = kInvalidDnsQueryReceipt;
    for (u32 i = 0; i < 40; ++i)
        last = Ask(("flood" + std::to_string(i) + ".example").c_str(), kPidA);
    const std::vector<Query> flood = TakeQueries();
    EXPECT_EQ(flood.size(), 40u);
    EXPECT_FALSE(NetDnsResultRead(mine).superseded);
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 77}}}));
    EXPECT_EQ(Last(mine), 77u);
    if (!flood.empty())
        Deliver(flood.back(), Reply(flood.back(), {{{}, 60, {198, 51, 100, 40}}}));
    EXPECT_EQ(Last(last), 40u);
}

void TestManyNames()
{
    Prepare();
    for (u32 i = 0; i < 300; ++i)
        EXPECT_EQ(Resolve(("host" + std::to_string(i) + ".example").c_str(), u8(1 + i % 250), 600), 1u);
    // The newest names are kept, the oldest made room.
    EXPECT_EQ(Resolve("host299.example", 1, 600), 0u);
    EXPECT_EQ(Resolve("host200.example", 1, 600), 0u);
    EXPECT_EQ(Resolve("host0.example", 1, 600), 1u);
}

} // namespace

int main()
{
    duetos::time::g_w2i_test_ticks = 1000;
    TestReuseUntilTtlEnds();
    TestCnameChain();
    TestLookupsRunSideBySide();
    TestIdenticalLookupsShareAPacket();
    TestForgeriesNeverEnter();
    TestNoSuchNameIsRememberedBriefly();
    TestCacheBelongsToOneNetwork();
    TestOneProcessCannotEvictAnother();
    TestManyNames();
    return ::duetos_host_test::finish_main("net_dns_cache");
}
