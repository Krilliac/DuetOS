// Covers: kernel/net/stack.cpp (DNS client), kernel/net/dns_cache.cpp (net-dns-cache):
//   - an answer is reused until its TTL ends, and only for the same name, resolver and interface binding;
//   - several lookups run at once, identical ones share a packet, and each receipt reads only its own answer;
//   - nothing that fails the transaction checks (source, port, id, question) can complete a lookup or be cached;
//   - one process cannot push another one's lookup out, not even one it shares, and cannot lock the kernel out.
// and kernel/net/dns_resolve.cpp (n-dns-bounds): a lookup nobody waits for any more gives its place back at once,
// whether its caller timed out, was killed or got a server failure; a full table means "try again".

#include "net/dns_resolve.h"
#include "sched/sched.h"
#include "tcp_wire_harness.h"
#include "time/tick.h" // w2i_tick_shim: controllable TickCount()
#include "util/random.h"

#include <functional>
#include <string>
#include <utility>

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
constexpr u64 kPidC = 43;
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

// Runs once per tick that a blocking call sleeps: the resolver, or another thread.
std::function<void()> g_each_tick;
// Times a sleeping call returned to the code under test: one per SchedSleepTicks and one per park, however many
// ticks either took.
u64 g_wakeups = 0;
bool g_parked = false;
struct Parked
{
    Parked() { g_parked = true; }
    ~Parked() { g_parked = false; }
};
bool g_killed = false;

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

bool Refused(const char* name, u64 owner)
{
    DnsQueryReceipt r = kInvalidDnsQueryReceipt;
    const bool asked = NetDnsQueryA(0, kResolver, name, owner, &r);
    return !asked && !DnsQueryReceiptIsValid(r);
}

bool Waiting(DnsQueryReceipt r)
{
    const DnsResult d = NetDnsResultRead(r);
    return !d.resolved && !d.superseded;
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
    g_each_tick = nullptr;
    g_after_tx = nullptr;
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
    EXPECT_TRUE(NetDnsResultRead(r).superseded);   // no answer will come: stop waiting
    EXPECT_TRUE(NetDnsResultRead(r).no_such_name); // callers stop retrying on this
    const DnsQueryReceipt cached = Ask("missing.example");
    EXPECT_EQ(TakeQueries().size(), 0u);
    EXPECT_FALSE(NetDnsResultRead(cached).resolved);
    EXPECT_TRUE(NetDnsResultRead(cached).superseded);
    EXPECT_TRUE(NetDnsResultRead(cached).no_such_name);
    Advance(6 * kSecond);
    EXPECT_EQ(Resolve("missing.example", 3, 60), 1u);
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

// An answer to a query from before a flush reaches its caller but is not remembered.
void TestFlushWhileAQueryIsOut()
{
    Prepare();
    const DnsQueryReceipt r = Ask("epoch.example");
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    NetDnsCacheFlush();
    Deliver(q[0], Reply(q[0], {{{}, 600, {198, 51, 100, 9}}}));
    EXPECT_EQ(Last(r), 9u);
    EXPECT_EQ(Resolve("epoch.example", 10, 600), 1u);
    EXPECT_EQ(Resolve("epoch.example", 10, 600), 0u);
}

// The transaction id of the last DHCP packet sent, or 0.
u32 TakeDhcpXid()
{
    u32 xid = 0;
    for (const Captured& c : g_frames)
    {
        const u8* b = c.bytes.data();
        if (c.bytes.size() < 14 + 20 + 8 + 240 || b[12] != 0x08 || b[23] != 17 || b[36] != 0 || b[37] != 67)
            continue;
        const u8* id = b + 42 + 4;
        xid = (u32(id[0]) << 24) | (u32(id[1]) << 16) | (u32(id[2]) << 8) | id[3];
    }
    g_frames.clear();
    return xid;
}

void DeliverDhcp(u8 type, u32 xid)
{
    std::vector<u8> m(236, 0);
    m[0] = 2;
    m[1] = 1;
    m[2] = 6;
    for (u32 i = 0; i < 4; ++i)
        m[4 + i] = u8(xid >> (24 - 8 * i));
    std::memcpy(m.data() + 16, kHostIp.octets, 4);
    std::memcpy(m.data() + 28, kHostMac.octets, 6);
    const Ipv4Address& ip = kResolver; // server, router and resolver in one
    m.insert(m.end(), {0x63, 0x82, 0x53, 0x63});
    m.insert(m.end(), {53, 1, type, 54, 4, ip.octets[0], ip.octets[1], ip.octets[2], ip.octets[3]});
    m.insert(m.end(), {1, 4, 255, 255, 255, 0, 3, 4, ip.octets[0], ip.octets[1], ip.octets[2], ip.octets[3]});
    m.insert(m.end(), {6, 4, ip.octets[0], ip.octets[1], ip.octets[2], ip.octets[3], 51, 4, 0, 0, 14, 16, 255});
    m.resize(304, 0);
    NetUdpDispatch(0, kResolver, 67, 68, m.data(), m.size());
}

// The same address, resolver and interface binding after a new lease can still be another network.
void TestNewLeaseEmptiesTheCache()
{
    Prepare();
    EXPECT_EQ(Resolve("lease.example", 1, 3600), 1u);
    EXPECT_EQ(Resolve("lease.example", 1, 3600), 0u);
    const NetInterfaceBinding before = Ask("lease.example").binding;
    REQUIRE(DhcpStart(0));
    const u32 xid = TakeDhcpXid();
    REQUIRE(xid != 0);
    DeliverDhcp(2, xid);
    EXPECT_FALSE(DhcpLeaseRead(0).valid);
    DeliverDhcp(5, xid);
    REQUIRE(DhcpLeaseRead(0).valid);
    Advance(0);
    g_frames.clear();
    const DnsQueryReceipt again = Ask("lease.example");
    EXPECT_TRUE(NetInterfaceBindingEqual(before, again.binding)); // nothing but the lease made the entry stale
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

// The flooder joins or starts the very lookup that the other principal waits for.
void TestSharedLookupSurvivesAFlood()
{
    for (const u64 victim : {kPidB, kDnsOwnerKernel})
    {
        Prepare();
        const DnsQueryReceipt first = Ask("shared.example", kPidA);
        const DnsQueryReceipt mine = Ask("shared.example", victim);
        const std::vector<Query> q = TakeQueries();
        REQUIRE(q.size() == 1u);
        for (u32 i = 0; i < 40; ++i)
            (void)Ask(("flood" + std::to_string(i) + ".example").c_str(), kPidA);
        EXPECT_EQ(TakeQueries().size(), 40u);
        EXPECT_TRUE(Waiting(mine));
        EXPECT_TRUE(Waiting(first)); // the flood used up lookups that nobody else waits for
        Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 77}}}));
        EXPECT_EQ(Last(mine), 77u);
    }
}

// Somebody else waits for every one of a process's lookups: a new name makes the process leave its oldest one, which
// stays on the wire for the other.
void TestProcessLeavesASharedLookup()
{
    Prepare();
    DnsQueryReceipt a[4];
    DnsQueryReceipt b[4];
    for (u32 i = 0; i < 4; ++i)
    {
        const std::string name = "both" + std::to_string(i) + ".example";
        a[i] = Ask(name.c_str(), kPidA);
        b[i] = Ask(name.c_str(), kPidB);
    }
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 4u);
    const DnsQueryReceipt fifth = Ask("fifth.example", kPidA);
    const std::vector<Query> q5 = TakeQueries();
    REQUIRE(q5.size() == 1u);
    EXPECT_TRUE(NetDnsResultRead(a[0]).superseded);
    EXPECT_FALSE(NetDnsResultRead(a[0]).no_such_name); // dropped, not answered
    for (u32 i = 0; i < 4; ++i)
    {
        EXPECT_TRUE(i == 0 || Waiting(a[i]));
        EXPECT_TRUE(Waiting(b[i]));
        Deliver(q[i], Reply(q[i], {{{}, 60, {198, 51, 100, u8(10 + i)}}}));
        EXPECT_EQ(Last(b[i]), 10u + i);
    }
    Deliver(q5[0], Reply(q5[0], {{{}, 60, {198, 51, 100, 5}}}));
    EXPECT_EQ(Last(fifth), 5u);
}

// Processes fill their share of the slots: the next one is refused, nobody loses a lookup, and the kernel's own
// lookups (revocation checks among them) still run.
void TestFullTableRefusesInsteadOfEvicting()
{
    Prepare();
    std::vector<DnsQueryReceipt> held;
    for (u32 i = 0; i < 4; ++i)
        held.push_back(Ask(("a" + std::to_string(i) + ".example").c_str(), kPidA));
    held.push_back(Ask("b0.example", kPidB));
    held.push_back(Ask("b1.example", kPidB));
    std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 6u);
    EXPECT_TRUE(Refused("b2.example", kPidB));
    EXPECT_TRUE(Refused("c.example", kPidC));
    EXPECT_EQ(TakeQueries().size(), 0u);

    const DnsQueryReceipt crl = Ask("crl.example");
    const DnsQueryReceipt ocsp = Ask("ocsp.example");
    const std::vector<Query> kq = TakeQueries();
    REQUIRE(kq.size() == 2u);
    // A process may share a lookup that a process waits for already, but not turn a kernel lookup into its own.
    EXPECT_TRUE(Refused("crl.example", kPidC));
    held.push_back(Ask("a0.example", kPidC));
    // Out of slots the kernel replaces its own oldest lookup, never a process's.
    const DnsQueryReceipt third = Ask("third.example");
    EXPECT_EQ(TakeQueries().size(), 1u);
    EXPECT_TRUE(NetDnsResultRead(crl).superseded);
    EXPECT_TRUE(Waiting(ocsp));
    EXPECT_TRUE(Waiting(third));
    for (const DnsQueryReceipt& r : held)
        EXPECT_TRUE(Waiting(r));

    // An answer makes room.
    Deliver(q[1], Reply(q[1], {{{}, 60, {198, 51, 100, 21}}}));
    EXPECT_EQ(Last(held[1]), 21u);
    EXPECT_TRUE(Waiting(Ask("c.example", kPidC)));
    EXPECT_EQ(TakeQueries().size(), 1u);
}

// A process with four shared lookups in a full table: refused, and it keeps what it has.
void TestRefusalCostsNothing()
{
    Prepare();
    DnsQueryReceipt a[4];
    for (u32 i = 0; i < 4; ++i)
    {
        const std::string name = "both" + std::to_string(i) + ".example";
        a[i] = Ask(name.c_str(), kPidA);
        (void)Ask(name.c_str(), kPidB);
    }
    (void)Ask("c0.example", kPidC);
    (void)Ask("c1.example", kPidC);
    EXPECT_TRUE(Refused("fifth.example", kPidA));
    for (const DnsQueryReceipt& r : a)
        EXPECT_TRUE(Waiting(r));
}

// Many principals on one name: the list has an end, but nobody on it is dropped and the kernel always gets a place.
void TestManyPrincipalsOnOneName()
{
    Prepare();
    std::vector<DnsQueryReceipt> held;
    for (u64 pid = 100; pid < 107; ++pid)
        held.push_back(Ask("popular.example", pid));
    EXPECT_TRUE(Refused("popular.example", 107));
    held.push_back(Ask("popular.example"));
    held.push_back(Ask("popular.example", 100)); // already on it
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 88}}}));
    for (const DnsQueryReceipt& r : held)
        EXPECT_EQ(Last(r), 88u);
}

// An answer nobody has read yet is not the first to go, even when its lookup started before all others.
void TestFreshAnswerOutlivesOlderOnes()
{
    Prepare();
    const DnsQueryReceipt mine = Ask("mine.example", kPidB);
    for (u32 i = 0; i < 4; ++i)
        (void)Ask(("a" + std::to_string(i) + ".example").c_str(), kPidA);
    for (u32 i = 0; i < 3; ++i)
        (void)Ask(("k" + std::to_string(i) + ".example").c_str());
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 8u);
    for (u32 i = 1; i <= 4; ++i)
        Deliver(q[i], Reply(q[i], {{{}, 60, {198, 51, 100, 1}}}));
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 77}}}));
    for (u32 i = 0; i < 4; ++i)
        (void)Ask(("next" + std::to_string(i) + ".example").c_str(), kPidA);
    EXPECT_EQ(TakeQueries().size(), 4u);
    EXPECT_EQ(Last(mine), 77u);
}

// ---- blocking lookups for a process (dns_resolve.cpp) --------------------------------------------------------------

struct Lookup
{
    DnsResolveStatus status;
    u32 last = 0;
    u64 ticks = 0;
};

Lookup Resolved(const char* name, u64 owner, u64 budget = 3 * kSecond)
{
    Lookup out{};
    Ipv4Address ip{};
    const u64 start = duetos::time::g_w2i_test_ticks;
    out.status = NetDnsResolveA(0, kResolver, name, owner, budget, &ip);
    out.last = ip.octets[3];
    out.ticks = duetos::time::g_w2i_test_ticks - start;
    return out;
}

// From now on the resolver answers every query one tick later: with `last`, or with a bare rcode.
void Answering(u8 last, u8 rcode = 0)
{
    g_each_tick = [last, rcode]
    {
        for (const Query& q : TakeQueries())
            Deliver(q, rcode != 0 ? Reply(q, {}, rcode) : Reply(q, {{{}, 60, {198, 51, 100, last}}}));
    };
}

// Two programs ask, one name after another, for names nobody answers. They hold nothing once their calls returned.
void TestDeadNamesHoldNoPlace()
{
    Prepare();
    for (u32 i = 0; i < 6; ++i)
    {
        const Lookup dead = Resolved(("dead" + std::to_string(i) + ".example").c_str(), i % 2 ? kPidA : kPidB, kSecond);
        EXPECT_TRUE(dead.status == DnsResolveStatus::TimedOut);
        EXPECT_TRUE(dead.ticks <= kSecond + 1);
    }
    EXPECT_EQ(TakeQueries().size(), 6u); // still unanswered
    Answering(7);
    const Lookup good = Resolved("good.example", kPidC);
    EXPECT_TRUE(good.status == DnsResolveStatus::Ok);
    EXPECT_EQ(good.last, 7u);
    EXPECT_TRUE(good.ticks < 5);
}

// The same for a caller that is killed while it waits, and it stops waiting at once.
void TestKilledCallersHoldNoPlace()
{
    Prepare();
    for (u32 i = 0; i < 6; ++i)
    {
        g_each_tick = [] { g_killed = true; };
        const Lookup dead = Resolved(("dead" + std::to_string(i) + ".example").c_str(), i % 2 ? kPidA : kPidB);
        EXPECT_TRUE(dead.status != DnsResolveStatus::Ok);
        EXPECT_TRUE(dead.ticks <= 2);
        g_killed = false;
    }
    EXPECT_EQ(TakeQueries().size(), 6u); // still unanswered
    Answering(7);
    EXPECT_TRUE(Resolved("good.example", kPidC).status == DnsResolveStatus::Ok);
}

// All receipts of a process for one name are the same. A thread that gives up must not end the wait of another one.
void TestOneThreadGivesUp()
{
    Prepare();
    DnsQueryReceipt other = Ask("both.example", kPidA);
    std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    EXPECT_TRUE(Resolved("both.example", kPidA, kSecond / 2).status == DnsResolveStatus::TimedOut);
    EXPECT_TRUE(Waiting(other));
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 9}}}));
    EXPECT_EQ(Last(other), 9u);
    DnsQueryReceipt copy = other; // giving up after the answer takes it from nobody
    NetDnsQueryCancel(&copy);
    EXPECT_FALSE(DnsQueryReceiptIsValid(copy));
    EXPECT_EQ(Last(other), 9u);
}

// The query ends with the last of all who wait for it, whoever that is, and not before.
void TestLastOneOutEndsTheQuery()
{
    Prepare();
    DnsQueryReceipt a1 = Ask("shared.example", kPidA);
    DnsQueryReceipt a2 = Ask("shared.example", kPidA);
    DnsQueryReceipt b = Ask("shared.example", kPidB);
    DnsQueryReceipt k = Ask("shared.example");
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    DnsQueryReceipt forged = b; // not the owner of that place
    forged.owner = kPidC;
    NetDnsQueryCancel(&forged);
    const DnsQueryReceipt b_copy = b;
    NetDnsQueryCancel(&a1);
    NetDnsQueryCancel(&a1); // twice is once
    EXPECT_TRUE(Waiting(a2));
    NetDnsQueryCancel(&b);
    EXPECT_TRUE(NetDnsResultRead(b_copy).superseded);
    EXPECT_TRUE(Waiting(a2));
    EXPECT_TRUE(Waiting(k));
    NetDnsQueryCancel(&k);
    // Asking again with the receipt in hand keeps the query, its id and its port.
    Advance(kSecond + 1);
    EXPECT_TRUE(NetDnsQueryA(0, kResolver, "shared.example", kPidA, &a2));
    const std::vector<Query> again = TakeQueries();
    REQUIRE(again.size() == 1u);
    EXPECT_EQ(again[0].id, q[0].id);
    EXPECT_EQ(again[0].port, q[0].port);
    const DnsQueryReceipt last = a2;
    NetDnsQueryCancel(&a2);
    EXPECT_TRUE(NetDnsResultRead(last).superseded);
    // Off the wire: a late answer is not believed.
    Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 66}}}));
    (void)Ask("shared.example");
    EXPECT_EQ(TakeQueries().size(), 1u);
}

// Four more names from other threads of the process push a lookup out. It comes back once they had time to finish,
// instead of pushing the oldest of them out in turn.
void TestPushedOutByItsOwnProcess()
{
    Prepare();
    DnsQueryReceipt rivals[4];
    u32 ticks = 0;
    g_each_tick = [&]
    {
        ++ticks;
        if (ticks == 3)
            for (u32 i = 0; i < 4; ++i)
                rivals[i] = Ask(("rival" + std::to_string(i) + ".example").c_str(), kPidA);
        if (ticks < 10)
            return;
        for (const Query& q : TakeQueries())
            Deliver(q, Reply(q, {{{}, 60, {198, 51, 100, 4}}}));
    };
    const Lookup mine = Resolved("mine.example", kPidA);
    EXPECT_TRUE(mine.status == DnsResolveStatus::Ok);
    EXPECT_TRUE(mine.ticks < 30);
    for (const DnsQueryReceipt& rival : rivals)
        EXPECT_EQ(Last(rival), 4u);
}

// The same while the packet is still being sent: the lookup went out and was pushed out, it was not refused.
void TestPushedOutWhileItIsSent()
{
    Prepare();
    DnsQueryReceipt rivals[4];
    const auto push_out = [&]
    {
        g_after_tx = nullptr;
        for (u32 i = 0; i < 4; ++i)
            rivals[i] = Ask(("rival" + std::to_string(i) + ".example").c_str(), kPidA);
    };
    g_after_tx = push_out;
    DnsQueryReceipt mine = kInvalidDnsQueryReceipt;
    EXPECT_TRUE(NetDnsQueryA(0, kResolver, "mine.example", kPidA, &mine));
    EXPECT_TRUE(NetDnsResultRead(mine).superseded);

    // So the blocking lookup waits before it asks again, and pushes none of the others out in turn.
    Prepare();
    g_after_tx = push_out;
    u32 ticks = 0;
    g_each_tick = [&]
    {
        if (++ticks < 5)
            return;
        for (const Query& q : TakeQueries())
            Deliver(q, Reply(q, {{{}, 60, {198, 51, 100, 4}}}));
    };
    const Lookup asked = Resolved("mine.example", kPidA);
    EXPECT_TRUE(asked.status == DnsResolveStatus::Ok);
    EXPECT_TRUE(asked.ticks < 30);
    for (const DnsQueryReceipt& rival : rivals)
        EXPECT_EQ(Last(rival), 4u);
}

u32 g_routed = 0;
DnsRouteKind g_route = DnsRouteKind::Udp;

DnsRoute CountingRoute(const char*, u64)
{
    ++g_routed;
    return DnsRoute{.kind = g_route};
}

// The policy decides once per lookup where it goes: asking again must not count, or start an encrypted exchange, again.
void TestRouteIsDecidedOncePerLookup()
{
    Prepare();
    NetDnsSetRouteHook(CountingRoute);
    for (u32 i = 0; i < 6; ++i)
        (void)Ask(("held" + std::to_string(i) + ".example").c_str(), i % 2 ? kPidA : kPidB);
    g_routed = 0;
    EXPECT_TRUE(Resolved("full.example", kPidC).status == DnsResolveStatus::TryAgain);
    EXPECT_EQ(g_routed, 1u);

    Prepare();
    g_routed = 0;
    g_route = DnsRouteKind::Refused;
    const Lookup refused = Resolved("refused.example", kPidC);
    EXPECT_TRUE(refused.status == DnsResolveStatus::NotSent);
    EXPECT_EQ(g_routed, 1u);
    EXPECT_EQ(TakeQueries().size(), 0u);
    g_route = DnsRouteKind::Udp;
    NetDnsSetRouteHook(nullptr);
}

u64 g_route_ticks = 0;

// A policy that asks an encrypted resolver first: it takes its time, then has the address or allows plain DNS.
DnsRoute SlowRoute(const char*, u64)
{
    Advance(g_route_ticks);
    return DnsRoute{.kind = g_route, .answer = {{198, 51, 100, 77}}};
}

// The budget is for the answer to the query. The time the policy took before it does not count: a dead encrypted
// resolver must not keep the fallback query from being sent, and an address that came late is still the address.
void TestPolicyTimeIsNotTheAnswersTime()
{
    NetDnsSetRouteHook(SlowRoute);
    for (const u64 ticks : {0u, 1u, 299u, 300u, 301u, 450u, 1200u})
    {
        g_route_ticks = ticks;
        g_route = DnsRouteKind::Udp;
        Prepare();
        Answering(7);
        const Lookup fallback = Resolved("slow.example", kPidA);
        EXPECT_TRUE(fallback.status == DnsResolveStatus::Ok);
        EXPECT_EQ(fallback.last, 7u);
        EXPECT_TRUE(fallback.ticks < ticks + 5);

        // Nobody answers the query either: it was sent, and waited for as long as without a policy.
        Prepare();
        const Lookup silent = Resolved("slow.example", kPidA);
        EXPECT_TRUE(silent.status == DnsResolveStatus::TimedOut);
        EXPECT_EQ(TakeQueries().size(), 1u);
        EXPECT_TRUE(silent.ticks >= ticks + 3 * kSecond && silent.ticks <= ticks + 3 * kSecond + 1);

        g_route = DnsRouteKind::Answered;
        for (const u64 budget : {u64(1), 3 * kSecond})
        {
            Prepare();
            const Lookup answered = Resolved("slow.example", kPidA, budget);
            EXPECT_TRUE(answered.status == DnsResolveStatus::Ok);
            EXPECT_EQ(answered.last, 77u);
            EXPECT_EQ(answered.ticks, ticks);
            EXPECT_EQ(TakeQueries().size(), 0u);
        }

        g_route = DnsRouteKind::Refused;
        Prepare();
        EXPECT_TRUE(Resolved("slow.example", kPidA).status == DnsResolveStatus::NotSent);
        EXPECT_EQ(TakeQueries().size(), 0u);
    }
    g_route = DnsRouteKind::Udp;
    NetDnsSetRouteHook(nullptr);
}

// The next query draws `port`. The stub generator steps s = s * a + c, and a query draws its id, then its port.
void NextQueryDraws(u16 port)
{
    const auto step = [](u64 s) { return s * 6364136223846793005ull + 1442695040888963407ull; };
    while (49152 + step(step(duetos::core::RandomU64())) % 16384 != port)
    {
    }
}

int g_locks_held = 0;
u32 g_releases = 0;             // how often the last held spinlock was released
u32 g_act_at = 0;               // the release after which ...
std::function<void()> g_action; // ... this runs once: another CPU between two critical sections

// A lookup may draw the port of one that is just ending. It must not end up with a binding that is about to go.
void TestPortOfAnEndingLookup()
{
    for (const bool answered : {false, true}) // given up, or its port collected by the next lookup
    {
        bool acted = true;
        u32 same_port = 0;
        u32 other_port = 0;
        for (u32 at = 1; acted; ++at)
        {
            Prepare();
            DnsQueryReceipt ending = Ask("ending.example", kPidA);
            const std::vector<Query> q = TakeQueries();
            REQUIRE(q.size() == 1u);
            if (answered)
                Deliver(q[0], Reply(q[0], {{{}, 60, {198, 51, 100, 1}}}));
            DnsQueryReceipt other = kInvalidDnsQueryReceipt;
            acted = false;
            g_action = [&]
            {
                acted = true;
                NextQueryDraws(q[0].port);
                other = Ask("other.example", kPidB);
            };
            g_act_at = g_releases + at;
            if (answered)
                (void)Ask("next.example", kPidC);
            else
                NetDnsQueryCancel(&ending);
            g_action = nullptr;
            if (!acted)
                break;
            u32 found = 0;
            for (const Query& sent : TakeQueries())
            {
                if (sent.question[1] != 'o')
                    continue;
                ++found;
                (sent.port == q[0].port ? same_port : other_port) += 1;
                Deliver(sent, Reply(sent, {{{}, 60, {198, 51, 100, 5}}}));
            }
            EXPECT_EQ(found, 1u);
            EXPECT_EQ(Last(other), 5u);
        }
        EXPECT_TRUE(same_port != 0);
        EXPECT_TRUE(other_port != 0);
    }
}

// "I cannot answer" from the resolver we asked ends the wait. It passes the same checks as an answer, says nothing
// about the name, and is not remembered.
void TestServerFailureEndsTheWait()
{
    for (const u8 rcode : {u8(2), u8(5)})
    {
        Prepare();
        const DnsQueryReceipt r = Ask("failing.example", kPidA);
        const std::vector<Query> q = TakeQueries();
        REQUIRE(q.size() == 1u);
        Query wrong = q[0];
        wrong.id ^= 1;
        Deliver(wrong, Reply(wrong, {}, rcode));
        wrong = q[0];
        wrong.port ^= 1;
        Deliver(wrong, Reply(wrong, {}, rcode));
        wrong = q[0];
        wrong.question = Wire("tailing.example");
        wrong.question.insert(wrong.question.end(), {0, 1, 0, 1});
        Deliver(wrong, Reply(wrong, {}, rcode));
        Deliver(q[0], Reply(q[0], {}, rcode), kOtherResolver);
        std::vector<u8> no_question = Reply(q[0], {}, rcode);
        no_question.resize(12);
        no_question[5] = 0;
        Deliver(q[0], no_question);
        EXPECT_TRUE(Waiting(r));

        Deliver(q[0], Reply(q[0], {}, rcode));
        const DnsResult failed = NetDnsResultRead(r);
        EXPECT_FALSE(failed.resolved);
        EXPECT_TRUE(failed.superseded);
        EXPECT_FALSE(failed.no_such_name);
        EXPECT_EQ(Resolve("failing.example", 3, 60), 1u);

        Prepare();
        Answering(0, rcode);
        const Lookup asked = Resolved("failing.example", kPidA);
        EXPECT_TRUE(asked.status == DnsResolveStatus::TryAgain);
        EXPECT_TRUE(asked.ticks < 5);
    }
}

// Anything the network can put in a failure reply: every rcode, every length, and records behind the question.
void TestOddFailureReplies()
{
    for (u8 rcode = 0; rcode < 16; ++rcode)
    {
        Prepare();
        const DnsQueryReceipt r = Ask("odd.example", kPidA);
        const std::vector<Query> q = TakeQueries();
        REQUIRE(q.size() == 1u);
        const std::vector<u8> whole = Reply(q[0], {}, rcode);
        for (size_t len = 0; len < whole.size(); ++len)
            Deliver(q[0], std::vector<u8>(whole.begin(), whole.begin() + std::ptrdiff_t(len)));
        std::vector<u8> bad = whole;
        bad[2] &= 0x7F; // a query, not a response
        Deliver(q[0], bad);
        bad = whole;
        bad[2] |= 0x02; // truncated
        Deliver(q[0], bad);
        EXPECT_TRUE(Waiting(r));
        Deliver(q[0], whole);
        const DnsResult d = NetDnsResultRead(r);
        EXPECT_FALSE(d.resolved);
        EXPECT_EQ(d.superseded, rcode == 0 || rcode == 2 || rcode == 3 || rcode == 5);
        EXPECT_EQ(d.no_such_name, rcode == 0 || rcode == 3);
        EXPECT_EQ(d.server_failed, rcode == 2 || rcode == 5);
    }
    // A failure that carries an address is still a failure.
    Prepare();
    const DnsQueryReceipt r = Ask("odd.example", kPidA);
    const std::vector<Query> q = TakeQueries();
    REQUIRE(q.size() == 1u);
    Deliver(q[0], Reply(q[0], {{{}, 60, {203, 0, 113, 66}}}, 2));
    EXPECT_TRUE(NetDnsResultRead(r).server_failed);
    EXPECT_EQ(Resolve("odd.example", 3, 60), 1u);
}

// Budgets, names and receipts at their limits.
void TestLimits()
{
    Prepare();
    EXPECT_TRUE(Resolved("zero.example", kPidA, 0).status != DnsResolveStatus::Ok);
    EXPECT_EQ(TakeQueries().size(), 0u);
    const Lookup one = Resolved("one.example", kPidA, 1);
    EXPECT_TRUE(one.status == DnsResolveStatus::TimedOut && one.ticks == 1);
    EXPECT_EQ(TakeQueries().size(), 1u);
    g_killed = true;
    EXPECT_TRUE(Resolved("killed.example", kPidA).status != DnsResolveStatus::Ok);
    g_killed = false;
    EXPECT_EQ(TakeQueries().size(), 0u);

    const std::string label(63, 'a');
    const std::string longest = label + "." + label + "." + label + "." + std::string(61, 'b');
    REQUIRE(longest.size() == kDnsMaxName);
    EXPECT_TRUE(Resolved(longest.c_str(), kPidA, 1).status == DnsResolveStatus::TimedOut);
    EXPECT_TRUE(Resolved((longest + "b").c_str(), kPidA).status == DnsResolveStatus::NotSent);
    EXPECT_TRUE(Resolved("", kPidA).status == DnsResolveStatus::NotSent);

    NetDnsQueryCancel(nullptr);
    DnsQueryReceipt none = kInvalidDnsQueryReceipt;
    NetDnsQueryCancel(&none);
    // A receipt from before the interface went away ends nothing.
    DnsQueryReceipt before = Ask("again.example", kPidA);
    Prepare();
    const DnsQueryReceipt after = Ask("again.example", kPidA);
    NetDnsQueryCancel(&before);
    EXPECT_TRUE(Waiting(after));
}

void TestNoSuchNameIsNotATimeout()
{
    Prepare();
    Answering(0, 3);
    const Lookup asked = Resolved("missing.example", kPidA);
    EXPECT_TRUE(asked.status == DnsResolveStatus::NoSuchName);
    EXPECT_TRUE(asked.ticks < 5);
}

// A process that finds the table full waits for a place as long as it would wait for an answer.
void TestFullTableMeansTryAgain()
{
    Prepare();
    for (u32 i = 0; i < 4; ++i)
        (void)Ask(("a" + std::to_string(i) + ".example").c_str(), kPidA);
    (void)Ask("b0.example", kPidB);
    (void)Ask("b1.example", kPidB);
    const std::vector<Query> held = TakeQueries();
    REQUIRE(held.size() == 6u);
    const Lookup full = Resolved("c.example", kPidC);
    EXPECT_TRUE(full.status == DnsResolveStatus::TryAgain);
    EXPECT_TRUE(full.ticks >= 3 * kSecond && full.ticks <= 3 * kSecond + 1);
    EXPECT_EQ(TakeQueries().size(), 0u);

    const u64 release = duetos::time::g_w2i_test_ticks + 2 * kSecond;
    g_each_tick = [&]
    {
        if (duetos::time::g_w2i_test_ticks < release)
            return;
        Deliver(held[0], Reply(held[0], {{{}, 60, {198, 51, 100, 1}}}));
        for (const Query& q : TakeQueries())
            Deliver(q, Reply(q, {{{}, 60, {198, 51, 100, 43}}}));
    };
    const Lookup late = Resolved("c.example", kPidC);
    EXPECT_TRUE(late.status == DnsResolveStatus::Ok);
    EXPECT_EQ(late.last, 43u);

    // Not every refusal is a full table: a name that cannot be asked for is refused at once.
    Prepare();
    const Lookup bad = Resolved("bad..example", kPidC);
    EXPECT_TRUE(bad.status == DnsResolveStatus::NotSent);
    EXPECT_TRUE(bad.ticks < 5);
}

// While the table is full the caller sleeps until a lookup ends, and looks again a few times a second for the places
// that free without an event. It does not wake every tick (core-2-2).
void TestFullTableWaitsWithoutPolling()
{
    Prepare();
    DnsQueryReceipt mine[4];
    for (u32 i = 0; i < 4; ++i)
        mine[i] = Ask(("a" + std::to_string(i) + ".example").c_str(), kPidA);
    (void)Ask("b0.example", kPidB);
    (void)Ask("b1.example", kPidB);
    REQUIRE(TakeQueries().size() == 6u);
    g_wakeups = 0;
    const Lookup full = Resolved("c.example", kPidC);
    EXPECT_TRUE(full.status == DnsResolveStatus::TryAgain);
    EXPECT_TRUE(full.ticks >= 3 * kSecond && full.ticks <= 3 * kSecond + 1);
    EXPECT_TRUE(g_wakeups <= 3 * kSecond / 10 + 2);

    // A place given back with NetDnsQueryCancel is an event: the waiter takes it at once, not at its next look.
    const u64 release = duetos::time::g_w2i_test_ticks + 5;
    g_each_tick = [&]
    {
        if (duetos::time::g_w2i_test_ticks == release)
            NetDnsQueryCancel(&mine[0]);
        for (const Query& q : TakeQueries())
            Deliver(q, Reply(q, {{{}, 60, {198, 51, 100, 44}}}));
    };
    const Lookup late = Resolved("c.example", kPidC);
    EXPECT_TRUE(late.status == DnsResolveStatus::Ok);
    EXPECT_EQ(late.last, 44u);
    EXPECT_TRUE(late.ticks >= 5 && late.ticks <= 8);

    // Killed while it waits for a place: it leaves at once.
    Prepare();
    for (u32 i = 0; i < 4; ++i)
        (void)Ask(("a" + std::to_string(i) + ".example").c_str(), kPidA);
    (void)Ask("b0.example", kPidB);
    (void)Ask("b1.example", kPidB);
    g_each_tick = [] { g_killed = true; };
    const Lookup killed = Resolved("c.example", kPidC);
    g_killed = false;
    EXPECT_TRUE(killed.status != DnsResolveStatus::Ok);
    EXPECT_TRUE(killed.ticks <= 2);
}

// With no free UDP binding a refused lookup ends nobody's wait: a waiter that it woke would be refused in turn and
// wake the next one, without a pause, until the budget of both is over.
void TestRefusalsDoNotWakeOneAnother()
{
    Prepare();
    const auto drop = [](u32, Ipv4Address, u16, u16, const void*, u64) {};
    u16 taken = 0;
    while (taken < kUdpBindingsMax && NetUdpBindRx(u16(20000 + taken), drop))
        ++taken;
    EXPECT_TRUE(taken > 0u);
    u32 refusals = 0;
    g_each_tick = [&] { refusals += Refused("other.example", kPidB) ? 1u : 0u; };
    g_wakeups = 0;
    const Lookup full = Resolved("c.example", kPidC);
    g_each_tick = nullptr;
    EXPECT_TRUE(full.status == DnsResolveStatus::TryAgain);
    EXPECT_TRUE(refusals >= 2 * kSecond);
    EXPECT_TRUE(g_wakeups <= 3 * kSecond / 10 + 2);

    // Somebody who joined a lookup that then finds no binding is told at once.
    u32 told = 0;
    for (u32 at = 1; at <= 12; ++at)
    {
        DnsQueryReceipt joined = kInvalidDnsQueryReceipt;
        bool did_join = false;
        bool asked = false;
        g_each_tick = [&]
        {
            if (std::exchange(asked, true))
                return;
            g_action = [&] { did_join = NetDnsQueryA(0, kResolver, "c.example", kPidB, &joined); };
            g_act_at = g_releases + at;
            EXPECT_TRUE(Refused("c.example", kPidC));
            g_action = nullptr;
        };
        const u64 start = duetos::time::g_w2i_test_ticks;
        NetDnsPlaceWait(10);
        g_each_tick = nullptr;
        if (!did_join)
            continue;
        ++told;
        EXPECT_TRUE(NetDnsResultRead(joined).superseded);
        EXPECT_EQ(duetos::time::g_w2i_test_ticks - start, 1u);
    }
    EXPECT_TRUE(told >= 1u);

    for (u16 i = 0; i < taken; ++i)
        EXPECT_TRUE(NetUdpBindRx(u16(20000 + i), nullptr));
    EXPECT_TRUE(Waiting(Ask("c.example", kPidC)));
}

// A process at its limit gives up its oldest lookup for a new one. The thread that waits for the old one is told at
// once, also when the lookup itself goes on for another process.
void TestAWaiterPushedOutIsToldAtOnce()
{
    for (const bool with_others : {false, true})
    {
        Prepare();
        DnsQueryReceipt mine[4];
        for (u32 i = 0; i < 4; ++i)
        {
            const std::string name = "a" + std::to_string(i) + ".example";
            mine[i] = Ask(name.c_str(), kPidA);
            if (with_others)
                (void)Ask(name.c_str(), kPidB);
        }
        bool asked = false;
        g_each_tick = [&]
        {
            if (!std::exchange(asked, true))
                (void)Ask("new.example", kPidA);
        };
        const u64 start = duetos::time::g_w2i_test_ticks;
        EXPECT_TRUE(NetDnsResultWait(mine[0], 50).superseded);
        g_each_tick = nullptr;
        EXPECT_EQ(duetos::time::g_w2i_test_ticks - start, 1u);
    }
}

// Lookups that are over their time do not count against the processes' share when a process joins a kernel lookup.
void TestExpiredLookupsDoNotCount()
{
    Prepare();
    for (u32 i = 0; i < 6; ++i)
        (void)Ask(("old" + std::to_string(i) + ".example").c_str(), i % 2 ? kPidA : kPidB);
    Advance(5 * kSecond);
    (void)Ask("crl.example");
    EXPECT_TRUE(Refused("crl.example", kPidC));
    Advance(6 * kSecond);
    EXPECT_TRUE(Waiting(Ask("crl.example", kPidC)));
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

void duetos::sync::HostSpinHook(int held)
{
    g_locks_held += held;
    if (g_locks_held == 0 && ++g_releases == g_act_at && g_action)
        std::exchange(g_action, nullptr)();
}

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
bool SchedCurrentTaskKillPending()
{
    return g_killed;
}
// Like the kernel's: a killed task does not sleep any more.
void SchedSleepTicks(u64 ticks)
{
    g_wakeups += g_parked ? 0u : 1u;
    for (u64 i = 0; i < ticks && !g_killed; ++i)
    {
        Advance(1);
        if (g_each_tick)
            g_each_tick();
    }
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64 ticks)
{
    ++g_wakeups;
    const Parked parked;
    for (u64 i = 0;; ++i)
    {
        if (g_killed)
            return WaitQueueBlockResult::Cancelled;
        if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
            return i == 0 ? WaitQueueBlockResult::SequenceChanged : WaitQueueBlockResult::Woken;
        if (i == ticks)
            return WaitQueueBlockResult::TimedOut;
        SchedSleepTicks(1);
    }
}
} // namespace duetos::sched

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
    TestFlushWhileAQueryIsOut();
    TestNewLeaseEmptiesTheCache();
    TestOneProcessCannotEvictAnother();
    TestSharedLookupSurvivesAFlood();
    TestProcessLeavesASharedLookup();
    TestFullTableRefusesInsteadOfEvicting();
    TestRefusalCostsNothing();
    TestManyPrincipalsOnOneName();
    TestFreshAnswerOutlivesOlderOnes();
    TestManyNames();
    TestDeadNamesHoldNoPlace();
    TestKilledCallersHoldNoPlace();
    TestOneThreadGivesUp();
    TestLastOneOutEndsTheQuery();
    TestPushedOutByItsOwnProcess();
    TestPushedOutWhileItIsSent();
    TestRouteIsDecidedOncePerLookup();
    TestPolicyTimeIsNotTheAnswersTime();
    TestPortOfAnEndingLookup();
    TestServerFailureEndsTheWait();
    TestOddFailureReplies();
    TestLimits();
    TestNoSuchNameIsNotATimeout();
    TestFullTableMeansTryAgain();
    TestFullTableWaitsWithoutPolling();
    TestRefusalsDoNotWakeOneAnother();
    TestAWaiterPushedOutIsToldAtOnce();
    TestExpiredLookupsDoNotCount();
    return ::duetos_host_test::finish_main("net_dns_cache");
}
