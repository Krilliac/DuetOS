// fx-net: the two in-kernel DNS pollers, compiled verbatim, against a strict
// model of the stack: one query slot, so every new query supersedes the
// pending one. The real stack runs a few lookups at once; there it happens
// only under load, but the pollers must cope in the same way.
//   - browser.cpp ResolveHost: lost datagram, slow resolver, dead resolver,
//     a rival lookup that must be allowed to finish;
//   - tls_revocation_net.cpp ResolveIpv4: a superseded OCSP lookup is re-sent
//     instead of waiting out its budget and soft-failing;
//   - both: a decided lookup makes NetDnsResultWait return at once, so the
//     policy's waits must still take time; a name that does not exist is not
//     asked for again;
//   - both: whatever the outcome, no lookup is left behind in the stack.

#include "host_test_helper.h"
#include "net/dns_retry.h"
#include "net/stack.h"

#include <cstring>
#include <string>

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;

struct Slot
{
    u64 transaction = 0;
    bool resolved = false;
    u64 answer_at = 0; // 0 = the datagram was lost
};

struct Model
{
    u64 now = 0;
    u64 next_transaction = 1;
    Slot slot{};
    u64 latency = 1;
    u32 drop_first = 0; // datagrams lost before one gets through
    u32 sends = 0;      // by the caller under test
    // The rival lookup (another thread's), sent at rival_at.
    u64 rival_at = 0;
    u64 rival_every = 0; // non-zero: a rival query every N ticks
    u64 rival_latency = 10;
    u64 rival_transaction = 0;
    bool rival_resolved = false;
    bool interrupted = false;
    i64 claims = 0;            // lookups asked for and not given back yet
    bool no_such_name = false; // the resolver's answer: the name has no address
};
Model g;

u64 Send(u64 latency, bool lost)
{
    g.slot = Slot{g.next_transaction++, false, lost ? 0 : g.now + latency};
    return g.slot.transaction;
}

void Tick()
{
    ++g.now;
    if (g.now == g.rival_at || (g.rival_every != 0 && g.now % g.rival_every == 0))
        g.rival_transaction = Send(g.rival_latency, false);
    if (g.slot.answer_at != 0 && g.now >= g.slot.answer_at)
        g.slot.resolved = true;
    if (g.rival_transaction != 0 && g.slot.transaction == g.rival_transaction && g.slot.resolved)
        g.rival_resolved = true;
}

} // namespace

namespace duetos::sched
{
void SchedSleepTicks(u64 ticks)
{
    for (u64 i = 0; i < ticks; ++i)
        Tick();
}
} // namespace duetos::sched

namespace duetos::net
{
bool ActiveIpv4ConfigRead(u32* iface, Ipv4InterfaceConfig* cfg, Ipv4ConfigRequirement)
{
    *iface = 0;
    *cfg = Ipv4InterfaceConfig{};
    return true;
}
bool NetDnsQueryA(u32, Ipv4Address, const char*, DnsQueryReceipt* out)
{
    const bool lost = g.drop_first != 0;
    if (lost)
        --g.drop_first;
    ++g.sends;
    // Like the stack: asking again with a receipt gives the older lookup back.
    g.claims += DnsQueryReceiptIsValid(*out) ? 0 : 1;
    *out = DnsQueryReceipt{NetInterfaceBinding{0, 1}, Send(g.latency, lost), kDnsOwnerKernel};
    return true;
}
void NetDnsQueryCancel(DnsQueryReceipt* receipt)
{
    g.claims -= DnsQueryReceiptIsValid(*receipt) ? 1 : 0;
    *receipt = kInvalidDnsQueryReceipt;
}
DnsResult NetDnsResultRead(DnsQueryReceipt receipt)
{
    DnsResult r{};
    r.superseded = receipt.transaction != g.slot.transaction;
    r.resolved = !r.superseded && g.slot.resolved;
    r.ip = Ipv4Address{{192, 0, 2, 7}};
    if (r.resolved && g.no_such_name)
    {
        r.resolved = false;
        r.superseded = true;
        r.no_such_name = true;
    }
    return r;
}
// Like the stack's: a decided lookup returns at once, without a sleep.
DnsResult NetDnsResultWait(DnsQueryReceipt receipt, u64 max_ticks)
{
    DnsResult r = NetDnsResultRead(receipt);
    for (u64 i = 0; i < max_ticks && !r.resolved && !r.superseded; ++i)
    {
        Tick();
        r = NetDnsResultRead(receipt);
    }
    return r;
}
namespace tls
{
bool ParseDottedQuad(const char*, Ipv4Address*)
{
    return false;
}
bool TlsSocketInterrupted()
{
    return g.interrupted;
}
#include "fx_net_resolve_ipv4.inc"
} // namespace tls
} // namespace duetos::net

namespace duetos::apps::browser
{
bool TryParseDottedQuad(const char*, net::Ipv4Address*)
{
    return false;
}
bool BrowserFetchInterrupted()
{
    return g.interrupted;
}
#include "fx_net_resolve_host.inc"
} // namespace duetos::apps::browser

namespace
{

bool Browser(const Model& m)
{
    g = m;
    duetos::net::Ipv4Address ip{};
    const bool ok = duetos::apps::browser::ResolveHost("example.test", &ip);
    EXPECT_EQ(g.claims, 0);
    return ok && ip.octets[3] == 7;
}

bool Revocation(const Model& m)
{
    g = m;
    duetos::net::Ipv4Address ip{};
    const bool ok = duetos::net::tls::ResolveIpv4("ocsp.test", &ip);
    EXPECT_EQ(g.claims, 0);
    return ok && ip.octets[3] == 7;
}

void TestBrowserResolve()
{
    Model prompt;
    EXPECT_TRUE(Browser(prompt));
    EXPECT_EQ(g.sends, 1u);

    // One lost datagram costs one re-send, not the whole budget.
    Model lossy;
    lossy.drop_first = 1;
    EXPECT_TRUE(Browser(lossy));
    EXPECT_EQ(g.sends, 2u);
    EXPECT_TRUE(g.now < 200u);
    lossy.drop_first = 2;
    EXPECT_TRUE(Browser(lossy));

    // A resolver that needs 3.2 s for every answer still works: re-sending
    // must not keep throwing the pending answer away.
    Model slow;
    slow.latency = 320;
    EXPECT_TRUE(Browser(slow));

    // Dead resolver: bounded.
    Model dead;
    dead.drop_first = 1000;
    EXPECT_FALSE(Browser(dead));
    EXPECT_TRUE(g.now <= 1000u);
}

void TestRivalLookupIsNotDisplaced()
{
    // Another lookup takes the slot 5 ticks in and needs 10 ticks. Both must
    // finish: re-sending at once would displace the rival in turn.
    Model m;
    m.latency = 20;
    m.rival_at = 5;
    EXPECT_TRUE(Browser(m));
    EXPECT_TRUE(g.rival_resolved);

    // A rival that never stops: give up, bounded.
    Model storm;
    storm.latency = 20;
    storm.rival_every = 2;
    EXPECT_FALSE(Browser(storm));
    EXPECT_TRUE(g.now <= 1000u);
}

void TestRevocationLookup()
{
    Model prompt;
    EXPECT_TRUE(Revocation(prompt));
    Model m;
    m.latency = 20;
    m.rival_at = 5;
    EXPECT_TRUE(Revocation(m));
    EXPECT_TRUE(g.rival_resolved);
    Model dead;
    dead.drop_first = 1000;
    EXPECT_FALSE(Revocation(dead));
    EXPECT_TRUE(g.now <= 500u);
}

// "This name does not exist" is an answer: one query, no retries.
void TestNoSuchName()
{
    Model m;
    m.latency = 20;
    m.no_such_name = true;
    EXPECT_FALSE(Browser(m));
    EXPECT_EQ(g.sends, 1u);
    EXPECT_TRUE(g.now <= 21u);
    EXPECT_FALSE(Revocation(m));
    EXPECT_EQ(g.sends, 1u);
    EXPECT_TRUE(g.now <= 21u);
}

// Stop, logout or the fetch deadline end a lookup at once.
void TestInterrupted()
{
    Model m;
    m.drop_first = 1000;
    m.interrupted = true;
    EXPECT_FALSE(Browser(m));
    EXPECT_TRUE(g.now <= 1u);
    EXPECT_FALSE(Revocation(m));
    EXPECT_TRUE(g.now <= 1u);
}

} // namespace

int main()
{
    TestBrowserResolve();
    TestRivalLookupIsNotDisplaced();
    TestRevocationLookup();
    TestNoSuchName();
    TestInterrupted();
    return duetos_host_test::finish_main("dns_retry_callers");
}
