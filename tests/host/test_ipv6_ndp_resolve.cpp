// Covers: kernel/net/ndp_resolve.h (RFC 4861 7.2.2 address resolution: solicit on a cache miss, bounded retries) on
// top of kernel/net/ipv6_wire.cpp's NdpCache (an NA is only admitted for an Incomplete entry armed by BeginResolve).

#include "host_test_helper.h"
#include "debug/probes.h"
#include "net/ipv6_wire.h"
#include "net/ndp_resolve.h"

#include <cstring>
#include <vector>

// ipv6_wire.cpp's boot self-test reporter fires a probe; the hosted test has no probe ring.
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::ipv6;

const MacAddress kOurMac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}};
const MacAddress kPeerMac{{0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF}};

Ipv6Address Addr(u8 last)
{
    Ipv6Address a{};
    a.octets[0] = 0xFE;
    a.octets[1] = 0x80;
    a.octets[15] = last;
    a.octets[13] = 0x12;
    a.octets[14] = 0x34;
    return a;
}

// Test world: a real NdpCache, a captured TX list and a fake clock. `na_at_sleep` > 0 delivers a crafted NA for
// the target on that sleep call (1-based), as the RX path would.
struct World
{
    NdpCache cache{};
    u64 now = 1000;
    u32 sleeps = 0;
    u32 na_at_sleep = 0;
    Ipv6Address target{};
    Ipv6Address our_ip{};
    std::vector<std::vector<u8>> frames;
};

bool IoLookup(void* c, u32 iface, const Ipv6Address& ip, u64 now, NdpEntry* out)
{
    return static_cast<World*>(c)->cache.Lookup(iface, ip, now, out);
}

bool IoBegin(void* c, u32 iface, const Ipv6Address& ip, u64 now)
{
    return static_cast<World*>(c)->cache.BeginResolve(iface, ip, now);
}

bool IoTx(void* c, const u8* frame, usize len)
{
    static_cast<World*>(c)->frames.emplace_back(frame, frame + len);
    return true;
}

u64 IoNow(void* c)
{
    return static_cast<World*>(c)->now;
}

void IoSleep(void* c, u64 ticks)
{
    World* w = static_cast<World*>(c);
    w->now += ticks;
    ++w->sleeps;
    if (w->na_at_sleep != 0 && w->sleeps == w->na_at_sleep)
    {
        u8 icmp[64] = {};
        usize icmp_len = 0;
        // Solicited + Override NA from the target, unicast to us, carrying the target's MAC (TLLA).
        const bool built = BuildNeighborAdvertisementIcmp(w->target, w->our_ip, w->target, 0x60u, &kPeerMac, icmp,
                                                          sizeof(icmp), &icmp_len);
        if (built)
            (void)w->cache.IngestNdpPacket(1, w->target, w->our_ip, 255, icmp, icmp_len, w->now);
    }
}

NdpSolicitIo MakeIo(World* w)
{
    return NdpSolicitIo{&IoLookup, &IoBegin, &IoTx, &IoNow, &IoSleep, w};
}

int TestSolicitThenResolve()
{
    World w;
    w.target = Addr(0x77);
    w.our_ip = Addr(0x01);
    w.na_at_sleep = 5;
    MacAddress mac{};
    const NdpResolveStatus st =
        NdpResolveWithSolicit(1, kOurMac, w.our_ip, w.target, /*retrans_ticks=*/100, MakeIo(&w), &mac);
    EXPECT_TRUE(st == NdpResolveStatus::Resolved);
    EXPECT_TRUE(std::memcmp(mac.octets, kPeerMac.octets, 6) == 0);
    // Exactly one NS went out, to the solicited-node multicast MAC 33:33:ff:<last 3 bytes of the target>.
    ASSERT_TRUE(w.frames.size() == 1);
    const std::vector<u8>& f = w.frames[0];
    ASSERT_TRUE(f.size() >= 14 + 40 + 24);
    EXPECT_TRUE(f[0] == 0x33 && f[1] == 0x33 && f[2] == 0xFF);
    EXPECT_TRUE(f[3] == w.target.octets[13] && f[4] == w.target.octets[14] && f[5] == w.target.octets[15]);
    EXPECT_EQ(f[12], 0x86);
    EXPECT_EQ(f[13], 0xDD);
    EXPECT_EQ(f[14 + 40], 135); // ICMPv6 Neighbor Solicitation
    return 0;
}

int TestNoAnswerGivesUpAfterThreeSolicits()
{
    World w;
    w.target = Addr(0x78);
    w.our_ip = Addr(0x01);
    MacAddress mac{};
    const NdpResolveStatus st = NdpResolveWithSolicit(1, kOurMac, w.our_ip, w.target, 100, MakeIo(&w), &mac);
    EXPECT_TRUE(st == NdpResolveStatus::Timeout);
    EXPECT_EQ(static_cast<u32>(w.frames.size()), kNdpResolveMaxSolicits);
    EXPECT_EQ(w.sleeps, kNdpResolveMaxSolicits * 100u);
    return 0;
}

int TestCacheHitSendsNothing()
{
    World w;
    w.target = Addr(0x79);
    w.our_ip = Addr(0x01);
    EXPECT_TRUE(w.cache.UpsertReachable(1, w.target, kPeerMac, w.now));
    MacAddress mac{};
    const NdpResolveStatus st = NdpResolveWithSolicit(1, kOurMac, w.our_ip, w.target, 100, MakeIo(&w), &mac);
    EXPECT_TRUE(st == NdpResolveStatus::Resolved);
    EXPECT_TRUE(w.frames.empty());
    EXPECT_EQ(w.sleeps, 0u);
    return 0;
}

int TestUnsolicitedNaIsNotAdmitted()
{
    // A forged NA for a target no one asked about must not create a usable entry: the resolver relies on its own
    // BeginResolve to admit the reply.
    World w;
    w.target = Addr(0x7A);
    w.our_ip = Addr(0x01);
    u8 icmp[64] = {};
    usize icmp_len = 0;
    ASSERT_TRUE(BuildNeighborAdvertisementIcmp(w.target, w.our_ip, w.target, 0x60u, &kPeerMac, icmp, sizeof(icmp),
                                               &icmp_len));
    (void)w.cache.IngestNdpPacket(1, w.target, w.our_ip, 255, icmp, icmp_len, w.now);
    NdpEntry e{};
    EXPECT_FALSE(w.cache.Lookup(1, w.target, w.now, &e));
    return 0;
}

int TestNextHopPlan()
{
    EXPECT_TRUE(DecideIpv6NextHop(true, false, false) == NextHopPlan::SolicitDst);
    EXPECT_TRUE(DecideIpv6NextHop(true, true, true) == NextHopPlan::SolicitDst);
    EXPECT_TRUE(DecideIpv6NextHop(false, false, false) == NextHopPlan::Fail); // RFC 4943: no router, no on-link
    EXPECT_TRUE(DecideIpv6NextHop(false, true, true) == NextHopPlan::UseRouterMac);
    EXPECT_TRUE(DecideIpv6NextHop(false, true, false) == NextHopPlan::SolicitRouter);
    return 0;
}

} // namespace

int main()
{
    if (TestSolicitThenResolve() != 0)
        return 1;
    if (TestNoAnswerGivesUpAfterThreeSolicits() != 0)
        return 1;
    if (TestCacheHitSendsNothing() != 0)
        return 1;
    if (TestUnsolicitedNaIsNotAdmitted() != 0)
        return 1;
    if (TestNextHopPlan() != 0)
        return 1;
    return ::duetos_host_test::finish_main("ipv6_ndp_resolve");
}
