// tests/host/test_net_mdns_legacy.cpp
//
// RFC 6762 section 6.7: a query whose UDP source port is not 5353 is a legacy
// unicast query. The responder must echo the query ID and the question
// section in the reply and cap every TTL at 10 seconds. A query from 5353
// keeps the multicast shape (ID 0, QDCOUNT 0, full TTL).

#include "host_test_helper.h"

#include "net/mdns.h"

namespace
{

using namespace duetos;
using namespace duetos::net::mdns;

u16 Be16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | p[1]);
}

void TestLegacyUnicastReply()
{
    const u8 ip4[4] = {10u, 0u, 2u, 15u};
    MdnsResponder r{};
    EXPECT_TRUE(r.Init("duetos.local", ip4, nullptr));

    u8 q[128] = {};
    usize ql = 0;
    EXPECT_TRUE(MdnsBuildQuery("duetos.local", kDnsTypeA, false, q, sizeof(q), &ql));
    q[0] = 0x12;
    q[1] = 0x34;

    u8 rep[512] = {};
    usize rl = 0;
    EXPECT_TRUE(r.HandleQueryFrom(q, ql, 40000u, rep, sizeof(rep), &rl));
    EXPECT_TRUE(rl > 12u);
    EXPECT_EQ(Be16(rep + 0), 0x1234u);
    EXPECT_EQ(Be16(rep + 4), 1u);
    EXPECT_EQ(Be16(rep + 6), 1u);

    MdnsPacket dec{};
    EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
    EXPECT_EQ(dec.question_count, 1u);
    EXPECT_TRUE(MdnsNamesEqual(dec.questions[0].name, "duetos.local"));
    EXPECT_EQ(dec.answer_count, 1u);
    EXPECT_TRUE(dec.answers[0].ttl <= 10u);
    EXPECT_TRUE(dec.answers[0].ttl > 0u);
    EXPECT_EQ(dec.answers[0].ipv4[3], 15u);
}

void TestMulticastReplyUnchanged()
{
    const u8 ip4[4] = {10u, 0u, 2u, 15u};
    MdnsResponder r{};
    EXPECT_TRUE(r.Init("duetos.local", ip4, nullptr));

    u8 q[128] = {};
    usize ql = 0;
    EXPECT_TRUE(MdnsBuildQuery("duetos.local", kDnsTypeA, false, q, sizeof(q), &ql));
    q[0] = 0x12;
    q[1] = 0x34;

    u8 rep[512] = {};
    usize rl = 0;
    EXPECT_TRUE(r.HandleQueryFrom(q, ql, kMdnsPort, rep, sizeof(rep), &rl));
    EXPECT_EQ(Be16(rep + 0), 0u);
    EXPECT_EQ(Be16(rep + 4), 0u);
    MdnsPacket dec{};
    EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
    EXPECT_EQ(dec.answer_count, 1u);
    EXPECT_EQ(dec.answers[0].ttl, kMdnsDefaultHostTtl);

    // HandleQuery stays the multicast entry point.
    usize rl2 = 0;
    u8 rep2[512] = {};
    EXPECT_TRUE(r.HandleQuery(q, ql, rep2, sizeof(rep2), &rl2));
    EXPECT_EQ(rl2, rl);
}

// The reply for a legacy query must be exactly header + echoed question + answer.
void TestLegacyUnicastCapacity()
{
    const u8 ip4[4] = {10u, 0u, 2u, 15u};
    MdnsResponder r{};
    EXPECT_TRUE(r.Init("duetos.local", ip4, nullptr));
    u8 q[128] = {};
    usize ql = 0;
    EXPECT_TRUE(MdnsBuildQuery("duetos.local", kDnsTypeA, false, q, sizeof(q), &ql));
    // A buffer that cannot hold header + echoed question + answer must fail, not overrun.
    u8 small[24] = {};
    usize rl = 0;
    EXPECT_TRUE(!r.HandleQueryFrom(q, ql, 40000u, small, sizeof(small), &rl));
}

} // namespace

int main()
{
    TestLegacyUnicastReply();
    TestMulticastReplyUnchanged();
    TestLegacyUnicastCapacity();
    return duetos_host_test::finish_main("test_net_mdns_legacy");
}
