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

// Offset just past the wire name starting at `off` (labels, or a 2-byte compression pointer).
usize SkipName(const u8* p, usize len, usize off)
{
    while (off < len)
    {
        if ((p[off] & 0xC0u) == 0xC0u)
            return off + 2u;
        if (p[off] == 0u)
            return off + 1u;
        off += 1u + p[off];
    }
    return len;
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

    // RFC 6762 6.7: no cache-flush bit in a legacy unicast reply. Check the raw class on the wire
    // (question class, then the answer's class), not only the decoded flag.
    EXPECT_FALSE(dec.answers[0].cache_flush);
    const usize q_end = SkipName(rep, rl, 12u);
    EXPECT_TRUE(q_end + 4u <= rl);
    EXPECT_EQ(Be16(rep + q_end + 2u), 0x0001u);
    const usize a_name_end = SkipName(rep, rl, q_end + 4u);
    EXPECT_TRUE(a_name_end + 4u <= rl);
    EXPECT_EQ(Be16(rep + a_name_end), kDnsTypeA);
    EXPECT_EQ(Be16(rep + a_name_end + 2u), 0x0001u);
}

// Every record type the responder marks cache-flush in a multicast reply (host A/AAAA, SRV, TXT)
// goes out with the plain class in a legacy unicast reply, in answers and additionals.
void TestLegacyUnicastNoCacheFlushAnywhere()
{
    const u8 ip4[4] = {10u, 0u, 2u, 15u};
    const u8 ip6[16] = {0xfeu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u};
    const u8 txt[7] = {6u, 'p', 'a', 't', 'h', '=', '/'};
    MdnsResponder r{};
    EXPECT_TRUE(r.Init("duetos.local", ip4, ip6));
    EXPECT_TRUE(r.RegisterService("_http._tcp.local", "DuetOS._http._tcp.local", 8080u, txt, sizeof(txt)));

    u8 q[128] = {};
    usize ql = 0;
    EXPECT_TRUE(MdnsBuildQuery("_http._tcp.local", kDnsTypePtr, false, q, sizeof(q), &ql));
    u8 rep[1024] = {};
    usize rl = 0;
    EXPECT_TRUE(r.HandleQueryFrom(q, ql, 40000u, rep, sizeof(rep), &rl));
    MdnsPacket dec{};
    EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
    EXPECT_EQ(dec.answer_count, 1u);
    EXPECT_TRUE(dec.additional_count >= 3u);
    for (u32 i = 0; i < dec.answer_count; ++i)
    {
        EXPECT_FALSE(dec.answers[i].cache_flush);
        EXPECT_TRUE(dec.answers[i].ttl <= 10u);
    }
    for (u32 i = 0; i < dec.additional_count; ++i)
    {
        EXPECT_FALSE(dec.additionals[i].cache_flush);
        EXPECT_TRUE(dec.additionals[i].ttl <= 10u);
    }

    // The same query from port 5353 keeps the cache-flush bit on the unique records.
    usize rl2 = 0;
    EXPECT_TRUE(r.HandleQueryFrom(q, ql, kMdnsPort, rep, sizeof(rep), &rl2));
    MdnsPacket dec2{};
    EXPECT_TRUE(MdnsDecodePacket(rep, rl2, &dec2));
    bool any_flush = false;
    for (u32 i = 0; i < dec2.additional_count; ++i)
        any_flush = any_flush || dec2.additionals[i].cache_flush;
    EXPECT_TRUE(any_flush);
}

// A QU question (QCLASS top bit set) is echoed with the plain class: the bit has no meaning in a
// response and a conventional resolver would not match the echoed question against its query.
void TestLegacyUnicastEchoStripsQuBit()
{
    const u8 ip4[4] = {10u, 0u, 2u, 15u};
    MdnsResponder r{};
    EXPECT_TRUE(r.Init("duetos.local", ip4, nullptr));
    u8 q[128] = {};
    usize ql = 0;
    EXPECT_TRUE(MdnsBuildQuery("duetos.local", kDnsTypeA, true, q, sizeof(q), &ql));
    const usize q_name_end = SkipName(q, ql, 12u);
    EXPECT_EQ(Be16(q + q_name_end + 2u), 0x8001u); // the query really carries QU
    u8 rep[512] = {};
    usize rl = 0;
    EXPECT_TRUE(r.HandleQueryFrom(q, ql, 40000u, rep, sizeof(rep), &rl));
    const usize q_end = SkipName(rep, rl, 12u);
    EXPECT_TRUE(q_end + 4u <= rl);
    EXPECT_EQ(Be16(rep + q_end), kDnsTypeA);
    EXPECT_EQ(Be16(rep + q_end + 2u), 0x0001u);
}

// A question whose name is a compression pointer past the question section is echoed as plain
// labels, so the reply never carries a pointer into bytes it does not contain.
void TestLegacyUnicastEchoReencodesName()
{
    const u8 ip4[4] = {10u, 0u, 2u, 15u};
    MdnsResponder r{};
    EXPECT_TRUE(r.Init("duetos.local", ip4, nullptr));
    // Header, then a question whose name is a pointer to offset 18, where the labels live (after the
    // question's own type/class). QDCOUNT=1.
    const u8 q[] = {0xab, 0xcd, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header
                    0xc0, 0x12, 0x00, 0x01, 0x00, 0x01,                                     // ptr->18, A, IN
                    6,    'd',  'u',  'e',  't',  'o',  's',  5,    'l',  'o',  'c',  'a',  'l', 0};
    u8 rep[512] = {};
    usize rl = 0;
    EXPECT_TRUE(r.HandleQueryFrom(q, sizeof(q), 40000u, rep, sizeof(rep), &rl));
    EXPECT_EQ(rep[12], 6u); // plain label, not 0xC0
    MdnsPacket dec{};
    EXPECT_TRUE(MdnsDecodePacket(rep, rl, &dec));
    EXPECT_EQ(dec.question_count, 1u);
    EXPECT_TRUE(MdnsNamesEqual(dec.questions[0].name, "duetos.local"));
    EXPECT_EQ(dec.answer_count, 1u);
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
    TestLegacyUnicastNoCacheFlushAnywhere();
    TestLegacyUnicastEchoStripsQuBit();
    TestLegacyUnicastEchoReencodesName();
    TestMulticastReplyUnchanged();
    TestLegacyUnicastCapacity();
    return duetos_host_test::finish_main("test_net_mdns_legacy");
}
