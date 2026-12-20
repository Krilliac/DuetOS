// L14: DoH response name walker compression-jump cap.
//
// SkipDnsNameSafe (kernel/net/doh.cpp) records every compression
// pointer it follows in two kDohMaxCompressionJumps-entry stack arrays.
// The `jumps >= kDohMaxCompressionJumps` check is the only thing that
// keeps a 17th pointer from writing past their ends, and the DNS answer
// comes from the DoH server, so a hostile or compromised resolver
// controls the chain. A chain of exactly 16 pointers is legal; one more
// must be refused before anything is recorded. Under the ASan/UBSan
// host-test build, removing the cap makes the 17-pointer cases abort
// with a stack-buffer-overflow instead of returning false.

#include "host_test_helper.h"

#include "net/doh.h"

#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net::doh;

void PutBe16(std::vector<u8>& v, u16 x)
{
    v.push_back(static_cast<u8>(x >> 8));
    v.push_back(static_cast<u8>(x & 0xFFu));
}

void PutHeader(std::vector<u8>& v, u16 qd, u16 an)
{
    PutBe16(v, 0x1234u); // txid
    PutBe16(v, 0x8180u); // QR=1, RD, RA, rcode 0
    PutBe16(v, qd);
    PutBe16(v, an);
    PutBe16(v, 0u);
    PutBe16(v, 0u);
}

void PutName(std::vector<u8>& v)
{
    const u8 kName[] = {6u, 'd', 'u', 'e', 't', 'o', 's', 5u, 'l', 'o', 'c', 'a', 'l', 0u};
    v.insert(v.end(), kName, kName + sizeof(kName));
}

// `n` pointers starting at the current end of `v`, each to the next
// 2-byte slot, then a real name: exactly `n` compression jumps.
void PutChain(std::vector<u8>& v, usize n)
{
    const usize start = v.size();
    for (usize i = 0; i < n; ++i)
    {
        const usize next = start + 2u * (i + 1u);
        v.push_back(static_cast<u8>(0xC0u | ((next >> 8) & 0x3Fu)));
        v.push_back(static_cast<u8>(next & 0xFFu));
    }
    PutName(v);
}

std::vector<u8> QuestionChain(usize n)
{
    std::vector<u8> v;
    PutHeader(v, 1u, 0u);
    PutChain(v, n);
    PutBe16(v, 1u); // QTYPE A
    PutBe16(v, 1u); // QCLASS IN
    return v;
}

std::vector<u8> AnswerChain(usize n)
{
    std::vector<u8> v;
    PutHeader(v, 1u, 1u);
    PutName(v);
    PutBe16(v, 1u);
    PutBe16(v, 1u);
    PutChain(v, n);
    PutBe16(v, 1u);  // TYPE A
    PutBe16(v, 1u);  // CLASS IN
    PutBe16(v, 0u);  // TTL hi
    PutBe16(v, 60u); // TTL lo
    PutBe16(v, 4u);  // RDLENGTH
    PutBe16(v, 0x0A00u);
    PutBe16(v, 0x0001u);
    return v;
}

void TestJumpCap()
{
    static_assert(kDohMaxCompressionJumps == 16u, "chain sizes below assume a 16-jump cap");
    DohDnsResponse resp{};

    // Exactly at the cap: accepted.
    const std::vector<u8> q16 = QuestionChain(16u);
    EXPECT_TRUE(DohParseDnsResponse(q16.data(), q16.size(), &resp));

    // One past the cap in the question section: refused.
    const std::vector<u8> q17 = QuestionChain(17u);
    EXPECT_FALSE(DohParseDnsResponse(q17.data(), q17.size(), &resp));

    // One past the cap in the answer section: refused.
    const std::vector<u8> a17 = AnswerChain(17u);
    EXPECT_FALSE(DohParseDnsResponse(a17.data(), a17.size(), &resp));

    // Far past the cap (64 pointers) in the answer section: refused.
    const std::vector<u8> a64 = AnswerChain(64u);
    EXPECT_FALSE(DohParseDnsResponse(a64.data(), a64.size(), &resp));
}

} // namespace

int main()
{
    TestJumpCap();
    return duetos_host_test::finish_main("net_doh_jump_cap_l14");
}
