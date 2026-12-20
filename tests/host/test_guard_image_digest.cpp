// L08 fix cycle 1: Image Guard keys its hash deny list (and allowlist and "always"
// exceptions) on the digest of the WHOLE image file.
//   - ResolveImageDigest (security/guard_image_digest.h): a streamed image hands over
//     `full_sha256`; the in-memory prefix must never be hashed instead.
//   - FindDeniedDigest: a deny-list hit through the full-file digest.
// Pre-fix behaviour: CheckHashDeny hashed `bytes/size` (the header prefix of a streamed
// image), so two images sharing a prefix had one key and a listed streamed image was not
// denied. Without guard_image_digest.h this TU does not build.
#include "host_test_helper.h"
#include "security/guard_image_digest.h"
#include "util/types.h"

#include <cstring>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::security;

namespace
{

// Stand-in hash: any deterministic function of every input byte. The code under test
// is the choice of WHICH bytes are hashed, not the hash itself.
void FakeHash(const u8* data, u64 len, u8* out)
{
    for (u32 i = 0; i < 32; ++i)
        out[i] = static_cast<u8>(0x40u + i);
    for (u64 i = 0; i < len; ++i)
        out[i % 32] = static_cast<u8>((out[i % 32] * 33u) ^ data[i] ^ static_cast<u8>(i >> 5));
}

// Two "files" that share a 64-byte header prefix and differ only in the body.
std::vector<u8> MakeFile(u8 body_fill)
{
    std::vector<u8> f(4096, body_fill);
    for (u32 i = 0; i < 64; ++i)
        f[i] = static_cast<u8>(0xA0u + i);
    return f;
}

void TestPrefixCollidesWithoutFullDigest()
{
    const std::vector<u8> a = MakeFile(0x11);
    const std::vector<u8> b = MakeFile(0x22);
    u8 da[32], db[32];
    // Whole files in memory: distinct digests.
    EXPECT_TRUE(ResolveImageDigest(a.data(), a.size(), nullptr, FakeHash, da));
    EXPECT_TRUE(ResolveImageDigest(b.data(), b.size(), nullptr, FakeHash, db));
    EXPECT_TRUE(std::memcmp(da, db, 32) != 0);
    // A streamed read keeps only the 64-byte prefix: hashing it collides (the bug the
    // full digest exists to prevent).
    u8 pa[32], pb[32];
    EXPECT_TRUE(ResolveImageDigest(a.data(), 64, nullptr, FakeHash, pa));
    EXPECT_TRUE(ResolveImageDigest(b.data(), 64, nullptr, FakeHash, pb));
    EXPECT_TRUE(std::memcmp(pa, pb, 32) == 0);
}

void TestFullDigestWinsOverPrefix()
{
    const std::vector<u8> a = MakeFile(0x11);
    const std::vector<u8> b = MakeFile(0x22);
    u8 whole_a[32], whole_b[32];
    FakeHash(a.data(), a.size(), whole_a);
    FakeHash(b.data(), b.size(), whole_b);
    u8 ra[32], rb[32];
    // `bytes` is the shared prefix; the caller-supplied whole-file digest must be returned.
    EXPECT_TRUE(ResolveImageDigest(a.data(), 64, whole_a, FakeHash, ra));
    EXPECT_TRUE(ResolveImageDigest(b.data(), 64, whole_b, FakeHash, rb));
    EXPECT_TRUE(std::memcmp(ra, whole_a, 32) == 0);
    EXPECT_TRUE(std::memcmp(rb, whole_b, 32) == 0);
    EXPECT_TRUE(std::memcmp(ra, rb, 32) != 0);
}

void TestNothingToDigest()
{
    u8 out[32];
    std::memset(out, 0x5A, sizeof(out));
    EXPECT_TRUE(!ResolveImageDigest(nullptr, 0, nullptr, FakeHash, out));
    const u8 one = 1;
    EXPECT_TRUE(!ResolveImageDigest(&one, 0, nullptr, FakeHash, out));
    EXPECT_EQ(out[0], 0x5Au); // untouched on failure
    // A full digest alone is enough (a thread gate never has one, a streamed image may
    // pass no prefix).
    u8 full[32];
    std::memset(full, 0x33, sizeof(full));
    EXPECT_TRUE(ResolveImageDigest(nullptr, 0, full, FakeHash, out));
    EXPECT_TRUE(std::memcmp(out, full, 32) == 0);
}

void TestDenyListHitThroughFullDigest()
{
    const std::vector<u8> bad = MakeFile(0x66);
    const std::vector<u8> other = MakeFile(0x77);
    DeniedDigest list[2] = {};
    FakeHash(bad.data(), bad.size(), list[0].hash);
    list[0].label = "bad-streamed";
    list[1].label = nullptr; // terminator

    u8 whole_bad[32], whole_other[32];
    FakeHash(bad.data(), bad.size(), whole_bad);
    FakeHash(other.data(), other.size(), whole_other);

    // Streamed: only the prefix is in memory, the whole-file digest is passed.
    u8 d[32];
    EXPECT_TRUE(ResolveImageDigest(bad.data(), 64, whole_bad, FakeHash, d));
    const char* hit = FindDeniedDigest(list, d);
    EXPECT_TRUE(hit != nullptr && std::strcmp(hit, "bad-streamed") == 0);

    EXPECT_TRUE(ResolveImageDigest(other.data(), 64, whole_other, FakeHash, d));
    EXPECT_TRUE(FindDeniedDigest(list, d) == nullptr); // same prefix, different body: not denied

    // The pre-fix key (digest of the prefix) does not hit the listed whole-file digest.
    EXPECT_TRUE(ResolveImageDigest(bad.data(), 64, nullptr, FakeHash, d));
    EXPECT_TRUE(FindDeniedDigest(list, d) == nullptr);

    // An empty list and a null list deny nothing.
    const DeniedDigest empty[1] = {{{0}, nullptr}};
    EXPECT_TRUE(FindDeniedDigest(empty, whole_bad) == nullptr);
    EXPECT_TRUE(FindDeniedDigest(nullptr, whole_bad) == nullptr);
}

} // namespace

int main()
{
    TestPrefixCollidesWithoutFullDigest();
    TestFullDigestWinsOverPrefix();
    TestNothingToDigest();
    TestDenyListHitThroughFullDigest();
    return ::duetos_host_test::finish_main("tests/host/test_guard_image_digest.cpp");
}
