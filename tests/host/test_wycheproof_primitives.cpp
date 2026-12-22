// cert-ecdsa-der-and-edge-vectors: X25519, AES-128-GCM and AES key wrap
// against Wycheproof, the RFC 7748 iteration and the GCM specification's
// cases 3 and 4. These were expected to pass at once; the comments say which
// change to the code each group was seen to catch.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "crypto/aes.h"
#include "crypto/aes_gcm.h"
#include "crypto/aes_keywrap.h"
#include "crypto/x25519.h"
#include "wycheproof_vectors.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <string>
#include <vector>

namespace
{
using duetos::u32;
using duetos::u8;
using namespace duetos::crypto;

std::vector<u8> Hex(const char* s)
{
    std::vector<u8> out;
    for (; s[0] != '\0'; s += 2)
        out.push_back(static_cast<u8>(std::stoi(std::string(s, 2), nullptr, 16)));
    return out;
}

void Fail(const char* what, int tc, const char* comment)
{
    std::fprintf(stderr, "FAIL: %s tcId %d (%s)\n", what, tc, comment);
    ++duetos_host_test::failure_count();
}

// Catches: `o[15] &= 0x7fff` removed from Unpack25519 (keys with the top bit set).
void TestX25519Table()
{
    static_assert(std::size(wycheproof::kX25519) == 130);
    for (const auto& v : wycheproof::kX25519)
    {
        u8 out[32];
        X25519(out, Hex(v.priv).data(), Hex(v.pub).data());
        if (std::memcmp(out, Hex(v.shared).data(), 32) != 0)
            Fail("X25519", v.tc, v.comment);
    }
}

// RFC 7748 section 5.2: k and u start as 9; each round k = X25519(k, u), u = old k.
void TestX25519Iterated()
{
    u8 k[32] = {9};
    u8 u[32] = {9};
    for (int round = 1; round <= 1000; ++round)
    {
        u8 next[32];
        X25519(next, k, u);
        std::memcpy(u, k, 32);
        std::memcpy(k, next, 32);
        if (round == 1)
            EXPECT_TRUE(std::memcmp(
                            k, Hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079").data(), 32) == 0);
    }
    EXPECT_TRUE(std::memcmp(k, Hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51").data(), 32) ==
                0);
}

void CheckGcm(const char* what, const wycheproof::AesGcm& v)
{
    const std::vector<u8> key = Hex(v.key), iv = Hex(v.iv), aad = Hex(v.aad), msg = Hex(v.msg), ct = Hex(v.ct),
                          tag = Hex(v.tag);
    const u32 n = static_cast<u32>(msg.size());
    std::vector<u8> out(msg.size() + 1, 0xEE);
    u8 got_tag[kGcmTagBytes] = {};
    const bool sealed = AesGcm128Encrypt(key.data(), iv.data(), aad.data(), static_cast<u32>(aad.size()), msg.data(), n,
                                         out.data(), got_tag);
    const bool same = sealed && std::equal(ct.begin(), ct.end(), out.begin()) && out[n] == 0xEE &&
                      std::memcmp(got_tag, tag.data(), kGcmTagBytes) == 0;
    // An altered tag differs from ours, so sealing must not reproduce it.
    if (same != v.valid)
        Fail(what, v.tc, v.comment);
    std::fill(out.begin(), out.end(), static_cast<u8>(0xEE));
    const bool opened = AesGcm128Decrypt(key.data(), iv.data(), aad.data(), static_cast<u32>(aad.size()), ct.data(), n,
                                         tag.data(), out.data());
    const bool untouched = std::vector<u8>(out.size(), 0xEE) == out;
    const bool right = opened && std::equal(msg.begin(), msg.end(), out.begin());
    if (opened != v.valid || (v.valid ? !right : !untouched))
        Fail(what, v.tc, v.comment);
}

// Catches: the AAD and ciphertext lengths swapped in the last GHASH block (case 4 and every row with AAD).
void TestGcm()
{
    static_assert(std::size(wycheproof::kAesGcm128) == 32);
    for (const auto& v : wycheproof::kAesGcm128)
        CheckGcm("AES-GCM", v);
    // McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", appendix B, test cases 3 and 4.
    CheckGcm("GCM spec", {3, true, "no AAD, four blocks", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
                          "",
                          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
                          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
                          "4d5c2af327cd64a62cf35abd2ba6fab4"});
    CheckGcm("GCM spec", {4, true, "20 bytes of AAD, short last block", "feffe9928665731c6d6a8f9467308308",
                          "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                          "5bc94fbc3221a5db94fae95ae7121a47"});
}

void TestKeyWrap()
{
    static_assert(std::size(wycheproof::kAesKeyWrap128) == 10);
    for (const auto& v : wycheproof::kAesKeyWrap128)
    {
        const std::vector<u8> msg = Hex(v.msg), ct = Hex(v.ct);
        AesCtx kek{};
        AesKeyExpand128(kek, Hex(v.key).data());
        std::vector<u8> wrapped(msg.size() + 8), opened(ct.size());
        const bool same = AesKeyWrap(kek, msg.data(), static_cast<u32>(msg.size()), wrapped.data()) && wrapped == ct;
        const bool ok = AesKeyUnwrap(kek, ct.data(), static_cast<u32>(ct.size()), opened.data());
        const bool right = ok && std::equal(msg.begin(), msg.end(), opened.begin());
        if (same != v.valid || (v.valid ? !right : ok))
            Fail("AES-KW", v.tc, v.comment);
    }
}
} // namespace

int main()
{
    TestX25519Table();
    TestX25519Iterated();
    TestGcm();
    TestKeyWrap();
    return duetos_host_test::finish_main("wycheproof_primitives");
}
