// tests/host/test_crypto_kat_ct_lg.cpp
//
// LG-crypto-kat-ct: crypto primitive hygiene over the REAL kernel TUs
// (hkdf.cpp, pbkdf2.cpp, prf.cpp, aes_gcm.cpp, rsa.cpp).
//
//   BS56  HKDF-Expand info > 256 and PBKDF2 salt > 252 used to be silent
//         limits (HKDF false, PBKDF2 void + output untouched). Known-answer
//         vectors (computed with Python hmac/hashlib) at 252/253/300 bytes.
//   BS57  PrfSelfTest was self-consistency only. Fixed multi-block KATs for
//         Prf() and KdfSha256() are checked here independently of it.
//   US6   A failing AES-GCM / RSA / HKDF boot KAT must fire the
//         kBootSelftestFail probe (verdict), not just print FAIL.
//   US16  The RSA short-PS check: a 7-octet PS is rejected and an 8-octet PS
//         is accepted over the same real SHA-256 DigestInfo, so the only
//         variable is the PS length.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "crypto/aes_gcm.h"
#include "crypto/hkdf.h"
#include "crypto/pbkdf2.h"
#include "crypto/prf.h"
#include "crypto/rsa.h"
#include "log/klog.h"

#include <cstring>
#include <string>
#include <vector>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace
{

using namespace duetos;
using namespace duetos::crypto;

bool Same(const u8* a, const u8* b, u32 n)
{
    return std::memcmp(a, b, n) == 0;
}

void TestHkdfLongInfo()
{
    const u8 ikm[22] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    const u8 salt[13] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    u8 info[300];
    for (u32 i = 0; i < sizeof(info); ++i)
        info[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);
    const u8 want[42] = {0x2f, 0x25, 0x46, 0xd3, 0x96, 0x43, 0xb2, 0xef, 0xfd, 0x9e, 0x39, 0x7a, 0x2e, 0x02,
                         0xac, 0xd2, 0xf0, 0x5b, 0x62, 0x6c, 0x9d, 0xf7, 0xb1, 0xad, 0x8f, 0x6d, 0x5d, 0x6c,
                         0xcc, 0x2f, 0xb9, 0x42, 0x34, 0x3e, 0x78, 0x8a, 0xe9, 0x59, 0xab, 0x2d, 0x3a, 0x20};
    u8 prk[32];
    EXPECT_TRUE(HkdfSha256Extract(salt, sizeof(salt), ikm, sizeof(ikm), prk));
    u8 okm[42] = {};
    EXPECT_TRUE(HkdfSha256Expand(prk, info, sizeof(info), okm, sizeof(okm)));
    EXPECT_TRUE(Same(okm, want, 42));
    u8 one_shot[42] = {};
    EXPECT_TRUE(HkdfSha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), one_shot, sizeof(one_shot)));
    EXPECT_TRUE(Same(one_shot, want, 42));
    // A 256-byte prefix of the same info is a different input: must differ.
    u8 okm256[42] = {};
    EXPECT_TRUE(HkdfSha256Expand(prk, info, 256, okm256, sizeof(okm256)));
    EXPECT_FALSE(Same(okm256, want, 42));

    // Extract reports invalid arguments instead of silently returning.
    u8 sentinel[32];
    std::memset(sentinel, 0xA5, sizeof(sentinel));
    EXPECT_FALSE(HkdfSha256Extract(nullptr, 4u, ikm, sizeof(ikm), sentinel));
    EXPECT_TRUE(sentinel[0] == 0xA5);
    EXPECT_FALSE(HkdfSha256Extract(salt, sizeof(salt), nullptr, 1u, sentinel));
}

std::vector<u8> Salt(u32 n)
{
    std::vector<u8> s(n);
    for (u32 i = 0; i < n; ++i)
        s[i] = static_cast<u8>((i * 5u + 1u) & 0xFFu);
    return s;
}

void CheckPbkdf2(u32 salt_len, const u8 (&want256)[40], const u8 (&want1)[30])
{
    const std::vector<u8> salt = Salt(salt_len);
    const u8* pw = reinterpret_cast<const u8*>("password");
    u8 dk256[40];
    std::memset(dk256, 0xA5, sizeof(dk256));
    EXPECT_TRUE(Pbkdf2HmacSha256(pw, 8, salt.data(), salt_len, 3, dk256, sizeof(dk256)));
    EXPECT_TRUE(Same(dk256, want256, 40));
    u8 dk1[30];
    std::memset(dk1, 0xA5, sizeof(dk1));
    EXPECT_TRUE(Pbkdf2HmacSha1(pw, 8, salt.data(), salt_len, 3, dk1, sizeof(dk1)));
    EXPECT_TRUE(Same(dk1, want1, 30));
}

// A password longer than the 64-byte SHA block takes HmacPartsPads' K' = H(K)
// branch for U_1 (hmac_parts.h) while U_2.. go through hmac.cpp; a divergence
// would silently change stored PBKDF2 records. Vectors: Python hashlib.pbkdf2_hmac.
void TestPbkdf2LongPassword()
{
    u8 pw[100];
    for (u32 i = 0; i < sizeof(pw); ++i)
        pw[i] = static_cast<u8>((i * 3u + 7u) & 0xFFu);
    const std::vector<u8> salt = Salt(16);
    const u8 w256[40] = {0x66, 0xcf, 0x56, 0x7c, 0xd7, 0xba, 0xac, 0x28, 0xbd, 0x03, 0x77, 0xbe, 0x93, 0x73,
                         0x65, 0x2f, 0x50, 0xfb, 0xe4, 0x44, 0x18, 0x35, 0xc7, 0x34, 0x75, 0x36, 0x23, 0x37,
                         0x41, 0xbd, 0x91, 0x55, 0x81, 0xcb, 0x90, 0x6b, 0xd6, 0x74, 0xed, 0xdb};
    const u8 w1[30] = {0x4c, 0xef, 0x2d, 0xf9, 0x6b, 0xbf, 0xf5, 0x45, 0x5b, 0xfc, 0x46, 0xf8, 0xe7, 0x8b, 0x48,
                       0xb0, 0x9e, 0x1a, 0xda, 0x2b, 0x68, 0x53, 0xb6, 0x18, 0x8e, 0x82, 0x69, 0x02, 0x32, 0xac};
    u8 dk256[40];
    EXPECT_TRUE(Pbkdf2HmacSha256(pw, sizeof(pw), salt.data(), 16, 3, dk256, sizeof(dk256)));
    EXPECT_TRUE(Same(dk256, w256, 40));
    u8 dk1[30];
    EXPECT_TRUE(Pbkdf2HmacSha1(pw, sizeof(pw), salt.data(), 16, 3, dk1, sizeof(dk1)));
    EXPECT_TRUE(Same(dk1, w1, 30));
}

void TestPbkdf2LongSalt()
{
    // 252 is the old last-accepted length (control); 253 and 300 used to
    // return void with `out` untouched.
    {
        const u8 w256[40] = {0x98, 0xb4, 0xaf, 0x8c, 0xe4, 0xe0, 0x25, 0xb5, 0x46, 0x45, 0x32, 0x3f, 0xa1, 0x32,
                             0xf5, 0xd7, 0x1f, 0x4b, 0x58, 0x27, 0x65, 0x8c, 0xe7, 0x5e, 0x4d, 0xff, 0xd4, 0x1c,
                             0xc6, 0x42, 0x20, 0x0f, 0x9a, 0xc6, 0xeb, 0x33, 0x74, 0xa4, 0x4e, 0x7e};
        const u8 w1[30] = {0x62, 0x8d, 0xb4, 0x12, 0xa4, 0xf9, 0x7d, 0x11, 0x4e, 0x58, 0xea, 0x27, 0x95, 0x8b, 0x97,
                           0xff, 0xe7, 0x19, 0x7f, 0xf0, 0x9e, 0x3d, 0x3c, 0xf1, 0x1f, 0x57, 0xb1, 0xcb, 0xb3, 0x71};
        CheckPbkdf2(252, w256, w1);
    }
    {
        const u8 w256[40] = {0x2f, 0x39, 0x49, 0xab, 0xc6, 0x54, 0x48, 0x99, 0x66, 0xee, 0x77, 0xed, 0x84, 0x16,
                             0xb6, 0x60, 0xd0, 0x60, 0x6c, 0x3c, 0x2b, 0xc7, 0xa2, 0x0f, 0x2c, 0x0b, 0x77, 0x15,
                             0xf5, 0x69, 0xef, 0x80, 0xac, 0x27, 0xf2, 0xe5, 0xc0, 0x16, 0xc8, 0x60};
        const u8 w1[30] = {0x8c, 0x3b, 0x3e, 0x04, 0x27, 0xe5, 0x7a, 0xf0, 0x8d, 0x53, 0x18, 0x5c, 0x43, 0xbd, 0x8d,
                           0x89, 0x87, 0x48, 0xf8, 0x8d, 0xa4, 0xe9, 0x34, 0xd9, 0xc5, 0x0f, 0xc6, 0x70, 0xbf, 0x48};
        CheckPbkdf2(253, w256, w1);
    }
    {
        const u8 w256[40] = {0x47, 0xf2, 0xfb, 0x80, 0xec, 0x91, 0xc6, 0x38, 0xfe, 0x7c, 0xa0, 0xed, 0xad, 0xb7,
                             0xef, 0x28, 0xe9, 0x95, 0x52, 0x01, 0x09, 0xae, 0xad, 0xf4, 0x22, 0xde, 0x86, 0x9c,
                             0xd1, 0x98, 0xad, 0x73, 0x3d, 0xef, 0x75, 0x7d, 0x21, 0xd4, 0x46, 0x3e};
        const u8 w1[30] = {0xaf, 0x6b, 0x0e, 0x3f, 0xc3, 0x6f, 0x7e, 0x71, 0x05, 0xf8, 0x76, 0xb3, 0xd2, 0x40, 0xc8,
                           0x9e, 0x04, 0x63, 0xba, 0x86, 0xdd, 0xfd, 0x95, 0x48, 0x60, 0xb0, 0xe2, 0xfa, 0x9b, 0xd1};
        CheckPbkdf2(300, w256, w1);
    }
    // Invalid arguments are reported, not silently ignored.
    u8 dk[8];
    EXPECT_FALSE(Pbkdf2HmacSha256(nullptr, 1, nullptr, 0, 1, dk, sizeof(dk)));
    EXPECT_FALSE(Pbkdf2HmacSha256(reinterpret_cast<const u8*>("p"), 1, nullptr, 0, 0, dk, sizeof(dk)));
    EXPECT_FALSE(Pbkdf2HmacSha1(reinterpret_cast<const u8*>("p"), 1, nullptr, 0, 1, nullptr, sizeof(dk)));
    EXPECT_FALSE(Pbkdf2HmacSha1(reinterpret_cast<const u8*>("p"), 1, nullptr, 0, 1, dk, 0));
}

void TestPrfKnownAnswers()
{
    // Same vectors PrfSelfTest now checks; recomputed here so the test does
    // not depend on the self-test it is pinning.
    const u8 key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const u8 seed[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
    const u8 want_prf[48] = {0x7b, 0x4a, 0x5a, 0x7e, 0xad, 0xdc, 0x02, 0xfa, 0x69, 0x8e, 0xd1, 0x1b,
                             0xf9, 0x11, 0x53, 0x66, 0x75, 0xb1, 0xd8, 0xbe, 0x6c, 0xe7, 0x5a, 0xda,
                             0xab, 0x7d, 0x6e, 0x7f, 0x5a, 0x62, 0x6b, 0xa3, 0xb1, 0x19, 0xa2, 0x16,
                             0x99, 0x1d, 0x41, 0x95, 0x0c, 0xe3, 0x83, 0x28, 0x56, 0xe6, 0x8e, 0x59};
    u8 got[48];
    Prf(key, 16, "Pairwise key expansion", seed, 8, 384, got);
    EXPECT_TRUE(Same(got, want_prf, 48));

    u8 k32[32];
    std::memset(k32, 0x0B, sizeof(k32));
    u8 ctx[10];
    for (u32 i = 0; i < 10; ++i)
        ctx[i] = static_cast<u8>(i);
    const u8 want_kdf[48] = {0x80, 0xe2, 0xd5, 0x40, 0xea, 0xfc, 0x7e, 0x13, 0xd2, 0x94, 0x55, 0x77,
                             0xa7, 0x0e, 0xcd, 0xaf, 0x57, 0xb6, 0xf5, 0x26, 0x31, 0xd3, 0x49, 0xc2,
                             0x8f, 0x7d, 0x3c, 0x8a, 0x2a, 0x0f, 0x2a, 0x58, 0xa1, 0xdf, 0x8e, 0xf7,
                             0x7c, 0xc3, 0xb6, 0x53, 0x77, 0x1e, 0x28, 0x5d, 0xfd, 0x45, 0xc7, 0x35};
    KdfSha256(k32, 32, "SAE KCK and PMK", ctx, 10, 384, got);
    EXPECT_TRUE(Same(got, want_kdf, 48));

    // The boot self-test itself runs the KATs (KASSERT aborts on mismatch).
    PrfSelfTest();
}

void TestSelfTestsPassAndStayQuiet()
{
    g_crypto_serial.clear();
    g_crypto_probe_fail_fires = 0;
    HkdfSelfTest();
    AesGcmSelfTest();
    RsaSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[hkdf] PASS") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[aes-gcm] PASS") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[rsa] PASS") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_EQ(g_crypto_probe_fail_fires, 0u);
}

void TestAesGcmFailureFiresVerdictProbe()
{
    struct Mutation
    {
        u32 which; // 0 v1_tag, 1 v2_ct, 2 v2_tag
        const char* line;
        u64 code;
    };
    const Mutation cases[3] = {
        {0, "[aes-gcm] FAIL v1-tag", 0x6C02u},
        {1, "[aes-gcm] FAIL v2-ct", 0x6C04u},
        {2, "[aes-gcm] FAIL v2-tag", 0x6C05u},
    };
    for (const Mutation& m : cases)
    {
        AesGcmSelfTestExpect bad = kAesGcmSelfTestExpect;
        if (m.which == 0)
            bad.v1_tag[3] ^= 0x01;
        else if (m.which == 1)
            bad.v2_ct[9] ^= 0x80;
        else
            bad.v2_tag[15] ^= 0x10;
        g_crypto_serial.clear();
        g_crypto_probe_fail_fires = 0;
        AesGcmSelfTestWith(bad);
        EXPECT_TRUE(g_crypto_serial.find(m.line) != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("PASS") == std::string::npos);
        EXPECT_EQ(g_crypto_probe_fail_fires, 1u);
        EXPECT_EQ(g_crypto_probe_last_value, m.code);
    }
}

void TestHkdfFailureFiresVerdictProbe()
{
    struct Mutation
    {
        u32 which; // 0 prk, 1 okm, 2 long_okm
        const char* line;
        u64 code;
    };
    const Mutation cases[3] = {
        {0, "[hkdf] FAIL extract", 0x4B01u},
        {1, "[hkdf] FAIL expand-bytes", 0x4B03u},
        {2, "[hkdf] FAIL long-info", 0x4B06u},
    };
    for (const Mutation& m : cases)
    {
        HkdfSelfTestExpect bad = kHkdfSelfTestExpect;
        if (m.which == 0)
            bad.prk[5] ^= 0x01;
        else if (m.which == 1)
            bad.okm[20] ^= 0x80;
        else
            bad.long_okm[41] ^= 0x10;
        g_crypto_serial.clear();
        g_crypto_probe_fail_fires = 0;
        HkdfSelfTestWith(bad);
        EXPECT_TRUE(g_crypto_serial.find(m.line) != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("PASS") == std::string::npos);
        EXPECT_EQ(g_crypto_probe_fail_fires, 1u);
        EXPECT_EQ(g_crypto_probe_last_value, m.code);
    }
}

void TestRsaFailureFiresVerdictProbe()
{
    g_crypto_serial.clear();
    g_crypto_probe_fail_fires = 0;
    RsaSelfTestWith(66); // real toy RSAVP1 result is 65
    EXPECT_TRUE(RsaSelfTestFailed());
    RsaSelfTestResetForTest(); // do not leak the latch into later tests
    EXPECT_TRUE(g_crypto_serial.find("[rsa] FAIL toy-rsavp1") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("PASS") == std::string::npos);
    EXPECT_EQ(g_crypto_probe_fail_fires, 1u);
    EXPECT_EQ(g_crypto_probe_last_value, 0x5A06u);
}

// Real SHA-256 DigestInfo prefix (RFC 8017 section 9.2 note 1), all-zero digest.
const u8 kSha256Prefix[19] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                              0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};

std::vector<u8> BuildEm(u32 ps_len)
{
    const u8 digest[32] = {};
    std::vector<u8> em;
    em.push_back(0x00);
    em.push_back(0x01);
    for (u32 i = 0; i < ps_len; ++i)
        em.push_back(0xFF);
    em.push_back(0x00);
    em.insert(em.end(), kSha256Prefix, kSha256Prefix + sizeof(kSha256Prefix));
    em.insert(em.end(), digest, digest + 32);
    return em;
}

void TestRsaPsBoundary()
{
    const u8 digest[32] = {};
    // 8 octets of PS is the minimum (control); 7 must be rejected.
    for (u32 ps = 4; ps <= 12; ++ps)
    {
        const std::vector<u8> em = BuildEm(ps);
        const bool ok = Pkcs1V15UnwrapAndMatch(em.data(), static_cast<u32>(em.size()), kSha256Prefix,
                                               sizeof(kSha256Prefix), digest, 32);
        EXPECT_EQ(ok, ps >= 8);
    }
    // A null digest is rejected whatever the layout (the old test relied on this).
    const std::vector<u8> em = BuildEm(8);
    EXPECT_FALSE(Pkcs1V15UnwrapAndMatch(em.data(), static_cast<u32>(em.size()), kSha256Prefix, sizeof(kSha256Prefix),
                                        nullptr, 0));
}

} // namespace

int main()
{
    TestHkdfLongInfo();
    TestPbkdf2LongSalt();
    TestPbkdf2LongPassword();
    TestPrfKnownAnswers();
    TestSelfTestsPassAndStayQuiet();
    TestAesGcmFailureFiresVerdictProbe();
    TestHkdfFailureFiresVerdictProbe();
    TestRsaFailureFiresVerdictProbe();
    TestRsaPsBoundary();
    return ::duetos_host_test::finish_main("crypto_kat_ct_lg");
}
