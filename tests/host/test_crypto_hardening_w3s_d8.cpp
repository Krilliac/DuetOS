// tests/host/test_crypto_hardening_w3s_d8.cpp
//
// Hosted regression test for the crypto / X.509 hardening lane (triage
// group G8: S5, S17, S18, S19, S23). Compiles the real kernel TUs:
//
//   - kernel/crypto/block_loop.h   HasFullBlock (S18/S19 wrap-safe predicate)
//   - kernel/crypto/sha1/256/384   streaming Update across block boundaries
//   - kernel/crypto/aes_gcm.cpp    AAD length cap (S19), round trip + tamper
//   - kernel/crypto/aes.cpp        constant-time S-box circuit (S5): the
//                                  exhaustive self-test + FIPS 197 KATs
//   - kernel/crypto/x509.cpp       strict DER INTEGER gate for the RSA
//                                  modulus and exponent (S17)
//   - kernel/net/x509_verify.cpp   IP-literal host matching (S23)
//
// RED evidence on the pre-fix code: the S18 predicate cases fail against the
// additive `i + block <= length` form; the S19 over-cap AAD call reads far
// past its 16-byte buffer (ASan heap/stack-buffer-overflow); the S17 parses
// of a 17-byte, negative and non-minimal exponent all returned Ok; the S23
// CN=10.0.0.1 and DNS:10.0.0.1 leaves verified for host "10.0.0.1" while the
// iPAddress-SAN leaf did not.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "crypto/aes.h"
#include "crypto/aes_gcm.h"
#include "crypto/asn1.h"
#include "crypto/block_loop.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/x509.h"
#include "net/x509_verify.h"
#include "x509_ip_san_fixtures_w3s_d8.h"

#include <cstring>
#include <string>
#include <vector>

using namespace duetos;
using namespace duetos::crypto;
using namespace duetos_host_test;

namespace
{

// S18 / S19: the loop predicate must answer "no full block left" at the
// top of the u32 range, where `consumed + block` wraps to a small value.
void TestHasFullBlockPredicate()
{
    EXPECT_TRUE(HasFullBlock(0, 64, 64));
    EXPECT_FALSE(HasFullBlock(1, 64, 64));
    EXPECT_FALSE(HasFullBlock(0, 63, 64));
    EXPECT_TRUE(HasFullBlock(64, 128, 64));
    EXPECT_FALSE(HasFullBlock(0, 0, 16));
    // The wrap cases: 0xFFFFFFC0 + 64 == 0 (u32) and 0xFFFFFFF0 + 16 == 0.
    EXPECT_FALSE(HasFullBlock(0xFFFFFFC0u, 0xFFFFFFFFu, 64));
    EXPECT_FALSE(HasFullBlock(0xFFFFFFF0u, 0xFFFFFFFFu, 16));
    EXPECT_FALSE(HasFullBlock(0xFFFFFF80u, 0xFFFFFFFFu, 128));
    EXPECT_TRUE(HasFullBlock(0xFFFFFF80u, 0xFFFFFFFFu, 64));
    EXPECT_TRUE(HasFullBlock(0xFFFFFFBFu, 0xFFFFFFFFu, 64));
    // consumed > length is a broken caller; it must not wrap to "true".
    EXPECT_FALSE(HasFullBlock(65, 64, 16));
    static_assert(!HasFullBlock(0xFFFFFFC0u, 0xFFFFFFFFu, 64), "HasFullBlock wraps");
}

// Streaming Update split at every awkward offset must equal the one-shot
// hash: exercises the buffered-prefix + full-block loop + tail paths the
// predicate change touched in all three Update functions.
void TestShaStreamingMatchesOneShot()
{
    std::vector<u8> msg(1000);
    for (u32 i = 0; i < msg.size(); ++i)
        msg[i] = static_cast<u8>(i * 131u + 7u);
    const u32 n = static_cast<u32>(msg.size());
    const u32 splits[] = {1, 55, 63, 64, 65, 111, 127, 128, 129, 500, 999};

    u8 one1[kSha1DigestBytes];
    u8 one256[kSha256DigestBytes];
    u8 one384[kSha384DigestBytes];
    Sha1Hash(msg.data(), n, one1);
    Sha256Hash(msg.data(), n, one256);
    Sha384Hash(msg.data(), n, one384);
    for (u32 split : splits)
    {
        Sha1Ctx c1{};
        Sha1Init(c1);
        Sha1Update(c1, msg.data(), split);
        Sha1Update(c1, msg.data() + split, n - split);
        u8 d1[kSha1DigestBytes];
        Sha1Final(c1, d1);
        EXPECT_TRUE(std::memcmp(d1, one1, sizeof(d1)) == 0);

        Sha256Ctx c256{};
        Sha256Init(c256);
        Sha256Update(c256, msg.data(), split);
        Sha256Update(c256, msg.data() + split, n - split);
        u8 d256[kSha256DigestBytes];
        Sha256Final(c256, d256);
        EXPECT_TRUE(std::memcmp(d256, one256, sizeof(d256)) == 0);

        Sha384Ctx c384{};
        Sha384Init(c384);
        Sha384Update(c384, msg.data(), split);
        Sha384Update(c384, msg.data() + split, n - split);
        u8 d384[kSha384DigestBytes];
        Sha384Final(c384, d384);
        EXPECT_TRUE(std::memcmp(d384, one384, sizeof(d384)) == 0);
    }
    // FIPS 180-4 "abc" KATs (and the in-kernel self-tests) pin the values.
    g_crypto_serial.clear();
    Sha1SelfTest();
    Sha256SelfTest();
    Sha384SelfTest();
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

namespace
{

// S5: the constant-time S-box circuit. AesSelfTest checks it against the
// FIPS 197 table for all 256 inputs (both widths) and runs the Appendix B /
// C.1 / C.3 KATs; any mismatch is a KASSERT -> Panic shim -> abort.
void TestAesConstantTimeSbox()
{
    AesSelfTest();

    // FIPS 197 Appendix C.1 again through the public API, so this test still
    // pins the cipher if the self-test is ever trimmed.
    u8 key[16];
    u8 pt[16];
    for (u32 i = 0; i < 16; ++i)
    {
        key[i] = static_cast<u8>(i);
        pt[i] = static_cast<u8>(i * 0x11u);
    }
    const u8 want[16] = {0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30,
                         0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A};
    AesCtx ctx{};
    AesKeyExpand128(ctx, key);
    u8 ct[16];
    AesEncryptBlock(ctx, pt, ct);
    EXPECT_TRUE(std::memcmp(ct, want, sizeof(ct)) == 0);
    u8 rt[16];
    AesDecryptBlock(ctx, ct, rt);
    EXPECT_TRUE(std::memcmp(rt, pt, sizeof(rt)) == 0);
}

// S19: an AAD length above the cap is refused before GHASH reads a byte.
// On the old code the call below walked ~4 GiB past a 16-byte buffer.
void TestGcmAadCap()
{
    const u8 key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const u8 iv[kGcmIvBytes] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB};
    u8 aad[16] = {0xFE, 0xED, 0xFA, 0xCE};
    u8 pt[20] = {'d', 'u', 'e', 't', 'o', 's'};
    u8 ct[20];
    u8 tag[kGcmTagBytes];
    u8 out[20];

    EXPECT_FALSE(AesGcm128Encrypt(key, iv, aad, 0xFFFFFFF8u, pt, sizeof(pt), ct, tag));
    EXPECT_FALSE(AesGcm128Encrypt(key, iv, aad, kGcmMaxDataBytes + 1u, pt, sizeof(pt), ct, tag));
    EXPECT_FALSE(AesGcm128Decrypt(key, iv, aad, 0xFFFFFFF8u, ct, sizeof(ct), tag, out));
    EXPECT_FALSE(AesGcm128Decrypt(key, iv, aad, kGcmMaxDataBytes + 1u, ct, sizeof(ct), tag, out));

    // In-range AAD still authenticates: round trip, then a flipped AAD bit
    // and a flipped ciphertext bit must both be rejected.
    EXPECT_TRUE(AesGcm128Encrypt(key, iv, aad, sizeof(aad), pt, sizeof(pt), ct, tag));
    EXPECT_TRUE(AesGcm128Decrypt(key, iv, aad, sizeof(aad), ct, sizeof(ct), tag, out));
    EXPECT_TRUE(std::memcmp(out, pt, sizeof(pt)) == 0);
    aad[15] ^= 0x01;
    EXPECT_FALSE(AesGcm128Decrypt(key, iv, aad, sizeof(aad), ct, sizeof(ct), tag, out));
    aad[15] ^= 0x01;
    ct[3] ^= 0x80;
    EXPECT_FALSE(AesGcm128Decrypt(key, iv, aad, sizeof(aad), ct, sizeof(ct), tag, out));

    g_crypto_serial.clear();
    AesGcmSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[aes-gcm] PASS") != std::string::npos);
}

} // namespace

namespace
{

using Bytes = std::vector<u8>;

Bytes Tlv(u8 tag, const Bytes& value)
{
    Bytes out{tag};
    const size_t n = value.size();
    if (n < 0x80)
    {
        out.push_back(static_cast<u8>(n));
    }
    else if (n <= 0xFF)
    {
        out.push_back(0x81);
        out.push_back(static_cast<u8>(n));
    }
    else
    {
        out.push_back(0x82);
        out.push_back(static_cast<u8>(n >> 8));
        out.push_back(static_cast<u8>(n & 0xFF));
    }
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

Bytes Cat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}

Bytes Oid(const u8* body, size_t len)
{
    return Tlv(asn1::kTagOid, Bytes(body, body + len));
}

// A v1-shaped certificate around an RSA SPKI whose two INTEGER bodies are
// given raw, so the test controls sign, padding and length exactly. The
// parser does not check the signature, only the structure and the key.
Bytes BuildRsaCert(const Bytes& modulus_body, const Bytes& exponent_body)
{
    const Bytes sig_algo =
        Tlv(asn1::kTagSequence,
            Cat({Oid(x509::kOidSha256WithRsa, sizeof(x509::kOidSha256WithRsa)), Tlv(asn1::kTagNull, {})}));
    const Bytes rsa_key =
        Tlv(asn1::kTagSequence, Cat({Tlv(asn1::kTagInteger, modulus_body), Tlv(asn1::kTagInteger, exponent_body)}));
    const Bytes spki =
        Tlv(asn1::kTagSequence,
            Cat({Tlv(asn1::kTagSequence,
                     Cat({Oid(x509::kOidRsaEncryption, sizeof(x509::kOidRsaEncryption)), Tlv(asn1::kTagNull, {})})),
                 Tlv(asn1::kTagBitString, Cat({Bytes{0x00}, rsa_key}))}));
    const Bytes nb{'2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    const Bytes na{'2', '7', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    const Bytes tbs = Tlv(asn1::kTagSequence,
                          Cat({Tlv(asn1::kTagInteger, {0x42}), sig_algo, Tlv(asn1::kTagSequence, {}),
                               Tlv(asn1::kTagSequence, Cat({Tlv(asn1::kTagUtcTime, nb), Tlv(asn1::kTagUtcTime, na)})),
                               Tlv(asn1::kTagSequence, {}), spki}));
    const Bytes sig = Tlv(asn1::kTagBitString, {0x00, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42});
    return Tlv(asn1::kTagSequence, Cat({tbs, sig_algo, sig}));
}

bool ParsesWithRsaKey(const Bytes& der)
{
    x509::Certificate c{};
    const x509::Status rc = x509::Parse(der.data(), static_cast<u32>(der.size()), &c);
    return rc == x509::Status::Ok && c.subject_rsa_present;
}

// S17: the RSA public-key INTEGERs go through one strict DER gate. An
// exponent longer than the 16-byte buffer used to be silently truncated to
// its leading 16 bytes (a different key from the one the CA signed); a
// negative or non-minimal INTEGER was accepted as if it were canonical.
void TestRsaSpkiIntegerGate()
{
    // 64-byte odd modulus (> 32-byte exponent cap) with its top bit set, so
    // DER needs the 0x00 pad. Used to prove that a 33-byte exponent whose
    // leading 32 bytes form a valid odd e < n is REFUSED, never clamped.
    Bytes mod64_natural(64, 0x5A);
    mod64_natural[0] = 0xC1;
    mod64_natural[63] = 0x01;
    Bytes mod64_der{0x00};
    mod64_der.insert(mod64_der.end(), mod64_natural.begin(), mod64_natural.end());

    // 32-byte odd modulus (top bit set -> DER 0x00 pad) for equal-length
    // e == n and e > n boundary tests.
    Bytes mod32_natural(32, 0x5A);
    mod32_natural[0] = 0x81;
    mod32_natural[31] = 0x01;
    Bytes mod32_der{0x00};
    mod32_der.insert(mod32_der.end(), mod32_natural.begin(), mod32_natural.end());

    const Bytes e65537{0x01, 0x00, 0x01};
    Bytes e32(32, 0x00); // 32 bytes (CA/B ceiling 2^256-1), odd, < n
    e32[0] = 0x01;
    e32[30] = 0x02;
    e32[31] = 0x03;
    // 33 bytes (1 byte over cap) whose leading 32 bytes are a valid odd e < n
    // (0x01..0x03): if the parser clamped instead of rejecting, this would pass!
    Bytes e33(33, 0x00);
    e33[0] = 0x01;
    e33[31] = 0x03; // leading 32 bytes form valid odd e < mod64
    e33[32] = 0x05;

    Bytes e_eq_n = mod32_der; // e == n (equal 32-byte length)
    Bytes e_gt_n_natural = mod32_natural;
    e_gt_n_natural[0] = 0xC1; // > 0x81, equal 32-byte length, odd
    Bytes e_gt_n{0x00};
    e_gt_n.insert(e_gt_n.end(), e_gt_n_natural.begin(), e_gt_n_natural.end());

    EXPECT_TRUE(ParsesWithRsaKey(BuildRsaCert(mod64_der, e65537)));
    EXPECT_TRUE(ParsesWithRsaKey(BuildRsaCert(mod64_der, e32)));                       // 32-byte CA/B ceiling
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod64_der, e33)));                      // 33 bytes refused (not clamped)
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod32_der, e_eq_n)));                   // e == n refused
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod32_der, e_gt_n)));                   // e > n equal length refused
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod64_der, {0x81, 0x00, 0x01})));       // negative exponent
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod64_der, {0x00, 0x01, 0x00, 0x01}))); // non-minimal exponent
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod64_natural, e65537)));               // negative modulus
    Bytes mod_padded{0x00, 0x00};
    mod_padded.insert(mod_padded.end(), mod64_natural.begin(), mod64_natural.end());
    EXPECT_FALSE(ParsesWithRsaKey(BuildRsaCert(mod_padded, e65537))); // non-minimal modulus

    // The accepted 32-byte exponent is the exact value, not a clamp.
    x509::Certificate c{};
    const Bytes der = BuildRsaCert(mod64_der, e32);
    EXPECT_EQ(x509::Parse(der.data(), static_cast<u32>(der.size()), &c), x509::Status::Ok);
    u8 e_out[32] = {};
    EXPECT_EQ(BigIntToBytesBE(c.subject_rsa.e, e_out, sizeof(e_out)), 32u);
    EXPECT_TRUE(std::memcmp(e_out, e32.data(), 32) == 0);

    g_crypto_serial.clear();
    x509::X509SelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[x509] PASS") != std::string::npos);
}

// W4-6b: build a v3 CA or leaf certificate with matching Subject/Issuer DN,
// RSA-4096 key with caller-chosen exponent, and a garbage 512-byte signature,
// to test the per-handshake signature-work budget deterministically.
Bytes BuildV3BudgetCert(const Bytes& mod_der, const Bytes& exp_der, const char* subject_cn, const char* issuer_cn,
                        bool is_ca, const char* san_dns)
{
    auto make_dn = [](const char* cn) -> Bytes
    {
        const u8 kOidCn[] = {0x55, 0x04, 0x03};
        Bytes cn_bytes(reinterpret_cast<const u8*>(cn), reinterpret_cast<const u8*>(cn) + std::strlen(cn));
        Bytes atv = Tlv(asn1::kTagSequence, Cat({Oid(kOidCn, sizeof(kOidCn)), Tlv(0x0C /* UTF8String */, cn_bytes)}));
        return Tlv(asn1::kTagSequence, Tlv(asn1::kTagSet, atv));
    };

    const Bytes sig_algo =
        Tlv(asn1::kTagSequence,
            Cat({Oid(x509::kOidSha256WithRsa, sizeof(x509::kOidSha256WithRsa)), Tlv(asn1::kTagNull, {})}));
    const Bytes rsa_key =
        Tlv(asn1::kTagSequence, Cat({Tlv(asn1::kTagInteger, mod_der), Tlv(asn1::kTagInteger, exp_der)}));
    const Bytes spki =
        Tlv(asn1::kTagSequence,
            Cat({Tlv(asn1::kTagSequence,
                     Cat({Oid(x509::kOidRsaEncryption, sizeof(x509::kOidRsaEncryption)), Tlv(asn1::kTagNull, {})})),
                 Tlv(asn1::kTagBitString, Cat({Bytes{0x00}, rsa_key}))}));
    const Bytes nb{'2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
    const Bytes na{'3', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};

    Bytes exts_inner;
    if (is_ca)
    {
        // BasicConstraints (2.5.29.19) critical, CA:TRUE
        const u8 kOidBc[] = {0x55, 0x1D, 0x13};
        const Bytes bc_val = Tlv(asn1::kTagSequence, Tlv(0x01 /* BOOLEAN */, {0xFF}));
        exts_inner = Cat({exts_inner, Tlv(asn1::kTagSequence, Cat({Oid(kOidBc, sizeof(kOidBc)), Tlv(0x01, {0xFF}),
                                                                   Tlv(asn1::kTagOctetString, bc_val)}))});
        // KeyUsage (2.5.29.15) critical, keyCertSign (bit 5 -> 0x04 with 2 unused bits)
        const u8 kOidKu[] = {0x55, 0x1D, 0x0F};
        const Bytes ku_val = Tlv(asn1::kTagBitString, {0x02, 0x04});
        exts_inner = Cat({exts_inner, Tlv(asn1::kTagSequence, Cat({Oid(kOidKu, sizeof(kOidKu)), Tlv(0x01, {0xFF}),
                                                                   Tlv(asn1::kTagOctetString, ku_val)}))});
    }
    if (san_dns != nullptr)
    {
        // SAN (2.5.29.17) dNSName [2]
        const u8 kOidSan[] = {0x55, 0x1D, 0x11};
        Bytes dns_bytes(reinterpret_cast<const u8*>(san_dns),
                        reinterpret_cast<const u8*>(san_dns) + std::strlen(san_dns));
        const Bytes san_val = Tlv(asn1::kTagSequence, Tlv(0x82, dns_bytes));
        exts_inner = Cat({exts_inner, Tlv(asn1::kTagSequence,
                                          Cat({Oid(kOidSan, sizeof(kOidSan)), Tlv(asn1::kTagOctetString, san_val)}))});
    }
    const Bytes exts = Tlv(0xA3 /* [3] EXPLICIT */, Tlv(asn1::kTagSequence, exts_inner));
    const Bytes ver = Tlv(0xA0 /* [0] EXPLICIT */, Tlv(asn1::kTagInteger, {0x02 /* v3 */}));
    const Bytes tbs = Tlv(asn1::kTagSequence,
                          Cat({ver, Tlv(asn1::kTagInteger, {0x42}), sig_algo, make_dn(issuer_cn),
                               Tlv(asn1::kTagSequence, Cat({Tlv(asn1::kTagUtcTime, nb), Tlv(asn1::kTagUtcTime, na)})),
                               make_dn(subject_cn), spki, exts}));
    Bytes sig_body(513, 0x33);
    sig_body[0] = 0x00; // unused bits
    sig_body[1] = 0x01; // < modulus
    const Bytes sig = Tlv(asn1::kTagBitString, sig_body);
    return Tlv(asn1::kTagSequence, Cat({tbs, sig_algo, sig}));
}

void TestHandshakeVerifyBudget()
{
    // 512-byte (RSA-4096) odd modulus + 32-byte (256-bit) dense odd exponent:
    // each verify costs 256 * 128 = 32768 work units, so kMaxHandshakeRsaWork
    // (65536) allows at most 2 verifies on a forged 8-cert chain instead of 8.
    Bytes mod4096(512, 0xAB);
    mod4096[0] = 0xC1;
    mod4096[511] = 0x01;
    Bytes mod4096_der{0x00};
    mod4096_der.insert(mod4096_der.end(), mod4096.begin(), mod4096.end());

    Bytes dense_e32(32, 0xFF);
    dense_e32[0] = 0x7F; // positive without extra 0x00 pad, 255-bit dense odd

    const Bytes leaf = BuildV3BudgetCert(mod4096_der, dense_e32, "budget.test", "Forged CA", false, "budget.test");
    const Bytes forged_ca = BuildV3BudgetCert(mod4096_der, dense_e32, "Forged CA", "Forged CA", true, nullptr);
    const Bytes anchor = BuildV3BudgetCert(mod4096_der, {0x01, 0x00, 0x01}, "Other Root", "Other Root", true, nullptr);

    const u8* chain_ders[8];
    u32 chain_lens[8];
    for (u32 i = 0; i < 8; ++i)
    {
        chain_ders[i] = forged_ca.data();
        chain_lens[i] = static_cast<u32>(forged_ca.size());
    }

    constexpr u64 kNowBudget = 1893456000ull; // 2030-01-01T00:00:00Z
    EXPECT_FALSE(net::x509::VerifyWithAnchor(leaf.data(), static_cast<u32>(leaf.size()), chain_ders, chain_lens, 8u,
                                             "budget.test", kNowBudget, anchor.data(),
                                             static_cast<u32>(anchor.size())));
    const u32 checks = net::x509::LastVerifySigChecks();
    // Must actually enter IssuerSignsBudgeted (>= 1) and stop at the RSA work
    // budget (<= 2), well below the 8 forged certs supplied.
    EXPECT_TRUE(checks >= 1u);
    EXPECT_TRUE(checks <= 2u);
}

} // namespace

namespace
{

// 2030-01-01T00:00:00Z: inside every fixture's validity window.
constexpr u64 kNowInWindow = 1893456000ull;

bool VerifyLeaf(const u8* leaf, u32 leaf_len, const char* host)
{
    return net::x509::VerifyWithAnchor(leaf, leaf_len, nullptr, nullptr, 0, host, kNowInWindow, w3s_d8::kCaDer,
                                       static_cast<u32>(sizeof(w3s_d8::kCaDer)));
}

// S23: an IP-literal host matches only an iPAddress SAN, octet-exact. It
// never matches a dNSName that spells the address and never falls back to
// the CN (RFC 6125 §6.2.1, RFC 2818 §3.1).
void TestIpLiteralHostMatching()
{
    using namespace w3s_d8;
    const u32 ip_len = static_cast<u32>(sizeof(kIpSanLeafDer));
    const u32 cn_len = static_cast<u32>(sizeof(kCnIpLeafDer));
    const u32 dns_len = static_cast<u32>(sizeof(kDnsIpLeafDer));

    // iPAddress SAN: IPv4 and IPv6, every textual spelling of the same address.
    EXPECT_TRUE(VerifyLeaf(kIpSanLeafDer, ip_len, "10.0.0.1"));
    EXPECT_TRUE(VerifyLeaf(kIpSanLeafDer, ip_len, "2001:db8::1"));
    EXPECT_TRUE(VerifyLeaf(kIpSanLeafDer, ip_len, "2001:DB8:0:0:0:0:0:1"));
    EXPECT_TRUE(VerifyLeaf(kIpSanLeafDer, ip_len, "[2001:db8::1]"));
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "10.0.0.2"));
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "2001:db8::2"));
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "::ffff:10.0.0.1")); // 16-byte form of a 4-byte SAN
    // Malformed literals match nothing (and never reach the DNS path).
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "010.0.0.1"));
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "10.0.0.1.5"));
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "2001:db8::1%eth0"));
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "2001:db8:::1"));

    // CN=10.0.0.1 with no SAN: the CN is never consulted for an IP host.
    EXPECT_FALSE(VerifyLeaf(kCnIpLeafDer, cn_len, "10.0.0.1"));

    // DNS:10.0.0.1 is a dNSName, not an address: no IP match. The DNS name
    // on the same certificate still matches.
    EXPECT_FALSE(VerifyLeaf(kDnsIpLeafDer, dns_len, "10.0.0.1"));
    EXPECT_TRUE(VerifyLeaf(kDnsIpLeafDer, dns_len, "w3s-d8.duetos.local"));

    // Positive control: the fixtures chain and verify, so the negatives
    // above fail on the host check and not on anything else.
    EXPECT_FALSE(VerifyLeaf(kIpSanLeafDer, ip_len, "w3s-d8.duetos.local"));
}

} // namespace

int main()
{
    TestHasFullBlockPredicate();
    TestShaStreamingMatchesOneShot();
    TestAesConstantTimeSbox();
    TestGcmAadCap();
    TestRsaSpkiIntegerGate();
    TestHandshakeVerifyBudget();
    TestIpLiteralHostMatching();
    return finish_main("crypto_hardening_w3s_d8");
}
