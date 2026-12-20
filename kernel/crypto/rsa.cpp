#include "crypto/rsa.h"

#include "arch/x86_64/serial.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/sha512.h"
#include "crypto/wipe.h"
#include "debug/probes.h"

namespace duetos::crypto
{

namespace
{

constexpr u32 kEmMax = (kBigIntBits / 8);

bool IsValidRsaPublicKey(const RsaPublicKey& k)
{
    if (k.n_bytes == 0 || k.n_bytes > kEmMax)
        return false;
    if (BigIntIsZero(k.n) || BigIntIsZero(k.e))
        return false;
    // RSA modulus must be odd; public exponent must be odd and >= 3
    // (RFC 8017 §3.1) and strictly smaller than n.
    if ((k.n.limbs[0] & 1u) == 0)
        return false;
    if ((k.e.limbs[0] & 1u) == 0)
        return false;
    if (k.e.used == 1 && k.e.limbs[0] < 3u)
        return false;
    if (BigIntCompare(k.e, k.n) >= 0)
        return false;
    return true;
}

u32 BigIntBitLength(const BigInt& x)
{
    if (x.used == 0)
        return 0;
    u32 top = x.limbs[x.used - 1];
    u32 bits = 0;
    while (top != 0)
    {
        ++bits;
        top >>= 1;
    }
    return (x.used - 1) * 32u + bits;
}

} // namespace

bool RsaPublicKeyFromBE(RsaPublicKey* k, const u8* mod_be, u32 mod_len, const u8* exp_be, u32 exp_len)
{
    if (k == nullptr)
        return false;
    BigIntZero(&k->n);
    BigIntZero(&k->e);
    k->n_bytes = 0;
    if (!BigIntFromBytesBE(&k->n, mod_be, mod_len))
        return false;
    if (!BigIntFromBytesBE(&k->e, exp_be, exp_len))
        return false;
    if (BigIntIsZero(k->n) || BigIntIsZero(k->e))
        return false;
    k->n_bytes = mod_len;
    return true;
}

bool Pkcs1V15UnwrapAndMatch(const u8* em, u32 em_len, const u8* prefix, u32 prefix_len, const u8* hash, u32 hash_len)
{
    // EMSA-PKCS1-v1_5 layout for verify (RFC 8017 §9.2):
    //
    //   EM = 0x00 || 0x01 || PS || 0x00 || T
    //
    //   PS  is at least 8 bytes of 0xFF (RFC 8017 forbids
    //       PS shorter than 8 for security).
    //   T   is the DigestInfo: the algorithm-specific prefix
    //       (kPkcs1ShaXXXDigestPrefix) followed by the raw
    //       hash digest.
    //
    // Total layout: em_len >= 11 + len(T). Every byte of the canonical
    // encoding is determined by (em_len, prefix, hash), so check the
    // entire EM in constant time with no early exits.
    if (em == nullptr || prefix == nullptr || hash == nullptr)
        return false;
    if (prefix_len > em_len || hash_len > em_len - prefix_len || (em_len - prefix_len - hash_len) < 11)
        return false;
    const u32 t_len = prefix_len + hash_len;
    const u32 ps_len = em_len - t_len - 3u;
    const u32 t_off = 3u + ps_len;

    u8 diff = 0;
    diff |= static_cast<u8>(em[0] ^ 0x00u);
    diff |= static_cast<u8>(em[1] ^ 0x01u);
    for (u32 i = 0; i < ps_len; ++i)
        diff |= static_cast<u8>(em[2u + i] ^ 0xFFu);
    diff |= static_cast<u8>(em[2u + ps_len] ^ 0x00u);
    for (u32 j = 0; j < prefix_len; ++j)
        diff |= static_cast<u8>(em[t_off + j] ^ prefix[j]);
    for (u32 j = 0; j < hash_len; ++j)
        diff |= static_cast<u8>(em[t_off + prefix_len + j] ^ hash[j]);
    return ConstTimeBarrierU8(diff) == 0;
}

namespace
{

// Fail-closed latch: set when the RSA boot KAT fails. While set, every
// signature verify entry point refuses (returns false) so a broken RSA
// primitive can never vouch for an update bundle, package index or FWSG blob.
bool g_rsa_selftest_failed = false;

bool RsaPrimitiveTrusted()
{
    if (!g_rsa_selftest_failed)
        return true;
    static bool logged = false;
    if (!logged)
    {
        logged = true;
        arch::SerialWrite("[rsa] REFUSING all signature verification: boot self-test failed\n");
    }
    return false;
}

} // namespace

bool RsaPkcs1V15Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* prefix, u32 prefix_len,
                       const u8* hash, u32 hash_len)
{
    if (!RsaPrimitiveTrusted())
        return false;
    if (sig == nullptr || prefix == nullptr || hash == nullptr)
        return false;
    if (!IsValidRsaPublicKey(k) || sig_len != k.n_bytes)
        return false;
    // RSAVP1: m = sig^e mod n. Convert the signature into the
    // BigInt s; reject sig >= n (per RFC 8017 §5.2.2 step 1).
    BigInt s{};
    BigInt m{};
    ScopeWipe wipe_s{&s, sizeof(s)};
    ScopeWipe wipe_m{&m, sizeof(m)};
    if (!BigIntFromBytesBE(&s, sig, sig_len))
        return false;
    if (BigIntCompare(s, k.n) >= 0)
        return false;
    BigIntModExp(&m, s, k.e, k.n);
    // Emit the EM at exactly k.n_bytes, leading-zero padded.
    // EMSA-PKCS1-v1_5 expects the EM to be modulus-width.
    u8 em[kEmMax];
    ScopeWipe wipe_em{em, sizeof(em)};
    BigIntToBytesBE(m, em, k.n_bytes);
    return Pkcs1V15UnwrapAndMatch(em, k.n_bytes, prefix, prefix_len, hash, hash_len);
}

bool RsaVerifyPkcs1v15Sha512(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* hash, u32 hash_len)
{
    if (hash == nullptr || hash_len != kSha512DigestBytes)
        return false;
    return RsaPkcs1V15Verify(k, sig, sig_len, kPkcs1Sha512DigestPrefix, kPkcs1Sha512DigestPrefixLen, hash, hash_len);
}

// ---------------------------------------------------------------------------
// RSASSA-PSS verify (RFC 8017 §8.1.2 / §9.1.2) for SHA-256, SHA-384, and
// SHA-512 with matching MGF1 hash and saltLength == hLen.
// ---------------------------------------------------------------------------

namespace
{

enum class PssHash : u8
{
    Sha256,
    Sha384,
    Sha512,
};

u32 PssHashLen(PssHash algo)
{
    switch (algo)
    {
    case PssHash::Sha256:
        return kSha256DigestBytes;
    case PssHash::Sha384:
        return kSha384DigestBytes;
    case PssHash::Sha512:
        return kSha512DigestBytes;
    }
    return 0;
}

void HashMgf1Block(PssHash algo, const u8* seed, u32 seed_len, const u8 cbe[4], u8* digest_out)
{
    switch (algo)
    {
    case PssHash::Sha256:
    {
        Sha256Ctx ctx;
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha256Init(ctx);
        Sha256Update(ctx, seed, seed_len);
        Sha256Update(ctx, cbe, 4);
        Sha256Final(ctx, digest_out);
        break;
    }
    case PssHash::Sha384:
    {
        Sha384Ctx ctx;
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha384Init(ctx);
        Sha384Update(ctx, seed, seed_len);
        Sha384Update(ctx, cbe, 4);
        Sha384Final(ctx, digest_out);
        break;
    }
    case PssHash::Sha512:
    {
        Sha512Ctx ctx;
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha512Init(ctx);
        Sha512Update(ctx, seed, seed_len);
        Sha512Update(ctx, cbe, 4);
        Sha512Final(ctx, digest_out);
        break;
    }
    }
}

void HashMPrime(PssHash algo, const u8* mhash, u32 hlen, const u8* salt, u32 slen, u8* hprime_out)
{
    const u8 zeros[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    switch (algo)
    {
    case PssHash::Sha256:
    {
        Sha256Ctx ctx;
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha256Init(ctx);
        Sha256Update(ctx, zeros, 8);
        Sha256Update(ctx, mhash, hlen);
        Sha256Update(ctx, salt, slen);
        Sha256Final(ctx, hprime_out);
        break;
    }
    case PssHash::Sha384:
    {
        Sha384Ctx ctx;
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha384Init(ctx);
        Sha384Update(ctx, zeros, 8);
        Sha384Update(ctx, mhash, hlen);
        Sha384Update(ctx, salt, slen);
        Sha384Final(ctx, hprime_out);
        break;
    }
    case PssHash::Sha512:
    {
        Sha512Ctx ctx;
        ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
        Sha512Init(ctx);
        Sha512Update(ctx, zeros, 8);
        Sha512Update(ctx, mhash, hlen);
        Sha512Update(ctx, salt, slen);
        Sha512Final(ctx, hprime_out);
        break;
    }
    }
}

// MGF1 (RFC 8017 §B.2.1) parameterized by SHA-256 / SHA-384 / SHA-512.
void Mgf1(PssHash algo, const u8* seed, u32 seed_len, u8* mask, u32 mask_len)
{
    const u32 hlen = PssHashLen(algo);
    u8 digest[kSha512DigestBytes];
    ScopeWipe wipe_digest{digest, sizeof(digest)};
    u32 generated = 0;
    for (u32 counter = 0; generated < mask_len; ++counter)
    {
        const u8 cbe[4] = {static_cast<u8>(counter >> 24), static_cast<u8>(counter >> 16),
                           static_cast<u8>(counter >> 8), static_cast<u8>(counter)};
        HashMgf1Block(algo, seed, seed_len, cbe, digest);
        u32 take = mask_len - generated;
        if (take > hlen)
            take = hlen;
        for (u32 i = 0; i < take; ++i)
            mask[generated + i] = digest[i];
        generated += take;
    }
}

// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) with sLen == hLen.
bool EmsaPssVerify(PssHash algo, const u8* mhash, const u8* em, u32 em_len, u32 em_bits)
{
    const u32 hLen = PssHashLen(algo);
    const u32 sLen = hLen;
    if (hLen == 0 || em_len < hLen + sLen + 2u || em_len > kEmMax)
        return false;

    const u32 db_len = em_len - hLen - 1u;
    const u8* masked_db = em;
    const u8* h = em + db_len;

    const u32 top_zero_bits = 8u * em_len - em_bits;
    if (top_zero_bits >= 8u)
        return false;
    // Cast the whole ternary: a u32 `0u` arm mixed with a u8 arm promotes the
    // result to u32, which GCC's -Wconversion rejects on the u8 initialisation.
    const u8 forbidden_mask = static_cast<u8>((top_zero_bits == 0u) ? 0u : (0xFFu << (8u - top_zero_bits)));
    const u8 keep_mask = static_cast<u8>(~forbidden_mask);

    // Fold trailer (0xBC) and forbidden top bits into the constant-time
    // accumulator so invalid-padding checks do not short-circuit.
    u8 diff = static_cast<u8>(em[em_len - 1] ^ 0xBCu);
    diff = static_cast<u8>(diff | static_cast<u8>(masked_db[0] & forbidden_mask));

    u8 db[kEmMax];
    ScopeWipe wipe_db{db, sizeof(db)};
    Mgf1(algo, h, hLen, db, db_len);
    for (u32 i = 0; i < db_len; ++i)
        db[i] ^= masked_db[i];
    db[0] &= keep_mask;

    // DB must be PS(0x00...) || 0x01 || salt, |PS| = db_len - sLen - 1.
    // Check PS, separator 0x01, and H' == H in constant time.
    const u32 ps_len = db_len - sLen - 1u;
    for (u32 i = 0; i < ps_len; ++i)
        diff |= db[i];
    diff |= static_cast<u8>(db[ps_len] ^ 0x01u);

    const u8* salt = db + ps_len + 1u;
    u8 hprime[kSha512DigestBytes];
    ScopeWipe wipe_hprime{hprime, sizeof(hprime)};
    HashMPrime(algo, mhash, hLen, salt, sLen, hprime);

    for (u32 i = 0; i < hLen; ++i)
        diff |= static_cast<u8>(hprime[i] ^ h[i]);
    return ConstTimeBarrierU8(diff) == 0;
}

bool RsaPssVerifyImpl(PssHash algo, const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* mhash, u32 mhash_len)
{
    if (!RsaPrimitiveTrusted())
        return false;
    const u32 hlen = PssHashLen(algo);
    if (sig == nullptr || mhash == nullptr || hlen == 0 || mhash_len != hlen)
        return false;
    if (!IsValidRsaPublicKey(k) || sig_len != k.n_bytes)
        return false;

    const u32 mod_bits = BigIntBitLength(k.n);
    if (mod_bits < 2u)
        return false;
    const u32 em_bits = mod_bits - 1u;
    const u32 em_len = (em_bits + 7u) / 8u;
    if (em_len > k.n_bytes || em_len > kEmMax)
        return false;

    BigInt s{};
    BigInt m{};
    ScopeWipe wipe_s{&s, sizeof(s)};
    ScopeWipe wipe_m{&m, sizeof(m)};
    if (!BigIntFromBytesBE(&s, sig, sig_len))
        return false;
    if (BigIntCompare(s, k.n) >= 0)
        return false;
    BigIntModExp(&m, s, k.e, k.n);

    u8 em_full[kEmMax];
    ScopeWipe wipe_em{em_full, sizeof(em_full)};
    BigIntToBytesBE(m, em_full, k.n_bytes);

    // RFC 8017 §8.1.2 step 2c: I2OSP(m, emLen) fails if m does not fit in
    // emLen octets (any leading byte above em_len must be zero).
    const u32 lead_zeros = k.n_bytes - em_len;
    u8 lead_or = 0;
    for (u32 i = 0; i < lead_zeros; ++i)
        lead_or = static_cast<u8>(lead_or | em_full[i]);
    const bool pss_ok = EmsaPssVerify(algo, mhash, em_full + lead_zeros, em_len, em_bits);
    return (ConstTimeBarrierU8(lead_or) == 0) && pss_ok;
}

} // namespace

bool RsaPssSha256Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* mhash, u32 mhash_len)
{
    return RsaPssVerifyImpl(PssHash::Sha256, k, sig, sig_len, mhash, mhash_len);
}

bool RsaPssSha384Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* mhash, u32 mhash_len)
{
    return RsaPssVerifyImpl(PssHash::Sha384, k, sig, sig_len, mhash, mhash_len);
}

bool RsaPssSha512Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* mhash, u32 mhash_len)
{
    return RsaPssVerifyImpl(PssHash::Sha512, k, sig, sig_len, mhash, mhash_len);
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

namespace
{

// Hand-crafted EM with a valid PKCS#1 v1.5 SHA-256 wrap of a
// 32-byte digest of all-zero bytes. Layout: 0x00 0x01 | 0xFF*X
// | 0x00 | kPkcs1Sha256DigestPrefix | 0x00*32. With a 256-byte
// EM (2048-bit modulus width), X = 256 - 2 - 1 - 19 - 32 = 202.
constexpr u32 kEmLen = 256;
constexpr u32 kPsLen = 256 - 2 - 1 - 19 - 32; // 202
static_assert(kPsLen >= 8, "PS too short");

// Constructed at runtime inside the self-test (the array is
// 256 bytes; constexpr can build it but the C++ array form is
// noisier than necessary).
void BuildValidEm(u8 em[kEmLen], const u8 zero_digest[32])
{
    em[0] = 0x00;
    em[1] = 0x01;
    for (u32 i = 0; i < kPsLen; ++i)
        em[2 + i] = 0xFF;
    em[2 + kPsLen] = 0x00;
    for (u32 i = 0; i < kPkcs1Sha256DigestPrefixLen; ++i)
        em[2 + kPsLen + 1 + i] = kPkcs1Sha256DigestPrefix[i];
    for (u32 i = 0; i < 32; ++i)
        em[2 + kPsLen + 1 + kPkcs1Sha256DigestPrefixLen + i] = zero_digest[i];
}

} // namespace

namespace
{

// Failure line + the kBootSelftestFail verdict probe (same contract as the
// blake2s / chacha20-poly1305 self-tests).
void RsaSelfTestFail(const char* line, u32 code)
{
    arch::SerialWrite(line);
    g_rsa_selftest_failed = true;
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, code);
}

} // namespace

bool RsaSelfTestFailed()
{
    return g_rsa_selftest_failed;
}

void RsaSelfTestResetForTest()
{
    g_rsa_selftest_failed = false;
}

void RsaSelfTest()
{
    RsaSelfTestWith(65);
}

void RsaSelfTestWith(u32 toy_expect)
{
    using arch::SerialWrite;

    u8 zero_digest[32] = {0};
    u8 em[kEmLen];
    BuildValidEm(em, zero_digest);

    // Step 1: well-formed EM verifies.
    if (!Pkcs1V15UnwrapAndMatch(em, kEmLen, kPkcs1Sha256DigestPrefix, kPkcs1Sha256DigestPrefixLen, zero_digest, 32))
    {
        RsaSelfTestFail("[rsa] FAIL unwrap-valid\n", 0x5A01u);
        return;
    }

    // Step 2: flip the digest -> verify fails.
    em[kEmLen - 1] ^= 0x80;
    if (Pkcs1V15UnwrapAndMatch(em, kEmLen, kPkcs1Sha256DigestPrefix, kPkcs1Sha256DigestPrefixLen, zero_digest, 32))
    {
        RsaSelfTestFail("[rsa] FAIL unwrap-tampered-digest-still-passed\n", 0x5A02u);
        return;
    }
    em[kEmLen - 1] ^= 0x80; // restore

    // Step 3: tamper with the leading 0x00 -> verify fails.
    em[0] = 0x01;
    if (Pkcs1V15UnwrapAndMatch(em, kEmLen, kPkcs1Sha256DigestPrefix, kPkcs1Sha256DigestPrefixLen, zero_digest, 32))
    {
        RsaSelfTestFail("[rsa] FAIL unwrap-bad-prefix-still-passed\n", 0x5A03u);
        return;
    }
    em[0] = 0x00; // restore

    // Step 4: PS length boundary (RFC 8017 section 9.2 note 3: PS >= 8 octets).
    // Built from the real SHA-256 DigestInfo prefix + digest, so the ONLY
    // thing that differs between the two encodings is the PS length - a
    // rejection of the 7-byte form can only come from the PS check, and the
    // 8-byte positive control proves the same layout is otherwise accepted.
    {
        constexpr u32 kTLen = kPkcs1Sha256DigestPrefixLen + 32;
        u8 ps_em[3 + 8 + kTLen];
        for (u32 ps = 7; ps <= 8; ++ps)
        {
            const u32 len = 3u + ps + kTLen;
            ps_em[0] = 0x00;
            ps_em[1] = 0x01;
            for (u32 i = 0; i < ps; ++i)
                ps_em[2 + i] = 0xFF;
            ps_em[2 + ps] = 0x00;
            for (u32 i = 0; i < kPkcs1Sha256DigestPrefixLen; ++i)
                ps_em[3 + ps + i] = kPkcs1Sha256DigestPrefix[i];
            for (u32 i = 0; i < 32; ++i)
                ps_em[3 + ps + kPkcs1Sha256DigestPrefixLen + i] = zero_digest[i];
            const bool ok = Pkcs1V15UnwrapAndMatch(ps_em, len, kPkcs1Sha256DigestPrefix, kPkcs1Sha256DigestPrefixLen,
                                                   zero_digest, 32);
            if (ps == 7 && ok)
            {
                RsaSelfTestFail("[rsa] FAIL unwrap-short-ps-still-passed\n", 0x5A04u);
                return;
            }
            if (ps == 8 && !ok)
            {
                RsaSelfTestFail("[rsa] FAIL unwrap-min-ps-rejected\n", 0x5A05u);
                return;
            }
        }
    }

    // Step 5: RSAVP1 sanity — modular exponentiation
    // round-trips for a tiny synthetic key. n = 3233 (= 61*53),
    // e = 17, d = 2753. Pick message m = 65; ciphertext c = m^d
    // mod n = 65^2753 mod 3233 = 2790. Verify: 2790^17 mod 3233
    // == 65. This uses RsaPublicKey + BigIntModExp end-to-end
    // without depending on real-world signatures.
    BigInt n_small{};
    BigIntZero(&n_small);
    n_small.limbs[0] = 3233;
    n_small.used = 1;
    BigInt e_small{};
    BigIntZero(&e_small);
    e_small.limbs[0] = 17;
    e_small.used = 1;
    BigInt c{};
    BigIntZero(&c);
    c.limbs[0] = 588; // 65^d mod n (computed offline; n=3233, d=2753)
    c.used = 1;
    BigInt m{};
    BigIntModExp(&m, c, e_small, n_small);
    if (m.used != 1 || m.limbs[0] != toy_expect)
    {
        RsaSelfTestFail("[rsa] FAIL toy-rsavp1\n", 0x5A06u);
        return;
    }

    SerialWrite("[rsa] PASS (pkcs1-v1.5 unwrap + rsavp1 toy)\n");
}

} // namespace duetos::crypto
