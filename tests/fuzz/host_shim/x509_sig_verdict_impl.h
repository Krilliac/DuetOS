// The other half of x509_sig_verdict.h: the signature primitives that header
// redirects to. Include it in the one harness TU of a program whose kernel
// sources are built with x509_sig_verdict.h. The harness sets
// sigverdict::g_signatures_valid from its input, one answer for every signature,
// or g_judge, which is asked for each one. With a single answer nothing behind
// the first signature ever runs with a wrong one: where the verifier checks
// several signatures in a row, only g_judge can show that it checks them all.
#pragma once

#include "fuzz_input.h"

#include "crypto/ed25519.h"
#include "crypto/rsa.h"
#include "net/ec.h"

namespace sigverdict
{
inline bool g_signatures_valid = true;
// `sig` points into the DER that holds the signature; `key` tells keys apart.
inline bool (*g_judge)(const duetos::u8* sig, duetos::u64 key) = nullptr;

// A verifier that hands a signature to the primitive hands over readable bytes.
inline bool Verdict(duetos::u64 key, const duetos::u8* sig, duetos::u32 sig_len, const duetos::u8* msg,
                    duetos::u32 msg_len)
{
    fuzzin::Touch(sig, sig_len);
    fuzzin::Touch(msg, msg_len);
    return g_judge != nullptr ? g_judge(sig, key) : g_signatures_valid;
}

// FNV-1a.
inline duetos::u64 KeyId(const void* p, duetos::usize n, duetos::u64 h = 0xCBF29CE484222325ull)
{
    for (duetos::usize i = 0; i < n; ++i)
        h = (h ^ static_cast<const duetos::u8*>(p)[i]) * 0x100000001B3ull;
    return h;
}
inline duetos::u64 KeyId(const duetos::crypto::BigInt& a, const duetos::crypto::BigInt& b)
{
    return KeyId(b.limbs, b.used * sizeof b.limbs[0], KeyId(a.limbs, a.used * sizeof a.limbs[0]));
}
} // namespace sigverdict

namespace duetos::crypto
{
bool FuzzRsaPkcs1V15Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8*, u32, const u8* hash,
                           u32 hash_len)
{
    return sigverdict::Verdict(sigverdict::KeyId(k.n, k.e), sig, sig_len, hash, hash_len);
}
bool FuzzRsaVerifyPkcs1v15Sha512(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* hash, u32 hash_len)
{
    return sigverdict::Verdict(sigverdict::KeyId(k.n, k.e), sig, sig_len, hash, hash_len);
}
bool FuzzRsaPssSha256Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* hash, u32 hash_len)
{
    return sigverdict::Verdict(sigverdict::KeyId(k.n, k.e), sig, sig_len, hash, hash_len);
}
bool FuzzRsaPssSha384Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* hash, u32 hash_len)
{
    return sigverdict::Verdict(sigverdict::KeyId(k.n, k.e), sig, sig_len, hash, hash_len);
}
bool FuzzRsaPssSha512Verify(const RsaPublicKey& k, const u8* sig, u32 sig_len, const u8* hash, u32 hash_len)
{
    return sigverdict::Verdict(sigverdict::KeyId(k.n, k.e), sig, sig_len, hash, hash_len);
}
bool FuzzEd25519Verify(const u8* pub, const u8* msg, u32 msg_len, const u8 sig[64])
{
    return sigverdict::Verdict(sigverdict::KeyId(pub, 32), sig, 64, msg, msg_len);
}
} // namespace duetos::crypto

namespace duetos::net::ec
{
bool FuzzEcdsaVerify(const Curve&, const Point& q, const u8* hash, u32 hlen, const u8* r, u32 r_len, const u8* s,
                     u32 s_len)
{
    fuzzin::Touch(r, r_len);
    return sigverdict::Verdict(sigverdict::KeyId(q.x, q.y), s, s_len, hash, hlen);
}
} // namespace duetos::net::ec
