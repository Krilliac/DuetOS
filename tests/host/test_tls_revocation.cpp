// tests/host/test_tls_revocation.cpp
//
// Hosted regression suite for TLS certificate revocation:
//   * kernel/net/x509_verify.cpp  RFC 6960 OCSP verification
//     (VerifyOcspResponseEx: CA / delegated responder, byName / byKey,
//     ECDSA P-256 / P-384, RSA PKCS#1 v1.5 / RSA-PSS, SHA-1 / SHA-256 CertID,
//     good / revoked / unknown, freshness window + skew, nonce), RFC 5280 CRL
//     (VerifyCrlForCertEx), AIA / CRLDP / RFC 7633 must-staple extraction
//     (GetCertRevocationInfo), BuildOcspRequest (byte-identical to
//     `openssl ocsp -reqout`), OcspCertIdKey, FindLeafIssuer.
//   * kernel/net/tls_revocation.cpp  the policy checker: staple handling,
//     must-staple hard fail, revoked hard fail, soft-fail reasons, the
//     CertID-keyed cache (hit, expiry -> refetch), online OCSP GET -> POST
//     fallback with nonce, CRL fallback, no-clock / no-fetch paths.
//   * kernel/net/tls.cpp  TLS 1.2 CertificateStatus (RFC 6066 sec. 8) parsing and
//     the ServerHello status_request echo / message-order gates.
//   * kernel/net/tls13.cpp  status_request in the ClientHello builder.
//   * kernel/net/tls_socket.cpp  checker installation, status_request offered
//     only with a checker installed, begin/end pairing on a failed handshake.
//
// Fixtures: tests/host/tls_revocation_fixtures.h, generated with real OpenSSL
// by tests/host/gen_tls_revocation_fixtures.sh (commands documented there).
// Every clock value below is derived from kFixtureEpoch (generation time).

#include "host_test_helper.h"

#include "crl_idp_fixtures.h"
#include "debug/probes.h"
#include "net/socket.h"
#include "net/tls.h"
#include "net/tls13.h"
#include "net/tls_revocation.h"
#include "net/tls_socket.h"
#include "net/x509_verify.h"
#include "tls_revocation_fixtures.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define DUETOS_TLS_REV_TEST_HAS_ASAN 1
#endif
#endif
#if !defined(DUETOS_TLS_REV_TEST_HAS_ASAN) && defined(__SANITIZE_ADDRESS__)
#define DUETOS_TLS_REV_TEST_HAS_ASAN 1
#endif
#if !defined(DUETOS_TLS_REV_TEST_HAS_ASAN)
#define DUETOS_TLS_REV_TEST_HAS_ASAN 0
#endif
#if DUETOS_TLS_REV_TEST_HAS_ASAN
// Let the S2 case force a KMalloc (host malloc) failure deterministically.
extern "C" const char* __asan_default_options()
{
    return "allocator_may_return_null=1:max_allocation_size_mb=2048";
}
#endif

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::tls;
using namespace tls_revocation_fixtures;
using x509::RevocationStatus;

// ---------------------------------------------------------------------------
// Hosted kernel stubs
// ---------------------------------------------------------------------------

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::core
{
u64 RandomU64()
{
    static u64 s = 0x243F6A8885A308D3ull;
    s = s * 6364136223846793005ull + 1442695040888963407ull;
    return s;
}
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = static_cast<u8>(RandomU64() >> 56);
}
bool RandomIsSeeded()
{
    return true;
}
} // namespace duetos::core

namespace duetos::net
{
i32 SocketAlloc(u16, u16)
{
    return -1;
}
void SocketRelease(u32) {}
void SocketSetTcpNodelay(u32, bool) {}
bool SocketConnect(u32, Ipv4Address, u16)
{
    return false;
}
i64 SocketSendStream(u32, const u8*, u32)
{
    return -1;
}
i64 SocketRecvStream(u32, u8*, u32)
{
    return -1;
}
void SocketSetRecvTimeout(u32, u64) {}
} // namespace duetos::net

namespace
{

using Bytes = std::vector<u8>;

constexpr u64 kNow = kFixtureEpoch + 3600;                  // inside every response's window
constexpr u64 kAfterNextUpdate = kFixtureEpoch + 9 * 86400; // responses carry -ndays 7

template <size_t N> u32 L(const unsigned char (&)[N])
{
    return static_cast<u32>(N);
}

x509::OcspVerifyOptions Opts(const u8* nonce = nullptr, u32 nonce_len = 0, bool require_nonce = false)
{
    return x509::OcspVerifyOptions{300, 86400, nonce, nonce_len, require_nonce};
}

template <size_t A, size_t B, size_t C>
RevocationStatus Ocsp(const unsigned char (&cert)[A], const unsigned char (&issuer)[B], const unsigned char (&resp)[C],
                      u64 now, const x509::OcspVerifyOptions& o = Opts(), x509::OcspVerifyResult* res = nullptr)
{
    return x509::VerifyOcspResponseEx(cert, L(cert), issuer, L(issuer), resp, L(resp), now, o, res);
}

// ---------------------------------------------------------------------------
// Minimal DER walker (test-side) to locate the BasicOCSPResponse `certs`
// field, which is outside the signature and may legitimately be mutated
// without changing the verdict when the CA signs directly.
// ---------------------------------------------------------------------------

bool DerHeader(const u8* p, size_t len, size_t off, size_t* hdr, size_t* body)
{
    if (off + 2 > len)
        return false;
    size_t l = p[off + 1];
    size_t h = 2;
    if (l & 0x80)
    {
        const size_t n = l & 0x7F;
        if (n == 0 || n > 3 || off + 2 + n > len)
            return false;
        l = 0;
        for (size_t i = 0; i < n; ++i)
            l = (l << 8) | p[off + 2 + i];
        h += n;
    }
    if (off + h + l > len)
        return false;
    *hdr = h;
    *body = l;
    return true;
}

// Returns the offset of the [0] certs element of the BasicOCSPResponse, or
// the response length when absent.
size_t CertsOffset(const u8* p, size_t len)
{
    size_t h = 0, b = 0;
    // OCSPResponse SEQUENCE
    if (!DerHeader(p, len, 0, &h, &b))
        return len;
    size_t off = h;
    // responseStatus ENUMERATED
    if (!DerHeader(p, len, off, &h, &b))
        return len;
    off += h + b;
    // [0] responseBytes
    if (!DerHeader(p, len, off, &h, &b))
        return len;
    off += h;
    // ResponseBytes SEQUENCE
    if (!DerHeader(p, len, off, &h, &b))
        return len;
    off += h;
    // responseType OID
    if (!DerHeader(p, len, off, &h, &b))
        return len;
    off += h + b;
    // response OCTET STRING
    if (!DerHeader(p, len, off, &h, &b))
        return len;
    off += h;
    // BasicOCSPResponse SEQUENCE
    if (!DerHeader(p, len, off, &h, &b))
        return len;
    const size_t basic_end = off + h + b;
    off += h;
    for (int i = 0; i < 3; ++i) // tbsResponseData, signatureAlgorithm, signature
    {
        if (!DerHeader(p, len, off, &h, &b))
            return len;
        off += h + b;
    }
    return off < basic_end ? off : len;
}

// ---------------------------------------------------------------------------
// 1. OCSP verification against real OpenSSL responses
// ---------------------------------------------------------------------------

void TestOcspVerdicts()
{
    x509::OcspVerifyResult res{};
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, kNow, Opts(), &res), RevocationStatus::Good);
    EXPECT_TRUE(res.has_next_update);
    EXPECT_TRUE(res.next_update > res.this_update);
    EXPECT_TRUE(res.this_update + 600 >= kFixtureEpoch && res.this_update <= kFixtureEpoch + 600);

    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_sha256, kNow), RevocationStatus::Good); // SHA-256 CertID
    res = {};
    EXPECT_EQ(Ocsp(k_ec_revoked_leaf, k_ec_ca, k_resp_revoked, kNow, Opts(), &res), RevocationStatus::Revoked);
    EXPECT_TRUE(res.revocation_time != 0 && res.revocation_time <= kNow);
    EXPECT_EQ(Ocsp(k_unknown_leaf, k_ec_ca, k_resp_unknown, kNow), RevocationStatus::Unknown);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_by_key, kNow), RevocationStatus::Good);      // byKey ResponderID
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_delegated, kNow), RevocationStatus::Good);   // P-384 delegated
    EXPECT_EQ(Ocsp(k_rsa_leaf, k_rsa_ca, k_resp_rsa_pkcs1, kNow), RevocationStatus::Good); // RSA PKCS#1 v1.5
    EXPECT_EQ(Ocsp(k_rsa_leaf, k_rsa_ca, k_resp_rsa_pss, kNow), RevocationStatus::Good);   // RSA-PSS
    EXPECT_EQ(Ocsp(k_ms_leaf, k_ec_ca, k_resp_ms_good, kNow), RevocationStatus::Good);

    // Wrong responder: EE cert without id-kp-OCSPSigning, and an
    // OCSPSigning cert issued by a different CA.
    res = {};
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_noeku, kNow, Opts(), &res), RevocationStatus::Invalid);
    EXPECT_TRUE(res.reason != nullptr);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_foreign, kNow), RevocationStatus::Invalid);
    // Response for a different certificate / under a different issuer.
    EXPECT_EQ(Ocsp(k_ec_revoked_leaf, k_ec_ca, k_resp_good_ca, kNow), RevocationStatus::Invalid);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_rsa_ca, k_resp_good_ca, kNow), RevocationStatus::Invalid);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_other_ca, k_resp_good_ca, kNow), RevocationStatus::Invalid);

    // Freshness: expired (past nextUpdate + skew), not yet valid (before
    // thisUpdate - skew), inside the skew.
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, kAfterNextUpdate), RevocationStatus::Invalid);
    EXPECT_EQ(Ocsp(k_ec_revoked_leaf, k_ec_ca, k_resp_revoked, kAfterNextUpdate), RevocationStatus::Invalid);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, kFixtureEpoch - 3600), RevocationStatus::Invalid);
    {
        const u64 next = res.next_update;
        (void)next;
        x509::OcspVerifyResult r2{};
        (void)Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, kNow, Opts(), &r2);
        EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, r2.next_update + 299), RevocationStatus::Good);
        EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, r2.next_update + 301), RevocationStatus::Invalid);
        EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, r2.this_update - 299), RevocationStatus::Good);
        EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, r2.this_update - 301), RevocationStatus::Invalid);
    }

    // Nonce (RFC 8954): echoed nonce matches; a different nonce is refused;
    // require_nonce refuses a response without one.
    res = {};
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_nonce, kNow, Opts(k_req_nonce_value, L(k_req_nonce_value)), &res),
              RevocationStatus::Good);
    EXPECT_TRUE(res.nonce_present);
    u8 wrong_nonce[sizeof(k_req_nonce_value)];
    std::memcpy(wrong_nonce, k_req_nonce_value, sizeof(wrong_nonce));
    wrong_nonce[0] ^= 1;
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_nonce, kNow, Opts(wrong_nonce, L(wrong_nonce))),
              RevocationStatus::Invalid);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, kNow, Opts(wrong_nonce, L(wrong_nonce), true)),
              RevocationStatus::Invalid);
    EXPECT_EQ(Ocsp(k_ec_leaf, k_ec_ca, k_resp_good_ca, kNow, Opts(wrong_nonce, L(wrong_nonce), false)),
              RevocationStatus::Good);

    // Legacy entry points still behave.
    EXPECT_EQ(
        x509::VerifyOcspResponse(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), k_resp_good_ca, L(k_resp_good_ca), kNow),
        RevocationStatus::Good);
    const u8* chain[1] = {k_ec_ca};
    const u32 chain_len[1] = {L(k_ec_ca)};
    EXPECT_TRUE(x509::VerifyStapledOcspChain(k_ec_leaf, L(k_ec_leaf), chain, chain_len, 1, k_resp_good_ca,
                                             L(k_resp_good_ca), kNow));
    EXPECT_FALSE(x509::VerifyStapledOcspChain(k_ec_revoked_leaf, L(k_ec_revoked_leaf), chain, chain_len, 1,
                                              k_resp_revoked, L(k_resp_revoked), kNow));
    EXPECT_EQ(x509::VerifyStapledOcspChainEx(k_ec_revoked_leaf, L(k_ec_revoked_leaf), chain, chain_len, 1,
                                             k_resp_revoked, L(k_resp_revoked), kNow, Opts(), nullptr),
              RevocationStatus::Revoked);
}

// Truncation + single-bit-flip sweep (fuzz-style): nothing may crash
// (ASan/UBSan) and no mutation of the signed region may yield Good, nor turn
// a revoked response into anything but Revoked / Invalid. The sweep is split
// into parts so each can run as its own ctest entry; each part checks its own
// iteration count so an empty shard cannot pass vacuously. Every iteration
// that survives framing re-checks the same fixed (leaf, issuer) signature
// before parsing the response; LeafMemoScope memoises that one result (host
// test seam, byte-content keyed) so only the first check per shard is real.
// The core entry never enables the memo and so always runs the real check.
struct LeafMemoScope
{
    LeafMemoScope() { x509::SetHostTestLeafSignatureMemo(true); }
    ~LeafMemoScope() { x509::SetHostTestLeafSignatureMemo(false); }
    LeafMemoScope(const LeafMemoScope&) = delete;
    LeafMemoScope& operator=(const LeafMemoScope&) = delete;
};

enum class SweepPart
{
    Trunc,
    FlipSigned,
    FlipCerts,
    Random,
};

template <size_t A, size_t C>
void MutationSweep(const unsigned char (&cert)[A], const unsigned char (&resp)[C], RevocationStatus original,
                   SweepPart part)
{
    LeafMemoScope memo;
    const size_t n = C;
    const size_t certs_off = CertsOffset(resp, n);
    EXPECT_TRUE(certs_off < n); // OpenSSL embeds the signer cert
    Bytes buf(resp, resp + n);
    u32 bad = 0;
    size_t iters = 0;
    if (part == SweepPart::Trunc)
    {
        for (size_t cut = 0; cut < n; ++cut)
        {
            const RevocationStatus s = x509::VerifyOcspResponseEx(cert, L(cert), k_ec_ca, L(k_ec_ca), buf.data(),
                                                                  static_cast<u32>(cut), kNow, Opts(), nullptr);
            if (s != RevocationStatus::Invalid)
                ++bad;
            ++iters;
        }
        EXPECT_EQ(iters, n);
        EXPECT_EQ(bad, 0u);
    }
    else if (part == SweepPart::FlipSigned || part == SweepPart::FlipCerts)
    {
        const bool signed_region = part == SweepPart::FlipSigned;
        const size_t lo = signed_region ? 0 : certs_off;
        const size_t hi = signed_region ? certs_off : n;
        for (size_t i = lo; i < hi; ++i)
        {
            // One flip per byte, alternating the low / high bit (bounded runtime:
            // each flip that survives framing costs a full signature verify).
            const u8 mask = (i & 1) != 0 ? 0x80 : 0x01;
            buf[i] ^= mask;
            const RevocationStatus s = x509::VerifyOcspResponseEx(cert, L(cert), k_ec_ca, L(k_ec_ca), buf.data(),
                                                                  static_cast<u32>(n), kNow, Opts(), nullptr);
            buf[i] ^= mask;
            if (i < certs_off && s != RevocationStatus::Invalid)
                ++bad;
            if (i >= certs_off && s != RevocationStatus::Invalid && s != original)
                ++bad;
            ++iters;
        }
        EXPECT_EQ(iters, hi - lo);
        EXPECT_TRUE(iters > 0);
        EXPECT_EQ(bad, 0u);
    }
    else
    {
        // Random multi-byte corruption, deterministic PRNG.
        u64 rng = 0xC0FFEE1234567ull;
        auto next = [&]()
        {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            return rng;
        };
        for (u32 iter = 0; iter < 400; ++iter)
        {
            Bytes m(resp, resp + n);
            const u32 edits = 1 + static_cast<u32>(next() % 8);
            size_t min_off = n;
            for (u32 e = 0; e < edits; ++e)
            {
                const size_t off = static_cast<size_t>(next() % n);
                m[off] = static_cast<u8>(next());
                if (off < min_off)
                    min_off = off;
            }
            const u32 len = static_cast<u32>(next() % (n + 1));
            const RevocationStatus s =
                x509::VerifyOcspResponseEx(cert, L(cert), k_ec_ca, L(k_ec_ca), m.data(), len, kNow, Opts(), nullptr);
            const bool touched_signed = min_off < certs_off && std::memcmp(m.data(), resp, n) != 0;
            if (touched_signed && s == RevocationStatus::Good)
                ++bad;
            if (len < n && s != RevocationStatus::Invalid)
                ++bad;
            ++iters;
        }
        EXPECT_EQ(iters, size_t{400});
        EXPECT_EQ(bad, 0u);
    }
}

// ---------------------------------------------------------------------------
// 2. CRL, certificate extensions, request encoding, issuer lookup
// ---------------------------------------------------------------------------

void TestCrlVerdicts()
{
    u64 next = 0;
    EXPECT_EQ(x509::VerifyCrlForCertEx(k_ec_revoked_leaf, L(k_ec_revoked_leaf), k_ec_ca, L(k_ec_ca), k_ec_ca_crl,
                                       L(k_ec_ca_crl), kNow, 300, &next),
              RevocationStatus::Revoked);
    EXPECT_TRUE(next > kNow && next < kFixtureEpoch + 8 * 86400);
    EXPECT_EQ(x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_ec_ca, L(k_ec_ca), k_ec_ca_crl, L(k_ec_ca_crl),
                                       kNow, 300, nullptr),
              RevocationStatus::Good);
    EXPECT_EQ(x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_ec_ca, L(k_ec_ca), k_ec_ca_crl, L(k_ec_ca_crl),
                                       kAfterNextUpdate, 300, nullptr),
              RevocationStatus::Invalid);
    EXPECT_EQ(x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_other_ca, L(k_other_ca), k_ec_ca_crl,
                                       L(k_ec_ca_crl), kNow, 300, nullptr),
              RevocationStatus::Invalid);
    EXPECT_EQ(x509::VerifyCrlForCert(k_ec_revoked_leaf, L(k_ec_revoked_leaf), k_ec_ca, L(k_ec_ca), k_ec_ca_crl,
                                     L(k_ec_ca_crl), kNow),
              RevocationStatus::Revoked);
}

// Partitioned CRLs (RFC 5280 6.3.3): the CRL's issuingDistributionPoint must name a distribution point of the
// certificate and must not limit the CRL to something the certificate is not. Anything else proves nothing, so it is
// Invalid, never Good: over plain HTTP an attacker can hand us any other genuine shard of the same CA.
template <size_t A, size_t B> RevocationStatus PartCrl(const unsigned char (&leaf)[A], const unsigned char (&crl)[B])
{
    using namespace crl_idp_fixtures;
    return x509::VerifyCrlForCertEx(leaf, L(leaf), k_ca, L(k_ca), crl, L(crl), kNow, 300, nullptr);
}

void TestPartitionedCrl()
{
    using namespace crl_idp_fixtures;
    // The shape real CAs publish.
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_7_user), RevocationStatus::Good);
    EXPECT_EQ(PartCrl(k_leaf_revoked, k_crl_7_user), RevocationStatus::Revoked);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_7), RevocationStatus::Good);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_two_names), RevocationStatus::Good);
    EXPECT_EQ(PartCrl(k_leaf_two_points, k_crl_7_user), RevocationStatus::Good);
    // No name: the CRL covers every user certificate of the CA.
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_user), RevocationStatus::Good);
    EXPECT_EQ(PartCrl(k_leaf_no_point, k_crl_user), RevocationStatus::Good);
    EXPECT_EQ(PartCrl(k_leaf_revoked, k_crl_user), RevocationStatus::Revoked);

    // Another shard, or a name that only looks like ours.
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_8_user), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_8_soft), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_7_case), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_7_longer), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_relative), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_no_point, k_crl_7_user), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_reasons, k_crl_7_user), RevocationStatus::Invalid);
    // A scope that does not fit, or that we do not evaluate.
    EXPECT_EQ(PartCrl(k_subordinate_ca, k_crl_7_user), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_ca_only), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_attr_only), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_reasons), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_indirect), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_delta), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_delta_soft), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_unknown_critical), RevocationStatus::Invalid);
    // Not DER, or not an issuingDistributionPoint.
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_empty_idp), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_false_flag), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_flag_order), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_flag_twice), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_unknown_field), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_trailing), RevocationStatus::Invalid);
    EXPECT_EQ(PartCrl(k_leaf_good, k_crl_stale), RevocationStatus::Invalid);
    // A certificate its own issuer lists is revoked whatever the CRL's scope says.
    EXPECT_EQ(PartCrl(k_leaf_revoked, k_crl_8_user), RevocationStatus::Revoked);
    EXPECT_EQ(PartCrl(k_leaf_revoked, k_crl_8_soft), RevocationStatus::Revoked);
    EXPECT_EQ(PartCrl(k_leaf_revoked, k_crl_delta_soft), RevocationStatus::Revoked);
    EXPECT_EQ(PartCrl(k_leaf_revoked, k_crl_reasons), RevocationStatus::Revoked);

    // Each kind of refusal says why.
    const auto why = [](const u8* ca, u32 ca_len, const u8* crl, u32 crl_len)
    {
        const char* reason = "untouched";
        x509::VerifyCrlForCertEx(k_leaf_good, L(k_leaf_good), ca, ca_len, crl, crl_len, kNow, 300, nullptr, &reason);
        return std::string(reason != nullptr ? reason : "none");
    };
    EXPECT_EQ(why(k_ca, L(k_ca), k_crl_7_user, L(k_crl_7_user)), std::string("none"));
    EXPECT_EQ(why(k_ca, L(k_ca), k_crl_8_user, L(k_crl_8_user)), std::string("CRL does not cover this certificate"));
    EXPECT_EQ(why(k_ca, L(k_ca), k_crl_delta, L(k_crl_delta)),
              std::string("CRL extension malformed, or critical and not supported"));
    EXPECT_EQ(why(k_ca, L(k_ca), k_crl_stale, L(k_crl_stale)), std::string("CRL stale or not yet valid"));
    EXPECT_EQ(why(k_ca, L(k_ca), k_ec_ca_crl, L(k_ec_ca_crl)), std::string("CRL from another issuer"));
    EXPECT_EQ(why(k_ca, L(k_ca), k_crl_7_user, L(k_crl_7_user) - 1), std::string("CRL malformed"));
    EXPECT_EQ(why(k_ec_ca, L(k_ec_ca), k_crl_7_user, L(k_crl_7_user)),
              std::string("CRL issuer certificate not usable"));
    Bytes forged(k_crl_7_user, k_crl_7_user + sizeof(k_crl_7_user));
    forged.back() ^= 0x01;
    EXPECT_EQ(why(k_ca, L(k_ca), forged.data(), L(k_crl_7_user)), std::string("CRL signature invalid"));

    // No single changed byte turns the accepted CRL into another accepted one.
    Bytes crl(k_crl_7_user, k_crl_7_user + sizeof(k_crl_7_user));
    for (size_t i = 0; i < crl.size(); ++i)
    {
        crl[i] ^= 0x01;
        EXPECT_EQ(x509::VerifyCrlForCertEx(k_leaf_good, L(k_leaf_good), k_ca, L(k_ca), crl.data(), L(k_crl_7_user),
                                           kNow, 300, nullptr),
                  RevocationStatus::Invalid);
        crl[i] ^= 0x01;
    }
}

// The CRL mutation sweeps are separate ctest shards: flips == false runs the
// truncation loop, true the bit-flip loop. One iteration per CRL byte; the
// leaf-signature memo (see LeafMemoScope) leaves one real leaf check per shard.
void CrlSweep(bool flips)
{
    LeafMemoScope memo;
    u32 bad = 0;
    size_t iters = 0;
    Bytes buf(k_ec_ca_crl, k_ec_ca_crl + sizeof(k_ec_ca_crl));
    if (!flips)
    {
        for (u32 cut = 0; cut < L(k_ec_ca_crl); ++cut)
        {
            if (x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_ec_ca, L(k_ec_ca), buf.data(), cut, kNow, 300,
                                         nullptr) != RevocationStatus::Invalid)
                ++bad;
            ++iters;
        }
    }
    else
    {
        for (size_t i = 0; i < buf.size(); ++i)
        {
            buf[i] ^= 0x01;
            if (x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_ec_ca, L(k_ec_ca), buf.data(), L(k_ec_ca_crl),
                                         kNow, 300, nullptr) == RevocationStatus::Good)
                ++bad;
            buf[i] ^= 0x01;
            ++iters;
        }
    }
    EXPECT_EQ(iters, size_t{L(k_ec_ca_crl)});
    EXPECT_EQ(bad, 0u);
}

void TestCertInfo()
{
    x509::CertRevocationInfo info{};
    EXPECT_TRUE(x509::GetCertRevocationInfo(k_ec_leaf, L(k_ec_leaf), &info));
    EXPECT_FALSE(info.must_staple);
    EXPECT_TRUE(info.has_ocsp_url);
    EXPECT_TRUE(std::strcmp(info.ocsp_url, "http://ocsp.revoke.test/") == 0);
    EXPECT_TRUE(info.has_crl_url);
    EXPECT_TRUE(std::strcmp(info.crl_url, "http://crl.revoke.test/ca.crl") == 0);

    EXPECT_TRUE(x509::GetCertRevocationInfo(k_ms_leaf, L(k_ms_leaf), &info));
    EXPECT_TRUE(info.must_staple);
    EXPECT_TRUE(info.has_ocsp_url);
    EXPECT_FALSE(info.has_crl_url);

    EXPECT_TRUE(x509::GetCertRevocationInfo(k_crl_leaf, L(k_crl_leaf), &info));
    EXPECT_FALSE(info.has_ocsp_url);
    EXPECT_TRUE(info.has_crl_url);

    EXPECT_TRUE(x509::GetCertRevocationInfo(k_ec_ca, L(k_ec_ca), &info));
    EXPECT_FALSE(info.has_ocsp_url || info.has_crl_url || info.must_staple);

    // Must-staple leaf still chain-verifies (TLS Feature is a recognised
    // extension, not an unknown one).
    EXPECT_TRUE(
        x509::VerifyWithAnchor(k_ms_leaf, L(k_ms_leaf), nullptr, nullptr, 0, "revoke.test", kNow, k_ec_ca, L(k_ec_ca)));
    EXPECT_TRUE(
        x509::VerifyWithAnchor(k_ec_leaf, L(k_ec_leaf), nullptr, nullptr, 0, "revoke.test", kNow, k_ec_ca, L(k_ec_ca)));

    // Malformed input: never a crash, always false with a zeroed struct.
    Bytes buf(k_ms_leaf, k_ms_leaf + sizeof(k_ms_leaf));
    u32 bad = 0;
    for (u32 cut = 0; cut < L(k_ms_leaf); cut += 3)
    {
        info.must_staple = true;
        if (x509::GetCertRevocationInfo(buf.data(), cut, &info) || info.must_staple)
            ++bad;
    }
    EXPECT_EQ(bad, 0u);
}

void TestRequestEncoding()
{
    u8 out[512];
    const u32 n = x509::BuildOcspRequest(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), nullptr, 0, out, sizeof(out));
    EXPECT_EQ(n, L(k_req_ec_leaf_sha1));
    EXPECT_TRUE(n == L(k_req_ec_leaf_sha1) && std::memcmp(out, k_req_ec_leaf_sha1, n) == 0);

    const u32 m = x509::BuildOcspRequest(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), k_req_nonce_value,
                                         L(k_req_nonce_value), out, sizeof(out));
    EXPECT_EQ(m, L(k_req_nonce));
    EXPECT_TRUE(m == L(k_req_nonce) && std::memcmp(out, k_req_nonce, m) == 0);

    // Too-small buffer / bad nonce / garbage cert fail.
    EXPECT_EQ(x509::BuildOcspRequest(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), nullptr, 0, out, n - 1), 0u);
    u8 big_nonce[33] = {};
    EXPECT_EQ(x509::BuildOcspRequest(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), big_nonce, 33, out, sizeof(out)),
              0u);
    EXPECT_EQ(x509::BuildOcspRequest(k_ec_leaf, 10, k_ec_ca, L(k_ec_ca), nullptr, 0, out, sizeof(out)), 0u);

    u8 k1[x509::kOcspCertIdKeyBytes], k2[x509::kOcspCertIdKeyBytes], k3[x509::kOcspCertIdKeyBytes];
    EXPECT_TRUE(x509::OcspCertIdKey(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), k1));
    EXPECT_TRUE(x509::OcspCertIdKey(k_ec_leaf, L(k_ec_leaf), k_ec_ca, L(k_ec_ca), k2));
    EXPECT_TRUE(x509::OcspCertIdKey(k_ec_revoked_leaf, L(k_ec_revoked_leaf), k_ec_ca, L(k_ec_ca), k3));
    EXPECT_TRUE(std::memcmp(k1, k2, sizeof(k1)) == 0);
    EXPECT_TRUE(std::memcmp(k1, k3, sizeof(k1)) != 0);

    const u8* chain[2] = {k_other_ca, k_ec_ca};
    const u32 lens[2] = {L(k_other_ca), L(k_ec_ca)};
    const u8* iss = nullptr;
    u32 iss_len = 0;
    EXPECT_TRUE(x509::FindLeafIssuer(k_ec_leaf, L(k_ec_leaf), chain, lens, 2, kNow, &iss, &iss_len));
    EXPECT_TRUE(iss == k_ec_ca && iss_len == L(k_ec_ca));
    EXPECT_FALSE(x509::FindLeafIssuer(k_ec_leaf, L(k_ec_leaf), chain, lens, 1, kNow, &iss, &iss_len));
    EXPECT_TRUE(
        x509::FindLeafIssuer(k_ec_leaf, L(k_ec_leaf), nullptr, nullptr, 0, kNow, &iss, &iss_len, k_ec_ca, L(k_ec_ca)));
}

// ---------------------------------------------------------------------------
// 3. Policy checker (tls_revocation.cpp) with a fake clock + fetcher
// ---------------------------------------------------------------------------

bool Contains(const u8* hay, u32 n, const u8* needle, u32 m)
{
    if (m > n)
        return false;
    for (u32 i = 0; i + m <= n; ++i)
        if (std::memcmp(hay + i, needle, m) == 0)
            return true;
    return false;
}

constexpr u8 kStatusRequestExt[] = {0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00};

u64 g_clock = kNow;
u64 FakeClock()
{
    return g_clock;
}

struct FetchLog
{
    u32 calls = 0;
    u32 gets = 0;
    u32 posts = 0;
    std::string last_url;
    std::string last_content_type;
    Bytes last_post;
    // What to serve.
    const u8* get_body = nullptr;
    u32 get_len = 0;
    const u8* post_body = nullptr;
    u32 post_len = 0;
};
FetchLog g_fetch;

bool FakeFetch(const char* url, const u8* post_body, u32 post_len, const char* content_type, u8* resp, u32 cap,
               u32* resp_len, void* ctx)
{
    FetchLog* f = static_cast<FetchLog*>(ctx);
    ++f->calls;
    f->last_url = url;
    *resp_len = 0;
    const u8* body = nullptr;
    u32 len = 0;
    if (post_body == nullptr)
    {
        ++f->gets;
        body = f->get_body;
        len = f->get_len;
    }
    else
    {
        ++f->posts;
        f->last_post.assign(post_body, post_body + post_len);
        f->last_content_type = content_type != nullptr ? content_type : "";
        body = f->post_body;
        len = f->post_len;
    }
    if (body == nullptr || len > cap)
        return false;
    std::memcpy(resp, body, len);
    *resp_len = len;
    return true;
}

void Configure(bool with_fetch, bool clock = true)
{
    TlsRevocationConfig cfg = TlsRevocationDefaultConfig();
    cfg.now_unix = clock ? FakeClock : nullptr;
    cfg.fetch = with_fetch ? FakeFetch : nullptr;
    cfg.fetch_ctx = &g_fetch;
    TlsRevocationConfigure(cfg);
}

struct Run
{
    TlsRevocationInfo info{};
    bool decide_ok = false;
    bool staple_ok = true;
};

// One simulated handshake through the checker callbacks, exactly as
// tls_socket drives them.
template <size_t A>
Run Handshake(const unsigned char (&leaf)[A], const u8* staple, u32 staple_len, const u8* ca = k_ec_ca,
              u32 ca_len = L(k_ec_ca))
{
    const TlsRevocationChecker* ck = TlsRevocationGetChecker();
    Bytes st(ck->state_bytes, 0);
    Run r{};
    ck->begin(st.data(), "revoke.test");
    const u8* chain[1] = {ca};
    const u32 lens[1] = {ca_len};
    ck->on_chain(st.data(), leaf, L(leaf), chain, lens, 1);
    if (staple != nullptr)
        r.staple_ok = ck->on_staple(st.data(), staple, staple_len);
    if (r.staple_ok)
        r.decide_ok = ck->decide(st.data(), &r.info);
    ck->end(st.data());
    return r;
}

std::string Base64PathEncode(const u8* p, size_t n)
{
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string raw;
    for (size_t i = 0; i < n; i += 3)
    {
        u32 v = static_cast<u32>(p[i]) << 16;
        if (i + 1 < n)
            v |= static_cast<u32>(p[i + 1]) << 8;
        if (i + 2 < n)
            v |= p[i + 2];
        raw += a[(v >> 18) & 63];
        raw += a[(v >> 12) & 63];
        raw += (i + 1 < n) ? a[(v >> 6) & 63] : '=';
        raw += (i + 2 < n) ? a[v & 63] : '=';
    }
    std::string out;
    for (char c : raw)
    {
        if (c == '+')
            out += "%2B";
        else if (c == '/')
            out += "%2F";
        else if (c == '=')
            out += "%3D";
        else
            out += c;
    }
    return out;
}

void ResetFetch()
{
    g_fetch = FetchLog{};
}

void TestChecker()
{
    const TlsRevocationChecker* ck = TlsRevocationGetChecker();
    EXPECT_TRUE(ck != nullptr && ck->state_bytes > 2 * x509::kMaxCertDer);

    // --- Staples, no network ---
    Configure(false);
    TlsRevocationCacheClear();
    g_clock = kNow;
    Run r = Handshake(k_ec_leaf, k_resp_good_ca, L(k_resp_good_ca));
    EXPECT_TRUE(r.staple_ok && r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Good);
    EXPECT_EQ(r.info.source, TlsRevocationSource::Staple);

    r = Handshake(k_ec_revoked_leaf, k_resp_revoked, L(k_resp_revoked));
    EXPECT_FALSE(r.staple_ok); // revoked staple aborts at once

    r = Handshake(k_unknown_leaf, k_resp_unknown, L(k_resp_unknown));
    EXPECT_TRUE(r.staple_ok && r.decide_ok); // unknown: soft fail
    EXPECT_EQ(r.info.state, TlsRevocationState::Unknown);

    // Invalid staple on a normal leaf: soft fail (no fetcher configured).
    TlsRevocationCacheClear();
    r = Handshake(k_ec_leaf, k_resp_foreign, L(k_resp_foreign));
    EXPECT_TRUE(r.staple_ok && r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_TRUE(r.info.reason != nullptr);

    // Expired staple: soft fail, not Good.
    TlsRevocationCacheClear();
    g_clock = kAfterNextUpdate;
    r = Handshake(k_ec_leaf, k_resp_good_ca, L(k_resp_good_ca));
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    g_clock = kNow;

    // --- Must-staple (RFC 7633) ---
    TlsRevocationCacheClear();
    r = Handshake(k_ms_leaf, nullptr, 0);
    EXPECT_FALSE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::MustStapleViolation);
    EXPECT_TRUE(r.info.must_staple);
    r = Handshake(k_ms_leaf, k_resp_ms_good, L(k_resp_ms_good));
    EXPECT_TRUE(r.staple_ok && r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Good);
    EXPECT_TRUE(r.info.must_staple);
    // A staple for some other certificate is not a valid staple.
    r = Handshake(k_ms_leaf, k_resp_good_ca, L(k_resp_good_ca));
    EXPECT_FALSE(r.staple_ok);
    // Must-staple is NOT satisfied by a cached / online answer.
    Configure(true);
    ResetFetch();
    g_fetch.get_body = k_resp_ms_good;
    g_fetch.get_len = L(k_resp_ms_good);
    r = Handshake(k_ms_leaf, nullptr, 0);
    EXPECT_FALSE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::MustStapleViolation);
    EXPECT_EQ(g_fetch.calls, 0u);

    // --- No staple, no fetcher: soft fail with a reason ---
    Configure(false);
    TlsRevocationCacheClear();
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_TRUE(r.info.reason != nullptr);

    // --- No wall clock: soft fail ---
    Configure(true, false);
    ResetFetch();
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_EQ(g_fetch.calls, 0u);

    // --- Online OCSP: GET, then cache hit, then expiry -> refetch ---
    Configure(true);
    TlsRevocationCacheClear();
    ResetFetch();
    g_clock = kNow;
    g_fetch.get_body = k_resp_good_ca;
    g_fetch.get_len = L(k_resp_good_ca);
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Good);
    EXPECT_EQ(r.info.source, TlsRevocationSource::OnlineOcsp);
    EXPECT_EQ(g_fetch.gets, 1u);
    EXPECT_EQ(g_fetch.posts, 0u);
    const std::string want_url =
        std::string("http://ocsp.revoke.test/") + Base64PathEncode(k_req_ec_leaf_sha1, sizeof(k_req_ec_leaf_sha1));
    EXPECT_TRUE(g_fetch.last_url == want_url);
    EXPECT_EQ(TlsRevocationCacheLiveCount(kNow), 1u);

    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Good);
    EXPECT_EQ(r.info.source, TlsRevocationSource::Cache);
    EXPECT_EQ(g_fetch.calls, 1u); // served from cache

    // Past nextUpdate the entry is dead: the checker refetches (and the
    // now-stale response is rejected -> GET, then POST, then soft fail).
    g_clock = kAfterNextUpdate;
    EXPECT_EQ(TlsRevocationCacheLiveCount(g_clock), 0u);
    g_fetch.post_body = k_resp_good_ca;
    g_fetch.post_len = L(k_resp_good_ca);
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_EQ(g_fetch.gets, 2u);
    EXPECT_EQ(g_fetch.posts, 1u);
    g_clock = kNow;

    // A good staple populates the cache too; a revoked cache entry is a
    // hard fail without any fetch.
    TlsRevocationCacheClear();
    ResetFetch();
    r = Handshake(k_ec_revoked_leaf, k_resp_revoked, L(k_resp_revoked));
    EXPECT_FALSE(r.staple_ok);
    r = Handshake(k_ec_revoked_leaf, nullptr, 0);
    EXPECT_FALSE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Revoked);
    EXPECT_EQ(r.info.source, TlsRevocationSource::Cache);
    EXPECT_EQ(g_fetch.calls, 0u);

    // Online revoked: hard fail.
    TlsRevocationCacheClear();
    ResetFetch();
    g_fetch.get_body = k_resp_revoked;
    g_fetch.get_len = L(k_resp_revoked);
    r = Handshake(k_ec_revoked_leaf, nullptr, 0);
    EXPECT_FALSE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Revoked);
    EXPECT_EQ(r.info.source, TlsRevocationSource::OnlineOcsp);

    // GET fails -> POST with a 16-byte nonce; responder echoes a DIFFERENT
    // nonce -> rejected -> soft fail.
    TlsRevocationCacheClear();
    ResetFetch();
    g_fetch.post_body = k_resp_nonce;
    g_fetch.post_len = L(k_resp_nonce);
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_EQ(g_fetch.gets, 1u);
    EXPECT_EQ(g_fetch.posts, 1u);
    EXPECT_TRUE(g_fetch.last_url == "http://ocsp.revoke.test/");
    EXPECT_TRUE(g_fetch.last_content_type == "application/ocsp-request");
    // The POST body is our request WITH a 16-byte RFC 8954 nonce extension.
    {
        static const u8 kNonceOid[] = {0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02};
        static const u8 kNonceHdr[] = {0x04, 0x12, 0x04, 0x10};
        const u32 pn = static_cast<u32>(g_fetch.last_post.size());
        EXPECT_TRUE(pn > sizeof(k_req_ec_leaf_sha1) + kOcspNonceBytes);
        EXPECT_TRUE(Contains(g_fetch.last_post.data(), pn, kNonceOid, sizeof(kNonceOid)));
        EXPECT_TRUE(Contains(g_fetch.last_post.data(), pn, kNonceHdr, sizeof(kNonceHdr)));
    }
    EXPECT_EQ(TlsRevocationCacheLiveCount(kNow), 0u);

    // POST answered with a nonce-less pre-signed response: accepted.
    TlsRevocationCacheClear();
    ResetFetch();
    g_fetch.post_body = k_resp_good_ca;
    g_fetch.post_len = L(k_resp_good_ca);
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Good);

    // Responder unreachable: soft fail.
    TlsRevocationCacheClear();
    ResetFetch();
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_EQ(g_fetch.calls, 2u);

    // Garbage response bodies never produce Good.
    TlsRevocationCacheClear();
    ResetFetch();
    static const u8 junk[] = {0x30, 0x03, 0x0A, 0x01, 0x00};
    g_fetch.get_body = junk;
    g_fetch.get_len = sizeof(junk);
    g_fetch.post_body = junk;
    g_fetch.post_len = sizeof(junk);
    r = Handshake(k_ec_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);

    // --- CRL fallback (leaf has CRLDP but no OCSP URL) ---
    TlsRevocationCacheClear();
    ResetFetch();
    g_fetch.get_body = k_ec_ca_crl;
    g_fetch.get_len = L(k_ec_ca_crl);
    r = Handshake(k_crl_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Good);
    EXPECT_EQ(r.info.source, TlsRevocationSource::Crl);
    EXPECT_TRUE(g_fetch.last_url == "http://crl.revoke.test/ca.crl");
    // Another shard proves nothing: the connection goes on as "unavailable" with the reason, and nothing is
    // cached, so the next handshake asks again and gets the right shard's answer.
    {
        namespace f = crl_idp_fixtures;
        TlsRevocationCacheClear();
        ResetFetch();
        g_fetch.get_body = f::k_crl_8_user;
        g_fetch.get_len = L(f::k_crl_8_user);
        r = Handshake(f::k_leaf_good, nullptr, 0, f::k_ca, L(f::k_ca));
        EXPECT_TRUE(r.decide_ok);
        EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
        EXPECT_EQ(std::string(r.info.reason != nullptr ? r.info.reason : ""),
                  std::string("CRL does not cover this certificate"));
        g_fetch.get_body = f::k_crl_7_user;
        g_fetch.get_len = L(f::k_crl_7_user);
        r = Handshake(f::k_leaf_good, nullptr, 0, f::k_ca, L(f::k_ca));
        EXPECT_TRUE(r.decide_ok);
        EXPECT_EQ(r.info.state, TlsRevocationState::Good);
        r = Handshake(f::k_leaf_revoked, nullptr, 0, f::k_ca, L(f::k_ca));
        EXPECT_FALSE(r.decide_ok);
        EXPECT_EQ(r.info.state, TlsRevocationState::Revoked);
    }
    // CRL fallback disabled -> soft fail without a fetch.
    TlsRevocationConfig cfg = TlsRevocationDefaultConfig();
    cfg.now_unix = FakeClock;
    cfg.fetch = FakeFetch;
    cfg.fetch_ctx = &g_fetch;
    cfg.crl_fallback = false;
    TlsRevocationConfigure(cfg);
    TlsRevocationCacheClear();
    ResetFetch();
    r = Handshake(k_crl_leaf, nullptr, 0);
    EXPECT_TRUE(r.decide_ok);
    EXPECT_EQ(r.info.state, TlsRevocationState::Unavailable);
    EXPECT_EQ(g_fetch.calls, 0u);

    // Staple before any accepted chain: fail closed.
    {
        Bytes st(ck->state_bytes, 0);
        ck->begin(st.data(), "revoke.test");
        EXPECT_FALSE(ck->on_staple(st.data(), k_resp_good_ca, L(k_resp_good_ca)));
        TlsRevocationInfo info{};
        EXPECT_FALSE(ck->decide(st.data(), &info));
        ck->end(st.data());
    }

    // Cache: LRU bound holds and clear empties it.
    EXPECT_TRUE(TlsRevocationCacheLiveCount(kNow) <= kRevocationCacheSlots);
    TlsRevocationCacheClear();
    EXPECT_EQ(TlsRevocationCacheLiveCount(kNow), 0u);
    Configure(false);
}

// ---------------------------------------------------------------------------
// 4. TLS wire: CertificateStatus (1.2), status_request in ClientHello (1.3),
//    tls_socket checker wiring.
// ---------------------------------------------------------------------------

void TestCertificateStatusParse()
{
    const u8 ok[] = {0x01, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC};
    const u8* der = nullptr;
    u32 len = 0;
    EXPECT_TRUE(TlsParseCertificateStatus(ok, sizeof(ok), &der, &len));
    EXPECT_TRUE(der == ok + 4 && len == 3);
    const u8 wrong_type[] = {0x02, 0x00, 0x00, 0x01, 0xAA};
    EXPECT_FALSE(TlsParseCertificateStatus(wrong_type, sizeof(wrong_type), &der, &len));
    const u8 empty[] = {0x01, 0x00, 0x00, 0x00};
    EXPECT_FALSE(TlsParseCertificateStatus(empty, sizeof(empty), &der, &len));
    const u8 longer[] = {0x01, 0x00, 0x00, 0x04, 0xAA, 0xBB, 0xCC};
    EXPECT_FALSE(TlsParseCertificateStatus(longer, sizeof(longer), &der, &len));
    const u8 trailing[] = {0x01, 0x00, 0x00, 0x01, 0xAA, 0xBB};
    EXPECT_FALSE(TlsParseCertificateStatus(trailing, sizeof(trailing), &der, &len));
    for (u32 cut = 0; cut < sizeof(ok); ++cut)
        EXPECT_FALSE(TlsParseCertificateStatus(ok, cut, &der, &len));
    EXPECT_FALSE(TlsParseCertificateStatus(nullptr, 7, &der, &len));
}

void P16(Bytes& b, u32 v)
{
    b.push_back(static_cast<u8>(v >> 8));
    b.push_back(static_cast<u8>(v));
}
void P24(Bytes& b, u32 v)
{
    b.push_back(static_cast<u8>(v >> 16));
    b.push_back(static_cast<u8>(v >> 8));
    b.push_back(static_cast<u8>(v));
}
Bytes Hs(u8 type, const Bytes& body)
{
    Bytes m{type};
    P24(m, static_cast<u32>(body.size()));
    m.insert(m.end(), body.begin(), body.end());
    return m;
}
Bytes Record(const Bytes& payload)
{
    Bytes r{kContentHandshake, 0x03, 0x03};
    P16(r, static_cast<u32>(payload.size()));
    r.insert(r.end(), payload.begin(), payload.end());
    return r;
}
Bytes ServerHello12(const Bytes& extensions, bool with_ext_block)
{
    Bytes b{0x03, 0x03};
    for (u32 i = 0; i < 32; ++i)
        b.push_back(static_cast<u8>(0x40 + i));
    b.push_back(0); // session id
    P16(b, kCipherTlsEcdheEcdsaAes128GcmSha256);
    b.push_back(0); // compression
    if (with_ext_block)
    {
        P16(b, static_cast<u32>(extensions.size()));
        b.insert(b.end(), extensions.begin(), extensions.end());
    }
    return Hs(kHandshakeServerHello, b);
}
Bytes Certificate12()
{
    Bytes b;
    P24(b, L(k_ec_leaf) + 3);
    P24(b, L(k_ec_leaf));
    b.insert(b.end(), k_ec_leaf, k_ec_leaf + sizeof(k_ec_leaf));
    return Hs(kHandshakeCertificate, b);
}
Bytes CertStatus12(const u8* der, u32 len)
{
    Bytes b{0x01};
    P24(b, len);
    b.insert(b.end(), der, der + len);
    return Hs(kHandshakeCertificateStatus, b);
}

u8 NonZeroByte()
{
    return 0x5A;
}

struct StapleCapture
{
    u32 calls = 0;
    Bytes der;
    bool verdict = true;
};
bool CaptureStaple(const u8* der, u32 len, void* ctx)
{
    StapleCapture* s = static_cast<StapleCapture*>(ctx);
    ++s->calls;
    s->der.assign(der, der + len);
    return s->verdict;
}

bool AcceptTestCert(const u8*, u32, const char*, void*)
{
    return true;
}

// Drive a TLS 1.2 Connection with a scripted server flight. Returns the
// connection state after the feed.
State Feed12(bool offered, const Bytes& flight, StapleCapture* cap, const char** err)
{
    static Connection c; // large; static keeps it off the stack
    u8 random[kClientRandomBytes] = {};
    u8 pms[kPreMasterSecretBytes] = {0x03, 0x03};
    static u8 out[16384];
    EXPECT_TRUE(ConnectionStart(&c, random, pms, "revoke.test", out, sizeof(out)) > 0);
    c.cert_verify_cb = AcceptTestCert;
    c.cert_verify_ctx = nullptr;
    c.status_request_offered = offered;
    if (cap != nullptr)
    {
        c.ocsp_staple_cb = CaptureStaple;
        c.ocsp_staple_ctx = cap;
    }
    (void)ConnectionFeed(&c, flight.data(), static_cast<u32>(flight.size()), out, sizeof(out), NonZeroByte);
    *err = c.err;
    return c.state;
}

void TestTls12CertificateStatus()
{
    const Bytes ack = {0x00, 0x05, 0x00, 0x00};
    const char* err = nullptr;

    // Offered + acked + Certificate + CertificateStatus: staple delivered.
    {
        StapleCapture cap;
        Bytes payload = ServerHello12(ack, true);
        const Bytes cert = Certificate12();
        const Bytes cs = CertStatus12(k_resp_good_ca, L(k_resp_good_ca));
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        const State st = Feed12(true, Record(payload), &cap, &err);
        EXPECT_TRUE(st != State::Failed);
        EXPECT_EQ(cap.calls, 1u);
        EXPECT_TRUE(cap.der.size() == sizeof(k_resp_good_ca) &&
                    std::memcmp(cap.der.data(), k_resp_good_ca, cap.der.size()) == 0);
    }
    // Callback refusal aborts.
    {
        StapleCapture cap;
        cap.verdict = false;
        Bytes payload = ServerHello12(ack, true);
        const Bytes cert = Certificate12();
        const Bytes cs = CertStatus12(k_resp_revoked, L(k_resp_revoked));
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        EXPECT_EQ(Feed12(true, Record(payload), &cap, &err), State::Failed);
    }
    // Offered + acked + Certificate + CertificateStatus with null ocsp_staple_cb
    // fails closed rather than silently skipping staple verification (gm:s31:00).
    {
        Bytes payload = ServerHello12(ack, true);
        const Bytes cert = Certificate12();
        const Bytes cs = CertStatus12(k_resp_good_ca, L(k_resp_good_ca));
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        EXPECT_EQ(Feed12(true, Record(payload), nullptr, &err), State::Failed);
    }
    // Not offered: unsolicited CertificateStatus is fatal.
    {
        StapleCapture cap;
        Bytes payload = ServerHello12(ack, true);
        const Bytes cert = Certificate12();
        const Bytes cs = CertStatus12(k_resp_good_ca, L(k_resp_good_ca));
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        EXPECT_EQ(Feed12(false, Record(payload), &cap, &err), State::Failed);
        EXPECT_EQ(cap.calls, 0u);
    }
    // Offered but the server did not echo status_request.
    {
        StapleCapture cap;
        Bytes payload = ServerHello12({}, false);
        const Bytes cert = Certificate12();
        const Bytes cs = CertStatus12(k_resp_good_ca, L(k_resp_good_ca));
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        EXPECT_EQ(Feed12(true, Record(payload), &cap, &err), State::Failed);
        EXPECT_EQ(cap.calls, 0u);
    }
    // CertificateStatus before Certificate.
    {
        StapleCapture cap;
        Bytes payload = ServerHello12(ack, true);
        const Bytes cs = CertStatus12(k_resp_good_ca, L(k_resp_good_ca));
        payload.insert(payload.end(), cs.begin(), cs.end());
        EXPECT_EQ(Feed12(true, Record(payload), &cap, &err), State::Failed);
    }
    // Duplicate CertificateStatus.
    {
        StapleCapture cap;
        Bytes payload = ServerHello12(ack, true);
        const Bytes cert = Certificate12();
        const Bytes cs = CertStatus12(k_resp_good_ca, L(k_resp_good_ca));
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        payload.insert(payload.end(), cs.begin(), cs.end());
        EXPECT_EQ(Feed12(true, Record(payload), &cap, &err), State::Failed);
        EXPECT_EQ(cap.calls, 1u);
    }
    // Malformed status_request echo (non-empty data; duplicate; bad framing).
    {
        StapleCapture cap;
        EXPECT_EQ(Feed12(true, Record(ServerHello12({0x00, 0x05, 0x00, 0x01, 0x00}, true)), &cap, &err), State::Failed);
        EXPECT_EQ(
            Feed12(true, Record(ServerHello12({0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00}, true)), &cap, &err),
            State::Failed);
        // Without an offer, the echo is not inspected (legacy behaviour).
        EXPECT_TRUE(Feed12(false, Record(ServerHello12({0x00, 0x05, 0x00, 0x01, 0x00}, true)), &cap, &err) !=
                    State::Failed);
        // Offered and echoed correctly, no staple: fine (staple is optional).
        EXPECT_TRUE(Feed12(true, Record(ServerHello12(ack, true)), &cap, &err) != State::Failed);
    }
}

void TestTls13ClientHello()
{
    u8 random[kClientRandomBytes] = {1};
    u8 sid[32] = {2};
    u8 pub[kTls13X25519Bytes] = {3};
    static u8 a[4096], b[4096], c[4096];
    const u32 na =
        Tls13BuildClientHelloEx(random, sid, 32, pub, "revoke.test", nullptr, 0, nullptr, 0, nullptr, a, sizeof(a));
    const u32 nb = Tls13BuildClientHelloOpts(random, sid, 32, pub, "revoke.test", nullptr, 0, nullptr, 0, nullptr,
                                             false, b, sizeof(b));
    const u32 nc = Tls13BuildClientHelloOpts(random, sid, 32, pub, "revoke.test", nullptr, 0, nullptr, 0, nullptr, true,
                                             c, sizeof(c));
    EXPECT_TRUE(na > 0 && na == nb && std::memcmp(a, b, na) == 0);
    EXPECT_EQ(nc, na + sizeof(kStatusRequestExt));
    EXPECT_FALSE(Contains(a, na, kStatusRequestExt, sizeof(kStatusRequestExt)));
    EXPECT_TRUE(Contains(c, nc, kStatusRequestExt, sizeof(kStatusRequestExt)));
}

// Fake checker counting callback invocations.
struct CountState
{
    u32 magic;
};
u32 g_begin = 0, g_end = 0, g_chain = 0, g_decide = 0;
void CBegin(void* st, const char*)
{
    static_cast<CountState*>(st)->magic = 0x1234;
    ++g_begin;
}
void COnChain(void*, const u8*, u32, const u8* const*, const u32*, u32)
{
    ++g_chain;
}
bool COnStaple(void*, const u8*, u32)
{
    return true;
}
bool CDecide(void*, TlsRevocationInfo* out)
{
    ++g_decide;
    *out = TlsRevocationInfo{TlsRevocationState::Good, TlsRevocationSource::Staple, false, nullptr};
    return true;
}
void CEnd(void* st)
{
    EXPECT_EQ(static_cast<CountState*>(st)->magic, 0x1234u);
    ++g_end;
}
constexpr TlsRevocationChecker kCounting = {sizeof(CountState), CBegin, COnChain, COnStaple, CDecide, CEnd};

struct Capture
{
    Bytes written;
};
i64 CapWrite(void* ctx, const u8* buf, u32 len)
{
    Capture* c = static_cast<Capture*>(ctx);
    c->written.insert(c->written.end(), buf, buf + len);
    return len;
}
i64 CapRead(void*, u8*, u32)
{
    return -1; // the "server" hangs up after the ClientHello
}

bool HandshakeCapture(Capture* cap)
{
    static TlsSocketState s;
    TlsTransport t{CapRead, CapWrite, cap};
    u8 random[kClientRandomBytes] = {7};
    u8 pms[kPreMasterSecretBytes] = {0x03, 0x03};
    u8 x[kTls13X25519Bytes] = {9};
    u8 sid[kTls13MaxSessionIdBytes] = {4};
    const bool ok = TlsSocketHandshakeWithKeys(&s, t, "revoke.test", random, pms, x, sid);
    EXPECT_EQ(s.revocation.state, TlsRevocationState::NotChecked);
    return ok;
}

void TestSocketWiring()
{
    EXPECT_TRUE(std::strcmp(TlsRevocationStateName(TlsRevocationState::Revoked), "revoked") == 0);
    EXPECT_TRUE(std::strcmp(TlsRevocationStateName(TlsRevocationState::MustStapleViolation), "must-staple violation") ==
                0);

    TlsRevocationChecker incomplete = kCounting;
    incomplete.decide = nullptr;
    EXPECT_FALSE(TlsSocketSetRevocationChecker(&incomplete));
    TlsRevocationChecker zero_state = kCounting;
    zero_state.state_bytes = 0;
    EXPECT_FALSE(TlsSocketSetRevocationChecker(&zero_state));

    // No checker: legacy ClientHello, no status_request.
    EXPECT_TRUE(TlsSocketSetRevocationChecker(nullptr));
    Capture plain;
    EXPECT_FALSE(HandshakeCapture(&plain));
    EXPECT_TRUE(!plain.written.empty());
    EXPECT_FALSE(Contains(plain.written.data(), static_cast<u32>(plain.written.size()), kStatusRequestExt,
                          sizeof(kStatusRequestExt)));
    EXPECT_EQ(g_begin, 0u);

    // Checker installed: status_request offered; begin/end paired even on
    // failure; decide never reached without a verified chain.
    EXPECT_TRUE(TlsSocketSetRevocationChecker(&kCounting));
    Capture with;
    EXPECT_FALSE(HandshakeCapture(&with));
    EXPECT_TRUE(Contains(with.written.data(), static_cast<u32>(with.written.size()), kStatusRequestExt,
                         sizeof(kStatusRequestExt)));
    EXPECT_EQ(g_begin, 1u);
    EXPECT_EQ(g_end, 1u);
    EXPECT_EQ(g_chain, 0u);
    EXPECT_EQ(g_decide, 0u);
    // Exactly one extra extension relative to the legacy hello.
    EXPECT_EQ(with.written.size(), plain.written.size() + sizeof(kStatusRequestExt));

    // The real policy checker installs cleanly.
    EXPECT_TRUE(TlsSocketSetRevocationChecker(TlsRevocationGetChecker()));
    EXPECT_TRUE(TlsSocketSetRevocationChecker(nullptr));

    // Review S2: a checker is installed but its per-handshake state cannot be
    // allocated -> the handshake fails closed (nothing sent, verdict
    // Unavailable) instead of silently running without revocation checking.
    // The allocation is forced to fail via max_allocation_size_mb (ASan).
#if DUETOS_TLS_REV_TEST_HAS_ASAN
    {
        const u32 begins = g_begin;
        TlsRevocationChecker huge = kCounting;
        huge.state_bytes = 0xFFFFF000u; // > max_allocation_size_mb -> KMalloc returns nullptr
        EXPECT_TRUE(TlsSocketSetRevocationChecker(&huge));
        static TlsSocketState s;
        Capture cap;
        TlsTransport t{CapRead, CapWrite, &cap};
        u8 random[kClientRandomBytes] = {7};
        u8 pms[kPreMasterSecretBytes] = {0x03, 0x03};
        u8 x[kTls13X25519Bytes] = {9};
        u8 sid[kTls13MaxSessionIdBytes] = {4};
        EXPECT_FALSE(TlsSocketHandshakeWithKeys(&s, t, "revoke.test", random, pms, x, sid));
        EXPECT_TRUE(cap.written.empty()); // no ClientHello without revocation state
        EXPECT_EQ(s.revocation.state, TlsRevocationState::Unavailable);
        EXPECT_TRUE(s.revocation.reason != nullptr &&
                    std::strcmp(s.revocation.reason, "revocation state alloc failed") == 0);
        EXPECT_EQ(g_begin, begins); // begin/end never ran without state
        EXPECT_TRUE(TlsSocketSetRevocationChecker(nullptr));
    }
#endif
}

} // namespace

namespace
{

struct Shard
{
    const char* name;
    void (*run)();
};

const Shard k_shards[] = {
    {"sweep_good_trunc", [] { MutationSweep(k_ec_leaf, k_resp_good_ca, RevocationStatus::Good, SweepPart::Trunc); }},
    {"sweep_good_flip_signed",
     [] { MutationSweep(k_ec_leaf, k_resp_good_ca, RevocationStatus::Good, SweepPart::FlipSigned); }},
    {"sweep_good_flip_certs",
     [] { MutationSweep(k_ec_leaf, k_resp_good_ca, RevocationStatus::Good, SweepPart::FlipCerts); }},
    {"sweep_good_random", [] { MutationSweep(k_ec_leaf, k_resp_good_ca, RevocationStatus::Good, SweepPart::Random); }},
    {"sweep_revoked_trunc",
     [] { MutationSweep(k_ec_revoked_leaf, k_resp_revoked, RevocationStatus::Revoked, SweepPart::Trunc); }},
    {"sweep_revoked_flip_signed",
     [] { MutationSweep(k_ec_revoked_leaf, k_resp_revoked, RevocationStatus::Revoked, SweepPart::FlipSigned); }},
    {"sweep_revoked_flip_certs",
     [] { MutationSweep(k_ec_revoked_leaf, k_resp_revoked, RevocationStatus::Revoked, SweepPart::FlipCerts); }},
    {"sweep_revoked_random",
     [] { MutationSweep(k_ec_revoked_leaf, k_resp_revoked, RevocationStatus::Revoked, SweepPart::Random); }},
    {"crl_trunc", [] { CrlSweep(false); }},
    {"crl_flip", [] { CrlSweep(true); }},
};

// The leaf-signature memo must never turn a bad certificate into a good one:
// warm it with the genuine leaf, then check a tampered signature, a tampered
// TBS byte and a wrong issuer all still fail (memo is keyed on byte content).
void TestLeafMemoCannotMaskTampering()
{
    LeafMemoScope memo;
    const RevocationStatus ok = x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_ec_ca, L(k_ec_ca), k_ec_ca_crl,
                                                         L(k_ec_ca_crl), kNow, 300, nullptr);
    EXPECT_EQ(ok, RevocationStatus::Good);
    Bytes bad_sig(k_crl_leaf, k_crl_leaf + sizeof(k_crl_leaf));
    bad_sig[bad_sig.size() - 1] ^= 0x01;
    EXPECT_EQ(x509::VerifyCrlForCertEx(bad_sig.data(), static_cast<u32>(bad_sig.size()), k_ec_ca, L(k_ec_ca),
                                       k_ec_ca_crl, L(k_ec_ca_crl), kNow, 300, nullptr),
              RevocationStatus::Invalid);
    Bytes bad_tbs(k_crl_leaf, k_crl_leaf + sizeof(k_crl_leaf));
    bad_tbs[bad_tbs.size() / 2] ^= 0x01;
    EXPECT_TRUE(x509::VerifyCrlForCertEx(bad_tbs.data(), static_cast<u32>(bad_tbs.size()), k_ec_ca, L(k_ec_ca),
                                         k_ec_ca_crl, L(k_ec_ca_crl), kNow, 300, nullptr) != RevocationStatus::Good);
    EXPECT_EQ(x509::VerifyCrlForCertEx(k_crl_leaf, L(k_crl_leaf), k_other_ca, L(k_other_ca), k_ec_ca_crl,
                                       L(k_ec_ca_crl), kNow, 300, nullptr),
              RevocationStatus::Invalid);
}

void RunCore()
{
    TestLeafMemoCannotMaskTampering();
    TestOcspVerdicts();
    TestCrlVerdicts();
    TestPartitionedCrl();
    TestCertInfo();
    TestRequestEncoding();
    TestChecker();
    TestCertificateStatusParse();
    TestTls12CertificateStatus();
    TestTls13ClientHello();
    TestSocketWiring();
}

} // namespace

// No argument: the core (non-sweep) cases. A shard name runs one mutation
// sweep. "list" prints the shard names. "all" runs everything in the original order (local use). An unknown
// name is an error, never a silent pass.
int main(int argc, char** argv)
{
    if (argc <= 1)
    {
        RunCore();
        return duetos_host_test::finish_main("tls_revocation");
    }
    const std::string arg = argv[1];
    // "list": print the shard names, one per line (CMake compares this with
    // the ctest shard list, see check_tls_revocation_shards.cmake).
    if (arg == "list")
    {
        for (const Shard& sh : k_shards)
            std::printf("%s\n", sh.name);
        return 0;
    }
    if (arg == "all")
    {
        TestOcspVerdicts();
        for (const Shard& sh : k_shards)
            if (std::strncmp(sh.name, "sweep_", 6) == 0)
                sh.run();
        TestCrlVerdicts();
        TestPartitionedCrl();
        CrlSweep(false);
        CrlSweep(true);
        TestCertInfo();
        TestRequestEncoding();
        TestChecker();
        TestCertificateStatusParse();
        TestTls12CertificateStatus();
        TestTls13ClientHello();
        TestSocketWiring();
        return duetos_host_test::finish_main("tls_revocation_all");
    }
    for (const Shard& sh : k_shards)
    {
        if (arg == sh.name)
        {
            sh.run();
            return duetos_host_test::finish_main((std::string("tls_revocation_") + arg).c_str());
        }
    }
    std::fprintf(stderr, "test_tls_revocation: unknown case '%s'\n", arg.c_str());
    return 2;
}
