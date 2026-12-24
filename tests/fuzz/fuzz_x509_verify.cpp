// DuetOS - certificate path, OCSP and CRL fuzz harness.
//
// net/x509_verify.cpp is the parser every TLS and QUIC server gets to feed:
// extensions (SAN, name constraints, key usage, AIA, CRLDP), chain building,
// stapled OCSP responses and CRLs. fuzz_x509 only covers the older
// crypto/x509.cpp walk underneath it.
//
// Input: [mode][options][u16 LE length of A][A][B]
//   mode % 6: 0 A = leaf certificate          1 A = leaf, B = intermediate
//             2 A = OCSP response             3 A = CRL
//             4 A = stapled OCSP response, B = leaf (the fixture if empty)
//             5 A = certificate, B = issuer: request building, URLs
//   options: bits 0-2 host name, bits 3-4 key purpose; which signatures are
//            wrong (the others are right, see host_shim/x509_sig_verdict.h):
//            bit 7 the one of A itself, bit 6 those of the certificates inside
//            A (delegated OCSP responders), bit 5 those of B and the fixtures
// Whatever is wrong, an answer other than "invalid" needs a signature that was
// checked and right at every step from the anchor's key down to A: the harness
// writes down each check (Judge) and looks for that path (Vouched).
// The other side of each check (issuer, anchor, leaf) is a real certificate of
// tests/host/tls_revocation_fixtures.h, whose DER files are also the seeds.
// Seeds: seeds/gen_x509_verify_seeds.py.

#include "fuzz_input.h"

#include "../host/tls_revocation_fixtures.h"
#include "net/x509_verify.h"
#include "x509_sig_verdict_impl.h"

#include <cstdint>
#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net::x509;
using namespace tls_revocation_fixtures;

namespace
{

constexpr u64 kNow = kFixtureEpoch + 3600;
constexpr const char* kHosts[8] = {
    "revoke.test",           "10.0.0.1",  "2001:db8::1", "a.b.example.test", "www.example.test",
    "xn--bcher-kva.example", "localhost", nullptr};

template <u32 N> constexpr u32 Len(const unsigned char (&)[N])
{
    return N;
}

// --- Which signature is which -------------------------------------------------

struct Span
{
    const u8* p = nullptr;
    usize n = 0;
    bool Holds(const u8* q) const { return p != nullptr && q >= p && q < p + n; }
};

// Content of the DER element at `*at` of `in`; moves `*at` behind it. Its own
// reader, so that a mistake in the kernel's cannot hide itself.
Span Element(Span in, usize* at)
{
    if (in.n < 2 || *at > in.n - 2)
        return {};
    usize i = *at + 1;
    usize len = in.p[i++];
    if (len >= 0x80)
    {
        usize k = len & 0x7Fu;
        if (k == 0 || k > 4 || k > in.n - i)
            return {};
        for (len = 0; k != 0; --k)
            len = (len << 8) | in.p[i++];
    }
    if (len > in.n - i)
        return {};
    *at = i + len;
    return {in.p + i, len};
}
Span Child(Span seq, u32 index)
{
    usize at = 0;
    for (; index != 0; --index)
        if (Element(seq, &at).p == nullptr)
            return {};
    return Element(seq, &at);
}
// SEQUENCE { to be signed, algorithm, signature ... }: certificates, CRLs and
// the BasicOCSPResponse all have this shape.
Span SignatureOf(Span signed_der)
{
    return Child(Child(signed_der, 0), 2);
}
Span SignatureOfOcsp(Span response)
{
    // OCSPResponse { status, [0] { ResponseBytes { type, OCTET STRING { basic } } } }
    return SignatureOf(Child(Child(Child(Child(response, 0), 1), 0), 1));
}
Span Of(const std::vector<u8>& v)
{
    return {v.data(), v.size()};
}
template <u32 N> Span Of(const unsigned char (&a)[N])
{
    return {a, N};
}

struct Check
{
    const u8* sig;
    u64 key;
};
std::vector<Check> g_right; // every check of this input that said yes
Span g_a;                   // the input's A
Span g_a_sig;               // the signature of A itself
u8 g_wrong = 0;             // the options byte
u64 g_anchor_key = 0;
u64 g_last_key = 0;

bool Judge(const u8* sig, u64 key)
{
    g_last_key = key;
    const u8 bit = g_a_sig.Holds(sig) ? 0x80u : g_a.Holds(sig) ? 0x40u : 0x20u;
    if ((g_wrong & bit) != 0)
        return false;
    g_right.push_back({sig, key});
    return true;
}

bool SignedByAnchor(Span sig)
{
    for (const Check& c : g_right)
        if (sig.Holds(c.sig) && c.key == g_anchor_key)
            return true;
    return false;
}
// Is A vouched for: signed by the anchor, or by another key while a
// certificate in `between` (outside A's own signature) is signed by the anchor?
bool Vouched(Span between)
{
    for (const Check& c : g_right)
    {
        if (!g_a_sig.Holds(c.sig))
            continue;
        if (c.key == g_anchor_key)
            return true;
        for (const Check& d : g_right)
            if (between.Holds(d.sig) && !g_a_sig.Holds(d.sig) && d.key == g_anchor_key)
                return true;
    }
    return false;
}

// --- One function per kind of input ------------------------------------------

void Certificate(const std::vector<u8>& leaf, const std::vector<u8>& inter, u8 opt)
{
    const u8* chain[2] = {inter.data(), k_ec_ca};
    const u32 lens[2] = {static_cast<u32>(inter.size()), Len(k_ec_ca)};
    const u8* const* chain_ders = inter.empty() ? chain + 1 : chain;
    const u32* chain_lens = inter.empty() ? lens + 1 : lens;
    const u32 count = inter.empty() ? 1u : 2u;
    const u32 n = static_cast<u32>(leaf.size());
    const bool ok = VerifyWithAnchorAndPurpose(leaf.data(), n, chain_ders, chain_lens, count, kHosts[opt & 7u], kNow,
                                               k_ec_ca, Len(k_ec_ca), static_cast<KeyPurpose>((opt >> 3u) & 3u));
    // The anchor is trusted without a signature.
    const bool is_anchor = n == Len(k_ec_ca) && std::memcmp(leaf.data(), k_ec_ca, n) == 0;
    FUZZ_ASSERT(!ok || is_anchor || Vouched(SignatureOf(Of(inter))));
    FUZZ_ASSERT(LastVerifySigChecks() <= kMaxHandshakeSigVerifies);

    CertRevocationInfo info{};
    if (GetCertRevocationInfo(leaf.data(), n, &info))
    {
        FUZZ_ASSERT(strnlen(info.ocsp_url, sizeof info.ocsp_url) <= kMaxRevocationUrl);
        FUZZ_ASSERT(strnlen(info.crl_url, sizeof info.crl_url) <= kMaxRevocationUrl);
    }
    const u8* issuer = nullptr;
    u32 issuer_len = 0;
    g_right.clear();
    if (FindLeafIssuer(leaf.data(), n, chain_ders, chain_lens, count, kNow, &issuer, &issuer_len, k_ec_ca,
                       Len(k_ec_ca)))
    {
        fuzzin::Touch(issuer, issuer_len);
        bool signed_leaf = false;
        for (const Check& c : g_right)
            signed_leaf |= g_a_sig.Holds(c.sig);
        FUZZ_ASSERT(signed_leaf);
    }
}

void Request(const std::vector<u8>& cert, const std::vector<u8>& issuer_in)
{
    const u8* issuer = issuer_in.empty() ? k_ec_ca : issuer_in.data();
    const u32 issuer_len = issuer_in.empty() ? Len(k_ec_ca) : static_cast<u32>(issuer_in.size());
    const u32 n = static_cast<u32>(cert.size());
    u8 key[kOcspCertIdKeyBytes];
    (void)OcspCertIdKey(cert.data(), n, issuer, issuer_len, key);
    // Every buffer size: the encoder has to refuse, never to run past the end.
    const std::vector<u8> nonce(16, 0xA5);
    u8 big[512];
    const u32 full = BuildOcspRequest(cert.data(), n, issuer, issuer_len, nonce.data(), 16, big, sizeof big);
    FUZZ_ASSERT(full <= sizeof big);
    if (full != 0)
    {
        std::vector<u8> tight(full);
        FUZZ_ASSERT(BuildOcspRequest(cert.data(), n, issuer, issuer_len, nonce.data(), 16, tight.data(), full) == full);
        std::vector<u8> small(full - 1);
        FUZZ_ASSERT(BuildOcspRequest(cert.data(), n, issuer, issuer_len, nonce.data(), 16, small.data(), full - 1) ==
                    0);
    }
}

RevocationStatus Ocsp(const std::vector<u8>& response, const OcspVerifyOptions& opts)
{
    OcspVerifyResult res{};
    const RevocationStatus st = VerifyOcspResponseEx(k_ec_leaf, Len(k_ec_leaf), k_ec_ca, Len(k_ec_ca), response.data(),
                                                     static_cast<u32>(response.size()), kNow, opts, &res);
    FUZZ_ASSERT(st == RevocationStatus::Invalid ||
                (Vouched(Of(response)) && SignedByAnchor(SignatureOf(Of(k_ec_leaf)))));
    return st;
}

RevocationStatus Crl(const std::vector<u8>& crl)
{
    u64 next = 0;
    const RevocationStatus st = VerifyCrlForCertEx(k_crl_leaf, Len(k_crl_leaf), k_ec_ca, Len(k_ec_ca), crl.data(),
                                                   static_cast<u32>(crl.size()), kNow, 300, &next);
    // No delegates here: the issuer signs its CRL itself.
    FUZZ_ASSERT(st == RevocationStatus::Invalid ||
                (SignedByAnchor(g_a_sig) && SignedByAnchor(SignatureOf(Of(k_crl_leaf)))));
    return st;
}

RevocationStatus Staple(const std::vector<u8>& response, const std::vector<u8>& leaf_in, const OcspVerifyOptions& opts)
{
    OcspVerifyResult res{};
    const u8* chain[1] = {k_ec_ca};
    const u32 lens[1] = {Len(k_ec_ca)};
    const Span leaf = leaf_in.empty() ? Of(k_ec_leaf) : Of(leaf_in);
    const RevocationStatus st =
        VerifyStapledOcspChainEx(leaf.p, static_cast<u32>(leaf.n), chain, lens, 1, response.data(),
                                 static_cast<u32>(response.size()), kNow, opts, &res, k_ec_ca, Len(k_ec_ca));
    FUZZ_ASSERT(st == RevocationStatus::Invalid || (Vouched(Of(response)) && SignedByAnchor(SignatureOf(leaf))));
    return st;
}

void Begin(const std::vector<u8>& a, bool is_ocsp, u8 wrong)
{
    g_right.clear();
    g_wrong = wrong;
    g_a = Of(a);
    g_a_sig = is_ocsp ? SignatureOfOcsp(g_a) : SignatureOf(g_a);
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    // Real answers have to get through, and stop getting through as soon as one
    // signature on their path is wrong. If the fixtures expire or Judge no
    // longer knows a signature by its place, no input would test anything.
    sigverdict::g_judge = &Judge;
    const OcspVerifyOptions opts{300, 86400, nullptr, 0, false};
    const std::vector<u8> crl(k_ec_ca_crl, k_ec_ca_crl + Len(k_ec_ca_crl));
    Begin(crl, false, 0x80);
    FUZZ_ASSERT(Crl(crl) == RevocationStatus::Invalid);
    g_anchor_key = g_last_key; // the CRL's signature is the last one checked, by the anchor
    FUZZ_ASSERT(g_anchor_key != 0);
    Begin(crl, false, 0);
    FUZZ_ASSERT(Crl(crl) != RevocationStatus::Invalid);

    const std::vector<u8> own(k_resp_good_ca, k_resp_good_ca + Len(k_resp_good_ca));
    const std::vector<u8> delegated(k_resp_delegated, k_resp_delegated + Len(k_resp_delegated));
    for (const u8 wrong : {0x00, 0x20, 0x40, 0x80})
    {
        Begin(own, true, wrong);
        FUZZ_ASSERT((Ocsp(own, opts) == RevocationStatus::Good) == (wrong == 0 || wrong == 0x40));
        FUZZ_ASSERT((Staple(own, {}, opts) == RevocationStatus::Good) == (wrong == 0 || wrong == 0x40));
        Begin(delegated, true, wrong);
        FUZZ_ASSERT((Ocsp(delegated, opts) == RevocationStatus::Good) == (wrong == 0));
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4 || size > 8192)
        return 0;
    fuzzin::Cursor cur{data, size};
    const u8 mode = cur.U8();
    const u8 opt = cur.U8();
    const u8* p = nullptr;
    usize n = cur.Take(cur.U16(), &p);
    const std::vector<u8> a(p, p + n); // exact size: over-reads hit the redzone
    n = cur.Take(cur.n, &p);
    const std::vector<u8> b(p, p + n);
    const u8 kind = mode % 6u;
    Begin(a, kind == 2 || kind == 4, opt);

    const OcspVerifyOptions opts{300, 86400, k_req_nonce_value, Len(k_req_nonce_value), (opt & 1u) != 0};
    switch (kind)
    {
    case 0:
        Certificate(a, {}, opt);
        break;
    case 1:
        Certificate(a, b, opt);
        break;
    case 2:
        (void)Ocsp(a, opts);
        break;
    case 3:
        (void)Crl(a);
        break;
    case 4:
        (void)Staple(a, b, opts);
        break;
    default:
        Request(a, b);
        break;
    }
    return 0;
}
