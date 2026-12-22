/*
 * DuetOS - TLS certificate revocation policy. See tls_revocation.h for the
 * policy contract; this TU holds the checker callbacks, the CertID-keyed
 * verdict cache and the OCSP GET/POST request plumbing. It performs no I/O
 * itself: online fetches go through the configured RevocationFetchFn
 * (kernel/net/tls_revocation_net.cpp in the kernel, a fake in host tests).
 */

#include "net/tls_revocation.h"

#include "log/klog.h"
#include "mm/kheap.h"
#include "net/x509_verify.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/random.h"

namespace duetos::net::tls
{

namespace
{

using x509::RevocationStatus;

// ---------------------------------------------------------------------------
// Process-wide config + verdict cache.
// ---------------------------------------------------------------------------

constinit sync::SpinLock g_rev_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

TlsRevocationConfig g_config{nullptr, nullptr, nullptr, true, true, 300u, 86400u, 7u * 86400u};

struct CacheEntry
{
    bool used;
    u8 key[x509::kOcspCertIdKeyBytes];
    RevocationStatus status; // Good / Revoked / Unknown only
    u64 expires_unix;
    u64 seq;
};

CacheEntry g_cache[kRevocationCacheSlots]{};
u64 g_cache_seq = 0;

bool KeyEq(const u8* a, const u8* b)
{
    u8 diff = 0;
    for (u32 i = 0; i < x509::kOcspCertIdKeyBytes; ++i)
        diff = static_cast<u8>(diff | (a[i] ^ b[i]));
    return diff == 0;
}

bool CacheLookup(const u8 key[x509::kOcspCertIdKeyBytes], u64 now, RevocationStatus* out)
{
    sync::SpinLockGuard guard(g_rev_lock);
    for (u32 i = 0; i < kRevocationCacheSlots; ++i)
    {
        CacheEntry& e = g_cache[i];
        if (!e.used || !KeyEq(e.key, key))
            continue;
        if (now > e.expires_unix)
        {
            e = CacheEntry{};
            return false;
        }
        e.seq = ++g_cache_seq;
        *out = e.status;
        return true;
    }
    return false;
}

void CacheStore(const u8 key[x509::kOcspCertIdKeyBytes], RevocationStatus status, u64 expires, u64 now)
{
    if (status != RevocationStatus::Good && status != RevocationStatus::Revoked && status != RevocationStatus::Unknown)
        return;
    if (expires <= now)
        return;
    sync::SpinLockGuard guard(g_rev_lock);
    u32 target = kRevocationCacheSlots;
    u32 lru = 0;
    u64 lru_seq = ~u64(0);
    for (u32 i = 0; i < kRevocationCacheSlots; ++i)
    {
        CacheEntry& e = g_cache[i];
        if (e.used && KeyEq(e.key, key))
        {
            target = i;
            break;
        }
        if (!e.used && target == kRevocationCacheSlots)
            target = i;
        if (e.used && e.seq < lru_seq)
        {
            lru_seq = e.seq;
            lru = i;
        }
    }
    if (target == kRevocationCacheSlots)
        target = lru;
    CacheEntry& dst = g_cache[target];
    dst.used = true;
    for (u32 i = 0; i < x509::kOcspCertIdKeyBytes; ++i)
        dst.key[i] = key[i];
    dst.status = status;
    dst.expires_unix = expires;
    dst.seq = ++g_cache_seq;
}

// Expiry of a verified verdict: nextUpdate when present, else thisUpdate +
// the no-nextUpdate max age; never more than max_cache_lifetime from now.
u64 VerdictExpiry(const TlsRevocationConfig& cfg, u64 now, u64 this_update, bool has_next, u64 next_update)
{
    u64 exp = has_next ? next_update : this_update + cfg.max_age_without_next_update_sec;
    const u64 cap = now + cfg.max_cache_lifetime_sec;
    if (exp > cap)
        exp = cap;
    return exp;
}

// ---------------------------------------------------------------------------
// Per-handshake state (lives in the driver-allocated, zeroed block).
// ---------------------------------------------------------------------------

struct RevState
{
    TlsRevocationConfig cfg;
    u64 now;
    bool have_chain;
    bool have_issuer;
    bool have_key;
    bool staple_seen;
    RevocationStatus staple_status;
    const char* staple_reason;
    u32 leaf_len;
    u32 issuer_len;
    u8 key[x509::kOcspCertIdKeyBytes];
    x509::CertRevocationInfo info;
    u8 leaf[x509::kMaxCertDer];
    u8 issuer[x509::kMaxCertDer];
};

RevState* AsState(void* st)
{
    return static_cast<RevState*>(st);
}

x509::OcspVerifyOptions OptionsFor(const RevState* rs, const u8* nonce, u32 nonce_len)
{
    return x509::OcspVerifyOptions{rs->cfg.clock_skew_sec, rs->cfg.max_age_without_next_update_sec, nonce, nonce_len,
                                   false};
}

void CopyBytes(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

void SetInfo(TlsRevocationInfo* out, TlsRevocationState st, TlsRevocationSource src, bool must_staple,
             const char* reason)
{
    out->state = st;
    out->source = src;
    out->must_staple = must_staple;
    out->reason = reason;
}

// Map a verified OCSP / CRL status into the TLS verdict. Returns the
// handshake-continue decision.
bool ApplyStatus(TlsRevocationInfo* out, RevocationStatus st, TlsRevocationSource src, bool must_staple,
                 const char* invalid_reason)
{
    switch (st)
    {
    case RevocationStatus::Good:
        SetInfo(out, TlsRevocationState::Good, src, must_staple, nullptr);
        return true;
    case RevocationStatus::Revoked:
        SetInfo(out, TlsRevocationState::Revoked, src, must_staple, "certificate is revoked");
        return false;
    case RevocationStatus::Unknown:
        SetInfo(out, TlsRevocationState::Unknown, src, must_staple, "responder reports status unknown");
        return true;
    case RevocationStatus::Invalid:
        break;
    }
    SetInfo(out, TlsRevocationState::Unavailable, src, must_staple,
            invalid_reason != nullptr ? invalid_reason : "revocation response invalid");
    return true;
}

// ---------------------------------------------------------------------------
// OCSP GET encoding (RFC 6960 Appendix A.1 / RFC 5019 sec. 5).
// ---------------------------------------------------------------------------

// Base64 (RFC 4648 sec. 4) with '+', '/', '=' percent-encoded for the URL path.
// Returns the written length (NUL-terminated), or 0 if `cap` is too small.
u32 Base64UrlPathEncode(const u8* in, u32 len, char* out, u32 cap)
{
    constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    u32 o = 0;
    auto put = [&](char c) -> bool
    {
        if (c == '+' || c == '/' || c == '=')
        {
            if (cap - o < 4)
                return false;
            constexpr char kHex[] = "0123456789ABCDEF";
            out[o++] = '%';
            out[o++] = kHex[(static_cast<u8>(c) >> 4) & 0xF];
            out[o++] = kHex[static_cast<u8>(c) & 0xF];
            return true;
        }
        if (cap - o < 2)
            return false;
        out[o++] = c;
        return true;
    };
    if (cap == 0)
        return 0;
    u32 i = 0;
    while (i + 3 <= len)
    {
        const u32 v = (static_cast<u32>(in[i]) << 16) | (static_cast<u32>(in[i + 1]) << 8) | in[i + 2];
        if (!put(kAlphabet[(v >> 18) & 63]) || !put(kAlphabet[(v >> 12) & 63]) || !put(kAlphabet[(v >> 6) & 63]) ||
            !put(kAlphabet[v & 63]))
            return 0;
        i += 3;
    }
    const u32 rem = len - i;
    if (rem == 1)
    {
        const u32 v = static_cast<u32>(in[i]) << 16;
        if (!put(kAlphabet[(v >> 18) & 63]) || !put(kAlphabet[(v >> 12) & 63]) || !put('=') || !put('='))
            return 0;
    }
    else if (rem == 2)
    {
        const u32 v = (static_cast<u32>(in[i]) << 16) | (static_cast<u32>(in[i + 1]) << 8);
        if (!put(kAlphabet[(v >> 18) & 63]) || !put(kAlphabet[(v >> 12) & 63]) || !put(kAlphabet[(v >> 6) & 63]) ||
            !put('='))
            return 0;
    }
    out[o] = '\0';
    return o;
}

u32 StrLen(const char* s, u32 cap)
{
    u32 n = 0;
    while (n < cap && s[n] != '\0')
        ++n;
    return n;
}

// Build "<ocsp_url>/<urlenc(base64(req))>" into `out`. Returns false when it
// does not fit or the encoded request is >= 255 bytes (RFC 5019 sec. 5: GET
// only below that size).
bool BuildGetUrl(const char* base, const u8* req, u32 req_len, char* out, u32 cap)
{
    constexpr u32 kGetThreshold = 255;
    const u32 base_len = StrLen(base, x509::kMaxRevocationUrl + 1);
    if (base_len == 0 || base_len > x509::kMaxRevocationUrl || base_len + 2 >= cap)
        return false;
    for (u32 i = 0; i < base_len; ++i)
        out[i] = base[i];
    u32 o = base_len;
    if (out[o - 1] != '/')
        out[o++] = '/';
    const u32 enc = Base64UrlPathEncode(req, req_len, out + o, cap - o);
    if (enc == 0 || enc >= kGetThreshold)
        return false;
    return true;
}

// ---------------------------------------------------------------------------
// Online OCSP + CRL.
// ---------------------------------------------------------------------------

// Verify a fetched OCSP response, cache a verified verdict, and map it.
bool ConsumeOnlineOcsp(RevState* rs, const u8* resp, u32 resp_len, const u8* nonce, u32 nonce_len,
                       TlsRevocationInfo* out, bool* verified)
{
    x509::OcspVerifyResult res{};
    const x509::OcspVerifyOptions opts = OptionsFor(rs, nonce, nonce_len);
    const RevocationStatus st = x509::VerifyOcspResponseEx(rs->leaf, rs->leaf_len, rs->issuer, rs->issuer_len, resp,
                                                           resp_len, rs->now, opts, &res);
    *verified = st != RevocationStatus::Invalid;
    if (*verified && rs->have_key)
        CacheStore(rs->key, st, VerdictExpiry(rs->cfg, rs->now, res.this_update, res.has_next_update, res.next_update),
                   rs->now);
    return ApplyStatus(out, st, TlsRevocationSource::OnlineOcsp, rs->info.must_staple,
                       res.reason != nullptr ? res.reason : "online OCSP response invalid");
}

bool OnlineOcsp(RevState* rs, TlsRevocationInfo* out)
{
    u8* resp = static_cast<u8*>(mm::KMalloc(kMaxOcspResponseBytes));
    if (resp == nullptr)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, rs->info.must_staple,
                "OCSP response buffer allocation failed");
        return true;
    }
    struct Free
    {
        u8* p;
        ~Free() { mm::KFree(p); }
    } free_resp{resp};

    // 1) RFC 5019 GET (no nonce: GET responses are CDN-cacheable).
    u8 req[512];
    const u32 req_len = x509::BuildOcspRequest(rs->leaf, rs->leaf_len, rs->issuer, rs->issuer_len, nullptr, 0, req,
                                               static_cast<u32>(sizeof(req)));
    if (req_len == 0)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, rs->info.must_staple,
                "could not build OCSP request");
        return true;
    }
    char get_url[x509::kMaxRevocationUrl + 1 + 512];
    u32 resp_len = 0;
    if (BuildGetUrl(rs->info.ocsp_url, req, req_len, get_url, static_cast<u32>(sizeof(get_url))) &&
        rs->cfg.fetch(get_url, nullptr, 0, nullptr, resp, kMaxOcspResponseBytes, &resp_len, rs->cfg.fetch_ctx) &&
        resp_len > 0)
    {
        bool verified = false;
        const bool ok = ConsumeOnlineOcsp(rs, resp, resp_len, nullptr, 0, out, &verified);
        if (verified)
            return ok;
    }

    // 2) RFC 6960 POST with an RFC 8954 nonce.
    u8 nonce[kOcspNonceBytes];
    for (u32 i = 0; i < kOcspNonceBytes; i += 8)
    {
        u64 r = core::RandomU64();
        for (u32 b = 0; b < 8 && i + b < kOcspNonceBytes; ++b)
        {
            nonce[i + b] = static_cast<u8>(r & 0xFF);
            r >>= 8;
        }
    }
    const u32 post_len = x509::BuildOcspRequest(rs->leaf, rs->leaf_len, rs->issuer, rs->issuer_len, nonce,
                                                kOcspNonceBytes, req, static_cast<u32>(sizeof(req)));
    resp_len = 0;
    if (post_len == 0 ||
        !rs->cfg.fetch(rs->info.ocsp_url, req, post_len, "application/ocsp-request", resp, kMaxOcspResponseBytes,
                       &resp_len, rs->cfg.fetch_ctx) ||
        resp_len == 0)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::OnlineOcsp, rs->info.must_staple,
                "OCSP responder unreachable");
        return true;
    }
    bool verified = false;
    return ConsumeOnlineOcsp(rs, resp, resp_len, nonce, kOcspNonceBytes, out, &verified);
}

bool OnlineCrl(RevState* rs, TlsRevocationInfo* out)
{
    u8* crl = static_cast<u8*>(mm::KMalloc(kMaxCrlBytes));
    if (crl == nullptr)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, rs->info.must_staple,
                "CRL buffer allocation failed");
        return true;
    }
    struct Free
    {
        u8* p;
        ~Free() { mm::KFree(p); }
    } free_crl{crl};
    u32 crl_len = 0;
    if (!rs->cfg.fetch(rs->info.crl_url, nullptr, 0, nullptr, crl, kMaxCrlBytes, &crl_len, rs->cfg.fetch_ctx) ||
        crl_len == 0)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::Crl, rs->info.must_staple,
                "CRL unreachable or larger than the size cap");
        return true;
    }
    u64 next_update = 0;
    const char* reason = nullptr;
    const RevocationStatus st =
        x509::VerifyCrlForCertEx(rs->leaf, rs->leaf_len, rs->issuer, rs->issuer_len, crl, crl_len, rs->now,
                                 rs->cfg.clock_skew_sec, &next_update, &reason);
    if (st != RevocationStatus::Invalid && rs->have_key)
        CacheStore(rs->key, st, VerdictExpiry(rs->cfg, rs->now, rs->now, next_update != 0, next_update), rs->now);
    KLOG_DEBUG_S("net/tls-rev", "CRL checked", "result",
                 reason != nullptr ? reason : (st == RevocationStatus::Revoked ? "revoked" : "good"));
    return ApplyStatus(out, st, TlsRevocationSource::Crl, rs->info.must_staple, reason);
}

// ---------------------------------------------------------------------------
// Checker callbacks.
// ---------------------------------------------------------------------------

void CheckerBegin(void* st, const char*)
{
    RevState* rs = AsState(st);
    {
        sync::SpinLockGuard guard(g_rev_lock);
        rs->cfg = g_config;
    }
    rs->now = rs->cfg.now_unix != nullptr ? rs->cfg.now_unix() : 0;
    rs->have_chain = false;
    rs->have_issuer = false;
    rs->have_key = false;
    rs->staple_seen = false;
    rs->staple_status = RevocationStatus::Invalid;
    rs->staple_reason = nullptr;
    rs->leaf_len = 0;
    rs->issuer_len = 0;
    rs->info = x509::CertRevocationInfo{};
}

void CheckerOnChain(void* st, const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                    u32 chain_count)
{
    RevState* rs = AsState(st);
    if (leaf_der == nullptr || leaf_len == 0 || leaf_len > x509::kMaxCertDer)
        return;
    if (!x509::GetCertRevocationInfo(leaf_der, leaf_len, &rs->info))
        return;
    CopyBytes(rs->leaf, leaf_der, leaf_len);
    rs->leaf_len = leaf_len;
    rs->have_chain = true;

    const u8* issuer = nullptr;
    u32 issuer_len = 0;
    if (rs->now != 0 &&
        x509::FindLeafIssuer(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, rs->now, &issuer, &issuer_len) &&
        issuer_len > 0 && issuer_len <= x509::kMaxCertDer)
    {
        CopyBytes(rs->issuer, issuer, issuer_len);
        rs->issuer_len = issuer_len;
        rs->have_issuer = true;
        rs->have_key = x509::OcspCertIdKey(rs->leaf, rs->leaf_len, rs->issuer, rs->issuer_len, rs->key);
    }
}

bool CheckerOnStaple(void* st, const u8* ocsp_der, u32 ocsp_len)
{
    RevState* rs = AsState(st);
    if (!rs->have_chain)
        return false; // staple without an accepted chain: fail closed
    rs->staple_seen = true;
    if (!rs->have_issuer)
    {
        rs->staple_status = RevocationStatus::Invalid;
        rs->staple_reason = "stapled OCSP: leaf issuer not found";
        return !rs->info.must_staple;
    }
    x509::OcspVerifyResult res{};
    const RevocationStatus status =
        x509::VerifyOcspResponseEx(rs->leaf, rs->leaf_len, rs->issuer, rs->issuer_len, ocsp_der, ocsp_len, rs->now,
                                   OptionsFor(rs, nullptr, 0), &res);
    rs->staple_status = status;
    rs->staple_reason = res.reason;
    if (status != RevocationStatus::Invalid && rs->have_key)
        CacheStore(rs->key, status,
                   VerdictExpiry(rs->cfg, rs->now, res.this_update, res.has_next_update, res.next_update), rs->now);
    if (status == RevocationStatus::Revoked)
        return false;
    if (rs->info.must_staple && status != RevocationStatus::Good)
        return false;
    return true;
}

bool CheckerDecide(void* st, TlsRevocationInfo* out)
{
    RevState* rs = AsState(st);
    const bool must = rs->info.must_staple;
    if (!rs->have_chain)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, false,
                "certificate not available to the revocation checker");
        return false;
    }

    if (rs->staple_seen)
    {
        switch (rs->staple_status)
        {
        case RevocationStatus::Good:
            SetInfo(out, TlsRevocationState::Good, TlsRevocationSource::Staple, must, nullptr);
            return true;
        case RevocationStatus::Revoked:
            SetInfo(out, TlsRevocationState::Revoked, TlsRevocationSource::Staple, must,
                    "stapled OCSP: certificate is revoked");
            return false;
        case RevocationStatus::Unknown:
            if (must)
            {
                SetInfo(out, TlsRevocationState::MustStapleViolation, TlsRevocationSource::Staple, must,
                        "must-staple: stapled OCSP status unknown");
                return false;
            }
            SetInfo(out, TlsRevocationState::Unknown, TlsRevocationSource::Staple, must,
                    "stapled OCSP: status unknown");
            return true;
        case RevocationStatus::Invalid:
            break; // fall through to must-staple / cache / online
        }
    }

    if (must)
    {
        SetInfo(out, TlsRevocationState::MustStapleViolation, TlsRevocationSource::Staple, must,
                rs->staple_seen ? "must-staple: stapled OCSP response invalid"
                                : "must-staple: server sent no OCSP staple");
        return false;
    }
    if (!rs->have_issuer)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, must,
                "leaf issuer not found for revocation check");
        return true;
    }
    if (rs->now == 0)
    {
        SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, must, "no wall clock");
        return true;
    }

    RevocationStatus cached = RevocationStatus::Invalid;
    if (rs->have_key && CacheLookup(rs->key, rs->now, &cached))
        return ApplyStatus(out, cached, TlsRevocationSource::Cache, must, nullptr);

    if (rs->cfg.fetch != nullptr && rs->cfg.online_ocsp && rs->info.has_ocsp_url)
        return OnlineOcsp(rs, out);
    if (rs->cfg.fetch != nullptr && rs->cfg.crl_fallback && !rs->info.has_ocsp_url && rs->info.has_crl_url)
        return OnlineCrl(rs, out);

    const char* why = rs->staple_seen ? (rs->staple_reason != nullptr ? rs->staple_reason : "stapled OCSP invalid")
                      : (rs->info.has_ocsp_url || rs->info.has_crl_url)
                          ? "online revocation checking disabled"
                          : "no OCSP staple and no http OCSP/CRL URL in certificate";
    SetInfo(out, TlsRevocationState::Unavailable, TlsRevocationSource::None, must, why);
    return true;
}

void CheckerEnd(void* st)
{
    // Revocation data is public (certificates, responses); nothing secret to
    // wipe. Clear the flags so a reused block can never look initialised.
    RevState* rs = AsState(st);
    rs->have_chain = false;
    rs->have_issuer = false;
    rs->have_key = false;
    rs->staple_seen = false;
}

constexpr TlsRevocationChecker kChecker = {
    static_cast<u32>(sizeof(RevState)), CheckerBegin, CheckerOnChain, CheckerOnStaple, CheckerDecide, CheckerEnd,
};

} // namespace

TlsRevocationConfig TlsRevocationDefaultConfig()
{
    return TlsRevocationConfig{nullptr, nullptr, nullptr, true, true, 300u, 86400u, 7u * 86400u};
}

void TlsRevocationConfigure(const TlsRevocationConfig& cfg)
{
    sync::SpinLockGuard guard(g_rev_lock);
    g_config = cfg;
}

const TlsRevocationChecker* TlsRevocationGetChecker()
{
    return &kChecker;
}

void TlsRevocationCacheClear()
{
    sync::SpinLockGuard guard(g_rev_lock);
    for (u32 i = 0; i < kRevocationCacheSlots; ++i)
        g_cache[i] = CacheEntry{};
    g_cache_seq = 0;
}

u32 TlsRevocationCacheLiveCount(u64 now_unix)
{
    sync::SpinLockGuard guard(g_rev_lock);
    u32 n = 0;
    for (u32 i = 0; i < kRevocationCacheSlots; ++i)
    {
        if (g_cache[i].used && now_unix <= g_cache[i].expires_unix)
            ++n;
    }
    return n;
}

} // namespace duetos::net::tls
