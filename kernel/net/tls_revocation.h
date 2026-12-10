#pragma once

#include "net/tls_socket.h"
#include "util/types.h"

/*
 * DuetOS - TLS certificate revocation policy (the checker behind
 * TlsSocketSetRevocationChecker).
 *
 * Policy, per full TLS handshake whose chain the cert verifier accepted:
 *
 *   1. Stapled OCSP (TLS 1.3 CertificateEntry status_request / TLS 1.2
 *      CertificateStatus) is verified with net::x509::VerifyOcspResponseEx
 *      against the leaf's actual issuer (RFC 6960: CA- or delegated-
 *      responder signature, CertID SHA-1/SHA-256, thisUpdate/nextUpdate
 *      window with clock skew, bounded age when nextUpdate is absent).
 *        revoked                       -> HARD FAIL (handshake aborted)
 *        must-staple leaf, staple not "good" -> HARD FAIL
 *        good                          -> Good
 *        unknown                       -> soft fail (Unknown)
 *        invalid (not must-staple)     -> fall through to step 3
 *   2. RFC 7633 must-staple leaf without a valid staple -> HARD FAIL.
 *   3. A still-fresh cached verdict for the same CertID (keyed by
 *      net::x509::OcspCertIdKey, expiring at the response's nextUpdate,
 *      capped) is reused: revoked -> HARD FAIL.
 *   4. Online OCSP over plain HTTP to the leaf's AIA id-ad-ocsp URL
 *      (RFC 5019 GET when the encoded request is < 255 bytes, else / on
 *      failure RFC 6960 POST with an RFC 8954 nonce). revoked -> HARD FAIL.
 *   5. Optional CRL (RFC 5280) download from CRLDistributionPoints when the
 *      leaf has no OCSP URL, capped at kMaxCrlBytes. revoked -> HARD FAIL.
 *   6. Otherwise soft fail (Unavailable) with a logged reason.
 *
 * No recursion: only "http://" revocation URLs are ever used (an https://
 * responder would need a TLS handshake, which would need a revocation
 * check...), and the fetch hook never follows redirects.
 *
 * Threading: config + cache are process-wide, guarded by an internal
 * spinlock that is NEVER held across a fetch or any crypto. Per-handshake
 * state lives in the driver-allocated block (TlsRevocationChecker::
 * state_bytes, ~33 KiB: leaf + issuer DER copies), owned by one handshake
 * thread. Online fetches block the handshake thread for at most the fetch
 * hook's own timeouts.
 */

namespace duetos::net::tls
{

/// HTTP fetch hook for online OCSP / CRL. `url` is always an "http://" URL.
/// `post_body == nullptr` means GET; otherwise POST `post_body[0..post_len)`
/// with `content_type`. On success writes the HTTP 200 response body to
/// `resp[0..*resp_len)` and returns true; returns false on any transport
/// error, non-200 status, redirect, or a body larger than `resp_cap`.
using RevocationFetchFn = bool (*)(const char* url, const u8* post_body, u32 post_len, const char* content_type,
                                   u8* resp, u32 resp_cap, u32* resp_len, void* ctx);

/// Wall clock, Unix seconds; 0 = unknown (revocation then soft-fails).
using RevocationClockFn = u64 (*)();

struct TlsRevocationConfig
{
    RevocationClockFn now_unix;
    RevocationFetchFn fetch; // nullptr disables online OCSP and CRL
    void* fetch_ctx;
    bool online_ocsp;  // fetch OCSP from AIA when no usable staple
    bool crl_fallback; // fetch a CRL when the leaf has no OCSP URL
    u32 clock_skew_sec;
    u32 max_age_without_next_update_sec;
    u32 max_cache_lifetime_sec;
};

inline constexpr u32 kRevocationCacheSlots = 32;
inline constexpr u32 kMaxOcspResponseBytes = 16u * 1024u;
inline constexpr u32 kMaxCrlBytes = 256u * 1024u;
inline constexpr u32 kOcspNonceBytes = 16;

/// Defaults: no clock, no fetcher, online OCSP + CRL fallback enabled,
/// 300 s skew, 24 h max age without nextUpdate, 7 day cache cap.
TlsRevocationConfig TlsRevocationDefaultConfig();

/// Replace the process-wide config (taken by value). Handshakes already in
/// flight keep the config they snapshotted at begin().
void TlsRevocationConfigure(const TlsRevocationConfig& cfg);

/// The checker table to pass to TlsSocketSetRevocationChecker.
const TlsRevocationChecker* TlsRevocationGetChecker();

/// Drop every cached verdict.
void TlsRevocationCacheClear();

/// Number of cache entries still fresh at `now_unix` (diagnostics/tests).
u32 TlsRevocationCacheLiveCount(u64 now_unix);

/// Kernel wiring (kernel/net/tls_revocation_net.cpp): configure the real
/// wall clock + a plain-HTTP fetcher over the kernel TCP/DNS stack (DNS
/// <= 3 s, 5 s receive timeout, no redirects) and install the checker into
/// tls_socket. Idempotent. Call once before the first HTTPS connection
/// (the browser does so next to TlsSocketSetVerifier).
void TlsRevocationInstallDefault();

} // namespace duetos::net::tls
