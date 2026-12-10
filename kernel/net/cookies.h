#pragma once
// cookies.h — RFC 6265-ish in-kernel cookie jar.
//
// Public surface used by browser.cpp and the browser's HTTP layer.
// All state lives in a single process-global jar (g_cookie_jar in
// cookies.cpp); access is single-threaded today (browser app owns
// the jar — no concurrent writer).
//
// Threading model: caller serialises. No internal locking.
//
// Capacity: kCookieJarCap entries (128). When full, the oldest
// entry (by insertion order) is evicted to make room.
//
// RFC 6265bis security controls:
//   - Public-suffix list (eTLD+1) and IP-literal Domain= guard.
//   - Case-sensitive __Secure- and __Host- cookie name prefixes.
//   - SameSite (Lax / Strict / None; SameSite=None requires Secure).

#include "util/types.h"

namespace duetos::net
{

// RFC 6265bis §5.4.7 SameSite policy (defaults to Lax when absent or unrecognized).
enum class CookieSameSite : duetos::u8
{
    Lax = 0,
    Strict = 1,
    None = 2,
};

// Returns true if `domain` is a public suffix — any single-label TLD (e.g.
// "com", "org", "localhost") or common multi-label registry/hosting suffix
// (e.g. "co.uk", "github.io", "pages.dev", "s3.amazonaws.com").
// Matching is ASCII case-insensitive and strips leading/trailing dots.
bool CookieIsPublicSuffix(const char* domain);

// Maximum number of cookies stored simultaneously.
constexpr duetos::u32 kCookieJarCap = 128;

// Maximum byte length of the Name, Value, Domain, and Path fields
// (including the NUL terminator). These mirror the browser.cpp
// URL/title caps so a Set-Cookie header that arrives from a page
// the browser loaded cannot overflow the jar on-stack buffers.
constexpr duetos::u32 kCookieNameCap = 128;
constexpr duetos::u32 kCookieValueCap = 512;
constexpr duetos::u32 kCookieDomCap = 256;
constexpr duetos::u32 kCookiePathCap = 256;

// -----------------------------------------------------------------
// CookieSetFromHeader
//
// Parse a raw Set-Cookie header value (everything after the ": ")
// and upsert into the global jar.
//
// Parameters:
//   host          — hostname that sent the response (ASCII, e.g.
//                   "example.com"). Used as the default domain and
//                   to validate the Domain attribute.
//   req_path      — URL path of the request that received the
//                   Set-Cookie header (e.g. "/foo/bar.html").
//                   Used to derive the default Path attribute.
//   set_cookie_hv — the raw header value string, e.g.
//                   "sid=abc; Domain=.example.com; Path=/; Secure".
//   now_unix      — current UNIX timestamp (seconds since epoch).
//                   Used to evaluate Max-Age and Expires.
//
// Behaviour:
//   - An existing cookie with the same (name, domain, path) triple
//     is replaced.
//   - Max-Age=0 or a past Expires deletes the matching entry (if
//     any) rather than inserting a new one.
//   - If the jar is full, the oldest (lowest slot index) entry is
//     evicted before the new one is inserted.
// -----------------------------------------------------------------
void CookieSetFromHeader(const char* host, const char* req_path, const char* set_cookie_hv, duetos::i64 now_unix);

// Transport-aware overload (RFC 6265bis §5.4 step 12): when `is_secure` is
// false, the caller is an insecure (plain HTTP) origin and may neither create
// a Secure cookie nor overwrite/delete an existing Secure cookie.
void CookieSetFromHeader(const char* host, const char* req_path, const char* set_cookie_hv, duetos::i64 now_unix,
                         bool is_secure);

// Clear all entries from the in-memory cookie jar (thread-safe).
void CookieJarClear();

// -----------------------------------------------------------------
// CookieBuildHeader
//
// Build the value of a "Cookie:" request header for the given URL
// context and write it into `out` (NUL-terminated, at most
// `cap - 1` bytes of content).
//
// Parameters:
//   host     — target hostname (used for domain matching).
//   path     — target URL path (used for path-prefix matching).
//   secure   — true if the connection is HTTPS/TLS.
//   now_unix — current UNIX timestamp; expired cookies are skipped.
//   out      — output buffer.
//   cap      — byte capacity of `out` including the NUL terminator.
//
// Returns: number of bytes written (not counting the NUL).
//
// Ordering: longest path first per RFC 6265 §5.4 pt 2, then by
//           insertion order (earliest first) within the same path
//           length.
//
// The 6-argument overload assumes a same-site top-level safe navigation
// (is_same_site=true, is_top_level_safe_nav=true). Callers issuing
// cross-site or subresource requests should use the 8-argument overload
// so SameSite=Strict and SameSite=Lax are enforced.
// -----------------------------------------------------------------
duetos::u32 CookieBuildHeader(const char* host, const char* path, bool secure, duetos::i64 now_unix, char* out,
                              duetos::u32 cap);

duetos::u32 CookieBuildHeader(const char* host, const char* path, bool secure, duetos::i64 now_unix, bool is_same_site,
                              bool is_top_level_safe_nav, char* out, duetos::u32 cap);

// -----------------------------------------------------------------
// CookieJarLoad / CookieJarSave
//
// Persist the jar to / from the FAT32 root volume at
// kCookieFilePath.  Both are no-ops when no FAT32 volume is
// mounted; callers must not treat a no-op as an error.
//
// Load replaces the in-memory jar with whatever was on disk.
// Save serialises the current in-memory jar to disk.
//
// Both are no-ops when no FAT32 volume is mounted. The boot self-test
// round-trips the on-disk text format through a memory buffer (it never
// touches the real COOKIES.TXT); the FAT32 read/write calls themselves
// are covered by the hosted cookie tests against a mock volume.
// -----------------------------------------------------------------
void CookieJarLoad();
void CookieJarSave();

// Boot self-test. Emits "[cookie-selftest] PASS (...)" on success;
// "[cookie-selftest] FAIL (...)" + kBootSelftestFail probe on any
// failed assertion.
void CookieSelfTest();

} // namespace duetos::net
