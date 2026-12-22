/*
 * DuetOS — HTTP/1.1 client (transport-abstracted).
 *
 * A reusable HTTP/1.1 request engine that talks bytes through a
 * caller-supplied `HttpTransport`. Production wires the transport
 * to a plain TCP socket or to a TLS connection (same callback
 * shape `tls` uses); the boot self-test wires it to an in-memory
 * canned-response transport. This TU has NO dependency on the
 * `tls`, `socket`, `cookies`, or `browser` modules — it is pure
 * byte I/O over the transport plus request build / response parse.
 *
 * Scope:
 *   REAL — GET/POST, header build, status-line + header parse,
 *          Content-Length bodies, Transfer-Encoding: chunked
 *          (full decoder, hostile-length-safe, RFC 9110 §6.5.1
 *          chunked trailers with forbidden-header filtering), 3xx
 *          redirect following with absolute + relative Location
 *          resolution (hop-capped), Set-Cookie callback hook,
 *          caller-supplied Cookie header or a per-hop Cookie
 *          provider, `Host:` with the non-default port, interim 1xx
 *          responses (other than 101) skipped, URL query/fragment
 *          split, optional body sink for over-cap streaming or a
 *          clean stop at the cap. Content-Encoding is undone by the
 *          caller (http_content.h); reuse lives in http_pool.h.
 *   GAP  — HTTP/2, 100-continue, multipart bodies.
 *
 * Threading: all state is on the caller-owned spec/result structs
 * or the stack. No global mutable state.
 */

#pragma once

#include "util/types.h"

namespace duetos::net::http
{

// -----------------------------------------------------------------
// Bounds. Headers and URLs live in fixed-size buffers so a hostile
// server can't drive an unbounded allocation. Bodies up to the
// caller's cap are buffered; beyond the cap they stream to a sink.
// -----------------------------------------------------------------
inline constexpr u32 kMaxHeaders = 32;       // parsed response header slots
inline constexpr u32 kMaxHeaderNameLen = 64; // per-header name
inline constexpr u32 kMaxHeaderValueLen = 1024;
inline constexpr u32 kMaxTrailers = 8;        // parsed chunked trailer slots
inline constexpr u32 kMaxTrailerNameLen = 64; // per-trailer name
inline constexpr u32 kMaxTrailerValueLen = 128;
inline constexpr u32 kMaxUrlLen = 1024;  // scheme+host+port+path
inline constexpr u32 kMaxHostLen = 256;  // host portion
inline constexpr u32 kMaxPathLen = 1024; // path+query portion
inline constexpr u32 kMaxReasonLen = 64; // status reason phrase
inline constexpr u32 kDefaultMaxRedirects = 5;
inline constexpr u32 kRequestBufCap = 4096;      // outbound request bytes
inline constexpr u32 kMaxCookieHeaderLen = 1024; // per-hop provider Cookie: value
inline constexpr u32 kMaxInterimResponses = 8;   // 1xx blocks skipped before the final response
inline constexpr u32 kHttpSpkiPinBytes = 32;     // SHA-256 leaf SPKI digest
inline constexpr u32 kHttpMaxSpkiPins = 4;       // matches priv::kMaxSpkiPins

// -----------------------------------------------------------------
// Byte transport. Mirrors the callback shape `tls` uses so a TLS
// connection or a raw socket can be plugged in without HTTP knowing
// which. `read`/`write` return bytes transferred, 0 on orderly EOF
// (read) or would-block, and a negative value on error.
// -----------------------------------------------------------------
struct HttpTransport
{
    i64 (*read)(void* ctx, u8* buf, u32 len);
    i64 (*write)(void* ctx, const u8* buf, u32 len);
    void* ctx;
    // Verified leaf certificate SPKI SHA-256 recorded at TLS handshake time
    // (used for privileged-origin pin attribution on pooled connection reuse).
    bool has_leaf_spki = false;
    u8 leaf_spki[kHttpSpkiPinBytes] = {};
};

enum class HttpMethod : u8
{
    Get,
    Post,
};

enum class HttpError : u8
{
    None = 0,
    TransportWrite,   // transport->write failed
    TransportRead,    // transport->read failed
    MalformedStatus,  // status line not "HTTP/1.x SSS ..."
    HeadersTooLarge,  // header block exceeded buffers
    BadChunk,         // chunked framing violated / hostile length
    BodyOverflow,     // body exceeded cap and no sink provided
    TooManyRedirects, // hop cap exhausted
    BadRedirect,      // 3xx without a usable Location
    BadUrl,           // could not parse target URL
    TransportConnect, // caller's connect hook failed for a redirect
};

// -----------------------------------------------------------------
// Body sink: invoked with each chunk of body bytes once the buffered
// `body` would exceed `body_cap`. Returns true to continue, false to
// abort the transfer. If null and the body exceeds the cap, the
// request fails with HttpError::BodyOverflow.
// -----------------------------------------------------------------
using HttpBodySink = bool (*)(const u8* data, u32 len, void* ctx);

// Set-Cookie hook: invoked once per `Set-Cookie` response header
// with the raw header value (decoupled from the cookie module).
using HttpSetCookie = void (*)(const char* header_value, void* ctx);

// Per-hop Cookie provider. When set, HttpRequest calls it before every
// request it sends (the first one and each followed redirect hop) with
// that hop's target, and sends what it writes into `buf` (NUL-terminated,
// `cap` bytes) as the Cookie header; it returns the length, 0 for none.
// `cookie_header` is ignored while a provider is set. The provider also
// tells the caller which target the following Set-Cookie headers belong
// to: `host` / `path` point into HttpRequest's own buffers, hold this
// hop's target until the next hop starts (HttpRequest rewrites them in
// place for the next hop, so copy anything you need to compare against),
// and dangle once HttpRequest returns. `path` is the request target (it
// may carry a `?query`). Called with `cookie_ctx`.
// Cross-origin redirect (host, port OR scheme differs): `cookie_header` and
// `authorization` are always dropped. The provider and `on_set_cookie` are
// dropped too UNLESS `cross_origin_cookies` is set and a provider is
// installed; a provider that opts in must derive each hop's SameSite context
// itself (schemeful: http->https is a site change; a chain that crosses
// sites stays cross-site, RFC 6265bis section 5.2).
using HttpCookieProvider = u32 (*)(bool scheme_https, const char* host, const char* path, char* buf, u32 cap,
                                   void* ctx);

// Optional lightweight check for whether `cookie_provider` would emit any
// Cookie header for `(scheme_https, host, path)`, avoiding a 1 KB probe buffer
// and duplicate header formatting when checking cache eligibility.
using HttpCookieHasAny = bool (*)(bool scheme_https, const char* host, const char* path, void* ctx);

// -----------------------------------------------------------------
// Connect hook for redirect following. When a redirect points at a
// host/port/scheme, HTTP needs a fresh transport. The caller
// supplies a hook that opens a transport to (scheme_https, host,
// port) and writes it into *out. Returns true on success. If null,
// any redirect fails with HttpError::TransportConnect (v0 always
// opens fresh — no connection reuse).
// -----------------------------------------------------------------
using HttpConnect = bool (*)(bool scheme_https, const char* host, u16 port, HttpTransport* out, void* ctx);

struct HttpRequestSpec
{
    HttpMethod method = HttpMethod::Get;

    // Target. Either set url (parsed into host/port/path) OR set the
    // pre-split fields. If url[0] != 0 it wins.
    char url[kMaxUrlLen] = {};

    bool scheme_https = false;
    char host[kMaxHostLen] = {};
    u16 port = 80;
    char path[kMaxPathLen] = {"/"};

    const char* user_agent = "DuetOS/1.0";
    const char* accept = "*/*";
    bool keep_alive = false;             // Connection: keep-alive vs close
    const char* cookie_header = nullptr; // caller-supplied Cookie: value
    const char* authorization = nullptr; // optional Authorization: value (never cached; stripped cross-origin)
    const char* if_none_match = nullptr; // optional If-None-Match: ETag value

    // Session & cache/pool policy (used by http_pool).
    u64 session_generation = 0; // auth-session generation bound to cache entries
    bool bypass_cache = false;  // true for privileged (pinned) origins: no response cache
    bool require_spki_pin = false;
    u32 required_spki_pin_count = 0;
    u8 required_spki_pins[kHttpMaxSpkiPins][kHttpSpkiPinBytes] = {};

    // POST body (ignored for GET).
    const char* content_type = nullptr;
    const u8* body = nullptr;
    u32 body_len = 0;

    // Redirect policy.
    u32 max_redirects = kDefaultMaxRedirects;
    HttpConnect on_connect = nullptr;
    void* connect_ctx = nullptr;

    // Body handling.
    u8* body_buf = nullptr; // caller-owned buffer for the response body
    u32 body_cap = 0;       // capacity of body_buf
    HttpBodySink body_sink = nullptr;
    void* sink_ctx = nullptr;
    // Stop reading once body_buf is full and return the prefix as a success
    // with body_truncated set. The rest stays unread, so the connection is not
    // reusable (body_framing_complete stays false). Ignores body_sink.
    bool stop_at_cap = false;

    // Cookie hooks (all receive cookie_ctx).
    HttpSetCookie on_set_cookie = nullptr;
    HttpCookieProvider cookie_provider = nullptr;
    HttpCookieHasAny cookie_has_any = nullptr;
    void* cookie_ctx = nullptr;
    // Keep cookie_provider / on_set_cookie live across a cross-origin
    // redirect (see HttpCookieProvider). Only for providers that track the
    // redirect chain's SameSite context. Ignored without a cookie_provider.
    bool cross_origin_cookies = false;
};

struct HttpHeader
{
    char name[kMaxHeaderNameLen];
    char value[kMaxHeaderValueLen];
};

struct HttpTrailer
{
    char name[kMaxTrailerNameLen];
    char value[kMaxTrailerValueLen];
};

struct HttpResult
{
    HttpError error = HttpError::None;
    u32 status_code = 0;
    char reason[kMaxReasonLen] = {};

    HttpHeader headers[kMaxHeaders];
    u32 header_count = 0;

    HttpTrailer trailers[kMaxTrailers] = {};
    u32 trailer_count = 0;

    u32 body_len = 0;                     // bytes buffered into body_buf
    bool body_truncated = false;          // body exceeded cap and went to sink
    bool body_framing_complete = false;   // explicit CL/chunked/bodyless boundary cleanly reached
    bool stale_eof_before_status = false; // write fail or 0-byte EOF before status line (pooled retry cue)
    bool has_set_cookie = false;          // final response carried at least one Set-Cookie header
    bool had_truncated_header = false;    // non-critical header line exceeded kMaxHeaderValueLen or kMaxHeaders
    bool request_had_cookie = false;      // request carried a Cookie header on any hop
    bool has_leaf_spki = false;           // leaf SPKI recorded on the final transport (pooled or fresh)
    u8 leaf_spki[kHttpSpkiPinBytes] = {};

    u32 redirect_count = 0;          // hops followed
    char final_url[kMaxUrlLen] = {}; // URL of the response actually returned

    // Case-insensitive header lookup. Returns nullptr if absent.
    const char* FindHeader(const char* name) const;
    // Case-insensitive chunked trailer lookup. Returns nullptr if absent.
    const char* FindTrailer(const char* name) const;
};

// Reset *out to its default state in place. Never write `*out = HttpResult{}`:
// that builds a 37 KiB temporary on the (128 KiB) kernel stack.
void HttpResultReset(HttpResult* out);

// Free-function alias for case-insensitive chunked trailer lookup.
inline const char* HttpResultFindTrailer(const HttpResult& resp, const char* name)
{
    return resp.FindTrailer(name);
}

// RFC 9110 §6.5.1 forbidden trailer field classifier (case-insensitive).
// Returns true for message-framing, routing, authentication, cookie,
// caching, conditional, range, or content-representation fields that
// MUST NOT be honored when received in a chunked trailer section.
bool IsForbiddenTrailerHeader(const char* name);

// -----------------------------------------------------------------
// Drive a full request/response (including redirect following) over
// `transport`. The transport supplied is used for the FIRST request;
// redirects use spec.on_connect to obtain a new transport. Returns
// the final response in *out.
// -----------------------------------------------------------------
bool HttpRequest(const HttpRequestSpec& spec, HttpTransport* transport, HttpResult* out);

// Parse a URL ("http[s]://host[:port][/path]" or "host[:port][/path]")
// into the split fields. Returns false on malformed input.
bool ParseUrl(const char* url, bool* scheme_https, char* host, u32 host_cap, u16* port, char* path, u32 path_cap);

// Resolve a (possibly relative) Location against a base origin into
// an absolute URL string. Handles "http://...", "//host/...",
// "/abs/path", and "rel/path". Returns false on overflow / malformed.
bool ResolveLocation(bool base_https, const char* base_host, u16 base_port, const char* base_path, const char* location,
                     char* out_url, u32 out_cap);

// Boot-time self-test. Drives an in-memory transport with canned
// HTTP/1.1 byte streams and asserts framing/parse correctness.
// Emits "[net/http-selftest] PASS (...)"; on failure emits FAIL and
// fires kBootSelftestFail.
void HttpSelfTest();

} // namespace duetos::net::http
