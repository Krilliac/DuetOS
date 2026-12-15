#pragma once

#include "net/http.h"
#include "util/types.h"
#if !defined(DUETOS_HOST_TEST)
#include "sync/spinlock.h"
#else
#include <atomic>
#endif

/*
 * DuetOS — Freestanding HTTP/1.1 Keep-Alive Connection Pool &
 * RFC 7234 / RFC 9111 Response Cache.
 *
 * Zero heap allocation, no STL, deterministic fixed-capacity tables:
 *   - Keep-Alive Connection Pool (`kMaxPooledConns = 8`), keyed by
 *     `(scheme_https, host, port)`, honoring `Connection: close`,
 *     `Keep-Alive: timeout=/max=`, strict body-complete framing before
 *     returning idle transports to the pool, LRU eviction, and transparent
 *     single retry on stale EOF before status line.
 *   - RFC 7234 / 9111 HTTP Response Cache (`kMaxCacheEntries = 16`),
 *     fixed-size body & header slots, GET-only caching, `Cache-Control`
 *     (`no-store`, `no-cache`, `must-revalidate`, `max-age=N`, `private`,
 *     `public`), `ETag` + conditional `If-None-Match` -> `304 Not Modified`
 *     body preservation & age refresh, and POST invalidation.
 *
 * Compiles cleanly freestanding in kernel/ and with `DUETOS_HOST_TEST=1`
 * under both Clang-18 (`-Werror`) and MSVC (`/W4 /WX`).
 */

namespace duetos::net::http
{

// ---------------------------------------------------------------------------
// Bounds & Defaults
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxPooledConns = 8u;
inline constexpr u64 kDefaultKeepAliveTimeoutSecs = 60u;

inline constexpr u32 kMaxCacheEntries = 16u;
inline constexpr u32 kMaxCacheBodyBytes = 4096u;
inline constexpr u32 kMaxCacheHeaders = 8u;
inline constexpr u32 kMaxCacheHeaderValueLen = 256u;
inline constexpr u32 kMaxCacheEtagLen = 128u;
inline constexpr u32 kMaxCacheUrlLen = 512u;

/// Optional transport-close callback invoked when a pooled or finished
/// connection is discarded, evicted, expired, or replaced after stale EOF.
using HttpClose = void (*)(HttpTransport* transport, void* ctx);

// ---------------------------------------------------------------------------
// Table Lock (no network I/O or on_close callbacks may run while held)
// ---------------------------------------------------------------------------

#if !defined(DUETOS_HOST_TEST)
inline constexpr u16 kHttpPoolLockClass = sync::kLockClassNetHttpPool;
inline constexpr u16 kHttpCacheLockClass = sync::kLockClassNetHttpCache;
#else
inline constexpr u16 kHttpPoolLockClass = 1u;
inline constexpr u16 kHttpCacheLockClass = 2u;
#endif

template <u16 kClassId> struct PoolLock
{
#if !defined(DUETOS_HOST_TEST)
    sync::SpinLock spin = {.next_ticket = 0,
                           .now_serving = 0,
                           .owner_cpu = 0xFFFFFFFFu,
                           .class_id = static_cast<sync::LockClass>(kClassId)};

    sync::IrqFlags Lock() { return sync::SpinLockAcquire(spin); }
    void Unlock(sync::IrqFlags flags) { sync::SpinLockRelease(spin, flags); }
    bool IsLocked() const { return spin.owner_cpu != 0xFFFFFFFFu; }
#else
    std::atomic<bool> held{false};

    u64 Lock()
    {
        while (held.exchange(true, std::memory_order_acquire))
        {
        }
        return 0u;
    }
    void Unlock(u64) { held.store(false, std::memory_order_release); }
    bool IsLocked() const { return held.load(std::memory_order_relaxed); }
#endif
};

template <u16 kClassId> struct PoolLockGuard
{
    PoolLock<kClassId>* lock;
#if !defined(DUETOS_HOST_TEST)
    sync::IrqFlags flags;
#else
    u64 flags;
#endif
    explicit PoolLockGuard(PoolLock<kClassId>* l) : lock(l), flags(l->Lock()) {}
    ~PoolLockGuard() { lock->Unlock(flags); }
    PoolLockGuard(const PoolLockGuard&) = delete;
    PoolLockGuard& operator=(const PoolLockGuard&) = delete;
};

// ---------------------------------------------------------------------------
// Header Directive Parsers
// ---------------------------------------------------------------------------

struct KeepAliveDirective
{
    bool has_timeout = false;
    u64 timeout_secs = 0u;
    bool has_max = false;
    u32 max_requests = 0u;
};

struct CacheControlDirectives
{
    bool no_store = false;
    bool no_cache = false;
    bool must_revalidate = false;
    bool is_private = false;
    bool is_public = false;
    bool has_max_age = false;
    u32 max_age_secs = 0u;
};

/// Case-insensitive comma-separated token match (e.g. `Connection: keep-alive, close`).
bool HeaderHasTokenCi(const char* header_value, const char* token);

/// Parse an HTTP `Keep-Alive` header value (`timeout=N, max=M`).
bool ParseKeepAliveHeader(const char* header_value, KeepAliveDirective* out);

/// Determine whether `res` permits returning its transport to the idle pool:
/// requires `res.body_framing_complete`, no `Connection: close`, and no
/// `Keep-Alive: max=0`. Optionally populates `*out_directive`.
bool ResponseAllowsKeepAlive(const HttpResult& res, KeepAliveDirective* out_directive = nullptr);

/// Parse one `Cache-Control` header value, merging directives into `*out`.
void ParseCacheControl(const char* header_value, CacheControlDirectives* out);

/// Parse and merge all `Cache-Control` headers present on `res`.
void ParseResultCacheControl(const HttpResult& res, CacheControlDirectives* out);

// ---------------------------------------------------------------------------
// Keep-Alive Connection Pool (`kMaxPooledConns = 8`)
// ---------------------------------------------------------------------------

struct PooledConn
{
    bool in_use = false;
    bool scheme_https = false;
    char host[kMaxHostLen] = {};
    u16 port = 0u;
    u64 session_generation = 0u;
    HttpTransport transport{};
    bool has_leaf_spki = false;
    u8 leaf_spki[kHttpSpkiPinBytes] = {};
    u64 idle_since_sec = 0u;
    u64 timeout_secs = kDefaultKeepAliveTimeoutSecs;
    u32 uses = 0u;
    u32 max_requests = 0u; // 0 = no server-advertised max cap
    u64 last_used_seq = 0u;
};

struct HttpPoolStats
{
    u64 acquires = 0u;
    u64 pool_hits = 0u;
    u64 pool_misses = 0u;
    u64 returns_pooled = 0u;
    u64 closed_by_header = 0u;
    u64 closed_unframed = 0u;
    u64 closed_expired = 0u;
    u64 closed_max_reached = 0u;
    u64 evicted_lru = 0u;
    u64 stale_eof_retries = 0u;
};

struct HttpConnectionPool
{
    mutable PoolLock<kHttpPoolLockClass> lock = {};
    PooledConn slots[kMaxPooledConns] = {};
    HttpPoolStats stats = {};
    HttpClose on_close = nullptr;
    void* close_ctx = nullptr;
    u64 seq = 0u;
    u64 active_generation = 0u;

    void Reset(HttpClose close_cb = nullptr, void* cb_ctx = nullptr);
    /// Install `on_close` without discarding live pooled connections.
    void SetCloseCallback(HttpClose close_cb, void* cb_ctx = nullptr);
    void CloseAll();
    /// Purge all idle connections on auth-session change (su / login / logout)
    /// and record the new active session generation so older in-flight fetches
    /// cannot return stale-session connections to the pool.
    void PurgeForSessionChange(u64 new_generation = 0u);

    /// Close and evict all idle connections whose `timeout_secs` has elapsed
    /// at `now_sec`. Returns number of connections closed.
    u32 PurgeExpired(u64 now_sec);

    /// Pop an idle connection for `(scheme_https, host, port)` if one is live
    /// at `now_sec` and tagged with `session_generation` (>= active_generation).
    /// When `require_spki_pin` is true, only a pooled connection whose recorded
    /// leaf SPKI matches one of `pins[0..pin_count-1]` may be reused; otherwise
    /// returns false so the caller opens a fresh connection.
    /// Transfers ownership of `*out_transport` to caller.
    bool Acquire(bool scheme_https, const char* host, u16 port, u64 now_sec, HttpTransport* out_transport,
                 u32* out_prior_uses = nullptr, bool require_spki_pin = false,
                 const u8 (*pins)[kHttpSpkiPinBytes] = nullptr, u32 pin_count = 0u, u64 session_generation = 0u);

    /// Return `transport` to the pool if `res` allows keep-alive, its
    /// `session_generation >= active_generation`, and its `Keep-Alive`
    /// max/timeout limits permit reuse; otherwise closes it via `on_close`
    /// (always outside the pool lock). Returns `true` iff kept idle.
    bool Release(bool scheme_https, const char* host, u16 port, const HttpTransport& transport, const HttpResult& res,
                 u32 uses_so_far, u64 now_sec, u64 session_generation = 0u);

    void RecordStaleEofRetry();
    u32 LiveCount() const;
    HttpPoolStats Stats() const;
    bool IsLocked() const { return lock.IsLocked(); }
};

/// Execute an HTTP/1.1 request using `pool` (when non-null):
///   - Acquires a pooled idle transport for `(scheme_https, host, port)` or
///     opens a fresh one via `on_connect`.
///   - Transparently retries ONCE on a fresh transport if a reused pooled
///     connection fails with stale EOF before receiving any status bytes.
///   - Returns cleanly framed keep-alive transports to `pool` (or closes them).
bool HttpPooledRequest(HttpConnectionPool* pool, const HttpRequestSpec& spec, HttpConnect on_connect,
                       HttpClose on_close, void* conn_ctx, u64 now_sec, HttpResult* out);

// ---------------------------------------------------------------------------
// RFC 7234 / RFC 9111 Response Cache (`kMaxCacheEntries = 16`)
// ---------------------------------------------------------------------------

struct HttpCacheHeader
{
    char name[kMaxHeaderNameLen] = {};
    char value[kMaxCacheHeaderValueLen] = {};
};

struct HttpCacheEntry
{
    bool in_use = false;
    bool scrubbing = false; // detached under lock; bytes being zeroed outside lock
    u64 session_generation = 0u;
    char url[kMaxCacheUrlLen] = {};
    u32 status_code = 0u;
    char reason[kMaxReasonLen] = {};
    char etag[kMaxCacheEtagLen] = {};
    u32 header_count = 0u;
    HttpCacheHeader headers[kMaxCacheHeaders] = {};
    u32 body_len = 0u;
    u8 body[kMaxCacheBodyBytes] = {};
    bool no_cache = false;
    bool must_revalidate = false;
    bool has_max_age = false;
    u32 max_age_secs = 0u;
    u64 initial_age_secs = 0u; // Age header the response was stored with (RFC 9111 §5.1)
    u64 stored_at_sec = 0u;
    u64 last_accessed_seq = 0u;
};

enum class HttpCacheLookupStatus : u8
{
    Miss = 0u,
    FreshHit,
    NeedsRevalidation,
};

struct HttpCacheStats
{
    u64 lookups = 0u;
    u64 fresh_hits = 0u;
    u64 revalidations = 0u;
    u64 not_modified_304 = 0u;
    u64 misses = 0u;
    u64 stores = 0u;
    u64 bypassed_method = 0u;
    u64 bypassed_no_store = 0u;
    u64 bypassed_too_large = 0u;
    u64 evictions = 0u;
};

struct HttpResponseCache
{
    mutable PoolLock<kHttpCacheLockClass> lock = {};
    HttpCacheEntry entries[kMaxCacheEntries] = {};
    HttpCacheStats stats = {};
    u64 seq = 0u;
    u64 active_generation = 0u;

    void Reset();
    /// Purge all cached entries on auth-session change (su / login / logout)
    /// and record the new active session generation.
    void PurgeForSessionChange(u64 new_generation);

    /// Check whether a response to `method` is eligible for caching:
    /// GET only, no Set-Cookie, no Cache-Control no-store/private, no Vary.
    bool IsCacheableResponse(HttpMethod method, const HttpResult& res, u32 body_len,
                             CacheControlDirectives* out_cc = nullptr) const;

    /// Lookup `(session_generation, canonical_url)` at `now_sec`. Only GET may hit.
    HttpCacheLookupStatus Lookup(HttpMethod method, const char* canonical_url, u64 now_sec,
                                 const HttpCacheEntry** out_entry = nullptr, u64 session_generation = 0u);

    /// Lock-safe lookup that materializes a FreshHit into `spec`/`out` or copies
    /// the stored ETag for revalidation into `out_etag` before releasing the lock.
    HttpCacheLookupStatus LookupAndMaterialize(HttpMethod method, const char* canonical_url, u64 now_sec,
                                               u64 session_generation, const HttpRequestSpec& spec, HttpResult* out,
                                               char* out_etag, u32 etag_cap, bool* out_materialized);

    /// Store a cacheable GET response in the bounded cache (LRU eviction at cap).
    bool Store(HttpMethod method, const char* canonical_url, const HttpResult& res, const u8* body, u32 body_len,
               u64 now_sec, u64 session_generation = 0u);

    /// Apply a `304 Not Modified` revalidation response to an existing cached
    /// entry: preserves stored status + body, refreshes `stored_at_sec`, and
    /// merges updated `Cache-Control` / `ETag` / metadata headers.
    bool RefreshOn304(const char* canonical_url, const HttpResult& res_304, u64 now_sec,
                      const HttpCacheEntry** out_entry = nullptr, u64 session_generation = 0u);

    /// Lock-safe 304 refresh that materializes the combined 200 response into
    /// `spec`/`out` while holding the lock, then releases the lock.
    bool RefreshOn304AndMaterialize(const char* canonical_url, const HttpResult& res_304, u64 now_sec,
                                    u64 session_generation, const HttpRequestSpec& spec, HttpResult* out);

    /// Remove any cached entry for `(session_generation, canonical_url)`.
    bool Invalidate(const char* canonical_url, u64 session_generation = 0u);

    void RecordRevalidation();
    u32 LiveCount() const;
    HttpCacheStats Stats() const;
    bool IsLocked() const { return lock.IsLocked(); }
};

/// Execute a GET/POST HTTP/1.1 request backed by both `cache` (RFC 7234/9111)
/// and `pool` (keep-alive reuse + stale-EOF retry).
///   - Fresh GET cache hit returns immediately without network I/O.
///   - Stale / `no-cache` GET entry with an `ETag` sends conditional
///     `If-None-Match`; on `304 Not Modified`, preserves the cached body,
///     refreshes cache age, and returns the combined `200` response.
///   - Non-GET requests bypass caching and invalidate any cached entry for the
///     target URL.
bool HttpCachedPooledRequest(HttpConnectionPool* pool, HttpResponseCache* cache, const HttpRequestSpec& spec,
                             HttpConnect on_connect, HttpClose on_close, void* conn_ctx, u64 now_sec, HttpResult* out,
                             bool* out_served_from_cache = nullptr);

/// Boot-time and hosted self-test verifying keep-alive reuse, Connection: close,
/// stale-EOF transparent retry, RFC 7234 cache hits, `no-store`, and `304`
/// conditional revalidation. Emits `[net/http-pool-selftest] PASS (...)`.
void HttpPoolSelfTest();

} // namespace duetos::net::http
