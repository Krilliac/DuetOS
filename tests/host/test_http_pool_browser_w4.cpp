// Wave 4, lane W4-3 (US13): Browser HTTP keep-alive pool & response cache.
//
// Tests every W4-3 invariant against the real kernel/net/http.cpp,
// kernel/net/http_pool.cpp, and the real BrowserHttpClose extracted from
// kernel/apps/browser.cpp:
//   1. Cache only GET responses with no Set-Cookie (both via on_set_cookie
//      callback and raw headers), for requests with no Authorization header,
//      and never when Cache-Control says no-store or private (including 304).
//   2. Cache key includes scheme, host, port, path+query, and auth-session
//      generation; PurgeForSessionChange clears both pool and cache.
//   3. Privileged (pinned) origins bypass the response cache and reuse a
//      pooled TLS connection ONLY when its recorded leaf SPKI matches a pin.
//   4. TlsState is owned by the connection and freed in HttpClose (zero leaks,
//      zero double-frees across reuse, Connection: close, expiry, LRU eviction,
//      stale-EOF retry, and session purge; plus real BrowserHttpClose).
//   5. Pool and cache tables are locked and NO network I/O (connect/read/write)
//      or on_close callback runs while either lock is held; concurrent stress
//      stays leak-free and unlocked.
//   6. Existing HttpPoolSelfTest() still passes.
#include "debug/probes.h"
#include "host_test_helper.h"
#include "net/http.h"
#include "net/http_pool.h"
#include "util/types.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;
using namespace duetos::net::http;

// ---------------------------------------------------------------------------
// Minimal kernel shims so real BrowserHttpClose & http_pool compile verbatim.
// ---------------------------------------------------------------------------
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::mm
{
std::atomic<int> g_kfree_calls{0};
void* g_last_kfreed = nullptr;
void KFree(void* ptr)
{
    g_last_kfreed = ptr;
    g_kfree_calls.fetch_add(1, std::memory_order_relaxed);
    delete[] static_cast<u8*>(ptr);
}
} // namespace duetos::mm

namespace duetos::net
{
std::atomic<int> g_socket_releases{0};
u32 g_last_released_sock = 0xFFFFFFFFu;
void SocketRelease(u32 sock)
{
    g_last_released_sock = sock;
    g_socket_releases.fetch_add(1, std::memory_order_relaxed);
}
namespace tls
{
struct TlsSocketState
{
    int marker = 0;
};
std::atomic<int> g_tls_closes{0};
void TlsSocketClose(TlsSocketState* s)
{
    if (s != nullptr)
        s->marker = 0xDEAD;
    g_tls_closes.fetch_add(1, std::memory_order_relaxed);
}
} // namespace tls
} // namespace duetos::net

namespace duetos::apps::browser
{
struct TlsState
{
    net::tls::TlsSocketState tls;
    i32 sock;
};
i64 TlsTransportRead(void*, u8*, u32)
{
    return 0;
}
i64 PlainTransportRead(void*, u8*, u32)
{
    return 0;
}
#include "w4_3_browser_http_close.inc"
} // namespace duetos::apps::browser

namespace
{

// ---------------------------------------------------------------------------
// Mock TLS-owning transport harness with leak + lock-discipline assertions.
// ---------------------------------------------------------------------------
struct MockConn
{
    int id = 0;
    std::vector<std::string> responses;
    usize resp_idx = 0;
    std::string active_response;
    usize read_pos = 0;
    std::string last_request;
    HttpConnectionPool* pool = nullptr;
    HttpResponseCache* cache = nullptr;
    std::atomic<int>* lock_violations = nullptr;
    bool single_threaded_lock_check = true;
    bool writing_request = false;
    bool closed = false;
};

struct MockHarness
{
    HttpConnectionPool* pool = nullptr;
    HttpResponseCache* cache = nullptr;
    std::atomic<int> connects{0};
    std::atomic<int> allocs{0};
    std::atomic<int> frees{0};
    std::atomic<int> double_frees{0};
    std::atomic<int> lock_violations{0};
    bool single_threaded_lock_check = true;
    std::string next_response;
    std::vector<std::string> next_responses;
    bool provide_spki = false;
    u8 next_spki[kHttpSpkiPinBytes] = {};
    std::string last_wire_request;
};

void CheckNotLockedByCaller(HttpConnectionPool* pool, HttpResponseCache* cache, bool single_threaded,
                            std::atomic<int>* lock_violations)
{
    if (single_threaded)
    {
        if ((pool != nullptr && pool->IsLocked()) || (cache != nullptr && cache->IsLocked()))
        {
            lock_violations->fetch_add(1, std::memory_order_relaxed);
        }
    }
    else
    {
        // Re-acquiring each lock on this thread proves this thread does not hold it.
        if (pool != nullptr)
            (void)pool->LiveCount();
        if (cache != nullptr)
            (void)cache->LiveCount();
    }
}

i64 MockRead(void* ctx, u8* buf, u32 len)
{
    auto* c = static_cast<MockConn*>(ctx);
    CheckNotLockedByCaller(c->pool, c->cache, c->single_threaded_lock_check, c->lock_violations);
    c->writing_request = false;
    if (c->read_pos >= c->active_response.size())
    {
        return 0;
    }
    const usize avail = c->active_response.size() - c->read_pos;
    const usize n = (avail < len) ? avail : len;
    std::memcpy(buf, c->active_response.data() + c->read_pos, n);
    c->read_pos += n;
    return static_cast<i64>(n);
}

i64 MockWrite(void* ctx, const u8* buf, u32 len)
{
    auto* c = static_cast<MockConn*>(ctx);
    CheckNotLockedByCaller(c->pool, c->cache, c->single_threaded_lock_check, c->lock_violations);
    if (!c->writing_request)
    {
        c->writing_request = true;
        c->last_request.clear();
        if (c->resp_idx < c->responses.size())
        {
            c->active_response = c->responses[c->resp_idx++];
            c->read_pos = 0;
        }
        else
        {
            c->active_response.clear();
            c->read_pos = 0;
        }
    }
    c->last_request.append(reinterpret_cast<const char*>(buf), len);
    return static_cast<i64>(len);
}

bool MockConnect(bool /*https*/, const char* /*host*/, u16 /*port*/, HttpTransport* out, void* ctx)
{
    auto* h = static_cast<MockHarness*>(ctx);
    CheckNotLockedByCaller(h->pool, h->cache, h->single_threaded_lock_check, &h->lock_violations);
    const int id = h->connects.fetch_add(1, std::memory_order_relaxed) + 1;
    auto* c = new MockConn();
    c->id = id;
    if (!h->next_responses.empty())
    {
        c->responses = h->next_responses;
        h->next_responses.clear();
    }
    else
    {
        c->responses.push_back(h->next_response);
    }
    c->pool = h->pool;
    c->cache = h->cache;
    c->lock_violations = &h->lock_violations;
    c->single_threaded_lock_check = h->single_threaded_lock_check;
    h->allocs.fetch_add(1, std::memory_order_relaxed);

    *out = HttpTransport{};
    out->read = MockRead;
    out->write = MockWrite;
    out->ctx = c;
    out->has_leaf_spki = h->provide_spki;
    if (h->provide_spki)
    {
        std::memcpy(out->leaf_spki, h->next_spki, kHttpSpkiPinBytes);
    }
    return true;
}

void MockClose(HttpTransport* tr, void* ctx)
{
    auto* h = static_cast<MockHarness*>(ctx);
    CheckNotLockedByCaller(h->pool, h->cache, h->single_threaded_lock_check, &h->lock_violations);
    if (tr == nullptr || tr->ctx == nullptr)
    {
        return;
    }
    auto* c = static_cast<MockConn*>(tr->ctx);
    if (c->closed)
    {
        h->double_frees.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    c->closed = true;
    if (h->single_threaded_lock_check)
    {
        h->last_wire_request = c->last_request;
    }
    delete c;
    tr->ctx = nullptr;
    h->frees.fetch_add(1, std::memory_order_relaxed);
}

std::string MakeResp(const char* status, const char* extra_headers, const char* body)
{
    const usize blen = std::strlen(body);
    std::string r = "HTTP/1.1 ";
    r += status;
    r += "\r\nContent-Length: ";
    r += std::to_string(blen);
    r += "\r\n";
    if (extra_headers != nullptr && extra_headers[0] != '\0')
    {
        r += extra_headers;
    }
    r += "\r\n";
    r += body;
    return r;
}

HttpRequestSpec MakeGetSpec(bool https, const char* host, u16 port, const char* path, u8* body_buf, u32 body_cap,
                            u64 session_gen = 1u)
{
    HttpRequestSpec s{};
    s.method = HttpMethod::Get;
    s.scheme_https = https;
    std::strncpy(s.host, host, sizeof(s.host) - 1);
    s.port = port;
    std::strncpy(s.path, path, sizeof(s.path) - 1);
    s.body_buf = body_buf;
    s.body_cap = body_cap;
    s.session_generation = session_gen;
    return s;
}

// ---------------------------------------------------------------------------
// 1. Cacheability rules: GET-only, no Set-Cookie, no Authorization,
//    no Cache-Control: no-store / private (including on 304).
// ---------------------------------------------------------------------------
void TestCacheabilityRules()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    MockHarness h{};
    h.pool = pool.get();
    h.cache = cache.get();
    pool->Reset(MockClose, &h);
    cache->Reset();

    u8 buf[256] = {};
    HttpResult res{};
    bool from_cache = false;

    // 1a. Plain cacheable GET caches and serves 2nd call without network I/O.
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=120\r\nConnection: close\r\n", "hello-public");
    auto spec = MakeGetSpec(false, "example.com", 80, "/pub", buf, sizeof(buf), 1u);
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 100u, &res, &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(h.connects.load(), 1);
    EXPECT_EQ(cache->LiveCount(), 1u);

    std::memset(buf, 0, sizeof(buf));
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 110u, &res, &from_cache));
    EXPECT_TRUE(from_cache);
    EXPECT_EQ(h.connects.load(), 1);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("hello-public"));

    // 1b. POST is never cached and invalidates the cached GET entry.
    HttpRequestSpec post = spec;
    post.method = HttpMethod::Post;
    const u8 pbody[] = "x=1";
    post.body = pbody;
    post.body_len = 3;
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=120\r\nConnection: close\r\n", "posted");
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), post, MockConnect, MockClose, &h, 115u, &res, &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(h.connects.load(), 2);
    EXPECT_EQ(cache->LiveCount(), 0u);

    // 1c. Response carrying Set-Cookie with on_set_cookie callback is NOT cached
    //     (even though http.cpp routes Set-Cookie to the callback and omits it
    //     from res.headers[]).
    int cookie_cb_hits = 0;
    auto cookie_cb = [](const char*, void* ctx) { ++(*static_cast<int*>(ctx)); };
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=120\r\nSet-Cookie: sid=abc\r\nConnection: close\r\n",
                               "secret-cookie-page");
    auto sc_spec = MakeGetSpec(true, "example.com", 443, "/login-landing", buf, sizeof(buf), 1u);
    sc_spec.on_set_cookie = cookie_cb;
    sc_spec.cookie_ctx = &cookie_cb_hits;
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), sc_spec, MockConnect, MockClose, &h, 120u, &res, &from_cache));
    EXPECT_EQ(cookie_cb_hits, 1);
    EXPECT_TRUE(res.has_set_cookie);
    EXPECT_EQ(cache->LiveCount(), 0u);

    // 1d. Response carrying Set-Cookie WITHOUT on_set_cookie callback is also NOT cached.
    sc_spec.on_set_cookie = nullptr;
    sc_spec.cookie_ctx = nullptr;
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), sc_spec, MockConnect, MockClose, &h, 121u, &res, &from_cache));
    EXPECT_TRUE(res.has_set_cookie);
    EXPECT_EQ(cache->LiveCount(), 0u);

    // 1e. Request carrying Authorization header NEVER caches AND NEVER hits an
    //     existing cached entry for the same URL.
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=120\r\nConnection: close\r\n", "anon-view");
    auto auth_url = MakeGetSpec(true, "api.example.com", 443, "/me", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), auth_url, MockConnect, MockClose, &h, 130u, &res,
                                        &from_cache));
    EXPECT_EQ(cache->LiveCount(), 1u);

    const int connects_before_auth = h.connects.load();
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=120\r\nConnection: close\r\n", "authed-view");
    auth_url.authorization = "Bearer top-secret-token";
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), auth_url, MockConnect, MockClose, &h, 131u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(h.connects.load(), connects_before_auth + 1);
    EXPECT_TRUE(h.last_wire_request.find("Authorization: Bearer top-secret-token\r\n") != std::string::npos);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("authed-view"));

    // Authorized response for a fresh URL must NOT be stored.
    auto auth_only = MakeGetSpec(true, "api.example.com", 443, "/private-only", buf, sizeof(buf), 1u);
    auth_only.authorization = "Basic dXNlcjpwYXNz";
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), auth_only, MockConnect, MockClose, &h, 132u, &res,
                                        &from_cache));
    EXPECT_EQ(cache->LiveCount(), 1u); // still only /me from anon request

    // 1f. Cache-Control: no-store is NEVER cached.
    cache->Reset();
    h.next_response = MakeResp("200 OK", "Cache-Control: no-store, max-age=120\r\nConnection: close\r\n", "nostore");
    auto ns_spec = MakeGetSpec(false, "example.com", 80, "/ns", buf, sizeof(buf), 1u);
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), ns_spec, MockConnect, MockClose, &h, 140u, &res, &from_cache));
    EXPECT_EQ(cache->LiveCount(), 0u);

    // 1g. Cache-Control: private is NEVER cached.
    h.next_response = MakeResp("200 OK", "Cache-Control: private, max-age=120\r\nConnection: close\r\n", "privdata");
    auto pv_spec = MakeGetSpec(false, "example.com", 80, "/priv", buf, sizeof(buf), 1u);
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), pv_spec, MockConnect, MockClose, &h, 141u, &res, &from_cache));
    EXPECT_EQ(cache->LiveCount(), 0u);

    // 1h. 304 Not Modified returning Cache-Control: private or Set-Cookie drops
    //     the stale entry instead of refreshing it.
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=10\r\nETag: \"v1\"\r\nConnection: close\r\n", "v1");
    auto r304 = MakeGetSpec(false, "example.com", 80, "/reval", buf, sizeof(buf), 1u);
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), r304, MockConnect, MockClose, &h, 200u, &res, &from_cache));
    EXPECT_EQ(cache->LiveCount(), 1u);
    // Past max-age=10 -> triggers conditional GET; server replies 304 + private,
    // which drops the entry, then HttpCachedPooledRequest falls back to an
    // unconditional GET returning private (still uncached).
    h.next_response = MakeResp("304 Not Modified", "Cache-Control: private\r\nConnection: close\r\n", "");
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), r304, MockConnect, MockClose, &h, 250u, &res, &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(cache->LiveCount(), 0u);

    pool->CloseAll();
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.double_frees.load(), 0);
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 2. Cache key components (scheme, host, port, path+query, session_generation)
//    and session-change purge of both pool and cache.
// ---------------------------------------------------------------------------
void TestCacheKeyAndSessionPurge()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    MockHarness h{};
    h.pool = pool.get();
    h.cache = cache.get();
    pool->Reset(MockClose, &h);
    cache->Reset();

    u8 buf[256] = {};
    HttpResult res{};
    bool from_cache = false;

    auto fetch_body = [&](bool https, const char* host, u16 port, const char* path, u64 gen, const char* body)
    {
        h.next_response = MakeResp("200 OK", "Cache-Control: max-age=300\r\n", body);
        auto sp = MakeGetSpec(https, host, port, path, buf, sizeof(buf), gen);
        EXPECT_TRUE(
            HttpCachedPooledRequest(pool.get(), cache.get(), sp, MockConnect, MockClose, &h, 500u, &res, &from_cache));
        return std::string(reinterpret_cast<char*>(buf), res.body_len);
    };

    // Distinct scheme, host, port, path+query must NOT collide.
    EXPECT_EQ(fetch_body(false, "a.test", 80, "/p?x=1", 1u, "http-a-80-1"), std::string("http-a-80-1"));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(fetch_body(true, "a.test", 80, "/p?x=1", 1u, "https-a-80-1"), std::string("https-a-80-1"));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(fetch_body(false, "b.test", 80, "/p?x=1", 1u, "http-b-80-1"), std::string("http-b-80-1"));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(fetch_body(false, "a.test", 8080, "/p?x=1", 1u, "http-a-8080-1"), std::string("http-a-8080-1"));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(fetch_body(false, "a.test", 80, "/p?x=2", 1u, "http-a-80-2"), std::string("http-a-80-2"));
    EXPECT_FALSE(from_cache);

    // Same key hits cache; different session_generation misses even before purge.
    EXPECT_EQ(fetch_body(false, "a.test", 80, "/p?x=1", 1u, "should-not-wire"), std::string("http-a-80-1"));
    EXPECT_TRUE(from_cache);
    EXPECT_EQ(fetch_body(false, "a.test", 80, "/p?x=1", 2u, "gen2-body"), std::string("gen2-body"));
    EXPECT_FALSE(from_cache);

    // Both pool and cache hold live entries right now.
    EXPECT_TRUE(pool->LiveCount() > 0u);
    EXPECT_TRUE(cache->LiveCount() > 0u);

    // Session change purges BOTH pool (closing idle sockets) and cache.
    const int frees_before = h.frees.load();
    const u32 pooled_before = pool->LiveCount();
    pool->PurgeForSessionChange();
    cache->PurgeForSessionChange(3u);
    EXPECT_EQ(pool->LiveCount(), 0u);
    EXPECT_EQ(cache->LiveCount(), 0u);
    EXPECT_EQ(h.frees.load(), frees_before + static_cast<int>(pooled_before));
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 3. Privileged (pinned) origins: no response cache, and pooled TLS reuse
//    ONLY when recorded leaf SPKI matches the required pin.
// ---------------------------------------------------------------------------
void TestPrivilegedOriginRules()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    MockHarness h{};
    h.pool = pool.get();
    h.cache = cache.get();
    pool->Reset(MockClose, &h);
    cache->Reset();

    u8 pin_a[kHttpSpkiPinBytes] = {};
    u8 pin_b[kHttpSpkiPinBytes] = {};
    for (u32 i = 0; i < kHttpSpkiPinBytes; ++i)
    {
        pin_a[i] = static_cast<u8>(0xA0u + i);
        pin_b[i] = static_cast<u8>(0xB0u + i);
    }

    u8 buf[256] = {};
    HttpResult res{};
    bool from_cache = false;

    // Seed a pooled TLS connection with leaf SPKI = pin_a, queued with THREE
    // sequential HTTP/1.1 responses so a wrong reuse on request 3 (pin_b) would
    // succeed and return "priv-wrong-pin-trap" instead of hitting stale EOF!
    const std::string r1 = MakeResp("200 OK", "Cache-Control: max-age=600\r\n", "priv-1");
    const std::string r2 = MakeResp("200 OK", "Cache-Control: max-age=600\r\n", "priv-2");
    const std::string r3_trap = MakeResp("200 OK", "Cache-Control: max-age=600\r\n", "priv-wrong-pin-trap");
    h.provide_spki = true;
    std::memcpy(h.next_spki, pin_a, kHttpSpkiPinBytes);
    h.next_responses = {r1, r2, r3_trap};

    auto pspec = MakeGetSpec(true, "priv.example", 443, "/app", buf, sizeof(buf), 1u);
    pspec.bypass_cache = true;
    pspec.require_spki_pin = true;
    pspec.required_spki_pin_count = 1u;
    std::memcpy(pspec.required_spki_pins[0], pin_a, kHttpSpkiPinBytes);

    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), pspec, MockConnect, MockClose, &h, 1000u, &res, &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(cache->LiveCount(), 0u); // bypass_cache -> never stored!
    EXPECT_EQ(pool->LiveCount(), 1u);
    EXPECT_EQ(h.connects.load(), 1);
    EXPECT_EQ(pool->Stats().stale_eof_retries, 0u);
    EXPECT_TRUE(res.has_leaf_spki);
    EXPECT_EQ(std::memcmp(res.leaf_spki, pin_a, kHttpSpkiPinBytes), 0);

    // Second request with matching pin_a MUST bypass cache AND reuse pooled conn.
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), pspec, MockConnect, MockClose, &h, 1005u, &res, &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(cache->LiveCount(), 0u);
    EXPECT_EQ(h.connects.load(), 1); // reused!
    EXPECT_EQ(pool->Stats().pool_hits, 1u);
    EXPECT_EQ(pool->Stats().stale_eof_retries, 0u);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("priv-2"));
    EXPECT_TRUE(res.has_leaf_spki);
    EXPECT_EQ(std::memcmp(res.leaf_spki, pin_a, kHttpSpkiPinBytes), 0);

    // Third request requires pin_b while the pooled conn carries pin_a (and STILL
    // has r3_trap queued!): MUST NOT reuse pin_a's connection — pool_hits and
    // stale_eof_retries MUST stay unchanged and a fresh pin_b conn must open!
    std::memcpy(pspec.required_spki_pins[0], pin_b, kHttpSpkiPinBytes);
    std::memcpy(h.next_spki, pin_b, kHttpSpkiPinBytes);
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\n", "priv-pin-b");
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), pspec, MockConnect, MockClose, &h, 1010u, &res, &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(h.connects.load(), 2);                // fresh connection opened!
    EXPECT_EQ(pool->Stats().pool_hits, 1u);         // unchanged — pin_a conn NOT reused!
    EXPECT_EQ(pool->Stats().stale_eof_retries, 0u); // no stale EOF fallback!
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("priv-pin-b"));
    EXPECT_TRUE(res.has_leaf_spki);
    EXPECT_EQ(std::memcmp(res.leaf_spki, pin_b, kHttpSpkiPinBytes), 0);

    // Also verify a pooled connection with NO recorded leaf SPKI (also with a
    // second valid response queued so wrong reuse would succeed!) is never
    // reused for a pinned origin.
    pool->CloseAll();
    h.provide_spki = false;
    h.next_responses = {MakeResp("200 OK", "", "unpinned-1"), MakeResp("200 OK", "", "unpinned-trap")};
    auto unpinned = MakeGetSpec(true, "priv.example", 443, "/other", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpPooledRequest(pool.get(), unpinned, MockConnect, MockClose, &h, 1020u, &res));
    EXPECT_EQ(pool->LiveCount(), 1u);
    const int connects_before = h.connects.load();
    const u64 hits_before = pool->Stats().pool_hits;
    const u64 retries_before = pool->Stats().stale_eof_retries;
    h.provide_spki = true;
    std::memcpy(h.next_spki, pin_b, kHttpSpkiPinBytes);
    h.next_response = MakeResp("200 OK", "", "pinned-fresh");
    EXPECT_TRUE(
        HttpCachedPooledRequest(pool.get(), cache.get(), pspec, MockConnect, MockClose, &h, 1021u, &res, &from_cache));
    EXPECT_EQ(h.connects.load(), connects_before + 1);
    EXPECT_EQ(pool->Stats().pool_hits, hits_before);
    EXPECT_EQ(pool->Stats().stale_eof_retries, retries_before);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("pinned-fresh"));
    EXPECT_TRUE(res.has_leaf_spki);
    EXPECT_EQ(std::memcmp(res.leaf_spki, pin_b, kHttpSpkiPinBytes), 0);

    pool->CloseAll();
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.double_frees.load(), 0);
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 4. TlsState lifetime & BrowserHttpClose (real extracted kernel function)
//    + LRU eviction, TTL expiry, and stale-EOF retry leak freedom.
// ---------------------------------------------------------------------------
void TestTlsOwnershipAndCloseLifecycle()
{
    // 4a. Real BrowserHttpClose frees TlsState + releases TLS socket.
    duetos::mm::g_kfree_calls = 0;
    duetos::net::g_socket_releases = 0;
    duetos::net::tls::g_tls_closes = 0;

    auto* raw_tls = new u8[sizeof(duetos::apps::browser::TlsState)]();
    auto* tls = reinterpret_cast<duetos::apps::browser::TlsState*>(raw_tls);
    tls->sock = 42;
    HttpTransport tr{};
    tr.read = duetos::apps::browser::TlsTransportRead;
    tr.ctx = tls;
    tr.has_leaf_spki = true;
    duetos::apps::browser::BrowserHttpClose(&tr, nullptr);
    EXPECT_EQ(duetos::net::tls::g_tls_closes.load(), 1);
    EXPECT_EQ(duetos::net::g_socket_releases.load(), 1);
    EXPECT_EQ(duetos::net::g_last_released_sock, 42u);
    EXPECT_EQ(duetos::mm::g_kfree_calls.load(), 1);
    EXPECT_EQ(duetos::mm::g_last_kfreed, static_cast<void*>(tls));
    EXPECT_TRUE(tr.ctx == nullptr);
    EXPECT_FALSE(tr.has_leaf_spki);

    // Plain transport path releases socket without TlsSocketClose / KFree.
    HttpTransport plain{};
    plain.read = duetos::apps::browser::PlainTransportRead;
    plain.ctx = reinterpret_cast<void*>(static_cast<u64>(77u));
    duetos::apps::browser::BrowserHttpClose(&plain, nullptr);
    EXPECT_EQ(duetos::net::tls::g_tls_closes.load(), 1);
    EXPECT_EQ(duetos::mm::g_kfree_calls.load(), 1);
    EXPECT_EQ(duetos::net::g_socket_releases.load(), 2);
    EXPECT_EQ(duetos::net::g_last_released_sock, 77u);

    // 4b. Pool LRU eviction, TTL expiry, and stale-EOF retry free every conn.
    auto pool = std::make_unique<HttpConnectionPool>();
    MockHarness h{};
    h.pool = pool.get();
    pool->Reset(MockClose, &h);

    u8 buf[128] = {};
    HttpResult res{};
    h.next_response = MakeResp("200 OK", "Keep-Alive: timeout=10\r\n", "ok");
    for (u32 i = 0; i < kMaxPooledConns + 3u; ++i)
    {
        char host[32];
        std::snprintf(host, sizeof(host), "h%u.test", i);
        auto sp = MakeGetSpec(true, host, 443, "/", buf, sizeof(buf), 1u);
        EXPECT_TRUE(HttpPooledRequest(pool.get(), sp, MockConnect, MockClose, &h, 2000u + i, &res));
    }
    EXPECT_EQ(pool->LiveCount(), kMaxPooledConns);
    EXPECT_EQ(pool->Stats().evicted_lru, 3u);

    // Expire all pooled entries.
    const u32 expired = pool->PurgeExpired(2500u);
    EXPECT_EQ(expired, kMaxPooledConns);
    EXPECT_EQ(pool->LiveCount(), 0u);
    EXPECT_EQ(h.allocs.load(), h.frees.load());

    // Stale-EOF retry: put one connection in pool whose 2nd read returns EOF;
    // fresh retry succeeds and old stale connection is closed cleanly.
    h.next_response = MakeResp("200 OK", "", "first");
    auto stale_sp = MakeGetSpec(false, "stale.test", 80, "/a", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpPooledRequest(pool.get(), stale_sp, MockConnect, MockClose, &h, 3000u, &res));
    EXPECT_EQ(pool->LiveCount(), 1u);
    // Its response buffer is now exhausted (read_pos == size -> EOF on 2nd req).
    h.next_response = MakeResp("200 OK", "Connection: close\r\n", "retried-ok");
    EXPECT_TRUE(HttpPooledRequest(pool.get(), stale_sp, MockConnect, MockClose, &h, 3001u, &res));
    EXPECT_EQ(pool->Stats().stale_eof_retries, 1u);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("retried-ok"));

    pool->CloseAll();
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.double_frees.load(), 0);
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 5. Concurrent multi-thread pool + cache + session-purge stress test.
// ---------------------------------------------------------------------------
void TestConcurrentPoolAndCache()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    MockHarness h{};
    h.pool = pool.get();
    h.cache = cache.get();
    h.single_threaded_lock_check = false;
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=30\r\n", "concurrent-body");
    pool->Reset(MockClose, &h);
    cache->Reset();

    constexpr int kThreads = 4;
    constexpr int kIters = 40;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [&, t]()
            {
                u8 buf[128] = {};
                for (int i = 0; i < kIters; ++i)
                {
                    if (t == 0 && (i % 10 == 5))
                    {
                        pool->PurgeForSessionChange();
                        cache->PurgeForSessionChange(static_cast<u64>(i / 10 + 2));
                        continue;
                    }
                    char path[32];
                    std::snprintf(path, sizeof(path), "/r/%d", i % 6);
                    auto sp = MakeGetSpec(false, "mt.test", 80, path, buf, sizeof(buf), 1u);
                    HttpResult res{};
                    (void)HttpCachedPooledRequest(pool.get(), cache.get(), sp, MockConnect, MockClose, &h,
                                                  4000u + static_cast<u64>(i), &res);
                }
            });
    }
    for (auto& w : workers)
    {
        w.join();
    }

    pool->CloseAll();
    EXPECT_FALSE(pool->IsLocked());
    EXPECT_FALSE(cache->IsLocked());
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.double_frees.load(), 0);
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 6. W4-3b fixes: header completeness (no dropped/truncated headers on hit),
//    Cookie-carrying request cache bypass, pooled-connection generation tag,
//    small body_cap network fallback, and body_sink unlocked delivery.
// ---------------------------------------------------------------------------
void TestW43bHardeningRules()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    MockHarness h{};
    h.pool = pool.get();
    h.cache = cache.get();
    pool->Reset(MockClose, &h);
    cache->Reset();

    u8 buf[512] = {};
    HttpResult res{};
    bool from_cache = false;

    // 6a. BLOCKING 1: 12-header response with Content-Disposition: attachment
    //     and Content-Type: application/octet-stream in positions 11-12 must
    //     NOT lose those headers on a second fetch (either not cached or full).
    std::string hdrs12 = "Cache-Control: max-age=600\r\n"
                         "X-H1: v1\r\nX-H2: v2\r\nX-H3: v3\r\nX-H4: v4\r\n"
                         "X-H5: v5\r\nX-H6: v6\r\nX-H7: v7\r\nX-H8: v8\r\n"
                         "Content-Disposition: attachment; filename=\"dl.bin\"\r\n"
                         "Content-Type: application/octet-stream\r\n"
                         "Connection: close\r\n";
    h.next_response = MakeResp("200 OK", hdrs12.c_str(), "<script>evil()</script>");
    auto dl_spec = MakeGetSpec(false, "files.test", 80, "/dl", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), dl_spec, MockConnect, MockClose, &h, 5000u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_TRUE(res.FindHeader("Content-Disposition") != nullptr);
    EXPECT_TRUE(res.FindHeader("Content-Type") != nullptr);
    EXPECT_EQ(cache->LiveCount(), 0u); // refused because > kMaxCacheHeaders!

    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), dl_spec, MockConnect, MockClose, &h, 5005u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    const char* cd2 = res.FindHeader("Content-Disposition");
    const char* ct2 = res.FindHeader("Content-Type");
    EXPECT_TRUE(cd2 != nullptr && std::strcmp(cd2, "attachment; filename=\"dl.bin\"") == 0);
    EXPECT_TRUE(ct2 != nullptr && std::strcmp(ct2, "application/octet-stream") == 0);

    // 6b. BLOCKING 1: Long header value (400 chars > kMaxCacheHeaderValueLen)
    //     is never truncated on a second visit.
    const std::string long_val(400u, 'z');
    const std::string long_hdrs = "Cache-Control: max-age=600\r\nX-Long: " + long_val + "\r\nConnection: close\r\n";
    h.next_response = MakeResp("200 OK", long_hdrs.c_str(), "long-hdr-body");
    auto long_spec = MakeGetSpec(false, "files.test", 80, "/long", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), long_spec, MockConnect, MockClose, &h, 5010u, &res,
                                        &from_cache));
    EXPECT_EQ(cache->LiveCount(), 0u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), long_spec, MockConnect, MockClose, &h, 5015u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    const char* got_long = res.FindHeader("X-Long");
    EXPECT_TRUE(got_long != nullptr && std::string(got_long) == long_val);

    // 6b2. Oversized informational header (>1024 chars, e.g. real-world CSP)
    //      succeeds cleanly and is NOT stored in the cache (had_truncated_header).
    const std::string csp_val(2048u, 'p');
    const std::string csp_hdrs =
        "Cache-Control: max-age=600\r\nContent-Security-Policy: " + csp_val + "\r\nConnection: close\r\n";
    h.next_response = MakeResp("200 OK", csp_hdrs.c_str(), "csp-ok");
    auto csp_spec = MakeGetSpec(false, "files.test", 80, "/csp", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), csp_spec, MockConnect, MockClose, &h, 5018u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_TRUE(res.had_truncated_header);
    EXPECT_EQ(res.status_code, 200u);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("csp-ok"));
    EXPECT_EQ(cache->LiveCount(), 0u);

    // 6c. Cookie-carrying request (via cookie_header OR cookie_provider) must
    //     neither hit the cache nor store its response in the cache.
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "anon-home");
    auto ck_spec = MakeGetSpec(true, "site.test", 443, "/home", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), ck_spec, MockConnect, MockClose, &h, 5020u, &res,
                                        &from_cache));
    EXPECT_EQ(cache->LiveCount(), 1u);

    ck_spec.cookie_header = "session=secret";
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "authed-home");
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), ck_spec, MockConnect, MockClose, &h, 5021u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), res.body_len), std::string("authed-home"));

    // Via cookie_provider returning a non-empty cookie on a fresh URL: NOT stored.
    auto ck_prov = [](bool, const char*, const char*, char* out, u32 cap, void* ctx) -> u32
    {
        const char* val = static_cast<const char*>(ctx);
        if (val == nullptr || val[0] == '\0')
            return 0u;
        const u32 n = static_cast<u32>(std::strlen(val));
        if (n + 1u > cap)
            return 0u;
        std::memcpy(out, val, n + 1u);
        return n;
    };
    auto ckp_spec = MakeGetSpec(true, "site.test", 443, "/dashboard", buf, sizeof(buf), 1u);
    ckp_spec.cookie_provider = ck_prov;
    ckp_spec.cookie_ctx = const_cast<char*>("sid=42");
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "user-dash");
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), ckp_spec, MockConnect, MockClose, &h, 5022u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_TRUE(res.request_had_cookie);
    EXPECT_EQ(cache->LiveCount(), 1u); // /dashboard NOT stored!

    // 6d. Pooled connection tagged with session_generation: old-session fetch
    //     releasing AFTER PurgeForSessionChange(2) is closed, never pooled for gen 2!
    pool->Reset(MockClose, &h);
    pool->PurgeForSessionChange(2u);
    HttpTransport old_tr{};
    h.next_response = MakeResp("200 OK", "", "old-gen-resp");
    EXPECT_TRUE(MockConnect(true, "gen.test", 443, &old_tr, &h));
    HttpResult old_res{};
    old_res.status_code = 200u;
    old_res.body_framing_complete = true;
    const int frees_before_old_rel = h.frees.load();
    EXPECT_FALSE(pool->Release(true, "gen.test", 443, old_tr, old_res, 1u, 5030u, /*session_generation=*/1u));
    EXPECT_EQ(pool->LiveCount(), 0u);
    EXPECT_EQ(h.frees.load(), frees_before_old_rel + 1);

    // 6e. Fresh cache hit larger than caller's body_cap (no sink) falls back to
    //     network instead of returning BodyOverflow.
    cache->Reset();
    const std::string body200(200u, 'B');
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", body200.c_str());
    auto big_spec = MakeGetSpec(false, "cap.test", 80, "/big", buf, sizeof(buf), 1u);
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), big_spec, MockConnect, MockClose, &h, 5040u, &res,
                                        &from_cache));
    EXPECT_EQ(cache->LiveCount(), 1u);

    u8 small_buf[32] = {};
    auto small_spec = MakeGetSpec(false, "cap.test", 80, "/big", small_buf, sizeof(small_buf), 1u);
    // Network returns a 16-byte response on fallback (proving it fell back to wire, not BodyOverflow!).
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "small-fallback16");
    const int connects_before_fb = h.connects.load();
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), small_spec, MockConnect, MockClose, &h, 5041u, &res,
                                        &from_cache));
    EXPECT_FALSE(from_cache);
    EXPECT_EQ(h.connects.load(), connects_before_fb + 1);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(small_buf), res.body_len), std::string("small-fallback16"));

    // 6f. body_sink callback runs strictly OUTSIDE the cache lock and receives
    //     all remaining bytes of a cached body.
    cache->Reset();
    h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", body200.c_str());
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), big_spec, MockConnect, MockClose, &h, 5050u, &res,
                                        &from_cache));
    struct SinkCtx
    {
        HttpResponseCache* cache;
        bool saw_locked;
        std::string extra;
    } sctx{cache.get(), false, {}};
    auto sink_fn = [](const u8* data, u32 len, void* ctx) -> bool
    {
        auto* sc = static_cast<SinkCtx*>(ctx);
        if (sc->cache->IsLocked())
            sc->saw_locked = true;
        sc->extra.append(reinterpret_cast<const char*>(data), len);
        return true;
    };
    small_spec.body_sink = sink_fn;
    small_spec.sink_ctx = &sctx;
    EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), small_spec, MockConnect, MockClose, &h, 5051u, &res,
                                        &from_cache));
    EXPECT_TRUE(from_cache);
    EXPECT_FALSE(sctx.saw_locked);
    EXPECT_EQ(res.body_len, 32u);
    EXPECT_EQ(sctx.extra.size(), 168u);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(small_buf), 32u) + sctx.extra, body200);

    pool->CloseAll();
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.double_frees.load(), 0);
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 7. W4-3c follow-ups: Acquire-side generation compare without purge, memory
//    scrubbing outside the cache lock on Purge/Reset/Invalidate/no-store,
//    304 drop on request_had_cookie, refusal to cache responses with trailers,
//    and lightweight cookie_has_any query avoiding duplicate cookie_provider.
// ---------------------------------------------------------------------------
static bool BytesAllZero(const void* ptr, usize len)
{
    const u8* p = static_cast<const u8*>(ptr);
    for (usize i = 0u; i < len; ++i)
    {
        if (p[i] != 0u)
            return false;
    }
    return true;
}

void TestW43cFollowUpRules()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    MockHarness h{};
    pool->Reset(MockClose, &h);
    cache->Reset();
    h.pool = pool.get();
    h.cache = cache.get();

    // 7a. Acquire-side generation compare WITHOUT PurgeForSessionChange:
    //     gen 1 pools an idle keep-alive connection; gen 2 must NOT acquire it
    //     even if PurgeForSessionChange has not run yet.
    {
        HttpTransport tr1{};
        h.next_response = MakeResp("200 OK", "Connection: keep-alive\r\n", "gen1-keepalive");
        EXPECT_TRUE(MockConnect(true, "nogenpurge.test", 443, &tr1, &h));
        HttpResult rel_res{};
        rel_res.status_code = 200u;
        rel_res.body_framing_complete = true;
        EXPECT_TRUE(pool->Release(true, "nogenpurge.test", 443, tr1, rel_res, 1u, 6000u, /*session_generation=*/1u));
        EXPECT_EQ(pool->LiveCount(), 1u);

        // No PurgeForSessionChange! Gen 2 Acquire must miss the gen-1 slot.
        HttpTransport got{};
        u32 prior_uses = 99u;
        EXPECT_FALSE(pool->Acquire(true, "nogenpurge.test", 443, 6005u, &got, &prior_uses, false, nullptr, 0u,
                                   /*session_generation=*/2u));
        EXPECT_EQ(pool->LiveCount(), 1u); // gen-1 slot still idle, untouched by gen 2

        // Gen 1 itself CAN still acquire its own slot.
        EXPECT_TRUE(pool->Acquire(true, "nogenpurge.test", 443, 6006u, &got, &prior_uses, false, nullptr, 0u,
                                  /*session_generation=*/1u));
        EXPECT_EQ(prior_uses, 1u);
        MockClose(&got, &h);
        EXPECT_EQ(pool->LiveCount(), 0u);
    }

    // 7b. PurgeForSessionChange, Reset, Invalidate, and no-store eviction must
    //     wipe body, headers, ETag, and URL bytes in kernel memory (outside lock).
    auto store_secret = [&](const char* url, u64 gen) -> u32
    {
        HttpResult r{};
        r.status_code = 200u;
        std::strcpy(r.reason, "OK");
        std::strcpy(r.headers[0].name, "Cache-Control");
        std::strcpy(r.headers[0].value, "max-age=600");
        std::strcpy(r.headers[1].name, "ETag");
        std::strcpy(r.headers[1].value, "\"secret-etag-v1\"");
        std::strcpy(r.headers[2].name, "X-Secret");
        std::strcpy(r.headers[2].value, "sensitive-header-token");
        r.header_count = 3u;
        const char* body = "SECRET-SESSION-PAYLOAD-BYTES";
        EXPECT_TRUE(cache->Store(HttpMethod::Get, url, r, reinterpret_cast<const u8*>(body),
                                 static_cast<u32>(std::strlen(body)), 6100u, gen));
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            if (cache->entries[i].in_use && std::strcmp(cache->entries[i].url, url) == 0)
                return i;
        }
        return kMaxCacheEntries;
    };

    // PurgeForSessionChange scrubs all fields.
    u32 slot = store_secret("https://scrub.test/purge", 1u);
    EXPECT_TRUE(slot < kMaxCacheEntries);
    cache->PurgeForSessionChange(2u);
    EXPECT_FALSE(cache->entries[slot].in_use);
    EXPECT_FALSE(cache->entries[slot].scrubbing);
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].etag, sizeof(cache->entries[slot].etag)));
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].url, sizeof(cache->entries[slot].url)));
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].headers, sizeof(cache->entries[slot].headers)));

    // Invalidate scrubs all fields.
    slot = store_secret("https://scrub.test/inval", 2u);
    EXPECT_TRUE(slot < kMaxCacheEntries);
    EXPECT_TRUE(cache->Invalidate("https://scrub.test/inval", 2u));
    EXPECT_FALSE(cache->entries[slot].in_use);
    EXPECT_FALSE(cache->entries[slot].scrubbing);
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].etag, sizeof(cache->entries[slot].etag)));
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].headers, sizeof(cache->entries[slot].headers)));

    // Reset scrubs all fields.
    slot = store_secret("https://scrub.test/reset", 2u);
    EXPECT_TRUE(slot < kMaxCacheEntries);
    cache->Reset();
    EXPECT_FALSE(cache->entries[slot].in_use);
    EXPECT_FALSE(cache->entries[slot].scrubbing);
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));
    EXPECT_TRUE(BytesAllZero(cache->entries[slot].etag, sizeof(cache->entries[slot].etag)));

    // no-store Store eviction scrubs all fields.
    slot = store_secret("https://scrub.test/nostore", 1u);
    EXPECT_TRUE(slot < kMaxCacheEntries);
    {
        HttpResult ns{};
        ns.status_code = 200u;
        std::strcpy(ns.headers[0].name, "Cache-Control");
        std::strcpy(ns.headers[0].value, "no-store");
        ns.header_count = 1u;
        EXPECT_FALSE(cache->Store(HttpMethod::Get, "https://scrub.test/nostore", ns, nullptr, 0u, 6105u, 1u));
        EXPECT_FALSE(cache->entries[slot].in_use);
        EXPECT_FALSE(cache->entries[slot].scrubbing);
        EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));
        EXPECT_TRUE(BytesAllZero(cache->entries[slot].etag, sizeof(cache->entries[slot].etag)));
    }

    // 7c. RefreshOn304 & RefreshOn304AndMaterialize drop and scrub the entry
    //     when res_304.request_had_cookie is true.
    {
        slot = store_secret("https://cookie304.test/item", 1u);
        EXPECT_TRUE(slot < kMaxCacheEntries);
        HttpResult res304{};
        res304.status_code = 304u;
        res304.request_had_cookie = true;
        const HttpCacheEntry* entry_out = nullptr;
        EXPECT_FALSE(cache->RefreshOn304("https://cookie304.test/item", res304, 6200u, &entry_out, 1u));
        EXPECT_EQ(cache->LiveCount(), 0u);
        EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));

        // Same for RefreshOn304AndMaterialize.
        slot = store_secret("https://cookie304.test/item2", 1u);
        EXPECT_TRUE(slot < kMaxCacheEntries);
        u8 out_buf[128] = {};
        auto mat_spec = MakeGetSpec(true, "cookie304.test", 443, "/item2", out_buf, sizeof(out_buf), 1u);
        HttpResult mat_out{};
        EXPECT_FALSE(
            cache->RefreshOn304AndMaterialize("https://cookie304.test/item2", res304, 6205u, 1u, mat_spec, &mat_out));
        EXPECT_EQ(cache->LiveCount(), 0u);
        EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));
    }

    // 7d. Store / IsCacheableResponse refuse responses that carried trailers.
    {
        HttpResult tr_res{};
        tr_res.status_code = 200u;
        std::strcpy(tr_res.reason, "OK");
        std::strcpy(tr_res.headers[0].name, "Cache-Control");
        std::strcpy(tr_res.headers[0].value, "max-age=600");
        tr_res.header_count = 1u;
        std::strcpy(tr_res.trailers[0].name, "X-Checksum");
        std::strcpy(tr_res.trailers[0].value, "abc123");
        tr_res.trailer_count = 1u;
        const u8 body[] = "chunked-with-trailer";
        EXPECT_FALSE(cache->IsCacheableResponse(HttpMethod::Get, tr_res, sizeof(body) - 1u));
        EXPECT_FALSE(
            cache->Store(HttpMethod::Get, "https://trailer.test/doc", tr_res, body, sizeof(body) - 1u, 6300u, 1u));
        EXPECT_EQ(cache->LiveCount(), 0u);
    }

    // 7e. cookie_has_any avoids calling cookie_provider on a fresh cache hit,
    //     and skips the cache when returning true.
    {
        cache->Reset();
        u8 buf[256] = {};
        HttpResult res{};
        bool from_cache = false;
        h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "fast-cached");
        auto spec = MakeGetSpec(true, "hasany.test", 443, "/doc", buf, sizeof(buf), 1u);
        EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 6400u, &res,
                                            &from_cache));
        EXPECT_EQ(cache->LiveCount(), 1u);

        struct CookieProbeState
        {
            bool has_cookie;
            int has_calls;
            int prov_calls;
        } cps{false, 0, 0};
        auto has_fn = [](bool, const char*, const char*, void* ctx) -> bool
        {
            auto* st = static_cast<CookieProbeState*>(ctx);
            ++st->has_calls;
            return st->has_cookie;
        };
        auto prov_fn = [](bool, const char*, const char*, char* out, u32 cap, void* ctx) -> u32
        {
            auto* st = static_cast<CookieProbeState*>(ctx);
            ++st->prov_calls;
            if (!st->has_cookie || cap < 8u)
                return 0u;
            std::strcpy(out, "k=v");
            return 3u;
        };

        // No cookie -> cache hit, cookie_provider NOT invoked at all.
        spec.cookie_has_any = has_fn;
        spec.cookie_provider = prov_fn;
        spec.cookie_ctx = &cps;
        EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 6405u, &res,
                                            &from_cache));
        EXPECT_TRUE(from_cache);
        EXPECT_EQ(cps.has_calls, 1);
        EXPECT_EQ(cps.prov_calls, 0);

        // Cookie present -> cache bypassed, goes to network and invokes cookie_provider once (not twice!).
        cps.has_cookie = true;
        h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "authed-doc");
        EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 6410u, &res,
                                            &from_cache));
        EXPECT_FALSE(from_cache);
        EXPECT_EQ(cps.has_calls, 2);
        EXPECT_EQ(cps.prov_calls, 1); // called once by HttpRequest, NOT twice!
    }

    pool->CloseAll();
    EXPECT_EQ(h.allocs.load(), h.frees.load());
    EXPECT_EQ(h.double_frees.load(), 0);
    EXPECT_EQ(h.lock_violations.load(), 0);
}

// ---------------------------------------------------------------------------
// 8. W4-3d follow-up tests:
//    - Store-side skip of `scrubbing` slots under concurrent purge/invalidate
//      (no thread_local std::string; catches concurrent SecureZeroLocal
//      corruption when the skip is removed).
//    - res.request_had_cookie guard in BOTH IsCacheableResponse and Store when
//      cookie_has_any returns false but cookie_provider still emits a cookie.
// ---------------------------------------------------------------------------
void TestW43dScrubbingRaceAndCookieBypass()
{
    auto pool = std::make_unique<HttpConnectionPool>();
    auto cache = std::make_unique<HttpResponseCache>();
    pool->Reset();
    cache->Reset();

    // 8a. Direct check + multi-threaded Store vs Purge/Invalidate stress on
    //     full-size bodies so SecureZeroLocal runs outside cache->lock while
    //     Store writers race for slots.
    {
        HttpResult ok_res{};
        ok_res.status_code = 200u;
        std::strcpy(ok_res.reason, "OK");
        std::strcpy(ok_res.headers[0].name, "Cache-Control");
        std::strcpy(ok_res.headers[0].value, "max-age=600");
        ok_res.header_count = 1u;

        // Deterministic check: if every slot is currently marked scrubbing,
        // Store must skip all of them and refuse to overwrite a scrubbing slot.
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            cache->entries[i].in_use = false;
            cache->entries[i].scrubbing = true;
        }
        const u8 small_body[] = "must-not-land-in-scrubbing-slot";
        EXPECT_FALSE(cache->Store(HttpMethod::Get, "https://scrub-all.test/a", ok_res, small_body,
                                  sizeof(small_body) - 1u, 7000u, 1u));
        // Unpin only the last slot; Store must pick exclusively that slot.
        cache->entries[kMaxCacheEntries - 1u].scrubbing = false;
        EXPECT_TRUE(cache->Store(HttpMethod::Get, "https://scrub-one.test/a", ok_res, small_body,
                                 sizeof(small_body) - 1u, 7001u, 1u));
        EXPECT_TRUE(cache->entries[kMaxCacheEntries - 1u].in_use);
        for (u32 i = 0u; i + 1u < kMaxCacheEntries; ++i)
        {
            EXPECT_FALSE(cache->entries[i].in_use);
            cache->entries[i].scrubbing = false;
        }
        cache->Reset();

        // Threaded race: 4 writer threads store/verify large patterned bodies
        // while 2 scrubber threads hammer Invalidate and PurgeForSessionChange.
        // Without `if (entries[i].scrubbing) continue;` in Store, a writer
        // claims a slot still being zeroed by SecureZeroLocal outside the lock,
        // corrupting body bytes observed on LookupAndMaterialize.
        constexpr u32 kBodySize = kMaxCacheBodyBytes;
        std::atomic<u32> corruptions{0};
        std::atomic<u64> gen{1};

        constexpr u32 kWriters = 4u;
        constexpr u32 kScrubbers = 2u;
        std::vector<std::thread> threads;
        threads.reserve(kWriters + kScrubbers);

        for (u32 w = 0u; w < kWriters; ++w)
        {
            threads.emplace_back(
                [w, &cache, &corruptions, &gen, ok_res]()
                {
                    auto write_buf = std::make_unique<u8[]>(kBodySize);
                    auto read_buf = std::make_unique<u8[]>(kBodySize);
                    const u8 tag = static_cast<u8>(0x41u + w);
                    std::memset(write_buf.get(), tag, kBodySize);
                    char url[64];
                    std::snprintf(url, sizeof(url), "https://race.test/w%u", w);

                    for (u32 iter = 0u; iter < 150u; ++iter)
                    {
                        const u64 g = gen.load(std::memory_order_acquire);
                        (void)cache->Store(HttpMethod::Get, url, ok_res, write_buf.get(), kBodySize, 7100u + iter, g);

                        HttpRequestSpec qspec{};
                        qspec.method = HttpMethod::Get;
                        qspec.body_buf = read_buf.get();
                        qspec.body_cap = kBodySize;
                        HttpResult qout{};
                        bool mat = false;
                        const auto st = cache->LookupAndMaterialize(HttpMethod::Get, url, 7100u + iter, g, qspec, &qout,
                                                                    nullptr, 0u, &mat);
                        if (st == HttpCacheLookupStatus::FreshHit && mat)
                        {
                            if (qout.body_len != kBodySize)
                            {
                                corruptions.fetch_add(1u, std::memory_order_relaxed);
                            }
                            else
                            {
                                for (u32 b = 0u; b < kBodySize; ++b)
                                {
                                    if (read_buf[b] != tag)
                                    {
                                        corruptions.fetch_add(1u, std::memory_order_relaxed);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
        }

        for (u32 s = 0u; s < kScrubbers; ++s)
        {
            threads.emplace_back(
                [s, &cache, &gen]()
                {
                    char url[64];
                    for (u32 iter = 0u; iter < 150u; ++iter)
                    {
                        if (s == 0u)
                        {
                            std::snprintf(url, sizeof(url), "https://race.test/w%u", iter % kWriters);
                            cache->Invalidate(url);
                        }
                        else
                        {
                            const u64 next_g = gen.fetch_add(1u, std::memory_order_acq_rel) + 1u;
                            cache->PurgeForSessionChange(next_g);
                        }
                    }
                });
        }

        for (auto& th : threads)
            th.join();
        EXPECT_EQ(corruptions.load(), 0u);
        cache->Reset();
    }

    // 8b. res.request_had_cookie must block caching in BOTH IsCacheableResponse
    //     and Store even if cookie_has_any reported false before the request
    //     and cookie_provider then sent a cookie on the wire.
    {
        MockHarness h;
        pool->Reset();
        cache->Reset();

        // Direct IsCacheableResponse check (kills removing res.request_had_cookie at ~1545).
        HttpResult direct_res{};
        direct_res.status_code = 200u;
        std::strcpy(direct_res.reason, "OK");
        std::strcpy(direct_res.headers[0].name, "Cache-Control");
        std::strcpy(direct_res.headers[0].value, "max-age=600");
        direct_res.header_count = 1u;
        direct_res.request_had_cookie = true;
        const u8 direct_body[] = "cookie-protected";
        EXPECT_FALSE(cache->IsCacheableResponse(HttpMethod::Get, direct_res, sizeof(direct_body) - 1u));

        // End-to-end: cookie_has_any returns false, cookie_provider sends a cookie.
        auto false_has_any = [](bool, const char*, const char*, void*) -> bool { return false; };
        auto late_cookie_prov = [](bool, const char*, const char*, char* out, u32 cap, void*) -> u32
        {
            if (cap < 10u)
                return 0u;
            std::strcpy(out, "sid=late");
            return 8u;
        };

        // Case 1: empty cache -> response with request_had_cookie must NOT be stored.
        u8 buf[256] = {};
        HttpResult res{};
        bool from_cache = true;
        h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "secret-user-doc");
        auto spec = MakeGetSpec(true, "toctou.test", 443, "/profile", buf, sizeof(buf), 1u);
        spec.cookie_has_any = false_has_any;
        spec.cookie_provider = late_cookie_prov;
        EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 7500u, &res,
                                            &from_cache));
        EXPECT_FALSE(from_cache);
        EXPECT_TRUE(res.request_had_cookie);
        EXPECT_EQ(cache->LiveCount(), 0u);

        // Case 2: pre-existing stale/revalidated entry -> Store must evict & scrub
        // it when a subsequent 200 carried a cookie (kills removing
        // res.request_had_cookie in Store's eviction branch at ~1721).
        HttpResult seed_res{};
        seed_res.status_code = 200u;
        std::strcpy(seed_res.reason, "OK");
        std::strcpy(seed_res.headers[0].name, "Cache-Control");
        std::strcpy(seed_res.headers[0].value, "no-cache");
        seed_res.header_count = 1u;
        const u8 old_body[] = "PRIOR-CACHED-SECRET";
        EXPECT_TRUE(cache->Store(HttpMethod::Get, "https://toctou.test/profile", seed_res, old_body,
                                 sizeof(old_body) - 1u, 7510u, 1u));
        u32 slot = kMaxCacheEntries;
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            if (cache->entries[i].in_use)
            {
                slot = i;
                break;
            }
        }
        EXPECT_TRUE(slot < kMaxCacheEntries);
        EXPECT_EQ(cache->LiveCount(), 1u);

        h.next_response = MakeResp("200 OK", "Cache-Control: max-age=600\r\nConnection: close\r\n", "authed-v2");
        res = HttpResult{};
        EXPECT_TRUE(HttpCachedPooledRequest(pool.get(), cache.get(), spec, MockConnect, MockClose, &h, 7520u, &res,
                                            &from_cache));
        EXPECT_FALSE(from_cache);
        EXPECT_TRUE(res.request_had_cookie);
        EXPECT_EQ(cache->LiveCount(), 0u);
        EXPECT_TRUE(BytesAllZero(cache->entries[slot].body, sizeof(cache->entries[slot].body)));

        pool->CloseAll();
        EXPECT_EQ(h.allocs.load(), h.frees.load());
        EXPECT_EQ(h.double_frees.load(), 0);
        EXPECT_EQ(h.lock_violations.load(), 0);
    }
}

// ---------------------------------------------------------------------------
// 9. Existing HttpPoolSelfTest() still passes cleanly.
// ---------------------------------------------------------------------------
void TestExistingSelfTestStillPasses()
{
    HttpPoolSelfTest();
}

} // namespace

int main()
{
    TestCacheabilityRules();
    TestCacheKeyAndSessionPurge();
    TestPrivilegedOriginRules();
    TestTlsOwnershipAndCloseLifecycle();
    TestConcurrentPoolAndCache();
    TestW43bHardeningRules();
    TestW43cFollowUpRules();
    TestW43dScrubbingRaceAndCookieBypass();
    TestExistingSelfTestStillPasses();
    return ::duetos_host_test::finish_main("http_pool_browser_w4");
}
