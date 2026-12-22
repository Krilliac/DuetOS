// tests/host/test_net_http_cookies_w3u_d5.cpp
//
// Deep-pass lane w3u-d5 (triage-D H5: HTTP / cookies / browser fetch), run on
// the real kernel/net/http.cpp, http_pool.cpp and cookies.cpp:
//   BS41  ParseUrl: '?' / '#' end the authority; the fragment is dropped.
//   BS31  Host: carries the non-default port.
//   BS30  interim 1xx (103 Early Hints, 100) are skipped, not returned.
//   BS32  per-hop Cookie provider: a redirect hop carries the cookie the
//         previous hop set, keyed to the hop's own path.
//   BS42  cookie Path=/app/ matches /app/page; the query is not path.
//   BS43  a malformed Max-Age is ignored instead of deleting the cookie.
//   BS36  CookieJarSave goes through the staged replace (a failed create no
//         longer loses COOKIES.TXT); a COOKIES.TMP left by a
//         CommittedStagingRetained / RecoveryStaged save never refuses a later
//         save; CookieJarLoad promotes COOKIES.TMP or drops a stale one; an
//         empty-jar save (the E-S7 logout scrub) removes both names.
//   E-S7  the browser's per-hop Cookie provider sends nothing once the auth
//         session changed during the redirect chain.
//         A redirect hop never carries the caller's If-None-Match.
//   BS33  the pool never replays a POST on a stale pooled connection.
//   BS34  a response with Vary is not cached.
//   BS44  the cache counts the Age the response arrived with.
//   BS35  a redirected response is not cached under the original URL.
//   BS45  a 304 that cannot refresh the entry is not handed back bare.

#include "debug/probes.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "net/cookies.h"
#include "net/http.h"
#include "net/http_pool.h"

#include <atomic>
#include <cstring>
#include <memory>
#include <string>

namespace
{
std::atomic<duetos::u32> g_selftest_probe_fails{0};

// Mock FAT32 root holding COOKIES.TXT / COOKIES.TMP. Each knob fails one
// primitive, so the replace below (a transcription of the branches of
// fat32_create.cpp Fat32ReplaceAtPathPreservingOld) reaches every status.
struct MockFile
{
    bool exists = false;
    std::string bytes;
};
MockFile g_final;
MockFile g_staging;
bool g_create_fails = false;         // every create
bool g_final_create_fails = false;   // creates of COOKIES.TXT
bool g_final_delete_fails = false;   // deletes of COOKIES.TXT
bool g_staging_delete_fails = false; // deletes of COOKIES.TMP
duetos::u32 g_direct_final_deletes = 0;
bool g_vol_mounted = true;
duetos::fs::fat32::Volume g_vol = {};

void ResetMockDisk()
{
    g_final = MockFile{};
    g_staging = MockFile{};
    g_create_fails = false;
    g_final_create_fails = false;
    g_final_delete_fails = false;
    g_staging_delete_fails = false;
    g_direct_final_deletes = 0;
    g_vol_mounted = true;
}

MockFile* FileFor(const char* path)
{
    if (path != nullptr && std::strcmp(path, "COOKIES.TXT") == 0)
        return &g_final;
    if (path != nullptr && std::strcmp(path, "COOKIES.TMP") == 0)
        return &g_staging;
    return nullptr;
}
} // namespace

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64)
{
    if (id == ProbeId::kBootSelftestFail)
        g_selftest_probe_fails.fetch_add(1u, std::memory_order_relaxed);
}
} // namespace duetos::debug

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return (index == 0 && g_vol_mounted) ? &g_vol : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    MockFile* f = FileFor(path);
    if (f == nullptr || !f->exists)
        return false;
    if (out != nullptr)
    {
        *out = {};
        out->size_bytes = static_cast<u32>(f->bytes.size());
        out->first_cluster = (f == &g_final) ? 2u : 3u; // identifies the file for Fat32ReadFile
    }
    return true;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    if (e == nullptr || out == nullptr)
        return -1;
    const MockFile* f = (e->first_cluster == 2u) ? &g_final : &g_staging;
    if (!f->exists)
        return -1;
    const u64 n = f->bytes.size() < max ? f->bytes.size() : max;
    std::memcpy(out, f->bytes.data(), static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    MockFile* f = FileFor(path);
    if (f == nullptr || !f->exists)
        return false;
    if ((f == &g_final && g_final_delete_fails) || (f == &g_staging && g_staging_delete_fails))
        return false;
    if (f == &g_final)
        ++g_direct_final_deletes;
    *f = MockFile{};
    return true;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    MockFile* f = FileFor(path);
    if (f == nullptr || g_create_fails || (f == &g_final && g_final_create_fails))
        return -1;
    f->exists = true;
    f->bytes.assign(static_cast<const char*>(buf), static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
// The branches of the real Fat32ReplaceAtPathPreservingOld, on the mock
// primitives: a staging file that does not match the new bytes is never
// overwritten (OldPreserved with a final, Invalid without), and a failure
// after the staging copy is verified is RecoveryStaged.
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    MockFile* fin = FileFor(final_path);
    MockFile* stg = FileFor(staging_path);
    if (fin == nullptr || stg == nullptr || fin == stg)
        return Fat32ReplaceStatus::Invalid;
    const std::string want(static_cast<const char*>(buf), static_cast<std::size_t>(len));
    if (stg->exists)
    {
        if (stg->bytes != want)
            return fin->exists ? Fat32ReplaceStatus::OldPreserved : Fat32ReplaceStatus::Invalid;
    }
    else if (Fat32CreateAtPath(v, staging_path, buf, len) != static_cast<i64>(len))
    {
        return Fat32ReplaceStatus::OldPreserved;
    }
    if (fin->exists && !Fat32DeleteAtPath(v, final_path))
        return Fat32ReplaceStatus::RecoveryStaged;
    if (Fat32CreateAtPath(v, final_path, buf, len) != static_cast<i64>(len))
        return Fat32ReplaceStatus::RecoveryStaged;
    if (!Fat32DeleteAtPath(v, staging_path))
        return Fat32ReplaceStatus::CommittedStagingRetained;
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::http;

constexpr i64 kNow = 1776000000ll;

// Bounded copy (MSVC /W4 /WX rejects the deprecated CRT string copies).
template <std::size_t N> void Put(char (&dst)[N], const char* src)
{
    const std::size_t n = std::strlen(src);
    const std::size_t take = n < N - 1 ? n : N - 1;
    std::memcpy(dst, src, take);
    dst[take] = '\0';
}

// One canned connection: serves `resp`, records every request byte.
struct Conn
{
    std::string resp;
    std::size_t pos = 0;
    std::string sent;
};

i64 ConnRead(void* ctx, u8* buf, u32 len)
{
    Conn* c = static_cast<Conn*>(ctx);
    const std::size_t left = c->resp.size() - c->pos;
    const std::size_t n = left < len ? left : len;
    std::memcpy(buf, c->resp.data() + c->pos, n);
    c->pos += n;
    return static_cast<i64>(n);
}

i64 ConnWrite(void* ctx, const u8* buf, u32 len)
{
    static_cast<Conn*>(ctx)->sent.append(reinterpret_cast<const char*>(buf), len);
    return len;
}

HttpTransport TransportOf(Conn* c)
{
    return HttpTransport{ConnRead, ConnWrite, c};
}

// on_connect hook: hands out conns[next++].
struct Dialer
{
    Conn conns[4];
    u32 next = 0;
    u32 connects = 0;
};

bool Dial(bool, const char*, u16, HttpTransport* out, void* ctx)
{
    Dialer* d = static_cast<Dialer*>(ctx);
    if (d->next >= 4)
        return false;
    ++d->connects;
    *out = TransportOf(&d->conns[d->next++]);
    return true;
}

void CloseNoop(HttpTransport*, void*) {}

bool Contains(const std::string& hay, const char* needle)
{
    return hay.find(needle) != std::string::npos;
}

std::string SendOnce(const char* url, const char* resp, HttpResult* res)
{
    Conn c;
    c.resp = resp;
    HttpTransport t = TransportOf(&c);
    HttpRequestSpec spec{};
    Put(spec.url, url);
    (void)HttpRequest(spec, &t, res);
    return c.sent;
}

void TestUrlSplit()
{
    bool https = false;
    char host[kMaxHostLen];
    char path[kMaxPathLen];
    u16 port = 0;
    EXPECT_TRUE(ParseUrl("http://h.test?x=1", &https, host, sizeof(host), &port, path, sizeof(path)));
    EXPECT_TRUE(std::strcmp(host, "h.test") == 0);
    EXPECT_TRUE(std::strcmp(path, "/?x=1") == 0);
    EXPECT_TRUE(ParseUrl("https://h.test/p/q?a=b#frag", &https, host, sizeof(host), &port, path, sizeof(path)));
    EXPECT_TRUE(https && port == 443 && std::strcmp(path, "/p/q?a=b") == 0);
    EXPECT_TRUE(ParseUrl("http://h.test#top", &https, host, sizeof(host), &port, path, sizeof(path)));
    EXPECT_TRUE(std::strcmp(host, "h.test") == 0 && std::strcmp(path, "/") == 0);
    EXPECT_TRUE(ParseUrl("http://[::1]:8080?x", &https, host, sizeof(host), &port, path, sizeof(path)));
    EXPECT_TRUE(std::strcmp(host, "[::1]") == 0 && port == 8080 && std::strcmp(path, "/?x") == 0);
    EXPECT_TRUE(ParseUrl("h.test:81/a#b", &https, host, sizeof(host), &port, path, sizeof(path)));
    EXPECT_TRUE(port == 81 && std::strcmp(path, "/a") == 0);
    EXPECT_FALSE(ParseUrl("http://h.test:81x/", &https, host, sizeof(host), &port, path, sizeof(path)));

    // Relative references against a base target that carries a query.
    char out[kMaxUrlLen];
    EXPECT_TRUE(ResolveLocation(false, "h.test", 80, "/a/b?x=/y/z", "c", out, sizeof(out)));
    EXPECT_TRUE(std::strcmp(out, "http://h.test/a/c") == 0);
    EXPECT_TRUE(ResolveLocation(false, "h.test", 80, "/a/b?x=1", "?q=2", out, sizeof(out)));
    EXPECT_TRUE(std::strcmp(out, "http://h.test/a/b?q=2") == 0);
}

void TestHostHeaderPort()
{
    auto res = std::make_unique<HttpResult>();
    const char* ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    EXPECT_TRUE(Contains(SendOnce("http://h.test:8080/", ok, res.get()), "\r\nHost: h.test:8080\r\n"));
    EXPECT_TRUE(Contains(SendOnce("http://h.test/", ok, res.get()), "\r\nHost: h.test\r\n"));
    EXPECT_TRUE(Contains(SendOnce("https://h.test:443/", ok, res.get()), "\r\nHost: h.test\r\n"));
    EXPECT_TRUE(Contains(SendOnce("https://h.test:8443/", ok, res.get()), "\r\nHost: h.test:8443\r\n"));
    EXPECT_TRUE(Contains(SendOnce("http://[::1]:8080/", ok, res.get()), "\r\nHost: [::1]:8080\r\n"));
    // The query rides the request line; the fragment never leaves.
    EXPECT_TRUE(Contains(SendOnce("http://h.test/p?a=1#f", ok, res.get()), "GET /p?a=1 HTTP/1.1\r\n"));
}

u32 g_set_cookie_calls = 0;
void CountSetCookie(const char*, void*)
{
    ++g_set_cookie_calls;
}

void TestInterimResponses()
{
    auto res = std::make_unique<HttpResult>();
    Conn c;
    c.resp = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nSet-Cookie: early=1\r\n\r\n"
             "HTTP/1.1 100 Continue\r\n\r\n"
             "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: final=1\r\n\r\nok";
    HttpTransport t = TransportOf(&c);
    HttpRequestSpec spec{};
    Put(spec.url, "http://h.test/");
    u8 body[16] = {};
    spec.body_buf = body;
    spec.body_cap = sizeof(body);
    spec.on_set_cookie = CountSetCookie;
    g_set_cookie_calls = 0;
    EXPECT_TRUE(HttpRequest(spec, &t, res.get()));
    EXPECT_TRUE(res->status_code == 200);
    EXPECT_TRUE(res->body_len == 2 && std::memcmp(body, "ok", 2) == 0);
    EXPECT_TRUE(res->FindHeader("Link") == nullptr); // interim headers are not the final response's
    EXPECT_TRUE(g_set_cookie_calls == 1);            // only the final response sets state

    // An endless 1xx stream is refused after kMaxInterimResponses.
    std::string flood;
    for (u32 i = 0; i <= kMaxInterimResponses; ++i)
        flood += "HTTP/1.1 100 Continue\r\n\r\n";
    flood += "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    (void)SendOnce("http://h.test/", flood.c_str(), res.get());
    EXPECT_TRUE(res->error == HttpError::MalformedStatus);

    // 101 is final and never counts as cleanly framed for reuse.
    (void)SendOnce("http://h.test/", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", res.get());
    EXPECT_TRUE(res->error == HttpError::None && res->status_code == 101 && !res->body_framing_complete);
}

// Browser-shaped cookie ctx: the provider re-keys host/path per hop and the
// Set-Cookie hook feeds the real jar with the hop's target.
struct HopCookies
{
    const char* host = nullptr;
    const char* path = nullptr;
    u32 calls = 0;
    std::string paths;
};

u32 Provide(bool https, const char* host, const char* path, char* buf, u32 cap, void* ctx)
{
    HopCookies* hc = static_cast<HopCookies*>(ctx);
    hc->host = host;
    hc->path = path;
    ++hc->calls;
    hc->paths += path;
    hc->paths += ' ';
    return CookieBuildHeader(host, path, https, kNow, buf, cap);
}

void JarSet(const char* value, void* ctx)
{
    HopCookies* hc = static_cast<HopCookies*>(ctx);
    CookieSetFromHeader(hc->host, hc->path, value, kNow, /*is_secure=*/false);
}

void TestPerHopCookies()
{
    CookieJarClear();
    auto res = std::make_unique<HttpResult>();
    Conn first;
    first.resp = "HTTP/1.1 302 Found\r\nLocation: /app/home?x=1\r\n"
                 "Set-Cookie: sid=s1; Path=/\r\nSet-Cookie: app=a1\r\nContent-Length: 0\r\n\r\n";
    Dialer d;
    d.conns[0].resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    HttpTransport t = TransportOf(&first);
    HopCookies hc;
    HttpRequestSpec spec{};
    Put(spec.url, "http://login.test/app/login");
    spec.on_connect = Dial;
    spec.connect_ctx = &d;
    spec.cookie_provider = Provide;
    spec.on_set_cookie = JarSet;
    spec.cookie_ctx = &hc;
    spec.cookie_header = "stale=1"; // ignored while a provider is set
    EXPECT_TRUE(HttpRequest(spec, &t, res.get()));
    EXPECT_TRUE(res->status_code == 200 && res->redirect_count == 1);
    EXPECT_TRUE(hc.calls == 2);
    EXPECT_TRUE(hc.paths == "/app/login /app/home?x=1 ");
    EXPECT_FALSE(Contains(first.sent, "Cookie:"));
    // Hop 2 carries both cookies hop 1 set: sid (Path=/) and app (default
    // path "/app", matched against the hop's own path, query ignored).
    EXPECT_TRUE(Contains(d.conns[0].sent, "\r\nCookie: "));
    EXPECT_TRUE(Contains(d.conns[0].sent, "sid=s1"));
    EXPECT_TRUE(Contains(d.conns[0].sent, "app=a1"));
    EXPECT_FALSE(Contains(d.conns[0].sent, "stale=1"));

    // A cross-origin hop gets no provider call and no Cookie header.
    Conn x;
    x.resp = "HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nContent-Length: 0\r\n\r\n";
    Dialer d2;
    d2.conns[0].resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    HttpTransport tx = TransportOf(&x);
    HopCookies hc2;
    spec.connect_ctx = &d2;
    spec.cookie_ctx = &hc2;
    Put(spec.url, "http://login.test/");
    EXPECT_TRUE(HttpRequest(spec, &tx, res.get()));
    EXPECT_TRUE(hc2.calls == 1);
    EXPECT_TRUE(Contains(x.sent, "sid=s1"));
    EXPECT_FALSE(Contains(d2.conns[0].sent, "Cookie:"));
    CookieJarClear();
}

// L12 (net-core:http-cross-origin-redirect-cookies): with spec.cross_origin_cookies a provider survives a
// cross-origin hop (re-keyed to the new origin), Set-Cookie lands under the origin that sent it, and the caller's
// static Cookie / Authorization never cross. Without the flag (default) the provider and hook are dropped.
struct XoLog
{
    std::string hosts;       // host the provider was called for, per hop
    std::string set_targets; // host current when on_set_cookie fired, per Set-Cookie
    const char* cur_host = nullptr;
};

u32 XoProvide(bool, const char* host, const char*, char* buf, u32 cap, void* ctx)
{
    XoLog* l = static_cast<XoLog*>(ctx);
    l->cur_host = host;
    l->hosts += host;
    l->hosts += ' ';
    const char* v = (std::strcmp(host, "other.test") == 0) ? "b=1" : "a=1";
    const u32 n = static_cast<u32>(std::strlen(v));
    if (n + 1 > cap)
        return 0;
    std::memcpy(buf, v, n + 1);
    return n;
}

void XoSet(const char*, void* ctx)
{
    XoLog* l = static_cast<XoLog*>(ctx);
    l->set_targets += l->cur_host;
    l->set_targets += ' ';
}

void TestCrossOriginProviderOptIn()
{
    for (const bool opt_in : {true, false})
    {
        auto res = std::make_unique<HttpResult>();
        Conn first;
        first.resp = "HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nSet-Cookie: a=1\r\n"
                     "Content-Length: 0\r\n\r\n";
        Dialer d;
        d.conns[0].resp = "HTTP/1.1 200 OK\r\nSet-Cookie: b=1\r\nContent-Length: 0\r\n\r\n";
        HttpTransport tr = TransportOf(&first);
        XoLog log;
        HttpRequestSpec spec{};
        Put(spec.url, "http://login.test/");
        spec.on_connect = Dial;
        spec.connect_ctx = &d;
        spec.cookie_provider = XoProvide;
        spec.on_set_cookie = XoSet;
        spec.cookie_ctx = &log;
        spec.authorization = "Bearer secret";
        spec.cross_origin_cookies = opt_in;
        EXPECT_TRUE(HttpRequest(spec, &tr, res.get()));
        EXPECT_TRUE(res->status_code == 200 && res->redirect_count == 1);
        // Hop 0 always carries login.test's cookie and the caller's Authorization.
        EXPECT_TRUE(Contains(first.sent, "a=1"));
        EXPECT_TRUE(Contains(first.sent, "Authorization: Bearer secret"));
        // Authorization (origin-bound) never crosses, opt-in or not.
        EXPECT_FALSE(Contains(d.conns[0].sent, "Authorization"));
        if (opt_in)
        {
            EXPECT_TRUE(log.hosts == "login.test other.test ");
            EXPECT_TRUE(Contains(d.conns[0].sent, "Cookie: b=1"));    // hop 1: the new origin's own cookie
            EXPECT_FALSE(Contains(d.conns[0].sent, "a=1"));           // not the previous origin's
            EXPECT_TRUE(log.set_targets == "login.test other.test "); // each Set-Cookie filed under its origin
        }
        else
        {
            EXPECT_TRUE(log.hosts == "login.test ");
            EXPECT_FALSE(Contains(d.conns[0].sent, "Cookie:"));
            EXPECT_TRUE(log.set_targets == "login.test "); // the cross-origin Set-Cookie is dropped
        }
    }

    // on_set_cookie without a provider is dropped even when opted in: nothing re-keys it to the new origin.
    auto res = std::make_unique<HttpResult>();
    Conn first;
    first.resp = "HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nContent-Length: 0\r\n\r\n";
    Dialer d;
    d.conns[0].resp = "HTTP/1.1 200 OK\r\nSet-Cookie: b=1\r\nContent-Length: 0\r\n\r\n";
    HttpTransport tr = TransportOf(&first);
    XoLog log;
    HttpRequestSpec spec{};
    Put(spec.url, "http://login.test/");
    spec.on_connect = Dial;
    spec.connect_ctx = &d;
    spec.on_set_cookie = XoSet;
    spec.cookie_ctx = &log;
    spec.cross_origin_cookies = true;
    EXPECT_TRUE(HttpRequest(spec, &tr, res.get()));
    EXPECT_TRUE(log.set_targets.empty());
}

bool JarSends(const char* host, const char* path, const char* needle)
{
    char out[1024] = {};
    CookieBuildHeader(host, path, /*secure=*/false, kNow, out, sizeof(out));
    return std::strstr(out, needle) != nullptr;
}

void TestCookiePathAndMaxAge()
{
    CookieJarClear();
    CookieSetFromHeader("c.test", "/app/login", "dir=1; Path=/app/", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/app/page", "dir=1"));
    EXPECT_TRUE(JarSends("c.test", "/app/", "dir=1"));
    EXPECT_FALSE(JarSends("c.test", "/app", "dir=1"));
    EXPECT_FALSE(JarSends("c.test", "/apple", "dir=1"));

    CookieSetFromHeader("c.test", "/", "seg=1; Path=/app", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/app?next=/x", "seg=1"));
    EXPECT_TRUE(JarSends("c.test", "/app/x", "seg=1"));
    EXPECT_FALSE(JarSends("c.test", "/application", "seg=1"));
    EXPECT_FALSE(JarSends("c.test", "/b?/app/", "seg=1")); // the query is not path

    // Default-path derives from the uri-path only.
    CookieSetFromHeader("c.test", "/docs/page?ret=/admin/x", "dflt=1", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/docs/other", "dflt=1"));
    EXPECT_FALSE(JarSends("c.test", "/admin/x", "dflt=1"));

    // Malformed Max-Age is ignored (RFC 6265 §5.2.2), not "expire now".
    CookieSetFromHeader("c.test", "/", "keep=v1; Path=/", kNow, false);
    CookieSetFromHeader("c.test", "/", "keep=v2; Path=/; Max-Age=abc", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/", "keep=v2"));
    CookieSetFromHeader("c.test", "/", "keep=v3; Path=/; Max-Age=", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/", "keep=v3"));
    CookieSetFromHeader("c.test", "/", "keep=v4; Path=/; Max-Age=12x", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/", "keep=v4"));
    CookieSetFromHeader("c.test", "/", "keep=v5; Path=/; Max-Age=-1", kNow, false);
    EXPECT_FALSE(JarSends("c.test", "/", "keep="));
    CookieSetFromHeader("c.test", "/", "life=1; Path=/; Max-Age= 60 ", kNow, false);
    EXPECT_TRUE(JarSends("c.test", "/", "life=1"));
    CookieJarClear();
}

void TestJarSaveIsStaged()
{
    // A staged create that fails leaves the old COOKIES.TXT untouched.
    ResetMockDisk();
    CookieJarClear();
    g_final = MockFile{true, "old-jar-bytes"};
    g_create_fails = true;
    CookieSetFromHeader("j.test", "/", "a=1; Path=/; Max-Age=3600", kNow, false);
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_final.bytes == "old-jar-bytes");
    EXPECT_TRUE(g_direct_final_deletes == 0);

    g_create_fails = false;
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_final.bytes.find("j.test") != std::string::npos);
    EXPECT_FALSE(g_staging.exists);

    // A stale COOKIES.TMP that does not match the new bytes no longer
    // refuses the save (the real replace returns OldPreserved for it).
    g_staging = MockFile{true, "stale-staging"};
    CookieSetFromHeader("j.test", "/", "b=2; Path=/; Max-Age=3600", kNow, false);
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_final.bytes.find("b\t2") != std::string::npos);
    EXPECT_FALSE(g_staging.exists);
    CookieJarClear();
    ResetMockDisk();
}

// The BS36 review wedge: after one CommittedStagingRetained or RecoveryStaged
// save, every later save must still persist.
void TestJarSaveAfterRecovery()
{
    // CommittedStagingRetained: COOKIES.TMP repeats the final.
    ResetMockDisk();
    CookieJarClear();
    CookieSetFromHeader("r.test", "/", "first=1; Path=/; Max-Age=3600", kNow, false);
    g_staging_delete_fails = true;
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_staging.exists && g_final.bytes == g_staging.bytes);
    g_staging_delete_fails = false;
    CookieSetFromHeader("r.test", "/", "second=2; Path=/; Max-Age=3600", kNow, false);
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_final.bytes.find("second") != std::string::npos);
    EXPECT_FALSE(g_staging.exists);

    // RecoveryStaged: the final create failed after the old final went, so
    // only the verified COOKIES.TMP holds the jar.
    g_final_create_fails = true;
    CookieSetFromHeader("r.test", "/", "third=3; Path=/; Max-Age=3600", kNow, false);
    CookieJarSave();
    EXPECT_FALSE(g_final.exists);
    EXPECT_TRUE(g_staging.exists && g_staging.bytes.find("third") != std::string::npos);
    g_final_create_fails = false;
    CookieJarClear();
    CookieJarLoad(); // loads COOKIES.TMP and promotes it
    EXPECT_TRUE(JarSends("r.test", "/", "third=3"));
    EXPECT_TRUE(g_final.exists && g_final.bytes.find("third") != std::string::npos);
    EXPECT_FALSE(g_staging.exists);
    CookieSetFromHeader("r.test", "/", "fourth=4; Path=/; Max-Age=3600", kNow, false);
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_final.bytes.find("fourth") != std::string::npos);
    EXPECT_FALSE(g_staging.exists);

    // RecoveryStaged again, but the next save comes before any load (the
    // browser was not reopened): it must still persist.
    g_final_create_fails = true;
    CookieJarSave();
    g_final_create_fails = false;
    EXPECT_FALSE(g_final.exists);
    CookieSetFromHeader("r.test", "/", "fifth=5; Path=/; Max-Age=3600", kNow, false);
    CookieJarSave();
    EXPECT_TRUE(g_final.exists && g_final.bytes.find("fifth") != std::string::npos);
    EXPECT_FALSE(g_staging.exists);

    // Load from COOKIES.TXT drops a stale COOKIES.TMP beside it.
    const std::string good = g_final.bytes;
    g_staging = MockFile{true, "zz\tstale\tr.test\t/\t9999999999\t0\t1\t0\t1\n"};
    CookieJarClear();
    CookieJarLoad();
    EXPECT_TRUE(JarSends("r.test", "/", "fifth=5"));
    EXPECT_FALSE(JarSends("r.test", "/", "zz=stale"));
    EXPECT_FALSE(g_staging.exists);
    EXPECT_TRUE(g_final.bytes == good);
    CookieJarClear();
    ResetMockDisk();
}

// E-S7 scrub: CookieJarClear()+CookieJarSave() leaves no earlier jar that a
// later CookieJarLoad could bring back, from either recovery state.
void TestJarWipeAfterRecoveryStates()
{
    for (int state = 0; state < 2; ++state)
    {
        ResetMockDisk();
        CookieJarClear();
        CookieSetFromHeader("w.test", "/", "usera=secret; Path=/; Max-Age=3600", kNow, false);
        if (state == 0)
            g_staging_delete_fails = true; // CommittedStagingRetained
        else
            g_final_create_fails = true; // RecoveryStaged
        const bool saved = CookieJarSave();
        if (state == 0)
            EXPECT_TRUE(saved);
        else
            EXPECT_FALSE(saved);
        EXPECT_TRUE(g_staging.exists && g_staging.bytes.find("usera") != std::string::npos);
        g_staging_delete_fails = false;
        g_final_create_fails = false;

        CookieJarClear(); // ScrubDesktopState
        EXPECT_TRUE(CookieJarSave());
        EXPECT_FALSE(g_final.exists);
        EXPECT_FALSE(g_staging.exists);
        CookieJarLoad(); // the next user's browser open
        EXPECT_FALSE(JarSends("w.test", "/", "usera="));
    }

    // The wipe does not depend on a write succeeding (a full disk), and reports
    // false if a FAT delete fails so ScrubDesktopState can warn.
    ResetMockDisk();
    CookieSetFromHeader("w.test", "/", "usera=secret; Path=/; Max-Age=3600", kNow, false);
    EXPECT_TRUE(CookieJarSave());
    EXPECT_TRUE(g_final.exists);
    g_create_fails = true;
    CookieJarClear();
    EXPECT_TRUE(CookieJarSave());
    EXPECT_FALSE(g_final.exists);
    EXPECT_FALSE(g_staging.exists);
    CookieJarLoad();
    EXPECT_FALSE(JarSends("w.test", "/", "usera="));

    ResetMockDisk();
    CookieSetFromHeader("w.test", "/", "userb=secret; Path=/; Max-Age=3600", kNow, false);
    EXPECT_TRUE(CookieJarSave());
    g_final_delete_fails = true;
    CookieJarClear();
    EXPECT_FALSE(CookieJarSave());
    g_final_delete_fails = false;

    // No FAT32 volume 0 mounted: no on-disk jar can exist, so CookieJarSave
    // returns true (clean no-op) for both empty and non-empty jars rather than
    // triggering a ScrubDesktopState WARN on every session handover.
    ResetMockDisk();
    g_vol_mounted = false;
    CookieJarClear();
    EXPECT_TRUE(CookieJarSave());
    CookieSetFromHeader("w.test", "/", "novol=1; Path=/; Max-Age=3600", kNow, false);
    EXPECT_TRUE(CookieJarSave());
    CookieJarClear();
    ResetMockDisk();
}

// A redirect hop never carries the caller's If-None-Match (it names the
// first URL's cached copy, not the target's).
void TestValidatorNotForwardedAcrossRedirect()
{
    auto res = std::make_unique<HttpResult>();
    Conn first;
    first.resp = "HTTP/1.1 302 Found\r\nLocation: /moved\r\nContent-Length: 0\r\n\r\n";
    Dialer d;
    d.conns[0].resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    HttpTransport t = TransportOf(&first);
    HttpRequestSpec spec{};
    Put(spec.url, "http://v.test/old");
    spec.on_connect = Dial;
    spec.connect_ctx = &d;
    spec.if_none_match = "\"etag-old\"";
    EXPECT_TRUE(HttpRequest(spec, &t, res.get()));
    EXPECT_TRUE(Contains(first.sent, "If-None-Match: \"etag-old\""));
    EXPECT_FALSE(Contains(d.conns[0].sent, "If-None-Match"));
}

// A pool holding one idle connection to h.test:80 that the server already
// closed: the next request on it sees EOF before any status byte.
void SeedStaleIdle(HttpConnectionPool* pool, Conn* stale)
{
    pool->Reset(CloseNoop, nullptr);
    auto framed = std::make_unique<HttpResult>();
    framed->status_code = 200;
    framed->body_framing_complete = true;
    stale->resp.clear();
    EXPECT_TRUE(pool->Release(false, "h.test", 80, TransportOf(stale), *framed, 1, 100));
}

void TestPoolStaleRetryIdempotentOnly()
{
    auto res = std::make_unique<HttpResult>();
    HttpConnectionPool pool;
    Conn stale;
    HttpRequestSpec spec{};
    Put(spec.url, "http://h.test/submit");

    SeedStaleIdle(&pool, &stale);
    Dialer d;
    d.conns[0].resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    spec.method = HttpMethod::Post;
    spec.body = reinterpret_cast<const u8*>("x=1");
    spec.body_len = 3;
    EXPECT_FALSE(HttpPooledRequest(&pool, spec, Dial, CloseNoop, &d, 100, res.get()));
    EXPECT_TRUE(d.connects == 0); // the POST is not replayed

    SeedStaleIdle(&pool, &stale);
    Dialer d2;
    d2.conns[0].resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    spec.method = HttpMethod::Get;
    spec.body = nullptr;
    spec.body_len = 0;
    EXPECT_TRUE(HttpPooledRequest(&pool, spec, Dial, CloseNoop, &d2, 100, res.get()));
    EXPECT_TRUE(d2.connects == 1 && res->status_code == 200);
}

HttpResponseCache g_cache;

void AddHeader(HttpResult* r, const char* name, const char* value)
{
    Put(r->headers[r->header_count].name, name);
    Put(r->headers[r->header_count].value, value);
    ++r->header_count;
}

void TestCacheVaryAndAge()
{
    g_cache.Reset();
    auto r = std::make_unique<HttpResult>();
    r->status_code = 200;
    AddHeader(r.get(), "Cache-Control", "max-age=60");
    AddHeader(r.get(), "Vary", "Cookie");
    EXPECT_FALSE(g_cache.Store(HttpMethod::Get, "http://h.test/v", *r, reinterpret_cast<const u8*>("v"), 1, 1000));
    EXPECT_TRUE(g_cache.Lookup(HttpMethod::Get, "http://h.test/v", 1000) == HttpCacheLookupStatus::Miss);

    auto a = std::make_unique<HttpResult>();
    a->status_code = 200;
    AddHeader(a.get(), "Cache-Control", "max-age=60");
    AddHeader(a.get(), "Age", "100");
    EXPECT_TRUE(g_cache.Store(HttpMethod::Get, "http://h.test/a", *a, reinterpret_cast<const u8*>("a"), 1, 1000));
    EXPECT_TRUE(g_cache.Lookup(HttpMethod::Get, "http://h.test/a", 1000) == HttpCacheLookupStatus::NeedsRevalidation);

    auto b = std::make_unique<HttpResult>();
    b->status_code = 200;
    AddHeader(b.get(), "Cache-Control", "max-age=60");
    AddHeader(b.get(), "Age", "30");
    EXPECT_TRUE(g_cache.Store(HttpMethod::Get, "http://h.test/b", *b, reinterpret_cast<const u8*>("b"), 1, 1000));
    EXPECT_TRUE(g_cache.Lookup(HttpMethod::Get, "http://h.test/b", 1020) == HttpCacheLookupStatus::FreshHit);
    EXPECT_TRUE(g_cache.Lookup(HttpMethod::Get, "http://h.test/b", 1031) == HttpCacheLookupStatus::NeedsRevalidation);
}

void TestCacheRedirectAnd304()
{
    g_cache.Reset();
    auto res = std::make_unique<HttpResult>();
    u8 body[64] = {};

    // /old redirects to /new: the /new body must not be cached as /old.
    Dialer d;
    d.conns[0].resp = "HTTP/1.1 301 Moved\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n";
    d.conns[1].resp = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: 3\r\n\r\nnew";
    HttpRequestSpec spec{};
    Put(spec.url, "http://h.test/old");
    spec.on_connect = Dial;
    spec.connect_ctx = &d;
    spec.body_buf = body;
    spec.body_cap = sizeof(body);
    EXPECT_TRUE(HttpCachedPooledRequest(nullptr, &g_cache, spec, Dial, CloseNoop, &d, 1000, res.get()));
    EXPECT_TRUE(res->status_code == 200 && res->redirect_count == 1);
    EXPECT_TRUE(g_cache.Lookup(HttpMethod::Get, "http://h.test/old", 1001) == HttpCacheLookupStatus::Miss);

    // A stale ETag entry revalidates; the 304 says no-store (entry dropped),
    // so the caller gets a real response, not a bare 304.
    auto seed = std::make_unique<HttpResult>();
    seed->status_code = 200;
    AddHeader(seed.get(), "Cache-Control", "no-cache");
    AddHeader(seed.get(), "ETag", "\"v1\"");
    EXPECT_TRUE(g_cache.Store(HttpMethod::Get, "http://h.test/e", *seed, reinterpret_cast<const u8*>("old"), 3, 1000));
    Dialer d2;
    d2.conns[0].resp = "HTTP/1.1 304 Not Modified\r\nCache-Control: no-store\r\n\r\n";
    d2.conns[1].resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh";
    Put(spec.url, "http://h.test/e");
    spec.connect_ctx = &d2;
    std::memset(body, 0, sizeof(body));
    EXPECT_TRUE(HttpCachedPooledRequest(nullptr, &g_cache, spec, Dial, CloseNoop, &d2, 1001, res.get()));
    EXPECT_TRUE(Contains(d2.conns[0].sent, "If-None-Match: \"v1\""));
    EXPECT_TRUE(res->status_code == 200 && res->body_len == 5 && std::memcmp(body, "fresh", 5) == 0);
    EXPECT_FALSE(Contains(d2.conns[1].sent, "If-None-Match"));
}

} // namespace

// kernel/apps/browser.cpp ParseUrl (extracted verbatim by host_kernel_function):
// the browser's own splitter had the same BS41 shape.
namespace browser_mirror
{
using duetos::u16;
using duetos::u32;
u32 StrLen(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}
// Mirror of the struct right above ParseUrl in browser.cpp.
struct ParsedUrl
{
    bool ok;
    bool scheme_https;
    char host[128];
    u16 port;
    char path[256];
};
#include "w3u_d5_browser_parse_url.inc"

// kernel/apps/browser.cpp OnSetCookie / BuildHopCookies (extracted verbatim):
// the E-S7 session-generation check, against a controllable session slot.
using duetos::i64;
using duetos::u64;
namespace net = duetos::net;
namespace core
{
struct SessionMirror
{
    u64 generation;
};
u64 g_session_generation = 1;
SessionMirror AuthCurrentSession()
{
    return SessionMirror{g_session_generation};
}
} // namespace core
// Mirror of the struct above OnSetCookie in browser.cpp.
struct CookieCtx
{
    const char* host;
    const char* path;
    i64 now;
    bool https;
    bool same_site;
    bool top_level_nav;
    u64 session_generation;
    // Redirect-chain state added to browser.cpp's CookieCtx (BuildHopCookies).
    bool have_hop = false;
    bool hop_https = false;
    char hop_host[256] = {};
    u64 jar_epoch = net::CookieJarEpoch();
};
#include "w3u_d5_browser_on_set_cookie.inc"
#include "w3u_d5_browser_build_hop_cookies.inc"
} // namespace browser_mirror

namespace
{
void TestBrowserUrlSplit()
{
    using browser_mirror::ParsedUrl;
    const ParsedUrl q = browser_mirror::ParseUrl("http://b.test?x=1");
    EXPECT_TRUE(q.ok && std::strcmp(q.host, "b.test") == 0 && std::strcmp(q.path, "/?x=1") == 0);
    const ParsedUrl f = browser_mirror::ParseUrl("https://b.test:8443/a/b?c=d#frag");
    EXPECT_TRUE(f.ok && f.port == 8443 && std::strcmp(f.host, "b.test") == 0 && std::strcmp(f.path, "/a/b?c=d") == 0);
    const ParsedUrl h = browser_mirror::ParseUrl("http://b.test#top");
    EXPECT_TRUE(h.ok && std::strcmp(h.host, "b.test") == 0 && std::strcmp(h.path, "/") == 0);
}

// A shell `su` lands between hop 1's Set-Cookie and hop 2's request.
void OnSetCookieThenSu(const char* value, void* ctx)
{
    browser_mirror::OnSetCookie(value, ctx);
    ++browser_mirror::core::g_session_generation;
}

void TestBrowserHopCookiesFollowSession()
{
    for (int su = 0; su < 2; ++su)
    {
        CookieJarClear();
        browser_mirror::core::g_session_generation = 1;
        auto res = std::make_unique<HttpResult>();
        Conn first;
        first.resp = "HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: sid=s1; Path=/\r\n"
                     "Content-Length: 0\r\n\r\n";
        Dialer d;
        d.conns[0].resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        HttpTransport t = TransportOf(&first);
        browser_mirror::CookieCtx cc{"s.test", "/login", kNow, false, true, true, 1};
        HttpRequestSpec spec{};
        Put(spec.url, "http://s.test/login");
        spec.on_connect = Dial;
        spec.connect_ctx = &d;
        spec.cookie_provider = browser_mirror::BuildHopCookies;
        spec.on_set_cookie = (su != 0) ? OnSetCookieThenSu : browser_mirror::OnSetCookie;
        spec.cookie_ctx = &cc;
        EXPECT_TRUE(HttpRequest(spec, &t, res.get()));
        EXPECT_TRUE(res->status_code == 200 && res->redirect_count == 1);
        // sid was set by the session that started the fetch, so it is in the jar either way.
        EXPECT_TRUE(JarSends("s.test", "/", "sid=s1"));
        if (su == 0)
            EXPECT_TRUE(Contains(d.conns[0].sent, "\r\nCookie: sid=s1\r\n"));
        else
            EXPECT_FALSE(Contains(d.conns[0].sent, "Cookie:"));
    }

    // The provider itself: the jar is read only while the session that
    // started the fetch is still the current one.
    browser_mirror::core::g_session_generation = 7;
    browser_mirror::CookieCtx cc{"s.test", "/", kNow, false, true, true, 7};
    char buf[256] = {};
    EXPECT_TRUE(browser_mirror::BuildHopCookies(false, "s.test", "/", buf, sizeof(buf), &cc) > 0);
    browser_mirror::core::g_session_generation = 8;
    buf[0] = '\0';
    EXPECT_TRUE(browser_mirror::BuildHopCookies(false, "s.test", "/", buf, sizeof(buf), &cc) == 0);
    EXPECT_TRUE(buf[0] == '\0');
    CookieJarClear();
}

// L12 item 3: the redirect-chain SameSite downgrade in browser.cpp BuildHopCookies (the real body, extracted). A
// chain that crosses a site (or changes scheme) must stop sending Strict cookies for the rest of the chain, and Lax
// cookies only ride a top-level navigation. Each case fails if the sticky "cc->same_site = false" line is removed.
bool HopSends(browser_mirror::CookieCtx* cc, bool https, const char* host, const char* needle)
{
    char out[1024] = {};
    browser_mirror::BuildHopCookies(https, host, "/", out, sizeof(out), cc);
    return std::strstr(out, needle) != nullptr;
}

void SeedSameSiteJar()
{
    CookieJarClear();
    // https so SameSite=None;Secure is storable too.
    CookieSetFromHeader("a.test", "/", "strictc=1; Path=/; SameSite=Strict", kNow, true, true, true);
    CookieSetFromHeader("a.test", "/", "laxc=1; Path=/; SameSite=Lax", kNow, true, true, true);
    CookieSetFromHeader("a.test", "/", "nonec=1; Path=/; SameSite=None; Secure", kNow, true, true, true);
}

void TestBrowserRedirectChainSameSiteDowngrade()
{
    browser_mirror::core::g_session_generation = 1;

    // a.test -> evil.test -> a.test, all https, subresource (not a top-level navigation).
    SeedSameSiteJar();
    {
        browser_mirror::CookieCtx cc1{"a.test", "/", kNow, true, true, false, 1};
        EXPECT_TRUE(HopSends(&cc1, true, "a.test", "laxc=1"));
        EXPECT_TRUE(cc1.same_site);
        EXPECT_FALSE(HopSends(&cc1, true, "evil.test", "strictc=1"));
        EXPECT_FALSE(cc1.same_site);
        // Back on a.test: the chain stays cross-site, so Strict and Lax are withheld; None;Secure still rides.
        EXPECT_FALSE(HopSends(&cc1, true, "a.test", "strictc=1"));
        EXPECT_FALSE(HopSends(&cc1, true, "a.test", "laxc=1"));
        EXPECT_TRUE(HopSends(&cc1, true, "a.test", "nonec=1"));
        EXPECT_FALSE(cc1.same_site);
        // A cookie set on the late same-origin hop is judged in the cross-site context: Strict is refused.
        browser_mirror::OnSetCookie("late=1; Path=/; SameSite=Strict", &cc1);
        char probe[1024] = {};
        net::CookieBuildHeader("a.test", "/", true, kNow, true, true, probe, sizeof(probe));
        EXPECT_TRUE(std::strstr(probe, "late=1") == nullptr);
    }

    // Same chain as a top-level navigation: Lax rides after the cross, Strict still does not.
    SeedSameSiteJar();
    {
        browser_mirror::CookieCtx cc{"a.test", "/", kNow, true, true, true, 1};
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "strictc=1"));
        EXPECT_FALSE(HopSends(&cc, true, "evil.test", "strictc=1"));
        EXPECT_FALSE(HopSends(&cc, true, "a.test", "strictc=1"));
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "laxc=1"));
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "nonec=1"));
    }

    // Schemeful: a.test over http redirecting to a.test over https is cross-site for the rest of the chain.
    SeedSameSiteJar();
    {
        browser_mirror::CookieCtx cc{"a.test", "/", kNow, false, true, false, 1};
        EXPECT_TRUE(HopSends(&cc, false, "a.test", "strictc=1")); // the first hop is same-site
        EXPECT_TRUE(cc.same_site);
        EXPECT_FALSE(HopSends(&cc, true, "a.test", "strictc=1")); // scheme changed -> cross-site -> Strict withheld
        EXPECT_FALSE(cc.same_site);
        EXPECT_FALSE(HopSends(&cc, true, "a.test", "laxc=1"));
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "nonec=1"));
    }

    // Control: an all-https same-site chain keeps sending Strict (the downgrade is not unconditional).
    SeedSameSiteJar();
    {
        browser_mirror::CookieCtx cc{"a.test", "/", kNow, true, true, false, 1};
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "strictc=1"));
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "strictc=1"));
        EXPECT_TRUE(cc.same_site);
    }

    // A cross-site subresource (same_site false from the start) sends only SameSite=None cookies.
    SeedSameSiteJar();
    {
        browser_mirror::CookieCtx cc{"a.test", "/", kNow, true, false, false, 1};
        EXPECT_FALSE(HopSends(&cc, true, "a.test", "strictc=1"));
        EXPECT_FALSE(HopSends(&cc, true, "a.test", "laxc=1"));
        EXPECT_TRUE(HopSends(&cc, true, "a.test", "nonec=1"));
    }
    CookieJarClear();
}

// W4-3d: CookieHasMatch must agree with (CookieBuildHeader(...) > 0) across
// the full host/Domain/Secure/SameSite/expiry/path/PSL/IP-literal matrix.
void TestCookieHasMatchEquivalence()
{
    struct SeedCookie
    {
        const char* set_host;
        const char* set_path;
        const char* header;
        bool set_secure;
    };
    static const SeedCookie kSeeds[] = {
        {"app.example.com", "/app", "ho=1; Path=/app", false},
        {"sub.example.com", "/", "dom=2; Domain=example.com; Path=/; Secure", true},
        {"strict.example.com", "/", "ss_strict=3; Path=/; SameSite=Strict", true},
        {"lax.example.com", "/", "ss_lax=4; Path=/; SameSite=Lax", false},
        {"none.example.com", "/", "ss_none=5; Path=/; SameSite=None; Secure", true},
        {"exp.example.com", "/", "exp=6; Path=/; Max-Age=100", false},
        {"shop.example.co.uk", "/", "uk=7; Domain=example.co.uk; Path=/", false},
        {"kobe.jp", "/", "psl=8; Domain=kobe.jp; Path=/", false},
        {"127.0.0.1", "/", "ip4=9; Path=/", false},
        {"[::1]", "/v6", "ip6=10; Path=/v6; Secure", true},
    };
    static const char* const kHosts[] = {
        "app.example.com", "sub.example.com",  "other.example.com", "example.com",   "strict.example.com",
        "lax.example.com", "none.example.com", "exp.example.com",   "example.co.uk", "www.example.co.uk",
        "kobe.jp",         "a.foo.kobe.jp",    "127.0.0.1",         "[::1]",         "unrelated.invalid",
    };
    static const char* const kPaths[] = {"/", "/app", "/app/page", "/application", "/v6", "/v6/x"};
    static const i64 kTimes[] = {kNow, kNow + 50, kNow + 100, kNow + 200};

    // Test both individual cookies (so one matching cookie doesn't mask a
    // mismatch on another) and the combined jar.
    u32 true_cases = 0u;
    u32 false_cases = 0u;
    auto check_matrix = [&]()
    {
        char hdr[512];
        for (const char* host : kHosts)
        {
            for (const char* path : kPaths)
            {
                for (i64 now : kTimes)
                {
                    for (int sec = 0; sec < 2; ++sec)
                    {
                        for (int same = 0; same < 2; ++same)
                        {
                            for (int top = 0; top < 2; ++top)
                            {
                                const bool has = CookieHasMatch(host, path, sec != 0, now, same != 0, top != 0);
                                const u32 built =
                                    CookieBuildHeader(host, path, sec != 0, now, same != 0, top != 0, hdr, sizeof(hdr));
                                EXPECT_EQ(has, built > 0u);
                                if (has)
                                    ++true_cases;
                                else
                                    ++false_cases;
                            }
                        }
                    }
                }
            }
        }
    };

    for (const SeedCookie& sc : kSeeds)
    {
        CookieJarClear();
        CookieSetFromHeader(sc.set_host, sc.set_path, sc.header, kNow, sc.set_secure);
        check_matrix();
    }

    CookieJarClear();
    for (const SeedCookie& sc : kSeeds)
    {
        CookieSetFromHeader(sc.set_host, sc.set_path, sc.header, kNow, sc.set_secure);
    }
    check_matrix();

    // Ensure both matching and non-matching cells were exercised.
    EXPECT_TRUE(true_cases > 100u);
    EXPECT_TRUE(false_cases > 100u);
    CookieJarClear();
}

// W4-3e: CookieBuildHeader must emit only whole name=value pairs that fit,
// drop the rest in longest-path-first order, never emit a trailing "; ",
// write nothing on cap 0, write only NUL on cap 1, and return strlen(out).
void TestCookieBuildHeaderWholePairs()
{
    CookieJarClear();
    // Three cookies with distinct path lengths so longest-path-first order is
    // deterministic:
    //   1. "/a/b/c" -> "alpha=12345" (len 11)
    //   2. "/a/b"   -> "beta=67890"  (with "; ": len 12, total 23)
    //   3. "/"      -> "c=z"         (with "; ": len 5,  total 28)
    // Notice cookie 3 ("c=z", 3 bytes) is shorter than cookie 1 and cookie 2:
    // it must NOT leapfrog an omitted more-specific cookie.
    CookieSetFromHeader("trunc.test", "/", "c=z; Path=/", kNow, false);
    CookieSetFromHeader("trunc.test", "/a/b", "beta=67890; Path=/a/b", kNow, false);
    CookieSetFromHeader("trunc.test", "/a/b/c", "alpha=12345; Path=/a/b/c", kNow, false);

    // cap == 0: writes nothing (sentinel intact), returns 0.
    {
        char sentinel[8];
        std::memset(sentinel, 0x5A, sizeof(sentinel));
        const u32 n = CookieBuildHeader("trunc.test", "/a/b/c/x", false, kNow, true, true, sentinel, 0u);
        EXPECT_EQ(n, 0u);
        for (char ch : sentinel)
            EXPECT_EQ(ch, 0x5A);
    }

    // cap == 1: writes only NUL at [0], leaves trailing sentinel intact, returns 0.
    {
        char sentinel[8];
        std::memset(sentinel, 0x5A, sizeof(sentinel));
        const u32 n = CookieBuildHeader("trunc.test", "/a/b/c/x", false, kNow, true, true, sentinel, 1u);
        EXPECT_EQ(n, 0u);
        EXPECT_EQ(sentinel[0], '\0');
        EXPECT_EQ(sentinel[1], 0x5A);
    }

    // Sweep every cap from 1 to 32 (covering inside name, at '=', inside value,
    // at ';', at "; ", and exact boundaries for all three cookies).
    for (u32 cap = 1u; cap <= 32u; ++cap)
    {
        char buf[64];
        std::memset(buf, 0xA5, sizeof(buf));
        const u32 n = CookieBuildHeader("trunc.test", "/a/b/c/x", false, kNow, true, true, buf, cap);
        EXPECT_EQ(n, static_cast<u32>(std::strlen(buf)));
        EXPECT_TRUE(n < cap);
        // Must never write past buf[cap - 1].
        EXPECT_EQ(static_cast<unsigned char>(buf[cap]), 0xA5u);

        const char* want = "";
        if (cap >= 29u)
            want = "alpha=12345; beta=67890; c=z";
        else if (cap >= 24u)
            want = "alpha=12345; beta=67890";
        else if (cap >= 12u)
            want = "alpha=12345";
        EXPECT_TRUE(std::strcmp(buf, want) == 0);
        // Never ends with ';' or "; ".
        if (n > 0u)
        {
            EXPECT_NE(buf[n - 1u], ';');
            EXPECT_NE(buf[n - 1u], ' ');
        }
    }
    CookieJarClear();
}
} // namespace

int main()
{
    TestBrowserUrlSplit();
    TestUrlSplit();
    TestHostHeaderPort();
    TestInterimResponses();
    TestPerHopCookies();
    TestCrossOriginProviderOptIn();
    TestCookiePathAndMaxAge();
    TestJarSaveIsStaged();
    TestJarSaveAfterRecovery();
    TestJarWipeAfterRecoveryStates();
    TestValidatorNotForwardedAcrossRedirect();
    TestBrowserHopCookiesFollowSession();
    TestBrowserRedirectChainSameSiteDowngrade();
    TestPoolStaleRetryIdempotentOnly();
    TestCacheVaryAndAge();
    TestCacheRedirectAnd304();
    TestCookieHasMatchEquivalence();
    TestCookieBuildHeaderWholePairs();
    // The on-target self-tests run against the same code.
    duetos::net::http::HttpSelfTest();
    duetos::net::http::HttpPoolSelfTest();
    duetos::net::CookieSelfTest();
    EXPECT_TRUE(g_selftest_probe_fails.load() == 0u);
    return duetos_host_test::finish_main("net_http_cookies_w3u_d5");
}
