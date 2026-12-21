// fx-net: the browser's HTTP fetch path against a hostile server.
//
// Links the real http.cpp, http_pool.cpp and http_content.cpp:
//   - headers that decide render-or-download never vanish silently, whether
//     they are oversized or arrive after the header table is full;
//   - a 304 or 200 whose oversized Cache-Control could not be read never keeps
//     (or refreshes) a cached entry;
//   - DecompressHttpBody checks the gzip CRC-32 / ISIZE and zlib Adler-32;
//   - a page longer than the buffer stops the download at the buffer;
//   - a trickling server is ended by the fetch deadline, Stop and logout;
//   - a cut-off download and an undecodable body are refused, not shown/saved.

#include "apps/browser/fetch_guard.h"
#include "apps/browser/fetch_policy.h"
#include "debug/probes.h"
#include "host_test_helper.h"
#include "net/host_once.h"
#include "net/http.h"
#include "net/http_content.h"
#include "net/http_pool.h"
#include "net/stream_poll.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::net::http;

// One scripted server: every connection answers the next response.
struct Server
{
    std::vector<std::string> responses{};
    usize next = 0;
    std::string active{};
    usize off = 0;
    u32 connects = 0;
    u64 bytes_read = 0;
};

i64 ServerRead(void* ctx, u8* buf, u32 len)
{
    auto* s = static_cast<Server*>(ctx);
    const usize avail = s->active.size() - s->off;
    const usize take = (len < avail) ? len : avail;
    std::memcpy(buf, s->active.data() + s->off, take);
    s->off += take;
    s->bytes_read += take;
    return static_cast<i64>(take);
}

i64 ServerWrite(void* ctx, const u8*, u32 len)
{
    auto* s = static_cast<Server*>(ctx);
    s->active = (s->next < s->responses.size()) ? s->responses[s->next++] : std::string{};
    s->off = 0;
    return static_cast<i64>(len);
}

bool Connect(bool, const char*, u16, HttpTransport* out, void* ctx)
{
    ++static_cast<Server*>(ctx)->connects;
    out->read = ServerRead;
    out->write = ServerWrite;
    out->ctx = ctx;
    return true;
}

void Close(HttpTransport* t, void*)
{
    t->read = nullptr;
    t->write = nullptr;
}

std::unique_ptr<HttpResult> Get(Server& s, bool* ok)
{
    auto res = std::make_unique<HttpResult>();
    auto spec = std::make_unique<HttpRequestSpec>();
    std::strcpy(spec->url, "http://example.com/x");
    static u8 body[256];
    spec->body_buf = body;
    spec->body_cap = sizeof(body);
    HttpTransport tr{ServerRead, ServerWrite, &s};
    *ok = HttpRequest(*spec, &tr, res.get());
    return res;
}

std::string Pads(u32 n)
{
    std::string h;
    for (u32 i = 0; i < n; ++i)
        h += "X-Pad-" + std::to_string(i) + ": 1\r\n";
    return h;
}

bool HeaderIs(const HttpResult& r, const char* name, const char* want)
{
    const char* v = r.FindHeader(name);
    return v != nullptr && std::strcmp(v, want) == 0;
}

void TestOversizedContentTypeRefused()
{
    Server s;
    s.responses = {"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream; x=" + std::string(1100, 'a') +
                   "\r\nContent-Length: 2\r\n\r\nhi"};
    bool ok = true;
    auto r = Get(s, &ok);
    EXPECT_FALSE(ok);
    EXPECT_EQ(static_cast<int>(r->error), static_cast<int>(HttpError::HeadersTooLarge));
}

void TestCriticalHeadersSurviveAFullTable()
{
    Server s;
    s.responses = {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" + Pads(kMaxHeaders) +
                   "Content-Type: application/zip\r\nContent-Disposition: attachment\r\n"
                   "Content-Encoding: gzip\r\nConnection: close\r\nX-Late: 1\r\n\r\nhi"};
    bool ok = false;
    auto r = Get(s, &ok);
    EXPECT_TRUE(ok);
    EXPECT_TRUE(HeaderIs(*r, "Content-Type", "application/zip"));
    EXPECT_TRUE(HeaderIs(*r, "Content-Disposition", "attachment"));
    EXPECT_TRUE(HeaderIs(*r, "Content-Encoding", "gzip"));
    EXPECT_TRUE(HeaderIs(*r, "Connection", "close"));
    EXPECT_TRUE(HeaderIs(*r, "Content-Length", "2"));
    EXPECT_TRUE(r->FindHeader("X-Late") == nullptr);
    EXPECT_TRUE(r->had_truncated_header);
    EXPECT_EQ(r->header_count, kMaxHeaders);

    // A repeat past the cap never overrides the first occurrence.
    s = Server{};
    s.responses = {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" + Pads(kMaxHeaders - 2) +
                   "Content-Type: application/zip\r\nContent-Type: text/html\r\n\r\nhi"};
    r = Get(s, &ok);
    EXPECT_TRUE(ok);
    EXPECT_TRUE(HeaderIs(*r, "Content-Type", "application/zip"));
}

struct CacheRig
{
    std::unique_ptr<HttpConnectionPool> pool = std::make_unique<HttpConnectionPool>();
    std::unique_ptr<HttpResponseCache> cache = std::make_unique<HttpResponseCache>();
    std::unique_ptr<HttpResult> res = std::make_unique<HttpResult>();
    std::unique_ptr<HttpRequestSpec> spec = std::make_unique<HttpRequestSpec>();
    Server server{};
    u8 body[64] = {};

    CacheRig()
    {
        pool->Reset(Close, nullptr);
        cache->Reset();
        std::strcpy(spec->url, "http://cache.test/a");
        spec->body_buf = body;
        spec->body_cap = sizeof(body);
    }
    std::string Fetch(u64 now, bool* from_cache)
    {
        if (!HttpCachedPooledRequest(pool.get(), cache.get(), *spec, Connect, Close, &server, now, res.get(),
                                     from_cache))
            return "<failed>";
        return std::string(reinterpret_cast<char*>(body), res->body_len);
    }
};

const char kCacheable[] =
    "HTTP/1.1 200 OK\r\nCache-Control: max-age=100\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\nold";

void TestOversized304CacheControlDropsTheEntry()
{
    CacheRig rig;
    const std::string big = "Cache-Control: no-store, x=" + std::string(1100, 'b') + "\r\n";
    rig.server.responses = {kCacheable, "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n" + big + "\r\n",
                            "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 3\r\n\r\nnew",
                            "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 3\r\n\r\nnw2"};
    bool cached = false;
    EXPECT_EQ(rig.Fetch(1000, &cached), std::string("old"));
    EXPECT_EQ(rig.cache->LiveCount(), 1u);
    // Stale at t=1200: revalidated, and the unreadable no-store must win.
    EXPECT_EQ(rig.Fetch(1200, &cached), std::string("new"));
    EXPECT_FALSE(cached);
    EXPECT_EQ(rig.cache->LiveCount(), 0u);
    EXPECT_EQ(rig.Fetch(1201, &cached), std::string("nw2"));
    EXPECT_FALSE(cached);
}

void TestOversized200EvictsTheOldEntry()
{
    CacheRig rig;
    const std::string big = "Cache-Control: no-store, x=" + std::string(1100, 'b') + "\r\n";
    rig.server.responses = {kCacheable, "HTTP/1.1 200 OK\r\n" + big + "Content-Length: 3\r\n\r\nnew"};
    bool cached = false;
    EXPECT_EQ(rig.Fetch(1000, &cached), std::string("old"));
    EXPECT_EQ(rig.Fetch(1200, &cached), std::string("new"));
    EXPECT_FALSE(cached);
    EXPECT_EQ(rig.cache->LiveCount(), 0u);
}

const u8 kGzip[] = {0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd,
                    0xc9, 0xc9, 0xd7, 0x51, 0x48, 0xaf, 0xca, 0x2c, 0x50, 0x28, 0xcf, 0x2f, 0xca,
                    0x49, 0xe1, 0x02, 0x00, 0xe0, 0x7b, 0x8d, 0x05, 0x12, 0x00, 0x00, 0x00};
const u8 kZlib[] = {0x78, 0xda, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xa8, 0xca, 0xc9, 0x4c,
                    0x52, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0xe1, 0x02, 0x00, 0x3e, 0xe3, 0x06, 0x64};
const u8 kRawDeflate[] = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0x28, 0x4a, 0x2c,
                          0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0xe1, 0x02, 0x00};

// Decode a heap copy sized exactly to the input, so ASan sees any over-read.
bool Decode(const char* enc, std::vector<u8> in, std::string* out, u32 cap = 64)
{
    std::vector<u8> dst(cap);
    u32 n = 0;
    const bool ok = DecompressHttpBody(enc, in.data(), static_cast<u32>(in.size()), dst.data(), cap, &n);
    *out = ok ? std::string(reinterpret_cast<char*>(dst.data()), n) : std::string{};
    return ok;
}

std::vector<u8> Bytes(const u8* p, usize n)
{
    return std::vector<u8>(p, p + n);
}

void TestDecompressGoodBodies()
{
    std::string out;
    EXPECT_TRUE(Decode("gzip", Bytes(kGzip, sizeof(kGzip)), &out));
    EXPECT_EQ(out, std::string("hello, gzip world\n"));
    EXPECT_TRUE(Decode("X-GZip", Bytes(kGzip, sizeof(kGzip)), &out));
    EXPECT_TRUE(Decode("deflate", Bytes(kZlib, sizeof(kZlib)), &out));
    EXPECT_EQ(out, std::string("hello, zlib world\n"));
    // Servers that send bare RFC 1951 data as "deflate".
    EXPECT_TRUE(Decode("deflate", Bytes(kRawDeflate, sizeof(kRawDeflate)), &out));
    EXPECT_EQ(out, std::string("hello, raw world\n"));
    // Optional gzip header fields (FNAME) are skipped.
    std::vector<u8> named = Bytes(kGzip, sizeof(kGzip));
    named[3] = 0x08;
    const u8 fname[] = {'a', '.', 't', 0};
    named.insert(named.begin() + 10, fname, fname + sizeof(fname));
    EXPECT_TRUE(Decode("gzip", named, &out));
    EXPECT_EQ(out, std::string("hello, gzip world\n"));
}

void TestDecompressRefusals()
{
    std::string out;
    EXPECT_FALSE(Decode("br", Bytes(kGzip, sizeof(kGzip)), &out));
    EXPECT_FALSE(Decode("gzip, br", Bytes(kGzip, sizeof(kGzip)), &out));
    EXPECT_FALSE(Decode("gzip", Bytes(kGzip, sizeof(kGzip)), &out, 17)); // one byte short
    EXPECT_FALSE(Decode("deflate", Bytes(kZlib, sizeof(kZlib)), &out, 17));
    for (usize n = 1; n < sizeof(kGzip); ++n)
        EXPECT_FALSE(Decode("gzip", Bytes(kGzip, n), &out));
    std::vector<u8> reserved = Bytes(kGzip, sizeof(kGzip));
    reserved[3] = 0x80; // RFC 1952 2.3.1.2: reserved FLG bits must be refused
    EXPECT_FALSE(Decode("gzip", reserved, &out));
}

void TestDecompressChecksTheTrailer()
{
    std::string out;
    for (usize i = sizeof(kGzip) - 8; i < sizeof(kGzip); ++i) // CRC-32, then ISIZE
    {
        std::vector<u8> bad = Bytes(kGzip, sizeof(kGzip));
        bad[i] ^= 0x01u;
        EXPECT_FALSE(Decode("gzip", bad, &out));
    }
    for (usize i = sizeof(kZlib) - 4; i < sizeof(kZlib); ++i) // Adler-32
    {
        std::vector<u8> bad = Bytes(kZlib, sizeof(kZlib));
        bad[i] ^= 0x01u;
        EXPECT_FALSE(Decode("deflate", bad, &out));
    }
}

void TestRenderOrSaveDecision()
{
    using namespace duetos::apps::browser;
    const auto decide = [](bool dl, bool ok2xx, bool trunc, bool undec)
    { return DecideFetchBody(FetchBodyFacts{dl, ok2xx, trunc, undec}); };
    EXPECT_TRUE(decide(false, true, false, false) == FetchBodyAction::Render);
    EXPECT_TRUE(decide(false, false, false, false) == FetchBodyAction::Render); // an error page is still a page
    EXPECT_TRUE(decide(false, true, true, false) == FetchBodyAction::Render);   // long page: show the prefix
    EXPECT_TRUE(decide(true, true, false, false) == FetchBodyAction::Download);
    EXPECT_TRUE(decide(true, false, false, false) == FetchBodyAction::SkipDownloadStatus);
    // A cut-off file must never be offered as the file.
    EXPECT_TRUE(decide(true, true, true, false) != FetchBodyAction::Download);
    // Bytes that are still compressed are neither shown nor saved.
    EXPECT_TRUE(decide(false, true, false, true) != FetchBodyAction::Render);
    EXPECT_TRUE(decide(true, true, false, true) != FetchBodyAction::Download);
}

// stop_at_cap: the prefix is a success, nothing much past it is downloaded and
// the half-read connection is not pooled.
void TestStopAtCap(bool chunked)
{
    CacheRig rig;
    const std::string big(200000, 'q');
    std::string resp = "HTTP/1.1 200 OK\r\n";
    if (chunked)
        resp += "Transfer-Encoding: chunked\r\n\r\n30d40\r\n" + big + "\r\n0\r\n\r\n";
    else
        resp += "Content-Length: 200000\r\n\r\n" + big;
    rig.server.responses = {resp, resp};
    bool cached = false;
    EXPECT_EQ(rig.Fetch(1, &cached), std::string("<failed>")); // without it: BodyOverflow
    EXPECT_EQ(static_cast<int>(rig.res->error), static_cast<int>(HttpError::BodyOverflow));

    rig.server.bytes_read = 0;
    rig.spec->stop_at_cap = true;
    EXPECT_EQ(rig.Fetch(2, &cached), std::string(sizeof(rig.body), 'q'));
    EXPECT_TRUE(rig.res->body_truncated);
    EXPECT_FALSE(rig.res->body_framing_complete);
    EXPECT_TRUE(rig.server.bytes_read < 20000u);
    EXPECT_EQ(rig.pool->LiveCount(), 0u);
    EXPECT_EQ(rig.cache->LiveCount(), 0u);
}

void TestBodyExactlyAtCapIsComplete()
{
    CacheRig rig;
    const std::string full(sizeof(rig.body), 'q');
    rig.server.responses = {"HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(full.size()) + "\r\n\r\n" + full};
    rig.spec->stop_at_cap = true;
    bool cached = false;
    EXPECT_EQ(rig.Fetch(1, &cached), full);
    EXPECT_FALSE(rig.res->body_truncated);
    EXPECT_TRUE(rig.res->body_framing_complete);
}

void TestResultResetMatchesTheDefaults()
{
    static HttpResult defaults{};
    auto dirty = std::make_unique<HttpResult>();
    std::memset(static_cast<void*>(dirty.get()), 0xA5, sizeof(HttpResult));
    HttpResultReset(dirty.get());
    EXPECT_EQ(std::memcmp(dirty.get(), &defaults, sizeof(HttpResult)), 0);
}

// One byte every 29 s (the peer never trips the 30 s idle limit).
struct Trickle
{
    u64 now = 0;
    u64 next_byte = 2900;
    i64 Recv()
    {
        if (now + duetos::net::kStreamRecvPollTicks < next_byte)
        {
            now += duetos::net::kStreamRecvPollTicks;
            return duetos::net::kStreamRecvTimedOut;
        }
        now = next_byte;
        next_byte += 2900;
        return 1;
    }
};

void TestTricklingServerIsEnded()
{
    using namespace duetos::apps::browser;
    using namespace duetos::net;
    constexpr u64 kTask = 7;
    constexpr u64 kBudget = 6000;

    // The overall deadline ends it although every single read succeeds.
    FetchGuardTable guards;
    Trickle peer;
    u32 seq = 1;
    const auto outer = guards.Enter(kTask, peer.now, kBudget, seq);
    const auto stopped = [&] { return guards.Check(kTask, peer.now, seq) != FetchStop::None; };
    const auto recv = [&] { return peer.Recv(); };
    u32 reads = 0;
    i64 n = 0;
    while (reads < 1000u && (n = StreamRecvPolled(recv, stopped)) == 1)
        ++reads;
    EXPECT_EQ(n, kStreamRecvInterrupted);
    EXPECT_EQ(reads, 2u);
    EXPECT_TRUE(peer.now <= kBudget + kStreamRecvPollTicks);
    EXPECT_TRUE(guards.Check(kTask, peer.now, seq) == FetchStop::TimedOut);
    guards.Leave(outer);
    EXPECT_TRUE(guards.Check(kTask, peer.now, seq) == FetchStop::None);

    // Stop / logout in the middle of a wait is noticed within one poll.
    peer = Trickle{};
    const auto again = guards.Enter(kTask, peer.now, kBudget, seq);
    const auto stop_at_500 = [&]
    {
        if (peer.now >= 500u)
            seq = 2;
        return stopped();
    };
    EXPECT_EQ(StreamRecvPolled(recv, stop_at_500), kStreamRecvInterrupted);
    EXPECT_TRUE(peer.now <= 500u + kStreamRecvPollTicks);
    EXPECT_TRUE(guards.Check(kTask, peer.now, seq) == FetchStop::Cancelled);
    guards.Leave(again);

    // A silent peer still ends in a timeout, not in an endless poll.
    Trickle silent;
    silent.next_byte = ~0ull;
    EXPECT_EQ(StreamRecvPolled([&] { return silent.Recv(); }, [] { return false; }), kStreamRecvTimedOut);
    EXPECT_EQ(silent.now, kStreamRecvIdleTicks);
}

void TestGuardTable()
{
    using namespace duetos::apps::browser;
    FetchGuardTable t;
    // Nesting only ever tightens, and leaving restores the outer deadline.
    const auto nav = t.Enter(1, 100, 1000, 5);
    const auto icon = t.Enter(1, 200, 300, 6);
    EXPECT_TRUE(t.Check(1, 499, 5) == FetchStop::None);
    EXPECT_TRUE(t.Check(1, 500, 5) == FetchStop::TimedOut);
    EXPECT_TRUE(t.Check(1, 300, 6) == FetchStop::Cancelled); // the outer start point holds
    t.Leave(icon);
    EXPECT_TRUE(t.Check(1, 1099, 5) == FetchStop::None);
    const auto longer = t.Enter(1, 200, 100000, 5);
    EXPECT_TRUE(t.Check(1, 1100, 5) == FetchStop::TimedOut);
    t.Leave(longer);
    // Other tasks are never affected.
    EXPECT_TRUE(t.Check(2, 1u << 30, 99) == FetchStop::None);
    // A full table says so; leaving an unarmed entry is harmless.
    for (u64 task = 10; task < 10 + FetchGuardTable::kSlots - 1; ++task)
        EXPECT_TRUE(t.Enter(task, 0, 1, 0).slot != FetchGuardTable::kNoSlot);
    const auto none = t.Enter(99, 0, 1, 0);
    EXPECT_EQ(none.slot, FetchGuardTable::kNoSlot);
    t.Leave(none);
    t.Leave(nav);
    EXPECT_TRUE(t.Enter(99, 0, 1, 0).slot != FetchGuardTable::kNoSlot);
}

void TestHostOnce()
{
    duetos::net::HostOnceTable t{};
    EXPECT_TRUE(t.First("a.test"));
    EXPECT_FALSE(t.First("A.TEST"));
    EXPECT_TRUE(t.First("b.test"));
    EXPECT_TRUE(t.First(nullptr));
    EXPECT_FALSE(t.First(""));
    // Flooding the table never silences a host that was not reported.
    for (u32 i = 0; i < 100; ++i)
        (void)t.First(("h" + std::to_string(i)).c_str());
    EXPECT_TRUE(t.First("late.test"));
    EXPECT_FALSE(t.First("late.test"));
}

} // namespace

int main()
{
    TestOversizedContentTypeRefused();
    TestCriticalHeadersSurviveAFullTable();
    TestOversized304CacheControlDropsTheEntry();
    TestOversized200EvictsTheOldEntry();
    TestDecompressGoodBodies();
    TestDecompressRefusals();
    TestDecompressChecksTheTrailer();
    TestRenderOrSaveDecision();
    TestStopAtCap(/*chunked=*/false);
    TestStopAtCap(/*chunked=*/true);
    TestBodyExactlyAtCapIsComplete();
    TestResultResetMatchesTheDefaults();
    TestTricklingServerIsEnded();
    TestGuardTable();
    TestHostOnce();
    return duetos_host_test::finish_main("http_fetch_hardening");
}
