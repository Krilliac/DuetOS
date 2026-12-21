// L14: HTTP/1.1 chunk-size ceiling (kMaxChunkSize, kernel/net/http.cpp).
//
// ReadChunkedBody refuses a chunk-size line above 16 MiB while it parses
// the hex digits, before any chunk data is read. fuzz_http cannot see a
// dropped guard (the body is bounded by the caller's cap/sink and nothing
// allocates per chunk), and HttpSelfTest's "FFFFFFFF" case still ends in
// BadChunk at EOF without it, so these cases pin the guard directly:
//   - over the ceiling: refused with zero bytes delivered to the sink;
//   - a size above 4 GiB must not be truncated to u32 and framed as a
//     small chunk (that would be a body/framing desync);
//   - exactly 16 MiB is still accepted as a size (bytes reach the sink).

#include "debug/probes.h"
#include "host_test_helper.h"
#include "net/http.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::net::http;

struct CannedPeer
{
    const std::string* resp = nullptr;
    usize off = 0;
};

i64 PeerRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<CannedPeer*>(ctx);
    const usize total = p->resp->size();
    if (p->off >= total)
        return 0;
    const usize avail = total - p->off;
    const usize take = (len < avail) ? len : avail;
    std::memcpy(buf, p->resp->data() + p->off, take);
    p->off += take;
    return static_cast<i64>(take);
}

i64 PeerWrite(void*, const u8*, u32 len)
{
    return static_cast<i64>(len);
}

bool CountSink(const u8*, u32 len, void* ctx)
{
    *static_cast<u64*>(ctx) += len;
    return true;
}

bool Run(const std::string& raw, HttpResult* res, u64* sunk)
{
    CannedPeer peer{&raw, 0};
    HttpTransport tr{PeerRead, PeerWrite, &peer};
    HttpRequestSpec spec{};
    std::strcpy(spec.url, "http://example.com/x");
    *sunk = 0;
    spec.body_sink = CountSink;
    spec.sink_ctx = sunk;
    return HttpRequest(spec, &tr, res);
}

std::string Chunked(const char* size_line, usize data_bytes, bool terminate)
{
    std::string s = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    s += size_line;
    s += "\r\n";
    s.append(data_bytes, 'A');
    if (terminate)
        s += "\r\n0\r\n\r\n";
    return s;
}

void TestChunkCap()
{
    HttpResult res{};
    u64 sunk = 0;

    // 1. One byte over 16 MiB: refused before any data reaches the sink.
    EXPECT_FALSE(Run(Chunked("1000001", 64u, false), &res, &sunk));
    EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::BadChunk));
    EXPECT_EQ(sunk, 0ull);

    // 2. 4 GiB + 64 followed by 64 bytes and a valid terminator: without
    // the ceiling the size truncates to u32 (64) and the response parses
    // as a complete 64-byte body.
    res = HttpResult{};
    EXPECT_FALSE(Run(Chunked("100000040", 64u, true), &res, &sunk));
    EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::BadChunk));
    EXPECT_EQ(sunk, 0ull);

    // 3. Exactly 16 MiB is a legal size: the 64 bytes that arrive are
    // delivered, then EOF mid-chunk fails the response.
    res = HttpResult{};
    EXPECT_FALSE(Run(Chunked("1000000", 64u, false), &res, &sunk));
    EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::BadChunk));
    EXPECT_EQ(sunk, 64ull);

    // 4. Control: a small chunk still parses.
    res = HttpResult{};
    EXPECT_TRUE(Run(Chunked("40", 64u, true), &res, &sunk));
    EXPECT_EQ(sunk, 64ull);

    // 5. RFC 9112 §7.1.1: optional BWS after hex digits before CRLF or ';ext'
    // is accepted, while non-hex garbage after BWS is rejected.
    res = HttpResult{};
    EXPECT_TRUE(Run(Chunked("40  ", 64u, true), &res, &sunk));
    EXPECT_EQ(sunk, 64ull);

    res = HttpResult{};
    EXPECT_TRUE(Run(Chunked("40 \t;ext=1", 64u, true), &res, &sunk));
    EXPECT_EQ(sunk, 64ull);

    res = HttpResult{};
    EXPECT_FALSE(Run(Chunked("4 0", 64u, true), &res, &sunk));
    EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::BadChunk));

    // 6. Discarding sink keeps the buffered prefix and reports body_truncated
    // cleanly instead of failing with BodyOverflow.
    {
        std::string large = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        large.append(100u, 'Z');
        CannedPeer peer{&large, 0u};
        HttpTransport tr{PeerRead, PeerWrite, &peer};
        HttpRequestSpec spec{};
        std::strcpy(spec.url, "http://example.com/big");
        u8 prefix[16] = {};
        u64 extra = 0u;
        spec.body_buf = prefix;
        spec.body_cap = sizeof(prefix);
        spec.body_sink = CountSink;
        spec.sink_ctx = &extra;
        res = HttpResult{};
        EXPECT_TRUE(HttpRequest(spec, &tr, &res));
        EXPECT_TRUE(res.body_truncated);
        EXPECT_EQ(res.body_len, 16u);
        EXPECT_EQ(extra, 84ull);
        EXPECT_EQ(prefix[0], static_cast<u8>('Z'));
        EXPECT_EQ(prefix[15], static_cast<u8>('Z'));
    }
}

} // namespace

int main()
{
    TestChunkCap();
    return duetos_host_test::finish_main("http_chunk_cap_l14");
}
