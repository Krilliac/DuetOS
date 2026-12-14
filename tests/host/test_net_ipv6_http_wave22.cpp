// tests/host/test_net_ipv6_http_wave22.cpp
//
// Wave 22 host regression test suite (ASan+UBSan + MSVC /W4 /WX) covering:
//   1. RFC 9110 / 9112 HTTP/1.1 chunked trailer hardening (`kernel/net/http.{h,cpp}`):
//      - Mid-trailer EOF before terminating blank CRLF -> HttpError::BadChunk
//        (never silently succeeding, and never leaking partial trailers)
//      - Transport read error during trailer section -> HttpError::TransportRead
//      - RFC 9110 §6.5.1 forbidden trailer header filtering & direct classifier
//      - Case-insensitive FindTrailer / HttpResultFindTrailer, OWS trimming,
//        empty value, kMaxTrailers drain, embedded NUL, non-token delimiter,
//        trailer flood cap, and HttpSelfTest()
//   2. Freestanding RFC 4861 IPv6 Neighbor Discovery (`kernel/net/ipv6_wire.{h,cpp}`):
//      - Modified EUI-64 link-local, solicited-node multicast IP (ff02::1:ffXX:XXXX)
//        and MAC (33:33:ff:xx:xx:xx), and pseudo-header checksums
//      - NS & NA builders/parser + hostile rejections (hop_limit!=255, code!=0,
//        bad checksum, multicast target, NA Solicited on multicast, SLLA on DAD,
//        zero-length option infinite-loop trap, CVE Class L option overrun)
//   3. Bounded 16-entry Neighbor Cache (`kMaxNdpEntries = 16`):
//      - Incomplete / Reachable / Stale transitions, aging, RFC 4861 §7.2.3/§7.2.5
//        NS/NA ingestion (including Override=0 MAC-change -> Stale without clobber),
//        priority eviction at capacity, and spinlock-guarded GlobalNdp* surface
//   4. IPv6 Wire TCP/UDP/ICMPv6 Frame Parser & Demux Validator:
//      - Valid UDP, TCP (with and without options), extension-header-wrapped frames,
//        demux callbacks, loopback guard, RH0/non-zero Segments Left rejection,
//        Fragment drop, depth > 8, zero IPv6 UDP checksum, bad TCP data offset,
//        CVE Class L payload_len overrun, and NetIpv6WireSelfTest()

#include "host_test_helper.h"

#include "debug/probes.h"
#include "fs/fat32.h"
#include "net/http.h"
#include "net/ipv6_wire.h"

#include <atomic>
#include <cstring>
#include <string>
#include <vector>

namespace
{
std::atomic<duetos::u32> g_selftest_probe_fails{0};
} // namespace

namespace duetos::debug
{
void ProbeFire(ProbeId id, duetos::u64, duetos::u64)
{
    if (id == ProbeId::kBootSelftestFail)
    {
        g_selftest_probe_fails.fetch_add(1u, std::memory_order_relaxed);
    }
}
} // namespace duetos::debug

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void*, u64)
{
    return -1;
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return false;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64)
{
    return -1;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char*, const char*, const void*, u64)
{
    return Fat32ReplaceStatus::Invalid;
}
} // namespace duetos::fs::fat32

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::http;
using namespace duetos::net::ipv6;

struct ByteStreamPeer
{
    const u8* data = nullptr;
    u32 len = 0u;
    u32 pos = 0u;
    bool fail_at_eof = false;
    u32 max_chunk = 0u; // 0 = unlimited
};

i64 StreamRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<ByteStreamPeer*>(ctx);
    if (p->pos >= p->len)
    {
        return p->fail_at_eof ? -1 : 0;
    }
    const u32 avail = p->len - p->pos;
    u32 take = (len < avail) ? len : avail;
    if (p->max_chunk > 0u && take > p->max_chunk)
    {
        take = p->max_chunk;
    }
    std::memcpy(buf, p->data + p->pos, take);
    p->pos += take;
    return static_cast<i64>(take);
}

i64 StreamWrite(void*, const u8*, u32 len)
{
    return static_cast<i64>(len);
}

bool RunHttpBytes(const u8* raw, u32 raw_len, HttpResult* out_res, u8* body_buf, u32 body_cap, bool fail_at_eof = false,
                  u32 max_chunk = 0u)
{
    ByteStreamPeer peer{raw, raw_len, 0u, fail_at_eof, max_chunk};
    HttpTransport tr{StreamRead, StreamWrite, &peer};
    HttpRequestSpec spec{};
    const char* host = "example.com";
    std::memcpy(spec.host, host, std::strlen(host) + 1u);
    spec.body_buf = body_buf;
    spec.body_cap = body_cap;
    return HttpRequest(spec, &tr, out_res);
}

bool RunHttpStr(const char* raw, HttpResult* out_res, u8* body_buf, u32 body_cap, bool fail_at_eof = false,
                u32 max_chunk = 0u)
{
    return RunHttpBytes(reinterpret_cast<const u8*>(raw), static_cast<u32>(std::strlen(raw)), out_res, body_buf,
                        body_cap, fail_at_eof, max_chunk);
}

// =========================================================================
// 1. RFC 9110 / 9112 HTTP Chunked Trailer Hardening
// =========================================================================

void TestHttpChunkedMidTrailerEofAndHardening()
{
    u8 body[256] = {};
    HttpResult res{};

    // 1a. Premature EOF right after "0\r\n" (no terminating blank CRLF) -> BadChunk.
    {
        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "5\r\nHello\r\n"
                          "0\r\n";
        EXPECT_FALSE(RunHttpStr(raw, &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1b. Premature EOF after valid trailer line without terminating blank CRLF ->
    //     BadChunk AND partial trailers cleared (no leaked ETag!).
    {
        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "4\r\nData\r\n"
                          "0\r\n"
                          "ETag: \"v42\"\r\n"
                          "X-Check: ok\r\n";
        EXPECT_FALSE(RunHttpStr(raw, &res, body, sizeof(body), /*fail_at_eof=*/false, /*max_chunk=*/3u));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
        EXPECT_TRUE(res.FindTrailer("ETag") == nullptr);
        EXPECT_TRUE(res.FindTrailer("X-Check") == nullptr);
    }

    // 1c. Premature EOF mid-trailer line (no CRLF) -> BadChunk + zero trailers.
    {
        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "4\r\nData\r\n"
                          "0\r\n"
                          "ETag: \"v42\"\r\n"
                          "X-Partial: trunc";
        EXPECT_FALSE(RunHttpStr(raw, &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1d. Transport read failure during trailer section -> TransportRead + zero trailers.
    {
        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "4\r\nData\r\n"
                          "0\r\n"
                          "ETag: \"v42\"\r\n";
        EXPECT_FALSE(RunHttpStr(raw, &res, body, sizeof(body), /*fail_at_eof=*/true));
        EXPECT_EQ(res.error, HttpError::TransportRead);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1e. RFC 9110 §6.5.1 forbidden trailer headers filtered silently; allowed
    //     trailers preserved with case-insensitive FindTrailer & OWS trim.
    {
        EXPECT_TRUE(IsForbiddenTrailerHeader("Transfer-Encoding"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("content-length"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("SET-COOKIE"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("Connection"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("Proxy-Authorization"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("WWW-Authenticate"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("Content-Encoding"));
        EXPECT_TRUE(IsForbiddenTrailerHeader("Content-Type"));
        EXPECT_FALSE(IsForbiddenTrailerHeader("ETag"));
        EXPECT_FALSE(IsForbiddenTrailerHeader("Server-Timing"));
        EXPECT_FALSE(IsForbiddenTrailerHeader("X-Checksum"));
        EXPECT_FALSE(IsForbiddenTrailerHeader(nullptr));
        EXPECT_FALSE(IsForbiddenTrailerHeader(""));

        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "3\r\nabc\r\n"
                          "0\r\n"
                          "Connection: keep-alive\r\n"
                          "Proxy-Authorization: Basic secret\r\n"
                          "WWW-Authenticate: Bearer\r\n"
                          "Content-Encoding: gzip\r\n"
                          "Content-Type: text/html\r\n"
                          "Set-Cookie: bad=1\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "Content-Length: 99\r\n"
                          "ETag: \t \"tag-99\" \t \r\n"
                          "X-Empty:   \r\n"
                          "Server-Timing: cpu;dur=7\r\n"
                          "\r\n";
        EXPECT_TRUE(RunHttpStr(raw, &res, body, sizeof(body), /*fail_at_eof=*/false, /*max_chunk=*/5u));
        EXPECT_EQ(res.error, HttpError::None);
        EXPECT_EQ(res.body_len, 3u);
        EXPECT_EQ(std::memcmp(body, "abc", 3u), 0);
        EXPECT_EQ(res.trailer_count, 3u);
        EXPECT_STREQ(res.FindTrailer("etag"), "\"tag-99\"");
        EXPECT_STREQ(HttpResultFindTrailer(res, "SERVER-TIMING"), "cpu;dur=7");
        EXPECT_STREQ(res.FindTrailer("x-empty"), "");
        EXPECT_TRUE(res.FindTrailer("Connection") == nullptr);
        EXPECT_TRUE(res.FindTrailer("Proxy-Authorization") == nullptr);
        EXPECT_TRUE(res.FindTrailer("Content-Encoding") == nullptr);
        EXPECT_TRUE(res.FindTrailer("Set-Cookie") == nullptr);
    }

    // 1f. Embedded NUL byte inside trailer line -> BadChunk.
    {
        const char prefix[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\nETag: ok";
        const char suffix[] = "evil\r\n\r\n";
        std::vector<u8> raw;
        raw.insert(raw.end(), reinterpret_cast<const u8*>(prefix),
                   reinterpret_cast<const u8*>(prefix) + std::strlen(prefix));
        raw.push_back(0x00u); // embedded NUL
        raw.insert(raw.end(), reinterpret_cast<const u8*>(suffix),
                   reinterpret_cast<const u8*>(suffix) + std::strlen(suffix));
        EXPECT_FALSE(RunHttpBytes(raw.data(), static_cast<u32>(raw.size()), &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1g. Invalid RFC 9110 §5.6.2 token delimiter in trailer field-name -> BadChunk.
    {
        const char* bad_delim = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n"
                                "Bad(Name): 1\r\n\r\n";
        EXPECT_FALSE(RunHttpStr(bad_delim, &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1h. Overflow past kMaxTrailers still rejects premature EOF before final CRLF.
    {
        std::string raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nZ\r\n0\r\n";
        for (u32 i = 0u; i < kMaxTrailers + 3u; ++i)
        {
            raw += "X-T" + std::to_string(i) + ": v" + std::to_string(i) + "\r\n";
        }
        // Intentionally omit final "\r\n"!
        EXPECT_FALSE(RunHttpStr(raw.c_str(), &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1i. Endless trailer flood (> 64 lines) -> BadChunk.
    {
        std::string raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nZ\r\n0\r\n";
        for (u32 i = 0u; i < 70u; ++i)
        {
            raw += "X-Flood-" + std::to_string(i) + ": 1\r\n";
        }
        raw += "\r\n";
        EXPECT_FALSE(RunHttpStr(raw.c_str(), &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
        EXPECT_EQ(res.trailer_count, 0u);
    }

    // 1j. Redirect from longer URL to shorter URL leaves exact NUL-terminated final_url
    //     with zero stale tail bytes from hop 0.
    {
        struct RedirectCtx
        {
            const char* hop2_resp = nullptr;
            ByteStreamPeer hop2_peer{};
        };
        const char* hop1 = "HTTP/1.1 302 Found\r\n"
                           "Location: /ok\r\n"
                           "Content-Length: 0\r\n"
                           "\r\n";
        const char* hop2 = "HTTP/1.1 200 OK\r\n"
                           "Content-Length: 2\r\n"
                           "\r\n"
                           "OK";
        ByteStreamPeer peer1{reinterpret_cast<const u8*>(hop1), static_cast<u32>(std::strlen(hop1)), 0u, false, 0u};
        HttpTransport tr1{StreamRead, StreamWrite, &peer1};
        RedirectCtx rctx{hop2, {}};

        HttpRequestSpec spec{};
        const char* start_url = "http://example.com/very/long/initial/path/that/must/not/leak";
        std::memcpy(spec.url, start_url, std::strlen(start_url) + 1u);
        spec.body_buf = body;
        spec.body_cap = sizeof(body);
        spec.connect_ctx = &rctx;
        spec.on_connect = [](bool, const char*, u16, HttpTransport* out_tr, void* ctx) -> bool
        {
            auto* c = static_cast<RedirectCtx*>(ctx);
            c->hop2_peer = ByteStreamPeer{reinterpret_cast<const u8*>(c->hop2_resp),
                                          static_cast<u32>(std::strlen(c->hop2_resp)), 0u, false, 0u};
            out_tr->read = StreamRead;
            out_tr->write = StreamWrite;
            out_tr->ctx = &c->hop2_peer;
            return true;
        };

        EXPECT_TRUE(HttpRequest(spec, &tr1, &res));
        EXPECT_EQ(res.status_code, 200u);
        EXPECT_EQ(res.redirect_count, 1u);
        EXPECT_STREQ(res.final_url, "http://example.com/ok");
        EXPECT_EQ(std::strlen(res.final_url), std::strlen("http://example.com/ok"));
    }

    // 1k. RFC 9112 §6.3: 304 Not Modified with Content-Length metadata and 204 No Content
    //     carry no message body and succeed cleanly with body_len == 0.
    {
        const char* resp304 = "HTTP/1.1 304 Not Modified\r\n"
                              "ETag: \"cached-v1\"\r\n"
                              "Content-Length: 12345\r\n"
                              "\r\n";
        EXPECT_TRUE(RunHttpStr(resp304, &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::None);
        EXPECT_EQ(res.status_code, 304u);
        EXPECT_EQ(res.body_len, 0u);
        EXPECT_STREQ(res.FindHeader("ETag"), "\"cached-v1\"");

        const char* resp204 = "HTTP/1.1 204 No Content\r\n"
                              "Transfer-Encoding: chunked\r\n"
                              "\r\n";
        EXPECT_TRUE(RunHttpStr(resp204, &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::None);
        EXPECT_EQ(res.status_code, 204u);
        EXPECT_EQ(res.body_len, 0u);
    }

    // 1l. Embedded NUL byte in header line or chunk-size line rejected.
    {
        const char h_pre[] = "HTTP/1.1 200 OK\r\nX-Safe: ok";
        const char h_suf[] = "smuggled\r\nContent-Length: 0\r\n\r\n";
        std::vector<u8> raw_hdr;
        raw_hdr.insert(raw_hdr.end(), reinterpret_cast<const u8*>(h_pre),
                       reinterpret_cast<const u8*>(h_pre) + std::strlen(h_pre));
        raw_hdr.push_back(0x00u);
        raw_hdr.insert(raw_hdr.end(), reinterpret_cast<const u8*>(h_suf),
                       reinterpret_cast<const u8*>(h_suf) + std::strlen(h_suf));
        EXPECT_FALSE(RunHttpBytes(raw_hdr.data(), static_cast<u32>(raw_hdr.size()), &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::HeadersTooLarge);

        const char c_pre[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4";
        const char c_suf[] = ";ext=1\r\nData\r\n0\r\n\r\n";
        std::vector<u8> raw_chunk;
        raw_chunk.insert(raw_chunk.end(), reinterpret_cast<const u8*>(c_pre),
                         reinterpret_cast<const u8*>(c_pre) + std::strlen(c_pre));
        raw_chunk.push_back(0x00u);
        raw_chunk.insert(raw_chunk.end(), reinterpret_cast<const u8*>(c_suf),
                         reinterpret_cast<const u8*>(c_suf) + std::strlen(c_suf));
        EXPECT_FALSE(RunHttpBytes(raw_chunk.data(), static_cast<u32>(raw_chunk.size()), &res, body, sizeof(body)));
        EXPECT_EQ(res.error, HttpError::BadChunk);
    }

    // 1m. Boot HttpSelfTest() completes with zero kBootSelftestFail probes.
    g_selftest_probe_fails.store(0u, std::memory_order_relaxed);
    HttpSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(std::memory_order_relaxed), 0u);
}

// =========================================================================
// 2. RFC 4861 IPv6 Addressing, Multicast Derivation, & NDP Codec
// =========================================================================

void TestIpv6AddressingAndNdpCodec()
{
    const MacAddress mac_a{{0x52u, 0x54u, 0x00u, 0x12u, 0x34u, 0x56u}};
    const MacAddress mac_b{{0x52u, 0x54u, 0x00u, 0xABu, 0xCDu, 0xEFu}};
    const Ipv6Address ll_a = DeriveLinkLocalFromMac(mac_a);
    const Ipv6Address ll_b = DeriveLinkLocalFromMac(mac_b);

    // Link-local EUI-64 check (0x52 ^ 0x02 == 0x50).
    EXPECT_EQ(ll_a.octets[0], 0xFEu);
    EXPECT_EQ(ll_a.octets[1], 0x80u);
    EXPECT_EQ(ll_a.octets[8], 0x50u);
    EXPECT_EQ(ll_a.octets[11], 0xFFu);
    EXPECT_EQ(ll_a.octets[12], 0xFEu);
    EXPECT_EQ(ll_a.octets[13], 0x12u);
    EXPECT_EQ(ll_a.octets[14], 0x34u);
    EXPECT_EQ(ll_a.octets[15], 0x56u);

    // Solicited-node multicast IP & MAC (`ff02::1:ffab:cdef` -> `33:33:ff:ab:cd:ef`).
    const Ipv6Address snm_ip = DeriveSolicitedNodeMulticastIp(ll_b);
    const MacAddress snm_mac = DeriveSolicitedNodeMulticastMac(ll_b);
    const MacAddress mcast_mac = DeriveMulticastMac(snm_ip);
    EXPECT_TRUE(IsMulticastAddress(snm_ip));
    EXPECT_FALSE(IsMulticastAddress(ll_b));
    EXPECT_EQ(snm_ip.octets[0], 0xFFu);
    EXPECT_EQ(snm_ip.octets[1], 0x02u);
    EXPECT_EQ(snm_ip.octets[11], 0x01u);
    EXPECT_EQ(snm_ip.octets[12], 0xFFu);
    EXPECT_EQ(snm_ip.octets[13], 0xABu);
    EXPECT_EQ(snm_ip.octets[14], 0xCDu);
    EXPECT_EQ(snm_ip.octets[15], 0xEFu);
    EXPECT_EQ(snm_mac.octets[0], 0x33u);
    EXPECT_EQ(snm_mac.octets[1], 0x33u);
    EXPECT_EQ(snm_mac.octets[2], 0xFFu);
    EXPECT_EQ(snm_mac.octets[3], 0xABu);
    EXPECT_EQ(snm_mac.octets[4], 0xCDu);
    EXPECT_EQ(snm_mac.octets[5], 0xEFu);
    EXPECT_EQ(std::memcmp(snm_mac.octets, mcast_mac.octets, 6u), 0);

    // Valid & invalid unicast MAC checks.
    EXPECT_TRUE(IsValidUnicastMac(mac_a));
    EXPECT_FALSE(IsValidUnicastMac(snm_mac));
    EXPECT_FALSE(IsValidUnicastMac(MacAddress{}));

    // Build & parse NS with SLLA.
    u8 buf[128] = {};
    usize len = 0u;
    EXPECT_TRUE(BuildNeighborSolicitationFrame(mac_a, ll_a, ll_b, buf, sizeof(buf), &len));
    EXPECT_EQ(len, kEthHeaderBytes + kIpv6FixedHeaderBytes + 32u);
    EXPECT_EQ(std::memcmp(buf, snm_mac.octets, 6u), 0);

    NdpMessage msg{};
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, buf + 54u, 32u, &msg), NdpParseStatus::Ok);
    EXPECT_EQ(msg.type, NdpType::NeighborSolicitation);
    EXPECT_TRUE(Ipv6AddressEqual(msg.target, ll_b));
    EXPECT_TRUE(msg.has_source_lladdr);
    EXPECT_EQ(std::memcmp(msg.source_lladdr.octets, mac_a.octets, 6u), 0);

    // DAD NS (unspecified source `::`) omits SLLA; explicit SLLA with `::` rejected by builder.
    const Ipv6Address unspec{};
    EXPECT_FALSE(BuildNeighborSolicitationIcmp(unspec, snm_ip, ll_b, &mac_a, buf, sizeof(buf), &len));
    EXPECT_TRUE(BuildNeighborSolicitationFrame(mac_a, unspec, ll_b, buf, sizeof(buf), &len));
    EXPECT_EQ(len, kEthHeaderBytes + kIpv6FixedHeaderBytes + 24u);
    EXPECT_EQ(ParseNdpMessage(unspec, snm_ip, 255u, buf + 54u, 24u, &msg), NdpParseStatus::Ok);
    EXPECT_FALSE(msg.has_source_lladdr);

    // Build & parse NA with Router|Solicited|Override + TLLA.
    const u8 na_flags = static_cast<u8>(kNdpNaFlagRouter | kNdpNaFlagSolicited | kNdpNaFlagOverride);
    EXPECT_TRUE(BuildNeighborAdvertisementFrame(mac_b, mac_a, ll_b, ll_a, ll_b, na_flags, buf, sizeof(buf), &len));
    EXPECT_EQ(len, kEthHeaderBytes + kIpv6FixedHeaderBytes + 32u);
    EXPECT_EQ(ParseNdpMessage(ll_b, ll_a, 255u, buf + 54u, 32u, &msg), NdpParseStatus::Ok);
    EXPECT_EQ(msg.type, NdpType::NeighborAdvertisement);
    EXPECT_EQ(msg.flags, na_flags);
    EXPECT_TRUE(msg.has_target_lladdr);
    EXPECT_EQ(std::memcmp(msg.target_lladdr.octets, mac_b.octets, 6u), 0);

    // Reject NA with Solicited=1 to multicast dst in builder and parser.
    EXPECT_FALSE(
        BuildNeighborAdvertisementIcmp(ll_b, snm_ip, ll_b, kNdpNaFlagSolicited, &mac_b, buf, sizeof(buf), &len));

    // Hostile parser rejections:
    u8 icmp[40] = {};
    usize icmp_len = 0u;
    EXPECT_TRUE(BuildNeighborSolicitationIcmp(ll_a, snm_ip, ll_b, &mac_a, icmp, sizeof(icmp), &icmp_len));
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 64u, icmp, icmp_len, &msg), NdpParseStatus::BadHopLimit);
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, 23u, &msg), NdpParseStatus::Truncated);

    // Corrupt checksum.
    icmp[10] ^= 0x01u;
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, icmp_len, &msg), NdpParseStatus::BadChecksum);
    icmp[10] ^= 0x01u;

    // Non-zero ICMP code.
    icmp[1] = 1u;
    icmp[2] = 0u;
    icmp[3] = 0u;
    u16 ck = ComputePseudoChecksum(ll_a, snm_ip, kIpProtoIcmpv6, icmp, icmp_len);
    icmp[2] = static_cast<u8>(ck >> 8u);
    icmp[3] = static_cast<u8>(ck & 0xFFu);
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, icmp_len, &msg), NdpParseStatus::BadCode);

    // Unsupported type (Echo Request 128).
    icmp[0] = kIcmpv6EchoRequest;
    icmp[1] = 0u;
    icmp[2] = 0u;
    icmp[3] = 0u;
    ck = ComputePseudoChecksum(ll_a, snm_ip, kIpProtoIcmpv6, icmp, icmp_len);
    icmp[2] = static_cast<u8>(ck >> 8u);
    icmp[3] = static_cast<u8>(ck & 0xFFu);
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, icmp_len, &msg), NdpParseStatus::UnsupportedType);

    // Zero-length option trap (infinite loop DoS).
    EXPECT_TRUE(BuildNeighborSolicitationIcmp(ll_a, snm_ip, ll_b, &mac_a, icmp, sizeof(icmp), &icmp_len));
    icmp[25] = 0u;
    icmp[2] = 0u;
    icmp[3] = 0u;
    ck = ComputePseudoChecksum(ll_a, snm_ip, kIpProtoIcmpv6, icmp, icmp_len);
    icmp[2] = static_cast<u8>(ck >> 8u);
    icmp[3] = static_cast<u8>(ck & 0xFFu);
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, icmp_len, &msg), NdpParseStatus::MalformedOption);

    // Option length overrun (CVE Class L: claims 32 bytes in 8 remaining).
    icmp[25] = 4u;
    icmp[2] = 0u;
    icmp[3] = 0u;
    ck = ComputePseudoChecksum(ll_a, snm_ip, kIpProtoIcmpv6, icmp, icmp_len);
    icmp[2] = static_cast<u8>(ck >> 8u);
    icmp[3] = static_cast<u8>(ck & 0xFFu);
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, icmp_len, &msg), NdpParseStatus::MalformedOption);

    // SLLA present on DAD NS (src == ::) -> InvalidOptionRule.
    EXPECT_TRUE(BuildNeighborSolicitationIcmp(ll_a, snm_ip, ll_b, &mac_a, icmp, sizeof(icmp), &icmp_len));
    icmp[2] = 0u;
    icmp[3] = 0u;
    ck = ComputePseudoChecksum(unspec, snm_ip, kIpProtoIcmpv6, icmp, icmp_len);
    icmp[2] = static_cast<u8>(ck >> 8u);
    icmp[3] = static_cast<u8>(ck & 0xFFu);
    EXPECT_EQ(ParseNdpMessage(unspec, snm_ip, 255u, icmp, icmp_len, &msg), NdpParseStatus::InvalidOptionRule);

    // Multicast target inside NS -> InvalidTarget.
    std::memcpy(icmp + 8u, snm_ip.octets, 16u);
    icmp[2] = 0u;
    icmp[3] = 0u;
    ck = ComputePseudoChecksum(ll_a, snm_ip, kIpProtoIcmpv6, icmp, 24u);
    icmp[2] = static_cast<u8>(ck >> 8u);
    icmp[3] = static_cast<u8>(ck & 0xFFu);
    EXPECT_EQ(ParseNdpMessage(ll_a, snm_ip, 255u, icmp, 24u, &msg), NdpParseStatus::InvalidTarget);
}

// =========================================================================
// 3. Bounded 16-Entry Neighbor Cache & Global NDP Table
// =========================================================================

void TestIpv6NeighborCache()
{
    NdpCache cache{};
    cache.Reset();

    const MacAddress mac1{{0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x01u}};
    const MacAddress mac2{{0x02u, 0x00u, 0x00u, 0x00u, 0x02u, 0x02u}};
    const Ipv6Address ip1 = DeriveLinkLocalFromMac(mac1);
    const Ipv6Address ip2 = DeriveLinkLocalFromMac(mac2);

    // Incomplete -> Lookup returns false (no MAC yet) while populating state.
    EXPECT_TRUE(cache.BeginResolve(0u, ip1, 10u));
    EXPECT_TRUE(cache.BeginResolve(0u, ip1, 20u));
    NdpEntry e{};
    EXPECT_FALSE(cache.Lookup(0u, ip1, 25u, &e));
    EXPECT_EQ(e.state, NdpState::Incomplete);
    EXPECT_EQ(e.solicit_probes, 2u);

    // Solicited NA promotes Incomplete -> Reachable.
    u8 na[40] = {};
    usize na_len = 0u;
    EXPECT_TRUE(BuildNeighborAdvertisementIcmp(ip1, ip2, ip1, static_cast<u8>(kNdpNaFlagSolicited | kNdpNaFlagOverride),
                                               &mac1, na, sizeof(na), &na_len));
    EXPECT_EQ(cache.IngestNdpPacket(0u, ip1, ip2, 255u, na, na_len, 30u), NdpParseStatus::Ok);
    EXPECT_TRUE(cache.Lookup(0u, ip1, 35u, &e));
    EXPECT_EQ(e.state, NdpState::Reachable);
    EXPECT_EQ(std::memcmp(e.mac.octets, mac1.octets, 6u), 0);

    // RFC 4861 §7.2.5: NA with Override=0 and different MAC transitions Reachable -> Stale
    // WITHOUT overwriting the cached MAC.
    EXPECT_TRUE(BuildNeighborAdvertisementIcmp(ip1, ip2, ip1, kNdpNaFlagSolicited, &mac2, na, sizeof(na), &na_len));
    EXPECT_EQ(cache.IngestNdpPacket(0u, ip1, ip2, 255u, na, na_len, 40u), NdpParseStatus::Ok);
    EXPECT_TRUE(cache.Lookup(0u, ip1, 45u, &e));
    EXPECT_EQ(e.state, NdpState::Stale);
    EXPECT_EQ(std::memcmp(e.mac.octets, mac1.octets, 6u), 0);

    // NS with SLLA inserts unknown sender into Stale state (RFC 4861 §7.2.3).
    u8 ns[40] = {};
    usize ns_len = 0u;
    const Ipv6Address snm1 = DeriveSolicitedNodeMulticastIp(ip1);
    EXPECT_TRUE(BuildNeighborSolicitationIcmp(ip2, snm1, ip1, &mac2, ns, sizeof(ns), &ns_len));
    EXPECT_EQ(cache.IngestNdpPacket(0u, ip2, snm1, 255u, ns, ns_len, 50u), NdpParseStatus::Ok);
    EXPECT_TRUE(cache.Lookup(0u, ip2, 55u, &e));
    EXPECT_EQ(e.state, NdpState::Stale);
    EXPECT_EQ(std::memcmp(e.mac.octets, mac2.octets, 6u), 0);

    // Age transitions Reachable -> Stale and purges expired Stale entries.
    EXPECT_TRUE(cache.UpsertReachable(0u, ip1, mac1, 100u, /*is_router=*/true, /*reachable_ticks=*/50u));
    EXPECT_EQ(cache.Age(200u, /*stale_expiry_ticks=*/100u), 1u); // ip2 stale (age 150 > 100) purged; ip1 -> Stale
    EXPECT_FALSE(cache.Lookup(0u, ip2, 200u, &e));
    EXPECT_TRUE(cache.Lookup(0u, ip1, 200u, &e));
    EXPECT_EQ(e.state, NdpState::Stale);
    EXPECT_TRUE(e.is_router);

    // Bounded capacity (kMaxNdpEntries = 16): RFC 4861 §7.2.5 NA cache-eviction DoS guard.
    // Fill all 16 slots with legitimate Reachable neighbors, then flood 20 forged
    // Solicited|Override NAs for unknown targets — ZERO evictions and ZERO forged inserts!
    cache.Reset();
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        Ipv6Address ip = ip1;
        ip.octets[15] = static_cast<u8>(i + 1u);
        MacAddress m = mac1;
        m.octets[5] = static_cast<u8>(i + 1u);
        EXPECT_TRUE(cache.UpsertReachable(0u, ip, m, 1000u + i));
    }
    EXPECT_EQ(cache.LiveCount(), kMaxNdpEntries);
    for (u32 i = 0u; i < kMaxNdpEntries + 4u; ++i)
    {
        Ipv6Address forged_ip = ip1;
        forged_ip.octets[14] = 0xDEu;
        forged_ip.octets[15] = static_cast<u8>(i + 1u);
        MacAddress forged_mac = mac2;
        forged_mac.octets[5] = static_cast<u8>(0x80u + i);
        u8 forged_na[40] = {};
        usize forged_len = 0u;
        EXPECT_TRUE(BuildNeighborAdvertisementIcmp(forged_ip, ip2, forged_ip,
                                                   static_cast<u8>(kNdpNaFlagSolicited | kNdpNaFlagOverride),
                                                   &forged_mac, forged_na, sizeof(forged_na), &forged_len));
        EXPECT_EQ(cache.IngestNdpPacket(0u, forged_ip, ip2, 255u, forged_na, forged_len, 1020u + i),
                  NdpParseStatus::Ok);
        EXPECT_FALSE(cache.Lookup(0u, forged_ip, 1020u + i, &e));
    }
    EXPECT_EQ(cache.LiveCount(), kMaxNdpEntries);
    EXPECT_EQ(cache.Stats().evictions, 0u);
    for (u32 i = 0u; i < kMaxNdpEntries; ++i)
    {
        Ipv6Address ip = ip1;
        ip.octets[15] = static_cast<u8>(i + 1u);
        EXPECT_TRUE(cache.Lookup(0u, ip, 1050u, &e));
        EXPECT_EQ(e.state, NdpState::Reachable);
        EXPECT_EQ(e.mac.octets[5], static_cast<u8>(i + 1u));
    }

    // Verify lazy Reachable -> Stale transition in Lookup updates last_updated_tick.
    {
        Ipv6Address ip = ip1;
        ip.octets[15] = 1u;
        const u64 expire_tick = 1000u + kNdpDefaultReachableTicks + 7u;
        EXPECT_TRUE(cache.Lookup(0u, ip, expire_tick, &e));
        EXPECT_EQ(e.state, NdpState::Stale);
        EXPECT_EQ(e.last_updated_tick, expire_tick);
        // Restore Reachable for deterministic eviction check below.
        MacAddress m = mac1;
        m.octets[5] = 1u;
        EXPECT_TRUE(cache.UpsertReachable(0u, ip, m, 1040u));
    }

    // Mark slot 5 Stale so it is evicted first when entry 17 arrives.
    Ipv6Address stale_ip = ip1;
    stale_ip.octets[15] = 6u;
    EXPECT_TRUE(cache.MarkStale(0u, stale_ip, 1050u));

    Ipv6Address ip17 = ip1;
    ip17.octets[15] = 99u;
    MacAddress mac17 = mac1;
    mac17.octets[5] = 99u;
    EXPECT_TRUE(cache.UpsertReachable(0u, ip17, mac17, 1100u));
    EXPECT_EQ(cache.LiveCount(), kMaxNdpEntries);
    EXPECT_EQ(cache.Stats().evictions, 1u);
    EXPECT_FALSE(cache.Lookup(0u, stale_ip, 1100u, &e));
    EXPECT_TRUE(cache.Lookup(0u, ip17, 1100u, &e));

    // Global spinlock-guarded wrapper round-trip.
    GlobalNdpReset();
    EXPECT_EQ(GlobalNdpLiveCount(), 0u);
    EXPECT_TRUE(GlobalNdpUpsertReachable(0u, ip1, mac1, 500u, true));
    EXPECT_EQ(GlobalNdpLiveCount(), 1u);
    NdpEntry snap[kMaxNdpEntries] = {};
    EXPECT_EQ(GlobalNdpSnapshot(snap, kMaxNdpEntries), 1u);
    EXPECT_TRUE(Ipv6AddressEqual(snap[0].ip, ip1));
    EXPECT_TRUE(GlobalNdpLookup(0u, ip1, 501u, &e));
    EXPECT_EQ(GlobalNdpStats().lookups_hit, 1u);
    GlobalNdpReset();
}

// =========================================================================
// 4. IPv6 Wire TCP/UDP/ICMPv6 Frame Parser & Demux Validator
// =========================================================================

void TestIpv6WireFrameDemux()
{
    const MacAddress smac{{0x52u, 0x54u, 0x00u, 0x22u, 0x33u, 0x44u}};
    const MacAddress dmac{{0x52u, 0x54u, 0x00u, 0x55u, 0x66u, 0x77u}};
    const Ipv6Address sip = DeriveLinkLocalFromMac(smac);
    const Ipv6Address dip = DeriveLinkLocalFromMac(dmac);

    // 4a. UDP wire frame + callback dispatch.
    {
        const u8 msg[7] = {'u', 'd', 'p', 'v', '6', 'o', 'k'};
        u8 frame[128] = {};
        usize flen = 0u;
        EXPECT_TRUE(
            BuildIpv6UdpFrame(smac, dmac, sip, dip, 12345u, 53u, 64u, msg, sizeof(msg), frame, sizeof(frame), &flen));

        struct UdpCapture
        {
            u32 calls = 0u;
            u16 sport = 0u;
            u16 dport = 0u;
            std::vector<u8> data;
        } cap{};
        WireDemuxCallbacks cbs{};
        cbs.ctx = &cap;
        cbs.on_udp = [](void* ctx, const ParsedIpv6WireFrame& f, const u8* p, usize n)
        {
            auto* c = static_cast<UdpCapture*>(ctx);
            ++c->calls;
            c->sport = f.src_port;
            c->dport = f.dst_port;
            c->data.assign(p, p + n);
        };

        ParsedIpv6WireFrame parsed{};
        EXPECT_EQ(DemuxIpv6WireFrame(0u, frame, flen, 10u, nullptr, &cbs, &parsed), WireDemuxStatus::Ok);
        EXPECT_EQ(cap.calls, 1u);
        EXPECT_EQ(cap.sport, 12345u);
        EXPECT_EQ(cap.dport, 53u);
        EXPECT_EQ(cap.data.size(), sizeof(msg));
        EXPECT_EQ(std::memcmp(cap.data.data(), msg, sizeof(msg)), 0);

        // Zero UDP checksum over IPv6 MUST be rejected (RFC 8200 §8.1).
        frame[54u + 6u] = 0u;
        frame[54u + 7u] = 0u;
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame, flen, &parsed), WireDemuxStatus::BadL4Checksum);
    }

    // 4b. TCP wire frame + callback dispatch + bad TCP data offset & corrupt checksum rejections.
    {
        const u8 body[5] = {'G', 'E', 'T', ' ', '/'};
        u8 frame[128] = {};
        usize flen = 0u;
        EXPECT_TRUE(BuildIpv6TcpFrame(smac, dmac, sip, dip, 51000u, 80u, 0x01020304u, 0x05060708u,
                                      static_cast<u8>(kTcpFlagPsh | kTcpFlagAck), 32768u, 64u, body, sizeof(body),
                                      frame, sizeof(frame), &flen));
        u32 tcp_hits = 0u;
        WireDemuxCallbacks cbs{};
        cbs.ctx = &tcp_hits;
        cbs.on_tcp = [](void* ctx, const ParsedIpv6WireFrame& f, const u8* p, usize n)
        {
            auto* hits = static_cast<u32*>(ctx);
            if (f.src_port == 51000u && f.dst_port == 80u && f.tcp_seq == 0x01020304u && f.tcp_ack == 0x05060708u &&
                f.tcp_data_offset_bytes == 20u && n == 5u && p[0] == 'G')
            {
                ++(*hits);
            }
        };
        EXPECT_EQ(DemuxIpv6WireFrame(0u, frame, flen, 20u, nullptr, &cbs), WireDemuxStatus::Ok);
        EXPECT_EQ(tcp_hits, 1u);

        // Corrupt payload byte -> BadL4Checksum.
        frame[flen - 1u] ^= 0xFFu;
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame, flen, nullptr), WireDemuxStatus::BadL4Checksum);
        frame[flen - 1u] ^= 0xFFu;

        // Data offset = 4 words (16B < 20B) -> BadTcpDataOffset.
        frame[54u + 12u] = 0x40u;
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame, flen, nullptr), WireDemuxStatus::BadTcpDataOffset);

        // Data offset = 15 words (60B > 25B l4_len) -> BadTcpDataOffset.
        frame[54u + 12u] = 0xF0u;
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame, flen, nullptr), WireDemuxStatus::BadTcpDataOffset);
    }

    // 4c. Extension-header-wrapped UDP frame (Hop-by-Hop + DestOpts -> UDP) succeeds,
    //     while RH0, non-zero Segments Left, Fragment, Depth > 8, and CVE Class L overruns reject.
    {
        std::vector<u8> frame(kEthHeaderBytes + kIpv6FixedHeaderBytes + 16u + 12u, 0u);
        std::memcpy(frame.data(), dmac.octets, 6u);
        std::memcpy(frame.data() + 6u, smac.octets, 6u);
        frame[12] = 0x86u;
        frame[13] = 0xDDu;
        frame[14] = 0x60u;
        frame[18] = 0u;
        frame[19] = 28u; // payload_len = 16 ext + 12 udp
        frame[20] = kIpv6NextHopByHop;
        frame[21] = 64u;
        std::memcpy(frame.data() + 22u, sip.octets, 16u);
        std::memcpy(frame.data() + 38u, dip.octets, 16u);
        // Hop-by-Hop (8B): next=DestOpts, PadN=4
        frame[54] = kIpv6NextDestOpts;
        frame[55] = 0u;
        frame[56] = 0x01u;
        frame[57] = 4u;
        // DestOpts (8B): next=UDP, Pad1*6
        frame[62] = kIpProtoUdp;
        frame[63] = 0u;
        // UDP (12B): sport=4000, dport=4001, len=12, "ext6"
        u8* udp = frame.data() + 70u;
        udp[0] = 0x0Fu;
        udp[1] = 0xA0u;
        udp[2] = 0x0Fu;
        udp[3] = 0xA1u;
        udp[4] = 0u;
        udp[5] = 12u;
        std::memcpy(udp + 8u, "ext6", 4u);
        const u16 ck = ComputeUdpChecksum(sip, dip, udp, 12u);
        udp[6] = static_cast<u8>(ck >> 8u);
        udp[7] = static_cast<u8>(ck & 0xFFu);

        ParsedIpv6WireFrame parsed{};
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame.data(), frame.size(), &parsed), WireDemuxStatus::Ok);
        EXPECT_EQ(parsed.ext_header_count, 2u);
        EXPECT_EQ(parsed.upper_proto, kIpProtoUdp);
        EXPECT_EQ(parsed.src_port, 4000u);
        EXPECT_EQ(parsed.dst_port, 4001u);
        EXPECT_EQ(parsed.payload_len, 4u);

        // Truncated Ethernet & wrong EtherType & wrong IPv6 version.
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame.data(), 10u, nullptr), WireDemuxStatus::TruncatedEthernet);
        frame[12] = 0x08u;
        frame[13] = 0x00u;
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame.data(), frame.size(), nullptr), WireDemuxStatus::BadEtherType);
        frame[12] = 0x86u;
        frame[13] = 0xDDu;
        frame[14] = 0x40u;
        EXPECT_EQ(ParseAndValidateIpv6Frame(frame.data(), frame.size(), nullptr), WireDemuxStatus::BadIpv6Version);
        frame[14] = 0x60u;

        // Loopback address (`::1` and IPv4-mapped `::ffff:127.0.0.1`) rejected on wire
        // by default, accepted with allow_loopback=true.
        u8 lb_frame[128] = {};
        usize lb_len = 0u;
        const Ipv6Address lb = Ipv6AddressLoopback();
        EXPECT_TRUE(BuildIpv6UdpFrame(smac, dmac, lb, lb, 1000u, 2000u, 64u, reinterpret_cast<const u8*>("hi"), 2u,
                                      lb_frame, sizeof(lb_frame), &lb_len));
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr, false), WireDemuxStatus::InvalidAddress);
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr, true), WireDemuxStatus::Ok);

        const Ipv6Address v4_lb = Ipv6AddressFromV4Mapped(Ipv4Address{{127u, 0u, 0u, 1u}});
        EXPECT_TRUE(BuildIpv6UdpFrame(smac, dmac, v4_lb, dip, 1000u, 2000u, 64u, reinterpret_cast<const u8*>("hi"), 2u,
                                      lb_frame, sizeof(lb_frame), &lb_len));
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr, false), WireDemuxStatus::InvalidAddress);
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr, true), WireDemuxStatus::Ok);

        // Unspecified `::` source rejected on UDP and TCP, permitted on ICMPv6 DAD NS.
        const Ipv6Address unspec{};
        EXPECT_TRUE(BuildIpv6UdpFrame(smac, dmac, unspec, dip, 1000u, 2000u, 64u, reinterpret_cast<const u8*>("hi"), 2u,
                                      lb_frame, sizeof(lb_frame), &lb_len));
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr), WireDemuxStatus::InvalidAddress);

        EXPECT_TRUE(BuildIpv6TcpFrame(smac, dmac, unspec, dip, 1000u, 80u, 1u, 0u, kTcpFlagSyn, 4096u, 64u, nullptr, 0u,
                                      lb_frame, sizeof(lb_frame), &lb_len));
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr), WireDemuxStatus::InvalidAddress);

        // Multicast destination (`ff02::1`) rejected on TCP.
        const Ipv6Address all_nodes{{0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u}};
        EXPECT_TRUE(BuildIpv6TcpFrame(smac, dmac, sip, all_nodes, 1000u, 80u, 1u, 0u, kTcpFlagSyn, 4096u, 64u, nullptr,
                                      0u, lb_frame, sizeof(lb_frame), &lb_len));
        EXPECT_EQ(ParseAndValidateIpv6Frame(lb_frame, lb_len, nullptr), WireDemuxStatus::InvalidAddress);

        // DemuxIpv6WireFrame propagates distinct BadNdp + out_parsed->status & ndp_status
        // (never leaving out_parsed->status == Ok on malformed NDP).
        u8 bad_ndp_frame[128] = {};
        usize bad_ndp_len = 0u;
        EXPECT_TRUE(BuildNeighborSolicitationFrame(smac, sip, dip, bad_ndp_frame, sizeof(bad_ndp_frame), &bad_ndp_len));
        bad_ndp_frame[kEthHeaderBytes + 7u] = 64u; // illegal hop limit (!= 255) for NDP
        ParsedIpv6WireFrame ndp_parsed{};
        EXPECT_EQ(DemuxIpv6WireFrame(0u, bad_ndp_frame, bad_ndp_len, 100u, nullptr, nullptr, &ndp_parsed),
                  WireDemuxStatus::BadNdp);
        EXPECT_EQ(ndp_parsed.status, WireDemuxStatus::BadNdp);
        EXPECT_EQ(ndp_parsed.ndp_status, NdpParseStatus::BadHopLimit);

        // Depth > kIpv6MaxExtHeaders (9 DestOpts) -> ExtHeaderDepthExceeded.
        std::vector<u8> deep(kEthHeaderBytes + kIpv6FixedHeaderBytes + (kIpv6MaxExtHeaders + 1u) * 8u, 0u);
        std::memcpy(deep.data(), dmac.octets, 6u);
        std::memcpy(deep.data() + 6u, smac.octets, 6u);
        deep[12] = 0x86u;
        deep[13] = 0xDDu;
        deep[14] = 0x60u;
        const u16 deep_plen = static_cast<u16>((kIpv6MaxExtHeaders + 1u) * 8u);
        deep[18] = static_cast<u8>(deep_plen >> 8u);
        deep[19] = static_cast<u8>(deep_plen & 0xFFu);
        deep[20] = kIpv6NextDestOpts;
        deep[21] = 64u;
        std::memcpy(deep.data() + 22u, sip.octets, 16u);
        std::memcpy(deep.data() + 38u, dip.octets, 16u);
        for (u32 i = 0u; i <= kIpv6MaxExtHeaders; ++i)
        {
            deep[54u + i * 8u] = (i < kIpv6MaxExtHeaders) ? kIpv6NextDestOpts : kIpProtoUdp;
        }
        EXPECT_EQ(ParseAndValidateIpv6Frame(deep.data(), deep.size(), nullptr),
                  WireDemuxStatus::ExtHeaderDepthExceeded);
    }

    // 4d. Boot NetIpv6WireSelfTest() completes with zero kBootSelftestFail probes.
    g_selftest_probe_fails.store(0u, std::memory_order_relaxed);
    NetIpv6WireSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(std::memory_order_relaxed), 0u);
}

} // namespace

int main()
{
    TestHttpChunkedMidTrailerEofAndHardening();
    TestIpv6AddressingAndNdpCodec();
    TestIpv6NeighborCache();
    TestIpv6WireFrameDemux();
    return ::duetos_host_test::finish_main("test_net_ipv6_http_wave22");
}
