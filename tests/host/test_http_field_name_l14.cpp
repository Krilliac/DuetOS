// L14: HTTP/1.1 response field-names must be RFC 9110 tokens.
//
// RFC 9112 5.1: no whitespace is allowed between a field-name and the
// colon, and a name containing a non-token byte is invalid. Storing
// "Content-Length " verbatim hides a smuggled "Transfer-Encoding :" from
// the case-insensitive framing lookups, so the response must fail closed.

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
    const char* resp = nullptr;
    u32 resp_len = 0;
    u32 off = 0;
    std::string captured_req{};
};

i64 PeerRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<CannedPeer*>(ctx);
    const u32 total = (p->resp_len > 0u) ? p->resp_len : static_cast<u32>(std::strlen(p->resp));
    if (p->off >= total)
        return 0;
    const u32 avail = total - p->off;
    const u32 take = (len < avail) ? len : avail;
    std::memcpy(buf, p->resp + p->off, take);
    p->off += take;
    return static_cast<i64>(take);
}

i64 PeerWrite(void* ctx, const u8* buf, u32 len)
{
    if (ctx != nullptr && buf != nullptr && len > 0u)
    {
        auto* p = static_cast<CannedPeer*>(ctx);
        p->captured_req.append(reinterpret_cast<const char*>(buf), len);
    }
    return static_cast<i64>(len);
}

bool Run(const char* raw, HttpResult* res, u32 raw_len = 0u, std::string* captured_out = nullptr,
         HttpSetCookie cookie_cb = nullptr, void* cookie_ctx = nullptr)
{
    CannedPeer peer{raw, raw_len, 0u, {}};
    HttpTransport tr{PeerRead, PeerWrite, &peer};
    HttpRequestSpec spec{};
    std::strcpy(spec.url, "http://example.com/x");
    static u8 body[256];
    spec.body_buf = body;
    spec.body_cap = sizeof(body);
    spec.on_set_cookie = cookie_cb;
    spec.cookie_ctx = cookie_ctx;
    const bool ok = HttpRequest(spec, &tr, res);
    if (captured_out != nullptr)
        *captured_out = peer.captured_req;
    return ok;
}

void TestFieldNames()
{
    HttpResult res{};

    // 1. Whitespace before the colon.
    EXPECT_FALSE(Run("HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello", &res));
    EXPECT_NE(static_cast<int>(res.error), static_cast<int>(HttpError::None));

    // 2. A hidden Transfer-Encoding must not slip past framing.
    res = HttpResult{};
    EXPECT_FALSE(Run("HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\nContent-Length: 3\r\n\r\nabc", &res));
    EXPECT_NE(static_cast<int>(res.error), static_cast<int>(HttpError::None));

    // 3. Space inside the name.
    res = HttpResult{};
    EXPECT_FALSE(Run("HTTP/1.1 200 OK\r\nX Y: z\r\nContent-Length: 0\r\n\r\n", &res));
    EXPECT_NE(static_cast<int>(res.error), static_cast<int>(HttpError::None));

    // 4. Chunked trailer with a non-token name.
    res = HttpResult{};
    EXPECT_FALSE(Run("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\nBad Name: v\r\n\r\n", &res));
    EXPECT_NE(static_cast<int>(res.error), static_cast<int>(HttpError::None));

    // 4b. A tab inside the name is not a token either.
    res = HttpResult{};
    EXPECT_FALSE(Run("HTTP/1.1 200 OK\r\nX\tY: z\r\nContent-Length: 0\r\n\r\n", &res));

    // 4c. obs-fold (RFC 9112 5.2) is refused, not unfolded (GAP in
    // ParseHeaderLine). Pin the fail-closed behaviour so a change to it is
    // deliberate: a continuation line must not be stored or ignored.
    res = HttpResult{};
    EXPECT_FALSE(Run("HTTP/1.1 200 OK\r\nX-A: 1\r\n  2\r\nContent-Length: 0\r\n\r\n", &res));
    EXPECT_NE(static_cast<int>(res.error), static_cast<int>(HttpError::None));

    // 5. A well-formed custom header still works.
    res = HttpResult{};
    EXPECT_TRUE(Run("HTTP/1.1 200 OK\r\nX-Ok: 1\r\nContent-Length: 2\r\n\r\nhi", &res));
    EXPECT_EQ(res.status_code, 200u);
    const char* v = res.FindHeader("X-Ok");
    EXPECT_TRUE(v != nullptr && std::strcmp(v, "1") == 0);

    // 6. Every unusual-but-legal tchar (RFC 9110 5.6.2) is accepted in a name,
    // so a predicate that became too strict fails here.
    res = HttpResult{};
    EXPECT_TRUE(Run("HTTP/1.1 200 OK\r\nX!#$%&'*+.^_`|~: 1\r\nContent-Length: 0\r\n\r\n", &res));
    const char* w = res.FindHeader("X!#$%&'*+.^_`|~");
    EXPECT_TRUE(w != nullptr && std::strcmp(w, "1") == 0);

    // 7. Real-world oversized informational headers (e.g. 4.5 KiB CSP on
    // GitHub / Wikipedia / DuckDuckGo) succeed, set had_truncated_header, and
    // preserve subsequent headers and body; outbound request sends
    // Accept-Encoding: identity.
    {
        std::string big_csp = "HTTP/1.1 200 OK\r\nContent-Security-Policy: ";
        big_csp.append(4500u, 'a');
        big_csp += "\r\nContent-Type: text/html; charset=utf-8  \t\r\n"
                   "Transfer-Encoding: chunked  \r\n\r\n5\r\nHello\r\n0\r\n\r\n";
        std::string req_wire;
        res = HttpResult{};
        EXPECT_TRUE(Run(big_csp.c_str(), &res, 0u, &req_wire));
        EXPECT_EQ(res.status_code, 200u);
        EXPECT_EQ(res.body_len, 5u);
        EXPECT_TRUE(res.had_truncated_header);
        const char* ct = res.FindHeader("Content-Type");
        EXPECT_TRUE(ct != nullptr && std::strcmp(ct, "text/html; charset=utf-8") == 0);
        EXPECT_TRUE(req_wire.find("Accept-Encoding: identity\r\n") != std::string::npos);
    }

    // 8. Truncated critical headers (Location / Content-Length / Transfer-Encoding)
    // still fail closed with HeadersTooLarge.
    {
        std::string big_loc = "HTTP/1.1 302 Found\r\nLocation: https://example.com/";
        big_loc.append(1200u, 'p');
        big_loc += "\r\nContent-Length: 0\r\n\r\n";
        res = HttpResult{};
        EXPECT_FALSE(Run(big_loc.c_str(), &res));
        EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::HeadersTooLarge));
    }

    // 9. Hostile >16 KiB header line fails closed with HeadersTooLarge.
    {
        std::string huge = "HTTP/1.1 200 OK\r\nX-Huge: ";
        huge.append(17000u, 'x');
        huge += "\r\nContent-Length: 0\r\n\r\n";
        res = HttpResult{};
        EXPECT_FALSE(Run(huge.c_str(), &res));
        EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::HeadersTooLarge));
    }

    // 10. Embedded NUL inside the drained tail past byte 1024 fails closed.
    {
        std::string nul_tail = "HTTP/1.1 200 OK\r\nContent-Security-Policy: ";
        nul_tail.append(1200u, 'a');
        nul_tail.push_back('\0');
        nul_tail += "tail\r\nContent-Length: 0\r\n\r\n";
        res = HttpResult{};
        EXPECT_FALSE(Run(nul_tail.data(), &res, static_cast<u32>(nul_tail.size())));
        EXPECT_EQ(static_cast<int>(res.error), static_cast<int>(HttpError::HeadersTooLarge));
    }

    // 11. Oversized Set-Cookie sets has_set_cookie without passing a truncated
    // cookie string to the callback and without failing the response.
    {
        u32 cb_calls = 0u;
        auto cb = [](const char*, void* ctx) { ++(*static_cast<u32*>(ctx)); };
        std::string big_ck = "HTTP/1.1 200 OK\r\nSet-Cookie: big=";
        big_ck.append(1300u, 'c');
        big_ck += "\r\nContent-Length: 2\r\n\r\nOK";
        res = HttpResult{};
        EXPECT_TRUE(Run(big_ck.c_str(), &res, 0u, nullptr, cb, &cb_calls));
        EXPECT_TRUE(res.has_set_cookie);
        EXPECT_EQ(cb_calls, 0u);
        EXPECT_EQ(res.body_len, 2u);
    }
}

} // namespace

int main()
{
    TestFieldNames();
    return duetos_host_test::finish_main("http_field_name_l14");
}
