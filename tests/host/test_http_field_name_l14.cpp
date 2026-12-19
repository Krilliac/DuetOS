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
    u32 off = 0;
};

i64 PeerRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<CannedPeer*>(ctx);
    const u32 total = static_cast<u32>(std::strlen(p->resp));
    if (p->off >= total)
        return 0;
    const u32 avail = total - p->off;
    const u32 take = (len < avail) ? len : avail;
    std::memcpy(buf, p->resp + p->off, take);
    p->off += take;
    return static_cast<i64>(take);
}

i64 PeerWrite(void*, const u8*, u32 len)
{
    return static_cast<i64>(len);
}

bool Run(const char* raw, HttpResult* res)
{
    CannedPeer peer{raw, 0};
    HttpTransport tr{PeerRead, PeerWrite, &peer};
    HttpRequestSpec spec{};
    std::strcpy(spec.url, "http://example.com/x");
    static u8 body[256];
    spec.body_buf = body;
    spec.body_cap = sizeof(body);
    return HttpRequest(spec, &tr, res);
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
}

} // namespace

int main()
{
    TestFieldNames();
    return duetos_host_test::finish_main("http_field_name_l14");
}
