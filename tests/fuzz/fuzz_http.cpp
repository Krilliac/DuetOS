// DuetOS - HTTP/1.1 response engine fuzz harness.
//
// Drives HttpRequest over a SliceStream transport (fuzz-chosen read
// slice sizes, optional injected transport error) so the status line,
// header block, Content-Length / chunked framing, trailers and 3xx
// Location handling all see hostile bytes split at arbitrary points.
//
// Input layout: byte0 = flags (bit0 POST, bit1 body sink instead of
// body_buf, bit2 inject a transport error, bit3 install a cookie
// provider + Set-Cookie hook so the per-hop Cookie path runs, bit4 stop at
// the body cap instead of failing), bytes1-4 = read-slice
// schedule, byte5 = split point in percent of the rest. The first
// response is rest[0..split); the remainder feeds a second stream
// returned by the on_connect hook for redirect hops.
//
// Asserts beyond memory safety: counts stay within their arrays, every
// stored header name is an RFC 9110 token (RFC 9112 5.1), strings are
// NUL-terminated, the buffered body never exceeds the caller cap, a
// successful framed response never carries both Content-Length and
// Transfer-Encoding (request smuggling, RFC 9112 6.3) and no stored
// trailer is a forbidden one (RFC 9110 6.5.1). The stored header values
// and a NUL-terminated copy of the raw input also feed the pool's
// untrusted-value parsers ParseKeepAliveHeader and ParseCacheControl. A
// buffered body goes through DecompressHttpBody under its own Content-Encoding,
// into a buffer sized by the input so output-cap handling runs too.

#include "fuzz_input.h"

#include "debug/probes.h"
#include "net/http.h"
#include "net/http_content.h"
#include "net/http_pool.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

using namespace duetos::net::http;

namespace duetos::debug
{
// HttpSelfTest (linked, never called here) fires a probe on failure.
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::arch
{
// http_pool.cpp's self-test logs here; never called by this harness.
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace
{
fuzzin::SliceStream g_second;

bool OnConnect(bool, const char*, duetos::u16, HttpTransport* out, void*)
{
    out->read = fuzzin::SliceRead;
    out->write = fuzzin::SinkWrite;
    out->ctx = &g_second;
    out->has_leaf_spki = false;
    return true;
}

bool Sink(const duetos::u8* data, duetos::u32 len, void* ctx)
{
    fuzzin::Touch(data, len);
    auto* total = static_cast<duetos::usize*>(ctx);
    *total += len;
    return *total < (1u << 20);
}

duetos::u32 CookieProvider(bool, const char*, const char*, char* buf, duetos::u32 cap, void* ctx)
{
    ++*static_cast<duetos::u32*>(ctx);
    static const char kCookie[] = "a=b";
    if (cap < sizeof kCookie)
        return 0;
    std::memcpy(buf, kCookie, sizeof kCookie);
    return sizeof kCookie - 1;
}

bool CookieHasAny(bool, const char*, const char*, void*)
{
    return true;
}

void OnSetCookie(const char* value, void* ctx)
{
    ++*static_cast<duetos::u32*>(ctx);
    fuzzin::Touch(value, std::strlen(value));
}

void FeedValueParsers(const char* value)
{
    KeepAliveDirective ka;
    (void)ParseKeepAliveHeader(value, &ka);
    CacheControlDirectives cc;
    ParseCacheControl(value, &cc);
    fuzzin::Touch(&ka, sizeof ka);
    fuzzin::Touch(&cc, sizeof cc);
}

bool IsToken(char c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    return c != '\0' && std::strchr("!#$%&'*+-.^_`|~", c) != nullptr;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 6)
        return 0;
    const duetos::u8 flags = data[0];
    const duetos::u8* rest = data + 6;
    const duetos::usize rest_n = size - 6;
    const duetos::usize split = rest_n * data[5] / 255;

    fuzzin::SliceStream first{rest, split, 0, {data[1], data[2], data[3], data[4]}, 0, -1};
    g_second = fuzzin::SliceStream{rest + split, rest_n - split, 0, {data[4], data[3], data[2], data[1]}, 0, -1};
    if (flags & 4)
        first.fail_at = static_cast<duetos::i64>(split ? (data[5] * 7u) % split : 0);

    static duetos::u8 body_buf[2048];
    duetos::usize sink_total = 0;
    static HttpRequestSpec spec;
    spec = HttpRequestSpec{};
    std::strcpy(spec.url, "http://example.com/a");
    spec.method = (flags & 1) ? HttpMethod::Post : HttpMethod::Get;
    static const duetos::u8 kPost[4] = {'a', '=', '1', '&'};
    if (flags & 1)
    {
        spec.content_type = "application/x-www-form-urlencoded";
        spec.body = kPost;
        spec.body_len = sizeof kPost;
    }
    if (flags & 2)
    {
        spec.body_sink = Sink;
        spec.sink_ctx = &sink_total;
    }
    else
    {
        spec.body_buf = body_buf;
        spec.body_cap = sizeof body_buf;
    }
    spec.stop_at_cap = (flags & 16) != 0;
    spec.on_connect = OnConnect;
    duetos::u32 cookie_calls = 0;
    if (flags & 8)
    {
        spec.cookie_provider = CookieProvider;
        spec.cookie_has_any = CookieHasAny;
        spec.on_set_cookie = OnSetCookie;
        spec.cookie_ctx = &cookie_calls;
    }

    HttpTransport tr{fuzzin::SliceRead, fuzzin::SinkWrite, &first};
    static HttpResult res;
    res = HttpResult{};
    (void)HttpRequest(spec, &tr, &res);

    FUZZ_ASSERT(res.header_count <= kMaxHeaders && res.trailer_count <= kMaxTrailers);
    FUZZ_ASSERT(!(flags & 2) ? res.body_len <= sizeof body_buf : true);
    // Body accounting: the sink can never receive more bytes than the peer served.
    FUZZ_ASSERT(sink_total <= rest_n);
    FUZZ_ASSERT(res.body_len <= rest_n);
    // A body cut at the cap leaves bytes on the wire: never reusable.
    if (spec.stop_at_cap && res.body_truncated)
        FUZZ_ASSERT(!res.body_framing_complete && sink_total == 0);
    if (!(flags & 2) && res.error == HttpError::None)
    {
        static duetos::u8 plain[8192];
        const duetos::u32 cap = 1u + (data[1] * 32u);
        const char* ce = res.FindHeader("Content-Encoding");
        const char* const encodings[] = {ce, "gzip", "deflate"};
        for (const char* enc : encodings)
        {
            duetos::u32 n = 0;
            if (DecompressHttpBody(enc, body_buf, res.body_len, plain, cap, &n))
            {
                FUZZ_ASSERT(n <= cap);
                fuzzin::Touch(plain, n);
            }
        }
    }
    FUZZ_ASSERT(std::memchr(res.reason, '\0', sizeof res.reason) != nullptr);
    FUZZ_ASSERT(std::memchr(res.final_url, '\0', sizeof res.final_url) != nullptr);
    // Framing smuggling guard: a response that completed with a body
    // framed by headers must not have carried both framing headers.
    // 1xx / 204 / 304 have no body, so their headers are not framing.
    if (res.error == HttpError::None && res.status_code >= 200 && res.status_code != 204 && res.status_code != 304)
        FUZZ_ASSERT(!(res.FindHeader("Content-Length") != nullptr && res.FindHeader("Transfer-Encoding") != nullptr));
    for (duetos::u32 i = 0; i < res.trailer_count; ++i)
        FUZZ_ASSERT(!IsForbiddenTrailerHeader(res.trailers[i].name));
    char raw[1025];
    const duetos::usize raw_n = size < 1024 ? size : 1024;
    std::memcpy(raw, data, raw_n);
    raw[raw_n] = '\0';
    FeedValueParsers(raw);
    for (duetos::u32 i = 0; i < res.header_count; ++i)
        FeedValueParsers(res.headers[i].value);
    for (duetos::u32 i = 0; i < res.header_count; ++i)
    {
        const char* n = res.headers[i].name;
        const duetos::usize nl = strnlen(n, sizeof res.headers[i].name);
        FUZZ_ASSERT(nl > 0 && nl < sizeof res.headers[i].name);
        for (duetos::usize k = 0; k < nl; ++k)
            FUZZ_ASSERT(IsToken(n[k]));
        FUZZ_ASSERT(strnlen(res.headers[i].value, sizeof res.headers[i].value) < sizeof res.headers[i].value);
    }
    for (duetos::u32 i = 0; i < res.trailer_count; ++i)
    {
        const char* n = res.trailers[i].name;
        const duetos::usize nl = strnlen(n, sizeof res.trailers[i].name);
        FUZZ_ASSERT(nl > 0 && nl < sizeof res.trailers[i].name);
        for (duetos::usize k = 0; k < nl; ++k)
            FUZZ_ASSERT(IsToken(n[k]));
    }
    return 0;
}
