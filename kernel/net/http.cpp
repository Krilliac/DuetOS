/*
 * DuetOS — HTTP/1.1 client (transport-abstracted). See http.h for
 * the design contract and the REAL/GAP scope boundary.
 *
 * The engine is a straight-line: build request bytes -> transport
 * write -> read+parse status line -> read+parse header block ->
 * read body (Content-Length or chunked) into a bounded buffer (or
 * a sink past the cap) -> follow 3xx redirects up to the hop cap.
 *
 * Hostile-input discipline: every length read off the wire is
 * bounds-checked against a fixed buffer before it is used; chunk
 * sizes are parsed with overflow guards; the header count and the
 * redirect count are capped; nothing here calls into an allocator.
 */

#include "net/http.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
#include "util/string.h"
#endif

namespace duetos::net::http
{

namespace
{

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
usize StrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool StrEqualCaseInsensitive(const char* a, const char* b)
{
    if (a == b)
    {
        return true;
    }
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    auto lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    while (*a != '\0' && *b != '\0')
    {
        if (lower(*a) != lower(*b))
        {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

void AppendStrLocal(char* dst, u32* pos, u32 cap, const char* s)
{
    if (dst == nullptr || pos == nullptr || cap == 0u)
    {
        return;
    }
    if (s != nullptr)
    {
        for (u32 i = 0u; s[i] != '\0' && *pos + 1u < cap; ++i)
        {
            dst[(*pos)++] = s[i];
        }
    }
    dst[(*pos < cap) ? *pos : (cap - 1u)] = '\0';
}

void CopyMem(void* dst, const void* src, usize n)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < n; ++i)
    {
        d[i] = s[i];
    }
}
#else
using duetos::core::StrEqualCaseInsensitive;
using duetos::core::StrLen;

void AppendStrLocal(char* dst, u32* pos, u32 cap, const char* s)
{
    duetos::core::AppendStr(dst, pos, cap, s);
}

void CopyMem(void* dst, const void* src, usize n)
{
    duetos::core::MemcpyChecked(dst, src, n);
}
#endif

// ---- small char helpers (no libc in kernel) ----

bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}

bool IsHexDigit(char c)
{
    return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

u32 HexVal(char c)
{
    if (IsDigit(c))
    {
        return static_cast<u32>(c - '0');
    }
    if (c >= 'a' && c <= 'f')
    {
        return static_cast<u32>(c - 'a' + 10);
    }
    return static_cast<u32>(c - 'A' + 10);
}

// Byte compare; returns 0 iff the first n bytes match.
int MemCmp(const void* a, const void* b, u32 n)
{
    const u8* pa = static_cast<const u8*>(a);
    const u8* pb = static_cast<const u8*>(b);
    for (u32 i = 0; i < n; ++i)
    {
        if (pa[i] != pb[i])
        {
            return static_cast<int>(pa[i]) - static_cast<int>(pb[i]);
        }
    }
    return 0;
}

// Case-insensitive prefix match: does `s` start with `pre`?
bool HasPrefixCi(const char* s, const char* pre)
{
    for (u32 i = 0; pre[i] != '\0'; ++i)
    {
        char a = s[i];
        char b = pre[i];
        if (a >= 'A' && a <= 'Z')
        {
            a = static_cast<char>(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z')
        {
            b = static_cast<char>(b - 'A' + 'a');
        }
        if (a != b)
        {
            return false;
        }
    }
    return true;
}

// Copy a NUL-terminated string into dst[cap], always NUL-terminating.
void CopyStr(char* dst, u32 cap, const char* src)
{
    if (cap == 0)
    {
        return;
    }
    u32 i = 0;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1 < cap; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

// Append a base-10 number into a growing buffer.
void AppendU32(char* dst, u32* pos, u32 cap, u32 v)
{
    char tmp[12];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    while (v > 0 && n < sizeof(tmp))
    {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    while (n > 0 && *pos + 1 < cap)
    {
        dst[(*pos)++] = tmp[--n];
    }
    if (dst != nullptr && cap > 0u)
    {
        dst[(*pos < cap) ? *pos : (cap - 1u)] = '\0';
    }
}

void Append(char* dst, u32* pos, u32 cap, const char* s)
{
    AppendStrLocal(dst, pos, cap, s);
    if (dst != nullptr && pos != nullptr && cap > 0u)
    {
        dst[(*pos < cap) ? *pos : (cap - 1u)] = '\0';
    }
}

// Strict Content-Length parser: optional leading/trailing spaces/tabs,
// one or more ASCII digits, no trailing garbage, and no u32 overflow.
bool ParseContentLength(const char* s, u32* out_len)
{
    if (s == nullptr || out_len == nullptr)
        return false;
    u32 i = 0;
    while (s[i] == ' ' || s[i] == '\t')
        ++i;
    if (!IsDigit(s[i]))
        return false;
    u64 v = 0;
    while (IsDigit(s[i]))
    {
        v = v * 10 + static_cast<u64>(s[i] - '0');
        if (v > 0xFFFFFFFFull)
            return false;
        ++i;
    }
    while (s[i] == ' ' || s[i] == '\t')
        ++i;
    if (s[i] != '\0')
        return false;
    *out_len = static_cast<u32>(v);
    return true;
}

} // namespace

// -----------------------------------------------------------------
// HttpResult::FindHeader / FindTrailer — case-insensitive lookup.
// -----------------------------------------------------------------
const char* HttpResult::FindHeader(const char* name) const
{
    if (name == nullptr)
    {
        return nullptr;
    }
    for (u32 i = 0; i < header_count; ++i)
    {
        if (StrEqualCaseInsensitive(headers[i].name, name))
        {
            return headers[i].value;
        }
    }
    return nullptr;
}

const char* HttpResult::FindTrailer(const char* name) const
{
    if (name == nullptr)
    {
        return nullptr;
    }
    for (u32 i = 0; i < trailer_count; ++i)
    {
        if (StrEqualCaseInsensitive(trailers[i].name, name))
        {
            return trailers[i].value;
        }
    }
    return nullptr;
}

// RFC 9110 §6.5.1 forbidden trailer fields: message framing, routing,
// connection control, authentication, cookies, caching, conditionals,
// range, and content-representation headers MUST NOT be honored when
// received in a chunked trailer section.
bool IsForbiddenTrailerHeader(const char* name)
{
    if (name == nullptr || name[0] == '\0')
    {
        return false;
    }
    static constexpr const char* kForbidden[] = {
        "Transfer-Encoding",
        "Content-Length",
        "Trailer",
        "Host",
        "Max-Forwards",
        "TE",
        "Connection",
        "Keep-Alive",
        "Upgrade",
        "Proxy-Connection",
        "Authorization",
        "Proxy-Authorization",
        "WWW-Authenticate",
        "Proxy-Authenticate",
        "Cookie",
        "Set-Cookie",
        "Cache-Control",
        "Location",
        "Content-Range",
        "Content-Encoding",
        "Content-Type",
        "Range",
        "If-Match",
        "If-None-Match",
        "If-Modified-Since",
        "If-Unmodified-Since",
        "If-Range",
        "Age",
        "Expires",
        "Date",
        "Vary",
        "Warning",
        "Retry-After",
    };
    for (const char* f : kForbidden)
    {
        if (StrEqualCaseInsensitive(name, f))
        {
            return true;
        }
    }
    return false;
}

namespace
{

// Reject whitespace, CR, LF, NUL/CTLs, and non-ASCII bytes in URLs/hosts/paths
// so request-line or header-injection smuggling (CRLF) is impossible.
bool HasBadUrlChar(const char* s)
{
    if (s == nullptr)
        return true;
    for (const char* p = s; *p != '\0'; ++p)
    {
        const auto c = static_cast<u8>(*p);
        if (c <= 0x20u || c >= 0x7Fu)
            return true;
    }
    return false;
}

// Reject CR, LF, NUL/CTLs (except HTAB) and DEL in outbound HTTP header values.
bool HasHeaderCtl(const char* s)
{
    if (s == nullptr)
        return false;
    for (const char* p = s; *p != '\0'; ++p)
    {
        const auto c = static_cast<u8>(*p);
        if (c == '\r' || c == '\n' || (c < 0x20u && c != '\t') || c == 0x7Fu)
            return true;
    }
    return false;
}

} // namespace

namespace
{

// RFC 3986 §3.2: the authority ends at the first '/', '?', '#' or end;
// ':' additionally ends the host part (port follows).
bool EndsHost(char c)
{
    return c == '\0' || c == ':' || c == '/' || c == '?' || c == '#';
}

} // namespace

// -----------------------------------------------------------------
// ParseUrl — "http[s]://host[:port][/path][?query][#fragment]" or the
// same without the scheme. `path` receives the request target: the
// path ("/" when absent) plus any "?query"; the fragment never leaves
// the client (RFC 9110 §4.2.4) so it is dropped.
// -----------------------------------------------------------------
bool ParseUrl(const char* url, bool* scheme_https, char* host, u32 host_cap, u16* port, char* path, u32 path_cap)
{
    if (url == nullptr || host == nullptr || path == nullptr || host_cap == 0 || path_cap < 2)
    {
        return false;
    }
    if (HasBadUrlChar(url))
    {
        return false;
    }

    bool https = false;
    const char* p = url;

    // Scheme (optional).
    if (HasPrefixCi(url, "https://"))
    {
        https = true;
        p = url + 8;
    }
    else if (HasPrefixCi(url, "http://"))
    {
        https = false;
        p = url + 7;
    }

    // Host: either bracketed IPv6 literal ("[...]") or hostname up to ':'/'/'/end.
    u32 hi = 0;
    if (*p == '[')
    {
        while (*p != '\0' && *p != ']' && hi + 1 < host_cap)
        {
            host[hi++] = *p++;
        }
        if (*p != ']' || hi < 2 || hi + 1 >= host_cap)
        {
            return false;
        }
        host[hi++] = *p++;
        host[hi] = '\0';
        if (!EndsHost(*p))
        {
            return false;
        }
    }
    else
    {
        while (!EndsHost(*p) && hi + 1 < host_cap)
        {
            host[hi++] = *p++;
        }
        host[hi] = '\0';
        if (hi == 0)
        {
            return false;
        }
        // If host field overflowed (next char is still a host char), reject.
        if (!EndsHost(*p))
        {
            return false;
        }
    }

    // Port (optional).
    u16 prt = https ? 443 : 80;
    if (*p == ':')
    {
        ++p;
        u32 v = 0;
        u32 digits = 0;
        while (IsDigit(*p))
        {
            v = v * 10 + static_cast<u32>(*p - '0');
            ++digits;
            if (v > 65535 || digits > 5)
            {
                return false;
            }
            ++p;
        }
        if (digits == 0)
        {
            return false;
        }
        prt = static_cast<u16>(v);
    }

    // Request target: path (default "/") plus any query, up to the
    // fragment or the end.
    u32 pi = 0;
    if (*p != '\0' && *p != '/' && *p != '?' && *p != '#')
    {
        return false; // garbage after host/port
    }
    if (*p != '/')
    {
        path[pi++] = '/'; // empty path ("host", "host?q", "host#f")
    }
    while (*p != '\0' && *p != '#' && pi + 1 < path_cap)
    {
        path[pi++] = *p++;
    }
    if (*p != '\0' && *p != '#')
    {
        return false; // path overflow
    }
    path[pi] = '\0';

    if (scheme_https != nullptr)
    {
        *scheme_https = https;
    }
    if (port != nullptr)
    {
        *port = prt;
    }
    return true;
}

// -----------------------------------------------------------------
// ResolveLocation — fold a Location header against the base origin.
// -----------------------------------------------------------------
bool ResolveLocation(bool base_https, const char* base_host, u16 base_port, const char* base_path, const char* location,
                     char* out_url, u32 out_cap)
{
    if (location == nullptr || out_url == nullptr || out_cap == 0 || HasBadUrlChar(location) ||
        (base_host != nullptr && HasBadUrlChar(base_host)))
    {
        return false;
    }

    // Absolute URL ("http://..." / "https://...") — pass through.
    u32 pos = 0;
    if (HasPrefixCi(location, "http://") || HasPrefixCi(location, "https://"))
    {
        CopyStr(out_url, out_cap, location);
        return StrLen(location) + 1 <= out_cap;
    }

    // Scheme-relative ("//host/path").
    Append(out_url, &pos, out_cap, base_https ? "https://" : "http://");
    if (location[0] == '/' && location[1] == '/')
    {
        Append(out_url, &pos, out_cap, location + 2);
        out_url[pos < out_cap ? pos : out_cap - 1] = '\0';
        return pos + 1 < out_cap;
    }

    // Origin prefix: host[:port].
    Append(out_url, &pos, out_cap, base_host);
    const bool default_port = (base_https && base_port == 443) || (!base_https && base_port == 80);
    if (!default_port)
    {
        Append(out_url, &pos, out_cap, ":");
        AppendU32(out_url, &pos, out_cap, base_port);
    }

    if (location[0] == '/')
    {
        // Absolute path.
        Append(out_url, &pos, out_cap, location);
    }
    else
    {
        // Relative reference (RFC 3986 §5.2.2). base_path is a request
        // target that may carry "?query": only its path part is a
        // directory. "?q" keeps the whole base path, "#f" the whole
        // base target; anything else replaces the last path segment.
        char dir[kMaxPathLen];
        CopyStr(dir, sizeof(dir), base_path != nullptr ? base_path : "/");
        u32 query_at = 0;
        while (dir[query_at] != '\0' && dir[query_at] != '?')
        {
            ++query_at;
        }
        u32 cut = 0;
        if (location[0] == '#')
        {
            // Same document: ParseUrl drops the fragment again, so a server
            // answering with Location "#x" redirects to the same target and
            // the loop ends at max_redirects (TooManyRedirects), not forever.
            cut = static_cast<u32>(StrLen(dir));
        }
        else if (location[0] == '?')
        {
            cut = query_at;
        }
        else
        {
            for (u32 i = 0; i < query_at; ++i)
            {
                if (dir[i] == '/')
                {
                    cut = i + 1;
                }
            }
        }
        dir[cut] = '\0';
        if (dir[0] != '/')
        {
            Append(out_url, &pos, out_cap, "/");
        }
        Append(out_url, &pos, out_cap, dir);
        Append(out_url, &pos, out_cap, location);
    }
    if (pos + 1 > out_cap)
    {
        return false;
    }
    out_url[pos] = '\0';
    return true;
}

namespace
{

// -----------------------------------------------------------------
// Build the request bytes into buf[cap]. Returns the byte count, or
// 0 on overflow.
// -----------------------------------------------------------------
u32 BuildRequest(const HttpRequestSpec& spec, bool https, const char* host, u16 port, const char* path, char* buf,
                 u32 cap)
{
    if (HasBadUrlChar(host) || HasBadUrlChar(path) || HasHeaderCtl(spec.user_agent) || HasHeaderCtl(spec.accept) ||
        HasHeaderCtl(spec.cookie_header) || HasHeaderCtl(spec.authorization) || HasHeaderCtl(spec.if_none_match) ||
        HasHeaderCtl(spec.content_type))
    {
        return 0;
    }
    u32 pos = 0;
    Append(buf, &pos, cap, spec.method == HttpMethod::Post ? "POST " : "GET ");
    Append(buf, &pos, cap, path);
    Append(buf, &pos, cap, " HTTP/1.1\r\nHost: ");
    // RFC 9110 §7.2: Host carries the authority, so a non-default port is
    // part of it. An IPv6 literal keeps its brackets (ParseUrl retains them).
    Append(buf, &pos, cap, host);
    if ((https && port != 443) || (!https && port != 80))
    {
        Append(buf, &pos, cap, ":");
        AppendU32(buf, &pos, cap, port);
    }
    Append(buf, &pos, cap, "\r\nUser-Agent: ");
    Append(buf, &pos, cap, spec.user_agent != nullptr ? spec.user_agent : "DuetOS/1.0");
    Append(buf, &pos, cap, "\r\nAccept: ");
    Append(buf, &pos, cap, spec.accept != nullptr ? spec.accept : "*/*");
    Append(buf, &pos, cap, "\r\nAccept-Encoding: identity");
    Append(buf, &pos, cap, "\r\nConnection: ");
    Append(buf, &pos, cap, spec.keep_alive ? "keep-alive" : "close");

    if (spec.cookie_header != nullptr && spec.cookie_header[0] != '\0')
    {
        Append(buf, &pos, cap, "\r\nCookie: ");
        Append(buf, &pos, cap, spec.cookie_header);
    }

    if (spec.authorization != nullptr && spec.authorization[0] != '\0')
    {
        Append(buf, &pos, cap, "\r\nAuthorization: ");
        Append(buf, &pos, cap, spec.authorization);
    }

    if (spec.if_none_match != nullptr && spec.if_none_match[0] != '\0')
    {
        Append(buf, &pos, cap, "\r\nIf-None-Match: ");
        Append(buf, &pos, cap, spec.if_none_match);
    }

    if (spec.method == HttpMethod::Post)
    {
        if (spec.content_type != nullptr)
        {
            Append(buf, &pos, cap, "\r\nContent-Type: ");
            Append(buf, &pos, cap, spec.content_type);
        }
        Append(buf, &pos, cap, "\r\nContent-Length: ");
        AppendU32(buf, &pos, cap, spec.body_len);
    }

    Append(buf, &pos, cap, "\r\n\r\n");

    // Detect overflow: AppendStr stops one short of cap; if we hit
    // that ceiling we can't trust the request was complete.
    if (pos + 1 >= cap)
    {
        return 0;
    }
    return pos;
}

bool WriteAll(HttpTransport* t, const u8* data, u32 len)
{
    u32 off = 0;
    while (off < len)
    {
        const i64 n = t->write(t->ctx, data + off, len - off);
        if (n <= 0)
        {
            return false;
        }
        off += static_cast<u32>(n);
    }
    return true;
}

// -----------------------------------------------------------------
// Buffered byte reader over a transport. The header block is read
// into a fixed in-buffer; body bytes are pulled on demand. `eof` is
// set once read() returns 0/negative with the buffer drained.
// -----------------------------------------------------------------
inline constexpr u32 kRecvCap = 8192;

struct Reader
{
    HttpTransport* t = nullptr;
    u8 buf[kRecvCap];
    u32 head = 0; // next unread byte
    u32 tail = 0; // one past last valid byte
    u64 total_bytes_read = 0;
    bool eof = false;
    bool err = false;

    void Fill()
    {
        if (head < tail || eof || err)
        {
            return;
        }
        head = 0;
        tail = 0;
        const i64 n = t->read(t->ctx, buf, kRecvCap);
        if (n < 0)
        {
            err = true;
            return;
        }
        if (n == 0)
        {
            eof = true;
            return;
        }
        tail = static_cast<u32>(n);
        total_bytes_read += static_cast<u64>(n);
    }

    // -1 on EOF/error, else the next byte (0..255).
    int GetByte()
    {
        if (head >= tail)
        {
            Fill();
            if (head >= tail)
            {
                return -1;
            }
        }
        return static_cast<int>(buf[head++]);
    }

    // Read up to len bytes into dst; returns count (0 at EOF).
    u32 GetBytes(u8* dst, u32 len)
    {
        u32 got = 0;
        while (got < len)
        {
            if (head >= tail)
            {
                Fill();
                if (head >= tail)
                {
                    break;
                }
            }
            u32 avail = tail - head;
            u32 take = (len - got < avail) ? (len - got) : avail;
            CopyMem(dst + got, buf + head, take);
            head += take;
            got += take;
        }
        return got;
    }
};

// Read one CRLF-terminated line into line[cap] (NUL-terminated, CRLF
// stripped). Returns the length, or -1 on EOF/error/overflow.
int ReadLine(Reader& r, char* line, u32 cap)
{
    u32 n = 0;
    bool saw_cr = false;
    for (;;)
    {
        const int c = r.GetByte();
        if (c < 0)
        {
            return -1;
        }
        if (c == '\n')
        {
            // Strip a trailing CR if present.
            if (n > 0 && line[n - 1] == '\r')
            {
                --n;
            }
            line[n] = '\0';
            (void)saw_cr;
            return static_cast<int>(n);
        }
        if (c == '\r')
        {
            saw_cr = true;
        }
        if (n + 1 >= cap)
        {
            return -1; // line overflow
        }
        line[n++] = static_cast<char>(c);
    }
}

// Read one CRLF-terminated header line into line[cap] (NUL-terminated, CRLF
// stripped). If a legitimate informational header (such as a large CSP or
// Report-To header on real websites) exceeds `cap - 1` bytes, drains the rest
// of the line up to `kMaxHeaderLineDrain` (16 KiB) and sets `*out_truncated`
// so `ParseHeaderLine` can fail closed on framing/redirect headers while
// tolerating oversized non-critical headers. Rejects EOF, transport errors,
// embedded NUL bytes anywhere in the line (including drained tail), and lines
// exceeding `kMaxHeaderLineDrain` by returning -1.
int ReadHeaderLine(Reader& r, char* line, u32 cap, bool* out_truncated)
{
    constexpr u32 kMaxHeaderLineDrain = 16384u;
    if (out_truncated != nullptr)
    {
        *out_truncated = false;
    }
    if (cap == 0u)
    {
        return -1;
    }
    u32 stored = 0u;
    u32 total = 0u;
    bool truncated = false;
    bool prev_cr = false;
    for (;;)
    {
        const int c = r.GetByte();
        if (c < 0 || c == 0)
        {
            return -1;
        }
        if (c == '\n')
        {
            if (!truncated)
            {
                if (stored > 0u && line[stored - 1u] == '\r')
                {
                    --stored;
                }
            }
            else if (prev_cr && total == stored + 1u)
            {
                // The only byte past cap-1 was the trailing CR before LF.
                truncated = false;
            }
            line[stored] = '\0';
            if (out_truncated != nullptr)
            {
                *out_truncated = truncated;
            }
            return static_cast<int>(stored);
        }
        if (total >= kMaxHeaderLineDrain)
        {
            return -1;
        }
        ++total;
        prev_cr = (c == '\r');
        if (stored + 1u < cap)
        {
            line[stored++] = static_cast<char>(c);
        }
        else
        {
            truncated = true;
        }
    }
}

// Trim leading spaces/tabs in-place by advancing the pointer.
const char* SkipWs(const char* s)
{
    while (*s == ' ' || *s == '\t')
    {
        ++s;
    }
    return s;
}

// Parse "HTTP/1.x SSS Reason". Returns false on malformed input.
bool ParseStatusLine(const char* line, u32* code, char* reason, u32 reason_cap)
{
    // Must start with "HTTP/".
    if (!(line[0] == 'H' && line[1] == 'T' && line[2] == 'T' && line[3] == 'P' && line[4] == '/'))
    {
        return false;
    }
    // Skip to first space.
    const char* p = line + 5;
    while (*p != '\0' && *p != ' ')
    {
        ++p;
    }
    if (*p != ' ')
    {
        return false;
    }
    p = SkipWs(p);
    if (!IsDigit(p[0]) || !IsDigit(p[1]) || !IsDigit(p[2]))
    {
        return false;
    }
    *code = static_cast<u32>((p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0'));
    p += 3;
    p = SkipWs(p);
    CopyStr(reason, reason_cap, p);
    return true;
}

bool IsTokenChar(u8 c); // defined below (RFC 9110 5.6.2 tchar)

// Framing headers: losing one changes where the body ends.
bool IsFramingHeader(const char* name)
{
    return StrEqualCaseInsensitive(name, "Content-Length") || StrEqualCaseInsensitive(name, "Transfer-Encoding");
}

// Headers a caller acts on: framing, redirect target, connection reuse, and
// whether the body is shown, decoded or saved. One must never go missing
// without the response failing.
bool IsCriticalHeader(const char* name)
{
    return IsFramingHeader(name) || StrEqualCaseInsensitive(name, "Location") ||
           StrEqualCaseInsensitive(name, "Connection") || StrEqualCaseInsensitive(name, "Content-Type") ||
           StrEqualCaseInsensitive(name, "Content-Encoding") || StrEqualCaseInsensitive(name, "Content-Disposition");
}

void StoreHeader(HttpHeader* h, const char* name, const char* value, u32 val_len)
{
    CopyStr(h->name, sizeof(h->name), name);
    const u32 take = (val_len < sizeof(h->value) - 1u) ? val_len : static_cast<u32>(sizeof(h->value) - 1u);
    if (take > 0u)
    {
        CopyMem(h->value, value, take);
    }
    h->value[take] = '\0';
}

// Split "Name: value" into out. Fires the Set-Cookie hook here so we
// don't have to retain duplicate headers; `final_response` is false for
// an interim 1xx block, whose Set-Cookie is not honoured (only the final
// response's header section establishes state). Returns false on
// malformed (including embedded NUL bytes).
bool ParseHeaderLine(const char* line, u32 line_len, const HttpRequestSpec& spec, bool final_response, HttpResult* out,
                     bool truncated = false)
{
    if (line == nullptr || static_cast<u32>(StrLen(line)) != line_len)
    {
        return false; // reject embedded NUL bytes
    }
    // GAP: obs-fold (RFC 9112 5.2) is refused, not unfolded. A response
    // header line that starts with SP/HTAB hits the token check below at
    // ci == 0 and fails the whole response closed. RFC 9112 5.2 says a
    // user agent MUST replace obs-fold in a response with SP, so this is a
    // known non-conformance (fail-closed, not a smuggling path); the RFC
    // backing claimed here covers whitespace before the colon only.
    // Find the colon.
    u32 ci = 0;
    while (line[ci] != '\0' && line[ci] != ':')
    {
        // RFC 9112 5.1: a field-name is a token; whitespace before the colon
        // or any other delimiter is invalid and must fail closed (a stored
        // "Transfer-Encoding " would hide a smuggled framing header).
        if (!IsTokenChar(static_cast<u8>(line[ci])))
        {
            return false;
        }
        ++ci;
    }
    if (line[ci] != ':' || ci == 0 || ci >= kMaxHeaderNameLen)
    {
        return false;
    }

    char name[kMaxHeaderNameLen];
    CopyMem(name, line, ci);
    name[ci] = '\0';

    const char* value = SkipWs(line + ci + 1);
    // RFC 9110 §5.5: trim trailing optional whitespace (SP / HTAB) as well.
    u32 val_len = static_cast<u32>(StrLen(value));
    while (val_len > 0u && (value[val_len - 1u] == ' ' || value[val_len - 1u] == '\t'))
    {
        --val_len;
    }

    // Set-Cookie: fire the hook (once per header) and don't bother
    // storing it in the bounded map — callers consume via the hook.
    if (StrEqualCaseInsensitive(name, "Set-Cookie"))
    {
        if (final_response)
        {
            out->has_set_cookie = true;
            if (!truncated && spec.on_set_cookie != nullptr)
            {
                char trimmed[kMaxHeaderValueLen];
                const u32 take = (val_len < sizeof(trimmed) - 1u) ? val_len : static_cast<u32>(sizeof(trimmed) - 1u);
                if (take > 0u)
                {
                    CopyMem(trimmed, value, take);
                }
                trimmed[take] = '\0';
                spec.on_set_cookie(trimmed, spec.cookie_ctx);
            }
        }
        return true;
    }

    if (truncated)
    {
        // Never act on a truncated critical header — fail closed on those,
        // and drop oversized informational headers (e.g. multi-KiB
        // Content-Security-Policy, Report-To, Link) while marking the
        // response non-cacheable.
        if (IsCriticalHeader(name))
        {
            return false;
        }
        out->had_truncated_header = true;
        return true;
    }

    if (out->header_count < kMaxHeaders)
    {
        StoreHeader(&out->headers[out->header_count++], name, value, val_len);
        return true;
    }
    if (IsFramingHeader(name))
    {
        return false; // Never silently drop framing headers past the cap.
    }
    out->had_truncated_header = true;
    if (IsCriticalHeader(name) && out->FindHeader(name) == nullptr)
    {
        // The table is full: this header takes the slot of the last one no
        // caller acts on. (A repeat is dropped: FindHeader returns the first.)
        for (u32 i = out->header_count; i > 0u; --i)
        {
            if (!IsCriticalHeader(out->headers[i - 1u].name))
            {
                StoreHeader(&out->headers[i - 1u], name, value, val_len);
                return true;
            }
        }
        return false;
    }
    // Over the cap we silently drop extra headers — bounded, not an
    // error (a hostile server can't force unbounded storage).
    return true;
}

// Append body bytes either into the bounded buffer or, once the cap
// is exceeded, to the sink. Returns false if neither path can take
// the bytes (overflow with no sink, or sink aborted).
bool SinkBody(const HttpRequestSpec& spec, HttpResult* out, const u8* data, u32 len)
{
    if (len == 0)
    {
        return true;
    }
    // Fill the buffer first.
    if (!out->body_truncated && spec.body_buf != nullptr && out->body_len < spec.body_cap)
    {
        u32 room = spec.body_cap - out->body_len;
        u32 take = (len < room) ? len : room;
        CopyMem(spec.body_buf + out->body_len, data, take);
        out->body_len += take;
        data += take;
        len -= take;
        if (len == 0)
        {
            return true;
        }
    }
    // Overflow.
    out->body_truncated = true;
    if (spec.body_sink != nullptr && !spec.stop_at_cap)
    {
        return spec.body_sink(data, len, spec.sink_ctx);
    }
    return false; // see BodyStop
}

// Outcome of a body that SinkBody refused to take more of.
HttpError BodyStop(const HttpRequestSpec& spec)
{
    return spec.stop_at_cap ? HttpError::None : HttpError::BodyOverflow;
}

// True when BodyStop ended the read early: bytes of this response are still on
// the wire, so the connection must not be reused.
bool StoppedAtCap(const HttpRequestSpec& spec, const HttpResult* out)
{
    return spec.stop_at_cap && out->body_truncated;
}

// Read a Content-Length (or unknown-length, read-to-EOF) body.
HttpError ReadFixedBody(Reader& r, const HttpRequestSpec& spec, HttpResult* out, bool have_len, u32 content_len)
{
    u8 chunk[1024];
    u32 remaining = content_len;
    for (;;)
    {
        if (have_len && remaining == 0)
        {
            return HttpError::None;
        }
        u32 want = sizeof(chunk);
        if (have_len && remaining < want)
        {
            want = remaining;
        }
        u32 got = r.GetBytes(chunk, want);
        if (got == 0)
        {
            if (r.err || (have_len && remaining > 0))
            {
                return HttpError::TransportRead;
            }
            return HttpError::None; // EOF
        }
        if (!SinkBody(spec, out, chunk, got))
        {
            return BodyStop(spec);
        }
        if (have_len)
        {
            remaining -= got;
        }
    }
}

// RFC 9110 §5.6.2 HTTP token character (`tchar`) predicate for field-names.
bool IsTokenChar(u8 c)
{
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
    {
        return true;
    }
    switch (c)
    {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
        return true;
    default:
        return false;
    }
}

// Parse one RFC 9110 §6.5.1 chunked trailer line ("Name: Value").
// Trims leading/trailing OWS from the value, rejects malformed lines
// (embedded NUL, missing ':', empty/overlong/non-token field-name, or control
// characters), silently ignores forbidden trailer headers, and stores allowed
// trailers up to kMaxTrailers.
bool ParseTrailerLine(const char* line, u32 line_len, HttpResult* out)
{
    if (line == nullptr || out == nullptr)
    {
        return false;
    }
    // Reject embedded NUL bytes inside the line before scanning as a C-string.
    if (static_cast<u32>(StrLen(line)) != line_len)
    {
        return false;
    }
    u32 ci = 0;
    while (line[ci] != '\0' && line[ci] != ':')
    {
        const auto c = static_cast<u8>(line[ci]);
        if (!IsTokenChar(c))
        {
            return false; // delimiter, whitespace, CTL, or non-ASCII in field-name
        }
        ++ci;
    }
    if (line[ci] != ':' || ci == 0 || ci >= kMaxTrailerNameLen)
    {
        return false;
    }

    char name[kMaxTrailerNameLen];
    CopyMem(name, line, ci);
    name[ci] = '\0';

    const char* val_start = SkipWs(line + ci + 1);
    if (HasHeaderCtl(val_start))
    {
        return false;
    }
    u32 val_len = static_cast<u32>(StrLen(val_start));
    while (val_len > 0 && (val_start[val_len - 1] == ' ' || val_start[val_len - 1] == '\t'))
    {
        --val_len;
    }

    if (IsForbiddenTrailerHeader(name))
    {
        return true; // silently ignore forbidden trailer per RFC 9110 §6.5.1
    }

    if (out->trailer_count < kMaxTrailers)
    {
        HttpTrailer& tr = out->trailers[out->trailer_count++];
        CopyStr(tr.name, sizeof(tr.name), name);
        const u32 take = (val_len + 1 < sizeof(tr.value)) ? val_len : (static_cast<u32>(sizeof(tr.value)) - 1u);
        if (take > 0)
        {
            CopyMem(tr.value, val_start, take);
        }
        tr.value[take] = '\0';
    }
    return true;
}

// Read a Transfer-Encoding: chunked body. Hostile-length-safe: chunk
// sizes are hex-parsed with an overflow guard and a sane upper bound.
inline constexpr u32 kMaxChunkSize = 16u * 1024u * 1024u; // 16 MiB/chunk ceiling

HttpError ReadChunkedBody(Reader& r, const HttpRequestSpec& spec, HttpResult* out)
{
    out->trailer_count = 0;
    for (;;)
    {
        // Chunk-size line: hex digits, optional ";ext", CRLF.
        char line[128];
        const int ll = ReadLine(r, line, sizeof(line));
        if (ll <= 0 || static_cast<u32>(StrLen(line)) != static_cast<u32>(ll))
        {
            return HttpError::BadChunk; // EOF/overflow/empty/embedded NUL
        }
        // Parse hex up to ';' or end.
        u64 size = 0;
        u32 i = 0;
        if (!IsHexDigit(line[0]))
        {
            return HttpError::BadChunk;
        }
        for (; line[i] != '\0' && line[i] != ';'; ++i)
        {
            if (line[i] == ' ' || line[i] == '\t')
            {
                // RFC 9112 §7.1.1: optional BWS before chunk-ext or CRLF.
                while (line[i] == ' ' || line[i] == '\t')
                {
                    ++i;
                }
                if (line[i] != '\0' && line[i] != ';')
                {
                    return HttpError::BadChunk;
                }
                break;
            }
            if (!IsHexDigit(line[i]))
            {
                return HttpError::BadChunk;
            }
            size = (size << 4) | HexVal(line[i]);
            if (size > kMaxChunkSize)
            {
                return HttpError::BadChunk; // hostile / absurd chunk
            }
        }

        if (size == 0)
        {
            // Last chunk. Parse RFC 9110 §6.5.1 trailing header fields up to a
            // strict line cap so a hostile server streaming endless trailers
            // cannot hang the HTTP client indefinitely.
            constexpr u32 kMaxChunkTrailers = 64;
            for (u32 trailers = 0; trailers < kMaxChunkTrailers; ++trailers)
            {
                char trailer[256];
                const int tl = ReadLine(r, trailer, sizeof(trailer));
                if (tl < 0)
                {
                    // Never expose partially parsed trailers from a truncated or
                    // failed chunked trailer section.
                    out->trailer_count = 0;
                    if (r.err)
                    {
                        return HttpError::TransportRead;
                    }
                    // RFC 9112 §7.1: premature EOF before the terminating blank
                    // CRLF line (tl == 0) is always a mid-trailer truncation.
                    return HttpError::BadChunk;
                }
                if (tl == 0)
                {
                    return HttpError::None; // blank line terminates
                }
                if (!ParseTrailerLine(trailer, static_cast<u32>(tl), out))
                {
                    out->trailer_count = 0;
                    return HttpError::BadChunk;
                }
            }
            out->trailer_count = 0;
            return HttpError::BadChunk;
        }

        // Read exactly `size` body bytes, then the trailing CRLF.
        u32 remaining = static_cast<u32>(size);
        u8 buf[1024];
        while (remaining > 0)
        {
            u32 want = (remaining < sizeof(buf)) ? remaining : sizeof(buf);
            u32 got = r.GetBytes(buf, want);
            if (got == 0)
            {
                return HttpError::BadChunk; // truncated chunk
            }
            if (!SinkBody(spec, out, buf, got))
            {
                return BodyStop(spec);
            }
            remaining -= got;
        }
        // Trailing CRLF after the chunk data.
        char crlf[4];
        const int cl = ReadLine(r, crlf, sizeof(crlf));
        if (cl != 0)
        {
            return HttpError::BadChunk; // expected bare CRLF
        }
    }
}

// Drive ONE request/response over `transport`. Fills *out. Returns
// the parsed error (None on success). Redirect handling lives in the
// caller (HttpRequest). Not inlined: its 13 KiB of buffers must be off the
// stack again while HttpRequest connects (TLS, X.509, OCSP) to a redirect.
[[gnu::noinline]] HttpError DoOne(const HttpRequestSpec& spec, bool https, const char* host, u16 port, const char* path,
                                  HttpTransport* transport, HttpResult* out)
{
    out->body_framing_complete = false;
    out->stale_eof_before_status = false;

    char req[kRequestBufCap];
    const u32 req_len = BuildRequest(spec, https, host, port, path, req, sizeof(req));
    if (req_len == 0)
    {
        return HttpError::BadUrl; // request didn't fit
    }
    if (!WriteAll(transport, reinterpret_cast<const u8*>(req), req_len))
    {
        out->stale_eof_before_status = true;
        return HttpError::TransportWrite;
    }
    if (spec.method == HttpMethod::Post && spec.body != nullptr && spec.body_len > 0)
    {
        if (!WriteAll(transport, spec.body, spec.body_len))
        {
            return HttpError::TransportWrite;
        }
    }

    Reader r;
    r.t = transport;

    // Status line + header block. RFC 9110 §15.2: a 1xx is an interim
    // response (100 Continue, 103 Early Hints, ...) that precedes the
    // final one on the same connection, so it is consumed and the next
    // block read. 101 Switching Protocols is final: the connection then
    // speaks another protocol (we never ask for one). The interim count
    // is capped so a hostile server cannot stall us with endless 1xx.
    char line[kMaxHeaderValueLen];
    for (u32 interim = 0;; ++interim)
    {
        const int sl = ReadLine(r, line, sizeof(line));
        if (sl < 0)
        {
            if (r.total_bytes_read == 0u)
            {
                out->stale_eof_before_status = true;
            }
            return r.err ? HttpError::TransportRead : HttpError::MalformedStatus;
        }
        if (static_cast<u32>(StrLen(line)) != static_cast<u32>(sl) ||
            !ParseStatusLine(line, &out->status_code, out->reason, sizeof(out->reason)))
        {
            return HttpError::MalformedStatus;
        }
        const bool is_interim = out->status_code >= 100 && out->status_code < 200 && out->status_code != 101;
        if (is_interim && interim >= kMaxInterimResponses)
        {
            return HttpError::MalformedStatus;
        }

        // Header block until a blank line.
        out->header_count = 0;
        out->trailer_count = 0;
        out->had_truncated_header = false;
        u32 header_lines = 0;
        for (;;)
        {
            bool line_truncated = false;
            const int n = ReadHeaderLine(r, line, sizeof(line), &line_truncated);
            if (n < 0)
            {
                return HttpError::HeadersTooLarge; // EOF/overflow/NUL mid-headers
            }
            if (n == 0 && !line_truncated)
            {
                break; // end of header block
            }
            if (++header_lines > kMaxHeaders * 4)
            {
                return HttpError::HeadersTooLarge; // hostile flood
            }
            if (!ParseHeaderLine(line, static_cast<u32>(n), spec, /*final_response=*/!is_interim, out, line_truncated))
            {
                return HttpError::HeadersTooLarge; // malformed or truncated critical header
            }
        }
        if (!is_interim)
        {
            break;
        }
    }

    // RFC 9112 §6.3 rule 1: 1xx (here only 101), 204, and 304 responses
    // MUST NOT contain a message body and are always terminated by the
    // blank line after headers, even when representation metadata headers
    // like Content-Length are present.
    if (out->status_code == 204 || out->status_code == 304 || (out->status_code >= 100 && out->status_code < 200))
    {
        // After a 101 the connection no longer speaks HTTP/1.1, so it is
        // never "cleanly framed" for keep-alive reuse.
        out->body_framing_complete = out->status_code != 101 && (r.head == r.tail && !r.eof && !r.err);
        return HttpError::None;
    }

    // Determine body framing with RFC 9112 §6.3 smuggling guards:
    // reject Transfer-Encoding + Content-Length combinations, conflicting
    // duplicate Content-Length values, unsupported Transfer-Encoding values,
    // and malformed Content-Length numbers.
    bool saw_te = false;
    bool te_chunked = false;
    bool saw_cl = false;
    u32 parsed_cl = 0;
    for (u32 i = 0; i < out->header_count; ++i)
    {
        if (StrEqualCaseInsensitive(out->headers[i].name, "Transfer-Encoding"))
        {
            if (saw_te || !StrEqualCaseInsensitive(out->headers[i].value, "chunked"))
            {
                return HttpError::BadChunk;
            }
            saw_te = true;
            te_chunked = true;
        }
        else if (StrEqualCaseInsensitive(out->headers[i].name, "Content-Length"))
        {
            u32 cl_val = 0;
            if (!ParseContentLength(out->headers[i].value, &cl_val))
            {
                return HttpError::HeadersTooLarge;
            }
            if (saw_cl && cl_val != parsed_cl)
            {
                return HttpError::HeadersTooLarge;
            }
            saw_cl = true;
            parsed_cl = cl_val;
        }
    }
    if (saw_te && saw_cl)
    {
        return HttpError::BadChunk;
    }
    if (te_chunked)
    {
        const HttpError ce = ReadChunkedBody(r, spec, out);
        if (ce == HttpError::None)
        {
            out->body_framing_complete = (r.head == r.tail && !r.eof && !r.err) && !StoppedAtCap(spec, out);
        }
        return ce;
    }
    if (saw_cl)
    {
        const HttpError fe = ReadFixedBody(r, spec, out, /*have_len=*/true, parsed_cl);
        if (fe == HttpError::None)
        {
            out->body_framing_complete = (r.head == r.tail && !r.eof && !r.err) && !StoppedAtCap(spec, out);
        }
        return fe;
    }

    // No framing header. For a body-bearing status, read to EOF
    // (Connection: close semantics; never eligible for keep-alive reuse).
    out->body_framing_complete = false;
    return ReadFixedBody(r, spec, out, /*have_len=*/false, 0);
}

bool IsRedirect(u32 code)
{
    return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
}

} // namespace

void HttpResultReset(HttpResult* out)
{
    // Every default member value of HttpResult is all-zero bytes
    // (test_http_fetch_hardening compares the two).
    static_assert(__is_trivially_copyable(HttpResult));
    __builtin_memset(static_cast<void*>(out), 0, sizeof(*out));
}

// -----------------------------------------------------------------
// HttpRequest — drive the first request on `transport`, then follow
// 3xx redirects (up to spec.max_redirects) on transports obtained
// from spec.on_connect.
// -----------------------------------------------------------------
bool HttpRequest(const HttpRequestSpec& spec, HttpTransport* transport, HttpResult* out)
{
    if (transport == nullptr || out == nullptr || transport->read == nullptr || transport->write == nullptr)
    {
        if (out != nullptr)
        {
            out->error = HttpError::BadUrl;
        }
        return false;
    }

    HttpResultReset(out);

    // Resolve the initial target. url[] (if set) overrides the split
    // fields.
    bool https = spec.scheme_https;
    char host[kMaxHostLen];
    char path[kMaxPathLen];
    u16 port = spec.port;
    if (spec.url[0] != '\0')
    {
        if (!ParseUrl(spec.url, &https, host, sizeof(host), &port, path, sizeof(path)))
        {
            out->error = HttpError::BadUrl;
            return false;
        }
    }
    else
    {
        CopyStr(host, sizeof(host), spec.host);
        CopyStr(path, sizeof(path), spec.path[0] != '\0' ? spec.path : "/");
        if (host[0] == '\0' || HasBadUrlChar(host) || HasBadUrlChar(path))
        {
            out->error = HttpError::BadUrl;
            return false;
        }
    }

    const u32 max_redirects = spec.max_redirects;
    HttpRequestSpec hop_spec = spec;
    HttpTransport* cur = transport;
    HttpTransport owned{};                // transport opened by on_connect for a redirect
    char hop_cookie[kMaxCookieHeaderLen]; // provider-built Cookie: value for the current hop

    for (u32 hop = 0;; ++hop)
    {
        // Rebuild the Cookie header for this hop's target: a redirect can
        // change the path (other cookies apply) and the previous hop may
        // just have set a cookie this one needs.
        if (hop_spec.cookie_provider != nullptr)
        {
            hop_cookie[0] = '\0';
            const u32 cn =
                hop_spec.cookie_provider(https, host, path, hop_cookie, sizeof(hop_cookie), hop_spec.cookie_ctx);
            hop_cookie[sizeof(hop_cookie) - 1] = '\0';
            hop_spec.cookie_header = (cn > 0 && hop_cookie[0] != '\0') ? hop_cookie : nullptr;
        }
        if (hop_spec.cookie_header != nullptr && hop_spec.cookie_header[0] != '\0')
        {
            out->request_had_cookie = true;
        }

        // Reset per-response fields (keep redirect_count).
        out->status_code = 0;
        out->reason[0] = '\0';
        out->header_count = 0;
        out->trailer_count = 0;
        out->had_truncated_header = false;
        out->body_len = 0;
        out->body_truncated = false;
        out->body_framing_complete = false;
        out->stale_eof_before_status = false;

        // Record the URL this response corresponds to.
        out->final_url[0] = '\0';
        u32 fp = 0;
        Append(out->final_url, &fp, sizeof(out->final_url), https ? "https://" : "http://");
        Append(out->final_url, &fp, sizeof(out->final_url), host);
        const bool default_port = (https && port == 443) || (!https && port == 80);
        if (!default_port)
        {
            Append(out->final_url, &fp, sizeof(out->final_url), ":");
            AppendU32(out->final_url, &fp, sizeof(out->final_url), port);
        }
        Append(out->final_url, &fp, sizeof(out->final_url), path);
        out->final_url[(fp < sizeof(out->final_url)) ? fp : (sizeof(out->final_url) - 1u)] = '\0';

        const HttpError e = DoOne(hop_spec, https, host, port, path, cur, out);
        if (e != HttpError::None)
        {
            out->error = e;
            return false;
        }

        if (!IsRedirect(out->status_code))
        {
            out->error = HttpError::None;
            return true;
        }

        // Redirect.
        if (hop >= max_redirects)
        {
            out->error = HttpError::TooManyRedirects;
            return false;
        }
        const char* loc = out->FindHeader("Location");
        if (loc == nullptr || loc[0] == '\0')
        {
            out->error = HttpError::BadRedirect;
            return false;
        }

        const bool prev_https = https;
        char prev_host[kMaxHostLen];
        CopyStr(prev_host, sizeof(prev_host), host);
        const u16 prev_port = port;

        char next_url[kMaxUrlLen];
        if (!ResolveLocation(https, host, port, path, loc, next_url, sizeof(next_url)))
        {
            out->error = HttpError::BadRedirect;
            return false;
        }
        if (!ParseUrl(next_url, &https, host, sizeof(host), &port, path, sizeof(path)))
        {
            out->error = HttpError::BadRedirect;
            return false;
        }

        // Refuse HTTPS -> HTTP scheme downgrades on redirect so credentials
        // and session state are never silently transmitted in cleartext.
        if (prev_https && !https)
        {
            out->error = HttpError::BadRedirect;
            return false;
        }

        const bool same_origin =
            (prev_https == https) && (prev_port == port) && StrEqualCaseInsensitive(prev_host, host);
        if (!same_origin)
        {
            // A caller-supplied Cookie / Authorization value was built for the
            // previous origin: it never rides a cross-origin hop.
            hop_spec.cookie_header = nullptr;
            hop_spec.authorization = nullptr;
            // The per-hop provider re-keys itself (and on_set_cookie's target)
            // to the new origin at the top of the next iteration, so it may
            // follow the redirect - but only when the caller opted in, i.e. its
            // provider derives the chain's SameSite context. on_set_cookie
            // without a provider has nothing to re-key it and would file the new
            // origin's Set-Cookie under the old one, so it is dropped with it.
            if (!hop_spec.cross_origin_cookies || hop_spec.cookie_provider == nullptr)
            {
                hop_spec.on_set_cookie = nullptr;
                hop_spec.cookie_provider = nullptr;
            }
        }
        // A validator names one resource: the caller's If-None-Match is for
        // the URL it asked for, never for the redirect target, so a 304 from
        // the target cannot be mistaken for "the caller's copy is fresh".
        hop_spec.if_none_match = nullptr;

        if (hop_spec.method == HttpMethod::Post)
        {
            if (out->status_code == 301 || out->status_code == 302 || out->status_code == 303)
            {
                // RFC 9110 §15.4.2-4: downgrade POST to GET and drop body.
                hop_spec.method = HttpMethod::Get;
                hop_spec.body = nullptr;
                hop_spec.body_len = 0;
                hop_spec.content_type = nullptr;
            }
            else if (!same_origin)
            {
                // Never replay a POST body (307/308) to a third-party origin.
                out->error = HttpError::BadRedirect;
                return false;
            }
        }

        // Open a fresh transport for the next hop. (v0 always opens
        // fresh — no connection reuse; see GAP in http.h.)
        if (hop_spec.on_connect == nullptr)
        {
            out->error = HttpError::TransportConnect;
            return false;
        }
        owned = HttpTransport{};
        if (!hop_spec.on_connect(https, host, port, &owned, hop_spec.connect_ctx))
        {
            out->error = HttpError::TransportConnect;
            return false;
        }
        cur = &owned;
        out->redirect_count = hop + 1;
    }
}

// =================================================================
// Boot-time self-test.
// =================================================================
namespace
{

void EmitPass(const char* label)
{
    arch::SerialWrite("[net/http-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[net/http-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xF09Au);
}

// In-memory transport: hands out a canned response, discards the
// request. Multiple responses can be queued so a redirect chain can
// be driven without a real socket. `responses[idx]` is the body for
// hop `idx`; on_connect advances `idx`.
struct CannedTransport
{
    const char* data;
    u32 len;
    u32 pos;
};

i64 CannedRead(void* ctx, u8* buf, u32 len)
{
    auto* c = static_cast<CannedTransport*>(ctx);
    if (c->pos >= c->len)
    {
        return 0; // EOF
    }
    u32 avail = c->len - c->pos;
    u32 take = (len < avail) ? len : avail;
    CopyMem(buf, c->data + c->pos, take);
    c->pos += take;
    return static_cast<i64>(take);
}

i64 CannedWrite(void* ctx, const u8* buf, u32 len)
{
    (void)ctx;
    (void)buf;
    return static_cast<i64>(len); // swallow the request
}

// Redirect harness: a queue of canned responses; each on_connect
// hands out the next one.
struct RedirectHarness
{
    const char* responses[4];
    CannedTransport canned[4];
    u32 next;
};

bool RedirectConnect(bool /*https*/, const char* /*host*/, u16 /*port*/, HttpTransport* out, void* ctx)
{
    auto* h = static_cast<RedirectHarness*>(ctx);
    if (h->next >= 4 || h->responses[h->next] == nullptr)
    {
        return false;
    }
    u32 i = h->next++;
    h->canned[i].data = h->responses[i];
    h->canned[i].len = static_cast<u32>(StrLen(h->responses[i]));
    h->canned[i].pos = 0;
    out->read = CannedRead;
    out->write = CannedWrite;
    out->ctx = &h->canned[i];
    return true;
}

// Cookie counter for the Set-Cookie hook assertions.
struct CookieCounter
{
    u32 count;
    char first[128];
    char second[128];
};

void CookieHook(const char* value, void* ctx)
{
    auto* cc = static_cast<CookieCounter*>(ctx);
    if (cc->count == 0)
    {
        CopyStr(cc->first, sizeof(cc->first), value);
    }
    else if (cc->count == 1)
    {
        CopyStr(cc->second, sizeof(cc->second), value);
    }
    ++cc->count;
}

} // namespace

// Boot self-test only: it runs on the 1 MiB boot stack, never on a worker, so
// it is exempt from the 16 KiB frame limit (kernel/CMakeLists.txt).
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wframe-larger-than"
#endif
void HttpSelfTest()
{
    u8 body_buf[512];

    // --- Test 1: 200 + Content-Length body, exact. ---
    {
        const char* resp = "HTTP/1.1 200 OK\r\n"
                           "Content-Type: text/plain\r\n"
                           "Content-Length: 13\r\n"
                           "\r\n"
                           "Hello, world!";
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);

        HttpResult res;
        if (!HttpRequest(spec, &t, &res) || res.status_code != 200 || res.body_len != 13 ||
            MemCmp(body_buf, "Hello, world!", 13) != 0 || res.FindHeader("content-type") == nullptr)
        {
            EmitFail("content-length");
            return;
        }
        EmitPass("content-length");
    }

    // --- Test 2: 200 + chunked, multi-chunk, exact decode. ---
    {
        // "Wikipedia in\r\n\r\nchunks." style — 3 chunks.
        const char* resp = "HTTP/1.1 200 OK\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "5\r\nHello\r\n"
                           "1\r\n \r\n"
                           "6\r\nworld!\r\n"
                           "0\r\n\r\n";
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);

        HttpResult res;
        if (!HttpRequest(spec, &t, &res) || res.status_code != 200 || res.body_len != 12 ||
            MemCmp(body_buf, "Hello world!", 12) != 0)
        {
            EmitFail("chunked");
            return;
        }
        EmitPass("chunked");
    }

    // --- Test 3: 301 -> 200 redirect; final body returned. ---
    {
        const char* first = "HTTP/1.1 301 Moved Permanently\r\n"
                            "Location: http://example.com/final\r\n"
                            "Content-Length: 0\r\n"
                            "\r\n";
        const char* final_resp = "HTTP/1.1 200 OK\r\n"
                                 "Content-Length: 5\r\n"
                                 "\r\n"
                                 "Final";
        CannedTransport ct{first, static_cast<u32>(StrLen(first)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        RedirectHarness harness{};
        harness.responses[0] = final_resp;
        harness.next = 0;

        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.path[0] = '/';
        spec.path[1] = '\0';
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);
        spec.on_connect = RedirectConnect;
        spec.connect_ctx = &harness;

        HttpResult res;
        if (!HttpRequest(spec, &t, &res) || res.status_code != 200 || res.redirect_count != 1 || res.body_len != 5 ||
            MemCmp(body_buf, "Final", 5) != 0 || !StrEqualCaseInsensitive(res.final_url, "http://example.com/final"))
        {
            EmitFail("redirect");
            return;
        }
        EmitPass("redirect");
    }

    // --- Test 4: two Set-Cookie headers fire the hook twice. ---
    {
        const char* resp = "HTTP/1.1 200 OK\r\n"
                           "Set-Cookie: session=abc; Path=/\r\n"
                           "Set-Cookie: pref=dark; Max-Age=3600\r\n"
                           "Content-Length: 2\r\n"
                           "\r\n"
                           "OK";
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        CookieCounter cc{};
        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);
        spec.on_set_cookie = CookieHook;
        spec.cookie_ctx = &cc;

        HttpResult res;
        if (!HttpRequest(spec, &t, &res) || res.status_code != 200 || cc.count != 2 ||
            !StrEqualCaseInsensitive(cc.first, "session=abc; Path=/") ||
            !StrEqualCaseInsensitive(cc.second, "pref=dark; Max-Age=3600"))
        {
            EmitFail("set-cookie");
            return;
        }
        EmitPass("set-cookie");
    }

    // --- Test 5: malformed status line rejected, no overrun. ---
    {
        const char* resp = "NOTHTTP garbage\r\n\r\n";
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);

        HttpResult res;
        if (HttpRequest(spec, &t, &res) || res.error != HttpError::MalformedStatus)
        {
            EmitFail("malformed-status");
            return;
        }
        EmitPass("malformed-status");
    }

    // --- Test 6: hostile/oversize chunk size rejected. ---
    {
        const char* resp = "HTTP/1.1 200 OK\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "FFFFFFFF\r\n"; // 4 GiB chunk claim
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);

        HttpResult res;
        if (HttpRequest(spec, &t, &res) || res.error != HttpError::BadChunk)
        {
            EmitFail("oversize-chunk");
            return;
        }
        EmitPass("oversize-chunk");
    }

    // --- Test 7: oversize body with no sink -> BodyOverflow. ---
    {
        u8 tiny[4];
        const char* resp = "HTTP/1.1 200 OK\r\n"
                           "Content-Length: 100\r\n"
                           "\r\n"
                           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = tiny;
        spec.body_cap = sizeof(tiny);
        spec.body_sink = nullptr; // no sink: overflow must be reported

        HttpResult res;
        if (HttpRequest(spec, &t, &res) || res.error != HttpError::BodyOverflow)
        {
            EmitFail("body-overflow");
            return;
        }
        EmitPass("body-overflow");
    }

    // --- Test 8: chunked trailers surfaced; RFC 9110 §6.5.1 forbidden headers filtered. ---
    {
        const char* resp = "HTTP/1.1 200 OK\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "Trailer: ETag, Server-Timing, X-Checksum\r\n"
                           "\r\n"
                           "4\r\nData\r\n"
                           "0\r\n"
                           "ETag:   \"v42\"  \r\n"
                           "Content-Length: 999\r\n"
                           "Set-Cookie: smuggled=1\r\n"
                           "Transfer-Encoding: gzip\r\n"
                           "Server-Timing: app;dur=12\r\n"
                           "X-Checksum: sha256=deadbeef\t \r\n"
                           "\r\n";
        CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
        HttpTransport t{CannedRead, CannedWrite, &ct};

        CookieCounter cc{};
        HttpRequestSpec spec;
        CopyStr(spec.host, sizeof(spec.host), "example.com");
        spec.body_buf = body_buf;
        spec.body_cap = sizeof(body_buf);
        spec.on_set_cookie = CookieHook;
        spec.cookie_ctx = &cc;

        HttpResult res;
        const char* etag = nullptr;
        const char* timing = nullptr;
        const char* cksum = nullptr;
        if (!HttpRequest(spec, &t, &res) || res.status_code != 200 || res.body_len != 4 ||
            MemCmp(body_buf, "Data", 4) != 0 || res.trailer_count != 3 || cc.count != 0 ||
            (etag = res.FindTrailer("etag")) == nullptr || !StrEqualCaseInsensitive(etag, "\"v42\"") ||
            (timing = res.FindTrailer("Server-Timing")) == nullptr || !StrEqualCaseInsensitive(timing, "app;dur=12") ||
            (cksum = res.FindTrailer("x-checksum")) == nullptr || !StrEqualCaseInsensitive(cksum, "sha256=deadbeef") ||
            res.FindTrailer("Content-Length") != nullptr || res.FindTrailer("Set-Cookie") != nullptr ||
            res.FindTrailer("Transfer-Encoding") != nullptr)
        {
            EmitFail("chunked-trailers");
            return;
        }
        EmitPass("chunked-trailers");
    }

    // --- Test 9: mid-trailer EOF before terminating blank CRLF -> BadChunk. ---
    {
        const char* truncated_cases[] = {
            // EOF immediately after terminating 0-chunk (missing final CRLF)
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nData\r\n"
            "0\r\n",
            // EOF after one complete trailer line (missing final blank CRLF)
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nData\r\n"
            "0\r\n"
            "ETag: \"v42\"\r\n",
            // EOF mid-trailer line (no CRLF)
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "4\r\nData\r\n"
            "0\r\n"
            "ETag: \"v42\"",
        };
        for (const char* resp : truncated_cases)
        {
            CannedTransport ct{resp, static_cast<u32>(StrLen(resp)), 0};
            HttpTransport t{CannedRead, CannedWrite, &ct};

            HttpRequestSpec spec;
            CopyStr(spec.host, sizeof(spec.host), "example.com");
            spec.body_buf = body_buf;
            spec.body_cap = sizeof(body_buf);

            HttpResult res;
            if (HttpRequest(spec, &t, &res) || res.error != HttpError::BadChunk || res.trailer_count != 0 ||
                res.FindTrailer("ETag") != nullptr)
            {
                EmitFail("chunked-trailer-eof");
                return;
            }
        }
        EmitPass("chunked-trailer-eof");
    }

    EmitPass("all");
}
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

} // namespace duetos::net::http
