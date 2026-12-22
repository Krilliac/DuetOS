/*
 * DuetOS — Freestanding HTTP/1.1 Keep-Alive Connection Pool &
 * RFC 7234 / RFC 9111 Response Cache.
 *
 * See http_pool.h for the full public contract. Zero heap allocation, no STL,
 * overflow-safe CVE Class L bounds throughout, and clean under both Clang-18
 * (`-Werror`) and MSVC (`/W4 /WX`).
 */

#include "net/http_pool.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::net::http
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define HTTP_POOL_NOINLINE __declspec(noinline)
#else
#define HTTP_POOL_NOINLINE __attribute__((noinline))
#endif

char ToLowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool IsDigitAscii(char c)
{
    return c >= '0' && c <= '9';
}

bool IsWsAscii(char c)
{
    return c == ' ' || c == '\t';
}

usize StrLenLocal(const char* s)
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

bool StrEqualLocal(const char* a, const char* b)
{
    if (a == b)
    {
        return true;
    }
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    while (*a != '\0' && *b != '\0')
    {
        if (*a != *b)
        {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

bool StrEqualCiLocal(const char* a, const char* b)
{
    if (a == b)
    {
        return true;
    }
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    while (*a != '\0' && *b != '\0')
    {
        if (ToLowerAscii(*a) != ToLowerAscii(*b))
        {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

bool StrEqualSpanCi(const char* span, usize span_len, const char* lit)
{
    if (span == nullptr || lit == nullptr)
    {
        return false;
    }
    usize i = 0u;
    for (; i < span_len && lit[i] != '\0'; ++i)
    {
        if (ToLowerAscii(span[i]) != ToLowerAscii(lit[i]))
        {
            return false;
        }
    }
    return i == span_len && lit[i] == '\0';
}

void CopyStrLocal(char* dst, usize cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    usize i = 0u;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1u < cap; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

void CopyMemLocal(void* dst, const void* src, usize n)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < n; ++i)
    {
        d[i] = s[i];
    }
}

bool AppendStrBounded(char* dst, usize* pos, usize cap, const char* src)
{
    if (dst == nullptr || pos == nullptr || cap == 0u)
    {
        return false;
    }
    if (src == nullptr)
    {
        return true;
    }
    const usize slen = StrLenLocal(src);
    if (*pos >= cap || slen > (cap - 1u) - *pos)
    {
        dst[cap - 1u] = '\0';
        return false;
    }
    CopyMemLocal(dst + *pos, src, slen);
    *pos += slen;
    dst[*pos] = '\0';
    return true;
}

bool AppendU32Bounded(char* dst, usize* pos, usize cap, u32 val)
{
    char tmp[12] = {};
    usize n = 0u;
    if (val == 0u)
    {
        tmp[n++] = '0';
    }
    while (val > 0u && n < sizeof(tmp))
    {
        tmp[n++] = static_cast<char>('0' + (val % 10u));
        val /= 10u;
    }
    if (*pos >= cap || n > (cap - 1u) - *pos)
    {
        return false;
    }
    while (n > 0u)
    {
        dst[(*pos)++] = tmp[--n];
    }
    dst[*pos] = '\0';
    return true;
}

bool ParseU64Span(const char* s, usize len, u64* out_val)
{
    if (s == nullptr || len == 0u || out_val == nullptr)
    {
        return false;
    }
    u64 v = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        if (!IsDigitAscii(s[i]))
        {
            return false;
        }
        const u64 d = static_cast<u64>(s[i] - '0');
        if (v > (0xFFFFFFFFFFFFFFFFull - d) / 10ull)
        {
            return false;
        }
        v = v * 10ull + d;
    }
    *out_val = v;
    return true;
}

bool ParseU32Span(const char* s, usize len, u32* out_val)
{
    u64 v = 0u;
    if (!ParseU64Span(s, len, &v) || v > 0xFFFFFFFFull)
    {
        return false;
    }
    *out_val = static_cast<u32>(v);
    return true;
}

bool ResolveRequestTarget(const HttpRequestSpec& spec, bool* out_https, char* out_host, u32 host_cap, u16* out_port,
                          char* out_path, u32 path_cap)
{
    if (out_https == nullptr || out_host == nullptr || out_port == nullptr || out_path == nullptr)
    {
        return false;
    }
    if (spec.url[0] != '\0')
    {
        return ParseUrl(spec.url, out_https, out_host, host_cap, out_port, out_path, path_cap);
    }
    if (spec.host[0] == '\0')
    {
        return false;
    }
    *out_https = spec.scheme_https;
    *out_port = spec.port;
    CopyStrLocal(out_host, host_cap, spec.host);
    CopyStrLocal(out_path, path_cap, (spec.path[0] != '\0') ? spec.path : "/");
    return true;
}

bool BuildCanonicalUrl(bool https, const char* host, u16 port, const char* path, char* out_url, usize out_cap)
{
    if (host == nullptr || host[0] == '\0' || path == nullptr || out_url == nullptr || out_cap == 0u)
    {
        return false;
    }
    usize pos = 0u;
    out_url[0] = '\0';
    if (!AppendStrBounded(out_url, &pos, out_cap, https ? "https://" : "http://"))
    {
        return false;
    }
    // Normalize host to lowercase for canonical cache keying.
    const usize host_len = StrLenLocal(host);
    if (host_len > (out_cap - 1u) - pos)
    {
        return false;
    }
    for (usize i = 0u; i < host_len; ++i)
    {
        out_url[pos++] = ToLowerAscii(host[i]);
    }
    out_url[pos] = '\0';

    const bool default_port = (https && port == 443u) || (!https && port == 80u);
    if (!default_port)
    {
        if (!AppendStrBounded(out_url, &pos, out_cap, ":") || !AppendU32Bounded(out_url, &pos, out_cap, port))
        {
            return false;
        }
    }
    if (!AppendStrBounded(out_url, &pos, out_cap, path))
    {
        return false;
    }
    return true;
}

bool IsCacheableStatusCode(u32 code)
{
    switch (code)
    {
    case 200u:
    case 203u:
    case 204u:
    case 206u:
    case 300u:
    case 301u:
    case 404u:
    case 405u:
    case 410u:
    case 414u:
    case 501u:
        return true;
    default:
        return false;
    }
}

// RFC 9111 §5.1 Age: delta-seconds the response already spent in upstream
// caches. A list value uses its first member; an invalid value (anything
// but a non-negative integer) is ignored (0). Saturates at u32 max, the
// widest a max-age comparison needs.
u64 ParseAgeSeconds(const char* value)
{
    if (value == nullptr)
    {
        return 0u;
    }
    const char* p = value;
    while (IsWsAscii(*p))
    {
        ++p;
    }
    u64 age = 0u;
    const char* digits = p;
    while (IsDigitAscii(*p))
    {
        if (age < 0xFFFFFFFFull)
        {
            age = age * 10u + static_cast<u64>(*p - '0');
        }
        ++p;
    }
    if (age > 0xFFFFFFFFull)
    {
        age = 0xFFFFFFFFull;
    }
    while (IsWsAscii(*p))
    {
        ++p;
    }
    if (p == digits || (*p != '\0' && *p != ','))
    {
        return 0u;
    }
    return age;
}

void CloseTransportIfHooked(HttpClose cb, void* ctx, HttpTransport* tr)
{
    if (cb != nullptr && tr != nullptr)
    {
        cb(tr, ctx);
    }
}

bool SpkiMatchesPinSet(bool has_spki, const u8 spki[kHttpSpkiPinBytes], const u8 (*pins)[kHttpSpkiPinBytes],
                       u32 pin_count)
{
    if (!has_spki || pins == nullptr || pin_count == 0u)
    {
        return false;
    }
    const u32 n = (pin_count <= kHttpMaxSpkiPins) ? pin_count : kHttpMaxSpkiPins;
    for (u32 i = 0u; i < n; ++i)
    {
        u8 diff = 0u;
        for (u32 b = 0u; b < kHttpSpkiPinBytes; ++b)
        {
            diff = static_cast<u8>(diff | (spki[b] ^ pins[i][b]));
        }
        if (diff == 0u)
        {
            return true;
        }
    }
    return false;
}

// Verify every response header fits verbatim in HttpCacheEntry without
// dropping headers or truncating values (prevents cache hits from losing
// Content-Type / Content-Disposition or any other header).
bool HeadersFitInCache(const HttpResult& res)
{
    if (res.had_truncated_header || res.header_count > kMaxCacheHeaders)
    {
        return false;
    }
    for (u32 i = 0u; i < res.header_count; ++i)
    {
        if (StrLenLocal(res.headers[i].name) >= kMaxHeaderNameLen)
        {
            return false;
        }
        if (StrLenLocal(res.headers[i].value) >= kMaxCacheHeaderValueLen)
        {
            return false;
        }
    }
    return true;
}

// Verify merging res_304's headers into `e` neither drops a header nor
// truncates a value. A header http.cpp had to drop may have been the
// `Cache-Control: no-store` that forbids keeping the entry.
bool Merged304HeadersFitInCache(const HttpCacheEntry& e, const HttpResult& res_304)
{
    if (res_304.had_truncated_header)
    {
        return false;
    }
    u32 total = e.header_count;
    for (u32 h = 0u; h < res_304.header_count && h < kMaxHeaders; ++h)
    {
        if (StrLenLocal(res_304.headers[h].name) >= kMaxHeaderNameLen ||
            StrLenLocal(res_304.headers[h].value) >= kMaxCacheHeaderValueLen)
        {
            return false;
        }
        bool exists = false;
        for (u32 k = 0u; k < e.header_count && k < kMaxCacheHeaders; ++k)
        {
            if (StrEqualCiLocal(e.headers[k].name, res_304.headers[h].name))
            {
                exists = true;
                break;
            }
        }
        if (!exists)
        {
            ++total;
            if (total > kMaxCacheHeaders)
            {
                return false;
            }
        }
    }
    return true;
}

// Copy live fields from `entry` into pre-zeroed `*out` and `spec.body_buf`
// while holding the cache lock. NEVER zeroes the whole ~36 KB HttpResult and
// NEVER invokes `spec.body_sink` under the lock: if `entry.body_len > spec.body_cap`
// and `overflow_buf != nullptr`, the remaining bytes are copied into `overflow_buf`
// for delivery after unlocking.
bool CopyCachedResponseUnderLock(const HttpCacheEntry& entry, const HttpRequestSpec& spec, HttpResult* out,
                                 u8* overflow_buf, u32 overflow_cap, u32* out_overflow_len)
{
    if (out_overflow_len != nullptr)
    {
        *out_overflow_len = 0u;
    }
    if (out == nullptr)
    {
        return false;
    }
    // Populate only live fields of *out (avoids zeroing ~36 KB under IRQs-off
    // and avoids copying HttpResult onto the kernel stack on 304 refresh).
    out->error = HttpError::None;
    out->status_code = entry.status_code;
    CopyStrLocal(out->reason, sizeof(out->reason), entry.reason);
    CopyStrLocal(out->final_url, sizeof(out->final_url), entry.url);
    out->trailer_count = 0u;
    out->body_len = 0u;
    out->body_truncated = false;
    out->body_framing_complete = true;
    out->stale_eof_before_status = false;
    out->has_set_cookie = false;
    out->request_had_cookie = false;
    out->has_leaf_spki = false;
    out->redirect_count = 0u;

    const u32 hcount = (entry.header_count <= kMaxHeaders) ? entry.header_count : kMaxHeaders;
    for (u32 i = 0u; i < hcount; ++i)
    {
        CopyStrLocal(out->headers[i].name, sizeof(out->headers[i].name), entry.headers[i].name);
        CopyStrLocal(out->headers[i].value, sizeof(out->headers[i].value), entry.headers[i].value);
    }
    out->header_count = hcount;

    if (entry.body_len == 0u)
    {
        out->body_len = 0u;
        return true;
    }

    u32 copied = 0u;
    if (spec.body_buf != nullptr && spec.body_cap > 0u)
    {
        copied = (entry.body_len < spec.body_cap) ? entry.body_len : spec.body_cap;
        CopyMemLocal(spec.body_buf, entry.body, copied);
        out->body_len = copied;
    }
    if (copied < entry.body_len)
    {
        const u32 rem = entry.body_len - copied;
        if (overflow_buf == nullptr || rem > overflow_cap || out_overflow_len == nullptr)
        {
            return false;
        }
        CopyMemLocal(overflow_buf, entry.body + copied, rem);
        *out_overflow_len = rem;
        out->body_truncated = true;
    }
    return true;
}

// Separate non-inlined frame so callers without a body_sink (e.g. FetchUrl)
// pay zero extra stack bytes for the 4 KiB overflow staging buffer.
[[gnu::noinline]] HttpCacheLookupStatus LookupAndMaterializeWithSink(
    HttpResponseCache* cache, HttpMethod method, const char* canonical_url, u64 now_sec, u64 session_generation,
    const HttpRequestSpec& spec, HttpResult* out, char* out_etag, u32 etag_cap, bool* out_materialized)
{
    u8 overflow_buf[kMaxCacheBodyBytes];
    u32 overflow_len = 0u;
    bool hit_ok = false;
    HttpCacheLookupStatus status = HttpCacheLookupStatus::Miss;
    {
        PoolLockGuard guard(&cache->lock);
        ++cache->stats.lookups;
        if (method != HttpMethod::Get)
        {
            ++cache->stats.bypassed_method;
            return HttpCacheLookupStatus::Miss;
        }
        if (canonical_url == nullptr || canonical_url[0] == '\0')
        {
            ++cache->stats.misses;
            return HttpCacheLookupStatus::Miss;
        }
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            HttpCacheEntry& e = cache->entries[i];
            if (!e.in_use || e.session_generation != session_generation || !StrEqualLocal(e.url, canonical_url))
            {
                continue;
            }
            e.last_accessed_seq = ++cache->seq;
            if (out_etag != nullptr && etag_cap > 0u && e.etag[0] != '\0')
            {
                CopyStrLocal(out_etag, etag_cap, e.etag);
            }
            if (e.no_cache)
            {
                return HttpCacheLookupStatus::NeedsRevalidation;
            }
            const u64 resident = (now_sec >= e.stored_at_sec) ? (now_sec - e.stored_at_sec) : 0u;
            const u64 age = e.initial_age_secs + resident;
            if (e.has_max_age && age < static_cast<u64>(e.max_age_secs))
            {
                ++cache->stats.fresh_hits;
                hit_ok = CopyCachedResponseUnderLock(e, spec, out, overflow_buf, sizeof(overflow_buf), &overflow_len);
                status = HttpCacheLookupStatus::FreshHit;
                break;
            }
            return HttpCacheLookupStatus::NeedsRevalidation;
        }
        if (status == HttpCacheLookupStatus::Miss)
        {
            ++cache->stats.misses;
            return HttpCacheLookupStatus::Miss;
        }
    }
    // Deliver overflow bytes to body_sink strictly OUTSIDE the cache lock.
    if (hit_ok && overflow_len > 0u)
    {
        if (!spec.body_sink(overflow_buf, overflow_len, spec.sink_ctx))
        {
            out->error = HttpError::BodyOverflow;
            hit_ok = false;
        }
    }
    if (out_materialized != nullptr)
    {
        *out_materialized = hit_ok;
    }
    return status;
}

// Wipe sensitive response cache fields (body, headers, ETag, URL, reason)
// using volatile writes so the compiler cannot elide the zeroing. Always
// invoked OUTSIDE `cache->lock` on entries detached with `scrubbing = true`.
void SecureZeroLocal(void* dst, usize len)
{
    volatile u8* p = static_cast<volatile u8*>(dst);
    for (usize i = 0u; i < len; ++i)
    {
        p[i] = 0u;
    }
}

void ScrubDetachedCacheEntries(HttpResponseCache* cache, const u32* idxs, u32 count)
{
    if (cache == nullptr || idxs == nullptr || count == 0u)
    {
        return;
    }
    for (u32 k = 0u; k < count; ++k)
    {
        HttpCacheEntry& e = cache->entries[idxs[k]];
        SecureZeroLocal(e.url, sizeof(e.url));
        SecureZeroLocal(e.reason, sizeof(e.reason));
        SecureZeroLocal(e.etag, sizeof(e.etag));
        SecureZeroLocal(e.headers, sizeof(e.headers));
        SecureZeroLocal(e.body, sizeof(e.body));
        e.status_code = 0u;
        e.header_count = 0u;
        e.body_len = 0u;
        e.session_generation = 0u;
        e.no_cache = false;
        e.must_revalidate = false;
        e.has_max_age = false;
        e.max_age_secs = 0u;
        e.initial_age_secs = 0u;
        e.stored_at_sec = 0u;
        e.last_accessed_seq = 0u;
    }
    PoolLockGuard guard(&cache->lock);
    for (u32 k = 0u; k < count; ++k)
    {
        cache->entries[idxs[k]].scrubbing = false;
    }
}

// Separate non-inlined frame so callers that supply `cookie_has_any` (such as
// browser FetchUrl) or omit `cookie_provider` never pay for a 1 KB stack probe.
[[gnu::noinline]] bool ProbeCookieProviderHasAny(HttpCookieProvider provider, bool https, const char* host,
                                                 const char* path, void* ctx)
{
    char cookie_probe[kMaxCookieHeaderLen];
    cookie_probe[0] = '\0';
    const u32 cn = provider(https, host, path, cookie_probe, static_cast<u32>(sizeof(cookie_probe)), ctx);
    const bool any = (cn > 0u && cookie_probe[0] != '\0');
    SecureZeroLocal(cookie_probe, cn < sizeof(cookie_probe) ? cn : sizeof(cookie_probe));
    return any;
}

[[gnu::noinline]] bool RefreshOn304AndMaterializeWithSink(HttpResponseCache* cache, const char* canonical_url,
                                                          const HttpResult& res_304, u64 now_sec,
                                                          u64 session_generation, const HttpRequestSpec& spec,
                                                          HttpResult* out)
{
    u8 overflow_buf[kMaxCacheBodyBytes];
    u32 overflow_len = 0u;
    bool hit_ok = false;
    u32 to_scrub[1] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&cache->lock);
        if (canonical_url == nullptr || canonical_url[0] == '\0' || res_304.status_code != 304u)
        {
            return false;
        }
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            HttpCacheEntry& e = cache->entries[i];
            if (!e.in_use || e.session_generation != session_generation || !StrEqualLocal(e.url, canonical_url))
            {
                continue;
            }
            CacheControlDirectives cc304{};
            ParseResultCacheControl(res_304, &cc304);
            if (cc304.no_store || cc304.is_private || res_304.has_set_cookie || res_304.request_had_cookie ||
                res_304.trailer_count > 0u || res_304.FindHeader("Set-Cookie") != nullptr ||
                !Merged304HeadersFitInCache(e, res_304))
            {
                ++cache->stats.bypassed_no_store;
                e.in_use = false;
                e.scrubbing = true;
                to_scrub[scrub_count++] = i;
                break;
            }
            if (res_304.FindHeader("Cache-Control") != nullptr)
            {
                e.no_cache = cc304.no_cache;
                e.must_revalidate = cc304.must_revalidate;
                e.has_max_age = cc304.has_max_age;
                e.max_age_secs = cc304.max_age_secs;
            }
            const char* new_etag = res_304.FindHeader("ETag");
            if (new_etag != nullptr && new_etag[0] != '\0')
            {
                CopyStrLocal(e.etag, sizeof(e.etag), new_etag);
            }
            for (u32 h = 0u; h < res_304.header_count && h < kMaxHeaders; ++h)
            {
                bool updated = false;
                for (u32 k = 0u; k < e.header_count && k < kMaxCacheHeaders; ++k)
                {
                    if (StrEqualCiLocal(e.headers[k].name, res_304.headers[h].name))
                    {
                        CopyStrLocal(e.headers[k].value, sizeof(e.headers[k].value), res_304.headers[h].value);
                        updated = true;
                        break;
                    }
                }
                if (!updated && e.header_count < kMaxCacheHeaders)
                {
                    HttpCacheHeader& slot = e.headers[e.header_count++];
                    CopyStrLocal(slot.name, sizeof(slot.name), res_304.headers[h].name);
                    CopyStrLocal(slot.value, sizeof(slot.value), res_304.headers[h].value);
                }
            }
            e.initial_age_secs = ParseAgeSeconds(res_304.FindHeader("Age"));
            e.stored_at_sec = now_sec;
            e.last_accessed_seq = ++cache->seq;
            ++cache->stats.not_modified_304;
            hit_ok = CopyCachedResponseUnderLock(e, spec, out, overflow_buf, sizeof(overflow_buf), &overflow_len);
            break;
        }
    }
    if (scrub_count > 0u)
    {
        ScrubDetachedCacheEntries(cache, to_scrub, scrub_count);
        return false;
    }
    if (hit_ok && overflow_len > 0u)
    {
        if (!spec.body_sink(overflow_buf, overflow_len, spec.sink_ctx))
        {
            out->error = HttpError::BodyOverflow;
            return false;
        }
    }
    return hit_ok;
}

} // namespace

// ---------------------------------------------------------------------------
// Header Directive Parsers
// ---------------------------------------------------------------------------

bool HeaderHasTokenCi(const char* header_value, const char* token)
{
    if (header_value == nullptr || token == nullptr || token[0] == '\0')
    {
        return false;
    }
    const usize total = StrLenLocal(header_value);
    usize off = 0u;
    while (off < total)
    {
        while (off < total && (IsWsAscii(header_value[off]) || header_value[off] == ','))
        {
            ++off;
        }
        const usize start = off;
        while (off < total && header_value[off] != ',')
        {
            ++off;
        }
        usize end = off;
        while (end > start && IsWsAscii(header_value[end - 1u]))
        {
            --end;
        }
        if (end > start && StrEqualSpanCi(header_value + start, end - start, token))
        {
            return true;
        }
    }
    return false;
}

bool ParseKeepAliveHeader(const char* header_value, KeepAliveDirective* out)
{
    if (out != nullptr)
    {
        *out = KeepAliveDirective{};
    }
    if (header_value == nullptr || out == nullptr)
    {
        return false;
    }
    const usize total = StrLenLocal(header_value);
    usize off = 0u;
    bool parsed_any = false;

    while (off < total)
    {
        while (off < total && (IsWsAscii(header_value[off]) || header_value[off] == ','))
        {
            ++off;
        }
        if (off >= total)
        {
            break;
        }
        const usize key_start = off;
        while (off < total && header_value[off] != '=' && header_value[off] != ',' && !IsWsAscii(header_value[off]))
        {
            ++off;
        }
        const usize key_len = off - key_start;
        while (off < total && IsWsAscii(header_value[off]))
        {
            ++off;
        }
        if (off < total && header_value[off] == '=')
        {
            ++off;
            while (off < total && IsWsAscii(header_value[off]))
            {
                ++off;
            }
            usize val_start = off;
            usize val_len = 0u;
            if (off < total && header_value[off] == '"')
            {
                ++off;
                val_start = off;
                while (off < total && header_value[off] != '"')
                {
                    ++off;
                }
                val_len = off - val_start;
                if (off < total && header_value[off] == '"')
                {
                    ++off;
                }
            }
            else
            {
                while (off < total && header_value[off] != ',' && !IsWsAscii(header_value[off]))
                {
                    ++off;
                }
                val_len = off - val_start;
            }
            if (StrEqualSpanCi(header_value + key_start, key_len, "timeout"))
            {
                u64 secs = 0u;
                if (ParseU64Span(header_value + val_start, val_len, &secs))
                {
                    out->has_timeout = true;
                    out->timeout_secs = secs;
                    parsed_any = true;
                }
            }
            else if (StrEqualSpanCi(header_value + key_start, key_len, "max"))
            {
                u32 max_reqs = 0u;
                if (ParseU32Span(header_value + val_start, val_len, &max_reqs))
                {
                    out->has_max = true;
                    out->max_requests = max_reqs;
                    parsed_any = true;
                }
            }
        }
        while (off < total && header_value[off] != ',')
        {
            ++off;
        }
    }
    return parsed_any;
}

bool ResponseAllowsKeepAlive(const HttpResult& res, KeepAliveDirective* out_directive)
{
    if (out_directive != nullptr)
    {
        *out_directive = KeepAliveDirective{};
    }
    if (!res.body_framing_complete)
    {
        return false;
    }
    for (u32 i = 0u; i < res.header_count && i < kMaxHeaders; ++i)
    {
        if (StrEqualCiLocal(res.headers[i].name, "Connection"))
        {
            if (HeaderHasTokenCi(res.headers[i].value, "close"))
            {
                return false;
            }
        }
        else if (StrEqualCiLocal(res.headers[i].name, "Keep-Alive"))
        {
            KeepAliveDirective parsed{};
            if (ParseKeepAliveHeader(res.headers[i].value, &parsed))
            {
                if (out_directive != nullptr)
                {
                    if (parsed.has_timeout)
                    {
                        out_directive->has_timeout = true;
                        out_directive->timeout_secs = parsed.timeout_secs;
                    }
                    if (parsed.has_max)
                    {
                        out_directive->has_max = true;
                        out_directive->max_requests = parsed.max_requests;
                    }
                }
                if (parsed.has_max && parsed.max_requests == 0u)
                {
                    return false;
                }
            }
        }
    }
    return true;
}

void ParseCacheControl(const char* header_value, CacheControlDirectives* out)
{
    if (header_value == nullptr || out == nullptr)
    {
        return;
    }
    const usize total = StrLenLocal(header_value);
    usize off = 0u;
    while (off < total)
    {
        while (off < total && (IsWsAscii(header_value[off]) || header_value[off] == ','))
        {
            ++off;
        }
        if (off >= total)
        {
            break;
        }
        const usize key_start = off;
        while (off < total && header_value[off] != '=' && header_value[off] != ',' && !IsWsAscii(header_value[off]))
        {
            ++off;
        }
        const usize key_len = off - key_start;
        while (off < total && IsWsAscii(header_value[off]))
        {
            ++off;
        }
        const char* val_ptr = nullptr;
        usize val_len = 0u;
        if (off < total && header_value[off] == '=')
        {
            ++off;
            while (off < total && IsWsAscii(header_value[off]))
            {
                ++off;
            }
            if (off < total && header_value[off] == '"')
            {
                ++off;
                val_ptr = header_value + off;
                const usize qstart = off;
                while (off < total && header_value[off] != '"')
                {
                    ++off;
                }
                val_len = off - qstart;
                if (off < total && header_value[off] == '"')
                {
                    ++off;
                }
            }
            else
            {
                val_ptr = header_value + off;
                const usize vstart = off;
                while (off < total && header_value[off] != ',' && !IsWsAscii(header_value[off]))
                {
                    ++off;
                }
                val_len = off - vstart;
            }
        }

        if (StrEqualSpanCi(header_value + key_start, key_len, "no-store"))
        {
            out->no_store = true;
        }
        else if (StrEqualSpanCi(header_value + key_start, key_len, "no-cache"))
        {
            out->no_cache = true;
        }
        else if (StrEqualSpanCi(header_value + key_start, key_len, "must-revalidate"))
        {
            out->must_revalidate = true;
        }
        else if (StrEqualSpanCi(header_value + key_start, key_len, "private"))
        {
            out->is_private = true;
        }
        else if (StrEqualSpanCi(header_value + key_start, key_len, "public"))
        {
            out->is_public = true;
        }
        else if (StrEqualSpanCi(header_value + key_start, key_len, "max-age") && val_ptr != nullptr)
        {
            u32 secs = 0u;
            if (ParseU32Span(val_ptr, val_len, &secs))
            {
                out->has_max_age = true;
                out->max_age_secs = secs;
            }
        }

        while (off < total && header_value[off] != ',')
        {
            ++off;
        }
    }
}

void ParseResultCacheControl(const HttpResult& res, CacheControlDirectives* out)
{
    if (out == nullptr)
    {
        return;
    }
    *out = CacheControlDirectives{};
    for (u32 i = 0u; i < res.header_count && i < kMaxHeaders; ++i)
    {
        if (StrEqualCiLocal(res.headers[i].name, "Cache-Control"))
        {
            ParseCacheControl(res.headers[i].value, out);
        }
    }
}

// ---------------------------------------------------------------------------
// Keep-Alive Connection Pool (`kMaxPooledConns = 8`)
// ---------------------------------------------------------------------------

void HttpConnectionPool::Reset(HttpClose close_cb, void* cb_ctx)
{
    HttpTransport to_close[kMaxPooledConns] = {};
    u32 close_count = 0u;
    HttpClose old_cb = nullptr;
    void* old_ctx = nullptr;
    {
        PoolLockGuard guard(&lock);
        old_cb = on_close;
        old_ctx = close_ctx;
        for (u32 i = 0u; i < kMaxPooledConns; ++i)
        {
            if (slots[i].in_use)
            {
                to_close[close_count++] = slots[i].transport;
                slots[i].in_use = false;
                slots[i].transport = HttpTransport{};
            }
        }
        stats = HttpPoolStats{};
        on_close = close_cb;
        close_ctx = cb_ctx;
        seq = 0u;
        active_generation = 0u;
    }
    for (u32 i = 0u; i < close_count; ++i)
    {
        CloseTransportIfHooked(old_cb, old_ctx, &to_close[i]);
    }
}

void HttpConnectionPool::SetCloseCallback(HttpClose close_cb, void* cb_ctx)
{
    PoolLockGuard guard(&lock);
    on_close = close_cb;
    close_ctx = cb_ctx;
}

void HttpConnectionPool::CloseAll()
{
    HttpTransport to_close[kMaxPooledConns] = {};
    u32 close_count = 0u;
    HttpClose cb = nullptr;
    void* ctx = nullptr;
    {
        PoolLockGuard guard(&lock);
        cb = on_close;
        ctx = close_ctx;
        for (u32 i = 0u; i < kMaxPooledConns; ++i)
        {
            if (slots[i].in_use)
            {
                to_close[close_count++] = slots[i].transport;
                slots[i].in_use = false;
                slots[i].transport = HttpTransport{};
            }
        }
    }
    for (u32 i = 0u; i < close_count; ++i)
    {
        CloseTransportIfHooked(cb, ctx, &to_close[i]);
    }
}

void HttpConnectionPool::PurgeForSessionChange(u64 new_generation)
{
    HttpTransport to_close[kMaxPooledConns] = {};
    u32 close_count = 0u;
    HttpClose cb = nullptr;
    void* ctx = nullptr;
    {
        PoolLockGuard guard(&lock);
        cb = on_close;
        ctx = close_ctx;
        if (new_generation > active_generation)
        {
            active_generation = new_generation;
        }
        for (u32 i = 0u; i < kMaxPooledConns; ++i)
        {
            if (slots[i].in_use)
            {
                to_close[close_count++] = slots[i].transport;
                slots[i].in_use = false;
                slots[i].transport = HttpTransport{};
            }
        }
    }
    for (u32 i = 0u; i < close_count; ++i)
    {
        CloseTransportIfHooked(cb, ctx, &to_close[i]);
    }
}

u32 HttpConnectionPool::PurgeExpired(u64 now_sec)
{
    HttpTransport to_close[kMaxPooledConns] = {};
    u32 purged = 0u;
    HttpClose cb = nullptr;
    void* ctx = nullptr;
    {
        PoolLockGuard guard(&lock);
        cb = on_close;
        ctx = close_ctx;
        for (u32 i = 0u; i < kMaxPooledConns; ++i)
        {
            PooledConn& c = slots[i];
            if (!c.in_use)
            {
                continue;
            }
            if (now_sec >= c.idle_since_sec && (now_sec - c.idle_since_sec) >= c.timeout_secs)
            {
                to_close[purged++] = c.transport;
                c.in_use = false;
                c.transport = HttpTransport{};
                ++stats.closed_expired;
            }
        }
    }
    for (u32 i = 0u; i < purged; ++i)
    {
        CloseTransportIfHooked(cb, ctx, &to_close[i]);
    }
    return purged;
}

bool HttpConnectionPool::Acquire(bool scheme_https, const char* host, u16 port, u64 now_sec,
                                 HttpTransport* out_transport, u32* out_prior_uses, bool require_spki_pin,
                                 const u8 (*pins)[kHttpSpkiPinBytes], u32 pin_count, u64 session_generation)
{
    HttpTransport expired[kMaxPooledConns] = {};
    u32 expired_count = 0u;
    HttpClose cb = nullptr;
    void* ctx = nullptr;
    bool hit = false;
    {
        PoolLockGuard guard(&lock);
        ++stats.acquires;
        if (host == nullptr || host[0] == '\0' || out_transport == nullptr || session_generation < active_generation)
        {
            ++stats.pool_misses;
            return false;
        }
        cb = on_close;
        ctx = close_ctx;
        for (u32 i = 0u; i < kMaxPooledConns; ++i)
        {
            PooledConn& c = slots[i];
            if (!c.in_use)
            {
                continue;
            }
            if (c.session_generation < active_generation ||
                (now_sec >= c.idle_since_sec && (now_sec - c.idle_since_sec) >= c.timeout_secs))
            {
                expired[expired_count++] = c.transport;
                c.in_use = false;
                c.transport = HttpTransport{};
                ++stats.closed_expired;
            }
        }

        i32 best = -1;
        u64 best_seq = 0u;
        for (u32 i = 0u; i < kMaxPooledConns; ++i)
        {
            const PooledConn& c = slots[i];
            if (!c.in_use || c.session_generation != session_generation)
            {
                continue;
            }
            if (c.scheme_https == scheme_https && c.port == port && StrEqualCiLocal(c.host, host))
            {
                if (require_spki_pin && !SpkiMatchesPinSet(c.has_leaf_spki, c.leaf_spki, pins, pin_count))
                {
                    continue;
                }
                if (best < 0 || c.last_used_seq > best_seq)
                {
                    best = static_cast<i32>(i);
                    best_seq = c.last_used_seq;
                }
            }
        }

        if (best >= 0)
        {
            PooledConn& picked = slots[static_cast<u32>(best)];
            *out_transport = picked.transport;
            out_transport->has_leaf_spki = picked.has_leaf_spki;
            CopyMemLocal(out_transport->leaf_spki, picked.leaf_spki, kHttpSpkiPinBytes);
            if (out_prior_uses != nullptr)
            {
                *out_prior_uses = picked.uses;
            }
            picked.in_use = false;
            picked.transport = HttpTransport{};
            ++stats.pool_hits;
            hit = true;
        }
        else
        {
            ++stats.pool_misses;
        }
    }
    for (u32 i = 0u; i < expired_count; ++i)
    {
        CloseTransportIfHooked(cb, ctx, &expired[i]);
    }
    return hit;
}

bool HttpConnectionPool::Release(bool scheme_https, const char* host, u16 port, const HttpTransport& transport,
                                 const HttpResult& res, u32 uses_so_far, u64 now_sec, u64 session_generation)
{
    HttpTransport tr_copy = transport;
    HttpTransport to_close[kMaxPooledConns + 1u] = {};
    u32 close_count = 0u;
    HttpClose cb = nullptr;
    void* ctx = nullptr;
    bool kept = false;
    {
        PoolLockGuard guard(&lock);
        cb = on_close;
        ctx = close_ctx;
        if (host == nullptr || host[0] == '\0' || tr_copy.read == nullptr || tr_copy.write == nullptr ||
            session_generation < active_generation)
        {
            to_close[close_count++] = tr_copy;
        }
        else if (!res.body_framing_complete)
        {
            ++stats.closed_unframed;
            to_close[close_count++] = tr_copy;
        }
        else
        {
            KeepAliveDirective dir{};
            if (!ResponseAllowsKeepAlive(res, &dir))
            {
                ++stats.closed_by_header;
                to_close[close_count++] = tr_copy;
            }
            else if (dir.has_timeout && dir.timeout_secs == 0u)
            {
                ++stats.closed_expired;
                to_close[close_count++] = tr_copy;
            }
            else if (dir.has_max && uses_so_far >= dir.max_requests)
            {
                ++stats.closed_max_reached;
                to_close[close_count++] = tr_copy;
            }
            else
            {
                for (u32 i = 0u; i < kMaxPooledConns; ++i)
                {
                    PooledConn& c = slots[i];
                    if (c.in_use && (c.session_generation < active_generation ||
                                     (now_sec >= c.idle_since_sec && (now_sec - c.idle_since_sec) >= c.timeout_secs)))
                    {
                        to_close[close_count++] = c.transport;
                        c.in_use = false;
                        c.transport = HttpTransport{};
                        ++stats.closed_expired;
                    }
                }

                i32 free_idx = -1;
                u32 lru_idx = 0u;
                u64 lru_seq = 0xFFFFFFFFFFFFFFFFull;
                for (u32 i = 0u; i < kMaxPooledConns; ++i)
                {
                    if (!slots[i].in_use)
                    {
                        free_idx = static_cast<i32>(i);
                        break;
                    }
                    if (slots[i].last_used_seq < lru_seq)
                    {
                        lru_seq = slots[i].last_used_seq;
                        lru_idx = i;
                    }
                }

                u32 target = 0u;
                if (free_idx >= 0)
                {
                    target = static_cast<u32>(free_idx);
                }
                else
                {
                    target = lru_idx;
                    to_close[close_count++] = slots[target].transport;
                    ++stats.evicted_lru;
                }

                PooledConn& slot = slots[target];
                slot.in_use = true;
                slot.scheme_https = scheme_https;
                CopyStrLocal(slot.host, sizeof(slot.host), host);
                slot.port = port;
                slot.session_generation = session_generation;
                slot.transport = tr_copy;
                slot.has_leaf_spki = tr_copy.has_leaf_spki;
                CopyMemLocal(slot.leaf_spki, tr_copy.leaf_spki, kHttpSpkiPinBytes);
                slot.idle_since_sec = now_sec;
                slot.timeout_secs = dir.has_timeout ? dir.timeout_secs : kDefaultKeepAliveTimeoutSecs;
                slot.uses = uses_so_far;
                slot.max_requests = dir.has_max ? dir.max_requests : 0u;
                slot.last_used_seq = ++seq;
                ++stats.returns_pooled;
                kept = true;
            }
        }
    }
    for (u32 i = 0u; i < close_count; ++i)
    {
        CloseTransportIfHooked(cb, ctx, &to_close[i]);
    }
    return kept;
}

void HttpConnectionPool::RecordStaleEofRetry()
{
    PoolLockGuard guard(&lock);
    ++stats.stale_eof_retries;
}

u32 HttpConnectionPool::LiveCount() const
{
    PoolLockGuard guard(&lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxPooledConns; ++i)
    {
        if (slots[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

HttpPoolStats HttpConnectionPool::Stats() const
{
    PoolLockGuard guard(&lock);
    return stats;
}

bool HttpPooledRequest(HttpConnectionPool* pool, const HttpRequestSpec& spec, HttpConnect on_connect,
                       HttpClose on_close, void* conn_ctx, u64 now_sec, HttpResult* out)
{
    if (out == nullptr)
    {
        return false;
    }
    HttpResultReset(out);
    if (on_connect == nullptr)
    {
        out->error = HttpError::TransportConnect;
        return false;
    }

    bool https = false;
    char host[kMaxHostLen] = {};
    char path[kMaxPathLen] = {};
    u16 port = 80u;
    if (!ResolveRequestTarget(spec, &https, host, static_cast<u32>(sizeof(host)), &port, path,
                              static_cast<u32>(sizeof(path))))
    {
        out->error = HttpError::BadUrl;
        return false;
    }

    HttpRequestSpec req_spec = spec;
    if (pool != nullptr)
    {
        req_spec.keep_alive = true;
    }

    HttpTransport tr{};
    u32 prior_uses = 0u;
    bool from_pool = false;
    if (pool != nullptr)
    {
        from_pool = pool->Acquire(https, host, port, now_sec, &tr, &prior_uses, spec.require_spki_pin,
                                  spec.required_spki_pins, spec.required_spki_pin_count, spec.session_generation);
    }
    if (!from_pool)
    {
        if (!on_connect(https, host, port, &tr, conn_ctx))
        {
            out->error = HttpError::TransportConnect;
            return false;
        }
    }

    bool ok = HttpRequest(req_spec, &tr, out);

    // Transparent single retry on stale EOF for a reused idle pooled
    // transport. Only an idempotent method may be replayed (RFC 9110
    // §9.2.2): the server can have acted on a POST whose response was
    // lost, and only the first hop's failure means the reused
    // connection itself was stale.
    if (!ok && from_pool && out->stale_eof_before_status && req_spec.method == HttpMethod::Get &&
        out->redirect_count == 0u)
    {
        if (on_close != nullptr)
        {
            CloseTransportIfHooked(on_close, conn_ctx, &tr);
        }
        else
        {
            CloseTransportIfHooked(pool->on_close, pool->close_ctx, &tr);
        }
        pool->RecordStaleEofRetry();
        tr = HttpTransport{};
        prior_uses = 0u;
        from_pool = false;
        if (!on_connect(https, host, port, &tr, conn_ctx))
        {
            out->error = HttpError::TransportConnect;
            return false;
        }
        ok = HttpRequest(req_spec, &tr, out);
    }

    if (ok && out->redirect_count == 0u && tr.has_leaf_spki)
    {
        out->has_leaf_spki = true;
        CopyMemLocal(out->leaf_spki, tr.leaf_spki, kHttpSpkiPinBytes);
    }

    if (ok && pool != nullptr && out->redirect_count == 0u)
    {
        if (!pool->Release(https, host, port, tr, *out, prior_uses + 1u, now_sec, spec.session_generation) &&
            pool->on_close == nullptr)
        {
            CloseTransportIfHooked(on_close, conn_ctx, &tr);
        }
    }
    else if (on_close != nullptr)
    {
        CloseTransportIfHooked(on_close, conn_ctx, &tr);
    }
    else if (pool != nullptr)
    {
        CloseTransportIfHooked(pool->on_close, pool->close_ctx, &tr);
    }
    return ok;
}

// ---------------------------------------------------------------------------
// RFC 7234 / RFC 9111 Response Cache (`kMaxCacheEntries = 16`)
// ---------------------------------------------------------------------------

void HttpResponseCache::Reset()
{
    u32 to_scrub[kMaxCacheEntries] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&lock);
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            if (entries[i].in_use)
            {
                entries[i].in_use = false;
                entries[i].scrubbing = true;
                to_scrub[scrub_count++] = i;
            }
        }
        stats = HttpCacheStats{};
        seq = 0u;
        active_generation = 0u;
    }
    ScrubDetachedCacheEntries(this, to_scrub, scrub_count);
}

void HttpResponseCache::PurgeForSessionChange(u64 new_generation)
{
    u32 to_scrub[kMaxCacheEntries] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&lock);
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            if (entries[i].in_use)
            {
                entries[i].in_use = false;
                entries[i].scrubbing = true;
                to_scrub[scrub_count++] = i;
            }
        }
        if (new_generation > active_generation)
        {
            active_generation = new_generation;
        }
    }
    ScrubDetachedCacheEntries(this, to_scrub, scrub_count);
}

bool HttpResponseCache::IsCacheableResponse(HttpMethod method, const HttpResult& res, u32 body_len,
                                            CacheControlDirectives* out_cc) const
{
    CacheControlDirectives cc{};
    ParseResultCacheControl(res, &cc);
    if (out_cc != nullptr)
    {
        *out_cc = cc;
    }
    if (method != HttpMethod::Get)
    {
        return false;
    }
    if (!IsCacheableStatusCode(res.status_code))
    {
        return false;
    }
    if (cc.no_store || cc.is_private)
    {
        return false;
    }
    if (res.has_set_cookie || res.request_had_cookie || res.FindHeader("Set-Cookie") != nullptr)
    {
        return false;
    }
    if (res.trailer_count > 0u)
    {
        return false;
    }
    if (!HeadersFitInCache(res))
    {
        return false;
    }
    if (res.body_truncated || body_len > kMaxCacheBodyBytes)
    {
        return false;
    }
    // RFC 9111 §4.1: a stored response with Vary may only be reused for a
    // request whose nominated header fields match the original request.
    // The cache keeps no request headers to compare against, so a Vary
    // response is not stored at all (storing is optional, §3).
    // GAP: no Vary secondary keys - Vary responses always go to the network.
    if (res.FindHeader("Vary") != nullptr)
    {
        return false;
    }
    const char* etag = res.FindHeader("ETag");
    if (!cc.has_max_age && !cc.no_cache && (etag == nullptr || etag[0] == '\0'))
    {
        return false;
    }
    return true;
}

HttpCacheLookupStatus HttpResponseCache::Lookup(HttpMethod method, const char* canonical_url, u64 now_sec,
                                                const HttpCacheEntry** out_entry, u64 session_generation)
{
    PoolLockGuard guard(&lock);
    ++stats.lookups;
    if (out_entry != nullptr)
    {
        *out_entry = nullptr;
    }
    if (method != HttpMethod::Get)
    {
        ++stats.bypassed_method;
        return HttpCacheLookupStatus::Miss;
    }
    if (canonical_url == nullptr || canonical_url[0] == '\0')
    {
        ++stats.misses;
        return HttpCacheLookupStatus::Miss;
    }

    for (u32 i = 0u; i < kMaxCacheEntries; ++i)
    {
        HttpCacheEntry& e = entries[i];
        if (!e.in_use || e.session_generation != session_generation || !StrEqualLocal(e.url, canonical_url))
        {
            continue;
        }
        e.last_accessed_seq = ++seq;
        if (out_entry != nullptr)
        {
            *out_entry = &e;
        }
        if (e.no_cache)
        {
            return HttpCacheLookupStatus::NeedsRevalidation;
        }
        const u64 resident = (now_sec >= e.stored_at_sec) ? (now_sec - e.stored_at_sec) : 0u;
        const u64 age = e.initial_age_secs + resident;
        if (e.has_max_age && age < static_cast<u64>(e.max_age_secs))
        {
            ++stats.fresh_hits;
            return HttpCacheLookupStatus::FreshHit;
        }
        return HttpCacheLookupStatus::NeedsRevalidation;
    }

    ++stats.misses;
    return HttpCacheLookupStatus::Miss;
}

HttpCacheLookupStatus HttpResponseCache::LookupAndMaterialize(HttpMethod method, const char* canonical_url, u64 now_sec,
                                                              u64 session_generation, const HttpRequestSpec& spec,
                                                              HttpResult* out, char* out_etag, u32 etag_cap,
                                                              bool* out_materialized)
{
    if (out_materialized != nullptr)
    {
        *out_materialized = false;
    }
    if (out_etag != nullptr && etag_cap > 0u)
    {
        out_etag[0] = '\0';
    }
    if (spec.body_sink != nullptr)
    {
        return LookupAndMaterializeWithSink(this, method, canonical_url, now_sec, session_generation, spec, out,
                                            out_etag, etag_cap, out_materialized);
    }

    PoolLockGuard guard(&lock);
    ++stats.lookups;
    if (method != HttpMethod::Get)
    {
        ++stats.bypassed_method;
        return HttpCacheLookupStatus::Miss;
    }
    if (canonical_url == nullptr || canonical_url[0] == '\0')
    {
        ++stats.misses;
        return HttpCacheLookupStatus::Miss;
    }

    for (u32 i = 0u; i < kMaxCacheEntries; ++i)
    {
        HttpCacheEntry& e = entries[i];
        if (!e.in_use || e.session_generation != session_generation || !StrEqualLocal(e.url, canonical_url))
        {
            continue;
        }
        e.last_accessed_seq = ++seq;
        if (out_etag != nullptr && etag_cap > 0u && e.etag[0] != '\0')
        {
            CopyStrLocal(out_etag, etag_cap, e.etag);
        }
        if (e.no_cache)
        {
            return HttpCacheLookupStatus::NeedsRevalidation;
        }
        const u64 resident = (now_sec >= e.stored_at_sec) ? (now_sec - e.stored_at_sec) : 0u;
        const u64 age = e.initial_age_secs + resident;
        if (e.has_max_age && age < static_cast<u64>(e.max_age_secs))
        {
            // A fresh cached body larger than caller's body_cap (with no sink)
            // falls back to the network rather than failing with BodyOverflow.
            if (e.body_len > spec.body_cap)
            {
                ++stats.misses;
                return HttpCacheLookupStatus::Miss;
            }
            ++stats.fresh_hits;
            const bool mat = CopyCachedResponseUnderLock(e, spec, out, nullptr, 0u, nullptr);
            if (out_materialized != nullptr)
            {
                *out_materialized = mat;
            }
            return HttpCacheLookupStatus::FreshHit;
        }
        return HttpCacheLookupStatus::NeedsRevalidation;
    }

    ++stats.misses;
    return HttpCacheLookupStatus::Miss;
}

bool HttpResponseCache::Store(HttpMethod method, const char* canonical_url, const HttpResult& res, const u8* body,
                              u32 body_len, u64 now_sec, u64 session_generation)
{
    u32 to_scrub[1] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&lock);
        if (method != HttpMethod::Get)
        {
            ++stats.bypassed_method;
            return false;
        }
        if (canonical_url == nullptr || canonical_url[0] == '\0' || StrLenLocal(canonical_url) >= kMaxCacheUrlLen ||
            session_generation < active_generation)
        {
            return false;
        }
        CacheControlDirectives cc{};
        ParseResultCacheControl(res, &cc);
        // had_truncated_header: the dropped header may have been the no-store.
        if (cc.no_store || cc.is_private || res.has_set_cookie || res.request_had_cookie || res.had_truncated_header ||
            res.FindHeader("Set-Cookie") != nullptr)
        {
            ++stats.bypassed_no_store;
            for (u32 i = 0u; i < kMaxCacheEntries; ++i)
            {
                if (entries[i].in_use && entries[i].session_generation == session_generation &&
                    StrEqualLocal(entries[i].url, canonical_url))
                {
                    entries[i].in_use = false;
                    entries[i].scrubbing = true;
                    to_scrub[scrub_count++] = i;
                    break;
                }
            }
        }
        else if (res.body_truncated || body_len > kMaxCacheBodyBytes)
        {
            ++stats.bypassed_too_large;
            return false;
        }
        else if (!IsCacheableResponse(method, res, body_len, nullptr))
        {
            return false;
        }
        else if (body_len > 0u && body == nullptr)
        {
            return false;
        }
        else
        {
            i32 existing = -1;
            i32 free_slot = -1;
            i32 lru_slot = -1;
            u64 lru_seq = 0xFFFFFFFFFFFFFFFFull;
            for (u32 i = 0u; i < kMaxCacheEntries; ++i)
            {
                if (entries[i].scrubbing)
                {
                    continue;
                }
                if (entries[i].in_use)
                {
                    if (entries[i].session_generation == session_generation &&
                        StrEqualLocal(entries[i].url, canonical_url))
                    {
                        existing = static_cast<i32>(i);
                        break;
                    }
                    if (entries[i].last_accessed_seq < lru_seq)
                    {
                        lru_seq = entries[i].last_accessed_seq;
                        lru_slot = static_cast<i32>(i);
                    }
                }
                else if (free_slot < 0)
                {
                    free_slot = static_cast<i32>(i);
                }
            }

            u32 target = 0u;
            if (existing >= 0)
            {
                target = static_cast<u32>(existing);
            }
            else if (free_slot >= 0)
            {
                target = static_cast<u32>(free_slot);
            }
            else if (lru_slot >= 0)
            {
                target = static_cast<u32>(lru_slot);
                ++stats.evictions;
            }
            else
            {
                return false;
            }

            HttpCacheEntry& dst = entries[target];
            dst.in_use = true;
            dst.session_generation = session_generation;
            CopyStrLocal(dst.url, sizeof(dst.url), canonical_url);
            dst.status_code = res.status_code;
            CopyStrLocal(dst.reason, sizeof(dst.reason), res.reason);
            const char* etag = res.FindHeader("ETag");
            if (etag != nullptr)
            {
                CopyStrLocal(dst.etag, sizeof(dst.etag), etag);
            }
            else
            {
                dst.etag[0] = '\0';
            }
            const u32 hcount = res.header_count;
            for (u32 i = 0u; i < hcount; ++i)
            {
                CopyStrLocal(dst.headers[i].name, sizeof(dst.headers[i].name), res.headers[i].name);
                CopyStrLocal(dst.headers[i].value, sizeof(dst.headers[i].value), res.headers[i].value);
            }
            dst.header_count = hcount;
            dst.body_len = body_len;
            if (body_len > 0u)
            {
                CopyMemLocal(dst.body, body, body_len);
            }
            dst.no_cache = cc.no_cache;
            dst.must_revalidate = cc.must_revalidate;
            dst.has_max_age = cc.has_max_age;
            dst.max_age_secs = cc.max_age_secs;
            dst.initial_age_secs = ParseAgeSeconds(res.FindHeader("Age"));
            dst.stored_at_sec = now_sec;
            dst.last_accessed_seq = ++seq;
            ++stats.stores;
            return true;
        }
    }
    ScrubDetachedCacheEntries(this, to_scrub, scrub_count);
    return false;
}

bool HttpResponseCache::RefreshOn304(const char* canonical_url, const HttpResult& res_304, u64 now_sec,
                                     const HttpCacheEntry** out_entry, u64 session_generation)
{
    u32 to_scrub[1] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&lock);
        if (out_entry != nullptr)
        {
            *out_entry = nullptr;
        }
        if (canonical_url == nullptr || canonical_url[0] == '\0' || res_304.status_code != 304u)
        {
            return false;
        }
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            HttpCacheEntry& e = entries[i];
            if (!e.in_use || e.session_generation != session_generation || !StrEqualLocal(e.url, canonical_url))
            {
                continue;
            }
            CacheControlDirectives cc304{};
            ParseResultCacheControl(res_304, &cc304);
            if (cc304.no_store || cc304.is_private || res_304.has_set_cookie || res_304.request_had_cookie ||
                res_304.trailer_count > 0u || res_304.FindHeader("Set-Cookie") != nullptr ||
                !Merged304HeadersFitInCache(e, res_304))
            {
                ++stats.bypassed_no_store;
                e.in_use = false;
                e.scrubbing = true;
                to_scrub[scrub_count++] = i;
                break;
            }
            if (res_304.FindHeader("Cache-Control") != nullptr)
            {
                e.no_cache = cc304.no_cache;
                e.must_revalidate = cc304.must_revalidate;
                e.has_max_age = cc304.has_max_age;
                e.max_age_secs = cc304.max_age_secs;
            }
            const char* new_etag = res_304.FindHeader("ETag");
            if (new_etag != nullptr && new_etag[0] != '\0')
            {
                CopyStrLocal(e.etag, sizeof(e.etag), new_etag);
            }
            for (u32 h = 0u; h < res_304.header_count && h < kMaxHeaders; ++h)
            {
                bool updated = false;
                for (u32 k = 0u; k < e.header_count && k < kMaxCacheHeaders; ++k)
                {
                    if (StrEqualCiLocal(e.headers[k].name, res_304.headers[h].name))
                    {
                        CopyStrLocal(e.headers[k].value, sizeof(e.headers[k].value), res_304.headers[h].value);
                        updated = true;
                        break;
                    }
                }
                if (!updated && e.header_count < kMaxCacheHeaders)
                {
                    HttpCacheHeader& slot = e.headers[e.header_count++];
                    CopyStrLocal(slot.name, sizeof(slot.name), res_304.headers[h].name);
                    CopyStrLocal(slot.value, sizeof(slot.value), res_304.headers[h].value);
                }
            }
            e.initial_age_secs = ParseAgeSeconds(res_304.FindHeader("Age"));
            e.stored_at_sec = now_sec;
            e.last_accessed_seq = ++seq;
            ++stats.not_modified_304;
            if (out_entry != nullptr)
            {
                *out_entry = &e;
            }
            return true;
        }
    }
    ScrubDetachedCacheEntries(this, to_scrub, scrub_count);
    return false;
}

bool HttpResponseCache::RefreshOn304AndMaterialize(const char* canonical_url, const HttpResult& res_304, u64 now_sec,
                                                   u64 session_generation, const HttpRequestSpec& spec, HttpResult* out)
{
    if (spec.body_sink != nullptr)
    {
        return RefreshOn304AndMaterializeWithSink(this, canonical_url, res_304, now_sec, session_generation, spec, out);
    }
    u32 to_scrub[1] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&lock);
        if (canonical_url == nullptr || canonical_url[0] == '\0' || res_304.status_code != 304u)
        {
            return false;
        }
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            HttpCacheEntry& e = entries[i];
            if (!e.in_use || e.session_generation != session_generation || !StrEqualLocal(e.url, canonical_url))
            {
                continue;
            }
            CacheControlDirectives cc304{};
            ParseResultCacheControl(res_304, &cc304);
            if (cc304.no_store || cc304.is_private || res_304.has_set_cookie || res_304.request_had_cookie ||
                res_304.trailer_count > 0u || res_304.FindHeader("Set-Cookie") != nullptr ||
                !Merged304HeadersFitInCache(e, res_304))
            {
                ++stats.bypassed_no_store;
                e.in_use = false;
                e.scrubbing = true;
                to_scrub[scrub_count++] = i;
                break;
            }
            if (res_304.FindHeader("Cache-Control") != nullptr)
            {
                e.no_cache = cc304.no_cache;
                e.must_revalidate = cc304.must_revalidate;
                e.has_max_age = cc304.has_max_age;
                e.max_age_secs = cc304.max_age_secs;
            }
            const char* new_etag = res_304.FindHeader("ETag");
            if (new_etag != nullptr && new_etag[0] != '\0')
            {
                CopyStrLocal(e.etag, sizeof(e.etag), new_etag);
            }
            for (u32 h = 0u; h < res_304.header_count && h < kMaxHeaders; ++h)
            {
                bool updated = false;
                for (u32 k = 0u; k < e.header_count && k < kMaxCacheHeaders; ++k)
                {
                    if (StrEqualCiLocal(e.headers[k].name, res_304.headers[h].name))
                    {
                        CopyStrLocal(e.headers[k].value, sizeof(e.headers[k].value), res_304.headers[h].value);
                        updated = true;
                        break;
                    }
                }
                if (!updated && e.header_count < kMaxCacheHeaders)
                {
                    HttpCacheHeader& slot = e.headers[e.header_count++];
                    CopyStrLocal(slot.name, sizeof(slot.name), res_304.headers[h].name);
                    CopyStrLocal(slot.value, sizeof(slot.value), res_304.headers[h].value);
                }
            }
            e.initial_age_secs = ParseAgeSeconds(res_304.FindHeader("Age"));
            e.stored_at_sec = now_sec;
            e.last_accessed_seq = ++seq;
            ++stats.not_modified_304;
            if (e.body_len > spec.body_cap)
            {
                return false;
            }
            return CopyCachedResponseUnderLock(e, spec, out, nullptr, 0u, nullptr);
        }
    }
    ScrubDetachedCacheEntries(this, to_scrub, scrub_count);
    return false;
}

bool HttpResponseCache::Invalidate(const char* canonical_url, u64 session_generation)
{
    u32 to_scrub[1] = {};
    u32 scrub_count = 0u;
    {
        PoolLockGuard guard(&lock);
        if (canonical_url == nullptr || canonical_url[0] == '\0')
        {
            return false;
        }
        for (u32 i = 0u; i < kMaxCacheEntries; ++i)
        {
            if (entries[i].in_use && entries[i].session_generation == session_generation &&
                StrEqualLocal(entries[i].url, canonical_url))
            {
                entries[i].in_use = false;
                entries[i].scrubbing = true;
                to_scrub[scrub_count++] = i;
                break;
            }
        }
    }
    if (scrub_count == 0u)
    {
        return false;
    }
    ScrubDetachedCacheEntries(this, to_scrub, scrub_count);
    return true;
}

void HttpResponseCache::RecordRevalidation()
{
    PoolLockGuard guard(&lock);
    ++stats.revalidations;
}

u32 HttpResponseCache::LiveCount() const
{
    PoolLockGuard guard(&lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxCacheEntries; ++i)
    {
        if (entries[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

HttpCacheStats HttpResponseCache::Stats() const
{
    PoolLockGuard guard(&lock);
    return stats;
}

bool HttpCachedPooledRequest(HttpConnectionPool* pool, HttpResponseCache* cache, const HttpRequestSpec& spec,
                             HttpConnect on_connect, HttpClose on_close, void* conn_ctx, u64 now_sec, HttpResult* out,
                             bool* out_served_from_cache)
{
    if (out_served_from_cache != nullptr)
    {
        *out_served_from_cache = false;
    }
    if (out == nullptr)
    {
        return false;
    }
    HttpResultReset(out);

    bool https = false;
    char host[kMaxHostLen] = {};
    char path[kMaxPathLen] = {};
    u16 port = 80u;
    if (!ResolveRequestTarget(spec, &https, host, static_cast<u32>(sizeof(host)), &port, path,
                              static_cast<u32>(sizeof(path))))
    {
        out->error = HttpError::BadUrl;
        return false;
    }
    char canonical_url[kMaxCacheUrlLen] = {};
    const bool have_canon = BuildCanonicalUrl(https, host, port, path, canonical_url, sizeof(canonical_url));

    const bool has_authorization = (spec.authorization != nullptr && spec.authorization[0] != '\0');
    bool has_cookie = (spec.cookie_header != nullptr && spec.cookie_header[0] != '\0');
    if (!has_cookie && spec.cookie_has_any != nullptr)
    {
        has_cookie = spec.cookie_has_any(https, host, path, spec.cookie_ctx);
    }
    else if (!has_cookie && spec.cookie_provider != nullptr)
    {
        has_cookie = ProbeCookieProviderHasAny(spec.cookie_provider, https, host, path, spec.cookie_ctx);
    }
    const bool use_cache = (cache != nullptr && have_canon && !spec.bypass_cache && !has_authorization && !has_cookie);

    if (spec.method != HttpMethod::Get)
    {
        if (cache != nullptr && have_canon)
        {
            (void)cache->Invalidate(canonical_url, spec.session_generation);
        }
        return HttpPooledRequest(pool, spec, on_connect, on_close, conn_ctx, now_sec, out);
    }

    if (!use_cache)
    {
        return HttpPooledRequest(pool, spec, on_connect, on_close, conn_ctx, now_sec, out);
    }

    char etag_buf[kMaxCacheEtagLen] = {};
    bool materialized = false;
    const HttpCacheLookupStatus lstat =
        cache->LookupAndMaterialize(HttpMethod::Get, canonical_url, now_sec, spec.session_generation, spec, out,
                                    etag_buf, static_cast<u32>(sizeof(etag_buf)), &materialized);
    if (lstat == HttpCacheLookupStatus::FreshHit)
    {
        if (materialized)
        {
            if (out_served_from_cache != nullptr)
            {
                *out_served_from_cache = true;
            }
            return true;
        }
        return false;
    }

    HttpRequestSpec net_spec = spec;
    bool sent_conditional = false;
    if (lstat == HttpCacheLookupStatus::NeedsRevalidation && etag_buf[0] != '\0')
    {
        net_spec.if_none_match = etag_buf;
        sent_conditional = true;
        cache->RecordRevalidation();
    }

    bool ok = HttpPooledRequest(pool, net_spec, on_connect, on_close, conn_ctx, now_sec, out);
    if (!ok)
    {
        return false;
    }

    if (sent_conditional && out->redirect_count == 0 && out->status_code == 304u)
    {
        if (cache->RefreshOn304AndMaterialize(canonical_url, *out, now_sec, spec.session_generation, spec, out))
        {
            if (out_served_from_cache != nullptr)
            {
                *out_served_from_cache = true;
            }
            return true;
        }
        if (spec.if_none_match == nullptr || spec.if_none_match[0] == '\0')
        {
            ok = HttpPooledRequest(pool, spec, on_connect, on_close, conn_ctx, now_sec, out);
            if (!ok)
            {
                return false;
            }
        }
    }

    if (out->redirect_count == 0u)
    {
        (void)cache->Store(spec.method, canonical_url, *out, spec.body_buf, out->body_len, now_sec,
                           spec.session_generation);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Boot-Time & Hosted Self-Test (BSS-backed to keep stack frames < 2048 B)
// ---------------------------------------------------------------------------

namespace
{

constinit HttpConnectionPool g_selftest_pool = {};
constinit HttpResponseCache g_selftest_cache = {};

struct SelfTestConnState
{
    bool closed = false;
    bool stale_next = false;
    u32 req_index = 0u;
    const char* responses[4] = {};
    u32 read_pos = 0u;
    u32 cur_len = 0u;
    bool saw_if_none_match = false;
};

struct SelfTestHarness
{
    u32 connects = 0u;
    u32 closes = 0u;
    SelfTestConnState conns[4] = {};
};

constinit SelfTestHarness g_selftest_harness = {};

bool StrContainsLocal(const char* hay, usize hay_len, const char* needle)
{
    const usize nlen = StrLenLocal(needle);
    if (nlen == 0u || nlen > hay_len)
    {
        return false;
    }
    for (usize i = 0u; i <= hay_len - nlen; ++i)
    {
        if (StrEqualSpanCi(hay + i, nlen, needle))
        {
            return true;
        }
    }
    return false;
}

i64 SelfTestWrite(void* ctx, const u8* buf, u32 len)
{
    auto* c = static_cast<SelfTestConnState*>(ctx);
    if (c->closed)
    {
        return -1;
    }
    if (StrContainsLocal(reinterpret_cast<const char*>(buf), len, "If-None-Match:"))
    {
        c->saw_if_none_match = true;
    }
    if (c->stale_next)
    {
        c->cur_len = 0u;
        c->read_pos = 0u;
        return static_cast<i64>(len);
    }
    const char* resp = (c->req_index < 4u) ? c->responses[c->req_index] : nullptr;
    c->read_pos = 0u;
    c->cur_len = (resp != nullptr) ? static_cast<u32>(StrLenLocal(resp)) : 0u;
    return static_cast<i64>(len);
}

i64 SelfTestRead(void* ctx, u8* buf, u32 len)
{
    auto* c = static_cast<SelfTestConnState*>(ctx);
    if (c->closed || c->stale_next)
    {
        return 0; // stale EOF
    }
    const char* resp = (c->req_index < 4u) ? c->responses[c->req_index] : nullptr;
    if (resp == nullptr || c->read_pos >= c->cur_len)
    {
        return 0;
    }
    const u32 avail = c->cur_len - c->read_pos;
    const u32 take = (len < avail) ? len : avail;
    CopyMemLocal(buf, resp + c->read_pos, take);
    c->read_pos += take;
    if (c->read_pos == c->cur_len)
    {
        ++c->req_index;
    }
    return static_cast<i64>(take);
}

bool SelfTestConnect(bool /*https*/, const char* /*host*/, u16 /*port*/, HttpTransport* out, void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    if (h->connects >= 4u)
    {
        return false;
    }
    SelfTestConnState& c = h->conns[h->connects++];
    out->read = SelfTestRead;
    out->write = SelfTestWrite;
    out->ctx = &c;
    return true;
}

void SelfTestClose(HttpTransport* tr, void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    if (tr != nullptr && tr->ctx != nullptr)
    {
        static_cast<SelfTestConnState*>(tr->ctx)->closed = true;
    }
    ++h->closes;
}

void EmitPoolFail(const char* reason)
{
    arch::SerialWrite("[net/http-pool-selftest] FAIL (");
    arch::SerialWrite(reason);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xF09Bu);
}

// Boot self-test only: it runs on the 1 MiB boot stack, never on a worker, so
// it is exempt from the 16 KiB frame limit (kernel/CMakeLists.txt).
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wframe-larger-than"
#endif
HTTP_POOL_NOINLINE bool RunPoolAndCacheSelfTest()
{
    g_selftest_harness = SelfTestHarness{};
    g_selftest_pool.Reset(SelfTestClose, &g_selftest_harness);
    g_selftest_cache.Reset();

    g_selftest_harness.conns[0].responses[0] = "HTTP/1.1 200 OK\r\n"
                                               "Cache-Control: max-age=30\r\n"
                                               "ETag: \"v1\"\r\n"
                                               "Content-Length: 5\r\n"
                                               "\r\n"
                                               "ALPHA";
    g_selftest_harness.conns[0].responses[1] = "HTTP/1.1 200 OK\r\n"
                                               "Cache-Control: no-store\r\n"
                                               "Content-Length: 4\r\n"
                                               "\r\n"
                                               "LIVE";
    g_selftest_harness.conns[1].responses[0] = "HTTP/1.1 304 Not Modified\r\n"
                                               "Cache-Control: max-age=60\r\n"
                                               "ETag: \"v1\"\r\n"
                                               "\r\n";

    u8 body[64] = {};
    HttpResult res{};
    bool from_cache = false;

    // 1. Cold GET /a -> opens conn 0, caches body "ALPHA".
    HttpRequestSpec spec{};
    CopyStrLocal(spec.url, sizeof(spec.url), "http://pool.test/a");
    spec.body_buf = body;
    spec.body_cap = static_cast<u32>(sizeof(body));
    if (!HttpCachedPooledRequest(&g_selftest_pool, &g_selftest_cache, spec, SelfTestConnect, SelfTestClose,
                                 &g_selftest_harness, 100u, &res, &from_cache) ||
        from_cache || res.status_code != 200u || res.body_len != 5u || g_selftest_harness.connects != 1u ||
        g_selftest_pool.LiveCount() != 1u)
    {
        return false;
    }

    // 2. Fresh cache hit at t=110 (< 100+30) -> zero new network traffic.
    if (!HttpCachedPooledRequest(&g_selftest_pool, &g_selftest_cache, spec, SelfTestConnect, SelfTestClose,
                                 &g_selftest_harness, 110u, &res, &from_cache) ||
        !from_cache || res.status_code != 200u || res.body_len != 5u || body[0] != 'A' || body[4] != 'A')
    {
        return false;
    }

    // 3. Second path /b with no-store reuses pooled conn 0 (pool_hits == 1, connects still 1).
    CopyStrLocal(spec.url, sizeof(spec.url), "http://pool.test/b");
    if (!HttpCachedPooledRequest(&g_selftest_pool, &g_selftest_cache, spec, SelfTestConnect, SelfTestClose,
                                 &g_selftest_harness, 115u, &res, &from_cache) ||
        from_cache || res.body_len != 4u || g_selftest_harness.connects != 1u ||
        g_selftest_pool.Stats().pool_hits != 1u || g_selftest_cache.Stats().bypassed_no_store != 1u)
    {
        return false;
    }

    // 4. Simulate stale EOF on conn 0 + expired /a at t=140 -> transparent retry on conn 1 + If-None-Match -> 304!
    g_selftest_harness.conns[0].stale_next = true;
    CopyStrLocal(spec.url, sizeof(spec.url), "http://pool.test/a");
    if (!HttpCachedPooledRequest(&g_selftest_pool, &g_selftest_cache, spec, SelfTestConnect, SelfTestClose,
                                 &g_selftest_harness, 140u, &res, &from_cache) ||
        !from_cache || res.status_code != 200u || res.body_len != 5u || body[0] != 'A' ||
        g_selftest_harness.connects != 2u || !g_selftest_harness.conns[1].saw_if_none_match ||
        g_selftest_pool.Stats().stale_eof_retries != 1u || g_selftest_cache.Stats().not_modified_304 != 1u)
    {
        return false;
    }

    g_selftest_pool.CloseAll();
    return true;
}
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

} // namespace

HTTP_POOL_NOINLINE void HttpPoolSelfTest()
{
    if (!RunPoolAndCacheSelfTest())
    {
        EmitPoolFail("keepalive-pool+rfc7234-cache");
        return;
    }
    arch::SerialWrite("[net/http-pool-selftest] PASS (keepalive-reuse+stale-eof-retry+rfc7234-hit-304-nostore)\n");
}

} // namespace duetos::net::http
