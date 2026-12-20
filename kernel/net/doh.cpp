#include "net/doh.h"

namespace duetos::net::doh
{

namespace
{

constexpr char kBase64UrlAlphabet[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

inline i32 Base64UrlValue(char c)
{
    if (c >= 'A' && c <= 'Z')
        return static_cast<i32>(c - 'A');
    if (c >= 'a' && c <= 'z')
        return static_cast<i32>(c - 'a') + 26;
    if (c >= '0' && c <= '9')
        return static_cast<i32>(c - '0') + 52;
    if (c == '-')
        return 62;
    if (c == '_')
        return 63;
    return -1;
}

inline u16 LoadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | static_cast<u16>(p[1]));
}

inline u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

inline void StoreBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

inline usize StrLen(const char* s)
{
    if (s == nullptr)
        return 0;
    usize n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

inline char ToLowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline bool IsHeaderSafe(const char* s)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    for (usize i = 0; s[i] != '\0'; ++i)
    {
        const u8 ch = static_cast<u8>(s[i]);
        if (ch <= 0x20u || ch == 0x7Fu)
            return false; // Reject CTLs, CR, LF, whitespace in host/path
    }
    return true;
}

inline bool AppendBytes(u8* dst, usize* pos, usize cap, const u8* src, usize n)
{
    if (n > cap - *pos)
        return false;
    for (usize i = 0; i < n; ++i)
        dst[*pos + i] = src[i];
    *pos += n;
    return true;
}

inline bool AppendStr(u8* dst, usize* pos, usize cap, const char* s)
{
    const usize n = StrLen(s);
    if (n > cap - *pos)
        return false;
    for (usize i = 0; i < n; ++i)
        dst[*pos + i] = static_cast<u8>(s[i]);
    *pos += n;
    return true;
}

inline bool AppendUsizeDec(u8* dst, usize* pos, usize cap, usize v)
{
    char rev[24];
    usize n = 0;
    if (v == 0)
    {
        rev[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(rev))
        {
            rev[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        }
    }
    if (n > cap - *pos)
        return false;
    for (usize i = 0; i < n; ++i)
        dst[*pos + i] = static_cast<u8>(rev[n - 1u - i]);
    *pos += n;
    return true;
}

inline bool HeaderNameEqCi(const u8* buf, usize len, const char* expected)
{
    const usize elen = StrLen(expected);
    if (len != elen)
        return false;
    for (usize i = 0; i < len; ++i)
    {
        if (ToLowerAscii(static_cast<char>(buf[i])) != ToLowerAscii(expected[i]))
            return false;
    }
    return true;
}

inline bool HasPrefixCi(const u8* buf, usize len, const char* prefix)
{
    const usize plen = StrLen(prefix);
    if (len < plen)
        return false;
    for (usize i = 0; i < plen; ++i)
    {
        if (ToLowerAscii(static_cast<char>(buf[i])) != ToLowerAscii(prefix[i]))
            return false;
    }
    return true;
}

inline bool ContainsTokenCi(const u8* buf, usize len, const char* token)
{
    const usize tlen = StrLen(token);
    if (tlen == 0 || len < tlen)
        return false;
    for (usize i = 0; i + tlen <= len; ++i)
    {
        bool match = true;
        for (usize j = 0; j < tlen; ++j)
        {
            if (ToLowerAscii(static_cast<char>(buf[i + j])) != ToLowerAscii(token[j]))
            {
                match = false;
                break;
            }
        }
        if (match)
            return true;
    }
    return false;
}

inline void TrimOws(const u8** data, usize* len)
{
    while (*len > 0 && ((*data)[0] == ' ' || (*data)[0] == '\t'))
    {
        ++(*data);
        --(*len);
    }
    while (*len > 0 && ((*data)[*len - 1u] == ' ' || (*data)[*len - 1u] == '\t'))
    {
        --(*len);
    }
}

bool ParseDecUsize(const u8* buf, usize len, usize* out)
{
    if (len == 0)
        return false;
    usize val = 0;
    for (usize i = 0; i < len; ++i)
    {
        if (buf[i] < '0' || buf[i] > '9')
            return false;
        const usize d = static_cast<usize>(buf[i] - '0');
        if (val > (kDohMaxDnsMessageBytes * 4u) / 10u)
            return false; // overflow guard
        val = val * 10u + d;
    }
    *out = val;
    return true;
}

// True once the header block is complete and Content-Length body bytes are present.
// Chunked / close-delimited responses return false: keep reading to EOF. A response carrying both
// Transfer-Encoding: chunked and Content-Length is chunked (RFC 9112 6.3): it is never complete by length.
// Also true, so the caller stops reading, when two Content-Length fields disagree: that response is
// rejected by the header parser whatever follows.
bool ResponseCompleteByLength(const u8* buf, usize len)
{
    usize hdr_end = 0;
    bool found = false;
    for (usize i = 0; i + 3u < len; ++i)
    {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n')
        {
            hdr_end = i;
            found = true;
            break;
        }
    }
    if (!found)
        return false;
    bool have_cl = false;
    usize cl = 0;
    usize cur = 0;
    while (cur < hdr_end)
    {
        usize next = cur;
        while (next + 1u < hdr_end && !(buf[next] == '\r' && buf[next + 1u] == '\n'))
            ++next;
        const usize line_len = (next + 1u < hdr_end) ? (next - cur) : (hdr_end - cur);
        const u8* line = buf + cur;
        usize colon = 0;
        while (colon < line_len && line[colon] != ':')
            ++colon;
        if (colon < line_len && HeaderNameEqCi(line, colon, "Content-Length"))
        {
            const u8* v = line + colon + 1u;
            usize vlen = line_len - (colon + 1u);
            TrimOws(&v, &vlen);
            usize this_cl = 0;
            if (!ParseDecUsize(v, vlen, &this_cl))
                return false;
            // Two Content-Length fields that disagree make the framing ambiguous (RFC 9110 8.6).
            // Stop reading now: the header parser in DohResolve rejects the same response.
            if (have_cl && this_cl != cl)
                return true;
            cl = this_cl;
            have_cl = true;
        }
        else if (colon < line_len && HeaderNameEqCi(line, colon, "Transfer-Encoding"))
        {
            if (ContainsTokenCi(line + colon + 1u, line_len - (colon + 1u), "chunked"))
                return false;
        }
        cur = (next + 1u < hdr_end) ? (next + 2u) : hdr_end;
    }
    return have_cl && (len - (hdr_end + 4u)) >= cl;
}

// In-place chunked transfer decoder: `buf` holds the raw chunked stream of length
// `raw_len`. Since each chunk header + CRLF strictly precedes its payload bytes,
// `written <= off` holds throughout, making in-place compaction completely safe.
bool DecodeChunkedBodyInPlace(u8* buf, usize raw_len, usize out_cap, usize* out_len)
{
    usize off = 0;
    usize written = 0;
    while (off < raw_len)
    {
        usize line_end = off;
        while (line_end + 1u < raw_len && !(buf[line_end] == '\r' && buf[line_end + 1u] == '\n'))
            ++line_end;
        if (line_end + 1u >= raw_len)
            return false;

        usize chunk_size = 0;
        bool saw_digit = false;
        for (usize i = off; i < line_end; ++i)
        {
            const u8 c = buf[i];
            if (c == ';')
                break;
            u32 nib = 0;
            if (c >= '0' && c <= '9')
                nib = static_cast<u32>(c - '0');
            else if (c >= 'a' && c <= 'f')
                nib = static_cast<u32>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                nib = static_cast<u32>(c - 'A' + 10);
            else if (c == ' ' || c == '\t')
                continue;
            else
                return false;
            saw_digit = true;
            if (chunk_size > (kDohMaxDnsMessageBytes >> 4))
                return false;
            chunk_size = (chunk_size << 4) | static_cast<usize>(nib);
        }
        if (!saw_digit)
            return false;

        off = line_end + 2u; // skip CRLF
        if (chunk_size == 0)
        {
            if (off + 2u <= raw_len && buf[off] == '\r' && buf[off + 1u] == '\n')
            {
                *out_len = written;
                return true;
            }
            while (off + 1u < raw_len)
            {
                if (buf[off] == '\r' && buf[off + 1u] == '\n')
                {
                    *out_len = written;
                    return true;
                }
                usize te = off;
                while (te + 1u < raw_len && !(buf[te] == '\r' && buf[te + 1u] == '\n'))
                    ++te;
                if (te + 1u >= raw_len)
                    return false;
                off = te + 2u;
            }
            return false;
        }

        if (chunk_size > raw_len - off || raw_len - (off + chunk_size) < 2u)
            return false;
        if (chunk_size > out_cap - written)
            return false;
        for (usize i = 0; i < chunk_size; ++i)
            buf[written + i] = buf[off + i];
        written += chunk_size;
        off += chunk_size;
        if (buf[off] != '\r' || buf[off + 1u] != '\n')
            return false;
        off += 2u;
    }
    return false;
}

// Validate and skip a DNS wire name with bounded compression pointer-loop guard.
bool SkipDnsNameSafe(const u8* pkt, usize pkt_len, usize offset, usize* out_next_offset)
{
    if (offset >= pkt_len)
        return false;

    usize cur = offset;
    usize wire_len = 0;
    usize end_offset = 0;
    bool jumped = false;
    u32 jumps = 0;
    usize visited_pos[kDohMaxCompressionJumps] = {};
    usize visited_target[kDohMaxCompressionJumps] = {};

    while (true)
    {
        if (cur >= pkt_len)
            return false;
        const u8 b = pkt[cur];
        const u8 tag = static_cast<u8>(b & 0xC0u);
        if (b == 0u)
        {
            ++wire_len;
            if (wire_len > 255u)
                return false;
            if (!jumped)
                end_offset = cur + 1u;
            break;
        }
        if (tag == 0xC0u)
        {
            if (jumps >= kDohMaxCompressionJumps || cur + 1u >= pkt_len)
                return false;
            const usize target = (static_cast<usize>(b & 0x3Fu) << 8) | static_cast<usize>(pkt[cur + 1u]);
            if (target < 12u || target >= pkt_len || target == cur)
                return false;
            for (u32 j = 0; j < jumps; ++j)
            {
                if (visited_pos[j] == target || visited_target[j] == target || visited_pos[j] == cur)
                    return false;
            }
            visited_pos[jumps] = cur;
            visited_target[jumps] = target;
            ++jumps;
            if (!jumped)
            {
                end_offset = cur + 2u;
                jumped = true;
            }
            cur = target;
            continue;
        }
        if (tag != 0u)
            return false;

        const usize llen = static_cast<usize>(b);
        if (llen > 63u || llen > pkt_len - (cur + 1u))
            return false;
        wire_len += 1u + llen;
        if (wire_len >= 255u)
            return false;
        cur += 1u + llen;
    }

    *out_next_offset = end_offset;
    return true;
}

bool EncodeDnsName(const char* name, u8* out, usize cap, usize* out_written)
{
    if (name == nullptr || out == nullptr || out_written == nullptr || cap == 0)
        return false;
    usize len = StrLen(name);
    if (len == 0)
        return false;
    if (name[len - 1u] == '.')
        --len;
    if (len == 0)
        return false;

    usize off = 0;
    usize i = 0;
    while (i < len)
    {
        const usize start = i;
        while (i < len && name[i] != '.')
            ++i;
        const usize llen = i - start;
        if (llen == 0 || llen > 63u)
            return false;
        if (off + 1u + llen + 1u > 255u || off + 1u + llen + 1u > cap)
            return false;
        out[off++] = static_cast<u8>(llen);
        for (usize j = 0; j < llen; ++j)
            out[off++] = static_cast<u8>(name[start + j]);
        if (i < len && name[i] == '.')
        {
            ++i;
            if (i == len)
                return false;
        }
    }
    if (off >= cap)
        return false;
    out[off++] = 0u;
    *out_written = off;
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// RFC 4648 §5 Base64url (unpadded)
// ---------------------------------------------------------------------------

bool DohBase64UrlEncode(const u8* in, usize in_len, char* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr || (in == nullptr && in_len > 0))
        return false;
    const usize encoded_len = DohBase64UrlEncodedLen(in_len);
    if (out_cap < encoded_len + 1u)
        return false;

    usize si = 0;
    usize di = 0;
    while (si + 3u <= in_len)
    {
        const u32 triple =
            (static_cast<u32>(in[si]) << 16) | (static_cast<u32>(in[si + 1u]) << 8) | static_cast<u32>(in[si + 2u]);
        out[di++] = kBase64UrlAlphabet[(triple >> 18) & 0x3Fu];
        out[di++] = kBase64UrlAlphabet[(triple >> 12) & 0x3Fu];
        out[di++] = kBase64UrlAlphabet[(triple >> 6) & 0x3Fu];
        out[di++] = kBase64UrlAlphabet[triple & 0x3Fu];
        si += 3u;
    }

    const usize rem = in_len - si;
    if (rem == 1u)
    {
        const u32 v = static_cast<u32>(in[si]) << 4;
        out[di++] = kBase64UrlAlphabet[(v >> 6) & 0x3Fu];
        out[di++] = kBase64UrlAlphabet[v & 0x3Fu];
    }
    else if (rem == 2u)
    {
        const u32 v = (static_cast<u32>(in[si]) << 10) | (static_cast<u32>(in[si + 1u]) << 2);
        out[di++] = kBase64UrlAlphabet[(v >> 12) & 0x3Fu];
        out[di++] = kBase64UrlAlphabet[(v >> 6) & 0x3Fu];
        out[di++] = kBase64UrlAlphabet[v & 0x3Fu];
    }

    out[di] = '\0';
    *out_len = di;
    return true;
}

bool DohBase64UrlDecode(const char* in, usize in_len, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr || (in == nullptr && in_len > 0))
        return false;
    const usize rem = in_len % 4u;
    if (rem == 1u)
        return false; // Invalid unpadded base64url length

    const usize decoded_len = (in_len / 4u) * 3u + ((rem == 0u) ? 0u : (rem - 1u));
    if (out_cap < decoded_len)
        return false;

    usize si = 0;
    usize di = 0;
    while (si + 4u <= in_len)
    {
        const i32 a = Base64UrlValue(in[si]);
        const i32 b = Base64UrlValue(in[si + 1u]);
        const i32 c = Base64UrlValue(in[si + 2u]);
        const i32 d = Base64UrlValue(in[si + 3u]);
        if (a < 0 || b < 0 || c < 0 || d < 0)
            return false;
        const u32 triple = (static_cast<u32>(a) << 18) | (static_cast<u32>(b) << 12) | (static_cast<u32>(c) << 6) |
                           static_cast<u32>(d);
        out[di++] = static_cast<u8>((triple >> 16) & 0xFFu);
        out[di++] = static_cast<u8>((triple >> 8) & 0xFFu);
        out[di++] = static_cast<u8>(triple & 0xFFu);
        si += 4u;
    }

    if (rem == 2u)
    {
        const i32 a = Base64UrlValue(in[si]);
        const i32 b = Base64UrlValue(in[si + 1u]);
        if (a < 0 || b < 0)
            return false;
        // RFC 4648 §3.5: low 4 bits of b must be zero.
        if ((b & 0x0F) != 0)
            return false;
        out[di++] = static_cast<u8>((static_cast<u32>(a) << 2) | (static_cast<u32>(b) >> 4));
    }
    else if (rem == 3u)
    {
        const i32 a = Base64UrlValue(in[si]);
        const i32 b = Base64UrlValue(in[si + 1u]);
        const i32 c = Base64UrlValue(in[si + 2u]);
        if (a < 0 || b < 0 || c < 0)
            return false;
        // RFC 4648 §3.5: low 2 bits of c must be zero.
        if ((c & 0x03) != 0)
            return false;
        const u32 v = (static_cast<u32>(a) << 12) | (static_cast<u32>(b) << 6) | static_cast<u32>(c);
        out[di++] = static_cast<u8>((v >> 10) & 0xFFu);
        out[di++] = static_cast<u8>((v >> 2) & 0xFFu);
    }

    *out_len = di;
    return true;
}

// ---------------------------------------------------------------------------
// RFC 8484 Wire-Format DNS Query Builder & Response Parser
// ---------------------------------------------------------------------------

bool DohBuildDnsQuery(const char* hostname, DohRecordType qtype, u16 txid, u8* out, usize cap, usize* out_len)
{
    if (hostname == nullptr || out == nullptr || out_len == nullptr || cap < 17u)
        return false;
    if (qtype != DohRecordType::A && qtype != DohRecordType::AAAA)
        return false;

    // 12-byte RFC 1035 DNS Header: ID=txid, Flags=0x0100 (RD=1), QDCOUNT=1.
    StoreBe16(out + 0u, txid);
    StoreBe16(out + 2u, 0x0100u);
    StoreBe16(out + 4u, 1u);
    StoreBe16(out + 6u, 0u);
    StoreBe16(out + 8u, 0u);
    StoreBe16(out + 10u, 0u);

    usize name_len = 0;
    if (!EncodeDnsName(hostname, out + 12u, cap - 12u, &name_len))
        return false;

    usize off = 12u + name_len;
    if (cap - off < 4u)
        return false;
    StoreBe16(out + off, static_cast<u16>(qtype));
    StoreBe16(out + off + 2u, 1u); // QCLASS = IN
    off += 4u;

    *out_len = off;
    return true;
}

bool DohParseDnsResponse(const u8* pkt, usize pkt_len, DohDnsResponse* out)
{
    if (pkt == nullptr || out == nullptr || pkt_len < 12u || pkt_len > kDohMaxDnsMessageBytes)
        return false;

    *out = DohDnsResponse{};
    out->txid = LoadBe16(pkt + 0u);
    out->flags = LoadBe16(pkt + 2u);
    if ((out->flags & 0x8000u) == 0)
        return false; // QR bit must be 1 (response)
    out->rcode = static_cast<u8>(out->flags & 0x000Fu);

    const u16 qdcount = LoadBe16(pkt + 4u);
    const u16 ancount = LoadBe16(pkt + 6u);
    usize off = 12u;

    for (u16 i = 0; i < qdcount; ++i)
    {
        usize next = 0;
        if (!SkipDnsNameSafe(pkt, pkt_len, off, &next))
            return false;
        off = next;
        if (pkt_len - off < 4u)
            return false;
        off += 4u;
    }

    bool has_ttl = false;
    u32 min_ttl = 0xFFFFFFFFu;

    for (u16 i = 0; i < ancount; ++i)
    {
        usize next = 0;
        if (!SkipDnsNameSafe(pkt, pkt_len, off, &next))
            return false;
        off = next;
        if (pkt_len - off < 10u)
            return false;

        const u16 rtype = LoadBe16(pkt + off);
        const u16 rclass = LoadBe16(pkt + off + 2u);
        const u32 ttl = LoadBe32(pkt + off + 4u);
        const u16 rdlength = LoadBe16(pkt + off + 8u);
        off += 10u;

        if (rdlength > pkt_len - off)
            return false;

        if (rclass == 1u) // IN
        {
            if (rtype == static_cast<u16>(DohRecordType::A) && rdlength == 4u)
            {
                if (out->ipv4_count < kDohMaxRecords)
                {
                    for (u32 b = 0; b < 4u; ++b)
                        out->ipv4_addrs[out->ipv4_count][b] = pkt[off + b];
                    out->ipv4_ttls[out->ipv4_count] = ttl;
                    ++out->ipv4_count;
                }
                if (!has_ttl || ttl < min_ttl)
                {
                    min_ttl = ttl;
                    has_ttl = true;
                }
            }
            else if (rtype == static_cast<u16>(DohRecordType::AAAA) && rdlength == 16u)
            {
                if (out->ipv6_count < kDohMaxRecords)
                {
                    for (u32 b = 0; b < 16u; ++b)
                        out->ipv6_addrs[out->ipv6_count][b] = pkt[off + b];
                    out->ipv6_ttls[out->ipv6_count] = ttl;
                    ++out->ipv6_count;
                }
                if (!has_ttl || ttl < min_ttl)
                {
                    min_ttl = ttl;
                    has_ttl = true;
                }
            }
        }
        off += rdlength;
    }

    out->min_ttl = has_ttl ? min_ttl : 0u;
    return true;
}

// ---------------------------------------------------------------------------
// RFC 8484 HTTP/1.1 GET & POST over HttpTransport
// ---------------------------------------------------------------------------

bool DohFormatHttpRequest(const DohRequestConfig& cfg, const u8* dns_wire, usize dns_wire_len, u8* out, usize cap,
                          usize* out_len)
{
    if (out == nullptr || out_len == nullptr || dns_wire == nullptr || dns_wire_len == 0 ||
        dns_wire_len > kDohMaxQueryBytes)
        return false;
    if (!IsHeaderSafe(cfg.host) || !IsHeaderSafe(cfg.path) || cfg.path[0] != '/')
        return false;

    usize pos = 0;
    if (cfg.method == DohMethod::Get)
    {
        char b64[700]; // DohBase64UrlEncodedLen(512) = 683 + 1
        usize b64_len = 0;
        if (!DohBase64UrlEncode(dns_wire, dns_wire_len, b64, sizeof(b64), &b64_len))
            return false;

        if (!AppendStr(out, &pos, cap, "GET "))
            return false;
        if (!AppendStr(out, &pos, cap, cfg.path))
            return false;
        if (!AppendStr(out, &pos, cap, "?dns="))
            return false;
        if (!AppendStr(out, &pos, cap, b64))
            return false;
        if (!AppendStr(out, &pos, cap, " HTTP/1.1\r\nHost: "))
            return false;
        if (!AppendStr(out, &pos, cap, cfg.host))
            return false;
        if (!AppendStr(out, &pos, cap, "\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"))
            return false;
        *out_len = pos;
        return true;
    }

    // POST /dns-query
    if (!AppendStr(out, &pos, cap, "POST "))
        return false;
    if (!AppendStr(out, &pos, cap, cfg.path))
        return false;
    if (!AppendStr(out, &pos, cap, " HTTP/1.1\r\nHost: "))
        return false;
    if (!AppendStr(out, &pos, cap, cfg.host))
        return false;
    if (!AppendStr(out, &pos, cap,
                   "\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                   "Content-Length: "))
        return false;
    if (!AppendUsizeDec(out, &pos, cap, dns_wire_len))
        return false;
    if (!AppendStr(out, &pos, cap, "\r\nConnection: close\r\n\r\n"))
        return false;
    if (!AppendBytes(out, &pos, cap, dns_wire, dns_wire_len))
        return false;

    *out_len = pos;
    return true;
}

DohStatus DohResolve(const DohRequestConfig& cfg, const char* hostname, DohRecordType qtype,
                     duetos::net::http::HttpTransport* transport, DohDnsResponse* out, u16* out_http_status)
{
    if (out_http_status != nullptr)
        *out_http_status = 0u;
    if (hostname == nullptr || transport == nullptr || transport->read == nullptr || transport->write == nullptr ||
        out == nullptr)
        return DohStatus::InvalidArgument;

    // Single shared HTTP I/O buffer (request phase then response phase) keeps kernel stack compact.
    u8 io_buf[kDohMaxHttpBufBytes];
    usize req_len = 0;
    {
        u8 dns_query[kDohMaxQueryBytes];
        usize dns_query_len = 0;
        if (!DohBuildDnsQuery(hostname, qtype, cfg.txid, dns_query, sizeof(dns_query), &dns_query_len))
            return DohStatus::EncodeError;
        if (!DohFormatHttpRequest(cfg, dns_query, dns_query_len, io_buf, sizeof(io_buf), &req_len))
            return DohStatus::EncodeError;
    }

    // Write full HTTP request through HttpTransport.
    usize sent = 0;
    while (sent < req_len)
    {
        const i64 n = transport->write(transport->ctx, io_buf + sent, static_cast<u32>(req_len - sent));
        if (n <= 0)
            return DohStatus::TransportWriteError;
        sent += static_cast<usize>(n);
    }

    // Read HTTP response into the same bounded buffer until EOF or capacity reached.
    u8* resp_buf = io_buf;
    usize resp_len = 0;
    while (resp_len < sizeof(io_buf))
    {
        const i64 n = transport->read(transport->ctx, resp_buf + resp_len, static_cast<u32>(sizeof(io_buf) - resp_len));
        if (n < 0)
            return DohStatus::TransportReadError;
        if (n == 0)
            break;
        if (static_cast<usize>(n) > sizeof(io_buf) - resp_len)
            return DohStatus::TransportReadError;
        resp_len += static_cast<usize>(n);
        // A complete Content-Length body ends the read: a keep-alive server never sends EOF and a
        // TLS bare FIN after the body must not turn a complete answer into a transport error.
        if (ResponseCompleteByLength(resp_buf, resp_len))
            break;
    }

    // Locate end of HTTP header block ("\r\n\r\n").
    usize hdr_end = 0;
    bool found_hdr_end = false;
    for (usize i = 0; i + 3u < resp_len; ++i)
    {
        if (resp_buf[i] == '\r' && resp_buf[i + 1u] == '\n' && resp_buf[i + 2u] == '\r' && resp_buf[i + 3u] == '\n')
        {
            hdr_end = i;
            found_hdr_end = true;
            break;
        }
    }
    if (!found_hdr_end)
        return DohStatus::HttpProtocolError;

    // Parse status line: "HTTP/1.x SSS ..."
    usize line_end = 0;
    while (line_end + 1u < hdr_end && !(resp_buf[line_end] == '\r' && resp_buf[line_end + 1u] == '\n'))
        ++line_end;
    if (line_end < 12u || !HasPrefixCi(resp_buf, line_end, "HTTP/1.") || resp_buf[8] != ' ')
        return DohStatus::HttpProtocolError;
    if (resp_buf[9] < '0' || resp_buf[9] > '9' || resp_buf[10] < '0' || resp_buf[10] > '9' || resp_buf[11] < '0' ||
        resp_buf[11] > '9')
        return DohStatus::HttpProtocolError;

    const u16 status_code =
        static_cast<u16>((resp_buf[9] - '0') * 100 + (resp_buf[10] - '0') * 10 + (resp_buf[11] - '0'));
    if (out_http_status != nullptr)
        *out_http_status = status_code;

    // Parse headers.
    bool content_type_ok = false;
    bool has_content_length = false;
    usize content_length = 0;
    bool is_chunked = false;

    usize cur = line_end + 2u;
    while (cur < hdr_end)
    {
        usize next = cur;
        while (next + 1u < hdr_end && !(resp_buf[next] == '\r' && resp_buf[next + 1u] == '\n'))
            ++next;
        const usize hline_len = (next + 1u < hdr_end) ? (next - cur) : (hdr_end - cur);
        const u8* hline = resp_buf + cur;

        usize colon = 0;
        while (colon < hline_len && hline[colon] != ':')
            ++colon;
        if (colon == 0 || colon >= hline_len)
            return DohStatus::HttpProtocolError;

        const u8* name_ptr = hline;
        const usize name_len = colon;
        const u8* val_ptr = hline + colon + 1u;
        usize val_len = hline_len - (colon + 1u);
        TrimOws(&val_ptr, &val_len);

        if (HeaderNameEqCi(name_ptr, name_len, "Content-Type"))
        {
            const usize mt_len = StrLen(kDohMediaType);
            if (HasPrefixCi(val_ptr, val_len, kDohMediaType) &&
                (val_len == mt_len || val_ptr[mt_len] == ';' || val_ptr[mt_len] == ' ' || val_ptr[mt_len] == '\t'))
            {
                content_type_ok = true;
            }
        }
        else if (HeaderNameEqCi(name_ptr, name_len, "Content-Length"))
        {
            usize this_length = 0;
            if (!ParseDecUsize(val_ptr, val_len, &this_length))
                return DohStatus::HttpProtocolError;
            // Repeated Content-Length is tolerated only when every value is identical
            // (RFC 9110 8.6); differing values are a smuggling vector and are rejected, never
            // resolved by taking the first or the last.
            if (has_content_length && this_length != content_length)
                return DohStatus::HttpProtocolError;
            content_length = this_length;
            has_content_length = true;
        }
        else if (HeaderNameEqCi(name_ptr, name_len, "Transfer-Encoding"))
        {
            if (ContainsTokenCi(val_ptr, val_len, "chunked"))
                is_chunked = true;
        }

        cur = (next + 1u < hdr_end) ? (next + 2u) : hdr_end;
    }

    if (status_code != 200u)
        return DohStatus::HttpStatusError;
    if (!content_type_ok)
        return DohStatus::BadContentType;

    u8* raw_body = resp_buf + hdr_end + 4u;
    const usize raw_body_len = resp_len - (hdr_end + 4u);

    const u8* dns_body = nullptr;
    usize dns_body_len = 0;

    if (is_chunked)
    {
        if (!DecodeChunkedBodyInPlace(raw_body, raw_body_len, kDohMaxDnsMessageBytes, &dns_body_len))
            return DohStatus::HttpProtocolError;
        dns_body = raw_body;
    }
    else if (has_content_length)
    {
        if (content_length > kDohMaxDnsMessageBytes)
            return DohStatus::ResponseTooLarge;
        if (raw_body_len < content_length)
            return DohStatus::TransportReadError;
        dns_body = raw_body;
        dns_body_len = content_length;
    }
    else
    {
        if (raw_body_len > kDohMaxDnsMessageBytes)
            return DohStatus::ResponseTooLarge;
        dns_body = raw_body;
        dns_body_len = raw_body_len;
    }

    if (!DohParseDnsResponse(dns_body, dns_body_len, out))
        return DohStatus::DnsDecodeError;

    return DohStatus::Ok;
}

} // namespace duetos::net::doh
