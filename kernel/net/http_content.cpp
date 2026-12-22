/*
 * DuetOS - HTTP Content-Encoding decoding. Contract in http_content.h.
 */

#include "net/http_content.h"

#include "util/adler32.h"
#include "util/crc32.h"
#include "util/deflate.h"

namespace duetos::net::http
{

namespace
{

bool StrEqI(const char* a, const char* b)
{
    for (;; ++a, ++b)
    {
        const char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a + ('a' - 'A')) : *a;
        const char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b + ('a' - 'A')) : *b;
        if (ca != cb)
            return false;
        if (ca == '\0')
            return true;
    }
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

} // namespace

bool DecompressHttpBody(const char* content_encoding, const u8* src, u32 src_len, u8* dst, u32 dst_cap, u32* out_len)
{
    if (content_encoding == nullptr || src == nullptr || dst == nullptr || out_len == nullptr || src_len == 0u ||
        dst_cap == 0u)
        return false;
    *out_len = 0u;

    if (StrEqI(content_encoding, "gzip") || StrEqI(content_encoding, "x-gzip"))
    {
        // RFC 1952: 10-byte header + deflate stream + 8-byte trailer (CRC32 + ISIZE).
        if (src_len < 18u || src[0] != 0x1Fu || src[1] != 0x8Bu || src[2] != 0x08u)
            return false;
        const u8 flg = src[3];
        if ((flg & 0xE0u) != 0u)
            return false; // reserved flags set
        u32 off = 10u;
        const u32 body_end = src_len - 8u;
        if ((flg & 0x04u) != 0u) // FEXTRA
        {
            if (off + 2u > body_end)
                return false;
            const u32 xlen = static_cast<u32>(src[off]) | (static_cast<u32>(src[off + 1u]) << 8);
            off += 2u;
            if (xlen > body_end - off)
                return false;
            off += xlen;
        }
        if ((flg & 0x08u) != 0u) // FNAME (NUL-terminated)
        {
            while (off < body_end && src[off] != 0u)
                ++off;
            if (off >= body_end)
                return false;
            ++off;
        }
        if ((flg & 0x10u) != 0u) // FCOMMENT (NUL-terminated)
        {
            while (off < body_end && src[off] != 0u)
                ++off;
            if (off >= body_end)
                return false;
            ++off;
        }
        if ((flg & 0x02u) != 0u) // FHCRC
        {
            if (off + 2u > body_end)
                return false;
            off += 2u;
        }
        if (off > body_end)
            return false;
        const auto res = util::DeflateInflate(src + off, body_end - off, dst, dst_cap);
        if (!res.has_value())
            return false;
        const u8* const trailer = src + body_end;
        if (LoadLe32(trailer) != util::Crc32(dst, res.value()) || LoadLe32(trailer + 4) != res.value())
            return false;
        *out_len = res.value();
        return true;
    }

    if (StrEqI(content_encoding, "deflate"))
    {
        // RFC 1950 zlib wrapper (2-byte header + 4-byte Adler-32)
        // when valid, falling back to raw RFC 1951 DEFLATE for servers that omit zlib.
        if (src_len >= 6u && (src[0] & 0x0Fu) == 8u && ((src[0] >> 4) & 0x0Fu) <= 7u &&
            (((static_cast<u32>(src[0]) << 8) | src[1]) % 31u) == 0u)
        {
            // FDICT names a preset dictionary HTTP has no way to supply. No
            // fallback to raw DEFLATE from here: that would skip the checksum.
            if ((src[1] & 0x20u) != 0u)
                return false;
            const auto zres = util::DeflateInflate(src + 2, src_len - 6u, dst, dst_cap);
            if (!zres.has_value() || LoadBe32(src + src_len - 4u) != util::Adler32(dst, zres.value()))
                return false;
            *out_len = zres.value();
            return true;
        }
        const auto raw_res = util::DeflateInflate(src, src_len, dst, dst_cap);
        if (!raw_res.has_value())
            return false;
        *out_len = raw_res.value();
        return true;
    }

    return false;
}

} // namespace duetos::net::http
