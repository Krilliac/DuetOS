#include "apps/browser/favicon.h"

#include "web/jpeg.h"
#include "web/png.h"

namespace duetos::apps::browser
{

namespace
{
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kFaviconArenaBytes = 768u * 1024u;
alignas(16) u8 g_faviconArenaBuf[kFaviconArenaBytes];

char ToLowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f';
}

bool SliceEqI(const char* s, u32 len, const char* lit)
{
    u32 i = 0;
    for (; i < len && lit[i] != '\0'; ++i)
    {
        if (ToLowerAscii(s[i]) != ToLowerAscii(lit[i]))
            return false;
    }
    return i == len && lit[i] == '\0';
}

bool StartsWithI(const char* s, u32 len, const char* prefix)
{
    u32 i = 0;
    for (; prefix[i] != '\0'; ++i)
    {
        if (i >= len || ToLowerAscii(s[i]) != ToLowerAscii(prefix[i]))
            return false;
    }
    return true;
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

bool HasPngSig(const u8* data, u32 len)
{
    static constexpr u8 kPngSig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    if (data == nullptr || len < 8u)
        return false;
    for (u32 i = 0; i < 8u; ++i)
    {
        if (data[i] != kPngSig[i])
            return false;
    }
    return true;
}

bool HasBmpSig(const u8* data, u32 len)
{
    return data != nullptr && len >= 54u && data[0] == 'B' && data[1] == 'M';
}

bool HasIcoSig(const u8* data, u32 len)
{
    if (data == nullptr || len < 22u)
        return false;
    return ReadLe16(data) == 0u && ReadLe16(data + 2u) == 1u && ReadLe16(data + 4u) >= 1u;
}

void ResampleRgbaTo16x16(const u8* rgba, u32 srcW, u32 srcH, TabFavicon* out)
{
    for (u32 dy = 0u; dy < kTabFaviconDim; ++dy)
    {
        const u32 sy = static_cast<u32>((static_cast<u64>(dy) * srcH) / kTabFaviconDim);
        for (u32 dx = 0u; dx < kTabFaviconDim; ++dx)
        {
            const u32 sx = static_cast<u32>((static_cast<u64>(dx) * srcW) / kTabFaviconDim);
            const u8* p = rgba + (static_cast<u64>(sy) * srcW + sx) * 4u;
            const u32 r = p[0];
            const u32 g = p[1];
            const u32 b = p[2];
            const u32 a = p[3];
            out->pixels[dy * kTabFaviconDim + dx] = (a << 24u) | (r << 16u) | (g << 8u) | b;
        }
    }
    out->valid = true;
}

bool DecodePngFavicon(const u8* data, u32 len, TabFavicon* out)
{
    if (!HasPngSig(data, len) || len < 33u)
        return false;
    // Validate IHDR dimensions before decoding into the bounded arena.
    if (data[12] != 'I' || data[13] != 'H' || data[14] != 'D' || data[15] != 'R')
        return false;
    const u32 w = ReadBe32(data + 16u);
    const u32 h = ReadBe32(data + 20u);
    if (w == 0u || h == 0u || w > kFaviconMaxSourceDim || h > kFaviconMaxSourceDim)
        return false;

    duetos::web::PngArena arena(g_faviconArenaBuf, kFaviconArenaBytes);
    duetos::web::PngImage img{};
    if (!duetos::web::PngDecode(data, len, arena, &img) || img.pixels == nullptr)
        return false;
    if (img.width == 0u || img.height == 0u || img.width > kFaviconMaxSourceDim || img.height > kFaviconMaxSourceDim)
        return false;

    ResampleRgbaTo16x16(img.pixels, img.width, img.height, out);
    return true;
}

bool DecodeJpegFavicon(const u8* data, u32 len, TabFavicon* out)
{
    if (!duetos::web::JpegHasMagic(data, len))
        return false;
    duetos::web::JpegHeaderInfo hdr{};
    if (!duetos::web::JpegProbeHeader(data, len, &hdr) || !hdr.ok || !hdr.supported)
        return false;
    if (hdr.width == 0u || hdr.height == 0u || hdr.width > kFaviconMaxSourceDim || hdr.height > kFaviconMaxSourceDim)
        return false;
    const u64 need = duetos::web::JpegEstimateArenaBytes(hdr.width, hdr.height, hdr.components, hdr.progressive);
    if (need == 0u || need > kFaviconArenaBytes)
        return false;

    duetos::web::PngArena arena(g_faviconArenaBuf, kFaviconArenaBytes);
    duetos::web::JpegImage img{};
    if (!duetos::web::JpegDecode(data, len, arena, &img) || img.pixels == nullptr)
        return false;
    if (img.width != hdr.width || img.height != hdr.height)
        return false;

    ResampleRgbaTo16x16(img.pixels, img.width, img.height, out);
    return true;
}

// Decode raw uncompressed 24/32-bpp BGR/BGRA pixel rows into a 16x16 TabFavicon.
// Optional `andMask` (1-bpp ICO transparency mask, 4-byte padded rows) marks
// transparent pixels when bit == 1.
bool DecodeDibPixels(const u8* pixels, u32 pixelsLen, u32 srcW, u32 srcH, u16 bpp, bool topDown, const u8* andMask,
                     u32 andMaskLen, TabFavicon* out)
{
    if (srcW == 0u || srcH == 0u || srcW > kFaviconMaxSourceDim || srcH > kFaviconMaxSourceDim)
        return false;
    if (bpp != 24u && bpp != 32u)
        return false;

    const u64 rawRow = static_cast<u64>(srcW) * (bpp / 8u);
    const u64 rowStride = (rawRow + 3u) & ~static_cast<u64>(3u);
    const u64 totalBytes = rowStride * srcH;
    if (totalBytes > pixelsLen)
        return false;

    const u64 andRowStride = (((static_cast<u64>(srcW) + 31u) / 32u) * 4u);
    const bool hasAndMask = (andMask != nullptr && andRowStride * srcH <= andMaskLen);

    bool anyAlphaNonZero = false;
    if (bpp == 32u)
    {
        for (u32 y = 0u; y < srcH && !anyAlphaNonZero; ++y)
        {
            const u8* row = pixels + static_cast<u64>(y) * rowStride;
            for (u32 x = 0u; x < srcW; ++x)
            {
                if (row[x * 4u + 3u] != 0u)
                {
                    anyAlphaNonZero = true;
                    break;
                }
            }
        }
    }

    for (u32 dy = 0u; dy < kTabFaviconDim; ++dy)
    {
        const u32 logicalY = static_cast<u32>((static_cast<u64>(dy) * srcH) / kTabFaviconDim);
        const u32 storedY = topDown ? logicalY : (srcH - 1u - logicalY);
        const u8* srow = pixels + static_cast<u64>(storedY) * rowStride;
        const u8* arow = hasAndMask ? (andMask + static_cast<u64>(storedY) * andRowStride) : nullptr;
        for (u32 dx = 0u; dx < kTabFaviconDim; ++dx)
        {
            const u32 sx = static_cast<u32>((static_cast<u64>(dx) * srcW) / kTabFaviconDim);
            const u32 bytesPerPx = (bpp == 32u) ? 4u : 3u;
            const u8* p = srow + static_cast<u64>(sx) * bytesPerPx;
            const u32 b = p[0];
            const u32 g = p[1];
            const u32 r = p[2];
            u32 a = 0xFFu;
            if (bpp == 32u && anyAlphaNonZero)
            {
                a = p[3];
            }
            else if (arow != nullptr)
            {
                const u8 maskByte = arow[sx / 8u];
                const u8 bit = static_cast<u8>(0x80u >> (sx & 7u));
                if ((maskByte & bit) != 0u)
                    a = 0u;
            }
            out->pixels[dy * kTabFaviconDim + dx] = (a << 24u) | (r << 16u) | (g << 8u) | b;
        }
    }
    out->valid = true;
    return true;
}

bool DecodeBmpFavicon(const u8* data, u32 len, TabFavicon* out)
{
    if (!HasBmpSig(data, len))
        return false;
    const u32 pixelOff = ReadLe32(data + 10u);
    const u32 dibSize = ReadLe32(data + 14u);
    const u64 hdrEnd = 14ull + static_cast<u64>(dibSize);
    if (dibSize < 40u || hdrEnd > len || static_cast<u64>(pixelOff) < hdrEnd || pixelOff > len)
        return false;
    const i32 rawW = static_cast<i32>(ReadLe32(data + 18u));
    const i32 rawH = static_cast<i32>(ReadLe32(data + 22u));
    const u16 planes = ReadLe16(data + 26u);
    const u16 bpp = ReadLe16(data + 28u);
    const u32 compression = ReadLe32(data + 30u);
    if (rawW <= 0 || rawH == 0 || rawH == (-2147483647 - 1) || planes != 1u || compression != 0u)
        return false;
    const bool topDown = (rawH < 0);
    const u32 w = static_cast<u32>(rawW);
    const u32 h = topDown ? static_cast<u32>(-rawH) : static_cast<u32>(rawH);
    return DecodeDibPixels(data + pixelOff, len - pixelOff, w, h, bpp, topDown, nullptr, 0u, out);
}

bool DecodeIcoFavicon(const u8* data, u32 len, TabFavicon* out)
{
    if (!HasIcoSig(data, len))
        return false;
    const u16 count = ReadLe16(data + 4u);
    const u32 maxScan = (count < 16u) ? count : 16u;
    if (6u + static_cast<u64>(count) * 16u > len)
        return false;

    // Pick the entry closest to 16x16 that fits cleanly inside `data`.
    u32 bestIdx = maxScan;
    u32 bestDist = 0xFFFFFFFFu;
    for (u32 i = 0u; i < maxScan; ++i)
    {
        const u8* ent = data + 6u + i * 16u;
        const u32 ew = (ent[0] == 0u) ? 256u : ent[0];
        const u32 eh = (ent[1] == 0u) ? 256u : ent[1];
        const u32 bytesInRes = ReadLe32(ent + 8u);
        const u32 imgOff = ReadLe32(ent + 12u);
        if (bytesInRes == 0u || static_cast<u64>(imgOff) + bytesInRes > len)
            continue;
        if (ew > kFaviconMaxSourceDim || eh > kFaviconMaxSourceDim)
            continue;
        const u32 dw = (ew >= kTabFaviconDim) ? (ew - kTabFaviconDim) : (kTabFaviconDim - ew);
        const u32 dh = (eh >= kTabFaviconDim) ? (eh - kTabFaviconDim) : (kTabFaviconDim - eh);
        const u32 dist = dw + dh;
        if (dist < bestDist)
        {
            bestDist = dist;
            bestIdx = i;
        }
    }
    if (bestIdx >= maxScan)
        return false;

    const u8* ent = data + 6u + bestIdx * 16u;
    const u32 entryW = (ent[0] == 0u) ? 256u : ent[0];
    const u32 entryH = (ent[1] == 0u) ? 256u : ent[1];
    const u32 resLen = ReadLe32(ent + 8u);
    const u32 imgOff = ReadLe32(ent + 12u);
    const u8* res = data + imgOff;

    // Modern ICOs frequently embed a PNG payload directly.
    if (HasPngSig(res, resLen))
        return DecodePngFavicon(res, resLen, out);

    // Classic ICO DIB payload: 40-byte BITMAPINFOHEADER + XOR bitmap + AND mask.
    if (resLen < 40u)
        return false;
    const u32 dibSize = ReadLe32(res);
    if (dibSize < 40u || dibSize > resLen)
        return false;
    const i32 dibW = static_cast<i32>(ReadLe32(res + 4u));
    const i32 dibH = static_cast<i32>(ReadLe32(res + 8u));
    const u16 planes = ReadLe16(res + 12u);
    const u16 bpp = ReadLe16(res + 14u);
    const u32 compression = ReadLe32(res + 16u);
    if (dibW <= 0 || dibH <= 0 || planes != 1u || compression != 0u)
        return false;
    if (bpp != 24u && bpp != 32u)
        return false;

    const u32 w = static_cast<u32>(dibW);
    // In ICO DIBs, biHeight is normally 2 * icon_height (XOR + AND masks).
    u32 h = static_cast<u32>(dibH);
    if (h == entryH * 2u)
        h = entryH;
    else if (h > 1u && (h % 2u) == 0u && w == h / 2u)
        h = h / 2u;
    if (w != entryW && entryW != 0u && w > kFaviconMaxSourceDim)
        return false;

    const u64 xorRowStride = ((static_cast<u64>(w) * (bpp / 8u)) + 3u) & ~static_cast<u64>(3u);
    const u64 xorBytes = xorRowStride * h;
    if (dibSize + xorBytes > resLen)
        return false;
    const u8* andMask = res + dibSize + xorBytes;
    const u32 andMaskLen = static_cast<u32>(resLen - (dibSize + xorBytes));
    return DecodeDibPixels(res + dibSize, static_cast<u32>(xorBytes), w, h, bpp, /*topDown=*/false, andMask, andMaskLen,
                           out);
}

// Match `rel` attribute value: returns 2 for primary `icon`/`shortcut icon`,
// 1 for `apple-touch-icon`, 0 otherwise.
u32 ClassifyIconRel(const char* rel, u32 relLen)
{
    u32 best = 0u;
    u32 i = 0u;
    while (i < relLen)
    {
        while (i < relLen && IsSpace(rel[i]))
            ++i;
        const u32 start = i;
        while (i < relLen && !IsSpace(rel[i]))
            ++i;
        const u32 tokLen = i - start;
        if (tokLen == 0u)
            continue;
        if (SliceEqI(rel + start, tokLen, "icon"))
            return 2u;
        if (SliceEqI(rel + start, tokLen, "apple-touch-icon") ||
            SliceEqI(rel + start, tokLen, "apple-touch-icon-precomposed"))
        {
            if (best < 1u)
                best = 1u;
        }
    }
    return best;
}

} // namespace

bool FaviconExtractLinkHref(const char* html, u32 htmlLen, char* outHref, u32 outCap)
{
    if (outHref == nullptr || outCap == 0u)
        return false;
    outHref[0] = '\0';
    if (html == nullptr || htmlLen == 0u)
        return false;

    const u32 limit = (htmlLen > 65536u) ? 65536u : htmlLen;
    u32 bestPriority = 0u;
    u32 bestStart = 0u;
    u32 bestLen = 0u;

    for (u32 i = 0u; i + 5u < limit; ++i)
    {
        if (html[i] != '<')
            continue;
        if (ToLowerAscii(html[i + 1u]) != 'l' || ToLowerAscii(html[i + 2u]) != 'i' ||
            ToLowerAscii(html[i + 3u]) != 'n' || ToLowerAscii(html[i + 4u]) != 'k')
            continue;
        const char after = html[i + 5u];
        if (!IsSpace(after) && after != '/' && after != '>')
            continue;

        u32 p = i + 5u;
        const char* relPtr = nullptr;
        u32 relLen = 0u;
        const char* hrefPtr = nullptr;
        u32 hrefLen = 0u;

        while (p < limit && html[p] != '>')
        {
            while (p < limit && (IsSpace(html[p]) || html[p] == '/'))
                ++p;
            if (p >= limit || html[p] == '>')
                break;

            const u32 nameStart = p;
            while (p < limit && !IsSpace(html[p]) && html[p] != '=' && html[p] != '>' && html[p] != '/')
                ++p;
            const u32 nameLen = p - nameStart;

            while (p < limit && IsSpace(html[p]))
                ++p;
            const char* valPtr = nullptr;
            u32 valLen = 0u;
            if (p < limit && html[p] == '=')
            {
                ++p;
                while (p < limit && IsSpace(html[p]))
                    ++p;
                if (p < limit && (html[p] == '"' || html[p] == '\''))
                {
                    const char quote = html[p++];
                    const u32 vs = p;
                    while (p < limit && html[p] != quote)
                        ++p;
                    valPtr = html + vs;
                    valLen = p - vs;
                    if (p < limit && html[p] == quote)
                        ++p;
                }
                else
                {
                    const u32 vs = p;
                    while (p < limit && !IsSpace(html[p]) && html[p] != '>')
                        ++p;
                    valPtr = html + vs;
                    valLen = p - vs;
                }
            }

            if (SliceEqI(html + nameStart, nameLen, "rel") && valPtr != nullptr)
            {
                relPtr = valPtr;
                relLen = valLen;
            }
            else if (SliceEqI(html + nameStart, nameLen, "href") && valPtr != nullptr)
            {
                hrefPtr = valPtr;
                hrefLen = valLen;
            }
        }

        if (relPtr != nullptr && hrefPtr != nullptr && hrefLen > 0u)
        {
            // Trim surrounding whitespace on href and reject dangerous schemes.
            while (hrefLen > 0u && IsSpace(*hrefPtr))
            {
                ++hrefPtr;
                --hrefLen;
            }
            while (hrefLen > 0u && IsSpace(hrefPtr[hrefLen - 1u]))
                --hrefLen;
            if (hrefLen > 0u && !StartsWithI(hrefPtr, hrefLen, "javascript:") &&
                !StartsWithI(hrefPtr, hrefLen, "data:"))
            {
                const u32 prio = ClassifyIconRel(relPtr, relLen);
                if (prio > bestPriority)
                {
                    bestPriority = prio;
                    bestStart = static_cast<u32>(hrefPtr - html);
                    bestLen = hrefLen;
                    if (bestPriority == 2u)
                        break;
                }
            }
        }
        i = p;
    }

    if (bestPriority == 0u || bestLen == 0u)
        return false;
    if (bestLen >= outCap)
        return false; // a cut href names another file
    for (u32 k = 0u; k < bestLen; ++k)
        outHref[k] = html[bestStart + k];
    outHref[bestLen] = '\0';
    return true;
}

bool FaviconDefaultUrl(const char* pageUrl, char* outUrl, u32 outCap)
{
    if (outUrl == nullptr || outCap == 0u)
        return false;
    outUrl[0] = '\0';
    if (pageUrl == nullptr)
        return false;

    u32 len = 0u;
    while (pageUrl[len] != '\0')
        ++len;

    u32 schemeLen = 0u;
    if (StartsWithI(pageUrl, len, "https://"))
        schemeLen = 8u;
    else if (StartsWithI(pageUrl, len, "http://"))
        schemeLen = 7u;
    else
        return false;

    u32 authEnd = schemeLen;
    while (authEnd < len && pageUrl[authEnd] != '/' && pageUrl[authEnd] != '?' && pageUrl[authEnd] != '#')
        ++authEnd;
    if (authEnd <= schemeLen)
        return false;

    static constexpr char kSuffix[] = "/favicon.ico";
    const u32 suffixLen = static_cast<u32>(sizeof(kSuffix) - 1u);
    if (authEnd + suffixLen + 1u > outCap)
        return false;

    u32 o = 0u;
    for (u32 i = 0u; i < authEnd; ++i)
        outUrl[o++] = pageUrl[i];
    for (u32 i = 0u; i < suffixLen; ++i)
        outUrl[o++] = kSuffix[i];
    outUrl[o] = '\0';
    return true;
}

bool FaviconDecodeTo16x16(const u8* data, u32 len, TabFavicon* out)
{
    if (out == nullptr)
        return false;
    out->Clear();
    if (data == nullptr || len < 4u || len > kFaviconMaxInputBytes)
        return false;

    if (HasIcoSig(data, len))
        return DecodeIcoFavicon(data, len, out);
    if (HasPngSig(data, len))
        return DecodePngFavicon(data, len, out);
    if (HasBmpSig(data, len))
        return DecodeBmpFavicon(data, len, out);
    if (duetos::web::JpegHasMagic(data, len))
        return DecodeJpegFavicon(data, len, out);
    return false;
}

} // namespace duetos::apps::browser
