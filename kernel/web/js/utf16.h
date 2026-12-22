#pragma once

#include "util/types.h"
#include "web/js/value.h"

/*
 * DuetOS -- kernel/web/js: UTF-16 view over WTF-8 string storage.
 *
 * JsString stores WTF-8 bytes (see value.h "STRING MODEL"); the language
 * exposes UTF-16 code units. These header-only helpers map between the
 * two so every index-based String method is Unicode-correct:
 *   - a 1..3 byte sequence (any BMP code point, including a lone
 *     surrogate encoded as ED A0..BF xx) is ONE code unit;
 *   - a 4-byte sequence (an astral code point) is TWO code units (a
 *     surrogate pair), so an index can fall between the halves.
 *   - an ill-formed byte (stray continuation / truncated lead) counts as
 *     one unit whose value is the byte itself (lossless round trip).
 * Pure-ASCII strings (the common case) are detected once and cached on
 * the JsString, after which units == bytes and every map is O(1).
 *
 * Cost: a non-ASCII index map walks from the character looked up last, forwards
 * or backwards, or from the start when that is nearer (no index table). Ask
 * JsStrSeekUnits / JsStrSeekBytes for that distance BEFORE the map and charge
 * it to the script (ChargeUnitSeek in builtins.cpp); callers that walk a
 * whole string should iterate with Utf16Cursor.
 *
 * Context: any; no allocation, no globals. Thread affinity follows the
 * owning Interp (the JsString cache fields are written lazily).
 */

namespace duetos::web::js
{

// Byte length of the WTF-8 sequence starting at s[i] (1 for an ill-formed,
// overlong, or >U+10FFFF sequence); never runs past `len`. Legitimate WTF-8
// lone surrogates (U+D800..U+DFFF, ED A0..BF 80..BF) are preserved as 3-byte
// sequences.
inline u32 Wtf8SeqLen(const char* s, u32 len, u32 i)
{
    const u8 b = static_cast<u8>(s[i]);
    u32 need = 1;
    if (b >= 0xC2u && b <= 0xDFu)
        need = 2;
    else if ((b & 0xF0u) == 0xE0u)
        need = 3;
    else if (b >= 0xF0u && b <= 0xF4u)
        need = 4;
    if (need == 1 || need > len - i)
        return 1;
    const u8 b1 = static_cast<u8>(s[i + 1]);
    if (need == 3 && b == 0xE0u && b1 < 0xA0u)
        return 1; // overlong 3-byte (< U+0800)
    if (need == 4 && b == 0xF0u && b1 < 0x90u)
        return 1; // overlong 4-byte (< U+10000)
    if (need == 4 && b == 0xF4u && b1 > 0x8Fu)
        return 1; // above U+10FFFF
    for (u32 k = 1; k < need; ++k)
        if ((static_cast<u8>(s[i + k]) & 0xC0u) != 0x80u)
            return 1;
    return need;
}

// Decode the sequence at s[i]; returns its byte length. `cp` receives the
// code point (a lone surrogate decodes to its 0xD800..0xDFFF value; an
// ill-formed byte to the byte value).
inline u32 Wtf8Decode(const char* s, u32 len, u32 i, u32& cp)
{
    const u32 n = Wtf8SeqLen(s, len, i);
    const u8 b0 = static_cast<u8>(s[i]);
    if (n == 1)
    {
        cp = b0;
        return 1;
    }
    cp = (n == 2) ? (b0 & 0x1Fu) : (n == 3 ? (b0 & 0x0Fu) : (b0 & 0x07u));
    for (u32 k = 1; k < n; ++k)
        cp = (cp << 6) | (static_cast<u8>(s[i + k]) & 0x3Fu);
    return n;
}

// Encode a code point (or a lone surrogate) as WTF-8 into out[0..4).
inline u32 Wtf8Encode(u32 cp, char* out)
{
    if (cp < 0x80u)
    {
        out[0] = static_cast<char>(cp);
        return 1;
    }
    if (cp < 0x800u)
    {
        out[0] = static_cast<char>(0xC0u | (cp >> 6));
        out[1] = static_cast<char>(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u)
    {
        out[0] = static_cast<char>(0xE0u | (cp >> 12));
        out[1] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = static_cast<char>(0x80u | (cp & 0x3Fu));
        return 3;
    }
    out[0] = static_cast<char>(0xF0u | (cp >> 18));
    out[1] = static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = static_cast<char>(0x80u | (cp & 0x3Fu));
    return 4;
}

// Fill the unit-length cache. Returns true for a pure-ASCII string.
inline bool JsStrIsAscii(const JsString* s)
{
    if (!s)
        return true;
    if (s->unitState == 0)
    {
        bool ascii = true;
        for (u32 i = 0; i < s->len && ascii; ++i)
            ascii = static_cast<u8>(s->data[i]) < 0x80u;
        if (ascii)
        {
            s->unitLen = s->len;
            s->unitState = 1;
        }
        else
        {
            u32 units = 0;
            for (u32 i = 0; i < s->len;)
            {
                const u32 n = Wtf8SeqLen(s->data, s->len, i);
                units += (n == 4) ? 2u : 1u;
                i += n;
            }
            s->unitLen = units;
            s->unitState = 2;
        }
    }
    return s->unitState == 1;
}

// String length in UTF-16 code units.
inline u32 JsStrUnitLen(const JsString* s)
{
    if (!s)
        return 0;
    JsStrIsAscii(s);
    return s->unitLen;
}

// Start of the sequence that ends at `i` (i > 0, on a sequence boundary). A
// byte that is no continuation byte always starts a sequence, so the nearest
// one before `i` tells: either its sequence ends at `i`, or the byte before `i`
// is a stray continuation byte, a sequence of its own.
inline u32 Wtf8PrevStart(const char* s, u32 len, u32 i)
{
    for (u32 back = 1; back <= 4u && back <= i; ++back)
    {
        const u32 p = i - back;
        if ((static_cast<u8>(s[p]) & 0xC0u) != 0x80u)
            return p + Wtf8SeqLen(s, len, p) == i ? p : i - 1u;
    }
    return i - 1u;
}

// Whether a walk to `to` is shorter from the start than back from `from`.
inline bool JsStrStartIsNearer(u32 from, u32 to)
{
    return to < from && to < from - to;
}

inline u32 JsStrWalkLength(u32 from, u32 to)
{
    if (to >= from)
        return to - from;
    return JsStrStartIsNearer(from, to) ? to : from - to;
}

// How many units JsStrUnitToByte(s, u) is about to walk over.
inline u32 JsStrSeekUnits(const JsString* s, u32 u)
{
    if (JsStrIsAscii(s))
        return 0;
    return JsStrWalkLength(s->seekUnit, u < s->unitLen ? u : s->unitLen);
}

// How many bytes JsStrByteToUnit(s, b) is about to walk over.
inline u32 JsStrSeekBytes(const JsString* s, u32 b)
{
    if (JsStrIsAscii(s))
        return 0;
    return JsStrWalkLength(s->seekByte, b < s->len ? b : s->len);
}

// Remember where a walk ended. The first characters are always cheap to find:
// a look at them keeps the place of a loop further on.
inline void JsStrRemember(const JsString* s, u32 unit, u32 byte)
{
    constexpr u32 kNearStart = 64;
    if (unit < kNearStart)
        return;
    s->seekUnit = unit;
    s->seekByte = byte;
}

// Byte offset of unit index `u` (clamped to the end). When `u` falls on
// the LOW half of a surrogate pair, *mid is set and the offset of the
// 4-byte sequence is returned.
inline u32 JsStrUnitToByte(const JsString* s, u32 u, bool* mid = nullptr)
{
    if (mid)
        *mid = false;
    if (!s)
        return 0;
    if (JsStrIsAscii(s))
        return u < s->len ? u : s->len;
    const bool fromStart = JsStrStartIsNearer(s->seekUnit, u);
    u32 units = fromStart ? 0u : s->seekUnit;
    u32 i = fromStart ? 0u : s->seekByte;
    while (units > u)
    {
        const u32 p = Wtf8PrevStart(s->data, s->len, i);
        units -= (i - p == 4u) ? 2u : 1u;
        i = p;
    }
    while (i < s->len)
    {
        const u32 n = Wtf8SeqLen(s->data, s->len, i);
        const u32 w = (n == 4) ? 2u : 1u;
        if (units + w > u)
        {
            if (mid)
                *mid = units != u;
            break;
        }
        units += w;
        i += n;
    }
    JsStrRemember(s, units, i);
    return i;
}

// Unit index of byte offset `b` (b on a sequence boundary).
inline u32 JsStrByteToUnit(const JsString* s, u32 b)
{
    if (!s)
        return 0;
    if (JsStrIsAscii(s))
        return b < s->len ? b : s->len;
    const bool fromStart = JsStrStartIsNearer(s->seekByte, b);
    u32 units = fromStart ? 0u : s->seekUnit;
    u32 i = fromStart ? 0u : s->seekByte;
    while (i > b)
    {
        const u32 p = Wtf8PrevStart(s->data, s->len, i);
        units -= (i - p == 4u) ? 2u : 1u;
        i = p;
    }
    while (i < s->len && i < b)
    {
        const u32 n = Wtf8SeqLen(s->data, s->len, i);
        units += (n == 4) ? 2u : 1u;
        i += n;
    }
    JsStrRemember(s, units, i);
    return units;
}

// UTF-16 code unit at unit index `u` (caller ensures u < unit length).
inline u32 JsStrUnitAt(const JsString* s, u32 u)
{
    if (JsStrIsAscii(s))
        return static_cast<u8>(s->data[u]);
    bool mid = false;
    const u32 b = JsStrUnitToByte(s, u, &mid);
    u32 cp = 0;
    Wtf8Decode(s->data, s->len, b, cp);
    if (cp < 0x10000u)
        return cp;
    const u32 v = cp - 0x10000u;
    return mid ? (0xDC00u | (v & 0x3FFu)) : (0xD800u | (v >> 10));
}

// Streaming UTF-16 code-unit cursor over a WTF-8 JsString.
struct Utf16Cursor
{
    u32 bytePos = 0;
    u32 pendingLow = 0; // non-zero (0xDC00..0xDFFF) for the low half of an astral code point
};

// Advance `cur` by one UTF-16 code unit, returning 0..0xFFFF or -1 at end.
inline i32 NextUtf16Unit(const JsString* s, Utf16Cursor& cur)
{
    if (cur.pendingLow != 0)
    {
        const u32 lo = cur.pendingLow;
        cur.pendingLow = 0;
        return static_cast<i32>(lo);
    }
    if (!s || cur.bytePos >= s->len)
        return -1;
    u32 cp = 0;
    cur.bytePos += Wtf8Decode(s->data, s->len, cur.bytePos, cp);
    if (cp < 0x10000u)
        return static_cast<i32>(cp);
    const u32 v = cp - 0x10000u;
    cur.pendingLow = 0xDC00u | (v & 0x3FFu);
    return static_cast<i32>(0xD800u | (v >> 10));
}

// Lexicographic UTF-16 code-unit comparison of two JS strings (ECMAScript
// IsLessThan semantics, BS53). Returns -1, 0, or +1. Equivalent WTF-8
// encodings (e.g. unfused ED A0 80 ED B0 80 vs fused F0 90 80 80) decode to
// identical UTF-16 code-unit streams and return 0, and malformed bytes fall
// back symmetrically to single-byte units. `looked` receives how many bytes of
// `x` were compared.
inline int CompareStringsUtf16(const JsString* x, const JsString* y, u32* looked = nullptr)
{
    if (looked)
        *looked = 0;
    if (x == y)
        return 0;
    const u32 lx = x ? x->len : 0;
    const u32 ly = y ? y->len : 0;
    const u32 minLen = lx < ly ? lx : ly;
    u32 i = 0;
    // Fast path over any shared pure-ASCII prefix: ASCII bytes are always
    // self-delimiting single UTF-16 units and cannot combine with neighbours.
    while (i < minLen)
    {
        const u8 bx = static_cast<u8>(x->data[i]);
        const u8 by = static_cast<u8>(y->data[i]);
        if (bx >= 0x80u || by >= 0x80u)
            break;
        if (bx != by)
        {
            if (looked)
                *looked = i;
            return bx < by ? -1 : 1;
        }
        ++i;
    }
    if (looked)
        *looked = i;
    if (i == lx && i == ly)
        return 0;
    if (i == lx)
        return -1;
    if (i == ly)
        return 1;
    // Byte-identical non-ASCII tails are equal without decoding.
    if (lx == ly)
    {
        bool same = true;
        for (u32 k = i; k < lx; ++k)
        {
            if (x->data[k] != y->data[k])
            {
                same = false;
                break;
            }
        }
        if (same)
        {
            if (looked)
                *looked = lx;
            return 0;
        }
    }
    Utf16Cursor cx{i, 0};
    Utf16Cursor cy{i, 0};
    for (;;)
    {
        const i32 ux = NextUtf16Unit(x, cx);
        const i32 uy = NextUtf16Unit(y, cy);
        if (looked)
            *looked = cx.bytePos;
        if (ux != uy)
            return ux < uy ? -1 : 1;
        if (ux < 0)
            return 0;
    }
}

// Copy `src[0..len)` into `dst`, fusing adjacent 3-byte WTF-8 high+low
// surrogate pairs (U+D800..U+DBFF followed by U+DC00..U+DFFF) into their
// canonical 4-byte UTF-8 sequence. Safe for in-place use (`dst == src`)
// because 6 -> 4 fusion never increases byte length. Returns output byte
// length (<= len). Preserves lone surrogates and ill-formed bytes losslessly.
inline u32 CanonicalizeWtf8Copy(const char* src, u32 len, char* dst)
{
    u32 i = 0;
    u32 o = 0;
    while (i < len)
    {
        const u8 b = static_cast<u8>(src[i]);
        if (b < 0x80u)
        {
            dst[o++] = src[i++];
            continue;
        }
        const u32 n = Wtf8SeqLen(src, len, i);
        if (n == 3 && b == 0xEDu && len - i >= 6u)
        {
            u32 hi = 0;
            Wtf8Decode(src, len, i, hi);
            if (hi >= 0xD800u && hi <= 0xDBFFu && Wtf8SeqLen(src, len, i + 3) == 3)
            {
                u32 lo = 0;
                Wtf8Decode(src, len, i + 3, lo);
                if (lo >= 0xDC00u && lo <= 0xDFFFu)
                {
                    const u32 cp = 0x10000u + ((hi - 0xD800u) << 10) + (lo - 0xDC00u);
                    o += Wtf8Encode(cp, dst + o);
                    i += 6;
                    continue;
                }
            }
        }
        for (u32 k = 0; k < n; ++k)
            dst[o++] = src[i++];
    }
    return o;
}

// True iff two WTF-8 byte spans represent identical UTF-16 code-unit sequences
// (matches JS `===` on strings, keeping object/env property-key identity in
// sync with `StrEq` even across unfused vs canonical surrogate pairs).
// `scanned`, when given, grows by the bytes this call looked at.
inline bool EqualWtf8Bytes(const char* a, u32 an, const char* b, u32 bn, u64* scanned = nullptr)
{
    const u32 shorter = an < bn ? an : bn;
    u32 i = 0;
    while (i < shorter && a[i] == b[i])
        ++i;
    if (scanned)
        *scanned += i;
    if (i == an && i == bn)
        return true;
    // Where both go on with ASCII or end, a sequence cannot straddle `i`, so
    // the code units before it are the same and the next ones differ.
    if ((i == an || static_cast<u8>(a[i]) < 0x80u) && (i == bn || static_cast<u8>(b[i]) < 0x80u))
        return false;
    // Otherwise compare as UTF-16 from the start of the sequence around `i`
    // (its lead byte is at most 3 back), not from the start of the strings.
    u32 from = i;
    for (u32 back = 1; back <= 3 && back <= i; ++back)
    {
        const u8 c = static_cast<u8>(a[i - back]);
        if (c >= 0xC0u)
            from = i - back;
        if (c < 0x80u || c >= 0xC0u)
            break;
    }
    if (scanned)
        *scanned += shorter - from;
    JsString sa{a + from, an - from, 0, 0};
    JsString sb{b + from, bn - from, 0, 0};
    return CompareStringsUtf16(&sa, &sb) == 0;
}

} // namespace duetos::web::js
