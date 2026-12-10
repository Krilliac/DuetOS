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
 * Cost: non-ASCII index maps are O(n) scans (no index table); callers
 * that walk a whole string should iterate bytes directly.
 *
 * Context: any; no allocation, no globals. Thread affinity follows the
 * owning Interp (the JsString cache fields are written lazily).
 */

namespace duetos::web::js
{

// Byte length of the WTF-8 sequence starting at s[i] (1 for an
// ill-formed byte); never runs past `len`.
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
    if (need == 1 || i + need > len)
        return 1;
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
    u32 units = 0;
    for (u32 i = 0; i < s->len;)
    {
        if (units == u)
            return i;
        const u32 n = Wtf8SeqLen(s->data, s->len, i);
        const u32 w = (n == 4) ? 2u : 1u;
        if (units + w > u)
        {
            if (mid)
                *mid = true;
            return i;
        }
        units += w;
        i += n;
    }
    return s->len;
}

// Unit index of byte offset `b` (b on a sequence boundary).
inline u32 JsStrByteToUnit(const JsString* s, u32 b)
{
    if (!s)
        return 0;
    if (JsStrIsAscii(s))
        return b < s->len ? b : s->len;
    u32 units = 0;
    for (u32 i = 0; i < s->len && i < b;)
    {
        const u32 n = Wtf8SeqLen(s->data, s->len, i);
        units += (n == 4) ? 2u : 1u;
        i += n;
    }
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

} // namespace duetos::web::js
