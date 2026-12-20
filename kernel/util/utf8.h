#pragma once

#include "util/types.h"

/*
 * DuetOS - display-side UTF-8 walking (header-only, constexpr).
 *
 * WHAT
 *   `Utf8DecodeNext` steps one code point through a NUL-terminated or
 *   length-bounded byte string. `Utf8BackOffToBoundary` moves a truncation
 *   point so a byte-bounded copy never ends inside a sequence.
 *
 * WHY THIS IS NOT util/unicode.h
 *   `util::Utf8Decode` (unicode.h) is the strict RFC 3629 decoder for
 *   filesystem and Win32 conversions: it returns 0 on any malformed input
 *   and lives in unicode.cpp. Text drawing needs two different properties:
 *     - Malformed input must still advance and still draw something. A byte
 *       that is not part of a well-formed sequence is returned as itself
 *       (a Latin-1 code point), consuming one byte. Callers that pass raw
 *       Latin-1 bytes (CharMap cells, legacy strings) keep rendering exactly
 *       as before UTF-8 decoding existed.
 *     - It is called per glyph from header templates and from host tests, so
 *       it is constexpr and needs no translation unit.
 *   The accepted set is the same as RFC 3629: overlong forms, surrogates and
 *   code points above U+10FFFF are malformed.
 *
 * Context: any. No allocation, no global state, never reads past the first
 * NUL or past the caller's byte bound.
 */

namespace duetos::util
{

/// `avail` value meaning "stop at the NUL terminator only".
inline constexpr u32 kUtf8NulTerminated = 0xFFFFFFFFu;

/// True iff `b` is a UTF-8 continuation byte (10xxxxxx).
[[nodiscard]] constexpr bool Utf8IsContinuation(char b) noexcept
{
    return (static_cast<u8>(b) & 0xC0u) == 0x80u;
}

/// Decode the code point at `s`, reading at most `avail` bytes and never past
/// a NUL. Writes the bytes consumed (1..4) to `*used` when non-null.
/// Precondition: `s` is non-null, `avail >= 1` and `s[0]` is readable; a NUL
/// first byte decodes as U+0000 with one byte consumed.
/// Malformed, truncated, overlong or surrogate input consumes exactly one
/// byte and returns that byte's value (0x80..0xFF).
[[nodiscard]] constexpr u32 Utf8DecodeNext(const char* s, u32 avail, u32* used) noexcept
{
    const u32 b0 = static_cast<u8>(s[0]);
    u32 need = 0u;
    u32 cp = 0u;
    u32 min_cp = 0u;
    if (b0 < 0x80u)
    {
        if (used != nullptr)
        {
            *used = 1u;
        }
        return b0;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu)
    {
        need = 1u;
        cp = b0 & 0x1Fu;
        min_cp = 0x80u;
    }
    else if (b0 >= 0xE0u && b0 <= 0xEFu)
    {
        need = 2u;
        cp = b0 & 0x0Fu;
        min_cp = 0x800u;
    }
    else if (b0 >= 0xF0u && b0 <= 0xF4u)
    {
        need = 3u;
        cp = b0 & 0x07u;
        min_cp = 0x10000u;
    }
    bool ok = need != 0u && avail > need;
    for (u32 i = 1u; ok && i <= need; ++i)
    {
        // A NUL is not a continuation byte, so this stops at the terminator
        // before reading the byte after it.
        if (!Utf8IsContinuation(s[i]))
        {
            ok = false;
            break;
        }
        cp = (cp << 6) | (static_cast<u8>(s[i]) & 0x3Fu);
    }
    if (ok && (cp < min_cp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)))
    {
        ok = false;
    }
    if (used != nullptr)
    {
        *used = ok ? need + 1u : 1u;
    }
    return ok ? cp : b0;
}

/// A byte-bounded copy stopped after `pos` bytes of `src` (so `src[pos]` is
/// the first byte NOT copied). Returns the largest length <= `pos` that does
/// not end inside a UTF-8 sequence: when the copy was cut in the middle of
/// one, the incomplete lead and its continuation bytes are dropped. Returns
/// `pos` unchanged when the source ended there or the cut is on a boundary.
[[nodiscard]] constexpr u32 Utf8BackOffToBoundary(const char* src, u32 pos) noexcept
{
    if (src == nullptr || src[pos] == '\0' || !Utf8IsContinuation(src[pos]))
    {
        return pos;
    }
    u32 p = pos;
    while (p > 0u && Utf8IsContinuation(src[p]))
    {
        --p;
    }
    // Only drop bytes when they really start a multi-byte sequence; a run of
    // stray continuation bytes (raw Latin-1) is left as it was.
    return (static_cast<u8>(src[p]) >= 0xC2u && pos - p <= 3u) ? p : pos;
}

} // namespace duetos::util
