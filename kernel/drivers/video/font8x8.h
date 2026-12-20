#pragma once

#include "util/types.h"
#include "util/utf8.h"

/*
 * Minimal 8x8 bitmap font — v0.
 *
 * One byte per row, 8 rows per glyph, bit 7 = leftmost pixel.
 * Glyphs are drawn in a 5x7 cell inside the 8x8 bounding box
 * (rightmost 3 columns + bottom row blank) so characters kern
 * against each other at 8-pixel cell advance without touching.
 *
 * Coverage (v0):
 *   - ASCII 0x20 (space)
 *   - Digits 0x30..0x39
 *   - Uppercase A..Z (0x41..0x5A)
 *   - Lowercase a..z (0x61..0x7A) — real x-height shapes with
 *     ascenders (b d f h k l t) and descenders (g j p q y)
 *   - Common punctuation: . , : ; - _ / \ ! ? ( ) [ ] < > = + * "
 *   - Latin-1 Supplement printable range U+00A0..U+00FF (accented
 *     letters, guillemets, © ® ° ± ÷ × £ ¥ ¢ § µ ¶ ½ … etc.)
 *
 * Bytes 0x80..0x9F (the C1 control block) and any unmapped ASCII
 * code render as a filled-box placeholder so unmapped characters
 * are visible-but-clearly-unmapped. Extending coverage is drop-in:
 * add bytes to the table + index.
 *
 * Context: kernel. Font data lives in .rodata; lookup is a pure
 * table read, safe from any context.
 */

namespace duetos::drivers::video
{

constexpr u32 kGlyphWidth = 8;
constexpr u32 kGlyphHeight = 8;

/// Return a pointer to the 8-byte glyph bitmap for `ch`. Unmapped
/// codes return a "filled box" placeholder. Never returns nullptr.
const u8* Font8x8Lookup(char ch);

/// True iff the 8x8 ROM font has its own glyph for `cp` (ASCII and
/// U+00A0..U+00FF).
constexpr bool Font8x8HasGlyph(u32 cp) noexcept
{
    return cp < 0x80u || (cp >= 0xA0u && cp <= 0xFFu);
}

/// Byte whose `Font8x8Lookup` glyph draws code point `cp`: ASCII and
/// U+00A0..U+00FF map to themselves; everything else maps to 0x80, which
/// `Font8x8Lookup` renders as the placeholder box.
constexpr char Font8x8CellChar(u32 cp) noexcept
{
    if (Font8x8HasGlyph(cp))
    {
        return static_cast<char>(static_cast<u8>(cp));
    }
    // The ROM font stops at Latin-1. The string draws in framebuffer.cpp
    // paint such a code point from the TTF fallback fonts when one has it
    // (Latin Extended, Greek, Cyrillic, kana, the shipped kanji); this box
    // is what is left for everything else and for the per-character draws.
    return static_cast<char>(0x80);
}

/// Shared 8x8 string walk. Decodes the UTF-8 code point at `text` (which
/// must not be at the NUL terminator), advances `text` past it and returns
/// the byte to hand to the per-character draw. One call is one 8-px cell.
/// Every 8x8 string draw and every 8x8 width measurement steps through
/// this, so the two cannot disagree. Bytes that are not well-formed UTF-8
/// are one cell each with their Latin-1 glyph (see util/utf8.h).
constexpr char Font8x8NextCell(const char*& text) noexcept
{
    u32 used = 1u;
    const u32 cp = ::duetos::util::Utf8DecodeNext(text, ::duetos::util::kUtf8NulTerminated, &used);
    text += used;
    return Font8x8CellChar(cp);
}

/// `Font8x8NextCell`, also handing back the decoded code point so a string
/// draw can ask a fallback font for a glyph the ROM font lacks. The cell
/// count is the same: one cell per code point either way.
constexpr char Font8x8NextCell(const char*& text, u32& cp_out) noexcept
{
    u32 used = 1u;
    cp_out = ::duetos::util::Utf8DecodeNext(text, ::duetos::util::kUtf8NulTerminated, &used);
    text += used;
    return Font8x8CellChar(cp_out);
}

/// Number of 8-px cells `text` occupies when drawn. Null -> 0.
constexpr u32 Font8x8CellCount(const char* text) noexcept
{
    u32 cells = 0u;
    if (text != nullptr)
    {
        while (*text != '\0')
        {
            (void)Font8x8NextCell(text);
            ++cells;
        }
    }
    return cells;
}

/// Glyph bitmap for a decoded code point (box when the font has none).
inline const u8* Font8x8LookupCodePoint(u32 cp)
{
    return Font8x8Lookup(Font8x8CellChar(cp));
}

} // namespace duetos::drivers::video
