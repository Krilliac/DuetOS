#pragma once

#include "util/types.h"

/*
 * DuetOS browser: fitting chrome text into a fixed number of 8 px cells.
 *
 * The framebuffer has no clip rectangle, so a string longer than its box runs
 * on over the window edge and onto the desktop. Everything the browser draws
 * with the console font goes through one of these two first: FitText for a
 * single line (elided with ".."), WrapNextLine for a block (a URL has no
 * spaces, so a run with none is cut at the cell limit).
 *
 * Pure: caller-owned buffers, no allocation, no locks.
 */

namespace duetos::apps::browser
{

// Number of whole glyph cells between `x` and `right` (0 when x is past it).
constexpr duetos::u32 CellsBetween(duetos::u32 x, duetos::u32 right, duetos::u32 glyphW = 8)
{
    return (right > x && glyphW > 0) ? (right - x) / glyphW : 0;
}

// Copy `s` into `out` so that it needs at most `maxChars` cells: all of it, or
// its start followed by "..". Returns the length written (0 for no room).
constexpr duetos::u32 FitText(const char* s, duetos::u32 maxChars, char* out, duetos::u32 outCap)
{
    if (out == nullptr || outCap == 0)
        return 0;
    out[0] = '\0';
    if (s == nullptr || maxChars == 0)
        return 0;
    const duetos::u32 limit = (maxChars < outCap - 1) ? maxChars : outCap - 1;
    duetos::u32 len = 0;
    while (s[len] != '\0' && len <= limit)
        ++len;
    if (len <= limit)
    {
        for (duetos::u32 i = 0; i < len; ++i)
            out[i] = s[i];
        out[len] = '\0';
        return len;
    }
    const duetos::u32 keep = (limit >= 3) ? limit - 2 : limit;
    for (duetos::u32 i = 0; i < keep; ++i)
        out[i] = s[i];
    duetos::u32 n = keep;
    if (limit >= 3)
    {
        out[n++] = '.';
        out[n++] = '.';
    }
    out[n] = '\0';
    return n;
}

// Copy the next line of `text`, starting at `pos`, into `line`: at most
// `maxChars` characters, broken at the last space that fits, or at the limit
// when the run has no space. Returns the position the following line starts
// at (spaces at the break are skipped); equal to `pos` only at the end of the
// text or when there is no room at all.
constexpr duetos::u32 WrapNextLine(const char* text, duetos::u32 pos, duetos::u32 maxChars, char* line,
                                   duetos::u32 lineCap)
{
    if (line == nullptr || lineCap == 0)
        return pos;
    line[0] = '\0';
    if (text == nullptr || maxChars == 0 || lineCap < 2)
        return pos;
    if (maxChars > lineCap - 1)
        maxChars = lineCap - 1;
    duetos::u32 len = 0;
    while (len < maxChars && text[pos + len] != '\0')
        ++len;
    if (text[pos + len] != '\0' && text[pos + len] != ' ')
    {
        duetos::u32 brk = len;
        while (brk > 0 && text[pos + brk] != ' ')
            --brk;
        if (brk > 0)
            len = brk;
    }
    for (duetos::u32 i = 0; i < len; ++i)
        line[i] = text[pos + i];
    line[len] = '\0';
    pos += len;
    while (text[pos] == ' ')
        ++pos;
    return pos;
}

} // namespace duetos::apps::browser
