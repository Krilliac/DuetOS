#pragma once

#include "util/types.h"

/*
 * Pure freestanding search, incremental-filter, status-formatting, and
 * smooth mouse-wheel scroll math shared by DuetOS desktop daily-driver
 * apps (Files, Notes, Terminal, Task Manager, System Monitor) and
 * directly exercised by ASan+UBSan host unit tests.
 *
 * Zero heap allocation, zero standard-library headers, bounds-checked.
 */

namespace duetos::apps::ux
{

inline constexpr duetos::u32 kSmoothWheelRowsPerNotch = 3U;

inline constexpr char ToUpperAscii(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

inline constexpr bool IsPrintableAscii(char c)
{
    const duetos::u8 uc = static_cast<duetos::u8>(c);
    return uc >= 0x20U && uc <= 0x7EU;
}

inline duetos::u32 StrLenBounded(const char* s, duetos::u32 max_len)
{
    if (s == nullptr)
        return 0;
    duetos::u32 n = 0;
    while (n < max_len && s[n] != '\0')
        ++n;
    return n;
}

inline void AppendLiteral(char* dst, duetos::u32 cap, duetos::u32* offset, const char* s)
{
    if (dst == nullptr || offset == nullptr || s == nullptr || cap == 0)
        return;
    for (duetos::u32 i = 0; s[i] != '\0' && *offset + 1 < cap; ++i)
        dst[(*offset)++] = s[i];
    if (*offset < cap)
        dst[*offset] = '\0';
}

inline void AppendU32Dec(char* dst, duetos::u32 cap, duetos::u32* offset, duetos::u32 v)
{
    if (dst == nullptr || offset == nullptr || cap == 0)
        return;
    char tmp[16];
    duetos::u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10U));
            v /= 10U;
        }
    }
    while (n > 0 && *offset + 1 < cap)
        dst[(*offset)++] = tmp[--n];
    if (*offset < cap)
        dst[*offset] = '\0';
}

/// Case-insensitive substring match. Empty/nullptr needle matches
/// everything (identity filter). nullptr haystack never matches a
/// non-empty needle.
inline bool ContainsCi(const char* haystack, const char* needle)
{
    if (needle == nullptr || needle[0] == '\0')
        return true;
    if (haystack == nullptr)
        return false;
    for (duetos::u32 i = 0; haystack[i] != '\0'; ++i)
    {
        duetos::u32 j = 0;
        while (needle[j] != '\0' && haystack[i + j] != '\0' && ToUpperAscii(haystack[i + j]) == ToUpperAscii(needle[j]))
        {
            ++j;
        }
        if (needle[j] == '\0')
            return true;
    }
    return false;
}

/// Fixed-capacity incremental query buffer used by Files, Task Manager,
/// and inline Find bars.
template <duetos::u32 Cap> struct QueryBuffer
{
    static_assert(Cap >= 2U, "QueryBuffer needs at least NUL + 1 char");
    char buf[Cap];
    duetos::u32 len;
    bool active;
    bool focused;

    void Clear()
    {
        len = 0;
        buf[0] = '\0';
        active = false;
        focused = false;
    }

    bool Append(char c)
    {
        if (!IsPrintableAscii(c))
            return false;
        if (len + 1U >= Cap)
            return false;
        buf[len++] = c;
        buf[len] = '\0';
        active = true;
        return true;
    }

    bool Backspace()
    {
        if (len == 0)
            return false;
        --len;
        buf[len] = '\0';
        return true;
    }

    void Set(const char* s)
    {
        len = 0;
        if (s != nullptr)
        {
            while (len + 1U < Cap && s[len] != '\0')
            {
                buf[len] = s[len];
                ++len;
            }
        }
        buf[len] = '\0';
        active = (len > 0);
    }
};

/// Clamp a list selection index into [0, count - 1], returning 0 when empty.
inline constexpr duetos::u32 ClampSelection(duetos::u32 sel, duetos::u32 count)
{
    if (count == 0)
        return 0;
    return (sel >= count) ? (count - 1U) : sel;
}

/// Unsigned magnitude of a signed wheel delta without signed overflow
/// when `dz == INT32_MIN`.
inline duetos::u32 AbsWheelNotches(duetos::i32 dz)
{
    return (dz >= 0) ? static_cast<duetos::u32>(dz) : (0U - static_cast<duetos::u32>(dz));
}

/// Smooth wheel navigation for list-selection apps (Files, Taskman).
/// `dz > 0` (wheel up) moves toward row 0; `dz < 0` (wheel down) moves
/// toward `count - 1`. `rows_per_notch` scales each detent (e.g. 3 for
/// normal scroll, 1 for Shift+wheel fine step).
inline duetos::u32 WheelStepSelection(duetos::u32 current, duetos::u32 count, duetos::i32 dz,
                                      duetos::u32 rows_per_notch = kSmoothWheelRowsPerNotch)
{
    if (count == 0 || dz == 0 || rows_per_notch == 0)
        return ClampSelection(current, count);
    const duetos::u32 cur = ClampSelection(current, count);
    const duetos::u32 notches = AbsWheelNotches(dz);
    const duetos::u64 delta = static_cast<duetos::u64>(notches) * rows_per_notch;
    if (dz > 0)
        return (delta >= cur) ? 0U : static_cast<duetos::u32>(cur - delta);
    const duetos::u32 last = count - 1U;
    const duetos::u64 next = static_cast<duetos::u64>(cur) + delta;
    return (next > last) ? last : static_cast<duetos::u32>(next);
}

/// Smooth wheel viewport scrolling where `view_top == 0` is top of
/// buffer and `max_top` is `total_rows > visible_rows ? total_rows - visible_rows : 0`.
/// `dz > 0` scrolls up toward 0; `dz < 0` scrolls down toward `max_top`.
inline duetos::u32 WheelStepViewTop(duetos::u32 view_top, duetos::u32 total_rows, duetos::u32 visible_rows,
                                    duetos::i32 dz, duetos::u32 rows_per_notch = kSmoothWheelRowsPerNotch)
{
    if (total_rows <= visible_rows)
        return 0;
    const duetos::u32 max_top = total_rows - visible_rows;
    duetos::u32 cur = (view_top > max_top) ? max_top : view_top;
    if (dz == 0 || rows_per_notch == 0)
        return cur;
    const duetos::u32 notches = AbsWheelNotches(dz);
    const duetos::u64 delta = static_cast<duetos::u64>(notches) * rows_per_notch;
    if (dz > 0)
        return (delta >= cur) ? 0U : static_cast<duetos::u32>(cur - delta);
    const duetos::u64 next = static_cast<duetos::u64>(cur) + delta;
    return (next > max_top) ? max_top : static_cast<duetos::u32>(next);
}

/// Smooth wheel offset where `offset == 0` is live bottom (Terminal
/// scrollback, Sysmon history ring): `dz > 0` increases offset toward
/// `max_offset`, `dz < 0` decreases toward 0.
inline duetos::u32 WheelStepBackOffset(duetos::u32 offset, duetos::u32 max_offset, duetos::i32 dz,
                                       duetos::u32 rows_per_notch = kSmoothWheelRowsPerNotch)
{
    duetos::u32 cur = (offset > max_offset) ? max_offset : offset;
    if (dz == 0 || rows_per_notch == 0)
        return cur;
    const duetos::u32 notches = AbsWheelNotches(dz);
    const duetos::u64 delta = static_cast<duetos::u64>(notches) * rows_per_notch;
    if (dz > 0)
    {
        const duetos::u64 next = static_cast<duetos::u64>(cur) + delta;
        return (next > max_offset) ? max_offset : static_cast<duetos::u32>(next);
    }
    return (delta >= cur) ? 0U : static_cast<duetos::u32>(cur - delta);
}

/// Find the first case-insensitive occurrence of `query[0..qlen)` in
/// `buf[from..len)`. Returns `static_cast<duetos::u32>(-1)` if absent.
inline duetos::u32 FindForwardCi(const char* buf, duetos::u32 len, duetos::u32 from, const char* query,
                                 duetos::u32 qlen)
{
    if (buf == nullptr || query == nullptr || qlen == 0 || len == 0 || qlen > len || from > len - qlen)
        return static_cast<duetos::u32>(-1);
    const duetos::u32 limit = len - qlen;
    for (duetos::u32 i = from; i <= limit; ++i)
    {
        bool match = true;
        for (duetos::u32 j = 0; j < qlen; ++j)
        {
            if (ToUpperAscii(buf[i + j]) != ToUpperAscii(query[j]))
            {
                match = false;
                break;
            }
        }
        if (match)
            return i;
    }
    return static_cast<duetos::u32>(-1);
}

/// Compute non-overlapping match count and 1-based ordinal of the match
/// starting at `active_head` (pass `static_cast<duetos::u32>(-1)` if none).
inline bool ComputeFindStats(const char* buf, duetos::u32 len, const char* query, duetos::u32 qlen,
                             duetos::u32 active_head, duetos::u32* total_out, duetos::u32* current_out)
{
    if (total_out != nullptr)
        *total_out = 0;
    if (current_out != nullptr)
        *current_out = 0;
    if (buf == nullptr || query == nullptr || qlen == 0 || len == 0 || qlen > len)
        return false;
    duetos::u32 total = 0;
    duetos::u32 current = 0;
    const duetos::u32 limit = len - qlen;
    for (duetos::u32 i = 0; i <= limit; ++i)
    {
        bool match = true;
        for (duetos::u32 j = 0; j < qlen; ++j)
        {
            if (ToUpperAscii(buf[i + j]) != ToUpperAscii(query[j]))
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            ++total;
            if (i == active_head)
                current = total;
            i += qlen - 1U;
        }
    }
    if (total_out != nullptr)
        *total_out = total;
    if (current_out != nullptr)
        *current_out = current;
    return total > 0;
}

/// Format Notes status bar: "<file>[*]  Ln X, Col Y | N chars"
inline void FormatNotesStatus(char* dst, duetos::u32 cap, const char* filename, bool dirty, duetos::u32 line,
                              duetos::u32 col, duetos::u32 chars)
{
    if (dst == nullptr || cap == 0)
        return;
    dst[0] = '\0';
    duetos::u32 o = 0;
    if (filename != nullptr && filename[0] != '\0')
    {
        AppendLiteral(dst, cap, &o, filename);
        if (dirty)
            AppendLiteral(dst, cap, &o, "*");
        AppendLiteral(dst, cap, &o, "  ");
    }
    AppendLiteral(dst, cap, &o, "Ln ");
    AppendU32Dec(dst, cap, &o, line);
    AppendLiteral(dst, cap, &o, ", Col ");
    AppendU32Dec(dst, cap, &o, col);
    AppendLiteral(dst, cap, &o, " | ");
    AppendU32Dec(dst, cap, &o, chars);
    AppendLiteral(dst, cap, &o, (chars == 1U) ? " char" : " chars");
}

} // namespace duetos::apps::ux
