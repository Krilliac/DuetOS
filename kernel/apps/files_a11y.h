#pragma once

#include "util/types.h"
#include "util/utf8.h"

/*
 * DuetOS Files: what the screen reader is told about the list selection
 * (pure, freestanding; hosted-testable).
 *
 * WHAT
 *   `FormatSelectionAnnouncement` builds the spoken line for the selected
 *   row: "<name>, <i> of <n>", or "no items" for an empty list.
 *   `SelectionAnnouncer` decides when to speak: once per outermost input
 *   call, and only when the line differs from the last one spoken.
 *
 * WHY
 *   Files has five input entry points (keys, characters, wheel, mouse,
 *   double-click) and some call each other. Announcing from each would speak
 *   the same row twice; announcing on every mouse move would repeat it
 *   forever. Keeping the decision here lets the host tests run the exact
 *   logic the kernel app runs.
 *
 * Ownership / threading: the caller owns the `SelectionAnnouncer` (Files
 * keeps one, used only under CompositorLock). No allocation, no locks.
 */

namespace duetos::apps::files::a11y
{

/// Capacity of the spoken line, NUL included. Matches the screen reader's
/// per-node value buffer (`accessibility::kA11yValueCap`), so nothing is cut
/// a second time downstream.
inline constexpr u32 kSelectionTextCap = 64u;

namespace detail
{

inline void AppendText(char* out, u32 cap, u32& pos, const char* text) noexcept
{
    for (u32 i = 0u; text[i] != '\0' && pos + 1u < cap; ++i)
    {
        out[pos++] = text[i];
    }
    out[pos] = '\0';
}

inline void AppendDec(char* out, u32 cap, u32& pos, u32 value) noexcept
{
    char digits[10] = {};
    u32 n = 0u;
    do
    {
        digits[n++] = static_cast<char>('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u);
    while (n > 0u && pos + 1u < cap)
    {
        out[pos++] = digits[--n];
    }
    out[pos] = '\0';
}

inline u32 DecDigits(u32 value) noexcept
{
    u32 n = 1u;
    while (value >= 10u)
    {
        value /= 10u;
        ++n;
    }
    return n;
}

} // namespace detail

/// Write the spoken line for row `index` (0-based) of `count` visible rows
/// into `out` (always NUL-terminated when `cap > 0`).
///   count == 0             -> "no items"
///   name null / empty      -> "<i> of <n>"
///   otherwise              -> "<name>, <i> of <n>"
/// The position is never cut: a long name is shortened instead, on a UTF-8
/// code-point boundary. `index >= count` is reported as the last row.
inline void FormatSelectionAnnouncement(const char* name, u32 index, u32 count, char* out, u32 cap) noexcept
{
    if (out == nullptr || cap == 0u)
    {
        return;
    }
    u32 pos = 0u;
    out[0] = '\0';
    if (count == 0u)
    {
        detail::AppendText(out, cap, pos, "no items");
        return;
    }
    const u32 shown = (index < count) ? index + 1u : count;
    // ", " + digits + " of " + digits
    const u32 tail = 2u + detail::DecDigits(shown) + 4u + detail::DecDigits(count);
    if (name != nullptr && name[0] != '\0' && cap > tail + 1u)
    {
        const u32 name_room = cap - 1u - tail;
        u32 n = 0u;
        while (n < name_room && name[n] != '\0')
        {
            ++n;
        }
        n = ::duetos::util::Utf8BackOffToBoundary(name, n);
        for (u32 i = 0u; i < n; ++i)
        {
            out[pos++] = name[i];
        }
        out[pos] = '\0';
        if (n != 0u)
        {
            detail::AppendText(out, cap, pos, ", ");
        }
    }
    detail::AppendDec(out, cap, pos, shown);
    detail::AppendText(out, cap, pos, " of ");
    detail::AppendDec(out, cap, pos, count);
}

/// Speak-once bookkeeping for the Files list. `Enter` / `Leave` bracket
/// every input entry point; only the outermost `Leave` returns true, and the
/// caller then offers the current line to `ShouldSpeak`.
struct SelectionAnnouncer
{
    char last[kSelectionTextCap] = {};
    u32 last_view = 0xFFFFFFFFu;
    u32 depth = 0u;

    constexpr void Enter() noexcept { ++depth; }

    /// Returns true iff this was the outermost bracket.
    constexpr bool Leave() noexcept
    {
        if (depth > 0u)
        {
            --depth;
        }
        return depth == 0u;
    }

    /// True iff `text` in view `view` (the caller's id for the list being
    /// shown) differs from the last line spoken; records it when it does.
    constexpr bool ShouldSpeak(u32 view, const char* text) noexcept
    {
        if (text == nullptr)
        {
            return false;
        }
        bool same = (view == last_view);
        u32 i = 0u;
        for (; same && i + 1u < kSelectionTextCap; ++i)
        {
            if (last[i] != text[i])
            {
                same = false;
            }
            else if (text[i] == '\0')
            {
                break;
            }
        }
        if (same)
        {
            return false;
        }
        last_view = view;
        u32 n = 0u;
        for (; n + 1u < kSelectionTextCap && text[n] != '\0'; ++n)
        {
            last[n] = text[n];
        }
        last[n] = '\0';
        return true;
    }

    /// Forget the last line (the list was closed or the user changed), so the
    /// next selection is spoken even if it reads the same.
    constexpr void Forget() noexcept
    {
        last[0] = '\0';
        last_view = 0xFFFFFFFFu;
    }
};

} // namespace duetos::apps::files::a11y
