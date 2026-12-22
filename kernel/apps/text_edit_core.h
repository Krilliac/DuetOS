#pragma once

#include "util/types.h"

/*
 * DuetOS apps: single-line text editing core.
 *
 * Caret, selection, insert / delete, clipboard text in and out, and the
 * horizontal scroll that keeps the caret in view. Pure state over a
 * caller-owned NUL-terminated buffer: no drawing, no allocation, no locks.
 * First user: the Browser address bar (apps/browser.cpp).
 *
 * Ownership: LineEdit borrows `text` (`cap` bytes, NUL included). The owner may
 *   rewrite the buffer between calls (a navigation replaces the URL); it then
 *   sets `len` and calls Clamp() before the next edit.
 * Threading: none of its own. The owner's lock covers it (CompositorLock for
 *   the desktop apps).
 * Bytes: printable ASCII only (0x20..0x7E). Anything else is dropped on input,
 *   so a pasted line break can never reach the buffer.
 * Cost: every operation is O(len) at worst (one shift of the tail), no branches
 *   on untrusted sizes beyond the cap checks.
 */

namespace duetos::apps
{

struct LineEdit
{
    char* text = nullptr;   // borrowed; NUL-terminated
    duetos::u32 cap = 0;    // bytes in `text`, NUL included
    duetos::u32 len = 0;    // characters before the NUL
    duetos::u32 caret = 0;  // insertion point, 0..len
    duetos::u32 anchor = 0; // other end of the selection; == caret when none
    duetos::u32 first = 0;  // first visible character (horizontal scroll)

    static constexpr bool IsPrintable(char c) { return c >= 0x20 && c <= 0x7E; }

    // Borrow `buf` and adopt the text already in it. Caret at the end.
    constexpr void Attach(char* buf, duetos::u32 bufCap)
    {
        text = buf;
        cap = bufCap;
        len = 0;
        if (text != nullptr && cap > 0)
        {
            while (len + 1 < cap && text[len] != '\0')
                ++len;
            text[len] = '\0';
        }
        caret = len;
        anchor = len;
        first = 0;
    }

    // Bring every index back inside the text after the owner changed it.
    constexpr void Clamp()
    {
        if (text == nullptr || cap == 0)
        {
            len = 0;
            caret = 0;
            anchor = 0;
            first = 0;
            return;
        }
        if (len > cap - 1)
            len = cap - 1;
        text[len] = '\0';
        if (caret > len)
            caret = len;
        if (anchor > len)
            anchor = len;
        if (first > len)
            first = len;
    }

    constexpr duetos::u32 SelStart() const { return (anchor < caret) ? anchor : caret; }
    constexpr duetos::u32 SelEnd() const { return (anchor < caret) ? caret : anchor; }
    constexpr bool HasSelection() const { return anchor != caret; }

    constexpr void SelectAll()
    {
        anchor = 0;
        caret = len;
    }

    // Put the caret at `pos`; `extend` keeps the anchor (Shift held).
    constexpr void MoveTo(duetos::u32 pos, bool extend)
    {
        caret = (pos > len) ? len : pos;
        if (!extend)
            anchor = caret;
    }

    // Without Shift a selection collapses to the edge the arrow points at.
    constexpr void MoveLeft(bool extend)
    {
        if (!extend && HasSelection())
            MoveTo(SelStart(), false);
        else
            MoveTo((caret > 0) ? caret - 1 : 0, extend);
    }

    constexpr void MoveRight(bool extend)
    {
        if (!extend && HasSelection())
            MoveTo(SelEnd(), false);
        else
            MoveTo(caret + 1, extend);
    }

    constexpr void MoveHome(bool extend) { MoveTo(0, extend); }
    constexpr void MoveEnd(bool extend) { MoveTo(len, extend); }

    // Remove [from, to) and leave the caret at `from`. True if text changed.
    constexpr bool Erase(duetos::u32 from, duetos::u32 to)
    {
        if (text == nullptr || from >= to || to > len)
            return false;
        const duetos::u32 gone = to - from;
        for (duetos::u32 i = to; i <= len; ++i) // moves the NUL too
            text[i - gone] = text[i];
        len -= gone;
        caret = from;
        anchor = from;
        return true;
    }

    constexpr bool DeleteSelection() { return Erase(SelStart(), SelEnd()); }

    constexpr bool Backspace()
    {
        if (HasSelection())
            return DeleteSelection();
        return (caret > 0) ? Erase(caret - 1, caret) : false;
    }

    constexpr bool DeleteForward()
    {
        if (HasSelection())
            return DeleteSelection();
        return (caret < len) ? Erase(caret, caret + 1) : false;
    }

    // Type or paste `n` bytes of `s` at the caret, replacing the selection.
    // Bytes that are not printable ASCII are skipped; the text stops growing
    // at cap - 1. Returns the number of characters inserted. A paste with
    // nothing insertable leaves the selection alone.
    constexpr duetos::u32 InsertText(const char* s, duetos::u32 n)
    {
        if (text == nullptr || cap == 0 || s == nullptr)
            return 0;
        duetos::u32 usable = 0;
        for (duetos::u32 i = 0; i < n; ++i)
            usable += IsPrintable(s[i]) ? 1u : 0u;
        if (usable == 0)
            return 0;
        DeleteSelection();
        const duetos::u32 room = (cap - 1) - len;
        const duetos::u32 take = (usable < room) ? usable : room;
        if (take == 0)
            return 0;
        for (duetos::u32 i = len + 1; i > caret; --i) // open the gap, NUL included
            text[i - 1 + take] = text[i - 1];
        duetos::u32 put = 0;
        for (duetos::u32 i = 0; i < n && put < take; ++i)
        {
            if (IsPrintable(s[i]))
                text[caret + put++] = s[i];
        }
        len += take;
        caret += take;
        anchor = caret;
        return take;
    }

    constexpr bool Insert(char c) { return InsertText(&c, 1) == 1; }

    // Copy the selection into `out` (NUL-terminated, truncated to outCap - 1).
    // Returns the number of characters copied; 0 when nothing is selected.
    constexpr duetos::u32 CopySelection(char* out, duetos::u32 outCap) const
    {
        if (out == nullptr || outCap == 0)
            return 0;
        duetos::u32 n = 0;
        if (text != nullptr)
        {
            for (duetos::u32 i = SelStart(); i < SelEnd() && n + 1 < outCap; ++i)
                out[n++] = text[i];
        }
        out[n] = '\0';
        return n;
    }

    // Scroll so the caret sits inside a field `visibleChars` cells wide. The
    // last cell is kept free for the caret bar, and deleting text near the end
    // pulls the earlier text back into view instead of leaving a gap.
    constexpr void ScrollToCaret(duetos::u32 visibleChars)
    {
        if (visibleChars == 0)
        {
            first = 0;
            return;
        }
        const duetos::u32 span = (visibleChars > 1) ? visibleChars - 1 : 1;
        if (len <= span)
        {
            first = 0;
            return;
        }
        if (first > len - span)
            first = len - span;
        if (caret < first)
            first = caret;
        if (caret > first + span)
            first = caret - span;
    }

    // Caret index for a click `cell` character cells right of the first
    // visible character.
    constexpr duetos::u32 IndexAtCell(duetos::u32 cell) const
    {
        const duetos::u32 idx = first + cell;
        return (idx > len || idx < first) ? len : idx;
    }
};

} // namespace duetos::apps
