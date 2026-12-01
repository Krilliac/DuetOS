#pragma once

#include "util/types.h"

/*
 * Calendar popup — v0.
 *
 * Month-view popup opened by clicking the taskbar clock. Renders a
 * header with the month name + year, a row of weekday initials
 * (S M T W T F S), and a 6x7 grid of day numbers with the RTC's
 * current day highlighted. Same visual style as the start menu so
 * the two popups look like siblings.
 *
 * Scope:
 *   - Displays the month containing RtcRead()->{year,month,day}.
 *   - Highlights the current day via an accent fill.
 *   - Fixed size + placement (popup grows upward from anchor).
 *
 * Not in scope:
 *   - Month navigation (prev/next). This is a read-only glance.
 *   - Event overlay, appointment data, etc.
 *
 * Context: kernel. Redraw from DesktopCompose after the taskbar;
 * toggle from the mouse reader when a click lands inside the
 * clock bounds.
 */

namespace duetos::drivers::video
{

struct CalendarViewMonth
{
    u32 year;
    u32 month;
};

struct CalendarNavRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;

    constexpr bool Contains(u32 px, u32 py) const
    {
        return w > 0u && h > 0u && px >= x && px < x + w && py >= y && py < y + h;
    }
};

struct CalendarNavRects
{
    CalendarNavRect prev;
    CalendarNavRect next;
    CalendarNavRect title;
};

inline constexpr u32 kCalendarCellW = 26u;
inline constexpr u32 kCalendarCellH = 22u;
inline constexpr u32 kCalendarCols = 7u;
inline constexpr u32 kCalendarGridRows = 6u;
inline constexpr u32 kCalendarMargin = 6u;
inline constexpr u32 kCalendarHeaderH = 26u;
inline constexpr u32 kCalendarWeekdayH = 18u;
inline constexpr u32 kCalendarPanelW = kCalendarMargin * 2u + kCalendarCellW * kCalendarCols;
inline constexpr u32 kCalendarPanelH =
    kCalendarMargin * 2u + kCalendarHeaderH + kCalendarWeekdayH + kCalendarCellH * kCalendarGridRows;

/// Pure Gregorian month navigation with clamping to [1970-01, 9999-12].
constexpr CalendarViewMonth CalendarStepMonth(u32 year, u32 month, i32 delta)
{
    if (month < 1u || month > 12u)
    {
        month = 1u;
    }
    if (year < 1970u)
    {
        year = 1970u;
    }
    if (year > 9999u)
    {
        year = 9999u;
    }
    constexpr i64 kMaxTotal = (9999LL - 1970LL) * 12LL + 11LL;
    i64 total = (static_cast<i64>(year) - 1970LL) * 12LL + static_cast<i64>(month - 1u) + static_cast<i64>(delta);
    if (total < 0LL)
    {
        total = 0LL;
    }
    if (total > kMaxTotal)
    {
        total = kMaxTotal;
    }
    return CalendarViewMonth{
        .year = static_cast<u32>(1970LL + (total / 12LL)),
        .month = static_cast<u32>((total % 12LL) + 1LL),
    };
}

/// Shared header navigation rects (`<`, `>`, and center title-to-today) used by
/// both painting and click hit-testing so bounds never desync.
constexpr CalendarNavRects CalendarComputeNavRects(u32 ax, u32 ay)
{
    constexpr u32 kBtnW = 22u;
    constexpr u32 kBtnH = 20u;
    const u32 hdr_x = ax + kCalendarMargin;
    const u32 hdr_y = ay + kCalendarMargin;
    const u32 hdr_w = kCalendarPanelW - kCalendarMargin * 2u;
    const u32 btn_y = hdr_y + (kCalendarHeaderH - kBtnH) / 2u;
    const CalendarNavRect prev{hdr_x + 3u, btn_y, kBtnW, kBtnH};
    const CalendarNavRect next{hdr_x + hdr_w - 3u - kBtnW, btn_y, kBtnW, kBtnH};
    const u32 title_x = prev.x + prev.w + 2u;
    const u32 title_w = (next.x > title_x + 2u) ? (next.x - title_x - 2u) : 0u;
    const CalendarNavRect title{title_x, btn_y, title_w, kBtnH};
    return CalendarNavRects{prev, next, title};
}

/// Update the calendar's chrome palette. Called by the theme
/// module so a runtime theme switch re-hues the popup without
/// tearing it down. Every parameter is written unconditionally
/// (theme palettes may legitimately use 0x00000000 for any
/// field). The "today" highlight + dim-other-month ink stay
/// hardcoded — they encode semantic state, not theme identity.
void CalendarSetColours(u32 body_rgb, u32 border_rgb, u32 header_rgb, u32 ink_rgb);

/// Open the calendar popup anchored with `ax, ay` as its
/// upper-left corner. Usually called from the clock hit-test;
/// the caller passes a value that puts the popup above the
/// taskbar (anchor_y = clock_y - popup_height).
void CalendarOpen(u32 ax, u32 ay);

void CalendarClose();

bool CalendarIsOpen();

/// Interactive press handler for `<` / `>` month navigation and header-click
/// return to Today. Returns true iff `(x, y)` fell inside the open popup.
bool CalendarOnPress(u32 x, u32 y);

/// Step the displayed month by `delta` (-1 = previous, +1 = next).
void CalendarStepMonthBy(i32 delta);

/// Reset the displayed month back to the live RTC month.
void CalendarResetToToday();

/// Query the currently displayed `(year, month)`.
void CalendarDisplayedMonth(u32* year_out, u32* month_out);

/// Render the popup if open. Safe any time. Re-reads the RTC
/// every call so a minute change flips the month if it's 23:59
/// Dec 31.
void CalendarRedraw();

/// Hit-test for click-outside-to-close.
bool CalendarContains(u32 x, u32 y);

/// Current popup size (post-layout). Callers use the height to
/// anchor the popup above a fixed-height element.
u32 CalendarPanelWidth();
u32 CalendarPanelHeight();

} // namespace duetos::drivers::video
