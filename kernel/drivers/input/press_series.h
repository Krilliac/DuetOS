#pragma once

#include "util/types.h"

/*
 * DuetOS - which presses of a quick series count.
 *
 * A double-click is two presses. When the first one closes a dialog, a menu or
 * a window, the second one falls on whatever is under the pointer now, which
 * the user has not aimed at. PressTrail says whether a press follows another
 * one closely in time and place; PressSeries is the desktop's rule for it. The
 * browser has the same rule for what it shows inside its own window
 * (apps/browser/press_guard.h).
 *
 * Pure state, no clock, no allocation, no locks: the caller passes the time.
 * Thread affinity: the mouse reader task owns its PressSeries.
 */

namespace duetos::drivers::input
{

/// The last press, whoever took it.
struct PressTrail
{
    // A hand that double-clicks moves the pointer by a few pixels.
    static constexpr u32 kSlackPx = 8;

    bool any = false;
    u32 x = 0;
    u32 y = 0;
    u64 tick = 0;

    /// `window` is the double-click time in ticks.
    constexpr bool Continues(u32 cx, u32 cy, u64 now, u64 window) const
    {
        const u32 dx = (cx > x) ? cx - x : x - cx;
        const u32 dy = (cy > y) ? cy - y : y - cy;
        return any && now - tick <= window && dx <= kSlackPx && dy <= kSlackPx;
    }

    constexpr void Record(u32 cx, u32 cy, u64 now)
    {
        any = true;
        x = cx;
        y = cy;
        tick = now;
    }
};

/// Decides whether a press may go to the window under the pointer.
///
/// Order of calls, for every primary press: Press first, then ReachesWindow
/// unless something in front of the windows took it. A press for which only
/// Press was called therefore counts as taken in front, whichever way the
/// reader left its loop.
struct PressSeries
{
    enum class Taker : u8
    {
        Front,  // a dialog, a menu, a flyout, the taskbar, the sign-in screen
        Frame,  // a window's title bar or a button in it
        Client, // the inside of a window, or the bare desktop
    };

    PressTrail trail{};
    Taker taker = Taker::Front; // what the series belongs to
    u32 window = 0;             // Client: which window
    Taker before = Taker::Front;
    u32 window_before = 0;
    bool continues = false; // the press under way follows the one before it

    constexpr void Press(u32 cx, u32 cy, u64 now, u64 double_click_ticks)
    {
        continues = trail.Continues(cx, cy, now, double_click_ticks);
        trail.Record(cx, cy, now);
        before = taker;
        window_before = window;
        taker = Taker::Front;
        window = 0;
    }

    /// `id` identifies the window under the pointer, for as long as it exists.
    /// False: the press only continues a series on something else and must do
    /// nothing; the series goes on, so a third press does not count either.
    constexpr bool ReachesWindow(bool on_frame, u32 id)
    {
        // Title-bar buttons act on the window that is there: maximized windows
        // have their X at one place and are closed in a row.
        const bool same = on_frame ? (before == Taker::Frame || (before == Taker::Client && window_before == id))
                                   : (before == Taker::Client && window_before == id);
        const bool counts = !continues || same;
        taker = counts ? (on_frame ? Taker::Frame : Taker::Client) : before;
        window = counts ? id : window_before;
        return counts;
    }
};

} // namespace duetos::drivers::input
