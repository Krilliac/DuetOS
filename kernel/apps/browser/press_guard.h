#pragma once

#include "drivers/input/press_series.h"
#include "util/types.h"

/*
 * DuetOS browser: which presses of a quick series count.
 *
 * A double-click is two presses. If the first one closes a panel, answers a
 * dialog or opens a page, the second one falls on whatever is under the pointer
 * now, which the user has not aimed at: a bookmark, a link the page put there,
 * the button of a dialog. So a press that follows another one closely in time
 * and place is taken only by the thing the series started on.
 *
 * This is about what the browser shows inside its own window. A press that a
 * desktop dialog, a menu or another window took never gets here; the mouse
 * reader keeps the presses that continue it away too (PressSeries,
 * drivers/input/press_series.h).
 *
 * Pure state, no clock and no lock of its own: the caller passes the time and
 * holds the compositor lock.
 */

namespace duetos::apps::browser
{

// What a press lands on. Order and grouping carry no meaning.
enum class PressTarget : duetos::u8
{
    None = 0,
    Bars,      // tab strip and toolbar: one spot, see PressSpotAt
    ArmDialog, // the modal "Arm access" dialog, wherever the press is
    Ribbon,    // the armed-mode warning ribbon
    Library,
    Assistant,
    List, // the History / Bookmarks list of the pane
    StartPage,
    Loading,
    Page,
};

// PressSpot::item for a list: the entry's index, with this bit for History.
constexpr duetos::u32 kHistoryListRow = 0x80000000U;
constexpr duetos::u32 kNoListRow = 0xFFFFFFFFU; // the title or the space below the last row

struct PressSpot
{
    PressTarget target = PressTarget::None;
    duetos::u32 item = 0; // List: which row; Page: which page

    constexpr bool operator==(const PressSpot& o) const { return target == o.target && item == o.item; }
};

struct PressGuard
{
    PressSpot first{};                          // what the current series started on
    duetos::drivers::input::PressTrail trail{}; // the last press, admitted or not

    // Is a press on `spot` one more on what the series started on? Asked
    // before the press itself is recorded.
    constexpr bool Repeats(const PressSpot& spot, duetos::u32 cx, duetos::u32 cy, duetos::u64 now,
                           duetos::u64 window) const
    {
        return trail.Continues(cx, cy, now, window) && first == spot;
    }

    // Record a press. False: it belongs to a series that started on something
    // else and must do nothing. It keeps that series going, so the third press
    // of a triple-click does not count either.
    constexpr bool Admit(const PressSpot& spot, duetos::u32 cx, duetos::u32 cy, duetos::u64 now, duetos::u64 window)
    {
        const bool foreign = trail.Continues(cx, cy, now, window) && !(first == spot);
        if (!foreign)
            first = spot;
        trail.Record(cx, cy, now);
        return !foreign;
    }
};

} // namespace duetos::apps::browser
