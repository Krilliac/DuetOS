// Which date a click in the month grid and a Shift+arrow select, at the first
// and last month the calendar can show (January 0001, December 9999). The
// functions are cut from kernel/apps/calendar.cpp by tests/host/CMakeLists.txt.

#include "host_test_helper.h"

#include "apps/calendar.h"

#include <initializer_list>

namespace
{
constexpr duetos::u32 kClientX = 100;
constexpr duetos::u32 kClientY = 60;
constexpr duetos::u32 kClientW = 400;
constexpr duetos::u32 kClientH = 300;
} // namespace

namespace duetos::arch
{
struct RtcTime
{
    u8 second, minute, hour, day, month;
    u16 year;
};
void RtcRead(RtcTime* out)
{
    *out = RtcTime{0, 0, 12, 22, 12, 2026};
}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::drivers::video
{
bool WindowGetClientRect(WindowHandle, u32* x, u32* y, u32* w, u32* h)
{
    *x = kClientX;
    *y = kClientY;
    *w = kClientW;
    *h = kClientH;
    return true;
}
} // namespace duetos::drivers::video

namespace duetos::apps::calendar
{
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::WindowHandle;
#include "cal_dates_layout.inc"
constexpr u32 kCalToolbarH = 22U; // as calendar.cpp
#include "cal_dates_state.inc"
#include "cal_dates_day_of_week.inc"
#include "cal_dates_days_in_month.inc"
#include "cal_dates_step.inc"
#include "cal_dates_cell.inc"
#include "cal_dates_click.inc"
#include "cal_dates_step_days.inc"
} // namespace duetos::apps::calendar

using namespace duetos;
using namespace duetos::apps::calendar;

namespace
{

void Select(u32 y, u32 m, u32 d)
{
    g_state.sel_year = y;
    g_state.sel_month = m;
    g_state.sel_day = d;
}

bool Selected(u32 y, u32 m, u32 d)
{
    const bool ok = g_state.sel_year == y && g_state.sel_month == m && g_state.sel_day == d;
    if (!ok)
        std::printf("  selected %04u-%02u-%02u, expected %04u-%02u-%02u\n", g_state.sel_year, g_state.sel_month,
                    g_state.sel_day, y, m, d);
    return ok;
}

// Clicks grid cell `cell` (0 = top left) of the month (year, month).
void Click(u32 year, u32 month, u32 cell)
{
    g_state.handle = 1u;
    g_state.view_year = year;
    g_state.view_month = month;
    const u32 panel_w = kCols * kCellW + 2 * kMargin;
    const u32 panel_h = kHeaderH + kWeekdayH + kGridRows * kCellH + kFooterH + 2 * kMargin;
    const u32 gx = kClientX + (kClientW - panel_w) / 2 + kMargin;
    const u32 gy = kClientY + kCalToolbarH + (kClientH - kCalToolbarH - panel_h) / 2 + kHeaderH + kWeekdayH;
    EXPECT_TRUE(CalendarOnClick(gx + (cell % kCols) * kCellW + 1u, gy + (cell / kCols) * kCellH + 1u));
}

// A cell that shows a neighbour month's number selects that day of that month.
void ClickOnAGreyedCellSelectsThatDayOfTheNeighbourMonth()
{
    Click(2026, 12, 0); // December 2026 starts on a Tuesday
    EXPECT_TRUE(Selected(2026, 11, 29));
    Click(2026, 12, 41);
    EXPECT_TRUE(Selected(2027, 1, 9));
}

// There is no month before January 0001 or after December 9999: those cells
// name no date, so a click there leaves the selection as it was.
void ClickOnACellOutsideTheCalendarSelectsNothing()
{
    Select(2026, 3, 4);
    Click(1, 1, 0); // January 0001 starts on a Monday: one leading "31"
    EXPECT_TRUE(Selected(2026, 3, 4));
    for (u32 cell = 34; cell < kGridRows * kCols; ++cell) // the trailing "1" .. "8"
    {
        Click(9999, 12, cell);
        EXPECT_TRUE(Selected(2026, 3, 4));
    }
    Click(1, 1, 1);
    EXPECT_TRUE(Selected(1, 1, 1));
    Click(9999, 12, 33);
    EXPECT_TRUE(Selected(9999, 12, 31));
}

// In every month the cells name consecutive days: each one that has a date is
// its distance from the 1st, and only the two ends of the calendar have none.
void EveryCellNamesItsOwnDate()
{
    auto serial = [](u32 y, u32 m, u32 d)
    {
        i64 days = d;
        for (u32 k = 1; k < m; ++k)
            days += DaysInMonth(y, k);
        const i64 p = static_cast<i64>(y) - 1;
        return days + p * 365 + p / 4 - p / 100 + p / 400;
    };
    u32 wrong = 0;
    u32 without_date = 0;
    // Both ends, the years around 2000..2030, and every seventh year between.
    for (u32 y = 1; y <= 9999u; y += (y >= 9990u || (y > 1998u && y < 2030u)) ? 1u : 7u)
        for (u32 m = 1; m <= 12u; ++m)
            for (u32 cell = 0; cell < kGridRows * kCols; ++cell)
            {
                u32 cy = 0, cm = 0, cd = 0;
                if (!CellDate(y, m, cell, &cy, &cm, &cd))
                {
                    ++without_date;
                    wrong += ((y == 1u && m == 1u) || (y == 9999u && m == 12u)) ? 0u : 1u;
                    continue;
                }
                const i64 want = serial(y, m, 1) + static_cast<i64>(cell) - static_cast<i64>(DayOfWeek(y, m, 1));
                wrong += (cd >= 1 && cd <= DaysInMonth(cy, cm) && serial(cy, cm, cd) == want) ? 0u : 1u;
            }
    EXPECT_EQ(wrong, 0u);
    EXPECT_EQ(without_date, 9u); // one leading cell of 0001-01, eight trailing ones of 9999-12
}

void ShiftArrowStopsAtTheFirstAndLastDay()
{
    Select(2026, 12, 31);
    StepSelectionByDays(+1);
    EXPECT_TRUE(Selected(2027, 1, 1));
    StepSelectionByDays(-1);
    EXPECT_TRUE(Selected(2026, 12, 31));

    for (const i32 days : {1, 7})
    {
        Select(9999, 12, 31);
        StepSelectionByDays(days);
        EXPECT_TRUE(Selected(9999, 12, 31));
        Select(1, 1, 1);
        StepSelectionByDays(-days);
        EXPECT_TRUE(Selected(1, 1, 1));
    }
    Select(9999, 12, 28);
    StepSelectionByDays(+7);
    EXPECT_TRUE(Selected(9999, 12, 31));
    EXPECT_TRUE(g_state.view_year == 9999u && g_state.view_month == 12u);
    Select(1, 1, 3);
    StepSelectionByDays(-7);
    EXPECT_TRUE(Selected(1, 1, 1));
    EXPECT_TRUE(g_state.view_year == 1u && g_state.view_month == 1u);
}

} // namespace

int main()
{
    ClickOnAGreyedCellSelectsThatDayOfTheNeighbourMonth();
    ClickOnACellOutsideTheCalendarSelectsNothing();
    EveryCellNamesItsOwnDate();
    ShiftArrowStopsAtTheFirstAndLastDay();
    return duetos_host_test::finish_main("calendar_dates");
}
