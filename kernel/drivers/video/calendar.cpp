#include "drivers/video/calendar.h"

#include "arch/x86_64/rtc.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{

namespace
{

constexpr u32 kCellW = kCalendarCellW;
constexpr u32 kCellH = kCalendarCellH;
constexpr u32 kCols = kCalendarCols;
constexpr u32 kGridRows = kCalendarGridRows;
constexpr u32 kMargin = kCalendarMargin;
constexpr u32 kHeaderH = kCalendarHeaderH;
constexpr u32 kWeekdayH = kCalendarWeekdayH;

constexpr u32 kPanelW = kCalendarPanelW;
constexpr u32 kPanelH = kCalendarPanelH;

// Theme-driven chrome palette. Defaults match the original
// hardcoded slate-blue look so a kernel that never calls
// CalendarSetColours sees the v0 popup unchanged. ThemeApplyToAll
// rewrites these per-theme.
constinit u32 g_body_rgb = 0x00303848;
constinit u32 g_border_rgb = 0x00101828;
constinit u32 g_header_rgb = 0x00406090;
constinit u32 g_ink_rgb = 0x00FFFFFF;

// Semantic indicators — kept hardcoded for flat themes since
// "today" / "other-month dim" carry meaning independent of palette.
constexpr u32 kTodayRgb = 0x0054C06A; // accent green for today
constexpr u32 kDimRgb = 0x00707884;

u32 LightenRgb(u32 rgb, u32 amount)
{
    u32 r = ((rgb >> 16) & 0xFFU) + amount;
    u32 g = ((rgb >> 8) & 0xFFU) + amount;
    u32 b = (rgb & 0xFFU) + amount;
    if (r > 0xFFU)
        r = 0xFFU;
    if (g > 0xFFU)
        g = 0xFFU;
    if (b > 0xFFU)
        b = 0xFFU;
    return (r << 16) | (g << 8) | b;
}

constinit bool g_open = false;
constinit u32 g_ax = 0;
constinit u32 g_ay = 0;
constinit bool g_view_override = false;
constinit u32 g_view_year = 2026;
constinit u32 g_view_month = 1;

OverlayFrostedThemeInput BuildCalendarThemeInput(const Theme& th)
{
    return OverlayFrostedThemeInput{
        .tactility_enabled = ThemeTactilityEffective(),
        .surface_radius = th.surface_radius,
        .glass_alpha = th.glass_alpha,
        .sheen_alpha = th.sheen_alpha,
        .hover_lift_alpha = th.hover_lift_alpha,
        .shadow_intensity_active = th.shadow_intensity_active,
        .surface_bg = th.taskbar_bg,
        .surface_border = th.taskbar_border,
        .surface_fg = th.taskbar_fg,
        .accent = th.taskbar_accent,
        .accent_peer = th.accent_peer,
    };
}

void ReadLiveRtcMonth(u32* year_out, u32* month_out, u32* day_out)
{
    duetos::arch::RtcTime rtc{};
    duetos::arch::RtcRead(&rtc);
    u32 y = rtc.year;
    u32 m = rtc.month;
    u32 d = rtc.day;
    if (m < 1u || m > 12u)
    {
        m = 1u;
        d = 0u;
    }
    if (y < 1970u || y > 9999u)
    {
        y = 2026u;
    }
    if (year_out != nullptr)
        *year_out = y;
    if (month_out != nullptr)
        *month_out = m;
    if (day_out != nullptr)
        *day_out = d;
}

const char* kMonthNames[13] = {
    "???", "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
};

// Zeller's congruence, normal-form variant: return 0=Sun..6=Sat
// for a given Gregorian (year, month, day). month must be 1..12.
u32 DayOfWeek(u32 year, u32 month, u32 day)
{
    // Shift Jan/Feb into months 13/14 of the previous year so
    // February's length lines up naturally.
    if (month < 3)
    {
        month += 12;
        --year;
    }
    const u32 K = year % 100;
    const u32 J = year / 100;
    // h: 0 = Sat, 1 = Sun, ..., 6 = Fri
    const u32 h = (day + (13 * (month + 1)) / 5 + K + K / 4 + J / 4 + 5 * J) % 7;
    // Re-map to 0=Sun..6=Sat.
    return (h + 6) % 7;
}

u32 DaysInMonth(u32 year, u32 month)
{
    switch (month)
    {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
        return 31;
    case 4:
    case 6:
    case 9:
    case 11:
        return 30;
    case 2:
    {
        const bool leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        return leap ? 29 : 28;
    }
    default:
        return 0;
    }
}

void FormatU16Dec(char* out, u16 v)
{
    // 4-digit year with leading zeros.
    out[0] = char('0' + (v / 1000) % 10);
    out[1] = char('0' + (v / 100) % 10);
    out[2] = char('0' + (v / 10) % 10);
    out[3] = char('0' + v % 10);
    out[4] = '\0';
}

} // namespace

void CalendarSetColours(u32 body_rgb, u32 border_rgb, u32 header_rgb, u32 ink_rgb)
{
    g_body_rgb = body_rgb;
    g_border_rgb = border_rgb;
    g_header_rgb = header_rgb;
    g_ink_rgb = ink_rgb;
}

void CalendarOpen(u32 ax, u32 ay)
{
    g_ax = ax;
    g_ay = ay;
    g_open = true;
    g_view_override = false;
    ReadLiveRtcMonth(&g_view_year, &g_view_month, nullptr);
}

void CalendarClose()
{
    const bool was_open = g_open;
    g_open = false;
    g_view_override = false;
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

bool CalendarIsOpen()
{
    return g_open;
}

void CalendarStepMonthBy(i32 delta)
{
    if (!g_view_override)
    {
        ReadLiveRtcMonth(&g_view_year, &g_view_month, nullptr);
        g_view_override = true;
    }
    const CalendarViewMonth next = CalendarStepMonth(g_view_year, g_view_month, delta);
    g_view_year = next.year;
    g_view_month = next.month;
}

void CalendarResetToToday()
{
    g_view_override = false;
    ReadLiveRtcMonth(&g_view_year, &g_view_month, nullptr);
}

void CalendarDisplayedMonth(u32* year_out, u32* month_out)
{
    u32 y = g_view_year;
    u32 m = g_view_month;
    if (!g_view_override)
    {
        ReadLiveRtcMonth(&y, &m, nullptr);
    }
    if (year_out != nullptr)
        *year_out = y;
    if (month_out != nullptr)
        *month_out = m;
}

bool CalendarOnPress(u32 x, u32 y)
{
    if (!g_open || !CalendarContains(x, y))
    {
        return false;
    }
    const CalendarNavRects nav = CalendarComputeNavRects(g_ax, g_ay);
    if (nav.prev.Contains(x, y))
    {
        CalendarStepMonthBy(-1);
        return true;
    }
    if (nav.next.Contains(x, y))
    {
        CalendarStepMonthBy(1);
        return true;
    }
    if (nav.title.Contains(x, y))
    {
        CalendarResetToToday();
        return true;
    }
    return true;
}

u32 CalendarPanelWidth()
{
    return kPanelW;
}

u32 CalendarPanelHeight()
{
    return kPanelH;
}

void CalendarRedraw()
{
    if (!g_open)
        return;

    u32 rtc_year = 2026u;
    u32 rtc_month = 1u;
    u32 rtc_day = 0u;
    ReadLiveRtcMonth(&rtc_year, &rtc_month, &rtc_day);

    const u32 year = g_view_override ? g_view_year : rtc_year;
    const u32 month = (g_view_override && g_view_month >= 1u && g_view_month <= 12u) ? g_view_month : rtc_month;
    const u32 today = (year == rtc_year && month == rtc_month) ? rtc_day : 0u;

    const Theme& th = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildCalendarThemeInput(th));
    const CalendarNavRects nav = CalendarComputeNavRects(g_ax, g_ay);

    u32 cur_x = 0u;
    u32 cur_y = 0u;
    OverlayCursorFor(OverlaySurface::Calendar, &cur_x, &cur_y);

    // Drop shadow first so the popup reads as raised — atlas-based
    // 9-slice shadow when tactility is effective, fallback to the
    // strip-shadow primitive otherwise (preserves Amber /
    // HighContrast bit-for-bit).
    {
        const u8 atlas_opacity =
            ThemeTactilityEffective() ? ThemeIntensityEffective(th.shadow_intensity_active) : u8{0};
        if (atlas_opacity > 0)
        {
            RenderSoftShadow(static_cast<i32>(g_ax), static_cast<i32>(g_ay), kPanelW, kPanelH, 12U, atlas_opacity,
                             0x00000000U);
        }
        else
        {
            FramebufferDropShadow(g_ax, g_ay, kPanelW, kPanelH, 4, 0x60);
        }
    }

    const u32 hdr_x = g_ax + kMargin;
    const u32 hdr_y = g_ay + kMargin;
    const u32 hdr_w = kPanelW - kMargin * 2;
    u32 body_bg_for_text = g_body_rgb;
    u32 header_bg_for_text = g_header_rgb;
    // By contrast: the header is the theme's accent, yellow on High Contrast.
    u32 header_ink = OverlayContrastInk(g_header_rgb);
    u32 day_ink = g_ink_rgb;
    u32 weekday_ink = kDimRgb;
    u32 today_bg = kTodayRgb;
    u32 today_ink = OverlayContrastInk(kTodayRgb);

    if (pal.aurora_glass)
    {
        const u32 radius = pal.corner_radius;
        FramebufferApplyBackdropBlur(g_ax, g_ay, kPanelW, kPanelH, 5u, 2u, pal.glass_argb, radius);
        FramebufferDrawRoundRect(g_ax, g_ay, kPanelW, kPanelH, radius, pal.border_rgb);
        if (kPanelW > 2u * radius)
        {
            FramebufferBlendFill(g_ax + radius, g_ay + 1u, kPanelW - 2u * radius, 1u, pal.sheen_argb);
        }

        const u32 hdr_fill = BlendOver(pal.surface_rgb, pal.accent_rgb, pal.is_light ? 36u : 52u);
        FramebufferFillRoundRect(hdr_x, hdr_y, hdr_w, kHeaderH, 6u, hdr_fill);

        body_bg_for_text = pal.surface_rgb;
        header_bg_for_text = hdr_fill;
        header_ink = pal.ink_rgb;
        day_ink = pal.ink_rgb;
        weekday_ink = pal.muted_ink_rgb;
        today_bg = pal.accent_rgb;
        today_ink = pal.accent_ink_rgb;
    }
    else
    {
        // Body: subtle vertical gradient from a lifted shade of the
        // theme body to the body itself. Matches the menu / taskbar
        // chrome polish.
        FramebufferFillRectGradient(g_ax, g_ay, kPanelW, kPanelH, LightenRgb(g_body_rgb, 14), g_body_rgb);
        // 1-px highlight ridge along the inside of the top border.
        if (kPanelW > 4)
        {
            FramebufferFillRect(g_ax + 2, g_ay + 1, kPanelW - 4, 1, LightenRgb(g_body_rgb, 36));
        }
        FramebufferDrawRect(g_ax, g_ay, kPanelW, kPanelH, g_border_rgb, 1);
        FramebufferFillRect(hdr_x, hdr_y, hdr_w, kHeaderH, g_header_rgb);
    }

    // Interactive '<' and '>' month navigation buttons inside the header.
    auto draw_nav_btn = [&](const CalendarNavRect& r, const char* glyph)
    {
        const bool hovered = r.Contains(cur_x, cur_y);
        u32 btn_bg = header_bg_for_text;
        u32 btn_fg = header_ink;
        if (pal.aurora_glass)
        {
            btn_bg = hovered ? pal.control_hover_rgb : pal.control_fill_rgb;
            FramebufferFillRoundRect(r.x, r.y, r.w, r.h, 4u, btn_bg);
            if (hovered)
            {
                FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, 4u, pal.accent_rgb);
            }
            btn_fg = pal.ink_rgb;
        }
        else if (hovered)
        {
            btn_bg = LightenRgb(g_header_rgb, 24);
            FramebufferFillRect(r.x, r.y, r.w, r.h, btn_bg);
        }
        const u32 gw = ChromeTextMeasure(ChromeTextRole::Body, glyph, ChromeTextWeight::Bold);
        const u32 gh = ChromeTextRoleHeight(ChromeTextRole::Body);
        const u32 gx = r.x + (r.w > gw ? (r.w - gw) / 2u : 0u);
        const u32 gy = r.y + (r.h > gh ? (r.h - gh) / 2u : 0u);
        ChromeTextDraw(ChromeTextRole::Body, gx, gy, glyph, btn_fg, btn_bg, ChromeTextWeight::Bold);
    };
    draw_nav_btn(nav.prev, "<");
    draw_nav_btn(nav.next, ">");

    // Header title: "MMM YYYY" centred (clicking returns to Today).
    char ybuf[5];
    FormatU16Dec(ybuf, u16(year));
    char title[9];
    title[0] = kMonthNames[month][0];
    title[1] = kMonthNames[month][1];
    title[2] = kMonthNames[month][2];
    title[3] = ' ';
    title[4] = ybuf[0];
    title[5] = ybuf[1];
    title[6] = ybuf[2];
    title[7] = ybuf[3];
    title[8] = '\0';
    const u32 title_w = ChromeTextMeasure(ChromeTextRole::Title, title, ChromeTextWeight::Bold);
    const u32 title_h = ChromeTextRoleHeight(ChromeTextRole::Title);
    const u32 title_x = g_ax + (kPanelW > title_w ? (kPanelW - title_w) / 2u : 0u);
    const u32 title_y = hdr_y + (kHeaderH > title_h ? (kHeaderH - title_h) / 2u : 0u);
    ChromeTextDraw(ChromeTextRole::Title, title_x, title_y, title, header_ink, header_bg_for_text,
                   ChromeTextWeight::Bold);

    // Weekday initials row — Caption role, single-glyph centred per column.
    const char* kWeek = "SMTWTFS";
    const u32 week_y = hdr_y + kHeaderH;
    const u32 wk_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
    for (u32 c = 0; c < kCols; ++c)
    {
        char one[2];
        one[0] = kWeek[c];
        one[1] = '\0';
        const u32 wk_w = ChromeTextMeasure(ChromeTextRole::Caption, one);
        const u32 cx = g_ax + kMargin + c * kCellW + (kCellW > wk_w ? (kCellW - wk_w) / 2u : 0u);
        const u32 cy = week_y + (kWeekdayH > wk_h ? (kWeekdayH - wk_h) / 2u : 0u);
        ChromeTextDraw(ChromeTextRole::Caption, cx, cy, one, weekday_ink, body_bg_for_text);
    }

    // Grid — day numbers as Body role, measured per cell.
    const u32 first_dow = DayOfWeek(year, month, 1);
    const u32 days = DaysInMonth(year, month);
    const u32 grid_top = week_y + kWeekdayH;
    const u32 day_h = ChromeTextRoleHeight(ChromeTextRole::Body);
    for (u32 r = 0; r < kGridRows; ++r)
    {
        for (u32 c = 0; c < kCols; ++c)
        {
            const u32 slot = r * kCols + c;
            if (slot < first_dow || slot >= first_dow + days)
                continue;
            const u32 day = slot - first_dow + 1;
            const u32 cx = g_ax + kMargin + c * kCellW;
            const u32 cy = grid_top + r * kCellH;
            const bool is_today = (day == today);
            const bool is_hov = (cur_x >= cx && cur_x < cx + kCellW && cur_y >= cy && cur_y < cy + kCellH);

            u32 cell_bg = body_bg_for_text;
            u32 cell_fg = day_ink;
            ChromeTextWeight weight = ChromeTextWeight::Regular;
            if (is_today)
            {
                if (pal.aurora_glass)
                {
                    FramebufferFillRoundRect(cx + 1u, cy + 1u, kCellW - 2u, kCellH - 2u, 6u, today_bg);
                }
                else
                {
                    FramebufferFillRect(cx + 1u, cy + 1u, kCellW - 2u, kCellH - 2u, today_bg);
                }
                cell_bg = today_bg;
                cell_fg = today_ink;
                weight = pal.aurora_glass ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
            }
            else if (pal.aurora_glass && is_hov)
            {
                FramebufferFillRoundRect(cx + 1u, cy + 1u, kCellW - 2u, kCellH - 2u, 5u, pal.control_hover_rgb);
                cell_bg = pal.control_hover_rgb;
            }

            // Two-char right-aligned day number.
            char buf[3];
            if (day < 10)
            {
                buf[0] = ' ';
                buf[1] = char('0' + day);
            }
            else
            {
                buf[0] = char('0' + day / 10);
                buf[1] = char('0' + day % 10);
            }
            buf[2] = '\0';
            const u32 day_w = ChromeTextMeasure(ChromeTextRole::Body, buf, weight);
            const u32 text_x = cx + (kCellW > day_w ? (kCellW - day_w) / 2u : 0u);
            const u32 text_y = cy + (kCellH > day_h ? (kCellH - day_h) / 2u : 0u);
            ChromeTextDraw(ChromeTextRole::Body, text_x, text_y, buf, cell_fg, cell_bg, weight);
        }
    }
}

bool CalendarContains(u32 x, u32 y)
{
    if (!g_open)
        return false;
    return x >= g_ax && x < g_ax + kPanelW && y >= g_ay && y < g_ay + kPanelH;
}

} // namespace duetos::drivers::video
