#include "apps/calendar.h"

#include "apps/settings.h"
#include "apps/user_scope.h"

#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "crypto/sha256.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/dialog.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"
#include "fs/fat32.h"
#include "security/auth.h"
#include "security/login.h"
#include "util/datetime.h"

namespace duetos::apps::calendar
{

namespace
{

using duetos::drivers::video::FramebufferDrawRect;
using duetos::drivers::video::FramebufferDrawString;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::ThemeRole;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowSetContentDraw;
using duetos::util::IsoWeekDate;
using duetos::util::IsoYearWeek;

constexpr u32 kCellW = 36;
constexpr u32 kCellH = 26;
constexpr u32 kCols = 7;
constexpr u32 kGridRows = 6;
constexpr u32 kHeaderH = 26;
constexpr u32 kWeekdayH = 16;
constexpr u32 kFooterH = 14;
constexpr u32 kMargin = 8;

constexpr const char* kMonthNames[13] = {
    "???",  "JANUARY", "FEBRUARY",  "MARCH",   "APRIL",    "MAY",      "JUNE",
    "JULY", "AUGUST",  "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
};

constexpr const char* kWeekdayInitials[7] = {"S", "M", "T", "W", "T", "F", "S"};

// Zeller's congruence — file-local copy. The drivers/video/calendar
// popup has its own copy; both are tiny and refusing the dependency
// avoids reaching into the popup module's internals.
u32 DayOfWeek(u32 year, u32 month, u32 day)
{
    if (month < 3)
    {
        month += 12;
        --year;
    }
    const u32 K = year % 100;
    const u32 J = year / 100;
    const u32 h = (day + (13 * (month + 1)) / 5 + K + K / 4 + J / 4 + 5 * J) % 7;
    return (h + 6) % 7; // 0=Sun..6=Sat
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

// Step the displayed year/month by `delta` months. delta may be
// negative (encoded by callers as a signed expression normalised
// here). Wraps year on Jan/Dec boundaries.
void Step(u32& year, u32& month, i32 delta)
{
    // 32-bit arithmetic in a wide accumulator to dodge underflow.
    i64 m = i64(month) + delta - 1;
    i64 dy = m / 12;
    i64 mo = m % 12;
    if (mo < 0)
    {
        mo += 12;
        --dy;
    }
    const i64 ny = i64(year) + dy;
    if (ny < 1)
    {
        year = 1;
        month = 1;
        return;
    }
    if (ny > 9999)
    {
        year = 9999;
        month = 12;
        return;
    }
    year = u32(ny);
    month = u32(mo) + 1;
}

void FormatU16Dec4(char* out, u32 v)
{
    out[0] = char('0' + (v / 1000) % 10);
    out[1] = char('0' + (v / 100) % 10);
    out[2] = char('0' + (v / 10) % 10);
    out[3] = char('0' + v % 10);
    out[4] = '\0';
}

void FormatDayDec(char* out, u32 d, u32& width)
{
    if (d >= 10)
    {
        out[0] = char('0' + (d / 10) % 10);
        out[1] = char('0' + d % 10);
        out[2] = '\0';
        width = 16;
    }
    else
    {
        out[0] = char('0' + d);
        out[1] = '\0';
        width = 8;
    }
}

struct State
{
    WindowHandle handle;
    u32 view_year;
    u32 view_month;
    bool initialised;
    // User-selected day. `sel_year` == 0 means "no selection".
    // The selection survives view changes — paging months still
    // remembers what day the user clicked.
    u32 sel_year;
    u32 sel_month;
    u32 sel_day;
};

constinit State g_state = {kWindowInvalid, 2026, 1, false, 0, 0, 0};

// In-RAM event store. Each entry pins an event to a specific
// date. v0 has no persistence — events vanish at reboot. The
// kMaxEvents / kEventTextCap caps come from the public header
// so callers (the dialog flow in main.cpp) can size buffers
// against them.
struct StoredEvent
{
    u32 year;
    u8 month;
    u8 day;
    u8 _pad[2];
    char text[kEventTextCap + 1]; // NUL-terminated
};

constinit StoredEvent g_events[kMaxEvents] = {};
constinit u32 g_event_count = 0;
// True once the table has been read whole from, or written to, the user's
// calendar file. A save replaces an existing file only then.
constinit bool g_table_from_file = false;
// SHA-256 of that document as last read or written, to tell when it was edited since.
constinit u8 g_document_digest[duetos::crypto::kSha256DigestBytes] = {};
// Digit of the ".BDn" file the last CalendarSave set aside, or 0.
constinit char g_kept_aside = 0;
// The last CalendarSave was refused because .BD0-.BD9 are all taken.
constinit bool g_aside_full = false;
// Bit n set: ".BDn" existed when the last CalendarLoad found no document. The
// footer lists them until a document exists again.
constinit u16 g_missing_kept = 0;

// Volatile stores so the compiler cannot drop the scrub as a dead store.
void ScrubSlot(StoredEvent& e)
{
    volatile char* text = e.text;
    for (u32 c = 0; c < sizeof(e.text); ++c)
        text[c] = '\0';
    e.year = 0;
    e.month = 0;
    e.day = 0;
}

bool ValidDate(u32 year, u8 month, u8 day)
{
    if (month < 1 || month > 12 || day < 1 || day > 31)
        return false;
    // Cheap upper-bound check — month-day validity is fully
    // covered by the calendar's existing DaysInMonth helper at
    // the renderer; the events store doesn't need to re-derive
    // leap-year semantics. Year > 0 also rejects the "no
    // selection" sentinel value.
    if (year == 0)
        return false;
    return true;
}

// ---------------------------------------------------------------
// Pass D chrome: AppToolbar (back) + 3 AppButton entries
// (PREV / TODAY / NEXT) + 2 AppLabel rows (month / year title
// and footer hint). The 3 toolbar buttons duplicate the
// keyboard shortcuts '[' / 'T' / ']' so the chrome stays
// discoverable without forcing fresh users to memorise the
// footer hint.
//
// Carve-outs that stay raw paint:
//   - Day-cell grid (7 x 6 = 42 cells). Each cell carries
//     per-instance state — today highlight, selection outline,
//     weekend tone, dimmed-adjacent-month, event-dot indicator
//     — which AppButton's uniform fg/bg model doesn't reproduce.
//     Click selection still runs through CalendarOnClick from
//     the boot-time hit-test path.
//   - Weekday header row (SMTWTFS). 7 column captions painted
//     directly into the grid origin; centring + per-column
//     offset is simpler inline than as 7 AppLabels.
//   - The month/year title's ISO-week-of-year suffix is
//     composed into the AppLabel text buffer each frame, but
//     the label paint itself stays a single line.
//
// Layout: toolbar (kToolbarH = 22) at the top of the client
// area, then the existing centred panel sits below it. The
// panel's own header bar (kHeaderH = 26) carries the static
// title text via an AppLabel anchored over it.

constexpr u32 kCalToolbarH = 22U;
constexpr u32 kCalToolbarBtnW = 56U;
constexpr u32 kCalToolbarBtnH = 18U;
constexpr u32 kCalToolbarBtnGap = 4U;
constexpr u32 kCalToolbarPadX = 4U;
constexpr u32 kCalToolbarPadY = 2U;
constexpr u32 kCalNavBtnCount = 3U;

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// AppLabel stores text by pointer so the buffers must outlive
// every Paint. DrawFn re-renders them each frame.
constinit char g_title_text[40] = {};
constinit char g_footer_text[96] = {};

// Forward decls for the toolbar click trampolines (defined
// below; they have to live above the constinit g_calendar that
// captures them by function-pointer value).
void ClickPrev();
void ClickToday();
void ClickNext();

// Forward decl for ResetToToday — defined further down (after
// RefreshFromRtcIfFresh) but referenced by ClickToday above it.
void ResetToToday();

// Toolbar (back), then 3 nav AppButtons (PREV / TODAY / NEXT),
// then 2 AppLabels (title row, footer hint). Reverse declaration
// order is dispatch order — buttons get first refusal on clicks.
constinit auto g_calendar =
    MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppButton{}, AppLabel{}, AppLabel{});

constinit bool g_calendar_bound = false;
constinit bool g_prev_left_down = false;
constinit bool g_self_test_passed = false;

// Walk the recursive WidgetChain by hand to grab a stable
// pointer to each nav button. Chain order mirrors the
// MakeWidgetGroup argument list (toolbar -> 3 buttons -> 2
// labels).
AppButton* NavButton(u32 i)
{
    auto& a = g_calendar.chain.tail; // toolbar -> btn[0]
    auto& b = a.tail;                // btn[0]   -> btn[1]
    auto& c = b.tail;                // btn[1]   -> btn[2]
    AppButton* btns[kCalNavBtnCount] = {&a.head, &b.head, &c.head};
    return btns[i];
}

// AppLabel accessors — title / footer sit at chain positions 4
// and 5 (zero-indexed) after the 1 toolbar + 3 buttons.
AppLabel& TitleLabel()
{
    return g_calendar.chain.tail.tail.tail.tail.head;
}
AppLabel& FooterLabel()
{
    return g_calendar.chain.tail.tail.tail.tail.tail.head;
}

void BindCalendarOnce()
{
    if (g_calendar_bound)
        return;
    g_calendar_bound = true;

    auto& toolbar = g_calendar.chain.head;
    toolbar.bg_rgb = 0; // theme.taskbar_bg

    static const char* const kNavLabels[kCalNavBtnCount] = {"<", "TODAY", ">"};
    using ClickFn = void (*)();
    static constexpr ClickFn kNavClicks[kCalNavBtnCount] = {ClickPrev, ClickToday, ClickNext};
    for (u32 i = 0; i < kCalNavBtnCount; ++i)
    {
        AppButton* btn = NavButton(i);
        btn->label = kNavLabels[i];
        btn->on_click = kNavClicks[i];
        btn->weight = ChromeTextWeight::Regular;
        btn->bg_rgb = 0; // theme role default
        btn->fg_rgb = 0x00101828U;
    }

    auto& title = TitleLabel();
    title.text = g_title_text;
    title.role = ChromeTextRole::Title;
    title.weight = ChromeTextWeight::Bold;
    title.fg_rgb = 0x00181828U;
    title.bg_rgb = 0;
    title.align_left = false;

    auto& footer = FooterLabel();
    footer.text = g_footer_text;
    footer.role = ChromeTextRole::Caption;
    footer.weight = ChromeTextWeight::Regular;
    footer.fg_rgb = 0x00181828U;
    footer.bg_rgb = 0;
    footer.align_left = true;
}

// Re-anchor the toolbar + buttons + labels to the live client
// rect. Called from DrawFn before PaintAll and from
// CalendarMouseInput before DispatchEvent so hit-tests + visuals
// stay consistent across window moves / resizes.
//
// title_x / title_y / title_w come from the panel-centre maths
// inside DrawFn so the title label sits in the panel header
// (not the toolbar — toolbar carries the nav buttons only).
void RebindCalendarBounds(u32 cx, u32 cy, u32 cw, u32 ch, u32 title_x, u32 title_y, u32 title_w, u32 footer_x,
                          u32 footer_y, u32 footer_w)
{
    auto& toolbar = g_calendar.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kCalToolbarH};

    for (u32 i = 0; i < kCalNavBtnCount; ++i)
    {
        const u32 bx = cx + kCalToolbarPadX + i * (kCalToolbarBtnW + kCalToolbarBtnGap);
        NavButton(i)->bounds = Rect{bx, cy + kCalToolbarPadY, kCalToolbarBtnW, kCalToolbarBtnH};
    }

    TitleLabel().bounds = Rect{title_x, title_y, title_w, kHeaderH};

    // Footer hint band sits at the bottom of the panel — caller
    // hands us the rect so the geometry stays in lockstep with
    // the centred-panel maths in DrawFn.
    FooterLabel().bounds = Rect{footer_x, footer_y, footer_w, kFooterH};
    (void)ch; // ch reserved for future bottom-anchored layout
}

// Re-compose g_title_text from live state. Mirrors the old
// inline build in DrawFn's header block: month name + year +
// optional ISO week suffix.
void RefreshTitleText()
{
    u32 o = 0;
    const char* mn = (g_state.view_month >= 1 && g_state.view_month <= 12) ? kMonthNames[g_state.view_month] : "???";
    for (u32 i = 0; mn[i] != '\0' && o + 1 < sizeof(g_title_text); ++i)
        g_title_text[o++] = mn[i];
    if (o + 1 < sizeof(g_title_text))
        g_title_text[o++] = ' ';
    char ybuf[5];
    FormatU16Dec4(ybuf, g_state.view_year);
    for (u32 i = 0; ybuf[i] != '\0' && o + 1 < sizeof(g_title_text); ++i)
        g_title_text[o++] = ybuf[i];
    if (g_state.view_month >= 1 && g_state.view_month <= 12)
    {
        const IsoWeekDate iso = IsoYearWeek(i32(g_state.view_year), u8(g_state.view_month), 1);
        if (iso.week >= 1 && iso.week <= 53 && o + 8 < sizeof(g_title_text))
        {
            const char sep[6] = {' ', '-', ' ', 'W', 'k', ' '};
            for (u32 i = 0; i < sizeof(sep) && o + 1 < sizeof(g_title_text); ++i)
                g_title_text[o++] = sep[i];
            if (iso.week >= 10)
                g_title_text[o++] = char('0' + (iso.week / 10));
            g_title_text[o++] = char('0' + (iso.week % 10));
        }
    }
    g_title_text[o] = '\0';
}

// Re-compose g_footer_text. Mirrors the original footer logic:
// when the selection has an event, show its first event text
// prefixed with "* "; otherwise show the static binding hint.
void RefreshFooterText()
{
    char ev_buf[kEventTextCap + 1] = {};
    const bool has_ev =
        (g_state.sel_year != 0) && CalendarFirstEventText(g_state.sel_year, static_cast<u8>(g_state.sel_month),
                                                          static_cast<u8>(g_state.sel_day), ev_buf, sizeof(ev_buf));
    u32 o = 0;
    if (has_ev)
    {
        const char* lead = "* ";
        while (*lead != '\0' && o + 1 < sizeof(g_footer_text))
            g_footer_text[o++] = *lead++;
        for (u32 i = 0; ev_buf[i] != '\0' && o + 1 < sizeof(g_footer_text); ++i)
            g_footer_text[o++] = ev_buf[i];
    }
    else if (g_missing_kept != 0)
    {
        // An empty calendar after a power cut must say where the file went. A
        // deleted .BD name is reused, so the digits say nothing about age:
        // every kept file is listed.
        const bool one = (g_missing_kept & (g_missing_kept - 1U)) == 0;
        const char* lead = one ? "NO SAVED CALENDAR; EARLIER FILE KEPT AS .BD" : "NO SAVED CALENDAR; KEPT AS .BD";
        while (*lead != '\0' && o + 1 < sizeof(g_footer_text))
            g_footer_text[o++] = *lead++;
        const char* separator = "";
        for (u32 d = 0; d <= 9; ++d)
        {
            if ((g_missing_kept & (1U << d)) == 0)
                continue;
            if (*separator != '\0' && o + 1 < sizeof(g_footer_text))
                g_footer_text[o++] = *separator;
            if (o + 1 < sizeof(g_footer_text))
                g_footer_text[o++] = static_cast<char>('0' + d);
            separator = ",";
        }
    }
    else
    {
        static const char kHint[] = "[ ] MONTH  { } YEAR  T TODAY  ENTER ADD  DEL REMOVE";
        for (u32 i = 0; kHint[i] != '\0' && o + 1 < sizeof(g_footer_text); ++i)
            g_footer_text[o++] = kHint[i];
    }
    g_footer_text[o] = '\0';
}

// ----- Pass D click trampolines --------------------------------
// AppButton::on_click is a plain `void (*)()` so the constinit
// g_calendar above captures each one by function-pointer value.
// Each one mirrors the corresponding CalendarFeedChar branch
// end-state so the chrome migration adds discoverability (a
// fresh user can click PREV / TODAY / NEXT instead of memorising
// the footer hint) without changing any side effects.

void ClickPrev()
{
    Step(g_state.view_year, g_state.view_month, -1);
    g_state.initialised = true;
}

void ClickToday()
{
    ResetToToday();
}

void ClickNext()
{
    Step(g_state.view_year, g_state.view_month, +1);
    g_state.initialised = true;
}

// Pull current RTC date into view_year / view_month if the user
// hasn't navigated yet. Called on every paint so the live month is
// always shown until a key is pressed.
void RefreshFromRtcIfFresh()
{
    if (g_state.initialised)
        return;
    duetos::arch::RtcTime rtc{};
    duetos::arch::RtcRead(&rtc);
    if (rtc.month >= 1 && rtc.month <= 12 && rtc.year >= 1 && rtc.year <= 9999)
    {
        g_state.view_year = rtc.year;
        g_state.view_month = rtc.month;
    }
}

void ResetToToday()
{
    duetos::arch::RtcTime rtc{};
    duetos::arch::RtcRead(&rtc);
    if (rtc.month >= 1 && rtc.month <= 12)
    {
        g_state.view_year = rtc.year;
        g_state.view_month = rtc.month;
    }
    g_state.initialised = false; // resume tracking the live RTC
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    RefreshFromRtcIfFresh();

    const auto& th = ThemeCurrent();
    const u32 bg = th.role_client[static_cast<u32>(ThemeRole::Calendar)];
    const u32 fg = th.console_fg;
    const u32 dim = th.banner_fg;
    const u32 header_bg = th.role_title[static_cast<u32>(ThemeRole::Calendar)];
    const u32 today_accent = th.taskbar_accent;
    const u32 select_dim = th.taskbar_tab_inactive;

    FramebufferFillRect(cx, cy, cw, ch, bg);

    // Pass D chrome: reserve a toolbar band along the top of
    // the client area; the existing centred panel sits below
    // it. Toolbar height eats into the vertical budget so the
    // (cw, ch) the panel maths reads is offset.
    BindCalendarOnce();
    const u32 panel_cy = (ch > kCalToolbarH) ? cy + kCalToolbarH : cy;
    const u32 panel_ch = (ch > kCalToolbarH) ? ch - kCalToolbarH : 0;

    const u32 grid_w = kCols * kCellW;
    const u32 grid_h = kGridRows * kCellH;
    const u32 panel_w = grid_w + 2 * kMargin;
    const u32 panel_h = kHeaderH + kWeekdayH + grid_h + kFooterH + 2 * kMargin;

    if (cw < panel_w + 4 || panel_ch < panel_h + 4)
    {
        FramebufferDrawString(cx + 4, cy + 4, "(WINDOW TOO SMALL)", dim, bg);
        return;
    }

    const u32 ox = cx + (cw - panel_w) / 2;
    const u32 oy = panel_cy + (panel_ch - panel_h) / 2;

    // Header band paint stays — the AppLabel sits inside it
    // and carries only the text. Pre-fill the band so the
    // label's transparent (bg_rgb=0) draw lands on the theme
    // header tone.
    FramebufferFillRect(ox, oy, panel_w, kHeaderH, header_bg);

    // Hand the chrome the live anchor points for the title
    // (centred in the header band) and the footer (panel
    // bottom row). Then paint the WidgetGroup — toolbar +
    // 3 nav buttons + title label + footer label.
    const auto surf = duetos::apps::settings::ResolveAppThemeSurface(bg, th.desktop_bg, th.console_fg,
                                                                     th.taskbar_accent, th.accent_peer, th.taskbar_bg,
                                                                     th.glass_alpha, th.aurora_wallpaper);
    const u32 header_fg = duetos::apps::settings::PickContrastingInk(header_bg, surf.fg);
    auto& toolbar = g_calendar.chain.head;
    toolbar.bg_rgb = surf.toolbar_bg;
    for (u32 i = 0; i < kCalNavBtnCount; ++i)
    {
        AppButton* btn = NavButton(i);
        btn->bg_rgb = surf.aurora ? surf.surface_recess : 0U;
        btn->fg_rgb = surf.aurora ? surf.fg : duetos::apps::settings::PickContrastingInk(surf.toolbar_bg, surf.fg);
    }
    auto& title_lbl = TitleLabel();
    title_lbl.fg_rgb = header_fg;
    title_lbl.bg_rgb = header_bg;
    auto& footer_lbl = FooterLabel();
    footer_lbl.fg_rgb = surf.fg_muted;
    footer_lbl.bg_rgb = bg;

    const u32 footer_y = oy + kHeaderH + kWeekdayH + grid_h + (kFooterH - 8) / 2 + 2;
    RefreshTitleText();
    RefreshFooterText();
    RebindCalendarBounds(cx, cy, cw, ch, ox, oy, panel_w, ox + kMargin, footer_y, panel_w);

    Compose compose_ctx{};
    g_calendar.PaintAll(compose_ctx);

    // Weekday row: SMTWTFS. Each cell is centred under the column.
    {
        const u32 wy = oy + kHeaderH + (kWeekdayH - 8) / 2;
        for (u32 c = 0; c < kCols; ++c)
        {
            const u32 col_x = ox + kMargin + c * kCellW;
            const u32 wx = col_x + (kCellW - 8) / 2;
            FramebufferDrawString(wx, wy, kWeekdayInitials[c], dim, bg);
        }
    }

    // Day grid.
    duetos::arch::RtcTime rtc{};
    duetos::arch::RtcRead(&rtc);
    const u32 today_year = rtc.year;
    const u32 today_month = rtc.month;
    const u32 today_day = rtc.day;

    const u32 first_dow = DayOfWeek(g_state.view_year, g_state.view_month, 1);
    const u32 month_days = DaysInMonth(g_state.view_year, g_state.view_month);

    // Previous month's tail to fill the leading cells.
    u32 prev_year = g_state.view_year;
    u32 prev_month = g_state.view_month;
    Step(prev_year, prev_month, -1);
    const u32 prev_days = DaysInMonth(prev_year, prev_month);

    const u32 grid_origin_y = oy + kHeaderH + kWeekdayH;
    const u32 grid_origin_x = ox + kMargin;

    for (u32 r = 0; r < kGridRows; ++r)
    {
        for (u32 c = 0; c < kCols; ++c)
        {
            const u32 cell_x = grid_origin_x + c * kCellW;
            const u32 cell_y = grid_origin_y + r * kCellH;

            // Compute the day number this cell shows.
            const i32 ord = i32(r * kCols + c) - i32(first_dow);
            u32 day = 0;
            bool current_month = true;
            u32 cell_year = g_state.view_year;
            u32 cell_month = g_state.view_month;
            if (ord < 0)
            {
                day = u32(i32(prev_days) + ord + 1);
                current_month = false;
                cell_year = prev_year;
                cell_month = prev_month;
            }
            else if (ord >= i32(month_days))
            {
                day = u32(ord - i32(month_days) + 1);
                current_month = false;
                cell_year = g_state.view_year;
                cell_month = g_state.view_month;
                Step(cell_year, cell_month, +1);
            }
            else
            {
                day = u32(ord) + 1;
            }

            const bool is_today = (cell_year == today_year && cell_month == today_month && day == today_day);
            const bool is_selected = (g_state.sel_year != 0) && (cell_year == g_state.sel_year) &&
                                     (cell_month == g_state.sel_month) && (day == g_state.sel_day);

            if (is_selected)
            {
                // Selection: outlined fill in the theme accent so
                // it reads distinctly from the today-highlight.
                FramebufferFillRect(cell_x + 2, cell_y + 2, kCellW - 4, kCellH - 4, today_accent);
                FramebufferDrawRect(cell_x + 1, cell_y + 1, kCellW - 2, kCellH - 2, fg, 1);
            }
            else if (is_today)
            {
                FramebufferFillRect(cell_x + 2, cell_y + 2, kCellW - 4, kCellH - 4, today_accent);
            }
            else if (current_month && (c == 0 || c == 6))
            {
                FramebufferFillRect(cell_x + 2, cell_y + 2, kCellW - 4, kCellH - 4, select_dim);
            }

            char dbuf[3];
            u32 dw = 0;
            FormatDayDec(dbuf, day, dw);
            const u32 dx = cell_x + (kCellW - dw) / 2;
            const u32 dy = cell_y + (kCellH - 8) / 2;
            const u32 inkbg =
                (is_selected || is_today) ? today_accent : (current_month && (c == 0 || c == 6) ? select_dim : bg);
            const u32 inkfg = (is_selected || is_today) ? duetos::apps::settings::PickContrastingInk(today_accent, fg)
                                                        : (current_month ? fg : dim);
            FramebufferDrawString(dx, dy, dbuf, inkfg, inkbg);

            // Event indicator: 3x3 dot in the bottom-right of
            // the cell when the date has at least one event.
            // Skipped on cells from adjacent months — keeps the
            // indicator anchored to the visually-active month.
            if (current_month && CalendarHasEvent(cell_year, static_cast<u8>(cell_month), static_cast<u8>(day)))
            {
                const u32 dot_x = cell_x + kCellW - 6;
                const u32 dot_y = cell_y + kCellH - 6;
                // Use the foreground colour for visibility — the
                // selection / today highlights already shift the
                // cell background, so a pure-fg dot stands out
                // against either tone.
                FramebufferFillRect(dot_x, dot_y, 3, 3, fg);
            }
        }
    }

    // 1-px frame around the grid for visual lock-in.
    FramebufferDrawRect(grid_origin_x, grid_origin_y, grid_w, grid_h, dim, 1);

    // Footer hint + selected-date event preview is now painted
    // by the FooterLabel AppLabel above (RefreshFooterText
    // re-composes the text from live event state each frame).
}

} // namespace

bool CalendarOnClick(duetos::u32 cx, duetos::u32 cy)
{
    using duetos::drivers::video::WindowGetClientRect;
    if (g_state.handle == kWindowInvalid)
        return false;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!WindowGetClientRect(g_state.handle, &client_x, &client_y, &client_w, &client_h))
        return false;
    // Pass D: panel sits below the toolbar band (kCalToolbarH).
    const duetos::u32 panel_cy = (client_h > kCalToolbarH) ? client_y + kCalToolbarH : client_y;
    const duetos::u32 panel_ch = (client_h > kCalToolbarH) ? client_h - kCalToolbarH : 0;
    const duetos::u32 grid_w = kCols * kCellW;
    const duetos::u32 grid_h = kGridRows * kCellH;
    const duetos::u32 panel_w = grid_w + 2 * kMargin;
    const duetos::u32 panel_h = kHeaderH + kWeekdayH + grid_h + kFooterH + 2 * kMargin;
    if (client_w < panel_w + 4 || panel_ch < panel_h + 4)
        return false;
    const duetos::u32 ox = client_x + (client_w - panel_w) / 2;
    const duetos::u32 oy = panel_cy + (panel_ch - panel_h) / 2;
    const duetos::u32 grid_origin_x = ox + kMargin;
    const duetos::u32 grid_origin_y = oy + kHeaderH + kWeekdayH;
    if (cx < grid_origin_x || cx >= grid_origin_x + grid_w)
        return false;
    if (cy < grid_origin_y || cy >= grid_origin_y + grid_h)
        return false;
    const duetos::u32 r = (cy - grid_origin_y) / kCellH;
    const duetos::u32 c = (cx - grid_origin_x) / kCellW;
    // Re-derive the cell's (year, month, day) using the same
    // ord arithmetic DrawFn uses.
    const duetos::u32 first_dow = DayOfWeek(g_state.view_year, g_state.view_month, 1);
    const duetos::u32 month_days = DaysInMonth(g_state.view_year, g_state.view_month);
    duetos::u32 prev_year = g_state.view_year;
    duetos::u32 prev_month = g_state.view_month;
    Step(prev_year, prev_month, -1);
    const duetos::u32 prev_days = DaysInMonth(prev_year, prev_month);
    const duetos::i32 ord = duetos::i32(r * kCols + c) - duetos::i32(first_dow);
    duetos::u32 day = 0;
    duetos::u32 cell_year = g_state.view_year;
    duetos::u32 cell_month = g_state.view_month;
    if (ord < 0)
    {
        day = duetos::u32(duetos::i32(prev_days) + ord + 1);
        cell_year = prev_year;
        cell_month = prev_month;
    }
    else if (ord >= duetos::i32(month_days))
    {
        day = duetos::u32(ord - duetos::i32(month_days) + 1);
        cell_year = g_state.view_year;
        cell_month = g_state.view_month;
        Step(cell_year, cell_month, +1);
    }
    else
    {
        day = duetos::u32(ord) + 1;
    }
    g_state.sel_year = cell_year;
    g_state.sel_month = cell_month;
    g_state.sel_day = day;
    duetos::arch::SerialWrite("[calendar] click select day=");
    duetos::arch::SerialWriteHex(day);
    duetos::arch::SerialWrite(" month=");
    duetos::arch::SerialWriteHex(cell_month);
    duetos::arch::SerialWrite(" year=");
    duetos::arch::SerialWriteHex(cell_year);
    duetos::arch::SerialWrite("\n");
    return true;
}

void CalendarInit(WindowHandle handle)
{
    g_state.handle = handle;
    g_state.initialised = false;
    g_state.view_year = 2026;
    g_state.view_month = 1;
    BindCalendarOnce();
    WindowSetContentDraw(handle, DrawFn, nullptr);
}

void CalendarMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_state.handle == kWindowInvalid)
        return;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;

    // Mirror DrawFn's anchor maths so the toolbar / title / footer
    // hit-tests line up with what's on screen across all themes.
    BindCalendarOnce();
    const duetos::u32 panel_cy = (client_h > kCalToolbarH) ? client_y + kCalToolbarH : client_y;
    const duetos::u32 panel_ch = (client_h > kCalToolbarH) ? client_h - kCalToolbarH : 0;
    const duetos::u32 grid_w = kCols * kCellW;
    const duetos::u32 grid_h = kGridRows * kCellH;
    const duetos::u32 panel_w = grid_w + 2 * kMargin;
    const duetos::u32 panel_h = kHeaderH + kWeekdayH + grid_h + kFooterH + 2 * kMargin;
    duetos::u32 ox = client_x;
    duetos::u32 oy = panel_cy;
    duetos::u32 footer_y = client_y;
    if (client_w >= panel_w + 4 && panel_ch >= panel_h + 4)
    {
        ox = client_x + (client_w - panel_w) / 2;
        oy = panel_cy + (panel_ch - panel_h) / 2;
        footer_y = oy + kHeaderH + kWeekdayH + grid_h + (kFooterH - 8) / 2 + 2;
    }
    RebindCalendarBounds(client_x, client_y, client_w, client_h, ox, oy, panel_w, ox + kMargin, footer_y, panel_w);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    const bool inside_window =
        (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);
    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0U, 0U};
        g_calendar.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        const Event d{EventKind::MouseDown, cx, cy, 0U, 0U};
        g_calendar.DispatchEvent(d);
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside
        // the toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0U, 0U};
        g_calendar.DispatchEvent(u);
    }
}

bool CalendarFeedChar(char c)
{
    // A shell su / login since the events were bound to the session drops
    // them (ScrubDesktopState -> CalendarResetForLogout) before any key acts.
    (void)duetos::core::LoginDesktopFollowSession();
    if (c == '[')
    {
        Step(g_state.view_year, g_state.view_month, -1);
        g_state.initialised = true;
        return true;
    }
    if (c == ']')
    {
        Step(g_state.view_year, g_state.view_month, +1);
        g_state.initialised = true;
        return true;
    }
    if (c == '{')
    {
        Step(g_state.view_year, g_state.view_month, -12);
        g_state.initialised = true;
        return true;
    }
    if (c == '}')
    {
        Step(g_state.view_year, g_state.view_month, +12);
        g_state.initialised = true;
        return true;
    }
    if (c == 'T' || c == 't')
    {
        ResetToToday();
        return true;
    }
    if (static_cast<u8>(c) == 0x0A) // Enter — add event for active date
    {
        duetos::drivers::video::InputBoxOpen(
            "ADD EVENT", "Event text:", "",
            [](duetos::drivers::video::DialogResult r, const char* text, void* opened_generation)
            {
                if (r != duetos::drivers::video::DialogResult::Ok || text == nullptr || text[0] == '\0')
                    return;
                duetos::arch::RtcTime rtc{};
                duetos::arch::RtcRead(&rtc);
                duetos::drivers::video::CompositorLock();
                // Typed for the session that opened the dialog: if another
                // session owns the desktop now, the event is dropped rather
                // than written into its table.
                if (duetos::core::LoginDesktopFollowSession() ||
                    duetos::core::AuthCurrentSession().generation !=
                        static_cast<duetos::u64>(reinterpret_cast<duetos::uptr>(opened_generation)))
                {
                    duetos::drivers::video::NotifyShow("calendar: session changed; event dropped");
                    duetos::drivers::video::CompositorUnlock();
                    return;
                }
                const u32 y = (g_state.sel_year != 0) ? g_state.sel_year : rtc.year;
                const u8 m = (g_state.sel_year != 0) ? static_cast<u8>(g_state.sel_month) : rtc.month;
                const u8 d = (g_state.sel_year != 0) ? static_cast<u8>(g_state.sel_day) : rtc.day;
                const bool ok = CalendarAddEvent(y, m, d, text);
                duetos::drivers::video::NotifyShow(ok ? "calendar: event added" : "calendar: event store full");
                duetos::drivers::video::CompositorUnlock();
            },
            reinterpret_cast<void*>(static_cast<duetos::uptr>(duetos::core::AuthCurrentSession().generation)));
        return true;
    }
    if (static_cast<u8>(c) == 0x7F || static_cast<u8>(c) == 0x08) // Delete / Backspace
    {
        const u32 n = CalendarRemoveEventsForSelected();
        if (n > 0)
            duetos::drivers::video::NotifyShow("calendar: event removed");
        return true;
    }
    return false;
}

// Step the active selection by `days` days. If no selection is
// set, seeds it from today's RTC date. Wraps month / year on
// boundaries; the displayed view follows so the cell is always
// visible. Used by the Shift+arrow day-navigation path.
void StepSelectionByDays(i32 days)
{
    u32 y;
    u8 m;
    u8 d;
    if (g_state.sel_year == 0)
    {
        duetos::arch::RtcTime rtc{};
        duetos::arch::RtcRead(&rtc);
        y = rtc.year;
        m = rtc.month;
        d = rtc.day;
    }
    else
    {
        y = g_state.sel_year;
        m = static_cast<u8>(g_state.sel_month);
        d = static_cast<u8>(g_state.sel_day);
    }
    // Apply the delta in calendar-correct steps. Forward and
    // backward use the same loop so the wrap rules are shared.
    while (days > 0)
    {
        const u32 m_days = DaysInMonth(y, m);
        if (d < m_days)
        {
            ++d;
        }
        else
        {
            d = 1;
            if (m < 12)
            {
                ++m;
            }
            else
            {
                m = 1;
                if (y < 9999)
                    ++y;
            }
        }
        --days;
    }
    while (days < 0)
    {
        if (d > 1)
        {
            --d;
        }
        else
        {
            if (m > 1)
            {
                --m;
            }
            else
            {
                m = 12;
                if (y > 1)
                    --y;
            }
            d = static_cast<u8>(DaysInMonth(y, m));
        }
        ++days;
    }
    g_state.sel_year = y;
    g_state.sel_month = m;
    g_state.sel_day = d;
    g_state.view_year = y;
    g_state.view_month = m;
    g_state.initialised = true;
}

bool CalendarFeedArrow(u16 keycode, u8 modifiers)
{
    (void)duetos::core::LoginDesktopFollowSession();
    using duetos::drivers::input::kKeyArrowDown;
    using duetos::drivers::input::kKeyArrowLeft;
    using duetos::drivers::input::kKeyArrowRight;
    using duetos::drivers::input::kKeyArrowUp;
    using duetos::drivers::input::kKeyModShift;
    using duetos::drivers::input::kKeyPageDown;
    using duetos::drivers::input::kKeyPageUp;
    const bool shift = (modifiers & kKeyModShift) != 0;
    // Shift+arrows = day-cell navigation (matches macOS
    // Calendar). Plain arrows keep their original month / year
    // step semantics so existing muscle memory is preserved.
    if (shift)
    {
        if (keycode == kKeyArrowLeft)
        {
            StepSelectionByDays(-1);
            return true;
        }
        if (keycode == kKeyArrowRight)
        {
            StepSelectionByDays(+1);
            return true;
        }
        if (keycode == kKeyArrowUp)
        {
            StepSelectionByDays(-7);
            return true;
        }
        if (keycode == kKeyArrowDown)
        {
            StepSelectionByDays(+7);
            return true;
        }
    }
    if (keycode == kKeyArrowLeft)
    {
        Step(g_state.view_year, g_state.view_month, -1);
        g_state.initialised = true;
        return true;
    }
    if (keycode == kKeyArrowRight)
    {
        Step(g_state.view_year, g_state.view_month, +1);
        g_state.initialised = true;
        return true;
    }
    // Up/Down and PageUp/PageDown both step a year. PageUp/Dn
    // matches calendar-app muscle memory; Up/Dn matches v0's
    // existing binding so neither breaks for current users.
    if (keycode == kKeyArrowUp || keycode == kKeyPageUp)
    {
        Step(g_state.view_year, g_state.view_month, -12);
        g_state.initialised = true;
        return true;
    }
    if (keycode == kKeyArrowDown || keycode == kKeyPageDown)
    {
        Step(g_state.view_year, g_state.view_month, +12);
        g_state.initialised = true;
        return true;
    }
    if (keycode == duetos::drivers::input::kKeyDelete)
    {
        const u32 n = CalendarRemoveEventsForSelected();
        if (n > 0)
            duetos::drivers::video::NotifyShow("calendar: event removed");
        return true;
    }
    return false;
}

WindowHandle CalendarWindow()
{
    return g_state.handle;
}

void CalendarSelfTest()
{
    using duetos::arch::SerialWrite;
    bool pass = true;

    // 1) Zeller's congruence reference points.
    // Friday 2026-05-01 — DOW=5.
    if (DayOfWeek(2026, 5, 1) != 5)
        pass = false;
    // Sunday 2000-01-01 — DOW=6 in Zeller (Saturday is 6 in our remap... let's check)
    // 2000-01-01 was a Saturday. In our 0=Sun..6=Sat mapping, Sat == 6.
    if (DayOfWeek(2000, 1, 1) != 6)
        pass = false;
    // 2024-02-29 (leap) was a Thursday — DOW=4.
    if (DayOfWeek(2024, 2, 29) != 4)
        pass = false;

    // 2) DaysInMonth coverage.
    if (DaysInMonth(2026, 1) != 31)
        pass = false;
    if (DaysInMonth(2026, 2) != 28)
        pass = false; // not a leap year
    if (DaysInMonth(2024, 2) != 29)
        pass = false; // leap (div 4, not 100)
    if (DaysInMonth(2000, 2) != 29)
        pass = false; // leap (div 400)
    if (DaysInMonth(1900, 2) != 28)
        pass = false; // not leap (div 100, not 400)
    if (DaysInMonth(2026, 4) != 30)
        pass = false;
    if (DaysInMonth(2026, 13) != 0)
        pass = false; // out of range

    // 3) Step navigation across year boundaries.
    {
        u32 y = 2026, m = 1;
        Step(y, m, -1);
        if (y != 2025 || m != 12)
            pass = false;
    }
    {
        u32 y = 2026, m = 12;
        Step(y, m, +1);
        if (y != 2027 || m != 1)
            pass = false;
    }
    {
        u32 y = 2026, m = 6;
        Step(y, m, +12);
        if (y != 2027 || m != 6)
            pass = false;
    }
    {
        u32 y = 2026, m = 6;
        Step(y, m, -12);
        if (y != 2025 || m != 6)
            pass = false;
    }
    {
        u32 y = 2026, m = 1;
        Step(y, m, -25); // back 25 months
        if (y != 2023 || m != 12)
            pass = false;
    }

    // 4) Step clamps year at 1 / 9999.
    {
        u32 y = 1, m = 1;
        Step(y, m, -1);
        if (y != 1 || m != 1)
            pass = false;
    }
    {
        u32 y = 9999, m = 12;
        Step(y, m, +1);
        if (y != 9999 || m != 12)
            pass = false;
    }

    // Event store round-trip: add 3 events, query, remove,
    // verify the table is back to the pre-test count.
    // Snapshot the whole table: the adds below overwrite slots, so restoring
    // the count alone would corrupt live events.
    StoredEvent saved_events[kMaxEvents];
    for (u32 i = 0; i < kMaxEvents; ++i)
        saved_events[i] = g_events[i];
    const u32 saved_event_count = g_event_count;
    const u32 saved_sel_year = g_state.sel_year;
    const u32 saved_sel_month = g_state.sel_month;
    const u32 saved_sel_day = g_state.sel_day;
    const bool saved_init_pre = g_state.initialised;
    g_event_count = 0;
    if (!CalendarAddEvent(2026, 5, 7, "DENTIST"))
        pass = false;
    if (!CalendarAddEvent(2026, 5, 14, "TAXES"))
        pass = false;
    if (!CalendarAddEvent(2026, 5, 7, "MEETING")) // 2nd event same day
        pass = false;
    if (!CalendarHasEvent(2026, 5, 7) || !CalendarHasEvent(2026, 5, 14))
        pass = false;
    if (CalendarHasEvent(2026, 5, 8))
        pass = false;
    char ebuf[kEventTextCap + 1];
    if (!CalendarFirstEventText(2026, 5, 7, ebuf, sizeof(ebuf)))
        pass = false;
    // First event on 5/7 should be "DENTIST" — order of insertion
    // is preserved by CalendarAddEvent's append-only contract.
    if (ebuf[0] != 'D' || ebuf[1] != 'E' || ebuf[2] != 'N')
        pass = false;
    const u32 removed = CalendarRemoveEvents(2026, 5, 7);
    if (removed != 2 || CalendarHasEvent(2026, 5, 7))
        pass = false;
    CalendarRemoveEvents(2026, 5, 14);
    if (g_event_count != 0)
        pass = false;

    // Removal must not leave the removed text in the vacated slot.
    if (!CalendarAddEvent(2026, 5, 9, "SECRET") || CalendarRemoveEvents(2026, 5, 9) != 1)
        pass = false;
    if (g_events[0].text[0] != '\0')
        pass = false;
    // Logout scrub: plant an event + selection, reset, everything gone.
    if (!CalendarAddEvent(2026, 5, 9, "SECRET"))
        pass = false;
    g_state.sel_year = 2026;
    g_state.sel_month = 5;
    g_state.sel_day = 9;
    CalendarResetForLogout();
    if (g_event_count != 0 || g_state.sel_year != 0 || CalendarHasEvent(2026, 5, 9))
        pass = false;
    for (u32 i = 0; i < kMaxEvents; ++i)
    {
        if (g_events[i].text[0] != '\0')
            pass = false;
    }

    for (u32 i = 0; i < kMaxEvents; ++i)
        g_events[i] = saved_events[i];
    g_event_count = saved_event_count;
    g_state.sel_year = saved_sel_year;
    g_state.sel_month = saved_sel_month;
    g_state.sel_day = saved_sel_day;
    g_state.initialised = saved_init_pre;

    // Pass D: drive a synthetic click on the NEXT toolbar
    // button via the WidgetGroup dispatch chain. ClickNext
    // steps the view forward by one month; the test verifies
    // the dispatch path is wired end-to-end AND that the
    // click mutates the view state. Restore the view + flags
    // so the live desktop is unchanged when the test returns.
    const u32 saved_view_year = g_state.view_year;
    const u32 saved_view_month = g_state.view_month;
    const bool saved_initialised = g_state.initialised;
    BindCalendarOnce();
    // Anchor the toolbar at (0, 22, 360, 258) — same shape
    // boot_bringup.cpp registers the live Calendar window
    // with (360x280 minus 22 px title bar). The panel sits
    // below the toolbar at panel_cy; the title/footer rects
    // don't matter for a NEXT-button click.
    RebindCalendarBounds(0U, 22U, 360U, 258U, 0U, 22U + kCalToolbarH, 360U, 0U,
                         22U + kCalToolbarH + kHeaderH + kWeekdayH + kGridRows * kCellH, 360U);
    g_state.view_year = 2026;
    g_state.view_month = 6;
    g_state.initialised = false;
    constexpr u32 kNextIdx = 2U;
    const u32 nx = kCalToolbarPadX + kNextIdx * (kCalToolbarBtnW + kCalToolbarBtnGap) + kCalToolbarBtnW / 2U;
    const u32 ny = 22U + kCalToolbarPadY + kCalToolbarBtnH / 2U;
    const Event n_move{EventKind::MouseMove, nx, ny, 0U, 0U};
    const Event n_down{EventKind::MouseDown, nx, ny, 0U, 0U};
    const Event n_up{EventKind::MouseUp, nx, ny, 0U, 0U};
    if (g_calendar.DispatchEvent(n_move) != EventResult::Consumed)
        pass = false;
    if (g_calendar.DispatchEvent(n_down) != EventResult::Consumed)
        pass = false;
    if (g_calendar.DispatchEvent(n_up) != EventResult::Consumed)
        pass = false;
    if (g_state.view_year != 2026 || g_state.view_month != 7)
        pass = false;

    // Title + footer composers must produce non-empty text
    // after a refresh.
    RefreshTitleText();
    if (g_title_text[0] == '\0')
        pass = false;
    RefreshFooterText();
    if (g_footer_text[0] == '\0')
        pass = false;

    // Restore pre-test state so the live UI is unchanged when
    // the umbrella selftest returns.
    g_state.view_year = saved_view_year;
    g_state.view_month = saved_view_month;
    g_state.initialised = saved_initialised;

    g_self_test_passed = pass;
    if (pass)
    {
        SerialWrite("[calendar] self-test OK (zeller + days + step + events + widget-click)\n");
        SerialWrite("[calendar-selftest] PASS\n");
    }
    else
    {
        SerialWrite("[calendar] self-test FAILED\n");
        SerialWrite("[calendar-selftest] FAIL\n");
    }
}

bool CalendarSelfTestPassed()
{
    return g_self_test_passed;
}

bool CalendarAddEvent(u32 year, u8 month, u8 day, const char* text)
{
    if (!ValidDate(year, month, day) || text == nullptr || text[0] == '\0')
        return false;
    if (g_event_count >= kMaxEvents)
        return false;
    StoredEvent& e = g_events[g_event_count++];
    e.year = year;
    e.month = month;
    e.day = day;
    u32 i = 0;
    for (; i < kEventTextCap && text[i] != '\0'; ++i)
        e.text[i] = text[i];
    e.text[i] = '\0';
    return true;
}

u32 CalendarRemoveEvents(u32 year, u8 month, u8 day)
{
    if (!ValidDate(year, month, day))
        return 0;
    const u32 old_count = g_event_count;
    u32 removed = 0;
    u32 j = 0;
    for (u32 i = 0; i < old_count; ++i)
    {
        const StoredEvent& e = g_events[i];
        if (e.year == year && e.month == month && e.day == day)
        {
            ++removed;
            continue;
        }
        if (j != i)
            g_events[j] = e;
        ++j;
    }
    // Compaction copies survivors down; scrub the vacated tail so a removed
    // event's text does not stay in RAM (volatile: not a dead store).
    for (u32 k = j; k < old_count; ++k)
        ScrubSlot(g_events[k]);
    g_event_count = j;
    return removed;
}

bool CalendarHasEvent(u32 year, u8 month, u8 day)
{
    if (!ValidDate(year, month, day))
        return false;
    for (u32 i = 0; i < g_event_count; ++i)
    {
        const StoredEvent& e = g_events[i];
        if (e.year == year && e.month == month && e.day == day)
            return true;
    }
    return false;
}

bool CalendarFirstEventText(u32 year, u8 month, u8 day, char* out, u32 cap)
{
    if (out == nullptr || cap == 0 || cap < kEventTextCap + 1)
        return false;
    if (!ValidDate(year, month, day))
        return false;
    for (u32 i = 0; i < g_event_count; ++i)
    {
        const StoredEvent& e = g_events[i];
        if (e.year == year && e.month == month && e.day == day)
        {
            u32 k = 0;
            for (; k < kEventTextCap && e.text[k] != '\0'; ++k)
                out[k] = e.text[k];
            out[k] = '\0';
            return true;
        }
    }
    return false;
}

bool CalendarSelection(u32* year, u8* month, u8* day)
{
    if (year)
        *year = 0;
    if (month)
        *month = 0;
    if (day)
        *day = 0;
    if (g_state.sel_year == 0)
        return false;
    if (year)
        *year = g_state.sel_year;
    if (month)
        *month = static_cast<u8>(g_state.sel_month);
    if (day)
        *day = static_cast<u8>(g_state.sel_day);
    return true;
}

// Helper: derive (year, month, day) for the "active" date —
// either the user's selection, or today's RTC date as a fallback.
void ActiveDate(u32* y, u8* m, u8* d)
{
    if (g_state.sel_year != 0)
    {
        *y = g_state.sel_year;
        *m = static_cast<u8>(g_state.sel_month);
        *d = static_cast<u8>(g_state.sel_day);
        return;
    }
    duetos::arch::RtcTime rtc{};
    duetos::arch::RtcRead(&rtc);
    *y = rtc.year;
    *m = rtc.month;
    *d = rtc.day;
}

bool CalendarAddEventForSelected(const char* text)
{
    u32 y;
    u8 m, d;
    ActiveDate(&y, &m, &d);
    return CalendarAddEvent(y, m, d, text);
}

u32 CalendarRemoveEventsForSelected()
{
    u32 y;
    u8 m, d;
    ActiveDate(&y, &m, &d);
    return CalendarRemoveEvents(y, m, d);
}

u32 CalendarEventCount()
{
    return g_event_count;
}

bool CalendarEventAt(u32 index, u32* year, u8* month, u8* day, char* text_out, u32 text_cap)
{
    if (index >= g_event_count)
        return false;
    const StoredEvent& e = g_events[index];
    if (year)
        *year = e.year;
    if (month)
        *month = e.month;
    if (day)
        *day = e.day;
    if (text_out != nullptr && text_cap > 0)
    {
        u32 i = 0;
        for (; i + 1 < text_cap && i < kEventTextCap && e.text[i] != '\0'; ++i)
            text_out[i] = e.text[i];
        text_out[i] = '\0';
    }
    return true;
}

void CalendarResetForLogout()
{
    // Every slot, not just [0, count): older removals could have left text
    // past the count (CalendarRemoveEvents scrubs now; this stays as a
    // second layer).
    for (u32 i = 0; i < kMaxEvents; ++i)
        ScrubSlot(g_events[i]);
    volatile char* footer = g_footer_text;
    for (u32 k = 0; k < sizeof(g_footer_text); ++k)
        footer[k] = '\0';
    g_event_count = 0;
    g_table_from_file = false;
    g_missing_kept = 0;
    g_state.sel_year = 0;
    g_state.sel_month = 0;
    g_state.sel_day = 0;
    g_state.initialised = false; // resume tracking the live RTC month
}

namespace
{

// Per-user document: CALENDAR/<64 hex>.TXT (apps/user_scope.h). The
// pre-per-user shared CALENDAR.TXT at the root is never read again.
constexpr const char kUserCalendarDir[] = "CALENDAR";
// Boot self-test scratch file: no desktop session exists at boot, and the
// test must never touch a real user's calendar.
constexpr const char kTestFile[] = "CALST.TXT";
constexpr const char kTestTmp[] = "CALST.TMP";
// One-line buffer size: "YYYY-MM-DD\t" + kEventTextCap + "\n" + "\0".
constexpr u32 kLineMax = 4 + 1 + 2 + 1 + 2 + 1 + kEventTextCap + 2;
// Whole-file buffer: kMaxEvents * kLineMax with a small safety pad.
constexpr u32 kFileBufCap = kMaxEvents * (kLineMax + 1) + 16;

void EmitU32(char* out, u32& o, u32 cap, u32 v, u32 width)
{
    char tmp[12];
    u32 n = 0;
    if (v == 0)
        tmp[n++] = '0';
    else
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    while (n < width && n < sizeof(tmp))
        tmp[n++] = '0';
    while (n > 0 && o + 1 < cap)
        out[o++] = tmp[--n];
}

bool ParseU32(const char* s, u32 len, u32& out)
{
    if (len == 0)
        return false;
    u32 v = 0;
    for (u32 i = 0; i < len; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10 + static_cast<u32>(s[i] - '0');
    }
    out = v;
    return true;
}

} // namespace

namespace
{

// Serialise the live table; returns the byte count.
u32 SerialiseEvents(char* buf, u32 cap)
{
    u32 o = 0;
    for (u32 i = 0; i < g_event_count; ++i)
    {
        const StoredEvent& e = g_events[i];
        if (o + kLineMax >= cap)
            break; // hard cap - leave the rest for next save
        EmitU32(buf, o, cap, e.year, 4);
        if (o + 1 < cap)
            buf[o++] = '-';
        EmitU32(buf, o, cap, e.month, 2);
        if (o + 1 < cap)
            buf[o++] = '-';
        EmitU32(buf, o, cap, e.day, 2);
        if (o + 1 < cap)
            buf[o++] = '\t';
        for (u32 k = 0; k < kEventTextCap && e.text[k] != '\0' && o + 1 < cap; ++k)
            buf[o++] = e.text[k];
        if (o + 1 < cap)
            buf[o++] = '\n';
    }
    return o;
}

// `digest` (32 bytes) receives the SHA-256 of what was written; untouched on failure.
bool SaveToPaths(const char* tmp_path, const char* dst_path, u8* digest)
{
    char buf[kFileBufCap];
    const u32 o = SerialiseEvents(buf, sizeof(buf));
    if (!duetos::apps::user_scope::FatWriteAtomic(tmp_path, dst_path, buf, o))
        return false;
    duetos::crypto::Sha256Hash(reinterpret_cast<const u8*>(buf), o, digest);
    return true;
}

// Read `path` into `buf`. False when it is not a regular file or cannot be
// read; `whole` is false when the file does not fit `cap`.
bool ReadDocument(const char* path, char* buf, u32 cap, u32& len, bool& whole)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[calendar] load: no FAT32 volume mounted\n");
        return false;
    }
    fat::DirEntry e;
    if (!fat::Fat32LookupPath(v, path, &e))
    {
        SerialWrite("[calendar] load: file not found\n");
        return false;
    }
    if (e.attributes & 0x10)
        return false;
    whole = e.size_bytes <= cap;
    const u32 want = whole ? e.size_bytes : cap;
    const i64 n = fat::Fat32ReadFile(v, &e, buf, want);
    if (n != static_cast<i64>(want))
    {
        SerialWrite("[calendar] load: read failed\n");
        return false;
    }
    len = want;
    return true;
}

// Walk the "YYYY-MM-DD\tTEXT" lines of a document; with `apply`, add each
// event to the table. False when the table cannot hold everything in it.
bool ParseDocument(const char* buf, u32 n, bool apply)
{
    bool whole = true;
    u32 events = 0;
    u32 i = 0;
    while (i < n)
    {
        // Find end-of-line.
        u32 lend = i;
        while (lend < n && buf[lend] != '\n')
            ++lend;
        u32 yy = 0, mm = 0, dd = 0;
        if (lend - i >= 11 && buf[i + 4] == '-' && buf[i + 7] == '-' && buf[i + 10] == '\t' &&
            ParseU32(buf + i, 4, yy) && ParseU32(buf + i + 5, 2, mm) && ParseU32(buf + i + 8, 2, dd) &&
            ValidDate(yy, static_cast<u8>(mm), static_cast<u8>(dd)))
        {
            char text[kEventTextCap + 1];
            u32 t = 0;
            u32 src = i + 11;
            while (src < lend && t < kEventTextCap && buf[src] != '\0')
                text[t++] = buf[src++];
            text[t] = '\0';
            ++events;
            if (src != lend || t == 0 || events > kMaxEvents)
                whole = false;
            if (apply)
                CalendarAddEvent(yy, static_cast<u8>(mm), static_cast<u8>(dd), text);
        }
        else if (lend != i)
        {
            whole = false;
        }
        // Advance past the newline (or end-of-buffer).
        i = (lend < n) ? lend + 1 : lend;
    }
    return whole;
}

// `digest` (32 bytes) receives the SHA-256 of what was read; untouched on failure.
bool LoadFromPath(const char* path, u8* digest)
{
    char buf[kFileBufCap];
    u32 n = 0;
    bool whole = false;
    if (!ReadDocument(path, buf, sizeof(buf), n, whole))
        return false;
    g_event_count = 0;
    (void)ParseDocument(buf, n, true);
    duetos::crypto::Sha256Hash(reinterpret_cast<const u8*>(buf), n, digest);
    duetos::arch::SerialWrite("[calendar] load: events applied\n");
    return true;
}

// Write "<stem>.BD<digit>" for `path` ("<stem>.ext") into `out`.
bool KeptAsideName(const char* path, char digit, char* out, u32 cap)
{
    u32 len = 0;
    while (path[len] != '\0' && len + 1 < cap)
    {
        out[len] = path[len];
        ++len;
    }
    out[len] = '\0';
    if (len < 4)
        return false;
    out[len - 3] = 'B';
    out[len - 2] = 'D';
    out[len - 1] = digit;
    return true;
}

// Rename `path` to the first free ".BD0".."BD9" sibling. Never replaces a
// file; false when the rename fails or all ten are taken.
bool SetAside(const char* path)
{
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    char aside[duetos::apps::user_scope::kUserScopePathCap];
    if (v == nullptr)
        return false;
    u32 taken = 0;
    for (char digit = '0'; digit <= '9'; ++digit)
    {
        if (!KeptAsideName(path, digit, aside, sizeof(aside)))
            return false;
        fat::DirEntry e;
        if (fat::Fat32LookupPath(v, aside, &e))
        {
            ++taken;
            continue;
        }
        if (!fat::Fat32RenameAtPath(v, path, aside))
            break;
        duetos::arch::SerialWrite("[calendar] save: earlier file kept aside at ");
        duetos::arch::SerialWrite(aside);
        duetos::arch::SerialWrite("\n");
        g_kept_aside = digit;
        return true;
    }
    g_aside_full = taken == 10;
    duetos::arch::SerialWrite("[calendar] save: cannot set the earlier file aside; save refused\n");
    return false;
}

// Make `dst` safe to replace: a file the table was not read whole from, or one
// changed since, is moved to a sibling name first. False means do not save.
bool PrepareSave(const char* dst, const char* tmp)
{
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return false;
    // A failed restore would leave the only copy in .BAK, which a later save deletes.
    if (!duetos::apps::user_scope::RecoverFatBackup(dst))
        return false;
    fat::DirEntry e;
    if (!fat::Fat32LookupPath(v, dst, &e))
    {
        // A temp with no document or backup is an interrupted first save;
        // FatWriteAtomic refuses to write while it is there.
        return !fat::Fat32LookupPath(v, tmp, &e) || SetAside(tmp);
    }
    if (g_table_from_file)
    {
        char buf[kFileBufCap];
        u32 n = 0;
        bool whole = false;
        if (ReadDocument(dst, buf, sizeof(buf), n, whole) && whole && ParseDocument(buf, n, false))
        {
            u8 digest[duetos::crypto::kSha256DigestBytes];
            duetos::crypto::Sha256Hash(reinterpret_cast<const u8*>(buf), n, digest);
            u32 same = 0;
            while (same < sizeof(digest) && digest[same] == g_document_digest[same])
                ++same;
            if (same == sizeof(digest))
                return true;
        }
    }
    return SetAside(dst);
}

} // namespace

bool CalendarSave()
{
    using duetos::arch::SerialWrite;
    namespace us = duetos::apps::user_scope;
    g_kept_aside = 0;
    g_aside_full = false;
    // GAP: per-user files are separate, not private - FAT32 has no per-file
    // owner, so any desktop user can open another user's CALENDAR/<64 hex>.TXT
    // from Files. The pre-per-user root CALENDAR.TXT stays on disk, unowned
    // and never loaded - revisit with a native FS that carries owners.
    // Same rule as NotesSave (E-S7/E-S8): a su / login since the table was
    // bound means it is the previous session's, so it is dropped, not saved.
    if (duetos::core::LoginDesktopFollowSession())
    {
        SerialWrite("[calendar] save: session changed; previous events dropped\n");
        return false;
    }
    char user[duetos::core::kAuthNameMax];
    char dst[us::kUserScopePathCap];
    char tmp[us::kUserScopePathCap];
    if (!us::DesktopSessionUserBound(user, sizeof(user)) ||
        !us::UserScopedPath(kUserCalendarDir, user, false, dst, sizeof(dst)) ||
        !us::UserScopedPath(kUserCalendarDir, user, true, tmp, sizeof(tmp)))
    {
        SerialWrite("[calendar] save: no desktop session\n");
        return false;
    }
    if (!us::EnsureFatDir(kUserCalendarDir))
    {
        SerialWrite("[calendar] save: cannot create CALENDAR directory\n");
        return false;
    }
    if (!PrepareSave(dst, tmp) || !SaveToPaths(tmp, dst, g_document_digest))
        return false;
    g_table_from_file = true;
    g_missing_kept = 0;
    SerialWrite("[calendar] save: user calendar written (atomic via temp)\n");
    return true;
}

void CalendarAnnounceSave(bool ok)
{
    using duetos::drivers::video::NotifyKind;
    using duetos::drivers::video::NotifyShowKind;
    // Toasts do not stack, so the result and the set-aside name share one.
    if (g_kept_aside == 0)
    {
        const char* failure = g_aside_full ? "calendar save failed; too many kept .BD files" : "calendar save failed";
        NotifyShowKind(ok ? "calendar saved" : failure, ok ? NotifyKind::Success : NotifyKind::Error);
        return;
    }
    char saved[] = "calendar saved; earlier file kept as .BD0";
    char failed[] = "calendar save failed; earlier file kept as .BD0";
    saved[sizeof(saved) - 2] = g_kept_aside;
    failed[sizeof(failed) - 2] = g_kept_aside;
    NotifyShowKind(ok ? saved : failed, ok ? NotifyKind::Warning : NotifyKind::Error);
}

bool CalendarLoad()
{
    namespace us = duetos::apps::user_scope;
    (void)duetos::core::LoginDesktopFollowSession();
    char user[duetos::core::kAuthNameMax];
    char path[us::kUserScopePathCap];
    if (!us::DesktopSessionUser(user, sizeof(user)) ||
        !us::UserScopedPath(kUserCalendarDir, user, false, path, sizeof(path)))
    {
        duetos::arch::SerialWrite("[calendar] load: no desktop session\n");
        return false;
    }
    // A save interrupted between its two renames leaves only the .BAK.
    (void)us::RecoverFatBackup(path);
    g_table_from_file = LoadFromPath(path, g_document_digest);
    // Cut off after a set-aside, neither the document nor the .BAK exists.
    g_missing_kept = 0;
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    fat::DirEntry e;
    if (!g_table_from_file && v != nullptr && !fat::Fat32LookupPath(v, path, &e))
    {
        char aside[us::kUserScopePathCap];
        for (char digit = '0'; digit <= '9'; ++digit)
        {
            if (KeptAsideName(path, digit, aside, sizeof(aside)) && fat::Fat32LookupPath(v, aside, &e))
            {
                g_missing_kept = static_cast<u16>(g_missing_kept | (1U << (digit - '0')));
                duetos::arch::SerialWrite("[calendar] load: no document; an earlier file is kept at ");
                duetos::arch::SerialWrite(aside);
                duetos::arch::SerialWrite("\n");
            }
        }
    }
    return g_table_from_file;
}

void CalendarPersistSelfTest()
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[calendar] persist self-test SKIP (no FAT32)\n");
        return;
    }
    fat::DirEntry existing;
    if (fat::Fat32LookupPath(v, kTestFile, &existing))
    {
        SerialWrite("[calendar] persist self-test SKIP (CALST.TXT exists)\n");
        return;
    }
    // Snapshot live state so the test never destroys it.
    StoredEvent saved[kMaxEvents];
    const u32 saved_count = g_event_count;
    for (u32 i = 0; i < saved_count; ++i)
        saved[i] = g_events[i];

    g_event_count = 0;
    bool pass = true;
    if (!CalendarAddEvent(2026, 5, 7, "PERSIST_TEST"))
        pass = false;
    u8 digest[duetos::crypto::kSha256DigestBytes]; // not the user's document
    if (!SaveToPaths(kTestTmp, kTestFile, digest))
        pass = false;
    g_event_count = 0;
    if (pass && !LoadFromPath(kTestFile, digest))
        pass = false;
    if (pass && (g_event_count != 1 || !CalendarHasEvent(2026, 5, 7)))
        pass = false;
    char tbuf[kEventTextCap + 1] = {};
    if (pass && !CalendarFirstEventText(2026, 5, 7, tbuf, sizeof(tbuf)))
        pass = false;
    if (pass && (tbuf[0] != 'P' || tbuf[1] != 'E' || tbuf[2] != 'R'))
        pass = false;

    // Two synthetic users' paths: one user's calendar is not another's.
    char alice[duetos::apps::user_scope::kUserScopePathCap];
    char bob[duetos::apps::user_scope::kUserScopePathCap];
    if (!duetos::apps::user_scope::UserScopedPath(kUserCalendarDir, "alice", false, alice, sizeof(alice)) ||
        !duetos::apps::user_scope::UserScopedPath(kUserCalendarDir, "bob", false, bob, sizeof(bob)))
        pass = false;
    bool same = true;
    for (u32 i = 0; alice[i] != '\0' || bob[i] != '\0'; ++i)
    {
        if (alice[i] != bob[i])
        {
            same = false;
            break;
        }
    }
    if (same)
        pass = false;

    // Cleanup: drop the test file + restore the live table.
    fat::Fat32DeleteAtPath(v, kTestFile);
    g_event_count = saved_count;
    for (u32 i = 0; i < saved_count; ++i)
        g_events[i] = saved[i];

    SerialWrite(pass ? "[calendar] persist self-test OK (round-trip)\n" : "[calendar] persist self-test FAILED\n");
}

} // namespace duetos::apps::calendar
