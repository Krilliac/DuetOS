#include "drivers/video/quick_launcher.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/duet_start_menu_core.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/quick_launcher_ink.h"
#include "drivers/video/shadow.h"
#include "drivers/video/shell_icons.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

namespace duetos::drivers::video
{

static_assert(input::kKeyEsc == kQuickKeyEsc);
static_assert(input::kKeyBackspace == kQuickKeyBackspace);
static_assert(input::kKeyTab == kQuickKeyTab);
static_assert(input::kKeyEnter == kQuickKeyEnter);
static_assert(input::kKeyArrowUp == kQuickKeyArrowUp);
static_assert(input::kKeyArrowDown == kQuickKeyArrowDown);
static_assert(input::kKeyHome == kQuickKeyHome);
static_assert(input::kKeyEnd == kQuickKeyEnd);
static_assert(input::kKeyPageUp == kQuickKeyPageUp);
static_assert(input::kKeyPageDown == kQuickKeyPageDown);
static_assert(input::kKeyDelete == kQuickKeyDelete);
static_assert(input::kKeyModShift == kQuickModShift);

namespace
{

constinit QuickLauncherCoreState g_launcher{};
constinit u8 g_launcher_open_atomic = 0u;
// Lines that opened or fed the launcher since it last opened (input_source.h).
// Compositor-lock state, like g_launcher.
constinit input::OverlayLineTaint g_launcher_line{};

void SyncLauncherOpenAtomic()
{
    __atomic_store_n(&g_launcher_open_atomic, g_launcher.IsOpen() ? 1u : 0u, __ATOMIC_RELEASE);
}

void FormatUint(char* dst, u32 cap, u32 v)
{
    if (cap == 0)
    {
        return;
    }
    char tmp[16];
    u32 n = 0;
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
    u32 out = 0;
    while (n > 0 && out + 1U < cap)
    {
        dst[out++] = tmp[--n];
    }
    dst[out] = '\0';
}

void AppendStr(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0 || src == nullptr)
    {
        return;
    }
    u32 pos = 0;
    while (pos < cap && dst[pos] != '\0')
    {
        ++pos;
    }
    for (u32 i = 0; src[i] != '\0' && pos + 1U < cap; ++i)
    {
        dst[pos++] = src[i];
    }
    if (pos < cap)
    {
        dst[pos] = '\0';
    }
}

void FillPanelShape(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 solid_rgb, bool aurora, u8 glass_alpha)
{
    if (aurora)
    {
        const u32 argb = (static_cast<u32>(glass_alpha) << 24) | (solid_rgb & 0x00FFFFFFU);
        FramebufferBlendRoundRect(x, y, w, h, radius, argb);
    }
    else if (radius > 0)
    {
        FramebufferFillRoundRect(x, y, w, h, radius, solid_rgb);
    }
    else
    {
        FramebufferFillRect(x, y, w, h, solid_rgb);
    }
}

void DrawPanelOutline(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 border_rgb)
{
    if (radius > 0)
    {
        FramebufferDrawRoundRect(x, y, w, h, radius, border_rgb);
    }
    else
    {
        FramebufferDrawRect(x, y, w, h, border_rgb, 1U);
    }
}

// What Enter does to the selected row, for the footer. The verb follows the
// kind of result: an app or a path opens, a window is switched to, an action
// or a shell command runs, a calculation is copied.
const char* EnterHintFor(QuickLaunchKind kind)
{
    switch (kind)
    {
    case QuickLaunchKind::Window:
        return "Enter to switch";
    case QuickLaunchKind::Action:
    case QuickLaunchKind::ShellCmd:
        return "Enter to run";
    case QuickLaunchKind::MathResult:
        return "Enter to copy";
    case QuickLaunchKind::None:
    case QuickLaunchKind::App:
    case QuickLaunchKind::Path:
        break;
    }
    return "Enter to open";
}

} // namespace

void QuickLauncherOpen()
{
    g_launcher_line.Open(input::CurrentDesktopInputSource());
    g_launcher.ResetCatalog();

    // Index currently live windows so users can jump straight to open
    // or minimized windows (including ring-3 user windows). A kernel app
    // window that is hidden because nobody opened it is not a minimized
    // window (QuickLaunchListsWindow); the app list already has the app.
    const u32 win_count = WindowRegistryCount();
    const WindowHandle active = WindowActive();
    for (u32 h = 0; h < win_count; ++h)
    {
        if (!WindowIsAlive(h))
        {
            continue;
        }
        const char* title = WindowTitle(h);
        const u32 pub = WindowPublicHandle(h);
        const bool vis = WindowIsVisible(h);
        if (title == nullptr || title[0] == '\0' || pub == 0 ||
            !QuickLaunchListsWindow(vis, AltTabHudIsMinimized(pub), WindowOwnerPid(h) != 0,
                                    WindowHiddenByShowDesktop(h)))
        {
            continue;
        }
        g_launcher.AddWindowEntry(title, pub, vis, vis && (h == active));
    }

    // Include discovered /APPS user manifest shortcuts.
    MenuItem user_shortcuts[kStartMenuAppsMax] = {};
    u32 shortcut_count = 0;
    StartMenuAppsAppendTo(user_shortcuts, &shortcut_count, kStartMenuAppsMax);
    for (u32 i = 0; i < shortcut_count; ++i)
    {
        if (user_shortcuts[i].label != nullptr && user_shortcuts[i].action_id != 0)
        {
            g_launcher.AddUserShortcut(user_shortcuts[i].label, user_shortcuts[i].action_id);
        }
    }

    g_launcher.AddCommandPaletteExtras();

    // Folders and files of the main drive, last so a full catalog drops a
    // path and never a command. The table is the UI ticker's last walk
    // (drive_index.cpp); the volume is not read under the compositor lock.
    const DriveIndex& drive = DriveIndexPublished();
    for (u32 i = 0; i < drive.count; ++i)
    {
        (void)g_launcher.AddDrivePath(drive.entries[i].path, drive.entries[i].is_dir);
    }

    g_launcher.FinalizeOpen();
    SyncLauncherOpenAtomic();
}

void QuickLauncherOpenPalette(const char* initial_query)
{
    QuickLauncherOpen();
    if (initial_query != nullptr && initial_query[0] != '\0')
    {
        g_launcher.SetQuery(initial_query);
    }
}

void QuickLauncherClose()
{
    const bool was_open = g_launcher.IsOpen();
    g_launcher.Close(true);
    SyncLauncherOpenAtomic();
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

void QuickLauncherResetForLogout()
{
    const bool was_open = g_launcher.IsOpen();
    g_launcher.ResetForLogout();
    g_launcher_line = {};
    SyncLauncherOpenAtomic();
    if (was_open)
    {
        FramebufferDropSnapshot();
    }
}

bool QuickLauncherIsOpen()
{
    return __atomic_load_n(&g_launcher_open_atomic, __ATOMIC_ACQUIRE) != 0u;
}

const char* QuickLauncherQuery()
{
    return g_launcher.Query();
}

bool QuickLauncherFeedKey(u16 key_code, u8 modifiers)
{
    g_launcher_line.Feed(input::CurrentDesktopInputSource());
    const bool was_open = g_launcher.IsOpen();
    const bool handled = g_launcher.FeedKey(key_code, modifiers);
    SyncLauncherOpenAtomic();
    if (was_open && !g_launcher.IsOpen())
    {
        FramebufferDropSnapshot();
    }
    return handled;
}

bool QuickLauncherFeedChar(char c)
{
    g_launcher_line.Feed(input::CurrentDesktopInputSource());
    const bool was_open = g_launcher.IsOpen();
    const bool handled = g_launcher.FeedChar(c);
    SyncLauncherOpenAtomic();
    if (was_open && !g_launcher.IsOpen())
    {
        FramebufferDropSnapshot();
    }
    return handled;
}

bool QuickLauncherFeedMouse(u32 x, u32 y, bool press_edge)
{
    if (!g_launcher.IsOpen() || !FramebufferAvailable())
    {
        return false;
    }
    const FramebufferInfo fb = FramebufferGet();
    const bool aero = IsDuetAeroTheme(ThemeCurrentId());
    const bool was_open = g_launcher.IsOpen();
    g_launcher_line.Feed(input::CurrentDesktopInputSource());
    const bool consumed = g_launcher.FeedMouse(x, y, press_edge, fb.width, fb.height, aero);
    SyncLauncherOpenAtomic();
    if (was_open && !g_launcher.IsOpen())
    {
        FramebufferDropSnapshot();
    }
    return consumed;
}

QuickLaunchAction QuickLauncherTakePendingAction()
{
    return g_launcher.TakePendingAction();
}

bool QuickLauncherNeedsRemoteLine()
{
    return g_launcher_line.NeedsRemoteLine();
}

void QuickLauncherRender()
{
    if (!g_launcher.IsOpen() || !FramebufferAvailable())
    {
        return;
    }
    const FramebufferInfo fb = FramebufferGet();
    const ThemeId tid = ThemeCurrentId();
    const bool aero = IsDuetAeroTheme(tid);
    const u32 vis_rows = g_launcher.VisibleRowCount();
    const QuickLauncherLayout layout = ComputeCommandPaletteLayout(fb.width, fb.height, vis_rows, aero);
    if (layout.panel_w == 0 || layout.panel_h == 0)
    {
        return;
    }

    const Theme& t = ThemeCurrent();
    const bool aurora = (t.surface_radius > 0U) && ThemeTactilityEffective();
    const u32 panel_radius = aero ? 10U : t.surface_radius;
    const u32 accent = t.taskbar_accent & 0x00FFFFFFU;
    // Every colour below is resolved against the fill it lands on (quick_launcher_ink.h).
    const QuickLauncherInk c = QuickLauncherInkResolve({.desktop_bg = t.desktop_bg,
                                                        .taskbar_bg = t.taskbar_bg,
                                                        .taskbar_fg = t.taskbar_fg,
                                                        .taskbar_accent = t.taskbar_accent,
                                                        .taskbar_border = t.taskbar_border,
                                                        .glass = aurora,
                                                        .aero = aero});

    // Elevation: a popup's soft shadow (blur 16, 4 px down), cast by the
    // panel's own rect and radius so no square corner shows behind the
    // rounded glass. Bitmap themes have no shadow at all.
    if (aurora && t.font_kind == Theme::FontKind::Ttf)
    {
        const ShadowProfile popup_shadow = {
            .radius = 16U,
            .offset_y = 4,
            .opacity = c.light ? static_cast<u8>(44U) : static_cast<u8>(112U),
            .colour = 0x00000000U,
            .corner_radius = panel_radius,
        };
        RenderShadowProfile(static_cast<i32>(layout.panel_x), static_cast<i32>(layout.panel_y), layout.panel_w,
                            layout.panel_h, popup_shadow);
    }

    // Backdrop + panel outline + top specular hairline on glass themes.
    // On Aurora / Aero glass themes use the bounded frosted-glass backdrop blur so
    // windows/wallpaper behind the palette blur cleanly inside the compose shadow;
    // falls back to FramebufferBlendRoundRect when compose shadow is inactive.
    if (aurora)
    {
        const u32 glass_argb = (static_cast<u32>(c.panel_alpha) << 24) | c.panel_tint;
        FramebufferApplyBackdropBlur(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, 5U, 2U, glass_argb,
                                     panel_radius);
    }
    else
    {
        FillPanelShape(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, panel_radius, c.panel_tint,
                       false, 255U);
    }
    if (aurora && (t.sheen_alpha > 0U || aero) && layout.panel_w > panel_radius * 2U + 4U)
    {
        const u32 sheen_x = layout.panel_x + panel_radius;
        const u32 sheen_w = layout.panel_w - panel_radius * 2U;
        const u8 sheen_a = aero ? (c.light ? 0xF2U : 0x47U) : t.sheen_alpha;
        const u32 sheen_argb = (static_cast<u32>(sheen_a) << 24) | 0x00FFFFFFU;
        FramebufferBlendRoundRect(sheen_x, layout.panel_y + 1U, sheen_w, 1U, 0U, sheen_argb);
    }
    DrawPanelOutline(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, panel_radius, c.border);

    // Search field: magnifier, then the query with its caret or the hint.
    const u32 well_radius = (panel_radius > 4U) ? 8U : 0U;
    FillPanelShape(layout.input_x, layout.input_y, layout.input_w, layout.input_h, well_radius, c.field_fill, aurora,
                   c.field_alpha);
    DrawPanelOutline(layout.input_x, layout.input_y, layout.input_w, layout.input_h, well_radius, c.field_line);

    const i32 mag_cx = static_cast<i32>(layout.input_x + 15U);
    const i32 mag_cy = static_cast<i32>(layout.input_y + layout.input_h / 2U);
    FramebufferDrawCircle(mag_cx, mag_cy, 5U, c.field_line);
    FramebufferDrawLine(mag_cx + 3, mag_cy + 3, mag_cx + 7, mag_cy + 7, c.field_line);

    const u32 text_x = layout.input_x + 30U;
    const u32 text_y = ChromeTextCenterY(ChromeTextRole::Body, layout.input_y, layout.input_h);
    const u32 query_right = layout.input_x + layout.input_w - 8U;
    const u32 avail_query_w = (query_right > text_x + 4U) ? (query_right - text_x - 4U) : 8U;

    const char* query = g_launcher.Query();
    u32 caret_x = text_x;
    if (query[0] == '\0')
    {
        // The hint starts 5 px right of the caret instead of under it, and
        // is the longest wording that fits: the 8x8 font of the bitmap
        // themes is far wider than the TTF face. Same strings as the Duet
        // start menu's search field.
        static constexpr const char* kHints[] = {"Search apps, windows, files and settings", "Search apps and files",
                                                 "Search"};
        const u32 room = (avail_query_w > 5U) ? (avail_query_w - 5U) : 0U;
        const char* hint = kHints[2];
        for (const char* candidate : kHints)
        {
            if (ChromeTextMeasure(ChromeTextRole::Body, candidate) <= room)
            {
                hint = candidate;
                break;
            }
        }
        ChromeTextDrawClipped(ChromeTextRole::Body, text_x + 5U, text_y, room, hint, c.muted, c.field);
    }
    else
    {
        ChromeTextDrawClipped(ChromeTextRole::Body, text_x, text_y, avail_query_w, query, c.ink, c.field,
                              ChromeTextWeight::Bold);
        const u32 qw = ChromeTextMeasure(ChromeTextRole::Body, query, ChromeTextWeight::Bold);
        caret_x = text_x + ((qw < avail_query_w) ? qw : avail_query_w) + 2U;
    }
    if (caret_x + 2U <= query_right)
    {
        FramebufferFillRect(caret_x, layout.input_y + 7U, 2U, layout.input_h - 14U, c.field_line);
    }

    // Hairline separator above results.
    FramebufferFillRect(layout.list_x, layout.input_y + layout.input_h + 4U, layout.list_w, 1U, c.divider);

    // Results list or empty message (bounded to layout.visible_count on short viewports).
    const u32 scroll = g_launcher.ScrollOffset();
    const u32 draw_rows = layout.visible_count;
    if (g_launcher.MatchCount() == 0U || draw_rows == 0U)
    {
        const u32 below_field = layout.panel_y + layout.panel_h - layout.list_y;
        ChromeTextDrawClipped(ChromeTextRole::Body, layout.list_x + 12U,
                              ChromeTextCenterY(ChromeTextRole::Body, layout.list_y, below_field),
                              (layout.list_w > 24U) ? (layout.list_w - 24U) : layout.list_w,
                              "No matching apps, windows, files or settings", c.muted, c.panel);
    }
    else
    {
        const u32 row_radius = (panel_radius > 4U) ? 7U : 0U;

        for (u32 r = 0; r < draw_rows; ++r)
        {
            const u32 match_idx = scroll + r;
            const QuickLaunchItem* it = g_launcher.MatchedItem(match_idx);
            if (it == nullptr)
            {
                continue;
            }
            const u32 ry = layout.list_y + r * layout.row_h;
            const bool selected = (match_idx == g_launcher.SelectedIndex());
            const bool hovered = (g_launcher.HoverVisibleRow() == static_cast<i32>(r));

            u32 row_bg = c.panel;
            u32 row_ink = c.ink;
            u32 row_sub_ink = c.muted;
            if (selected)
            {
                if (aurora)
                {
                    const u32 wash = (static_cast<u32>(c.sel_alpha) << 24) | accent;
                    FramebufferBlendRoundRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, row_radius,
                                              wash);
                    FramebufferDrawRoundRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, row_radius,
                                             BlendOver(c.panel, accent, 140U));
                }
                else
                {
                    FramebufferFillRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, c.sel_fill);
                }
                // One ink for the whole selected row: muted text on a
                // tinted row is the hardest line to read on the screen.
                row_bg = c.sel_fill;
                row_ink = c.sel_ink;
                row_sub_ink = c.sel_ink;
                // Left focus bar.
                FramebufferFillRect(layout.list_x + 2U, ry + 6U, 3U, layout.row_h - 12U, c.sel_marker);
            }
            else if (hovered && aurora)
            {
                const u32 hover_wash = (static_cast<u32>(c.hover_alpha) << 24) | c.ink;
                FramebufferBlendRoundRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, row_radius,
                                          hover_wash);
                row_bg = c.hover_fill;
                row_sub_ink = c.hover_muted;
            }

            // What kind of result this is: the shell's 16 px icon in the
            // row's ink, as in the Duet start menu. Never a text tag.
            constexpr u32 kIcon = 16U;
            ShellIconDraw(DuetStartIconFor(*it), layout.list_x + 10U, ry + (layout.row_h - kIcon) / 2U, kIcon, row_ink);

            // Subtitle right-aligned cleanly.
            const u32 sub_w = ChromeTextMeasure(ChromeTextRole::Caption, it->subtitle);
            const u32 right_pad = 10U;
            const u32 title_x = layout.list_x + 38U;
            const u32 title_y = ChromeTextCenterY(ChromeTextRole::Body, ry, layout.row_h);
            const u32 sub_y = ChromeTextCenterY(ChromeTextRole::Caption, ry, layout.row_h);

            u32 title_max_w = (layout.list_x + layout.list_w > title_x + right_pad)
                                  ? (layout.list_x + layout.list_w - title_x - right_pad)
                                  : 40U;
            if (sub_w > 0U && sub_w + 24U < title_max_w)
            {
                const u32 sub_x = layout.list_x + layout.list_w - right_pad - sub_w;
                ChromeTextDraw(ChromeTextRole::Caption, sub_x, sub_y, it->subtitle, row_sub_ink, row_bg);
                title_max_w = (sub_x > title_x + 12U) ? (sub_x - title_x - 12U) : 24U;
            }

            ChromeTextDrawClipped(ChromeTextRole::Body, title_x, title_y, title_max_w, it->title, row_ink, row_bg,
                                  selected ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
        }
    }

    // Footer: what Enter does to the selected row on the left, the scroll
    // window on the right. The count is said once, here, and only when the
    // list overflows. With no row Enter does nothing, so there is no footer.
    if (layout.footer_h == 0U)
    {
        return;
    }
    FramebufferFillRect(layout.list_x, layout.footer_y - 3U, layout.list_w, 1U, c.divider);
    const u32 foot_text_y = ChromeTextCenterY(ChromeTextRole::Caption, layout.footer_y, layout.footer_h);

    u32 hint_max_w = layout.list_w;
    if (g_launcher.MatchCount() > draw_rows && draw_rows > 0U)
    {
        char range_buf[32] = {};
        FormatUint(range_buf, sizeof(range_buf), scroll + 1U);
        AppendStr(range_buf, sizeof(range_buf), "-");
        char end_buf[16] = {};
        FormatUint(end_buf, sizeof(end_buf), scroll + draw_rows);
        AppendStr(range_buf, sizeof(range_buf), end_buf);
        AppendStr(range_buf, sizeof(range_buf), " of ");
        char tot_buf[16] = {};
        FormatUint(tot_buf, sizeof(tot_buf), g_launcher.MatchCount());
        AppendStr(range_buf, sizeof(range_buf), tot_buf);

        const u32 rw = ChromeTextMeasure(ChromeTextRole::Caption, range_buf);
        if (layout.list_w > rw + 16U)
        {
            const u32 rx = layout.list_x + layout.list_w - rw - 4U;
            ChromeTextDraw(ChromeTextRole::Caption, rx, foot_text_y, range_buf, c.muted, c.panel);
            hint_max_w = (rx > layout.list_x + 12U) ? (rx - layout.list_x - 12U) : 24U;
        }
    }
    const QuickLaunchItem* enter_item =
        (g_launcher.MatchCount() > 0U && draw_rows > 0U) ? g_launcher.MatchedItem(g_launcher.SelectedIndex()) : nullptr;
    if (enter_item != nullptr)
    {
        ChromeTextDrawClipped(ChromeTextRole::Caption, layout.list_x + 4U, foot_text_y, hint_max_w,
                              EnterHintFor(enter_item->kind), c.muted, c.panel);
    }
}

} // namespace duetos::drivers::video
