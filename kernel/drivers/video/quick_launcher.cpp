#include "drivers/video/quick_launcher.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/shadow.h"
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

bool IsLightRgb(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFU;
    const u32 g = (rgb >> 8) & 0xFFU;
    const u32 b = rgb & 0xFFU;
    return (r * 3U + g * 6U + b) / 10U >= 140U;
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

void DrawClippedText(ChromeTextRole role, u32 x, u32 y, u32 max_w, const char* text, u32 fg, u32 bg,
                     ChromeTextWeight weight = ChromeTextWeight::Regular)
{
    if (text == nullptr || text[0] == '\0' || max_w < 8U)
    {
        return;
    }
    if (ChromeTextMeasure(role, text, weight) <= max_w)
    {
        ChromeTextDraw(role, x, y, text, fg, bg, weight);
        return;
    }
    char buf[kQuickLauncherTitleCap + 4] = {};
    u32 len = detail::StrLen(text);
    if (len >= kQuickLauncherTitleCap)
    {
        len = kQuickLauncherTitleCap - 1U;
    }
    for (u32 i = 0; i < len; ++i)
    {
        buf[i] = text[i];
    }
    while (len > 1U)
    {
        buf[len - 1U] = '.';
        buf[len] = '.';
        buf[len + 1U] = '\0';
        if (ChromeTextMeasure(role, buf, weight) <= max_w)
        {
            ChromeTextDraw(role, x, y, buf, fg, bg, weight);
            return;
        }
        --len;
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

const char* KindTagLabel(QuickLaunchKind kind)
{
    switch (kind)
    {
    case QuickLaunchKind::Window:
        return "WIN";
    case QuickLaunchKind::App:
        return "APP";
    case QuickLaunchKind::Action:
        return "CMD";
    case QuickLaunchKind::Path:
        return "PATH";
    case QuickLaunchKind::ShellCmd:
        return "CMD";
    case QuickLaunchKind::MathResult:
        return "CALC";
    default:
        return "---";
    }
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
            !QuickLaunchListsWindow(vis, AltTabHudIsMinimized(pub), WindowOwnerPid(h) != 0))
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
    const bool light_mode = IsLightRgb(t.taskbar_bg);
    const u32 panel_radius = aero ? 10U : ((t.surface_radius > 0U) ? t.surface_radius : 0U);
    const u32 accent = t.taskbar_accent;
    const u32 peer = (t.accent_peer != 0U) ? t.accent_peer : 0x00FFC046U;

    // Resolve frosted Aero Studio / Aurora glass surface vs classic crisp opaque panel.
    const u32 glass_tint = aero ? (light_mode ? 0x00DCEAF8U : 0x000F1624U)
                                : (aurora ? (light_mode ? 0x00EEF3F9U : 0x00131922U) : (t.taskbar_bg & 0x00FFFFFFU));
    const u8 glass_a = aero ? (light_mode ? 228U : 236U) : 234U;
    const u32 resolved_bg = aurora ? BlendOver(t.desktop_bg, glass_tint, 232U) : glass_tint;
    const u32 ink = aurora ? (light_mode ? 0x00111A24U : 0x00EEF3F9U) : (t.taskbar_fg & 0x00FFFFFFU);
    const u32 muted_ink = aurora ? (light_mode ? 0x00526071U : 0x0093A1B3U) : BlendOver(resolved_bg, ink, 160U);
    const u32 border = aero ? (light_mode ? 0x00FFFFFFU : BlendOver(resolved_bg, accent, 118U))
                            : (aurora ? BlendOver(resolved_bg, accent, 96U) : (t.taskbar_border & 0x00FFFFFFU));
    const u32 divider = aurora ? BlendOver(resolved_bg, ink, 38U) : border;

    // Subtle elevation shadow beneath panel.
    const u8 shadow_opacity =
        ThemeTactilityEffective() ? ThemeIntensityEffective(t.shadow_intensity_active) : static_cast<u8>(0);
    if (shadow_opacity > 0)
    {
        RenderSoftShadow(static_cast<i32>(layout.panel_x), static_cast<i32>(layout.panel_y), layout.panel_w,
                         layout.panel_h, aero ? 28U : 24U, shadow_opacity, 0x00000000U);
    }
    else
    {
        FramebufferDropShadow(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, 5U, 0x70U);
    }

    // Backdrop + panel outline + top specular hairline on glass themes.
    // On Aurora / Aero glass themes use the bounded frosted-glass backdrop blur so
    // windows/wallpaper behind the palette blur cleanly inside the compose shadow;
    // falls back to FramebufferBlendRoundRect when compose shadow is inactive.
    if (aurora)
    {
        const u32 glass_argb = (static_cast<u32>(glass_a) << 24) | (glass_tint & 0x00FFFFFFU);
        FramebufferApplyBackdropBlur(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, 5U, 2U, glass_argb,
                                     panel_radius);
    }
    else
    {
        FillPanelShape(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, panel_radius, glass_tint, false,
                       255U);
    }
    if (aurora && (t.sheen_alpha > 0U || aero) && layout.panel_w > panel_radius * 2U + 4U)
    {
        const u32 sheen_x = layout.panel_x + panel_radius;
        const u32 sheen_w = layout.panel_w - panel_radius * 2U;
        const u8 sheen_a = aero ? (light_mode ? 0xF2U : 0x47U) : t.sheen_alpha;
        const u32 sheen_argb = (static_cast<u32>(sheen_a) << 24) | 0x00FFFFFFU;
        FramebufferBlendRoundRect(sheen_x, layout.panel_y + 1U, sheen_w, 1U, 0U, sheen_argb);
    }
    DrawPanelOutline(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, panel_radius, border);

    // Search input well with magnifier + query text + caret + match counter.
    const u32 well_radius = (panel_radius > 4U) ? 8U : 0U;
    const u32 well_rgb = aurora ? (light_mode ? 0x00FFFFFFU : 0x000A0F15U) : BlendOver(resolved_bg, 0x00000000U, 36U);
    const u32 well_bg_resolved = aurora ? BlendOver(resolved_bg, well_rgb, 210U) : well_rgb;
    FillPanelShape(layout.input_x, layout.input_y, layout.input_w, layout.input_h, well_radius, well_rgb, aurora,
                   aurora ? 205U : 255U);
    DrawPanelOutline(layout.input_x, layout.input_y, layout.input_w, layout.input_h, well_radius, accent);

    const i32 mag_cx = static_cast<i32>(layout.input_x + 15U);
    const i32 mag_cy = static_cast<i32>(layout.input_y + layout.input_h / 2U);
    FramebufferDrawCircle(mag_cx, mag_cy, 5U, accent);
    FramebufferDrawLine(mag_cx + 3, mag_cy + 3, mag_cx + 7, mag_cy + 7, accent);

    // Match counter pill on right inside search box.
    char count_badge[24] = {};
    FormatUint(count_badge, sizeof(count_badge), g_launcher.MatchCount());
    AppendStr(count_badge, sizeof(count_badge), (g_launcher.MatchCount() == 1U) ? " match" : " matches");
    const u32 badge_w = ChromeTextMeasure(ChromeTextRole::Caption, count_badge);
    const u32 badge_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
    const bool show_badge = (layout.input_w > badge_w + 52U);
    const u32 badge_x = show_badge ? (layout.input_x + layout.input_w - badge_w - 10U) : 0U;
    const u32 badge_y = layout.input_y + (layout.input_h - badge_h) / 2U;
    if (show_badge)
    {
        ChromeTextDraw(ChromeTextRole::Caption, badge_x, badge_y, count_badge, muted_ink, well_bg_resolved);
    }

    const u32 body_h = ChromeTextRoleHeight(ChromeTextRole::Body);
    const u32 text_x = layout.input_x + 30U;
    const u32 text_y = layout.input_y + (layout.input_h > body_h ? (layout.input_h - body_h) / 2U : 2U);
    const u32 query_right = show_badge ? (badge_x - 8U) : (layout.input_x + layout.input_w - 8U);
    const u32 avail_query_w = (query_right > text_x + 4U) ? (query_right - text_x - 4U) : 8U;

    const char* query = g_launcher.Query();
    if (query[0] == '\0')
    {
        DrawClippedText(ChromeTextRole::Body, text_x, text_y, avail_query_w,
                        "Type app, /duetfs path, >cmd, or math (e.g. 2+3*4)...", muted_ink, well_bg_resolved);
        if (text_x + 2U <= query_right)
        {
            FramebufferFillRect(text_x, layout.input_y + 7U, 2U, layout.input_h - 14U, accent);
        }
    }
    else
    {
        DrawClippedText(ChromeTextRole::Body, text_x, text_y, avail_query_w, query, ink, well_bg_resolved,
                        ChromeTextWeight::Bold);
        const u32 qw = ChromeTextMeasure(ChromeTextRole::Body, query, ChromeTextWeight::Bold);
        const u32 caret_x = text_x + ((qw < avail_query_w) ? qw : avail_query_w) + 2U;
        if (caret_x + 2U <= query_right)
        {
            FramebufferFillRect(caret_x, layout.input_y + 7U, 2U, layout.input_h - 14U, accent);
        }
    }

    // Hairline separator above results.
    FramebufferFillRect(layout.list_x, layout.input_y + layout.input_h + 4U, layout.list_w, 1U, divider);

    // Results list or empty message (bounded to layout.visible_count on short viewports).
    const u32 scroll = g_launcher.ScrollOffset();
    const u32 draw_rows = layout.visible_count;
    if (g_launcher.MatchCount() == 0U || draw_rows == 0U)
    {
        const u32 msg_y = layout.list_y + 16U;
        DrawClippedText(ChromeTextRole::Body, layout.list_x + 12U, msg_y,
                        (layout.list_w > 24U) ? (layout.list_w - 24U) : layout.list_w,
                        "No matching apps, windows, or actions", muted_ink, resolved_bg);
    }
    else
    {
        const u32 cap_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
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

            u32 row_bg = resolved_bg;
            u32 row_ink = ink;
            u32 row_sub_ink = muted_ink;
            if (selected)
            {
                if (aurora)
                {
                    const u32 wash = (0x38U << 24) | (accent & 0x00FFFFFFU);
                    FramebufferBlendRoundRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, row_radius,
                                              wash);
                    row_bg = BlendOver(resolved_bg, accent, 0x38U);
                    FramebufferDrawRoundRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, row_radius,
                                             BlendOver(resolved_bg, accent, 140U));
                }
                else
                {
                    FramebufferFillRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, accent);
                    row_bg = accent;
                    row_ink = OverlayContrastInk(accent);
                    row_sub_ink = row_ink;
                }
                // Left focus bar.
                FramebufferFillRect(layout.list_x + 2U, ry + 6U, 3U, layout.row_h - 12U, aurora ? accent : row_ink);
            }
            else if (hovered && aurora)
            {
                const u32 hover_wash = (0x1EU << 24) | (ink & 0x00FFFFFFU);
                FramebufferBlendRoundRect(layout.list_x, ry + 1U, layout.list_w, layout.row_h - 2U, row_radius,
                                          hover_wash);
                row_bg = BlendOver(resolved_bg, ink, 0x1EU);
            }

            // Category pill badge (`WIN` / `APP` / `PATH` / `CMD` / `CALC`).
            const u32 pill_x = layout.list_x + 10U;
            const u32 pill_y = ry + 8U;
            const u32 pill_w = 38U;
            const u32 pill_h = layout.row_h - 16U;
            u32 pill_tint = accent;
            if (it->kind == QuickLaunchKind::Window)
            {
                pill_tint = it->window_minimized ? peer : accent;
            }
            else if (it->kind == QuickLaunchKind::Path)
            {
                pill_tint = light_mode ? 0x000284C7U : 0x0038BDF8U;
            }
            else if (it->kind == QuickLaunchKind::ShellCmd)
            {
                pill_tint = ShellAbiAccentColor(ShellAbiKind::Elf, light_mode) & 0x00FFFFFFU;
            }
            else if (it->kind == QuickLaunchKind::MathResult)
            {
                pill_tint = ShellAbiAccentColor(ShellAbiKind::Pe64, light_mode) & 0x00FFFFFFU;
            }
            else if (it->kind == QuickLaunchKind::Action)
            {
                pill_tint = BlendOver(accent, peer, 128U);
            }
            const u32 pill_bg = BlendOver(row_bg, pill_tint, aurora ? 56U : 110U);
            const u32 pill_fg =
                (selected && !aurora) ? OverlayContrastInk(pill_bg) : (light_mode ? pill_tint : 0x00FFFFFFU);
            if (row_radius > 0U)
            {
                FramebufferFillRoundRect(pill_x, pill_y, pill_w, pill_h, 4U, pill_bg);
            }
            else
            {
                FramebufferFillRect(pill_x, pill_y, pill_w, pill_h, pill_bg);
            }
            const char* tag = KindTagLabel(it->kind);
            const u32 tag_w = ChromeTextMeasure(ChromeTextRole::Caption, tag, ChromeTextWeight::Bold);
            const u32 tag_x = pill_x + ((pill_w > tag_w) ? (pill_w - tag_w) / 2U : 2U);
            const u32 tag_y = pill_y + ((pill_h > cap_h) ? (pill_h - cap_h) / 2U : 1U);
            ChromeTextDraw(ChromeTextRole::Caption, tag_x, tag_y, tag, pill_fg, pill_bg, ChromeTextWeight::Bold);

            // Subtitle right-aligned cleanly.
            const u32 sub_w = ChromeTextMeasure(ChromeTextRole::Caption, it->subtitle);
            const u32 right_pad = 10U;
            const u32 title_x = pill_x + pill_w + 10U;
            const u32 title_y = ry + ((layout.row_h > body_h) ? (layout.row_h - body_h) / 2U : 2U);
            const u32 sub_y = ry + ((layout.row_h > cap_h) ? (layout.row_h - cap_h) / 2U : 4U);

            u32 title_max_w = (layout.list_x + layout.list_w > title_x + right_pad)
                                  ? (layout.list_x + layout.list_w - title_x - right_pad)
                                  : 40U;
            if (sub_w > 0U && sub_w + 24U < title_max_w)
            {
                const u32 sub_x = layout.list_x + layout.list_w - right_pad - sub_w;
                ChromeTextDraw(ChromeTextRole::Caption, sub_x, sub_y, it->subtitle, row_sub_ink, row_bg);
                title_max_w = (sub_x > title_x + 12U) ? (sub_x - title_x - 12U) : 24U;
            }

            DrawClippedText(ChromeTextRole::Body, title_x, title_y, title_max_w, it->title, row_ink, row_bg,
                            selected ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
        }
    }

    // Footer separator + key legend + scroll window indicator.
    FramebufferFillRect(layout.list_x, layout.footer_y - 3U, layout.list_w, 1U, divider);
    const u32 foot_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
    const u32 foot_text_y = layout.footer_y + ((layout.footer_h > foot_h) ? (layout.footer_h - foot_h) / 2U : 2U);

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
            ChromeTextDraw(ChromeTextRole::Caption, rx, foot_text_y, range_buf, muted_ink, resolved_bg);
            hint_max_w = (rx > layout.list_x + 12U) ? (rx - layout.list_x - 12U) : 24U;
        }
    }
    DrawClippedText(ChromeTextRole::Caption, layout.list_x + 4U, foot_text_y, hint_max_w,
                    "Up/Down Select   Enter Run   Tab Next   Esc Close", muted_ink, resolved_bg);
}

} // namespace duetos::drivers::video
