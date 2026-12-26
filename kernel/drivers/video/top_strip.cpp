#include "drivers/video/top_strip.h"

#include "arch/x86_64/rtc.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/contrast.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/shell_stats_text.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/widget.h"
#include "mm/frame_allocator.h"
#include "sched/sched.h"

namespace duetos::drivers::video
{

namespace
{

constinit char g_active_title[kTopStripTitleCap] = "Duet Workspace";
constinit u8 g_active_abi = kTopStripAbiDuet;
constinit bool g_explicit_title = false;
constinit u32 g_active_workspace = 0u; // 0..3 -> displayed as 1..4
constinit bool g_tiling_bsp_override = false;
constinit bool g_has_tiling_override = false;
constinit TopStripTelemetry g_telemetry{};
constinit bool g_has_explicit_telemetry = false;
constinit i32 g_open_menu_idx = -1;
constinit TopStripHitKind g_hover_kind = TopStripHitKind::None;
constinit u32 g_hover_index = 0u;
constinit TopStripAction g_pending_action{};

struct MenuItemTable
{
    u32 count;
    const char* items[kTopStripMenuMaxItems];
};

constexpr MenuItemTable kGlobalMenuTables[kTopStripGlobalMenuCount] = {
    // 0: File
    {4u, {"New Terminal", "Open Files", "Command Palette", "Close Window", nullptr, nullptr}},
    // 1: Edit
    {3u, {"Copy", "Paste", "Preferences", nullptr, nullptr, nullptr}},
    // 2: View
    {4u, {"Toggle Aero Theme", "Toggle Top Strip", "Toggle Taskbar Align", "Show Desktop", nullptr, nullptr}},
    // 3: Window
    {4u, {"Toggle BSP Tiling", "Snap Left Half", "Snap Right Half", "Maximize Window", nullptr, nullptr}},
    // 4: Help
    {3u, {"DuetOS Shortcuts", "System Monitor", "About DuetOS", nullptr, nullptr, nullptr}},
};

u32 AbiAccentRgb(u8 abi_kind, bool light)
{
    ShellAbiKind k = ShellAbiKind::Duet;
    if (abi_kind == kTopStripAbiPe64)
    {
        k = ShellAbiKind::Pe64;
    }
    else if (abi_kind == kTopStripAbiElf)
    {
        k = ShellAbiKind::Elf;
    }
    return ShellAbiAccentColor(k, light) & 0x00FFFFFFu;
}

void DrawDuetDiamondGlyph(u32 cx, u32 cy, u32 outer_r, u32 inner_r, u32 rgb)
{
    const i32 x = static_cast<i32>(cx);
    const i32 y = static_cast<i32>(cy);
    const i32 r = static_cast<i32>(outer_r);
    FramebufferDrawLine(x, y - r, x + r, y, rgb);
    FramebufferDrawLine(x + r, y, x, y + r, rgb);
    FramebufferDrawLine(x, y + r, x - r, y, rgb);
    FramebufferDrawLine(x - r, y, x, y - r, rgb);
    if (inner_r > 0u)
    {
        const u32 sz = inner_r * 2u;
        FramebufferFillRect(cx - inner_r, cy - inner_r, sz, sz, rgb);
    }
}

void DrawClippedCaption(u32 x, u32 y, u32 max_w, const char* text, u32 fg, u32 bg,
                        ChromeTextWeight weight = ChromeTextWeight::Regular)
{
    if (text == nullptr || text[0] == '\0' || max_w == 0u)
    {
        return;
    }
    if (ChromeTextMeasure(ChromeTextRole::Caption, text, weight) <= max_w)
    {
        ChromeTextDraw(ChromeTextRole::Caption, x, y, text, fg, bg, weight);
        return;
    }
    char buf[kTopStripTitleCap] = {};
    u32 n = 0u;
    while (text[n] != '\0' && n + 1u < sizeof(buf))
    {
        buf[n] = text[n];
        ++n;
    }
    buf[n] = '\0';
    while (n > 2u)
    {
        buf[n - 1u] = '.';
        buf[n - 2u] = '.';
        buf[n] = '\0';
        if (ChromeTextMeasure(ChromeTextRole::Caption, buf, weight) <= max_w)
        {
            break;
        }
        --n;
    }
    ChromeTextDraw(ChromeTextRole::Caption, x, y, buf, fg, bg, weight);
}

void FormatUint(u32 val, char* out, u32 cap, u32* io_pos)
{
    if (out == nullptr || io_pos == nullptr || *io_pos + 1u >= cap)
    {
        return;
    }
    char digits[12] = {};
    u32 d = 0u;
    if (val == 0u)
    {
        digits[d++] = '0';
    }
    else
    {
        while (val > 0u && d < sizeof(digits))
        {
            digits[d++] = static_cast<char>('0' + (val % 10u));
            val /= 10u;
        }
    }
    while (d > 0u && *io_pos + 1u < cap)
    {
        out[(*io_pos)++] = digits[--d];
    }
    out[*io_pos] = '\0';
}

void FormatRamLabel(u32 used_mb, char* out, u32 cap)
{
    u32 pos = 0u;
    const char prefix[] = "RAM ";
    for (u32 i = 0u; prefix[i] != '\0' && pos + 1u < cap; ++i)
    {
        out[pos++] = prefix[i];
    }
    if (used_mb >= 1024u)
    {
        const u32 gb_whole = used_mb / 1024u;
        const u32 gb_tenths = ((used_mb % 1024u) * 10u) / 1024u;
        FormatUint(gb_whole, out, cap, &pos);
        if (pos + 3u < cap)
        {
            out[pos++] = '.';
            out[pos++] = static_cast<char>('0' + gb_tenths);
            out[pos++] = 'G';
            out[pos] = '\0';
        }
    }
    else
    {
        FormatUint(used_mb, out, cap, &pos);
        if (pos + 1u < cap)
        {
            out[pos++] = 'M';
            out[pos] = '\0';
        }
    }
}

TopStripTelemetry ReadEffectiveTelemetry()
{
    TopStripTelemetry t = g_telemetry;
    if (!g_has_explicit_telemetry)
    {
        ::duetos::sched::SchedStatsSampleSnapshot snap{};
        ::duetos::sched::SchedStatsSampleSnapshotRead(&snap);
        if (snap.count > 0u && snap.samples[snap.count - 1u].valid)
        {
            t.cpu_pct = snap.samples[snap.count - 1u].cpu_busy_pct;
        }
        const u64 total_frames = ::duetos::mm::TotalFrames();
        const u64 free_frames = ::duetos::mm::FreeFramesCount();
        const u64 used_frames = (total_frames > free_frames) ? (total_frames - free_frames) : 0u;
        t.ram_used_mb = static_cast<u32>((used_frames * 4u) / 1024u);
        t.ram_total_mb = static_cast<u32>((total_frames * 4u) / 1024u);
        t.guard_enforcing = true;
    }
    if (t.cpu_pct > 99u)
    {
        t.cpu_pct = 99u;
    }
    return t;
}

bool EffectiveTilingIsBsp()
{
    if (g_has_tiling_override)
    {
        return g_tiling_bsp_override;
    }
    return ShellStyleCurrent().tiling_mode == ShellTilingMode::AutoBsp;
}

TopStripLayout CurrentTopLayout()
{
    if (!FramebufferAvailable())
    {
        return {};
    }
    return TopStripComputeLayout(FramebufferGet().width, ShellTopStripEffective(),
                                 ShellStyleCurrent().workspace_strip_visible);
}

} // namespace

bool TopStripIsVisible()
{
    return ShellTopStripEffective();
}

u32 TopStripEffectiveHeight()
{
    return ShellTopStripHeight();
}

void TopStripUpdateTelemetry(const TopStripTelemetry& telemetry)
{
    g_telemetry = telemetry;
    g_has_explicit_telemetry = true;
}

TopStripTelemetry TopStripTelemetryRead()
{
    return ReadEffectiveTelemetry();
}

void TopStripSetActiveWindow(const char* title, u8 abi_kind)
{
    g_active_abi = (abi_kind <= kTopStripAbiElf) ? abi_kind : kTopStripAbiDuet;
    if (title == nullptr || title[0] == '\0')
    {
        g_explicit_title = false;
        return;
    }
    u32 i = 0u;
    while (title[i] != '\0' && i + 1u < kTopStripTitleCap)
    {
        g_active_title[i] = title[i];
        ++i;
    }
    g_active_title[i] = '\0';
    g_explicit_title = true;
}

void TopStripSetActiveWorkspace(u32 workspace_index)
{
    if (workspace_index < kTopStripWorkspaceCount)
    {
        g_active_workspace = workspace_index;
    }
}

u32 TopStripActiveWorkspace()
{
    return g_active_workspace;
}

void TopStripSetTilingMode(bool bsp_enabled)
{
    g_tiling_bsp_override = bsp_enabled;
    g_has_tiling_override = true;
}

bool TopStripIsMenuOpen()
{
    // Open means on the screen. The strip goes when the theme or the shell
    // style changes; an open drop-down that is not painted would still take
    // every press and key (overlay_surfaces.h).
    return g_open_menu_idx >= 0 && static_cast<u32>(g_open_menu_idx) < kTopStripGlobalMenuCount &&
           CurrentTopLayout().visible;
}

i32 TopStripOpenMenuIndex()
{
    return g_open_menu_idx;
}

void TopStripCloseMenu()
{
    if (g_open_menu_idx >= 0)
    {
        g_open_menu_idx = -1;
        FramebufferDropSnapshot();
    }
}

u32 TopStripGlobalMenuItemCount(u32 menu_index)
{
    if (menu_index >= kTopStripGlobalMenuCount)
    {
        return 0u;
    }
    return kGlobalMenuTables[menu_index].count;
}

const char* TopStripGlobalMenuItemLabel(u32 menu_index, u32 item_index)
{
    if (menu_index >= kTopStripGlobalMenuCount || item_index >= kGlobalMenuTables[menu_index].count)
    {
        return nullptr;
    }
    return kGlobalMenuTables[menu_index].items[item_index];
}

bool TopStripContains(u32 x, u32 y)
{
    const TopStripLayout lay = CurrentTopLayout();
    if (!lay.visible)
    {
        return false;
    }
    if (lay.bar.Contains(x, y))
    {
        return true;
    }
    if (TopStripIsMenuOpen() && FramebufferAvailable())
    {
        const auto info = FramebufferGet();
        const u32 m = static_cast<u32>(g_open_menu_idx);
        const TopStripDropdownLayout dd =
            TopStripComputeDropdownLayout(lay, m, TopStripGlobalMenuItemCount(m), info.width, info.height);
        return dd.panel.Contains(x, y);
    }
    return false;
}

bool TopStripHandleHover(u32 x, u32 y)
{
    const TopStripLayout lay = CurrentTopLayout();
    if (!lay.visible || !FramebufferAvailable())
    {
        return false;
    }
    const auto info = FramebufferGet();
    const bool open = TopStripIsMenuOpen();
    const u32 open_m = open ? static_cast<u32>(g_open_menu_idx) : 0u;
    const TopStripHitResult hit = TopStripHitTestWithDropdown(lay, open, open_m, TopStripGlobalMenuItemCount(open_m),
                                                              info.width, info.height, x, y);
    // Sliding horizontally between global menu headers while a dropdown is open switches menus smoothly.
    if (open && hit.kind == TopStripHitKind::GlobalMenu && static_cast<i32>(hit.index) != g_open_menu_idx)
    {
        g_open_menu_idx = static_cast<i32>(hit.index);
        g_hover_kind = hit.kind;
        g_hover_index = hit.index;
        return true;
    }
    if (hit.kind == g_hover_kind && hit.index == g_hover_index)
    {
        return false;
    }
    g_hover_kind = hit.kind;
    g_hover_index = hit.index;
    return true;
}

bool TopStripHandleClick(u32 x, u32 y)
{
    const TopStripLayout lay = CurrentTopLayout();
    if (!lay.visible || !FramebufferAvailable())
    {
        TopStripCloseMenu();
        return false;
    }
    const auto info = FramebufferGet();
    const bool open = TopStripIsMenuOpen();
    const u32 open_m = open ? static_cast<u32>(g_open_menu_idx) : 0u;
    const TopStripHitResult hit = TopStripHitTestWithDropdown(lay, open, open_m, TopStripGlobalMenuItemCount(open_m),
                                                              info.width, info.height, x, y);

    if (hit.kind == TopStripHitKind::DropdownItem && open)
    {
        g_pending_action = {TopStripActionKind::GlobalMenuCommand, open_m, hit.index};
        TopStripCloseMenu();
        return true;
    }

    if (hit.kind != TopStripHitKind::GlobalMenu && open)
    {
        TopStripCloseMenu();
        if (!lay.bar.Contains(x, y))
        {
            return true;
        }
    }

    switch (hit.kind)
    {
    case TopStripHitKind::DuetLogo:
        g_pending_action = {TopStripActionKind::OpenStart, 0u, 0u};
        return true;
    case TopStripHitKind::AppTitle:
        g_pending_action = {TopStripActionKind::OpenPalette, 0u, 0u};
        return true;
    case TopStripHitKind::GlobalMenu:
        if (g_open_menu_idx == static_cast<i32>(hit.index))
        {
            TopStripCloseMenu();
        }
        else
        {
            g_open_menu_idx = static_cast<i32>(hit.index);
        }
        return true;
    case TopStripHitKind::Workspace:
        if (hit.index < kTopStripWorkspaceCount)
        {
            g_active_workspace = hit.index;
            g_pending_action = {TopStripActionKind::SwitchWorkspace, hit.index, 0u};
        }
        return true;
    case TopStripHitKind::TilingToggle:
        ShellStyleToggleTilingMode();
        g_tiling_bsp_override = (ShellStyleCurrent().tiling_mode == ShellTilingMode::AutoBsp);
        g_has_tiling_override = true;
        g_pending_action = {TopStripActionKind::ToggleTiling, g_tiling_bsp_override ? 1u : 0u, 0u};
        return true;
    case TopStripHitKind::TelemetryChip:
    case TopStripHitKind::ControlCenter:
        g_pending_action = {TopStripActionKind::OpenControlCenter, hit.index, 0u};
        return true;
    case TopStripHitKind::Clock:
        g_pending_action = {TopStripActionKind::ToggleCalendar, 0u, 0u};
        return true;
    case TopStripHitKind::None:
    default:
        return lay.bar.Contains(x, y);
    }
}

TopStripAction TopStripTakePendingAction()
{
    const TopStripAction act = g_pending_action;
    g_pending_action = {};
    return act;
}

void TopStripRedraw()
{
    if (!ShellTopStripEffective() || !FramebufferAvailable())
    {
        return;
    }
    const auto info = FramebufferGet();
    const TopStripLayout lay = TopStripComputeLayout(info.width, true, ShellStyleCurrent().workspace_strip_visible);
    if (!lay.visible)
    {
        return;
    }

    const bool light = (ThemeCurrentId() == ThemeId::DuetAeroLight);
    const ShellStyleConfig& style = ShellStyleCurrent();
    const u32 bar_bg_rgb = light ? 0x00DCEAF8u : 0x000A1220u;
    const u32 bar_tint_argb = light ? 0xD4DCEAF8u : 0xDC0B1424u;
    const u32 text_primary = light ? 0x000F172Au : 0x00E6EDF7u;
    const u32 text_muted = light ? 0x00475569u : 0x0094A3B8u;
    const u32 accent_rgb = light ? 0x000284C7u : 0x0038BDF8u;

    // Frosted 26px cobalt glass top bar surface.
    if (style.glass_refraction == ShellGlassMode::Preblurred && AuroraWallpaperHasPreblurred())
    {
        AuroraWallpaperBlitPreblurredGlass(0u, 0u, lay.bar.w, lay.bar.h, bar_tint_argb, light ? 210u : 220u);
    }
    else if (style.glass_refraction == ShellGlassMode::LiveFrosted)
    {
        FramebufferApplyBackdropBlur(0u, 0u, lay.bar.w, lay.bar.h, 5u, 1u, bar_tint_argb, 0u);
    }
    else
    {
        FramebufferFillRectGradient(0u, 0u, lay.bar.w, lay.bar.h, light ? 0x00EEF5FDu : 0x00132036u, bar_bg_rgb);
    }

    // Top 1px specular sheen & bottom 1px glass separator.
    FramebufferBlendFill(0u, 0u, lay.bar.w, 1u, light ? 0xE6FFFFFFu : 0x26FFFFFFu);
    FramebufferBlendFill(0u, lay.bar.h - 1u, lay.bar.w, 1u, light ? 0x380F172Au : 0x22FFFFFFu);

    const u32 text_y = (lay.bar.h > 11u) ? (lay.bar.h - 11u) / 2u : 4u;

    // --- Left: Duet `◈` Logo button ---
    {
        const bool hov = (g_hover_kind == TopStripHitKind::DuetLogo);
        if (hov)
        {
            FramebufferBlendRoundRect(lay.logo_btn.x, lay.logo_btn.y, lay.logo_btn.w, lay.logo_btn.h, 5u,
                                      light ? 0x260EA5E9u : 0x2838BDF8u);
        }
        DrawDuetDiamondGlyph(lay.logo_btn.x + lay.logo_btn.w / 2u, lay.logo_btn.y + lay.logo_btn.h / 2u, 6u, 2u,
                             AbiAccentRgb(kTopStripAbiDuet, light));
    }

    // --- Left: Active App Title + Color-Coded ABI Badge ---
    const char* active_title = g_active_title;
    u8 active_abi = g_active_abi;
    if (!g_explicit_title)
    {
        const WindowHandle active_win = WindowActive();
        if (active_win != kWindowInvalid && WindowIsAlive(active_win))
        {
            const char* wt = WindowTitle(active_win);
            if (wt != nullptr && wt[0] != '\0')
            {
                active_title = wt;
                active_abi = TaskbarClassifyTitleAbi(wt, WindowOwnerPid(active_win));
            }
        }
    }
    if (lay.app_title.w > 0u)
    {
        DrawClippedCaption(lay.app_title.x, text_y, lay.app_title.w, active_title, text_primary, bar_bg_rgb,
                           ChromeTextWeight::Bold);
    }
    if (lay.abi_badge.w > 0u)
    {
        const u32 abi_rgb = AbiAccentRgb(active_abi, light);
        const char* badge = TopStripAbiBadgeText(active_abi);
        const u32 badge_bg = BlendOver(bar_bg_rgb, abi_rgb, 0x36u);
        FramebufferBlendRoundRect(lay.abi_badge.x, lay.abi_badge.y, lay.abi_badge.w, lay.abi_badge.h, 4u,
                                  (0x36u << 24) | abi_rgb);
        FramebufferDrawRoundRect(lay.abi_badge.x, lay.abi_badge.y, lay.abi_badge.w, lay.abi_badge.h, 4u, abi_rgb);
        const u32 bw = ChromeTextMeasure(ChromeTextRole::Caption, badge);
        const u32 bx = lay.abi_badge.x + ((lay.abi_badge.w > bw) ? (lay.abi_badge.w - bw) / 2u : 2u);
        ChromeTextDraw(ChromeTextRole::Caption, bx, lay.abi_badge.y + 2u, badge, ReadableTint(abi_rgb, badge_bg),
                       badge_bg);
    }

    // --- Left: Global Menu Triggers (`File`, `Edit`, `View`, `Window`, `Help`) ---
    if (lay.show_global_menus)
    {
        for (u32 i = 0u; i < kTopStripGlobalMenuCount; ++i)
        {
            const TopStripRect& mr = lay.menu_triggers[i];
            const bool active = (g_open_menu_idx == static_cast<i32>(i));
            const bool hov = (g_hover_kind == TopStripHitKind::GlobalMenu && g_hover_index == i);
            u32 m_bg = bar_bg_rgb;
            if (active || hov)
            {
                const u32 fill = active ? (light ? 0x400EA5E9u : 0x3838BDF8u) : (light ? 0x240F172Au : 0x1EFFFFFFu);
                m_bg = BlendOver(bar_bg_rgb, fill & 0x00FFFFFFu, static_cast<u8>((fill >> 24) & 0xFFu));
                FramebufferBlendRoundRect(mr.x, mr.y, mr.w, mr.h, 4u, fill);
            }
            const char* lbl = TopStripGlobalMenuLabel(i);
            const u32 lw = ChromeTextMeasure(ChromeTextRole::Caption, lbl);
            const u32 lx = mr.x + ((mr.w > lw) ? (mr.w - lw) / 2u : 2u);
            ChromeTextDraw(ChromeTextRole::Caption, lx, text_y, lbl, (active || hov) ? text_primary : text_muted, m_bg);
        }
    }

    // --- Center: Workspaces 1..4 + Float/BSP Tiling Badge ---
    if (style.workspace_strip_visible)
    {
        FramebufferBlendRoundRect(lay.workspace_well.x, lay.workspace_well.y, lay.workspace_well.w,
                                  lay.workspace_well.h, 5u, light ? 0x260F172Au : 0x44000000u);
        FramebufferDrawRoundRect(lay.workspace_well.x, lay.workspace_well.y, lay.workspace_well.w, lay.workspace_well.h,
                                 5u, light ? 0x0094A3B8u : 0x0024354Du);
        const u32 ws_accent = AbiAccentRgb(kTopStripAbiDuet, light);
        for (u32 i = 0u; i < kTopStripWorkspaceCount; ++i)
        {
            const TopStripRect& pr = lay.workspace_pills[i];
            const bool active = (i == g_active_workspace);
            const bool hov = (g_hover_kind == TopStripHitKind::Workspace && g_hover_index == i);
            u32 p_bg = bar_bg_rgb;
            if (active)
            {
                p_bg = BlendOver(bar_bg_rgb, ws_accent, 0x52u);
                FramebufferBlendRoundRect(pr.x, pr.y, pr.w, pr.h, 4u, (0x52u << 24) | ws_accent);
                FramebufferDrawRoundRect(pr.x, pr.y, pr.w, pr.h, 4u, ws_accent);
            }
            else if (hov)
            {
                p_bg = BlendOver(bar_bg_rgb, 0x00FFFFFFu, 0x20u);
                FramebufferBlendRoundRect(pr.x, pr.y, pr.w, pr.h, 4u, 0x20FFFFFFu);
            }
            char num[2] = {static_cast<char>('1' + i), '\0'};
            const u32 nw = ChromeTextMeasure(ChromeTextRole::Caption, num);
            const u32 nx = pr.x + ((pr.w > nw) ? (pr.w - nw) / 2u : 2u);
            ChromeTextDraw(ChromeTextRole::Caption, nx, pr.y + 2u, num,
                           active ? (light ? text_primary : 0x00FFFFFFu) : text_muted, p_bg,
                           active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
        }
    }

    // Tiling mode badge (`Float` vs `BSP`).
    {
        const bool is_bsp = EffectiveTilingIsBsp();
        const bool hov = (g_hover_kind == TopStripHitKind::TilingToggle);
        const u32 tile_rgb = is_bsp ? AbiAccentRgb(kTopStripAbiDuet, light) : accent_rgb;
        const u32 fill = is_bsp ? ((0x44u << 24) | tile_rgb)
                                : (hov ? (light ? 0x260F172Au : 0x24FFFFFFu) : (light ? 0x38FFFFFFu : 0x14FFFFFFu));
        const u32 border = is_bsp ? tile_rgb : (light ? 0x0094A3B8u : 0x00324764u);
        const u32 t_bg = BlendOver(bar_bg_rgb, fill & 0x00FFFFFFu, static_cast<u8>((fill >> 24) & 0xFFu));
        FramebufferBlendRoundRect(lay.tiling_pill.x, lay.tiling_pill.y, lay.tiling_pill.w, lay.tiling_pill.h, 5u, fill);
        FramebufferDrawRoundRect(lay.tiling_pill.x, lay.tiling_pill.y, lay.tiling_pill.w, lay.tiling_pill.h, 5u,
                                 border);
        const char* t_lbl = is_bsp ? "BSP" : "Float";
        const u32 tw = ChromeTextMeasure(ChromeTextRole::Caption, t_lbl);
        const u32 tx = lay.tiling_pill.x + ((lay.tiling_pill.w > tw) ? (lay.tiling_pill.w - tw) / 2u : 2u);
        ChromeTextDraw(ChromeTextRole::Caption, tx, text_y, t_lbl,
                       is_bsp ? (light ? text_primary : ReadableTint(tile_rgb, t_bg)) : text_primary, t_bg,
                       is_bsp ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    }

    // --- Right: Telemetry chips (`CPU%`, `RAM`, `VT-d`, `WG0`) ---
    if (lay.show_telemetry)
    {
        const TopStripTelemetry tel = ReadEffectiveTelemetry();

        // "CPU 7%", as the dock pill writes it; the
        // value is capped at 99 above, so it always fits the chip.
        char cpu_buf[12] = {'C', 'P', 'U', ' '};
        (void)FormatPercent(cpu_buf + 4, sizeof(cpu_buf) - 4u, tel.cpu_pct);
        FramebufferFillRoundRect(lay.telemetry_cpu.x, lay.telemetry_cpu.y + 5u, 5u, 5u, 2u, 0x0034D399u);
        ChromeTextDraw(ChromeTextRole::Caption, lay.telemetry_cpu.x + 8u, lay.telemetry_cpu.y + 2u, cpu_buf,
                       text_primary, bar_bg_rgb);

        char ram_buf[16] = {};
        FormatRamLabel(tel.ram_used_mb, ram_buf, sizeof(ram_buf));
        ChromeTextDraw(ChromeTextRole::Caption, lay.telemetry_ram.x, lay.telemetry_ram.y + 2u, ram_buf, text_muted,
                       bar_bg_rgb);

        // VT-d chip.
        {
            const u32 v_rgb = tel.vtd_active ? 0x0034D399u : text_muted;
            const u32 v_fill = tel.vtd_active ? 0x2E34D399u : 0x16FFFFFFu;
            const u32 v_bg = BlendOver(bar_bg_rgb, v_fill & 0x00FFFFFFu, static_cast<u8>((v_fill >> 24) & 0xFFu));
            FramebufferBlendRoundRect(lay.telemetry_vtd.x, lay.telemetry_vtd.y, lay.telemetry_vtd.w,
                                      lay.telemetry_vtd.h, 4u, v_fill);
            FramebufferDrawRoundRect(lay.telemetry_vtd.x, lay.telemetry_vtd.y, lay.telemetry_vtd.w, lay.telemetry_vtd.h,
                                     4u, v_rgb);
            const u32 vw = ChromeTextMeasure(ChromeTextRole::Caption, "VT-d");
            const u32 vx = lay.telemetry_vtd.x + ((lay.telemetry_vtd.w > vw) ? (lay.telemetry_vtd.w - vw) / 2u : 2u);
            ChromeTextDraw(ChromeTextRole::Caption, vx, lay.telemetry_vtd.y + 2u, "VT-d", ReadableTint(v_rgb, v_bg),
                           v_bg);
        }

        // WG0 chip.
        {
            const u32 w_rgb = tel.wg0_up ? accent_rgb : text_muted;
            const u32 w_fill = tel.wg0_up ? ((0x2Eu << 24) | accent_rgb) : 0x16FFFFFFu;
            const u32 w_bg = BlendOver(bar_bg_rgb, w_fill & 0x00FFFFFFu, static_cast<u8>((w_fill >> 24) & 0xFFu));
            FramebufferBlendRoundRect(lay.telemetry_wg0.x, lay.telemetry_wg0.y, lay.telemetry_wg0.w,
                                      lay.telemetry_wg0.h, 4u, w_fill);
            FramebufferDrawRoundRect(lay.telemetry_wg0.x, lay.telemetry_wg0.y, lay.telemetry_wg0.w, lay.telemetry_wg0.h,
                                     4u, w_rgb);
            const u32 ww = ChromeTextMeasure(ChromeTextRole::Caption, "WG0");
            const u32 wx = lay.telemetry_wg0.x + ((lay.telemetry_wg0.w > ww) ? (lay.telemetry_wg0.w - ww) / 2u : 2u);
            ChromeTextDraw(ChromeTextRole::Caption, wx, lay.telemetry_wg0.y + 2u, "WG0", ReadableTint(w_rgb, w_bg),
                           w_bg);
        }
    }

    // --- Right: Control Center icon trigger (two horizontal slider bars) ---
    if (lay.control_center_btn.w > 0u)
    {
        const TopStripRect& cc = lay.control_center_btn;
        const bool hov = (g_hover_kind == TopStripHitKind::ControlCenter);
        if (hov)
        {
            FramebufferBlendRoundRect(cc.x, cc.y, cc.w, cc.h, 4u, light ? 0x260EA5E9u : 0x26FFFFFFu);
        }
        const u32 ink = hov ? accent_rgb : text_primary;
        FramebufferFillRect(cc.x + 5u, cc.y + 6u, 16u, 2u, ink);
        FramebufferFillRect(cc.x + 14u, cc.y + 5u, 4u, 4u, accent_rgb);
        FramebufferFillRect(cc.x + 5u, cc.y + 12u, 16u, 2u, ink);
        FramebufferFillRect(cc.x + 8u, cc.y + 11u, 4u, 4u, AbiAccentRgb(kTopStripAbiDuet, light));
    }

    // --- Right: Crisp HH:MM Clock ---
    if (lay.clock_btn.w > 0u)
    {
        duetos::arch::RtcTime rtc{};
        duetos::arch::RtcRead(&rtc);
        char clk[6] = {
            static_cast<char>('0' + (rtc.hour / 10u) % 10u),   static_cast<char>('0' + (rtc.hour % 10u)),   ':',
            static_cast<char>('0' + (rtc.minute / 10u) % 10u), static_cast<char>('0' + (rtc.minute % 10u)), '\0',
        };
        const u32 cw = ChromeTextMeasure(ChromeTextRole::Caption, clk);
        const u32 cx = lay.clock_btn.x + ((lay.clock_btn.w > cw) ? (lay.clock_btn.w - cw) / 2u : 2u);
        ChromeTextDraw(ChromeTextRole::Caption, cx, text_y, clk, text_primary, bar_bg_rgb, ChromeTextWeight::Bold);
    }
}

void TopStripMenuRedraw()
{
    const TopStripLayout lay = CurrentTopLayout();
    if (!lay.visible)
    {
        // The strip went away: it does not come back with its drop-down open
        // or a header lit. (This frame paints everything anew, no snapshot to
        // drop.)
        g_open_menu_idx = -1;
        g_hover_kind = TopStripHitKind::None;
        g_hover_index = 0u;
        return;
    }
    const auto info = FramebufferGet();
    const bool light = (ThemeCurrentId() == ThemeId::DuetAeroLight);
    const ShellStyleConfig& style = ShellStyleCurrent();
    const u32 text_primary = light ? 0x000F172Au : 0x00E6EDF7u;
    const u32 accent_rgb = light ? 0x000284C7u : 0x0038BDF8u;
    if (TopStripIsMenuOpen())
    {
        const u32 m = static_cast<u32>(g_open_menu_idx);
        const TopStripDropdownLayout dd =
            TopStripComputeDropdownLayout(lay, m, TopStripGlobalMenuItemCount(m), info.width, info.height);
        if (dd.panel.w > 0u && dd.panel.h > 0u)
        {
            const u32 dd_bg = light ? 0x00E4EFFAu : 0x00101828u;
            const u32 dd_tint = light ? 0xDCE4EFFAu : 0xE2101828u;
            const u32 dd_border = light ? 0x0094A3B8u : 0x00324764u;
            if (ThemeTactilityEffective())
            {
                RenderSoftShadow(static_cast<i32>(dd.panel.x), static_cast<i32>(dd.panel.y), dd.panel.w, dd.panel.h,
                                 12u, light ? 64u : 120u, 0x00000000u);
            }
            if (style.glass_refraction == ShellGlassMode::Preblurred && AuroraWallpaperHasPreblurred())
            {
                AuroraWallpaperBlitPreblurredGlass(dd.panel.x, dd.panel.y, dd.panel.w, dd.panel.h, dd_tint,
                                                   light ? 216u : 226u);
            }
            else
            {
                FramebufferFillRoundRect(dd.panel.x, dd.panel.y, dd.panel.w, dd.panel.h, 8u, dd_bg);
            }
            FramebufferDrawRoundRect(dd.panel.x, dd.panel.y, dd.panel.w, dd.panel.h, 8u, dd_border);

            for (u32 i = 0u; i < dd.item_count; ++i)
            {
                const TopStripRect& ir = dd.items[i];
                const bool hov = (g_hover_kind == TopStripHitKind::DropdownItem && g_hover_index == i);
                u32 ibg = dd_bg;
                if (hov)
                {
                    ibg = BlendOver(dd_bg, accent_rgb, 0x40u);
                    FramebufferBlendRoundRect(ir.x, ir.y, ir.w, ir.h, 5u, (0x40u << 24) | accent_rgb);
                }
                const char* item_lbl = TopStripGlobalMenuItemLabel(m, i);
                if (item_lbl != nullptr)
                {
                    const u32 iy = ir.y + ((ir.h > 13u) ? (ir.h - 13u) / 2u : 4u);
                    ChromeTextDraw(ChromeTextRole::Body, ir.x + 8u, iy, item_lbl, text_primary, ibg);
                }
            }
        }
    }
}

} // namespace duetos::drivers::video
