#include "drivers/video/alt_tab_hud.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "security/login.h"

namespace duetos::drivers::video
{

namespace
{

constinit AltTabHudCore g_hud{};
constinit u8 g_hud_open_atomic = 0u;
constinit u32 g_minimized_handles[kAltTabMaxEntries] = {};

void CopyBoundedEllipsis(char* dst, u32 cap, const char* src, ChromeTextRole role, u32 max_px, ChromeTextWeight weight)
{
    if (dst == nullptr || cap == 0)
    {
        return;
    }
    if (src == nullptr || src[0] == '\0')
    {
        dst[0] = '\0';
        return;
    }
    u32 len = 0;
    while (src[len] != '\0' && len + 1u < cap)
    {
        dst[len] = src[len];
        ++len;
    }
    dst[len] = '\0';
    if (max_px == 0 || ChromeTextMeasure(role, dst, weight) <= max_px)
    {
        return;
    }
    while (len > 1u)
    {
        --len;
        if (len + 3u < cap)
        {
            dst[len] = '.';
            dst[len + 1u] = '.';
            dst[len + 2u] = '\0';
        }
        else
        {
            dst[len] = '\0';
        }
        if (ChromeTextMeasure(role, dst, weight) <= max_px)
        {
            return;
        }
    }
}

AltTabHudLayout CurrentLayout()
{
    const FramebufferInfo fb = FramebufferGet();
    return AltTabHudComputeLayout(fb.width, fb.height, TaskbarHeight(), g_hud.count, g_hud.scroll_first);
}

u32 AbiPillColour(AltTabAbi abi, const Theme& theme, bool aero_mode, bool aero_light)
{
    if (aero_mode)
    {
        return AltTabAeroAbiAccentRgb(abi, aero_light);
    }
    switch (abi)
    {
    case AltTabAbi::Win32:
        return (theme.accent_peer != 0) ? theme.accent_peer : 0x00F5B73Au;
    case AltTabAbi::Linux:
        return 0x003FB97Au;
    case AltTabAbi::Native:
    default:
        return theme.taskbar_accent;
    }
}

u32 ContrastInk(u32 bg_rgb)
{
    const u32 r = (bg_rgb >> 16) & 0xFFu;
    const u32 g = (bg_rgb >> 8) & 0xFFu;
    const u32 b = bg_rgb & 0xFFu;
    const u32 luma = (r * 77u + g * 150u + b * 29u) >> 8u;
    return (luma > 140u) ? 0x00101824u : 0x00FFFFFFu;
}

void DrawPillBadge(u32 x, u32 y, const char* text, u32 pill_rgb, u32 surface_bg, bool rounded)
{
    if (text == nullptr || text[0] == '\0')
    {
        return;
    }
    const u32 text_w = ChromeTextMeasure(ChromeTextRole::Caption, text, ChromeTextWeight::Bold);
    const u32 text_h = ChromeTextRoleHeight(ChromeTextRole::Caption);
    const u32 pad_x = 6u;
    const u32 pad_y = 2u;
    const u32 pw = text_w + 2u * pad_x;
    const u32 ph = text_h + 2u * pad_y;
    const u32 fill_rgb = BlendOver(surface_bg, pill_rgb, 210u);
    const u32 ink = ContrastInk(fill_rgb);
    if (rounded)
    {
        FramebufferFillRoundRect(x, y, pw, ph, 4u, fill_rgb);
    }
    else
    {
        FramebufferFillRect(x, y, pw, ph, fill_rgb);
    }
    ChromeTextDraw(ChromeTextRole::Caption, x + pad_x, y + pad_y, text, ink, fill_rgb, ChromeTextWeight::Bold);
}

} // namespace

void AltTabHudOpen(const AltTabHudItem* items, u32 count, i32 initial_step)
{
    const FramebufferInfo fb = FramebufferGet();
    const AltTabHudLayout preview = AltTabHudComputeLayout(fb.width, fb.height, TaskbarHeight(), count, 0u);
    const u32 cols = preview.cols ? preview.cols : 1u;
    const u32 rows = preview.visible_rows ? preview.visible_rows : 1u;
    g_hud.Open(items, count, initial_step, cols, rows);
    __atomic_store_n(&g_hud_open_atomic, g_hud.open ? 1u : 0u, __ATOMIC_RELEASE);
    if (g_hud.open)
    {
        FramebufferDropSnapshot();
    }
}

void AltTabHudStep(i32 delta)
{
    if (!g_hud.open)
    {
        return;
    }
    const AltTabHudLayout layout = CurrentLayout();
    g_hud.Step(delta, layout.cols ? layout.cols : 1u, layout.visible_rows ? layout.visible_rows : 1u);
}

bool AltTabHudSelectIndex(u32 idx)
{
    if (!g_hud.open)
    {
        return false;
    }
    const AltTabHudLayout layout = CurrentLayout();
    return g_hud.SelectIndex(idx, layout.cols ? layout.cols : 1u, layout.visible_rows ? layout.visible_rows : 1u);
}

void AltTabHudClose()
{
    if (!g_hud.open)
    {
        __atomic_store_n(&g_hud_open_atomic, 0u, __ATOMIC_RELEASE);
        return;
    }
    g_hud.Reset();
    __atomic_store_n(&g_hud_open_atomic, 0u, __ATOMIC_RELEASE);
    FramebufferDropSnapshot();
}

bool AltTabHudIsOpen()
{
    return __atomic_load_n(&g_hud_open_atomic, __ATOMIC_ACQUIRE) != 0u;
}

u32 AltTabHudCount()
{
    return g_hud.open ? g_hud.count : 0u;
}

WindowHandle AltTabHudSelectedWindow()
{
    return g_hud.open ? static_cast<WindowHandle>(g_hud.SelectedWindow()) : kWindowInvalid;
}

u32 AltTabHudSelectedPublicHwnd()
{
    return g_hud.SelectedPublicHwnd();
}

WindowHandle AltTabHudCommitSelection()
{
    if (!g_hud.open || g_hud.count == 0)
    {
        AltTabHudClose();
        return kWindowInvalid;
    }
    const u32 pub = g_hud.SelectedPublicHwnd();
    const WindowHandle target = WindowResolvePublicHandle(pub);
    AltTabHudClose();
    if (target == kWindowInvalid)
    {
        return kWindowInvalid;
    }
    if (AltTabHudIsMinimized(pub) && WindowAnimateActive(target))
    {
        for (u32 step = 0; step < 32u && WindowAnimateActive(target); ++step)
        {
            if (!WindowAnimateStepAll())
            {
                break;
            }
        }
    }
    if (!WindowIsVisible(target))
    {
        WindowSetVisible(target, true);
    }
    WindowRaise(target);
    AltTabHudMarkMinimized(pub, false);
    return target;
}

bool AltTabHudContains(u32 x, u32 y)
{
    if (!g_hud.open)
    {
        return false;
    }
    return AltTabHudPanelContains(CurrentLayout(), x, y);
}

i32 AltTabHudHitTest(u32 x, u32 y)
{
    if (!g_hud.open)
    {
        return -1;
    }
    return AltTabHudHitTestLayout(CurrentLayout(), x, y);
}

bool AltTabHudTrackHover(u32 x, u32 y)
{
    if (!g_hud.open)
    {
        return false;
    }
    return g_hud.TrackHover(CurrentLayout(), x, y);
}

void AltTabHudMarkMinimized(u32 public_hwnd, bool minimized)
{
    if (public_hwnd == 0)
    {
        return;
    }
    u32 free_slot = kAltTabMaxEntries;
    for (u32 i = 0; i < kAltTabMaxEntries; ++i)
    {
        if (g_minimized_handles[i] == public_hwnd)
        {
            if (!minimized)
            {
                g_minimized_handles[i] = 0u;
            }
            return;
        }
        if (g_minimized_handles[i] == 0u && free_slot == kAltTabMaxEntries)
        {
            free_slot = i;
        }
    }
    if (minimized && free_slot < kAltTabMaxEntries)
    {
        g_minimized_handles[free_slot] = public_hwnd;
    }
}

bool AltTabHudIsMinimized(u32 public_hwnd)
{
    if (public_hwnd == 0)
    {
        return false;
    }
    for (u32 i = 0; i < kAltTabMaxEntries; ++i)
    {
        if (g_minimized_handles[i] == public_hwnd)
        {
            return true;
        }
    }
    return false;
}

void AltTabHudPruneMinimized()
{
    for (u32 i = 0; i < kAltTabMaxEntries; ++i)
    {
        const u32 pub = g_minimized_handles[i];
        if (pub == 0u)
        {
            continue;
        }
        const WindowHandle h = WindowResolvePublicHandle(pub);
        if (h == kWindowInvalid || (WindowIsVisible(h) && !WindowAnimateActive(h)))
        {
            g_minimized_handles[i] = 0u;
        }
    }
}

bool AltTabHudUsesAeroStyle()
{
    return IsDuetAeroTheme(ThemeCurrentId());
}

void AltTabHudRedraw()
{
    if (!g_hud.open || g_hud.count == 0)
    {
        return;
    }
    if (duetos::core::LoginIsActive() && duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)
    {
        return;
    }

    const AltTabHudLayout layout = CurrentLayout();
    if (layout.panel_w == 0 || layout.panel_h == 0)
    {
        return;
    }

    const Theme& theme = ThemeCurrent();
    const ThemeId tid = ThemeCurrentId();
    const bool aero_mode = IsDuetAeroTheme(tid);
    const bool aero_light = (tid == ThemeId::DuetAeroLight);
    const AltTabAeroPalette aero = ResolveAltTabAeroPalette(aero_light);

    const bool tactility = ThemeTactilityEffective();
    const bool aurora_glass = tactility && (aero_mode || theme.surface_radius > 0);
    const u32 panel_bg = aero_mode ? aero.panel_bg : theme.taskbar_bg;
    const u32 panel_border = aero_mode ? aero.panel_border : theme.taskbar_border;
    const u32 panel_fg = aero_mode ? aero.title_fg : theme.taskbar_fg;
    const u32 muted_fg = aero_mode ? aero.muted_fg : BlendOver(panel_bg, panel_fg, 165u);
    const u32 accent = theme.taskbar_accent;
    const u32 radius = aurora_glass ? (aero_mode ? kAltTabAeroPanelRadius : theme.surface_radius) : 0u;

    const u8 atlas_opacity = tactility ? ThemeIntensityEffective(theme.shadow_intensity_active) : u8{0};
    if (aero_mode && tactility)
    {
        const ShadowProfile sp = SelectAeroShadowProfile(true, aero_light);
        RenderSoftShadow(static_cast<i32>(layout.panel_x), static_cast<i32>(layout.panel_y) + sp.offset_y,
                         layout.panel_w, layout.panel_h, sp.radius, sp.opacity, sp.colour);
    }
    else if (atlas_opacity > 0)
    {
        RenderSoftShadow(static_cast<i32>(layout.panel_x), static_cast<i32>(layout.panel_y), layout.panel_w,
                         layout.panel_h, 16u, atlas_opacity, 0x00000000u);
    }
    else
    {
        FramebufferDropShadow(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, 6u, 0x70u);
    }

    if (aurora_glass)
    {
        const u8 bg_alpha =
            aero_mode ? aero.panel_glass_alpha : ((theme.glass_alpha > 218u) ? theme.glass_alpha : u8{218u});
        const u32 glass_argb = (static_cast<u32>(bg_alpha) << 24) | (panel_bg & 0x00FFFFFFu);
        FramebufferApplyBackdropBlur(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, 5u, 2u, glass_argb,
                                     radius);
        FramebufferDrawRoundRect(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, radius, panel_border);
        if (layout.panel_w > 2u * radius)
        {
            const u32 spec_argb =
                aero_mode ? aero.panel_specular_argb : ((static_cast<u32>(theme.sheen_alpha) << 24) | 0x00FFFFFFu);
            if (((spec_argb >> 24) & 0xFFu) > 0u)
            {
                FramebufferBlendFill(layout.panel_x + radius, layout.panel_y + 1u, layout.panel_w - 2u * radius, 1u,
                                     spec_argb);
            }
        }
    }
    else
    {
        FramebufferFillRect(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, panel_bg);
        FramebufferDrawRect(layout.panel_x, layout.panel_y, layout.panel_w, layout.panel_h, panel_border, 2u);
    }

    // Header row: title + navigation hint.
    const char* header_title = "Switch Window";
    const char* header_hint = "Tab / Arrows | Enter | Esc";
    ChromeTextDraw(ChromeTextRole::Body, layout.panel_x + layout.pad_x, layout.panel_y + 14u, header_title, panel_fg,
                   panel_bg, ChromeTextWeight::Bold);
    const u32 title_w = ChromeTextMeasure(ChromeTextRole::Body, header_title, ChromeTextWeight::Bold);
    const u32 hint_w = ChromeTextMeasure(ChromeTextRole::Caption, header_hint);
    if (layout.panel_w > 2u * layout.pad_x + title_w + hint_w + 16u)
    {
        ChromeTextDraw(ChromeTextRole::Caption, layout.panel_x + layout.panel_w - layout.pad_x - hint_w,
                       layout.panel_y + 16u, header_hint, muted_fg, panel_bg);
    }

    // Cards.
    const u32 card_radius = aurora_glass ? (aero_mode ? kAltTabAeroCardRadius : 6u) : 0u;
    const u8 hover_alpha = tactility ? ThemeIntensityEffective(theme.hover_lift_alpha) : u8{0};
    for (u32 i = 0; i < layout.visible_count; ++i)
    {
        const u32 idx = layout.visible_start + i;
        u32 cx = 0;
        u32 cy = 0;
        u32 cw = 0;
        u32 ch = 0;
        if (!AltTabHudCardRect(layout, idx, &cx, &cy, &cw, &ch))
        {
            continue;
        }
        const AltTabHudItem& item = g_hud.items[idx];
        const bool is_sel = (idx == g_hud.selected);
        const bool is_hov = (g_hud.hovered >= 0 && static_cast<u32>(g_hud.hovered) == idx);
        const u32 abi_rgb = AbiPillColour(item.abi, theme, aero_mode, aero_light);

        u32 card_fill = 0u;
        u32 card_border = 0u;
        if (aero_mode)
        {
            card_fill = is_sel ? aero.card_fill_selected : (is_hov ? aero.card_fill_hovered : aero.card_fill);
            card_border = is_sel ? aero.card_border_selected : (is_hov ? aero.card_border_hovered : aero.card_border);
        }
        else
        {
            card_fill = BlendOver(panel_bg, theme.taskbar_tab_inactive, 130u);
            if (is_sel)
            {
                card_fill = BlendOver(panel_bg, accent, 82u);
            }
            else if (is_hov && hover_alpha > 0)
            {
                card_fill = BlendOver(card_fill, 0x00FFFFFFu, static_cast<u8>(hover_alpha / 2u));
            }
            card_border = is_sel ? accent : (is_hov ? BlendOver(panel_border, panel_fg, 80u) : panel_border);
        }

        if (card_radius > 0)
        {
            FramebufferFillRoundRect(cx, cy, cw, ch, card_radius, card_fill);
            FramebufferDrawRoundRect(cx, cy, cw, ch, card_radius, card_border);
            if (is_sel && cw > 4u && ch > 4u)
            {
                FramebufferDrawRoundRect(cx + 1u, cy + 1u, cw - 2u, ch - 2u, card_radius - 1u, card_border);
            }
        }
        else
        {
            FramebufferFillRect(cx, cy, cw, ch, card_fill);
            FramebufferDrawRect(cx, cy, cw, ch, card_border, is_sel ? 2u : 1u);
        }

        // Aero Studio 2px top ABI accent stripe on every card.
        if (aero_mode && cw > 2u * card_radius && ch > 4u)
        {
            const u32 stripe_x = cx + card_radius;
            const u32 stripe_w = cw - 2u * card_radius;
            const u8 stripe_alpha = is_sel ? u8{235u} : u8{175u};
            FramebufferBlendFill(stripe_x, cy + 1u, stripe_w, aero.abi_stripe_height,
                                 (static_cast<u32>(stripe_alpha) << 24) | (abi_rgb & 0x00FFFFFFu));
        }

        // Window title (clipped gracefully to card width).
        char title_buf[kAltTabTitleCap];
        const u32 text_max_w = (cw > 20u) ? (cw - 20u) : cw;
        const char* raw_title = (item.title[0] != '\0') ? item.title : "(Untitled)";
        CopyBoundedEllipsis(title_buf, sizeof(title_buf), raw_title, ChromeTextRole::Body, text_max_w,
                            is_sel ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
        ChromeTextDraw(ChromeTextRole::Body, cx + 10u, cy + 12u, title_buf, panel_fg, card_fill,
                       is_sel ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);

        // Second row: ABI badge + optional [MIN] badge.
        const char* abi_str = AltTabAbiBadge(item.abi);
        const u32 badge_y = cy + 36u;
        DrawPillBadge(cx + 10u, badge_y, abi_str, abi_rgb, card_fill, card_radius > 0);
        if (item.minimized)
        {
            const u32 abi_w = ChromeTextMeasure(ChromeTextRole::Caption, abi_str, ChromeTextWeight::Bold) + 12u;
            const u32 min_rgb = BlendOver(card_fill, panel_fg, 96u);
            DrawPillBadge(cx + 16u + abi_w, badge_y, "MIN", min_rgb, card_fill, card_radius > 0);
        }
    }

    // Subtle scroll cue when more cards exist outside the visible window.
    if (g_hud.count > layout.visible_count)
    {
        const char* more = (layout.visible_start > 0) ? "^ More v" : "More v";
        const u32 mw = ChromeTextMeasure(ChromeTextRole::Caption, more);
        if (layout.panel_w > mw + layout.pad_x)
        {
            ChromeTextDraw(ChromeTextRole::Caption, layout.panel_x + layout.panel_w - layout.pad_x - mw,
                           layout.panel_y + layout.panel_h - 14u, more, muted_fg, panel_bg);
        }
    }
}

} // namespace duetos::drivers::video
