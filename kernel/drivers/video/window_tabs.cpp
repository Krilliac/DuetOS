#include "drivers/video/window_tabs.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/contrast.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{

namespace
{

constinit WindowTabsCore g_window_tabs{};

void CopyEllipsizedTabLabel(char* dst, u32 cap, const char* src, u32 max_px, ChromeTextWeight weight)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    if (src == nullptr || src[0] == '\0')
    {
        dst[0] = '\0';
        return;
    }
    u32 len = 0u;
    while (src[len] != '\0' && len + 1u < cap)
    {
        dst[len] = src[len];
        ++len;
    }
    dst[len] = '\0';
    if (max_px == 0u || ChromeTextMeasure(ChromeTextRole::Caption, dst, weight) <= max_px)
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
        if (ChromeTextMeasure(ChromeTextRole::Caption, dst, weight) <= max_px)
        {
            return;
        }
    }
}

void DrawCloseCross(const TitlebarRect& box, u32 rgb)
{
    if (box.w < 6u || box.h < 6u)
    {
        return;
    }
    const i32 x0 = static_cast<i32>(box.x + 3u);
    const i32 y0 = static_cast<i32>(box.y + 3u);
    const i32 x1 = static_cast<i32>(box.x + box.w - 4u);
    const i32 y1 = static_cast<i32>(box.y + box.h - 4u);
    FramebufferDrawLine(x0, y0, x1, y1, rgb);
    FramebufferDrawLine(x1, y0, x0, y1, rgb);
}

} // namespace

void WindowTabsReset()
{
    g_window_tabs.Reset();
}

bool WindowTabsAttach(u32 host_handle, u32 guest_handle, const char* title, u8 abi_kind)
{
    return g_window_tabs.Attach(host_handle, guest_handle, title, abi_kind);
}

bool WindowTabsAttachWithHostInfo(u32 host_handle, const char* host_title, u8 host_abi, u32 guest_handle,
                                  const char* guest_title, u8 guest_abi)
{
    return g_window_tabs.Attach(host_handle, guest_handle, guest_title, guest_abi, host_title, host_abi);
}

bool WindowTabsDetach(u32 handle)
{
    return g_window_tabs.Detach(handle);
}

void WindowTabsRemoveWindow(u32 handle)
{
    g_window_tabs.RemoveWindow(handle);
}

bool WindowTabsActivateTab(u32 handle)
{
    return g_window_tabs.ActivateTab(handle);
}

bool WindowTabsUpdateTitle(u32 handle, const char* title)
{
    return g_window_tabs.UpdateTitle(handle, title);
}

bool WindowTabsUpdateAbi(u32 handle, u8 abi_kind)
{
    return g_window_tabs.UpdateAbi(handle, abi_kind);
}

bool WindowTabsIsGrouped(u32 handle)
{
    return g_window_tabs.IsGrouped(handle);
}

bool WindowTabsIsActiveTab(u32 handle)
{
    return g_window_tabs.IsActiveTab(handle);
}

u32 WindowTabsGroupLeader(u32 handle)
{
    return g_window_tabs.GroupLeader(handle);
}

u32 WindowTabsActiveHandle(u32 handle)
{
    return g_window_tabs.ActiveHandle(handle);
}

bool WindowTabsGetTabStrip(u32 handle, WindowTabItem* out_items, u32 max_items, u32& out_count)
{
    return g_window_tabs.GetTabStrip(handle, out_items, max_items, out_count);
}

void WindowChromeRenderAeroAccent(u32 win_x, u32 win_y, u32 win_w, u32 title_h, u8 abi_kind, bool active,
                                  bool light_surface)
{
    if (!FramebufferAvailable())
    {
        return;
    }
    const TitlebarRect bar = ComputeAeroAbiAccentRect(win_x, win_y, win_w, title_h);
    if (bar.w == 0u || bar.h == 0u)
    {
        return;
    }
    const u32 rgb = WindowAbiAccentRgb(WindowAbiFromU8(abi_kind), light_surface);
    const u8 alpha = active ? u8{204u} : u8{110u};
    const u32 inset = (bar.w > 12u) ? 4u : 0u;
    FramebufferBlendFill(bar.x + inset, bar.y, bar.w - 2u * inset, bar.h, (static_cast<u32>(alpha) << 24) | rgb);
}

void WindowTabsRenderStrip(u32 win_x, u32 win_y, u32 win_w, u32 title_h, u32 host_handle, bool active,
                           bool light_surface)
{
    if (!FramebufferAvailable() || !g_window_tabs.IsGrouped(host_handle))
    {
        return;
    }

    WindowTabItem items[kMaxTabsPerGroup]{};
    u32 count = 0u;
    if (!g_window_tabs.GetTabStrip(host_handle, items, kMaxTabsPerGroup, count) || count == 0u)
    {
        return;
    }

    const AeroTitlebarButtonRects btns = ComputeAeroTitlebarButtons(win_x, win_y, win_w, title_h);
    const u32 controls_left = btns.present ? btns.controls_left_x : (win_x + win_w);
    const TitlebarTabStripLayout layout =
        ComputeTitlebarTabStripLayout(win_x, win_y, win_w, title_h, controls_left, items, count);
    if (layout.visible_count == 0u)
    {
        return;
    }

    const u32 active_pill_fill = light_surface ? 0x00F4F9FFu : 0x00243652u;
    const u32 inactive_pill_fill = light_surface ? 0x00D8E8F8u : 0x00162236u;
    const u32 active_pill_border = light_surface ? 0x00FFFFFFu : 0x004B658Cu;
    const u32 inactive_pill_border = light_surface ? 0x00B4CAE2u : 0x0025354Fu;
    const u32 active_fg = light_surface ? 0x000F172Au : 0x00F1F5F9u;
    const u32 inactive_fg = light_surface ? 0x00475569u : 0x0094A3B8u;
    const u32 text_h = ChromeTextRoleHeight(ChromeTextRole::Caption);

    for (u32 i = 0u; i < layout.visible_count; ++i)
    {
        const TitlebarTabPillRect& pr = layout.pills[i];
        const WindowTabItem& item = items[i];
        const WindowAbiKind abi = WindowAbiFromU8(item.abi_kind);
        const u32 abi_rgb = WindowAbiAccentRgb(abi, light_surface);

        const u32 fill = pr.active ? active_pill_fill : inactive_pill_fill;
        const u32 border = pr.active ? (active ? BlendOver(active_pill_border, abi_rgb, 96u) : active_pill_border)
                                     : inactive_pill_border;
        const u32 fg = pr.active ? active_fg : inactive_fg;

        FramebufferFillRoundRect(pr.pill.x, pr.pill.y, pr.pill.w, pr.pill.h, 5u, fill);
        FramebufferDrawRoundRect(pr.pill.x, pr.pill.y, pr.pill.w, pr.pill.h, 5u, border);

        // Active tab carries a crisp 2px top ABI accent bar inside the pill.
        if (pr.active && pr.pill.w > 10u)
        {
            FramebufferFillRect(pr.pill.x + 5u, pr.pill.y + 1u, pr.pill.w - 10u, 2u, abi_rgb);
        }

        // ABI status dot on the left of the pill.
        const u32 dot_x = pr.pill.x + 6u;
        const u32 dot_y = pr.pill.y + (pr.pill.h > 4u ? (pr.pill.h - 4u) / 2u : 0u);
        FramebufferFillRect(dot_x, dot_y, 4u, 4u, abi_rgb);

        u32 text_left = dot_x + 7u;
        u32 text_right = pr.has_close_btn ? (pr.close_btn.x - 3u) : (pr.pill.x + pr.pill.w - 4u);

        // Optional compact ABI pill badge when room permits.
        if (pr.pill.w >= 112u && text_right > text_left + 38u)
        {
            const char* abi_label = WindowAbiShortLabel(abi);
            const u32 badge_text_w = ChromeTextMeasure(ChromeTextRole::Caption, abi_label, ChromeTextWeight::Bold);
            const u32 badge_w = badge_text_w + 6u;
            if (text_right > text_left + badge_w + 20u)
            {
                const u32 badge_x = text_right - badge_w;
                const u32 badge_h = (pr.pill.h > 6u) ? (pr.pill.h - 6u) : pr.pill.h;
                const u32 badge_y = pr.pill.y + (pr.pill.h - badge_h) / 2u;
                const u32 badge_bg = BlendOver(fill, abi_rgb, light_surface ? u8{48u} : u8{60u});
                FramebufferFillRoundRect(badge_x, badge_y, badge_w, badge_h, 3u, badge_bg);
                const u32 by = (badge_h > text_h) ? (badge_y + (badge_h - text_h) / 2u) : badge_y;
                ChromeTextDraw(ChromeTextRole::Caption, badge_x + 3u, by, abi_label, ReadableTint(abi_rgb, badge_bg),
                               badge_bg, ChromeTextWeight::Bold);
                text_right = badge_x - 4u;
            }
        }

        if (text_right > text_left + 8u)
        {
            char label_buf[kWindowTabTitleCap];
            const ChromeTextWeight w = pr.active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
            const char* raw_title = (item.title[0] != '\0') ? item.title : "Tab";
            CopyEllipsizedTabLabel(label_buf, sizeof(label_buf), raw_title, text_right - text_left, w);
            const u32 ty = (pr.pill.h > text_h) ? (pr.pill.y + (pr.pill.h - text_h) / 2u) : pr.pill.y;
            ChromeTextDraw(ChromeTextRole::Caption, text_left, ty, label_buf, fg, fill, w);
        }

        if (pr.has_close_btn)
        {
            const u32 cross_rgb = BlendOver(fill, fg, pr.active ? u8{190u} : u8{130u});
            DrawCloseCross(pr.close_btn, cross_rgb);
        }
    }
}

void SnapGridRenderPopover(u32 max_btn_x, u32 max_btn_y, u32 max_btn_w, u32 max_btn_h, SnapGridCell hovered_cell,
                           bool light_surface)
{
    if (!FramebufferAvailable())
    {
        return;
    }

    const FramebufferInfo fb = FramebufferGet();
    const SnapRect pop_rect =
        ComputeSnapGridPopoverRect(max_btn_x, max_btn_y, max_btn_w, max_btn_h, fb.width, fb.height);
    const SnapGridPopoverLayout layout = ComputeSnapGridCellRects(pop_rect);
    if (layout.cell_count == 0u)
    {
        return;
    }

    constexpr u32 kRadius = 8u;
    ShadowProfile sp = SelectAeroShadowProfile(true, light_surface);
    sp.radius = 18u;
    sp.corner_radius = kRadius;
    RenderShadowProfile(static_cast<i32>(pop_rect.x), static_cast<i32>(pop_rect.y), pop_rect.w, pop_rect.h, sp);

    const u32 bg_rgb = light_surface ? 0x00E4EFFAu : 0x00101828u;
    const u8 bg_alpha = light_surface ? u8{232u} : u8{235u};
    const u32 border_rgb = light_surface ? 0x00FFFFFFu : 0x003B5070u;
    const u32 specular_argb = light_surface ? 0xE6FFFFFFu : 0x47FFFFFFu;
    const u32 caption_fg = light_surface ? 0x00334155u : 0x00CBD5E1u;
    const u32 tile_bg = light_surface ? 0x00D4E3F6u : 0x00182438u;
    const u32 tile_border = light_surface ? 0x00A8C0DCu : 0x002B3D58u;
    const u32 cell_idle = light_surface ? 0x00B8CEE8u : 0x00293B56u;
    const u32 cell_idle_border = light_surface ? 0x0094B0D0u : 0x003E5578u;
    const u32 cell_hover = light_surface ? 0x000EA5E9u : 0x002DD4BFu;
    const u32 cell_hover_border = light_surface ? 0x000284C7u : 0x005EEAD4u;

    FramebufferApplyBackdropBlur(pop_rect.x, pop_rect.y, pop_rect.w, pop_rect.h, 4u, 2u,
                                 (static_cast<u32>(bg_alpha) << 24) | bg_rgb, kRadius);
    FramebufferDrawRoundRect(pop_rect.x, pop_rect.y, pop_rect.w, pop_rect.h, kRadius, border_rgb);
    if (pop_rect.w > 2u * kRadius)
    {
        FramebufferBlendFill(pop_rect.x + kRadius, pop_rect.y + 1u, pop_rect.w - 2u * kRadius, 1u, specular_argb);
    }

    ChromeTextDraw(ChromeTextRole::Caption, pop_rect.x + kSnapGridPopoverPadX, pop_rect.y + 6u, "Snap Layout",
                   caption_fg, bg_rgb, ChromeTextWeight::Bold);

    // Draw 6 template tile containers.
    for (u32 t = 0u; t < kSnapGridTemplateCount; ++t)
    {
        const SnapRect& tr = layout.templates[t];
        FramebufferFillRoundRect(tr.x, tr.y, tr.w, tr.h, 4u, tile_bg);
        FramebufferDrawRoundRect(tr.x, tr.y, tr.w, tr.h, 4u, tile_border);
    }

    // Draw all 14 interactive snap mini-cells.
    for (u32 i = 0u; i < layout.cell_count; ++i)
    {
        const SnapGridCellEntry& entry = layout.cells[i];
        const bool hovered = (hovered_cell != SnapGridCell::None && entry.cell == hovered_cell);
        const u32 fill = hovered ? cell_hover : cell_idle;
        const u32 stroke = hovered ? cell_hover_border : cell_idle_border;
        FramebufferFillRoundRect(entry.rect.x, entry.rect.y, entry.rect.w, entry.rect.h, 2u, fill);
        FramebufferDrawRoundRect(entry.rect.x, entry.rect.y, entry.rect.w, entry.rect.h, 2u, stroke);
    }
}

} // namespace duetos::drivers::video
