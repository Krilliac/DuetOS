#include "drivers/video/app_widgets/app_input.h"

#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_widget_math.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

namespace duetos::drivers::video::app_widgets
{

void AppInput::PaintSelf(Compose& /*c*/) const
{
    if (bounds.w == 0 || bounds.h == 0)
        return;
    const auto& theme = ThemeCurrent();
    const AppPalette pal = AppPaletteFor(theme.role_client[0]);
    const bool focused = HasFlag(state.flags, WidgetStateFlags::Focused);
    const bool hovered = HasFlag(state.flags, WidgetStateFlags::Hover);

    const u32 bg = pal.aurora ? pal.recess : theme.role_client[0];
    const u32 fg = pal.aurora ? pal.ink : (AppLuma(bg) > 128U ? kAppInkLight : 0x00FFFFFFU);
    const u32 caret_rgb = pal.aurora ? pal.accent : fg;

    FramebufferFillRect(bounds.x, bounds.y, bounds.w, bounds.h, bg);

    if (focused)
    {
        if (ThemeTactilityEffective() && theme.focus_glow_colour != 0U)
        {
            WindowPaintFocusGlow(bounds.x, bounds.y, bounds.w, bounds.h, /*is_pe_window=*/false);
        }
        else
        {
            FramebufferDrawRect(bounds.x, bounds.y, bounds.w, bounds.h, theme.role_title[0], 2U);
        }
    }
    else
    {
        const u32 base_border = pal.aurora ? pal.line : theme.window_border;
        const u32 border = hovered ? BlendOver(base_border, pal.aurora ? pal.accent : 0x00FFFFFFU, 96U) : base_border;
        FramebufferDrawRect(bounds.x, bounds.y, bounds.w, bounds.h, border, 1U);
    }

    const u32 lh = ChromeTextRoleHeight(ChromeTextRole::Body);
    const u32 ty = bounds.y + (bounds.h > lh ? (bounds.h - lh) / 2 : 0);
    u32 caret_px = 0;

    if (buf != nullptr && buf_len > 0)
    {
        if (buf_len < buf_cap)
            buf[buf_len] = '\0';
        ChromeTextDraw(ChromeTextRole::Body, bounds.x + 6, ty, buf, fg, bg);
        if (focused)
        {
            const u32 eff_caret = (caret <= buf_len) ? caret : buf_len;
            if (eff_caret < buf_len && eff_caret < buf_cap)
            {
                const char saved = buf[eff_caret];
                buf[eff_caret] = '\0';
                caret_px = ChromeTextMeasure(ChromeTextRole::Body, buf);
                buf[eff_caret] = saved;
            }
            else
            {
                caret_px = ChromeTextMeasure(ChromeTextRole::Body, buf);
            }
        }
    }

    if (focused && bounds.w > 8)
    {
        u32 cx = bounds.x + 6 + caret_px;
        const u32 max_cx = bounds.x + bounds.w - 3;
        if (cx > max_cx)
            cx = max_cx;
        FramebufferFillRect(cx, ty, 1, lh, caret_rgb);
    }
}

EventResult AppInput::OnEventSelf(const Event& e)
{
    if (e.kind == EventKind::MouseMove)
    {
        const bool inside = bounds.Contains(e.x, e.y);
        const bool was_hover = HasFlag(state.flags, WidgetStateFlags::Hover);
        if (inside && !was_hover)
            state.flags = state.flags | WidgetStateFlags::Hover;
        else if (!inside && was_hover)
            state.flags =
                static_cast<WidgetStateFlags>(static_cast<u8>(state.flags) & ~static_cast<u8>(WidgetStateFlags::Hover));
        return inside ? EventResult::Consumed : EventResult::NotInterested;
    }
    if (e.kind == EventKind::MouseDown)
    {
        const bool inside = bounds.Contains(e.x, e.y);
        if (inside)
            state.flags = state.flags | WidgetStateFlags::Focused;
        else
            state.flags = static_cast<WidgetStateFlags>(static_cast<u8>(state.flags) &
                                                        ~static_cast<u8>(WidgetStateFlags::Focused));
        return inside ? EventResult::Consumed : EventResult::NotInterested;
    }
    if (e.kind == EventKind::KeyDown && HasFlag(state.flags, WidgetStateFlags::Focused))
    {
        bool changed = false;
        if (AppInputStepKey(buf, buf_cap, &buf_len, &caret, e.keycode, &changed))
        {
            if (changed && on_change != nullptr)
                on_change();
            return EventResult::Consumed;
        }
    }
    return EventResult::NotInterested;
}

} // namespace duetos::drivers::video::app_widgets
