#include "drivers/video/app_widgets/app_input.h"

#include "drivers/video/app_widgets/app_widget_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video::app_widgets
{

void AppInput::PaintSelf(Compose& /*c*/) const
{
    if (bounds.w == 0 || bounds.h == 0)
        return;
    const auto& theme = ThemeCurrent();
    FramebufferFillRect(bounds.x, bounds.y, bounds.w, bounds.h, theme.role_client[0]);
    const bool focused = HasFlag(state.flags, WidgetStateFlags::Focused);
    const u32 border = focused ? theme.role_title[0] : theme.window_border;
    const u32 thickness = focused ? 2U : 1U;
    FramebufferDrawRect(bounds.x, bounds.y, bounds.w, bounds.h, border, thickness);

    const u32 lh = ChromeTextRoleHeight(ChromeTextRole::Body);
    const u32 ty = bounds.y + (bounds.h > lh ? (bounds.h - lh) / 2 : 0);
    u32 caret_px = 0;

    if (buf != nullptr && buf_len > 0)
    {
        if (buf_len < buf_cap)
            buf[buf_len] = '\0';
        ChromeTextDraw(ChromeTextRole::Body, bounds.x + 6, ty, buf, 0xFFFFFFU, theme.role_client[0]);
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
        FramebufferFillRect(cx, ty, 1, lh, 0xFFFFFFU);
    }
}

EventResult AppInput::OnEventSelf(const Event& e)
{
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
