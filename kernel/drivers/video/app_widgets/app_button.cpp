#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/theme.h"
#include "drivers/video/ui_metrics.h"

namespace duetos::drivers::video::app_widgets
{

void AppButton::PaintSelf(Compose& /*c*/) const
{
    if (bounds.w == 0 || bounds.h == 0)
        return;
    const auto& theme = ThemeCurrent();

    // Aurora keys are quiet: a rounded flat fill, no 1-px hard border,
    // no per-key drop shadow. The old paint stamped all three on every
    // button, which is what made a keypad read as a heavy grid rather
    // than a surface (docs/aurora-theme/README.md §9 "Calculator").
    // Flat palettes keep the historical square-bordered-and-shadowed
    // key verbatim.
    const bool aurora = theme.aurora_wallpaper;

    // `bg_rgb == 0` is the documented "use the theme default" sentinel.
    // Under the flat palettes that default is the saturated role-title
    // hue with a dark label; under Aurora it is a `--recess` chip with
    // muted ink, which is what every app toolbar in the reference
    // wears. Resolving it HERE rather than per app is what stops the
    // nine toolbars that never opted in (Notepad, About, Help, Device
    // Manager, …) from staying bright teal.
    const bool use_default = (bg_rgb == 0);
    const auto pal = AppPaletteFor(theme.role_client[0]);
    const u32 base_bg = use_default ? (aurora ? pal.recess : theme.role_title[0]) : bg_rgb;
    const u32 label_fg = (aurora && use_default) ? pal.ink_2 : fg_rgb;

    const bool pressed = HasFlag(state.flags, WidgetStateFlags::Pressed);
    const bool hovered = HasFlag(state.flags, WidgetStateFlags::Hover);
    u32 bg = base_bg;
    if (aurora && (pressed || hovered))
    {
        // The shared state washes (ui_metrics.h): the accent over the
        // key's own fill. White at 7 % over the sunken default key came
        // out as the toolbar's colour, so a hovered key lost its shape.
        bg = UiStateWash(theme, base_bg, pressed ? kUiPressedAlpha : kUiHoverAlpha);
        // A key that is the accent already would not change at all.
        if (bg == (base_bg & 0x00FFFFFFU))
            bg = pressed ? BlendOver(base_bg, 0x00000000U, 46U) : BlendOver(base_bg, 0x00FFFFFFU, 18U);
    }
    else if (pressed)
    {
        bg = base_bg & 0x00C0C0C0U;
    }
    else if (hovered)
    {
        bg = base_bg | 0x00202020U;
    }

    if (!aurora && ThemeTactilityEffective() && !HasFlag(state.flags, WidgetStateFlags::Pressed))
    {
        const u8 opacity = ThemeIntensityEffective(theme.shadow_intensity_active);
        if (opacity > 0)
        {
            RenderSoftShadow(static_cast<i32>(bounds.x), static_cast<i32>(bounds.y), bounds.w, bounds.h, 6U, opacity,
                             0x00000000U);
        }
    }

    if (aurora)
    {
        // Radius scale: the design puts controls at 10-12 px on the
        // 1920 canvas, i.e. ~6 here. Clamp so a short button still gets
        // a sane arc instead of a lozenge.
        const u32 shortest = (bounds.w < bounds.h) ? bounds.w : bounds.h;
        const u32 radius = (shortest / 3 < 6U) ? shortest / 3 : 6U;
        FramebufferFillRoundRect(bounds.x, bounds.y, bounds.w, bounds.h, radius, bg);
    }
    else
    {
        FramebufferFillRect(bounds.x, bounds.y, bounds.w, bounds.h, bg);
        FramebufferDrawRect(bounds.x, bounds.y, bounds.w, bounds.h, theme.window_border, 1);
    }

    if (label != nullptr && label[0] != '\0')
    {
        ChromeTextRole role = ChromeTextRole::Body;
        u32 lw = ChromeTextMeasure(role, label, weight);
        const bool ttf = ChromeTextUsesTtf();
        // A grid step stays free on each side: 55 px of text on a 58 px key
        // "fits" and looks cut off.
        const u32 inset = align_left ? pad_left : 2U * UiMetrics().grid;
        const u32 room = (bounds.w > inset) ? bounds.w - inset : 0U;
        if (ttf && lw > room)
        {
            // Many keys were sized for 8 px cells and only just held their
            // word. Text that does not fit drops to the caption size, which
            // keeps the word whole, before the clip below has to cut it.
            role = ChromeTextRole::Caption;
            lw = ChromeTextMeasure(role, label, weight);
        }
        const u32 tx = align_left ? bounds.x + pad_left : bounds.x + (bounds.w > lw ? (bounds.w - lw) / 2 : 0);
        u32 ty = 0;
        if (ttf)
        {
            // Capital band in the middle of the key (see AppLabel).
            ty = ChromeTextCenterY(role, bounds.y, bounds.h);
        }
        else
        {
            const u32 lh = ChromeTextRoleHeight(role);
            ty = bounds.y + (bounds.h > lh ? (bounds.h - lh) / 2 : 0);
        }
        // High Contrast has one strong ink, black or white by the fill it
        // stands on (the rule of its palette row). The ink an app asked for
        // was chosen for some other surface often enough: Notes wrote near
        // white on the default title-yellow key.
        const u32 ink = pal.high_contrast ? AppPaletteMakeHighContrast(bg, theme.taskbar_accent).ink : label_fg;
        // A label longer than its key even then is cut at the key's edge,
        // not drawn over the neighbouring key.
        ChromeTextDrawClippedTo(role, tx, ty, label, ink, bg, weight,
                                ChromeTextClip{bounds.x, bounds.y, bounds.w, bounds.h});
    }
}

u32 AppButtonWidthFor(const char* label, ChromeTextWeight weight, u32 min_w)
{
    const u32 want = ChromeTextMeasure(ChromeTextRole::Body, label, weight) + 2U * UiMetrics().pad_control_x;
    return (want > min_w) ? want : min_w;
}

EventResult AppButton::OnEventSelf(const Event& e)
{
    if (HasFlag(state.flags, WidgetStateFlags::Disabled))
        return EventResult::NotInterested;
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
    if (e.kind == EventKind::MouseDown && bounds.Contains(e.x, e.y))
    {
        state.flags = state.flags | WidgetStateFlags::Pressed;
        return EventResult::Consumed;
    }
    if (e.kind == EventKind::MouseUp && HasFlag(state.flags, WidgetStateFlags::Pressed))
    {
        state.flags =
            static_cast<WidgetStateFlags>(static_cast<u8>(state.flags) & ~static_cast<u8>(WidgetStateFlags::Pressed));
        if (bounds.Contains(e.x, e.y) && on_click != nullptr)
            on_click();
        return EventResult::Consumed;
    }
    return EventResult::NotInterested;
}

} // namespace duetos::drivers::video::app_widgets
