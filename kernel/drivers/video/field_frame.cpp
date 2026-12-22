#include "drivers/video/field_frame.h"

#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

namespace duetos::drivers::video
{

namespace
{

// True when WindowPaintFocusGlow would draw something on this theme. Kept
// next to the radius so the two cannot disagree.
bool ThemeDrawsFocusRing(const Theme& theme)
{
    return ThemeTactilityEffective() && theme.focus_glow_colour != 0U;
}

// Corner radius a field drawn now gets: the theme's window radius when the
// theme draws a focus ring, else 0.
u32 FieldFrameRadius()
{
    const Theme& theme = ThemeCurrent();
    return ThemeDrawsFocusRing(theme) ? theme.window_radius : 0U;
}

} // namespace

void FieldFramePaint(u32 x, u32 y, u32 w, u32 h, const FieldFrameColours& colours, bool focused)
{
    if (w == 0U || h == 0U)
    {
        return;
    }
    const bool ring = ThemeDrawsFocusRing(ThemeCurrent());
    const u32 radius = FieldFrameRadius();
    // A radius of 0 or 1 is a square corner to the round-rect primitives.
    const bool rounded = radius > 1U;

    if (rounded)
    {
        FramebufferFillRoundRect(x, y, w, h, radius, colours.body);
    }
    else
    {
        FramebufferFillRect(x, y, w, h, colours.body);
    }

    if (focused)
    {
        if (ring)
        {
            WindowPaintFocusGlow(x, y, w, h, /*is_pe_window=*/false);
        }
        else
        {
            FramebufferDrawRect(x, y, w, h, colours.focus, 2U);
        }
        return;
    }
    if (rounded)
    {
        FramebufferDrawRoundRect(x, y, w, h, radius, colours.border);
    }
    else
    {
        FramebufferDrawRect(x, y, w, h, colours.border, 1U);
    }
}

} // namespace duetos::drivers::video
