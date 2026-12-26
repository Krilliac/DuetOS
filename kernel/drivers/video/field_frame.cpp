#include "drivers/video/field_frame.h"

#include "drivers/video/dialog.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

namespace duetos::drivers::video
{

namespace
{

struct FrameStyle
{
    bool ring;
    u32 radius;
};

// Match WindowPaintFocusGlow even at rest, so focus never changes the shape.
FrameStyle CurrentFrameStyle(u32 fallback_radius)
{
    const Theme& theme = ThemeCurrent();
    const bool ring = ThemeTactilityEffective() && theme.focus_glow_colour != 0U;
    return {ring, ring ? theme.window_radius : fallback_radius};
}

} // namespace

void FieldFramePaint(u32 x, u32 y, u32 w, u32 h, const FieldFrameColours& colours, bool focused)
{
    if (w == 0U || h == 0U)
    {
        return;
    }
    const auto [ring, radius] = CurrentFrameStyle(0U);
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

void DialogControlFramePaint(const DialogRect& r, u32 fill, u32 border, bool highlighted)
{
    const auto [ring, radius] = CurrentFrameStyle(6U);
    if (highlighted && ring)
    {
        WindowPaintFocusGlow(r.x, r.y, r.w, r.h, false);
    }
    FramebufferFillRoundRect(r.x, r.y, r.w, r.h, radius, fill);
    FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, radius, border);
}

} // namespace duetos::drivers::video
