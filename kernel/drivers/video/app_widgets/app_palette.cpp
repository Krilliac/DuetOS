#include "drivers/video/app_widgets/app_palette.h"

#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video::app_widgets
{

AppPalette AppPaletteFor(u32 body_rgb)
{
    const Theme& t = ThemeCurrent();
    if (ThemeCurrentId() == ThemeId::HighContrast)
    {
        // High Contrast has no glass and no ramp: one strong ink.
        return AppPaletteMakeHighContrast(body_rgb, t.taskbar_accent);
    }
    // `body_rgb` is used as it is. The body of an app window is solid
    // `colour_client` on every theme (WindowDrawInternal), glass themes
    // included, so the role colour an app passes in is the colour already
    // on screen: blending it over the desktop ground first, as was right
    // while the body was translucent, puts the app's own panels a few
    // levels off the body beside them
    // (tests/host/test_app_surface_solid_body.cpp).
    //
    // `aurora_wallpaper` is the palette-level opt-in the theme self-test
    // already pins against the tactility posture, so the app interiors
    // ride it rather than enumerating theme ids (which would go stale
    // the next time a palette lands).
    return AppPaletteMake(body_rgb, t.taskbar_accent, t.accent_peer, t.aurora_wallpaper);
}

void AppStatusBarDraw(u32 x, u32 y, u32 w, u32 h, const AppPalette& p)
{
    if (w == 0 || h == 0)
        return;
    FramebufferFillRect(x, y, w, h, p.wash);
    FramebufferFillRect(x, y, w, 1, p.line);
}

} // namespace duetos::drivers::video::app_widgets
