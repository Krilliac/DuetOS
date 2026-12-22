#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video::app_widgets
{

void AppToolbar::PaintSelf(Compose& /*c*/) const
{
    if (bounds.w == 0 || bounds.h == 0)
        return;
    const auto& theme = ThemeCurrent();
    const u32 bg = (bg_rgb == 0) ? theme.taskbar_bg : bg_rgb;
    // A bar inside a window casts no shadow: a soft shadow paints only
    // outside the rect it is given, so one here darkened the title bar
    // above the toolbar and the app body below it.
    FramebufferFillRect(bounds.x, bounds.y, bounds.w, bounds.h, bg);
    // The bar ends in a hairline, never in the accent. Glass themes use the
    // app palette's line (Duet Aero's window_border is its accent); bitmap
    // themes keep window_border.
    const u32 rule = theme.aurora_wallpaper ? AppPaletteFor(theme.role_client[0]).line : theme.window_border;
    FramebufferFillRect(bounds.x, bounds.y + bounds.h - 1, bounds.w, 1, rule);
}

} // namespace duetos::drivers::video::app_widgets
