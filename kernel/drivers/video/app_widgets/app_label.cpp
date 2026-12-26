#include "drivers/video/app_widgets/app_label.h"

#include "drivers/video/chrome_text_layout.h"

namespace duetos::drivers::video::app_widgets
{

void AppLabel::PaintSelf(Compose& /*c*/) const
{
    if (text == nullptr || text[0] == '\0' || bounds.w == 0 || bounds.h == 0)
        return;
    const u32 w = ChromeTextMeasure(role, text, weight);
    // Text wider than the box starts at its left edge, so the beginning is
    // what stays readable; the clip below cuts the rest.
    const u32 tx = (align_left || w >= bounds.w) ? bounds.x : bounds.x + (bounds.w - w) / 2;
    u32 ty = 0;
    if (ChromeTextUsesTtf())
    {
        // Centre the capital band, not the em box: the em box of a 13 px
        // face has 4 empty rows above the capitals, which put every label
        // two rows low and its descenders on the row below.
        ty = ChromeTextCenterY(role, bounds.y, bounds.h);
    }
    else
    {
        // 8x8 cell, exactly as the bitmap themes have always placed it.
        const u32 h = ChromeTextRoleHeight(role);
        ty = bounds.y + (bounds.h > h ? (bounds.h - h) / 2 : 0);
    }
    ChromeTextDrawClippedTo(role, tx, ty, text, fg_rgb, bg_rgb, weight,
                            ChromeTextClip{bounds.x, bounds.y, bounds.w, bounds.h});
}

} // namespace duetos::drivers::video::app_widgets
