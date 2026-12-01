#include "drivers/video/app_widgets/app_scrollbar.h"

#include "drivers/video/app_widgets/app_widget_math.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video::app_widgets
{

void AppScrollbar::PaintSelf(Compose& /*c*/) const
{
    if (bounds.w == 0 || bounds.h == 0 || content_size == 0)
        return;
    const auto& theme = ThemeCurrent();
    FramebufferFillRect(bounds.x, bounds.y, bounds.w, bounds.h, theme.taskbar_bg);
    const u32 track_extent = horizontal ? bounds.w : bounds.h;
    const AppScrollbarMetrics m = ComputeAppScrollbarMetrics(track_extent, content_size, viewport_size, scroll_offset);
    if (!m.thumb_visible)
        return;
    if (horizontal)
        FramebufferFillRect(bounds.x + m.thumb_offset, bounds.y, m.thumb_extent, bounds.h, theme.role_title[0]);
    else
        FramebufferFillRect(bounds.x, bounds.y + m.thumb_offset, bounds.w, m.thumb_extent, theme.role_title[0]);
}

EventResult AppScrollbar::OnEventSelf(const Event& e)
{
    if (e.kind == EventKind::MouseDown && bounds.Contains(e.x, e.y))
    {
        const u32 click_pos = horizontal ? (e.x - bounds.x) : (e.y - bounds.y);
        const u32 track_extent = horizontal ? bounds.w : bounds.h;
        if (track_extent == 0)
            return EventResult::Consumed;
        const u32 new_offset = ComputeAppScrollbarClickOffset(click_pos, track_extent, content_size, viewport_size);
        scroll_offset = new_offset;
        if (on_scroll != nullptr)
            on_scroll(new_offset);
        return EventResult::Consumed;
    }
    return EventResult::NotInterested;
}

} // namespace duetos::drivers::video::app_widgets
