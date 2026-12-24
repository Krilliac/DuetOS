#include "drivers/video/app_widgets/app_scrollbar.h"

#include "drivers/video/app_widgets/app_widget_math.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/ui_metrics.h"

namespace duetos::drivers::video::app_widgets
{

void AppScrollbar::PaintSelf(Compose& /*c*/) const
{
    if (bounds.w == 0 || bounds.h == 0 || content_size == 0)
        return;
    const auto& theme = ThemeCurrent();
    const u32 track_extent = horizontal ? bounds.w : bounds.h;
    const AppScrollbarMetrics m = ComputeAppScrollbarMetrics(track_extent, content_size, viewport_size, scroll_offset);
    if (theme.aurora_wallpaper)
    {
        // The one scrollbar look (scrollbar.h): no track, a pill thumb.
        if (!m.thumb_visible)
            return;
        // The pill keeps the metrics table's minimum length, as
        // ScrollbarThumbH does: a very long list would otherwise leave the
        // 8 px dot of the flat bar.
        u32 thumb_extent = m.thumb_extent;
        u32 thumb_offset = m.thumb_offset;
        const u32 table_min = UiMetrics().scrollbar_thumb_min;
        const u32 min_extent = (table_min < track_extent) ? table_min : track_extent;
        if (thumb_extent < min_extent)
        {
            thumb_extent = min_extent;
            const u32 at = (scroll_offset < m.max_scroll_offset) ? scroll_offset : m.max_scroll_offset;
            thumb_offset = static_cast<u32>((static_cast<u64>(track_extent - thumb_extent) * at) / m.max_scroll_offset);
        }
        ScrollbarVisual visual = ScrollbarVisual::Rest;
        if (HasFlag(state.flags, WidgetStateFlags::Pressed))
            visual = ScrollbarVisual::Dragged;
        else if (HasFlag(state.flags, WidgetStateFlags::Hover))
            visual = ScrollbarVisual::Hover;
        ScrollbarPaintThumb(bounds.x, bounds.y, bounds.w, bounds.h, thumb_offset, thumb_extent, horizontal, visual);
        return;
    }
    // Bitmap themes keep the flat bar they always had.
    FramebufferFillRect(bounds.x, bounds.y, bounds.w, bounds.h, theme.taskbar_bg);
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
