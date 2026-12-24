#include "drivers/video/ui_metrics.h"

#include "drivers/video/framebuffer.h"

namespace duetos::drivers::video
{

const UiMetricsRow& UiMetrics() noexcept
{
    // No framebuffer reports width 0, which is the small row.
    return UiMetricsForWidth(FramebufferGet().width);
}

const UiMetricsRow& UiTextMetrics() noexcept
{
    return UiTextMetricsForWidth(FramebufferGet().width);
}

} // namespace duetos::drivers::video
