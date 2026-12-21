#pragma once

#include "drivers/video/backdrop_blur.h"
#include "util/types.h"

/*
 * Geometry of the island taskbar's surface treatment: where the gloss wash
 * and the sheen hairline may paint, and how the drop shadow is shaped.
 *
 * The island is a rounded rect. Anything laid over it has to follow the
 * same corner arc the fill uses (RoundedCornerRowInset), or it shows as a
 * square strip poking out of a round surface: the gloss band used to start
 * a full radius in from each end, and the "lift" shadow was a 6 px
 * rectangle above the bar's bounding box.
 *
 * Pure (backdrop_blur.h's corner math only) so TaskbarRedraw and
 * tests/host/test_shell_chrome_layout.cpp share one definition.
 */

namespace duetos::drivers::video
{

/// Shadow bloom around the island, in pixels, and the share of the theme's
/// active-window shadow opacity it uses (num / den). The dock is a small
/// resting surface: a tighter, lighter shadow than a window's.
inline constexpr u32 kTaskbarIslandShadowBloom = 14u;
inline constexpr u32 kTaskbarIslandShadowOpacityNum = 2u;
inline constexpr u32 kTaskbarIslandShadowOpacityDen = 3u;

struct TaskbarIslandSpan
{
    u32 x_inset; // pixels in from the island's left edge
    u32 width;   // 0 = nothing to paint on this row
};

/// The run of pixels on row `row` (0 = the island's top row) that lies
/// inside the island's rounded outline and inside its 1 px border, for an
/// island `bar_w` x `bar_h` with corner radius `radius`. Rows past the top
/// corner arcs span the full inner width.
[[nodiscard]] constexpr TaskbarIslandSpan TaskbarIslandInnerSpan(u32 bar_w, u32 bar_h, u32 radius, u32 row) noexcept
{
    if (bar_w < 3u || row >= bar_h)
    {
        return {0u, 0u};
    }
    const u32 r = RoundedCornerClampRadius(bar_w, bar_h, radius);
    // +1: keep off the border pixel that outlines the fill.
    const u32 inset = RoundedCornerRowInset(r, row) + 1u;
    if (bar_w <= 2u * inset)
    {
        return {0u, 0u};
    }
    return {inset, bar_w - 2u * inset};
}

/// White-wash alpha of the gloss dome on row `row` of an island `bar_h`
/// tall, for a theme gloss strength `gloss` (0..255). Design tokens
/// (`--gloss-strong`): full strength at the top edge, down to a fifth at
/// 44 % of the height, gone by 52 %. Never increases with `row`.
[[nodiscard]] constexpr u32 TaskbarIslandGlossAlpha(u32 gloss, u32 bar_h, u32 row) noexcept
{
    if (bar_h == 0u || gloss == 0u)
    {
        return 0u;
    }
    const u32 knee = (bar_h * 44u) / 100u;
    const u32 end = (bar_h * 52u + 99u) / 100u;
    const u32 low = gloss / 5u;
    if (row < knee)
    {
        return gloss - ((gloss - low) * row) / ((knee == 0u) ? 1u : knee);
    }
    if (row >= end)
    {
        return 0u;
    }
    return (low * (end - row)) / (end - knee);
}

} // namespace duetos::drivers::video
