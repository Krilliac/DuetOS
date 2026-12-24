#pragma once

#include "mm/reclaim.h"
#include "util/types.h"

/*
 * Aurora desktop backdrop — docs/aurora-theme/README.md §1 "Wallpaper".
 *
 * The design specifies a six-layer stack that the flat per-theme
 * painters in wallpaper.cpp cannot express:
 *
 *   1. linear-gradient(158deg, --bg-2, --bg-1 52%, --bg-0)
 *   2. three radial accent blobs (teal 34% / amber 22% / teal 14%)
 *   3. 60 px hairline grid, radial-masked toward the centre
 *   4. hex-dump band (not painted: it read as stray debug text under
 *      the desktop icons; see Design-Decisions)
 *   5. counter-rotating arcs watermark
 *   6. vignette
 *
 * Layers 1-3 and 6 are static for a given (framebuffer size, palette)
 * pair, and cost ~800 k per-pixel blends to produce. Recomputing them
 * on every DesktopCompose would roughly triple the compose cost, so
 * they are generated once into a full-screen RGB cache and blitted.
 * Layer 5 rotates with the ambient-motion phase and is therefore
 * painted live by wallpaper.cpp, on top of the blit.
 *
 * Context: kernel, compositor thread only (the cache is a plain
 * global with no lock — every caller is already inside the
 * CompositorLock bracket that DesktopCompose holds).
 */

namespace duetos::drivers::video
{

/// Blit the cached Aurora base layers over the whole framebuffer,
/// regenerating the cache first if the framebuffer geometry or the
/// palette changed. Returns false when the layer could not be
/// produced (no framebuffer, or the cache allocation failed) — the
/// caller must then fall back to its flat painter so the desktop
/// never ends up unpainted.
/// `light` selects the design's light-mode token column (README
/// "Light"): a near-white gradient, dark hairlines, and a
/// cooler, weaker vignette.
bool AuroraWallpaperPaint(u32 accent_native, u32 accent_peer, bool light);

/// Restore the cached backdrop into the four corner regions of the
/// rectangle (x, y, w, h) that fall OUTSIDE a `radius` corner arc.
///
/// Primary compositor compositing (`WindowDrawAllOrdered`) captures and
/// restores the true in-progress compose shadow pixels around rounded
/// window corners via `FramebufferCaptureCornerUnderlay` /
/// `FramebufferRestoreCornerUnderlay`, preserving lower windows, icons,
/// gadgets, and shadows behind overlapping rounded corners. This helper
/// shares the exact same `RoundedCornerRowInset` geometry and serves as
/// the direct-mode fallback when the offscreen compose shadow buffer is
/// unavailable.
///
/// No-op when the cache is cold.
void AuroraWallpaperRestoreCorners(u32 x, u32 y, u32 w, u32 h, u32 radius);

/// Drop the cached surface so the next AuroraWallpaperPaint call
/// regenerates it. Called on framebuffer rebind; a palette change is
/// detected automatically from the accent pair.
void AuroraWallpaperInvalidate();

/// Shrinker for mm/reclaim. An invalidated cache keeps its frames for the next
/// paint, which never comes when the new theme has another wallpaper: those
/// frames can be freed. A cache that is on the screen is kept.
u64 AuroraWallpaperUnusedBytes();
u64 AuroraWallpaperShrink(const mm::ReclaimRequest& request);

/// True when the O(1) pre-blurred wallpaper surface cache is populated and
/// valid for the current framebuffer geometry and theme palette.
[[nodiscard]] bool AuroraWallpaperHasPreblurred() noexcept;

/// Sample a single 0x00RRGGBB pixel from the pre-blurred wallpaper cache at
/// `(x, y)` (clamped to cache bounds). Returns 0 when the cache is cold.
[[nodiscard]] u32 AuroraWallpaperPreblurredSample(u32 x, u32 y) noexcept;

/// Composite `[x, x+w) x [y, y+h)` of the O(1) pre-blurred wallpaper surface
/// tinted by `(tint_argb, glass_alpha)` into the active framebuffer / compose
/// shadow buffer. Falls back to `FramebufferBlendFill` if the pre-blurred
/// cache is unavailable. No-op on empty rects or when `!FramebufferAvailable()`.
void AuroraWallpaperBlitPreblurredGlass(u32 x, u32 y, u32 w, u32 h, u32 tint_argb, u8 glass_alpha) noexcept;

} // namespace duetos::drivers::video
