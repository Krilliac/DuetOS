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
 * pair, and cost ~800 k per-pixel blends to produce, so they are
 * generated once into a full-screen picture and blitted. Layer 5 is
 * painted by wallpaper.cpp on top of the blit.
 *
 * WHO BUILDS
 *   A paint that finds no matching picture asks the builder task for one
 *   and goes on with the old picture. The builder renders into new
 *   memory on all cores (sched::ParallelRows) without the CompositorLock,
 *   swaps the picture in under the lock and has the desktop composed
 *   again. The blurred copy is built the same way, and only once a glass
 *   surface has asked for it. Before the builder runs (boot) the first
 *   paint builds in place.
 *
 * MEMORY
 *   Up to two full-screen pictures. They are released three seconds after
 *   the desktop started to show another wallpaper.
 *
 * Context: every function needs the CompositorLock (or boot) unless it
 * says otherwise.
 */

namespace duetos::drivers::video
{

/// Paint the Aurora base layers over the whole framebuffer. When the size or
/// the palette changed, a new picture is requested and the old one (or, if it
/// has another size, a gradient of the palette's base colours) is painted
/// until it is ready. Returns false when there is no framebuffer or no memory
/// for the picture: the caller must then fall back to its flat painter so the
/// desktop never ends up unpainted.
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

/// The desktop shows another wallpaper. After a grace period the builder
/// releases both pictures.
void AuroraWallpaperNotUsed();

/// Free the pictures now if AuroraWallpaperNotUsed was the last word. Returns
/// the bytes freed, 0 when they are in use or the CompositorLock is taken. For
/// the builder and for a memory shrinker. Call it without the CompositorLock:
/// it try-locks it itself and frees after dropping it.
u64 AuroraWallpaperReleaseUnused();

/// The two halves of the mm/reclaim shrinker around AuroraWallpaperReleaseUnused:
/// an estimate of what it would free now, and the release itself. A picture that
/// is on the screen is kept. Deferred compositor work (heap frees, wakes, sound
/// cues) waits for the next ordinary CompositorUnlock.
u64 AuroraWallpaperUnusedBytes();
u64 AuroraWallpaperShrink(const mm::ReclaimRequest& request);

/// One round of the builder: release, or build and publish what is asked for.
/// `*published` is true when the desktop must be composed again. Returns the
/// ticks after which it wants another round, 0 for "when asked". Takes the
/// CompositorLock itself, never while it renders.
u64 AuroraWallpaperBuildStep(bool* published);

/// Kernel task (`wallpaper-build`) around AuroraWallpaperBuildStep. Start it
/// once, after sched::SystemWorkPoolInit.
void AuroraWallpaperBuilderTask(void*);

/// True when the pre-blurred copy of the picture on screen is ready. Asking is
/// what gets it built, so call it only from a surface that would use it.
[[nodiscard]] bool AuroraWallpaperHasPreblurred() noexcept;

/// Sample a single 0x00RRGGBB pixel from the pre-blurred wallpaper cache at
/// `(x, y)` (clamped to cache bounds). Returns 0 when the cache is cold.
[[nodiscard]] u32 AuroraWallpaperPreblurredSample(u32 x, u32 y) noexcept;

/// Composite `[x, x+w) x [y, y+h)` of the O(1) pre-blurred wallpaper surface
/// tinted by `(tint_argb, glass_alpha)` into the active framebuffer / compose
/// shadow buffer. With `corner_radius` the pixels outside the four corner arcs
/// stay as they are (same arcs as `FramebufferDrawRoundRect`). Falls back to
/// `FramebufferBlendRoundRect` if the pre-blurred cache is unavailable. No-op
/// on empty rects or when `!FramebufferAvailable()`.
void AuroraWallpaperBlitPreblurredGlass(u32 x, u32 y, u32 w, u32 h, u32 tint_argb, u8 glass_alpha,
                                        u32 corner_radius = 0u) noexcept;

} // namespace duetos::drivers::video
