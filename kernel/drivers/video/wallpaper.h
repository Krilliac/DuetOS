#pragma once

#include "drivers/video/theme.h"
#include "util/types.h"

/*
 * Desktop wallpaper backdrop — v0.
 *
 * Painted by `DesktopCompose` between the gradient fill and the
 * first window draw, so a window dragged over the wallpaper
 * occludes it correctly and the next compose restores it.
 *
 * Currently theme-dispatched: each `ThemeId` may define its own
 * pattern, or accept the gradient-only baseline. The first slice
 * ships:
 *
 *   - Classic / Slate10 / Amber : no pattern (matches existing
 *     flat / gradient look bit-for-bit).
 *   - Duet                      : "duet-arcs" — two large
 *     interlocking outlined circles in a teal / amber pair,
 *     approximating the prototype's `--arcs` SVG backdrop.
 *
 * Scope limits intentionally narrow:
 *   - Pixel-aligned, no anti-aliasing. The framebuffer compositor
 *     has no off-screen mask yet.
 *   - No alpha-mask cache, no dirty-rect tracking — every paint
 *     re-runs the full primitive. The Duet duet-arcs paint costs
 *     O(diameter) pixel writes per frame which is trivial.
 *   - No bitmap/SVG loader. Patterns are programmatic. A real
 *     loader is Phase 7+ work.
 *
 * Context: kernel. Called from `DesktopCompose` under
 * `CompositorLock`. Safe no-op when the framebuffer isn't
 * available.
 */

namespace duetos::drivers::video
{

/// True iff `WallpaperPaint` dispatches `id` through the Aurora/Aero
/// full-screen backdrop pipeline (must cover every theme with
/// `Theme::aurora_wallpaper == true` so `DesktopCompose` never leaves
/// the offscreen shadow buffer un-cleared).
[[nodiscard]] constexpr bool WallpaperUsesAuroraBackdrop(ThemeId id) noexcept
{
    switch (id)
    {
    case ThemeId::Duet:
    case ThemeId::DuetLight:
    case ThemeId::DuetBlue:
    case ThemeId::DuetViolet:
    case ThemeId::DuetGreen:
    case ThemeId::DuetClassic:
    case ThemeId::DuetAero:
    case ThemeId::DuetAeroLight:
        return true;
    default:
        return false;
    }
}

/// True iff `id` uses the daylight/light Aurora or Aero backdrop palette.
[[nodiscard]] constexpr bool WallpaperIsLightAurora(ThemeId id) noexcept
{
    return id == ThemeId::DuetLight || id == ThemeId::DuetAeroLight;
}

/// Paint the active theme's wallpaper backdrop over the
/// framebuffer. Caller has already painted the desktop fill /
/// gradient — this layers a pattern on top. `desktop_rgb` is the
/// gradient's mid-tone; the implementation derives darker /
/// lighter shades from it for any "low contrast" pattern strokes.
/// No-op if `!FramebufferAvailable()` or the active theme has no
/// pattern.
void WallpaperPaint(u32 desktop_rgb);

/// One-shot init that parses the embedded wallpaper SVG assets
/// (DuetMark, topo backdrop, syscalls grid) into static SvgImage
/// instances ready for `WallpaperPaint` to consume. Idempotent;
/// safe to call from any boot phase after `FramebufferInit`.
void WallpaperSvgInit();

/// Ambient motion tick. Called at 25 FPS by the win-timer thread
/// (`WinTimerTickerTask`) while `motion=on` (ThemeMotionRequested), and
/// once per boot stage by the splash; a still wallpaper is the default.
/// Advances the motion state (pulse phase, topo drift offset; the arcs are
/// drawn at a fixed angle) and, on a wallpaper that draws those, marks the
/// regions they change as damaged.
///
/// Returns true when the next `WallpaperPaint` would look different, so
/// the caller should recompose. Returns false when nothing visible
/// changed: motion is off (`ThemeEffectiveMotionIntensity() == 0`, an
/// early return with no math and no marks), there is no framebuffer, or
/// the last paint drew the Aurora backdrop, which shows neither motion.
/// Caller holds the compositor lock.
bool WallpaperTick();

/// Boot self-test of the motion phase math: the pulse stays in bounds
/// over one period (sampled every 50 ms) and the topo drift wraps at the
/// screen width. Emits `[wallpaper-motion-selftest] PASS` on success
/// or a FAIL line + ProbeFire on failure. Does NOT actually paint —
/// runs against the inline phase helpers only.
void WallpaperMotionSelfTest();

/// Accessor for the boot umbrella aggregator in main.cpp / boot_bringup.
bool WallpaperMotionSelfTestPassed();

} // namespace duetos::drivers::video
