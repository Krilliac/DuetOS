#pragma once

#include "util/types.h"

/*
 * DuetOS boot splash: owns the screen from FramebufferInit to LoginStart.
 *
 * Over the active theme's wallpaper (WallpaperPaint) it draws, centred:
 * the Duet mark (two interlocking rings in the theme's two accents), a thin
 * rounded progress bar that fills one step per boot phase, and under it the
 * phase caption in the theme's muted ink. SplashAdvancePhase repaints the
 * wallpaper and then these three, so nothing is ever cleared with a flat
 * fill; SplashDismiss repaints the wallpaper alone, which leaves exactly
 * the backdrop the login screen paints over.
 *
 * Scope limits:
 *   - GUI-only. LoginMode::Tty skips this entirely.
 *   - Painted under the compositor lock. No allocation.
 *   - Needs no font: before the chrome faces are registered the caption is
 *     the 8x8 ROM font drawn without a background cell. The mark is drawn
 *     with the arc primitive, so it does not wait for the SVG set either.
 *   - No fade; wallpaper continuity is the transition.
 */
namespace duetos::drivers::video
{

/// How many times a boot calls SplashAdvancePhase (kernel/core/
/// boot_bringup.cpp). The bar is full at the last one; a boot that reports
/// more phases just stays full.
inline constexpr u32 kSplashPhaseCount = 6;

/// Bar fill after `phases_done` phases, 0..1000. Never decreases.
[[nodiscard]] constexpr u32 SplashProgressPermille(u32 phases_done) noexcept
{
    return (phases_done >= kSplashPhaseCount) ? 1000U : (phases_done * 1000U) / kSplashPhaseCount;
}

/// Where the splash draws, for a framebuffer of the given size.
struct SplashLayout
{
    bool show_mark; // false on a screen too small for mark and bar
    u32 mark_cx;    // midpoint between the two rings
    u32 mark_cy;
    u32 ring_radius;
    u32 ring_offset; // each ring's centre is this far left / right of mark_cx
    u32 ring_stroke;
    u32 bar_x;
    u32 bar_y;
    u32 bar_w;
    u32 bar_h;
    u32 caption_y; // top of the caption band
    u32 caption_h;
};

[[nodiscard]] constexpr SplashLayout SplashLayoutFor(u32 fb_w, u32 fb_h) noexcept
{
    SplashLayout l{};
    l.caption_h = 20;
    if (fb_w < 320U || fb_h < 240U)
    {
        // Caption only, near the bottom.
        l.show_mark = false;
        l.caption_y = (fb_h > l.caption_h + 8U) ? fb_h - l.caption_h - 8U : 0U;
        return l;
    }
    l.show_mark = true;
    u32 radius = fb_h / 16U;
    radius = (radius < 24U) ? 24U : ((radius > 64U) ? 64U : radius);
    l.ring_radius = radius;
    l.ring_offset = (radius * 5U) / 9U;
    l.ring_stroke = (radius / 12U < 2U) ? 2U : radius / 12U;
    l.mark_cx = fb_w / 2U;
    l.mark_cy = (fb_h * 2U) / 5U;
    u32 bar_w = fb_w / 4U;
    bar_w = (bar_w < 160U) ? 160U : ((bar_w > 320U) ? 320U : bar_w);
    l.bar_w = bar_w & ~3U;
    l.bar_h = 4;
    l.bar_x = (fb_w - l.bar_w) / 2U;
    l.bar_y = l.mark_cy + radius + 40U;
    l.caption_y = l.bar_y + l.bar_h + 12U;
    return l;
}

/// Paint the backdrop, the mark and the empty progress bar. Must be
/// called after FramebufferInit() and before any SplashAdvancePhase().
/// Idempotent — re-call is a no-op. Caller holds compositor lock.
void SplashInit();

/// One boot phase finished: repaint the splash with `name` as the caption
/// and the bar one step further. Called from boot_bringup.cpp.
/// No-op if SplashInit was not called or SplashDismiss was already
/// called. Caller holds compositor lock.
void SplashAdvancePhase(const char* name);

/// Per-frame motion tick. Currently just forwards to WallpaperTick()
/// (splash motion = wallpaper motion). Caller holds compositor lock.
void SplashTick();

/// Take mark, bar and caption off the screen by repainting the wallpaper,
/// so the next painter (LoginStart(LoginMode::Gui)) starts from a clean
/// backdrop. Idempotent.
/// Caller holds compositor lock.
void SplashDismiss();

/// Boot-time self-test: paint -> advance -> dismiss invariants.
/// Emits `[splash-selftest] PASS` on success or FAIL + ProbeFire.
void SplashSelfTest();

/// Accessor for the boot umbrella aggregator.
bool SplashSelfTestPassed();

} // namespace duetos::drivers::video
