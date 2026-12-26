#pragma once

#include "drivers/video/blend_math.h"
#include "util/types.h"

/*
 * Aurora app-interior palette — docs/aurora-theme/IMPLEMENTATION.md §8.
 *
 * The shell chrome (window frame, taskbar island, wallpaper) already
 * speaks the Aurora vocabulary. The app *interiors* did not: every
 * in-kernel app baked its own saturated RGB literals (a red calculator
 * key, cyan file-list headers, green-on-black process rows), so a
 * screenshot read as "same desktop, different applications".
 *
 * This header is the one place that turns the design's token names
 * into concrete 0x00RRGGBB values. Two rules keep it honest:
 *
 *   1. **Opt-in.** `AppPalette::aurora` is false for every palette that
 *      opts out of the glass vocabulary (Classic / Slate10 / Amber /
 *      DuetClassic / HighContrast). Those themes must keep the exact
 *      look they had before this file existed, so an app that restyles
 *      picks `aurora ? pal.<token> : <its historical literal>`.
 *      The `ThemeSelfTest` Aurora invariants already pin the
 *      flat-theme opt-out; this API rides that same gate rather than
 *      re-deriving a theme whitelist (which would rot the next time a
 *      palette is added).
 *
 *   2. **Relative to the surface it paints on.** The framebuffer has no
 *      per-pixel alpha and `FramebufferDrawString` stamps an opaque
 *      background cell behind every glyph, so a row wash cannot be a
 *      live blend — it has to be resolved to an opaque colour up front.
 *      `AppPaletteFor(body)` does that: every surface token is the
 *      design's rgba() composited over the app's own client fill, and
 *      the ink ramp flips when that fill is light (Notes' cream paper,
 *      the whole DuetLight family) so dark-on-light still reads.
 *
 * The math lives in `AppPaletteMake` — constexpr, kernel-free, and
 * covered by tests/host/test_app_palette.cpp. `AppPaletteFor` is the
 * thin kernel wrapper that samples the live theme.
 */

namespace duetos::drivers::video::app_widgets
{

/// Resolved app-interior colours. Every field is an opaque
/// 0x00RRGGBB ready to hand to FramebufferFillRect / DrawString.
struct AppPalette
{
    /// True iff the active theme opts into the Aurora vocabulary.
    /// False means "paint what you painted before" — see AppPick.
    bool aurora;

    /// True for the High Contrast theme's row: every text level is the
    /// full-strength ink (at least 7:1 on the body), rules are solid ink,
    /// and nothing is told apart by a faint wash. `aurora` is false with
    /// it; an app that has a High Contrast look branches on this first.
    bool high_contrast;

    /// The client fill the rest of the tokens were resolved against.
    u32 body;

    u32 ink;   // primary content text        (--ink)
    u32 ink_2; // secondary / values          (--ink-2)
    u32 ink_3; // muted labels, units, tags   (--ink-3)

    u32 recess; // sunken content pane        (--recess)
    u32 wash;   // zebra row / raised control (--glass-3)
    u32 line;   // hairline rule              (--line)
    u32 sel;    // selected row fill          (accent 14 %)

    u32 accent;      // native ABI channel
    u32 accent_peer; // Win32 PE peer channel
    u32 danger;      // --danger #ff5f57
};

/// Design tokens, dark mode (README "Design tokens").
inline constexpr u32 kAppInkDark = 0x00EEF3F9;
inline constexpr u32 kAppInk2Dark = 0x00A7B3C2;
// Muted ink is what 11 px captions, units and column heads are drawn in, so
// it has to reach 4.5:1 on every client fill a theme ships and on what an
// app lays over that fill: the wash, the recess and the selected row. The
// design's first value (0x68737F) was 3.6 to 4.1:1 on the dark fills, the
// second (0x8A96A4) 4.4:1 on a selected row of Duet. This one is 4.5 or
// better on all of them and still clearly dimmer than ink-2.
inline constexpr u32 kAppInk3Dark = 0x008D99A7;
/// ...and light mode, for a cream / near-white client fill.
inline constexpr u32 kAppInkLight = 0x00111A24;
inline constexpr u32 kAppInk2Light = 0x004B5765;
// Was 0x7B8794 (3.0 to 3.5:1 on the light fills), then 0x5C6876, which
// reached 4.5:1 on the fills but 3.95 to 4.4:1 on the washes, recesses and
// selected rows of the light themes. This is 4.6:1 on the worst of those
// (the selected row over Duet Light's darkest client fill) and 5.9:1 on
// the plain fill. That leaves it close to ink-2 (6.6:1): on a light theme
// there is little room between "readable" and "secondary".
inline constexpr u32 kAppInk3Light = 0x00525E6B;

inline constexpr u32 kAppDanger = 0x00FF5F57;

/// Rec. 601 luma, 0..255. Used only to decide whether a surface is
/// light enough to need the inverted ink ramp.
constexpr u32 AppLuma(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFU;
    const u32 g = (rgb >> 8) & 0xFFU;
    const u32 b = rgb & 0xFFU;
    return (r * 77U + g * 150U + b * 29U) >> 8U;
}

/// Resolve the Aurora token set against `body`. Pure — no kernel
/// state, so the hosted test can exercise it directly.
///
/// `accent_peer` of 0 means "this palette has no second channel";
/// it then collapses onto `accent` exactly as the taskbar and
/// wallpaper painters already do.
constexpr AppPalette AppPaletteMake(u32 body, u32 accent, u32 accent_peer, bool aurora)
{
    const bool light = AppLuma(body) > 128U;

    // The wash / hairline overlays are white on a dark surface and the
    // design's cool near-black on a light one, so a zebra row reads as
    // "slightly raised" in both modes instead of vanishing.
    const u32 overlay = light ? 0x00091426U : 0x00FFFFFFU;
    // --recess is a deep tint, not a white wash: the same near-black in
    // both modes, just at a lower alpha over a light surface.
    const u32 recess_tint = light ? 0x00091426U : 0x0004070BU;
    const u8 recess_alpha = light ? static_cast<u8>(12U) : static_cast<u8>(107U); // .045 / .42

    AppPalette p{};
    p.aurora = aurora;
    p.high_contrast = false;
    p.body = body & 0x00FFFFFFU;
    p.ink = light ? kAppInkLight : kAppInkDark;
    p.ink_2 = light ? kAppInk2Light : kAppInk2Dark;
    p.ink_3 = light ? kAppInk3Light : kAppInk3Dark;
    p.recess = BlendOver(p.body, recess_tint, recess_alpha);
    p.wash = BlendOver(p.body, overlay, 15U); // --glass-3 .06
    p.line = BlendOver(p.body, overlay, 26U); // --line .10
    p.sel = BlendOver(p.body, accent, 36U);   // accent 14 %
    p.accent = accent & 0x00FFFFFFU;
    p.accent_peer = (accent_peer == 0) ? (accent & 0x00FFFFFFU) : (accent_peer & 0x00FFFFFFU);
    p.danger = kAppDanger;
    return p;
}

/// The High Contrast row for a client fill `body`: black-or-white ink by the
/// fill's luma at every level (21:1 on the shipped black fill), the muted
/// level a light grey that still clears 7:1, solid ink hairlines, and the
/// selection as an accent wash the ink still reads on at 7:1.
constexpr AppPalette AppPaletteMakeHighContrast(u32 body, u32 accent)
{
    const bool light = AppLuma(body) > 128U;
    AppPalette p{};
    p.aurora = false;
    p.high_contrast = true;
    p.body = body & 0x00FFFFFFU;
    p.ink = light ? 0x00000000U : 0x00FFFFFFU;
    p.ink_2 = p.ink;
    p.ink_3 = light ? 0x00303030U : 0x00D0D0D0U;
    p.recess = p.body;
    p.wash = p.body;
    p.line = p.ink;
    // A wash of the accent, not the accent itself: the row's text stays
    // the body's ink, and white on the theme's yellow would be 1.07:1.
    p.sel = BlendOver(p.body, accent, 72U);
    p.accent = accent & 0x00FFFFFFU;
    p.accent_peer = accent & 0x00FFFFFFU;
    p.danger = kAppDanger;
    return p;
}

/// Live palette for an app whose client area is filled with `body`.
/// Samples the active theme's accent pair and Aurora opt-in.
AppPalette AppPaletteFor(u32 body_rgb);

/// Paint an app's bottom status strip: a `wash` band with a 1 px
/// `line` hairline along its top edge. Files, Task Manager and the
/// kernel-log viewer all carry one; the hairline is what stops the
/// strip reading as a second, detached window.
///
/// No-ops when `w` or `h` is 0. Caller holds the compositor lock.
void AppStatusBarDraw(u32 x, u32 y, u32 w, u32 h, const AppPalette& p);

} // namespace duetos::drivers::video::app_widgets
