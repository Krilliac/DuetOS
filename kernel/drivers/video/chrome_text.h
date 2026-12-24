#pragma once

#include "util/types.h"

/*
 * DuetOS chrome text — unified TTF/bitmap dispatcher.
 *
 * Single owner of "render chrome text with the right role under the
 * active theme". Every chrome paint site that previously called
 * FramebufferDrawString / FramebufferDrawStringScaled / TtfDrawString
 * directly migrates to ChromeTextDraw(role, ...) — the dispatch to
 * TTF (Liberation Sans Regular/Bold) or 8x8 bitmap (integer-scaled,
 * with double-paint bold) happens internally based on
 * ThemeCurrent().font_kind + TtfChromeFontGet() / TtfChromeBoldGet()
 * registration state.
 *
 * Five type roles (sizes: ui_metrics.h); mono path (terminal, kernel
 * shell, hex viewer) stays on the bitmap font intentionally and does
 * NOT route through this API.
 *
 * Scope limits:
 *   - GUI chrome only; mono paths route directly to FramebufferDrawString.
 *   - Callers pass whole pixel positions. Inside a string the TTF pen is
 *     fractional (1/64 px, kerned) and a glyph is placed to a quarter pixel.
 *   - Regular + Bold only; italic / additional weights are YAGNI for v0.
 *   - No bidi / RTL / no HiDPI scaling. (TTF glyphs are cached below this
 *     API, in ttf_raster.cpp.)
 *
 * See docs/superpowers/specs/2026-05-24-duetos-pass-c-design.md.
 */

namespace duetos::drivers::video
{

enum class ChromeTextRole : u8
{
    Display = 0, // ~72 px TTF / scale 8 bitmap — hero numerals (clock, hero metrics)
    Title = 1,   // ~16 px TTF / scale 2 bitmap — window titlebars, modal titles, card name
    Body = 2,    // ~13 px TTF / scale 1 bitmap — menu rows, button labels, dialog text
    Caption = 3, // ~11 px TTF / scale 1 bitmap — hints, status, tooltips, timestamps
    Heading = 4, // ~16 px TTF / scale 2 bitmap — the one heading of a view (drawn Bold)
};

/// Number of roles; they are 0 .. kChromeTextRoleCount - 1.
inline constexpr u32 kChromeTextRoleCount = 5;

/// A pixel rectangle text is allowed to touch.
struct ChromeTextClip
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
};

enum class ChromeTextWeight : u8
{
    Regular = 0,
    Bold = 1, // TTF: Liberation Sans Bold (if loaded). Bitmap: double-paint with 1px x-offset.
};

/// Draw chrome text at (x, y). Dispatches internally based on the
/// active theme's font_kind and the registered chrome fonts.
/// Caller holds compositor lock. No-op if text is null/empty or the
/// framebuffer is unavailable.
void ChromeTextDraw(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg,
                    ChromeTextWeight weight = ChromeTextWeight::Regular);

/// ChromeTextDraw that touches no pixel outside `clip`: glyph rows and
/// columns beyond it are cut. For text in a band that may be shorter than
/// the line (status strips) or narrower than the string. The 8x8 bitmap path
/// draws the whole cells that end inside the clip's right edge and leaves the
/// rest out; it does not cut rows or the left side.
/// Same context as ChromeTextDraw.
void ChromeTextDrawClippedTo(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg,
                             ChromeTextWeight weight, const ChromeTextClip& clip);

/// Pixel width the string occupies at the role and weight under the active
/// theme. TTF measurement uses the same regular/bold face that Draw selects;
/// bitmap measurement returns strlen * scale * 8. Returns 0 for null/empty
/// text.
u32 ChromeTextMeasure(ChromeTextRole role, const char* text, ChromeTextWeight weight = ChromeTextWeight::Regular);

/// Pixel height for the role under the active theme: the TrueType em size
/// from the UI metrics table (ui_metrics.h, `UiTextMetrics()`: the step-0
/// sizes on every screen for now), or the 8x8 cell times the role's scale.
u32 ChromeTextRoleHeight(ChromeTextRole role);

/// Boot-time self-test: validates role pixel sizes match the design
/// table, dispatch returns the right path per font_kind, and Measure
/// is deterministic. Emits `[chrome-text-selftest] PASS` on success
/// or a FAIL line + KBP_PROBE_V on failure.
void ChromeTextSelfTest();

/// Accessor for the Pass C umbrella aggregator.
bool ChromeTextSelfTestPassed();

} // namespace duetos::drivers::video
