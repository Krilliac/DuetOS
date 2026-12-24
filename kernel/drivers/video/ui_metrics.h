#pragma once

#include "drivers/video/blend_math.h"
#include "drivers/video/theme.h"
#include "util/types.h"

/*
 * DuetOS UI metrics and colour roles: the one table of sizes and the one
 * set of named colours every shell surface and app draws from.
 *
 * Sizes. `UiMetrics()` returns one of two constexpr rows, chosen from the
 * live framebuffer width: step 0 below 1600 px (1024x768, 1280x800), step 1
 * from 1600 px (1920x1080). 1280x800 is step 0 with more room, never bigger
 * type. Nothing outside this header hard-codes a control height, a padding
 * or a text size; `ChromeTextRoleHeight` reads the text sizes from here
 * (through `UiTextMetrics()`, which stays on step 0 for now: see
 * `kUiTextFollowsStep`).
 *
 * Colours. A theme stores its palette (theme.h); the helpers below derive
 * the roles a control needs from it, so a control never picks a literal:
 *   ink          theme.banner_fg, the text colour on the theme's surfaces
 *   muted        ink at alpha 166 over the surface (secondary text)
 *   disabled     ink at alpha 96 over the surface
 *   border_strong ink at alpha 128 over the surface: an outline a person
 *                has to find (field, checkbox, slider track, scroll thumb)
 *   accent_text  the accent where it is text, an icon or a focus ring; the
 *                theme's own accent unless that is too weak on its surface
 *   accent_fill  what a filled (primary) button is filled with
 *   on_accent    the text colour on an accent fill
 * and the state washes (hover, pressed, selected) are the accent at a fixed
 * alpha over the surface. All of it is integer math on 0x00RRGGBB values.
 *
 * Everything here is constexpr and state-free except `UiMetrics()` and
 * `UiTextMetrics()`, which read the framebuffer width (any context; no
 * lock, no allocation).
 */

namespace duetos::drivers::video
{

struct UiMetricsRow
{
    // Text sizes in pixels (TrueType em height), by ChromeTextRole.
    u32 text_display;
    u32 text_heading;
    u32 text_title;
    u32 text_body;
    u32 text_caption;

    // Spacing. Every distance is a multiple of `grid`.
    u32 grid;
    u32 pad_surface;   // edge of a window, panel or card to its content
    u32 pad_control_x; // edge of a control to its label
    u32 gap;           // between neighbouring controls

    // Control heights.
    u32 control_h;         // button, text field, tab
    u32 control_h_compact; // dense toolbars
    u32 row_h_menu;
    u32 row_h_list;
    u32 search_field_h;

    // Shell bars.
    u32 title_bar_h;
    u32 dock_h;
    u32 top_strip_h;

    // Icons.
    u32 icon_sm;
    u32 icon_md;
    u32 icon_lg;

    // Scrollbars: the lane's width, the pill inside it, its shortest length.
    u32 scrollbar_w;
    u32 scrollbar_thumb_w;
    u32 scrollbar_thumb_min;
};

inline constexpr UiMetricsRow kUiMetricsRows[2] = {
    {
        .text_display = 72,
        .text_heading = 16,
        .text_title = 13,
        .text_body = 13,
        .text_caption = 11,
        .grid = 4,
        .pad_surface = 16,
        .pad_control_x = 12,
        .gap = 8,
        .control_h = 28,
        .control_h_compact = 24,
        .row_h_menu = 28,
        .row_h_list = 32,
        .search_field_h = 36,
        .title_bar_h = 30,
        .dock_h = 44,
        .top_strip_h = 26,
        .icon_sm = 16,
        .icon_md = 20,
        .icon_lg = 32,
        .scrollbar_w = 10,
        .scrollbar_thumb_w = 6,
        .scrollbar_thumb_min = 24,
    },
    {
        .text_display = 72,
        .text_heading = 18,
        .text_title = 14,
        .text_body = 14,
        .text_caption = 12,
        .grid = 4,
        .pad_surface = 20,
        .pad_control_x = 12,
        .gap = 8,
        .control_h = 32,
        .control_h_compact = 28,
        .row_h_menu = 32,
        .row_h_list = 36,
        .search_field_h = 40,
        .title_bar_h = 34,
        .dock_h = 48,
        .top_strip_h = 28,
        .icon_sm = 20,
        .icon_md = 24,
        .icon_lg = 40,
        .scrollbar_w = 12,
        .scrollbar_thumb_w = 8,
        .scrollbar_thumb_min = 32,
    },
};

/// Framebuffer width from which the larger row applies.
inline constexpr u32 kUiMetricsStep1MinWidth = 1600;

[[nodiscard]] constexpr u32 UiMetricsStepForWidth(u32 fb_width) noexcept
{
    return (fb_width >= kUiMetricsStep1MinWidth) ? 1U : 0U;
}

[[nodiscard]] constexpr const UiMetricsRow& UiMetricsForWidth(u32 fb_width) noexcept
{
    return kUiMetricsRows[UiMetricsStepForWidth(fb_width)];
}

/// The row for the live framebuffer (step 0 when there is none). Follows a
/// runtime resolution change by itself: it reads the width on every call.
[[nodiscard]] const UiMetricsRow& UiMetrics() noexcept;

/// Whether the text roles take their size from the live step. Off: text is
/// drawn at the step-0 sizes on every screen.
// GAP: the step-1 text sizes (14 / 12 px from 1600 px wide) are in the table
// but not applied. Settings, About and System Monitor stack body lines 12 px
// apart and most apps have row heights of their own, so 14 px text printed
// their lines into each other at 1920x1080 -- turn this on once the app
// layouts take their line pitch from ChromeTextRoleHeight / this table.
inline constexpr bool kUiTextFollowsStep = false;

/// The row the text roles are sized from at framebuffer width `fb_width`.
[[nodiscard]] constexpr const UiMetricsRow& UiTextMetricsForWidth(u32 fb_width) noexcept
{
    return kUiMetricsRows[kUiTextFollowsStep ? UiMetricsStepForWidth(fb_width) : 0U];
}

/// The row the text roles are sized from on the live framebuffer; what
/// `ChromeTextRoleHeight` reads. Same context as `UiMetrics()`.
[[nodiscard]] const UiMetricsRow& UiTextMetrics() noexcept;

// ---- states -------------------------------------------------------------

inline constexpr u8 kUiHoverAlpha = 32;    // accent over the surface
inline constexpr u8 kUiPressedAlpha = 56;  // accent over the surface
inline constexpr u8 kUiSelectedAlpha = 72; // accent over the surface
inline constexpr u8 kUiMutedAlpha = 166;   // ink over the surface, no lower
inline constexpr u8 kUiDisabledAlpha = 96; // ink over the surface
inline constexpr u8 kUiBorderStrongAlpha = 128;
inline constexpr u8 kUiScrollThumbAlpha = 140; // 3:1 on the zebra rows of the light themes too

/// Corner radius of a control and of its hover pill.
inline constexpr u32 kUiControlRadius = 6;
/// Width of the accent bar on the leading edge of a selected row.
inline constexpr u32 kUiSelectedBarWidth = 3;
/// Width of the keyboard-focus ring, drawn 1 px outside the control.
inline constexpr u32 kUiFocusRingWidth = 2;

// ---- colour roles -------------------------------------------------------

/// Rec. 601 luma, 0..255.
[[nodiscard]] constexpr u32 UiLuma(u32 rgb) noexcept
{
    return (((rgb >> 16) & 0xFFU) * 77U + ((rgb >> 8) & 0xFFU) * 150U + (rgb & 0xFFU) * 29U) >> 8U;
}

/// The theme's text colour on its own surfaces.
[[nodiscard]] constexpr u32 UiInk(const Theme& theme) noexcept
{
    return theme.banner_fg & 0x00FFFFFFU;
}

/// The surface app content sits on (the Settings client fill, which every
/// info-panel window of a theme shares).
[[nodiscard]] constexpr u32 UiSurface(const Theme& theme) noexcept
{
    return theme.role_client[static_cast<u32>(ThemeRole::Settings)] & 0x00FFFFFFU;
}

[[nodiscard]] constexpr u32 UiMutedInk(u32 ink, u32 surface) noexcept
{
    return BlendOver(surface & 0x00FFFFFFU, ink & 0x00FFFFFFU, kUiMutedAlpha);
}

[[nodiscard]] constexpr u32 UiDisabledInk(u32 ink, u32 surface) noexcept
{
    return BlendOver(surface & 0x00FFFFFFU, ink & 0x00FFFFFFU, kUiDisabledAlpha);
}

[[nodiscard]] constexpr u32 UiBorderStrong(u32 ink, u32 surface) noexcept
{
    return BlendOver(surface & 0x00FFFFFFU, ink & 0x00FFFFFFU, kUiBorderStrongAlpha);
}

/// The accent as text, icon ink or focus ring. Four themes carry their own
/// value in `Theme::accent_text` because their accent is too weak on their
/// surface; the others reuse the accent.
[[nodiscard]] constexpr u32 UiAccentText(const Theme& theme) noexcept
{
    return ((theme.accent_text != 0) ? theme.accent_text : theme.taskbar_accent) & 0x00FFFFFFU;
}

/// What a filled (primary) button is filled with: the accent, except on a
/// light surface, where the darker `accent_text` carries white text.
[[nodiscard]] constexpr u32 UiAccentFill(const Theme& theme) noexcept
{
    return (UiLuma(UiSurface(theme)) > 128U) ? UiAccentText(theme) : (theme.taskbar_accent & 0x00FFFFFFU);
}

/// Text colour on an accent fill: near-black on a bright accent, white on
/// a dark one.
[[nodiscard]] constexpr u32 UiOnAccent(u32 accent_fill) noexcept
{
    return (UiLuma(accent_fill) > 140U) ? 0x000B0E13U : 0x00FFFFFFU;
}

/// Hover, pressed and selected washes: the accent over the surface.
[[nodiscard]] constexpr u32 UiStateWash(const Theme& theme, u32 surface, u8 alpha) noexcept
{
    return BlendOver(surface & 0x00FFFFFFU, theme.taskbar_accent & 0x00FFFFFFU, alpha);
}

// ---- motion -------------------------------------------------------------

/// Shared ease-out curve, 1 - (1 - t)^3 sampled at t = i/16, scaled 0..256.
inline constexpr u16 kEaseOut16[17] = {0, 45, 85, 119, 148, 173, 194, 210, 224, 235, 243, 248, 252, 254, 255, 256, 256};

/// Eased progress for linear progress `t` (0..256, clamped), 0..256.
[[nodiscard]] constexpr u32 UiEaseOut(u32 t) noexcept
{
    if (t >= 256U)
    {
        return 256U;
    }
    const u32 index = t >> 4U;
    const u32 fraction = t & 15U;
    const u32 from = kEaseOut16[index];
    const u32 to = kEaseOut16[index + 1U];
    return from + ((to - from) * fraction) / 16U;
}

// ---- rounded corners ----------------------------------------------------

/// How far content must stay from the left or right edge of a surface with
/// corner radius `radius`, on the pixel row `rows_from_edge` rows away from
/// the rounded (top or bottom) edge; 0 is the edge row itself. A footer or
/// status line that starts its text at this inset never runs into the arc.
/// 0 once the row is clear of the corner.
[[nodiscard]] constexpr u32 CornerSafeInset(u32 radius, u32 rows_from_edge) noexcept
{
    if (radius == 0U || rows_from_edge >= radius)
    {
        return 0U;
    }
    // Row centre to the circle centre, in half pixels, so the arithmetic
    // stays in integers: dy = radius - rows_from_edge - 1/2.
    const u64 r2 = static_cast<u64>(2U * radius);
    const u64 dy2 = static_cast<u64>(2U * (radius - rows_from_edge) - 1U);
    // Largest dx2 with dx2^2 + dy2^2 <= r2^2.
    const u64 limit = r2 * r2 - dy2 * dy2;
    u64 dx2 = 0;
    while ((dx2 + 1U) * (dx2 + 1U) <= limit)
    {
        ++dx2;
    }
    // Pixels whose centre lies outside the arc: radius - dx, rounded up.
    const u64 inside = (dx2 + 1U) / 2U;
    return (inside >= radius) ? 0U : static_cast<u32>(radius - inside);
}

} // namespace duetos::drivers::video
