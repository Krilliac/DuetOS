#pragma once

#include "drivers/video/blend_math.h"
#include "util/types.h"

/*
 * Quick Launcher colours, resolved once per paint.
 *
 * Every ink the launcher draws is chosen against the fill it really lands
 * on: the panel, the search field, the selected row, a hovered row. The
 * picture review of 2026-12-21 found fixed white on a yellow row (1.07:1
 * on High Contrast), muted text at 3.61:1 on Amber and a field outline at
 * 1.32:1 on Duet Classic; the rules that replace those constants live here
 * so the painter only draws. The washes' alphas live here too, so the
 * painted fill and the fill the text is resolved for cannot drift apart.
 *
 * One case is left to the theme table: on Slate 10's and Duet Blue's
 * #0078D7 neither on-accent ink reaches 4.5:1 (white 4.4996, near-black
 * 4.30), so a solid selected row there is 4.50 only by rounding.
 *
 * Pure and constexpr (blend_math.h and util/types.h only): no kernel
 * state, no floating point, no allocation. The caller samples the theme
 * under CompositorLock and passes the fields in.
 */

namespace duetos::drivers::video
{

/// sRGB channel value -> linear light, scaled to 0..65535 (IEC 61966-2-1).
/// A table because the transfer curve needs a 2.4 power and the kernel
/// has no floating point to spare for a paint path.
inline constexpr u16 kQuickInkLinear[256] = {
    0,     20,    40,    60,    80,    99,    119,   139,   159,   179,   199,   219,   241,   264,   288,   313,
    340,   367,   396,   427,   458,   491,   526,   562,   599,   637,   677,   718,   761,   805,   851,   898,
    947,   997,   1048,  1101,  1156,  1212,  1270,  1330,  1391,  1453,  1517,  1583,  1651,  1720,  1790,  1863,
    1937,  2013,  2090,  2170,  2250,  2333,  2418,  2504,  2592,  2681,  2773,  2866,  2961,  3058,  3157,  3258,
    3360,  3464,  3570,  3678,  3788,  3900,  4014,  4129,  4247,  4366,  4488,  4611,  4736,  4864,  4993,  5124,
    5257,  5392,  5530,  5669,  5810,  5953,  6099,  6246,  6395,  6547,  6700,  6856,  7014,  7174,  7335,  7500,
    7666,  7834,  8004,  8177,  8352,  8528,  8708,  8889,  9072,  9258,  9445,  9635,  9828,  10022, 10219, 10417,
    10619, 10822, 11028, 11235, 11446, 11658, 11873, 12090, 12309, 12530, 12754, 12980, 13209, 13440, 13673, 13909,
    14146, 14387, 14629, 14874, 15122, 15371, 15623, 15878, 16135, 16394, 16656, 16920, 17187, 17456, 17727, 18001,
    18277, 18556, 18837, 19121, 19407, 19696, 19987, 20281, 20577, 20876, 21177, 21481, 21787, 22096, 22407, 22721,
    23038, 23357, 23678, 24002, 24329, 24658, 24990, 25325, 25662, 26001, 26344, 26688, 27036, 27386, 27739, 28094,
    28452, 28813, 29176, 29542, 29911, 30282, 30656, 31033, 31412, 31794, 32179, 32567, 32957, 33350, 33745, 34143,
    34544, 34948, 35355, 35764, 36176, 36591, 37008, 37429, 37852, 38278, 38706, 39138, 39572, 40009, 40449, 40891,
    41337, 41785, 42236, 42690, 43147, 43606, 44069, 44534, 45002, 45473, 45947, 46423, 46903, 47385, 47871, 48359,
    48850, 49344, 49841, 50341, 50844, 51349, 51858, 52369, 52884, 53401, 53921, 54445, 54971, 55500, 56032, 56567,
    57105, 57646, 58190, 58737, 59287, 59840, 60396, 60955, 61517, 62082, 62650, 63221, 63795, 64372, 64952, 65535,
};

/// WCAG 2.x relative luminance of 0x00RRGGBB, scaled so white is 655350000.
[[nodiscard]] constexpr u32 QuickInkLuminance(u32 rgb) noexcept
{
    return 2126U * kQuickInkLinear[(rgb >> 16) & 0xFFU] + 7152U * kQuickInkLinear[(rgb >> 8) & 0xFFU] +
           722U * kQuickInkLinear[rgb & 0xFFU];
}

/// WCAG 2.x contrast ratio of two colours times 100, rounded: 450 is 4.50:1.
[[nodiscard]] constexpr u32 QuickInkContrast100(u32 a_rgb, u32 b_rgb) noexcept
{
    constexpr u64 kFlare = 655350000ULL / 20ULL; // the 0.05 of the formula
    u64 hi = QuickInkLuminance(a_rgb) + kFlare;
    u64 lo = QuickInkLuminance(b_rgb) + kFlare;
    if (hi < lo)
    {
        const u64 swap = hi;
        hi = lo;
        lo = swap;
    }
    return static_cast<u32>((hi * 100ULL + lo / 2ULL) / lo);
}

/// Ink for text and marks on a solid accent fill: whichever of near-black
/// and white has the higher contrast ratio on it; never a fixed white.
/// By ratio, not by luma: a luma threshold picked white on mid-tone
/// accents where near-black reads better (Duet Light's teal: white
/// 4.13:1, near-black 4.68:1; Duet Violet: 4.23:1 against 4.56:1).
[[nodiscard]] constexpr u32 QuickInkOnAccent(u32 accent_rgb) noexcept
{
    constexpr u32 kNearBlack = 0x000B0E13U;
    constexpr u32 kWhite = 0x00FFFFFFU;
    return (QuickInkContrast100(kNearBlack, accent_rgb) > QuickInkContrast100(kWhite, accent_rgb)) ? kNearBlack
                                                                                                   : kWhite;
}

/// Alpha of the accent wash on a glass theme's selected row, and of the
/// ink wash on a hovered one. The painter blends with these and the
/// resolver computes the fill the row's text sees from the same numbers.
inline constexpr u8 kQuickSelWashAlpha = 0x38U;
inline constexpr u8 kQuickHoverWashAlpha = 0x1EU;

/// The theme fields the launcher's colours depend on.
struct QuickLauncherInkInput
{
    u32 desktop_bg;
    u32 taskbar_bg;
    u32 taskbar_fg;
    u32 taskbar_accent;
    u32 taskbar_border;
    bool glass; // rounded surfaces with tactility on: frosted panel, washes
    bool aero;  // the Duet Aero pair: its own glass tint and border
};

/// Resolved launcher colours. Every colour is an opaque 0x00RRGGBB.
struct QuickLauncherInk
{
    bool light;      // the panel is a light surface
    u32 panel_tint;  // panel fill; on glass the tint handed to the blur
    u8 panel_alpha;  // alpha of `panel_tint` on glass
    u32 panel;       // the panel colour text is drawn on
    u32 ink;         // primary text
    u32 muted;       // secondary text: 4.5:1 on the panel and in the field
    u32 border;      // panel outline
    u32 divider;     // hairlines inside the panel
    u32 field_fill;  // search field fill, blended at `field_alpha` on glass
    u8 field_alpha;  // alpha of `field_fill` on glass
    u32 field;       // the field colour text is drawn on
    u32 field_line;  // field outline, magnifier and caret: 3:1 on the field
    u32 sel_fill;    // the selected row's fill as text sees it
    u8 sel_alpha;    // glass: alpha of the accent wash that makes it; else 0
    u32 sel_ink;     // title, right-hand text and icon of the selected row
    u32 sel_marker;  // the 3 px bar on the selected row's leading edge: 3:1
    u32 hover_fill;  // a hovered, unselected glass row as text sees it
    u8 hover_alpha;  // glass: alpha of the ink wash that makes it; else 0
    u32 hover_muted; // right-hand text of that row: 4.5:1 on `hover_fill`
};

[[nodiscard]] constexpr QuickLauncherInk QuickLauncherInkResolve(const QuickLauncherInkInput& in) noexcept
{
    const u32 bar = in.taskbar_bg & 0x00FFFFFFU;
    const u32 accent = in.taskbar_accent & 0x00FFFFFFU;

    QuickLauncherInk c{};
    c.light = (((bar >> 16) & 0xFFU) * 3U + ((bar >> 8) & 0xFFU) * 6U + (bar & 0xFFU)) / 10U >= 140U;

    // Frosted Aero / Aurora glass, or the theme's own opaque bar colour.
    c.panel_tint =
        in.aero ? (c.light ? 0x00DCEAF8U : 0x000F1624U) : (in.glass ? (c.light ? 0x00EEF3F9U : 0x00131922U) : bar);
    c.panel_alpha = in.aero ? (c.light ? static_cast<u8>(228U) : static_cast<u8>(236U)) : static_cast<u8>(234U);
    c.panel = in.glass ? BlendOver(in.desktop_bg, c.panel_tint, 232U) : c.panel_tint;
    c.ink = in.glass ? (c.light ? 0x00111A24U : 0x00EEF3F9U) : (in.taskbar_fg & 0x00FFFFFFU);
    c.border = in.aero ? (c.light ? 0x00FFFFFFU : BlendOver(c.panel, accent, 118U))
                       : (in.glass ? BlendOver(c.panel, accent, 96U) : (in.taskbar_border & 0x00FFFFFFU));
    c.divider = in.glass ? BlendOver(c.panel, c.ink, 38U) : c.border;

    // The field is a shade under the panel. 16, not more: a darker well
    // takes the muted hint under 4.5:1 on the grey bitmap themes.
    c.field_fill = in.glass ? (c.light ? 0x00FFFFFFU : 0x000A0F15U) : BlendOver(c.panel, 0x00000000U, 16U);
    c.field_alpha = in.glass ? static_cast<u8>(205U) : static_cast<u8>(255U);
    c.field = in.glass ? BlendOver(c.panel, c.field_fill, 210U) : c.field_fill;

    // An outline a person must find needs 3:1; an accent that has less
    // (Duet Classic 1.32, Classic 2.50) gives way to half-strength ink.
    c.field_line = (QuickInkContrast100(accent, c.field) >= 300U) ? accent : BlendOver(c.field, c.ink, 128U);

    // Muted is ink at alpha 166, the design's floor. Where that still
    // misses 4.5:1 on the panel or in the field (Amber: its full ink is
    // only 7.64:1) it steps up to 200.
    if (in.glass)
    {
        c.muted = c.light ? 0x00526071U : 0x0093A1B3U;
    }
    else
    {
        c.muted = BlendOver(c.panel, c.ink, 166U);
        if (QuickInkContrast100(c.muted, c.panel) < 450U || QuickInkContrast100(c.muted, c.field) < 450U)
        {
            c.muted = BlendOver(c.panel, c.ink, 200U);
        }
    }

    // Selected row. Glass: an accent wash, so the text stays ink and the
    // right-hand text is promoted from muted to ink. The marker bar is the
    // accent used as a graphic and needs 3:1 on the wash; a light theme's
    // accent has less (Duet Light 2.84, Aero Light 2.61) and goes halfway
    // to the ink. Flat: a solid accent fill, so text, icon and marker are
    // the on-accent ink.
    if (in.glass)
    {
        c.sel_alpha = kQuickSelWashAlpha;
        c.sel_fill = BlendOver(c.panel, accent, c.sel_alpha);
        c.sel_ink = c.ink;
        c.sel_marker = (QuickInkContrast100(accent, c.sel_fill) >= 300U) ? accent : BlendOver(accent, c.ink, 128U);
    }
    else
    {
        c.sel_alpha = 0U;
        c.sel_fill = accent;
        c.sel_ink = QuickInkOnAccent(accent);
        c.sel_marker = c.sel_ink;
    }

    // Hovered row that is not the selected one (glass only; a flat theme
    // paints no hover). The ink wash darkens a light panel, and muted text
    // that passed on the panel can miss 4.5:1 on it (Aero Light: 4.17), so
    // it steps toward the ink the way the flat muted does.
    c.hover_alpha = in.glass ? kQuickHoverWashAlpha : static_cast<u8>(0U);
    c.hover_fill = BlendOver(c.panel, c.ink, c.hover_alpha);
    c.hover_muted = c.muted;
    if (QuickInkContrast100(c.hover_muted, c.hover_fill) < 450U)
    {
        c.hover_muted = BlendOver(c.hover_fill, c.ink, 166U);
    }
    if (QuickInkContrast100(c.hover_muted, c.hover_fill) < 450U)
    {
        c.hover_muted = BlendOver(c.hover_fill, c.ink, 200U);
    }
    return c;
}

} // namespace duetos::drivers::video
