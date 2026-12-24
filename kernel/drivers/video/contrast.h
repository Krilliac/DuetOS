#pragma once

#include "util/types.h"

/*
 * DuetOS - text contrast in integer maths (WCAG 2.x contrast ratio).
 *
 * A luma difference (ChromeRgbLuma, AppLuma) is not a readability test:
 * white on 0xAAAAAA differs by 85 luma and still reads at only 2.3:1. The
 * functions here measure the ratio that accessibility guidance is written
 * in, and pick an ink that reaches it.
 *
 * Context: pure constexpr functions of their arguments. No state, no
 * allocation, no floating point; callable from any context. The table is
 * 512 bytes of .rodata. A ratio costs six table loads and one 64-bit divide.
 */

namespace duetos::drivers::video
{

namespace detail
{

// sRGB channel value -> linear light, 0..65535: round(65535 * f(c / 255))
// with the sRGB transfer function f. tests/host/test_button_ink_contrast.cpp
// checks every entry against std::pow.
inline constexpr u16 kSrgbToLinear16[256] = {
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

} // namespace detail

/// Smallest contrast ratio for normal-size text (WCAG 2.x AA), times 1000.
inline constexpr u32 kContrastTextMinX1000 = 4500;

/// Smallest contrast ratio for a graphic that must be recognised, such as a
/// button symbol (WCAG 2.x, 1.4.11), times 1000.
inline constexpr u32 kContrastGraphicMinX1000 = 3000;

/// Fallback inks of PickReadableInk.
inline constexpr u32 kReadableInkDark = 0x000F172A;
inline constexpr u32 kReadableInkLight = 0x00FFFFFF;
inline constexpr u32 kReadableInkBlack = 0x00000000;

/// Relative luminance of 0x00RRGGBB (the top byte is ignored). Black is 0,
/// white is 655'350'000.
constexpr u32 RelativeLuminanceFixed(u32 rgb)
{
    const u32 r = detail::kSrgbToLinear16[(rgb >> 16) & 0xFFU];
    const u32 g = detail::kSrgbToLinear16[(rgb >> 8) & 0xFFU];
    const u32 b = detail::kSrgbToLinear16[rgb & 0xFFU];
    return 2126U * r + 7152U * g + 722U * b;
}

/// Contrast ratio of two colours times 1000, rounded down: 1000 for the same
/// colour, 21000 for black on white. The order of the arguments is free.
constexpr u32 ContrastRatioX1000(u32 a_rgb, u32 b_rgb)
{
    // The 0.05 flare term of the ratio, in RelativeLuminanceFixed units.
    constexpr u64 kFlare = 32767500ULL;
    const u64 la = RelativeLuminanceFixed(a_rgb);
    const u64 lb = RelativeLuminanceFixed(b_rgb);
    const u64 hi = (la > lb) ? la : lb;
    const u64 lo = (la > lb) ? lb : la;
    return static_cast<u32>(((hi + kFlare) * 1000ULL) / (lo + kFlare));
}

/// The lower of an ink's two ratios against the ends of a gradient face.
/// Pass the same colour twice for a flat face.
constexpr u32 FaceContrastX1000(u32 ink_rgb, u32 face_a_rgb, u32 face_b_rgb)
{
    const u32 a = ContrastRatioX1000(ink_rgb, face_a_rgb);
    const u32 b = ContrastRatioX1000(ink_rgb, face_b_rgb);
    return (a < b) ? a : b;
}

/// The ink to write with on a face: `preferred_rgb` when it reaches
/// `min_ratio_x1000` on both ends of the face; otherwise the better of the
/// dark and the light ink; black where neither of those reaches it (a
/// mid-tone accent such as 0x0078D7, where white stops at 4.49:1). When the
/// two ends are too far apart for any ink, the best there is.
constexpr u32 PickReadableInk(u32 preferred_rgb, u32 face_a_rgb, u32 face_b_rgb,
                              u32 min_ratio_x1000 = kContrastTextMinX1000)
{
    u32 ink = preferred_rgb & 0x00FFFFFFU;
    u32 ink_ratio = FaceContrastX1000(ink, face_a_rgb, face_b_rgb);
    if (ink_ratio >= min_ratio_x1000)
    {
        return ink;
    }
    const u32 dark_ratio = FaceContrastX1000(kReadableInkDark, face_a_rgb, face_b_rgb);
    const u32 light_ratio = FaceContrastX1000(kReadableInkLight, face_a_rgb, face_b_rgb);
    const u32 usual_ink = (dark_ratio >= light_ratio) ? kReadableInkDark : kReadableInkLight;
    const u32 usual_ratio = (dark_ratio >= light_ratio) ? dark_ratio : light_ratio;
    if (usual_ratio >= min_ratio_x1000)
    {
        return usual_ink;
    }
    const u32 black_ratio = FaceContrastX1000(kReadableInkBlack, face_a_rgb, face_b_rgb);
    if (black_ratio >= min_ratio_x1000)
    {
        return kReadableInkBlack;
    }
    if (usual_ratio > ink_ratio)
    {
        ink = usual_ink;
        ink_ratio = usual_ratio;
    }
    return (black_ratio > ink_ratio) ? kReadableInkBlack : ink;
}

/// `tint_rgb` as text on `face_rgb`: the tint itself where it reaches
/// `min_ratio_x1000`, otherwise the same hue moved toward black or white,
/// whichever stands out more from the face, by as many sixteenths as it takes.
/// For accents and badges, which must stay recognisable: PickReadableInk
/// gives up the colour, this one does not. Every face has an answer at 4.5:1.
constexpr u32 ReadableTint(u32 tint_rgb, u32 face_rgb, u32 min_ratio_x1000 = kContrastTextMinX1000)
{
    const u32 tint = tint_rgb & 0x00FFFFFFU;
    if (ContrastRatioX1000(tint, face_rgb) >= min_ratio_x1000)
    {
        return tint;
    }
    const u32 toward =
        (ContrastRatioX1000(kReadableInkBlack, face_rgb) >= ContrastRatioX1000(kReadableInkLight, face_rgb)) ? 0x00U
                                                                                                             : 0xFFU;
    for (u32 step = 1; step < 16U; ++step)
    {
        u32 ink = 0;
        for (u32 shift = 0; shift <= 16U; shift += 8U)
        {
            ink |= ((((tint >> shift) & 0xFFU) * (16U - step) + toward * step) / 16U) << shift;
        }
        if (ContrastRatioX1000(ink, face_rgb) >= min_ratio_x1000)
        {
            return ink;
        }
    }
    return toward * 0x00010101U;
}

} // namespace duetos::drivers::video
