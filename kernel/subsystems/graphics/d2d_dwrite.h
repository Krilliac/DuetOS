#pragma once

#include "util/types.h"
#include "util/wrap_arith.h"

/*
 * DuetOS — Freestanding Direct2D 2D software rasterizer + DirectWrite text
 * layout, shaping, line breaking, and hit-testing engine.
 *
 * All geometry, gradient, SDF, antialiasing, font metrics, and text-layout
 * math uses deterministic 16.16 signed fixed-point (`Fx16_16`) and 64-bit
 * integer intermediates. Zero `float` or `double` instructions are emitted,
 * keeping the TU safe on bare-metal `-mno-sse -mno-sse2 -mno-80387` kernel
 * builds and bit-identical across Clang and MSVC host tests.
 *
 * Memory model: zero dynamic allocation (`new`/`malloc` forbidden). Bounded
 * fixed-capacity structures (`D2dPathBuilder`, `D2dPolyline`,
 * `DWriteTextLayout`) are passed by reference/pointer so every kernel stack
 * frame stays well under 2 KiB.
 */

namespace duetos::subsystems::graphics::d2d
{

// ---------------------------------------------------------------------------
// 16.16 Signed Fixed-Point Arithmetic
// ---------------------------------------------------------------------------

using Fx16_16 = i32;

inline constexpr i32 kFxShift = 16;
inline constexpr Fx16_16 kFxZero = 0;
inline constexpr Fx16_16 kFxHalf = 32768;
inline constexpr Fx16_16 kFxOne = 65536;
inline constexpr Fx16_16 kFxMax = 2147483647;
inline constexpr Fx16_16 kFxMin = -2147483647;

constexpr u64 AbsU64(i64 v) noexcept
{
    return (v < 0) ? util::NegatedMagnitude64(v) : static_cast<u64>(v);
}

constexpr i64 Abs64(i64 v) noexcept
{
    const u64 mag = AbsU64(v);
    return (mag > 0x7FFFFFFFFFFFFFFFULL) ? static_cast<i64>(0x7FFFFFFFFFFFFFFFULL) : static_cast<i64>(mag);
}

constexpr Fx16_16 FxClamp64(i64 v) noexcept
{
    if (v > static_cast<i64>(kFxMax))
    {
        return kFxMax;
    }
    if (v < static_cast<i64>(kFxMin))
    {
        return kFxMin;
    }
    return static_cast<Fx16_16>(v);
}

constexpr Fx16_16 FxFromInt(i32 v) noexcept
{
    return FxClamp64(static_cast<i64>(v) * static_cast<i64>(kFxOne));
}

constexpr Fx16_16 FxFromRatio(i64 num, i64 den) noexcept
{
    if (den == 0 || num == 0)
    {
        return kFxZero;
    }
    const bool neg = (num < 0) != (den < 0);
    const u64 un = AbsU64(num);
    const u64 ud = AbsU64(den);
    const u64 whole = un / ud;
    if (whole >= 32768ULL)
    {
        return neg ? kFxMin : kFxMax;
    }
    u64 rem = un % ud;
    // Exact 17-bit binary long division (16 fractional bits + 1 rounding bit),
    // completely free of signed/unsigned overflow across the full i64 domain.
    u64 frac_x2 = 0ULL;
    for (u32 bit = 0u; bit < 17u; ++bit)
    {
        const bool carry = (rem >> 63u) != 0ULL;
        rem <<= 1u;
        frac_x2 <<= 1u;
        if (carry || rem >= ud)
        {
            rem -= ud;
            frac_x2 |= 1ULL;
        }
    }
    const u64 frac = (frac_x2 + 1ULL) >> 1u;
    const u64 mag = (whole << 16u) + frac;
    if (mag >= static_cast<u64>(kFxMax))
    {
        return neg ? kFxMin : kFxMax;
    }
    const i64 signed_val = neg ? -static_cast<i64>(mag) : static_cast<i64>(mag);
    return FxClamp64(signed_val);
}

constexpr i32 FxFloorToInt(Fx16_16 v) noexcept
{
    if (v >= 0)
    {
        return v / kFxOne;
    }
    const i64 n = static_cast<i64>(v);
    return static_cast<i32>((n - static_cast<i64>(kFxOne - 1)) / static_cast<i64>(kFxOne));
}

constexpr i32 FxCeilToInt(Fx16_16 v) noexcept
{
    if (v <= 0)
    {
        return v / kFxOne;
    }
    const i64 n = static_cast<i64>(v);
    return static_cast<i32>((n + static_cast<i64>(kFxOne - 1)) / static_cast<i64>(kFxOne));
}

constexpr i32 FxRoundToInt(Fx16_16 v) noexcept
{
    return FxFloorToInt(FxClamp64(static_cast<i64>(v) + static_cast<i64>(kFxHalf)));
}

constexpr Fx16_16 FxFrac(Fx16_16 v) noexcept
{
    const i64 floored = static_cast<i64>(FxFloorToInt(v)) * static_cast<i64>(kFxOne);
    return static_cast<Fx16_16>(static_cast<i64>(v) - floored);
}

constexpr Fx16_16 FxAdd(Fx16_16 a, Fx16_16 b) noexcept
{
    return FxClamp64(static_cast<i64>(a) + static_cast<i64>(b));
}

constexpr Fx16_16 FxSub(Fx16_16 a, Fx16_16 b) noexcept
{
    return FxClamp64(static_cast<i64>(a) - static_cast<i64>(b));
}

constexpr Fx16_16 FxMul(Fx16_16 a, Fx16_16 b) noexcept
{
    const i64 prod = static_cast<i64>(a) * static_cast<i64>(b);
    const i64 rounded = (prod >= 0) ? ((prod + static_cast<i64>(kFxHalf)) / static_cast<i64>(kFxOne))
                                    : ((prod - static_cast<i64>(kFxHalf)) / static_cast<i64>(kFxOne));
    return FxClamp64(rounded);
}

constexpr Fx16_16 FxDiv(Fx16_16 a, Fx16_16 b) noexcept
{
    if (b == 0)
    {
        return (a >= 0) ? kFxMax : kFxMin;
    }
    return FxFromRatio(static_cast<i64>(a), static_cast<i64>(b));
}

constexpr Fx16_16 FxAbs(Fx16_16 v) noexcept
{
    return FxClamp64(Abs64(static_cast<i64>(v)));
}

constexpr Fx16_16 FxMinVal(Fx16_16 a, Fx16_16 b) noexcept
{
    return (a < b) ? a : b;
}

constexpr Fx16_16 FxMaxVal(Fx16_16 a, Fx16_16 b) noexcept
{
    return (a > b) ? a : b;
}

constexpr Fx16_16 FxClamp(Fx16_16 v, Fx16_16 lo, Fx16_16 hi) noexcept
{
    if (v < lo)
    {
        return lo;
    }
    if (v > hi)
    {
        return hi;
    }
    return v;
}

constexpr u32 ISqrt64(u64 x) noexcept
{
    u64 res = 0u;
    u64 bit = static_cast<u64>(1u) << 62u;
    while (bit > x)
    {
        bit >>= 2u;
    }
    while (bit != 0u)
    {
        if (x >= res + bit)
        {
            x -= res + bit;
            res = (res >> 1u) + bit;
        }
        else
        {
            res >>= 1u;
        }
        bit >>= 2u;
    }
    return static_cast<u32>(res);
}

constexpr Fx16_16 FxHypot(Fx16_16 dx, Fx16_16 dy) noexcept
{
    const u64 ux = static_cast<u64>(Abs64(static_cast<i64>(dx)));
    const u64 uy = static_cast<u64>(Abs64(static_cast<i64>(dy)));
    // Each operand <= 2^31 - 1, so ux*ux + uy*uy <= 2*(2^31 - 1)^2 < 2^63.
    const u32 root = ISqrt64(ux * ux + uy * uy);
    return FxClamp64(static_cast<i64>(root));
}

// ---------------------------------------------------------------------------
// Color Helpers & Porter-Duff SrcOver Blending (BGRA8888 / 0xAARRGGBB)
// ---------------------------------------------------------------------------

constexpr u32 MakeArgb(u8 a, u8 r, u8 g, u8 b) noexcept
{
    return (static_cast<u32>(a) << 24u) | (static_cast<u32>(r) << 16u) | (static_cast<u32>(g) << 8u) |
           static_cast<u32>(b);
}

constexpr u8 ArgbAlpha(u32 argb) noexcept
{
    return static_cast<u8>((argb >> 24u) & 0xFFu);
}

constexpr u8 ArgbRed(u32 argb) noexcept
{
    return static_cast<u8>((argb >> 16u) & 0xFFu);
}

constexpr u8 ArgbGreen(u32 argb) noexcept
{
    return static_cast<u8>((argb >> 8u) & 0xFFu);
}

constexpr u8 ArgbBlue(u32 argb) noexcept
{
    return static_cast<u8>(argb & 0xFFu);
}

/// Straight-alpha Porter-Duff SrcOver blend with an optional 0..255 pixel
/// coverage modulation. Handles both opaque (da == 255) and translucent
/// (da < 255) destination surfaces cleanly in pure integer math.
constexpr u32 BlendSrcOver(u32 dst_argb, u32 src_argb, u8 coverage = 255u) noexcept
{
    const u32 src_a_raw = (src_argb >> 24u) & 0xFFu;
    const u32 sa = (coverage == 255u) ? src_a_raw : ((src_a_raw * static_cast<u32>(coverage) + 127u) / 255u);
    if (sa == 0u)
    {
        return dst_argb;
    }
    if (sa == 255u)
    {
        return (0xFFu << 24u) | (src_argb & 0x00FFFFFFu);
    }

    const u32 inv_sa = 255u - sa;
    const u32 da = (dst_argb >> 24u) & 0xFFu;
    const u32 sr = (src_argb >> 16u) & 0xFFu;
    const u32 sg = (src_argb >> 8u) & 0xFFu;
    const u32 sb = src_argb & 0xFFu;

    if (da == 255u)
    {
        const u32 dr = (dst_argb >> 16u) & 0xFFu;
        const u32 dg = (dst_argb >> 8u) & 0xFFu;
        const u32 db = dst_argb & 0xFFu;
        const u32 r = (sr * sa + dr * inv_sa + 127u) / 255u;
        const u32 g = (sg * sa + dg * inv_sa + 127u) / 255u;
        const u32 b = (sb * sa + db * inv_sa + 127u) / 255u;
        return (0xFFu << 24u) | (r << 16u) | (g << 8u) | b;
    }

    if (da == 0u)
    {
        return (sa << 24u) | (sr << 16u) | (sg << 8u) | sb;
    }

    const u32 da_term = (da * inv_sa + 127u) / 255u;
    const u32 out_a = sa + da_term;
    if (out_a == 0u)
    {
        return 0u;
    }
    const u32 dr = (dst_argb >> 16u) & 0xFFu;
    const u32 dg = (dst_argb >> 8u) & 0xFFu;
    const u32 db = dst_argb & 0xFFu;
    const u32 half_a = out_a / 2u;
    u32 r = (sr * sa + dr * da_term + half_a) / out_a;
    u32 g = (sg * sa + dg * da_term + half_a) / out_a;
    u32 b = (sb * sa + db * da_term + half_a) / out_a;
    if (r > 255u)
    {
        r = 255u;
    }
    if (g > 255u)
    {
        g = 255u;
    }
    if (b > 255u)
    {
        b = 255u;
    }
    const u32 final_a = (out_a > 255u) ? 255u : out_a;
    return (final_a << 24u) | (r << 16u) | (g << 8u) | b;
}

// ---------------------------------------------------------------------------
// Direct2D Core Geometry, Surface, Clip Stack & Brushes
// ---------------------------------------------------------------------------

struct D2dPoint
{
    Fx16_16 x;
    Fx16_16 y;
};

struct D2dRect
{
    i32 left;
    i32 top;
    i32 right;
    i32 bottom;

    constexpr bool IsEmpty() const noexcept { return right <= left || bottom <= top; }

    constexpr i32 Width() const noexcept { return IsEmpty() ? 0 : (right - left); }

    constexpr i32 Height() const noexcept { return IsEmpty() ? 0 : (bottom - top); }

    static constexpr D2dRect Intersect(D2dRect a, D2dRect b) noexcept
    {
        const i32 l = (a.left > b.left) ? a.left : b.left;
        const i32 t = (a.top > b.top) ? a.top : b.top;
        const i32 r = (a.right < b.right) ? a.right : b.right;
        const i32 bot = (a.bottom < b.bottom) ? a.bottom : b.bottom;
        if (r <= l || bot <= t)
        {
            return D2dRect{0, 0, 0, 0};
        }
        return D2dRect{l, t, r, bot};
    }
};

struct D2dSurfaceView
{
    u32* pixels;
    u32 width;
    u32 height;
    u32 stride_px; // row stride in 32-bit BGRA8888 pixels (>= width)

    constexpr bool IsValid() const noexcept
    {
        return pixels != nullptr && width > 0u && height > 0u && stride_px >= width;
    }
};

inline constexpr u32 kMaxClipDepth = 16u;

struct D2dClipStack
{
    D2dRect entries[kMaxClipDepth];
    u32 depth;
    D2dRect root_bounds;
};

/// A killed thread draws at most this much more, plus one row.
inline constexpr u32 kPixelsPerStopCheck = 64u * 1024u;

struct D2dRenderTarget
{
    D2dSurfaceView surface;
    D2dClipStack clip;
    u64 pixels_blended;
    u64 pixels_visited;             // looked at by a shape or letter, blended or not
    u64 next_stop_check;            // Visit asks should_stop when pixels_visited gets here
    D2dRect touched;                // bounds of every pixel written since Init; empty when none was
    bool (*should_stop)() noexcept; // null, or asked between and inside commands; true ends the drawing

    bool Init(D2dSurfaceView view) noexcept;
    void Clear(u32 argb) noexcept;
    bool PushClip(D2dRect rect) noexcept;
    bool PopClip() noexcept;
    D2dRect CurrentClip() const noexcept;
    void BlendPixel(i32 x, i32 y, u32 argb, u8 coverage = 255u) noexcept;
    void Touch(D2dRect r) noexcept;
    /// Count the pixels a shape is about to look at. False when the drawing must end;
    /// should_stop is asked once per kPixelsPerStopCheck of them.
    bool Visit(u32 count) noexcept;
    bool Stopped() const noexcept { return should_stop != nullptr && should_stop(); }
};

/// Push a bounded clip rectangle (intersected with the active clip) onto
/// `rt`'s fixed-depth clip stack (`kMaxClipDepth`).
bool D2dPushClipRect(D2dRenderTarget& rt, D2dRect rect) noexcept;

/// Push a bounded clip rectangle given in 16.16 fixed-point `(x, y, w, h)`.
bool D2dPushClipRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h) noexcept;

/// Pop the top clip rectangle from `rt`'s clip stack.
bool D2dPopClipRect(D2dRenderTarget& rt) noexcept;

/// Return the current clip-stack nesting depth of `rt`.
u32 D2dGetClipDepth(const D2dRenderTarget& rt) noexcept;

enum class D2dBrushKind : u8
{
    Solid = 0,
    LinearGradient = 1,
    RadialGradient = 2,
};

struct D2dBrush
{
    D2dBrushKind kind;
    u32 color0;
    u32 color1;
    D2dPoint start;
    D2dPoint end;
    D2dPoint focal{0, 0};

    static constexpr D2dBrush MakeSolid(u32 argb) noexcept
    {
        return D2dBrush{D2dBrushKind::Solid, argb, argb, D2dPoint{0, 0}, D2dPoint{0, 0}, D2dPoint{0, 0}};
    }

    static constexpr D2dBrush MakeLinearGradient(D2dPoint grad_start, D2dPoint grad_end, u32 start_argb,
                                                 u32 end_argb) noexcept
    {
        return D2dBrush{D2dBrushKind::LinearGradient, start_argb, end_argb, grad_start, grad_end, D2dPoint{0, 0}};
    }

    static constexpr D2dBrush MakeRadialGradient(D2dPoint center, Fx16_16 radius_x, Fx16_16 radius_y, u32 inner_argb,
                                                 u32 outer_argb, D2dPoint origin_offset = D2dPoint{0, 0}) noexcept
    {
        return D2dBrush{D2dBrushKind::RadialGradient, inner_argb,   outer_argb, center,
                        D2dPoint{radius_x, radius_y}, origin_offset};
    }
};

struct D2dRadialGradientBrush
{
    D2dPoint center;
    D2dPoint origin_offset; // focal offset from center in 16.16 px (0,0 = concentric)
    Fx16_16 radius_x;
    Fx16_16 radius_y;
    u32 inner_color;
    u32 outer_color;

    static constexpr D2dRadialGradientBrush Make(D2dPoint c, Fx16_16 rx, Fx16_16 ry, u32 inner_argb, u32 outer_argb,
                                                 D2dPoint focal_offset = D2dPoint{0, 0}) noexcept
    {
        return D2dRadialGradientBrush{c, focal_offset, rx, ry, inner_argb, outer_argb};
    }

    constexpr D2dBrush ToBrush() const noexcept
    {
        return D2dBrush::MakeRadialGradient(center, radius_x, radius_y, inner_color, outer_color, origin_offset);
    }
};

/// Evaluate a solid, linear-gradient, or radial-gradient brush at 16.16 pixel-center `(px, py)`.
u32 D2dSampleBrush(const D2dBrush& brush, Fx16_16 px, Fx16_16 py) noexcept;

/// Evaluate a radial-gradient brush directly at 16.16 pixel-center `(px, py)` in pure 16.16 integer math.
u32 D2dSampleRadialGradient(const D2dRadialGradientBrush& brush, Fx16_16 px, Fx16_16 py) noexcept;

// ---------------------------------------------------------------------------
// Direct2D Path Builder, Flattened Polyline & Rasterizer Operations
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxPathCmds = 128u;
inline constexpr u32 kMaxPolylinePoints = 512u;
inline constexpr u32 kMaxSubpaths = 32u;

enum class D2dPathCmdKind : u8
{
    MoveTo = 0,
    LineTo = 1,
    QuadBezierTo = 2,
    CubicBezierTo = 3,
    Close = 4,
};

struct D2dPathCmd
{
    D2dPathCmdKind kind;
    D2dPoint p1;
    D2dPoint p2;
    D2dPoint p3;
};

struct D2dSubpathRange
{
    u16 start;
    u16 count;
    bool closed;
};

struct D2dPolyline
{
    D2dPoint points[kMaxPolylinePoints];
    D2dSubpathRange subpaths[kMaxSubpaths];
    u32 point_count;
    u32 subpath_count;

    void Reset() noexcept;
};

struct D2dFlattenStats
{
    u32 quad_subdivisions;
    u32 cubic_subdivisions;
    u32 max_depth_reached;
    Fx16_16 effective_tolerance;
};

struct D2dPathBuilder
{
    D2dPathCmd cmds[kMaxPathCmds];
    u32 cmd_count;

    void Reset() noexcept;
    bool MoveTo(Fx16_16 x, Fx16_16 y) noexcept;
    bool LineTo(Fx16_16 x, Fx16_16 y) noexcept;
    bool QuadBezierTo(Fx16_16 cx, Fx16_16 cy, Fx16_16 x, Fx16_16 y) noexcept;
    bool CubicBezierTo(Fx16_16 c1x, Fx16_16 c1y, Fx16_16 c2x, Fx16_16 c2y, Fx16_16 x, Fx16_16 y) noexcept;
    bool Close() noexcept;
    bool AddRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h) noexcept;

    /// Adaptive De Casteljau subdivision flattening into caller-owned `out`.
    /// Default flatness tolerance is 0.25 px (`kFxOne / 4`). Optional
    /// `out_stats` reports adaptive subdivision counts and max depth reached.
    bool Flatten(D2dPolyline& out, Fx16_16 flatness_tol = (kFxOne / 4),
                 D2dFlattenStats* out_stats = nullptr) const noexcept;
};

enum class D2dFillRule : u8
{
    EvenOdd = 0,
    NonZero = 1,
};

/// Scanline polygon fill rasterizer supporting multi-subpath EvenOdd and
/// NonZero winding rules with top-left half-open fill convention and clip
/// enforcement.
bool D2dFillPolyline(D2dRenderTarget& rt, const D2dPolyline& poly, const D2dBrush& brush,
                     D2dFillRule rule = D2dFillRule::NonZero) noexcept;

/// Flatten `path` into `scratch` and fill with `brush` and `rule`.
bool D2dFillPath(D2dRenderTarget& rt, const D2dPathBuilder& path, const D2dBrush& brush, D2dFillRule rule,
                 D2dPolyline& scratch, Fx16_16 flatness_tol = (kFxOne / 4)) noexcept;

/// Fast axis-aligned filled rectangle (clipped to active clip rect).
bool D2dFillRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, const D2dBrush& brush) noexcept;

/// Antialiased rounded-rectangle SDF/span fill (supports circular rx == ry
/// and elliptical rx != ry corners).
bool D2dFillRoundedRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                        const D2dBrush& brush) noexcept;

/// Antialiased outline of the same shape, `stroke_width` wide and centred on its
/// edge. One pass: a translucent brush is blended once per pixel. With rx or ry
/// 0 the corners are round on the outside.
bool D2dDrawRoundedRect(D2dRenderTarget& rt, Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                        const D2dBrush& brush, Fx16_16 stroke_width) noexcept;

/// Antialiased 1px Xiaolin Wu line stroke in fixed-point.
bool D2dDrawLineWu(D2dRenderTarget& rt, Fx16_16 x0, Fx16_16 y0, Fx16_16 x1, Fx16_16 y1, const D2dBrush& brush) noexcept;

/// Antialiased line stroke of arbitrary fixed-point `stroke_width` (uses Wu
/// for hairlines <= 1px and capsule signed-distance field for wider strokes).
bool D2dDrawLine(D2dRenderTarget& rt, Fx16_16 x0, Fx16_16 y0, Fx16_16 x1, Fx16_16 y1, const D2dBrush& brush,
                 Fx16_16 stroke_width = kFxOne) noexcept;

/// Stroke every segment of every subpath in `poly`.
bool D2dStrokePolyline(D2dRenderTarget& rt, const D2dPolyline& poly, const D2dBrush& brush,
                       Fx16_16 stroke_width = kFxOne) noexcept;

/// Flatten `path` into `scratch` and stroke with `brush` and `stroke_width`.
bool D2dStrokePath(D2dRenderTarget& rt, const D2dPathBuilder& path, const D2dBrush& brush, Fx16_16 stroke_width,
                   D2dPolyline& scratch, Fx16_16 flatness_tol = (kFxOne / 4)) noexcept;

// ---------------------------------------------------------------------------
// DirectWrite Font Metrics, Text Layout, Line Breaking & Hit-Testing
// ---------------------------------------------------------------------------

inline constexpr u32 kDWriteAsciiTableSize = 128u;
inline constexpr u32 kDWriteMaxKerningPairs = 32u;
inline constexpr u32 kMaxTextChars = 256u;
inline constexpr u32 kMaxLines = 32u;
inline constexpr u32 kMaxRuns = 32u;

struct DWriteKerningPair
{
    u8 left;
    u8 right;
    Fx16_16 adjust; // signed fixed-point kerning adjustment
};

struct DWriteFontMetrics
{
    Fx16_16 em_size;
    Fx16_16 ascent;
    Fx16_16 descent;
    Fx16_16 line_gap;
    Fx16_16 default_advance;
    bool monospace;
    Fx16_16 ascii_advances[kDWriteAsciiTableSize];
    bool has_high_advances; // else bytes from 0x80 on get the default advance, or that of 'i'
    Fx16_16 high_advances[256u - kDWriteAsciiTableSize];
    DWriteKerningPair kerning_pairs[kDWriteMaxKerningPairs];
    u32 kerning_pair_count;

    Fx16_16 LineHeight() const noexcept;
    Fx16_16 GlyphAdvance(u8 ch) const noexcept;
    Fx16_16 KerningAdjust(u8 left, u8 right) const noexcept;
};

/// Populate fixed-width (monospace) font metrics scaled to `em_size`.
void DWriteInitMonospaceMetrics(DWriteFontMetrics& out, Fx16_16 em_size = FxFromInt(16)) noexcept;

/// Populate proportional Latin/ASCII font metrics + kerning table scaled to
/// `em_size`.
void DWriteInitProportionalMetrics(DWriteFontMetrics& out, Fx16_16 em_size = FxFromInt(16)) noexcept;

enum class DWriteTextAlignment : u8
{
    Leading = 0,
    Center = 1,
    Trailing = 2,
};

enum class DWriteTrimmingGranularity : u8
{
    None = 0,
    Character = 1,
    Word = 2,
};

struct DWriteTrimmingMetrics
{
    bool is_trimmed;
    u32 trimmed_line_index;
    u32 visible_chars_before_ellipsis;
    u32 omitted_char_count;
    Fx16_16 ellipsis_x;
    Fx16_16 ellipsis_width;
    Fx16_16 trimmed_line_width;
};

struct DWriteLineMetrics
{
    u32 start_index;
    u32 length;
    u32 trailing_ws_length;
    u32 visible_length;
    Fx16_16 x_origin;
    Fx16_16 y_top;
    Fx16_16 width;
    Fx16_16 width_with_ws;
    Fx16_16 height;
    Fx16_16 baseline;
    bool has_newline;
    bool has_ellipsis = false;
    Fx16_16 ellipsis_x = kFxZero;
    Fx16_16 ellipsis_width = kFxZero;
};

struct DWriteGlyphRun
{
    u32 line_index;
    u32 text_start;
    u32 glyph_count;
    Fx16_16 origin_x;
    Fx16_16 baseline_y;
    Fx16_16 advance_width;
};

struct DWriteHitTestMetrics
{
    u32 text_position;
    u32 length;
    Fx16_16 left;
    Fx16_16 top;
    Fx16_16 width;
    Fx16_16 height;
    bool is_trailing_hit;
    bool is_inside;
};

struct DWriteCaretMetrics
{
    Fx16_16 x;
    Fx16_16 y;
    Fx16_16 height;
    u32 line_index;
    bool valid;
};

struct DWriteTextLayout
{
    char text[kMaxTextChars + 1u];
    u32 text_length;
    Fx16_16 max_width;
    Fx16_16 max_height;
    DWriteTextAlignment alignment;
    DWriteFontMetrics metrics;

    Fx16_16 glyph_x[kMaxTextChars];
    Fx16_16 glyph_advance[kMaxTextChars];
    u8 char_line[kMaxTextChars];

    DWriteLineMetrics lines[kMaxLines];
    u32 line_count;

    DWriteGlyphRun runs[kMaxRuns];
    u32 run_count;

    Fx16_16 total_width;
    Fx16_16 total_height;

    Fx16_16 tab_stop_width = kFxZero;
    DWriteTrimmingGranularity trimming_granularity = DWriteTrimmingGranularity::None;
    bool disable_word_wrap = false;
    DWriteTrimmingMetrics trimming{};

    /// Configure explicit tab-stop spacing in 16.16 px (<= 0 uses font default
    /// 4x space/em-advance tab stop).
    void SetTabStopWidth(Fx16_16 width) noexcept;

    /// Configure ellipsis (`...`) trimming granularity and soft word-wrapping.
    void SetTrimming(DWriteTrimmingGranularity granularity, bool enable_word_wrap = true) noexcept;

    /// Compute the 16.16 advance from `current_x` to the next tab stop.
    Fx16_16 NextTabStopAdvance(Fx16_16 current_x) const noexcept;

    /// Shape, greedy word-wrap, align, and generate glyph runs for `utf8_text`
    /// (`text_len` bytes, clamped to `kMaxTextChars`). `layout_max_width <= 0`
    /// disables soft word wrapping (only explicit `\n` breaks lines).
    bool Layout(const char* utf8_text, u32 text_len, const DWriteFontMetrics& font_metrics, Fx16_16 layout_max_width,
                Fx16_16 layout_max_height, DWriteTextAlignment text_align = DWriteTextAlignment::Leading) noexcept;

    /// Map a layout-space `(x, y)` point to a text position and trailing flag.
    DWriteHitTestMetrics HitTestPoint(Fx16_16 x, Fx16_16 y) const noexcept;

    /// Map a character index (and optional trailing side) to caret geometry.
    DWriteCaretMetrics HitTestTextPosition(u32 text_position, bool is_trailing_hit = false) const noexcept;
};

// ---------------------------------------------------------------------------
// Boot-time Kernel Self-Test
// ---------------------------------------------------------------------------

void D2dDwriteSelfTest();

} // namespace duetos::subsystems::graphics::d2d
