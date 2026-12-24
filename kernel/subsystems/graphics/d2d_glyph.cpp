#include "subsystems/graphics/d2d_glyph.h"

namespace duetos::subsystems::graphics::d2d
{

namespace
{

using drivers::video::TtfFont;
using drivers::video::TtfPoint;

// Outline coordinates: 1/256 pixel. The largest em is 32767 pixels and a glyph
// reaches a few em, so they fit an i32 with room to spare.
constexpr i32 kSub = 256;

// A pixel that is covered completely, in the units of D2dGlyphScratch::cover.
constexpr i32 kFullCover = kSub * kSub * 2;

// Windows-1252 0x80..0x9F; 0xFFFD where the code page has no character.
constexpr u16 kCp1252High[32] = {
    0x20ACu, 0xFFFDu, 0x201Au, 0x0192u, 0x201Eu, 0x2026u, 0x2020u, 0x2021u, 0x02C6u, 0x2030u, 0x0160u,
    0x2039u, 0x0152u, 0xFFFDu, 0x017Du, 0xFFFDu, 0xFFFDu, 0x2018u, 0x2019u, 0x201Cu, 0x201Du, 0x2022u,
    0x2013u, 0x2014u, 0x02DCu, 0x2122u, 0x0161u, 0x203Au, 0x0153u, 0xFFFDu, 0x017Eu, 0x0178u,
};

constexpr u32 CodePointOf(u8 ch) noexcept
{
    return (ch >= 0x80u && ch < 0xA0u) ? kCp1252High[ch - 0x80u] : ch;
}

struct SubPoint
{
    i32 x;
    i32 y;
};

constexpr SubPoint Middle(SubPoint a, SubPoint b) noexcept
{
    return SubPoint{(a.x + b.x) / 2, (a.y + b.y) / 2};
}

bool AddEdge(D2dGlyphScratch& s, SubPoint a, SubPoint b) noexcept
{
    if (a.y == b.y)
    {
        return true; // level lines bound no row
    }
    if (s.edge_count >= D2dGlyphScratch::kMaxEdges)
    {
        return false;
    }
    s.edges[s.edge_count++] =
        (a.y < b.y) ? D2dGlyphScratch::Edge{a.x, a.y, b.x, b.y, 1} : D2dGlyphScratch::Edge{b.x, b.y, a.x, a.y, -1};
    return true;
}

// The curve from `a` to `b` with control point `c`, as at most `max_steps` lines.
bool AddCurve(D2dGlyphScratch& s, SubPoint a, SubPoint c, SubPoint b, i32 max_steps) noexcept
{
    // n lines stay within bend / (4 n^2) of the curve; a tenth of a pixel is enough.
    const i64 bend_x = static_cast<i64>(a.x) - 2LL * c.x + b.x;
    const i64 bend_y = static_cast<i64>(a.y) - 2LL * c.y + b.y;
    const i64 bend = (bend_x < 0 ? -bend_x : bend_x) + (bend_y < 0 ? -bend_y : bend_y);
    i32 steps = 1;
    while (steps < max_steps && bend > static_cast<i64>(steps) * steps * (kSub * 4 / 10))
    {
        ++steps;
    }
    SubPoint from = a;
    for (i32 i = 1; i <= steps; ++i)
    {
        SubPoint to = b;
        if (i < steps)
        {
            const i64 t = i;
            const i64 u = steps - i;
            const i64 all = static_cast<i64>(steps) * steps;
            to.x = static_cast<i32>((u * u * a.x + 2 * u * t * c.x + t * t * b.x) / all);
            to.y = static_cast<i32>((u * u * a.y + 2 * u * t * c.y + t * t * b.y) / all);
        }
        if (!AddEdge(s, from, to))
        {
            return false;
        }
        from = to;
    }
    return true;
}

// One closed contour, `count` points from `p`. Between two control points in a
// row TrueType implies a point halfway.
template <typename ToSub>
bool AddContour(D2dGlyphScratch& s, const TtfPoint* p, u32 count, i32 max_steps, const ToSub& to_sub) noexcept
{
    const SubPoint first = to_sub(p[0]);
    const SubPoint last = to_sub(p[count - 1u]);
    const SubPoint start = p[0].on_curve ? first : (p[count - 1u].on_curve ? last : Middle(first, last));
    SubPoint at = start;
    SubPoint control = start;
    bool have_control = false;
    for (u32 i = 0u; i < count; ++i)
    {
        const SubPoint q = to_sub(p[i]);
        if (p[i].on_curve)
        {
            if (!(have_control ? AddCurve(s, at, control, q, max_steps) : AddEdge(s, at, q)))
            {
                return false;
            }
            at = q;
            have_control = false;
            continue;
        }
        if (have_control)
        {
            const SubPoint mid = Middle(control, q);
            if (!AddCurve(s, at, control, mid, max_steps))
            {
                return false;
            }
            at = mid;
        }
        control = q;
        have_control = true;
    }
    return have_control ? AddCurve(s, at, control, start, max_steps) : AddEdge(s, at, start);
}

// Record a piece of an edge inside one pixel row: it runs from column position
// `xa` to `xb` (relative to the tile) over `dy` of the row. Everything right of
// it is covered by dy more. Pieces left of the tile count in full; pieces right
// of it do not matter to it.
void CoverRow(i32* cover, i32 xa, i32 xb, i32 dy, i32 tile_columns) noexcept
{
    const i32 right = tile_columns * kSub;
    if (xa > xb)
    {
        const i32 t = xa;
        xa = xb;
        xb = t;
    }
    if (xa >= right)
    {
        return;
    }
    if (xb <= 0)
    {
        cover[0] += dy * kSub * 2;
        return;
    }
    if (xa < 0)
    {
        const i32 outside =
            static_cast<i32>(static_cast<i64>(dy) * -static_cast<i64>(xa) / (static_cast<i64>(xb) - xa));
        cover[0] += outside * kSub * 2;
        dy -= outside;
        xa = 0;
    }
    if (xb > right)
    {
        dy = static_cast<i32>(static_cast<i64>(dy) * (right - xa) / (static_cast<i64>(xb) - xa));
        xb = right;
    }

    i32 from = xa;
    i32 done = 0;
    for (i32 col = xa / kSub;; ++col)
    {
        const i32 left = col * kSub;
        const i32 to = (xb <= left + kSub) ? xb : left + kSub;
        // Shares of dy are differences of one running total, so they add up exactly.
        const i32 reached = (to == xb) ? dy : static_cast<i32>(static_cast<i64>(dy) * (to - xa) / (xb - xa));
        const i32 part = reached - done;
        const i32 inside = (from - left) + (to - left);
        cover[col] += part * (kSub * 2 - inside);
        cover[col + 1] += part * inside;
        if (to == xb)
        {
            return;
        }
        from = to;
        done = reached;
    }
}

constexpr i32 FloorPixel(i32 v) noexcept
{
    return (v >= 0) ? v / kSub : -((-v + kSub - 1) / kSub);
}

// Ends early when the drawing must stop; the caller asks before the next letter.
void FillEdges(D2dRenderTarget& rt, const D2dBrush& brush, D2dGlyphScratch& s, const D2dRect& box) noexcept
{
    for (i32 y = box.top; y < box.bottom; ++y)
    {
        if (!rt.Visit(static_cast<u32>(box.right - box.left)))
        {
            return;
        }
        const i32 row_top = y * kSub;
        const Fx16_16 center_y = FxAdd(FxFromInt(y), kFxHalf);
        for (i32 left = box.left; left < box.right; left += D2dGlyphScratch::kTileColumns)
        {
            const i32 rest = box.right - left;
            const i32 columns = (rest < D2dGlyphScratch::kTileColumns) ? rest : D2dGlyphScratch::kTileColumns;
            for (i32 i = 0; i < columns + 2; ++i)
            {
                s.cover[i] = 0;
            }
            for (u32 i = 0u; i < s.edge_count; ++i)
            {
                const D2dGlyphScratch::Edge& e = s.edges[i];
                const i32 top = (e.y0 > row_top) ? e.y0 : row_top;
                const i32 bottom = (e.y1 < row_top + kSub) ? e.y1 : row_top + kSub;
                if (top >= bottom)
                {
                    continue;
                }
                const i64 dx = static_cast<i64>(e.x1) - e.x0;
                const i64 dy = static_cast<i64>(e.y1) - e.y0;
                const i32 xa = e.x0 + static_cast<i32>(dx * (static_cast<i64>(top) - e.y0) / dy);
                const i32 xb = e.x0 + static_cast<i32>(dx * (static_cast<i64>(bottom) - e.y0) / dy);
                CoverRow(s.cover, xa - left * kSub, xb - left * kSub, (bottom - top) * e.winding, columns);
            }
            i32 sum = 0;
            for (i32 i = 0; i < columns; ++i)
            {
                sum += s.cover[i];
                const i32 amount = (sum < 0) ? -sum : sum;
                const u32 full = static_cast<u32>((amount < kFullCover) ? amount : kFullCover);
                const u8 coverage = static_cast<u8>((full * 255u + kFullCover / 2) / static_cast<u32>(kFullCover));
                if (coverage != 0u)
                {
                    const Fx16_16 center_x = FxAdd(FxFromInt(left + i), kFxHalf);
                    rt.BlendPixel(left + i, y, D2dSampleBrush(brush, center_x, center_y), coverage);
                }
            }
        }
    }
}

} // namespace

bool D2dFontTable::Refresh() noexcept
{
    const TtfFont* primary = drivers::video::TtfChromeFontGet();
    if (primary == nullptr || primary->units_per_em == 0u)
    {
        ready = false;
        return false;
    }
    const u32 now = drivers::video::TtfChromeFontGeneration();
    if (ready && generation == now)
    {
        return true;
    }
    for (u32 i = 0u; i < 256u; ++i)
    {
        const u32 code = CodePointOf(static_cast<u8>(i));
        const TtfFont& found = drivers::video::TtfResolveFace(*primary, code);
        face[i] = &found;
        glyph[i] = drivers::video::TtfGlyphIndex(found, code);
        const auto metric = drivers::video::TtfGetHMetric(found, glyph[i]);
        per_em[i] =
            (metric.has_value() && found.units_per_em != 0u)
                ? static_cast<Fx16_16>((static_cast<i64>(metric.value().advance_width) * kFxOne) / found.units_per_em)
                : kFxHalf;
    }
    generation = now;
    ready = true;
    return true;
}

void D2dInitTextMetrics(DWriteFontMetrics& out, D2dFontTable& font, Fx16_16 em_size, bool monospace) noexcept
{
    const bool have_font = font.Refresh();
    if (monospace)
    {
        DWriteInitMonospaceMetrics(out, em_size);
        return;
    }
    DWriteInitProportionalMetrics(out, em_size);
    if (!have_font)
    {
        return;
    }
    for (u32 i = 0x20u; i < kDWriteAsciiTableSize; ++i)
    {
        out.ascii_advances[i] = FxMul(out.em_size, font.per_em[i]);
    }
    out.ascii_advances[static_cast<u8>('\t')] = FxMul(out.ascii_advances[static_cast<u8>(' ')], FxFromInt(4));
    for (u32 i = 0u; i < 128u; ++i)
    {
        out.high_advances[i] = FxMul(out.em_size, font.per_em[128u + i]);
    }
    out.has_high_advances = true;
    // The built-in pairs belong to the built-in advances; the parser reads no kerning.
    out.kerning_pair_count = 0u;
}

bool D2dFillGlyph(D2dRenderTarget& rt, const D2dBrush& brush, const D2dFontTable& font, D2dGlyphScratch& scratch, u8 ch,
                  Fx16_16 pen_x, i32 baseline, Fx16_16 em_size, Fx16_16 cell) noexcept
{
    if (!font.ready || em_size <= kFxZero)
    {
        return false;
    }
    const TtfFont& face = *font.face[ch];
    const auto decoded =
        drivers::video::TtfDecodeGlyph(face, font.glyph[ch], scratch.points, D2dGlyphScratch::kMaxPoints,
                                       scratch.contour_ends, D2dGlyphScratch::kMaxContours);
    if (!decoded.has_value() || face.units_per_em == 0u)
    {
        return false;
    }
    const drivers::video::TtfGlyph& outline = decoded.value();

    const i64 units = face.units_per_em;
    i64 em_x = em_size; // pixels per em across, 16.16
    i64 origin_x = static_cast<i64>(pen_x) / kSub;
    if (cell > kFxZero)
    {
        const i64 width = static_cast<i64>(em_size) * font.per_em[ch] / kFxOne;
        if (width > cell)
        {
            em_x = em_x * cell / width;
        }
        else
        {
            origin_x += (cell - width) / 2 / kSub;
        }
    }
    const auto to_sub = [&](const TtfPoint& p) noexcept
    {
        i32 up = static_cast<i32>(static_cast<i64>(p.y) * em_size / units / kSub);
        // Round letters reach a little below the baseline. Less than half a
        // pixel of that would only smear the line into the next row.
        if (up > -kSub / 2 && up < kSub / 2)
        {
            up = 0;
        }
        return SubPoint{static_cast<i32>(origin_x + static_cast<i64>(p.x) * em_x / units / kSub),
                        static_cast<i32>(static_cast<i64>(baseline) * kSub - up)};
    };

    // Skip glyphs outside the clip before the work on their curves.
    const SubPoint low = to_sub(TtfPoint{outline.x_min, outline.y_min, true});
    const SubPoint high = to_sub(TtfPoint{outline.x_max, outline.y_max, true});
    const D2dRect box = D2dRect::Intersect(rt.CurrentClip(), D2dRect{FloorPixel(low.x) - 1, FloorPixel(high.y) - 1,
                                                                     FloorPixel(high.x) + 2, FloorPixel(low.y) + 2});
    if (outline.contour_count == 0u || box.IsEmpty())
    {
        return true;
    }

    // Fewer lines per curve if the outline would not fit; one line per point always does.
    for (i32 max_steps = 16; max_steps > 0; max_steps /= 2)
    {
        scratch.edge_count = 0u;
        bool fits = true;
        u32 start = 0u;
        for (u16 c = 0u; fits && c < outline.contour_count; ++c)
        {
            const u32 end = static_cast<u32>(outline.endpoints[c]) + 1u;
            fits = AddContour(scratch, outline.points + start, end - start, max_steps, to_sub);
            start = end;
        }
        if (fits)
        {
            FillEdges(rt, brush, scratch, box);
            return true;
        }
    }
    return false;
}

} // namespace duetos::subsystems::graphics::d2d
