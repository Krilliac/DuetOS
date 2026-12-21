#include "drivers/video/shell_icons.h"

#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{

static_assert(static_cast<u32>(ShellIconId::Calculator) == static_cast<u32>(ThemeRole::Calculator));
static_assert(static_cast<u32>(ShellIconId::Files) == static_cast<u32>(ThemeRole::Files));
static_assert(static_cast<u32>(ShellIconId::Settings) == static_cast<u32>(ThemeRole::Settings));
static_assert(static_cast<u32>(ShellIconId::Browser) == static_cast<u32>(ThemeRole::Browser));
static_assert(static_cast<u32>(ShellIconId::Terminal) == static_cast<u32>(ThemeRole::Terminal));
static_assert(static_cast<u32>(ThemeRole::kCount) == static_cast<u32>(ShellIconId::Terminal) + 1u,
              "a new ThemeRole needs a ShellIconId with the same value");

namespace
{

// One icon's drawing context. Coordinates are given on a 16 unit grid and
// mapped to pixels here, so every glyph below reads as its 16 px drawing.
struct Pen
{
    u32 x;
    u32 y;
    u32 size;
    u32 t; // stroke thickness in px
    u32 ink;

    [[nodiscard]] u32 U(u32 units) const { return (units * size + 8u) / 16u; }
    [[nodiscard]] u32 X(u32 units) const { return x + U(units); }
    [[nodiscard]] u32 Y(u32 units) const { return y + U(units); }
    [[nodiscard]] i32 Xi(u32 units) const { return static_cast<i32>(X(units)); }
    [[nodiscard]] i32 Yi(u32 units) const { return static_cast<i32>(Y(units)); }
    // Half-unit positions, for centres that sit between two grid lines.
    [[nodiscard]] i32 Xh(u32 half_units) const { return static_cast<i32>(x + (half_units * size + 16u) / 32u); }
    [[nodiscard]] i32 Yh(u32 half_units) const { return static_cast<i32>(y + (half_units * size + 16u) / 32u); }
};

u32 AtLeast1(u32 v)
{
    return (v == 0u) ? 1u : v;
}

// Filled block, `radius` in px.
void Fill(const Pen& p, u32 ux, u32 uy, u32 uw, u32 uh, u32 radius = 0u)
{
    FramebufferFillRoundRect(p.X(ux), p.Y(uy), AtLeast1(p.U(uw)), AtLeast1(p.U(uh)), radius, p.ink);
}

// Outlined block: `t` nested 1 px anti-aliased outlines.
void Box(const Pen& p, u32 ux, u32 uy, u32 uw, u32 uh, u32 radius)
{
    const u32 bx = p.X(ux);
    const u32 by = p.Y(uy);
    const u32 bw = p.U(uw);
    const u32 bh = p.U(uh);
    for (u32 i = 0; i < p.t && bw > 2u * i + 1u && bh > 2u * i + 1u; ++i)
    {
        FramebufferDrawRoundRect(bx + i, by + i, bw - 2u * i, bh - 2u * i, (radius > i) ? radius - i : 0u, p.ink);
    }
}

// Horizontal / vertical stroke of the pen thickness, lengths in units.
void HLine(const Pen& p, u32 ux, u32 uy, u32 ulen)
{
    FramebufferFillRect(p.X(ux), p.Y(uy), AtLeast1(p.U(ulen)), p.t, p.ink);
}

void VLine(const Pen& p, u32 ux, u32 uy, u32 ulen)
{
    FramebufferFillRect(p.X(ux), p.Y(uy), p.t, AtLeast1(p.U(ulen)), p.ink);
}

// Slanted stroke between two pixel points: `t` parallel anti-aliased lines,
// stepped along the line's minor axis so the weight matches HLine / VLine.
void Stroke(const Pen& p, i32 x0, i32 y0, i32 x1, i32 y1)
{
    const i32 dx = (x1 > x0) ? x1 - x0 : x0 - x1;
    const i32 dy = (y1 > y0) ? y1 - y0 : y0 - y1;
    for (u32 i = 0; i < p.t; ++i)
    {
        const i32 o = static_cast<i32>(i);
        if (dx >= dy)
        {
            FramebufferDrawLine(x0, y0 + o, x1, y1 + o, p.ink);
        }
        else
        {
            FramebufferDrawLine(x0 + o, y0, x1 + o, y1, p.ink);
        }
    }
}

void Line(const Pen& p, u32 ux0, u32 uy0, u32 ux1, u32 uy1)
{
    Stroke(p, p.Xi(ux0), p.Yi(uy0), p.Xi(ux1), p.Yi(uy1));
}

void Ring(const Pen& p, i32 cx, i32 cy, u32 radius)
{
    FramebufferStrokeArc(cx, cy, static_cast<i32>(radius), 0, 360, p.t, p.ink);
}

void Arc(const Pen& p, i32 cx, i32 cy, u32 radius, i32 start_deg, i32 sweep_deg, u32 thickness)
{
    FramebufferStrokeArc(cx, cy, static_cast<i32>(radius), start_deg, sweep_deg, thickness, p.ink);
}

void Dot(const Pen& p, i32 cx, i32 cy, u32 radius)
{
    FramebufferFillCircle(cx, cy, radius, p.ink);
}

// One bold character centred in the icon box (Help's "?", CharMap's "A").
void Letter(const Pen& p, const char* ch, u32 box_ux, u32 box_uy, u32 box_uw, u32 box_uh)
{
    const u32 bw = p.U(box_uw);
    const u32 bh = p.U(box_uh);
    if (!ChromeTextUsesTtf())
    {
        // The bitmap chrome path fills its glyph cell with a background
        // colour; an icon has none, so draw the 8x8 glyph ink-only.
        FramebufferDrawCharTransparent(p.X(box_ux) + ((bw > 8u) ? (bw - 8u) / 2u : 0u),
                                       p.Y(box_uy) + ((bh > 8u) ? (bh - 8u) / 2u : 0u), ch[0], p.ink);
        return;
    }
    const u32 w = ChromeTextMeasure(ChromeTextRole::Caption, ch, ChromeTextWeight::Bold);
    const u32 tx = p.X(box_ux) + ((bw > w) ? (bw - w) / 2u : 0u);
    const u32 ty = ChromeTextCenterY(ChromeTextRole::Caption, p.Y(box_uy), bh);
    ChromeTextDraw(ChromeTextRole::Caption, tx, ty, ch, p.ink, 0u, ChromeTextWeight::Bold);
}

// Crescent: the part of disc A outside disc B, 3x3 supersampled so the
// horns stay smooth. Centres and radii in 1/16 px.
void Crescent(const Pen& p)
{
    const i32 s = static_cast<i32>(p.size);
    const i32 ax = s * 7;     // 7/16 of the box, in 1/16 px
    const i32 ay = s * 9;     // 9/16
    const i32 ar = s * 6;     // radius 6/16
    const i32 bx = s * 11;    // cut-out disc
    const i32 by = s * 6;     //
    const i32 br = s * 5 + 4; // a little over 5/16
    for (i32 py = 0; py < s; ++py)
    {
        for (i32 px = 0; px < s; ++px)
        {
            u32 hits = 0;
            for (i32 sy = 0; sy < 3; ++sy)
            {
                for (i32 sx = 0; sx < 3; ++sx)
                {
                    // Sample centres at 1/6, 3/6, 5/6 of the pixel.
                    const i32 qx = px * 16 + (sx * 16 + 8) / 3;
                    const i32 qy = py * 16 + (sy * 16 + 8) / 3;
                    const i64 da = static_cast<i64>(qx - ax) * (qx - ax) + static_cast<i64>(qy - ay) * (qy - ay);
                    const i64 db = static_cast<i64>(qx - bx) * (qx - bx) + static_cast<i64>(qy - by) * (qy - by);
                    if (da <= static_cast<i64>(ar) * ar && db > static_cast<i64>(br) * br)
                    {
                        ++hits;
                    }
                }
            }
            if (hits != 0u)
            {
                const u32 alpha = (hits * 255u) / 9u;
                FramebufferBlendPixel(p.x + static_cast<u32>(px), p.y + static_cast<u32>(py),
                                      (alpha << 24) | (p.ink & 0x00FFFFFFu));
            }
        }
    }
}

// Right-pointing filled triangle with its flat side at ux, between uy0 and
// uy1, reaching to utip. Rows are solid; the two slanted edges get an
// anti-aliased line on top.
void PlayTriangle(const Pen& p, u32 ux, u32 uy0, u32 uy1, u32 utip)
{
    const i32 x0 = p.Xi(ux);
    const i32 y0 = p.Yi(uy0);
    const i32 y1 = p.Yi(uy1);
    const i32 tip = p.Xi(utip);
    const i32 half = (y1 - y0) / 2;
    if (half <= 0 || tip <= x0)
    {
        return;
    }
    const i32 mid = y0 + half;
    for (i32 dy = -half; dy <= half; ++dy)
    {
        const i32 ady = (dy < 0) ? -dy : dy;
        const i32 len = ((half - ady) * (tip - x0)) / half;
        if (len > 0)
        {
            FramebufferFillRect(static_cast<u32>(x0), static_cast<u32>(mid + dy), static_cast<u32>(len), 1u, p.ink);
        }
    }
    FramebufferDrawLine(x0, y0, tip, mid, p.ink);
    FramebufferDrawLine(x0, y1, tip, mid, p.ink);
}

void DrawAppFrame(const Pen& p)
{
    // The shared "window / screen" frame several glyphs sit in.
    Box(p, 1, 2, 14, 12, 2u);
}

} // namespace

void ShellIconDraw(ShellIconId icon, u32 x, u32 y, u32 size, u32 ink)
{
    if (!FramebufferAvailable())
    {
        return;
    }
    if (size < 12u)
    {
        size = 12u;
    }
    if (size > 48u)
    {
        size = 48u;
    }
    const Pen p{x, y, size, (size >= 22u) ? 3u : 2u, ink & 0x00FFFFFFu};
    const i32 cx = p.Xi(8);
    const i32 cy = p.Yi(8);

    switch (icon)
    {
    case ShellIconId::Calculator:
        Box(p, 3, 1, 10, 14, 2u);
        Fill(p, 5, 3, 6, 3);
        Fill(p, 5, 8, 2, 2);
        Fill(p, 9, 8, 2, 2);
        Fill(p, 5, 11, 2, 2);
        Fill(p, 9, 11, 2, 2);
        break;
    case ShellIconId::Notes:
        Box(p, 3, 1, 10, 14, 2u);
        HLine(p, 6, 5, 4);
        HLine(p, 6, 8, 4);
        break;
    case ShellIconId::TaskManager:
        Fill(p, 2, 9, 3, 6, 1u);
        Fill(p, 7, 5, 3, 10, 1u);
        Fill(p, 12, 1, 3, 14, 1u);
        break;
    case ShellIconId::LogView:
        DrawAppFrame(p);
        HLine(p, 4, 6, 5);
        HLine(p, 4, 9, 8);
        break;
    case ShellIconId::Files:
        Fill(p, 1, 2, 6, 4, 1u);
        Box(p, 1, 5, 14, 9, 2u);
        break;
    case ShellIconId::Clock:
        Ring(p, cx, cy, p.U(6));
        FramebufferFillRect(static_cast<u32>(cx) - p.t / 2u, p.Y(4), p.t, p.U(4) + p.t / 2u, p.ink);
        FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy) - p.t / 2u, p.U(3), p.t, p.ink);
        break;
    case ShellIconId::GfxDemo:
        Line(p, 8, 2, 2, 13);
        Line(p, 2, 13, 14, 13);
        Line(p, 14, 13, 8, 2);
        break;
    case ShellIconId::Settings:
        // A ring whose eight teeth touch it; a smaller ring leaves the
        // teeth floating and the glyph reads as a sun.
        Ring(p, cx, cy, p.U(4));
        Fill(p, 7, 1, 2, 3, 1u);
        Fill(p, 7, 12, 2, 3, 1u);
        Fill(p, 1, 7, 3, 2, 1u);
        Fill(p, 12, 7, 3, 2, 1u);
        Dot(p, p.Xh(7), p.Yh(7), AtLeast1(p.U(1)));
        Dot(p, p.Xh(25), p.Yh(7), AtLeast1(p.U(1)));
        Dot(p, p.Xh(7), p.Yh(25), AtLeast1(p.U(1)));
        Dot(p, p.Xh(25), p.Yh(25), AtLeast1(p.U(1)));
        break;
    case ShellIconId::ImageView:
        DrawAppFrame(p);
        Dot(p, p.Xi(5), p.Yi(6), AtLeast1(p.U(1)));
        FramebufferDrawLine(p.Xi(4), p.Yi(11), p.Xi(8), p.Yi(7), p.ink);
        FramebufferDrawLine(p.Xi(8), p.Yi(7), p.Xi(12), p.Yi(11), p.ink);
        FramebufferDrawLine(p.Xi(4), p.Yi(11) - 1, p.Xi(8), p.Yi(7) - 1, p.ink);
        FramebufferDrawLine(p.Xi(8), p.Yi(7) - 1, p.Xi(12), p.Yi(11) - 1, p.ink);
        break;
    case ShellIconId::About:
        Ring(p, cx, cy, p.U(6));
        Dot(p, cx, p.Yi(5), AtLeast1(p.U(1)));
        FramebufferFillRect(static_cast<u32>(cx) - p.t / 2u, p.Y(7), p.t, p.U(5), p.ink);
        break;
    case ShellIconId::Help:
        Ring(p, cx, cy, p.U(6));
        Letter(p, "?", 0, 0, 16, 16);
        break;
    case ShellIconId::Browser:
    {
        Ring(p, cx, cy, p.U(6));
        FramebufferFillRect(p.X(2), static_cast<u32>(cy), p.U(12), 1u, p.ink);
        // Two meridians: arcs of a wider circle through both poles.
        const i32 off = static_cast<i32>((size * 9u + 16u) / 32u);
        const u32 mr = (size * 15u + 16u) / 32u;
        Arc(p, cx - off, cy, mr, -53, 106, 1u);
        Arc(p, cx + off, cy, mr, 127, 106, 1u);
        break;
    }
    case ShellIconId::Calendar:
        Box(p, 2, 3, 12, 11, 2u);
        Fill(p, 2, 3, 12, 3, 1u);
        Fill(p, 5, 1, 2, 3, 1u);
        Fill(p, 9, 1, 2, 3, 1u);
        Fill(p, 5, 9, 2, 2);
        Fill(p, 9, 9, 2, 2);
        break;
    case ShellIconId::NotifyCenter:
        Arc(p, cx, p.Yi(7), p.U(4), 180, 180, p.t);
        VLine(p, 3, 7, 4);
        FramebufferFillRect(p.X(13) - p.t, p.Y(7), p.t, p.U(4), p.ink);
        HLine(p, 2, 11, 12);
        Dot(p, cx, p.Yi(14), AtLeast1(p.U(1)));
        break;
    case ShellIconId::Sysmon:
        Line(p, 1, 9, 4, 9);
        Line(p, 4, 9, 6, 4);
        Line(p, 6, 4, 9, 13);
        Line(p, 9, 13, 11, 8);
        Line(p, 11, 8, 15, 8);
        break;
    case ShellIconId::HexView:
        for (u32 row = 0; row < 3u; ++row)
        {
            Fill(p, 2, 3 + row * 4u, 5, 2);
            Fill(p, 9, 3 + row * 4u, 5, 2);
        }
        break;
    case ShellIconId::CharMap:
        Box(p, 2, 2, 12, 12, 2u);
        Letter(p, "A", 2, 2, 12, 12);
        break;
    case ShellIconId::Terminal:
        DrawAppFrame(p);
        Line(p, 4, 6, 6, 8);
        Line(p, 6, 8, 4, 10);
        HLine(p, 8, 10, 4);
        break;
    case ShellIconId::Network:
        Arc(p, cx, p.Yi(13), p.U(9), -135, 90, p.t);
        Arc(p, cx, p.Yi(13), p.U(6), -135, 90, p.t);
        Arc(p, cx, p.Yi(13), p.U(3), -135, 90, p.t);
        Dot(p, cx, p.Yi(13), AtLeast1(p.U(1)));
        break;
    case ShellIconId::Device:
        Box(p, 4, 4, 8, 8, 1u);
        Fill(p, 6, 1, 1, 3);
        Fill(p, 9, 1, 1, 3);
        Fill(p, 6, 12, 1, 3);
        Fill(p, 9, 12, 1, 3);
        Fill(p, 1, 6, 3, 1);
        Fill(p, 1, 9, 3, 1);
        Fill(p, 12, 6, 3, 1);
        Fill(p, 12, 9, 3, 1);
        break;
    case ShellIconId::Shield:
        Line(p, 2, 3, 8, 1);
        Line(p, 8, 1, 14, 3);
        VLine(p, 2, 3, 5);
        FramebufferFillRect(p.X(14) - p.t + 1u, p.Y(3), p.t, p.U(5), p.ink);
        Line(p, 2, 8, 8, 14);
        Line(p, 14, 8, 8, 14);
        break;
    case ShellIconId::Inspect:
        Ring(p, p.Xi(7), p.Yi(7), p.U(4));
        Dot(p, p.Xi(7), p.Yi(7), AtLeast1(p.U(1)));
        Line(p, 10, 10, 14, 14);
        break;
    case ShellIconId::Search:
        Ring(p, p.Xi(7), p.Yi(7), p.U(4));
        Line(p, 10, 10, 14, 14);
        break;
    case ShellIconId::Speaker:
    {
        Fill(p, 2, 6, 3, 4);
        const u32 cone = p.U(3);
        for (u32 dx = 0; dx < cone; ++dx)
        {
            FramebufferFillRect(p.X(5) + dx, p.Y(6) - dx, 1u, p.U(4) + 2u * dx, p.ink);
        }
        Arc(p, p.Xi(8), cy, p.U(3), -45, 90, p.t);
        Arc(p, p.Xi(8), cy, p.U(6), -45, 90, p.t);
        break;
    }
    case ShellIconId::Window:
        DrawAppFrame(p);
        Fill(p, 1, 2, 14, 4, 2u);
        break;
    case ShellIconId::Action:
        Ring(p, cx, cy, p.U(6));
        PlayTriangle(p, 6, 5, 11, 11);
        break;
    case ShellIconId::Equals:
        Fill(p, 3, 5, 10, 2, 1u);
        Fill(p, 3, 9, 10, 2, 1u);
        break;
    case ShellIconId::Lock:
        Arc(p, cx, p.Yi(7), p.U(3), 180, 180, p.t);
        Fill(p, 3, 7, 10, 8, 2u);
        break;
    case ShellIconId::Sleep:
        Crescent(p);
        break;
    case ShellIconId::Restart:
        Arc(p, cx, cy, p.U(5), -30, 300, p.t);
        VLine(p, 12, 2, 4);
        HLine(p, 9, 5, 4);
        break;
    case ShellIconId::Power:
        Arc(p, cx, p.Yi(9), p.U(5), -60, 300, p.t);
        FramebufferFillRect(static_cast<u32>(cx) - p.t / 2u, p.Y(2), p.t, p.U(6), p.ink);
        break;
    case ShellIconId::Keyboard:
        Box(p, 1, 4, 14, 9, 2u);
        Fill(p, 4, 6, 2, 2);
        Fill(p, 7, 6, 2, 2);
        Fill(p, 10, 6, 2, 2);
        Fill(p, 5, 9, 6, 2);
        break;
    case ShellIconId::App:
    case ShellIconId::kCount:
    default:
        Box(p, 2, 2, 12, 12, 3u);
        Fill(p, 6, 6, 4, 4, 1u);
        break;
    }
}

} // namespace duetos::drivers::video
