// Desktop icon names stand on the wallpaper, not in bars
// (lane fx-toolbar-launcher, picture review of 2026-12-21).
//
// On the five bitmap themes every icon name sat in a near-black bar: the
// 8x8 text path paints an opaque cell behind each glyph, and the painter
// handed it a fixed chip colour. Four icons looked selected at once.
//
// DesktopIconsPaint and its layout are lifted out of desktop_icons.cpp and
// run against a recorder over theme.cpp's own palettes. Properties:
//   - bitmap theme, icon not hovered: nothing opaque is painted in the
//     label's rectangle; the name is drawn transparently, once, over an
//     outline of the opposite pole on all eight neighbours, so it reads on
//     whatever the wallpaper painted there (white on Duet Classic's teal
//     was 3.97:1 with only a shadow below and right),
//   - bitmap theme, hovered icon: the name stands, drawn once, in a bar of
//     the accent 12 px high (the 8 px text plus 4) with 4 px at each end, in
//     an ink that reaches 4.5:1 on it,
//   - glass theme: the name goes through ChromeTextDraw exactly as before.

#include "host_test_helper.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/quick_launcher_ink.h"
#include "drivers/video/theme.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u8;

struct Box
{
    u32 x, y, w, h, rgb;
};
struct TextDraw
{
    std::string text;
    u32 x, y, fg;
    bool transparent; // FramebufferDrawStringTransparent: no cell behind the glyphs
};

std::vector<Box> g_opaque; // every opaque rectangle painted, text cells included
std::vector<TextDraw> g_text;

} // namespace

namespace duetos::drivers::video
{

namespace
{

// The twelve palettes, the kThemes table and g_current, as theme.cpp has them.
#include "dil_theme_tables.inc"

} // namespace

const Theme& ThemeCurrent()
{
    return *kThemes[static_cast<u32>(g_current)];
}

bool ThemeTactilityEffective()
{
    return ThemeCurrent().tactility_enabled;
}

u32 ShellTopStripHeight() noexcept
{
    return 0u;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = 1024;
    info.height = 768;
    info.pitch = 4096;
    info.bpp = 32;
    return info;
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    g_opaque.push_back({x, y, w, h, rgb & 0x00FFFFFFu});
}

void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32 /*radius*/, u32 rgb)
{
    g_opaque.push_back({x, y, w, h, rgb & 0x00FFFFFFu});
}

void FramebufferDrawRoundRect(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*radius*/, u32 /*rgb*/) {}

void FramebufferDrawStringTransparent(u32 x, u32 y, const char* text, u32 fg)
{
    g_text.push_back({text, x, y, fg & 0x00FFFFFFu, true});
}

bool ChromeTextUsesTtf()
{
    return ThemeCurrent().font_kind == Theme::FontKind::Ttf;
}

// The bitmap path is 8 px per character; the TTF face is narrower.
u32 ChromeTextMeasure(ChromeTextRole /*role*/, const char* text, ChromeTextWeight /*weight*/)
{
    const u32 n = (text == nullptr) ? 0u : static_cast<u32>(std::strlen(text));
    return ChromeTextUsesTtf() ? n * 6u : n * 8u;
}

// What chrome_text.cpp does: the TTF path blends glyphs over what is there,
// the bitmap path stamps an opaque `bg` cell behind every glyph.
void ChromeTextDraw(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg, ChromeTextWeight weight)
{
    g_text.push_back({text, x, y, fg & 0x00FFFFFFu, false});
    if (!ChromeTextUsesTtf())
    {
        g_opaque.push_back({x, y, ChromeTextMeasure(role, text, weight), 8u, bg & 0x00FFFFFFu});
    }
}

namespace
{

// desktop_icons.cpp's icon table, grid constants and helpers.
#include "dil_icon_table.inc"
#include "dil_grid.inc"
#include "dil_luma.inc"
#include "dil_icon_cell.inc"

// The tile and its glyph are not under test.
void BlendRoundRectVGradient(u32, u32, u32, u32, u32, u32, u32, u32) {}
void DrawGlyph(IconGlyph, u32, u32, u32, u32) {}

} // namespace

#include "dil_paint.inc"

} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;

double Linear(u32 c8)
{
    const double c = static_cast<double>(c8) / 255.0;
    return (c <= 0.04045) ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4);
}

double Luminance(u32 rgb)
{
    return 0.2126 * Linear((rgb >> 16) & 0xFFu) + 0.7152 * Linear((rgb >> 8) & 0xFFu) + 0.0722 * Linear(rgb & 0xFFu);
}

long Ratio100(u32 a, u32 b)
{
    double hi = Luminance(a);
    double lo = Luminance(b);
    if (hi < lo)
    {
        const double t = hi;
        hi = lo;
        lo = t;
    }
    return std::lround((hi + 0.05) / (lo + 0.05) * 100.0);
}

const char* const kLabels[] = {"Task Manager", "Kernel Log", "Inspect", "Files"};

// The rectangle the name of icon `i` occupies: the row under the tile,
// across the cell.
Box LabelRect(u32 i, u32 tile_side)
{
    u32 cell_x = 0, cell_y = 0;
    IconCell(i, &cell_x, &cell_y);
    return {cell_x, cell_y + 2u + tile_side + 6u, kCellW, 8u, 0u};
}

bool Overlaps(const Box& a, const Box& b)
{
    return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

void Paint(ThemeId id, int hover)
{
    g_current = id;
    g_hover = hover;
    g_opaque.clear();
    g_text.clear();
    DesktopIconsPaint();
}

} // namespace

int main()
{
    g_icon_count = 4;
    for (u32 i = 0; i < 4u; ++i)
    {
        g_icons[i] = Icon{kLabels[i], static_cast<IconGlyph>(i), i};
    }

    u32 bitmap_themes = 0;
    u32 glass_themes = 0;
    for (u32 t = 0; t < static_cast<u32>(ThemeId::kCount); ++t)
    {
        const ThemeId id = static_cast<ThemeId>(t);
        Paint(id, -1);
        const Theme& theme = ThemeCurrent();
        const bool glass = theme.font_kind == Theme::FontKind::Ttf;
        const u32 tile_side = (theme.surface_radius != 0u && theme.tactility_enabled) ? kAuroraTile : kTileW;

        if (glass)
        {
            // Unchanged: one ChromeTextDraw per icon, white on a dark
            // desktop and the dark ink on a light one.
            ++glass_themes;
            const bool light = (id == ThemeId::DuetLight || id == ThemeId::DuetAeroLight);
            EXPECT_EQ(static_cast<u32>(g_text.size()), 4u);
            for (const TextDraw& d : g_text)
            {
                EXPECT_TRUE(!d.transparent);
                EXPECT_EQ(d.fg, light ? 0x00111A24u : 0x00FFFFFFu);
            }
            continue;
        }
        ++bitmap_themes;

        // No icon hovered: nothing opaque under any name.
        for (u32 i = 0; i < 4u; ++i)
        {
            const Box label = LabelRect(i, tile_side);
            for (const Box& o : g_opaque)
            {
                if (Overlaps(o, label))
                {
                    std::fprintf(stderr, "theme %s: '%s' stands in a bar of %06X (%ux%u)\n", theme.name, kLabels[i],
                                 o.rgb, o.w, o.h);
                }
                EXPECT_TRUE(!Overlaps(o, label));
            }
            // The name itself: an outline on all eight neighbours first,
            // then the ink, once (a second pass one pixel right closed the
            // counters of M and n).
            bool neighbour[3][3] = {};
            std::vector<TextDraw> draws; // every draw of this name, in paint order
            for (const TextDraw& d : g_text)
            {
                if (d.text == kLabels[i])
                {
                    EXPECT_TRUE(d.transparent);
                    draws.push_back(d);
                }
            }
            if (draws.size() != 9u)
            {
                std::fprintf(stderr, "theme %s: '%s' takes %u draws, not 8 outline passes and the ink\n", theme.name,
                             kLabels[i], static_cast<u32>(draws.size()));
            }
            EXPECT_EQ(static_cast<u32>(draws.size()), 9u);
            if (draws.empty())
            {
                continue;
            }
            // The ink is the last pass, on the label's own row.
            const u32 ink_x = draws.back().x;
            const u32 ink_fg = draws.back().fg;
            EXPECT_EQ(draws.back().y, label.y);
            for (size_t k = 0; k + 1u < draws.size(); ++k)
            {
                const u32 dx = draws[k].x + 1u - ink_x; // 0..2 for the eight neighbours
                const u32 dy = draws[k].y + 1u - label.y;
                EXPECT_TRUE(dx <= 2u && dy <= 2u && !(dx == 1u && dy == 1u));
                if (dx <= 2u && dy <= 2u)
                {
                    neighbour[dy][dx] = true;
                }
                // The opposite pole of the ink: the name never depends on the wallpaper.
                EXPECT_TRUE(Ratio100(draws[k].fg, ink_fg) >= 1500);
            }
            for (u32 dy = 0; dy < 3u; ++dy)
            {
                for (u32 dx = 0; dx < 3u; ++dx)
                {
                    EXPECT_TRUE(neighbour[dy][dx] == !(dx == 1u && dy == 1u));
                }
            }
            EXPECT_TRUE(Ratio100(ink_fg, theme.desktop_bg & 0x00FFFFFFu) >= 450);
            EXPECT_TRUE(ink_x >= label.x && ink_x + 8u * std::strlen(kLabels[i]) <= label.x + label.w);
        }

        // Hovered icon: the accent bar under its name, readable ink on it;
        // the other names still stand free.
        Paint(id, 1);
        const Box hovered = LabelRect(1, tile_side);
        const u32 accent = theme.taskbar_accent & 0x00FFFFFFu;
        Box bar{};
        bool bar_found = false;
        for (const Box& o : g_opaque)
        {
            if (Overlaps(o, hovered) && o.rgb == accent && o.h <= 12u)
            {
                bar_found = true;
                bar = o;
            }
        }
        EXPECT_TRUE(bar_found);
        u32 hovered_draws = 0;
        for (const TextDraw& d : g_text)
        {
            if (d.text == kLabels[1])
            {
                // On the bar the name is drawn once and needs no outline.
                ++hovered_draws;
                EXPECT_EQ(d.y, hovered.y);
                // The band is the 8 px text plus 4, with 4 px at each end.
                if (bar.h != 12u || bar.y + 2u != d.y || bar.x + 4u != d.x ||
                    bar.x + bar.w != d.x + 8u * static_cast<u32>(std::strlen(kLabels[1])) + 4u)
                {
                    std::fprintf(stderr, "theme %s: hover bar %u,%u %ux%u around text at %u,%u\n", theme.name, bar.x,
                                 bar.y, bar.w, bar.h, d.x, d.y);
                }
                EXPECT_EQ(bar.h, 12u);
                EXPECT_EQ(bar.y + 2u, d.y);
                EXPECT_EQ(bar.x + 4u, d.x);
                EXPECT_EQ(bar.x + bar.w, d.x + 8u * static_cast<u32>(std::strlen(kLabels[1])) + 4u);
                const long r = Ratio100(d.fg, accent);
                if (r < 450)
                {
                    std::fprintf(stderr, "theme %s: hovered name %06X on accent %06X is %ld.%02ld:1\n", theme.name,
                                 d.fg, accent, r / 100, r % 100);
                }
                EXPECT_TRUE(r >= 450);
            }
        }
        EXPECT_EQ(hovered_draws, 1u);
        // The hover tile holds the name bar of the longest name too.
        Paint(id, 0);
        Box wide_bar{};
        Box hover_tile{};
        for (const Box& o : g_opaque)
        {
            if (Overlaps(o, LabelRect(0, tile_side)))
            {
                (o.h <= 12u ? wide_bar : hover_tile) = o;
            }
        }
        if (hover_tile.x > wide_bar.x || hover_tile.x + hover_tile.w < wide_bar.x + wide_bar.w)
        {
            std::fprintf(stderr, "theme %s: name bar %u+%u sticks out of the hover tile %u+%u\n", theme.name, wide_bar.x,
                         wide_bar.w, hover_tile.x, hover_tile.w);
        }
        EXPECT_TRUE(wide_bar.w != 0u && hover_tile.x <= wide_bar.x &&
                    hover_tile.x + hover_tile.w >= wide_bar.x + wide_bar.w);
        Paint(id, 1);
        const Box other = LabelRect(0, tile_side);
        for (const Box& o : g_opaque)
        {
            EXPECT_TRUE(!(Overlaps(o, other) && o.h <= 12u));
        }
    }
    EXPECT_EQ(bitmap_themes, 5u);
    EXPECT_EQ(glass_themes, 7u);

    return ::duetos_host_test::finish_main("tests/host/test_desktop_icon_labels.cpp");
}
