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
//     label's rectangle; the name is drawn transparently, a one-pixel shadow
//     first and the ink on top,
//   - bitmap theme, hovered icon: the name stands in a bar of the accent, in
//     an ink that reaches 4.5:1 on it,
//   - glass theme: the name goes through ChromeTextDraw exactly as before.

#include "host_test_helper.h"

#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/framebuffer.h"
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
            // The name itself: a shadow one pixel down and right, then the ink.
            const TextDraw* shadow = nullptr;
            const TextDraw* ink = nullptr;
            for (const TextDraw& d : g_text)
            {
                if (d.text != kLabels[i])
                {
                    continue;
                }
                EXPECT_TRUE(d.transparent);
                if (d.y == label.y + 1u && shadow == nullptr)
                {
                    shadow = &d;
                }
                if (d.y == label.y)
                {
                    ink = &d;                       // the last pass at the label's own row
                    EXPECT_TRUE(shadow != nullptr); // drawn after the shadow
                }
            }
            EXPECT_TRUE(shadow != nullptr && ink != nullptr);
            if (shadow != nullptr && ink != nullptr)
            {
                EXPECT_EQ(shadow->fg, 0x00000000u);
                EXPECT_EQ(ink->fg, 0x00FFFFFFu);
                EXPECT_TRUE(shadow->x > ink->x - 1u && shadow->x <= ink->x + 1u);
                EXPECT_TRUE(ink->x >= label.x && ink->x + 8u * std::strlen(kLabels[i]) <= label.x + label.w);
            }
        }

        // Hovered icon: the accent bar under its name, readable ink on it;
        // the other names still stand free.
        Paint(id, 1);
        const Box hovered = LabelRect(1, tile_side);
        const u32 accent = theme.taskbar_accent & 0x00FFFFFFu;
        bool bar_found = false;
        for (const Box& o : g_opaque)
        {
            if (Overlaps(o, hovered) && o.rgb == accent && o.h <= 12u)
            {
                bar_found = true;
            }
        }
        EXPECT_TRUE(bar_found);
        bool hovered_ink_found = false;
        for (const TextDraw& d : g_text)
        {
            if (d.text == kLabels[1] && d.y == hovered.y)
            {
                hovered_ink_found = true;
                const long r = Ratio100(d.fg, accent);
                if (r < 450)
                {
                    std::fprintf(stderr, "theme %s: hovered name %06X on accent %06X is %ld.%02ld:1\n", theme.name,
                                 d.fg, accent, r / 100, r % 100);
                }
                EXPECT_TRUE(r >= 450);
            }
        }
        EXPECT_TRUE(hovered_ink_found);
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
