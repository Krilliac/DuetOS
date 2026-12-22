#include "drivers/video/desktop_icons.h"

#include "apps/dbg.h"
#include "arch/x86_64/serial.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/quick_launcher_ink.h"
#include "drivers/video/theme.h"
#include "security/auth.h"

namespace duetos::drivers::video
{

namespace
{

struct Icon
{
    const char* label;
    IconGlyph glyph;
    WindowHandle target;
};

// Fixed capacity — the grid wraps into extra columns, so this is the only
// ceiling on how many destinations the desktop can surface.
constexpr u32 kMaxIcons = 16;
Icon g_icons[kMaxIcons] = {};
u32 g_icon_count = 0;
int g_hover = -1; // index of the hovered icon, or -1

// Grid layout. docs/aurora-theme/README.md §1 specifies a 2-column grid
// of cells at the top-left, filled left-to-right; the reference desktop
// reads Task Manager / Kernel Log across the top row and Inspect / Files
// across the second. Column-major filling — which is what this used to
// do — put the second icon UNDER the first, which is the layout of a
// nine-item Windows-style column, not of the design's 2x2 block.
constexpr u32 kTopY = 24;
constexpr u32 kColX0 = 18;
constexpr u32 kColStride = 108;
constexpr u32 kRowPitch = 92;
constexpr u32 kCellW = 98;
constexpr u32 kCellH = 84;
constexpr u32 kTileW = 56;
constexpr u32 kBottomReserve = 52;
constexpr u32 kGridCols = 2;

u32 EffectiveTopY()
{
    const u32 strip_h = ShellTopStripHeight();
    return (strip_h > 0u) ? (strip_h + 14u) : kTopY;
}

// Longest label the paint pass will render before truncating. 20 covers
// every registered label with room to spare; the cell-width clamp below
// is what actually decides where the text stops.
constexpr u32 kMaxLabel = 20;

// 0x00RRGGBB, matching the rest of the chrome.
constexpr u32 kWhite = 0x00FFFFFFu;
constexpr u32 kTileBorder = 0x00101418u;

// Aurora tile metrics — docs/aurora-theme/README.md §1 "Desktop icon",
// scaled to the 1024x768 column of IMPLEMENTATION.md §7 (52 -> 40 px
// tile, radius 14 -> 10).
constexpr u32 kAuroraTile = 40;
constexpr u32 kAuroraRadius = 10;

u32 Rec601Luma(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFu;
    const u32 g = (rgb >> 8) & 0xFFu;
    const u32 b = rgb & 0xFFu;
    return (299u * r + 587u * g + 114u * b) / 1000u;
}

// Blend a rounded rectangle filled with a vertical alpha ramp of `rgb`,
// from `a_top` at the first row to `a_bot` at the last, with smooth
// integer anti-aliased corners matching `AaRoundFillCoverage`. This is
// the one primitive the Aurora icon tile needs that the framebuffer
// doesn't already have: FillRoundRect is opaque, BlendFill is square,
// and the design's tile is both rounded AND translucent so the
// wallpaper's glow reads through it.
void BlendRoundRectVGradient(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb, u32 a_top, u32 a_bot)
{
    if (w == 0 || h == 0)
    {
        return;
    }
    const u32 max_r = (w < h ? w : h) / 2u;
    const u32 r = (radius > max_r) ? max_r : radius;
    const u32 rgb24 = rgb & 0x00FFFFFFu;
    const u32 r1 = (r > 1u) ? (r - 1u) : 0u;

    for (u32 row = 0; row < h; ++row)
    {
        const u32 a = (a_top >= a_bot) ? (a_top - ((a_top - a_bot) * row) / h) : (a_top + ((a_bot - a_top) * row) / h);
        if (a == 0u)
        {
            continue;
        }
        if (r <= 1u || (row >= r && row < h - r))
        {
            FramebufferBlendFill(x, y + row, w, 1u, (a << 24) | rgb24);
            continue;
        }

        const u32 dy = (row < r) ? row : (h - 1u - row);
        u32 solid_col = r;
        for (u32 col = 0u; col < r; ++col)
        {
            const u8 cov = AaRoundFillCoverage(col, dy, r1);
            if (cov == 255u)
            {
                solid_col = col;
                break;
            }
            if (cov > 0u)
            {
                const u32 ea = (a * static_cast<u32>(cov) + 127u) / 255u;
                if (ea > 0u)
                {
                    const u32 argb = (ea << 24) | rgb24;
                    const u32 lx = x + col;
                    const u32 rx = x + w - 1u - col;
                    FramebufferBlendPixel(lx, y + row, argb);
                    if (rx != lx)
                    {
                        FramebufferBlendPixel(rx, y + row, argb);
                    }
                }
            }
        }
        if (2u * solid_col < w)
        {
            FramebufferBlendFill(x + solid_col, y + row, w - 2u * solid_col, 1u, (a << 24) | rgb24);
        }
    }
}

// Row-major over kGridCols columns. If that many rows would run past the
// taskbar reserve the grid widens instead — the count is data (a future
// slice can register more destinations) and running icons off the bottom
// of the screen is worse than a wider block.
void IconCell(u32 index, u32* out_x, u32* out_y)
{
    const FramebufferInfo fb = FramebufferGet();
    const u32 top_y = EffectiveTopY();
    const u32 usable = (fb.height > top_y + kBottomReserve) ? (fb.height - top_y - kBottomReserve) : kRowPitch;
    u32 rows_that_fit = usable / kRowPitch;
    if (rows_that_fit == 0)
    {
        rows_that_fit = 1;
    }
    u32 cols = kGridCols;
    while (cols < kMaxIcons && (g_icon_count + cols - 1) / cols > rows_that_fit)
    {
        ++cols;
    }
    *out_x = kColX0 + (index % cols) * kColStride;
    *out_y = top_y + (index / cols) * kRowPitch;
}

// Draw the iconographic glyph for `kind` inside the `tile`-square tile at
// (tx, ty). `fg` is the stroke colour — the accent under Aurora, white on
// the flat palettes.
//
// README §1 calls for a 24-px stroke glyph on a 52-px tile — a light,
// outlined mark, not a filled silhouette. The plots below are stroked for
// that reason: on the Aurora tile the glyph is accent-on-translucent, and
// a solid shape at that size fills the tile and loses its identity. That
// is also why there is no second "recess" colour any more: none of the
// four marks has an interior that needs to read as a hole.
void DrawGlyph(IconGlyph kind, u32 tx, u32 ty, u32 tile, u32 fg)
{
    // Art box: the design's 24-px glyph on a 52-px tile is a ~46 % inset,
    // so the box tracks the tile rather than staying a fixed 32 px — the
    // Aurora tile is 40 px here and a fixed box would overflow it.
    const u32 s = (tile * 22u) / 40u * 2u > tile - 8u ? tile - 8u : (tile * 22u) / 40u * 2u;
    const u32 ox = tx + (tile - s) / 2u;
    const u32 oy = ty + (tile - s) / 2u;
    const u32 right = ox + s - 1;
    const u32 bottom = oy + s - 1;

    switch (kind)
    {
    case IconGlyph::TaskManager:
    {
        // Four ascending columns on a baseline — the same silhouette the
        // taskbar's TaskManager glyph uses, so the desktop launcher and
        // the running app's button read as the same app.
        FramebufferFillRect(ox, bottom, s, 2, fg);
        const u32 bar_w = s / 6u;
        const u32 gap = (s - 4u * bar_w) / 3u;
        for (u32 i = 0; i < 4; ++i)
        {
            const u32 h = (s * (3u + 2u * i)) / 12u;
            FramebufferFillRect(ox + i * (bar_w + gap), bottom - h, bar_w, h, fg);
        }
        break;
    }
    case IconGlyph::KernelLog:
    {
        // Console frame with a title rule and three log lines of
        // decreasing length.
        FramebufferDrawRoundRect(ox, oy, s, s, 3, fg);
        FramebufferFillRect(ox + 2, oy + s / 4u, s - 4u, 1, fg);
        for (u32 i = 0; i < 3; ++i)
        {
            const u32 len = (s - 8u) - i * (s / 8u);
            FramebufferFillRect(ox + 4, oy + s / 4u + 4u + i * (s / 6u), len, 2, fg);
        }
        break;
    }
    case IconGlyph::Inspect:
    {
        // Magnifier over a short code column — the design's Inspect is a
        // binary/disassembly reader, so the lens sits on text, not on a
        // bare circle.
        for (u32 i = 0; i < 3; ++i)
        {
            FramebufferFillRect(ox, oy + i * (s / 5u), (s / 2u) - i * 2u, 2, fg);
        }
        const i32 lens_r = static_cast<i32>(s / 4u);
        const i32 lens_cx = static_cast<i32>(ox + (s * 3u) / 5u);
        const i32 lens_cy = static_cast<i32>(oy + (s * 3u) / 5u);
        FramebufferDrawCircle(lens_cx, lens_cy, static_cast<u32>(lens_r), fg);
        FramebufferDrawCircle(lens_cx, lens_cy, static_cast<u32>(lens_r) - 1u, fg);
        FramebufferDrawLine(lens_cx + (lens_r * 3) / 4, lens_cy + (lens_r * 3) / 4, static_cast<i32>(right),
                            static_cast<i32>(bottom), fg);
        break;
    }
    case IconGlyph::Files:
    {
        // Folder: a raised tab over an outlined body.
        const u32 tab_h = s / 6u;
        FramebufferFillRect(ox, oy + tab_h, (s * 2u) / 5u, 2, fg);
        FramebufferFillRect(ox, oy + tab_h, 2, 2, fg);
        FramebufferDrawRoundRect(ox, oy + tab_h + 2u, s, s - tab_h - 2u, 3, fg);
        FramebufferFillRect(ox + 2, oy + tab_h + 2u + (s / 5u), s - 4u, 1, fg);
        break;
    }
    }
}

} // namespace

void DesktopIconRegister(const char* label, IconGlyph glyph, WindowHandle target)
{
    if (g_icon_count >= kMaxIcons || label == nullptr || target == kWindowInvalid)
    {
        return;
    }
    g_icons[g_icon_count] = Icon{label, glyph, target};
    ++g_icon_count;
}

bool DesktopIconSetHover(int index)
{
    if (index < 0 || index >= static_cast<int>(g_icon_count))
    {
        index = -1;
    }
    if (index == g_hover)
    {
        return false;
    }
    g_hover = index;
    return true;
}

void DesktopIconsPaint()
{
    const Theme& theme = ThemeCurrent();
    const u32 accent = theme.taskbar_accent;
    const bool aurora = theme.surface_radius != 0 && ThemeTactilityEffective();
    const bool light = Rec601Luma(theme.desktop_bg) > 128u;
    for (u32 i = 0; i < g_icon_count; ++i)
    {
        u32 cell_x = 0, cell_y = 0;
        IconCell(i, &cell_x, &cell_y);

        // Labels are truncated to the cell rather than being allowed to
        // run past it. The proportional TTF caption fits "Task Manager"
        // inside 84 px; the fixed 8-px bitmap caption the flat palettes
        // use does not, and an untruncated label ran straight into the
        // next column's.
        char label[kMaxLabel];
        u32 n = 0;
        while (n + 1u < kMaxLabel && g_icons[i].label[n] != '\0')
        {
            label[n] = g_icons[i].label[n];
            ++n;
        }
        label[n] = '\0';
        while (n > 1u && ChromeTextMeasure(ChromeTextRole::Caption, label, ChromeTextWeight::Bold) > kCellW)
        {
            label[--n] = '\0';
        }
        const u32 lw = ChromeTextMeasure(ChromeTextRole::Caption, label, ChromeTextWeight::Bold);
        const u32 lx = cell_x + (kCellW > lw ? (kCellW - lw) / 2u : 0u);

        // Hover wash behind the whole cell — adaptive translucent tint under
        // Aurora Light/Dark so light wallpapers never get a harsh dark slab.
        if (static_cast<int>(i) == g_hover)
        {
            if (aurora)
            {
                const u32 wash_rgb = light ? 0x00111A24u : 0x00FFFFFFu;
                BlendRoundRectVGradient(cell_x, cell_y - 2, kCellW, kCellH, 6u, wash_rgb, light ? 36u : 44u,
                                        light ? 22u : 28u);
                FramebufferDrawRoundRect(cell_x, cell_y - 2, kCellW, kCellH, 6u,
                                         BlendOver(theme.desktop_bg, wash_rgb, 56u));
            }
            else
            {
                // As wide as the name bar below, which has 4 px at each end
                // of the text and can outgrow the cell.
                const u32 hover_x = (lx - 4u < cell_x) ? lx - 4u : cell_x;
                const u32 hover_w = (lw + 8u > kCellW) ? lw + 8u : kCellW;
                FramebufferFillRoundRect(hover_x, cell_y - 2, hover_w, kCellH, 6, light ? 0x00D4DCE6u : 0x002A3442u);
            }
        }

        // Aurora tile (README §1 "Desktop icon"): a rounded, translucent
        // accent wash with a gloss dome on the upper half, an accent
        // border, and the glyph stroked in the accent rather than a
        // white-on-solid-accent chip. Palettes that don't ship the
        // Aurora vocabulary (surface_radius == 0) keep the flat tile.
        const u32 tile_side = aurora ? kAuroraTile : kTileW;
        const u32 tile_x = cell_x + (kCellW - tile_side) / 2u;
        const u32 tile_y = cell_y + 2u;

        if (aurora)
        {
            // linear-gradient(160deg, accent 30%, accent 8%) -> 77..20 (slightly richer on Aurora Light).
            BlendRoundRectVGradient(tile_x, tile_y, tile_side, tile_side, kAuroraRadius, accent, light ? 96u : 77u,
                                    light ? 32u : 20u);
            // Gloss dome: white .30 -> .06 at 44 %, gone by 52 %.
            const u32 dome_h = (tile_side * 52u) / 100u;
            BlendRoundRectVGradient(tile_x, tile_y, tile_side, dome_h, kAuroraRadius, kWhite, 76u, 8u);
            // Border at accent 38 % (stronger on light wallpaper for crisp edge definition).
            FramebufferDrawRoundRect(tile_x, tile_y, tile_side, tile_side, kAuroraRadius,
                                     BlendOver(theme.desktop_bg, accent, light ? 140u : 97u));
            DrawGlyph(g_icons[i].glyph, tile_x, tile_y, tile_side, accent);
        }
        else
        {
            FramebufferFillRect(tile_x - 1u, tile_y - 1u, tile_side + 2u, tile_side + 2u, kTileBorder);
            FramebufferFillRect(tile_x, tile_y, tile_side, tile_side, accent);
            const u32 glyph_fg = (Rec601Luma(accent) > 150u) ? 0x00101418u : kWhite;
            DrawGlyph(g_icons[i].glyph, tile_x, tile_y, tile_side, glyph_fg);
        }

        const u32 ly = tile_y + tile_side + 6u;
        const u32 label_fg = light ? 0x00111A24u : kWhite;
        if (ChromeTextUsesTtf())
        {
            // The TTF path blends the glyphs over the wallpaper; it paints
            // no cell behind them.
            ChromeTextDraw(ChromeTextRole::Caption, lx, ly, label, label_fg, theme.desktop_bg, ChromeTextWeight::Bold);
            continue;
        }

        // 8x8 text: ChromeTextDraw would stamp an opaque cell behind every
        // glyph, and a bar under each name read as four selected icons. Only
        // the hovered icon gets a bar: the accent, 12 px high (the 8 px text
        // plus 4) with 4 px at each end, and the on-accent ink.
        if (static_cast<int>(i) == g_hover)
        {
            FramebufferFillRect(lx - 4u, ly - 2u, lw + 8u, 12u, accent);
            FramebufferDrawStringTransparent(lx, ly, label, QuickInkOnAccent(accent));
            continue;
        }

        // Every other name stands on the wallpaper inside a one-pixel
        // outline of the opposite pole, on all eight neighbours: the
        // wallpaper paints its own colours over desktop_bg, and white on
        // Duet Classic's teal was 3.97:1 with a shadow on two sides only.
        // The ink is one pass; a second pass one pixel right closed the
        // counters of M and n.
        const u32 outline = light ? kWhite : 0x00000000u;
        for (u32 dy = 0; dy < 3u; ++dy)
        {
            for (u32 dx = 0; dx < 3u; ++dx)
            {
                if (dx != 1u || dy != 1u)
                {
                    FramebufferDrawStringTransparent(lx + dx - 1u, ly + dy - 1u, label, outline);
                }
            }
        }
        FramebufferDrawStringTransparent(lx, ly, label, label_fg);
    }
}

int DesktopIconHitTest(u32 x, u32 y)
{
    for (u32 i = 0; i < g_icon_count; ++i)
    {
        u32 cell_x = 0, cell_y = 0;
        IconCell(i, &cell_x, &cell_y);
        if (x >= cell_x && x < cell_x + kCellW && y >= cell_y && y < cell_y + kCellH)
        {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void DesktopIconActivate(int index)
{
    if (index < 0 || static_cast<u32>(index) >= g_icon_count)
    {
        return;
    }
    const WindowHandle target = g_icons[static_cast<u32>(index)].target;
    if (target == kWindowInvalid)
    {
        return;
    }
    // Enforce admin RBAC on the kernel debugger ("Inspect") launcher so a
    // non-admin guest GUI session cannot open live kernel memory/symbols.
    const WindowHandle dbg_win = duetos::apps::dbg::DbgWindow();
    if (dbg_win != kWindowInvalid && target == dbg_win && !duetos::core::AuthLocalConsoleIsAdmin())
    {
        NotifyShowKind("debugger requires admin", NotifyKind::Warning);
        return;
    }
    WindowSetVisible(target, true);
    WindowRaise(target);
}

void DesktopIconsSelfTest()
{
    bool ok = true;
    for (u32 i = 0; i < g_icon_count; ++i)
    {
        u32 cell_x = 0, cell_y = 0;
        IconCell(i, &cell_x, &cell_y);
        if (DesktopIconHitTest(cell_x + kCellW / 2u, cell_y + kCellH / 2u) != static_cast<int>(i))
        {
            ok = false;
        }
    }
    if (DesktopIconHitTest(5000u, 5000u) != -1)
    {
        ok = false;
    }
    duetos::arch::SerialWrite(ok ? "[desktop-icons] selftest PASS (" : "[desktop-icons] selftest FAIL (");
    duetos::arch::SerialWriteHex(g_icon_count);
    duetos::arch::SerialWrite(" icons)\n");
}

} // namespace duetos::drivers::video
