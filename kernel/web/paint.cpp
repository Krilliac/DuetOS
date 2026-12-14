/*
 * DuetOS — display-list painter implementation.
 *
 * Executes a paint-order DisplayList into an RGBA8888 canvas (and,
 * via PaintToWindow, onto the kernel framebuffer). See paint.h for the
 * contract. Everything here is integer-only and allocation-free; the
 * only external dependency is the 8x8 console font glyph table that the
 * framebuffer DrawString path also uses, so painted text matches the
 * rest of the desktop pixel-for-pixel at the base cell size.
 */

#include "web/paint.h"

#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"

namespace duetos::web
{

namespace
{

using duetos::drivers::video::Font8x8Lookup;
using duetos::drivers::video::kGlyphHeight;
using duetos::drivers::video::kGlyphWidth;

// Half-open canvas-space clip rectangle `[x0, x1) x [y0, y1)`, always clamped
// within `[0, cw] x [0, ch]`.
struct ClipBox
{
    i32 x0 = 0;
    i32 y0 = 0;
    i32 x1 = 0;
    i32 y1 = 0;

    bool Empty() const { return x0 >= x1 || y0 >= y1; }
};

ClipBox ComputeItemClip(const DisplayItem& it, u32 cw, u32 ch, i64 scrollY)
{
    const i64 maxW = (cw > 0x7FFFFFFFu) ? 0x7FFFFFFFll : static_cast<i64>(cw);
    const i64 maxH = (ch > 0x7FFFFFFFu) ? 0x7FFFFFFFll : static_cast<i64>(ch);
    i64 x0 = 0;
    i64 y0 = 0;
    i64 x1 = maxW;
    i64 y1 = maxH;
    if (it.hasClip)
    {
        const i64 cx0 = static_cast<i64>(it.clipRect.x);
        const i64 cy0 = static_cast<i64>(it.clipRect.y) - scrollY;
        const i64 cw64 = (it.clipRect.w > 0) ? static_cast<i64>(it.clipRect.w) : 0;
        const i64 ch64 = (it.clipRect.h > 0) ? static_cast<i64>(it.clipRect.h) : 0;
        const i64 cx1 = cx0 + cw64;
        const i64 cy1 = cy0 + ch64;
        if (cx0 > x0)
        {
            x0 = cx0;
        }
        if (cy0 > y0)
        {
            y0 = cy0;
        }
        if (cx1 < x1)
        {
            x1 = cx1;
        }
        if (cy1 < y1)
        {
            y1 = cy1;
        }
    }
    if (x0 >= x1 || y0 >= y1)
    {
        return ClipBox{0, 0, 0, 0};
    }
    return ClipBox{static_cast<i32>(x0), static_cast<i32>(y0), static_cast<i32>(x1), static_cast<i32>(y1)};
}

// One canvas pixel = 4 bytes R,G,B,A. Write `c` over the pixel at
// (x, y), alpha-blending source-over when c.a < 255. Out-of-bounds
// coordinates are silently dropped (this is the clip).
void BlendPixel(u8* canvas, u32 cw, u32 ch, i32 x, i32 y, const Color& c)
{
    if (x < 0 || y < 0 || static_cast<u32>(x) >= cw || static_cast<u32>(y) >= ch)
    {
        return;
    }
    u8* p = canvas + (static_cast<u32>(y) * cw + static_cast<u32>(x)) * 4u;
    if (c.a >= 255)
    {
        p[0] = c.r;
        p[1] = c.g;
        p[2] = c.b;
        p[3] = 255;
        return;
    }
    if (c.a == 0)
    {
        return;
    }
    // source-over: out = src*a + dst*(1-a), 8-bit fixed point.
    const u32 a = c.a;
    const u32 ia = 255u - a;
    p[0] = static_cast<u8>((c.r * a + p[0] * ia + 127u) / 255u);
    p[1] = static_cast<u8>((c.g * a + p[1] * ia + 127u) / 255u);
    p[2] = static_cast<u8>((c.b * a + p[2] * ia + 127u) / 255u);
    // Accumulate coverage so stacked translucent fills approach opaque.
    p[3] = static_cast<u8>(a + (p[3] * ia + 127u) / 255u);
}

// Fill the rect strictly clamped to `clip` (using 64-bit bounds so huge
// off-canvas rects never hang or overflow).
void FillRectCmd(u8* canvas, u32 cw, u32 ch, i64 x, i64 y, i64 w, i64 h, const Color& c, const ClipBox& clip)
{
    if (w <= 0 || h <= 0 || c.a == 0 || clip.Empty())
    {
        return;
    }
    const i64 rx0 = (x > static_cast<i64>(clip.x0)) ? x : static_cast<i64>(clip.x0);
    const i64 ry0 = (y > static_cast<i64>(clip.y0)) ? y : static_cast<i64>(clip.y0);
    const i64 rx1 = (x + w < static_cast<i64>(clip.x1)) ? (x + w) : static_cast<i64>(clip.x1);
    const i64 ry1 = (y + h < static_cast<i64>(clip.y1)) ? (y + h) : static_cast<i64>(clip.y1);
    if (rx0 >= rx1 || ry0 >= ry1)
    {
        return;
    }
    for (i64 yy = ry0; yy < ry1; ++yy)
    {
        for (i64 xx = rx0; xx < rx1; ++xx)
        {
            BlendPixel(canvas, cw, ch, static_cast<i32>(xx), static_cast<i32>(yy), c);
        }
    }
}

// Draw per-edge borders (`borderTopW..LeftW` + `borderTopColor..LeftColor`),
// falling back to uniform `borderWidth` + `color` when all four per-edge widths
// are 0 (backward compatibility for manually constructed DisplayItems).
void BorderCmd(u8* canvas, u32 cw, u32 ch, i64 x, i64 y, const DisplayItem& it, const ClipBox& clip)
{
    const i64 w = static_cast<i64>(it.rect.w);
    const i64 h = static_cast<i64>(it.rect.h);
    if (w <= 0 || h <= 0 || clip.Empty())
    {
        return;
    }
    const bool hasPerEdge = (it.borderTopW > 0 || it.borderRightW > 0 || it.borderBottomW > 0 || it.borderLeftW > 0);
    i64 tw = 0;
    i64 rw = 0;
    i64 bw = 0;
    i64 lw = 0;
    Color tc = it.color;
    Color rc = it.color;
    Color bc = it.color;
    Color lc = it.color;
    if (hasPerEdge)
    {
        tw = (it.borderTopW > 0) ? static_cast<i64>(it.borderTopW) : 0;
        rw = (it.borderRightW > 0) ? static_cast<i64>(it.borderRightW) : 0;
        bw = (it.borderBottomW > 0) ? static_cast<i64>(it.borderBottomW) : 0;
        lw = (it.borderLeftW > 0) ? static_cast<i64>(it.borderLeftW) : 0;
        tc = it.borderTopColor;
        rc = it.borderRightColor;
        bc = it.borderBottomColor;
        lc = it.borderLeftColor;
    }
    else
    {
        if (it.borderWidth <= 0 || it.color.a == 0)
        {
            return;
        }
        tw = rw = bw = lw = static_cast<i64>(it.borderWidth);
    }
    if (tw > h)
    {
        tw = h;
    }
    if (bw > h)
    {
        bw = h;
    }
    if (lw > w)
    {
        lw = w;
    }
    if (rw > w)
    {
        rw = w;
    }

    if (tw > 0)
    {
        FillRectCmd(canvas, cw, ch, x, y, w, tw, tc, clip);
    }
    if (bw > 0)
    {
        FillRectCmd(canvas, cw, ch, x, y + h - bw, w, bw, bc, clip);
    }
    // Paint left/right edges between top and bottom borders (avoiding corner
    // overdraw/double-blending while covering full height when top/bottom are 0).
    const i64 sideY = y + tw;
    const i64 sideH = (h > tw + bw) ? (h - tw - bw) : 0;
    if (sideH > 0)
    {
        if (lw > 0)
        {
            FillRectCmd(canvas, cw, ch, x, sideY, lw, sideH, lc, clip);
        }
        if (rw > 0)
        {
            FillRectCmd(canvas, cw, ch, x + w - rw, sideY, rw, sideH, rc, clip);
        }
    }
    else
    {
        if (lw > 0)
        {
            FillRectCmd(canvas, cw, ch, x, y, lw, h, lc, clip);
        }
        if (rw > 0)
        {
            FillRectCmd(canvas, cw, ch, x + w - rw, y, rw, h, rc, clip);
        }
    }
}

// Render one 8x8 source glyph scaled into a cellW x cellH box at (px, py),
// clamped to `clip`. `bold` smears each lit pixel one column right.
void DrawGlyph(u8* canvas, u32 cw, u32 ch, i64 px, i64 py, char gc, i32 cellW, i32 cellH, const Color& color, bool bold,
               const ClipBox& clip)
{
    if (cellW <= 0 || cellH <= 0 || color.a == 0 || clip.Empty())
    {
        return;
    }
    const i64 x0 = (px > static_cast<i64>(clip.x0)) ? px : static_cast<i64>(clip.x0);
    const i64 y0 = (py > static_cast<i64>(clip.y0)) ? py : static_cast<i64>(clip.y0);
    const i64 x1 = (px + cellW < static_cast<i64>(clip.x1)) ? (px + cellW) : static_cast<i64>(clip.x1);
    const i64 y1 = (py + cellH < static_cast<i64>(clip.y1)) ? (py + cellH) : static_cast<i64>(clip.y1);
    if (x0 >= x1 || y0 >= y1)
    {
        return;
    }
    const u8* glyph = Font8x8Lookup(gc);
    for (i64 yy = y0; yy < y1; ++yy)
    {
        const u32 dy = static_cast<u32>(yy - py);
        const u32 srcRow = (dy * kGlyphHeight) / static_cast<u32>(cellH);
        const u8 bits = glyph[srcRow];
        for (i64 xx = x0; xx < x1; ++xx)
        {
            const u32 dx = static_cast<u32>(xx - px);
            const u32 srcCol = (dx * kGlyphWidth) / static_cast<u32>(cellW);
            bool on = (bits & (0x80u >> srcCol)) != 0;
            if (!on && bold && srcCol > 0)
            {
                // bold: a lit pixel one source-column to the left bleeds right.
                on = (bits & (0x80u >> (srcCol - 1))) != 0;
            }
            if (on)
            {
                BlendPixel(canvas, cw, ch, static_cast<i32>(xx), static_cast<i32>(yy), color);
            }
        }
    }
}

// Draw a run of monospace glyphs starting at (x, y), clipped to `clip`.
void TextRunCmd(u8* canvas, u32 cw, u32 ch, i64 x, i64 y, const DisplayItem& it, const PaintMetrics& m,
                const ClipBox& clip)
{
    if (it.text == nullptr || it.textLen == 0 || clip.Empty())
    {
        return;
    }
    const i64 base = (m.baseFontPx > 0) ? static_cast<i64>(m.baseFontPx) : 16;
    const i64 fp = (it.fontPx > 0) ? static_cast<i64>(it.fontPx) : 16;
    i64 cellW64 = (static_cast<i64>(m.glyphW) * fp) / base;
    i64 cellH64 = (static_cast<i64>(m.glyphH) * fp) / base;
    if (cellW64 < 1)
    {
        cellW64 = 1;
    }
    if (cellH64 < 1)
    {
        cellH64 = 1;
    }
    if (cellW64 > 10000)
    {
        cellW64 = 10000;
    }
    if (cellH64 > 10000)
    {
        cellH64 = 10000;
    }
    const i32 cellW = static_cast<i32>(cellW64);
    const i32 cellH = static_cast<i32>(cellH64);
    if (y >= static_cast<i64>(clip.y1) || y + cellH <= static_cast<i64>(clip.y0))
    {
        return;
    }
    i64 cx = x;
    for (u32 i = 0; i < it.textLen; ++i)
    {
        if (cx >= static_cast<i64>(clip.x1))
        {
            break; // rest of the run is past the right clip edge
        }
        if (cx + cellW > static_cast<i64>(clip.x0))
        {
            DrawGlyph(canvas, cw, ch, cx, y, it.text[i], cellW, cellH, it.color, it.bold, clip);
        }
        cx += cellW;
    }
}

// Blit a decoded image into {x,y,w,h} with nearest-neighbour scaling, clamped
// to `clip`. Source is RGBA8888 (R,G,B,A); alpha is honoured via BlendPixel.
void ImageBlit(u8* canvas, u32 cw, u32 ch, i64 x, i64 y, i64 w, i64 h, const PaintImage& img, const ClipBox& clip)
{
    if (img.rgba == nullptr || img.w == 0 || img.h == 0 || w <= 0 || h <= 0 || clip.Empty())
    {
        return;
    }
    const i64 rx0 = (x > static_cast<i64>(clip.x0)) ? x : static_cast<i64>(clip.x0);
    const i64 ry0 = (y > static_cast<i64>(clip.y0)) ? y : static_cast<i64>(clip.y0);
    const i64 rx1 = (x + w < static_cast<i64>(clip.x1)) ? (x + w) : static_cast<i64>(clip.x1);
    const i64 ry1 = (y + h < static_cast<i64>(clip.y1)) ? (y + h) : static_cast<i64>(clip.y1);
    if (rx0 >= rx1 || ry0 >= ry1)
    {
        return;
    }
    for (i64 yy = ry0; yy < ry1; ++yy)
    {
        const u64 dy = static_cast<u64>(yy - y);
        const u32 sy = static_cast<u32>((dy * static_cast<u64>(img.h)) / static_cast<u64>(h));
        for (i64 xx = rx0; xx < rx1; ++xx)
        {
            const u64 dx = static_cast<u64>(xx - x);
            const u32 sx = static_cast<u32>((dx * static_cast<u64>(img.w)) / static_cast<u64>(w));
            const u8* sp = img.rgba + (sy * img.w + sx) * 4u;
            const Color c{sp[0], sp[1], sp[2], sp[3]};
            BlendPixel(canvas, cw, ch, static_cast<i32>(xx), static_cast<i32>(yy), c);
        }
    }
}

// Placeholder for an <img> with no usable image: a light-gray box with
// a 1px border + a diagonal, clamped to `clip`.
void ImagePlaceholder(u8* canvas, u32 cw, u32 ch, i64 x, i64 y, i64 w, i64 h, const ClipBox& clip)
{
    if (w <= 0 || h <= 0 || clip.Empty())
    {
        return;
    }
    FillRectCmd(canvas, cw, ch, x, y, w, h, Color{0xE0, 0xE0, 0xE0, 255}, clip);
    DisplayItem borderIt{};
    borderIt.cmd = DisplayCmd::Border;
    borderIt.rect = Rect{0, 0, (w > 0x7FFFFFFFll ? 0x7FFFFFFF : static_cast<i32>(w)),
                         (h > 0x7FFFFFFFll ? 0x7FFFFFFF : static_cast<i32>(h))};
    borderIt.borderWidth = 1;
    borderIt.color = Color{0x80, 0x80, 0x80, 255};
    BorderCmd(canvas, cw, ch, x, y, borderIt, clip);

    // Clamp diagonal iteration strictly to visible horizontal span.
    const i64 rx0 = (x > static_cast<i64>(clip.x0)) ? x : static_cast<i64>(clip.x0);
    const i64 rx1 = (x + w < static_cast<i64>(clip.x1)) ? (x + w) : static_cast<i64>(clip.x1);
    for (i64 xx = rx0; xx < rx1; ++xx)
    {
        const i64 dx = xx - x;
        const i64 dy = (w > 1) ? ((dx * (h - 1)) / (w - 1)) : 0;
        const i64 yy = y + dy;
        if (yy >= static_cast<i64>(clip.y0) && yy < static_cast<i64>(clip.y1))
        {
            BlendPixel(canvas, cw, ch, static_cast<i32>(xx), static_cast<i32>(yy), Color{0x80, 0x80, 0x80, 255});
        }
    }
}

} // namespace

void PaintToCanvas(const DisplayList& dl, u8* canvas, u32 cw, u32 ch, i32 scrollY, const PaintMetrics& metrics,
                   ImageProvider images, void* imagesCtx)
{
    if (canvas == nullptr || dl.items == nullptr || cw == 0 || ch == 0)
    {
        return;
    }
    for (u32 i = 0; i < dl.count; ++i)
    {
        const DisplayItem& it = dl.items[i];
        // Fixed / sticky subtrees move against the page scroll: the item's
        // own scroll is the page's less its anchor offset (0 for fixed).
        // Its clip, stamped inside the same pinned subtree, moves with it.
        const i64 itemScroll = static_cast<i64>(scrollY) - static_cast<i64>(ScrollAnchorDy(it.scroll, scrollY));
        const ClipBox clip = ComputeItemClip(it, cw, ch, itemScroll);
        if (clip.Empty())
        {
            continue;
        }
        const i64 x = static_cast<i64>(it.rect.x);
        const i64 y = static_cast<i64>(it.rect.y) - itemScroll;
        switch (it.cmd)
        {
        case DisplayCmd::FillRect:
            FillRectCmd(canvas, cw, ch, x, y, static_cast<i64>(it.rect.w), static_cast<i64>(it.rect.h), it.color, clip);
            break;
        case DisplayCmd::Border:
            BorderCmd(canvas, cw, ch, x, y, it, clip);
            break;
        case DisplayCmd::TextRun:
            TextRunCmd(canvas, cw, ch, x, y, it, metrics, clip);
            break;
        case DisplayCmd::ImageBox:
        {
            PaintImage img{};
            if (images != nullptr)
            {
                img = images(it.src, it.srcLen, imagesCtx);
            }
            if (img.rgba != nullptr)
            {
                ImageBlit(canvas, cw, ch, x, y, static_cast<i64>(it.rect.w), static_cast<i64>(it.rect.h), img, clip);
            }
            else
            {
                ImagePlaceholder(canvas, cw, ch, x, y, static_cast<i64>(it.rect.w), static_cast<i64>(it.rect.h), clip);
            }
            break;
        }
        }
    }
}

void PaintToWindow(const DisplayList& dl, u8* canvas, u32 cw, u32 ch, i32 scrollY, const PaintMetrics& metrics,
                   ImageProvider images, void* imagesCtx, u32 dstX, u32 dstY, u32 bgRgba)
{
    if (canvas == nullptr || cw == 0 || ch == 0)
    {
        return;
    }
    // Clear to background (RGBA bytes from the 0xRRGGBBAA argument).
    const u8 br = static_cast<u8>((bgRgba >> 24) & 0xFF);
    const u8 bg = static_cast<u8>((bgRgba >> 16) & 0xFF);
    const u8 bb = static_cast<u8>((bgRgba >> 8) & 0xFF);
    const u8 ba = static_cast<u8>(bgRgba & 0xFF);
    for (u32 i = 0; i < cw * ch; ++i)
    {
        canvas[i * 4 + 0] = br;
        canvas[i * 4 + 1] = bg;
        canvas[i * 4 + 2] = bb;
        canvas[i * 4 + 3] = ba;
    }

    PaintToCanvas(dl, canvas, cw, ch, scrollY, metrics, images, imagesCtx);

    // Pack RGBA8888 -> the framebuffer's 0x00RRGGBB u32 per pixel and
    // blit row by row. We reuse the canvas tail-free by packing in place
    // into a u32 view? No — the framebuffer wants u32 0xRRGGBB; build a
    // small per-row scratch on the stack to avoid a second full buffer.
    constexpr u32 kRowMax = 4096;
    u32 rowbuf[kRowMax];
    const u32 rowPixels = (cw < kRowMax) ? cw : kRowMax;
    for (u32 yy = 0; yy < ch; ++yy)
    {
        const u8* src = canvas + (yy * cw) * 4u;
        for (u32 xx = 0; xx < rowPixels; ++xx)
        {
            const u8* sp = src + xx * 4u;
            rowbuf[xx] = (static_cast<u32>(sp[0]) << 16) | (static_cast<u32>(sp[1]) << 8) | static_cast<u32>(sp[2]);
        }
        duetos::drivers::video::FramebufferBlit(dstX, dstY + yy, rowbuf, rowPixels, 1, rowPixels);
    }
}

} // namespace duetos::web
