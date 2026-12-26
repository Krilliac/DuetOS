/*
 * userland/libs/gdiplus/gdiplus_draw.h - where GDI+ drawing lands.
 *
 * A Graphics draws on a window or on a memory DC. Opaque fills and strokes on
 * a window go to the kernel as shapes (SYS_GDI_EXT). Everything else is
 * painted into a GpLayer, a transparent ARGB rectangle in the process heap,
 * and gp_layer_commit blends that once over the pixels the target holds:
 * overlapping parts of one call never blend twice.
 *
 * Pixels move through a temporary memory DC in blocks of at most
 * GP_BLOCK_MAX_PX, the kernel's limit for one blit. A window keeps its blits
 * in a payload pool of the same size; when a block does not fit there, the
 * whole client area is read, flattened and presented as one surface.
 *
 * Included by gdiplus.c only, after gp_syscall, gp_heap_alloc / gp_heap_free
 * and the object structs. No global state: a Graphics may be used by one
 * thread at a time, as in GDI+.
 */

#ifndef DUETOS_GDIPLUS_DRAW_H
#define DUETOS_GDIPLUS_DRAW_H

#include "../gdi32/gdi_ext_abi.h"

#define GP_BLOCK_MAX_PX 65536
#define GP_COORD_LIMIT 1000000 /* beyond any surface; keeps every sum inside INT */
#define GP_MEMDC_MAX_SIDE 32768

#define GP_LL(p) ((long long)(unsigned long long)(p))

/* ---- Numbers ----------------------------------------------------------- */

/* Nearest integer, halves up. NaN and values beyond GP_COORD_LIMIT land on the limit. */
static INT gp_round(float v)
{
    if (!(v > -(float)GP_COORD_LIMIT))
        return -GP_COORD_LIMIT;
    if (v >= (float)GP_COORD_LIMIT)
        return GP_COORD_LIMIT;
    v += 0.5f;
    const INT i = (INT)v;
    return ((float)i > v) ? i - 1 : i;
}

static INT gp_clamp_coord(long long v)
{
    return (INT)(v < -GP_COORD_LIMIT ? -GP_COORD_LIMIT : (v > GP_COORD_LIMIT ? GP_COORD_LIMIT : v));
}

static double gp_sqrt(double v)
{
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(v));
    return r;
}

/* sin and cos of an angle in degrees (|deg| <= 1e6), by Taylor series on +-45 degrees. */
static void gp_sincos(double deg, double* s, double* c)
{
    const long long q = (long long)(deg / 90.0 + (deg < 0 ? -0.5 : 0.5));
    const double r = (deg - (double)q * 90.0) * 0.017453292519943295;
    const double r2 = r * r;
    const double sn = r * (1.0 - r2 / 6.0 * (1.0 - r2 / 20.0 * (1.0 - r2 / 42.0 * (1.0 - r2 / 72.0))));
    const double cs = 1.0 - r2 / 2.0 * (1.0 - r2 / 12.0 * (1.0 - r2 / 30.0 * (1.0 - r2 / 56.0)));
    switch ((unsigned int)q & 3u)
    {
    case 0:
        *s = sn, *c = cs;
        break;
    case 1:
        *s = cs, *c = -sn;
        break;
    case 2:
        *s = -sn, *c = -cs;
        break;
    default:
        *s = -cs, *c = sn;
        break;
    }
}

/* ---- Target ------------------------------------------------------------ */

/* Copy w x h pixels from (sx, sy) of one kernel DC to (dx, dy) of another. */
static int gp_dc_copy(HDC dst, INT dx, INT dy, INT w, INT h, HDC src, INT sx, INT sy)
{
    const unsigned long long args[9] = {(unsigned long long)dst, (unsigned int)dx, (unsigned int)dy,
                                        (unsigned int)w,         (unsigned int)h,  (unsigned long long)src,
                                        (unsigned int)sx,        (unsigned int)sy, 0x00CC0020u /* SRCCOPY */};
    return gp_syscall(SYS_GDI_BITBLT_DC, GP_LL(args), 0, 0, 0, 0, 0) == 1;
}

/* A memory DC with its own bitmap, used to carry one block of pixels. */
typedef struct
{
    HDC dc;
    HBITMAP bmp;
    INT w;
    INT h;
} GpScratch;

static void gp_scratch_free(GpScratch* s)
{
    if (s->dc)
        (void)gp_syscall(SYS_GDI_DELETE_DC, GP_LL(s->dc), 0, 0, 0, 0, 0);
    if (s->bmp)
        (void)gp_syscall(SYS_GDI_DELETE_OBJECT, GP_LL(s->bmp), 0, 0, 0, 0, 0);
    s->dc = NULL;
    s->bmp = NULL;
}

static int gp_scratch_make(GpScratch* s, INT w, INT h)
{
    s->w = w;
    s->h = h;
    s->bmp = NULL;
    s->dc = (HDC)(unsigned long long)gp_syscall(SYS_GDI_CREATE_COMPAT_DC, 0, 0, 0, 0, 0, 0);
    if (!s->dc)
        return 0;
    s->bmp = (HBITMAP)(unsigned long long)gp_syscall(SYS_GDI_CREATE_COMPAT_BITMAP, 0, w, h, 0, 0, 0);
    if (!s->bmp)
    {
        gp_scratch_free(s);
        return 0;
    }
    (void)gp_syscall(SYS_GDI_SELECT_OBJECT, GP_LL(s->dc), GP_LL(s->bmp), 0, 0, 0, 0);
    return 1;
}

/* Move the top `rows` rows of a bitmap to or from `px` (w pixels per row, 0x00RRGGBB). */
static int gp_dibits(unsigned nr, HBITMAP bmp, ARGB* px, INT w, INT rows)
{
    return gp_syscall(nr, GP_LL(bmp), GP_LL(px), w, -(long long)rows, 32, (long long)w * rows * 4) == rows;
}

/* Size of the bitmap selected into a memory DC: the kernel refuses a source
 * pixel outside it, which makes the size a binary search. 0 x 0 when the
 * handle is no memory DC or holds no bitmap. */
static void gp_memdc_size(HDC dc, INT* w, INT* h)
{
    GpScratch one;
    *w = *h = 0;
    if (!gp_scratch_make(&one, 1, 1))
        return;
    for (int axis = 0; axis < 2; ++axis)
    {
        INT lo = 0, hi = GP_MEMDC_MAX_SIDE; /* lo pixels exist, hi + 1 do not */
        while (lo < hi)
        {
            const INT mid = lo + (hi - lo + 1) / 2;
            if (gp_dc_copy(one.dc, 0, 0, 1, 1, dc, axis ? 0 : mid - 1, axis ? mid - 1 : 0))
                lo = mid;
            else
                hi = mid - 1;
        }
        *(axis ? h : w) = lo;
        if (lo == 0)
            break;
    }
    gp_scratch_free(&one);
}

/* Current size of the surface behind `g`; 0 when there is none to draw on. */
static int gp_target_size(GpGraphicsObj* g, INT* w, INT* h)
{
    *w = *h = 0;
    if (g->window)
    {
        INT rect[4] = {0, 0, 0, 0};
        if (gp_syscall(SYS_WIN_GET_RECT, GP_LL(g->dc), 1, GP_LL(rect), 0, 0, 0) != 1)
            return 0;
        *w = rect[2];
        *h = rect[3];
        return 1;
    }
    /* The bitmap is measured once per Graphics, as GDI+ fixes the clip of a Graphics when it is made. */
    if (g->dc && g->mem_w == 0)
        gp_memdc_size(g->dc, &g->mem_w, &g->mem_h);
    *w = g->mem_w;
    *h = g->mem_h;
    return g->mem_w > 0 && g->mem_h > 0;
}

/* Read target pixels (x, y, w, h), all inside the target, into px. */
static int gp_target_read(GpGraphicsObj* g, INT x, INT y, INT w, INT h, ARGB* px)
{
    const INT rows = (GP_BLOCK_MAX_PX / w) < h ? (GP_BLOCK_MAX_PX / w) : h;
    GpScratch s;
    if (rows <= 0 || !gp_scratch_make(&s, w, rows))
        return 0;
    int ok = 1;
    for (INT done = 0; ok && done < h; done += rows)
    {
        const INT n = (h - done) < rows ? (h - done) : rows;
        ok = gp_dc_copy(s.dc, 0, 0, w, n, g->dc, x, y + done) &&
             gp_dibits(SYS_GDI_GET_DIBITS, s.bmp, px + (SIZE_T)done * (SIZE_T)w, w, n);
    }
    gp_scratch_free(&s);
    return ok;
}

/* Replace the whole client area of a window by px. On failure the window keeps what it shows. */
// GAP: the kernel presents at most 16 MiB (kWinMaxPresentBytes), so a call that needs this fails on a window of 3440 x
// 1440 or more -- revisit when it takes a surface in parts.
static int gp_window_present(GpGraphicsObj* g, INT w, INT h, const ARGB* px)
{
    /* Above one blit of the display list, px becomes the surface below the recorded primitives. It
     * contains them, so they go once it is there. A smaller px is recorded itself, after the clear. */
    const int surface = (long long)w * h > GP_BLOCK_MAX_PX;
    if (surface && gp_syscall(SYS_GDI_BITBLT, GP_LL(g->dc), 0, 0, w, h, GP_LL(px)) != 1)
        return 0;
    (void)gp_syscall(SYS_GDI_CLEAR, GP_LL(g->dc), 0, 0, 0, 0, 0);
    return surface || gp_syscall(SYS_GDI_BITBLT, GP_LL(g->dc), 0, 0, w, h, GP_LL(px)) == 1;
}

/* Write opaque pixels to the target; px is (x, y, w, h), all inside the target.
 * 0 when the kernel refused; on a window that also means "payload pool full". */
static int gp_target_write(GpGraphicsObj* g, INT x, INT y, INT w, INT h, ARGB* px)
{
    if (g->window)
    {
        if ((long long)w * h > GP_BLOCK_MAX_PX)
            return 0;
        DuetGdiExtBlitRop a = {0};
        a.pixels = (unsigned long long)px;
        a.x = x;
        a.y = y;
        a.w = (unsigned int)w;
        a.h = (unsigned int)h;
        a.rop3 = 0x00CC0020u; /* SRCCOPY */
        return gp_syscall(DUET_GDI_EXT_SYSCALL_NR, DUET_GDI_EXT_OP_BLIT_ROP, GP_LL(g->dc), GP_LL(&a), sizeof(a), 0,
                          0) == 1;
    }
    const INT rows = (GP_BLOCK_MAX_PX / w) < h ? (GP_BLOCK_MAX_PX / w) : h;
    GpScratch s;
    if (rows <= 0 || !gp_scratch_make(&s, w, rows))
        return 0;
    int ok = 1;
    for (INT done = 0; ok && done < h; done += rows)
    {
        const INT n = (h - done) < rows ? (h - done) : rows;
        ok = gp_dibits(SYS_GDI_SET_DIBITS, s.bmp, px + (SIZE_T)done * (SIZE_T)w, w, n) &&
             gp_dc_copy(g->dc, x, y + done, w, n, s.dc, 0, 0);
    }
    gp_scratch_free(&s);
    return ok;
}

/* ---- Layer ------------------------------------------------------------- */

typedef struct
{
    INT x; /* place on the target */
    INT y;
    INT w;
    INT h;
    ARGB* px;
} GpLayer;

/* A transparent layer for the part of (x, y, w, h) that lies on the target.
 * GP_OK with px == NULL means "nothing of it is visible". */
static GpStatus gp_layer_begin(GpGraphicsObj* g, long long x, long long y, long long w, long long h, GpLayer* out)
{
    INT tw = 0, th = 0;
    out->px = NULL;
    if (!gp_target_size(g, &tw, &th))
        return GP_GENERIC_ERROR;
    const long long x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
    const long long x1 = (x + w) > tw ? tw : (x + w), y1 = (y + h) > th ? th : (y + h);
    if (x1 <= x0 || y1 <= y0)
        return GP_OK;
    out->x = (INT)x0;
    out->y = (INT)y0;
    out->w = (INT)(x1 - x0);
    out->h = (INT)(y1 - y0);
    const SIZE_T n = (SIZE_T)out->w * (SIZE_T)out->h;
    out->px = (ARGB*)gp_heap_alloc(n * sizeof(ARGB));
    if (!out->px)
        return GP_OUT_OF_MEMORY;
    for (SIZE_T i = 0; i < n; ++i)
        out->px[i] = 0u;
    return GP_OK;
}

/* src (straight alpha) over an opaque pixel. */
static ARGB gp_blend(ARGB dst, ARGB src)
{
    const DWORD a = src >> 24;
    if (a == 255u)
        return src & 0x00FFFFFFu;
    ARGB out = 0;
    for (unsigned shift = 0; shift < 24; shift += 8)
    {
        const DWORD v = ((src >> shift) & 0xFFu) * a + ((dst >> shift) & 0xFFu) * (255u - a);
        out |= ((v + 127u) / 255u) << shift;
    }
    return out;
}

/* Blend the layer over the target and free it. */
static GpStatus gp_layer_commit(GpGraphicsObj* g, GpLayer* l)
{
    if (!l->px)
        return GP_OK;
    const SIZE_T n = (SIZE_T)l->w * (SIZE_T)l->h;
    DWORD all = 0xFFu, any = 0u;
    for (SIZE_T i = 0; i < n; ++i)
    {
        all &= l->px[i] >> 24;
        any |= l->px[i] >> 24;
    }
    GpStatus st = GP_OK;
    int written = any == 0u;
    ARGB* below = NULL;
    /* A block above the blit limit on a window goes straight to the flattened path. */
    if (!written && !(g->window && n > GP_BLOCK_MAX_PX))
    {
        int ok = 1;
        if (all != 0xFFu)
        {
            below = (ARGB*)gp_heap_alloc(n * sizeof(ARGB));
            ok = below && gp_target_read(g, l->x, l->y, l->w, l->h, below);
            for (SIZE_T i = 0; ok && i < n; ++i)
                below[i] = gp_blend(below[i], l->px[i]);
        }
        written = ok && gp_target_write(g, l->x, l->y, l->w, l->h, below ? below : l->px);
        if (!written && !g->window)
            st = GP_GENERIC_ERROR;
        gp_heap_free(below);
        below = NULL;
    }
    if (!written && g->window)
    {
        INT tw = 0, th = 0;
        st = GP_GENERIC_ERROR;
        if (gp_target_size(g, &tw, &th) && l->x + l->w <= tw && l->y + l->h <= th)
        {
            below = (ARGB*)gp_heap_alloc((SIZE_T)tw * (SIZE_T)th * sizeof(ARGB));
            if (!below)
                st = GP_OUT_OF_MEMORY;
            else if (gp_target_read(g, 0, 0, tw, th, below))
            {
                for (INT y = 0; y < l->h; ++y)
                {
                    ARGB* row = below + (SIZE_T)(l->y + y) * (SIZE_T)tw + l->x;
                    for (INT x = 0; x < l->w; ++x)
                        row[x] = gp_blend(row[x], l->px[(SIZE_T)y * (SIZE_T)l->w + (SIZE_T)x]);
                }
                if (gp_window_present(g, tw, th, below))
                    st = GP_OK;
            }
            gp_heap_free(below);
        }
    }
    gp_heap_free(l->px);
    l->px = NULL;
    return st;
}

/* ---- Shapes ------------------------------------------------------------ */

typedef DuetGdiExtPoint GpPt;

/* One closed or open run of points inside a point array. */
typedef struct
{
    UINT count;
    int closed;
} GpFigure;

static void gp_bounds(const GpPt* p, UINT n, INT* x0, INT* y0, INT* x1, INT* y1)
{
    *x0 = *y0 = GP_COORD_LIMIT;
    *x1 = *y1 = -GP_COORD_LIMIT;
    for (UINT i = 0; i < n; ++i)
    {
        *x0 = p[i].x < *x0 ? p[i].x : *x0;
        *y0 = p[i].y < *y0 ? p[i].y : *y0;
        *x1 = p[i].x > *x1 ? p[i].x : *x1;
        *y1 = p[i].y > *y1 ? p[i].y : *y1;
    }
}

static void gp_layer_span(GpLayer* l, INT y, long long x0, long long x1, ARGB color)
{
    if (y < l->y || y >= l->y + l->h)
        return;
    x0 = x0 < l->x ? l->x : x0;
    x1 = x1 > l->x + l->w ? l->x + l->w : x1;
    ARGB* row = l->px + (SIZE_T)(y - l->y) * (SIZE_T)l->w;
    for (long long x = x0; x < x1; ++x)
        row[x - l->x] = color;
}

/* Scanline fill of closed figures. A pixel belongs to the shape when its
 * top-left corner does (GDI+ default pixel offset), edges half-open, so
 * shapes that share an edge neither overlap nor leave a gap. */
static GpStatus gp_layer_fill(GpLayer* l, const GpPt* pts, const GpFigure* fig, UINT nfig, int winding, ARGB color)
{
    typedef struct
    {
        INT x;
        INT dir;
    } Hit;
    UINT total = 0;
    for (UINT f = 0; f < nfig; ++f)
        total += fig[f].count;
    Hit* hit = (Hit*)gp_heap_alloc((SIZE_T)total * sizeof(Hit));
    if (!hit)
        return GP_OUT_OF_MEMORY;
    for (INT y = l->y; y < l->y + l->h; ++y)
    {
        UINT n = 0;
        const GpPt* p = pts;
        for (UINT f = 0; f < nfig; p += fig[f].count, ++f)
        {
            for (UINT i = 0; i < fig[f].count; ++i)
            {
                GpPt a = p[i], b = p[(i + 1 == fig[f].count) ? 0 : i + 1];
                if ((a.y <= y) == (b.y <= y))
                    continue;
                const INT dir = b.y > a.y ? 1 : -1;
                if (dir < 0)
                {
                    const GpPt t = a;
                    a = b;
                    b = t;
                }
                /* First integer x at or right of the edge: ceiling division, exact in 64 bits. */
                const long long num = (long long)(y - a.y) * (b.x - a.x), den = b.y - a.y;
                const long long q = num / den + (num % den > 0 ? 1 : 0);
                Hit h = {(INT)(a.x + q), dir};
                UINT at = n++;
                for (; at > 0 && hit[at - 1].x > h.x; --at)
                    hit[at] = hit[at - 1];
                hit[at] = h;
            }
        }
        INT wind = 0;
        for (UINT i = 0; i + 1 < n; ++i)
        {
            wind += hit[i].dir;
            if (winding ? wind != 0 : (i & 1u) == 0u)
                gp_layer_span(l, y, hit[i].x, hit[i + 1].x, color);
        }
    }
    gp_heap_free(hit);
    return GP_OK;
}

/* One segment, both ends included. Only the part near the layer is walked. */
static void gp_layer_line(GpLayer* l, GpPt a, GpPt b, ARGB color)
{
    const long long dx = (long long)b.x - a.x, dy = (long long)b.y - a.y;
    const long long ax = dx < 0 ? -dx : dx, ay = dy < 0 ? -dy : dy;
    const int steep = ay > ax;
    const long long len = steep ? ay : ax;
    const long long step = (steep ? dy : dx) < 0 ? -1 : 1;
    const long long from = steep ? a.y : a.x;
    const long long lo = steep ? l->y : l->x, hi = steep ? (long long)l->y + l->h - 1 : (long long)l->x + l->w - 1;
    long long i0 = step > 0 ? lo - from : from - hi, i1 = step > 0 ? hi - from : from - lo;
    i0 = i0 < 0 ? 0 : i0;
    i1 = i1 > len ? len : i1;
    for (long long i = i0; i <= i1; ++i)
    {
        /* Nearest pixel on the minor axis, halves away from the start point's side. */
        const long long other = steep ? dx : dy;
        const long long m = len ? (2 * i * (other < 0 ? -other : other) + len) / (2 * len) : 0;
        const long long along = from + step * i;
        const long long across = (steep ? a.x : a.y) + (other < 0 ? -m : m);
        const long long x = steep ? across : along;
        gp_layer_span(l, (INT)(steep ? along : across), x, x + 1, color);
    }
}

/* Fill closed figures with one colour. */
static GpStatus gp_fill(GpGraphicsObj* g, const GpPt* pts, const GpFigure* fig, UINT nfig, int winding, ARGB color)
{
    UINT total = 0;
    for (UINT f = 0; f < nfig; ++f)
        total += fig[f].count;
    INT x0, y0, x1, y1;
    gp_bounds(pts, total, &x0, &y0, &x1, &y1);
    if (total == 0 || (color >> 24) == 0u)
        return GP_OK;
    if (g->window && (color >> 24) == 255u && total <= DUET_GDI_EXT_MAX_POINTS && nfig <= DUET_GDI_EXT_MAX_CONTOURS)
    {
        unsigned int counts[DUET_GDI_EXT_MAX_CONTOURS];
        for (UINT f = 0; f < nfig; ++f)
            counts[f] = fig[f].count;
        DuetGdiExtFillShape a = {0};
        a.pts = (unsigned long long)pts;
        a.counts = (unsigned long long)counts;
        a.shape = DUET_GDI_EXT_SHAPE_POLYGON;
        a.rop2 = 13u; /* R2_COPYPEN */
        a.fill_mode = winding ? DUET_GDI_EXT_FILL_WINDING : DUET_GDI_EXT_FILL_ALTERNATE;
        a.colorref = gp_argb_to_colorref(color);
        a.ncontours = nfig;
        a.npts = total;
        if (gp_syscall(DUET_GDI_EXT_SYSCALL_NR, DUET_GDI_EXT_OP_FILL_SHAPE, GP_LL(g->dc), GP_LL(&a), sizeof(a), 0, 0) ==
            1)
            return GP_OK;
        /* Refused: the payload pool is full, or the window is gone. The layer path below tells them apart. */
    }
    GpLayer l;
    GpStatus st = gp_layer_begin(g, x0, y0, (long long)x1 - x0, (long long)y1 - y0, &l);
    if (st != GP_OK || !l.px)
        return st;
    st = gp_layer_fill(&l, pts, fig, nfig, winding, color);
    const GpStatus done = gp_layer_commit(g, &l);
    return st != GP_OK ? st : done;
}

/* Fill an axis-parallel box, which may reach any distance outside the target. */
static GpStatus gp_fill_rect(GpGraphicsObj* g, INT x, INT y, INT w, INT h, ARGB color)
{
    if (w <= 0 || h <= 0 || (color >> 24) == 0u)
        return GP_OK;
    if (g->window && (color >> 24) == 255u)
    {
        const INT x0 = gp_clamp_coord(x), y0 = gp_clamp_coord(y);
        const INT x1 = gp_clamp_coord((long long)x + w), y1 = gp_clamp_coord((long long)y + h);
        return gp_syscall(SYS_GDI_FILL_RECT, GP_LL(g->dc), x0, y0, x1 - x0, y1 - y0, gp_argb_to_colorref(color)) == 1
                   ? GP_OK
                   : GP_GENERIC_ERROR;
    }
    GpLayer l;
    const GpStatus st = gp_layer_begin(g, x, y, w, h, &l);
    if (st != GP_OK || !l.px)
        return st;
    for (INT row = 0; row < l.h; ++row)
        gp_layer_span(&l, l.y + row, l.x, (long long)l.x + l.w, color);
    return gp_layer_commit(g, &l);
}

/* One segment of a wide pen. Where the outline goes on (`join`) it runs half a pen
 * width further, which closes the corner. */
static GpStatus gp_layer_wide_segment(GpLayer* l, GpPt a, GpPt b, double half, ARGB color, int join)
{
    const double dx = (double)b.x - a.x, dy = (double)b.y - a.y;
    const double len = gp_sqrt(dx * dx + dy * dy);
    const double ux = len > 0 ? dx / len * half : half, uy = len > 0 ? dy / len * half : 0.0;
    const double ex = join ? ux : 0.0, ey = join ? uy : 0.0;
    const GpPt quad[4] = {
        {gp_round((float)(a.x - uy)), gp_round((float)(a.y + ux))},
        {gp_round((float)(b.x - uy + ex)), gp_round((float)(b.y + ux + ey))},
        {gp_round((float)(b.x + uy + ex)), gp_round((float)(b.y - ux + ey))},
        {gp_round((float)(a.x + uy)), gp_round((float)(a.y - ux))},
    };
    const GpFigure one = {4, 1};
    return gp_layer_fill(l, quad, &one, 1, 1, color);
}

/* Stroke figures with a pen. */
static GpStatus gp_stroke(GpGraphicsObj* g, const GpPt* pts, const GpFigure* fig, UINT nfig, const GpPenObj* pen)
{
    const ARGB color = pen->color;
    INT width = gp_round(pen->width);
    width = width < 1 ? 1 : (width > DUET_GDI_EXT_MAX_PEN_WIDTH ? DUET_GDI_EXT_MAX_PEN_WIDTH : width);
    if ((color >> 24) == 0u)
        return GP_OK;
    const GpPt* p = pts;
    UINT f = 0;
    if (g->window && (color >> 24) == 255u)
    {
        for (; f < nfig && fig[f].count <= DUET_GDI_EXT_MAX_POINTS; p += fig[f].count, ++f)
        {
            if (fig[f].count == 0)
                continue;
            DuetGdiExtStroke a = {0};
            a.pts = (unsigned long long)p;
            a.shape = fig[f].closed ? DUET_GDI_EXT_STROKE_CLOSED : DUET_GDI_EXT_STROKE_POLYLINE;
            a.rop2 = 13u; /* R2_COPYPEN */
            a.colorref = gp_argb_to_colorref(color);
            a.width = (unsigned int)width;
            a.cap = DUET_GDI_EXT_CAP_FLAT;
            a.join = DUET_GDI_EXT_JOIN_MITER;
            a.npts = fig[f].count;
            if (gp_syscall(DUET_GDI_EXT_SYSCALL_NR, DUET_GDI_EXT_OP_STROKE, GP_LL(g->dc), GP_LL(&a), sizeof(a), 0, 0) !=
                1)
                break;
        }
        if (f == nfig)
            return GP_OK;
    }
    /* What is left goes through a layer. */
    UINT total = 0;
    for (UINT i = f; i < nfig; ++i)
        total += fig[i].count;
    INT x0, y0, x1, y1;
    gp_bounds(p, total, &x0, &y0, &x1, &y1);
    if (total == 0)
        return GP_OK;
    GpLayer l;
    GpStatus st = gp_layer_begin(g, (long long)x0 - width, (long long)y0 - width, (long long)x1 - x0 + 2LL * width + 1,
                                 (long long)y1 - y0 + 2LL * width + 1, &l);
    if (st != GP_OK || !l.px)
        return st;
    for (; st == GP_OK && f < nfig; p += fig[f].count, ++f)
    {
        const UINT n = fig[f].count;
        const UINT segments = fig[f].closed ? n : (n ? n - 1 : 0);
        for (UINT i = 0; st == GP_OK && i < segments; ++i)
        {
            const GpPt a = p[i], b = p[(i + 1 == n) ? 0 : i + 1];
            if (width == 1)
                gp_layer_line(&l, a, b, color);
            else
                st = gp_layer_wide_segment(&l, a, b, width / 2.0, color, fig[f].closed || i + 1 < segments);
        }
    }
    const GpStatus done = gp_layer_commit(g, &l);
    return st != GP_OK ? st : done;
}

/* ---- Images ------------------------------------------------------------ */

/* Average of the source pixels [sx0, sx1) x [sy0, sy1), weighted by alpha. */
static ARGB gp_box_sample(const GpBitmapObj* bm, INT sx0, INT sx1, INT sy0, INT sy1)
{
    unsigned long long a = 0, c[3] = {0, 0, 0};
    for (INT y = sy0; y < sy1; ++y)
    {
        const ARGB* row = bm->pixels + (SIZE_T)y * (SIZE_T)bm->width;
        for (INT x = sx0; x < sx1; ++x)
        {
            const unsigned long long pa = row[x] >> 24;
            a += pa;
            c[0] += pa * (row[x] & 0xFFu);
            c[1] += pa * ((row[x] >> 8) & 0xFFu);
            c[2] += pa * ((row[x] >> 16) & 0xFFu);
        }
    }
    if (a == 0)
        return 0u;
    const unsigned long long n = (unsigned long long)(sx1 - sx0) * (unsigned long long)(sy1 - sy0);
    return ((ARGB)((a + n / 2) / n) << 24) | ((ARGB)((c[2] + a / 2) / a) << 16) | ((ARGB)((c[1] + a / 2) / a) << 8) |
           (ARGB)((c[0] + a / 2) / a);
}

/* Draw the whole image into (x, y, w, h): repeats pixels when it grows, averages them when it shrinks. */
static GpStatus gp_draw_image(GpGraphicsObj* g, const GpBitmapObj* bm, INT x, INT y, INT w, INT h)
{
    if (w == 0 || h == 0)
        return GP_OK;
    // GAP: a negative width or height should mirror the image - revisit when a program needs it.
    if (w < 0 || h < 0)
        return GP_NOT_IMPLEMENTED;
    GpLayer l;
    const GpStatus st = gp_layer_begin(g, x, y, w, h, &l);
    if (st != GP_OK || !l.px)
        return st;
    for (INT j = 0; j < l.h; ++j)
    {
        const long long dy = (long long)l.y + j - y;
        const INT sy0 = (INT)(dy * bm->height / h);
        INT sy1 = (INT)((dy + 1) * bm->height / h);
        sy1 = sy1 <= sy0 ? sy0 + 1 : sy1;
        for (INT i = 0; i < l.w; ++i)
        {
            const long long dx = (long long)l.x + i - x;
            const INT sx0 = (INT)(dx * bm->width / w);
            INT sx1 = (INT)((dx + 1) * bm->width / w);
            sx1 = sx1 <= sx0 ? sx0 + 1 : sx1;
            l.px[(SIZE_T)j * (SIZE_T)l.w + (SIZE_T)i] = (sx1 - sx0 == 1 && sy1 - sy0 == 1)
                                                            ? bm->pixels[(SIZE_T)sy0 * (SIZE_T)bm->width + (SIZE_T)sx0]
                                                            : gp_box_sample(bm, sx0, sx1, sy0, sy1);
        }
    }
    return gp_layer_commit(g, &l);
}

#endif /* DUETOS_GDIPLUS_DRAW_H */
