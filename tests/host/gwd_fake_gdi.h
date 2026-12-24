/* g-win-draw: a small stand-in for the kernel's GDI, file and heap syscalls,
 * for host tests that include a drawing DLL's source. It paints into two
 * canvases, one window (handle FK_WINDOW) and one memory DC (FK_MEMDC), so a
 * test can look at pixels instead of at a list of calls. It refuses what the
 * kernel refuses: blits over 64 Ki pixels, a full payload pool, source
 * rectangles outside a bitmap, extended operations on a memory DC.
 * Single-threaded; all state is file-static. */
#ifndef DUETOS_GWD_FAKE_GDI_H
#define DUETOS_GWD_FAKE_GDI_H

#include <stdlib.h>
#include <string.h>

#include "../../userland/libs/gdi32/gdi_ext_abi.h"

typedef struct
{
    int w, h;
    unsigned int* px; /* 0x00RRGGBB */
} FkSurface;

#define FK_WINDOW 0x51LL
#define FK_WINDOW_DC ((void*)(0xDC00000000ULL | 0x51ULL))
#define FK_MEMDC 0x01000001LL
#define FK_POOL_BYTES (256 * 1024)
#define FK_BLIT_MAX_PX 65536
#define FK_PRESENT_MAX_PX (4096 * 1024) /* kWinMaxPresentBytes / 4 */
#define FK_BASE 0x00FFFFFFu             /* client fill of the window */

static FkSurface g_fk_win, g_fk_mem;
static unsigned int* g_fk_presented; /* the surface under the recorded primitives, or NULL */
static long long g_fk_pool_used;
static int g_fk_calls;
static int g_fk_live_objects; /* temporary DCs and bitmaps not yet deleted */
static FkSurface g_fk_bitmap[16];
static int g_fk_dc_bitmap[16]; /* bitmap index selected into DC 0x0100001x, or -1 */
static int g_fk_dc_used[16];

static struct
{
    const char* path;
    const unsigned char* bytes;
    unsigned int len;
} g_fk_file[4];
static unsigned int g_fk_file_pos;
static int g_fk_open_files;

static unsigned int fk_rgb(unsigned int colorref)
{
    return ((colorref & 0xFFu) << 16) | (colorref & 0xFF00u) | ((colorref >> 16) & 0xFFu);
}

static void fk_put(FkSurface* s, int x, int y, unsigned int rgb)
{
    if (x >= 0 && y >= 0 && x < s->w && y < s->h)
        s->px[y * s->w + x] = rgb & 0xFFFFFFu;
}

static unsigned int fk_get(const FkSurface* s, int x, int y)
{
    return s->px[y * s->w + x];
}

static void fk_fill(FkSurface* s, unsigned int rgb)
{
    for (int i = 0; i < s->w * s->h; ++i)
        s->px[i] = rgb;
}

static void fk_surface_init(FkSurface* s, int w, int h, unsigned int rgb)
{
    free(s->px);
    s->w = w;
    s->h = h;
    s->px = (unsigned int*)malloc((size_t)w * (size_t)h * 4u);
    fk_fill(s, rgb);
}

static void fk_reset(int win_w, int win_h, int mem_w, int mem_h)
{
    fk_surface_init(&g_fk_win, win_w, win_h, FK_BASE);
    fk_surface_init(&g_fk_mem, mem_w, mem_h, FK_BASE);
    free(g_fk_presented);
    g_fk_presented = NULL;
    g_fk_pool_used = 0;
}

static FkSurface* fk_dc(long long hdc)
{
    if (hdc == FK_WINDOW)
        return &g_fk_win;
    if (hdc == FK_MEMDC)
        return &g_fk_mem;
    if (hdc >= 0x01000010LL && hdc < 0x01000020LL && g_fk_dc_used[hdc & 15] && g_fk_dc_bitmap[hdc & 15] >= 0)
        return &g_fk_bitmap[g_fk_dc_bitmap[hdc & 15]];
    return NULL;
}

static int fk_pool(long long bytes)
{
    if (g_fk_pool_used + bytes > FK_POOL_BYTES)
        return 0;
    g_fk_pool_used += bytes;
    return 1;
}

/* Is the sample point (x, y) inside the contours? Half-open in both axes. */
static int fk_inside(const DuetGdiExtPoint* p, const unsigned int* counts, unsigned int nc, int winding, int x, int y)
{
    int cross = 0, wind = 0;
    for (unsigned int c = 0; c < nc; p += counts[c], ++c)
    {
        for (unsigned int i = 0; i < counts[c]; ++i)
        {
            const DuetGdiExtPoint a = p[i], b = p[(i + 1) % counts[c]];
            if ((a.y <= y) == (b.y <= y))
                continue;
            const double at = a.x + (double)(y - a.y) * (b.x - a.x) / (double)(b.y - a.y);
            if (at <= (double)x)
            {
                ++cross;
                wind += (b.y > a.y) ? 1 : -1;
            }
        }
    }
    return winding ? wind != 0 : (cross & 1);
}

static void fk_line(FkSurface* s, int x0, int y0, int x1, int y1, unsigned int rgb)
{
    const int dx = abs(x1 - x0), dy = abs(y1 - y0), n = dx > dy ? dx : dy;
    for (int i = 0; i <= n; ++i)
        fk_put(s, x0 + (int)(n ? (long long)(x1 - x0) * i / n : 0), y0 + (int)(n ? (long long)(y1 - y0) * i / n : 0),
               rgb);
}

static int fk_in_ellipse(int px, int py, int x, int y, int w, int h)
{
    const double ex = (px + 0.5 - x) * 2.0 / w - 1.0, ey = (py + 0.5 - y) * 2.0 / h - 1.0;
    return ex * ex + ey * ey <= 1.0;
}

static long long fk_gdi_ext(long long op, long long hwnd, long long args, long long size)
{
    if (hwnd != FK_WINDOW)
        return 0;
    FkSurface* s = &g_fk_win;
    if (op == DUET_GDI_EXT_OP_FILL_SHAPE && size == (long long)sizeof(DuetGdiExtFillShape))
    {
        const DuetGdiExtFillShape* a = (const DuetGdiExtFillShape*)args;
        const unsigned int rgb = fk_rgb(a->colorref);
        if (a->shape == DUET_GDI_EXT_SHAPE_POLYGON &&
            (a->npts > DUET_GDI_EXT_MAX_POINTS || a->ncontours > DUET_GDI_EXT_MAX_CONTOURS))
            return 0;
        if (!fk_pool(80 + (long long)a->npts * 8 + (long long)a->ncontours * 4))
            return 0;
        for (int y = 0; y < s->h; ++y)
            for (int x = 0; x < s->w; ++x)
            {
                int in = x >= a->x && y >= a->y && x < a->x + a->w && y < a->y + a->h;
                if (a->shape == DUET_GDI_EXT_SHAPE_ELLIPSE)
                    in = in && fk_in_ellipse(x, y, a->x, a->y, a->w, a->h);
                if (a->shape == DUET_GDI_EXT_SHAPE_POLYGON)
                    in = fk_inside((const DuetGdiExtPoint*)a->pts, (const unsigned int*)a->counts, a->ncontours,
                                   a->fill_mode == DUET_GDI_EXT_FILL_WINDING, x, y);
                if (in)
                    fk_put(s, x, y, rgb);
            }
        return 1;
    }
    if (op == DUET_GDI_EXT_OP_STROKE && size == (long long)sizeof(DuetGdiExtStroke))
    {
        const DuetGdiExtStroke* a = (const DuetGdiExtStroke*)args;
        const unsigned int rgb = fk_rgb(a->colorref);
        const DuetGdiExtPoint* p = (const DuetGdiExtPoint*)a->pts;
        if (!fk_pool(104 + (long long)a->npts * 8))
            return 0;
        if (a->shape == DUET_GDI_EXT_STROKE_ELLIPSE)
        {
            fk_put(s, a->x + a->w / 2, a->y, rgb);
            fk_put(s, a->x + a->w / 2, a->y + a->h - 1, rgb);
            fk_put(s, a->x, a->y + a->h / 2, rgb);
            fk_put(s, a->x + a->w - 1, a->y + a->h / 2, rgb);
            return 1;
        }
        for (unsigned int i = 0; i + 1 < a->npts; ++i)
            fk_line(s, p[i].x, p[i].y, p[i + 1].x, p[i + 1].y, rgb);
        if (a->shape == DUET_GDI_EXT_STROKE_CLOSED && a->npts > 1)
            fk_line(s, p[a->npts - 1].x, p[a->npts - 1].y, p[0].x, p[0].y, rgb);
        return 1;
    }
    if (op == DUET_GDI_EXT_OP_BLIT_ROP && size == (long long)sizeof(DuetGdiExtBlitRop))
    {
        const DuetGdiExtBlitRop* a = (const DuetGdiExtBlitRop*)args;
        const long long px = (long long)a->w * a->h;
        if (!a->pixels || px > FK_BLIT_MAX_PX || !fk_pool(px * 4 + 56))
            return 0;
        /* As win_gdi_raster.h Rop3(): the operation is bits 16-23 of the Win32 code, and 0 there is BLACKNESS. */
        const int copy = ((a->rop3 >> 16) & 0xFFu) == 0xCCu;
        for (unsigned int y = 0; y < a->h; ++y)
            for (unsigned int x = 0; x < a->w; ++x)
                fk_put(s, a->x + (int)x, a->y + (int)y, copy ? ((const unsigned int*)a->pixels)[y * a->w + x] : 0u);
        return 1;
    }
    return 0;
}

static long long fk_file_open(const char* path, long long len_flags)
{
    const size_t len = (size_t)(len_flags & 0xFFFF);
    for (int i = 0; i < 4; ++i)
    {
        if (g_fk_file[i].path && strlen(g_fk_file[i].path) == len && memcmp(g_fk_file[i].path, path, len) == 0)
        {
            g_fk_file_pos = 0;
            ++g_fk_open_files;
            return 0x100 + i;
        }
    }
    return -1;
}

static long long fk_syscall(long long nr, long long a1, long long a2, long long a3, long long a4, long long a5,
                            long long a6)
{
    ++g_fk_calls;
    switch (nr)
    {
    case 20:
        return fk_file_open((const char*)a1, a2);
    case 21:
    {
        const unsigned int left = g_fk_file[a1 & 3].len - g_fk_file_pos;
        unsigned int n = a3 < (long long)left ? (unsigned int)a3 : left;
        n = n > 1000u ? 1000u : n; /* short reads happen */
        memcpy((void*)a2, g_fk_file[a1 & 3].bytes + g_fk_file_pos, n);
        g_fk_file_pos += n;
        return n;
    }
    case 22:
        --g_fk_open_files;
        return 0;
    case 23:
        g_fk_file_pos = a2 > (long long)g_fk_file[a1 & 3].len ? g_fk_file[a1 & 3].len : (unsigned int)a2;
        return g_fk_file_pos;
    case 24:
        *(unsigned long long*)a2 = g_fk_file[a1 & 3].len;
        return 0;
    case 65: /* FILL_RECT */
        if (a1 != FK_WINDOW)
            return 0;
        for (long long y = a3; y < a3 + a5; ++y)
            for (long long x = a2; x < a2 + a4; ++x)
                fk_put(&g_fk_win, (int)x, (int)y, fk_rgb((unsigned int)a6));
        return 1;
    case 67: /* RECTANGLE: outline */
        if (a1 != FK_WINDOW)
            return 0;
        fk_line(&g_fk_win, (int)a2, (int)a3, (int)(a2 + a4 - 1), (int)a3, fk_rgb((unsigned int)a6));
        fk_line(&g_fk_win, (int)a2, (int)(a3 + a5 - 1), (int)(a2 + a4 - 1), (int)(a3 + a5 - 1),
                fk_rgb((unsigned int)a6));
        fk_line(&g_fk_win, (int)a2, (int)a3, (int)a2, (int)(a3 + a5 - 1), fk_rgb((unsigned int)a6));
        fk_line(&g_fk_win, (int)(a2 + a4 - 1), (int)a3, (int)(a2 + a4 - 1), (int)(a3 + a5 - 1),
                fk_rgb((unsigned int)a6));
        return 1;
    case 68: /* CLEAR */
        if (a1 != FK_WINDOW)
            return 0;
        fk_fill(&g_fk_win, FK_BASE);
        if (g_fk_presented)
            memcpy(g_fk_win.px, g_fk_presented, (size_t)g_fk_win.w * (size_t)g_fk_win.h * 4u);
        g_fk_pool_used = 0;
        return 1;
    case 70: /* GET_RECT */
        if (a1 != FK_WINDOW)
            return 0;
        ((int*)a3)[0] = ((int*)a3)[1] = 0;
        ((int*)a3)[2] = g_fk_win.w;
        ((int*)a3)[3] = g_fk_win.h;
        return 1;
    case 74: /* LINE */
        if (a1 != FK_WINDOW)
            return 0;
        fk_line(&g_fk_win, (int)a2, (int)a3, (int)a4, (int)a5, fk_rgb((unsigned int)a6));
        return 1;
    case 75: /* ELLIPSE: outline, recorded by its four extremes */
        if (a1 != FK_WINDOW)
            return 0;
        fk_put(&g_fk_win, (int)(a2 + a4 / 2), (int)a3, fk_rgb((unsigned int)a6));
        fk_put(&g_fk_win, (int)a2, (int)(a3 + a5 / 2), fk_rgb((unsigned int)a6));
        return 1;
    case 102: /* BITBLT: over the pool size it replaces the presented surface, under the display list */
    {
        const long long px = a4 * a5;
        if (a1 != FK_WINDOW || a4 <= 0 || a5 <= 0)
            return 0;
        if (px > FK_PRESENT_MAX_PX)
            return 0;
        if (px > FK_BLIT_MAX_PX && a4 == g_fk_win.w && a5 == g_fk_win.h)
        {
            free(g_fk_presented);
            g_fk_presented = (unsigned int*)malloc((size_t)px * 4u);
            for (long long i = 0; i < px; ++i)
                g_fk_presented[i] = ((const unsigned int*)a6)[i] & 0xFFFFFFu;
        }
        if (px > FK_BLIT_MAX_PX && g_fk_pool_used != 0)
            return 1; /* stays hidden below the recorded primitives */
        if (px <= FK_BLIT_MAX_PX && !fk_pool(px * 4))
            return 1; /* dropped, and the kernel does not say so */
        const int at_origin = px > FK_BLIT_MAX_PX;
        for (long long y = 0; y < a5; ++y)
            for (long long x = 0; x < a4; ++x)
                fk_put(&g_fk_win, (int)(x + (at_origin ? 0 : a2)), (int)(y + (at_origin ? 0 : a3)),
                       ((const unsigned int*)a6)[y * a4 + x]);
        return 1;
    }
    case 106: /* CREATE_COMPAT_DC */
        for (int i = 0; i < 16; ++i)
            if (!g_fk_dc_used[i])
            {
                g_fk_dc_used[i] = 1;
                g_fk_dc_bitmap[i] = -1;
                ++g_fk_live_objects;
                return 0x01000010LL + i;
            }
        return 0;
    case 107: /* CREATE_COMPAT_BITMAP */
        for (int i = 0; i < 16; ++i)
            if (!g_fk_bitmap[i].px)
            {
                fk_surface_init(&g_fk_bitmap[i], (int)a2, (int)a3, 0);
                ++g_fk_live_objects;
                return 0x02000010LL + i;
            }
        return 0;
    case 110: /* SELECT_OBJECT */
        if (a1 >= 0x01000010LL && (a2 >> 24) == 2 && g_fk_bitmap[a2 & 15].px)
        {
            const int prev = g_fk_dc_bitmap[a1 & 15];
            g_fk_dc_bitmap[a1 & 15] = (int)(a2 & 15);
            return prev < 0 ? 0 : 0x02000010LL + prev;
        }
        return a2;
    case 111:
        if (a1 < 0x01000010LL || !g_fk_dc_used[a1 & 15])
            return 0;
        g_fk_dc_used[a1 & 15] = 0;
        --g_fk_live_objects;
        return 1;
    case 112:
        if ((a1 >> 24) != 2 || !g_fk_bitmap[a1 & 15].px)
            return 0;
        free(g_fk_bitmap[a1 & 15].px);
        g_fk_bitmap[a1 & 15].px = NULL;
        --g_fk_live_objects;
        return 1;
    case 113: /* BITBLT_DC */
    {
        const long long* a = (const long long*)a1;
        const int x = (int)a[1], y = (int)a[2], w = (int)a[3], h = (int)a[4], sx = (int)a[6], sy = (int)a[7];
        FkSurface* dst = fk_dc(a[0]);
        FkSurface* src = fk_dc(a[5]);
        if (!dst || !src || w <= 0 || h <= 0 || (long long)w * h > FK_BLIT_MAX_PX || sx < 0 || sy < 0 ||
            (long long)sx + w > src->w || (long long)sy + h > src->h)
            return 0;
        for (int j = 0; j < h; ++j)
            for (int i = 0; i < w; ++i)
                fk_put(dst, x + i, y + j, fk_get(src, sx + i, sy + j));
        return 1;
    }
    case 214: /* SET_DIBITS */
    case 215: /* GET_DIBITS, top-down 32 bpp only */
    {
        if ((a1 >> 24) != 2 || !g_fk_bitmap[a1 & 15].px || a5 != 32 || a4 >= 0 || a6 < a3 * -a4 * 4)
            return 0;
        FkSurface* s = &g_fk_bitmap[a1 & 15];
        const int rows = -a4 < s->h ? (int)-a4 : s->h;
        for (int y = 0; y < rows; ++y)
            for (int x = 0; x < (int)a3 && x < s->w; ++x)
            {
                unsigned int* user = (unsigned int*)a2 + (long long)y * a3 + x;
                if (nr == 214)
                    fk_put(s, x, y, *user);
                else
                    *user = fk_get(s, x, y);
            }
        return rows;
    }
    case 241:
        return fk_gdi_ext(a1, a2, a3, a4);
    default:
        return 0;
    }
}

#endif
