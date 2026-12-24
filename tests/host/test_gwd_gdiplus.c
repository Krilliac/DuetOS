/* g-win-draw: gdiplus.dll answered Ok and drew nothing for images, paths,
 * polygons and Clear, drew only the outline of a filled ellipse, and drew
 * nothing at all into a memory DC (the usual double-buffer target). Includes
 * the shipping gdiplus.c; its kernel calls go to the pixel canvases of
 * gwd_fake_gdi.h, and the checks read those pixels. */
#include "w2a_c_check.h"

#include "gwd_fake_gdi.h"

static int g_heap_live = 0;
static void* gp_heap_alloc(unsigned long long n)
{
    ++g_heap_live;
    return malloc(n ? n : 1);
}
static void gp_heap_free(void* p)
{
    if (p)
        --g_heap_live;
    free(p);
}
#define gp_syscall fk_syscall

#define DUETOS_GDIPLUS_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/gdiplus/gdiplus.c"
#undef __declspec

#define RED 0xFFFF0000u
#define BLUE 0xFF0000FFu

typedef struct
{
    float x, y;
} PtF;

static int count_rgb(const FkSurface* s, unsigned int rgb)
{
    int n = 0;
    for (int i = 0; i < s->w * s->h; ++i)
        n += s->px[i] == rgb;
    return n;
}

static void* make_bitmap(int w, int h, const unsigned int* argb)
{
    void* bmp = NULL;
    W2A_EXPECT(GdipCreateBitmapFromScan0(w, h, w * 4, GP_PIXFMT_32BPP_ARGB, (BYTE*)argb, &bmp) == GP_OK);
    return bmp;
}

/* The same drawing must arrive on a window and on a memory DC. */
static void draw_checks(HDC dc, FkSurface* s)
{
    void* g = NULL;
    void* red = NULL;
    void* half = NULL;
    void* pen = NULL;
    void* path = NULL;
    W2A_EXPECT(GdipCreateFromHDC(dc, &g) == GP_OK);
    W2A_EXPECT(GdipCreateSolidFill(RED, &red) == GP_OK);
    W2A_EXPECT(GdipCreateSolidFill(0x80FF0000u, &half) == GP_OK);
    W2A_EXPECT(GdipCreatePen1(BLUE, 1.0f, 2, &pen) == GP_OK);

    /* Images: scaled up, transparent and translucent pixels, clipped at the edge. */
    const unsigned int solid[4] = {RED, RED, RED, RED};
    void* bmp = make_bitmap(2, 2, solid);
    W2A_EXPECT(GdipDrawImageRectI(g, bmp, 10, 10, 4, 4) == GP_OK);
    W2A_EXPECT(count_rgb(s, 0xFF0000u) == 16);
    W2A_EXPECT(fk_get(s, 10, 10) == 0xFF0000u && fk_get(s, 13, 13) == 0xFF0000u && fk_get(s, 14, 13) == FK_BASE);
    W2A_EXPECT(GdipDisposeImage(bmp) == GP_OK);
    const unsigned int mixed[4] = {0x00000000u, 0x80000000u, 0xFF00FF00u, 0x00FF0000u};
    bmp = make_bitmap(2, 2, mixed);
    W2A_EXPECT(GdipDrawImageI(g, bmp, 20, 10) == GP_OK);
    W2A_EXPECT(fk_get(s, 20, 10) == FK_BASE);
    W2A_EXPECT(fk_get(s, 21, 10) == 0x7F7F7Fu);
    W2A_EXPECT(fk_get(s, 20, 11) == 0x00FF00u);
    W2A_EXPECT(fk_get(s, 21, 11) == FK_BASE);
    W2A_EXPECT(GdipDrawImageRectI(g, bmp, s->w - 1, 0, 2, 2) == GP_OK);
    W2A_EXPECT(fk_get(s, s->w - 1, 1) == 0x00FF00u);
    W2A_EXPECT(GdipDrawImageRectI(g, bmp, -5000, -5000, 10, 10) == GP_OK);
    W2A_EXPECT(GdipDisposeImage(bmp) == GP_OK);

    /* A filled ellipse covers its centre and not the corner of its box. */
    W2A_EXPECT(GdipGraphicsClear(g, 0xFF102030u) == GP_OK);
    W2A_EXPECT(count_rgb(s, 0x102030u) == s->w * s->h);
    W2A_EXPECT(GdipFillEllipseI(g, red, 10, 10, 20, 16) == GP_OK);
    W2A_EXPECT(fk_get(s, 20, 18) == 0xFF0000u && fk_get(s, 11, 18) == 0xFF0000u && fk_get(s, 10, 10) == 0x102030u);
    const int area = count_rgb(s, 0xFF0000u); /* pi * 10 * 8 = 251 */
    W2A_EXPECT(area > 225 && area < 275);

    /* A translucent brush blends once with what is there. */
    W2A_EXPECT(GdipGraphicsClear(g, 0xFF000000u) == GP_OK);
    W2A_EXPECT(GdipFillRectangleI(g, half, 2, 2, 5, 5) == GP_OK);
    W2A_EXPECT(count_rgb(s, 0x800000u) == 25);
    W2A_EXPECT(GdipFillRectangleI(g, red, 2, 2, 5, 5) == GP_OK);
    W2A_EXPECT(count_rgb(s, 0xFF0000u) == 25);

    /* Polygon, both number formats of the brush. */
    W2A_EXPECT(GdipGraphicsClear(g, 0xFFFFFFFFu) == GP_OK);
    const PtF tri[3] = {{0.0f, 0.0f}, {20.0f, 0.0f}, {0.0f, 20.0f}};
    W2A_EXPECT(GdipFillPolygon(g, red, tri, 3, 0) == GP_OK);
    W2A_EXPECT(fk_get(s, 2, 2) == 0xFF0000u && fk_get(s, 5, 5) == 0xFF0000u && fk_get(s, 18, 18) == FK_BASE);
    W2A_EXPECT(count_rgb(s, 0xFF0000u) > 180 && count_rgb(s, 0xFF0000u) < 230);

    /* A rounded rectangle, the way every program builds one: four arcs and Close. */
    W2A_EXPECT(GdipGraphicsClear(g, 0xFFFFFFFFu) == GP_OK);
    W2A_EXPECT(GdipCreatePath(0, &path) == GP_OK);
    W2A_EXPECT(GdipAddPathArc(path, 4, 4, 12, 12, 180, 90) == GP_OK);
    W2A_EXPECT(GdipAddPathArc(path, 28, 4, 12, 12, 270, 90) == GP_OK);
    W2A_EXPECT(GdipAddPathArc(path, 28, 18, 12, 12, 0, 90) == GP_OK);
    W2A_EXPECT(GdipAddPathArc(path, 4, 18, 12, 12, 90, 90) == GP_OK);
    W2A_EXPECT(GdipClosePathFigure(path) == GP_OK);
    W2A_EXPECT(GdipFillPath(g, red, path) == GP_OK);
    W2A_EXPECT(fk_get(s, 22, 17) == 0xFF0000u); /* middle */
    W2A_EXPECT(fk_get(s, 5, 17) == 0xFF0000u && fk_get(s, 22, 5) == 0xFF0000u);
    W2A_EXPECT(fk_get(s, 4, 4) == FK_BASE && fk_get(s, 39, 29) == FK_BASE); /* rounded corners */
    W2A_EXPECT(GdipDrawPath(g, pen, path) == GP_OK);
    W2A_EXPECT(fk_get(s, 22, 4) == 0x0000FFu && fk_get(s, 4, 17) == 0x0000FFu && fk_get(s, 40, 17) == 0x0000FFu);
    W2A_EXPECT(fk_get(s, 22, 17) == 0xFF0000u && fk_get(s, 0, 0) == FK_BASE);
    W2A_EXPECT(GdipDeletePath(path) == GP_OK);

    /* Two figures: the second does not connect to the first. */
    W2A_EXPECT(GdipGraphicsClear(g, 0xFFFFFFFFu) == GP_OK);
    W2A_EXPECT(GdipCreatePath(0, &path) == GP_OK);
    W2A_EXPECT(GdipAddPathLine(path, 2, 2, 10, 2) == GP_OK);
    W2A_EXPECT(GdipClosePathFigure(path) == GP_OK);
    W2A_EXPECT(GdipAddPathLine(path, 2, 20, 10, 20) == GP_OK);
    W2A_EXPECT(GdipDrawPath(g, pen, path) == GP_OK);
    W2A_EXPECT(count_rgb(s, 0x0000FFu) == 18);
    W2A_EXPECT(GdipDeletePath(path) == GP_OK);

    /* Outlines. GDI+ rectangles include their right and bottom edge. */
    W2A_EXPECT(GdipGraphicsClear(g, 0xFFFFFFFFu) == GP_OK);
    W2A_EXPECT(GdipDrawRectangleI(g, pen, 3, 3, 10, 6) == GP_OK);
    W2A_EXPECT(count_rgb(s, 0x0000FFu) == 2 * 11 + 2 * 5);
    W2A_EXPECT(fk_get(s, 13, 9) == 0x0000FFu && fk_get(s, 8, 6) == FK_BASE);
    W2A_EXPECT(GdipDrawLineI(g, pen, 20, 20, 30, 20) == GP_OK);
    W2A_EXPECT(fk_get(s, 20, 20) == 0x0000FFu && fk_get(s, 30, 20) == 0x0000FFu);
    W2A_EXPECT(GdipDrawEllipseI(g, pen, 20, 4, 10, 10) == GP_OK);
    W2A_EXPECT(fk_get(s, 25, 4) == 0x0000FFu && fk_get(s, 20, 9) == 0x0000FFu && fk_get(s, 25, 9) == FK_BASE);

    /* Values no canvas has room for must not hang or overflow. */
    W2A_EXPECT(GdipFillRectangle(g, half, -1e30f, -1e30f, 1e30f, 1e30f) == GP_OK);
    W2A_EXPECT(GdipDrawLine(g, pen, -1e30f, 5.0f, 1e30f, 5.0f) == GP_OK);
    W2A_EXPECT(GdipFillEllipseI(g, half, -2147483647 - 1, 0, 2147483647, 2147483647) == GP_OK);
    W2A_EXPECT(GdipDrawRectangleI(g, pen, 2147483647, 2147483647, 2147483647, 2147483647) == GP_OK);

    /* Missing objects are refused, not ignored. */
    W2A_EXPECT(GdipFillRectangleI(g, NULL, 0, 0, 1, 1) == GP_INVALID_PARAMETER);
    W2A_EXPECT(GdipDrawImageI(g, NULL, 0, 0) == GP_INVALID_PARAMETER);
    W2A_EXPECT(GdipFillPath(NULL, red, NULL) == GP_INVALID_PARAMETER);
    GdipDeleteBrush(red);
    GdipDeleteBrush(half);
    GdipDeletePen(pen);
    GdipDeleteGraphics(g);
}

/* A picture larger than one display-list blit, and more pictures than the
 * window's payload pool holds, still arrive complete. */
static void big_window_checks(void)
{
    fk_reset(400, 300, 8, 8);
    void* g = NULL;
    void* bmp = NULL;
    W2A_EXPECT(GdipCreateFromHDC(FK_WINDOW_DC, &g) == GP_OK);
    W2A_EXPECT(GdipGraphicsClear(g, 0xFF204060u) == GP_OK);
    /* Widths whose row size does not fit 32 bits, and the one stride that has no positive twin. */
    ARGB one = 0xFF102030u;
    void* wide = NULL;
    W2A_EXPECT(GdipCreateBitmapFromScan0(0x40000001, 1, 4, GP_PIXFMT_32BPP_ARGB, (BYTE*)&one, &wide) ==
               GP_INVALID_PARAMETER);
    W2A_EXPECT(GdipCreateBitmapFromScan0(0x55555556, 1, 4, GP_PIXFMT_24BPP_RGB, (BYTE*)&one, &wide) ==
               GP_INVALID_PARAMETER);
    W2A_EXPECT(GdipCreateBitmapFromScan0(1, 1, (INT)0x80000000u, GP_PIXFMT_32BPP_ARGB, (BYTE*)&one, &wide) == GP_OK &&
               wide && ((GpBitmapObj*)wide)->pixels[0] == one);
    W2A_EXPECT(GdipDisposeImage(wide) == GP_OK);
    W2A_EXPECT(GdipCreateBitmapFromScan0(1, 1, 0, GP_PIXFMT_32BPP_ARGB, NULL, &bmp) == GP_OK);
    W2A_EXPECT(GdipBitmapSetPixel(bmp, 0, 0, 0xFFFF0000u) == GP_OK);
    W2A_EXPECT(GdipDrawImageRectI(g, bmp, 10, 10, 380, 280) == GP_OK);
    W2A_EXPECT(count_rgb(&g_fk_win, 0xFF0000u) == 380 * 280);
    W2A_EXPECT(count_rgb(&g_fk_win, 0x204060u) == 400 * 300 - 380 * 280);
    for (int i = 0; i < 20; ++i)
    {
        W2A_EXPECT(GdipBitmapSetPixel(bmp, 0, 0, 0xFF000100u * (unsigned)(i + 1) | 0xFF000000u) == GP_OK);
        W2A_EXPECT(GdipDrawImageRectI(g, bmp, i * 10, i * 5, 100, 100) == GP_OK);
        W2A_EXPECT(fk_get(&g_fk_win, i * 10 + 99, i * 5 + 99) == ((0x000100u * (unsigned)(i + 1)) & 0xFFFFFFu));
    }
    GdipDisposeImage(bmp);
    GdipDeleteGraphics(g);
}

/* A client area too large to be replaced as a whole: the call fails, and what the window shows stays. */
static void huge_window_checks(void)
{
    void* g = NULL;
    void* red = NULL;
    void* half = NULL;
    fk_reset(3440, 1440, 1, 1);
    W2A_EXPECT(GdipCreateFromHDC(FK_WINDOW_DC, &g) == GP_OK);
    W2A_EXPECT(GdipCreateSolidFill(RED, &red) == GP_OK);
    W2A_EXPECT(GdipCreateSolidFill(0x800000FFu, &half) == GP_OK);
    W2A_EXPECT(GdipFillRectangleI(g, red, 10, 10, 100, 100) == GP_OK);
    W2A_EXPECT(GdipFillRectangleI(g, half, 0, 0, 400, 300) != GP_OK);
    W2A_EXPECT(count_rgb(&g_fk_win, 0xFF0000u) == 100 * 100);
    /* Smaller shapes still work there. */
    W2A_EXPECT(GdipFillRectangleI(g, half, 200, 200, 100, 100) == GP_OK);
    W2A_EXPECT(count_rgb(&g_fk_win, 0xFF0000u) == 100 * 100);
    GdipDeleteBrush(half);
    GdipDeleteBrush(red);
    GdipDeleteGraphics(g);
}

static void failure_checks(void)
{
    /* A window that is gone, or no surface at all: the call says so. */
    void* g = NULL;
    void* red = NULL;
    W2A_EXPECT(GdipCreateSolidFill(RED, &red) == GP_OK);
    W2A_EXPECT(GdipCreateFromHDC((HDC)(0xDC00000000ULL | 0x77ULL), &g) == GP_OK);
    W2A_EXPECT(GdipFillRectangleI(g, red, 0, 0, 5, 5) != GP_OK);
    W2A_EXPECT(GdipGraphicsClear(g, RED) != GP_OK);
    W2A_EXPECT(GdipFillEllipseI(g, red, 0, 0, 5, 5) != GP_OK);
    GdipDeleteGraphics(g);
    GdipDeleteBrush(red);
}

static void hbitmap_checks(void)
{
    /* An HBITMAP goes in with its own size and pixels, and comes back out. */
    const long long hbm = fk_syscall(107, 0, 5, 3, 0, 0, 0);
    fk_fill(&g_fk_bitmap[hbm & 15], 0x00AB12u);
    void* bmp = NULL;
    UINT w = 0, h = 0;
    ARGB c = 0;
    W2A_EXPECT(GdipCreateBitmapFromHBITMAP((HBITMAP)hbm, NULL, &bmp) == GP_OK);
    W2A_EXPECT(GdipGetImageWidth(bmp, &w) == GP_OK && w == 5);
    W2A_EXPECT(GdipGetImageHeight(bmp, &h) == GP_OK && h == 3);
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 4, 2, &c) == GP_OK && c == 0xFF00AB12u);
    W2A_EXPECT(fk_syscall(112, hbm, 0, 0, 0, 0, 0) == 1);
    W2A_EXPECT(GdipBitmapSetPixel(bmp, 1, 1, 0x00000000u) == GP_OK);
    HBITMAP out = NULL;
    W2A_EXPECT(GdipCreateHBITMAPFromBitmap(bmp, &out, 0xFF334455u) == GP_OK);
    const FkSurface* s = &g_fk_bitmap[(long long)out & 15];
    W2A_EXPECT(out != NULL && s->w == 5 && s->h == 3);
    if (out)
    {
        W2A_EXPECT(fk_get(s, 0, 0) == 0x00AB12u && fk_get(s, 1, 1) == 0x334455u);
        W2A_EXPECT(fk_syscall(112, (long long)out, 0, 0, 0, 0, 0) == 1);
    }
    GdipDisposeImage(bmp);
    W2A_EXPECT(GdipCreateBitmapFromHBITMAP((HBITMAP)0x02000019LL, NULL, &bmp) != GP_OK);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a sanitizer abort must not swallow earlier findings */
    fk_reset(96, 64, 80, 48);
    draw_checks(FK_WINDOW_DC, &g_fk_win);
    fk_reset(96, 64, 80, 48);
    draw_checks((HDC)FK_MEMDC, &g_fk_mem);
    W2A_EXPECT(count_rgb(&g_fk_win, FK_BASE) == 96 * 64);
    big_window_checks();
    huge_window_checks();
    fk_reset(96, 64, 80, 48);
    failure_checks();
    hbitmap_checks();
    W2A_EXPECT(g_fk_live_objects == 0);
    W2A_EXPECT(g_heap_live == 0);
    return w2a_finish("gwd_gdiplus");
}
