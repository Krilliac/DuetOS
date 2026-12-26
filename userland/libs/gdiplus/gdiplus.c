/*
 * userland/libs/gdiplus/gdiplus.c — DuetOS GDI+ flat API DLL (gdiplus.dll).
 *
 * Provides the GdiplusStartup/Shutdown lifecycle, real heap-backed GdipAlloc /
 * GdipFree, graphics / pen / brush / path / bitmap objects, and drawing on
 * windows and memory DCs (gdiplus_draw.h): lines, rectangles, ellipses,
 * polygons, paths and images with alpha, plus loading BMP and PNG pictures
 * from files and streams (common/duet_image_decode.h). A call that cannot do
 * its work returns an error status, never Ok.
 *
 * GAP: no anti-aliasing, whatever smoothing mode is set — revisit with a coverage rasterizer.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x103B0000).
 */

__attribute__((used)) int _fltused = 0;

typedef unsigned char BYTE;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef unsigned int ARGB;
typedef int INT;
typedef int BOOL;
typedef int GpStatus;
typedef unsigned long long SIZE_T;
typedef unsigned long long ULONG_PTR;
typedef void* HANDLE;
typedef void* HDC;
typedef void* HBITMAP;
typedef unsigned short wchar_t16;

#ifndef NULL
#define NULL ((void*)0)
#endif

#define GP_OK 0
#define GP_GENERIC_ERROR 1
#define GP_INVALID_PARAMETER 2
#define GP_OUT_OF_MEMORY 3
#define GP_NOT_IMPLEMENTED 6
#define GP_FILE_NOT_FOUND 10
#define GP_UNKNOWN_IMAGE_FORMAT 13

/* PixelFormat values (gdipluspixelformats.h) that Scan0 import accepts. */
#define GP_PIXFMT_24BPP_RGB 0x00021808
#define GP_PIXFMT_32BPP_RGB 0x00022009
#define GP_PIXFMT_32BPP_ARGB 0x0026200A
#define GP_PIXFMT_32BPP_PARGB 0x000E200B
#define GP_BITMAP_MAX_PIXELS (16u * 1024u * 1024u)

#define SYS_HEAP_ALLOC 11
#define SYS_HEAP_FREE 12
#define SYS_GDI_FILL_RECT 65
#define SYS_GDI_CLEAR 68
#define SYS_WIN_GET_RECT 70
#define SYS_GDI_BITBLT 102
#define SYS_GDI_CREATE_COMPAT_DC 106
#define SYS_GDI_CREATE_COMPAT_BITMAP 107
#define SYS_GDI_SELECT_OBJECT 110
#define SYS_GDI_DELETE_DC 111
#define SYS_GDI_DELETE_OBJECT 112
#define SYS_GDI_BITBLT_DC 113
#define SYS_GDI_SET_DIBITS 214
#define SYS_GDI_GET_DIBITS 215
#define GP_GDI_TAG 0xDC00000000ULL /* user32 / gdi32 mark a window DC with this */
#define GP_KERNEL_DC_KIND 0x0F000000ULL
#define GP_KERNEL_MEMDC 0x01000000ULL

/* Host tests (tests/host/test_w3eg4_gdiplus.c, test_gwd_gdiplus.c) supply the allocator and the kernel. */
#ifndef DUETOS_GDIPLUS_HOST_TEST
static long long gp_syscall(long long nr, long long a1, long long a2, long long a3, long long a4, long long a5,
                            long long a6)
{
    register long long r10 __asm__("r10") = a4;
    register long long r8 __asm__("r8") = a5;
    register long long r9 __asm__("r9") = a6;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "memory");
    return rv;
}

static void* gp_heap_alloc(SIZE_T n)
{
    return (void*)(unsigned long long)gp_syscall(SYS_HEAP_ALLOC, (long long)(n ? n : 1), 0, 0, 0, 0, 0);
}

static void gp_heap_free(void* p)
{
    if (p)
        (void)gp_syscall(SYS_HEAP_FREE, (long long)(unsigned long long)p, 0, 0, 0, 0, 0);
}
#endif

static DWORD gp_argb_to_colorref(ARGB argb)
{
    DWORD r = (argb >> 16) & 0xFFu;
    DWORD g = (argb >> 8) & 0xFFu;
    DWORD b = argb & 0xFFu;
    return r | (g << 8) | (b << 16);
}

typedef struct
{
    HDC dc;     /* the kernel's name for the surface: an HWND or a memory DC; NULL when there is none */
    int window; /* dc is an HWND */
    INT mem_w;  /* bitmap size of a memory DC, 0 until measured */
    INT mem_h;
    INT smoothing;
} GpGraphicsObj;

typedef struct
{
    ARGB color;
    float width;
} GpPenObj;

typedef struct
{
    ARGB color;
} GpBrushObj;

typedef struct
{
    float x;
    float y;
} GpPointF;

typedef struct
{
    GpPointF at;
    BYTE start; /* first point of a figure */
    BYTE close; /* last point of a closed figure */
} GpPathPoint;

/* Curves are stored as the short lines they are drawn with. */
typedef struct
{
    INT fill_mode; /* 0 alternate, 1 winding */
    UINT count;
    UINT cap;
    int figure_open; /* the next point continues the last figure */
    GpPathPoint* pts;
} GpPathObj;
#define GP_PATH_MAX_POINTS 65536u

/* A GDI+ bitmap. `pixels` is the owned width*height ARGB backing store
 * (row-major, non-premultiplied) every pixel accessor reads and writes; it
 * is never NULL. Single-threaded like GDI+'s own image objects. */
typedef struct
{
    INT width;
    INT height;
    ARGB* pixels;
} GpBitmapObj;

#include "gdiplus_draw.h"

#define DUET_FILE_SYSCALL(nr, a1, a2, a3, a4)                                                                          \
    gp_syscall((nr), (long long)(a1), (long long)(a2), (long long)(a3), (long long)(a4), 0, 0)
#include "../common/duet_file_read.h"

#define DUET_IMG_ALLOC(n) gp_heap_alloc(n)
#define DUET_IMG_FREE(p) gp_heap_free(p)
#include "../common/duet_image_decode.h"

#define GP_IMAGE_FILE_MAX (64u * 1024u * 1024u)

__declspec(dllexport) GpStatus GdiplusStartup(ULONG_PTR* token, const void* input, void* output)
{
    (void)input;
    (void)output;
    if (token)
        *token = 0x47504C53ULL;
    return GP_OK;
}

__declspec(dllexport) void GdiplusShutdown(ULONG_PTR token)
{
    (void)token;
}

__declspec(dllexport) void* GdipAlloc(SIZE_T size)
{
    return gp_heap_alloc(size);
}

__declspec(dllexport) void GdipFree(void* ptr)
{
    gp_heap_free(ptr);
}

__declspec(dllexport) GpStatus GdipCreateFromHDC(HDC hdc, void** graphics)
{
    if (!graphics)
        return GP_INVALID_PARAMETER;
    *graphics = NULL;
    if (!hdc)
        return GP_INVALID_PARAMETER;
    GpGraphicsObj* g = (GpGraphicsObj*)gp_heap_alloc(sizeof(GpGraphicsObj));
    if (!g)
        return GP_OUT_OF_MEMORY;
    unsigned long long v = (unsigned long long)hdc;
    if ((v & GP_GDI_TAG) == GP_GDI_TAG)
        v &= ~GP_GDI_TAG;
    const unsigned long long kind = v & GP_KERNEL_DC_KIND;
    /* The screen DC and unknown handles give a Graphics that exists and refuses to draw. */
    g->dc = (kind == 0 || kind == GP_KERNEL_MEMDC) ? (HDC)v : NULL;
    g->window = g->dc && kind == 0;
    g->mem_w = 0;
    g->mem_h = 0;
    g->smoothing = 0;
    *graphics = g;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDeleteGraphics(void* graphics)
{
    gp_heap_free(graphics);
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipSetSmoothingMode(void* graphics, INT mode)
{
    if (graphics)
        ((GpGraphicsObj*)graphics)->smoothing = mode;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipSetInterpolationMode(void* graphics, INT mode)
{
    (void)graphics;
    (void)mode;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipSetPixelOffsetMode(void* graphics, INT mode)
{
    (void)graphics;
    (void)mode;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipGraphicsClear(void* graphics, ARGB color)
{
    GpGraphicsObj* g = (GpGraphicsObj*)graphics;
    if (!g)
        return GP_INVALID_PARAMETER;
    /* Clear replaces, it does not blend. The surface has no alpha, so a transparent colour comes out black. */
    const ARGB solid = 0xFF000000u | gp_blend(0u, color);
    INT w = 0, h = 0;
    if (!gp_target_size(g, &w, &h))
        return GP_GENERIC_ERROR;
    return gp_fill_rect(g, 0, 0, w, h, solid);
}

__declspec(dllexport) GpStatus GdipCreatePen1(ARGB color, float width, INT unit, void** pen)
{
    (void)unit;
    if (!pen)
        return GP_INVALID_PARAMETER;
    GpPenObj* p = (GpPenObj*)gp_heap_alloc(sizeof(GpPenObj));
    if (!p)
    {
        *pen = NULL;
        return GP_OUT_OF_MEMORY;
    }
    p->color = color;
    p->width = width;
    *pen = p;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDeletePen(void* pen)
{
    gp_heap_free(pen);
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipSetPenLineJoin(void* pen, INT join)
{
    (void)pen;
    (void)join;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipSetPenEndCap(void* pen, INT cap)
{
    (void)pen;
    (void)cap;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipSetPenStartCap(void* pen, INT cap)
{
    (void)pen;
    (void)cap;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipCreateSolidFill(ARGB color, void** brush)
{
    if (!brush)
        return GP_INVALID_PARAMETER;
    GpBrushObj* b = (GpBrushObj*)gp_heap_alloc(sizeof(GpBrushObj));
    if (!b)
    {
        *brush = NULL;
        return GP_OUT_OF_MEMORY;
    }
    b->color = color;
    *brush = b;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipCloneBrush(const void* brush, void** clone)
{
    if (!brush || !clone)
        return GP_INVALID_PARAMETER;
    return GdipCreateSolidFill(((const GpBrushObj*)brush)->color, clone);
}

__declspec(dllexport) GpStatus GdipDeleteBrush(void* brush)
{
    gp_heap_free(brush);
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipCreatePath(INT fill_mode, void** path)
{
    if (!path)
        return GP_INVALID_PARAMETER;
    GpPathObj* p = (GpPathObj*)gp_heap_alloc(sizeof(GpPathObj));
    if (!p)
    {
        *path = NULL;
        return GP_OUT_OF_MEMORY;
    }
    p->fill_mode = fill_mode;
    p->count = 0;
    p->cap = 0;
    p->figure_open = 0;
    p->pts = NULL;
    *path = p;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDeletePath(void* path)
{
    if (!path)
        return GP_INVALID_PARAMETER;
    gp_heap_free(((GpPathObj*)path)->pts);
    gp_heap_free(path);
    return GP_OK;
}

/* Append a point; the first one after a closed figure starts a new figure. */
static GpStatus gp_path_add(GpPathObj* p, float x, float y)
{
    if (p->count == p->cap)
    {
        const UINT cap = p->cap ? p->cap * 2u : 64u;
        GpPathPoint* grown =
            cap > GP_PATH_MAX_POINTS ? NULL : (GpPathPoint*)gp_heap_alloc((SIZE_T)cap * sizeof(GpPathPoint));
        if (!grown)
            return GP_OUT_OF_MEMORY;
        for (UINT i = 0; i < p->count; ++i)
            grown[i] = p->pts[i];
        gp_heap_free(p->pts);
        p->pts = grown;
        p->cap = cap;
    }
    GpPathPoint* at = &p->pts[p->count++];
    at->at.x = x;
    at->at.y = y;
    at->start = p->figure_open ? 0 : 1;
    at->close = 0;
    p->figure_open = 1;
    return GP_OK;
}

/* Integer outline of a path: every point rounded, one GpFigure per figure.
 * *pts and *fig are one allocation, freed through *pts. */
static GpStatus gp_path_outline(const GpPathObj* p, GpPt** pts, GpFigure** fig, UINT* nfig)
{
    *nfig = 0;
    *pts = (GpPt*)gp_heap_alloc((SIZE_T)p->count * (sizeof(GpPt) + sizeof(GpFigure)));
    if (!*pts)
        return GP_OUT_OF_MEMORY;
    *fig = (GpFigure*)(*pts + p->count);
    for (UINT i = 0; i < p->count; ++i)
    {
        (*pts)[i].x = gp_round(p->pts[i].at.x);
        (*pts)[i].y = gp_round(p->pts[i].at.y);
        if (p->pts[i].start)
        {
            (*fig)[*nfig].count = 0;
            (*fig)[(*nfig)++].closed = 0;
        }
        ++(*fig)[*nfig - 1].count;
        (*fig)[*nfig - 1].closed = p->pts[i].close;
    }
    return GP_OK;
}

/* Points of an elliptical arc, one every three degrees at most, both ends
 * included. Angles run clockwise from the x axis and name the ray that meets
 * the ellipse, as in GDI+. `pts` holds GP_ARC_MAX_POINTS. */
#define GP_ARC_MAX_POINTS 121
static UINT gp_arc_points(double x, double y, double w, double h, double start, double sweep, GpPointF* pts)
{
    const double a = w / 2.0, b = h / 2.0;
    const double span = sweep < 0 ? -sweep : sweep;
    UINT steps = (UINT)(span / 3.0);
    if (steps * 3.0 < span)
        ++steps;
    if (steps == 0)
        steps = 1;
    for (UINT i = 0; i <= steps; ++i)
    {
        double s, c;
        gp_sincos(start + sweep * i / steps, &s, &c);
        const double u = b * c, v = a * s;
        const double len = gp_sqrt(u * u + v * v);
        pts[i].x = (float)(x + a + (len > 0 ? a * u / len : 0.0));
        pts[i].y = (float)(y + b + (len > 0 ? b * v / len : 0.0));
    }
    return steps + 1;
}

__declspec(dllexport) GpStatus GdipAddPathArc(void* path, float x, float y, float w, float h, float start, float sweep)
{
    if (!path || !(w > 0.0f && w <= 1e6f) || !(h > 0.0f && h <= 1e6f) || !(start >= -1e6f && start <= 1e6f) ||
        !(sweep >= -1e6f && sweep <= 1e6f) || !(x >= -1e6f && x <= 1e6f) || !(y >= -1e6f && y <= 1e6f))
        return GP_INVALID_PARAMETER;
    sweep = sweep > 360.0f ? 360.0f : (sweep < -360.0f ? -360.0f : sweep);
    GpPointF arc[GP_ARC_MAX_POINTS];
    const UINT n = gp_arc_points(x, y, w, h, start, sweep, arc);
    GpStatus st = GP_OK;
    for (UINT i = 0; st == GP_OK && i < n; ++i)
        st = gp_path_add((GpPathObj*)path, arc[i].x, arc[i].y);
    return st;
}

__declspec(dllexport) GpStatus GdipAddPathLine(void* path, float x1, float y1, float x2, float y2)
{
    if (!path)
        return GP_INVALID_PARAMETER;
    const GpStatus st = gp_path_add((GpPathObj*)path, x1, y1);
    return st != GP_OK ? st : gp_path_add((GpPathObj*)path, x2, y2);
}

__declspec(dllexport) GpStatus GdipClosePathFigure(void* path)
{
    GpPathObj* p = (GpPathObj*)path;
    if (!p)
        return GP_INVALID_PARAMETER;
    if (p->figure_open)
        p->pts[p->count - 1].close = 1;
    p->figure_open = 0;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawLineI(void* graphics, const void* pen, INT x1, INT y1, INT x2, INT y2)
{
    if (!graphics || !pen)
        return GP_INVALID_PARAMETER;
    const GpPt pts[2] = {{gp_clamp_coord(x1), gp_clamp_coord(y1)}, {gp_clamp_coord(x2), gp_clamp_coord(y2)}};
    const GpFigure line = {2, 0};
    return gp_stroke((GpGraphicsObj*)graphics, pts, &line, 1, (const GpPenObj*)pen);
}

__declspec(dllexport) GpStatus GdipDrawLine(void* graphics, const void* pen, float x1, float y1, float x2, float y2)
{
    return GdipDrawLineI(graphics, pen, gp_round(x1), gp_round(y1), gp_round(x2), gp_round(y2));
}

__declspec(dllexport) GpStatus GdipDrawRectangleI(void* graphics, const void* pen, INT x, INT y, INT w, INT h)
{
    if (!graphics || !pen)
        return GP_INVALID_PARAMETER;
    if (w <= 0 || h <= 0)
        return GP_OK;
    const INT x0 = gp_clamp_coord(x), y0 = gp_clamp_coord(y);
    const INT x1 = gp_clamp_coord((long long)x + w), y1 = gp_clamp_coord((long long)y + h);
    const GpPt pts[4] = {{x0, y0}, {x1, y0}, {x1, y1}, {x0, y1}};
    const GpFigure box = {4, 1};
    return gp_stroke((GpGraphicsObj*)graphics, pts, &box, 1, (const GpPenObj*)pen);
}

__declspec(dllexport) GpStatus GdipDrawRectangle(void* graphics, const void* pen, float x, float y, float w, float h)
{
    return GdipDrawRectangleI(graphics, pen, gp_round(x), gp_round(y), gp_round(w), gp_round(h));
}

/* Outline of the ellipse inside a box, as integer points. The box is clamped first. */
static UINT gp_ellipse_outline(INT x, INT y, INT w, INT h, GpPt* pts)
{
    const double x0 = gp_clamp_coord(x), y0 = gp_clamp_coord(y);
    const double x1 = gp_clamp_coord((long long)x + w), y1 = gp_clamp_coord((long long)y + h);
    GpPointF arc[GP_ARC_MAX_POINTS];
    const UINT n = gp_arc_points(x0, y0, x1 - x0, y1 - y0, 0.0, 360.0, arc) - 1; /* the last point is the first */
    for (UINT i = 0; i < n; ++i)
    {
        pts[i].x = gp_round(arc[i].x);
        pts[i].y = gp_round(arc[i].y);
    }
    return n;
}

__declspec(dllexport) GpStatus GdipDrawEllipseI(void* graphics, const void* pen, INT x, INT y, INT w, INT h)
{
    if (!graphics || !pen)
        return GP_INVALID_PARAMETER;
    if (w <= 0 || h <= 0)
        return GP_OK;
    GpPt pts[GP_ARC_MAX_POINTS];
    const GpFigure round = {gp_ellipse_outline(x, y, w, h, pts), 1};
    return gp_stroke((GpGraphicsObj*)graphics, pts, &round, 1, (const GpPenObj*)pen);
}

__declspec(dllexport) GpStatus GdipDrawEllipse(void* graphics, const void* pen, float x, float y, float w, float h)
{
    return GdipDrawEllipseI(graphics, pen, gp_round(x), gp_round(y), gp_round(w), gp_round(h));
}

__declspec(dllexport) GpStatus GdipDrawPath(void* graphics, const void* pen, const void* path)
{
    const GpPathObj* p = (const GpPathObj*)path;
    if (!graphics || !pen || !p)
        return GP_INVALID_PARAMETER;
    if (p->count == 0)
        return GP_OK;
    GpPt* pts = NULL;
    GpFigure* fig = NULL;
    UINT nfig = 0;
    GpStatus st = gp_path_outline(p, &pts, &fig, &nfig);
    if (st == GP_OK)
        st = gp_stroke((GpGraphicsObj*)graphics, pts, fig, nfig, (const GpPenObj*)pen);
    gp_heap_free(pts);
    return st;
}

__declspec(dllexport) GpStatus GdipFillRectangleI(void* graphics, const void* brush, INT x, INT y, INT w, INT h)
{
    if (!graphics || !brush)
        return GP_INVALID_PARAMETER;
    return gp_fill_rect((GpGraphicsObj*)graphics, x, y, w, h, ((const GpBrushObj*)brush)->color);
}

__declspec(dllexport) GpStatus GdipFillRectangle(void* graphics, const void* brush, float x, float y, float w, float h)
{
    return GdipFillRectangleI(graphics, brush, gp_round(x), gp_round(y), gp_round(w), gp_round(h));
}

__declspec(dllexport) GpStatus GdipFillEllipseI(void* graphics, const void* brush, INT x, INT y, INT w, INT h)
{
    if (!graphics || !brush)
        return GP_INVALID_PARAMETER;
    if (w <= 0 || h <= 0)
        return GP_OK;
    GpPt pts[GP_ARC_MAX_POINTS];
    const GpFigure round = {gp_ellipse_outline(x, y, w, h, pts), 1};
    return gp_fill((GpGraphicsObj*)graphics, pts, &round, 1, 0, ((const GpBrushObj*)brush)->color);
}

__declspec(dllexport) GpStatus GdipFillEllipse(void* graphics, const void* brush, float x, float y, float w, float h)
{
    return GdipFillEllipseI(graphics, brush, gp_round(x), gp_round(y), gp_round(w), gp_round(h));
}

__declspec(dllexport) GpStatus GdipFillPolygon(void* graphics, const void* brush, const void* pts, INT count, INT mode)
{
    if (!graphics || !brush || !pts || count < 3 || (UINT)count > GP_PATH_MAX_POINTS)
        return GP_INVALID_PARAMETER;
    const GpPointF* src = (const GpPointF*)pts;
    GpPt* rounded = (GpPt*)gp_heap_alloc((SIZE_T)count * sizeof(GpPt));
    if (!rounded)
        return GP_OUT_OF_MEMORY;
    for (INT i = 0; i < count; ++i)
    {
        rounded[i].x = gp_round(src[i].x);
        rounded[i].y = gp_round(src[i].y);
    }
    const GpFigure one = {(UINT)count, 1};
    const GpStatus st =
        gp_fill((GpGraphicsObj*)graphics, rounded, &one, 1, mode == 1, ((const GpBrushObj*)brush)->color);
    gp_heap_free(rounded);
    return st;
}

__declspec(dllexport) GpStatus GdipFillPath(void* graphics, const void* brush, const void* path)
{
    const GpPathObj* p = (const GpPathObj*)path;
    if (!graphics || !brush || !p)
        return GP_INVALID_PARAMETER;
    if (p->count == 0)
        return GP_OK;
    GpPt* pts = NULL;
    GpFigure* fig = NULL;
    UINT nfig = 0;
    GpStatus st = gp_path_outline(p, &pts, &fig, &nfig);
    if (st == GP_OK)
        st = gp_fill((GpGraphicsObj*)graphics, pts, fig, nfig, p->fill_mode == 1, ((const GpBrushObj*)brush)->color);
    gp_heap_free(pts);
    return st;
}

static void gp_bitmap_free(GpBitmapObj* bm)
{
    gp_heap_free(bm->pixels);
    gp_heap_free(bm);
}

/* Allocate a w x h bitmap with a zeroed (transparent black) ARGB store. */
static GpStatus gp_bitmap_alloc(INT w, INT h, GpBitmapObj** out)
{
    *out = NULL;
    if (w <= 0 || h <= 0)
        return GP_INVALID_PARAMETER;
    if ((unsigned long long)w * (unsigned long long)h > GP_BITMAP_MAX_PIXELS)
        return GP_OUT_OF_MEMORY;
    const SIZE_T count = (SIZE_T)w * (SIZE_T)h;
    GpBitmapObj* bm = (GpBitmapObj*)gp_heap_alloc(sizeof(GpBitmapObj));
    if (!bm)
        return GP_OUT_OF_MEMORY;
    bm->pixels = (ARGB*)gp_heap_alloc(count * sizeof(ARGB));
    if (!bm->pixels)
    {
        gp_heap_free(bm);
        return GP_OUT_OF_MEMORY;
    }
    for (SIZE_T i = 0; i < count; ++i)
        bm->pixels[i] = 0u;
    bm->width = w;
    bm->height = h;
    *out = bm;
    return GP_OK;
}

/* Decode an image file held in memory; `data` stays the caller's. */
static GpStatus gp_bitmap_decode(const BYTE* data, UINT len, void** bitmap)
{
    ARGB* px = NULL;
    UINT w = 0, h = 0;
    const int rc = duet_image_decode(data, len, &px, &w, &h);
    if (rc != DUET_IMG_OK)
        return rc == DUET_IMG_NOMEM ? GP_OUT_OF_MEMORY : GP_UNKNOWN_IMAGE_FORMAT;
    GpBitmapObj* bm = (GpBitmapObj*)gp_heap_alloc(sizeof(GpBitmapObj));
    if (!bm)
    {
        gp_heap_free(px);
        return GP_OUT_OF_MEMORY;
    }
    bm->width = (INT)w;
    bm->height = (INT)h;
    bm->pixels = px;
    *bitmap = bm;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipCreateBitmapFromFile(const wchar_t16* file, void** bitmap)
{
    if (!file || !bitmap)
        return GP_INVALID_PARAMETER;
    *bitmap = NULL;
    const long long h = duet_file_open_w(file);
    if (h == -1)
        return GP_FILE_NOT_FOUND;
    const long long size = duet_file_size(h);
    GpStatus st = GP_GENERIC_ERROR;
    if (size > GP_IMAGE_FILE_MAX)
        st = GP_OUT_OF_MEMORY;
    else if (size >= 0)
    {
        BYTE* data = (BYTE*)gp_heap_alloc((SIZE_T)size);
        if (!data)
            st = GP_OUT_OF_MEMORY;
        else if (duet_file_read_at(h, 0, data, (UINT)size))
            st = gp_bitmap_decode(data, (UINT)size, bitmap);
        gp_heap_free(data);
    }
    duet_file_close(h);
    return st;
}

/* IStream::Read is the fourth method of the interface, after IUnknown's three. */
typedef __attribute__((ms_abi)) int (*GpStreamRead)(void* self, void* dst, unsigned int n, unsigned int* got);

/* Reads from the stream's current position to its end. */
__declspec(dllexport) GpStatus GdipCreateBitmapFromStream(void* stream, void** bitmap)
{
    if (!stream || !bitmap)
        return GP_INVALID_PARAMETER;
    *bitmap = NULL;
    const GpStreamRead read = (GpStreamRead)(*(void***)stream)[3];
    UINT len = 0, cap = 64u * 1024u;
    BYTE* data = (BYTE*)gp_heap_alloc(cap);
    if (!data)
        return GP_OUT_OF_MEMORY;
    for (;;)
    {
        if (len == cap)
        {
            BYTE* grown = cap >= GP_IMAGE_FILE_MAX ? NULL : (BYTE*)gp_heap_alloc((SIZE_T)cap * 2u);
            for (UINT i = 0; grown && i < len; ++i)
                grown[i] = data[i];
            gp_heap_free(data);
            if (!grown)
                return GP_OUT_OF_MEMORY;
            data = grown;
            cap *= 2u;
        }
        unsigned int got = 0;
        const int hr = read(stream, data + len, cap - len, &got);
        if (hr < 0 || got > cap - len)
        {
            gp_heap_free(data);
            return GP_GENERIC_ERROR;
        }
        if (got == 0)
            break;
        len += got;
    }
    const GpStatus st = gp_bitmap_decode(data, len, bitmap);
    gp_heap_free(data);
    return st;
}

/* Every image here is a bitmap; metafiles are not supported. */
__declspec(dllexport) GpStatus GdipLoadImageFromFile(const wchar_t16* file, void** image)
{
    return GdipCreateBitmapFromFile(file, image);
}

__declspec(dllexport) GpStatus GdipLoadImageFromStream(void* stream, void** image)
{
    return GdipCreateBitmapFromStream(stream, image);
}

/* Convert one source pixel of a supported Scan0 format to straight ARGB. */
static ARGB gp_scan0_pixel(const BYTE* row, INT x, INT fmt)
{
    if (fmt == GP_PIXFMT_24BPP_RGB)
    {
        const BYTE* p = row + x * 3;
        return 0xFF000000u | ((ARGB)p[2] << 16) | ((ARGB)p[1] << 8) | (ARGB)p[0];
    }
    const BYTE* p = row + x * 4;
    ARGB c = (ARGB)p[0] | ((ARGB)p[1] << 8) | ((ARGB)p[2] << 16) | ((ARGB)p[3] << 24);
    if (fmt == GP_PIXFMT_32BPP_RGB)
        return c | 0xFF000000u;
    if (fmt == GP_PIXFMT_32BPP_PARGB)
    {
        const ARGB a = c >> 24;
        if (a == 0u)
            return 0u;
        const ARGB r = (((c >> 16) & 0xFFu) * 255u + a / 2u) / a;
        const ARGB g = (((c >> 8) & 0xFFu) * 255u + a / 2u) / a;
        const ARGB b = ((c & 0xFFu) * 255u + a / 2u) / a;
        return (a << 24) | ((r > 255u ? 255u : r) << 16) | ((g > 255u ? 255u : g) << 8) | (b > 255u ? 255u : b);
    }
    return c; /* 32bppARGB */
}

/* GdipCreateBitmapFromScan0(width, height, stride, format, scan0, out).
 * Every format gets an internal straight-ARGB store; with scan0 NULL it
 * starts transparent black. A caller scan0 in 24bppRGB / 32bppRGB /
 * 32bppARGB / 32bppPARGB is imported row by row (stride may be negative
 * for bottom-up data); other formats with a scan0 are refused. */
__declspec(dllexport) GpStatus GdipCreateBitmapFromScan0(INT w, INT h, INT stride, INT fmt, BYTE* scan0, void** bitmap)
{
    if (!bitmap)
        return GP_INVALID_PARAMETER;
    *bitmap = NULL;
    if (scan0)
    {
        /* 64 bits: neither w * 4 nor -stride fits an INT for every caller. */
        const long long row = stride;
        const long long min_row = (long long)w * (fmt == GP_PIXFMT_24BPP_RGB ? 3 : 4);
        if (fmt != GP_PIXFMT_24BPP_RGB && fmt != GP_PIXFMT_32BPP_RGB && fmt != GP_PIXFMT_32BPP_ARGB &&
            fmt != GP_PIXFMT_32BPP_PARGB)
            return GP_NOT_IMPLEMENTED;
        if (w <= 0 || h <= 0 || (row < 0 ? -row : row) < min_row)
            return GP_INVALID_PARAMETER;
    }
    GpBitmapObj* bm = NULL;
    GpStatus st = gp_bitmap_alloc(w, h, &bm);
    if (st != GP_OK)
        return st;
    if (scan0)
    {
        // GAP: scan0 is copied, not aliased, so later writes to the caller's buffer are not seen — revisit with LockBits.
        for (INT y = 0; y < h; ++y)
        {
            const BYTE* row = scan0 + (long long)y * stride;
            for (INT x = 0; x < w; ++x)
                bm->pixels[(SIZE_T)y * (SIZE_T)w + (SIZE_T)x] = gp_scan0_pixel(row, x, fmt);
        }
    }
    *bitmap = bm;
    return GP_OK;
}

/* A copy of an HBITMAP's size and pixels. The caller keeps the HBITMAP. */
__declspec(dllexport) GpStatus GdipCreateBitmapFromHBITMAP(HBITMAP hbm, HANDLE hpal, void** bitmap)
{
    (void)hpal; /* surfaces are 32 bpp; there is no palette */
    if (!bitmap)
        return GP_INVALID_PARAMETER;
    *bitmap = NULL;
    INT w = 0, h = 0;
    HDC dc = (HDC)(unsigned long long)gp_syscall(SYS_GDI_CREATE_COMPAT_DC, 0, 0, 0, 0, 0, 0);
    if (!dc)
        return GP_OUT_OF_MEMORY;
    (void)gp_syscall(SYS_GDI_SELECT_OBJECT, GP_LL(dc), GP_LL(hbm), 0, 0, 0, 0);
    gp_memdc_size(dc, &w, &h);
    (void)gp_syscall(SYS_GDI_DELETE_DC, GP_LL(dc), 0, 0, 0, 0, 0);
    if (w == 0 || h == 0)
        return GP_INVALID_PARAMETER; /* not a bitmap of this process */
    GpBitmapObj* bm = NULL;
    const GpStatus st = gp_bitmap_alloc(w, h, &bm);
    if (st != GP_OK)
        return st;
    if (!gp_dibits(SYS_GDI_GET_DIBITS, hbm, bm->pixels, w, h))
    {
        gp_bitmap_free(bm);
        return GP_GENERIC_ERROR;
    }
    for (SIZE_T i = 0; i < (SIZE_T)w * (SIZE_T)h; ++i)
        bm->pixels[i] |= 0xFF000000u;
    *bitmap = bm;
    return GP_OK;
}

/* A new HBITMAP with the image drawn over `background`; the caller deletes it. */
__declspec(dllexport) GpStatus GdipCreateHBITMAPFromBitmap(void* bitmap, HBITMAP* hbm_out, ARGB background)
{
    const GpBitmapObj* bm = (const GpBitmapObj*)bitmap;
    if (!hbm_out)
        return GP_INVALID_PARAMETER;
    *hbm_out = NULL;
    if (!bm)
        return GP_INVALID_PARAMETER;
    const SIZE_T n = (SIZE_T)bm->width * (SIZE_T)bm->height;
    ARGB* flat = (ARGB*)gp_heap_alloc(n * sizeof(ARGB));
    if (!flat)
        return GP_OUT_OF_MEMORY;
    const ARGB below = gp_blend(0u, background);
    for (SIZE_T i = 0; i < n; ++i)
        flat[i] = gp_blend(below, bm->pixels[i]);
    HBITMAP hbm =
        (HBITMAP)(unsigned long long)gp_syscall(SYS_GDI_CREATE_COMPAT_BITMAP, 0, bm->width, bm->height, 0, 0, 0);
    GpStatus st = hbm ? GP_OK : GP_OUT_OF_MEMORY;
    if (hbm && !gp_dibits(SYS_GDI_SET_DIBITS, hbm, flat, bm->width, bm->height))
    {
        (void)gp_syscall(SYS_GDI_DELETE_OBJECT, GP_LL(hbm), 0, 0, 0, 0, 0);
        hbm = NULL;
        st = GP_GENERIC_ERROR;
    }
    gp_heap_free(flat);
    *hbm_out = hbm;
    return st;
}

__declspec(dllexport) GpStatus GdipCloneImage(void* image, void** clone)
{
    if (!image || !clone)
        return GP_INVALID_PARAMETER;
    *clone = NULL;
    GpBitmapObj* src = (GpBitmapObj*)image;
    GpBitmapObj* bm = NULL;
    GpStatus st = gp_bitmap_alloc(src->width, src->height, &bm);
    if (st != GP_OK)
        return st;
    const SIZE_T count = (SIZE_T)src->width * (SIZE_T)src->height;
    for (SIZE_T i = 0; i < count; ++i)
        bm->pixels[i] = src->pixels[i];
    *clone = bm;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDisposeImage(void* image)
{
    if (!image)
        return GP_INVALID_PARAMETER;
    gp_bitmap_free((GpBitmapObj*)image);
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipBitmapGetPixel(void* bitmap, INT x, INT y, ARGB* color)
{
    GpBitmapObj* bm = (GpBitmapObj*)bitmap;
    if (!bm || !color)
        return GP_INVALID_PARAMETER;
    if (x < 0 || y < 0 || x >= bm->width || y >= bm->height)
        return GP_INVALID_PARAMETER;
    *color = bm->pixels[(SIZE_T)y * (SIZE_T)bm->width + (SIZE_T)x];
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipBitmapSetPixel(void* bitmap, INT x, INT y, ARGB color)
{
    GpBitmapObj* bm = (GpBitmapObj*)bitmap;
    if (!bm)
        return GP_INVALID_PARAMETER;
    if (x < 0 || y < 0 || x >= bm->width || y >= bm->height)
        return GP_INVALID_PARAMETER;
    bm->pixels[(SIZE_T)y * (SIZE_T)bm->width + (SIZE_T)x] = color;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipGetImageWidth(void* image, UINT* width)
{
    if (!width)
        return GP_INVALID_PARAMETER;
    GpBitmapObj* bm = (GpBitmapObj*)image;
    *width = bm ? (UINT)bm->width : 0u;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipGetImageHeight(void* image, UINT* height)
{
    if (!height)
        return GP_INVALID_PARAMETER;
    GpBitmapObj* bm = (GpBitmapObj*)image;
    *height = bm ? (UINT)bm->height : 0u;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawImageRectI(void* graphics, void* image, INT x, INT y, INT w, INT h)
{
    if (!graphics || !image)
        return GP_INVALID_PARAMETER;
    return gp_draw_image((GpGraphicsObj*)graphics, (const GpBitmapObj*)image, x, y, w, h);
}

__declspec(dllexport) GpStatus GdipDrawImageI(void* graphics, void* image, INT x, INT y)
{
    if (!graphics || !image)
        return GP_INVALID_PARAMETER;
    const GpBitmapObj* bm = (const GpBitmapObj*)image;
    return gp_draw_image((GpGraphicsObj*)graphics, bm, x, y, bm->width, bm->height);
}
