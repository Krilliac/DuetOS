/*
 * userland/libs/gdiplus/gdiplus.c — DuetOS GDI+ flat API DLL (gdiplus.dll).
 *
 * Provides the GdiplusStartup/Shutdown lifecycle, real heap-backed GdipAlloc /
 * GdipFree, lightweight graphics/pen/brush/path/bitmap handles, and basic
 * window-DC fill/line/rect/ellipse drawing for WinRAR.exe and Win32 apps.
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

/* PixelFormat values (gdipluspixelformats.h) that Scan0 import accepts. */
#define GP_PIXFMT_24BPP_RGB 0x00021808
#define GP_PIXFMT_32BPP_RGB 0x00022009
#define GP_PIXFMT_32BPP_ARGB 0x0026200A
#define GP_PIXFMT_32BPP_PARGB 0x000E200B
#define GP_BITMAP_MAX_PIXELS (16u * 1024u * 1024u)

#define SYS_HEAP_ALLOC 11
#define SYS_HEAP_FREE 12
#define SYS_GDI_FILL_RECT 65
#define SYS_GDI_RECTANGLE 67
#define SYS_GDI_LINE 74
#define SYS_GDI_ELLIPSE 75
#define GP_GDI_TAG 0xDC00000000ULL

/* Host tests (tests/host/test_w3eg4_gdiplus.c) supply the allocator. */
#ifndef DUETOS_GDIPLUS_HOST_TEST
static void* gp_heap_alloc(SIZE_T n)
{
    if (n == 0)
        n = 1;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_HEAP_ALLOC), "D"((long long)n) : "memory");
    return (void*)(unsigned long long)rv;
}

static void gp_heap_free(void* p)
{
    if (!p)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)SYS_HEAP_FREE), "D"((long long)(unsigned long long)p)
                     : "memory");
    (void)discard;
}
#endif

static void gp_draw_rect(unsigned sys, HANDLE hwnd, INT x, INT y, INT w, INT h, DWORD col)
{
    register long long r10_w __asm__("r10") = (long long)w;
    register long long r8_h __asm__("r8") = (long long)h;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)col;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)sys), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_w), "r"(r8_h), "r"(r9_c)
                     : "memory");
    (void)discard;
}

static void gp_draw_line(HANDLE hwnd, INT x0, INT y0, INT x1, INT y1, DWORD col)
{
    register long long r10_x1 __asm__("r10") = (long long)x1;
    register long long r8_y1 __asm__("r8") = (long long)y1;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)col;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)SYS_GDI_LINE), "D"((long long)(unsigned long long)hwnd), "S"((long long)x0),
                       "d"((long long)y0), "r"(r10_x1), "r"(r8_y1), "r"(r9_c)
                     : "memory");
    (void)discard;
}

static HANDLE gp_hwnd_from_hdc(HDC dc)
{
    unsigned long long v = (unsigned long long)dc;
    if ((v & GP_GDI_TAG) != GP_GDI_TAG)
        return NULL;
    return (HANDLE)(v & ~GP_GDI_TAG);
}

static DWORD gp_argb_to_colorref(ARGB argb)
{
    DWORD r = (argb >> 16) & 0xFFu;
    DWORD g = (argb >> 8) & 0xFFu;
    DWORD b = argb & 0xFFu;
    return r | (g << 8) | (b << 16);
}

typedef struct
{
    HDC hdc;
    HANDLE hwnd;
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
    INT fill_mode;
} GpPathObj;

/* A GDI+ bitmap. `pixels` is the owned width*height ARGB backing store
 * (row-major, non-premultiplied) every pixel accessor reads and writes;
 * NULL only for a bitmap wrapping an HBITMAP (`hbm`), whose pixels this
 * DLL cannot read. Single-threaded like GDI+'s own image objects. */
typedef struct
{
    INT width;
    INT height;
    HBITMAP hbm;
    ARGB* pixels;
} GpBitmapObj;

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
    GpGraphicsObj* g = (GpGraphicsObj*)gp_heap_alloc(sizeof(GpGraphicsObj));
    if (!g)
    {
        *graphics = NULL;
        return GP_OUT_OF_MEMORY;
    }
    g->hdc = hdc;
    g->hwnd = gp_hwnd_from_hdc(hdc);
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
    (void)graphics;
    (void)color;
    return GP_OK;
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
    *path = p;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDeletePath(void* path)
{
    gp_heap_free(path);
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipAddPathArc(void* path, float x, float y, float w, float h, float start, float sweep)
{
    (void)path;
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    (void)start;
    (void)sweep;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipAddPathLine(void* path, float x1, float y1, float x2, float y2)
{
    (void)path;
    (void)x1;
    (void)y1;
    (void)x2;
    (void)y2;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipClosePathFigure(void* path)
{
    (void)path;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawLineI(void* graphics, const void* pen, INT x1, INT y1, INT x2, INT y2)
{
    GpGraphicsObj* g = (GpGraphicsObj*)graphics;
    const GpPenObj* p = (const GpPenObj*)pen;
    if (g && g->hwnd && p)
        gp_draw_line(g->hwnd, x1, y1, x2, y2, gp_argb_to_colorref(p->color));
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawLine(void* graphics, const void* pen, float x1, float y1, float x2, float y2)
{
    return GdipDrawLineI(graphics, pen, (INT)x1, (INT)y1, (INT)x2, (INT)y2);
}

__declspec(dllexport) GpStatus GdipDrawRectangleI(void* graphics, const void* pen, INT x, INT y, INT w, INT h)
{
    GpGraphicsObj* g = (GpGraphicsObj*)graphics;
    const GpPenObj* p = (const GpPenObj*)pen;
    if (g && g->hwnd && p && w > 0 && h > 0)
        gp_draw_rect(SYS_GDI_RECTANGLE, g->hwnd, x, y, w, h, gp_argb_to_colorref(p->color));
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawRectangle(void* graphics, const void* pen, float x, float y, float w, float h)
{
    return GdipDrawRectangleI(graphics, pen, (INT)x, (INT)y, (INT)w, (INT)h);
}

__declspec(dllexport) GpStatus GdipDrawEllipseI(void* graphics, const void* pen, INT x, INT y, INT w, INT h)
{
    GpGraphicsObj* g = (GpGraphicsObj*)graphics;
    const GpPenObj* p = (const GpPenObj*)pen;
    if (g && g->hwnd && p && w > 0 && h > 0)
        gp_draw_rect(SYS_GDI_ELLIPSE, g->hwnd, x, y, w, h, gp_argb_to_colorref(p->color));
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawEllipse(void* graphics, const void* pen, float x, float y, float w, float h)
{
    return GdipDrawEllipseI(graphics, pen, (INT)x, (INT)y, (INT)w, (INT)h);
}

__declspec(dllexport) GpStatus GdipDrawPath(void* graphics, const void* pen, const void* path)
{
    (void)graphics;
    (void)pen;
    (void)path;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipFillRectangleI(void* graphics, const void* brush, INT x, INT y, INT w, INT h)
{
    GpGraphicsObj* g = (GpGraphicsObj*)graphics;
    const GpBrushObj* b = (const GpBrushObj*)brush;
    if (g && g->hwnd && b && w > 0 && h > 0)
        gp_draw_rect(SYS_GDI_FILL_RECT, g->hwnd, x, y, w, h, gp_argb_to_colorref(b->color));
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipFillRectangle(void* graphics, const void* brush, float x, float y, float w, float h)
{
    return GdipFillRectangleI(graphics, brush, (INT)x, (INT)y, (INT)w, (INT)h);
}

__declspec(dllexport) GpStatus GdipFillEllipseI(void* graphics, const void* brush, INT x, INT y, INT w, INT h)
{
    GpGraphicsObj* g = (GpGraphicsObj*)graphics;
    const GpBrushObj* b = (const GpBrushObj*)brush;
    if (g && g->hwnd && b && w > 0 && h > 0)
        gp_draw_rect(SYS_GDI_ELLIPSE, g->hwnd, x, y, w, h, gp_argb_to_colorref(b->color));
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipFillEllipse(void* graphics, const void* brush, float x, float y, float w, float h)
{
    return GdipFillEllipseI(graphics, brush, (INT)x, (INT)y, (INT)w, (INT)h);
}

__declspec(dllexport) GpStatus GdipFillPolygon(void* graphics, const void* brush, const void* pts, INT count, INT mode)
{
    (void)graphics;
    (void)brush;
    (void)pts;
    (void)count;
    (void)mode;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipFillPath(void* graphics, const void* brush, const void* path)
{
    (void)graphics;
    (void)brush;
    (void)path;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipCreateBitmapFromFile(const wchar_t16* file, void** bitmap)
{
    (void)file;
    if (bitmap)
        *bitmap = NULL;
    return GP_FILE_NOT_FOUND;
}

__declspec(dllexport) GpStatus GdipCreateBitmapFromStream(void* stream, void** bitmap)
{
    (void)stream;
    if (bitmap)
        *bitmap = NULL;
    return GP_GENERIC_ERROR;
}

__declspec(dllexport) GpStatus GdipLoadImageFromFile(const wchar_t16* file, void** image)
{
    (void)file;
    if (image)
        *image = NULL;
    return GP_FILE_NOT_FOUND;
}

__declspec(dllexport) GpStatus GdipLoadImageFromStream(void* stream, void** image)
{
    (void)stream;
    if (image)
        *image = NULL;
    return GP_GENERIC_ERROR;
}

__declspec(dllexport) GpStatus GdipCreateBitmapFromHBITMAP(HBITMAP hbm, HANDLE hpal, void** bitmap)
{
    (void)hpal;
    if (!bitmap)
        return GP_INVALID_PARAMETER;
    GpBitmapObj* bm = (GpBitmapObj*)gp_heap_alloc(sizeof(GpBitmapObj));
    if (!bm)
    {
        *bitmap = NULL;
        return GP_OUT_OF_MEMORY;
    }
    // STUB: dimensions are a fixed 16x16 and the HBITMAP's pixels are not read (no gdi32 import here).
    bm->width = 16;
    bm->height = 16;
    bm->hbm = hbm;
    bm->pixels = NULL;
    *bitmap = bm;
    return GP_OK;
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
    bm->hbm = NULL;
    *out = bm;
    return GP_OK;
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
        const INT min_stride = (fmt == GP_PIXFMT_24BPP_RGB) ? w * 3 : w * 4;
        if (fmt != GP_PIXFMT_24BPP_RGB && fmt != GP_PIXFMT_32BPP_RGB && fmt != GP_PIXFMT_32BPP_ARGB &&
            fmt != GP_PIXFMT_32BPP_PARGB)
            return GP_NOT_IMPLEMENTED;
        if (w <= 0 || h <= 0 || stride == 0 || (stride > 0 ? stride : -stride) < min_stride)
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

__declspec(dllexport) GpStatus GdipCreateHBITMAPFromBitmap(void* bitmap, HBITMAP* hbm_out, ARGB background)
{
    (void)background;
    if (!hbm_out)
        return GP_INVALID_PARAMETER;
    GpBitmapObj* bm = (GpBitmapObj*)bitmap;
    *hbm_out = bm ? bm->hbm : NULL;
    return *hbm_out ? GP_OK : GP_GENERIC_ERROR;
}

__declspec(dllexport) GpStatus GdipCloneImage(void* image, void** clone)
{
    if (!image || !clone)
        return GP_INVALID_PARAMETER;
    *clone = NULL;
    GpBitmapObj* src = (GpBitmapObj*)image;
    if (!src->pixels)
    {
        /* HBITMAP wrapper: the clone wraps the same handle. */
        GpBitmapObj* bm = (GpBitmapObj*)gp_heap_alloc(sizeof(GpBitmapObj));
        if (!bm)
            return GP_OUT_OF_MEMORY;
        *bm = *src;
        *clone = bm;
        return GP_OK;
    }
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
    GpBitmapObj* bm = (GpBitmapObj*)image;
    gp_heap_free(bm->pixels);
    gp_heap_free(bm);
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipBitmapGetPixel(void* bitmap, INT x, INT y, ARGB* color)
{
    GpBitmapObj* bm = (GpBitmapObj*)bitmap;
    if (!bm || !color)
        return GP_INVALID_PARAMETER;
    if (!bm->pixels)
        return GP_NOT_IMPLEMENTED; /* HBITMAP wrapper: see GdipCreateBitmapFromHBITMAP */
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
    if (!bm->pixels)
        return GP_NOT_IMPLEMENTED;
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
    (void)graphics;
    (void)image;
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    return GP_OK;
}

__declspec(dllexport) GpStatus GdipDrawImageI(void* graphics, void* image, INT x, INT y)
{
    (void)graphics;
    (void)image;
    (void)x;
    (void)y;
    return GP_OK;
}
