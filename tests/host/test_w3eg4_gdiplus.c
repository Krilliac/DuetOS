/* w3e-g4 E-B65: GDI+ bitmaps kept only their dimensions. CreateBitmapFrom
 * Scan0 dropped the caller's pixels, SetPixel discarded the colour,
 * GetPixel always answered 0 with Ok, and CloneImage produced a blank
 * bitmap. Bitmaps now own an ARGB store that every accessor uses, with
 * bounds checks, and a Scan0 import for the 24/32-bpp formats.
 * Includes the shipping gdiplus.c with its heap syscalls replaced by malloc
 * (DUETOS_GDIPLUS_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

static void* gp_heap_alloc(unsigned long long n)
{
    return malloc(n ? n : 1);
}
static void gp_heap_free(void* p)
{
    free(p);
}
/* No kernel here: every call that needs one fails. */
static long long gp_syscall(long long nr, long long a1, long long a2, long long a3, long long a4, long long a5,
                            long long a6)
{
    (void)nr, (void)a1, (void)a2, (void)a3, (void)a4, (void)a5, (void)a6;
    return 0;
}

#define DUETOS_GDIPLUS_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/gdiplus/gdiplus.c"
#undef __declspec

#ifndef GP_NOT_IMPLEMENTED /* lets the RED build compile against the pre-fix DLL */
#define GP_NOT_IMPLEMENTED 6
#endif

int main(void)
{
    void* bmp = NULL;
    W2A_EXPECT(GdipCreateBitmapFromScan0(4, 3, 0, 0x0026200A, NULL, &bmp) == GP_OK);
    ARGB c = 0x12345678u;
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 1, 1, &c) == GP_OK);
    W2A_EXPECT(c == 0u); /* starts transparent black */
    W2A_EXPECT(GdipBitmapSetPixel(bmp, 2, 1, 0xFF00FF00u) == GP_OK);
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 2, 1, &c) == GP_OK);
    W2A_EXPECT(c == 0xFF00FF00u);
    /* Out of range is refused, not silently "Ok". */
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 4, 0, &c) == GP_INVALID_PARAMETER);
    W2A_EXPECT(GdipBitmapSetPixel(bmp, 0, -1, 0u) == GP_INVALID_PARAMETER);

    /* Clone keeps the pixels. */
    void* clone = NULL;
    W2A_EXPECT(GdipCloneImage(bmp, &clone) == GP_OK);
    c = 0;
    W2A_EXPECT(GdipBitmapGetPixel(clone, 2, 1, &c) == GP_OK);
    W2A_EXPECT(c == 0xFF00FF00u);
    UINT w = 0, h = 0;
    W2A_EXPECT(GdipGetImageWidth(clone, &w) == GP_OK && w == 4);
    W2A_EXPECT(GdipGetImageHeight(clone, &h) == GP_OK && h == 3);
    W2A_EXPECT(GdipDisposeImage(clone) == GP_OK);
    W2A_EXPECT(GdipDisposeImage(bmp) == GP_OK);

    /* Scan0 import: 32bppARGB and 24bppRGB (BGR byte order, padded stride). */
    unsigned int argb[2 * 2] = {0x80112233u, 0xFF445566u, 0x00000000u, 0x7F010203u};
    W2A_EXPECT(GdipCreateBitmapFromScan0(2, 2, 8, 0x0026200A, (BYTE*)argb, &bmp) == GP_OK);
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 1, 0, &c) == GP_OK && c == 0xFF445566u);
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 1, 1, &c) == GP_OK && c == 0x7F010203u);
    W2A_EXPECT(GdipDisposeImage(bmp) == GP_OK);
    BYTE rgb24[2 * 8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0, 0, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0, 0};
    W2A_EXPECT(GdipCreateBitmapFromScan0(2, 2, 8, 0x00021808, rgb24, &bmp) == GP_OK);
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 0, 0, &c) == GP_OK && c == 0xFF302010u);
    W2A_EXPECT(GdipBitmapGetPixel(bmp, 1, 1, &c) == GP_OK && c == 0xFFF0E0D0u);
    W2A_EXPECT(GdipDisposeImage(bmp) == GP_OK);

    /* Invalid geometry and unsupported Scan0 formats are refused. */
    bmp = (void*)(size_t)0x1;
    W2A_EXPECT(GdipCreateBitmapFromScan0(0, 2, 0, 0x0026200A, NULL, &bmp) == GP_INVALID_PARAMETER);
    W2A_EXPECT(bmp == NULL);
    W2A_EXPECT(GdipCreateBitmapFromScan0(2, 2, 4, 0x00030402 /* 4bppIndexed */, rgb24, &bmp) == GP_NOT_IMPLEMENTED);
    return w2a_finish("w3eg4_gdiplus");
}
