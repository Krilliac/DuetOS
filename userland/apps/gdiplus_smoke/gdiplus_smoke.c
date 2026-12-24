/*
 * gdiplus_smoke - GDI+ draws, and the pixels prove it.
 *
 * Every drawing check reads back what the target holds: a memory DC and a
 * window, both copied out with BitBlt and GetDIBits (gdi32's GetPixel has no
 * read-back and always answers CLR_INVALID). The window half is what the host tests
 * cannot show: opaque shapes go to the kernel's display list, translucent
 * ones are blended with pixels read back from the window.
 */
#include "smoke_common.h"
#include "smoke_pixels.h"

/* The flat API, declared by hand: GdiPlus.h is C++. */
typedef int GpStatus;
typedef DWORD ARGB;
typedef struct
{
    UINT32 GdiplusVersion;
    void* DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput;
#define PixelFormat32bppARGB 0x26200A

extern GpStatus __stdcall GdiplusStartup(ULONG_PTR* token, const GdiplusStartupInput* in, void* out);
extern void __stdcall GdiplusShutdown(ULONG_PTR token);
extern GpStatus __stdcall GdipCreateFromHDC(HDC hdc, void** graphics);
extern GpStatus __stdcall GdipDeleteGraphics(void* graphics);
extern GpStatus __stdcall GdipGraphicsClear(void* graphics, ARGB color);
extern GpStatus __stdcall GdipCreateSolidFill(ARGB color, void** brush);
extern GpStatus __stdcall GdipDeleteBrush(void* brush);
extern GpStatus __stdcall GdipFillEllipseI(void* graphics, void* brush, INT x, INT y, INT w, INT h);
extern GpStatus __stdcall GdipFillRectangleI(void* graphics, void* brush, INT x, INT y, INT w, INT h);
extern GpStatus __stdcall GdipCreateBitmapFromScan0(INT w, INT h, INT stride, INT format, BYTE* scan0, void** bitmap);
extern GpStatus __stdcall GdipDrawImageRectI(void* graphics, void* image, INT x, INT y, INT w, INT h);
extern GpStatus __stdcall GdipDisposeImage(void* image);
extern GpStatus __stdcall GdipLoadImageFromFile(const WCHAR* file, void** image);

static void Check(const char* what, int ok)
{
    SmokeOut("[gdiplus_smoke] ");
    SmokeOut(what);
    SmokeExpect(ok, " = PASS\r\n", " = FAIL\r\n");
}

/* The same picture on any DC, at least 120 x 60. `pixels_of` is what BitBlt
 * reads it back from. */
static void DrawAndCheck(HDC dc, HDC pixels_of, const char* where)
{
    static DWORD pixels[4] = {0xFF0000FFu, 0xFF00FF00u, 0x00FFFFFFu, 0xFFFF0000u};
    void* graphics = NULL;
    void* red = NULL;
    void* glass = NULL;
    void* image = NULL;
    SmokeOut("[gdiplus_smoke] target: ");
    SmokeOut(where);
    SmokeOut("\r\n");
    Check("GdipCreateFromHDC", GdipCreateFromHDC(dc, &graphics) == 0 && graphics != NULL);
    if (graphics == NULL)
        return;
    GdipCreateSolidFill(0xFFFF0000u, &red);
    GdipCreateSolidFill(0x80000000u, &glass);

    Check("GraphicsClear status", GdipGraphicsClear(graphics, 0xFFFFFFFFu) == 0);
    Check("GraphicsClear pixel", SmokeNear(SmokePixelOf(pixels_of, 1, 1), 255, 255, 255));

    Check("FillEllipse status", GdipFillEllipseI(graphics, red, 4, 4, 40, 40) == 0);
    Check("FillEllipse centre", SmokeNear(SmokePixelOf(pixels_of, 24, 24), 255, 0, 0));
    Check("FillEllipse corner stays", SmokeNear(SmokePixelOf(pixels_of, 5, 5), 255, 255, 255));

    Check("translucent rectangle status", GdipFillRectangleI(graphics, glass, 14, 14, 20, 20) == 0);
    Check("translucent over red", SmokeNear(SmokePixelOf(pixels_of, 24, 24), 127, 0, 0));

    /* 2 x 2 picture at 16 times its size: blue, green / transparent, red. */
    Check("CreateBitmapFromScan0",
          GdipCreateBitmapFromScan0(2, 2, 8, PixelFormat32bppARGB, (BYTE*)pixels, &image) == 0);
    Check("DrawImage status", GdipDrawImageRectI(graphics, image, 60, 10, 32, 32) == 0);
    Check("DrawImage opaque", SmokeNear(SmokePixelOf(pixels_of, 62, 12), 0, 0, 255) &&
                                  SmokeNear(SmokePixelOf(pixels_of, 90, 40), 255, 0, 0));
    Check("DrawImage transparent", SmokeNear(SmokePixelOf(pixels_of, 62, 40), 255, 255, 255));

    GdipDisposeImage(image);
    GdipDeleteBrush(glass);
    GdipDeleteBrush(red);
    GdipDeleteGraphics(graphics);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[gdiplus_smoke] starting\r\n");

    GdiplusStartupInput input = {1, NULL, FALSE, FALSE};
    ULONG_PTR token = 0;
    Check("GdiplusStartup", GdiplusStartup(&token, &input, NULL) == 0 && token != 0);

    HDC mem_dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(NULL, 120, 60);
    Check("memory DC", mem_dc != NULL && bmp != NULL);
    SelectObject(mem_dc, bmp);
    DrawAndCheck(mem_dc, mem_dc, "memory DC");
    DeleteDC(mem_dc);
    DeleteObject(bmp);

    HWND hwnd = CreateWindowExA(0, "STATIC", "GDI+", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 260, 160, NULL, NULL,
                                GetModuleHandleA(NULL), NULL);
    Check("CreateWindowEx", hwnd != NULL);
    if (hwnd != NULL)
    {
        HDC dc = GetDC(hwnd);
        /* The bare window handle: gdi32's BitBlt hands its source to the kernel as it is. */
        DrawAndCheck(dc, (HDC)hwnd, "window");
        ReleaseDC(hwnd, dc);
        DestroyWindow(hwnd);
    }

    void* missing = NULL;
    Check("a missing picture is FileNotFound",
          GdipLoadImageFromFile(L"C:\\no-such-picture.png", &missing) == 10 && missing == NULL);

    GdiplusShutdown(token);
    SmokeOut("[gdiplus_smoke] GdiplusShutdown      = returned\r\n");
    SmokeOut("[gdiplus_smoke] done\r\n");
    SmokeFinish("ring3-gdiplus-smoke");
}
