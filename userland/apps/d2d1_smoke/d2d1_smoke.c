/*
 * d2d1_smoke — exercise d2d1.dll D2D1Factory + HwndRenderTarget.
 *   D2D1CreateFactory
 *   ID2D1Factory::CreateHwndRenderTarget
 *   ID2D1HwndRenderTarget::CreateSolidColorBrush
 *   ID2D1HwndRenderTarget::BeginDraw / Clear / FillRectangle / EndDraw
 */
#include "smoke_common.h"
#include "smoke_pixels.h"

extern long D2D1CreateFactory(UINT type, const GUID* riid, const void* options, void** out);

static const GUID kIidFactory = {0x06152247, 0x6f50, 0x465a, {0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07}};

/* A window larger than 256 x 256 is drawn by the kernel, from memory charged to
 * this process: the corner of a rounded rectangle stays clear, while the DLL's
 * own painter, its fallback, makes it square. */
static void DrawOnLargeWindow(void* factory)
{
    typedef long (*PFN_Create)(void*, const void*, const void*, void**);
    typedef void (*PFN_One)(void*);
    typedef void (*PFN_Two)(void*, const void*);
    typedef void (*PFN_Fill)(void*, const void*, void*);
    typedef void (*PFN_Draw)(void*, const void*, void*, float, void*);
    typedef long (*PFN_End)(void*, void*, void*);
    typedef unsigned long (*PFN_Release)(void*);

    HWND hwnd = CreateWindowExA(0, "STATIC", "Direct2D", WS_POPUP | WS_VISIBLE, 40, 40, 640, 480, NULL, NULL,
                                GetModuleHandleA(NULL), NULL);
    BYTE rt_props[28] = {0};
    BYTE hwnd_props[24] = {0};
    void* rt = NULL;
    void* brush = NULL;
    void* white_brush = NULL;
    *(HWND*)(hwnd_props + 0) = hwnd;
    *(UINT*)(hwnd_props + 8) = 640;
    *(UINT*)(hwnd_props + 12) = 480;
    long hr = hwnd ? ((PFN_Create)(*(void***)factory)[14])(factory, rt_props, hwnd_props, &rt) : -1;
    SmokeOut("[d2d1_smoke] 640x480 render target  = ");
    SmokeExpect((hr == 0 && rt), "PASS\r\n", "FAIL\r\n");
    if (rt)
    {
        void** vt = *(void***)rt;
        const float red[4] = {1.0f, 0.0f, 0.0f, 1.0f};
        const float white[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        const float rounded[6] = {100.0f, 100.0f, 500.0f, 400.0f, 40.0f, 40.0f};
        const float circle[4] = {300.0f, 250.0f, 80.0f, 80.0f};
        (void)((PFN_Create)vt[8])(rt, red, NULL, &brush);
        (void)((PFN_Create)vt[8])(rt, white, NULL, &white_brush);
        ((PFN_One)vt[48])(rt);                                   /* BeginDraw */
        ((PFN_Two)vt[47])(rt, white);                            /* Clear */
        ((PFN_Fill)vt[19])(rt, rounded, brush);                  /* FillRoundedRectangle */
        ((PFN_Draw)vt[20])(rt, circle, white_brush, 6.0f, NULL); /* DrawEllipse */
        hr = ((PFN_End)vt[49])(rt, NULL, NULL);
        SmokeOut("[d2d1_smoke] 640x480 EndDraw        = ");
        SmokeExpect(hr == 0, "PASS\r\n", "FAIL\r\n");
        SmokeOut("[d2d1_smoke] rounded rect centre    = ");
        SmokeExpect(SmokeNear(SmokePixelOf((HDC)hwnd, 300, 250), 255, 0, 0), "PASS\r\n", "FAIL\r\n");
        SmokeOut("[d2d1_smoke] rounded rect corner    = ");
        SmokeExpect(SmokeNear(SmokePixelOf((HDC)hwnd, 104, 104), 255, 255, 255), "PASS\r\n", "FAIL\r\n");
        /* Down right at 45 degrees, where an outline of a few straight lines stays inside. */
        SmokeOut("[d2d1_smoke] circle outline is round = ");
        SmokeExpect(SmokeNear(SmokePixelOf((HDC)hwnd, 357, 307), 255, 255, 255) &&
                        SmokeNear(SmokePixelOf((HDC)hwnd, 345, 295), 255, 0, 0),
                    "PASS\r\n", "FAIL\r\n");
        if (white_brush)
            ((PFN_Release)(*(void***)white_brush)[2])(white_brush);
        if (brush)
            ((PFN_Release)(*(void***)brush)[2])(brush);
        ((PFN_Release)vt[2])(rt);
    }
    if (hwnd)
        DestroyWindow(hwnd);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[d2d1_smoke] starting\r\n");

    void* factory = NULL;
    long hr = D2D1CreateFactory(0 /*SINGLE_THREADED*/, &kIidFactory, NULL, &factory);
    SmokeOut("[d2d1_smoke] D2D1CreateFactory       = ");
    SmokeExpect((hr == 0 && factory), "PASS\r\n", "FAIL\r\n");
    if (!factory)
    {
        SmokeAbort("ring3-d2d1-smoke", "createfactory");
    }

    void** f_vt = *(void***)factory;

    /* D2D1_RENDER_TARGET_PROPERTIES (24B): Type(0,4) PixelFormat(4,8)
     * dpiX(12,4) dpiY(16,4) Usage(20,4) MinLevel(24,4). For NULL caller,
     * use a zero buffer. */
    BYTE rt_props[28];
    for (UINT i = 0; i < sizeof(rt_props); ++i)
        rt_props[i] = 0;

    /* D2D1_HWND_RENDER_TARGET_PROPERTIES: hwnd(0,8) width(8,4) height(12,4) presentOpts(16,4) */
    BYTE hwnd_props[24];
    for (UINT i = 0; i < sizeof(hwnd_props); ++i)
        hwnd_props[i] = 0;
    *(HWND*)(hwnd_props + 0) = NULL; /* offscreen */
    /* 32x32 BGRA8 = 4 KiB — fits in 64 KiB Win32 heap. */
    *(UINT*)(hwnd_props + 8) = 32;
    *(UINT*)(hwnd_props + 12) = 32;

    /* slot 14 = CreateHwndRenderTarget */
    void* rt = NULL;
    typedef long (*PFN_CRT)(void*, const void*, const void*, void**);
    hr = ((PFN_CRT)f_vt[14])(factory, rt_props, hwnd_props, &rt);
    SmokeOut("[d2d1_smoke] CreateHwndRenderTarget = ");
    SmokeExpect((hr == 0 && rt), "PASS\r\n", "FAIL\r\n");

    if (rt)
    {
        void** rt_vt = *(void***)rt;

        /* slot 8 = CreateSolidColorBrush(color, props, **out)
         * D2D1_COLOR_F = {r, g, b, a} = 16B */
        float color[4] = {1.0f, 0.0f, 1.0f, 1.0f}; /* magenta */
        void* brush = NULL;
        typedef long (*PFN_CSB)(void*, const void*, const void*, void**);
        hr = ((PFN_CSB)rt_vt[8])(rt, color, NULL, &brush);
        SmokeOut("[d2d1_smoke] CreateSolidColorBrush  = ");
        SmokeExpect((hr == 0 && brush), "PASS\r\n", "FAIL\r\n");

        /* slot 48 = BeginDraw (SDK ID2D1RenderTarget order) */
        typedef void (*PFN_BD)(void*);
        ((PFN_BD)rt_vt[48])(rt);
        SmokeOut("[d2d1_smoke] BeginDraw              = returned\r\n");

        /* slot 47 = Clear(color) */
        float bg[4] = {0.0f, 0.0f, 0.5f, 1.0f}; /* dark blue */
        typedef void (*PFN_Clr)(void*, const void*);
        ((PFN_Clr)rt_vt[47])(rt, bg);
        SmokeOut("[d2d1_smoke] Clear(dark blue)       = returned\r\n");

        /* slot 17 = FillRectangle(rect, brush)  rect = 4x float */
        float rect[4] = {10.0f, 10.0f, 100.0f, 100.0f};
        typedef void (*PFN_FR)(void*, const void*, void*);
        ((PFN_FR)rt_vt[17])(rt, rect, brush);
        SmokeOut("[d2d1_smoke] FillRectangle          = returned\r\n");

        /* slot 49 = EndDraw(tag1, tag2) */
        typedef long (*PFN_ED)(void*, void*, void*);
        hr = ((PFN_ED)rt_vt[49])(rt, NULL, NULL);
        SmokeOut("[d2d1_smoke] EndDraw                = ");
        SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

        if (brush)
        {
            typedef unsigned long (*PFN_Rel)(void*);
            ((PFN_Rel)((void**)(*(void***)brush))[2])(brush);
        }
        typedef unsigned long (*PFN_Rel2)(void*);
        ((PFN_Rel2)rt_vt[2])(rt);
    }

    DrawOnLargeWindow(factory);

    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)f_vt[2])(factory);
    SmokeOut("[d2d1_smoke] done\r\n");
    SmokeFinish("ring3-d2d1-smoke");
}
