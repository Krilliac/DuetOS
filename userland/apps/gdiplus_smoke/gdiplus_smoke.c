/*
 * gdiplus_smoke — exercise GDI+ startup / shutdown.
 *
 *   GdiplusStartup
 *   GdiplusShutdown
 *
 * v0: GDI+ is not available; expect FAIL. Smoke value =
 * "doesn't trap when image-loading code initialises GDI+".
 */
#include "smoke_common.h"

/* Manually declare GdiplusStartup / Shutdown — GdiPlus.h is C++. */
typedef ULONG_PTR ULONG_PTR;
typedef int Status;
typedef struct
{
    UINT32 GdiplusVersion;
    void* DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput;

extern Status __stdcall GdiplusStartup(ULONG_PTR* token, const GdiplusStartupInput* in, void* out);
extern void __stdcall GdiplusShutdown(ULONG_PTR token);

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[gdiplus_smoke] starting\r\n");

    GdiplusStartupInput input = {1, NULL, FALSE, FALSE};
    ULONG_PTR token = 0;
    Status s = GdiplusStartup(&token, &input, NULL);
    SmokeOut("[gdiplus_smoke] GdiplusStartup       = ");
    SmokeOut("returned\r\n");
    (void)s;

    if (token != 0)
    {
        GdiplusShutdown(token);
        SmokeOut("[gdiplus_smoke] GdiplusShutdown      = returned\r\n");
    }

    SmokeOut("[gdiplus_smoke] done\r\n");
    SmokeFinish("ring3-gdiplus-smoke");
}
