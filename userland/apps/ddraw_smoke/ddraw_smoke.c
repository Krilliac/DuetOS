/*
 * ddraw_smoke — exercise ddraw.dll IDirectDraw7 + surface.
 *   DirectDrawCreate
 *   IDirectDraw7::SetCooperativeLevel
 *   IDirectDraw7::SetDisplayMode
 *   IDirectDraw7::CreateSurface (offscreen)
 *   IDirectDrawSurface7::Lock / Unlock / Blt(COLORFILL)
 */
#include "smoke_common.h"

#include <ddraw.h>

#include "../../libs/dx_sdk_layout.h"

/* The layouts and the function table ddraw.dll uses must be the SDK's. */
#define SAME(ours, sdk, field)                                                                                         \
    _Static_assert(__builtin_offsetof(ours, field) == __builtin_offsetof(sdk, field), #sdk "::" #field)
#define SLOT(method, n)                                                                                                \
    _Static_assert(__builtin_offsetof(IDirectDrawSurface7Vtbl, method) == (n) * sizeof(void*), #method " slot")
_Static_assert(sizeof(SdkDDSurfaceDesc2) == sizeof(DDSURFACEDESC2), "size");
_Static_assert(sizeof(DDSURFACEDESC) == SDK_DDSURFACEDESC1_SIZE, "size");
_Static_assert(sizeof(SdkDDBltFx) == sizeof(DDBLTFX), "size");
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, dwFlags);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, dwHeight);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, dwWidth);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, lPitch);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, lpSurface);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, ddpfPixelFormat);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC2, ddsCaps);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC, lpSurface);
SAME(SdkDDSurfaceDesc2, DDSURFACEDESC, ddsCaps);
SAME(SdkDDBltFx, DDBLTFX, dwFillColor);
SLOT(Blt, 5);
SLOT(Flip, 11);
SLOT(GetSurfaceDesc, 22);
SLOT(Lock, 25);
SLOT(Unlock, 32);

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[ddraw_smoke] starting\r\n");

    void* dd = NULL;
    long hr = DirectDrawCreate(NULL, (LPDIRECTDRAW*)&dd, NULL);
    SmokeOut("[ddraw_smoke] DirectDrawCreate         = ");
    SmokeExpect((hr == 0 && dd), "PASS\r\n", "FAIL\r\n");
    if (!dd)
    {
        SmokeAbort("ring3-ddraw-smoke", "create");
    }

    void** dd_vt = *(void***)dd;

    /* slot 20 = SetCooperativeLevel */
    typedef long (*PFN_SCL)(void*, HWND, DWORD);
    hr = ((PFN_SCL)dd_vt[20])(dd, NULL, 8 /*DDSCL_NORMAL*/);
    SmokeOut("[ddraw_smoke] SetCooperativeLevel      = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* slot 21 = SetDisplayMode — 32x32 fits in 64 KiB heap. */
    typedef long (*PFN_SDM)(void*, DWORD, DWORD, DWORD, DWORD, DWORD);
    hr = ((PFN_SDM)dd_vt[21])(dd, 32, 32, 32, 60, 0);
    SmokeOut("[ddraw_smoke] SetDisplayMode(32x32)    = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    static DDSURFACEDESC2 desc; /* static: zeroed without memset */
    desc.dwSize = sizeof(desc);
    desc.dwFlags = DDSD_CAPS | DDSD_HEIGHT | DDSD_WIDTH;
    desc.dwWidth = 32;
    desc.dwHeight = 16;
    desc.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;

    /* slot 6 = CreateSurface */
    void* surf = NULL;
    typedef long (*PFN_CS)(void*, const void*, void**, void*);
    hr = ((PFN_CS)dd_vt[6])(dd, &desc, &surf, NULL);
    SmokeOut("[ddraw_smoke] CreateSurface            = ");
    SmokeExpect((hr == 0 && surf), "PASS\r\n", "FAIL\r\n");

    if (surf)
    {
        void** s_vt = *(void***)surf;

        /* slot 25 = Lock */
        static DDSURFACEDESC2 lock_desc;
        lock_desc.dwSize = sizeof(lock_desc);
        typedef long (*PFN_Lock)(void*, void*, void*, DWORD, HANDLE);
        hr = ((PFN_Lock)s_vt[25])(surf, NULL, &lock_desc, 0, NULL);
        void* surface_ptr = lock_desc.lpSurface;
        SmokeOut("[ddraw_smoke] Surface::Lock            = ");
        SmokeExpect(hr == 0 && surface_ptr && lock_desc.dwWidth == 32 && lock_desc.dwHeight == 16 &&
                        lock_desc.lPitch >= 32 * 4,
                    "PASS\r\n", "FAIL\r\n");

        /* Touch the locked memory to verify it's mapped. */
        if (surface_ptr)
            *(BYTE*)surface_ptr = 0xCD;

        /* slot 32 = Unlock */
        typedef long (*PFN_Unlock)(void*, void*);
        hr = ((PFN_Unlock)s_vt[32])(surf, NULL);
        SmokeOut("[ddraw_smoke] Surface::Unlock          = ");
        SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

        /* slot 5 = Blt with COLORFILL */
        static DDBLTFX fx;
        fx.dwSize = sizeof(fx);
        fx.dwFillColor = 0xff00ff00; /* green */
        typedef long (*PFN_Blt)(void*, void*, void*, void*, DWORD, void*);
        hr = ((PFN_Blt)s_vt[5])(surf, NULL, NULL, NULL, DDBLT_COLORFILL, &fx);
        SmokeOut("[ddraw_smoke] Surface::Blt(COLORFILL)  = ");
        SmokeExpect(hr == 0 && surface_ptr && *(const DWORD*)surface_ptr == 0xff00ff00, "PASS\r\n", "FAIL\r\n");

        typedef unsigned long (*PFN_Rel)(void*);
        ((PFN_Rel)s_vt[2])(surf);
    }

    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)dd_vt[2])(dd);
    SmokeOut("[ddraw_smoke] done\r\n");
    SmokeFinish("ring3-ddraw-smoke");
}
