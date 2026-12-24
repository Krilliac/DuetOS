/*
 * d3d9_smoke — exercise the IDirect3D9 + IDirect3DDevice9 path through
 * real COM vtable calls. Validates userland/libs/d3d9/d3d9.c:
 *
 *   Direct3DCreate9(D3D_SDK_VERSION) → IDirect3D9*
 *   IDirect3D9::GetAdapterCount      → 1
 *   IDirect3D9::CreateDevice         → IDirect3DDevice9*
 *   IDirect3DDevice9::BeginScene
 *   IDirect3DDevice9::Clear(0xff0000ff red)
 *   IDirect3DDevice9::EndScene
 *   IDirect3DDevice9::Present
 *   release
 *
 * Slot indices match d9_/d9d_ vtables in userland/libs/d3d9/d3d9.c.
 */
#include "smoke_common.h"

#include <d3d9.h>

#include "../../libs/dx_sdk_layout.h"

/* The layouts d3d9.dll uses must be the SDK's. */
#define SAME(ours, sdk, field)                                                                                         \
    _Static_assert(__builtin_offsetof(ours, field) == __builtin_offsetof(sdk, field), #sdk "::" #field)
_Static_assert(sizeof(SdkD3DPresentParameters) == sizeof(D3DPRESENT_PARAMETERS), "size");
_Static_assert(sizeof(SdkD3DSurfaceDesc) == sizeof(D3DSURFACE_DESC), "size");
_Static_assert(sizeof(SdkD3DLockedRect) == sizeof(D3DLOCKED_RECT), "size");
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, BackBufferWidth);
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, BackBufferFormat);
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, BackBufferCount);
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, SwapEffect);
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, hDeviceWindow);
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, Windowed);
SAME(SdkD3DPresentParameters, D3DPRESENT_PARAMETERS, PresentationInterval);
SAME(SdkD3DSurfaceDesc, D3DSURFACE_DESC, Type);
SAME(SdkD3DSurfaceDesc, D3DSURFACE_DESC, Usage);
SAME(SdkD3DSurfaceDesc, D3DSURFACE_DESC, Width);
SAME(SdkD3DSurfaceDesc, D3DSURFACE_DESC, Height);
SAME(SdkD3DLockedRect, D3DLOCKED_RECT, Pitch);
SAME(SdkD3DLockedRect, D3DLOCKED_RECT, pBits);

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[d3d9_smoke] starting\r\n");

    void* d3d = Direct3DCreate9(32);
    SmokeOut("[d3d9_smoke] Direct3DCreate9         = ");
    SmokeExpect(d3d, "PASS\r\n", "FAIL\r\n");
    if (!d3d)
    {
        SmokeAbort("ring3-d3d9-smoke", "create9");
    }

    void** d3d_vt = *(void***)d3d;

    /* slot 4 = GetAdapterCount → returns 1 */
    typedef UINT (*PFN_AdCount)(void*);
    UINT n = ((PFN_AdCount)d3d_vt[4])(d3d);
    SmokeOut("[d3d9_smoke] IDirect3D9::AdapterCount = ");
    SmokeExpect((n == 1), "PASS\r\n", "FAIL\r\n");

    D3DPRESENT_PARAMETERS pp;
    BYTE* p = (BYTE*)&pp;
    for (UINT i = 0; i < sizeof(pp); ++i)
        p[i] = 0;
    /* 32x32 BGRA8 = 4 KiB — fits in 64 KiB Win32 heap. */
    pp.BackBufferWidth = 32;
    pp.BackBufferHeight = 32;
    pp.BackBufferCount = 1;
    pp.SwapEffect = 1; /* D3DSWAPEFFECT_DISCARD */
    pp.hDeviceWindow = NULL;
    pp.Windowed = TRUE;

    /* slot 16 = CreateDevice */
    void* dev = NULL;
    typedef long (*PFN_CreateDev)(void*, UINT, UINT, HWND, DWORD, void*, void**);
    long hr = ((PFN_CreateDev)d3d_vt[16])(d3d, 0, 1 /*HAL*/, NULL, 0x40, &pp, &dev);
    SmokeOut("[d3d9_smoke] IDirect3D9::CreateDevice = ");
    SmokeExpect((hr == 0 && dev), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !dev)
    {
        SmokeAbort("ring3-d3d9-smoke", "createdevice");
    }

    void** dev_vt = *(void***)dev;

    /* slot 41 = BeginScene (canonical d3d9.h ordering) */
    typedef long (*PFN_HR)(void*);
    hr = ((PFN_HR)dev_vt[41])(dev);
    SmokeOut("[d3d9_smoke] Device::BeginScene       = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* slot 43 = Clear(count, rects, flags, color, z, stencil)
     * D3DCOLOR is 0xAARRGGBB → 0xffff0000 = opaque red */
    typedef long (*PFN_Clear)(void*, DWORD, const void*, DWORD, DWORD, float, DWORD);
    hr = ((PFN_Clear)dev_vt[43])(dev, 0, NULL, 1 /*D3DCLEAR_TARGET*/, 0xffff0000, 1.0f, 0);
    SmokeOut("[d3d9_smoke] Device::Clear(red)       = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* slot 42 = EndScene */
    hr = ((PFN_HR)dev_vt[42])(dev);
    SmokeOut("[d3d9_smoke] Device::EndScene         = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* ----- v0.1: cover the FF geometry path ---------------------- *
     * D3DFVF_XYZRHW (4) | D3DFVF_DIFFUSE (0x40) = 0x44 — pre-transformed
     * verts so we don't need a real projection matrix. */
    typedef long (*PFN_SetFVF)(void*, DWORD);
    hr = ((PFN_SetFVF)dev_vt[89])(dev, 0x44);
    SmokeOut("[d3d9_smoke] Device::SetFVF(XYZRHW|DIFFUSE) = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    typedef struct
    {
        float x, y, z, rhw;
        DWORD argb;
    } D9Vert; /* 20 B */
    /* Triangle in screen space (will hit the back buffer). */
    D9Vert verts[3] = {
        {4.0f, 28.0f, 0.f, 1.f, 0xFFFF0000},
        {16.0f, 4.0f, 0.f, 1.f, 0xFF00FF00},
        {28.0f, 28.0f, 0.f, 1.f, 0xFF0000FF},
    };
    /* slot 83 = DrawPrimitiveUP(type, primCount, vertexData, stride)
     * D3DPT_TRIANGLELIST = 4. */
    typedef long (*PFN_DrawUP)(void*, UINT, UINT, const void*, UINT);
    hr = ((PFN_DrawUP)dev_vt[83])(dev, 4, 1, verts, sizeof(D9Vert));
    SmokeOut("[d3d9_smoke] Device::DrawPrimitiveUP  = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* slot 17 = Present(srcRect, dstRect, hwndOverride, dirtyRgn) */
    typedef long (*PFN_Present)(void*, const void*, const void*, HWND, const void*);
    hr = ((PFN_Present)dev_vt[17])(dev, NULL, NULL, NULL, NULL);
    SmokeOut("[d3d9_smoke] Device::Present          = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* The back buffer is a surface of its own. Clear painted it red and the
     * triangle does not reach the corner. */
    {
        IDirect3DDevice9* device = (IDirect3DDevice9*)dev;
        IDirect3DSwapChain9* swap = NULL;
        IDirect3DSurface9* back = NULL;
        IDirect3DSurface9* same = NULL;
        D3DSURFACE_DESC sd;
        D3DLOCKED_RECT lr;
        lr.pBits = NULL;
        sd.Width = 0;
        hr = device->lpVtbl->GetSwapChain(device, 0, &swap);
        SmokeOut("[d3d9_smoke] Device::GetSwapChain     = ");
        SmokeExpect(hr == 0 && swap && (void*)swap != dev, "PASS\r\n", "FAIL\r\n");
        hr = device->lpVtbl->GetBackBuffer(device, 0, 0, D3DBACKBUFFER_TYPE_MONO, &back);
        SmokeOut("[d3d9_smoke] Device::GetBackBuffer    = ");
        SmokeExpect(hr == 0 && back && (void*)back != dev, "PASS\r\n", "FAIL\r\n");
        if (swap && back && (void*)swap != dev && (void*)back != dev)
        {
            swap->lpVtbl->GetBackBuffer(swap, 0, D3DBACKBUFFER_TYPE_MONO, &same);
            back->lpVtbl->GetDesc(back, &sd);
            hr = back->lpVtbl->LockRect(back, &lr, NULL, D3DLOCK_READONLY);
            SmokeOut("[d3d9_smoke] Surface::LockRect        = ");
            SmokeExpect(hr == 0 && same == back && sd.Width == 32 && sd.Height == 32 && lr.pBits &&
                            (*(const DWORD*)lr.pBits & 0x00FFFFFFu) == 0x00FF0000u,
                        "PASS\r\n", "FAIL\r\n");
            back->lpVtbl->UnlockRect(back);
            if (same)
                same->lpVtbl->Release(same);
            back->lpVtbl->Release(back);
            swap->lpVtbl->Release(swap);
        }
    }

    /* Release */
    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)dev_vt[2])(dev);
    ((PFN_Rel)d3d_vt[2])(d3d);
    SmokeOut("[d3d9_smoke] Release chain            = returned\r\n");

    SmokeOut("[d3d9_smoke] done\r\n");
    SmokeFinish("ring3-d3d9-smoke");
}
