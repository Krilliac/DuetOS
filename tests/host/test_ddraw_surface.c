/* ddraw surfaces through the SDK's x64 DDSURFACEDESC2. The DLL used the
 * 32-bit offsets, and had width/height/pitch one field off as well. */
#include "w2a_c_check.h"

#include <stdlib.h>

/* Route the int-0x80 wrappers in dx_shared.h to unused names, then define
 * host mocks under the real names before the DLL source is compiled. */
#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_bb_create dxreal_bb_create
#define dx_bb_destroy dxreal_bb_destroy
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_bb_create
#undef dx_bb_destroy

static void* dx_heap_alloc(SIZE_T n)
{
    return malloc(n ? n : 1);
}
static void dx_heap_free(void* p)
{
    free(p);
}
static DxBackBuffer* dx_bb_create(HWND hwnd, UINT w, UINT h)
{
    DxBackBuffer* bb = (DxBackBuffer*)calloc(1, sizeof(*bb));
    bb->width = w;
    bb->height = h;
    bb->pitch_bytes = w * 4;
    bb->buffer_bytes = w * h * 4;
    bb->hwnd = hwnd;
    bb->pixels = (BYTE*)calloc((size_t)w * h, 4);
    return bb;
}
static void dx_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    free(bb->pixels);
    free(bb);
}

#define __declspec(x)
#include "../../userland/libs/ddraw/ddraw.c"
#undef __declspec

#include "../../userland/libs/dx_sdk_layout.h"

int main(void)
{
    DdImpl* dd = dd_alloc();
    SdkDDSurfaceDesc2* d = (SdkDDSurfaceDesc2*)calloc(1, sizeof(*d));
    DdsImpl* s = NULL;
    d->dwSize = sizeof(*d);
    d->dwFlags = 0x1 | 0x2 | 0x4; /* CAPS | HEIGHT | WIDTH */
    d->dwHeight = 16;
    d->dwWidth = 32;
    d->ddsCaps[0] = 0x40; /* DDSCAPS_OFFSCREENPLAIN */
    W2A_EXPECT(dd_CreateSurface(dd, d, (void**)&s, NULL) == DX_S_OK && s);
    W2A_EXPECT(s && s->width == 32 && s->height == 16 && !s->is_primary);
    if (!s)
        return w2a_finish("ddraw_surface");

    memset(d, 0, sizeof(*d));
    d->dwSize = sizeof(*d);
    W2A_EXPECT(((HRESULT(*)(void*, void*, void*, DWORD, HANDLE))s->lpVtbl[25])(s, NULL, d, 0, NULL) == DX_S_OK);
    W2A_EXPECT(d->lpSurface == s->bb->pixels);
    W2A_EXPECT(d->dwWidth == 32 && d->dwHeight == 16 && d->lPitch == 32 * 4);
    W2A_EXPECT(d->ddpfPixelFormat.dwRGBBitCount == 32 && d->ddpfPixelFormat.dwRBitMask == 0x00FF0000);

    /* GetSurfaceDesc is slot 22 (20 is GetPalette), Flip is slot 11. */
    memset(d, 0, sizeof(*d));
    d->dwSize = sizeof(*d);
    W2A_EXPECT(((HRESULT(*)(void*, void*))s->lpVtbl[22])(s, d) == DX_S_OK);
    W2A_EXPECT(d->dwWidth == 32 && d->dwHeight == 16 && d->lPitch == 32 * 4 && d->ddsCaps[0] == 0x40);
    W2A_EXPECT(s->lpVtbl[11] == (void*)dds_Flip);

    /* A version 1 description is shorter: nothing past it is written. */
    memset(d, 0x5A, sizeof(*d));
    d->dwSize = SDK_DDSURFACEDESC1_SIZE;
    W2A_EXPECT(dds_GetSurfaceDesc(s, d) == DX_S_OK && d->dwWidth == 32);
    W2A_EXPECT(d->ddsCaps[2] == 0x5A5A5A5A && d->dwTextureStage == 0x5A5A5A5A);
    /* An unknown size is refused, not guessed. */
    d->dwSize = 64;
    W2A_EXPECT(dds_GetSurfaceDesc(s, d) != DX_S_OK);

    SdkDDBltFx fx;
    memset(&fx, 0, sizeof(fx));
    fx.dwSize = sizeof(fx);
    fx.dwFillColor = 0x0000FF00;
    W2A_EXPECT(dds_Blt(s, NULL, NULL, NULL, 0x0400 /* DDBLT_COLORFILL */, &fx) == DX_S_OK);
    W2A_EXPECT(((DWORD*)s->bb->pixels)[0] == 0x0000FF00 && ((DWORD*)s->bb->pixels)[32 * 16 - 1] == 0x0000FF00);

    dds_Release(s);
    dd_Release(dd);
    free(d);
    return w2a_finish("ddraw_surface");
}
