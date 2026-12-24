/*
 * userland/libs/ddraw/ddraw.c — DuetOS DirectDraw v0.
 *
 * Legacy 2D blit API. v0 implements the bare minimum so PEs that
 * call DirectDrawCreate{,Ex} get an IDirectDraw7 back; SetDisplay-
 * Mode succeeds; CreateSurface allocates a BGRA8 backbuffer that
 * Lock/Unlock map; Blt becomes a copy in software (apps can paint
 * into it). No actual GPU page flip — apps that draw to a primary
 * surface won't see output.
 *
 * Exports:
 *   DirectDrawCreate, DirectDrawCreateEx, DirectDrawEnumerateA,
 *   DirectDrawEnumerateW
 *
 * Build: tools/build/build-stub-dll.sh (base 0x102B0000).
 */

#include "../dx_shared.h"
#include "../dx_sdk_layout.h"

/* IID_IDirectDraw7 = {15e65ec0-3b9c-11d2-b92f-00609797ea5b} */
static const DxGuid kIID_IDirectDraw7 = {0x15e65ec0, 0x3b9c, 0x11d2, {0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b}};
/* IID_IDirectDrawSurface7 = {06675a80-3b9b-11d2-b92f-00609797ea5b} */
static const DxGuid kIID_IDirectDrawSurface7 = {
    0x06675a80, 0x3b9b, 0x11d2, {0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b}};

/* ---------------------------------------------------------------- *
 * IDirectDrawSurface7 - slots as in ddraw.h. v0 implements:        *
 *   slot 0  QueryInterface / 1 AddRef / 2 Release                   *
 *   slot 5  Blt                                                     *
 *   slot 11 Flip                                                    *
 *   slot 22 GetSurfaceDesc                                          *
 *   slot 25 Lock / 32 Unlock                                        *
 * ---------------------------------------------------------------- */

#define DDS_VTBL_SLOTS 51

typedef struct DdsImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT width;
    UINT height;
    DxBackBuffer* bb;
    BOOL is_primary;
    HWND hwnd; /* for primary surface Present */
} DdsImpl;

static HRESULT dds_QueryInterface(DdsImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirectDrawSurface7))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dds_AddRef(DdsImpl* self)
{
    return ++self->refcount;
}
static ULONG dds_Release(DdsImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->bb)
            dx_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

/* Fill the caller's DDSURFACEDESC (version 1) or DDSURFACEDESC2; dwSize says
 * which, and nothing past it is written. */
static HRESULT dds_fill_desc(const DdsImpl* self, void* desc, void* pixels)
{
    SdkDDSurfaceDesc2 d;
    if (!desc)
        return DX_E_POINTER;
    const DWORD size = *(const DWORD*)desc;
    if (size != sizeof(d) && size != SDK_DDSURFACEDESC1_SIZE)
        return DX_E_INVALIDARG; /* DDERR_INVALIDPARAMS */
    dx_memzero(&d, sizeof(d));
    d.dwSize = size;
    d.dwFlags = 0x1 | 0x2 | 0x4 | 0x8 | 0x1000; /* CAPS | HEIGHT | WIDTH | PITCH | PIXELFORMAT */
    d.dwHeight = self->height;
    d.dwWidth = self->width;
    d.lPitch = self->bb ? (int)self->bb->pitch_bytes : 0;
    if (pixels)
    {
        d.dwFlags |= 0x800; /* DDSD_LPSURFACE */
        d.lpSurface = pixels;
    }
    d.ddpfPixelFormat.dwSize = sizeof(d.ddpfPixelFormat);
    d.ddpfPixelFormat.dwFlags = 0x40; /* DDPF_RGB */
    d.ddpfPixelFormat.dwRGBBitCount = 32;
    d.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    d.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    d.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    d.ddsCaps[0] = self->is_primary ? 0x200u : 0x40u; /* DDSCAPS_PRIMARYSURFACE / OFFSCREENPLAIN */
    dx_memcpy(desc, &d, size);
    return DX_S_OK;
}
static HRESULT dds_Lock(DdsImpl* self, void* rect, void* desc, DWORD flags, HANDLE evt)
{
    (void)rect;
    (void)flags;
    (void)evt;
    if (!self->bb)
        return DX_E_POINTER;
    return dds_fill_desc(self, desc, self->bb->pixels);
}
static HRESULT dds_Unlock(DdsImpl* self, void* rect)
{
    (void)rect;
    /* If primary surface bound to an HWND, push pixels through. */
    if (self->is_primary && self->hwnd && self->bb)
        dx_bb_present(self->bb);
    return DX_S_OK;
}
static HRESULT dds_Blt(DdsImpl* self, void* dst_rect, DdsImpl* src, void* src_rect, DWORD flags, void* fx)
{
    (void)src_rect;
    (void)fx;
    if (!self->bb)
        return DX_E_INVALIDARG; /* surface detached from back buffer */
    if (flags & 0x0400)         /* DDBLT_COLORFILL */
    {
        DWORD color = 0;
        if (fx)
            color = ((const SdkDDBltFx*)fx)->dwFillColor;
        DWORD* p = (DWORD*)self->bb->pixels;
        UINT n = self->width * self->height;
        for (UINT i = 0; i < n; ++i)
            p[i] = color;
    }
    else if (src && src->bb)
    {
        UINT bytes = src->bb->buffer_bytes < self->bb->buffer_bytes ? src->bb->buffer_bytes : self->bb->buffer_bytes;
        dx_memcpy(self->bb->pixels, src->bb->pixels, bytes);
    }
    (void)dst_rect;
    if (self->is_primary && self->hwnd && self->bb)
        dx_bb_present(self->bb);
    return DX_S_OK;
}
static HRESULT dds_Flip(DdsImpl* self, DdsImpl* override_target, DWORD flags)
{
    (void)override_target;
    (void)flags;
    if (self->bb)
        dx_bb_present(self->bb);
    return DX_S_OK;
}
static HRESULT dds_GetSurfaceDesc(DdsImpl* self, void* desc)
{
    return dds_fill_desc(self, desc, NULL);
}

static void* g_dds_vtbl[DDS_VTBL_SLOTS];
static void dds_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DDS_VTBL_SLOTS; ++i)
        g_dds_vtbl[i] = DX_HSTUB;
    g_dds_vtbl[0] = (void*)dds_QueryInterface;
    g_dds_vtbl[1] = (void*)dds_AddRef;
    g_dds_vtbl[2] = (void*)dds_Release;
    g_dds_vtbl[5] = (void*)dds_Blt;
    g_dds_vtbl[11] = (void*)dds_Flip;
    g_dds_vtbl[22] = (void*)dds_GetSurfaceDesc;
    g_dds_vtbl[25] = (void*)dds_Lock;
    g_dds_vtbl[32] = (void*)dds_Unlock;
}

static DdsImpl* dds_alloc(UINT w, UINT h, BOOL primary, HWND hwnd)
{
    dds_init_vtbl_once();
    if (w == 0)
        w = 640;
    if (h == 0)
        h = 480;
    DdsImpl* s = (DdsImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = g_dds_vtbl;
    s->refcount = 1;
    s->width = w;
    s->height = h;
    s->is_primary = primary;
    s->hwnd = hwnd;
    s->bb = dx_bb_create(hwnd, w, h);
    if (!s->bb)
    {
        dx_heap_free(s);
        return NULL;
    }
    return s;
}

/* ---------------------------------------------------------------- *
 * IDirectDraw7 — IUnknown(3) + 27 methods. v0 implements:          *
 *   slot 6  CreateSurface                                           *
 *   slot 11 GetCaps                                                 *
 *   slot 19 RestoreDisplayMode                                      *
 *   slot 20 SetCooperativeLevel                                     *
 *   slot 21 SetDisplayMode                                          *
 *   slot 22 WaitForVerticalBlank                                    *
 * ---------------------------------------------------------------- */

#define DD_VTBL_SLOTS 30

typedef struct DdImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    HWND hwnd;
    UINT mode_w, mode_h;
} DdImpl;

static HRESULT dd_QueryInterface(DdImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirectDraw7))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dd_AddRef(DdImpl* self)
{
    return ++self->refcount;
}
static ULONG dd_Release(DdImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
/* The caller passes flags, caps, width and height (DDSURFACEDESC or DESC2:
 * the same up to ddsCaps). */
static HRESULT dd_CreateSurface(DdImpl* self, const void* desc, void** out, void* unk)
{
    (void)unk;
    if (!desc || !out)
        return DX_E_POINTER;
    *out = NULL;
    const SdkDDSurfaceDesc2* d = (const SdkDDSurfaceDesc2*)desc;
    if (d->dwSize != sizeof(*d) && d->dwSize != SDK_DDSURFACEDESC1_SIZE)
        return DX_E_INVALIDARG;                     /* DDERR_INVALIDPARAMS */
    UINT w = (d->dwFlags & 0x4u) ? d->dwWidth : 0;  /* DDSD_WIDTH */
    UINT h = (d->dwFlags & 0x2u) ? d->dwHeight : 0; /* DDSD_HEIGHT */
    BOOL primary = (d->ddsCaps[0] & 0x200u) != 0;   /* DDSCAPS_PRIMARYSURFACE */
    if (primary && (w == 0 || h == 0))
    {
        w = self->mode_w ? self->mode_w : 640;
        h = self->mode_h ? self->mode_h : 480;
    }
    DdsImpl* s = dds_alloc(w, h, primary, primary ? self->hwnd : NULL);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = s;
    return DX_S_OK;
}
static HRESULT dd_SetCooperativeLevel(DdImpl* self, HWND hwnd, DWORD flags)
{
    (void)flags;
    self->hwnd = hwnd;
    return DX_S_OK;
}
static HRESULT dd_SetDisplayMode(DdImpl* self, DWORD w, DWORD h, DWORD bpp, DWORD freq, DWORD flags)
{
    (void)bpp;
    (void)freq;
    (void)flags;
    self->mode_w = w;
    self->mode_h = h;
    return DX_S_OK;
}
static HRESULT dd_GetCaps(DdImpl* self, void* caps, void* hel_caps)
{
    (void)self;
    if (caps)
        dx_memzero(caps, 380); /* DDCAPS */
    if (hel_caps)
        dx_memzero(hel_caps, 380);
    return DX_S_OK;
}
static HRESULT dd_RestoreDisplayMode(DdImpl* self)
{
    (void)self;
    return DX_S_OK;
}
static HRESULT dd_WaitForVerticalBlank(DdImpl* self, DWORD flags, HANDLE h)
{
    (void)self;
    (void)flags;
    (void)h;
    return DX_S_OK;
}

static void* g_dd_vtbl[DD_VTBL_SLOTS];
static void dd_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DD_VTBL_SLOTS; ++i)
        g_dd_vtbl[i] = DX_HSTUB;
    g_dd_vtbl[0] = (void*)dd_QueryInterface;
    g_dd_vtbl[1] = (void*)dd_AddRef;
    g_dd_vtbl[2] = (void*)dd_Release;
    g_dd_vtbl[6] = (void*)dd_CreateSurface;
    g_dd_vtbl[11] = (void*)dd_GetCaps;
    g_dd_vtbl[19] = (void*)dd_RestoreDisplayMode;
    g_dd_vtbl[20] = (void*)dd_SetCooperativeLevel;
    g_dd_vtbl[21] = (void*)dd_SetDisplayMode;
    g_dd_vtbl[22] = (void*)dd_WaitForVerticalBlank;
}

static DdImpl* dd_alloc(void)
{
    dd_init_vtbl_once();
    DdImpl* d = (DdImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_dd_vtbl;
    d->refcount = 1;
    return d;
}

__declspec(dllexport) HRESULT DirectDrawCreate(const void* guid, void** out, void* unk)
{
    (void)guid;
    (void)unk;
    dx_gfx_trace(9);
    if (!out)
        return DX_E_POINTER;
    DdImpl* d = dd_alloc();
    if (!d)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = d;
    return DX_S_OK;
}

__declspec(dllexport) HRESULT DirectDrawCreateEx(const void* guid, void** out, REFIID riid, void* unk)
{
    (void)riid;
    return DirectDrawCreate(guid, out, unk);
}

__declspec(dllexport) HRESULT DirectDrawEnumerateA(void* cb, void* ctx)
{
    (void)cb;
    (void)ctx;
    return DX_S_OK;
}

__declspec(dllexport) HRESULT DirectDrawEnumerateW(void* cb, void* ctx)
{
    (void)cb;
    (void)ctx;
    return DX_S_OK;
}
