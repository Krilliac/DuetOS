/*
 * userland/libs/d3d11/d3d11.c — DuetOS D3D11 v0.
 *
 * Real ID3D11Device + ID3D11DeviceContext that produce a working
 * Clear-and-Present pipeline:
 *   D3D11CreateDeviceAndSwapChain()
 *     → ID3D11Device, ID3D11DeviceContext, IDXGISwapChain
 *   IDXGISwapChain::GetBuffer(0, ID3D11Texture2D, ...)
 *     → ID3D11Texture2D wrapping the back buffer
 *   ID3D11Device::CreateRenderTargetView(tex, NULL, &rtv)
 *     → ID3D11RenderTargetView pointing at the back buffer
 *   ID3D11DeviceContext::ClearRenderTargetView(rtv, color)
 *     → fills the back buffer with `color`
 *   IDXGISwapChain::Present()
 *     → SYS_GDI_BITBLT to the owning HWND
 *
 * Rendering back ends (selected per swap chain):
 *   - Vulkan (default for driver types UNKNOWN / HARDWARE /
 *     REFERENCE): Clear + triangle Draw* record real VkOps into
 *     the kernel command tape via SYS_VK_CALL; Present submits and
 *     the kernel rasterizer paints a host-visible VkImage backing
 *     that is then synced into the back buffer. See the
 *     "D3D11→Vulkan back end" block below and ../dx_vk.h.
 *   - Software (driver types NULL / SOFTWARE / WARP, or any vk
 *     setup failure): the shared dx_raster.h path, unchanged.
 *
 * App-supplied HLSL bytecode is still ignored at draw time on both
 * back ends — vertices are pass-through position + per-vertex
 * colour. Unimplemented vtable slots return DX_S_OK via the shared
 * dx_stub_hresult so apps proceed past `if (FAILED(hr))` checks
 * and reach the clear/draw/present path that IS wired.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10130000).
 */

#include "../dx_shared.h"
#include "../dx_raster.h"
#include "../dx_vk.h"

/* ---------------------------------------------------------------- *
 * D3D11→Vulkan back end (v0)                                       *
 *                                                                  *
 * One backend per process: the first swap chain created under a   *
 * vk-eligible driver type (UNKNOWN / HARDWARE / REFERENCE) gets a *
 * kernel VkImage back buffer. ClearRenderTargetView and           *
 * triangle Draw* calls record real VkOps into the kernel command  *
 * tape (SYS_VK_CALL); Present / CPU readback submits the tape and *
 * the KERNEL rasterizer paints the image backing. The shared      *
 * software rasterizer (dx_raster.h) stays off this path.          *
 *                                                                  *
 * The back buffer keeps its own user-heap pixel buffer: the       *
 * kernel-mapped image backing is a kernel-half VA that            *
 * SYS_GDI_BITBLT's CopyFromUser would reject, so after each       *
 * submit the painted backing is copied into bb->pixels — Present  *
 * BitBlts and ctx_Map readbacks then see kernel-painted memory    *
 * through the same pointers as the software path.                 *
 *                                                                  *
 * On ANY vk-setup failure the swap chain silently stays on the    *
 * software rasterizer (one dx_dbg line marks the fallback).       *
 * ---------------------------------------------------------------- */

static DxVkBackend g_d3d11_vk;             /* zero-init: inactive */
static DxBackBuffer* g_d3d11_vk_bb = NULL; /* the swap-chain bb the backend paints */
static int g_d3d11_vk_allowed = 1;         /* set from D3D11CreateDevice's driver_type */

/* Copy the kernel-painted image backing into the back buffer's
 * user-heap pixels (see header note on SYS_GDI_BITBLT). */
static void d3d11_vk_sync_pixels(void)
{
    if (!g_d3d11_vk.active || !g_d3d11_vk_bb || !g_d3d11_vk_bb->pixels || !g_d3d11_vk.pixels)
        return;
    UINT bytes = g_d3d11_vk.width * g_d3d11_vk.height * 4u;
    if (bytes > g_d3d11_vk_bb->buffer_bytes)
        bytes = g_d3d11_vk_bb->buffer_bytes;
    dx_memcpy(g_d3d11_vk_bb->pixels, g_d3d11_vk.pixels, bytes);
}

/* End + submit any open frame, then pull the kernel-painted pixels
 * into the user-visible back buffer. Called by Present, by CPU
 * readback (ctx_Map of the back-buffer texture), and before any
 * software-path write that must land ON TOP of recorded work. */
static void d3d11_vk_flush_and_sync(DxBackBuffer* bb)
{
    if (!g_d3d11_vk.active || bb != g_d3d11_vk_bb || !g_d3d11_vk.cb_open)
        return;
    if (dx_vk_flush(&g_d3d11_vk))
        d3d11_vk_sync_pixels();
}

/* Destroy a back buffer owned by this DLL, tearing the vk backend
 * down with it when the buffer was vk-attached. Every back-buffer
 * destroy in this file routes through here. */
static void d3d11_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    if (bb == g_d3d11_vk_bb)
    {
        dx_vk_backend_destroy(&g_d3d11_vk);
        g_d3d11_vk_bb = NULL;
    }
    dx_bb_destroy(bb);
}

/* Attach the vk backend to a freshly created swap-chain back
 * buffer. Failure is non-fatal: the swap chain keeps the software
 * rasterizer it already works with. */
static void d3d11_vk_try_attach(DxBackBuffer* bb)
{
    if (!bb || !g_d3d11_vk_allowed)
        return;
    if (g_d3d11_vk.active)
        return; /* one backend per process in v0 */
    if (!dx_vk_backend_create(&g_d3d11_vk, bb->width, bb->height))
    {
        dx_dbg("[d3d11] vk backend unavailable; software fallback");
        return;
    }
    g_d3d11_vk_bb = bb;
    dx_dbg("[d3d11] vk backend active");
}

/* ---------------------------------------------------------------- *
 * IIDs                                                             *
 * ---------------------------------------------------------------- */

static const DxGuid kIID_ID3D11Device = {0xdb6f6ddb, 0xac77, 0x4e88, {0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40}};
static const DxGuid kIID_ID3D11Device1 = {0xa04bfb29, 0x08ef, 0x43d6, {0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86}};
static const DxGuid kIID_ID3D11DeviceContext = {
    0xc0bfa96c, 0xe089, 0x44fb, {0x8e, 0xaf, 0x26, 0xf8, 0x79, 0x61, 0x90, 0xda}};
static const DxGuid kIID_ID3D11DeviceContext1 = {
    0xbb2c6faa, 0xb5fb, 0x4082, {0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1}};
static const DxGuid kIID_ID3D11Resource = {
    0xdc8e63f3, 0xd12b, 0x4952, {0xb4, 0x7b, 0x5e, 0x45, 0x02, 0x6a, 0x86, 0x2d}};
static const DxGuid kIID_ID3D11Texture2D = {
    0x6f15aaf2, 0xd208, 0x4e89, {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}};
static const DxGuid kIID_ID3D11View = {0x839d1216, 0xbb2e, 0x412b, {0xb7, 0xf4, 0xa9, 0xdb, 0xeb, 0xe0, 0x8e, 0xd1}};
static const DxGuid kIID_ID3D11RenderTargetView = {
    0xdfdba067, 0x0b8d, 0x4865, {0x87, 0x5b, 0xd7, 0xb4, 0x51, 0x6c, 0xc1, 0x64}};
static const DxGuid kIID_IDXGISwapChain = {
    0x310d36a0, 0xd2e7, 0x4c0a, {0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a}};
static const DxGuid kIID_IDXGISwapChain1 = {
    0x790a45f7, 0x0d42, 0x4876, {0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa}};
static const DxGuid kIID_IDXGIObject = {0xaec22fb8, 0x76f1, 0x4780, {0xa5, 0xc6, 0x1d, 0xa2, 0xb0, 0xd6, 0x5d, 0xd5}};
static const DxGuid kIID_IDXGIDevice = {0x54ec77fa, 0x1377, 0x44e6, {0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}};
static const DxGuid kIID_IDXGIDevice1 = {0x77db970f, 0x6276, 0x48ba, {0xba, 0x28, 0x07, 0x01, 0x43, 0xb4, 0x39, 0x2c}};
static const DxGuid kIID_IDXGIDevice2 = {0x05008617, 0xfbfd, 0x4051, {0xa7, 0x90, 0x14, 0x48, 0x84, 0xb4, 0xf6, 0xa9}};
static const DxGuid kIID_IDXGIDevice3 = {0x6007896c, 0x3244, 0x4afd, {0xbf, 0x18, 0xa6, 0xd3, 0xbe, 0xda, 0x50, 0x23}};
static const DxGuid kIID_IDXGIAdapter = {0x2411e7e1, 0x12ac, 0x4ccf, {0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0}};
static const DxGuid kIID_IDXGIAdapter1 = {0x29038f61, 0x3839, 0x4626, {0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05}};
static const DxGuid kIID_IDXGIFactory = {0x7b7166ec, 0x21c7, 0x44ae, {0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69}};
static const DxGuid kIID_IDXGIFactory1 = {0x770aae78, 0xf26f, 0x4dba, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}};
static const DxGuid kIID_IDXGIFactory2 = {0x50c83a1c, 0xe072, 0x4c48, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}};
static const DxGuid kIID_IDXGIFactory4 = {0x1bc6ea02, 0xef36, 0x464f, {0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a}};

/* ---------------------------------------------------------------- *
 * Forward                                                          *
 * ---------------------------------------------------------------- */

typedef struct ID3D11Texture2DImpl ID3D11Texture2DImpl;
typedef struct ID3D11RTVImpl ID3D11RTVImpl;
typedef struct ID3D11DeviceImpl ID3D11DeviceImpl;
typedef struct ID3D11ContextImpl ID3D11ContextImpl;
typedef struct D3D11SwapChainImpl D3D11SwapChainImpl;

typedef struct ID3D11Texture2DVtbl ID3D11Texture2DVtbl;
typedef struct ID3D11RTVVtbl ID3D11RTVVtbl;
typedef struct ID3D11DeviceVtbl ID3D11DeviceVtbl;
typedef struct ID3D11ContextVtbl ID3D11ContextVtbl;
typedef struct D3D11SwapChainVtbl D3D11SwapChainVtbl;

/* ---------------------------------------------------------------- *
 * ID3D11Texture2D — wraps a DxBackBuffer.                          *
 * The vtable layout matches ID3D11Texture2D:                       *
 *   IUnknown(3) + ID3D11DeviceChild(1=GetDevice) +                  *
 *   ID3D11Resource(3=GetType,SetEvictionPriority,Get…) +            *
 *   ID3D11Texture2D(1=GetDesc).                                     *
 * ---------------------------------------------------------------- */

typedef struct ID3D11Texture2DImpl
{
    const ID3D11Texture2DVtbl* lpVtbl;
    ULONG refcount;
    DxBackBuffer* bb;
    BOOL owns_bb; /* if 1, dtor frees bb; otherwise it's owned by a swap chain */
    UINT format;  /* DXGI_FORMAT_B8G8R8A8_UNORM = 87 by default */
} ID3D11Texture2DImpl;

struct ID3D11Texture2DVtbl
{
    HRESULT (*QueryInterface)(ID3D11Texture2DImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3D11Texture2DImpl*);
    ULONG (*Release)(ID3D11Texture2DImpl*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetType)(ID3D11Texture2DImpl*, UINT* type);
    void (*SetEvictionPriority)(ID3D11Texture2DImpl*, UINT);
    UINT (*GetEvictionPriority)(ID3D11Texture2DImpl*);
    void (*GetDesc)(ID3D11Texture2DImpl*, void* desc);
};

static HRESULT tx_QueryInterface(ID3D11Texture2DImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11Resource) ||
        dx_guid_eq(riid, &kIID_ID3D11Texture2D))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG tx_AddRef(ID3D11Texture2DImpl* self)
{
    return ++self->refcount;
}
static ULONG tx_Release(ID3D11Texture2DImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->owns_bb && self->bb)
            d3d11_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static void tx_GetType(ID3D11Texture2DImpl* self, UINT* type)
{
    (void)self;
    if (type)
        *type = 3; /* D3D11_RESOURCE_DIMENSION_TEXTURE2D */
}
static UINT tx_GetEvictionPriority(ID3D11Texture2DImpl* self)
{
    (void)self;
    return 0;
}

/* D3D11_TEXTURE2D_DESC layout (44 bytes):
 *   UINT Width(0), Height(4), MipLevels(8), ArraySize(12),
 *   DXGI_FORMAT Format(16), DXGI_SAMPLE_DESC SampleDesc(20:Count, 24:Quality),
 *   D3D11_USAGE Usage(28), UINT BindFlags(32), CPUAccessFlags(36), MiscFlags(40). */
static void tx_GetDesc(ID3D11Texture2DImpl* self, void* desc)
{
    if (!desc)
        return;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 44);
    UINT w = self->bb ? self->bb->width : 0;
    UINT h = self->bb ? self->bb->height : 0;
    *(UINT*)(d + 0) = w;
    *(UINT*)(d + 4) = h;
    *(UINT*)(d + 8) = 1;             /* MipLevels */
    *(UINT*)(d + 12) = 1;            /* ArraySize */
    *(UINT*)(d + 16) = self->format; /* Format */
    *(UINT*)(d + 20) = 1;            /* SampleCount */
    *(UINT*)(d + 28) = 0;            /* Usage = D3D11_USAGE_DEFAULT */
    *(UINT*)(d + 32) = 0x20;         /* BindFlags = D3D11_BIND_RENDER_TARGET */
}

static const ID3D11Texture2DVtbl g_tx_vtbl = {
    tx_QueryInterface,
    tx_AddRef,
    tx_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    tx_GetType,
    (void (*)(ID3D11Texture2DImpl*, UINT))DX_VSTUB,
    tx_GetEvictionPriority,
    tx_GetDesc,
};

static ID3D11Texture2DImpl* tex_wrap(DxBackBuffer* bb, BOOL owns)
{
    ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)dx_heap_alloc(sizeof(*t));
    if (!t)
        return NULL;
    dx_memzero(t, sizeof(*t));
    t->lpVtbl = &g_tx_vtbl;
    t->refcount = 1;
    t->bb = bb;
    t->owns_bb = owns;
    t->format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    return t;
}

/* ---------------------------------------------------------------- *
 * ID3D11RenderTargetView                                           *
 * Vtable: IUnknown(3) + DeviceChild(1) + View(1=GetResource) + RTV(1=GetDesc) */
/* ---------------------------------------------------------------- */

typedef struct ID3D11RTVImpl
{
    const ID3D11RTVVtbl* lpVtbl;
    ULONG refcount;
    ID3D11Texture2DImpl* tex;
} ID3D11RTVImpl;

struct ID3D11RTVVtbl
{
    HRESULT (*QueryInterface)(ID3D11RTVImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3D11RTVImpl*);
    ULONG (*Release)(ID3D11RTVImpl*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetResource)(ID3D11RTVImpl*, void** out);
    void (*GetDesc)(ID3D11RTVImpl*, void* desc);
};

static HRESULT rtv_QueryInterface(ID3D11RTVImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11View) ||
        dx_guid_eq(riid, &kIID_ID3D11RenderTargetView))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG rtv_AddRef(ID3D11RTVImpl* self)
{
    return ++self->refcount;
}
static ULONG rtv_Release(ID3D11RTVImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->tex)
            tx_Release(self->tex);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void rtv_GetResource(ID3D11RTVImpl* self, void** out)
{
    if (!out)
        return;
    if (self->tex)
        tx_AddRef(self->tex);
    *out = self->tex;
}
static void rtv_GetDesc(ID3D11RTVImpl* self, void* desc)
{
    if (!desc)
        return;
    /* D3D11_RENDER_TARGET_VIEW_DESC = 24 bytes; first 8 bytes are
     * Format + ViewDimension. */
    dx_memzero(desc, 24);
    *(UINT*)((BYTE*)desc + 0) = self->tex ? self->tex->format : 87;
    *(UINT*)((BYTE*)desc + 4) = 4; /* D3D11_RTV_DIMENSION_TEXTURE2D */
}

static const ID3D11RTVVtbl g_rtv_vtbl = {
    rtv_QueryInterface, rtv_AddRef, rtv_Release, DX_HSTUB, DX_HSTUB, DX_HSTUB, DX_HSTUB, rtv_GetResource, rtv_GetDesc,
};

static ID3D11RTVImpl* rtv_alloc(ID3D11Texture2DImpl* tex)
{
    ID3D11RTVImpl* r = (ID3D11RTVImpl*)dx_heap_alloc(sizeof(*r));
    if (!r)
        return NULL;
    dx_memzero(r, sizeof(*r));
    r->lpVtbl = &g_rtv_vtbl;
    r->refcount = 1;
    r->tex = tex;
    if (tex)
        tx_AddRef(tex);
    return r;
}

/* ---------------------------------------------------------------- *
 * IDXGISwapChain (D3D11-internal copy — same vtable layout as the *
 * one in dxgi.dll). Owns a DxBackBuffer and an ID3D11Texture2D    *
 * wrapping it; GetBuffer hands the texture back to the caller.    *
 * ---------------------------------------------------------------- */

typedef struct D3D11SwapChainImpl
{
    const D3D11SwapChainVtbl* lpVtbl;
    ULONG refcount;
    DxBackBuffer* bb;          /* owned */
    ID3D11Texture2DImpl* back; /* lazily created on first GetBuffer */
} D3D11SwapChainImpl;

struct D3D11SwapChainVtbl
{
    HRESULT (*QueryInterface)(D3D11SwapChainImpl*, REFIID, void**);
    ULONG (*AddRef)(D3D11SwapChainImpl*);
    ULONG (*Release)(D3D11SwapChainImpl*);
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void* GetPrivateData;
    void* GetParent;
    void* GetDevice;
    HRESULT (*Present)(D3D11SwapChainImpl*, UINT sync, UINT flags);
    HRESULT (*GetBuffer)(D3D11SwapChainImpl*, UINT idx, REFIID riid, void** out);
    HRESULT (*SetFullscreenState)(D3D11SwapChainImpl*, BOOL, void*);
    HRESULT (*GetFullscreenState)(D3D11SwapChainImpl*, BOOL*, void**);
    HRESULT (*GetDesc)(D3D11SwapChainImpl*, void* desc);
    HRESULT (*ResizeBuffers)(D3D11SwapChainImpl*, UINT, UINT, UINT, DWORD, UINT);
    HRESULT (*ResizeTarget)(D3D11SwapChainImpl*, const void*);
    HRESULT (*GetContainingOutput)(D3D11SwapChainImpl*, void**);
    HRESULT (*GetFrameStatistics)(D3D11SwapChainImpl*, void*);
    HRESULT (*GetLastPresentCount)(D3D11SwapChainImpl*, UINT*);
};

static HRESULT d3d11sc_QueryInterface(D3D11SwapChainImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGISwapChain) ||
        dx_guid_eq(riid, &kIID_IDXGISwapChain1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG d3d11sc_AddRef(D3D11SwapChainImpl* self)
{
    return ++self->refcount;
}
static ULONG d3d11sc_Release(D3D11SwapChainImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->back)
            tx_Release(self->back);
        else if (self->bb)
            d3d11_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT d3d11sc_Present(D3D11SwapChainImpl* self, UINT sync, UINT flags)
{
    (void)sync;
    (void)flags;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG; /* swap chain not bound to a back buffer */
    dx_gfx_trace(1);
    /* Vulkan path: submit the frame's recorded tape so the kernel
     * rasterizer paints the image backing, then sync it into the
     * user-visible pixels the BitBlt below pushes. The next frame's
     * first Clear lazily re-opens the command buffer. */
    d3d11_vk_flush_and_sync(self->bb);
    dx_bb_present(self->bb);
    return DX_S_OK;
}
static HRESULT d3d11sc_GetBuffer(D3D11SwapChainImpl* self, UINT idx, REFIID riid, void** out)
{
    (void)idx;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    if (!self->back)
    {
        self->back = tex_wrap(self->bb, /*owns_bb=*/1);
        if (!self->back)
        {
            *out = NULL;
            return DX_E_OUTOFMEMORY;
        }
    }
    tx_AddRef(self->back);
    *out = self->back;
    return DX_S_OK;
}
static HRESULT d3d11sc_GetDesc(D3D11SwapChainImpl* self, void* desc)
{
    if (desc)
    {
        BYTE* d = (BYTE*)desc;
        dx_memzero(d, 120);
        if (self && self->bb)
        {
            *(UINT*)(d + 0) = self->bb->width;
            *(UINT*)(d + 4) = self->bb->height;
            *(UINT*)(d + 16) = 87; /* B8G8R8A8_UNORM */
            *(UINT*)(d + 28) = 1;  /* SampleCount */
            *(UINT*)(d + 36) = 0x20;
            *(UINT*)(d + 40) = 2;
            *(HWND*)(d + 48) = self->bb->hwnd;
            *(BOOL*)(d + 56) = 1;
        }
    }
    return DX_S_OK;
}
static HRESULT d3d11sc_ResizeBuffers(D3D11SwapChainImpl* self, UINT bufs, UINT w, UINT h, DWORD fmt, UINT flags)
{
    (void)bufs;
    (void)fmt;
    (void)flags;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG;
    HWND hwnd = self->bb->hwnd;
    if (w == 0 || h == 0)
    {
        DxRect r;
        dx_memzero(&r, sizeof(r));
        if (hwnd && dx_win_get_rect(hwnd, &r))
        {
            if (r.right > r.left)
                w = (UINT)(r.right - r.left);
            if (r.bottom > r.top)
                h = (UINT)(r.bottom - r.top);
        }
        if (w == 0)
            w = self->bb->width;
        if (h == 0)
            h = self->bb->height;
    }
    /* If a back-buffer texture has been handed out, the caller may
     * still hold refs; tell them to release first. */
    if (self->back)
        return DXGI_ERROR_INVALID_CALL;
    d3d11_bb_destroy(self->bb);
    self->bb = dx_bb_create(hwnd, w, h);
    if (self->bb)
        d3d11_vk_try_attach(self->bb); /* re-attach at the new extent */
    return self->bb ? DX_S_OK : DX_E_OUTOFMEMORY;
}

static const D3D11SwapChainVtbl g_d3d11sc_vtbl = {
    d3d11sc_QueryInterface,
    d3d11sc_AddRef,
    d3d11sc_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    d3d11sc_Present,
    d3d11sc_GetBuffer,
    (HRESULT(*)(D3D11SwapChainImpl*, BOOL, void*))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, BOOL*, void**))DX_HSTUB,
    d3d11sc_GetDesc,
    d3d11sc_ResizeBuffers,
    (HRESULT(*)(D3D11SwapChainImpl*, const void*))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, void**))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, void*))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, UINT*))DX_HSTUB,
};

static D3D11SwapChainImpl* d3d11_swap_alloc(HWND hwnd, UINT w, UINT h)
{
    D3D11SwapChainImpl* s = (D3D11SwapChainImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = &g_d3d11sc_vtbl;
    s->refcount = 1;
    s->bb = dx_bb_create(hwnd, w ? w : 640, h ? h : 480);
    if (!s->bb)
    {
        dx_heap_free(s);
        return NULL;
    }
    /* Try the Vulkan back end: CreateInstance → EnumeratePhysical-
     * Devices → CreateDevice → GetDeviceQueue → AllocateMemory →
     * CreateImage → BindImageMemory → MapMemory → CreateCommandPool
     * → AllocateCommandBuffer → vertex staging buffer. On failure
     * the swap chain stays on the software rasterizer. */
    d3d11_vk_try_attach(s->bb);
    return s;
}

/* ---------------------------------------------------------------- *
 * ID3D11Buffer — vertex / index / constant buffer with backing     *
 * storage. The buffer's bytes live immediately after the COM head  *
 * so a single dx_heap_alloc owns both. CreateBuffer's optional     *
 * initial-data pointer (D3D11_SUBRESOURCE_DATA->pSysMem) is copied *
 * in at construction; UpdateSubresource paths write into the same  *
 * backing memory. Vtable layout:                                   *
 *   IUnknown(3) + ID3D11DeviceChild(4=GetDevice + 3 priv-data) +   *
 *   ID3D11Resource(3) + ID3D11Buffer(1=GetDesc). 12 slots.         *
 * ---------------------------------------------------------------- */

#define BUF_VTBL_SLOTS 12

static const DxGuid kIID_ID3D11Buffer = {0x48570b85, 0xd1ee, 0x4fcd, {0xa2, 0x50, 0xeb, 0x35, 0x07, 0x22, 0xb0, 0x37}};

typedef struct ID3D11BufferImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT bytes;
    UINT bind_flags;
    UINT cpu_access;
    /* Last map_type the caller passed to ctx_Map. Reset to 0 on
     * ctx_Unmap. Read back via DuetOS_D3D11_PeekBufferMapType so the
     * dx_demo can verify the dispatch picked the right path
     * (WRITE_DISCARD = 4, WRITE_NO_OVERWRITE = 5). */
    UINT last_map_type;
    BYTE storage[1]; /* `bytes` of payload follow the struct head */
} ID3D11BufferImpl;

static void* g_buf_vtbl[BUF_VTBL_SLOTS];

static HRESULT buf_QueryInterface(ID3D11BufferImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11Resource) ||
        dx_guid_eq(riid, &kIID_ID3D11Buffer))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG buf_AddRef(ID3D11BufferImpl* self)
{
    return ++self->refcount;
}
static ULONG buf_Release(ID3D11BufferImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void buf_GetType(ID3D11BufferImpl* self, UINT* type)
{
    (void)self;
    if (type)
        *type = 1; /* D3D11_RESOURCE_DIMENSION_BUFFER */
}
/* D3D11_BUFFER_DESC: ByteWidth(0), Usage(4), BindFlags(8),
 * CPUAccessFlags(12), MiscFlags(16), StructureByteStride(20). */
static void buf_GetDesc(ID3D11BufferImpl* self, void* desc)
{
    if (!desc)
        return;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 24);
    *(UINT*)(d + 0) = self->bytes;
    *(UINT*)(d + 8) = self->bind_flags;
    *(UINT*)(d + 12) = self->cpu_access;
}

static void buf_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < BUF_VTBL_SLOTS; ++i)
        g_buf_vtbl[i] = DX_HSTUB;
    g_buf_vtbl[0] = (void*)buf_QueryInterface;
    g_buf_vtbl[1] = (void*)buf_AddRef;
    g_buf_vtbl[2] = (void*)buf_Release;
    g_buf_vtbl[7] = (void*)buf_GetType; /* ID3D11Resource::GetType */
    g_buf_vtbl[10] = (void*)DX_VSTUB;   /* SetEvictionPriority */
    g_buf_vtbl[11] = (void*)buf_GetDesc;
}

static ID3D11BufferImpl* buf_alloc(UINT bytes, UINT bind_flags, UINT cpu_access, const void* initial)
{
    buf_init_vtbl_once();
    if (bytes == 0)
        return NULL;
    ID3D11BufferImpl* b = (ID3D11BufferImpl*)dx_heap_alloc(sizeof(ID3D11BufferImpl) + bytes);
    if (!b)
        return NULL;
    dx_memzero(b, sizeof(ID3D11BufferImpl));
    b->lpVtbl = g_buf_vtbl;
    b->refcount = 1;
    b->bytes = bytes;
    b->bind_flags = bind_flags;
    b->cpu_access = cpu_access;
    if (initial)
        dx_memcpy(b->storage, initial, bytes);
    return b;
}

/* ---------------------------------------------------------------- *
 * ID3D11InputLayout — element descriptor table. Each element is    *
 * (semanticName, semanticIndex, format, inputSlot, alignedByteOff, *
 * inputSlotClass, instanceDataStepRate). v0 keeps just the offsets *
 * + format kind we need to decode positions and colours from a     *
 * vertex buffer:                                                   *
 *   - position_offset (0xFFFF = none) + position_slot              *
 *   - color_offset    (0xFFFF = none) + color_slot                 *
 *   - color_kind      (0 = R32G32B32A32_FLOAT, 1 = B8G8R8A8_UNORM, *
 *                      2 = R8G8B8A8_UNORM)                         *
 * Stride is stored on the buffer side via IASetVertexBuffers.      *
 * ---------------------------------------------------------------- */

#define IL_VTBL_SLOTS 7

static const DxGuid kIID_ID3D11InputLayout = {
    0xe4819ddc, 0x4cf0, 0x4025, {0xbd, 0x26, 0x5d, 0xe8, 0x2a, 0x3e, 0x07, 0xb7}};

typedef struct ID3D11InputLayoutImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT position_offset;
    UINT position_slot;
    UINT color_offset;
    UINT color_slot;
    UINT color_kind;
    UINT normal_offset;
    UINT normal_slot;
} ID3D11InputLayoutImpl;

static void* g_il_vtbl[IL_VTBL_SLOTS];

static HRESULT il_QueryInterface(ID3D11InputLayoutImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11InputLayout))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG il_AddRef(ID3D11InputLayoutImpl* self)
{
    return ++self->refcount;
}
static ULONG il_Release(ID3D11InputLayoutImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void il_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < IL_VTBL_SLOTS; ++i)
        g_il_vtbl[i] = DX_HSTUB;
    g_il_vtbl[0] = (void*)il_QueryInterface;
    g_il_vtbl[1] = (void*)il_AddRef;
    g_il_vtbl[2] = (void*)il_Release;
}

/* Compare the SemanticName field (an ASCIIZ pointer in the
 * D3D11_INPUT_ELEMENT_DESC) without pulling in <string.h>. */
static int il_name_eq(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *b)
    {
        char ca = *a++, cb = *b++;
        if (ca >= 'a' && ca <= 'z')
            ca = (char)(ca - 32);
        if (cb >= 'a' && cb <= 'z')
            cb = (char)(cb - 32);
        if (ca != cb)
            return 0;
    }
    return *a == *b;
}

/* D3D11_INPUT_ELEMENT_DESC layout (32 bytes on x86_64):
 *   const char* SemanticName        (8)
 *   UINT SemanticIndex              (4)
 *   DXGI_FORMAT Format              (4)
 *   UINT InputSlot                  (4)
 *   UINT AlignedByteOffset          (4)
 *   D3D11_INPUT_CLASSIFICATION Cls  (4)
 *   UINT InstanceDataStepRate       (4) — pads to 32 with align(8). */
static ID3D11InputLayoutImpl* il_alloc_from_desc(const void* descs, UINT n)
{
    il_init_vtbl_once();
    ID3D11InputLayoutImpl* il = (ID3D11InputLayoutImpl*)dx_heap_alloc(sizeof(*il));
    if (!il)
        return NULL;
    dx_memzero(il, sizeof(*il));
    il->lpVtbl = g_il_vtbl;
    il->refcount = 1;
    il->position_offset = 0xFFFF;
    il->position_slot = 0;
    il->color_offset = 0xFFFF;
    il->color_slot = 0;
    il->color_kind = 0;
    il->normal_offset = 0xFFFF;
    il->normal_slot = 0;
    if (descs)
    {
        const BYTE* p = (const BYTE*)descs;
        for (UINT i = 0; i < n; ++i)
        {
            const BYTE* e = p + (SIZE_T)i * 32;
            const char* name = *(const char* const*)(e + 0);
            UINT format = *(const UINT*)(e + 12);
            UINT input_slot = *(const UINT*)(e + 16);
            UINT offset = *(const UINT*)(e + 20);
            if (il_name_eq(name, "POSITION") || il_name_eq(name, "SV_POSITION"))
            {
                il->position_offset = offset;
                il->position_slot = input_slot;
            }
            else if (il_name_eq(name, "COLOR") || il_name_eq(name, "COLOUR"))
            {
                il->color_offset = offset;
                il->color_slot = input_slot;
                /* DXGI_FORMAT: 2 = R32G32B32A32_FLOAT, 28 = R8G8B8A8_UNORM,
                 * 87 = B8G8R8A8_UNORM. */
                if (format == 2)
                    il->color_kind = 0;
                else if (format == 87)
                    il->color_kind = 1;
                else
                    il->color_kind = 2;
            }
            else if (il_name_eq(name, "NORMAL"))
            {
                il->normal_offset = offset;
                il->normal_slot = input_slot;
            }
        }
    }
    return il;
}

/* ---------------------------------------------------------------- *
 * ID3D11VertexShader / ID3D11PixelShader — opaque shader handles.  *
 * v0 doesn't compile or run HLSL; we keep a single tag value so    *
 * callers can swap shaders and the bound shader pointer flows      *
 * through to Draw* (where it's currently ignored). 7 slot vtable.  *
 * ---------------------------------------------------------------- */

#define SHADER_VTBL_SLOTS 7

static const DxGuid kIID_ID3D11VertexShader = {
    0x3b301d64, 0xd678, 0x4289, {0x88, 0x97, 0x22, 0xf8, 0x92, 0x8b, 0x72, 0xf3}};
static const DxGuid kIID_ID3D11PixelShader = {
    0xea82e40d, 0x51dc, 0x4f33, {0x93, 0xd4, 0xdb, 0x7c, 0x91, 0x25, 0xae, 0x8c}};

typedef struct ID3D11ShaderImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT kind; /* 0 = VS, 1 = PS */
} ID3D11ShaderImpl;

static void* g_vs_vtbl[SHADER_VTBL_SLOTS];
static void* g_ps_vtbl[SHADER_VTBL_SLOTS];

static HRESULT shader_QueryInterface(ID3D11ShaderImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || (self->kind == 0 && dx_guid_eq(riid, &kIID_ID3D11VertexShader)) ||
        (self->kind == 1 && dx_guid_eq(riid, &kIID_ID3D11PixelShader)))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG shader_AddRef(ID3D11ShaderImpl* self)
{
    return ++self->refcount;
}
static ULONG shader_Release(ID3D11ShaderImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void shader_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < SHADER_VTBL_SLOTS; ++i)
    {
        g_vs_vtbl[i] = DX_HSTUB;
        g_ps_vtbl[i] = DX_HSTUB;
    }
    g_vs_vtbl[0] = (void*)shader_QueryInterface;
    g_vs_vtbl[1] = (void*)shader_AddRef;
    g_vs_vtbl[2] = (void*)shader_Release;
    g_ps_vtbl[0] = (void*)shader_QueryInterface;
    g_ps_vtbl[1] = (void*)shader_AddRef;
    g_ps_vtbl[2] = (void*)shader_Release;
}

static ID3D11ShaderImpl* shader_alloc(UINT kind)
{
    shader_init_vtbl_once();
    ID3D11ShaderImpl* s = (ID3D11ShaderImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = (kind == 0) ? g_vs_vtbl : g_ps_vtbl;
    s->refcount = 1;
    s->kind = kind;
    return s;
}

/* ---------------------------------------------------------------- *
 * Pipeline state objects — RasterizerState / BlendState /          *
 * DepthStencilState / SamplerState. Opaque handles with refcounts; *
 * v0 stores no state since none of it changes the pure-software    *
 * raster path's behaviour. The COM shape is required so callers    *
 * can RSSetState(rs); rs->Release() without crashing.              *
 * ---------------------------------------------------------------- */

#define D11_STATE_VTBL_SLOTS 7

static const DxGuid kIID_ID3D11RasterizerState = {
    0x9bb4ab81, 0xab1a, 0x4d8f, {0xb5, 0x06, 0xfc, 0x04, 0x20, 0x0b, 0x6e, 0xe7}};
static const DxGuid kIID_ID3D11BlendState = {
    0x75b68faa, 0x347d, 0x4159, {0x8f, 0x45, 0xa0, 0x64, 0x0f, 0x01, 0xcd, 0x9a}};
static const DxGuid kIID_ID3D11DepthStencilState = {
    0x03823efb, 0x8d8f, 0x4e1c, {0x9a, 0xa2, 0xf6, 0x4b, 0xb2, 0xcb, 0xfd, 0xf1}};
static const DxGuid kIID_ID3D11SamplerState = {
    0xda6fea51, 0x564c, 0x4487, {0x98, 0x10, 0xf0, 0xd0, 0xf9, 0xb4, 0xe3, 0xa5}};

typedef struct ID3D11StateImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT kind; /* 0 = RS, 1 = BS, 2 = DSS, 3 = SS */
} ID3D11StateImpl;

static void* g_state_vtbl[D11_STATE_VTBL_SLOTS];

static HRESULT state_QueryInterface(ID3D11StateImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || (self->kind == 0 && dx_guid_eq(riid, &kIID_ID3D11RasterizerState)) ||
        (self->kind == 1 && dx_guid_eq(riid, &kIID_ID3D11BlendState)) ||
        (self->kind == 2 && dx_guid_eq(riid, &kIID_ID3D11DepthStencilState)) ||
        (self->kind == 3 && dx_guid_eq(riid, &kIID_ID3D11SamplerState)))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG state_AddRef(ID3D11StateImpl* self)
{
    return ++self->refcount;
}
static ULONG state_Release(ID3D11StateImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void state_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D11_STATE_VTBL_SLOTS; ++i)
        g_state_vtbl[i] = DX_HSTUB;
    g_state_vtbl[0] = (void*)state_QueryInterface;
    g_state_vtbl[1] = (void*)state_AddRef;
    g_state_vtbl[2] = (void*)state_Release;
}

static ID3D11StateImpl* state_alloc(UINT kind)
{
    state_init_vtbl_once();
    ID3D11StateImpl* s = (ID3D11StateImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = g_state_vtbl;
    s->refcount = 1;
    s->kind = kind;
    return s;
}

/* ---------------------------------------------------------------- *
 * ID3D11DeviceContext                                              *
 *                                                                  *
 * Vtable layout: IUnknown(3) + DeviceChild(GetDevice,GetPrivate*)  *
 * + DeviceContext(108 methods). We implement enough that a clear  *
 * + present pipeline works:                                        *
 *   slot 50: ClearRenderTargetView                                 *
 *   slot 33: OMSetRenderTargets                                    *
 *   slot 44: RSSetViewports                                        *
 *   slot 51: ClearDepthStencilView (no-op success)                 *
 *   slot 110: Flush                                                *
 *                                                                  *
 * v0.1 adds a minimal vertex-buffer / draw path:                   *
 *   slot  9: PSSetShader                                           *
 *   slot 11: VSSetShader                                           *
 *   slot 12: DrawIndexed                                           *
 *   slot 13: Draw                                                  *
 *   slot 14: Map / 15: Unmap (write-discard on a buffer)           *
 *   slot 17: IASetInputLayout                                      *
 *   slot 18: IASetVertexBuffers                                    *
 *   slot 19: IASetIndexBuffer                                      *
 *   slot 20: DrawIndexedInstanced                                  *
 *   slot 21: DrawInstanced                                         *
 *   slot 24: IASetPrimitiveTopology                                *
 *   slot 35: OMSetBlendState   (no-op success)                     *
 *   slot 36: OMSetDepthStencilState (no-op success)                *
 *   slot 43: RSSetState        (no-op success)                     *
 *   slot 45: RSSetScissorRects (no-op success)                     *
 *   slot 48: UpdateSubresource (write into an ID3D11Buffer)        *
 * Other slots → DX_HSTUB / DX_VSTUB.                                *
 * ---------------------------------------------------------------- */

#define CTX_VTBL_SLOTS 144 /* matches ID3D11DeviceContext1 size */

struct ID3D11ContextImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    ID3D11RTVImpl* current_rtv;

    /* Pipeline state — set by IASet* / VSSetShader / RSSetViewports
     * and consumed by Draw / DrawIndexed. Refcounts on bound objects
     * are NOT taken; the caller is required to keep the resource
     * alive for the duration of the draw. (Real D3D11 does the same;
     * the device-context binding is "weak.") */
    ID3D11InputLayoutImpl* current_il;
    ID3D11ShaderImpl* current_vs;
    ID3D11ShaderImpl* current_ps;
    /* Per-slot vertex-buffer bindings. D3D11 hard caps at 32 slots
     * (D3D11_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT); we keep the same
     * cap so apps that bind the spec-max don't silently truncate.
     * Slots not bound stay NULL/0 and the input layout's
     * position_slot / color_slot fields say which slot a given
     * element lives in (default 0 if the element didn't specify). */
    ID3D11BufferImpl* current_vb[32];
    UINT current_vb_stride[32];
    UINT current_vb_offset[32];
    ID3D11BufferImpl* current_ib;
    UINT current_ib_offset;
    UINT current_ib_format; /* DXGI_FORMAT_R16_UINT = 57, R32_UINT = 42 */
    UINT current_topology;  /* D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST = 4, STRIP = 5 */

    /* Viewport from RSSetViewports — used by the rasterizer to map
     * NDC to pixels. Default to a sentinel so the first Draw before
     * RSSetViewports falls back to the back-buffer extents. */
    int viewport_x, viewport_y, viewport_w, viewport_h;

    /* Shader constant buffers (D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT = 14). */
    ID3D11BufferImpl* vs_cb[14];
    ID3D11BufferImpl* ps_cb[14];
    BOOL has_drawn_since_clear;
};

static HRESULT ctx_QueryInterface(ID3D11ContextImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11DeviceContext) ||
        dx_guid_eq(riid, &kIID_ID3D11DeviceContext1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG ctx_AddRef(ID3D11ContextImpl* self)
{
    return ++self->refcount;
}
static ULONG ctx_Release(ID3D11ContextImpl* self)
{
    if (self->refcount == 0)
        return 0;
    if (--self->refcount == 0)
    {
        if (self->current_rtv)
            rtv_Release(self->current_rtv);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

/* ClearRenderTargetView(rtv, const float color[4]) — slot index
 * matches ID3D11DeviceContext::ClearRenderTargetView at vtbl[50]. */
static void ctx_ClearRenderTargetView(ID3D11ContextImpl* self, ID3D11RTVImpl* rtv, const float color[4])
{
    if (!rtv || !rtv->tex || !rtv->tex->bb || !color)
        return;
    DxBackBuffer* bb = rtv->tex->bb;
    if (self && self->has_drawn_since_clear && bb->depth)
        dx_bb_clear_depth(bb, 1.0f);
    if (self)
        self->has_drawn_since_clear = 0;
    if (bb == g_d3d11_vk_bb && g_d3d11_vk.active)
    {
        /* Vulkan path: record CmdClearColorImage into the frame's
         * command buffer (opened lazily here — one cb per frame,
         * submitted at Present). Pack the float color exactly like
         * vulkan-1.dll's vkCmdClearColorImage thunk: clamp, scale
         * to 0..255, R<<16 G<<8 B A<<24. */
        DWORD argb = 0;
        for (int i = 0; i < 4; ++i)
        {
            float c = color[i];
            if (c < 0.f)
                c = 0.f;
            else if (c > 1.f)
                c = 1.f;
            DWORD q = (DWORD)(c * 255.f);
            if (q > 255)
                q = 255;
            const int sh = (i == 0) ? 16 : (i == 1) ? 8 : (i == 2) ? 0 : 24;
            argb |= (q << sh);
        }
        if (dx_vk_record_clear(&g_d3d11_vk, argb))
            return;
        /* Record failed (tape full / kernel resource pressure):
         * land what's recorded so ordering holds, then take the
         * software clear on top. */
        static int g_logged_clear_fallback = 0;
        if (!g_logged_clear_fallback)
        {
            g_logged_clear_fallback = 1;
            dx_dbg("[d3d11] vk clear record failed; software fallback");
        }
        d3d11_vk_flush_and_sync(bb);
    }
    dx_bb_clear_rgba(bb, color[0], color[1], color[2], color[3]);
}

/* ClearDepthStencilView(dsv, flags, depth, stencil) — slot 53. */
static void ctx_ClearDepthStencilView(ID3D11ContextImpl* self, void* dsv, UINT flags, float depth_val, BYTE stencil)
{
    (void)dsv;
    (void)stencil;
    if (!self)
        return;
    if ((flags & 1u) && self->current_rtv && self->current_rtv->tex && self->current_rtv->tex->bb)
        dx_bb_clear_depth(self->current_rtv->tex->bb, depth_val);
    self->has_drawn_since_clear = 0;
}

/* VSSetConstantBuffers / PSSetConstantBuffers — slots 7 / 16. */
static void ctx_VSSetConstantBuffers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11BufferImpl* const* buffers)
{
    if (!self || n == 0)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 14)
            break;
        ID3D11BufferImpl* b = buffers ? buffers[i] : NULL;
        self->vs_cb[s] = (b && b->lpVtbl == g_buf_vtbl) ? b : NULL;
    }
}

static void ctx_PSSetConstantBuffers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11BufferImpl* const* buffers)
{
    if (!self || n == 0)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 14)
            break;
        ID3D11BufferImpl* b = buffers ? buffers[i] : NULL;
        self->ps_cb[s] = (b && b->lpVtbl == g_buf_vtbl) ? b : NULL;
    }
}

/* OMSetRenderTargets(numRTVs, ppRTV, pDSV) — slot 33. */
static void ctx_OMSetRenderTargets(ID3D11ContextImpl* self, UINT n, ID3D11RTVImpl* const* rtvs, void* dsv)
{
    (void)dsv;
    if (self->current_rtv)
    {
        rtv_Release(self->current_rtv);
        self->current_rtv = NULL;
    }
    if (n > 0 && rtvs && rtvs[0])
    {
        self->current_rtv = rtvs[0];
        rtv_AddRef(rtvs[0]);
    }
}

/* RSSetViewports(num, viewports) — slot 44. D3D11_VIEWPORT layout
 * (24 B): TopLeftX(0,f32), TopLeftY(4,f32), Width(8,f32), Height
 * (12,f32), MinDepth(16,f32), MaxDepth(20,f32). */
static void ctx_RSSetViewports(ID3D11ContextImpl* self, UINT n, const void* vp)
{
    if (!self || n == 0 || !vp)
        return;
    const float* v = (const float*)vp;
    self->viewport_x = (int)v[0];
    self->viewport_y = (int)v[1];
    self->viewport_w = (int)v[2];
    self->viewport_h = (int)v[3];
}

/* IASetInputLayout(layout) — slot 17. */
static void ctx_IASetInputLayout(ID3D11ContextImpl* self, ID3D11InputLayoutImpl* il)
{
    if (!self)
        return;
    self->current_il = (il && il->lpVtbl == g_il_vtbl) ? il : NULL;
}

/* IASetVertexBuffers(startSlot, numBuffers, ppVB, pStrides, pOffsets) — slot 18.
 * Walks `n` slots starting at `start_slot`, populating each one
 * independently so the input layout's per-element InputSlot can
 * pick the right buffer per attribute. Slots beyond the 32-slot
 * cap are silently ignored (matches the D3D11 spec's hard limit). */
static void ctx_IASetVertexBuffers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11BufferImpl* const* buffers,
                                   const UINT* strides, const UINT* offsets)
{
    if (!self || n == 0 || !buffers)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 32)
            break;
        ID3D11BufferImpl* b = buffers[i];
        self->current_vb[s] = (b && b->lpVtbl == g_buf_vtbl) ? b : NULL;
        self->current_vb_stride[s] = strides ? strides[i] : 0;
        self->current_vb_offset[s] = offsets ? offsets[i] : 0;
    }
}

/* IASetIndexBuffer(buffer, format, offset) — slot 19. */
static void ctx_IASetIndexBuffer(ID3D11ContextImpl* self, ID3D11BufferImpl* buffer, UINT format, UINT offset)
{
    if (!self)
        return;
    self->current_ib = (buffer && buffer->lpVtbl == g_buf_vtbl) ? buffer : NULL;
    self->current_ib_format = format;
    self->current_ib_offset = offset;
}

/* IASetPrimitiveTopology(topology) — slot 24. */
static void ctx_IASetPrimitiveTopology(ID3D11ContextImpl* self, UINT topology)
{
    if (self)
        self->current_topology = topology;
}

/* VSSetShader / PSSetShader — slots 11 / 9. The class-instance + count
 * params are ignored; D3D11 class-linkage isn't a v0 feature. */
static void ctx_VSSetShader(ID3D11ContextImpl* self, ID3D11ShaderImpl* shader, void* class_instances, UINT n)
{
    (void)class_instances;
    (void)n;
    if (!self)
        return;
    self->current_vs = (shader && shader->lpVtbl == g_vs_vtbl) ? shader : NULL;
}
static void ctx_PSSetShader(ID3D11ContextImpl* self, ID3D11ShaderImpl* shader, void* class_instances, UINT n)
{
    (void)class_instances;
    (void)n;
    if (!self)
        return;
    self->current_ps = (shader && shader->lpVtbl == g_ps_vtbl) ? shader : NULL;
}

static float d11_fabs(float x)
{
    return x < 0.0f ? -x : x;
}

static float d11_rsqrt(float x)
{
    if (x <= 1e-12f)
        return 1.0f;
    float half_x = 0.5f * x;
    UINT bits = 0;
    dx_memcpy(&bits, &x, 4);
    bits = 0x5f3759dfu - (bits >> 1);
    float y = 0.0f;
    dx_memcpy(&y, &bits, 4);
    y = y * (1.5f - half_x * y * y);
    y = y * (1.5f - half_x * y * y);
    return y;
}

static int d11_mat_is_nonzero(const DxMat4* m)
{
    float s = 0.0f;
    for (int i = 0; i < 16; ++i)
    {
        float a = d11_fabs(m->m[i]);
        if (!(a == a) || a > 1e12f)
            return 0;
        s += a;
    }
    return s > 1e-5f;
}

/* Heuristic to distinguish column-major (DirectXMath XMMatrixTranspose-uploaded)
 * from row-major 4x4 matrices in VS constant buffers. */
static int d11_mat_is_transposed(const DxMat4* m)
{
    float col3 = d11_fabs(m->m[3]) + d11_fabs(m->m[7]) + d11_fabs(m->m[11]);
    float row3 = d11_fabs(m->m[12]) + d11_fabs(m->m[13]) + d11_fabs(m->m[14]);
    /* Perspective matrix check: transposed has m[14]==+/-1 and m[15]==0 while
     * row-major has m[11]==+/-1 and m[15]==0. */
    if (d11_fabs(m->m[15]) < 1e-4f)
    {
        if (d11_fabs(d11_fabs(m->m[14]) - 1.0f) < 1e-3f && d11_fabs(m->m[12]) < 1e-3f && d11_fabs(m->m[13]) < 1e-3f)
            return 1;
        if (d11_fabs(d11_fabs(m->m[11]) - 1.0f) < 1e-3f && d11_fabs(m->m[3]) < 1e-3f && d11_fabs(m->m[7]) < 1e-3f)
            return 0;
    }
    if (col3 > row3 + 1e-4f)
        return 1;
    if (row3 > col3 + 1e-4f)
        return 0;
    return 1; /* DirectXMath + HLSL default column-major packing */
}

/* Locate the first bound VS constant buffer containing valid transform matrices. */
static ID3D11BufferImpl* ctx_find_vs_cb(ID3D11ContextImpl* self)
{
    if (!self)
        return NULL;
    for (UINT i = 0; i < 14; ++i)
    {
        ID3D11BufferImpl* cb = self->vs_cb[i];
        if (!cb || cb->bytes < 64)
            continue;
        DxMat4 m0;
        dx_memcpy(&m0, cb->storage, 64);
        if (d11_mat_is_nonzero(&m0))
            return cb;
    }
    return NULL;
}

/* Pull (x, y, z) screen-space + colour from a vertex via the bound input layout
 * + per-slot vertex buffers, applying VS constant-buffer 3D transforms and
 * directional normal shading when a VS matrix cbuffer is bound. */
static int ctx_read_vertex_ex(ID3D11ContextImpl* self, UINT idx, ID3D11BufferImpl* vs_cb, int* out_x, int* out_y,
                              float* out_z, DWORD* out_color)
{
    if (!self || !self->current_il)
        return 0;
    if (self->current_il->position_offset == 0xFFFF)
        return 0;
    UINT pos_slot = self->current_il->position_slot;
    if (pos_slot >= 32)
        return 0;
    ID3D11BufferImpl* pos_vb = self->current_vb[pos_slot];
    UINT pos_stride = self->current_vb_stride[pos_slot];
    UINT pos_base_off = self->current_vb_offset[pos_slot];
    if (!pos_vb || pos_stride == 0)
        return 0;
    SIZE_T pos_off = (SIZE_T)pos_base_off + (SIZE_T)idx * pos_stride + self->current_il->position_offset;
    if (pos_off + 12 > pos_vb->bytes)
        return 0;
    float xyz[3];
    dx_memcpy(xyz, pos_vb->storage + pos_off, 12);
    DxVec4 clip;
    clip.x = xyz[0];
    clip.y = xyz[1];
    clip.z = xyz[2];
    clip.w = 1.0f;

    DxMat4 world_m = dxr_mat_identity();
    int world_transposed = 1;
    int has_world = 0;

    if (vs_cb)
    {
        if (vs_cb->bytes >= 192)
        {
            DxMat4 m0, m1, m2;
            dx_memcpy(&m0, vs_cb->storage + 0, 64);
            dx_memcpy(&m1, vs_cb->storage + 64, 64);
            dx_memcpy(&m2, vs_cb->storage + 128, 64);
            if (d11_mat_is_nonzero(&m0) && d11_mat_is_nonzero(&m1) && d11_mat_is_nonzero(&m2))
            {
                int t0 = d11_mat_is_transposed(&m0);
                int t1 = d11_mat_is_transposed(&m1);
                int t2 = d11_mat_is_transposed(&m2);
                world_m = m0;
                world_transposed = t0;
                has_world = 1;
                DxVec4 wp = t0 ? dxr_vec_mul_mat_col(&clip, &m0) : dxr_vec_mul_mat(&clip, &m0);
                DxVec4 vp = t1 ? dxr_vec_mul_mat_col(&wp, &m1) : dxr_vec_mul_mat(&wp, &m1);
                clip = t2 ? dxr_vec_mul_mat_col(&vp, &m2) : dxr_vec_mul_mat(&vp, &m2);
            }
            else
            {
                int t0 = d11_mat_is_transposed(&m0);
                clip = t0 ? dxr_vec_mul_mat_col(&clip, &m0) : dxr_vec_mul_mat(&clip, &m0);
            }
        }
        else if (vs_cb->bytes >= 64)
        {
            DxMat4 m0;
            dx_memcpy(&m0, vs_cb->storage + 0, 64);
            int t0 = d11_mat_is_transposed(&m0);
            clip = t0 ? dxr_vec_mul_mat_col(&clip, &m0) : dxr_vec_mul_mat(&clip, &m0);
        }
    }

    int vp_x = self->viewport_x, vp_y = self->viewport_y;
    int vp_w = self->viewport_w, vp_h = self->viewport_h;
    if (vp_w <= 0 || vp_h <= 0)
    {
        /* No viewport set — fall back to the back buffer's full
         * extent so a Clear-then-Draw smoke test still hits visible
         * pixels. */
        DxBackBuffer* bb = self->current_rtv && self->current_rtv->tex ? self->current_rtv->tex->bb : NULL;
        if (!bb)
            return 0;
        vp_x = 0;
        vp_y = 0;
        vp_w = (int)bb->width;
        vp_h = (int)bb->height;
    }
    if (vs_cb)
    {
        if (!dxr_project_z(&clip, vp_x, vp_y, vp_w, vp_h, out_x, out_y, out_z))
            return 0;
    }
    else
    {
        if (!dxr_project(&clip, vp_x, vp_y, vp_w, vp_h, out_x, out_y))
            return 0;
        if (out_z)
            *out_z = 0.5f;
    }
    if (out_color)
    {
        if (self->current_il->color_offset != 0xFFFF)
        {
            UINT col_slot = self->current_il->color_slot;
            ID3D11BufferImpl* col_vb = (col_slot < 32) ? self->current_vb[col_slot] : NULL;
            UINT col_stride = (col_slot < 32) ? self->current_vb_stride[col_slot] : 0;
            UINT col_base_off = (col_slot < 32) ? self->current_vb_offset[col_slot] : 0;
            SIZE_T col_off = (SIZE_T)col_base_off + (SIZE_T)idx * col_stride + self->current_il->color_offset;
            if (!col_vb || col_stride == 0)
            {
                *out_color = 0xFFFFFFFFu;
            }
            else if (self->current_il->color_kind == 0 && col_off + 16 <= col_vb->bytes)
            {
                float c[4];
                dx_memcpy(c, col_vb->storage + col_off, 16);
                *out_color = dxr_pack_rgba(c[0], c[1], c[2], c[3]);
            }
            else if (col_off + 4 <= col_vb->bytes)
            {
                DWORD c;
                dx_memcpy(&c, col_vb->storage + col_off, 4);
                if (self->current_il->color_kind == 1)
                    *out_color = c; /* already BGRA */
                else
                {
                    /* RGBA8 → BGRA8 byte-swap. */
                    BYTE r = (BYTE)(c & 0xFF);
                    BYTE g = (BYTE)((c >> 8) & 0xFF);
                    BYTE b = (BYTE)((c >> 16) & 0xFF);
                    BYTE a = (BYTE)((c >> 24) & 0xFF);
                    *out_color = ((DWORD)a << 24) | ((DWORD)r << 16) | ((DWORD)g << 8) | (DWORD)b;
                }
            }
            else
            {
                *out_color = 0xFFFFFFFFu;
            }
        }
        else if (self->current_il->normal_offset != 0xFFFF)
        {
            UINT n_slot = self->current_il->normal_slot;
            ID3D11BufferImpl* n_vb = (n_slot < 32) ? self->current_vb[n_slot] : NULL;
            UINT n_stride = (n_slot < 32) ? self->current_vb_stride[n_slot] : 0;
            UINT n_base_off = (n_slot < 32) ? self->current_vb_offset[n_slot] : 0;
            SIZE_T n_off = (SIZE_T)n_base_off + (SIZE_T)idx * n_stride + self->current_il->normal_offset;
            if (n_vb && n_stride != 0 && n_off + 12 <= n_vb->bytes)
            {
                float nv[3];
                dx_memcpy(nv, n_vb->storage + n_off, 12);
                DxVec4 n4 = {nv[0], nv[1], nv[2], 0.0f};
                if (has_world)
                    n4 = world_transposed ? dxr_vec_mul_mat_col(&n4, &world_m) : dxr_vec_mul_mat(&n4, &world_m);
                float inv_len = d11_rsqrt(n4.x * n4.x + n4.y * n4.y + n4.z * n4.z);
                float nx = n4.x * inv_len;
                float ny = n4.y * inv_len;
                float nz = n4.z * inv_len;
                /* Directional key light + sky hemisphere shading for lit 3D meshes. */
                float ndotl = nx * 0.42f + ny * 0.72f - nz * 0.55f;
                if (ndotl < 0.0f)
                    ndotl = 0.0f;
                float shade = 0.25f + 0.75f * ndotl;
                float cr = shade * (0.72f + 0.18f * (nx * 0.5f + 0.5f));
                float cg = shade * (0.76f + 0.16f * (ny * 0.5f + 0.5f));
                float cb_ = shade * (0.82f + 0.14f * (-nz * 0.5f + 0.5f));
                *out_color = dxr_pack_rgba(cr, cg, cb_, 1.0f);
            }
            else
            {
                *out_color = 0xFFD8DCE4u;
            }
        }
        else
        {
            *out_color = 0xFFFFFFFFu; /* white */
        }
    }
    return 1;
}

/* Walk the bound IB and translate idx → vertex index, honouring the
 * 16/32-bit format and the buffer offset. base_vertex is added on
 * after the index lookup. Returns 0 on out-of-range. */
static int ctx_read_index(ID3D11ContextImpl* self, UINT idx, INT base_vertex, UINT* out_vertex_index)
{
    if (!self || !self->current_ib)
        return 0;
    ID3D11BufferImpl* ib = self->current_ib;
    UINT stride = (self->current_ib_format == 42) ? 4 : 2; /* R32_UINT vs R16_UINT */
    SIZE_T off = (SIZE_T)self->current_ib_offset + (SIZE_T)idx * stride;
    if (off + stride > ib->bytes)
        return 0;
    UINT v;
    if (stride == 4)
    {
        dx_memcpy(&v, ib->storage + off, 4);
    }
    else
    {
        WORD vw;
        dx_memcpy(&vw, ib->storage + off, 2);
        v = vw;
    }
    long long vi = (long long)v + (long long)base_vertex;
    if (vi < 0)
        return 0;
    if (out_vertex_index)
        *out_vertex_index = (UINT)vi;
    return 1;
}

/* ---------------------------------------------------------------- *
 * Vulkan draw batching                                             *
 *                                                                  *
 * One top-level Draw / DrawIndexed call becomes ONE kernel         *
 * CmdBindVertexBuffer + CmdDraw pair: every triangle the call      *
 * produces (lists, strips with corrected winding, expanded         *
 * indices) appends three 8-byte DuetOS v0 vertex records           *
 * {i16 x_px; i16 y_px; u32 argb} to the mapped staging buffer and  *
 * the commit records a TRIANGLELIST draw over the appended range.  *
 * ctx_read_vertex stays the single source of input-layout decode + *
 * NDC→pixel mapping for both back ends.                            *
 * ---------------------------------------------------------------- */

static int g_d3d11_vk_batch_on = 0;
static UINT g_d3d11_vk_batch_start = 0;

/* Decide whether the current Draw call records through the vk
 * backend. `vertex_records` is the upper bound of vertices the
 * call can append. Returns 0 → caller paints via dx_raster.h. */
static int d3d11_vk_batch_begin(ID3D11ContextImpl* self, UINT vertex_records, ID3D11BufferImpl* vs_cb)
{
    if (!g_d3d11_vk.active || vertex_records == 0)
        return 0;
    if (!self || !self->current_rtv || !self->current_rtv->tex || self->current_rtv->tex->bb != g_d3d11_vk_bb)
        return 0;
    /* 3D draws with VS transform constant buffers need Z-buffered software
     * rasterization; flush any prior Vulkan clear into bb->pixels first so
     * the 3D scene composites cleanly over the cleared background. */
    if (vs_cb)
    {
        d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        return 0;
    }
    if (!g_d3d11_vk.cb_open)
    {
        /* Documented v0 limit: a Draw before the frame's first
         * Clear has no open command buffer — that frame stays on
         * the software rasterizer. */
        static int g_logged_no_cb = 0;
        if (!g_logged_no_cb)
        {
            g_logged_no_cb = 1;
            dx_dbg("[d3d11] vk draw before clear; software path for this frame");
        }
        return 0;
    }
    if (g_d3d11_vk.vb_cursor + vertex_records * (UINT)sizeof(DxVkVertexV0) > DX_VK_VB_BYTES)
    {
        /* Staging full: submit what's recorded so far so ordering
         * is preserved, then let the software rasterizer take this
         * draw on top of the synced pixels. */
        static int g_logged_vb_full = 0;
        if (!g_logged_vb_full)
        {
            g_logged_vb_full = 1;
            dx_dbg("[d3d11] vk vertex staging full; software path for this draw");
        }
        d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        return 0;
    }
    g_d3d11_vk_batch_on = 1;
    g_d3d11_vk_batch_start = g_d3d11_vk.vb_cursor;
    return 1;
}

static void d3d11_vk_batch_vertex(int x, int y, DWORD argb)
{
    if (g_d3d11_vk.vb_cursor + (UINT)sizeof(DxVkVertexV0) > DX_VK_VB_BYTES)
        return; /* capacity pre-checked at batch_begin; belt and braces */
    if (x < -32768)
        x = -32768;
    else if (x > 32767)
        x = 32767;
    if (y < -32768)
        y = -32768;
    else if (y > 32767)
        y = 32767;
    DxVkVertexV0 v;
    v.x_px = (short)x;
    v.y_px = (short)y;
    v.argb = argb;
    dx_memcpy(g_d3d11_vk.vb_map + g_d3d11_vk.vb_cursor, &v, sizeof(v));
    g_d3d11_vk.vb_cursor += (UINT)sizeof(v);
}

static void d3d11_vk_batch_commit(void)
{
    if (!g_d3d11_vk_batch_on)
        return;
    g_d3d11_vk_batch_on = 0;
    const UINT count = (g_d3d11_vk.vb_cursor - g_d3d11_vk_batch_start) / (UINT)sizeof(DxVkVertexV0);
    if (count < 3)
    {
        g_d3d11_vk.vb_cursor = g_d3d11_vk_batch_start; /* nothing survived clipping */
        return;
    }
    if (!dx_vk_record_draw(&g_d3d11_vk, g_d3d11_vk_batch_start, count))
    {
        /* Tape full / record failure: drop this draw, keep the
         * frame's earlier ops intact. */
        static int g_logged_draw_record = 0;
        if (!g_logged_draw_record)
        {
            g_logged_draw_record = 1;
            dx_dbg("[d3d11] vk draw record failed; draw dropped");
        }
        g_d3d11_vk.vb_cursor = g_d3d11_vk_batch_start;
    }
}

/* Rasterize a single triangle from three vertex indices. */
static void ctx_emit_tri(ID3D11ContextImpl* self, ID3D11BufferImpl* vs_cb, UINT i0, UINT i1, UINT i2)
{
    int x0, y0, x1, y1, x2, y2;
    float z0 = 0.5f, z1 = 0.5f, z2 = 0.5f;
    DWORD c0, c1, c2;
    if (!ctx_read_vertex_ex(self, i0, vs_cb, &x0, &y0, &z0, &c0))
        return;
    if (!ctx_read_vertex_ex(self, i1, vs_cb, &x1, &y1, &z1, &c1))
        return;
    if (!ctx_read_vertex_ex(self, i2, vs_cb, &x2, &y2, &z2, &c2))
        return;
    if (!self->current_rtv || !self->current_rtv->tex || !self->current_rtv->tex->bb)
        return;
    if (g_d3d11_vk_batch_on)
    {
        /* Vulkan path: append the projected, colour-decoded
         * vertices for the kernel rasterizer. dx_raster.h must NOT
         * paint on this path. */
        d3d11_vk_batch_vertex(x0, y0, c0);
        d3d11_vk_batch_vertex(x1, y1, c1);
        d3d11_vk_batch_vertex(x2, y2, c2);
        return;
    }
    DxBackBuffer* bb = self->current_rtv->tex->bb;
    if (vs_cb)
    {
        dx_bb_ensure_depth(bb);
        dxr_shade_tri_z(bb, x0, y0, z0, x1, y1, z1, x2, y2, z2, c0, c1, c2, /*cull_backface=*/0);
    }
    else if (c0 == c1 && c1 == c2)
        dxr_fill_tri(bb, x0, y0, x1, y1, x2, y2, c0);
    else
        dxr_shade_tri(bb, x0, y0, x1, y1, x2, y2, c0, c1, c2);
}

/* Draw(VertexCount, StartVertexLocation) — slot 13. v0 supports
 * triangle list (topology 4) and triangle strip (topology 5). Other
 * topologies fall through to "draw nothing" — matches the contract
 * for "primitive class we haven't wired in." */
static void ctx_Draw(ID3D11ContextImpl* self, UINT count, UINT start)
{
    if (!self || count == 0)
        return;
    self->has_drawn_since_clear = 1;
    ID3D11BufferImpl* vs_cb = ctx_find_vs_cb(self);
    /* Vulkan path: the whole call batches into one kernel draw.
     * Strips expand to a triangle list below (same winding fix),
     * so both topologies ride the batch. */
    UINT vk_tris = 0;
    if (self->current_topology == 4)
        vk_tris = count / 3;
    else if (self->current_topology == 5 && count >= 3)
        vk_tris = count - 2;
    const int vk = d3d11_vk_batch_begin(self, vk_tris * 3, vs_cb);
    if (self->current_topology == 4)
    {
        UINT triangles = count / 3;
        for (UINT t = 0; t < triangles; ++t)
            ctx_emit_tri(self, vs_cb, start + t * 3, start + t * 3 + 1, start + t * 3 + 2);
    }
    else if (self->current_topology == 5)
    {
        /* triangle strip: alternating winding */
        if (count < 3)
        {
            if (vk)
                d3d11_vk_batch_commit();
            return;
        }
        for (UINT t = 0; t + 2 < count; ++t)
        {
            UINT a = start + t, b = start + t + 1, c = start + t + 2;
            if (t & 1)
            {
                UINT tmp = b;
                b = c;
                c = tmp;
            }
            ctx_emit_tri(self, vs_cb, a, b, c);
        }
    }
    if (vk)
        d3d11_vk_batch_commit();
}

/* DrawIndexed(IndexCount, StartIndexLocation, BaseVertexLocation) — slot 12. */
static void ctx_DrawIndexed(ID3D11ContextImpl* self, UINT count, UINT start, INT base_vertex)
{
    if (!self || count == 0)
        return;
    self->has_drawn_since_clear = 1;
    ID3D11BufferImpl* vs_cb = ctx_find_vs_cb(self);
    /* Vulkan path: indices are expanded in userland — each
     * ctx_emit_tri below resolves them through ctx_read_index /
     * ctx_read_vertex and appends linear v0 records, so the kernel
     * sees one plain triangle-list draw. */
    UINT vk_tris = 0;
    if (self->current_topology == 4)
        vk_tris = count / 3;
    else if (self->current_topology == 5 && count >= 3)
        vk_tris = count - 2;
    const int vk = d3d11_vk_batch_begin(self, vk_tris * 3, vs_cb);
    if (self->current_topology == 4)
    {
        UINT triangles = count / 3;
        for (UINT t = 0; t < triangles; ++t)
        {
            UINT a, b, c;
            if (!ctx_read_index(self, start + t * 3, base_vertex, &a))
                continue;
            if (!ctx_read_index(self, start + t * 3 + 1, base_vertex, &b))
                continue;
            if (!ctx_read_index(self, start + t * 3 + 2, base_vertex, &c))
                continue;
            ctx_emit_tri(self, vs_cb, a, b, c);
        }
    }
    else if (self->current_topology == 5)
    {
        if (count < 3)
        {
            if (vk)
                d3d11_vk_batch_commit();
            return;
        }
        for (UINT t = 0; t + 2 < count; ++t)
        {
            UINT a, b, c;
            if (!ctx_read_index(self, start + t, base_vertex, &a))
                continue;
            if (!ctx_read_index(self, start + t + 1, base_vertex, &b))
                continue;
            if (!ctx_read_index(self, start + t + 2, base_vertex, &c))
                continue;
            if (t & 1)
            {
                UINT tmp = b;
                b = c;
                c = tmp;
            }
            ctx_emit_tri(self, vs_cb, a, b, c);
        }
    }
    if (vk)
        d3d11_vk_batch_commit();
}

/* DrawInstanced / DrawIndexedInstanced — slots 21 / 20. Per-instance
 * data isn't read from a stream-1 vertex buffer; we replay the same
 * draw N times so apps that do an instanced clear-test still see
 * something. */
static void ctx_DrawInstanced(ID3D11ContextImpl* self, UINT vcount, UINT icount, UINT vstart, UINT istart)
{
    (void)istart;
    for (UINT i = 0; i < icount; ++i)
        ctx_Draw(self, vcount, vstart);
}
static void ctx_DrawIndexedInstanced(ID3D11ContextImpl* self, UINT icount, UINT instance_count, UINT istart,
                                     INT base_vertex, UINT inst_start)
{
    (void)inst_start;
    for (UINT i = 0; i < instance_count; ++i)
        ctx_DrawIndexed(self, icount, istart, base_vertex);
}

/* Map(resource, sub, mapType, flags, mapped) — slot 14.
 * mapType (D3D11_MAP):
 *   1 READ — buffer must have CPU_ACCESS_READ (we don't enforce it
 *           for textures since dx_demo reads back the back-buffer).
 *   2 WRITE — buffer must have CPU_ACCESS_WRITE.
 *   3 READ_WRITE — both flags required.
 *   4 WRITE_DISCARD — buffer must have CPU_ACCESS_WRITE; the
 *           contract is the caller will overwrite everything (the
 *           v0 software path returns the same storage; with no GPU
 *           there's no rename to do).
 *   5 WRITE_NO_OVERWRITE — buffer must have CPU_ACCESS_WRITE; the
 *           contract is the caller won't write any region the GPU
 *           is reading. ID3D11Texture2D rejects this with
 *           E_INVALIDARG to match real D3D11 (NO_OVERWRITE is only
 *           valid for vertex/index/constant buffers).
 *
 * Mapped layout (D3D11_MAPPED_SUBRESOURCE = 24 B):
 *   void* pData (8) | UINT RowPitch (4) | UINT DepthPitch (4). */
#define D3D11_MAP_READ 1u
#define D3D11_MAP_WRITE 2u
#define D3D11_MAP_READ_WRITE 3u
#define D3D11_MAP_WRITE_DISCARD 4u
#define D3D11_MAP_WRITE_NO_OVERWRITE 5u

static HRESULT ctx_Map(ID3D11ContextImpl* self, void* resource, UINT sub, UINT map_type, UINT flags, void* mapped)
{
    (void)self;
    (void)sub;
    (void)flags;
    if (!mapped)
        return DX_E_POINTER;
    BYTE* m = (BYTE*)mapped;
    dx_memzero(m, 24);
    if (!resource)
        return DX_E_INVALIDARG;
    if (map_type < D3D11_MAP_READ || map_type > D3D11_MAP_WRITE_NO_OVERWRITE)
        return DX_E_INVALIDARG;
    /* Sniff the vtable to decide buffer vs texture. lpVtbl is the
     * first 8 bytes of every COM impl in this DLL. */
    const void* vt = *(const void* const*)resource;
    if (vt == (const void*)g_buf_vtbl)
    {
        ID3D11BufferImpl* b = (ID3D11BufferImpl*)resource;
        b->last_map_type = map_type;
        *(void**)(m + 0) = b->storage;
        *(UINT*)(m + 8) = b->bytes;
        *(UINT*)(m + 12) = b->bytes;
        return DX_S_OK;
    }
    if (vt == (const void*)&g_tx_vtbl)
    {
        /* WRITE_NO_OVERWRITE is buffer-only per D3D11 spec —
         * texture mappings legitimately need a rename when the GPU
         * is reading, so the NO_OVERWRITE shortcut doesn't apply. */
        if (map_type == D3D11_MAP_WRITE_NO_OVERWRITE)
            return DX_E_INVALIDARG;
        ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)resource;
        if (!t->bb)
            return DX_E_INVALIDARG; /* texture is detached from a back-buffer surface */
        /* Vulkan path: CPU readback must see the recorded frame.
         * Submit the open tape and sync the kernel-painted backing
         * into bb->pixels before handing the pointer out (dx_demo
         * reads the back buffer without ever calling Present). */
        d3d11_vk_flush_and_sync(t->bb);
        *(void**)(m + 0) = t->bb->pixels;
        *(UINT*)(m + 8) = t->bb->pitch_bytes;
        *(UINT*)(m + 12) = t->bb->buffer_bytes;
        return DX_S_OK;
    }
    {
        DxTex2DBridge* br = (DxTex2DBridge*)resource;
        if (br->magic == DX_TEX2D_BRIDGE_MAGIC && br->bb && br->bb->magic == DX_BB_MAGIC)
        {
            if (map_type == D3D11_MAP_WRITE_NO_OVERWRITE)
                return DX_E_INVALIDARG;
            d3d11_vk_flush_and_sync(br->bb);
            *(void**)(m + 0) = br->bb->pixels;
            *(UINT*)(m + 8) = br->bb->pitch_bytes;
            *(UINT*)(m + 12) = br->bb->buffer_bytes;
            return DX_S_OK;
        }
    }
    return DX_E_INVALIDARG;
}
static void ctx_Unmap(ID3D11ContextImpl* self, void* resource, UINT sub)
{
    (void)self;
    (void)sub;
    if (!resource)
        return;
    /* Clear the buffer's last_map_type so a peek after Unmap reports
     * "not mapped" (0) rather than the stale state from the last
     * Map call. Textures don't track this. */
    const void* vt = *(const void* const*)resource;
    if (vt == (const void*)g_buf_vtbl)
        ((ID3D11BufferImpl*)resource)->last_map_type = 0;
}

/* UpdateSubresource(resource, sub, box, src, srcRowPitch, srcDepthPitch) — slot 48.
 * Only ID3D11Buffer is honoured; box is ignored (full overwrite). */
static void ctx_UpdateSubresource(ID3D11ContextImpl* self, void* resource, UINT sub, const void* box, const void* src,
                                  UINT row_pitch, UINT depth_pitch)
{
    (void)self;
    (void)sub;
    (void)box;
    (void)row_pitch;
    (void)depth_pitch;
    if (!resource || !src)
        return;
    const void* vt = *(const void* const*)resource;
    if (vt == (const void*)g_buf_vtbl)
    {
        ID3D11BufferImpl* b = (ID3D11BufferImpl*)resource;
        dx_memcpy(b->storage, src, b->bytes);
    }
}

/* Flush — slot 110. Software path: nothing to flush. */
static void ctx_Flush(ID3D11ContextImpl* self)
{
    (void)self;
}

/* GetType — slot 113: returns D3D11_DEVICE_CONTEXT_IMMEDIATE = 0. */
static UINT ctx_GetType(ID3D11ContextImpl* self)
{
    (void)self;
    return 0;
}

/* The MS x64 ABI lets us put the same `dx_stub_hresult` /
 * `dx_stub_void` pointer in any vtable slot since unused args are
 * just left in r8/r9/stack. We build the table with explicit
 * indices so the few slots we override land in the right place. */
static void* g_ctx_vtbl[CTX_VTBL_SLOTS];

static void ctx_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    /* Default: every slot returns E_NOTIMPL or void. ID3D11Device-
     * Context has a mix of return types; the HRESULT stub is the
     * safe default since callers handle E_NOTIMPL gracefully and
     * void-returning callers ignore rax. */
    for (int i = 0; i < CTX_VTBL_SLOTS; ++i)
        g_ctx_vtbl[i] = DX_VSTUB;
    g_ctx_vtbl[0] = (void*)ctx_QueryInterface;
    g_ctx_vtbl[1] = (void*)ctx_AddRef;
    g_ctx_vtbl[2] = (void*)ctx_Release;
    g_ctx_vtbl[7] = (void*)ctx_VSSetConstantBuffers;
    g_ctx_vtbl[9] = (void*)ctx_PSSetShader;
    g_ctx_vtbl[11] = (void*)ctx_VSSetShader;
    g_ctx_vtbl[12] = (void*)ctx_DrawIndexed;
    g_ctx_vtbl[13] = (void*)ctx_Draw;
    g_ctx_vtbl[14] = (void*)ctx_Map;
    g_ctx_vtbl[15] = (void*)ctx_Unmap;
    g_ctx_vtbl[16] = (void*)ctx_PSSetConstantBuffers;
    g_ctx_vtbl[17] = (void*)ctx_IASetInputLayout;
    g_ctx_vtbl[18] = (void*)ctx_IASetVertexBuffers;
    g_ctx_vtbl[19] = (void*)ctx_IASetIndexBuffer;
    g_ctx_vtbl[20] = (void*)ctx_DrawIndexedInstanced;
    g_ctx_vtbl[21] = (void*)ctx_DrawInstanced;
    g_ctx_vtbl[24] = (void*)ctx_IASetPrimitiveTopology;
    g_ctx_vtbl[33] = (void*)ctx_OMSetRenderTargets;
    /* OMSetBlendState / OMSetDepthStencilState — bound objects are
     * tracked weakly; we don't expose them through Get*State, so the
     * simplest correct binding is to do nothing. */
    g_ctx_vtbl[35] = (void*)DX_VSTUB; /* OMSetBlendState */
    g_ctx_vtbl[36] = (void*)DX_VSTUB; /* OMSetDepthStencilState */
    g_ctx_vtbl[43] = (void*)DX_VSTUB; /* RSSetState */
    g_ctx_vtbl[44] = (void*)ctx_RSSetViewports;
    g_ctx_vtbl[45] = (void*)DX_VSTUB; /* RSSetScissorRects */
    g_ctx_vtbl[48] = (void*)ctx_UpdateSubresource;
    g_ctx_vtbl[50] = (void*)ctx_ClearRenderTargetView;
    g_ctx_vtbl[53] = (void*)ctx_ClearDepthStencilView;
    /* Flush */
    g_ctx_vtbl[110] = (void*)ctx_Flush;
    /* GetType */
    g_ctx_vtbl[113] = (void*)ctx_GetType;
}

static ID3D11ContextImpl* ctx_alloc(void)
{
    ctx_init_vtbl_once();
    ID3D11ContextImpl* c = (ID3D11ContextImpl*)dx_heap_alloc(sizeof(*c));
    if (!c)
        return NULL;
    dx_memzero(c, sizeof(*c));
    c->lpVtbl = g_ctx_vtbl;
    c->refcount = 1;
    return c;
}

/* ---------------------------------------------------------------- *
 * ID3D11Device                                                     *
 *                                                                  *
 * 43-method vtable. We implement:                                  *
 *   3   CreateBuffer                                               *
 *   5   CreateTexture2D                                            *
 *   9   CreateRenderTargetView                                     *
 *   29  CheckFormatSupport                                         *
 *   30  CheckMultisampleQualityLevels                              *
 *   33  CheckFeatureSupport                                        *
 *   37  GetFeatureLevel                                            *
 *   40  GetImmediateContext                                        *
 * Everything else returns E_NOTIMPL/0.                             *
 * ---------------------------------------------------------------- */

#define DEV_VTBL_SLOTS 51

struct ID3D11DeviceImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    ID3D11ContextImpl* immediate;
    UINT feature_level;
};

/* ---------------------------------------------------------------- *
 * D3D11-side IDXGIDevice / IDXGIAdapter / IDXGIFactory bridge      *
 * Allows standard D3D11 engines (SparkEngine, Unity, SDL2, Godot)  *
 * that call device->QueryInterface(IID_IDXGIDevice) -> GetAdapter  *
 * -> GetParent(IID_IDXGIFactory) -> CreateSwapChain / ForHwnd to   *
 * receive a real D3D11SwapChainImpl wired to both Vulkan & SW.     *
 * ---------------------------------------------------------------- */

typedef struct D11DxgiObj
{
    void* const* lpVtbl;
    ULONG refcount;
    ID3D11DeviceImpl* dev;
} D11DxgiObj;

static void* g_d11_dxgi_dev_vtbl[16];
static void* g_d11_dxgi_ad_vtbl[14];
static void* g_d11_dxgi_fac_vtbl[28];

static D11DxgiObj* d11_dxgi_fac_alloc(ID3D11DeviceImpl* dev);
static D11DxgiObj* d11_dxgi_ad_alloc(ID3D11DeviceImpl* dev);
static ULONG dev_AddRef(ID3D11DeviceImpl* self);
static ULONG dev_Release(ID3D11DeviceImpl* self);

static ULONG d11_dxgi_AddRef(D11DxgiObj* self)
{
    return ++self->refcount;
}
static ULONG d11_dxgi_Release(D11DxgiObj* self)
{
    if (--self->refcount == 0)
    {
        if (self->dev)
            dev_Release(self->dev);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT d11_dxgi_fac_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory) || dx_guid_eq(riid, &kIID_IDXGIFactory1) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory2) || dx_guid_eq(riid, &kIID_IDXGIFactory4))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static HRESULT d11_dxgi_fac_EnumAdapters(D11DxgiObj* self, UINT idx, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (idx != 0)
        return DXGI_ERROR_NOT_FOUND;
    *out = d11_dxgi_ad_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static HRESULT d11_dxgi_fac_CreateSwapChain(D11DxgiObj* self, void* device, const void* desc, void** out)
{
    (void)self;
    (void)device;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    UINT w = 0, h = 0;
    HWND hwnd = NULL;
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        w = *(const UINT*)(d + 0);
        h = *(const UINT*)(d + 4);
        hwnd = *(const HWND*)(d + 48);
    }
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(hwnd, w, h);
    if (!sc)
        return DX_E_OUTOFMEMORY;
    *out = sc;
    return DX_S_OK;
}
static HRESULT d11_dxgi_fac_CreateSwapChainForHwnd(D11DxgiObj* self, void* device, HWND hwnd, const void* desc,
                                                   const void* fsdesc, void* restrict_output, void** out)
{
    (void)self;
    (void)device;
    (void)fsdesc;
    (void)restrict_output;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    UINT w = 0, h = 0;
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        w = *(const UINT*)(d + 0);
        h = *(const UINT*)(d + 4);
    }
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(hwnd, w, h);
    if (!sc)
        return DX_E_OUTOFMEMORY;
    *out = sc;
    return DX_S_OK;
}
static BOOL d11_dxgi_fac_IsCurrent(D11DxgiObj* self)
{
    (void)self;
    return 1;
}
static BOOL d11_dxgi_fac_IsStereo(D11DxgiObj* self)
{
    (void)self;
    return 0;
}
static HRESULT d11_dxgi_ad_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIAdapter) || dx_guid_eq(riid, &kIID_IDXGIAdapter1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static HRESULT d11_dxgi_ad_GetParent(D11DxgiObj* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = d11_dxgi_fac_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static HRESULT d11_dxgi_ad_GetDesc(D11DxgiObj* self, void* desc)
{
    (void)self;
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 304);
    static const WORD kName[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'S', 'o', 'f', 't', 'w',
                                 'a', 'r', 'e', ' ', 'A', 'd', 'a', 'p', 't', 'e', 'r', 0};
    WORD* dst = (WORD*)d;
    for (UINT i = 0; i < (sizeof(kName) / sizeof(kName[0])); ++i)
        dst[i] = kName[i];
    *(UINT*)(d + 256) = 0x1414;
    *(UINT*)(d + 260) = 0xD0E5;
    *(SIZE_T*)(d + 272) = 256u << 20;
    *(SIZE_T*)(d + 288) = 512u << 20;
    *(UINT*)(d + 296) = 0xD0E50001;
    return DX_S_OK;
}
static HRESULT d11_dxgi_dev_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_ID3D11Device) && self->dev)
    {
        dev_AddRef(self->dev);
        *out = self->dev;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIDevice) || dx_guid_eq(riid, &kIID_IDXGIDevice1) ||
        dx_guid_eq(riid, &kIID_IDXGIDevice2) || dx_guid_eq(riid, &kIID_IDXGIDevice3))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static HRESULT d11_dxgi_dev_GetAdapter(D11DxgiObj* self, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = d11_dxgi_ad_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static void d11_dxgi_init_vtbls_once(void)
{
    static int inited = 0;
    if (inited)
        return;
    inited = 1;
    for (int i = 0; i < 16; ++i)
        g_d11_dxgi_dev_vtbl[i] = DX_HSTUB;
    g_d11_dxgi_dev_vtbl[0] = (void*)d11_dxgi_dev_QI;
    g_d11_dxgi_dev_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_dxgi_dev_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_dxgi_dev_vtbl[6] = (void*)d11_dxgi_dev_GetAdapter; /* GetParent -> Adapter */
    g_d11_dxgi_dev_vtbl[7] = (void*)d11_dxgi_dev_GetAdapter;

    for (int i = 0; i < 14; ++i)
        g_d11_dxgi_ad_vtbl[i] = DX_HSTUB;
    g_d11_dxgi_ad_vtbl[0] = (void*)d11_dxgi_ad_QI;
    g_d11_dxgi_ad_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_dxgi_ad_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_dxgi_ad_vtbl[6] = (void*)d11_dxgi_ad_GetParent;
    g_d11_dxgi_ad_vtbl[8] = (void*)d11_dxgi_ad_GetDesc;
    g_d11_dxgi_ad_vtbl[10] = (void*)d11_dxgi_ad_GetDesc;

    for (int i = 0; i < 28; ++i)
        g_d11_dxgi_fac_vtbl[i] = DX_HSTUB;
    g_d11_dxgi_fac_vtbl[0] = (void*)d11_dxgi_fac_QI;
    g_d11_dxgi_fac_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_dxgi_fac_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_dxgi_fac_vtbl[7] = (void*)d11_dxgi_fac_EnumAdapters;
    g_d11_dxgi_fac_vtbl[10] = (void*)d11_dxgi_fac_CreateSwapChain;
    g_d11_dxgi_fac_vtbl[12] = (void*)d11_dxgi_fac_EnumAdapters;
    g_d11_dxgi_fac_vtbl[13] = (void*)d11_dxgi_fac_IsCurrent;
    g_d11_dxgi_fac_vtbl[14] = (void*)d11_dxgi_fac_IsStereo;
    g_d11_dxgi_fac_vtbl[15] = (void*)d11_dxgi_fac_CreateSwapChainForHwnd;
}
static D11DxgiObj* d11_dxgi_alloc_with_vtbl(void* const* vtbl, ID3D11DeviceImpl* dev)
{
    d11_dxgi_init_vtbls_once();
    D11DxgiObj* o = (D11DxgiObj*)dx_heap_alloc(sizeof(*o));
    if (!o)
        return NULL;
    o->lpVtbl = vtbl;
    o->refcount = 1;
    o->dev = dev;
    if (dev)
        dev_AddRef(dev);
    return o;
}
static D11DxgiObj* d11_dxgi_dev_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_dxgi_dev_vtbl, dev);
}
static D11DxgiObj* d11_dxgi_ad_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_dxgi_ad_vtbl, dev);
}
static D11DxgiObj* d11_dxgi_fac_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_dxgi_fac_vtbl, dev);
}

static HRESULT dev_QueryInterface(ID3D11DeviceImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11Device) ||
        dx_guid_eq(riid, &kIID_ID3D11Device1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IDXGIDevice) || dx_guid_eq(riid, &kIID_IDXGIDevice1) ||
        dx_guid_eq(riid, &kIID_IDXGIDevice2) || dx_guid_eq(riid, &kIID_IDXGIDevice3) ||
        dx_guid_eq(riid, &kIID_IDXGIObject))
    {
        D11DxgiObj* d = d11_dxgi_dev_alloc(self);
        if (!d)
        {
            *out = NULL;
            return DX_E_OUTOFMEMORY;
        }
        *out = d;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dev_AddRef(ID3D11DeviceImpl* self)
{
    return ++self->refcount;
}
static ULONG dev_Release(ID3D11DeviceImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->immediate)
            ctx_Release(self->immediate);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

/* CreateBuffer(desc, initial, ppBuffer) — slot 3.
 * D3D11_BUFFER_DESC: ByteWidth(0), Usage(4), BindFlags(8),
 * CPUAccessFlags(12), MiscFlags(16), StructureByteStride(20).
 * D3D11_SUBRESOURCE_DATA: pSysMem(0), SysMemPitch(8), SysMemSlicePitch(12). */
static HRESULT dev_CreateBuffer(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const BYTE* d = (const BYTE*)desc;
    UINT bytes = *(const UINT*)(d + 0);
    UINT bind_flags = *(const UINT*)(d + 8);
    UINT cpu_access = *(const UINT*)(d + 12);
    if (bytes == 0)
        return DX_E_INVALIDARG;
    const void* initial = NULL;
    if (init)
        initial = *(const void* const*)init; /* SUBRESOURCE_DATA::pSysMem */
    ID3D11BufferImpl* b = buf_alloc(bytes, bind_flags, cpu_access, initial);
    if (!b)
        return DX_E_OUTOFMEMORY;
    *out = b;
    return DX_S_OK;
}

/* CreateInputLayout(descs, n, vsBytecode, vsBytecodeLen, ppLayout) — slot 11.
 * v0 ignores the VS bytecode and only inspects the element descs to
 * pull POSITION + (optional) COLOR offsets. */
static HRESULT dev_CreateInputLayout(ID3D11DeviceImpl* self, const void* descs, UINT n, const void* vs, SIZE_T vs_len,
                                     void** out)
{
    (void)self;
    (void)vs;
    (void)vs_len;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    ID3D11InputLayoutImpl* il = il_alloc_from_desc(descs, n);
    if (!il)
        return DX_E_OUTOFMEMORY;
    *out = il;
    return DX_S_OK;
}

/* CreateVertexShader(byteCode, byteCodeLen, classLinkage, ppVS) — slot 12. */
static HRESULT dev_CreateVertexShader(ID3D11DeviceImpl* self, const void* code, SIZE_T code_len, void* linkage,
                                      void** out)
{
    (void)self;
    (void)code;
    (void)code_len;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    ID3D11ShaderImpl* s = shader_alloc(0);
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

/* CreatePixelShader(byteCode, byteCodeLen, classLinkage, ppPS) — slot 15. */
static HRESULT dev_CreatePixelShader(ID3D11DeviceImpl* self, const void* code, SIZE_T code_len, void* linkage,
                                     void** out)
{
    (void)self;
    (void)code;
    (void)code_len;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    ID3D11ShaderImpl* s = shader_alloc(1);
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

/* Pipeline state object factories — slots 20 / 21 / 22 / 23. The
 * descriptors are ignored; these are opaque tracking handles. */
static HRESULT dev_CreateBlendState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(1);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = s;
    return DX_S_OK;
}
static HRESULT dev_CreateDepthStencilState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(2);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = s;
    return DX_S_OK;
}
static HRESULT dev_CreateRasterizerState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(0);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = s;
    return DX_S_OK;
}
static HRESULT dev_CreateSamplerState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(3);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = s;
    return DX_S_OK;
}

/* CreateTexture2D(desc, initial, ppTexture) — slot 5. */
static HRESULT dev_CreateTexture2D(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const BYTE* d = (const BYTE*)desc;
    UINT w = *(const UINT*)(d + 0);
    UINT h = *(const UINT*)(d + 4);
    UINT format = *(const UINT*)(d + 16);
    if (w == 0)
        w = 1;
    if (h == 0)
        h = 1;
    if (w > 2048)
        w = 2048;
    if (h > 2048)
        h = 2048;
    DxBackBuffer* bb = dx_bb_create(NULL, w, h);
    if (!bb)
        return DX_E_OUTOFMEMORY;
    if (init && (format == 28 || format == 29 || format == 87 || format == 91))
    {
        const BYTE* src = *(const BYTE* const*)init;
        UINT src_pitch = *(const UINT*)((const BYTE*)init + 8);
        if (src)
        {
            if (src_pitch == 0)
                src_pitch = w * 4;
            UINT copy_row = src_pitch < bb->pitch_bytes ? src_pitch : bb->pitch_bytes;
            for (UINT y = 0; y < h; ++y)
                dx_memcpy(bb->pixels + (SIZE_T)y * bb->pitch_bytes, src + (SIZE_T)y * src_pitch, copy_row);
        }
    }
    ID3D11Texture2DImpl* t = tex_wrap(bb, /*owns_bb=*/1);
    if (!t)
    {
        d3d11_bb_destroy(bb);
        return DX_E_OUTOFMEMORY;
    }
    if (format != 0)
        t->format = format;
    *out = t;
    return DX_S_OK;
}

/* CreateRenderTargetView(resource, desc, ppRTV) — slot 9. */
static HRESULT dev_CreateRenderTargetView(ID3D11DeviceImpl* self, void* resource, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)resource;
    if (t->lpVtbl == &g_tx_vtbl)
    {
        ID3D11RTVImpl* r = rtv_alloc(t);
        if (!r)
            return DX_E_OUTOFMEMORY;
        *out = r;
        return DX_S_OK;
    }
    /* Cross-DLL swap-chain back buffer from dxgi.dll::SwapChain::GetBuffer. */
    DxTex2DBridge* br = (DxTex2DBridge*)resource;
    if (br->magic == DX_TEX2D_BRIDGE_MAGIC && br->bb && br->bb->magic == DX_BB_MAGIC)
    {
        ID3D11Texture2DImpl* wrapped = tex_wrap(br->bb, /*owns_bb=*/0);
        if (!wrapped)
            return DX_E_OUTOFMEMORY;
        if (br->format != 0)
            wrapped->format = br->format;
        ID3D11RTVImpl* r = rtv_alloc(wrapped);
        tx_Release(wrapped); /* rtv_alloc AddRef'd wrapped */
        if (!r)
            return DX_E_OUTOFMEMORY;
        *out = r;
        return DX_S_OK;
    }
    return DX_E_INVALIDARG;
}

/* ---------------------------------------------------------------- *
 * Generic IUnknown-only opaque object — backs every "minor"        *
 * d3d11 COM type whose v0 implementation only needs working         *
 * refcounting + QueryInterface (DeviceChild / ClassLinkage /        *
 * Query / Predicate / Counter / DeferredContext / SharedResource). *
 * Heap-allocated; refcount starts at 1; Release frees at zero.     *
 * ---------------------------------------------------------------- */

typedef struct
{
    void* const* lpVtbl;
    ULONG refcount;
} D11GenericIUnk;

static HRESULT g_iunk_QueryInterface(D11GenericIUnk* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    ++self->refcount;
    *out = self;
    return DX_S_OK;
}
static ULONG g_iunk_AddRef(D11GenericIUnk* self)
{
    return ++self->refcount;
}
static ULONG g_iunk_Release(D11GenericIUnk* self)
{
    ULONG r = --self->refcount;
    if (r == 0)
        dx_heap_free(self);
    return r;
}

#define D11_GENERIC_VTBL_SLOTS 16
static void* g_iunk_vtbl[D11_GENERIC_VTBL_SLOTS];
static void g_iunk_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D11_GENERIC_VTBL_SLOTS; ++i)
        g_iunk_vtbl[i] = DX_HSTUB;
    g_iunk_vtbl[0] = (void*)g_iunk_QueryInterface;
    g_iunk_vtbl[1] = (void*)g_iunk_AddRef;
    g_iunk_vtbl[2] = (void*)g_iunk_Release;
}

static D11GenericIUnk* g_iunk_alloc(void)
{
    g_iunk_init_vtbl_once();
    D11GenericIUnk* p = (D11GenericIUnk*)dx_heap_alloc(sizeof(*p));
    if (!p)
        return NULL;
    dx_memzero(p, sizeof(*p));
    p->lpVtbl = g_iunk_vtbl;
    p->refcount = 1;
    return p;
}

/* CreateTexture1D(desc, initial, ppTexture) — slot 4.
 * DESC: { UINT Width(0); UINT MipLevels(4); UINT ArraySize(8); ... }
 * v0 treats Texture1D as Texture2D with height=1, sharing the
 * tex_wrap COM object so SRV/UAV can attach to it identically. */
static HRESULT dev_CreateTexture1D(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    (void)init;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const BYTE* d = (const BYTE*)desc;
    UINT w = *(const UINT*)(d + 0);
    if (w == 0)
        w = 1;
    DxBackBuffer* bb = dx_bb_create(NULL, w, 1);
    if (!bb)
        return DX_E_OUTOFMEMORY;
    ID3D11Texture2DImpl* t = tex_wrap(bb, /*owns_bb=*/1);
    if (!t)
    {
        d3d11_bb_destroy(bb);
        return DX_E_OUTOFMEMORY;
    }
    *out = t;
    return DX_S_OK;
}

/* CreateTexture3D(desc, initial, ppTexture) — slot 6.
 * DESC: { UINT Width(0); UINT Height(4); UINT Depth(8); ... }
 * v0 collapses to 2D (width × height) — the depth dimension isn't
 * wired into the back-buffer / scanout path. Most callers that
 * create a 3D texture for volumetric effects fall back to 2D
 * rendering when the SRV they bind reports no 3D slice. */
static HRESULT dev_CreateTexture3D(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    (void)init;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const BYTE* d = (const BYTE*)desc;
    UINT w = *(const UINT*)(d + 0);
    UINT h = *(const UINT*)(d + 4);
    if (w == 0)
        w = 1;
    if (h == 0)
        h = 1;
    DxBackBuffer* bb = dx_bb_create(NULL, w, h);
    if (!bb)
        return DX_E_OUTOFMEMORY;
    ID3D11Texture2DImpl* t = tex_wrap(bb, /*owns_bb=*/1);
    if (!t)
    {
        d3d11_bb_destroy(bb);
        return DX_E_OUTOFMEMORY;
    }
    *out = t;
    return DX_S_OK;
}

/* CreateShaderResourceView / CreateUnorderedAccessView /
 * CreateDepthStencilView — slots 7, 8, 10.
 *
 * Each view type is a thin wrapper around a resource that the
 * pipeline can later bind via PSSetShaderResources / CSSetUAVs /
 * OMSetRenderTargets-with-DSV. v0 stores a refcounted IUnknown
 * with a pointer back to the source resource so the caller's
 * Release(view) → view->Release frees the wrapper without
 * accidentally freeing the resource (the SRV doesn't AddRef the
 * resource in v0 — same as how RTV is wired). The view doesn't
 * affect pixel paths today; the wrapper just lets callers reach
 * the end of their setup code. */
static HRESULT dev_CreateShaderResourceView(ID3D11DeviceImpl* self, void* resource, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    D11GenericIUnk* v = g_iunk_alloc();
    if (!v)
        return DX_E_OUTOFMEMORY;
    *out = v;
    return DX_S_OK;
}

static HRESULT dev_CreateUnorderedAccessView(ID3D11DeviceImpl* self, void* resource, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    D11GenericIUnk* v = g_iunk_alloc();
    if (!v)
        return DX_E_OUTOFMEMORY;
    *out = v;
    return DX_S_OK;
}

static HRESULT dev_CreateDepthStencilView(ID3D11DeviceImpl* self, void* resource, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    D11GenericIUnk* v = g_iunk_alloc();
    if (!v)
        return DX_E_OUTOFMEMORY;
    *out = v;
    return DX_S_OK;
}

/* CreateGeometryShader / CreateHullShader / CreateDomainShader /
 * CreateComputeShader — slots 13, 16, 17, 18.
 *
 * v0 has no real shader compilation — these return an opaque
 * IUnknown that callers can bind via GSSetShader / HSSetShader /
 * DSSetShader / CSSetShader (currently no-ops in the immediate
 * context's vtable). The vertex / pixel shader slots have their
 * own typed factory in shader_alloc(); the rarer stages share
 * the generic IUnknown wrapper because their Set/Get methods
 * don't actually consume the object. */
static HRESULT dev_CreateGeometryShader(ID3D11DeviceImpl* self, const void* bytecode, UINT len, void* linkage,
                                        void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* s = g_iunk_alloc();
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

static HRESULT dev_CreateGeometryShaderWithStreamOutput(ID3D11DeviceImpl* self, const void* bytecode, UINT len,
                                                        const void* so_decls, UINT num_decls, const void* strides,
                                                        UINT num_strides, UINT rasterized, void* linkage, void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)so_decls;
    (void)num_decls;
    (void)strides;
    (void)num_strides;
    (void)rasterized;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* s = g_iunk_alloc();
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

static HRESULT dev_CreateHullShader(ID3D11DeviceImpl* self, const void* bytecode, UINT len, void* linkage, void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* s = g_iunk_alloc();
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

static HRESULT dev_CreateDomainShader(ID3D11DeviceImpl* self, const void* bytecode, UINT len, void* linkage, void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* s = g_iunk_alloc();
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

static HRESULT dev_CreateComputeShader(ID3D11DeviceImpl* self, const void* bytecode, UINT len, void* linkage,
                                       void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* s = g_iunk_alloc();
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

/* CreateClassLinkage — slot 19. Class-linkage is the "dynamic
 * shader linkage" runtime — v0 has no shaders so the object is
 * purely refcounted. */
static HRESULT dev_CreateClassLinkage(ID3D11DeviceImpl* self, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* l = g_iunk_alloc();
    if (!l)
        return DX_E_OUTOFMEMORY;
    *out = l;
    return DX_S_OK;
}

/* CreateQuery / CreatePredicate / CreateCounter — slots 24, 25, 26.
 *
 * Queries report GPU events (occlusion, pipeline stats, timestamps).
 * v0 has no GPU pipeline to instrument — the query object's
 * GetData (slot ~7 on ID3D11Asynchronous) returns S_OK via
 * dx_stub_hresult, so callers see "data not yet ready" then,
 * after retries, "data ready" once the deferred context wakes up
 * the immediate one (effectively never). The wrapper exists so
 * the BeginEnd dance doesn't crash. */
static HRESULT dev_CreateQuery(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* q = g_iunk_alloc();
    if (!q)
        return DX_E_OUTOFMEMORY;
    *out = q;
    return DX_S_OK;
}

static HRESULT dev_CreatePredicate(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* p = g_iunk_alloc();
    if (!p)
        return DX_E_OUTOFMEMORY;
    *out = p;
    return DX_S_OK;
}

static HRESULT dev_CreateCounter(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* c = g_iunk_alloc();
    if (!c)
        return DX_E_OUTOFMEMORY;
    *out = c;
    return DX_S_OK;
}

/* CreateDeferredContext — slot 27. Deferred contexts batch
 * commands for later replay on the immediate context. v0 has
 * no command-list infrastructure; the returned object is the
 * generic IUnknown wrapper. CSSet/PSSet/etc. calls on it land
 * on the same dx_stub_hresult slots as a no-op record. */
static HRESULT dev_CreateDeferredContext(ID3D11DeviceImpl* self, UINT flags, void** out)
{
    (void)self;
    (void)flags;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* c = g_iunk_alloc();
    if (!c)
        return DX_E_OUTOFMEMORY;
    *out = c;
    return DX_S_OK;
}

/* OpenSharedResource — slot 28. v0 has no inter-process
 * shared-handle resource table. We allocate a generic IUnknown
 * wrapper so the caller's Release(resource) doesn't fault. The
 * real shared-resource path needs an inter-process section
 * object (T11 follow-on). */
static HRESULT dev_OpenSharedResource(ID3D11DeviceImpl* self, HANDLE shared, REFIID riid, void** out)
{
    (void)self;
    (void)shared;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* r = g_iunk_alloc();
    if (!r)
        return DX_E_OUTOFMEMORY;
    *out = r;
    return DX_S_OK;
}

/* CheckFormatSupport — slot 29. Report support for common color, SRGB,
 * HDR, compressed, depth-stencil, and vertex/index formats so engines
 * (SparkEngine, Unity, Godot) do not bail on format probes. */
static HRESULT dev_CheckFormatSupport(ID3D11DeviceImpl* self, UINT format, UINT* supp)
{
    (void)self;
    if (!supp)
        return DX_E_POINTER;
    switch (format)
    {
    case 87: /* B8G8R8A8_UNORM */
    case 91: /* B8G8R8A8_UNORM_SRGB */
    case 28: /* R8G8B8A8_UNORM */
    case 29: /* R8G8B8A8_UNORM_SRGB */
    case 10: /* R16G16B16A16_FLOAT */
    case 11: /* R16G16B16A16_UNORM */
    case 2:  /* R32G32B32A32_FLOAT */
    case 24: /* R10G10B10A2_UNORM */
    case 26: /* R11G11B10_FLOAT */
    case 41: /* R32_FLOAT */
    case 49: /* R8G8_UNORM */
    case 61: /* R8_UNORM */
        *supp = 0x1 | 0x2 | 0x20 | 0x100 | 0x1000 | 0x4000 | 0x8000 | 0x10000;
        return DX_S_OK;
    case 45: /* D24_UNORM_S8_UINT */
    case 40: /* D32_FLOAT */
    case 55: /* D16_UNORM */
    case 20: /* D32_FLOAT_S8X24_UINT */
    case 44: /* R24G8_TYPELESS */
    case 39: /* R32_TYPELESS */
        *supp = 0x20 | 0x1000 | 0x4000 | 0x10000;
        return DX_S_OK;
    case 6:  /* R32G32B32_FLOAT */
    case 16: /* R32G32_FLOAT */
    case 42: /* R32_UINT */
    case 57: /* R16_UINT */
        *supp = 0x1 | 0x4 | 0x8;
        return DX_S_OK;
    case 71: /* BC1_UNORM */
    case 72: /* BC1_UNORM_SRGB */
    case 74: /* BC2_UNORM */
    case 75: /* BC2_UNORM_SRGB */
    case 77: /* BC3_UNORM */
    case 78: /* BC3_UNORM_SRGB */
    case 98: /* BC7_UNORM */
    case 99: /* BC7_UNORM_SRGB */
        *supp = 0x20 | 0x100 | 0x1000 | 0x4000;
        return DX_S_OK;
    default:
        *supp = 0;
        return DX_S_OK;
    }
}

/* CheckMultisampleQualityLevels — slot 30. Count = 1, level = 0. */
static HRESULT dev_CheckMultisampleQualityLevels(ID3D11DeviceImpl* self, UINT fmt, UINT samples, UINT* levels)
{
    (void)self;
    (void)fmt;
    if (!levels)
        return DX_E_POINTER;
    *levels = (samples == 1) ? 1 : 0;
    return DX_S_OK;
}

/* CheckFeatureSupport — slot 33. Zero-fill the output and succeed
 * for any small request; many games gate features on what's
 * returned. */
static HRESULT dev_CheckFeatureSupport(ID3D11DeviceImpl* self, UINT feat, void* out, UINT n)
{
    (void)self;
    (void)feat;
    if (out && n > 0 && n < 4096)
        dx_memzero(out, n);
    return DX_S_OK;
}

/* GetFeatureLevel — slot 37. D3D_FEATURE_LEVEL_11_0 = 0xb000. */
static UINT dev_GetFeatureLevel(ID3D11DeviceImpl* self)
{
    return self ? self->feature_level : 0xb000;
}

/* GetImmediateContext — slot 40. Hands out the device's immediate
 * context, AddRef'd. */
static void dev_GetImmediateContext(ID3D11DeviceImpl* self, ID3D11ContextImpl** out)
{
    if (!out)
        return;
    if (self->immediate)
        ctx_AddRef(self->immediate);
    *out = self->immediate;
}

static void* g_dev_vtbl[DEV_VTBL_SLOTS];
static void dev_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DEV_VTBL_SLOTS; ++i)
        g_dev_vtbl[i] = DX_HSTUB;
    g_dev_vtbl[0] = (void*)dev_QueryInterface;
    g_dev_vtbl[1] = (void*)dev_AddRef;
    g_dev_vtbl[2] = (void*)dev_Release;
    g_dev_vtbl[3] = (void*)dev_CreateBuffer;
    g_dev_vtbl[4] = (void*)dev_CreateTexture1D;
    g_dev_vtbl[5] = (void*)dev_CreateTexture2D;
    g_dev_vtbl[6] = (void*)dev_CreateTexture3D;
    g_dev_vtbl[7] = (void*)dev_CreateShaderResourceView;
    g_dev_vtbl[8] = (void*)dev_CreateUnorderedAccessView;
    g_dev_vtbl[9] = (void*)dev_CreateRenderTargetView;
    g_dev_vtbl[10] = (void*)dev_CreateDepthStencilView;
    g_dev_vtbl[11] = (void*)dev_CreateInputLayout;
    g_dev_vtbl[12] = (void*)dev_CreateVertexShader;
    g_dev_vtbl[13] = (void*)dev_CreateGeometryShader;
    g_dev_vtbl[14] = (void*)dev_CreateGeometryShaderWithStreamOutput;
    g_dev_vtbl[15] = (void*)dev_CreatePixelShader;
    g_dev_vtbl[16] = (void*)dev_CreateHullShader;
    g_dev_vtbl[17] = (void*)dev_CreateDomainShader;
    g_dev_vtbl[18] = (void*)dev_CreateComputeShader;
    g_dev_vtbl[19] = (void*)dev_CreateClassLinkage;
    g_dev_vtbl[20] = (void*)dev_CreateBlendState;
    g_dev_vtbl[21] = (void*)dev_CreateDepthStencilState;
    g_dev_vtbl[22] = (void*)dev_CreateRasterizerState;
    g_dev_vtbl[23] = (void*)dev_CreateSamplerState;
    g_dev_vtbl[24] = (void*)dev_CreateQuery;
    g_dev_vtbl[25] = (void*)dev_CreatePredicate;
    g_dev_vtbl[26] = (void*)dev_CreateCounter;
    g_dev_vtbl[27] = (void*)dev_CreateDeferredContext;
    g_dev_vtbl[28] = (void*)dev_OpenSharedResource;
    g_dev_vtbl[29] = (void*)dev_CheckFormatSupport;
    g_dev_vtbl[30] = (void*)dev_CheckMultisampleQualityLevels;
    g_dev_vtbl[33] = (void*)dev_CheckFeatureSupport;
    g_dev_vtbl[37] = (void*)dev_GetFeatureLevel;
    g_dev_vtbl[40] = (void*)dev_GetImmediateContext;
    /* ID3D11Device1 slots 43..50 (47..50 remain DX_HSTUB). */
    g_dev_vtbl[43] = (void*)dev_GetImmediateContext;   /* GetImmediateContext1 */
    g_dev_vtbl[44] = (void*)dev_CreateDeferredContext; /* CreateDeferredContext1 */
    g_dev_vtbl[45] = (void*)dev_CreateBlendState;      /* CreateBlendState1 */
    g_dev_vtbl[46] = (void*)dev_CreateRasterizerState; /* CreateRasterizerState1 */
}

static ID3D11DeviceImpl* dev_alloc(void)
{
    dev_init_vtbl_once();
    ID3D11DeviceImpl* d = (ID3D11DeviceImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_dev_vtbl;
    d->refcount = 1;
    d->feature_level = 0xb000;
    d->immediate = ctx_alloc();
    if (!d->immediate)
    {
        dx_heap_free(d);
        return NULL;
    }
    return d;
}

/* ---------------------------------------------------------------- *
 * Exported entry points                                            *
 * ---------------------------------------------------------------- */

__declspec(dllexport) HRESULT D3D11CreateDevice(void* adapter, INT driver_type, void* software, UINT flags,
                                                const void* feature_levels, UINT num_feature_levels, UINT sdk,
                                                void** device, UINT* obtained_fl, void** ctx)
{
    (void)adapter;
    (void)software;
    (void)flags;
    (void)feature_levels;
    (void)num_feature_levels;
    (void)sdk;
    dx_gfx_trace(1);
    /* D3D_DRIVER_TYPE: UNKNOWN=0, HARDWARE=1, REFERENCE=2, NULL=3,
     * SOFTWARE=4, WARP=5. The GPU-shaped types try the Vulkan back
     * end at swap-chain creation; explicit software rasterizers
     * (NULL / SOFTWARE / WARP) stay on dx_raster.h by contract. */
    g_d3d11_vk_allowed = (driver_type == 0 || driver_type == 1 || driver_type == 2);
    ID3D11DeviceImpl* d = dev_alloc();
    if (!d)
    {
        if (device)
            *device = NULL;
        if (ctx)
            *ctx = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (device)
        *device = d;
    else
        dev_Release(d);
    if (obtained_fl)
        *obtained_fl = 0xb000;
    if (ctx)
    {
        if (d->immediate)
            ctx_AddRef(d->immediate);
        *ctx = d->immediate;
    }
    return DX_S_OK;
}

/* DXGI_SWAP_CHAIN_DESC offsets (see dxgi.c:fac_CreateSwapChain). */
__declspec(dllexport) HRESULT D3D11CreateDeviceAndSwapChain(void* adapter, INT driver_type, void* software, UINT flags,
                                                            const void* feature_levels, UINT num_feature_levels,
                                                            UINT sdk, const void* desc, void** swap_out,
                                                            void** device_out, UINT* obtained_fl, void** ctx_out)
{
    HRESULT hr = D3D11CreateDevice(adapter, driver_type, software, flags, feature_levels, num_feature_levels, sdk,
                                   device_out, obtained_fl, ctx_out);
    if (hr != DX_S_OK)
    {
        if (swap_out)
            *swap_out = NULL;
        return hr;
    }
    UINT w = 0, h = 0;
    HWND hwnd = NULL;
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        w = *(const UINT*)(d + 0);
        h = *(const UINT*)(d + 4);
        hwnd = *(const HWND*)(d + 48);
    }
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(hwnd, w, h);
    if (!sc)
    {
        /* tear down what we created */
        if (device_out && *device_out)
        {
            dev_Release((ID3D11DeviceImpl*)*device_out);
            *device_out = NULL;
        }
        if (ctx_out && *ctx_out)
        {
            ctx_Release((ID3D11ContextImpl*)*ctx_out);
            *ctx_out = NULL;
        }
        if (swap_out)
            *swap_out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (swap_out)
        *swap_out = sc;
    else
        d3d11sc_Release(sc);
    return DX_S_OK;
}

/* Non-Win32 introspection helper: read back an ID3D11Buffer's
 * last map_type. Returns 0 if the buffer is not currently mapped,
 * or 1..5 for the D3D11_MAP value of the last Map call. Returns
 * 0xFFFFFFFF if the pointer doesn't look like one of our buffers.
 * Used by the dx_demo to verify the dispatch picked the
 * WRITE_DISCARD vs WRITE_NO_OVERWRITE path. */
__declspec(dllexport) UINT DuetOS_D3D11_PeekBufferMapType(void* buffer)
{
    if (!buffer)
        return 0xFFFFFFFFu;
    ID3D11BufferImpl* b = (ID3D11BufferImpl*)buffer;
    if (b->lpVtbl != (void* const*)g_buf_vtbl)
        return 0xFFFFFFFFu;
    return b->last_map_type;
}

/* Non-Win32 introspection helper: which back end paints a swap
 * chain's buffer. 0 = software rasterizer (dx_raster.h), 1 = the
 * kernel Vulkan back end. Returns 0xFFFFFFFF when the pointer
 * isn't one of our swap chains. Used by d3d11_smoke to assert the
 * vk path actually engaged. */
__declspec(dllexport) UINT DuetOS_D3D11_PeekBackendKind(void* swapchain)
{
    if (!swapchain)
        return 0xFFFFFFFFu;
    D3D11SwapChainImpl* sc = (D3D11SwapChainImpl*)swapchain;
    if (sc->lpVtbl != &g_d3d11sc_vtbl)
        return 0xFFFFFFFFu;
    return (sc->bb && sc->bb == g_d3d11_vk_bb && g_d3d11_vk.active) ? 1u : 0u;
}

/* STUB: D3D11On12CreateDevice — UnityPlayer (D3D12 interop probe) imports this.
 * Return E_NOINTERFACE / E_NOTIMPL cleanly so callers fall back to native D3D11. */
__declspec(dllexport) HRESULT D3D11On12CreateDevice(void* pDevice, UINT Flags, const UINT* pFeatureLevels,
                                                    UINT FeatureLevels, void* const* ppCommandQueues, UINT NumQueues,
                                                    UINT NodeMask, void** ppDevice, void** ppImmediateContext,
                                                    UINT* pChosenFeatureLevel)
{
    (void)pDevice;
    (void)Flags;
    (void)pFeatureLevels;
    (void)FeatureLevels;
    (void)ppCommandQueues;
    (void)NumQueues;
    (void)NodeMask;
    if (ppDevice)
        *ppDevice = NULL;
    if (ppImmediateContext)
        *ppImmediateContext = NULL;
    if (pChosenFeatureLevel)
        *pChosenFeatureLevel = 0;
    return DX_E_NOTIMPL;
}
