/*
 * userland/libs/dxgi/dxgi.c — DuetOS DXGI v0.
 *
 * Real IDXGIFactory / IDXGIFactory1 / IDXGIFactory2 that produce
 * an adapter ("DuetOS Software Adapter") and swap chains whose
 * Present() BitBlts a BGRA8 back buffer onto the owning HWND via
 * SYS_GDI_BITBLT. Good enough to let a real Win32 PE step through
 * the canonical "create factory → pick adapter → make swap chain
 * for HWND → clear → present" flow without a nullptr or E_FAIL.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10150000).
 */

#include "../dx_shared.h"

/* ---------------------------------------------------------------- *
 * IIDs we recognise in QueryInterface                              *
 * ---------------------------------------------------------------- */

static const DxGuid kIID_IDXGIObject = {0xaec22fb8, 0x76f1, 0x4780, {0xa5, 0xc6, 0x1d, 0xa2, 0xb0, 0xd6, 0x5d, 0xd5}};
static const DxGuid kIID_IDXGIFactory = {0x7b7166ec, 0x21c7, 0x44ae, {0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69}};
static const DxGuid kIID_IDXGIFactory1 = {0x770aae78, 0xf26f, 0x4dba, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}};
static const DxGuid kIID_IDXGIFactory2 = {0x50c83a1c, 0xe072, 0x4c48, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}};
static const DxGuid kIID_IDXGIFactory3 = {0x25483823, 0xcd46, 0x4c7d, {0x86, 0xca, 0x47, 0xaa, 0x95, 0xb8, 0x37, 0xbd}};
static const DxGuid kIID_IDXGIFactory4 = {0x1bc6ea02, 0xef36, 0x464f, {0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a}};
static const DxGuid kIID_IDXGIAdapter = {0x2411e7e1, 0x12ac, 0x4ccf, {0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0}};
static const DxGuid kIID_IDXGIAdapter1 = {0x29038f61, 0x3839, 0x4626, {0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05}};
static const DxGuid kIID_IDXGIAdapter2 = {0x0aa1ae0a, 0xfa0e, 0x4b84, {0x86, 0x44, 0xe0, 0x5f, 0xf8, 0xe5, 0xac, 0xb5}};
static const DxGuid kIID_IDXGIAdapter3 = {0x645967a4, 0x1392, 0x4310, {0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd}};
static const DxGuid kIID_IDXGIOutput = {0xae02eedb, 0xc735, 0x4690, {0x8d, 0x52, 0x5a, 0x8d, 0xc2, 0x02, 0x13, 0xaa}};
static const DxGuid kIID_IDXGISwapChain = {
    0x310d36a0, 0xd2e7, 0x4c0a, {0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a}};
static const DxGuid kIID_IDXGISwapChain1 = {
    0x790a45f7, 0x0d42, 0x4876, {0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa}};
static const DxGuid kIID_ID3D11Resource = {
    0xdc8e63f3, 0xd12b, 0x4952, {0xb4, 0x7b, 0x5e, 0x45, 0x02, 0x6a, 0x86, 0x2d}};
static const DxGuid kIID_ID3D11Texture2D = {
    0x6f15aaf2, 0xd208, 0x4e89, {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}};

/* ---------------------------------------------------------------- *
 * Forward vtables                                                  *
 * ---------------------------------------------------------------- */

struct IDXGIObject;
struct IDXGIFactoryImpl;
struct IDXGIAdapterImpl;
struct IDXGIOutputImpl;
struct IDXGISwapChainImpl;

typedef struct IDXGIFactoryVtbl IDXGIFactoryVtbl;
typedef struct IDXGIAdapterVtbl IDXGIAdapterVtbl;
typedef struct IDXGIOutputVtbl IDXGIOutputVtbl;
typedef struct IDXGISwapChainVtbl IDXGISwapChainVtbl;

/* ---------------------------------------------------------------- *
 * IDXGISwapChain                                                   *
 * ---------------------------------------------------------------- */

typedef struct IDXGISwapChainImpl
{
    const IDXGISwapChainVtbl* lpVtbl;
    ULONG refcount;
    DxBackBuffer* bb;
    /* Live DxTex2DBridge objects GetBuffer handed out. Each one borrows
     * `bb` (and pins this chain); ResizeBuffers refuses while any is alive,
     * the DXGI contract, so `bb` is never freed under a bridge or under a
     * D3D11 view that wraps it. */
    UINT live_buffers;
} IDXGISwapChainImpl;

struct IDXGISwapChainVtbl
{
    /* IUnknown (0..2) */
    HRESULT (*QueryInterface)(IDXGISwapChainImpl*, REFIID, void**);
    ULONG (*AddRef)(IDXGISwapChainImpl*);
    ULONG (*Release)(IDXGISwapChainImpl*);
    /* IDXGIObject (3..6) */
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void* GetPrivateData;
    void* GetParent;
    /* IDXGIDeviceSubObject (7) */
    void* GetDevice;
    /* IDXGISwapChain (8..17) */
    HRESULT (*Present)(IDXGISwapChainImpl*, UINT sync, UINT flags);
    HRESULT (*GetBuffer)(IDXGISwapChainImpl*, UINT idx, REFIID riid, void** out);
    HRESULT (*SetFullscreenState)(IDXGISwapChainImpl*, BOOL, void*);
    HRESULT (*GetFullscreenState)(IDXGISwapChainImpl*, BOOL*, void**);
    HRESULT (*GetDesc)(IDXGISwapChainImpl*, void* desc);
    HRESULT (*ResizeBuffers)(IDXGISwapChainImpl*, UINT, UINT, UINT, DWORD, UINT);
    HRESULT (*ResizeTarget)(IDXGISwapChainImpl*, const void*);
    HRESULT (*GetContainingOutput)(IDXGISwapChainImpl*, void**);
    HRESULT (*GetFrameStatistics)(IDXGISwapChainImpl*, void*);
    HRESULT (*GetLastPresentCount)(IDXGISwapChainImpl*, UINT*);
    /* IDXGISwapChain1 (18..28) */
    HRESULT (*GetDesc1)(IDXGISwapChainImpl*, void* desc);
    HRESULT (*GetFullscreenDesc)(IDXGISwapChainImpl*, void* desc);
    HRESULT (*GetHwnd)(IDXGISwapChainImpl*, HWND* out_hwnd);
    void* GetCoreWindow;
    HRESULT (*Present1)(IDXGISwapChainImpl*, UINT sync, UINT flags, const void* params);
    BOOL (*IsTemporaryMonoSupported)(IDXGISwapChainImpl*);
    void* GetRestrictToOutput;
    void* SetBackgroundColor;
    void* GetBackgroundColor;
    void* SetRotation;
    void* GetRotation;
};

static HRESULT sc_QueryInterface(IDXGISwapChainImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGISwapChain) || dx_guid_eq(riid, &kIID_IDXGISwapChain1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG sc_AddRef(IDXGISwapChainImpl* self)
{
    return ++self->refcount;
}
static ULONG sc_Release(IDXGISwapChainImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT sc_Present(IDXGISwapChainImpl* self, UINT sync, UINT flags)
{
    (void)sync;
    (void)flags;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG;
    dx_gfx_trace(3);
    dx_bb_present(self->bb);
    return DX_S_OK;
}

static struct IDXGIFactoryImpl* factory_alloc(void);
static ULONG sc_AddRef(IDXGISwapChainImpl* self);
static ULONG sc_Release(IDXGISwapChainImpl* self);

/* Cross-DLL ID3D11Texture2D COM wrapper returned by sc_GetBuffer when
 * the caller requests IID_ID3D11Texture2D / IID_ID3D11Resource. */
typedef struct DxgiTex2DVtbl
{
    HRESULT (*QueryInterface)(DxTex2DBridge*, REFIID, void**);
    ULONG (*AddRef)(DxTex2DBridge*);
    ULONG (*Release)(DxTex2DBridge*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetType)(DxTex2DBridge*, UINT* type);
    void (*SetEvictionPriority)(DxTex2DBridge*, UINT);
    UINT (*GetEvictionPriority)(DxTex2DBridge*);
    void (*GetDesc)(DxTex2DBridge*, void* desc);
} DxgiTex2DVtbl;

static HRESULT bridge_QueryInterface(DxTex2DBridge* self, REFIID riid, void** out)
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
static ULONG bridge_AddRef(DxTex2DBridge* self)
{
    return ++self->refcount;
}
static ULONG bridge_Release(DxTex2DBridge* self)
{
    if (--self->refcount == 0)
    {
        if (self->owner_sc)
        {
            IDXGISwapChainImpl* sc = (IDXGISwapChainImpl*)self->owner_sc;
            if (sc->live_buffers > 0)
                sc->live_buffers--;
            sc_Release(sc);
        }
        self->magic = 0;
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void bridge_GetType(DxTex2DBridge* self, UINT* type)
{
    (void)self;
    if (type)
        *type = 3; /* D3D11_RESOURCE_DIMENSION_TEXTURE2D */
}
static UINT bridge_GetEvictionPriority(DxTex2DBridge* self)
{
    (void)self;
    return 0;
}
static void bridge_GetDesc(DxTex2DBridge* self, void* desc)
{
    if (!desc)
        return;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 44);
    *(UINT*)(d + 0) = self->bb ? self->bb->width : 0;
    *(UINT*)(d + 4) = self->bb ? self->bb->height : 0;
    *(UINT*)(d + 8) = 1;
    *(UINT*)(d + 12) = 1;
    *(UINT*)(d + 16) = self->format;
    *(UINT*)(d + 20) = 1;
    *(UINT*)(d + 28) = 0;
    *(UINT*)(d + 32) = 0x20;
}

static const DxgiTex2DVtbl g_bridge_vtbl = {
    bridge_QueryInterface,
    bridge_AddRef,
    bridge_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    bridge_GetType,
    (void (*)(DxTex2DBridge*, UINT))DX_VSTUB,
    bridge_GetEvictionPriority,
    bridge_GetDesc,
};

static HRESULT sc_GetParent(IDXGISwapChainImpl* self, REFIID riid, void** out)
{
    (void)self;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = factory_alloc();
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}

static HRESULT sc_GetBuffer(IDXGISwapChainImpl* self, UINT idx, REFIID riid, void** out)
{
    (void)idx;
    if (!out)
        return DX_E_POINTER;
    if (!self || !self->bb)
    {
        *out = NULL;
        return DX_E_INVALIDARG;
    }
    if (riid && (dx_guid_eq(riid, &kIID_ID3D11Texture2D) || dx_guid_eq(riid, &kIID_ID3D11Resource) ||
                 dx_guid_eq(riid, &kIID_IUnknown)))
    {
        DxTex2DBridge* b = (DxTex2DBridge*)dx_heap_alloc(sizeof(*b));
        if (!b)
        {
            *out = NULL;
            return DX_E_OUTOFMEMORY;
        }
        dx_memzero(b, sizeof(*b));
        b->lpVtbl = &g_bridge_vtbl;
        b->refcount = 1;
        b->magic = DX_TEX2D_BRIDGE_MAGIC;
        b->format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
        b->bb = self->bb;
        b->owner_sc = self;
        sc_AddRef(self);
        self->live_buffers++;
        *out = b;
        return DX_S_OK;
    }
    /* The bridge is the only COM object behind a back buffer; any other
     * interface (IDXGISurface, ID3D12Resource, ...) is not implemented. */
    // GAP: no IDXGISurface / ID3D12Resource view of the back buffer — revisit with the D3D12-on-DXGI swap chain.
    *out = NULL;
    return DX_E_NOINTERFACE;
}

/* Win SDK layouts (dxgi.h / dxgitype.h), x64 (the only ABI this DLL is built
 * for). DXGI_SWAP_CHAIN_DESC is 72 bytes: BufferDesc(28) SampleDesc@28
 * BufferUsage@36 BufferCount@40 OutputWindow@48 Windowed@56 SwapEffect@60
 * Flags@64. DXGI_SWAP_CHAIN_FULLSCREEN_DESC is 20 bytes (Windowed@16). */
typedef struct DxgiSwapChainDescC
{
    UINT Width;
    UINT Height;
    UINT RefreshNumerator;
    UINT RefreshDenominator;
    UINT Format;
    UINT ScanlineOrdering;
    UINT Scaling;
    UINT SampleCount;
    UINT SampleQuality;
    UINT BufferUsage;
    UINT BufferCount;
    HWND OutputWindow;
    BOOL Windowed;
    UINT SwapEffect;
    UINT Flags;
} DxgiSwapChainDescC;
typedef struct DxgiFullscreenDescC
{
    UINT RefreshNumerator;
    UINT RefreshDenominator;
    UINT ScanlineOrdering;
    UINT Scaling;
    BOOL Windowed;
} DxgiFullscreenDescC;
_Static_assert(sizeof(void*) == 8, "x64-only DLL");
_Static_assert(sizeof(DxgiSwapChainDescC) == 72, "DXGI_SWAP_CHAIN_DESC size");
_Static_assert(__builtin_offsetof(DxgiSwapChainDescC, SampleCount) == 28, "SampleDesc offset");
_Static_assert(__builtin_offsetof(DxgiSwapChainDescC, BufferUsage) == 36, "BufferUsage offset");
_Static_assert(__builtin_offsetof(DxgiSwapChainDescC, BufferCount) == 40, "BufferCount offset");
_Static_assert(__builtin_offsetof(DxgiSwapChainDescC, OutputWindow) == 48, "OutputWindow offset");
_Static_assert(__builtin_offsetof(DxgiSwapChainDescC, Windowed) == 56, "Windowed offset");
_Static_assert(__builtin_offsetof(DxgiSwapChainDescC, Flags) == 64, "Flags offset");
_Static_assert(sizeof(DxgiFullscreenDescC) == 20, "DXGI_SWAP_CHAIN_FULLSCREEN_DESC size");

static HRESULT sc_GetDesc(IDXGISwapChainImpl* self, void* desc)
{
    if (desc)
    {
        DxgiSwapChainDescC* d = (DxgiSwapChainDescC*)desc;
        dx_memzero(d, sizeof(*d));
        if (self && self->bb)
        {
            d->Width = self->bb->width;
            d->Height = self->bb->height;
            d->Format = 87; /* B8G8R8A8_UNORM */
            d->SampleCount = 1;
            d->BufferUsage = 0x20; /* DXGI_USAGE_RENDER_TARGET_OUTPUT */
            d->BufferCount = 2;
            d->OutputWindow = self->bb->hwnd;
            d->Windowed = 1;
        }
    }
    return DX_S_OK;
}

static HRESULT sc_ResizeBuffers(IDXGISwapChainImpl* self, UINT bufs, UINT w, UINT h, DWORD fmt, UINT flags)
{
    (void)bufs;
    (void)fmt;
    (void)flags;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG;
    /* DXGI contract: every reference to a back buffer (GetBuffer results and
     * the views built on them) must be released before ResizeBuffers. */
    if (self->live_buffers != 0)
        return DXGI_ERROR_INVALID_CALL;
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
    if (w == self->bb->width && h == self->bb->height)
        return DX_S_OK;
    DxBackBuffer* new_bb = dx_bb_create(hwnd, w, h);
    if (!new_bb)
        return DX_E_OUTOFMEMORY;
    dx_bb_destroy(self->bb);
    self->bb = new_bb;
    return DX_S_OK;
}

static HRESULT sc_GetDesc1(IDXGISwapChainImpl* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    /* DXGI_SWAP_CHAIN_DESC1 (48 bytes):
     *   +0 Width, +4 Height, +8 Format, +12 Stereo, +16 SampleDesc(Count=1,Quality=0),
     *   +24 BufferUsage, +28 BufferCount, +32 Scaling, +36 SwapEffect, +40 AlphaMode, +44 Flags. */
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 48);
    if (self && self->bb)
    {
        *(UINT*)(d + 0) = self->bb->width;
        *(UINT*)(d + 4) = self->bb->height;
    }
    *(UINT*)(d + 8) = 87;    /* DXGI_FORMAT_B8G8R8A8_UNORM */
    *(UINT*)(d + 16) = 1;    /* SampleDesc.Count */
    *(UINT*)(d + 24) = 0x20; /* DXGI_USAGE_RENDER_TARGET_OUTPUT */
    *(UINT*)(d + 28) = 2;    /* BufferCount */
    return DX_S_OK;
}

static HRESULT sc_GetFullscreenDesc(IDXGISwapChainImpl* self, void* desc)
{
    (void)self;
    if (!desc)
        return DX_E_POINTER;
    /* DXGI_SWAP_CHAIN_FULLSCREEN_DESC (20 bytes): Windowed at +16. */
    DxgiFullscreenDescC* d = (DxgiFullscreenDescC*)desc;
    dx_memzero(d, sizeof(*d));
    d->RefreshNumerator = 60;
    d->RefreshDenominator = 1;
    d->Windowed = 1;
    return DX_S_OK;
}

static HRESULT sc_GetHwnd(IDXGISwapChainImpl* self, HWND* out_hwnd)
{
    if (!out_hwnd)
        return DX_E_POINTER;
    *out_hwnd = (self && self->bb) ? self->bb->hwnd : NULL;
    return DX_S_OK;
}

static HRESULT sc_Present1(IDXGISwapChainImpl* self, UINT sync, UINT flags, const void* params)
{
    (void)params;
    return sc_Present(self, sync, flags);
}

static BOOL sc_IsTemporaryMonoSupported(IDXGISwapChainImpl* self)
{
    (void)self;
    return 0;
}

static const IDXGISwapChainVtbl g_sc_vtbl = {
    sc_QueryInterface,
    sc_AddRef,
    sc_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    (void*)sc_GetParent, /* IDXGIObject::GetParent */
    DX_HSTUB,            /* GetDevice */
    sc_Present,
    sc_GetBuffer,
    (HRESULT(*)(IDXGISwapChainImpl*, BOOL, void*))DX_HSTUB,
    (HRESULT(*)(IDXGISwapChainImpl*, BOOL*, void**))DX_HSTUB,
    sc_GetDesc,
    sc_ResizeBuffers,
    (HRESULT(*)(IDXGISwapChainImpl*, const void*))DX_HSTUB,
    (HRESULT(*)(IDXGISwapChainImpl*, void**))DX_HSTUB,
    (HRESULT(*)(IDXGISwapChainImpl*, void*))DX_HSTUB,
    (HRESULT(*)(IDXGISwapChainImpl*, UINT*))DX_HSTUB,
    sc_GetDesc1,
    sc_GetFullscreenDesc,
    sc_GetHwnd,
    DX_HSTUB,
    sc_Present1,
    sc_IsTemporaryMonoSupported,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
};

static IDXGISwapChainImpl* swap_chain_alloc(HWND hwnd, UINT w, UINT h)
{
    if (hwnd && (w == 0 || h == 0))
    {
        DxRect rect;
        dx_memzero(&rect, sizeof(rect));
        if (dx_win_get_rect(hwnd, &rect))
        {
            const long long client_w = (long long)rect.right - rect.left;
            const long long client_h = (long long)rect.bottom - rect.top;
            if (w == 0 && client_w > 0 && client_w <= 0xFFFFFFFFLL)
                w = (UINT)client_w;
            if (h == 0 && client_h > 0 && client_h <= 0xFFFFFFFFLL)
                h = (UINT)client_h;
        }
    }
    if (w == 0)
        w = 640;
    if (h == 0)
        h = 480;
    IDXGISwapChainImpl* sc = (IDXGISwapChainImpl*)dx_heap_alloc(sizeof(IDXGISwapChainImpl));
    if (!sc)
        return NULL;
    dx_memzero(sc, sizeof(*sc));
    sc->lpVtbl = &g_sc_vtbl;
    sc->refcount = 1;
    sc->bb = dx_bb_create(hwnd, w, h);
    if (!sc->bb)
    {
        dx_heap_free(sc);
        return NULL;
    }
    return sc;
}

/* ---------------------------------------------------------------- *
 * IDXGIOutput                                                      *
 * ---------------------------------------------------------------- */

typedef struct IDXGIOutputImpl
{
    const IDXGIOutputVtbl* lpVtbl;
    ULONG refcount;
} IDXGIOutputImpl;

struct IDXGIOutputVtbl
{
    HRESULT (*QueryInterface)(IDXGIOutputImpl*, REFIID, void**);
    ULONG (*AddRef)(IDXGIOutputImpl*);
    ULONG (*Release)(IDXGIOutputImpl*);
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void* GetPrivateData;
    void* GetParent;
    HRESULT (*GetDesc)(IDXGIOutputImpl*, void* desc);
    void* GetDisplayModeList;
    void* FindClosestMatchingMode;
    void* WaitForVBlank;
    void* TakeOwnership;
    void* ReleaseOwnership;
    void* GetGammaControlCapabilities;
    void* SetGammaControl;
    void* GetGammaControl;
    void* SetDisplaySurface;
    void* GetDisplaySurfaceData;
    void* GetFrameStatistics;
};

static HRESULT out_QueryInterface(IDXGIOutputImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) || dx_guid_eq(riid, &kIID_IDXGIOutput))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG out_AddRef(IDXGIOutputImpl* self)
{
    return ++self->refcount;
}
static ULONG out_Release(IDXGIOutputImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT out_GetDesc(IDXGIOutputImpl* self, void* desc)
{
    (void)self;
    /* DXGI_OUTPUT_DESC is 96 bytes. Layout:
     *   wchar_t DeviceName[32]   (64 B)
     *   RECT DesktopCoordinates  (16 B at +64)
     *   BOOL AttachedToDesktop   (4  B at +80)
     *   DXGI_MODE_ROTATION       (4  B at +84)
     *   HMONITOR Monitor         (8  B at +88)
     * The smoke apps mostly read DeviceName + AttachedToDesktop. */
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 96);
    static const WORD kName[] = {'D', 'u', 'e', 't', 'O', 'S', 0};
    WORD* dst = (WORD*)d;
    for (UINT i = 0; i < (sizeof(kName) / sizeof(kName[0])) && i < 32; ++i)
        dst[i] = kName[i];
    /* DesktopCoordinates: 0,0 → 1280,720. */
    *(LONG*)(d + 64) = 0;
    *(LONG*)(d + 68) = 0;
    *(LONG*)(d + 72) = 1280;
    *(LONG*)(d + 76) = 720;
    *(BOOL*)(d + 80) = 1; /* AttachedToDesktop */
    *(UINT*)(d + 84) = 0; /* Rotation = UNSPECIFIED */
    return DX_S_OK;
}

/* GetDisplayModeList(format, flags, *numModes, *modes) — slot 8.
 * On the first call (modes == NULL) the caller passes *numModes
 * unread and we report how many modes the output supports. On the
 * second call (modes != NULL) we fill the array up to *numModes.
 * v0 advertises a single 1280x720 mode at 60 Hz. */
static HRESULT out_GetDisplayModeList(IDXGIOutputImpl* self, UINT format, UINT flags, UINT* num, void* modes)
{
    (void)self;
    (void)format;
    (void)flags;
    if (!num)
        return DX_E_POINTER;
    if (!modes)
    {
        *num = 1;
        return DX_S_OK;
    }
    if (*num < 1)
        return DXGI_ERROR_INVALID_CALL;
    /* DXGI_MODE_DESC (28 B):
     *   UINT Width(0), UINT Height(4),
     *   DXGI_RATIONAL RefreshRate { UINT Numerator(8), Denominator(12) },
     *   DXGI_FORMAT Format(16),
     *   DXGI_MODE_SCANLINE_ORDER ScanlineOrdering(20),
     *   DXGI_MODE_SCALING Scaling(24). */
    BYTE* m = (BYTE*)modes;
    dx_memzero(m, 28);
    *(UINT*)(m + 0) = 1280;
    *(UINT*)(m + 4) = 720;
    *(UINT*)(m + 8) = 60;
    *(UINT*)(m + 12) = 1;
    *(UINT*)(m + 16) = 87; /* B8G8R8A8_UNORM */
    *num = 1;
    return DX_S_OK;
}

/* FindClosestMatchingMode(input, output, ?concernedDevice) — slot 9.
 * v0 returns the same one-mode table as GetDisplayModeList. */
static HRESULT out_FindClosestMatchingMode(IDXGIOutputImpl* self, const void* input, void* out, void* dev)
{
    (void)self;
    (void)input;
    (void)dev;
    if (!out)
        return DX_E_POINTER;
    BYTE* m = (BYTE*)out;
    dx_memzero(m, 28);
    *(UINT*)(m + 0) = 1280;
    *(UINT*)(m + 4) = 720;
    *(UINT*)(m + 8) = 60;
    *(UINT*)(m + 12) = 1;
    *(UINT*)(m + 16) = 87;
    return DX_S_OK;
}

/* WaitForVBlank — slot 10. Software output → no real vblank to wait
 * on; success-immediate matches what apps want. */
static HRESULT out_WaitForVBlank(IDXGIOutputImpl* self)
{
    (void)self;
    return DX_S_OK;
}

static const IDXGIOutputVtbl g_out_vtbl = {
    out_QueryInterface,
    out_AddRef,
    out_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    out_GetDesc,
    out_GetDisplayModeList,
    out_FindClosestMatchingMode,
    out_WaitForVBlank,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
};

static IDXGIOutputImpl* output_alloc(void)
{
    IDXGIOutputImpl* o = (IDXGIOutputImpl*)dx_heap_alloc(sizeof(IDXGIOutputImpl));
    if (!o)
        return NULL;
    o->lpVtbl = &g_out_vtbl;
    o->refcount = 1;
    return o;
}

/* ---------------------------------------------------------------- *
 * IDXGIAdapter / IDXGIAdapter1                                     *
 * ---------------------------------------------------------------- */

typedef struct IDXGIAdapterImpl
{
    const IDXGIAdapterVtbl* lpVtbl;
    ULONG refcount;
    BOOL output_enumerated;
} IDXGIAdapterImpl;

struct IDXGIAdapterVtbl
{
    /* IUnknown (0..2) */
    HRESULT (*QueryInterface)(IDXGIAdapterImpl*, REFIID, void**);
    ULONG (*AddRef)(IDXGIAdapterImpl*);
    ULONG (*Release)(IDXGIAdapterImpl*);
    /* IDXGIObject (3..6) */
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void* GetPrivateData;
    void* GetParent;
    /* IDXGIAdapter (7..9) */
    HRESULT (*EnumOutputs)(IDXGIAdapterImpl*, UINT idx, void** out);
    HRESULT (*GetDesc)(IDXGIAdapterImpl*, void* desc);
    void* CheckInterfaceSupport;
    /* IDXGIAdapter1 (10) */
    HRESULT (*GetDesc1)(IDXGIAdapterImpl*, void* desc);
    /* IDXGIAdapter2 (11) */
    HRESULT (*GetDesc2)(IDXGIAdapterImpl*, void* desc);
    /* IDXGIAdapter3 (12..17) */
    void* RegisterHardwareContentProtectionTeardownStatusEvent;
    void* UnregisterHardwareContentProtectionTeardownStatus;
    HRESULT (*QueryVideoMemoryInfo)(IDXGIAdapterImpl*, UINT node_idx, UINT seg_group, void* info);
    void* SetVideoMemoryReservation;
    void* RegisterVideoMemoryBudgetChangeNotificationEvent;
    void* UnregisterVideoMemoryBudgetChangeNotification;
};

static HRESULT ad_QueryInterface(IDXGIAdapterImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIAdapter) || dx_guid_eq(riid, &kIID_IDXGIAdapter1) ||
        dx_guid_eq(riid, &kIID_IDXGIAdapter2) || dx_guid_eq(riid, &kIID_IDXGIAdapter3))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG ad_AddRef(IDXGIAdapterImpl* self)
{
    return ++self->refcount;
}
static ULONG ad_Release(IDXGIAdapterImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT ad_GetParent(IDXGIAdapterImpl* self, REFIID riid, void** out)
{
    (void)self;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = factory_alloc();
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}

static HRESULT ad_EnumOutputs(IDXGIAdapterImpl* self, UINT idx, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (idx != 0)
        return DXGI_ERROR_NOT_FOUND;
    IDXGIOutputImpl* o = output_alloc();
    if (!o)
        return DX_E_OUTOFMEMORY;
    *out = o;
    self->output_enumerated = 1;
    return DX_S_OK;
}

/* DXGI_ADAPTER_DESC layout (304 bytes total):
 *   wchar_t Description[128]    (256 bytes)
 *   UINT VendorId               (4)
 *   UINT DeviceId               (4)
 *   UINT SubSysId               (4)
 *   UINT Revision               (4)
 *   SIZE_T DedicatedVideoMemory (8)
 *   SIZE_T DedicatedSystemMemory(8)
 *   SIZE_T SharedSystemMemory   (8)
 *   LUID AdapterLuid            (8)
 * = 304 bytes. */
static HRESULT ad_GetDesc(IDXGIAdapterImpl* self, void* desc)
{
    (void)self;
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 304);
    /* "DuetOS Software Adapter" in UTF-16 LE, hand-encoded. */
    static const WORD kName[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'S', 'o', 'f', 't', 'w',
                                 'a', 'r', 'e', ' ', 'A', 'd', 'a', 'p', 't', 'e', 'r', 0};
    WORD* dst = (WORD*)d;
    for (UINT i = 0; i < (sizeof(kName) / sizeof(kName[0])) && i < 128; ++i)
        dst[i] = kName[i];
    /* The Microsoft software-adapter PCI tuple. WARP / Basic Render
     * use 0x1414/0x008C; we reuse 0x1414 + a unique device id so apps
     * can distinguish a DuetOS-software adapter from a real GPU. */
    *(UINT*)(d + 256) = 0x1414;       /* VendorId = Microsoft */
    *(UINT*)(d + 260) = 0xD0E5;       /* DeviceId = "DuET-Software" tag */
    *(UINT*)(d + 264) = 0;            /* SubSysId */
    *(UINT*)(d + 268) = 0;            /* Revision */
    *(SIZE_T*)(d + 272) = 256u << 20; /* DedicatedVideoMemory = 256 MiB */
    *(SIZE_T*)(d + 280) = 0;          /* DedicatedSystemMemory */
    *(SIZE_T*)(d + 288) = 512u << 20; /* SharedSystemMemory = 512 MiB */
    /* AdapterLuid: any nonzero pair is fine; some apps hash on it. */
    *(UINT*)(d + 296) = 0xD0E50001;
    *(UINT*)(d + 300) = 0;
    return DX_S_OK;
}

/* DXGI_ADAPTER_DESC1::Flags: 0 = hardware adapter (the GPU path); apps often skip SOFTWARE adapters. */
#define DXGI_ADAPTER_FLAG_NONE_C 0u

static HRESULT ad_GetDesc1(IDXGIAdapterImpl* self, void* desc)
{
    /* DXGI_ADAPTER_DESC1 = DXGI_ADAPTER_DESC (304 B) + UINT Flags (4 B, padded to 312 B). */
    if (!desc)
        return DX_E_POINTER;
    dx_memzero(desc, 312);
    HRESULT hr = ad_GetDesc(self, desc);
    *(UINT*)((BYTE*)desc + 304) = DXGI_ADAPTER_FLAG_NONE_C;
    return hr;
}

static HRESULT ad_GetDesc2(IDXGIAdapterImpl* self, void* desc)
{
    /* DXGI_ADAPTER_DESC2 = DXGI_ADAPTER_DESC1 + 2 preemption enums (320 B). */
    if (!desc)
        return DX_E_POINTER;
    dx_memzero(desc, 320);
    HRESULT hr = ad_GetDesc(self, desc);
    *(UINT*)((BYTE*)desc + 304) = DXGI_ADAPTER_FLAG_NONE_C;
    return hr;
}

static HRESULT ad_QueryVideoMemoryInfo(IDXGIAdapterImpl* self, UINT node_idx, UINT seg_group, void* info)
{
    (void)self;
    (void)node_idx;
    (void)seg_group;
    if (!info)
        return DX_E_POINTER;
    /* DXGI_QUERY_VIDEO_MEMORY_INFO (32 bytes):
     *   +0 UINT64 Budget, +8 UINT64 CurrentUsage,
     *   +16 UINT64 AvailableForReservation, +24 UINT64 CurrentReservation. */
    BYTE* p = (BYTE*)info;
    *(UINT64*)(p + 0) = (UINT64)(256u << 20);
    *(UINT64*)(p + 8) = (UINT64)(16u << 20);
    *(UINT64*)(p + 16) = (UINT64)(128u << 20);
    *(UINT64*)(p + 24) = 0;
    return DX_S_OK;
}

static const IDXGIAdapterVtbl g_ad_vtbl = {
    ad_QueryInterface,       ad_AddRef,  ad_Release, DX_HSTUB,    DX_HSTUB,    DX_HSTUB, (void*)ad_GetParent,
    ad_EnumOutputs,          ad_GetDesc, DX_HSTUB,   ad_GetDesc1, ad_GetDesc2, DX_HSTUB, DX_VSTUB,
    ad_QueryVideoMemoryInfo, DX_HSTUB,   DX_HSTUB,   DX_VSTUB,
};

static IDXGIAdapterImpl* adapter_alloc(void)
{
    IDXGIAdapterImpl* a = (IDXGIAdapterImpl*)dx_heap_alloc(sizeof(IDXGIAdapterImpl));
    if (!a)
        return NULL;
    dx_memzero(a, sizeof(*a));
    a->lpVtbl = &g_ad_vtbl;
    a->refcount = 1;
    return a;
}

/* ---------------------------------------------------------------- *
 * IDXGIFactory / 1 / 2                                             *
 * ---------------------------------------------------------------- */

typedef struct IDXGIFactoryImpl
{
    const IDXGIFactoryVtbl* lpVtbl;
    ULONG refcount;
} IDXGIFactoryImpl;

struct IDXGIFactoryVtbl
{
    /* IUnknown + IDXGIObject (0..6) */
    HRESULT (*QueryInterface)(IDXGIFactoryImpl*, REFIID, void**);
    ULONG (*AddRef)(IDXGIFactoryImpl*);
    ULONG (*Release)(IDXGIFactoryImpl*);
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void* GetPrivateData;
    void* GetParent;
    /* IDXGIFactory (7..12) */
    HRESULT (*EnumAdapters)(IDXGIFactoryImpl*, UINT idx, void** out);
    void* MakeWindowAssociation;
    void* GetWindowAssociation;
    HRESULT (*CreateSwapChain)(IDXGIFactoryImpl*, void* device, void* desc, void** out);
    void* CreateSoftwareAdapter;
    /* IDXGIFactory1 (12..14) */
    HRESULT (*EnumAdapters1)(IDXGIFactoryImpl*, UINT idx, void** out);
    BOOL (*IsCurrent)(IDXGIFactoryImpl*);
    /* IDXGIFactory2 (14..27) */
    BOOL (*IsWindowedStereoEnabled)(IDXGIFactoryImpl*);
    HRESULT(*CreateSwapChainForHwnd)
    (IDXGIFactoryImpl*, void* device, HWND hwnd, const void* desc, const void* fsdesc, void* restrict_output,
     void** out);
    void* CreateSwapChainForCoreWindow;
    void* GetSharedResourceAdapterLuid;
    void* RegisterStereoStatusWindow;
    void* RegisterStereoStatusEvent;
    void* UnregisterStereoStatus;
    void* RegisterOcclusionStatusWindow;
    void* RegisterOcclusionStatusEvent;
    void* UnregisterOcclusionStatus;
    void* CreateSwapChainForComposition;
    /* IDXGIFactory3 (25) */
    UINT (*GetCreationFlags)(IDXGIFactoryImpl*);
    /* IDXGIFactory4 (26..27) */
    HRESULT (*EnumAdapterByLuid)(IDXGIFactoryImpl*, UINT64 luid, REFIID riid, void** out);
    HRESULT (*EnumWarpAdapter)(IDXGIFactoryImpl*, REFIID riid, void** out);
};

static HRESULT fac_QueryInterface(IDXGIFactoryImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory) || dx_guid_eq(riid, &kIID_IDXGIFactory1) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory2) || dx_guid_eq(riid, &kIID_IDXGIFactory3) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory4))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG fac_AddRef(IDXGIFactoryImpl* self)
{
    return ++self->refcount;
}
static ULONG fac_Release(IDXGIFactoryImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT fac_EnumAdapters(IDXGIFactoryImpl* self, UINT idx, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (idx != 0)
        return DXGI_ERROR_NOT_FOUND;
    IDXGIAdapterImpl* a = adapter_alloc();
    if (!a)
        return DX_E_OUTOFMEMORY;
    *out = a;
    return DX_S_OK;
}

/* DXGI_SWAP_CHAIN_DESC offsets (Win32 ABI):
 *   +0:  DXGI_MODE_DESC BufferDesc {
 *           UINT Width  (+0)
 *           UINT Height (+4)
 *           DXGI_RATIONAL RefreshRate (+8 +12)
 *           DXGI_FORMAT Format (+16)
 *           UINT ScanlineOrdering (+20)
 *           UINT Scaling (+24) }      = 28 bytes
 *   +28: DXGI_SAMPLE_DESC SampleDesc { UINT Count, Quality } = 8
 *   +36: DXGI_USAGE BufferUsage     = 4
 *   +40: UINT BufferCount           = 4
 *   +44: HWND OutputWindow          = 8 (after pad to 8)
 *      → struct is __declspec(align(8)) so OutputWindow lives at +48
 *   +48: HWND OutputWindow          = 8
 *   +56: BOOL Windowed              = 4
 *   +60: DXGI_SWAP_EFFECT SwapEffect= 4
 *   +64: UINT Flags                 = 4
 * Width/Height/HWND are what we need. */
static HRESULT fac_CreateSwapChain(IDXGIFactoryImpl* self, void* device, void* desc, void** out)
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
    IDXGISwapChainImpl* sc = swap_chain_alloc(hwnd, w, h);
    if (!sc)
        return DX_E_OUTOFMEMORY;
    *out = sc;
    return DX_S_OK;
}

/* DXGI_SWAP_CHAIN_DESC1: Width @0, Height @4, Format @8 ... no HWND
 * (HWND is the explicit hwnd param of CreateSwapChainForHwnd). */
static HRESULT fac_CreateSwapChainForHwnd(IDXGIFactoryImpl* self, void* device, HWND hwnd, const void* desc,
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
    IDXGISwapChainImpl* sc = swap_chain_alloc(hwnd, w, h);
    if (!sc)
        return DX_E_OUTOFMEMORY;
    *out = sc;
    return DX_S_OK;
}

static BOOL fac_IsCurrent(IDXGIFactoryImpl* self)
{
    (void)self;
    return 1;
}
static BOOL fac_IsWindowedStereoEnabled(IDXGIFactoryImpl* self)
{
    (void)self;
    return 0;
}

static UINT fac_GetCreationFlags(IDXGIFactoryImpl* self)
{
    (void)self;
    return 0;
}

static HRESULT fac_EnumAdapterByLuid(IDXGIFactoryImpl* self, UINT64 luid, REFIID riid, void** out)
{
    (void)self;
    (void)luid;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    IDXGIAdapterImpl* a = adapter_alloc();
    if (!a)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = a;
    return DX_S_OK;
}

static HRESULT fac_EnumWarpAdapter(IDXGIFactoryImpl* self, REFIID riid, void** out)
{
    return fac_EnumAdapterByLuid(self, 0, riid, out);
}

static const IDXGIFactoryVtbl g_fac_vtbl = {
    fac_QueryInterface,
    fac_AddRef,
    fac_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB, /* IDXGIObject */
    fac_EnumAdapters,
    DX_HSTUB,
    DX_HSTUB,
    fac_CreateSwapChain,
    DX_HSTUB,
    fac_EnumAdapters,
    fac_IsCurrent, /* Factory1 */
    fac_IsWindowedStereoEnabled,
    fac_CreateSwapChainForHwnd, /* Factory2 */
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    fac_GetCreationFlags, /* Factory3 */
    fac_EnumAdapterByLuid,
    fac_EnumWarpAdapter, /* Factory4 */
};

static IDXGIFactoryImpl* factory_alloc(void)
{
    IDXGIFactoryImpl* f = (IDXGIFactoryImpl*)dx_heap_alloc(sizeof(IDXGIFactoryImpl));
    if (!f)
        return NULL;
    dx_memzero(f, sizeof(*f));
    f->lpVtbl = &g_fac_vtbl;
    f->refcount = 1;
    return f;
}

/* ---------------------------------------------------------------- *
 * Exported entry points                                            *
 * ---------------------------------------------------------------- */

__declspec(dllexport) HRESULT CreateDXGIFactory(REFIID riid, void** factory)
{
    (void)riid;
    dx_gfx_trace(3);
    if (!factory)
        return DX_E_POINTER;
    IDXGIFactoryImpl* f = factory_alloc();
    if (!f)
    {
        *factory = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *factory = f;
    return DX_S_OK;
}

__declspec(dllexport) HRESULT CreateDXGIFactory1(REFIID riid, void** factory)
{
    return CreateDXGIFactory(riid, factory);
}

__declspec(dllexport) HRESULT CreateDXGIFactory2(UINT flags, REFIID riid, void** factory)
{
    (void)flags;
    return CreateDXGIFactory(riid, factory);
}

/* DXGIGetDebugInterface{1} — many runtime tools probe these even
 * when DXGI debug isn't installed. Returning DXGI_ERROR_NOT_FOUND
 * matches Windows' behaviour on a system without the debug layer. */
__declspec(dllexport) HRESULT DXGIGetDebugInterface(REFIID riid, void** dbg)
{
    (void)riid;
    if (dbg)
        *dbg = NULL;
    return DXGI_ERROR_NOT_FOUND;
}

__declspec(dllexport) HRESULT DXGIGetDebugInterface1(UINT flags, REFIID riid, void** dbg)
{
    (void)flags;
    return DXGIGetDebugInterface(riid, dbg);
}

/* DXGIDeclareAdapterRemovalSupport — a no-op success on systems
 * with a single software adapter. */
__declspec(dllexport) HRESULT DXGIDeclareAdapterRemovalSupport(void)
{
    return DX_S_OK;
}
