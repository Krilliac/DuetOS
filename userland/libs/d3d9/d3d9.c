/*
 * userland/libs/d3d9/d3d9.c — DuetOS D3D9 v0.
 *
 * Real IDirect3D9 + IDirect3DDevice9: the fixed-function pipeline for
 * FVF vertices, drawn by the shared rasterizer in dx_raster.h with near
 * clipping, a depth buffer, culling, blending and the stage 0 texture
 * modulated with the diffuse colour. Vertex and pixel shaders, lighting
 * and the texture stage states return D3DERR-style codes via DX_HSTUB.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10120000).
 */

#include "../dx_shared.h"
#include "../dx_raster.h"
#include "../dx_sdk_layout.h"

/* IIDs */
static const DxGuid kIID_IDirect3D9 = {0x81bdcbca, 0x64d4, 0x426d, {0xae, 0x8d, 0xad, 0x01, 0x47, 0xf4, 0x27, 0x5c}};
static const DxGuid kIID_IDirect3DDevice9 = {
    0xd0223b96, 0xbf7a, 0x43fd, {0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb}};
static const DxGuid kIID_IDirect3DResource9 = {
    0x05eec05d, 0x8f7d, 0x4362, {0xb9, 0x99, 0xd1, 0xba, 0xf3, 0x57, 0xc7, 0x04}};
static const DxGuid kIID_IDirect3DVertexBuffer9 = {
    0xb64bb1b5, 0xfd70, 0x4df6, {0xbf, 0x91, 0x19, 0xd0, 0xa1, 0x24, 0x55, 0xe3}};
static const DxGuid kIID_IDirect3DIndexBuffer9 = {
    0x7c9dd65e, 0xd3f7, 0x4529, {0xac, 0xee, 0x78, 0x58, 0x30, 0xac, 0xde, 0x35}};
static const DxGuid kIID_IDirect3DSwapChain9 = {
    0x794950f2, 0xadfc, 0x458a, {0x90, 0x5e, 0x10, 0xa1, 0x0b, 0x0b, 0x50, 0x3b}};
static const DxGuid kIID_IDirect3DSurface9 = {
    0x0cfbaf3a, 0x9ff6, 0x429a, {0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b}};
static const DxGuid kIID_IDirect3DTexture9 = {
    0x85c31227, 0x3de5, 0x4f00, {0x9b, 0x3a, 0xf1, 0x1a, 0xc3, 0x8c, 0x18, 0xb5}};

/* ---------------------------------------------------------------- *
 * IDirect3DResource9 / IDirect3DVertexBuffer9 / IDirect3DIndexBuf9 *
 *                                                                  *
 * Backing-store COM objects for the geometry side of the FF        *
 * pipeline. Each carries a refcount, byte size, and its bytes      *
 * trailing the COM head — same shape as D3D11's buffer impl.       *
 *                                                                  *
 * Vtable shape (matches IDirect3DResource9 + the per-buffer        *
 * subclass):                                                       *
 *   IUnknown(3) + Resource9(8: GetDevice, SetPrivateData,          *
 *     GetPrivateData, FreePrivateData, SetPriority, GetPriority,   *
 *     PreLoad, GetType) + Buffer9(4: Lock, Unlock, GetDesc).       *
 * Total: 14 slots for VB/IB; texture is bigger (we use 18 slots).  *
 * ---------------------------------------------------------------- */

#define D9_BUF_VTBL_SLOTS 16
#define D9_TEX_VTBL_SLOTS 22 /* IDirect3DTexture9: 0..21, AddDirtyRect last */
#define D9_TEXTURE_MAX 8192u /* D3DCAPS9.MaxTextureWidth, so the byte count fits a UINT */
#define D9_FMT_A8R8G8B8 21u
#define D9_FMT_X8R8G8B8 22u
#define D9_D3DERR_INVALIDCALL 0x8876086cUL  /* MAKE_D3DHRESULT(2156) */
#define D9_D3DERR_NOTAVAILABLE 0x8876086aUL /* MAKE_D3DHRESULT(2154) */

typedef struct D9BufImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT kind; /* 0 = VB, 1 = IB, 2 = texture */
    UINT bytes;
    UINT stride;     /* VB: vertex stride; IB: 2 (16-bit) or 4 (32-bit); tex: row pitch */
    UINT format_fvf; /* VB: FVF; IB: 16/32-bit format; tex: D3DFORMAT */
    UINT width;      /* texture only */
    UINT height;     /* texture only */
    BYTE storage[1];
} D9BufImpl;

static void* g_d9_vb_vtbl[D9_BUF_VTBL_SLOTS];
static void* g_d9_ib_vtbl[D9_BUF_VTBL_SLOTS];
static void* g_d9_tex_vtbl[D9_TEX_VTBL_SLOTS];

static HRESULT d9buf_QueryInterface(D9BufImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirect3DResource9))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    if (self->kind == 0 && dx_guid_eq(riid, &kIID_IDirect3DVertexBuffer9))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    if (self->kind == 1 && dx_guid_eq(riid, &kIID_IDirect3DIndexBuffer9))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    if (self->kind == 2 && dx_guid_eq(riid, &kIID_IDirect3DTexture9))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG d9buf_AddRef(D9BufImpl* self)
{
    return ++self->refcount;
}
static ULONG d9buf_Release(D9BufImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

/* Lock(offset, sizeToLock, **ppData, flags) — slot 11 for VB/IB. */
static HRESULT d9buf_Lock(D9BufImpl* self, UINT offset, UINT size, void** out, DWORD flags)
{
    (void)size;
    (void)flags;
    if (!out)
        return DX_E_POINTER;
    if (offset >= self->bytes)
    {
        *out = NULL;
        return DX_E_INVALIDARG;
    }
    *out = self->storage + offset;
    return DX_S_OK;
}
static HRESULT d9buf_Unlock(D9BufImpl* self)
{
    (void)self;
    return DX_S_OK;
}

/* GetDesc — slot 13 for VB. D3DVERTEXBUFFER_DESC: Format(0), Type(4),
 * Usage(8), Pool(12), Size(16) = 20 bytes. */
static HRESULT d9vb_GetDesc(D9BufImpl* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 20);
    *(UINT*)(d + 0) = 0;            /* Format = D3DFMT_VERTEXDATA */
    *(UINT*)(d + 4) = 1;            /* Type = D3DRTYPE_VERTEXBUFFER */
    *(UINT*)(d + 8) = 0;            /* Usage */
    *(UINT*)(d + 12) = 0;           /* Pool = D3DPOOL_DEFAULT */
    *(UINT*)(d + 16) = self->bytes; /* Size */
    return DX_S_OK;
}
/* IB GetDesc: Format(0), Type(4), Usage(8), Pool(12), Size(16). */
static HRESULT d9ib_GetDesc(D9BufImpl* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 20);
    *(UINT*)(d + 0) = self->format_fvf; /* D3DFMT_INDEX16 = 101 / INDEX32 = 102 */
    *(UINT*)(d + 4) = 1;                /* Type */
    *(UINT*)(d + 16) = self->bytes;
    return DX_S_OK;
}

/* IDirect3DTexture9. */
// GAP: one level, and no GetSurfaceLevel — revisit with IDirect3DSurface9 objects.
static DWORD d9tex_GetLevelCount(D9BufImpl* self)
{
    (void)self;
    return 1;
}

/* D3DSURFACE_DESC: Format, Type, Usage, Pool, MultiSampleType,
 * MultiSampleQuality, Width, Height = 32 bytes. */
static HRESULT d9tex_GetLevelDesc(D9BufImpl* self, UINT level, void* desc)
{
    if (!desc || level != 0)
        return D9_D3DERR_INVALIDCALL;
    DWORD* d = (DWORD*)desc;
    dx_memzero(d, 32);
    d[0] = self->format_fvf;
    d[1] = 3; /* D3DRTYPE_TEXTURE */
    d[3] = 1; /* D3DPOOL_MANAGED */
    d[6] = self->width;
    d[7] = self->height;
    return DX_S_OK;
}

/* LockRect(level, D3DLOCKED_RECT*, RECT*, flags) -- slot 19. D3DLOCKED_RECT is
 * INT Pitch, then void* pBits at offset 8. The bits start at the rect's corner. */
static HRESULT d9tex_LockRect(D9BufImpl* self, UINT level, void* locked, const LONG* rect, DWORD flags)
{
    (void)flags;
    if (!locked)
        return D9_D3DERR_INVALIDCALL;
    dx_memzero(locked, 16);
    if (level != 0)
        return D9_D3DERR_INVALIDCALL;
    SIZE_T at = 0;
    if (rect)
    {
        if (rect[0] < 0 || rect[1] < 0 || rect[2] <= rect[0] || rect[3] <= rect[1] || (UINT)rect[2] > self->width ||
            (UINT)rect[3] > self->height)
            return D9_D3DERR_INVALIDCALL;
        at = (SIZE_T)(UINT)rect[1] * self->stride + (SIZE_T)(UINT)rect[0] * 4u;
    }
    *(INT*)locked = (INT)self->stride;
    *(void**)((BYTE*)locked + 8) = self->storage + at;
    return DX_S_OK;
}
static HRESULT d9tex_UnlockRect(D9BufImpl* self, UINT level)
{
    (void)self;
    return level == 0 ? DX_S_OK : D9_D3DERR_INVALIDCALL;
}

static void d9buf_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D9_BUF_VTBL_SLOTS; ++i)
    {
        g_d9_vb_vtbl[i] = DX_HSTUB;
        g_d9_ib_vtbl[i] = DX_HSTUB;
    }
    for (int i = 0; i < D9_TEX_VTBL_SLOTS; ++i)
        g_d9_tex_vtbl[i] = DX_HSTUB;
    g_d9_vb_vtbl[0] = (void*)d9buf_QueryInterface;
    g_d9_vb_vtbl[1] = (void*)d9buf_AddRef;
    g_d9_vb_vtbl[2] = (void*)d9buf_Release;
    g_d9_vb_vtbl[11] = (void*)d9buf_Lock; /* slot 11 = Lock */
    g_d9_vb_vtbl[12] = (void*)d9buf_Unlock;
    g_d9_vb_vtbl[13] = (void*)d9vb_GetDesc;
    g_d9_ib_vtbl[0] = (void*)d9buf_QueryInterface;
    g_d9_ib_vtbl[1] = (void*)d9buf_AddRef;
    g_d9_ib_vtbl[2] = (void*)d9buf_Release;
    g_d9_ib_vtbl[11] = (void*)d9buf_Lock;
    g_d9_ib_vtbl[12] = (void*)d9buf_Unlock;
    g_d9_ib_vtbl[13] = (void*)d9ib_GetDesc;
    g_d9_tex_vtbl[0] = (void*)d9buf_QueryInterface;
    g_d9_tex_vtbl[1] = (void*)d9buf_AddRef;
    g_d9_tex_vtbl[2] = (void*)d9buf_Release;
    g_d9_tex_vtbl[13] = (void*)d9tex_GetLevelCount;
    g_d9_tex_vtbl[17] = (void*)d9tex_GetLevelDesc;
    g_d9_tex_vtbl[19] = (void*)d9tex_LockRect;
    g_d9_tex_vtbl[20] = (void*)d9tex_UnlockRect;
}

static D9BufImpl* d9_buf_alloc(UINT kind, UINT bytes, UINT stride, UINT format_fvf)
{
    d9buf_init_vtbl_once();
    if (bytes == 0)
        bytes = 1;
    D9BufImpl* b = (D9BufImpl*)dx_heap_alloc(sizeof(D9BufImpl) + bytes);
    if (!b)
        return NULL;
    dx_memzero(b, sizeof(D9BufImpl));
    b->lpVtbl = (kind == 0) ? g_d9_vb_vtbl : (kind == 1) ? g_d9_ib_vtbl : g_d9_tex_vtbl;
    b->refcount = 1;
    b->kind = kind;
    b->bytes = bytes;
    b->stride = stride;
    b->format_fvf = format_fvf;
    return b;
}

/* ---------------------------------------------------------------- *
 * IDirect3DDevice9                                                 *
 *                                                                  *
 * 119-method vtable. v0.1 follows the canonical Win SDK d3d9.h     *
 * slot ordering (earlier revisions had off-by-N drift):            *
 *                                                                  *
 *   0..2  IUnknown                                                 *
 *   3     TestCooperativeLevel                                     *
 *   4     GetAvailableTextureMem                                   *
 *   ...                                                            *
 *   17    Present                                                  *
 *   23    CreateTexture                                            *
 *   26    CreateVertexBuffer                                       *
 *   27    CreateIndexBuffer                                        *
 *   41    BeginScene                                               *
 *   42    EndScene                                                 *
 *   43    Clear                                                    *
 *   44    SetTransform                                             *
 *   45    GetTransform                                             *
 *   47    SetViewport                                              *
 *   57    SetRenderState                                           *
 *   58    GetRenderState                                           *
 *   65    SetTexture                                               *
 *   68    GetSamplerState                                          *
 *   69    SetSamplerState                                          *
 *   81    DrawPrimitive                                            *
 *   82    DrawIndexedPrimitive                                     *
 *   83    DrawPrimitiveUP                                          *
 *   89    SetFVF                                                   *
 *   90    GetFVF                                                   *
 *   100   SetStreamSource                                          *
 *   104   SetIndices                                               *
 *                                                                  *
 * Everything else returns E_NOTIMPL via DX_HSTUB / void via DX_VSTUB.*
 * ---------------------------------------------------------------- */

#define DEV9_VTBL_SLOTS 119
#define D9_RENDERSTATE_MAX 256

/* D3DRENDERSTATETYPE values the draw path reads. */
#define D9_RS_ZENABLE 7u
#define D9_RS_ZWRITEENABLE 14u
#define D9_RS_SRCBLEND 19u
#define D9_RS_DESTBLEND 20u
#define D9_RS_CULLMODE 22u
#define D9_RS_ZFUNC 23u
#define D9_RS_ALPHABLENDENABLE 27u
#define D9_RS_BLENDOP 171u
/* D3DSAMPLERSTATETYPE: 1 ADDRESSU, 2 ADDRESSV, 5 MAGFILTER; 13 is the last. */
#define D9_SAMPLERSTATE_MAX 14u

typedef struct D9DeviceImpl D9DeviceImpl;

/* The implicit swap chain and its back buffer live inside the device, so they
 * keep their identity across calls. Each reference on one also holds the
 * device; the device frees all three with its last reference. */
typedef struct D9ImplicitObject
{
    void* const* lpVtbl;
    ULONG refcount;
    D9DeviceImpl* device;
} D9ImplicitObject;

struct D9DeviceImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D9ImplicitObject swap_chain;
    D9ImplicitObject back_buffer;
    SdkD3DPresentParameters present; /* as created / reset, sizes and format filled in */
    HWND hwnd;
    DxBackBuffer* bb;

    /* Fixed-function pipeline state. Transforms are 4x4 row-major
     * (D3D9 uses row vectors: out = in * M). Render and sampler states are
     * kept by index; the draw path reads the D9_RS_* ones, the stage 0
     * texture with its address modes and magnification filter, the FVF,
     * stream 0, the index buffer and the three transforms. */
    DxMat4 transform_world;
    DxMat4 transform_view;
    DxMat4 transform_proj;
    DWORD render_state[D9_RENDERSTATE_MAX];
    DWORD fvf;
    D9BufImpl* stream_vb;
    UINT stream_offset;
    UINT stream_stride;
    D9BufImpl* index_buffer;
    D9BufImpl* texture; /* stage 0 */
    DWORD sampler_state[D9_SAMPLERSTATE_MAX];
    BOOL auto_depth; /* D3DPRESENT_PARAMETERS.EnableAutoDepthStencil: bb->depth is the depth buffer */
    int viewport_x, viewport_y, viewport_w, viewport_h;
    float viewport_min_z, viewport_max_z;
};

static HRESULT d9d_QueryInterface(D9DeviceImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirect3DDevice9))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG d9d_AddRef(D9DeviceImpl* self)
{
    return ++self->refcount;
}
static ULONG d9d_Release(D9DeviceImpl* self)
{
    if (--self->refcount == 0)
    {
        /* Drop the references SetStreamSource / SetIndices took. */
        if (self->stream_vb)
            d9buf_Release(self->stream_vb);
        if (self->index_buffer)
            d9buf_Release(self->index_buffer);
        if (self->texture)
            d9buf_Release(self->texture);
        if (self->bb)
            dx_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT d9d_BeginScene(D9DeviceImpl* self)
{
    (void)self;
    return DX_S_OK;
}
static HRESULT d9d_EndScene(D9DeviceImpl* self)
{
    (void)self;
    return DX_S_OK;
}

/* Clear(count, rects, flags, color, z, stencil). Color is a packed
 * D3DCOLOR (0xAARRGGBB). flags: 1 = D3DCLEAR_TARGET, 2 = ZBUFFER, 4 = STENCIL. */
// GAP: the rectangles are not read (the whole target is cleared) and there is no stencil buffer — revisit with scissor
// and stencil support.
static HRESULT d9d_Clear(D9DeviceImpl* self, DWORD count, const void* rects, DWORD flags, DWORD color, float z,
                         DWORD stencil)
{
    (void)count;
    (void)rects;
    (void)stencil;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG;
    if ((flags & 1u) && self->bb->pixels)
    {
        /* A D3DCOLOR is the back buffer's own BGRA8 word. */
        DWORD* px = (DWORD*)self->bb->pixels;
        const UINT pixels = self->bb->width * self->bb->height;
        for (UINT i = 0; i < pixels; ++i)
            px[i] = color;
    }
    if ((flags & 2u) && self->auto_depth && self->bb->depth)
    {
        const float depth = dxbc_clamp01(z); /* a NaN clears to 0 */
        for (UINT i = 0; i < self->bb->depth_count; ++i)
            self->bb->depth[i] = depth;
    }
    return DX_S_OK;
}

/* Present(srcRect, dstRect, hwndOverride, dirtyRgn) — slot 17. */
static HRESULT d9d_Present(D9DeviceImpl* self, const void* src, const void* dst, HWND hwnd_override, const void* dirty)
{
    (void)src;
    (void)dst;
    (void)dirty;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG;
    HWND saved = self->bb->hwnd;
    if (hwnd_override)
        self->bb->hwnd = hwnd_override;
    dx_gfx_trace(4);
    dx_bb_present(self->bb);
    self->bb->hwnd = saved;
    return DX_S_OK;
}

/* CreateVertexBuffer(length, usage, fvf, pool, ppVB, sharedHandle) — slot 26. */
static HRESULT d9d_CreateVertexBuffer(D9DeviceImpl* self, UINT length, DWORD usage, DWORD fvf, DWORD pool,
                                      D9BufImpl** ppvb, void* shared)
{
    (void)self;
    (void)usage;
    (void)pool;
    (void)shared;
    if (!ppvb)
        return DX_E_POINTER;
    *ppvb = d9_buf_alloc(0, length, 0, fvf);
    return *ppvb ? DX_S_OK : DX_E_OUTOFMEMORY;
}

/* CreateIndexBuffer(length, usage, format, pool, ppIB, sharedHandle) — slot 27.
 * format: D3DFMT_INDEX16 = 101, D3DFMT_INDEX32 = 102. */
static HRESULT d9d_CreateIndexBuffer(D9DeviceImpl* self, UINT length, DWORD usage, DWORD format, DWORD pool,
                                     D9BufImpl** ppib, void* shared)
{
    (void)self;
    (void)usage;
    (void)pool;
    (void)shared;
    if (!ppib)
        return DX_E_POINTER;
    UINT stride = (format == 102) ? 4 : 2;
    *ppib = d9_buf_alloc(1, length, stride, format);
    return *ppib ? DX_S_OK : DX_E_OUTOFMEMORY;
}

/* CreateTexture(w, h, levels, usage, format, pool, ppTex, shared) — slot 23. */
static HRESULT d9d_CreateTexture(D9DeviceImpl* self, UINT w, UINT h, UINT levels, DWORD usage, DWORD format, DWORD pool,
                                 D9BufImpl** pptex, void* shared)
{
    (void)self;
    (void)levels;
    (void)usage;
    (void)pool;
    (void)shared;
    if (!pptex)
        return DX_E_POINTER;
    *pptex = NULL;
    if (w == 0 || h == 0 || w > D9_TEXTURE_MAX || h > D9_TEXTURE_MAX)
        return D9_D3DERR_INVALIDCALL;
    // GAP: every format is stored as four bytes a texel, and only A8R8G8B8 and X8R8G8B8 are sampled — revisit with
    // the 16-bit and DXT formats.
    UINT bytes = w * h * 4;
    D9BufImpl* t = d9_buf_alloc(2, bytes, w * 4, format);
    if (!t)
    {
        *pptex = NULL;
        return DX_E_OUTOFMEMORY;
    }
    t->width = w;
    t->height = h;
    *pptex = t;
    return DX_S_OK;
}

/* SetTransform(state, matrix) / GetTransform — slots 44 / 45.
 * D3DTS_VIEW = 2, D3DTS_PROJECTION = 3, D3DTS_WORLD = 256.
 * Matrix is 16 floats. */
static HRESULT d9d_SetTransform(D9DeviceImpl* self, DWORD state, const void* matrix)
{
    if (!self || !matrix)
        return DX_E_POINTER;
    DxMat4 m;
    dx_memcpy(&m, matrix, sizeof(m));
    if (state == 256)
        self->transform_world = m;
    else if (state == 2)
        self->transform_view = m;
    else if (state == 3)
        self->transform_proj = m;
    return DX_S_OK;
}
static HRESULT d9d_GetTransform(D9DeviceImpl* self, DWORD state, void* out)
{
    if (!self || !out)
        return DX_E_POINTER;
    DxMat4* src = NULL;
    if (state == 256)
        src = &self->transform_world;
    else if (state == 2)
        src = &self->transform_view;
    else if (state == 3)
        src = &self->transform_proj;
    if (!src)
        return DX_E_INVALIDARG;
    dx_memcpy(out, src, sizeof(DxMat4));
    return DX_S_OK;
}

/* SetViewport — slot 47. D3DVIEWPORT9: X(0,4), Y(4,4), Width(8,4),
 * Height(12,4), MinZ(16,4), MaxZ(20,4). */
static HRESULT d9d_SetViewport(D9DeviceImpl* self, const void* vp)
{
    if (!self || !vp)
        return DX_E_POINTER;
    const DWORD* v = (const DWORD*)vp;
    self->viewport_x = (int)v[0];
    self->viewport_y = (int)v[1];
    self->viewport_w = (int)v[2];
    self->viewport_h = (int)v[3];
    float z[2];
    dx_memcpy(z, v + 4, sizeof(z));
    self->viewport_min_z = dxbc_clamp01(z[0]);
    self->viewport_max_z = dxbc_clamp01(z[1]);
    return DX_S_OK;
}

/* SetRenderState / GetRenderState — slots 57 / 58. */
static HRESULT d9d_SetRenderState(D9DeviceImpl* self, DWORD state, DWORD value)
{
    if (!self)
        return DX_E_POINTER;
    if (state < D9_RENDERSTATE_MAX)
        self->render_state[state] = value;
    return DX_S_OK;
}
static HRESULT d9d_GetRenderState(D9DeviceImpl* self, DWORD state, DWORD* out)
{
    if (!self || !out)
        return DX_E_POINTER;
    *out = (state < D9_RENDERSTATE_MAX) ? self->render_state[state] : 0;
    return DX_S_OK;
}

/* SetFVF / GetFVF — slots 89 / 90. */
static HRESULT d9d_SetFVF(D9DeviceImpl* self, DWORD fvf)
{
    if (self)
        self->fvf = fvf;
    return DX_S_OK;
}
static HRESULT d9d_GetFVF(D9DeviceImpl* self, DWORD* out)
{
    if (!out)
        return DX_E_POINTER;
    *out = self ? self->fvf : 0;
    return DX_S_OK;
}

/* SetStreamSource(streamNumber, vb, offset, stride) — slot 100. The device
 * holds a COM reference on the bound buffer, as the D3D9 runtime does, so an
 * app that Releases its VB while it is still bound cannot leave the draw
 * path reading freed storage. */
static HRESULT d9d_SetStreamSource(D9DeviceImpl* self, UINT stream, D9BufImpl* vb, UINT offset, UINT stride)
{
    if (!self)
        return DX_E_POINTER;
    if (stream >= 16u) /* D3DCAPS9.MaxStreams */
        return D9_D3DERR_INVALIDCALL;
    // GAP: streams 1..15 are accepted and ignored (FVF draws read stream 0 only) — revisit with vertex declarations.
    if (stream != 0)
        return DX_S_OK;
    D9BufImpl* nvb = (vb && vb->lpVtbl == g_d9_vb_vtbl) ? vb : NULL;
    if (nvb)
        d9buf_AddRef(nvb);
    if (self->stream_vb)
        d9buf_Release(self->stream_vb);
    self->stream_vb = nvb;
    self->stream_offset = offset;
    self->stream_stride = stride;
    return DX_S_OK;
}

/* SetIndices(ib) — slot 104. Holds a COM reference like SetStreamSource. */
static HRESULT d9d_SetIndices(D9DeviceImpl* self, D9BufImpl* ib)
{
    if (!self)
        return DX_E_POINTER;
    D9BufImpl* nib = (ib && ib->lpVtbl == g_d9_ib_vtbl) ? ib : NULL;
    if (nib)
        d9buf_AddRef(nib);
    if (self->index_buffer)
        d9buf_Release(self->index_buffer);
    self->index_buffer = nib;
    return DX_S_OK;
}

/* SetTexture(stage, tex) — slot 65. Holds a COM reference like
 * SetStreamSource. */
// GAP: stages 1..7 are accepted and ignored, and stage 0 is always texture x diffuse — revisit with
// SetTextureStageState.
static HRESULT d9d_SetTexture(D9DeviceImpl* self, DWORD stage, D9BufImpl* tex)
{
    if (!self)
        return DX_E_POINTER;
    if (stage >= 8u) /* D3DCAPS9.MaxTextureBlendStages */
        return D9_D3DERR_INVALIDCALL;
    if (stage != 0)
        return DX_S_OK;
    D9BufImpl* ntex = (tex && tex->lpVtbl == g_d9_tex_vtbl) ? tex : NULL;
    if (ntex)
        d9buf_AddRef(ntex);
    if (self->texture)
        d9buf_Release(self->texture);
    self->texture = ntex;
    return DX_S_OK;
}

/* GetSamplerState / SetSamplerState — slots 68 / 69. Stage 0 is kept. */
static HRESULT d9d_SetSamplerState(D9DeviceImpl* self, DWORD sampler, DWORD type, DWORD value)
{
    if (!self)
        return DX_E_POINTER;
    if (sampler == 0 && type < D9_SAMPLERSTATE_MAX)
        self->sampler_state[type] = value;
    return DX_S_OK;
}
static HRESULT d9d_GetSamplerState(D9DeviceImpl* self, DWORD sampler, DWORD type, DWORD* out)
{
    if (!self || !out)
        return DX_E_POINTER;
    *out = (sampler == 0 && type < D9_SAMPLERSTATE_MAX) ? self->sampler_state[type] : 0;
    return DX_S_OK;
}

/* Where the draw path finds what it reads in a vertex of an FVF:
 *   position   D3DFVF_XYZ 0x002 (12 bytes), XYZRHW 0x004 (16, already in
 *              target pixels), XYZB1..5 0x006..0x00E (12 + 4 per weight; the
 *              weights are skipped), XYZW 0x4002 (16)
 *   D3DFVF_NORMAL 0x010 (12), PSIZE 0x020 (4), DIFFUSE 0x040 (D3DCOLOR),
 *   SPECULAR 0x080 (4), then the texture coordinate sets, of which the
 *   first is read when it has two floats or more. */
typedef struct D9FvfLayout
{
    UINT pos_floats; /* 0 = no position: nothing can be drawn */
    BOOL pretransformed;
    UINT diffuse_at; /* 0 = none; a position is in front of it */
    UINT uv_at;      /* 0 = none */
    UINT bytes;      /* the last byte read, plus one */
} D9FvfLayout;

static D9FvfLayout d9_fvf_layout(DWORD fvf)
{
    D9FvfLayout l;
    dx_memzero(&l, sizeof(l));
    const DWORD pos = fvf & 0x400Eu;
    UINT at;
    if (pos == 0x004u)
    {
        l.pos_floats = 4;
        l.pretransformed = 1;
        at = 16;
    }
    else if (pos == 0x4002u)
    {
        l.pos_floats = 4;
        at = 16;
    }
    else if (pos >= 0x002u && pos <= 0x00Eu)
    {
        l.pos_floats = 3;
        at = pos == 0x002u ? 12u : 12u + (pos - 4u) * 2u; /* 0x006 is one weight, 0x00E is five */
    }
    else
        return l;
    l.bytes = l.pos_floats * 4u;
    if (fvf & 0x010u)
        at += 12;
    if (fvf & 0x020u)
        at += 4;
    if (fvf & 0x040u)
    {
        l.diffuse_at = at;
        at += 4;
        l.bytes = at;
    }
    if (fvf & 0x080u)
        at += 4;
    /* D3DFVF_TEXCOORDSIZEn(0): 0 = two floats, 1 = three, 2 = four, 3 = one. */
    if (((fvf >> 8) & 0xFu) != 0 && ((fvf >> 16) & 3u) != 3u)
    {
        l.uv_at = at;
        l.bytes = at + 8u;
    }
    return l;
}

/* What one draw call needs of the device state. */
typedef struct D9Draw
{
    D9FvfLayout fvf;
    DxMat4 wvp; /* world x view x projection, multiplied once */
    DxrPipelineState pipe;
} D9Draw;

/* 0 when the FVF has no position or there is no target. */
static int d9_begin_draw(D9DeviceImpl* self, D9Draw* draw)
{
    if (!self->bb || !self->bb->pixels)
        return 0;
    draw->fvf = d9_fvf_layout(self->fvf);
    if (draw->fvf.pos_floats == 0)
        return 0;
    const DxMat4 wv = dxr_mat_mul(&self->transform_world, &self->transform_view);
    draw->wvp = dxr_mat_mul(&wv, &self->transform_proj);

    DxrPipelineState* pipe = &draw->pipe;
    dx_memzero(pipe, sizeof(*pipe));
    /* Vertices in target pixels are not clipped to the viewport. */
    if (draw->fvf.pretransformed || self->viewport_w <= 0 || self->viewport_h <= 0)
    {
        pipe->vp_w = (int)self->bb->width;
        pipe->vp_h = (int)self->bb->height;
    }
    else
    {
        pipe->vp_x = self->viewport_x;
        pipe->vp_y = self->viewport_y;
        pipe->vp_w = self->viewport_w;
        pipe->vp_h = self->viewport_h;
    }
    /* The depth of vertices in target pixels is not scaled either. */
    pipe->vp_z_range = !draw->fvf.pretransformed;
    pipe->vp_min_z = self->viewport_min_z;
    pipe->vp_max_z = self->viewport_max_z;
    const DWORD* rs = self->render_state;
    pipe->depth.enable = self->auto_depth && self->bb->depth && rs[D9_RS_ZENABLE] != 0;
    pipe->depth.write_enable = rs[D9_RS_ZWRITEENABLE] != 0;
    pipe->depth.func = rs[D9_RS_ZFUNC]; /* D3DCMPFUNC has the numbers of DXR_CMP_* */
    /* D3DCULL: 1 none, 2 clockwise, 3 counter-clockwise. Clockwise is the front. */
    pipe->cull_mode = rs[D9_RS_CULLMODE] == 3u ? 1 : (rs[D9_RS_CULLMODE] == 2u ? 2 : 0);
    pipe->blend.enable = rs[D9_RS_ALPHABLENDENABLE] != 0;
    /* D3DBLEND 1..11 and D3DBLENDOP have the numbers of DXR_BLEND_*. */
    // GAP: the alpha channel blends like the colours — revisit with D3DRS_SEPARATEALPHABLENDENABLE.
    pipe->blend.src_blend = pipe->blend.src_blend_alpha = rs[D9_RS_SRCBLEND];
    pipe->blend.dst_blend = pipe->blend.dst_blend_alpha = rs[D9_RS_DESTBLEND];
    pipe->blend.blend_op = pipe->blend.blend_op_alpha = rs[D9_RS_BLENDOP];
    const D9BufImpl* tex = self->texture;
    if (tex && draw->fvf.uv_at != 0 && (tex->format_fvf == D9_FMT_A8R8G8B8 || tex->format_fvf == D9_FMT_X8R8G8B8))
    {
        pipe->ps_tex[0].pixels = tex->storage;
        pipe->ps_tex[0].width = tex->width;
        pipe->ps_tex[0].height = tex->height;
        pipe->ps_tex[0].pitch_bytes = tex->stride;
        pipe->ps_tex[0].format = tex->format_fvf == D9_FMT_X8R8G8B8 ? 88u : 87u; /* DXGI B8G8R8X8 / A8 */
        /* D3DTADDRESS 1..3 are DXBC_ADDR_WRAP, MIRROR and CLAMP. D3DTEXF_NONE and _POINT (0, 1) take one texel;
         * the rest, LINEAR and ANISOTROPIC (2, 3) first, mix four. */
        const DWORD u = self->sampler_state[1], v = self->sampler_state[2];
        pipe->ps_samp[0].addr_u = (u == DXBC_ADDR_MIRROR || u == DXBC_ADDR_CLAMP) ? u : DXBC_ADDR_WRAP;
        pipe->ps_samp[0].addr_v = (v == DXBC_ADDR_MIRROR || v == DXBC_ADDR_CLAMP) ? v : DXBC_ADDR_WRAP;
        pipe->ps_samp[0].filter = self->sampler_state[5] >= 2u ? DXBC_FILTER_BILINEAR : DXBC_FILTER_NEAREST;
    }
    return 1;
}

/* Read vertex `idx` and bring it to clip space with its colour and texture
 * coordinate. `limit` is the number of readable bytes at `base` (the bound
 * vertex buffer past its stream offset, or the array of DrawPrimitiveUP); a
 * vertex whose bytes do not fit is refused, so an index, a start vertex or a
 * format longer than the stride never reads past the end. */
static int d9_read_vertex(const D9Draw* draw, const BYTE* base, SIZE_T limit, UINT idx, UINT stride, DxrShaderVert* out)
{
    const SIZE_T at = (SIZE_T)idx * (SIZE_T)stride;
    if (at > limit || limit - at < draw->fvf.bytes)
        return 0;
    const BYTE* p = base + at;
    float pos[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    dx_memcpy(pos, p, draw->fvf.pos_floats * 4u);
    dx_memzero(out, sizeof(*out));
    const float vp_w = (float)draw->pipe.vp_w, vp_h = (float)draw->pipe.vp_h;
    DxVec4 clip;
    if (draw->fvf.pretransformed)
    {
        /* x and y are target pixels, z is the depth and the fourth is 1/w.
         * Back to clip space, so that the one rasterizer interpolates with w. */
        const float w = (dxbc_isfinite(pos[3]) && pos[3] > 0.0f) ? 1.0f / pos[3] : 1.0f;
        clip.x = (pos[0] / vp_w * 2.0f - 1.0f) * w;
        clip.y = (1.0f - pos[1] / vp_h * 2.0f) * w;
        clip.z = dxbc_clamp01(pos[2]) * w;
        clip.w = w;
    }
    else
    {
        const DxVec4 v = {pos[0], pos[1], pos[2], pos[3]};
        clip = dxr_vec_mul_mat(&v, &draw->wvp);
    }
    /* Direct3D 9 has its pixel centres at whole numbers, the rasterizer at
     * halves: half a pixel right and down. */
    out->pos.c[0] = clip.x + clip.w / vp_w;
    out->pos.c[1] = clip.y - clip.w / vp_h;
    out->pos.c[2] = clip.z;
    out->pos.c[3] = clip.w;
    for (int k = 0; k < 4; ++k)
    {
        if (!dxbc_isfinite(out->pos.c[k]))
            return 0; /* no number: nothing to draw from */
    }
    out->attr[0].c[0] = out->attr[0].c[1] = out->attr[0].c[2] = out->attr[0].c[3] = 1.0f;
    if (draw->fvf.diffuse_at != 0)
    {
        DWORD argb;
        dx_memcpy(&argb, p + draw->fvf.diffuse_at, 4);
        out->attr[0].c[0] = (float)((argb >> 16) & 0xFFu) / 255.0f;
        out->attr[0].c[1] = (float)((argb >> 8) & 0xFFu) / 255.0f;
        out->attr[0].c[2] = (float)(argb & 0xFFu) / 255.0f;
        out->attr[0].c[3] = (float)(argb >> 24) / 255.0f;
    }
    if (draw->fvf.uv_at != 0)
        dx_memcpy(out->attr[1].c, p + draw->fvf.uv_at, 8);
    out->attr_count = 2;
    return 1;
}

static UINT d9_primcount_to_indexcount(UINT type, UINT primcount)
{
    /* D3DPT: POINTLIST=1, LINELIST=2, LINESTRIP=3, TRIANGLELIST=4,
     * TRIANGLESTRIP=5, TRIANGLEFAN=6. */
    if (type == 4)
        return primcount * 3;
    if (type == 5 || type == 6)
        return primcount + 2;
    if (type == 2)
        return primcount * 2;
    if (type == 3)
        return primcount + 1;
    if (type == 1)
        return primcount;
    return 0;
}

/* Entry `at` of the index buffer, or `at` itself without one. 0 when it is
 * past the buffer's end. */
static int d9_index(const void* indices, UINT index_stride, UINT idx_count, UINT at, UINT* out)
{
    *out = at;
    if (!indices)
        return 1;
    if (at >= idx_count)
        return 0;
    *out = index_stride == 4 ? ((const UINT*)indices)[at] : ((const WORD*)indices)[at];
    return 1;
}

/* Walk a primitive batch, calling raster on each triangle. base is
 * the pointer to the first vertex (vb_limit readable bytes);
 * `indices` (idx_count entries) maps a primitive-local index to a
 * vertex-buffer-relative index. A primitive with an index past idx_count
 * or a vertex past vb_limit is skipped. */
static void d9_emit_prims(D9DeviceImpl* self, const BYTE* base, SIZE_T vb_limit, UINT stride, UINT type, UINT vstart,
                          UINT primcount, const void* indices, UINT index_stride, UINT idx_count)
{
    D9Draw draw;
    if (d9_primcount_to_indexcount(type, primcount) == 0 || !d9_begin_draw(self, &draw))
        return;
    DxBackBuffer* bb = self->bb;
    const UINT corners = (type == 2 || type == 3) ? 2u : 3u;
    if (type < 2 || type > 6)
        return; // GAP: point lists draw nothing — revisit with point sprites.
    for (UINT t = 0; t < primcount; ++t)
    {
        UINT at[3] = {t, t + 1, t + 2}; /* strips */
        if (type == 4 || type == 2)     /* lists */
        {
            at[0] = t * corners;
            at[1] = at[0] + 1;
            at[2] = at[0] + 2;
        }
        else if (type == 6) /* fan */
            at[0] = 0;
        else if (type == 5 && (t & 1)) /* every other triangle of a strip runs the other way round */
        {
            at[1] = t + 2;
            at[2] = t + 1;
        }
        DxrShaderVert v[3];
        UINT ok = 1;
        for (UINT i = 0; ok && i < corners; ++i)
        {
            UINT idx;
            ok = d9_index(indices, index_stride, idx_count, at[i], &idx) &&
                 d9_read_vertex(&draw, base, vb_limit, idx + vstart, stride, &v[i]);
        }
        if (!ok)
            continue;
        if (corners == 3)
        {
            dxr_raster_shader_tri(bb, &draw.pipe, &v[0], &v[1], &v[2]);
            continue;
        }
        // GAP: lines have the colour of their first vertex and no depth test, blending or clipping against the near
        // plane — revisit with a line rasterizer for shaded vertices.
        int x[2], y[2];
        for (UINT i = 0; ok && i < 2; ++i)
        {
            /* Refuses an end behind the eye or far outside the viewport. */
            const DxVec4 clip = {v[i].pos.c[0], v[i].pos.c[1], v[i].pos.c[2], v[i].pos.c[3]};
            ok = dxr_project_z(&clip, draw.pipe.vp_x, draw.pipe.vp_y, draw.pipe.vp_w, draw.pipe.vp_h, &x[i], &y[i],
                               NULL);
        }
        if (ok)
            dxr_line(bb, x[0], y[0], x[1], y[1],
                     dxr_pack_rgba(v[0].attr[0].c[0], v[0].attr[0].c[1], v[0].attr[0].c[2], v[0].attr[0].c[3]));
    }
}

/* DrawPrimitive(type, startVertex, primcount) — slot 81. */
static HRESULT d9d_DrawPrimitive(D9DeviceImpl* self, UINT type, UINT vstart, UINT primcount)
{
    if (!self)
        return DX_E_POINTER;
    if (!self->stream_vb || self->stream_stride == 0)
        return DX_E_INVALIDARG;
    if (self->stream_offset >= self->stream_vb->bytes)
        return D9_D3DERR_INVALIDCALL;
    const BYTE* base = self->stream_vb->storage + self->stream_offset;
    const SIZE_T limit = (SIZE_T)(self->stream_vb->bytes - self->stream_offset);
    d9_emit_prims(self, base, limit, self->stream_stride, type, vstart, primcount, NULL, 0, 0);
    return DX_S_OK;
}

/* DrawIndexedPrimitive(type, baseVertex, minVtxIdx, numVerts, startIdx, primcount) — slot 82. */
static HRESULT d9d_DrawIndexedPrimitive(D9DeviceImpl* self, UINT type, INT base_vertex, UINT min_vtx, UINT num_verts,
                                        UINT start_idx, UINT primcount)
{
    (void)min_vtx;
    (void)num_verts;
    if (!self)
        return DX_E_POINTER;
    if (!self->stream_vb || self->stream_stride == 0 || !self->index_buffer)
        return DX_E_INVALIDARG;
    UINT index_stride = self->index_buffer->stride == 4u ? 4u : 2u;
    const SIZE_T idx_off = (SIZE_T)start_idx * index_stride;
    if (self->stream_offset >= self->stream_vb->bytes || idx_off >= self->index_buffer->bytes)
        return D9_D3DERR_INVALIDCALL;
    const BYTE* vb_base = self->stream_vb->storage + self->stream_offset;
    const SIZE_T vb_limit = (SIZE_T)(self->stream_vb->bytes - self->stream_offset);
    const BYTE* idx_base = self->index_buffer->storage + idx_off;
    const UINT idx_count = (UINT)(((SIZE_T)self->index_buffer->bytes - idx_off) / index_stride);
    /* d9_emit_prims expects vstart as an offset added to each
     * primitive-local index AFTER index lookup; baseVertex is added
     * here (modulo 2^32, so a negative base still lands right). */
    d9_emit_prims(self, vb_base, vb_limit, self->stream_stride, type, (UINT)base_vertex, primcount, idx_base,
                  index_stride, idx_count);
    return DX_S_OK;
}

/* DrawPrimitiveUP(type, primcount, vertexData, vertexStride) — slot 83. */
static HRESULT d9d_DrawPrimitiveUP(D9DeviceImpl* self, UINT type, UINT primcount, const void* data, UINT stride)
{
    if (!self)
        return DX_E_POINTER;
    if (!data || stride == 0)
        return DX_E_INVALIDARG;
    const SIZE_T bytes = (SIZE_T)d9_primcount_to_indexcount(type, primcount) * stride;
    d9_emit_prims(self, (const BYTE*)data, bytes, stride, type, 0, primcount, NULL, 0, 0);
    return DX_S_OK;
}

/* TestCooperativeLevel — slot 3. v0 has no D3D9 lost-device
 * mode, so the device is always usable. */
static HRESULT d9d_TestCooperativeLevel(D9DeviceImpl* self)
{
    (void)self;
    return DX_S_OK;
}

/* GetAvailableTextureMem — slot 4. Report a plausible amount
 * so games' "do we have enough VRAM?" gates pass. v0 has no
 * real GPU VRAM accounting; report 256 MiB. */
static UINT d9d_GetAvailableTextureMem(D9DeviceImpl* self)
{
    (void)self;
    return 256u * 1024u * 1024u;
}

/* D3DCAPS9 per the Win SDK (d3d9caps.h). Every member is a DWORD/UINT/float
 * and the two shader-cap sub-structs are DWORD arrays, so the size is 304
 * bytes on both x86 and x64. */
typedef struct D9VsCaps20C
{
    DWORD Caps;
    INT DynamicFlowControlDepth;
    INT NumTemps;
    INT StaticFlowControlDepth;
} D9VsCaps20C;
typedef struct D9PsCaps20C
{
    DWORD Caps;
    INT DynamicFlowControlDepth;
    INT NumTemps;
    INT StaticFlowControlDepth;
    INT NumInstructionSlots;
} D9PsCaps20C;
typedef struct D9Caps9C
{
    DWORD DeviceType;
    UINT AdapterOrdinal;
    DWORD Caps;
    DWORD Caps2;
    DWORD Caps3;
    DWORD PresentationIntervals;
    DWORD CursorCaps;
    DWORD DevCaps;
    DWORD PrimitiveMiscCaps;
    DWORD RasterCaps;
    DWORD ZCmpCaps;
    DWORD SrcBlendCaps;
    DWORD DestBlendCaps;
    DWORD AlphaCmpCaps;
    DWORD ShadeCaps;
    DWORD TextureCaps;
    DWORD TextureFilterCaps;
    DWORD CubeTextureFilterCaps;
    DWORD VolumeTextureFilterCaps;
    DWORD TextureAddressCaps;
    DWORD VolumeTextureAddressCaps;
    DWORD LineCaps;
    DWORD MaxTextureWidth;
    DWORD MaxTextureHeight;
    DWORD MaxVolumeExtent;
    DWORD MaxTextureRepeat;
    DWORD MaxTextureAspectRatio;
    DWORD MaxAnisotropy;
    float MaxVertexW;
    float GuardBandLeft;
    float GuardBandTop;
    float GuardBandRight;
    float GuardBandBottom;
    float ExtentsAdjust;
    DWORD StencilCaps;
    DWORD FVFCaps;
    DWORD TextureOpCaps;
    DWORD MaxTextureBlendStages;
    DWORD MaxSimultaneousTextures;
    DWORD VertexProcessingCaps;
    DWORD MaxActiveLights;
    DWORD MaxUserClipPlanes;
    DWORD MaxVertexBlendMatrices;
    DWORD MaxVertexBlendMatrixIndex;
    float MaxPointSize;
    DWORD MaxPrimitiveCount;
    DWORD MaxVertexIndex;
    DWORD MaxStreams;
    DWORD MaxStreamStride;
    DWORD VertexShaderVersion;
    DWORD MaxVertexShaderConst;
    DWORD PixelShaderVersion;
    float PixelShader1xMaxValue;
    DWORD DevCaps2;
    float MaxNpatchTessellationLevel;
    DWORD Reserved5;
    UINT MasterAdapterOrdinal;
    UINT AdapterOrdinalInGroup;
    UINT NumberOfAdaptersInGroup;
    DWORD DeclTypes;
    DWORD NumSimultaneousRTs;
    DWORD StretchRectFilterCaps;
    D9VsCaps20C VS20Caps;
    D9PsCaps20C PS20Caps;
    DWORD VertexTextureFilterCaps;
    DWORD MaxVShaderInstructionsExecuted;
    DWORD MaxPShaderInstructionsExecuted;
    DWORD MaxVertexShader30InstructionSlots;
    DWORD MaxPixelShader30InstructionSlots;
} D9Caps9C;
_Static_assert(sizeof(D9Caps9C) == 304, "D3DCAPS9 size");
_Static_assert(__builtin_offsetof(D9Caps9C, MaxTextureWidth) == 88, "D3DCAPS9::MaxTextureWidth");
_Static_assert(__builtin_offsetof(D9Caps9C, MaxTextureHeight) == 92, "D3DCAPS9::MaxTextureHeight");
_Static_assert(__builtin_offsetof(D9Caps9C, MaxStreams) == 188, "D3DCAPS9::MaxStreams");
_Static_assert(__builtin_offsetof(D9Caps9C, VertexShaderVersion) == 196, "D3DCAPS9::VertexShaderVersion");
_Static_assert(__builtin_offsetof(D9Caps9C, MaxVertexShaderConst) == 200, "D3DCAPS9::MaxVertexShaderConst");
_Static_assert(__builtin_offsetof(D9Caps9C, PixelShaderVersion) == 204, "D3DCAPS9::PixelShaderVersion");
_Static_assert(__builtin_offsetof(D9Caps9C, DevCaps2) == 212, "D3DCAPS9::DevCaps2");
_Static_assert(__builtin_offsetof(D9Caps9C, NumSimultaneousRTs) == 240, "D3DCAPS9::NumSimultaneousRTs");
_Static_assert(__builtin_offsetof(D9Caps9C, VS20Caps) == 248, "D3DCAPS9::VS20Caps");
_Static_assert(__builtin_offsetof(D9Caps9C, PS20Caps) == 264, "D3DCAPS9::PS20Caps");
_Static_assert(__builtin_offsetof(D9Caps9C, VertexTextureFilterCaps) == 284, "D3DCAPS9::VertexTextureFilterCaps");
_Static_assert(__builtin_offsetof(D9Caps9C, MaxPixelShader30InstructionSlots) == 300,
               "D3DCAPS9::MaxPixelShader30InstructionSlots");

/* GetDeviceCaps — slot 7. Fill D3DCAPS9 (304 bytes) with v0
 * pixel-shader-2.0 / vertex-shader-2.0 caps. Real GPUs report
 * a richer cap set; v0 reports the minimum that most games
 * accept as "fixed-function + PS2". */
#define D9_DEVTYPE_HAL 1u
#define D9_DEVTYPE_REF 2u
#define D9_DEVTYPE_SW 3u

static HRESULT d9_fill_caps(void* caps, DWORD dev_type)
{
    if (!caps || (dev_type != D9_DEVTYPE_HAL && dev_type != D9_DEVTYPE_REF && dev_type != D9_DEVTYPE_SW))
        return D9_D3DERR_INVALIDCALL;
    D9Caps9C* c = (D9Caps9C*)caps;
    dx_memzero(c, sizeof(*c));
    c->DeviceType = dev_type;
    c->AdapterOrdinal = 0;
    c->MaxTextureWidth = 8192;
    c->MaxTextureHeight = 8192;
    c->MaxStreams = 16;
    c->MaxPrimitiveCount = 0xFFFFF;
    c->MaxVertexIndex = 0xFFFFF;
    c->MaxStreamStride = 255;
    c->MaxSimultaneousTextures = 8;
    c->MaxTextureBlendStages = 8;
    c->NumSimultaneousRTs = 1;
    c->NumberOfAdaptersInGroup = 1;
    c->PixelShader1xMaxValue = 1.0f;
    c->VertexShaderVersion = 0xFFFE0200u; /* D3DVS_VERSION(2, 0) */
    c->MaxVertexShaderConst = 256;
    c->PixelShaderVersion = 0xFFFF0200u; /* D3DPS_VERSION(2, 0) */
    /* Shader 2.0 minimum limits that go with the versions above. */
    c->VS20Caps.NumTemps = 12;
    c->VS20Caps.StaticFlowControlDepth = 1;
    c->PS20Caps.NumTemps = 12;
    c->PS20Caps.StaticFlowControlDepth = 1;
    c->PS20Caps.NumInstructionSlots = 96;
    return DX_S_OK;
}

static HRESULT d9d_GetDeviceCaps(D9DeviceImpl* self, void* caps)
{
    (void)self;
    return d9_fill_caps(caps, D9_DEVTYPE_HAL);
}

/* IDirect3D9::GetDeviceCaps(adapter, devType, D3DCAPS9*) — slot 14. */
static HRESULT d9_GetDeviceCaps(void* self, UINT adapter, DWORD dev_type, void* caps)
{
    (void)self;
    if (adapter != 0)
        return D9_D3DERR_INVALIDCALL;
    return d9_fill_caps(caps, dev_type);
}

/* GetDisplayMode — slot 8. Fill D3DDISPLAYMODE (16 bytes):
 * width, height, refresh rate, format. v0 reports 1280x720 @60Hz
 * BGRA8 — same as the DXGI default. */
static HRESULT d9d_GetDisplayMode(D9DeviceImpl* self, UINT swap_chain, void* mode)
{
    (void)self;
    (void)swap_chain;
    if (!mode)
        return DX_E_POINTER;
    BYTE* m = (BYTE*)mode;
    *(DWORD*)(m + 0) = 1280; /* Width */
    *(DWORD*)(m + 4) = 720;  /* Height */
    *(DWORD*)(m + 8) = 60;   /* RefreshRate */
    *(DWORD*)(m + 12) = 22;  /* D3DFMT_X8R8G8B8 */
    return DX_S_OK;
}

/* GetCreationParameters — slot 9. Fill D3DDEVICE_CREATION_PARAMETERS
 * (28 bytes): adapter ordinal, device type, focus window, behavior. */
static HRESULT d9d_GetCreationParameters(D9DeviceImpl* self, void* params)
{
    if (!params)
        return DX_E_POINTER;
    BYTE* p = (BYTE*)params;
    *(DWORD*)(p + 0) = 0;                       /* AdapterOrdinal */
    *(DWORD*)(p + 4) = 1;                       /* DeviceType = HAL */
    *(HWND*)(p + 8) = self ? self->hwnd : NULL; /* hFocusWindow */
    *(DWORD*)(p + 16) = 0x40;                   /* BehaviorFlags = SOFTWARE_VERTEXPROCESSING */
    return DX_S_OK;
}

/* ---- Implicit swap chain and back buffer ---- */

static HRESULT d9d_GetRasterStatus(D9DeviceImpl* self, UINT swap_chain, void* status);

static ULONG d9obj_AddRef(D9ImplicitObject* self)
{
    d9d_AddRef(self->device);
    return ++self->refcount;
}
static ULONG d9obj_Release(D9ImplicitObject* self)
{
    if (self->refcount == 0)
        return 0; /* over-released: the reference is not ours to drop */
    const ULONG left = --self->refcount;
    d9d_Release(self->device); /* may free `self` */
    return left;
}
static HRESULT d9obj_GetDevice(D9ImplicitObject* self, void** out)
{
    if (!out)
        return DX_E_POINTER;
    d9d_AddRef(self->device);
    *out = self->device;
    return DX_S_OK;
}
static HRESULT d9obj_handout(D9ImplicitObject* obj, void** out)
{
    d9obj_AddRef(obj);
    *out = obj;
    return DX_S_OK;
}

static HRESULT d9swap_QueryInterface(D9ImplicitObject* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirect3DSwapChain9))
        return d9obj_handout(self, out);
    return DX_E_NOINTERFACE;
}
static HRESULT d9swap_Present(D9ImplicitObject* self, const void* src, const void* dst, HWND hwnd_override,
                              const void* dirty, DWORD flags)
{
    (void)flags;
    return d9d_Present(self->device, src, dst, hwnd_override, dirty);
}
static HRESULT d9swap_GetBackBuffer(D9ImplicitObject* self, UINT idx, UINT type, void** surf)
{
    (void)type;
    if (!surf)
        return DX_E_POINTER;
    *surf = NULL;
    if (idx != 0)
        return (HRESULT)D9_D3DERR_INVALIDCALL;
    return d9obj_handout(&self->device->back_buffer, surf);
}
static HRESULT d9swap_GetRasterStatus(D9ImplicitObject* self, void* status)
{
    return d9d_GetRasterStatus(self->device, 0, status);
}
static HRESULT d9swap_GetDisplayMode(D9ImplicitObject* self, void* mode)
{
    return d9d_GetDisplayMode(self->device, 0, mode);
}
static HRESULT d9swap_GetPresentParameters(D9ImplicitObject* self, void* params)
{
    if (!params)
        return DX_E_POINTER;
    *(SdkD3DPresentParameters*)params = self->device->present;
    return DX_S_OK;
}

static HRESULT d9surf_QueryInterface(D9ImplicitObject* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirect3DResource9) ||
        dx_guid_eq(riid, &kIID_IDirect3DSurface9))
        return d9obj_handout(self, out);
    return DX_E_NOINTERFACE;
}
static UINT d9surf_GetType(D9ImplicitObject* self)
{
    (void)self;
    return 1; /* D3DRTYPE_SURFACE */
}
/* The back buffer's container is its swap chain. */
static HRESULT d9surf_GetContainer(D9ImplicitObject* self, REFIID riid, void** out)
{
    return d9swap_QueryInterface(&self->device->swap_chain, riid, out);
}
static HRESULT d9surf_GetDesc(D9ImplicitObject* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    SdkD3DSurfaceDesc* d = (SdkD3DSurfaceDesc*)desc;
    dx_memzero(d, sizeof(*d));
    d->Format = self->device->present.BackBufferFormat;
    d->Type = 1;  /* D3DRTYPE_SURFACE */
    d->Usage = 1; /* D3DUSAGE_RENDERTARGET */
    d->Width = self->device->present.BackBufferWidth;
    d->Height = self->device->present.BackBufferHeight;
    return DX_S_OK;
}
/* The pointer stays valid until the device is reset or destroyed. */
static HRESULT d9surf_LockRect(D9ImplicitObject* self, void* locked, const void* rect, DWORD flags)
{
    (void)flags;
    SdkD3DLockedRect* l = (SdkD3DLockedRect*)locked;
    const int* r = (const int*)rect; /* RECT */
    const DxBackBuffer* bb = self->device->bb;
    if (!l)
        return DX_E_POINTER;
    l->Pitch = 0;
    l->pBits = NULL;
    if (!bb || !bb->pixels)
        return (HRESULT)D9_D3DERR_INVALIDCALL;
    if (r &&
        (r[0] < 0 || r[1] < 0 || r[2] <= r[0] || r[3] <= r[1] || (UINT)r[2] > bb->width || (UINT)r[3] > bb->height))
        return (HRESULT)D9_D3DERR_INVALIDCALL;
    l->Pitch = (int)bb->pitch_bytes;
    l->pBits = bb->pixels + (r ? (SIZE_T)r[1] * bb->pitch_bytes + (SIZE_T)r[0] * 4u : 0u);
    return DX_S_OK;
}
static HRESULT d9surf_UnlockRect(D9ImplicitObject* self)
{
    (void)self;
    return DX_S_OK;
}

#define D9_SWAP_VTBL_SLOTS 10
#define D9_SURF_VTBL_SLOTS 17
static void* g_d9_swap_vtbl[D9_SWAP_VTBL_SLOTS];
static void* g_d9_surf_vtbl[D9_SURF_VTBL_SLOTS];
static void d9obj_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D9_SWAP_VTBL_SLOTS; ++i)
        g_d9_swap_vtbl[i] = DX_HSTUB;
    for (int i = 0; i < D9_SURF_VTBL_SLOTS; ++i)
        g_d9_surf_vtbl[i] = DX_HSTUB;
    g_d9_swap_vtbl[0] = (void*)d9swap_QueryInterface;
    g_d9_swap_vtbl[1] = (void*)d9obj_AddRef;
    g_d9_swap_vtbl[2] = (void*)d9obj_Release;
    g_d9_swap_vtbl[3] = (void*)d9swap_Present;
    /* 4 GetFrontBufferData */
    g_d9_swap_vtbl[5] = (void*)d9swap_GetBackBuffer;
    g_d9_swap_vtbl[6] = (void*)d9swap_GetRasterStatus;
    g_d9_swap_vtbl[7] = (void*)d9swap_GetDisplayMode;
    g_d9_swap_vtbl[8] = (void*)d9obj_GetDevice;
    g_d9_swap_vtbl[9] = (void*)d9swap_GetPresentParameters;
    g_d9_surf_vtbl[0] = (void*)d9surf_QueryInterface;
    g_d9_surf_vtbl[1] = (void*)d9obj_AddRef;
    g_d9_surf_vtbl[2] = (void*)d9obj_Release;
    g_d9_surf_vtbl[3] = (void*)d9obj_GetDevice;
    /* 4..6 private data, 7..8 priority */
    g_d9_surf_vtbl[9] = (void*)DX_VSTUB; /* PreLoad */
    g_d9_surf_vtbl[10] = (void*)d9surf_GetType;
    g_d9_surf_vtbl[11] = (void*)d9surf_GetContainer;
    g_d9_surf_vtbl[12] = (void*)d9surf_GetDesc;
    g_d9_surf_vtbl[13] = (void*)d9surf_LockRect;
    g_d9_surf_vtbl[14] = (void*)d9surf_UnlockRect;
    /* 15 GetDC, 16 ReleaseDC */
}

/* Remember what the swap chain was made with. `params` may be NULL. */
static void d9d_note_present(D9DeviceImpl* self, const void* params, UINT w, UINT h)
{
    if (params)
        self->present = *(const SdkD3DPresentParameters*)params;
    self->present.BackBufferWidth = w;
    self->present.BackBufferHeight = h;
    if (self->present.BackBufferCount == 0)
        self->present.BackBufferCount = 1;
    self->present.BackBufferFormat = 22; /* the pixels are always D3DFMT_X8R8G8B8 */
    self->present.hDeviceWindow = self->hwnd;
}

/* GetSwapChain - slot 14. One implicit swap chain per device. */
static HRESULT d9d_GetSwapChain(D9DeviceImpl* self, UINT idx, void** swap)
{
    if (!swap)
        return DX_E_POINTER;
    *swap = NULL;
    if (idx != 0)
        return (HRESULT)D9_D3DERR_INVALIDCALL;
    return d9obj_handout(&self->swap_chain, swap);
}

/* GetNumberOfSwapChains — slot 15. */
static UINT d9d_GetNumberOfSwapChains(D9DeviceImpl* self)
{
    (void)self;
    return 1;
}

/* The state of a device after CreateDevice and after Reset: nothing bound,
 * identity transforms, and the documented defaults, of which ZENABLE follows
 * EnableAutoDepthStencil and the viewport the size of the back buffer. */
static void d9d_default_state(D9DeviceImpl* self, BOOL auto_depth, UINT w, UINT h)
{
    (void)d9d_SetStreamSource(self, 0, NULL, 0, 0);
    (void)d9d_SetIndices(self, NULL);
    (void)d9d_SetTexture(self, 0, NULL);
    self->fvf = 0;
    self->transform_world = dxr_mat_identity();
    self->transform_view = dxr_mat_identity();
    self->transform_proj = dxr_mat_identity();
    // GAP: the depth buffer is the automatic one or none (no CreateDepthStencilSurface), in 32-bit float whatever
    // format was asked for — revisit with IDirect3DSurface9.
    self->auto_depth = auto_depth;
    dx_memzero(self->render_state, sizeof(self->render_state));
    self->render_state[D9_RS_ZENABLE] = auto_depth ? 1u : 0u;
    self->render_state[D9_RS_ZWRITEENABLE] = 1u;
    self->render_state[D9_RS_ZFUNC] = DXR_CMP_LESS_EQUAL;
    self->render_state[D9_RS_CULLMODE] = 3u; /* D3DCULL_CCW */
    self->render_state[D9_RS_SRCBLEND] = DXR_BLEND_ONE;
    self->render_state[D9_RS_DESTBLEND] = DXR_BLEND_ZERO;
    self->render_state[D9_RS_BLENDOP] = DXR_BLEND_OP_ADD;
    dx_memzero(self->sampler_state, sizeof(self->sampler_state));
    self->sampler_state[1] = self->sampler_state[2] = DXBC_ADDR_WRAP;
    self->sampler_state[5] = self->sampler_state[6] = 1u; /* D3DTEXF_POINT */
    self->viewport_x = 0;
    self->viewport_y = 0;
    self->viewport_w = (int)w;
    self->viewport_h = (int)h;
    self->viewport_min_z = 0.0f;
    self->viewport_max_z = 1.0f;
}

/* Reset — slot 16. Re-create the back-buffer at the size given
 * in the D3DPRESENT_PARAMETERS struct so a window resize doesn't
 * leave stale dimensions. v0 reads BackBufferWidth, BackBufferHeight
 * and EnableAutoDepthStencil; a size of zero means "match the focus
 * window's client rect". Every state goes back to its default. */
static HRESULT d9d_Reset(D9DeviceImpl* self, void* params)
{
    if (!params)
        return DX_E_POINTER;
    const SdkD3DPresentParameters* p = (const SdkD3DPresentParameters*)params;
    UINT w = p->BackBufferWidth;
    UINT h = p->BackBufferHeight;
    if ((w == 0 || h == 0) && self->hwnd)
    {
        DxRect r;
        dx_memzero(&r, sizeof(r));
        if (dx_win_get_rect(self->hwnd, &r))
        {
            if (w == 0)
                w = (UINT)(r.right - r.left);
            if (h == 0)
                h = (UINT)(r.bottom - r.top);
        }
    }
    if (w == 0)
        w = 1280;
    if (h == 0)
        h = 720;
    if (self->bb)
    {
        dx_bb_destroy(self->bb);
        self->bb = NULL;
    }
    self->bb = dx_bb_create(self->hwnd, w, h);
    if (!self->bb)
        return DX_E_OUTOFMEMORY;
    d9d_note_present(self, params, w, h); /* the new buffer stays, also when the depth buffer below fails */
    const BOOL auto_depth = p->EnableAutoDepthStencil != 0;
    d9d_default_state(self, auto_depth, w, h);
    if (auto_depth && !dx_bb_ensure_depth(self->bb))
        return DX_E_OUTOFMEMORY;
    return DX_S_OK;
}

/* GetBackBuffer - slot 18. */
static HRESULT d9d_GetBackBuffer(D9DeviceImpl* self, UINT swap_chain, UINT idx, UINT type, void** surf)
{
    if (!surf)
        return DX_E_POINTER;
    *surf = NULL;
    if (swap_chain != 0)
        return (HRESULT)D9_D3DERR_INVALIDCALL;
    return d9swap_GetBackBuffer(&self->swap_chain, idx, type, surf);
}

/* GetRasterStatus — slot 19. v0 reports "not in vblank" with
 * scan_line = 0. */
static HRESULT d9d_GetRasterStatus(D9DeviceImpl* self, UINT swap_chain, void* status)
{
    (void)self;
    (void)swap_chain;
    if (!status)
        return DX_E_POINTER;
    BYTE* s = (BYTE*)status;
    *(DWORD*)(s + 0) = 0; /* InVBlank = FALSE */
    *(DWORD*)(s + 4) = 0; /* ScanLine */
    return DX_S_OK;
}

/* SetDialogBoxMode — slot 20. v0 has no exclusive-mode handoff. */
static HRESULT d9d_SetDialogBoxMode(D9DeviceImpl* self, BOOL enable)
{
    (void)self;
    (void)enable;
    return DX_S_OK;
}

static void* g_d9d_vtbl[DEV9_VTBL_SLOTS];
static void d9d_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DEV9_VTBL_SLOTS; ++i)
        g_d9d_vtbl[i] = DX_HSTUB;
    g_d9d_vtbl[0] = (void*)d9d_QueryInterface;
    g_d9d_vtbl[1] = (void*)d9d_AddRef;
    g_d9d_vtbl[2] = (void*)d9d_Release;
    /* Canonical IDirect3DDevice9 slot map per Win SDK d3d9.h. */
    g_d9d_vtbl[3] = (void*)d9d_TestCooperativeLevel;
    g_d9d_vtbl[4] = (void*)d9d_GetAvailableTextureMem;
    g_d9d_vtbl[7] = (void*)d9d_GetDeviceCaps;
    g_d9d_vtbl[8] = (void*)d9d_GetDisplayMode;
    g_d9d_vtbl[9] = (void*)d9d_GetCreationParameters;
    g_d9d_vtbl[14] = (void*)d9d_GetSwapChain;
    g_d9d_vtbl[15] = (void*)d9d_GetNumberOfSwapChains;
    g_d9d_vtbl[16] = (void*)d9d_Reset;
    g_d9d_vtbl[17] = (void*)d9d_Present;
    g_d9d_vtbl[18] = (void*)d9d_GetBackBuffer;
    g_d9d_vtbl[19] = (void*)d9d_GetRasterStatus;
    g_d9d_vtbl[20] = (void*)d9d_SetDialogBoxMode;
    g_d9d_vtbl[23] = (void*)d9d_CreateTexture;
    g_d9d_vtbl[26] = (void*)d9d_CreateVertexBuffer;
    g_d9d_vtbl[27] = (void*)d9d_CreateIndexBuffer;
    g_d9d_vtbl[41] = (void*)d9d_BeginScene;
    g_d9d_vtbl[42] = (void*)d9d_EndScene;
    g_d9d_vtbl[43] = (void*)d9d_Clear;
    g_d9d_vtbl[44] = (void*)d9d_SetTransform;
    g_d9d_vtbl[45] = (void*)d9d_GetTransform;
    g_d9d_vtbl[47] = (void*)d9d_SetViewport;
    g_d9d_vtbl[57] = (void*)d9d_SetRenderState;
    g_d9d_vtbl[58] = (void*)d9d_GetRenderState;
    g_d9d_vtbl[65] = (void*)d9d_SetTexture;
    g_d9d_vtbl[68] = (void*)d9d_GetSamplerState;
    g_d9d_vtbl[69] = (void*)d9d_SetSamplerState;
    g_d9d_vtbl[81] = (void*)d9d_DrawPrimitive;
    g_d9d_vtbl[82] = (void*)d9d_DrawIndexedPrimitive;
    g_d9d_vtbl[83] = (void*)d9d_DrawPrimitiveUP;
    g_d9d_vtbl[89] = (void*)d9d_SetFVF;
    g_d9d_vtbl[90] = (void*)d9d_GetFVF;
    g_d9d_vtbl[100] = (void*)d9d_SetStreamSource;
    g_d9d_vtbl[104] = (void*)d9d_SetIndices;
}

/* ---------------------------------------------------------------- *
 * IDirect3D9                                                       *
 *                                                                  *
 * 17-method vtable.                                                *
 *   slot 4  GetAdapterCount                                        *
 *   slot 5  GetAdapterIdentifier                                   *
 *   slot 6  GetAdapterModeCount                                    *
 *   slot 16 CreateDevice                                           *
 * ---------------------------------------------------------------- */

#define D9_VTBL_SLOTS 17

typedef struct D9Impl D9Impl;
struct D9Impl
{
    void* const* lpVtbl;
    ULONG refcount;
};

static HRESULT d9_QueryInterface(D9Impl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    /* IDirect3D9Ex is not claimed: this object carries the 17-slot
     * IDirect3D9 vtable, and an Ex caller would call slots 17..21
     * (GetAdapterModeCountEx .. GetAdapterLUID) past its end. */
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirect3D9))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG d9_AddRef(D9Impl* self)
{
    return ++self->refcount;
}
static ULONG d9_Release(D9Impl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static UINT d9_GetAdapterCount(D9Impl* self)
{
    (void)self;
    return 1;
}

/* CreateDevice(adapter, devType, hwndFocus, behaviorFlags,
 *   D3DPRESENT_PARAMETERS*, IDirect3DDevice9** dev).
 * D3DPRESENT_PARAMETERS layout (start):
 *   UINT BackBufferWidth    (0)
 *   UINT BackBufferHeight   (4)
 *   D3DFORMAT BackBufferFormat (8)
 *   UINT BackBufferCount    (12)
 *   D3DMULTISAMPLE_TYPE     (16)
 *   DWORD MultiSampleQuality(20)
 *   D3DSWAPEFFECT           (24)
 *   HWND hDeviceWindow      (32, after pad to 8-align)
 */
static HRESULT d9_CreateDevice(D9Impl* self, UINT adapter, UINT dev_type, HWND focus, DWORD flags, void* present_params,
                               D9DeviceImpl** out)
{
    (void)self;
    (void)adapter;
    (void)dev_type;
    (void)flags;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    UINT w = 640, h = 480;
    HWND hwnd = focus;
    BOOL auto_depth = 0;
    if (present_params)
    {
        const SdkD3DPresentParameters* p = (const SdkD3DPresentParameters*)present_params;
        if (p->BackBufferWidth)
            w = p->BackBufferWidth;
        if (p->BackBufferHeight)
            h = p->BackBufferHeight;
        if (p->hDeviceWindow)
            hwnd = (HWND)p->hDeviceWindow;
        auto_depth = p->EnableAutoDepthStencil != 0;
    }
    d9d_init_vtbl_once();
    D9DeviceImpl* d = (D9DeviceImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return DX_E_OUTOFMEMORY;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_d9d_vtbl;
    d->refcount = 1;
    d->hwnd = hwnd;
    d9d_default_state(d, auto_depth, w, h);
    d->bb = dx_bb_create(hwnd, w, h);
    if (!d->bb || (auto_depth && !dx_bb_ensure_depth(d->bb)))
    {
        if (d->bb)
            dx_bb_destroy(d->bb);
        dx_heap_free(d);
        return DX_E_OUTOFMEMORY;
    }
    d9obj_init_vtbl_once();
    d->swap_chain.lpVtbl = g_d9_swap_vtbl;
    d->swap_chain.device = d;
    d->back_buffer.lpVtbl = g_d9_surf_vtbl;
    d->back_buffer.device = d;
    d9d_note_present(d, present_params, w, h);
    *out = d;
    return DX_S_OK;
}

static void* g_d9_vtbl[D9_VTBL_SLOTS];
static void d9_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D9_VTBL_SLOTS; ++i)
        g_d9_vtbl[i] = DX_HSTUB;
    g_d9_vtbl[0] = (void*)d9_QueryInterface;
    g_d9_vtbl[1] = (void*)d9_AddRef;
    g_d9_vtbl[2] = (void*)d9_Release;
    g_d9_vtbl[4] = (void*)d9_GetAdapterCount;
    g_d9_vtbl[14] = (void*)d9_GetDeviceCaps;
    g_d9_vtbl[16] = (void*)d9_CreateDevice;
}

static D9Impl* d9_alloc(void)
{
    d9_init_vtbl_once();
    D9Impl* p = (D9Impl*)dx_heap_alloc(sizeof(*p));
    if (!p)
        return NULL;
    dx_memzero(p, sizeof(*p));
    p->lpVtbl = g_d9_vtbl;
    p->refcount = 1;
    return p;
}

/* Exported entry points */

__declspec(dllexport) void* Direct3DCreate9(UINT sdk_version)
{
    (void)sdk_version;
    dx_gfx_trace(4);
    return d9_alloc();
}

/* Direct3DCreate9Ex — D3DERR_NOTAVAILABLE, the documented "D3D9Ex is not
 * supported here" result that sends titles to their Direct3DCreate9 path.
 * Handing out the plain IDirect3D9 object as IDirect3D9Ex would let the
 * caller call CreateDeviceEx (slot 20) past the end of its vtable. */
// STUB: no IDirect3D9Ex / IDirect3DDevice9Ex — revisit when the Ex vtables (5 + 15 methods) are implemented.
__declspec(dllexport) HRESULT Direct3DCreate9Ex(UINT sdk_version, void** out)
{
    (void)sdk_version;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    return D9_D3DERR_NOTAVAILABLE;
}

/* Non-Win32 introspection helper for the dx_demo / smoke-test
 * harness. D3D9 has no easy back-buffer Map (a real implementation
 * goes through GetRenderTargetData → IDirect3DSurface9::LockRect),
 * so this export hands the caller the raw BGRA8 pixel pointer +
 * dimensions of the device's back buffer. v0 only — apps that need
 * the real D3D9 read-back path should not use this. */
__declspec(dllexport) int DuetOS_D3D9_PeekBackBuffer(void* device, void** out_pixels, UINT* out_w, UINT* out_h)
{
    if (!device || !out_pixels || !out_w || !out_h)
        return 0;
    D9DeviceImpl* d = (D9DeviceImpl*)device;
    if (d->lpVtbl != g_d9d_vtbl)
        return 0;
    if (!d->bb || !d->bb->pixels)
        return 0;
    *out_pixels = d->bb->pixels;
    *out_w = d->bb->width;
    *out_h = d->bb->height;
    return 1;
}
