/* w3e-g4 E-B17 / E-B53 / E-B52 (d3d11 half): D3D11 back-buffer lifetime.
 *   B17: CreateRenderTargetView / CreateShaderResourceView on a dxgi.dll
 *        DxTex2DBridge wrapped its borrowed bb without a reference on the
 *        bridge, so releasing the bridge let dxgi resize (free) the memory
 *        the view still drew into. The wrapper now AddRefs the bridge and
 *        Releases it when the last view goes.
 *   B53: the D3D11 swap chain cached its back-buffer texture and refused
 *        ResizeBuffers forever after the first GetBuffer, even with every
 *        caller reference released. It now refuses only while a caller
 *        reference (or a view) is alive.
 *   B52: GetBuffer ignored the IID; a non-texture IID is E_NOINTERFACE.
 * Includes the shipping d3d11.c verbatim with the heap / back-buffer
 * allocators replaced by malloc mocks; the Vulkan backend is disabled. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_bb_create dxreal_bb_create
#define dx_bb_destroy dxreal_bb_destroy
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_bb_create
#undef dx_bb_destroy

static int g_bb_live = 0;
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
    bb->magic = DX_BB_MAGIC;
    bb->pixels = (BYTE*)calloc((size_t)w * h, 4);
    ++g_bb_live;
    return bb;
}
static void dx_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    --g_bb_live;
    free(bb->pixels);
    free(bb);
}

/* Client geometry supplied by the host; no kernel syscall runs. */
static DxRect g_client_rect = {0, 0, 1280, 800};
static int g_rect_available = 1;
static int host_window_rect(HWND hwnd, DxRect* out)
{
    (void)hwnd;
    if (!g_rect_available)
        return 0;
    *out = g_client_rect;
    return 1;
}

#define dx_win_get_rect host_window_rect
#define __declspec(x)
#include "../../userland/libs/d3d11/d3d11.c"
#undef __declspec
#undef dx_win_get_rect

/* A stand-in for dxgi.dll's bridge COM object: counts AddRef / Release. */
static ULONG g_fake_refs = 0;
static ULONG fake_AddRef(void* self)
{
    (void)self;
    return ++g_fake_refs;
}
static ULONG fake_Release(void* self)
{
    (void)self;
    return --g_fake_refs;
}
static void* g_fake_vtbl[16];

/* IDXGISurface: {cafcb56c-6ac3-4889-bf47-9e23bbd260ec} */
static const DxGuid kIID_TestDxgiSurface = {
    0xcafcb56c, 0x6ac3, 0x4889, {0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec}};

static void check_bridge_views(void)
{
    g_fake_vtbl[1] = (void*)fake_AddRef;
    g_fake_vtbl[2] = (void*)fake_Release;
    DxBackBuffer* bb = dx_bb_create((HWND)(size_t)0x10, 16, 16);
    DxTex2DBridge br;
    memset(&br, 0, sizeof(br));
    br.lpVtbl = g_fake_vtbl;
    br.refcount = 1;
    br.magic = DX_TEX2D_BRIDGE_MAGIC;
    br.format = 87;
    br.bb = bb;
    g_fake_refs = 1;

    void* rtv = NULL;
    W2A_EXPECT(dev_CreateRenderTargetView(NULL, &br, NULL, &rtv) == DX_S_OK);
    W2A_EXPECT(g_fake_refs == 2); /* the view's wrapper holds the bridge */
    void* srv = NULL;
    W2A_EXPECT(dev_CreateShaderResourceView(NULL, &br, NULL, &srv) == DX_S_OK);
    W2A_EXPECT(g_fake_refs == 3);
    if (rtv)
        rtv_Release((ID3D11RTVImpl*)rtv);
    W2A_EXPECT(g_fake_refs == 2);
    if (srv)
        srv_Release((ID3D11SRVImpl*)srv);
    W2A_EXPECT(g_fake_refs == 1);
    dx_bb_destroy(bb);
}

static void check_swapchain_resize(void)
{
    g_d3d11_vk_allowed = 0;
    D3D11SwapChainImpl* sc = (D3D11SwapChainImpl*)calloc(1, sizeof(*sc));
    sc->refcount = 1;
    sc->bb = dx_bb_create((HWND)(size_t)0x20, 40, 30);

    void* out = (void*)(size_t)0xDEAD;
    W2A_EXPECT(d3d11sc_GetBuffer(sc, 0, &kIID_TestDxgiSurface, &out) == DX_E_NOINTERFACE);
    W2A_EXPECT(out == NULL);

    ID3D11Texture2DImpl* tex = NULL;
    W2A_EXPECT(d3d11sc_GetBuffer(sc, 0, &kIID_ID3D11Texture2D, (void**)&tex) == DX_S_OK);
    W2A_EXPECT(tex != NULL);
    /* Caller still holds the texture: refused. */
    W2A_EXPECT(d3d11sc_ResizeBuffers(sc, 2, 80, 60, 87, 0) == DXGI_ERROR_INVALID_CALL);
    if (tex)
        tx_Release(tex);
    /* Every caller reference released: the resize goes through. */
    W2A_EXPECT(d3d11sc_ResizeBuffers(sc, 2, 80, 60, 87, 0) == DX_S_OK);
    W2A_EXPECT(sc->bb != NULL && sc->bb->width == 80 && sc->bb->height == 60);
    W2A_EXPECT(g_bb_live == 1);
    /* And GetBuffer hands out the new size. */
    tex = NULL;
    W2A_EXPECT(d3d11sc_GetBuffer(sc, 0, &kIID_ID3D11Texture2D, (void**)&tex) == DX_S_OK);
    W2A_EXPECT(tex != NULL && tex->bb == sc->bb);
    if (tex)
        tx_Release(tex);
    W2A_EXPECT(d3d11sc_Release(sc) == 0);
    W2A_EXPECT(g_bb_live == 0);
}

static void check_window_sized_creation(void)
{
    g_d3d11_vk_allowed = 0;
    const UINT cases[][4] = {{0, 0, 1280, 800}, {320, 0, 320, 800}, {0, 200, 1280, 200}, {320, 200, 320, 200}};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        D3D11SwapChainImpl* sc = d3d11_swap_alloc((HWND)(size_t)0x1234, cases[i][0], cases[i][1]);
        W2A_EXPECT(sc != NULL);
        if (!sc)
            continue;
        unsigned char description[72];
        W2A_EXPECT(d3d11sc_GetDesc(sc, description) == DX_S_OK);
        UINT dimensions[2];
        memcpy(dimensions, description, sizeof(dimensions));
        W2A_EXPECT(dimensions[0] == cases[i][2]);
        W2A_EXPECT(dimensions[1] == cases[i][3]);
        W2A_EXPECT(d3d11sc_Release(sc) == 0);
    }
    g_rect_available = 0;
    D3D11SwapChainImpl* fallback = d3d11_swap_alloc((HWND)(size_t)0x1234, 0, 0);
    W2A_EXPECT(fallback && fallback->bb->width == 640 && fallback->bb->height == 480);
    if (fallback)
        d3d11sc_Release(fallback);
    g_rect_available = 1;
    g_client_rect.right = 0;
    D3D11SwapChainImpl* partial = d3d11_swap_alloc((HWND)(size_t)0x1234, 0, 0);
    W2A_EXPECT(partial && partial->bb->width == 640 && partial->bb->height == 800);
    if (partial)
        d3d11sc_Release(partial);
    g_client_rect.right = 1280;
    D3D11SwapChainImpl* offscreen = d3d11_swap_alloc(NULL, 0, 200);
    W2A_EXPECT(offscreen && offscreen->bb->width == 640 && offscreen->bb->height == 200);
    if (offscreen)
        d3d11sc_Release(offscreen);
    W2A_EXPECT(g_bb_live == 0);
}

int main(void)
{
    check_window_sized_creation();
    check_bridge_views();
    check_swapchain_resize();
    return w2a_finish("w3eg4_d3d11_lifetime");
}
