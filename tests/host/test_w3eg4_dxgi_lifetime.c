/* w3e-g4 E-B16 / E-B52 (dxgi half): IDXGISwapChain back-buffer lifetime.
 *   B16: ResizeBuffers freed the back buffer while a GetBuffer bridge still
 *        borrowed it (bridge->bb dangling; ASan reports the heap UAF when
 *        the bridge is used). DXGI refuses the resize while any back-buffer
 *        reference is alive; once released, the resize goes through.
 *   B52: GetBuffer with any IID other than the D3D11 texture ones returned
 *        the raw internal DxBackBuffer* with S_OK, which the caller then
 *        treated as a COM object. Now E_NOINTERFACE with *out = NULL.
 * Includes the shipping dxgi.c verbatim with the heap / back-buffer
 * allocators replaced by malloc mocks (no syscall runs). */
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
#include "../../userland/libs/dxgi/dxgi.c"
#undef __declspec
#undef dx_win_get_rect

/* IDXGISurface: {cafcb56c-6ac3-4889-bf47-9e23bbd260ec} */
static const DxGuid kIID_TestDxgiSurface = {
    0xcafcb56c, 0x6ac3, 0x4889, {0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec}};

static void check_window_sized_creation(void)
{
    const UINT cases[][4] = {{0, 0, 1280, 800}, {320, 0, 320, 800}, {0, 200, 1280, 200}, {320, 200, 320, 200}};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        IDXGISwapChainImpl* sc = swap_chain_alloc((HWND)(size_t)0x1234, cases[i][0], cases[i][1]);
        W2A_EXPECT(sc != NULL);
        if (!sc)
            continue;
        unsigned char description[72];
        W2A_EXPECT(sc_GetDesc(sc, description) == DX_S_OK);
        UINT dimensions[2];
        memcpy(dimensions, description, sizeof(dimensions));
        W2A_EXPECT(dimensions[0] == cases[i][2]);
        W2A_EXPECT(dimensions[1] == cases[i][3]);
        W2A_EXPECT(sc_Release(sc) == 0);
    }
    g_rect_available = 0;
    IDXGISwapChainImpl* fallback = swap_chain_alloc((HWND)(size_t)0x1234, 0, 0);
    W2A_EXPECT(fallback && fallback->bb->width == 640 && fallback->bb->height == 480);
    if (fallback)
        sc_Release(fallback);
    g_rect_available = 1;
    g_client_rect.right = 0;
    IDXGISwapChainImpl* partial = swap_chain_alloc((HWND)(size_t)0x1234, 0, 0);
    W2A_EXPECT(partial && partial->bb->width == 640 && partial->bb->height == 800);
    if (partial)
        sc_Release(partial);
    g_client_rect.right = 1280;
    IDXGISwapChainImpl* offscreen = swap_chain_alloc(NULL, 0, 200);
    W2A_EXPECT(offscreen && offscreen->bb->width == 640 && offscreen->bb->height == 200);
    if (offscreen)
        sc_Release(offscreen);
    W2A_EXPECT(g_bb_live == 0);
}

int main(void)
{
    check_window_sized_creation();
    IDXGISwapChainImpl* sc = (IDXGISwapChainImpl*)calloc(1, sizeof(*sc));
    sc->refcount = 1;
    sc->bb = dx_bb_create((HWND)(size_t)0x1234, 64, 32);

    /* B52: an IID the bridge does not implement is refused. */
    void* out = (void*)(size_t)0xDEAD;
    W2A_EXPECT(sc_GetBuffer(sc, 0, &kIID_TestDxgiSurface, &out) == DX_E_NOINTERFACE);
    W2A_EXPECT(out == NULL);
    W2A_EXPECT(sc->refcount == 1);

    /* B16: a live bridge pins the back buffer. */
    DxTex2DBridge* br = NULL;
    W2A_EXPECT(sc_GetBuffer(sc, 0, &kIID_ID3D11Texture2D, (void**)&br) == DX_S_OK);
    W2A_EXPECT(br != NULL && br->bb == sc->bb);
    DxBackBuffer* before = sc->bb;
    W2A_EXPECT(sc_ResizeBuffers(sc, 2, 128, 96, 87, 0) == DXGI_ERROR_INVALID_CALL);
    W2A_EXPECT(sc->bb == before);
    /* The bridge still describes live memory (UAF under ASan pre-fix). */
    unsigned char desc[44];
    if (br)
        bridge_GetDesc(br, desc);
    unsigned int width = 0;
    memcpy(&width, desc, 4);
    W2A_EXPECT(width == 64);

    /* Release every reference: the resize now succeeds. */
    if (br)
        W2A_EXPECT(bridge_Release(br) == 0);
    W2A_EXPECT(sc_ResizeBuffers(sc, 2, 128, 96, 87, 0) == DX_S_OK);
    W2A_EXPECT(sc->bb != NULL && sc->bb->width == 128 && sc->bb->height == 96);
    W2A_EXPECT(g_bb_live == 1);

    W2A_EXPECT(sc_Release(sc) == 0);
    W2A_EXPECT(g_bb_live == 0);
    return w2a_finish("w3eg4_dxgi_lifetime");
}
