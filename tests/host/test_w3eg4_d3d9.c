/* w3e-g4 D3D9 lifetime / bounds fixes:
 *   E-B31: SetStreamSource / SetIndices stored raw pointers without AddRef,
 *          so an app that Released its buffer while bound left the draw path
 *          reading freed storage. The device now holds a reference until the
 *          binding changes or the device dies.
 *   E-B62: DrawPrimitive / DrawIndexedPrimitive read vertices and indices
 *          past the end of the bound buffers (ASan heap-buffer-overflow on
 *          the exact-size buffer). Out-of-range primitives are now skipped.
 *   E-B30: Direct3DCreate9Ex handed out the 17-slot IDirect3D9 object as
 *          IDirect3D9Ex and QI claimed Ex; now D3DERR_NOTAVAILABLE / refused.
 * Includes the shipping d3d9.c verbatim with malloc-backed allocators. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_bb_create dxreal_bb_create
#define dx_bb_destroy dxreal_bb_destroy
#define dx_gfx_trace dxreal_gfx_trace
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_bb_create
#undef dx_bb_destroy
#undef dx_gfx_trace

static void dx_gfx_trace(int kind)
{
    (void)kind;
}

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
#include "../../userland/libs/d3d9/d3d9.c"
#undef __declspec

static const DxGuid kIID_TestD3D9Ex = {0x02177241, 0x69fc, 0x400c, {0x8f, 0xf1, 0x93, 0xa4, 0x4d, 0xf6, 0x86, 0x1d}};

/* XYZRHW | DIFFUSE vertex: x, y, z, rhw, ARGB = 20 bytes. */
static void put_vertex(BYTE* p, float x, float y, DWORD argb)
{
    float f[4] = {x, y, 0.5f, 1.0f};
    memcpy(p, f, 16);
    memcpy(p + 16, &argb, 4);
}

static int count_lit(const DxBackBuffer* bb)
{
    int n = 0;
    for (UINT i = 0; i < bb->width * bb->height; ++i)
        if (((const DWORD*)bb->pixels)[i] != 0u)
            ++n;
    return n;
}

int main(void)
{
    D9DeviceImpl* dev = NULL;
    W2A_EXPECT(d9_CreateDevice(NULL, 0, 1, (HWND)(size_t)0x40, 0, NULL, &dev) == DX_S_OK);
    if (!dev)
        return w2a_finish("w3eg4_d3d9");
    W2A_EXPECT(d9d_SetFVF(dev, 0x044) == DX_S_OK);

    /* Exact-size 3-vertex buffer: ASan traps any read past byte 60. */
    D9BufImpl* vb = NULL;
    W2A_EXPECT(d9d_CreateVertexBuffer(dev, 60, 0, 0x044, 0, &vb, NULL) == DX_S_OK);
    put_vertex(vb->storage + 0, 10.0f, 10.0f, 0xFFFF0000u);
    put_vertex(vb->storage + 20, 100.0f, 10.0f, 0xFFFF0000u);
    put_vertex(vb->storage + 40, 10.0f, 100.0f, 0xFFFF0000u);

    /* B31: the binding holds a reference. */
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, vb, 0, 20) == DX_S_OK);
    W2A_EXPECT(vb->refcount == 2);
    W2A_EXPECT(d9buf_Release(vb) == 1); /* app drops its ref; device keeps it */

    W2A_EXPECT(d9d_DrawPrimitive(dev, 4 /*TRIANGLELIST*/, 0, 1) == DX_S_OK);
    const int lit_one = count_lit(dev->bb);
    W2A_EXPECT(lit_one > 0);

    /* B62: primcount / start vertex past the buffer end read nothing more. */
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 2) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 1000, 1) == DX_S_OK);
    W2A_EXPECT(count_lit(dev->bb) == lit_one);
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, vb, 64, 20) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 1) == D9_D3DERR_INVALIDCALL);
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, vb, 0, 20) == DX_S_OK);
    W2A_EXPECT(vb->refcount == 1); /* re-binding the same VB is balanced */

    /* Index buffer: 3 indices (6 bytes, exact size), one out of range. */
    D9BufImpl* ib = NULL;
    W2A_EXPECT(d9d_CreateIndexBuffer(dev, 6, 0, 101, 0, &ib, NULL) == DX_S_OK);
    WORD idx[3] = {0, 1, 50};
    memcpy(ib->storage, idx, sizeof(idx));
    W2A_EXPECT(d9d_SetIndices(dev, ib) == DX_S_OK);
    W2A_EXPECT(ib->refcount == 2);
    W2A_EXPECT(d9d_DrawIndexedPrimitive(dev, 4, 0, 0, 3, 0, 1) == DX_S_OK);
    /* Two triangles from a 3-index buffer: the indices past its end are not read. */
    W2A_EXPECT(d9d_DrawIndexedPrimitive(dev, 4, 0, 0, 3, 0, 2) == DX_S_OK);
    W2A_EXPECT(d9d_DrawIndexedPrimitive(dev, 4, 0, 0, 3, 3, 1) == D9_D3DERR_INVALIDCALL);
    W2A_EXPECT(count_lit(dev->bb) == lit_one);
    W2A_EXPECT(d9buf_Release(ib) == 1);

    /* Unbinding drops the device's reference (the buffers die here). */
    W2A_EXPECT(d9d_SetIndices(dev, NULL) == DX_S_OK);
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, NULL, 0, 0) == DX_S_OK);

    /* A buffer still bound when the device dies is released with it. */
    D9BufImpl* vb2 = NULL;
    W2A_EXPECT(d9d_CreateVertexBuffer(dev, 60, 0, 0x044, 0, &vb2, NULL) == DX_S_OK);
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, vb2, 0, 20) == DX_S_OK);
    W2A_EXPECT(d9buf_AddRef(vb2) == 3);
    W2A_EXPECT(d9d_Release(dev) == 0);
    W2A_EXPECT(vb2->refcount == 2);
    d9buf_Release(vb2);
    d9buf_Release(vb2);

    /* B30: no IDirect3D9Ex. */
    void* ex = (void*)(size_t)0xDEAD;
    W2A_EXPECT(Direct3DCreate9Ex(32, &ex) == 0x8876086aUL);
    W2A_EXPECT(ex == NULL);
    D9Impl* d9 = (D9Impl*)Direct3DCreate9(32);
    W2A_EXPECT(d9 != NULL);
    void* q = (void*)(size_t)0xDEAD;
    if (d9)
    {
        W2A_EXPECT(d9_QueryInterface(d9, &kIID_TestD3D9Ex, &q) == DX_E_NOINTERFACE);
        W2A_EXPECT(q == NULL);
        W2A_EXPECT(d9_Release(d9) == 0);
    }
    return w2a_finish("w3eg4_d3d9");
}
