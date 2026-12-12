/* w2n E-B26 / E-B27: CreateCommittedResource must read the canonical
 * D3D12_RESOURCE_DESC (Dimension@0, Alignment@8, Width@16, Height@24,
 * Format@32; 56 bytes), and ID3D12Resource::GetDesc must write exactly 56
 * bytes at those offsets. Includes the shipping d3d12.c verbatim with the
 * heap and back-buffer allocators replaced by malloc mocks. */
#include "w2a_c_check.h"

#include <stdlib.h>

/* Route the int-0x80 wrappers in dx_shared.h to unused names, then define
 * host mocks under the real names before d3d12.c is compiled. */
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
#include "../../userland/libs/d3d12/d3d12.c"
#undef __declspec

#define GUARD 64

static void put32(unsigned char* d, int off, unsigned int v)
{
    memcpy(d + off, &v, 4);
}
static void put64(unsigned char* d, int off, unsigned long long v)
{
    memcpy(d + off, &v, 8);
}
static unsigned int get32(const unsigned char* d, int off)
{
    unsigned int v;
    memcpy(&v, d + off, 4);
    return v;
}
static unsigned long long get64(const unsigned char* d, int off)
{
    unsigned long long v;
    memcpy(&v, d + off, 8);
    return v;
}

int main(void)
{
    D12DeviceImpl* dev = NULL; /* CreateCommittedResource ignores self */

    /* Buffer: Width=4096 at +16 (Alignment at +8 left at 0, as callers do). */
    unsigned char desc[56];
    memset(desc, 0, sizeof(desc));
    put32(desc, 0, 1);     /* Dimension = BUFFER */
    put64(desc, 16, 4096); /* Width */
    put32(desc, 24, 1);    /* Height */
    desc[28] = 1;          /* DepthOrArraySize */
    desc[30] = 1;          /* MipLevels */
    put32(desc, 44, 1);    /* Layout = ROW_MAJOR */
    void* out = NULL;
    W2A_EXPECT(d12dev_CreateCommittedResource(dev, NULL, 0, desc, 0, NULL, NULL, &out) == DX_S_OK);
    W2A_EXPECT(out != NULL);
    D12ResImpl* r = (D12ResImpl*)out;
    if (r)
    {
        W2A_EXPECT(r->kind == 1);
        W2A_EXPECT(r->linear_bytes == 4096);

        unsigned char big[56 + GUARD];
        memset(big, 0xA5, sizeof(big));
        res_GetDesc(r, big);
        for (int i = 56; i < 56 + GUARD; ++i)
            W2A_EXPECT(big[i] == 0xA5);
        unsigned char* exact = (unsigned char*)malloc(56);
        memset(exact, 0xCC, 56);
        res_GetDesc(r, exact);
        W2A_EXPECT(get32(exact, 0) == 1);     /* BUFFER */
        W2A_EXPECT(get64(exact, 8) == 0);     /* Alignment */
        W2A_EXPECT(get64(exact, 16) == 4096); /* Width */
        W2A_EXPECT(get32(exact, 24) == 1);    /* Height */
        W2A_EXPECT(exact[28] == 1 && exact[29] == 0);
        W2A_EXPECT(exact[30] == 1 && exact[31] == 0);
        W2A_EXPECT(get32(exact, 32) == 0); /* Format */
        W2A_EXPECT(get32(exact, 36) == 1); /* SampleDesc.Count */
        W2A_EXPECT(get32(exact, 48) == 0); /* Flags */
        W2A_EXPECT(get32(exact, 44) == 1); /* Layout = ROW_MAJOR */
        free(exact);
        res_Release(r);
    }

    /* Texture: Width@16, Height@24, Format@32 (B8G8R8A8 = 87). */
    unsigned char tdesc[56];
    memset(tdesc, 0, sizeof(tdesc));
    put32(tdesc, 0, 3);   /* TEXTURE2D */
    put64(tdesc, 16, 64); /* Width */
    put32(tdesc, 24, 32); /* Height */
    tdesc[28] = 1;
    tdesc[30] = 1;
    put32(tdesc, 32, 87); /* Format */
    out = NULL;
    W2A_EXPECT(d12dev_CreateCommittedResource(dev, NULL, 0, tdesc, 0, NULL, NULL, &out) == DX_S_OK);
    r = (D12ResImpl*)out;
    W2A_EXPECT(r != NULL);
    if (r)
    {
        W2A_EXPECT(r->kind == 0);
        W2A_EXPECT(r->width == 64);
        W2A_EXPECT(r->height == 32);
        W2A_EXPECT(r->format == 87);
        unsigned char* exact = (unsigned char*)malloc(56);
        memset(exact, 0xCC, 56);
        res_GetDesc(r, exact);
        W2A_EXPECT(get32(exact, 0) == 3);
        W2A_EXPECT(get64(exact, 16) == 64);
        W2A_EXPECT(get32(exact, 24) == 32);
        W2A_EXPECT(get32(exact, 32) == 87);
        W2A_EXPECT(get32(exact, 36) == 1);
        free(exact);
        res_Release(r);
    }
    return w2a_finish("w2n_d3d12");
}
