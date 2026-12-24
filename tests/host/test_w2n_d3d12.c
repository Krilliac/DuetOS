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

static SIZE_T g_heap_limit = ~(SIZE_T)0; /* larger blocks are refused */
static void* dx_heap_alloc(SIZE_T n)
{
    if (n > g_heap_limit)
        return NULL;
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
#include "../../userland/libs/dx_sdk_layout.h"
#undef __declspec

#include "dxbc_build.h"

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

/* The pipeline description as the SDK lays it out. RenderTarget[5] carries
 * junk: the old offsets landed there and took it for the input layout. */
static void check_pipeline(void)
{
    static const SdkD3D12InputElement layout[2] = {{"POSITION", 0, 6, 1, 4, 0, 0}, {"COLOR", 0, 87, 2, 20, 0, 0}};
    SdkD3D12GraphicsPipelineState* d = (SdkD3D12GraphicsPipelineState*)calloc(1, sizeof(*d));
    D12DeviceImpl* dev = d12dev_alloc();
    void* out = NULL;
    memset(&d->BlendState.RenderTarget[5], 0x5A, sizeof(d->BlendState.RenderTarget[5]));
    d->BlendState.RenderTarget[0].BlendEnable = 1;
    d->BlendState.RenderTarget[0].SrcBlend = 2;
    d->BlendState.RenderTarget[0].DestBlend = 6;
    d->BlendState.RenderTarget[0].BlendOp = 3;
    d->BlendState.RenderTarget[0].SrcBlendAlpha = 1;
    d->BlendState.RenderTarget[0].DestBlendAlpha = 2;
    d->BlendState.RenderTarget[0].BlendOpAlpha = 5;
    d->BlendState.RenderTarget[0].RenderTargetWriteMask = 7;
    d->SampleMask = 0xFFFFFFFFu;
    d->RasterizerState.FillMode = 3;
    d->RasterizerState.CullMode = 3; /* BACK */
    d->DepthStencilState.DepthEnable = 1;
    d->DepthStencilState.DepthWriteMask = 1;
    d->DepthStencilState.DepthFunc = 4; /* LESS_EQUAL */
    d->InputLayout.pInputElementDescs = layout;
    d->InputLayout.NumElements = 2;
    d->PrimitiveTopologyType = 3;
    W2A_EXPECT(d12dev_CreateGraphicsPipelineState(dev, d, NULL, &out) == DX_S_OK && out);
    D12PsoImpl* p = (D12PsoImpl*)out;
    if (p)
    {
        W2A_EXPECT(p->position_offset == 4 && p->position_slot == 1);
        W2A_EXPECT(p->color_offset == 20 && p->color_slot == 2 && p->color_kind == 1);
        W2A_EXPECT(p->topology_type == 3);
        W2A_EXPECT(p->blend.enable == 1 && p->blend.src_blend == 2 && p->blend.dst_blend == 6);
        W2A_EXPECT(p->blend.blend_op == 3 && p->blend.src_blend_alpha == 1 && p->blend.dst_blend_alpha == 2);
        W2A_EXPECT(p->blend.blend_op_alpha == 5 && p->blend.write_mask == 7 && p->blend.write_mask_explicit);
        W2A_EXPECT(p->cull_mode == 1);
        W2A_EXPECT(p->depth.enable == 1 && p->depth.write_enable == 1 && p->depth.func == 4);
        pso_Release(p);
    }
    /* Counter-clockwise front faces: the back faces are the clockwise ones. */
    d->RasterizerState.FrontCounterClockwise = 1;
    out = NULL;
    W2A_EXPECT(d12dev_CreateGraphicsPipelineState(dev, d, NULL, &out) == DX_S_OK && out);
    if (out)
    {
        W2A_EXPECT(((D12PsoImpl*)out)->cull_mode == 2);
        pso_Release((D12PsoImpl*)out);
    }
    d12dev_Release(dev);
    free(d);
}

/* The programs of a pipeline: decoded when the heap has room, run from their
 * bytecode when it has not, and an error when even that does not fit. The
 * second input is in register 5, past the number of inputs. */
static void check_pipeline_shaders(void)
{
    static const SdkD3D12InputElement layout[2] = {{"POSITION", 0, 6, 0, 0, 0, 0}, {"COLOR", 0, 2, 0, 12, 0, 0}};
    static const SigEl kIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 5, 15}};
    static const SigEl kOut[2] = {{"SV_Position", 0, 1, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    static const float kVertex[7] = {0.5f, -0.5f, 0.25f, 0.125f, 0.25f, 0.5f, 1.0f};
    static BYTE vs[4096];
    UINT body[100 * 7 + 16], n = 0;
    const UINT add[] = {OP(0, 7), DST(0), SRC(0), SRC(1)}, end[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(5)), RET};
    for (; n < 100u * 7u; n += 7u)
        memcpy(body + n, add, sizeof(add));
    memcpy(body + n, end, sizeof(end));
    const UINT size = dxbc_build(vs, 1, kIn, 2, kOut, 2, body, n + sizeof(end) / 4u);

    SdkD3D12GraphicsPipelineState* d = (SdkD3D12GraphicsPipelineState*)calloc(1, sizeof(*d));
    D12DeviceImpl* dev = d12dev_alloc();
    d->InputLayout.pInputElementDescs = layout;
    d->InputLayout.NumElements = 2;
    d->PrimitiveTopologyType = 3;
    d->VS.pShaderBytecode = vs;
    d->VS.BytecodeLength = size;
    for (int full = 0; full < 2; ++full)
    {
        void* out = NULL;
        g_heap_limit = full ? size : ~(SIZE_T)0;
        W2A_EXPECT(d12dev_CreateGraphicsPipelineState(dev, d, NULL, &out) == DX_S_OK && out);
        g_heap_limit = ~(SIZE_T)0;
        D12PsoImpl* p = (D12PsoImpl*)out;
        W2A_EXPECT(p && p->vs_prog);
        if (p && p->vs_prog)
        {
            D12ListImpl* list = (D12ListImpl*)calloc(1, sizeof(*list));
            DxrPipelineState pipe;
            DxrShaderVert v;
            memset(&pipe, 0, sizeof(pipe));
            memset(&v, 0, sizeof(v));
            W2A_EXPECT((p->vs_prog->code == NULL) == (full != 0));
            pipe.vs = p->vs_prog;
            list->current_pso = p;
            list->current_vb_address[0] = (UINT64)(size_t)kVertex;
            list->current_vb_size[0] = sizeof(kVertex);
            list->current_vb_stride[0] = sizeof(kVertex);
            W2A_EXPECT(list_read_vm_vertex(list, 0, &pipe, &v) == 1);
            W2A_EXPECT(memcmp(v.pos.c, kVertex, 12) == 0 && v.pos.c[3] == 1.0f);
            W2A_EXPECT(v.attr_count >= 1u && memcmp(v.attr[0].c, kVertex + 3, 16) == 0);
            free(list);
        }
        if (p)
            pso_Release(p);
    }
    void* out = (void*)(size_t)1;
    g_heap_limit = size - 1u;
    W2A_EXPECT(d12dev_CreateGraphicsPipelineState(dev, d, NULL, &out) == DX_E_OUTOFMEMORY && out == NULL);
    g_heap_limit = ~(SIZE_T)0;
    W2A_EXPECT(d12dev_Release(dev) == 0); /* the failed one gave its reference back */
    free(d);
}

typedef HRESULT (*PfnGetDevice)(void*, const DxGuid*, void**);
typedef ULONG (*PfnRelease)(void*);

/* GetDevice (slot 7) on every child: the device with a reference, or an
 * error. It said success and returned null. */
static void check_child(D12DeviceImpl* dev, void* child, int line)
{
    static const DxGuid other = {0x12345678, 1, 2, {3, 4, 5, 6, 7, 8, 9, 10}};
    void** vt;
    void* got = NULL;
    if (!child)
    {
        printf("%s:%d: FAIL: no object\n", __FILE__, line);
        ++g_w2a_failures;
        return;
    }
    vt = *(void***)child;
    const ULONG before = dev->refcount;
    const HRESULT hr = ((PfnGetDevice)vt[7])(child, &kIID_ID3D12Device, &got);
    const int same = hr == DX_S_OK && got == dev && dev->refcount == before + 1;
    if (same)
        d12dev_Release(dev);
    got = dev;
    const int refused =
        ((PfnGetDevice)vt[7])(child, &other, &got) == DX_E_NOINTERFACE && got == NULL && dev->refcount == before;
    ((PfnRelease)vt[2])(child);
    if (!same || !refused || dev->refcount != before - 1)
    {
        printf("%s:%d: FAIL: GetDevice same=%d refused=%d refs %lu -> %lu\n", __FILE__, line, same, refused,
               (unsigned long)before, (unsigned long)dev->refcount);
        ++g_w2a_failures;
    }
}

static void check_parent_device(void)
{
    D12DeviceImpl* dev = d12dev_alloc();
    unsigned char desc[56];
    unsigned int heap[4] = {2, 1, 0, 0};
    SdkD3D12GraphicsPipelineState* pd = (SdkD3D12GraphicsPipelineState*)calloc(1, sizeof(*pd));
    void* o = NULL;
    memset(desc, 0, sizeof(desc));
    put32(desc, 0, 1);
    put64(desc, 16, 64);
    d12dev_CreateCommittedResource(dev, NULL, 0, desc, 0, NULL, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateDescriptorHeap(dev, heap, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateFence(dev, 0, 0, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateCommandAllocator(dev, 0, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateCommandList(dev, 0, 0, NULL, NULL, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateCommandQueue(dev, NULL, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateRootSignature(dev, 0, NULL, 0, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateGraphicsPipelineState(dev, pd, NULL, &o);
    check_child(dev, o, __LINE__);
    d12dev_CreateComputePipelineState(dev, NULL, NULL, &o);
    check_child(dev, o, __LINE__);
    W2A_EXPECT(dev->refcount == 1);
    d12dev_Release(dev);
    free(pd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0); /* what failed is on record when a sanitizer stops the run */
    D12DeviceImpl* dev = NULL;        /* CreateCommittedResource ignores self */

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
    check_pipeline();
    check_pipeline_shaders();
    check_parent_device();
    return w2a_finish("w2n_d3d12");
}
