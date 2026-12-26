/* L25: the dx_demo D3D12 path. dx_demo (a ring-3 smoke) drives d3d12.dll
 * through the raw ID3D12 vtable: device -> queue/allocator/list -> RTV heap
 * -> committed render target -> vertex/index buffers -> graphics PSO ->
 * record clear + indexed draw -> Close -> ExecuteCommandLists -> Map the
 * target and look for coloured pixels. This test replays that exact call
 * sequence against the shipping d3d12.c (included verbatim, with the heap and
 * back-buffer allocators mocked by calloc) so a layout drift between the
 * smoke's caller structs and the DLL fails here, not only in a QEMU boot. */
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

static void* dx_heap_alloc(SIZE_T n)
{
    return calloc(1, n ? n : 1);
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
    bb->pixels = (BYTE*)calloc((size_t)w * h, 4);
    bb->hwnd = hwnd;
    bb->magic = DX_BB_MAGIC;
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

/* Caller-side structs exactly as userland/apps/dx_demo/dx_demo.c declares them. */
typedef struct
{
    UINT Type, Priority, Flags, NodeMask;
} D12QDesc;
typedef struct
{
    UINT Type, NumDescriptors, Flags, NodeMask;
} D12HDesc;
typedef struct
{
    UINT Type, CPUPageProperty, MemoryPoolPreference, CreationNodeMask, VisibleNodeMask;
} D12HProps;
typedef struct
{
    UINT Dimension;
    UINT64 Alignment;
    UINT64 Width;
    UINT Height;
    WORD DepthOrArraySize, MipLevels;
    UINT Format;
    UINT SampleCount, SampleQuality, Layout, Flags;
} D12RDesc;

typedef struct
{
    float x, y, z;
    DWORD argb;
} NdcVert;

#define W 64
#define H 64
#define RED 0xFFFF0000u

typedef long (*PFN_CQ)(void*, const void*, const void*, void**);
typedef long (*PFN_CA)(void*, UINT, const void*, void**);
typedef long (*PFN_CL)(void*, UINT, UINT, void*, void*, const void*, void**);
typedef long (*PFN_CH)(void*, const void*, const void*, void**);
typedef SIZE_T (*PFN_GetCPU)(void*);
typedef long (*PFN_CR)(void*, const void*, UINT, const void*, UINT, const void*, const void*, void**);
typedef void (*PFN_CRTV)(void*, void*, const void*, SIZE_T);
typedef long (*PFN_Map)(void*, UINT, const void*, void**);
typedef void (*PFN_Unmap)(void*, UINT, const void*);
typedef UINT64 (*PFN_GetGPUVA)(void*);
typedef long (*PFN_GPSO)(void*, const void*, const void*, void**);
typedef void (*PFN_CRT)(void*, SIZE_T, const float*, UINT, const void*);
typedef void (*PFN_SetPSO)(void*, void*);
typedef void (*PFN_SetTopo)(void*, UINT);
typedef void (*PFN_RSVP)(void*, UINT, const void*);
typedef void (*PFN_OM)(void*, UINT, const void*, BOOL, const void*);
typedef void (*PFN_IAVB)(void*, UINT, UINT, const void*);
typedef void (*PFN_IAIB)(void*, const void*);
typedef void (*PFN_DII)(void*, UINT, UINT, UINT, INT, UINT);
typedef long (*PFN_Close)(void*);
typedef void (*PFN_Exec)(void*, UINT, void* const*);

int main(void)
{
    void* dev = NULL;
    W2A_EXPECT(D3D12CreateDevice(NULL, 0xb000, NULL, &dev) == DX_S_OK && dev != NULL);
    if (!dev)
        return w2a_finish("l25_d3d12_draw");
    void** dev_vt = *(void***)dev;

    D12QDesc qd = {0, 0, 0, 0};
    void *queue = NULL, *alloc = NULL, *list = NULL, *heap = NULL;
    W2A_EXPECT(((PFN_CQ)dev_vt[8])(dev, &qd, NULL, &queue) >= 0 && queue);
    W2A_EXPECT(((PFN_CA)dev_vt[9])(dev, 0, NULL, &alloc) >= 0 && alloc);
    W2A_EXPECT(((PFN_CL)dev_vt[12])(dev, 0, 0, alloc, NULL, NULL, &list) >= 0 && list);
    D12HDesc hd = {2, 1, 0, 0};
    W2A_EXPECT(((PFN_CH)dev_vt[14])(dev, &hd, NULL, &heap) >= 0 && heap);
    if (!queue || !alloc || !list || !heap)
        return w2a_finish("l25_d3d12_draw");
    void** heap_vt = *(void***)heap;
    SIZE_T cpu_h = ((PFN_GetCPU)heap_vt[9])(heap);

    D12HProps hp = {1, 0, 0, 0, 0};
    D12RDesc rd;
    memset(&rd, 0, sizeof(rd));
    rd.Dimension = 3;
    rd.Width = W;
    rd.Height = H;
    rd.DepthOrArraySize = 1;
    rd.MipLevels = 1;
    rd.Format = 87;
    void* rt = NULL;
    W2A_EXPECT(((PFN_CR)dev_vt[27])(dev, &hp, 0, &rd, 4, NULL, NULL, &rt) >= 0 && rt);
    ((PFN_CRTV)dev_vt[20])(dev, rt, NULL, cpu_h);

    /* One large red triangle covering the middle of the target, NDC. */
    NdcVert ndc[3] = {{-0.8f, -0.8f, 0.f, RED}, {0.0f, 0.8f, 0.f, RED}, {0.8f, -0.8f, 0.f, RED}};
    WORD idx[3] = {0, 1, 2};
    D12RDesc bdesc;
    memset(&bdesc, 0, sizeof(bdesc));
    bdesc.Dimension = 1;
    bdesc.Width = sizeof(ndc);
    bdesc.Height = 1;
    bdesc.DepthOrArraySize = 1;
    bdesc.MipLevels = 1;
    void *vb = NULL, *ib = NULL;
    W2A_EXPECT(((PFN_CR)dev_vt[27])(dev, &hp, 0, &bdesc, 0, NULL, NULL, &vb) >= 0 && vb);
    bdesc.Width = sizeof(idx);
    W2A_EXPECT(((PFN_CR)dev_vt[27])(dev, &hp, 0, &bdesc, 0, NULL, NULL, &ib) >= 0 && ib);
    if (!rt || !vb || !ib)
        return w2a_finish("l25_d3d12_draw");
    void** vb_vt = *(void***)vb;
    void** ib_vt = *(void***)ib;
    void *vb_data = NULL, *ib_data = NULL;
    ((PFN_Map)vb_vt[8])(vb, 0, NULL, &vb_data);
    memcpy(vb_data, ndc, sizeof(ndc));
    ((PFN_Unmap)vb_vt[9])(vb, 0, NULL);
    ((PFN_Map)ib_vt[8])(ib, 0, NULL, &ib_data);
    memcpy(ib_data, idx, sizeof(idx));
    ((PFN_Unmap)ib_vt[9])(ib, 0, NULL);
    UINT64 vb_va = ((PFN_GetGPUVA)vb_vt[11])(vb);
    UINT64 ib_va = ((PFN_GetGPUVA)ib_vt[11])(ib);

    static const char kPos[] = "POSITION";
    static const char kCol[] = "COLOR";
    const SdkD3D12InputElement ied[2] = {{kPos, 0, 6, 0, 0, 0, 0}, {kCol, 0, 87, 0, 12, 0, 0}};
    SdkD3D12GraphicsPipelineState psodesc;
    memset(&psodesc, 0, sizeof(psodesc));
    psodesc.BlendState.RenderTarget[0].RenderTargetWriteMask = 0x0F;
    psodesc.RasterizerState.FillMode = 3; /* SOLID */
    psodesc.RasterizerState.CullMode = 1; /* NONE */
    psodesc.InputLayout.pInputElementDescs = ied;
    psodesc.InputLayout.NumElements = 2;
    psodesc.PrimitiveTopologyType = 3;
    void* pso = NULL;
    W2A_EXPECT(((PFN_GPSO)dev_vt[10])(dev, &psodesc, NULL, &pso) >= 0 && pso);

    void** list_vt = *(void***)list;
    float bg[4] = {0.125f, 0.125f, 0.125f, 1.0f};
    ((PFN_CRT)list_vt[48])(list, cpu_h, bg, 0, NULL);
    ((PFN_SetPSO)list_vt[25])(list, pso);
    ((PFN_SetTopo)list_vt[20])(list, 4);
    float vp12[6] = {0.f, 0.f, (float)W, (float)H, 0.f, 1.f};
    ((PFN_RSVP)list_vt[21])(list, 1, vp12);
    ((PFN_OM)list_vt[46])(list, 1, &cpu_h, 0, NULL);
    BYTE vbview[16];
    *(UINT64*)(vbview + 0) = vb_va;
    *(UINT*)(vbview + 8) = sizeof(ndc);
    *(UINT*)(vbview + 12) = sizeof(NdcVert);
    ((PFN_IAVB)list_vt[44])(list, 0, 1, vbview);
    BYTE ibview[16];
    *(UINT64*)(ibview + 0) = ib_va;
    *(UINT*)(ibview + 8) = sizeof(idx);
    *(UINT*)(ibview + 12) = 57;
    ((PFN_IAIB)list_vt[43])(list, ibview);
    ((PFN_DII)list_vt[13])(list, 3, 1, 0, 0, 0);
    ((PFN_Close)list_vt[9])(list);
    void** q_vt = *(void***)queue;
    void* lists[1] = {list};
    ((PFN_Exec)q_vt[10])(queue, 1, lists);

    void** rt_vt = *(void***)rt;
    void* px = NULL;
    W2A_EXPECT(((PFN_Map)rt_vt[8])(rt, 0, NULL, &px) >= 0 && px);
    int bg_px = 0, red_px = 0;
    if (px)
    {
        const DWORD* p = (const DWORD*)px;
        for (int i = 0; i < W * H; ++i)
        {
            if (p[i] == 0xFFFF0000u)
                ++red_px;
            else if (p[i] != 0)
                ++bg_px;
        }
    }
    printf("l25_d3d12_draw: red=%d other_nonzero=%d corner=0x%08x center=0x%08x\n", red_px, bg_px,
           px ? ((const DWORD*)px)[0] : 0u, px ? ((const DWORD*)px)[(H / 2) * W + W / 2] : 0u);
    W2A_EXPECT(red_px > 50);
    return w2a_finish("l25_d3d12_draw");
}
