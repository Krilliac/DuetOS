/*
 * d3d12_smoke — exercise the full D3D12 Clear+Present pipeline through
 * real COM vtable calls. Validates userland/libs/d3d12/d3d12.c:
 *
 *   D3D12CreateDevice
 *   ID3D12Device::CreateCommandQueue
 *   ID3D12Device::CreateCommandAllocator
 *   ID3D12Device::CreateCommandList
 *   ID3D12Device::CreateFence
 *   ID3D12Device::CreateDescriptorHeap (RTV heap, 1 descriptor)
 *   ID3D12Device::CreateCommittedResource (back buffer)
 *   ID3D12Device::CreateRenderTargetView (resource → heap slot 0)
 *   ID3D12GraphicsCommandList::ClearRenderTargetView (green)
 *   ID3D12GraphicsCommandList::Close
 *   ID3D12CommandQueue::ExecuteCommandLists
 *   ID3D12CommandQueue::Signal(fence, 1) → fence value bumps
 *   ID3D12Fence::GetCompletedValue → 1
 *   release everything
 *
 * Slot indices follow the canonical Win SDK d3d12.h vtable layout
 * (IUnknown 0..2, ID3D12Object 3..6, ID3D12DeviceChild 7, ...).
 * Earlier off-by-N drift was fixed in d3d12.c so a real Win32 PE
 * compiled against d3d12.h works the same as this smoke test.
 */
#include "smoke_common.h"

#include <d3d12.h>

#include "../../libs/dx_sdk_layout.h"

/* The layout d3d12.dll reads must be the SDK's. */
#define SAME(ours, sdk, field)                                                                                         \
    _Static_assert(__builtin_offsetof(ours, field) == __builtin_offsetof(sdk, field), #sdk "::" #field)
#define SAME_PSO(field) SAME(SdkD3D12GraphicsPipelineState, D3D12_GRAPHICS_PIPELINE_STATE_DESC, field)
_Static_assert(sizeof(SdkD3D12GraphicsPipelineState) == sizeof(D3D12_GRAPHICS_PIPELINE_STATE_DESC), "size");
_Static_assert(sizeof(SdkD3D12InputElement) == sizeof(D3D12_INPUT_ELEMENT_DESC), "size");
SAME_PSO(VS.pShaderBytecode);
SAME_PSO(VS.BytecodeLength);
SAME_PSO(PS.pShaderBytecode);
SAME_PSO(PS.BytecodeLength);
SAME_PSO(BlendState.RenderTarget[0].BlendEnable);
SAME_PSO(BlendState.RenderTarget[0].SrcBlend);
SAME_PSO(BlendState.RenderTarget[0].DestBlend);
SAME_PSO(BlendState.RenderTarget[0].BlendOp);
SAME_PSO(BlendState.RenderTarget[0].SrcBlendAlpha);
SAME_PSO(BlendState.RenderTarget[0].DestBlendAlpha);
SAME_PSO(BlendState.RenderTarget[0].BlendOpAlpha);
SAME_PSO(BlendState.RenderTarget[0].RenderTargetWriteMask);
SAME_PSO(BlendState.RenderTarget[5]);
SAME_PSO(SampleMask);
SAME_PSO(RasterizerState.CullMode);
SAME_PSO(RasterizerState.FrontCounterClockwise);
SAME_PSO(DepthStencilState.DepthEnable);
SAME_PSO(DepthStencilState.DepthWriteMask);
SAME_PSO(DepthStencilState.DepthFunc);
SAME_PSO(InputLayout.pInputElementDescs);
SAME_PSO(InputLayout.NumElements);
SAME_PSO(PrimitiveTopologyType);
SAME_PSO(RTVFormats);
SAME_PSO(CachedPSO);
SAME_PSO(Flags);
SAME(SdkD3D12InputElement, D3D12_INPUT_ELEMENT_DESC, SemanticName);
SAME(SdkD3D12InputElement, D3D12_INPUT_ELEMENT_DESC, Format);
SAME(SdkD3D12InputElement, D3D12_INPUT_ELEMENT_DESC, InputSlot);
SAME(SdkD3D12InputElement, D3D12_INPUT_ELEMENT_DESC, AlignedByteOffset);

/* IID_ID3D12Device = {189819f1-1db6-4b57-be54-1821339b85f7} */
static const GUID kIidDevice = {0x189819f1, 0x1db6, 0x4b57, {0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7}};

/* D3D12_COMMAND_QUEUE_DESC: Type(0,4) Priority(4,4) Flags(8,4) NodeMask(12,4) */
typedef struct
{
    UINT Type, Priority, Flags, NodeMask;
} QueueDesc;

/* D3D12_DESCRIPTOR_HEAP_DESC: Type(0,4) NumDescriptors(4,4) Flags(8,4) NodeMask(12,4) */
typedef struct
{
    UINT Type, NumDescriptors, Flags, NodeMask;
} HeapDesc;

/* D3D12_HEAP_PROPERTIES (28 bytes): Type(0,4) CPUPageProperty(4,4) MemoryPoolPreference(8,4)
 * CreationNodeMask(12,4) VisibleNodeMask(16,4). */
typedef struct
{
    UINT Type, CPUPageProperty, MemoryPoolPreference, CreationNodeMask, VisibleNodeMask;
} HeapProps;

/* D3D12_RESOURCE_DESC, canonical Win SDK x64 layout (56 bytes):
 *   +0  Dimension        UINT (1 = BUFFER, 3 = TEXTURE2D)
 *   +8  Alignment        UINT64
 *   +16 Width            UINT64
 *   +24 Height           UINT
 *   +28 DepthOrArraySize WORD
 *   +30 MipLevels        WORD
 *   +32 Format           UINT
 *   +36 SampleDesc       Count, Quality
 *   +44 Layout (1 = ROW_MAJOR), +48 Flags */
typedef struct
{
    UINT Dimension;
    UINT64 Alignment;
    UINT64 Width;
    UINT Height;
    WORD DepthOrArraySize, MipLevels;
    UINT Format;
    UINT SampleCount, SampleQuality;
    UINT Layout, Flags;
} ResDesc;
_Static_assert(sizeof(ResDesc) == 56, "D3D12_RESOURCE_DESC size");
_Static_assert(__builtin_offsetof(ResDesc, Dimension) == 0, "Dimension");
_Static_assert(__builtin_offsetof(ResDesc, Alignment) == 8, "Alignment");
_Static_assert(__builtin_offsetof(ResDesc, Width) == 16, "Width");
_Static_assert(__builtin_offsetof(ResDesc, Height) == 24, "Height");
_Static_assert(__builtin_offsetof(ResDesc, DepthOrArraySize) == 28, "DepthOrArraySize");
_Static_assert(__builtin_offsetof(ResDesc, MipLevels) == 30, "MipLevels");
_Static_assert(__builtin_offsetof(ResDesc, Format) == 32, "Format");
_Static_assert(__builtin_offsetof(ResDesc, SampleCount) == 36, "SampleDesc");
_Static_assert(__builtin_offsetof(ResDesc, Layout) == 44, "Layout");
_Static_assert(__builtin_offsetof(ResDesc, Flags) == 48, "Flags");

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[d3d12_smoke] starting\r\n");

    void* dev = NULL;
    long hr = D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &kIidDevice, &dev);
    SmokeOut("[d3d12_smoke] CreateDevice          = ");
    SmokeExpect((hr == 0 && dev), "PASS\r\n", "FAIL\r\n");
    if (!dev)
    {
        SmokeAbort("ring3-d3d12-smoke", "createdevice");
    }

    void** dev_vt = *(void***)dev;

    /* slot 8 = CreateCommandQueue */
    QueueDesc qd = {0, 0, 0, 0}; /* DIRECT */
    void* queue = NULL;
    typedef long (*PFN_CreateQueue)(void*, const void*, const GUID*, void**);
    hr = ((PFN_CreateQueue)dev_vt[8])(dev, &qd, NULL, &queue);
    SmokeOut("[d3d12_smoke] CreateCommandQueue    = ");
    SmokeExpect((hr == 0 && queue), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !queue)
    {
        SmokeAbort("ring3-d3d12-smoke", "createqueue");
    }

    /* slot 9 = CreateCommandAllocator(type, riid, **out) */
    void* alloc = NULL;
    typedef long (*PFN_CreateAlloc)(void*, UINT, const GUID*, void**);
    hr = ((PFN_CreateAlloc)dev_vt[9])(dev, 0, NULL, &alloc);
    SmokeOut("[d3d12_smoke] CreateCommandAllocator= ");
    SmokeExpect((hr == 0 && alloc), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !alloc)
    {
        SmokeAbort("ring3-d3d12-smoke", "createallocator");
    }

    /* slot 12 = CreateCommandList(mask, type, alloc, pso, riid, **out) */
    void* list = NULL;
    typedef long (*PFN_CreateList)(void*, UINT, UINT, void*, void*, const GUID*, void**);
    hr = ((PFN_CreateList)dev_vt[12])(dev, 0, 0, alloc, NULL, NULL, &list);
    SmokeOut("[d3d12_smoke] CreateCommandList     = ");
    SmokeExpect((hr == 0 && list), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !list)
    {
        SmokeAbort("ring3-d3d12-smoke", "createlist");
    }

    /* slot 36 = CreateFence(initial, flags, riid, **out) */
    void* fence = NULL;
    typedef long (*PFN_CreateFence)(void*, UINT64, UINT, const GUID*, void**);
    hr = ((PFN_CreateFence)dev_vt[36])(dev, 0, 0, NULL, &fence);
    SmokeOut("[d3d12_smoke] CreateFence           = ");
    SmokeExpect((hr == 0 && fence), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !fence)
    {
        SmokeAbort("ring3-d3d12-smoke", "createfence");
    }

    /* slot 14 = CreateDescriptorHeap(desc, riid, **out) */
    HeapDesc hd = {2, 1, 0, 0}; /* type=RTV, num=1 */
    void* heap = NULL;
    typedef long (*PFN_CreateHeap)(void*, const void*, const GUID*, void**);
    hr = ((PFN_CreateHeap)dev_vt[14])(dev, &hd, NULL, &heap);
    SmokeOut("[d3d12_smoke] CreateDescriptorHeap  = ");
    SmokeExpect((hr == 0 && heap), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !heap)
    {
        SmokeAbort("ring3-d3d12-smoke", "createheap");
    }

    /* slot 15 = GetDescriptorHandleIncrementSize(type) */
    typedef UINT (*PFN_GetInc)(void*, UINT);
    UINT inc = ((PFN_GetInc)dev_vt[15])(dev, 2);
    SmokeOut("[d3d12_smoke] GetDescIncSize        = ");
    SmokeExpect((inc != 0), "PASS\r\n", "FAIL\r\n");

    /* slot 27 = CreateCommittedResource(props, flags, desc, state, optClear, riid, **out) */
    HeapProps hp = {1, 0, 0, 0, 0}; /* DEFAULT */
    ResDesc rd;
    BYTE* p = (BYTE*)&rd;
    for (UINT i = 0; i < sizeof(rd); ++i)
        p[i] = 0;
    rd.Dimension = 3; /* TEXTURE2D */
    rd.SampleCount = 1;
    /* 32x32 BGRA8 = 4 KiB — fits in 64 KiB Win32 heap. */
    rd.Width = 32;
    rd.Height = 32;
    rd.DepthOrArraySize = 1;
    rd.MipLevels = 1;
    rd.Format = 87; /* BGRA8_UNORM */
    void* res = NULL;
    typedef long (*PFN_CreateRes)(void*, const void*, UINT, const void*, UINT, const void*, const GUID*, void**);
    hr = ((PFN_CreateRes)dev_vt[27])(dev, &hp, 0, &rd, 4 /*RENDER_TARGET*/, NULL, NULL, &res);
    SmokeOut("[d3d12_smoke] CreateCommittedRes    = ");
    SmokeExpect((hr == 0 && res), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !res)
    {
        SmokeAbort("ring3-d3d12-smoke", "createcommittedres");
    }

    /* Get heap CPU handle (slot 9 of heap vtable) */
    void** heap_vt = *(void***)heap;
    typedef SIZE_T (*PFN_GetCPUStart)(void*);
    SIZE_T cpu_handle = ((PFN_GetCPUStart)heap_vt[9])(heap);
    SmokeOut("[d3d12_smoke] Heap::GetCPUStart     = ");
    SmokeExpect((cpu_handle != 0), "PASS\r\n", "FAIL\r\n");

    /* slot 20 = CreateRenderTargetView(resource, desc, cpu_handle) */
    typedef void (*PFN_CreateRTV)(void*, void*, const void*, SIZE_T);
    ((PFN_CreateRTV)dev_vt[20])(dev, res, NULL, cpu_handle);
    SmokeOut("[d3d12_smoke] CreateRTV             = returned\r\n");

    /* List vtable: slot 48 = ClearRenderTargetView */
    void** list_vt = *(void***)list;
    float green[4] = {0.0f, 1.0f, 0.0f, 1.0f};
    typedef void (*PFN_ClearRTV)(void*, SIZE_T, const float*, UINT, const void*);
    ((PFN_ClearRTV)list_vt[48])(list, cpu_handle, green, 0, NULL);
    SmokeOut("[d3d12_smoke] List::ClearRTV(green) = returned\r\n");

    /* ----- v0.1: cover the geometry path ------------------------- *
     * slot 16 = CreateRootSignature(nodeMask, blob, blobSize, riid, **out) */
    BYTE rootsig_blob[8] = {0};
    void* rootsig = NULL;
    typedef long (*PFN_CreateRS)(void*, UINT, const void*, SIZE_T, const GUID*, void**);
    hr = ((PFN_CreateRS)dev_vt[16])(dev, 0, rootsig_blob, sizeof(rootsig_blob), NULL, &rootsig);
    SmokeOut("[d3d12_smoke] CreateRootSignature   = ");
    SmokeExpect((hr == 0 && rootsig), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !rootsig)
    {
        SmokeAbort("ring3-d3d12-smoke", "createrootsig");
    }

    /* slot 27 = CreateCommittedResource — buffer-shape resource for VB */
    static const char kPos[] = "POSITION";
    static const char kCol[] = "COLOR";
    typedef struct
    {
        float x, y, z;
        DWORD argb;
    } Vert;
    Vert verts[3] = {
        {-0.6f, -0.6f, 0.0f, 0xFFFF0000},
        {0.0f, 0.6f, 0.0f, 0xFF00FF00},
        {0.6f, -0.6f, 0.0f, 0xFF0000FF},
    };
    HeapProps hp_upload = {2 /*UPLOAD*/, 0, 0, 0, 0};
    ResDesc vb_desc;
    BYTE* vbp = (BYTE*)&vb_desc;
    for (UINT i = 0; i < sizeof(vb_desc); ++i)
        vbp[i] = 0;
    vb_desc.Dimension = 1; /* BUFFER */
    vb_desc.Width = sizeof(verts);
    vb_desc.Height = 1;
    vb_desc.DepthOrArraySize = 1;
    vb_desc.MipLevels = 1;
    vb_desc.Format = 0;
    vb_desc.SampleCount = 1;
    vb_desc.Layout = 1; /* ROW_MAJOR */
    void* vb_res = NULL;
    hr = ((PFN_CreateRes)dev_vt[27])(dev, &hp_upload, 0, &vb_desc, 0, NULL, NULL, &vb_res);
    SmokeOut("[d3d12_smoke] CreateBufRes(36B)     = ");
    SmokeExpect((hr == 0 && vb_res), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !vb_res)
    {
        SmokeAbort("ring3-d3d12-smoke", "createbufres");
    }

    /* Map + copy the vertices in. Resource vtable: slot 8 = Map. */
    void** vbres_vt = *(void***)vb_res;
    typedef long (*PFN_Map)(void*, UINT, const void*, void**);
    void* mapped = NULL;
    hr = ((PFN_Map)vbres_vt[8])(vb_res, 0, NULL, &mapped);
    SmokeOut("[d3d12_smoke] VBRes::Map            = ");
    SmokeExpect((hr == 0 && mapped), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !mapped)
    {
        SmokeAbort("ring3-d3d12-smoke", "map");
    }
    if (mapped)
    {
        BYTE* d = (BYTE*)mapped;
        const BYTE* s = (const BYTE*)verts;
        for (UINT i = 0; i < sizeof(verts); ++i)
            d[i] = s[i];
    }
    typedef void (*PFN_Unmap)(void*, UINT, const void*);
    ((PFN_Unmap)vbres_vt[9])(vb_res, 0, NULL);

    /* GetGPUVirtualAddress to populate the VB view. Slot 11. */
    typedef UINT64 (*PFN_GetGPUVA)(void*);
    UINT64 vb_va = ((PFN_GetGPUVA)vbres_vt[11])(vb_res);
    SmokeOut("[d3d12_smoke] VBRes::GetGPUVA       = ");
    SmokeExpect((vb_va != 0), "PASS\r\n", "FAIL\r\n");

    /* slot 10 = CreateGraphicsPipelineState(desc, riid, **out), with the
     * description a program built against the SDK passes. Render target 5 is
     * not used; the junk in it must not reach the pipeline. */
    const D3D12_INPUT_ELEMENT_DESC ied[2] = {
        {kPos, 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
        {kCol, 0, DXGI_FORMAT_B8G8R8A8_UNORM, 0, 12, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0}};
    static D3D12_GRAPHICS_PIPELINE_STATE_DESC psodesc; /* static: zeroed without memset */
    psodesc.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    psodesc.BlendState.RenderTarget[5].SrcBlend = (D3D12_BLEND)0x5A5A5A5A;
    psodesc.BlendState.RenderTarget[5].DestBlend = (D3D12_BLEND)0x5A5A5A5A;
    psodesc.SampleMask = 0xFFFFFFFFu;
    psodesc.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    psodesc.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    psodesc.InputLayout.pInputElementDescs = ied;
    psodesc.InputLayout.NumElements = 2;
    psodesc.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    psodesc.NumRenderTargets = 1;
    psodesc.RTVFormats[0] = DXGI_FORMAT_B8G8R8A8_UNORM;
    psodesc.SampleDesc.Count = 1;
    void* pso = NULL;
    typedef long (*PFN_CreateGPSO)(void*, const void*, const GUID*, void**);
    hr = ((PFN_CreateGPSO)dev_vt[10])(dev, &psodesc, NULL, &pso);
    SmokeOut("[d3d12_smoke] CreateGraphicsPSO     = ");
    SmokeExpect((hr == 0 && pso), "PASS\r\n", "FAIL\r\n");
    if (hr != 0 || !pso)
    {
        SmokeAbort("ring3-d3d12-smoke", "createpso");
    }

    /* slot 7 = GetDevice: the parent device, with a reference. */
    {
        typedef long (*PFN_GetDevice)(void*, const GUID*, void**);
        typedef unsigned long (*PFN_DevRelease)(void*);
        void* parent = NULL;
        hr = ((PFN_GetDevice)(*(void***)pso)[7])(pso, &kIidDevice, &parent);
        SmokeOut("[d3d12_smoke] PSO::GetDevice        = ");
        SmokeExpect(hr == 0 && parent == dev, "PASS\r\n", "FAIL\r\n");
        if (parent)
            ((PFN_DevRelease)dev_vt[2])(parent);
    }

    /* List record sequence:
     *   slot 25 SetPipelineState
     *   slot 30 SetGraphicsRootSignature
     *   slot 20 IASetPrimitiveTopology
     *   slot 21 RSSetViewports
     *   slot 46 OMSetRenderTargets (single, points to our heap descriptor)
     *   slot 44 IASetVertexBuffers (one view)
     *   slot 12 DrawInstanced(3, 1, 0, 0)
     */
    typedef void (*PFN_SetPSO)(void*, void*);
    ((PFN_SetPSO)list_vt[25])(list, pso);
    typedef void (*PFN_SetRS)(void*, void*);
    ((PFN_SetRS)list_vt[30])(list, rootsig);
    typedef void (*PFN_SetTopo)(void*, UINT);
    ((PFN_SetTopo)list_vt[20])(list, 4); /* TRIANGLELIST */
    float vp12[6] = {0.f, 0.f, 32.f, 32.f, 0.f, 1.f};
    typedef void (*PFN_RSVP)(void*, UINT, const void*);
    ((PFN_RSVP)list_vt[21])(list, 1, vp12);
    typedef void (*PFN_OMSet)(void*, UINT, const void*, BOOL, const void*);
    ((PFN_OMSet)list_vt[46])(list, 1, &cpu_handle, FALSE, NULL);
    BYTE vbview[16];
    *(UINT64*)(vbview + 0) = vb_va;
    *(UINT*)(vbview + 8) = sizeof(verts);
    *(UINT*)(vbview + 12) = sizeof(Vert);
    typedef void (*PFN_IASetVB)(void*, UINT, UINT, const void*);
    ((PFN_IASetVB)list_vt[44])(list, 0, 1, vbview);
    typedef void (*PFN_DrawI)(void*, UINT, UINT, UINT, UINT);
    ((PFN_DrawI)list_vt[12])(list, 3, 1, 0, 0);
    SmokeOut("[d3d12_smoke] List::record-draw     = returned\r\n");

    /* slot 9 = Close */
    typedef long (*PFN_Close)(void*);
    hr = ((PFN_Close)list_vt[9])(list);
    SmokeOut("[d3d12_smoke] List::Close           = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* Queue vtable: slot 10 = ExecuteCommandLists, slot 14 = Signal */
    void** q_vt = *(void***)queue;
    void* lists[1] = {list};
    typedef void (*PFN_Exec)(void*, UINT, void* const*);
    ((PFN_Exec)q_vt[10])(queue, 1, lists);
    SmokeOut("[d3d12_smoke] Queue::ExecLists      = returned\r\n");

    typedef long (*PFN_Signal)(void*, void*, UINT64);
    hr = ((PFN_Signal)q_vt[14])(queue, fence, 1);
    SmokeOut("[d3d12_smoke] Queue::Signal(fence,1)= ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* Fence vtable: slot 8 = GetCompletedValue */
    void** f_vt = *(void***)fence;
    typedef UINT64 (*PFN_GetVal)(void*);
    UINT64 v = ((PFN_GetVal)f_vt[8])(fence);
    SmokeOut("[d3d12_smoke] Fence::GetVal         = ");
    SmokeExpect((v == 1), "PASS\r\n", "FAIL\r\n");

    /* Release */
    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)((void**)(*(void***)pso))[2])(pso);
    ((PFN_Rel)((void**)(*(void***)vb_res))[2])(vb_res);
    ((PFN_Rel)((void**)(*(void***)rootsig))[2])(rootsig);
    ((PFN_Rel)((void**)(*(void***)res))[2])(res);
    ((PFN_Rel)heap_vt[2])(heap);
    ((PFN_Rel)f_vt[2])(fence);
    ((PFN_Rel)list_vt[2])(list);
    ((PFN_Rel)((void**)(*(void***)alloc))[2])(alloc);
    ((PFN_Rel)q_vt[2])(queue);
    ((PFN_Rel)dev_vt[2])(dev);
    SmokeOut("[d3d12_smoke] Release chain         = returned\r\n");

    SmokeOut("[d3d12_smoke] done\r\n");
    SmokeFinish("ring3-d3d12-smoke");
}
