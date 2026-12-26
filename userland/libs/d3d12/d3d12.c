/*
 * userland/libs/d3d12/d3d12.c — DuetOS D3D12 v0.
 *
 * Real ID3D12Device + command-queue / allocator / list / fence /
 * descriptor-heap / committed-resource that produce a working
 * Clear-and-Present pipeline. Same shape as the D3D11 v0:
 *   D3D12CreateDevice → ID3D12Device
 *   ID3D12Device::CreateCommandQueue / CreateCommandAllocator /
 *     CreateGraphicsCommandList / CreateFence /
 *     CreateDescriptorHeap / CreateCommittedResource (RT bind)
 *   ID3D12GraphicsCommandList::ClearRenderTargetView fills the
 *     resource's BGRA8 backing buffer immediately (no real command
 *     queue replay; the queue is metadata-only in v0).
 *   IDXGISwapChain on top of D3D12 lives in dxgi.dll; this DLL
 *     also accepts a swap-chain pointer through Present-style
 *     paths but is otherwise self-contained.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10140000).
 */

#if defined(__clang__)
#pragma clang attribute push(__attribute__((minsize)), apply_to = function)
#endif

#include "../dx_shared.h"

#if defined(__clang__)
#define D12_COLD __attribute__((noinline, minsize))
#else
#define D12_COLD
#endif

static D12_COLD DX_NO_BUILTIN void d12_memzero(void* p, SIZE_T n)
{
    volatile BYTE* d = (volatile BYTE*)p;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = 0;
}
static D12_COLD DX_NO_BUILTIN void d12_memcpy(void* dst, const void* src, SIZE_T n)
{
    volatile BYTE* d = (volatile BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = s[i];
}
#define dx_memzero d12_memzero
#define dx_memcpy d12_memcpy

#include "../dx_raster.h"
#include "../dx_sdk_layout.h"

/* ---------------------------------------------------------------- *
 * IIDs                                                             *
 * ---------------------------------------------------------------- */

static const DxGuid kIID_ID3D12Device = {0x189819f1, 0x1db6, 0x4b57, {0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7}};
static const DxGuid kIID_ID3D12CommandQueue = {
    0x0ec870a6, 0x5d7e, 0x4c22, {0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed}};
static const DxGuid kIID_ID3D12CommandAllocator = {
    0x6102dee4, 0xaf59, 0x4b09, {0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24}};
static const DxGuid kIID_ID3D12GraphicsCommandList = {
    0x5b160d0f, 0xac1b, 0x4185, {0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55}};
static const DxGuid kIID_ID3D12CommandList = {
    0x7116d91c, 0xe7e4, 0x47ce, {0xb8, 0xc6, 0xec, 0x81, 0x68, 0xf4, 0x37, 0xe5}};
static const DxGuid kIID_ID3D12Fence = {0x0a753dcf, 0xc4d8, 0x4b91, {0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76}};
static const DxGuid kIID_ID3D12DescriptorHeap = {
    0x8efb471d, 0x616c, 0x4f49, {0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51}};
static const DxGuid kIID_ID3D12Resource = {
    0x696442be, 0xa72e, 0x4059, {0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad}};
static const DxGuid kIID_ID3D12Debug = {0x344488b7, 0x6846, 0x474b, {0xb9, 0x89, 0xf0, 0x27, 0x44, 0x82, 0x45, 0xe0}};

/* ---------------------------------------------------------------- *
 * Forward                                                          *
 * ---------------------------------------------------------------- */

typedef struct D12DeviceImpl D12DeviceImpl;
typedef struct D12QueueImpl D12QueueImpl;
typedef struct D12AllocImpl D12AllocImpl;
typedef struct D12ListImpl D12ListImpl;
typedef struct D12FenceImpl D12FenceImpl;
typedef struct D12HeapImpl D12HeapImpl;
typedef struct D12ResImpl D12ResImpl;

/* ID3D12Object + ID3D12DeviceChild forward decls — shared by
 * every D3D12 object's vtable below (slots 3..7). Definitions
 * live below the RootSignature COM head. */
static HRESULT d12obj_GetPrivateData(void* self, const void* guid, UINT* size, void* data);
static HRESULT d12obj_SetPrivateData(void* self, const void* guid, UINT size, const void* data);
static HRESULT d12obj_SetPrivateDataInterface(void* self, const void* guid, const void* iface);
static HRESULT d12obj_SetName(void* self, const void* name);
static HRESULT d12obj_GetDevice(void* self, REFIID riid, void** out);

/* D3D12 is free-threaded: any thread may create, reference and release. Take
 * the "reached zero" decision from the returned count, never from a re-read. */
static ULONG d12ref_inc(ULONG* refs)
{
    return __atomic_add_fetch(refs, 1, __ATOMIC_ACQ_REL);
}
static ULONG d12ref_dec(ULONG* refs)
{
    return __atomic_sub_fetch(refs, 1, __ATOMIC_ACQ_REL);
}

/* Fill a method table once (0 = untouched, 1 = being filled, 2 = ready). A
 * second thread waits, so no object ever carries a half-filled table. */
static BOOL d12once_enter(int* once)
{
    int expected = 0;
    if (__atomic_load_n(once, __ATOMIC_ACQUIRE) == 2)
        return 0;
    if (__atomic_compare_exchange_n(once, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE))
        return 1;
    while (__atomic_load_n(once, __ATOMIC_ACQUIRE) != 2)
        __builtin_ia32_pause();
    return 0;
}
static void d12once_leave(int* once)
{
    __atomic_store_n(once, 2, __ATOMIC_RELEASE);
}

/* Every object a device creates starts like this and holds a reference on the
 * device, so GetDevice can hand it out for as long as the child lives. */
static HRESULT d12dev_QueryInterface(D12DeviceImpl* self, REFIID riid, void** out);
typedef struct D12ChildHead
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
} D12ChildHead;
#define D12_CHILD_HEAD_CHECK(type)                                                                                     \
    _Static_assert(__builtin_offsetof(type, device) == __builtin_offsetof(D12ChildHead, device), #type " head")
static void* d12child_attach(void* child, D12DeviceImpl* device);
static void d12child_detach(void* child);

/* ---------------------------------------------------------------- *
 * ID3D12Resource — committed BGRA8 texture OR linear buffer.       *
 * Vtable: IUnknown(3) + ID3D12Object(4) + DeviceChild(1) +         *
 * ID3D12Pageable(0) + ID3D12Resource(7 = Map, Unmap, GetDesc,      *
 *   GetGPUVirtualAddress, WriteToSubresource, ReadFromSubresource, *
 *   GetHeapProperties).                                            *
 * Total: 15 slots.                                                 *
 *                                                                  *
 * `kind` is 0 for a 2D texture (uses bb) or 1 for a buffer (uses   *
 * linear / linear_bytes). The two paths share the COM head so      *
 * Map/Unmap/GetGPUVirtualAddress can present a single interface to *
 * callers.                                                         *
 * ---------------------------------------------------------------- */

#define RES_VTBL_SLOTS 18

struct D12ResImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT kind;          /* 0 = texture (BGRA8 2D), 1 = buffer (linear bytes) */
    UINT current_state; /* D3D12_RESOURCE_STATES bitmask, updated by ResourceBarrier */
    DxBackBuffer* bb;
    BOOL owns_bb;
    UINT format;
    UINT width;
    UINT height;
    BYTE* linear;      /* used when kind == 1 */
    UINT linear_bytes; /* used when kind == 1 */
};
D12_CHILD_HEAD_CHECK(D12ResImpl);

static HRESULT res_QueryInterface(D12ResImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12Resource))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG res_AddRef(D12ResImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG res_Release(D12ResImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        if (self->owns_bb && self->bb)
            dx_bb_destroy(self->bb);
        if (self->linear)
            dx_heap_free(self->linear);
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}

/* D3D12_RESOURCE_DESC per the Win SDK (d3d12.h), x64: Dimension@0 (4-byte
 * enum, then pad), Alignment@8 (UINT64), Width@16 (UINT64), Height@24,
 * DepthOrArraySize@28, MipLevels@30, Format@32, SampleDesc@36 (Count,
 * Quality), Layout@44, Flags@48 = 56 bytes. */
typedef struct D12ResourceDescC
{
    UINT Dimension;
    UINT64 Alignment;
    UINT64 Width;
    UINT Height;
    WORD DepthOrArraySize;
    WORD MipLevels;
    UINT Format;
    UINT SampleCount;
    UINT SampleQuality;
    UINT Layout;
    UINT Flags;
} D12ResourceDescC;
_Static_assert(sizeof(D12ResourceDescC) == 56, "D3D12_RESOURCE_DESC size");
_Static_assert(__builtin_offsetof(D12ResourceDescC, Alignment) == 8, "D3D12_RESOURCE_DESC::Alignment");
_Static_assert(__builtin_offsetof(D12ResourceDescC, Width) == 16, "D3D12_RESOURCE_DESC::Width");
_Static_assert(__builtin_offsetof(D12ResourceDescC, Height) == 24, "D3D12_RESOURCE_DESC::Height");
_Static_assert(__builtin_offsetof(D12ResourceDescC, DepthOrArraySize) == 28, "D3D12_RESOURCE_DESC::DepthOrArraySize");
_Static_assert(__builtin_offsetof(D12ResourceDescC, MipLevels) == 30, "D3D12_RESOURCE_DESC::MipLevels");
_Static_assert(__builtin_offsetof(D12ResourceDescC, Format) == 32, "D3D12_RESOURCE_DESC::Format");
_Static_assert(__builtin_offsetof(D12ResourceDescC, SampleCount) == 36, "D3D12_RESOURCE_DESC::SampleDesc");
_Static_assert(__builtin_offsetof(D12ResourceDescC, Layout) == 44, "D3D12_RESOURCE_DESC::Layout");
_Static_assert(__builtin_offsetof(D12ResourceDescC, Flags) == 48, "D3D12_RESOURCE_DESC::Flags");

/* D3D12_RESOURCE_DIMENSION: 0 UNKNOWN, 1 BUFFER, 2 TEXTURE1D, 3 TEXTURE2D, 4 TEXTURE3D. */
#define D12_DIM_BUFFER 1u
#define D12_DIM_TEXTURE2D 3u

/* GetDesc — slot 10. D3D12_RESOURCE_DESC is 56 bytes. */
static void res_GetDesc(D12ResImpl* self, void* desc)
{
    if (!desc)
        return;
    D12ResourceDescC* d = (D12ResourceDescC*)desc;
    dx_memzero(d, sizeof(*d));
    d->DepthOrArraySize = 1;
    d->MipLevels = 1;
    d->SampleCount = 1;
    if (self->kind == 1)
    {
        d->Dimension = D12_DIM_BUFFER;
        d->Width = self->linear_bytes; /* byte count */
        d->Height = 1;
        d->Format = 0; /* DXGI_FORMAT_UNKNOWN */
        d->Layout = 1; /* D3D12_TEXTURE_LAYOUT_ROW_MAJOR (required for buffers) */
    }
    else
    {
        d->Dimension = D12_DIM_TEXTURE2D;
        d->Width = self->width;
        d->Height = self->height;
        d->Format = self->format;
    }
}

/* Map(Subresource, ReadRange*, void**) — slot 8. */
static HRESULT res_Map(D12ResImpl* self, UINT sub, const void* range, void** out)
{
    (void)sub;
    (void)range;
    if (!out)
        return DX_E_POINTER;
    if (self->kind == 1)
    {
        if (!self->linear)
            return DX_E_INVALIDARG; /* buffer resource never had its backing store allocated */
        *out = self->linear;
        return DX_S_OK;
    }
    if (!self->bb)
        return DX_E_INVALIDARG; /* texture resource not bound to a back-buffer surface */
    *out = self->bb->pixels;
    return DX_S_OK;
}
/* Unmap — slot 9. */
static void res_Unmap(D12ResImpl* self, UINT sub, const void* range)
{
    (void)self;
    (void)sub;
    (void)range;
}

/* GetGPUVirtualAddress — slot 11. Software path: returns a pointer
 * into the backing buffer, masked to look like a virtual address.
 * For buffers this is what the IB / VB views target; the command
 * list will read it back to find the bytes. */
static UINT64 res_GetGPUVirtualAddress(D12ResImpl* self)
{
    if (self->kind == 1)
        return self->linear ? (UINT64)(unsigned long long)self->linear : 0;
    return self->bb ? (UINT64)(unsigned long long)self->bb->pixels : 0;
}

static void* g_res_vtbl[RES_VTBL_SLOTS];
static void res_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < RES_VTBL_SLOTS; ++i)
        g_res_vtbl[i] = DX_HSTUB;
    g_res_vtbl[0] = (void*)res_QueryInterface;
    g_res_vtbl[1] = (void*)res_AddRef;
    g_res_vtbl[2] = (void*)res_Release;
    g_res_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_res_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_res_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_res_vtbl[6] = (void*)d12obj_SetName;
    g_res_vtbl[7] = (void*)d12obj_GetDevice;
    g_res_vtbl[8] = (void*)res_Map;
    g_res_vtbl[9] = (void*)res_Unmap;
    g_res_vtbl[10] = (void*)res_GetDesc;
    g_res_vtbl[11] = (void*)res_GetGPUVirtualAddress;
    d12once_leave(&g_once);
}

static D12ResImpl* res_alloc_tex2d(UINT w, UINT h, UINT format, UINT initial_state)
{
    res_init_vtbl_once();
    D12ResImpl* r = (D12ResImpl*)dx_heap_alloc(sizeof(*r));
    if (!r)
        return NULL;
    dx_memzero(r, sizeof(*r));
    r->lpVtbl = g_res_vtbl;
    r->refcount = 1;
    r->kind = 0;
    r->current_state = initial_state;
    r->bb = dx_bb_create(NULL, w ? w : 1, h ? h : 1);
    if (!r->bb)
    {
        dx_heap_free(r);
        return NULL;
    }
    r->owns_bb = 1;
    r->width = w;
    r->height = h;
    r->format = format ? format : 87;
    return r;
}

static D12ResImpl* res_alloc_buffer(UINT bytes, UINT initial_state)
{
    res_init_vtbl_once();
    if (bytes == 0)
        bytes = 1;
    D12ResImpl* r = (D12ResImpl*)dx_heap_alloc(sizeof(*r));
    if (!r)
        return NULL;
    dx_memzero(r, sizeof(*r));
    r->lpVtbl = g_res_vtbl;
    r->refcount = 1;
    r->kind = 1;
    r->current_state = initial_state;
    r->linear = (BYTE*)dx_heap_alloc(bytes);
    if (!r->linear)
    {
        dx_heap_free(r);
        return NULL;
    }
    dx_memzero(r->linear, bytes);
    r->linear_bytes = bytes;
    return r;
}

/* ---------------------------------------------------------------- *
 * ID3D12DescriptorHeap — array of descriptors. Each "descriptor"   *
 * is a void* + a tag (RTV / SRV / etc.). The CPU/GPU handles are  *
 * encoded as offsets into the heap's descriptor array.             *
 * ---------------------------------------------------------------- */

#define HEAP_VTBL_SLOTS                                                                                                \
    13 /* IUnknown(3) + ID3D12Object(4) + DeviceChild(1) +
                                ID3D12Pageable(0) + DescHeap(2 = GetDesc + the two
                                handle accessors). With 4-byte alignment slop. */

struct D12HeapImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT type; /* 0=CBV/SRV/UAV, 1=Sampler, 2=RTV, 3=DSV */
    UINT num_descriptors;
    UINT inc_size; /* descriptor slot stride */
    BYTE* base;    /* num_descriptors * inc_size bytes */
};
D12_CHILD_HEAD_CHECK(D12HeapImpl);

static HRESULT heap_QueryInterface(D12HeapImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12DescriptorHeap))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG heap_AddRef(D12HeapImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG heap_Release(D12HeapImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        if (self->base)
            dx_heap_free(self->base);
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}

/* GetCPUDescriptorHandleForHeapStart — slot 9. Returns a struct
 * containing one SIZE_T (the CPU handle, basically a raw pointer
 * into the heap's descriptor array). MSVC ABI: aggregate <= 8B is
 * returned in rax. */
static SIZE_T heap_GetCPUStart(D12HeapImpl* self)
{
    return (SIZE_T)(unsigned long long)self->base;
}
/* GetGPUDescriptorHandleForHeapStart — slot 10. Same shape. */
static UINT64 heap_GetGPUStart(D12HeapImpl* self)
{
    return (UINT64)(unsigned long long)self->base;
}

static void* g_heap_vtbl[HEAP_VTBL_SLOTS];
static void heap_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < HEAP_VTBL_SLOTS; ++i)
        g_heap_vtbl[i] = DX_HSTUB;
    g_heap_vtbl[0] = (void*)heap_QueryInterface;
    g_heap_vtbl[1] = (void*)heap_AddRef;
    g_heap_vtbl[2] = (void*)heap_Release;
    g_heap_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_heap_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_heap_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_heap_vtbl[6] = (void*)d12obj_SetName;
    g_heap_vtbl[7] = (void*)d12obj_GetDevice;
    g_heap_vtbl[9] = (void*)heap_GetCPUStart;
    g_heap_vtbl[10] = (void*)heap_GetGPUStart;
    d12once_leave(&g_once);
}

/* Each descriptor slot is sizeof(void*) — we store a D12ResImpl*
 * for RTV slots so ClearRenderTargetView can find its target. */
#define D12_DESC_STRIDE (sizeof(void*))

static D12HeapImpl* heap_alloc(UINT type, UINT num)
{
    heap_init_vtbl_once();
    if (num == 0)
        num = 1;
    D12HeapImpl* h = (D12HeapImpl*)dx_heap_alloc(sizeof(*h));
    if (!h)
        return NULL;
    dx_memzero(h, sizeof(*h));
    h->lpVtbl = g_heap_vtbl;
    h->refcount = 1;
    h->type = type;
    h->num_descriptors = num;
    h->inc_size = (UINT)D12_DESC_STRIDE;
    h->base = (BYTE*)dx_heap_alloc((SIZE_T)num * D12_DESC_STRIDE);
    if (!h->base)
    {
        dx_heap_free(h);
        return NULL;
    }
    dx_memzero(h->base, (SIZE_T)num * D12_DESC_STRIDE);
    return h;
}

/* ---------------------------------------------------------------- *
 * ID3D12Fence                                                      *
 * Vtable: IUnknown(3)+Object(4)+DeviceChild(1)+Pageable(0)+Fence(3).*
 * = 11 slots.                                                      *
 * ---------------------------------------------------------------- */

#define FENCE_VTBL_SLOTS 11
#define D12_FENCE_MAX_WAITERS 16

/* One pending SetEventOnCompletion: `evt` is signalled once the fence
 * value reaches `target`. */
typedef struct D12FenceWaiter
{
    UINT64 target;
    HANDLE evt;
} D12FenceWaiter;

/* ID3D12Fence is free-threaded: a render thread may Signal while another
 * thread arms SetEventOnCompletion. `lock` (a test-and-set spinlock) guards
 * `waiters` / `waiter_count`; `value` is read and written atomically so
 * GetCompletedValue and the NULL-event wait need no lock. Events are fired
 * after the lock is dropped so a SYS_EVENT_SET wake never runs under it. */
struct D12FenceImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT64 value;
    int lock;
    UINT waiter_count;
    D12FenceWaiter waiters[D12_FENCE_MAX_WAITERS];
};
D12_CHILD_HEAD_CHECK(D12FenceImpl);

static void fence_lock(D12FenceImpl* f)
{
    while (__atomic_exchange_n(&f->lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
        while (__atomic_load_n(&f->lock, __ATOMIC_RELAXED) != 0)
        {
        }
    }
}
static void fence_unlock(D12FenceImpl* f)
{
    __atomic_store_n(&f->lock, 0, __ATOMIC_RELEASE);
}

/* Publish a new completed value and fire every armed event it reaches.
 * Shared by ID3D12Fence::Signal (CPU side) and ID3D12CommandQueue::Signal
 * (v0 queues complete synchronously, so the queue signal lands at once). */
static void fence_signal_value(D12FenceImpl* f, UINT64 v)
{
    HANDLE fire[D12_FENCE_MAX_WAITERS];
    UINT nfire = 0;
    fence_lock(f);
    __atomic_store_n(&f->value, v, __ATOMIC_RELEASE);
    UINT keep = 0;
    for (UINT i = 0; i < f->waiter_count; ++i)
    {
        if (f->waiters[i].target <= v)
            fire[nfire++] = f->waiters[i].evt;
        else
            f->waiters[keep++] = f->waiters[i];
    }
    f->waiter_count = keep;
    fence_unlock(f);
    for (UINT i = 0; i < nfire; ++i)
        (void)dx_event_set(fire[i]);
}

static HRESULT fence_QueryInterface(D12FenceImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12Fence))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG fence_AddRef(D12FenceImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG fence_Release(D12FenceImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        /* Armed events are dropped unsignalled, as when a real fence dies. */
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}
static UINT64 fence_GetCompletedValue(D12FenceImpl* self)
{
    return self ? __atomic_load_n(&self->value, __ATOMIC_ACQUIRE) : 0;
}
/* SetEventOnCompletion(value, hEvent): signal hEvent once the fence reaches
 * `value` -- at once if it already has, else from the Signal that gets
 * there. A NULL hEvent blocks the caller until then (SDK contract), polling
 * the atomic value; only another thread's Signal can complete it, exactly
 * as a wait on a GPU fence nobody signals never returns on Windows. */
static HRESULT fence_SetEventOnCompletion(D12FenceImpl* self, UINT64 v, HANDLE evt)
{
    if (!self)
        return DX_E_POINTER;
    if (!evt)
    {
        while (__atomic_load_n(&self->value, __ATOMIC_ACQUIRE) < v)
            dx_sleep_ms(1);
        return DX_S_OK;
    }
    fence_lock(self);
    if (__atomic_load_n(&self->value, __ATOMIC_ACQUIRE) >= v)
    {
        fence_unlock(self);
        (void)dx_event_set(evt);
        return DX_S_OK;
    }
    if (self->waiter_count >= D12_FENCE_MAX_WAITERS)
    {
        fence_unlock(self);
        // GAP: at most 16 armed events per fence — revisit when a title queues deeper frame pipelines.
        return DX_E_OUTOFMEMORY;
    }
    self->waiters[self->waiter_count].target = v;
    self->waiters[self->waiter_count].evt = evt;
    self->waiter_count++;
    fence_unlock(self);
    return DX_S_OK;
}
static HRESULT fence_Signal(D12FenceImpl* self, UINT64 v)
{
    if (!self)
        return DX_E_POINTER;
    fence_signal_value(self, v);
    return DX_S_OK;
}

static void* g_fence_vtbl[FENCE_VTBL_SLOTS];
static void fence_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < FENCE_VTBL_SLOTS; ++i)
        g_fence_vtbl[i] = DX_HSTUB;
    g_fence_vtbl[0] = (void*)fence_QueryInterface;
    g_fence_vtbl[1] = (void*)fence_AddRef;
    g_fence_vtbl[2] = (void*)fence_Release;
    g_fence_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_fence_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_fence_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_fence_vtbl[6] = (void*)d12obj_SetName;
    g_fence_vtbl[7] = (void*)d12obj_GetDevice;
    g_fence_vtbl[8] = (void*)fence_GetCompletedValue;
    g_fence_vtbl[9] = (void*)fence_SetEventOnCompletion;
    g_fence_vtbl[10] = (void*)fence_Signal;
    d12once_leave(&g_once);
}

static D12FenceImpl* fence_alloc(UINT64 initial)
{
    fence_init_vtbl_once();
    D12FenceImpl* f = (D12FenceImpl*)dx_heap_alloc(sizeof(*f));
    if (!f)
        return NULL;
    dx_memzero(f, sizeof(*f));
    f->lpVtbl = g_fence_vtbl;
    f->refcount = 1;
    f->value = initial;
    return f;
}

/* ---------------------------------------------------------------- *
 * ID3D12CommandAllocator — IUnknown(3)+Object(4)+DeviceChild(1)+   *
 * Pageable(0)+Allocator(1=Reset). = 9 slots.                       *
 * ---------------------------------------------------------------- */

#define ALLOC_VTBL_SLOTS 9

struct D12AllocImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT type;
};
D12_CHILD_HEAD_CHECK(D12AllocImpl);

static HRESULT alloc_QueryInterface(D12AllocImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12CommandAllocator))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG alloc_AddRef(D12AllocImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG alloc_Release(D12AllocImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}
static HRESULT alloc_Reset(D12AllocImpl* self)
{
    (void)self;
    return DX_S_OK;
}

static void* g_alloc_vtbl[ALLOC_VTBL_SLOTS];
static void alloc_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < ALLOC_VTBL_SLOTS; ++i)
        g_alloc_vtbl[i] = DX_HSTUB;
    g_alloc_vtbl[0] = (void*)alloc_QueryInterface;
    g_alloc_vtbl[1] = (void*)alloc_AddRef;
    g_alloc_vtbl[2] = (void*)alloc_Release;
    g_alloc_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_alloc_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_alloc_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_alloc_vtbl[6] = (void*)d12obj_SetName;
    g_alloc_vtbl[7] = (void*)d12obj_GetDevice;
    g_alloc_vtbl[8] = (void*)alloc_Reset;
    d12once_leave(&g_once);
}

static D12AllocImpl* allocator_alloc(UINT type)
{
    alloc_init_vtbl_once();
    D12AllocImpl* a = (D12AllocImpl*)dx_heap_alloc(sizeof(*a));
    if (!a)
        return NULL;
    dx_memzero(a, sizeof(*a));
    a->lpVtbl = g_alloc_vtbl;
    a->refcount = 1;
    a->type = type;
    return a;
}

/* ---------------------------------------------------------------- *
 * ID3D12RootSignature — opaque handle. v0 doesn't constrain root   *
 * parameters since none of our draws actually consume root-bound   *
 * resources, but the COM shape is required so SetGraphicsRootSig   *
 * + Release work without crashing.                                 *
 *                                                                  *
 * Vtable: IUnknown(3) + Object(4) + DeviceChild(1) + Pageable(0).  *
 * = 8 slots. (No methods of its own.)                              *
 * ---------------------------------------------------------------- */

#define ROOTSIG_VTBL_SLOTS 8

static const DxGuid kIID_ID3D12RootSignature = {
    0xc54a6b66, 0x72df, 0x4ee8, {0x8b, 0xe5, 0xa9, 0x46, 0xa1, 0x42, 0x92, 0x14}};

typedef struct D12RootSigImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
} D12RootSigImpl;
D12_CHILD_HEAD_CHECK(D12RootSigImpl);

static void* g_rootsig_vtbl[ROOTSIG_VTBL_SLOTS];

static HRESULT rs_QueryInterface(D12RootSigImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12RootSignature))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG rs_AddRef(D12RootSigImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG rs_Release(D12RootSigImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}

/* ID3D12Object methods (slots 3..6) — pure metadata. v0 doesn't
 * persist private-data blobs across calls, so:
 *  - GetPrivateData reports "no entry" by zeroing *size.
 *  - SetPrivateData / SetPrivateDataInterface accept the blob and
 *    return S_OK without storing (caller's blob can be freed).
 *  - SetName is a no-op success.
 * The same four implementations are shared by every D3D12 object
 * (RootSig / PSO / Resource / Heap / Fence / etc) via direct
 * vtable binding. */
static HRESULT d12obj_GetPrivateData(void* self, const void* guid, UINT* size, void* data)
{
    (void)self;
    (void)guid;
    (void)data;
    if (size)
        *size = 0;
    return DX_S_OK;
}
static HRESULT d12obj_SetPrivateData(void* self, const void* guid, UINT size, const void* data)
{
    (void)self;
    (void)guid;
    (void)size;
    (void)data;
    return DX_S_OK;
}
static HRESULT d12obj_SetPrivateDataInterface(void* self, const void* guid, const void* iface)
{
    (void)self;
    (void)guid;
    (void)iface;
    return DX_S_OK;
}
static HRESULT d12obj_SetName(void* self, const void* name)
{
    (void)self;
    (void)name;
    return DX_S_OK;
}

/* ID3D12DeviceChild::GetDevice (slot 7 on every device-child object): the
 * parent device with a new reference, or an error and a null pointer. */
static HRESULT d12obj_GetDevice(void* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D12DeviceImpl* device = ((D12ChildHead*)self)->device;
    if (!device)
        return DX_E_INVALIDARG;
    return d12dev_QueryInterface(device, riid, out);
}

static void rs_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < ROOTSIG_VTBL_SLOTS; ++i)
        g_rootsig_vtbl[i] = DX_HSTUB;
    g_rootsig_vtbl[0] = (void*)rs_QueryInterface;
    g_rootsig_vtbl[1] = (void*)rs_AddRef;
    g_rootsig_vtbl[2] = (void*)rs_Release;
    g_rootsig_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_rootsig_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_rootsig_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_rootsig_vtbl[6] = (void*)d12obj_SetName;
    g_rootsig_vtbl[7] = (void*)d12obj_GetDevice;
    d12once_leave(&g_once);
}

static D12RootSigImpl* rootsig_alloc(void)
{
    rs_init_vtbl_once();
    D12RootSigImpl* r = (D12RootSigImpl*)dx_heap_alloc(sizeof(*r));
    if (!r)
        return NULL;
    dx_memzero(r, sizeof(*r));
    r->lpVtbl = g_rootsig_vtbl;
    r->refcount = 1;
    return r;
}

/* ---------------------------------------------------------------- *
 * ID3D12PipelineState (PSO) — bundles input layout, shader stages, *
 * blend / depth / raster states. v0 only inspects the input layout *
 * to extract POSITION / COLOR offsets so the command list's draw   *
 * methods can decode vertex data.                                  *
 *                                                                  *
 * Vtable: IUnknown(3) + Object(4) + DeviceChild(1) + Pageable(0) + *
 * PipelineState(1=GetCachedBlob). = 9 slots.                       *
 * ---------------------------------------------------------------- */

#define PSO_VTBL_SLOTS 9

static const DxGuid kIID_ID3D12PipelineState = {
    0x765a30f3, 0xf624, 0x4c6f, {0xa8, 0x28, 0xac, 0xe9, 0x48, 0x62, 0x24, 0x45}};

typedef struct D12PsoImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT position_offset; /* 0xFFFF if no POSITION element */
    UINT position_slot;   /* InputSlot of the POSITION element (default 0) */
    UINT color_offset;    /* 0xFFFF if no COLOR element */
    UINT color_slot;      /* InputSlot of the COLOR element (default 0) */
    UINT color_kind;      /* 0=R32G32B32A32_FLOAT, 1=B8G8R8A8_UNORM, 2=R8G8B8A8_UNORM */
    UINT uv_offset;       /* 0xFFFF if no TEXCOORD element */
    UINT uv_slot;
    UINT normal_offset; /* 0xFFFF if no NORMAL element */
    UINT normal_slot;
    UINT topology_type; /* D3D12_PRIMITIVE_TOPOLOGY_TYPE: 0 undef, 1 point, 2 line, 3 tri */
    BYTE* vs_bytecode;
    SIZE_T vs_len;
    DxbcProgram* vs_prog;
    BYTE* ps_bytecode;
    SIZE_T ps_len;
    DxbcProgram* ps_prog;
    DxrDepthState depth;
    DxrBlendState blend;
    int cull_mode;
} D12PsoImpl;
D12_CHILD_HEAD_CHECK(D12PsoImpl);

static void* g_pso_vtbl[PSO_VTBL_SLOTS];

/* ID3DBlob — minimal 5-slot vtable. Used by GetCachedBlob.
 *   slot 0..2: IUnknown
 *   slot 3:    GetBufferPointer (void* this -> void* buf)
 *   slot 4:    GetBufferSize    (void* this -> SIZE_T size)
 * Payload follows the struct so a single dx_heap_alloc covers
 * both the COM head and the 4-byte cache magic. */
typedef struct PsoBlob
{
    void* const* lpVtbl;
    ULONG refcount;
    void* buf;
    UINT64 size;
    UINT magic;
} PsoBlob;
static HRESULT psoblob_QueryInterface(PsoBlob* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    d12ref_inc(&self->refcount);
    *out = self;
    return DX_S_OK;
}
static ULONG psoblob_AddRef(PsoBlob* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG psoblob_Release(PsoBlob* self)
{
    const ULONG r = d12ref_dec(&self->refcount);
    if (r == 0)
        dx_heap_free(self);
    return r;
}
static void* psoblob_GetBufferPointer(PsoBlob* self)
{
    return self->buf;
}
static UINT64 psoblob_GetBufferSize(PsoBlob* self)
{
    return self->size;
}
static void* g_pso_blob_vtbl[5];
static void psoblob_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    g_pso_blob_vtbl[0] = (void*)psoblob_QueryInterface;
    g_pso_blob_vtbl[1] = (void*)psoblob_AddRef;
    g_pso_blob_vtbl[2] = (void*)psoblob_Release;
    g_pso_blob_vtbl[3] = (void*)psoblob_GetBufferPointer;
    g_pso_blob_vtbl[4] = (void*)psoblob_GetBufferSize;
    d12once_leave(&g_once);
}

/* GetCachedBlob — PSO slot 8. Allocates a 5-slot ID3DBlob with a
 * tiny 4-byte 'DPS0' magic payload so PSO caching code can call
 * blob->GetBufferPointer / blob->GetBufferSize and round-trip
 * the bytes through CreateCachedPSO (which ignores them in v0). */
static HRESULT pso_GetCachedBlob(D12PsoImpl* self, void** ppBlob)
{
    (void)self;
    if (!ppBlob)
        return DX_E_POINTER;
    *ppBlob = NULL;
    psoblob_init_vtbl_once();
    PsoBlob* b = (PsoBlob*)dx_heap_alloc(sizeof(*b));
    if (!b)
        return DX_E_OUTOFMEMORY;
    dx_memzero(b, sizeof(*b));
    b->lpVtbl = g_pso_blob_vtbl;
    b->refcount = 1;
    b->magic = 0x44505330; /* 'DPS0' */
    b->buf = &b->magic;
    b->size = 4;
    *ppBlob = b;
    return DX_S_OK;
}

static HRESULT pso_QueryInterface(D12PsoImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12PipelineState))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG pso_AddRef(D12PsoImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG pso_Release(D12PsoImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        if (self->vs_prog)
            dx_heap_free(self->vs_prog);
        if (self->vs_bytecode)
            dx_heap_free(self->vs_bytecode);
        if (self->ps_prog)
            dx_heap_free(self->ps_prog);
        if (self->ps_bytecode)
            dx_heap_free(self->ps_bytecode);
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}
static void pso_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < PSO_VTBL_SLOTS; ++i)
        g_pso_vtbl[i] = DX_HSTUB;
    g_pso_vtbl[0] = (void*)pso_QueryInterface;
    g_pso_vtbl[1] = (void*)pso_AddRef;
    g_pso_vtbl[2] = (void*)pso_Release;
    g_pso_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_pso_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_pso_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_pso_vtbl[6] = (void*)d12obj_SetName;
    g_pso_vtbl[7] = (void*)d12obj_GetDevice;
    g_pso_vtbl[8] = (void*)pso_GetCachedBlob;
    d12once_leave(&g_once);
}

/* Case-insensitive ASCIIZ compare without pulling in <string.h>. */
static int pso_name_eq(const char* a, const char* b)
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

/* 0 when there is no memory for the shader. Bytecode that is no shader leaves
 * the stage without a program. */
static D12_COLD int pso_attach_shader(const void* code, SIZE_T len, BYTE** out_buf, SIZE_T* out_len,
                                      DxbcProgram** out_prog)
{
    if (!code || len < 32u || len > 262144u)
        return 1;
    BYTE* copy = (BYTE*)dx_heap_alloc(len);
    if (!copy)
        return 0;
    dx_memcpy(copy, code, len);
    int no_memory;
    DxbcProgram* prog = dxbc_program_new(copy, len, &no_memory);
    if (!prog)
    {
        dx_heap_free(copy);
        return !no_memory;
    }
    char note[DXBC_UNSUPPORTED_TEXT_BYTES];
    if (dxbc_unsupported_text(prog, note))
        dx_dbg(note);
    *out_buf = copy;
    *out_len = len;
    *out_prog = prog;
    return 1;
}

/* GAP: D3D12_APPEND_ALIGNED_ELEMENT is not resolved; such an element is out
 * of range of its vertex buffer and nothing is drawn - revisit with a DXGI
 * format size table. */
static D12PsoImpl* pso_alloc_from_desc(const SdkD3D12InputElement* il_descs, UINT il_count, UINT topology_type)
{
    pso_init_vtbl_once();
    D12PsoImpl* p = (D12PsoImpl*)dx_heap_alloc(sizeof(*p));
    if (!p)
        return NULL;
    dx_memzero(p, sizeof(*p));
    p->lpVtbl = g_pso_vtbl;
    p->refcount = 1;
    p->position_offset = 0xFFFF;
    p->position_slot = 0;
    p->color_offset = 0xFFFF;
    p->color_slot = 0;
    p->color_kind = 0;
    p->uv_offset = 0xFFFF;
    p->uv_slot = 0;
    p->normal_offset = 0xFFFF;
    p->normal_slot = 0;
    p->topology_type = topology_type;
    p->depth.func = DXR_CMP_LESS;
    p->blend.src_blend = DXR_BLEND_SRC_ALPHA;
    p->blend.dst_blend = DXR_BLEND_INV_SRC_ALPHA;
    p->blend.blend_op = DXR_BLEND_OP_ADD;
    p->blend.src_blend_alpha = DXR_BLEND_ONE;
    p->blend.dst_blend_alpha = DXR_BLEND_INV_SRC_ALPHA;
    p->blend.blend_op_alpha = DXR_BLEND_OP_ADD;
    if (il_descs)
    {
        for (UINT i = 0; i < il_count; ++i)
        {
            const char* name = il_descs[i].SemanticName;
            UINT format = il_descs[i].Format;
            UINT input_slot = il_descs[i].InputSlot;
            UINT offset = il_descs[i].AlignedByteOffset;
            if (pso_name_eq(name, "POSITION") || pso_name_eq(name, "SV_POSITION"))
            {
                p->position_offset = offset;
                p->position_slot = input_slot;
            }
            else if (pso_name_eq(name, "COLOR") || pso_name_eq(name, "COLOUR"))
            {
                p->color_offset = offset;
                p->color_slot = input_slot;
                if (format == 2)
                    p->color_kind = 0;
                else if (format == 87)
                    p->color_kind = 1;
                else
                    p->color_kind = 2;
            }
            else if (pso_name_eq(name, "TEXCOORD") && p->uv_offset == 0xFFFFu)
            {
                p->uv_offset = offset;
                p->uv_slot = input_slot;
            }
            else if (pso_name_eq(name, "NORMAL"))
            {
                p->normal_offset = offset;
                p->normal_slot = input_slot;
            }
        }
    }
    return p;
}

/* ---------------------------------------------------------------- *
 * ID3D12GraphicsCommandList                                        *
 *                                                                  *
 * Inheritance chain (canonical D3D12 ABI):                         *
 *   IUnknown(0..2) + ID3D12Object(3..6) + ID3D12DeviceChild(7) +   *
 *   ID3D12Pageable() + ID3D12CommandList(8=GetType) +              *
 *   ID3D12GraphicsCommandList(9..59).                              *
 *                                                                  *
 * v0.1 implements (all at CANONICAL slot positions):               *
 *   8  GetType                                                     *
 *   9  Close                                                       *
 *   10 Reset                                                       *
 *   12 DrawInstanced                                               *
 *   13 DrawIndexedInstanced                                        *
 *   20 IASetPrimitiveTopology                                      *
 *   21 RSSetViewports                                              *
 *   22 RSSetScissorRects (no-op)                                   *
 *   25 SetPipelineState                                            *
 *   26 ResourceBarrier (no-op)                                     *
 *   29 SetComputeRootSignature (no-op)                             *
 *   30 SetGraphicsRootSignature                                    *
 *   43 IASetIndexBuffer                                            *
 *   44 IASetVertexBuffers                                          *
 *   46 OMSetRenderTargets                                          *
 *   47 ClearDepthStencilView (no-op success)                       *
 *   48 ClearRenderTargetView                                       *
 *                                                                  *
 * Everything else is DX_HSTUB / DX_VSTUB.                           *
 * ---------------------------------------------------------------- */

#define LIST_VTBL_SLOTS 80

struct D12ListImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT type;
    BOOL closed;

    /* Pipeline state set by IASet* / RSSet* / SetPipelineState /
     * OMSetRenderTargets and consumed by Draw* / ClearRTV. The PSO
     * supplies the input layout; the VB / IB views supply the bytes;
     * the render-target slot supplies the surface. None of these
     * pointers are AddRef'd — the caller keeps the resources alive
     * for the duration of the recording. */
    D12PsoImpl* current_pso;
    UINT current_topology; /* D3D_PRIMITIVE_TOPOLOGY: 4 = TRIANGLELIST, 5 = STRIP */
    /* Per-slot vertex-buffer view bindings. D3D12 hard-caps the IA
     * stage at 32 slots
     * (D3D12_IA_VERTEX_INPUT_RESOURCE_SLOT_COUNT); we keep the same
     * cap so an app that binds the spec maximum doesn't silently
     * truncate. The PSO's position_slot / color_slot pick which
     * slot a given attribute reads from. Slots not bound stay 0. */
    UINT64 current_vb_address[32]; /* GPU VAs from the bound vertex-buffer views */
    UINT current_vb_size[32];
    UINT current_vb_stride[32];
    UINT64 current_ib_address;
    UINT current_ib_size;
    UINT current_ib_format; /* DXGI_FORMAT_R16_UINT = 57, R32_UINT = 42 */
    int viewport_x, viewport_y, viewport_w, viewport_h;
    D12ResImpl* current_rt;
    D12ResImpl* current_dsv;
    UINT64 root_cbv[DXBC_MAX_CB_SLOTS];
    D12ResImpl* root_srv[DXBC_MAX_TEXTURES];

    /* Bumped by ResourceBarrier when a TRANSITION barrier's StateBefore
     * doesn't match the resource's recorded current_state. Read back via
     * DuetOS_D3D12_PeekBarrierMismatchCount so the dx_demo can verify
     * the validation fires on a deliberate mismatch and stays at zero
     * on a clean transition. */
    UINT barrier_mismatch_count;
};
D12_CHILD_HEAD_CHECK(D12ListImpl);

static HRESULT list_QueryInterface(D12ListImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12CommandList) ||
        dx_guid_eq(riid, &kIID_ID3D12GraphicsCommandList))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG list_AddRef(D12ListImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG list_Release(D12ListImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}

static UINT list_GetType(D12ListImpl* self)
{
    return self ? self->type : 0;
}
static HRESULT list_Close(D12ListImpl* self)
{
    self->closed = 1;
    return DX_S_OK;
}
static HRESULT list_Reset(D12ListImpl* self, void* alloc, void* pso)
{
    (void)alloc;
    self->closed = 0;
    self->current_pso = (pso && ((D12PsoImpl*)pso)->lpVtbl == g_pso_vtbl) ? (D12PsoImpl*)pso : NULL;
    return DX_S_OK;
}
/* Emit a single mismatch diagnostic via SYS_DEBUG_PRINT. The DX DLLs
 * don't link a printf, so the formatting is done by hand into a
 * stack buffer. Format:
 *   "[d3d12] ResourceBarrier StateBefore mismatch: recorded=0xXXXXXXXX
 *    declared=0xXXXXXXXX after=0xXXXXXXXX"
 * Throttled by the caller (first three mismatches per list) so a
 * pathological caller can't flood the serial log. */
static void list_emit_barrier_mismatch(UINT recorded, UINT declared, UINT after)
{
    static const char kHex[] = "0123456789abcdef";
    char buf[112];
    UINT i = 0;
    const char* prefix = "[d3d12] ResourceBarrier StateBefore mismatch: recorded=0x";
    for (UINT k = 0; prefix[k]; ++k)
        buf[i++] = prefix[k];
    for (int k = 0; k < 8; ++k)
        buf[i++] = kHex[(recorded >> ((7 - k) * 4)) & 0xF];
    const char* mid1 = " declared=0x";
    for (UINT k = 0; mid1[k]; ++k)
        buf[i++] = mid1[k];
    for (int k = 0; k < 8; ++k)
        buf[i++] = kHex[(declared >> ((7 - k) * 4)) & 0xF];
    const char* mid2 = " after=0x";
    for (UINT k = 0; mid2[k]; ++k)
        buf[i++] = mid2[k];
    for (int k = 0; k < 8; ++k)
        buf[i++] = kHex[(after >> ((7 - k) * 4)) & 0xF];
    buf[i] = 0;
    dx_dbg(buf);
}

/* ResourceBarrier(numBarriers, *barriers) — slot 26.
 *
 * D3D12_RESOURCE_BARRIER (40 B):
 *   +0  D3D12_RESOURCE_BARRIER_TYPE Type   (UINT)
 *   +4  D3D12_RESOURCE_BARRIER_FLAGS Flags (UINT)
 *   +8  union (32 B):
 *     TRANSITION:
 *       +8  ID3D12Resource* pResource  (8 B)
 *       +16 UINT Subresource           (4 B)
 *       +20 D3D12_RESOURCE_STATES Before(4 B)
 *       +24 D3D12_RESOURCE_STATES After (4 B)
 *     ALIASING:
 *       +8  ID3D12Resource* pBefore    (8 B)
 *       +16 ID3D12Resource* pAfter     (8 B)
 *     UAV:
 *       +8  ID3D12Resource* pResource  (8 B)
 *
 * v0 only honours TRANSITION (Type == 0); ALIASING / UAV are
 * no-op success. For TRANSITION barriers we now also validate
 * that StateBefore matches the resource's recorded current_state;
 * mismatches bump self->barrier_mismatch_count and surface a
 * one-line diagnostic on the first three (throttled to keep the
 * log bounded). The state update lands either way so a caller that
 * gets the sequencing wrong stays consistent on the next barrier
 * — the counter is the regression signal, not a hard error. */
static void list_ResourceBarrier(D12ListImpl* self, UINT n, const void* barriers)
{
    if (!self || n == 0 || !barriers)
        return;
    const BYTE* p = (const BYTE*)barriers;
    for (UINT i = 0; i < n; ++i)
    {
        const BYTE* b = p + (SIZE_T)i * 40;
        UINT type = *(const UINT*)(b + 0);
        if (type != 0) /* TRANSITION = 0 */
            continue;
        D12ResImpl* res = *(D12ResImpl* const*)(b + 8);
        UINT state_before = *(const UINT*)(b + 20);
        UINT state_after = *(const UINT*)(b + 24);
        if (res && res->lpVtbl == g_res_vtbl)
        {
            if (res->current_state != state_before)
            {
                self->barrier_mismatch_count++;
                if (self->barrier_mismatch_count <= 3)
                    list_emit_barrier_mismatch(res->current_state, state_before, state_after);
            }
            res->current_state = state_after;
        }
    }
}

/* IASetPrimitiveTopology(topology) — slot 20. */
static void list_IASetPrimitiveTopology(D12ListImpl* self, UINT topology)
{
    if (self)
        self->current_topology = topology;
}

/* RSSetViewports(num, viewports) — slot 21. D3D12_VIEWPORT (24 B):
 * TopLeftX(0,f32), TopLeftY(4,f32), Width(8,f32), Height(12,f32),
 * MinDepth(16,f32), MaxDepth(20,f32). */
// GAP: MinDepth and MaxDepth are not read — revisit with vp_z_range in dx_raster.h, as d3d9.c uses it.
static void list_RSSetViewports(D12ListImpl* self, UINT n, const void* vp)
{
    if (!self || n == 0 || !vp)
        return;
    const float* v = (const float*)vp;
    self->viewport_x = (int)v[0];
    self->viewport_y = (int)v[1];
    self->viewport_w = (int)v[2];
    self->viewport_h = (int)v[3];
}

/* SetPipelineState(pso) — slot 25. */
static void list_SetPipelineState(D12ListImpl* self, D12PsoImpl* pso)
{
    if (!self)
        return;
    self->current_pso = (pso && pso->lpVtbl == g_pso_vtbl) ? pso : NULL;
}

/* SetGraphicsRootSignature(rootSig) — slot 30. v0 doesn't read root
 * params during draw, so the binding is a no-op. The shape exists so
 * caller code paths don't hit a nil vtable slot. */
static void list_SetGraphicsRootSignature(D12ListImpl* self, void* rootsig)
{
    (void)self;
    (void)rootsig;
}

/* SetGraphicsRootDescriptorTable(rootParamIdx, baseDescriptor) — slot 32. */
static void list_SetGraphicsRootDescriptorTable(D12ListImpl* self, UINT root_idx, UINT64 gpu_handle)
{
    if (!self || !gpu_handle)
        return;
    void** slot = (void**)(unsigned long long)gpu_handle;
    D12ResImpl* res = (D12ResImpl*)(*slot);
    if (!res || res->lpVtbl != g_res_vtbl)
        return;
    if (res->kind == 0u)
    {
        UINT tslot = root_idx < DXBC_MAX_TEXTURES ? root_idx : 0u;
        self->root_srv[tslot] = res;
    }
    else if (res->kind == 1u && res->linear)
    {
        UINT cslot = root_idx < DXBC_MAX_CB_SLOTS ? root_idx : 0u;
        self->root_cbv[cslot] = (UINT64)(unsigned long long)res->linear;
    }
}

/* SetGraphicsRootConstantBufferView(rootParamIdx, bufferLocation) — slot 38. */
static void list_SetGraphicsRootConstantBufferView(D12ListImpl* self, UINT root_idx, UINT64 gpu_va)
{
    if (!self || root_idx >= DXBC_MAX_CB_SLOTS)
        return;
    self->root_cbv[root_idx] = gpu_va;
}

/* SetGraphicsRootShaderResourceView(rootParamIdx, bufferLocation) — slot 40. */
static void list_SetGraphicsRootShaderResourceView(D12ListImpl* self, UINT root_idx, UINT64 gpu_va)
{
    if (!self || root_idx >= DXBC_MAX_TEXTURES)
        return;
    if (!gpu_va)
    {
        self->root_srv[root_idx] = NULL;
        return;
    }
    D12ResImpl* maybe = (D12ResImpl*)(unsigned long long)gpu_va;
    if (maybe->lpVtbl == g_res_vtbl && maybe->kind == 0u)
        self->root_srv[root_idx] = maybe;
}

/* IASetIndexBuffer(view) — slot 43. D3D12_INDEX_BUFFER_VIEW (16 B):
 *   UINT64 BufferLocation (0)
 *   UINT SizeInBytes (8)
 *   DXGI_FORMAT Format (12). */
static void list_IASetIndexBuffer(D12ListImpl* self, const void* view)
{
    if (!self || !view)
    {
        if (self)
        {
            self->current_ib_address = 0;
            self->current_ib_size = 0;
        }
        return;
    }
    const BYTE* v = (const BYTE*)view;
    self->current_ib_address = *(const UINT64*)(v + 0);
    self->current_ib_size = *(const UINT*)(v + 8);
    self->current_ib_format = *(const UINT*)(v + 12);
}

/* IASetVertexBuffers(startSlot, num, views) — slot 44.
 * D3D12_VERTEX_BUFFER_VIEW (16 B):
 *   UINT64 BufferLocation (0)
 *   UINT SizeInBytes (8)
 *   UINT StrideInBytes (12).
 * v0 only honours the first view (slot 0). */
/* IASetVertexBuffers(startSlot, num, views) — slot 44.
 * D3D12_VERTEX_BUFFER_VIEW (16 B):
 *   UINT64 BufferLocation (0)
 *   UINT SizeInBytes (8)
 *   UINT StrideInBytes (12).
 * Walks `n` views starting at `start_slot`, populating each slot
 * independently so the PSO's per-element InputSlot can pick the
 * right buffer per attribute. Slots beyond the 32-slot cap are
 * silently ignored (matches D3D12's spec'd hard limit). A NULL
 * views array (or n == 0) clears every slot from start_slot up to
 * the cap so an app can fully reset its IA bindings. */
static void list_IASetVertexBuffers(D12ListImpl* self, UINT start_slot, UINT n, const void* views)
{
    if (!self)
        return;
    if (n == 0 || !views)
    {
        for (UINT s = start_slot; s < 32; ++s)
        {
            self->current_vb_address[s] = 0;
            self->current_vb_size[s] = 0;
            self->current_vb_stride[s] = 0;
        }
        return;
    }
    const BYTE* base = (const BYTE*)views;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 32)
            break;
        const BYTE* v = base + (SIZE_T)i * 16;
        self->current_vb_address[s] = *(const UINT64*)(v + 0);
        self->current_vb_size[s] = *(const UINT*)(v + 8);
        self->current_vb_stride[s] = *(const UINT*)(v + 12);
    }
}

/* OMSetRenderTargets(numRTV, ppCpuHandles, singleRange, dsvHandle) — slot 46.
 * D3D12 passes the CPU handles either as an array of pointers (single = FALSE)
 * or as a base + stride (single = TRUE). v0 reads the first descriptor either
 * way and binds it as the colour target. */
static void list_OMSetRenderTargets(D12ListImpl* self, UINT n, const void* cpu_handles, BOOL single_range,
                                    const void* dsv)
{
    if (!self)
        return;
    if (dsv)
    {
        SIZE_T dh = *(const SIZE_T*)dsv;
        if (dh)
        {
            void** dslot = (void**)(unsigned long long)dh;
            D12ResImpl* dres = (D12ResImpl*)(*dslot);
            self->current_dsv = (dres && dres->lpVtbl == g_res_vtbl && dres->kind == 0u) ? dres : NULL;
        }
        else
        {
            self->current_dsv = NULL;
        }
    }
    else
    {
        self->current_dsv = NULL;
    }
    if (n == 0 || !cpu_handles)
    {
        self->current_rt = NULL;
        return;
    }
    SIZE_T h0 = single_range ? *(const SIZE_T*)cpu_handles : ((const SIZE_T*)cpu_handles)[0];
    if (h0 == 0)
    {
        self->current_rt = NULL;
        return;
    }
    void** slot = (void**)(unsigned long long)h0;
    D12ResImpl* res = (D12ResImpl*)(*slot);
    self->current_rt = (res && res->lpVtbl == g_res_vtbl && res->kind == 0) ? res : NULL;
}

/* ClearDepthStencilView — slot 47. Clears the 32-bit float Z-buffer on the
 * bound DSV resource and/or active render target. */
static void list_ClearDepthStencilView(D12ListImpl* self, SIZE_T cpu_handle, UINT clear_flags, float depth,
                                       BYTE stencil, UINT n_rects, const void* rects)
{
    (void)stencil;
    (void)n_rects;
    (void)rects;
    if (!self || (clear_flags & 1u) == 0u)
        return;
    if (cpu_handle)
    {
        void** slot = (void**)(unsigned long long)cpu_handle;
        D12ResImpl* dres = (D12ResImpl*)(*slot);
        if (dres && dres->lpVtbl == g_res_vtbl && dres->kind == 0u && dres->bb)
            dx_bb_clear_depth(dres->bb, depth);
    }
    if (self->current_rt && self->current_rt->bb)
        dx_bb_clear_depth(self->current_rt->bb, depth);
}

/* Pull (x, y) screen-space from a vertex via the bound PSO's input
 * layout + the bound VB. Returns 0 on out-of-range. POSITION and
 * COLOR each consult the PSO's per-element InputSlot so a multi-
 * stream layout (one VB for positions, another for colors) reads
 * each attribute from the right buffer. */
static int list_read_vertex(D12ListImpl* self, UINT idx, int* out_x, int* out_y, DWORD* out_color)
{
    if (!self || !self->current_pso)
        return 0;
    if (self->current_pso->position_offset == 0xFFFF)
        return 0;
    const UINT pos_slot = self->current_pso->position_slot;
    if (pos_slot >= 32)
        return 0;
    const UINT64 pos_addr = self->current_vb_address[pos_slot];
    const UINT pos_size = self->current_vb_size[pos_slot];
    const UINT pos_stride = self->current_vb_stride[pos_slot];
    if (pos_addr == 0 || pos_stride == 0)
        return 0;
    const BYTE* pos_base = (const BYTE*)(unsigned long long)pos_addr;
    if (!pos_base)
        return 0;
    SIZE_T pos_off = (SIZE_T)idx * pos_stride + self->current_pso->position_offset;
    if (pos_off + 12 > pos_size)
        return 0;
    float xyz[3];
    dx_memcpy(xyz, pos_base + pos_off, 12);
    DxVec4 clip;
    clip.x = xyz[0];
    clip.y = xyz[1];
    clip.z = xyz[2];
    clip.w = 1.0f;
    int vp_x = self->viewport_x, vp_y = self->viewport_y;
    int vp_w = self->viewport_w, vp_h = self->viewport_h;
    if (vp_w <= 0 || vp_h <= 0)
    {
        if (self->current_rt && self->current_rt->bb)
        {
            vp_x = 0;
            vp_y = 0;
            vp_w = (int)self->current_rt->bb->width;
            vp_h = (int)self->current_rt->bb->height;
        }
        else
        {
            return 0;
        }
    }
    if (!dxr_project(&clip, vp_x, vp_y, vp_w, vp_h, out_x, out_y))
        return 0;
    if (out_color)
    {
        if (self->current_pso->color_offset != 0xFFFF)
        {
            const UINT col_slot = self->current_pso->color_slot;
            const UINT64 col_addr = (col_slot < 32) ? self->current_vb_address[col_slot] : 0;
            const UINT col_size = (col_slot < 32) ? self->current_vb_size[col_slot] : 0;
            const UINT col_stride = (col_slot < 32) ? self->current_vb_stride[col_slot] : 0;
            const BYTE* col_base = (const BYTE*)(unsigned long long)col_addr;
            const SIZE_T col_off =
                (col_addr && col_stride) ? (SIZE_T)idx * col_stride + self->current_pso->color_offset : 0;
            if (!col_base || col_stride == 0)
            {
                *out_color = 0xFFFFFFFFu;
            }
            else if (self->current_pso->color_kind == 0 && col_off + 16 <= col_size)
            {
                float c[4];
                dx_memcpy(c, col_base + col_off, 16);
                *out_color = dxr_pack_rgba(c[0], c[1], c[2], c[3]);
            }
            else if (col_off + 4 <= col_size)
            {
                DWORD c;
                dx_memcpy(&c, col_base + col_off, 4);
                if (self->current_pso->color_kind == 1)
                    *out_color = c;
                else
                {
                    BYTE r = (BYTE)(c & 0xFF), g = (BYTE)((c >> 8) & 0xFF);
                    BYTE b = (BYTE)((c >> 16) & 0xFF), a = (BYTE)((c >> 24) & 0xFF);
                    *out_color = ((DWORD)a << 24) | ((DWORD)r << 16) | ((DWORD)g << 8) | (DWORD)b;
                }
            }
            else
            {
                *out_color = 0xFFFFFFFFu;
            }
        }
        else
        {
            *out_color = 0xFFFFFFFFu;
        }
    }
    return 1;
}

static int list_read_index(D12ListImpl* self, UINT idx, INT base_vertex, UINT* out_vertex_index)
{
    if (!self || self->current_ib_address == 0)
        return 0;
    UINT stride = (self->current_ib_format == 42) ? 4 : 2;
    SIZE_T off = (SIZE_T)idx * stride;
    if (off + stride > self->current_ib_size)
        return 0;
    const BYTE* base = (const BYTE*)(unsigned long long)self->current_ib_address;
    if (!base)
        return 0;
    UINT v;
    if (stride == 4)
    {
        dx_memcpy(&v, base + off, 4);
    }
    else
    {
        WORD vw;
        dx_memcpy(&vw, base + off, 2);
        v = vw;
    }
    long long vi = (long long)v + (long long)base_vertex;
    if (vi < 0)
        return 0;
    if (out_vertex_index)
        *out_vertex_index = (UINT)vi;
    return 1;
}

static D12_COLD int list_read_vm_vertex(D12ListImpl* self, UINT idx, const DxrPipelineState* pipe, DxrShaderVert* out)
{
    const D12PsoImpl* pso = self->current_pso;
    if (!pso || pso->position_offset == 0xFFFFu || pso->position_slot >= 32u)
        return 0;
    UINT64 paddr = self->current_vb_address[pso->position_slot];
    UINT psize = self->current_vb_size[pso->position_slot];
    UINT pstride = self->current_vb_stride[pso->position_slot];
    if (!paddr || !pstride)
        return 0;
    const BYTE* pbase = (const BYTE*)(unsigned long long)paddr;
    SIZE_T poff = (SIZE_T)idx * pstride + pso->position_offset;
    if (poff + 12u > psize)
        return 0;

    DxbcVec4 pos_v = {{0.0f, 0.0f, 0.0f, 1.0f}};
    dx_memcpy(pos_v.c, pbase + poff, 12u);

    DxbcVec4 col_v = {{1.0f, 1.0f, 1.0f, 1.0f}};
    if (pso->color_offset != 0xFFFFu && pso->color_slot < 32u)
    {
        UINT64 caddr = self->current_vb_address[pso->color_slot];
        UINT csize = self->current_vb_size[pso->color_slot];
        UINT cstride = self->current_vb_stride[pso->color_slot];
        SIZE_T coff = (SIZE_T)idx * cstride + pso->color_offset;
        if (caddr && cstride)
        {
            const BYTE* cbase = (const BYTE*)(unsigned long long)caddr;
            if (pso->color_kind == 0u && coff + 16u <= csize)
            {
                dx_memcpy(col_v.c, cbase + coff, 16u);
            }
            else if (coff + 4u <= csize)
            {
                DWORD c = 0u;
                dx_memcpy(&c, cbase + coff, 4u);
                const float inv255 = 1.0f / 255.0f;
                if (pso->color_kind == 1u)
                {
                    col_v.c[2] = (float)(c & 0xFFu) * inv255;
                    col_v.c[1] = (float)((c >> 8) & 0xFFu) * inv255;
                    col_v.c[0] = (float)((c >> 16) & 0xFFu) * inv255;
                    col_v.c[3] = (float)((c >> 24) & 0xFFu) * inv255;
                }
                else
                {
                    col_v.c[0] = (float)(c & 0xFFu) * inv255;
                    col_v.c[1] = (float)((c >> 8) & 0xFFu) * inv255;
                    col_v.c[2] = (float)((c >> 16) & 0xFFu) * inv255;
                    col_v.c[3] = (float)((c >> 24) & 0xFFu) * inv255;
                }
            }
        }
    }

    DxbcVec4 uv_v = {{0.0f, 0.0f, 0.0f, 0.0f}};
    if (pso->uv_offset != 0xFFFFu && pso->uv_slot < 32u)
    {
        UINT64 uaddr = self->current_vb_address[pso->uv_slot];
        UINT usize = self->current_vb_size[pso->uv_slot];
        UINT ustride = self->current_vb_stride[pso->uv_slot];
        SIZE_T uoff = (SIZE_T)idx * ustride + pso->uv_offset;
        if (uaddr && ustride && uoff + 8u <= usize)
            dx_memcpy(uv_v.c, (const BYTE*)(unsigned long long)uaddr + uoff, 8u);
    }

    DxbcVec4 nrm_v = {{0.0f, 0.0f, 1.0f, 0.0f}};
    if (pso->normal_offset != 0xFFFFu && pso->normal_slot < 32u)
    {
        UINT64 naddr = self->current_vb_address[pso->normal_slot];
        UINT nsize = self->current_vb_size[pso->normal_slot];
        UINT nstride = self->current_vb_stride[pso->normal_slot];
        SIZE_T noff = (SIZE_T)idx * nstride + pso->normal_offset;
        if (naddr && nstride && noff + 12u <= nsize)
            dx_memcpy(nrm_v.c, (const BYTE*)(unsigned long long)naddr + noff, 12u);
    }

    DxbcVec4 inputs[DXBC_MAX_INPUTS];
    dx_memzero(inputs, sizeof(inputs));
    UINT in_count = 4u;
    if (pipe->vs && pipe->vs->input_count > 0u)
    {
        in_count = DXBC_MAX_INPUTS; /* by register, and the entries need not be the first ones */
        for (UINT k = 0u; k < pipe->vs->input_count; ++k)
        {
            UINT r = pipe->vs->inputs[k].reg_index;
            UINT sem = pipe->vs->inputs[k].semantic_kind;
            if (sem == DXBC_SEM_POSITION || sem == DXBC_SEM_SV_POSITION)
                inputs[r] = pos_v;
            else if (sem == DXBC_SEM_COLOR)
                inputs[r] = col_v;
            else if (sem == DXBC_SEM_TEXCOORD)
                inputs[r] = uv_v;
            else if (sem == DXBC_SEM_NORMAL)
                inputs[r] = nrm_v;
        }
    }
    else
    {
        inputs[0] = pos_v;
        inputs[1] = col_v;
        inputs[2] = uv_v;
        inputs[3] = nrm_v;
    }
    return dxr_run_vs(pipe, inputs, in_count, out);
}

static void list_emit_tri(D12ListImpl* self, UINT i0, UINT i1, UINT i2)
{
    if (!self->current_rt || !self->current_rt->bb)
        return;
    DxBackBuffer* bb = self->current_rt->bb;
    D12PsoImpl* pso = self->current_pso;
    if (pso && (pso->vs_prog || pso->ps_prog || pso->depth.enable || pso->blend.enable))
    {
        DxrPipelineState pipe;
        dx_memzero(&pipe, sizeof(pipe));
        pipe.vs = pso->vs_prog;
        pipe.ps = pso->ps_prog;
        pipe.depth = pso->depth;
        pipe.blend = pso->blend;
        pipe.cull_mode = pso->cull_mode;
        for (UINT i = 0u; i < DXBC_MAX_CB_SLOTS; ++i)
        {
            if (self->root_cbv[i])
            {
                pipe.vs_cb[i].data = (const float*)(unsigned long long)self->root_cbv[i];
                pipe.vs_cb[i].vec4_count = DXBC_MAX_CB_VECS;
                pipe.ps_cb[i].data = (const float*)(unsigned long long)self->root_cbv[i];
                pipe.ps_cb[i].vec4_count = DXBC_MAX_CB_VECS;
            }
        }
        for (UINT i = 0u; i < DXBC_MAX_TEXTURES; ++i)
        {
            D12ResImpl* s = self->root_srv[i];
            if (s && s->bb && s->bb->pixels)
            {
                pipe.ps_tex[i].pixels = s->bb->pixels;
                pipe.ps_tex[i].width = s->bb->width;
                pipe.ps_tex[i].height = s->bb->height;
                pipe.ps_tex[i].pitch_bytes = s->bb->pitch_bytes;
                pipe.ps_tex[i].format = s->format;
            }
            pipe.ps_samp[i].filter = DXBC_FILTER_BILINEAR;
            pipe.ps_samp[i].addr_u = DXBC_ADDR_WRAP;
            pipe.ps_samp[i].addr_v = DXBC_ADDR_WRAP;
        }
        if (self->viewport_w > 0 && self->viewport_h > 0)
        {
            pipe.vp_x = self->viewport_x;
            pipe.vp_y = self->viewport_y;
            pipe.vp_w = self->viewport_w;
            pipe.vp_h = self->viewport_h;
        }
        else
        {
            pipe.vp_w = (int)bb->width;
            pipe.vp_h = (int)bb->height;
        }
        DxBackBuffer target = *bb;
        if (pipe.depth.enable)
        {
            if (self->current_dsv && self->current_dsv->bb && self->current_dsv->bb->width == bb->width &&
                self->current_dsv->bb->height == bb->height && dx_bb_ensure_depth(self->current_dsv->bb))
            {
                target.depth = self->current_dsv->bb->depth;
                target.depth_count = self->current_dsv->bb->depth_count;
            }
            else if (dx_bb_ensure_depth(bb))
            {
                target.depth = bb->depth;
                target.depth_count = bb->depth_count;
            }
        }
        DxrShaderVert v0, v1, v2;
        if (!list_read_vm_vertex(self, i0, &pipe, &v0) || !list_read_vm_vertex(self, i1, &pipe, &v1) ||
            !list_read_vm_vertex(self, i2, &pipe, &v2))
            return;
        dxr_raster_shader_tri(&target, &pipe, &v0, &v1, &v2);
        return;
    }

    int x0, y0, x1, y1, x2, y2;
    DWORD c0, c1, c2;
    if (!list_read_vertex(self, i0, &x0, &y0, &c0))
        return;
    if (!list_read_vertex(self, i1, &x1, &y1, &c1))
        return;
    if (!list_read_vertex(self, i2, &x2, &y2, &c2))
        return;
    dxr_shade_tri(bb, x0, y0, x1, y1, x2, y2, c0, c1, c2);
}

/* DrawInstanced(VertexCountPerInstance, InstanceCount, StartVertex, StartInstance) — slot 12. */
static void list_DrawInstanced(D12ListImpl* self, UINT vcount, UINT icount, UINT vstart, UINT istart)
{
    (void)istart;
    if (!self || vcount == 0 || icount == 0)
        return;
    UINT topology = self->current_topology ? self->current_topology : 4;
    for (UINT inst = 0; inst < icount; ++inst)
    {
        if (topology == 4)
        {
            UINT triangles = vcount / 3;
            for (UINT t = 0; t < triangles; ++t)
                list_emit_tri(self, vstart + t * 3, vstart + t * 3 + 1, vstart + t * 3 + 2);
        }
        else if (topology == 5)
        {
            if (vcount < 3)
                continue;
            for (UINT t = 0; t + 2 < vcount; ++t)
            {
                UINT a = vstart + t, b = vstart + t + 1, c = vstart + t + 2;
                if (t & 1)
                {
                    UINT tmp = b;
                    b = c;
                    c = tmp;
                }
                list_emit_tri(self, a, b, c);
            }
        }
    }
}

/* DrawIndexedInstanced(IndexCountPerInstance, InstanceCount, StartIndex,
 *   BaseVertexLocation, StartInstance) — slot 13. */
static void list_DrawIndexedInstanced(D12ListImpl* self, UINT icount, UINT instance_count, UINT istart, INT base_vertex,
                                      UINT inst_start)
{
    (void)inst_start;
    if (!self || icount == 0 || instance_count == 0)
        return;
    UINT topology = self->current_topology ? self->current_topology : 4;
    for (UINT inst = 0; inst < instance_count; ++inst)
    {
        if (topology == 4)
        {
            UINT triangles = icount / 3;
            for (UINT t = 0; t < triangles; ++t)
            {
                UINT a, b, c;
                if (!list_read_index(self, istart + t * 3, base_vertex, &a))
                    continue;
                if (!list_read_index(self, istart + t * 3 + 1, base_vertex, &b))
                    continue;
                if (!list_read_index(self, istart + t * 3 + 2, base_vertex, &c))
                    continue;
                list_emit_tri(self, a, b, c);
            }
        }
        else if (topology == 5)
        {
            if (icount < 3)
                continue;
            for (UINT t = 0; t + 2 < icount; ++t)
            {
                UINT a, b, c;
                if (!list_read_index(self, istart + t, base_vertex, &a))
                    continue;
                if (!list_read_index(self, istart + t + 1, base_vertex, &b))
                    continue;
                if (!list_read_index(self, istart + t + 2, base_vertex, &c))
                    continue;
                if (t & 1)
                {
                    UINT tmp = b;
                    b = c;
                    c = tmp;
                }
                list_emit_tri(self, a, b, c);
            }
        }
    }
}

/* ClearRenderTargetView(cpuHandle, color[4], numRects, rects) — slot 48.
 * cpuHandle is a SIZE_T-sized struct (the value of the descriptor
 * slot). The descriptor slot stores D12ResImpl*. */
static void list_ClearRenderTargetView(D12ListImpl* self, SIZE_T cpu_handle, const float color[4], UINT n_rects,
                                       const void* rects)
{
    (void)self;
    (void)n_rects;
    (void)rects;
    if (!cpu_handle || !color)
        return;
    void** slot = (void**)(unsigned long long)cpu_handle;
    D12ResImpl* res = (D12ResImpl*)(*slot);
    if (!res || res->lpVtbl != g_res_vtbl)
        return;
    if (res->kind != 0 || !res->bb)
        return;
    dx_bb_clear_rgba(res->bb, color[0], color[1], color[2], color[3]);
}

static void* g_list_vtbl[LIST_VTBL_SLOTS];
static void list_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < LIST_VTBL_SLOTS; ++i)
        g_list_vtbl[i] = DX_HSTUB;
    g_list_vtbl[0] = (void*)list_QueryInterface;
    g_list_vtbl[1] = (void*)list_AddRef;
    g_list_vtbl[2] = (void*)list_Release;
    g_list_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_list_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_list_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_list_vtbl[6] = (void*)d12obj_SetName;
    g_list_vtbl[7] = (void*)d12obj_GetDevice;
    /* Canonical ID3D12GraphicsCommandList vtable layout per the
     * Win SDK d3d12.h. Off-by-N slot drift in earlier versions of
     * this DLL was the reason real Win32 PE apps that didn't share
     * the smoke test's mistaken slot map could not call it. */
    g_list_vtbl[8] = (void*)list_GetType;                            /* ID3D12CommandList::GetType */
    g_list_vtbl[9] = (void*)list_Close;                              /* ID3D12GraphicsCommandList */
    g_list_vtbl[10] = (void*)list_Reset;                             /* */
    g_list_vtbl[12] = (void*)list_DrawInstanced;                     /* */
    g_list_vtbl[13] = (void*)list_DrawIndexedInstanced;              /* */
    g_list_vtbl[20] = (void*)list_IASetPrimitiveTopology;            /* */
    g_list_vtbl[21] = (void*)list_RSSetViewports;                    /* */
    g_list_vtbl[22] = (void*)DX_VSTUB;                               /* RSSetScissorRects */
    g_list_vtbl[25] = (void*)list_SetPipelineState;                  /* */
    g_list_vtbl[26] = (void*)list_ResourceBarrier;                   /* */
    g_list_vtbl[29] = (void*)DX_VSTUB;                               /* SetComputeRootSignature */
    g_list_vtbl[30] = (void*)list_SetGraphicsRootSignature;          /* */
    g_list_vtbl[32] = (void*)list_SetGraphicsRootDescriptorTable;    /* */
    g_list_vtbl[38] = (void*)list_SetGraphicsRootConstantBufferView; /* */
    g_list_vtbl[40] = (void*)list_SetGraphicsRootShaderResourceView; /* */
    g_list_vtbl[43] = (void*)list_IASetIndexBuffer;                  /* */
    g_list_vtbl[44] = (void*)list_IASetVertexBuffers;                /* */
    g_list_vtbl[46] = (void*)list_OMSetRenderTargets;                /* */
    g_list_vtbl[47] = (void*)list_ClearDepthStencilView;             /* */
    g_list_vtbl[48] = (void*)list_ClearRenderTargetView;             /* */
    d12once_leave(&g_once);
}

static D12ListImpl* list_alloc(UINT type)
{
    list_init_vtbl_once();
    D12ListImpl* l = (D12ListImpl*)dx_heap_alloc(sizeof(*l));
    if (!l)
        return NULL;
    dx_memzero(l, sizeof(*l));
    l->lpVtbl = g_list_vtbl;
    l->refcount = 1;
    l->type = type;
    return l;
}

/* ---------------------------------------------------------------- *
 * ID3D12CommandQueue                                               *
 *                                                                  *
 * v0 doesn't run a deferred command stream — every command list is *
 * already realized in its target's backing buffer at the time of   *
 * ClearRenderTargetView (etc.). ExecuteCommandLists is therefore a *
 * no-op success; Signal forwards to the fence's value.             *
 *                                                                  *
 * Vtable: IUnknown(3)+Object(4)+DeviceChild(1)+Pageable(0)+        *
 * CommandQueue(8). = 16 slots.                                     *
 * ---------------------------------------------------------------- */

#define QUEUE_VTBL_SLOTS 19 /* IUnknown(3)+Object(4)+DeviceChild(1)+Pageable(0)+CommandQueue(11) */

struct D12QueueImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    D12DeviceImpl* device;
    UINT type;
};
D12_CHILD_HEAD_CHECK(D12QueueImpl);

static HRESULT q_QueryInterface(D12QueueImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12CommandQueue))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG q_AddRef(D12QueueImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG q_Release(D12QueueImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        d12child_detach(self);
        dx_heap_free(self);
    }
    return left;
}
static void q_ExecuteCommandLists(D12QueueImpl* self, UINT n, void* const* lists)
{
    (void)self;
    (void)n;
    (void)lists;
    /* All commands ran during their record phase. */
}
static HRESULT q_Signal(D12QueueImpl* self, D12FenceImpl* fence, UINT64 value)
{
    (void)self;
    if (fence && fence->lpVtbl == g_fence_vtbl)
        fence_signal_value(fence, value);
    return DX_S_OK;
}
static HRESULT q_Wait(D12QueueImpl* self, D12FenceImpl* fence, UINT64 value)
{
    (void)self;
    (void)fence;
    (void)value;
    return DX_S_OK;
}
static UINT64 q_GetTimestampFrequency(D12QueueImpl* self)
{
    (void)self;
    return 1000000;
}

static void* g_q_vtbl[QUEUE_VTBL_SLOTS];
static void q_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < QUEUE_VTBL_SLOTS; ++i)
        g_q_vtbl[i] = DX_HSTUB;
    g_q_vtbl[0] = (void*)q_QueryInterface;
    g_q_vtbl[1] = (void*)q_AddRef;
    g_q_vtbl[2] = (void*)q_Release;
    g_q_vtbl[3] = (void*)d12obj_GetPrivateData;
    g_q_vtbl[4] = (void*)d12obj_SetPrivateData;
    g_q_vtbl[5] = (void*)d12obj_SetPrivateDataInterface;
    g_q_vtbl[6] = (void*)d12obj_SetName;
    g_q_vtbl[7] = (void*)d12obj_GetDevice;
    /* Canonical ID3D12CommandQueue vtable: 8 UpdateTileMappings,
     * 9 CopyTileMappings, 10 ExecuteCommandLists, 11 SetMarker,
     * 12 BeginEvent, 13 EndEvent, 14 Signal, 15 Wait,
     * 16 GetTimestampFrequency, 17 GetClockCalibration, 18 GetDesc. */
    g_q_vtbl[10] = (void*)q_ExecuteCommandLists;
    g_q_vtbl[14] = (void*)q_Signal;
    g_q_vtbl[15] = (void*)q_Wait;
    g_q_vtbl[16] = (void*)q_GetTimestampFrequency;
    d12once_leave(&g_once);
}

static D12QueueImpl* queue_alloc(UINT type)
{
    q_init_vtbl_once();
    D12QueueImpl* q = (D12QueueImpl*)dx_heap_alloc(sizeof(*q));
    if (!q)
        return NULL;
    dx_memzero(q, sizeof(*q));
    q->lpVtbl = g_q_vtbl;
    q->refcount = 1;
    q->type = type;
    return q;
}

/* ---------------------------------------------------------------- *
 * ID3D12Device                                                     *
 *                                                                  *
 * 44-method vtable. v0 implements:                                 *
 *   slot 8  GetNodeCount                                           *
 *   slot 9  CreateCommandQueue                                     *
 *   slot 10 CreateCommandAllocator                                 *
 *   slot 11 CreateGraphicsPipelineState (E_NOTIMPL — but we still  *
 *           need to put the right thing in slot 11 since slot 12   *
 *           is CreateComputePipelineState etc.; the stub already   *
 *           makes that fine)                                       *
 *   slot 13 CreateCommandList                                      *
 *   slot 14 CheckFeatureSupport                                    *
 *   slot 15 CreateDescriptorHeap                                   *
 *   slot 16 GetDescriptorHandleIncrementSize                       *
 *   slot 22 CreateFence                                            *
 *   slot 23 GetDeviceRemovedReason                                 *
 *   slot 27 CreateCommittedResource                                *
 *   slot 28 CreateRenderTargetView                                 *
 * ---------------------------------------------------------------- */

#define DEV12_VTBL_SLOTS 44

struct D12DeviceImpl
{
    void* const* lpVtbl;
    ULONG refcount;
};

static HRESULT d12dev_QueryInterface(D12DeviceImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12Device))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG d12dev_AddRef(D12DeviceImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG d12dev_Release(D12DeviceImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        dx_heap_free(self);
    }
    return left;
}

static void* d12child_attach(void* child, D12DeviceImpl* device)
{
    ((D12ChildHead*)child)->device = device;
    if (device)
        d12dev_AddRef(device);
    return child;
}
static void d12child_detach(void* child)
{
    D12DeviceImpl* device = ((D12ChildHead*)child)->device;
    if (device)
        d12dev_Release(device);
}

static UINT d12dev_GetNodeCount(D12DeviceImpl* self)
{
    (void)self;
    return 1;
}

static HRESULT d12dev_CreateCommandQueue(D12DeviceImpl* self, const void* desc, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    UINT type = desc ? *(const UINT*)desc : 0;
    D12QueueImpl* q = queue_alloc(type);
    if (!q)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(q, self);
    return DX_S_OK;
}

static HRESULT d12dev_CreateCommandAllocator(D12DeviceImpl* self, UINT type, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D12AllocImpl* a = allocator_alloc(type);
    if (!a)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(a, self);
    return DX_S_OK;
}

static HRESULT d12dev_CreateCommandList(D12DeviceImpl* self, UINT mask, UINT type, void* alloc, void* pso, REFIID riid,
                                        void** out)
{
    (void)mask;
    (void)alloc;
    (void)pso;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D12ListImpl* l = list_alloc(type);
    if (!l)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(l, self);
    return DX_S_OK;
}

static HRESULT d12dev_CheckFeatureSupport(D12DeviceImpl* self, UINT feat, void* data, UINT n)
{
    (void)self;
    (void)feat;
    if (data && n > 0 && n < 4096)
        dx_memzero(data, n);
    return DX_S_OK;
}

/* D3D12_DESCRIPTOR_HEAP_DESC: Type(0), NumDescriptors(4), Flags(8), NodeMask(12). */
static HRESULT d12dev_CreateDescriptorHeap(D12DeviceImpl* self, const void* desc, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    UINT type = *(const UINT*)((const BYTE*)desc + 0);
    UINT num = *(const UINT*)((const BYTE*)desc + 4);
    D12HeapImpl* h = heap_alloc(type, num);
    if (!h)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(h, self);
    return DX_S_OK;
}

static UINT d12dev_GetDescriptorHandleIncrementSize(D12DeviceImpl* self, UINT type)
{
    (void)self;
    (void)type;
    return (UINT)D12_DESC_STRIDE;
}

static HRESULT d12dev_CreateFence(D12DeviceImpl* self, UINT64 initial, UINT flags, REFIID riid, void** out)
{
    (void)flags;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D12FenceImpl* f = fence_alloc(initial);
    if (!f)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(f, self);
    return DX_S_OK;
}

static HRESULT d12dev_GetDeviceRemovedReason(D12DeviceImpl* self)
{
    (void)self;
    return DX_S_OK;
}

/* CreateCommittedResource(heapProps, heapFlags, desc, initialState,
 *   optimizedClear, riid, ppResource).
 * desc is a D3D12_RESOURCE_DESC (D12ResourceDescC above: Width at +16,
 *   Height at +24, Format at +32).
 *
 * D3D12_RESOURCE_DIMENSION: 0 UNKNOWN, 1 BUFFER, 2 TEXTURE1D,
 *   3 TEXTURE2D, 4 TEXTURE3D. We treat 1 as
 *   buffer (linear bytes = Width); everything else as a 2D texture. */
static HRESULT d12dev_CreateCommittedResource(D12DeviceImpl* self, const void* heap_props, UINT heap_flags,
                                              const void* desc, UINT initial_state, const void* opt_clear, REFIID riid,
                                              void** out)
{
    (void)heap_props;
    (void)heap_flags;
    (void)opt_clear;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const D12ResourceDescC* d = (const D12ResourceDescC*)desc;
    UINT dim = d->Dimension;
    UINT64 w64 = d->Width;
    UINT h = d->Height;
    UINT fmt = d->Format;
    /* Width is a 64-bit field. Truncating it to 32 bits silently
     * under-allocates: a caller passing Width = 0x1_0000_0040 would
     * get a 64-byte buffer, then overflow the userland heap when it
     * Maps the resource and writes what it believes is a 4 GiB
     * buffer. Reject anything that does not fit before truncating. */
    if (w64 > 0xFFFFFFFFu)
        return DX_E_OUTOFMEMORY;
    UINT w = (UINT)(w64 & 0xFFFFFFFFu);
    if (dim == D12_DIM_BUFFER)
    {
        D12ResImpl* r = res_alloc_buffer(w, initial_state);
        if (!r)
            return DX_E_OUTOFMEMORY;
        *out = d12child_attach(r, self);
        return DX_S_OK;
    }
    if (w == 0)
        w = 1;
    if (h == 0)
        h = 1;
    D12ResImpl* r = res_alloc_tex2d(w, h, fmt, initial_state);
    if (!r)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(r, self);
    return DX_S_OK;
}

/* CreateRenderTargetView(resource, desc, cpuHandle).
 * cpuHandle is a SIZE_T-sized aggregate (D3D12_CPU_DESCRIPTOR_HANDLE).
 * MSVC x64 passes 8-byte aggregates by value in the register slot.
 * Effect: write the resource pointer into the heap slot at cpuHandle. */
static void d12dev_CreateRenderTargetView(D12DeviceImpl* self, void* resource, const void* desc, SIZE_T cpu_handle)
{
    (void)self;
    (void)desc;
    if (!cpu_handle)
        return;
    void** slot = (void**)(unsigned long long)cpu_handle;
    *slot = resource; /* may be NULL — that's fine */
}

/* CreateRootSignature(nodeMask, blob, blobSize, riid, ppRootSig) — slot 16. */
static HRESULT d12dev_CreateRootSignature(D12DeviceImpl* self, UINT node_mask, const void* blob, SIZE_T blob_size,
                                          REFIID riid, void** out)
{
    (void)node_mask;
    (void)blob;
    (void)blob_size;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D12RootSigImpl* r = rootsig_alloc();
    if (!r)
        return DX_E_OUTOFMEMORY;
    *out = d12child_attach(r, self);
    return DX_S_OK;
}

/* CreateGraphicsPipelineState(desc, riid, ppPSO) - slot 10.
 * GAP: stencil, sample mask, strip cut and render targets 1..7 are not
 * read - revisit with multiple render targets in dx_raster.h. */
static HRESULT d12dev_CreateGraphicsPipelineState(D12DeviceImpl* self, const void* desc, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const SdkD3D12GraphicsPipelineState* d = (const SdkD3D12GraphicsPipelineState*)desc;
    D12PsoImpl* p =
        pso_alloc_from_desc(d->InputLayout.pInputElementDescs, d->InputLayout.NumElements, d->PrimitiveTopologyType);
    if (!p)
        return DX_E_OUTOFMEMORY;
    d12child_attach(p, self);
    if (!pso_attach_shader(d->VS.pShaderBytecode, d->VS.BytecodeLength, &p->vs_bytecode, &p->vs_len, &p->vs_prog) ||
        !pso_attach_shader(d->PS.pShaderBytecode, d->PS.BytecodeLength, &p->ps_bytecode, &p->ps_len, &p->ps_prog))
    {
        (void)pso_Release(p);
        return DX_E_OUTOFMEMORY;
    }
    const SdkD3D12RenderTargetBlend* rt = &d->BlendState.RenderTarget[0];
    p->blend.enable = rt->BlendEnable ? 1 : 0;
    /* Zero is not a D3D12_BLEND value: keep the default of an unset field. */
    if (rt->SrcBlend)
        p->blend.src_blend = rt->SrcBlend;
    if (rt->DestBlend)
        p->blend.dst_blend = rt->DestBlend;
    if (rt->BlendOp)
        p->blend.blend_op = rt->BlendOp;
    if (rt->SrcBlendAlpha)
        p->blend.src_blend_alpha = rt->SrcBlendAlpha;
    if (rt->DestBlendAlpha)
        p->blend.dst_blend_alpha = rt->DestBlendAlpha;
    if (rt->BlendOpAlpha)
        p->blend.blend_op_alpha = rt->BlendOpAlpha;
    /* 0 is a real mask here: a depth-only pass writes no colour. */
    p->blend.write_mask = rt->RenderTargetWriteMask;
    p->blend.write_mask_explicit = 1;
    /* The rasteriser takes clockwise triangles for front faces: with
     * counter-clockwise fronts, culling "back" removes the clockwise ones. */
    const UINT cull = d->RasterizerState.CullMode;
    const int ccw = d->RasterizerState.FrontCounterClockwise != 0;
    if (cull == 3u)
        p->cull_mode = ccw ? 2 : 1;
    else if (cull == 2u)
        p->cull_mode = ccw ? 1 : 2;
    const SdkD3D12DepthStencil* ds = &d->DepthStencilState;
    p->depth.enable = ds->DepthEnable ? 1 : 0;
    p->depth.write_enable = ds->DepthWriteMask ? 1 : 0;
    if (ds->DepthFunc >= DXR_CMP_NEVER && ds->DepthFunc <= DXR_CMP_ALWAYS)
        p->depth.func = ds->DepthFunc;
    *out = p;
    return DX_S_OK;
}

static HRESULT d12dev_CreateComputePipelineState(D12DeviceImpl* self, const void* desc, REFIID riid, void** out)
{
    (void)desc;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    /* No compute-shader path in v0; hand out a topology-undef PSO so
     * Release / Reset don't crash. */
    D12PsoImpl* p = pso_alloc_from_desc(NULL, 0, 0);
    if (!p)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = d12child_attach(p, self);
    return DX_S_OK;
}

static void* g_d12dev_vtbl[DEV12_VTBL_SLOTS];
static void d12dev_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    for (int i = 0; i < DEV12_VTBL_SLOTS; ++i)
        g_d12dev_vtbl[i] = DX_HSTUB;
    g_d12dev_vtbl[0] = (void*)d12dev_QueryInterface;
    g_d12dev_vtbl[1] = (void*)d12dev_AddRef;
    g_d12dev_vtbl[2] = (void*)d12dev_Release;
    /* Canonical ID3D12Device vtable layout (Win SDK d3d12.h):
     *   3..6  ID3D12Object (GetPrivateData, SetPrivateData,
     *         SetPrivateDataInterface, SetName)
     *   7     GetNodeCount
     *   8     CreateCommandQueue
     *   9     CreateCommandAllocator
     *   10    CreateGraphicsPipelineState
     *   11    CreateComputePipelineState
     *   12    CreateCommandList
     *   13    CheckFeatureSupport
     *   14    CreateDescriptorHeap
     *   15    GetDescriptorHandleIncrementSize
     *   16    CreateRootSignature
     *   17..19 CreateConstantBufferView / SRV / UAV
     *   20    CreateRenderTargetView
     *   21    CreateDepthStencilView
     *   22    CreateSampler
     *   23..26 CopyDescriptors{,Simple} / GetResourceAllocationInfo /
     *         GetCustomHeapProperties
     *   27    CreateCommittedResource
     *   28..35 CreateHeap / CreatePlacedResource / CreateReservedResource /
     *         CreateSharedHandle / OpenSharedHandle{,ByName} / MakeResident /
     *         Evict
     *   36    CreateFence
     *   37    GetDeviceRemovedReason
     *   38..43 GetCopyableFootprints / CreateQueryHeap /
     *         SetStablePowerState / CreateCommandSignature /
     *         GetResourceTiling / GetAdapterLuid
     *
     * Earlier revisions of this DLL had drifted-by-N slot numbers;
     * fixed here so a real Win32 PE compiled against d3d12.h works. */
    g_d12dev_vtbl[7] = (void*)d12dev_GetNodeCount;
    g_d12dev_vtbl[8] = (void*)d12dev_CreateCommandQueue;
    g_d12dev_vtbl[9] = (void*)d12dev_CreateCommandAllocator;
    g_d12dev_vtbl[10] = (void*)d12dev_CreateGraphicsPipelineState;
    g_d12dev_vtbl[11] = (void*)d12dev_CreateComputePipelineState;
    g_d12dev_vtbl[12] = (void*)d12dev_CreateCommandList;
    g_d12dev_vtbl[13] = (void*)d12dev_CheckFeatureSupport;
    g_d12dev_vtbl[14] = (void*)d12dev_CreateDescriptorHeap;
    g_d12dev_vtbl[15] = (void*)d12dev_GetDescriptorHandleIncrementSize;
    g_d12dev_vtbl[16] = (void*)d12dev_CreateRootSignature;
    g_d12dev_vtbl[18] = (void*)d12dev_CreateRenderTargetView; /* CreateShaderResourceView: store res in slot */
    g_d12dev_vtbl[20] = (void*)d12dev_CreateRenderTargetView;
    g_d12dev_vtbl[21] = (void*)d12dev_CreateRenderTargetView; /* CreateDepthStencilView: store res in slot */
    g_d12dev_vtbl[27] = (void*)d12dev_CreateCommittedResource;
    g_d12dev_vtbl[36] = (void*)d12dev_CreateFence;
    g_d12dev_vtbl[37] = (void*)d12dev_GetDeviceRemovedReason;
    d12once_leave(&g_once);
}

static D12DeviceImpl* d12dev_alloc(void)
{
    d12dev_init_vtbl_once();
    D12DeviceImpl* d = (D12DeviceImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_d12dev_vtbl;
    d->refcount = 1;
    return d;
}

/* ---------------------------------------------------------------- *
 * ID3D12Debug — IUnknown(3) + EnableDebugLayer(1). 4 slots.        *
 * ---------------------------------------------------------------- */

#define DBG_VTBL_SLOTS 4
typedef struct D12DebugImpl
{
    void* const* lpVtbl;
    ULONG refcount;
} D12DebugImpl;

static HRESULT dbg_QueryInterface(D12DebugImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D12Debug))
    {
        d12ref_inc(&self->refcount);
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dbg_AddRef(D12DebugImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG dbg_Release(D12DebugImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        dx_heap_free(self);
    }
    return left;
}
static void dbg_EnableDebugLayer(D12DebugImpl* self)
{
    (void)self;
}

static void* g_dbg_vtbl[DBG_VTBL_SLOTS];
static void dbg_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    g_dbg_vtbl[0] = (void*)dbg_QueryInterface;
    g_dbg_vtbl[1] = (void*)dbg_AddRef;
    g_dbg_vtbl[2] = (void*)dbg_Release;
    g_dbg_vtbl[3] = (void*)dbg_EnableDebugLayer;
    d12once_leave(&g_once);
}

/* ---------------------------------------------------------------- *
 * Exported entry points                                            *
 * ---------------------------------------------------------------- */

__declspec(dllexport) HRESULT D3D12CreateDevice(void* adapter, UINT min_feature_level, REFIID riid, void** device)
{
    (void)adapter;
    (void)min_feature_level;
    (void)riid;
    dx_gfx_trace(2);
    if (!device)
        return DX_E_POINTER;
    D12DeviceImpl* d = d12dev_alloc();
    if (!d)
    {
        *device = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *device = d;
    return DX_S_OK;
}

__declspec(dllexport) HRESULT D3D12GetDebugInterface(REFIID riid, void** dbg)
{
    (void)riid;
    dbg_init_vtbl_once();
    if (!dbg)
        return DX_E_POINTER;
    D12DebugImpl* d = (D12DebugImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
    {
        *dbg = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_dbg_vtbl;
    d->refcount = 1;
    *dbg = d;
    return DX_S_OK;
}

/* SerializeRootSignature: produce a tiny opaque blob the caller
 * passes to CreateRootSignature later. We use an ID3DBlob-shaped
 * vtable: GetBufferPointer / GetBufferSize. */
typedef struct DxBlobImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    SIZE_T size;
    BYTE data[1];
} DxBlobImpl;

static HRESULT blob_QueryInterface(DxBlobImpl* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    d12ref_inc(&self->refcount);
    *out = self;
    return DX_S_OK;
}
static ULONG blob_AddRef(DxBlobImpl* self)
{
    return d12ref_inc(&self->refcount);
}
static ULONG blob_Release(DxBlobImpl* self)
{
    const ULONG left = d12ref_dec(&self->refcount);
    if (left == 0)
    {
        dx_heap_free(self);
    }
    return left;
}
static void* blob_GetBufferPointer(DxBlobImpl* self)
{
    return self ? self->data : NULL;
}
static SIZE_T blob_GetBufferSize(DxBlobImpl* self)
{
    return self ? self->size : 0;
}

static void* g_blob_vtbl[5];
static void blob_init_vtbl_once(void)
{
    static int g_once = 0;
    if (!d12once_enter(&g_once))
        return;
    g_blob_vtbl[0] = (void*)blob_QueryInterface;
    g_blob_vtbl[1] = (void*)blob_AddRef;
    g_blob_vtbl[2] = (void*)blob_Release;
    g_blob_vtbl[3] = (void*)blob_GetBufferPointer;
    g_blob_vtbl[4] = (void*)blob_GetBufferSize;
    d12once_leave(&g_once);
}

__declspec(dllexport) HRESULT D3D12SerializeRootSignature(const void* root_sig, UINT version, void** blob,
                                                          void** err_blob)
{
    (void)root_sig;
    (void)version;
    blob_init_vtbl_once();
    if (err_blob)
        *err_blob = NULL;
    if (!blob)
        return DX_E_POINTER;
    /* 8-byte placeholder body — enough for any caller that only
     * passes the blob back to CreateRootSignature. */
    DxBlobImpl* b = (DxBlobImpl*)dx_heap_alloc(sizeof(DxBlobImpl) + 8);
    if (!b)
    {
        *blob = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(b, sizeof(*b) + 8);
    b->lpVtbl = g_blob_vtbl;
    b->refcount = 1;
    b->size = 8;
    *blob = b;
    return DX_S_OK;
}

/* Non-Win32 introspection helper: read back an ID3D12Resource's
 * current_state. Used by the dx_demo to verify ResourceBarrier
 * actually updates the field. Callers must hold a reference to
 * the resource for the duration of the call. Returns 0xFFFFFFFF
 * if the pointer doesn't look like one of our resources. */
__declspec(dllexport) UINT DuetOS_D3D12_PeekResourceState(void* resource)
{
    if (!resource)
        return 0xFFFFFFFFu;
    D12ResImpl* r = (D12ResImpl*)resource;
    if (r->lpVtbl != g_res_vtbl)
        return 0xFFFFFFFFu;
    return r->current_state;
}

/* Non-Win32 introspection helper: read back the count of TRANSITION
 * barriers a command list has seen whose StateBefore did not match
 * the resource's recorded current_state. Used by the dx_demo to
 * verify the validation fires on a deliberate mismatch and stays at
 * zero on a clean transition. Returns 0xFFFFFFFF if the pointer
 * doesn't look like one of our command lists. */
__declspec(dllexport) UINT DuetOS_D3D12_PeekBarrierMismatchCount(void* list)
{
    if (!list)
        return 0xFFFFFFFFu;
    D12ListImpl* l = (D12ListImpl*)list;
    if (l->lpVtbl != g_list_vtbl)
        return 0xFFFFFFFFu;
    return l->barrier_mismatch_count;
}

#if defined(__clang__)
#pragma clang attribute pop
#endif
