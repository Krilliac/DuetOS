// tests/host/test_d3d11_d2d_gl_wave25.cpp
//
// Hosted unit tests for Wave 25 Track 11:
//   - userland/libs/d3d11/d3d11.c (D3D11On12CreateDevice interop closure + stencil/blend/scissor)
//   - userland/libs/dx_raster.h (depth/stencil comparison & ops, blend equations, 2D texture sampling)
//   - userland/libs/dx_dxbc_vm.h (dp2/dp3/dp4/mad/sqrt/rsq/discard/sample_l + NaN/div0 guards)
//   - userland/libs/opengl32/opengl32.c (stencil test/ops/mask/clear, depth modes, scissor, texparam, CopyTexSubImage2D)
//   - kernel/subsystems/graphics/d2d_dwrite.{h,cpp} & d2d_bridge.{h,cpp}
//     (pure 16.16 radial gradient brush, bounded clip-rect stack, adaptive Bezier flattening,
//      DirectWrite tab-stop alignment & ellipsis trimming metrics)

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "gl_host_threads.h"
#include "subsystems/graphics/d2d_bridge.h"
#include "subsystems/graphics/d2d_dwrite.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>

// ------------------------------------------------------------------
// Isolated host namespace wrapping userland/libs/d3d11/d3d11.c
// ------------------------------------------------------------------

namespace d3d11_host
{

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef unsigned long long UINT64;
typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef long LONG;
typedef int INT;
typedef int BOOL;
typedef unsigned long HRESULT;
typedef unsigned long long SIZE_T;
typedef long long SSIZE_T;
typedef void* HWND;
typedef void* HANDLE;
typedef void* HMODULE;
typedef unsigned long long ULONGLONG;
typedef long long LONGLONG;
typedef unsigned int UINT32;
typedef unsigned long long UINT64_T;

#define DX_S_OK ((HRESULT)0x00000000UL)
#define DX_S_FALSE ((HRESULT)0x00000001UL)
#define DX_E_FAIL ((HRESULT)0x80004005UL)
#define DX_E_NOTIMPL ((HRESULT)0x80004001UL)
#define DX_E_NOINTERFACE ((HRESULT)0x80004002UL)
#define DX_E_POINTER ((HRESULT)0x80004003UL)
#define DX_E_INVALIDARG ((HRESULT)0x80070057UL)
#define DX_E_OUTOFMEMORY ((HRESULT)0x8007000EUL)
#define DXGI_ERROR_NOT_FOUND ((HRESULT)0x887A0002UL)
#define DXGI_ERROR_INVALID_CALL ((HRESULT)0x887A0001UL)

typedef struct DxGuid
{
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} DxGuid;

typedef const DxGuid* REFIID;

typedef struct DxRect
{
    LONG left, top, right, bottom;
} DxRect;

#define DX_NO_BUILTIN

[[maybe_unused]] static inline void dx_memzero(void* p, SIZE_T n)
{
    if (n > 0u)
        ::std::memset(p, 0, static_cast<size_t>(n));
}
[[maybe_unused]] static inline void dx_memset(void* p, int v, SIZE_T n)
{
    if (n > 0u)
        ::std::memset(p, v, static_cast<size_t>(n));
}
[[maybe_unused]] static inline void dx_memcpy(void* dst, const void* src, SIZE_T n)
{
    if (n > 0u)
        ::std::memcpy(dst, src, static_cast<size_t>(n));
}
[[maybe_unused]] static inline int dx_guid_eq(const DxGuid* a, const DxGuid* b)
{
    if (!a || !b)
        return 0;
    return ::std::memcmp(a, b, sizeof(DxGuid)) == 0;
}
[[maybe_unused]] static inline void* dx_heap_alloc(SIZE_T n)
{
    return ::std::malloc(n ? static_cast<size_t>(n) : 1u);
}
[[maybe_unused]] static inline void dx_heap_free(void* p)
{
    ::std::free(p);
}
[[maybe_unused]] static inline void dx_dbg(const char* s)
{
    (void)s;
}
[[maybe_unused]] static inline void dx_gfx_trace(int kind)
{
    (void)kind;
}
[[maybe_unused]] static inline int dx_win_get_rect(HWND hwnd, DxRect* out)
{
    (void)hwnd;
    (void)out;
    return 0;
}

static const DxGuid kIID_IUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

[[maybe_unused]] static HRESULT dx_stub_hresult(void* self)
{
    (void)self;
    return DX_S_OK;
}
[[maybe_unused]] static unsigned int dx_stub_uint(void* self)
{
    (void)self;
    return 0u;
}
[[maybe_unused]] static void dx_stub_void(void* self)
{
    (void)self;
}

#define DX_HSTUB ((void*)dx_stub_hresult)
#define DX_USTUB ((void*)dx_stub_uint)
#define DX_VSTUB ((void*)dx_stub_void)

#define DX_BB_MAGIC 0x44584242u
#define DX_TEX2D_BRIDGE_MAGIC 0x44585432u

typedef struct DxBackBuffer
{
    UINT width;
    UINT height;
    UINT pitch_bytes;
    UINT buffer_bytes;
    BYTE* pixels;
    HWND hwnd;
    DWORD magic;
    UINT depth_count;
    float* depth;
    BYTE pixels_valloc;
    BYTE depth_valloc;
} DxBackBuffer;

typedef struct DxTex2DBridge
{
    const void* lpVtbl;
    ULONG refcount;
    DWORD magic;
    UINT format;
    DxBackBuffer* bb;
    void* owner_sc;
} DxTex2DBridge;

[[maybe_unused]] static inline DxBackBuffer* dx_bb_create(HWND hwnd, UINT w, UINT h)
{
    if (w == 0u || h == 0u)
        return nullptr;
    DxBackBuffer* bb = static_cast<DxBackBuffer*>(dx_heap_alloc(sizeof(DxBackBuffer)));
    if (!bb)
        return nullptr;
    dx_memzero(bb, sizeof(DxBackBuffer));
    bb->width = w;
    bb->height = h;
    bb->pitch_bytes = w * 4u;
    bb->buffer_bytes = w * h * 4u;
    bb->pixels = static_cast<BYTE*>(dx_heap_alloc(bb->buffer_bytes));
    if (!bb->pixels)
    {
        dx_heap_free(bb);
        return nullptr;
    }
    dx_memzero(bb->pixels, bb->buffer_bytes);
    bb->hwnd = hwnd;
    bb->magic = DX_BB_MAGIC;
    return bb;
}

[[maybe_unused]] static inline int dx_bb_ensure_depth(DxBackBuffer* bb)
{
    if (!bb || bb->width == 0u || bb->height == 0u)
        return 0;
    UINT count = bb->width * bb->height;
    if (bb->depth && bb->depth_count == count)
        return 1;
    if (bb->depth)
        dx_heap_free(bb->depth);
    bb->depth = static_cast<float*>(dx_heap_alloc(static_cast<SIZE_T>(count) * sizeof(float)));
    if (!bb->depth)
    {
        bb->depth_count = 0u;
        return 0;
    }
    bb->depth_count = count;
    for (UINT i = 0u; i < count; ++i)
        bb->depth[i] = 1.0f;
    return 1;
}

[[maybe_unused]] static inline void dx_bb_clear_rgba(DxBackBuffer* bb, float r, float g, float b, float a)
{
    if (!bb || !bb->pixels)
        return;
    auto clamp01 = [](float v) -> float { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); };
    BYTE br = static_cast<BYTE>(clamp01(r) * 255.0f);
    BYTE bg = static_cast<BYTE>(clamp01(g) * 255.0f);
    BYTE bb_ = static_cast<BYTE>(clamp01(b) * 255.0f);
    BYTE ba = static_cast<BYTE>(clamp01(a) * 255.0f);
    DWORD packed = (static_cast<DWORD>(ba) << 24) | (static_cast<DWORD>(br) << 16) | (static_cast<DWORD>(bg) << 8) |
                   static_cast<DWORD>(bb_);
    DWORD* p = reinterpret_cast<DWORD*>(bb->pixels);
    UINT count = bb->width * bb->height;
    for (UINT i = 0u; i < count; ++i)
        p[i] = packed;
}

[[maybe_unused]] static inline void dx_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    if (bb->depth)
        dx_heap_free(bb->depth);
    if (bb->pixels)
        dx_heap_free(bb->pixels);
    dx_heap_free(bb);
}

[[maybe_unused]] static inline int dx_bb_present(const DxBackBuffer* bb)
{
    return (bb && bb->pixels) ? 1 : 0;
}

#define DUETOS_DX_SHARED_H 1
#define DUETOS_D3D11_HOST_SHIM 1

#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(attributes)
#define __declspec(x)
#pragma warning(push)
#pragma warning(disable : 4100 4127 4244 4305 4456 4457)
#else
#define __declspec(x)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#endif

#include "../../userland/libs/d3d11/d3d11.c"

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#undef __attribute__
#undef __declspec
#else
#pragma GCC diagnostic pop
#undef __declspec
#endif

#undef DUETOS_D3D11_HOST_SHIM
#undef DUETOS_DX_SHARED_H
#undef DX_HSTUB
#undef DX_USTUB
#undef DX_VSTUB
#undef DX_NO_BUILTIN

} // namespace d3d11_host

// ------------------------------------------------------------------
// Isolated host namespace wrapping userland/libs/opengl32/opengl32.c
// ------------------------------------------------------------------

namespace gl_host
{

static void* gl_valloc(unsigned long long bytes)
{
    return ::std::malloc(bytes ? static_cast<size_t>(bytes) : 1u);
}

static void gl_vfree(void* p)
{
    ::std::free(p);
}

static int gl_get_client_size(void* hwnd, int* out_w, int* out_h)
{
    (void)hwnd;
    if (out_w)
        *out_w = 64;
    if (out_h)
        *out_h = 64;
    return 1;
}

static void gl_present_client(void* target, int w, int h, const unsigned int* pixels)
{
    (void)target;
    (void)w;
    (void)h;
    (void)pixels;
}

#define DUETOS_OPENGL32_HOST_SHIM 1

#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(attributes)
#define __declspec(x)
#pragma warning(push)
#pragma warning(disable : 4100 4127 4244 4305 4456 4457)
#else
#define __declspec(x)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#endif

#include "../../userland/libs/opengl32/opengl32.c"

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#undef __attribute__
#undef __declspec
#else
#pragma GCC diagnostic pop
#undef __declspec
#endif

#undef DUETOS_OPENGL32_HOST_SHIM

} // namespace gl_host

// ------------------------------------------------------------------
// Shared helpers & D3D11 descriptor layouts
// ------------------------------------------------------------------

static int px_r(uint32_t bgra)
{
    return static_cast<int>((bgra >> 16) & 0xFFu);
}
static int px_g(uint32_t bgra)
{
    return static_cast<int>((bgra >> 8) & 0xFFu);
}
static int px_b(uint32_t bgra)
{
    return static_cast<int>(bgra & 0xFFu);
}
static int px_a(uint32_t bgra)
{
    return static_cast<int>((bgra >> 24) & 0xFFu);
}
static bool near_u8(int a, int b, int tol = 4)
{
    int d = a - b;
    return d >= -tol && d <= tol;
}
static bool near_f(float a, float b, float tol = 1e-3f)
{
    float d = a - b;
    return std::isfinite(a) && d >= -tol && d <= tol;
}
static uint32_t f2bits(float f)
{
    uint32_t u = 0u;
    std::memcpy(&u, &f, 4u);
    return u;
}

struct D11BufferDesc
{
    uint32_t byte_width;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access;
    uint32_t misc_flags;
    uint32_t struct_stride;
};

struct D11SubresourceData
{
    const void* sys_mem;
    uint32_t row_pitch;
    uint32_t slice_pitch;
};

struct D11Texture2DDesc
{
    uint32_t width;
    uint32_t height;
    uint32_t mip_levels;
    uint32_t array_size;
    uint32_t format;
    uint32_t sample_count;
    uint32_t sample_quality;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access;
    uint32_t misc_flags;
};

struct D11InputElementDesc
{
    const char* semantic_name;
    uint32_t semantic_index;
    uint32_t format;
    uint32_t input_slot;
    uint32_t aligned_offset;
    uint32_t input_slot_class;
    uint32_t step_rate;
};

struct D11Viewport
{
    float top_left_x;
    float top_left_y;
    float width;
    float height;
    float min_depth;
    float max_depth;
};

struct D11MappedSubresource
{
    void* data;
    uint32_t row_pitch;
    uint32_t depth_pitch;
};

struct D11DepthStencilOpDesc
{
    uint32_t fail_op;
    uint32_t depth_fail_op;
    uint32_t pass_op;
    uint32_t func;
};

struct D11DepthStencilDesc
{
    int32_t depth_enable;
    uint32_t depth_write_mask;
    uint32_t depth_func;
    int32_t stencil_enable;
    uint8_t stencil_read_mask;
    uint8_t stencil_write_mask;
    uint8_t pad[2];
    D11DepthStencilOpDesc front_face;
    D11DepthStencilOpDesc back_face;
};

struct D11RenderTargetBlendDesc
{
    int32_t blend_enable;
    uint32_t src_blend;
    uint32_t dst_blend;
    uint32_t blend_op;
    uint32_t src_blend_alpha;
    uint32_t dst_blend_alpha;
    uint32_t blend_op_alpha;
    uint8_t write_mask;
    uint8_t pad[3];
};

struct D11BlendDesc
{
    int32_t alpha_to_coverage;
    int32_t independent_blend;
    D11RenderTargetBlendDesc rt[8];
};

struct D11Vert
{
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
};

// The IUnknown calls below are type-erased, as in COM: the caller holds only an
// interface pointer, while d3d11.c declares each QueryInterface / AddRef /
// Release with its own implementation struct as This. -fsanitize=function
// rejects that by design, so it is off for these helpers only (a clang-only
// check; GCC has no such sanitizer). Every other vtable call stays checked.
#if defined(__clang__)
#define COM_ERASED_CALL __attribute__((no_sanitize("function")))
#else
#define COM_ERASED_CALL
#endif

namespace d11call
{

using namespace d3d11_host;

template <typename Fn> static inline Fn vtbl_fn(void* obj, size_t slot)
{
    const uint8_t* vtbl = nullptr;
    ::std::memcpy(&vtbl, obj, sizeof(vtbl));
    Fn fn = nullptr;
    static_assert(sizeof(fn) == sizeof(void*));
    ::std::memcpy(&fn, vtbl + slot * sizeof(void*), sizeof(fn));
    return fn;
}

COM_ERASED_CALL
static inline HRESULT qi(void* obj, REFIID riid, void** out)
{
    using Fn = HRESULT (*)(void*, REFIID, void**);
    return vtbl_fn<Fn>(obj, 0u)(obj, riid, out);
}

COM_ERASED_CALL
static inline ULONG add_ref(void* obj)
{
    using Fn = ULONG (*)(void*);
    return vtbl_fn<Fn>(obj, 1u)(obj);
}

COM_ERASED_CALL
static inline ULONG release(void* obj)
{
    if (!obj)
        return 0u;
    using Fn = ULONG (*)(void*);
    return vtbl_fn<Fn>(obj, 2u)(obj);
}

static inline HRESULT create_buffer(void* dev, const D11BufferDesc* desc, const D11SubresourceData* init, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, const void*, void**);
    return vtbl_fn<Fn>(dev, 3u)(static_cast<ID3D11DeviceImpl*>(dev), desc, init, out);
}

static inline HRESULT create_texture2d(void* dev, const D11Texture2DDesc* desc, const D11SubresourceData* init,
                                       void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, const void*, void**);
    return vtbl_fn<Fn>(dev, 5u)(static_cast<ID3D11DeviceImpl*>(dev), desc, init, out);
}

static inline HRESULT create_rtv(void* dev, void* res, const void* desc, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, void*, const void*, void**);
    return vtbl_fn<Fn>(dev, 9u)(static_cast<ID3D11DeviceImpl*>(dev), res, desc, out);
}

static inline HRESULT create_dsv(void* dev, void* res, const void* desc, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, void*, const void*, void**);
    return vtbl_fn<Fn>(dev, 10u)(static_cast<ID3D11DeviceImpl*>(dev), res, desc, out);
}

static inline HRESULT create_input_layout(void* dev, const D11InputElementDesc* descs, UINT n, const void* bc,
                                          SIZE_T bc_len, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, UINT, const void*, SIZE_T, void**);
    return vtbl_fn<Fn>(dev, 11u)(static_cast<ID3D11DeviceImpl*>(dev), descs, n, bc, bc_len, out);
}

static inline HRESULT create_blend_state(void* dev, const D11BlendDesc* desc, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, void**);
    return vtbl_fn<Fn>(dev, 20u)(static_cast<ID3D11DeviceImpl*>(dev), desc, out);
}

static inline HRESULT create_dss(void* dev, const D11DepthStencilDesc* desc, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, void**);
    return vtbl_fn<Fn>(dev, 21u)(static_cast<ID3D11DeviceImpl*>(dev), desc, out);
}

static inline UINT get_feature_level(void* dev)
{
    using Fn = UINT (*)(ID3D11DeviceImpl*);
    return vtbl_fn<Fn>(dev, 37u)(static_cast<ID3D11DeviceImpl*>(dev));
}

static inline void state_get_desc(void* state, void* out_desc)
{
    using Fn = void (*)(ID3D11StateImpl*, void*);
    vtbl_fn<Fn>(state, 7u)(static_cast<ID3D11StateImpl*>(state), out_desc);
}

static inline HRESULT on12_create_wrapped(void* on12, void* res12, void** out)
{
    using Fn = HRESULT (*)(D11DxgiObj*, void*, const void*, UINT, UINT, REFIID, void**);
    return vtbl_fn<Fn>(on12, 3u)(static_cast<D11DxgiObj*>(on12), res12, nullptr, 0u, 0u, &kIID_ID3D11Texture2D, out);
}

static inline void draw(void* ctx, UINT count, UINT start)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT);
    vtbl_fn<Fn>(ctx, 13u)(static_cast<ID3D11ContextImpl*>(ctx), count, start);
}

static inline HRESULT map(void* ctx, void* res, UINT map_type, D11MappedSubresource* out)
{
    using Fn = HRESULT (*)(ID3D11ContextImpl*, void*, UINT, UINT, UINT, void*);
    return vtbl_fn<Fn>(ctx, 14u)(static_cast<ID3D11ContextImpl*>(ctx), res, 0u, map_type, 0u, out);
}

static inline void unmap(void* ctx, void* res)
{
    using Fn = void (*)(ID3D11ContextImpl*, void*, UINT);
    vtbl_fn<Fn>(ctx, 15u)(static_cast<ID3D11ContextImpl*>(ctx), res, 0u);
}

static inline void ia_set_il(void* ctx, void* il)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11InputLayoutImpl*);
    vtbl_fn<Fn>(ctx, 17u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11InputLayoutImpl*>(il));
}

static inline void ia_set_vb(void* ctx, UINT slot, void* vb, UINT stride, UINT offset)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT, ID3D11BufferImpl* const*, const UINT*, const UINT*);
    ID3D11BufferImpl* bufs[1] = {static_cast<ID3D11BufferImpl*>(vb)};
    vtbl_fn<Fn>(ctx, 18u)(static_cast<ID3D11ContextImpl*>(ctx), slot, 1u, bufs, &stride, &offset);
}

static inline void ia_set_topo(void* ctx, UINT topo)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT);
    vtbl_fn<Fn>(ctx, 24u)(static_cast<ID3D11ContextImpl*>(ctx), topo);
}

static inline void om_set_rt(void* ctx, UINT n, void* const* rtvs, void* dsv)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, ID3D11RTVImpl* const*, void*);
    ID3D11RTVImpl* typed[8] = {};
    for (UINT i = 0u; i < n && i < 8u; ++i)
        typed[i] = static_cast<ID3D11RTVImpl*>(rtvs[i]);
    vtbl_fn<Fn>(ctx, 33u)(static_cast<ID3D11ContextImpl*>(ctx), n, typed, dsv);
}

static inline void om_set_blend(void* ctx, void* bs, const float factor[4] = nullptr)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11StateImpl*, const float*, UINT);
    vtbl_fn<Fn>(ctx, 35u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11StateImpl*>(bs), factor, 0xFFFFFFFFu);
}

static inline void om_set_dss(void* ctx, void* dss, UINT ref)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11StateImpl*, UINT);
    vtbl_fn<Fn>(ctx, 36u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11StateImpl*>(dss), ref);
}

static inline void rs_set_vp(void* ctx, const D11Viewport* vp)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, const void*);
    vtbl_fn<Fn>(ctx, 44u)(static_cast<ID3D11ContextImpl*>(ctx), 1u, vp);
}

static inline void update_subresource(void* ctx, void* res, const void* src, UINT row_pitch)
{
    using Fn = void (*)(ID3D11ContextImpl*, void*, UINT, const void*, const void*, UINT, UINT);
    vtbl_fn<Fn>(ctx, 48u)(static_cast<ID3D11ContextImpl*>(ctx), res, 0u, nullptr, src, row_pitch, 0u);
}

static inline void clear_rtv(void* ctx, void* rtv, const float color[4])
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11RTVImpl*, const float*);
    vtbl_fn<Fn>(ctx, 50u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11RTVImpl*>(rtv), color);
}

static inline void clear_dsv(void* ctx, void* dsv, UINT flags, float depth, BYTE stencil)
{
    using Fn = void (*)(ID3D11ContextImpl*, void*, UINT, float, BYTE);
    vtbl_fn<Fn>(ctx, 53u)(static_cast<ID3D11ContextImpl*>(ctx), dsv, flags, depth, stencil);
}

} // namespace d11call

static std::vector<uint8_t> build_dxbc(const std::vector<uint32_t>& words)
{
    using d3d11_host::BYTE;
    using d3d11_host::UINT;
    const uint32_t data_bytes = static_cast<uint32_t>(words.size() * 4u);
    const uint32_t chunk_off = 36u;
    const uint32_t total = chunk_off + 8u + data_bytes;
    std::vector<uint8_t> buf(total, 0u);
    auto put32 = [&](size_t off, uint32_t v)
    {
        buf[off + 0] = static_cast<uint8_t>(v & 0xFFu);
        buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    };
    buf[0] = 'D';
    buf[1] = 'X';
    buf[2] = 'B';
    buf[3] = 'C';
    put32(20u, 1u);
    put32(24u, total);
    put32(28u, 1u);
    put32(32u, chunk_off);
    put32(chunk_off + 0u, DXBC_CHUNK_SHEX);
    put32(chunk_off + 4u, data_bytes);
    for (size_t i = 0; i < words.size(); ++i)
        put32(chunk_off + 8u + i * 4u, words[i]);
    return buf;
}

static uint32_t d11_read_pixel(void* ctx, void* rt_tex, uint32_t x, uint32_t y)
{
    using d3d11_host::HRESULT;
    D11MappedSubresource mapped = {};
    if (d11call::map(ctx, rt_tex, 1u, &mapped) != DX_S_OK || !mapped.data)
        return 0u;
    const uint8_t* row = static_cast<const uint8_t*>(mapped.data) + static_cast<size_t>(y) * mapped.row_pitch;
    uint32_t px = 0u;
    std::memcpy(&px, row + static_cast<size_t>(x) * 4u, 4u);
    d11call::unmap(ctx, rt_tex);
    return px;
}

static void* d11_create_standard_il(void* dev)
{
    static const D11InputElementDesc kElems[3] = {
        {"POSITION", 0u, 2u, 0u, 0u, 0u, 0u},
        {"COLOR", 0u, 2u, 0u, 16u, 0u, 0u},
        {"TEXCOORD", 0u, 16u, 0u, 32u, 0u, 0u},
    };
    void* il = nullptr;
    (void)d11call::create_input_layout(dev, kElems, 3u, nullptr, 0u, &il);
    return il;
}

// ------------------------------------------------------------------
// Test 1: D3D11On12CreateDevice validation, interop QI & lifecycle
// ------------------------------------------------------------------

static int test_d3d11_on12_factory_and_lifecycle()
{
    using namespace d3d11_host;
    int fake_d3d12_dev = 0x12D3D12;
    int fake_queue = 0x1200001;
    void* queues_good[1] = {&fake_queue};
    void* queues_bad[2] = {&fake_queue, nullptr};
    void* dev = reinterpret_cast<void*>(static_cast<uintptr_t>(0x1));
    void* ctx = reinterpret_cast<void*>(static_cast<uintptr_t>(0x1));
    UINT chosen_fl = 0xDEADBEEFu;

    // 1. Null pDevice -> E_INVALIDARG and all outputs zeroed.
    EXPECT_EQ(D3D11On12CreateDevice(nullptr, 0u, nullptr, 0u, nullptr, 0u, 0u, &dev, &ctx, &chosen_fl),
              DX_E_INVALIDARG);
    EXPECT_EQ(dev, nullptr);
    EXPECT_EQ(ctx, nullptr);
    EXPECT_EQ(chosen_fl, 0u);

    // 2. Nonzero NumQueues with null ppCommandQueues -> E_INVALIDARG.
    EXPECT_EQ(D3D11On12CreateDevice(&fake_d3d12_dev, 0u, nullptr, 0u, nullptr, 1u, 0u, &dev, &ctx, &chosen_fl),
              DX_E_INVALIDARG);

    // 3. Queue array containing a null entry -> E_INVALIDARG.
    EXPECT_EQ(D3D11On12CreateDevice(&fake_d3d12_dev, 0u, nullptr, 0u, queues_bad, 2u, 0u, &dev, &ctx, &chosen_fl),
              DX_E_INVALIDARG);

    // 4. FeatureLevels > 0 with null pFeatureLevels -> E_INVALIDARG.
    EXPECT_EQ(D3D11On12CreateDevice(&fake_d3d12_dev, 0u, nullptr, 2u, queues_good, 1u, 0u, &dev, &ctx, &chosen_fl),
              DX_E_INVALIDARG);

    // 5. Unsupported-only feature levels -> E_INVALIDARG.
    const UINT bad_fls[1] = {0x1234u};
    EXPECT_EQ(D3D11On12CreateDevice(&fake_d3d12_dev, 0u, bad_fls, 1u, queues_good, 1u, 0u, &dev, &ctx, &chosen_fl),
              DX_E_INVALIDARG);

    // 6. Valid creation with feature level negotiation {unsupported, 11_1, 11_0} -> picks 11_1 (0xb100).
    const UINT req_fls[3] = {0x9999u, 0xb100u, 0xb000u};
    EXPECT_EQ(D3D11On12CreateDevice(&fake_d3d12_dev, 0x20u, req_fls, 3u, queues_good, 1u, 1u, &dev, &ctx, &chosen_fl),
              DX_S_OK);
    ASSERT_TRUE(dev != nullptr && ctx != nullptr);
    EXPECT_EQ(chosen_fl, 0xb100u);
    EXPECT_EQ(d11call::get_feature_level(dev), 0xb100u);

    // 7. QueryInterface for IID_ID3D11On12Device + wrapped resource + round-trip QI back to ID3D11Device.
    void* on12 = nullptr;
    EXPECT_EQ(d11call::qi(dev, &kIID_ID3D11On12Device, &on12), DX_S_OK);
    ASSERT_TRUE(on12 != nullptr);

    void* dev_back = nullptr;
    EXPECT_EQ(d11call::qi(on12, &kIID_ID3D11Device, &dev_back), DX_S_OK);
    EXPECT_EQ(dev_back, dev);
    EXPECT_EQ(d11call::release(dev_back), 2UL); // dev + on12 still hold refs

    int fake_res12 = 0x55AA;
    void* wrapped = nullptr;
    EXPECT_EQ(d11call::on12_create_wrapped(on12, nullptr, &wrapped), DX_E_INVALIDARG);
    EXPECT_EQ(d11call::on12_create_wrapped(on12, &fake_res12, &wrapped), DX_S_OK);
    ASSERT_TRUE(wrapped != nullptr);
    EXPECT_EQ(d11call::release(wrapped), 0UL);

    EXPECT_EQ(d11call::release(on12), 0UL);

    // 8. Verify AddRef / Release lifecycle on both device and immediate context.
    EXPECT_EQ(d11call::add_ref(dev), 2UL);
    EXPECT_EQ(d11call::release(dev), 1UL);
    EXPECT_EQ(d11call::add_ref(ctx), 3UL); // device->immediate + caller ctx + extra ref
    EXPECT_EQ(d11call::release(ctx), 2UL);
    EXPECT_EQ(d11call::release(dev), 0UL); // releases device's ref on ctx -> ctx refcount becomes 1
    EXPECT_EQ(d11call::release(ctx), 0UL);

    // 9. Context-only creation (ppDevice == nullptr, ppImmediateContext != nullptr) must not UAF.
    void* ctx_only = nullptr;
    EXPECT_EQ(D3D11On12CreateDevice(&fake_d3d12_dev, 0u, nullptr, 0u, nullptr, 0u, 0u, nullptr, &ctx_only, &chosen_fl),
              DX_S_OK);
    ASSERT_TRUE(ctx_only != nullptr);
    EXPECT_EQ(chosen_fl, 0xb000u);
    EXPECT_EQ(d11call::release(ctx_only), 0UL);

    return 0;
}

// ------------------------------------------------------------------
// Test 2: dx_raster & D3D11 stencil ops, blend equations & sampling
// ------------------------------------------------------------------

static int test_dx_raster_depth_stencil_blend_and_sampling()
{
    using namespace d3d11_host;

    // 1. Unit checks for dxr_stencil_compare & dxr_stencil_apply_op.
    EXPECT_EQ(dxr_stencil_compare(5u, 5u, 0xFFu, DXR_CMP_NEVER), 0);
    EXPECT_EQ(dxr_stencil_compare(4u, 5u, 0xFFu, DXR_CMP_LESS), 1);
    EXPECT_EQ(dxr_stencil_compare(5u, 5u, 0xFFu, DXR_CMP_EQUAL), 1);
    EXPECT_EQ(dxr_stencil_compare(5u, 5u, 0xFFu, DXR_CMP_LESS_EQUAL), 1);
    EXPECT_EQ(dxr_stencil_compare(6u, 5u, 0xFFu, DXR_CMP_GREATER), 1);
    EXPECT_EQ(dxr_stencil_compare(6u, 5u, 0xFFu, DXR_CMP_NOT_EQUAL), 1);
    EXPECT_EQ(dxr_stencil_compare(5u, 5u, 0xFFu, DXR_CMP_GREATER_EQUAL), 1);
    EXPECT_EQ(dxr_stencil_compare(0u, 9u, 0xFFu, DXR_CMP_ALWAYS), 1);
    // Read mask masks out high nibble: 0x15 & 0x0F == 0x25 & 0x0F.
    EXPECT_EQ(dxr_stencil_compare(0x15u, 0x25u, 0x0Fu, DXR_CMP_EQUAL), 1);

    EXPECT_EQ(dxr_stencil_apply_op(10u, 7u, DXR_STENCIL_OP_KEEP, 0xFFu), static_cast<BYTE>(10u));
    EXPECT_EQ(dxr_stencil_apply_op(10u, 7u, DXR_STENCIL_OP_ZERO, 0xFFu), static_cast<BYTE>(0u));
    EXPECT_EQ(dxr_stencil_apply_op(10u, 7u, DXR_STENCIL_OP_REPLACE, 0xFFu), static_cast<BYTE>(7u));
    EXPECT_EQ(dxr_stencil_apply_op(255u, 0u, DXR_STENCIL_OP_INCR_SAT, 0xFFu), static_cast<BYTE>(255u));
    EXPECT_EQ(dxr_stencil_apply_op(0u, 0u, DXR_STENCIL_OP_DECR_SAT, 0xFFu), static_cast<BYTE>(0u));
    EXPECT_EQ(dxr_stencil_apply_op(0x0Fu, 0u, DXR_STENCIL_OP_INVERT, 0xFFu), static_cast<BYTE>(0xF0u));
    EXPECT_EQ(dxr_stencil_apply_op(255u, 0u, DXR_STENCIL_OP_INCR, 0xFFu), static_cast<BYTE>(0u));
    EXPECT_EQ(dxr_stencil_apply_op(0u, 0u, DXR_STENCIL_OP_DECR, 0xFFu), static_cast<BYTE>(255u));
    // Write mask preserves high nibble while replacing low nibble.
    EXPECT_EQ(dxr_stencil_apply_op(0xA3u, 0x5Cu, DXR_STENCIL_OP_REPLACE, 0x0Fu), static_cast<BYTE>(0xACu));

    // 2. Direct dxr_sample_2d: Nearest vs Bilinear + WRAP/CLAMP/MIRROR + non-finite safety.
    const BYTE tex_px[16] = {
        255u, 0u,   0u,   255u, // (0,0) Red
        0u,   255u, 0u,   255u, // (1,0) Green
        0u,   0u,   255u, 255u, // (0,1) Blue
        255u, 255u, 255u, 255u, // (1,1) White
    };
    DxbcTexture2D tex = {tex_px, 2u, 2u, 8u, 28u /* RGBA8 */};
    DxbcSampler samp_lin = {DXBC_FILTER_BILINEAR, DXBC_ADDR_CLAMP, DXBC_ADDR_CLAMP};
    DxbcVec4 mid = dxr_sample_2d(&tex, &samp_lin, 0.5f, 0.5f);
    EXPECT_TRUE(near_f(mid.c[0], 0.5f, 0.02f));
    EXPECT_TRUE(near_f(mid.c[1], 0.5f, 0.02f));
    EXPECT_TRUE(near_f(mid.c[2], 0.5f, 0.02f));

    DxbcSampler samp_wrap = {DXBC_FILTER_NEAREST, DXBC_ADDR_WRAP, DXBC_ADDR_WRAP};
    DxbcVec4 w_res = dxr_sample_2d(&tex, &samp_wrap, 1.25f, 0.25f);
    EXPECT_TRUE(near_f(w_res.c[0], 1.0f, 0.02f) && near_f(w_res.c[1], 0.0f, 0.02f));

    DxbcSampler samp_mir = {DXBC_FILTER_NEAREST, DXBC_ADDR_MIRROR, DXBC_ADDR_MIRROR};
    DxbcVec4 m_res = dxr_sample_2d(&tex, &samp_mir, 1.25f, 0.25f);
    EXPECT_TRUE(near_f(m_res.c[0], 0.0f, 0.02f) && near_f(m_res.c[1], 1.0f, 0.02f));

    // Non-finite UV (+Inf / NaN) must produce finite channels.
    DxbcVec4 inf_res =
        dxr_sample_2d(&tex, &samp_lin, std::numeric_limits<float>::infinity(), std::numeric_limits<float>::quiet_NaN());
    for (int k = 0; k < 4; ++k)
        EXPECT_TRUE(std::isfinite(inf_res.c[k]));

    // 3. End-to-end D3D11 stencil mask & blend equations (SUBTRACT, REV_SUBTRACT, MIN, MAX, BLEND_FACTOR + write mask).
    void* dev = nullptr;
    void* ctx = nullptr;
    EXPECT_EQ(D3D11CreateDevice(nullptr, 5, nullptr, 0u, nullptr, 0u, 7u, &dev, nullptr, &ctx), DX_S_OK);
    ASSERT_TRUE(dev != nullptr && ctx != nullptr);

    D11Texture2DDesc rtd = {64u, 64u, 1u, 1u, 87u, 1u, 0u, 0u, 0x20u, 0u, 0u};
    D11Texture2DDesc dtd = {64u, 64u, 1u, 1u, 45u /* D24S8 */, 1u, 0u, 0u, 0x40u, 0u, 0u};
    void* rt_tex = nullptr;
    void* rtv = nullptr;
    void* ds_tex = nullptr;
    void* dsv = nullptr;
    EXPECT_EQ(d11call::create_texture2d(dev, &rtd, nullptr, &rt_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_rtv(dev, rt_tex, nullptr, &rtv), DX_S_OK);
    EXPECT_EQ(d11call::create_texture2d(dev, &dtd, nullptr, &ds_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_dsv(dev, ds_tex, nullptr, &dsv), DX_S_OK);
    d11call::om_set_rt(ctx, 1u, &rtv, dsv);

    D11Viewport vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    d11call::rs_set_vp(ctx, &vp);

    void* il = d11_create_standard_il(dev);
    D11BufferDesc vbd = {static_cast<uint32_t>(sizeof(D11Vert) * 6u), 0u, 1u, 0u, 0u, 0u};
    void* vb = nullptr;
    EXPECT_EQ(d11call::create_buffer(dev, &vbd, nullptr, &vb), DX_S_OK);
    d11call::ia_set_il(ctx, il);
    d11call::ia_set_vb(ctx, 0u, vb, static_cast<uint32_t>(sizeof(D11Vert)), 0u);
    d11call::ia_set_topo(ctx, 4u);

    auto draw_rect = [&](float x0, float x1, float z, float r, float g, float b, float a)
    {
        const D11Vert v[6] = {
            {x0, 0.9f, z, 1.0f, r, g, b, a, 0.0f, 0.0f},  {x1, 0.9f, z, 1.0f, r, g, b, a, 1.0f, 0.0f},
            {x1, -0.9f, z, 1.0f, r, g, b, a, 1.0f, 1.0f}, {x0, 0.9f, z, 1.0f, r, g, b, a, 0.0f, 0.0f},
            {x1, -0.9f, z, 1.0f, r, g, b, a, 1.0f, 1.0f}, {x0, -0.9f, z, 1.0f, r, g, b, a, 0.0f, 1.0f},
        };
        d11call::update_subresource(ctx, vb, v, static_cast<uint32_t>(sizeof(v)));
        d11call::draw(ctx, 6u, 0u);
    };

    const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    d11call::clear_rtv(ctx, rtv, black);
    d11call::clear_dsv(ctx, dsv, 3u /* DEPTH | STENCIL */, 1.0f, static_cast<BYTE>(0u));

    // Pass 1: Write stencil = 1 on left half [-1, 0].
    D11DepthStencilDesc dss1_d = {};
    dss1_d.depth_enable = 0;
    dss1_d.stencil_enable = 1;
    dss1_d.stencil_read_mask = 0xFFu;
    dss1_d.stencil_write_mask = 0xFFu;
    dss1_d.front_face = {DXR_STENCIL_OP_KEEP, DXR_STENCIL_OP_KEEP, DXR_STENCIL_OP_REPLACE, DXR_CMP_ALWAYS};
    dss1_d.back_face = dss1_d.front_face;
    void* dss1 = nullptr;
    EXPECT_EQ(d11call::create_dss(dev, &dss1_d, &dss1), DX_S_OK);

    // Verify full 52-byte GetDesc round-trip for stencil fields.
    D11DepthStencilDesc rb = {};
    d11call::state_get_desc(dss1, &rb);
    EXPECT_EQ(rb.stencil_enable, 1);
    EXPECT_EQ(rb.stencil_read_mask, static_cast<uint8_t>(0xFFu));
    EXPECT_EQ(rb.front_face.pass_op, DXR_STENCIL_OP_REPLACE);
    EXPECT_EQ(rb.front_face.func, DXR_CMP_ALWAYS);

    d11call::om_set_dss(ctx, dss1, 1u);
    draw_rect(-1.0f, 0.0f, 0.5f, 0.2f, 0.2f, 0.2f, 1.0f);

    // Pass 2: Full-screen green where stencil == 1, incrementing stencil to 2 on pass.
    D11DepthStencilDesc dss2_d = dss1_d;
    dss2_d.front_face = {DXR_STENCIL_OP_KEEP, DXR_STENCIL_OP_KEEP, DXR_STENCIL_OP_INCR_SAT, DXR_CMP_EQUAL};
    dss2_d.back_face = dss2_d.front_face;
    void* dss2 = nullptr;
    EXPECT_EQ(d11call::create_dss(dev, &dss2_d, &dss2), DX_S_OK);
    d11call::om_set_dss(ctx, dss2, 1u);
    draw_rect(-1.0f, 1.0f, 0.5f, 0.0f, 1.0f, 0.0f, 1.0f);

    uint32_t left_px = d11_read_pixel(ctx, rt_tex, 16u, 32u);
    uint32_t right_px = d11_read_pixel(ctx, rt_tex, 48u, 32u);
    EXPECT_TRUE(near_u8(px_g(left_px), 255, 2));
    EXPECT_TRUE(near_u8(px_g(right_px), 0, 2));

    // Pass 3: Full-screen blue where stencil == 2 -> confirms INCR_SAT incremented 1->2 on left half only.
    d11call::om_set_dss(ctx, dss2, 2u);
    draw_rect(-1.0f, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f, 1.0f);
    left_px = d11_read_pixel(ctx, rt_tex, 16u, 32u);
    right_px = d11_read_pixel(ctx, rt_tex, 48u, 32u);
    EXPECT_TRUE(near_u8(px_b(left_px), 255, 2));
    EXPECT_TRUE(near_u8(px_b(right_px), 0, 2));

    // 4. Blend equations: SUBTRACT, REV_SUBTRACT, MIN, MAX, BLEND_FACTOR + partial write mask.
    D11DepthStencilDesc dss_off_d = {};
    void* dss_off = nullptr;
    EXPECT_EQ(d11call::create_dss(dev, &dss_off_d, &dss_off), DX_S_OK);
    d11call::om_set_dss(ctx, dss_off, 0u);

    auto test_blend_op = [&](uint32_t op, uint32_t sbf, uint32_t dbf, uint8_t wmask, const float dst_c[4],
                             const float src_c[4], const float bf[4], int er, int eg, int eb) -> int
    {
        d11call::clear_rtv(ctx, rtv, dst_c);
        D11BlendDesc bd = {};
        bd.rt[0].blend_enable = 1;
        bd.rt[0].src_blend = sbf;
        bd.rt[0].dst_blend = dbf;
        bd.rt[0].blend_op = op;
        bd.rt[0].src_blend_alpha = DXR_BLEND_ONE;
        bd.rt[0].dst_blend_alpha = DXR_BLEND_ZERO;
        bd.rt[0].blend_op_alpha = DXR_BLEND_OP_ADD;
        bd.rt[0].write_mask = wmask;
        void* bs = nullptr;
        EXPECT_EQ(d11call::create_blend_state(dev, &bd, &bs), DX_S_OK);
        d11call::om_set_blend(ctx, bs, bf);
        draw_rect(-0.9f, 0.9f, 0.5f, src_c[0], src_c[1], src_c[2], src_c[3]);
        uint32_t px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
        d11call::release(bs);
        EXPECT_TRUE(near_u8(px_r(px), er, 4));
        EXPECT_TRUE(near_u8(px_g(px), eg, 4));
        EXPECT_TRUE(near_u8(px_b(px), eb, 4));
        EXPECT_TRUE(near_u8(px_a(px), 255, 4));
        return 0;
    };

    const float dst1[4] = {0.25f, 0.75f, 0.5f, 1.0f};
    const float src1[4] = {0.75f, 0.25f, 0.5f, 1.0f};
    // SUBTRACT: src - dst = (0.5, 0.0, 0.0)
    if (test_blend_op(DXR_BLEND_OP_SUBTRACT, DXR_BLEND_ONE, DXR_BLEND_ONE, 0x0Fu, dst1, src1, nullptr, 127, 0, 0))
        return 1;
    // REV_SUBTRACT: dst - src = (0.0, 0.5, 0.0)
    if (test_blend_op(DXR_BLEND_OP_REV_SUBTRACT, DXR_BLEND_ONE, DXR_BLEND_ONE, 0x0Fu, dst1, src1, nullptr, 0, 127, 0))
        return 1;
    // MIN: min(src, dst) = (0.25, 0.25, 0.5) even with ZERO factors (factors ignored per D3D11 spec).
    if (test_blend_op(DXR_BLEND_OP_MIN, DXR_BLEND_ZERO, DXR_BLEND_ZERO, 0x0Fu, dst1, src1, nullptr, 64, 64, 127))
        return 1;
    // MAX: max(src, dst) = (0.75, 0.75, 0.5) even with ZERO factors.
    if (test_blend_op(DXR_BLEND_OP_MAX, DXR_BLEND_ZERO, DXR_BLEND_ZERO, 0x0Fu, dst1, src1, nullptr, 191, 191, 127))
        return 1;
    // BLEND_FACTOR + write_mask 0x05 (R and B only; G stays dst 0.75 = 191).
    const float bf[4] = {0.5f, 0.5f, 0.5f, 1.0f};
    const float src_w[4] = {1.0f, 0.0f, 1.0f, 1.0f};
    if (test_blend_op(DXR_BLEND_OP_ADD, DXR_BLEND_BLEND_FACTOR, DXR_BLEND_ZERO, 0x05u, dst1, src_w, bf, 127, 191, 127))
        return 1;
    // Explicit write_mask 0: no color writes at all (stencil/depth-only pre-pass); dst stays (64,191,127).
    if (test_blend_op(DXR_BLEND_OP_ADD, DXR_BLEND_ONE, DXR_BLEND_ZERO, 0x00u, dst1, src_w, nullptr, 64, 191, 127))
        return 1;

    d11call::release(dss1);
    d11call::release(dss2);
    d11call::release(dss_off);
    d11call::release(vb);
    d11call::release(il);
    d11call::release(dsv);
    d11call::release(ds_tex);
    d11call::release(rtv);
    d11call::release(rt_tex);
    d11call::release(ctx);
    d11call::release(dev);
    return 0;
}

// ------------------------------------------------------------------
// Test 3: dx_dxbc_vm opcodes (dp2/dp3/dp4/mad/sqrt/rsq/discard/sample_l)
//         and NaN / zero-divide guards
// ------------------------------------------------------------------

static int test_dx_dxbc_vm_opcodes_and_guards()
{
    using namespace d3d11_host;
    auto begin_inst = [](std::vector<uint32_t>& w, uint32_t op, uint32_t flags = 0u) -> size_t
    {
        size_t pos = w.size();
        w.push_back(DXBC_ENCODE_OPCODE(op, 0u, flags));
        return pos;
    };
    auto end_inst = [](std::vector<uint32_t>& w, size_t pos)
    {
        uint32_t len = static_cast<uint32_t>(w.size() - pos);
        w[pos] |= ((len & 0x7Fu) << 24);
    };

    // Program A: exercises dp2, dp3, dp4, mad, sqrt, rsq, div, sample_l.
    std::vector<uint32_t> w;
    w.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u));
    w.push_back(0u);
    // o0.x = dp2(v0, v1)
    {
        size_t p = begin_inst(w, DXBC_OP_DP2);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x1u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(1u);
        end_inst(w, p);
    }
    // o0.y = dp3(v0, v1)
    {
        size_t p = begin_inst(w, DXBC_OP_DP3);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x2u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(1u);
        end_inst(w, p);
    }
    // o0.z = dp4(v0, v1)
    {
        size_t p = begin_inst(w, DXBC_OP_DP4);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(1u);
        end_inst(w, p);
    }
    // o0.w = mad(v0.x, v1.x, v2.x)
    {
        size_t p = begin_inst(w, DXBC_OP_MAD);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x8u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
        w.push_back(1u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
        w.push_back(2u);
        end_inst(w, p);
    }
    // o1 = sqrt(v3)
    {
        size_t p = begin_inst(w, DXBC_OP_SQRT);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        w.push_back(1u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(3u);
        end_inst(w, p);
    }
    // o2 = rsq(v3)
    {
        size_t p = begin_inst(w, DXBC_OP_RSQ);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        w.push_back(2u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(3u);
        end_inst(w, p);
    }
    // o3 = div(v0, v4)
    {
        size_t p = begin_inst(w, DXBC_OP_DIV);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        w.push_back(3u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(4u);
        end_inst(w, p);
    }
    // o4 = sample_l(v5.xy, t0, s0, v5.z)
    {
        size_t p = begin_inst(w, DXBC_OP_SAMPLE_L);
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        w.push_back(4u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(5u);
        w.push_back(DXBC_ENCODE_OP_RES_OR_SAMP(DXBC_OPERAND_RESOURCE));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_RES_OR_SAMP(DXBC_OPERAND_SAMPLER));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE(2u, 2u, 2u, 2u), 0u));
        w.push_back(5u);
        end_inst(w, p);
    }
    w.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u));
    w[1] = static_cast<uint32_t>(w.size());

    std::vector<uint8_t> bc = build_dxbc(w);
    DxbcProgram prog = {};
    ASSERT_TRUE(dxbc_decode(bc.data(), bc.size(), &prog) == 1);

    const BYTE tex_px[16] = {
        255u, 0u,   0u,   255u, // (0,0) Red
        0u,   255u, 0u,   255u, // (1,0) Green
        0u,   0u,   255u, 255u, // (0,1) Blue
        255u, 255u, 255u, 255u, // (1,1) White
    };

    DxbcState st = {};
    st.v[0] = {{1.0f, 2.0f, 3.0f, 4.0f}};
    st.v[1] = {{5.0f, 6.0f, 7.0f, 8.0f}};
    st.v[2] = {{10.0f, 0.0f, 0.0f, 0.0f}};
    st.v[3] = {{9.0f, 4.0f, -4.0f, std::numeric_limits<float>::quiet_NaN()}};
    st.v[4] = {{2.0f, 0.0f, -0.0f, std::numeric_limits<float>::infinity()}};
    st.v[5] = {{0.25f, 0.25f, 0.0f, 0.0f}}; // LOD 0 -> sharp Red texel
    st.tex[0] = {tex_px, 2u, 2u, 8u, 28u};
    st.samp[0] = {DXBC_FILTER_NEAREST, DXBC_ADDR_CLAMP, DXBC_ADDR_CLAMP};

    EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
    EXPECT_EQ(st.discarded, 0u);
    EXPECT_TRUE(near_f(st.o[0].c[0], 17.0f)); // 1*5 + 2*6
    EXPECT_TRUE(near_f(st.o[0].c[1], 38.0f)); // + 3*7
    EXPECT_TRUE(near_f(st.o[0].c[2], 70.0f)); // + 4*8
    EXPECT_TRUE(near_f(st.o[0].c[3], 15.0f)); // 1*5 + 10
    EXPECT_TRUE(near_f(st.o[1].c[0], 3.0f));  // sqrt(9)
    EXPECT_TRUE(near_f(st.o[1].c[1], 2.0f));  // sqrt(4)
    EXPECT_TRUE(near_f(st.o[1].c[2], 0.0f));  // sqrt(-4) guarded
    EXPECT_TRUE(near_f(st.o[1].c[3], 0.0f));  // sqrt(NaN) guarded
    EXPECT_TRUE(near_f(st.o[2].c[0], 1.0f / 3.0f));
    EXPECT_TRUE(near_f(st.o[2].c[1], 0.5f));
    EXPECT_TRUE(near_f(st.o[2].c[2], 0.0f)); // rsq(-4) guarded
    EXPECT_TRUE(near_f(st.o[2].c[3], 0.0f)); // rsq(NaN) guarded
    EXPECT_TRUE(near_f(st.o[3].c[0], 0.5f)); // 1 / 2
    EXPECT_TRUE(near_f(st.o[3].c[1], 0.0f)); // 2 / 0 guarded
    EXPECT_TRUE(near_f(st.o[3].c[2], 0.0f)); // 3 / -0 guarded
    EXPECT_TRUE(near_f(st.o[3].c[3], 0.0f)); // 4 / Inf guarded
    EXPECT_TRUE(near_f(st.o[4].c[0], 1.0f, 0.02f) && near_f(st.o[4].c[1], 0.0f, 0.02f));

    // Re-run with LOD 1.0 at (0.5, 0.5) -> box average (0.5, 0.5, 0.5).
    st.v[5] = {{0.5f, 0.5f, 1.0f, 0.0f}};
    EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
    EXPECT_TRUE(near_f(st.o[4].c[0], 0.5f, 0.02f));
    EXPECT_TRUE(near_f(st.o[4].c[1], 0.5f, 0.02f));
    EXPECT_TRUE(near_f(st.o[4].c[2], 0.5f, 0.02f));

    // Re-run with +Inf in sqrt/rsq/dp4/sample_l LOD -> all outputs strictly finite.
    st.v[0] = {{std::numeric_limits<float>::infinity(), std::numeric_limits<float>::quiet_NaN(), 0.0f, 1.0f}};
    st.v[3] = {{std::numeric_limits<float>::infinity(), 0.0f, -0.0f, std::numeric_limits<float>::quiet_NaN()}};
    st.v[5] = {{0.5f, 0.5f, std::numeric_limits<float>::quiet_NaN(), 0.0f}};
    EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
    for (int o = 0; o < 5; ++o)
        for (int k = 0; k < 4; ++k)
            EXPECT_TRUE(std::isfinite(st.o[o].c[k]));

    // Program B: discard_nz v0.x; mov o0, imm4(1, 0, 0, 1); ret;
    std::vector<uint32_t> wd;
    wd.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u));
    wd.push_back(0u);
    {
        size_t p = begin_inst(wd, DXBC_OP_DISCARD, DXBC_INST_TEST_NZ);
        wd.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
        wd.push_back(0u);
        end_inst(wd, p);
    }
    {
        size_t p = begin_inst(wd, DXBC_OP_MOV);
        wd.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        wd.push_back(0u);
        wd.push_back(DXBC_ENCODE_OP_IMM4());
        wd.push_back(f2bits(1.0f));
        wd.push_back(f2bits(0.0f));
        wd.push_back(f2bits(0.0f));
        wd.push_back(f2bits(1.0f));
        end_inst(wd, p);
    }
    wd.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u));
    wd[1] = static_cast<uint32_t>(wd.size());
    std::vector<uint8_t> bcd = build_dxbc(wd);
    DxbcProgram prog_d = {};
    ASSERT_TRUE(dxbc_decode(bcd.data(), bcd.size(), &prog_d) == 1);

    DxbcState sd1 = {};
    sd1.v[0].c[0] = 1.0f; // non-zero -> discard!
    EXPECT_EQ(dxbc_exec(&prog_d, &sd1), DXBC_EXEC_OK);
    EXPECT_EQ(sd1.discarded, 1u);
    EXPECT_TRUE(near_f(sd1.o[0].c[0], 0.0f));

    DxbcState sd2 = {};
    sd2.v[0].c[0] = 0.0f; // zero -> keep!
    EXPECT_EQ(dxbc_exec(&prog_d, &sd2), DXBC_EXEC_OK);
    EXPECT_EQ(sd2.discarded, 0u);
    EXPECT_TRUE(near_f(sd2.o[0].c[0], 1.0f));

    return 0;
}

// ------------------------------------------------------------------
// Test 4: OpenGL32 stencil, depth modes, scissor, texparam & CopyTexSubImage2D
// ------------------------------------------------------------------

static int test_opengl32_stencil_depth_scissor_texparam_copytex()
{
    using namespace gl_host;
    HDC fake_dc = reinterpret_cast<HDC>(static_cast<uintptr_t>(0xDC00000500ULL));
    HGLRC rc = wglCreateContext(fake_dc);
    ASSERT_TRUE(rc != nullptr);
    ASSERT_TRUE(wglMakeCurrent(fake_dc, rc) != 0);

    glViewport(0, 0, 64, 64);
    glMatrixMode(GL_PROJECTION);
    glLoadIdentity();
    glOrtho(-1.0, 1.0, -1.0, 1.0, -1.0, 1.0);
    glMatrixMode(GL_MODELVIEW);
    glLoadIdentity();

    auto draw_box = [](float x0, float y0, float x1, float y1, float z, float r, float g, float b)
    {
        glBegin(GL_QUADS);
        glColor4f(r, g, b, 1.0f);
        glVertex3f(x0, y0, z);
        glVertex3f(x1, y0, z);
        glVertex3f(x1, y1, z);
        glVertex3f(x0, y1, z);
        glEnd();
    };

    // 1. Stencil test + ops + mask + clear.
    glDisable(GL_DEPTH_TEST);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClearStencil(0);
    glStencilMask(0xFFu);
    glClear(GL_COLOR_BUFFER_BIT | GL_STENCIL_BUFFER_BIT);

    glEnable(GL_STENCIL_TEST);
    glStencilFunc(GL_ALWAYS, 1, 0xFFu);
    glStencilOp(GL_KEEP, GL_KEEP, GL_REPLACE);
    GLint q = 0;
    glGetIntegerv(GL_STENCIL_FUNC, &q);
    EXPECT_EQ(static_cast<GLenum>(q), GL_ALWAYS);
    glGetIntegerv(GL_STENCIL_REF, &q);
    EXPECT_EQ(q, 1);

    // Paint stencil = 1 on left half [-1, 0].
    draw_box(-1.0f, -1.0f, 0.0f, 1.0f, 0.0f, 0.2f, 0.2f, 0.2f);

    // Full-screen red where stencil == 1, incrementing stencil -> 2 on pass.
    glStencilFunc(GL_EQUAL, 1, 0xFFu);
    glStencilOp(GL_KEEP, GL_KEEP, GL_INCR);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f, 1.0f, 0.0f, 0.0f);

    GLubyte px[4] = {};
    glReadPixels(16, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    glReadPixels(48, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));

    // Full-screen blue where stencil == 2 -> confirms GL_INCR incremented left half to 2!
    glStencilFunc(GL_EQUAL, 2, 0xFFu);
    glStencilOp(GL_KEEP, GL_KEEP, GL_KEEP);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    glReadPixels(16, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));
    glReadPixels(48, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 0, 2));

    // Stencil dpfail path: enable depth test with GL_NEVER so depth fails, dpfail = GL_INVERT (2 -> 253).
    glEnable(GL_DEPTH_TEST);
    glDepthFunc(GL_NEVER);
    glStencilFunc(GL_ALWAYS, 0, 0xFFu);
    glStencilOp(GL_KEEP, GL_INVERT, GL_KEEP);
    draw_box(-1.0f, -1.0f, 0.0f, 1.0f, 0.0f, 1.0f, 1.0f, 0.0f);
    glDisable(GL_DEPTH_TEST);
    glStencilFunc(GL_EQUAL, 253, 0xFFu);
    glStencilOp(GL_KEEP, GL_KEEP, GL_KEEP);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    glReadPixels(16, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));

    // Scissor clipping on stencil clear: clear stencil to 0 only inside [0, 32) x [0, 32).
    glEnable(GL_SCISSOR_TEST);
    glScissor(0, 0, 32, 32);
    glClearStencil(0);
    glClear(GL_STENCIL_BUFFER_BIT);
    glDisable(GL_SCISSOR_TEST);
    glStencilFunc(GL_EQUAL, 253, 0xFFu);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f);
    // (16, 48) kept stencil=253 -> magenta; (16, 16) was cleared to 0 -> stays green!
    glReadPixels(16, 48, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2) && near_u8(static_cast<int>(px[2]), 255, 2));
    glReadPixels(16, 16, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2) && near_u8(static_cast<int>(px[0]), 0, 2));
    glDisable(GL_STENCIL_TEST);

    // 2. Depth func validation + GL_EQUAL / GL_NOTEQUAL / GL_GEQUAL.
    glEnable(GL_DEPTH_TEST);
    glClearDepth(0.5);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glDepthFunc(0x9999u);
    EXPECT_EQ(glGetError(), GL_INVALID_ENUM);

    glDepthFunc(GL_EQUAL);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f /* depth=0.5 */, 0.0f, 1.0f, 0.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));

    glDepthFunc(GL_NOTEQUAL);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f /* depth=0.5 */, 1.0f, 0.0f, 0.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2)); // red rejected

    glDepthFunc(GL_GEQUAL);
    draw_box(-1.0f, -1.0f, 1.0f, 1.0f, 0.0f /* depth=0.5 */, 0.0f, 0.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));
    glDisable(GL_DEPTH_TEST);

    // 3. glCopyTexSubImage2D + glTexParameteri validation/enforcement.
    // Paint left half yellow, right half cyan into framebuffer.
    draw_box(-1.0f, -1.0f, 0.0f, 1.0f, 0.0f, 1.0f, 1.0f, 0.0f);
    draw_box(0.0f, -1.0f, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f, 1.0f);

    GLuint tex = 0u;
    glGenTextures(1, &tex);
    ASSERT_TRUE(tex != 0u);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexImage2D(GL_TEXTURE_2D, 0, static_cast<GLint>(GL_RGBA), 4, 4, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);

    // Copy 2x4 from left half (x=10 -> yellow) to xoff=0, and 2x4 from right half (x=48 -> cyan) to xoff=2.
    glCopyTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 10, 10, 2, 4);
    glCopyTexSubImage2D(GL_TEXTURE_2D, 0, 2, 0, 48, 10, 2, 4);
    EXPECT_EQ(glGetError(), GL_NO_ERROR);

    // OOB CopyTexSubImage2D sets GL_INVALID_VALUE.
    glCopyTexSubImage2D(GL_TEXTURE_2D, 0, 3, 0, 0, 0, 2, 2);
    EXPECT_EQ(glGetError(), GL_INVALID_VALUE);

    // Invalid TexParameteri sets GL_INVALID_ENUM.
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, 0x9999);
    EXPECT_EQ(glGetError(), GL_INVALID_ENUM);

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, static_cast<GLint>(GL_NEAREST));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, static_cast<GLint>(GL_NEAREST));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    glEnable(GL_TEXTURE_2D);
    glTexEnvi(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, static_cast<GLint>(GL_REPLACE));

    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glBegin(GL_QUADS);
    glColor4f(1.0f, 1.0f, 1.0f, 1.0f);
    glTexCoord2f(0.0f, 0.0f);
    glVertex2f(-1.0f, -1.0f);
    glTexCoord2f(1.0f, 0.0f);
    glVertex2f(1.0f, -1.0f);
    glTexCoord2f(1.0f, 1.0f);
    glVertex2f(1.0f, 1.0f);
    glTexCoord2f(0.0f, 1.0f);
    glVertex2f(-1.0f, 1.0f);
    glEnd();

    // Left sample (x=16 -> u=0.25 -> texel x=1 -> yellow), right sample (x=48 -> u=0.75 -> texel x=3 -> cyan).
    glReadPixels(16, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2) && near_u8(static_cast<int>(px[1]), 255, 2) &&
                near_u8(static_cast<int>(px[2]), 0, 2));
    glReadPixels(48, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2) && near_u8(static_cast<int>(px[1]), 255, 2) &&
                near_u8(static_cast<int>(px[2]), 255, 2));

    glDeleteTextures(1, &tex);
    EXPECT_EQ(wglMakeCurrent(nullptr, nullptr), 1);
    EXPECT_EQ(wglDeleteContext(rc), 1);
    return 0;
}

// ------------------------------------------------------------------
// Test 5: D2D Radial Gradients, Bounded Clip Stack, Adaptive Bezier,
//         and DirectWrite Tab-Stops + Ellipsis Trimming (Pure 16.16)
// ------------------------------------------------------------------

static int test_d2d_radial_clip_bezier_and_dwrite_tab_trimming()
{
    using namespace duetos;
    using namespace duetos::subsystems::graphics::d2d;

    // 1. Radial gradient brush (concentric + elliptical + focal offset + command list).
    const u32 kInner = MakeArgb(255u, 255u, 0u, 0u);
    const u32 kOuter = MakeArgb(255u, 0u, 0u, 255u);
    const D2dRadialGradientBrush rg = D2dRadialGradientBrush::Make(D2dPoint{FxFromInt(32), FxFromInt(32)},
                                                                   FxFromInt(20), FxFromInt(10), kInner, kOuter);

    EXPECT_EQ(D2dSampleRadialGradient(rg, FxFromInt(32), FxFromInt(32)), kInner);
    EXPECT_EQ(D2dSampleRadialGradient(rg, FxFromInt(52), FxFromInt(32)), kOuter);
    EXPECT_EQ(D2dSampleRadialGradient(rg, FxFromInt(32), FxFromInt(42)), kOuter);
    // Halfway along X radius (42, 32) and halfway along Y radius (32, 37) both give ~50% blend.
    const u32 mid_x = D2dSampleRadialGradient(rg, FxFromInt(42), FxFromInt(32));
    const u32 mid_y = D2dSampleRadialGradient(rg, FxFromInt(32), FxFromInt(37));
    EXPECT_TRUE(near_u8(static_cast<int>(ArgbRed(mid_x)), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(ArgbBlue(mid_x)), 128, 3));
    EXPECT_EQ(mid_x, mid_y);

    // Focal-offset radial gradient: center=(32,32), r=20, focal_offset=(+10, 0) -> focal at (42, 32).
    const D2dRadialGradientBrush rg_focal =
        D2dRadialGradientBrush::Make(D2dPoint{FxFromInt(32), FxFromInt(32)}, FxFromInt(20), FxFromInt(20), kInner,
                                     kOuter, D2dPoint{FxFromInt(10), FxFromInt(0)});
    EXPECT_EQ(D2dSampleRadialGradient(rg_focal, FxFromInt(42), FxFromInt(32)), kInner);
    // Halfway between focal (42,32) and right rim (52,32) is (47,32) -> t == 0.5!
    const u32 focal_mid = D2dSampleRadialGradient(rg_focal, FxFromInt(47), FxFromInt(32));
    EXPECT_TRUE(near_u8(static_cast<int>(ArgbRed(focal_mid)), 128, 4));
    EXPECT_TRUE(near_u8(static_cast<int>(ArgbBlue(focal_mid)), 128, 4));
    EXPECT_EQ(D2dSampleRadialGradient(rg_focal, FxFromInt(54), FxFromInt(32)), kOuter);

    // Degenerate zero-radius radial gradient stays safe.
    const D2dRadialGradientBrush rg_zero =
        D2dRadialGradientBrush::Make(D2dPoint{FxFromInt(0), FxFromInt(0)}, kFxZero, FxFromInt(10), kInner, kOuter);
    EXPECT_EQ(D2dSampleRadialGradient(rg_zero, FxFromInt(0), FxFromInt(0)), kOuter);

    // 2. Bounded clip-rect stack (D2dPushClipRect / D2dPopClipRect / D2dGetClipDepth).
    std::vector<u32> pixels(64u * 64u, 0u);
    D2dSurfaceView view{pixels.data(), 64u, 64u, 64u};
    D2dRenderTarget rt{};
    ASSERT_TRUE(rt.Init(view));
    rt.Clear(MakeArgb(255u, 0u, 0u, 0u));

    EXPECT_EQ(D2dGetClipDepth(rt), 0u);
    EXPECT_FALSE(D2dPopClipRect(rt));
    EXPECT_TRUE(D2dPushClipRect(rt, D2dRect{8, 8, 56, 56}));
    EXPECT_TRUE(D2dPushClipRect(rt, FxFromInt(16), FxFromInt(16), FxFromInt(32), FxFromInt(32)));
    EXPECT_EQ(D2dGetClipDepth(rt), 2u);
    const D2dRect active = rt.CurrentClip();
    EXPECT_EQ(active.left, 16);
    EXPECT_EQ(active.top, 16);
    EXPECT_EQ(active.right, 48);
    EXPECT_EQ(active.bottom, 48);

    // Fill with radial gradient inside intersected clip [16..48)^2.
    EXPECT_TRUE(D2dFillRect(rt, FxFromInt(0), FxFromInt(0), FxFromInt(64), FxFromInt(64), rg.ToBrush()));
    EXPECT_EQ(pixels[10u * 64u + 10u], MakeArgb(255u, 0u, 0u, 0u)); // outside clip!
    EXPECT_TRUE(ArgbRed(pixels[32u * 64u + 32u]) >= 240u);          // near radial center!

    // Push up to kMaxClipDepth (16), confirm overflow fails cleanly, then pop all.
    for (u32 d = 2u; d < kMaxClipDepth; ++d)
        EXPECT_TRUE(D2dPushClipRect(rt, D2dRect{16, 16, 48, 48}));
    EXPECT_EQ(D2dGetClipDepth(rt), kMaxClipDepth);
    EXPECT_FALSE(D2dPushClipRect(rt, D2dRect{16, 16, 48, 48}));
    for (u32 d = 0u; d < kMaxClipDepth; ++d)
        EXPECT_TRUE(D2dPopClipRect(rt));
    EXPECT_EQ(D2dGetClipDepth(rt), 0u);
    EXPECT_FALSE(D2dPopClipRect(rt));

    // 3. Adaptive quadratic & cubic Bezier flattening tolerance.
    auto path = std::make_unique<D2dPathBuilder>();
    auto poly_coarse = std::make_unique<D2dPolyline>();
    auto poly_med = std::make_unique<D2dPolyline>();
    auto poly_fine = std::make_unique<D2dPolyline>();
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(0), FxFromInt(0)));
    EXPECT_TRUE(path->QuadBezierTo(FxFromInt(32), FxFromInt(64), FxFromInt(64), FxFromInt(0)));
    EXPECT_TRUE(path->CubicBezierTo(FxFromInt(80), FxFromInt(-64), FxFromInt(112), FxFromInt(64), FxFromInt(128),
                                    FxFromInt(0)));

    D2dFlattenStats st_coarse{}, st_med{}, st_fine{};
    EXPECT_TRUE(path->Flatten(*poly_coarse, FxFromInt(2), &st_coarse));
    EXPECT_TRUE(path->Flatten(*poly_med, kFxOne / 4, &st_med));
    EXPECT_TRUE(path->Flatten(*poly_fine, kFxOne / 16, &st_fine));

    EXPECT_TRUE(poly_med->point_count > poly_coarse->point_count);
    EXPECT_TRUE(poly_fine->point_count > poly_med->point_count);
    EXPECT_TRUE(st_fine.quad_subdivisions > st_coarse.quad_subdivisions);
    EXPECT_TRUE(st_fine.cubic_subdivisions > st_coarse.cubic_subdivisions);
    EXPECT_TRUE(st_fine.max_depth_reached > st_coarse.max_depth_reached);
    EXPECT_EQ(poly_fine->points[0].x, FxFromInt(0));
    EXPECT_EQ(poly_fine->points[poly_fine->point_count - 1u].x, FxFromInt(128));

    // 4. DirectWrite tab-stop alignment.
    auto metrics = std::make_unique<DWriteFontMetrics>();
    auto layout = std::make_unique<DWriteTextLayout>();
    DWriteInitMonospaceMetrics(*metrics, FxFromInt(16)); // glyph advance = 8 px

    layout->SetTabStopWidth(FxFromInt(32));
    layout->SetTrimming(DWriteTrimmingGranularity::None, true);
    const char* tab_s1 = "A\tB\tC";
    EXPECT_TRUE(layout->Layout(tab_s1, 5u, *metrics, FxFromInt(256), FxFromInt(64)));
    EXPECT_EQ(layout->glyph_x[0], FxFromInt(0));  // 'A' at 0
    EXPECT_EQ(layout->glyph_x[2], FxFromInt(32)); // 'B' snaps to tab stop 32
    EXPECT_EQ(layout->glyph_x[4], FxFromInt(64)); // 'C' snaps to tab stop 64

    const char* tab_s2 = "ABCD\tE";
    EXPECT_TRUE(layout->Layout(tab_s2, 6u, *metrics, FxFromInt(256), FxFromInt(64)));
    EXPECT_EQ(layout->glyph_x[4], FxFromInt(32)); // '\t' starts right on stop 32
    EXPECT_EQ(layout->glyph_x[5], FxFromInt(64)); // 'E' advances to next stop 64

    // 5. DirectWrite ellipsis ("...") trimming metrics (Character, Word, Vertical).
    layout->SetTabStopWidth(kFxZero);
    layout->SetTrimming(DWriteTrimmingGranularity::Character, false);
    const char* trim_s1 = "Hello World";
    EXPECT_TRUE(layout->Layout(trim_s1, 11u, *metrics, FxFromInt(64), FxFromInt(64)));
    EXPECT_TRUE(layout->trimming.is_trimmed);
    EXPECT_EQ(layout->trimming.trimmed_line_index, 0u);
    EXPECT_EQ(layout->trimming.visible_chars_before_ellipsis, 5u); // "Hello" (40px) + "..." (24px) = 64px
    EXPECT_EQ(layout->trimming.omitted_char_count, 6u);
    EXPECT_EQ(layout->trimming.ellipsis_x, FxFromInt(40));
    EXPECT_EQ(layout->trimming.ellipsis_width, FxFromInt(24));
    EXPECT_EQ(layout->trimming.trimmed_line_width, FxFromInt(64));

    layout->SetTrimming(DWriteTrimmingGranularity::Word, false);
    const char* trim_s2 = "Hello Wonderful World";
    EXPECT_TRUE(layout->Layout(trim_s2, 21u, *metrics, FxFromInt(88), FxFromInt(64)));
    EXPECT_TRUE(layout->trimming.is_trimmed);
    EXPECT_EQ(layout->trimming.visible_chars_before_ellipsis, 5u); // backs up before "Wonderful" -> "Hello..."
    EXPECT_EQ(layout->trimming.ellipsis_x, FxFromInt(40));
    EXPECT_EQ(layout->trimming.trimmed_line_width, FxFromInt(64));

    layout->SetTrimming(DWriteTrimmingGranularity::Character, true);
    const char* trim_v = "Line One\nLine Two\nLine Three";
    // LineHeight = 18px; max_height = 40px -> fits 2 lines, drops "Line Three", puts "..." on line 1.
    EXPECT_TRUE(layout->Layout(trim_v, 28u, *metrics, FxFromInt(200), FxFromInt(40)));
    EXPECT_EQ(layout->line_count, 2u);
    EXPECT_TRUE(layout->trimming.is_trimmed);
    EXPECT_EQ(layout->trimming.trimmed_line_index, 1u);
    EXPECT_TRUE(layout->trimming.omitted_char_count >= 10u);
    EXPECT_TRUE(layout->lines[1].has_ellipsis);
    EXPECT_EQ(layout->trimming.ellipsis_x, FxFromInt(64));

    // 6. Command-list bridge: RadialGradient FillRect + D2dPushClipRect/D2dPopClipRect + trimmed DrawText.
    auto list = std::make_unique<D2dCommandList>();
    auto scratch = std::make_unique<D2dBridgeScratch>();
    list->Reset();
    scratch->Reset();
    EXPECT_TRUE(list->BeginDraw());
    EXPECT_TRUE(list->Clear(MakeArgb(255u, 0u, 0u, 0u)));
    EXPECT_TRUE(D2dPushClipRect(*list, D2dRect{2, 2, 62, 62}));
    EXPECT_TRUE(list->FillRect(FxFromInt(4), FxFromInt(4), FxFromInt(56), FxFromInt(24), rg));
    EXPECT_TRUE(list->DrawText("Hello World", 11u, FxFromInt(4), FxFromInt(34), FxFromInt(48), FxFromInt(20),
                               D2dBrush::MakeSolid(MakeArgb(255u, 255u, 255u, 255u)), FxFromInt(12), true,
                               DWriteTextAlignment::Leading, DWriteTrimmingGranularity::Character, kFxZero, false));
    EXPECT_TRUE(D2dPopClipRect(*list));
    EXPECT_TRUE(list->EndDraw());
    EXPECT_TRUE(D2dExecuteCommandList(*list, rt, *scratch));
    // em=12 -> adv=6px -> "..."=18px -> budget 30px -> "Hello" (5 glyphs) + 3 dots = 8 glyphs rendered.
    EXPECT_EQ(scratch->glyphs_rendered, 8u);

    // 7. Existing kernel self-tests must stay green.
    g_crypto_serial.clear();
    D2dDwriteSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[d2d-dwrite-selftest] PASS (all)") != std::string::npos);
    g_crypto_serial.clear();
    D2dVkDepthSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[d2d-vk-depth-selftest] PASS") != std::string::npos);

    return 0;
}

int main()
{
    if (test_d3d11_on12_factory_and_lifecycle())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_dx_raster_depth_stencil_blend_and_sampling())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_dx_dxbc_vm_opcodes_and_guards())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_opengl32_stencil_depth_scissor_texparam_copytex())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_d2d_radial_clip_bezier_and_dwrite_tab_trimming())
        return ::duetos_host_test::finish_main(__FILE__);
    return ::duetos_host_test::finish_main(__FILE__);
}
