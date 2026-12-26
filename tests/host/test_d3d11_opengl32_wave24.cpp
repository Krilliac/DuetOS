// tests/host/test_d3d11_opengl32_wave24.cpp
//
// Hosted unit tests for Wave 24 Track 14:
//   DirectX 11 (userland/libs/d3d11/d3d11.c) & OpenGL32 (userland/libs/opengl32/opengl32.c)
//   Software Shader/Rasterizer Depth.
//
// Exercises the production freestanding DLL implementations directly on host under
// Clang-18 ASan+UBSan and MSVC /W4 /WX:
//   1. D3D11 constant buffers (cb0..cb3) + DXBC VS/PS execution (dp4/mad/mul/add/rsq/movc)
//      and COM context refcounting
//   2. D3D11 2D texture sampling (PSSetShaderResources + PSSetSamplers + DXBC sample)
//      with nearest/bilinear filtering and WRAP/CLAMP/MIRROR address modes + DrawIndexed
//   3. D3D11 Depth/Stencil View + DepthStencilState (LESS/LEQUAL/GREATER/NEVER/ALWAYS +
//      depth-write mask + ClearDepthStencilView + GetDesc)
//   4. D3D11 BlendState (SRC_ALPHA/INV_SRC_ALPHA, additive ONE/ONE, replace ONE/ZERO)
//   5. OpenGL32 depth test (GL_DEPTH_TEST, glDepthFunc, glDepthMask, glClearDepth,
//      glDepthRange, GL_DEPTH_BUFFER_BIT)
//   6. OpenGL32 2D texture mapping (glTexParameteri GL_NEAREST/GL_LINEAR, GL_REPEAT/
//      GL_CLAMP_TO_EDGE/GL_MIRRORED_REPEAT, glTexEnvi GL_MODULATE/GL_REPLACE,
//      perspective-correct UV interpolation under glFrustum)
//   7. OpenGL32 alpha blending (glBlendFunc + glBlendFuncSeparate), scissor clipping,
//      face culling (glCullFace/glFrontFace), glDrawArrays/glDrawElements, wglSwapBuffers,
//      and NaN/Inf numerical safety.

#include "host_test_helper.h"

#include "gl_host_threads.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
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

static int g_present_calls = 0;
static int g_present_w = 0;
static int g_present_h = 0;
static ::std::vector<uint32_t> g_present_pixels;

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
    if (!target || w <= 0 || h <= 0 || !pixels)
        return;
    ++g_present_calls;
    g_present_w = w;
    g_present_h = h;
    size_t count = static_cast<size_t>(w) * static_cast<size_t>(h);
    g_present_pixels.resize(count);
    ::std::memcpy(g_present_pixels.data(), pixels, count * sizeof(uint32_t));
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
// Portable test helpers & Windows x64 D3D11 descriptor layouts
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

static uint32_t f2bits(float f)
{
    uint32_t u = 0u;
    std::memcpy(&u, &f, 4u);
    return u;
}

// Exact Windows x64 D3D11 descriptor structs
struct D11BufferDesc
{
    uint32_t byte_width;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access;
    uint32_t misc_flags;
    uint32_t struct_stride;
};
static_assert(sizeof(D11BufferDesc) == 24u);

struct D11SubresourceData
{
    const void* sys_mem;
    uint32_t row_pitch;
    uint32_t slice_pitch;
};
static_assert(sizeof(D11SubresourceData) == 16u);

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
static_assert(sizeof(D11Texture2DDesc) == 44u);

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
static_assert(sizeof(D11InputElementDesc) == 32u);

struct D11Viewport
{
    float top_left_x;
    float top_left_y;
    float width;
    float height;
    float min_depth;
    float max_depth;
};
static_assert(sizeof(D11Viewport) == 24u);

struct D11MappedSubresource
{
    void* data;
    uint32_t row_pitch;
    uint32_t depth_pitch;
};
static_assert(sizeof(D11MappedSubresource) == 16u);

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
static_assert(sizeof(D11DepthStencilDesc) == 52u);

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
static_assert(sizeof(D11RenderTargetBlendDesc) == 32u);

struct D11BlendDesc
{
    int32_t alpha_to_coverage;
    int32_t independent_blend;
    D11RenderTargetBlendDesc rt[8];
};
static_assert(sizeof(D11BlendDesc) == 264u);

struct D11SamplerDesc
{
    uint32_t filter;
    uint32_t addr_u;
    uint32_t addr_v;
    uint32_t addr_w;
    float mip_lod_bias;
    uint32_t max_anisotropy;
    uint32_t comparison_func;
    float border_color[4];
    float min_lod;
    float max_lod;
};
static_assert(sizeof(D11SamplerDesc) == 52u);

struct D11Vert
{
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
};

// Typed COM vtable callers for d3d11_host (strict-aliasing & -Wpedantic clean)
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

static inline HRESULT create_srv(void* dev, void* res, const void* desc, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, void*, const void*, void**);
    return vtbl_fn<Fn>(dev, 7u)(static_cast<ID3D11DeviceImpl*>(dev), res, desc, out);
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

static inline HRESULT create_vs(void* dev, const void* bc, SIZE_T bc_len, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, SIZE_T, void*, void**);
    return vtbl_fn<Fn>(dev, 12u)(static_cast<ID3D11DeviceImpl*>(dev), bc, bc_len, nullptr, out);
}

static inline HRESULT create_ps(void* dev, const void* bc, SIZE_T bc_len, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, SIZE_T, void*, void**);
    return vtbl_fn<Fn>(dev, 15u)(static_cast<ID3D11DeviceImpl*>(dev), bc, bc_len, nullptr, out);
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

static inline HRESULT create_sampler(void* dev, const D11SamplerDesc* desc, void** out)
{
    using Fn = HRESULT (*)(ID3D11DeviceImpl*, const void*, void**);
    return vtbl_fn<Fn>(dev, 23u)(static_cast<ID3D11DeviceImpl*>(dev), desc, out);
}

static inline void state_get_desc(void* state, void* out_desc)
{
    using Fn = void (*)(ID3D11StateImpl*, void*);
    vtbl_fn<Fn>(state, 7u)(static_cast<ID3D11StateImpl*>(state), out_desc);
}

static inline void vs_set_cb(void* ctx, UINT start, UINT n, void* const* bufs)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT, ID3D11BufferImpl* const*);
    ID3D11BufferImpl* typed[8] = {};
    for (UINT i = 0u; i < n && i < 8u; ++i)
        typed[i] = static_cast<ID3D11BufferImpl*>(bufs[i]);
    vtbl_fn<Fn>(ctx, 7u)(static_cast<ID3D11ContextImpl*>(ctx), start, n, typed);
}

static inline void ps_set_srv(void* ctx, UINT start, UINT n, void* const* srvs)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT, ID3D11SRVImpl* const*);
    ID3D11SRVImpl* typed[8] = {};
    for (UINT i = 0u; i < n && i < 8u; ++i)
        typed[i] = static_cast<ID3D11SRVImpl*>(srvs[i]);
    vtbl_fn<Fn>(ctx, 8u)(static_cast<ID3D11ContextImpl*>(ctx), start, n, typed);
}

static inline void ps_set_shader(void* ctx, void* ps)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11ShaderImpl*, void*, UINT);
    vtbl_fn<Fn>(ctx, 9u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11ShaderImpl*>(ps), nullptr, 0u);
}

static inline void ps_set_samplers(void* ctx, UINT start, UINT n, void* const* samps)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT, ID3D11StateImpl* const*);
    ID3D11StateImpl* typed[8] = {};
    for (UINT i = 0u; i < n && i < 8u; ++i)
        typed[i] = static_cast<ID3D11StateImpl*>(samps[i]);
    vtbl_fn<Fn>(ctx, 10u)(static_cast<ID3D11ContextImpl*>(ctx), start, n, typed);
}

static inline void vs_set_shader(void* ctx, void* vs)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11ShaderImpl*, void*, UINT);
    vtbl_fn<Fn>(ctx, 11u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11ShaderImpl*>(vs), nullptr, 0u);
}

static inline void draw_indexed(void* ctx, UINT count, UINT start, INT base_v)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT, INT);
    vtbl_fn<Fn>(ctx, 12u)(static_cast<ID3D11ContextImpl*>(ctx), count, start, base_v);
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

static inline void ps_set_cb(void* ctx, UINT start, UINT n, void* const* bufs)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, UINT, ID3D11BufferImpl* const*);
    ID3D11BufferImpl* typed[8] = {};
    for (UINT i = 0u; i < n && i < 8u; ++i)
        typed[i] = static_cast<ID3D11BufferImpl*>(bufs[i]);
    vtbl_fn<Fn>(ctx, 16u)(static_cast<ID3D11ContextImpl*>(ctx), start, n, typed);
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

static inline void ia_set_ib(void* ctx, void* ib, UINT fmt, UINT offset)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11BufferImpl*, UINT, UINT);
    vtbl_fn<Fn>(ctx, 19u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11BufferImpl*>(ib), fmt, offset);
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

static inline void om_set_blend(void* ctx, void* bs)
{
    using Fn = void (*)(ID3D11ContextImpl*, ID3D11StateImpl*, const float*, UINT);
    vtbl_fn<Fn>(ctx, 35u)(static_cast<ID3D11ContextImpl*>(ctx), static_cast<ID3D11StateImpl*>(bs), nullptr,
                          0xFFFFFFFFu);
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

static inline void om_get_rt(void* ctx, UINT n, void** out_rtvs, void** out_dsv)
{
    using Fn = void (*)(ID3D11ContextImpl*, UINT, ID3D11RTVImpl**, void**);
    ID3D11RTVImpl* typed[8] = {};
    vtbl_fn<Fn>(ctx, 89u)(static_cast<ID3D11ContextImpl*>(ctx), n, typed, out_dsv);
    for (UINT i = 0u; i < n && i < 8u; ++i)
        out_rtvs[i] = typed[i];
}

} // namespace d11call

template <typename Fn> static inline Fn proc_to_fn(void* proc)
{
    Fn fn = nullptr;
    static_assert(sizeof(fn) == sizeof(proc));
    std::memcpy(&fn, &proc, sizeof(fn));
    return fn;
}

// Helper: wrap raw SHEX instruction words into a valid DXBC container blob.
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
    if (d11call::map(ctx, rt_tex, 1u /* D3D11_MAP_READ */, &mapped) != DX_S_OK || !mapped.data)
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
        {"POSITION", 0u, 2u /* R32G32B32A32_FLOAT */, 0u, 0u, 0u, 0u},
        {"COLOR", 0u, 2u /* R32G32B32A32_FLOAT */, 0u, 16u, 0u, 0u},
        {"TEXCOORD", 0u, 16u /* R32G32_FLOAT */, 0u, 32u, 0u, 0u},
    };
    void* il = nullptr;
    (void)d11call::create_input_layout(dev, kElems, 3u, nullptr, 0u, &il);
    return il;
}

// ------------------------------------------------------------------
// Test 1: D3D11 cb0..cb3 binding + DXBC VS/PS dp4/mad/mul/add/rsq/movc
// ------------------------------------------------------------------

static int test_d3d11_cbuffers_and_dxbc_ops()
{
    using d3d11_host::HRESULT;
    using d3d11_host::UINT;
    void* dev = nullptr;
    void* ctx = nullptr;
    UINT fl = 0u;
    EXPECT_EQ(d3d11_host::D3D11CreateDevice(nullptr, 5 /* WARP */, nullptr, 0u, nullptr, 0u, 7u, &dev, &fl, &ctx),
              DX_S_OK);
    ASSERT_TRUE(dev != nullptr && ctx != nullptr);

    D11Texture2DDesc rtd = {64u, 64u, 1u, 1u, 87u /* BGRA8 */, 1u, 0u, 0u, 0x20u, 0u, 0u};
    void* rt_tex = nullptr;
    void* rtv = nullptr;
    EXPECT_EQ(d11call::create_texture2d(dev, &rtd, nullptr, &rt_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_rtv(dev, rt_tex, nullptr, &rtv), DX_S_OK);
    ASSERT_TRUE(rt_tex != nullptr && rtv != nullptr);

    d11call::om_set_rt(ctx, 1u, &rtv, nullptr);
    D11Viewport vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    d11call::rs_set_vp(ctx, &vp);
    const float bg[4] = {0.1f, 0.1f, 0.2f, 1.0f};
    d11call::clear_rtv(ctx, rtv, bg);

    // Assemble VS:
    //   o0.x..w = dp4(v0, cb0[0..3])
    //   r0 = mad(v1, cb1[0], cb2[0])
    //   r1 = rsq(cb3[0])
    //   r2 = mul(r0, r1)
    //   r3 = add(r2, cb3[1])
    //   r4 = lt(cb3[0], imm4(5, 5, 5, 5))
    //   o1 = movc(r4, r3, imm4(0, 0.75, 0, 1))
    //   o2 = mov(v2)
    std::vector<uint32_t> vs_w;
    auto push_imm4 = [](std::vector<uint32_t>& w, float a, float b, float c, float d)
    {
        w.push_back(DXBC_ENCODE_OP_IMM4());
        w.push_back(f2bits(a));
        w.push_back(f2bits(b));
        w.push_back(f2bits(c));
        w.push_back(f2bits(d));
    };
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

    vs_w.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_VERTEX, 5u, 0u));
    vs_w.push_back(0u);
    for (uint32_t row = 0u; row < 4u; ++row)
    {
        size_t p = begin_inst(vs_w, DXBC_OP_DP4);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 1u << row));
        vs_w.push_back(0u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(0u);
        vs_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(0u); // cb0
        vs_w.push_back(row);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_MAD);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
        vs_w.push_back(0u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(1u);
        vs_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(1u); // cb1[0]
        vs_w.push_back(0u);
        vs_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(2u); // cb2[0]
        vs_w.push_back(0u);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_RSQ);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
        vs_w.push_back(1u);
        vs_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(3u); // cb3[0]
        vs_w.push_back(0u);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_MUL);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
        vs_w.push_back(2u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(0u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(1u);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_ADD);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
        vs_w.push_back(3u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(2u);
        vs_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(3u); // cb3[1]
        vs_w.push_back(1u);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_LT);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
        vs_w.push_back(4u);
        vs_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(3u); // cb3[0]
        vs_w.push_back(0u);
        push_imm4(vs_w, 5.0f, 5.0f, 5.0f, 5.0f);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_MOVC);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        vs_w.push_back(1u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(4u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(3u);
        push_imm4(vs_w, 0.0f, 0.75f, 0.0f, 1.0f);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_MOV);
        vs_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        vs_w.push_back(2u);
        vs_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        vs_w.push_back(2u);
        end_inst(vs_w, p);
    }
    {
        size_t p = begin_inst(vs_w, DXBC_OP_RET);
        end_inst(vs_w, p);
    }
    vs_w[1] = static_cast<uint32_t>(vs_w.size());
    std::vector<uint8_t> vs_bc = build_dxbc(vs_w);

    // Assemble PS: o0 = mul(v1, cb0[0]); ret;
    std::vector<uint32_t> ps_w;
    ps_w.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u));
    ps_w.push_back(0u);
    {
        size_t p = begin_inst(ps_w, DXBC_OP_MUL);
        ps_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        ps_w.push_back(0u);
        ps_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        ps_w.push_back(1u);
        ps_w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        ps_w.push_back(0u);
        ps_w.push_back(0u);
        end_inst(ps_w, p);
    }
    {
        size_t p = begin_inst(ps_w, DXBC_OP_RET);
        end_inst(ps_w, p);
    }
    ps_w[1] = static_cast<uint32_t>(ps_w.size());
    std::vector<uint8_t> ps_bc = build_dxbc(ps_w);

    void* vs = nullptr;
    void* ps = nullptr;
    EXPECT_EQ(d11call::create_vs(dev, vs_bc.data(), vs_bc.size(), &vs), DX_S_OK);
    EXPECT_EQ(d11call::create_ps(dev, ps_bc.data(), ps_bc.size(), &ps), DX_S_OK);
    ASSERT_TRUE(vs != nullptr && ps != nullptr);

    // Create cb0..cb3 for VS and cb0 for PS.
    const float cb0_data[16] = {
        0.5f, 0.0f, 0.0f, 0.25f, // out.x = 0.5*x + 0.25
        0.0f, 0.5f, 0.0f, 0.0f,  // out.y = 0.5*y
        0.0f, 0.0f, 1.0f, 0.0f,  // out.z = z
        0.0f, 0.0f, 0.0f, 1.0f,  // out.w = 1
    };
    const float cb1_data[4] = {0.8f, 1.0f, 0.0f, 1.0f};
    const float cb2_data[4] = {0.1f, 0.3f, 0.0f, 0.0f};
    const float cb3_data[8] = {4.0f, 16.0f, 1.0f, 1.0f, 0.25f, 0.375f, 0.5f, 0.0f};
    const float pscb_data[4] = {1.0f, 1.0f, 0.5f, 1.0f};

    auto make_cb = [&](const float* data, uint32_t bytes) -> void*
    {
        D11BufferDesc bd = {bytes, 0u, 4u /* CONSTANT_BUFFER */, 0u, 0u, 0u};
        D11SubresourceData sd = {data, bytes, 0u};
        void* b = nullptr;
        (void)d11call::create_buffer(dev, &bd, &sd, &b);
        return b;
    };
    void* vs_cbs[4] = {
        make_cb(cb0_data, sizeof(cb0_data)),
        make_cb(cb1_data, sizeof(cb1_data)),
        make_cb(cb2_data, sizeof(cb2_data)),
        make_cb(cb3_data, sizeof(cb3_data)),
    };
    void* ps_cb0 = make_cb(pscb_data, sizeof(pscb_data));
    ASSERT_TRUE(vs_cbs[0] && vs_cbs[1] && vs_cbs[2] && vs_cbs[3] && ps_cb0);

    // Quad [-1, 1]^2 -> transformed to X in [-0.25, 0.75] (px [24,56)), Y in [-0.5, 0.5] (px [16,48)).
    const D11Vert verts[6] = {
        {-1.0f, 1.0f, 0.3f, 1.0f, 0.5f, 0.2f, 0.0f, 1.0f, 0.0f, 0.0f},
        {1.0f, 1.0f, 0.3f, 1.0f, 0.5f, 0.2f, 0.0f, 1.0f, 1.0f, 0.0f},
        {1.0f, -1.0f, 0.3f, 1.0f, 0.5f, 0.2f, 0.0f, 1.0f, 1.0f, 1.0f},
        {-1.0f, 1.0f, 0.3f, 1.0f, 0.5f, 0.2f, 0.0f, 1.0f, 0.0f, 0.0f},
        {1.0f, -1.0f, 0.3f, 1.0f, 0.5f, 0.2f, 0.0f, 1.0f, 1.0f, 1.0f},
        {-1.0f, -1.0f, 0.3f, 1.0f, 0.5f, 0.2f, 0.0f, 1.0f, 0.0f, 1.0f},
    };
    D11BufferDesc vbd = {static_cast<uint32_t>(sizeof(verts)), 0u, 1u /* VB */, 0u, 0u, 0u};
    D11SubresourceData vsd = {verts, static_cast<uint32_t>(sizeof(verts)), 0u};
    void* vb = nullptr;
    EXPECT_EQ(d11call::create_buffer(dev, &vbd, &vsd, &vb), DX_S_OK);
    void* il = d11_create_standard_il(dev);
    ASSERT_TRUE(vb != nullptr && il != nullptr);

    d11call::ia_set_il(ctx, il);
    d11call::ia_set_vb(ctx, 0u, vb, static_cast<uint32_t>(sizeof(D11Vert)), 0u);
    d11call::ia_set_topo(ctx, 4u /* TRIANGLELIST */);
    d11call::vs_set_shader(ctx, vs);
    d11call::ps_set_shader(ctx, ps);
    d11call::vs_set_cb(ctx, 0u, 4u, vs_cbs);
    d11call::ps_set_cb(ctx, 0u, 1u, &ps_cb0);

    // Release caller's local ref on cb0 before Draw to verify context refcounting (no ASan UAF).
    d11call::release(vs_cbs[0]);
    vs_cbs[0] = nullptr;

    d11call::draw(ctx, 6u, 0u);

    // Inside transformed quad (40, 32): expected (0.5, 0.75, 0.25, 1.0) => (127, 191, 63, 255).
    uint32_t inside = d11_read_pixel(ctx, rt_tex, 40u, 32u);
    EXPECT_TRUE(near_u8(px_r(inside), 127, 4));
    EXPECT_TRUE(near_u8(px_g(inside), 191, 4));
    EXPECT_TRUE(near_u8(px_b(inside), 63, 4));
    EXPECT_TRUE(near_u8(px_a(inside), 255, 2));

    // Outside transformed quad (8, 32): remains background (25, 25, 51, 255).
    uint32_t outside = d11_read_pixel(ctx, rt_tex, 8u, 32u);
    EXPECT_TRUE(near_u8(px_r(outside), 25, 2));
    EXPECT_TRUE(near_u8(px_g(outside), 25, 2));
    EXPECT_TRUE(near_u8(px_b(outside), 51, 2));

    for (int i = 1; i < 4; ++i)
        d11call::release(vs_cbs[i]);
    d11call::release(ps_cb0);
    d11call::release(vb);
    d11call::release(il);
    d11call::release(vs);
    d11call::release(ps);
    d11call::release(rtv);
    d11call::release(rt_tex);
    d11call::release(ctx);
    d11call::release(dev);
    return 0;
}

// ------------------------------------------------------------------
// Test 2: D3D11 2D texture sampling (nearest/bilinear, WRAP/CLAMP/MIRROR)
// ------------------------------------------------------------------

static int test_d3d11_texture_sampling_modes()
{
    using d3d11_host::HRESULT;
    using d3d11_host::UINT;
    void* dev = nullptr;
    void* ctx = nullptr;
    EXPECT_EQ(d3d11_host::D3D11CreateDevice(nullptr, 5, nullptr, 0u, nullptr, 0u, 7u, &dev, nullptr, &ctx), DX_S_OK);
    ASSERT_TRUE(dev != nullptr && ctx != nullptr);

    D11Texture2DDesc rtd = {64u, 64u, 1u, 1u, 87u, 1u, 0u, 0u, 0x20u, 0u, 0u};
    void* rt_tex = nullptr;
    void* rtv = nullptr;
    EXPECT_EQ(d11call::create_texture2d(dev, &rtd, nullptr, &rt_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_rtv(dev, rt_tex, nullptr, &rtv), DX_S_OK);
    d11call::om_set_rt(ctx, 1u, &rtv, nullptr);
    D11Viewport vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    d11call::rs_set_vp(ctx, &vp);

    // 2x2 RGBA8 texture: (0,0)=Red, (1,0)=Green, (0,1)=Blue, (1,1)=White
    const uint8_t tex_px[16] = {
        255, 0,   0,   255, // (0,0) red
        0,   255, 0,   255, // (1,0) green
        0,   0,   255, 255, // (0,1) blue
        255, 255, 255, 255  // (1,1) white
    };
    D11Texture2DDesc td = {2u, 2u, 1u, 1u, 28u /* RGBA8 */, 1u, 0u, 0u, 0x08u, 0u, 0u};
    D11SubresourceData tsd = {tex_px, 8u, 16u};
    void* tex = nullptr;
    void* srv = nullptr;
    EXPECT_EQ(d11call::create_texture2d(dev, &td, &tsd, &tex), DX_S_OK);
    EXPECT_EQ(d11call::create_srv(dev, tex, nullptr, &srv), DX_S_OK);
    ASSERT_TRUE(tex != nullptr && srv != nullptr);

    // PS bytecode: sample o0, v2, t0, s0; ret;
    std::vector<uint32_t> ps_w;
    ps_w.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u));
    ps_w.push_back(0u);
    {
        size_t pos = ps_w.size();
        ps_w.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_SAMPLE, 0u, 0u));
        ps_w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        ps_w.push_back(0u);
        ps_w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        ps_w.push_back(2u);
        ps_w.push_back(DXBC_ENCODE_OP_RES_OR_SAMP(DXBC_OPERAND_RESOURCE));
        ps_w.push_back(0u);
        ps_w.push_back(DXBC_ENCODE_OP_RES_OR_SAMP(DXBC_OPERAND_SAMPLER));
        ps_w.push_back(0u);
        uint32_t len = static_cast<uint32_t>(ps_w.size() - pos);
        ps_w[pos] |= ((len & 0x7Fu) << 24);
    }
    ps_w.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u));
    ps_w[1] = static_cast<uint32_t>(ps_w.size());
    std::vector<uint8_t> ps_bc = build_dxbc(ps_w);
    void* ps = nullptr;
    EXPECT_EQ(d11call::create_ps(dev, ps_bc.data(), ps_bc.size(), &ps), DX_S_OK);

    // Full-screen quad with UV [0, 1]^2 using indexed drawing (R16_UINT).
    D11Vert quad[4] = {
        {-1.0f, 1.0f, 0.5f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 0.0f, 0.0f},
        {1.0f, 1.0f, 0.5f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 0.0f},
        {1.0f, -1.0f, 0.5f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f},
        {-1.0f, -1.0f, 0.5f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 0.0f, 1.0f},
    };
    const uint16_t indices[6] = {0u, 1u, 2u, 0u, 2u, 3u};
    D11BufferDesc vbd = {static_cast<uint32_t>(sizeof(quad)), 0u, 1u, 0u, 0u, 0u};
    D11SubresourceData vsd = {quad, static_cast<uint32_t>(sizeof(quad)), 0u};
    D11BufferDesc ibd = {static_cast<uint32_t>(sizeof(indices)), 0u, 2u, 0u, 0u, 0u};
    D11SubresourceData isd = {indices, static_cast<uint32_t>(sizeof(indices)), 0u};
    void* vb = nullptr;
    void* ib = nullptr;
    EXPECT_EQ(d11call::create_buffer(dev, &vbd, &vsd, &vb), DX_S_OK);
    EXPECT_EQ(d11call::create_buffer(dev, &ibd, &isd, &ib), DX_S_OK);
    void* il = d11_create_standard_il(dev);

    D11DepthStencilDesc dsd = {};
    dsd.depth_enable = 0;
    void* dss_off = nullptr;
    EXPECT_EQ(d11call::create_dss(dev, &dsd, &dss_off), DX_S_OK);

    d11call::ia_set_il(ctx, il);
    d11call::ia_set_vb(ctx, 0u, vb, static_cast<uint32_t>(sizeof(D11Vert)), 0u);
    d11call::ia_set_ib(ctx, ib, 57u /* R16_UINT */, 0u);
    d11call::ia_set_topo(ctx, 4u);
    d11call::ps_set_shader(ctx, ps);
    d11call::ps_set_srv(ctx, 0u, 1u, &srv);
    d11call::om_set_dss(ctx, dss_off, 0u);

    // 1. Bilinear + CLAMP: center (32, 32) averages all 4 texels -> (127, 127, 127).
    D11SamplerDesc sd_lin = {};
    sd_lin.filter = 0x15u; // D3D11_FILTER_MIN_MAG_MIP_LINEAR
    sd_lin.addr_u = 3u;    // CLAMP
    sd_lin.addr_v = 3u;
    void* samp_lin = nullptr;
    EXPECT_EQ(d11call::create_sampler(dev, &sd_lin, &samp_lin), DX_S_OK);
    d11call::ps_set_samplers(ctx, 0u, 1u, &samp_lin);
    d11call::draw_indexed(ctx, 6u, 0u, 0);
    uint32_t c_lin = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(c_lin), 127, 8));
    EXPECT_TRUE(near_u8(px_g(c_lin), 127, 8));
    EXPECT_TRUE(near_u8(px_b(c_lin), 127, 8));

    // 2. Nearest with constant UV = (1.25, 0.25): WRAP -> Red(0,0), CLAMP -> Green(1,0), MIRROR -> Green(1,0).
    for (int i = 0; i < 4; ++i)
    {
        quad[i].u = 1.25f;
        quad[i].v = 0.25f;
    }
    d11call::update_subresource(ctx, vb, quad, static_cast<uint32_t>(sizeof(quad)));

    auto test_addr = [&](uint32_t addr_mode, int exp_r, int exp_g, int exp_b) -> int
    {
        D11SamplerDesc sd = {};
        sd.filter = 0x00u; // D3D11_FILTER_MIN_MAG_MIP_POINT
        sd.addr_u = addr_mode;
        sd.addr_v = addr_mode;
        void* s = nullptr;
        EXPECT_EQ(d11call::create_sampler(dev, &sd, &s), DX_S_OK);
        d11call::ps_set_samplers(ctx, 0u, 1u, &s);
        d11call::draw_indexed(ctx, 6u, 0u, 0);
        uint32_t px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
        d11call::release(s);
        EXPECT_TRUE(near_u8(px_r(px), exp_r, 2));
        EXPECT_TRUE(near_u8(px_g(px), exp_g, 2));
        EXPECT_TRUE(near_u8(px_b(px), exp_b, 2));
        return 0;
    };
    if (test_addr(1u /* WRAP */, 255, 0, 0))
        return 1;
    if (test_addr(3u /* CLAMP */, 0, 255, 0))
        return 1;
    if (test_addr(2u /* MIRROR */, 0, 255, 0))
        return 1;

    // 3. Constant UV = (1.75, 0.25): MIRROR reflects back to Red(0,0), while WRAP yields Green(1,0).
    for (int i = 0; i < 4; ++i)
    {
        quad[i].u = 1.75f;
        quad[i].v = 0.25f;
    }
    d11call::update_subresource(ctx, vb, quad, static_cast<uint32_t>(sizeof(quad)));
    if (test_addr(2u /* MIRROR */, 255, 0, 0))
        return 1;
    if (test_addr(1u /* WRAP */, 0, 255, 0))
        return 1;

    d11call::release(samp_lin);
    d11call::release(dss_off);
    d11call::release(il);
    d11call::release(ib);
    d11call::release(vb);
    d11call::release(ps);
    d11call::release(srv);
    d11call::release(tex);
    d11call::release(rtv);
    d11call::release(rt_tex);
    d11call::release(ctx);
    d11call::release(dev);
    return 0;
}

// ------------------------------------------------------------------
// Test 3: D3D11 Depth/Stencil View, Z-buffer occlusion & depth modes
// ------------------------------------------------------------------

static int test_d3d11_depth_stencil_and_dsv()
{
    using d3d11_host::BYTE;
    using d3d11_host::HRESULT;
    void* dev = nullptr;
    void* ctx = nullptr;
    EXPECT_EQ(d3d11_host::D3D11CreateDevice(nullptr, 5, nullptr, 0u, nullptr, 0u, 7u, &dev, nullptr, &ctx), DX_S_OK);
    ASSERT_TRUE(dev != nullptr && ctx != nullptr);

    D11Texture2DDesc rtd = {64u, 64u, 1u, 1u, 87u, 1u, 0u, 0u, 0x20u, 0u, 0u};
    D11Texture2DDesc dtd = {64u, 64u, 1u, 1u, 40u /* D32_FLOAT */, 1u, 0u, 0u, 0x40u, 0u, 0u};
    void* rt_tex = nullptr;
    void* rtv = nullptr;
    void* ds_tex = nullptr;
    void* dsv = nullptr;
    EXPECT_EQ(d11call::create_texture2d(dev, &rtd, nullptr, &rt_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_rtv(dev, rt_tex, nullptr, &rtv), DX_S_OK);
    EXPECT_EQ(d11call::create_texture2d(dev, &dtd, nullptr, &ds_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_dsv(dev, ds_tex, nullptr, &dsv), DX_S_OK);
    ASSERT_TRUE(rtv != nullptr && dsv != nullptr);

    d11call::om_set_rt(ctx, 1u, &rtv, dsv);
    void* got_rtv = nullptr;
    void* got_dsv = nullptr;
    d11call::om_get_rt(ctx, 1u, &got_rtv, &got_dsv);
    EXPECT_EQ(got_rtv, rtv);
    EXPECT_EQ(got_dsv, dsv);
    d11call::release(got_rtv);
    d11call::release(got_dsv);

    D11Viewport vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    d11call::rs_set_vp(ctx, &vp);
    const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    d11call::clear_rtv(ctx, rtv, black);
    d11call::clear_dsv(ctx, dsv, 1u /* D3D11_CLEAR_DEPTH */, 1.0f, static_cast<BYTE>(0u));

    void* il = d11_create_standard_il(dev);
    D11BufferDesc vbd = {static_cast<uint32_t>(sizeof(D11Vert) * 6u), 0u, 1u, 0u, 0u, 0u};
    void* vb = nullptr;
    EXPECT_EQ(d11call::create_buffer(dev, &vbd, nullptr, &vb), DX_S_OK);
    d11call::ia_set_il(ctx, il);
    d11call::ia_set_vb(ctx, 0u, vb, static_cast<uint32_t>(sizeof(D11Vert)), 0u);
    d11call::ia_set_topo(ctx, 4u);

    auto draw_quad = [&](float z, float r, float g, float b)
    {
        const D11Vert v[6] = {
            {-0.8f, 0.8f, z, 1.0f, r, g, b, 1.0f, 0.0f, 0.0f}, {0.8f, 0.8f, z, 1.0f, r, g, b, 1.0f, 1.0f, 0.0f},
            {0.8f, -0.8f, z, 1.0f, r, g, b, 1.0f, 1.0f, 1.0f}, {-0.8f, 0.8f, z, 1.0f, r, g, b, 1.0f, 0.0f, 0.0f},
            {0.8f, -0.8f, z, 1.0f, r, g, b, 1.0f, 1.0f, 1.0f}, {-0.8f, -0.8f, z, 1.0f, r, g, b, 1.0f, 0.0f, 1.0f},
        };
        d11call::update_subresource(ctx, vb, v, static_cast<uint32_t>(sizeof(v)));
        d11call::draw(ctx, 6u, 0u);
    };

    auto set_depth_mode = [&](int32_t en, uint32_t wr, uint32_t func) -> void*
    {
        D11DepthStencilDesc d = {};
        d.depth_enable = en;
        d.depth_write_mask = wr;
        d.depth_func = func;
        void* s = nullptr;
        (void)d11call::create_dss(dev, &d, &s);
        d11call::om_set_dss(ctx, s, 0u);
        return s;
    };

    // 1. LESS: near green (0.2) occludes far red (0.8).
    void* dss_less = set_depth_mode(1, 1u, 2u /* LESS */);
    D11DepthStencilDesc rb_desc = {};
    d11call::state_get_desc(dss_less, &rb_desc);
    EXPECT_EQ(rb_desc.depth_enable, 1);
    EXPECT_EQ(rb_desc.depth_write_mask, 1u);
    EXPECT_EQ(rb_desc.depth_func, 2u);

    draw_quad(0.2f, 0.0f, 1.0f, 0.0f);
    draw_quad(0.8f, 1.0f, 0.0f, 0.0f);
    uint32_t px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 0, 2));
    EXPECT_TRUE(near_u8(px_g(px), 255, 2));
    EXPECT_TRUE(near_u8(px_b(px), 0, 2));

    // 2. LEQUAL: blue at equal z=0.2 overwrites green.
    void* dss_lequal = set_depth_mode(1, 1u, 4u /* LESS_EQUAL */);
    draw_quad(0.2f, 0.0f, 0.0f, 1.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_b(px), 255, 2));

    // 3. NEVER: white at z=0.1 is rejected.
    void* dss_never = set_depth_mode(1, 1u, 1u /* NEVER */);
    draw_quad(0.1f, 1.0f, 1.0f, 1.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 0, 2));
    EXPECT_TRUE(near_u8(px_b(px), 255, 2));

    // 4. GREATER + write_mask=0: yellow at z=0.6 passes (> 0.2), depth stays 0.2,
    //    so cyan at z=0.3 still passes (> 0.2)!
    void* dss_gt_nowr = set_depth_mode(1, 0u, 5u /* GREATER */);
    draw_quad(0.6f, 1.0f, 1.0f, 0.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 255, 2));
    EXPECT_TRUE(near_u8(px_g(px), 255, 2));
    EXPECT_TRUE(near_u8(px_b(px), 0, 2));

    draw_quad(0.3f, 0.0f, 1.0f, 1.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 0, 2));
    EXPECT_TRUE(near_u8(px_g(px), 255, 2));
    EXPECT_TRUE(near_u8(px_b(px), 255, 2));

    // 5. ALWAYS + write_mask=1: magenta at z=0.9 passes & writes depth=0.9.
    void* dss_always = set_depth_mode(1, 1u, 8u /* ALWAYS */);
    draw_quad(0.9f, 1.0f, 0.0f, 1.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 255, 2));
    EXPECT_TRUE(near_u8(px_g(px), 0, 2));
    EXPECT_TRUE(near_u8(px_b(px), 255, 2));

    // 6. ClearRenderTargetView preserves explicit DSV depth (0.9); ClearDepthStencilView resets it to 1.0.
    d11call::clear_rtv(ctx, rtv, black);
    d11call::om_set_dss(ctx, dss_less, 0u);
    draw_quad(0.95f, 1.0f, 0.0f, 0.0f); // 0.95 < 0.9 is false -> rejected
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 0, 2));

    d11call::clear_dsv(ctx, dsv, 1u, 1.0f, static_cast<BYTE>(0u));
    draw_quad(0.95f, 1.0f, 0.0f, 0.0f); // 0.95 < 1.0 is true -> passes
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 255, 2));

    d11call::release(dss_less);
    d11call::release(dss_lequal);
    d11call::release(dss_never);
    d11call::release(dss_gt_nowr);
    d11call::release(dss_always);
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
// Test 4: D3D11 Alpha Blend & Additive Blend States
// ------------------------------------------------------------------

static int test_d3d11_alpha_blend_states()
{
    using d3d11_host::HRESULT;
    void* dev = nullptr;
    void* ctx = nullptr;
    EXPECT_EQ(d3d11_host::D3D11CreateDevice(nullptr, 5, nullptr, 0u, nullptr, 0u, 7u, &dev, nullptr, &ctx), DX_S_OK);
    ASSERT_TRUE(dev != nullptr && ctx != nullptr);

    D11Texture2DDesc rtd = {64u, 64u, 1u, 1u, 87u, 1u, 0u, 0u, 0x20u, 0u, 0u};
    void* rt_tex = nullptr;
    void* rtv = nullptr;
    EXPECT_EQ(d11call::create_texture2d(dev, &rtd, nullptr, &rt_tex), DX_S_OK);
    EXPECT_EQ(d11call::create_rtv(dev, rt_tex, nullptr, &rtv), DX_S_OK);
    d11call::om_set_rt(ctx, 1u, &rtv, nullptr);
    D11Viewport vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    d11call::rs_set_vp(ctx, &vp);

    D11DepthStencilDesc dsd = {};
    dsd.depth_enable = 0;
    void* dss_off = nullptr;
    EXPECT_EQ(d11call::create_dss(dev, &dsd, &dss_off), DX_S_OK);
    d11call::om_set_dss(ctx, dss_off, 0u);

    void* il = d11_create_standard_il(dev);
    D11BufferDesc vbd = {static_cast<uint32_t>(sizeof(D11Vert) * 6u), 0u, 1u, 0u, 0u, 0u};
    void* vb = nullptr;
    EXPECT_EQ(d11call::create_buffer(dev, &vbd, nullptr, &vb), DX_S_OK);
    d11call::ia_set_il(ctx, il);
    d11call::ia_set_vb(ctx, 0u, vb, static_cast<uint32_t>(sizeof(D11Vert)), 0u);
    d11call::ia_set_topo(ctx, 4u);

    auto draw_quad = [&](float r, float g, float b, float a)
    {
        const D11Vert v[6] = {
            {-0.9f, 0.9f, 0.5f, 1.0f, r, g, b, a, 0.0f, 0.0f}, {0.9f, 0.9f, 0.5f, 1.0f, r, g, b, a, 1.0f, 0.0f},
            {0.9f, -0.9f, 0.5f, 1.0f, r, g, b, a, 1.0f, 1.0f}, {-0.9f, 0.9f, 0.5f, 1.0f, r, g, b, a, 0.0f, 0.0f},
            {0.9f, -0.9f, 0.5f, 1.0f, r, g, b, a, 1.0f, 1.0f}, {-0.9f, -0.9f, 0.5f, 1.0f, r, g, b, a, 0.0f, 1.0f},
        };
        d11call::update_subresource(ctx, vb, v, static_cast<uint32_t>(sizeof(v)));
        d11call::draw(ctx, 6u, 0u);
    };

    // 1. Standard alpha blend (SRC_ALPHA / INV_SRC_ALPHA): 50% green over opaque red -> (127, 127, 0).
    const float red[4] = {1.0f, 0.0f, 0.0f, 1.0f};
    d11call::clear_rtv(ctx, rtv, red);
    D11BlendDesc bd_alpha = {};
    bd_alpha.rt[0].blend_enable = 1;
    bd_alpha.rt[0].src_blend = 5u;       // SRC_ALPHA
    bd_alpha.rt[0].dst_blend = 6u;       // INV_SRC_ALPHA
    bd_alpha.rt[0].blend_op = 1u;        // ADD
    bd_alpha.rt[0].src_blend_alpha = 2u; // ONE
    bd_alpha.rt[0].dst_blend_alpha = 1u; // ZERO
    bd_alpha.rt[0].blend_op_alpha = 1u;
    bd_alpha.rt[0].write_mask = 0x0Fu;
    void* bs_alpha = nullptr;
    EXPECT_EQ(d11call::create_blend_state(dev, &bd_alpha, &bs_alpha), DX_S_OK);
    d11call::om_set_blend(ctx, bs_alpha);
    draw_quad(0.0f, 1.0f, 0.0f, 0.5f);
    uint32_t px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 127, 3));
    EXPECT_TRUE(near_u8(px_g(px), 127, 3));
    EXPECT_TRUE(near_u8(px_b(px), 0, 2));
    EXPECT_TRUE(near_u8(px_a(px), 127, 3));

    // 2. Additive blend (ONE / ONE): (0.5, 0, 0) + (0, 0, 0.5) -> (127, 0, 127).
    const float half_red[4] = {0.5f, 0.0f, 0.0f, 1.0f};
    d11call::clear_rtv(ctx, rtv, half_red);
    D11BlendDesc bd_add = {};
    bd_add.rt[0].blend_enable = 1;
    bd_add.rt[0].src_blend = 2u; // ONE
    bd_add.rt[0].dst_blend = 2u; // ONE
    bd_add.rt[0].blend_op = 1u;  // ADD
    bd_add.rt[0].src_blend_alpha = 2u;
    bd_add.rt[0].dst_blend_alpha = 1u;
    bd_add.rt[0].blend_op_alpha = 1u;
    bd_add.rt[0].write_mask = 0x0Fu;
    void* bs_add = nullptr;
    EXPECT_EQ(d11call::create_blend_state(dev, &bd_add, &bs_add), DX_S_OK);
    d11call::om_set_blend(ctx, bs_add);
    draw_quad(0.0f, 0.0f, 0.5f, 1.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 127, 3));
    EXPECT_TRUE(near_u8(px_g(px), 0, 2));
    EXPECT_TRUE(near_u8(px_b(px), 127, 3));

    // 3. Replace blend (ONE / ZERO): overwrites cleanly.
    D11BlendDesc bd_rep = {};
    bd_rep.rt[0].blend_enable = 1;
    bd_rep.rt[0].src_blend = 2u; // ONE
    bd_rep.rt[0].dst_blend = 1u; // ZERO
    bd_rep.rt[0].blend_op = 1u;
    bd_rep.rt[0].src_blend_alpha = 2u;
    bd_rep.rt[0].dst_blend_alpha = 1u;
    bd_rep.rt[0].blend_op_alpha = 1u;
    bd_rep.rt[0].write_mask = 0x0Fu;
    void* bs_rep = nullptr;
    EXPECT_EQ(d11call::create_blend_state(dev, &bd_rep, &bs_rep), DX_S_OK);
    d11call::om_set_blend(ctx, bs_rep);
    draw_quad(0.0f, 0.5f, 0.25f, 1.0f);
    px = d11_read_pixel(ctx, rt_tex, 32u, 32u);
    EXPECT_TRUE(near_u8(px_r(px), 0, 2));
    EXPECT_TRUE(near_u8(px_g(px), 127, 3));
    EXPECT_TRUE(near_u8(px_b(px), 63, 3));

    d11call::release(bs_alpha);
    d11call::release(bs_add);
    d11call::release(bs_rep);
    d11call::release(dss_off);
    d11call::release(vb);
    d11call::release(il);
    d11call::release(rtv);
    d11call::release(rt_tex);
    d11call::release(ctx);
    d11call::release(dev);
    return 0;
}

// ------------------------------------------------------------------
// Test 5: OpenGL32 depth testing, depth mask, clear depth & depth range
// ------------------------------------------------------------------

static int test_opengl32_depth_and_depth_range()
{
    using namespace gl_host;
    HDC fake_dc = reinterpret_cast<HDC>(static_cast<uintptr_t>(0xDC00000100ULL));
    HGLRC rc = wglCreateContext(fake_dc);
    ASSERT_TRUE(rc != nullptr);
    ASSERT_TRUE(wglMakeCurrent(fake_dc, rc) != 0);

    glViewport(0, 0, 64, 64);
    glMatrixMode(GL_PROJECTION);
    glLoadIdentity();
    glOrtho(-1.0, 1.0, -1.0, 1.0, -1.0, 1.0);
    glMatrixMode(GL_MODELVIEW);
    glLoadIdentity();

    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClearDepth(1.0);
    glDepthRange(0.0, 1.0);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glEnable(GL_DEPTH_TEST);
    glDepthFunc(GL_LESS);

    auto draw_quad_z = [](float z, float r, float g, float b)
    {
        glBegin(GL_QUADS);
        glColor4f(r, g, b, 1.0f);
        glVertex3f(-0.9f, -0.9f, z);
        glVertex3f(0.9f, -0.9f, z);
        glVertex3f(0.9f, 0.9f, z);
        glVertex3f(-0.9f, 0.9f, z);
        glEnd();
    };

    // Near green (z=+0.5 -> depth=0.25) occludes far red (z=-0.5 -> depth=0.75).
    draw_quad_z(0.5f, 0.0f, 1.0f, 0.0f);
    draw_quad_z(-0.5f, 1.0f, 0.0f, 0.0f);
    GLubyte px[4] = {};
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 0, 2));

    // GL_LEQUAL at equal z=+0.5 overwrites with blue.
    glDepthFunc(GL_LEQUAL);
    draw_quad_z(0.5f, 0.0f, 0.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));

    // GL_NEVER rejects white even closer.
    glDepthFunc(GL_NEVER);
    draw_quad_z(0.9f, 1.0f, 1.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));

    // GL_GREATER with glDepthMask(GL_FALSE): yellow at z=-0.2 (depth=0.6 > 0.25) paints
    // without updating depth, so cyan at z=+0.2 (depth=0.4 > 0.25) also passes!
    glDepthFunc(GL_GREATER);
    glDepthMask(static_cast<GLboolean>(GL_FALSE));
    draw_quad_z(-0.2f, 1.0f, 1.0f, 0.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 0, 2));

    draw_quad_z(0.2f, 0.0f, 1.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));
    glDepthMask(static_cast<GLboolean>(GL_TRUE));

    // glDepthRange(0.2, 0.8) + glClearDepth(0.3):
    //   z=0.0 -> depth=0.5 (rejected by GL_LESS vs 0.3)
    //   z=+0.8 -> NDC -0.8 -> depth=0.26 (accepted by GL_LESS vs 0.3)
    glDepthRange(0.2, 0.8);
    glClearDepth(0.3);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glDepthFunc(GL_LESS);
    draw_quad_z(0.0f, 1.0f, 0.0f, 0.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));

    draw_quad_z(0.8f, 0.0f, 1.0f, 0.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));

    EXPECT_EQ(wglMakeCurrent(nullptr, nullptr), 1);
    EXPECT_EQ(wglDeleteContext(rc), 1);
    return 0;
}

// ------------------------------------------------------------------
// Test 6: OpenGL32 2D textures (bilinear/nearest, wrap, env, perspective UV)
// ------------------------------------------------------------------

static int test_opengl32_textures_and_perspective_uv()
{
    using namespace gl_host;
    HDC fake_dc = reinterpret_cast<HDC>(static_cast<uintptr_t>(0xDC00000200ULL));
    HGLRC rc = wglCreateContext(fake_dc);
    ASSERT_TRUE(rc != nullptr);
    ASSERT_TRUE(wglMakeCurrent(fake_dc, rc) != 0);

    glViewport(0, 0, 64, 64);
    glMatrixMode(GL_PROJECTION);
    glLoadIdentity();
    glOrtho(-1.0, 1.0, -1.0, 1.0, -1.0, 1.0);
    glMatrixMode(GL_MODELVIEW);
    glLoadIdentity();
    glDisable(GL_DEPTH_TEST);

    GLuint tex = 0u;
    glGenTextures(1, &tex);
    ASSERT_TRUE(tex != 0u);
    glBindTexture(GL_TEXTURE_2D, tex);
    const GLubyte tex_rgba[16] = {
        255, 0,   0,   255, // (0,0) red
        0,   255, 0,   255, // (1,0) green
        0,   0,   255, 255, // (0,1) blue
        255, 255, 255, 255  // (1,1) white
    };
    glTexImage2D(GL_TEXTURE_2D, 0, static_cast<GLint>(GL_RGBA), 2, 2, 0, GL_RGBA, GL_UNSIGNED_BYTE, tex_rgba);
    glEnable(GL_TEXTURE_2D);

    auto draw_uv_quad = [](float u0, float v0, float u1, float v1, float cr, float cg, float cb)
    {
        glBegin(GL_QUADS);
        glColor4f(cr, cg, cb, 1.0f);
        glTexCoord2f(u0, v0);
        glVertex3f(-1.0f, -1.0f, 0.0f);
        glTexCoord2f(u1, v0);
        glVertex3f(1.0f, -1.0f, 0.0f);
        glTexCoord2f(u1, v1);
        glVertex3f(1.0f, 1.0f, 0.0f);
        glTexCoord2f(u0, v1);
        glVertex3f(-1.0f, 1.0f, 0.0f);
        glEnd();
    };

    // 1. Bilinear (GL_LINEAR) + GL_CLAMP_TO_EDGE: center averages all 4 texels -> (127, 127, 127).
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, static_cast<GLint>(GL_LINEAR));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, static_cast<GLint>(GL_LINEAR));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, static_cast<GLint>(GL_CLAMP_TO_EDGE));

    using GetTexParamIvFn = void (*)(GLenum, GLenum, GLint*);
    auto get_tex_param = proc_to_fn<GetTexParamIvFn>(wglGetProcAddress("glGetTexParameteriv"));
    ASSERT_TRUE(get_tex_param != nullptr);
    GLint q_filt = 0;
    get_tex_param(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, &q_filt);
    EXPECT_EQ(static_cast<GLenum>(q_filt), GL_LINEAR);

    draw_uv_quad(0.0f, 0.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f);
    GLubyte px[4] = {};
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 127, 10));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 127, 10));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 127, 10));

    // 2. Nearest + GL_REPEAT vs GL_CLAMP_TO_EDGE vs GL_MIRRORED_REPEAT at constant UV (1.25, 0.25) & (1.75, 0.25).
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, static_cast<GLint>(GL_NEAREST));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, static_cast<GLint>(GL_NEAREST));

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_REPEAT));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, static_cast<GLint>(GL_REPEAT));
    draw_uv_quad(1.25f, 0.25f, 1.25f, 0.25f, 1.0f, 1.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 0, 2));

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    draw_uv_quad(1.25f, 0.25f, 1.25f, 0.25f, 1.0f, 1.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_MIRRORED_REPEAT));
    draw_uv_quad(1.75f, 0.25f, 1.75f, 0.25f, 1.0f, 1.0f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 0, 2));

    // 3. GL_MODULATE vs GL_REPLACE on white texel (0.75, 0.75) with vertex color (0.5, 0.25, 1.0).
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    glTexEnvi(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, static_cast<GLint>(GL_MODULATE));
    draw_uv_quad(0.75f, 0.75f, 0.75f, 0.75f, 0.5f, 0.25f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 64, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));

    glTexEnvi(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, static_cast<GLint>(GL_REPLACE));
    draw_uv_quad(0.75f, 0.75f, 0.75f, 0.75f, 0.5f, 0.25f, 1.0f);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));

    // 4. Perspective-correct UV interpolation under glFrustum:
    //    2x1 texture: left=Red, right=Blue, GL_LINEAR + GL_CLAMP_TO_EDGE.
    //    Foreshortened quad spans NDC [-1, 1]^2 with left w=1.5 (u=0) and right w=4.5 (u=1).
    //    Screen midpoint x=32 has perspective-correct u = 0.25 (pure Red texel center!),
    //    whereas affine interpolation would give u = 0.5 (purple 127, 0, 127).
    const GLubyte grad_2x1[8] = {
        255, 0, 0,   255, // x=0 red
        0,   0, 255, 255  // x=1 blue
    };
    glTexImage2D(GL_TEXTURE_2D, 0, static_cast<GLint>(GL_RGBA), 2, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, grad_2x1);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, static_cast<GLint>(GL_LINEAR));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, static_cast<GLint>(GL_LINEAR));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, static_cast<GLint>(GL_CLAMP_TO_EDGE));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, static_cast<GLint>(GL_CLAMP_TO_EDGE));

    glMatrixMode(GL_PROJECTION);
    glLoadIdentity();
    glFrustum(-1.0, 1.0, -1.0, 1.0, 1.0, 10.0);
    glMatrixMode(GL_MODELVIEW);
    glLoadIdentity();

    glBegin(GL_QUADS);
    glColor4f(1.0f, 1.0f, 1.0f, 1.0f);
    glTexCoord2f(0.0f, 0.5f);
    glVertex3f(-1.5f, -1.5f, -1.5f);
    glTexCoord2f(1.0f, 0.5f);
    glVertex3f(4.5f, -4.5f, -4.5f);
    glTexCoord2f(1.0f, 0.5f);
    glVertex3f(4.5f, 4.5f, -4.5f);
    glTexCoord2f(0.0f, 0.5f);
    glVertex3f(-1.5f, 1.5f, -1.5f);
    glEnd();

    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(static_cast<int>(px[0]) >= 220);
    EXPECT_TRUE(static_cast<int>(px[2]) <= 35);

    glDeleteTextures(1, &tex);
    EXPECT_EQ(wglMakeCurrent(nullptr, nullptr), 1);
    EXPECT_EQ(wglDeleteContext(rc), 1);
    return 0;
}

// ------------------------------------------------------------------
// Test 7: OpenGL32 blending, scissor, face culling, arrays & safety
// ------------------------------------------------------------------

static int test_opengl32_blend_scissor_cull_and_arrays()
{
    using namespace gl_host;
    g_present_calls = 0;
    g_present_w = 0;
    g_present_h = 0;
    g_present_pixels.clear();

    HDC fake_dc = reinterpret_cast<HDC>(static_cast<uintptr_t>(0xDC00000300ULL));
    HGLRC rc = wglCreateContext(fake_dc);
    ASSERT_TRUE(rc != nullptr);
    ASSERT_TRUE(wglMakeCurrent(fake_dc, rc) != 0);

    glViewport(0, 0, 64, 64);
    glMatrixMode(GL_PROJECTION);
    glLoadIdentity();
    glOrtho(-1.0, 1.0, -1.0, 1.0, -1.0, 1.0);
    glMatrixMode(GL_MODELVIEW);
    glLoadIdentity();
    glDisable(GL_DEPTH_TEST);

    // 1. Scissor clipping on both glClear and triangle draw.
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glEnable(GL_SCISSOR_TEST);
    glScissor(16, 16, 32, 32);
    glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    GLubyte px[4] = {};
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));
    glReadPixels(4, 4, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 0, 2));

    glBegin(GL_QUADS);
    glColor4f(0.0f, 1.0f, 0.0f, 1.0f);
    glVertex2f(-1.0f, -1.0f);
    glVertex2f(1.0f, -1.0f);
    glVertex2f(1.0f, 1.0f);
    glVertex2f(-1.0f, 1.0f);
    glEnd();
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));
    glReadPixels(4, 4, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 0, 2));
    glDisable(GL_SCISSOR_TEST);

    // 2. Alpha blending (SRC_ALPHA/ONE_MINUS_SRC_ALPHA, additive ONE/ONE, and BlendFuncSeparate).
    glClearColor(1.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glBegin(GL_QUADS);
    glColor4f(0.0f, 1.0f, 0.0f, 0.5f);
    glVertex2f(-0.9f, -0.9f);
    glVertex2f(0.9f, -0.9f);
    glVertex2f(0.9f, 0.9f);
    glVertex2f(-0.9f, 0.9f);
    glEnd();
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 0, 2));

    glClearColor(0.5f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glBlendFunc(GL_ONE, GL_ONE);
    glBegin(GL_QUADS);
    glColor4f(0.0f, 0.0f, 0.5f, 1.0f);
    glVertex2f(-0.9f, -0.9f);
    glVertex2f(0.9f, -0.9f);
    glVertex2f(0.9f, 0.9f);
    glVertex2f(-0.9f, 0.9f);
    glEnd();
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 128, 3));

    using BlendSepFn = void (*)(GLenum, GLenum, GLenum, GLenum);
    auto blend_sep = proc_to_fn<BlendSepFn>(wglGetProcAddress("glBlendFuncSeparate"));
    ASSERT_TRUE(blend_sep != nullptr);
    blend_sep(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ZERO);
    glBegin(GL_QUADS);
    glColor4f(0.0f, 1.0f, 0.0f, 0.5f);
    glVertex2f(-0.9f, -0.9f);
    glVertex2f(0.9f, -0.9f);
    glVertex2f(0.9f, 0.9f);
    glVertex2f(-0.9f, 0.9f);
    glEnd();
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[3]), 128, 3));
    glDisable(GL_BLEND);

    // 3. Face culling (GL_CULL_FACE / glCullFace / glFrontFace).
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glEnable(GL_CULL_FACE);
    glCullFace(GL_BACK);
    glFrontFace(GL_CCW);

    // CW triangle in Y-up NDC: (-0.8, 0.8) -> (0.8, 0.8) -> (0.0, -0.8) is back-facing when CCW is front.
    auto draw_cw_tri = [](float r, float g, float b)
    {
        glBegin(GL_TRIANGLES);
        glColor4f(r, g, b, 1.0f);
        glVertex2f(-0.8f, 0.8f);
        glVertex2f(0.8f, 0.8f);
        glVertex2f(0.0f, -0.8f);
        glEnd();
    };
    draw_cw_tri(1.0f, 0.0f, 0.0f);
    glReadPixels(32, 40, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2)); // culled!

    glFrontFace(GL_CW);
    draw_cw_tri(1.0f, 0.0f, 0.0f);
    glReadPixels(32, 40, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2)); // drawn!

    glCullFace(GL_FRONT);
    draw_cw_tri(0.0f, 1.0f, 0.0f);
    glReadPixels(32, 40, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2)); // green culled, red remains!
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 0, 2));
    glDisable(GL_CULL_FACE);

    // 4. Vertex-array & indexed draws: GL_TRIANGLE_STRIP, GL_QUADS, GL_TRIANGLES (U16 & U32).
    const float strip_pos[8] = {-0.8f, -0.8f, 0.8f, -0.8f, -0.8f, 0.8f, 0.8f, 0.8f};
    const GLubyte strip_col[16] = {
        0, 255, 128, 255, 0, 255, 128, 255, 0, 255, 128, 255, 0, 255, 128, 255,
    };
    glEnableClientState(GL_VERTEX_ARRAY);
    glEnableClientState(GL_COLOR_ARRAY);
    glVertexPointer(2, GL_FLOAT, 0, strip_pos);
    glColorPointer(4, GL_UNSIGNED_BYTE, 0, strip_col);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 0, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 128, 2));

    const float quad_pos[8] = {-0.8f, -0.8f, 0.8f, -0.8f, 0.8f, 0.8f, -0.8f, 0.8f};
    const float quad_col[16] = {
        1.0f, 0.5f, 0.0f, 1.0f, 1.0f, 0.5f, 0.0f, 1.0f, 1.0f, 0.5f, 0.0f, 1.0f, 1.0f, 0.5f, 0.0f, 1.0f,
    };
    const GLushort idx16[6] = {0u, 1u, 2u, 0u, 2u, 3u};
    glVertexPointer(2, GL_FLOAT, 0, quad_pos);
    glColorPointer(4, GL_FLOAT, 0, quad_col);
    glDrawArrays(GL_QUADS, 0, 4);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 128, 3));

    const float blue_col[16] = {
        0.25f, 0.5f, 1.0f, 1.0f, 0.25f, 0.5f, 1.0f, 1.0f, 0.25f, 0.5f, 1.0f, 1.0f, 0.25f, 0.5f, 1.0f, 1.0f,
    };
    glColorPointer(4, GL_FLOAT, 0, blue_col);
    glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_SHORT, idx16);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 64, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 255, 2));

    const GLuint idx32[6] = {0u, 1u, 2u, 0u, 2u, 3u};
    glColorPointer(4, GL_FLOAT, 0, quad_col);
    glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_INT, idx32);
    glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    EXPECT_TRUE(near_u8(static_cast<int>(px[0]), 255, 2));
    EXPECT_TRUE(near_u8(static_cast<int>(px[1]), 128, 3));
    EXPECT_TRUE(near_u8(static_cast<int>(px[2]), 0, 2));

    // 5. wglSwapBuffers presentation + NaN/Inf/extreme rotation safety.
    EXPECT_EQ(wglSwapBuffers(fake_dc), 1);
    EXPECT_EQ(g_present_calls, 1);
    EXPECT_EQ(g_present_w, 64);
    EXPECT_EQ(g_present_h, 64);
    ASSERT_TRUE(g_present_pixels.size() == 64u * 64u);
    uint32_t swapped_px = g_present_pixels[31u * 64u + 32u];
    EXPECT_TRUE(near_u8(px_r(swapped_px), 255, 2));
    EXPECT_TRUE(near_u8(px_g(swapped_px), 128, 3));

    glPushMatrix();
    glRotatef(1.0e12f, 0.0f, 0.0f, 1.0f);
    glRotatef(std::numeric_limits<float>::infinity(), 0.0f, 0.0f, 1.0f);
    glRotatef(std::numeric_limits<float>::quiet_NaN(), 0.0f, 0.0f, 1.0f);
    glBegin(GL_TRIANGLES);
    glVertex3f(1.0e20f, -1.0e20f, 0.0f);
    glVertex3f(std::numeric_limits<float>::quiet_NaN(), 0.0f, 0.0f);
    glVertex3f(-1.0e20f, 1.0e20f, 0.0f);
    glEnd();
    glPopMatrix();

    EXPECT_EQ(wglMakeCurrent(nullptr, nullptr), 1);
    EXPECT_EQ(wglDeleteContext(rc), 1);
    return 0;
}

int main()
{
    if (test_d3d11_cbuffers_and_dxbc_ops())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_d3d11_texture_sampling_modes())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_d3d11_depth_stencil_and_dsv())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_d3d11_alpha_blend_states())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_opengl32_depth_and_depth_range())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_opengl32_textures_and_perspective_uv())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_opengl32_blend_scissor_cull_and_arrays())
        return ::duetos_host_test::finish_main(__FILE__);
    return ::duetos_host_test::finish_main(__FILE__);
}
