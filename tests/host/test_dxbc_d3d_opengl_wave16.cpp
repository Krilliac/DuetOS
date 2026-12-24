// tests/host/test_dxbc_d3d_opengl_wave16.cpp
//
// Hosted unit tests for Wave 16 Track 2:
//   1. DXBC container decoder & SM4/SM5 register-machine shader VM (dx_dxbc_vm.h)
//   2. HLSL compiler emitting executable SM4/SM5 bytecode (d3dcompiler.c)
//   3. Programmable VS+PS software rasterizer with perspective-correct interpolation,
//      32-bit float Z-buffer (all 8 comparison modes + depth write mask),
//      bilinear/nearest 2D texture sampling (wrap/clamp), and alpha blending (dx_raster.h)
//   4. Malformed / truncated / infinite-loop DXBC safety (bounds & step budget)
//   5. 32-bit opengl32_32 real 3D software rasterizer (matrix stacks, depth test,
//      2D textures, glBegin/glEnd + glDrawArrays/glDrawElements, alpha blend, BitBlt)

#include "host_test_helper.h"

#include "gl_host_threads.h"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

// ------------------------------------------------------------------
// Hosted dx_shared.h compatibility shim (matches tests/host/test_d3dcompiler.cpp)
// ------------------------------------------------------------------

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

#ifndef NULL
#define NULL ((void*)0)
#endif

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

#define DX_NO_BUILTIN

[[maybe_unused]] static inline void dx_memzero(void* p, SIZE_T n)
{
    std::memset(p, 0, n);
}
[[maybe_unused]] static inline void dx_memset(void* p, int v, SIZE_T n)
{
    std::memset(p, v, n);
}
[[maybe_unused]] static inline void dx_memcpy(void* dst, const void* src, SIZE_T n)
{
    std::memcpy(dst, src, n);
}
[[maybe_unused]] static inline int dx_guid_eq(const DxGuid* a, const DxGuid* b)
{
    if (!a || !b)
        return 0;
    return std::memcmp(a, b, sizeof(DxGuid)) == 0;
}
[[maybe_unused]] static inline void* dx_heap_alloc(SIZE_T n)
{
    return std::malloc(n ? n : 1u);
}
[[maybe_unused]] static inline void dx_heap_free(void* p)
{
    std::free(p);
}

static const DxGuid kIID_IUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

#define DX_BB_MAGIC 0x44584242u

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

[[maybe_unused]] static inline DxBackBuffer* dx_bb_create(HWND hwnd, UINT w, UINT h)
{
    if (w == 0u || h == 0u)
        return NULL;
    DxBackBuffer* bb = (DxBackBuffer*)dx_heap_alloc(sizeof(DxBackBuffer));
    if (!bb)
        return NULL;
    dx_memzero(bb, sizeof(DxBackBuffer));
    bb->width = w;
    bb->height = h;
    bb->pitch_bytes = w * 4u;
    bb->buffer_bytes = w * h * 4u;
    bb->pixels = (BYTE*)dx_heap_alloc(bb->buffer_bytes);
    if (!bb->pixels)
    {
        dx_heap_free(bb);
        return NULL;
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
    bb->depth = (float*)dx_heap_alloc((SIZE_T)count * sizeof(float));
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

[[maybe_unused]] static inline void dx_bb_clear_depth(DxBackBuffer* bb, float z)
{
    if (!dx_bb_ensure_depth(bb))
        return;
    for (UINT i = 0u; i < bb->depth_count; ++i)
        bb->depth[i] = z;
}

[[maybe_unused]] static inline void dx_bb_clear_rgba(DxBackBuffer* bb, float r, float g, float b, float a)
{
    if (!bb || !bb->pixels)
        return;
    auto clamp01 = [](float v) -> float { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); };
    BYTE br = (BYTE)(clamp01(r) * 255.0f);
    BYTE bg = (BYTE)(clamp01(g) * 255.0f);
    BYTE bb_ = (BYTE)(clamp01(b) * 255.0f);
    BYTE ba = (BYTE)(clamp01(a) * 255.0f);
    DWORD packed = ((DWORD)ba << 24) | ((DWORD)br << 16) | ((DWORD)bg << 8) | (DWORD)bb_;
    DWORD* p = (DWORD*)bb->pixels;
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

#define DUETOS_DX_SHARED_H 1

// ------------------------------------------------------------------
// Include DXBC VM, programmable rasterizer, and d3dcompiler.c
// ------------------------------------------------------------------

#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(attributes)
#pragma warning(push)
#pragma warning(disable : 4100 4244 4305 4456 4457)
#else
#define dllexport used
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

extern "C"
{
#include "../../userland/libs/d3dcompiler/d3dcompiler.c"
#include "../../userland/libs/dx_dxbc_vm.h"
#include "../../userland/libs/dx_raster.h"
}

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#undef __attribute__
#else
#pragma GCC diagnostic pop
#undef dllexport
#endif

// ------------------------------------------------------------------
// Include 32-bit opengl32_32.c inside an isolated host namespace
// ------------------------------------------------------------------

namespace gl32_host
{

static int g_bitblt_calls = 0;
static int g_bitblt_w = 0;
static int g_bitblt_h = 0;
static std::vector<uint32_t> g_bitblt_pixels;

static void* gl32_heap_alloc(unsigned bytes)
{
    return std::malloc(bytes ? bytes : 4u);
}

static void gl32_heap_free(void* p)
{
    std::free(p);
}

static int gl32_bitblt(void* target_dc, int w, int h, const void* px)
{
    if (!target_dc || w <= 0 || h <= 0 || !px)
        return 0;
    ++g_bitblt_calls;
    g_bitblt_w = w;
    g_bitblt_h = h;
    size_t count = (size_t)w * (size_t)h;
    g_bitblt_pixels.resize(count);
    std::memcpy(g_bitblt_pixels.data(), px, count * sizeof(uint32_t));
    return 1;
}

#define DUETOS_OPENGL32_32_HOST_SHIM 1
#if defined(_MSC_VER) && !defined(__clang__)
#define __declspec(x)
#pragma warning(push)
#pragma warning(disable : 4100 4244 4305 4456 4457)
#else
#define __declspec(x)
#define __stdcall
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#include "../../userland/libs/opengl32_32/opengl32_32.c"

#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#undef __declspec
#else
#pragma GCC diagnostic pop
#undef __declspec
#undef __stdcall
#endif
#undef DUETOS_OPENGL32_32_HOST_SHIM

} // namespace gl32_host

// ------------------------------------------------------------------
// Local test utilities
// ------------------------------------------------------------------

static bool near_f(float a, float b, float eps = 1e-3f)
{
    return std::fabs(a - b) <= eps;
}

static uint32_t bb_get_pixel(const DxBackBuffer* bb, UINT x, UINT y)
{
    return ((const DWORD*)bb->pixels)[y * bb->width + x];
}

static int px_r(uint32_t bgra)
{
    return (int)((bgra >> 16) & 0xFFu);
}
static int px_g(uint32_t bgra)
{
    return (int)((bgra >> 8) & 0xFFu);
}
static int px_b(uint32_t bgra)
{
    return (int)(bgra & 0xFFu);
}
static int px_a(uint32_t bgra)
{
    return (int)((bgra >> 24) & 0xFFu);
}

static bool near_u8(int a, int b, int tol = 4)
{
    int d = a - b;
    return d >= -tol && d <= tol;
}

// Wrap raw SHEX/SHDR instruction words (including version + length header) into a valid DXBC container.
static std::vector<BYTE> build_dxbc_container(const std::vector<UINT>& shex_words)
{
    const UINT chunk_data_bytes = (UINT)(shex_words.size() * 4u);
    const UINT chunk_off = 36u; // 32-byte header + 1 chunk offset entry
    const UINT total_size = chunk_off + 8u + chunk_data_bytes;
    std::vector<BYTE> buf(total_size, 0u);

    auto put32 = [&](size_t off, UINT v)
    {
        buf[off + 0] = (BYTE)(v & 0xFFu);
        buf[off + 1] = (BYTE)((v >> 8) & 0xFFu);
        buf[off + 2] = (BYTE)((v >> 16) & 0xFFu);
        buf[off + 3] = (BYTE)((v >> 24) & 0xFFu);
    };

    buf[0] = 'D';
    buf[1] = 'X';
    buf[2] = 'B';
    buf[3] = 'C';
    put32(20u, 1u); // version 1
    put32(24u, total_size);
    put32(28u, 1u); // 1 chunk
    put32(32u, chunk_off);
    put32(chunk_off + 0u, DXBC_CHUNK_SHEX);
    put32(chunk_off + 4u, chunk_data_bytes);
    for (size_t i = 0; i < shex_words.size(); ++i)
        put32(chunk_off + 8u + i * 4u, shex_words[i]);
    return buf;
}

static UINT f2bits(float f)
{
    UINT u = 0u;
    std::memcpy(&u, &f, 4u);
    return u;
}

// ------------------------------------------------------------------
// Test 1: HLSL compile -> DXBC decode -> VS cbuffer/matrix + PS texture/discard
// ------------------------------------------------------------------

static int test_hlsl_vs_ps_compile_and_exec()
{
    // Vertex shader: transforms position by 4x4 matrix in cb0[0..3], tints color by cb0[4], passes UV.
    static const char kVsSrc[] = "cbuffer SceneCB : register(b0) {\n"
                                 "    float4x4 mvp;\n"
                                 "    float4 tint;\n"
                                 "};\n"
                                 "struct VSIn {\n"
                                 "    float4 pos : POSITION;\n"
                                 "    float4 col : COLOR;\n"
                                 "    float2 uv  : TEXCOORD0;\n"
                                 "};\n"
                                 "struct VSOut {\n"
                                 "    float4 pos : SV_Position;\n"
                                 "    float4 col : COLOR;\n"
                                 "    float2 uv  : TEXCOORD0;\n"
                                 "};\n"
                                 "VSOut main(VSIn i) {\n"
                                 "    VSOut o;\n"
                                 "    o.pos = mul(i.pos, mvp);\n"
                                 "    o.col = i.col * tint;\n"
                                 "    o.uv = i.uv;\n"
                                 "    return o;\n"
                                 "}\n";

    // Pixel shader: samples texture, lerps with vertex color, clips transparent pixels (alpha < 0.5).
    static const char kPsSrc[] = "Texture2D tex0 : register(t0);\n"
                                 "SamplerState samp0 : register(s0);\n"
                                 "struct PSIn {\n"
                                 "    float4 pos : SV_Position;\n"
                                 "    float4 col : COLOR;\n"
                                 "    float2 uv  : TEXCOORD0;\n"
                                 "};\n"
                                 "float4 main(PSIn i) : SV_Target {\n"
                                 "    float4 t = tex0.Sample(samp0, i.uv);\n"
                                 "    clip(t.a - 0.5);\n"
                                 "    float4 blended = lerp(t, i.col, 0.25);\n"
                                 "    return saturate(blended);\n"
                                 "}\n";

    ID3DBlobImpl* vs_blob = nullptr;
    ID3DBlobImpl* ps_blob = nullptr;
    const UINT kRowMajorFlag = (1u << 3); // D3DCOMPILE_PACK_MATRIX_ROW_MAJOR
    HRESULT hvs = D3DCompile(kVsSrc, std::strlen(kVsSrc), "vs.hlsl", nullptr, nullptr, "main", "vs_5_0", kRowMajorFlag,
                             0u, &vs_blob, nullptr);
    HRESULT hps = D3DCompile(kPsSrc, std::strlen(kPsSrc), "ps.hlsl", nullptr, nullptr, "main", "ps_5_0", 0u, 0u,
                             &ps_blob, nullptr);
    EXPECT_EQ(hvs, DX_S_OK);
    EXPECT_EQ(hps, DX_S_OK);
    ASSERT_TRUE(vs_blob != nullptr && ps_blob != nullptr);

    DxbcProgram vs_prog;
    DxbcProgram ps_prog;
    ASSERT_TRUE(dxbc_decode(vs_blob->data, vs_blob->size, &vs_prog) == 1);
    ASSERT_TRUE(dxbc_decode(ps_blob->data, ps_blob->size, &ps_prog) == 1);
    EXPECT_EQ(vs_prog.stage, DXBC_STAGE_VERTEX);
    EXPECT_EQ(ps_prog.stage, DXBC_STAGE_PIXEL);
    EXPECT_TRUE(vs_prog.word_count > 4u);
    EXPECT_TRUE(ps_prog.word_count > 4u);

    // Row-major matrix that scales XY by 0.5, translates X by +0.25, keeps Z=0.4, W=1.0.
    // For row vector v = (x, y, z, 1), out = v * mvp:
    //   out.x = 0.5*x + 0.25*w
    //   out.y = 0.5*y
    //   out.z = 1.0*z
    //   out.w = 1.0*w
    float vs_cb_data[20] = {
        0.5f,  0.0f, 0.0f, 0.0f, // row 0
        0.0f,  0.5f, 0.0f, 0.0f, // row 1
        0.0f,  0.0f, 1.0f, 0.0f, // row 2
        0.25f, 0.0f, 0.0f, 1.0f, // row 3
        0.8f,  0.4f, 1.0f, 1.0f  // tint
    };

    // 2x2 RGBA8 texture:
    //   (0,0): transparent red (a=0 -> clipped/discarded!)
    //   (1,0): opaque green    (r=0, g=255, b=0, a=255)
    //   (0,1): opaque blue     (r=0, g=0, b=255, a=255)
    //   (1,1): opaque white    (r=255, g=255, b=255, a=255)
    BYTE tex_rgba[16] = {
        255, 0,   0,   0,   // (0,0)
        0,   255, 0,   255, // (1,0)
        0,   0,   255, 255, // (0,1)
        255, 255, 255, 255  // (1,1)
    };

    DxBackBuffer* bb = dx_bb_create(nullptr, 64u, 64u);
    ASSERT_TRUE(bb != nullptr);
    dx_bb_clear_rgba(bb, 0.1f, 0.1f, 0.2f, 1.0f);
    dx_bb_clear_depth(bb, 1.0f);

    DxrPipelineState pipe;
    dx_memzero(&pipe, sizeof(pipe));
    pipe.vs = &vs_prog;
    pipe.ps = &ps_prog;
    pipe.vs_cb[0].data = vs_cb_data;
    pipe.vs_cb[0].vec4_count = 5u;
    pipe.ps_tex[0].pixels = tex_rgba;
    pipe.ps_tex[0].width = 2u;
    pipe.ps_tex[0].height = 2u;
    pipe.ps_tex[0].pitch_bytes = 8u;
    pipe.ps_tex[0].format = 28u; // DXGI_FORMAT_R8G8B8A8_UNORM
    pipe.ps_samp[0].filter = DXBC_FILTER_NEAREST;
    pipe.ps_samp[0].addr_u = DXBC_ADDR_CLAMP;
    pipe.ps_samp[0].addr_v = DXBC_ADDR_CLAMP;
    pipe.depth.enable = 1;
    pipe.depth.write_enable = 1;
    pipe.depth.func = DXR_CMP_LESS;
    pipe.vp_x = 0;
    pipe.vp_y = 0;
    pipe.vp_w = 64;
    pipe.vp_h = 64;

    // Quad in object space [-1, 1] x [-1, 1] at z=0.4 -> transformed to X in [-0.25, 0.75], Y in [-0.5, 0.5].
    // Screen X: [24, 56), Screen Y: [16, 48).
    auto make_v = [&](float x, float y, float z, float u, float v) -> DxrShaderVert
    {
        DxbcVec4 vin[3];
        dx_memzero(vin, sizeof(vin));
        vin[0] = {{x, y, z, 1.0f}};
        vin[1] = {{1.0f, 1.0f, 0.0f, 1.0f}}; // yellow * tint(0.8, 0.4, 1.0, 1.0) = (0.8, 0.4, 0.0, 1.0)
        vin[2] = {{u, v, 0.0f, 0.0f}};
        DxrShaderVert sv;
        dxr_run_vs(&pipe, vin, 3u, &sv);
        return sv;
    };

    DxrShaderVert v0 = make_v(-1.0f, 1.0f, 0.4f, 0.0f, 0.0f);  // top-left
    DxrShaderVert v1 = make_v(1.0f, 1.0f, 0.4f, 1.0f, 0.0f);   // top-right
    DxrShaderVert v2 = make_v(1.0f, -1.0f, 0.4f, 1.0f, 1.0f);  // bottom-right
    DxrShaderVert v3 = make_v(-1.0f, -1.0f, 0.4f, 0.0f, 1.0f); // bottom-left

    // Verify VS matrix transform & tint directly.
    EXPECT_TRUE(near_f(v0.pos.c[0], -0.25f));
    EXPECT_TRUE(near_f(v0.pos.c[1], 0.5f));
    EXPECT_TRUE(near_f(v0.pos.c[2], 0.4f));
    EXPECT_TRUE(near_f(v1.pos.c[0], 0.75f));
    EXPECT_TRUE(near_f(v0.attr[0].c[0], 0.8f));
    EXPECT_TRUE(near_f(v0.attr[0].c[1], 0.4f));
    EXPECT_TRUE(near_f(v0.attr[0].c[2], 0.0f));

    dxr_raster_shader_tri(bb, &pipe, &v0, &v1, &v2);
    dxr_raster_shader_tri(bb, &pipe, &v0, &v2, &v3);

    // Top-left quadrant of quad (x=30, y=22 -> uv ~ (0.19, 0.19)) samples texel (0,0) with alpha=0 -> DISCARDED!
    // Background color (0.1, 0.1, 0.2) => (25, 25, 51) and depth must remain 1.0f!
    uint32_t p_disc = bb_get_pixel(bb, 30u, 22u);
    EXPECT_TRUE(near_u8(px_r(p_disc), 25, 2));
    EXPECT_TRUE(near_u8(px_g(p_disc), 25, 2));
    EXPECT_TRUE(near_u8(px_b(p_disc), 51, 2));
    EXPECT_TRUE(near_f(bb->depth[22u * 64u + 30u], 1.0f));

    // Top-right quadrant (x=50, y=22 -> uv ~ (0.81, 0.19)) samples texel (1,0) = green (0,1,0,1).
    // lerp(green, (0.8, 0.4, 0, 1), 0.25) = (0.2, 0.85, 0.0, 1.0) => (51, 216, 0).
    uint32_t p_tr = bb_get_pixel(bb, 50u, 22u);
    EXPECT_TRUE(near_u8(px_r(p_tr), 51, 4));
    EXPECT_TRUE(near_u8(px_g(p_tr), 217, 4));
    EXPECT_TRUE(near_u8(px_b(p_tr), 0, 2));
    EXPECT_TRUE(near_f(bb->depth[22u * 64u + 50u], 0.4f, 1e-2f));

    // Bottom-left quadrant (x=30, y=42 -> uv ~ (0.19, 0.81)) samples texel (0,1) = blue (0,0,1,1).
    // lerp(blue, (0.8, 0.4, 0, 1), 0.25) = (0.2, 0.1, 0.75, 1.0) => (51, 25, 191).
    uint32_t p_bl = bb_get_pixel(bb, 30u, 42u);
    EXPECT_TRUE(near_u8(px_r(p_bl), 51, 4));
    EXPECT_TRUE(near_u8(px_g(p_bl), 26, 4));
    EXPECT_TRUE(near_u8(px_b(p_bl), 191, 4));

    // Outside the shifted quad (x=4, y=32) stays background.
    uint32_t p_out = bb_get_pixel(bb, 4u, 32u);
    EXPECT_TRUE(near_u8(px_b(p_out), 51, 2));

    dx_bb_destroy(bb);
    vs_blob->lpVtbl->Release(vs_blob);
    ps_blob->lpVtbl->Release(ps_blob);
    return 0;
}

// ------------------------------------------------------------------
// Test 2: Direct SM4/SM5 VM opcodes, modifiers, swizzles, IF/ELSE, LOOP/BREAKC
// ------------------------------------------------------------------

static int test_vm_opcodes_and_control_flow()
{
    std::vector<UINT> w;
    auto push_imm4 = [&](float x, float y, float z, float ww)
    {
        w.push_back(DXBC_ENCODE_OP_IMM4());
        w.push_back(f2bits(x));
        w.push_back(f2bits(y));
        w.push_back(f2bits(z));
        w.push_back(f2bits(ww));
    };
    auto begin_inst = [&](UINT op, UINT flags = 0u) -> size_t
    {
        size_t pos = w.size();
        w.push_back(DXBC_ENCODE_OPCODE(op, 0u, flags));
        return pos;
    };
    auto end_inst = [&](size_t pos)
    {
        UINT len = (UINT)(w.size() - pos);
        w[pos] |= ((len & 0x7Fu) << 24);
    };

    w.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u));
    w.push_back(0u); // patched total word count

    // r0 = mad(v0, imm(2,3,4,5), imm(1,1,1,1)) -> v0=(1,2,3,4) => r0=(3,7,13,21)
    size_t p = begin_inst(DXBC_OP_MAD);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
    w.push_back(0u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
    w.push_back(0u);
    push_imm4(2.0f, 3.0f, 4.0f, 5.0f);
    push_imm4(1.0f, 1.0f, 1.0f, 1.0f);
    end_inst(p);

    // o0.x = dp3(r0, imm(1,1,1,1)) => 3+7+13 = 23
    p = begin_inst(DXBC_OP_DP3);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x1u));
    w.push_back(0u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
    w.push_back(0u);
    push_imm4(1.0f, 1.0f, 1.0f, 1.0f);
    end_inst(p);

    // o0.y = dp4(r0, imm(1,0,0,1)) => 3+21 = 24
    p = begin_inst(DXBC_OP_DP4);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x2u));
    w.push_back(0u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
    w.push_back(0u);
    push_imm4(1.0f, 0.0f, 0.0f, 1.0f);
    end_inst(p);

    // o0.z = sqrt(imm(9)) => 3; o0.w = rcp(imm(4)) => 0.25
    p = begin_inst(DXBC_OP_SQRT);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
    w.push_back(0u);
    push_imm4(9.0f, 9.0f, 9.0f, 9.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_RCP);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x8u));
    w.push_back(0u);
    push_imm4(4.0f, 4.0f, 4.0f, 4.0f);
    end_inst(p);

    // r1 = (-2.7, 2.3, -1.5, 4.0)
    p = begin_inst(DXBC_OP_MOV);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
    w.push_back(1u);
    push_imm4(-2.7f, 2.3f, -1.5f, 4.0f);
    end_inst(p);

    // o1.x = abs(r1.x) = 2.7
    p = begin_inst(DXBC_OP_MOV);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x1u));
    w.push_back(1u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 1u));
    w.push_back(DXBC_ENCODE_EXT_MOD(DXBC_MOD_ABS));
    w.push_back(1u);
    end_inst(p);

    // o1.y = round_ni(r1.x = -2.7) = -3.0
    p = begin_inst(DXBC_OP_ROUND_NI);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x2u));
    w.push_back(1u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(1u);
    end_inst(p);

    // o1.z = round_pi(r1.y = 2.3) = 3.0
    p = begin_inst(DXBC_OP_ROUND_PI);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
    w.push_back(1u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(1u, 1u, 1u, 1u), 0u));
    w.push_back(1u);
    end_inst(p);

    // o1.w = rsq(r1.w = 4.0) = 0.5
    p = begin_inst(DXBC_OP_RSQ);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x8u));
    w.push_back(1u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(3u, 3u, 3u, 3u), 0u));
    w.push_back(1u);
    end_inst(p);

    // o2.x = log2(8.0) = 3.0, o2.y = exp2(3.0) = 8.0, o2.z = frc(2.75) = 0.75, o2.w = dp2(r0, (2,1,0,0)) = 13.0
    p = begin_inst(DXBC_OP_LOG);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x1u));
    w.push_back(2u);
    push_imm4(8.0f, 8.0f, 8.0f, 8.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_EXP);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x2u));
    w.push_back(2u);
    push_imm4(3.0f, 3.0f, 3.0f, 3.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_FRC);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
    w.push_back(2u);
    push_imm4(2.75f, 2.75f, 2.75f, 2.75f);
    end_inst(p);

    p = begin_inst(DXBC_OP_DP2);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x8u));
    w.push_back(2u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE_XYZW, 0u));
    w.push_back(0u);
    push_imm4(2.0f, 1.0f, 0.0f, 0.0f);
    end_inst(p);

    // SINCOS: o3.x = sin(0), o3.y = cos(0) => (0, 1)
    p = begin_inst(DXBC_OP_SINCOS);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x1u));
    w.push_back(3u);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x2u));
    w.push_back(3u);
    push_imm4(0.0f, 0.0f, 0.0f, 0.0f);
    end_inst(p);

    // o4.x = round_z(-2.7) = -2.0; o4.y = round_ne(2.5) = 2.0 (ties to even);
    // o4.z = movc(lt(1, 2), -r1.y = -2.3, 9.0) = -2.3; o4.w = min_sat(max(-5.0, 0.5), 2.0) = 0.5
    p = begin_inst(DXBC_OP_ROUND_Z);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x1u));
    w.push_back(4u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(1u);
    end_inst(p);

    p = begin_inst(DXBC_OP_ROUND_NE);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x2u));
    w.push_back(4u);
    push_imm4(2.5f, 2.5f, 2.5f, 2.5f);
    end_inst(p);

    p = begin_inst(DXBC_OP_LT);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0x1u));
    w.push_back(4u);
    push_imm4(1.0f, 1.0f, 1.0f, 1.0f);
    push_imm4(2.0f, 2.0f, 2.0f, 2.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_MOVC);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
    w.push_back(4u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(4u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(1u, 1u, 1u, 1u), 1u));
    w.push_back(DXBC_ENCODE_EXT_MOD(DXBC_MOD_NEG));
    w.push_back(1u);
    push_imm4(9.0f, 9.0f, 9.0f, 9.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_MAX);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0x1u));
    w.push_back(5u);
    push_imm4(-5.0f, 0.0f, 0.0f, 0.0f);
    push_imm4(0.5f, 0.0f, 0.0f, 0.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_MIN, DXBC_INST_SATURATE);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x8u));
    w.push_back(4u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(5u);
    push_imm4(2.0f, 2.0f, 2.0f, 2.0f);
    end_inst(p);

    // IF_NZ v1.x (set to 0 -> takes ELSE branch: o3.z = 42.0)
    p = begin_inst(DXBC_OP_IF, DXBC_INST_TEST_NZ);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(1u);
    end_inst(p);

    p = begin_inst(DXBC_OP_MOV);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
    w.push_back(3u);
    push_imm4(99.0f, 99.0f, 99.0f, 99.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_ELSE);
    end_inst(p);

    p = begin_inst(DXBC_OP_MOV);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x4u));
    w.push_back(3u);
    push_imm4(42.0f, 42.0f, 42.0f, 42.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_ENDIF);
    end_inst(p);

    // LOOP: sum i = 1..5 into r2.x (r2.y = counter), breakc_nz when counter >= 5 -> sum = 15
    p = begin_inst(DXBC_OP_MOV);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
    w.push_back(2u);
    push_imm4(0.0f, 0.0f, 0.0f, 0.0f);
    end_inst(p);

    p = begin_inst(DXBC_OP_LOOP);
    end_inst(p);

    // r2.y = r2.y + 1
    p = begin_inst(DXBC_OP_ADD);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0x2u));
    w.push_back(2u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(1u, 1u, 1u, 1u), 0u));
    w.push_back(2u);
    push_imm4(1.0f, 1.0f, 1.0f, 1.0f);
    end_inst(p);

    // r2.x = r2.x + r2.y
    p = begin_inst(DXBC_OP_ADD);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0x1u));
    w.push_back(2u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(2u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(1u, 1u, 1u, 1u), 0u));
    w.push_back(2u);
    end_inst(p);

    // r3.x = ge(r2.y, 5.0)
    p = begin_inst(DXBC_OP_GE);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0x1u));
    w.push_back(3u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(1u, 1u, 1u, 1u), 0u));
    w.push_back(2u);
    push_imm4(5.0f, 5.0f, 5.0f, 5.0f);
    end_inst(p);

    // breakc_nz r3.x
    p = begin_inst(DXBC_OP_BREAKC, DXBC_INST_TEST_NZ);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(3u);
    end_inst(p);

    p = begin_inst(DXBC_OP_ENDLOOP);
    end_inst(p);

    // o3.w = r2.x (15.0)
    p = begin_inst(DXBC_OP_MOV);
    w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0x8u));
    w.push_back(3u);
    w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_TEMP, DXBC_SWIZZLE(0u, 0u, 0u, 0u), 0u));
    w.push_back(2u);
    end_inst(p);

    p = begin_inst(DXBC_OP_RET);
    end_inst(p);
    w[1] = (UINT)w.size();

    std::vector<BYTE> dxbc = build_dxbc_container(w);
    DxbcProgram prog;
    ASSERT_TRUE(dxbc_decode(dxbc.data(), dxbc.size(), &prog) == 1);

    DxbcState st;
    dx_memzero(&st, sizeof(st));
    st.v[0] = {{1.0f, 2.0f, 3.0f, 4.0f}};
    st.v[1] = {{0.0f, 0.0f, 0.0f, 0.0f}};
    EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
    EXPECT_TRUE(near_f(st.o[0].c[0], 23.0f));
    EXPECT_TRUE(near_f(st.o[0].c[1], 24.0f));
    EXPECT_TRUE(near_f(st.o[0].c[2], 3.0f));
    EXPECT_TRUE(near_f(st.o[0].c[3], 0.25f));
    EXPECT_TRUE(near_f(st.o[1].c[0], 2.7f));
    EXPECT_TRUE(near_f(st.o[1].c[1], -3.0f));
    EXPECT_TRUE(near_f(st.o[1].c[2], 3.0f));
    EXPECT_TRUE(near_f(st.o[1].c[3], 0.5f, 5e-3f));
    EXPECT_TRUE(near_f(st.o[2].c[0], 3.0f, 2e-2f));
    EXPECT_TRUE(near_f(st.o[2].c[1], 8.0f, 5e-2f));
    EXPECT_TRUE(near_f(st.o[2].c[2], 0.75f));
    EXPECT_TRUE(near_f(st.o[2].c[3], 13.0f));
    EXPECT_TRUE(near_f(st.o[3].c[0], 0.0f, 1e-2f));
    EXPECT_TRUE(near_f(st.o[3].c[1], 1.0f, 1e-2f));
    EXPECT_TRUE(near_f(st.o[3].c[2], 42.0f));
    EXPECT_TRUE(near_f(st.o[3].c[3], 15.0f));
    EXPECT_TRUE(near_f(st.o[4].c[0], -2.0f));
    EXPECT_TRUE(near_f(st.o[4].c[1], 2.0f));
    EXPECT_TRUE(near_f(st.o[4].c[2], -2.3f));
    EXPECT_TRUE(near_f(st.o[4].c[3], 0.5f));

    // Re-run with v1.x = 1.0 to verify the true IF branch sets o3.z = 99.0.
    dx_memzero(&st, sizeof(st));
    st.v[0] = {{1.0f, 2.0f, 3.0f, 4.0f}};
    st.v[1] = {{1.0f, 0.0f, 0.0f, 0.0f}};
    EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
    EXPECT_TRUE(near_f(st.o[3].c[2], 99.0f));
    return 0;
}

// ------------------------------------------------------------------
// Test 3: Z-buffer near-over-far occlusion, all 8 modes, and depth-write-off
// ------------------------------------------------------------------

static int test_zbuffer_modes_and_depth_write_off()
{
    // Verify all 8 D3D11_COMPARISON_* modes.
    EXPECT_EQ(dxr_depth_compare(0.2f, 0.5f, DXR_CMP_NEVER), 0);
    EXPECT_EQ(dxr_depth_compare(0.2f, 0.5f, DXR_CMP_LESS), 1);
    EXPECT_EQ(dxr_depth_compare(0.5f, 0.5f, DXR_CMP_LESS), 0);
    EXPECT_EQ(dxr_depth_compare(0.5f, 0.5f, DXR_CMP_EQUAL), 1);
    EXPECT_EQ(dxr_depth_compare(0.2f, 0.5f, DXR_CMP_EQUAL), 0);
    EXPECT_EQ(dxr_depth_compare(0.5f, 0.5f, DXR_CMP_LESS_EQUAL), 1);
    EXPECT_EQ(dxr_depth_compare(0.8f, 0.5f, DXR_CMP_GREATER), 1);
    EXPECT_EQ(dxr_depth_compare(0.2f, 0.5f, DXR_CMP_NOT_EQUAL), 1);
    EXPECT_EQ(dxr_depth_compare(0.5f, 0.5f, DXR_CMP_NOT_EQUAL), 0);
    EXPECT_EQ(dxr_depth_compare(0.5f, 0.5f, DXR_CMP_GREATER_EQUAL), 1);
    EXPECT_EQ(dxr_depth_compare(0.9f, 0.1f, DXR_CMP_ALWAYS), 1);

    DxBackBuffer* bb = dx_bb_create(nullptr, 32u, 32u);
    ASSERT_TRUE(bb != nullptr);
    dx_bb_clear_rgba(bb, 0.0f, 0.0f, 0.0f, 1.0f);
    dx_bb_clear_depth(bb, 1.0f);

    DxrPipelineState pipe;
    dx_memzero(&pipe, sizeof(pipe));
    pipe.depth.enable = 1;
    pipe.depth.write_enable = 1;
    pipe.depth.func = DXR_CMP_LESS;
    pipe.vp_w = 32;
    pipe.vp_h = 32;

    auto make_tri = [](float z, float r, float g, float b, DxrShaderVert out[3])
    {
        const float coords[3][2] = {{-0.8f, 0.8f}, {0.8f, 0.8f}, {0.0f, -0.8f}};
        for (int i = 0; i < 3; ++i)
        {
            dx_memzero(&out[i], sizeof(DxrShaderVert));
            out[i].pos = {{coords[i][0], coords[i][1], z, 1.0f}};
            out[i].attr[0] = {{r, g, b, 1.0f}};
            out[i].attr_count = 1u;
        }
    };

    // Draw near green triangle (z=0.2), then far red triangle (z=0.8) -> green must win.
    DxrShaderVert near_g[3];
    DxrShaderVert far_r[3];
    make_tri(0.2f, 0.0f, 1.0f, 0.0f, near_g);
    make_tri(0.8f, 1.0f, 0.0f, 0.0f, far_r);
    dxr_raster_shader_tri(bb, &pipe, &near_g[0], &near_g[1], &near_g[2]);
    dxr_raster_shader_tri(bb, &pipe, &far_r[0], &far_r[1], &far_r[2]);

    uint32_t center = bb_get_pixel(bb, 16u, 12u);
    EXPECT_TRUE(near_u8(px_r(center), 0, 2));
    EXPECT_TRUE(near_u8(px_g(center), 255, 2));
    EXPECT_TRUE(near_f(bb->depth[12u * 32u + 16u], 0.2f, 1e-2f));

    // Depth-write-off test: draw blue triangle at z=0.5 with GREATER and write_enable=0.
    // Color becomes blue (0.5 > 0.2), but depth buffer stays 0.2!
    pipe.depth.func = DXR_CMP_GREATER;
    pipe.depth.write_enable = 0;
    DxrShaderVert mid_b[3];
    make_tri(0.5f, 0.0f, 0.0f, 1.0f, mid_b);
    dxr_raster_shader_tri(bb, &pipe, &mid_b[0], &mid_b[1], &mid_b[2]);
    center = bb_get_pixel(bb, 16u, 12u);
    EXPECT_TRUE(near_u8(px_b(center), 255, 2));
    EXPECT_TRUE(near_f(bb->depth[12u * 32u + 16u], 0.2f, 1e-2f));

    // Because depth remained 0.2 (not 0.5), a triangle at z=0.3 with GREATER still passes!
    DxrShaderVert yellow[3];
    make_tri(0.3f, 1.0f, 1.0f, 0.0f, yellow);
    dxr_raster_shader_tri(bb, &pipe, &yellow[0], &yellow[1], &yellow[2]);
    center = bb_get_pixel(bb, 16u, 12u);
    EXPECT_TRUE(near_u8(px_r(center), 255, 2));
    EXPECT_TRUE(near_u8(px_g(center), 255, 2));
    EXPECT_TRUE(near_u8(px_b(center), 0, 2));

    dx_bb_destroy(bb);
    return 0;
}

// ------------------------------------------------------------------
// Test 4: Bilinear & nearest 2D texture sampling with WRAP and CLAMP
// ------------------------------------------------------------------

static int test_bilinear_texture_sampling()
{
    // 2x2 RGBA8: (0,0)=Red, (1,0)=Green, (0,1)=Blue, (1,1)=White
    BYTE tex_px[16] = {
        255, 0,   0,   255, // (0,0) red
        0,   255, 0,   255, // (1,0) green
        0,   0,   255, 255, // (0,1) blue
        255, 255, 255, 255  // (1,1) white
    };
    DxbcTexture2D tex = {tex_px, 2u, 2u, 8u, 28u};
    DxbcSampler samp = {DXBC_FILTER_BILINEAR, DXBC_ADDR_CLAMP, DXBC_ADDR_CLAMP};

    // Center of 2x2 texture (0.5, 0.5) averages all 4 texels:
    // R = (1+0+0+1)/4 = 0.5, G = (0+1+0+1)/4 = 0.5, B = (0+0+1+1)/4 = 0.5, A = 1.0.
    DxbcVec4 c = dxbc_sample_2d(&tex, &samp, 0.5f, 0.5f);
    EXPECT_TRUE(near_f(c.c[0], 0.5f, 2e-2f));
    EXPECT_TRUE(near_f(c.c[1], 0.5f, 2e-2f));
    EXPECT_TRUE(near_f(c.c[2], 0.5f, 2e-2f));
    EXPECT_TRUE(near_f(c.c[3], 1.0f, 2e-2f));

    // Nearest + CLAMP vs WRAP at u=1.25, v=0.25:
    samp.filter = DXBC_FILTER_NEAREST;
    samp.addr_u = DXBC_ADDR_CLAMP;
    c = dxbc_sample_2d(&tex, &samp, 1.25f, 0.25f); // clamps to (1.0, 0.25) -> texel (1,0) green
    EXPECT_TRUE(near_f(c.c[0], 0.0f, 1e-2f));
    EXPECT_TRUE(near_f(c.c[1], 1.0f, 1e-2f));
    EXPECT_TRUE(near_f(c.c[2], 0.0f, 1e-2f));

    samp.addr_u = DXBC_ADDR_WRAP;
    c = dxbc_sample_2d(&tex, &samp, 1.25f, 0.25f); // wraps to (0.25, 0.25) -> texel (0,0) red
    EXPECT_TRUE(near_f(c.c[0], 1.0f, 1e-2f));
    EXPECT_TRUE(near_f(c.c[1], 0.0f, 1e-2f));
    EXPECT_TRUE(near_f(c.c[2], 0.0f, 1e-2f));
    return 0;
}

// ------------------------------------------------------------------
// Test 5: Alpha blending in dx_raster.h
// ------------------------------------------------------------------

static int test_alpha_blending()
{
    DxBackBuffer* bb = dx_bb_create(nullptr, 32u, 32u);
    ASSERT_TRUE(bb != nullptr);
    dx_bb_clear_rgba(bb, 1.0f, 0.0f, 0.0f, 1.0f); // opaque red background

    DxrPipelineState pipe;
    dx_memzero(&pipe, sizeof(pipe));
    pipe.blend.enable = 1;
    pipe.blend.src_blend = DXR_BLEND_SRC_ALPHA;
    pipe.blend.dst_blend = DXR_BLEND_INV_SRC_ALPHA;
    pipe.blend.blend_op = DXR_BLEND_OP_ADD;
    pipe.blend.src_blend_alpha = DXR_BLEND_ONE;
    pipe.blend.dst_blend_alpha = DXR_BLEND_ZERO;
    pipe.blend.blend_op_alpha = DXR_BLEND_OP_ADD;
    pipe.vp_w = 32;
    pipe.vp_h = 32;

    DxrShaderVert tri[3];
    const float coords[3][2] = {{-0.9f, 0.9f}, {0.9f, 0.9f}, {0.0f, -0.9f}};
    for (int i = 0; i < 3; ++i)
    {
        dx_memzero(&tri[i], sizeof(DxrShaderVert));
        tri[i].pos = {{coords[i][0], coords[i][1], 0.5f, 1.0f}};
        tri[i].attr[0] = {{0.0f, 1.0f, 0.0f, 0.5f}}; // 50% alpha green
        tri[i].attr_count = 1u;
    }
    dxr_raster_shader_tri(bb, &pipe, &tri[0], &tri[1], &tri[2]);

    uint32_t center = bb_get_pixel(bb, 16u, 12u);
    EXPECT_TRUE(near_u8(px_r(center), 127, 3));
    EXPECT_TRUE(near_u8(px_g(center), 127, 3));
    EXPECT_TRUE(near_u8(px_b(center), 0, 2));
    EXPECT_TRUE(near_u8(px_a(center), 127, 3));
    dx_bb_destroy(bb);
    return 0;
}

// ------------------------------------------------------------------
// Test 6: Malformed, truncated, out-of-range, and infinite-loop DXBC safety
// ------------------------------------------------------------------

static int test_malformed_and_infinite_loop_dxbc()
{
    DxbcProgram prog;

    // 1. Null / tiny buffers
    EXPECT_EQ(dxbc_decode(nullptr, 0u, &prog), 0);
    BYTE tiny[16] = {'D', 'X', 'B', 'C'};
    EXPECT_EQ(dxbc_decode(tiny, sizeof(tiny), &prog), 0);

    // 2. Bad magic
    BYTE bad_magic[64] = {};
    bad_magic[0] = 'N';
    bad_magic[1] = 'O';
    bad_magic[2] = 'P';
    bad_magic[3] = 'E';
    EXPECT_EQ(dxbc_decode(bad_magic, sizeof(bad_magic), &prog), 0);

    // 3. Out-of-bounds chunk offset & integer overflow chunk size
    {
        std::vector<UINT> w = {DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u), 3u,
                               DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u)};
        std::vector<BYTE> bad = build_dxbc_container(w);
        // Corrupt chunk offset beyond EOF
        bad[32] = 0xFFu;
        bad[33] = 0xFFu;
        EXPECT_EQ(dxbc_decode(bad.data(), bad.size(), &prog), 0);

        // Corrupt chunk size to 0xFFFFFFF0 (overflow guard)
        std::vector<BYTE> ovf = build_dxbc_container(w);
        ovf[40] = 0xF0u;
        ovf[41] = 0xFFu;
        ovf[42] = 0xFFu;
        ovf[43] = 0xFFu;
        EXPECT_EQ(dxbc_decode(ovf.data(), ovf.size(), &prog), 0);

        // Corrupt chunk count to huge value
        std::vector<BYTE> many = build_dxbc_container(w);
        many[28] = 0xFFu;
        many[29] = 0x00u;
        EXPECT_EQ(dxbc_decode(many.data(), many.size(), &prog), 0);
    }

    // 4. Unaligned chunk offset (tests byte-wise reader under UBSan)
    {
        std::vector<UINT> w = {DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u), 3u,
                               DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u)};
        std::vector<BYTE> unaligned = build_dxbc_container(w);
        // Insert 1 padding byte before chunk and adjust offsets by +1
        unaligned.insert(unaligned.begin() + 36, (BYTE)0xAAu);
        UINT new_total = (UINT)unaligned.size();
        unaligned[24] = (BYTE)(new_total & 0xFFu);
        unaligned[25] = (BYTE)((new_total >> 8) & 0xFFu);
        unaligned[32] = 37u;
        ASSERT_TRUE(dxbc_decode(unaligned.data(), unaligned.size(), &prog) == 1);
        DxbcState st;
        dx_memzero(&st, sizeof(st));
        EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
    }

    // 5. Out-of-bounds register indices (r99, v99, o99, cb99[999]) must never OOB-access
    {
        std::vector<UINT> w;
        w.push_back(DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u));
        w.push_back(0u);
        // mov o99, v99
        w.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_MOV, 5u, 0u));
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_OUTPUT, 0xFu));
        w.push_back(99u);
        w.push_back(DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_INPUT, DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(99u);
        // mov r0, cb99[999]
        w.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_MOV, 6u, 0u));
        w.push_back(DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu));
        w.push_back(0u);
        w.push_back(DXBC_ENCODE_OP_CB(DXBC_SWIZZLE_XYZW, 0u));
        w.push_back(99u);
        w.push_back(999u);
        w.push_back(DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u));
        w[1] = (UINT)w.size();
        std::vector<BYTE> dxbc = build_dxbc_container(w);
        ASSERT_TRUE(dxbc_decode(dxbc.data(), dxbc.size(), &prog) == 1);
        DxbcState st;
        dx_memzero(&st, sizeof(st));
        EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_OK);
        EXPECT_TRUE(near_f(st.r[0].c[0], 0.0f));
    }

    // 6. Truncated instruction length -> DXBC_EXEC_MALFORMED
    {
        std::vector<UINT> w = {
            DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u),
            4u,
            DXBC_ENCODE_OPCODE(DXBC_OP_MOV, 10u, 0u), // claims 10 words, only 2 remain
            0u,
        };
        std::vector<BYTE> dxbc = build_dxbc_container(w);
        ASSERT_TRUE(dxbc_decode(dxbc.data(), dxbc.size(), &prog) == 1);
        DxbcState st;
        dx_memzero(&st, sizeof(st));
        EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_MALFORMED);
    }

    // 7. Infinite LOOP/ENDLOOP must terminate cleanly at DXBC_MAX_STEPS (4096)
    {
        std::vector<UINT> w = {
            DXBC_ENCODE_VERSION(DXBC_STAGE_PIXEL, 5u, 0u), 5u,
            DXBC_ENCODE_OPCODE(DXBC_OP_LOOP, 1u, 0u),      DXBC_ENCODE_OPCODE(DXBC_OP_NOP, 1u, 0u),
            DXBC_ENCODE_OPCODE(DXBC_OP_ENDLOOP, 1u, 0u),
        };
        std::vector<BYTE> dxbc = build_dxbc_container(w);
        ASSERT_TRUE(dxbc_decode(dxbc.data(), dxbc.size(), &prog) == 1);
        DxbcState st;
        dx_memzero(&st, sizeof(st));
        EXPECT_EQ(dxbc_exec(&prog, &st), DXBC_EXEC_BUDGET_EXCEEDED);
        EXPECT_EQ(st.steps_executed, DXBC_MAX_STEPS);
    }
    return 0;
}

// ------------------------------------------------------------------
// Test 7: 32-bit opengl32_32 real 3D software rasterizer
// ------------------------------------------------------------------

static int test_opengl32_32_3d_rasterizer()
{
    using namespace gl32_host;
    g_bitblt_calls = 0;
    g_bitblt_w = 0;
    g_bitblt_h = 0;
    g_bitblt_pixels.clear();

    HDC fake_dc = (HDC)(uintptr_t)0x47440001u;
    HGLRC rc = wglCreateContext(fake_dc);
    ASSERT_TRUE(rc != nullptr);
    ASSERT_TRUE(wglMakeCurrent(fake_dc, rc) != 0);

    glViewport(0, 0, 64, 64);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glDepthRange(0.0, 1.0);
    glClear(0x00004000u | 0x00000100u); // GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT

    // Setup orthographic projection [-1, 1]^2, z in [-1, 1]
    glMatrixMode(0x1701u /* GL_PROJECTION */);
    glLoadIdentity();
    glOrtho(-1.0, 1.0, -1.0, 1.0, -1.0, 1.0);

    glMatrixMode(0x1700u /* GL_MODELVIEW */);
    glLoadIdentity();

    // 1. Depth test: draw near green quad (z = +0.5 -> NDC z = -0.5 -> depth = 0.25),
    //    then far red quad (z = -0.5 -> NDC z = +0.5 -> depth = 0.75) -> green occludes red!
    glEnable(0x0B71u /* GL_DEPTH_TEST */);
    glDepthFunc(0x0201u /* GL_LESS */);

    glPushMatrix();
    glTranslatef(0.0f, 0.0f, 0.5f);
    glBegin(0x0007u /* GL_QUADS */);
    glColor4f(0.0f, 1.0f, 0.0f, 1.0f);
    glVertex3f(-0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, 0.9f, 0.0f);
    glVertex3f(-0.9f, 0.9f, 0.0f);
    glEnd();
    glPopMatrix();

    glPushMatrix();
    glTranslatef(0.0f, 0.0f, -0.5f);
    glBegin(0x0007u /* GL_QUADS */);
    glColor4f(1.0f, 0.0f, 0.0f, 1.0f);
    glVertex3f(-0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, 0.9f, 0.0f);
    glVertex3f(-0.9f, 0.9f, 0.0f);
    glEnd();
    glPopMatrix();

    GLubyte px[4] = {};
    glReadPixels(32, 32, 1, 1, 0x1908u /* GL_RGBA */, 0x1401u /* GL_UNSIGNED_BYTE */, px);
    EXPECT_TRUE(near_u8((int)px[0], 0, 2));
    EXPECT_TRUE(near_u8((int)px[1], 255, 2));
    EXPECT_TRUE(near_u8((int)px[2], 0, 2));

    // Depth-write-off check: draw cyan at z=+0.75 (closer than +0.5) with glDepthMask(0);
    // color updates to cyan, then a yellow quad at z=+0.6 (closer than +0.5, farther than +0.75)
    // still passes depth test because depth remained at +0.5!
    glDepthMask(0);
    glPushMatrix();
    glTranslatef(0.0f, 0.0f, 0.75f);
    glBegin(0x0007u /* GL_QUADS */);
    glColor4f(0.0f, 1.0f, 1.0f, 1.0f);
    glVertex3f(-0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, 0.9f, 0.0f);
    glVertex3f(-0.9f, 0.9f, 0.0f);
    glEnd();
    glPopMatrix();
    glDepthMask(1);

    glPushMatrix();
    glTranslatef(0.0f, 0.0f, 0.6f);
    glBegin(0x0007u /* GL_QUADS */);
    glColor4f(0.0f, 1.0f, 0.0f, 1.0f);
    glVertex3f(-0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, -0.9f, 0.0f);
    glVertex3f(0.9f, 0.9f, 0.0f);
    glVertex3f(-0.9f, 0.9f, 0.0f);
    glEnd();
    glPopMatrix();
    glReadPixels(32, 32, 1, 1, 0x1908u /* GL_RGBA */, 0x1401u /* GL_UNSIGNED_BYTE */, px);
    EXPECT_TRUE(near_u8((int)px[0], 0, 2));
    EXPECT_TRUE(near_u8((int)px[1], 255, 2));
    EXPECT_TRUE(near_u8((int)px[2], 0, 2));

    // 2. Alpha blending: overlay 50% alpha blue quad in front (z = +0.8) via glDrawArrays.
    glEnable(0x0BE2u /* GL_BLEND */);
    glBlendFunc(0x0302u /* GL_SRC_ALPHA */, 0x0303u /* GL_ONE_MINUS_SRC_ALPHA */);
    const float quad_pos[12] = {-0.8f, -0.8f, 0.8f, 0.8f, -0.8f, 0.8f, 0.8f, 0.8f, 0.8f, -0.8f, 0.8f, 0.8f};
    const float quad_col[16] = {
        0.0f, 0.0f, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f, 0.5f,
    };
    glEnableClientState(0x8074u /* GL_VERTEX_ARRAY */);
    glEnableClientState(0x8076u /* GL_COLOR_ARRAY */);
    glVertexPointer(3, 0x1406u /* GL_FLOAT */, 0, quad_pos);
    glColorPointer(4, 0x1406u /* GL_FLOAT */, 0, quad_col);
    const GLushort quad_idx[6] = {0, 1, 2, 0, 2, 3};
    glDrawElements(0x0004u /* GL_TRIANGLES */, 6, 0x1403u /* GL_UNSIGNED_SHORT */, quad_idx);

    glReadPixels(32, 32, 1, 1, 0x1908u /* GL_RGBA */, 0x1401u /* GL_UNSIGNED_BYTE */, px);
    EXPECT_TRUE(near_u8((int)px[0], 0, 2));
    EXPECT_TRUE(near_u8((int)px[1], 127, 4));
    EXPECT_TRUE(near_u8((int)px[2], 127, 4));

    // 3. 2D texture sampling (bilinear) + rotation via glDrawArrays
    glDisable(0x0BE2u /* GL_BLEND */);
    glDisableClientState(0x8076u /* GL_COLOR_ARRAY */);
    glClear(0x00004000u | 0x00000100u);

    GLuint tex_id = 0u;
    glGenTextures(1, &tex_id);
    ASSERT_TRUE(tex_id != 0u);
    glBindTexture(0x0DE1u /* GL_TEXTURE_2D */, tex_id);
    glTexParameteri(0x0DE1u, 0x2800u /* GL_TEXTURE_MAG_FILTER */, 0x2601 /* GL_LINEAR */);
    glTexParameteri(0x0DE1u, 0x2801u /* GL_TEXTURE_MIN_FILTER */, 0x2601 /* GL_LINEAR */);
    glTexParameteri(0x0DE1u, 0x2802u /* GL_TEXTURE_WRAP_S */, 0x812F /* GL_CLAMP_TO_EDGE */);
    glTexParameteri(0x0DE1u, 0x2803u /* GL_TEXTURE_WRAP_T */, 0x812F /* GL_CLAMP_TO_EDGE */);
    const GLubyte tex_rgba[16] = {
        255, 0,   0,   255, // (0,0) red
        0,   255, 0,   255, // (1,0) green
        0,   0,   255, 255, // (0,1) blue
        255, 255, 255, 255  // (1,1) white
    };
    glTexImage2D(0x0DE1u, 0, 0x1908 /* GL_RGBA */, 2, 2, 0, 0x1908u /* GL_RGBA */, 0x1401u /* GL_UNSIGNED_BYTE */,
                 tex_rgba);
    glEnable(0x0DE1u /* GL_TEXTURE_2D */);
    glColor4f(1.0f, 1.0f, 1.0f, 1.0f);

    const float tex_uv[8] = {0.0f, 0.0f, 1.0f, 0.0f, 1.0f, 1.0f, 0.0f, 1.0f};
    glEnableClientState(0x8078u /* GL_TEXTURE_COORD_ARRAY */);
    glTexCoordPointer(2, 0x1406u /* GL_FLOAT */, 0, tex_uv);
    glDrawArrays(0x0007u /* GL_QUADS */, 0, 4);

    // Center pixel samples UV ~ (0.5, 0.5) bilinear -> average of R,G,B,W = (127, 127, 127).
    glReadPixels(32, 32, 1, 1, 0x1908u /* GL_RGBA */, 0x1401u /* GL_UNSIGNED_BYTE */, px);
    EXPECT_TRUE(near_u8((int)px[0], 127, 12));
    EXPECT_TRUE(near_u8((int)px[1], 127, 12));
    EXPECT_TRUE(near_u8((int)px[2], 127, 12));

    // SwapBuffers pushes framebuffer through gl32_bitblt.
    EXPECT_EQ(wglSwapBuffers(fake_dc), 1);
    EXPECT_EQ(g_bitblt_calls, 1);
    EXPECT_EQ(g_bitblt_w, 64);
    EXPECT_EQ(g_bitblt_h, 64);
    ASSERT_TRUE(g_bitblt_pixels.size() == 64u * 64u);
    uint32_t swapped_center = g_bitblt_pixels[32u * 64u + 32u];
    EXPECT_TRUE(near_u8(px_r(swapped_center), 127, 12));
    EXPECT_TRUE(near_u8(px_g(swapped_center), 127, 12));
    EXPECT_TRUE(near_u8(px_b(swapped_center), 127, 12));

    // Cycle-1 regression: extreme/non-finite rotation angle & projected vertices must not hang or trigger UB.
    glMatrixMode(0x1700u /* GL_MODELVIEW */);
    glPushMatrix();
    glRotatef(1.0e12f, 0.0f, 0.0f, 1.0f);
    glRotatef(std::numeric_limits<float>::infinity(), 0.0f, 0.0f, 1.0f);
    glRotatef(std::numeric_limits<float>::quiet_NaN(), 0.0f, 0.0f, 1.0f);
    glBegin(0x0004u /* GL_TRIANGLES */);
    glVertex3f(1.0e20f, -1.0e20f, 0.0f);
    glVertex3f(std::numeric_limits<float>::quiet_NaN(), 0.0f, 0.0f);
    glVertex3f(-1.0e20f, 1.0e20f, 0.0f);
    glEnd();
    glPopMatrix();

    glDeleteTextures(1, &tex_id);
    EXPECT_EQ(wglMakeCurrent(nullptr, nullptr), 1);
    EXPECT_EQ(wglDeleteContext(rc), 1);
    return 0;
}

int main()
{
    if (test_hlsl_vs_ps_compile_and_exec())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_vm_opcodes_and_control_flow())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_zbuffer_modes_and_depth_write_off())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_bilinear_texture_sampling())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_alpha_blending())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_malformed_and_infinite_loop_dxbc())
        return ::duetos_host_test::finish_main(__FILE__);
    if (test_opengl32_32_3d_rasterizer())
        return ::duetos_host_test::finish_main(__FILE__);
    return ::duetos_host_test::finish_main(__FILE__);
}
