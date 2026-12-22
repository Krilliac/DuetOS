/*
 * userland/libs/d3d11/d3d11.c — DuetOS D3D11 v0.
 *
 * Real ID3D11Device + ID3D11DeviceContext that produce a working
 * Clear-and-Present pipeline:
 *   D3D11CreateDeviceAndSwapChain()
 *     → ID3D11Device, ID3D11DeviceContext, IDXGISwapChain
 *   IDXGISwapChain::GetBuffer(0, ID3D11Texture2D, ...)
 *     → ID3D11Texture2D wrapping the back buffer
 *   ID3D11Device::CreateRenderTargetView(tex, NULL, &rtv)
 *     → ID3D11RenderTargetView pointing at the back buffer
 *   ID3D11DeviceContext::ClearRenderTargetView(rtv, color)
 *     → fills the back buffer with `color`
 *   IDXGISwapChain::Present()
 *     → SYS_GDI_BITBLT to the owning HWND
 *
 * Rendering back ends (selected per swap chain):
 *   - Vulkan (default for driver types UNKNOWN / HARDWARE /
 *     REFERENCE): Clear + triangle Draw* record real VkOps into
 *     the kernel command tape via SYS_VK_CALL; Present submits and
 *     the kernel rasterizer paints a host-visible VkImage backing
 *     that is then synced into the back buffer. See the
 *     "D3D11→Vulkan back end" block below and ../dx_vk.h.
 *   - Software (driver types NULL / SOFTWARE / WARP, or any vk
 *     setup failure): the shared dx_raster.h path, unchanged.
 *
 * App-supplied shader bytecode runs in ../dx_dxbc_vm.h on the software
 * path; the Vulkan path only takes draws that need no shader.
 * Unimplemented vtable slots return DX_S_OK via the shared
 * dx_stub_hresult so apps proceed past `if (FAILED(hr))` checks
 * and reach the clear/draw/present path that IS wired.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10130000).
 */

#if defined(__clang__) && !defined(DUETOS_D3D11_HOST_SHIM)
#pragma clang attribute push(__attribute__((minsize)), apply_to = function)
#endif

#include "../dx_shared.h"

#ifdef DUETOS_D3D11_HOST_SHIM
#define D11_NOINLINE
#define D11_COLD
#else
#define D11_NOINLINE __attribute__((noinline))
/* minsize is clang-only; GCC (host tests that #include this file as C)
 * rejects it under -Werror=attributes. Same split as DXR_COLD / DXBC_COLD. */
#if defined(__clang__)
#define D11_COLD __attribute__((noinline, minsize))
#else
#define D11_COLD __attribute__((noinline))
#endif

/* Out-of-line wrappers keep clang -O2 from unrolling/vectorizing small struct
 * clears/copies/GUID compares across dx_raster.h, dx_dxbc_vm.h, dx_vk.h, and
 * d3d11.c, keeping SizeOfImage safely inside the 64 KiB VA slot. */
static D11_COLD DX_NO_BUILTIN void d11_memzero(void* p, SIZE_T n)
{
    volatile BYTE* d = (volatile BYTE*)p;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = 0;
}
static D11_COLD DX_NO_BUILTIN void d11_memcpy(void* dst, const void* src, SIZE_T n)
{
    volatile BYTE* d = (volatile BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = s[i];
}
static D11_COLD DX_NO_BUILTIN int d11_guid_eq(const DxGuid* a, const DxGuid* b)
{
    if (!a || !b)
        return 0;
    const BYTE* x = (const BYTE*)a;
    const BYTE* y = (const BYTE*)b;
    for (int i = 0; i < 16; ++i)
        if (x[i] != y[i])
            return 0;
    return 1;
}
#define dx_memzero d11_memzero
#define dx_memcpy d11_memcpy
#define dx_guid_eq d11_guid_eq
#endif

#include "../dx_raster.h"
#ifndef DUETOS_D3D11_HOST_SHIM
#include "../dx_vk.h"
#else
typedef struct DxVkVertexV0
{
    short x_px;
    short y_px;
    DWORD argb;
} DxVkVertexV0;
#define DX_VK_VB_BYTES (64u * 1024u)
typedef struct DxVkBackend
{
    BYTE* pixels;
    BYTE* vb_map;
    UINT vb_cursor;
    UINT width, height;
    int active;
    int cb_open;
} DxVkBackend;
static inline void dx_vk_backend_destroy(DxVkBackend* be)
{
    if (be)
        dx_memzero(be, sizeof(*be));
}
static inline int dx_vk_backend_create(DxVkBackend* be, UINT w, UINT h)
{
    (void)be;
    (void)w;
    (void)h;
    return 0;
}
static inline int dx_vk_record_clear(DxVkBackend* be, DWORD argb)
{
    (void)be;
    (void)argb;
    return 0;
}
static inline int dx_vk_record_draw(DxVkBackend* be, UINT first_offset, UINT vertex_count)
{
    (void)be;
    (void)first_offset;
    (void)vertex_count;
    return 0;
}
static inline int dx_vk_flush(DxVkBackend* be)
{
    (void)be;
    return 0;
}
static inline int dx_vk_draw_fits(const DxVkBackend* be)
{
    (void)be;
    return 0;
}
#endif

/* ---------------------------------------------------------------- *
 * D3D11→Vulkan back end (v0)                                       *
 *                                                                  *
 * One backend per process: the first swap chain created under a   *
 * vk-eligible driver type (UNKNOWN / HARDWARE / REFERENCE) gets a *
 * kernel VkImage back buffer. ClearRenderTargetView and           *
 * triangle Draw* calls record real VkOps into the kernel command  *
 * tape (SYS_VK_CALL); Present / CPU readback submits the tape and *
 * the KERNEL rasterizer paints the image backing. The shared      *
 * software rasterizer (dx_raster.h) stays off this path.          *
 *                                                                  *
 * The back buffer keeps its own user-heap pixel buffer: the       *
 * kernel-mapped image backing is a kernel-half VA that            *
 * SYS_GDI_BITBLT's CopyFromUser would reject, so after each       *
 * submit the painted backing is copied into bb->pixels — Present  *
 * BitBlts and ctx_Map readbacks then see kernel-painted memory    *
 * through the same pointers as the software path.                 *
 *                                                                  *
 * On ANY vk-setup failure the swap chain silently stays on the    *
 * software rasterizer (one dx_dbg line marks the fallback).       *
 * ---------------------------------------------------------------- */

static DxVkBackend g_d3d11_vk;             /* zero-init: inactive */
static DxBackBuffer* g_d3d11_vk_bb = NULL; /* the swap-chain bb the backend paints */
static int g_d3d11_vk_allowed = 1;         /* set from D3D11CreateDevice's driver_type */

/* Copy the kernel-painted image backing into the back buffer's
 * user-heap pixels (see header note on SYS_GDI_BITBLT). */
static void d3d11_vk_sync_pixels(void)
{
    if (!g_d3d11_vk.active || !g_d3d11_vk_bb || !g_d3d11_vk_bb->pixels || !g_d3d11_vk.pixels)
        return;
    UINT bytes = g_d3d11_vk.width * g_d3d11_vk.height * 4u;
    if (bytes > g_d3d11_vk_bb->buffer_bytes)
        bytes = g_d3d11_vk_bb->buffer_bytes;
    dx_memcpy(g_d3d11_vk_bb->pixels, g_d3d11_vk.pixels, bytes);
}

/* End + submit any open frame, then pull the kernel-painted pixels
 * into the user-visible back buffer. Called by Present, by CPU
 * readback (ctx_Map of the back-buffer texture), and before any
 * software-path write that must land ON TOP of recorded work. */
static void d3d11_vk_flush_and_sync(DxBackBuffer* bb)
{
    if (!g_d3d11_vk.active || bb != g_d3d11_vk_bb || !g_d3d11_vk.cb_open)
        return;
    if (dx_vk_flush(&g_d3d11_vk))
        d3d11_vk_sync_pixels();
}

static D11_COLD DxBackBuffer* d3d11_bb_create(HWND hwnd, UINT w, UINT h)
{
    return dx_bb_create(hwnd, w, h);
}

static D11_COLD int d3d11_bb_ensure_depth(DxBackBuffer* bb)
{
    return dx_bb_ensure_depth(bb);
}

static D11_COLD void d3d11_bb_clear_depth(DxBackBuffer* bb, float z)
{
    if (!d3d11_bb_ensure_depth(bb))
        return;
    for (UINT i = 0; i < bb->depth_count; ++i)
        bb->depth[i] = z;
}

/* Destroy a back buffer owned by this DLL, tearing the vk backend
 * down with it when the buffer was vk-attached. Every back-buffer
 * destroy in this file routes through here. */
static D11_COLD void d3d11_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    if (bb == g_d3d11_vk_bb)
    {
        dx_vk_backend_destroy(&g_d3d11_vk);
        g_d3d11_vk_bb = NULL;
    }
    dx_bb_destroy(bb);
}

/* Attach the vk backend to a freshly created swap-chain back
 * buffer. Failure is non-fatal: the swap chain keeps the software
 * rasterizer it already works with. */
static D11_COLD void d3d11_vk_try_attach(DxBackBuffer* bb)
{
    if (!bb || !g_d3d11_vk_allowed)
        return;
    if (g_d3d11_vk.active)
        return; /* one backend per process in v0 */
    if (!dx_vk_backend_create(&g_d3d11_vk, bb->width, bb->height))
    {
        dx_dbg("[d3d11] vk backend unavailable; software fallback");
        return;
    }
    g_d3d11_vk_bb = bb;
    dx_dbg("[d3d11] vk backend active");
}

/* ---------------------------------------------------------------- *
 * IIDs                                                             *
 * ---------------------------------------------------------------- */

static const DxGuid kIID_ID3D11Device = {0xdb6f6ddb, 0xac77, 0x4e88, {0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40}};
static const DxGuid kIID_ID3D11Device1 = {0xa04bfb29, 0x08ef, 0x43d6, {0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86}};
static const DxGuid kIID_ID3D11On12Device = {
    0x85611e73, 0x70a9, 0x490e, {0x96, 0x14, 0xa9, 0xe3, 0x02, 0x77, 0x79, 0x04}};
static const DxGuid kIID_ID3D11DeviceContext = {
    0xc0bfa96c, 0xe089, 0x44fb, {0x8e, 0xaf, 0x26, 0xf8, 0x79, 0x61, 0x90, 0xda}};
static const DxGuid kIID_ID3D11DeviceContext1 = {
    0xbb2c6faa, 0xb5fb, 0x4082, {0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1}};
static const DxGuid kIID_ID3D11Resource = {
    0xdc8e63f3, 0xd12b, 0x4952, {0xb4, 0x7b, 0x5e, 0x45, 0x02, 0x6a, 0x86, 0x2d}};
static const DxGuid kIID_ID3D11Texture2D = {
    0x6f15aaf2, 0xd208, 0x4e89, {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}};
static const DxGuid kIID_ID3D11View = {0x839d1216, 0xbb2e, 0x412b, {0xb7, 0xf4, 0xa9, 0xdb, 0xeb, 0xe0, 0x8e, 0xd1}};
static const DxGuid kIID_ID3D11RenderTargetView = {
    0xdfdba067, 0x0b8d, 0x4865, {0x87, 0x5b, 0xd7, 0xb4, 0x51, 0x6c, 0xc1, 0x64}};
static const DxGuid kIID_ID3D11ShaderResourceView = {
    0xb0e06fe0, 0x8192, 0x4e1a, {0xb1, 0xca, 0x36, 0xd7, 0x41, 0x47, 0x10, 0xb2}};
static const DxGuid kIID_ID3D11DepthStencilView = {
    0x9fdac92a, 0x1876, 0x48c3, {0xaf, 0xad, 0x25, 0xb9, 0x4f, 0x84, 0xa9, 0xb6}};
static const DxGuid kIID_IDXGISwapChain = {
    0x310d36a0, 0xd2e7, 0x4c0a, {0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a}};
static const DxGuid kIID_IDXGISwapChain1 = {
    0x790a45f7, 0x0d42, 0x4876, {0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa}};
static const DxGuid kIID_IDXGIObject = {0xaec22fb8, 0x76f1, 0x4780, {0xa5, 0xc6, 0x1d, 0xa2, 0xb0, 0xd6, 0x5d, 0xd5}};
static const DxGuid kIID_IDXGIDevice = {0x54ec77fa, 0x1377, 0x44e6, {0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}};
static const DxGuid kIID_IDXGIDevice1 = {0x77db970f, 0x6276, 0x48ba, {0xba, 0x28, 0x07, 0x01, 0x43, 0xb4, 0x39, 0x2c}};
static const DxGuid kIID_IDXGIDevice2 = {0x05008617, 0xfbfd, 0x4051, {0xa7, 0x90, 0x14, 0x48, 0x84, 0xb4, 0xf6, 0xa9}};
static const DxGuid kIID_IDXGIDevice3 = {0x6007896c, 0x3244, 0x4afd, {0xbf, 0x18, 0xa6, 0xd3, 0xbe, 0xda, 0x50, 0x23}};
static const DxGuid kIID_IDXGIAdapter = {0x2411e7e1, 0x12ac, 0x4ccf, {0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0}};
static const DxGuid kIID_IDXGIAdapter1 = {0x29038f61, 0x3839, 0x4626, {0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05}};
static const DxGuid kIID_IDXGIAdapter2 = {0x0aa1ae0a, 0xfa0e, 0x4b84, {0x86, 0x44, 0xe0, 0x5f, 0xf8, 0xe5, 0xac, 0xb5}};
static const DxGuid kIID_IDXGIAdapter3 = {0x645967a4, 0x1392, 0x4310, {0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd}};
static const DxGuid kIID_IDXGIFactory = {0x7b7166ec, 0x21c7, 0x44ae, {0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69}};
static const DxGuid kIID_IDXGIFactory1 = {0x770aae78, 0xf26f, 0x4dba, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}};
static const DxGuid kIID_IDXGIFactory2 = {0x50c83a1c, 0xe072, 0x4c48, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}};
static const DxGuid kIID_IDXGIFactory3 = {0x25483823, 0xcd46, 0x4c7d, {0x86, 0xca, 0x47, 0xaa, 0x95, 0xb8, 0x37, 0xbd}};
static const DxGuid kIID_IDXGIFactory4 = {0x1bc6ea02, 0xef36, 0x464f, {0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a}};

/* ---------------------------------------------------------------- *
 * Forward                                                          *
 * ---------------------------------------------------------------- */

typedef struct ID3D11Texture2DImpl ID3D11Texture2DImpl;
typedef struct ID3D11RTVImpl ID3D11RTVImpl;
typedef struct ID3D11SRVImpl ID3D11SRVImpl;
typedef struct ID3D11DSVImpl ID3D11DSVImpl;
typedef struct ID3D11DeviceImpl ID3D11DeviceImpl;
typedef struct ID3D11ContextImpl ID3D11ContextImpl;
typedef struct D3D11SwapChainImpl D3D11SwapChainImpl;

typedef struct ID3D11Texture2DVtbl ID3D11Texture2DVtbl;
typedef struct ID3D11RTVVtbl ID3D11RTVVtbl;
typedef struct ID3D11SRVVtbl ID3D11SRVVtbl;
typedef struct ID3D11DSVVtbl ID3D11DSVVtbl;
typedef struct ID3D11DeviceVtbl ID3D11DeviceVtbl;
typedef struct ID3D11ContextVtbl ID3D11ContextVtbl;
typedef struct D3D11SwapChainVtbl D3D11SwapChainVtbl;

/* ---------------------------------------------------------------- *
 * ID3D11Texture2D — wraps a DxBackBuffer.                          *
 * The vtable layout matches ID3D11Texture2D:                       *
 *   IUnknown(3) + ID3D11DeviceChild(1=GetDevice) +                  *
 *   ID3D11Resource(3=GetType,SetEvictionPriority,Get…) +            *
 *   ID3D11Texture2D(1=GetDesc).                                     *
 * ---------------------------------------------------------------- */

typedef struct ID3D11Texture2DImpl
{
    const ID3D11Texture2DVtbl* lpVtbl;
    ULONG refcount;
    DxBackBuffer* bb;
    BOOL owns_bb; /* if 1, dtor frees bb; otherwise it's owned by a swap chain */
    UINT format;  /* DXGI_FORMAT_B8G8R8A8_UNORM = 87 by default */
    BYTE* stencil;
    UINT stencil_count;
    /* COM object that owns a borrowed `bb` (owns_bb == 0): the dxgi.dll
     * DxTex2DBridge a view was created on. AddRef'd by tex_wrap_bridge and
     * Released by the dtor, so the bridge -- and through it the swap chain,
     * which refuses ResizeBuffers while a bridge lives -- outlasts every
     * view that draws into `bb`. NULL for textures that own `bb`. */
    void* keepalive;
    /* What the descriptor asked for. Only subresource 0 has storage. */
    UINT mip_levels;
    UINT array_size;
    UINT depth; /* slices of a Texture3D, else 1 */
    /* The program's bytes of a format that is not four 8-bit channels, at their
     * own pitch. The rasteriser reads and paints `bb`, always BGRA8, so such a
     * format cannot live there. NULL for the 8-bit colour and depth formats. */
    DxBackBuffer* raw;
    /* `bb` was painted since the program's bytes were last brought up to date
     * (d11_tex_settle). With `raw`, those bytes are stale. Without it, an
     * R8G8B8A8 texture has its bytes in the rasteriser's BGRA order. */
    BOOL painted;
    /* `bb` went on holding a painted or copied picture when `painted` was
     * cleared: reading the bytes does not change what samplers see. */
    BOOL kept_picture;
} ID3D11Texture2DImpl;

/* R8G8B8A8, typeless to SINT. */
static int d11_format_is_rgba8(UINT format)
{
    return format >= 27u && format <= 32u;
}

/* The program's bytes are the pixels of `bb`: UNKNOWN, R8G8B8A8, B8G8R8A8/X8 and
 * the four-byte depth formats, whose depth lives in bb->depth. */
static D11_COLD int d11_format_in_bb(UINT format)
{
    return format == 0u || d11_format_is_rgba8(format) || format == 40u || (format >= 44u && format <= 47u) ||
           format == 87u || format == 88u || (format >= 90u && format <= 93u);
}

/* Storage unit of a DXGI format: bytes per texel, or per 4 x 4 block for the BC
 * formats. Returns 0 for formats a texture cannot have here (R1, video). */
static D11_COLD UINT d11_format_unit(UINT format, UINT* block)
{
    static const struct
    {
        BYTE last; /* highest DXGI_FORMAT value of the run */
        BYTE bytes;
        BYTE block;
    } kRuns[] = {
        {4, 16, 1},  /* R32G32B32A32 */
        {8, 12, 1},  /* R32G32B32 */
        {22, 8, 1},  /* R16G16B16A16, R32G32, R32G8X24 / D32_FLOAT_S8X24 */
        {47, 4, 1},  /* R10G10B10A2 .. R24G8 / D24_UNORM_S8, incl. D32_FLOAT */
        {59, 2, 1},  /* R8G8, R16 / D16 */
        {65, 1, 1},  /* R8, A8 */
        {66, 0, 1},  /* R1 */
        {67, 4, 1},  /* R9G9B9E5 */
        {69, 2, 1},  /* R8G8_B8G8, G8R8_G8B8 */
        {72, 8, 4},  /* BC1 */
        {78, 16, 4}, /* BC2, BC3 */
        {81, 8, 4},  /* BC4 */
        {84, 16, 4}, /* BC5 */
        {86, 2, 1},  /* B5G6R5, B5G5R5A1 */
        {93, 4, 1},  /* B8G8R8A8, B8G8R8X8, R10G10B10_XR_BIAS_A2 */
        {99, 16, 4}, /* BC6H, BC7 */
        {114, 0, 1}, /* video formats */
        {115, 2, 1}, /* B4G4R4A4 */
    };
    *block = 1u;
    if (format == 0u)
        return 4u; /* DXGI_FORMAT_UNKNOWN: treated as BGRA8 */
    for (UINT i = 0u; i < (UINT)(sizeof(kRuns) / sizeof(kRuns[0])); ++i)
    {
        if (format <= kRuns[i].last)
        {
            *block = kRuns[i].block;
            return kRuns[i].bytes;
        }
    }
    return 0u;
}

/* Copy whole pixels, exchanging red and blue when `swap`. dst may be src. */
static D11_COLD DX_NO_BUILTIN void d11_copy_pixels(BYTE* dst, const BYTE* src, SIZE_T bytes, int swap)
{
    if (!swap)
    {
        dx_memcpy(dst, src, bytes);
        return;
    }
    for (SIZE_T i = 0; i + 4u <= bytes; i += 4u)
    {
        const BYTE first = src[i], third = src[i + 2u];
        dst[i] = third;
        dst[i + 1u] = src[i + 1u];
        dst[i + 2u] = first;
        dst[i + 3u] = src[i + 3u];
    }
}

/* 1 when the bytes in `bb` are in R, G, B, A order now. */
static int d11_tex_holds_rgba(const ID3D11Texture2DImpl* t)
{
    return !t->painted && d11_format_is_rgba8(t->format);
}

/* The format a sampler has to assume for `bb` now. */
static UINT d11_tex_sample_format(const ID3D11Texture2DImpl* t)
{
    if (d11_tex_holds_rgba(t))
        return 28u;
    return t->painted || t->kept_picture ? 87u : t->format;
}

/* 1 for the sample formats the fixed 3D path draws with. */
static int d11_format_textures_3d(UINT format)
{
    return format == 28u || format == 87u || format == 91u;
}

/* Call before anything is drawn into `bb`: the rasteriser blends with and writes
 * BGRA8, so an uploaded R8G8B8A8 picture is turned round first. */
static void d11_tex_begin_paint(ID3D11Texture2DImpl* t)
{
    if (t->painted)
        return;
    if (d11_tex_holds_rgba(t))
        d11_copy_pixels(t->bb->pixels, t->bb->pixels, t->bb->buffer_bytes, 1);
    t->painted = 1;
}

/* How an 8-bit channel value reads in the component type of a format. */
enum
{
    D11_COMP_U8,
    D11_COMP_U16,
    D11_COMP_F16,
    D11_COMP_F32,
    D11_COMP_U10, /* R10G10B10A2 */
    D11_COMP_F11, /* R11G11B10_FLOAT */
};

static D11_COLD DWORD d11_encode_unorm8(UINT comp, UINT v)
{
    if (comp == D11_COMP_U8)
        return v;
    if (comp == D11_COMP_U16)
        return v * 257u;
    if (comp == D11_COMP_U10)
        return (v * 1023u + 127u) / 255u;
    if (v == 0u)
        return 0u;
    union
    {
        float f;
        DWORD u;
    } x;
    x.f = (float)v / 255.0f;
    if (comp == D11_COMP_F32)
        return x.u;
    /* 1/255 is a normal half, so rebias the exponent (127 -> 15) and round. */
    return ((x.u + 0x1000u) >> 13) - (112u << 10);
}

/* Write the painted picture into `raw` in the texture's own format. 0 when there
 * is no conversion to it. */
static D11_COLD int d11_tex_encode(ID3D11Texture2DImpl* t)
{
    static const struct
    {
        BYTE format, comps, type;
    } kFormats[] = {
        {2, 4, D11_COMP_F32},  {6, 3, D11_COMP_F32},  {10, 4, D11_COMP_F16}, {11, 4, D11_COMP_U16},
        {16, 2, D11_COMP_F32}, {24, 0, D11_COMP_U10}, {26, 0, D11_COMP_F11}, {34, 2, D11_COMP_F16},
        {35, 2, D11_COMP_U16}, {41, 1, D11_COMP_F32}, {49, 2, D11_COMP_U8},  {54, 1, D11_COMP_F16},
        {56, 1, D11_COMP_U16}, {61, 1, D11_COMP_U8},  {65, 1, D11_COMP_U8},
    };
    UINT k = 0u;
    while (k < (UINT)(sizeof(kFormats) / sizeof(kFormats[0])) && kFormats[k].format != t->format)
        ++k;
    if (k == (UINT)(sizeof(kFormats) / sizeof(kFormats[0])))
        return 0;
    const UINT type = kFormats[k].type, comps = kFormats[k].comps;
    const UINT size = type == D11_COMP_U8 ? 1u : (type == D11_COMP_F32 ? 4u : 2u);
    const UINT first = t->format == 65u ? 3u : 0u; /* A8 holds the alpha channel, all others start at red */
    DWORD code[256];
    for (UINT v = 0u; v < 256u; ++v)
        code[v] = d11_encode_unorm8(type, v);
    for (UINT y = 0u; y < t->bb->height; ++y)
    {
        const BYTE* p = t->bb->pixels + (SIZE_T)y * t->bb->pitch_bytes;
        BYTE* out = t->raw->pixels + (SIZE_T)y * t->raw->pitch_bytes;
        for (UINT x = 0u; x < t->bb->width; ++x, p += 4)
        {
            const BYTE rgba[4] = {p[2], p[1], p[0], p[3]};
            if (comps == 0u)
            {
                const DWORD r = code[rgba[0]], g = code[rgba[1]], b = code[rgba[2]];
                const DWORD packed = type == D11_COMP_U10
                                         ? (r | (g << 10) | (b << 20) | (((DWORD)rgba[3] * 3u + 127u) / 255u << 30))
                                         : ((r >> 4) | (g >> 4 << 11) | (b >> 5 << 22));
                for (UINT i = 0u; i < 4u; ++i)
                    *out++ = (BYTE)(packed >> (8u * i));
                continue;
            }
            for (UINT c = 0u; c < comps; ++c)
                for (UINT i = 0u; i < size; ++i)
                    *out++ = (BYTE)(code[rgba[first + c]] >> (8u * i));
        }
    }
    return 1;
}

/* Bring the program's bytes up to date with what was painted. 0 when the format
 * has no conversion; the texture then stays as it is. */
static D11_COLD int d11_tex_settle(ID3D11Texture2DImpl* t)
{
    if (!t->painted)
        return 1;
    if (t->raw && !d11_tex_encode(t))
        return 0;
    if (!t->raw && d11_format_is_rgba8(t->format))
        d11_copy_pixels(t->bb->pixels, t->bb->pixels, t->bb->buffer_bytes, 1);
    t->painted = 0;
    t->kept_picture = 1;
    return 1;
}

/* An upload replaces units [x0, x1) x [y0, y1) of `raw`. `bb` cannot show it, so
 * it goes black there instead of going on showing the old picture. When that is
 * all of it, no picture is left and `raw` is the program's to fill. */
static D11_COLD void d11_tex_drop_picture(ID3D11Texture2DImpl* t, UINT block, UINT x0, UINT y0, UINT x1, UINT y1)
{
    if (!t->painted && !t->kept_picture)
        return;
    const UINT left = x0 * block;
    const UINT right = x1 * block < t->bb->width ? x1 * block : t->bb->width;
    const UINT bottom = y1 * block < t->bb->height ? y1 * block : t->bb->height;
    for (UINT y = y0 * block; y < bottom; ++y)
        dx_memzero(t->bb->pixels + (SIZE_T)y * t->bb->pitch_bytes + (SIZE_T)left * 4u, (SIZE_T)(right - left) * 4u);
    if (x0 == 0u && y0 == 0u && right == t->bb->width && bottom == t->bb->height)
    {
        t->painted = 0;
        t->kept_picture = 0;
    }
}

struct ID3D11Texture2DVtbl
{
    HRESULT (*QueryInterface)(ID3D11Texture2DImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3D11Texture2DImpl*);
    ULONG (*Release)(ID3D11Texture2DImpl*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetType)(ID3D11Texture2DImpl*, UINT* type);
    void (*SetEvictionPriority)(ID3D11Texture2DImpl*, UINT);
    UINT (*GetEvictionPriority)(ID3D11Texture2DImpl*);
    void (*GetDesc)(ID3D11Texture2DImpl*, void* desc);
};

static HRESULT tx_QueryInterface(ID3D11Texture2DImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11Resource) ||
        dx_guid_eq(riid, &kIID_ID3D11Texture2D))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG tx_AddRef(ID3D11Texture2DImpl* self)
{
    return ++self->refcount;
}
static ULONG tx_Release(ID3D11Texture2DImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->stencil)
            dx_heap_free(self->stencil);
        if (self->owns_bb && self->bb)
            d3d11_bb_destroy(self->bb);
        d3d11_bb_destroy(self->raw);
        if (self->keepalive)
        {
            typedef ULONG (*PFN_Unk)(void*);
            ((PFN_Unk)(*(void* const* const*)self->keepalive)[2])(self->keepalive);
        }
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static D11_COLD int d3d11_tex_ensure_stencil(ID3D11Texture2DImpl* tex)
{
    if (!tex || !tex->bb || tex->bb->width == 0u || tex->bb->height == 0u)
        return 0;
    UINT count = tex->bb->width * tex->bb->height;
    if (tex->stencil && tex->stencil_count == count)
        return 1;
    if (tex->stencil)
    {
        dx_heap_free(tex->stencil);
        tex->stencil = NULL;
        tex->stencil_count = 0u;
    }
    tex->stencil = (BYTE*)dx_heap_alloc((SIZE_T)count);
    if (!tex->stencil)
        return 0;
    dx_memzero(tex->stencil, (SIZE_T)count);
    tex->stencil_count = count;
    return 1;
}

static D11_COLD void d3d11_tex_clear_stencil(ID3D11Texture2DImpl* tex, BYTE val)
{
    if (!d3d11_tex_ensure_stencil(tex))
        return;
    for (UINT i = 0u; i < tex->stencil_count; ++i)
        tex->stencil[i] = val;
}

static void tx_GetType(ID3D11Texture2DImpl* self, UINT* type)
{
    (void)self;
    if (type)
        *type = 3; /* D3D11_RESOURCE_DIMENSION_TEXTURE2D */
}
static UINT tx_GetEvictionPriority(ID3D11Texture2DImpl* self)
{
    (void)self;
    return 0;
}

/* D3D11_TEXTURE2D_DESC layout (44 bytes):
 *   UINT Width(0), Height(4), MipLevels(8), ArraySize(12),
 *   DXGI_FORMAT Format(16), DXGI_SAMPLE_DESC SampleDesc(20:Count, 24:Quality),
 *   D3D11_USAGE Usage(28), UINT BindFlags(32), CPUAccessFlags(36), MiscFlags(40). */
static D11_COLD void tx_GetDesc(ID3D11Texture2DImpl* self, void* desc)
{
    if (!desc)
        return;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 44);
    UINT w = self->bb ? self->bb->width : 0;
    UINT h = self->bb ? self->bb->height : 0;
    *(UINT*)(d + 0) = w;
    *(UINT*)(d + 4) = h;
    *(UINT*)(d + 8) = self->mip_levels;
    *(UINT*)(d + 12) = self->array_size;
    *(UINT*)(d + 16) = self->format; /* Format */
    *(UINT*)(d + 20) = 1;            /* SampleCount */
    *(UINT*)(d + 28) = 0;            /* Usage = D3D11_USAGE_DEFAULT */
    *(UINT*)(d + 32) = 0x20;         /* BindFlags = D3D11_BIND_RENDER_TARGET */
}

static const ID3D11Texture2DVtbl g_tx_vtbl = {
    tx_QueryInterface,
    tx_AddRef,
    tx_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    tx_GetType,
    (void (*)(ID3D11Texture2DImpl*, UINT))DX_VSTUB,
    tx_GetEvictionPriority,
    tx_GetDesc,
};

static ID3D11Texture2DImpl* tex_wrap(DxBackBuffer* bb, BOOL owns)
{
    ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)dx_heap_alloc(sizeof(*t));
    if (!t)
        return NULL;
    dx_memzero(t, sizeof(*t));
    t->lpVtbl = &g_tx_vtbl;
    t->refcount = 1;
    t->bb = bb;
    t->owns_bb = owns;
    t->format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    t->mip_levels = 1;
    t->array_size = 1;
    t->depth = 1;
    return t;
}

/* Wrap a dxgi.dll back-buffer bridge for a view: borrows br->bb and holds a
 * COM reference on the bridge (IUnknown::AddRef, slot 1) for the wrapper's
 * lifetime. */
static ID3D11Texture2DImpl* tex_wrap_bridge(DxTex2DBridge* br)
{
    ID3D11Texture2DImpl* t = tex_wrap(br->bb, /*owns_bb=*/0);
    if (!t)
        return NULL;
    if (br->format != 0)
        t->format = br->format;
    typedef ULONG (*PFN_Unk)(void*);
    ((PFN_Unk)((void* const*)br->lpVtbl)[1])(br);
    t->keepalive = br;
    return t;
}

/* ---------------------------------------------------------------- *
 * ID3D11RenderTargetView                                           *
 * Vtable: IUnknown(3) + DeviceChild(1) + View(1=GetResource) + RTV(1=GetDesc) */
/* ---------------------------------------------------------------- */

typedef struct ID3D11RTVImpl
{
    const ID3D11RTVVtbl* lpVtbl;
    ULONG refcount;
    ID3D11Texture2DImpl* tex;
} ID3D11RTVImpl;

struct ID3D11RTVVtbl
{
    HRESULT (*QueryInterface)(ID3D11RTVImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3D11RTVImpl*);
    ULONG (*Release)(ID3D11RTVImpl*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetResource)(ID3D11RTVImpl*, void** out);
    void (*GetDesc)(ID3D11RTVImpl*, void* desc);
};

static HRESULT rtv_QueryInterface(ID3D11RTVImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11View) ||
        dx_guid_eq(riid, &kIID_ID3D11RenderTargetView))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG rtv_AddRef(ID3D11RTVImpl* self)
{
    return ++self->refcount;
}
static ULONG rtv_Release(ID3D11RTVImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->tex)
            tx_Release(self->tex);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void rtv_GetResource(ID3D11RTVImpl* self, void** out)
{
    if (!out)
        return;
    if (self->tex)
        tx_AddRef(self->tex);
    *out = self->tex;
}
static D11_COLD void rtv_GetDesc(ID3D11RTVImpl* self, void* desc)
{
    if (!desc)
        return;
    /* D3D11_RENDER_TARGET_VIEW_DESC = 20 bytes; first 8 bytes are
     * Format + ViewDimension. */
    dx_memzero(desc, 20);
    *(UINT*)((BYTE*)desc + 0) = self->tex ? self->tex->format : 87;
    *(UINT*)((BYTE*)desc + 4) = 4; /* D3D11_RTV_DIMENSION_TEXTURE2D */
}

static const ID3D11RTVVtbl g_rtv_vtbl = {
    rtv_QueryInterface, rtv_AddRef, rtv_Release, DX_HSTUB, DX_HSTUB, DX_HSTUB, DX_HSTUB, rtv_GetResource, rtv_GetDesc,
};

static ID3D11RTVImpl* rtv_alloc(ID3D11Texture2DImpl* tex)
{
    ID3D11RTVImpl* r = (ID3D11RTVImpl*)dx_heap_alloc(sizeof(*r));
    if (!r)
        return NULL;
    dx_memzero(r, sizeof(*r));
    r->lpVtbl = &g_rtv_vtbl;
    r->refcount = 1;
    r->tex = tex;
    if (tex)
        tx_AddRef(tex);
    return r;
}

/* ---------------------------------------------------------------- *
 * ID3D11ShaderResourceView                                         *
 * Wraps an optional ID3D11Texture2DImpl so PSSetShaderResources    *
 * can sample bound albedo textures during 3D rendering.            *
 * ---------------------------------------------------------------- */

struct ID3D11SRVImpl
{
    const ID3D11SRVVtbl* lpVtbl;
    ULONG refcount;
    ID3D11Texture2DImpl* tex;
};

struct ID3D11SRVVtbl
{
    HRESULT (*QueryInterface)(ID3D11SRVImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3D11SRVImpl*);
    ULONG (*Release)(ID3D11SRVImpl*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetResource)(ID3D11SRVImpl*, void** out);
    void (*GetDesc)(ID3D11SRVImpl*, void* desc);
};

static HRESULT srv_QueryInterface(ID3D11SRVImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11View) ||
        dx_guid_eq(riid, &kIID_ID3D11ShaderResourceView))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG srv_AddRef(ID3D11SRVImpl* self)
{
    return ++self->refcount;
}
static ULONG srv_Release(ID3D11SRVImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->tex)
            tx_Release(self->tex);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void srv_GetResource(ID3D11SRVImpl* self, void** out)
{
    if (!out)
        return;
    if (self->tex)
        tx_AddRef(self->tex);
    *out = self->tex;
}
static D11_COLD void srv_GetDesc(ID3D11SRVImpl* self, void* desc)
{
    if (!desc)
        return;
    dx_memzero(desc, 24);
    *(UINT*)((BYTE*)desc + 0) = self->tex ? self->tex->format : 87;
    *(UINT*)((BYTE*)desc + 4) = 4; /* D3D11_SRV_DIMENSION_TEXTURE2D */
    *(UINT*)((BYTE*)desc + 12) = 1;
}

static const ID3D11SRVVtbl g_srv_vtbl = {
    srv_QueryInterface, srv_AddRef, srv_Release, DX_HSTUB, DX_HSTUB, DX_HSTUB, DX_HSTUB, srv_GetResource, srv_GetDesc,
};

static ID3D11SRVImpl* srv_alloc(ID3D11Texture2DImpl* tex)
{
    ID3D11SRVImpl* s = (ID3D11SRVImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = &g_srv_vtbl;
    s->refcount = 1;
    s->tex = tex;
    if (tex)
        tx_AddRef(tex);
    return s;
}

/* ---------------------------------------------------------------- *
 * ID3D11DepthStencilView                                           *
 * Wraps an ID3D11Texture2DImpl whose DxBackBuffer::depth holds     *
 * the per-pixel 32-bit float Z-buffer.                             *
 * ---------------------------------------------------------------- */

struct ID3D11DSVImpl
{
    const ID3D11DSVVtbl* lpVtbl;
    ULONG refcount;
    ID3D11Texture2DImpl* tex;
};

struct ID3D11DSVVtbl
{
    HRESULT (*QueryInterface)(ID3D11DSVImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3D11DSVImpl*);
    ULONG (*Release)(ID3D11DSVImpl*);
    void* GetDevice;
    void* GetPrivateData;
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void (*GetResource)(ID3D11DSVImpl*, void** out);
    void (*GetDesc)(ID3D11DSVImpl*, void* desc);
};

static HRESULT dsv_QueryInterface(ID3D11DSVImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11View) ||
        dx_guid_eq(riid, &kIID_ID3D11DepthStencilView))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dsv_AddRef(ID3D11DSVImpl* self)
{
    return ++self->refcount;
}
static ULONG dsv_Release(ID3D11DSVImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->tex)
            tx_Release(self->tex);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void dsv_GetResource(ID3D11DSVImpl* self, void** out)
{
    if (!out)
        return;
    if (self->tex)
        tx_AddRef(self->tex);
    *out = self->tex;
}
static D11_COLD void dsv_GetDesc(ID3D11DSVImpl* self, void* desc)
{
    if (!desc)
        return;
    dx_memzero(desc, 24);
    *(UINT*)((BYTE*)desc + 0) = self->tex ? self->tex->format : 45u;
    *(UINT*)((BYTE*)desc + 4) = 3u; /* D3D11_DSV_DIMENSION_TEXTURE2D */
}

static const ID3D11DSVVtbl g_dsv_vtbl = {
    dsv_QueryInterface, dsv_AddRef, dsv_Release, DX_HSTUB, DX_HSTUB, DX_HSTUB, DX_HSTUB, dsv_GetResource, dsv_GetDesc,
};

static D11_COLD ID3D11DSVImpl* dsv_alloc(ID3D11Texture2DImpl* tex)
{
    ID3D11DSVImpl* d = (ID3D11DSVImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = &g_dsv_vtbl;
    d->refcount = 1;
    d->tex = tex;
    if (tex)
    {
        tx_AddRef(tex);
        if (tex->bb)
            (void)d3d11_bb_ensure_depth(tex->bb);
    }
    return d;
}

/* ---------------------------------------------------------------- *
 * IDXGISwapChain / IDXGISwapChain1 (D3D11-internal copy — 29 slots *
 * matching Windows SDK dxgi1_2.h). Owns a DxBackBuffer and an      *
 * ID3D11Texture2D wrapping it.                                     *
 * ---------------------------------------------------------------- */

typedef struct D3D11SwapChainImpl
{
    const D3D11SwapChainVtbl* lpVtbl;
    ULONG refcount;
    DxBackBuffer* bb;          /* owned */
    ID3D11Texture2DImpl* back; /* lazily created on first GetBuffer */
} D3D11SwapChainImpl;

struct D3D11SwapChainVtbl
{
    HRESULT (*QueryInterface)(D3D11SwapChainImpl*, REFIID, void**);
    ULONG (*AddRef)(D3D11SwapChainImpl*);
    ULONG (*Release)(D3D11SwapChainImpl*);
    void* SetPrivateData;
    void* SetPrivateDataInterface;
    void* GetPrivateData;
    void* GetParent;
    void* GetDevice;
    HRESULT (*Present)(D3D11SwapChainImpl*, UINT sync, UINT flags);
    HRESULT (*GetBuffer)(D3D11SwapChainImpl*, UINT idx, REFIID riid, void** out);
    HRESULT (*SetFullscreenState)(D3D11SwapChainImpl*, BOOL, void*);
    HRESULT (*GetFullscreenState)(D3D11SwapChainImpl*, BOOL*, void**);
    HRESULT (*GetDesc)(D3D11SwapChainImpl*, void* desc);
    HRESULT (*ResizeBuffers)(D3D11SwapChainImpl*, UINT, UINT, UINT, DWORD, UINT);
    HRESULT (*ResizeTarget)(D3D11SwapChainImpl*, const void*);
    HRESULT (*GetContainingOutput)(D3D11SwapChainImpl*, void**);
    HRESULT (*GetFrameStatistics)(D3D11SwapChainImpl*, void*);
    HRESULT (*GetLastPresentCount)(D3D11SwapChainImpl*, UINT*);
    /* IDXGISwapChain1 (18..28) */
    HRESULT (*GetDesc1)(D3D11SwapChainImpl*, void* desc);
    HRESULT (*GetFullscreenDesc)(D3D11SwapChainImpl*, void* desc);
    HRESULT (*GetHwnd)(D3D11SwapChainImpl*, HWND* out_hwnd);
    void* GetCoreWindow;
    HRESULT (*Present1)(D3D11SwapChainImpl*, UINT sync, UINT flags, const void* params);
    BOOL (*IsTemporaryMonoSupported)(D3D11SwapChainImpl*);
    void* GetRestrictToOutput;
    void* SetBackgroundColor;
    void* GetBackgroundColor;
    void* SetRotation;
    void* GetRotation;
};

static D11_COLD HRESULT d3d11sc_QueryInterface(D3D11SwapChainImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGISwapChain) ||
        dx_guid_eq(riid, &kIID_IDXGISwapChain1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG d3d11sc_AddRef(D3D11SwapChainImpl* self)
{
    return ++self->refcount;
}
static ULONG d3d11sc_Release(D3D11SwapChainImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->back)
            tx_Release(self->back);
        else if (self->bb)
            d3d11_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT d3d11sc_Present(D3D11SwapChainImpl* self, UINT sync, UINT flags)
{
    (void)sync;
    (void)flags;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG; /* swap chain not bound to a back buffer */
    dx_gfx_trace(1);
    /* Vulkan path: submit the frame's recorded tape so the kernel
     * rasterizer paints the image backing, then sync it into the
     * user-visible pixels the BitBlt below pushes. The next frame's
     * first Clear lazily re-opens the command buffer. */
    d3d11_vk_flush_and_sync(self->bb);
    dx_bb_present(self->bb);
    return DX_S_OK;
}
static D11_COLD HRESULT d3d11sc_GetBuffer(D3D11SwapChainImpl* self, UINT idx, REFIID riid, void** out)
{
    (void)idx;
    if (!out)
        return DX_E_POINTER;
    if (!riid || !(dx_guid_eq(riid, &kIID_ID3D11Texture2D) || dx_guid_eq(riid, &kIID_ID3D11Resource) ||
                   dx_guid_eq(riid, &kIID_IUnknown)))
    {
        /* Only the texture interface exists behind the back buffer. */
        *out = NULL;
        return DX_E_NOINTERFACE;
    }
    if (!self->back)
    {
        self->back = tex_wrap(self->bb, /*owns_bb=*/1);
        if (!self->back)
        {
            *out = NULL;
            return DX_E_OUTOFMEMORY;
        }
    }
    tx_AddRef(self->back);
    *out = self->back;
    return DX_S_OK;
}
/* Win SDK layouts (dxgi.h / dxgitype.h), x64 (the only ABI this DLL is built
 * for). DXGI_SWAP_CHAIN_DESC is 72 bytes: BufferDesc(28) SampleDesc@28
 * BufferUsage@36 BufferCount@40 OutputWindow@48 Windowed@56 SwapEffect@60
 * Flags@64. DXGI_SWAP_CHAIN_FULLSCREEN_DESC is 20 bytes (Windowed@16). */
typedef struct DxgiSwapChainDescC
{
    UINT Width;
    UINT Height;
    UINT RefreshNumerator;
    UINT RefreshDenominator;
    UINT Format;
    UINT ScanlineOrdering;
    UINT Scaling;
    UINT SampleCount;
    UINT SampleQuality;
    UINT BufferUsage;
    UINT BufferCount;
    HWND OutputWindow;
    BOOL Windowed;
    UINT SwapEffect;
    UINT Flags;
} DxgiSwapChainDescC;
typedef struct DxgiFullscreenDescC
{
    UINT RefreshNumerator;
    UINT RefreshDenominator;
    UINT ScanlineOrdering;
    UINT Scaling;
    BOOL Windowed;
} DxgiFullscreenDescC;
/* Host tests #include this file into C++ TUs, where GCC has no _Static_assert. */
#if defined(__cplusplus)
#define D11_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define D11_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif
D11_STATIC_ASSERT(sizeof(void*) == 8, "x64-only DLL");
D11_STATIC_ASSERT(sizeof(DxgiSwapChainDescC) == 72, "DXGI_SWAP_CHAIN_DESC size");
D11_STATIC_ASSERT(__builtin_offsetof(DxgiSwapChainDescC, SampleCount) == 28, "SampleDesc offset");
D11_STATIC_ASSERT(__builtin_offsetof(DxgiSwapChainDescC, BufferUsage) == 36, "BufferUsage offset");
D11_STATIC_ASSERT(__builtin_offsetof(DxgiSwapChainDescC, BufferCount) == 40, "BufferCount offset");
D11_STATIC_ASSERT(__builtin_offsetof(DxgiSwapChainDescC, OutputWindow) == 48, "OutputWindow offset");
D11_STATIC_ASSERT(__builtin_offsetof(DxgiSwapChainDescC, Windowed) == 56, "Windowed offset");
D11_STATIC_ASSERT(__builtin_offsetof(DxgiSwapChainDescC, Flags) == 64, "Flags offset");
D11_STATIC_ASSERT(sizeof(DxgiFullscreenDescC) == 20, "DXGI_SWAP_CHAIN_FULLSCREEN_DESC size");

static D11_COLD HRESULT d3d11sc_GetDesc(D3D11SwapChainImpl* self, void* desc)
{
    if (desc)
    {
        DxgiSwapChainDescC* d = (DxgiSwapChainDescC*)desc;
        dx_memzero(d, sizeof(*d));
        if (self && self->bb)
        {
            d->Width = self->bb->width;
            d->Height = self->bb->height;
            d->Format = 87; /* B8G8R8A8_UNORM */
            d->SampleCount = 1;
            d->BufferUsage = 0x20; /* DXGI_USAGE_RENDER_TARGET_OUTPUT */
            d->BufferCount = 2;
            d->OutputWindow = self->bb->hwnd;
            d->Windowed = 1;
        }
    }
    return DX_S_OK;
}
static D11_COLD HRESULT d3d11sc_ResizeBuffers(D3D11SwapChainImpl* self, UINT bufs, UINT w, UINT h, DWORD fmt,
                                              UINT flags)
{
    (void)bufs;
    (void)fmt;
    (void)flags;
    if (!self)
        return DX_E_POINTER;
    if (!self->bb)
        return DX_E_INVALIDARG;
    HWND hwnd = self->bb->hwnd;
    if (w == 0 || h == 0)
    {
        DxRect r;
        dx_memzero(&r, sizeof(r));
        if (hwnd && dx_win_get_rect(hwnd, &r))
        {
            if (r.right > r.left)
                w = (UINT)(r.right - r.left);
            if (r.bottom > r.top)
                h = (UINT)(r.bottom - r.top);
        }
        if (w == 0)
            w = self->bb->width;
        if (h == 0)
            h = self->bb->height;
    }
    /* DXGI contract: every caller reference to the back buffer (GetBuffer
     * results and views on them, which AddRef it) must be gone. The chain's
     * own cached reference is the one left at refcount 1. */
    if (self->back && self->back->refcount > 1)
        return DXGI_ERROR_INVALID_CALL;
    if (w == self->bb->width && h == self->bb->height)
        return DX_S_OK;
    DxBackBuffer* new_bb = d3d11_bb_create(hwnd, w, h);
    if (!new_bb)
        return DX_E_OUTOFMEMORY;
    if (self->back)
    {
        /* The cached texture owns the old bb; dropping it frees it. */
        tx_Release(self->back);
        self->back = NULL;
    }
    else
    {
        d3d11_bb_destroy(self->bb);
    }
    self->bb = new_bb;
    d3d11_vk_try_attach(self->bb); /* re-attach at the new extent */
    return DX_S_OK;
}

static D11_COLD HRESULT d3d11sc_GetDesc1(D3D11SwapChainImpl* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 48);
    if (self && self->bb)
    {
        *(UINT*)(d + 0) = self->bb->width;
        *(UINT*)(d + 4) = self->bb->height;
    }
    *(UINT*)(d + 8) = 87;
    *(UINT*)(d + 16) = 1;
    *(UINT*)(d + 24) = 0x20;
    *(UINT*)(d + 28) = 2;
    return DX_S_OK;
}
static D11_COLD HRESULT d3d11sc_GetFullscreenDesc(D3D11SwapChainImpl* self, void* desc)
{
    (void)self;
    if (!desc)
        return DX_E_POINTER;
    DxgiFullscreenDescC* d = (DxgiFullscreenDescC*)desc;
    dx_memzero(d, sizeof(*d));
    d->RefreshNumerator = 60;
    d->RefreshDenominator = 1;
    d->Windowed = 1;
    return DX_S_OK;
}
static HRESULT d3d11sc_GetHwnd(D3D11SwapChainImpl* self, HWND* out_hwnd)
{
    if (!out_hwnd)
        return DX_E_POINTER;
    *out_hwnd = (self && self->bb) ? self->bb->hwnd : NULL;
    return DX_S_OK;
}
static HRESULT d3d11sc_Present1(D3D11SwapChainImpl* self, UINT sync, UINT flags, const void* params)
{
    (void)params;
    return d3d11sc_Present(self, sync, flags);
}
static BOOL d3d11sc_IsTemporaryMonoSupported(D3D11SwapChainImpl* self)
{
    (void)self;
    return 0;
}

static const D3D11SwapChainVtbl g_d3d11sc_vtbl = {
    d3d11sc_QueryInterface,
    d3d11sc_AddRef,
    d3d11sc_Release,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    d3d11sc_Present,
    d3d11sc_GetBuffer,
    (HRESULT(*)(D3D11SwapChainImpl*, BOOL, void*))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, BOOL*, void**))DX_HSTUB,
    d3d11sc_GetDesc,
    d3d11sc_ResizeBuffers,
    (HRESULT(*)(D3D11SwapChainImpl*, const void*))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, void**))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, void*))DX_HSTUB,
    (HRESULT(*)(D3D11SwapChainImpl*, UINT*))DX_HSTUB,
    d3d11sc_GetDesc1,
    d3d11sc_GetFullscreenDesc,
    d3d11sc_GetHwnd,
    DX_HSTUB,
    d3d11sc_Present1,
    d3d11sc_IsTemporaryMonoSupported,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
    DX_HSTUB,
};

static D11_COLD D3D11SwapChainImpl* d3d11_swap_alloc(HWND hwnd, UINT w, UINT h)
{
    D3D11SwapChainImpl* s = (D3D11SwapChainImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = &g_d3d11sc_vtbl;
    s->refcount = 1;
    s->bb = d3d11_bb_create(hwnd, w ? w : 640, h ? h : 480);
    if (!s->bb)
    {
        dx_heap_free(s);
        return NULL;
    }
    /* Try the Vulkan back end: CreateInstance → EnumeratePhysical-
     * Devices → CreateDevice → GetDeviceQueue → AllocateMemory →
     * CreateImage → BindImageMemory → MapMemory → CreateCommandPool
     * → AllocateCommandBuffer → vertex staging buffer. On failure
     * the swap chain stays on the software rasterizer. */
    d3d11_vk_try_attach(s->bb);
    return s;
}

/* ---------------------------------------------------------------- *
 * ID3D11Buffer — vertex / index / constant buffer with backing     *
 * storage. The buffer's bytes live immediately after the COM head  *
 * so a single dx_heap_alloc owns both. CreateBuffer's optional     *
 * initial-data pointer (D3D11_SUBRESOURCE_DATA->pSysMem) is copied *
 * in at construction; UpdateSubresource paths write into the same  *
 * backing memory. Vtable layout:                                   *
 *   IUnknown(3) + ID3D11DeviceChild(4=GetDevice + 3 priv-data) +   *
 *   ID3D11Resource(3) + ID3D11Buffer(1=GetDesc). 12 slots.         *
 * ---------------------------------------------------------------- */

#define BUF_VTBL_SLOTS 12

static const DxGuid kIID_ID3D11Buffer = {0x48570b85, 0xd1ee, 0x4fcd, {0xa2, 0x50, 0xeb, 0x35, 0x07, 0x22, 0xb0, 0x37}};

typedef struct ID3D11BufferImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT bytes;
    UINT bind_flags;
    UINT cpu_access;
    /* Last map_type the caller passed to ctx_Map. Reset to 0 on
     * ctx_Unmap. Read back via DuetOS_D3D11_PeekBufferMapType so the
     * dx_demo can verify the dispatch picked the right path
     * (WRITE_DISCARD = 4, WRITE_NO_OVERWRITE = 5). */
    UINT last_map_type;
    BYTE storage[1]; /* `bytes` of payload follow the struct head */
} ID3D11BufferImpl;

static void* g_buf_vtbl[BUF_VTBL_SLOTS];

static HRESULT buf_QueryInterface(ID3D11BufferImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11Resource) ||
        dx_guid_eq(riid, &kIID_ID3D11Buffer))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG buf_AddRef(ID3D11BufferImpl* self)
{
    return ++self->refcount;
}
static ULONG buf_Release(ID3D11BufferImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void buf_GetType(ID3D11BufferImpl* self, UINT* type)
{
    (void)self;
    if (type)
        *type = 1; /* D3D11_RESOURCE_DIMENSION_BUFFER */
}
/* D3D11_BUFFER_DESC: ByteWidth(0), Usage(4), BindFlags(8),
 * CPUAccessFlags(12), MiscFlags(16), StructureByteStride(20). */
static void buf_GetDesc(ID3D11BufferImpl* self, void* desc)
{
    if (!desc)
        return;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 24);
    *(UINT*)(d + 0) = self->bytes;
    *(UINT*)(d + 8) = self->bind_flags;
    *(UINT*)(d + 12) = self->cpu_access;
}

static D11_COLD void buf_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < BUF_VTBL_SLOTS; ++i)
        g_buf_vtbl[i] = DX_HSTUB;
    g_buf_vtbl[0] = (void*)buf_QueryInterface;
    g_buf_vtbl[1] = (void*)buf_AddRef;
    g_buf_vtbl[2] = (void*)buf_Release;
    g_buf_vtbl[7] = (void*)buf_GetType; /* ID3D11Resource::GetType */
    g_buf_vtbl[10] = (void*)DX_VSTUB;   /* SetEvictionPriority */
    g_buf_vtbl[11] = (void*)buf_GetDesc;
}

static ID3D11BufferImpl* buf_alloc(UINT bytes, UINT bind_flags, UINT cpu_access, const void* initial)
{
    buf_init_vtbl_once();
    if (bytes == 0)
        return NULL;
    ID3D11BufferImpl* b = (ID3D11BufferImpl*)dx_heap_alloc(sizeof(ID3D11BufferImpl) + bytes);
    if (!b)
        return NULL;
    dx_memzero(b, sizeof(ID3D11BufferImpl));
    b->lpVtbl = g_buf_vtbl;
    b->refcount = 1;
    b->bytes = bytes;
    b->bind_flags = bind_flags;
    b->cpu_access = cpu_access;
    if (initial)
        dx_memcpy(b->storage, initial, bytes);
    else
        dx_memzero(b->storage, bytes);
    return b;
}

/* ---------------------------------------------------------------- *
 * ID3D11InputLayout — element descriptor table. Each element is    *
 * (semanticName, semanticIndex, format, inputSlot, alignedByteOff, *
 * inputSlotClass, instanceDataStepRate). v0 keeps just the offsets *
 * + format kind we need to decode positions and colours from a     *
 * vertex buffer:                                                   *
 *   - position_offset (0xFFFF = none) + position_slot              *
 *   - color_offset    (0xFFFF = none) + color_slot                 *
 *   - color_kind      (0 = R32G32B32A32_FLOAT, 1 = B8G8R8A8_UNORM, *
 *                      2 = R8G8B8A8_UNORM)                         *
 * Stride is stored on the buffer side via IASetVertexBuffers.      *
 * ---------------------------------------------------------------- */

#define IL_VTBL_SLOTS 7

static const DxGuid kIID_ID3D11InputLayout = {
    0xe4819ddc, 0x4cf0, 0x4025, {0xbd, 0x26, 0x5d, 0xe8, 0x2a, 0x3e, 0x07, 0xb7}};

typedef struct ID3D11InputLayoutImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT position_offset;
    UINT position_slot;
    UINT position_comps; /* 2 for R32G32_FLOAT (ImGui), 3 otherwise */
    UINT color_offset;
    UINT color_slot;
    UINT color_kind;
    UINT normal_offset;
    UINT normal_slot;
    UINT uv_offset;
    UINT uv_slot;
} ID3D11InputLayoutImpl;

static void* g_il_vtbl[IL_VTBL_SLOTS];

static HRESULT il_QueryInterface(ID3D11InputLayoutImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11InputLayout))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG il_AddRef(ID3D11InputLayoutImpl* self)
{
    return ++self->refcount;
}
static ULONG il_Release(ID3D11InputLayoutImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void il_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < IL_VTBL_SLOTS; ++i)
        g_il_vtbl[i] = DX_HSTUB;
    g_il_vtbl[0] = (void*)il_QueryInterface;
    g_il_vtbl[1] = (void*)il_AddRef;
    g_il_vtbl[2] = (void*)il_Release;
}

/* Compare the SemanticName field (an ASCIIZ pointer in the
 * D3D11_INPUT_ELEMENT_DESC) without pulling in <string.h>. */
static int il_name_eq(const char* a, const char* b)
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

/* D3D11_INPUT_ELEMENT_DESC layout (32 bytes on x86_64):
 *   const char* SemanticName        (8)
 *   UINT SemanticIndex              (4)
 *   DXGI_FORMAT Format              (4)
 *   UINT InputSlot                  (4)
 *   UINT AlignedByteOffset          (4)
 *   D3D11_INPUT_CLASSIFICATION Cls  (4)
 *   UINT InstanceDataStepRate       (4) — pads to 32 with align(8). */
static D11_COLD ID3D11InputLayoutImpl* il_alloc_from_desc(const void* descs, UINT n)
{
    il_init_vtbl_once();
    ID3D11InputLayoutImpl* il = (ID3D11InputLayoutImpl*)dx_heap_alloc(sizeof(*il));
    if (!il)
        return NULL;
    dx_memzero(il, sizeof(*il));
    il->lpVtbl = g_il_vtbl;
    il->refcount = 1;
    il->position_offset = 0xFFFF;
    il->position_slot = 0;
    il->position_comps = 3;
    il->color_offset = 0xFFFF;
    il->color_slot = 0;
    il->color_kind = 0;
    il->normal_offset = 0xFFFF;
    il->normal_slot = 0;
    il->uv_offset = 0xFFFF;
    il->uv_slot = 0;
    if (descs)
    {
        const BYTE* p = (const BYTE*)descs;
        for (UINT i = 0; i < n; ++i)
        {
            const BYTE* e = p + (SIZE_T)i * 32;
            const char* name = *(const char* const*)(e + 0);
            UINT format = *(const UINT*)(e + 12);
            UINT input_slot = *(const UINT*)(e + 16);
            UINT offset = *(const UINT*)(e + 20);
            if (il_name_eq(name, "POSITION") || il_name_eq(name, "SV_POSITION"))
            {
                il->position_offset = offset;
                il->position_slot = input_slot;
                if (format == 16u) /* DXGI_FORMAT_R32G32_FLOAT */
                    il->position_comps = 2u;
                else if (format == 2u) /* DXGI_FORMAT_R32G32B32A32_FLOAT */
                    il->position_comps = 4u;
                else
                    il->position_comps = 3u;
            }
            else if (il_name_eq(name, "COLOR") || il_name_eq(name, "COLOUR"))
            {
                il->color_offset = offset;
                il->color_slot = input_slot;
                /* DXGI_FORMAT: 2 = R32G32B32A32_FLOAT, 6 = R32G32B32_FLOAT,
                 * 28 = R8G8B8A8_UNORM, 87 = B8G8R8A8_UNORM. */
                if (format == 2u)
                    il->color_kind = 0u;
                else if (format == 87u)
                    il->color_kind = 1u;
                else if (format == 6u)
                    il->color_kind = 3u;
                else
                    il->color_kind = 2u;
            }
            else if (il_name_eq(name, "NORMAL"))
            {
                il->normal_offset = offset;
                il->normal_slot = input_slot;
            }
            else if (il_name_eq(name, "TEXCOORD") && il->uv_offset == 0xFFFF)
            {
                il->uv_offset = offset;
                il->uv_slot = input_slot;
            }
        }
    }
    return il;
}

/* ---------------------------------------------------------------- *
 * ID3D11VertexShader / ID3D11PixelShader — opaque shader handles.  *
 * v0 doesn't compile or run HLSL; we keep a single tag value so    *
 * callers can swap shaders and the bound shader pointer flows      *
 * through to Draw* (where it's currently ignored). 7 slot vtable.  *
 * ---------------------------------------------------------------- */

#define SHADER_VTBL_SLOTS 7

static const DxGuid kIID_ID3D11VertexShader = {
    0x3b301d64, 0xd678, 0x4289, {0x88, 0x97, 0x22, 0xf8, 0x92, 0x8b, 0x72, 0xf3}};
static const DxGuid kIID_ID3D11PixelShader = {
    0xea82e40d, 0x51dc, 0x4f33, {0x93, 0xd4, 0xdb, 0x7c, 0x91, 0x25, 0xae, 0x8c}};

typedef struct ID3D11ShaderImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT kind; /* 0 = VS, 1 = PS */
    BYTE* bytecode;
    SIZE_T bytecode_len;
    DxbcProgram* prog;
} ID3D11ShaderImpl;

static void* g_vs_vtbl[SHADER_VTBL_SLOTS];
static void* g_ps_vtbl[SHADER_VTBL_SLOTS];

static D11_COLD HRESULT shader_QueryInterface(ID3D11ShaderImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || (self->kind == 0 && dx_guid_eq(riid, &kIID_ID3D11VertexShader)) ||
        (self->kind == 1 && dx_guid_eq(riid, &kIID_ID3D11PixelShader)))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG shader_AddRef(ID3D11ShaderImpl* self)
{
    return ++self->refcount;
}
static D11_COLD ULONG shader_Release(ID3D11ShaderImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->prog)
            dx_heap_free(self->prog);
        if (self->bytecode)
            dx_heap_free(self->bytecode);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static D11_COLD void shader_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < SHADER_VTBL_SLOTS; ++i)
    {
        g_vs_vtbl[i] = DX_HSTUB;
        g_ps_vtbl[i] = DX_HSTUB;
    }
    g_vs_vtbl[0] = (void*)shader_QueryInterface;
    g_vs_vtbl[1] = (void*)shader_AddRef;
    g_vs_vtbl[2] = (void*)shader_Release;
    g_ps_vtbl[0] = (void*)shader_QueryInterface;
    g_ps_vtbl[1] = (void*)shader_AddRef;
    g_ps_vtbl[2] = (void*)shader_Release;
}

static D11_COLD ID3D11ShaderImpl* shader_alloc(UINT kind, const void* code, SIZE_T code_len)
{
    shader_init_vtbl_once();
    ID3D11ShaderImpl* s = (ID3D11ShaderImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = (kind == 0) ? g_vs_vtbl : g_ps_vtbl;
    s->refcount = 1;
    s->kind = kind;
    if (code && code_len >= 32u && code_len <= 262144u)
    {
        s->bytecode = (BYTE*)dx_heap_alloc(code_len);
        if (s->bytecode)
        {
            dx_memcpy(s->bytecode, code, code_len);
            s->bytecode_len = code_len;
            DxbcProgram* prog = (DxbcProgram*)dx_heap_alloc(sizeof(*prog));
            if (prog)
            {
                char note[DXBC_UNSUPPORTED_TEXT_BYTES];
                if (dxbc_decode(s->bytecode, s->bytecode_len, prog))
                {
                    s->prog = prog;
                    if (dxbc_unsupported_text(prog, note))
                        dx_dbg(note);
                }
                else
                    dx_heap_free(prog);
            }
        }
    }
    return s;
}

/* ---------------------------------------------------------------- *
 * Pipeline state objects — RasterizerState / BlendState /          *
 * DepthStencilState / SamplerState. Opaque handles with refcounts; *
 * v0 stores no state since none of it changes the pure-software    *
 * raster path's behaviour. The COM shape is required so callers    *
 * can RSSetState(rs); rs->Release() without crashing.              *
 * ---------------------------------------------------------------- */

#define D11_STATE_VTBL_SLOTS 8

static const DxGuid kIID_ID3D11RasterizerState = {
    0x9bb4ab81, 0xab1a, 0x4d8f, {0xb5, 0x06, 0xfc, 0x04, 0x20, 0x0b, 0x6e, 0xe7}};
static const DxGuid kIID_ID3D11BlendState = {
    0x75b68faa, 0x347d, 0x4159, {0x8f, 0x45, 0xa0, 0x64, 0x0f, 0x01, 0xcd, 0x9a}};
static const DxGuid kIID_ID3D11DepthStencilState = {
    0x03823efb, 0x8d8f, 0x4e1c, {0x9a, 0xa2, 0xf6, 0x4b, 0xb2, 0xcb, 0xfd, 0xf1}};
static const DxGuid kIID_ID3D11SamplerState = {
    0xda6fea51, 0x564c, 0x4487, {0x98, 0x10, 0xf0, 0xd0, 0xf9, 0xb4, 0xe3, 0xa5}};

typedef struct ID3D11StateImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT kind; /* 0 = RS, 1 = BS, 2 = DSS, 3 = SS */
    BOOL blend_enable;
    UINT src_blend;
    UINT dst_blend;
    UINT blend_op;
    UINT src_blend_alpha;
    UINT dst_blend_alpha;
    UINT blend_op_alpha;
    BYTE rt_write_mask;
    BOOL depth_enable;
    BOOL depth_write;
    UINT depth_func;
    BOOL stencil_enable;
    BYTE stencil_read_mask;
    BYTE stencil_write_mask;
    UINT front_fail_op;
    UINT front_depth_fail_op;
    UINT front_pass_op;
    UINT front_func;
    UINT back_fail_op;
    UINT back_depth_fail_op;
    UINT back_pass_op;
    UINT back_func;
    UINT cull_mode; /* 0 = none, 1 = back, 2 = front */
    BOOL front_ccw;
    BOOL scissor_enable;
    UINT samp_filter;
    UINT samp_addr_u;
    UINT samp_addr_v;
} ID3D11StateImpl;

static void* g_state_vtbl[D11_STATE_VTBL_SLOTS];

static D11_COLD HRESULT state_QueryInterface(ID3D11StateImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || (self->kind == 0 && dx_guid_eq(riid, &kIID_ID3D11RasterizerState)) ||
        (self->kind == 1 && dx_guid_eq(riid, &kIID_ID3D11BlendState)) ||
        (self->kind == 2 && dx_guid_eq(riid, &kIID_ID3D11DepthStencilState)) ||
        (self->kind == 3 && dx_guid_eq(riid, &kIID_ID3D11SamplerState)))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG state_AddRef(ID3D11StateImpl* self)
{
    return ++self->refcount;
}
static D11_COLD ULONG state_Release(ID3D11StateImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static D11_COLD void state_GetDesc(ID3D11StateImpl* self, void* desc)
{
    if (!self || !desc)
        return;
    BYTE* d = (BYTE*)desc;
    if (self->kind == 1u)
    {
        /* D3D11_BLEND_DESC: 8 + 8 * 32 = 264 bytes. */
        dx_memzero(d, 264);
        *(BOOL*)(d + 8) = self->blend_enable;
        *(UINT*)(d + 12) = self->src_blend;
        *(UINT*)(d + 16) = self->dst_blend;
        *(UINT*)(d + 20) = self->blend_op;
        *(UINT*)(d + 24) = self->src_blend_alpha;
        *(UINT*)(d + 28) = self->dst_blend_alpha;
        *(UINT*)(d + 32) = self->blend_op_alpha;
        d[36] = self->rt_write_mask;
    }
    else if (self->kind == 2u)
    {
        /* D3D11_DEPTH_STENCIL_DESC: 52 bytes. */
        dx_memzero(d, 52);
        *(BOOL*)(d + 0) = self->depth_enable;
        *(UINT*)(d + 4) = self->depth_write ? 1u : 0u;
        *(UINT*)(d + 8) = self->depth_func;
        *(BOOL*)(d + 12) = self->stencil_enable;
        d[16] = self->stencil_read_mask;
        d[17] = self->stencil_write_mask;
        *(UINT*)(d + 20) = self->front_fail_op;
        *(UINT*)(d + 24) = self->front_depth_fail_op;
        *(UINT*)(d + 28) = self->front_pass_op;
        *(UINT*)(d + 32) = self->front_func;
        *(UINT*)(d + 36) = self->back_fail_op;
        *(UINT*)(d + 40) = self->back_depth_fail_op;
        *(UINT*)(d + 44) = self->back_pass_op;
        *(UINT*)(d + 48) = self->back_func;
    }
    else if (self->kind == 0u)
    {
        /* D3D11_RASTERIZER_DESC: 40 bytes. */
        dx_memzero(d, 40);
        *(UINT*)(d + 0) = 3u; /* D3D11_FILL_SOLID */
        UINT eff = self->cull_mode;
        if (self->front_ccw && eff != 0u)
            eff = (eff == 1u) ? 2u : 1u;
        UINT cm = (eff == 1u) ? 3u : ((eff == 2u) ? 2u : 1u);
        *(UINT*)(d + 4) = cm;
        *(BOOL*)(d + 8) = self->front_ccw;
        *(BOOL*)(d + 28) = self->scissor_enable;
    }
    else if (self->kind == 3u)
    {
        /* D3D11_SAMPLER_DESC: 52 bytes. */
        dx_memzero(d, 52);
        *(UINT*)(d + 0) = (self->samp_filter == DXBC_FILTER_BILINEAR) ? 0x15u : 0x00u;
        *(UINT*)(d + 4) = self->samp_addr_u;
        *(UINT*)(d + 8) = self->samp_addr_v;
        *(UINT*)(d + 12) = self->samp_addr_u;
    }
}
static D11_COLD void state_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D11_STATE_VTBL_SLOTS; ++i)
        g_state_vtbl[i] = DX_HSTUB;
    g_state_vtbl[0] = (void*)state_QueryInterface;
    g_state_vtbl[1] = (void*)state_AddRef;
    g_state_vtbl[2] = (void*)state_Release;
    g_state_vtbl[7] = (void*)state_GetDesc;
}

static D11_COLD ID3D11StateImpl* state_alloc(UINT kind)
{
    state_init_vtbl_once();
    ID3D11StateImpl* s = (ID3D11StateImpl*)dx_heap_alloc(sizeof(*s));
    if (!s)
        return NULL;
    dx_memzero(s, sizeof(*s));
    s->lpVtbl = g_state_vtbl;
    s->refcount = 1;
    s->kind = kind;
    s->blend_enable = 0;
    s->src_blend = DXR_BLEND_SRC_ALPHA;
    s->dst_blend = DXR_BLEND_INV_SRC_ALPHA;
    s->blend_op = DXR_BLEND_OP_ADD;
    s->src_blend_alpha = DXR_BLEND_ONE;
    s->dst_blend_alpha = DXR_BLEND_INV_SRC_ALPHA;
    s->blend_op_alpha = DXR_BLEND_OP_ADD;
    s->rt_write_mask = 0x0Fu;
    s->depth_enable = 1;
    s->depth_write = 1;
    s->depth_func = DXR_CMP_LESS;
    s->stencil_enable = 0;
    s->stencil_read_mask = 0xFFu;
    s->stencil_write_mask = 0xFFu;
    s->front_fail_op = DXR_STENCIL_OP_KEEP;
    s->front_depth_fail_op = DXR_STENCIL_OP_KEEP;
    s->front_pass_op = DXR_STENCIL_OP_KEEP;
    s->front_func = DXR_CMP_ALWAYS;
    s->back_fail_op = DXR_STENCIL_OP_KEEP;
    s->back_depth_fail_op = DXR_STENCIL_OP_KEEP;
    s->back_pass_op = DXR_STENCIL_OP_KEEP;
    s->back_func = DXR_CMP_ALWAYS;
    s->cull_mode = 0u;
    s->samp_filter = DXBC_FILTER_NEAREST;
    s->samp_addr_u = DXBC_ADDR_WRAP;
    s->samp_addr_v = DXBC_ADDR_WRAP;
    return s;
}

/* ---------------------------------------------------------------- *
 * ID3D11DeviceContext                                              *
 *                                                                  *
 * Vtable layout matches Windows SDK d3d11.h / d3d11_1.h (134 slots *
 * for ID3D11DeviceContext1, padded to 144).                        *
 * ---------------------------------------------------------------- */

#define CTX_VTBL_SLOTS 144 /* matches ID3D11DeviceContext1 size */

struct ID3D11ContextImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    ID3D11RTVImpl* current_rtv;
    ID3D11DSVImpl* current_dsv;

    /* Pipeline state — set by IASet* / VSSetShader / RSSetViewports
     * and consumed by Draw / DrawIndexed. */
    ID3D11InputLayoutImpl* current_il;
    ID3D11ShaderImpl* current_vs;
    ID3D11ShaderImpl* current_ps;
    ID3D11BufferImpl* current_vb[32];
    UINT current_vb_stride[32];
    UINT current_vb_offset[32];
    ID3D11BufferImpl* current_ib;
    UINT current_ib_offset;
    UINT current_ib_format; /* DXGI_FORMAT_R16_UINT = 57, R32_UINT = 42 */
    UINT current_topology;  /* D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST = 4, STRIP = 5 */

    /* Viewport from RSSetViewports and scissor rect from RSSetScissorRects. */
    int viewport_x, viewport_y, viewport_w, viewport_h;
    LONG scissor_rect[4];
    UINT scissor_count;

    /* Shader constant buffers (D3D11_COMMONSHADER_CONSTANT_BUFFER_API_SLOT_COUNT = 14)
     * + byte offsets & vec4 limits from VSSetConstantBuffers1 / PSSetConstantBuffers1. */
    ID3D11BufferImpl* vs_cb[14];
    UINT vs_cb_offset[14];
    UINT vs_cb_count[14];
    ID3D11BufferImpl* ps_cb[14];
    UINT ps_cb_offset[14];
    UINT ps_cb_count[14];

    /* Pixel-shader SRVs (t0..t15) from PSSetShaderResources & samplers (s0..s15). */
    ID3D11SRVImpl* ps_srv[16];
    ID3D11StateImpl* ps_samplers[16];

    /* Output-merger & rasterizer state objects (refcounted so OMGet*State
     * + ScopedSpriteOutputMergerState save/restore cleanly). */
    ID3D11StateImpl* current_bs;
    float current_blend_factor[4];
    UINT current_sample_mask;
    ID3D11StateImpl* current_dss;
    UINT current_stencil_ref;
    ID3D11StateImpl* current_rs;
};

static D11_COLD void ctx_ClearState(ID3D11ContextImpl* self);

static HRESULT ctx_QueryInterface(ID3D11ContextImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11DeviceContext) ||
        dx_guid_eq(riid, &kIID_ID3D11DeviceContext1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG ctx_AddRef(ID3D11ContextImpl* self)
{
    return ++self->refcount;
}
static ULONG ctx_Release(ID3D11ContextImpl* self)
{
    if (self->refcount == 0)
        return 0;
    if (--self->refcount == 0)
    {
        ctx_ClearState(self);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

/* ClearRenderTargetView(rtv, const float color[4]) — slot index
 * matches ID3D11DeviceContext::ClearRenderTargetView at vtbl[50]. */
static D11_COLD void ctx_ClearRenderTargetView(ID3D11ContextImpl* self, ID3D11RTVImpl* rtv, const float color[4])
{
    if (!rtv || !rtv->tex || !rtv->tex->bb || !color)
        return;
    DxBackBuffer* bb = rtv->tex->bb;
    (void)self;
    rtv->tex->painted = 1; /* every pixel is replaced: nothing to turn round */
    if (bb == g_d3d11_vk_bb && g_d3d11_vk.active)
    {
        /* Vulkan path: record CmdClearColorImage into the frame's
         * command buffer (opened lazily here — one cb per frame,
         * submitted at Present). Pack the float color exactly like
         * vulkan-1.dll's vkCmdClearColorImage thunk: clamp, scale
         * to 0..255, R<<16 G<<8 B A<<24. */
        DWORD argb = 0;
        for (int i = 0; i < 4; ++i)
        {
            float c = color[i];
            if (c < 0.f)
                c = 0.f;
            else if (c > 1.f)
                c = 1.f;
            DWORD q = (DWORD)(c * 255.f);
            if (q > 255)
                q = 255;
            const int sh = (i == 0) ? 16 : (i == 1) ? 8 : (i == 2) ? 0 : 24;
            argb |= (q << sh);
        }
        if (dx_vk_record_clear(&g_d3d11_vk, argb))
            return;
        /* Record failed (kernel resource pressure):
         * land what's recorded so ordering holds, then take the
         * software clear on top. */
        static int g_logged_clear_fallback = 0;
        if (!g_logged_clear_fallback)
        {
            g_logged_clear_fallback = 1;
            dx_dbg("[d3d11] vk clear record failed; software fallback");
        }
        d3d11_vk_flush_and_sync(bb);
    }
    dx_bb_clear_rgba(bb, color[0], color[1], color[2], color[3]);
}

/* ClearDepthStencilView(dsv, flags, depth, stencil) — slot 53. */
static D11_COLD void ctx_ClearDepthStencilView(ID3D11ContextImpl* self, void* dsv, UINT flags, float depth_val,
                                               BYTE stencil)
{
    if (!self)
        return;
    ID3D11Texture2DImpl* target_tex = NULL;
    if (dsv)
    {
        ID3D11DSVImpl* dv = (ID3D11DSVImpl*)dsv;
        if (dv->lpVtbl == &g_dsv_vtbl && dv->tex && dv->tex->bb)
            target_tex = dv->tex;
    }

    if ((flags & 1u) != 0u && target_tex && target_tex->bb)
    {
        if (depth_val != depth_val)
            depth_val = 1.0f;
        else if (depth_val < 0.0f)
            depth_val = 0.0f;
        else if (depth_val > 1.0f)
            depth_val = 1.0f;
        d3d11_bb_clear_depth(target_tex->bb, depth_val);
    }
    if ((flags & 2u) != 0u && target_tex)
    {
        d3d11_tex_clear_stencil(target_tex, stencil);
    }
}

static D11_COLD void ctx_set_cb_slot(ID3D11BufferImpl** slot_arr, UINT* off_arr, UINT* cnt_arr, UINT start_slot, UINT n,
                                     ID3D11BufferImpl* const* buffers, const UINT* first_const, const UINT* num_const)
{
    if (n == 0)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 14)
            break;
        ID3D11BufferImpl* b = buffers ? buffers[i] : NULL;
        ID3D11BufferImpl* valid = (b && b->lpVtbl == g_buf_vtbl) ? b : NULL;
        if (valid)
            buf_AddRef(valid);
        if (slot_arr[s])
            buf_Release(slot_arr[s]);
        slot_arr[s] = valid;
        off_arr[s] = first_const ? (first_const[i] * 16u) : 0u;
        cnt_arr[s] = num_const ? num_const[i] : 0u;
    }
}

/* VSSetConstantBuffers / PSSetConstantBuffers — slots 7 / 16 (plus *1 slots 119 / 123). */
static void ctx_VSSetConstantBuffers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11BufferImpl* const* buffers)
{
    if (self)
        ctx_set_cb_slot(self->vs_cb, self->vs_cb_offset, self->vs_cb_count, start_slot, n, buffers, NULL, NULL);
}

static void ctx_VSSetConstantBuffers1(ID3D11ContextImpl* self, UINT start_slot, UINT n,
                                      ID3D11BufferImpl* const* buffers, const UINT* first_const, const UINT* num_const)
{
    if (self)
        ctx_set_cb_slot(self->vs_cb, self->vs_cb_offset, self->vs_cb_count, start_slot, n, buffers, first_const,
                        num_const);
}

static void ctx_PSSetConstantBuffers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11BufferImpl* const* buffers)
{
    if (self)
        ctx_set_cb_slot(self->ps_cb, self->ps_cb_offset, self->ps_cb_count, start_slot, n, buffers, NULL, NULL);
}

static void ctx_PSSetConstantBuffers1(ID3D11ContextImpl* self, UINT start_slot, UINT n,
                                      ID3D11BufferImpl* const* buffers, const UINT* first_const, const UINT* num_const)
{
    if (self)
        ctx_set_cb_slot(self->ps_cb, self->ps_cb_offset, self->ps_cb_count, start_slot, n, buffers, first_const,
                        num_const);
}

/* PSSetShaderResources(startSlot, numViews, ppSRVs) — slot 8. */
static D11_COLD void ctx_PSSetShaderResources(ID3D11ContextImpl* self, UINT start_slot, UINT n,
                                              ID3D11SRVImpl* const* srvs)
{
    if (!self || n == 0)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 16)
            break;
        ID3D11SRVImpl* v = srvs ? srvs[i] : NULL;
        ID3D11SRVImpl* valid = (v && v->lpVtbl == &g_srv_vtbl) ? v : NULL;
        if (valid)
            srv_AddRef(valid);
        if (self->ps_srv[s])
            srv_Release(self->ps_srv[s]);
        self->ps_srv[s] = valid;
    }
}

/* PSSetSamplers(startSlot, numSamplers, ppSamplers) — slot 10. */
static D11_COLD void ctx_PSSetSamplers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11StateImpl* const* samps)
{
    if (!self || n == 0)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 16)
            break;
        ID3D11StateImpl* st = samps ? samps[i] : NULL;
        ID3D11StateImpl* valid = (st && st->lpVtbl == g_state_vtbl && st->kind == 3u) ? st : NULL;
        if (valid)
            state_AddRef(valid);
        if (self->ps_samplers[s])
            state_Release(self->ps_samplers[s]);
        self->ps_samplers[s] = valid;
    }
}

static D11_COLD void ctx_PSGetSamplers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11StateImpl** out)
{
    if (!out)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        ID3D11StateImpl* st = (self && s < 16) ? self->ps_samplers[s] : NULL;
        if (st)
            state_AddRef(st);
        out[i] = st;
    }
}

/* GetData(async, pData, dataSize, flags) — slot 29.
 * Zero-fills query output and returns S_OK so GPU timestamp / occlusion
 * query loops complete on the first poll instead of spinning. */
static HRESULT ctx_GetData(ID3D11ContextImpl* self, void* async_obj, void* data, UINT size, UINT flags)
{
    (void)self;
    (void)async_obj;
    (void)flags;
    if (data && size > 0 && size < 4096)
        dx_memzero(data, size);
    return DX_S_OK;
}

/* OMSetBlendState / OMGetBlendState — slots 35 / 91. */
static void ctx_OMSetBlendState(ID3D11ContextImpl* self, ID3D11StateImpl* bs, const float factor[4], UINT sample_mask)
{
    if (!self)
        return;
    if (bs && bs->lpVtbl != g_state_vtbl)
        bs = NULL;
    if (bs)
        state_AddRef(bs);
    if (self->current_bs)
        state_Release(self->current_bs);
    self->current_bs = bs;
    if (factor)
    {
        for (int i = 0; i < 4; ++i)
            self->current_blend_factor[i] = factor[i];
    }
    else
    {
        for (int i = 0; i < 4; ++i)
            self->current_blend_factor[i] = 1.0f;
    }
    self->current_sample_mask = sample_mask;
}

static void ctx_OMGetBlendState(ID3D11ContextImpl* self, ID3D11StateImpl** out_bs, float factor[4], UINT* sample_mask)
{
    if (out_bs)
    {
        *out_bs = (self && self->current_bs) ? self->current_bs : NULL;
        if (*out_bs)
            state_AddRef(*out_bs);
    }
    if (factor)
    {
        for (int i = 0; i < 4; ++i)
            factor[i] = self ? self->current_blend_factor[i] : 1.0f;
    }
    if (sample_mask)
        *sample_mask = self ? self->current_sample_mask : 0xFFFFFFFFu;
}

/* OMSetDepthStencilState / OMGetDepthStencilState — slots 36 / 92. */
static void ctx_OMSetDepthStencilState(ID3D11ContextImpl* self, ID3D11StateImpl* dss, UINT stencil_ref)
{
    if (!self)
        return;
    if (dss && dss->lpVtbl != g_state_vtbl)
        dss = NULL;
    if (dss)
        state_AddRef(dss);
    if (self->current_dss)
        state_Release(self->current_dss);
    self->current_dss = dss;
    self->current_stencil_ref = stencil_ref;
}

static void ctx_OMGetDepthStencilState(ID3D11ContextImpl* self, ID3D11StateImpl** out_dss, UINT* stencil_ref)
{
    if (out_dss)
    {
        *out_dss = (self && self->current_dss) ? self->current_dss : NULL;
        if (*out_dss)
            state_AddRef(*out_dss);
    }
    if (stencil_ref)
        *stencil_ref = self ? self->current_stencil_ref : 0u;
}

/* RSSetState / RSGetState — slots 43 / 94. */
static void ctx_RSSetState(ID3D11ContextImpl* self, ID3D11StateImpl* rs)
{
    if (!self)
        return;
    if (rs && rs->lpVtbl != g_state_vtbl)
        rs = NULL;
    if (rs)
        state_AddRef(rs);
    if (self->current_rs)
        state_Release(self->current_rs);
    self->current_rs = rs;
}

static void ctx_RSGetState(ID3D11ContextImpl* self, ID3D11StateImpl** out_rs)
{
    if (!out_rs)
        return;
    *out_rs = (self && self->current_rs) ? self->current_rs : NULL;
    if (*out_rs)
        state_AddRef(*out_rs);
}

/* OMGetRenderTargets — slot 89. */
static D11_COLD void ctx_OMGetRenderTargets(ID3D11ContextImpl* self, UINT n, ID3D11RTVImpl** out_rtvs, void** out_dsv)
{
    if (out_rtvs)
    {
        for (UINT i = 0; i < n; ++i)
            out_rtvs[i] = NULL;
        if (n > 0 && self && self->current_rtv)
        {
            rtv_AddRef(self->current_rtv);
            out_rtvs[0] = self->current_rtv;
        }
    }
    if (out_dsv)
    {
        *out_dsv = (self && self->current_dsv) ? (void*)self->current_dsv : NULL;
        if (self && self->current_dsv)
            dsv_AddRef(self->current_dsv);
    }
}

/* RSGetViewports / RSGetScissorRects — slots 95 / 96. */
static D11_COLD void ctx_RSGetViewports(ID3D11ContextImpl* self, UINT* num_vp, void* out_vp)
{
    if (!num_vp)
        return;
    if (!out_vp)
    {
        *num_vp = 1;
        return;
    }
    if (*num_vp == 0)
        return;
    float* v = (float*)out_vp;
    v[0] = self ? (float)self->viewport_x : 0.0f;
    v[1] = self ? (float)self->viewport_y : 0.0f;
    v[2] = self ? (float)self->viewport_w : 0.0f;
    v[3] = self ? (float)self->viewport_h : 0.0f;
    v[4] = 0.0f;
    v[5] = 1.0f;
    *num_vp = 1;
}

static D11_COLD void ctx_RSSetScissorRects(ID3D11ContextImpl* self, UINT num_rects, const void* rects)
{
    if (!self)
        return;
    if (num_rects == 0 || !rects)
    {
        self->scissor_count = 0;
        return;
    }
    dx_memcpy(self->scissor_rect, rects, sizeof(self->scissor_rect));
    self->scissor_count = 1;
}

static D11_COLD void ctx_RSGetScissorRects(ID3D11ContextImpl* self, UINT* num_rects, void* out_rects)
{
    if (!num_rects)
        return;
    UINT cnt = self ? self->scissor_count : 0u;
    if (!out_rects)
    {
        *num_rects = cnt;
        return;
    }
    if (*num_rects > 0 && cnt > 0 && self)
    {
        dx_memcpy(out_rects, self->scissor_rect, sizeof(self->scissor_rect));
        *num_rects = 1;
    }
    else
    {
        *num_rects = 0;
    }
}

/* Shader/IA/Resource Get* state backup methods used by ImGui_ImplDX11_RenderDrawData
 * and D3D11 state-save scopes. Always NULL-initialize outputs and zero *num_instances
 * so callers never Release() stale stack/count slots. */
static D11_COLD void ctx_VSGetConstantBuffers(ID3D11ContextImpl* self, UINT start, UINT n, ID3D11BufferImpl** out)
{
    if (!out)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start + i;
        ID3D11BufferImpl* b = (self && s < 14) ? self->vs_cb[s] : NULL;
        if (b)
            buf_AddRef(b);
        out[i] = b;
    }
}

static D11_COLD void ctx_PSGetConstantBuffers(ID3D11ContextImpl* self, UINT start, UINT n, ID3D11BufferImpl** out)
{
    if (!out)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start + i;
        ID3D11BufferImpl* b = (self && s < 14) ? self->ps_cb[s] : NULL;
        if (b)
            buf_AddRef(b);
        out[i] = b;
    }
}

static D11_COLD void ctx_PSGetShaderResources(ID3D11ContextImpl* self, UINT start, UINT n, ID3D11SRVImpl** out)
{
    if (!out)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start + i;
        ID3D11SRVImpl* v = (self && s < 16) ? self->ps_srv[s] : NULL;
        if (v)
            srv_AddRef(v);
        out[i] = v;
    }
}

static D11_COLD void ctx_GetNullViews(ID3D11ContextImpl* self, UINT start, UINT n, void** out)
{
    (void)self;
    (void)start;
    if (!out)
        return;
    for (UINT i = 0; i < n; ++i)
        out[i] = NULL;
}

static D11_COLD void ctx_PSGetShader(ID3D11ContextImpl* self, ID3D11ShaderImpl** out, void** insts, UINT* num_insts)
{
    (void)insts;
    if (out)
    {
        *out = self ? self->current_ps : NULL;
        if (*out)
            shader_AddRef(*out);
    }
    if (num_insts)
        *num_insts = 0;
}

static D11_COLD void ctx_VSGetShader(ID3D11ContextImpl* self, ID3D11ShaderImpl** out, void** insts, UINT* num_insts)
{
    (void)insts;
    if (out)
    {
        *out = self ? self->current_vs : NULL;
        if (*out)
            shader_AddRef(*out);
    }
    if (num_insts)
        *num_insts = 0;
}

static D11_COLD void ctx_GetNullShader(ID3D11ContextImpl* self, void** out, void** insts, UINT* num_insts)
{
    (void)self;
    (void)insts;
    if (out)
        *out = NULL;
    if (num_insts)
        *num_insts = 0;
}

static D11_COLD void ctx_IAGetInputLayout(ID3D11ContextImpl* self, ID3D11InputLayoutImpl** out)
{
    if (!out)
        return;
    *out = self ? self->current_il : NULL;
    if (*out)
        il_AddRef(*out);
}

static D11_COLD void ctx_IAGetVertexBuffers(ID3D11ContextImpl* self, UINT start, UINT n, ID3D11BufferImpl** out_vbs,
                                            UINT* out_strides, UINT* out_offsets)
{
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start + i;
        ID3D11BufferImpl* b = (self && s < 32) ? self->current_vb[s] : NULL;
        if (out_vbs)
        {
            if (b)
                buf_AddRef(b);
            out_vbs[i] = b;
        }
        if (out_strides)
            out_strides[i] = (self && s < 32) ? self->current_vb_stride[s] : 0u;
        if (out_offsets)
            out_offsets[i] = (self && s < 32) ? self->current_vb_offset[s] : 0u;
    }
}

static D11_COLD void ctx_IAGetIndexBuffer(ID3D11ContextImpl* self, ID3D11BufferImpl** out_ib, UINT* out_fmt,
                                          UINT* out_off)
{
    if (out_ib)
    {
        *out_ib = self ? self->current_ib : NULL;
        if (*out_ib)
            buf_AddRef(*out_ib);
    }
    if (out_fmt)
        *out_fmt = self ? self->current_ib_format : 0u;
    if (out_off)
        *out_off = self ? self->current_ib_offset : 0u;
}

static D11_COLD void ctx_IAGetPrimitiveTopology(ID3D11ContextImpl* self, UINT* out_topo)
{
    if (out_topo)
        *out_topo = self ? self->current_topology : 0u;
}

/* OMSetRenderTargets(numRTVs, ppRTV, pDSV) — slot 33. */
static void ctx_OMSetRenderTargets(ID3D11ContextImpl* self, UINT n, ID3D11RTVImpl* const* rtvs, void* dsv)
{
    if (!self)
        return;
    ID3D11RTVImpl* new_rtv = (n > 0 && rtvs && rtvs[0] && rtvs[0]->lpVtbl == &g_rtv_vtbl) ? rtvs[0] : NULL;
    if (new_rtv)
        rtv_AddRef(new_rtv);
    if (self->current_rtv)
        rtv_Release(self->current_rtv);
    self->current_rtv = new_rtv;

    ID3D11DSVImpl* new_dsv = NULL;
    if (dsv)
    {
        ID3D11DSVImpl* cand = (ID3D11DSVImpl*)dsv;
        if (cand->lpVtbl == &g_dsv_vtbl)
            new_dsv = cand;
    }
    if (new_dsv)
        dsv_AddRef(new_dsv);
    if (self->current_dsv)
        dsv_Release(self->current_dsv);
    self->current_dsv = new_dsv;
}

/* RSSetViewports(num, viewports) — slot 44. D3D11_VIEWPORT layout
 * (24 B): TopLeftX(0,f32), TopLeftY(4,f32), Width(8,f32), Height
 * (12,f32), MinDepth(16,f32), MaxDepth(20,f32). */
static void ctx_RSSetViewports(ID3D11ContextImpl* self, UINT n, const void* vp)
{
    if (!self || n == 0 || !vp)
        return;
    const float* v = (const float*)vp;
    self->viewport_x = (int)v[0];
    self->viewport_y = (int)v[1];
    self->viewport_w = (int)v[2];
    self->viewport_h = (int)v[3];
}

/* IASetInputLayout(layout) — slot 17. */
static void ctx_IASetInputLayout(ID3D11ContextImpl* self, ID3D11InputLayoutImpl* il)
{
    if (!self)
        return;
    ID3D11InputLayoutImpl* valid = (il && il->lpVtbl == g_il_vtbl) ? il : NULL;
    if (valid)
        il_AddRef(valid);
    if (self->current_il)
        il_Release(self->current_il);
    self->current_il = valid;
}

/* IASetVertexBuffers(startSlot, numBuffers, ppVB, pStrides, pOffsets) — slot 18.
 * Walks `n` slots starting at `start_slot`, populating each one
 * independently so the input layout's per-element InputSlot can
 * pick the right buffer per attribute. Slots beyond the 32-slot
 * cap are silently ignored (matches the D3D11 spec's hard limit). */
static void ctx_IASetVertexBuffers(ID3D11ContextImpl* self, UINT start_slot, UINT n, ID3D11BufferImpl* const* buffers,
                                   const UINT* strides, const UINT* offsets)
{
    if (!self || n == 0)
        return;
    for (UINT i = 0; i < n; ++i)
    {
        UINT s = start_slot + i;
        if (s >= 32)
            break;
        ID3D11BufferImpl* b = buffers ? buffers[i] : NULL;
        ID3D11BufferImpl* valid = (b && b->lpVtbl == g_buf_vtbl) ? b : NULL;
        if (valid)
            buf_AddRef(valid);
        if (self->current_vb[s])
            buf_Release(self->current_vb[s]);
        self->current_vb[s] = valid;
        self->current_vb_stride[s] = strides ? strides[i] : 0;
        self->current_vb_offset[s] = offsets ? offsets[i] : 0;
    }
}

/* IASetIndexBuffer(buffer, format, offset) — slot 19. */
static void ctx_IASetIndexBuffer(ID3D11ContextImpl* self, ID3D11BufferImpl* buffer, UINT format, UINT offset)
{
    if (!self)
        return;
    ID3D11BufferImpl* valid = (buffer && buffer->lpVtbl == g_buf_vtbl) ? buffer : NULL;
    if (valid)
        buf_AddRef(valid);
    if (self->current_ib)
        buf_Release(self->current_ib);
    self->current_ib = valid;
    self->current_ib_format = format;
    self->current_ib_offset = offset;
}

/* IASetPrimitiveTopology(topology) — slot 24. */
static void ctx_IASetPrimitiveTopology(ID3D11ContextImpl* self, UINT topology)
{
    if (self)
        self->current_topology = topology;
}

/* VSSetShader / PSSetShader — slots 11 / 9. The class-instance + count
 * params are ignored; D3D11 class-linkage isn't a v0 feature. */
static void ctx_VSSetShader(ID3D11ContextImpl* self, ID3D11ShaderImpl* shader, void* class_instances, UINT n)
{
    (void)class_instances;
    (void)n;
    if (!self)
        return;
    ID3D11ShaderImpl* valid = (shader && shader->lpVtbl == g_vs_vtbl) ? shader : NULL;
    if (valid)
        shader_AddRef(valid);
    if (self->current_vs)
        shader_Release(self->current_vs);
    self->current_vs = valid;
}
static void ctx_PSSetShader(ID3D11ContextImpl* self, ID3D11ShaderImpl* shader, void* class_instances, UINT n)
{
    (void)class_instances;
    (void)n;
    if (!self)
        return;
    ID3D11ShaderImpl* valid = (shader && shader->lpVtbl == g_ps_vtbl) ? shader : NULL;
    if (valid)
        shader_AddRef(valid);
    if (self->current_ps)
        shader_Release(self->current_ps);
    self->current_ps = valid;
}

static float d11_fabs(float x)
{
    return x < 0.0f ? -x : x;
}

static float d11_rsqrt(float x)
{
    if (x <= 1e-12f)
        return 1.0f;
    float half_x = 0.5f * x;
    UINT bits = 0;
    dx_memcpy(&bits, &x, 4);
    bits = 0x5f3759dfu - (bits >> 1);
    float y = 0.0f;
    dx_memcpy(&y, &bits, 4);
    y = y * (1.5f - half_x * y * y);
    y = y * (1.5f - half_x * y * y);
    return y;
}

static int d11_is_finite(float x)
{
    return (x == x) && (x > -1e12f) && (x < 1e12f);
}

static float d11_clamp01(float x)
{
    if (x < 0.0f)
        return 0.0f;
    if (x > 1.0f)
        return 1.0f;
    return x;
}

static D11_COLD int d11_mat_is_nonzero(const DxMat4* m)
{
    float s = 0.0f;
    for (int i = 0; i < 16; ++i)
    {
        float a = d11_fabs(m->m[i]);
        if (!(a == a) || a > 1e12f)
            return 0;
        s += a;
    }
    return s > 1e-5f;
}

/* True if m is an affine transform (either column-major with row3=(0,0,0,1)
 * or row-major with col3=(0,0,0,1)). Perspective projection and WVP matrices
 * fail both checks. */
static D11_COLD int d11_mat_is_affine(const DxMat4* m)
{
    int col_aff = (d11_fabs(m->m[12]) < 1e-4f && d11_fabs(m->m[13]) < 1e-4f && d11_fabs(m->m[14]) < 1e-4f &&
                   d11_fabs(m->m[15] - 1.0f) < 1e-3f);
    int row_aff = (d11_fabs(m->m[3]) < 1e-4f && d11_fabs(m->m[7]) < 1e-4f && d11_fabs(m->m[11]) < 1e-4f &&
                   d11_fabs(m->m[15] - 1.0f) < 1e-3f);
    return col_aff || row_aff;
}

/* Strict layout probe: returns 1 (transposed / HLSL column-major), 0 (row-major),
 * or -1 (ambiguous, e.g., pure identity/rotation). */
static D11_COLD int d11_mat_layout_strict(const DxMat4* m)
{
    if (d11_fabs(m->m[15]) < 1e-4f)
    {
        if (d11_fabs(d11_fabs(m->m[14]) - 1.0f) < 1e-3f && d11_fabs(m->m[12]) < 1e-3f && d11_fabs(m->m[13]) < 1e-3f)
            return 1;
        if (d11_fabs(d11_fabs(m->m[11]) - 1.0f) < 1e-3f && d11_fabs(m->m[3]) < 1e-3f && d11_fabs(m->m[7]) < 1e-3f)
            return 0;
    }
    float col3 = d11_fabs(m->m[3]) + d11_fabs(m->m[7]) + d11_fabs(m->m[11]);
    float row3 = d11_fabs(m->m[12]) + d11_fabs(m->m[13]) + d11_fabs(m->m[14]);
    if (d11_fabs(m->m[15] - 1.0f) < 1e-3f)
    {
        if (row3 < 1e-4f && col3 > 1e-4f)
            return 1;
        if (col3 < 1e-4f && row3 > 1e-4f)
            return 0;
    }
    return -1;
}

/* Heuristic to distinguish column-major (DirectXMath XMMatrixTranspose-uploaded)
 * from row-major 4x4 matrices in VS constant buffers. */
static D11_COLD int d11_mat_is_transposed(const DxMat4* m)
{
    int s = d11_mat_layout_strict(m);
    if (s >= 0)
        return s;
    float col3 = d11_fabs(m->m[3]) + d11_fabs(m->m[7]) + d11_fabs(m->m[11]);
    float row3 = d11_fabs(m->m[12]) + d11_fabs(m->m[13]) + d11_fabs(m->m[14]);
    if (col3 > row3 + 1e-4f)
        return 1;
    if (row3 > col3 + 1e-4f)
        return 0;
    return 1; /* DirectXMath + HLSL default column-major packing */
}

/* Locate the first bound VS constant buffer containing valid transform matrices. */
static ID3D11BufferImpl* ctx_find_vs_cb(ID3D11ContextImpl* self, UINT* out_slot)
{
    if (!self)
        return NULL;
    for (UINT i = 0; i < 14; ++i)
    {
        ID3D11BufferImpl* cb = self->vs_cb[i];
        UINT off = self->vs_cb_offset[i];
        if (!cb || off + 64u > cb->bytes)
            continue;
        DxMat4 m0;
        dx_memcpy(&m0, cb->storage + off, 64);
        if (d11_mat_is_nonzero(&m0))
        {
            if (out_slot)
                *out_slot = i;
            return cb;
        }
    }
    return NULL;
}

/* Per-draw 3D pipeline state decoded once at Draw / DrawIndexed entry so
 * large 3D meshes do not re-parse constant buffers per vertex. */
typedef struct D11Draw3DState
{
    int active;
    int mode; /* 1 = PerObjectConstants {World, WVP, WorldInvT}, 2 = {World, View, Proj}, 3 = {MVP} */
    DxMat4 mvp_m;
    DxMat4 world_m;
    DxMat4 norm_m;
    DxMat4 view_m;
    DxMat4 proj_m;
    int t_mvp;
    int t_world;
    int t_norm;
    int t_view;
    int t_proj;
    int has_world;
    int has_norm_mat;
    float obj_color[4];
    float emissive;
    float uv_tiling[4];
    int has_frame_light;
    float cam_pos[3];
    float light_to_sun[3]; /* normalized -DirectionalLightDir */
    float light_col[3];    /* DirectionalLightColor * Intensity */
    float amb_col[3];      /* AmbientColor * Intensity */
    ID3D11Texture2DImpl* tex;
    BOOL blend_enable;
    BOOL depth_enable;
    BOOL depth_write;
    int vp_x, vp_y, vp_w, vp_h;
} D11Draw3DState;

static DWORD d11_tex_read_bgra(const ID3D11Texture2DImpl* t, UINT x, UINT y)
{
    const DxBackBuffer* bb = t->bb;
    if (x >= bb->width)
        x = bb->width - 1;
    if (y >= bb->height)
        y = bb->height - 1;
    const BYTE* p = bb->pixels + (SIZE_T)y * bb->pitch_bytes + (SIZE_T)x * 4u;
    if (d11_tex_holds_rgba(t))
    {
        /* R8G8B8A8 -> BGRA8 packed (0xAARRGGBB). */
        return ((DWORD)p[3] << 24) | ((DWORD)p[0] << 16) | ((DWORD)p[1] << 8) | (DWORD)p[2];
    }
    /* BGRA8 native (87 / 91). */
    return ((DWORD)p[3] << 24) | ((DWORD)p[2] << 16) | ((DWORD)p[1] << 8) | (DWORD)p[0];
}

static D11_COLD void ctx_prepare_3d(ID3D11ContextImpl* self, ID3D11BufferImpl* vs_cb, UINT cb_slot, D11Draw3DState* st)
{
    dx_memzero(st, sizeof(*st));
    st->obj_color[0] = 1.0f;
    st->obj_color[1] = 1.0f;
    st->obj_color[2] = 1.0f;
    st->obj_color[3] = 1.0f;
    st->uv_tiling[0] = 1.0f;
    st->uv_tiling[1] = 1.0f;
    st->depth_enable = (self && self->current_dss) ? self->current_dss->depth_enable : 1;
    st->depth_write = (self && self->current_dss) ? self->current_dss->depth_write : 1;
    st->blend_enable = (self && self->current_bs) ? self->current_bs->blend_enable : 0;

    if (!self || !vs_cb)
        return;

    int vp_x = self->viewport_x, vp_y = self->viewport_y;
    int vp_w = self->viewport_w, vp_h = self->viewport_h;
    if (vp_w <= 0 || vp_h <= 0)
    {
        DxBackBuffer* bb = (self->current_rtv && self->current_rtv->tex) ? self->current_rtv->tex->bb : NULL;
        if (!bb)
            return;
        vp_x = 0;
        vp_y = 0;
        vp_w = (int)bb->width;
        vp_h = (int)bb->height;
    }
    st->vp_x = vp_x;
    st->vp_y = vp_y;
    st->vp_w = vp_w;
    st->vp_h = vp_h;

    UINT base_off = (cb_slot < 14) ? self->vs_cb_offset[cb_slot] : 0u;
    if (base_off + 64u > vs_cb->bytes)
        return;
    UINT rem = vs_cb->bytes - base_off;
    const BYTE* cb_ptr = vs_cb->storage + base_off;

    st->active = 1;

    /* Check for optional PerFrameConstants in slot b1 (SparkEngine 288-byte layout). */
    ID3D11BufferImpl* frame_cb = (cb_slot == 0) ? self->vs_cb[1] : NULL;
    UINT frame_off = (cb_slot == 0) ? self->vs_cb_offset[1] : 0u;
    int frame_layout_hint = -1;
    if (frame_cb && frame_off + 288u <= frame_cb->bytes)
    {
        const BYTE* fp = frame_cb->storage + frame_off;
        DxMat4 fproj;
        dx_memcpy(&fproj, fp + 64, 64);
        frame_layout_hint = d11_mat_layout_strict(&fproj);

        float cam[3], ldir[3], lint, lcol[3], aint, acol[3];
        dx_memcpy(cam, fp + 192, 12);
        dx_memcpy(ldir, fp + 240, 12);
        dx_memcpy(&lint, fp + 252, 4);
        dx_memcpy(lcol, fp + 256, 12);
        dx_memcpy(&aint, fp + 268, 4);
        dx_memcpy(acol, fp + 272, 12);
        float l2 = ldir[0] * ldir[0] + ldir[1] * ldir[1] + ldir[2] * ldir[2];
        if (d11_is_finite(cam[0]) && d11_is_finite(cam[1]) && d11_is_finite(cam[2]) && d11_is_finite(l2) &&
            l2 > 1e-6f && d11_is_finite(lint) && d11_is_finite(aint) && (lint > 0.0f || aint > 0.0f))
        {
            float inv = d11_rsqrt(l2);
            st->has_frame_light = 1;
            st->cam_pos[0] = cam[0];
            st->cam_pos[1] = cam[1];
            st->cam_pos[2] = cam[2];
            st->light_to_sun[0] = -ldir[0] * inv;
            st->light_to_sun[1] = -ldir[1] * inv;
            st->light_to_sun[2] = -ldir[2] * inv;
            st->light_col[0] = d11_clamp01(lcol[0]) * lint;
            st->light_col[1] = d11_clamp01(lcol[1]) * lint;
            st->light_col[2] = d11_clamp01(lcol[2]) * lint;
            st->amb_col[0] = d11_clamp01(acol[0]) * aint;
            st->amb_col[1] = d11_clamp01(acol[1]) * aint;
            st->amb_col[2] = d11_clamp01(acol[2]) * aint;
        }
    }

    if (rem >= 192u)
    {
        DxMat4 m0, m1, m2;
        dx_memcpy(&m0, cb_ptr + 0, 64);
        dx_memcpy(&m1, cb_ptr + 64, 64);
        dx_memcpy(&m2, cb_ptr + 128, 64);
        int nz0 = d11_mat_is_nonzero(&m0);
        int nz1 = d11_mat_is_nonzero(&m1);
        int nz2 = d11_mat_is_nonzero(&m2);

        /* Detect SparkEngine PerObjectConstants {World(0), WVP(64), WorldInvT(128),
         * PreviousWorld(192), ObjPosScale(256), ObjectColor(272), MaterialProps(288),
         * UVTiling(304)} vs standard {World(0), View(64), Proj(128)}. */
        int is_spark_layout = (rem >= 320u && frame_cb && frame_off + 288u <= frame_cb->bytes && nz0 && nz1);
        if (!is_spark_layout && nz0 && nz1 && d11_mat_is_affine(&m0) && !d11_mat_is_affine(&m1))
            is_spark_layout = 1;

        if (is_spark_layout)
        {
            int lay = frame_layout_hint;
            if (lay < 0)
                lay = d11_mat_layout_strict(&m0);
            if (lay < 0)
                lay = d11_mat_is_transposed(&m1);
            st->mode = 1;
            st->world_m = m0;
            st->t_world = lay;
            st->has_world = 1;
            st->mvp_m = m1;
            st->t_mvp = lay;
            if (nz2)
            {
                st->norm_m = m2;
                st->t_norm = lay;
                st->has_norm_mat = 1;
            }
            if (rem >= 320u)
            {
                float oc[4], mp[4], uvt[4];
                dx_memcpy(oc, cb_ptr + 272, 16);
                dx_memcpy(mp, cb_ptr + 288, 16);
                dx_memcpy(uvt, cb_ptr + 304, 16);
                if (d11_is_finite(oc[0]) && d11_is_finite(oc[1]) && d11_is_finite(oc[2]) && d11_is_finite(oc[3]) &&
                    (oc[0] + oc[1] + oc[2] + oc[3]) > 1e-4f)
                {
                    st->obj_color[0] = d11_clamp01(oc[0]);
                    st->obj_color[1] = d11_clamp01(oc[1]);
                    st->obj_color[2] = d11_clamp01(oc[2]);
                    st->obj_color[3] = d11_clamp01(oc[3]);
                }
                if (d11_is_finite(mp[2]) && mp[2] > 0.0f && mp[2] <= 4.0f)
                    st->emissive = mp[2];
                if (d11_is_finite(mp[3]) && mp[3] > 1e-4f && mp[3] <= 1.0f)
                    st->obj_color[3] *= mp[3];
                if (d11_is_finite(uvt[0]) && d11_is_finite(uvt[1]) && d11_is_finite(uvt[2]) && d11_is_finite(uvt[3]) &&
                    (d11_fabs(uvt[0]) > 1e-5f || d11_fabs(uvt[1]) > 1e-5f))
                {
                    st->uv_tiling[0] = uvt[0];
                    st->uv_tiling[1] = uvt[1];
                    st->uv_tiling[2] = uvt[2];
                    st->uv_tiling[3] = uvt[3];
                }
            }
        }
        else if (nz0 && nz1 && nz2)
        {
            st->mode = 2;
            st->world_m = m0;
            st->view_m = m1;
            st->proj_m = m2;
            st->t_world = d11_mat_is_transposed(&m0);
            st->t_view = d11_mat_is_transposed(&m1);
            st->t_proj = d11_mat_is_transposed(&m2);
            st->has_world = 1;
        }
        else
        {
            st->mode = 3;
            st->mvp_m = m0;
            st->t_mvp = d11_mat_is_transposed(&m0);
        }
    }
    else
    {
        DxMat4 m0;
        dx_memcpy(&m0, cb_ptr, 64);
        st->mode = 3;
        st->mvp_m = m0;
        st->t_mvp = d11_mat_is_transposed(&m0);
    }

    /* Inspect bound t0 albedo texture: 1x1 solid textures fold straight into
     * obj_color with zero per-pixel cost; multi-pixel textures enable sampling. */
    ID3D11SRVImpl* srv0 = self->ps_srv[0];
    const UINT fmt0 = srv0 && srv0->tex ? d11_tex_sample_format(srv0->tex) : 0u;
    if (srv0 && srv0->tex && srv0->tex->bb && srv0->tex->bb->pixels && srv0->tex->bb->width > 0 &&
        srv0->tex->bb->height > 0 && d11_format_textures_3d(fmt0))
    {
        if (srv0->tex->bb->width == 1u && srv0->tex->bb->height == 1u)
        {
            DWORD bgra = d11_tex_read_bgra(srv0->tex, 0, 0);
            float tr = (float)((bgra >> 16) & 0xFFu) * (1.0f / 255.0f);
            float tg = (float)((bgra >> 8) & 0xFFu) * (1.0f / 255.0f);
            float tb = (float)(bgra & 0xFFu) * (1.0f / 255.0f);
            float ta = (float)((bgra >> 24) & 0xFFu) * (1.0f / 255.0f);
            if (tr + tg + tb + ta > 1e-4f)
            {
                st->obj_color[0] *= tr;
                st->obj_color[1] *= tg;
                st->obj_color[2] *= tb;
                st->obj_color[3] *= ta;
            }
        }
        else if (self->current_il && self->current_il->uv_offset != 0xFFFF)
        {
            st->tex = srv0->tex;
        }
    }
}

typedef struct D11ClipVert
{
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
} D11ClipVert;

static D11_COLD int d11_read_vb_color(ID3D11ContextImpl* self, UINT idx, float out_rgba[4])
{
    const ID3D11InputLayoutImpl* il = self->current_il;
    if (!il || il->color_offset == 0xFFFFu || il->color_slot >= 32u)
        return 0;
    ID3D11BufferImpl* vb = self->current_vb[il->color_slot];
    UINT stride = self->current_vb_stride[il->color_slot];
    SIZE_T off = (SIZE_T)self->current_vb_offset[il->color_slot] + (SIZE_T)idx * stride + il->color_offset;
    if (!vb || stride == 0u)
        return 0;
    if (il->color_kind == 0u && off + 16u <= vb->bytes)
    {
        dx_memcpy(out_rgba, vb->storage + off, 16u);
        return 1;
    }
    if (il->color_kind == 3u && off + 12u <= vb->bytes)
    {
        dx_memcpy(out_rgba, vb->storage + off, 12u);
        out_rgba[3] = 1.0f;
        return 1;
    }
    if (off + 4u <= vb->bytes)
    {
        DWORD c = 0u;
        dx_memcpy(&c, vb->storage + off, 4u);
        const float inv255 = 1.0f / 255.0f;
        if (il->color_kind == 1u)
        {
            out_rgba[2] = (float)(c & 0xFFu) * inv255;
            out_rgba[1] = (float)((c >> 8) & 0xFFu) * inv255;
            out_rgba[0] = (float)((c >> 16) & 0xFFu) * inv255;
            out_rgba[3] = (float)((c >> 24) & 0xFFu) * inv255;
        }
        else
        {
            out_rgba[0] = (float)(c & 0xFFu) * inv255;
            out_rgba[1] = (float)((c >> 8) & 0xFFu) * inv255;
            out_rgba[2] = (float)((c >> 16) & 0xFFu) * inv255;
            out_rgba[3] = (float)((c >> 24) & 0xFFu) * inv255;
        }
        return 1;
    }
    return 0;
}

/* Read and transform a 3D vertex into clip space with lit RGBA + UV. */
static D11_COLD int ctx_read_vertex_3d(ID3D11ContextImpl* self, UINT idx, const D11Draw3DState* st, D11ClipVert* out)
{
    if (!self || !self->current_il || self->current_il->position_offset == 0xFFFF)
        return 0;
    UINT pos_slot = self->current_il->position_slot;
    if (pos_slot >= 32)
        return 0;
    ID3D11BufferImpl* pos_vb = self->current_vb[pos_slot];
    UINT pos_stride = self->current_vb_stride[pos_slot];
    UINT pos_base_off = self->current_vb_offset[pos_slot];
    if (!pos_vb || pos_stride == 0)
        return 0;
    SIZE_T pos_off = (SIZE_T)pos_base_off + (SIZE_T)idx * pos_stride + self->current_il->position_offset;
    UINT pos_bytes = (self->current_il->position_comps == 2u) ? 8u : 12u;
    if (pos_off + pos_bytes > pos_vb->bytes)
        return 0;
    float xyz[3] = {0.0f, 0.0f, 0.0f};
    dx_memcpy(xyz, pos_vb->storage + pos_off, pos_bytes);
    DxVec4 p0 = {xyz[0], xyz[1], xyz[2], 1.0f};
    DxVec4 world_pos = p0;
    DxVec4 clip;

    if (st->mode == 1)
    {
        clip = st->t_mvp ? dxr_vec_mul_mat_col(&p0, &st->mvp_m) : dxr_vec_mul_mat(&p0, &st->mvp_m);
        world_pos = st->t_world ? dxr_vec_mul_mat_col(&p0, &st->world_m) : dxr_vec_mul_mat(&p0, &st->world_m);
    }
    else if (st->mode == 2)
    {
        world_pos = st->t_world ? dxr_vec_mul_mat_col(&p0, &st->world_m) : dxr_vec_mul_mat(&p0, &st->world_m);
        DxVec4 vp =
            st->t_view ? dxr_vec_mul_mat_col(&world_pos, &st->view_m) : dxr_vec_mul_mat(&world_pos, &st->view_m);
        clip = st->t_proj ? dxr_vec_mul_mat_col(&vp, &st->proj_m) : dxr_vec_mul_mat(&vp, &st->proj_m);
    }
    else
    {
        clip = st->t_mvp ? dxr_vec_mul_mat_col(&p0, &st->mvp_m) : dxr_vec_mul_mat(&p0, &st->mvp_m);
    }

    out->x = clip.x;
    out->y = clip.y;
    out->z = clip.z;
    out->w = clip.w;
    out->u = 0.0f;
    out->v = 0.0f;

    if (self->current_il->uv_offset != 0xFFFF)
    {
        UINT uv_slot = self->current_il->uv_slot;
        ID3D11BufferImpl* uv_vb = (uv_slot < 32) ? self->current_vb[uv_slot] : NULL;
        UINT uv_stride = (uv_slot < 32) ? self->current_vb_stride[uv_slot] : 0;
        UINT uv_base_off = (uv_slot < 32) ? self->current_vb_offset[uv_slot] : 0;
        SIZE_T uv_off = (SIZE_T)uv_base_off + (SIZE_T)idx * uv_stride + self->current_il->uv_offset;
        if (uv_vb && uv_stride != 0 && uv_off + 8 <= uv_vb->bytes)
        {
            float uv[2];
            dx_memcpy(uv, uv_vb->storage + uv_off, 8);
            out->u = uv[0] * st->uv_tiling[0] + st->uv_tiling[2];
            out->v = uv[1] * st->uv_tiling[1] + st->uv_tiling[3];
        }
    }

    float r = st->obj_color[0];
    float g = st->obj_color[1];
    float b = st->obj_color[2];
    float a = st->obj_color[3];

    if (self->current_il->color_offset != 0xFFFF)
    {
        float vc[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        if (d11_read_vb_color(self, idx, vc))
        {
            r *= d11_clamp01(vc[0]);
            g *= d11_clamp01(vc[1]);
            b *= d11_clamp01(vc[2]);
            a *= d11_clamp01(vc[3]);
        }
    }
    else if (self->current_il->normal_offset != 0xFFFF)
    {
        UINT n_slot = self->current_il->normal_slot;
        ID3D11BufferImpl* n_vb = (n_slot < 32) ? self->current_vb[n_slot] : NULL;
        UINT n_stride = (n_slot < 32) ? self->current_vb_stride[n_slot] : 0;
        UINT n_base_off = (n_slot < 32) ? self->current_vb_offset[n_slot] : 0;
        SIZE_T n_off = (SIZE_T)n_base_off + (SIZE_T)idx * n_stride + self->current_il->normal_offset;
        if (n_vb && n_stride != 0 && n_off + 12 <= n_vb->bytes)
        {
            float nv[3];
            dx_memcpy(nv, n_vb->storage + n_off, 12);
            DxVec4 n4 = {nv[0], nv[1], nv[2], 0.0f};
            if (st->has_norm_mat)
                n4 = st->t_norm ? dxr_vec_mul_mat_col(&n4, &st->norm_m) : dxr_vec_mul_mat(&n4, &st->norm_m);
            else if (st->has_world)
                n4 = st->t_world ? dxr_vec_mul_mat_col(&n4, &st->world_m) : dxr_vec_mul_mat(&n4, &st->world_m);
            float inv_len = d11_rsqrt(n4.x * n4.x + n4.y * n4.y + n4.z * n4.z);
            float nx = n4.x * inv_len;
            float ny = n4.y * inv_len;
            float nz = n4.z * inv_len;
            if (st->has_frame_light)
            {
                float ndotl = nx * st->light_to_sun[0] + ny * st->light_to_sun[1] + nz * st->light_to_sun[2];
                if (ndotl < 0.0f)
                    ndotl = 0.0f;
                float vx = st->cam_pos[0] - world_pos.x;
                float vy = st->cam_pos[1] - world_pos.y;
                float vz = st->cam_pos[2] - world_pos.z;
                float vinv = d11_rsqrt(vx * vx + vy * vy + vz * vz);
                float ndotv = (nx * vx + ny * vy + nz * vz) * vinv;
                if (ndotv < 0.0f)
                    ndotv = 0.0f;
                float fill = 0.35f * ndotv;
                float lr = st->light_col[0] * ndotl + st->amb_col[0] + fill + st->emissive;
                float lg = st->light_col[1] * ndotl + st->amb_col[1] + fill * 0.95f + st->emissive;
                float lb = st->light_col[2] * ndotl + st->amb_col[2] + fill * 0.88f + st->emissive;
                r *= lr;
                g *= lg;
                b *= lb;
            }
            else
            {
                float ndotl = nx * 0.42f + ny * 0.72f - nz * 0.55f;
                if (ndotl < 0.0f)
                    ndotl = 0.0f;
                float shade = 0.28f + 0.72f * ndotl + st->emissive;
                r *= shade * (0.78f + 0.16f * (nx * 0.5f + 0.5f));
                g *= shade * (0.80f + 0.14f * (ny * 0.5f + 0.5f));
                b *= shade * (0.84f + 0.12f * (-nz * 0.5f + 0.5f));
            }
        }
    }

    out->r = d11_clamp01(r);
    out->g = d11_clamp01(g);
    out->b = d11_clamp01(b);
    out->a = d11_clamp01(a);
    return 1;
}

/* The texture the depth and stencil tests use while drawing into `bb`: the bound
 * depth-stencil view's, or NULL when there is none or it has another size. Then
 * both tests are off, whatever the state object asks for, as D3D11 defines for a
 * NULL view. A private buffer would keep depth the program can neither see nor
 * clear, and later draws would vanish. */
static D11_COLD ID3D11Texture2DImpl* ctx_depth_texture(const ID3D11ContextImpl* self, const DxBackBuffer* bb)
{
    ID3D11Texture2DImpl* tex = (self && self->current_dsv) ? self->current_dsv->tex : NULL;
    if (!tex || !tex->bb || !bb)
        return NULL;
    if (tex->bb->width != bb->width || tex->bb->height != bb->height)
    {
        static int g_logged_size = 0;
        if (!g_logged_size)
        {
            g_logged_size = 1;
            dx_dbg("[d3d11] depth view and render target differ in size; depth and stencil tests off");
        }
        return NULL;
    }
    return d3d11_bb_ensure_depth(tex->bb) ? tex : NULL;
}

/* Build a stack DxBackBuffer pairing current_rtv's color pixels with the depth
 * buffer of the bound view. depth stays NULL without one (ctx_depth_texture). */
static D11_COLD int ctx_bind_draw_bb(ID3D11ContextImpl* self, DxBackBuffer* out_bb, BOOL depth_enable)
{
    if (!self || !self->current_rtv || !self->current_rtv->tex || !self->current_rtv->tex->bb)
        return 0;
    DxBackBuffer* bb = self->current_rtv->tex->bb;
    d11_tex_begin_paint(self->current_rtv->tex);
    *out_bb = *bb;
    out_bb->depth = NULL;
    out_bb->depth_count = 0u;
    const ID3D11Texture2DImpl* dtex = depth_enable ? ctx_depth_texture(self, bb) : NULL;
    if (dtex)
    {
        out_bb->depth = dtex->bb->depth;
        out_bb->depth_count = dtex->bb->depth_count;
    }
    return 1;
}

static D11_COLD void ctx_fill_stencil_and_rs(ID3D11ContextImpl* self, DxrPipelineState* pipe, const DxBackBuffer* bb)
{
    if (!self || !pipe)
        return;
    if (self->current_dss && self->current_dss->stencil_enable)
    {
        ID3D11Texture2DImpl* stex = ctx_depth_texture(self, bb);
        if (stex && d3d11_tex_ensure_stencil(stex))
        {
            pipe->stencil.enable = 1;
            pipe->stencil.read_mask = self->current_dss->stencil_read_mask;
            pipe->stencil.write_mask = self->current_dss->stencil_write_mask;
            pipe->stencil.ref = (BYTE)(self->current_stencil_ref & 0xFFu);
            pipe->stencil.front.fail_op = self->current_dss->front_fail_op;
            pipe->stencil.front.depth_fail_op = self->current_dss->front_depth_fail_op;
            pipe->stencil.front.pass_op = self->current_dss->front_pass_op;
            pipe->stencil.front.func = self->current_dss->front_func;
            pipe->stencil.back.fail_op = self->current_dss->back_fail_op;
            pipe->stencil.back.depth_fail_op = self->current_dss->back_depth_fail_op;
            pipe->stencil.back.pass_op = self->current_dss->back_pass_op;
            pipe->stencil.back.func = self->current_dss->back_func;
            pipe->stencil_buf = stex->stencil;
            pipe->stencil_count = stex->stencil_count;
        }
    }
    if (self->current_bs)
    {
        for (int i = 0; i < 4; ++i)
            pipe->blend.blend_factor[i] = self->current_blend_factor[i];
        pipe->blend.write_mask = self->current_bs->rt_write_mask;
        pipe->blend.write_mask_explicit = 1;
    }
    if (self->current_rs)
    {
        pipe->front_ccw = self->current_rs->front_ccw;
        if (self->current_rs->scissor_enable && self->scissor_count > 0u)
        {
            pipe->scissor_enable = 1;
            pipe->scissor_left = (int)self->scissor_rect[0];
            pipe->scissor_top = (int)self->scissor_rect[1];
            pipe->scissor_right = (int)self->scissor_rect[2];
            pipe->scissor_bottom = (int)self->scissor_rect[3];
        }
    }
}

static D11_COLD void ctx_emit_tri_3d(ID3D11ContextImpl* self, const D11Draw3DState* st, UINT i0, UINT i1, UINT i2)
{
    DxBackBuffer draw_bb;
    if (!ctx_bind_draw_bb(self, &draw_bb, st->depth_enable))
        return;
    D11ClipVert a, b, c;
    if (!ctx_read_vertex_3d(self, i0, st, &a) || !ctx_read_vertex_3d(self, i1, st, &b) ||
        !ctx_read_vertex_3d(self, i2, st, &c))
        return;

    DxrPipelineState pipe;
    dx_memzero(&pipe, sizeof(pipe));
    pipe.vp_x = st->vp_x;
    pipe.vp_y = st->vp_y;
    pipe.vp_w = st->vp_w;
    pipe.vp_h = st->vp_h;
    pipe.depth.enable = st->depth_enable && draw_bb.depth != NULL;
    pipe.depth.write_enable = st->depth_write;
    pipe.depth.func = self->current_dss ? self->current_dss->depth_func : DXR_CMP_LESS_EQUAL;
    pipe.blend.enable = st->blend_enable;
    pipe.cull_mode = self->current_rs ? (int)self->current_rs->cull_mode : 0;
    if (self->current_bs)
    {
        pipe.blend.src_blend = self->current_bs->src_blend;
        pipe.blend.dst_blend = self->current_bs->dst_blend;
        pipe.blend.blend_op = self->current_bs->blend_op;
        pipe.blend.src_blend_alpha = self->current_bs->src_blend_alpha;
        pipe.blend.dst_blend_alpha = self->current_bs->dst_blend_alpha;
        pipe.blend.blend_op_alpha = self->current_bs->blend_op_alpha;
    }
    ctx_fill_stencil_and_rs(self, &pipe, &draw_bb);
    if (st->tex && st->tex->bb && st->tex->bb->pixels)
    {
        pipe.ps_tex[0].pixels = st->tex->bb->pixels;
        pipe.ps_tex[0].width = st->tex->bb->width;
        pipe.ps_tex[0].height = st->tex->bb->height;
        pipe.ps_tex[0].pitch_bytes = st->tex->bb->pitch_bytes;
        pipe.ps_tex[0].format = d11_tex_sample_format(st->tex);
        ID3D11StateImpl* sp0 = self->ps_samplers[0];
        pipe.ps_samp[0].filter = sp0 ? sp0->samp_filter : DXBC_FILTER_NEAREST;
        pipe.ps_samp[0].addr_u = sp0 ? sp0->samp_addr_u : DXBC_ADDR_WRAP;
        pipe.ps_samp[0].addr_v = sp0 ? sp0->samp_addr_v : DXBC_ADDR_WRAP;
    }

    DxrShaderVert va, vb, vc;
    dx_memzero(&va, sizeof(va));
    dx_memzero(&vb, sizeof(vb));
    dx_memzero(&vc, sizeof(vc));
    va.pos.c[0] = a.x;
    va.pos.c[1] = a.y;
    va.pos.c[2] = a.z;
    va.pos.c[3] = a.w;
    va.attr[0].c[0] = a.r;
    va.attr[0].c[1] = a.g;
    va.attr[0].c[2] = a.b;
    va.attr[0].c[3] = a.a;
    va.attr[1].c[0] = a.u;
    va.attr[1].c[1] = a.v;
    va.attr_count = 2u;

    vb.pos.c[0] = b.x;
    vb.pos.c[1] = b.y;
    vb.pos.c[2] = b.z;
    vb.pos.c[3] = b.w;
    vb.attr[0].c[0] = b.r;
    vb.attr[0].c[1] = b.g;
    vb.attr[0].c[2] = b.b;
    vb.attr[0].c[3] = b.a;
    vb.attr[1].c[0] = b.u;
    vb.attr[1].c[1] = b.v;
    vb.attr_count = 2u;

    vc.pos.c[0] = c.x;
    vc.pos.c[1] = c.y;
    vc.pos.c[2] = c.z;
    vc.pos.c[3] = c.w;
    vc.attr[0].c[0] = c.r;
    vc.attr[0].c[1] = c.g;
    vc.attr[0].c[2] = c.b;
    vc.attr[0].c[3] = c.a;
    vc.attr[1].c[0] = c.u;
    vc.attr[1].c[1] = c.v;
    vc.attr_count = 2u;

    dxr_raster_shader_tri(&draw_bb, &pipe, &va, &vb, &vc);
}

/* Pull (x, y) screen-space + colour from a 2D pass-through vertex (no VS cbuffer). */
static D11_COLD int ctx_read_vertex_2d(ID3D11ContextImpl* self, UINT idx, int* out_x, int* out_y, DWORD* out_color)
{
    if (!self || !self->current_il)
        return 0;
    if (self->current_il->position_offset == 0xFFFF)
        return 0;
    UINT pos_slot = self->current_il->position_slot;
    if (pos_slot >= 32)
        return 0;
    ID3D11BufferImpl* pos_vb = self->current_vb[pos_slot];
    UINT pos_stride = self->current_vb_stride[pos_slot];
    UINT pos_base_off = self->current_vb_offset[pos_slot];
    if (!pos_vb || pos_stride == 0)
        return 0;
    SIZE_T pos_off = (SIZE_T)pos_base_off + (SIZE_T)idx * pos_stride + self->current_il->position_offset;
    UINT pos_bytes = (self->current_il->position_comps == 2u) ? 8u : 12u;
    if (pos_off + pos_bytes > pos_vb->bytes)
        return 0;
    float xyz[3] = {0.0f, 0.0f, 0.0f};
    dx_memcpy(xyz, pos_vb->storage + pos_off, pos_bytes);
    DxVec4 clip;
    clip.x = xyz[0];
    clip.y = xyz[1];
    clip.z = xyz[2];
    clip.w = 1.0f;

    int vp_x = self->viewport_x, vp_y = self->viewport_y;
    int vp_w = self->viewport_w, vp_h = self->viewport_h;
    if (vp_w <= 0 || vp_h <= 0)
    {
        DxBackBuffer* bb = self->current_rtv && self->current_rtv->tex ? self->current_rtv->tex->bb : NULL;
        if (!bb)
            return 0;
        vp_x = 0;
        vp_y = 0;
        vp_w = (int)bb->width;
        vp_h = (int)bb->height;
    }
    if (!dxr_project(&clip, vp_x, vp_y, vp_w, vp_h, out_x, out_y))
        return 0;
    if (out_color)
    {
        float vc[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        if (d11_read_vb_color(self, idx, vc))
            *out_color = dxr_pack_rgba(vc[0], vc[1], vc[2], vc[3]);
        else
            *out_color = 0xFFFFFFFFu;
    }
    return 1;
}

/* Walk the bound IB and translate idx → vertex index, honouring the
 * 16/32-bit format and the buffer offset. base_vertex is added on
 * after the index lookup. Returns 0 on out-of-range. */
static int ctx_read_index(ID3D11ContextImpl* self, UINT idx, INT base_vertex, UINT* out_vertex_index)
{
    if (!self || !self->current_ib)
        return 0;
    ID3D11BufferImpl* ib = self->current_ib;
    UINT stride = (self->current_ib_format == 42) ? 4 : 2; /* R32_UINT vs R16_UINT */
    SIZE_T off = (SIZE_T)self->current_ib_offset + (SIZE_T)idx * stride;
    if (off + stride > ib->bytes)
        return 0;
    UINT v;
    if (stride == 4)
    {
        dx_memcpy(&v, ib->storage + off, 4);
    }
    else
    {
        WORD vw;
        dx_memcpy(&vw, ib->storage + off, 2);
        v = vw;
    }
    long long vi = (long long)v + (long long)base_vertex;
    if (vi < 0)
        return 0;
    if (out_vertex_index)
        *out_vertex_index = (UINT)vi;
    return 1;
}

/* ---------------------------------------------------------------- *
 * Vulkan draw batching                                             *
 *                                                                  *
 * One top-level Draw / DrawIndexed call becomes ONE kernel         *
 * CmdBindVertexBuffer + CmdDraw pair: every triangle the call      *
 * produces (lists, strips with corrected winding, expanded         *
 * indices) appends three 8-byte DuetOS v0 vertex records           *
 * {i16 x_px; i16 y_px; u32 argb} to the mapped staging buffer and  *
 * the commit records a TRIANGLELIST draw over the appended range.  *
 * ctx_read_vertex stays the single source of input-layout decode + *
 * NDC→pixel mapping for both back ends.                            *
 * ---------------------------------------------------------------- */

static int g_d3d11_vk_batch_on = 0;
static UINT g_d3d11_vk_batch_start = 0;

/* Decide whether the current Draw call records through the vk
 * backend. `vertex_records` is the upper bound of vertices the
 * call can append. Returns 0 → caller paints via dx_raster.h. */
static int d3d11_vk_batch_begin(ID3D11ContextImpl* self, UINT vertex_records, ID3D11BufferImpl* vs_cb)
{
    if (!g_d3d11_vk.active || vertex_records == 0)
        return 0;
    if (!self || !self->current_rtv || !self->current_rtv->tex || self->current_rtv->tex->bb != g_d3d11_vk_bb)
        return 0;
    /* 3D draws with VS transform constant buffers or OM/texture pipeline state
     * need the programmable/Z-buffered software rasterizer; flush any prior
     * Vulkan clear into bb->pixels first so draws composite cleanly. */
    if (vs_cb || self->current_dsv ||
        (self->current_dss && (self->current_dss->depth_enable || self->current_dss->stencil_enable)) ||
        (self->current_bs && self->current_bs->blend_enable) || self->ps_srv[0])
    {
        d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        return 0;
    }
    if (!g_d3d11_vk.cb_open)
    {
        /* Documented v0 limit: a Draw before the frame's first
         * Clear has no open command buffer — that frame stays on
         * the software rasterizer. */
        static int g_logged_no_cb = 0;
        if (!g_logged_no_cb)
        {
            g_logged_no_cb = 1;
            dx_dbg("[d3d11] vk draw before clear; software path for this frame");
        }
        return 0;
    }
    if (g_d3d11_vk.vb_cursor + vertex_records * (UINT)sizeof(DxVkVertexV0) > DX_VK_VB_BYTES)
    {
        /* Staging full: submit what's recorded so far so ordering
         * is preserved, then let the software rasterizer take this
         * draw on top of the synced pixels. */
        static int g_logged_vb_full = 0;
        if (!g_logged_vb_full)
        {
            g_logged_vb_full = 1;
            dx_dbg("[d3d11] vk vertex staging full; software path for this draw");
        }
        d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        return 0;
    }
    if (!dx_vk_draw_fits(&g_d3d11_vk))
    {
        /* Tape full: the same way out. The kernel would refuse this draw and
         * then the whole command buffer. */
        static int g_logged_tape_full = 0;
        if (!g_logged_tape_full)
        {
            g_logged_tape_full = 1;
            dx_dbg("[d3d11] vk command tape full; software path for the rest of this frame");
        }
        d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        return 0;
    }
    g_d3d11_vk_batch_on = 1;
    g_d3d11_vk_batch_start = g_d3d11_vk.vb_cursor;
    return 1;
}

static void d3d11_vk_batch_vertex(int x, int y, DWORD argb)
{
    if (g_d3d11_vk.vb_cursor + (UINT)sizeof(DxVkVertexV0) > DX_VK_VB_BYTES)
        return; /* capacity pre-checked at batch_begin; belt and braces */
    if (x < -32768)
        x = -32768;
    else if (x > 32767)
        x = 32767;
    if (y < -32768)
        y = -32768;
    else if (y > 32767)
        y = 32767;
    DxVkVertexV0 v;
    v.x_px = (short)x;
    v.y_px = (short)y;
    v.argb = argb;
    dx_memcpy(g_d3d11_vk.vb_map + g_d3d11_vk.vb_cursor, &v, sizeof(v));
    g_d3d11_vk.vb_cursor += (UINT)sizeof(v);
}

static D11_COLD void d3d11_vk_batch_commit(void)
{
    if (!g_d3d11_vk_batch_on)
        return;
    g_d3d11_vk_batch_on = 0;
    const UINT count = (g_d3d11_vk.vb_cursor - g_d3d11_vk_batch_start) / (UINT)sizeof(DxVkVertexV0);
    if (count < 3)
    {
        g_d3d11_vk.vb_cursor = g_d3d11_vk_batch_start; /* nothing survived clipping */
        return;
    }
    if (!dx_vk_record_draw(&g_d3d11_vk, g_d3d11_vk_batch_start, count))
    {
        /* The kernel ran out of memory for the tape (its length was checked at
         * batch_begin). It refuses the whole command buffer at End, so this
         * frame keeps the previous picture. */
        static int g_logged_draw_record = 0;
        if (!g_logged_draw_record)
        {
            g_logged_draw_record = 1;
            dx_dbg("[d3d11] vk draw record failed; frame dropped");
        }
        g_d3d11_vk.vb_cursor = g_d3d11_vk_batch_start;
    }
}

static D11_COLD int ctx_read_vm_vertex(ID3D11ContextImpl* self, UINT idx, const DxrPipelineState* pipe,
                                       DxrShaderVert* out);
static D11_COLD void ctx_fill_common_pipe(ID3D11ContextImpl* self, DxrPipelineState* pipe, const DxBackBuffer* bb);

/* Rasterize a single 2D pass-through triangle (no VS constant buffer). */
static D11_COLD void ctx_emit_tri_2d(ID3D11ContextImpl* self, UINT i0, UINT i1, UINT i2)
{
    if (!self || !self->current_rtv || !self->current_rtv->tex || !self->current_rtv->tex->bb)
        return;
    if (g_d3d11_vk_batch_on)
    {
        int x0, y0, x1, y1, x2, y2;
        DWORD c0, c1, c2;
        if (!ctx_read_vertex_2d(self, i0, &x0, &y0, &c0) || !ctx_read_vertex_2d(self, i1, &x1, &y1, &c1) ||
            !ctx_read_vertex_2d(self, i2, &x2, &y2, &c2))
            return;
        /* Vulkan path: append the projected, colour-decoded
         * vertices for the kernel rasterizer. dx_raster.h must NOT
         * paint on this path. */
        d3d11_vk_batch_vertex(x0, y0, c0);
        d3d11_vk_batch_vertex(x1, y1, c1);
        d3d11_vk_batch_vertex(x2, y2, c2);
        return;
    }
    if (self->current_dsv || self->current_dss || (self->current_bs && self->current_bs->blend_enable) ||
        self->ps_srv[0] || self->current_rs)
    {
        DxBackBuffer* bb = self->current_rtv->tex->bb;
        DxrPipelineState pipe;
        dx_memzero(&pipe, sizeof(pipe));
        ctx_fill_common_pipe(self, &pipe, bb);
        DxBackBuffer draw_bb;
        if (!ctx_bind_draw_bb(self, &draw_bb, pipe.depth.enable))
            return;
        DxrShaderVert v0, v1, v2;
        if (!ctx_read_vm_vertex(self, i0, &pipe, &v0) || !ctx_read_vm_vertex(self, i1, &pipe, &v1) ||
            !ctx_read_vm_vertex(self, i2, &pipe, &v2))
            return;
        dxr_raster_shader_tri(&draw_bb, &pipe, &v0, &v1, &v2);
        return;
    }
    int x0, y0, x1, y1, x2, y2;
    DWORD c0, c1, c2;
    if (!ctx_read_vertex_2d(self, i0, &x0, &y0, &c0))
        return;
    if (!ctx_read_vertex_2d(self, i1, &x1, &y1, &c1))
        return;
    if (!ctx_read_vertex_2d(self, i2, &x2, &y2, &c2))
        return;
    DxBackBuffer* bb = self->current_rtv->tex->bb;
    d11_tex_begin_paint(self->current_rtv->tex);
    dxr_shade_tri(bb, x0, y0, x1, y1, x2, y2, c0, c1, c2);
}

static D11_COLD void ctx_fill_common_pipe(ID3D11ContextImpl* self, DxrPipelineState* pipe, const DxBackBuffer* bb)
{
    for (UINT i = 0u; i < DXBC_MAX_CB_SLOTS; ++i)
    {
        ID3D11BufferImpl* vcb = self->vs_cb[i];
        UINT voff = self->vs_cb_offset[i];
        if (vcb && voff < vcb->bytes)
        {
            UINT avail = (vcb->bytes - voff) / 16u;
            if (self->vs_cb_count[i] > 0u && self->vs_cb_count[i] < avail)
                avail = self->vs_cb_count[i];
            pipe->vs_cb[i].data = (const float*)(vcb->storage + voff);
            pipe->vs_cb[i].vec4_count = avail;
        }
        ID3D11BufferImpl* pcb = self->ps_cb[i];
        UINT poff = self->ps_cb_offset[i];
        if (pcb && poff < pcb->bytes)
        {
            UINT avail = (pcb->bytes - poff) / 16u;
            if (self->ps_cb_count[i] > 0u && self->ps_cb_count[i] < avail)
                avail = self->ps_cb_count[i];
            pipe->ps_cb[i].data = (const float*)(pcb->storage + poff);
            pipe->ps_cb[i].vec4_count = avail;
        }
    }
    for (UINT i = 0u; i < DXBC_MAX_TEXTURES; ++i)
    {
        ID3D11SRVImpl* srv = self->ps_srv[i];
        if (srv && srv->tex && srv->tex->bb && srv->tex->bb->pixels)
        {
            pipe->ps_tex[i].pixels = srv->tex->bb->pixels;
            pipe->ps_tex[i].width = srv->tex->bb->width;
            pipe->ps_tex[i].height = srv->tex->bb->height;
            pipe->ps_tex[i].pitch_bytes = srv->tex->bb->pitch_bytes;
            pipe->ps_tex[i].format = d11_tex_sample_format(srv->tex);
        }
    }
    for (UINT i = 0u; i < DXBC_MAX_SAMPLERS; ++i)
    {
        ID3D11StateImpl* sp = self->ps_samplers[i];
        if (sp)
        {
            pipe->ps_samp[i].filter = sp->samp_filter;
            pipe->ps_samp[i].addr_u = sp->samp_addr_u;
            pipe->ps_samp[i].addr_v = sp->samp_addr_v;
        }
        else
        {
            pipe->ps_samp[i].filter = DXBC_FILTER_NEAREST;
            pipe->ps_samp[i].addr_u = DXBC_ADDR_WRAP;
            pipe->ps_samp[i].addr_v = DXBC_ADDR_WRAP;
        }
    }

    if (self->current_dss)
    {
        pipe->depth.enable = self->current_dss->depth_enable;
        pipe->depth.write_enable = self->current_dss->depth_write;
        pipe->depth.func = self->current_dss->depth_func;
    }
    else
    {
        pipe->depth.enable = 1;
        pipe->depth.write_enable = 1;
        pipe->depth.func = DXR_CMP_LESS;
    }
    if (!ctx_depth_texture(self, bb))
        pipe->depth.enable = 0;
    if (self->current_bs)
    {
        pipe->blend.enable = self->current_bs->blend_enable;
        pipe->blend.src_blend = self->current_bs->src_blend;
        pipe->blend.dst_blend = self->current_bs->dst_blend;
        pipe->blend.blend_op = self->current_bs->blend_op;
        pipe->blend.src_blend_alpha = self->current_bs->src_blend_alpha;
        pipe->blend.dst_blend_alpha = self->current_bs->dst_blend_alpha;
        pipe->blend.blend_op_alpha = self->current_bs->blend_op_alpha;
    }
    pipe->cull_mode = self->current_rs ? (int)self->current_rs->cull_mode : 0;
    ctx_fill_stencil_and_rs(self, pipe, bb);
    if (self->viewport_w > 0 && self->viewport_h > 0)
    {
        pipe->vp_x = self->viewport_x;
        pipe->vp_y = self->viewport_y;
        pipe->vp_w = self->viewport_w;
        pipe->vp_h = self->viewport_h;
    }
    else
    {
        pipe->vp_x = 0;
        pipe->vp_y = 0;
        pipe->vp_w = (int)bb->width;
        pipe->vp_h = (int)bb->height;
    }
}

/* Prepare programmable shader pipeline state (VS/PS DXBC VM + Z-buffer +
 * SRV/Sampler + BlendState) when valid SM4/SM5 bytecode is bound. */
static D11_COLD int ctx_prepare_vm_pipe(ID3D11ContextImpl* self, DxrPipelineState* pipe)
{
    dx_memzero(pipe, sizeof(*pipe));
    if (!self || !self->current_rtv || !self->current_rtv->tex || !self->current_rtv->tex->bb)
        return 0;
    DxBackBuffer* bb = self->current_rtv->tex->bb;
    pipe->vs =
        (self->current_vs && self->current_vs->prog && self->current_vs->prog->valid) ? self->current_vs->prog : NULL;
    pipe->ps =
        (self->current_ps && self->current_ps->prog && self->current_ps->prog->valid) ? self->current_ps->prog : NULL;
    if (!pipe->vs && !pipe->ps)
        return 0;

    ctx_fill_common_pipe(self, pipe, bb);
    return 1;
}

static D11_COLD int ctx_read_vm_vertex(ID3D11ContextImpl* self, UINT idx, const DxrPipelineState* pipe,
                                       DxrShaderVert* out)
{
    if (!self || !self->current_il || self->current_il->position_offset == 0xFFFF)
        return 0;
    const ID3D11InputLayoutImpl* il = self->current_il;
    UINT pos_slot = il->position_slot;
    if (pos_slot >= 32)
        return 0;
    ID3D11BufferImpl* pos_vb = self->current_vb[pos_slot];
    UINT pos_stride = self->current_vb_stride[pos_slot];
    UINT pos_base = self->current_vb_offset[pos_slot];
    if (!pos_vb || pos_stride == 0)
        return 0;
    SIZE_T pos_off = (SIZE_T)pos_base + (SIZE_T)idx * pos_stride + il->position_offset;
    UINT pos_bytes = (il->position_comps == 2u) ? 8u : ((il->position_comps == 4u) ? 16u : 12u);
    if (pos_off + pos_bytes > pos_vb->bytes)
        return 0;

    DxbcVec4 pos_v = {{0.0f, 0.0f, 0.0f, 1.0f}};
    dx_memcpy(pos_v.c, pos_vb->storage + pos_off, pos_bytes);

    DxbcVec4 col_v = {{1.0f, 1.0f, 1.0f, 1.0f}};
    (void)d11_read_vb_color(self, idx, col_v.c);

    DxbcVec4 uv_v = {{0.0f, 0.0f, 0.0f, 0.0f}};
    if (il->uv_offset != 0xFFFFu && il->uv_slot < 32u)
    {
        ID3D11BufferImpl* uvb = self->current_vb[il->uv_slot];
        UINT us = self->current_vb_stride[il->uv_slot];
        SIZE_T uoff = (SIZE_T)self->current_vb_offset[il->uv_slot] + (SIZE_T)idx * us + il->uv_offset;
        if (uvb && us != 0u && uoff + 8u <= uvb->bytes)
            dx_memcpy(uv_v.c, uvb->storage + uoff, 8u);
    }

    DxbcVec4 nrm_v = {{0.0f, 0.0f, 1.0f, 0.0f}};
    if (il->normal_offset != 0xFFFFu && il->normal_slot < 32u)
    {
        ID3D11BufferImpl* nvb = self->current_vb[il->normal_slot];
        UINT ns = self->current_vb_stride[il->normal_slot];
        SIZE_T noff = (SIZE_T)self->current_vb_offset[il->normal_slot] + (SIZE_T)idx * ns + il->normal_offset;
        if (nvb && ns != 0u && noff + 12u <= nvb->bytes)
            dx_memcpy(nrm_v.c, nvb->storage + noff, 12u);
    }

    DxbcVec4 inputs[DXBC_MAX_INPUTS];
    dx_memzero(inputs, sizeof(inputs));
    UINT in_count = 3u;
    if (pipe->vs && pipe->vs->input_count > 0u)
    {
        in_count = 0u;
        for (UINT k = 0u; k < pipe->vs->input_count; ++k)
        {
            UINT r = pipe->vs->inputs[k].reg_index;
            if (r >= DXBC_MAX_INPUTS)
                continue;
            if (r + 1u > in_count)
                in_count = r + 1u;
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
        in_count = 4u;
    }
    return dxr_run_vs(pipe, inputs, in_count, out);
}

static D11_COLD void ctx_emit_tri_vm(ID3D11ContextImpl* self, const DxrPipelineState* pipe, UINT i0, UINT i1, UINT i2)
{
    DxBackBuffer draw_bb;
    if (!ctx_bind_draw_bb(self, &draw_bb, pipe->depth.enable))
        return;
    DxrShaderVert v0, v1, v2;
    if (!ctx_read_vm_vertex(self, i0, pipe, &v0) || !ctx_read_vm_vertex(self, i1, pipe, &v1) ||
        !ctx_read_vm_vertex(self, i2, pipe, &v2))
        return;
    dxr_raster_shader_tri(&draw_bb, pipe, &v0, &v1, &v2);
}

/* Draw(VertexCount, StartVertexLocation) — slot 13. v0 supports
 * triangle list (topology 4) and triangle strip (topology 5). Other
 * topologies fall through to "draw nothing" — matches the contract
 * for "primitive class we haven't wired in." */
static D11_COLD void ctx_Draw(ID3D11ContextImpl* self, UINT count, UINT start)
{
    if (!self || count == 0)
        return;
    DxrPipelineState vm_pipe;
    if (ctx_prepare_vm_pipe(self, &vm_pipe))
    {
        if (g_d3d11_vk.active && self->current_rtv && self->current_rtv->tex &&
            self->current_rtv->tex->bb == g_d3d11_vk_bb)
            d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        if (self->current_topology == 4)
        {
            UINT triangles = count / 3;
            for (UINT t = 0; t < triangles; ++t)
                ctx_emit_tri_vm(self, &vm_pipe, start + t * 3, start + t * 3 + 1, start + t * 3 + 2);
        }
        else if (self->current_topology == 5 && count >= 3)
        {
            for (UINT t = 0; t + 2 < count; ++t)
            {
                UINT a = start + t, b = start + t + 1, c = start + t + 2;
                if (t & 1)
                {
                    UINT tmp = b;
                    b = c;
                    c = tmp;
                }
                ctx_emit_tri_vm(self, &vm_pipe, a, b, c);
            }
        }
        return;
    }
    UINT cb_slot = 0;
    ID3D11BufferImpl* vs_cb = ctx_find_vs_cb(self, &cb_slot);
    D11Draw3DState st3d;
    if (vs_cb)
        ctx_prepare_3d(self, vs_cb, cb_slot, &st3d);
    else
        st3d.active = 0;
    /* Vulkan path: the whole call batches into one kernel draw.
     * Strips expand to a triangle list below (same winding fix),
     * so both topologies ride the batch. */
    UINT vk_tris = 0;
    if (self->current_topology == 4)
        vk_tris = count / 3;
    else if (self->current_topology == 5 && count >= 3)
        vk_tris = count - 2;
    const int vk = d3d11_vk_batch_begin(self, vk_tris * 3, vs_cb);
    if (self->current_topology == 4)
    {
        UINT triangles = count / 3;
        for (UINT t = 0; t < triangles; ++t)
        {
            if (st3d.active)
                ctx_emit_tri_3d(self, &st3d, start + t * 3, start + t * 3 + 1, start + t * 3 + 2);
            else
                ctx_emit_tri_2d(self, start + t * 3, start + t * 3 + 1, start + t * 3 + 2);
        }
    }
    else if (self->current_topology == 5)
    {
        /* triangle strip: alternating winding */
        if (count < 3)
        {
            if (vk)
                d3d11_vk_batch_commit();
            return;
        }
        for (UINT t = 0; t + 2 < count; ++t)
        {
            UINT a = start + t, b = start + t + 1, c = start + t + 2;
            if (t & 1)
            {
                UINT tmp = b;
                b = c;
                c = tmp;
            }
            if (st3d.active)
                ctx_emit_tri_3d(self, &st3d, a, b, c);
            else
                ctx_emit_tri_2d(self, a, b, c);
        }
    }
    if (vk)
        d3d11_vk_batch_commit();
}

/* DrawIndexed(IndexCount, StartIndexLocation, BaseVertexLocation) — slot 12. */
static D11_COLD void ctx_DrawIndexed(ID3D11ContextImpl* self, UINT count, UINT start, INT base_vertex)
{
    if (!self || count == 0)
        return;
    DxrPipelineState vm_pipe;
    if (ctx_prepare_vm_pipe(self, &vm_pipe))
    {
        if (g_d3d11_vk.active && self->current_rtv && self->current_rtv->tex &&
            self->current_rtv->tex->bb == g_d3d11_vk_bb)
            d3d11_vk_flush_and_sync(g_d3d11_vk_bb);
        if (self->current_topology == 4)
        {
            UINT triangles = count / 3;
            for (UINT t = 0; t < triangles; ++t)
            {
                UINT a, b, c;
                if (!ctx_read_index(self, start + t * 3, base_vertex, &a) ||
                    !ctx_read_index(self, start + t * 3 + 1, base_vertex, &b) ||
                    !ctx_read_index(self, start + t * 3 + 2, base_vertex, &c))
                    continue;
                ctx_emit_tri_vm(self, &vm_pipe, a, b, c);
            }
        }
        else if (self->current_topology == 5 && count >= 3)
        {
            for (UINT t = 0; t + 2 < count; ++t)
            {
                UINT a, b, c;
                if (!ctx_read_index(self, start + t, base_vertex, &a) ||
                    !ctx_read_index(self, start + t + 1, base_vertex, &b) ||
                    !ctx_read_index(self, start + t + 2, base_vertex, &c))
                    continue;
                if (t & 1)
                {
                    UINT tmp = b;
                    b = c;
                    c = tmp;
                }
                ctx_emit_tri_vm(self, &vm_pipe, a, b, c);
            }
        }
        return;
    }
    UINT cb_slot = 0;
    ID3D11BufferImpl* vs_cb = ctx_find_vs_cb(self, &cb_slot);
    D11Draw3DState st3d;
    if (vs_cb)
        ctx_prepare_3d(self, vs_cb, cb_slot, &st3d);
    else
        st3d.active = 0;
    /* Vulkan path: indices are expanded in userland — each
     * ctx_emit_tri_2d below resolves them through ctx_read_index /
     * ctx_read_vertex_2d and appends linear v0 records, so the kernel
     * sees one plain triangle-list draw. */
    UINT vk_tris = 0;
    if (self->current_topology == 4)
        vk_tris = count / 3;
    else if (self->current_topology == 5 && count >= 3)
        vk_tris = count - 2;
    const int vk = d3d11_vk_batch_begin(self, vk_tris * 3, vs_cb);
    if (self->current_topology == 4)
    {
        UINT triangles = count / 3;
        for (UINT t = 0; t < triangles; ++t)
        {
            UINT a, b, c;
            if (!ctx_read_index(self, start + t * 3, base_vertex, &a))
                continue;
            if (!ctx_read_index(self, start + t * 3 + 1, base_vertex, &b))
                continue;
            if (!ctx_read_index(self, start + t * 3 + 2, base_vertex, &c))
                continue;
            if (st3d.active)
                ctx_emit_tri_3d(self, &st3d, a, b, c);
            else
                ctx_emit_tri_2d(self, a, b, c);
        }
    }
    else if (self->current_topology == 5)
    {
        if (count < 3)
        {
            if (vk)
                d3d11_vk_batch_commit();
            return;
        }
        for (UINT t = 0; t + 2 < count; ++t)
        {
            UINT a, b, c;
            if (!ctx_read_index(self, start + t, base_vertex, &a))
                continue;
            if (!ctx_read_index(self, start + t + 1, base_vertex, &b))
                continue;
            if (!ctx_read_index(self, start + t + 2, base_vertex, &c))
                continue;
            if (t & 1)
            {
                UINT tmp = b;
                b = c;
                c = tmp;
            }
            if (st3d.active)
                ctx_emit_tri_3d(self, &st3d, a, b, c);
            else
                ctx_emit_tri_2d(self, a, b, c);
        }
    }
    if (vk)
        d3d11_vk_batch_commit();
}

/* DrawInstanced / DrawIndexedInstanced — slots 21 / 20. Per-instance
 * data isn't read from a stream-1 vertex buffer; we replay the same
 * draw N times so apps that do an instanced clear-test still see
 * something. */
static void ctx_DrawInstanced(ID3D11ContextImpl* self, UINT vcount, UINT icount, UINT vstart, UINT istart)
{
    (void)istart;
    for (UINT i = 0; i < icount; ++i)
        ctx_Draw(self, vcount, vstart);
}
static void ctx_DrawIndexedInstanced(ID3D11ContextImpl* self, UINT icount, UINT instance_count, UINT istart,
                                     INT base_vertex, UINT inst_start)
{
    (void)inst_start;
    for (UINT i = 0; i < instance_count; ++i)
        ctx_DrawIndexed(self, icount, istart, base_vertex);
}

/* Map(resource, sub, mapType, flags, mapped) — slot 14.
 * mapType (D3D11_MAP):
 *   1 READ — buffer must have CPU_ACCESS_READ (we don't enforce it
 *           for textures since dx_demo reads back the back-buffer).
 *   2 WRITE — buffer must have CPU_ACCESS_WRITE.
 *   3 READ_WRITE — both flags required.
 *   4 WRITE_DISCARD — buffer must have CPU_ACCESS_WRITE; the
 *           contract is the caller will overwrite everything (the
 *           v0 software path returns the same storage; with no GPU
 *           there's no rename to do).
 *   5 WRITE_NO_OVERWRITE — buffer must have CPU_ACCESS_WRITE; the
 *           contract is the caller won't write any region the GPU
 *           is reading. ID3D11Texture2D rejects this with
 *           E_INVALIDARG to match real D3D11 (NO_OVERWRITE is only
 *           valid for vertex/index/constant buffers).
 *
 * Mapped layout (D3D11_MAPPED_SUBRESOURCE = 24 B):
 *   void* pData (8) | UINT RowPitch (4) | UINT DepthPitch (4). */
#define D3D11_MAP_READ 1u
#define D3D11_MAP_WRITE 2u
#define D3D11_MAP_READ_WRITE 3u
#define D3D11_MAP_WRITE_DISCARD 4u
#define D3D11_MAP_WRITE_NO_OVERWRITE 5u

/* The bytes behind one subresource, in storage units: texels, or 4 x 4 blocks. */
typedef struct D11TexStore
{
    BYTE* bytes;
    UINT pitch;      /* bytes from one row of units to the next */
    UINT cols, rows; /* units */
    UINT unit;       /* bytes per unit */
    UINT block;      /* texels per unit edge: 1 or 4 */
    DxBackBuffer* bb;
    ID3D11Texture2DImpl* tex; /* NULL for a dxgi.dll back buffer, always BGRA8 */
} D11TexStore;

/* Find the storage of subresource `sub` of a texture or a dxgi.dll back-buffer
 * bridge. E_INVALIDARG when the object is neither or has no such subresource.
 * A recorded Vulkan frame lands first, so the CPU sees it and a CPU write is not
 * painted over by it later.
 * GAP: mip levels above 0 and array slices above 0 have no storage (E_NOTIMPL);
 * the callers without a result drop the data -- revisit when the rasteriser
 * samples lower levels. */
static D11_COLD HRESULT ctx_tex_store(void* resource, UINT sub, D11TexStore* out)
{
    DxBackBuffer* bb = NULL;
    DxBackBuffer* raw = NULL;
    UINT format = 87u, count = 1u;
    out->tex = NULL;
    if (*(const void* const*)resource == (const void*)&g_tx_vtbl)
    {
        ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)resource;
        out->tex = t;
        bb = t->bb;
        raw = t->raw;
        format = t->format;
        count = t->mip_levels * t->array_size;
    }
    else
    {
        DxTex2DBridge* br = (DxTex2DBridge*)resource;
        if (br->magic == DX_TEX2D_BRIDGE_MAGIC && br->bb && br->bb->magic == DX_BB_MAGIC)
            bb = br->bb;
    }
    if (!bb || !bb->pixels || sub >= count)
        return DX_E_INVALIDARG;
    if (sub != 0u)
        return DX_E_NOTIMPL;
    d3d11_vk_flush_and_sync(bb);
    out->bb = bb;
    out->unit = 4u;
    out->block = 1u;
    out->bytes = bb->pixels;
    out->pitch = bb->pitch_bytes;
    if (raw)
    {
        out->unit = d11_format_unit(format, &out->block);
        out->bytes = raw->pixels;
        out->pitch = raw->pitch_bytes;
    }
    out->cols = (bb->width + out->block - 1u) / out->block;
    out->rows = (bb->height + out->block - 1u) / out->block;
    return DX_S_OK;
}

/* D3D11_BOX {left, top, front, right, bottom, back} to storage units, or the
 * whole subresource without one. 0 when it is empty or leaves the texture. */
static D11_COLD int d11_box_units(const D11TexStore* st, const void* box, UINT* x0, UINT* y0, UINT* x1, UINT* y1)
{
    *x0 = 0u;
    *y0 = 0u;
    *x1 = st->cols;
    *y1 = st->rows;
    if (box)
    {
        const UINT* b = (const UINT*)box;
        if (b[2] != 0u || b[0] % st->block != 0u || b[1] % st->block != 0u)
            return 0;
        if (b[3] > st->cols * st->block || b[4] > st->rows * st->block)
            return 0;
        *x0 = b[0] / st->block;
        *y0 = b[1] / st->block;
        *x1 = (b[3] + st->block - 1u) / st->block;
        *y1 = (b[4] + st->block - 1u) / st->block;
    }
    return *x0 < *x1 && *y0 < *y1;
}

static D11_COLD HRESULT ctx_Map(ID3D11ContextImpl* self, void* resource, UINT sub, UINT map_type, UINT flags,
                                void* mapped)
{
    (void)self;
    (void)flags;
    if (!mapped)
        return DX_E_POINTER;
    BYTE* m = (BYTE*)mapped;
    dx_memzero(m, 16);
    if (!resource)
        return DX_E_INVALIDARG;
    if (map_type < D3D11_MAP_READ || map_type > D3D11_MAP_WRITE_NO_OVERWRITE)
        return DX_E_INVALIDARG;
    /* Sniff the vtable to decide buffer vs texture. lpVtbl is the
     * first 8 bytes of every COM impl in this DLL. */
    const void* vt = *(const void* const*)resource;
    if (vt == (const void*)g_buf_vtbl)
    {
        ID3D11BufferImpl* b = (ID3D11BufferImpl*)resource;
        b->last_map_type = map_type;
        *(void**)(m + 0) = b->storage;
        *(UINT*)(m + 8) = b->bytes;
        *(UINT*)(m + 12) = b->bytes;
        return DX_S_OK;
    }
    /* WRITE_NO_OVERWRITE is buffer-only per D3D11 spec — texture mappings
     * legitimately need a rename when the GPU is reading, so the NO_OVERWRITE
     * shortcut doesn't apply. */
    if (map_type == D3D11_MAP_WRITE_NO_OVERWRITE)
        return DX_E_INVALIDARG;
    D11TexStore st;
    const HRESULT hr = ctx_tex_store(resource, sub, &st);
    if (hr != DX_S_OK)
        return hr;
    /* DepthPitch promises that slice z starts at z * DepthPitch. Only the first
     * slice exists, so a volume cannot be mapped. */
    if (vt == (const void*)&g_tx_vtbl && ((ID3D11Texture2DImpl*)resource)->depth > 1u)
        return DX_E_NOTIMPL;
    if (st.tex && st.tex->raw && map_type == D3D11_MAP_WRITE_DISCARD)
        d11_tex_drop_picture(st.tex, st.block, 0, 0, st.cols, st.rows);
    /* GAP: rendered pixels are not converted to typeless, integer, SNORM and the
     * packed 16-bit formats (E_NOTIMPL) -- revisit when a program reads one back. */
    else if (st.tex && !d11_tex_settle(st.tex))
        return DX_E_NOTIMPL;
    *(void**)(m + 0) = st.bytes;
    *(UINT*)(m + 8) = st.pitch;
    *(UINT*)(m + 12) = st.pitch * st.rows;
    return DX_S_OK;
}
static D11_COLD void ctx_Unmap(ID3D11ContextImpl* self, void* resource, UINT sub)
{
    (void)self;
    (void)sub;
    if (!resource)
        return;
    /* Clear the buffer's last_map_type so a peek after Unmap reports
     * "not mapped" (0) rather than the stale state from the last
     * Map call. Textures don't track this. */
    const void* vt = *(const void* const*)resource;
    if (vt == (const void*)g_buf_vtbl)
        ((ID3D11BufferImpl*)resource)->last_map_type = 0;
}

/* Copy texels between two textures, clipped to dst: the picture in `bb`, which
 * samplers and the screen see, and the program's bytes when both keep their own.
 * The picture goes over even when the texel sizes differ: a swap chain made with
 * a 16-bit float format has a BGRA8 back buffer here.
 * GAP: depth and stencil values are not copied, and Map does not return them --
 * revisit when a depth view can be sampled. */
static D11_COLD void ctx_copy_texels(void* dst, UINT dst_sub, UINT dst_x, UINT dst_y, void* src, UINT src_sub,
                                     const void* src_box)
{
    D11TexStore d, st;
    UINT x0, y0, x1, y1;
    if (ctx_tex_store(dst, dst_sub, &d) != DX_S_OK || ctx_tex_store(src, src_sub, &st) != DX_S_OK)
        return;
    const int dst_raw = d.tex && d.tex->raw;
    const int src_raw = st.tex && st.tex->raw;
    if (d.block != st.block || (dst_raw && src_raw && d.unit != st.unit) ||
        !d11_box_units(&st, src_box, &x0, &y0, &x1, &y1))
        return;
    dst_x /= d.block;
    dst_y /= d.block;
    if (dst_x >= d.cols || dst_y >= d.rows)
        return;
    UINT cw = x1 - x0;
    UINT ch = y1 - y0;
    if (cw > d.cols - dst_x)
        cw = d.cols - dst_x;
    if (ch > d.rows - dst_y)
        ch = d.rows - dst_y;
    const int whole = cw == d.cols && ch == d.rows;
    const int shows = !st.tex || d11_format_textures_3d(d11_tex_sample_format(st.tex));
    if (dst_raw)
    {
        /* Bytes that a later Map converts from the picture need no copy. */
        int copy_bytes = src_raw && !st.tex->painted;
        if (whole)
            d.tex->painted = !copy_bytes;
        else if (copy_bytes)
            (void)d11_tex_settle(d.tex);
        else if (!d.tex->painted)
        {
            copy_bytes = src_raw && d11_tex_settle(st.tex);
            d.tex->painted = !copy_bytes;
        }
        for (UINT y = 0; copy_bytes && y < ch; ++y)
            dx_memcpy(d.bytes + (SIZE_T)(dst_y + y) * d.pitch + (SIZE_T)dst_x * d.unit,
                      st.bytes + (SIZE_T)(y0 + y) * st.pitch + (SIZE_T)x0 * st.unit, (SIZE_T)cw * st.unit);
    }
    if (d.tex && (whole || shows))
        d.tex->kept_picture = shows;
    if (d.block != 1u)
        return; /* nothing can render into a block-compressed texture */
    const int swap = (d.tex && d11_tex_holds_rgba(d.tex)) != (st.tex && d11_tex_holds_rgba(st.tex));
    for (UINT y = 0; y < ch; ++y)
        d11_copy_pixels(d.bb->pixels + (SIZE_T)(dst_y + y) * d.bb->pitch_bytes + (SIZE_T)dst_x * 4u,
                        st.bb->pixels + (SIZE_T)(y0 + y) * st.bb->pitch_bytes + (SIZE_T)x0 * 4u, (SIZE_T)cw * 4u, swap);
}

/* CopyResource(dst, src) — slot 47. */
static D11_COLD void ctx_CopyResource(ID3D11ContextImpl* self, void* dst, void* src)
{
    (void)self;
    if (!dst || !src || dst == src)
        return;
    const void* dvt = *(const void* const*)dst;
    const void* svt = *(const void* const*)src;
    if (dvt == (const void*)g_buf_vtbl && svt == (const void*)g_buf_vtbl)
    {
        ID3D11BufferImpl* db = (ID3D11BufferImpl*)dst;
        ID3D11BufferImpl* sb = (ID3D11BufferImpl*)src;
        UINT n = db->bytes < sb->bytes ? db->bytes : sb->bytes;
        dx_memcpy(db->storage, sb->storage, n);
        return;
    }
    if (dvt == (const void*)g_buf_vtbl || svt == (const void*)g_buf_vtbl)
        return;
    ctx_copy_texels(dst, 0, 0, 0, src, 0, NULL);
}

/* CopySubresourceRegion — slot 46. */
static D11_COLD void ctx_CopySubresourceRegion(ID3D11ContextImpl* self, void* dst, UINT dst_sub, UINT dst_x, UINT dst_y,
                                               UINT dst_z, void* src, UINT src_sub, const void* src_box)
{
    (void)self;
    if (!dst || !src)
        return;
    const void* dvt = *(const void* const*)dst;
    const void* svt = *(const void* const*)src;
    if (dvt == (const void*)g_buf_vtbl && svt == (const void*)g_buf_vtbl)
    {
        ID3D11BufferImpl* db = (ID3D11BufferImpl*)dst;
        ID3D11BufferImpl* sb = (ID3D11BufferImpl*)src;
        UINT left = 0, right = sb->bytes;
        if (src_box)
        {
            left = *(const UINT*)((const BYTE*)src_box + 0);
            right = *(const UINT*)((const BYTE*)src_box + 12);
        }
        if (left < right && right <= sb->bytes && dst_x < db->bytes)
        {
            UINT n = right - left;
            if (dst_x + n > db->bytes)
                n = db->bytes - dst_x;
            dx_memcpy(db->storage + dst_x, sb->storage + left, n);
        }
        return;
    }
    if (dvt == (const void*)g_buf_vtbl || svt == (const void*)g_buf_vtbl || dst_z != 0u)
        return;
    ctx_copy_texels(dst, dst_sub, dst_x, dst_y, src, src_sub, src_box);
}

/* UpdateSubresource(resource, sub, box, src, srcRowPitch, srcDepthPitch) — slots 48 & 116. */
static D11_COLD void ctx_UpdateSubresource(ID3D11ContextImpl* self, void* resource, UINT sub, const void* box,
                                           const void* src, UINT row_pitch, UINT depth_pitch)
{
    (void)self;
    (void)depth_pitch;
    if (!resource || !src)
        return;
    const void* vt = *(const void* const*)resource;
    if (vt == (const void*)g_buf_vtbl)
    {
        ID3D11BufferImpl* b = (ID3D11BufferImpl*)resource;
        if (box)
        {
            UINT left = *(const UINT*)((const BYTE*)box + 0);
            UINT right = *(const UINT*)((const BYTE*)box + 12);
            if (left < right && right <= b->bytes)
                dx_memcpy(b->storage + left, src, right - left);
            return;
        }
        dx_memcpy(b->storage, src, b->bytes);
        return;
    }
    D11TexStore st;
    UINT x0, y0, x1, y1;
    if (ctx_tex_store(resource, sub, &st) != DX_S_OK || !d11_box_units(&st, box, &x0, &y0, &x1, &y1))
        return;
    const SIZE_T copy_bytes = (SIZE_T)(x1 - x0) * st.unit;
    const SIZE_T src_stride = row_pitch ? (SIZE_T)row_pitch : copy_bytes;
    int swap = 0;
    if (st.tex && st.tex->raw)
    {
        if (x1 - x0 != st.cols || y1 - y0 != st.rows)
            (void)d11_tex_settle(st.tex);
        d11_tex_drop_picture(st.tex, st.block, x0, y0, x1, y1);
    }
    else if (st.tex)
        swap = st.tex->painted && d11_format_is_rgba8(st.tex->format);
    for (UINT y = y0; y < y1; ++y)
        d11_copy_pixels(st.bytes + (SIZE_T)y * st.pitch + (SIZE_T)x0 * st.unit,
                        (const BYTE*)src + (SIZE_T)(y - y0) * src_stride, copy_bytes, swap);
}

/* ClearState — slot 110. */
static D11_COLD void ctx_ClearState(ID3D11ContextImpl* self)
{
    if (!self)
        return;
    if (self->current_rtv)
    {
        rtv_Release(self->current_rtv);
        self->current_rtv = NULL;
    }
    if (self->current_dsv)
    {
        dsv_Release(self->current_dsv);
        self->current_dsv = NULL;
    }
    if (self->current_bs)
    {
        state_Release(self->current_bs);
        self->current_bs = NULL;
    }
    if (self->current_dss)
    {
        state_Release(self->current_dss);
        self->current_dss = NULL;
    }
    if (self->current_rs)
    {
        state_Release(self->current_rs);
        self->current_rs = NULL;
    }
    if (self->current_il)
    {
        il_Release(self->current_il);
        self->current_il = NULL;
    }
    if (self->current_vs)
    {
        shader_Release(self->current_vs);
        self->current_vs = NULL;
    }
    if (self->current_ps)
    {
        shader_Release(self->current_ps);
        self->current_ps = NULL;
    }
    if (self->current_ib)
    {
        buf_Release(self->current_ib);
        self->current_ib = NULL;
    }
    for (int i = 0; i < 32; ++i)
    {
        if (self->current_vb[i])
            buf_Release(self->current_vb[i]);
        self->current_vb[i] = NULL;
        self->current_vb_stride[i] = 0;
        self->current_vb_offset[i] = 0;
    }
    for (int i = 0; i < 14; ++i)
    {
        if (self->vs_cb[i])
            buf_Release(self->vs_cb[i]);
        self->vs_cb[i] = NULL;
        self->vs_cb_offset[i] = 0;
        self->vs_cb_count[i] = 0;
        if (self->ps_cb[i])
            buf_Release(self->ps_cb[i]);
        self->ps_cb[i] = NULL;
        self->ps_cb_offset[i] = 0;
        self->ps_cb_count[i] = 0;
    }
    for (int i = 0; i < 16; ++i)
    {
        if (self->ps_srv[i])
            srv_Release(self->ps_srv[i]);
        self->ps_srv[i] = NULL;
        if (self->ps_samplers[i])
            state_Release(self->ps_samplers[i]);
        self->ps_samplers[i] = NULL;
    }
    self->scissor_count = 0;
}

/* Flush — slot 111. Software path: nothing to flush. */
static D11_COLD void ctx_Flush(ID3D11ContextImpl* self)
{
    (void)self;
}

/* GetType — slot 112: returns D3D11_DEVICE_CONTEXT_IMMEDIATE = 0. */
static UINT ctx_GetType(ID3D11ContextImpl* self)
{
    (void)self;
    return 0;
}

/* GetContextFlags — slot 113. */
static UINT ctx_GetContextFlags(ID3D11ContextImpl* self)
{
    (void)self;
    return 0;
}

/* The MS x64 ABI lets us put the same `dx_stub_hresult` /
 * `dx_stub_void` pointer in any vtable slot since unused args are
 * just left in r8/r9/stack. We build the table with explicit
 * indices matching Windows SDK d3d11.h / d3d11_1.h. */
static void* g_ctx_vtbl[CTX_VTBL_SLOTS];

static D11_COLD void ctx_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < CTX_VTBL_SLOTS; ++i)
        g_ctx_vtbl[i] = DX_VSTUB;
    g_ctx_vtbl[0] = (void*)ctx_QueryInterface;
    g_ctx_vtbl[1] = (void*)ctx_AddRef;
    g_ctx_vtbl[2] = (void*)ctx_Release;
    g_ctx_vtbl[7] = (void*)ctx_VSSetConstantBuffers;
    g_ctx_vtbl[8] = (void*)ctx_PSSetShaderResources;
    g_ctx_vtbl[9] = (void*)ctx_PSSetShader;
    g_ctx_vtbl[10] = (void*)ctx_PSSetSamplers;
    g_ctx_vtbl[11] = (void*)ctx_VSSetShader;
    g_ctx_vtbl[12] = (void*)ctx_DrawIndexed;
    g_ctx_vtbl[13] = (void*)ctx_Draw;
    g_ctx_vtbl[14] = (void*)ctx_Map;
    g_ctx_vtbl[15] = (void*)ctx_Unmap;
    g_ctx_vtbl[16] = (void*)ctx_PSSetConstantBuffers;
    g_ctx_vtbl[17] = (void*)ctx_IASetInputLayout;
    g_ctx_vtbl[18] = (void*)ctx_IASetVertexBuffers;
    g_ctx_vtbl[19] = (void*)ctx_IASetIndexBuffer;
    g_ctx_vtbl[20] = (void*)ctx_DrawIndexedInstanced;
    g_ctx_vtbl[21] = (void*)ctx_DrawInstanced;
    g_ctx_vtbl[24] = (void*)ctx_IASetPrimitiveTopology;
    g_ctx_vtbl[27] = (void*)DX_VSTUB; /* Begin */
    g_ctx_vtbl[28] = (void*)DX_VSTUB; /* End */
    g_ctx_vtbl[29] = (void*)ctx_GetData;
    g_ctx_vtbl[33] = (void*)ctx_OMSetRenderTargets;
    g_ctx_vtbl[35] = (void*)ctx_OMSetBlendState;
    g_ctx_vtbl[36] = (void*)ctx_OMSetDepthStencilState;
    g_ctx_vtbl[43] = (void*)ctx_RSSetState;
    g_ctx_vtbl[44] = (void*)ctx_RSSetViewports;
    g_ctx_vtbl[45] = (void*)ctx_RSSetScissorRects;
    g_ctx_vtbl[46] = (void*)ctx_CopySubresourceRegion;
    g_ctx_vtbl[47] = (void*)ctx_CopyResource;
    g_ctx_vtbl[48] = (void*)ctx_UpdateSubresource;
    g_ctx_vtbl[50] = (void*)ctx_ClearRenderTargetView;
    g_ctx_vtbl[53] = (void*)ctx_ClearDepthStencilView;
    g_ctx_vtbl[72] = (void*)ctx_VSGetConstantBuffers;
    g_ctx_vtbl[73] = (void*)ctx_PSGetShaderResources;
    g_ctx_vtbl[74] = (void*)ctx_PSGetShader;
    g_ctx_vtbl[75] = (void*)ctx_PSGetSamplers;
    g_ctx_vtbl[76] = (void*)ctx_VSGetShader;
    g_ctx_vtbl[77] = (void*)ctx_PSGetConstantBuffers;
    g_ctx_vtbl[78] = (void*)ctx_IAGetInputLayout;
    g_ctx_vtbl[79] = (void*)ctx_IAGetVertexBuffers;
    g_ctx_vtbl[80] = (void*)ctx_IAGetIndexBuffer;
    g_ctx_vtbl[81] = (void*)ctx_GetNullViews;  /* GSGetConstantBuffers */
    g_ctx_vtbl[82] = (void*)ctx_GetNullShader; /* GSGetShader */
    g_ctx_vtbl[83] = (void*)ctx_IAGetPrimitiveTopology;
    g_ctx_vtbl[84] = (void*)ctx_GetNullViews; /* VSGetShaderResources */
    g_ctx_vtbl[85] = (void*)ctx_GetNullViews; /* VSGetSamplers */
    g_ctx_vtbl[87] = (void*)ctx_GetNullViews; /* GSGetShaderResources */
    g_ctx_vtbl[88] = (void*)ctx_GetNullViews; /* GSGetSamplers */
    g_ctx_vtbl[89] = (void*)ctx_OMGetRenderTargets;
    g_ctx_vtbl[91] = (void*)ctx_OMGetBlendState;
    g_ctx_vtbl[92] = (void*)ctx_OMGetDepthStencilState;
    g_ctx_vtbl[94] = (void*)ctx_RSGetState;
    g_ctx_vtbl[95] = (void*)ctx_RSGetViewports;
    g_ctx_vtbl[96] = (void*)ctx_RSGetScissorRects;
    g_ctx_vtbl[97] = (void*)ctx_GetNullViews;   /* HSGetShaderResources */
    g_ctx_vtbl[98] = (void*)ctx_GetNullShader;  /* HSGetShader */
    g_ctx_vtbl[99] = (void*)ctx_GetNullViews;   /* HSGetSamplers */
    g_ctx_vtbl[100] = (void*)ctx_GetNullViews;  /* HSGetConstantBuffers */
    g_ctx_vtbl[101] = (void*)ctx_GetNullViews;  /* DSGetShaderResources */
    g_ctx_vtbl[102] = (void*)ctx_GetNullShader; /* DSGetShader */
    g_ctx_vtbl[103] = (void*)ctx_GetNullViews;  /* DSGetSamplers */
    g_ctx_vtbl[104] = (void*)ctx_GetNullViews;  /* DSGetConstantBuffers */
    g_ctx_vtbl[105] = (void*)ctx_GetNullViews;  /* CSGetShaderResources */
    g_ctx_vtbl[106] = (void*)ctx_GetNullViews;  /* CSGetUnorderedAccessViews */
    g_ctx_vtbl[107] = (void*)ctx_GetNullShader; /* CSGetShader */
    g_ctx_vtbl[108] = (void*)ctx_GetNullViews;  /* CSGetSamplers */
    g_ctx_vtbl[109] = (void*)ctx_GetNullViews;  /* CSGetConstantBuffers */
    g_ctx_vtbl[110] = (void*)ctx_ClearState;
    g_ctx_vtbl[111] = (void*)ctx_Flush;
    g_ctx_vtbl[112] = (void*)ctx_GetType;
    g_ctx_vtbl[113] = (void*)ctx_GetContextFlags;
    g_ctx_vtbl[116] = (void*)ctx_UpdateSubresource; /* UpdateSubresource1 */
    g_ctx_vtbl[119] = (void*)ctx_VSSetConstantBuffers1;
    g_ctx_vtbl[123] = (void*)ctx_PSSetConstantBuffers1;
}

static ID3D11ContextImpl* ctx_alloc(void)
{
    ctx_init_vtbl_once();
    ID3D11ContextImpl* c = (ID3D11ContextImpl*)dx_heap_alloc(sizeof(*c));
    if (!c)
        return NULL;
    dx_memzero(c, sizeof(*c));
    c->lpVtbl = g_ctx_vtbl;
    c->refcount = 1;
    c->current_sample_mask = 0xFFFFFFFFu;
    for (int i = 0; i < 4; ++i)
        c->current_blend_factor[i] = 1.0f;
    return c;
}

/* ---------------------------------------------------------------- *
 * ID3D11Device                                                     *
 *                                                                  *
 * 43-method vtable. We implement:                                  *
 *   3   CreateBuffer                                               *
 *   5   CreateTexture2D                                            *
 *   9   CreateRenderTargetView                                     *
 *   29  CheckFormatSupport                                         *
 *   30  CheckMultisampleQualityLevels                              *
 *   33  CheckFeatureSupport                                        *
 *   37  GetFeatureLevel                                            *
 *   40  GetImmediateContext                                        *
 * Everything else returns E_NOTIMPL/0.                             *
 * ---------------------------------------------------------------- */

#define DEV_VTBL_SLOTS 51

struct ID3D11DeviceImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    ID3D11ContextImpl* immediate;
    UINT feature_level;
    void* d3d12_device;
    void* d3d12_queue0;
    UINT d3d12_num_queues;
    UINT d3d12_node_mask;
    UINT d3d12_flags;
};

/* ---------------------------------------------------------------- *
 * D3D11-side IDXGIDevice / IDXGIAdapter / IDXGIFactory bridge      *
 * Allows standard D3D11 engines (SparkEngine, Unity, SDL2, Godot)  *
 * that call device->QueryInterface(IID_IDXGIDevice) -> GetAdapter  *
 * -> GetParent(IID_IDXGIFactory) -> CreateSwapChain / ForHwnd to   *
 * receive a real D3D11SwapChainImpl wired to both Vulkan & SW.     *
 * ---------------------------------------------------------------- */

typedef struct D11DxgiObj
{
    void* const* lpVtbl;
    ULONG refcount;
    ID3D11DeviceImpl* dev;
} D11DxgiObj;

static void* g_d11_dxgi_dev_vtbl[16];
static void* g_d11_dxgi_ad_vtbl[18];
static void* g_d11_dxgi_fac_vtbl[28];
static void* g_d11_on12_vtbl[8];

static D11DxgiObj* d11_dxgi_fac_alloc(ID3D11DeviceImpl* dev);
static D11DxgiObj* d11_dxgi_ad_alloc(ID3D11DeviceImpl* dev);
static ULONG dev_AddRef(ID3D11DeviceImpl* self);
static ULONG dev_Release(ID3D11DeviceImpl* self);

static ULONG d11_dxgi_AddRef(D11DxgiObj* self)
{
    return ++self->refcount;
}
static ULONG d11_dxgi_Release(D11DxgiObj* self)
{
    if (--self->refcount == 0)
    {
        if (self->dev)
            dev_Release(self->dev);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static D11_COLD HRESULT d11_dxgi_fac_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory) || dx_guid_eq(riid, &kIID_IDXGIFactory1) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory2) || dx_guid_eq(riid, &kIID_IDXGIFactory3) ||
        dx_guid_eq(riid, &kIID_IDXGIFactory4))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static HRESULT d11_dxgi_fac_EnumAdapters(D11DxgiObj* self, UINT idx, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (idx != 0)
        return DXGI_ERROR_NOT_FOUND;
    *out = d11_dxgi_ad_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static HRESULT d11_dxgi_fac_CreateSwapChain(D11DxgiObj* self, void* device, const void* desc, void** out)
{
    (void)self;
    (void)device;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    UINT w = 0, h = 0;
    HWND hwnd = NULL;
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        w = *(const UINT*)(d + 0);
        h = *(const UINT*)(d + 4);
        hwnd = *(const HWND*)(d + 48);
    }
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(hwnd, w, h);
    if (!sc)
        return DX_E_OUTOFMEMORY;
    *out = sc;
    return DX_S_OK;
}
static HRESULT d11_dxgi_fac_CreateSwapChainForHwnd(D11DxgiObj* self, void* device, HWND hwnd, const void* desc,
                                                   const void* fsdesc, void* restrict_output, void** out)
{
    (void)self;
    (void)device;
    (void)fsdesc;
    (void)restrict_output;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    UINT w = 0, h = 0;
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        w = *(const UINT*)(d + 0);
        h = *(const UINT*)(d + 4);
    }
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(hwnd, w, h);
    if (!sc)
        return DX_E_OUTOFMEMORY;
    *out = sc;
    return DX_S_OK;
}
static BOOL d11_dxgi_fac_IsCurrent(D11DxgiObj* self)
{
    (void)self;
    return 1;
}
static BOOL d11_dxgi_fac_IsStereo(D11DxgiObj* self)
{
    (void)self;
    return 0;
}
static UINT d11_dxgi_fac_GetCreationFlags(D11DxgiObj* self)
{
    (void)self;
    return 0;
}
static HRESULT d11_dxgi_fac_EnumAdapterByLuid(D11DxgiObj* self, UINT64 luid, REFIID riid, void** out)
{
    (void)luid;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = d11_dxgi_ad_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static HRESULT d11_dxgi_fac_EnumWarpAdapter(D11DxgiObj* self, REFIID riid, void** out)
{
    return d11_dxgi_fac_EnumAdapterByLuid(self, 0, riid, out);
}
static D11_COLD HRESULT d11_dxgi_ad_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIAdapter) || dx_guid_eq(riid, &kIID_IDXGIAdapter1) ||
        dx_guid_eq(riid, &kIID_IDXGIAdapter2) || dx_guid_eq(riid, &kIID_IDXGIAdapter3))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static HRESULT d11_dxgi_ad_GetParent(D11DxgiObj* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = d11_dxgi_fac_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static HRESULT d11_dxgi_ad_GetDesc(D11DxgiObj* self, void* desc)
{
    (void)self;
    if (!desc)
        return DX_E_POINTER;
    BYTE* d = (BYTE*)desc;
    dx_memzero(d, 304);
    static const WORD kName[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'S', 'o', 'f', 't', 'w',
                                 'a', 'r', 'e', ' ', 'A', 'd', 'a', 'p', 't', 'e', 'r', 0};
    WORD* dst = (WORD*)d;
    for (UINT i = 0; i < (sizeof(kName) / sizeof(kName[0])); ++i)
        dst[i] = kName[i];
    *(UINT*)(d + 256) = 0x1414;
    *(UINT*)(d + 260) = 0xD0E5;
    *(SIZE_T*)(d + 272) = 256u << 20;
    *(SIZE_T*)(d + 288) = 512u << 20;
    *(UINT*)(d + 296) = 0xD0E50001;
    return DX_S_OK;
}
/* DXGI_ADAPTER_DESC1::Flags: 0 = hardware adapter (the GPU path); apps often skip SOFTWARE adapters. */
#define DXGI_ADAPTER_FLAG_NONE_C 0u

/* DXGI_ADAPTER_DESC1 = DXGI_ADAPTER_DESC (304 B) + UINT Flags @304 = 312 B. */
static HRESULT d11_dxgi_ad_GetDesc1(D11DxgiObj* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    dx_memzero(desc, 312);
    d11_dxgi_ad_GetDesc(self, desc);
    *(UINT*)((BYTE*)desc + 304) = DXGI_ADAPTER_FLAG_NONE_C;
    return DX_S_OK;
}
static HRESULT d11_dxgi_ad_GetDesc2(D11DxgiObj* self, void* desc)
{
    if (!desc)
        return DX_E_POINTER;
    dx_memzero(desc, 320);
    HRESULT hr = d11_dxgi_ad_GetDesc(self, desc);
    *(UINT*)((BYTE*)desc + 304) = DXGI_ADAPTER_FLAG_NONE_C;
    return hr;
}
static HRESULT d11_dxgi_ad_QueryVideoMemoryInfo(D11DxgiObj* self, UINT node_idx, UINT seg_group, void* info)
{
    (void)self;
    (void)node_idx;
    (void)seg_group;
    if (!info)
        return DX_E_POINTER;
    BYTE* p = (BYTE*)info;
    *(UINT64*)(p + 0) = (UINT64)(256u << 20);
    *(UINT64*)(p + 8) = (UINT64)(16u << 20);
    *(UINT64*)(p + 16) = (UINT64)(128u << 20);
    *(UINT64*)(p + 24) = 0;
    return DX_S_OK;
}
static D11_COLD HRESULT d11_dxgi_dev_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_ID3D11Device) && self->dev)
    {
        dev_AddRef(self->dev);
        *out = self->dev;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDXGIObject) ||
        dx_guid_eq(riid, &kIID_IDXGIDevice) || dx_guid_eq(riid, &kIID_IDXGIDevice1) ||
        dx_guid_eq(riid, &kIID_IDXGIDevice2) || dx_guid_eq(riid, &kIID_IDXGIDevice3))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static D11_COLD HRESULT d11_dxgi_dev_GetParent(D11DxgiObj* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = d11_dxgi_ad_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static D11_COLD HRESULT d11_dxgi_dev_GetAdapter(D11DxgiObj* self, void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = d11_dxgi_ad_alloc(self->dev);
    return *out ? DX_S_OK : DX_E_OUTOFMEMORY;
}
static D11_COLD HRESULT d11_on12_QI(D11DxgiObj* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_ID3D11Device) && self->dev)
    {
        dev_AddRef(self->dev);
        *out = self->dev;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11On12Device))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static D11_COLD HRESULT d11_on12_CreateWrappedResource(D11DxgiObj* self, void* res12, const void* flags11,
                                                       UINT in_state, UINT out_state, REFIID riid, void** out)
{
    (void)self;
    (void)flags11;
    (void)in_state;
    (void)out_state;
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!res12)
        return DX_E_INVALIDARG;
    DxBackBuffer* bb = d3d11_bb_create(NULL, 64, 64);
    if (!bb)
        return DX_E_OUTOFMEMORY;
    ID3D11Texture2DImpl* t = tex_wrap(bb, /*owns_bb=*/1);
    if (!t)
    {
        d3d11_bb_destroy(bb);
        return DX_E_OUTOFMEMORY;
    }
    *out = t;
    return DX_S_OK;
}
static void d11_on12_TransitionWrappedResources(D11DxgiObj* self, void* const* resources, UINT num_resources)
{
    (void)self;
    (void)resources;
    (void)num_resources;
}
static D11_COLD void d11_dxgi_init_vtbls_once(void)
{
    static int inited = 0;
    if (inited)
        return;
    inited = 1;
    for (int i = 0; i < 8; ++i)
        g_d11_on12_vtbl[i] = DX_HSTUB;
    g_d11_on12_vtbl[0] = (void*)d11_on12_QI;
    g_d11_on12_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_on12_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_on12_vtbl[3] = (void*)d11_on12_CreateWrappedResource;
    g_d11_on12_vtbl[4] = (void*)d11_on12_TransitionWrappedResources;
    g_d11_on12_vtbl[5] = (void*)d11_on12_TransitionWrappedResources;
    for (int i = 0; i < 16; ++i)
        g_d11_dxgi_dev_vtbl[i] = DX_HSTUB;
    g_d11_dxgi_dev_vtbl[0] = (void*)d11_dxgi_dev_QI;
    g_d11_dxgi_dev_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_dxgi_dev_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_dxgi_dev_vtbl[6] = (void*)d11_dxgi_dev_GetParent; /* IDXGIObject::GetParent(riid, out) */
    g_d11_dxgi_dev_vtbl[7] = (void*)d11_dxgi_dev_GetAdapter;

    for (int i = 0; i < 18; ++i)
        g_d11_dxgi_ad_vtbl[i] = DX_HSTUB;
    g_d11_dxgi_ad_vtbl[0] = (void*)d11_dxgi_ad_QI;
    g_d11_dxgi_ad_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_dxgi_ad_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_dxgi_ad_vtbl[6] = (void*)d11_dxgi_ad_GetParent;
    g_d11_dxgi_ad_vtbl[8] = (void*)d11_dxgi_ad_GetDesc;
    g_d11_dxgi_ad_vtbl[10] = (void*)d11_dxgi_ad_GetDesc1;
    g_d11_dxgi_ad_vtbl[11] = (void*)d11_dxgi_ad_GetDesc2;
    g_d11_dxgi_ad_vtbl[13] = DX_VSTUB;
    g_d11_dxgi_ad_vtbl[14] = (void*)d11_dxgi_ad_QueryVideoMemoryInfo;
    g_d11_dxgi_ad_vtbl[17] = DX_VSTUB;

    for (int i = 0; i < 28; ++i)
        g_d11_dxgi_fac_vtbl[i] = DX_HSTUB;
    g_d11_dxgi_fac_vtbl[0] = (void*)d11_dxgi_fac_QI;
    g_d11_dxgi_fac_vtbl[1] = (void*)d11_dxgi_AddRef;
    g_d11_dxgi_fac_vtbl[2] = (void*)d11_dxgi_Release;
    g_d11_dxgi_fac_vtbl[7] = (void*)d11_dxgi_fac_EnumAdapters;
    g_d11_dxgi_fac_vtbl[10] = (void*)d11_dxgi_fac_CreateSwapChain;
    g_d11_dxgi_fac_vtbl[12] = (void*)d11_dxgi_fac_EnumAdapters;
    g_d11_dxgi_fac_vtbl[13] = (void*)d11_dxgi_fac_IsCurrent;
    g_d11_dxgi_fac_vtbl[14] = (void*)d11_dxgi_fac_IsStereo;
    g_d11_dxgi_fac_vtbl[15] = (void*)d11_dxgi_fac_CreateSwapChainForHwnd;
    g_d11_dxgi_fac_vtbl[25] = (void*)d11_dxgi_fac_GetCreationFlags;
    g_d11_dxgi_fac_vtbl[26] = (void*)d11_dxgi_fac_EnumAdapterByLuid;
    g_d11_dxgi_fac_vtbl[27] = (void*)d11_dxgi_fac_EnumWarpAdapter;
}
static D11DxgiObj* d11_dxgi_alloc_with_vtbl(void* const* vtbl, ID3D11DeviceImpl* dev)
{
    d11_dxgi_init_vtbls_once();
    D11DxgiObj* o = (D11DxgiObj*)dx_heap_alloc(sizeof(*o));
    if (!o)
        return NULL;
    o->lpVtbl = vtbl;
    o->refcount = 1;
    o->dev = dev;
    if (dev)
        dev_AddRef(dev);
    return o;
}
static D11DxgiObj* d11_dxgi_dev_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_dxgi_dev_vtbl, dev);
}
static D11DxgiObj* d11_dxgi_ad_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_dxgi_ad_vtbl, dev);
}
static D11DxgiObj* d11_dxgi_fac_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_dxgi_fac_vtbl, dev);
}
static D11DxgiObj* d11_on12_alloc(ID3D11DeviceImpl* dev)
{
    return d11_dxgi_alloc_with_vtbl(g_d11_on12_vtbl, dev);
}

static D11_COLD HRESULT dev_QueryInterface(ID3D11DeviceImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3D11Device) ||
        dx_guid_eq(riid, &kIID_ID3D11Device1))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    if (self->d3d12_device && dx_guid_eq(riid, &kIID_ID3D11On12Device))
    {
        D11DxgiObj* o = d11_on12_alloc(self);
        if (!o)
        {
            *out = NULL;
            return DX_E_OUTOFMEMORY;
        }
        *out = o;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IDXGIDevice) || dx_guid_eq(riid, &kIID_IDXGIDevice1) ||
        dx_guid_eq(riid, &kIID_IDXGIDevice2) || dx_guid_eq(riid, &kIID_IDXGIDevice3) ||
        dx_guid_eq(riid, &kIID_IDXGIObject))
    {
        D11DxgiObj* d = d11_dxgi_dev_alloc(self);
        if (!d)
        {
            *out = NULL;
            return DX_E_OUTOFMEMORY;
        }
        *out = d;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dev_AddRef(ID3D11DeviceImpl* self)
{
    return ++self->refcount;
}
static ULONG dev_Release(ID3D11DeviceImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->immediate)
            ctx_Release(self->immediate);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

/* CreateBuffer(desc, initial, ppBuffer) — slot 3.
 * D3D11_BUFFER_DESC: ByteWidth(0), Usage(4), BindFlags(8),
 * CPUAccessFlags(12), MiscFlags(16), StructureByteStride(20).
 * D3D11_SUBRESOURCE_DATA: pSysMem(0), SysMemPitch(8), SysMemSlicePitch(12). */
static HRESULT dev_CreateBuffer(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const BYTE* d = (const BYTE*)desc;
    UINT bytes = *(const UINT*)(d + 0);
    UINT bind_flags = *(const UINT*)(d + 8);
    UINT cpu_access = *(const UINT*)(d + 12);
    if (bytes == 0)
        return DX_E_INVALIDARG;
    const void* initial = NULL;
    if (init)
        initial = *(const void* const*)init; /* SUBRESOURCE_DATA::pSysMem */
    ID3D11BufferImpl* b = buf_alloc(bytes, bind_flags, cpu_access, initial);
    if (!b)
        return DX_E_OUTOFMEMORY;
    *out = b;
    return DX_S_OK;
}

/* CreateInputLayout(descs, n, vsBytecode, vsBytecodeLen, ppLayout) — slot 11.
 * v0 ignores the VS bytecode and only inspects the element descs to
 * pull POSITION + (optional) COLOR offsets. */
static HRESULT dev_CreateInputLayout(ID3D11DeviceImpl* self, const void* descs, UINT n, const void* vs, SIZE_T vs_len,
                                     void** out)
{
    (void)self;
    (void)vs;
    (void)vs_len;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    ID3D11InputLayoutImpl* il = il_alloc_from_desc(descs, n);
    if (!il)
        return DX_E_OUTOFMEMORY;
    *out = il;
    return DX_S_OK;
}

/* CreateVertexShader(byteCode, byteCodeLen, classLinkage, ppVS) — slot 12. */
static D11_COLD HRESULT dev_CreateVertexShader(ID3D11DeviceImpl* self, const void* code, SIZE_T code_len, void* linkage,
                                               void** out)
{
    (void)self;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    ID3D11ShaderImpl* s = shader_alloc(0, code, code_len);
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

/* CreatePixelShader(byteCode, byteCodeLen, classLinkage, ppPS) — slot 15. */
static D11_COLD HRESULT dev_CreatePixelShader(ID3D11DeviceImpl* self, const void* code, SIZE_T code_len, void* linkage,
                                              void** out)
{
    (void)self;
    (void)linkage;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    ID3D11ShaderImpl* s = shader_alloc(1, code, code_len);
    if (!s)
        return DX_E_OUTOFMEMORY;
    *out = s;
    return DX_S_OK;
}

/* Pipeline state object factories — slots 20 / 21 / 22 / 23. */
static D11_COLD HRESULT dev_CreateBlendState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(1);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        s->blend_enable = (*(const BOOL*)(d + 8)) ? 1 : 0;
        UINT sb = *(const UINT*)(d + 12);
        UINT db = *(const UINT*)(d + 16);
        UINT bop = *(const UINT*)(d + 20);
        UINT sba = *(const UINT*)(d + 24);
        UINT dba = *(const UINT*)(d + 28);
        UINT bopa = *(const UINT*)(d + 32);
        if (sb)
            s->src_blend = sb;
        if (db)
            s->dst_blend = db;
        if (bop)
            s->blend_op = bop;
        if (sba)
            s->src_blend_alpha = sba;
        if (dba)
            s->dst_blend_alpha = dba;
        if (bopa)
            s->blend_op_alpha = bopa;
        s->rt_write_mask = d[36]; /* 0 is a real mask: no color writes */
    }
    *out = s;
    return DX_S_OK;
}
static D11_COLD HRESULT dev_CreateDepthStencilState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(2);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        s->depth_enable = (*(const BOOL*)(d + 0)) ? 1 : 0;
        s->depth_write = (*(const UINT*)(d + 4)) ? 1 : 0;
        UINT df = *(const UINT*)(d + 8);
        if (df >= DXR_CMP_NEVER && df <= DXR_CMP_ALWAYS)
            s->depth_func = df;
        s->stencil_enable = (*(const BOOL*)(d + 12)) ? 1 : 0;
        s->stencil_read_mask = d[16];
        s->stencil_write_mask = d[17];
        UINT ff = *(const UINT*)(d + 20);
        UINT fdf = *(const UINT*)(d + 24);
        UINT fp = *(const UINT*)(d + 28);
        UINT ffn = *(const UINT*)(d + 32);
        UINT bf = *(const UINT*)(d + 36);
        UINT bdf = *(const UINT*)(d + 40);
        UINT bp = *(const UINT*)(d + 44);
        UINT bfn = *(const UINT*)(d + 48);
        if (ff >= DXR_STENCIL_OP_KEEP && ff <= DXR_STENCIL_OP_DECR)
            s->front_fail_op = ff;
        if (fdf >= DXR_STENCIL_OP_KEEP && fdf <= DXR_STENCIL_OP_DECR)
            s->front_depth_fail_op = fdf;
        if (fp >= DXR_STENCIL_OP_KEEP && fp <= DXR_STENCIL_OP_DECR)
            s->front_pass_op = fp;
        if (ffn >= DXR_CMP_NEVER && ffn <= DXR_CMP_ALWAYS)
            s->front_func = ffn;
        if (bf >= DXR_STENCIL_OP_KEEP && bf <= DXR_STENCIL_OP_DECR)
            s->back_fail_op = bf;
        if (bdf >= DXR_STENCIL_OP_KEEP && bdf <= DXR_STENCIL_OP_DECR)
            s->back_depth_fail_op = bdf;
        if (bp >= DXR_STENCIL_OP_KEEP && bp <= DXR_STENCIL_OP_DECR)
            s->back_pass_op = bp;
        if (bfn >= DXR_CMP_NEVER && bfn <= DXR_CMP_ALWAYS)
            s->back_func = bfn;
    }
    *out = s;
    return DX_S_OK;
}
static D11_COLD HRESULT dev_CreateRasterizerState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(0);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        UINT cm = *(const UINT*)(d + 4); /* D3D11_CULL_MODE: 1=NONE, 2=FRONT, 3=BACK */
        BOOL front_ccw = (*(const BOOL*)(d + 8)) ? 1 : 0;
        s->front_ccw = front_ccw;
        s->scissor_enable = (*(const BOOL*)(d + 28)) ? 1 : 0;
        if (cm == 3u)
            s->cull_mode = front_ccw ? 2u : 1u;
        else if (cm == 2u)
            s->cull_mode = front_ccw ? 1u : 2u;
        else
            s->cull_mode = 0u;
    }
    *out = s;
    return DX_S_OK;
}
static D11_COLD HRESULT dev_CreateSamplerState(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    ID3D11StateImpl* s = state_alloc(3);
    if (!s)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        UINT filt = *(const UINT*)(d + 0);
        UINT au = *(const UINT*)(d + 4);
        UINT av = *(const UINT*)(d + 8);
        s->samp_filter = (filt & 0x14u) ? DXBC_FILTER_BILINEAR : DXBC_FILTER_NEAREST;
        if (au >= DXBC_ADDR_WRAP && au <= DXBC_ADDR_CLAMP)
            s->samp_addr_u = au;
        if (av >= DXBC_ADDR_WRAP && av <= DXBC_ADDR_CLAMP)
            s->samp_addr_v = av;
    }
    *out = s;
    return DX_S_OK;
}

/* D3D11_REQ_TEXTURE2D_U_OR_V_DIMENSION */
#define D11_MAX_TEXTURE_DIM 16384u

/* Shared by the three CreateTexture calls. The texture has the size, format and
 * level count of the descriptor, or it is not created.
 * GAP: only R8G8B8A8 and B8G8R8A8/X8 uploads reach the rasteriser. An upload in
 * any other format is kept for Map and the copies but samples as black, also
 * where it replaces part of a rendered picture; what is written through a Map
 * without DISCARD leaves the old picture for samplers. Any draw into such a
 * texture, even one that hits no pixel, makes a later Map return the picture
 * alone -- revisit with a conversion from `raw` to `bb`. */
static D11_COLD HRESULT d11_create_texture(UINT w, UINT h, UINT depth, UINT mips, UINT array_size, UINT format,
                                           const void* init, void** out)
{
    UINT block = 1u;
    const UINT unit = d11_format_unit(format, &block);
    if (w == 0)
        w = 1;
    if (h == 0)
        h = 1;
    if (array_size == 0)
        array_size = 1;
    if (w > D11_MAX_TEXTURE_DIM || h > D11_MAX_TEXTURE_DIM || depth > D11_MAX_TEXTURE_DIM || array_size > 2048u ||
        unit == 0u)
        return DX_E_INVALIDARG;
    UINT full_chain = 1u;
    for (UINT edge = (w > h ? w : h) | depth; edge > 1u; edge >>= 1)
        ++full_chain;
    if (mips > full_chain)
        return DX_E_INVALIDARG;
    DxBackBuffer* bb = d3d11_bb_create(NULL, w, h);
    if (!bb)
        return DX_E_OUTOFMEMORY;
    ID3D11Texture2DImpl* t = tex_wrap(bb, /*owns_bb=*/1);
    if (!t)
    {
        d3d11_bb_destroy(bb);
        return DX_E_OUTOFMEMORY;
    }
    if (format != 0)
        t->format = format;
    t->mip_levels = mips ? mips : full_chain;
    t->array_size = array_size;
    t->depth = depth ? depth : 1u;
    if (!d11_format_in_bb(format))
    {
        /* Rows rounded up to whole DWORDs, the unit d3d11_bb_create counts in. */
        const UINT row_bytes = (w + block - 1u) / block * unit;
        t->raw = d3d11_bb_create(NULL, (row_bytes + 3u) / 4u, (h + block - 1u) / block);
        if (!t->raw)
        {
            tx_Release(t);
            return DX_E_OUTOFMEMORY;
        }
    }
    /* D3D11_SUBRESOURCE_DATA per subresource; the first one is level 0. */
    const void* const pixels = init ? *(const void* const*)init : NULL;
    if (pixels)
        ctx_UpdateSubresource(NULL, t, 0, NULL, pixels, *(const UINT*)((const BYTE*)init + 8), 0);
    *out = t;
    return DX_S_OK;
}

/* CreateTexture2D(desc, initial, ppTexture) — slot 5. */
static D11_COLD HRESULT dev_CreateTexture2D(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const UINT* d = (const UINT*)desc; /* Width, Height, MipLevels, ArraySize, Format */
    return d11_create_texture(d[0], d[1], 1, d[2], d[3], d[4], init, out);
}

/* CreateRenderTargetView(resource, desc, ppRTV) — slot 9. */
static D11_COLD HRESULT dev_CreateRenderTargetView(ID3D11DeviceImpl* self, void* resource, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)resource;
    if (t->lpVtbl == &g_tx_vtbl)
    {
        ID3D11RTVImpl* r = rtv_alloc(t);
        if (!r)
            return DX_E_OUTOFMEMORY;
        *out = r;
        return DX_S_OK;
    }
    /* Cross-DLL swap-chain back buffer from dxgi.dll::SwapChain::GetBuffer. */
    DxTex2DBridge* br = (DxTex2DBridge*)resource;
    if (br->magic == DX_TEX2D_BRIDGE_MAGIC && br->bb && br->bb->magic == DX_BB_MAGIC)
    {
        ID3D11Texture2DImpl* wrapped = tex_wrap_bridge(br);
        if (!wrapped)
            return DX_E_OUTOFMEMORY;
        ID3D11RTVImpl* r = rtv_alloc(wrapped);
        tx_Release(wrapped); /* rtv_alloc AddRef'd wrapped */
        if (!r)
            return DX_E_OUTOFMEMORY;
        *out = r;
        return DX_S_OK;
    }
    return DX_E_INVALIDARG;
}

/* ---------------------------------------------------------------- *
 * Generic IUnknown-only opaque object — backs every "minor"        *
 * d3d11 COM type whose v0 implementation only needs working         *
 * refcounting + QueryInterface (DeviceChild / ClassLinkage /        *
 * Query / Predicate / Counter / DeferredContext / SharedResource). *
 * Heap-allocated; refcount starts at 1; Release frees at zero.     *
 * ---------------------------------------------------------------- */

typedef struct
{
    void* const* lpVtbl;
    ULONG refcount;
} D11GenericIUnk;

static HRESULT g_iunk_QueryInterface(D11GenericIUnk* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    ++self->refcount;
    *out = self;
    return DX_S_OK;
}
static ULONG g_iunk_AddRef(D11GenericIUnk* self)
{
    return ++self->refcount;
}
static ULONG g_iunk_Release(D11GenericIUnk* self)
{
    ULONG r = --self->refcount;
    if (r == 0)
        dx_heap_free(self);
    return r;
}

#define D11_GENERIC_VTBL_SLOTS 16
static void* g_iunk_vtbl[D11_GENERIC_VTBL_SLOTS];
static void g_iunk_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D11_GENERIC_VTBL_SLOTS; ++i)
        g_iunk_vtbl[i] = DX_HSTUB;
    g_iunk_vtbl[0] = (void*)g_iunk_QueryInterface;
    g_iunk_vtbl[1] = (void*)g_iunk_AddRef;
    g_iunk_vtbl[2] = (void*)g_iunk_Release;
}

static D11GenericIUnk* g_iunk_alloc(void)
{
    g_iunk_init_vtbl_once();
    D11GenericIUnk* p = (D11GenericIUnk*)dx_heap_alloc(sizeof(*p));
    if (!p)
        return NULL;
    dx_memzero(p, sizeof(*p));
    p->lpVtbl = g_iunk_vtbl;
    p->refcount = 1;
    return p;
}

/* CreateTexture1D(desc, initial, ppTexture) — slot 4.
 * DESC: { UINT Width(0); UINT MipLevels(4); UINT ArraySize(8); Format(12); ... }
 * v0 treats Texture1D as Texture2D with height=1, sharing the
 * tex_wrap COM object so SRV/UAV can attach to it identically. */
static D11_COLD HRESULT dev_CreateTexture1D(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const UINT* d = (const UINT*)desc;
    return d11_create_texture(d[0], 1, 1, d[1], d[2], d[3], init, out);
}

/* CreateTexture3D(desc, initial, ppTexture) — slot 6.
 * DESC: { UINT Width(0); UINT Height(4); UINT Depth(8); MipLevels(12); Format(16); ... }
 * GAP: only the first depth slice is stored, uploads to the others are dropped and
 * Map refuses a volume -- revisit when the rasteriser can sample one. */
static D11_COLD HRESULT dev_CreateTexture3D(ID3D11DeviceImpl* self, const void* desc, const void* init, void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!desc)
        return DX_E_INVALIDARG;
    const UINT* d = (const UINT*)desc;
    return d11_create_texture(d[0], d[1], d[2], d[3], 1, d[4], init, out);
}

/* CreateShaderResourceView / CreateUnorderedAccessView /
 * CreateDepthStencilView — slots 7, 8, 10.
 *
 * Each view type is a thin wrapper around a resource that the
 * pipeline can later bind via PSSetShaderResources / CSSetUAVs /
 * OMSetRenderTargets-with-DSV. v0 stores a refcounted IUnknown
 * with a pointer back to the source resource so the caller's
 * Release(view) → view->Release frees the wrapper without
 * accidentally freeing the resource (the SRV doesn't AddRef the
 * resource in v0 — same as how RTV is wired). The view doesn't
 * affect pixel paths today; the wrapper just lets callers reach
 * the end of their setup code. */
static D11_COLD HRESULT dev_CreateShaderResourceView(ID3D11DeviceImpl* self, void* resource, const void* desc,
                                                     void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)resource;
    if (t->lpVtbl == &g_tx_vtbl)
    {
        ID3D11SRVImpl* v = srv_alloc(t);
        if (!v)
            return DX_E_OUTOFMEMORY;
        *out = v;
        return DX_S_OK;
    }
    DxTex2DBridge* br = (DxTex2DBridge*)resource;
    if (br->magic == DX_TEX2D_BRIDGE_MAGIC && br->bb && br->bb->magic == DX_BB_MAGIC)
    {
        ID3D11Texture2DImpl* wrapped = tex_wrap_bridge(br);
        if (!wrapped)
            return DX_E_OUTOFMEMORY;
        ID3D11SRVImpl* v = srv_alloc(wrapped);
        tx_Release(wrapped);
        if (!v)
            return DX_E_OUTOFMEMORY;
        *out = v;
        return DX_S_OK;
    }
    ID3D11SRVImpl* v = srv_alloc(NULL);
    if (!v)
        return DX_E_OUTOFMEMORY;
    *out = v;
    return DX_S_OK;
}

static D11_COLD HRESULT dev_alloc_iunk_out(void** out)
{
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    D11GenericIUnk* v = g_iunk_alloc();
    if (!v)
        return DX_E_OUTOFMEMORY;
    *out = v;
    return DX_S_OK;
}

static D11_COLD HRESULT dev_CreateUnorderedAccessView(ID3D11DeviceImpl* self, void* resource, const void* desc,
                                                      void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_CreateDepthStencilView(ID3D11DeviceImpl* self, void* resource, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    if (!out)
        return DX_E_POINTER;
    *out = NULL;
    if (!resource)
        return DX_E_INVALIDARG;
    ID3D11Texture2DImpl* t = (ID3D11Texture2DImpl*)resource;
    if (t->lpVtbl == &g_tx_vtbl)
    {
        ID3D11DSVImpl* dv = dsv_alloc(t);
        if (!dv)
            return DX_E_OUTOFMEMORY;
        *out = dv;
        return DX_S_OK;
    }
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_CreateGenericShader(ID3D11DeviceImpl* self, const void* bytecode, UINT len, void* linkage,
                                                void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)linkage;
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_CreateGeometryShaderWithStreamOutput(ID3D11DeviceImpl* self, const void* bytecode, UINT len,
                                                                 const void* so_decls, UINT num_decls,
                                                                 const void* strides, UINT num_strides, UINT rasterized,
                                                                 void* linkage, void** out)
{
    (void)self;
    (void)bytecode;
    (void)len;
    (void)so_decls;
    (void)num_decls;
    (void)strides;
    (void)num_strides;
    (void)rasterized;
    (void)linkage;
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_CreateClassLinkage(ID3D11DeviceImpl* self, void** out)
{
    (void)self;
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_CreateGenericDescObj(ID3D11DeviceImpl* self, const void* desc, void** out)
{
    (void)self;
    (void)desc;
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_CreateDeferredContext(ID3D11DeviceImpl* self, UINT flags, void** out)
{
    (void)self;
    (void)flags;
    return dev_alloc_iunk_out(out);
}

static D11_COLD HRESULT dev_OpenSharedResource(ID3D11DeviceImpl* self, HANDLE shared, REFIID riid, void** out)
{
    (void)self;
    (void)shared;
    (void)riid;
    return dev_alloc_iunk_out(out);
}

/* CheckFormatSupport — slot 29. Report support for common color, SRGB,
 * HDR, compressed, depth-stencil, and vertex/index formats so engines
 * (SparkEngine, Unity, Godot) do not bail on format probes. */
static D11_COLD HRESULT dev_CheckFormatSupport(ID3D11DeviceImpl* self, UINT format, UINT* supp)
{
    (void)self;
    if (!supp)
        return DX_E_POINTER;
    switch (format)
    {
    case 87: /* B8G8R8A8_UNORM */
    case 91: /* B8G8R8A8_UNORM_SRGB */
    case 28: /* R8G8B8A8_UNORM */
    case 29: /* R8G8B8A8_UNORM_SRGB */
    case 10: /* R16G16B16A16_FLOAT */
    case 11: /* R16G16B16A16_UNORM */
    case 2:  /* R32G32B32A32_FLOAT */
    case 24: /* R10G10B10A2_UNORM */
    case 26: /* R11G11B10_FLOAT */
    case 41: /* R32_FLOAT */
    case 49: /* R8G8_UNORM */
    case 61: /* R8_UNORM */
        *supp = 0x1 | 0x2 | 0x20 | 0x100 | 0x1000 | 0x4000 | 0x8000 | 0x10000;
        return DX_S_OK;
    case 45: /* D24_UNORM_S8_UINT */
    case 40: /* D32_FLOAT */
    case 55: /* D16_UNORM */
    case 20: /* D32_FLOAT_S8X24_UINT */
    case 44: /* R24G8_TYPELESS */
    case 39: /* R32_TYPELESS */
        *supp = 0x20 | 0x1000 | 0x4000 | 0x10000;
        return DX_S_OK;
    case 6:  /* R32G32B32_FLOAT */
    case 16: /* R32G32_FLOAT */
    case 42: /* R32_UINT */
    case 57: /* R16_UINT */
        *supp = 0x1 | 0x4 | 0x8;
        return DX_S_OK;
    case 71: /* BC1_UNORM */
    case 72: /* BC1_UNORM_SRGB */
    case 74: /* BC2_UNORM */
    case 75: /* BC2_UNORM_SRGB */
    case 77: /* BC3_UNORM */
    case 78: /* BC3_UNORM_SRGB */
    case 98: /* BC7_UNORM */
    case 99: /* BC7_UNORM_SRGB */
        *supp = 0x20 | 0x100 | 0x1000 | 0x4000;
        return DX_S_OK;
    default:
        *supp = 0;
        return DX_S_OK;
    }
}

/* CheckMultisampleQualityLevels — slot 30. Count = 1, level = 0. */
static HRESULT dev_CheckMultisampleQualityLevels(ID3D11DeviceImpl* self, UINT fmt, UINT samples, UINT* levels)
{
    (void)self;
    (void)fmt;
    if (!levels)
        return DX_E_POINTER;
    *levels = (samples == 1) ? 1 : 0;
    return DX_S_OK;
}

/* CheckFeatureSupport — slot 33. Zero-fill the output and succeed
 * for any small request; many games gate features on what's
 * returned. */
static HRESULT dev_CheckFeatureSupport(ID3D11DeviceImpl* self, UINT feat, void* out, UINT n)
{
    (void)self;
    (void)feat;
    if (out && n > 0 && n < 4096)
        dx_memzero(out, n);
    return DX_S_OK;
}

/* GetFeatureLevel — slot 37. D3D_FEATURE_LEVEL_11_0 = 0xb000. */
static UINT dev_GetFeatureLevel(ID3D11DeviceImpl* self)
{
    return self ? self->feature_level : 0xb000;
}

/* GetImmediateContext — slot 40. Hands out the device's immediate
 * context, AddRef'd. */
static void dev_GetImmediateContext(ID3D11DeviceImpl* self, ID3D11ContextImpl** out)
{
    if (!out)
        return;
    if (self->immediate)
        ctx_AddRef(self->immediate);
    *out = self->immediate;
}

static void* g_dev_vtbl[DEV_VTBL_SLOTS];
static D11_COLD void dev_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DEV_VTBL_SLOTS; ++i)
        g_dev_vtbl[i] = DX_HSTUB;
    g_dev_vtbl[0] = (void*)dev_QueryInterface;
    g_dev_vtbl[1] = (void*)dev_AddRef;
    g_dev_vtbl[2] = (void*)dev_Release;
    g_dev_vtbl[3] = (void*)dev_CreateBuffer;
    g_dev_vtbl[4] = (void*)dev_CreateTexture1D;
    g_dev_vtbl[5] = (void*)dev_CreateTexture2D;
    g_dev_vtbl[6] = (void*)dev_CreateTexture3D;
    g_dev_vtbl[7] = (void*)dev_CreateShaderResourceView;
    g_dev_vtbl[8] = (void*)dev_CreateUnorderedAccessView;
    g_dev_vtbl[9] = (void*)dev_CreateRenderTargetView;
    g_dev_vtbl[10] = (void*)dev_CreateDepthStencilView;
    g_dev_vtbl[11] = (void*)dev_CreateInputLayout;
    g_dev_vtbl[12] = (void*)dev_CreateVertexShader;
    g_dev_vtbl[13] = (void*)dev_CreateGenericShader;
    g_dev_vtbl[14] = (void*)dev_CreateGeometryShaderWithStreamOutput;
    g_dev_vtbl[15] = (void*)dev_CreatePixelShader;
    g_dev_vtbl[16] = (void*)dev_CreateGenericShader;
    g_dev_vtbl[17] = (void*)dev_CreateGenericShader;
    g_dev_vtbl[18] = (void*)dev_CreateGenericShader;
    g_dev_vtbl[19] = (void*)dev_CreateClassLinkage;
    g_dev_vtbl[20] = (void*)dev_CreateBlendState;
    g_dev_vtbl[21] = (void*)dev_CreateDepthStencilState;
    g_dev_vtbl[22] = (void*)dev_CreateRasterizerState;
    g_dev_vtbl[23] = (void*)dev_CreateSamplerState;
    g_dev_vtbl[24] = (void*)dev_CreateGenericDescObj;
    g_dev_vtbl[25] = (void*)dev_CreateGenericDescObj;
    g_dev_vtbl[26] = (void*)dev_CreateGenericDescObj;
    g_dev_vtbl[27] = (void*)dev_CreateDeferredContext;
    g_dev_vtbl[28] = (void*)dev_OpenSharedResource;
    g_dev_vtbl[29] = (void*)dev_CheckFormatSupport;
    g_dev_vtbl[30] = (void*)dev_CheckMultisampleQualityLevels;
    g_dev_vtbl[33] = (void*)dev_CheckFeatureSupport;
    g_dev_vtbl[37] = (void*)dev_GetFeatureLevel;
    g_dev_vtbl[40] = (void*)dev_GetImmediateContext;
    /* ID3D11Device1 slots 43..50 (47..50 remain DX_HSTUB). */
    g_dev_vtbl[43] = (void*)dev_GetImmediateContext;   /* GetImmediateContext1 */
    g_dev_vtbl[44] = (void*)dev_CreateDeferredContext; /* CreateDeferredContext1 */
    g_dev_vtbl[45] = (void*)dev_CreateBlendState;      /* CreateBlendState1 */
    g_dev_vtbl[46] = (void*)dev_CreateRasterizerState; /* CreateRasterizerState1 */
}

static ID3D11DeviceImpl* dev_alloc(void)
{
    dev_init_vtbl_once();
    ID3D11DeviceImpl* d = (ID3D11DeviceImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_dev_vtbl;
    d->refcount = 1;
    d->feature_level = 0xb000;
    d->immediate = ctx_alloc();
    if (!d->immediate)
    {
        dx_heap_free(d);
        return NULL;
    }
    return d;
}

/* ---------------------------------------------------------------- *
 * Exported entry points                                            *
 * ---------------------------------------------------------------- */

__declspec(dllexport) D11_COLD HRESULT D3D11CreateDevice(void* adapter, INT driver_type, void* software, UINT flags,
                                                         const void* feature_levels, UINT num_feature_levels, UINT sdk,
                                                         void** device, UINT* obtained_fl, void** ctx)
{
    (void)adapter;
    (void)software;
    (void)flags;
    (void)feature_levels;
    (void)num_feature_levels;
    (void)sdk;
    dx_gfx_trace(1);
    /* D3D_DRIVER_TYPE: UNKNOWN=0, HARDWARE=1, REFERENCE=2, NULL=3,
     * SOFTWARE=4, WARP=5. The GPU-shaped types try the Vulkan back
     * end at swap-chain creation; explicit software rasterizers
     * (NULL / SOFTWARE / WARP) stay on dx_raster.h by contract. */
    g_d3d11_vk_allowed = (driver_type == 0 || driver_type == 1 || driver_type == 2);
    ID3D11DeviceImpl* d = dev_alloc();
    if (!d)
    {
        if (device)
            *device = NULL;
        if (ctx)
            *ctx = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (obtained_fl)
        *obtained_fl = d->feature_level;
    if (ctx)
    {
        if (d->immediate)
            ctx_AddRef(d->immediate);
        *ctx = d->immediate;
    }
    if (device)
        *device = d;
    else
        dev_Release(d);
    return DX_S_OK;
}

/* DXGI_SWAP_CHAIN_DESC offsets (see dxgi.c:fac_CreateSwapChain). */
__declspec(dllexport) HRESULT D3D11CreateDeviceAndSwapChain(void* adapter, INT driver_type, void* software, UINT flags,
                                                            const void* feature_levels, UINT num_feature_levels,
                                                            UINT sdk, const void* desc, void** swap_out,
                                                            void** device_out, UINT* obtained_fl, void** ctx_out)
{
    HRESULT hr = D3D11CreateDevice(adapter, driver_type, software, flags, feature_levels, num_feature_levels, sdk,
                                   device_out, obtained_fl, ctx_out);
    if (hr != DX_S_OK)
    {
        if (swap_out)
            *swap_out = NULL;
        return hr;
    }
    UINT w = 0, h = 0;
    HWND hwnd = NULL;
    if (desc)
    {
        const BYTE* d = (const BYTE*)desc;
        w = *(const UINT*)(d + 0);
        h = *(const UINT*)(d + 4);
        hwnd = *(const HWND*)(d + 48);
    }
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(hwnd, w, h);
    if (!sc)
    {
        /* tear down what we created */
        if (device_out && *device_out)
        {
            dev_Release((ID3D11DeviceImpl*)*device_out);
            *device_out = NULL;
        }
        if (ctx_out && *ctx_out)
        {
            ctx_Release((ID3D11ContextImpl*)*ctx_out);
            *ctx_out = NULL;
        }
        if (swap_out)
            *swap_out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (swap_out)
        *swap_out = sc;
    else
        d3d11sc_Release(sc);
    return DX_S_OK;
}

/* Non-Win32 introspection helper: read back an ID3D11Buffer's
 * last map_type. Returns 0 if the buffer is not currently mapped,
 * or 1..5 for the D3D11_MAP value of the last Map call. Returns
 * 0xFFFFFFFF if the pointer doesn't look like one of our buffers.
 * Used by the dx_demo to verify the dispatch picked the
 * WRITE_DISCARD vs WRITE_NO_OVERWRITE path. */
__declspec(dllexport) UINT DuetOS_D3D11_PeekBufferMapType(void* buffer)
{
    if (!buffer)
        return 0xFFFFFFFFu;
    ID3D11BufferImpl* b = (ID3D11BufferImpl*)buffer;
    if (b->lpVtbl != (void* const*)g_buf_vtbl)
        return 0xFFFFFFFFu;
    return b->last_map_type;
}

/* Non-Win32 introspection helper: which back end paints a swap
 * chain's buffer. 0 = software rasterizer (dx_raster.h), 1 = the
 * kernel Vulkan back end. Returns 0xFFFFFFFF when the pointer
 * isn't one of our swap chains. Used by d3d11_smoke to assert the
 * vk path actually engaged. */
__declspec(dllexport) UINT DuetOS_D3D11_PeekBackendKind(void* swapchain)
{
    if (!swapchain)
        return 0xFFFFFFFFu;
    D3D11SwapChainImpl* sc = (D3D11SwapChainImpl*)swapchain;
    if (sc->lpVtbl != &g_d3d11sc_vtbl)
        return 0xFFFFFFFFu;
    return (sc->bb && sc->bb == g_d3d11_vk_bb && g_d3d11_vk.active) ? 1u : 0u;
}

static D11_COLD int d11_is_supported_feature_level(UINT fl)
{
    switch (fl)
    {
    case 0xb100u: /* D3D_FEATURE_LEVEL_11_1 */
    case 0xb000u: /* D3D_FEATURE_LEVEL_11_0 */
    case 0xa100u: /* D3D_FEATURE_LEVEL_10_1 */
    case 0xa000u: /* D3D_FEATURE_LEVEL_10_0 */
    case 0x9300u: /* D3D_FEATURE_LEVEL_9_3 */
    case 0x9200u: /* D3D_FEATURE_LEVEL_9_2 */
    case 0x9100u: /* D3D_FEATURE_LEVEL_9_1 */
        return 1;
    default:
        return 0;
    }
}

/* D3D11On12CreateDevice — D3D11-on-12 interop factory. Validates the caller's
 * D3D12 device descriptor, optional command queues, and requested feature
 * levels, then creates a refcounted D3D11 software device + immediate context
 * bound to the caller's device descriptor (exposing IID_ID3D11On12Device). */
__declspec(dllexport) D11_COLD HRESULT D3D11On12CreateDevice(void* pDevice, UINT Flags, const UINT* pFeatureLevels,
                                                             UINT FeatureLevels, void* const* ppCommandQueues,
                                                             UINT NumQueues, UINT NodeMask, void** ppDevice,
                                                             void** ppImmediateContext, UINT* pChosenFeatureLevel)
{
    if (ppDevice)
        *ppDevice = NULL;
    if (ppImmediateContext)
        *ppImmediateContext = NULL;
    if (pChosenFeatureLevel)
        *pChosenFeatureLevel = 0u;

    if (!pDevice)
        return DX_E_INVALIDARG;
    if (NumQueues > 0u && (!ppCommandQueues || NumQueues > 64u))
        return DX_E_INVALIDARG;
    if (ppCommandQueues && NumQueues > 0u)
    {
        for (UINT i = 0u; i < NumQueues; ++i)
        {
            if (!ppCommandQueues[i])
                return DX_E_INVALIDARG;
        }
    }
    if (FeatureLevels > 0u && !pFeatureLevels)
        return DX_E_INVALIDARG;

    UINT chosen_fl = 0xb000u; /* D3D_FEATURE_LEVEL_11_0 default */
    if (pFeatureLevels && FeatureLevels > 0u)
    {
        int found = 0;
        for (UINT i = 0u; i < FeatureLevels; ++i)
        {
            if (d11_is_supported_feature_level(pFeatureLevels[i]))
            {
                chosen_fl = pFeatureLevels[i];
                found = 1;
                break;
            }
        }
        if (!found)
            return DX_E_INVALIDARG;
    }

    dx_gfx_trace(1);
    ID3D11DeviceImpl* d = dev_alloc();
    if (!d)
        return DX_E_OUTOFMEMORY;

    d->feature_level = chosen_fl;
    d->d3d12_device = pDevice;
    d->d3d12_flags = Flags;
    d->d3d12_node_mask = NodeMask;
    d->d3d12_num_queues = NumQueues;
    d->d3d12_queue0 = (ppCommandQueues && NumQueues > 0u) ? ppCommandQueues[0] : NULL;

    if (pChosenFeatureLevel)
        *pChosenFeatureLevel = chosen_fl;
    if (ppImmediateContext)
    {
        if (d->immediate)
            ctx_AddRef(d->immediate);
        *ppImmediateContext = d->immediate;
    }
    if (ppDevice)
        *ppDevice = d;
    else
        dev_Release(d);
    return DX_S_OK;
}

#if defined(__clang__) && !defined(DUETOS_D3D11_HOST_SHIM)
#pragma clang attribute pop
#endif
