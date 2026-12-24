/* Direct3D 9 fixed function on the shipping d3d9.c: the automatic depth buffer,
 * the stage 0 texture, near clipping, culling, blending, the pixel rule, and
 * what Clear leaves alone. Pixels are read from the device's back buffer. */
#include "dx_host_env.h"

#define __declspec(x)
#include "../../userland/libs/d3d9/d3d9.c"
#undef __declspec

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0;
}

#define SIDE 64u
#define RED 0xFFFF0000u
#define GREEN 0xFF00FF00u
#define BLUE 0xFF0000FFu
#define WHITE 0xFFFFFFFFu
#define BLACK 0xFF000000u

/* D3DPRESENT_PARAMETERS on x64: the window at 32, EnableAutoDepthStencil at 44. */
static D9DeviceImpl* device(int auto_depth)
{
    BYTE pp[64];
    const UINT side = SIDE;
    const BOOL depth = auto_depth;
    D9DeviceImpl* dev = NULL;
    memset(pp, 0, sizeof(pp));
    memcpy(pp + 0, &side, 4);
    memcpy(pp + 4, &side, 4);
    memcpy(pp + 44, &depth, 4);
    W2A_EXPECT(d9_CreateDevice(NULL, 0, 1, (HWND)(size_t)0x40, 0, pp, &dev) == DX_S_OK && dev);
    return dev;
}

static DWORD pixel(const D9DeviceImpl* dev, UINT x, UINT y)
{
    return ((const DWORD*)dev->bb->pixels)[y * dev->bb->width + x];
}

static UINT count_of(const D9DeviceImpl* dev, DWORD colour, UINT y0, UINT y1)
{
    UINT n = 0;
    for (UINT y = y0; y < y1; ++y)
    {
        for (UINT x = 0; x < SIDE; ++x)
            n += pixel(dev, x, y) == colour ? 1u : 0u;
    }
    return n;
}

static void expect_px(const char* what, const D9DeviceImpl* dev, UINT x, UINT y, DWORD want)
{
    const DWORD got = pixel(dev, x, y);
    if (got != want)
        printf("%s (%u, %u): got %08x, want %08x\n", what, x, y, (unsigned)got, (unsigned)want);
    W2A_EXPECT(got == want);
}

/* XYZRHW | DIFFUSE | TEX1, 28 bytes. */
typedef struct Vertex
{
    float x, y, z, rhw;
    DWORD argb;
    float u, v;
} Vertex;
#define FVF_SCREEN 0x144u

/* A clockwise rectangle in target pixels with the texture laid over it once. */
static void rect(D9DeviceImpl* dev, float x0, float y0, float x1, float y1, float z, DWORD argb)
{
    const Vertex v[6] = {{x0, y0, z, 1, argb, 0, 0}, {x1, y0, z, 1, argb, 1, 0}, {x1, y1, z, 1, argb, 1, 1},
                         {x0, y0, z, 1, argb, 0, 0}, {x1, y1, z, 1, argb, 1, 1}, {x0, y1, z, 1, argb, 0, 1}};
    W2A_EXPECT(d9d_SetFVF(dev, FVF_SCREEN) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 2, v, sizeof(Vertex)) == DX_S_OK);
}
static void cover(D9DeviceImpl* dev, float z, DWORD argb)
{
    rect(dev, 0, 0, (float)SIDE, (float)SIDE, z, argb);
}

static void check_depth(void)
{
    D9DeviceImpl* dev = device(1);
    DWORD state = 0;
    W2A_EXPECT(d9d_GetRenderState(dev, 7, &state) == DX_S_OK && state == 1u);  /* D3DRS_ZENABLE */
    W2A_EXPECT(d9d_GetRenderState(dev, 23, &state) == DX_S_OK && state == 4u); /* ZFUNC = LESSEQUAL */
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);
    cover(dev, 0.2f, RED);
    cover(dev, 0.8f, BLUE);
    expect_px("far over near", dev, 20, 20, RED);
    cover(dev, 0.2f, GREEN);
    expect_px("equal depth passes LESSEQUAL", dev, 20, 20, GREEN);

    /* Clear of the target alone keeps the depth, and the other way round. */
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK);
    cover(dev, 0.8f, BLUE);
    expect_px("depth survives a target clear", dev, 20, 20, BLACK);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 2, WHITE, 0.5f, 0) == DX_S_OK);
    expect_px("target survives a depth clear", dev, 20, 20, BLACK);
    cover(dev, 0.6f, BLUE);
    expect_px("behind the cleared depth", dev, 20, 20, BLACK);
    cover(dev, 0.4f, BLUE);
    expect_px("in front of the cleared depth", dev, 20, 20, BLUE);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 0, WHITE, 0.0f, 0) == DX_S_OK);
    expect_px("clear of nothing", dev, 20, 20, BLUE);

    /* D3DRS_ZWRITEENABLE off: tested, not stored. */
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);
    W2A_EXPECT(d9d_SetRenderState(dev, 14, 0) == DX_S_OK);
    cover(dev, 0.2f, RED);
    cover(dev, 0.8f, BLUE);
    expect_px("no depth write", dev, 20, 20, BLUE);
    W2A_EXPECT(d9d_SetRenderState(dev, 14, 1) == DX_S_OK);

    /* D3DRS_ZFUNC = GREATER, then D3DRS_ZENABLE off. */
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 0.5f, 0) == DX_S_OK);
    W2A_EXPECT(d9d_SetRenderState(dev, 23, 5) == DX_S_OK);
    cover(dev, 0.2f, RED);
    expect_px("GREATER, nearer", dev, 20, 20, BLACK);
    cover(dev, 0.8f, BLUE);
    expect_px("GREATER, farther", dev, 20, 20, BLUE);
    W2A_EXPECT(d9d_SetRenderState(dev, 7, 0) == DX_S_OK);
    cover(dev, 0.1f, GREEN);
    expect_px("depth test off", dev, 20, 20, GREEN);
    W2A_EXPECT(d9d_Release(dev) == 0);

    /* Without the automatic buffer there is no depth: drawing order decides. */
    dev = device(0);
    W2A_EXPECT(d9d_GetRenderState(dev, 7, &state) == DX_S_OK && state == 0u);
    W2A_EXPECT(d9d_SetRenderState(dev, 7, 1) == DX_S_OK);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);
    cover(dev, 0.2f, RED);
    cover(dev, 0.8f, BLUE);
    expect_px("no depth buffer", dev, 20, 20, BLUE);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* D3DLOCKED_RECT. */
typedef struct Locked
{
    INT pitch;
    void* bits;
} Locked;

/* Through the vtables, as a program calls them (canonical d3d9.h slots). */
static HRESULT tex_lock(D9BufImpl* tex, UINT level, Locked* out, const LONG* part)
{
    return ((HRESULT(*)(D9BufImpl*, UINT, void*, const LONG*, DWORD))tex->lpVtbl[19])(tex, level, out, part, 0);
}
static HRESULT tex_unlock(D9BufImpl* tex, UINT level)
{
    return ((HRESULT(*)(D9BufImpl*, UINT))tex->lpVtbl[20])(tex, level);
}
static HRESULT set_sampler(D9DeviceImpl* dev, DWORD sampler, DWORD type, DWORD value)
{
    return ((HRESULT(*)(D9DeviceImpl*, DWORD, DWORD, DWORD))dev->lpVtbl[69])(dev, sampler, type, value);
}
static HRESULT get_sampler(D9DeviceImpl* dev, DWORD sampler, DWORD type, DWORD* out)
{
    return ((HRESULT(*)(D9DeviceImpl*, DWORD, DWORD, DWORD*))dev->lpVtbl[68])(dev, sampler, type, out);
}

static D9BufImpl* checker(D9DeviceImpl* dev, DWORD format)
{
    static const DWORD kTexels[4] = {0xFFFF0000u, 0xFF00FF00u, 0x000000FFu, 0xFFFFFFFFu};
    D9BufImpl* tex = NULL;
    Locked l;
    W2A_EXPECT(d9d_CreateTexture(dev, 2, 2, 1, 0, format, 1, &tex, NULL) == DX_S_OK && tex);
    W2A_EXPECT(tex_lock(tex, 0, &l, NULL) == DX_S_OK && l.pitch == 8 && l.bits);
    memcpy(l.bits, kTexels, sizeof(kTexels));
    W2A_EXPECT(tex_unlock(tex, 0) == DX_S_OK);
    return tex;
}

static void check_texture(void)
{
    D9DeviceImpl* dev = device(0);
    D9BufImpl* tex = checker(dev, 21); /* D3DFMT_A8R8G8B8 */
    W2A_EXPECT(d9d_SetTexture(dev, 0, tex) == DX_S_OK && tex->refcount == 2);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK);
    cover(dev, 0.5f, WHITE);
    expect_px("texel 0, 0", dev, 10, 10, RED);
    expect_px("texel 1, 0", dev, 50, 10, GREEN);
    expect_px("texel 0, 1", dev, 10, 50, 0x000000FFu);
    expect_px("texel 1, 1", dev, 50, 50, WHITE);
    expect_px("last pixel of texel 0, 0", dev, 31, 31, RED);
    expect_px("texel 1, 1 from its second pixel", dev, 33, 33, WHITE); /* the first is exactly on the border */

    /* Modulated with the diffuse colour, alpha too. */
    cover(dev, 0.5f, 0x80FF00FFu);
    expect_px("red x magenta", dev, 10, 10, 0x80FF0000u);
    expect_px("green x magenta", dev, 50, 10, 0x80000000u);
    expect_px("white x magenta", dev, 50, 50, 0x80FF00FFu);

    /* A vertex format without coordinates, and no texture: the diffuse alone. */
    const float flat[3][5] = {{0, 0, 0.5f, 1, 0}, {(float)SIDE, 0, 0.5f, 1, 0}, {0, (float)SIDE, 0.5f, 1, 0}};
    DWORD tri[3][5];
    memcpy(tri, flat, sizeof(tri));
    tri[0][4] = tri[1][4] = tri[2][4] = BLUE;
    W2A_EXPECT(d9d_SetFVF(dev, 0x44) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, tri, 20) == DX_S_OK);
    expect_px("no coordinates", dev, 10, 10, BLUE);
    W2A_EXPECT(d9d_SetTexture(dev, 0, NULL) == DX_S_OK && tex->refcount == 1);
    cover(dev, 0.5f, GREEN);
    expect_px("no texture", dev, 10, 50, GREEN);

    /* Coordinates past 1 wrap by default and stop at the edge with CLAMP. */
    const Vertex wide[3] = {
        {0, 0, 0.5f, 1, WHITE, 0, 0}, {2.0f * SIDE, 0, 0.5f, 1, WHITE, 4, 0}, {0, 2.0f * SIDE, 0.5f, 1, WHITE, 0, 4}};
    W2A_EXPECT(d9d_SetTexture(dev, 0, tex) == DX_S_OK);
    W2A_EXPECT(d9d_SetFVF(dev, FVF_SCREEN) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, wide, sizeof(Vertex)) == DX_S_OK);
    expect_px("wrap", dev, 4, 4, RED);
    expect_px("wrap", dev, 36, 4, RED); /* u = 2.25 */
    expect_px("wrap", dev, 20, 4, GREEN);
    W2A_EXPECT(set_sampler(dev, 0, 1, 3) == DX_S_OK && set_sampler(dev, 0, 2, 3) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, wide, sizeof(Vertex)) == DX_S_OK);
    expect_px("clamp", dev, 36, 4, GREEN);
    DWORD state = 0;
    W2A_EXPECT(get_sampler(dev, 0, 1, &state) == DX_S_OK && state == 3u);
    W2A_EXPECT(set_sampler(dev, 0, 99, 3) == DX_S_OK && set_sampler(dev, 9, 1, 2) == DX_S_OK);
    W2A_EXPECT(get_sampler(dev, 0, 1, &state) == DX_S_OK && state == 3u);

    /* X8R8G8B8 has no alpha: the fourth byte is not read. */
    D9BufImpl* opaque = checker(dev, 22);
    W2A_EXPECT(d9d_SetTexture(dev, 0, opaque) == DX_S_OK);
    cover(dev, 0.5f, WHITE);
    expect_px("X8 texel", dev, 10, 50, BLUE);
    W2A_EXPECT(d9d_SetTexture(dev, 7, opaque) == DX_S_OK && opaque->refcount == 2);
    W2A_EXPECT(d9d_SetTexture(dev, 8, opaque) == D9_D3DERR_INVALIDCALL);

    /* The lock of a part, and what LockRect refuses. */
    Locked l;
    const LONG part[4] = {1, 1, 2, 2}, outside[4] = {1, 1, 3, 2}, empty[4] = {1, 1, 1, 2}, minus[4] = {-1, 0, 1, 1};
    W2A_EXPECT(tex_lock(tex, 0, &l, part) == DX_S_OK && l.bits == tex->storage + 12);
    W2A_EXPECT(tex_lock(tex, 0, &l, outside) == D9_D3DERR_INVALIDCALL && l.bits == NULL);
    W2A_EXPECT(tex_lock(tex, 0, &l, empty) == D9_D3DERR_INVALIDCALL);
    W2A_EXPECT(tex_lock(tex, 0, &l, minus) == D9_D3DERR_INVALIDCALL);
    W2A_EXPECT(tex_lock(tex, 1, &l, NULL) == D9_D3DERR_INVALIDCALL && l.bits == NULL);
    W2A_EXPECT(tex_lock(tex, 0, NULL, NULL) == D9_D3DERR_INVALIDCALL);
    DWORD desc[8];
    W2A_EXPECT(((HRESULT(*)(D9BufImpl*, UINT, void*))tex->lpVtbl[17])(tex, 0, desc) == DX_S_OK && desc[0] == 21u &&
               desc[6] == 2u && desc[7] == 2u);
    W2A_EXPECT(((DWORD(*)(D9BufImpl*))tex->lpVtbl[13])(tex) == 1u);

    D9BufImpl* none = (D9BufImpl*)(size_t)1;
    W2A_EXPECT(d9d_CreateTexture(dev, 0, 4, 1, 0, 21, 1, &none, NULL) == D9_D3DERR_INVALIDCALL && none == NULL);
    W2A_EXPECT(d9d_CreateTexture(dev, 4, 8193, 1, 0, 21, 1, &none, NULL) == D9_D3DERR_INVALIDCALL);
    W2A_EXPECT(d9d_CreateTexture(dev, 0xFFFFFFFFu, 0xFFFFFFFFu, 1, 0, 21, 1, &none, NULL) == D9_D3DERR_INVALIDCALL);

    /* The device holds the bound texture until it dies. */
    W2A_EXPECT(d9buf_Release(tex) == 0);
    W2A_EXPECT(d9buf_Release(opaque) == 1);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* XYZ | DIFFUSE through a perspective projection: 90 degrees, near 0.5, far 10. */
static void check_near_clip(void)
{
    static const float kProj[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 10.0f / 9.5f, 1, 0, 0, -5.0f / 9.5f, 0};
    struct
    {
        float x, y, z;
        DWORD argb;
    } ground[3] = {{-1, -1, 2, RED}, {1, -1, 2, RED}, {0, -1, -2, RED}}; /* the third is behind the eye */
    D9DeviceImpl* dev = device(1);
    W2A_EXPECT(d9d_SetTransform(dev, 3, kProj) == DX_S_OK);
    W2A_EXPECT(d9d_SetRenderState(dev, 22, 1) == DX_S_OK); /* D3DCULL_NONE */
    W2A_EXPECT(d9d_SetFVF(dev, 0x42) == DX_S_OK);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, ground, 16) == DX_S_OK);
    const UINT above = count_of(dev, RED, 0, SIDE / 2u), below = count_of(dev, RED, SIDE / 2u, SIDE);
    printf("ground triangle through the eye: %u pixels above the horizon, %u below\n", above, below);
    W2A_EXPECT(above == 0u);
    W2A_EXPECT(below > 100u);
    expect_px("ground at the bottom edge", dev, 32, 63, RED);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* Reset gives the states of a new device, ZENABLE after the depth buffer that
 * it was asked for. */
static void check_reset(void)
{
    BYTE pp[64];
    const UINT side = SIDE;
    for (int with_depth = 1; with_depth >= 0; --with_depth)
    {
        D9DeviceImpl* fresh = device(with_depth);
        D9DeviceImpl* dev = device(!with_depth);
        D9BufImpl *tex = NULL, *vb = NULL, *ib = NULL;
        const DxMat4 twice = {{2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 2}};
        const DWORD corner[6] = {8, 8, 8, 8, 0x3F000000u, 0x3F000000u};
        W2A_EXPECT(d9d_CreateTexture(dev, 2, 2, 1, 0, 21, 1, &tex, NULL) == DX_S_OK);
        W2A_EXPECT(d9d_CreateVertexBuffer(dev, 64, 0, 0, 0, &vb, NULL) == DX_S_OK);
        W2A_EXPECT(d9d_CreateIndexBuffer(dev, 64, 0, 101, 0, &ib, NULL) == DX_S_OK);
        W2A_EXPECT(d9d_SetTexture(dev, 0, tex) == DX_S_OK && d9d_SetStreamSource(dev, 0, vb, 4, 16) == DX_S_OK);
        W2A_EXPECT(d9d_SetIndices(dev, ib) == DX_S_OK && d9d_SetFVF(dev, 0x42) == DX_S_OK);
        W2A_EXPECT(d9d_SetViewport(dev, corner) == DX_S_OK);
        for (DWORD i = 0; i < 256u; ++i)
            W2A_EXPECT(d9d_SetRenderState(dev, i, i + 2u) == DX_S_OK);
        for (DWORD i = 0; i < 14u; ++i)
            W2A_EXPECT(d9d_SetSamplerState(dev, 0, i, i + 2u) == DX_S_OK);
        static const DWORD kMatrix[3] = {256, 2, 3};
        for (int i = 0; i < 3; ++i)
            W2A_EXPECT(d9d_SetTransform(dev, kMatrix[i], &twice) == DX_S_OK);

        const BOOL depth = with_depth;
        memset(pp, 0, sizeof(pp));
        memcpy(pp + 0, &side, 4);
        memcpy(pp + 4, &side, 4);
        memcpy(pp + 44, &depth, 4);
        W2A_EXPECT(d9d_Reset(dev, pp) == DX_S_OK);
        UINT other = 0;
        for (DWORD i = 0; i < 256u; ++i)
        {
            DWORD a = 0, b = 0;
            W2A_EXPECT(d9d_GetRenderState(fresh, i, &a) == DX_S_OK && d9d_GetRenderState(dev, i, &b) == DX_S_OK);
            other += a != b ? 1u : 0u;
            if (i == 7u)
                printf("depth buffer %d: ZENABLE %u after Reset, %u on a new device\n", with_depth, (unsigned)b,
                       (unsigned)a);
        }
        for (DWORD i = 0; i < 14u; ++i)
        {
            DWORD a = 0, b = 0;
            W2A_EXPECT(d9d_GetSamplerState(fresh, 0, i, &a) == DX_S_OK &&
                       d9d_GetSamplerState(dev, 0, i, &b) == DX_S_OK);
            other += a != b ? 1u : 0u;
        }
        for (int i = 0; i < 3; ++i)
        {
            DxMat4 a, b;
            W2A_EXPECT(d9d_GetTransform(fresh, kMatrix[i], &a) == DX_S_OK &&
                       d9d_GetTransform(dev, kMatrix[i], &b) == DX_S_OK);
            other += memcmp(&a, &b, sizeof(a)) != 0 ? 1u : 0u;
        }
        printf("depth buffer %d: %u states differ from a new device\n", with_depth, other);
        W2A_EXPECT(other == 0);
        W2A_EXPECT(dev->fvf == 0 && dev->stream_vb == NULL && dev->index_buffer == NULL && dev->texture == NULL);
        W2A_EXPECT(tex->refcount == 1 && vb->refcount == 1 && ib->refcount == 1);
        W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);
        cover(dev, 0.2f, RED);
        cover(dev, 0.8f, BLUE);
        expect_px("far over near after Reset", dev, 20, 20, with_depth ? RED : BLUE);
        expect_px("the viewport is the whole target", dev, 60, 60, with_depth ? RED : BLUE);
        W2A_EXPECT(d9buf_Release(tex) == 0 && d9buf_Release(vb) == 0 && d9buf_Release(ib) == 0);
        W2A_EXPECT(d9d_Release(dev) == 0 && d9d_Release(fresh) == 0);
    }
}

/* Reset gets its back buffer but no room for the depth buffer: the call fails,
 * and the swap chain describes the back buffer that is there. */
static void check_reset_without_depth_memory(void)
{
    enum
    {
        kNewSide = 32
    };
    D9DeviceImpl* dev = device(1);
    SdkD3DPresentParameters pp, now;
    memset(&pp, 0, sizeof(pp));
    pp.BackBufferWidth = pp.BackBufferHeight = kNewSide;
    pp.EnableAutoDepthStencil = 1;
    g_host_heap_total = g_host_heap_taken + sizeof(DxBackBuffer) + kNewSide * kNewSide * 4u;
    W2A_EXPECT(d9d_Reset(dev, &pp) == DX_E_OUTOFMEMORY);
    g_host_heap_total = ~(SIZE_T)0;
    W2A_EXPECT(dev->bb && dev->bb->width == kNewSide && !dev->bb->depth);

    D9ImplicitObject* chain = NULL;
    W2A_EXPECT(d9d_GetSwapChain(dev, 0, (void**)&chain) == DX_S_OK && chain);
    W2A_EXPECT(d9swap_GetPresentParameters(chain, &now) == DX_S_OK);
    printf("after a Reset without room for depth: %u x %u, the back buffer is %u wide\n", now.BackBufferWidth,
           now.BackBufferHeight, dev->bb->width);
    W2A_EXPECT(now.BackBufferWidth == kNewSide && now.BackBufferHeight == kNewSide);
    W2A_EXPECT(d9d_Reset(dev, &pp) == DX_S_OK && dev->bb->depth);
    W2A_EXPECT(d9obj_Release(chain) == 0);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* A clockwise quad over the viewport in clip space at depth z (FVF XYZ | DIFFUSE). */
static void clip_quad(D9DeviceImpl* dev, float z, DWORD argb)
{
    const struct
    {
        float x, y, z;
        DWORD argb;
    } v[6] = {{-1, 1, z, argb}, {1, 1, z, argb},  {1, -1, z, argb},
              {-1, 1, z, argb}, {1, -1, z, argb}, {-1, -1, z, argb}};
    W2A_EXPECT(d9d_SetFVF(dev, 0x42) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 2, v, 16) == DX_S_OK);
}

/* D3DVIEWPORT9.MinZ and MaxZ: where a depth of 0 and one of 1 land. */
static void check_viewport_depth(void)
{
    static const float kRange[][2] = {{0, 1}, {0.5f, 1}, {0, 0.25f}, {0, 0}, {1, 1}, {1, 0}, {0.25f, 0.25f}};
    D9DeviceImpl* dev = device(1);
    for (size_t i = 0; i < sizeof(kRange) / sizeof(kRange[0]); ++i)
    {
        DWORD vp[6] = {0, 0, SIDE, SIDE, 0, 0};
        memcpy(vp + 4, kRange[i], 8);
        W2A_EXPECT(d9d_SetViewport(dev, vp) == DX_S_OK && d9d_SetRenderState(dev, 23, 8) == DX_S_OK); /* ALWAYS */
        for (int k = 0; k <= 4; ++k)
        {
            const float z = (float)k / 4.0f, want = kRange[i][0] + z * (kRange[i][1] - kRange[i][0]);
            W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 0.625f, 0) == DX_S_OK);
            clip_quad(dev, z, RED);
            const float got = dev->bb->depth[20u * SIDE + 20u];
            expect_px("drawn", dev, 20, 20, RED);
            if (dxbc_fabsf(got - want) > 1e-5f)
                printf("MinZ %.2f MaxZ %.2f: %.2f lands at %.3f, want %.3f\n", (double)kRange[i][0],
                       (double)kRange[i][1], (double)z, (double)got, (double)want);
            W2A_EXPECT(dxbc_fabsf(got - want) <= 1e-5f);
        }
        /* Vertices in target coordinates carry their depth already. */
        cover(dev, 0.75f, BLUE);
        W2A_EXPECT(dxbc_fabsf(dev->bb->depth[20u * SIDE + 20u] - 0.75f) <= 1e-5f);
        /* The near and far planes stay where they are. */
        W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 0.625f, 0) == DX_S_OK);
        clip_quad(dev, -0.25f, RED);
        clip_quad(dev, 1.25f, RED);
        expect_px("outside the depth range", dev, 20, 20, BLACK);
    }

    /* A sky at MinZ = MaxZ = 1 stays behind everything that was drawn. */
    const DWORD sky[6] = {0, 0, SIDE, SIDE, 0x3F800000u, 0x3F800000u}, all[6] = {0, 0, SIDE, SIDE, 0, 0x3F800000u};
    W2A_EXPECT(d9d_SetRenderState(dev, 23, 4) == DX_S_OK);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK && d9d_SetViewport(dev, all) == DX_S_OK);
    clip_quad(dev, 0.5f, GREEN);
    W2A_EXPECT(d9d_SetViewport(dev, sky) == DX_S_OK);
    clip_quad(dev, 0.0f, BLUE);
    expect_px("sky behind the scene", dev, 20, 20, GREEN);

    /* Numbers that are no depth end at the ends of the range. */
    const DWORD odd[6] = {0, 0, SIDE, SIDE, 0x7FC00000u, 0x7F800000u},
                wide[6] = {0, 0, SIDE, SIDE, 0xC0000000u, 0x40000000u};
    W2A_EXPECT(d9d_SetRenderState(dev, 23, 8) == DX_S_OK && d9d_SetViewport(dev, odd) == DX_S_OK);
    clip_quad(dev, 0.5f, RED);
    W2A_EXPECT(dev->bb->depth[0] >= 0.0f && dev->bb->depth[0] <= 1.0f);
    W2A_EXPECT(d9d_SetViewport(dev, wide) == DX_S_OK);
    clip_quad(dev, 1.0f, RED);
    W2A_EXPECT(dev->bb->depth[0] >= 0.0f && dev->bb->depth[0] <= 1.0f);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* D3DSAMP_MAGFILTER: none and point take one texel, linear and anisotropic mix. */
static void check_mag_filter(void)
{
    D9DeviceImpl* dev = device(0);
    D9BufImpl* tex = checker(dev, 22);
    DWORD px[4];
    W2A_EXPECT(d9d_SetTexture(dev, 0, tex) == DX_S_OK);
    for (DWORD filter = 0; filter < 4u; ++filter)
    {
        W2A_EXPECT(set_sampler(dev, 0, 5, filter) == DX_S_OK);
        cover(dev, 0.5f, WHITE);
        px[filter] = pixel(dev, 28, 10);
        printf("MAGFILTER %u: %08x\n", (unsigned)filter, (unsigned)px[filter]);
    }
    W2A_EXPECT(px[0] == RED && px[1] == RED);
    W2A_EXPECT(px[2] != RED && px[2] != GREEN);
    W2A_EXPECT(px[3] == px[2]);
    W2A_EXPECT(d9d_Release(dev) == 0 && d9buf_Release(tex) == 0);
}

/* D3DFVF_XYZB1..5: one to five weights of four bytes between the position and
 * the rest. The buffers end with the last vertex. */
static void check_blend_weights(void)
{
    D9DeviceImpl* dev = device(0);
    D9BufImpl* tex = checker(dev, 21);
    static const float kAt[3][3] = {{-1, 1, 0.5f}, {3, 1, 0.5f}, {-1, -3, 0.5f}};
    static const float kUv[2] = {0.75f, 0.25f}; /* the green texel */
    const DWORD white = WHITE, green = GREEN;
    W2A_EXPECT(d9d_SetTexture(dev, 0, tex) == DX_S_OK);
    for (int up = 0; up < 2; ++up)
    {
        for (UINT weights = 1; weights <= 5u; ++weights)
        {
            for (UINT textured = 0; textured < 2u; ++textured)
            {
                const DWORD fvf = (0x004u + 2u * weights) | 0x040u | (textured ? 0x100u : 0u);
                const UINT colour_at = 12u + 4u * weights, stride = colour_at + 4u + (textured ? 8u : 0u);
                BYTE* v = (BYTE*)malloc(3u * stride);
                for (UINT i = 0; i < 3u; ++i)
                {
                    memcpy(v + i * stride, kAt[i], 12);
                    for (UINT k = 0; k < weights; ++k)
                        memcpy(v + i * stride + 12u + 4u * k, &(const float){0.2f}, 4);
                    memcpy(v + i * stride + colour_at, textured ? &white : &green, 4);
                    if (textured)
                        memcpy(v + i * stride + colour_at + 4u, kUv, 8);
                }
                W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK && d9d_SetFVF(dev, fvf) == DX_S_OK);
                if (up)
                    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, v, stride) == DX_S_OK);
                else
                {
                    D9BufImpl* vb = NULL;
                    W2A_EXPECT(d9d_CreateVertexBuffer(dev, 3u * stride, 0, fvf, 0, &vb, NULL) == DX_S_OK && vb);
                    memcpy(vb->storage, v, 3u * stride);
                    W2A_EXPECT(d9d_SetStreamSource(dev, 0, vb, 0, stride) == DX_S_OK);
                    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 1) == DX_S_OK);
                    W2A_EXPECT(d9d_SetStreamSource(dev, 0, NULL, 0, 0) == DX_S_OK && d9buf_Release(vb) == 0);
                }
                if (pixel(dev, 20, 20) != GREEN)
                    printf("%u weights, texture %u, %s:\n", weights, textured, up ? "UP" : "buffer");
                expect_px("vertex with weights", dev, 20, 20, GREEN);
                free(v);
            }
        }
    }

    /* A stride shorter than the format: the last vertex ends past the array. */
    BYTE* cut = (BYTE*)calloc(3, 12);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK && d9d_SetFVF(dev, 0x42) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, cut, 12) == DX_S_OK);
    W2A_EXPECT(count_of(dev, BLACK, 0, SIDE) == SIDE * SIDE);
    free(cut);
    W2A_EXPECT(d9d_Release(dev) == 0 && d9buf_Release(tex) == 0);
}

static void check_cull_and_blend(void)
{
    D9DeviceImpl* dev = device(0);
    /* The same triangle both ways round. */
    const Vertex cw[3] = {{0, 0, 0, 1, RED, 0, 0}, {60, 0, 0, 1, RED, 0, 0}, {0, 60, 0, 1, RED, 0, 0}};
    const Vertex ccw[3] = {{0, 0, 0, 1, BLUE, 0, 0}, {0, 60, 0, 1, BLUE, 0, 0}, {60, 0, 0, 1, BLUE, 0, 0}};
    DWORD state = 0;
    W2A_EXPECT(d9d_GetRenderState(dev, 22, &state) == DX_S_OK && state == 3u); /* D3DCULL_CCW */
    W2A_EXPECT(d9d_SetFVF(dev, FVF_SCREEN) == DX_S_OK);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, ccw, sizeof(Vertex)) == DX_S_OK);
    expect_px("counter-clockwise is culled", dev, 10, 10, BLACK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, cw, sizeof(Vertex)) == DX_S_OK);
    expect_px("clockwise is drawn", dev, 10, 10, RED);
    W2A_EXPECT(d9d_SetRenderState(dev, 22, 2) == DX_S_OK); /* D3DCULL_CW */
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, ccw, sizeof(Vertex)) == DX_S_OK);
    expect_px("D3DCULL_CW draws counter-clockwise", dev, 10, 10, BLUE);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, cw, sizeof(Vertex)) == DX_S_OK);
    expect_px("D3DCULL_CW culls clockwise", dev, 10, 10, BLUE);
    W2A_EXPECT(d9d_SetRenderState(dev, 22, 1) == DX_S_OK); /* D3DCULL_NONE */
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, cw, sizeof(Vertex)) == DX_S_OK);
    expect_px("D3DCULL_NONE", dev, 10, 10, RED);

    /* D3DRS_ALPHABLENDENABLE with SRCALPHA / INVSRCALPHA: half white over black. */
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK);
    cover(dev, 0, 0x80FFFFFFu);
    expect_px("no blending", dev, 5, 5, 0x80FFFFFFu);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, BLACK, 1.0f, 0) == DX_S_OK);
    W2A_EXPECT(d9d_SetRenderState(dev, 27, 1) == DX_S_OK && d9d_SetRenderState(dev, 19, 5) == DX_S_OK &&
               d9d_SetRenderState(dev, 20, 6) == DX_S_OK);
    cover(dev, 0, 0x80FFFFFFu);
    const DWORD mixed = pixel(dev, 5, 5);
    printf("half white over black: %08x\n", (unsigned)mixed);
    W2A_EXPECT((mixed & 0xFFu) >= 0x7Fu && (mixed & 0xFFu) <= 0x81u && ((mixed >> 8) & 0xFFFFu) == (mixed & 0xFFFFu));
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* Direct3D 9 has pixel centres at whole numbers: a rectangle from 0 to 4 is
 * pixels 0 to 3. A flat colour arrives as it was given, in every pixel. */
static void check_pixels(void)
{
    D9DeviceImpl* dev = device(0);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, 0xFF202020u, 1.0f, 0) == DX_S_OK);
    W2A_EXPECT(count_of(dev, 0xFF202020u, 0, SIDE) == SIDE * SIDE);
    rect(dev, 0, 0, 4, 4, 0, GREEN);
    W2A_EXPECT(count_of(dev, GREEN, 0, SIDE) == 16u);
    expect_px("last pixel of the rectangle", dev, 3, 3, GREEN);
    rect(dev, 10, 20, 13, 21, 0, BLUE);
    W2A_EXPECT(count_of(dev, BLUE, 0, SIDE) == 3u);
    expect_px("first pixel", dev, 10, 20, BLUE);
    expect_px("last pixel", dev, 12, 20, BLUE);

    static const DWORD kFlat[] = {WHITE, 0xFF202020u, 0xFF7F7F7Fu, 0xFF010203u, 0x01FEFDFCu, 0x00000000u};
    for (size_t i = 0; i < sizeof(kFlat) / sizeof(kFlat[0]); ++i)
    {
        W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, 0xFF336699u, 1.0f, 0) == DX_S_OK);
        cover(dev, 0, kFlat[i]);
        const UINT same = count_of(dev, kFlat[i], 0, SIDE);
        if (same != SIDE * SIDE)
            printf("flat %08x: %u of %u pixels arrived\n", (unsigned)kFlat[i], same, SIDE * SIDE);
        W2A_EXPECT(same == SIDE * SIDE);
    }
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* The cube of userland/apps/dx_demo, which the boot smoke judges by its face
 * colours: clockwise from outside, turned 30 and 25 degrees, 2.5 away, with the
 * default states and no depth buffer. The three faces towards the eye are
 * there in their own colours; the other three are culled. */
static void check_demo_cube(void)
{
    static const DWORD kFace[6] = {0xFFFF0000u, 0xFF00FF00u, 0xFF0000FFu, 0xFFFFFF00u, 0xFF00FFFFu, 0xFFFF00FFu};
    static const float kCorner[6][4][3] = {
        {{-.5f, -.5f, -.5f}, {-.5f, .5f, -.5f}, {.5f, .5f, -.5f}, {.5f, -.5f, -.5f}}, /* front, -z */
        {{-.5f, -.5f, .5f}, {.5f, -.5f, .5f}, {.5f, .5f, .5f}, {-.5f, .5f, .5f}},     /* back */
        {{-.5f, -.5f, -.5f}, {-.5f, -.5f, .5f}, {-.5f, .5f, .5f}, {-.5f, .5f, -.5f}}, /* left */
        {{.5f, -.5f, -.5f}, {.5f, .5f, -.5f}, {.5f, .5f, .5f}, {.5f, -.5f, .5f}},     /* right */
        {{-.5f, .5f, -.5f}, {-.5f, .5f, .5f}, {.5f, .5f, .5f}, {.5f, .5f, -.5f}},     /* top */
        {{-.5f, -.5f, -.5f}, {.5f, -.5f, -.5f}, {.5f, -.5f, .5f}, {-.5f, -.5f, .5f}}, /* bottom */
    };
    static const int kOrder[6] = {0, 1, 2, 0, 2, 3};
    struct
    {
        float x, y, z;
        DWORD argb;
    } v[36];
    for (int f = 0; f < 6; ++f)
    {
        for (int i = 0; i < 6; ++i)
        {
            memcpy(&v[f * 6 + i].x, kCorner[f][kOrder[i]], 12);
            v[f * 6 + i].argb = kFace[f];
        }
    }
    const float c30 = 0.86602540f, s30 = 0.5f, c25 = 0.90630779f, s25 = 0.42261826f;
    const DxMat4 ry = {{c30, 0, -s30, 0, 0, 1, 0, 0, s30, 0, c30, 0, 0, 0, 0, 1}};
    const DxMat4 rx = {{1, 0, 0, 0, 0, c25, s25, 0, 0, -s25, c25, 0, 0, 0, 0, 1}};
    const DxMat4 away = {{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 2.5f, 1}};
    const DxMat4 turned = dxr_mat_mul(&rx, &ry);
    const DxMat4 world = dxr_mat_mul(&turned, &away);
    const DxMat4 proj = {{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 10.0f / 9.5f, 1, 0, 0, -5.0f / 9.5f, 0}};
    const DWORD viewport[6] = {0, 0, SIDE, SIDE, 0, 0};

    D9DeviceImpl* dev = device(0);
    W2A_EXPECT(d9d_SetTransform(dev, 256, &world) == DX_S_OK && d9d_SetTransform(dev, 3, &proj) == DX_S_OK);
    W2A_EXPECT(d9d_SetViewport(dev, viewport) == DX_S_OK);
    W2A_EXPECT(d9d_SetFVF(dev, 0x42) == DX_S_OK);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 1, 0xFF202020u, 1.0f, 0) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 12, v, 16) == DX_S_OK);
    UINT seen = 0, sum = 0;
    for (int f = 0; f < 6; ++f)
    {
        const UINT n = count_of(dev, kFace[f], 0, SIDE);
        printf("cube face %d: %u pixels\n", f, n);
        seen += n >= 4u ? 1u : 0u;
        sum += n;
    }
    W2A_EXPECT(seen == 3u);
    /* Nothing but the faces and the background: no colour was changed on the way. */
    W2A_EXPECT(sum + count_of(dev, 0xFF202020u, 0, SIDE) == SIDE * SIDE);
    W2A_EXPECT(sum > 200u);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

/* The rasterizer all three Direct3D DLLs share, without d3d9.c in between: a
 * colour that is one of the 256 steps is written as that step in every pixel,
 * whatever the interpolation does to its last bit, and Clear agrees with it. */
static void check_shared_rasterizer_colours(void)
{
    static const BYTE kSteps[] = {255, 254, 128, 127, 32, 1, 0};
    DxBackBuffer* bb = dx_bb_create(NULL, SIDE, SIDE);
    DxrPipelineState pipe;
    memset(&pipe, 0, sizeof(pipe));
    pipe.vp_w = (int)SIDE;
    pipe.vp_h = (int)SIDE;
    for (size_t i = 0; i < sizeof(kSteps); ++i)
    {
        const float c = (float)kSteps[i] / 255.0f;
        const DWORD want = 0x01010101u * kSteps[i];
        /* Three different depths and w: the weights are not round numbers. */
        const float kPos[3][4] = {{-1, 1, 0.1f, 1}, {9, 3, 0.9f, 3}, {-1.7f, -5.1f, 0.3f, 1.7f}};
        DxrShaderVert v[3];
        memset(v, 0, sizeof(v));
        for (int k = 0; k < 3; ++k)
        {
            memcpy(v[k].pos.c, kPos[k], 16);
            v[k].attr[0].c[0] = v[k].attr[0].c[1] = v[k].attr[0].c[2] = v[k].attr[0].c[3] = c;
            v[k].attr_count = 1;
        }
        dx_bb_clear_rgba(bb, 0.2f, 0.4f, 0.6f, 1.0f);
        dxr_raster_shader_tri(bb, &pipe, &v[0], &v[1], &v[2]);
        UINT same = 0, other = 0;
        for (UINT p = 0; p < SIDE * SIDE; ++p)
        {
            const DWORD px = ((const DWORD*)bb->pixels)[p];
            same += px == want ? 1u : 0u;
            other += (px != want && px != 0xFF336699u) ? 1u : 0u;
        }
        if (other != 0 || same < 500u)
            printf("step %u: %u pixels as given, %u changed\n", kSteps[i], same, other);
        W2A_EXPECT(other == 0 && same >= 500u);
        dx_bb_clear_rgba(bb, c, c, c, c);
        W2A_EXPECT(((const DWORD*)bb->pixels)[0] == want);
    }
    dx_bb_destroy(bb);
}

/* What a program may hand in without reason: nothing is read past a buffer and
 * nothing is drawn from numbers that are none. */
static void check_odd_input(void)
{
    D9DeviceImpl* dev = device(1);
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);

    /* A vertex buffer that ends inside the last vertex's coordinates. */
    D9BufImpl* vb = NULL;
    W2A_EXPECT(d9d_CreateVertexBuffer(dev, 3 * 28 - 4, 0, FVF_SCREEN, 0, &vb, NULL) == DX_S_OK);
    const Vertex tri[3] = {{0, 0, 0, 1, RED, 0, 0}, {60, 0, 0, 1, RED, 0, 0}, {0, 60, 0, 1, RED, 0, 0}};
    memcpy(vb->storage, tri, 3 * 28 - 4);
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, vb, 0, 28) == DX_S_OK);
    W2A_EXPECT(d9d_SetFVF(dev, FVF_SCREEN) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 1) == DX_S_OK);
    W2A_EXPECT(count_of(dev, BLACK, 0, SIDE) == SIDE * SIDE);
    W2A_EXPECT(d9d_SetFVF(dev, 0x44) == DX_S_OK); /* the same bytes without the coordinates fit */
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 1) == DX_S_OK);
    expect_px("vertex that fits", dev, 5, 5, RED);
    W2A_EXPECT(d9d_SetFVF(dev, 0x40) == DX_S_OK); /* no position */
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 1) == DX_S_OK);
    W2A_EXPECT(d9d_SetFVF(dev, 0) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 1) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 4, 0, 0) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 99, 0, 1) == DX_S_OK);
    W2A_EXPECT(d9d_DrawPrimitive(dev, 1, 0, 3) == DX_S_OK);
    W2A_EXPECT(d9d_SetStreamSource(dev, 0, NULL, 0, 0) == DX_S_OK);
    W2A_EXPECT(d9buf_Release(vb) == 0);

    /* Positions and 1/w that are no numbers, or none a target can hold. */
    const float inf = 1e30f * 1e30f, nan = inf - inf;
    const float odd[] = {nan, inf, -inf, 1e30f, -1e30f, 0.0f, -1.0f};
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 3, BLACK, 1.0f, 0) == DX_S_OK);
    for (size_t i = 0; i < sizeof(odd) / sizeof(odd[0]); ++i)
    {
        for (int field = 0; field < 4; ++field)
        {
            Vertex v[3] = {{0, 0, 0.5f, 1, RED, 0, 0}, {60, 0, 0.5f, 1, RED, 0, 0}, {0, 60, 0.5f, 1, RED, 0, 0}};
            ((float*)&v[1])[field] = odd[i];
            W2A_EXPECT(d9d_SetFVF(dev, FVF_SCREEN) == DX_S_OK);
            W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, v, sizeof(Vertex)) == DX_S_OK);
            struct
            {
                float x, y, z;
                DWORD argb;
            } w[3] = {{-1, 1, 0.5f, BLUE}, {1, 1, 0.5f, BLUE}, {-1, -1, 0.5f, BLUE}};
            if (field < 3)
                ((float*)&w[2])[field] = odd[i];
            W2A_EXPECT(d9d_SetFVF(dev, 0x42) == DX_S_OK);
            W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 4, 1, w, 16) == DX_S_OK);
            W2A_EXPECT(d9d_DrawPrimitiveUP(dev, 3, 2, w, 16) == DX_S_OK); /* a line strip */
        }
    }
    W2A_EXPECT(d9d_Clear(dev, 0, NULL, 2, 0, nan, 0) == DX_S_OK);
    W2A_EXPECT(dev->bb->depth && dev->bb->depth[0] == 0.0f);

    /* Reset gives a new target with its own depth buffer. */
    BYTE pp[64];
    const UINT side = 16;
    const BOOL depth = 1;
    memset(pp, 0, sizeof(pp));
    memcpy(pp + 0, &side, 4);
    memcpy(pp + 4, &side, 4);
    memcpy(pp + 44, &depth, 4);
    W2A_EXPECT(d9d_Reset(dev, pp) == DX_S_OK && dev->bb->width == 16u && dev->bb->depth_count == 256u);
    W2A_EXPECT(d9d_Release(dev) == 0);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0); /* what failed is on record when a sanitizer stops the run */
    check_depth();
    check_near_clip();
    check_cull_and_blend();
    check_pixels();
    check_demo_cube();
    check_shared_rasterizer_colours();
    check_texture();
    check_odd_input();
    check_reset();
    check_reset_without_depth_memory();
    check_viewport_depth();
    check_mag_filter();
    check_blend_weights(); /* last: it was a read past the array */
    return w2a_finish("d3d9_depth_texture");
}
