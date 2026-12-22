/* tests/host/d3d11_host_rig.h -- includes the shipping d3d11.c and wraps the
 * handful of calls the d3d11 host tests share. See dx_host_env.h. */
#ifndef DUETOS_D3D11_HOST_RIG_H
#define DUETOS_D3D11_HOST_RIG_H

#include "dx_host_env.h"

#define __declspec(x)
#include "../../userland/libs/d3d11/d3d11.c"
#undef __declspec

typedef struct RigVertex
{
    float pos[4];
    float col[4];
} RigVertex;

typedef struct RigMapped
{
    BYTE* data;
    UINT row_pitch;
    UINT depth_pitch;
} RigMapped;

/* D3D11_TEXTURE2D_DESC (44 bytes). */
typedef struct RigTexDesc
{
    UINT width, height, mip_levels, array_size, format;
    UINT sample_count, sample_quality, usage, bind_flags, cpu_access, misc_flags;
} RigTexDesc;

/* D3D11_SUBRESOURCE_DATA (16 bytes). */
typedef struct RigInitData
{
    const void* mem;
    UINT row_pitch;
    UINT slice_pitch;
} RigInitData;

static ID3D11DeviceImpl* g_rig_dev;
static ID3D11ContextImpl* g_rig_ctx;

static void rig_open(void)
{
    void* dev = NULL;
    void* ctx = NULL;
    W2A_EXPECT(D3D11CreateDevice(NULL, 1, NULL, 0, NULL, 0, 7, &dev, NULL, &ctx) == DX_S_OK);
    g_rig_dev = (ID3D11DeviceImpl*)dev;
    g_rig_ctx = (ID3D11ContextImpl*)ctx;
}

static void rig_close(void)
{
    ctx_ClearState(g_rig_ctx);
    ctx_Release(g_rig_ctx);
    dev_Release(g_rig_dev);
}

static HRESULT rig_texture(UINT w, UINT h, UINT mips, UINT format, const RigInitData* init, ID3D11Texture2DImpl** out)
{
    RigTexDesc d;
    memset(&d, 0, sizeof(d));
    d.width = w;
    d.height = h;
    d.mip_levels = mips;
    d.array_size = 1;
    d.format = format;
    d.sample_count = 1;
    void* tex = NULL;
    const HRESULT hr = dev_CreateTexture2D(g_rig_dev, &d, init, &tex);
    *out = (ID3D11Texture2DImpl*)tex;
    return hr;
}

/* Position + colour input layout, triangle list, `count` vertices at slot 0. */
static ID3D11BufferImpl* rig_bind_vertices(const RigVertex* v, UINT count)
{
    static const struct
    {
        const char* name;
        UINT index, format, slot, offset, slot_class, step;
    } kElems[2] = {{"POSITION", 0, 2, 0, 0, 0, 0}, {"COLOR", 0, 2, 0, 16, 0, 0}};
    void* il = NULL;
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, kElems, 2, NULL, 0, &il) == DX_S_OK);
    ctx_IASetInputLayout(g_rig_ctx, (ID3D11InputLayoutImpl*)il);
    il_Release((ID3D11InputLayoutImpl*)il);

    const UINT desc[6] = {(UINT)(count * sizeof(RigVertex)), 0, 1, 0, 0, 0};
    void* vb = NULL;
    W2A_EXPECT(dev_CreateBuffer(g_rig_dev, desc, NULL, &vb) == DX_S_OK);
    ID3D11BufferImpl* b = (ID3D11BufferImpl*)vb;
    ctx_UpdateSubresource(g_rig_ctx, b, 0, NULL, v, 0, 0);
    ID3D11BufferImpl* const bufs[1] = {b};
    const UINT stride = (UINT)sizeof(RigVertex), offset = 0;
    ctx_IASetVertexBuffers(g_rig_ctx, 0, 1, bufs, &stride, &offset);
    ctx_IASetPrimitiveTopology(g_rig_ctx, 4);
    return b;
}

/* A quad over the whole target at depth z. */
static void rig_quad(float z, float r, float g, float b)
{
    const RigVertex v[6] = {
        {{-1, 1, z, 1}, {r, g, b, 1}}, {{1, 1, z, 1}, {r, g, b, 1}},   {{1, -1, z, 1}, {r, g, b, 1}},
        {{-1, 1, z, 1}, {r, g, b, 1}}, {{1, -1, z, 1}, {r, g, b, 1}}, {{-1, -1, z, 1}, {r, g, b, 1}},
    };
    ID3D11BufferImpl* vb = rig_bind_vertices(v, 6);
    ctx_Draw(g_rig_ctx, 6, 0);
    buf_Release(vb);
}

static DWORD rig_pixel(ID3D11Texture2DImpl* tex, UINT x, UINT y)
{
    RigMapped m;
    memset(&m, 0, sizeof(m));
    if (ctx_Map(g_rig_ctx, tex, 0, D3D11_MAP_READ, 0, &m) != DX_S_OK || !m.data)
        return 0xDEADBEEFu;
    DWORD px;
    memcpy(&px, m.data + (size_t)y * m.row_pitch + (size_t)x * 4u, 4);
    ctx_Unmap(g_rig_ctx, tex, 0);
    return px;
}

#endif /* DUETOS_D3D11_HOST_RIG_H */
