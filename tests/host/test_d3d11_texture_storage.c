/* D3D11 texture storage follows the descriptor: size, bytes per texel and mip
 * count are honoured or refused, never silently changed. */
#include "d3d11_host_rig.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

static void check_large_texture(void)
{
    ID3D11Texture2DImpl* t = NULL;
    const HRESULT hr = rig_texture(2048, 2048, 1, 28, NULL, &t);
    if (hr == DX_S_OK)
    {
        RigMapped m;
        W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_WRITE, 0, &m) == DX_S_OK);
        W2A_EXPECT(m.row_pitch >= 2048u * 4u);
        W2A_EXPECT(m.depth_pitch >= m.row_pitch * 2048u);
        tx_Release(t);
    }
    W2A_EXPECT(rig_texture(2048, 16, 1, 28, NULL, &t) == DX_S_OK);
    RigTexDesc d;
    tx_GetDesc(t, &d);
    W2A_EXPECT(d.width == 2048u && d.height == 16u && d.mip_levels == 1u && d.array_size == 1u);
    tx_Release(t);
    W2A_EXPECT(rig_texture(16385, 1, 1, 28, NULL, &t) == DX_E_INVALIDARG);
    W2A_EXPECT(t == NULL);
}

static void check_wide_texel(void)
{
    enum
    {
        kBytes = 64 * 16
    };
    ID3D11Texture2DImpl* t = NULL;
    BYTE* rows = (BYTE*)malloc(kBytes * 64);
    for (int i = 0; i < kBytes * 64; ++i)
        rows[i] = (BYTE)(i * 7 + i / 251);
    const RigInitData init = {rows, kBytes, 0};
    W2A_EXPECT(rig_texture(64, 64, 1, 2 /* R32G32B32A32_FLOAT */, &init, &t) == DX_S_OK);
    RigMapped m;
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.row_pitch >= kBytes);
    if (m.row_pitch >= kBytes)
    {
        W2A_EXPECT(memcmp(m.data + 63u * (size_t)m.row_pitch, rows + 63 * kBytes, kBytes) == 0);
        memset(rows, 0x5A, kBytes * 64);
        ctx_UpdateSubresource(g_rig_ctx, t, 0, NULL, rows, kBytes, 0);
        W2A_EXPECT(m.data[0] == 0x5A && m.data[63u * (size_t)m.row_pitch + kBytes - 1] == 0x5A);

        /* A copy keeps every byte of the texel, with and without a box. */
        ID3D11Texture2DImpl* c = NULL;
        W2A_EXPECT(rig_texture(64, 64, 1, 2, NULL, &c) == DX_S_OK);
        RigMapped cm;
        const UINT box[6] = {60, 60, 0, 64, 64, 1};
        ctx_CopySubresourceRegion(g_rig_ctx, c, 0, 0, 0, 0, t, 0, box);
        W2A_EXPECT(ctx_Map(g_rig_ctx, c, 0, D3D11_MAP_READ, 0, &cm) == DX_S_OK);
        W2A_EXPECT(cm.data[3u * (size_t)cm.row_pitch + 63] == 0x5A && cm.data[64] == 0);
        ctx_CopyResource(g_rig_ctx, c, t);
        W2A_EXPECT(cm.data[63u * (size_t)cm.row_pitch + kBytes - 1] == 0x5A);
        tx_Release(c);
    }
    tx_Release(t);
    free(rows);
}

/* Depth, typeless and 1- / 2-byte formats are created with their own pitch. */
static void check_other_formats(void)
{
    static const struct
    {
        UINT format, texel;
    } kCases[] = {{40, 4}, {45, 4}, {44, 4}, {55, 2}, {53, 2}, {20, 8}, {61, 1}, {49, 2}, {10, 8}, {90, 4}};
    for (size_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        ID3D11Texture2DImpl* t = NULL;
        W2A_EXPECT(rig_texture(16, 8, 1, kCases[i].format, NULL, &t) == DX_S_OK);
        if (!t)
            continue;
        RigMapped m;
        W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
        W2A_EXPECT(m.row_pitch == 16u * kCases[i].texel);
        W2A_EXPECT(m.depth_pitch == m.row_pitch * 8u);
        tx_Release(t);
    }
}

static void check_mip_upload(void)
{
    ID3D11Texture2DImpl* t = NULL;
    W2A_EXPECT(rig_texture(4, 4, 0, 87, NULL, &t) == DX_S_OK); /* 0 = the full chain */
    RigTexDesc d;
    tx_GetDesc(t, &d);
    W2A_EXPECT(d.mip_levels == 3u);
    tx_Release(t);

    W2A_EXPECT(rig_texture(4, 4, 3, 87, NULL, &t) == DX_S_OK);
    tx_GetDesc(t, &d);
    W2A_EXPECT(d.mip_levels == 3u);
    DWORD red[16];
    for (int i = 0; i < 16; ++i)
        red[i] = 0xFFFF0000u;
    ctx_UpdateSubresource(g_rig_ctx, t, 0, NULL, red, 16, 0);
    RigMapped m;
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 1, D3D11_MAP_WRITE, 0, &m) != DX_S_OK);
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 3, D3D11_MAP_WRITE, 0, &m) != DX_S_OK);

    /* Level 1 is 2 x 2: exactly 16 bytes, so reading more trips ASan. */
    DWORD* green = (DWORD*)malloc(16);
    for (int i = 0; i < 4; ++i)
        green[i] = 0xFF00FF00u;
    ctx_CopySubresourceRegion(g_rig_ctx, t, 1, 0, 0, 0, t, 0, NULL);
    ctx_UpdateSubresource(g_rig_ctx, t, 1, NULL, green, 8, 0);
    for (UINT i = 0; i < 16; ++i)
        W2A_EXPECT(rig_pixel(t, i % 4, i / 4) == 0xFFFF0000u);
    free(green);
    tx_Release(t);
}

int main(void)
{
    rig_open();
    check_large_texture();
    check_wide_texel();
    check_other_formats();
    printf("before mip upload: %d failure(s)\n", g_w2a_failures);
    fflush(stdout);
    check_mip_upload();
    rig_close();
    return w2a_finish("d3d11_texture_storage");
}
