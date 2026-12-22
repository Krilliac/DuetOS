/* D3D11: what a program renders survives CopyResource, sampling and Map, for
 * formats the rasteriser does not paint in their own layout, and an upload is
 * never shown in the wrong colours. */
#include "d3d11_host_rig.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

static ID3D11Texture2DImpl* texture(UINT w, UINT h, UINT format, const RigInitData* init)
{
    ID3D11Texture2DImpl* t = NULL;
    W2A_EXPECT(rig_texture(w, h, 1, format, init, &t) == DX_S_OK);
    return t;
}

static void clear(ID3D11Texture2DImpl* t, float r, float g, float b, float a)
{
    void* rtv = NULL;
    const float c[4] = {r, g, b, a};
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, t, NULL, &rtv) == DX_S_OK);
    ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, c);
    rtv_Release((ID3D11RTVImpl*)rtv);
}

/* Fill x0 <= x < x1 of a width-wide target with a colour, by drawing. */
static void draw_columns(ID3D11Texture2DImpl* t, float x0, float x1, float r, float g, float b)
{
    void* rtv = NULL;
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, t, NULL, &rtv) == DX_S_OK);
    ID3D11RTVImpl* const views[1] = {(ID3D11RTVImpl*)rtv};
    ctx_OMSetRenderTargets(g_rig_ctx, 1, views, NULL);
    const float l = x0 * 2.0f / (float)t->bb->width - 1.0f, e = x1 * 2.0f / (float)t->bb->width - 1.0f;
    const RigVertex v[6] = {
        {{l, 1, 0, 1}, {r, g, b, 1}}, {{e, 1, 0, 1}, {r, g, b, 1}},  {{e, -1, 0, 1}, {r, g, b, 1}},
        {{l, 1, 0, 1}, {r, g, b, 1}}, {{e, -1, 0, 1}, {r, g, b, 1}}, {{l, -1, 0, 1}, {r, g, b, 1}},
    };
    ID3D11BufferImpl* vb = rig_bind_vertices(v, 6);
    ctx_Draw(g_rig_ctx, 6, 0);
    buf_Release(vb);
    ctx_OMSetRenderTargets(g_rig_ctx, 0, NULL, NULL);
    rtv_Release((ID3D11RTVImpl*)rtv);
}

/* The texel a pixel shader reads through an SRV at t0, as 0xAARRGGBB. */
static DWORD sampled(ID3D11Texture2DImpl* t, int x, int y)
{
    void* srv = NULL;
    W2A_EXPECT(dev_CreateShaderResourceView(g_rig_dev, t, NULL, &srv) == DX_S_OK);
    ID3D11SRVImpl* const views[1] = {(ID3D11SRVImpl*)srv};
    ctx_PSSetShaderResources(g_rig_ctx, 0, 1, views);
    DxrPipelineState pipe;
    memset(&pipe, 0, sizeof(pipe));
    ctx_fill_common_pipe(g_rig_ctx, &pipe, t->bb);
    const DxbcVec4 c = dxbc_tex_fetch(&pipe.ps_tex[0], x, y);
    ID3D11SRVImpl* const none[1] = {NULL};
    ctx_PSSetShaderResources(g_rig_ctx, 0, 1, none);
    srv_Release((ID3D11SRVImpl*)srv);
    DWORD out = 0;
    static const int kShift[4] = {16, 8, 0, 24};
    for (int i = 0; i < 4; ++i)
        out |= (DWORD)(c.c[i] * 255.0f + 0.5f) << kShift[i];
    return out;
}

static void expect_color(const char* what, UINT format, DWORD got, DWORD want)
{
    if (got != want)
        printf("%s, format %u: got %08x, want %08x\n", what, format, (unsigned)got, (unsigned)want);
    W2A_EXPECT(got == want);
}

/* An HDR renderer's scene copy: render, copy, sample the copy. */
static void check_copy_keeps_the_picture(void)
{
    static const UINT kFormats[] = {10, 2, 11, 24, 26, 41, 49, 61, 85, 28, 27, 87};
    for (size_t i = 0; i < sizeof(kFormats) / sizeof(kFormats[0]); ++i)
    {
        const UINT f = kFormats[i];
        ID3D11Texture2DImpl* src = texture(16, 8, f, NULL);
        ID3D11Texture2DImpl* dst = texture(16, 8, f, NULL);
        clear(src, 1, 0, 0, 1);
        expect_color("target", f, sampled(src, 3, 3), 0xFFFF0000u);
        ctx_CopyResource(g_rig_ctx, dst, src);
        expect_color("whole copy", f, sampled(dst, 15, 7), 0xFFFF0000u);

        clear(src, 0, 0, 1, 1);
        const UINT box[6] = {4, 2, 0, 8, 4, 1};
        ctx_CopySubresourceRegion(g_rig_ctx, dst, 0, 1, 5, 0, src, 0, box);
        expect_color("region", f, sampled(dst, 1, 5), 0xFF0000FFu);
        expect_color("region end", f, sampled(dst, 4, 6), 0xFF0000FFu);
        expect_color("beside region", f, sampled(dst, 5, 6), 0xFFFF0000u);
        expect_color("above region", f, sampled(dst, 1, 4), 0xFFFF0000u);

        /* The back buffer is always BGRA8, whatever the program asked for. */
        ID3D11Texture2DImpl* back = tex_wrap(d3d11_bb_create(NULL, 16, 8), 1);
        ctx_CopyResource(g_rig_ctx, back, src);
        expect_color("back buffer", f, rig_pixel(back, 9, 7), 0xFF0000FFu);
        tx_Release(back);
        tx_Release(dst);
        tx_Release(src);
    }
}

/* Render, copy to a staging texture, Map: the bytes are in the texture's format. */
static void check_readback(void)
{
    static const struct
    {
        UINT format, bytes;
        BYTE want[16]; /* red 1, green 0, blue 1, alpha 1 */
    } kCases[] = {
        {10, 8, {0x00, 0x3C, 0, 0, 0x00, 0x3C, 0x00, 0x3C}},
        {2, 16, {0, 0, 0x80, 0x3F, 0, 0, 0, 0, 0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F}},
        {11, 8, {0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}},
        {24, 4, {0xFF, 0x03, 0xF0, 0xFF}},
        {26, 4, {0xC0, 0x03, 0x00, 0x78}},
        {41, 4, {0, 0, 0x80, 0x3F}},
        {49, 2, {0xFF, 0}},
        {61, 1, {0xFF}},
        {28, 4, {0xFF, 0, 0xFF, 0xFF}},
        {87, 4, {0xFF, 0, 0xFF, 0xFF}},
    };
    for (size_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        ID3D11Texture2DImpl* src = texture(5, 3, kCases[i].format, NULL);
        ID3D11Texture2DImpl* staging = texture(5, 3, kCases[i].format, NULL);
        clear(src, 1, 0, 1, 1);
        ctx_CopyResource(g_rig_ctx, staging, src);
        RigMapped m;
        W2A_EXPECT(ctx_Map(g_rig_ctx, staging, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
        const BYTE* px = m.data + 2u * (size_t)m.row_pitch + 4u * kCases[i].bytes;
        if (!m.data || memcmp(px, kCases[i].want, kCases[i].bytes) != 0)
        {
            printf("readback of format %u is wrong\n", kCases[i].format);
            W2A_EXPECT(!"readback");
        }
        tx_Release(staging);
        tx_Release(src);
    }

    /* A half is rounded, not cut: 128 / 255 = 0x3804. */
    ID3D11Texture2DImpl* t = texture(1, 1, 10, NULL);
    clear(t, 128.5f / 255.0f, 0, 0, 0);
    RigMapped m;
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data[0] == 0x04 && m.data[1] == 0x38 && m.data[2] == 0 && m.data[3] == 0);
    tx_Release(t);

    /* No conversion to B5G6R5: say so instead of returning zeros. */
    t = texture(4, 4, 85, NULL);
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    clear(t, 1, 1, 1, 1);
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) != DX_S_OK && m.data == NULL);
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_WRITE_DISCARD, 0, &m) == DX_S_OK);
    tx_Release(t);
}

/* Red and blue stay where they belong when uploads, draws and reads alternate. */
static void check_rgba8_order(void)
{
    static const UINT kFormats[] = {28, 29, 27};
    for (size_t i = 0; i < sizeof(kFormats) / sizeof(kFormats[0]); ++i)
    {
        const UINT f = kFormats[i];
        BYTE red[8 * 4 * 4];
        for (size_t p = 0; p < sizeof(red); p += 4)
        {
            red[p] = 0xFF;
            red[p + 1] = 0;
            red[p + 2] = 0;
            red[p + 3] = 0xFF;
        }
        const RigInitData init = {red, 32, 0};
        ID3D11Texture2DImpl* t = texture(8, 4, f, &init);
        expect_color("upload", f, sampled(t, 6, 1), 0xFFFF0000u);

        ID3D11Texture2DImpl* back = tex_wrap(d3d11_bb_create(NULL, 8, 4), 1);
        ctx_CopyResource(g_rig_ctx, back, t);
        expect_color("upload to back buffer", f, rig_pixel(back, 6, 1), 0xFFFF0000u);
        tx_Release(back);

        draw_columns(t, 0, 4, 0, 0, 1);
        expect_color("drawn", f, sampled(t, 1, 1), 0xFF0000FFu);
        expect_color("beside the draw", f, sampled(t, 6, 1), 0xFFFF0000u);

        /* An upload over a drawn picture. Row 0 is left out: the integer fill
         * rule in dx_raster.h does not cover it. */
        const UINT box[6] = {1, 2, 0, 2, 3, 1};
        ctx_UpdateSubresource(g_rig_ctx, t, 0, box, red, 4, 0);
        expect_color("upload over a draw", f, sampled(t, 1, 2), 0xFFFF0000u);
        expect_color("beside that upload", f, sampled(t, 2, 2), 0xFF0000FFu);

        /* Memory order is R, G, B, A: a little-endian DWORD reads 0xAABBGGRR. */
        expect_color("mapped upload", f, rig_pixel(t, 6, 1), 0xFF0000FFu);
        expect_color("mapped draw", f, rig_pixel(t, 1, 1), 0xFFFF0000u);
        expect_color("after Map", f, sampled(t, 1, 1), 0xFF0000FFu);
        draw_columns(t, 4, 8, 0, 1, 0);
        expect_color("drawn after Map", f, sampled(t, 6, 1), 0xFF00FF00u);
        expect_color("kept after Map", f, sampled(t, 1, 1), 0xFF0000FFu);
        tx_Release(t);
    }
}

/* Uploaded bytes and rendered pixels of a two-store format in one texture. */
static void check_mixed_copies(void)
{
    BYTE bytes[4 * 4 * 8];
    memset(bytes, 0x35, sizeof(bytes));
    const RigInitData init = {bytes, 32, 0};
    const UINT box[6] = {0, 0, 0, 2, 4, 1};
    RigMapped m;

    ID3D11Texture2DImpl* up = texture(4, 4, 10, &init);
    ID3D11Texture2DImpl* drawn = texture(4, 4, 10, NULL);
    clear(drawn, 1, 1, 1, 1);
    /* A rendered region into uploaded bytes keeps the bytes around it. */
    ctx_CopySubresourceRegion(g_rig_ctx, up, 0, 2, 0, 0, drawn, 0, box);
    W2A_EXPECT(ctx_Map(g_rig_ctx, up, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data[0] == 0x35 && m.data[15] == 0x35);
    W2A_EXPECT(m.data[16] == 0x00 && m.data[17] == 0x3C && m.data[31] == 0x3C);

    /* An uploaded region into a rendered picture keeps the picture around it. */
    ID3D11Texture2DImpl* target = texture(4, 4, 10, NULL);
    clear(target, 1, 1, 1, 1);
    ctx_CopySubresourceRegion(g_rig_ctx, target, 0, 0, 0, 0, up, 0, box);
    ctx_UpdateSubresource(g_rig_ctx, target, 0, (const UINT[6]){3, 3, 0, 4, 4, 1}, bytes, 8, 0);
    W2A_EXPECT(ctx_Map(g_rig_ctx, target, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data[0] == 0x35 && m.data[15] == 0x35);
    W2A_EXPECT(m.data[16] == 0x00 && m.data[17] == 0x3C);
    W2A_EXPECT(m.data[3u * m.row_pitch + 24u] == 0x35);

    /* A whole upload replaces the picture. */
    clear(target, 1, 1, 1, 1);
    ctx_UpdateSubresource(g_rig_ctx, target, 0, NULL, bytes, 32, 0);
    W2A_EXPECT(ctx_Map(g_rig_ctx, target, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data[17] == 0x35);
    tx_Release(target);
    tx_Release(drawn);
    tx_Release(up);
}

/* Four bytes per texel, but not four 8-bit channels: never shown as BGRA8. */
static void check_four_byte_formats(void)
{
    static const UINT kFormats[] = {23, 24, 26, 34, 35, 39, 41, 42, 67, 89};
    const DWORD one[4] = {0x3F800000u, 0x3F800000u, 0x3F800000u, 0x3F800000u};
    const RigInitData init = {one, 8, 0};
    for (size_t i = 0; i < sizeof(kFormats) / sizeof(kFormats[0]); ++i)
    {
        ID3D11Texture2DImpl* t = texture(2, 2, kFormats[i], &init);
        expect_color("uploaded", kFormats[i], sampled(t, 1, 1) & 0xFFFFFFu, 0u);
        expect_color("bytes", kFormats[i], rig_pixel(t, 1, 1), one[3]);
        tx_Release(t);
    }
}

int main(void)
{
    rig_open();
    check_copy_keeps_the_picture();
    check_readback();
    check_rgba8_order();
    check_mixed_copies();
    check_four_byte_formats();
    rig_close();
    return w2a_finish("d3d11_rendered_copy");
}
