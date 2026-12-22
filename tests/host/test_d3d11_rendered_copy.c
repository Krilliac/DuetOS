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

    /* A half is rounded, not cut: 127 / 255 = 0x37F8, cut 0x37F7. */
    ID3D11Texture2DImpl* t = texture(1, 1, 10, NULL);
    clear(t, 127.5f / 255.0f, 0, 0, 0);
    RigMapped m;
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data[0] == 0xF8 && m.data[1] == 0x37 && m.data[2] == 0 && m.data[3] == 0);
    tx_Release(t);

    /* A8 is the alpha channel, not red. */
    t = texture(3, 2, 65, NULL);
    clear(t, 1, 0, 0, 127.5f / 255.0f);
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data && m.data[0] == 0x7F && m.data[m.row_pitch + 2u] == 0x7F);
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

/* What the fixed 3D path (a vertex constant buffer, no valid shader) draws with
 * `t` bound: its texel, or white when it does not texture at all. */
static DWORD drawn_with(ID3D11Texture2DImpl* t)
{
    static const struct
    {
        const char* name;
        UINT index, format, slot, offset, slot_class, step;
    } kElems[2] = {{"POSITION", 0, 2, 0, 0, 0, 0}, {"TEXCOORD", 0, 16, 0, 16, 0, 0}};
    static const float kQuad[6][6] = {{-1, 1, 0, 1, 0, 0}, {1, 1, 0, 1, 1, 0},  {1, -1, 0, 1, 1, 1},
                                      {-1, 1, 0, 1, 0, 0}, {1, -1, 0, 1, 1, 1}, {-1, -1, 0, 1, 0, 1}};
    static const float kIdentity[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};
    const RigInitData quad = {kQuad, 0, 0}, matrix = {kIdentity, 0, 0};
    const UINT vb_desc[6] = {sizeof(kQuad), 0, 1, 0, 0, 0}, cb_desc[6] = {sizeof(kIdentity), 0, 4, 0, 0, 0};
    void *il = NULL, *vb = NULL, *cb = NULL, *srv = NULL, *rtv = NULL;
    ID3D11Texture2DImpl* target = texture(8, 8, 87, NULL);
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, kElems, 2, NULL, 0, &il) == DX_S_OK);
    W2A_EXPECT(dev_CreateBuffer(g_rig_dev, vb_desc, &quad, &vb) == DX_S_OK);
    W2A_EXPECT(dev_CreateBuffer(g_rig_dev, cb_desc, &matrix, &cb) == DX_S_OK);
    W2A_EXPECT(dev_CreateShaderResourceView(g_rig_dev, t, NULL, &srv) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, target, NULL, &rtv) == DX_S_OK);

    ID3D11BufferImpl* const vbs[1] = {(ID3D11BufferImpl*)vb};
    ID3D11BufferImpl* const cbs[1] = {(ID3D11BufferImpl*)cb};
    ID3D11SRVImpl* const srvs[1] = {(ID3D11SRVImpl*)srv};
    ID3D11RTVImpl* const rtvs[1] = {(ID3D11RTVImpl*)rtv};
    const UINT stride = sizeof(kQuad[0]), offset = 0;
    ctx_ClearState(g_rig_ctx);
    ctx_IASetInputLayout(g_rig_ctx, (ID3D11InputLayoutImpl*)il);
    ctx_IASetVertexBuffers(g_rig_ctx, 0, 1, vbs, &stride, &offset);
    ctx_IASetPrimitiveTopology(g_rig_ctx, 4);
    ctx_VSSetConstantBuffers(g_rig_ctx, 0, 1, cbs);
    ctx_PSSetShaderResources(g_rig_ctx, 0, 1, srvs);
    ctx_OMSetRenderTargets(g_rig_ctx, 1, rtvs, NULL);
    ctx_Draw(g_rig_ctx, 6, 0);
    ctx_ClearState(g_rig_ctx);

    const DWORD px = rig_pixel(target, 5, 3);
    rtv_Release((ID3D11RTVImpl*)rtv);
    srv_Release((ID3D11SRVImpl*)srv);
    buf_Release((ID3D11BufferImpl*)cb);
    buf_Release((ID3D11BufferImpl*)vb);
    il_Release((ID3D11InputLayoutImpl*)il);
    tx_Release(target);
    return px;
}

/* A rendered texture stays a texture for the fixed 3D path when the CPU reads it. */
static void check_fixed_3d_path(void)
{
    static const UINT kFormats[] = {10, 2, 24, 61, 28, 29, 87, 88};
    BYTE bytes[4 * 4 * 16];
    memset(bytes, 0x35, sizeof(bytes));
    for (size_t i = 0; i < sizeof(kFormats) / sizeof(kFormats[0]); ++i)
    {
        const UINT f = kFormats[i];
        const RigInitData init = {bytes, 64, 0};
        const UINT box[6] = {0, 0, 0, 2, 2, 1};
        RigMapped m;
        ID3D11Texture2DImpl* t = texture(4, 4, f, NULL);
        clear(t, 1, 0, 0, 1);
        expect_color("3D path, rendered", f, drawn_with(t), 0xFFFF0000u);
        W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
        expect_color("3D path, after Map", f, drawn_with(t), 0xFFFF0000u);

        ID3D11Texture2DImpl* copy = texture(4, 4, f, NULL);
        ctx_CopyResource(g_rig_ctx, copy, t);
        expect_color("3D path, copy after Map", f, drawn_with(copy), 0xFFFF0000u);
        tx_Release(copy);

        /* A region of it in uploaded bytes: this reads the source's bytes too. */
        clear(t, 0, 0, 1, 1);
        copy = texture(4, 4, f, &init);
        ctx_CopySubresourceRegion(g_rig_ctx, copy, 0, 2, 0, 0, t, 0, box);
        expect_color("3D path, region source", f, drawn_with(t), 0xFF0000FFu);
        expect_color("3D path, region", f, drawn_with(copy), 0xFF0000FFu);
        tx_Release(copy);
        tx_Release(t);

        /* A 1 x 1 texture is folded into the object colour instead of sampled. */
        t = texture(1, 1, f, NULL);
        clear(t, 1, 0, 0, 1);
        W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
        expect_color("3D path, 1 x 1", f, drawn_with(t), 0xFFFF0000u);
        tx_Release(t);
    }
}

/* A pixel shader that returns the vertex colour: mov o0, v1; ret. */
static void* color_shader(void)
{
    static const UINT kBlob[] = {
        0x43425844u, 0,  0,           0,           0, 1,           19 * 4, 1,
        36,              /* "DXBC", one chunk at byte 36 */
        0x58454853u, 32, /* "SHEX" */
        0x50,        8,  0x05000036u, 0x001020F2u, 0, 0x00101E46u, 1,      0x0100003Eu,
    };
    void* ps = NULL;
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, kBlob, sizeof(kBlob), NULL, &ps) == DX_S_OK);
    W2A_EXPECT(ps && ((ID3D11ShaderImpl*)ps)->prog && ((ID3D11ShaderImpl*)ps)->prog->valid);
    return ps;
}

/* Each way to draw turns an uploaded R8G8B8A8 picture round before painting. */
static void check_draw_over_upload(void)
{
    static const char* const kWays[] = {"plain", "blend state", "pixel shader", "constant buffer"};
    static const float kIdentity[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};
    const UINT cb_desc[6] = {sizeof(kIdentity), 0, 4, 0, 0, 0};
    const RigInitData matrix = {kIdentity, 0, 0};
    UINT blend_desc[10] = {0, 0, 1, 2, 1, 1, 2, 1, 1, 15}; /* on: ONE, ZERO, ADD */
    BYTE red[8 * 4 * 4];
    for (size_t p = 0; p < sizeof(red); ++p)
        red[p] = (BYTE)(p % 4 == 0 || p % 4 == 3 ? 0xFF : 0);
    const RigInitData init = {red, 32, 0};
    for (UINT way = 0; way < 4; ++way)
    {
        void *bs = NULL, *ps = NULL, *cb = NULL;
        ctx_ClearState(g_rig_ctx);
        if (way == 1)
        {
            W2A_EXPECT(dev_CreateBlendState(g_rig_dev, blend_desc, &bs) == DX_S_OK);
            ctx_OMSetBlendState(g_rig_ctx, (ID3D11StateImpl*)bs, NULL, 0xFFFFFFFFu);
            state_Release((ID3D11StateImpl*)bs);
        }
        else if (way == 2)
        {
            ps = color_shader();
            ctx_PSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)ps, NULL, 0);
            shader_Release((ID3D11ShaderImpl*)ps);
        }
        else if (way == 3)
        {
            W2A_EXPECT(dev_CreateBuffer(g_rig_dev, cb_desc, &matrix, &cb) == DX_S_OK);
            ID3D11BufferImpl* const cbs[1] = {(ID3D11BufferImpl*)cb};
            ctx_VSSetConstantBuffers(g_rig_ctx, 0, 1, cbs);
            buf_Release((ID3D11BufferImpl*)cb);
        }
        ID3D11Texture2DImpl* t = texture(8, 4, 28, &init);
        draw_columns(t, 0, 4, 0, 0, 1);
        expect_color(kWays[way], 28, sampled(t, 1, 2), 0xFF0000FFu);
        expect_color(kWays[way], 28, sampled(t, 6, 2), 0xFFFF0000u);
        /* R, G, B, A in memory. */
        expect_color(kWays[way], 28, rig_pixel(t, 1, 2), 0xFFFF0000u);
        expect_color(kWays[way], 28, rig_pixel(t, 6, 2), 0xFF0000FFu);
        tx_Release(t);
    }
    ctx_ClearState(g_rig_ctx);
}

/* An upload over a rendered picture of a two-store format: the bytes around it
 * are the picture's, and samplers do not go on showing what was replaced. */
static void check_upload_over_render(void)
{
    BYTE bytes[4 * 4 * 8];
    memset(bytes, 0x35, sizeof(bytes));
    const UINT box[6] = {1, 1, 0, 3, 2, 1};
    RigMapped m;
    ID3D11Texture2DImpl* t = texture(4, 4, 10, NULL);
    ID3D11Texture2DImpl* back = tex_wrap(d3d11_bb_create(NULL, 4, 4), 1);

    clear(t, 1, 1, 1, 1);
    ctx_UpdateSubresource(g_rig_ctx, t, 0, box, bytes, 16, 0);
    expect_color("under a partial upload", 10, sampled(t, 1, 1) & 0xFFFFFFu, 0u);
    expect_color("under a partial upload", 10, sampled(t, 2, 1) & 0xFFFFFFu, 0u);
    expect_color("left of it", 10, sampled(t, 0, 1), 0xFFFFFFFFu);
    expect_color("right of it", 10, sampled(t, 3, 1), 0xFFFFFFFFu);
    expect_color("below it", 10, sampled(t, 1, 2), 0xFFFFFFFFu);
    W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
    W2A_EXPECT(m.data[0] == 0x00 && m.data[1] == 0x3C);
    W2A_EXPECT(m.data[m.row_pitch + 7u] == 0x3C && m.data[m.row_pitch + 8u] == 0x35);
    W2A_EXPECT(m.data[m.row_pitch + 23u] == 0x35 && m.data[m.row_pitch + 25u] == 0x3C);
    W2A_EXPECT(m.data[3u * m.row_pitch + 31u] == 0x3C);

    for (int settled = 0; settled < 2; ++settled)
    {
        clear(t, 1, 0, 0, 1);
        if (settled)
            W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
        ctx_UpdateSubresource(g_rig_ctx, t, 0, NULL, bytes, 32, 0);
        expect_color("whole upload", 10, sampled(t, 3, 3) & 0xFFFFFFu, 0u);
        ctx_CopyResource(g_rig_ctx, back, t);
        expect_color("whole upload in the back buffer", 10, rig_pixel(back, 3, 3) & 0xFFFFFFu, 0u);

        clear(t, 1, 0, 0, 1);
        if (settled)
            W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_READ, 0, &m) == DX_S_OK);
        W2A_EXPECT(ctx_Map(g_rig_ctx, t, 0, D3D11_MAP_WRITE_DISCARD, 0, &m) == DX_S_OK);
        expect_color("discarded", 10, sampled(t, 0, 0) & 0xFFFFFFu, 0u);
    }
    tx_Release(back);
    tx_Release(t);
}

int main(void)
{
    rig_open();
    check_copy_keeps_the_picture();
    check_readback();
    check_rgba8_order();
    check_mixed_copies();
    check_four_byte_formats();
    check_fixed_3d_path();
    check_draw_over_upload();
    check_upload_over_render();
    rig_close();
    return w2a_finish("d3d11_rendered_copy");
}
