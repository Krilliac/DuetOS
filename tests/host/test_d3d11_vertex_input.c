/* D3D11 input assembler: element offsets, semantic names and indexes, element
 * formats, SV_VertexID / SV_InstanceID and per-instance data, read back as the
 * colours a vertex shader passes on. */
#include "d3d11_host_rig.h"
#include "dxbc_build.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

/* D3D11_INPUT_ELEMENT_DESC (32 bytes on x64). */
typedef struct Elem
{
    const char* name;
    UINT index, format, slot, offset, slot_class, step;
} Elem;
#define APPEND 0xFFFFFFFFu

static ID3D11Texture2DImpl* g_target;

static void target_open(void)
{
    void* rtv = NULL;
    W2A_EXPECT(rig_texture(16, 16, 1, 87, NULL, &g_target) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, g_target, NULL, &rtv) == DX_S_OK);
    ID3D11RTVImpl* const views[1] = {(ID3D11RTVImpl*)rtv};
    ctx_OMSetRenderTargets(g_rig_ctx, 1, views, NULL);
    const float grey[4] = {0.5f, 0.5f, 0.5f, 1.0f};
    ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, grey);
    rtv_Release((ID3D11RTVImpl*)rtv);
    ctx_IASetPrimitiveTopology(g_rig_ctx, 4);
}
static void target_close(void)
{
    ctx_ClearState(g_rig_ctx);
    tx_Release(g_target);
}
#define GREY 0xFF7F7F7Fu

static void expect_px(const char* what, UINT x, UINT y, DWORD want)
{
    const DWORD got = rig_pixel(g_target, x, y);
    if (got != want)
        printf("%s (%u, %u): got %08x, want %08x\n", what, x, y, (unsigned)got, (unsigned)want);
    W2A_EXPECT(got == want);
}

static void bind_layout(const Elem* el, UINT n)
{
    void* il = NULL;
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, el, n, NULL, 0, &il) == DX_S_OK && il);
    ctx_IASetInputLayout(g_rig_ctx, (ID3D11InputLayoutImpl*)il);
    if (il)
        il_Release((ID3D11InputLayoutImpl*)il);
}

static void bind_buffer(UINT slot, const void* data, UINT bytes, UINT stride)
{
    const UINT desc[6] = {bytes, 0, 1, 0, 0, 0};
    const RigInitData init = {data, 0, 0};
    void* vb = NULL;
    W2A_EXPECT(dev_CreateBuffer(g_rig_dev, desc, &init, &vb) == DX_S_OK);
    ID3D11BufferImpl* const bufs[1] = {(ID3D11BufferImpl*)vb};
    const UINT offset = 0;
    ctx_IASetVertexBuffers(g_rig_ctx, slot, 1, bufs, &stride, &offset);
    buf_Release((ID3D11BufferImpl*)vb);
}

static const SigEl kOut[2] = {{"SV_Position", 0, 1, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};

static void bind_shaders(const SigEl* in, UINT n_in, const UINT* body, UINT words)
{
    static BYTE vs[4096], ps[4096];
    static const SigEl kTarget[1] = {{"SV_Target", 0, 0, 3, 0, 15}};
    const UINT colour[] = {MOV(OUT(0), IN(1)), RET};
    void* v = NULL;
    void* p = NULL;
    const UINT vn = dxbc_build(vs, 1, in, n_in, kOut, 2, body, words);
    const UINT pn = dxbc_build(ps, 0, kOut, 2, kTarget, 1, colour, sizeof(colour) / 4);
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, vs, vn, NULL, &v) == DX_S_OK && v);
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, ps, pn, NULL, &p) == DX_S_OK && p);
    ctx_VSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)v, NULL, 0);
    ctx_PSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)p, NULL, 0);
    shader_Release((ID3D11ShaderImpl*)v);
    shader_Release((ID3D11ShaderImpl*)p);
}

/* o0 = the corner of a target-covering triangle for the vertex number in v<reg>. */
#define CORNER(reg)                                                                                                    \
    OP(32, 7), DST(0), INX(reg), IMM(1), OP(55, 9), DSTM(1, 1), SRCX(0), IMM(F(3.0f)), IMM(F(-1.0f)), OP(32, 7),       \
        DST(0), INX(reg), IMM(2), OP(55, 9), DSTM(1, 2), SRCX(0), IMM(F(-3.0f)), IMM(F(1.0f)), OP(54, 8), DSTM(1, 12), \
        IMM4(0.0f, 0.0f, 0.0f, 1.0f), MOV(OUT(0), SRC(1))

static const float kCover[3][3] = {{-1, 1, 0}, {3, 1, 0}, {-1, -3, 0}};

static void check_append_aligned(void)
{
    struct
    {
        float pos[3];
        BYTE tag;
        float col[4];
    } v[3];
    memset(v, 0, sizeof(v));
    for (int i = 0; i < 3; ++i)
    {
        memcpy(v[i].pos, kCover[i], 12);
        v[i].col[1] = 1.0f;
        v[i].col[3] = 1.0f;
    }
    /* A one-byte element between them: the next one is aligned to four bytes. */
    static const Elem kEl[3] = {
        {"POSITION", 0, 6, 0, 0, 0, 0}, {"TAG", 0, 61, 0, APPEND, 0, 0}, {"COLOR", 0, 2, 0, APPEND, 0, 0}};
    target_open();
    bind_layout(kEl, 3);
    bind_buffer(0, v, sizeof(v), sizeof(v[0]));
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("append aligned, no shader", 7, 7, 0xFF00FF00u);

    static const SigEl kIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    target_close();
    target_open();
    bind_layout(kEl, 3);
    bind_buffer(0, v, sizeof(v), sizeof(v[0]));
    bind_shaders(kIn, 2, pass, sizeof(pass) / 4);
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("append aligned, shader", 7, 7, 0xFF00FF00u);
    target_close();

    /* Each slot counts for itself, also when the elements alternate. */
    static const Elem kTwo[4] = {{"POSITION", 0, 6, 0, APPEND, 0, 0},
                                 {"NORMAL", 0, 6, 1, APPEND, 0, 0},
                                 {"TEXCOORD", 0, 16, 0, APPEND, 0, 0},
                                 {"COLOR", 0, 2, 1, APPEND, 0, 0}};
    BYTE a[3 * 20], b[3 * 28];
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    const float blue[4] = {0, 0, 1, 1};
    for (int i = 0; i < 3; ++i)
    {
        memcpy(a + i * 20, kCover[i], 12);
        memcpy(b + i * 28 + 12, blue, 16);
    }
    target_open();
    bind_layout(kTwo, 4);
    bind_buffer(0, a, sizeof(a), 20);
    bind_buffer(1, b, sizeof(b), 28);
    bind_shaders(kIn, 2, pass, sizeof(pass) / 4);
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("append aligned, two slots", 7, 7, 0xFF0000FFu);
    target_close();
}

static void check_vertex_id(void)
{
    static const SigEl kIn[1] = {{"SV_VertexID", 0, 6, 1, 0, 1}};
    const UINT body[] = {CORNER(0), OP(54, 8), OUT(1), IMM4(1.0f, 0.0f, 0.0f, 1.0f), RET};
    target_open();
    bind_shaders(kIn, 1, body, sizeof(body) / 4);
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("SV_VertexID, no layout", 1, 1, 0xFFFF0000u);
    expect_px("SV_VertexID, no layout", 14, 14, 0xFFFF0000u);
    target_close();

    /* The number starts at 0 whatever the start vertex is ... */
    target_open();
    bind_shaders(kIn, 1, body, sizeof(body) / 4);
    ctx_Draw(g_rig_ctx, 3, 300);
    expect_px("SV_VertexID, start vertex", 7, 7, 0xFFFF0000u);
    target_close();

    /* ... and is the index, without the base vertex, in an indexed draw. */
    static const unsigned short kIndex[3] = {0, 1, 2};
    const UINT desc[6] = {sizeof(kIndex), 0, 2, 0, 0, 0};
    const RigInitData init = {kIndex, 0, 0};
    void* ib = NULL;
    target_open();
    W2A_EXPECT(dev_CreateBuffer(g_rig_dev, desc, &init, &ib) == DX_S_OK);
    ctx_IASetIndexBuffer(g_rig_ctx, (ID3D11BufferImpl*)ib, 57, 0);
    buf_Release((ID3D11BufferImpl*)ib);
    bind_shaders(kIn, 1, body, sizeof(body) / 4);
    ctx_DrawIndexed(g_rig_ctx, 3, 0, 40);
    expect_px("SV_VertexID, indexed", 7, 7, 0xFFFF0000u);
    target_close();

    /* A shader that reads vertex data still needs a layout. */
    static const SigEl kNeeds[2] = {{"SV_VertexID", 0, 6, 1, 0, 1}, {"COLOR", 0, 0, 3, 1, 15}};
    target_open();
    bind_shaders(kNeeds, 2, body, sizeof(body) / 4);
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("vertex data without a layout", 7, 7, GREY);
    target_close();
}

/* The second coordinate set, a name D3D does not know, and names in other case. */
static void check_semantics(void)
{
    static const Elem kEl[4] = {{"position", 0, 6, 0, 0, 0, 0},
                                {"TEXCOORD", 0, 2, 0, 12, 0, 0},
                                {"TEXCOORD", 1, 2, 0, 28, 0, 0},
                                {"Tangent", 0, 2, 0, 44, 0, 0}};
    BYTE v[3 * 60];
    const float sets[3][4] = {{1, 0, 0, 1}, {0, 1, 0, 1}, {0, 0, 1, 1}};
    for (int i = 0; i < 3; ++i)
    {
        memcpy(v + i * 60, kCover[i], 12);
        memcpy(v + i * 60 + 12, sets, 48);
    }
    static const struct
    {
        const char* name;
        UINT index;
        DWORD want;
    } kCase[] = {{"TEXCOORD", 0, 0xFFFF0000u}, {"TEXCOORD", 1, 0xFF00FF00u}, {"TANGENT", 0, 0xFF0000FFu}};
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    for (int i = 0; i < 3; ++i)
    {
        const SigEl in[2] = {{"POSITION", 0, 0, 3, 0, 15}, {kCase[i].name, kCase[i].index, 0, 3, 1, 15}};
        target_open();
        bind_layout(kEl, 4);
        bind_buffer(0, v, sizeof(v), 60);
        bind_shaders(in, 2, pass, sizeof(pass) / 4);
        ctx_Draw(g_rig_ctx, 3, 0);
        expect_px(kCase[i].name, 7, 7, kCase[i].want);
        target_close();
    }
}

/* Every element is eight bytes or less, the rest of the register is (0, 0, 0, 1). */
static void check_formats(void)
{
    static const struct
    {
        UINT format;
        BYTE bytes[16];
        DWORD want;
        int integer; /* scale by 1 / 255 in the shader */
    } kCase[] = {
        {16, {0, 0, 0x80, 0x3F, 0, 0, 0, 0}, 0xFFFF0000u, 0},          /* R32G32_FLOAT */
        {41, {0, 0, 0x80, 0x3F}, 0xFFFF0000u, 0},                      /* R32_FLOAT */
        {10, {0, 0, 0, 0x3C, 0, 0, 0, 0x3C}, 0xFF00FF00u, 0},          /* R16G16B16A16_FLOAT */
        {34, {0, 0x3C, 0, 0x3C}, 0xFFFFFF00u, 0},                      /* R16G16_FLOAT */
        {11, {0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}, 0xFF0000FFu, 0},    /* R16G16B16A16_UNORM */
        {13, {0, 0x80, 0xFF, 0x7F, 0, 0, 0xFF, 0x7F}, 0xFF00FF00u, 0}, /* R16G16B16A16_SNORM */
        {37, {0xFF, 0x7F, 0x01, 0x80}, 0xFFFF0000u, 0},                /* R16G16_SNORM */
        {28, {0xFF, 0, 0x33, 0xFF}, 0xFFFF0033u, 0},                   /* R8G8B8A8_UNORM */
        {87, {0x33, 0, 0xFF, 0xFF}, 0xFFFF0033u, 0},                   /* B8G8R8A8_UNORM */
        {88, {0x33, 0, 0xFF, 0}, 0xFFFF0033u, 0},                      /* B8G8R8X8_UNORM */
        {31, {0x7F, 0x80, 0x81, 0x7F}, 0xFFFF0000u, 0},                /* R8G8B8A8_SNORM */
        {24, {0xFF, 0x03, 0xF0, 0xFF}, 0xFFFF00FFu, 0},                /* R10G10B10A2_UNORM */
        {61, {0xFF}, 0xFFFF0000u, 0},                                  /* R8_UNORM */
        {49, {0, 0xFF}, 0xFF00FF00u, 0},                               /* R8G8_UNORM */
        {30, {0xFF, 0, 0xFF, 0xFF}, 0xFFFF00FFu, 1},                   /* R8G8B8A8_UINT */
        {12, {0xFF, 0, 0, 0, 0xFF, 0, 0xFF, 0}, 0xFFFF00FFu, 1},       /* R16G16B16A16_UINT */
        {42, {0xFF, 0, 0, 0}, 0xFFFF0000u, 1},                         /* R32_UINT: alpha is the integer 1 */
        {38, {0xFF, 0, 0xFF, 0xFF}, 0xFFFF0000u, 1},                   /* R16G16_SINT: -1 clamps to 0 */
    };
    static const SigEl kIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    /* itof r0, v1; mul o1.xyz, r0, 1/255; o1.w = 1 when the integer w is not 0 */
    const UINT scale[] = {MOV(OUT(0), IN(0)),    OP(43, 5), DST(0),     IN(1), OP(56, 7),    OUTM(1, 7), SRC(0),
                          IMM(F(1.0f / 255.0f)), OP(55, 9), OUTM(1, 8), IN(1), IMM(F(1.0f)), IMM(0),     RET};
    for (size_t i = 0; i < sizeof(kCase) / sizeof(kCase[0]); ++i)
    {
        const Elem el[2] = {{"POSITION", 0, 6, 0, 0, 0, 0}, {"COLOR", 0, kCase[i].format, 1, 0, 0, 0}};
        char what[32];
        snprintf(what, sizeof(what), "format %u", kCase[i].format);
        target_open();
        bind_layout(el, 2);
        bind_buffer(0, kCover, sizeof(kCover), 12);
        bind_buffer(1, kCase[i].bytes, 16, 0); /* stride 0: one value for all */
        if (kCase[i].integer)
            bind_shaders(kIn, 2, scale, sizeof(scale) / 4);
        else
            bind_shaders(kIn, 2, pass, sizeof(pass) / 4);
        ctx_Draw(g_rig_ctx, 3, 0);
        expect_px(what, 7, 7, kCase[i].want);
        target_close();
    }
}

/* Reads that leave the buffer give 0 and never touch the memory behind it (the
 * buffers are exact heap blocks under AddressSanitizer). */
static void check_out_of_range(void)
{
    static const SigEl kIn[2] = {{"SV_VertexID", 0, 6, 1, 0, 1}, {"COLOR", 0, 0, 3, 1, 15}};
    const UINT body[] = {CORNER(0), MOV(OUT(1), IN(1)), RET};
    const float red[4] = {1, 0, 0, 1};
    static const struct
    {
        UINT offset, stride, start;
        DWORD want;
    } kCase[] = {
        {0, 0, 0, 0xFFFF0000u},           {1, 0, 0, 0x00000000u}, {0x7FFFFFFFu, 0, 0, 0x00000000u},
        {0, 0x80000000u, 2, 0x00000000u}, /* index x stride does not wrap round to 0 */
        {0, 16, 1, 0x00000000u},
    };
    for (size_t i = 0; i < sizeof(kCase) / sizeof(kCase[0]); ++i)
    {
        const Elem el[1] = {{"COLOR", 0, 2, 3, kCase[i].offset, 0, 0}};
        target_open();
        bind_layout(el, 1);
        bind_buffer(3, red, 16, kCase[i].stride);
        bind_shaders(kIn, 2, body, sizeof(body) / 4);
        ctx_Draw(g_rig_ctx, 3, kCase[i].start);
        expect_px("out of range", 7, 7, kCase[i].want);
        target_close();
    }
    const Elem el[1] = {{"COLOR", 0, 2, 5, 0, 0, 0}};
    target_open();
    bind_layout(el, 1); /* nothing bound at slot 5 */
    bind_shaders(kIn, 2, body, sizeof(body) / 4);
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("empty slot", 7, 7, 0x00000000u);
    target_close();
}

/* Position plus a per-instance offset: `draw` paints 4 x 4 squares by instance. */
static void check_instancing(void)
{
    static const float kSquare[6][3] = {{-1, 1, 0}, {-0.5f, 1, 0},    {-0.5f, 0.5f, 0},
                                        {-1, 1, 0}, {-0.5f, 0.5f, 0}, {-1, 0.5f, 0}};
    /* Offsets, then colours. */
    static const float kInst[4][8] = {{0, 0, 0, 0, 1, 0, 0, 1},
                                      {0.5f, 0, 0, 0, 0, 1, 0, 1},
                                      {1.0f, 0, 0, 0, 0, 0, 1, 1},
                                      {1.5f, 0, 0, 0, 1, 1, 0, 1}};
    static const DWORD kColour[4] = {0xFFFF0000u, 0xFF00FF00u, 0xFF0000FFu, 0xFFFFFF00u};
    static const SigEl kIn[3] = {{"POSITION", 0, 0, 3, 0, 15}, {"PLACE", 0, 0, 3, 1, 15}, {"COLOR", 0, 0, 3, 2, 15}};
    const UINT body[] = {OP(0, 7), OUT(0), IN(0), IN(1), MOV(OUT(1), IN(2)), RET};
    static const struct
    {
        UINT count, first, step;
        int shown[4]; /* the instance record visible at each place, or -1 */
    } kCase[] = {
        {1, 0, 1, {0, -1, -1, -1}}, {2, 0, 1, {0, 1, -1, -1}},  {4, 0, 1, {0, 1, 2, 3}},
        {2, 1, 1, {-1, 1, 2, -1}},  {1, 3, 1, {-1, -1, -1, 3}}, {3, 0, 2, {0, 1, -1, -1}},
        {4, 1, 2, {-1, 1, 2, -1}},  {3, 2, 0, {-1, -1, 2, -1}}, {0, 0, 1, {-1, -1, -1, -1}},
    };
    for (size_t i = 0; i < sizeof(kCase) / sizeof(kCase[0]); ++i)
    {
        for (int indexed = 0; indexed < 2; ++indexed)
        {
            const Elem el[3] = {{"POSITION", 0, 6, 0, 0, 0, 0},
                                {"PLACE", 0, 2, 1, 0, 1, kCase[i].step},
                                {"COLOR", 0, 2, 1, APPEND, 1, kCase[i].step}};
            target_open();
            bind_layout(el, 3);
            bind_buffer(0, kSquare, sizeof(kSquare), 12);
            bind_buffer(1, kInst, sizeof(kInst), 32);
            bind_shaders(kIn, 3, body, sizeof(body) / 4);
            if (indexed)
            {
                static const UINT kIndex[6] = {0, 1, 2, 3, 4, 5};
                const UINT desc[6] = {sizeof(kIndex), 0, 2, 0, 0, 0};
                const RigInitData init = {kIndex, 0, 0};
                void* ib = NULL;
                W2A_EXPECT(dev_CreateBuffer(g_rig_dev, desc, &init, &ib) == DX_S_OK);
                ctx_IASetIndexBuffer(g_rig_ctx, (ID3D11BufferImpl*)ib, 42, 0);
                buf_Release((ID3D11BufferImpl*)ib);
                ctx_DrawIndexedInstanced(g_rig_ctx, 6, kCase[i].count, 0, 0, kCase[i].first);
            }
            else
            {
                ctx_DrawInstanced(g_rig_ctx, 6, kCase[i].count, 0, kCase[i].first);
            }
            char what[48];
            snprintf(what, sizeof(what), "%u instances from %u, step %u", kCase[i].count, kCase[i].first,
                     kCase[i].step);
            for (UINT p = 0; p < 4u; ++p)
                expect_px(what, p * 4u + 2u, 2, kCase[i].shown[p] < 0 ? GREY : kColour[kCase[i].shown[p]]);
            expect_px(what, 2, 6, GREY);
            target_close();
        }
    }
}

/* SV_InstanceID counts from 0 whatever the start instance is; a plain Draw after
 * an instanced one is instance 0 again. */
static void check_instance_id(void)
{
    static const SigEl kIn[2] = {{"SV_VertexID", 0, 6, 1, 0, 1}, {"SV_InstanceID", 0, 8, 1, 1, 1}};
    const UINT body[] = {CORNER(0), OP(43, 5), DST(2),       INX(1),       OP(50, 9),
                         OUT(1),    SRC(2),    IMM(F(0.2f)), IMM(F(0.2f)), RET};
    const DWORD first = 0x33333333u, third = 0x99999999u;
    target_open();
    bind_shaders(kIn, 2, body, sizeof(body) / 4);
    ctx_DrawInstanced(g_rig_ctx, 3, 3, 0, 7);
    expect_px("third instance on top", 7, 7, third);
    ctx_Draw(g_rig_ctx, 3, 0);
    expect_px("plain draw", 7, 7, first);
    target_close();
}

static void check_layout_limits(void)
{
    Elem el[33];
    for (UINT i = 0; i < 33u; ++i)
    {
        const Elem e = {"TEXCOORD", i, 2, i < 32u ? i : 0u, APPEND, 0, 0};
        el[i] = e;
    }
    void* il = NULL;
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, el, 32, NULL, 0, &il) == DX_S_OK && il);
    if (il)
        il_Release((ID3D11InputLayoutImpl*)il);
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, el, 33, NULL, 0, &il) == DX_E_INVALIDARG && !il);
    el[0].slot = 32;
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, el, 1, NULL, 0, &il) == DX_E_INVALIDARG && !il);
    el[0].slot = 0;
    el[0].name = NULL;
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, el, 1, NULL, 0, &il) == DX_E_INVALIDARG && !il);
    el[0].name = "POSITION";
    el[0].format = 71; /* BC1 is not a vertex format */
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, el, 1, NULL, 0, &il) == DX_E_INVALIDARG && !il);
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, NULL, 1, NULL, 0, &il) == DX_E_INVALIDARG && !il);
}

/* A layout without elements is legal; a shader that reads vertex data then gets
 * zeros, so its triangle has no area. Draws of no vertices do nothing. */
static void check_empty_layout(void)
{
    static const SigEl kIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    void* il = NULL;
    target_open();
    W2A_EXPECT(dev_CreateInputLayout(g_rig_dev, NULL, 0, NULL, 0, &il) == DX_S_OK && il);
    ctx_IASetInputLayout(g_rig_ctx, (ID3D11InputLayoutImpl*)il);
    if (il)
        il_Release((ID3D11InputLayoutImpl*)il);
    bind_shaders(kIn, 2, pass, sizeof(pass) / 4);
    ctx_Draw(g_rig_ctx, 3, 0);
    ctx_Draw(g_rig_ctx, 0, 0);
    ctx_Draw(g_rig_ctx, 2, 0);
    ctx_DrawInstanced(g_rig_ctx, 3, 0, 0, 0xFFFFFFFFu);
    ctx_DrawIndexed(g_rig_ctx, 3, 0, 0); /* no index buffer */
    expect_px("empty layout", 7, 7, GREY);
    target_close();
}

/* A signature name that does not end inside its chunk reads as "". */
static void check_signature_names(void)
{
    static const BYTE kChunk[6] = {'C', 'O', 'L', 0, 'O', 'R'};
    W2A_EXPECT(strcmp(dxbc_sig_name(kChunk, 6, 0), "COL") == 0);
    W2A_EXPECT(dxbc_sig_name(kChunk, 6, 3)[0] == 0);
    W2A_EXPECT(dxbc_sig_name(kChunk, 6, 4)[0] == 0);
    W2A_EXPECT(dxbc_sig_name(kChunk, 6, 6)[0] == 0);
    W2A_EXPECT(dxbc_sig_name(kChunk, 6, 0xFFFFFFFFu)[0] == 0);
}

int main(void)
{
    rig_open();
    check_append_aligned();
    check_vertex_id();
    check_semantics();
    check_formats();
    check_out_of_range();
    check_instancing();
    check_instance_id();
    check_layout_limits();
    check_empty_layout();
    check_signature_names();
    rig_close();
    return w2a_finish("d3d11_vertex_input");
}
