/* D3D11: the position is the output whose signature entry is SV_Position, in
 * whatever register, and a pixel shader input is the vertex shader output with
 * the same register. */
#include "d3d11_host_rig.h"
#include "dxbc_build.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

static void bind_shaders(const BYTE* vs, UINT vs_size, const BYTE* ps, UINT ps_size)
{
    void* v = NULL;
    void* p = NULL;
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, vs, vs_size, NULL, &v) == DX_S_OK && v);
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, ps, ps_size, NULL, &p) == DX_S_OK && p);
    ctx_VSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)v, NULL, 0);
    ctx_PSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)p, NULL, 0);
    shader_Release((ID3D11ShaderImpl*)v);
    shader_Release((ID3D11ShaderImpl*)p);
}

/* Draw a triangle that covers a 16 x 16 target with one colour, return (4, 9). */
static DWORD draw(float r, float g, float b)
{
    ID3D11Texture2DImpl* t = NULL;
    void* rtv = NULL;
    W2A_EXPECT(rig_texture(16, 16, 1, 87, NULL, &t) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, t, NULL, &rtv) == DX_S_OK);
    const float grey[4] = {0.5f, 0.5f, 0.5f, 1.0f};
    ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, grey);
    ID3D11RTVImpl* const views[1] = {(ID3D11RTVImpl*)rtv};
    ctx_OMSetRenderTargets(g_rig_ctx, 1, views, NULL);
    const RigVertex v[3] = {
        {{-1, 1, 0, 1}, {r, g, b, 1}}, {{3, 1, 0, 1}, {r, g, b, 1}}, {{-1, -3, 0, 1}, {r, g, b, 1}}};
    ID3D11BufferImpl* vb = rig_bind_vertices(v, 3);
    ctx_Draw(g_rig_ctx, 3, 0);
    const DWORD px = rig_pixel(t, 4, 9);
    ctx_OMSetRenderTargets(g_rig_ctx, 0, NULL, NULL);
    buf_Release(vb);
    rtv_Release((ID3D11RTVImpl*)rtv);
    tx_Release(t);
    return px;
}

static const SigEl kVsIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
static const SigEl kTarget[1] = {{"SV_Target", 0, 0, 3, 0, 15}};

static void expect_px(const char* what, DWORD got, DWORD want)
{
    if (got != want)
        printf("%s: got %08x, want %08x\n", what, (unsigned)got, (unsigned)want);
    W2A_EXPECT(got == want);
}

/* Colour in o0, a constant in o1, SV_Position in o2: the order that a shader gets
 * when its output struct names the position last. */
static void check_position_last(void)
{
    static const SigEl kOut[3] = {
        {"COLOR", 0, 0, 3, 0, 15}, {"TEXCOORD", 0, 0, 3, 1, 15}, {"SV_Position", 0, 1, 3, 2, 15}};
    static BYTE vs[4096], ps[4096];
    const UINT vs_body[] = {MOV(OUT(0), IN(1)),           OP(54, 8),          OUT(1),
                            IMM4(0.0f, 0.0f, 1.0f, 1.0f), MOV(OUT(2), IN(0)), RET};
    const UINT vn = dxbc_build(vs, 1, kVsIn, 2, kOut, 3, vs_body, sizeof(vs_body) / 4);

    const UINT colour[] = {MOV(OUT(0), IN(0)), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, kOut, 2, kTarget, 1, colour, sizeof(colour) / 4));
    expect_px("colour in register 0", draw(0, 1, 0), 0xFF00FF00u);

    const UINT second[] = {MOV(OUT(0), IN(1)), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, kOut, 2, kTarget, 1, second, sizeof(second) / 4));
    expect_px("constant in register 1", draw(0, 1, 0), 0xFF0000FFu);

    /* The pixel position arrives where the pixel shader's signature puts it. */
    const UINT where[] = {OP(56, 10), OUT(0), IN(2), IMM4(1.0f / 16, 1.0f / 16, 0.0f, 1.0f), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, kOut, 3, kTarget, 1, where, sizeof(where) / 4));
    expect_px("position in register 2", draw(0, 1, 0), 0xFF489700u); /* 4.5 / 16 and 9.5 / 16: 71.7, 151.4 */
}

/* The last register there is, with every other one in use below it. */
static void check_position_in_every_register(void)
{
    for (UINT at = 0; at < 8u; ++at)
    {
        static const char* const kNames[8] = {"A", "B", "C", "D", "E", "G", "H", "I"};
        SigEl out[8];
        UINT body[8 * 8 + 1], n = 0;
        static BYTE vs[4096], ps[4096];
        for (UINT r = 0; r < 8u; ++r)
        {
            const SigEl e = {r == at ? "sv_position" : kNames[r], 0, r == at ? 1u : 0u, 3, r, 15};
            out[r] = e;
            const UINT pos[] = {MOV(OUT(r), IN(0))};
            const UINT val[] = {OP(54, 8), OUT(r), IMM4((float)r / 8.0f, 0.0f, 0.0f, 1.0f)};
            const UINT words = r == at ? sizeof(pos) / 4 : sizeof(val) / 4;
            memcpy(body + n, r == at ? pos : val, words * 4u);
            n += words;
        }
        body[n++] = RET;
        const UINT vn = dxbc_build(vs, 1, kVsIn, 2, out, 8, body, n);
        for (UINT r = 0; r < 8u; ++r)
        {
            if (r == at)
                continue;
            const UINT read[] = {MOV(OUT(0), IN(r)), RET};
            bind_shaders(vs, vn, ps, dxbc_build(ps, 0, out, 8, kTarget, 1, read, sizeof(read) / 4));
            /* r / 8 to the nearest of 256 steps; 127.5 is the lower one. */
            static const BYTE kEighth[8] = {0, 32, 64, 96, 127, 159, 191, 223};
            const DWORD want = 0xFF000000u | ((DWORD)kEighth[r] << 16);
            const DWORD got = draw(0, 1, 0);
            if (got != want)
                printf("register %u, position in %u: got %08x, want %08x\n", r, at, (unsigned)got, (unsigned)want);
            W2A_EXPECT(got == want);
        }
    }
}

/* Position clipped by the edges of the target: interpolated vertices keep the link. */
static void check_shader_without_position_input(void)
{
    static const SigEl kOut[2] = {{"SV_Position", 0, 1, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    static BYTE vs[4096], ps[4096];
    const UINT vs_body[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    const UINT colour[] = {MOV(OUT(0), IN(1)), RET};
    const UINT vn = dxbc_build(vs, 1, kVsIn, 2, kOut, 2, vs_body, sizeof(vs_body) / 4);
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, kOut + 1, 1, kTarget, 1, colour, sizeof(colour) / 4));
    expect_px("position first, not read", draw(1, 0, 0), 0xFFFF0000u);
}

/* `pairs` float2 coordinates, two to a register from `first` on, as a compiler
 * packs them. Returns the entries written. */
static UINT packed_coordinates(SigEl* el, UINT first, UINT pairs)
{
    for (UINT i = 0; i < pairs; ++i)
    {
        const SigEl e = {"TEXCOORD", i, 0, 3, first + i / 2u, (unsigned char)((i & 1u) ? 12 : 3)};
        el[i] = e;
    }
    return pairs;
}

/* More signature entries than registers: every entry counts for the position's
 * register and for the highest register in use. */
static void check_packed_outputs(void)
{
    static BYTE vs[4096], ps[4096];
    SigEl out[33];
    DxbcProgram prog;

    /* SV_Position in o0, eight coordinates in o1..o4, the colour, entry ten, in o5. */
    const SigEl pos_first = {"SV_Position", 0, 1, 3, 0, 15}, col_last = {"COLOR", 0, 0, 3, 5, 15};
    out[0] = pos_first;
    UINT n = 1u + packed_coordinates(out + 1, 1, 8);
    out[n++] = col_last;
    const UINT a_body[] = {MOV(OUT(0), IN(0)),
                           MOV(OUT(1), IN(0)),
                           MOV(OUT(2), IN(0)),
                           MOV(OUT(3), IN(0)),
                           MOV(OUT(4), IN(0)),
                           MOV(OUT(5), IN(1)),
                           RET};
    UINT vn = dxbc_build(vs, 1, kVsIn, 2, out, n, a_body, sizeof(a_body) / 4);
    const UINT read5[] = {MOV(OUT(0), IN(5)), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, out, n, kTarget, 1, read5, sizeof(read5) / 4));
    expect_px("colour is entry ten", draw(0, 1, 0), 0xFF00FF00u);
    W2A_EXPECT(dxbc_decode(vs, vn, &prog) && prog.position_out == 0u && prog.output_regs == 6u);

    /* The other way round: the position is entry ten. */
    const SigEl col4 = {"COLOR", 0, 0, 3, 4, 15}, pos5 = {"SV_Position", 0, 1, 3, 5, 15};
    n = packed_coordinates(out, 0, 8);
    out[n++] = col4;
    out[n++] = pos5;
    const UINT b_body[] = {MOV(OUT(0), IN(1)),
                           MOV(OUT(1), IN(1)),
                           MOV(OUT(2), IN(1)),
                           MOV(OUT(3), IN(1)),
                           MOV(OUT(4), IN(1)),
                           MOV(OUT(5), IN(0)),
                           RET};
    vn = dxbc_build(vs, 1, kVsIn, 2, out, n, b_body, sizeof(b_body) / 4);
    const UINT read4[] = {MOV(OUT(0), IN(4)), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, out, n - 1u, kTarget, 1, read4, sizeof(read4) / 4));
    expect_px("position is entry ten", draw(0, 1, 0), 0xFF00FF00u);
    W2A_EXPECT(dxbc_decode(vs, vn, &prog) && prog.position_out == 5u && prog.output_regs == 6u);

    /* And for the pixel shader's own position input. */
    const UINT where[] = {OP(56, 10), OUT(0), IN(5), IMM4(1.0f / 16, 1.0f / 16, 0.0f, 1.0f), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, out, n, kTarget, 1, where, sizeof(where) / 4));
    expect_px("pixel position is entry ten", draw(0, 1, 0), 0xFF489700u);

    /* Every register in use with four scalars each: 28 entries and the position. */
    for (UINT i = 0; i < 28u; ++i)
    {
        const SigEl e = {"TEXCOORD", i, 0, 3, i / 4u, (unsigned char)(1u << (i % 4u))};
        out[i] = e;
    }
    const SigEl pos7 = {"SV_Position", 0, 1, 3, 7, 15};
    out[28] = pos7;
    UINT c_body[8 * 5 + 1], words = 0;
    for (UINT r = 0; r < 8u; ++r)
    {
        const UINT mov[] = {MOV(OUT(r), IN(r == 7u ? 0u : 1u))};
        memcpy(c_body + words, mov, sizeof(mov));
        words += sizeof(mov) / 4;
    }
    c_body[words++] = RET;
    vn = dxbc_build(vs, 1, kVsIn, 2, out, 29, c_body, words);
    const UINT read6[] = {MOV(OUT(0), IN(6)), RET};
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, out, 28, kTarget, 1, read6, sizeof(read6) / 4));
    expect_px("28 scalars and the position", draw(0, 1, 0), 0xFF00FF00u);
}

/* One register past what the VM has: without its position a vertex is nowhere,
 * and drawing with another output in its place would show a wrong picture. */
static void check_position_out_of_reach(void)
{
    static BYTE vs[4096], ps[4096];
    const SigEl out[2] = {{"COLOR", 0, 0, 3, 0, 15}, {"SV_Position", 0, 1, 3, 8, 15}};
    const UINT body[] = {MOV(OUT(0), IN(0)), MOV(OUT(8), IN(0)), RET};
    const UINT flat[] = {OP(54, 8), OUT(0), IMM4(0.0f, 1.0f, 0.0f, 1.0f), RET};
    const UINT vn = dxbc_build(vs, 1, kVsIn, 2, out, 2, body, sizeof(body) / 4);
    bind_shaders(vs, vn, ps, dxbc_build(ps, 0, out, 1, kTarget, 1, flat, sizeof(flat) / 4));
    expect_px("position in register 8", draw(0, 1, 0), 0xFF7F7F7Fu); /* the clear colour */
    /* A pixel shader that names it there does not read it from elsewhere. */
    const SigEl ok[2] = {{"SV_Position", 0, 1, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    const SigEl far_in[2] = {{"COLOR", 0, 0, 3, 1, 15}, {"SV_Position", 0, 1, 3, 200, 15}};
    const UINT read1[] = {MOV(OUT(0), IN(1)), RET};
    const UINT wn = dxbc_build(vs, 1, kVsIn, 2, ok, 2, pass, sizeof(pass) / 4);
    bind_shaders(vs, wn, ps, dxbc_build(ps, 0, far_in, 2, kTarget, 1, read1, sizeof(read1) / 4));
    expect_px("pixel position in register 200", draw(0, 1, 0), 0xFF00FF00u);
}

int main(void)
{
    rig_open();
    check_position_last();
    check_position_in_every_register();
    check_shader_without_position_input();
    check_packed_outputs();
    check_position_out_of_reach();
    rig_close();
    return w2a_finish("dxbc_signature_link");
}
