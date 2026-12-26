/* The shader VM decodes a shader when it is created, not while it draws, and a
 * draw shades each vertex it names once. Counted work, not time: the counters
 * are in dx_dxbc_vm.h behind DXBC_COUNT_WORK. The time per pixel is printed for
 * the record and never judged. */
#define DXBC_COUNT_WORK 1
#include "d3d11_host_rig.h"
#include "dxbc_build.h"

#include <time.h>

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

#define TEST_NZ (1u << 18)

static const SigEl kVsIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
static const SigEl kVsOut[2] = {{"SV_Position", 0, 1, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
static const SigEl kPsOut[1] = {{"SV_Target", 0, 0, 3, 0, 15}};

static ID3D11Texture2DImpl* g_target;

static void target_open(UINT w, UINT h)
{
    void* rtv = NULL;
    W2A_EXPECT(rig_texture(w, h, 1, 87, NULL, &g_target) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, g_target, NULL, &rtv) == DX_S_OK);
    ID3D11RTVImpl* const views[1] = {(ID3D11RTVImpl*)rtv};
    ctx_OMSetRenderTargets(g_rig_ctx, 1, views, NULL);
    const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, black);
    rtv_Release((ID3D11RTVImpl*)rtv);
}

static void target_close(void)
{
    ctx_ClearState(g_rig_ctx);
    tx_Release(g_target);
}

static void bind_shaders(const UINT* ps_body, UINT ps_words)
{
    static BYTE vs[4096], ps[4096];
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    void* v = NULL;
    void* p = NULL;
    const UINT vn = dxbc_build(vs, 1, kVsIn, 2, kVsOut, 2, pass, sizeof(pass) / 4);
    const UINT pn = dxbc_build(ps, 0, kVsOut, 2, kPsOut, 1, ps_body, ps_words);
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, vs, vn, NULL, &v) == DX_S_OK && v);
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, ps, pn, NULL, &p) == DX_S_OK && p);
    ctx_VSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)v, NULL, 0);
    ctx_PSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)p, NULL, 0);
    shader_Release((ID3D11ShaderImpl*)v);
    shader_Release((ID3D11ShaderImpl*)p);
}

/* l(0, 1, 0, 1) in bits: F() is no constant expression. */
#define GREEN4 0x00004E46u, 0u, 0x3F800000u, 0u, 0x3F800000u

/* mul r0, v1, v1; if_nz r0.x: o0 = r0; else: o0 = (0, 1, 0, 1). Six operands on
 * the path taken, and one block to find the end of. */
static const UINT kPixelBody[] = {
    OP(56, 7), DST(0),    IN(1),  IN(1),  OP(31, 3) | TEST_NZ, SRCX(0), MOV(OUT(0), SRC(0)),
    OP(18, 1), OP(54, 8), OUT(0), GREEN4, OP(21, 1),           RET};

/* One triangle over the whole target, in magenta. */
static void draw_cover(void)
{
    const RigVertex v[3] = {
        {{-1, 1, 0, 1}, {1, 0, 1, 1}}, {{3, 1, 0, 1}, {1, 0, 1, 1}}, {{-1, -3, 0, 1}, {1, 0, 1, 1}}};
    ID3D11BufferImpl* vb = rig_bind_vertices(v, 3);
    ctx_Draw(g_rig_ctx, 3, 0);
    buf_Release(vb);
}

static void check_no_decode_while_drawing(void)
{
    target_open(64, 64);
    bind_shaders(kPixelBody, sizeof(kPixelBody) / 4);
    g_dxbc_operand_decodes = 0;
    g_dxbc_target_scans = 0;
    draw_cover();
    printf("64 x 64 draw: %llu operand decodes, %llu block scans\n", g_dxbc_operand_decodes, g_dxbc_target_scans);
    W2A_EXPECT(g_dxbc_operand_decodes == 0);
    W2A_EXPECT(g_dxbc_target_scans == 0);
    W2A_EXPECT(rig_pixel(g_target, 0, 0) == 0xFFFF00FFu);
    W2A_EXPECT(rig_pixel(g_target, 31, 40) == 0xFFFF00FFu);
    W2A_EXPECT(rig_pixel(g_target, 63, 63) == 0xFFFF00FFu);
    target_close();
}

#define GRID 16u
#define GRID_VERTS ((GRID + 1u) * (GRID + 1u))
#define GRID_INDEXES (GRID * GRID * 6u)

static void grid_vertex(UINT x, UINT y, RigVertex* v)
{
    const RigVertex at = {{(float)x / 8.0f - 1.0f, 1.0f - (float)y / 8.0f, 0.0f, 1.0f},
                          {(float)x / 16.0f, (float)y / 16.0f, 0.5f, 1.0f}};
    *v = at;
}

/* The mesh as an indexed list, or as the same triangles written out. */
static void draw_grid(int indexed, DWORD* picture)
{
    static RigVertex verts[GRID_VERTS], flat[GRID_INDEXES];
    static unsigned short index[GRID_INDEXES];
    UINT n = 0;
    for (UINT y = 0; y <= GRID; ++y)
    {
        for (UINT x = 0; x <= GRID; ++x)
            grid_vertex(x, y, &verts[y * (GRID + 1u) + x]);
    }
    for (UINT y = 0; y < GRID; ++y)
    {
        for (UINT x = 0; x < GRID; ++x)
        {
            const unsigned short a = (unsigned short)(y * (GRID + 1u) + x), b = (unsigned short)(a + 1u);
            const unsigned short c = (unsigned short)(a + GRID + 1u), d = (unsigned short)(c + 1u);
            const unsigned short quad[6] = {a, b, d, a, d, c};
            memcpy(&index[n], quad, sizeof(quad));
            n += 6;
        }
    }
    for (UINT i = 0; i < GRID_INDEXES; ++i)
        flat[i] = verts[index[i]];

    const UINT pass[] = {MOV(OUT(0), IN(1)), RET};
    target_open(64, 64);
    bind_shaders(pass, sizeof(pass) / 4);
    ID3D11BufferImpl* vb;
    g_dxbc_vs_runs = 0;
    if (indexed)
    {
        const UINT desc[6] = {sizeof(index), 0, 2, 0, 0, 0};
        const RigInitData init = {index, 0, 0};
        void* ib = NULL;
        vb = rig_bind_vertices(verts, GRID_VERTS);
        W2A_EXPECT(dev_CreateBuffer(g_rig_dev, desc, &init, &ib) == DX_S_OK);
        ctx_IASetIndexBuffer(g_rig_ctx, (ID3D11BufferImpl*)ib, 57, 0);
        buf_Release((ID3D11BufferImpl*)ib);
        ctx_DrawIndexed(g_rig_ctx, GRID_INDEXES, 0, 0);
    }
    else
    {
        vb = rig_bind_vertices(flat, GRID_INDEXES);
        ctx_Draw(g_rig_ctx, GRID_INDEXES, 0);
    }
    buf_Release(vb);
    for (UINT y = 0; y < 64u; ++y)
    {
        for (UINT x = 0; x < 64u; ++x)
            picture[y * 64u + x] = rig_pixel(g_target, x, y);
    }
    target_close();
}

static void check_vertex_reuse(void)
{
    static DWORD by_index[64 * 64], written_out[64 * 64];
    draw_grid(1, by_index);
    const unsigned long long runs = g_dxbc_vs_runs;
    printf("16 x 16 grid, %u indexes, %u vertices: %llu vertex shader runs\n", GRID_INDEXES, GRID_VERTS, runs);
    W2A_EXPECT(runs >= GRID_VERTS && runs < 600u);
    draw_grid(0, written_out);
    W2A_EXPECT(g_dxbc_vs_runs == GRID_INDEXES); /* no index repeats: nothing to reuse */
    W2A_EXPECT(memcmp(by_index, written_out, sizeof(by_index)) == 0);
    W2A_EXPECT(by_index[0] != by_index[63] && by_index[0] != by_index[63 * 64]); /* a picture, not one colour */
}

/* Random shader bodies: mostly well-formed instructions, with block opcodes in
 * no particular order, skipped instructions and damaged words in between, so
 * that every way dxbc_exec can end is reached. */
static UINT g_seed;

static UINT rnd(UINT below)
{
    g_seed = g_seed * 1664525u + 1013904223u;
    return (g_seed >> 8) % below;
}

static UINT put(UINT* w, UINT n, const UINT* tokens, UINT count)
{
    memcpy(w + n, tokens, (size_t)count * 4u);
    return n + count;
}
#define PUT(...) n = put(w, n, (const UINT[]){__VA_ARGS__}, (UINT)(sizeof((const UINT[]){__VA_ARGS__}) / 4u))

/* At most `max` words, of which one instruction never takes more than 16. */
static UINT random_body(UINT* w, UINT max)
{
    UINT n = 0;
    const UINT want = 1u + rnd(28);
    for (UINT i = 0; i < want && n + 16u <= max; ++i)
    {
        const UINT r = rnd(4), s = rnd(4), t = rnd(4);
        const UINT nz = rnd(2) ? (1u << 18) : 0u;
        switch (rnd(34))
        {
        case 0:
        case 1:
            PUT(OP(54, 8), DST(r), IMM4((float)rnd(5), 1.0f, -2.0f, 0.5f));
            break;
        case 2:
            PUT(MOV(DST(r), IN(s)));
            break;
        case 3:
            PUT(OP(0, 7), DST(r), SRC(s), SRC(t)); /* add */
            break;
        case 4:
            PUT(OP(56, 7) | (1u << 13), DST(r), SRC(s), IN(t)); /* mul_sat */
            break;
        case 5:
            PUT(OP(30, 7), DST(r), SRC(s), IMM(1)); /* iadd */
            break;
        case 6:
            PUT(OP(33, 7), DST(r), SRC(s), IMM(rnd(6))); /* ige */
            break;
        case 7:
            PUT(OP(50, 9), OUT(r), SRC(s), SRC(t), IMM(F(0.25f))); /* mad */
            break;
        case 8:
            PUT(OP(55, 9), DSTM(r, 1u + rnd(15)), SRC(s), SRC(t), IN(r)); /* movc */
            break;
        case 9:
        case 10:
        case 11:
            PUT(OP(31, 3) | nz, SRCX(r)); /* if */
            break;
        case 12:
        case 13:
            PUT(OP(18, 1)); /* else */
            break;
        case 14:
        case 15:
        case 16:
            PUT(OP(21, 1)); /* endif */
            break;
        case 17:
        case 18:
            PUT(OP(48, 1)); /* loop */
            break;
        case 19:
        case 20:
            PUT(OP(22, 1)); /* endloop */
            break;
        case 21:
            PUT(OP(2, 1)); /* break */
            break;
        case 22:
        case 23:
            PUT(OP(3, 3) | nz, SRCX(r)); /* breakc */
            break;
        case 24:
            PUT(OP(7, 1)); /* continue */
            break;
        case 25:
            PUT(OP(8, 3) | nz, SRCX(r)); /* continuec */
            break;
        case 26:
            PUT(OP(63, 3) | nz, SRCX(r)); /* retc */
            break;
        case 27:
            PUT(OP(13, 3) | nz, SRCX(r)); /* discard */
            break;
        case 28:
            PUT(OP(88u + rnd(19), 3), rnd(0xFFFFu), rnd(0xFFFFu)); /* a declaration */
            break;
        case 29:
            PUT(OP(53, 0), 4, 0xAAAAAAAAu, 0x55555555u); /* customdata of four words */
            break;
        case 30:
            PUT(OP(200u + rnd(4), 2), rnd(0xFFFFu)); /* no case for it */
            break;
        case 31:
            if (rnd(4) == 0)
                PUT(RET);
            else
                PUT(OP(58, 1)); /* nop */
            break;
        case 32:
            /* Damage: no length, too long, an operand that is cut off, a customdata that lies. */
            switch (rnd(5))
            {
            case 0:
                PUT(OP(54, 0), DST(r), SRC(s));
                break;
            case 1:
                PUT(OP(54, 127), DST(r), SRC(s));
                break;
            case 2:
                PUT(OP(0, 5), DST(r), SRC(s));
                break;
            case 3:
                PUT(OP(53, 0), rnd(2) ? 1u : 0xFFFFFFFFu);
                break;
            default:
                PUT(OP(54, 4) | (1u << 31), 0x80000000u, 0x80000000u, 0x80000000u); /* extension words to the end */
                break;
            }
            break;
        default:
            PUT((g_seed >> 3) | 0x01000000u); /* any word with a length of at least one */
            break;
        }
    }
    return n;
}

static void fill_inputs(DxbcState* st)
{
    memset(st, 0, sizeof(*st));
    for (int i = 0; i < 8; ++i)
    {
        for (int k = 0; k < 4; ++k)
            st->v[i].c[k] = (float)((i * 7 + k * 3) % 5) - 1.5f;
    }
}

/* A program run from its decoded instructions ends as the same program decoded
 * while it runs: the same result code, registers, outputs and step count. */
static void check_same_as_decoding(void)
{
    static UINT words[2 + 512];
    unsigned ends[4] = {0, 0, 0, 0}, different = 0, loops = 0;
    for (UINT round = 0; round < 6000u; ++round)
    {
        g_seed = round * 2654435761u + 12345u;
        const UINT n = random_body(words + 2, 500);
        DxbcProgram prog;
        DxbcState decoding, decoded;
        memset(&prog, 0, sizeof(prog));
        words[0] = 0x50; /* ps_5_0 */
        words[1] = n + 2u;
        prog.valid = 1;
        prog.major_version = 5;
        prog.shdr_bytes = (const BYTE*)words;
        prog.word_count = n + 2u;
        fill_inputs(&decoding);
        fill_inputs(&decoded);
        const int a = dxbc_exec(&prog, &decoding);
        const UINT bytes = dxbc_code_bytes(&prog);
        W2A_EXPECT(bytes >= sizeof(DxbcInst) && bytes <= 512u * (sizeof(DxbcInst) + sizeof(DxbcDecodedOp)));
        /* Exactly the bytes it asked for: ASan sees one too many. */
        void* const code = malloc(bytes);
        dxbc_precompile(&prog, code, bytes);
        W2A_EXPECT(prog.code == code && prog.code_count >= 1u && prog.code_count * sizeof(DxbcInst) <= bytes);
        g_dxbc_operand_decodes = 0;
        g_dxbc_target_scans = 0;
        const int b = dxbc_exec(&prog, &decoded);
        W2A_EXPECT(g_dxbc_operand_decodes == 0 && g_dxbc_target_scans == 0);
        free(code);
        ends[a & 3]++;
        loops += decoding.steps_executed > n ? 1u : 0u;
        if (a != b || memcmp(&decoding, &decoded, sizeof(decoding)) != 0)
        {
            if (different++ < 5u)
                printf("program %u: decoding ends %d after %u steps, decoded %d after %u\n", round, a,
                       decoding.steps_executed, b, decoded.steps_executed);
        }
    }
    printf("6000 programs: %u ok, %u over budget, %u malformed, %u went round a loop; %u differ\n", ends[DXBC_EXEC_OK],
           ends[DXBC_EXEC_BUDGET_EXCEEDED], ends[DXBC_EXEC_MALFORMED], loops, different);
    W2A_EXPECT(different == 0);
    /* The generator must reach every way to end, or the comparison says little. */
    W2A_EXPECT(ends[DXBC_EXEC_OK] > 500u && ends[DXBC_EXEC_MALFORMED] > 500u);
    W2A_EXPECT(ends[DXBC_EXEC_BUDGET_EXCEEDED] > 20u && loops > 100u);
}

/* What dxbc_precompile is given and does not accept leaves the program as it was. */
static void check_precompile_limits(void)
{
    static const UINT kWords[] = {0x50, 6, OP(58, 1), OP(88, 2), 0, RET};
    DxbcInst code[4]; /* no operands in these programs */
    const UINT three = (3u * sizeof(DxbcInst) + 3u) & ~3u, one = (sizeof(DxbcInst) + 3u) & ~3u;
    DxbcProgram prog;
    DxbcState st;
    memset(&prog, 0, sizeof(prog));
    prog.valid = 1;
    prog.shdr_bytes = (const BYTE*)kWords;
    prog.word_count = 6;
    W2A_EXPECT(dxbc_code_bytes(NULL) == 0u);
    W2A_EXPECT(dxbc_code_bytes(&prog) == three); /* nop, ret, end: the declaration is a step of ret */
    dxbc_precompile(&prog, code, three - 1u);
    W2A_EXPECT(prog.code == NULL);
    dxbc_precompile(&prog, NULL, three);
    W2A_EXPECT(prog.code == NULL);
    dxbc_precompile(&prog, code, three + 1u);
    W2A_EXPECT(prog.code == NULL);
    dxbc_precompile(&prog, code, three);
    W2A_EXPECT(prog.code == code && prog.code_count == 3u && code[1].steps == 2u && code[2].op == DXBC_INST_END);
    memset(&st, 0, sizeof(st));
    W2A_EXPECT(dxbc_exec(&prog, &st) == DXBC_EXEC_OK && st.steps_executed == 3u);

    /* No instruction at all, and declarations alone. */
    static const UINT kEmpty[] = {0x50, 2};
    static const UINT kDecls[] = {0x50, 4, OP(88, 1), OP(89, 1)};
    prog.code = NULL;
    prog.shdr_bytes = (const BYTE*)kEmpty;
    prog.word_count = 2;
    W2A_EXPECT(dxbc_code_bytes(&prog) == one);
    dxbc_precompile(&prog, code, one);
    W2A_EXPECT(prog.code == code && dxbc_exec(&prog, &st) == DXBC_EXEC_OK && st.steps_executed == 0u);
    prog.code = NULL;
    prog.shdr_bytes = (const BYTE*)kDecls;
    prog.word_count = 4;
    dxbc_precompile(&prog, code, dxbc_code_bytes(&prog));
    W2A_EXPECT(prog.code == code && dxbc_exec(&prog, &st) == DXBC_EXEC_OK && st.steps_executed == 2u);

    /* The longest program there is, in the instruction that decodes to the most
     * bytes for its words, and one word more. */
    UINT* const words = (UINT*)malloc((DXBC_MAX_WORDS + 1u) * 4u);
    words[0] = 0x50;
    words[1] = DXBC_MAX_WORDS;
    UINT at = 2;
    for (; at + 2u <= DXBC_MAX_WORDS; at += 2u)
    {
        words[at] = OP(11, 2); /* deriv_rtx with a null operand */
        words[at + 1u] = 13u << 12;
    }
    words[DXBC_MAX_WORDS] = words[DXBC_MAX_WORDS - 1u] = RET;
    prog.code = NULL;
    prog.shdr_bytes = (const BYTE*)words;
    prog.word_count = DXBC_MAX_WORDS;
    const UINT most = dxbc_code_bytes(&prog);
    printf("%u words: %u bytes decoded\n", DXBC_MAX_WORDS, most);
    W2A_EXPECT(most > 0u && most < 128u * 1024u);
    void* const memory = malloc(most);
    dxbc_precompile(&prog, memory, most);
    W2A_EXPECT(prog.code == memory);
    memset(&st, 0, sizeof(st));
    const int decoded = dxbc_exec(&prog, &st);
    const UINT steps = st.steps_executed;
    prog.code = NULL;
    W2A_EXPECT(dxbc_exec(&prog, &st) == decoded && st.steps_executed == steps);
    prog.word_count = DXBC_MAX_WORDS + 1u;
    W2A_EXPECT(dxbc_code_bytes(&prog) == 0u && dxbc_exec(&prog, &st) == DXBC_EXEC_INVALID);
    free(memory);
    free(words);
}

#define LONG_ADDS 120u

/* mov r0, l(0,0,0,0); LONG_ADDS times add r0, r0, r1; o0 = (0, 1, 0, 1). */
static UINT long_shader(BYTE out[4096])
{
    static UINT body[LONG_ADDS * 7u + 32u];
    UINT n = 0;
    {
        UINT* w = body;
        PUT(OP(54, 8), DST(0), IMM4(0.0f, 0.0f, 0.0f, 0.0f));
        for (UINT i = 0; i < LONG_ADDS; ++i)
            PUT(OP(0, 7), DST(0), SRC(0), SRC(1));
        PUT(OP(54, 8), OUT(0), GREEN4);
        PUT(RET);
    }
    return dxbc_build(out, 0, kVsOut, 2, kPsOut, 1, body, n);
}

/* The decoded form comes from the program's own heap, on top of the bytecode. */
static void check_decoded_size(void)
{
    static BYTE ps[4096];
    void* p = NULL;
    const UINT pn = long_shader(ps);
    g_host_heap_taken = 0;
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, ps, pn, NULL, &p) == DX_S_OK && p);
    const SIZE_T fixed = sizeof(ID3D11ShaderImpl) + sizeof(DxbcProgram) + pn;
    const SIZE_T per_inst = (g_host_heap_taken - fixed) / (LONG_ADDS + 4u); /* two mov, ret, end */
    printf("three operand instruction: %llu bytes decoded; program head %llu bytes\n", (unsigned long long)per_inst,
           (unsigned long long)sizeof(DxbcProgram));
    W2A_EXPECT(g_host_heap_taken > fixed && per_inst <= 96u);
    W2A_EXPECT(sizeof(DxbcProgram) <= 1280u);
    shader_Release((ID3D11ShaderImpl*)p);
}

/* No room for the decoded form: the shader still runs, decoded as it goes. No
 * room for the shader itself: the program is told. */
static void check_heap_nearly_full(void)
{
    static BYTE ps[4096], vs[4096];
    void *p = NULL, *v = NULL;
    const UINT pn = long_shader(ps);
    const UINT pass[] = {MOV(OUT(0), IN(0)), MOV(OUT(1), IN(1)), RET};
    const UINT vn = dxbc_build(vs, 1, kVsIn, 2, kVsOut, 2, pass, sizeof(pass) / 4);
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, vs, vn, NULL, &v) == DX_S_OK && v);
    target_open(16, 16);
    g_host_heap_limit = pn;
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, ps, pn, NULL, &p) == DX_S_OK && p);
    g_host_heap_limit = ~(SIZE_T)0;
    ctx_VSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)v, NULL, 0);
    ctx_PSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)p, NULL, 0);
    g_dxbc_operand_decodes = 0;
    draw_cover();
    printf("without the decoded form: pixel %08x, %llu operand decodes\n", (unsigned)rig_pixel(g_target, 3, 3),
           g_dxbc_operand_decodes);
    W2A_EXPECT(rig_pixel(g_target, 3, 3) == 0xFF00FF00u); /* the shader's colour, not the vertices' magenta */
    W2A_EXPECT(g_dxbc_operand_decodes != 0);
    shader_Release((ID3D11ShaderImpl*)p);
    target_close();

    /* The bytecode copy does not fit; then only the program head does not. */
    p = (void*)(size_t)1;
    g_host_heap_limit = pn - 1u;
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, ps, pn, NULL, &p) == DX_E_OUTOFMEMORY && p == NULL);
    p = (void*)(size_t)1;
    W2A_EXPECT(vn < sizeof(DxbcProgram));
    g_host_heap_limit = sizeof(DxbcProgram) - 1u;
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, vs, vn, NULL, &p) == DX_E_OUTOFMEMORY && p == NULL);
    g_host_heap_limit = ~(SIZE_T)0;
    /* What is no shader is no shortage of memory. */
    vs[0] = 'X';
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, vs, vn, NULL, &p) == DX_S_OK && p);
    W2A_EXPECT(((ID3D11ShaderImpl*)p)->prog == NULL);
    shader_Release((ID3D11ShaderImpl*)p);
    shader_Release((ID3D11ShaderImpl*)v);
}

/* For the record: the cost of one shaded pixel with the shader above. */
static void report_time(void)
{
    target_open(256, 256);
    bind_shaders(kPixelBody, sizeof(kPixelBody) / 4);
    const clock_t t0 = clock();
    for (int i = 0; i < 4; ++i)
        draw_cover();
    const double ns = (double)(clock() - t0) * 1e9 / (double)CLOCKS_PER_SEC;
    printf("time: %.0f ns per shaded pixel (4 x 256 x 256, sanitizer build)\n", ns / (4.0 * 256.0 * 256.0));
    target_close();
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0); /* what failed is on record when a sanitizer stops the run */
    rig_open();
    check_no_decode_while_drawing();
    check_vertex_reuse();
    check_same_as_decoding();
    check_precompile_limits();
    check_decoded_size();
    check_heap_nearly_full();
    report_time();
    rig_close();
    return w2a_finish("dxbc_predecode");
}
