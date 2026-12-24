/* Random shader bodies over every opcode that takes operands, in every
 * component, selection, index and modifier form, with registers out of range,
 * constant buffers and textures. The decoded form of a program ends exactly as
 * the bytecode does, and neither reads past the bytecode (the copy has its
 * exact size, ASan). The block structure (if, loop, break) is the business of
 * test_dxbc_predecode. Built with -fsanitize=float-cast-overflow. */
#include "d3d11_host_rig.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

#define ROUNDS 40000u
#define OPCODES 140u

static unsigned long long g_random = 88172645463325252ull;

static UINT rnd(UINT below)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 7;
    g_random ^= g_random << 17;
    return (UINT)(g_random >> 20) % below;
}

static UINT rnd_bits(void)
{
    const UINT high = rnd(65536);
    return (high << 16) | rnd(65536);
}

static UINT rnd_value(void)
{
    static const UINT kOdd[] = {0,           0x80000000u, 0x7F800000u, 0xFF800000u, 0x7FC00000u, 1,
                                0xFFFFFFFFu, 0x7F7FFFFFu, 0x4F000000u, 0x3F800000u, 0xBF800000u, 0x7E28E7F0u};
    if (rnd(4) == 0)
        return kOdd[rnd(12)];
    return dxbc_f2u((float)((int)rnd(2000) - 1000) / 64.0f);
}

static UINT rnd_index(void)
{
    static const UINT kEdge[] = {0, 1, 2, 3, 4, 7, 8, 15, 16, 63, 64, 254, 255, 256, 257, 259, 0x10001u, 0xFFFFFFFFu};
    return rnd(3) ? rnd(4) : kEdge[rnd(18)];
}

/* One operand token with its extensions, immediates and indexes: at most 12 words. */
static UINT rnd_operand(UINT* w, int is_dst)
{
    /* temp, input, output, immediate, sampler, resource, constant buffer, null, and two without a case */
    static const UINT kTypes[] = {0, 0, 0, 1, 1, 2, 4, 4, 6, 7, 8, 8, 13, 9, 255};
    const UINT type = (is_dst && rnd(5)) ? (rnd(2) ? 0u : 2u) : kTypes[rnd(15)];
    UINT n = 1;
    UINT indexes = (type == 4u || type == 13u) ? 0u : (type == 8u ? 2u : 1u);
    UINT comps = rnd(6) ? 2u : rnd(4);
    const UINT selection = (is_dst && rnd(6)) ? 0u : rnd(4);
    if (type == 4u)
        comps = rnd(8) ? (rnd(3) ? 2u : 1u) : rnd(4);
    if (rnd(20) == 0)
        indexes = rnd(4);
    const UINT index_form = rnd(60) ? 0u : rnd(512);
    UINT more = rnd(3) == 0;
    w[0] =
        comps | (selection << 2) | (rnd(256) << 4) | (type << 12) | (indexes << 20) | (index_form << 22) | (more << 31);
    while (more)
    {
        more = n < 3u && rnd(5) == 0;
        const UINT kind = rnd(5) ? 1u : rnd(64);
        w[n++] = kind | (rnd(4) << 6) | (more << 31);
    }
    if (type == 4u)
    {
        for (UINT k = comps == 1u ? 1u : (comps == 2u ? 4u : 0u); k != 0; --k)
            w[n++] = rnd(2) ? rnd_value() : rnd_bits();
    }
    for (; indexes != 0; --indexes)
        w[n++] = rnd_index();
    return n;
}

static int has_operands(UINT op)
{
    const UINT count = dxbc_operand_count(op);
    return count != DXBC_NO_CASE && count != 0u;
}

/* One to four instructions and a ret. `last` is the opcode before the ret. */
static UINT rnd_program(UINT* w, UINT* last)
{
    UINT n = 2;
    w[0] = 0x50; /* ps_5_0 */
    for (UINT left = 1u + rnd(4); left != 0; --left)
    {
        UINT op;
        do
            op = rnd(OPCODES);
        while (!has_operands(op));
        const UINT at = n++;
        const UINT ext = rnd(10) == 0;
        if (ext)
            w[n++] = rnd(1u << 30);
        /* sincos, udiv, imul and umul write two registers. */
        const int two = op == 77u || op == 78u || op == 38u || op == 81u;
        for (UINT i = 0; i < dxbc_operand_count(op); ++i)
            n += rnd_operand(w + n, i == 0 || (i == 1u && two));
        if (rnd(40) == 0)
            --n; /* the last operand is cut off */
        w[at] = op | ((n - at) << 24) | (rnd(4) ? 0u : 1u << 13) | (rnd(2) << 18) | (ext << 31);
        *last = op;
    }
    w[n++] = 62u | (1u << 24);
    w[1] = n;
    return n;
}

static void fill_state(DxbcState* st, const float* cb, const BYTE* pixels)
{
    memset(st, 0, sizeof(*st));
    for (UINT i = 0; i < 8u; ++i)
    {
        for (UINT k = 0; k < 4u; ++k)
        {
            st->v[i].c[k] = dxbc_u2f(rnd_value());
            st->r[i].c[k] = dxbc_u2f(rnd(2) ? rnd_value() : rnd_bits());
            st->o[i].c[k] = dxbc_u2f(rnd_value());
        }
    }
    for (UINT i = 0; i < 8u; i += 2u)
    {
        st->cb[i].data = cb;
        st->cb[i].vec4_count = i ? 64 : 3;
    }
    static const UINT kFormats[3] = {87, 28, 88}; /* B8G8R8A8, R8G8B8A8, B8G8R8X8 */
    for (UINT i = 0; i < 3u; ++i)
    {
        st->tex[i].pixels = pixels;
        st->tex[i].width = st->tex[i].height = 16;
        st->tex[i].format = kFormats[i];
        st->samp[i].filter = i & 1u;
        st->samp[i].addr_u = 1u + i;
        st->samp[i].addr_v = 3u - i;
    }
}

int main(void)
{
    static float cb[64 * 4];
    static BYTE pixels[16 * 16 * 4];
    static DxbcState start, plain, decoded;
    UINT ends[4] = {0}, ended_ok[OPCODES] = {0}, different = 0;
    setvbuf(stdout, NULL, _IOLBF, 0); /* what failed is on record when a sanitizer stops the run */
    for (UINT i = 0; i < 64u * 4u; ++i)
        cb[i] = dxbc_u2f(rnd_value());
    for (UINT i = 0; i < sizeof(pixels); ++i)
        pixels[i] = (BYTE)rnd(256);

    for (UINT round = 0; round < ROUNDS; ++round)
    {
        UINT words[256], last = 0;
        const UINT n = rnd_program(words, &last);
        UINT* const exact = (UINT*)malloc(n * 4u);
        memcpy(exact, words, n * 4u);
        DxbcProgram prog;
        memset(&prog, 0, sizeof(prog));
        prog.valid = 1;
        prog.major_version = 5;
        prog.shdr_bytes = (const BYTE*)exact;
        prog.word_count = n;
        fill_state(&start, cb, pixels);
        memcpy(&plain, &start, sizeof(start));
        memcpy(&decoded, &start, sizeof(start));

        const int a = dxbc_exec(&prog, &plain);
        const UINT bytes = dxbc_code_bytes(&prog);
        void* const code = malloc(bytes);
        dxbc_precompile(&prog, code, bytes);
        W2A_EXPECT(prog.code != NULL);
        const int b = dxbc_exec(&prog, &decoded);
        free(code);
        free(exact);

        ends[a & 3]++;
        if (a == DXBC_EXEC_OK)
            ended_ok[last]++;
        if ((a != b || memcmp(&plain, &decoded, sizeof(plain)) != 0) && different++ < 5u)
        {
            printf("program %u ends %d from the bytecode, %d decoded:", round, a, b);
            for (UINT i = 2; i < n; ++i)
                printf(" %08x", words[i]);
            printf("\n");
        }
    }

    UINT opcodes = 0, reached = 0;
    for (UINT op = 0; op < OPCODES; ++op)
    {
        if (!has_operands(op))
            continue;
        ++opcodes;
        reached += ended_ok[op] != 0 ? 1u : 0u;
        if (ended_ok[op] == 0)
            printf("no program that ends in opcode %u ran to its end\n", op);
    }
    printf("%u programs: %u ok, %u malformed; %u of %u opcodes ran; %u differ\n", ROUNDS, ends[DXBC_EXEC_OK],
           ends[DXBC_EXEC_MALFORMED], reached, opcodes, different);
    W2A_EXPECT(different == 0);
    /* The generator must reach them all, or the comparison says little. */
    W2A_EXPECT(opcodes >= 68u && reached == opcodes);
    W2A_EXPECT(ends[DXBC_EXEC_OK] > ROUNDS / 4u && ends[DXBC_EXEC_MALFORMED] > ROUNDS / 100u);
    return w2a_finish("dxbc_random_programs");
}
