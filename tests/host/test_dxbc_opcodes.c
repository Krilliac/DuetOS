/* The shader VM must read the opcode numbers real compilers write. Every stream
 * here is spelled with the published numbers, never with the DXBC_OP_* macros:
 * a macro would only prove that the VM agrees with itself. */
#include "dx_host_env.h"

#include "../../userland/libs/dx_dxbc_vm.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0;
}

#define OP(num, len) ((UINT)(num) | ((UINT)(len) << 24))
#define TEST_NZ (1u << 18)
#define SATURATE (1u << 13)
#define F(x) dxbc_f2u(x)
#define DST(reg) 0x001000F2u, (UINT)(reg) /* r#.xyzw */
#define SRC(reg) 0x00100E46u, (UINT)(reg) /* r#.xyzw */
#define NEG(reg) 0x80100E46u, 0x00000041u, (UINT)(reg)
#define IMM(bits) 0x00004001u, (UINT)(bits) /* l(x), one component */
#define NUL 0x0000D000u
#define RET OP(62, 1)

static DxbcState g_st;

static int run(const UINT* body, UINT words)
{
    static UINT buf[256];
    DxbcProgram prog;
    memset(&prog, 0, sizeof(prog));
    memset(&g_st, 0, sizeof(g_st));
    buf[0] = 0x50; /* ps_5_0 */
    buf[1] = words + 2u;
    memcpy(buf + 2, body, (size_t)words * 4u);
    prog.valid = 1;
    prog.major_version = 5;
    prog.shdr_bytes = (const BYTE*)buf;
    prog.word_count = words + 2u;
    return dxbc_exec(&prog, &g_st);
}

#define RUN(...)                                                                                                       \
    (memcpy(g_body, (const UINT[]){__VA_ARGS__}, sizeof((const UINT[]){__VA_ARGS__})),                                 \
     run(g_body, (UINT)(sizeof((const UINT[]){__VA_ARGS__}) / 4u)))
static UINT g_body[254];

/* One instruction writing r0, then ret; r0.x as bits. */
#define EXPECT_R0(want, ...)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        W2A_EXPECT(RUN(__VA_ARGS__, RET) == DXBC_EXEC_OK);                                                             \
        if (dxbc_f2u(g_st.r[0].c[0]) != (UINT)(want))                                                                  \
        {                                                                                                              \
            printf("%s:%d: FAIL: r0.x = 0x%08x, want 0x%08x\n", __FILE__, __LINE__, dxbc_f2u(g_st.r[0].c[0]),          \
                   (UINT)(want));                                                                                      \
            ++g_w2a_failures;                                                                                          \
        }                                                                                                              \
    } while (0)

static void check_moved_numbers(void)
{
    /* 13 discard_nz; 12 is deriv_rty and must not discard. */
    W2A_EXPECT(RUN(OP(13, 3) | TEST_NZ, IMM(0xFFFFFFFFu), RET) == DXBC_EXEC_OK && g_st.discarded == 1u);
    W2A_EXPECT(RUN(OP(13, 3) | TEST_NZ, IMM(0u), RET) == DXBC_EXEC_OK && g_st.discarded == 0u);
    W2A_EXPECT(RUN(OP(12, 5), DST(0), IMM(F(1.0f)), RET) == DXBC_EXEC_OK && g_st.discarded == 0u);

    EXPECT_R0(F(2.0f), OP(75, 5), DST(0), IMM(F(4.0f)));   /* sqrt */
    EXPECT_R0(F(0.25f), OP(129, 5), DST(0), IMM(F(4.0f))); /* rcp */
    EXPECT_R0(F(7.0f), OP(86, 5), DST(0), IMM(7u));        /* utof */
    EXPECT_R0(F(4294967296.0f), OP(86, 5), DST(0), IMM(0xFFFFFFFFu));

    /* 88..106 are declarations, also when their payload looks like code. */
    W2A_EXPECT(RUN(OP(88, 3), 0u, 0u, OP(106, 1), OP(54, 5), DST(0), IMM(F(3.0f)), RET) == DXBC_EXEC_OK);
    W2A_EXPECT(g_st.r[0].c[0] == 3.0f);

    /* 7 continue, 8 continuec, 6 case: count to three, then break. */
    W2A_EXPECT(RUN(OP(48, 1),                                     /* loop */
                   OP(0, 7), DST(0), SRC(0), IMM(F(1.0f)),        /* add r0, r0, 1.0 */
                   OP(49, 7), DST(1), SRC(0), IMM(F(3.0f)),       /* lt r1, r0, 3.0 */
                   OP(8, 3) | TEST_NZ, 0x0010000Au, 1u,           /* continuec_nz r1.x */
                   OP(2, 1),                                      /* break */
                   OP(22, 1),                                     /* endloop */
                   RET) == DXBC_EXEC_OK);
    W2A_EXPECT(g_st.r[0].c[0] == 3.0f);
}

static void check_integer_ops(void)
{
    EXPECT_R0(F(1.0f), OP(1, 7), DST(0), IMM(0xFFFFFFFFu), IMM(F(1.0f))); /* and */
    EXPECT_R0(0x0FF0u, OP(87, 7), DST(0), IMM(0x0F0Fu), IMM(0x00FFu));    /* xor */
    EXPECT_R0(0x0FFFu, OP(60, 7), DST(0), IMM(0x0F0Fu), IMM(0x00FFu));    /* or */
    EXPECT_R0(0xFFFFFF00u, OP(59, 5), DST(0), IMM(0xFFu));                /* not */
    EXPECT_R0(5u, OP(30, 7), DST(0), IMM(7u), IMM((UINT)-2));             /* iadd */
    EXPECT_R0(0x80000000u, OP(30, 7), DST(0), IMM(0x7FFFFFFFu), IMM(1u)); /* wraps */
    EXPECT_R0((UINT)-7, OP(40, 5), DST(0), IMM(7u));                      /* ineg */
    EXPECT_R0((UINT)-1, OP(35, 9), DST(0), IMM((UINT)-3), IMM(2u), IMM(5u)); /* imad */
    EXPECT_R0(11u, OP(82, 9), DST(0), IMM(3u), IMM(2u), IMM(5u));            /* umad */
    EXPECT_R0(3u, OP(36, 7), DST(0), IMM((UINT)-3), IMM(3u));                /* imax */
    EXPECT_R0((UINT)-3, OP(37, 7), DST(0), IMM((UINT)-3), IMM(3u));          /* imin */
    EXPECT_R0((UINT)-3, OP(83, 7), DST(0), IMM((UINT)-3), IMM(3u));          /* umax */
    EXPECT_R0(3u, OP(84, 7), DST(0), IMM((UINT)-3), IMM(3u));                /* umin */
    EXPECT_R0(~0u, OP(32, 7), DST(0), IMM(3u), IMM(3u));                     /* ieq */
    EXPECT_R0(~0u, OP(39, 7), DST(0), IMM(3u), IMM(4u));                     /* ine */
    EXPECT_R0(~0u, OP(34, 7), DST(0), IMM((UINT)-1), IMM(0u));               /* ilt */
    EXPECT_R0(0u, OP(33, 7), DST(0), IMM((UINT)-1), IMM(0u));                /* ige */
    EXPECT_R0(0u, OP(79, 7), DST(0), IMM((UINT)-1), IMM(0u));                /* ult */
    EXPECT_R0(~0u, OP(80, 7), DST(0), IMM((UINT)-1), IMM(0u));               /* uge */
    EXPECT_R0(0x10u, OP(41, 7), DST(0), IMM(1u), IMM(36u));                  /* ishl uses 5 bits */
    EXPECT_R0(0xF8000000u, OP(42, 7), DST(0), IMM(0x80000000u), IMM(4u));    /* ishr */
    EXPECT_R0(0x08000000u, OP(85, 7), DST(0), IMM(0x80000000u), IMM(4u));    /* ushr */
    EXPECT_R0(F(-7.0f), OP(43, 5), DST(0), IMM((UINT)-7));                   /* itof */
    EXPECT_R0((UINT)-3, OP(27, 5), DST(0), IMM(F(-3.7f)));                   /* ftoi */
    EXPECT_R0(0x7FFFFFFFu, OP(27, 5), DST(0), IMM(F(1e20f)));
    EXPECT_R0(0x80000000u, OP(27, 5), DST(0), IMM(F(-1e20f)));
    EXPECT_R0(3u, OP(28, 5), DST(0), IMM(F(3.7f))); /* ftou */
    EXPECT_R0(0u, OP(28, 5), DST(0), IMM(F(-3.7f)));
    EXPECT_R0(0xFFFFFFFFu, OP(28, 5), DST(0), IMM(F(1e20f)));
    EXPECT_R0(0u, OP(28, 5), DST(0), IMM(0x7FC00000u)); /* NaN */

    /* imul / umul / udiv write two registers; the first one may be null. */
    EXPECT_R0(6u, OP(38, 8), NUL, DST(0), IMM((UINT)-2), IMM((UINT)-3));
    EXPECT_R0(1u, OP(81, 8), DST(0), NUL, IMM(0x80000000u), IMM(2u));
    EXPECT_R0(0xFFFFFFFFu, OP(38, 8), DST(0), NUL, IMM((UINT)-2), IMM(3u));
    EXPECT_R0(3u, OP(78, 8), DST(0), NUL, IMM(17u), IMM(5u));
    EXPECT_R0(2u, OP(78, 8), NUL, DST(0), IMM(17u), IMM(5u));
    EXPECT_R0(0xFFFFFFFFu, OP(78, 8), DST(0), NUL, IMM(17u), IMM(0u));

    /* A minus on an integer operand is an integer negate, not a sign-bit flip. */
    EXPECT_R0(4u, OP(54, 5), DST(1), IMM(3u),       /* mov r1, 3 */
              OP(30, 8), DST(0), IMM(7u), NEG(1));  /* iadd r0, 7, -r1 */

    /* Integer results are not clamped to 0..1. */
    EXPECT_R0(5u, OP(30, 7) | SATURATE, DST(0), IMM(3u), IMM(2u));
}

static void check_control_flow(void)
{
    /* retc_nz stops the shader before the second mov. */
    W2A_EXPECT(RUN(OP(54, 5), DST(0), IMM(F(1.0f)), OP(63, 3) | TEST_NZ, IMM(1u), OP(54, 5), DST(0), IMM(F(2.0f)),
                   RET) == DXBC_EXEC_OK);
    W2A_EXPECT(g_st.r[0].c[0] == 1.0f);
    W2A_EXPECT(RUN(OP(63, 3) | TEST_NZ, IMM(0u), OP(54, 5), DST(0), IMM(F(2.0f)), RET) == DXBC_EXEC_OK);
    W2A_EXPECT(g_st.r[0].c[0] == 2.0f);

    /* customdata carries its length in the second DWORD (here six words). */
    W2A_EXPECT(RUN(53u | (3u << 11), 6u, 0u, 0u, 0u, 0u, OP(54, 5), DST(0), IMM(F(9.0f)), RET) == DXBC_EXEC_OK);
    W2A_EXPECT(g_st.r[0].c[0] == 9.0f);
    /* The payload is not code, even inside a branch that is skipped. */
    W2A_EXPECT(RUN(OP(31, 3) | TEST_NZ, IMM(0u), 53u, 4u, OP(21, 1), OP(21, 1), OP(21, 1), OP(54, 5), DST(0),
                   IMM(F(9.0f)), RET) == DXBC_EXEC_OK);
    W2A_EXPECT(g_st.r[0].c[0] == 9.0f);
    /* A length that is too small or runs off the end is refused. */
    W2A_EXPECT(RUN(53u, 1000u, RET) == DXBC_EXEC_MALFORMED);
    W2A_EXPECT(RUN(53u, 0u, RET) == DXBC_EXEC_MALFORMED);
    W2A_EXPECT(RUN(53u) == DXBC_EXEC_MALFORMED);
}

/* A shader with an instruction the VM has no case for says so once, when it is
 * decoded. 45 (ld) is one; every number the streams above use is not. */
static void check_unsupported_note(void)
{
    static const UINT kBodies[2][4] = {{OP(45, 1), OP(200, 1), OP(62, 1), 0}, {OP(58, 1), OP(143, 1), OP(62, 1), 0}};
    for (int i = 0; i < 2; ++i)
    {
        UINT blob[9 + 2 + 2 + 3] = {0x43425844u, 0, 0, 0, 0, 1, sizeof(blob), 1, 36, 0x58454853u, 5 * 4, 0x50, 5};
        memcpy(blob + 13, kBodies[i], 12);
        DxbcProgram prog;
        char text[DXBC_UNSUPPORTED_TEXT_BYTES] = "";
        W2A_EXPECT(dxbc_decode(blob, sizeof(blob), &prog) == 1);
        W2A_EXPECT(dxbc_unsupported_text(&prog, text) == (i == 0));
        W2A_EXPECT(i != 0 || strcmp(text, "[dxbc] shader uses unsupported opcode 45") == 0);
    }
}

int main(void)
{
    check_unsupported_note();
    check_moved_numbers();
    check_integer_ops();
    check_control_flow();
    return w2a_finish("dxbc_opcodes");
}
