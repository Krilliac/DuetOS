/*
 * userland/libs/dx_dxbc_vm.h
 *
 * Freestanding DXBC container decoder and SM4/SM5 register-machine shader VM
 * shared by d3dcompiler, dx_raster, d3d11, and d3d12.
 *
 * Pure C99/C11 freestanding (no libc, no <math.h>) and C++23-clean for host
 * unit tests under Clang ASan+UBSan and MSVC /W4 /WX.
 */

#ifndef DUETOS_DX_DXBC_VM_H
#define DUETOS_DX_DXBC_VM_H

#include "dx_shared.h"

#if defined(__clang__)
#define DXBC_COLD __attribute__((noinline, minsize))
#define DXBC_MAYBE_UNUSED __attribute__((unused))
#elif defined(__GNUC__)
#define DXBC_COLD __attribute__((noinline))
#define DXBC_MAYBE_UNUSED __attribute__((unused))
#else
#define DXBC_COLD inline
#define DXBC_MAYBE_UNUSED
#endif

/* ---------------------------------------------------------------- *
 * Limits & Result Codes                                            *
 * ---------------------------------------------------------------- */

#define DXBC_MAX_TEMPS 16u
#define DXBC_MAX_INPUTS 8u
#define DXBC_MAX_OUTPUTS 8u
#define DXBC_MAX_CB_SLOTS 8u
#define DXBC_MAX_CB_VECS 64u
#define DXBC_MAX_TEXTURES 4u
#define DXBC_MAX_SAMPLERS 4u
#define DXBC_MAX_WORDS 4096u
#define DXBC_MAX_CHUNKS 64u
#define DXBC_MAX_STEPS 4096u
#define DXBC_MAX_CF_DEPTH 16u

#define DXBC_STAGE_PIXEL 0u
#define DXBC_STAGE_VERTEX 1u

#define DXBC_EXEC_OK 0
#define DXBC_EXEC_INVALID 1
#define DXBC_EXEC_BUDGET_EXCEEDED 2
#define DXBC_EXEC_MALFORMED 3

/* FourCC tags (little-endian) */
#define DXBC_FOURCC(a, b, c, d)                                                                                        \
    ((UINT)(BYTE)(a) | ((UINT)(BYTE)(b) << 8) | ((UINT)(BYTE)(c) << 16) | ((UINT)(BYTE)(d) << 24))

#define DXBC_MAGIC_DXBC DXBC_FOURCC('D', 'X', 'B', 'C')
#define DXBC_CHUNK_SHDR DXBC_FOURCC('S', 'H', 'D', 'R')
#define DXBC_CHUNK_SHEX DXBC_FOURCC('S', 'H', 'E', 'X')
#define DXBC_CHUNK_ISGN DXBC_FOURCC('I', 'S', 'G', 'N')
#define DXBC_CHUNK_OSGN DXBC_FOURCC('O', 'S', 'G', 'N')
#define DXBC_CHUNK_STAT DXBC_FOURCC('S', 'T', 'A', 'T')

/* ---------------------------------------------------------------- *
 * Standard SM4/SM5 Opcode & Operand Encoding Constants             *
 * (Matches Microsoft d3d11TokenizedProgramFormat.hpp)              *
 * ---------------------------------------------------------------- */

/* The numbers are the file format: compilers write them into every shader. */
#define DXBC_OP_ADD 0u
#define DXBC_OP_AND 1u
#define DXBC_OP_BREAK 2u
#define DXBC_OP_BREAKC 3u
#define DXBC_OP_CONTINUE 7u
#define DXBC_OP_CONTINUEC 8u
#define DXBC_OP_DERIV_RTX 11u
#define DXBC_OP_DERIV_RTY 12u
#define DXBC_OP_DISCARD 13u
#define DXBC_OP_DIV 14u
#define DXBC_OP_DP2 15u
#define DXBC_OP_DP3 16u
#define DXBC_OP_DP4 17u
#define DXBC_OP_ELSE 18u
#define DXBC_OP_ENDIF 21u
#define DXBC_OP_ENDLOOP 22u
#define DXBC_OP_EQ 24u
#define DXBC_OP_EXP 25u
#define DXBC_OP_FRC 26u
#define DXBC_OP_FTOI 27u
#define DXBC_OP_FTOU 28u
#define DXBC_OP_GE 29u
#define DXBC_OP_IADD 30u
#define DXBC_OP_IF 31u
#define DXBC_OP_IEQ 32u
#define DXBC_OP_IGE 33u
#define DXBC_OP_ILT 34u
#define DXBC_OP_IMAD 35u
#define DXBC_OP_IMAX 36u
#define DXBC_OP_IMIN 37u
#define DXBC_OP_IMUL 38u
#define DXBC_OP_INE 39u
#define DXBC_OP_INEG 40u
#define DXBC_OP_ISHL 41u
#define DXBC_OP_ISHR 42u
#define DXBC_OP_ITOF 43u
#define DXBC_OP_LOG 47u
#define DXBC_OP_LOOP 48u
#define DXBC_OP_LT 49u
#define DXBC_OP_MAD 50u
#define DXBC_OP_MIN 51u
#define DXBC_OP_MAX 52u
#define DXBC_OP_CUSTOMDATA 53u /* length in the second DWORD */
#define DXBC_OP_MOV 54u
#define DXBC_OP_MOVC 55u
#define DXBC_OP_MUL 56u
#define DXBC_OP_NE 57u
#define DXBC_OP_NOP 58u
#define DXBC_OP_NOT 59u
#define DXBC_OP_OR 60u
#define DXBC_OP_RET 62u
#define DXBC_OP_RETC 63u
#define DXBC_OP_ROUND_NE 64u
#define DXBC_OP_ROUND_NI 65u
#define DXBC_OP_ROUND_PI 66u
#define DXBC_OP_ROUND_Z 67u
#define DXBC_OP_RSQ 68u
#define DXBC_OP_SAMPLE 69u
#define DXBC_OP_SAMPLE_L 72u
#define DXBC_OP_SAMPLE_B 74u
#define DXBC_OP_SQRT 75u
#define DXBC_OP_SINCOS 77u
#define DXBC_OP_UDIV 78u
#define DXBC_OP_ULT 79u
#define DXBC_OP_UGE 80u
#define DXBC_OP_UMUL 81u
#define DXBC_OP_UMAD 82u
#define DXBC_OP_UMAX 83u
#define DXBC_OP_UMIN 84u
#define DXBC_OP_USHR 85u
#define DXBC_OP_UTOF 86u
#define DXBC_OP_XOR 87u
#define DXBC_OP_DCL_FIRST 88u         /* dcl_resource */
#define DXBC_OP_DCL_LAST 106u         /* dcl_globalFlags */
#define DXBC_OP_DERIV_RTX_COARSE 122u /* .. RTX_FINE, RTY_COARSE */
#define DXBC_OP_DERIV_RTY_FINE 125u
#define DXBC_OP_RCP 129u
#define DXBC_OP_DCL_SM5_FIRST 143u /* dcl_stream */
#define DXBC_OP_DCL_SM5_LAST 162u  /* dcl_resource_structured */
#define DXBC_OP_DCL_GS_INSTANCE_COUNT 206u

/* A typo above still compiles and round-trips through d3dcompiler, so the
 * numbers that were wrong once are pinned to the published values (DXVK v2.3,
 * src/dxbc/dxbc_enums.h, enum DxbcOpcode). */
#ifdef __cplusplus
#define DXBC_PIN(op, number) static_assert((op) == (number), "DXBC opcode number")
#else
#define DXBC_PIN(op, number) _Static_assert((op) == (number), "DXBC opcode number")
#endif
DXBC_PIN(DXBC_OP_CONTINUE, 7u);
DXBC_PIN(DXBC_OP_CONTINUEC, 8u);
DXBC_PIN(DXBC_OP_DERIV_RTY, 12u);
DXBC_PIN(DXBC_OP_DISCARD, 13u);
DXBC_PIN(DXBC_OP_CUSTOMDATA, 53u);
DXBC_PIN(DXBC_OP_SQRT, 75u);
DXBC_PIN(DXBC_OP_ULT, 79u);
DXBC_PIN(DXBC_OP_UTOF, 86u);
DXBC_PIN(DXBC_OP_XOR, 87u);
DXBC_PIN(DXBC_OP_DCL_FIRST, 88u);
DXBC_PIN(DXBC_OP_DCL_LAST, 106u);
DXBC_PIN(DXBC_OP_RCP, 129u);

#define DXBC_INST_SATURATE (1u << 13)
#define DXBC_INST_TEST_NZ (1u << 18)
#define DXBC_INST_EXTENDED (1u << 31)

#define DXBC_OPERAND_TEMP 0u
#define DXBC_OPERAND_INPUT 1u
#define DXBC_OPERAND_OUTPUT 2u
#define DXBC_OPERAND_IMM32 4u
#define DXBC_OPERAND_SAMPLER 6u
#define DXBC_OPERAND_RESOURCE 7u
#define DXBC_OPERAND_CB 8u
#define DXBC_OPERAND_NULL 13u

#define DXBC_NUMCOMP_0 0u
#define DXBC_NUMCOMP_1 1u
#define DXBC_NUMCOMP_4 2u

#define DXBC_SEL_MASK 0u
#define DXBC_SEL_SWIZZLE 1u
#define DXBC_SEL_SELECT1 2u

#define DXBC_MOD_NONE 0u
#define DXBC_MOD_NEG 1u
#define DXBC_MOD_ABS 2u
#define DXBC_MOD_ABSNEG 3u

/* Semantic kinds recognized in ISGN / OSGN */
#define DXBC_SEM_UNKNOWN 0u
#define DXBC_SEM_POSITION 1u
#define DXBC_SEM_SV_POSITION 2u
#define DXBC_SEM_COLOR 3u
#define DXBC_SEM_TEXCOORD 4u
#define DXBC_SEM_NORMAL 5u
#define DXBC_SEM_SV_TARGET 6u

/* Sampler filter / address modes (matches D3D11_FILTER / D3D11_TEXTURE_ADDRESS_MODE) */
#define DXBC_FILTER_NEAREST 0u
#define DXBC_FILTER_BILINEAR 1u

#define DXBC_ADDR_WRAP 1u
#define DXBC_ADDR_MIRROR 2u
#define DXBC_ADDR_CLAMP 3u

/* Encoding helpers for assembling standard SM4/SM5 tokens */
#define DXBC_ENCODE_VERSION(stage, maj, min)                                                                           \
    (((UINT)(stage) << 16) | (((UINT)(maj) & 0xFu) << 4) | ((UINT)(min) & 0xFu))

#define DXBC_ENCODE_OPCODE(op, len, flags) (((UINT)(op) & 0x7FFu) | (((UINT)(len) & 0x7Fu) << 24) | ((UINT)(flags)))

#define DXBC_SWIZZLE(x, y, z, w)                                                                                       \
    (((UINT)(x) & 3u) | (((UINT)(y) & 3u) << 2) | (((UINT)(z) & 3u) << 4) | (((UINT)(w) & 3u) << 6))

#define DXBC_SWIZZLE_XYZW DXBC_SWIZZLE(0u, 1u, 2u, 3u)

#define DXBC_ENCODE_OP_DEST(type, mask)                                                                                \
    (DXBC_NUMCOMP_4 | (DXBC_SEL_MASK << 2) | (((UINT)(mask) & 0xFu) << 4) | (((UINT)(type) & 0xFFu) << 12) | (1u << 20))

#define DXBC_ENCODE_OP_SRC1D(type, swiz, ext)                                                                          \
    (DXBC_NUMCOMP_4 | (DXBC_SEL_SWIZZLE << 2) | (((UINT)(swiz) & 0xFFu) << 4) | (((UINT)(type) & 0xFFu) << 12) |       \
     (1u << 20) | ((ext) ? (1u << 31) : 0u))

#define DXBC_ENCODE_OP_CB(swiz, ext)                                                                                   \
    (DXBC_NUMCOMP_4 | (DXBC_SEL_SWIZZLE << 2) | (((UINT)(swiz) & 0xFFu) << 4) | (DXBC_OPERAND_CB << 12) | (2u << 20) | \
     ((ext) ? (1u << 31) : 0u))

#define DXBC_ENCODE_OP_IMM4()                                                                                          \
    (DXBC_NUMCOMP_4 | (DXBC_SEL_SWIZZLE << 2) | (DXBC_SWIZZLE_XYZW << 4) | (DXBC_OPERAND_IMM32 << 12))

#define DXBC_ENCODE_OP_IMM1() (DXBC_NUMCOMP_1 | (DXBC_OPERAND_IMM32 << 12))

#define DXBC_ENCODE_OP_RES_OR_SAMP(type) (DXBC_NUMCOMP_0 | (((UINT)(type) & 0xFFu) << 12) | (1u << 20))

#define DXBC_ENCODE_OP_NULL() (DXBC_NUMCOMP_0 | (DXBC_OPERAND_NULL << 12))

#define DXBC_ENCODE_EXT_MOD(mod) (1u | (((UINT)(mod) & 3u) << 6))

/* ---------------------------------------------------------------- *
 * Core Types                                                       *
 * ---------------------------------------------------------------- */

typedef struct DxbcVec4
{
    float c[4];
} DxbcVec4;

typedef struct DxbcSigElem
{
    UINT semantic_kind;
    UINT semantic_index;
    UINT reg_index;
    BYTE mask;
} DxbcSigElem;

typedef struct DxbcProgram
{
    UINT valid;
    UINT stage; /* DXBC_STAGE_PIXEL or DXBC_STAGE_VERTEX */
    UINT major_version;
    UINT minor_version;
    const BYTE* shdr_bytes; /* points into caller-owned bytecode buffer */
    UINT word_count;
    DxbcSigElem inputs[DXBC_MAX_INPUTS];
    UINT input_count;
    DxbcSigElem outputs[DXBC_MAX_OUTPUTS];
    UINT output_count;
    /* First instruction dxbc_exec skips because it has no case for it, or 0
     * (add, which it has). The owner of the shader reports it, once. */
    UINT unsupported_op;
} DxbcProgram;

typedef struct DxbcConstBuf
{
    const float* data; /* float4 array */
    UINT vec4_count;   /* capped at DXBC_MAX_CB_VECS */
} DxbcConstBuf;

typedef struct DxbcTexture2D
{
    const BYTE* pixels;
    UINT width;
    UINT height;
    UINT pitch_bytes;
    UINT format; /* 87/91 = BGRA8, 28/29 = RGBA8 */
} DxbcTexture2D;

typedef struct DxbcSampler
{
    UINT filter; /* DXBC_FILTER_NEAREST or DXBC_FILTER_BILINEAR */
    UINT addr_u; /* DXBC_ADDR_WRAP / MIRROR / CLAMP */
    UINT addr_v;
} DxbcSampler;

typedef struct DxbcState
{
    DxbcVec4 r[DXBC_MAX_TEMPS];
    DxbcVec4 v[DXBC_MAX_INPUTS];
    DxbcVec4 o[DXBC_MAX_OUTPUTS];
    DxbcConstBuf cb[DXBC_MAX_CB_SLOTS];
    DxbcTexture2D tex[DXBC_MAX_TEXTURES];
    DxbcSampler samp[DXBC_MAX_SAMPLERS];
    UINT discarded;
    UINT steps_executed;
} DxbcState;

/* ---------------------------------------------------------------- *
 * Bitcast & Freestanding Math Helpers                              *
 * ---------------------------------------------------------------- */

static DXBC_MAYBE_UNUSED inline UINT dxbc_f2u(float f)
{
    UINT u = 0u;
    dx_memcpy(&u, &f, 4u);
    return u;
}

static DXBC_MAYBE_UNUSED inline float dxbc_u2f(UINT u)
{
    float f = 0.0f;
    dx_memcpy(&f, &u, 4u);
    return f;
}

static DXBC_MAYBE_UNUSED inline UINT dxbc_read_u32(const BYTE* p)
{
    return (UINT)p[0] | ((UINT)p[1] << 8) | ((UINT)p[2] << 16) | ((UINT)p[3] << 24);
}

static DXBC_MAYBE_UNUSED inline UINT dxbc_word(const BYTE* base, UINT idx)
{
    return dxbc_read_u32(base + (SIZE_T)idx * 4u);
}

static DXBC_MAYBE_UNUSED inline int dxbc_isfinite(float x)
{
    return (x == x) && ((x - x) == 0.0f);
}

static DXBC_MAYBE_UNUSED inline float dxbc_finite_or_zero(float x)
{
    return dxbc_isfinite(x) ? x : 0.0f;
}

static DXBC_MAYBE_UNUSED inline float dxbc_clamp01(float x)
{
    if (!dxbc_isfinite(x) || x < 0.0f)
        return 0.0f;
    if (x > 1.0f)
        return 1.0f;
    return x;
}

static DXBC_MAYBE_UNUSED inline float dxbc_fabsf(float x)
{
    return dxbc_u2f(dxbc_f2u(x) & 0x7FFFFFFFu);
}

static DXBC_MAYBE_UNUSED inline float dxbc_truncf(float x)
{
    if (x != x)
        return x;
    float ax = dxbc_fabsf(x);
    if (ax >= 8388608.0f)
        return x;
    int i = (int)x;
    return (float)i;
}

static DXBC_MAYBE_UNUSED inline float dxbc_floorf(float x)
{
    float t = dxbc_truncf(x);
    if (x < t)
        return t - 1.0f;
    return t;
}

static DXBC_MAYBE_UNUSED inline float dxbc_ceilf(float x)
{
    float t = dxbc_truncf(x);
    if (x > t)
        return t + 1.0f;
    return t;
}

static DXBC_MAYBE_UNUSED inline float dxbc_round_nef(float x)
{
    if (x != x)
        return x;
    float ax = dxbc_fabsf(x);
    if (ax >= 8388608.0f)
        return x;
    float f = dxbc_floorf(x);
    float d = x - f;
    if (d > 0.5f)
        return f + 1.0f;
    if (d < 0.5f)
        return f;
    int fi = (int)f;
    return ((fi & 1) != 0) ? (f + 1.0f) : f;
}

static DXBC_COLD DXBC_MAYBE_UNUSED float dxbc_sqrtf(float x)
{
    if (!dxbc_isfinite(x) || x <= 0.0f)
        return 0.0f;
    UINT bits = dxbc_f2u(x);
    bits = (bits >> 1) + 0x1FC00000u;
    float g = dxbc_u2f(bits);
    if (!dxbc_isfinite(g) || g <= 0.0f)
        g = 1.0f;
    for (int i = 0; i < 6; ++i)
        g = 0.5f * (g + x / g);
    return dxbc_finite_or_zero(g);
}

static DXBC_COLD DXBC_MAYBE_UNUSED float dxbc_rsqf(float x)
{
    if (!dxbc_isfinite(x) || x <= 0.0f)
        return 0.0f;
    float s = dxbc_sqrtf(x);
    if (!dxbc_isfinite(s) || s <= 0.0f)
        return 0.0f;
    return dxbc_finite_or_zero(1.0f / s);
}

static DXBC_COLD DXBC_MAYBE_UNUSED float dxbc_log2f(float x)
{
    if (!dxbc_isfinite(x) || x <= 0.0f)
        return -1e30f;
    UINT bits = dxbc_f2u(x);
    int exp_i = (int)((bits >> 23) & 0xFFu) - 127;
    UINT mant_bits = (bits & 0x007FFFFFu) | 0x3F800000u;
    float m = dxbc_u2f(mant_bits);
    /* ln(m) via t = (m - 1) / (m + 1): ln(m) = 2 * (t + t^3/3 + t^5/5 + t^7/7) */
    float t = (m - 1.0f) / (m + 1.0f);
    float t2 = t * t;
    float ln_m = 2.0f * t * (1.0f + t2 * (0.33333334f + t2 * (0.20000000f + t2 * 0.14285715f)));
    return dxbc_finite_or_zero((float)exp_i + ln_m * 1.44269504f);
}

static DXBC_COLD DXBC_MAYBE_UNUSED float dxbc_exp2f(float x)
{
    if (!dxbc_isfinite(x))
        return 0.0f;
    if (x < -126.0f)
        return 0.0f;
    if (x > 127.0f)
        x = 127.0f;
    float fl = dxbc_floorf(x);
    int k = (int)fl;
    float f = x - fl;
    /* 2^f = e^(f * ln2), f in [0, 1) */
    float y = f * 0.69314718f;
    float p = 1.0f + y * (1.0f + y * (0.5f + y * (0.16666667f + y * (0.04166667f + y * 0.00833333f))));
    UINT exp_bits = (UINT)(k + 127) << 23;
    return dxbc_finite_or_zero(dxbc_u2f(exp_bits) * p);
}

static DXBC_COLD DXBC_MAYBE_UNUSED void dxbc_sincosf(float x, float* out_s, float* out_c)
{
    const float kPi = 3.14159265358979323846f;
    const float kTwoPi = 6.28318530717958647692f;
    const float kInvTwoPi = 0.15915494309189533577f;
    if (x != x)
    {
        if (out_s)
            *out_s = 0.0f;
        if (out_c)
            *out_c = 1.0f;
        return;
    }
    float q = dxbc_floorf(x * kInvTwoPi + 0.5f);
    float r = x - q * kTwoPi;
    int flip_c = 0;
    if (r > kPi * 0.5f)
    {
        r = kPi - r;
        flip_c = 1;
    }
    else if (r < -kPi * 0.5f)
    {
        r = -kPi - r;
        flip_c = 1;
    }
    float r2 = r * r;
    float s = r * (1.0f - r2 * (0.16666667f - r2 * (0.0083333338f - r2 * 0.00019841270f)));
    float c = 1.0f - r2 * (0.5f - r2 * (0.041666668f - r2 * 0.0013888889f));
    if (flip_c)
        c = -c;
    if (out_s)
        *out_s = s;
    if (out_c)
        *out_c = c;
}

/* ---------------------------------------------------------------- *
 * 2D Texture Sampling (Nearest + Bilinear, Wrap / Mirror / Clamp)  *
 * ---------------------------------------------------------------- */

static DXBC_MAYBE_UNUSED inline int dxbc_addr_coord(int idx, int dim, UINT mode)
{
    if (dim <= 1)
        return 0;
    if (mode == DXBC_ADDR_CLAMP)
    {
        if (idx < 0)
            return 0;
        if (idx >= dim)
            return dim - 1;
        return idx;
    }
    if (mode == DXBC_ADDR_MIRROR)
    {
        int period = dim * 2;
        int m = idx % period;
        if (m < 0)
            m += period;
        return (m < dim) ? m : (period - 1 - m);
    }
    /* Default: DXBC_ADDR_WRAP */
    int m = idx % dim;
    if (m < 0)
        m += dim;
    return m;
}

static DXBC_MAYBE_UNUSED inline DxbcVec4 dxbc_tex_fetch(const DxbcTexture2D* tex, int x, int y)
{
    DxbcVec4 out = {{0.0f, 0.0f, 0.0f, 1.0f}};
    if (!tex || !tex->pixels || tex->width == 0u || tex->height == 0u)
        return out;
    if (x < 0)
        x = 0;
    else if ((UINT)x >= tex->width)
        x = (int)(tex->width - 1u);
    if (y < 0)
        y = 0;
    else if ((UINT)y >= tex->height)
        y = (int)(tex->height - 1u);
    UINT pitch = tex->pitch_bytes ? tex->pitch_bytes : (tex->width * 4u);
    const BYTE* p = tex->pixels + (SIZE_T)(UINT)y * (SIZE_T)pitch + (SIZE_T)(UINT)x * 4u;
    const float inv255 = 1.0f / 255.0f;
    if (tex->format == 28u || tex->format == 29u)
    {
        /* RGBA8 */
        out.c[0] = (float)p[0] * inv255;
        out.c[1] = (float)p[1] * inv255;
        out.c[2] = (float)p[2] * inv255;
        out.c[3] = (float)p[3] * inv255;
    }
    else
    {
        /* BGRA8 (87 / 91 / default) */
        out.c[0] = (float)p[2] * inv255;
        out.c[1] = (float)p[1] * inv255;
        out.c[2] = (float)p[0] * inv255;
        out.c[3] = (float)p[3] * inv255;
    }
    return out;
}

static DXBC_COLD DXBC_MAYBE_UNUSED DxbcVec4 dxbc_sample_2d(const DxbcTexture2D* tex, const DxbcSampler* samp, float u,
                                                           float v)
{
    DxbcVec4 zero = {{0.0f, 0.0f, 0.0f, 1.0f}};
    if (!tex || !tex->pixels || tex->width == 0u || tex->height == 0u)
        return zero;
    if (!dxbc_isfinite(u))
        u = 0.0f;
    if (!dxbc_isfinite(v))
        v = 0.0f;
    UINT filter = samp ? samp->filter : DXBC_FILTER_NEAREST;
    UINT addr_u = (samp && samp->addr_u != 0u) ? samp->addr_u : DXBC_ADDR_WRAP;
    UINT addr_v = (samp && samp->addr_v != 0u) ? samp->addr_v : DXBC_ADDR_WRAP;
    int w = (int)tex->width;
    int h = (int)tex->height;

    if (filter == DXBC_FILTER_BILINEAR)
    {
        float fu = u * (float)w - 0.5f;
        float fv = v * (float)h - 0.5f;
        float fl_u = dxbc_floorf(fu);
        float fl_v = dxbc_floorf(fv);
        float frac_u = fu - fl_u;
        float frac_v = fv - fl_v;
        /* Clamp floor to safe int range before cast. */
        if (fl_u < -1048576.0f)
            fl_u = -1048576.0f;
        else if (fl_u > 1048576.0f)
            fl_u = 1048576.0f;
        if (fl_v < -1048576.0f)
            fl_v = -1048576.0f;
        else if (fl_v > 1048576.0f)
            fl_v = 1048576.0f;
        int x0 = dxbc_addr_coord((int)fl_u, w, addr_u);
        int x1 = dxbc_addr_coord((int)fl_u + 1, w, addr_u);
        int y0 = dxbc_addr_coord((int)fl_v, h, addr_v);
        int y1 = dxbc_addr_coord((int)fl_v + 1, h, addr_v);
        DxbcVec4 c00 = dxbc_tex_fetch(tex, x0, y0);
        DxbcVec4 c10 = dxbc_tex_fetch(tex, x1, y0);
        DxbcVec4 c01 = dxbc_tex_fetch(tex, x0, y1);
        DxbcVec4 c11 = dxbc_tex_fetch(tex, x1, y1);
        float om_u = 1.0f - frac_u;
        float om_v = 1.0f - frac_v;
        DxbcVec4 res;
        for (int k = 0; k < 4; ++k)
        {
            float top = c00.c[k] * om_u + c10.c[k] * frac_u;
            float bot = c01.c[k] * om_u + c11.c[k] * frac_u;
            res.c[k] = top * om_v + bot * frac_v;
        }
        return res;
    }

    float su = dxbc_floorf(u * (float)w);
    float sv = dxbc_floorf(v * (float)h);
    if (su < -1048576.0f)
        su = -1048576.0f;
    else if (su > 1048576.0f)
        su = 1048576.0f;
    if (sv < -1048576.0f)
        sv = -1048576.0f;
    else if (sv > 1048576.0f)
        sv = 1048576.0f;
    int ix = dxbc_addr_coord((int)su, w, addr_u);
    int iy = dxbc_addr_coord((int)sv, h, addr_v);
    return dxbc_tex_fetch(tex, ix, iy);
}

/* Explicit-LOD 2D texture sample (used by DXBC sample_l). For lod < 1.0 uses
 * base mip sampling; for lod >= 1.0 performs a clamped 4-tap box filter over
 * the mip footprint so explicit LOD downsampling works cleanly without NaNs. */
static DXBC_COLD DXBC_MAYBE_UNUSED DxbcVec4 dxbc_sample_2d_lod(const DxbcTexture2D* tex, const DxbcSampler* samp,
                                                               float u, float v, float lod)
{
    DxbcVec4 zero = {{0.0f, 0.0f, 0.0f, 1.0f}};
    if (!tex || !tex->pixels || tex->width == 0u || tex->height == 0u)
        return zero;
    if (!dxbc_isfinite(u))
        u = 0.0f;
    if (!dxbc_isfinite(v))
        v = 0.0f;
    if (!dxbc_isfinite(lod) || lod < 1.0f || (tex->width <= 1u && tex->height <= 1u))
        return dxbc_sample_2d(tex, samp, u, v);
    int mip = (int)dxbc_floorf(lod);
    if (mip < 1)
        mip = 1;
    else if (mip > 3)
        mip = 3;
    float scale = (float)(1u << (UINT)(mip - 1));
    float du = 0.5f * scale / (float)tex->width;
    float dv = 0.5f * scale / (float)tex->height;
    DxbcVec4 c00 = dxbc_sample_2d(tex, samp, u - du, v - dv);
    DxbcVec4 c10 = dxbc_sample_2d(tex, samp, u + du, v - dv);
    DxbcVec4 c01 = dxbc_sample_2d(tex, samp, u - du, v + dv);
    DxbcVec4 c11 = dxbc_sample_2d(tex, samp, u + du, v + dv);
    DxbcVec4 out;
    for (int k = 0; k < 4; ++k)
        out.c[k] = 0.25f * (c00.c[k] + c10.c[k] + c01.c[k] + c11.c[k]);
    return out;
}

/* ---------------------------------------------------------------- *
 * DXBC Container Decoder                                           *
 * ---------------------------------------------------------------- */

static DXBC_COLD DXBC_MAYBE_UNUSED UINT dxbc_classify_semantic(const BYTE* chunk, UINT chunk_size, UINT name_off)
{
    static const char* const kNames[6] = {"POSITION", "SV_POSITION", "COLOR", "TEXCOORD", "NORMAL", "SV_TARGET"};
    if (name_off >= chunk_size)
        return DXBC_SEM_UNKNOWN;
    for (UINT k = 0u; k < 6u; ++k)
    {
        const char* want = kNames[k];
        UINT i = 0u;
        int match = 1;
        while (want[i] != '\0')
        {
            if (name_off + i >= chunk_size)
            {
                match = 0;
                break;
            }
            char ch = (char)chunk[name_off + i];
            if (ch >= 'a' && ch <= 'z')
                ch = (char)(ch - 32);
            if (ch != want[i])
            {
                match = 0;
                break;
            }
            ++i;
        }
        if (match && (name_off + i >= chunk_size || chunk[name_off + i] == 0u))
            return k + 1u;
    }
    return DXBC_SEM_UNKNOWN;
}

static DXBC_COLD DXBC_MAYBE_UNUSED void dxbc_parse_sig_chunk(const BYTE* chunk, UINT chunk_size, DxbcSigElem* out_elems,
                                                             UINT max_elems, UINT* out_count)
{
    *out_count = 0u;
    if (!chunk || chunk_size < 8u)
        return;
    UINT elem_count = dxbc_read_u32(chunk + 0u);
    UINT param_off = dxbc_read_u32(chunk + 4u);
    if (param_off < 8u || param_off > chunk_size)
        return;
    if (elem_count > 64u)
        return;
    if (elem_count > (chunk_size - param_off) / 24u)
        return;
    for (UINT i = 0u; i < elem_count && *out_count < max_elems; ++i)
    {
        const BYTE* e = chunk + param_off + i * 24u;
        UINT name_off = dxbc_read_u32(e + 0u);
        UINT sem_idx = dxbc_read_u32(e + 4u);
        UINT reg_idx = dxbc_read_u32(e + 16u);
        BYTE mask = e[20];
        if (reg_idx >= max_elems)
            continue;
        DxbcSigElem* dst = &out_elems[*out_count];
        dst->semantic_kind = dxbc_classify_semantic(chunk, chunk_size, name_off);
        dst->semantic_index = sem_idx;
        dst->reg_index = reg_idx;
        dst->mask = mask;
        (*out_count)++;
    }
}

static DXBC_MAYBE_UNUSED inline int dxbc_is_decl(UINT op)
{
    return (op >= DXBC_OP_DCL_FIRST && op <= DXBC_OP_DCL_LAST) ||
           (op >= DXBC_OP_DCL_SM5_FIRST && op <= DXBC_OP_DCL_SM5_LAST) || op == DXBC_OP_DCL_GS_INSTANCE_COUNT;
}

/* Words of the instruction at `pc`, or 0 when it does not fit the program.
 * customdata (immediate constant buffers, comments) is longer than the seven
 * length bits can say and carries its size in the second word. */
static DXBC_MAYBE_UNUSED inline UINT dxbc_inst_len(const DxbcProgram* prog, UINT pc)
{
    const UINT left = prog->word_count - pc;
    const UINT tok = dxbc_word(prog->shdr_bytes, pc);
    UINT len = (tok >> 24) & 0x7Fu;
    if ((tok & 0x7FFu) == DXBC_OP_CUSTOMDATA)
    {
        if (left < 2u)
            return 0u;
        len = dxbc_word(prog->shdr_bytes, pc + 1u);
        if (len < 2u)
            return 0u;
    }
    return len <= left ? len : 0u;
}

/* Has dxbc_exec a case for `op`? Keep next to the switch there. */
static DXBC_COLD DXBC_MAYBE_UNUSED int dxbc_op_supported(UINT op)
{
    if (dxbc_is_decl(op) || (op >= DXBC_OP_FTOI && op <= DXBC_OP_ITOF) || (op >= DXBC_OP_LOG && op <= DXBC_OP_OR) ||
        (op >= DXBC_OP_RET && op <= DXBC_OP_SAMPLE) || (op >= DXBC_OP_SINCOS && op <= DXBC_OP_XOR) ||
        (op >= DXBC_OP_DERIV_RTX_COARSE && op <= DXBC_OP_DERIV_RTY_FINE) || op <= DXBC_OP_BREAKC)
        return 1;
    switch (op)
    {
    case DXBC_OP_CONTINUE:
    case DXBC_OP_CONTINUEC:
    case DXBC_OP_DERIV_RTX:
    case DXBC_OP_DERIV_RTY:
    case DXBC_OP_DISCARD:
    case DXBC_OP_DIV:
    case DXBC_OP_DP2:
    case DXBC_OP_DP3:
    case DXBC_OP_DP4:
    case DXBC_OP_ELSE:
    case DXBC_OP_ENDIF:
    case DXBC_OP_ENDLOOP:
    case DXBC_OP_EQ:
    case DXBC_OP_EXP:
    case DXBC_OP_FRC:
    case DXBC_OP_SAMPLE_L:
    case DXBC_OP_SAMPLE_B:
    case DXBC_OP_SQRT:
    case DXBC_OP_RCP:
        return 1;
    default:
        return 0;
    }
}

/* Decode a DXBC container blob into `out`. Returns 1 on valid SM4/SM5 shader,
 * 0 on malformed/truncated/unsupported input (zero UB). */
static DXBC_COLD DXBC_MAYBE_UNUSED int dxbc_decode(const void* data, SIZE_T size, DxbcProgram* out)
{
    if (!out)
        return 0;
    dx_memzero(out, sizeof(*out));
    if (!data || size < 32u)
        return 0;
    const BYTE* p = (const BYTE*)data;
    if (dxbc_read_u32(p + 0u) != DXBC_MAGIC_DXBC)
        return 0;
    UINT total_size = dxbc_read_u32(p + 24u);
    UINT chunk_count = dxbc_read_u32(p + 28u);
    if (total_size < 32u || (SIZE_T)total_size > size)
        return 0;
    if (chunk_count == 0u || chunk_count > DXBC_MAX_CHUNKS)
        return 0;
    UINT dir_end = 32u + chunk_count * 4u;
    if (dir_end > total_size)
        return 0;

    const BYTE* shdr_ptr = NULL;
    UINT shdr_size = 0u;

    for (UINT i = 0u; i < chunk_count; ++i)
    {
        UINT off = dxbc_read_u32(p + 32u + i * 4u);
        if (off < dir_end || off > total_size || total_size - off < 8u)
            return 0;
        UINT tag = dxbc_read_u32(p + off);
        UINT csz = dxbc_read_u32(p + off + 4u);
        if (csz > total_size - (off + 8u))
            return 0;
        const BYTE* payload = p + off + 8u;
        if (tag == DXBC_CHUNK_SHEX || (tag == DXBC_CHUNK_SHDR && !shdr_ptr))
        {
            shdr_ptr = payload;
            shdr_size = csz;
        }
        else if (tag == DXBC_CHUNK_ISGN)
        {
            dxbc_parse_sig_chunk(payload, csz, out->inputs, DXBC_MAX_INPUTS, &out->input_count);
        }
        else if (tag == DXBC_CHUNK_OSGN)
        {
            dxbc_parse_sig_chunk(payload, csz, out->outputs, DXBC_MAX_OUTPUTS, &out->output_count);
        }
    }

    if (!shdr_ptr || shdr_size < 8u || (shdr_size & 3u) != 0u)
        return 0;
    UINT ver = dxbc_read_u32(shdr_ptr + 0u);
    UINT word_len = dxbc_read_u32(shdr_ptr + 4u);
    UINT stage = (ver >> 16) & 0xFFFFu;
    UINT maj = (ver >> 4) & 0xFu;
    UINT min = ver & 0xFu;
    if (maj != 4u && maj != 5u)
        return 0;
    if (stage > 5u)
        return 0;
    if (word_len < 2u || word_len > DXBC_MAX_WORDS || word_len > shdr_size / 4u)
        return 0;

    out->valid = 1u;
    out->stage = stage;
    out->major_version = maj;
    out->minor_version = min;
    out->shdr_bytes = shdr_ptr;
    out->word_count = word_len;
    for (UINT pc = 2u; pc < word_len;)
    {
        const UINT op = dxbc_word(shdr_ptr, pc) & 0x7FFu;
        const UINT len = dxbc_inst_len(out, pc);
        if (len == 0u)
            break; /* dxbc_exec reports it if it gets there */
        if (!dxbc_op_supported(op))
        {
            out->unsupported_op = op;
            break;
        }
        pc += len;
    }
    return 1;
}

#define DXBC_UNSUPPORTED_TEXT_BYTES 64u

/* Debug line for a shader that uses an instruction the VM skips. Returns 0, and
 * leaves `out` alone, when there is none. Call it when the shader is created. */
static DXBC_COLD DXBC_MAYBE_UNUSED int dxbc_unsupported_text(const DxbcProgram* prog,
                                                             char out[DXBC_UNSUPPORTED_TEXT_BYTES])
{
    static const char kText[] = "[dxbc] shader uses unsupported opcode ";
    if (prog->unsupported_op == 0u)
        return 0;
    UINT n = 0u;
    while (kText[n] != '\0')
    {
        out[n] = kText[n];
        ++n;
    }
    UINT div = 1000u; /* opcodes have eleven bits */
    while (div > 1u && prog->unsupported_op / div == 0u)
        div /= 10u;
    for (; div != 0u; div /= 10u)
        out[n++] = (char)('0' + prog->unsupported_op / div % 10u);
    out[n] = '\0';
    return 1;
}

/* ---------------------------------------------------------------- *
 * Operand Decoder & Register Access                                *
 * ---------------------------------------------------------------- */

typedef struct DxbcDecodedOp
{
    UINT type;
    UINT write_mask;
    BYTE swizzle[4];
    UINT modifier;
    UINT index_dim;
    UINT index0;
    UINT index1;
    UINT is_imm;
    DxbcVec4 imm;
} DxbcDecodedOp;

static DXBC_COLD DXBC_MAYBE_UNUSED int dxbc_decode_operand(const BYTE* shdr_bytes, UINT* cursor, UINT inst_end,
                                                           DxbcDecodedOp* op)
{
    if (*cursor >= inst_end)
        return 0;
    UINT tok = dxbc_word(shdr_bytes, (*cursor)++);
    UINT num_comp = tok & 3u;
    UINT sel_mode = (tok >> 2) & 3u;
    UINT type = (tok >> 12) & 0xFFu;
    UINT idx_dim = (tok >> 20) & 3u;
    UINT ext = (tok >> 31) & 1u;

    op->type = type;
    op->write_mask = 0xFu;
    op->swizzle[0] = 0u;
    op->swizzle[1] = 1u;
    op->swizzle[2] = 2u;
    op->swizzle[3] = 3u;
    op->modifier = DXBC_MOD_NONE;
    op->index_dim = idx_dim;
    op->index0 = 0u;
    op->index1 = 0u;
    op->is_imm = 0u;
    op->imm.c[0] = op->imm.c[1] = op->imm.c[2] = op->imm.c[3] = 0.0f;

    if (num_comp == DXBC_NUMCOMP_4)
    {
        if (sel_mode == DXBC_SEL_MASK)
        {
            op->write_mask = (tok >> 4) & 0xFu;
        }
        else if (sel_mode == DXBC_SEL_SWIZZLE)
        {
            op->swizzle[0] = (BYTE)((tok >> 4) & 3u);
            op->swizzle[1] = (BYTE)((tok >> 6) & 3u);
            op->swizzle[2] = (BYTE)((tok >> 8) & 3u);
            op->swizzle[3] = (BYTE)((tok >> 10) & 3u);
        }
        else if (sel_mode == DXBC_SEL_SELECT1)
        {
            BYTE lane = (BYTE)((tok >> 4) & 3u);
            op->swizzle[0] = op->swizzle[1] = op->swizzle[2] = op->swizzle[3] = lane;
        }
    }

    while (ext)
    {
        if (*cursor >= inst_end)
            return 0;
        UINT etok = dxbc_word(shdr_bytes, (*cursor)++);
        if ((etok & 0x3Fu) == 1u)
            op->modifier = (etok >> 6) & 3u;
        ext = (etok >> 31) & 1u;
    }

    if (type == DXBC_OPERAND_IMM32)
    {
        op->is_imm = 1u;
        if (num_comp == DXBC_NUMCOMP_1)
        {
            if (*cursor >= inst_end)
                return 0;
            float v = dxbc_u2f(dxbc_word(shdr_bytes, (*cursor)++));
            op->imm.c[0] = op->imm.c[1] = op->imm.c[2] = op->imm.c[3] = v;
            return 1;
        }
        if (num_comp == DXBC_NUMCOMP_4)
        {
            if (inst_end - *cursor < 4u)
                return 0;
            for (int k = 0; k < 4; ++k)
                op->imm.c[k] = dxbc_u2f(dxbc_word(shdr_bytes, (*cursor)++));
            return 1;
        }
        return 0;
    }

    if (idx_dim >= 1u)
    {
        UINT rep0 = (tok >> 22) & 7u;
        if (rep0 != 0u)
            return 0;
        if (*cursor >= inst_end)
            return 0;
        op->index0 = dxbc_word(shdr_bytes, (*cursor)++);
    }
    if (idx_dim >= 2u)
    {
        UINT rep1 = (tok >> 25) & 7u;
        if (rep1 != 0u)
            return 0;
        if (*cursor >= inst_end)
            return 0;
        op->index1 = dxbc_word(shdr_bytes, (*cursor)++);
    }
    if (idx_dim >= 3u)
    {
        UINT rep2 = (tok >> 28) & 7u;
        if (rep2 != 0u || *cursor >= inst_end)
            return 0;
        (*cursor)++;
    }
    return 1;
}

/* The operand's register, unswizzled and without its modifier. */
static DXBC_COLD DXBC_MAYBE_UNUSED DxbcVec4 dxbc_read_reg(const DxbcState* st, const DxbcDecodedOp* op)
{
    DxbcVec4 raw = {{0.0f, 0.0f, 0.0f, 0.0f}};
    if (op->is_imm)
    {
        raw = op->imm;
    }
    else if (op->type == DXBC_OPERAND_TEMP)
    {
        if (op->index0 < DXBC_MAX_TEMPS)
            raw = st->r[op->index0];
    }
    else if (op->type == DXBC_OPERAND_INPUT)
    {
        if (op->index0 < DXBC_MAX_INPUTS)
            raw = st->v[op->index0];
    }
    else if (op->type == DXBC_OPERAND_OUTPUT)
    {
        if (op->index0 < DXBC_MAX_OUTPUTS)
            raw = st->o[op->index0];
    }
    else if (op->type == DXBC_OPERAND_CB)
    {
        if (op->index0 < DXBC_MAX_CB_SLOTS)
        {
            const DxbcConstBuf* cb = &st->cb[op->index0];
            UINT cap = cb->vec4_count < DXBC_MAX_CB_VECS ? cb->vec4_count : DXBC_MAX_CB_VECS;
            if (cb->data && op->index1 < cap)
            {
                const float* fv = cb->data + (SIZE_T)op->index1 * 4u;
                raw.c[0] = fv[0];
                raw.c[1] = fv[1];
                raw.c[2] = fv[2];
                raw.c[3] = fv[3];
            }
        }
    }
    return raw;
}

static DXBC_COLD DXBC_MAYBE_UNUSED DxbcVec4 dxbc_read_src(const DxbcState* st, const DxbcDecodedOp* op)
{
    const DxbcVec4 raw = dxbc_read_reg(st, op);
    DxbcVec4 out;
    for (int k = 0; k < 4; ++k)
    {
        float v = raw.c[op->swizzle[k] & 3u];
        if (op->modifier == DXBC_MOD_ABS)
            v = dxbc_fabsf(v);
        else if (op->modifier == DXBC_MOD_NEG)
            v = -v;
        else if (op->modifier == DXBC_MOD_ABSNEG)
            v = -dxbc_fabsf(v);
        out.c[k] = v;
    }
    return out;
}

typedef struct DxbcUVec4
{
    UINT c[4];
} DxbcUVec4;

/* Source of an integer instruction: the same bits, but a modifier means two's
 * complement negate / absolute value instead of touching the float sign bit. */
static DXBC_COLD DXBC_MAYBE_UNUSED DxbcUVec4 dxbc_read_src_int(const DxbcState* st, const DxbcDecodedOp* op)
{
    const DxbcVec4 raw = dxbc_read_reg(st, op);
    DxbcUVec4 out;
    for (int k = 0; k < 4; ++k)
    {
        UINT v = dxbc_f2u(raw.c[op->swizzle[k] & 3u]);
        if ((op->modifier & DXBC_MOD_ABS) != 0u && (v & 0x80000000u) != 0u)
            v = 0u - v;
        if ((op->modifier & DXBC_MOD_NEG) != 0u)
            v = 0u - v;
        out.c[k] = v;
    }
    return out;
}

/* Float to integer as D3D defines it: truncate, clamp to the range, NaN is 0. */
static DXBC_MAYBE_UNUSED inline UINT dxbc_ftoi(float x)
{
    if (x != x)
        return 0u;
    if (x >= 2147483648.0f)
        return 0x7FFFFFFFu;
    if (x <= -2147483648.0f)
        return 0x80000000u;
    return (UINT)(int)x;
}

static DXBC_MAYBE_UNUSED inline UINT dxbc_ftou(float x)
{
    if (!(x > 0.0f))
        return 0u;
    if (x >= 4294967296.0f)
        return 0xFFFFFFFFu;
    return (UINT)x;
}

/* Signed order of two bit patterns, without converting to a signed type. */
static DXBC_MAYBE_UNUSED inline int dxbc_ilt(UINT a, UINT b)
{
    return (a ^ 0x80000000u) < (b ^ 0x80000000u);
}

/* Two-operand integer instructions with one result. Shifts use the low five bits. */
static DXBC_COLD DXBC_MAYBE_UNUSED UINT dxbc_int_op2(UINT op, UINT a, UINT b)
{
    const UINT sh = b & 31u;
    switch (op)
    {
    case DXBC_OP_AND:
        return a & b;
    case DXBC_OP_OR:
        return a | b;
    case DXBC_OP_XOR:
        return a ^ b;
    case DXBC_OP_IADD:
        return a + b;
    case DXBC_OP_IMAX:
        return dxbc_ilt(a, b) ? b : a;
    case DXBC_OP_IMIN:
        return dxbc_ilt(a, b) ? a : b;
    case DXBC_OP_UMAX:
        return a < b ? b : a;
    case DXBC_OP_UMIN:
        return a < b ? a : b;
    case DXBC_OP_IEQ:
        return a == b ? 0xFFFFFFFFu : 0u;
    case DXBC_OP_INE:
        return a != b ? 0xFFFFFFFFu : 0u;
    case DXBC_OP_ILT:
        return dxbc_ilt(a, b) ? 0xFFFFFFFFu : 0u;
    case DXBC_OP_IGE:
        return dxbc_ilt(a, b) ? 0u : 0xFFFFFFFFu;
    case DXBC_OP_ULT:
        return a < b ? 0xFFFFFFFFu : 0u;
    case DXBC_OP_UGE:
        return a >= b ? 0xFFFFFFFFu : 0u;
    case DXBC_OP_ISHL:
        return a << sh;
    case DXBC_OP_USHR:
        return a >> sh;
    default: /* DXBC_OP_ISHR */
        return (a >> sh) | ((a & 0x80000000u) != 0u ? ~(0xFFFFFFFFu >> sh) : 0u);
    }
}

/* imul / umul: high and low half. udiv: quotient and remainder. */
static DXBC_COLD DXBC_MAYBE_UNUSED void dxbc_int_op_pair(UINT op, UINT a, UINT b, UINT* first, UINT* second)
{
    if (op == DXBC_OP_UDIV)
    {
        *first = b ? a / b : 0xFFFFFFFFu;
        *second = b ? a % b : 0xFFFFFFFFu;
        return;
    }
    const unsigned long long p = (unsigned long long)a * b;
    UINT hi = (UINT)(p >> 32);
    if (op == DXBC_OP_IMUL)
    {
        /* Signed high half from the unsigned one. */
        if ((a & 0x80000000u) != 0u)
            hi -= b;
        if ((b & 0x80000000u) != 0u)
            hi -= a;
    }
    *first = hi;
    *second = (UINT)p;
}

static DXBC_COLD DXBC_MAYBE_UNUSED void dxbc_write_dst(DxbcState* st, const DxbcDecodedOp* op, const DxbcVec4* val,
                                                       UINT sat)
{
    if (op->type == DXBC_OPERAND_NULL)
        return;
    DxbcVec4* dst = NULL;
    if (op->type == DXBC_OPERAND_TEMP && op->index0 < DXBC_MAX_TEMPS)
        dst = &st->r[op->index0];
    else if (op->type == DXBC_OPERAND_OUTPUT && op->index0 < DXBC_MAX_OUTPUTS)
        dst = &st->o[op->index0];
    if (!dst)
        return;
    for (int k = 0; k < 4; ++k)
    {
        if ((op->write_mask & (1u << k)) != 0u)
        {
            float v = val->c[k];
            if (sat)
                v = dxbc_clamp01(v);
            dst->c[k] = v;
        }
    }
}

/* Integer results keep their bits; saturate means nothing for them. */
static DXBC_COLD DXBC_MAYBE_UNUSED void dxbc_write_dst_int(DxbcState* st, const DxbcDecodedOp* op, const DxbcUVec4* val)
{
    DxbcVec4 f;
    for (int k = 0; k < 4; ++k)
        f.c[k] = dxbc_u2f(val->c[k]);
    dxbc_write_dst(st, op, &f, 0u);
}

/* Scan forward from `start_pc` (first instruction inside a block) for matching
 * closing opcode(s) at nesting depth 0. Returns word_count if not found. */
static DXBC_COLD DXBC_MAYBE_UNUSED UINT dxbc_find_block_target(const DxbcProgram* prog, UINT start_pc, UINT match_a,
                                                               UINT match_b)
{
    UINT pc = start_pc;
    UINT depth = 0u;
    while (pc < prog->word_count)
    {
        UINT tok = dxbc_word(prog->shdr_bytes, pc);
        UINT op = tok & 0x7FFu;
        UINT len = dxbc_inst_len(prog, pc);
        if (len == 0u)
            return prog->word_count;
        if (depth == 0u && (op == match_a || op == match_b))
            return pc;
        if (op == DXBC_OP_IF || op == DXBC_OP_LOOP)
            ++depth;
        else if (op == DXBC_OP_ENDIF || op == DXBC_OP_ENDLOOP)
        {
            if (depth == 0u)
                return prog->word_count;
            --depth;
        }
        pc += len;
    }
    return prog->word_count;
}

/* ---------------------------------------------------------------- *
 * SM4/SM5 Bytecode Execution Engine                                *
 * ---------------------------------------------------------------- */

static DXBC_COLD DXBC_MAYBE_UNUSED int dxbc_exec(const DxbcProgram* prog, DxbcState* st)
{
    if (!prog || !st || !prog->valid || !prog->shdr_bytes || prog->word_count < 2u)
        return DXBC_EXEC_INVALID;

    st->discarded = 0u;
    st->steps_executed = 0u;

    UINT loop_stack[DXBC_MAX_CF_DEPTH];
    UINT loop_sp = 0u;

    const BYTE* shdr = prog->shdr_bytes;
    UINT pc = 2u;
    while (pc < prog->word_count)
    {
        if (st->steps_executed >= DXBC_MAX_STEPS)
            return DXBC_EXEC_BUDGET_EXCEEDED;
        st->steps_executed++;

        UINT tok = dxbc_word(shdr, pc);
        UINT op = tok & 0x7FFu;
        UINT len = dxbc_inst_len(prog, pc);
        UINT sat = (tok & DXBC_INST_SATURATE) ? 1u : 0u;
        UINT test_nz = (tok & DXBC_INST_TEST_NZ) ? 1u : 0u;
        if (len == 0u)
            return DXBC_EXEC_MALFORMED;

        UINT inst_end = pc + len;
        /* Declarations need nothing here: registers are fixed arrays. customdata
         * is not code. GAP: its immediate constant buffer reads as zero --
         * revisit with operand type 9. */
        if (op == DXBC_OP_CUSTOMDATA || dxbc_is_decl(op))
        {
            pc = inst_end;
            continue;
        }
        UINT cur = pc + 1u;
        UINT ext = (tok & DXBC_INST_EXTENDED) ? 1u : 0u;
        while (ext)
        {
            if (cur >= inst_end)
                return DXBC_EXEC_MALFORMED;
            UINT et = dxbc_word(shdr, cur++);
            ext = (et & DXBC_INST_EXTENDED) ? 1u : 0u;
        }

        switch (op)
        {
        case DXBC_OP_NOP:
        case DXBC_OP_ENDIF:
            pc = inst_end;
            break;

        case DXBC_OP_RET:
            return DXBC_EXEC_OK;

        case DXBC_OP_RETC:
        {
            DxbcDecodedOp cond;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &cond))
                return DXBC_EXEC_MALFORMED;
            const UINT bits = dxbc_read_src_int(st, &cond).c[0];
            if (test_nz ? (bits != 0u) : (bits == 0u))
                return DXBC_EXEC_OK;
            pc = inst_end;
            break;
        }

        case DXBC_OP_NOT:
        case DXBC_OP_INEG:
        case DXBC_OP_FTOI:
        case DXBC_OP_FTOU:
        {
            DxbcDecodedOp dst, s0;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0))
                return DXBC_EXEC_MALFORMED;
            const DxbcUVec4 a = dxbc_read_src_int(st, &s0);
            const DxbcVec4 f = dxbc_read_src(st, &s0);
            DxbcUVec4 res;
            for (int k = 0; k < 4; ++k)
            {
                if (op == DXBC_OP_NOT)
                    res.c[k] = ~a.c[k];
                else if (op == DXBC_OP_INEG)
                    res.c[k] = 0u - a.c[k];
                else
                    res.c[k] = (op == DXBC_OP_FTOI) ? dxbc_ftoi(f.c[k]) : dxbc_ftou(f.c[k]);
            }
            dxbc_write_dst_int(st, &dst, &res);
            pc = inst_end;
            break;
        }

        case DXBC_OP_ITOF:
        case DXBC_OP_UTOF:
        {
            DxbcDecodedOp dst, s0;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0))
                return DXBC_EXEC_MALFORMED;
            const DxbcUVec4 a = dxbc_read_src_int(st, &s0);
            DxbcVec4 res;
            for (int k = 0; k < 4; ++k)
                res.c[k] = (op == DXBC_OP_ITOF) ? (float)(int)a.c[k] : (float)a.c[k];
            dxbc_write_dst(st, &dst, &res, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_AND:
        case DXBC_OP_OR:
        case DXBC_OP_XOR:
        case DXBC_OP_IADD:
        case DXBC_OP_IMAX:
        case DXBC_OP_IMIN:
        case DXBC_OP_UMAX:
        case DXBC_OP_UMIN:
        case DXBC_OP_IEQ:
        case DXBC_OP_INE:
        case DXBC_OP_ILT:
        case DXBC_OP_IGE:
        case DXBC_OP_ULT:
        case DXBC_OP_UGE:
        case DXBC_OP_ISHL:
        case DXBC_OP_ISHR:
        case DXBC_OP_USHR:
        {
            DxbcDecodedOp dst, s0, s1;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &s1))
                return DXBC_EXEC_MALFORMED;
            const DxbcUVec4 a = dxbc_read_src_int(st, &s0);
            const DxbcUVec4 b = dxbc_read_src_int(st, &s1);
            DxbcUVec4 res;
            for (int k = 0; k < 4; ++k)
                res.c[k] = dxbc_int_op2(op, a.c[k], b.c[k]);
            dxbc_write_dst_int(st, &dst, &res);
            pc = inst_end;
            break;
        }

        case DXBC_OP_IMAD:
        case DXBC_OP_UMAD:
        {
            DxbcDecodedOp dst, s0, s1, s2;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &s1) || !dxbc_decode_operand(shdr, &cur, inst_end, &s2))
                return DXBC_EXEC_MALFORMED;
            const DxbcUVec4 a = dxbc_read_src_int(st, &s0);
            const DxbcUVec4 b = dxbc_read_src_int(st, &s1);
            const DxbcUVec4 c = dxbc_read_src_int(st, &s2);
            DxbcUVec4 res;
            for (int k = 0; k < 4; ++k)
                res.c[k] = a.c[k] * b.c[k] + c.c[k]; /* the low half has no sign */
            dxbc_write_dst_int(st, &dst, &res);
            pc = inst_end;
            break;
        }

        case DXBC_OP_IMUL:
        case DXBC_OP_UMUL:
        case DXBC_OP_UDIV:
        {
            DxbcDecodedOp dst0, dst1, s0, s1;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &dst1) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &s1))
                return DXBC_EXEC_MALFORMED;
            const DxbcUVec4 a = dxbc_read_src_int(st, &s0);
            const DxbcUVec4 b = dxbc_read_src_int(st, &s1);
            DxbcUVec4 r0, r1;
            for (int k = 0; k < 4; ++k)
                dxbc_int_op_pair(op, a.c[k], b.c[k], &r0.c[k], &r1.c[k]);
            dxbc_write_dst_int(st, &dst0, &r0);
            dxbc_write_dst_int(st, &dst1, &r1);
            pc = inst_end;
            break;
        }

        case DXBC_OP_DERIV_RTX:
        case DXBC_OP_DERIV_RTY:
        case DXBC_OP_DERIV_RTX_COARSE:
        case DXBC_OP_DERIV_RTX_COARSE + 1u:
        case DXBC_OP_DERIV_RTX_COARSE + 2u:
        case DXBC_OP_DERIV_RTY_FINE:
        {
            /* GAP: pixels run one at a time, so there is no neighbour to subtract
             * and every derivative is 0 -- revisit with 2x2 quad execution. */
            DxbcDecodedOp dst;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst))
                return DXBC_EXEC_MALFORMED;
            const DxbcVec4 none = {{0.0f, 0.0f, 0.0f, 0.0f}};
            dxbc_write_dst(st, &dst, &none, 0u);
            pc = inst_end;
            break;
        }

        case DXBC_OP_MOV:
        {
            DxbcDecodedOp dst, s0;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 v0 = dxbc_read_src(st, &s0);
            dxbc_write_dst(st, &dst, &v0, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_ADD:
        case DXBC_OP_MUL:
        case DXBC_OP_DIV:
        case DXBC_OP_MIN:
        case DXBC_OP_MAX:
        case DXBC_OP_LT:
        case DXBC_OP_GE:
        case DXBC_OP_EQ:
        case DXBC_OP_NE:
        {
            DxbcDecodedOp dst, s0, s1;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &s1))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 a = dxbc_read_src(st, &s0);
            DxbcVec4 b = dxbc_read_src(st, &s1);
            DxbcVec4 res;
            for (int k = 0; k < 4; ++k)
            {
                float av = a.c[k];
                float bv = b.c[k];
                if (op == DXBC_OP_ADD)
                    res.c[k] = dxbc_finite_or_zero(av + bv);
                else if (op == DXBC_OP_MUL)
                    res.c[k] = dxbc_finite_or_zero(av * bv);
                else if (op == DXBC_OP_DIV)
                    res.c[k] =
                        (!dxbc_isfinite(av) || !dxbc_isfinite(bv) || bv == 0.0f) ? 0.0f : dxbc_finite_or_zero(av / bv);
                else if (op == DXBC_OP_MIN)
                    res.c[k] = (av < bv) ? av : bv;
                else if (op == DXBC_OP_MAX)
                    res.c[k] = (av > bv) ? av : bv;
                else
                {
                    int cmp = 0;
                    if (op == DXBC_OP_LT)
                        cmp = (av < bv);
                    else if (op == DXBC_OP_GE)
                        cmp = (av >= bv);
                    else if (op == DXBC_OP_EQ)
                        cmp = (av == bv);
                    else
                        cmp = (av != bv);
                    res.c[k] = dxbc_u2f(cmp ? 0xFFFFFFFFu : 0u);
                }
            }
            dxbc_write_dst(st, &dst, &res, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_MAD:
        case DXBC_OP_MOVC:
        {
            DxbcDecodedOp dst, s0, s1, s2;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &s1) || !dxbc_decode_operand(shdr, &cur, inst_end, &s2))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 a = dxbc_read_src(st, &s0);
            DxbcVec4 b = dxbc_read_src(st, &s1);
            DxbcVec4 c = dxbc_read_src(st, &s2);
            DxbcVec4 res;
            for (int k = 0; k < 4; ++k)
            {
                if (op == DXBC_OP_MAD)
                    res.c[k] = dxbc_finite_or_zero(a.c[k] * b.c[k] + c.c[k]);
                else
                    res.c[k] = (dxbc_f2u(a.c[k]) != 0u) ? b.c[k] : c.c[k];
            }
            dxbc_write_dst(st, &dst, &res, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_DP2:
        case DXBC_OP_DP3:
        case DXBC_OP_DP4:
        {
            DxbcDecodedOp dst, s0, s1;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &s1))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 a = dxbc_read_src(st, &s0);
            DxbcVec4 b = dxbc_read_src(st, &s1);
            int comps = (op == DXBC_OP_DP2) ? 2 : ((op == DXBC_OP_DP3) ? 3 : 4);
            float sum = 0.0f;
            for (int k = 0; k < comps; ++k)
                sum += a.c[k] * b.c[k];
            sum = dxbc_finite_or_zero(sum);
            DxbcVec4 res = {{sum, sum, sum, sum}};
            dxbc_write_dst(st, &dst, &res, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_SQRT:
        case DXBC_OP_RSQ:
        case DXBC_OP_RCP:
        case DXBC_OP_FRC:
        case DXBC_OP_ROUND_NI:
        case DXBC_OP_ROUND_PI:
        case DXBC_OP_ROUND_Z:
        case DXBC_OP_ROUND_NE:
        case DXBC_OP_LOG:
        case DXBC_OP_EXP:
        {
            DxbcDecodedOp dst, s0;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 a = dxbc_read_src(st, &s0);
            DxbcVec4 res;
            for (int k = 0; k < 4; ++k)
            {
                float av = a.c[k];
                if (op == DXBC_OP_SQRT)
                    res.c[k] = dxbc_sqrtf(av);
                else if (op == DXBC_OP_RSQ)
                    res.c[k] = dxbc_rsqf(av);
                else if (op == DXBC_OP_RCP)
                    res.c[k] = (!dxbc_isfinite(av) || av == 0.0f) ? 0.0f : dxbc_finite_or_zero(1.0f / av);
                else if (op == DXBC_OP_FRC)
                    res.c[k] = av - dxbc_floorf(av);
                else if (op == DXBC_OP_ROUND_NI)
                    res.c[k] = dxbc_floorf(av);
                else if (op == DXBC_OP_ROUND_PI)
                    res.c[k] = dxbc_ceilf(av);
                else if (op == DXBC_OP_ROUND_Z)
                    res.c[k] = dxbc_truncf(av);
                else if (op == DXBC_OP_ROUND_NE)
                    res.c[k] = dxbc_round_nef(av);
                else if (op == DXBC_OP_LOG)
                    res.c[k] = dxbc_log2f(dxbc_fabsf(av));
                else
                    res.c[k] = dxbc_exp2f(av);
            }
            dxbc_write_dst(st, &dst, &res, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_SINCOS:
        {
            DxbcDecodedOp dst_s, dst_c, s0;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst_s) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &dst_c) || !dxbc_decode_operand(shdr, &cur, inst_end, &s0))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 a = dxbc_read_src(st, &s0);
            DxbcVec4 vs, vc;
            for (int k = 0; k < 4; ++k)
                dxbc_sincosf(a.c[k], &vs.c[k], &vc.c[k]);
            dxbc_write_dst(st, &dst_s, &vs, sat);
            dxbc_write_dst(st, &dst_c, &vc, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_SAMPLE:
        case DXBC_OP_SAMPLE_B: /* only the top level exists, so the bias picks nothing */
        case DXBC_OP_SAMPLE_L:
        {
            DxbcDecodedOp dst, addr, res_op, samp_op, lod_op;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &dst) || !dxbc_decode_operand(shdr, &cur, inst_end, &addr) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &res_op) ||
                !dxbc_decode_operand(shdr, &cur, inst_end, &samp_op))
                return DXBC_EXEC_MALFORMED;
            if (op == DXBC_OP_SAMPLE_L && !dxbc_decode_operand(shdr, &cur, inst_end, &lod_op))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 uv = dxbc_read_src(st, &addr);
            const DxbcTexture2D* tex = (res_op.index0 < DXBC_MAX_TEXTURES) ? &st->tex[res_op.index0] : NULL;
            const DxbcSampler* samp = (samp_op.index0 < DXBC_MAX_SAMPLERS) ? &st->samp[samp_op.index0] : NULL;
            DxbcVec4 sampled;
            if (op == DXBC_OP_SAMPLE_L)
            {
                DxbcVec4 lod_v = dxbc_read_src(st, &lod_op);
                sampled = dxbc_sample_2d_lod(tex, samp, uv.c[0], uv.c[1], lod_v.c[0]);
            }
            else
            {
                sampled = dxbc_sample_2d(tex, samp, uv.c[0], uv.c[1]);
            }
            DxbcVec4 swz;
            for (int k = 0; k < 4; ++k)
                swz.c[k] = sampled.c[res_op.swizzle[k] & 3u];
            dxbc_write_dst(st, &dst, &swz, sat);
            pc = inst_end;
            break;
        }

        case DXBC_OP_DISCARD:
        {
            DxbcDecodedOp cond;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &cond))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 v = dxbc_read_src(st, &cond);
            UINT bits = dxbc_f2u(v.c[0]);
            int take = test_nz ? (bits != 0u) : (bits == 0u);
            if (take)
            {
                st->discarded = 1u;
                return DXBC_EXEC_OK;
            }
            pc = inst_end;
            break;
        }

        case DXBC_OP_IF:
        {
            DxbcDecodedOp cond;
            if (!dxbc_decode_operand(shdr, &cur, inst_end, &cond))
                return DXBC_EXEC_MALFORMED;
            DxbcVec4 v = dxbc_read_src(st, &cond);
            UINT bits = dxbc_f2u(v.c[0]);
            int take = test_nz ? (bits != 0u) : (bits == 0u);
            if (take)
            {
                pc = inst_end;
            }
            else
            {
                UINT tgt = dxbc_find_block_target(prog, inst_end, DXBC_OP_ELSE, DXBC_OP_ENDIF);
                if (tgt >= prog->word_count)
                    return DXBC_EXEC_MALFORMED;
                UINT tlen = (dxbc_word(shdr, tgt) >> 24) & 0x7Fu;
                if (tlen == 0u || tlen > prog->word_count - tgt)
                    return DXBC_EXEC_MALFORMED;
                pc = tgt + tlen;
            }
            break;
        }

        case DXBC_OP_ELSE:
        {
            UINT tgt = dxbc_find_block_target(prog, inst_end, DXBC_OP_ENDIF, DXBC_OP_ENDIF);
            if (tgt >= prog->word_count)
                return DXBC_EXEC_MALFORMED;
            UINT tlen = (dxbc_word(shdr, tgt) >> 24) & 0x7Fu;
            if (tlen == 0u || tlen > prog->word_count - tgt)
                return DXBC_EXEC_MALFORMED;
            pc = tgt + tlen;
            break;
        }

        case DXBC_OP_LOOP:
        {
            if (loop_sp >= DXBC_MAX_CF_DEPTH)
                return DXBC_EXEC_MALFORMED;
            loop_stack[loop_sp++] = inst_end;
            pc = inst_end;
            break;
        }

        case DXBC_OP_ENDLOOP:
        {
            if (loop_sp == 0u)
                return DXBC_EXEC_MALFORMED;
            pc = loop_stack[loop_sp - 1u];
            break;
        }

        case DXBC_OP_BREAK:
        case DXBC_OP_BREAKC:
        {
            int take = 1;
            if (op == DXBC_OP_BREAKC)
            {
                DxbcDecodedOp cond;
                if (!dxbc_decode_operand(shdr, &cur, inst_end, &cond))
                    return DXBC_EXEC_MALFORMED;
                DxbcVec4 v = dxbc_read_src(st, &cond);
                UINT bits = dxbc_f2u(v.c[0]);
                take = test_nz ? (bits != 0u) : (bits == 0u);
            }
            if (!take)
            {
                pc = inst_end;
            }
            else
            {
                if (loop_sp == 0u)
                    return DXBC_EXEC_MALFORMED;
                UINT loop_body = loop_stack[loop_sp - 1u];
                UINT end_lp = dxbc_find_block_target(prog, loop_body, DXBC_OP_ENDLOOP, DXBC_OP_ENDLOOP);
                if (end_lp >= prog->word_count)
                    return DXBC_EXEC_MALFORMED;
                UINT elen = (dxbc_word(shdr, end_lp) >> 24) & 0x7Fu;
                if (elen == 0u || elen > prog->word_count - end_lp)
                    return DXBC_EXEC_MALFORMED;
                --loop_sp;
                pc = end_lp + elen;
            }
            break;
        }

        case DXBC_OP_CONTINUE:
        case DXBC_OP_CONTINUEC:
        {
            int take = 1;
            if (op == DXBC_OP_CONTINUEC)
            {
                DxbcDecodedOp cond;
                if (!dxbc_decode_operand(shdr, &cur, inst_end, &cond))
                    return DXBC_EXEC_MALFORMED;
                DxbcVec4 v = dxbc_read_src(st, &cond);
                UINT bits = dxbc_f2u(v.c[0]);
                take = test_nz ? (bits != 0u) : (bits == 0u);
            }
            if (!take)
            {
                pc = inst_end;
            }
            else
            {
                if (loop_sp == 0u)
                    return DXBC_EXEC_MALFORMED;
                pc = loop_stack[loop_sp - 1u];
            }
            break;
        }

        default:
            /* Skipped; dxbc_decode noted it in unsupported_op. Keep the cases
             * above and dxbc_op_supported the same. */
            pc = inst_end;
            break;
        }
    }
    return DXBC_EXEC_OK;
}

#endif /* DUETOS_DX_DXBC_VM_H */
