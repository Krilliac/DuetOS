/*
 * userland/libs/common/duet_gl_pixels.h
 *
 * Client pixel layouts for the two opengl32.dll builds (x64 and i386): which
 * bytes a (format, type) pair names, and how one texel goes to and from the
 * 0xAARRGGBB surfaces both software rasterisers keep. glReadPixels, glTexImage2D
 * and glTexSubImage2D all size their rows from DuetGlTexelLayout, so an upload
 * and a readback can never disagree about the caller's buffer.
 *
 * Freestanding C, no 64-bit division (the i386 DLL links no compiler runtime).
 * Pure functions on caller memory; no state.
 */
#ifndef DUETOS_COMMON_DUET_GL_PIXELS_H
#define DUETOS_COMMON_DUET_GL_PIXELS_H

#define DUET_GL_NO_ERROR 0u
#define DUET_GL_INVALID_ENUM 0x0500u
#define DUET_GL_INVALID_OPERATION 0x0502u

/* Where a component goes. LUM is R + G + B on readback and all three colours on
 * upload; DEPTH only exists on readback. */
enum
{
    DUET_GL_CH_R = 0,
    DUET_GL_CH_G,
    DUET_GL_CH_B,
    DUET_GL_CH_A,
    DUET_GL_CH_LUM,
    DUET_GL_CH_DEPTH,
};

typedef struct DuetGlLayout
{
    unsigned int type;       /* GL component or packed type */
    unsigned int texel_size; /* bytes per texel, 1..16 */
    unsigned int comps;      /* 1..4 */
    unsigned char chan[4];   /* DUET_GL_CH_* in memory (or bit) order */
    unsigned char packed;    /* one integer holds every component */
    unsigned char reversed;  /* packed: first component in the low bits */
    unsigned char bits[4];   /* packed: width of each component */
} DuetGlLayout;

/* Bytes of one component of a non-packed type; 0 = unknown type. */
static unsigned int DuetGlTypeSize(unsigned int type)
{
    switch (type)
    {
    case 0x1400u: /* GL_BYTE */
    case 0x1401u: /* GL_UNSIGNED_BYTE */
        return 1u;
    case 0x1402u: /* GL_SHORT */
    case 0x1403u: /* GL_UNSIGNED_SHORT */
        return 2u;
    case 0x1404u: /* GL_INT */
    case 0x1405u: /* GL_UNSIGNED_INT */
    case 0x1406u: /* GL_FLOAT */
        return 4u;
    default:
        return 0u;
    }
}

/* Fill `out` for a (format, type) pair. Returns DUET_GL_NO_ERROR, or the GL
 * error to raise; the caller must not touch pixel memory in that case.
 * GAP: GL_HALF_FLOAT, GL_BITMAP, integer (GL_*_INTEGER) and stencil formats are
 * refused with GL_INVALID_ENUM -- revisit with a program that uses them. */
static unsigned int DuetGlPixelLayout(unsigned int format, unsigned int type, DuetGlLayout* out)
{
    static const struct
    {
        unsigned short format;
        unsigned char comps;
        unsigned char chan[4];
    } kFormats[] = {
        {0x1902u, 1, {DUET_GL_CH_DEPTH, 0, 0, 0}},                              /* GL_DEPTH_COMPONENT */
        {0x1903u, 1, {DUET_GL_CH_R, 0, 0, 0}},                                  /* GL_RED */
        {0x1904u, 1, {DUET_GL_CH_G, 0, 0, 0}},                                  /* GL_GREEN */
        {0x1905u, 1, {DUET_GL_CH_B, 0, 0, 0}},                                  /* GL_BLUE */
        {0x1906u, 1, {DUET_GL_CH_A, 0, 0, 0}},                                  /* GL_ALPHA */
        {0x1907u, 3, {DUET_GL_CH_R, DUET_GL_CH_G, DUET_GL_CH_B, 0}},            /* GL_RGB */
        {0x1908u, 4, {DUET_GL_CH_R, DUET_GL_CH_G, DUET_GL_CH_B, DUET_GL_CH_A}}, /* GL_RGBA */
        {0x1909u, 1, {DUET_GL_CH_LUM, 0, 0, 0}},                                /* GL_LUMINANCE */
        {0x190Au, 2, {DUET_GL_CH_LUM, DUET_GL_CH_A, 0, 0}},                     /* GL_LUMINANCE_ALPHA */
        {0x80E0u, 3, {DUET_GL_CH_B, DUET_GL_CH_G, DUET_GL_CH_R, 0}},            /* GL_BGR */
        {0x80E1u, 4, {DUET_GL_CH_B, DUET_GL_CH_G, DUET_GL_CH_R, DUET_GL_CH_A}}, /* GL_BGRA */
        {0x8227u, 2, {DUET_GL_CH_R, DUET_GL_CH_G, 0, 0}},                       /* GL_RG */
    };
    static const struct
    {
        unsigned short type;
        unsigned char size;
        unsigned char reversed;
        unsigned char comps;
        unsigned char bits[4];
    } kPacked[] = {
        {0x8032u, 1, 0, 3, {3, 3, 2, 0}},    /* GL_UNSIGNED_BYTE_3_3_2 */
        {0x8362u, 1, 1, 3, {3, 3, 2, 0}},    /* GL_UNSIGNED_BYTE_2_3_3_REV */
        {0x8363u, 2, 0, 3, {5, 6, 5, 0}},    /* GL_UNSIGNED_SHORT_5_6_5 */
        {0x8364u, 2, 1, 3, {5, 6, 5, 0}},    /* GL_UNSIGNED_SHORT_5_6_5_REV */
        {0x8033u, 2, 0, 4, {4, 4, 4, 4}},    /* GL_UNSIGNED_SHORT_4_4_4_4 */
        {0x8365u, 2, 1, 4, {4, 4, 4, 4}},    /* GL_UNSIGNED_SHORT_4_4_4_4_REV */
        {0x8034u, 2, 0, 4, {5, 5, 5, 1}},    /* GL_UNSIGNED_SHORT_5_5_5_1 */
        {0x8366u, 2, 1, 4, {5, 5, 5, 1}},    /* GL_UNSIGNED_SHORT_1_5_5_5_REV */
        {0x8035u, 4, 0, 4, {8, 8, 8, 8}},    /* GL_UNSIGNED_INT_8_8_8_8 */
        {0x8367u, 4, 1, 4, {8, 8, 8, 8}},    /* GL_UNSIGNED_INT_8_8_8_8_REV */
        {0x8036u, 4, 0, 4, {10, 10, 10, 2}}, /* GL_UNSIGNED_INT_10_10_10_2 */
        {0x8368u, 4, 1, 4, {10, 10, 10, 2}}, /* GL_UNSIGNED_INT_2_10_10_10_REV */
    };
    unsigned int f = 0u;
    while (f < sizeof(kFormats) / sizeof(kFormats[0]) && kFormats[f].format != format)
        ++f;
    if (f == sizeof(kFormats) / sizeof(kFormats[0]))
        return DUET_GL_INVALID_ENUM;
    out->type = type;
    out->comps = kFormats[f].comps;
    out->packed = 0u;
    out->reversed = 0u;
    for (unsigned int i = 0u; i < 4u; ++i)
    {
        out->chan[i] = kFormats[f].chan[i];
        out->bits[i] = 0u;
    }
    const unsigned int comp_size = DuetGlTypeSize(type);
    if (comp_size != 0u)
    {
        out->texel_size = comp_size * out->comps;
        return DUET_GL_NO_ERROR;
    }
    for (unsigned int p = 0u; p < sizeof(kPacked) / sizeof(kPacked[0]); ++p)
    {
        if (kPacked[p].type != type)
            continue;
        /* Three-field types go with GL_RGB only, four-field ones with the two
         * four-component formats. */
        if (kPacked[p].comps != out->comps || format == 0x80E0u)
            return DUET_GL_INVALID_OPERATION;
        out->texel_size = kPacked[p].size;
        out->packed = 1u;
        out->reversed = kPacked[p].reversed;
        for (unsigned int i = 0u; i < 4u; ++i)
            out->bits[i] = kPacked[p].bits[i];
        return DUET_GL_NO_ERROR;
    }
    return DUET_GL_INVALID_ENUM;
}

/* Little-endian loads and stores of 1, 2 or 4 bytes at any alignment. */
static unsigned int DuetGlLoad(const unsigned char* p, unsigned int size)
{
    unsigned int v = p[0];
    if (size >= 2u)
        v |= (unsigned int)p[1] << 8;
    if (size == 4u)
        v |= ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
    return v;
}

static void DuetGlStore(unsigned char* p, unsigned int size, unsigned int v)
{
    p[0] = (unsigned char)v;
    if (size >= 2u)
        p[1] = (unsigned char)(v >> 8);
    if (size == 4u)
    {
        p[2] = (unsigned char)(v >> 16);
        p[3] = (unsigned char)(v >> 24);
    }
}

typedef union DuetGlFloatBits
{
    float f;
    unsigned int u;
} DuetGlFloatBits;

/* 0..1 (NaN counts as 0) to 0..max, rounded. max <= 65535. */
static unsigned int DuetGlUnitToInt(float x, unsigned int max)
{
    if (!(x > 0.0f))
        return 0u;
    if (x >= 1.0f)
        return max;
    return (unsigned int)(int)(x * (float)(int)max + 0.5f);
}

/* One component of a non-packed type, as 0..255. Signed types clamp below 0. */
static unsigned int DuetGlLoadComp(const unsigned char* p, unsigned int type)
{
    if (type == 0x1401u) /* GL_UNSIGNED_BYTE, by far the common case */
        return p[0];
    const unsigned int size = DuetGlTypeSize(type);
    const unsigned int v = DuetGlLoad(p, size);
    switch (type)
    {
    case 0x1403u:
        return (v * 255u + 32767u) / 65535u;
    case 0x1405u:
        return v >> 24;
    case 0x1406u:
    {
        DuetGlFloatBits b;
        b.u = v;
        return DuetGlUnitToInt(b.f, 255u);
    }
    default: /* GL_BYTE, GL_SHORT, GL_INT */
    {
        const unsigned int sign = 1u << (size * 8u - 1u);
        if ((v & sign) != 0u)
            return 0u;
        /* Top seven value bits, widened to eight. */
        const unsigned int top = v >> (size * 8u - 8u);
        return (top << 1) | (top >> 6);
    }
    }
}

/* Store a 16-bit unorm as one component of a non-packed type. */
static void DuetGlStoreComp(unsigned char* p, unsigned int type, unsigned int v16)
{
    switch (type)
    {
    case 0x1401u:
        p[0] = (unsigned char)(v16 >> 8);
        return;
    case 0x1403u:
        DuetGlStore(p, 2u, v16);
        return;
    case 0x1405u:
        DuetGlStore(p, 4u, v16 * 65537u);
        return;
    case 0x1406u:
    {
        DuetGlFloatBits b;
        b.f = (float)(int)v16 / 65535.0f;
        DuetGlStore(p, 4u, b.u);
        return;
    }
    case 0x1400u:
        p[0] = (unsigned char)(v16 >> 9);
        return;
    case 0x1402u:
        DuetGlStore(p, 2u, v16 >> 1);
        return;
    default: /* GL_INT */
        DuetGlStore(p, 4u, (v16 * 65537u) >> 1);
        return;
    }
}

/* Read one client texel as 0xAARRGGBB. Never called for a depth layout. */
static unsigned int DuetGlLoadTexel(const unsigned char* p, const DuetGlLayout* l)
{
    unsigned int c[4] = {0u, 0u, 0u, 255u};
    const unsigned int word = l->packed ? DuetGlLoad(p, l->texel_size) : 0u;
    unsigned int shift = l->reversed ? 0u : l->texel_size * 8u;
    const unsigned int step = l->packed ? 0u : l->texel_size / l->comps;
    for (unsigned int i = 0u; i < l->comps; ++i)
    {
        unsigned int v;
        if (l->packed)
        {
            const unsigned int max = (1u << l->bits[i]) - 1u;
            if (!l->reversed)
                shift -= l->bits[i];
            v = (((word >> shift) & max) * 255u + max / 2u) / max;
            if (l->reversed)
                shift += l->bits[i];
        }
        else
            v = DuetGlLoadComp(p + i * step, l->type);
        /* A one- or two-channel texture is grey in both rasterisers, which have
         * no per-format swizzle: red stands for all three colours. */
        if (l->chan[i] == DUET_GL_CH_LUM || (l->comps <= 2u && l->chan[i] == DUET_GL_CH_R))
            c[0] = c[1] = c[2] = v;
        else if (l->comps == 2u && l->chan[i] == DUET_GL_CH_G)
            c[3] = v;
        else
            c[l->chan[i] & 3u] = v;
    }
    /* GL_ALPHA leaves the colour white so that modulating keeps the vertex colour. */
    if (l->comps == 1u && l->chan[0] == DUET_GL_CH_A)
        c[0] = c[1] = c[2] = 255u;
    return (c[3] << 24) | (c[0] << 16) | (c[1] << 8) | c[2];
}

/* Write one framebuffer pixel (0xAARRGGBB plus its depth) as a client texel. */
static void DuetGlStoreTexel(unsigned char* p, const DuetGlLayout* l, unsigned int argb, float depth)
{
    const unsigned int c[4] = {(argb >> 16) & 0xFFu, (argb >> 8) & 0xFFu, argb & 0xFFu, argb >> 24};
    unsigned int word = 0u;
    unsigned int shift = l->reversed ? 0u : l->texel_size * 8u;
    const unsigned int step = l->packed ? 0u : l->texel_size / l->comps;
    for (unsigned int i = 0u; i < l->comps; ++i)
    {
        unsigned int v;
        if (l->chan[i] == DUET_GL_CH_LUM)
        {
            v = c[0] + c[1] + c[2];
            if (v > 255u)
                v = 255u;
        }
        else
            v = c[l->chan[i] & 3u];
        if (l->packed)
        {
            const unsigned int max = (1u << l->bits[i]) - 1u;
            if (!l->reversed)
                shift -= l->bits[i];
            word |= ((v * max + 127u) / 255u) << shift;
            if (l->reversed)
                shift += l->bits[i];
        }
        else if (l->chan[i] == DUET_GL_CH_DEPTH)
            DuetGlStoreComp(p, l->type, DuetGlUnitToInt(depth, 65535u));
        else
            DuetGlStoreComp(p + i * step, l->type, v * 257u);
    }
    if (l->packed)
        DuetGlStore(p, l->texel_size, word);
}

/* A texture as the OpenGL 1.1 queries see it. */
typedef struct
{
    int width;
    int height;
    const unsigned int* texels; /* 0xAARRGGBB, bottom row first; null: none */
    unsigned int min_filter;
    unsigned int mag_filter;
    unsigned int wrap_s;
    unsigned int wrap_t;
} DuetGlTextureView;

#endif /* DUETOS_COMMON_DUET_GL_PIXELS_H */
