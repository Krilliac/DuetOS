/*
 * userland/libs/dx_vertex_input.h
 *
 * Input-assembler element fetch: one vertex-buffer element in a DXGI format to
 * the four 32-bit components a shader register holds. Float, UNORM and SNORM
 * formats arrive as floats, UINT and SINT formats as integer bits.
 */

#ifndef DUETOS_DX_VERTEX_INPUT_H
#define DUETOS_DX_VERTEX_INPUT_H

#include "dx_dxbc_vm.h"

/* Number class of a component. */
#define DXVI_FLOAT 0u
#define DXVI_UNORM 1u
#define DXVI_SNORM 2u
#define DXVI_UINT 3u
#define DXVI_SINT 4u

typedef struct DxviFormat
{
    BYTE format; /* DXGI_FORMAT */
    BYTE comps;
    BYTE bytes; /* per component; 0 = packed into one 32-bit word */
    BYTE type;
} DxviFormat;

/* The layout of a vertex element format, or NULL when D3D has no such one. */
static DXBC_COLD DXBC_MAYBE_UNUSED const DxviFormat* dxvi_format(UINT format)
{
    static const DxviFormat kFormats[] = {
        {2, 4, 4, DXVI_FLOAT},  {3, 4, 4, DXVI_UINT},   {4, 4, 4, DXVI_SINT},   {6, 3, 4, DXVI_FLOAT},
        {7, 3, 4, DXVI_UINT},   {8, 3, 4, DXVI_SINT},   {10, 4, 2, DXVI_FLOAT}, {11, 4, 2, DXVI_UNORM},
        {12, 4, 2, DXVI_UINT},  {13, 4, 2, DXVI_SNORM}, {14, 4, 2, DXVI_SINT},  {16, 2, 4, DXVI_FLOAT},
        {17, 2, 4, DXVI_UINT},  {18, 2, 4, DXVI_SINT},  {24, 4, 0, DXVI_UNORM}, {25, 4, 0, DXVI_UINT},
        {26, 3, 0, DXVI_FLOAT}, {28, 4, 1, DXVI_UNORM}, {29, 4, 1, DXVI_UNORM}, {30, 4, 1, DXVI_UINT},
        {31, 4, 1, DXVI_SNORM}, {32, 4, 1, DXVI_SINT},  {34, 2, 2, DXVI_FLOAT}, {35, 2, 2, DXVI_UNORM},
        {36, 2, 2, DXVI_UINT},  {37, 2, 2, DXVI_SNORM}, {38, 2, 2, DXVI_SINT},  {41, 1, 4, DXVI_FLOAT},
        {42, 1, 4, DXVI_UINT},  {43, 1, 4, DXVI_SINT},  {49, 2, 1, DXVI_UNORM}, {50, 2, 1, DXVI_UINT},
        {51, 2, 1, DXVI_SNORM}, {52, 2, 1, DXVI_SINT},  {54, 1, 2, DXVI_FLOAT}, {56, 1, 2, DXVI_UNORM},
        {57, 1, 2, DXVI_UINT},  {58, 1, 2, DXVI_SNORM}, {59, 1, 2, DXVI_SINT},  {61, 1, 1, DXVI_UNORM},
        {62, 1, 1, DXVI_UINT},  {63, 1, 1, DXVI_SNORM}, {64, 1, 1, DXVI_SINT},  {87, 4, 1, DXVI_UNORM},
        {88, 4, 1, DXVI_UNORM},
    };
    for (UINT i = 0u; i < (UINT)(sizeof(kFormats) / sizeof(kFormats[0])); ++i)
    {
        if (kFormats[i].format == format)
            return &kFormats[i];
    }
    return NULL;
}

static DXBC_MAYBE_UNUSED inline UINT dxvi_format_bytes(const DxviFormat* f)
{
    return f->bytes ? (UINT)f->comps * f->bytes : 4u;
}

/* A float with a 5-bit exponent and `mant` mantissa bits, without its sign: the
 * two halves of a half, and the channels of R11G11B10_FLOAT. */
static DXBC_COLD DXBC_MAYBE_UNUSED float dxvi_small_float(UINT v, UINT mant)
{
    const UINT exp = v >> mant;
    const UINT frac = v & ((1u << mant) - 1u);
    if (exp == 0u)
        return (float)frac / (float)(1u << mant) * (1.0f / 16384.0f); /* 2^-14 */
    return dxbc_u2f(((exp == 31u ? 255u : exp + 112u) << 23) | (frac << (23u - mant)));
}

/* `raw` holds `bits` significant bits. */
static DXBC_COLD DXBC_MAYBE_UNUSED float dxvi_component(UINT raw, UINT bits, UINT type)
{
    const UINT max = bits == 32u ? 0xFFFFFFFFu : (1u << bits) - 1u;
    const UINT sign = 1u << (bits - 1u);
    if (type == DXVI_UINT)
        return dxbc_u2f(raw);
    if (type == DXVI_SINT)
        return dxbc_u2f((raw & sign) != 0u ? (raw | ~max) : raw);
    if (type == DXVI_UNORM)
        return (float)raw / (float)max;
    if (type == DXVI_SNORM)
    {
        /* Both most negative codes are -1. */
        const float v = (float)((raw & sign) != 0u ? (int)(raw | ~max) : (int)raw) / (float)(sign - 1u);
        return v < -1.0f ? -1.0f : v;
    }
    if (bits == 32u)
        return dxbc_u2f(raw);
    const float v = dxvi_small_float(raw & (sign - 1u), 10u);
    return (raw & sign) != 0u ? -v : v;
}

/* Read the element at `p`; NULL reads as zeros, which is what D3D gives for a
 * fetch outside the vertex buffer. Components the format lacks are 0, 0, 0, 1. */
static DXBC_COLD DXBC_MAYBE_UNUSED void dxvi_read(const DxviFormat* f, const BYTE* p, DxbcVec4* out)
{
    BYTE bytes[16];
    const UINT size = dxvi_format_bytes(f);
    for (UINT i = 0u; i < 16u; ++i)
        bytes[i] = (p && i < size) ? p[i] : 0u;
    out->c[0] = out->c[1] = out->c[2] = 0.0f;
    out->c[3] = (f->type == DXVI_UINT || f->type == DXVI_SINT) ? dxbc_u2f(1u) : 1.0f;
    if (f->bytes == 0u)
    {
        const UINT w = dxbc_read_u32(bytes);
        if (f->type == DXVI_FLOAT) /* R11G11B10_FLOAT */
        {
            out->c[0] = dxvi_small_float(w & 0x7FFu, 6u);
            out->c[1] = dxvi_small_float((w >> 11) & 0x7FFu, 6u);
            out->c[2] = dxvi_small_float(w >> 22, 5u);
            return;
        }
        for (UINT c = 0u; c < 3u; ++c) /* R10G10B10A2 */
            out->c[c] = dxvi_component((w >> (10u * c)) & 0x3FFu, 10u, f->type);
        out->c[3] = dxvi_component(w >> 30, 2u, f->type);
        return;
    }
    for (UINT c = 0u; c < f->comps; ++c)
    {
        UINT raw = 0u;
        for (UINT b = 0u; b < f->bytes; ++b)
            raw |= (UINT)bytes[c * f->bytes + b] << (8u * b);
        out->c[c] = dxvi_component(raw, 8u * f->bytes, f->type);
    }
    if (f->format == 87u || f->format == 88u) /* blue first; X8 is opaque */
    {
        const float blue = out->c[0];
        out->c[0] = out->c[2];
        out->c[2] = blue;
        if (f->format == 88u)
            out->c[3] = 1.0f;
    }
}

#endif /* DUETOS_DX_VERTEX_INPUT_H */
