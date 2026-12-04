/*
 * userland/libs/gdi32_32/gdi32_32_dib.h
 *
 * Freestanding i386 DIB-geometry, handle-tag, and 64-bit wire-arg
 * helpers for gdi32_32. No syscalls, no globals — shared with
 * tests/host/test_pe32_surface_abi.cpp so the stride/overflow math
 * and kernel struct sizes stay pinned without a PE32 boot.
 */

#ifndef DUETOS_GDI32_32_DIB_H
#define DUETOS_GDI32_32_DIB_H

#ifdef __cplusplus
#define DUET32_GDI_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DUET32_GDI_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* Kernel GDI handle tags (mirror kernel/subsystems/win32/gdi_objects.h).
 * All kernel-table handles live in bits 27:24 with bits 31:28 clear, so
 * they never collide with user32/gdi32 self-describing brushes (0xB...),
 * pens (0xA...), or window HDCs (0xDC...). */
#define GDI32_KTAG_MASK 0x0F000000u
#define GDI32_KTAG_UPPER_MASK 0xF0000000u
#define GDI32_KTAG_MEMDC 0x01000000u
#define GDI32_KTAG_BITMAP 0x02000000u
#define GDI32_KTAG_FONT 0x05000000u

static inline int gdi32_is_kernel_tag(const void* h, unsigned tag)
{
#ifdef _WIN64
    const unsigned v = (unsigned)(unsigned long long)h;
#else
    const unsigned v = (unsigned)(unsigned long)h;
#endif
    return v != 0u && (v & GDI32_KTAG_UPPER_MASK) == 0u && (v & GDI32_KTAG_MASK) == tag;
}

/* Stage every 64-bit kernel wire slot as a pair of 32-bit unsigneds
 * rather than `unsigned long long`. On i386, an 8-byte-aligned local
 * forces clang to pin EBP as a frame pointer, which breaks
 * duet_syscall6 in the same TU. */
typedef struct
{
    unsigned lo;
    unsigned hi;
} GDI32_U64_SLOT;

DUET32_GDI_STATIC_ASSERT(sizeof(GDI32_U64_SLOT) == 8, "u64 wire slot must be 8 bytes");

typedef struct
{
    GDI32_U64_SLOT hdc_dst;
    GDI32_U64_SLOT x;
    GDI32_U64_SLOT y;
    GDI32_U64_SLOT cx;
    GDI32_U64_SLOT cy;
    GDI32_U64_SLOT hdc_src;
    GDI32_U64_SLOT x1;
    GDI32_U64_SLOT y1;
    GDI32_U64_SLOT rop;
} GDI32_BITBLT_ARGS;

DUET32_GDI_STATIC_ASSERT(sizeof(GDI32_BITBLT_ARGS) == 72, "BitBltArgs must match kernel 9 x u64 layout");

typedef struct
{
    GDI32_U64_SLOT hdc_dst;
    GDI32_U64_SLOT dst_x;
    GDI32_U64_SLOT dst_y;
    GDI32_U64_SLOT dst_w;
    GDI32_U64_SLOT dst_h;
    GDI32_U64_SLOT hdc_src;
    GDI32_U64_SLOT src_x;
    GDI32_U64_SLOT src_y;
    GDI32_U64_SLOT src_w;
    GDI32_U64_SLOT src_h;
    GDI32_U64_SLOT rop;
} GDI32_STRETCHBLT_ARGS;

DUET32_GDI_STATIC_ASSERT(sizeof(GDI32_STRETCHBLT_ARGS) == 88, "StretchBltArgs must match kernel 11 x u64 layout");

typedef struct
{
    GDI32_U64_SLOT height;
    GDI32_U64_SLOT font_weight;
    GDI32_U64_SLOT is_italic;
    GDI32_U64_SLOT font_charset;
    char face_name[32];
} GDI32_CREATEFONT_ARGS;

DUET32_GDI_STATIC_ASSERT(sizeof(GDI32_CREATEFONT_ARGS) == 64, "CreateFontArgs must match kernel 64-byte layout");

static inline unsigned gdi32_rd32(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

static inline unsigned gdi32_rd16(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

/* DWORD-padded scanline stride in bytes for 16 / 24 / 32 bpp DIBs.
 * Guarded against 32-bit overflow before multiplying. */
static inline unsigned gdi32_dib_stride(int w, unsigned bpp)
{
    if (w <= 0 || w > 0x07FFFFF0 || (bpp != 16u && bpp != 24u && bpp != 32u))
        return 0u;
    return (((unsigned)w * bpp + 31u) / 32u) * 4u;
}

/* Absolute row count; rejects INT32_MIN so negating never hits signed UB. */
static inline int gdi32_dib_rows(int h)
{
    if (h == 0 || h == (-2147483647 - 1))
        return 0;
    return h < 0 ? -h : h;
}

/* Total DIB buffer bytes, overflow-checked against UINT32_MAX. */
static inline unsigned gdi32_dib_byte_size(int w, int h, unsigned bpp)
{
    const unsigned stride = gdi32_dib_stride(w, bpp);
    const int rows = gdi32_dib_rows(h);
    if (stride == 0u || rows <= 0)
        return 0u;
    if (stride > 0xFFFFFFFFu / (unsigned)rows)
        return 0u;
    return stride * (unsigned)rows;
}

#define GDI32_BI_RGB 0u
#define GDI32_BI_BITFIELDS 3u
#define GDI32_DIB_FMT_RGB565 0x10000u

/* Validate only the 40-byte BITMAPINFOHEADER geometry/bpp/compression without
 * reading past byte 39. Safe for bare BITMAPINFOHEADER* arguments such as
 * CreateDIBitmap's `header` when CBM_INIT is unset or `bmi` is NULL. */
static inline int gdi32_dib_header_geometry(const void* hdr, int* out_w, int* out_h, unsigned* out_bpp)
{
    const unsigned char* p = (const unsigned char*)hdr;
    if (!p || !out_w || !out_h || !out_bpp)
        return 0;
    if (gdi32_rd32(p) < 40u)
        return 0; /* BITMAPCOREHEADER (12 bytes) is not supported */
    const int w = (int)gdi32_rd32(p + 4);
    const int h = (int)gdi32_rd32(p + 8);
    const unsigned bpp = gdi32_rd16(p + 14);
    const unsigned comp = gdi32_rd32(p + 16);
    if (gdi32_dib_byte_size(w, h, bpp) == 0u)
        return 0;
    if (comp == GDI32_BI_RGB)
    {
        /* 16/24/32bpp validated by gdi32_dib_byte_size above. */
    }
    else if (comp == GDI32_BI_BITFIELDS)
    {
        if (bpp != 16u)
            return 0;
    }
    else
    {
        return 0;
    }
    *out_w = w;
    *out_h = h;
    *out_bpp = bpp;
    return 1;
}

/* Extract width / signed height / bpp / format-flags from a BITMAPINFO.
 * Preserves the sign of biHeight (negative = top-down, positive = bottom-up).
 * Accepts BI_RGB (16/24/32bpp) and 16bpp BI_BITFIELDS with {0xF800, 0x07E0,
 * 0x001F} (RGB565) or {0x7C00, 0x03E0, 0x001F} (RGB555); fails closed on any
 * other compression or arbitrary bitfields mask. */
static inline int gdi32_dib_header_ex(const void* bi, int* out_w, int* out_h, unsigned* out_bpp, unsigned* out_flags)
{
    int w = 0;
    int h = 0;
    unsigned bpp = 0u;
    unsigned flags = 0u;
    if (!gdi32_dib_header_geometry(bi, &w, &h, &bpp))
        return 0;
    const unsigned char* p = (const unsigned char*)bi;
    const unsigned comp = gdi32_rd32(p + 16);
    if (comp == GDI32_BI_BITFIELDS)
    {
        const unsigned rm = gdi32_rd32(p + 40);
        const unsigned gm = gdi32_rd32(p + 44);
        const unsigned bm = gdi32_rd32(p + 48);
        if (rm == 0xF800u && gm == 0x07E0u && bm == 0x001Fu)
            flags = GDI32_DIB_FMT_RGB565;
        else if (rm == 0x7C00u && gm == 0x03E0u && bm == 0x001Fu)
            flags = 0u;
        else
            return 0;
    }
    *out_w = w;
    *out_h = h;
    *out_bpp = bpp;
    if (out_flags)
        *out_flags = flags;
    return 1;
}

/* Backwards-compatible wrapper for callers that only need geometry + bpp. */
static inline int gdi32_dib_header(const void* bi, int* out_w, int* out_h, unsigned* out_bpp)
{
    unsigned ignored_flags = 0u;
    return gdi32_dib_header_ex(bi, out_w, out_h, out_bpp, &ignored_flags);
}

#endif /* DUETOS_GDI32_32_DIB_H */
