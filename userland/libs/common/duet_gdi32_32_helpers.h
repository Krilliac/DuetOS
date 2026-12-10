/*
 * userland/libs/common/duet_gdi32_32_helpers.h
 *
 * Freestanding C11 / C++23 pure-math and bounded metadata-table helpers for
 * the i386 (PE32) gdi32_32 companion DLL. No libc headers, no kernel headers,
 * no floating point, and no 64-bit integer divisions (so i686-pc-windows-msvc
 * /nodefaultlib never emits __alldiv/__aulldiv libcalls).
 *
 * Directly host-testable under ASan + UBSan via tests/host/test_gdi32_32_parity.cpp.
 *
 * Covers:
 *   1. Exact Win32 i386 ABI structs (LOGPEN, LOGBRUSH, BITMAP, DIBSECTION,
 *      LOGFONTA, LOGFONTW) pinned with compile-time static_asserts.
 *   2. Fixed-point / integer elliptical Arc discretization (12-bit BAM trig).
 *   3. BGRA <-> Win32 COLORREF pixel conversion and coordinate validation.
 *   4. SetTextAlign / SetMapMode validation, text alignment offset math, and
 *      bounded per-DC attribute storage.
 *   5. Bounded per-process GDI object metadata table for GetObjectA / GetObjectW
 *      (including stock objects, null-buffer size queries, and cb truncation).
 *   6. Bounded generation-tagged RectRgn pool for CreateRectRgn /
 *      CreateRectRgnIndirect / GetRgnBox / DeleteObject.
 */

#ifndef DUETOS_COMMON_DUET_GDI32_32_HELPERS_H
#define DUETOS_COMMON_DUET_GDI32_32_HELPERS_H

#ifdef __cplusplus
#define DUET_GDI32_H_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DUET_GDI32_H_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* ------------------------------------------------------------------
 * Win32 GDI constants
 * ------------------------------------------------------------------ */

#define DUET_GDI32_CLR_INVALID 0xFFFFFFFFu
#define DUET_GDI32_GDI_ERROR 0xFFFFFFFFu

/* Text alignment flags (SetTextAlign / GetTextAlign). */
#define DUET_GDI32_TA_NOUPDATECP 0x0000u
#define DUET_GDI32_TA_UPDATECP 0x0001u
#define DUET_GDI32_TA_LEFT 0x0000u
#define DUET_GDI32_TA_RIGHT 0x0002u
#define DUET_GDI32_TA_CENTER 0x0006u
#define DUET_GDI32_TA_TOP 0x0000u
#define DUET_GDI32_TA_BOTTOM 0x0008u
#define DUET_GDI32_TA_BASELINE 0x0018u
#define DUET_GDI32_TA_RTLREADING 0x0100u
#define DUET_GDI32_TA_HORZ_MASK 0x0006u
#define DUET_GDI32_TA_VERT_MASK 0x0018u
#define DUET_GDI32_TA_MASK 0x011Fu

/* Mapping modes (SetMapMode / GetMapMode). */
#define DUET_GDI32_MM_TEXT 1
#define DUET_GDI32_MM_LOMETRIC 2
#define DUET_GDI32_MM_HIMETRIC 3
#define DUET_GDI32_MM_LOENGLISH 4
#define DUET_GDI32_MM_HIENGLISH 5
#define DUET_GDI32_MM_TWIPS 6
#define DUET_GDI32_MM_ISOTROPIC 7
#define DUET_GDI32_MM_ANISOTROPIC 8

/* Brush / pen style constants. */
#define DUET_GDI32_BS_SOLID 0u
#define DUET_GDI32_BS_NULL 1u
#define DUET_GDI32_PS_SOLID 0u
#define DUET_GDI32_PS_NULL 5u

/* Stock handles shared with gdi32_32.c::GetStockObject. */
#define DUET_GDI32_STOCK_WHITE_BRUSH 0xB0FFFFFFu
#define DUET_GDI32_STOCK_LTGRAY_BRUSH 0xB0C0C0C0u
#define DUET_GDI32_STOCK_GRAY_BRUSH 0xB0808080u
#define DUET_GDI32_STOCK_DKGRAY_BRUSH 0xB0404040u
#define DUET_GDI32_STOCK_BLACK_BRUSH 0xB0000000u
#define DUET_GDI32_STOCK_WHITE_PEN 0xA0FFFFFFu
#define DUET_GDI32_STOCK_BLACK_PEN 0xA0000000u
#define DUET_GDI32_STOCK_SYSTEM_FONT 0x00010004u
#define DUET_GDI32_STOCK_NULL_BRUSH 0x00010005u
#define DUET_GDI32_STOCK_NULL_PEN 0x00010007u

/* Region complexity codes + user-mode handle tag ('RG' in bits 31:16).
 * Top nibble 0x5 is disjoint from window HDC (0xDC), brush (0xB), pen (0xA),
 * and kernel GDI handles (0x01/0x02/0x05 in bits 27:24 with bits 31:28 clear). */
#define DUET_GDI32_RGN_ERROR 0
#define DUET_GDI32_RGN_NULLREGION 1
#define DUET_GDI32_RGN_SIMPLEREGION 2
#define DUET_GDI32_RGN_COMPLEXREGION 3
#define DUET_GDI32_RGN_TAG 0x52470000u
#define DUET_GDI32_RGN_TAG_MASK 0xFFFF0000u

/* Bounded table capacities. */
#define DUET_GDI32_ARC_BAM_CIRCLE 4096u
#define DUET_GDI32_ARC_MAX_POINTS 65
#define DUET_GDI32_MAX_DC_STATES 64
#define DUET_GDI32_MAX_OBJECTS 64
#define DUET_GDI32_MAX_REGIONS 32
#define DUET_GDI32_LF_FACESIZE 32

/* ------------------------------------------------------------------
 * Exact Win32 i386 ABI structs (4-byte pointers / LONG / UINT)
 *
 * Every pointer-typed Win32 member (LPVOID, ULONG_PTR, HANDLE) is
 * represented as `unsigned int` so sizeof/offsetof match Win32 i386
 * identically when compiled on 64-bit hosts for unit testing.
 * ------------------------------------------------------------------ */

typedef struct
{
    int x;
    int y;
} Duet32Point;

typedef struct
{
    int left;
    int top;
    int right;
    int bottom;
} Duet32Rect;

typedef struct
{
    unsigned int lopnStyle;
    Duet32Point lopnWidth;
    unsigned int lopnColor;
} Duet32LogPen;

typedef struct
{
    unsigned int lbStyle;
    unsigned int lbColor;
    unsigned int lbHatch; /* ULONG_PTR on i386 = 4 bytes */
} Duet32LogBrush;

typedef struct
{
    int bmType;
    int bmWidth;
    int bmHeight;
    int bmWidthBytes;
    unsigned short bmPlanes;
    unsigned short bmBitsPixel;
    unsigned int bmBits; /* LPVOID on i386 = 4 bytes */
} Duet32Bitmap;

typedef struct
{
    unsigned int biSize;
    int biWidth;
    int biHeight;
    unsigned short biPlanes;
    unsigned short biBitCount;
    unsigned int biCompression;
    unsigned int biSizeImage;
    int biXPelsPerMeter;
    int biYPelsPerMeter;
    unsigned int biClrUsed;
    unsigned int biClrImportant;
} Duet32BitmapInfoHeader;

typedef struct
{
    Duet32Bitmap dsBm;
    Duet32BitmapInfoHeader dsBmih;
    unsigned int dsBitfields[3];
    unsigned int dshSection; /* HANDLE on i386 = 4 bytes */
    unsigned int dsOffset;
} Duet32DibSection;

typedef struct
{
    int lfHeight;
    int lfWidth;
    int lfEscapement;
    int lfOrientation;
    int lfWeight;
    unsigned char lfItalic;
    unsigned char lfUnderline;
    unsigned char lfStrikeOut;
    unsigned char lfCharSet;
    unsigned char lfOutPrecision;
    unsigned char lfClipPrecision;
    unsigned char lfQuality;
    unsigned char lfPitchAndFamily;
    char lfFaceName[DUET_GDI32_LF_FACESIZE];
} Duet32LogFontA;

typedef struct
{
    int lfHeight;
    int lfWidth;
    int lfEscapement;
    int lfOrientation;
    int lfWeight;
    unsigned char lfItalic;
    unsigned char lfUnderline;
    unsigned char lfStrikeOut;
    unsigned char lfCharSet;
    unsigned char lfOutPrecision;
    unsigned char lfClipPrecision;
    unsigned char lfQuality;
    unsigned char lfPitchAndFamily;
    unsigned short lfFaceName[DUET_GDI32_LF_FACESIZE];
} Duet32LogFontW;

DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32Point) == 8, "Win32 i386 POINT must be 8 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32Rect) == 16, "Win32 i386 RECT must be 16 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32LogPen) == 16, "Win32 i386 LOGPEN must be 16 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32LogBrush) == 12, "Win32 i386 LOGBRUSH must be 12 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32Bitmap) == 24, "Win32 i386 BITMAP must be 24 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32BitmapInfoHeader) == 40, "Win32 i386 BITMAPINFOHEADER must be 40 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32DibSection) == 84, "Win32 i386 DIBSECTION must be 84 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32LogFontA) == 60, "Win32 i386 LOGFONTA must be 60 bytes");
DUET_GDI32_H_STATIC_ASSERT(sizeof(Duet32LogFontW) == 92, "Win32 i386 LOGFONTW must be 92 bytes");

/* ------------------------------------------------------------------
 * Freestanding byte helpers (no libc memcpy / memset libcalls)
 * ------------------------------------------------------------------ */

static inline void duet_gdi32_zero_bytes(void* dst, unsigned int n)
{
    unsigned char* p = (unsigned char*)dst;
    for (unsigned int i = 0u; i < n; ++i)
        p[i] = 0u;
}

static inline void duet_gdi32_copy_bytes(void* dst, const void* src, unsigned int n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (unsigned int i = 0u; i < n; ++i)
        d[i] = s[i];
}

static inline int duet_gdi32_clamp_i32(long long v)
{
    const long long lo = -2147483647LL - 1LL;
    const long long hi = 2147483647LL;
    if (v < lo)
        return -2147483647 - 1;
    if (v > hi)
        return 2147483647;
    return (int)v;
}

/* ------------------------------------------------------------------
 * 1. Pixel conversion helpers (GetPixel)
 * ------------------------------------------------------------------ */

/* Convert 32bpp DIB BGRA pixel bytes ([B, G, R, A]) to Win32 COLORREF
 * (0x00BBGGRR). */
static inline unsigned int duet_gdi32_bgra_to_colorref(const unsigned char bgra[4])
{
    if (!bgra)
        return DUET_GDI32_CLR_INVALID;
    return ((unsigned int)bgra[2]) | ((unsigned int)bgra[1] << 8) | ((unsigned int)bgra[0] << 16);
}

/* Inverse helper: pack Win32 COLORREF (0x00BBGGRR) into BGRA ([B, G, R, 0xFF]). */
static inline void duet_gdi32_colorref_to_bgra(unsigned int colorref, unsigned char out_bgra[4])
{
    if (!out_bgra)
        return;
    out_bgra[0] = (unsigned char)((colorref >> 16) & 0xFFu);
    out_bgra[1] = (unsigned char)((colorref >> 8) & 0xFFu);
    out_bgra[2] = (unsigned char)(colorref & 0xFFu);
    out_bgra[3] = 0xFFu;
}

static inline int duet_gdi32_pixel_coords_valid(int x, int y)
{
    return (x >= 0 && y >= 0) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * 2. Integer / fixed-point elliptical Arc discretization
 *
 * Angle convention: 12-bit binary angle measurement (BAM) in [0, 4096),
 * where 0 = East (+X), 1024 = North (-Y on screen), 2048 = West (-X),
 * 3072 = South (+Y on screen). Sweeping in increasing BAM traces the
 * Win32 default AD_COUNTERCLOCKWISE direction on screen.
 * ------------------------------------------------------------------ */

/* Quarter-wave sine LUT: round(32768 * sin(i * pi / 128)) for i = 0..64. */
static inline int duet_gdi32_sin_q15(unsigned int bam)
{
    static const unsigned short kSinQ15[65] = {
        0u,     804u,   1608u,  2411u,  3212u,  4011u,  4808u,  5602u,  6393u,  7180u,  7962u,  8740u,  9512u,
        10279u, 11039u, 11793u, 12540u, 13279u, 14010u, 14733u, 15447u, 16151u, 16846u, 17531u, 18205u, 18868u,
        19520u, 20160u, 20788u, 21403u, 22006u, 22595u, 23170u, 23732u, 24279u, 24812u, 25330u, 25833u, 26320u,
        26791u, 27246u, 27684u, 28106u, 28511u, 28899u, 29269u, 29622u, 29957u, 30274u, 30572u, 30853u, 31114u,
        31357u, 31581u, 31786u, 31972u, 32138u, 32286u, 32413u, 32522u, 32610u, 32679u, 32729u, 32758u, 32768u};
    const unsigned int a = bam & 4095u;
    const unsigned int quad = a >> 10;
    unsigned int rem = a & 1023u;
    if (quad == 1u || quad == 3u)
        rem = 1024u - rem;

    int val;
    if (rem >= 1024u)
    {
        val = 32768;
    }
    else
    {
        const unsigned int idx = rem >> 4;
        const unsigned int frac = rem & 15u;
        const int v0 = (int)kSinQ15[idx];
        const int v1 = (int)kSinQ15[idx + 1u];
        const unsigned int interp = ((unsigned int)(v1 - v0) * frac + 8u) >> 4;
        val = v0 + (int)interp;
    }
    return (quad >= 2u) ? -val : val;
}

static inline int duet_gdi32_cos_q15(unsigned int bam)
{
    return duet_gdi32_sin_q15((bam + 1024u) & 4095u);
}

/* First-octant atan LUT: round(4096 * atan(i / 32) / (2 * pi)) for i = 0..32.
 * Full 4-quadrant atan2(dy, dx) -> BAM in [0, 4095]. Uses only 32-bit
 * unsigned division after shifting magnitudes below 2^21. */
static inline unsigned int duet_gdi32_atan2_bam(long long dy, long long dx)
{
    static const unsigned short kAtanBam[33] = {0u,   20u,  41u,  61u,  81u,  101u, 121u, 140u, 160u, 179u, 197u,
                                                216u, 234u, 252u, 269u, 286u, 302u, 318u, 334u, 349u, 364u, 379u,
                                                393u, 406u, 419u, 432u, 445u, 457u, 469u, 480u, 491u, 502u, 512u};
    if (dx == 0LL && dy == 0LL)
        return 0u;

    const unsigned long long ax = (dx < 0LL) ? (0ULL - (unsigned long long)dx) : (unsigned long long)dx;
    const unsigned long long ay = (dy < 0LL) ? (0ULL - (unsigned long long)dy) : (unsigned long long)dy;
    const int swap = (ay > ax) ? 1 : 0;
    unsigned long long u = swap ? ax : ay;
    unsigned long long v = swap ? ay : ax;

    /* Scale down so u * 1024 <= 0x7FFFFC00u (guaranteed 32-bit udiv). */
    while (v > 0x001FFFFFULL)
    {
        u >>= 1;
        v >>= 1;
    }
    if (v == 0ULL)
        v = 1ULL;

    const unsigned int q = ((unsigned int)u * 1024u) / (unsigned int)v;
    unsigned int ang;
    if (q >= 1024u)
    {
        ang = 512u;
    }
    else
    {
        const unsigned int idx = q >> 5;
        const unsigned int frac = q & 31u;
        const unsigned int a0 = (unsigned int)kAtanBam[idx];
        const unsigned int a1 = (unsigned int)kAtanBam[idx + 1u];
        ang = a0 + (((a1 - a0) * frac + 16u) >> 5);
    }
    if (swap)
        ang = 1024u - ang;

    if (dx >= 0LL && dy >= 0LL)
        return ang & 4095u;
    if (dx < 0LL && dy >= 0LL)
        return (2048u - ang) & 4095u;
    if (dx < 0LL && dy < 0LL)
        return (2048u + ang) & 4095u;
    return (4096u - ang) & 4095u;
}

/* Signed (val * q15) / 32768 rounded to nearest via unsigned magnitude shift. */
static inline long long duet_gdi32_mul_q15(long long val, int q15)
{
    if (val == 0LL || q15 == 0)
        return 0LL;
    const int neg = ((val < 0LL) != (q15 < 0)) ? 1 : 0;
    const unsigned long long aval = (val < 0LL) ? (0ULL - (unsigned long long)val) : (unsigned long long)val;
    const unsigned long long aq = (q15 < 0) ? (0ULL - (unsigned long long)(long long)q15) : (unsigned long long)q15;
    const unsigned long long mag = (aval * aq + 16384ULL) >> 15;
    return neg ? -(long long)mag : (long long)mag;
}

static inline long long duet_gdi32_div2_nearest(long long v)
{
    if (v >= 0LL)
        return (long long)(((unsigned long long)v + 1ULL) >> 1);
    const unsigned long long mag = 0ULL - (unsigned long long)v;
    return -(long long)((mag + 1ULL) >> 1);
}

/* Parametric BAM angle on an axis-aligned ellipse for radial point (xr, yr). */
static inline unsigned int duet_gdi32_arc_radial_angle(long long cx2, long long cy2, long long rx2, long long ry2,
                                                       int xr, int yr)
{
    long long dx2 = 2LL * (long long)xr - cx2;
    long long dy2 = cy2 - 2LL * (long long)yr; /* screen -Y is math +Y */
    if (dx2 == 0LL && dy2 == 0LL)
        return 0u;
    if (rx2 <= 0LL || ry2 <= 0LL)
        return duet_gdi32_atan2_bam(dy2, dx2);

    /* Shrink both pairs below 2^30 so cross-products fit safely in signed i64. */
    const unsigned long long limit = 0x3FFFFFFFULL;
    unsigned long long adx = (dx2 < 0LL) ? (0ULL - (unsigned long long)dx2) : (unsigned long long)dx2;
    unsigned long long ady = (dy2 < 0LL) ? (0ULL - (unsigned long long)dy2) : (unsigned long long)dy2;
    const int sx = (dx2 < 0LL) ? 1 : 0;
    const int sy = (dy2 < 0LL) ? 1 : 0;
    while (adx > limit || ady > limit)
    {
        adx >>= 1;
        ady >>= 1;
    }
    unsigned long long rxs = (unsigned long long)rx2;
    unsigned long long rys = (unsigned long long)ry2;
    while (rxs > limit || rys > limit)
    {
        rxs >>= 1;
        rys >>= 1;
    }
    if (rxs == 0ULL)
        rxs = 1ULL;
    if (rys == 0ULL)
        rys = 1ULL;

    const long long sdx = sx ? -(long long)adx : (long long)adx;
    const long long sdy = sy ? -(long long)ady : (long long)ady;
    return duet_gdi32_atan2_bam(sdy * (long long)rxs, sdx * (long long)rys);
}

/* Discretize Win32 Arc(left, top, right, bottom, xr1, yr1, xr2, yr2) into a
 * polyline in `out_pts[0..n-1]`.
 *
 * Returns point count `n` in [2, cap], or 0 on degenerate/invalid bounds
 * (left >= right || top >= bottom || !out_pts || cap < 2). Every emitted point
 * is clamped to [left, right - 1] x [top, bottom - 1]. */
static inline int duet_gdi32_arc_build_points(int left, int top, int right, int bottom, int xr1, int yr1, int xr2,
                                              int yr2, Duet32Point* out_pts, int cap)
{
    if (!out_pts || cap < 2 || left >= right || top >= bottom)
        return 0;

    const long long l64 = (long long)left;
    const long long t64 = (long long)top;
    const long long r64 = (long long)right - 1LL;
    const long long b64 = (long long)bottom - 1LL;
    const long long cx2 = l64 + r64;
    const long long cy2 = t64 + b64;
    const long long rx2 = r64 - l64;
    const long long ry2 = b64 - t64;

    /* 1x1 degenerate pixel box: emit a single-pixel segment. */
    if (rx2 == 0LL && ry2 == 0LL)
    {
        out_pts[0].x = left;
        out_pts[0].y = top;
        out_pts[1].x = left;
        out_pts[1].y = top;
        return 2;
    }

    const unsigned int start_ang = duet_gdi32_arc_radial_angle(cx2, cy2, rx2, ry2, xr1, yr1);
    const unsigned int end_ang = duet_gdi32_arc_radial_angle(cx2, cy2, rx2, ry2, xr2, yr2);
    unsigned int sweep = (end_ang - start_ang) & 4095u;
    if (sweep == 0u)
        sweep = DUET_GDI32_ARC_BAM_CIRCLE; /* identical radials => full 360 deg ellipse */

    const unsigned long long max_r2 = (unsigned long long)(rx2 > ry2 ? rx2 : ry2);
    unsigned int full_segs = 64u;
    if (max_r2 < 16ULL)
        full_segs = 16u;
    else if (max_r2 < 64ULL)
        full_segs = 32u;
    else if (max_r2 < 256ULL)
        full_segs = 48u;

    unsigned int segs = (full_segs * sweep + 4095u) >> 12;
    const unsigned int min_segs = (sweep >= 256u) ? 4u : 2u;
    if (segs < min_segs)
        segs = min_segs;
    const unsigned int max_segs = (unsigned int)(cap - 1);
    if (segs > max_segs)
        segs = max_segs;
    if (segs > (unsigned int)(DUET_GDI32_ARC_MAX_POINTS - 1))
        segs = (unsigned int)(DUET_GDI32_ARC_MAX_POINTS - 1);

    int count = 0;
    for (unsigned int i = 0u; i <= segs; ++i)
    {
        const unsigned int ang =
            (i == segs) ? ((start_ang + sweep) & 4095u) : ((start_ang + (sweep * i) / segs) & 4095u);
        const int c = duet_gdi32_cos_q15(ang);
        const int s = duet_gdi32_sin_q15(ang);

        long long px = duet_gdi32_div2_nearest(cx2 + duet_gdi32_mul_q15(rx2, c));
        long long py = duet_gdi32_div2_nearest(cy2 - duet_gdi32_mul_q15(ry2, s));
        if (px < l64)
            px = l64;
        else if (px > r64)
            px = r64;
        if (py < t64)
            py = t64;
        else if (py > b64)
            py = b64;

        const int ix = (int)px;
        const int iy = (int)py;
        if (count > 0 && out_pts[count - 1].x == ix && out_pts[count - 1].y == iy)
            continue;
        out_pts[count].x = ix;
        out_pts[count].y = iy;
        ++count;
    }

    if (count == 1)
    {
        out_pts[1] = out_pts[0];
        count = 2;
    }
    return count;
}

/* ------------------------------------------------------------------
 * 3. Text alignment & Map mode validation + per-DC state table
 * ------------------------------------------------------------------ */

static inline int duet_gdi32_text_align_valid(unsigned int mode)
{
    if ((mode & ~DUET_GDI32_TA_MASK) != 0u)
        return 0;
    if ((mode & DUET_GDI32_TA_HORZ_MASK) == 0x04u)
        return 0;
    if ((mode & DUET_GDI32_TA_VERT_MASK) == 0x10u)
        return 0;
    return 1;
}

static inline int duet_gdi32_map_mode_valid(int mode)
{
    return (mode >= DUET_GDI32_MM_TEXT && mode <= DUET_GDI32_MM_ANISOTROPIC) ? 1 : 0;
}

/* Adjust top-left text anchor (x, y) according to Win32 TA_* alignment flags.
 * Saturates to i32 so hostile coordinates / text extents cannot trigger UB. */
static inline void duet_gdi32_apply_text_align(unsigned int align, int x, int y, int text_w, int text_h, int ascent,
                                               int* out_x, int* out_y)
{
    long long ax = (long long)x;
    long long ay = (long long)y;
    const long long w = (text_w > 0) ? (long long)text_w : 0LL;
    const long long h = (text_h > 0) ? (long long)text_h : 0LL;
    const long long asc = (ascent > 0) ? (long long)ascent : h;

    const unsigned int horz = align & DUET_GDI32_TA_HORZ_MASK;
    if (horz == DUET_GDI32_TA_RIGHT)
        ax -= w;
    else if (horz == DUET_GDI32_TA_CENTER)
        ax -= (long long)((unsigned long long)w >> 1);

    const unsigned int vert = align & DUET_GDI32_TA_VERT_MASK;
    if (vert == DUET_GDI32_TA_BOTTOM)
        ay -= h;
    else if (vert == DUET_GDI32_TA_BASELINE)
        ay -= asc;

    if (out_x)
        *out_x = duet_gdi32_clamp_i32(ax);
    if (out_y)
        *out_y = duet_gdi32_clamp_i32(ay);
}

typedef struct
{
    unsigned int dc; /* 0 == free slot */
    unsigned int text_align;
    int map_mode;
} Duet32DcStateEntry;

typedef struct
{
    Duet32DcStateEntry slots[DUET_GDI32_MAX_DC_STATES];
} Duet32DcStateTable;

static inline int duet_gdi32_dc_find_slot(const Duet32DcStateTable* tbl, unsigned int dc)
{
    if (!tbl || dc == 0u)
        return -1;
    for (int i = 0; i < DUET_GDI32_MAX_DC_STATES; ++i)
    {
        if (tbl->slots[i].dc == dc)
            return i;
    }
    return -1;
}

static inline int duet_gdi32_dc_alloc_slot(Duet32DcStateTable* tbl, unsigned int dc)
{
    if (!tbl || dc == 0u)
        return -1;
    const int existing = duet_gdi32_dc_find_slot(tbl, dc);
    if (existing >= 0)
        return existing;
    for (int i = 0; i < DUET_GDI32_MAX_DC_STATES; ++i)
    {
        if (tbl->slots[i].dc == 0u)
        {
            tbl->slots[i].dc = dc;
            tbl->slots[i].text_align = DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP;
            tbl->slots[i].map_mode = DUET_GDI32_MM_TEXT;
            return i;
        }
    }
    return -1;
}

static inline void duet_gdi32_dc_reclaim_if_default(Duet32DcStateTable* tbl, int idx)
{
    if (idx < 0 || idx >= DUET_GDI32_MAX_DC_STATES)
        return;
    if (tbl->slots[idx].text_align == (DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP) &&
        tbl->slots[idx].map_mode == DUET_GDI32_MM_TEXT)
    {
        tbl->slots[idx].dc = 0u;
    }
}

static inline unsigned int duet_gdi32_dc_get_text_align(const Duet32DcStateTable* tbl, unsigned int dc)
{
    if (!tbl || dc == 0u)
        return DUET_GDI32_GDI_ERROR;
    const int idx = duet_gdi32_dc_find_slot(tbl, dc);
    return (idx >= 0) ? tbl->slots[idx].text_align : (DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP);
}

static inline unsigned int duet_gdi32_dc_set_text_align(Duet32DcStateTable* tbl, unsigned int dc, unsigned int mode)
{
    if (!tbl || dc == 0u || !duet_gdi32_text_align_valid(mode))
        return DUET_GDI32_GDI_ERROR;
    int idx = duet_gdi32_dc_find_slot(tbl, dc);
    if (idx < 0)
    {
        if (mode == (DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP))
            return DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP;
        idx = duet_gdi32_dc_alloc_slot(tbl, dc);
        if (idx < 0)
            return DUET_GDI32_GDI_ERROR;
    }
    const unsigned int prev = tbl->slots[idx].text_align;
    tbl->slots[idx].text_align = mode;
    duet_gdi32_dc_reclaim_if_default(tbl, idx);
    return prev;
}

static inline int duet_gdi32_dc_get_map_mode(const Duet32DcStateTable* tbl, unsigned int dc)
{
    if (!tbl || dc == 0u)
        return 0;
    const int idx = duet_gdi32_dc_find_slot(tbl, dc);
    return (idx >= 0) ? tbl->slots[idx].map_mode : DUET_GDI32_MM_TEXT;
}

static inline int duet_gdi32_dc_set_map_mode(Duet32DcStateTable* tbl, unsigned int dc, int mode)
{
    if (!tbl || dc == 0u || !duet_gdi32_map_mode_valid(mode))
        return 0;
    int idx = duet_gdi32_dc_find_slot(tbl, dc);
    if (idx < 0)
    {
        if (mode == DUET_GDI32_MM_TEXT)
            return DUET_GDI32_MM_TEXT;
        idx = duet_gdi32_dc_alloc_slot(tbl, dc);
        if (idx < 0)
            return 0;
    }
    const int prev = tbl->slots[idx].map_mode;
    tbl->slots[idx].map_mode = mode;
    duet_gdi32_dc_reclaim_if_default(tbl, idx);
    return prev;
}

static inline void duet_gdi32_dc_release(Duet32DcStateTable* tbl, unsigned int dc)
{
    const int idx = duet_gdi32_dc_find_slot(tbl, dc);
    if (idx >= 0)
    {
        tbl->slots[idx].dc = 0u;
        tbl->slots[idx].text_align = 0u;
        tbl->slots[idx].map_mode = 0;
    }
}

/* ------------------------------------------------------------------
 * 4. Bounded GDI object metadata table (GetObjectA / GetObjectW)
 * ------------------------------------------------------------------ */

#define DUET_GDI32_OBJ_NONE 0u
#define DUET_GDI32_OBJ_PEN 1u
#define DUET_GDI32_OBJ_BRUSH 2u
#define DUET_GDI32_OBJ_BITMAP 3u
#define DUET_GDI32_OBJ_FONT 4u

typedef struct
{
    Duet32DibSection dib;
    unsigned int is_dib;
} Duet32ObjBitmapData;

typedef union
{
    Duet32LogPen pen;
    Duet32LogBrush brush;
    Duet32ObjBitmapData bmp;
    Duet32LogFontW font;
} Duet32ObjPayload;

typedef struct
{
    unsigned int handle;
    unsigned int kind;
    Duet32ObjPayload data;
} Duet32GdiObjEntry;

typedef struct
{
    Duet32GdiObjEntry entries[DUET_GDI32_MAX_OBJECTS];
} Duet32GdiObjTable;

/* Overflow-checked WORD-aligned DDB scanline width in bytes. */
static inline int duet_gdi32_ddb_width_bytes(int w, unsigned int bpp)
{
    if (w <= 0 || bpp == 0u || bpp > 64u)
        return 0;
    const unsigned int uw = (unsigned int)w;
    if (uw > (0x7FFFFFFFu - 15u) / bpp)
        return 0;
    return (int)(((uw * bpp + 15u) / 16u) * 2u);
}

static inline int duet_gdi32_obj_find_slot(const Duet32GdiObjTable* tbl, unsigned int handle)
{
    if (!tbl || handle == 0u)
        return -1;
    for (int i = 0; i < DUET_GDI32_MAX_OBJECTS; ++i)
    {
        if (tbl->entries[i].kind != DUET_GDI32_OBJ_NONE && tbl->entries[i].handle == handle)
            return i;
    }
    return -1;
}

static inline int duet_gdi32_obj_claim_slot(Duet32GdiObjTable* tbl, unsigned int handle)
{
    if (!tbl || handle == 0u)
        return -1;
    const int existing = duet_gdi32_obj_find_slot(tbl, handle);
    if (existing >= 0)
        return existing;
    for (int i = 0; i < DUET_GDI32_MAX_OBJECTS; ++i)
    {
        if (tbl->entries[i].kind == DUET_GDI32_OBJ_NONE)
            return i;
    }
    return -1;
}

static inline int duet_gdi32_obj_put_pen(Duet32GdiObjTable* tbl, unsigned int handle, unsigned int style, int width,
                                         unsigned int color)
{
    const int idx = duet_gdi32_obj_claim_slot(tbl, handle);
    if (idx < 0)
        return 0;
    duet_gdi32_zero_bytes(&tbl->entries[idx], (unsigned int)sizeof(Duet32GdiObjEntry));
    tbl->entries[idx].handle = handle;
    tbl->entries[idx].kind = DUET_GDI32_OBJ_PEN;
    tbl->entries[idx].data.pen.lopnStyle = style;
    tbl->entries[idx].data.pen.lopnWidth.x = width;
    tbl->entries[idx].data.pen.lopnWidth.y = 0;
    tbl->entries[idx].data.pen.lopnColor = color & 0x00FFFFFFu;
    return 1;
}

static inline int duet_gdi32_obj_put_brush(Duet32GdiObjTable* tbl, unsigned int handle, unsigned int style,
                                           unsigned int color, unsigned int hatch)
{
    const int idx = duet_gdi32_obj_claim_slot(tbl, handle);
    if (idx < 0)
        return 0;
    duet_gdi32_zero_bytes(&tbl->entries[idx], (unsigned int)sizeof(Duet32GdiObjEntry));
    tbl->entries[idx].handle = handle;
    tbl->entries[idx].kind = DUET_GDI32_OBJ_BRUSH;
    tbl->entries[idx].data.brush.lbStyle = style;
    tbl->entries[idx].data.brush.lbColor = color & 0x00FFFFFFu;
    tbl->entries[idx].data.brush.lbHatch = hatch;
    return 1;
}

static inline int duet_gdi32_obj_put_bitmap(Duet32GdiObjTable* tbl, unsigned int handle, int w, int h,
                                            unsigned int planes, unsigned int bpp)
{
    if (w <= 0 || h <= 0)
        return 0;
    const int idx = duet_gdi32_obj_claim_slot(tbl, handle);
    if (idx < 0)
        return 0;
    const unsigned int eff_bpp = (bpp == 0u) ? 1u : bpp;
    duet_gdi32_zero_bytes(&tbl->entries[idx], (unsigned int)sizeof(Duet32GdiObjEntry));
    tbl->entries[idx].handle = handle;
    tbl->entries[idx].kind = DUET_GDI32_OBJ_BITMAP;
    tbl->entries[idx].data.bmp.is_dib = 0u;
    tbl->entries[idx].data.bmp.dib.dsBm.bmType = 0;
    tbl->entries[idx].data.bmp.dib.dsBm.bmWidth = w;
    tbl->entries[idx].data.bmp.dib.dsBm.bmHeight = h;
    tbl->entries[idx].data.bmp.dib.dsBm.bmWidthBytes = duet_gdi32_ddb_width_bytes(w, eff_bpp);
    tbl->entries[idx].data.bmp.dib.dsBm.bmPlanes = (unsigned short)(planes & 0xFFFFu);
    tbl->entries[idx].data.bmp.dib.dsBm.bmBitsPixel = (unsigned short)(eff_bpp & 0xFFFFu);
    tbl->entries[idx].data.bmp.dib.dsBm.bmBits = 0u;
    return 1;
}

static inline int duet_gdi32_obj_put_dibsection(Duet32GdiObjTable* tbl, unsigned int handle, int w, int signed_h,
                                                unsigned int bpp, unsigned int stride, unsigned int size_image,
                                                unsigned int compression, int xppm, int yppm, unsigned int clr_used,
                                                unsigned int clr_important, unsigned int bits_u32)
{
    if (w <= 0 || signed_h == 0 || signed_h == (-2147483647 - 1) || stride == 0u || stride > 0x7FFFFFFFu)
        return 0;
    const int idx = duet_gdi32_obj_claim_slot(tbl, handle);
    if (idx < 0)
        return 0;
    const int abs_h = (signed_h < 0) ? -signed_h : signed_h;
    duet_gdi32_zero_bytes(&tbl->entries[idx], (unsigned int)sizeof(Duet32GdiObjEntry));
    tbl->entries[idx].handle = handle;
    tbl->entries[idx].kind = DUET_GDI32_OBJ_BITMAP;
    tbl->entries[idx].data.bmp.is_dib = 1u;

    Duet32DibSection* ds = &tbl->entries[idx].data.bmp.dib;
    ds->dsBm.bmType = 0;
    ds->dsBm.bmWidth = w;
    ds->dsBm.bmHeight = abs_h;
    ds->dsBm.bmWidthBytes = (int)stride;
    ds->dsBm.bmPlanes = 1u;
    ds->dsBm.bmBitsPixel = (unsigned short)(bpp & 0xFFFFu);
    ds->dsBm.bmBits = bits_u32;

    ds->dsBmih.biSize = (unsigned int)sizeof(Duet32BitmapInfoHeader);
    ds->dsBmih.biWidth = w;
    ds->dsBmih.biHeight = signed_h;
    ds->dsBmih.biPlanes = 1u;
    ds->dsBmih.biBitCount = (unsigned short)(bpp & 0xFFFFu);
    ds->dsBmih.biCompression = compression;
    ds->dsBmih.biSizeImage = size_image;
    ds->dsBmih.biXPelsPerMeter = xppm;
    ds->dsBmih.biYPelsPerMeter = yppm;
    ds->dsBmih.biClrUsed = clr_used;
    ds->dsBmih.biClrImportant = clr_important;
    return 1;
}

static inline int duet_gdi32_obj_put_font_w(Duet32GdiObjTable* tbl, unsigned int handle, const Duet32LogFontW* lf)
{
    if (!lf)
        return 0;
    const int idx = duet_gdi32_obj_claim_slot(tbl, handle);
    if (idx < 0)
        return 0;
    duet_gdi32_zero_bytes(&tbl->entries[idx], (unsigned int)sizeof(Duet32GdiObjEntry));
    tbl->entries[idx].handle = handle;
    tbl->entries[idx].kind = DUET_GDI32_OBJ_FONT;

    Duet32LogFontW* dst = &tbl->entries[idx].data.font;
    dst->lfHeight = lf->lfHeight;
    dst->lfWidth = lf->lfWidth;
    dst->lfEscapement = lf->lfEscapement;
    dst->lfOrientation = lf->lfOrientation;
    dst->lfWeight = lf->lfWeight;
    dst->lfItalic = lf->lfItalic;
    dst->lfUnderline = lf->lfUnderline;
    dst->lfStrikeOut = lf->lfStrikeOut;
    dst->lfCharSet = lf->lfCharSet;
    dst->lfOutPrecision = lf->lfOutPrecision;
    dst->lfClipPrecision = lf->lfClipPrecision;
    dst->lfQuality = lf->lfQuality;
    dst->lfPitchAndFamily = lf->lfPitchAndFamily;
    for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && lf->lfFaceName[i] != 0u; ++i)
        dst->lfFaceName[i] = lf->lfFaceName[i];
    dst->lfFaceName[DUET_GDI32_LF_FACESIZE - 1] = 0u;
    return 1;
}

static inline int duet_gdi32_obj_put_font_a(Duet32GdiObjTable* tbl, unsigned int handle, const Duet32LogFontA* lf)
{
    if (!lf)
        return 0;
    Duet32LogFontW wide;
    duet_gdi32_zero_bytes(&wide, (unsigned int)sizeof(wide));
    wide.lfHeight = lf->lfHeight;
    wide.lfWidth = lf->lfWidth;
    wide.lfEscapement = lf->lfEscapement;
    wide.lfOrientation = lf->lfOrientation;
    wide.lfWeight = lf->lfWeight;
    wide.lfItalic = lf->lfItalic;
    wide.lfUnderline = lf->lfUnderline;
    wide.lfStrikeOut = lf->lfStrikeOut;
    wide.lfCharSet = lf->lfCharSet;
    wide.lfOutPrecision = lf->lfOutPrecision;
    wide.lfClipPrecision = lf->lfClipPrecision;
    wide.lfQuality = lf->lfQuality;
    wide.lfPitchAndFamily = lf->lfPitchAndFamily;
    for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && lf->lfFaceName[i] != '\0'; ++i)
        wide.lfFaceName[i] = (unsigned short)(unsigned char)lf->lfFaceName[i];
    return duet_gdi32_obj_put_font_w(tbl, handle, &wide);
}

static inline int duet_gdi32_obj_remove(Duet32GdiObjTable* tbl, unsigned int handle)
{
    const int idx = duet_gdi32_obj_find_slot(tbl, handle);
    if (idx < 0)
        return 0;
    duet_gdi32_zero_bytes(&tbl->entries[idx], (unsigned int)sizeof(Duet32GdiObjEntry));
    return 1;
}

/* Synthesize stock-object metadata when `handle` is one of the pre-defined
 * GetStockObject handles not overridden in the per-process metadata table. */
static inline int duet_gdi32_obj_synth_stock(unsigned int handle, Duet32GdiObjEntry* out_entry)
{
    duet_gdi32_zero_bytes(out_entry, (unsigned int)sizeof(Duet32GdiObjEntry));
    out_entry->handle = handle;
    switch (handle)
    {
    case DUET_GDI32_STOCK_WHITE_BRUSH:
    case DUET_GDI32_STOCK_LTGRAY_BRUSH:
    case DUET_GDI32_STOCK_GRAY_BRUSH:
    case DUET_GDI32_STOCK_DKGRAY_BRUSH:
    case DUET_GDI32_STOCK_BLACK_BRUSH:
        out_entry->kind = DUET_GDI32_OBJ_BRUSH;
        out_entry->data.brush.lbStyle = DUET_GDI32_BS_SOLID;
        out_entry->data.brush.lbColor = handle & 0x00FFFFFFu;
        out_entry->data.brush.lbHatch = 0u;
        return 1;
    case DUET_GDI32_STOCK_NULL_BRUSH:
        out_entry->kind = DUET_GDI32_OBJ_BRUSH;
        out_entry->data.brush.lbStyle = DUET_GDI32_BS_NULL;
        out_entry->data.brush.lbColor = 0u;
        out_entry->data.brush.lbHatch = 0u;
        return 1;
    case DUET_GDI32_STOCK_WHITE_PEN:
    case DUET_GDI32_STOCK_BLACK_PEN:
        out_entry->kind = DUET_GDI32_OBJ_PEN;
        out_entry->data.pen.lopnStyle = DUET_GDI32_PS_SOLID;
        out_entry->data.pen.lopnWidth.x = 1;
        out_entry->data.pen.lopnWidth.y = 0;
        out_entry->data.pen.lopnColor = handle & 0x00FFFFFFu;
        return 1;
    case DUET_GDI32_STOCK_NULL_PEN:
        out_entry->kind = DUET_GDI32_OBJ_PEN;
        out_entry->data.pen.lopnStyle = DUET_GDI32_PS_NULL;
        out_entry->data.pen.lopnWidth.x = 0;
        out_entry->data.pen.lopnWidth.y = 0;
        out_entry->data.pen.lopnColor = 0u;
        return 1;
    case DUET_GDI32_STOCK_SYSTEM_FONT:
        out_entry->kind = DUET_GDI32_OBJ_FONT;
        out_entry->data.font.lfHeight = 8;
        out_entry->data.font.lfWidth = 8;
        out_entry->data.font.lfWeight = 400;
        out_entry->data.font.lfPitchAndFamily = 0x31u;
        out_entry->data.font.lfFaceName[0] = (unsigned short)'S';
        out_entry->data.font.lfFaceName[1] = (unsigned short)'y';
        out_entry->data.font.lfFaceName[2] = (unsigned short)'s';
        out_entry->data.font.lfFaceName[3] = (unsigned short)'t';
        out_entry->data.font.lfFaceName[4] = (unsigned short)'e';
        out_entry->data.font.lfFaceName[5] = (unsigned short)'m';
        out_entry->data.font.lfFaceName[6] = 0u;
        return 1;
    default:
        return 0;
    }
}

static inline int duet_gdi32_obj_copy_out(const void* src, unsigned int full_size, int cb, void* out)
{
    if (!out)
        return (int)full_size;
    if (cb <= 0)
        return 0;
    const unsigned int ucb = (unsigned int)cb;
    const unsigned int n = (ucb < full_size) ? ucb : full_size;
    duet_gdi32_copy_bytes(out, src, n);
    return (int)n;
}

static inline int duet_gdi32_obj_get_impl(const Duet32GdiObjTable* tbl, unsigned int handle, int cb, void* out,
                                          int wide_font)
{
    if (handle == 0u)
        return 0;
    Duet32GdiObjEntry stock_entry;
    const Duet32GdiObjEntry* entry = (const Duet32GdiObjEntry*)0;
    const int idx = duet_gdi32_obj_find_slot(tbl, handle);
    if (idx >= 0)
    {
        entry = &tbl->entries[idx];
    }
    else if (duet_gdi32_obj_synth_stock(handle, &stock_entry))
    {
        entry = &stock_entry;
    }
    if (!entry)
        return 0;

    switch (entry->kind)
    {
    case DUET_GDI32_OBJ_PEN:
        return duet_gdi32_obj_copy_out(&entry->data.pen, (unsigned int)sizeof(Duet32LogPen), cb, out);
    case DUET_GDI32_OBJ_BRUSH:
        return duet_gdi32_obj_copy_out(&entry->data.brush, (unsigned int)sizeof(Duet32LogBrush), cb, out);
    case DUET_GDI32_OBJ_BITMAP:
        if (entry->data.bmp.is_dib && out && cb >= (int)sizeof(Duet32DibSection))
            return duet_gdi32_obj_copy_out(&entry->data.bmp.dib, (unsigned int)sizeof(Duet32DibSection), cb, out);
        return duet_gdi32_obj_copy_out(&entry->data.bmp.dib.dsBm, (unsigned int)sizeof(Duet32Bitmap), cb, out);
    case DUET_GDI32_OBJ_FONT:
        if (wide_font)
            return duet_gdi32_obj_copy_out(&entry->data.font, (unsigned int)sizeof(Duet32LogFontW), cb, out);
        {
            Duet32LogFontA narrow;
            duet_gdi32_zero_bytes(&narrow, (unsigned int)sizeof(narrow));
            narrow.lfHeight = entry->data.font.lfHeight;
            narrow.lfWidth = entry->data.font.lfWidth;
            narrow.lfEscapement = entry->data.font.lfEscapement;
            narrow.lfOrientation = entry->data.font.lfOrientation;
            narrow.lfWeight = entry->data.font.lfWeight;
            narrow.lfItalic = entry->data.font.lfItalic;
            narrow.lfUnderline = entry->data.font.lfUnderline;
            narrow.lfStrikeOut = entry->data.font.lfStrikeOut;
            narrow.lfCharSet = entry->data.font.lfCharSet;
            narrow.lfOutPrecision = entry->data.font.lfOutPrecision;
            narrow.lfClipPrecision = entry->data.font.lfClipPrecision;
            narrow.lfQuality = entry->data.font.lfQuality;
            narrow.lfPitchAndFamily = entry->data.font.lfPitchAndFamily;
            for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && entry->data.font.lfFaceName[i] != 0u; ++i)
            {
                const unsigned short wc = entry->data.font.lfFaceName[i];
                narrow.lfFaceName[i] = (wc > 0u && wc < 0x80u) ? (char)wc : '?';
            }
            return duet_gdi32_obj_copy_out(&narrow, (unsigned int)sizeof(Duet32LogFontA), cb, out);
        }
    default:
        return 0;
    }
}

static inline int duet_gdi32_obj_get_a(const Duet32GdiObjTable* tbl, unsigned int handle, int cb, void* out)
{
    return duet_gdi32_obj_get_impl(tbl, handle, cb, out, 0);
}

static inline int duet_gdi32_obj_get_w(const Duet32GdiObjTable* tbl, unsigned int handle, int cb, void* out)
{
    return duet_gdi32_obj_get_impl(tbl, handle, cb, out, 1);
}

/* ------------------------------------------------------------------
 * 5. Bounded RectRgn handle table (CreateRectRgn / CreateRectRgnIndirect)
 * ------------------------------------------------------------------ */

typedef struct
{
    unsigned char used;
    unsigned char empty;
    unsigned short gen; /* 1..255 when allocated; detects stale handles on reuse */
    Duet32Rect rc;
} Duet32RgnSlot;

typedef struct
{
    Duet32RgnSlot slots[DUET_GDI32_MAX_REGIONS];
} Duet32RgnTable;

static inline int duet_gdi32_is_rgn_handle(unsigned int handle)
{
    return ((handle & DUET_GDI32_RGN_TAG_MASK) == DUET_GDI32_RGN_TAG) ? 1 : 0;
}

static inline int duet_gdi32_rgn_resolve_slot(const Duet32RgnTable* tbl, unsigned int handle)
{
    if (!tbl || !duet_gdi32_is_rgn_handle(handle))
        return -1;
    const unsigned int idx = handle & 0xFFu;
    const unsigned int gen = (handle >> 8) & 0xFFu;
    if (idx >= DUET_GDI32_MAX_REGIONS || gen == 0u)
        return -1;
    if (!tbl->slots[idx].used || (unsigned int)tbl->slots[idx].gen != gen)
        return -1;
    return (int)idx;
}

static inline unsigned int duet_gdi32_rgn_create_rect(Duet32RgnTable* tbl, int left, int top, int right, int bottom)
{
    if (!tbl)
        return 0u;
    for (unsigned int i = 0u; i < DUET_GDI32_MAX_REGIONS; ++i)
    {
        if (tbl->slots[i].used)
            continue;
        if (right < left)
        {
            const int tmp = left;
            left = right;
            right = tmp;
        }
        if (bottom < top)
        {
            const int tmp = top;
            top = bottom;
            bottom = tmp;
        }
        unsigned int next_gen = (unsigned int)tbl->slots[i].gen + 1u;
        if (next_gen == 0u || next_gen > 255u)
            next_gen = 1u;
        tbl->slots[i].used = 1u;
        tbl->slots[i].gen = (unsigned short)next_gen;
        if (right > left && bottom > top)
        {
            tbl->slots[i].empty = 0u;
            tbl->slots[i].rc.left = left;
            tbl->slots[i].rc.top = top;
            tbl->slots[i].rc.right = right;
            tbl->slots[i].rc.bottom = bottom;
        }
        else
        {
            tbl->slots[i].empty = 1u;
            tbl->slots[i].rc.left = 0;
            tbl->slots[i].rc.top = 0;
            tbl->slots[i].rc.right = 0;
            tbl->slots[i].rc.bottom = 0;
        }
        return DUET_GDI32_RGN_TAG | (next_gen << 8) | i;
    }
    return 0u;
}

static inline unsigned int duet_gdi32_rgn_create_rect_indirect(Duet32RgnTable* tbl, const Duet32Rect* rect)
{
    if (!tbl || !rect)
        return 0u;
    return duet_gdi32_rgn_create_rect(tbl, rect->left, rect->top, rect->right, rect->bottom);
}

static inline int duet_gdi32_rgn_complexity(const Duet32RgnTable* tbl, unsigned int handle)
{
    const int idx = duet_gdi32_rgn_resolve_slot(tbl, handle);
    if (idx < 0)
        return DUET_GDI32_RGN_ERROR;
    return tbl->slots[idx].empty ? DUET_GDI32_RGN_NULLREGION : DUET_GDI32_RGN_SIMPLEREGION;
}

static inline int duet_gdi32_rgn_get_box(const Duet32RgnTable* tbl, unsigned int handle, Duet32Rect* out_rect)
{
    if (!out_rect)
        return DUET_GDI32_RGN_ERROR;
    const int idx = duet_gdi32_rgn_resolve_slot(tbl, handle);
    if (idx < 0)
        return DUET_GDI32_RGN_ERROR;
    out_rect->left = tbl->slots[idx].rc.left;
    out_rect->top = tbl->slots[idx].rc.top;
    out_rect->right = tbl->slots[idx].rc.right;
    out_rect->bottom = tbl->slots[idx].rc.bottom;
    return tbl->slots[idx].empty ? DUET_GDI32_RGN_NULLREGION : DUET_GDI32_RGN_SIMPLEREGION;
}

static inline int duet_gdi32_rgn_delete(Duet32RgnTable* tbl, unsigned int handle)
{
    const int idx = duet_gdi32_rgn_resolve_slot(tbl, handle);
    if (idx < 0)
        return 0;
    tbl->slots[idx].used = 0u;
    tbl->slots[idx].empty = 0u;
    tbl->slots[idx].rc.left = 0;
    tbl->slots[idx].rc.top = 0;
    tbl->slots[idx].rc.right = 0;
    tbl->slots[idx].rc.bottom = 0;
    return 1;
}

/* ------------------------------------------------------------------
 * 7. Multi-rect regions
 *
 * A region's area is a YX-banded rect list: rects are non-empty and
 * sorted by top; the rects of one band share top and bottom and
 * ascend in x without touching; bands do not overlap, and two
 * vertically adjacent bands never carry the same x spans (they are
 * merged). That form is canonical -- equal areas give equal lists --
 * and is what the kernel's clip channel (SYS_GDI_EXT SET_CLIP) takes.
 *
 * Duet32RgnTable (section 5) still owns the handle and the bounding
 * box; Duet32RgnStore holds each slot's rect list in one shared
 * arena, compacted when a list is replaced.
 * ------------------------------------------------------------------ */

#define DUET_GDI32_RGNOP_AND 1
#define DUET_GDI32_RGNOP_OR 2
#define DUET_GDI32_RGNOP_XOR 3
#define DUET_GDI32_RGNOP_DIFF 4
#define DUET_GDI32_RGNOP_COPY 5

#define DUET_GDI32_RGN_ARENA_RECTS 4096

static inline int duet_gdi32_rgnset_pred(int mode, int in_a, int in_b)
{
    switch (mode)
    {
    case DUET_GDI32_RGNOP_AND:
        return (in_a && in_b) ? 1 : 0;
    case DUET_GDI32_RGNOP_OR:
        return (in_a || in_b) ? 1 : 0;
    case DUET_GDI32_RGNOP_XOR:
        return (in_a != in_b) ? 1 : 0;
    case DUET_GDI32_RGNOP_DIFF:
        return (in_a && !in_b) ? 1 : 0;
    default:
        return in_a ? 1 : 0;
    }
}

/* Combine the x spans of one band of `a` (na rects) with one band of
 * `b` (nb rects; either may be empty) into out[0..cap) as rects with
 * the given top / bottom. Returns the span count, or -1 on overflow. */
static inline int duet_gdi32_rgnset_band(int mode, const Duet32Rect* a, int na, const Duet32Rect* b, int nb, int top,
                                         int bottom, Duet32Rect* out, int cap)
{
    int i = 0;
    int j = 0;
    int n = 0;
    int have_x = 0;
    int x = 0;
    while (i < na || j < nb)
    {
        /* Next boundary at or right of x, and whether each side covers [x, next). */
        int in_a = 0;
        int in_b = 0;
        int next = 2147483647;
        if (!have_x)
        {
            x = (i < na) ? a[i].left : b[j].left;
            if (j < nb && b[j].left < x)
                x = b[j].left;
            have_x = 1;
        }
        if (i < na)
        {
            if (x < a[i].left)
            {
                next = a[i].left;
            }
            else
            {
                in_a = 1;
                next = a[i].right;
            }
        }
        if (j < nb)
        {
            if (x < b[j].left)
            {
                if (b[j].left < next)
                    next = b[j].left;
            }
            else
            {
                in_b = 1;
                if (b[j].right < next)
                    next = b[j].right;
            }
        }
        if (duet_gdi32_rgnset_pred(mode, in_a, in_b))
        {
            if (n > 0 && out[n - 1].right == x)
            {
                out[n - 1].right = next;
            }
            else
            {
                if (n >= cap)
                    return -1;
                out[n].left = x;
                out[n].top = top;
                out[n].right = next;
                out[n].bottom = bottom;
                ++n;
            }
        }
        x = next;
        if (i < na && in_a && a[i].right == next)
            ++i;
        if (j < nb && in_b && b[j].right == next)
            ++j;
    }
    return n;
}

/* out = a <mode> b for two banded lists (COPY ignores b). `out` must
 * not alias either input. Returns the rect count, or -1 when more
 * than `cap` rects are needed. */
static inline int duet_gdi32_rgnset_combine(int mode, const Duet32Rect* a, int na, const Duet32Rect* b, int nb,
                                            Duet32Rect* out, int cap)
{
    int ia = 0;
    int ib = 0;
    int n = 0;
    int prev_start = -1;
    int prev_count = 0;
    int have_y = 0;
    int y = 0;
    if (mode < DUET_GDI32_RGNOP_AND || mode > DUET_GDI32_RGNOP_COPY || na < 0 || nb < 0 || cap < 0)
        return -1;
    if (mode == DUET_GDI32_RGNOP_COPY)
        nb = 0;
    while (ia < na || ib < nb)
    {
        int ea = ia;
        int eb = ib;
        int a_on = 0;
        int b_on = 0;
        int y1 = 2147483647;
        while (ea < na && a[ea].top == a[ia].top)
            ++ea;
        while (eb < nb && b[eb].top == b[ib].top)
            ++eb;
        if (!have_y)
        {
            y = (ia < na) ? a[ia].top : b[ib].top;
            if (ib < nb && b[ib].top < y)
                y = b[ib].top;
            have_y = 1;
        }
        else
        {
            /* Skip a gap between bands on both sides. */
            int first = 2147483647;
            if (ia < na)
                first = (a[ia].top > y) ? a[ia].top : y;
            if (ib < nb)
            {
                const int tb = (b[ib].top > y) ? b[ib].top : y;
                if (tb < first)
                    first = tb;
            }
            y = first;
        }
        if (ia < na)
        {
            a_on = (a[ia].top <= y) ? 1 : 0;
            y1 = a_on ? a[ia].bottom : a[ia].top;
        }
        if (ib < nb)
        {
            b_on = (b[ib].top <= y) ? 1 : 0;
            const int edge = b_on ? b[ib].bottom : b[ib].top;
            if (edge < y1)
                y1 = edge;
        }
        const int k = duet_gdi32_rgnset_band(mode, a + ia, a_on ? (ea - ia) : 0, b + ib, b_on ? (eb - ib) : 0, y, y1,
                                             out + n, cap - n);
        if (k < 0)
            return -1;
        if (k > 0)
        {
            int merge = (prev_start >= 0 && prev_count == k && out[prev_start].bottom == y) ? 1 : 0;
            for (int s = 0; merge && s < k; ++s)
            {
                if (out[prev_start + s].left != out[n + s].left || out[prev_start + s].right != out[n + s].right)
                    merge = 0;
            }
            if (merge)
            {
                for (int s = 0; s < k; ++s)
                    out[prev_start + s].bottom = y1;
            }
            else
            {
                prev_start = n;
                prev_count = k;
                n += k;
            }
        }
        y = y1;
        if (a_on && a[ia].bottom == y1)
            ia = ea;
        if (b_on && b[ib].bottom == y1)
            ib = eb;
    }
    return n;
}

/* Bounding box of a banded list; all zero for an empty one. */
static inline void duet_gdi32_rgnset_box(const Duet32Rect* r, int n, Duet32Rect* box)
{
    box->left = 0;
    box->top = 0;
    box->right = 0;
    box->bottom = 0;
    if (n <= 0)
        return;
    box->left = r[0].left;
    box->right = r[0].right;
    box->top = r[0].top;
    box->bottom = r[n - 1].bottom;
    for (int i = 1; i < n; ++i)
    {
        if (r[i].left < box->left)
            box->left = r[i].left;
        if (r[i].right > box->right)
            box->right = r[i].right;
    }
}

static inline int duet_gdi32_rgnset_contains(const Duet32Rect* r, int n, int x, int y)
{
    for (int i = 0; i < n; ++i)
    {
        if (y < r[i].top)
            return 0;
        if (y < r[i].bottom && x >= r[i].left && x < r[i].right)
            return 1;
    }
    return 0;
}

/* 1 when the half-open rect has no pixel in the region. */
static inline int duet_gdi32_rgnset_misses_rect(const Duet32Rect* r, int n, const Duet32Rect* rc)
{
    for (int i = 0; i < n; ++i)
    {
        if (rc->bottom <= r[i].top)
            return 1;
        if (rc->top < r[i].bottom && rc->left < r[i].right && rc->right > r[i].left)
            return 0;
    }
    return 1;
}

typedef struct
{
    int off;
    int count;
} Duet32RgnExtent;

typedef struct
{
    Duet32Rect rects[DUET_GDI32_RGN_ARENA_RECTS];
    Duet32RgnExtent ext[DUET_GDI32_MAX_REGIONS];
    int used;
} Duet32RgnStore;

/* Rect list of region slot `slot`; *out_count is 0 for an empty one. */
static inline const Duet32Rect* duet_gdi32_rgnstore_get(const Duet32RgnStore* st, int slot, int* out_count)
{
    *out_count = 0;
    if (!st || slot < 0 || slot >= DUET_GDI32_MAX_REGIONS)
        return (const Duet32Rect*)0;
    *out_count = st->ext[slot].count;
    return st->rects + st->ext[slot].off;
}

/* Slide every live extent down so the free space is one tail block. */
static inline void duet_gdi32_rgnstore_compact(Duet32RgnStore* st)
{
    int used = 0;
    int floor_off = -1;
    for (;;)
    {
        int pick = -1;
        for (int s = 0; s < DUET_GDI32_MAX_REGIONS; ++s)
        {
            if (st->ext[s].count <= 0 || st->ext[s].off <= floor_off)
                continue;
            if (pick < 0 || st->ext[s].off < st->ext[pick].off)
                pick = s;
        }
        if (pick < 0)
            break;
        floor_off = st->ext[pick].off;
        if (st->ext[pick].off != used)
        {
            for (int i = 0; i < st->ext[pick].count; ++i)
                st->rects[used + i] = st->rects[st->ext[pick].off + i];
            st->ext[pick].off = used;
        }
        used += st->ext[pick].count;
        /* Offsets only shrink and stay ordered, so the scan floor is
         * the extent's original offset, never below its new one. */
    }
    st->used = used;
}

/* Replace slot's list with rects[0..n). `rects` must not point into
 * the store. Returns 1, or 0 (slot left empty) when the arena cannot
 * hold n rects. */
static inline int duet_gdi32_rgnstore_set(Duet32RgnStore* st, int slot, const Duet32Rect* rects, int n)
{
    if (!st || slot < 0 || slot >= DUET_GDI32_MAX_REGIONS || n < 0 || (n > 0 && !rects))
        return 0;
    st->ext[slot].count = 0;
    st->ext[slot].off = 0;
    if (n == 0)
        return 1;
    if (n > DUET_GDI32_RGN_ARENA_RECTS - st->used)
        duet_gdi32_rgnstore_compact(st);
    if (n > DUET_GDI32_RGN_ARENA_RECTS - st->used)
        return 0;
    for (int i = 0; i < n; ++i)
        st->rects[st->used + i] = rects[i];
    st->ext[slot].off = st->used;
    st->ext[slot].count = n;
    st->used += n;
    return 1;
}

static inline void duet_gdi32_rgnstore_clear(Duet32RgnStore* st, int slot)
{
    (void)duet_gdi32_rgnstore_set(st, slot, (const Duet32Rect*)0, 0);
}

#endif /* DUETOS_COMMON_DUET_GDI32_32_HELPERS_H */
