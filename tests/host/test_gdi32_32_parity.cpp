/*
 * tests/host/test_gdi32_32_parity.cpp
 *
 * Host unit tests (ASan + UBSan) for userland/libs/common/duet_gdi32_32_helpers.h,
 * backing the 6 retired i386 PE32 gdi32_32 exports (userland/libs/gdi32_32/gdi32_32.c):
 *   1. Exact Win32 i386 ABI struct sizes & field offsets (LOGPEN, LOGBRUSH,
 *      BITMAP, BITMAPINFOHEADER, DIBSECTION, LOGFONTA, LOGFONTW).
 *   2. GetPixel BGRA <-> Win32 COLORREF conversion and coordinate guards.
 *   3. Integer/fixed-point elliptical Arc trig, radial intersections, full/partial
 *      sweeps, degenerate rejection, and INT32_MIN..INT32_MAX overflow safety.
 *   4. SetTextAlign / SetMapMode validation, alignment offset math, saturation,
 *      and per-DC state isolation + capacity bounds.
 *   5. GetObjectA / GetObjectW metadata table for Pen, Brush, Bitmap, DIBSection,
 *      Font (narrow & wide), stock objects, null-buffer size queries, small-cb
 *      truncation, deletion, and capacity bounds.
 *   6. CreateRectRgn / CreateRectRgnIndirect / GetRgnBox / DeleteObject pool
 *      including null-rect rejection, inverted/empty normalization, generation-
 *      tagged stale-handle rejection, and handle-tag disjointness.
 */

#include "host_test_helper.h"

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../../userland/libs/common/duet32_gdi_abi.h"
#include "../../userland/libs/common/duet_gdi32_32_helpers.h"
#include "../../userland/libs/gdi32_32/gdi32_32_dib.h"

namespace
{

void test_abi_struct_layouts()
{
    static_assert(sizeof(Duet32Point) == 8);
    static_assert(sizeof(Duet32Rect) == 16);
    static_assert(sizeof(Duet32LogPen) == 16);
    static_assert(sizeof(Duet32LogBrush) == 12);
    static_assert(sizeof(Duet32Bitmap) == 24);
    static_assert(sizeof(Duet32BitmapInfoHeader) == 40);
    static_assert(sizeof(Duet32DibSection) == 84);
    static_assert(sizeof(Duet32LogFontA) == 60);
    static_assert(sizeof(Duet32LogFontW) == 92);

    static_assert(offsetof(Duet32LogPen, lopnStyle) == 0);
    static_assert(offsetof(Duet32LogPen, lopnWidth) == 4);
    static_assert(offsetof(Duet32LogPen, lopnColor) == 12);

    static_assert(offsetof(Duet32LogBrush, lbStyle) == 0);
    static_assert(offsetof(Duet32LogBrush, lbColor) == 4);
    static_assert(offsetof(Duet32LogBrush, lbHatch) == 8);

    static_assert(offsetof(Duet32Bitmap, bmType) == 0);
    static_assert(offsetof(Duet32Bitmap, bmWidth) == 4);
    static_assert(offsetof(Duet32Bitmap, bmHeight) == 8);
    static_assert(offsetof(Duet32Bitmap, bmWidthBytes) == 12);
    static_assert(offsetof(Duet32Bitmap, bmPlanes) == 16);
    static_assert(offsetof(Duet32Bitmap, bmBitsPixel) == 18);
    static_assert(offsetof(Duet32Bitmap, bmBits) == 20);

    static_assert(offsetof(Duet32DibSection, dsBm) == 0);
    static_assert(offsetof(Duet32DibSection, dsBmih) == 24);
    static_assert(offsetof(Duet32DibSection, dsBitfields) == 64);
    static_assert(offsetof(Duet32DibSection, dshSection) == 76);
    static_assert(offsetof(Duet32DibSection, dsOffset) == 80);

    static_assert(offsetof(Duet32LogFontA, lfHeight) == 0);
    static_assert(offsetof(Duet32LogFontA, lfWeight) == 16);
    static_assert(offsetof(Duet32LogFontA, lfItalic) == 20);
    static_assert(offsetof(Duet32LogFontA, lfCharSet) == 23);
    static_assert(offsetof(Duet32LogFontA, lfFaceName) == 28);

    static_assert(offsetof(Duet32LogFontW, lfHeight) == 0);
    static_assert(offsetof(Duet32LogFontW, lfWeight) == 16);
    static_assert(offsetof(Duet32LogFontW, lfItalic) == 20);
    static_assert(offsetof(Duet32LogFontW, lfCharSet) == 23);
    static_assert(offsetof(Duet32LogFontW, lfFaceName) == 28);

    EXPECT_EQ(sizeof(Duet32LogPen), 16u);
    EXPECT_EQ(sizeof(Duet32LogBrush), 12u);
    EXPECT_EQ(sizeof(Duet32Bitmap), 24u);
    EXPECT_EQ(sizeof(Duet32DibSection), 84u);
    EXPECT_EQ(sizeof(Duet32LogFontA), 60u);
    EXPECT_EQ(sizeof(Duet32LogFontW), 92u);
}

void test_get_pixel_helpers()
{
    /* Asymmetric BGRA -> Win32 COLORREF (0x00BBGGRR). */
    const unsigned char asym[4] = {0x9Au, 0x56u, 0x12u, 0xFFu};
    EXPECT_EQ(duet_gdi32_bgra_to_colorref(asym), 0x009A5612u);

    /* Primary channels and ignored alpha byte. */
    const unsigned char red[4] = {0x00u, 0x00u, 0xFFu, 0x00u};
    const unsigned char green[4] = {0x00u, 0xFFu, 0x00u, 0x7Fu};
    const unsigned char blue[4] = {0xFFu, 0x00u, 0x00u, 0xAAu};
    EXPECT_EQ(duet_gdi32_bgra_to_colorref(red), 0x000000FFu);
    EXPECT_EQ(duet_gdi32_bgra_to_colorref(green), 0x0000FF00u);
    EXPECT_EQ(duet_gdi32_bgra_to_colorref(blue), 0x00FF0000u);

    /* Null pointer guard. */
    EXPECT_EQ(duet_gdi32_bgra_to_colorref(nullptr), DUET_GDI32_CLR_INVALID);

    /* Round-trip COLORREF -> BGRA -> COLORREF. */
    const unsigned int samples[] = {0x00000000u, 0x00FFFFFFu, 0x00123456u, 0x00FEDCBAu, 0x00010203u};
    for (unsigned int cr : samples)
    {
        unsigned char bgra[4] = {};
        duet_gdi32_colorref_to_bgra(cr, bgra);
        EXPECT_EQ(bgra[3], 0xFFu);
        EXPECT_EQ(duet_gdi32_bgra_to_colorref(bgra), cr);
    }

    /* Negative / out-of-bounds pixel coordinate guard. */
    EXPECT_EQ(duet_gdi32_pixel_coords_valid(0, 0), 1);
    EXPECT_EQ(duet_gdi32_pixel_coords_valid(1023, 767), 1);
    EXPECT_EQ(duet_gdi32_pixel_coords_valid(-1, 0), 0);
    EXPECT_EQ(duet_gdi32_pixel_coords_valid(0, -1), 0);
    EXPECT_EQ(duet_gdi32_pixel_coords_valid(INT_MIN, 5), 0);
    EXPECT_EQ(duet_gdi32_pixel_coords_valid(5, INT_MIN), 0);
}

void test_arc_trig_and_discretization()
{
    /* Cardinal trig identities (exact Q15 peaks +/-32768). */
    EXPECT_EQ(duet_gdi32_sin_q15(0u), 0);
    EXPECT_EQ(duet_gdi32_cos_q15(0u), 32768);
    EXPECT_EQ(duet_gdi32_sin_q15(1024u), 32768);
    EXPECT_EQ(duet_gdi32_cos_q15(1024u), 0);
    EXPECT_EQ(duet_gdi32_sin_q15(2048u), 0);
    EXPECT_EQ(duet_gdi32_cos_q15(2048u), -32768);
    EXPECT_EQ(duet_gdi32_sin_q15(3072u), -32768);
    EXPECT_EQ(duet_gdi32_cos_q15(3072u), 0);
    EXPECT_EQ(duet_gdi32_sin_q15(4096u), 0);
    EXPECT_EQ(duet_gdi32_cos_q15(4096u), 32768);

    /* 45 deg check (~32768 / sqrt(2) = 23170). */
    const int s45 = duet_gdi32_sin_q15(512u);
    EXPECT_TRUE(s45 >= 23168 && s45 <= 23172);
    EXPECT_EQ(duet_gdi32_cos_q15(512u), s45);

    /* 8-octant atan2_bam + extreme 64-bit magnitudes. */
    EXPECT_EQ(duet_gdi32_atan2_bam(0, 0), 0u);
    EXPECT_EQ(duet_gdi32_atan2_bam(0, 100), 0u);
    EXPECT_EQ(duet_gdi32_atan2_bam(100, 100), 512u);
    EXPECT_EQ(duet_gdi32_atan2_bam(100, 0), 1024u);
    EXPECT_EQ(duet_gdi32_atan2_bam(100, -100), 1536u);
    EXPECT_EQ(duet_gdi32_atan2_bam(0, -100), 2048u);
    EXPECT_EQ(duet_gdi32_atan2_bam(-100, -100), 2560u);
    EXPECT_EQ(duet_gdi32_atan2_bam(-100, 0), 3072u);
    EXPECT_EQ(duet_gdi32_atan2_bam(-100, 100), 3584u);
    EXPECT_EQ(duet_gdi32_atan2_bam(LLONG_MIN, 0), 3072u);
    EXPECT_EQ(duet_gdi32_atan2_bam(0, LLONG_MIN), 2048u);

    /* Degenerate & invalid inputs must return 0. */
    Duet32Point pts[DUET_GDI32_ARC_MAX_POINTS] = {};
    EXPECT_EQ(duet_gdi32_arc_build_points(10, 10, 10, 50, 0, 0, 0, 0, pts, DUET_GDI32_ARC_MAX_POINTS), 0);
    EXPECT_EQ(duet_gdi32_arc_build_points(20, 10, 10, 50, 0, 0, 0, 0, pts, DUET_GDI32_ARC_MAX_POINTS), 0);
    EXPECT_EQ(duet_gdi32_arc_build_points(10, 50, 50, 50, 0, 0, 0, 0, pts, DUET_GDI32_ARC_MAX_POINTS), 0);
    EXPECT_EQ(duet_gdi32_arc_build_points(10, 60, 50, 50, 0, 0, 0, 0, pts, DUET_GDI32_ARC_MAX_POINTS), 0);
    EXPECT_EQ(duet_gdi32_arc_build_points(0, 0, 100, 100, 0, 0, 0, 0, nullptr, DUET_GDI32_ARC_MAX_POINTS), 0);
    EXPECT_EQ(duet_gdi32_arc_build_points(0, 0, 100, 100, 0, 0, 0, 0, pts, 1), 0);

    /* 1x1 box emits a single-pixel degenerate segment. */
    const int n1 = duet_gdi32_arc_build_points(5, 7, 6, 8, 5, 7, 5, 7, pts, DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_EQ(n1, 2);
    EXPECT_EQ(pts[0].x, 5);
    EXPECT_EQ(pts[0].y, 7);
    EXPECT_EQ(pts[1].x, 5);
    EXPECT_EQ(pts[1].y, 7);

    /* Upper-right 90 deg CCW arc: East (100,50) -> North (50,0) on [0,100)x[0,100). */
    const int nq = duet_gdi32_arc_build_points(0, 0, 100, 100, 100, 50, 50, 0, pts, DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_TRUE(nq >= 5 && nq <= DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_TRUE(pts[0].x >= 98 && pts[0].x <= 99);
    EXPECT_TRUE(pts[0].y >= 49 && pts[0].y <= 51);
    EXPECT_TRUE(pts[nq - 1].x >= 49 && pts[nq - 1].x <= 51);
    EXPECT_TRUE(pts[nq - 1].y >= 0 && pts[nq - 1].y <= 1);
    for (int i = 0; i < nq; ++i)
    {
        EXPECT_TRUE(pts[i].x >= 49 && pts[i].x <= 99);
        EXPECT_TRUE(pts[i].y >= 0 && pts[i].y <= 50);
    }

    /* 270 deg CCW arc: North (50,0) -> East (100,50) must sweep through West and South. */
    const int n270 = duet_gdi32_arc_build_points(0, 0, 100, 100, 50, 0, 100, 50, pts, DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_TRUE(n270 >= 10);
    bool saw_west = false;
    bool saw_south = false;
    for (int i = 0; i < n270; ++i)
    {
        if (pts[i].x <= 2)
            saw_west = true;
        if (pts[i].y >= 97)
            saw_south = true;
    }
    EXPECT_TRUE(saw_west);
    EXPECT_TRUE(saw_south);

    /* Equal radials => full closed 360 deg ellipse. */
    const int nfull = duet_gdi32_arc_build_points(10, 20, 110, 80, 60, 50, 60, 50, pts, DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_TRUE(nfull >= 16);
    EXPECT_EQ(pts[0].x, pts[nfull - 1].x);
    EXPECT_EQ(pts[0].y, pts[nfull - 1].y);
    int min_x = pts[0].x, max_x = pts[0].x, min_y = pts[0].y, max_y = pts[0].y;
    for (int i = 0; i < nfull; ++i)
    {
        if (pts[i].x < min_x)
            min_x = pts[i].x;
        if (pts[i].x > max_x)
            max_x = pts[i].x;
        if (pts[i].y < min_y)
            min_y = pts[i].y;
        if (pts[i].y > max_y)
            max_y = pts[i].y;
    }
    EXPECT_EQ(min_x, 10);
    EXPECT_EQ(max_x, 109);
    EXPECT_EQ(min_y, 20);
    EXPECT_EQ(max_y, 79);

    /* Non-circular ellipse (rx=100, ry=20) with 45 deg ray: intersection must lie near x-cx == cy-y. */
    const int ne = duet_gdi32_arc_build_points(0, 0, 201, 41, 200, 20, 120, 0, pts, DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_TRUE(ne >= 5);
    /* End ray goes from center (100,20) to (120,0) -> slope dx=20, dy=-20 (45 deg). */
    const int end_dx = pts[ne - 1].x - 100;
    const int end_dy = 20 - pts[ne - 1].y;
    EXPECT_TRUE(end_dx >= 17 && end_dx <= 22);
    EXPECT_TRUE(end_dy >= 17 && end_dy <= 22);

    /* Hostile INT32_MIN..INT32_MAX overflow bounds must stay UBSan-clean and in-bounds. */
    const int nbig = duet_gdi32_arc_build_points(INT_MIN, INT_MIN, INT_MAX, INT_MAX, INT_MIN, INT_MAX, INT_MAX, INT_MIN,
                                                 pts, DUET_GDI32_ARC_MAX_POINTS);
    EXPECT_TRUE(nbig >= 2 && nbig <= DUET_GDI32_ARC_MAX_POINTS);
    for (int i = 0; i < nbig; ++i)
    {
        EXPECT_TRUE(pts[i].x >= INT_MIN && pts[i].x <= INT_MAX - 1);
        EXPECT_TRUE(pts[i].y >= INT_MIN && pts[i].y <= INT_MAX - 1);
    }

    /* Small caller cap respected (no write past cap). */
    Duet32Point small_buf[4];
    for (int i = 0; i < 4; ++i)
    {
        small_buf[i].x = 0x12345678;
        small_buf[i].y = 0x23456789;
    }
    const int ncap = duet_gdi32_arc_build_points(0, 0, 100, 100, 100, 50, 100, 50, small_buf, 2);
    EXPECT_EQ(ncap, 2);
    EXPECT_EQ(small_buf[2].x, 0x12345678);
    EXPECT_EQ(small_buf[3].y, 0x23456789);
}

void test_text_align_and_map_mode()
{
    /* TextAlign validation. */
    EXPECT_EQ(duet_gdi32_text_align_valid(DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP), 1);
    EXPECT_EQ(duet_gdi32_text_align_valid(DUET_GDI32_TA_RIGHT | DUET_GDI32_TA_BOTTOM), 1);
    EXPECT_EQ(duet_gdi32_text_align_valid(DUET_GDI32_TA_CENTER | DUET_GDI32_TA_BASELINE | DUET_GDI32_TA_UPDATECP), 1);
    EXPECT_EQ(duet_gdi32_text_align_valid(DUET_GDI32_TA_RTLREADING), 1);
    EXPECT_EQ(duet_gdi32_text_align_valid(0x0004u), 0); /* illegal horz pattern */
    EXPECT_EQ(duet_gdi32_text_align_valid(0x0010u), 0); /* illegal vert pattern */
    EXPECT_EQ(duet_gdi32_text_align_valid(0x0020u), 0); /* out-of-mask bit */
    EXPECT_EQ(duet_gdi32_text_align_valid(0x80000000u), 0);

    /* TextAlign offset calculation. */
    int ox = 0, oy = 0;
    duet_gdi32_apply_text_align(DUET_GDI32_TA_LEFT | DUET_GDI32_TA_TOP, 50, 40, 32, 16, 12, &ox, &oy);
    EXPECT_EQ(ox, 50);
    EXPECT_EQ(oy, 40);

    duet_gdi32_apply_text_align(DUET_GDI32_TA_CENTER | DUET_GDI32_TA_TOP, 50, 40, 32, 16, 12, &ox, &oy);
    EXPECT_EQ(ox, 34);
    EXPECT_EQ(oy, 40);

    duet_gdi32_apply_text_align(DUET_GDI32_TA_RIGHT | DUET_GDI32_TA_BOTTOM, 50, 40, 32, 16, 12, &ox, &oy);
    EXPECT_EQ(ox, 18);
    EXPECT_EQ(oy, 24);

    duet_gdi32_apply_text_align(DUET_GDI32_TA_LEFT | DUET_GDI32_TA_BASELINE, 50, 40, 32, 16, 12, &ox, &oy);
    EXPECT_EQ(ox, 50);
    EXPECT_EQ(oy, 28);

    /* Zero ascent falls back to text_h. */
    duet_gdi32_apply_text_align(DUET_GDI32_TA_LEFT | DUET_GDI32_TA_BASELINE, 50, 40, 32, 16, 0, &ox, &oy);
    EXPECT_EQ(oy, 24);

    /* Overflow saturation on INT32_MIN anchor. */
    duet_gdi32_apply_text_align(DUET_GDI32_TA_RIGHT | DUET_GDI32_TA_BOTTOM, INT_MIN, INT_MIN, 100, 20, 16, &ox, &oy);
    EXPECT_EQ(ox, INT_MIN);
    EXPECT_EQ(oy, INT_MIN);

    /* MapMode validation. */
    EXPECT_EQ(duet_gdi32_map_mode_valid(0), 0);
    EXPECT_EQ(duet_gdi32_map_mode_valid(-1), 0);
    EXPECT_EQ(duet_gdi32_map_mode_valid(INT_MIN), 0);
    EXPECT_EQ(duet_gdi32_map_mode_valid(9), 0);
    EXPECT_EQ(duet_gdi32_map_mode_valid(INT_MAX), 0);
    for (int m = DUET_GDI32_MM_TEXT; m <= DUET_GDI32_MM_ANISOTROPIC; ++m)
        EXPECT_EQ(duet_gdi32_map_mode_valid(m), 1);

    /* Per-DC state table isolation, invalid rejection, release, and capacity cap. */
    Duet32DcStateTable tbl = {};
    const unsigned int dc1 = 0xDC000001u;
    const unsigned int dc2 = 0x01000002u;

    EXPECT_EQ(duet_gdi32_dc_get_text_align(&tbl, 0u), DUET_GDI32_GDI_ERROR);
    EXPECT_EQ(duet_gdi32_dc_get_map_mode(&tbl, 0u), 0);
    EXPECT_EQ(duet_gdi32_dc_get_text_align(&tbl, dc1), 0u);
    EXPECT_EQ(duet_gdi32_dc_get_map_mode(&tbl, dc1), DUET_GDI32_MM_TEXT);

    EXPECT_EQ(duet_gdi32_dc_set_text_align(&tbl, dc1, DUET_GDI32_TA_CENTER | DUET_GDI32_TA_BOTTOM), 0u);
    EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, dc1, DUET_GDI32_MM_ANISOTROPIC), DUET_GDI32_MM_TEXT);
    EXPECT_EQ(duet_gdi32_dc_set_text_align(&tbl, dc2, DUET_GDI32_TA_RIGHT), 0u);
    EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, dc2, DUET_GDI32_MM_LOENGLISH), DUET_GDI32_MM_TEXT);

    EXPECT_EQ(duet_gdi32_dc_get_text_align(&tbl, dc1), DUET_GDI32_TA_CENTER | DUET_GDI32_TA_BOTTOM);
    EXPECT_EQ(duet_gdi32_dc_get_map_mode(&tbl, dc1), DUET_GDI32_MM_ANISOTROPIC);
    EXPECT_EQ(duet_gdi32_dc_get_text_align(&tbl, dc2), DUET_GDI32_TA_RIGHT);
    EXPECT_EQ(duet_gdi32_dc_get_map_mode(&tbl, dc2), DUET_GDI32_MM_LOENGLISH);

    /* Invalid values fail without mutating existing DC state. */
    EXPECT_EQ(duet_gdi32_dc_set_text_align(&tbl, dc1, 0x0004u), DUET_GDI32_GDI_ERROR);
    EXPECT_EQ(duet_gdi32_dc_get_text_align(&tbl, dc1), DUET_GDI32_TA_CENTER | DUET_GDI32_TA_BOTTOM);
    EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, dc1, 99), 0);
    EXPECT_EQ(duet_gdi32_dc_get_map_mode(&tbl, dc1), DUET_GDI32_MM_ANISOTROPIC);

    /* Release resets DC back to defaults. */
    duet_gdi32_dc_release(&tbl, dc1);
    EXPECT_EQ(duet_gdi32_dc_get_text_align(&tbl, dc1), 0u);
    EXPECT_EQ(duet_gdi32_dc_get_map_mode(&tbl, dc1), DUET_GDI32_MM_TEXT);

    /* Reclaim-on-default frees slot when restored to defaults. */
    EXPECT_EQ(duet_gdi32_dc_set_text_align(&tbl, dc2, 0u), DUET_GDI32_TA_RIGHT);
    EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, dc2, DUET_GDI32_MM_TEXT), DUET_GDI32_MM_LOENGLISH);

    /* Fill all 64 slots; 65th non-default fails cleanly without OOB. */
    for (unsigned int i = 0u; i < DUET_GDI32_MAX_DC_STATES; ++i)
        EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, 0x01000100u + i, DUET_GDI32_MM_TWIPS), DUET_GDI32_MM_TEXT);
    EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, 0x01000999u, DUET_GDI32_MM_TWIPS), 0);
    EXPECT_EQ(duet_gdi32_dc_set_text_align(&tbl, 0x01000999u, DUET_GDI32_TA_RIGHT), DUET_GDI32_GDI_ERROR);
    /* Setting default on untracked DC still succeeds even when full. */
    EXPECT_EQ(duet_gdi32_dc_set_map_mode(&tbl, 0x01000999u, DUET_GDI32_MM_TEXT), DUET_GDI32_MM_TEXT);
}

void test_get_object_table()
{
    Duet32GdiObjTable tbl = {};

    /* Invalid / zero handles. */
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, 0u, 0, nullptr), 0);
    EXPECT_EQ(duet_gdi32_obj_get_w(&tbl, 0x12345678u, 0, nullptr), 0);

    /* Stock objects work on an empty table. */
    Duet32LogBrush stock_lb = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_WHITE_BRUSH, 0, nullptr), 12);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_WHITE_BRUSH, 12, &stock_lb), 12);
    EXPECT_EQ(stock_lb.lbStyle, DUET_GDI32_BS_SOLID);
    EXPECT_EQ(stock_lb.lbColor, 0x00FFFFFFu);

    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_NULL_BRUSH, 12, &stock_lb), 12);
    EXPECT_EQ(stock_lb.lbStyle, DUET_GDI32_BS_NULL);

    Duet32LogPen stock_lp = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_BLACK_PEN, 16, &stock_lp), 16);
    EXPECT_EQ(stock_lp.lopnStyle, DUET_GDI32_PS_SOLID);
    EXPECT_EQ(stock_lp.lopnWidth.x, 1);
    EXPECT_EQ(stock_lp.lopnColor, 0x00000000u);

    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_NULL_PEN, 16, &stock_lp), 16);
    EXPECT_EQ(stock_lp.lopnStyle, DUET_GDI32_PS_NULL);

    Duet32LogFontA stock_lfa = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_SYSTEM_FONT, 0, nullptr), 60);
    EXPECT_EQ(duet_gdi32_obj_get_w(&tbl, DUET_GDI32_STOCK_SYSTEM_FONT, 0, nullptr), 92);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, DUET_GDI32_STOCK_SYSTEM_FONT, 60, &stock_lfa), 60);
    EXPECT_STREQ(stock_lfa.lfFaceName, "System");

    /* Pen: full query, null-out size query, small-cb truncation, cb<=0, removal. */
    const unsigned int hpen = DUET32_GDI_PEN_TAG | 0x00112233u;
    EXPECT_EQ(duet_gdi32_obj_put_pen(&tbl, hpen, 2u, 5, 0x00112233u), 1);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hpen, 0, nullptr), 16);
    EXPECT_EQ(duet_gdi32_obj_get_w(&tbl, hpen, 0, nullptr), 16);

    Duet32LogPen lp = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hpen, 64, &lp), 16);
    EXPECT_EQ(lp.lopnStyle, 2u);
    EXPECT_EQ(lp.lopnWidth.x, 5);
    EXPECT_EQ(lp.lopnWidth.y, 0);
    EXPECT_EQ(lp.lopnColor, 0x00112233u);

    unsigned char trunc_buf[16];
    std::memset(trunc_buf, 0xCC, sizeof(trunc_buf));
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hpen, 6, trunc_buf), 6);
    EXPECT_EQ(trunc_buf[0], 2u);
    EXPECT_EQ(trunc_buf[4], 5u);
    EXPECT_EQ(trunc_buf[6], 0xCCu);
    EXPECT_EQ(trunc_buf[15], 0xCCu);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hpen, 0, trunc_buf), 0);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hpen, -4, trunc_buf), 0);

    EXPECT_EQ(duet_gdi32_obj_remove(&tbl, hpen), 1);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hpen, 16, &lp), 0);

    /* Brush. */
    const unsigned int hbr = DUET32_GDI_BRUSH_TAG | 0x00445566u;
    EXPECT_EQ(duet_gdi32_obj_put_brush(&tbl, hbr, 2u, 0x00445566u, 4u), 1);
    Duet32LogBrush lb = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hbr, 0, nullptr), 12);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hbr, 12, &lb), 12);
    EXPECT_EQ(lb.lbStyle, 2u);
    EXPECT_EQ(lb.lbColor, 0x00445566u);
    EXPECT_EQ(lb.lbHatch, 4u);

    /* DDB Bitmap. */
    const unsigned int hbmp = GDI32_KTAG_BITMAP | 1u;
    EXPECT_EQ(duet_gdi32_obj_put_bitmap(&tbl, hbmp, 64, 32, 1u, 32u), 1);
    Duet32Bitmap bm = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hbmp, 0, nullptr), 24);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hbmp, 84, &bm), 24); /* non-DIB caps at 24 */
    EXPECT_EQ(bm.bmType, 0);
    EXPECT_EQ(bm.bmWidth, 64);
    EXPECT_EQ(bm.bmHeight, 32);
    EXPECT_EQ(bm.bmWidthBytes, 256);
    EXPECT_EQ(bm.bmPlanes, 1u);
    EXPECT_EQ(bm.bmBitsPixel, 32u);
    EXPECT_EQ(bm.bmBits, 0u);
    EXPECT_EQ(duet_gdi32_ddb_width_bytes(3, 24u), 10);
    EXPECT_EQ(duet_gdi32_ddb_width_bytes(0x07FFFFFF, 32u), 0); /* overflow guard */

    /* DIBSection: BITMAP (24 B) vs DIBSECTION (84 B) + top-down negative biHeight. */
    const unsigned int hdib = GDI32_KTAG_BITMAP | 2u;
    EXPECT_EQ(duet_gdi32_obj_put_dibsection(&tbl, hdib, 16, INT_MIN, 32u, 64u, 1024u, 0u, 0, 0, 0u, 0u, 0x20000000u),
              0);
    EXPECT_EQ(duet_gdi32_obj_put_dibsection(&tbl, hdib, 16, -12, 32u, 64u, 768u, 0u, 2835, 2835, 0u, 0u, 0x20001000u),
              1);
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hdib, 0, nullptr), 24);

    std::memset(&bm, 0, sizeof(bm));
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hdib, 24, &bm), 24);
    EXPECT_EQ(bm.bmWidth, 16);
    EXPECT_EQ(bm.bmHeight, 12); /* positive magnitude in BITMAP */
    EXPECT_EQ(bm.bmWidthBytes, 64);
    EXPECT_EQ(bm.bmBits, 0x20001000u);

    /* Buffer size between 24 and 84 returns 24-byte BITMAP per Win32 spec. */
    unsigned char mid_buf[40];
    std::memset(mid_buf, 0xAA, sizeof(mid_buf));
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hdib, 40, mid_buf), 24);
    EXPECT_EQ(mid_buf[24], 0xAAu);

    Duet32DibSection ds = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hdib, 84, &ds), 84);
    EXPECT_EQ(ds.dsBm.bmWidth, 16);
    EXPECT_EQ(ds.dsBm.bmHeight, 12);
    EXPECT_EQ(ds.dsBm.bmBits, 0x20001000u);
    EXPECT_EQ(ds.dsBmih.biSize, 40u);
    EXPECT_EQ(ds.dsBmih.biWidth, 16);
    EXPECT_EQ(ds.dsBmih.biHeight, -12); /* signed height preserved in dsBmih */
    EXPECT_EQ(ds.dsBmih.biBitCount, 32u);
    EXPECT_EQ(ds.dsBmih.biSizeImage, 768u);
    EXPECT_EQ(ds.dsBmih.biXPelsPerMeter, 2835);

    /* Font A/W round-trip, non-ASCII narrowing, and face-name truncation. */
    const unsigned int hfont = GDI32_KTAG_FONT | 3u;
    Duet32LogFontW in_fw = {};
    in_fw.lfHeight = -16;
    in_fw.lfWidth = 8;
    in_fw.lfWeight = 700;
    in_fw.lfItalic = 1u;
    in_fw.lfUnderline = 1u;
    in_fw.lfCharSet = 1u;
    in_fw.lfFaceName[0] = 'M';
    in_fw.lfFaceName[1] = 'o';
    in_fw.lfFaceName[2] = 'n';
    in_fw.lfFaceName[3] = 0x03A9u; /* Greek Omega: preserved in W, '?' in A */
    in_fw.lfFaceName[4] = 0u;
    EXPECT_EQ(duet_gdi32_obj_put_font_w(&tbl, hfont, &in_fw), 1);

    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hfont, 0, nullptr), 60);
    EXPECT_EQ(duet_gdi32_obj_get_w(&tbl, hfont, 0, nullptr), 92);

    Duet32LogFontA out_fa = {};
    Duet32LogFontW out_fw = {};
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hfont, 60, &out_fa), 60);
    EXPECT_EQ(duet_gdi32_obj_get_w(&tbl, hfont, 92, &out_fw), 92);
    EXPECT_EQ(out_fa.lfHeight, -16);
    EXPECT_EQ(out_fa.lfWeight, 700);
    EXPECT_EQ(out_fa.lfItalic, 1u);
    EXPECT_EQ(out_fa.lfUnderline, 1u);
    EXPECT_STREQ(out_fa.lfFaceName, "Mon?");
    EXPECT_EQ(out_fw.lfFaceName[3], 0x03A9u);
    EXPECT_EQ(out_fw.lfFaceName[4], 0u);

    /* Truncated font query leaves bytes past cb untouched. */
    unsigned char fbuf[60];
    std::memset(fbuf, 0x5A, sizeof(fbuf));
    EXPECT_EQ(duet_gdi32_obj_get_a(&tbl, hfont, 20, fbuf), 20);
    EXPECT_EQ(fbuf[20], 0x5Au);
    EXPECT_EQ(fbuf[59], 0x5Au);

    /* Capacity saturation (64 entries max). */
    Duet32GdiObjTable full_tbl = {};
    for (unsigned int i = 0u; i < DUET_GDI32_MAX_OBJECTS; ++i)
        EXPECT_EQ(duet_gdi32_obj_put_pen(&full_tbl, DUET32_GDI_PEN_TAG | (i + 1u), 0u, 1, i + 1u), 1);
    EXPECT_EQ(duet_gdi32_obj_put_pen(&full_tbl, DUET32_GDI_PEN_TAG | 0xFFFFu, 0u, 1, 0xFFFFu), 0);
    EXPECT_EQ(duet_gdi32_obj_remove(&full_tbl, DUET32_GDI_PEN_TAG | 1u), 1);
    EXPECT_EQ(duet_gdi32_obj_put_pen(&full_tbl, DUET32_GDI_PEN_TAG | 0xFFFFu, 0u, 1, 0xFFFFu), 1);
}

void test_rect_rgn_table()
{
    Duet32RgnTable tbl = {};

    /* Null rect must return NULL (0), never fake constant 0x10006. */
    EXPECT_EQ(duet_gdi32_rgn_create_rect_indirect(&tbl, nullptr), 0u);

    /* Handle-tag disjointness vs HDC / brush / pen / kernel handles. */
    EXPECT_EQ(duet_gdi32_is_rgn_handle(0x10006u), 0);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(DUET32_GDI_HDC_TAG | 1u), 0);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(DUET32_GDI_BRUSH_TAG | 1u), 0);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(DUET32_GDI_PEN_TAG | 1u), 0);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(GDI32_KTAG_MEMDC | 1u), 0);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(GDI32_KTAG_BITMAP | 1u), 0);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(GDI32_KTAG_FONT | 1u), 0);

    /* Normal rect. */
    const Duet32Rect r1_in = {10, 20, 50, 80};
    const unsigned int r1 = duet_gdi32_rgn_create_rect_indirect(&tbl, &r1_in);
    EXPECT_TRUE(r1 != 0u && r1 != 0x10006u);
    EXPECT_EQ(duet_gdi32_is_rgn_handle(r1), 1);
    Duet32Rect box = {};
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r1, &box), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_EQ(box.left, 10);
    EXPECT_EQ(box.top, 20);
    EXPECT_EQ(box.right, 50);
    EXPECT_EQ(box.bottom, 80);

    /* Inverted rect normalizes cleanly. */
    const Duet32Rect r2_in = {90, 70, 30, 15};
    const unsigned int r2 = duet_gdi32_rgn_create_rect_indirect(&tbl, &r2_in);
    EXPECT_TRUE(r2 != 0u && r2 != r1);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r2, &box), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_EQ(box.left, 30);
    EXPECT_EQ(box.top, 15);
    EXPECT_EQ(box.right, 90);
    EXPECT_EQ(box.bottom, 70);

    /* Degenerate empty rect => valid NULLREGION handle. */
    const Duet32Rect r3_in = {40, 20, 40, 60};
    const unsigned int r3 = duet_gdi32_rgn_create_rect_indirect(&tbl, &r3_in);
    EXPECT_TRUE(r3 != 0u);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r3, &box), DUET_GDI32_RGN_NULLREGION);
    EXPECT_EQ(box.left, 0);
    EXPECT_EQ(box.right, 0);

    /* Extreme INT32_MIN..INT32_MAX rect without subtraction overflow. */
    const Duet32Rect r4_in = {INT_MAX, INT_MAX, INT_MIN, INT_MIN};
    const unsigned int r4 = duet_gdi32_rgn_create_rect_indirect(&tbl, &r4_in);
    EXPECT_TRUE(r4 != 0u);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r4, &box), DUET_GDI32_RGN_SIMPLEREGION);
    EXPECT_EQ(box.left, INT_MIN);
    EXPECT_EQ(box.top, INT_MIN);
    EXPECT_EQ(box.right, INT_MAX);
    EXPECT_EQ(box.bottom, INT_MAX);

    /* Delete + double-delete + generation-tagged stale-handle rejection on reuse. */
    EXPECT_EQ(duet_gdi32_rgn_delete(&tbl, r1), 1);
    EXPECT_EQ(duet_gdi32_rgn_delete(&tbl, r1), 0);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r1, &box), DUET_GDI32_RGN_ERROR);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r2, nullptr), DUET_GDI32_RGN_ERROR);

    const unsigned int r1_reused = duet_gdi32_rgn_create_rect(&tbl, 1, 2, 3, 4);
    EXPECT_TRUE(r1_reused != 0u && r1_reused != r1);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r1, &box), DUET_GDI32_RGN_ERROR);
    EXPECT_EQ(duet_gdi32_rgn_get_box(&tbl, r1_reused, &box), DUET_GDI32_RGN_SIMPLEREGION);

    /* Pool exhaustion (32 regions max). */
    Duet32RgnTable full = {};
    unsigned int handles[DUET_GDI32_MAX_REGIONS] = {};
    for (int i = 0; i < DUET_GDI32_MAX_REGIONS; ++i)
    {
        handles[i] = duet_gdi32_rgn_create_rect(&full, i, i, i + 10, i + 10);
        EXPECT_TRUE(handles[i] != 0u);
    }
    EXPECT_EQ(duet_gdi32_rgn_create_rect(&full, 0, 0, 10, 10), 0u);
    EXPECT_EQ(duet_gdi32_rgn_delete(&full, handles[0]), 1);
    EXPECT_TRUE(duet_gdi32_rgn_create_rect(&full, 0, 0, 10, 10) != 0u);
}

} // namespace

int main()
{
    test_abi_struct_layouts();
    test_get_pixel_helpers();
    test_arc_trig_and_discretization();
    test_text_align_and_map_mode();
    test_get_object_table();
    test_rect_rgn_table();
    return duetos_host_test::finish_main("gdi32_32_parity");
}
