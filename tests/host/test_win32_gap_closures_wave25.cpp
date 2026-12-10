// SPDX-License-Identifier: MIT
//
// tests/host/test_win32_gap_closures_wave25.cpp
//
// Wave 25 Track 12 host regression test suite directly exercising the real
// freestanding Win32 helper implementations from:
//   - userland/libs/gdi32/gdi32.c          (stock brushes, ROP2, 24bpp DDB/DIB unpack, partial bands)
//   - userland/libs/gdi32_32/gdi32_32.c    (32-bit ROP2, 24bpp DDB unpack, partial bands)
//   - userland/libs/user32_32/user32_32_misc.c (DrawText wrap/align/calcrect, dirty rect, cursor, desktop)
//   - userland/libs/advapi32_32/advapi32_32_reg.c (RRF_RT_* filter, RRF_NOEXPAND/%VAR%, REGSAM rights)
//   - userland/libs/kernel32/kernel32_fs.c (iterative DOS * / ? case-insensitive glob matcher)
//   - userland/libs/kernel32/kernel32_locale.c (bounded BCP-47 <-> LCID table & locale info)
//   - userland/libs/kernel32_32/kernel32_32_misc.c (per-heap policy set/query)
//
// Compiles cleanly under both:
//   Clang-18: -std=c++23 -Wall -Wextra -Wpedantic -Werror -Wshadow
//             -Wconversion -Wsign-conversion -fsanitize=address,undefined
//   MSVC:     /std:c++23 /W4 /WX /wd4127

#include "host_test_helper.h"

#include <cstdint>
#include <cstring>

namespace gdi32_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/gdi32/gdi32.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace gdi32_w25

namespace gdi32_32_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/gdi32_32/gdi32_32.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace gdi32_32_w25

namespace user32_32_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/user32_32/user32_32_misc.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace user32_32_w25

namespace advapi32_32_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/advapi32_32/advapi32_32_reg.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace advapi32_32_w25

namespace k32_locale_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/kernel32/kernel32_locale.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace k32_locale_w25

namespace k32_fs_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/kernel32/kernel32_fs.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace k32_fs_w25

namespace k32_32_misc_w25
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/kernel32_32/kernel32_32_misc.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace k32_32_misc_w25

namespace
{

void make_wide(const char* ascii, unsigned short* out, std::size_t cap)
{
    std::size_t i = 0u;
    for (; ascii[i] != '\0' && i + 1u < cap; ++i)
        out[i] = static_cast<unsigned short>(static_cast<unsigned char>(ascii[i]));
    out[i] = 0u;
}

bool wide_eq_ascii(const unsigned short* w, const char* ascii)
{
    if (!w || !ascii)
        return false;
    std::size_t i = 0u;
    while (ascii[i] != '\0')
    {
        if (w[i] != static_cast<unsigned short>(static_cast<unsigned char>(ascii[i])))
            return false;
        ++i;
    }
    return w[i] == 0u;
}

// ---------------------------------------------------------------------------
// 1. GDI32 & GDI32_32: Stock brushes, ROP2, 24bpp DIB/DDB unpack, partial bands
// ---------------------------------------------------------------------------

void test_gdi32_stock_brushes_and_rop2()
{
    gdi32_w25::COLORREF col = 0u;
    int is_null = -1;

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_WHITE_BRUSH, 0x00112233u, &col, &is_null), 1);
    EXPECT_EQ(col, 0x00FFFFFFu);
    EXPECT_EQ(is_null, 0);

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_LTGRAY_BRUSH, 0u, &col, &is_null), 1);
    EXPECT_EQ(col, 0x00C0C0C0u);
    EXPECT_EQ(is_null, 0);

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_GRAY_BRUSH, 0u, &col, &is_null), 1);
    EXPECT_EQ(col, 0x00808080u);
    EXPECT_EQ(is_null, 0);

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_DKGRAY_BRUSH, 0u, &col, &is_null), 1);
    EXPECT_EQ(col, 0x00404040u);
    EXPECT_EQ(is_null, 0);

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_BLACK_BRUSH, 0u, &col, &is_null), 1);
    EXPECT_EQ(col, 0x00000000u);
    EXPECT_EQ(is_null, 0);

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_NULL_BRUSH, 0u, &col, &is_null), 1);
    EXPECT_EQ(is_null, 1);

    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(GDI32_STOCK_DC_BRUSH, 0xFF123456u, &col, &is_null), 1);
    EXPECT_EQ(col, 0x00123456u);
    EXPECT_EQ(is_null, 0);

    // Non-brush handle must return 0.
    EXPECT_EQ(gdi32_w25::gdi32_stock_brush_info(0xD006ULL /* WHITE_PEN */, 0u, &col, &is_null), 0);

    // ROP2 pixel ops on both 64-bit and 32-bit helpers.
    const unsigned int pen = 0x00123456u;
    const unsigned int dst = 0x00F0A50Fu;
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_BLACK, pen, dst), 0x00000000u);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_WHITE, pen, dst), 0x00FFFFFFu);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_COPYPEN, pen, dst), pen);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_NOTCOPYPEN, pen, dst), (~pen) & 0x00FFFFFFu);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_NOT, pen, dst), (~dst) & 0x00FFFFFFu);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_XORPEN, pen, dst), (dst ^ pen) & 0x00FFFFFFu);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_NOTXORPEN, pen, dst), (~(dst ^ pen)) & 0x00FFFFFFu);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_NOP, pen, dst), dst);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_MASKPEN, pen, dst), dst & pen);
    EXPECT_EQ(gdi32_w25::gdi32_rop2_apply(GDI32_R2_MERGEPEN, pen, dst), dst | pen);

    EXPECT_EQ(gdi32_32_w25::gdi32_32_rop2_apply(GDI32_32_R2_NOT, pen, dst), (~dst) & 0x00FFFFFFu);
    EXPECT_EQ(gdi32_32_w25::gdi32_32_rop2_apply(GDI32_32_R2_XORPEN, pen, dst), (dst ^ pen) & 0x00FFFFFFu);
    EXPECT_EQ(gdi32_32_w25::gdi32_32_rop2_apply(GDI32_32_R2_BLACK, pen, dst), 0x00000000u);
    EXPECT_EQ(gdi32_32_w25::gdi32_32_rop2_apply(GDI32_32_R2_WHITE, pen, dst), 0x00FFFFFFu);
}

void test_gdi32_24bpp_dib_ddb_and_partial_bands()
{
    // Width = 3 pixels at 24bpp:
    //   raw bytes = 9
    //   WORD-aligned DDB stride = 10 bytes (1 pad byte)
    //   DWORD-aligned DIB stride = 12 bytes (3 pad bytes)
    EXPECT_EQ(gdi32_w25::gdi32_ddb_stride(3, 24u), 10u);
    EXPECT_EQ(gdi32_w25::gdi32_dib_stride(3, 24u), 12u);
    EXPECT_EQ(gdi32_w25::gdi32_dib_stride(1, 24u), 4u);
    EXPECT_EQ(gdi32_w25::gdi32_ddb_stride(1, 24u), 4u);

    // 24bpp WORD-aligned DDB (3x2): row 0 = [Red, Green, Blue], row 1 = [Yellow, Cyan, Magenta].
    const unsigned char ddb24[2 * 10] = {
        // Row 0 (9 bytes + 1 pad byte 0xEE)
        0x00u, 0x00u, 0xFFu, // (0,0) Red   (B=00, G=00, R=FF)
        0x00u, 0xFFu, 0x00u, // (1,0) Green (B=00, G=FF, R=00)
        0xFFu, 0x00u, 0x00u, // (2,0) Blue  (B=FF, G=00, R=00)
        0xEEu,               // WORD pad
        // Row 1 (9 bytes + 1 pad byte 0xDD)
        0x00u, 0xFFu, 0xFFu, // (0,1) Yellow
        0xFFu, 0xFFu, 0x00u, // (1,1) Cyan
        0xFFu, 0x00u, 0xFFu, // (2,1) Magenta
        0xDDu,               // WORD pad
    };

    gdi32_w25::DWORD bgra64[6] = {};
    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_ddb_to_bgra(ddb24, 3, 2, bgra64), 2);
    EXPECT_EQ(bgra64[0], 0xFFFF0000u);
    EXPECT_EQ(bgra64[1], 0xFF00FF00u);
    EXPECT_EQ(bgra64[2], 0xFF0000FFu);
    EXPECT_EQ(bgra64[3], 0xFFFFFF00u);
    EXPECT_EQ(bgra64[4], 0xFF00FFFFu);
    EXPECT_EQ(bgra64[5], 0xFFFF00FFu);

    unsigned int bgra32[6] = {};
    EXPECT_EQ(gdi32_32_w25::gdi32_32_unpack_24bpp_ddb_to_bgra(ddb24, 3, 2, bgra32), 2);
    for (int i = 0; i < 6; ++i)
        EXPECT_EQ(bgra32[i], bgra64[i]);

    // 24bpp DWORD-aligned bottom-up DIB (3x4, stride = 12) streamed in TWO partial bands:
    //   Band A: start_scan=0, scan_lines=2 -> fills bottom two rows (y=3, y=2)
    //   Band B: start_scan=2, scan_lines=5 (clamped to 2) -> fills top two rows (y=1, y=0)
    unsigned char band_a[2 * 12] = {};
    // scanline 0 -> bottom row y=3: pixel(0,3) = RGB(0x11, 0x22, 0x33) -> BGR [0x33, 0x22, 0x11]
    band_a[0] = 0x33u;
    band_a[1] = 0x22u;
    band_a[2] = 0x11u;
    // scanline 1 -> row y=2: pixel(1,2) = RGB(0x44, 0x55, 0x66)
    band_a[12 + 3] = 0x66u;
    band_a[12 + 4] = 0x55u;
    band_a[12 + 5] = 0x44u;

    unsigned char band_b[2 * 12] = {};
    // scanline 2 -> row y=1: pixel(2,1) = RGB(0x77, 0x88, 0x99)
    band_b[6] = 0x99u;
    band_b[7] = 0x88u;
    band_b[8] = 0x77u;
    // scanline 3 -> top row y=0: pixel(0,0) = RGB(0xAA, 0xBB, 0xCC)
    band_b[12 + 0] = 0xCCu;
    band_b[12 + 1] = 0xBBu;
    band_b[12 + 2] = 0xAAu;

    gdi32_w25::DWORD canvas[3 * 4] = {};
    for (int i = 0; i < 12; ++i)
        canvas[i] = 0xDEADBEEFu;

    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_a, sizeof(band_a), 3, 4, 0u, 2u, canvas, 12u), 2);
    // Rows y=0 and y=1 must remain untouched sentinel pixels after band A.
    EXPECT_EQ(canvas[0], 0xDEADBEEFu);
    EXPECT_EQ(canvas[5], 0xDEADBEEFu);
    // Rows y=2 and y=3 must contain unpacked band A pixels.
    EXPECT_EQ(canvas[3 * 3 + 0], 0xFF112233u);
    EXPECT_EQ(canvas[2 * 3 + 1], 0xFF445566u);

    // Band B requests 5 lines starting at scan 2 -> clamps to 2 lines cleanly.
    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_b, sizeof(band_b), 3, 4, 2u, 5u, canvas, 12u), 2);
    EXPECT_EQ(canvas[1 * 3 + 2], 0xFF778899u);
    EXPECT_EQ(canvas[0 * 3 + 0], 0xFFAABBCCu);
    // Earlier band A rows stay intact.
    EXPECT_EQ(canvas[3 * 3 + 0], 0xFF112233u);

    // Top-down partial band (height_signed = -4, start_scan = 1, scan_lines = 2 -> rows y=1, y=2).
    for (int i = 0; i < 12; ++i)
        canvas[i] = 0xCAFEBABEu;
    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_a, sizeof(band_a), 3, -4, 1u, 2u, canvas, 12u), 2);
    EXPECT_EQ(canvas[0], 0xCAFEBABEu);
    EXPECT_EQ(canvas[1 * 3 + 0], 0xFF112233u);
    EXPECT_EQ(canvas[2 * 3 + 1], 0xFF445566u);
    EXPECT_EQ(canvas[3 * 3 + 0], 0xCAFEBABEu);

    // Bounds rejection checks.
    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_a, 10u /* short */, 3, 4, 0u, 2u, canvas, 12u), 0);
    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_a, sizeof(band_a), 3, 4, 4u /* OOB */, 1u, canvas, 12u),
              0);
    EXPECT_EQ(gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_a, sizeof(band_a), 3, 4, 0u, 0u, canvas, 12u), 0);
    EXPECT_EQ(
        gdi32_w25::gdi32_unpack_24bpp_dib_to_bgra(band_a, sizeof(band_a), 3, -2147483647 - 1, 0u, 1u, canvas, 12u), 0);

    // Band clamp & row-index mapping checks (64-bit & 32-bit parity).
    unsigned int out_start = 0u, out_lines = 0u, out_row = 0u;
    EXPECT_EQ(gdi32_32_w25::gdi32_32_dib_band_clamp(10, 4u, 8u, &out_start, &out_lines), 1);
    EXPECT_EQ(out_start, 4u);
    EXPECT_EQ(out_lines, 6u);
    EXPECT_EQ(gdi32_32_w25::gdi32_32_dib_band_clamp(10, 10u, 1u, &out_start, &out_lines), 0);
    // Bottom-up 10-row image, band [4, 10) covers top-down sy_rel = 0..5 (full_scan 9..4).
    EXPECT_EQ(gdi32_32_w25::gdi32_32_dib_band_row_index(0, 10, 0, 4u, 6u, &out_row), 1);
    EXPECT_EQ(out_row, 5u);
    EXPECT_EQ(gdi32_32_w25::gdi32_32_dib_band_row_index(0, 10, 5, 4u, 6u, &out_row), 1);
    EXPECT_EQ(out_row, 0u);
    EXPECT_EQ(gdi32_32_w25::gdi32_32_dib_band_row_index(0, 10, 6, 4u, 6u, &out_row), 0);
}

// ---------------------------------------------------------------------------
// 2. USER32_32: DrawText word-wrap/alignment/calcrect, dirty rect, cursor, desktop
// ---------------------------------------------------------------------------

void test_user32_32_draw_text_layout()
{
    const char* msg = "Hello world from DuetOS";
    const unsigned msg_len = static_cast<unsigned>(std::strlen(msg));
    user32_32_w25::user32_rect rc = {10, 20, 110, 120}; // 100x100 px -> 12 chars/line at 8px/char
    user32_32_w25::User32DrawTextLayout lay{};
    user32_32_w25::user32_rect calc = rc;

    // DT_WORDBREAK + DT_CENTER + DT_VCENTER + DT_CALCRECT
    const unsigned fmt = USER32_32_DT_WORDBREAK | USER32_32_DT_CENTER | USER32_32_DT_VCENTER | USER32_32_DT_CALCRECT;
    const int h = user32_32_w25::user32_32_layout_text(msg, msg_len, &rc, fmt, 8, 16, &lay, &calc);
    // "Hello world" (11 chars) / "from DuetOS" (11 chars) -> 2 lines, 32px tall, 88px wide
    EXPECT_EQ(lay.line_count, 2u);
    EXPECT_EQ(h, 32);
    EXPECT_EQ(lay.lines[0].len, 11u);
    EXPECT_EQ(lay.lines[1].len, 11u);
    EXPECT_EQ(std::memcmp(msg + lay.lines[0].start, "Hello world", 11u), 0);
    EXPECT_EQ(std::memcmp(msg + lay.lines[1].start, "from DuetOS", 11u), 0);
    // Horizontal center: 10 + (100 - 88) / 2 = 16
    EXPECT_EQ(lay.lines[0].x, 16);
    EXPECT_EQ(lay.lines[1].x, 16);
    // Vertical center: 20 + (100 - 32) / 2 = 54, line 1 at 70
    EXPECT_EQ(lay.lines[0].y, 54);
    EXPECT_EQ(lay.lines[1].y, 70);
    // DT_CALCRECT bounds: right = 10 + 88 = 98, bottom = 20 + 32 = 52
    EXPECT_EQ(calc.left, 10);
    EXPECT_EQ(calc.top, 20);
    EXPECT_EQ(calc.right, 98);
    EXPECT_EQ(calc.bottom, 52);

    // DT_RIGHT + DT_BOTTOM with explicit CRLF
    const char* two = "Hi\r\nThere";
    const unsigned fmt_rb = USER32_32_DT_RIGHT | USER32_32_DT_BOTTOM;
    const int h2 = user32_32_w25::user32_32_layout_text(two, static_cast<unsigned>(std::strlen(two)), &rc, fmt_rb, 8,
                                                        16, &lay, nullptr);
    EXPECT_EQ(h2, 32);
    EXPECT_EQ(lay.line_count, 2u);
    EXPECT_EQ(lay.lines[0].x, 110 - 16); // "Hi" = 16px
    EXPECT_EQ(lay.lines[1].x, 110 - 40); // "There" = 40px
    EXPECT_EQ(lay.lines[0].y, 120 - 32);
    EXPECT_EQ(lay.lines[1].y, 120 - 16);

    // Overlong single token with DT_WORDBREAK must hard-break without infinite loop.
    const char* solid = "ABCDEFGHIJ";
    user32_32_w25::user32_rect narrow = {0, 0, 24, 100}; // 3 chars per line
    const int h3 =
        user32_32_w25::user32_32_layout_text(solid, 10u, &narrow, USER32_32_DT_WORDBREAK, 8, 10, &lay, nullptr);
    EXPECT_EQ(lay.line_count, 4u); // 3 + 3 + 3 + 1
    EXPECT_EQ(h3, 40);
    EXPECT_EQ(lay.lines[3].len, 1u);

    // DT_SINGLELINE ignores newline and keeps 1 line.
    const int h4 =
        user32_32_w25::user32_32_layout_text(two, static_cast<unsigned>(std::strlen(two)), &rc,
                                             USER32_32_DT_SINGLELINE | USER32_32_DT_WORDBREAK, 8, 16, &lay, nullptr);
    EXPECT_EQ(lay.line_count, 1u);
    EXPECT_EQ(h4, 16);
}

void test_user32_32_dirty_rects_cursor_and_desktop()
{
    user32_32_w25::User32DirtyTable tbl{};
    const user32_32_w25::user32_rect client = {0, 0, 320, 240};
    user32_32_w25::user32_rect out{};
    int erase = 0;

    // Clean window reports no update rect.
    EXPECT_EQ(user32_32_w25::user32_32_dirty_get_update_rect(&tbl, 0x101u, &client, &out, &erase), 0);

    // Partial invalidation + bounding union.
    const user32_32_w25::user32_rect r1 = {10, 20, 50, 60};
    const user32_32_w25::user32_rect r2 = {40, 10, 90, 80};
    EXPECT_EQ(user32_32_w25::user32_32_dirty_invalidate(&tbl, 0x101u, &r1, 0), 1);
    EXPECT_EQ(user32_32_w25::user32_32_dirty_invalidate(&tbl, 0x101u, &r2, 1), 1);
    EXPECT_EQ(user32_32_w25::user32_32_dirty_get_update_rect(&tbl, 0x101u, &client, &out, &erase), 1);
    EXPECT_EQ(out.left, 10);
    EXPECT_EQ(out.top, 10);
    EXPECT_EQ(out.right, 90);
    EXPECT_EQ(out.bottom, 80);
    EXPECT_EQ(erase, 1);

    // Strip validation trims top half [10,10,90,40) -> leaves [10,40,90,80).
    const user32_32_w25::user32_rect v1 = {10, 10, 90, 40};
    EXPECT_EQ(user32_32_w25::user32_32_dirty_validate(&tbl, 0x101u, &v1), 1);
    EXPECT_EQ(user32_32_w25::user32_32_dirty_get_update_rect(&tbl, 0x101u, &client, &out, &erase), 1);
    EXPECT_EQ(out.top, 40);
    EXPECT_EQ(out.bottom, 80);

    // Full validation clears dirty state completely.
    EXPECT_EQ(user32_32_w25::user32_32_dirty_validate(&tbl, 0x101u, nullptr), 1);
    EXPECT_EQ(user32_32_w25::user32_32_dirty_get_update_rect(&tbl, 0x101u, &client, &out, &erase), 0);

    // NULL invalidation marks full client rect dirty.
    EXPECT_EQ(user32_32_w25::user32_32_dirty_invalidate(&tbl, 0x101u, nullptr, 1), 1);
    EXPECT_EQ(user32_32_w25::user32_32_dirty_get_update_rect(&tbl, 0x101u, &client, &out, &erase), 1);
    EXPECT_EQ(out.right, 320);
    EXPECT_EQ(out.bottom, 240);

    // Cursor state round-trip and shape mapping.
    user32_32_w25::User32CursorState cst = {USER32_32_IDC_ARROW};
    EXPECT_EQ(user32_32_w25::user32_32_cursor_get_state(&cst), USER32_32_IDC_ARROW);
    EXPECT_EQ(user32_32_w25::user32_32_cursor_set_state(&cst, USER32_32_IDC_IBEAM), USER32_32_IDC_ARROW);
    EXPECT_EQ(user32_32_w25::user32_32_cursor_get_state(&cst), USER32_32_IDC_IBEAM);
    EXPECT_EQ(user32_32_w25::user32_32_cursor_to_gdi_shape(USER32_32_IDC_IBEAM), 1u);
    EXPECT_EQ(user32_32_w25::user32_32_cursor_to_gdi_shape(USER32_32_IDC_HAND), 2u);
    EXPECT_EQ(user32_32_w25::user32_32_cursor_to_gdi_shape(USER32_32_IDC_WAIT), 3u);
    EXPECT_EQ(user32_32_w25::user32_32_cursor_to_gdi_shape(300u /* custom RGBA cursor */), 300u);

    // Desktop rect query helper.
    user32_32_w25::user32_rect desk{};
    EXPECT_EQ(user32_32_w25::user32_32_desktop_rect(1920, 1080, &desk), 1);
    EXPECT_EQ(desk.left, 0);
    EXPECT_EQ(desk.top, 0);
    EXPECT_EQ(desk.right, 1920);
    EXPECT_EQ(desk.bottom, 1080);
    EXPECT_EQ(user32_32_w25::user32_32_desktop_rect(0, 0, &desk), 1);
    EXPECT_EQ(desk.right, 1024);
    EXPECT_EQ(desk.bottom, 768);
}

// ---------------------------------------------------------------------------
// 3. ADVAPI32_32: RRF_RT_* filtering, RRF_NOEXPAND, and REGSAM rights
// ---------------------------------------------------------------------------

void test_advapi32_32_rrf_and_regsam()
{
    // RRF_RT_REG_EXPAND_SZ without RRF_NOEXPAND (and != RRF_RT_ANY) is invalid.
    EXPECT_EQ(advapi32_32_w25::reg_rrf_validate_flags(RRF_RT_REG_EXPAND_SZ), ERROR_INVALID_PARAMETER);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_validate_flags(RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND), ERROR_SUCCESS);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_validate_flags(RRF_RT_ANY), ERROR_SUCCESS);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_validate_flags(RRF_RT_REG_DWORD | RRF_RT_REG_QWORD), ERROR_SUCCESS);

    // Type-mask filtering.
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_SZ, REG_SZ), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_SZ, REG_DWORD), 0);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_DWORD, REG_DWORD), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_DWORD, REG_QWORD), 0);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_QWORD, REG_QWORD), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_BINARY, REG_BINARY), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_REG_BINARY, REG_SZ), 0);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(RRF_RT_ANY, REG_QWORD), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rrf_type_allowed(0u, REG_BINARY), 1);

    // %VAR% expansion for REG_EXPAND_SZ (case-insensitive + unknown preserved).
    char expanded[128] = {};
    const char* raw_env = "%systemroot%\\System32;%UNKNOWN_TOKEN%;%TEMP%";
    const unsigned exp_len = advapi32_32_w25::reg_expand_env_a(raw_env, static_cast<unsigned>(std::strlen(raw_env)),
                                                               expanded, static_cast<unsigned>(sizeof(expanded)));
    EXPECT_STREQ(expanded, "C:\\Windows\\System32;%UNKNOWN_TOKEN%;C:\\Temp");
    EXPECT_EQ(exp_len, static_cast<unsigned>(std::strlen(expanded)) + 1u);

    // Per-handle REGSAM tracking: KEY_READ denies writes/deletes; KEY_WRITE allows them.
    advapi32_32_w25::RegHandleRightsTable rtbl{};
    const unsigned h_ro = 0x600u;
    const unsigned h_rw = 0x601u;
    advapi32_32_w25::reg_rights_record(&rtbl, h_ro, REG_KEY_READ);
    advapi32_32_w25::reg_rights_record(&rtbl, h_rw, REG_KEY_READ | REG_KEY_WRITE);

    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_ro, REG_KEY_QUERY_VALUE), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_ro, REG_KEY_ENUMERATE_SUB_KEYS), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_ro, REG_KEY_SET_VALUE), 0);
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_ro, REG_KEY_CREATE_SUB_KEY), 0);
    EXPECT_EQ(advapi32_32_w25::reg_rights_can_delete(&rtbl, h_ro), 0);

    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_rw, REG_KEY_SET_VALUE), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_rw, REG_KEY_CREATE_SUB_KEY), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rights_can_delete(&rtbl, h_rw), 1);

    // Predefined root handles pass through to kernel policy.
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, 0x80000002u /* HKLM */, REG_KEY_SET_VALUE), 1);

    // Closing a handle removes its tracked slot.
    advapi32_32_w25::reg_rights_remove(&rtbl, h_ro);
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&rtbl, h_ro, REG_KEY_SET_VALUE), 1);

    // REG_EXPAND_SZ expansion overflow: the return value reports the full
    // required size (> dst_cap) so callers can return ERROR_MORE_DATA.
    char small[8] = {};
    const char* ovf_src = "%SystemRoot%\\x";
    const unsigned need_len =
        advapi32_32_w25::reg_expand_env_a(ovf_src, static_cast<unsigned>(std::strlen(ovf_src)), small, 8u);
    EXPECT_EQ(need_len, 13u); // 12 chars of expansion + NUL
    EXPECT_TRUE(need_len > 8u);
    EXPECT_EQ(small[7], '\0');

    // Full rights table fails closed: no eviction of an existing entry.
    advapi32_32_w25::RegHandleRightsTable ftbl{};
    for (unsigned i = 0; i < 16u; ++i)
        EXPECT_EQ(advapi32_32_w25::reg_rights_record(&ftbl, 0x700u + i, REG_KEY_READ), 1);
    EXPECT_EQ(advapi32_32_w25::reg_rights_record(&ftbl, 0x7FFu, REG_KEY_READ | REG_KEY_WRITE), 0);
    EXPECT_EQ(advapi32_32_w25::reg_rights_check(&ftbl, 0x700u, REG_KEY_SET_VALUE), 0);

    // Large text value: narrow bytes at buf[n..2n) widen in place to UTF-16LE
    // (the RegQueryValueExW path for values above REG_DATA_MAX).
    constexpr unsigned kBig = 600u;
    static unsigned char big[kBig * 2u];
    for (unsigned char& b : big)
        b = 0xEEu;
    for (unsigned i = 0; i < kBig; ++i)
        big[kBig + i] = static_cast<unsigned char>('A' + (i % 26u));
    big[kBig + kBig - 1u] = 0u;
    advapi32_32_w25::reg_widen_tail_inplace(big, kBig);
    bool widen_ok = true;
    for (unsigned i = 0; i < kBig; ++i)
    {
        const unsigned char want = (i == kBig - 1u) ? 0u : static_cast<unsigned char>('A' + (i % 26u));
        if (big[2u * i] != want || big[2u * i + 1u] != 0u)
            widen_ok = false;
    }
    EXPECT_TRUE(widen_ok);
}

// ---------------------------------------------------------------------------
// 4. KERNEL32_FS: DOS * / ? case-insensitive wildcard glob matcher
// ---------------------------------------------------------------------------

void test_kernel32_fs_dos_glob()
{
    using k32_fs_w25::duet_win32_dos_glob_match;

    // Exact & case-insensitive ASCII matching.
    EXPECT_EQ(duet_win32_dos_glob_match("ReadMe.txt", "readme.TXT"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("ReadMe.txt", "readme.md"), 0);

    // '*' wildcard.
    EXPECT_EQ(duet_win32_dos_glob_match("*.txt", "notes.TXT"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("*.txt", "notes.txt.bak"), 0);
    EXPECT_EQ(duet_win32_dos_glob_match("app*.dll", "AppCore.DLL"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("*a*b*c*", "xxAyyBzzCww"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("*a*b*c*", "xxAyyBzz"), 0);

    // '?' single-char wildcard.
    EXPECT_EQ(duet_win32_dos_glob_match("log_?.txt", "LOG_7.TXT"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("log_?.txt", "log_.txt"), 0);
    EXPECT_EQ(duet_win32_dos_glob_match("log_?.txt", "log_12.txt"), 0);

    // Win32 DOS quirks: "*.*", trailing ".*", trailing "*.", empty pattern.
    EXPECT_EQ(duet_win32_dos_glob_match("*.*", "encodings"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("*.*", "a.b"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("*.*", ""), 0);
    EXPECT_EQ(duet_win32_dos_glob_match("foo.*", "foo"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("foo.*", "FOO.exe"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("foo.*", "foobar"), 0);
    EXPECT_EQ(duet_win32_dos_glob_match("foo*.", "foobar"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("foo*.", "foo.txt"), 0);
    EXPECT_EQ(duet_win32_dos_glob_match("", "anything.bin"), 1);
    EXPECT_EQ(duet_win32_dos_glob_match("*", nullptr), 0);

    // Pathological repeated stars must terminate immediately with O(1) stack.
    EXPECT_EQ(duet_win32_dos_glob_match("*a*a*a*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 0);
    EXPECT_EQ(duet_win32_dos_glob_match("*a*a*a*b", "aaaaaab"), 1);
}

// ---------------------------------------------------------------------------
// 5. KERNEL32_LOCALE: Bounded BCP-47 <-> LCID table & locale metadata
// ---------------------------------------------------------------------------

void test_kernel32_locale_table()
{
    struct ExpectedLocale
    {
        const char* bcp47;
        unsigned long lcid;
        const char* dec;
        const char* iso639;
        const char* iso3166;
    };
    const ExpectedLocale cases[] = {
        {"", 0x007FUL, ".", "iv", "IV"},      {"en-US", 0x0409UL, ".", "en", "US"},
        {"en-GB", 0x0809UL, ".", "en", "GB"}, {"de-DE", 0x0407UL, ",", "de", "DE"},
        {"fr-FR", 0x040CUL, ",", "fr", "FR"}, {"es-ES", 0x0C0AUL, ",", "es", "ES"},
        {"it-IT", 0x0410UL, ",", "it", "IT"}, {"pt-BR", 0x0416UL, ",", "pt", "BR"},
        {"ja-JP", 0x0411UL, ".", "ja", "JP"}, {"zh-CN", 0x0804UL, ".", "zh", "CN"},
        {"ko-KR", 0x0412UL, ".", "ko", "KR"},
    };

    for (const ExpectedLocale& tc : cases)
    {
        unsigned short wname[16] = {};
        make_wide(tc.bcp47, wname, 16u);
        k32_locale_w25::DWORD err = 0u;
        EXPECT_EQ(k32_locale_w25::duet_locale_is_valid_name(wname), 1);
        EXPECT_EQ(k32_locale_w25::duet_locale_is_valid_lcid(tc.lcid), 1);
        EXPECT_EQ(k32_locale_w25::duet_locale_name_to_lcid(wname, &err), tc.lcid);
        EXPECT_EQ(err, 0u);

        // Round-trip LCID -> BCP-47 name (probe size then copy).
        const int need = k32_locale_w25::duet_lcid_to_locale_name(tc.lcid, nullptr, 0, &err);
        EXPECT_EQ(need, static_cast<int>(std::strlen(tc.bcp47)) + 1);
        unsigned short out_name[16] = {};
        const int got = k32_locale_w25::duet_lcid_to_locale_name(tc.lcid, out_name, 16, &err);
        EXPECT_EQ(got, need);
        EXPECT_TRUE(wide_eq_ascii(out_name, tc.bcp47));

        // Verify per-locale metadata via duet_locale_query_entry_str.
        const k32_locale_w25::DuetosLocaleEntry* e = k32_locale_w25::duet_locale_find_by_lcid(tc.lcid);
        EXPECT_TRUE(e != nullptr);
        unsigned short val[32] = {};
        EXPECT_TRUE(k32_locale_w25::duet_locale_query_entry_str(e, 0x000EUL /* LOCALE_SDECIMAL */, val, 32) > 0);
        EXPECT_TRUE(wide_eq_ascii(val, tc.dec));
        EXPECT_TRUE(k32_locale_w25::duet_locale_query_entry_str(e, 0x0059UL /* LOCALE_SISO639LANGNAME */, val, 32) > 0);
        EXPECT_TRUE(wide_eq_ascii(val, tc.iso639));
        EXPECT_TRUE(k32_locale_w25::duet_locale_query_entry_str(e, 0x005AUL /* LOCALE_SISO3166CTRYNAME */, val, 32) >
                    0);
        EXPECT_TRUE(wide_eq_ascii(val, tc.iso3166));
    }

    // Case-insensitive BCP-47 and neutral tags.
    unsigned short wci[16] = {};
    k32_locale_w25::DWORD err = 0u;
    make_wide("DE-de", wci, 16u);
    EXPECT_EQ(k32_locale_w25::duet_locale_name_to_lcid(wci, &err), 0x0407UL);
    make_wide("ja", wci, 16u);
    EXPECT_EQ(k32_locale_w25::duet_locale_name_to_lcid(wci, &err), 0x0411UL);

    // Unknown locale name & LCID fail with ERROR_INVALID_PARAMETER (87).
    make_wide("xx-ZZ", wci, 16u);
    EXPECT_EQ(k32_locale_w25::duet_locale_is_valid_name(wci), 0);
    EXPECT_EQ(k32_locale_w25::duet_locale_name_to_lcid(wci, &err), 0UL);
    EXPECT_EQ(err, 87u);

    unsigned short small_buf[3] = {};
    EXPECT_EQ(k32_locale_w25::duet_lcid_to_locale_name(0x0407UL, small_buf, 3, &err), 0);
    EXPECT_EQ(err, 122u /* ERROR_INSUFFICIENT_BUFFER */);
    EXPECT_EQ(k32_locale_w25::duet_lcid_to_locale_name(0x9999UL, small_buf, 3, &err), 0);
    EXPECT_EQ(err, 87u /* ERROR_INVALID_PARAMETER */);
}

// ---------------------------------------------------------------------------
// 6. KERNEL32_32_MISC: Per-heap policy tracking (HeapSet/QueryInformation)
// ---------------------------------------------------------------------------

void test_kernel32_32_heap_policy()
{
    k32_32_misc_w25::K32_32_HeapPolicyTable tbl{};
    k32_32_misc_w25::DWORD err = 0u;
    const unsigned heap = 0x50000000u;

    // Set LFH (2) and read back.
    const unsigned char lfh[4] = {2u, 0u, 0u, 0u};
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_policy_set(&tbl, heap, K32_32_HEAP_COMPAT_INFO, lfh, 4u, &err), 1);
    unsigned char out[4] = {};
    unsigned ret_len = 0u;
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_policy_query(&tbl, heap, K32_32_HEAP_COMPAT_INFO, out, 4u, &ret_len, &err),
              1);
    EXPECT_EQ(ret_len, 4u);
    EXPECT_EQ(out[0], 2u);

    // Short query buffer reports ERROR_INSUFFICIENT_BUFFER (122) + ReturnLength = 4.
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_policy_query(&tbl, heap, K32_32_HEAP_COMPAT_INFO, out, 2u, &ret_len, &err),
              0);
    EXPECT_EQ(err, 122u);
    EXPECT_EQ(ret_len, 4u);

    // Invalid compat value (> 2) rejected with ERROR_INVALID_PARAMETER (87).
    const unsigned char bad_mode[4] = {9u, 0u, 0u, 0u};
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_policy_set(&tbl, heap, K32_32_HEAP_COMPAT_INFO, bad_mode, 4u, &err), 0);
    EXPECT_EQ(err, 87u);

    // HeapEnableTerminationOnCorruption requires NULL info and length 0.
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_policy_set(&tbl, heap, K32_32_HEAP_ENABLE_TERM_ON_CORRUPT, lfh, 4u, &err),
              0);
    EXPECT_EQ(err, 87u);
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_terminate_enabled(&tbl, heap), 0);
    EXPECT_EQ(
        k32_32_misc_w25::k32_32_heap_policy_set(&tbl, heap, K32_32_HEAP_ENABLE_TERM_ON_CORRUPT, nullptr, 0u, &err), 1);
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_terminate_enabled(&tbl, heap), 1);

    // Unknown class fails closed.
    EXPECT_EQ(k32_32_misc_w25::k32_32_heap_policy_set(&tbl, heap, 99, nullptr, 0u, &err), 0);
    EXPECT_EQ(err, 87u);
}

} // namespace

int main()
{
    test_gdi32_stock_brushes_and_rop2();
    test_gdi32_24bpp_dib_ddb_and_partial_bands();
    test_user32_32_draw_text_layout();
    test_user32_32_dirty_rects_cursor_and_desktop();
    test_advapi32_32_rrf_and_regsam();
    test_kernel32_fs_dos_glob();
    test_kernel32_locale_table();
    test_kernel32_32_heap_policy();
    return duetos_host_test::finish_main("win32_gap_closures_wave25");
}
