/*
 * userland/libs/gdi32_32/gdi32_32.c
 *
 * Freestanding DuetOS gdi32.dll (i386 / PE32 variant) — the drawing
 * surface, bridged to the compositor's per-window display list and
 * kernel off-screen GDI surfaces over SYS_GDI_* the same way the
 * 64-bit userland/libs/gdi32/gdi32.c is.
 *
 * Pens and brushes stay self-describing (duet32_gdi_abi.h) so both
 * user32.dll (FillRect/FrameRect/GetSysColorBrush) and gdi32.dll
 * speak one handle encoding without leaking. Off-screen DCs, bitmaps,
 * DIB sections, BitBlt/StretchBlt, and fonts route directly to the
 * kernel object tables via SYS_GDI_*.
 *
 * The typedefs, syscall numbers, handle encodings and draw cores are
 * in gdi32_32_internal.h and gdi32_32_dib.h.
 */

#include "../common/duet_gdi32_32_helpers.h"
#ifndef DUETOS_WAVE25_HOST_TEST
#include "gdi32_32_internal.h"
#endif

#define SYS_GDI_BITBLT 102
#define SYS_GDI_GET_TEXT_METRICS 226
#define SYS_GDI_SET_ROP2 229

#define DUET_GDI32_STOCK_DC_BRUSH 0x00010012u

#define GDI32_32_R2_BLACK 1
#define GDI32_32_R2_NOTMERGEPEN 2
#define GDI32_32_R2_MASKNOTPEN 3
#define GDI32_32_R2_NOTCOPYPEN 4
#define GDI32_32_R2_MASKPENNOT 5
#define GDI32_32_R2_NOT 6
#define GDI32_32_R2_XORPEN 7
#define GDI32_32_R2_NOTMASKPEN 8
#define GDI32_32_R2_MASKPEN 9
#define GDI32_32_R2_NOTXORPEN 10
#define GDI32_32_R2_NOP 11
#define GDI32_32_R2_MERGENOTPEN 12
#define GDI32_32_R2_COPYPEN 13
#define GDI32_32_R2_MERGEPENNOT 14
#define GDI32_32_R2_MERGEPEN 15
#define GDI32_32_R2_WHITE 16

/* Pure 32-bit ROP2 colour evaluator (all 16 Win32 ROP2 modes). */
static inline unsigned int gdi32_32_rop2_apply(int rop2, unsigned int pen, unsigned int dst)
{
    const unsigned int p = pen & 0x00FFFFFFu;
    const unsigned int d = dst & 0x00FFFFFFu;
    switch (rop2)
    {
    case GDI32_32_R2_BLACK:
        return 0x00000000u;
    case GDI32_32_R2_NOTMERGEPEN:
        return (~(d | p)) & 0x00FFFFFFu;
    case GDI32_32_R2_MASKNOTPEN:
        return (d & ~p) & 0x00FFFFFFu;
    case GDI32_32_R2_NOTCOPYPEN:
        return (~p) & 0x00FFFFFFu;
    case GDI32_32_R2_MASKPENNOT:
        return (p & ~d) & 0x00FFFFFFu;
    case GDI32_32_R2_NOT:
        return (~d) & 0x00FFFFFFu;
    case GDI32_32_R2_XORPEN:
        return (d ^ p) & 0x00FFFFFFu;
    case GDI32_32_R2_NOTMASKPEN:
        return (~(d & p)) & 0x00FFFFFFu;
    case GDI32_32_R2_MASKPEN:
        return (d & p) & 0x00FFFFFFu;
    case GDI32_32_R2_NOTXORPEN:
        return (~(d ^ p)) & 0x00FFFFFFu;
    case GDI32_32_R2_NOP:
        return d;
    case GDI32_32_R2_MERGENOTPEN:
        return (d | ~p) & 0x00FFFFFFu;
    case GDI32_32_R2_COPYPEN:
        return p;
    case GDI32_32_R2_MERGEPENNOT:
        return (p | ~d) & 0x00FFFFFFu;
    case GDI32_32_R2_MERGEPEN:
        return (d | p) & 0x00FFFFFFu;
    case GDI32_32_R2_WHITE:
        return 0x00FFFFFFu;
    default:
        return p;
    }
}

/* Pure 32-bit partial scanline-band validation & clamping (zero 64-bit div). */
static inline int gdi32_32_dib_band_clamp(int abs_h, unsigned int start_scan, unsigned int scan_lines,
                                          unsigned int* out_start, unsigned int* out_lines)
{
    if (abs_h <= 0 || scan_lines == 0u || start_scan >= (unsigned int)abs_h)
        return 0;
    const unsigned int avail = (unsigned int)abs_h - start_scan;
    const unsigned int clamped = (scan_lines > avail) ? avail : scan_lines;
    if (out_start)
        *out_start = start_scan;
    if (out_lines)
        *out_lines = clamped;
    return 1;
}

static inline int gdi32_32_dib_band_row_index(int top_down, int abs_h, int sy_rel, unsigned int band_start,
                                              unsigned int band_lines, unsigned int* out_band_row)
{
    if (abs_h <= 0 || sy_rel < 0 || sy_rel >= abs_h || band_lines == 0u)
        return 0;
    const unsigned int full_scan = top_down ? (unsigned int)sy_rel : (unsigned int)(abs_h - 1 - sy_rel);
    if (full_scan < band_start || full_scan - band_start >= band_lines)
        return 0;
    if (out_band_row)
        *out_band_row = full_scan - band_start;
    return 1;
}

/* Pure 32-bit 24bpp BGR row unpacker into 32bpp BGRA (`0xFFRRGGBB`). */
static inline int gdi32_32_unpack_24bpp_row_to_bgra(const unsigned char* src_row, unsigned int src_row_bytes,
                                                    unsigned int* dst_bgra, int width)
{
    if (!src_row || !dst_bgra || width <= 0 || width > 0x07FFFFF0)
        return 0;
    if (src_row_bytes < (unsigned int)width * 3u)
        return 0;
    for (int x = 0; x < width; ++x)
    {
        const unsigned int off = (unsigned int)x * 3u;
        dst_bgra[x] = ((unsigned int)src_row[off]) | ((unsigned int)src_row[off + 1u] << 8) |
                      ((unsigned int)src_row[off + 2u] << 16) | 0xFF000000u;
    }
    return 1;
}

/* Pure 32-bit WORD-aligned top-down 24bpp DDB unpacker into 32bpp BGRA. */
static inline int gdi32_32_unpack_24bpp_ddb_to_bgra(const unsigned char* src_bits, int width, int height,
                                                    unsigned int* dst_bgra)
{
    if (!src_bits || !dst_bgra || width <= 0 || height <= 0)
        return 0;
    const int stride = duet_gdi32_ddb_width_bytes(width, 24u);
    if (stride <= 0)
        return 0;
    const unsigned int ustride = (unsigned int)stride;
    const unsigned int uw = (unsigned int)width;
    for (int y = 0; y < height; ++y)
    {
        const unsigned char* srow = src_bits + (unsigned int)y * ustride;
        unsigned int* drow = dst_bgra + (unsigned int)y * uw;
        if (!gdi32_32_unpack_24bpp_row_to_bgra(srow, ustride, drow, width))
            return 0;
    }
    return height;
}

#ifndef DUETOS_WAVE25_HOST_TEST

/* Bounded per-process state backing GetObjectA/W, per-DC TextAlign /
 * MapMode, and user-mode RectRgn handles. */
static Duet32GdiObjTable s_obj_table;
static Duet32DcStateTable s_dc_states;
static Duet32RgnTable s_rgn_table;

static inline unsigned gdi32_handle_u32(const void* h)
{
    return (unsigned)(unsigned long)h;
}

static inline int gdi32_is_valid_dc(HDC dc)
{
    return (gdi32_is_memdc(dc) || gdi32_hwnd_from_hdc(dc) != (HWND)0) ? 1 : 0;
}

/* Forward declaration for SaveDC stack cleanup on DeleteDC. */
static void gdi32_savedc_purge_dc(HDC dc);

/* ------------------------------------------------------------------
 * Objects
 *
 * Pens and brushes stay self-describing (type nibble + BGR colour)
 * so user32_32 and gdi32_32 speak one handle encoding; their logical
 * metadata (style, width, hatch) is also recorded in s_obj_table so
 * GetObjectA/W can introspect them honestly.
 *
 * GAP: because pens and brushes share one handle per colour, two
 * live pens of identical colour share one s_obj_table slot (the
 * latest creation wins).
 * ------------------------------------------------------------------ */

__declspec(dllexport) HPEN __stdcall CreatePen(int style, int width, COLORREF colour)
{
    /* GAP: dash/dot styles and widths above 1 px are not modelled on
     * draw calls — the compositor's line primitive is a 1-px Bresenham
     * run. Style and width ARE preserved in s_obj_table for GetObject. */
    HPEN h = (HPEN)(unsigned long)(GDI32_PEN_TAG | (colour & GDI32_COLOUR_MASK));
    (void)duet_gdi32_obj_put_pen(&s_obj_table, gdi32_handle_u32(h), (unsigned)style, width, (unsigned)colour);
    return h;
}

__declspec(dllexport) HBRUSH __stdcall CreateSolidBrush(COLORREF colour)
{
    HBRUSH h = (HBRUSH)(unsigned long)(GDI32_BRUSH_TAG | (colour & GDI32_COLOUR_MASK));
    (void)duet_gdi32_obj_put_brush(&s_obj_table, gdi32_handle_u32(h), DUET_GDI32_BS_SOLID, (unsigned)colour, 0u);
    return h;
}

/* LOGBRUSH on i386: { UINT lbStyle; COLORREF lbColor; ULONG_PTR
 * lbHatch; } — 12 bytes. Only the solid style carries a colour we
 * can honour on draw calls; full metadata is kept for GetObject. */
__declspec(dllexport) HBRUSH __stdcall CreateBrushIndirect(const void* lb)
{
    if (!lb)
        return (HBRUSH)0;
    const unsigned char* p = (const unsigned char*)lb;
    const unsigned style = gdi32_rd32(p + 0);
    const COLORREF colour = (COLORREF)gdi32_rd32(p + 4);
    const unsigned hatch = gdi32_rd32(p + 8);
    /* GAP: hatch and pattern brushes fall back to their solid
     * colour on draw calls — the display list has no hatch primitive. */
    HBRUSH h = (HBRUSH)(unsigned long)(GDI32_BRUSH_TAG | (colour & GDI32_COLOUR_MASK));
    (void)duet_gdi32_obj_put_brush(&s_obj_table, gdi32_handle_u32(h), style, (unsigned)colour, hatch);
    return h;
}

static HFONT gdi32_create_font_core(int h, int weight, DWORD italic, DWORD charset, const char* face)
{
    GDI32_CREATEFONT_ARGS args;
    args.height.lo = (h == (-2147483647 - 1)) ? 0x80000000u : (unsigned)(h < 0 ? -h : h);
    args.height.hi = 0u;
    args.font_weight.lo = (unsigned)weight;
    args.font_weight.hi = 0u;
    args.is_italic.lo = italic ? 1u : 0u;
    args.is_italic.hi = 0u;
    args.font_charset.lo = (unsigned)(unsigned char)charset;
    args.font_charset.hi = 0u;
    int i = 0;
    if (face)
    {
        for (; i < 31 && face[i]; ++i)
            args.face_name[i] = face[i];
    }
    args.face_name[i] = '\0';
    return (HFONT)(unsigned long)(unsigned)duet_syscall1(SYS_GDI_CREATE_FONT, (unsigned)(unsigned long)&args);
}

__declspec(dllexport) HFONT __stdcall CreateFontA(int h, int w, int esc, int orient, int weight, DWORD italic,
                                                  DWORD underline, DWORD strikeout, DWORD charset, DWORD out_prec,
                                                  DWORD clip_prec, DWORD quality, DWORD pitch, const char* face)
{
    /* GAP: width, escapement, orientation, underline, strikeout, and
     * precision/quality hints are not modelled by the kernel font registry;
     * they ARE preserved in s_obj_table for GetObjectA/W introspection. */
    HFONT font = gdi32_create_font_core(h, weight, italic, charset, face);
    if (font)
    {
        Duet32LogFontA lf;
        duet_gdi32_zero_bytes(&lf, (unsigned)sizeof(lf));
        lf.lfHeight = h;
        lf.lfWidth = w;
        lf.lfEscapement = esc;
        lf.lfOrientation = orient;
        lf.lfWeight = weight;
        lf.lfItalic = (unsigned char)(italic ? 1u : 0u);
        lf.lfUnderline = (unsigned char)(underline ? 1u : 0u);
        lf.lfStrikeOut = (unsigned char)(strikeout ? 1u : 0u);
        lf.lfCharSet = (unsigned char)(charset & 0xFFu);
        lf.lfOutPrecision = (unsigned char)(out_prec & 0xFFu);
        lf.lfClipPrecision = (unsigned char)(clip_prec & 0xFFu);
        lf.lfQuality = (unsigned char)(quality & 0xFFu);
        lf.lfPitchAndFamily = (unsigned char)(pitch & 0xFFu);
        if (face)
        {
            for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && face[i]; ++i)
                lf.lfFaceName[i] = face[i];
        }
        (void)duet_gdi32_obj_put_font_a(&s_obj_table, gdi32_handle_u32(font), &lf);
    }
    return font;
}

__declspec(dllexport) HFONT __stdcall CreateFontW(int h, int w, int esc, int orient, int weight, DWORD italic,
                                                  DWORD underline, DWORD strikeout, DWORD charset, DWORD out_prec,
                                                  DWORD clip_prec, DWORD quality, DWORD pitch, const wchar_t16* face)
{
    char ascii[32];
    int i = 0;
    if (face)
    {
        for (; i < 31 && face[i] != 0; ++i)
        {
            const wchar_t16 c = face[i];
            ascii[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
        }
    }
    ascii[i] = '\0';
    HFONT font = gdi32_create_font_core(h, weight, italic, charset, ascii);
    if (font)
    {
        Duet32LogFontW lf;
        duet_gdi32_zero_bytes(&lf, (unsigned)sizeof(lf));
        lf.lfHeight = h;
        lf.lfWidth = w;
        lf.lfEscapement = esc;
        lf.lfOrientation = orient;
        lf.lfWeight = weight;
        lf.lfItalic = (unsigned char)(italic ? 1u : 0u);
        lf.lfUnderline = (unsigned char)(underline ? 1u : 0u);
        lf.lfStrikeOut = (unsigned char)(strikeout ? 1u : 0u);
        lf.lfCharSet = (unsigned char)(charset & 0xFFu);
        lf.lfOutPrecision = (unsigned char)(out_prec & 0xFFu);
        lf.lfClipPrecision = (unsigned char)(clip_prec & 0xFFu);
        lf.lfQuality = (unsigned char)(quality & 0xFFu);
        lf.lfPitchAndFamily = (unsigned char)(pitch & 0xFFu);
        if (face)
        {
            for (int j = 0; j < DUET_GDI32_LF_FACESIZE - 1 && face[j] != 0; ++j)
                lf.lfFaceName[j] = face[j];
        }
        (void)duet_gdi32_obj_put_font_w(&s_obj_table, gdi32_handle_u32(font), &lf);
    }
    return font;
}

__declspec(dllexport) HFONT __stdcall CreateFontIndirectA(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* p = (const unsigned char*)lf;
    Duet32LogFontA rec;
    duet_gdi32_zero_bytes(&rec, (unsigned)sizeof(rec));
    rec.lfHeight = (int)gdi32_rd32(p + 0);
    rec.lfWidth = (int)gdi32_rd32(p + 4);
    rec.lfEscapement = (int)gdi32_rd32(p + 8);
    rec.lfOrientation = (int)gdi32_rd32(p + 12);
    rec.lfWeight = (int)gdi32_rd32(p + 16);
    rec.lfItalic = p[20];
    rec.lfUnderline = p[21];
    rec.lfStrikeOut = p[22];
    rec.lfCharSet = p[23];
    rec.lfOutPrecision = p[24];
    rec.lfClipPrecision = p[25];
    rec.lfQuality = p[26];
    rec.lfPitchAndFamily = p[27];
    for (int i = 0; i < DUET_GDI32_LF_FACESIZE - 1 && p[28 + i] != 0u; ++i)
        rec.lfFaceName[i] = (char)p[28 + i];
    HFONT font =
        gdi32_create_font_core(rec.lfHeight, rec.lfWeight, (DWORD)rec.lfItalic, (DWORD)rec.lfCharSet, rec.lfFaceName);
    if (font)
        (void)duet_gdi32_obj_put_font_a(&s_obj_table, gdi32_handle_u32(font), &rec);
    return font;
}

__declspec(dllexport) HFONT __stdcall CreateFontIndirectW(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* p = (const unsigned char*)lf;
    Duet32LogFontW rec;
    duet_gdi32_zero_bytes(&rec, (unsigned)sizeof(rec));
    rec.lfHeight = (int)gdi32_rd32(p + 0);
    rec.lfWidth = (int)gdi32_rd32(p + 4);
    rec.lfEscapement = (int)gdi32_rd32(p + 8);
    rec.lfOrientation = (int)gdi32_rd32(p + 12);
    rec.lfWeight = (int)gdi32_rd32(p + 16);
    rec.lfItalic = p[20];
    rec.lfUnderline = p[21];
    rec.lfStrikeOut = p[22];
    rec.lfCharSet = p[23];
    rec.lfOutPrecision = p[24];
    rec.lfClipPrecision = p[25];
    rec.lfQuality = p[26];
    rec.lfPitchAndFamily = p[27];
    char ascii[32];
    int i = 0;
    for (; i < DUET_GDI32_LF_FACESIZE - 1; ++i)
    {
        const wchar_t16 c = (wchar_t16)gdi32_rd16(p + 28 + i * 2);
        if (c == 0)
            break;
        rec.lfFaceName[i] = c;
        ascii[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    ascii[i] = '\0';
    HFONT font = gdi32_create_font_core(rec.lfHeight, rec.lfWeight, (DWORD)rec.lfItalic, (DWORD)rec.lfCharSet, ascii);
    if (font)
        (void)duet_gdi32_obj_put_font_w(&s_obj_table, gdi32_handle_u32(font), &rec);
    return font;
}

/* Stock objects. The colour-bearing ones become real brush / pen
 * handles so a caller that fills with GetStockObject(WHITE_BRUSH)
 * paints white rather than black. */
#define WHITE_BRUSH 0
#define LTGRAY_BRUSH 1
#define GRAY_BRUSH 2
#define DKGRAY_BRUSH 3
#define BLACK_BRUSH 4
#define NULL_BRUSH 5
#define WHITE_PEN 6
#define BLACK_PEN 7
#define NULL_PEN 8
#define SYSTEM_FONT 13
#define DC_BRUSH 18

static COLORREF s_dc_brush_colour = 0x00FFFFFFu;
static int s_rop2 = GDI32_32_R2_COPYPEN;

__declspec(dllexport) HGDIOBJ __stdcall GetStockObject(int index)
{
    switch (index)
    {
    case WHITE_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_WHITE_BRUSH;
    case LTGRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_LTGRAY_BRUSH;
    case GRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_GRAY_BRUSH;
    case DKGRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_DKGRAY_BRUSH;
    case BLACK_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_BLACK_BRUSH;
    case WHITE_PEN:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_WHITE_PEN;
    case BLACK_PEN:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_BLACK_PEN;
    case NULL_BRUSH:
        /* Untagged sentinels: draw calls skip on them and GetObject
         * distinguishes BS_NULL from PS_NULL. */
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_NULL_BRUSH;
    case NULL_PEN:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_NULL_PEN;
    case DC_BRUSH:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_DC_BRUSH;
    case SYSTEM_FONT:
    default:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_SYSTEM_FONT;
    }
}

__declspec(dllexport) COLORREF __stdcall SetDCBrushColor(HDC dc, COLORREF colour)
{
    (void)dc;
    const COLORREF prev = s_dc_brush_colour;
    s_dc_brush_colour = colour & 0x00FFFFFFu;
    return prev;
}

__declspec(dllexport) COLORREF __stdcall GetDCBrushColor(HDC dc)
{
    (void)dc;
    return s_dc_brush_colour;
}

__declspec(dllexport) int __stdcall SetROP2(HDC dc, int mode)
{
    if (mode < 1 || mode > 16)
        return 0;
    if (gdi32_is_memdc(dc))
        (void)duet_syscall2(SYS_GDI_SET_ROP2, (unsigned)(unsigned long)dc, (unsigned)mode);
    const int prev = s_rop2;
    s_rop2 = mode;
    return prev;
}

__declspec(dllexport) int __stdcall GetROP2(HDC dc)
{
    (void)dc;
    return s_rop2;
}

/* Currently-selected pen / brush. Real GDI keeps these per-DC; one
 * set is enough while programs paint one window at a time — the same
 * documented single-DC limitation the 64-bit sibling carries for its
 * current point. */
static HGDIOBJ s_cur_pen = 0;
static HGDIOBJ s_cur_brush = 0;

/* Forward declaration for DIB-section teardown in DeleteObject. */
static int gdi32_release_dibsection(HBITMAP bmp);

__declspec(dllexport) HGDIOBJ __stdcall SelectObject(HDC dc, HGDIOBJ obj)
{
    if (!obj)
        return (HGDIOBJ)0;
    const unsigned v = (unsigned)(unsigned long)obj;
    if ((v & GDI32_TYPE_MASK) == GDI32_PEN_TAG || v == DUET_GDI32_STOCK_NULL_PEN)
    {
        HGDIOBJ prev = s_cur_pen;
        s_cur_pen = obj;
        return prev;
    }
    if ((v & GDI32_TYPE_MASK) == GDI32_BRUSH_TAG || v == DUET_GDI32_STOCK_NULL_BRUSH || v == DUET_GDI32_STOCK_DC_BRUSH)
    {
        HGDIOBJ prev = s_cur_brush;
        s_cur_brush = obj;
        return prev;
    }
    if (duet_gdi32_is_rgn_handle(v))
    {
        if (!gdi32_is_valid_dc(dc))
            return (HGDIOBJ)0;
        /* GAP: region complexity is returned honestly per Win32, but
         * display-list draw calls do not clip against a selected HRGN yet. */
        return (HGDIOBJ)(unsigned long)(unsigned)duet_gdi32_rgn_complexity(&s_rgn_table, v);
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_FONT))
    {
        unsigned target_dc = 0u;
        if (gdi32_is_memdc(dc))
            target_dc = (unsigned)(unsigned long)dc;
        else if (gdi32_hwnd_from_hdc(dc) != (HWND)0)
            target_dc = (unsigned)(unsigned long)gdi32_hwnd_from_hdc(dc);
        else
            return (HGDIOBJ)0;
        const int prev = duet_syscall3(SYS_GDI_SELECT_OBJECT, target_dc, v, 0u);
        return prev ? (HGDIOBJ)(unsigned long)(unsigned)prev : (HGDIOBJ)0xD0FFEDu;
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_BITMAP))
    {
        if (!gdi32_is_memdc(dc))
            return (HGDIOBJ)0;
        const int prev = duet_syscall3(SYS_GDI_SELECT_OBJECT, (unsigned)(unsigned long)dc, v, 0u);
        return prev ? (HGDIOBJ)(unsigned long)(unsigned)prev : (HGDIOBJ)0xD0FFEDu;
    }
    return (HGDIOBJ)0;
}

__declspec(dllexport) BOOL __stdcall DeleteObject(HGDIOBJ obj)
{
    if (!obj)
        return 0;
    const unsigned v = gdi32_handle_u32(obj);
    if (duet_gdi32_is_rgn_handle(v))
        return duet_gdi32_rgn_delete(&s_rgn_table, v) ? 1 : 0;
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_BITMAP))
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, v);
        (void)gdi32_release_dibsection((HBITMAP)obj);
        return duet_syscall1(SYS_GDI_DELETE_OBJECT, v) ? 1 : 0;
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_FONT))
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, v);
        return duet_syscall1(SYS_GDI_DELETE_OBJECT, v) ? 1 : 0;
    }
    /* Self-describing pen/brush handles drop their metadata slot (stock
     * objects remain introspectable via stock fallback); no kernel memory. */
    (void)duet_gdi32_obj_remove(&s_obj_table, v);
    return 1;
}

static COLORREF s_bk_colour = 0u;

static COLORREF gdi32_resolve_brush_colour(HBRUSH brush)
{
    const unsigned v = gdi32_handle_u32(brush);
    if (v == DUET_GDI32_STOCK_DC_BRUSH)
        return s_dc_brush_colour;
    return gdi32_object_colour(brush, GDI32_BRUSH_TAG);
}

static int gdi32_is_null_brush(HBRUSH brush)
{
    return gdi32_handle_u32(brush) == DUET_GDI32_STOCK_NULL_BRUSH ? 1 : 0;
}

static COLORREF gdi32_pen_colour(void)
{
    return (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_object_colour(s_cur_pen, GDI32_PEN_TAG),
                                         (unsigned)s_bk_colour);
}

static COLORREF gdi32_brush_colour(void)
{
    return (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_resolve_brush_colour((HBRUSH)s_cur_brush),
                                         (unsigned)s_bk_colour);
}

/* ------------------------------------------------------------------
 * Device contexts + off-screen bitmaps / DIB sections
 * ------------------------------------------------------------------ */

#define GDI32_MEM_COMMIT 0x1000u
#define GDI32_MEM_RESERVE 0x2000u
#define GDI32_MEM_RELEASE 0x8000u
#define GDI32_PAGE_READWRITE 0x04u
#define GDI32_MAX_DIBSECTIONS 16

typedef struct
{
    HBITMAP bmp;
    void* bits;
    unsigned res_bytes;
    int w;
    int h;
    unsigned bpp;
    unsigned fmt_flags;
} GDI32_DIBSECTION;

static GDI32_DIBSECTION g_dibsections[GDI32_MAX_DIBSECTIONS];

static int gdi32_push_dibits(HBITMAP bmp, const void* bits, int w, int h, unsigned bpp, unsigned fmt_flags)
{
    const unsigned bytes = gdi32_dib_byte_size(w, h, bpp);
    if (!bmp || !bits || bytes == 0u)
        return 0;
    return duet_syscall6(SYS_GDI_SET_DIBITS, (unsigned)(unsigned long)bmp, (unsigned)(unsigned long)bits, (unsigned)w,
                         (unsigned)h, bpp | fmt_flags, bytes);
}

static void gdi32_flush_dibsections(void)
{
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        GDI32_DIBSECTION* s = &g_dibsections[i];
        if (s->bmp && s->bits)
            (void)gdi32_push_dibits(s->bmp, s->bits, s->w, s->h, s->bpp, s->fmt_flags);
    }
}

static int gdi32_release_dibsection(HBITMAP bmp)
{
    if (!bmp)
        return 0;
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        GDI32_DIBSECTION* s = &g_dibsections[i];
        if (s->bmp != bmp)
            continue;
        if (s->bits)
            (void)duet_syscall3(SYS_VIRTUAL_FREE, (unsigned)(unsigned long)s->bits, 0u, GDI32_MEM_RELEASE);
        s->bmp = (HBITMAP)0;
        s->bits = (void*)0;
        s->res_bytes = 0u;
        s->w = 0;
        s->h = 0;
        s->bpp = 0u;
        s->fmt_flags = 0u;
        return 1;
    }
    return 0;
}

__declspec(dllexport) HDC __stdcall CreateCompatibleDC(HDC dc)
{
    return (HDC)(unsigned long)(unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, (unsigned)(unsigned long)dc);
}

__declspec(dllexport) BOOL __stdcall DeleteDC(HDC dc)
{
    if (!dc)
        return 0;
    duet_gdi32_dc_release(&s_dc_states, gdi32_handle_u32(dc));
    gdi32_savedc_purge_dc(dc);
    if (gdi32_hwnd_from_hdc(dc) != (HWND)0)
        return 1;
    return duet_syscall1(SYS_GDI_DELETE_DC, (unsigned)(unsigned long)dc) ? 1 : 0;
}

__declspec(dllexport) HBITMAP __stdcall CreateCompatibleBitmap(HDC dc, int w, int h)
{
    if (w <= 0 || h <= 0)
        return (HBITMAP)0;
    HBITMAP bmp = (HBITMAP)(unsigned long)(unsigned)duet_syscall3(
        SYS_GDI_CREATE_COMPAT_BITMAP, (unsigned)(unsigned long)dc, (unsigned)w, (unsigned)h);
    if (bmp)
        (void)duet_gdi32_obj_put_bitmap(&s_obj_table, gdi32_handle_u32(bmp), w, h, 1u, 32u);
    return bmp;
}

/* CreateBitmap — supports 32bpp direct top-down upload AND 24bpp
 * WORD-aligned DDB unpacking into a temporary 32bpp BGRA buffer. */
__declspec(dllexport) HBITMAP __stdcall CreateBitmap(int w, int h, UINT planes, UINT bpp, const void* bits)
{
    if (w <= 0 || h <= 0 || planes != 1u)
        return (HBITMAP)0;
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, h);
    if (!bmp)
        return (HBITMAP)0;
    (void)duet_gdi32_obj_put_bitmap(&s_obj_table, gdi32_handle_u32(bmp), w, h, planes, bpp ? bpp : 32u);
    if (bits && bpp == 32u)
    {
        (void)gdi32_push_dibits(bmp, bits, w, -h, 32u, 0u);
    }
    else if (bits && bpp == 24u)
    {
        const unsigned need = gdi32_dib_byte_size(w, h, 32u);
        if (need > 0u && need <= 64u * 1024u * 1024u)
        {
            const unsigned tmp = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, need, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                         GDI32_PAGE_READWRITE, 0u);
            if (tmp != 0u)
            {
                if (gdi32_32_unpack_24bpp_ddb_to_bgra((const unsigned char*)bits, w, h,
                                                      (unsigned int*)(unsigned long)tmp) == h)
                {
                    (void)gdi32_push_dibits(bmp, (const void*)(unsigned long)tmp, w, -h, 32u, 0u);
                }
                (void)duet_syscall3(SYS_VIRTUAL_FREE, tmp, 0u, GDI32_MEM_RELEASE);
            }
        }
    }
    return bmp;
}

/* ------------------------------------------------------------------
 * Draw calls
 * ------------------------------------------------------------------ */

__declspec(dllexport) INT __stdcall FillRect(HDC dc, const void* lprc, HBRUSH brush)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !lprc)
        return 0;
    if (gdi32_is_null_brush(brush) || s_rop2 == GDI32_32_R2_NOP)
        return 1;
    const RECT* rc = (const RECT*)lprc;
    const INT w = rc->right - rc->left;
    const INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    const COLORREF col =
        (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_resolve_brush_colour(brush), (unsigned)s_bk_colour);
    return gdi32_rect_core(SYS_GDI_FILL_RECT, hwnd, rc->left, rc->top, w, h, col) ? 1 : 0;
}

__declspec(dllexport) INT __stdcall FrameRect(HDC dc, const void* lprc, HBRUSH brush)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !lprc)
        return 0;
    if (gdi32_is_null_brush(brush) || s_rop2 == GDI32_32_R2_NOP)
        return 1;
    const RECT* rc = (const RECT*)lprc;
    const INT w = rc->right - rc->left;
    const INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    const COLORREF col =
        (COLORREF)gdi32_32_rop2_apply(s_rop2, (unsigned)gdi32_resolve_brush_colour(brush), (unsigned)s_bk_colour);
    return gdi32_rect_core(SYS_GDI_RECTANGLE, hwnd, rc->left, rc->top, w, h, col) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall Rectangle(HDC dc, int left, int top, int right, int bottom)
{
    const INT w = right - left;
    const INT h = bottom - top;
    if (w <= 0 || h <= 0)
        return (gdi32_hwnd_from_hdc(dc) || gdi32_is_memdc(dc)) ? 1 : 0;
    if (gdi32_is_memdc(dc))
    {
        return duet_syscall5(SYS_GDI_RECTANGLE_FILLED, (unsigned)(unsigned long)dc, (unsigned)left, (unsigned)top,
                             (unsigned)w, (unsigned)h)
                   ? 1
                   : 0;
    }
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    if (s_rop2 == GDI32_32_R2_NOP)
        return 1;
    /* Win32 Rectangle fills with the current brush, then outlines
     * with the current pen. NULL_BRUSH / NULL_PEN skip their pass. */
    if (s_cur_brush && !gdi32_is_null_brush((HBRUSH)s_cur_brush))
    {
        (void)gdi32_rect_core(SYS_GDI_FILL_RECT, hwnd, left, top, w, h, gdi32_brush_colour());
    }
    if (gdi32_handle_u32(s_cur_pen) == DUET_GDI32_STOCK_NULL_PEN)
        return 1;
    return gdi32_rect_core(SYS_GDI_RECTANGLE, hwnd, left, top, w, h, gdi32_pen_colour()) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall Ellipse(HDC dc, int left, int top, int right, int bottom)
{
    const INT w = right - left;
    const INT h = bottom - top;
    if (w <= 0 || h <= 0)
        return (gdi32_hwnd_from_hdc(dc) || gdi32_is_memdc(dc)) ? 1 : 0;
    if (gdi32_is_memdc(dc))
    {
        return duet_syscall5(SYS_GDI_ELLIPSE_FILLED, (unsigned)(unsigned long)dc, (unsigned)left, (unsigned)top,
                             (unsigned)w, (unsigned)h)
                   ? 1
                   : 0;
    }
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    return gdi32_rect_core(SYS_GDI_ELLIPSE, hwnd, left, top, w, h, gdi32_pen_colour()) ? 1 : 0;
}

/* Current point. Shared across window DCs; MemDCs keep per-DC cursor in kernel. */
static INT s_cur_x = 0;
static INT s_cur_y = 0;

__declspec(dllexport) BOOL __stdcall MoveToEx(HDC dc, int x, int y, void* prev)
{
    if (gdi32_is_memdc(dc))
    {
        return duet_syscall4(SYS_GDI_MOVE_TO_EX, (unsigned)(unsigned long)dc, (unsigned)x, (unsigned)y,
                             (unsigned)(unsigned long)prev)
                   ? 1
                   : 0;
    }
    if (prev)
    {
        POINT* p = (POINT*)prev;
        p->x = s_cur_x;
        p->y = s_cur_y;
    }
    s_cur_x = x;
    s_cur_y = y;
    return 1;
}

static __attribute__((noinline)) BOOL gdi32_line_core(HWND hwnd, INT x0, INT y0, INT x1, INT y1, COLORREF colour)
{
    return duet_syscall6(SYS_GDI_LINE, (unsigned)(unsigned long)hwnd, (unsigned)x0, (unsigned)y0, (unsigned)x1,
                         (unsigned)y1, (unsigned)colour)
               ? 1
               : 0;
}

__declspec(dllexport) BOOL __stdcall LineTo(HDC dc, int x, int y)
{
    if (gdi32_is_memdc(dc))
    {
        return duet_syscall3(SYS_GDI_LINE_TO, (unsigned)(unsigned long)dc, (unsigned)x, (unsigned)y) ? 1 : 0;
    }
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    const BOOL ok = gdi32_line_core(hwnd, s_cur_x, s_cur_y, x, y, gdi32_pen_colour());
    /* Win32 advances the current point even when the stroke draws
     * nothing, so the update is unconditional. */
    s_cur_x = x;
    s_cur_y = y;
    return ok;
}

__declspec(dllexport) BOOL __stdcall Polyline(HDC dc, const void* points, int count)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !points || count < 2)
        return 0;
    const POINT* p = (const POINT*)points;
    const COLORREF colour = gdi32_pen_colour();
    for (int i = 1; i < count; ++i)
    {
        (void)gdi32_line_core(hwnd, p[i - 1].x, p[i - 1].y, p[i].x, p[i].y, colour);
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall Polygon(HDC dc, const void* points, int count)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !points || count < 2)
        return 0;
    /* GAP: the outline is drawn but the interior is not filled —
     * the display list has no scanline-fill primitive. Revisit
     * alongside compositor polygon support. */
    (void)Polyline(dc, points, count);
    const POINT* p = (const POINT*)points;
    return gdi32_line_core(hwnd, p[count - 1].x, p[count - 1].y, p[0].x, p[0].y, gdi32_pen_colour());
}

/* Keep 64-bit arc discretization out of any stack frame that inlines
 * duet_syscall6 so clang never pins EBP around SYS_GDI_LINE. */
static __attribute__((noinline)) int gdi32_arc_points(int left, int top, int right, int bottom, int xr1, int yr1,
                                                      int xr2, int yr2, Duet32Point* pts, int cap)
{
    return duet_gdi32_arc_build_points(left, top, right, bottom, xr1, yr1, xr2, yr2, pts, cap);
}

__declspec(dllexport) BOOL __stdcall Arc(HDC dc, int left, int top, int right, int bottom, int xr1, int yr1, int xr2,
                                         int yr2)
{
    const int is_mem = gdi32_is_memdc(dc);
    HWND hwnd = is_mem ? (HWND)0 : gdi32_hwnd_from_hdc(dc);
    if (!is_mem && !hwnd)
        return 0;

    Duet32Point pts[DUET_GDI32_ARC_MAX_POINTS];
    const int n = gdi32_arc_points(left, top, right, bottom, xr1, yr1, xr2, yr2, pts, DUET_GDI32_ARC_MAX_POINTS);
    if (n < 2)
        return 0;

    if (is_mem)
    {
        /* Win32 Arc must not modify the DC's current position: capture and
         * restore it around the MoveToEx / LineTo segment replay. */
        const unsigned dc_u32 = gdi32_handle_u32(dc);
        POINT saved_pt = {0, 0};
        if (!duet_syscall4(SYS_GDI_MOVE_TO_EX, dc_u32, (unsigned)pts[0].x, (unsigned)pts[0].y,
                           (unsigned)(unsigned long)&saved_pt))
            return 0;
        BOOL ok = 1;
        for (int i = 1; i < n; ++i)
        {
            if (!duet_syscall3(SYS_GDI_LINE_TO, dc_u32, (unsigned)pts[i].x, (unsigned)pts[i].y))
            {
                ok = 0;
                break;
            }
        }
        (void)duet_syscall4(SYS_GDI_MOVE_TO_EX, dc_u32, (unsigned)saved_pt.x, (unsigned)saved_pt.y, 0u);
        return ok;
    }

    const COLORREF colour = gdi32_pen_colour();
    for (int i = 1; i < n; ++i)
    {
        if (!gdi32_line_core(hwnd, pts[i - 1].x, pts[i - 1].y, pts[i].x, pts[i].y, colour))
            return 0;
    }
    return 1;
}

__declspec(dllexport) COLORREF __stdcall SetPixel(HDC dc, int x, int y, COLORREF colour)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return (COLORREF)-1;
    if (!duet_syscall4(SYS_GDI_SET_PIXEL, (unsigned)(unsigned long)hwnd, (unsigned)x, (unsigned)y, (unsigned)colour))
        return (COLORREF)-1;
    return colour;
}

static __attribute__((noinline)) int gdi32_read_1x1_bgra(unsigned bmp_u32, unsigned char out_bgra[4])
{
    return duet_syscall6(SYS_GDI_GET_DIBITS, bmp_u32, (unsigned)(unsigned long)out_bgra, 1u, (unsigned)-1, 32u, 4u);
}

__declspec(dllexport) COLORREF __stdcall GetPixel(HDC dc, int x, int y)
{
    if (!gdi32_is_memdc(dc))
    {
        /* GAP: window DCs record compositor display-list primitives rather
         * than a readable pixel buffer, so there is nothing to sample.
         * CLR_INVALID is the honest Win32 result. */
        return (COLORREF)DUET_GDI32_CLR_INVALID;
    }
    if (!duet_gdi32_pixel_coords_valid(x, y))
        return (COLORREF)DUET_GDI32_CLR_INVALID;

    /* Flush caller-written DIB sections before sampling, matching BitBlt. */
    gdi32_flush_dibsections();

    /* Blit the single target pixel (x, y) into a 1x1 scratch surface and
     * read it back via SYS_GDI_GET_DIBITS, bypassing s_obj_table and
     * releasing both kernel handles before returning. */
    const unsigned tmp_dc = (unsigned)duet_syscall1(SYS_GDI_CREATE_COMPAT_DC, 0u);
    if (tmp_dc == 0u)
        return (COLORREF)DUET_GDI32_CLR_INVALID;

    const unsigned tmp_bmp = (unsigned)duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, tmp_dc, 1u, 1u);
    if (tmp_bmp == 0u)
    {
        (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
        return (COLORREF)DUET_GDI32_CLR_INVALID;
    }

    COLORREF result = (COLORREF)DUET_GDI32_CLR_INVALID;
    (void)duet_syscall3(SYS_GDI_SELECT_OBJECT, tmp_dc, tmp_bmp, 0u);

    GDI32_BITBLT_ARGS args;
    args.hdc_dst.lo = tmp_dc;
    args.hdc_dst.hi = 0u;
    args.x.lo = 0u;
    args.x.hi = 0u;
    args.y.lo = 0u;
    args.y.hi = 0u;
    args.cx.lo = 1u;
    args.cx.hi = 0u;
    args.cy.lo = 1u;
    args.cy.hi = 0u;
    args.hdc_src.lo = gdi32_handle_u32(dc);
    args.hdc_src.hi = 0u;
    args.x1.lo = (unsigned)x;
    args.x1.hi = 0u;
    args.y1.lo = (unsigned)y;
    args.y1.hi = 0u;
    args.rop.lo = 0x00CC0020u; /* SRCCOPY */
    args.rop.hi = 0u;

    if (duet_syscall1(SYS_GDI_BITBLT_DC, (unsigned)(unsigned long)&args))
    {
        unsigned char bgra[4] = {0u, 0u, 0u, 0u};
        if (gdi32_read_1x1_bgra(tmp_bmp, bgra) == 1)
            result = (COLORREF)duet_gdi32_bgra_to_colorref(bgra);
    }

    (void)duet_syscall1(SYS_GDI_DELETE_DC, tmp_dc);
    (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, tmp_bmp);
    return result;
}

/* ------------------------------------------------------------------
 * Text
 * ------------------------------------------------------------------ */

/* Text colour is DC state in Win32, so it lives here rather than in
 * a handle. Same single-DC caveat as the pen / brush. */
static COLORREF s_text_colour = 0x00FFFFFFu; /* white on the dark client */

static unsigned gdi32_strnlen(const char* s, int len)
{
    if (!s)
        return 0;
    if (len >= 0)
        return (unsigned)len;
    unsigned n = 0;
    while (s[n])
        ++n;
    return n;
}

static __attribute__((noinline)) BOOL gdi32_text_core(unsigned target_dc, INT x, INT y, const char* text, unsigned len)
{
    return duet_syscall6(SYS_GDI_TEXT_OUT, target_dc, (unsigned)x, (unsigned)y, (unsigned)(unsigned long)text, len,
                         (unsigned)s_text_colour)
               ? 1
               : 0;
}

static unsigned gdi32_text_target(HDC dc)
{
    if (gdi32_is_memdc(dc))
        return (unsigned)(unsigned long)dc;
    return (unsigned)(unsigned long)gdi32_hwnd_from_hdc(dc);
}

static void gdi32_font_metrics(unsigned target_dc, int* out_w, int* out_h, int* out_ascent)
{
    unsigned char tm[60];
    duet_gdi32_zero_bytes(tm, (unsigned)sizeof(tm));
    if (duet_syscall2(SYS_GDI_GET_TEXT_METRICS, target_dc, (unsigned)(unsigned long)tm))
    {
        const int h = (int)gdi32_rd32(tm + 0);
        const int asc = (int)gdi32_rd32(tm + 4);
        const int w = (int)gdi32_rd32(tm + 20);
        if (w > 0 && h > 0)
        {
            *out_w = w;
            *out_h = h;
            *out_ascent = (asc > 0) ? asc : h;
            return;
        }
    }
    *out_w = 8;
    *out_h = 8;
    *out_ascent = 8;
}

static __attribute__((noinline)) void gdi32_compute_text_pos(unsigned align, int anchor_x, int anchor_y, int text_w,
                                                             int text_h, int ascent, int* out_x, int* out_y)
{
    duet_gdi32_apply_text_align(align, anchor_x, anchor_y, text_w, text_h, ascent, out_x, out_y);
}

static BOOL gdi32_text_aligned(HDC dc, unsigned target, int x, int y, const char* text, unsigned len)
{
    unsigned align = duet_gdi32_dc_get_text_align(&s_dc_states, gdi32_handle_u32(dc));
    if (align == DUET_GDI32_GDI_ERROR)
        align = 0u;

    int cw = 8;
    int ch = 8;
    int asc = 8;
    int text_w = 0;
    if (align != 0u)
    {
        gdi32_font_metrics(target, &cw, &ch, &asc);
        const unsigned max_chars = (cw > 0) ? (2147483647u / (unsigned)cw) : 0u;
        text_w = (len <= max_chars) ? (int)(len * (unsigned)cw) : 2147483647;
    }

    int anchor_x = x;
    int anchor_y = y;
    const int update_cp = ((align & DUET_GDI32_TA_UPDATECP) != 0u) ? 1 : 0;
    if (update_cp)
    {
        if (gdi32_is_memdc(dc))
        {
            POINT cp = {0, 0};
            if (duet_syscall4(SYS_GDI_MOVE_TO_EX, gdi32_handle_u32(dc), 0u, 0u, (unsigned)(unsigned long)&cp))
            {
                anchor_x = cp.x;
                anchor_y = cp.y;
            }
        }
        else
        {
            anchor_x = s_cur_x;
            anchor_y = s_cur_y;
        }
    }

    int draw_x = anchor_x;
    int draw_y = anchor_y;
    if (align != 0u)
        gdi32_compute_text_pos(align, anchor_x, anchor_y, text_w, ch, asc, &draw_x, &draw_y);

    const BOOL ok = gdi32_text_core(target, draw_x, draw_y, text, len);
    if (update_cp)
    {
        int next_x = anchor_x;
        if (ok)
        {
            const unsigned horz = align & DUET_GDI32_TA_HORZ_MASK;
            if (horz == DUET_GDI32_TA_LEFT)
                next_x = duet_gdi32_clamp_i32((long long)anchor_x + (long long)text_w);
            else if (horz == DUET_GDI32_TA_RIGHT)
                next_x = draw_x;
        }
        if (gdi32_is_memdc(dc))
            (void)duet_syscall4(SYS_GDI_MOVE_TO_EX, gdi32_handle_u32(dc), (unsigned)next_x, (unsigned)anchor_y, 0u);
        else
        {
            s_cur_x = next_x;
            s_cur_y = anchor_y;
        }
    }
    return ok;
}

__declspec(dllexport) BOOL __stdcall TextOutA(HDC dc, int x, int y, const char* text, int len)
{
    const unsigned target = gdi32_text_target(dc);
    if (!target || !text)
        return 0;
    return gdi32_text_aligned(dc, target, x, y, text, gdi32_strnlen(text, len));
}

__declspec(dllexport) BOOL __stdcall TextOutW(HDC dc, int x, int y, const wchar_t16* text, int len)
{
    const unsigned target = gdi32_text_target(dc);
    if (!target || !text)
        return 0;
    char buf[256];
    const unsigned cap = sizeof(buf) - 1;
    const unsigned limit = (len < 0) ? cap : ((unsigned)len < cap ? (unsigned)len : cap);
    unsigned n = 0;
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        buf[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    buf[n] = '\0';
    return gdi32_text_aligned(dc, target, x, y, buf, n);
}

/* DrawText — multi-line word wrapping (DT_WORDBREAK), horizontal/vertical
 * alignment (DT_CENTER, DT_RIGHT, DT_VCENTER, DT_BOTTOM), and rect
 * measurement (DT_CALCRECT). */
#define GDI32_DT_CENTER 0x00000001u
#define GDI32_DT_RIGHT 0x00000002u
#define GDI32_DT_VCENTER 0x00000004u
#define GDI32_DT_BOTTOM 0x00000008u
#define GDI32_DT_WORDBREAK 0x00000010u
#define GDI32_DT_SINGLELINE 0x00000020u
#define GDI32_DT_CALCRECT 0x00000400u
#define GDI32_DT_MAX_LINES 64

static INT gdi32_draw_text_layout(unsigned target, const char* text, unsigned len, RECT* rc, UINT format)
{
    int cw = 8, ch = 8, asc = 8;
    if (target)
        gdi32_font_metrics(target, &cw, &ch, &asc);
    if (cw <= 0)
        cw = 8;
    if (ch <= 0)
        ch = 8;
    (void)asc;

    unsigned line_starts[GDI32_DT_MAX_LINES];
    unsigned line_lens[GDI32_DT_MAX_LINES];
    int line_count = 0;

    const int rc_w = rc->right - rc->left;
    const int rc_h = rc->bottom - rc->top;
    const int single_line = ((format & GDI32_DT_SINGLELINE) != 0u) ? 1 : 0;
    const int word_break = (!single_line && (format & GDI32_DT_WORDBREAK) != 0u && rc_w > 0) ? 1 : 0;
    const unsigned max_chars = word_break ? ((rc_w >= cw) ? (unsigned)(rc_w / cw) : 1u) : 0xFFFFFFFFu;

    if (len == 0u)
    {
        line_starts[0] = 0u;
        line_lens[0] = 0u;
        line_count = 1;
    }
    else if (single_line)
    {
        line_starts[0] = 0u;
        line_lens[0] = len;
        line_count = 1;
    }
    else
    {
        unsigned pos = 0u;
        while (pos < len && line_count < GDI32_DT_MAX_LINES)
        {
            unsigned line_start = pos;
            unsigned hard_end = pos;
            while (hard_end < len && text[hard_end] != '\n' && text[hard_end] != '\r')
                ++hard_end;
            unsigned seg_len = hard_end - line_start;
            if (word_break && seg_len > max_chars)
            {
                unsigned cut = max_chars;
                unsigned last_sp = 0u;
                int found_sp = 0;
                for (unsigned k = 0u; k <= cut && k < seg_len; ++k)
                {
                    if (text[line_start + k] == ' ' || text[line_start + k] == '\t')
                    {
                        last_sp = k;
                        found_sp = 1;
                    }
                }
                unsigned emit_len = (found_sp && last_sp > 0u) ? last_sp : cut;
                while (emit_len > 0u &&
                       (text[line_start + emit_len - 1u] == ' ' || text[line_start + emit_len - 1u] == '\t'))
                    --emit_len;
                line_starts[line_count] = line_start;
                line_lens[line_count] = emit_len;
                ++line_count;
                pos = line_start + ((found_sp && last_sp > 0u) ? last_sp : cut);
                while (pos < hard_end && (text[pos] == ' ' || text[pos] == '\t'))
                    ++pos;
                if (pos == hard_end)
                {
                    if (pos < len && text[pos] == '\r')
                        ++pos;
                    if (pos < len && text[pos] == '\n')
                        ++pos;
                }
            }
            else
            {
                line_starts[line_count] = line_start;
                line_lens[line_count] = seg_len;
                ++line_count;
                pos = hard_end;
                if (pos < len && text[pos] == '\r')
                    ++pos;
                if (pos < len && text[pos] == '\n')
                    ++pos;
            }
        }
        if (line_count == 0)
        {
            line_starts[0] = 0u;
            line_lens[0] = 0u;
            line_count = 1;
        }
    }

    int max_w = 0;
    for (int i = 0; i < line_count; ++i)
    {
        const int lw = (int)line_lens[i] * cw;
        if (lw > max_w)
            max_w = lw;
    }
    const int total_h = line_count * ch;

    if ((format & GDI32_DT_CALCRECT) != 0u)
    {
        rc->right = rc->left + max_w;
        rc->bottom = rc->top + total_h;
        return total_h;
    }

    if (!target)
        return 0;

    int base_y = rc->top;
    if ((format & GDI32_DT_BOTTOM) != 0u)
        base_y = rc->bottom - total_h;
    else if ((format & GDI32_DT_VCENTER) != 0u)
        base_y = rc->top + (rc_h - total_h) / 2;

    for (int i = 0; i < line_count; ++i)
    {
        if (line_lens[i] == 0u)
            continue;
        const int lw = (int)line_lens[i] * cw;
        int x = rc->left;
        if ((format & GDI32_DT_RIGHT) != 0u)
            x = rc->right - lw;
        else if ((format & GDI32_DT_CENTER) != 0u)
            x = rc->left + (rc_w - lw) / 2;
        const int y = base_y + i * ch;
        (void)gdi32_text_core(target, x, y, text + line_starts[i], line_lens[i]);
    }
    return total_h;
}

__declspec(dllexport) INT __stdcall DrawTextA(HDC dc, const char* text, int len, void* rect, UINT format)
{
    if (!text || !rect)
        return 0;
    const unsigned target = gdi32_text_target(dc);
    if (!target && (format & GDI32_DT_CALCRECT) == 0u)
        return 0;
    return gdi32_draw_text_layout(target, text, gdi32_strnlen(text, len), (RECT*)rect, format);
}

__declspec(dllexport) INT __stdcall DrawTextW(HDC dc, const wchar_t16* text, int len, void* rect, UINT format)
{
    if (!text || !rect)
        return 0;
    const unsigned target = gdi32_text_target(dc);
    if (!target && (format & GDI32_DT_CALCRECT) == 0u)
        return 0;
    char buf[512];
    const unsigned cap = (unsigned)sizeof(buf) - 1u;
    const unsigned limit = (len < 0) ? cap : ((unsigned)len < cap ? (unsigned)len : cap);
    unsigned n = 0u;
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        buf[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    buf[n] = '\0';
    return gdi32_draw_text_layout(target, buf, n, (RECT*)rect, format);
}

__declspec(dllexport) COLORREF __stdcall SetTextColor(HDC dc, COLORREF colour)
{
    if (gdi32_is_memdc(dc))
    {
        return (COLORREF)(unsigned)duet_syscall2(SYS_GDI_SET_TEXT_COLOR, (unsigned)(unsigned long)dc, (unsigned)colour);
    }
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (hwnd)
        (void)duet_syscall2(SYS_GDI_SET_TEXT_COLOR, (unsigned)(unsigned long)hwnd, (unsigned)colour);
    COLORREF prev = s_text_colour;
    s_text_colour = colour;
    return prev;
}

__declspec(dllexport) COLORREF __stdcall SetBkColor(HDC dc, COLORREF colour)
{
    if (gdi32_is_memdc(dc))
    {
        return (COLORREF)(unsigned)duet_syscall2(SYS_GDI_SET_BK_COLOR, (unsigned)(unsigned long)dc, (unsigned)colour);
    }
    /* GAP: window-DC opaque text backgrounds are not painted — the
     * text primitive draws glyphs only. The value round-trips so a
     * caller that saves and restores it sees what it set. */
    COLORREF prev = s_bk_colour;
    s_bk_colour = colour;
    return prev;
}

#define TRANSPARENT 1

/* GAP: window-DC text is always transparent; memory DCs honour
 * TRANSPARENT / OPAQUE via SYS_GDI_SET_BK_MODE. */
__declspec(dllexport) INT __stdcall SetBkMode(HDC dc, int mode)
{
    if (gdi32_is_memdc(dc))
        return duet_syscall2(SYS_GDI_SET_BK_MODE, (unsigned)(unsigned long)dc, (unsigned)mode);
    return TRANSPARENT;
}

__declspec(dllexport) UINT __stdcall SetTextAlign(HDC dc, UINT mode)
{
    if (!gdi32_is_valid_dc(dc))
        return (UINT)DUET_GDI32_GDI_ERROR;
    return (UINT)duet_gdi32_dc_set_text_align(&s_dc_states, gdi32_handle_u32(dc), (unsigned)mode);
}

__declspec(dllexport) UINT __stdcall GetTextAlign(HDC dc)
{
    if (!gdi32_is_valid_dc(dc))
        return (UINT)DUET_GDI32_GDI_ERROR;
    return (UINT)duet_gdi32_dc_get_text_align(&s_dc_states, gdi32_handle_u32(dc));
}

/* GAP: non-MM_TEXT logical-to-device coordinate scaling is not applied to
 * display-list primitives yet; revisit when SetWindowExtEx/SetViewportExtEx land. */
__declspec(dllexport) INT __stdcall SetMapMode(HDC dc, int mode)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    return duet_gdi32_dc_set_map_mode(&s_dc_states, gdi32_handle_u32(dc), mode);
}

__declspec(dllexport) INT __stdcall GetMapMode(HDC dc)
{
    if (!gdi32_is_valid_dc(dc))
        return 0;
    return duet_gdi32_dc_get_map_mode(&s_dc_states, gdi32_handle_u32(dc));
}

/* ------------------------------------------------------------------
 * Queries + the blit / DIB family
 * ------------------------------------------------------------------ */

#define HORZRES 8
#define VERTRES 10
#define BITSPIXEL 12
#define PLANES 14
#define NUMCOLORS 24

/* SM_CXSCREEN / SM_CYSCREEN selectors for SYS_WIN_GET_METRIC. */
#define SM_CXSCREEN 0
#define SM_CYSCREEN 1

__declspec(dllexport) INT __stdcall GetDeviceCaps(HDC dc, int index)
{
    (void)dc;
    switch (index)
    {
    case HORZRES:
        /* Ask the window manager rather than baking in a guess, so
         * this stays honest against the real framebuffer. */
        return duet_syscall1(91 /* SYS_WIN_GET_METRIC */, SM_CXSCREEN);
    case VERTRES:
        return duet_syscall1(91 /* SYS_WIN_GET_METRIC */, SM_CYSCREEN);
    case BITSPIXEL:
        return 32;
    case PLANES:
        return 1;
    case NUMCOLORS:
        return -1; /* true colour */
    default:
        return 0;
    }
}

static INT gdi32_get_dc_brush_object(int cb, void* out)
{
    Duet32LogBrush lb;
    lb.lbStyle = DUET_GDI32_BS_SOLID;
    lb.lbColor = (unsigned int)s_dc_brush_colour;
    lb.lbHatch = 0u;
    return duet_gdi32_obj_copy_out(&lb, (unsigned int)sizeof(lb), cb, out);
}

__declspec(dllexport) INT __stdcall GetObjectA(HGDIOBJ obj, int cb, void* out)
{
    if (gdi32_handle_u32(obj) == DUET_GDI32_STOCK_DC_BRUSH)
        return gdi32_get_dc_brush_object(cb, out);
    return duet_gdi32_obj_get_a(&s_obj_table, gdi32_handle_u32(obj), cb, out);
}

__declspec(dllexport) INT __stdcall GetObjectW(HGDIOBJ obj, int cb, void* out)
{
    if (gdi32_handle_u32(obj) == DUET_GDI32_STOCK_DC_BRUSH)
        return gdi32_get_dc_brush_object(cb, out);
    return duet_gdi32_obj_get_w(&s_obj_table, gdi32_handle_u32(obj), cb, out);
}

static unsigned gdi32_blit_dst_handle(HDC dst)
{
    if (gdi32_is_memdc(dst))
        return (unsigned)(unsigned long)dst;
    return (unsigned)(unsigned long)gdi32_hwnd_from_hdc(dst);
}

/* GAP: ROP is treated as SRCCOPY in v0, matching 64-bit DoGdiBitBltDC. */
__declspec(dllexport) BOOL __stdcall BitBlt(HDC dst, int x, int y, int w, int h, HDC src, int sx, int sy, DWORD rop)
{
    if (w <= 0 || h <= 0)
        return 0;
    const unsigned dst_h = gdi32_blit_dst_handle(dst);
    if (!dst_h || !gdi32_is_memdc(src))
        return 0;
    gdi32_flush_dibsections();
    GDI32_BITBLT_ARGS args;
    args.hdc_dst.lo = dst_h;
    args.hdc_dst.hi = 0u;
    args.x.lo = (unsigned)x;
    args.x.hi = 0u;
    args.y.lo = (unsigned)y;
    args.y.hi = 0u;
    args.cx.lo = (unsigned)w;
    args.cx.hi = 0u;
    args.cy.lo = (unsigned)h;
    args.cy.hi = 0u;
    args.hdc_src.lo = (unsigned)(unsigned long)src;
    args.hdc_src.hi = 0u;
    args.x1.lo = (unsigned)sx;
    args.x1.hi = 0u;
    args.y1.lo = (unsigned)sy;
    args.y1.hi = 0u;
    args.rop.lo = (unsigned)rop;
    args.rop.hi = 0u;
    return duet_syscall1(SYS_GDI_BITBLT_DC, (unsigned)(unsigned long)&args) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall StretchBlt(HDC dst, int x, int y, int w, int h, HDC src, int sx, int sy, int sw,
                                                int sh, DWORD rop)
{
    if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0)
        return 0;
    const unsigned dst_h = gdi32_blit_dst_handle(dst);
    if (!dst_h || !gdi32_is_memdc(src))
        return 0;
    gdi32_flush_dibsections();
    GDI32_STRETCHBLT_ARGS args;
    args.hdc_dst.lo = dst_h;
    args.hdc_dst.hi = 0u;
    args.dst_x.lo = (unsigned)x;
    args.dst_x.hi = 0u;
    args.dst_y.lo = (unsigned)y;
    args.dst_y.hi = 0u;
    args.dst_w.lo = (unsigned)w;
    args.dst_w.hi = 0u;
    args.dst_h.lo = (unsigned)h;
    args.dst_h.hi = 0u;
    args.hdc_src.lo = (unsigned)(unsigned long)src;
    args.hdc_src.hi = 0u;
    args.src_x.lo = (unsigned)sx;
    args.src_x.hi = 0u;
    args.src_y.lo = (unsigned)sy;
    args.src_y.hi = 0u;
    args.src_w.lo = (unsigned)sw;
    args.src_w.hi = 0u;
    args.src_h.lo = (unsigned)sh;
    args.src_h.hi = 0u;
    args.rop.lo = (unsigned)rop;
    args.rop.hi = 0u;
    return duet_syscall1(SYS_GDI_STRETCH_BLT_DC, (unsigned)(unsigned long)&args) ? 1 : 0;
}

/* GAP: `section` / `offset` (file-mapping backed DIBs) are ignored,
 * matching 64-bit CreateDIBSection. */
__declspec(dllexport) HBITMAP __stdcall CreateDIBSection(HDC dc, const void* bmi, UINT usage, void** bits,
                                                         HANDLE section, DWORD offset)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    (void)dc;
    (void)usage;
    (void)section;
    (void)offset;
    if (bits)
        *bits = (void*)0;
    if (!gdi32_dib_header_ex(bmi, &w, &h, &bpp, &fmt_flags))
        return (HBITMAP)0;
    const unsigned need = gdi32_dib_byte_size(w, h, bpp);
    if (need == 0u)
        return (HBITMAP)0;

    GDI32_DIBSECTION* slot = (GDI32_DIBSECTION*)0;
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        if (!g_dibsections[i].bmp)
        {
            slot = &g_dibsections[i];
            break;
        }
    }
    if (!slot)
        return (HBITMAP)0;

    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;

    const unsigned base = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, need, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                  GDI32_PAGE_READWRITE, 0u);
    if (base == 0u)
    {
        (void)duet_gdi32_obj_remove(&s_obj_table, gdi32_handle_u32(bmp));
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, (unsigned)(unsigned long)bmp);
        return (HBITMAP)0;
    }

    slot->bmp = bmp;
    slot->bits = (void*)(unsigned long)base;
    slot->res_bytes = need;
    slot->w = w;
    slot->h = h;
    slot->bpp = bpp;
    slot->fmt_flags = fmt_flags;
    {
        const unsigned char* hdr = (const unsigned char*)bmi;
        const unsigned comp = gdi32_rd32(hdr + 16);
        const unsigned img_sz = gdi32_rd32(hdr + 20);
        const int xppm = (int)gdi32_rd32(hdr + 24);
        const int yppm = (int)gdi32_rd32(hdr + 28);
        const unsigned clr_used = gdi32_rd32(hdr + 32);
        const unsigned clr_imp = gdi32_rd32(hdr + 36);
        (void)duet_gdi32_obj_put_dibsection(&s_obj_table, gdi32_handle_u32(bmp), w, h, bpp, gdi32_dib_stride(w, bpp),
                                            img_sz ? img_sz : need, comp, xppm, yppm, clr_used, clr_imp, base);
    }
    if (bits)
        *bits = slot->bits;
    return bmp;
}

__declspec(dllexport) HBITMAP __stdcall CreateDIBitmap(HDC dc, const void* header, DWORD init, const void* bits,
                                                       const void* bmi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u;
    int src_w = 0, src_h = 0;
    unsigned src_bpp = 0u, fmt_flags = 0u;
    const int want_init = ((init & 0x04u) != 0u && bits != (const void*)0);
    (void)dc;
    (void)usage;
    /* Parse `header` strictly within its 40-byte BITMAPINFOHEADER bounds;
     * never read BI_BITFIELDS mask DWORDs past byte 39 of `header`. */
    if (!gdi32_dib_header_geometry(header, &w, &h, &bpp))
        return (HBITMAP)0;
    if (want_init)
    {
        if (bmi != (const void*)0)
        {
            if (!gdi32_dib_header_ex(bmi, &src_w, &src_h, &src_bpp, &fmt_flags))
                return (HBITMAP)0;
        }
        else
        {
            if (gdi32_rd32((const unsigned char*)header + 16) != GDI32_BI_RGB)
                return (HBITMAP)0;
            src_w = w;
            src_h = h;
            src_bpp = bpp;
            fmt_flags = 0u;
        }
    }
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;
    if (want_init)
        (void)gdi32_push_dibits(bmp, bits, src_w, src_h, src_bpp, fmt_flags);
    return bmp;
}

static __attribute__((noinline)) int gdi32_get_dibits_sys(HBITMAP bmp, void* bits, int w, int h, unsigned fmt,
                                                          unsigned bytes)
{
    return duet_syscall6(SYS_GDI_GET_DIBITS, (unsigned)(unsigned long)bmp, (unsigned)(unsigned long)bits, (unsigned)w,
                         (unsigned)h, fmt, bytes);
}

static __attribute__((noinline)) int gdi32_bitblt_win_sys(HWND hwnd, int x, int y, int w, int h, unsigned buf_va)
{
    return duet_syscall6(SYS_GDI_BITBLT, (unsigned)(unsigned long)hwnd, (unsigned)x, (unsigned)y, (unsigned)w,
                         (unsigned)h, buf_va);
}

/* SetDIBits / GetDIBits — full-image fast path and partial scanline bands
 * (start != 0 or scans < |biHeight|) staged through a temporary DIB buffer so
 * non-band rows remain intact and bounds are strictly clamped to |biHeight|. */
__declspec(dllexport) INT __stdcall SetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, const void* bits,
                                              const void* bi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    unsigned band_start = 0u, band_lines = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !bits || !gdi32_dib_header_ex(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    if (!gdi32_32_dib_band_clamp(rows, start, scans, &band_start, &band_lines))
        return 0;
    if (band_start == 0u && band_lines == (unsigned)rows)
        return (INT)gdi32_push_dibits(bmp, bits, w, h, bpp, fmt_flags);

    const unsigned stride = gdi32_dib_stride(w, bpp);
    const unsigned full_bytes = gdi32_dib_byte_size(w, h, bpp);
    if (stride == 0u || full_bytes == 0u || full_bytes > 64u * 1024u * 1024u)
        return 0;
    const unsigned stage_va = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, full_bytes,
                                                      GDI32_MEM_RESERVE | GDI32_MEM_COMMIT, GDI32_PAGE_READWRITE, 0u);
    if (stage_va == 0u)
        return 0;
    unsigned char* stage = (unsigned char*)(unsigned long)stage_va;
    (void)gdi32_get_dibits_sys(bmp, stage, w, h, bpp | fmt_flags, full_bytes);
    const unsigned band_off = band_start * stride;
    const unsigned band_bytes = band_lines * stride;
    const unsigned char* src = (const unsigned char*)bits;
    for (unsigned i = 0u; i < band_bytes; ++i)
        stage[band_off + i] = src[i];
    const int pushed = gdi32_push_dibits(bmp, stage, w, h, bpp, fmt_flags);
    (void)duet_syscall3(SYS_VIRTUAL_FREE, stage_va, 0u, GDI32_MEM_RELEASE);
    return (pushed > 0) ? (INT)band_lines : 0;
}

__declspec(dllexport) INT __stdcall GetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, void* bits, void* bi,
                                              UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    unsigned band_start = 0u, band_lines = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !gdi32_dib_header_ex(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    if (!bits)
        return rows;
    if (!gdi32_32_dib_band_clamp(rows, start, scans, &band_start, &band_lines))
        return 0;
    const unsigned stride = gdi32_dib_stride(w, bpp);
    const unsigned bytes = gdi32_dib_byte_size(w, h, bpp);
    if (stride == 0u || bytes == 0u)
        return 0;
    if (band_start == 0u && band_lines == (unsigned)rows)
        return (INT)gdi32_get_dibits_sys(bmp, bits, w, h, bpp | fmt_flags, bytes);
    if (bytes > 64u * 1024u * 1024u)
        return 0;
    const unsigned stage_va = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                      GDI32_PAGE_READWRITE, 0u);
    if (stage_va == 0u)
        return 0;
    const int moved = gdi32_get_dibits_sys(bmp, (void*)(unsigned long)stage_va, w, h, bpp | fmt_flags, bytes);
    if (moved > 0)
    {
        const unsigned char* stage = (const unsigned char*)(unsigned long)stage_va;
        const unsigned band_off = band_start * stride;
        const unsigned band_bytes = band_lines * stride;
        unsigned char* dst = (unsigned char*)bits;
        for (unsigned i = 0u; i < band_bytes; ++i)
            dst[i] = stage[band_off + i];
    }
    (void)duet_syscall3(SYS_VIRTUAL_FREE, stage_va, 0u, GDI32_MEM_RELEASE);
    return (moved > 0) ? (INT)band_lines : 0;
}

static INT gdi32_32_stretch_dibits_band(HDC dc, int xDest, int yDest, int DestWidth, int DestHeight, int xSrc, int ySrc,
                                        int SrcWidth, int SrcHeight, UINT start_scan, UINT scan_lines, int use_band,
                                        const void* lpBits, const void* lpbmi, UINT iUsage, DWORD rop)
{
    (void)iUsage;
    (void)rop;
    if (!dc || !lpBits || !lpbmi || SrcWidth <= 0 || SrcHeight <= 0 || DestWidth <= 0 || DestHeight <= 0)
        return 0;
    int bi_w = 0, bi_h_raw = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    if (!gdi32_dib_header_ex(lpbmi, &bi_w, &bi_h_raw, &bpp, &fmt_flags))
        return 0;
    const int top_down = (bi_h_raw < 0) ? 1 : 0;
    const int bi_h = gdi32_dib_rows(bi_h_raw);
    if (bi_h <= 0 || bi_w > 0xFFFF || bi_h > 0xFFFF || SrcWidth > 0xFFFF || SrcHeight > 0xFFFF)
        return 0;
    if (gdi32_dib_byte_size(bi_w, bi_h, bpp) == 0u)
        return 0;
    unsigned band_start = 0u, band_lines = (unsigned)bi_h;
    if (use_band && !gdi32_32_dib_band_clamp(bi_h, start_scan, scan_lines, &band_start, &band_lines))
        return 0;
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return use_band ? (INT)band_lines : SrcHeight;
    const int dw = (DestWidth > 2048) ? 2048 : DestWidth;
    const int dh = (DestHeight > 2048) ? 2048 : DestHeight;

    int dy_first = dh;
    int dy_last = -1;
    for (int dy = 0; dy < dh; ++dy)
    {
        const int sy_rel = ySrc + (int)(((unsigned)dy * (unsigned)SrcHeight) / (unsigned)dh);
        unsigned band_row = 0u;
        if (gdi32_32_dib_band_row_index(top_down, bi_h, sy_rel, band_start, band_lines, &band_row))
        {
            if (dy < dy_first)
                dy_first = dy;
            if (dy > dy_last)
                dy_last = dy;
        }
    }
    if (dy_last < dy_first)
        return 0;
    const int out_h = dy_last - dy_first + 1;
    const unsigned bytes = (unsigned)dw * (unsigned)out_h * 4u;
    const unsigned buf_va = (unsigned)duet_syscall4(SYS_VIRTUAL_ALLOC, bytes, GDI32_MEM_RESERVE | GDI32_MEM_COMMIT,
                                                    GDI32_PAGE_READWRITE, 0u);
    if (buf_va == 0u)
        return 0;
    DWORD* dst = (DWORD*)(unsigned long)buf_va;
    const unsigned char* src = (const unsigned char*)lpBits;
    const unsigned src_stride = gdi32_dib_stride(bi_w, bpp);
    for (int dy = dy_first; dy <= dy_last; ++dy)
    {
        int sy_rel = ySrc + (int)(((unsigned)dy * (unsigned)SrcHeight) / (unsigned)dh);
        if (sy_rel < 0)
            sy_rel = 0;
        else if (sy_rel >= bi_h)
            sy_rel = bi_h - 1;
        unsigned band_row = 0u;
        if (!gdi32_32_dib_band_row_index(top_down, bi_h, sy_rel, band_start, band_lines, &band_row))
            continue;
        const unsigned char* srow = src + band_row * src_stride;
        DWORD* drow = dst + (unsigned)(dy - dy_first) * (unsigned)dw;
        for (int dx = 0; dx < dw; ++dx)
        {
            int sx = xSrc + (int)(((unsigned)dx * (unsigned)SrcWidth) / (unsigned)dw);
            if (sx < 0)
                sx = 0;
            else if (sx >= bi_w)
                sx = bi_w - 1;
            if (bpp == 32u)
            {
                const unsigned char* p = srow + (unsigned)sx * 4u;
                drow[dx] = ((DWORD)p[0]) | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | 0xFF000000u;
            }
            else if (bpp == 24u)
            {
                const unsigned char* p = srow + (unsigned)sx * 3u;
                drow[dx] = ((DWORD)p[0]) | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | 0xFF000000u;
            }
            else
            {
                const unsigned char* p = srow + (unsigned)sx * 2u;
                const unsigned v = (unsigned)p[0] | ((unsigned)p[1] << 8);
                unsigned r, g, b;
                if (fmt_flags & GDI32_DIB_FMT_RGB565)
                {
                    const unsigned r5 = (v >> 11) & 0x1Fu;
                    const unsigned g6 = (v >> 5) & 0x3Fu;
                    const unsigned b5 = v & 0x1Fu;
                    r = (r5 << 3) | (r5 >> 2);
                    g = (g6 << 2) | (g6 >> 4);
                    b = (b5 << 3) | (b5 >> 2);
                }
                else
                {
                    const unsigned r5 = (v >> 10) & 0x1Fu;
                    const unsigned g5 = (v >> 5) & 0x1Fu;
                    const unsigned b5 = v & 0x1Fu;
                    r = (r5 << 3) | (r5 >> 2);
                    g = (g5 << 3) | (g5 >> 2);
                    b = (b5 << 3) | (b5 >> 2);
                }
                drow[dx] = (DWORD)(b | (g << 8) | (r << 16) | 0xFF000000u);
            }
        }
    }
    (void)gdi32_bitblt_win_sys(hwnd, xDest, yDest + dy_first, dw, out_h, buf_va);
    (void)duet_syscall3(SYS_VIRTUAL_FREE, buf_va, 0u, GDI32_MEM_RELEASE);
    return use_band ? out_h : SrcHeight;
}

__declspec(dllexport) INT __stdcall StretchDIBits(HDC dc, int xDest, int yDest, int DestWidth, int DestHeight, int xSrc,
                                                  int ySrc, int SrcWidth, int SrcHeight, const void* lpBits,
                                                  const void* lpbmi, UINT iUsage, DWORD rop)
{
    return gdi32_32_stretch_dibits_band(dc, xDest, yDest, DestWidth, DestHeight, xSrc, ySrc, SrcWidth, SrcHeight, 0u,
                                        0u, 0, lpBits, lpbmi, iUsage, rop);
}

__declspec(dllexport) INT __stdcall SetDIBitsToDevice(HDC dc, int xDest, int yDest, DWORD w, DWORD h, int xSrc,
                                                      int ySrc, UINT StartScan, UINT cLines, const void* lpvBits,
                                                      const void* lpbmi, UINT ColorUse)
{
    if (cLines == 0u || w == 0u || h == 0u)
        return 0;
    return gdi32_32_stretch_dibits_band(dc, xDest, yDest, (int)w, (int)h, xSrc, ySrc, (int)w, (int)h, StartScan, cLines,
                                        1, lpvBits, lpbmi, ColorUse, 0x00CC0020u);
}

__declspec(dllexport) HPEN __stdcall ExtCreatePen(DWORD style, DWORD width, const void* lb, DWORD style_count,
                                                  const DWORD* style_array)
{
    (void)style_count;
    (void)style_array;
    if (!lb)
        return (HPEN)0;
    /* LOGBRUSH again: { lbStyle, lbColor, lbHatch }. */
    const unsigned char* p = (const unsigned char*)lb;
    return CreatePen((int)style, (int)width, (COLORREF)gdi32_rd32(p + 4));
}

__declspec(dllexport) HRGN __stdcall CreateRectRgn(int left, int top, int right, int bottom)
{
    return (HRGN)(unsigned long)duet_gdi32_rgn_create_rect(&s_rgn_table, left, top, right, bottom);
}

__declspec(dllexport) HRGN __stdcall CreateRectRgnIndirect(const void* rect)
{
    if (!rect)
        return (HRGN)0;
    const unsigned char* p = (const unsigned char*)rect;
    Duet32Rect rc;
    rc.left = (int)gdi32_rd32(p + 0);
    rc.top = (int)gdi32_rd32(p + 4);
    rc.right = (int)gdi32_rd32(p + 8);
    rc.bottom = (int)gdi32_rd32(p + 12);
    return (HRGN)(unsigned long)duet_gdi32_rgn_create_rect_indirect(&s_rgn_table, &rc);
}

__declspec(dllexport) INT __stdcall GetRgnBox(HRGN hrgn, void* lprc)
{
    if (!lprc)
        return DUET_GDI32_RGN_ERROR;
    Duet32Rect box;
    const int kind = duet_gdi32_rgn_get_box(&s_rgn_table, gdi32_handle_u32(hrgn), &box);
    if (kind == DUET_GDI32_RGN_ERROR)
        return DUET_GDI32_RGN_ERROR;
    RECT* out = (RECT*)lprc;
    out->left = box.left;
    out->top = box.top;
    out->right = box.right;
    out->bottom = box.bottom;
    return kind;
}

/* SaveDC / RestoreDC snapshot the DC state this port keeps: pen,
 * brush, text and background colour, current point, text alignment,
 * and mapping mode, with bounded per-DC nesting. */
#define GDI32_SAVE_STACK_DEPTH 8

typedef struct
{
    HDC dc;
    int level;
    HGDIOBJ pen;
    HGDIOBJ brush;
    COLORREF text_colour;
    COLORREF bk_colour;
    INT cur_x;
    INT cur_y;
    UINT text_align;
    INT map_mode;
} GDI32_DC_SAVE;

static GDI32_DC_SAVE s_save_stack[GDI32_SAVE_STACK_DEPTH];
static int s_save_count = 0;

static void gdi32_savedc_purge_dc(HDC dc)
{
    int dst = 0;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc != dc)
        {
            if (dst != i)
                s_save_stack[dst] = s_save_stack[i];
            ++dst;
        }
    }
    s_save_count = dst;
}

__declspec(dllexport) INT __stdcall SaveDC(HDC dc)
{
    if (!gdi32_is_valid_dc(dc) || s_save_count >= GDI32_SAVE_STACK_DEPTH)
        return 0;
    int dc_level = 1;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc == dc)
            ++dc_level;
    }
    GDI32_DC_SAVE* slot = &s_save_stack[s_save_count++];
    slot->dc = dc;
    slot->level = dc_level;
    slot->pen = s_cur_pen;
    slot->brush = s_cur_brush;
    slot->text_colour = s_text_colour;
    slot->bk_colour = s_bk_colour;
    slot->cur_x = s_cur_x;
    slot->cur_y = s_cur_y;
    slot->text_align = duet_gdi32_dc_get_text_align(&s_dc_states, gdi32_handle_u32(dc));
    if (slot->text_align == DUET_GDI32_GDI_ERROR)
        slot->text_align = 0u;
    slot->map_mode = duet_gdi32_dc_get_map_mode(&s_dc_states, gdi32_handle_u32(dc));
    if (slot->map_mode == 0)
        slot->map_mode = DUET_GDI32_MM_TEXT;
    return dc_level;
}

__declspec(dllexport) BOOL __stdcall RestoreDC(HDC dc, int saved)
{
    if (!gdi32_is_valid_dc(dc) || saved == 0)
        return 0;
    int dc_depth = 0;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc == dc)
            ++dc_depth;
    }
    if (dc_depth == 0)
        return 0;
    const int target_level = (saved < 0) ? (dc_depth + saved + 1) : saved;
    if (target_level < 1 || target_level > dc_depth)
        return 0;

    int found = -1;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (s_save_stack[i].dc == dc && s_save_stack[i].level == target_level)
        {
            found = i;
            break;
        }
    }
    if (found < 0)
        return 0;

    s_cur_pen = s_save_stack[found].pen;
    s_cur_brush = s_save_stack[found].brush;
    s_text_colour = s_save_stack[found].text_colour;
    s_bk_colour = s_save_stack[found].bk_colour;
    s_cur_x = s_save_stack[found].cur_x;
    s_cur_y = s_save_stack[found].cur_y;
    (void)duet_gdi32_dc_set_text_align(&s_dc_states, gdi32_handle_u32(dc), s_save_stack[found].text_align);
    (void)duet_gdi32_dc_set_map_mode(&s_dc_states, gdi32_handle_u32(dc), s_save_stack[found].map_mode);

    int dst = 0;
    for (int i = 0; i < s_save_count; ++i)
    {
        if (!(s_save_stack[i].dc == dc && s_save_stack[i].level >= target_level))
        {
            if (dst != i)
                s_save_stack[dst] = s_save_stack[i];
            ++dst;
        }
    }
    s_save_count = dst;
    return 1;
}

/* ------------------------------------------------------------------
 * Wave 5 WGL pixel format + gamma + region/viewport helpers (Wow.exe)
 * ------------------------------------------------------------------ */

#define GDI32_SYS_DLL_BASE_BY_NAME 172

typedef struct
{
    unsigned short nSize;
    unsigned short nVersion;
    DWORD dwFlags;
    unsigned char iPixelType;
    unsigned char cColorBits;
    unsigned char cRedBits;
    unsigned char cRedShift;
    unsigned char cGreenBits;
    unsigned char cGreenShift;
    unsigned char cBlueBits;
    unsigned char cBlueShift;
    unsigned char cAlphaBits;
    unsigned char cAlphaShift;
    unsigned char cAccumBits;
    unsigned char cAccumRedBits;
    unsigned char cAccumGreenBits;
    unsigned char cAccumBlueBits;
    unsigned char cAccumAlphaBits;
    unsigned char cDepthBits;
    unsigned char cStencilBits;
    unsigned char cAuxBuffers;
    unsigned char iLayerType;
    unsigned char bReserved;
    DWORD dwLayerMask;
    DWORD dwVisibleMask;
    DWORD dwDamageMask;
} GDI32_PFD32;

static struct
{
    unsigned key;
    int fmt;
} s_pfd32[16];
static unsigned short s_gamma_ramp[3][256];
static int s_gamma_inited = 0;
static int s_vp_org_x = 0;
static int s_vp_org_y = 0;

static void gdi32_fill_pfd32(int idx, GDI32_PFD32* p)
{
    duet_gdi32_zero_bytes(p, (unsigned)sizeof(*p));
    p->nSize = (unsigned short)sizeof(*p);
    p->nVersion = 1;
    p->dwFlags = 0x00000004u /* PFD_DRAW_TO_WINDOW */ | 0x00000020u /* PFD_SUPPORT_OPENGL */ |
                 ((idx == 1) ? 0x00000001u /* PFD_DOUBLEBUFFER */ : 0u);
    p->iPixelType = 0; /* PFD_TYPE_RGBA */
    p->cColorBits = 32;
    p->cRedBits = 8;
    p->cRedShift = 16;
    p->cGreenBits = 8;
    p->cGreenShift = 8;
    p->cBlueBits = 8;
    p->cBlueShift = 0;
    p->cAlphaBits = 8;
    p->cAlphaShift = 24;
    p->cDepthBits = 24;
    p->cStencilBits = 8;
}

__declspec(dllexport) int __stdcall ChoosePixelFormat(HDC dc, const void* ppfd)
{
    (void)dc;
    if (!ppfd)
        return 1;
    const GDI32_PFD32* p = (const GDI32_PFD32*)ppfd;
    return (p->dwFlags & 1u) ? 1 : 2;
}

__declspec(dllexport) int __stdcall DescribePixelFormat(HDC dc, int iPixelFormat, UINT nBytes, void* ppfd)
{
    (void)dc;
    if (!ppfd)
        return 2;
    if (iPixelFormat < 1 || iPixelFormat > 2 || nBytes < (UINT)sizeof(GDI32_PFD32))
        return 0;
    gdi32_fill_pfd32(iPixelFormat, (GDI32_PFD32*)ppfd);
    return 2;
}

__declspec(dllexport) int __stdcall GetPixelFormat(HDC dc)
{
    unsigned key = gdi32_handle_u32(dc);
    if (!key)
        return 0;
    for (int i = 0; i < 16; ++i)
    {
        if (s_pfd32[i].key == key)
            return s_pfd32[i].fmt;
    }
    return 0;
}

__declspec(dllexport) BOOL __stdcall SetPixelFormat(HDC dc, int format, const void* ppfd)
{
    (void)ppfd;
    unsigned key = gdi32_handle_u32(dc);
    if (!key || format < 1 || format > 2)
        return 0;
    int empty = -1;
    for (int i = 0; i < 16; ++i)
    {
        if (s_pfd32[i].key == key)
        {
            s_pfd32[i].fmt = format;
            return 1;
        }
        if (empty < 0 && s_pfd32[i].key == 0u)
            empty = i;
    }
    if (empty < 0)
        empty = 0;
    s_pfd32[empty].key = key;
    s_pfd32[empty].fmt = format;
    return 1;
}

typedef BOOL(__stdcall* gdi32_wgl_swap_fn)(HDC);
static gdi32_wgl_swap_fn s_wgl_swap = (gdi32_wgl_swap_fn)0;

static int gdi32_32_streq(const char* a, const char* b)
{
    while (*a && *b)
    {
        if (*a != *b)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static void* gdi32_32_find_export(const unsigned char* base, const char* name)
{
    if (!base || base[0] != 'M' || base[1] != 'Z')
        return (void*)0;
    unsigned lfa = gdi32_rd32(base + 0x3Cu);
    if (lfa < 0x40u || lfa > 0x1000u)
        return (void*)0;
    const unsigned char* opt = base + lfa + 24u;
    unsigned magic = gdi32_rd16(opt);
    unsigned dd_off = (magic == 0x10Bu) ? 96u : ((magic == 0x20Bu) ? 112u : 0u);
    if (!dd_off)
        return (void*)0;
    unsigned exp_rva = gdi32_rd32(opt + dd_off);
    if (!exp_rva)
        return (void*)0;
    const unsigned char* exp = base + exp_rva;
    unsigned num = gdi32_rd32(exp + 24u);
    unsigned fns = gdi32_rd32(exp + 28u);
    unsigned nms = gdi32_rd32(exp + 32u);
    unsigned ord = gdi32_rd32(exp + 36u);
    for (unsigned i = 0; i < num && i < 4096u; ++i)
    {
        unsigned nr = gdi32_rd32(base + nms + i * 4u);
        if (nr && gdi32_32_streq((const char*)(base + nr), name))
        {
            unsigned oi = gdi32_rd16(base + ord + i * 2u);
            unsigned fr = gdi32_rd32(base + fns + oi * 4u);
            if (fr)
                return (void*)(base + fr);
        }
    }
    return (void*)0;
}

__declspec(dllexport) BOOL __stdcall SwapBuffers(HDC dc)
{
    if (!s_wgl_swap)
    {
        static const char kDll[] = "opengl32.dll";
        unsigned base = (unsigned)duet_syscall2(GDI32_SYS_DLL_BASE_BY_NAME, (unsigned)(unsigned long)kDll, 12u);
        if (base != 0u)
            s_wgl_swap =
                (gdi32_wgl_swap_fn)gdi32_32_find_export((const unsigned char*)(unsigned long)base, "wglSwapBuffers");
    }
    if (s_wgl_swap)
        return s_wgl_swap(dc);
    return dc ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall GdiFlush(void)
{
    return 1;
}

__declspec(dllexport) COLORREF __stdcall GetBkColor(HDC dc)
{
    (void)dc;
    return s_bk_colour;
}

__declspec(dllexport) BOOL __stdcall GetDeviceGammaRamp(HDC dc, void* lpRamp)
{
    (void)dc;
    if (!lpRamp)
        return 0;
    if (!s_gamma_inited)
    {
        for (int i = 0; i < 256; ++i)
        {
            unsigned short v = (unsigned short)(i * 257);
            s_gamma_ramp[0][i] = v;
            s_gamma_ramp[1][i] = v;
            s_gamma_ramp[2][i] = v;
        }
        s_gamma_inited = 1;
    }
    unsigned short* dst = (unsigned short*)lpRamp;
    for (int c = 0; c < 3; ++c)
        for (int i = 0; i < 256; ++i)
            dst[c * 256 + i] = s_gamma_ramp[c][i];
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetDeviceGammaRamp(HDC dc, const void* lpRamp)
{
    (void)dc;
    if (!lpRamp)
        return 0;
    const unsigned short* src = (const unsigned short*)lpRamp;
    for (int c = 0; c < 3; ++c)
        for (int i = 0; i < 256; ++i)
            s_gamma_ramp[c][i] = src[c * 256 + i];
    s_gamma_inited = 1;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetTextExtentPoint32A(HDC dc, const char* str, int cnt, void* lpsz)
{
    (void)dc;
    (void)str;
    if (!lpsz)
        return 0;
    int* sz = (int*)lpsz;
    sz[0] = (cnt > 0 ? cnt : 0) * 8;
    sz[1] = 16;
    return 1;
}

__declspec(dllexport) int __stdcall CombineRgn(void* hrgnDst, void* hrgnSrc1, void* hrgnSrc2, int iMode)
{
    (void)hrgnDst;
    (void)hrgnSrc1;
    (void)hrgnSrc2;
    (void)iMode;
    return 2; /* SIMPLEREGION */
}

__declspec(dllexport) int __stdcall SelectClipRgn(HDC dc, void* hrgn)
{
    (void)dc;
    (void)hrgn;
    return 2; /* SIMPLEREGION */
}

__declspec(dllexport) BOOL __stdcall FillRgn(HDC dc, void* hrgn, HBRUSH hbr)
{
    RECT rc = {0, 0, 0, 0};
    if (!hrgn || GetRgnBox(hrgn, &rc) <= 1)
        return 1;
    return FillRect(dc, &rc, hbr) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall SetViewportOrgEx(HDC dc, int x, int y, void* lppt)
{
    (void)dc;
    if (lppt)
    {
        POINT* pt = (POINT*)lppt;
        pt->x = s_vp_org_x;
        pt->y = s_vp_org_y;
    }
    s_vp_org_x = x;
    s_vp_org_y = y;
    return 1;
}

__declspec(dllexport) BOOL __stdcall OffsetViewportOrgEx(HDC dc, int x, int y, void* lppt)
{
    return SetViewportOrgEx(dc, s_vp_org_x + x, s_vp_org_y + y, lppt);
}
#endif /* !DUETOS_WAVE25_HOST_TEST */
