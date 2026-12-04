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
#include "gdi32_32_internal.h"

#define SYS_GDI_GET_TEXT_METRICS 226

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
    case SYSTEM_FONT:
    default:
        return (HGDIOBJ)(unsigned long)DUET_GDI32_STOCK_SYSTEM_FONT;
    }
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
    if ((v & GDI32_TYPE_MASK) == GDI32_PEN_TAG)
    {
        HGDIOBJ prev = s_cur_pen;
        s_cur_pen = obj;
        return prev;
    }
    if ((v & GDI32_TYPE_MASK) == GDI32_BRUSH_TAG)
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

static COLORREF gdi32_pen_colour(void)
{
    return gdi32_object_colour(s_cur_pen, GDI32_PEN_TAG);
}

static COLORREF gdi32_brush_colour(void)
{
    return gdi32_object_colour(s_cur_brush, GDI32_BRUSH_TAG);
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

/* GAP: 32bpp initial bits only — a 24bpp DDB's WORD-aligned rows do not
 * match the DWORD-aligned DIB stride the kernel expects. */
__declspec(dllexport) HBITMAP __stdcall CreateBitmap(int w, int h, UINT planes, UINT bpp, const void* bits)
{
    if (w <= 0 || h <= 0 || planes != 1u)
        return (HBITMAP)0;
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, h);
    if (!bmp)
        return (HBITMAP)0;
    (void)duet_gdi32_obj_put_bitmap(&s_obj_table, gdi32_handle_u32(bmp), w, h, planes, bpp ? bpp : 32u);
    if (bits && bpp == 32u)
        (void)gdi32_push_dibits(bmp, bits, w, -h, 32u, 0u);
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
    const RECT* rc = (const RECT*)lprc;
    const INT w = rc->right - rc->left;
    const INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    return gdi32_rect_core(SYS_GDI_FILL_RECT, hwnd, rc->left, rc->top, w, h,
                           gdi32_object_colour(brush, GDI32_BRUSH_TAG))
               ? 1
               : 0;
}

__declspec(dllexport) INT __stdcall FrameRect(HDC dc, const void* lprc, HBRUSH brush)
{
    HWND hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !lprc)
        return 0;
    const RECT* rc = (const RECT*)lprc;
    const INT w = rc->right - rc->left;
    const INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    return gdi32_rect_core(SYS_GDI_RECTANGLE, hwnd, rc->left, rc->top, w, h,
                           gdi32_object_colour(brush, GDI32_BRUSH_TAG))
               ? 1
               : 0;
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
    /* Win32 Rectangle fills with the current brush, then outlines
     * with the current pen. Both primitives are recorded in that
     * order so the display-list replay reproduces it. */
    if (s_cur_brush)
    {
        (void)gdi32_rect_core(SYS_GDI_FILL_RECT, hwnd, left, top, w, h, gdi32_brush_colour());
    }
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
static COLORREF s_bk_colour = 0;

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

/* DrawText anchors at the rect's top-left. GAP: no word wrap, no
 * alignment flags, no multi-line layout — revisit when a PE needs
 * DT_CENTER / DT_WORDBREAK to read correctly. */
__declspec(dllexport) INT __stdcall DrawTextA(HDC dc, const char* text, int len, void* rect, UINT format)
{
    (void)format;
    const unsigned target = gdi32_text_target(dc);
    if (!target || !text || !rect)
        return 0;
    const RECT* rc = (const RECT*)rect;
    return gdi32_text_core(target, rc->left, rc->top, text, gdi32_strnlen(text, len)) ? 1 : 0;
}

__declspec(dllexport) INT __stdcall DrawTextW(HDC dc, const wchar_t16* text, int len, void* rect, UINT format)
{
    (void)format;
    if (!rect)
        return 0;
    const RECT* rc = (const RECT*)rect;
    return TextOutW(dc, rc->left, rc->top, text, len) ? 1 : 0;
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

__declspec(dllexport) INT __stdcall GetObjectA(HGDIOBJ obj, int cb, void* out)
{
    return duet_gdi32_obj_get_a(&s_obj_table, gdi32_handle_u32(obj), cb, out);
}

__declspec(dllexport) INT __stdcall GetObjectW(HGDIOBJ obj, int cb, void* out)
{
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

/* GAP: no partial scanline bands — start != 0 or scans != |biHeight|
 * is refused rather than transferring the wrong rows. */
__declspec(dllexport) INT __stdcall SetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, const void* bits,
                                              const void* bi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !bits || !gdi32_dib_header_ex(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    if (start != 0u || scans != (UINT)gdi32_dib_rows(h))
        return 0;
    return (INT)gdi32_push_dibits(bmp, bits, w, h, bpp, fmt_flags);
}

__declspec(dllexport) INT __stdcall GetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, void* bits, void* bi,
                                              UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !gdi32_dib_header_ex(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    if (!bits)
        return rows;
    if (start != 0u || scans != (UINT)rows)
        return 0;
    const unsigned bytes = gdi32_dib_byte_size(w, h, bpp);
    if (bytes == 0u)
        return 0;
    return (INT)duet_syscall6(SYS_GDI_GET_DIBITS, (unsigned)(unsigned long)bmp, (unsigned)(unsigned long)bits,
                              (unsigned)w, (unsigned)h, bpp | fmt_flags, bytes);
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
