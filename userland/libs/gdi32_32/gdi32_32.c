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

#include "gdi32_32_internal.h"

/* ------------------------------------------------------------------
 * Objects
 *
 * Pens and brushes are self-describing handles: type nibble + BGR
 * colour. Nothing is allocated, so nothing leaks and DeleteObject is
 * genuinely a no-op rather than a deferred bug.
 * ------------------------------------------------------------------ */

__declspec(dllexport) HPEN __stdcall CreatePen(int style, int width, COLORREF colour)
{
    /* GAP: dash/dot styles and widths above 1 px are not modelled —
     * the compositor's line primitive is a 1-px Bresenham run.
     * Revisit when the display list grows a stroke width. */
    (void)style;
    (void)width;
    return (HPEN)(unsigned long)(GDI32_PEN_TAG | (colour & GDI32_COLOUR_MASK));
}

__declspec(dllexport) HBRUSH __stdcall CreateSolidBrush(COLORREF colour)
{
    return (HBRUSH)(unsigned long)(GDI32_BRUSH_TAG | (colour & GDI32_COLOUR_MASK));
}

/* LOGBRUSH on i386: { UINT lbStyle; COLORREF lbColor; ULONG_PTR
 * lbHatch; } — 12 bytes. Only the solid style carries a colour we
 * can honour. */
__declspec(dllexport) HBRUSH __stdcall CreateBrushIndirect(const void* lb)
{
    if (!lb)
        return (HBRUSH)0;
    const unsigned* fields = (const unsigned*)lb;
    /* GAP: hatch and pattern brushes fall back to their solid
     * colour — the display list has no hatch primitive. */
    return CreateSolidBrush((COLORREF)fields[1]);
}

static HFONT gdi32_create_font_core(int h, int weight, DWORD italic, DWORD charset, const char* face)
{
    GDI32_CREATEFONT_ARGS args;
    args.height.lo = (unsigned)(h < 0 ? -h : h);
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
     * precision/quality hints are not modelled by the kernel font registry. */
    (void)w;
    (void)esc;
    (void)orient;
    (void)underline;
    (void)strikeout;
    (void)out_prec;
    (void)clip_prec;
    (void)quality;
    (void)pitch;
    return gdi32_create_font_core(h, weight, italic, charset, face);
}

__declspec(dllexport) HFONT __stdcall CreateFontW(int h, int w, int esc, int orient, int weight, DWORD italic,
                                                  DWORD underline, DWORD strikeout, DWORD charset, DWORD out_prec,
                                                  DWORD clip_prec, DWORD quality, DWORD pitch, const wchar_t16* face)
{
    (void)w;
    (void)esc;
    (void)orient;
    (void)underline;
    (void)strikeout;
    (void)out_prec;
    (void)clip_prec;
    (void)quality;
    (void)pitch;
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
    return gdi32_create_font_core(h, weight, italic, charset, ascii);
}

__declspec(dllexport) HFONT __stdcall CreateFontIndirectA(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* p = (const unsigned char*)lf;
    const int h = (int)gdi32_rd32(p + 0);
    const int weight = (int)gdi32_rd32(p + 16);
    const DWORD italic = (DWORD)p[20];
    const DWORD charset = (DWORD)p[23];
    return gdi32_create_font_core(h, weight, italic, charset, (const char*)(p + 28));
}

__declspec(dllexport) HFONT __stdcall CreateFontIndirectW(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* p = (const unsigned char*)lf;
    const int h = (int)gdi32_rd32(p + 0);
    const int weight = (int)gdi32_rd32(p + 16);
    const DWORD italic = (DWORD)p[20];
    const DWORD charset = (DWORD)p[23];
    const wchar_t16* wface = (const wchar_t16*)(p + 28);
    char ascii[32];
    int i = 0;
    for (; i < 31 && wface[i] != 0; ++i)
    {
        const wchar_t16 c = wface[i];
        ascii[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    ascii[i] = '\0';
    return gdi32_create_font_core(h, weight, italic, charset, ascii);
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
        return (HGDIOBJ)(unsigned long)(GDI32_BRUSH_TAG | 0x00FFFFFFu);
    case LTGRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)(GDI32_BRUSH_TAG | 0x00C0C0C0u);
    case GRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)(GDI32_BRUSH_TAG | 0x00808080u);
    case DKGRAY_BRUSH:
        return (HGDIOBJ)(unsigned long)(GDI32_BRUSH_TAG | 0x00404040u);
    case BLACK_BRUSH:
        return (HGDIOBJ)(unsigned long)GDI32_BRUSH_TAG;
    case WHITE_PEN:
        return (HGDIOBJ)(unsigned long)(GDI32_PEN_TAG | 0x00FFFFFFu);
    case BLACK_PEN:
        return (HGDIOBJ)(unsigned long)GDI32_PEN_TAG;
    case NULL_BRUSH:
    case NULL_PEN:
        /* A NULL brush/pen means "draw nothing"; an untagged
         * sentinel is what the draw calls below skip on. */
        return (HGDIOBJ)0x10005;
    case SYSTEM_FONT:
    default:
        return (HGDIOBJ)0x10004;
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
    /* Regions have no selectable state here. */
    return (HGDIOBJ)0;
}

__declspec(dllexport) BOOL __stdcall DeleteObject(HGDIOBJ obj)
{
    if (!obj)
        return 0;
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_BITMAP))
    {
        (void)gdi32_release_dibsection((HBITMAP)obj);
        return duet_syscall1(SYS_GDI_DELETE_OBJECT, (unsigned)(unsigned long)obj) ? 1 : 0;
    }
    if (gdi32_is_kernel_tag(obj, GDI32_KTAG_FONT))
        return duet_syscall1(SYS_GDI_DELETE_OBJECT, (unsigned)(unsigned long)obj) ? 1 : 0;
    /* Self-describing handles and stock sentinels own no kernel memory. */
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
} GDI32_DIBSECTION;

static GDI32_DIBSECTION g_dibsections[GDI32_MAX_DIBSECTIONS];

static int gdi32_push_dibits(HBITMAP bmp, const void* bits, int w, int h, unsigned bpp)
{
    const unsigned bytes = gdi32_dib_byte_size(w, h, bpp);
    if (!bmp || !bits || bytes == 0u)
        return 0;
    return duet_syscall6(SYS_GDI_SET_DIBITS, (unsigned)(unsigned long)bmp, (unsigned)(unsigned long)bits, (unsigned)w,
                         (unsigned)h, bpp, bytes);
}

static void gdi32_flush_dibsections(void)
{
    for (int i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        GDI32_DIBSECTION* s = &g_dibsections[i];
        if (s->bmp && s->bits)
            (void)gdi32_push_dibits(s->bmp, s->bits, s->w, s->h, s->bpp);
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
    if (gdi32_hwnd_from_hdc(dc) != (HWND)0)
        return 1;
    return duet_syscall1(SYS_GDI_DELETE_DC, (unsigned)(unsigned long)dc) ? 1 : 0;
}

__declspec(dllexport) HBITMAP __stdcall CreateCompatibleBitmap(HDC dc, int w, int h)
{
    if (w <= 0 || h <= 0)
        return (HBITMAP)0;
    return (HBITMAP)(unsigned long)(unsigned)duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, (unsigned)(unsigned long)dc,
                                                           (unsigned)w, (unsigned)h);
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
    if (bits && bpp == 32u)
        (void)gdi32_push_dibits(bmp, bits, w, -h, 32u);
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

static BOOL gdi32_line_core(HWND hwnd, INT x0, INT y0, INT x1, INT y1, COLORREF colour)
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

/* STUB: no arc primitive exists in the display list; the call is
 * accepted so a caller's error path stays quiet and nothing draws. */
__declspec(dllexport) BOOL __stdcall Arc(HDC dc, int a, int b, int c, int d, int e, int f, int g, int h)
{
    (void)dc;
    (void)a;
    (void)b;
    (void)c;
    (void)d;
    (void)e;
    (void)f;
    (void)g;
    (void)h;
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

/* STUB: the display list records primitives rather than a readable
 * pixel buffer, so there is nothing to sample. CLR_INVALID is the
 * Win32 failure value, which is the honest answer. */
__declspec(dllexport) COLORREF __stdcall GetPixel(HDC dc, int x, int y)
{
    (void)dc;
    (void)x;
    (void)y;
    return (COLORREF)-1;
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

static BOOL gdi32_text_core(unsigned target_dc, INT x, INT y, const char* text, unsigned len)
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

__declspec(dllexport) BOOL __stdcall TextOutA(HDC dc, int x, int y, const char* text, int len)
{
    const unsigned target = gdi32_text_target(dc);
    if (!target || !text)
        return 0;
    return gdi32_text_core(target, x, y, text, gdi32_strnlen(text, len));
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
    return gdi32_text_core(target, x, y, buf, n);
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
#define TA_LEFT 0
#define MM_TEXT 1

/* GAP: window-DC text is always transparent; memory DCs honour
 * TRANSPARENT / OPAQUE via SYS_GDI_SET_BK_MODE. */
__declspec(dllexport) INT __stdcall SetBkMode(HDC dc, int mode)
{
    if (gdi32_is_memdc(dc))
        return duet_syscall2(SYS_GDI_SET_BK_MODE, (unsigned)(unsigned long)dc, (unsigned)mode);
    return TRANSPARENT;
}

/* STUB: text alignment and mapping mode have no effect on the display
 * list's fixed top-left, device-units text primitive. Each returns the
 * Win32 default so a save/restore pair is not misled. */
__declspec(dllexport) UINT __stdcall SetTextAlign(HDC dc, UINT mode)
{
    (void)dc;
    (void)mode;
    return TA_LEFT;
}

__declspec(dllexport) INT __stdcall SetMapMode(HDC dc, int mode)
{
    (void)dc;
    (void)mode;
    return MM_TEXT;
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

/* STUB: object introspection needs the allocation table this port
 * does not keep, so GetObject reports "no data written". */
__declspec(dllexport) INT __stdcall GetObjectA(HGDIOBJ obj, int cb, void* out)
{
    (void)obj;
    (void)cb;
    (void)out;
    return 0;
}

__declspec(dllexport) INT __stdcall GetObjectW(HGDIOBJ obj, int cb, void* out)
{
    (void)obj;
    (void)cb;
    (void)out;
    return 0;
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
    unsigned bpp = 0u;
    (void)dc;
    (void)usage;
    (void)section;
    (void)offset;
    if (bits)
        *bits = (void*)0;
    if (!gdi32_dib_header(bmi, &w, &h, &bpp))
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
        (void)duet_syscall1(SYS_GDI_DELETE_OBJECT, (unsigned)(unsigned long)bmp);
        return (HBITMAP)0;
    }

    slot->bmp = bmp;
    slot->bits = (void*)(unsigned long)base;
    slot->res_bytes = need;
    slot->w = w;
    slot->h = h;
    slot->bpp = bpp;
    if (bits)
        *bits = slot->bits;
    return bmp;
}

__declspec(dllexport) HBITMAP __stdcall CreateDIBitmap(HDC dc, const void* header, DWORD init, const void* bits,
                                                       const void* bmi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u;
    (void)dc;
    (void)bmi;
    (void)usage;
    if (!gdi32_dib_header(header, &w, &h, &bpp))
        return (HBITMAP)0;
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;
    if ((init & 0x04u) && bits)
        (void)gdi32_push_dibits(bmp, bits, w, h, bpp);
    return bmp;
}

/* GAP: no partial scanline bands — start != 0 or scans != |biHeight|
 * is refused rather than transferring the wrong rows. */
__declspec(dllexport) INT __stdcall SetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, const void* bits,
                                              const void* bi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !bits || !gdi32_dib_header(bi, &w, &h, &bpp))
        return 0;
    if (start != 0u || scans != (UINT)gdi32_dib_rows(h))
        return 0;
    return (INT)gdi32_push_dibits(bmp, bits, w, h, bpp);
}

__declspec(dllexport) INT __stdcall GetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, void* bits, void* bi,
                                              UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u;
    (void)dc;
    (void)usage;
    if (!bmp || !gdi32_dib_header(bi, &w, &h, &bpp))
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
                              (unsigned)w, (unsigned)h, bpp, bytes);
}

__declspec(dllexport) HPEN __stdcall ExtCreatePen(DWORD style, DWORD width, const void* lb, DWORD style_count,
                                                  const DWORD* style_array)
{
    (void)style_count;
    (void)style_array;
    if (!lb)
        return (HPEN)0;
    /* LOGBRUSH again: { lbStyle, lbColor, lbHatch }. */
    const unsigned* fields = (const unsigned*)lb;
    return CreatePen((int)style, (int)width, (COLORREF)fields[1]);
}

/* STUB: clipping regions are not modelled — the compositor clips
 * every primitive to the client rect and nothing finer. */
__declspec(dllexport) HRGN __stdcall CreateRectRgnIndirect(const void* rect)
{
    (void)rect;
    return (HRGN)0x10006;
}

/* SaveDC / RestoreDC snapshot the DC state this port actually keeps:
 * pen, brush, text and background colour, and the current point.
 * That covers the save-draw-restore idiom around a WM_PAINT
 * handler, which is the only use these see. */
static struct
{
    HGDIOBJ pen;
    HGDIOBJ brush;
    COLORREF text_colour;
    COLORREF bk_colour;
    INT cur_x;
    INT cur_y;
    int valid;
} s_dc_saved;

__declspec(dllexport) INT __stdcall SaveDC(HDC dc)
{
    (void)dc;
    s_dc_saved.pen = s_cur_pen;
    s_dc_saved.brush = s_cur_brush;
    s_dc_saved.text_colour = s_text_colour;
    s_dc_saved.bk_colour = s_bk_colour;
    s_dc_saved.cur_x = s_cur_x;
    s_dc_saved.cur_y = s_cur_y;
    s_dc_saved.valid = 1;
    /* GAP: one save slot, so nested SaveDC calls collapse onto each
     * other and only depth 1 restores correctly. Revisit if a PE is
     * seen nesting them. */
    return 1;
}

__declspec(dllexport) BOOL __stdcall RestoreDC(HDC dc, int saved)
{
    (void)dc;
    (void)saved;
    if (!s_dc_saved.valid)
        return 0;
    s_cur_pen = s_dc_saved.pen;
    s_cur_brush = s_dc_saved.brush;
    s_text_colour = s_dc_saved.text_colour;
    s_bk_colour = s_dc_saved.bk_colour;
    s_cur_x = s_dc_saved.cur_x;
    s_cur_y = s_dc_saved.cur_y;
    s_dc_saved.valid = 0;
    return 1;
}
