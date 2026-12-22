/*
 * pe32_window — PE32 (i386) GUI test image for the USER32 rung of the
 * PE32 ladder. Registers a window class, creates a window, and drives
 * a full message loop against the kernel window manager: post → peek →
 * dispatch → WndProc → paint → quit.
 *
 * The point of this image is the things a compile cannot prove:
 *
 *   - RegisterClassA actually stores lpfnWndProc (it used to discard
 *     it and return a fake atom), and CreateWindowExA copies it into
 *     the new window so DispatchMessage can find it from the HWND.
 *   - PeekMessage repacks the kernel's 32-byte wire message into the
 *     caller's 28-byte i386 MSG. Step 6 plants a canary immediately
 *     after the MSG and checks it survives — a pass-through
 *     implementation writes 4 bytes past the end of the struct and
 *     trips it.
 *   - DispatchMessage really calls back into this image's WndProc.
 *
 * Built with i686-w64-mingw32-gcc, freestanding, entry mainCRTStartup.
 * Reports the standardized battery verdict line and exits rc=0x42 on
 * success so the boot scraper has a deterministic signature.
 */

typedef void* HANDLE;
typedef unsigned long DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef int INT;
typedef int LRESULT;
typedef unsigned int WPARAM;
typedef unsigned int LPARAM;
typedef unsigned short ATOM;

#define STD_OUTPUT_HANDLE ((DWORD) - 11)

/* kernel32 */
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) BOOL __stdcall WriteConsoleA(HANDLE, const void*, DWORD, DWORD*, void*);

/* user32 */
__declspec(dllimport) ATOM __stdcall RegisterClassA(const void*);
__declspec(dllimport) HANDLE __stdcall CreateWindowExA(DWORD, const char*, const char*, DWORD, int, int, int, int,
                                                       HANDLE, HANDLE, HANDLE, void*);
__declspec(dllimport) BOOL __stdcall ShowWindow(HANDLE, int);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HANDLE);
__declspec(dllimport) BOOL __stdcall GetClientRect(HANDLE, void*);
__declspec(dllimport) long __stdcall GetWindowLongA(HANDLE, int);
__declspec(dllimport) BOOL __stdcall PostMessageA(HANDLE, UINT, WPARAM, LPARAM);
__declspec(dllimport) BOOL __stdcall PeekMessageA(void*, HANDLE, UINT, UINT, UINT);
__declspec(dllimport) BOOL __stdcall GetMessageA(void*, HANDLE, UINT, UINT);
__declspec(dllimport) LRESULT __stdcall DispatchMessageA(const void*);
__declspec(dllimport) LRESULT __stdcall SendMessageA(HANDLE, UINT, WPARAM, LPARAM);
__declspec(dllimport) void __stdcall PostQuitMessage(int);
__declspec(dllimport) LRESULT __stdcall DefWindowProcA(HANDLE, UINT, WPARAM, LPARAM);
__declspec(dllimport) HANDLE __stdcall BeginPaint(HANDLE, void*);
__declspec(dllimport) BOOL __stdcall EndPaint(HANDLE, const void*);
__declspec(dllimport) INT __stdcall GetSystemMetrics(int);

/* gdi32 */
__declspec(dllimport) HANDLE __stdcall CreateSolidBrush(unsigned long);
__declspec(dllimport) HANDLE __stdcall CreateBrushIndirect(const void*);
__declspec(dllimport) HANDLE __stdcall CreatePen(int, int, unsigned long);
__declspec(dllimport) HANDLE __stdcall CreateFontA(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                   DWORD, DWORD, const char*);
__declspec(dllimport) HANDLE __stdcall CreateCompatibleDC(HANDLE);
__declspec(dllimport) BOOL __stdcall DeleteDC(HANDLE);
__declspec(dllimport) HANDLE __stdcall CreateCompatibleBitmap(HANDLE, int, int);
__declspec(dllimport) HANDLE __stdcall CreateDIBSection(HANDLE, const void*, UINT, void**, HANDLE, DWORD);
__declspec(dllimport) INT __stdcall SetDIBits(HANDLE, HANDLE, UINT, UINT, const void*, const void*, UINT);
__declspec(dllimport) HANDLE __stdcall SelectObject(HANDLE, HANDLE);
__declspec(dllimport) INT __stdcall FillRect(HANDLE, const void*, HANDLE);
__declspec(dllimport) INT __stdcall DrawTextA(HANDLE, const char*, int, void*, UINT);
__declspec(dllimport) BOOL __stdcall TextOutA(HANDLE, int, int, const char*, int);
__declspec(dllimport) BOOL __stdcall TextOutW(HANDLE, int, int, const unsigned short*, int);
__declspec(dllimport) BOOL __stdcall Rectangle(HANDLE, int, int, int, int);
__declspec(dllimport) BOOL __stdcall Arc(HANDLE, int, int, int, int, int, int, int, int);
__declspec(dllimport) BOOL __stdcall MoveToEx(HANDLE, int, int, void*);
__declspec(dllimport) unsigned long __stdcall GetPixel(HANDLE, int, int);
__declspec(dllimport) unsigned long __stdcall SetBkColor(HANDLE, unsigned long);
__declspec(dllimport) INT __stdcall SetBkMode(HANDLE, int);
__declspec(dllimport) unsigned long __stdcall SetTextColor(HANDLE, unsigned long);
__declspec(dllimport) UINT __stdcall SetTextAlign(HANDLE, UINT);
__declspec(dllimport) UINT __stdcall GetTextAlign(HANDLE);
__declspec(dllimport) INT __stdcall SetMapMode(HANDLE, int);
__declspec(dllimport) INT __stdcall GetMapMode(HANDLE);
__declspec(dllimport) INT __stdcall GetObjectA(HANDLE, int, void*);
__declspec(dllimport) INT __stdcall GetObjectW(HANDLE, int, void*);
__declspec(dllimport) HANDLE __stdcall CreateRectRgnIndirect(const void*);
__declspec(dllimport) INT __stdcall GetRgnBox(HANDLE, void*);
__declspec(dllimport) INT __stdcall SaveDC(HANDLE);
__declspec(dllimport) BOOL __stdcall RestoreDC(HANDLE, int);
__declspec(dllimport) BOOL __stdcall DeleteObject(HANDLE);

typedef struct
{
    INT left, top, right, bottom;
} RECT;

typedef struct
{
    INT x, y;
} POINT32;

typedef struct
{
    UINT lopnStyle;
    POINT32 lopnWidth;
    DWORD lopnColor;
} LOGPEN32;

typedef struct
{
    UINT lbStyle;
    DWORD lbColor;
    DWORD lbHatch;
} LOGBRUSH32;

typedef struct
{
    INT bmType;
    INT bmWidth;
    INT bmHeight;
    INT bmWidthBytes;
    unsigned short bmPlanes;
    unsigned short bmBitsPixel;
    void* bmBits;
} BITMAP32;

typedef struct
{
    DWORD biSize;
    INT biWidth;
    INT biHeight;
    unsigned short biPlanes;
    unsigned short biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    INT biXPelsPerMeter;
    INT biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
} BITMAPINFOHEADER32;

typedef struct
{
    BITMAP32 dsBm;
    BITMAPINFOHEADER32 dsBmih;
    DWORD dsBitfields[3];
    HANDLE dshSection;
    DWORD dsOffset;
} DIBSECTION32;

typedef struct
{
    INT lfHeight;
    INT lfWidth;
    INT lfEscapement;
    INT lfOrientation;
    INT lfWeight;
    unsigned char lfItalic;
    unsigned char lfUnderline;
    unsigned char lfStrikeOut;
    unsigned char lfCharSet;
    unsigned char lfOutPrecision;
    unsigned char lfClipPrecision;
    unsigned char lfQuality;
    unsigned char lfPitchAndFamily;
    char lfFaceName[32];
} LOGFONTA32;

typedef struct
{
    INT lfHeight;
    INT lfWidth;
    INT lfEscapement;
    INT lfOrientation;
    INT lfWeight;
    unsigned char lfItalic;
    unsigned char lfUnderline;
    unsigned char lfStrikeOut;
    unsigned char lfCharSet;
    unsigned char lfOutPrecision;
    unsigned char lfClipPrecision;
    unsigned char lfQuality;
    unsigned char lfPitchAndFamily;
    unsigned short lfFaceName[32];
} LOGFONTW32;

/* i386 MSG — 28 bytes. Field order and size matter: the whole point
 * of step 6 is that user32 repacks the kernel's 32-byte wire format
 * into exactly this. */
typedef struct
{
    HANDLE hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    INT pt_x;
    INT pt_y;
} MSG32;

typedef struct
{
    UINT style;
    void* lpfnWndProc;
    INT cbClsExtra;
    INT cbWndExtra;
    HANDLE hInstance;
    HANDLE hIcon;
    HANDLE hCursor;
    HANDLE hbrBackground;
    const char* lpszMenuName;
    const char* lpszClassName;
} WNDCLASS32;

#define WM_PAINT 0x000F
#define WM_CLOSE 0x0010
#define WM_QUIT 0x0012
#define WM_DESTROY 0x0002
#define WM_NCDESTROY 0x0082
#define WM_APP 0x8000
#define PM_REMOVE 0x0001
#define SW_SHOW 5
#define GWLP_WNDPROC (-4)
#define WS_OVERLAPPEDWINDOW 0x00CF0000

static void say(const char* s)
{
    DWORD n = 0;
    while (s[n])
        ++n;
    DWORD written = 0;
    (void)WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &written, 0);
}

/* WndProc call log — DispatchMessage / SendMessage must land here. */
static volatile unsigned g_wndproc_calls = 0;
static volatile UINT g_last_msg = 0;
static volatile WPARAM g_last_wparam = 0;
static volatile LPARAM g_last_lparam = 0;
static volatile unsigned g_destroy_calls = 0;
static volatile unsigned g_nc_destroy_calls = 0;
static HANDLE g_paint_hwnd = 0;

static void paint_window(HANDLE hwnd);

static LRESULT __stdcall TestWndProc(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l)
{
    ++g_wndproc_calls;
    g_last_msg = msg;
    g_last_wparam = w;
    g_last_lparam = l;
    if (msg == WM_PAINT)
    {
        paint_window(hwnd);
        return 0;
    }
    if (msg == WM_DESTROY)
        ++g_destroy_calls;
    if (msg == WM_NCDESTROY)
        ++g_nc_destroy_calls;
    return DefWindowProcA(hwnd, msg, w, l);
}

/* PAINTSTRUCT on i386 is 64 bytes. */
typedef struct
{
    HANDLE hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    unsigned char rgbReserved[32];
} PAINTSTRUCT32;

static void fail(int step);

/* COLOR_WINDOW + 1, the system-colour form of an HBRUSH. */
#define SYSCOLOR_WINDOW_BRUSH ((HANDLE)6)
#define RGB_RED 0x000000FFUL
#define RGB_WHITE 0x00FFFFFFUL

/* 1 when any pixel of the first glyph cell at (x, y) has `colour`. */
static int cell_has_colour(HANDLE hdc, int x, int y, unsigned long colour)
{
    for (int dy = 0; dy < 16; ++dy)
        for (int dx = 0; dx < 8; ++dx)
            if (GetPixel(hdc, x + dx, y + dy) == colour)
                return 1;
    return 0;
}

/* FillRect takes a system colour, and DrawText uses the DC's text colour
 * (black until SetTextColor). `step` is the first failure step to report. */
static void verify_fill_and_text_colour(HANDLE hdc, int step)
{
    RECT box = {16, 16, 48, 32};
    if (!FillRect(hdc, &box, SYSCOLOR_WINDOW_BRUSH) || GetPixel(hdc, 20, 20) != RGB_WHITE)
        fail(step);
    if (!DrawTextA(hdc, "M", 1, &box, 0) || !cell_has_colour(hdc, 16, 16, 0x00000000UL))
        fail(step + 1);
    (void)SetTextColor(hdc, RGB_RED);
    if (!FillRect(hdc, &box, SYSCOLOR_WINDOW_BRUSH) || !DrawTextA(hdc, "M", 1, &box, 0) ||
        !cell_has_colour(hdc, 16, 16, RGB_RED))
        fail(step + 2);
    (void)SetTextColor(hdc, 0x00000000UL);
}

/* The same two calls on a memory DC. */
static void verify_memdc_fill_and_text_colour(void)
{
    HANDLE memdc = CreateCompatibleDC(0);
    HANDLE bmp = CreateCompatibleBitmap(memdc, 64, 64);
    if (!memdc || !bmp)
        fail(86);
    (void)SelectObject(memdc, bmp);
    verify_fill_and_text_colour(memdc, 87);
    (void)DeleteDC(memdc);
    (void)DeleteObject(bmp);
}

/* BeginPaint erases with the class background brush. */
static LRESULT __stdcall BrushClassProc(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l)
{
    if (msg == WM_PAINT)
    {
        PAINTSTRUCT32 ps;
        HANDLE hdc = BeginPaint(hwnd, &ps);
        if (!hdc || GetPixel(hdc, 2, 2) != RGB_WHITE)
            fail(83);
        (void)EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, w, l);
}

static void verify_class_background(void)
{
    WNDCLASS32 wc = {0};
    wc.lpfnWndProc = (void*)BrushClassProc;
    wc.hbrBackground = SYSCOLOR_WINDOW_BRUSH;
    wc.lpszClassName = "DuetPE32BrushClass";
    if (!RegisterClassA(&wc))
        fail(84);
    HANDLE hwnd = CreateWindowExA(0, "DuetPE32BrushClass", "brush", WS_OVERLAPPEDWINDOW, 60, 60, 160, 120, 0, 0, 0, 0);
    if (!hwnd)
        fail(85);
    MSG32 paint_msg = {hwnd, WM_PAINT, 0, 0, 0, 0, 0};
    (void)DispatchMessageA(&paint_msg);
    (void)DestroyWindow(hwnd);
    say("[pe32-window] class background ok\r\n");
}

static void paint_window(HANDLE hwnd)
{
    PAINTSTRUCT32 ps;
    HANDLE hdc = BeginPaint(hwnd, &ps);
    if (!hdc)
        return;
    HANDLE brush = CreateSolidBrush(0x00404060);
    RECT full = {0, 0, ps.rcPaint.right, ps.rcPaint.bottom};
    (void)FillRect(hdc, &full, brush);
    (void)SelectObject(hdc, brush);
    (void)Rectangle(hdc, 4, 4, ps.rcPaint.right - 4, ps.rcPaint.bottom - 4);
    (void)Arc(hdc, 8, 8, 64, 64, 64, 36, 36, 8);
    /* Win32 GetPixel on a window DC returns the composed client pixel
     * (CLR_INVALID only outside the clip). (0,0) lies under the FillRect
     * and outside the inset Rectangle/Arc, so it reads the brush colour. */
    if (GetPixel(hdc, 0, 0) != 0x00404060UL)
        return;
    verify_fill_and_text_colour(hdc, 80);
    (void)TextOutA(hdc, 8, 8, "DuetOS PE32 window", 18);
    (void)DeleteObject(brush);
    (void)EndPaint(hwnd, &ps);
    g_paint_hwnd = hwnd;
}

/* The two digit slots sit right after "step=". Deriving the offset
 * from the literal rather than hand-counting it keeps the two in
 * sync — an off-by-one here corrupts the '=' and reports the wrong
 * step number, which is exactly the kind of misdirection a failing
 * boot cannot afford. */
static void fail(int step)
{
    static const char kPrefix[] = "[ring3-pe32-window] FAIL step=";
    char msg[] = "[ring3-pe32-window] FAIL step=NN\r\n";
    const unsigned d = sizeof(kPrefix) - 1;
    msg[d] = (char)('0' + (step / 10));
    msg[d + 1] = (char)('0' + (step % 10));
    say(msg);
    ExitProcess(1);
}

/* Report an unexpected value alongside the step so a failing boot
 * says WHAT arrived, not just that something did. */
static void fail_val(int step, unsigned value)
{
    static const char kPrefix[] = "[pe32-window] step=";
    char msg[] = "[pe32-window] step=NN got=0xXXXXXXXX\r\n";
    const unsigned d = sizeof(kPrefix) - 1;
    msg[d] = (char)('0' + (step / 10));
    msg[d + 1] = (char)('0' + (step % 10));
    for (int i = 0; i < 8; ++i)
    {
        const unsigned nibble = (value >> ((7 - i) * 4)) & 0xF;
        msg[d + 9 + i] = (char)(nibble < 10 ? ('0' + nibble) : ('a' + nibble - 10));
    }
    say(msg);
    fail(step);
}

static void zero_buf(void* ptr, unsigned n)
{
    unsigned char* p = (unsigned char*)ptr;
    for (unsigned i = 0; i < n; ++i)
        p[i] = 0;
}

static unsigned char s_mem_pixels[32 * 32 * 4];

/* Live PE32 verification for the 6 retired gdi32_32 exports:
 * GetPixel, Arc, SetTextAlign/GetTextAlign, SetMapMode/GetMapMode,
 * GetObjectA/GetObjectW (Pen/Brush/Bitmap/DIBSection/Font), and
 * CreateRectRgnIndirect/GetRgnBox. */
static void verify_gdi32_parity(void)
{
    HANDLE memdc = CreateCompatibleDC(0);
    if (!memdc)
        fail(28);
    HANDLE bmp = CreateCompatibleBitmap(memdc, 32, 32);
    if (!bmp)
        fail(29);
    (void)SelectObject(memdc, bmp);

    /* A. Seed a 32x32 top-down 32bpp DIB with background 0x00EEDDCC and an
     *    asymmetric marker pixel (5,7) = RGB(0x12,0x56,0x9A) -> 0x009A5612. */
    for (int i = 0; i < 32 * 32; ++i)
    {
        s_mem_pixels[i * 4 + 0] = 0xEE;
        s_mem_pixels[i * 4 + 1] = 0xDD;
        s_mem_pixels[i * 4 + 2] = 0xCC;
        s_mem_pixels[i * 4 + 3] = 0xFF;
    }
    const int marker_off = (7 * 32 + 5) * 4;
    s_mem_pixels[marker_off + 0] = 0x9A; /* B */
    s_mem_pixels[marker_off + 1] = 0x56; /* G */
    s_mem_pixels[marker_off + 2] = 0x12; /* R */
    s_mem_pixels[marker_off + 3] = 0xFF;

    BITMAPINFOHEADER32 bmi;
    zero_buf(&bmi, sizeof(bmi));
    bmi.biSize = sizeof(bmi);
    bmi.biWidth = 32;
    bmi.biHeight = -32; /* top-down */
    bmi.biPlanes = 1;
    bmi.biBitCount = 32;
    if (SetDIBits(memdc, bmp, 0, 32, s_mem_pixels, &bmi, 0) != 32)
        fail(30);

    const unsigned long px_mark = GetPixel(memdc, 5, 7);
    if (px_mark != 0x009A5612UL)
        fail_val(31, (unsigned)px_mark);
    if (GetPixel(memdc, 0, 0) != 0x00EEDDCCUL)
        fail(32);
    if (GetPixel(memdc, -1, 0) != 0xFFFFFFFFUL || GetPixel(memdc, 32, 0) != 0xFFFFFFFFUL ||
        GetPixel(memdc, 0, 32) != 0xFFFFFFFFUL)
        fail(33);

    /* B. Arc on MemDC: reject degenerate bounds, preserve CP, ink upper-right
     *    quadrant while leaving opposite corner untouched. A reversed box
     *    (left > right) is normalized like Windows GM_COMPATIBLE does, so the
     *    degenerate case is an empty (zero-width) box. */
    if (Arc(memdc, 10, 10, 10, 20, 0, 0, 0, 0))
        fail(34);
    if (Arc(0, 0, 0, 32, 32, 32, 16, 16, 0))
        fail(35);
    if (!MoveToEx(memdc, 3, 4, 0))
        fail(36);
    if (!Arc(memdc, 4, 4, 28, 28, 28, 16, 16, 4))
        fail(37);
    POINT32 cp = {-1, -1};
    if (!MoveToEx(memdc, 0, 0, &cp) || cp.x != 3 || cp.y != 4)
        fail(38);
    int inked = 0;
    for (int y = 4; y <= 16 && !inked; ++y)
    {
        for (int x = 16; x <= 27; ++x)
        {
            if (GetPixel(memdc, x, y) == 0x00000000UL)
            {
                inked = 1;
                break;
            }
        }
    }
    if (!inked)
        fail(39);
    if (GetPixel(memdc, 5, 26) != 0x00EEDDCCUL)
        fail(40);

    /* C. SetTextAlign / GetTextAlign + TextOutA/W alignment shift + SaveDC/RestoreDC. */
    if (GetTextAlign(memdc) != 0u)
        fail(41);
    if (SetTextAlign(memdc, 0x8000u) != 0xFFFFFFFFu || GetTextAlign(memdc) != 0u)
        fail(42);
    const INT s_align = SaveDC(memdc);
    if (s_align != 1)
        fail(43);
    /* TA_RIGHT (2) | TA_BOTTOM (8) = 0x0A */
    if (SetTextAlign(memdc, 0x0Au) != 0u || GetTextAlign(memdc) != 0x0Au)
        fail(44);
    (void)SetBkMode(memdc, 2 /* OPAQUE */);
    (void)SetBkColor(memdc, 0x00334455UL);
    (void)SetTextColor(memdc, 0x00334455UL);
    if (!TextOutA(memdc, 24, 24, "A", 1))
        fail(45);
    /* 1-char 8x8 glyph shifted by (-8, -8) fills [16..23] x [16..23]; (24,24) stays bg. */
    if (GetPixel(memdc, 16, 16) != 0x00334455UL || GetPixel(memdc, 23, 23) != 0x00334455UL ||
        GetPixel(memdc, 24, 24) != 0x00EEDDCCUL)
        fail(46);
    /* TA_CENTER (6) | TA_TOP (0) = 0x06 */
    if (SetTextAlign(memdc, 0x06u) != 0x0Au)
        fail(47);
    (void)SetBkColor(memdc, 0x00556677UL);
    (void)SetTextColor(memdc, 0x00556677UL);
    const unsigned short wide_xy[3] = {'X', 'Y', 0};
    if (!TextOutW(memdc, 16, 0, wide_xy, 2))
        fail(48);
    /* 2-char 16px wide text centered at x=16 fills [8..23] x [0..7]; (7,0) stays bg. */
    if (GetPixel(memdc, 8, 0) != 0x00556677UL || GetPixel(memdc, 7, 0) != 0x00EEDDCCUL)
        fail(49);
    if (!RestoreDC(memdc, s_align) || GetTextAlign(memdc) != 0u)
        fail(50);

    /* D. SetMapMode / GetMapMode validation and SaveDC/RestoreDC. */
    if (GetMapMode(memdc) != 1 || SetMapMode(memdc, 0) != 0 || SetMapMode(memdc, 9) != 0)
        fail(51);
    const INT s_mm = SaveDC(memdc);
    if (s_mm != 1 || SetMapMode(memdc, 8) != 1 || GetMapMode(memdc) != 8)
        fail(52);
    if (SetMapMode(memdc, 4) != 8 || GetMapMode(memdc) != 4)
        fail(53);
    if (!RestoreDC(memdc, -1) || GetMapMode(memdc) != 1)
        fail(54);

    /* E. GetObjectA / GetObjectW across Pen, Brush, Bitmap, DIBSection, Font. */
    HANDLE pen = CreatePen(1 /* PS_DASH */, 3, 0x00112233UL);
    LOGPEN32 lp;
    zero_buf(&lp, sizeof(lp));
    if (GetObjectA(pen, 0, 0) != (INT)sizeof(lp) || GetObjectA(pen, (int)sizeof(lp), &lp) != (INT)sizeof(lp))
        fail(55);
    if (lp.lopnStyle != 1u || lp.lopnWidth.x != 3 || lp.lopnColor != 0x00112233UL)
        fail(56);
    (void)DeleteObject(pen);
    if (GetObjectA(pen, (int)sizeof(lp), &lp) != 0)
        fail(57);

    LOGBRUSH32 in_lb = {2u, 0x00445566UL, 3u};
    LOGBRUSH32 out_lb;
    zero_buf(&out_lb, sizeof(out_lb));
    HANDLE br = CreateBrushIndirect(&in_lb);
    if (GetObjectA(br, 0, 0) != (INT)sizeof(out_lb) ||
        GetObjectA(br, (int)sizeof(out_lb), &out_lb) != (INT)sizeof(out_lb))
        fail(58);
    if (out_lb.lbStyle != 2u || out_lb.lbColor != 0x00445566UL || out_lb.lbHatch != 3u)
        fail(59);
    (void)DeleteObject(br);

    BITMAP32 bm;
    zero_buf(&bm, sizeof(bm));
    if (GetObjectA(bmp, 0, 0) != (INT)sizeof(bm) || GetObjectA(bmp, (int)sizeof(bm), &bm) != (INT)sizeof(bm))
        fail(60);
    if (bm.bmWidth != 32 || bm.bmHeight != 32 || bm.bmWidthBytes != 128 || bm.bmPlanes != 1 || bm.bmBitsPixel != 32 ||
        bm.bmBits != 0)
        fail(61);

    BITMAPINFOHEADER32 dib_bmi;
    zero_buf(&dib_bmi, sizeof(dib_bmi));
    dib_bmi.biSize = sizeof(dib_bmi);
    dib_bmi.biWidth = 8;
    dib_bmi.biHeight = -4;
    dib_bmi.biPlanes = 1;
    dib_bmi.biBitCount = 32;
    void* dib_bits = 0;
    HANDLE dib = CreateDIBSection(memdc, &dib_bmi, 0, &dib_bits, 0, 0);
    if (!dib || !dib_bits)
        fail(62);
    DIBSECTION32 ds;
    zero_buf(&ds, sizeof(ds));
    if (GetObjectA(dib, 0, 0) != (INT)sizeof(bm) || GetObjectA(dib, (int)sizeof(ds), &ds) != (INT)sizeof(ds))
        fail(63);
    if (ds.dsBm.bmWidth != 8 || ds.dsBm.bmHeight != 4 || ds.dsBm.bmBits != dib_bits || ds.dsBmih.biHeight != -4)
        fail(64);
    unsigned char* db = (unsigned char*)dib_bits;
    const int doff = (1 * 8 + 1) * 4;
    db[doff + 0] = 0x77;
    db[doff + 1] = 0x88;
    db[doff + 2] = 0x99;
    db[doff + 3] = 0xFF;
    (void)SelectObject(memdc, dib);
    if (GetPixel(memdc, 1, 1) != 0x00778899UL)
        fail(65);
    (void)SelectObject(memdc, bmp);
    (void)DeleteObject(dib);
    if (GetObjectA(dib, (int)sizeof(bm), &bm) != 0)
        fail(66);

    HANDLE fnt = CreateFontA(-14, 7, 0, 0, 700, 1, 0, 0, 0, 0, 0, 0, 0, "Consolas");
    if (!fnt)
        fail(67);
    LOGFONTA32 lfa;
    LOGFONTW32 lfw;
    zero_buf(&lfa, sizeof(lfa));
    zero_buf(&lfw, sizeof(lfw));
    if (GetObjectA(fnt, 0, 0) != (INT)sizeof(lfa) || GetObjectW(fnt, 0, 0) != (INT)sizeof(lfw))
        fail(68);
    if (GetObjectA(fnt, (int)sizeof(lfa), &lfa) != (INT)sizeof(lfa) ||
        GetObjectW(fnt, (int)sizeof(lfw), &lfw) != (INT)sizeof(lfw))
        fail(69);
    if (lfa.lfHeight != -14 || lfa.lfWeight != 700 || lfa.lfItalic != 1 || lfa.lfFaceName[0] != 'C' ||
        lfa.lfFaceName[7] != 's' || lfa.lfFaceName[8] != '\0')
        fail(70);
    if (lfw.lfHeight != -14 || lfw.lfWeight != 700 || lfw.lfFaceName[0] != 'C' || lfw.lfFaceName[7] != 's' ||
        lfw.lfFaceName[8] != 0)
        fail(71);
    (void)DeleteObject(fnt);
    if (GetObjectA(fnt, (int)sizeof(lfa), &lfa) != 0)
        fail(72);

    /* F. CreateRectRgnIndirect: NULL returns NULL; normalizes & cleans up on DeleteObject. */
    if (CreateRectRgnIndirect(0) != 0)
        fail(73);
    RECT inv_rc = {50, 40, 10, 20};
    HANDLE rgn = CreateRectRgnIndirect(&inv_rc);
    if (!rgn || rgn == (HANDLE)0x10006)
        fail(74);
    RECT box = {0, 0, 0, 0};
    if (GetRgnBox(rgn, &box) != 2 /* SIMPLEREGION */ || box.left != 10 || box.top != 20 || box.right != 50 ||
        box.bottom != 40)
        fail(75);
    if (!DeleteObject(rgn) || DeleteObject(rgn) || GetRgnBox(rgn, &box) != 0)
        fail(76);

    (void)DeleteObject(bmp);
    (void)DeleteDC(memdc);
    say("[pe32-window] gdi32 parity ok\r\n");
}

void mainCRTStartup(void)
{
    say("[pe32-window] start\r\n");

    /* 1. Class registration must store the WNDPROC and hand back a
     *    non-zero atom. */
    WNDCLASS32 wc;
    {
        unsigned char* p = (unsigned char*)&wc;
        for (unsigned i = 0; i < sizeof(wc); ++i)
            p[i] = 0;
    }
    wc.lpfnWndProc = (void*)TestWndProc;
    wc.lpszClassName = "DuetPE32WndClass";
    const ATOM atom = RegisterClassA(&wc);
    if (atom == 0)
        fail(1);
    say("[pe32-window] class registered\r\n");

    /* 2. The window manager must hand back a real HWND. */
    HANDLE hwnd =
        CreateWindowExA(0, "DuetPE32WndClass", "DuetOS PE32", WS_OVERLAPPEDWINDOW, 40, 40, 320, 200, 0, 0, 0, 0);
    if (!hwnd)
        fail(2);
    say("[pe32-window] window created\r\n");

    /* 3. CreateWindowEx must have copied the class WNDPROC into the
     *    window's long slot — this is the link DispatchMessage
     *    depends on, and the stub build never made it. */
    if ((void*)GetWindowLongA(hwnd, GWLP_WNDPROC) != (void*)TestWndProc)
        fail(3);

    /* 4. Geometry must come from the compositor, not a zeroed
     *    buffer. */
    (void)ShowWindow(hwnd, SW_SHOW);
    RECT client = {-1, -1, -1, -1};
    if (!GetClientRect(hwnd, &client))
        fail(4);
    if (client.right <= 0 || client.bottom <= 0)
        fail(5);

    /* 5. GetSystemMetrics must report a real screen, not the stub's
     *    hard-coded 1024x768. Any non-zero size is acceptable — the
     *    check is that the syscall answered. */
    if (GetSystemMetrics(0) <= 0 || GetSystemMetrics(1) <= 0)
        fail(6);

    /* 6. Post → peek round-trip, with a canary immediately after the
     *    MSG. A pump that hands the kernel the caller's 28-byte MSG
     *    directly gets its fields misaligned AND overwrites the four
     *    bytes the canary occupies. */
    struct
    {
        MSG32 msg;
        unsigned canary;
    } probe;
    {
        unsigned char* p = (unsigned char*)&probe;
        for (unsigned i = 0; i < sizeof(probe); ++i)
            p[i] = 0;
    }
    probe.canary = 0xC0FFEE01u;
    if (!PostMessageA(hwnd, WM_APP, 0x1234, 0x5678))
        fail(7);
    /* Creating and showing the window already queued messages
     * (WM_PAINT at least), and the queue is FIFO, so drain until our
     * own message surfaces rather than assuming it is first. The
     * canary is re-checked on EVERY iteration — one overrunning
     * write anywhere in the drain is the bug this is looking for. */
    int found = 0;
    UINT last_seen = 0;
    for (int i = 0; i < 32 && !found; ++i)
    {
        if (!PeekMessageA(&probe.msg, hwnd, 0, 0, PM_REMOVE))
            break;
        if (probe.canary != 0xC0FFEE01u)
            fail(9); /* 32-byte wire write into a 28-byte MSG */
        last_seen = probe.msg.message;
        if (probe.msg.message == WM_APP)
            found = 1;
    }
    if (!found)
        fail_val(10, last_seen);
    if (probe.msg.wParam != 0x1234)
        fail_val(11, probe.msg.wParam);
    if (probe.msg.lParam != 0x5678)
        fail_val(12, probe.msg.lParam);
    if (probe.msg.hwnd != hwnd)
        fail_val(13, (unsigned)(unsigned long)probe.msg.hwnd);
    say("[pe32-window] msg round-trip ok\r\n");

    /* 7. DispatchMessage must reach this image's WndProc. */
    const unsigned before = g_wndproc_calls;
    (void)DispatchMessageA(&probe.msg);
    if (g_wndproc_calls != before + 1)
        fail_val(14, g_wndproc_calls);
    if (g_last_msg != WM_APP)
        fail_val(15, g_last_msg);
    if (g_last_wparam != 0x1234 || g_last_lparam != 0x5678)
        fail(16);
    say("[pe32-window] dispatch ok\r\n");

    /* 8. SendMessage is the synchronous path to the same WNDPROC. */
    (void)SendMessageA(hwnd, WM_APP + 1, 0xAA, 0xBB);
    if (g_last_msg != WM_APP + 1 || g_last_wparam != 0xAA || g_last_lparam != 0xBB)
        fail_val(17, g_last_msg);

    /* 9. Paint through the DC. The draw calls are recorded in the
     *    compositor's display list; the check here is that the paint
     *    path runs to completion and BeginPaint handed back a DC. */
    MSG32 paint_msg = {hwnd, WM_PAINT, 0, 0, 0, 0, 0};
    (void)DispatchMessageA(&paint_msg);
    if (g_paint_hwnd != hwnd)
        fail(18);
    say("[pe32-window] paint ok\r\n");

    /* 9b. Live GDI32 parity battery (Arc, GetPixel, SetTextAlign, SetMapMode,
     *     GetObjectA/W, CreateRectRgnIndirect). */
    verify_gdi32_parity();

    /* 10. PostQuitMessage must break the pump: GetMessage returns
     *     FALSE with WM_QUIT and the exit code in wParam. */
    PostQuitMessage(0x42);
    MSG32 quit_msg;
    {
        unsigned char* p = (unsigned char*)&quit_msg;
        for (unsigned i = 0; i < sizeof(quit_msg); ++i)
            p[i] = 0xEE;
    }
    /* Drain whatever the quit fan-out queued until WM_QUIT shows up;
     * a pump that never yields it would spin here, so the loop is
     * bounded and a miss is a failure rather than a hang. */
    int saw_quit = 0;
    for (int i = 0; i < 32 && !saw_quit; ++i)
    {
        const BOOL more = GetMessageA(&quit_msg, 0, 0, 0);
        if (!more)
        {
            if (quit_msg.message != WM_QUIT)
                fail_val(19, quit_msg.message);
            if (quit_msg.wParam != 0x42)
                fail_val(20, quit_msg.wParam);
            saw_quit = 1;
        }
    }
    if (!saw_quit)
        fail(21);
    say("[pe32-window] quit ok\r\n");

    /* 11. Default WM_CLOSE handling must synchronously destroy the HWND and
     *     deliver exactly one WM_DESTROY / WM_NCDESTROY pair to this WndProc. */
    if (!PostMessageA(hwnd, WM_CLOSE, 0, 0))
        fail(22);
    MSG32 close_msg;
    int saw_close = 0;
    for (int i = 0; i < 32 && !saw_close; ++i)
    {
        if (!PeekMessageA(&close_msg, hwnd, 0, 0, PM_REMOVE))
            break;
        if (close_msg.message == WM_CLOSE)
            saw_close = 1;
        (void)DispatchMessageA(&close_msg);
    }
    if (!saw_close)
        fail(23);
    if (g_destroy_calls != 1)
        fail_val(24, g_destroy_calls);
    if (g_nc_destroy_calls != 1)
        fail_val(25, g_nc_destroy_calls);
    RECT gone = {-1, -1, -1, -1};
    if (GetClientRect(hwnd, &gone))
        fail(26);
    if (DestroyWindow(hwnd))
        fail(27);
    say("[pe32-window] close lifecycle ok\r\n");

    verify_memdc_fill_and_text_colour();
    verify_class_background();

    say("[pe32-window] all checks passed — exit rc=0x42\r\n");
    say("[ring3-pe32-window] PASS\r\n");
    ExitProcess(0x42);
}
