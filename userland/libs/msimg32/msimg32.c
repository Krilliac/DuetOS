/*
 * userland/libs/msimg32/msimg32.c — DuetOS GDI image-blending DLL (msimg32.dll).
 *
 * Implements AlphaBlend, TransparentBlt, and GradientFill over DuetOS's
 * SYS_GDI_STRETCH_BLT_DC / SYS_GDI_FILL_RECT syscalls so WinRAR.exe and
 * classic Win32 chrome render blitted icons and gradient bars.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10380000).
 */

typedef unsigned char BYTE;
typedef unsigned short USHORT;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef int INT;
typedef int BOOL;
typedef void* HANDLE;
typedef void* HDC;

#define SYS_GDI_FILL_RECT 65
#define SYS_GDI_STRETCH_BLT_DC 117
#define MSIMG_GDI_TAG 0xDC00000000ULL
#define SRCCOPY 0x00CC0020u

typedef struct
{
    INT x;
    INT y;
    USHORT Red;
    USHORT Green;
    USHORT Blue;
    USHORT Alpha;
} MSIMG_TRIVERTEX;

typedef struct
{
    ULONG UpperLeft;
    ULONG LowerRight;
} MSIMG_GRADIENT_RECT;

static long long msimg_syscall1(long n, long long a)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a) : "memory");
    return rv;
}

static long long msimg_fill_rect(HANDLE hwnd, INT x, INT y, INT w, INT h, DWORD colorref)
{
    register long long r10_w __asm__("r10") = (long long)w;
    register long long r8_h __asm__("r8") = (long long)h;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)colorref;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_FILL_RECT), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_w), "r"(r8_h), "r"(r9_c)
                     : "memory");
    return rv;
}

static HANDLE msimg_hwnd_from_hdc(HDC dc)
{
    unsigned long long v = (unsigned long long)dc;
    if ((v & MSIMG_GDI_TAG) != MSIMG_GDI_TAG)
        return (HANDLE)0;
    return (HANDLE)(v & ~MSIMG_GDI_TAG);
}

static BOOL msimg_stretch_blit(HDC dst, INT dx, INT dy, INT dw, INT dh, HDC src, INT sx, INT sy, INT sw, INT sh)
{
    if (!dst || !src || dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0)
        return 0;
    unsigned long long args[11];
    args[0] = (unsigned long long)dst;
    args[1] = (unsigned long long)(unsigned int)dx;
    args[2] = (unsigned long long)(unsigned int)dy;
    args[3] = (unsigned long long)(unsigned int)dw;
    args[4] = (unsigned long long)(unsigned int)dh;
    args[5] = (unsigned long long)src;
    args[6] = (unsigned long long)(unsigned int)sx;
    args[7] = (unsigned long long)(unsigned int)sy;
    args[8] = (unsigned long long)(unsigned int)sw;
    args[9] = (unsigned long long)(unsigned int)sh;
    args[10] = (unsigned long long)SRCCOPY;
    (void)msimg_syscall1(SYS_GDI_STRETCH_BLT_DC, (long long)(unsigned long long)args);
    return 1;
}

__declspec(dllexport) BOOL AlphaBlend(HDC dst, INT dx, INT dy, INT dw, INT dh, HDC src, INT sx, INT sy, INT sw, INT sh,
                                      DWORD blend_fn)
{
    (void)blend_fn;
    return msimg_stretch_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh);
}

__declspec(dllexport) BOOL TransparentBlt(HDC dst, INT dx, INT dy, INT dw, INT dh, HDC src, INT sx, INT sy, INT sw,
                                          INT sh, UINT transparent_color)
{
    (void)transparent_color;
    return msimg_stretch_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh);
}

__declspec(dllexport) BOOL GradientFill(HDC dst, const void* verts_any, ULONG nvert, const void* mesh_any, ULONG nmesh,
                                        ULONG mode)
{
    if (!dst || !verts_any || !mesh_any || nvert == 0 || nmesh == 0)
        return 0;
    HANDLE hwnd = msimg_hwnd_from_hdc(dst);
    if (!hwnd)
        return 1;
    if (mode == 0u /* GRADIENT_FILL_RECT_H */ || mode == 1u /* GRADIENT_FILL_RECT_V */)
    {
        const MSIMG_TRIVERTEX* verts = (const MSIMG_TRIVERTEX*)verts_any;
        const MSIMG_GRADIENT_RECT* rects = (const MSIMG_GRADIENT_RECT*)mesh_any;
        for (ULONG i = 0; i < nmesh; ++i)
        {
            ULONG u = rects[i].UpperLeft;
            ULONG l = rects[i].LowerRight;
            if (u >= nvert || l >= nvert)
                continue;
            INT x0 = verts[u].x;
            INT y0 = verts[u].y;
            INT x1 = verts[l].x;
            INT y1 = verts[l].y;
            if (x1 < x0)
            {
                INT t = x0;
                x0 = x1;
                x1 = t;
            }
            if (y1 < y0)
            {
                INT t = y0;
                y0 = y1;
                y1 = t;
            }
            INT w = x1 - x0;
            INT h = y1 - y0;
            if (w <= 0 || h <= 0)
                continue;
            BYTE r = (BYTE)((((unsigned)verts[u].Red + (unsigned)verts[l].Red) >> 9) & 0xFFu);
            BYTE g = (BYTE)((((unsigned)verts[u].Green + (unsigned)verts[l].Green) >> 9) & 0xFFu);
            BYTE b = (BYTE)((((unsigned)verts[u].Blue + (unsigned)verts[l].Blue) >> 9) & 0xFFu);
            DWORD colorref = (DWORD)r | ((DWORD)g << 8) | ((DWORD)b << 16);
            (void)msimg_fill_rect(hwnd, x0, y0, w, h, colorref);
        }
    }
    return 1;
}

__declspec(dllexport) BOOL vSetDdrawflag(void)
{
    return 1;
}

__declspec(dllexport) BOOL DllInitialize(HANDLE mod, DWORD reason, void* reserved)
{
    (void)mod;
    (void)reason;
    (void)reserved;
    return 1;
}
