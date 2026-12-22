/* shell32_32.c — i386 shell32.dll (CommandLineToArgvW, SHGetFolderPathA, ShellAboutW/A). */
#include "../common/duet32_syscall.h"
#include "../common/duet_cmdline.h"

typedef unsigned int DWORD;
typedef int INT;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#define SYS_SLEEP_MS 19
#define SYS_WIN_CREATE 58
#define SYS_WIN_SHOW 60
#define SYS_WIN_MSGBOX 61
#define SYS_WIN_PEEK_MSG 62
#define SYS_GDI_FILL_RECT 65
#define SYS_GDI_TEXT_OUT 66

#define WM_DESTROY 0x0002u
#define WM_CLOSE 0x0010u
#define WM_QUIT 0x0012u
#define SW_SHOW 5u
#define PM_REMOVE 0x0001u

#define SA32_ABOUT_W 360u
#define SA32_ABOUT_H 200u
#define SA32_RGB(r, g, b) (((unsigned)(b) << 16) | ((unsigned)(g) << 8) | (unsigned)(r))

static unsigned sa32_strlen(const char* s)
{
    unsigned n = 0;
    if (!s)
        return 0;
    while (s[n])
        ++n;
    return n;
}

static void sa32_w_to_ascii(const wchar_t16* src, char* dst, unsigned cap)
{
    if (!dst || cap == 0)
        return;
    unsigned i = 0;
    if (src)
    {
        for (; i + 1 < cap && src[i] != 0; ++i)
            dst[i] = (src[i] < 128u) ? (char)src[i] : '?';
    }
    dst[i] = '\0';
}

static void sa32_paint(unsigned hwnd, const char* app, const char* extra)
{
    duet_syscall6(SYS_GDI_FILL_RECT, hwnd, 0u, 0u, SA32_ABOUT_W, SA32_ABOUT_H, SA32_RGB(0xEC, 0xEC, 0xEC));
    duet_syscall6(SYS_GDI_FILL_RECT, hwnd, 0u, 0u, SA32_ABOUT_W, 28u, SA32_RGB(0x24, 0x5E, 0xDC));

    const char* hdr = "About (WoW64)";
    duet_syscall6(SYS_GDI_TEXT_OUT, hwnd, 16u, 8u, (unsigned)(unsigned long)hdr, sa32_strlen(hdr),
                  SA32_RGB(0xFF, 0xFF, 0xFF));

    const char* osline = "DuetOS - Win32 WoW64 subsystem";
    duet_syscall6(SYS_GDI_TEXT_OUT, hwnd, 16u, 44u, (unsigned)(unsigned long)osline, sa32_strlen(osline),
                  SA32_RGB(0x18, 0x18, 0x18));

    unsigned y = 72u;
    if (app && app[0])
    {
        duet_syscall6(SYS_GDI_TEXT_OUT, hwnd, 16u, y, (unsigned)(unsigned long)app, sa32_strlen(app),
                      SA32_RGB(0x20, 0x20, 0x20));
        y += 24u;
    }
    if (extra && extra[0])
    {
        duet_syscall6(SYS_GDI_TEXT_OUT, hwnd, 16u, y, (unsigned)(unsigned long)extra, sa32_strlen(extra),
                      SA32_RGB(0x40, 0x40, 0x40));
    }
}

struct sa32_msg
{
    unsigned long long hwnd;
    unsigned int message;
    unsigned int pad;
    unsigned long long wparam;
    unsigned long long lparam;
};

static void sa32_shell_about_core(const char* app, const char* extra)
{
    const char* title = (app && app[0]) ? app : "About DuetOS";
    (void)duet_syscall2(SYS_WIN_MSGBOX, (unsigned)(unsigned long)(extra && extra[0] ? extra : title),
                        (unsigned)(unsigned long)title);

    int h_rv = duet_syscall5(SYS_WIN_CREATE, (1024u - SA32_ABOUT_W) / 2u, (768u - SA32_ABOUT_H) / 2u, SA32_ABOUT_W,
                             SA32_ABOUT_H, (unsigned)(unsigned long)"About DuetOS (WoW64)");
    if (h_rv <= 0)
        return;
    const unsigned hwnd = (unsigned)h_rv;
    (void)duet_syscall2(SYS_WIN_SHOW, hwnd, SW_SHOW);
    sa32_paint(hwnd, app, extra);

    /* Keep the 32-bit About window on screen long enough (~6s) for a
     * compositor screendump while still exiting cleanly in headless runs. */
    struct sa32_msg m;
    for (int t = 0; t < 60; ++t)
    {
        int repaint = 0;
        while (duet_syscall3(SYS_WIN_PEEK_MSG, (unsigned)(unsigned long)&m, 0u, PM_REMOVE) > 0)
        {
            if (m.message == WM_QUIT || m.message == WM_CLOSE || m.message == WM_DESTROY)
                return;
            repaint = 1;
        }
        if (repaint)
            sa32_paint(hwnd, app, extra);
        (void)duet_syscall1(SYS_SLEEP_MS, 100u);
    }
}

__declspec(dllexport) INT __stdcall ShellAboutW(HANDLE hWnd, const wchar_t16* szApp, const wchar_t16* szOtherStuff,
                                                HANDLE hIcon)
{
    (void)hWnd;
    (void)hIcon;
    char app[128];
    char extra[256];
    sa32_w_to_ascii(szApp, app, (unsigned)sizeof(app));
    sa32_w_to_ascii(szOtherStuff, extra, (unsigned)sizeof(extra));
    sa32_shell_about_core(app, extra);
    return 1;
}

__declspec(dllexport) INT __stdcall ShellAboutA(HANDLE hWnd, const char* szApp, const char* szOtherStuff, HANDLE hIcon)
{
    (void)hWnd;
    (void)hIcon;
    sa32_shell_about_core(szApp ? szApp : "", szOtherStuff ? szOtherStuff : "");
    return 1;
}

#ifndef DUETOS_SHELL32_HOST_TEST
static void* shell32_heap_alloc(unsigned long long bytes)
{
    return (void*)(unsigned long)(unsigned)duet_syscall1(11 /* SYS_HEAP_ALLOC */, (unsigned)bytes);
}

/* The running EXE's path, as kernel32!GetModuleFileNameW builds it from the
 * proc-env page's argv[0]. */
static unsigned shell32_exe_path(unsigned short* out, unsigned cap)
{
    const char* argv0 = (const char*)(unsigned long)0x65000040u;
    unsigned n = 0;
    if (!(argv0[0] != 0 && argv0[1] == ':'))
    {
        const char* drive = "X:\\";
        for (; drive[n] && n + 1u < cap; ++n)
            out[n] = (unsigned short)drive[n];
    }
    for (unsigned i = 0; argv0[i] && n + 1u < cap; ++i)
        out[n++] = (unsigned char)argv0[i];
    out[n] = 0;
    return n;
}
#endif /* !DUETOS_SHELL32_HOST_TEST */

/* CommandLineToArgvW. One SYS_HEAP_ALLOC block (argv, its NULL slot, then the
 * characters) that the caller releases with LocalFree. */
__declspec(dllexport) wchar_t16** __stdcall CommandLineToArgvW(const wchar_t16* cmdline, INT* argc)
{
    if (!argc)
        return (wchar_t16**)0;
    *argc = 0;
    if (!cmdline)
        return (wchar_t16**)0;
    /* Only the terminator: a zero-filled array would call memset, which this DLL lacks. */
    wchar_t16 module[260];
    module[0] = 0;
    if (cmdline[0] == 0)
        (void)shell32_exe_path(module, 260u);
    const duet_cmd_size need = duet_cmdline_split(cmdline, module, (duet_cmd_wc**)0, (duet_cmd_wc*)0);
    /* Bounded so the i386 byte count cannot wrap. */
    if (need.argc > 0x0FFFFFFFull || need.units > 0x0FFFFFFFull)
        return (wchar_t16**)0;
    const unsigned long long slots = (need.argc + 1u) * sizeof(wchar_t16*);
    wchar_t16** argv = (wchar_t16**)shell32_heap_alloc(slots + need.units * sizeof(wchar_t16));
    if (!argv)
        return (wchar_t16**)0;
    (void)duet_cmdline_split(cmdline, module, argv, (wchar_t16*)((unsigned char*)argv + (unsigned long)slots));
    *argc = (INT)need.argc;
    return argv;
}

__declspec(dllexport) int __stdcall SHGetFolderPathA(HANDLE hwnd, INT csidl, HANDLE token, DWORD flags, char* path)
{
    (void)hwnd;
    (void)csidl;
    (void)token;
    (void)flags;
    if (path)
        path[0] = 0;
    return (int)0x80004005u; /* E_FAIL — caller's not-found path runs */
}
