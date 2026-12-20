/*
 * windowclass_smoke — exercise window-class registration APIs.
 *
 * Probes the WNDCLASS plumbing every Win32 GUI app uses to
 * register window classes before CreateWindow:
 *   RegisterClassW (returns ATOM)
 *   GetClassInfoW
 *   UnregisterClassW
 *   GetClassNameW   (skipped — needs window)
 *
 * v0: real RegisterClass routes through SYS_WIN_REGISTER_CLASS
 * which exists for windowed_hello. Should mostly PASS here.
 */
#include "smoke_common.h"

static LRESULT CALLBACK SmokeWndProc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[windowclass_smoke] starting\r\n");

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = SmokeWndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"DuetOSSmokeClass";
    ATOM a = RegisterClassW(&wc);
    SmokeOut("[windowclass_smoke] RegisterClassW       = ");
    SmokeExpect(a != 0, "PASS\r\n", "FAIL\r\n");

    /* GetClassInfoW on the just-registered class. */
    {
        WNDCLASSW info = {0};
        BOOL ok = GetClassInfoW(GetModuleHandleW(NULL), L"DuetOSSmokeClass", &info);
        SmokeOut("[windowclass_smoke] GetClassInfoW (own)  = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetClassInfoW on an unknown class — should return FALSE. */
    {
        WNDCLASSW info = {0};
        BOOL ok = GetClassInfoW(GetModuleHandleW(NULL), L"DuetOSDefinitelyMissingClass", &info);
        SmokeOut("[windowclass_smoke] GetClassInfoW(?)     = ");
        SmokeExpect(!ok, "PASS (FALSE, as expected)\r\n", "FAIL\r\n");
    }

    /* UnregisterClassW. */
    if (a != 0)
    {
        BOOL un = UnregisterClassW(L"DuetOSSmokeClass", GetModuleHandleW(NULL));
        SmokeOut("[windowclass_smoke] UnregisterClassW     = ");
        SmokeExpect(un, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[windowclass_smoke] done\r\n");
    SmokeFinish("ring3-windowclass-smoke");
}
