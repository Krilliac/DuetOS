/*
 * dpi_smoke -- Win32 process DPI awareness is one kernel-held value that
 * user32 and shcore share (L09 C6, SYS_WIN32_DPI_AWARENESS).
 *
 * This PE has no RT_MANIFEST, so it starts DPI-unaware and unlocked:
 *   1. user32!IsProcessDPIAware() is FALSE and shcore!GetProcessDpiAwareness
 *      reports 0 (before C6: TRUE and 2).
 *   2. user32!SetProcessDPIAware() succeeds; afterwards both DLLs agree on
 *      system-aware (before C6 shcore still said 2).
 *   3. The awareness is fixed: shcore!SetProcessDpiAwareness(2) returns
 *      E_ACCESSDENIED and user32!SetProcessDpiAwarenessContext(PMv2) fails
 *      with ERROR_ACCESS_DENIED (before C6 both "succeeded").
 *
 * The DLL entry points are resolved with GetProcAddress so the fixture needs
 * no import library beyond kernel32. Every verdict line is one write.
 */
#include "smoke_common.h"

typedef BOOL(WINAPI* PFN_IsProcessDPIAware)(void);
typedef BOOL(WINAPI* PFN_SetProcessDPIAware)(void);
typedef BOOL(WINAPI* PFN_SetProcessDpiAwarenessContext)(HANDLE);
typedef LONG(WINAPI* PFN_GetProcessDpiAwareness)(HANDLE, int*);
typedef LONG(WINAPI* PFN_SetProcessDpiAwareness)(int);

#define DPI_E_ACCESSDENIED ((LONG)0x80070005L)
#define DPI_CTX_PER_MONITOR_V2 ((HANDLE)(LONG_PTR)(-4))

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dpi_smoke] starting\r\n");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE shc = LoadLibraryA("shcore.dll");
    if (u32 == NULL || shc == NULL)
        SmokeAbort("ring3-dpi-smoke", "user32/shcore not loadable");
    PFN_IsProcessDPIAware is_aware = (PFN_IsProcessDPIAware)(void*)GetProcAddress(u32, "IsProcessDPIAware");
    PFN_SetProcessDPIAware set_aware = (PFN_SetProcessDPIAware)(void*)GetProcAddress(u32, "SetProcessDPIAware");
    PFN_SetProcessDpiAwarenessContext set_ctx =
        (PFN_SetProcessDpiAwarenessContext)(void*)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    PFN_GetProcessDpiAwareness shc_get =
        (PFN_GetProcessDpiAwareness)(void*)GetProcAddress(shc, "GetProcessDpiAwareness");
    PFN_SetProcessDpiAwareness shc_set =
        (PFN_SetProcessDpiAwareness)(void*)GetProcAddress(shc, "SetProcessDpiAwareness");
    if (is_aware == NULL || set_aware == NULL || set_ctx == NULL || shc_get == NULL || shc_set == NULL)
        SmokeAbort("ring3-dpi-smoke", "missing DPI export");

    int v = -1;
    LONG hr = shc_get(NULL, &v);
    SmokeExpect(!is_aware() && hr == 0 && v == 0, "[dpi_smoke] unaware-at-start: PASS\r\n",
                "[dpi_smoke] unaware-at-start: FAIL\r\n");

    BOOL set_ok = set_aware();
    v = -1;
    hr = shc_get(NULL, &v);
    SmokeExpect(set_ok && is_aware() && hr == 0 && v == 1, "[dpi_smoke] set-shared-across-dlls: PASS\r\n",
                "[dpi_smoke] set-shared-across-dlls: FAIL\r\n");

    hr = shc_set(2);
    SetLastError(0);
    BOOL ctx_ok = set_ctx(DPI_CTX_PER_MONITOR_V2);
    DWORD ctx_err = GetLastError();
    v = -1;
    LONG hr2 = shc_get(NULL, &v);
    SmokeExpect(hr == DPI_E_ACCESSDENIED && !ctx_ok && ctx_err == 5 /* ERROR_ACCESS_DENIED */ && hr2 == 0 && v == 1,
                "[dpi_smoke] set-once: PASS\r\n", "[dpi_smoke] set-once: FAIL\r\n");

    SmokeFinish("ring3-dpi-smoke");
}
