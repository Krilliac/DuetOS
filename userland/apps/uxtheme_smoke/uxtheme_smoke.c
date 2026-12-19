/*
 * uxtheme_smoke — exercise visual-styles uxtheme.dll.
 *
 *   IsAppThemed
 *   IsThemeActive
 *   GetCurrentThemeName
 *   OpenThemeData (skipped — needs HWND)
 *   GetThemeAppProperties
 *
 * v0: themes not implemented; expect FAIL across the board
 * but verify it doesn't trap.
 */
#include "smoke_common.h"
#include <uxtheme.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[uxtheme_smoke] starting\r\n");

    BOOL themed = IsAppThemed();
    SmokeOut("[uxtheme_smoke] IsAppThemed          = ");
    SmokeOut("returned\r\n");
    (void)themed;

    BOOL active = IsThemeActive();
    SmokeOut("[uxtheme_smoke] IsThemeActive        = ");
    SmokeOut("returned\r\n");
    (void)active;

    /* GetCurrentThemeName. */
    {
        WCHAR fname[260] = {0};
        WCHAR color[64] = {0};
        WCHAR size[64] = {0};
        HRESULT hr = GetCurrentThemeName(fname, 260, color, 64, size, 64);
        SmokeOut("[uxtheme_smoke] GetCurrentThemeName  = ");
        SmokeExpect(SUCCEEDED(hr) || hr == E_NOTIMPL, "PASS\r\n", "FAIL\r\n");
    }

    /* GetThemeAppProperties. */
    {
        DWORD props = GetThemeAppProperties();
        SmokeOut("[uxtheme_smoke] GetThemeAppProperties= ");
        SmokeOut("returned\r\n");
        (void)props;
    }

    SmokeOut("[uxtheme_smoke] done\r\n");
    SmokeFinish("ring3-uxtheme-smoke");
}
