/*
 * uxtheme_smoke — exercise visual-styles uxtheme.dll.
 *
 *   IsAppThemed
 *   IsThemeActive
 *   GetCurrentThemeName
 *   OpenThemeData / DrawThemeBackground
 *   GetThemeAppProperties
 *
 * There is no theme painter: a program must be told so (NULL theme
 * handle, failing draw call), or it leaves its controls blank.
 */
#include "smoke_common.h"
#include <uxtheme.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[uxtheme_smoke] starting\r\n");

    BOOL themed = IsAppThemed();
    SmokeOut("[uxtheme_smoke] IsAppThemed          = ");
    SmokeOut("returned\r\n");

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

    /* A handle may exist only while themes are on; without one, drawing must fail. */
    {
        HTHEME theme = OpenThemeData(NULL, L"Button");
        SmokeOut("[uxtheme_smoke] OpenThemeData        = ");
        SmokeExpect(themed || theme == NULL, "PASS\r\n", "FAIL\r\n");
        RECT rc = {0, 0, 80, 24};
        HRESULT hr = DrawThemeBackground(NULL, NULL, 1, 1, &rc, NULL);
        SmokeOut("[uxtheme_smoke] DrawThemeBackground  = ");
        SmokeExpect(FAILED(hr), "PASS\r\n", "FAIL\r\n");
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
